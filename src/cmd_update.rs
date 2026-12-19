use std::cmp::Ordering;
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use serde_json::Value;

use crate::config::{self, VERSION};
use crate::platform::{platform, Platform};
use crate::updater::{self, Version};

const PACKAGE: &str = "@anthropic-ai/claude-code";
const NPM_VIEW_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

struct Style(bool);

impl Style {
    fn wrap(&self, open: &str, close: &str, text: &str) -> String {
        if !self.0 || text.is_empty() {
            return text.to_string();
        }
        format!("{open}{}{close}", text.replace('\n', &format!("{close}\n{open}")))
    }
    fn yellow(&self, text: &str) -> String {
        self.wrap("\x1b[33m", "\x1b[39m", text)
    }
    fn green(&self, text: &str) -> String {
        self.wrap("\x1b[32m", "\x1b[39m", text)
    }
    fn bold(&self, text: &str) -> String {
        self.wrap("\x1b[1m", "\x1b[22m", text)
    }
}

fn out(text: &str) {
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
}

fn err(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

fn fail(text: &str, old: &str) -> String {
    crate::cli_mark_or(crate::CliGlyph::Cross, text, old)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InstallType {
    NpmLocal,
    NpmGlobal,
    PackageManager,
    Native,
}

impl InstallType {
    fn name(self) -> &'static str {
        match self {
            InstallType::NpmLocal => "npm-local",
            InstallType::NpmGlobal => "npm-global",
            InstallType::PackageManager => "package-manager",
            InstallType::Native => "native",
        }
    }

    fn method(self) -> &'static str {
        match self {
            InstallType::NpmLocal => "local",
            InstallType::NpmGlobal => "global",
            InstallType::Native => "native",
            InstallType::PackageManager => "unknown",
        }
    }
}

struct Installation {
    kind: &'static str,
    path: String,
}

struct Issue {
    issue: String,
    fix: String,
}

struct Diagnosis {
    kind: InstallType,
    package_manager: Option<&'static str>,
    config_install_method: String,
    multiple: Vec<Installation>,
    warnings: Vec<Issue>,
}

fn home() -> PathBuf {
    crate::platform::home_dir().unwrap_or_default()
}

fn exec_path() -> String {
    std::env::current_exe()
        .map(|path| crate::platform::canonicalize(&path).unwrap_or(path).to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub(crate) fn env_truthy(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| matches!(value.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn homebrew(exe: &str) -> bool {
    matches!(platform(), Platform::Macos | Platform::Linux | Platform::Wsl) && exe.contains("/Caskroom/")
}

fn owned_by(families: &[&str], program: &str, args: &[&str], exe: &str) -> bool {
    if platform() != Platform::Linux {
        return false;
    }
    if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
        static ID: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r#"(?m)^ID=["']?(\S+?)["']?\s*$"#).expect("valid regex"));
        static ID_LIKE: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r#"(?m)^ID_LIKE=["']?(.+?)["']?\s*$"#).expect("valid regex"));
        let id = ID.captures(&text).map(|captures| captures[1].to_string()).unwrap_or_default();
        let like: Vec<String> = ID_LIKE
            .captures(&text)
            .map(|captures| captures[1].split(' ').map(str::to_string).collect())
            .unwrap_or_default();
        if !families.contains(&id.as_str()) && !like.iter().any(|family| families.contains(&family.as_str())) {
            return false;
        }
    }
    let output = run_with_timeout(program, &args.iter().copied().chain([exe]).collect::<Vec<_>>(), None, std::time::Duration::from_secs(5));
    output.is_some_and(|(code, stdout)| code == 0 && !stdout.is_empty())
}

fn package_manager(exe: &str) -> Option<&'static str> {
    if homebrew(exe) {
        return Some("homebrew");
    }
    static MISE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)[/\\]mise[/\\]installs[/\\]").expect("valid regex"));
    static ASDF: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)[/\\]\.?asdf[/\\]installs[/\\]").expect("valid regex"));
    if MISE.is_match(exe) {
        return Some("mise");
    }
    if ASDF.is_match(exe) {
        return Some("asdf");
    }
    if owned_by(&["arch"], "pacman", &["-Qo"], exe) {
        return Some("pacman");
    }
    if owned_by(&["alpine"], "apk", &["info", "--who-owns"], exe) {
        return Some("apk");
    }
    if owned_by(&["debian"], "dpkg", &["-S"], exe) {
        return Some("deb");
    }
    if owned_by(&["fedora", "rhel", "suse"], "rpm", &["-qf"], exe) {
        return Some("rpm");
    }
    None
}

fn detect(exe: &str) -> (InstallType, Option<&'static str>) {
    let local = format!("{}/local/node_modules/", config::config_dir().to_string_lossy().replace('\\', "/").trim_end_matches('/'));
    if exe.starts_with(&local) {
        (InstallType::NpmLocal, None)
    } else if exe.contains("/node_modules/@anthropic-ai/") {
        (InstallType::NpmGlobal, None)
    } else if let Some(manager) = package_manager(exe) {
        (InstallType::PackageManager, Some(manager))
    } else {
        (InstallType::Native, None)
    }
}

pub(crate) struct CommandRun {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub(crate) fn run_command(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    env: &[(&str, &str)],
    timeout: std::time::Duration,
) -> Option<CommandRun> {
    let mut command = crate::platform::command(program);
    command
        .args(args)
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let run = crate::plugin_market::git_env::run_with_timeout(&mut command, Some(timeout)).ok()?;
    if run.timed_out {
        return None;
    }
    let output = run.output;
    Some(CommandRun {
        code: output.status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&output.stdout).trim_end().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim_end().to_string(),
    })
}

fn run_with_timeout(program: &str, args: &[&str], cwd: Option<&Path>, timeout: std::time::Duration) -> Option<(i32, String)> {
    run_command(program, args, cwd, &[], timeout).map(|run| (run.code, run.stdout))
}

pub(crate) fn local_install_exists() -> bool {
    config::config_dir().join("local").join("node_modules").join(".bin").join("claude").exists()
}

fn resolve(base: &Path, target: &Path) -> PathBuf {
    let joined = base.join(target);
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn runnable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() > 0 && crate::platform::mode(&meta) & 0o100 != 0)
}

fn installations(this: &str, method_native: bool) -> Vec<Installation> {
    let home = home();
    let mut found = Vec::new();
    if local_install_exists() {
        found.push(Installation { kind: "npm-local", path: home.join(".claude").join("local").display().to_string() });
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| home.clone());
    if let Some((0, prefix)) = run_with_timeout("npm", &["-g", "config", "get", "prefix"], Some(cwd.as_path()), NPM_VIEW_TIMEOUT) {
        let prefix = PathBuf::from(prefix.trim());
        if !prefix.as_os_str().is_empty() {
            let bin = prefix.join("bin").join("claude");
            if std::fs::metadata(&bin).is_ok() {
                let cask = crate::platform::canonicalize(&bin).is_ok_and(|real| real.to_string_lossy().contains("/Caskroom/")) && homebrew(this);
                if !cask && prefix.join("lib").join("node_modules").join(PACKAGE).exists() {
                    found.push(Installation { kind: "npm-global", path: bin.display().to_string() });
                }
            } else {
                let package = prefix.join("lib").join("node_modules").join(PACKAGE);
                if package.exists() {
                    found.push(Installation { kind: "npm-global-orphan", path: package.display().to_string() });
                }
            }
        }
    }
    let launcher = home.join(".local").join("bin").join(crate::updater::LAUNCHER);
    if std::fs::metadata(&launcher).is_ok() {
        found.push(Installation { kind: "native", path: launcher.display().to_string() });
    }
    if method_native {
        let data = home.join(".local").join("share").join("claude");
        if data.exists() && !found.iter().any(|install| install.kind == "native") {
            found.push(Installation { kind: "native", path: data.display().to_string() });
        }
    }
    found
}

fn shell_config_file() -> String {
    let home = home();
    let shell = std::env::var("SHELL").unwrap_or_default();
    let file = if shell.contains("zsh") {
        let base = std::env::var_os("ZDOTDIR").filter(|dir| !dir.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.clone());
        base.join(".zshrc")
    } else if shell.contains("bash") {
        let name = [".bash_profile", ".bash_login", ".profile"]
            .into_iter()
            .find(|name| home.join(name).exists())
            .unwrap_or(".bash_profile");
        home.join(name)
    } else if shell.contains("fish") {
        home.join(".config/fish/config.fish")
    } else {
        return "your shell config file".to_string();
    };
    file.display().to_string().replacen(&home.display().to_string(), "~", 1)
}

fn shell_config_paths() -> Vec<PathBuf> {
    let home = home();
    let zdotdir = std::env::var_os("ZDOTDIR")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.clone());
    let mut paths = vec![zdotdir.join(".zshrc")];
    if platform() == Platform::Macos {
        let bash = [".bash_profile", ".bash_login", ".profile"]
            .into_iter()
            .find(|name| home.join(name).exists())
            .unwrap_or(".bash_profile");
        paths.push(home.join(bash));
        paths.push(home.join(".bashrc"));
    } else {
        paths.push(home.join(".bashrc"));
    }
    paths.push(home.join(".config").join("fish").join("config.fish"));
    paths
}

fn claude_alias() -> Option<String> {
    static ALIAS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^\s*alias\s+claude\s*=").expect("valid regex"));
    static QUOTED: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r#"alias\s+claude\s*=\s*["']([^"']+)["']"#).expect("valid regex"));
    static PLAIN: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"alias\s+claude\s*=\s*([^#\n]+)").expect("valid regex"));
    for path in shell_config_paths() {
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        for line in text.lines() {
            if !ALIAS.is_match(line) {
                continue;
            }
            if let Some(target) = QUOTED.captures(line).or_else(|| PLAIN.captures(line)) {
                return Some(target[1].trim().to_string());
            }
        }
    }
    None
}

fn alias_target_valid(target: &str) -> bool {
    let expanded = match target.strip_prefix('~') {
        Some(rest) => home().join(rest.trim_start_matches('/')),
        None => PathBuf::from(target),
    };
    std::fs::symlink_metadata(expanded).is_ok_and(|meta| meta.is_file() || meta.file_type().is_symlink())
}

fn local_alias_issue(on_path: bool, alias: Option<&str>, target_valid: bool) -> Option<Issue> {
    if on_path || (alias.is_some() && target_valid) {
        return None;
    }
    Some(match alias {
        Some(target) => Issue {
            issue: "Local installation not accessible".into(),
            fix: format!("Alias exists but points to invalid target: {target}. Update alias: alias claude=\"~/.claude/local/claude\""),
        },
        None => Issue {
            issue: "Local installation not accessible".into(),
            fix: "Create alias: alias claude=\"~/.claude/local/claude\"".into(),
        },
    })
}

fn config_mismatch_issue(kind: InstallType, method: Option<&str>) -> Option<Issue> {
    let shown = method.unwrap_or("not set");
    if kind == InstallType::NpmLocal && method != Some("local") {
        return Some(Issue {
            issue: format!("Running from local installation but config install method is '{shown}'"),
            fix: "Consider using native installation: `claude install`".into(),
        });
    }
    if kind == InstallType::Native && method != Some("native") {
        return Some(Issue {
            issue: format!("Running native installation but config install method is '{shown}'"),
            fix: "Run `claude install` to update configuration".into(),
        });
    }
    None
}

fn leftover_local_issue(kind: InstallType, local_install: bool) -> Option<Issue> {
    (kind == InstallType::NpmGlobal && local_install).then(|| Issue {
        issue: "Local installation exists but not being used".into(),
        fix: "Consider using native installation: `claude install`".into(),
    })
}

fn install_warnings(kind: InstallType, method: Option<&str>) -> Vec<Issue> {
    let mut issues = Vec::new();
    let home = home();
    let bin = home.join(".local").join("bin");
    if kind == InstallType::Native {
        let launcher = bin.join("claude");
        let shown = launcher.display().to_string();
        let ours = match std::fs::symlink_metadata(&launcher) {
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
            Ok(meta) if !meta.file_type().is_symlink() => false,
            Ok(_) => std::fs::read_link(&launcher).is_ok_and(|target| {
                resolve(launcher.parent().unwrap_or(Path::new("/")), &target)
                    .to_string_lossy()
                    .contains("/claude/versions/")
            }),
        };
        let npm_shim = crate::platform::canonicalize(&launcher).is_ok_and(|real| {
            let real = real.to_string_lossy();
            real.ends_with(".js") || real.contains("node_modules")
        });
        if !ours && !npm_shim {
            issues.push(Issue {
                issue: format!("{shown} was not created by the native installer (it is not a symlink into the versions/ directory), so auto-update leaves it untouched."),
                fix: format!("If you put a launcher wrapper there on purpose, this is expected \u{2014} new versions still install under $XDG_DATA_HOME/claude/versions, your launcher decides what runs, and automatic version cleanup is disabled on this machine (the installer cannot tell which version your launcher needs, so it keeps them all). To let Claude Code manage the launcher again, remove {shown} and run `claude update`."),
            });
        }
        let wanted = bin.display().to_string();
        let path = std::env::var("PATH").unwrap_or_default();
        let on_path = path.split(':').any(|entry| {
            entry.trim_end_matches('/') == wanted
                || matches!(entry.trim_end_matches(['/', '\\']), "~/.local/bin" | "$HOME/.local/bin")
        });
        if !on_path {
            let file = shell_config_file();
            issues.push(Issue {
                issue: "Native installation exists but ~/.local/bin is not in your PATH".into(),
                fix: format!("Run: echo 'export PATH=\"$HOME/.local/bin:$PATH\"' >> {file} then open a new terminal or run: source {file}"),
            });
        }
    }
    if !env_truthy("DISABLE_INSTALLATION_CHECKS") {
        if let Some(issue) = config_mismatch_issue(kind, method) {
            issues.push(issue);
        }
    }
    if let Some(issue) = leftover_local_issue(kind, local_install_exists()) {
        issues.push(issue);
    }
    if kind == InstallType::NpmLocal {
        let alias = claude_alias();
        if let Some(issue) = local_alias_issue(crate::platform::which("claude").is_some(), alias.as_deref(), alias.as_deref().is_some_and(alias_target_valid)) {
            issues.push(issue);
        }
    }
    issues
}

fn launcher_errors(kind: InstallType, method: Option<&str>) -> Vec<String> {
    if env_truthy("DISABLE_INSTALLATION_CHECKS") || !(kind == InstallType::Native || method == Some("native")) {
        return Vec::new();
    }
    let bin = home().join(".local").join("bin");
    let launcher = bin.join("claude");
    let shown = launcher.display();
    let mut errors = Vec::new();
    if std::fs::metadata(&bin).is_err() {
        errors.push(format!("claude command at {shown} missing or broken ({} does not exist)", bin.display()));
    }
    match std::fs::read_link(&launcher) {
        Ok(target) => {
            if !runnable(&resolve(&bin, &target)) {
                errors.push(format!("claude command at {shown} missing or broken (symlink points to {})", target.display()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            errors.push(format!("claude command at {shown} missing or broken"));
        }
        Err(_) => {
            if !runnable(&launcher) {
                errors.push(format!("claude command at {shown} missing or broken (not a valid Claude binary)"));
            }
        }
    }
    errors
}

fn diagnose(exe: &str, method: Option<&str>, doctor_probes: bool) -> Diagnosis {
    let (kind, package_manager) = detect(exe);
    let multiple = installations(exe, method == Some("native"));
    let mut warnings = install_warnings(kind, method);
    for message in launcher_errors(kind, method) {
        warnings.push(Issue { issue: message, fix: "Run claude install to repair the installation.".into() });
    }
    if doctor_probes {
        for (issue, fix) in [crate::doctor::keychain_issue(), crate::doctor::sandbox_issue()].into_iter().flatten() {
            warnings.push(Issue { issue, fix });
        }
    }
    if kind == InstallType::Native {
        for install in &multiple {
            match install.kind {
                "npm-global" => warnings.push(Issue {
                    issue: format!("Leftover npm global installation at {}", install.path),
                    fix: format!("Run: npm -g uninstall {PACKAGE}"),
                }),
                "npm-global-orphan" => warnings.push(Issue {
                    issue: format!("Orphaned npm global package at {}", install.path),
                    fix: format!("Run: rm -rf {}", install.path),
                }),
                "npm-local" => warnings.push(Issue {
                    issue: format!("Leftover npm local installation at {}", install.path),
                    fix: format!("Run: rm -rf {}", install.path),
                }),
                _ => {}
            }
        }
    }
    Diagnosis {
        kind,
        package_manager,
        config_install_method: method.unwrap_or("not set").to_string(),
        multiple,
        warnings,
    }
}

fn recorded_method() -> Option<String> {
    config::read_global_root()
        .get("installMethod")
        .and_then(Value::as_str)
        .filter(|method| !method.is_empty())
        .map(str::to_string)
}

fn installation_path(exe: &str) -> String {
    if let Ok(real) = crate::platform::canonicalize(exe) {
        return real.to_string_lossy().into_owned();
    }
    if let Some(found) = crate::platform::which("claude") {
        return found.display().to_string();
    }
    let launcher = home().join(".local").join("bin").join(crate::updater::LAUNCHER);
    if std::fs::metadata(&launcher).is_ok() {
        return launcher.display().to_string();
    }
    "native".to_string()
}

fn invoked_binary(exe: &str) -> String {
    if exe.is_empty() { "unknown".to_string() } else { exe.to_string() }
}

pub(crate) struct DoctorFacts {
    pub installation_type: &'static str,
    pub installation_path: String,
    pub invoked_binary: String,
    pub package_manager: Option<&'static str>,
    pub config_install_method: String,
    pub multiple: Vec<(String, String)>,
    pub warnings: Vec<(String, String)>,
}

pub(crate) fn doctor_facts() -> DoctorFacts {
    let exe = exec_path();
    let method = recorded_method();
    let diagnosis = diagnose(&exe, method.as_deref(), true);
    DoctorFacts {
        installation_type: diagnosis.kind.name(),
        installation_path: installation_path(&exe),
        invoked_binary: invoked_binary(&exe),
        package_manager: diagnosis.package_manager,
        config_install_method: diagnosis.config_install_method,
        multiple: diagnosis.multiple.iter().map(|install| (install.kind.to_string(), install.path.clone())).collect(),
        warnings: diagnosis.warnings.into_iter().map(|warning| (warning.issue, warning.fix)).collect(),
    }
}

fn string_setting(loaded: &config::LoadedSettings, key: &str) -> Option<String> {
    loaded.merged.extra.get(key).and_then(Value::as_str).filter(|value| !value.is_empty()).map(str::to_string)
}

fn policy_from(loaded: &config::LoadedSettings) -> Policy {
    Policy {
        minimum: string_setting(loaded, "minimumVersion"),
        required_maximum: loaded
            .per_source
            .iter()
            .find(|(name, _)| name == "policySettings")
            .and_then(|(_, value)| value.get("requiredMaximumVersion")?.as_str())
            .filter(|value| !value.is_empty())
            .map(str::to_string),
    }
}

pub(crate) fn running_installation() -> (&'static str, Option<&'static str>) {
    let (kind, manager) = detect(&exec_path());
    (kind.name(), manager)
}

fn record_method(method: &str, extra: &[(&str, Value)]) {
    let _ = config::transact_global(|root| {
        if let Some(object) = root.as_object_mut() {
            object.insert("installMethod".into(), Value::String(method.to_string()));
            for (key, value) in extra {
                object.insert((*key).to_string(), value.clone());
            }
        }
        Ok(())
    });
}

struct Policy {
    minimum: Option<String>,
    required_maximum: Option<String>,
}

impl Policy {
    fn refusal(&self, target: &str) -> Option<String> {
        let target = Version::parse(target)?;
        if let Some(minimum) = &self.minimum {
            if Version::parse(minimum).is_some_and(|floor| target.order(&floor) == Ordering::Less) {
                return Some(format!("below your minimumVersion setting ({minimum})"));
            }
        }
        if let Some(maximum) = &self.required_maximum {
            if Version::parse(maximum).is_some_and(|ceiling| target.order(&ceiling) == Ordering::Greater) {
                return Some(format!("above your organization's requiredMaximumVersion ({maximum})"));
            }
        }
        None
    }
}

const WSL_WINDOWS_NPM: &str = "\nError: Windows npm found in WSL\n\nYou're running Claude Code in WSL but using the Windows npm installation from /mnt/c/, which can't be updated.\n\nTo fix this:\n  1. Install Node.js within your Linux distribution: e.g. sudo apt install nodejs npm\n  2. Make sure Linux npm is in your PATH before the Windows version\n  3. Try updating again with 'claude update'\n\n";

fn windows_npm_in_wsl(interop: bool, npm: Option<&str>) -> bool {
    interop && npm.is_some_and(|path| path.starts_with("/mnt/c/"))
}

fn current_release_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-x64"),
        ("linux", "x86_64") => Some(if cfg!(target_env = "musl") { "linux-x64-musl" } else { "linux-x64" }),
        ("linux", "aarch64") => Some(if cfg!(target_env = "musl") { "linux-arm64-musl" } else { "linux-arm64" }),
        ("windows", "x86_64") => Some("win32-x64"),
        ("windows", "aarch64") => Some("win32-arm64"),
        _ => None,
    }
}

/// Create a private sibling of the destination. Dropping it after any
/// download, verification or rename failure cleans up only this attempt.
struct PendingUpdate {
    path: PathBuf,
    file: std::fs::File,
    hash: sha2::Sha256,
    size: u64,
}

impl PendingUpdate {
    fn new(dest: &Path) -> std::io::Result<Self> {
        use sha2::Digest;
        let path = dest.with_file_name(format!(".dario-update-{}.tmp", uuid::Uuid::new_v4()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        Ok(Self { path, file, hash: sha2::Sha256::new(), size: 0 })
    }

    fn push(&mut self, bytes: &[u8], limit: u64) -> Result<(), String> {
        use sha2::Digest;
        if bytes.len() as u64 > limit.saturating_sub(self.size) {
            return Err("Update exceeds the signed size.".into());
        }
        self.file.write_all(bytes).map_err(|e| format!("Cannot stage update: {e}"))?;
        self.hash.update(bytes);
        self.size += bytes.len() as u64;
        Ok(())
    }

    fn commit(self, dest: &Path, expected_size: u64, expected_sha256: &str) -> Result<(), String> {
        use sha2::Digest;
        if self.size != expected_size {
            return Err("Incomplete update download.".into());
        }
        let actual = format!("{:x}", self.hash.clone().finalize());
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err("SHA-256 verification failed.".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            self.file.set_permissions(std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        }
        self.file.sync_all().map_err(|e| format!("Cannot flush update: {e}"))?;
        // Never move the old binary out of the way. A locked executable
        // (including on Windows) must leave the running installation intact.
        std::fs::rename(&self.path, dest).map_err(|e| format!("Failed to replace {}: {e}", dest.display()))
    }
}

impl Drop for PendingUpdate {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn install_from_github_release(target: &str) -> Result<(), String> {
    let platform = current_release_platform().ok_or("Unsupported platform for self-update.")?;
    let current = std::env::current_exe().map_err(|e| format!("Cannot locate running executable: {e}"))?;
    let dest = crate::platform::canonicalize(&current).map_err(|e| e.to_string())?;
    // Serialize the verification and swap across processes. Keep the lock file
    // in place so a later updater cannot lock a different inode.
    let lock = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(dest.with_file_name(".dario-update.lock")).map_err(|e| format!("Cannot open update lock: {e}"))?;
    lock.try_lock().map_err(|e| format!("Cannot acquire update lock: {e}"))?;
    let asset = crate::release_verify::verify_release(target, platform).await?;
    let url = crate::release_verify::github_asset_url(updater::FORK_RELEASES, target, platform);
    let client = updater::client(std::time::Duration::from_secs(180)).ok_or("HTTP client unavailable")?;
    let mut response = updater::get(&client, &url).send().await
        .and_then(reqwest::Response::error_for_status).map_err(|e| e.to_string())?;
    let mut pending = PendingUpdate::new(&dest).map_err(|e| format!("Cannot create update file: {e}"))?;
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        pending.push(&chunk, asset.size)?;
    }
    pending.commit(&dest, asset.size, &asset.checksum)
}

async fn install_latest(channel: &str, policy: &Policy) -> Result<Option<String>, String> {
    let target = updater::channel_version(channel).await?;
    if !updater::well_formed(&target) {
        return Err("Invalid update target.".into());
    }
    if let Some(reason) = policy.refusal(&target) {
        return Err(format!("The selected release {target} is {reason}."));
    }
    if target == VERSION {
        return Ok(None);
    }
    install_from_github_release(&target).await?;
    Ok(Some(target))
}

async fn update_native(channel: &str, policy: &Policy, style: &Style) -> i32 {
    let result = install_latest(channel, policy).await;
    match result {
        Ok(Some(installed)) => {
            if recorded_method().as_deref() != Some("native") {
                record_method("native", &[("autoUpdates", Value::Bool(false)), ("autoUpdatesProtectedForNative", Value::Bool(true))]);
            }
            out(&format!(
                "{}\n",
                style.green(&crate::cli_mark(crate::CliGlyph::Tick, &format!("Dario Code updated to {installed} (was {VERSION})")))
            ));
            0
        }
        Ok(None) => {
            if recorded_method().as_deref() != Some("native") {
                record_method("native", &[("autoUpdates", Value::Bool(false)), ("autoUpdatesProtectedForNative", Value::Bool(true))]);
            }
            out(&format!("{}\n", style.green(&crate::cli_mark(crate::CliGlyph::Tick, &format!("Dario Code is up to date ({VERSION})")))));
            0
        }
        Err(message) => {
            err(&format!("{}{message}\nTry running \"claude doctor\" for diagnostics\n", fail("Failed to install native update\n", "Error: ")));
            1
        }
    }
}

fn updates_configured() -> bool {
    if updater::configured_releases_base().is_some() {
        return true;
    }
    err("Self-updates are disabled in this build. Rebuild from https://github.com/rrxlb/dario and rerun the local installer.\n");
    false
}

pub async fn run(settings: Option<&str>, sources: Option<&str>, bare: bool) -> i32 {
    if !updates_configured() {
        return 1;
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| home());
    let loaded = config::load_settings(&cwd, settings, sources, bare);
    let policy = policy_from(&loaded);
    let style = Style(crate::daemon_client::claude_color_level(std::io::stdout().is_terminal()) > 0);
    let exe = exec_path();

    out(&format!("Current version: {VERSION}\n"));
    if let Some(repair) = updater::npm_repair(Path::new(&exe), false) {
        err(&format!("{repair}\n"));
        return 1;
    }
    let channel = string_setting(&loaded, "autoUpdatesChannel").unwrap_or_else(|| "latest".into());
    let shown = if channel == "rc" { "slow".to_string() } else { channel.clone() };
    out(&format!("Checking for updates to {shown} version\u{2026}\n"));

    let method = recorded_method();
    let diagnosis = diagnose(&exe, method.as_deref(), false);
    if diagnosis.multiple.len() > 1 {
        out("\n");
        out(&format!("{}\n", style.yellow(&crate::cli_mark_or(crate::CliGlyph::Warning, "Multiple installations found", "Warning: "))));
        for install in &diagnosis.multiple {
            let running = if install.kind == diagnosis.kind.name() { " (currently running)" } else { "" };
            out(&format!("- {} at {}{running}\n", install.kind, install.path));
        }
    }
    if !diagnosis.warnings.is_empty() {
        out("\n");
        for warning in &diagnosis.warnings {
            out(&style.yellow(&crate::cli_mark_or(crate::CliGlyph::Warning, &format!("{}\n", warning.issue), "Warning: ")));
            out(&style.bold(&format!("Fix: {}\n", warning.fix.replace('`', ""))));
        }
    }
    if diagnosis.kind != InstallType::Native {
        err("Self-update requires a standalone native installation. Use your original installation method.\n");
        return 1;
    }
    update_native(&channel, &policy, &style).await
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn an_installation_probe_drains_both_pipes_and_times_out() {
        let run = run_with_timeout("/bin/sh", &["-c", "head -c 262144 /dev/zero >&2; echo prefix"], None, NPM_VIEW_TIMEOUT);
        assert_eq!(run, Some((0, "prefix".into())));
        assert_eq!(run_with_timeout("/bin/sleep", &["10"], None, std::time::Duration::from_millis(100)), None);
    }

    #[test]
    fn a_windows_npm_is_only_refused_under_wsl_interop() {
        assert!(windows_npm_in_wsl(true, Some("/mnt/c/Program Files/nodejs/npm")));
        assert!(!windows_npm_in_wsl(true, Some("/usr/bin/npm")));
        assert!(!windows_npm_in_wsl(true, Some("/mnt/d/nodejs/npm")), "only the c drive counts, as in the reference");
        assert!(!windows_npm_in_wsl(false, Some("/mnt/c/nodejs/npm")));
        assert!(!windows_npm_in_wsl(true, None));
        assert!(WSL_WINDOWS_NPM.starts_with("\nError: Windows npm found in WSL\n\nYou're running Claude Code in WSL"));
        assert!(WSL_WINDOWS_NPM.ends_with("3. Try updating again with 'claude update'\n\n"));
    }

    use super::*;

    #[test]
    fn github_release_rename_failure_preserves_previous_files() {
        use sha2::Digest;
        let root = std::env::temp_dir().join(format!("dario-update-{}", uuid::Uuid::new_v4()));
        let dest = root.join("occupied");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("original"), b"keep").unwrap();
        let mut pending = PendingUpdate::new(&dest).unwrap();
        let staging = pending.path.clone();
        pending.push(b"new", 3).unwrap();
        let checksum = format!("{:x}", sha2::Sha256::digest(b"new"));
        assert!(pending.commit(&dest, 3, &checksum).is_err());
        assert!(!staging.exists());
        assert_eq!(std::fs::read(dest.join("original")).unwrap(), b"keep");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn github_release_binary_replace_verifies_sha256_before_swapping() {
        use sha2::Digest;
        let dir = std::env::temp_dir().join(format!("dario-update-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("dario");
        std::fs::write(&dest, b"old-binary").unwrap();

        let payload = b"new-dario-binary-bytes";
        let good_hash: String = sha2::Sha256::digest(payload).iter().map(|b| format!("{b:02x}")).collect();
        let bad_hash = "0".repeat(64);

        for (size, hash) in [(payload.len() as u64, &bad_hash), (100, &good_hash), (1, &good_hash)] {
            let mut pending = PendingUpdate::new(&dest).unwrap();
            let path = pending.path.clone();
            let result = pending.push(payload, size).and_then(|_| pending.commit(&dest, size, hash));
            assert!(result.is_err());
            assert_eq!(std::fs::read(&dest).unwrap(), b"old-binary");
            assert!(!path.exists());
        }
        let mut pending = PendingUpdate::new(&dest).unwrap();
        let size = payload.len() as u64;
        for chunk in payload.chunks(3) {
            pending.push(chunk, size).unwrap();
        }
        pending.commit(&dest, size, &good_hash).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        assert!(current_release_platform().is_some());
        assert_eq!(
            crate::release_verify::github_asset_url("https://github.com/rrxlb/dario/releases", "2.1.347", "darwin-arm64"),
            "https://github.com/rrxlb/dario/releases/download/v2.1.347/claude-darwin-arm64"
        );
        assert_eq!(
            crate::release_verify::github_asset_url("https://github.com/rrxlb/dario/releases", "2.1.347", "win32-x64"),
            "https://github.com/rrxlb/dario/releases/download/v2.1.347/claude-win32-x64.exe"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_mismatch_names_the_running_installation() {
        let local = config_mismatch_issue(InstallType::NpmLocal, Some("global")).expect("local mismatch");
        assert_eq!(local.issue, "Running from local installation but config install method is 'global'");
        assert_eq!(local.fix, "Consider using native installation: `claude install`");

        let unset = config_mismatch_issue(InstallType::NpmLocal, None).expect("unset method");
        assert_eq!(unset.issue, "Running from local installation but config install method is 'not set'");

        let native = config_mismatch_issue(InstallType::Native, Some("global")).expect("native mismatch");
        assert_eq!(native.issue, "Running native installation but config install method is 'global'");
        assert_eq!(native.fix, "Run `claude install` to update configuration");

        assert!(config_mismatch_issue(InstallType::Native, Some("native")).is_none());
        assert!(config_mismatch_issue(InstallType::NpmLocal, Some("local")).is_none());
        assert!(config_mismatch_issue(InstallType::PackageManager, Some("global")).is_none());
    }

    #[test]
    fn leftover_local_install_warns_only_from_the_global_npm_install() {
        let warning = leftover_local_issue(InstallType::NpmGlobal, true).expect("leftover local");
        assert_eq!(warning.issue, "Local installation exists but not being used");
        assert_eq!(warning.fix, "Consider using native installation: `claude install`");
        assert!(leftover_local_issue(InstallType::NpmGlobal, false).is_none());
        assert!(leftover_local_issue(InstallType::NpmLocal, true).is_none());
        assert!(leftover_local_issue(InstallType::Native, true).is_none());
    }

    #[test]
    fn local_alias_issue_is_silent_when_path_or_alias_reaches_it() {
        assert!(local_alias_issue(true, None, false).is_none());
        assert!(local_alias_issue(false, Some("~/.claude/local/claude"), true).is_none());
    }

    #[test]
    fn local_alias_issue_names_the_alias_fix() {
        let missing = local_alias_issue(false, None, false).expect("missing alias");
        assert_eq!(missing.issue, "Local installation not accessible");
        assert_eq!(missing.fix, "Create alias: alias claude=\"~/.claude/local/claude\"");

        let stale = local_alias_issue(false, Some("/opt/bin/claude"), false).expect("stale alias");
        assert_eq!(stale.issue, "Local installation not accessible");
        assert_eq!(
            stale.fix,
            "Alias exists but points to invalid target: /opt/bin/claude. Update alias: alias claude=\"~/.claude/local/claude\""
        );
    }

    #[test]
    fn shell_config_paths_put_zsh_first_and_fish_last() {
        let paths = shell_config_paths();
        assert!(paths.first().is_some_and(|path| path.ends_with(".zshrc")));
        assert!(paths.last().is_some_and(|path| path.ends_with("config.fish")));
        assert!(paths.iter().any(|path| path.ends_with(".bashrc")));
    }
}

pub(crate) async fn install(_rest: &[String]) -> i32 {
    if !updates_configured() {
        return 1;
    }
    // This standalone build has no separate installer. In particular, an
    // explicit version or --force must never select an unsigned legacy path.
    err("This build is already a standalone binary. Use the update command for signed upgrades.\n");
    1
}
