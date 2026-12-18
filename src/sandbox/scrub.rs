use std::ffi::OsString;
use std::sync::LazyLock;

use crate::policy_helpers::scrub::{credential, index_var, option_value, proxy_or_git_config, respelled, scrub_requested, CONFIG_VARS};
use crate::policy_helpers::{bundler_credential, registry_credential, secret_name, CREDENTIAL_VARS};

const SESSION_CREDENTIALS: [&str; 3] = ["CLAUDE_CODE_SESSIONS_OAUTH_TOKEN", "CLAUDE_CODE_MARL_SORREL", "CLAUDE_CODE_RUNNER_MODEL_SOCKET"];

const GITHUB_TOKENS: [&str; 4] = ["GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"];

const NOT_SECRETS: [&str; 9] = [
    "CLAUDE_CODE_CLIENT_KEY",
    "CLAUDE_CODE_API_KEY_HELPER_TTL_MS",
    "CLAUDE_CODE_PROXY_AUTH_HELPER_TTL_MS",
    "CLAUDE_CODE_ENABLE_PROXY_AUTH_HELPER",
    "CLAUDE_CODE_AUTH_FAIL_EXIT_MS",
    "CLAUDE_CODE_ENABLE_TOKEN_USAGE_ATTACHMENT",
    "CLAUDE_CODE_IDLE_TOKEN_THRESHOLD",
    "CLAUDE_CODE_RESUME_TOKEN_THRESHOLD",
    "CLAUDE_CODE_ARG_KEY_SHAPE",
];

const PLACEHOLDER: &str = "ssh-placeholder";

const WRITABLE_TOPS: [&str; 7] = ["/home", "/root", "/tmp", "/var", "/opt", "/run", "/mnt"];

const DOTENV: [&str; 8] = [".env", ".env.local", ".env.development", ".env.development.local", ".env.test", ".env.test.local", ".env.production", ".env.production.local"];

const PROJECT_STUBS: [&str; 9] = ["bunfig.toml", "package.json", ".npmrc", ".yarnrc", ".yarnrc.yml", ".gitmodules", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"];

pub(crate) fn enabled() -> bool {
    static ENABLED: LazyLock<bool> = LazyLock::new(|| crate::env_registry::env_tri("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB") == Some(true));
    *ENABLED
}

pub(crate) fn applies() -> bool {
    enabled()
        || (crate::env_registry::env_tri("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB") != Some(false)
            && std::env::var("CLAUDE_CODE_ENTRYPOINT").as_deref() == Ok("local-agent"))
}

pub(crate) fn bwrap_command() -> OsString {
    super::programs::BWRAP.command()
}

fn scrub_sandbox_available() -> bool {
    static AVAILABLE: LazyLock<bool> = LazyLock::new(|| super::programs::BWRAP.configured().is_some());
    *AVAILABLE
}

pub(crate) fn sandbox_forced() -> bool {
    cfg!(target_os = "linux") && enabled() && scrub_sandbox_available()
}

fn missing_bwrap(setting: Option<&str>) -> String {
    match setting {
        Some(path) => format!("sandbox.bwrapPath is set to {path} but it is not an executable file. Fix the path in managed settings, or set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=0 to disable (loses subprocess isolation)."),
        None => "bubblewrap is required for subprocess env scrubbing and isolation. Install with: sudo apt-get install -y bubblewrap, set sandbox.bwrapPath in managed settings, or set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=0 to disable (loses subprocess isolation).".into(),
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Paths {
    pub home: String,
    pub original_cwd: String,
    pub claude_config_dir: Option<String>,
    pub federation_cache_dir: Option<String>,
    pub canonical_claude_dirs: Vec<String>,
    pub runner_file_commands_dir: Option<String>,
    pub workspace: Option<String>,
    pub action_path: Option<String>,
    pub event_path: Option<String>,
    pub path_dirs: Vec<String>,
}

static PATHS: std::sync::OnceLock<Paths> = std::sync::OnceLock::new();

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn dirname(path: &str) -> String {
    match std::path::Path::new(path).parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.display().to_string(),
        _ => ".".into(),
    }
}

fn normalized(entry: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in entry.split('/') {
        match part {
            "" | "." => {}
            ".." if out.last().is_some_and(|last| *last != "..") => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let joined = out.join("/");
    if entry.starts_with('/') { format!("/{joined}") } else if joined.is_empty() { ".".into() } else { joined }
}

impl Paths {
    fn read(cwd: &std::path::Path) -> Paths {
        let home = crate::platform::home_string();
        let original_cwd = cwd.display().to_string();
        let mut canonical_claude_dirs: Vec<String> = Vec::new();
        for spelling in [cwd.to_path_buf(), crate::platform::canonicalize(&cwd).unwrap_or_else(|_| cwd.to_path_buf())] {
            let dir = format!("{}/.claude", spelling.display());
            if !canonical_claude_dirs.contains(&dir) {
                canonical_claude_dirs.push(dir);
            }
        }
        let federation_cache_dir = match var("CLAUDE_CODE_FEDERATION_CACHE_DIR") {
            Some(dir) => Some(std::path::absolute(&dir).map(|path| path.display().to_string()).unwrap_or(dir)),
            None => crate::oauth::anthropic_config_dir().map(|dir| dir.join("credentials").join("federation").display().to_string()),
        };
        Paths {
            home,
            original_cwd,
            claude_config_dir: var("CLAUDE_CONFIG_DIR"),
            federation_cache_dir,
            canonical_claude_dirs,
            runner_file_commands_dir: var("GITHUB_ENV").map(|file| dirname(&file)),
            workspace: var("GITHUB_WORKSPACE"),
            action_path: var("GITHUB_ACTION_PATH"),
            event_path: var("GITHUB_EVENT_PATH"),
            path_dirs: std::env::var("PATH")
                .unwrap_or_default()
                .split(':')
                .filter(|entry| !entry.is_empty())
                .map(normalized)
                .filter(|entry| WRITABLE_TOPS.iter().any(|top| entry.starts_with(&format!("{top}/"))))
                .collect(),
        }
    }

    fn separate_workspace(&self) -> Option<&str> {
        let workspace = self.workspace.as_deref()?;
        (std::path::absolute(workspace).ok() != std::path::absolute(&self.original_cwd).ok()).then_some(workspace)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Lists {
    pub allow_write: Vec<String>,
    pub deny_read: Vec<String>,
    pub deny_write: Vec<String>,
}

pub(crate) fn lists() -> Lists {
    let cwd = std::env::current_dir().unwrap_or_default();
    lists_for(PATHS.get().cloned().unwrap_or_else(|| Paths::read(&cwd)), crate::env_registry::env_bool("CLAUDE_CODE_EVAL_CONFINED"))
}

fn lists_for(paths: Paths, eval_confined: bool) -> Lists {
    let o = &paths.home;
    let s = &paths.original_cwd;
    let mut deny_write: Vec<String> = [
        ".bash_profile", ".bashrc", ".bash_aliases", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout", ".dario", ".claude", ".claude.json",
    ]
    .iter()
    .map(|name| format!("{o}/{name}"))
    .collect();
    deny_write.extend(paths.claude_config_dir.clone());
    deny_write.extend([format!("{o}/.gitconfig"), format!("{o}/.config/git"), format!("{o}/.bunfig.toml"), format!("{s}/bunfig.toml"), format!("{s}/package.json")]);
    deny_write.extend(DOTENV.iter().map(|name| format!("{s}/{name}")));
    deny_write.extend([
        format!("{o}/.npmrc"),
        format!("{s}/.npmrc"),
        format!("{o}/.yarnrc"),
        format!("{o}/.yarnrc.yml"),
        format!("{s}/.yarnrc"),
        format!("{s}/.yarnrc.yml"),
        format!("{o}/.config/pip"),
        format!("{o}/.pip"),
        format!("{s}/package-lock.json"),
        format!("{s}/yarn.lock"),
        format!("{s}/pnpm-lock.yaml"),
        format!("{s}/node_modules/.bin"),
        format!("{s}/.git/modules"),
        format!("{s}/scripts"),
        format!("{s}/.claude"),
    ]);
    deny_write.extend(paths.canonical_claude_dirs.iter().cloned());
    deny_write.extend([format!("{s}/.github"), format!("{o}/.local/bin"), format!("{o}/runners"), format!("{o}/actions-runner"), "/tmp/inline-comments-buffer.jsonl".into()]);
    deny_write.extend(paths.path_dirs.iter().cloned());
    deny_write.extend(paths.runner_file_commands_dir.clone());
    deny_write.extend(paths.action_path.clone());
    if let Some(action) = paths.action_path.as_deref() {
        if let Some(at) = action.find("/_actions/") {
            deny_write.push(action[..at + 9].to_string());
        }
    }
    deny_write.extend(paths.event_path.clone());
    deny_write.extend([
        format!("{o}/.config/gh"),
        format!("{o}/.config/glab-cli"),
        format!("{o}/.netrc"),
        format!("{o}/.ssh"),
        format!("{s}/.git/hooks"),
        format!("{s}/.git/config"),
        format!("{s}/.git/config.lock"),
        format!("{s}/.git/config.worktree"),
        format!("{s}/.git/config.worktree.lock"),
        format!("{s}/.git/commondir"),
        format!("{s}/.git/worktrees"),
        format!("{s}/.gitmodules"),
        format!("{s}/.git/info/exclude"),
        format!("{s}/.git/glab-cli"),
    ]);
    if let Some(c) = paths.separate_workspace() {
        for name in [".git/hooks", ".git/config", ".git/config.lock", ".git/config.worktree", ".git/config.worktree.lock", ".git/commondir", ".git/worktrees", ".git/modules", ".git/info/exclude", ".git/glab-cli", ".gitmodules", ".github", ".claude"] {
            deny_write.push(format!("{c}/{name}"));
        }
    }
    let mut deny_read: Vec<String> = ["/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock", "/run/buildkit/buildkitd.sock", "/run/dbus", "/run/user"].iter().map(|path| path.to_string()).collect();
    deny_read.extend(paths.federation_cache_dir.clone());
    Lists { allow_write: if eval_confined { Vec::new() } else { WRITABLE_TOPS.iter().map(|top| top.to_string()).collect() }, deny_read, deny_write }
}

pub(crate) fn start(cwd: &std::path::Path) -> Result<(), String> {
    if !cfg!(target_os = "linux") || !enabled() {
        return Ok(());
    }
    let paths = PATHS.get_or_init(|| Paths::read(cwd)).clone();
    start_with(&paths, super::programs::BWRAP.setting().as_deref())
}

fn start_with(paths: &Paths, setting: Option<&str>) -> Result<(), String> {
    if super::programs::BWRAP.find(setting).is_none() {
        return Err(missing_bwrap(setting));
    }
    put_stubs(paths);
    Ok(())
}

fn put_stubs(paths: &Paths) {
    use std::fs::{create_dir, create_dir_all, OpenOptions};
    let touch = |path: String| {
        let _ = OpenOptions::new().append(true).create(true).open(path);
    };
    let e = &paths.home;
    let o = &paths.original_cwd;
    // Even an empty .bash_profile shadows .bash_login and .profile.
    let mut files: Vec<String> = [".gitconfig", ".bashrc", ".bash_aliases", ".profile", ".zshrc", ".bunfig.toml", ".netrc", ".npmrc", ".yarnrc", ".yarnrc.yml"].iter().map(|name| format!("{e}/{name}")).collect();
    files.extend([".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "package.json", ".gitmodules", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"].iter().map(|name| format!("{o}/{name}")));
    files.push("/tmp/inline-comments-buffer.jsonl".into());
    files.extend(DOTENV.iter().map(|name| format!("{o}/{name}")));
    for file in files {
        let _ = create_dir_all(dirname(&file));
        touch(file);
    }
    let mut dirs: Vec<String> = [".config/gh", ".config/glab-cli", ".config/git", ".config/pip", ".pip"].iter().map(|name| format!("{e}/{name}")).collect();
    dirs.extend([".claude/commands", ".claude/agents", "node_modules/.bin"].iter().map(|name| format!("{o}/{name}")));
    dirs.extend(paths.runner_file_commands_dir.clone());
    dirs.extend(paths.path_dirs.iter().cloned());
    for dir in dirs {
        let _ = create_dir_all(dir);
    }
    // `.git/commondir` holds `.` so git reads the folder as its own.
    let commondir = |git: &str| {
        use std::io::Write;
        if let Ok(mut file) = OpenOptions::new().write(true).create_new(true).open(format!("{git}/.git/commondir")) {
            let _ = file.write_all(b".");
        }
    };
    if let Some(c) = paths.separate_workspace() {
        for name in [".git/hooks", ".git/glab-cli", ".git/modules", ".git/worktrees", ".git/info"] {
            let _ = create_dir(format!("{c}/{name}"));
        }
        let _ = create_dir_all(format!("{c}/.github"));
        for name in [".git/config", ".git/config.worktree", ".git/info/exclude", ".gitmodules"] {
            touch(format!("{c}/{name}"));
        }
        commondir(c);
    }
    for name in [".git/info", ".git/modules", ".git/worktrees", ".git/glab-cli"] {
        let _ = create_dir(format!("{o}/{name}"));
    }
    touch(format!("{o}/.git/config.worktree"));
    commondir(o);
    let listed: Vec<String> = PROJECT_STUBS.iter().chain(DOTENV.iter()).map(|name| format!("/{name}")).collect();
    if let Ok(mut exclude) = OpenOptions::new().append(true).create(true).open(format!("{o}/.git/info/exclude")) {
        use std::io::Write;
        let _ = exclude.write_all(format!("\n# claude-code scrub-mode stubs\n{}\n", listed.join("\n")).as_bytes());
    }
}

fn script_caps() -> Option<&'static [(String, f64)]> {
    static CAPS: LazyLock<Option<Vec<(String, f64)>>> = LazyLock::new(|| parse_script_caps(&std::env::var("CLAUDE_CODE_SCRIPT_CAPS").ok()?));
    CAPS.as_deref()
}

fn parse_script_caps(text: &str) -> Option<Vec<(String, f64)>> {
    if text.is_empty() {
        return None;
    }
    let caps: Vec<(String, f64)> = match serde_json::from_str::<serde_json::Value>(text).ok()? {
        serde_json::Value::Object(map) => map
            .into_iter()
            .filter_map(|(name, cap)| Some((name, cap.as_f64().filter(|cap| cap.is_finite())?)))
            .filter(|(name, _)| !name.trim().is_empty())
            .collect(),
        _ => return None,
    };
    (!caps.is_empty()).then_some(caps)
}

pub(crate) fn count_script_calls(command: &str) -> Result<(), String> {
    static COUNTS: std::sync::Mutex<Vec<(String, u64)>> = std::sync::Mutex::new(Vec::new());
    if !enabled() {
        return Ok(());
    }
    let Some(caps) = script_caps() else { return Ok(()) };
    let mut counts = COUNTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    count_against(caps, &mut counts, command)
}

fn count_against(caps: &[(String, f64)], counts: &mut Vec<(String, u64)>, command: &str) -> Result<(), String> {
    let text = match crate::bash_ast::analyze::analyze(command) {
        crate::bash_ast::analyze::Outcome::Simple(simple) => simple.commands.iter().map(|cmd| cmd.text.as_str()).collect::<Vec<_>>().join("\n"),
        crate::bash_ast::analyze::Outcome::Complex(_) => command.to_string(),
    };
    for (name, cap) in caps {
        let calls = text.matches(name.as_str()).count() as u64;
        if calls == 0 {
            continue;
        }
        let total = match counts.iter_mut().find(|(counted, _)| counted == name) {
            Some(slot) => {
                slot.1 += calls;
                slot.1
            }
            None => {
                counts.push((name.clone(), calls));
                calls
            }
        };
        if total as f64 > *cap {
            let cap = if cap.fract() == 0.0 { format!("{}", *cap as i64) } else { cap.to_string() };
            return Err(format!(
                "Script call limit exceeded: {name} has been called {total} times (cap: {cap}). This limit prevents data exfiltration via repeated write operations in untrusted-input workflows."
            ));
        }
    }
    Ok(())
}

fn key(name: &str) -> String {
    name.to_uppercase().replace('-', "_")
}

fn listed(name: &str, config_files: bool) -> bool {
    let key = key(name);
    let bare = key.strip_prefix("INPUT_").unwrap_or(&key);
    CREDENTIAL_VARS.contains(&bare) || SESSION_CREDENTIALS.contains(&bare) || (config_files && CONFIG_VARS.contains(&bare))
}

fn secret_named(name: &str) -> bool {
    static SKIP_AUTH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^CLAUDE_CODE_SKIP_[A-Z0-9_]+_AUTH$").expect("skip pattern"));
    let upper = name.to_uppercase();
    !proxy_or_git_config(name)
        && secret_name(name)
        && !GITHUB_TOKENS.contains(&upper.as_str())
        && !(NOT_SECRETS.contains(&upper.as_str()) || SKIP_AUTH.is_match(&upper))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Remove(String),
    Set(String, String),
}

pub(crate) fn changes(env: &[(String, String)]) -> Vec<Change> {
    let config_files = scrub_requested();
    let socket = env.iter().any(|(name, _)| name == "ANTHROPIC_UNIX_SOCKET");
    let mut out = Vec::new();
    for (name, value) in env {
        if socket && matches!(name.as_str(), "CLAUDE_CODE_OAUTH_TOKEN" | "ANTHROPIC_API_KEY") && value == PLACEHOLDER {
            continue;
        }
        if listed(name, config_files) || bundler_credential(name) || registry_credential(name) || (config_files && secret_named(name)) {
            out.push(Change::Remove(name.clone()));
            continue;
        }
        if proxy_or_git_config(name) || index_var(name) {
            continue;
        }
        match option_value(name, value) {
            None if credential(value) => out.push(Change::Remove(name.clone())),
            None => {}
            Some(kept) if kept == *value => {}
            Some(kept) if kept.is_empty() => out.push(Change::Remove(name.clone())),
            Some(kept) => out.push(Change::Set(name.clone(), kept)),
        }
    }
    for (name, value) in respelled(env) {
        if index_var(&name) && !out.iter().any(|change| matches!(change, Change::Remove(removed) if *removed == name)) {
            out.push(Change::Set(name, value));
        }
    }
    out
}

pub(crate) fn process_changes() -> Vec<Change> {
    if !applies() {
        return Vec::new();
    }
    let env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    changes(&env)
}

pub(crate) fn apply(command: &mut tokio::process::Command) {
    for change in process_changes() {
        match change {
            Change::Remove(name) => {
                command.env_remove(OsString::from(name));
            }
            Change::Set(name, value) => {
                command.env(name, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
    }

    #[test]
    fn credentials_leave_and_ordinary_values_stay() {
        let changes = changes(&env(&[
            ("ANTHROPIC_API_KEY", "sk-ant-api03-abc"),
            ("INPUT_AWS_SECRET_ACCESS_KEY", "x"),
            ("CLAUDE_CODE_SESSIONS_OAUTH_TOKEN", "y"),
            ("HOME", "/home/me"),
            ("HTTPS_PROXY", "http://user:pass@proxy:8080"),
        ]));
        assert!(changes.contains(&Change::Remove("ANTHROPIC_API_KEY".into())));
        assert!(changes.contains(&Change::Remove("INPUT_AWS_SECRET_ACCESS_KEY".into())));
        assert!(changes.contains(&Change::Remove("CLAUDE_CODE_SESSIONS_OAUTH_TOKEN".into())));
        assert!(!changes.iter().any(|change| matches!(change, Change::Remove(name) | Change::Set(name, _) if name == "HOME" || name == "HTTPS_PROXY")));
    }

    #[test]
    fn a_hosts_placeholder_beside_its_socket_stays() {
        let kept = changes(&env(&[("ANTHROPIC_API_KEY", PLACEHOLDER), ("ANTHROPIC_UNIX_SOCKET", "/run/a.sock")]));
        assert!(kept.is_empty());
        let removed = changes(&env(&[("ANTHROPIC_API_KEY", PLACEHOLDER)]));
        assert_eq!(removed, vec![Change::Remove("ANTHROPIC_API_KEY".into())]);
    }

    #[test]
    fn index_urls_lose_only_their_credentials() {
        let changes = changes(&env(&[("PIP_INDEX_URL", "https://user:secret@pypi.example.com/simple")]));
        assert_eq!(changes, vec![Change::Set("PIP_INDEX_URL".into(), "https://pypi.example.com/simple".into())]);
    }

    fn runner_paths(root: &std::path::Path) -> Paths {
        let at = |name: &str| root.join(name).display().to_string();
        Paths {
            home: at("home"),
            original_cwd: at("work"),
            claude_config_dir: None,
            federation_cache_dir: Some(at("home/.claude/credentials/federation")),
            canonical_claude_dirs: vec![at("work/.claude")],
            runner_file_commands_dir: Some(at("runner/file_commands")),
            workspace: Some(at("ws")),
            action_path: Some(format!("{}/_actions/acme/act/v1", at("runner/_work"))),
            event_path: None,
            path_dirs: vec!["/opt/tool/bin".into()],
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_scrub_sandbox_keeps_config_runner_state_and_a_separate_workspace_read_only() {
        let root = std::path::PathBuf::from("/r");
        let lists = lists_for(runner_paths(&root), false);
        assert_eq!(lists.allow_write, ["/home", "/root", "/tmp", "/var", "/opt", "/run", "/mnt"]);
        for path in ["/r/home/.bashrc", "/r/home/.gitconfig", "/r/work/package.json", "/r/work/.env.local", "/r/work/.git/hooks", "/r/home/.ssh", "/opt/tool/bin", "/r/runner/file_commands", "/r/runner/_work/_actions", "/r/ws/.git/config", "/r/ws/.claude"] {
            assert!(lists.deny_write.iter().any(|deny| deny == path), "{path}: {:?}", lists.deny_write);
        }
        assert_eq!(lists.deny_read, ["/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock", "/run/buildkit/buildkitd.sock", "/run/dbus", "/run/user", "/r/home/.claude/credentials/federation"]);
        assert!(lists_for(runner_paths(&root), true).allow_write.is_empty(), "an eval-confined session writes nowhere new");
        let same = lists_for(Paths { workspace: Some("/r/work".into()), ..runner_paths(&root) }, false);
        assert_eq!(same.deny_write.iter().filter(|deny| *deny == "/r/work/.git/modules").count(), 1);
    }

    #[test]
    fn a_scrubbed_session_without_bubblewrap_refuses_to_start_with_the_reference_words() {
        let root = std::env::temp_dir().join(format!("scrub-bwrap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("work")).unwrap();
        let paths = Paths { workspace: None, action_path: None, path_dirs: Vec::new(), runner_file_commands_dir: None, ..runner_paths(&root) };
        let plain = root.join("bwrap");
        #[cfg(unix)]
        std::fs::write(&plain, "").unwrap();
        #[cfg(windows)]
        std::fs::create_dir(&plain).unwrap();
        let plain = plain.display().to_string();
        let refused = start_with(&paths, Some(&plain)).unwrap_err();
        assert_eq!(refused, format!("sandbox.bwrapPath is set to {plain} but it is not an executable file. Fix the path in managed settings, or set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=0 to disable (loses subprocess isolation)."));
        assert!(!root.join("home/.gitconfig").exists(), "a refused start puts nothing down");
        assert_eq!(missing_bwrap(None), "bubblewrap is required for subprocess env scrubbing and isolation. Install with: sudo apt-get install -y bubblewrap, set sandbox.bwrapPath in managed settings, or set CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=0 to disable (loses subprocess isolation).");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(start_with(&paths, Some(&plain)), Ok(()));
            assert!(root.join("home/.gitconfig").is_file());
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_stand_ins_are_put_down_and_kept_out_of_git() {
        let root = std::env::temp_dir().join(format!("scrub-stubs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("work/.git")).unwrap();
        std::fs::write(root.join("home/.bashrc"), "keep me\n").unwrap();
        std::fs::write(root.join("home/.profile"), "export LOGIN=1\n").unwrap();
        let paths = Paths { workspace: None, action_path: None, path_dirs: Vec::new(), ..runner_paths(&root) };
        put_stubs(&paths);
        assert!(!root.join("home/.bash_profile").exists());
        assert!(!root.join("home/.bash_login").exists());
        assert_eq!(std::fs::read_to_string(root.join("home/.profile")).unwrap(), "export LOGIN=1\n");
        assert!(lists_for(paths.clone(), false).deny_write.contains(&format!("{}/.bash_profile", root.join("home").display())));
        assert_eq!(std::fs::read_to_string(root.join("home/.bashrc")).unwrap(), "keep me\n", "an existing file is only opened");
        for file in ["home/.gitconfig", "home/.netrc", "work/package.json", "work/.env.production.local", "work/.git/config.worktree"] {
            assert!(root.join(file).is_file(), "{file}");
        }
        for dir in ["home/.config/gh", "home/.pip", "work/.claude/commands", "work/node_modules/.bin", "work/.git/info", "work/.git/worktrees", "runner/file_commands"] {
            assert!(root.join(dir).is_dir(), "{dir}");
        }
        assert_eq!(std::fs::read_to_string(root.join("work/.git/commondir")).unwrap(), ".");
        let exclude = std::fs::read_to_string(root.join("work/.git/info/exclude")).unwrap();
        assert!(exclude.starts_with("\n# claude-code scrub-mode stubs\n/bunfig.toml\n/package.json\n"), "{exclude}");
        assert!(exclude.ends_with("/.env.production.local\n"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn script_caps_count_calls_across_commands_and_refuse_the_one_past_the_cap() {
        assert_eq!(parse_script_caps(""), None);
        assert_eq!(parse_script_caps("[1]"), None);
        assert_eq!(parse_script_caps("not json"), None);
        assert_eq!(parse_script_caps(r#"{" ": 1, "x": "2", "y": null}"#), None);
        let caps = parse_script_caps(r#"{"post-comment.sh": 2, "blank": "no", "upload": 1.5}"#).unwrap();
        assert_eq!(caps, vec![("post-comment.sh".to_string(), 2.0), ("upload".to_string(), 1.5)]);
        let mut counts = Vec::new();
        assert_eq!(count_against(&caps, &mut counts, "./post-comment.sh hi"), Ok(()));
        assert_eq!(count_against(&caps, &mut counts, "echo unrelated"), Ok(()));
        assert_eq!(count_against(&caps, &mut counts, "./post-comment.sh again"), Ok(()));
        assert_eq!(
            count_against(&caps, &mut counts, "./post-comment.sh third"),
            Err("Script call limit exceeded: post-comment.sh has been called 3 times (cap: 2). This limit prevents data exfiltration via repeated write operations in untrusted-input workflows.".to_string())
        );
        let mut counts = Vec::new();
        assert_eq!(
            count_against(&caps, &mut counts, "upload a && upload b"),
            Err("Script call limit exceeded: upload has been called 2 times (cap: 1.5). This limit prevents data exfiltration via repeated write operations in untrusted-input workflows.".to_string())
        );
    }
}
