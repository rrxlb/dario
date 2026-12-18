use crate::util::string_enum;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::config::{self, VERSION};

pub(crate) const FORK_RELEASES: &str = "https://github.com/rrxlb/dario/releases";
pub(crate) const CONFIGURED_RELEASES: Option<&str> = option_env!("CLAUDE_RUST_RELEASES_URL");

pub(crate) fn configured_releases_base() -> Option<String> {
    configured_releases_base_from(CONFIGURED_RELEASES)
}

// Source builds stay local. Only an explicit build-time selection of this
// fork can enable the updater. Runtime settings cannot opt a build in.
fn configured_releases_base_from(raw: Option<&str>) -> Option<String> {
    raw.map(|url| url.trim().trim_end_matches('/'))
        .filter(|url| *url == FORK_RELEASES)
        .map(str::to_owned)
}

pub(crate) fn github_repo_from_releases_base(base: &str) -> Option<&str> {
    let trimmed = base.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("https://github.com/")?;
    let repo = rest.strip_suffix("/releases")?;
    let (owner, name) = repo.split_once('/')?;
    (!owner.is_empty() && !name.is_empty() && !name.contains('/')).then_some(repo)
}

pub(crate) fn parse_github_redirect_tag(location: &str) -> Option<String> {
    let (_, tail) = location.split_once("/releases/tag/")?;
    let raw = tail.split(['?', '#']).next()?.trim();
    let version = raw.strip_prefix('v').unwrap_or(raw);
    well_formed(version).then(|| version.to_string())
}
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(10);
const CHECK_INTERVAL: Duration = Duration::from_secs(30 * 60);
const VERSION_ATTEMPTS: u32 = 3;
const VERSION_TIMEOUT: Duration = Duration::from_secs(30);
const MANIFEST_TIMEOUT: Duration = Duration::from_secs(10);
const AXIOS_USER_AGENT: &str = "axios/1.15.2";
const ACCEPT: &str = "application/json, text/plain, */*";
const ACCEPT_ENCODING: &str = "gzip, compress, deflate, br";

pub fn disabled_reason() -> Option<&'static str> {
    if crate::env_registry::env_bool("DISABLE_UPDATES") {
        return Some("DISABLE_UPDATES");
    }
    if crate::env_registry::env_bool("DISABLE_AUTOUPDATER") {
        return Some("DISABLE_AUTOUPDATER");
    }
    if config::essential_traffic_only() {
        return Some("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC");
    }
    let global = config::read_global_root();
    let protected = global.get("installMethod").and_then(|v| v.as_str()) == Some("native")
        && global.get("autoUpdatesProtectedForNative").and_then(|v| v.as_bool()) == Some(true);
    if global.get("autoUpdates").and_then(|v| v.as_bool()) == Some(false) && !protected {
        return Some("config");
    }
    None
}

pub(crate) fn client(timeout: Duration) -> Option<reqwest::Client> {
    crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .timeout(timeout)
        .build()
        .ok()
}

pub(crate) fn get(client: &reqwest::Client, url: &str) -> reqwest::RequestBuilder {
    client
        .get(url)
        .header("accept", ACCEPT)
        .header("user-agent", AXIOS_USER_AGENT)
        .header("accept-encoding", ACCEPT_ENCODING)
        .header("connection", "close")
}

pub(crate) struct Version {
    core: [u64; 3],
    pre: Vec<String>,
}

impl Version {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix('=').unwrap_or(text).trim_start();
        let text = text.strip_prefix('v').unwrap_or(text);
        let (main, build) = match text.split_once('+') {
            Some((main, build)) => (main, Some(build)),
            None => (text, None),
        };
        let (core, pre) = match main.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (main, None),
        };
        let identifier = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        let mut numbers = [0u64; 3];
        let mut parts = core.split('.');
        for slot in &mut numbers {
            let part = parts.next()?;
            if !numeric(part) || (part.len() > 1 && part.starts_with('0')) {
                return None;
            }
            *slot = part.parse().ok().filter(|value| *value <= 9_007_199_254_740_991)?;
        }
        if parts.next().is_some() {
            return None;
        }
        let pre: Vec<String> = match pre {
            Some(pre) => pre.split('.').map(str::to_string).collect(),
            None => Vec::new(),
        };
        if pre.iter().any(|part| !identifier(part) || (numeric(part) && part.len() > 1 && part.starts_with('0'))) {
            return None;
        }
        if build.is_some_and(|build| !build.split('.').all(identifier)) {
            return None;
        }
        Some(Version { core: numbers, pre })
    }

    pub(crate) fn order(&self, other: &Version) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        self.core.cmp(&other.core).then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (left, right) in self.pre.iter().zip(&other.pre) {
                    let ordering = match (left.parse::<u64>(), right.parse::<u64>()) {
                        (Ok(left), Ok(right)) => left.cmp(&right),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => left.cmp(right),
                    };
                    if ordering != Ordering::Equal {
                        return ordering;
                    }
                }
                self.pre.len().cmp(&other.pre.len())
            }
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [major, minor, patch] = self.core;
        write!(f, "{major}.{minor}.{patch}")?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

pub(crate) fn order(a: &str, b: &str) -> std::cmp::Ordering {
    match (Version::parse(a), Version::parse(b)) {
        (Some(a), Some(b)) => a.order(&b),
        _ => std::cmp::Ordering::Equal,
    }
}

pub(crate) fn well_formed(version: &str) -> bool {
    static FORM: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$").expect("valid regex"));
    FORM.is_match(version) && Version::parse(version).is_some()
}

pub(crate) async fn channel_version(channel: &str) -> Result<String, String> {
    static LITERAL: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"^v?\d+\.\d+\.\d+(-\S+)?$").expect("valid regex"));
    if LITERAL.is_match(channel) {
        let version = channel.strip_prefix('v').unwrap_or(channel);
        if version.starts_with("99.99.") {
            return Err(format!(
                "TelemetrySafeError: Version {version} is not available for installation. Use 'stable' or 'latest'."
            ));
        }
        return Ok(version.to_string());
    }
    match channel {
        "stable" | "latest" => version_pointer(channel).await,
        "rc" => Err(format!("TelemetrySafeError: Invalid channel: {channel}. Use 'stable' or 'latest'")),
        _ => Err(format!("TelemetrySafeError: Invalid channel: {channel}. Use 'latest' or 'stable'")),
    }
}

pub(crate) fn installable_target(target: &str) -> bool {
    static LITERAL: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"^v?\d+\.\d+\.\d+(-\S+)?$").expect("valid regex"));
    matches!(target, "stable" | "latest") || LITERAL.is_match(target)
}

pub(crate) async fn resolve_target(target: &str) -> Result<String, String> {
    channel_version(target).await.map_err(|error| error.trim_start_matches("TelemetrySafeError: ").to_string())
}

async fn github_latest_version(base: &str, repo: &str) -> Result<String, String> {
    let latest_url = format!("{base}/latest");
    let no_redirect = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .timeout(VERSION_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| format!("TelemetrySafeError: Failed to build HTTP client: {error}"))?;
    if let Ok(response) = no_redirect
        .get(&latest_url)
        .header("user-agent", format!("dario-code/{VERSION}"))
        .send()
        .await
    {
        if response.status().is_redirection() {
            if let Some(loc) = response.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) {
                if let Some(version) = parse_github_redirect_tag(loc) {
                    return Ok(version);
                }
            }
        }
    }
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let Some(client) = client(VERSION_TIMEOUT) else {
        return Err(format!("TelemetrySafeError: Failed to fetch version from {api_url}: client unavailable"));
    };
    let response = client
        .get(&api_url)
        .header("accept", "application/vnd.github+json")
        .header("user-agent", format!("dario-code/{VERSION}"))
        .send()
        .await
        .map_err(|error| format!("TelemetrySafeError: Failed to fetch version from {api_url}: {}", request_message(&error, &api_url)))?;
    if !response.status().is_success() {
        return Err(format!(
            "TelemetrySafeError: Failed to fetch version from {api_url}: Request failed with status code {}",
            response.status().as_u16()
        ));
    }
    let doc: serde_json::Value = response
        .json()
        .await
        .map_err(|error| format!("TelemetrySafeError: Failed to parse GitHub release metadata: {error}"))?;
    let raw = doc.get("tag_name").and_then(serde_json::Value::as_str).unwrap_or("").trim();
    let version = raw.strip_prefix('v').unwrap_or(raw);
    if !well_formed(version) {
        return Err(format!(
            "TelemetrySafeError: GitHub latest release tag did not contain a valid version (got {} bytes)",
            raw.encode_utf16().count()
        ));
    }
    Ok(version.to_string())
}

async fn version_pointer(channel: &str) -> Result<String, String> {
    let base = crate::release_verify::releases_base()?;
    if let Some(repo) = github_repo_from_releases_base(&base) {
        return github_latest_version(&base, repo).await;
    }
    let url = format!("{base}/{channel}");
    let failed = |attempts: u32, message: &str| {
        format!("TelemetrySafeError: Failed to fetch version from {url} after {attempts} attempt(s): {message}")
    };
    let Some(client) = client(VERSION_TIMEOUT) else {
        return Err(failed(1, "client unavailable"));
    };
    let mut attempt = 0;
    let body = loop {
        attempt += 1;
        let error = match get(&client, &url).send().await {
            Ok(response) if response.status().is_success() => match response.text().await {
                Ok(body) => break body,
                Err(error) => request_message(&error, &url),
            },
            Ok(response) => format!("Request failed with status code {}", response.status().as_u16()),
            Err(error) => request_message(&error, &url),
        };
        if attempt >= VERSION_ATTEMPTS {
            return Err(failed(attempt, &error));
        }
        let base = 500u64 * 3u64.pow(attempt - 1);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let jitter = 0.75 + f64::from(nanos % 1000) / 2000.0;
        tokio::time::sleep(Duration::from_millis((base as f64 * jitter) as u64)).await;
    };
    let version = body.trim();
    if !well_formed(version) {
        return Err(format!(
            "TelemetrySafeError: Version pointer for {channel} did not return a version (got {} bytes)",
            version.encode_utf16().count()
        ));
    }
    Ok(version.to_string())
}

pub(crate) fn request_message(error: &reqwest::Error, url: &str) -> String {
    use std::net::ToSocketAddrs;
    if error.is_timeout() {
        return format!("timeout of {}ms exceeded", VERSION_TIMEOUT.as_millis());
    }
    if error.is_connect() {
        let proxied = ["HTTPS_PROXY", "https_proxy"]
            .iter()
            .any(|name| std::env::var(name).is_ok_and(|value| !value.is_empty()));
        if let Some(host) = reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_string)) {
            if !proxied && (host.as_str(), 443).to_socket_addrs().is_err() {
                return format!("getaddrinfo ENOTFOUND {host}");
            }
        }
    }
    crate::design_login::request_error(error, url)
}

pub(crate) fn executable(path: &std::path::Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() > 0 && (cfg!(windows) || crate::platform::mode(&meta) & 0o100 != 0))
}

fn install_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).or_else(crate::platform::home_dir)
}

fn data_home() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).or_else(|| install_home().map(|home| home.join(".local").join("share")))
}

pub(crate) const LAUNCHER: &str = if cfg!(windows) { "claude.exe" } else { "claude" };

fn install_paths() -> Option<(PathBuf, PathBuf)> {
    Some((data_home()?.join("claude").join("versions"), install_home()?.join(".local").join("bin").join(LAUNCHER)))
}

fn installed(version: &str) -> bool {
    install_paths().is_some_and(|(versions, launcher)| executable(&versions.join(version)) && executable(&launcher))
}

fn newer(a: &str, b: &str) -> bool {
    order(a, b) == std::cmp::Ordering::Greater
}

pub const INSTALLED_NOTICE: &str = "✔ Update installed · Restart to update";

pub const APPLIED_NOTICE: &str = "✔ Update installed · /restart to apply";

static INSTALLED_TEXT: LazyLock<&'static str> = LazyLock::new(|| {
    if crate::tools::bridge_child() {
        APPLIED_NOTICE
    } else {
        INSTALLED_NOTICE
    }
});

string_enum! {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum InstallPath {
        NpmGlobal = "npm-global",
        NpmLocal = "npm-local",
        Native = "native",
    }
}

string_enum! {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum UpdateStatus {
        Success = "success",
        #[allow(dead_code)]
        NoPermissions = "no_permissions",
        InstallFailed = "install_failed",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(dead_code)]
pub(crate) enum FailureHint {
    WindowsRunningExeLock,
    NativeBinaryMissing,
}

impl FailureHint {
    pub(crate) fn message(self) -> &'static str {
        match self {
            FailureHint::WindowsRunningExeLock => "claude.exe in use (close other Claude Code sessions, including VS Code)",
            FailureHint::NativeBinaryMissing => "native binary for this platform was not downloaded (will retry)",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AutoUpdaterResult {
    pub(crate) path: Option<InstallPath>,
    pub(crate) version: Option<String>,
    pub(crate) status: UpdateStatus,
    pub(crate) failure_hint: Option<FailureHint>,
    pub(crate) manager: Option<&'static str>,
}

static RESULT: LazyLock<Mutex<Option<AutoUpdaterResult>>> = LazyLock::new(|| Mutex::new(None));
static NPM_REPAIR_NOTICE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn set_result(result: AutoUpdaterResult) {
    if let Ok(mut held) = RESULT.lock() {
        *held = Some(result);
    }
}

fn result() -> Option<AutoUpdaterResult> {
    RESULT.lock().ok().and_then(|held| held.clone())
}

// A running session can outlive a global npm reinstall. The fallback
// launcher also runs the platform package directly when the stub remains.
fn skipped_npm_install(exe: &std::path::Path) -> Option<String> {
    let dir = exe.parent()?;
    let (scope, name) = if dir.ends_with("bin") && exe.ends_with("claude.exe") {
        let wrapper = dir.parent()?;
        (wrapper.parent()?, wrapper.file_name()?.to_str()?)
    } else {
        let platform = crate::release_verify::platform_key();
        if !exe.ends_with(crate::release_verify::binary_name(&platform)) {
            return None;
        }
        (dir.parent()?, dir.file_name()?.to_str()?.strip_suffix(&format!("-{platform}"))?)
    };
    if !scope.parent()?.ends_with("node_modules") {
        return None;
    }
    let package = format!("{}/{name}", scope.file_name()?.to_str()?);
    static SCOPED: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$").expect("scoped package name")
    });
    if !SCOPED.is_match(&package) {
        return None;
    }
    let stub = scope.join(name).join("bin/claude.exe");
    let meta = std::fs::symlink_metadata(&stub).ok()?;
    if !meta.is_file() || meta.len() >= 4096 {
        return None;
    }
    let expected = include_str!("../scripts/release/npm/main/bin/claude.exe").replace("__PACKAGE__", &package);
    if std::fs::read(&stub).ok()? != expected.as_bytes() {
        return None;
    }
    // A missing optional dependency leaves the same stub after a successful
    // postinstall. Allowing scripts won't fix that case.
    let platform = crate::release_verify::platform_key();
    let native = scope.join(format!("{name}-{platform}")).join(crate::release_verify::binary_name(&platform));
    native.is_file().then_some(package)
}

pub(crate) fn npm_repair(exe: &std::path::Path, automatic: bool) -> Option<String> {
    let package = skipped_npm_install(exe)?;
    let command = format!("npm i -g {package} --allow-scripts={package}");
    Some(if automatic {
        format!("✘ Auto-update failed: claude won't start until repaired\nIf your organization permits, run this in another terminal:\n  {command}")
    } else {
        format!("npm skipped the install script, so claude won't start until you reinstall.\nClose all Claude Code sessions. If your organization permits the script, run:\n  {command}\nTo fix future updates too, or to install without npm, see:\n  https://code.claude.com/docs/en/troubleshoot-install#fix-an-npm-12-install")
    })
}

fn manual_update_command() -> &'static str {
    if crate::cmd_update::local_install_exists() {
        "cd ~/.claude/local && npm update @anthropic-ai/claude-code"
    } else {
        "npm i -g @anthropic-ai/claude-code"
    }
}

fn failure_notice_with(result: &AutoUpdaterResult, manual: &str) -> String {
    if result.status == UpdateStatus::NoPermissions {
        return "✘ Auto-update failed: no write permission to npm prefix · Run claude doctor".to_string();
    }
    match result.path {
        Some(InstallPath::NpmGlobal) | Some(InstallPath::NpmLocal) => match result.failure_hint {
            Some(hint) => format!("✘ Auto-update failed: {} · Run claude doctor", hint.message()),
            None => format!("✘ Auto-update failed · Try claude doctor or {manual}"),
        },
        Some(InstallPath::Native) | None => "✘ Auto-update failed · Run claude doctor".to_string(),
    }
}

fn failure_notice(result: &AutoUpdaterResult) -> String {
    failure_notice_with(result, manual_update_command())
}

fn success_notice(result: &AutoUpdaterResult) -> String {
    match result.manager {
        Some(manager) => format!("✓ Update installed via {manager} · restart to apply"),
        None => (*INSTALLED_TEXT).to_string(),
    }
}

#[derive(Clone, Default)]
struct ManagerFooter {
    manager: Option<&'static str>,
    cask: Option<String>,
    latest: Option<String>,
    updating: bool,
    failed: bool,
}

static MANAGER_FOOTER: LazyLock<Mutex<ManagerFooter>> = LazyLock::new(|| Mutex::new(ManagerFooter::default()));

fn update_footer(change: impl FnOnce(&mut ManagerFooter)) {
    if let Ok(mut footer) = MANAGER_FOOTER.lock() {
        change(&mut footer);
    }
}

pub(crate) fn manual_command(manager: &str, cask: Option<&str>) -> String {
    match manager {
        "homebrew" => format!("brew upgrade {}", cask.unwrap_or("claude-code")),
        "winget" => "winget upgrade Anthropic.ClaudeCode".to_string(),
        "mise" => "mise upgrade claude".to_string(),
        "apk" => "apk upgrade claude-code".to_string(),
        _ => "your package manager update command".to_string(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FooterTone {
    Dim,
    Warning,
}

fn footer_text(footer: &ManagerFooter) -> Option<(String, FooterTone)> {
    let manager = footer.manager?;
    if footer.updating {
        return Some((format!("Updating via {manager}…"), FooterTone::Dim));
    }
    if footer.latest.is_none() && !footer.failed {
        return None;
    }
    let failed = if footer.failed { " (auto-update failed)" } else { "" };
    Some((format!("Update available · run {}{failed}", manual_command(manager, footer.cask.as_deref())), FooterTone::Warning))
}

pub fn package_manager_notice() -> Option<(String, FooterTone)> {
    if result().is_some_and(|result| result.status == UpdateStatus::Success) {
        return None;
    }
    let footer = MANAGER_FOOTER.lock().ok()?.clone();
    footer_text(&footer)
}

pub fn installed_notice() -> String {
    match result() {
        Some(result) if result.status == UpdateStatus::Success && result.version.is_some() => success_notice(&result),
        _ => (*INSTALLED_TEXT).to_string(),
    }
}

pub fn failed_notice() -> String {
    if let Some(repair) = NPM_REPAIR_NOTICE.get() {
        return repair.clone();
    }
    match result() {
        Some(result) if result.status != UpdateStatus::Success => failure_notice(&result),
        _ => "✘ Auto-update failed · Run claude doctor".to_string(),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    Current,
    Installed(String),
    NotAttempted,
    Failed,
}

pub async fn check() -> Check {
    let Ok(latest) = channel_version("latest").await else {
        return Check::Failed;
    };
    release_verdict(&latest, install_paths().is_some(), installed(&latest))
}

fn release_verdict(latest: &str, paths: bool, installed_now: bool) -> Check {
    if !newer(latest, VERSION) {
        return Check::Current;
    }
    if paths && installed_now {
        Check::Installed(latest.to_string())
    } else {
        Check::NotAttempted
    }
}

pub fn spawn(started: Instant, failed: Arc<AtomicBool>, installed: Arc<AtomicBool>) {
    // Never poll Anthropic's release server or invoke Anthropic's Homebrew /
    // Winget packages unless this build was compiled with its own release URL.
    if configured_releases_base().is_none() {
        return;
    }
    if config::essential_traffic_only() {
        return;
    }
    tokio::spawn(async move {
        let (installation, manager) = tokio::task::spawn_blocking(crate::cmd_update::running_installation)
            .await
            .unwrap_or(("native", None));
        if let Some(manager) = manager {
            spawn_package_manager(manager, installed);
            return;
        }
        if disabled_reason().is_some() {
            return;
        }
        let path = match installation {
            "npm-global" => InstallPath::NpmGlobal,
            "npm-local" => InstallPath::NpmLocal,
            _ => InstallPath::Native,
        };
        let first = (started + FIRST_CHECK_AFTER).saturating_duration_since(Instant::now());
        tokio::time::sleep(first).await;
        loop {
            if let Some(repair) = std::env::current_exe().ok().and_then(|exe| npm_repair(&exe, true)) {
                let _ = NPM_REPAIR_NOTICE.set(repair);
                failed.store(true, Ordering::Relaxed);
                return;
            }
            match check().await {
                Check::Failed => {
                    record_result(path, UpdateStatus::InstallFailed, None);
                    set_result(AutoUpdaterResult {
                        path: Some(path),
                        version: None,
                        status: UpdateStatus::InstallFailed,
                        failure_hint: None,
                        manager: None,
                    });
                    failed.store(true, Ordering::Relaxed);
                }
                Check::Installed(version) => {
                    record_result(path, UpdateStatus::Success, Some(&version));
                    set_result(AutoUpdaterResult {
                        path: Some(path),
                        version: Some(version),
                        status: UpdateStatus::Success,
                        failure_hint: None,
                        manager: None,
                    });
                    installed.store(true, Ordering::Relaxed);
                    return;
                }
                Check::NotAttempted | Check::Current => {}
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    });
}

pub(crate) fn last_result_path() -> PathBuf {
    config::config_dir().join(".last-update-result.json")
}

pub(crate) fn record_result(path: InstallPath, status: UpdateStatus, version_to: Option<&str>) {
    let record = serde_json::json!({
        "timestamp": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        "path": path.as_str(),
        "outcome": if status == UpdateStatus::Success { "success" } else { "failed" },
        "status": status.as_str(),
        "version_from": VERSION,
        "version_to": version_to,
        "error_code": serde_json::Value::Null,
    });
    let target = last_result_path();
    let Some(dir) = target.parent() else { return };
    let temp = dir.join(format!(".last-update-result.json.{}.tmp", std::process::id()));
    let written = std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&temp, record.to_string()))
        .and_then(|()| std::fs::rename(&temp, &target));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

pub const PACKAGE_MANAGER_AUTO_UPDATE: &str = "CLAUDE_CODE_PACKAGE_MANAGER_AUTO_UPDATE";

const PACKAGE_MANAGER_TIMEOUT: Duration = Duration::from_secs(300);

const PACKAGE_MANAGER_RETRY: Duration = Duration::from_secs(30 * 60);

pub fn package_manager_env(manager: &str) -> Vec<(&'static str, &'static str)> {
    match manager {
        "homebrew" => vec![("HOMEBREW_NO_AUTO_UPDATE", "")],
        _ => Vec::new(),
    }
}

pub fn package_manager_command(manager: &str, cask: Option<&str>) -> Option<(String, Vec<String>)> {
    match manager {
        "homebrew" => Some((
            "brew".to_string(),
            vec!["upgrade".to_string(), "--cask".to_string(), cask.unwrap_or("claude-code").to_string()],
        )),
        "winget" => {
            let program = std::env::var("LOCALAPPDATA")
                .ok()
                .filter(|dir| !dir.is_empty())
                .map(|dir| {
                    PathBuf::from(dir)
                        .join("Microsoft")
                        .join("WindowsApps")
                        .join("winget.exe")
                        .display()
                        .to_string()
                })
                .unwrap_or_else(|| "winget".to_string());
            Some((
                program,
                vec![
                    "upgrade".to_string(),
                    "--id".to_string(),
                    "Anthropic.ClaudeCode".to_string(),
                    "--exact".to_string(),
                    "--silent".to_string(),
                    "--disable-interactivity".to_string(),
                ],
            ))
        }
        _ => None,
    }
}

fn event(name: &str, properties: &str) {
    crate::skills::debug_log_line(&format!("{name} {properties}"));
}

enum PackageManagerCheck {
    Current,
    Available(String),
    Installed(String),
    Failed(String),
}

async fn package_manager_check(manager: &'static str) -> PackageManagerCheck {
    let exe = std::env::current_exe().map(|path| path.to_string_lossy().into_owned()).unwrap_or_default();
    let cask = (manager == "homebrew").then(|| crate::cmd_update::homebrew_cask(&exe)).flatten();
    update_footer(|footer| {
        footer.manager = Some(manager);
        footer.cask = cask.clone();
    });
    let channel = if manager == "homebrew" {
        if cask.as_deref() == Some("claude-code@latest") { "latest".to_string() } else { "stable".to_string() }
    } else {
        crate::cmd_update::saved_channel()
    };
    let target = match manager {
        "homebrew" => crate::cmd_update::homebrew_version(cask.as_deref().unwrap_or("claude-code"), &channel).await,
        _ => channel_version(&channel).await.ok(),
    };
    let Some(target) = target else {
        return PackageManagerCheck::Current;
    };
    let mut capped = false;
    let target = match crate::cmd_update::max_version() {
        Some(ceiling) if newer(&target, &ceiling) => {
            if !newer(&ceiling, VERSION) {
                return PackageManagerCheck::Current;
            }
            capped = true;
            ceiling
        }
        _ => target,
    };
    if !newer(&target, VERSION) || crate::cmd_update::policy_refusal(&target).is_some() {
        return PackageManagerCheck::Current;
    }
    if capped {
        return PackageManagerCheck::Available(target);
    }
    let Some((program, args)) = package_manager_command(manager, cask.as_deref()) else {
        return PackageManagerCheck::Available(target);
    };
    if !crate::cmd_update::env_truthy(PACKAGE_MANAGER_AUTO_UPDATE) {
        return PackageManagerCheck::Available(target);
    }
    let (homebrew, winget) = (manager == "homebrew", manager == "winget");
    let properties = format!("{{\"pm_homebrew\":{homebrew},\"pm_winget\":{winget}}}");
    update_footer(|footer| {
        footer.latest = Some(target.clone());
        footer.updating = true;
    });
    event("tengu_pkg_manager_auto_updater_start", &properties);
    let started = Instant::now();
    let env = package_manager_env(manager);
    let cwd = dirs::home_dir();
    let program_name = program.clone();
    let run = tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::cmd_update::run_command(&program, &args, cwd.as_deref(), &env, PACKAGE_MANAGER_TIMEOUT)
    })
    .await
    .ok()
    .flatten();
    let latency = started.elapsed().as_millis();
    update_footer(|footer| footer.updating = false);
    match run {
        Some(run) if run.code == 0 => {
            event("tengu_pkg_manager_auto_updater_success", &format!("{properties},\"latency_ms\":{latency}"));
            PackageManagerCheck::Installed(target)
        }
        Some(run) => {
            let detail = if run.stderr.is_empty() { run.stdout } else { run.stderr };
            event(
                "tengu_pkg_manager_auto_updater_fail",
                &format!("{properties},\"latency_ms\":{latency},\"exit_code\":{}", run.code),
            );
            PackageManagerCheck::Failed(format!("PackageManagerAutoUpdater: {program_name} exited {}: {detail}", run.code))
        }
        None => {
            event(
                "tengu_pkg_manager_auto_updater_fail",
                &format!("{properties},\"latency_ms\":{latency},\"exit_code\":null"),
            );
            PackageManagerCheck::Failed(format!("PackageManagerAutoUpdater: {program_name} did not finish within five minutes"))
        }
    }
}

fn spawn_package_manager(manager: &'static str, installed: Arc<AtomicBool>) {
    tokio::spawn(async move {
        let mut failed_at: Option<Instant> = None;
        loop {
            let due = failed_at.is_none_or(|at| at.elapsed() >= PACKAGE_MANAGER_RETRY);
            if due && result().is_none_or(|result| result.status != UpdateStatus::Success) {
                update_footer(|footer| footer.failed = false);
                match package_manager_check(manager).await {
                    PackageManagerCheck::Installed(version) => {
                        set_result(AutoUpdaterResult {
                            path: None,
                            version: Some(version),
                            status: UpdateStatus::Success,
                            failure_hint: None,
                            manager: Some(manager),
                        });
                        installed.store(true, Ordering::Relaxed);
                        return;
                    }
                    PackageManagerCheck::Failed(message) => {
                        crate::skills::debug_log_line(&message);
                        failed_at = Some(Instant::now());
                        update_footer(|footer| footer.failed = true);
                        set_result(AutoUpdaterResult {
                            path: None,
                            version: None,
                            status: UpdateStatus::InstallFailed,
                            failure_hint: None,
                            manager: Some(manager),
                        });
                    }
                    PackageManagerCheck::Available(version) => {
                        update_footer(|footer| footer.latest = Some(version.clone()));
                        crate::skills::debug_log_line(&format!("PackageManagerAutoUpdater: Update available {VERSION} -> {version}"));
                    }
                    PackageManagerCheck::Current => update_footer(|footer| footer.latest = None),
                }
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    });
}

pub(crate) fn last_attempt() -> String {
    let record = std::fs::read_to_string(last_result_path())
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
    let text = |key: &str| record.as_ref()?.get(key)?.as_str().map(str::to_string);
    let nullable = |key: &str| match record.as_ref().and_then(|record| record.get(key)) {
        Some(serde_json::Value::Null) => Some(None),
        Some(serde_json::Value::String(value)) => Some(Some(value.clone())),
        _ => None,
    };
    let shown = |value: &str| value.chars().filter(|c| *c != '`' && !c.is_control()).collect::<String>();
    let (Some(timestamp), Some(path), Some(outcome), Some(status), Some(_), Some(version_to), Some(_)) = (
        text("timestamp"),
        text("path"),
        text("outcome"),
        text("status"),
        text("version_from"),
        nullable("version_to"),
        nullable("error_code"),
    ) else {
        return "none recorded".to_string();
    };
    if !matches!(path.as_str(), "npm-global" | "npm-local" | "native") {
        return "none recorded".to_string();
    }
    let day = shown(&timestamp.chars().take(10).collect::<String>());
    match (outcome.as_str(), version_to) {
        ("success", Some(version)) => format!("success \u{2192} {} ({day})", shown(&version)),
        ("success", None) => format!("success ({day})"),
        ("failed", _) => format!("failed ({}) \u{2014} {day}", shown(&status)),
        _ => "none recorded".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recorded(path: Option<InstallPath>, status: UpdateStatus, failure_hint: Option<FailureHint>, manager: Option<&'static str>) -> AutoUpdaterResult {
        AutoUpdaterResult { path, version: None, status, failure_hint, manager }
    }

    #[test]
    fn recorded_paths_and_statuses_use_the_reference_words() {
        assert_eq!(InstallPath::NpmGlobal.as_str(), "npm-global");
        assert_eq!(InstallPath::NpmLocal.as_str(), "npm-local");
        assert_eq!(InstallPath::Native.as_str(), "native");
        assert_eq!(UpdateStatus::Success.as_str(), "success");
        assert_eq!(UpdateStatus::NoPermissions.as_str(), "no_permissions");
        assert_eq!(UpdateStatus::InstallFailed.as_str(), "install_failed");
    }

    #[test]
    fn a_newer_release_only_reads_installed_when_it_is_on_disk() {
        assert_eq!(release_verdict("2.1.400", true, false), Check::NotAttempted);
        assert_eq!(release_verdict("2.1.400", true, true), Check::Installed("2.1.400".into()));
        assert_eq!(release_verdict(VERSION, true, true), Check::Current);
        assert_eq!(release_verdict("2.1.400", false, false), Check::NotAttempted);
    }

    #[test]
    fn package_manager_command_is_homebrew_or_winget() {
        assert_eq!(
            package_manager_command("homebrew", None),
            Some(("brew".to_string(), vec!["upgrade".to_string(), "--cask".to_string(), "claude-code".to_string()]))
        );
        assert_eq!(
            package_manager_command("homebrew", Some("claude-code@latest")),
            Some((
                "brew".to_string(),
                vec!["upgrade".to_string(), "--cask".to_string(), "claude-code@latest".to_string()]
            ))
        );
        let (program, args) = package_manager_command("winget", None).expect("winget command");
        assert!(program == "winget" || program.ends_with("Microsoft\\WindowsApps\\winget.exe"));
        assert_eq!(
            args,
            vec!["upgrade", "--id", "Anthropic.ClaudeCode", "--exact", "--silent", "--disable-interactivity"]
        );
        assert!(package_manager_command("mise", None).is_none());
        assert!(package_manager_command("pacman", None).is_none());
    }

    #[test]
    fn package_manager_env_only_quiets_homebrew() {
        assert_eq!(package_manager_env("homebrew"), vec![("HOMEBREW_NO_AUTO_UPDATE", "")]);
        assert!(package_manager_env("winget").is_empty());
        assert!(package_manager_env("apk").is_empty());
        assert_eq!(PACKAGE_MANAGER_AUTO_UPDATE, "CLAUDE_CODE_PACKAGE_MANAGER_AUTO_UPDATE");
        assert_eq!(PACKAGE_MANAGER_TIMEOUT, Duration::from_secs(300));
    }

    #[test]
    fn default_build_has_no_release_url_and_only_the_fork_can_opt_in() {
        assert_eq!(configured_releases_base_from(None), None);
        assert_eq!(configured_releases_base_from(Some("   ")), None);
        assert_eq!(configured_releases_base_from(Some("https://releases.example.com/claude/")), None);
        assert_eq!(configured_releases_base_from(Some("https://github.com/other/dario/releases")), None);
        assert_eq!(configured_releases_base_from(Some("https://github.com/rrxlb/dario/releases/")), Some(FORK_RELEASES.into()));
        assert_eq!(github_repo_from_releases_base(FORK_RELEASES), Some("rrxlb/dario"));
        assert_eq!(github_repo_from_releases_base("https://releases.example.com/claude"), None);
        assert_eq!(
            parse_github_redirect_tag("https://github.com/rrxlb/dario/releases/tag/v2.1.346"),
            Some("2.1.346".to_string())
        );
        assert_eq!(parse_github_redirect_tag("/rrxlb/dario/releases/tag/2.1.350-rc.1?x=1"), Some("2.1.350-rc.1".to_string()));
        assert_eq!(parse_github_redirect_tag("https://github.com/rrxlb/dario/releases"), None);
    }

    #[test]
    fn no_permission_result_names_the_npm_prefix() {
        for path in [InstallPath::NpmGlobal, InstallPath::NpmLocal] {
            let notice = failure_notice_with(&recorded(Some(path), UpdateStatus::NoPermissions, None, None), "ignored");
            assert_eq!(notice, "✘ Auto-update failed: no write permission to npm prefix · Run claude doctor");
        }
    }

    #[test]
    fn native_failure_points_at_doctor_only() {
        let notice = failure_notice_with(&recorded(Some(InstallPath::Native), UpdateStatus::InstallFailed, None, None), "ignored");
        assert_eq!(notice, "✘ Auto-update failed · Run claude doctor");
    }

    #[test]
    fn npm_can_select_the_current_wrapper_on_node_18_and_20() {
        let manifest: serde_json::Value = serde_json::from_str(include_str!("../scripts/release/npm/main/package.json")).unwrap();
        let engines = manifest["engines"]["node"].as_str().unwrap();
        for node in ["18.0.0", "20.19.0", "22.0.0"] {
            assert!(crate::plugin_market::npm_lock_plan::satisfies(node, engines), "{node} excluded by {engines}");
        }
    }

    #[test]
    fn npm_repair_requires_the_stamped_stub_and_an_installed_platform_package() {
        let root = std::env::temp_dir().join(format!("npm-repair-{}", uuid::Uuid::new_v4()));
        let scope = root.join("node_modules/@fixture");
        let stub = scope.join("tool/bin/claude.exe");
        let platform = crate::release_verify::platform_key();
        let native = scope.join(format!("tool-{platform}")).join(crate::release_verify::binary_name(&platform));
        std::fs::create_dir_all(stub.parent().unwrap()).unwrap();
        std::fs::create_dir_all(native.parent().unwrap()).unwrap();
        std::fs::write(&stub, include_str!("../scripts/release/npm/main/bin/claude.exe").replace("__PACKAGE__", "@fixture/tool")).unwrap();
        #[cfg(unix)]
        {
            let run = std::process::Command::new("/bin/sh").arg(&stub).env_clear().output().unwrap();
            assert_eq!(run.status.code(), Some(126));
            assert!(run.stdout.is_empty());
            assert!(String::from_utf8(run.stderr).unwrap().contains("npm i -g @fixture/tool --allow-scripts=@fixture/tool"));
        }
        assert_eq!(npm_repair(&stub, false), None);
        std::fs::write(&native, b"native").unwrap();
        let manual = npm_repair(&native, false).unwrap();
        let automatic = npm_repair(&stub, true).unwrap();
        for message in [&manual, &automatic] {
            assert!(message.contains("npm i -g @fixture/tool --allow-scripts=@fixture/tool"));
            assert!(!message.contains("@anthropic-ai"));
        }
        assert!(manual.contains("fix-an-npm-12-install"));
        assert!(automatic.contains("in another terminal"));
        std::fs::write(&stub, b"replacement").unwrap();
        assert_eq!(npm_repair(&native, true), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failure_hints_replace_the_generic_npm_advice() {
        let lock = failure_notice_with(
            &recorded(Some(InstallPath::NpmGlobal), UpdateStatus::InstallFailed, Some(FailureHint::WindowsRunningExeLock), None),
            "ignored",
        );
        assert_eq!(
            lock,
            "✘ Auto-update failed: claude.exe in use (close other Claude Code sessions, including VS Code) · Run claude doctor"
        );
        let missing = failure_notice_with(
            &recorded(Some(InstallPath::NpmGlobal), UpdateStatus::InstallFailed, Some(FailureHint::NativeBinaryMissing), None),
            "ignored",
        );
        assert_eq!(
            missing,
            "✘ Auto-update failed: native binary for this platform was not downloaded (will retry) · Run claude doctor"
        );
    }

    #[test]
    fn generic_npm_failure_names_the_manual_command() {
        let global = failure_notice_with(
            &recorded(Some(InstallPath::NpmGlobal), UpdateStatus::InstallFailed, None, None),
            "npm i -g @anthropic-ai/claude-code",
        );
        assert_eq!(global, "✘ Auto-update failed · Try claude doctor or npm i -g @anthropic-ai/claude-code");
        let local = failure_notice_with(
            &recorded(Some(InstallPath::NpmLocal), UpdateStatus::InstallFailed, None, None),
            "cd ~/.claude/local && npm update @anthropic-ai/claude-code",
        );
        assert_eq!(
            local,
            "✘ Auto-update failed · Try claude doctor or cd ~/.claude/local && npm update @anthropic-ai/claude-code"
        );
    }

    #[test]
    fn package_manager_success_names_the_manager() {
        let notice = success_notice(&recorded(None, UpdateStatus::Success, None, Some("homebrew")));
        assert_eq!(notice, "✓ Update installed via homebrew · restart to apply");
        let native = success_notice(&recorded(Some(InstallPath::Native), UpdateStatus::Success, None, None));
        assert!(native == INSTALLED_NOTICE || native == APPLIED_NOTICE, "{native}");
    }

    #[test]
    fn manual_commands_name_each_manager() {
        assert_eq!(manual_command("homebrew", Some("claude-code@latest")), "brew upgrade claude-code@latest");
        assert_eq!(manual_command("homebrew", None), "brew upgrade claude-code");
        assert_eq!(manual_command("winget", None), "winget upgrade Anthropic.ClaudeCode");
        assert_eq!(manual_command("mise", None), "mise upgrade claude");
        assert_eq!(manual_command("apk", None), "apk upgrade claude-code");
        assert_eq!(manual_command("pacman", None), "your package manager update command");
    }

    #[test]
    fn footer_follows_the_manager_through_an_update() {
        let mut footer = ManagerFooter { manager: Some("homebrew"), cask: Some("claude-code@latest".into()), ..ManagerFooter::default() };
        assert_eq!(footer_text(&footer), None);
        footer.latest = Some("2.1.400".into());
        assert_eq!(
            footer_text(&footer),
            Some(("Update available · run brew upgrade claude-code@latest".to_string(), FooterTone::Warning))
        );
        footer.updating = true;
        assert_eq!(footer_text(&footer), Some(("Updating via homebrew…".to_string(), FooterTone::Dim)));
        footer.updating = false;
        footer.failed = true;
        assert_eq!(
            footer_text(&footer),
            Some(("Update available · run brew upgrade claude-code@latest (auto-update failed)".to_string(), FooterTone::Warning))
        );
        footer.latest = None;
        assert!(footer_text(&footer).is_some(), "a failed attempt keeps the notice until the next check");
        assert_eq!(footer_text(&ManagerFooter::default()), None);
    }
}
