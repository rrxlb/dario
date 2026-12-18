use std::collections::HashSet;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use regex::Regex;
use serde_json::Value;

use super::run::Sandbox;
use super::trust::{entry_kind, EntryKind};
use super::{errno_code, is_missing, Refusal};
use crate::policy_helpers::scrub;
use crate::util::re;

fn platform() -> &'static str {
    crate::terminal_io::platform()
}

fn warn(message: &str) {
    crate::skills::debug_log_at("WARN", message);
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn keep_key(name: &str, value: &str, first_party: bool, response: impl FnOnce(&str) -> Option<bool>) -> bool {
    name != "ANTHROPIC_API_KEY" || !first_party || value.is_empty() || response(value) != Some(false)
}

pub(super) fn inherited_key(name: &str, value: &str) -> bool {
    name != "ANTHROPIC_API_KEY" || keep_key(name, value, crate::tips::provider() == "firstParty", crate::config::key_response)
}

fn env_nonempty(name: &str) -> bool {
    env_value(name).is_some_and(|value| !value.is_empty() && inherited_key(name, &value))
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as i64)
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn dedupe<T: Clone + Eq + std::hash::Hash>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut seen = HashSet::new();
    items.into_iter().filter(|item| seen.insert(item.clone())).collect()
}

fn shell_word(word: &str) -> String {
    if word.is_empty() {
        "''".into()
    } else if word.chars().all(|c| c.is_ascii_alphanumeric() || "_./:=@+,-".contains(c)) {
        word.into()
    } else {
        format!("'{}'", word.replace('\'', "'\"'\"'"))
    }
}

#[cfg(unix)]
fn current_uid() -> Option<u32> {
    // SAFETY: getuid has no preconditions.
    Some(unsafe { libc::getuid() })
}

#[cfg(not(unix))]
fn current_uid() -> Option<u32> {
    None
}

pub(crate) fn sign_in_refusal() -> Option<String> {
    let organization_sign_in = !crate::org_state::live_hybrid_organizations().is_empty();
    let enforced = crate::managed_settings::resolve()
        .is_some_and(|policy| policy.get("enforceAnthropicSignIn") == Some(&Value::Bool(true)));
    if enforced && organization_sign_in {
        return Some("this computer's managed settings require a sign-in to Anthropic (enforceAnthropicSignIn), and this session meets that with an organization sign-in. Each test run of `claude plugin eval` starts with an empty configuration and no sign-in, so it cannot start here. Run the evaluation under a claude.ai login on the Anthropic API, or on a computer without that setting".into());
    }
    if organization_sign_in {
        return Some("this session runs under an organization sign-in (not a claude.ai login), but each test run of `claude plugin eval` starts without that sign-in. A test run would send its requests where your own environment variables send them, for example to the Anthropic API with ANTHROPIC_API_KEY. To run the evaluation, first run `claude auth logout`. Then run `claude auth login` and choose the account or organization that has your Claude subscription".into());
    }
    None
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Preflight {
    pub(crate) ok: bool,
    pub(crate) message: Option<String>,
    pub(crate) warning: Option<String>,
}

impl Preflight {
    fn ok() -> Self {
        Preflight { ok: true, message: None, warning: None }
    }

    fn refused(message: String) -> Self {
        Preflight { ok: false, message: Some(message), warning: None }
    }
}

const EXCHANGE_TIMEOUT: Duration = Duration::from_millis(30_000);

fn transient_exchange_failure(message: &str) -> bool {
    re!(static TRANSIENT = r"(?i)Failed to reach token endpoint|Unable to connect|timed out|TimeoutError|^no answer |ENOTFOUND|EAI_AGAIN|ECONNRESET|ECONNREFUSED|ETIMEDOUT|socket hang up|fetch failed");
    TRANSIENT.is_match(message)
}

fn federation_from_env() -> bool {
    crate::wif::precedence() == Some(crate::wif::Precedence::EnvQuad)
        && !env_nonempty("ANTHROPIC_API_KEY")
        && !env_nonempty("ANTHROPIC_AUTH_TOKEN")
        && !env_nonempty("ANTHROPIC_UNIX_SOCKET")
}

pub(crate) async fn auth_preflight(http: &reqwest::Client) -> Preflight {
    if let Some(message) = sign_in_refusal() {
        return Preflight::refused(message);
    }
    if crate::tips::provider() != "firstParty" || !federation_from_env() {
        return Preflight::ok();
    }
    let federation = crate::wif::federation();
    let agent = crate::wif::user_agent(&crate::wif::session_entrypoint());
    let outcome = match tokio::time::timeout(EXCHANGE_TIMEOUT, federation.token(http, &agent)).await {
        Ok(outcome) => outcome.map_err(|error| (error.status, error.message.clone(), error.status.is_none() && !error.retryable())),
        Err(_) => Err((None, format!("no answer from the token exchange within {}s", EXCHANGE_TIMEOUT.as_secs()), false)),
    };
    exchange_verdict(outcome.map(|_| ()), &crate::wif::status_label())
}

fn exchange_verdict(outcome: Result<(), (Option<u16>, String, bool)>, label: &str) -> Preflight {
    let (status, message, setup) = match outcome {
        Ok(()) => return Preflight::ok(),
        Err(failure) => failure,
    };
    if setup {
        return Preflight::refused(format!("workload identity federation is configured ({label}) but could not be set up: {message}"));
    }
    let shown = format!(
        "workload identity federation could not obtain an access token ({label}){}: {message}",
        status.map(|status| format!(" [HTTP {status}]")).unwrap_or_default()
    );
    let retry = match status {
        Some(status) => status >= 500 || status == 429 || status == 408,
        None => transient_exchange_failure(&message),
    };
    if retry {
        return Preflight { ok: true, message: None, warning: Some(format!("{shown}; continuing \u{2014} if every run fails the same way, that is why")) };
    }
    let rejected = if matches!(status, Some(401 | 403)) {
        " \u{2014} the identity token was rejected: check the federation rule and organization ids, and for a rule spanning several workspaces set ANTHROPIC_WORKSPACE_ID"
    } else {
        ""
    };
    Preflight::refused(format!("{shown}{rejected}"))
}

const EXPIRY_MARGIN_MS: i64 = 300_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Credential {
    OAuth {
        access_token: String,
        scopes: Vec<String>,
        subscription_type: Option<String>,
        rate_limit_tier: Option<String>,
        warning: Option<String>,
    },
    Gateway {
        url: String,
        jwt: String,
        authorization_header_is_credential: bool,
        warning: Option<String>,
    },
    ApiKey {
        api_key: String,
    },
}

impl Credential {
    pub(crate) fn warning(&self) -> Option<&str> {
        match self {
            Credential::OAuth { warning, .. } | Credential::Gateway { warning, .. } => warning.as_deref(),
            Credential::ApiKey { .. } => None,
        }
    }

    pub(crate) fn secret(&self) -> &str {
        match self {
            Credential::OAuth { access_token, .. } => access_token,
            Credential::Gateway { jwt, .. } => jwt,
            Credential::ApiKey { api_key } => api_key,
        }
    }
}

fn custom_header_names() -> Vec<String> {
    env_value("ANTHROPIC_CUSTOM_HEADERS")
        .unwrap_or_default()
        .split('\n')
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim().to_string()))
        .filter(|name| !name.is_empty())
        .collect()
}

fn authorization_in_custom_headers() -> bool {
    custom_header_names().iter().any(|name| name.eq_ignore_ascii_case("authorization"))
}

pub(crate) type Refresh = std::pin::Pin<Box<dyn Future<Output = Option<i64>> + Send>>;

pub(crate) async fn resolve_credential<R, F>(timeout_seconds: u64, rotate: R) -> Option<Credential>
where
    R: FnOnce(i64, i64, Refresh) -> F,
    F: Future<Output = ()>,
{
    let needed_by = || now_ms() + timeout_seconds as i64 * 1000 + EXPIRY_MARGIN_MS;
    if authorization_in_custom_headers() {
        return None;
    }
    let helper = crate::config::merged_setting("apiKeyHelper").is_some_and(|value| value.as_str().is_some_and(|text| !text.is_empty()));
    if crate::tips::provider() != "firstParty"
        || env_nonempty("ANTHROPIC_API_KEY")
        || env_nonempty("ANTHROPIC_AUTH_TOKEN")
        || env_nonempty("ANTHROPIC_UNIX_SOCKET")
        || helper
        || custom_header_names().iter().any(|name| name.eq_ignore_ascii_case("x-api-key"))
        || crate::wif::active(helper).is_some()
    {
        return None;
    }
    if env_value("CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR").is_some_and(|value| !value.trim().is_empty()) {
        return None;
    }
    let mut stored = crate::oauth::load()?;
    let mut warning = None;
    if stored.expires_at.is_some_and(|at| at < needed_by()) {
        if stored.refresh_token.is_some() {
            let refresh: Refresh = Box::pin(async {
                crate::oauth::refresh_stored(true).await;
                crate::oauth::load().and_then(|stored| stored.expires_at)
            });
            rotate(stored.expires_at.unwrap_or_default(), needed_by(), refresh).await;
            stored = crate::oauth::load()?;
        }
        if let Some(at) = stored.expires_at.filter(|at| *at < needed_by()) {
            let minutes = ((at - now_ms()) / 60_000).max(0);
            let text = format!(
                "login token expires in ~{minutes} min, before this run's {timeout_seconds}s timeout; a long run may lose auth part-way (run /login to renew)"
            );
            warn(&format!("[eval] {text}"));
            warning = Some(text);
        }
    }
    Some(Credential::OAuth {
        access_token: stored.access_token,
        scopes: stored.scopes,
        subscription_type: stored.subscription_type,
        rate_limit_tier: stored.rate_limit_tier,
        warning,
    })
}

fn sealed_dir(sandbox: &Sandbox) -> PathBuf {
    sandbox.root.join("sealed")
}

#[cfg(unix)]
pub(crate) fn seal(sandbox: &Sandbox) -> Result<PathBuf, Refusal> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if platform() == "windows" {
        return Err(Refusal::new("directory modes do not restrict access on Windows", "eval kept-sandbox seal unavailable on windows"));
    }
    if current_uid() == Some(0) {
        return Err(Refusal::new("the harness is running as root, which a directory mode does not bind", "eval kept-sandbox seal ineffective for root"));
    }
    let sealed = sealed_dir(sandbox);
    let plain = |error: std::io::Error| Refusal::plain(error.to_string()).with_code(errno_code(&error));
    let mut root_handle: Option<std::fs::File> = None;
    let mut sealed_handle: Option<std::fs::File> = None;
    let result = (|| -> Result<(), Refusal> {
        let root = super::trust::open_dir_nofollow(&sandbox.root).map_err(plain)?;
        let (opened, linked, real) = (
            root.metadata().map_err(plain)?,
            std::fs::symlink_metadata(&sandbox.root).map_err(plain)?,
            crate::platform::canonicalize(&sandbox.root).map_err(plain)?,
        );
        root_handle = Some(root);
        if real != sandbox.root || !linked.is_dir() || linked.ino() != opened.ino() || linked.dev() != opened.dev() {
            return Err(Refusal::plain("the kept directory is not the one the harness created"));
        }
        let home = std::fs::symlink_metadata(&sandbox.home).map_err(plain)?;
        let tmp = std::fs::symlink_metadata(&sandbox.tmp_dir).map_err(plain)?;
        if !home.is_dir() || home.file_type().is_symlink() || !tmp.is_dir() || tmp.file_type().is_symlink() {
            return Err(Refusal::plain("home/ or tmp/ is not a real directory"));
        }
        std::fs::DirBuilder::new().mode(0o700).create(&sealed).map_err(plain)?;
        let sealed_dir = super::trust::open_dir_nofollow(&sealed).map_err(plain)?;
        sealed_handle = Some(sealed_dir);
        std::fs::rename(&sandbox.home, sealed.join("home")).map_err(plain)?;
        std::fs::rename(&sandbox.tmp_dir, sealed.join("tmp")).map_err(plain)?;
        let sealed_dir = sealed_handle.as_ref().expect("opened above");
        let root = root_handle.as_ref().expect("opened above");
        sealed_dir.set_permissions(std::fs::Permissions::from_mode(0o100)).map_err(plain)?;
        root.set_permissions(std::fs::Permissions::from_mode(0o500)).map_err(plain)?;
        let same = |path: &Path, was: &std::fs::Metadata| {
            std::fs::symlink_metadata(path)
                .is_ok_and(|now| now.is_dir() && !now.file_type().is_symlink() && now.ino() == was.ino() && now.dev() == was.dev())
        };
        let root_mode = root.metadata().map(|meta| meta.mode() & 0o777).unwrap_or(0);
        let mut listed: Vec<String> = std::fs::read_dir(&sandbox.root)
            .map(|entries| entries.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        listed.sort();
        let mut expected: Vec<String> = [&sandbox.config_dir, &sandbox.out_dir, &sealed]
            .iter()
            .map(|path| path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default())
            .collect();
        expected.sort();
        let moved = same(&sealed.join("home"), &home) && same(&sealed.join("tmp"), &tmp);
        let reappeared = std::fs::symlink_metadata(&sandbox.home).is_ok() || std::fs::symlink_metadata(&sandbox.tmp_dir).is_ok();
        if root_mode != 0o500 || listed.join("\0") != expected.join("\0") || !moved || reappeared {
            return Err(Refusal::new(
                "the directory modes did not take, the sealed trees are not the ones that were moved, the kept directory holds an unexpected entry, or something reappeared at home/ or tmp/ before the directory locked",
                "eval kept-sandbox seal did not take",
            ));
        }
        sealed_dir.set_permissions(std::fs::Permissions::from_mode(0o000)).map_err(plain)?;
        if sealed_dir.metadata().map(|meta| meta.mode() & 0o777).unwrap_or(1) != 0 {
            return Err(Refusal::new("the sealed directory mode did not take", "eval kept-sandbox seal did not take"));
        }
        Ok(())
    })();
    if result.is_err() {
        if let Some(handle) = &sealed_handle {
            let _ = handle.set_permissions(std::fs::Permissions::from_mode(0o000));
        }
        if let Some(handle) = &root_handle {
            let _ = handle.set_permissions(std::fs::Permissions::from_mode(0o500));
        }
    }
    result.map(|()| sealed)
}

#[cfg(not(unix))]
pub(crate) fn seal(_sandbox: &Sandbox) -> Result<PathBuf, Refusal> {
    Err(Refusal::new("directory modes do not restrict access on Windows", "eval kept-sandbox seal unavailable on windows"))
}

pub(crate) fn sealed_note(sandbox: &Sandbox, sealed: &Path) -> String {
    format!(
        "home/ and tmp/ in it were written by the plugin under test and are sealed in {} (mode 000; the kept directory is read-only) \u{2014} open them with `chmod 700 {} {}` to inspect, and do not run git (or anything that loads configuration from its working directory) anywhere inside the kept directory",
        shell_word(&text(sealed)),
        shell_word(&text(&sandbox.root)),
        shell_word(&text(sealed))
    )
}

pub(crate) const AUTH_SNAPSHOT_PREFIX: &str = "claude-eval-auth-";
const AUTH_SNAPSHOT_STALE: Duration = Duration::from_millis(7_200_000);

pub(crate) fn sweep_auth_snapshots() {
    let tmp = std::env::temp_dir();
    let Ok(listing) = std::fs::read_dir(&tmp) else { return };
    let now = SystemTime::now();
    for entry in listing.flatten() {
        if !entry.file_name().to_string_lossy().starts_with(AUTH_SNAPSHOT_PREFIX) {
            continue;
        }
        let path = tmp.join(entry.file_name());
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        let stale = meta.modified().ok().and_then(|modified| now.duration_since(modified).ok()).is_some_and(|age| age > AUTH_SNAPSHOT_STALE);
        if meta.is_dir() && stale {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

const GIT_MIN: (u32, u32) = (2, 31);
const GIT_PROBE_TIMEOUT: Duration = Duration::from_millis(10_000);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GitVersion {
    Absent,
    Version(u32, u32),
}

static GIT_VERSIONS: LazyLock<Mutex<std::collections::HashMap<String, GitVersion>>> = LazyLock::new(|| Mutex::new(Default::default()));

fn run_with_timeout(program: &str, args: &[&str], env: &std::collections::BTreeMap<String, String>, timeout: Duration) -> (i32, String, bool) {
    let child = crate::platform::command(program)
        .args(args)
        .env_clear()
        .envs(env)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return (127, String::new(), false) };
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut out = String::new();
        if let Some(pipe) = stdout.as_mut() {
            let _ = pipe.read_to_string(&mut out);
        }
        out
    });
    let deadline = Instant::now() + timeout;
    let (code, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.code().unwrap_or(1), false),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break (1, true);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break (1, false),
        }
    };
    (code, reader.join().unwrap_or_default(), timed_out)
}

pub(crate) fn require_git_env_config(env: &std::collections::BTreeMap<String, String>) -> Result<(), Refusal> {
    re!(static VERSION = r"git version (\d+)\.(\d+)");
    let (min_major, min_minor) = GIT_MIN;
    let path = env.get("PATH").cloned().unwrap_or_default();
    let cached = GIT_VERSIONS.lock().unwrap_or_else(|error| error.into_inner()).get(&path).copied();
    let version = match cached {
        Some(version) => version,
        None => {
            let (code, stdout, timed_out) = run_with_timeout("git", &["--version"], env, GIT_PROBE_TIMEOUT);
            if timed_out {
                return Err(Refusal::new(
                    format!("git on this host did not report its version within {} seconds, so claude plugin eval cannot tell whether it is new enough (git {min_major}.{min_minor} or newer) to switch off the repository's git hooks and helper programs for the run. Try again, or install git {min_major}.{min_minor} or newer.", GIT_PROBE_TIMEOUT.as_secs()),
                    "eval: git version probe timed out",
                ));
            }
            let version = match VERSION.captures(&stdout) {
                Some(found) => GitVersion::Version(found[1].parse().unwrap_or(0), found[2].parse().unwrap_or(0)),
                None if code != 0 => GitVersion::Absent,
                None => {
                    return Err(Refusal::new(
                        format!("git on this host did not print a version claude plugin eval can read, so it cannot tell whether git is new enough (git {min_major}.{min_minor} or newer) to switch off the repository's git hooks and helper programs for the run. Run git --version to see what it prints, and install git {min_major}.{min_minor} or newer."),
                        "eval: git version probe unreadable",
                    ))
                }
            };
            GIT_VERSIONS.lock().unwrap_or_else(|error| error.into_inner()).insert(path, version);
            version
        }
    };
    let GitVersion::Version(major, minor) = version else { return Ok(()) };
    if major > min_major || (major == min_major && minor >= min_minor) {
        return Ok(());
    }
    Err(Refusal::new(
        format!("git {major}.{minor} is too old for claude plugin eval: it ignores the environment configuration (GIT_CONFIG_COUNT, added in git {min_major}.{min_minor}) that switches off the repository's git hooks and helper programs for the run. Install git {min_major}.{min_minor} or newer."),
        "eval: git too old for env-scoped config",
    ))
}

pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_millis(5_000);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeKind {
    PathEntry,
    CaBundle,
    CredentialStore,
    Directory,
}

pub(crate) fn probe_timeout_refusal(kind: ProbeKind) -> Refusal {
    let seconds = PROBE_TIMEOUT.as_secs();
    match kind {
        ProbeKind::PathEntry => Refusal::new(
            format!("examining the PATH directories took longer than {seconds}s (a PATH entry on an unreachable mount?), so the Bash sandbox's credential exclusions cannot be computed \u{2014} a Bash-granting evaluation cannot run until PATH is trimmed"),
            "eval shell grant refused: PATH probe timed out",
        ),
        ProbeKind::CaBundle => Refusal::new(
            format!("examining the CA-bundle files named in the environment (SSL_CERT_FILE, CURL_CA_BUNDLE, NODE_EXTRA_CA_CERTS \u{2026}) took longer than {seconds}s (a pointer at an unreachable mount?), so the Bash sandbox's exclusions cannot be computed \u{2014} a Bash-granting evaluation cannot run until that pointer is fixed or unset"),
            "eval shell grant refused: CA-bundle probe timed out",
        ),
        ProbeKind::CredentialStore => Refusal::new(
            format!("examining a credential store or a credentials pointer file (~/.aws, ~/.kube, CLOUDSDK_CONFIG, GNUPGHOME, a kubeconfig \u{2026}) took longer than {seconds}s (a store on an unreachable mount?), so the Bash sandbox's credential exclusions cannot be computed \u{2014} a Bash-granting evaluation cannot run until that store is reachable or its pointer unset"),
            "eval shell grant refused: credential store probe timed out",
        ),
        ProbeKind::Directory => Refusal::new(
            format!("resolving a directory this evaluation names (a plugin, suite or case directory, the home, a shared temp dir, a credential root) took longer than {seconds}s (an unreachable mount?), so the sandbox settings cannot be computed"),
            "eval refused: directory realpath timed out",
        ),
    }
}

pub(crate) fn with_probe_timeout<T: Send + 'static>(kind: ProbeKind, probe: impl FnOnce() -> Result<T, Refusal> + Send + 'static) -> Result<T, Refusal> {
    with_timeout(kind, PROBE_TIMEOUT, probe)
}

fn with_timeout<T: Send + 'static>(kind: ProbeKind, timeout: Duration, probe: impl FnOnce() -> Result<T, Refusal> + Send + 'static) -> Result<T, Refusal> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(probe());
    });
    match rx.recv_timeout(timeout) {
        Ok(outcome) => outcome,
        Err(_) => Err(probe_timeout_refusal(kind)),
    }
}

const STORE_MAX_BYTES: u64 = 1_048_576;

pub(crate) fn pointer_refusal(why: &str) -> Refusal {
    Refusal::new(
        format!("a credentials file in this environment (the AWS config / shared credentials file, the GCP application-default credentials, a kubeconfig, or an Anthropic profile config) could not be followed ({why}), so the Bash sandbox cannot exclude the files it points at \u{2014} a Bash-granting evaluation cannot run here"),
        "eval shell grant refused: credentials pointer file unreadable",
    )
}

pub(crate) const NULL_DEVICE: &str = if cfg!(windows) { "\\\\.\\nul" } else { "/dev/null" };

#[cfg(unix)]
fn is_null_device(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    static NULL_RDEV: LazyLock<Option<u64>> = LazyLock::new(|| std::fs::metadata(NULL_DEVICE).ok().map(|meta| meta.rdev()));
    meta.file_type().is_char_device() && Some(meta.rdev()) == *NULL_RDEV
}

#[cfg(not(unix))]
fn is_null_device(_meta: &std::fs::Metadata) -> bool {
    false
}

pub(crate) fn read_store(path: &Path) -> Result<Option<String>, Refusal> {
    let path = path.to_path_buf();
    with_probe_timeout(ProbeKind::CredentialStore, move || read_store_now(&path))
}

fn read_store_now(path: &Path) -> Result<Option<String>, Refusal> {
    #[cfg(windows)]
    if path.as_os_str() == NULL_DEVICE {
        return Ok(None);
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // On Windows this is libuv's `fs__open` flag set (`FILE_FLAG_BACKUP_SEMANTICS`),
    // so a folder opens and `fstat` names it, as `readFile` does there.
    {
        use crate::platform::OpenOptionsExt;
        options.custom_flags(crate::platform::O_NONBLOCK);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) => {
            let code = errno_code(&error);
            if matches!(code.as_deref(), Some("ENOENT" | "ENOTDIR"))
                && !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
                && resolvable(path)
            {
                return Ok(None);
            }
            if matches!(code.as_deref(), Some("EACCES" | "EPERM")) && foreign_owned(path) {
                return Ok(None);
            }
            return Err(pointer_refusal(code.as_deref().unwrap_or("unreadable")));
        }
    };
    let unreadable = |error: std::io::Error| pointer_refusal(errno_code(&error).as_deref().unwrap_or("unreadable"));
    let meta = file.metadata().map_err(unreadable)?;
    if is_pipe(&meta) {
        return Err(pointer_refusal("it is a pipe, whose content cannot be inspected"));
    }
    if meta.is_dir() || is_null_device(&meta) {
        return Ok(None);
    }
    if !meta.is_file() {
        return Err(pointer_refusal("it is a device, whose content cannot be inspected"));
    }
    if meta.len() > STORE_MAX_BYTES {
        return Err(pointer_refusal(&format!("larger than {STORE_MAX_BYTES} bytes")));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(unreadable)?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(unix)]
fn is_pipe(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_fifo() || meta.file_type().is_socket()
}

#[cfg(not(unix))]
fn is_pipe(_meta: &std::fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn foreign_owned(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).is_ok_and(|meta| Some(meta.uid()) != current_uid())
}

#[cfg(not(unix))]
fn foreign_owned(_path: &Path) -> bool {
    false
}

pub(crate) fn token_path(path: &str) -> Result<String, Refusal> {
    if !crate::platform::is_absolute(path) {
        return Err(pointer_refusal("it names a token file by a relative path"));
    }
    Ok(path.to_string())
}

fn parse_json(text: &str, why: &str) -> Result<Value, Refusal> {
    serde_json::from_str(text).map_err(|_| pointer_refusal(why))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unresolved {
    Absent,
    Unresolvable,
    At(PathBuf),
}

pub(crate) fn real_parent_join(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or(path);
    let real = crate::platform::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    match path.file_name() {
        Some(name) => real.join(name),
        None => real,
    }
}

fn relative_to(base: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(base).map(Path::to_path_buf).unwrap_or_default()
}

fn join_relative(base: PathBuf, relative: &Path) -> PathBuf {
    if relative.as_os_str().is_empty() {
        base
    } else {
        base.join(relative)
    }
}

pub(crate) fn resolve_through_missing(path: &Path) -> Unresolved {
    let mut at = path.to_path_buf();
    while let Some(parent) = at.parent().map(Path::to_path_buf) {
        if parent == at {
            break;
        }
        match std::fs::symlink_metadata(&at) {
            Ok(_) => {}
            Err(error) => {
                if is_missing(&error) || errno_code(&error).as_deref() == Some("ENOTDIR") {
                    at = parent;
                    continue;
                }
                return Unresolved::Unresolvable;
            }
        }
        let rest = relative_to(&at, path);
        return match crate::platform::canonicalize(&at) {
            Err(_) => match std::fs::read_link(&at) {
                Err(_) => Unresolved::Unresolvable,
                Ok(target) => {
                    let base = real_parent_join(&at);
                    let target = super::resolve_lexically(base.parent().unwrap_or(&base), &text(&target));
                    Unresolved::At(join_relative(target, &rest))
                }
            },
            Ok(real) if real == Path::new(NULL_DEVICE) => Unresolved::At(real_parent_join(path)),
            Ok(real) if real == super::resolve_lexically(Path::new("/"), &text(&at)) => Unresolved::Absent,
            Ok(real) => Unresolved::At(join_relative(real, &rest)),
        };
    }
    Unresolved::Absent
}

pub(crate) fn resolvable(path: &Path) -> bool {
    resolve_through_missing(path) != Unresolved::Unresolvable
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkTarget {
    At(PathBuf),
    Absent,
    Unknown,
}

pub(crate) fn link_target(path: &Path) -> LinkTarget {
    match crate::platform::canonicalize(path) {
        Ok(real) => return LinkTarget::At(real),
        Err(error) if is_missing(&error) => match resolve_through_missing(path) {
            Unresolved::Absent => return LinkTarget::Absent,
            Unresolved::At(target) => return LinkTarget::At(target),
            Unresolved::Unresolvable => {}
        },
        Err(_) => {}
    }
    match std::fs::read_link(path) {
        Ok(target) => {
            let base = real_parent_join(path);
            LinkTarget::At(super::resolve_lexically(base.parent().unwrap_or(&base), &text(&target)))
        }
        Err(_) => LinkTarget::Unknown,
    }
}

const STORE_MAX_ENTRIES: usize = 5000;

pub(crate) const STORE_SKIP_NONE: &[&str] = &[];
pub(crate) const STORE_SKIP_CLOUD: &[&str] = &["logs", "cache", ".install", "virtenv", "surface_data", "commands", "cliextensions", "telemetry", "bin"];
pub(crate) const STORE_SKIP_SSH: &[&str] = &["config", "known_hosts", "known_hosts.old", "authorized_keys", "allowed_signers", "environment", "rc"];
pub(crate) const STORE_SKIP_GNUPG: &[&str] = &["gpg.conf", "gpg-agent.conf", "dirmngr.conf", "scdaemon.conf", "common.conf", "gpa.conf", "sshcontrol"];
pub(crate) const STORE_SKIP_DOCKER: &[&str] = &["cli-plugins", "buildx", "desktop", "mutagen", "scan", "run", "features.json", "daemon.json", "desktop-build"];
pub(crate) const STORE_SKIP_DOCKER_ROOT: &[&str] = &["bin", "completions"];
pub(crate) const STORE_SKIP_KUBE: &[&str] = &["discovery", "http", "http-cache"];
const STORE_ENTRY_NAMES: &[&str] = &[
    "config.json", "ca.pem", "cert.pem", "key.pem", "contexts", "trust", "machine", "models", "model-runner", "mcp", "modules", "scout", "cloud",
    "certs.d", "sso", "cli", "credentials", "config", "login", "configurations", "legacy_credentials", "credentials.db", "access_tokens.db",
    "application_default_credentials.json", "cache",
];

pub(crate) fn credential_store_link(path: &Path, label: &str, skipped: &[String], skipped_at_root: &[String]) -> Result<Option<PathBuf>, Refusal> {
    let refused = |why: &str| {
        Refusal::new(
            format!("the {label} credential store on this machine {why}, so the Bash sandbox cannot reliably exclude it \u{2014} a Bash-granting evaluation cannot run here; keep the store's contents in one plain directory (its root may be a link)"),
            "eval shell grant refused: credential store links elsewhere",
        )
    };
    let real = match crate::platform::canonicalize(path) {
        Ok(real) => real,
        Err(error) => {
            let code = errno_code(&error);
            if is_missing(&error) || code.as_deref() == Some("ENOTDIR") {
                return match resolve_through_missing(path) {
                    Unresolved::Absent => Ok(None),
                    Unresolved::At(target) => Ok(Some(target)),
                    Unresolved::Unresolvable => Err(refused("is behind a link whose target is not there")),
                };
            }
            return Err(refused(&format!("could not be resolved ({})", code.as_deref().unwrap_or("unreadable"))));
        }
    };
    if real == Path::new(NULL_DEVICE) {
        return Ok(Some(real_parent_join(path)));
    }
    let mut queue = std::collections::VecDeque::from([real.clone()]);
    let mut seen = 0usize;
    while let Some(dir) = queue.pop_front() {
        let listing = match std::fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(error) => {
                let code = errno_code(&error);
                if code.as_deref() == Some("ENOTDIR") && dir == real {
                    break;
                }
                if code.as_deref() == Some("ENOENT") {
                    continue;
                }
                return Err(refused(&format!("could not be read ({})", code.as_deref().unwrap_or("unreadable"))));
            }
        };
        for entry in listing {
            let Ok(entry) = entry else { return Err(refused("could not be read (unreadable)")) };
            seen += 1;
            if seen > STORE_MAX_ENTRIES {
                return Err(refused("is too large to check for symbolic links"));
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if skipped.contains(&name) || (dir == real && skipped_at_root.contains(&name)) {
                continue;
            }
            let entry_path = dir.join(&name);
            match entry_kind(&entry, EntryKind::Unknown) {
                EntryKind::Symlink => {
                    let first = relative_to(&real, &entry_path).components().next().map(|part| part.as_os_str().to_string_lossy().into_owned()).unwrap_or_default();
                    let at = if STORE_ENTRY_NAMES.contains(&first.as_str()) { format!("its \"{first}\" entry") } else { "an entry this check has no name for".into() };
                    return Err(refused(&format!("holds a symbolic link inside it (at or under {at})")));
                }
                EntryKind::Unknown => match std::fs::symlink_metadata(&entry_path) {
                    Ok(_) => return Err(refused("holds an entry that could not be examined")),
                    Err(error) => {
                        if is_missing(&error) || errno_code(&error).as_deref() == Some("ENOTDIR") {
                            continue;
                        }
                        return Err(refused("holds an entry that could not be examined"));
                    }
                },
                EntryKind::Dir => queue.push_back(entry_path),
                _ => {}
            }
        }
    }
    Ok((real != super::resolve_lexically(Path::new("/"), &text(path))).then_some(real))
}

const PROFILE_MAX_DEPTH: usize = 4;

pub(crate) fn anthropic_profile_files(dir: &Path, profile: Option<&str>) -> Result<Vec<PathBuf>, Refusal> {
    let configs = dir.join("configs");
    let selected = match profile.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => Some(name.to_string()),
        None => read_store(&dir.join("active_config"))?.map(|name| name.trim().to_string()),
    };
    if let Some(name) = selected.filter(|name| !name.is_empty()) {
        if crate::platform::is_absolute(&name) || name.split(['/', '\\']).any(|part| part == "..") {
            return Err(pointer_refusal("the selected Anthropic profile name leaves the configs directory"));
        }
    }
    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let listing = match std::fs::read_dir(configs.join(&relative)) {
            Ok(listing) => listing,
            Err(error) => {
                let code = errno_code(&error);
                if relative.as_os_str().is_empty() && matches!(code.as_deref(), Some("ENOENT" | "ENOTDIR")) {
                    return Ok(Vec::new());
                }
                return Err(Refusal::new(
                    format!("the Anthropic profile configs directory (ANTHROPIC_CONFIG_DIR/configs) could not be read ({}), so the Bash sandbox cannot exclude its credential files \u{2014} a Bash-granting evaluation cannot run here", code.as_deref().unwrap_or("unreadable")),
                    "eval shell grant refused: profile configs directory unreadable",
                ));
            }
        };
        for entry in listing.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let child = relative.join(&name);
            let mut kind = entry_kind(&entry, EntryKind::Unknown);
            if kind == EntryKind::Symlink {
                kind = match std::fs::metadata(configs.join(&child)) {
                    Ok(meta) if meta.is_dir() => EntryKind::Dir,
                    Ok(meta) if meta.is_file() => EntryKind::File,
                    Ok(_) => EntryKind::Other,
                    Err(error) => {
                        let code = errno_code(&error);
                        if matches!(code.as_deref(), Some("ENOENT" | "ENOTDIR")) {
                            EntryKind::Other
                        } else {
                            return Err(pointer_refusal(&format!("a profile configs entry could not be examined ({})", code.as_deref().unwrap_or("unreadable"))));
                        }
                    }
                };
                if kind == EntryKind::Other {
                    continue;
                }
            }
            match kind {
                EntryKind::Dir => {
                    if child.components().count() > PROFILE_MAX_DEPTH {
                        return Err(pointer_refusal("profile configs nest too deeply to enumerate"));
                    }
                    stack.push(child);
                }
                EntryKind::File => {
                    if name.to_lowercase().ends_with(".json") {
                        files.push(child);
                    }
                }
                _ => return Err(pointer_refusal("a profile configs entry is not a regular file")),
            }
        }
    }
    let mut out = Vec::new();
    for file in files {
        let shown = text(&file);
        let stem = &shown[..shown.len() - 5];
        let parsed = match read_store(&configs.join(&file))? {
            Some(raw) => parse_json(&raw, "a profile config is not valid JSON")?,
            None => Value::Object(Default::default()),
        };
        let authentication = profile_authentication(&parsed).ok_or_else(|| pointer_refusal("a profile config has an authentication block this cannot follow"))?;
        match authentication.as_ref().and_then(|auth| auth.get("credentials_path")).and_then(Value::as_str) {
            None => out.push(dir.join("credentials").join(format!("{stem}.json"))),
            Some(path) => out.push(PathBuf::from(token_path(path)?)),
        }
        if let Some(path) = authentication.as_ref().and_then(|auth| auth.get("identity_token")).and_then(|token| token.get("path")).and_then(Value::as_str) {
            out.push(PathBuf::from(token_path(path)?));
        }
    }
    Ok(out)
}

fn profile_authentication(config: &Value) -> Option<Option<serde_json::Map<String, Value>>> {
    const STRINGS: [&str; 7] = ["type", "credentials_path", "federation_rule_id", "service_account_id", "scope", "client_id", "console_url"];
    let object = config.as_object()?;
    let Some(auth) = object.get("authentication") else { return Some(None) };
    let auth = auth.as_object()?;
    for (key, value) in auth {
        if STRINGS.contains(&key.as_str()) {
            value.as_str()?;
        } else if key == "identity_token" {
            let token = value.as_object()?;
            if token.len() != 2 || token.get("source")?.as_str()? != "file" {
                return None;
            }
            token.get("path")?.as_str()?;
        } else {
            return None;
        }
    }
    Some(Some(auth.clone()))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KubeFiles {
    pub(crate) files: Vec<String>,
    pub(crate) exec_files: Vec<String>,
}

pub(crate) fn kubeconfig_files(path: &Path) -> Result<KubeFiles, Refusal> {
    re!(static CREDENTIAL_ARG = r"(?i)token|key|secret|cred|passw|pfx|p12");
    re!(static CERT_ARG = r"(?i)cert");
    re!(static AUTHORITY_ARG = r"(?i)authorit|(?:^|[-_.])ca(?:$|[-_.])");
    re!(static RELATIVE = r"^(?:~|\.\.?)/");
    re!(static FILE_ARG = r"(?i)-(?:file|path|dir)$");
    let Some(raw) = read_store(path)? else { return Ok(KubeFiles::default()) };
    let parsed = crate::agent_import::yaml::parse(&raw).map_err(|_| pointer_refusal("a kubeconfig does not parse"))?;
    if parsed.is_null() {
        return Ok(KubeFiles::default());
    }
    let shape = || pointer_refusal("a kubeconfig does not have the expected shape");
    let root = parsed.as_object().ok_or_else(shape)?;
    let users = match root.get("users") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(users)) => users.clone(),
        Some(_) => return Err(shape()),
    };
    let dir = path.parent().unwrap_or(path);
    let mut out = KubeFiles::default();
    for entry in users {
        let entry = entry.as_object().ok_or_else(shape)?;
        let user = match entry.get("user") {
            None | Some(Value::Null) => continue,
            Some(Value::Object(user)) => user,
            Some(_) => return Err(shape()),
        };
        let nullish_string = |key: &str| -> Result<Option<String>, Refusal> {
            match user.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(text)) => Ok(Some(text.clone())),
                Some(_) => Err(shape()),
            }
        };
        let named = [nullish_string("client-key")?, nullish_string("client-certificate")?, nullish_string("tokenFile")?, nullish_string("token-file")?];
        let exec = match user.get("exec") {
            None | Some(Value::Null) => None,
            Some(Value::Object(exec)) => Some(exec),
            Some(_) => return Err(shape()),
        };
        let provider = match user.get("auth-provider") {
            None | Some(Value::Null) => None,
            Some(Value::Object(provider)) => Some(provider),
            Some(_) => return Err(shape()),
        };
        let args: Vec<Value> = match exec.and_then(|exec| exec.get("args")) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(args)) => args.clone(),
            Some(_) => return Err(shape()),
        };
        let env: Vec<(String, Option<Value>)> = match exec.and_then(|exec| exec.get("env")) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    let item = item.as_object().ok_or_else(shape)?;
                    let name = item.get("name").and_then(Value::as_str).ok_or_else(shape)?;
                    Ok((name.to_string(), item.get("value").cloned()))
                })
                .collect::<Result<_, Refusal>>()?,
            Some(_) => return Err(shape()),
        };
        let config: Vec<(String, Value)> = match provider.and_then(|provider| provider.get("config")) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Object(config)) => config.iter().map(|(key, value)| (key.clone(), value.clone())).collect(),
            Some(_) => return Err(shape()),
        };
        for file in named.into_iter().flatten() {
            if !file.is_empty() {
                out.files.push(text(&super::resolve_lexically(dir, &file)));
            }
        }
        let mut pairs: Vec<(String, Option<Value>)> = Vec::new();
        for (index, arg) in args.iter().enumerate() {
            let Some(arg) = arg.as_str().filter(|arg| arg.starts_with('-')) else { continue };
            match arg.find('=') {
                Some(at) => pairs.push((arg[..at].to_string(), Some(Value::String(arg[at + 1..].to_string())))),
                None => pairs.push((arg.to_string(), args.get(index + 1).cloned())),
            }
        }
        pairs.extend(env);
        pairs.extend(config.into_iter().map(|(key, value)| (key, Some(value))));
        for (name, value) in pairs {
            let Some(Value::String(value)) = value else { continue };
            if !(CREDENTIAL_ARG.is_match(&name) || (CERT_ARG.is_match(&name) && !AUTHORITY_ARG.is_match(&name))) {
                continue;
            }
            if crate::platform::is_absolute(&value) {
                out.exec_files.push(value);
            } else if RELATIVE.is_match(&value) || FILE_ARG.is_match(&name) {
                return Err(pointer_refusal("a kubeconfig exec plugin names a credential file by a relative path"));
            }
        }
    }
    Ok(out)
}

fn glob_pattern(pattern: &str) -> Regex {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        match ch {
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            '[' => match chars[index + 1..].iter().position(|c| *c == ']') {
                None => out.push_str("\\["),
                Some(offset) => {
                    let close = index + 1 + offset;
                    let inner: String = chars[index + 1..close].iter().collect::<String>().replace('\\', "\\\\");
                    match inner.strip_prefix('!') {
                        Some(rest) => out.push_str(&format!("[^{rest}]")),
                        None => out.push_str(&format!("[{inner}]")),
                    }
                    index = close;
                }
            },
            _ => out.push_str(&regex::escape(&ch.to_string())),
        }
        index += 1;
    }
    Regex::new(&format!("^{out}$")).unwrap_or_else(|_| Regex::new("^$").expect("empty regex"))
}

static ACCOUNT_NAME: Mutex<Option<String>> = Mutex::new(None);

fn account_name() -> Result<String, Refusal> {
    if let Some(name) = ACCOUNT_NAME.lock().unwrap_or_else(|error| error.into_inner()).clone() {
        return Ok(name);
    }
    let output = crate::platform::command("id").arg("-un").stdin(std::process::Stdio::null()).output();
    let name = output.ok().filter(|output| output.status.success()).map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string());
    match name.filter(|name| !name.is_empty()) {
        Some(name) => {
            *ACCOUNT_NAME.lock().unwrap_or_else(|error| error.into_inner()) = Some(name.clone());
            Ok(name)
        }
        None => Err(pointer_refusal("the account name for %u could not be determined")),
    }
}

fn host_name() -> String {
    #[cfg(unix)]
    {
        let mut buffer = [0u8; 256];
        // SAFETY: the buffer is writable for its whole length.
        if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } == 0 {
            let end = buffer.iter().position(|byte| *byte == 0).unwrap_or(buffer.len());
            return String::from_utf8_lossy(&buffer[..end]).into_owned();
        }
    }
    env_value("HOSTNAME").unwrap_or_default()
}

fn expand_ssh_tokens(path: &str, home: &str) -> Result<String, Refusal> {
    re!(static ENV_REF = r"\$\{[^}]*\}");
    re!(static OTHER_HOME = r"^~[^/]");
    let host = host_name();
    let chars: Vec<char> = path.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if ch != '%' {
            out.push(ch);
            index += 1;
            continue;
        }
        index += 1;
        match chars.get(index) {
            Some('%') => out.push('%'),
            Some('d') => out.push_str(home),
            Some('u') => out.push_str(&account_name()?),
            Some('i') => out.push_str(&current_uid().map(|uid| uid.to_string()).unwrap_or_default()),
            Some('l') => out.push_str(&host),
            Some('L') => out.push_str(host.split('.').next().unwrap_or("")),
            _ => return Err(pointer_refusal("an ssh configuration or command names a key file with a connection-time %-token")),
        }
        index += 1;
    }
    if ENV_REF.is_match(&out) || OTHER_HOME.is_match(&out) {
        return Err(pointer_refusal("an ssh configuration or command names a key file through ${ENV} or another user's ~"));
    }
    Ok(expand_home(&out, home))
}

fn expand_home(path: &str, home: &str) -> String {
    if path == "~" {
        return home.to_string();
    }
    match path.strip_prefix("~/") {
        Some(rest) => format!("{home}/{rest}"),
        None => path.to_string(),
    }
}

pub(crate) fn ssh_config_files(path: &Path, home: &str, depth: usize, ssh_dir: Option<&Path>) -> Result<Vec<String>, Refusal> {
    re!(static DIRECTIVE = r"(?i)^\s*(identityfile|certificatefile|include|proxycommand)(?:\s*=\s*|\s+)(.+?)\s*$");
    re!(static WORD = r#""([^"]*)"|(\S+)"#);
    let ssh_dir = ssh_dir.map(Path::to_path_buf).unwrap_or_else(|| Path::new(home).join(".ssh"));
    let Some(raw) = read_store(path)? else { return Ok(Vec::new()) };
    if depth > 16 {
        return Err(pointer_refusal("ssh_config Include / ProxyCommand -F chains nest too deeply (a cycle?)"));
    }
    let resolve = |name: &str, base: Option<&Path>| -> Result<String, Refusal> {
        let expanded = expand_ssh_tokens(name, home)?;
        if crate::platform::is_absolute(&expanded) {
            return Ok(expanded);
        }
        match base {
            None => Err(pointer_refusal("an ssh_config names a key file by a relative path (resolved against whatever directory ssh runs in)")),
            Some(base) => Ok(text(&base.join(expanded))),
        }
    };
    let words = |value: &str| -> Vec<String> {
        WORD.captures_iter(value).map(|found| found.get(1).or_else(|| found.get(2)).map_or(String::new(), |m| m.as_str().to_string())).collect()
    };
    let mut out = Vec::new();
    for line in split_lines(&raw) {
        let Some(found) = DIRECTIVE.captures(line) else { continue };
        let keyword = found[1].to_lowercase();
        let value = found[2].to_string();
        if keyword == "proxycommand" {
            if value.trim().to_lowercase() != "none" {
                out.extend(ssh_command_files(&value, home, depth + 1)?);
            }
            continue;
        }
        if keyword != "include" {
            let first = words(&value).into_iter().next().unwrap_or_else(|| value.clone());
            if first.to_lowercase() == "none" {
                continue;
            }
            out.push(resolve(&first, None)?);
            continue;
        }
        for word in words(&value) {
            let target = resolve(&word, Some(&ssh_dir))?;
            if !has_glob(&target) {
                out.extend(ssh_config_files(Path::new(&target), home, depth + 1, Some(&ssh_dir))?);
                continue;
            }
            let target_path = Path::new(&target);
            let dir = target_path.parent().unwrap_or(target_path);
            if has_glob(&text(dir)) {
                return Err(pointer_refusal("an ssh_config Include pattern with a wildcard directory cannot be followed"));
            }
            let base = target_path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
            let pattern = glob_pattern(&base);
            let listing = match std::fs::read_dir(dir) {
                Ok(listing) => listing,
                Err(error) => {
                    let code = errno_code(&error);
                    if matches!(code.as_deref(), Some("ENOENT" | "ENOTDIR")) {
                        continue;
                    }
                    return Err(pointer_refusal(&format!("an ssh_config Include directory could not be read ({})", code.as_deref().unwrap_or("unreadable"))));
                }
            };
            let dotted = base.starts_with('.');
            let names: Vec<String> = listing
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| pattern.is_match(name) && (dotted || !name.starts_with('.')))
                .collect();
            for name in names {
                out.extend(ssh_config_files(&dir.join(name), home, depth + 1, Some(&ssh_dir))?);
            }
        }
    }
    Ok(out)
}

fn has_glob(path: &str) -> bool {
    path.contains(['*', '?', '[', ']'])
}

fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line))
}

const SSH_VALUE_OPTIONS: &str = "BbcDEeFIiJLlmOoPpQRSWw";

fn is_ssh_program(word: &str) -> bool {
    re!(static SSH = r"(?i)(?:^|[\\/])ssh(?:\.exe)?$");
    SSH.is_match(word)
}

fn ssh_position(words: &[String]) -> Option<usize> {
    if words.first().is_some_and(|word| is_ssh_program(word)) {
        return Some(0);
    }
    if let Some(dashes) = words.iter().position(|word| word == "--") {
        if dashes + 1 < words.len() && is_ssh_program(&words[dashes + 1]) {
            return Some(dashes + 1);
        }
    }
    words.iter().rposition(|word| is_ssh_program(word))
}

pub(crate) fn ssh_command_files(command: &str, home: &str, depth: usize) -> Result<Vec<String>, Refusal> {
    re!(static OPTION = r"(?is)^(IdentityFile|CertificateFile|ProxyCommand)(?:\s*=\s*|\s+)(.+)$");
    let words = ssh_words(command, home)?;
    let mut out = Vec::new();
    let mut configs = Vec::new();
    let file = |name: Option<&str>| -> Result<Option<String>, Refusal> {
        let Some(name) = name.filter(|name| !name.is_empty() && name.to_lowercase() != "none" && *name != "/dev/null") else { return Ok(None) };
        let expanded = expand_ssh_tokens(name, home)?;
        if !crate::platform::is_absolute(&expanded) {
            return Err(pointer_refusal("an ssh command names an identity or configuration file by a relative path"));
        }
        Ok(Some(expanded))
    };
    let mut index = match ssh_position(&words) {
        None => 1,
        Some(at) => at + 1,
    };
    while index < words.len() {
        let word = &words[index];
        if word == "--" {
            break;
        }
        if !word.starts_with('-') || word.starts_with("--") {
            index += 1;
            continue;
        }
        let chars: Vec<char> = word.chars().collect();
        for at in 1..chars.len() {
            let option = chars[at];
            if !SSH_VALUE_OPTIONS.contains(option) {
                continue;
            }
            let value: Option<String> = if at + 1 < chars.len() {
                Some(chars[at + 1..].iter().collect())
            } else {
                index += 1;
                words.get(index).cloned()
            };
            match option {
                'i' => out.extend(file(value.as_deref())?),
                'F' => configs.extend(file(value.as_deref())?),
                'o' => match OPTION.captures(value.as_deref().unwrap_or("")) {
                    Some(found) if found[1].eq_ignore_ascii_case("proxycommand") => {
                        if found[2].trim().to_lowercase() != "none" {
                            out.extend(ssh_command_files(&found[2], home, depth + 1)?);
                        }
                    }
                    found => out.extend(file(found.as_ref().map(|found| found.get(2).map_or("", |m| m.as_str())))?),
                },
                _ => {}
            }
            break;
        }
        index += 1;
    }
    for config in configs {
        out.extend(ssh_config_files(Path::new(&config), home, depth + 1, None)?);
    }
    Ok(out)
}

fn ssh_words(command: &str, home: &str) -> Result<Vec<String>, Refusal> {
    re!(static HOME_REF = r"^(?:\$\{HOME\}|\$HOME)");
    let fail = |why: &str| pointer_refusal(&format!("an ssh command {why}"));
    let chars: Vec<char> = command.chars().collect();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut open = false;
    let mut index = 0;
    let home_ref = |index: usize| -> Result<usize, Refusal> {
        let rest: String = chars[index..].iter().collect();
        let found = HOME_REF.find(&rest).ok_or_else(|| fail("uses a shell expansion that cannot be resolved here"))?;
        let length = found.as_str().chars().count();
        if found.as_str() == "$HOME" && chars.get(index + length).is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_') {
            return Err(fail("uses a shell expansion that cannot be resolved here"));
        }
        Ok(length)
    };
    while index < chars.len() {
        let ch = chars[index];
        match ch {
            ' ' | '\t' | '\n' => {
                if open {
                    words.push(std::mem::take(&mut word));
                    open = false;
                }
                index += 1;
            }
            '\\' => {
                if index + 1 < chars.len() {
                    word.push(chars[index + 1]);
                    index += 2;
                } else {
                    index += 1;
                }
                open = true;
            }
            '\'' => {
                let close = chars[index + 1..].iter().position(|c| *c == '\'').ok_or_else(|| fail("holds an unterminated quotation"))?;
                word.extend(&chars[index + 1..index + 1 + close]);
                open = true;
                index += close + 2;
            }
            '"' => {
                open = true;
                index += 1;
                loop {
                    let Some(&inner) = chars.get(index) else { return Err(fail("holds an unterminated quotation")) };
                    if inner == '"' {
                        index += 1;
                        break;
                    }
                    if inner == '\\' && chars.get(index + 1).is_some_and(|next| "$`\"\\".contains(*next)) {
                        word.push(chars[index + 1]);
                        index += 2;
                    } else if inner == '$' {
                        index += home_ref(index)?;
                        word.push_str(home);
                    } else if inner == '`' {
                        return Err(fail("uses a shell expansion that cannot be resolved here"));
                    } else {
                        word.push(inner);
                        index += 1;
                    }
                }
            }
            '$' => {
                index += home_ref(index)?;
                word.push_str(home);
                open = true;
            }
            '`' => return Err(fail("uses a shell expansion that cannot be resolved here")),
            '~' if !open && chars.get(index + 1).is_none_or(|next| *next == '/' || next.is_whitespace()) => {
                word.push_str(home);
                open = true;
                index += 1;
            }
            _ => {
                word.push(ch);
                open = true;
                index += 1;
            }
        }
    }
    if open {
        words.push(word);
    }
    Ok(words)
}

pub(crate) fn gitconfig_files(path: Option<&Path>, home: &str, depth: usize, given: Option<&str>) -> Result<Vec<String>, Refusal> {
    re!(static SECTION = r"(?i)^\s*\[\s*([a-z0-9.-]+)[^\]]*\]\s*(.*)$");
    re!(static ENTRY = r"(?i)^\s*([a-z][a-z0-9-]*)\s*=\s*(.+?)\s*$");
    re!(static CONTINUATION = r"\\\r?\n");
    re!(static HELPER_WORD = r#"(?:"[^"]*"|'[^']*'|\\.|[^\s\\'"])+"#);
    re!(static UNQUOTE = r#""([^"]*)"|'([^']*)'|\\(.)"#);
    re!(static OPTION_VALUE = r"(?s)^--?[A-Za-z][\w-]*=(.*)$");
    let raw = match given {
        Some(text) => Some(text.to_string()),
        None => match path {
            Some(path) => read_store(path)?,
            None => None,
        },
    };
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else { return Ok(Vec::new()) };
    if depth > 10 {
        return Err(pointer_refusal("gitconfig include files nest too deeply"));
    }
    let joined = CONTINUATION.replace_all(&raw, "");
    let value_of = |raw: &str| -> String {
        let chars: Vec<char> = raw.chars().collect();
        let mut out = String::new();
        let mut quoted = false;
        let mut index = 0;
        while index < chars.len() {
            let ch = chars[index];
            if ch == '"' {
                quoted = !quoted;
            } else if ch == '\\' && index + 1 < chars.len() {
                index += 1;
                out.push(match chars[index] {
                    'n' => '\n',
                    't' => '\t',
                    other => other,
                });
            } else if !quoted && (ch == ';' || ch == '#') {
                break;
            } else {
                out.push(ch);
            }
            index += 1;
        }
        out.trim().to_string()
    };
    let tilde = |path: &str| expand_home(path, home);
    let mut out = Vec::new();
    let mut section = String::new();
    for line in split_lines(&joined) {
        let mut line = line.to_string();
        if let Some(found) = SECTION.captures(&line) {
            section = found[1].to_lowercase();
            line = found.get(2).map_or(String::new(), |m| m.as_str().to_string());
        }
        let Some(found) = ENTRY.captures(&line) else { continue };
        let key_written = found[1].to_string();
        let key = key_written.to_lowercase();
        let raw_value = found[2].to_string();
        if key == "path" && (section == "include" || section == "includeif") {
            let target = tilde(&value_of(&raw_value));
            let target = if crate::platform::is_absolute(&target) {
                PathBuf::from(target)
            } else {
                let base = path.and_then(Path::parent).map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(home));
                super::resolve_lexically(&base, &target)
            };
            out.extend(gitconfig_files(Some(&target), home, depth + 1, None)?);
            continue;
        }
        if matches!(key.as_str(), "sslkey" | "sslcert" | "cookiefile") && section == "http" {
            let target = tilde(&value_of(&raw_value));
            if target.is_empty() {
                continue;
            }
            if !crate::platform::is_absolute(&target) {
                return Err(pointer_refusal(&format!("a gitconfig http.{key_written} is a relative path")));
            }
            out.push(target);
            continue;
        }
        if key == "signingkey" && section == "user" {
            let target = tilde(&value_of(&raw_value));
            if crate::platform::is_absolute(&target) {
                out.push(target.strip_suffix(".pub").unwrap_or(&target).to_string());
            }
            continue;
        }
        if key == "sshcommand" && section == "core" {
            out.extend(ssh_command_files(&value_of(&raw_value), home, 0)?);
            continue;
        }
        if key != "helper" || section != "credential" {
            continue;
        }
        let helper = value_of(&raw_value);
        let words: Vec<String> = HELPER_WORD
            .find_iter(&helper)
            .map(|word| {
                UNQUOTE
                    .replace_all(word.as_str(), |found: &regex::Captures| {
                        found.get(1).or_else(|| found.get(2)).or_else(|| found.get(3)).map_or(String::new(), |m| m.as_str().to_string())
                    })
                    .into_owned()
            })
            .collect();
        let mut index = 0;
        while index < words.len() {
            let word = &words[index];
            let assigned = OPTION_VALUE.captures(word).map(|found| found[1].to_string());
            let candidate = tilde(assigned.as_deref().unwrap_or(word));
            if crate::platform::is_absolute(&candidate) {
                out.push(candidate);
                index += 1;
                continue;
            }
            let separate = word == "--file" || word == "-f";
            if separate || word.starts_with("--file=") {
                let target = if separate { tilde(words.get(index + 1).map_or("", String::as_str)) } else { candidate };
                if !crate::platform::is_absolute(&target) {
                    return Err(pointer_refusal("a gitconfig credential helper names its file by a relative path"));
                }
                out.push(target);
                if separate {
                    index += 1;
                }
            }
            index += 1;
        }
    }
    Ok(out)
}

const MAVEN_ARG_VARS: [&str; 2] = ["MAVEN_ARGS", "MAVEN_CONFIG"];
const JVM_OPTION_VARS: [&str; 18] = [
    "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "IBM_JAVA_OPTIONS", "OPENJ9_JAVA_OPTIONS", "MAVEN_OPTS", "GRADLE_OPTS", "MAVEN_ARGS",
    "MAVEN_CONFIG", "ANT_OPTS", "ANT_ARGS", "JAVA_OPTS", "SBT_OPTS", "JVM_OPTS", "LEIN_JVM_OPTS", "ES_JAVA_OPTS", "SONAR_SCANNER_OPTS",
    "SONAR_SCANNER_JAVA_OPTS",
];

fn unwrap_j(word: &str) -> String {
    match word.strip_prefix("-J") {
        Some(rest) if rest.starts_with('-') => rest.to_string(),
        _ => word.to_string(),
    }
}

fn join_defines(words: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < words.len() {
        let word = &words[index];
        if (word == "-D" || word == "--define") && index + 1 < words.len() {
            index += 1;
            out.push(format!("-D{}", words[index]));
        } else {
            out.push(match word.strip_prefix("--define=") {
                Some(rest) => format!("-D{rest}"),
                None => word.clone(),
            });
        }
        index += 1;
    }
    out
}

fn maven_settings_value(word: &str) -> Option<String> {
    re!(static SKIP = r"^-(?:show-version|strict-checksums)$");
    re!(static LONG = r"^(?:--?settings|--?global-settings|--?install-settings|--?project-settings|-gs|-is|-ps|-s)(?:=(.+))?$");
    re!(static SHORT = r"^-g?s=?(.+)$");
    if SKIP.is_match(word) {
        return None;
    }
    let found = LONG.captures(word).or_else(|| SHORT.captures(word))?;
    Some(found.get(1).map_or(String::new(), |m| m.as_str().to_string()))
}

fn sbt_dir_value(word: &str) -> Option<String> {
    re!(static SBT = r"^-{1,2}(?:ivy|sbt-dir|sbt-boot)(?:=(.+))?$");
    let found = SBT.captures(word)?;
    Some(found.get(1).map_or(String::new(), |m| m.as_str().to_string()))
}

fn relocating_property(name: &str) -> bool {
    re!(static PROPERTY = r"(?i)^(?:maven\.(?:user\.settings|global\.settings|installation\.settings|project\.settings|settings\.security|repo\.local|home)|settings\.security|gradle\.user\.home|sbt\.(?:boot\.credentials|repository\.config|global\.base|ivy\.home|boot\.directory)|user\.home)$");
    PROPERTY.is_match(name)
}

pub(crate) fn jvm_build_stores(get_env: &dyn Fn(&str) -> Option<String>) -> Result<Vec<String>, Refusal> {
    re!(static NESTED = r"(?s)^-D[^=]+=\s*(-.*)$");
    re!(static RELOCATING_WORD = r"(?i)^-D[^=]*=|^-{1,2}[a-z-]*(?:settings|ivy|sbt-dir)");
    re!(static DEFINE = r"(?s)^-D([^=]+)=(.+)$");
    re!(static SBT_BOOT = r"^-{1,2}sbt-boot");
    re!(static IVY = r"^-{1,2}ivy");
    let absolute = |path: &str| -> Result<String, Refusal> {
        if !crate::platform::is_absolute(path) {
            return Err(pointer_refusal("a JVM build tool argument names a settings store by a relative path"));
        }
        Ok(path.to_string())
    };
    let words_of = |name: &str| -> Result<Vec<String>, Refusal> {
        scrub::split_words(&get_env(name).unwrap_or_default()).ok_or_else(|| pointer_refusal("a JVM build tool argument variable holds an unterminated quotation"))
    };
    let mut out = Vec::new();
    for name in MAVEN_ARG_VARS {
        let words = words_of(name)?;
        for (index, word) in words.iter().enumerate() {
            let Some(value) = maven_settings_value(word) else { continue };
            let path = if value.is_empty() { words.get(index + 1).cloned().unwrap_or_default() } else { value };
            if !path.is_empty() {
                out.push(absolute(&path)?);
            }
        }
    }
    let sbt_files = |dir: &str| -> Vec<String> {
        let dir = Path::new(dir);
        vec![text(&dir.join(".credentials")), text(&dir.join("1.0").join("credentials.sbt")), text(&dir.join("1.0").join("plugins").join("credentials.sbt"))]
    };
    for name in JVM_OPTION_VARS {
        let mut words = Vec::new();
        for word in join_defines(words_of(name)?.iter().map(|word| unwrap_j(word)).collect()) {
            match NESTED.captures(&word).map(|found| found[1].to_string()) {
                None => words.push(word),
                Some(nested) => {
                    let inner = scrub::split_words(&nested)
                        .ok_or_else(|| pointer_refusal("a JVM option variable nests an options line with an unterminated quotation"))?;
                    words.push(word);
                    words.extend(join_defines(inner.iter().map(|word| unwrap_j(word)).collect()));
                }
            }
        }
        for (index, word) in words.iter().enumerate() {
            if word.starts_with('@') {
                return Err(pointer_refusal(&format!("{name} names an @argument file")));
            }
            if word.contains('\\') && RELOCATING_WORD.is_match(word) && platform() != "windows" {
                return Err(pointer_refusal(&format!("{name} carries a backslash escape in a store-relocating word")));
            }
            if let Some(value) = sbt_dir_value(word) {
                let dir = if value.is_empty() { words.get(index + 1).cloned().unwrap_or_default() } else { value };
                if !dir.is_empty() && !SBT_BOOT.is_match(word) {
                    let dir = absolute(&dir)?;
                    if IVY.is_match(word) {
                        out.push(text(&Path::new(&dir).join(".credentials")));
                    } else {
                        out.extend(sbt_files(&dir));
                    }
                }
                continue;
            }
            let Some(found) = DEFINE.captures(word) else { continue };
            if !relocating_property(&found[1]) {
                continue;
            }
            let property = found[1].to_lowercase();
            if property == "maven.repo.local" || property == "sbt.boot.directory" {
                continue;
            }
            let value = absolute(&found[2])?;
            let base = Path::new(&value);
            match property.as_str() {
                "gradle.user.home" => out.push(text(&base.join("gradle.properties"))),
                "maven.home" => out.push(text(&base.join("conf").join("settings.xml"))),
                "sbt.global.base" => out.extend(sbt_files(&value)),
                "sbt.ivy.home" => out.push(text(&base.join(".credentials"))),
                "user.home" => {
                    out.push(text(&base.join(".m2").join("settings.xml")));
                    out.push(text(&base.join(".m2").join("settings-security.xml")));
                    out.push(text(&base.join(".gradle").join("gradle.properties")));
                    out.push(text(&base.join(".ivy2").join(".credentials")));
                    out.extend(sbt_files(&text(&base.join(".sbt"))));
                }
                _ => out.push(value),
            }
        }
    }
    Ok(out)
}

pub(crate) fn krb5_files(krb5_config: Option<&str>) -> Result<Vec<String>, Refusal> {
    re!(static INCLUDE = r"(?i)^(include|includedir)\s+(.+)$");
    re!(static SECTION = r"^\[([^\]]+)\]");
    re!(static LOCATOR = r"(?i)^(default_ccache_name|default_keytab_name|default_client_keytab_name)\s*=\s*(.+)$");
    re!(static UID_PARAM = r"%\{(?:uid|euid|USERID)\}");
    re!(static INCLUDE_NAME = r"^[A-Za-z0-9_-]+$");
    let configured = krb5_config.map(str::trim).filter(|value| !value.is_empty()).unwrap_or("/etc/krb5.conf");
    let files: Vec<String> = configured.split(if cfg!(windows) { ';' } else { ':' }).map(str::trim).filter(|file| !file.is_empty()).map(str::to_string).collect();
    if files.iter().any(|file| !crate::platform::is_absolute(file)) {
        return Err(pointer_refusal("KRB5_CONFIG holds a relative path"));
    }
    let uid = current_uid().map(|uid| uid.to_string()).unwrap_or_default();
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    fn read(file: &str, depth: usize, uid: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) -> Result<(), Refusal> {
        if seen.contains(file) {
            return Ok(());
        }
        if depth > 8 {
            return Err(pointer_refusal("krb5.conf include files nest too deeply"));
        }
        seen.insert(file.to_string());
        let Some(raw) = read_store(Path::new(file))? else { return Ok(()) };
        let mut libdefaults = false;
        for line in split_lines(&raw) {
            let line = line.trim();
            if let Some(found) = INCLUDE.captures(line) {
                let target = found[2].trim().to_string();
                if !crate::platform::is_absolute(&target) {
                    return Err(pointer_refusal("a krb5.conf include names a relative path"));
                }
                if found[1].eq_ignore_ascii_case("include") {
                    read(&target, depth + 1, uid, seen, out)?;
                } else {
                    let mut names: Vec<String> = match std::fs::read_dir(&target) {
                        Ok(listing) => listing.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect(),
                        Err(error) => {
                            if matches!(errno_code(&error).as_deref(), Some("ENOENT" | "ENOTDIR")) {
                                continue;
                            }
                            return Err(pointer_refusal("a krb5.conf includedir could not be listed"));
                        }
                    };
                    names.sort();
                    for name in names {
                        if INCLUDE_NAME.is_match(&name) || name.ends_with(".conf") {
                            read(&text(&Path::new(&target).join(name)), depth + 1, uid, seen, out)?;
                        }
                    }
                }
                continue;
            }
            if let Some(found) = SECTION.captures(line) {
                libdefaults = found[1].trim().to_lowercase() == "libdefaults";
                continue;
            }
            if !libdefaults {
                continue;
            }
            let Some(found) = LOCATOR.captures(line) else { continue };
            let value = UID_PARAM.replace_all(found[2].trim(), uid).into_owned();
            if value.contains("%{") {
                return Err(pointer_refusal("a krb5.conf credential locator uses a parameter expansion that cannot be resolved"));
            }
            out.extend(kerberos_locator(Some(&value))?);
        }
        Ok(())
    }
    for file in files {
        read(&file, 0, &uid, &mut seen, &mut out)?;
    }
    Ok(out)
}

pub(crate) fn kerberos_locator(value: Option<&str>) -> Result<Vec<String>, Refusal> {
    re!(static TYPED = r"^([A-Za-z]+):(.*)$");
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else { return Ok(Vec::new()) };
    let (kind, mut rest) = match TYPED.captures(value) {
        Some(found) => (found[1].to_uppercase(), found[2].to_string()),
        None => ("FILE".to_string(), value.to_string()),
    };
    if kind != "FILE" && kind != "WRFILE" && kind != "DIR" {
        return Ok(Vec::new());
    }
    let mut primary = false;
    if kind == "DIR" && rest.starts_with(':') {
        rest = rest[1..].to_string();
        primary = true;
    }
    if !crate::platform::is_absolute(&rest) {
        return Err(pointer_refusal("a Kerberos ticket cache / keytab is named by a relative path"));
    }
    if primary {
        let parent = Path::new(&rest).parent().map(text).unwrap_or_default();
        return Ok(vec![rest, parent]);
    }
    Ok(vec![rest])
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GoAuth {
    pub(crate) stores: Vec<String>,
    pub(crate) programs: Vec<String>,
}

fn goauth_words(text: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = text.chars().collect();
    let mut words = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if matches!(ch, ' ' | '\t' | '\n' | '\r') {
            index += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            let close = chars[index + 1..].iter().position(|c| *c == ch)? + index + 1;
            words.push(chars[index + 1..close].iter().collect());
            index = close + 1;
            continue;
        }
        let start = index;
        while index < chars.len() && !matches!(chars[index], ' ' | '\t' | '\n' | '\r') {
            index += 1;
        }
        words.push(chars[start..index].iter().collect());
    }
    Some(words)
}

pub(crate) fn goauth_files(goauth: Option<&str>, home: &str, path_dirs: &[String]) -> Result<GoAuth, Refusal> {
    re!(static GITDIR = r"(?m)^gitdir:\s*(.+?)\s*$");
    let mut out = GoAuth::default();
    let Some(goauth) = goauth.filter(|value| !value.trim().is_empty()) else { return Ok(out) };
    for part in goauth.split(';') {
        let words = goauth_words(part).ok_or_else(|| pointer_refusal("GOAUTH holds an unterminated quotation"))?;
        let first = words.first().cloned().unwrap_or_default();
        if first.is_empty() || first == "off" || first == "netrc" {
            continue;
        }
        if first == "git" {
            let dir = words.get(1).filter(|dir| crate::platform::is_absolute(dir.as_str())).ok_or_else(|| pointer_refusal("GOAUTH names a git directory by a relative path"))?;
            out.programs.push(dir.clone());
            out.stores.extend(gitconfig_files(Some(&Path::new(dir).join("config")), home, 0, None)?);
            let dot_git = Path::new(dir).join(".git");
            let pointer = read_store(&dot_git)?;
            let mut git_dirs = vec![dot_git.clone()];
            if let Some(found) = pointer.as_deref().and_then(|raw| GITDIR.captures(raw)) {
                let git_dir = super::resolve_lexically(Path::new(dir), &found[1]);
                let common = read_store(&git_dir.join("commondir"))?;
                git_dirs = vec![git_dir.clone()];
                if let Some(common) = common {
                    git_dirs.push(super::resolve_lexically(&git_dir, common.trim()));
                }
            }
            for git_dir in git_dirs {
                out.stores.extend(gitconfig_files(Some(&git_dir.join("config")), home, 0, None)?);
                out.stores.extend(gitconfig_files(Some(&git_dir.join("config.worktree")), home, 0, None)?);
            }
            continue;
        }
        if crate::platform::is_absolute(&first) {
            out.programs.push(first.clone());
        } else if first.contains('/') || first.contains(std::path::MAIN_SEPARATOR) {
            return Err(pointer_refusal("GOAUTH names a credential helper by a relative path"));
        } else {
            out.programs.extend(path_dirs.iter().map(|dir| text(&Path::new(dir).join(&first))));
        }
        out.programs.extend(words[1..].iter().filter(|word| crate::platform::is_absolute(word.as_str())).cloned());
    }
    Ok(out)
}

pub(crate) fn ansible_vault_files(get_env: &dyn Fn(&str) -> Option<String>, home: &str, cwd: &Path) -> Result<Vec<String>, Refusal> {
    re!(static INDENTED = r"^[ \t]+\S");
    re!(static COMMENT = r"^[ \t]*[#;]");
    re!(static SECTION = r"^\[([^\]]+)\]");
    re!(static SETTING = r"(?is)^(vault_password_file|vault_identity_list)\s*[=:]\s*(.*)$");
    re!(static INLINE_COMMENT = r"\s;.*$");
    let mut out = Vec::new();
    let mut source = |value: &str, out: &mut Vec<String>| -> Result<(), Refusal> {
        let value = expand_home(value.trim(), home);
        if value.is_empty() || value == "prompt" || value.starts_with("prompt_") {
            return Ok(());
        }
        if !crate::platform::is_absolute(&value) {
            return Err(pointer_refusal("an Ansible vault password source is a relative path"));
        }
        out.push(value);
        Ok(())
    };
    let identities = |value: &str, out: &mut Vec<String>, source: &mut dyn FnMut(&str, &mut Vec<String>) -> Result<(), Refusal>| -> Result<(), Refusal> {
        for part in value.split(',') {
            match part.find('@') {
                None => source(part, out)?,
                Some(at) => source(&part[at + 1..], out)?,
            }
        }
        Ok(())
    };
    if let Some(list) = get_env("ANSIBLE_VAULT_IDENTITY_LIST").filter(|list| !list.is_empty()) {
        identities(&list, &mut out, &mut source)?;
    }
    let config = get_env("ANSIBLE_CONFIG").map(|config| config.trim().to_string());
    if let Some(config) = config.as_deref().filter(|config| !config.is_empty() && !crate::platform::is_absolute(config)) {
        let _ = config;
        return Err(pointer_refusal("ANSIBLE_CONFIG holds a relative path"));
    }
    let shared_cwd = cwd_other_writable(cwd);
    let mut candidates = Vec::new();
    if let Some(config) = config.filter(|config| !config.is_empty()) {
        candidates.push(PathBuf::from(&config));
        candidates.push(Path::new(&config).join("ansible.cfg"));
    }
    if !shared_cwd {
        candidates.push(cwd.join("ansible.cfg"));
    }
    candidates.push(Path::new(home).join(".ansible.cfg"));
    candidates.push(PathBuf::from("/etc/ansible/ansible.cfg"));
    for candidate in candidates {
        let Some(raw) = read_store(&candidate)? else { continue };
        let mut lines: Vec<String> = Vec::new();
        for line in split_lines(&raw) {
            if INDENTED.is_match(line) && !lines.is_empty() && !COMMENT.is_match(line) {
                let last = lines.last_mut().expect("checked non-empty");
                last.push('\n');
                last.push_str(line.trim());
            } else {
                lines.push(line.to_string());
            }
        }
        let mut defaults = false;
        for line in lines {
            let trimmed = line.trim();
            if let Some(found) = SECTION.captures(trimmed) {
                defaults = found[1].trim().to_lowercase() == "defaults";
                continue;
            }
            if !defaults {
                continue;
            }
            let Some(found) = SETTING.captures(trimmed) else { continue };
            let value = found[2].split('\n').map(|part| INLINE_COMMENT.replace(part, "").trim().to_string()).collect::<Vec<_>>().join(",");
            if found[1].eq_ignore_ascii_case("vault_password_file") {
                source(&value, &mut out)?;
            } else {
                identities(&value, &mut out, &mut source)?;
            }
        }
        break;
    }
    Ok(out)
}

#[cfg(unix)]
fn cwd_other_writable(cwd: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(cwd).map_or(true, |meta| meta.mode() & 0o002 != 0)
}

#[cfg(not(unix))]
fn cwd_other_writable(cwd: &Path) -> bool {
    std::fs::metadata(cwd).is_err()
}

const GIT_HELPER_DIRS: [&str; 9] = [
    "/usr/local/share/gcm-core",
    "/usr/lib/git-core",
    "/usr/libexec/git-core",
    "/usr/local/libexec/git-core",
    "/opt/homebrew/opt/git/libexec/git-core",
    "/usr/local/opt/git/libexec/git-core",
    "/opt/local/libexec/git-core",
    "/Library/Developer/CommandLineTools/usr/libexec/git-core",
    "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core",
];

pub(crate) fn keychain_helpers(path_dirs: &[String]) -> Result<Vec<String>, Refusal> {
    let mut out = vec!["/usr/bin/security".to_string()];
    let dirs = dedupe(path_dirs.iter().cloned().chain(GIT_HELPER_DIRS.iter().map(|dir| dir.to_string())));
    for dir in dirs {
        let listing = match std::fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(error) => {
                let code = errno_code(&error);
                if matches!(code.as_deref(), Some("ENOENT" | "ENOTDIR")) {
                    continue;
                }
                return Err(Refusal::new(
                    format!("a PATH directory could not be examined for keychain credential helpers ({}), so the Bash sandbox cannot exclude them \u{2014} a Bash-granting evaluation cannot run in this environment", code.as_deref().unwrap_or("unreadable")),
                    "eval shell grant refused: PATH directory unreadable",
                ));
            }
        };
        for entry in listing.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("docker-credential-") || name.starts_with("git-credential-") || name == "secret-tool" || name == "kwallet-query" {
                out.push(text(&Path::new(&dir).join(name)));
            }
        }
    }
    Ok(out)
}

pub(crate) fn pg_service_files(files: &[PathBuf]) -> Result<Vec<String>, Refusal> {
    re!(static ENTRY = r"(?i)^\s*(sslkey|passfile)\s*=\s*(.+?)\s*$");
    let mut out = Vec::new();
    for file in files {
        let Some(raw) = read_store(file)? else { continue };
        for line in split_lines(&raw) {
            let Some(found) = ENTRY.captures(line) else { continue };
            if !crate::platform::is_absolute(&found[2]) {
                return Err(pointer_refusal(&format!("a pg_service.conf {} is a relative path", &found[1])));
            }
            out.push(found[2].to_string());
        }
    }
    Ok(out)
}

pub(crate) fn aws_config_files(path: &Path) -> Result<Vec<String>, Refusal> {
    re!(static PROCESS = r"(?im)^[ \t]*credential_process[ \t]*[=:]");
    re!(static SOURCE = r"(?i)^[ \t]*credential_source[ \t]*[=:]");
    re!(static ENVIRONMENT = r"^[ \t]*environment[ \t]*\r?$");
    re!(static TOKEN_FILE = r"(?i)^[ \t]*web_identity_token_file[ \t]*[=:][ \t]*([^\r\n]+?)[ \t\r]*$");
    let Some(raw) = read_store(path)? else { return Ok(Vec::new()) };
    let sourced = raw.split('\n').any(|line| SOURCE.find(line).is_some_and(|found| !ENVIRONMENT.is_match(&line[found.end()..])));
    if PROCESS.is_match(&raw) || sourced {
        return Err(pointer_refusal("an AWS credential_process / credential_source cannot be excluded from the shell"));
    }
    raw.split('\n')
        .filter_map(|line| TOKEN_FILE.captures(line).map(|found| found[1].to_string()))
        .filter(|file| !file.is_empty())
        .map(|file| token_path(&file))
        .collect()
}

const GCP_CHAIN_MAX: usize = 8;

pub(crate) fn gcp_credential_files(path: &Path) -> Result<Vec<String>, Refusal> {
    let Some(raw) = read_store(path)? else { return Ok(Vec::new()) };
    let mut current = parse_json(&raw, "not valid JSON")?;
    let mut out = Vec::new();
    let mut depth = 0;
    while !current.is_null() {
        if depth >= GCP_CHAIN_MAX {
            return Err(pointer_refusal("its source_credentials chain is too deep"));
        }
        let shape = || pointer_refusal("its credential_source is not a shape this knows");
        let object = current.as_object().ok_or_else(shape)?;
        match object.get("credential_source") {
            None | Some(Value::Null) => {}
            Some(Value::Object(source)) => {
                if source.keys().any(|key| !matches!(key.as_str(), "file" | "format" | "executable" | "certificate")) {
                    return Err(shape());
                }
                let file = match source.get("file") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(file)) => Some(file.clone()),
                    Some(_) => return Err(shape()),
                };
                if source.get("certificate").is_some_and(|value| !value.is_null()) {
                    return Err(pointer_refusal("an X.509 certificate credential source cannot be excluded from the shell"));
                }
                if source.get("executable").is_some_and(|value| !value.is_null()) {
                    return Err(pointer_refusal("an executable credential source cannot be excluded from the shell"));
                }
                if let Some(file) = file {
                    out.push(token_path(&file)?);
                }
            }
            Some(_) => return Err(shape()),
        }
        current = object.get("source_credentials").cloned().unwrap_or(Value::Null);
        depth += 1;
    }
    Ok(out)
}

pub(crate) fn azure_principal_files(dir: &Path) -> Result<Vec<String>, Refusal> {
    const FIELDS: [&str; 10] = [
        "client_id", "tenant", "client_secret", "certificate", "use_cert_sn_issuer", "servicePrincipalId", "servicePrincipalTenant", "accessToken",
        "certificateFile", "thumbprint",
    ];
    let Some(raw) = read_store(&dir.join("service_principal_entries.json"))? else { return Ok(Vec::new()) };
    let parsed = parse_json(&raw, "the Azure service principal store is not valid JSON")?;
    let shape = || pointer_refusal("the Azure service principal store is not a shape this knows");
    let entries = parsed.as_array().ok_or_else(shape)?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.as_object().ok_or_else(shape)?;
        for (key, value) in entry {
            if !FIELDS.contains(&key.as_str()) {
                return Err(shape());
            }
            if key != "use_cert_sn_issuer" && !(value.is_null() || value.is_string()) {
                return Err(shape());
            }
        }
        for key in ["certificate", "certificateFile"] {
            if let Some(file) = entry.get(key).and_then(Value::as_str).filter(|file| !file.is_empty()) {
                out.push(token_path(file)?);
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GcloudFiles {
    pub(crate) overrides: Vec<String>,
    pub(crate) token_files: Vec<String>,
}

pub(crate) fn gcloud_property_files(dir: &Path, root_dir: Option<&str>) -> Result<GcloudFiles, Refusal> {
    re!(static PROPERTY = r"(?i)^[ \t]*(credential_file_override|access_token_file|authorization_token_file)[ \t]*[=:][ \t]*([^\r\n]+?)[ \t\r]*$");
    let configurations = match std::fs::read_dir(dir.join("configurations")) {
        Ok(listing) => listing.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).filter(|name| name.starts_with("config_")).collect(),
        Err(error) => {
            let code = errno_code(&error);
            if !matches!(code.as_deref(), Some("ENOENT" | "ENOTDIR")) {
                return Err(pointer_refusal(&format!("the gcloud configurations directory could not be read ({})", code.as_deref().unwrap_or("unreadable"))));
            }
            Vec::new()
        }
    };
    let mut files = Vec::new();
    if let Some(root) = root_dir.filter(|root| crate::platform::is_absolute(root)) {
        files.push(Path::new(root).join("properties"));
    }
    files.push(dir.join("properties"));
    files.extend(configurations.iter().map(|name| dir.join("configurations").join(name)));
    let mut out = GcloudFiles::default();
    for file in files {
        let Some(raw) = read_store(&file)? else { continue };
        for line in raw.split('\n') {
            let Some(found) = PROPERTY.captures(line) else { continue };
            if found[2].is_empty() {
                continue;
            }
            let path = token_path(&found[2])?;
            if found[1].eq_ignore_ascii_case("credential_file_override") {
                out.overrides.push(path);
            } else {
                out.token_files.push(path);
            }
        }
    }
    Ok(out)
}

fn default_trust_store_password(word: &str) -> bool {
    re!(static CHANGEIT = r"(?i)^-D[\w.-]*trust-?store-?password=changeit$");
    CHANGEIT.is_match(word)
}

const UNTERMINATED: &str = "\u{0}unterminated";

fn jvm_var_key(name: &str) -> String {
    let upper = name.to_uppercase();
    upper.strip_prefix("INPUT_").unwrap_or(&upper).replace('-', "_")
}

pub(crate) fn credential_env_vars(env: &[(String, String)]) -> Vec<String> {
    re!(static NESTED = r"(?s)^-D[^=]+=\s*(-.*)$");
    re!(static DEFINE = r"(?s)^-D([^=]+)=(.*)$");
    re!(static PROXY = r"(?i)proxy");
    let mut out = Vec::new();
    for (name, value) in env {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let jvm = JVM_OPTION_VARS.contains(&jvm_var_key(name).as_str());
        if !jvm && scrub::credential(value) {
            out.push(name.clone());
            continue;
        }
        if jvm {
            let words = scrub::split_words(value).map(|words| {
                join_defines(words.iter().map(|word| unwrap_j(word)).collect())
                    .into_iter()
                    .flat_map(|word| match NESTED.captures(&word).map(|found| found[1].to_string()) {
                        None => vec![word],
                        Some(nested) => {
                            let inner = scrub::split_words(&nested).unwrap_or_else(|| vec![UNTERMINATED.to_string()]);
                            let mut all = vec![word];
                            all.extend(join_defines(inner.iter().map(|word| unwrap_j(word)).collect()));
                            all
                        }
                    })
                    .collect::<Vec<_>>()
            });
            let secret = match &words {
                None => true,
                Some(words) => {
                    let kept: Vec<String> = words.iter().filter(|word| !default_trust_store_password(word)).cloned().collect();
                    scrub::words_credential(&kept)
                        || words.iter().any(|word| {
                            if word == UNTERMINATED {
                                return true;
                            }
                            if default_trust_store_password(word) {
                                return false;
                            }
                            match DEFINE.captures(word) {
                                None => scrub::credential(word),
                                Some(found) => (scrub::secret_property(&found[1]) && !scrub::harmless_value(&found[1], &found[2])) || scrub::credential(&found[2]),
                            }
                        })
                }
            };
            if secret {
                out.push(name.clone());
            }
            continue;
        }
        if PROXY.is_match(name) && value.contains('@') {
            out.push(name.clone());
        }
    }
    out
}

const CREDENTIAL_NAMES: &[&str] = &[
    "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_SESSIONS_OAUTH_TOKEN", "CLAUDE_CODE_MARL_SORREL", "CLAUDE_CODE_RUNNER_MODEL_SOCKET",
    "CLAUDE_CODE_ARTIFACTS_API_TOKEN", "CLAUDE_CODE_MEMORY_API_TOKEN", "CLAUDE_CODE_SLACK_TAG_TOKEN", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_FOUNDRY_API_KEY",
    "ANTHROPIC_FOUNDRY_AUTH_TOKEN", "ANTHROPIC_AWS_API_KEY", "ANTHROPIC_CUSTOM_HEADERS", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
    "AWS_BEARER_TOKEN_BEDROCK", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_GHA_CREDS_PATH", "AZURE_CLIENT_SECRET", "IDENTITY_HEADER",
    "MSI_SECRET", "AZURE_CLIENT_CERTIFICATE_PATH", "AZURE_CLIENT_CERTIFICATE_PASSWORD", "AZURE_PASSWORD", "AZURE_FEDERATED_TOKEN_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "CLOUDSDK_AUTH_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN", "CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "HF_TOKEN", "HUGGING_FACE_HUB_TOKEN",
    "HUGGINGFACEHUB_API_TOKEN", "NODE_AUTH_TOKEN", "NUGET_AUTH_TOKEN", "CARGO_REGISTRY_TOKEN", "TWINE_PASSWORD",
    "TWINE_USERNAME", "PYPI_TOKEN", "PYPI_API_TOKEN", "UV_PUBLISH_TOKEN", "UV_PUBLISH_PASSWORD",
    "UV_PUBLISH_USERNAME", "FLIT_PASSWORD", "FLIT_USERNAME", "HATCH_INDEX_AUTH", "HATCH_INDEX_USER",
    "GEM_HOST_API_KEY", "MATURIN_PYPI_TOKEN", "MATURIN_PASSWORD", "MATURIN_USERNAME", "CONAN_LOGIN_USERNAME",
    "CONAN_PASSWORD", "ANACONDA_API_TOKEN", "BINSTAR_API_TOKEN", "VAULT_TOKEN", "VAULT_AUTH_TOKEN",
    "VAULT_ROLE_ID", "VAULT_SECRET_ID", "CONSUL_HTTP_TOKEN", "CONSUL_HTTP_AUTH", "NOMAD_TOKEN",
    "NOMAD_HTTP_AUTH", "CI_REGISTRY_USER", "CI_DEPLOY_USER", "JF_USER", "FASTLANE_SESSION",
    "MATCH_GIT_BASIC_AUTHORIZATION", "SONAR_TOKEN", "SONARQUBE_SCANNER_PARAMS", "SONAR_SCANNER_JSON_PARAMS", "SLACK_WEBHOOK_URL",
    "SLACK_WEBHOOK", "DISCORD_WEBHOOK", "DISCORD_WEBHOOK_URL", "TEAMS_WEBHOOK_URL", "MS_TEAMS_WEBHOOK_URI",
    "ANTHROPIC_IDENTITY_TOKEN", "ANTHROPIC_IDENTITY_TOKEN_FILE", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "CLOUDSDK_AUTH_AUTHORIZATION_TOKEN_FILE", "AZURE_AUTH_LOCATION",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_RUNTIME_URL", "ALL_INPUTS",
    "VSS_NUGET_EXTERNAL_FEED_ENDPOINTS", "ARTIFACTS_CREDENTIALPROVIDER_EXTERNAL_FEED_ENDPOINTS", "VSS_NUGET_ACCESSTOKEN", "ARTIFACTS_CREDENTIALPROVIDER_ACCESSTOKEN", "COMPOSER_AUTH",
    "OVERRIDE_GITHUB_TOKEN", "DEFAULT_WORKFLOW_TOKEN", "SSH_SIGNING_KEY",
];

pub(crate) fn credential_env_names(env: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<String> = CREDENTIAL_NAMES.iter().flat_map(|name| [name.to_string(), format!("INPUT_{name}")]).collect();
    if scrub::scrub_requested() {
        for name in scrub::CONFIG_VARS {
            names.push(name.to_string());
            names.push(format!("INPUT_{name}"));
            if name.starts_with("NPM_CONFIG_") {
                names.push(name.to_lowercase());
            }
        }
    }
    names.push("GITHUB_TOKEN".into());
    names.push("GH_TOKEN".into());
    for (name, _) in env {
        if crate::policy_helpers::secret_name(name) || crate::policy_helpers::registry_credential(name) {
            names.push(name.clone());
        }
    }
    dedupe(names)
}

pub(crate) fn fold_path(path: &str) -> String {
    if matches!(platform(), "macos" | "windows" | "wsl") {
        crate::unicode_norm::nfc(path).to_lowercase().replace('\u{131}', "i").replace('\u{17f}', "s")
    } else {
        path.to_string()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_declined_first_party_key_neither_selects_nor_reaches_the_eval_child() {
        let keep = |first_party, response| super::keep_key("ANTHROPIC_API_KEY", "fixture", first_party, |_| response);
        assert!(!keep(true, Some(false)));
        assert!(keep(false, Some(false)));
        assert!(keep(true, Some(true)));
        assert!(keep(true, None));
    }

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("evalb-cred-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        crate::platform::canonicalize(&base).unwrap()
    }

    fn refusal_reason(refusal: &Refusal) -> String {
        let prefix = "could not be followed (";
        let start = refusal.message.find(prefix).unwrap() + prefix.len();
        let end = refusal.message.find("), so the Bash sandbox").unwrap();
        refusal.message[start..end].to_string()
    }

    #[test]
    fn exchange_verdicts() {
        let label = "env-quad \u{b7} org o \u{b7} rule r";
        assert_eq!(exchange_verdict(Ok(()), label), Preflight::ok());
        let server = exchange_verdict(Err((Some(503), "busy".into(), false)), label);
        assert!(server.ok);
        assert_eq!(
            server.warning.unwrap(),
            "workload identity federation could not obtain an access token (env-quad \u{b7} org o \u{b7} rule r) [HTTP 503]: busy; continuing \u{2014} if every run fails the same way, that is why"
        );
        let rejected = exchange_verdict(Err((Some(401), "no".into(), false)), label);
        assert_eq!(
            rejected.message.unwrap(),
            "workload identity federation could not obtain an access token (env-quad \u{b7} org o \u{b7} rule r) [HTTP 401]: no \u{2014} the identity token was rejected: check the federation rule and organization ids, and for a rule spanning several workspaces set ANTHROPIC_WORKSPACE_ID"
        );
        assert!(exchange_verdict(Err((None, "fetch failed".into(), false)), label).ok);
        let setup = exchange_verdict(Err((None, "bad file".into(), true)), label);
        assert_eq!(setup.message.unwrap(), "workload identity federation is configured (env-quad \u{b7} org o \u{b7} rule r) but could not be set up: bad file");
    }

    #[test]
    fn aws_config_refuses_processes_and_follows_token_files() {
        let dir = scratch("aws");
        let config = dir.join("config");
        std::fs::write(&config, "[profile a]\nweb_identity_token_file = /var/run/token  \r\ncredential_source = Environment\n").unwrap();
        assert!(aws_config_files(&config).is_err());
        std::fs::write(&config, "[profile a]\nweb_identity_token_file = /var/run/token  \r\ncredential_source = environment\n").unwrap();
        assert_eq!(aws_config_files(&config).unwrap(), vec!["/var/run/token".to_string()]);
        std::fs::write(&config, "[default]\ncredential_process=/bin/x\n").unwrap();
        assert_eq!(refusal_reason(&aws_config_files(&config).unwrap_err()), "an AWS credential_process / credential_source cannot be excluded from the shell");
        std::fs::write(&config, "web_identity_token_file = rel/token\n").unwrap();
        assert_eq!(refusal_reason(&aws_config_files(&config).unwrap_err()), "it names a token file by a relative path");
        assert_eq!(aws_config_files(&dir.join("absent")).unwrap(), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gcp_chain_and_azure_store() {
        let dir = scratch("gcp");
        let creds = dir.join("adc.json");
        std::fs::write(&creds, r#"{"credential_source":{"file":"/run/token"},"source_credentials":{"credential_source":{"file":"/run/inner"}}}"#).unwrap();
        assert_eq!(gcp_credential_files(&creds).unwrap(), vec!["/run/token".to_string(), "/run/inner".to_string()]);
        std::fs::write(&creds, r#"{"credential_source":{"url":"http://x"}}"#).unwrap();
        assert_eq!(refusal_reason(&gcp_credential_files(&creds).unwrap_err()), "its credential_source is not a shape this knows");
        std::fs::write(&creds, r#"{"credential_source":{"executable":{"command":"x"}}}"#).unwrap();
        assert_eq!(refusal_reason(&gcp_credential_files(&creds).unwrap_err()), "an executable credential source cannot be excluded from the shell");
        std::fs::write(dir.join("service_principal_entries.json"), r#"[{"client_id":"a","certificate":"/c.pem","certificateFile":""}]"#).unwrap();
        assert_eq!(azure_principal_files(&dir).unwrap(), vec!["/c.pem".to_string()]);
        std::fs::write(dir.join("service_principal_entries.json"), r#"[{"other":1}]"#).unwrap();
        assert_eq!(refusal_reason(&azure_principal_files(&dir).unwrap_err()), "the Azure service principal store is not a shape this knows");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_commands_and_configs() {
        let dir = scratch("ssh");
        let home = text(&dir);
        assert_eq!(ssh_command_files("ssh -i ~/.ssh/id -o IdentityFile=/k2 -p 22 host", &home, 0).unwrap(), vec![format!("{home}/.ssh/id"), "/k2".into()]);
        assert_eq!(ssh_command_files("\"$HOME/bin/ssh\" -ikey host", &home, 0).map_err(|r| refusal_reason(&r)).unwrap_err(), "an ssh command names an identity or configuration file by a relative path");
        assert_eq!(refusal_reason(&ssh_command_files("ssh -i $KEY host", &home, 0).unwrap_err()), "an ssh command uses a shell expansion that cannot be resolved here");
        assert_eq!(refusal_reason(&ssh_command_files("ssh 'x", &home, 0).unwrap_err()), "an ssh command holds an unterminated quotation");
        std::fs::create_dir_all(dir.join(".ssh/conf.d")).unwrap();
        std::fs::write(dir.join(".ssh/config"), "Host *\n  IdentityFile ~/.ssh/main\n  Include conf.d/*.conf\n").unwrap();
        std::fs::write(dir.join(".ssh/conf.d/a.conf"), "CertificateFile %d/.ssh/cert\n").unwrap();
        std::fs::write(dir.join(".ssh/conf.d/.hidden.conf"), "IdentityFile /nope\n").unwrap();
        assert_eq!(
            ssh_config_files(&dir.join(".ssh/config"), &home, 0, None).unwrap(),
            vec![format!("{home}/.ssh/main"), format!("{home}/.ssh/cert")]
        );
        std::fs::write(dir.join(".ssh/config"), "IdentityFile id_rsa\n").unwrap();
        assert_eq!(
            refusal_reason(&ssh_config_files(&dir.join(".ssh/config"), &home, 0, None).unwrap_err()),
            "an ssh_config names a key file by a relative path (resolved against whatever directory ssh runs in)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gitconfig_follows_includes_and_helpers() {
        let dir = scratch("git");
        let home = text(&dir);
        std::fs::write(dir.join("inc"), "[http]\n\tsslKey = /keys/client.key\n").unwrap();
        std::fs::write(
            dir.join(".gitconfig"),
            "[include]\n\tpath = inc\n[user]\n\tsigningKey = ~/.ssh/sign.pub\n[credential]\n\thelper = store --file ~/.git-creds\n\thelper = \"/opt/helper --x\"\n",
        )
        .unwrap();
        assert_eq!(
            gitconfig_files(Some(&dir.join(".gitconfig")), &home, 0, None).unwrap(),
            vec!["/keys/client.key".to_string(), format!("{home}/.ssh/sign"), format!("{home}/.git-creds"), "/opt/helper".into()]
        );
        std::fs::write(dir.join(".gitconfig"), "[http]\n\tcookieFile = cookies\n").unwrap();
        assert_eq!(refusal_reason(&gitconfig_files(Some(&dir.join(".gitconfig")), &home, 0, None).unwrap_err()), "a gitconfig http.cookieFile is a relative path");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jvm_kerberos_goauth() {
        let env = |name: &str| match name {
            "MAVEN_ARGS" => Some("-s /m/settings.xml".to_string()),
            "SBT_OPTS" => Some("-Dsbt.global.base=/sbt -ivy /ivy".to_string()),
            "JAVA_TOOL_OPTIONS" => Some("-Duser.home=/u".to_string()),
            _ => None,
        };
        let stores = jvm_build_stores(&env).unwrap();
        assert!(stores.contains(&"/m/settings.xml".to_string()));
        let joined = |base: &str, rest: &[&str]| rest.iter().fold(std::path::PathBuf::from(base), |at, part| at.join(part)).to_string_lossy().into_owned();
        assert!(stores.contains(&joined("/sbt", &[".credentials"])), "{stores:?}");
        assert!(stores.contains(&joined("/ivy", &[".credentials"])), "{stores:?}");
        assert!(stores.contains(&joined("/u", &[".m2", "settings.xml"])), "{stores:?}");
        let at = |name: &str| (name == "GRADLE_OPTS").then(|| "@args".to_string());
        assert_eq!(refusal_reason(&jvm_build_stores(&at).unwrap_err()), "GRADLE_OPTS names an @argument file");
        if cfg!(windows) {
            return;
        }
        assert_eq!(kerberos_locator(Some("DIR::/run/krb/tkt")).unwrap(), vec!["/run/krb/tkt".to_string(), "/run/krb".into()]);
        assert_eq!(kerberos_locator(Some("KEYRING:persistent:1")).unwrap(), Vec::<String>::new());
        assert_eq!(refusal_reason(&kerberos_locator(Some("FILE:tkt")).unwrap_err()), "a Kerberos ticket cache / keytab is named by a relative path");
        let go = goauth_files(Some("off; helper-x arg /abs"), "/h", &["/bin".to_string(), "/usr/bin".to_string()]).unwrap();
        assert_eq!(go.programs, vec!["/bin/helper-x".to_string(), "/usr/bin/helper-x".into(), "/abs".into()]);
        assert_eq!(refusal_reason(&goauth_files(Some("'x"), "/h", &[]).unwrap_err()), "GOAUTH holds an unterminated quotation");
    }

    #[test]
    fn credential_values_in_env() {
        let env = vec![
            ("HTTPS_PROXY".to_string(), "http://u:p@proxy:8080".to_string()),
            ("JAVA_TOOL_OPTIONS".to_string(), "-Djavax.net.ssl.trustStorePassword=changeit".to_string()),
            ("MAVEN_OPTS".to_string(), "-Dfoo.password=hunter2xx".to_string()),
            ("PLAIN".to_string(), "value".to_string()),
        ];
        let flagged = credential_env_vars(&env);
        assert!(flagged.contains(&"HTTPS_PROXY".to_string()));
        assert!(flagged.contains(&"MAVEN_OPTS".to_string()));
        assert!(!flagged.contains(&"JAVA_TOOL_OPTIONS".to_string()));
        assert!(!flagged.contains(&"PLAIN".to_string()));
    }

    #[test]
    fn store_links_and_reads() {
        let dir = scratch("store");
        let store = dir.join(".aws");
        std::fs::create_dir_all(store.join("sso")).unwrap();
        std::fs::write(store.join("credentials"), "x").unwrap();
        assert_eq!(credential_store_link(&store, "AWS (~/.aws)", &[], &[]).unwrap(), None);
        #[cfg(unix)]
        {
            crate::platform::symlink("/etc", store.join("sso/link")).unwrap();
            let refused = credential_store_link(&store, "AWS (~/.aws)", &[], &[]).unwrap_err();
            assert_eq!(refused.message, "the AWS (~/.aws) credential store on this machine holds a symbolic link inside it (at or under its \"sso\" entry), so the Bash sandbox cannot reliably exclude it \u{2014} a Bash-granting evaluation cannot run here; keep the store's contents in one plain directory (its root may be a link)");
            assert_eq!(credential_store_link(&store, "AWS", &["sso".to_string()], &[]).unwrap(), None);
            let linked = dir.join("linked");
            crate::platform::symlink(&store, &linked).unwrap();
            assert_eq!(credential_store_link(&linked, "AWS", &["sso".to_string()], &[]).unwrap(), Some(store.clone()));
        }
        assert_eq!(credential_store_link(&dir.join("missing/deeper"), "x", &[], &[]).unwrap(), None);
        assert_eq!(read_store(&store.join("credentials")).unwrap().as_deref(), Some("x"));
        assert_eq!(read_store(&store).unwrap(), None);
        assert_eq!(read_store(Path::new(NULL_DEVICE)).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_configs() {
        let dir = scratch("profile");
        std::fs::create_dir_all(dir.join("configs")).unwrap();
        std::fs::write(dir.join("configs/work.json"), r#"{"authentication":{"type":"oidc_federation","identity_token":{"source":"file","path":"/t"}}}"#).unwrap();
        std::fs::write(dir.join("configs/other.json"), r#"{"authentication":{"credentials_path":"/c.json"}}"#).unwrap();
        let mut files = anthropic_profile_files(&dir, None).unwrap();
        files.sort();
        let mut expected = vec![PathBuf::from("/c.json"), dir.join("credentials/work.json"), PathBuf::from("/t")];
        expected.sort();
        assert_eq!(files, expected);
        std::fs::write(dir.join("configs/bad.json"), r#"{"authentication":{"extra":1}}"#).unwrap();
        assert_eq!(refusal_reason(&anthropic_profile_files(&dir, None).unwrap_err()), "a profile config has an authentication block this cannot follow");
        assert_eq!(refusal_reason(&anthropic_profile_files(&dir, Some("../x")).unwrap_err()), "the selected Anthropic profile name leaves the configs directory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_and_probe_timeout() {
        assert!(glob_pattern("*.conf").is_match("a.conf"));
        assert!(!glob_pattern("*.conf").is_match("a/b.conf"));
        assert!(glob_pattern("[!x]y").is_match("ay"));
        let refused = with_timeout(ProbeKind::CredentialStore, Duration::from_millis(10), || {
            std::thread::sleep(Duration::from_millis(200));
            Ok(())
        })
        .unwrap_err();
        assert_eq!(refused.telemetry.as_deref(), Some("eval shell grant refused: credential store probe timed out"));
    }

    #[cfg(unix)]
    #[test]
    fn an_old_git_is_refused_by_its_version_and_no_git_is_fine() {
        use std::os::unix::fs::PermissionsExt;
        let old = scratch("old-git");
        let git = old.join("git");
        std::fs::write(&git, "#!/bin/sh\necho 'git version 2.30.1'\n").unwrap();
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let env = std::collections::BTreeMap::from([("PATH".to_string(), old.to_string_lossy().into_owned())]);
        let refusal = require_git_env_config(&env).unwrap_err();
        assert_eq!(
            refusal.message,
            "git 2.30 is too old for claude plugin eval: it ignores the environment configuration (GIT_CONFIG_COUNT, added in git 2.31) that switches off the repository's git hooks and helper programs for the run. Install git 2.31 or newer."
        );
        assert_eq!(refusal.telemetry.as_deref(), Some("eval: git too old for env-scoped config"));
        let none = scratch("no-git");
        let env = std::collections::BTreeMap::from([("PATH".to_string(), none.to_string_lossy().into_owned())]);
        assert!(require_git_env_config(&env).is_ok());
        let _ = std::fs::remove_dir_all(&old);
        let _ = std::fs::remove_dir_all(&none);
    }
}
