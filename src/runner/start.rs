use super::options::{self, js_number, Gh, Options};
use regex::Regex;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::LazyLock;
use std::time::Duration;

const USAGE_TAIL: &str = "Run 'claude self-hosted-runner --help' for usage.";
const STOP_GRACE_MS: f64 = 5000.0;
const POST_HOOK_MS: f64 = 60000.0;
pub(super) const PUSH_OUTCOME_MS: f64 = 30000.0;
const RELEASE_IN_FLIGHT_MS: f64 = 20000.0;
pub(super) const MARGIN_MS: f64 = 15000.0;
const BG_GRACE_MS: f64 = 60000.0;
const STARTUP_TIMEOUT_MS: f64 = 15.0 * 60000.0;
const CHECKOUT_HOOK_MS: f64 = 30.0 * 60000.0;
const BG_RESULT_GRACE_MS: f64 = 30000.0;
const POST_TURN_SETTLE_MS: f64 = 7000.0;
const MAX_LIFETIME_GRACE_MS: f64 = 900_000.0;
const REGISTER_TIMEOUT: Duration = Duration::from_millis(15000);

const GET_SECRET: &str = "get an environment secret, open claude.ai/admin-settings/cloud-environments. Under Self-hosted environments, choose New for a new environment, or Issue new key on an existing one's Configuration tab. That page calls the secret an environment key, which is not the same thing as a Claude Console environment key. Put only that value in the file passed to --environment-secret-file, or, with no such flag, in SELF_HOSTED_RUNNER_ENVIRONMENT_SECRET.";
const WORK_ORDER_NOTE: &str = "A runner that a spawn-runner hook starts needs the whole work order from the hook instead, never the environment secret.";

struct Secret {
    value: String,
    source: String,
}

struct Seen {
    seen: String,
    cure: Option<String>,
}

fn sa() -> String {
    format!("To {GET_SECRET}")
}

fn looks_wrong(secret: &str, now_s: f64) -> Option<Seen> {
    static PATTERNS: LazyLock<Vec<(Regex, &'static str, bool)>> = LazyLock::new(|| {
        vec![
            (Regex::new(r"^$").unwrap(), "It is empty or holds only whitespace.", true),
            (Regex::new(r"^(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*[^=\s]").unwrap(), "It looks like a NAME=value line, so keep only the value.", false),
            (Regex::new(r#"^["'`]"#).unwrap(), "It starts with a quote character, so remove the quotes around it.", false),
            (Regex::new(r"^(?:\.{0,2}/|~/|[A-Za-z]:[\\/])").unwrap(), "It looks like a file path. Replace the path with the secret itself, or, if the file at that path holds the secret, pass that path to --environment-secret-file instead.", false),
            (Regex::new(r"(?i)^bearer[ \t]").unwrap(), "It starts with the word Bearer, so keep only what follows it.", false),
            (Regex::new(r"[ \t]").unwrap(), "It has a space or a tab inside it, and a secret is one unbroken run of characters. Remove the spaces and tabs, or keep only the part that is the secret.", false),
            (Regex::new(r"^ccpool_").unwrap(), "It is the environment's ID, not its secret.", true),
        ]
    });
    let secret = sanitize_secret(secret);
    if let Some((_, seen, cure)) = PATTERNS.iter().find(|(pattern, _, _)| pattern.is_match(&secret)) {
        return Some(Seen { seen: seen.to_string(), cure: cure.then(sa) });
    }
    let stripped = strip_prefix(&secret);
    let another = || Seen {
        seen: "It looks like another Anthropic credential, not an environment secret.".to_string(),
        cure: Some(format!("This runner is for Claude Code's self-hosted environments, which need a Team or Enterprise plan on claude.ai. {}", sa())),
    };
    let cut = || Seen {
        seen: "It looks like an environment secret or a work order that was cut or altered in copying. If it is an environment secret, copy the whole value again from where you keep it. A runner that a spawn-runner hook starts needs the whole work order from the hook instead, never the environment secret.".to_string(),
        cure: Some(sa()),
    };
    if stripped == secret && secret.starts_with("sk-ant-") {
        return Some(another());
    }
    if stripped != secret && stripped.starts_with("eyJ") {
        match jwt_payload(&secret) {
            Some(Value::Object(_)) if !secret.ends_with('.') => {}
            _ => return Some(cut()),
        }
    }
    let role = jwt_role(&secret);
    if role.as_deref() == Some("pool_spawn") {
        return None;
    }
    if let Some(exp) = jwt_exp(&secret).filter(|exp| *exp > 0.0 && exp * 1000.0 < now_s * 1000.0) {
        let when = chrono::DateTime::from_timestamp(exp as i64, 0).map(|t| t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()).unwrap_or_default();
        return Some(Seen {
            seen: format!("It expired at {when} by this host's clock, so create a new one if the clock is right."),
            cure: Some(sa()),
        });
    }
    if role.as_deref() == Some("pool_member") && !secret.starts_with("sk-ant-") {
        return Some(cut());
    }
    None
}

fn sanitize_secret(text: &str) -> String {
    text.chars().filter(|c| *c == '\t' || ('\u{20}'..='\u{7e}').contains(c)).collect::<String>().trim().to_string()
}

fn strip_prefix(secret: &str) -> String {
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sk-ant-[a-z]+-").unwrap());
    PREFIX.replace(secret, "").into_owned()
}

pub(super) fn jwt_payload(token: &str) -> Option<Value> {
    use base64::Engine;
    let stripped = strip_prefix(token);
    let payload = stripped.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn jwt_role(token: &str) -> Option<String> {
    jwt_payload(token)?.get("ccr:role")?.as_str().map(str::to_string)
}

pub(super) fn jwt_exp(token: &str) -> Option<f64> {
    jwt_payload(token)?.get("exp")?.as_f64()
}

pub(super) fn token_email(token: &str) -> Option<String> {
    jwt_payload(token)?.get("act")?.get("email")?.as_str().map(str::to_string)
}

fn work_order_session(token: &str) -> Option<String> {
    jwt_payload(token)?.get("ccr:spawn_session_id")?.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

pub(super) fn write_debug_token(dir: &str, name: &str, token: &str, log: &Log) {
    use crate::platform::{DirBuilderExt, OpenOptionsExt};
    let written = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).and_then(|()| {
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(format!("{dir}/{name}"))?;
        file.write_all(token.as_bytes())
    });
    if let Err(error) = written {
        log.line(&format!("[runner:debug] failed to write {name} to {dir} (best-effort): {error}"));
    }
}

fn now_seconds() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub(super) fn duration(ms: f64) -> String {
    let total = (ms / 1000.0).round() as i64;
    let (hours, minutes, seconds) = (total / 3600, (total % 3600) / 60, total % 60);
    let mut parts = Vec::new();
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if minutes > 0 {
        parts.push(format!("{minutes}m"));
    }
    if seconds > 0 || parts.is_empty() {
        parts.push(format!("{seconds}s"));
    }
    parts.join(" ")
}

fn ms_setting(options: &Options, name: &str) -> f64 {
    match options.env(name) {
        Some(text) if !text.trim().is_empty() => {
            let n = js_number(&text);
            if n.is_finite() && n > 0.0 {
                n.floor()
            } else {
                0.0
            }
        }
        _ => 0.0,
    }
}

pub(super) fn iso_now() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn plain(text: &str) -> String {
    text.chars().map(|c| if c.is_control() && c != '\t' { ' ' } else { c }).collect()
}

#[derive(Clone)]
pub(super) struct Log {
    file: std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>>,
    debug: bool,
    captured: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
}

impl Log {
    pub(super) fn new(debug: bool) -> Log {
        Log { file: Default::default(), debug, captured: None }
    }

    #[cfg(test)]
    pub(super) fn quiet() -> Log {
        Log { file: Default::default(), debug: true, captured: Some(Default::default()) }
    }

    #[cfg(test)]
    pub(super) fn lines(&self) -> Vec<String> {
        self.captured.as_ref().map(|c| c.lock().unwrap().clone()).unwrap_or_default()
    }

    fn write(&self, line: &str, to_stdout: bool) {
        if let Some(captured) = &self.captured {
            captured.lock().unwrap().push(line.to_string());
            return;
        }
        if to_stdout {
            let mut out = std::io::stdout().lock();
            if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
                let _ = writeln!(std::io::stderr().lock(), "{line}");
            }
        } else {
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
        if let Some(file) = self.file.lock().unwrap().as_mut() {
            let _ = writeln!(file, "{line}");
        }
    }

    pub(super) fn line(&self, text: &str) {
        if self.captured.is_some() {
            return self.write(&plain(text), true);
        }
        self.write(&format!("{} [self-hosted-runner] {}", iso_now(), plain(text)), true);
    }

    pub(super) fn debug(&self, text: &str) {
        if !self.debug {
            return;
        }
        if self.captured.is_some() {
            return self.write(&plain(text), false);
        }
        self.write(&format!("{} [DEBUG] {}", iso_now(), plain(text)), false);
    }

    pub(super) fn stderr_line(&self, text: &str) {
        if self.captured.is_some() {
            return self.write(&plain(text), false);
        }
        self.write(&format!("{} [self-hosted-runner] {}", iso_now(), plain(text)), false);
    }

    pub(super) fn flush(&self) {
        if let Some(file) = self.file.lock().unwrap().as_mut() {
            let _ = file.flush();
        }
        let _ = std::io::stdout().flush();
    }
}

fn usage_error(message: &str) -> i32 {
    eprintln!("error: {}", plain(message));
    eprintln!("{USAGE_TAIL}");
    2
}

pub(super) fn errno_name(error: &std::io::Error) -> String {
    match crate::platform::errno(&error) {
        Some(1) => "EPERM",
        Some(2) => "ENOENT",
        Some(13) => "EACCES",
        Some(17) => "EEXIST",
        Some(20) => "ENOTDIR",
        Some(21) => "EISDIR",
        Some(28) => "ENOSPC",
        Some(30) => "EROFS",
        Some(libc::ELOOP) => "ELOOP",
        Some(libc::ENAMETOOLONG) => "ENAMETOOLONG",
        Some(libc::EADDRINUSE) => "EADDRINUSE",
        Some(libc::EADDRNOTAVAIL) => "EADDRNOTAVAIL",
        Some(libc::EAFNOSUPPORT) => "EAFNOSUPPORT",
        _ => "EIO",
    }
    .to_string()
}

pub(super) fn node_read_error(error: &std::io::Error, path: &str) -> String {
    match crate::platform::errno(&error) {
        Some(2) => format!("ENOENT: no such file or directory, open '{path}'"),
        Some(13) => format!("EACCES: permission denied, open '{path}'"),
        Some(21) => "EISDIR: illegal operation on a directory, read".to_string(),
        _ => format!("{}: {error}, open '{path}'", errno_name(error)),
    }
}

fn read_secret(options: &Options) -> Result<Secret, String> {
    if let Some(path) = options.pool_secret_file.as_deref() {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("Failed to read environment secret file {path} ({})", node_read_error(&error, path)))?;
        return Ok(Secret { value: text.trim().to_string(), source: format!("the file {path}") });
    }
    if let Some(value) = std::env::var("SELF_HOSTED_RUNNER_ENVIRONMENT_SECRET").ok().filter(|v| !v.is_empty()) {
        return Ok(Secret { value: value.trim().to_string(), source: "SELF_HOSTED_RUNNER_ENVIRONMENT_SECRET".into() });
    }
    if let Some(value) = std::env::var("SELF_HOSTED_RUNNER_POOL_SECRET").ok().filter(|v| !v.is_empty()) {
        eprintln!("[runner:warn] SELF_HOSTED_RUNNER_POOL_SECRET is deprecated; use SELF_HOSTED_RUNNER_ENVIRONMENT_SECRET");
        return Ok(Secret { value: value.trim().to_string(), source: "SELF_HOSTED_RUNNER_POOL_SECRET".into() });
    }
    Err("No environment secret provided. Use --environment-secret-file or set SELF_HOSTED_RUNNER_ENVIRONMENT_SECRET.".into())
}

fn check_base_dir(path: &str) -> Result<(), String> {
    let result = std::fs::create_dir_all(path).and_then(|_| {
        let c_path = std::ffi::CString::new(path).map_err(|_| crate::platform::errno_error(libc::EINVAL))?;
        // SAFETY: `c_path` is a valid NUL-terminated string for the call.
        if unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    });
    result.map_err(|error| {
        format!(
            "cannot create or write to base directory {path} ({}); pass --base-dir <writable path> or set SELF_HOSTED_RUNNER_BASE_DIR",
            errno_name(&error)
        )
    })
}

pub(super) fn agent_proxy_url(value: Option<String>, name: &str) -> Result<Option<reqwest::Url>, String> {
    let Some(text) = value else { return Ok(None) };
    let suffix = format!("Set {name} to your proxy's https:// URL (for example https://proxy.internal:3128) and restart the runner.");
    let Ok(parsed) = reqwest::Url::parse(text.trim()) else {
        return Err(format!("{name} cannot be parsed as a URL. {suffix}"));
    };
    if parsed.scheme() != "https" {
        return Err(format!(
            "{name} must use https://, also for a proxy on this machine: Claude Code sends this session's credentials to it and checks the proxy's certificate against the CAs the runner container trusts. {suffix}"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "{name} must not include a user name or password, because Claude Code signs in to the proxy with this session's own credentials. {suffix}"
        ));
    }
    Ok(Some(parsed))
}

fn watchdog(options: &Options, name: &str, flag: &str, default_ms: Option<f64>, mode: Mode) -> String {
    let value = options.env(name).filter(|v| !v.is_empty());
    let default_ms = default_ms.filter(|ms| *ms > 0.0);
    let Some(value) = value else {
        return match default_ms {
            Some(ms) => format!("{} (default)", duration(ms)),
            None => "disabled (not configured)".into(),
        };
    };
    let from = if options.env_set_by_flag.contains(name) { flag.to_string() } else { format!("env {name}") };
    let ms = ms_setting(options, name);
    if ms > 0.0 {
        return format!("{} (from {from})", duration(ms));
    }
    let zero = js_number(&value) == 0.0 && (mode != Mode::UnlessZero || !value.trim().is_empty());
    if let Some(default) = default_ms {
        if mode == Mode::Always || (mode == Mode::UnlessZero && !zero) {
            let why = if zero { "0 is not accepted" } else { "not a usable ms duration" };
            return format!("{} (default \u{2014} {from} ignored: {why})", duration(default));
        }
    }
    if zero {
        format!("disabled (from {from})")
    } else {
        format!("disabled (from {from} \u{2014} not a usable ms duration, treated as 0)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Plain,
    Always,
    UnlessZero,
}

fn leftover_hold(options: &Options, idle_explicit: bool) -> String {
    let Some(file) = options.env("SELF_HOSTED_RUNNER_HOLD_IDLE_FILE").filter(|v| !v.is_empty()) else {
        return "off (--hold-idle-file not set)".into();
    };
    let raw = options.env("SELF_HOSTED_RUNNER_MAX_HOLD_MS");
    let blank = raw.as_deref().map(|v| v.trim().is_empty()).unwrap_or(true);
    let source = if blank {
        "default"
    } else if options.env_set_by_flag.contains("SELF_HOSTED_RUNNER_MAX_HOLD_MS") {
        "from --max-hold-min"
    } else {
        "from env SELF_HOSTED_RUNNER_MAX_HOLD_MS"
    };
    let cap = if blank { 1440.0 * 60000.0 } else { ms_setting(options, "SELF_HOSTED_RUNNER_MAX_HOLD_MS") };
    if cap == 0.0 {
        return if source == "from --max-hold-min" {
            "off (--max-hold-min is 0)".into()
        } else {
            "off (env SELF_HOSTED_RUNNER_MAX_HOLD_MS is 0 or not a usable ms duration)".into()
        };
    }
    let idle = ms_setting(options, "SELF_HOSTED_RUNNER_SESSION_IDLE_MS");
    let tail = if idle == 0.0 {
        if idle_explicit {
            ", but holds nothing while --release-idle-session-min is off"
        } else {
            ", but holds nothing unless Anthropic's control plane sends a session an idle limit"
        }
    } else if cap <= idle {
        ", but holds nothing: the cap is not longer than --release-idle-session-min"
    } else {
        ""
    };
    format!("{file}, cap {} ({source}){tail}", duration(cap))
}

fn gh_reasons(options: &Options, own_binary: bool) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if options.capacity > 1 {
        reasons.push("capacity");
    }
    if std::env::var("SELF_HOSTED_RUNNER_AGENT_PROXY_URL").is_ok() || options.env("SELF_HOSTED_RUNNER_AGENT_PROXY_URL").is_some() {
        reasons.push("standalone_proxy");
    }
    if !own_binary {
        reasons.push("not_own_binary");
    }
    if crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") {
        reasons.push("essential_traffic_only");
    }
    if crate::tips::provider() != "firstParty" {
        reasons.push("third_party_provider");
    }
    if std::env::var("CLAUDE_CODE_CHILD_SESSION").is_ok_and(|v| !v.is_empty()) {
        reasons.push("started_by_claude_code");
    }
    reasons
}

pub(super) fn gh_reason_text(reason: &str) -> &'static str {
    match reason {
        "capacity" => "this runner runs with --capacity above 1, where one session could reach another session's repositories through that session's local port (run it with --capacity 1, and each runner on this machine under a Unix user of its own)",
        "standalone_proxy" => "this runner's sessions go through your own agent proxy (--agent-proxy-url, or the environment's relay mode), which does not carry it",
        "not_own_binary" => "sessions start through --exec-path or a command hook, and only this runner's own Claude Code is known to understand this setting (remove --exec-path or the command hook to get it)",
        "essential_traffic_only" => "nonessential traffic is disabled (CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC in this runner's environment)",
        "third_party_provider" => "this runner's environment selects a model provider other than Anthropic's own API (CLAUDE_CODE_USE_BEDROCK, another provider's switch or a gateway), and the built-in gh sends its requests to Anthropic",
        _ => "this runner was started from a Claude Code session's shell (CLAUDE_CODE_CHILD_SESSION is set in its environment), and Claude Code ignores the offer there (start the runner from a terminal that no Claude Code session opened, or unset that variable first)",
    }
}

fn gh_lines(options: &Options, own_binary: bool) -> Vec<String> {
    if options.use_anthropic_gh == Gh::Off {
        return Vec::new();
    }
    let reasons = gh_reasons(options, own_binary);
    if options.use_anthropic_gh == Gh::Default {
        if !reasons.is_empty() {
            return Vec::new();
        }
        return vec!["[runner] built-in gh: on by default. Where no gh is installed, sessions get Claude Code's built-in `gh api`, whose requests for github.com go through Anthropic; --use-anthropic-gh false turns it off. Run each runner on this machine under a Unix user of its own: sessions under one user could use each other's connection to GitHub.".into()];
    }
    if !reasons.is_empty() {
        let why: Vec<&str> = reasons.iter().map(|r| gh_reason_text(r)).collect();
        return vec![format!(
            "[runner:warn] --use-anthropic-gh is on, but no session of this runner will get Claude Code's built-in gh: {}. The runner starts all the same.",
            why.join("; ")
        )];
    }
    vec!["[runner] built-in gh: offered (--use-anthropic-gh / SELF_HOSTED_RUNNER_USE_ANTHROPIC_GH). Sessions with no gh installed, and not served by Anthropic-managed git, get Claude Code's built-in `gh api` (github.com's REST API only). Its requests go through Anthropic, which adds the GitHub credential, if any, that Anthropic holds for the session: in a person's own session, that person's GitHub sign-in. git is untouched, and an installed gh is left alone. Each session's \"built-in gh:\" lines say whether it was offered and set up.".into()]
}

fn quote_label(value: &str) -> String {
    options::quote(value)
}

pub(super) fn transport_message(error: &reqwest::Error) -> (String, Option<&'static str>) {
    use std::error::Error;
    let mut source: Option<&(dyn Error + 'static)> = error.source();
    let mut io: Option<&std::io::Error> = None;
    while let Some(inner) = source {
        if let Some(found) = inner.downcast_ref::<std::io::Error>() {
            io = Some(found);
            break;
        }
        source = inner.source();
    }
    let url = error.url().map(|u| u.to_string());
    let host_port = error.url().and_then(|u| u.host_str().map(|h| format!("{h}:{}", u.port_or_known_default().unwrap_or(0))));
    if error.is_timeout() {
        return ("timeout of 15000ms exceeded".into(), Some("ECONNABORTED"));
    }
    if let Some(io) = io {
        if matches!(io.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
            return (io.to_string(), Some("EMFILE"));
        }
        let code = match io.kind() {
            std::io::ErrorKind::ConnectionRefused => Some(("ECONNREFUSED", "connect")),
            std::io::ErrorKind::ConnectionReset => Some(("ECONNRESET", "read")),
            std::io::ErrorKind::TimedOut => Some(("ETIMEDOUT", "connect")),
            _ => None,
        };
        if let (Some((code, verb)), Some(target)) = (code, host_port.as_ref()) {
            let ip = error.url().and_then(|u| u.host_str().map(|h| h == "localhost").filter(|l| *l)).map(|_| "127.0.0.1".to_string());
            let shown = match ip {
                Some(ip) => format!("{ip}:{}", target.rsplit(':').next().unwrap_or("")),
                None => target.clone(),
            };
            return (format!("{verb} {code} {shown}"), Some(code));
        }
    }
    if error.is_connect() {
        if let Some(url) = url {
            let _ = url;
        }
        let host = error.url().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
        return (format!("getaddrinfo ENOTFOUND {host}"), Some("ENOTFOUND"));
    }
    (error.to_string(), None)
}

fn connectivity_hint(url: &str, code: Option<&str>) -> Option<String> {
    let code = code?;
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let shown = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let what = match code {
        "ECONNREFUSED" => format!("the connection could not be opened (ECONNREFUSED); check that outbound connections to {shown} are allowed. If outbound traffic here must go through a proxy, set HTTPS_PROXY for the runner."),
        _ => return None,
    };
    Some(format!("[runner:warn] connectivity: {shown} \u{2014} {what} See https://code.claude.com/docs/en/self-hosted-environments-deploy#network-requirements"))
}

pub(super) fn server_message(body: &Value) -> Option<String> {
    let message = body.get("error")?.get("message")?.as_str()?;
    static SECRET_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\btoken\S*").unwrap());
    let shown = SECRET_WORD.replace_all(message, "[REDACTED]").into_owned();
    (shown.chars().count() <= 1024 && !shown.contains('\n')).then_some(shown)
}

#[derive(Default)]
struct RegisterFailure {
    message: String,
    status: Option<u16>,
    auth: bool,
    disabled_by_org: bool,
    transport_code: Option<&'static str>,
    error_type: Option<String>,
    error_reason: Option<String>,
    server: Option<String>,
}

fn failure_for(status: u16, body: &Value) -> RegisterFailure {
    let error = super::api::check(status, body, "RegisterRunner").err().unwrap_or_default();
    RegisterFailure {
        message: error.message,
        status: Some(status),
        auth: error.auth,
        disabled_by_org: status == 403 && body.pointer("/error/resource").and_then(Value::as_str) == Some("self_hosted_runners_disabled_by_org"),
        transport_code: None,
        error_type: error.error_type,
        error_reason: error.error_reason,
        server: error.server_message,
    }
}

fn auth_failure_line(failure: &RegisterFailure, secret: &Secret) -> Option<String> {
    let status = failure.status?;
    let value = sanitize_secret(&secret.value);
    let wrong = looks_wrong(&value, now_seconds());
    let is_another = wrong.as_ref().is_some_and(|w| w.seen.starts_with("It looks like another Anthropic credential"));
    let pool_spawn = jwt_role(&value).as_deref() == Some("pool_spawn");
    if !((status == 401 && !pool_spawn) || (status == 403 && is_another)) {
        return None;
    }
    let member = jwt_role(&value).as_deref() == Some("pool_member") && jwt_exp(&value).unwrap_or(0.0) > 0.0;
    let (seen, cure) = match wrong {
        Some(w) => (w.seen, w.cure),
        None if member => (
            "It has not expired by this host's clock. Check that --api-url and the clock are right. If they are, it may have been shortened or altered in copying, so create a new one.".to_string(),
            Some(sa()),
        ),
        None => (
            "The runner cannot tell what is wrong with it. Check that --api-url is right. If a proxy puts the credential on the request, check the one the proxy holds and leave this one as it is.".to_string(),
            Some(format!("Otherwise, to {GET_SECRET} {WORK_ORDER_NOTE}")),
        ),
    };
    let both = [Some(seen), cure].into_iter().flatten().collect::<Vec<_>>().join(" ");
    Some(format!(
        "RegisterRunner auth failed \u{2014} the server did not accept this runner's credential (HTTP {status}). It was read from {}. {both} ({})",
        secret.source, failure.message
    ))
}

fn lock_to_account_hint(message: &str) -> String {
    if !message.contains("lock_to_account_id") {
        return String::new();
    }
    let what = "lock_to_account_id is the value of --lock-to-account / SELF_HOSTED_RUNNER_LOCK_TO_ACCOUNT";
    if message.contains("is not a member") || message.contains("must be a user_") {
        format!(" ({what}; it must be the user_<id> or email address of a member of the organization that owns this environment)")
    } else {
        format!(" ({what})")
    }
}

pub(super) fn headers(secret: &str) -> reqwest::header::HeaderMap {
    use reqwest::header::{HeaderMap, HeaderValue};
    let mut map = HeaderMap::new();
    let mut put = |name: &'static str, value: String| {
        if let Ok(value) = HeaderValue::from_str(&value) {
            map.insert(name, value);
        }
    };
    put("accept", "application/json, text/plain, */*".into());
    put("content-type", "application/json".into());
    put("user-agent", crate::bridge::api::user_agent());
    put("authorization", format!("Bearer {secret}"));
    put("anthropic-version", "2023-06-01".into());
    put("x-self-hosted-runner-version", crate::config::VERSION.to_string());
    map
}

enum Attempt {
    Registered(Value, Option<String>),
    Failed(RegisterFailure),
}

async fn register_once(client: &reqwest::Client, options: &Options, secret: &str, label: &str, capabilities: &[&str]) -> Attempt {
    let mut body = json!({
        "runner_version": crate::config::VERSION,
        "capabilities": capabilities,
        "use_anthropic_git_proxy": options.use_anthropic_git_proxy,
        "server_auto_mode_lists": match options.server_auto_mode_lists.as_str() {
            "all" => "SERVER_AUTO_MODE_LISTS_ALL",
            "none" => "SERVER_AUTO_MODE_LISTS_NONE",
            _ => "SERVER_AUTO_MODE_LISTS_NO_ALLOW",
        },
    });
    if !label.is_empty() {
        body["client_label"] = json!(label);
    }
    if let Some(account) = options.lock_to_account.as_deref().filter(|a| !a.is_empty()) {
        body["lock_to_account_id"] = json!(account);
    }
    let url = format!("{}/v1/code/runners/self-hosted/runners/register", options.api_url.trim_end_matches('/'));
    let response = client.post(&url).headers(headers(secret)).timeout(REGISTER_TIMEOUT).json(&body).send().await;
    match response {
        Err(error) => {
            let (message, code) = transport_message(&error);
            Attempt::Failed(RegisterFailure { message, transport_code: code, ..Default::default() })
        }
        Ok(response) => {
            let status = response.status().as_u16();
            let date = response.headers().get("date").and_then(|v| v.to_str().ok()).map(str::to_string);
            let text = response.text().await.unwrap_or_default();
            let data: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            if status >= 500 {
                return Attempt::Failed(RegisterFailure { message: format!("Request failed with status code {status}"), status: Some(status), ..Default::default() });
            }
            if (200..300).contains(&status) {
                let id = data.get("runner_id").and_then(Value::as_str).unwrap_or("");
                static SAFE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]+$").unwrap());
                if id.len() > 256 || !SAFE.is_match(id) {
                    return Attempt::Failed(RegisterFailure { message: "Invalid runner_id: contains unsafe characters or exceeds 256 characters".into(), ..Default::default() });
                }
                return Attempt::Registered(data, date);
            }
            Attempt::Failed(failure_for(status, &data))
        }
    }
}

fn retryable(failure: &RegisterFailure) -> bool {
    match failure.status {
        None => failure.message != "Invalid runner_id: contains unsafe characters or exceeds 256 characters",
        Some(429) => true,
        Some(status) => status >= 500,
    }
}

pub(super) fn warn_expiry(secret: &str, role: &str, log: &Log) {
    if jwt_role(secret).as_deref() != Some("pool_member") {
        return;
    }
    let Some(expires) = jwt_exp(secret).and_then(|exp| chrono::DateTime::from_timestamp(exp as i64, 0)) else { return };
    let left = expires.timestamp() as f64 - now_seconds();
    if left > 0.0 && left <= 30.0 * 86400.0 {
        log.line(&format!("[runner:warn] The environment secret that this {role} uses expires at {} by this host's clock. Unless a proxy replaces it on the way to the server, issue a new key and restart this {role} before then.", expires.format("%Y-%m-%dT%H:%M:%S%.3fZ")));
    }
}

pub(super) fn write_check(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = dir.join(format!(".runner-write-check-{}", uuid::Uuid::new_v4()));
    let mut out = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&file)?;
    let result = out.write_all(b"1");
    drop(out);
    result.and(std::fs::remove_file(file))
}

fn register_again(failure: &RegisterFailure, attempt: u64, work_order: bool) -> bool {
    retryable(failure) && (work_order || attempt < 5)
}

fn exec_problem(path: &std::path::Path) -> Option<String> {
    if !path.is_absolute() {
        return None;
    }
    match std::fs::metadata(path) {
        Ok(meta) if !meta.is_file() => Some("is not a file".into()),
        Ok(_) if !is_executable(path) => Some("cannot be executed by this user (EACCES)".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some("does not exist (ENOENT)".into()),
        _ => None,
    }
}

pub(super) async fn check_hook(dir: &str, name: &'static str, log: &Log) -> Result<Option<std::path::PathBuf>, String> {
    let path = std::path::Path::new(dir).join(name);
    let shown = path.display().to_string();
    let check = tokio::task::spawn_blocking(move || {
        match std::fs::metadata(&path) {
            Ok(meta) if !meta.is_file() => Err(("is there but is not a regular file".into(), "Correct it.")),
            Ok(_) if is_executable(&path) => Ok(Some(path)),
            Ok(_) => Err(("is there but is not marked as executable".into(), "Make it executable (chmod +x). For a Kubernetes ConfigMap or Secret volume, set defaultMode: 0755.")),
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => Ok(None),
            Err(error) => Err((format!("could not be looked at ({})", errno_name(&error)), "Correct it.")),
        }
    });
    match tokio::time::timeout(Duration::from_secs(60), check).await {
        Ok(Ok(Ok(found))) => Ok(found),
        Ok(Ok(Err((reason, fix)))) => {
            let consequence = match name {
                "command" => "sessions start without it",
                "checkout" => "the runner fetches each session's repositories with its own git instead",
                _ => "it is not run when a session ends",
            };
            let restart = if name == "command" { " Then restart the runner." } else { "" };
            log.line(&format!("[runner:warn] the hook {shown} {reason}, so {consequence}. {fix}{restart} If this is on purpose, rename it and this warning stops."));
            Ok(None)
        }
        _ => Err(format!("could not check the hooks directory {dir} in 60 seconds (check NFS/CSI mount health)")),
    }
}

pub async fn run(args: &[String]) -> i32 {
    std::env::remove_var("CLAUDE_CODE_REMOTE_SDK_URL");
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{}", crate::bundled_assets::SELF_HOSTED_RUNNER_HELP.text());
        return 0;
    }
    let options = match options::parse(args) {
        Ok(options) => options,
        Err(message) => return usage_error(&message),
    };
    let checked = (|| -> Result<(Secret, Option<reqwest::Url>, Option<super::egress::Configured>), String> {
        let configured = super::egress::configured(options.proxy_authorization_command.as_deref(), options.proxy_authorization_file.as_deref())?;
        let egress = configured.is_some();
        let name = if options.env_set_by_flag.contains("SELF_HOSTED_RUNNER_AGENT_PROXY_URL") {
            "--agent-proxy-url"
        } else {
            "SELF_HOSTED_RUNNER_AGENT_PROXY_URL"
        };
        let proxy = agent_proxy_url(options.env("SELF_HOSTED_RUNNER_AGENT_PROXY_URL"), name)?;
        if options.nested_model_access && egress {
            return Err("--nested-model-access cannot be combined with --proxy-authorization-command / --proxy-authorization-file: the runner might send nested model calls past that proxy. Remove one of the two.".into());
        }
        if options.nested_model_access && std::env::var("ANTHROPIC_UNIX_SOCKET").is_ok_and(|v| !v.is_empty()) {
            return Err("--nested-model-access cannot be used while ANTHROPIC_UNIX_SOCKET is set in the runner's environment: sessions would send their model calls through that socket, but the runner would send nested model calls straight to Anthropic's API. Unset ANTHROPIC_UNIX_SOCKET or turn off --nested-model-access.".into());
        }
        if proxy.is_some() && egress {
            return Err(format!("{name} cannot be combined with --proxy-authorization-command / --proxy-authorization-file: sessions would reach that proxy without the egress listener. Remove one of the two."));
        }
        let secret = read_secret(&options)?;
        check_base_dir(&options.base_dir)?;
        if options.capacity > 1 {
            super::session::repo_folders::above_capacity_one_check(&options.repository_folders, std::path::Path::new(&options.base_dir))?;
        } else if !options.repository_folders.is_empty() {
            super::session::repo_folders::startup_check(&options.repository_folders, &repository_folder_places(&options))?;
        }
        Ok((secret, proxy, configured))
    })();
    let (secret, proxy, egress) = match checked {
        Ok(found) => found,
        Err(message) => return usage_error(&message),
    };
    let debug = options.log_level == "debug";
    let log = Log::new(debug);
    if let Some(path) = options.log_file.as_deref() {
        match std::fs::OpenOptions::new().create(true).append(true).open(path) {
            Ok(file) => *log.file.lock().unwrap() = Some(file),
            Err(error) => eprintln!("{} [runner:warn] log-file write failed ({error}); continuing stdout-only", iso_now()),
        }
    }
    if std::env::var("SELF_HOSTED_RUNNER_SIGKILL_TIMEOUT_MS").is_ok() {
        log.line("[runner:fatal] SELF_HOSTED_RUNNER_SIGKILL_TIMEOUT_MS was renamed to SELF_HOSTED_RUNNER_SESSION_STOP_GRACE_MS. It controls how long to wait for the Claude process to exit cleanly after a session ends, before force-killing it. The post-session hook runs after this.");
        return 1;
    }
    for name in ["RUNNER_RELEASE_IDLE_SESSION_MIN", "SELF_HOSTED_RUNNER_RELEASE_IDLE_SESSION_MIN", "SELF_HOSTED_RUNNER_SESSION_IDLE_MIN", "SELF_HOSTED_RUNNER_SESSION_IDLE_SEC"] {
        if std::env::var(name).is_ok() {
            log.line(&format!(
                "[runner:warn] {name} is set but is not a setting this runner reads \u{2014} it is being IGNORED. The session idle-release window is configured with --release-idle-session-min <minutes> (or env SELF_HOSTED_RUNNER_SESSION_IDLE_MS, in milliseconds)."
            ));
        }
    }
    let ms = |name: &str, default: f64| {
        let value = ms_setting(&options, name);
        if value > 0.0 {
            value
        } else {
            default
        }
    };
    let drain_wait = if options.env("SELF_HOSTED_RUNNER_DRAIN_WAIT_MS").is_some_and(|v| !v.is_empty()) {
        ms_setting(&options, "SELF_HOSTED_RUNNER_DRAIN_WAIT_MS")
    } else {
        ms_setting(&options, "SELF_HOSTED_RUNNER_DRAIN_WAIT_BG_TASKS_MS")
    };
    let push = if options.push_outcome_on_release == Some(true) { PUSH_OUTCOME_MS } else { 0.0 };
    let budget = ((ms("SELF_HOSTED_RUNNER_SESSION_STOP_GRACE_MS", STOP_GRACE_MS) + ms("SELF_HOSTED_RUNNER_POST_SESSION_HOOK_TIMEOUT_MS", POST_HOOK_MS) + drain_wait + push + MARGIN_MS) / 1000.0).ceil() as i64;
    let mut budget_line = format!(
        "[runner] This runner needs up to {budget}s to stop the Claude process and run the post-session hook on shutdown, and force-exits after {budget}s (a session release already in flight when shutdown begins can add up to {}s, normally well under 1s, before the runner deregisters). Configure your process supervisor's stop timeout to at least {budget}s (e.g. terminationGracePeriodSeconds on Kubernetes, stop_grace_period on Docker Compose, TimeoutStopSec on systemd, or your platform's equivalent).",
        (RELEASE_IN_FLIGHT_MS / 1000.0) as i64
    );
    if push > 0.0 {
        budget_line.push_str(" A --push-outcome-on-release push that is still running keeps the runner up until it ends, 15 minutes at most. The sessions wait for it only as long as this budget allows, but only a longer stop timeout lets that push finish.");
    }
    log.line(&budget_line);
    let defer = ms_setting(&options, "SELF_HOSTED_RUNNER_DEFER_SHUTDOWN_MAX_MS");
    let idle = ms_setting(&options, "SELF_HOSTED_RUNNER_SESSION_IDLE_MS");
    let idle_explicit = options.env("SELF_HOSTED_RUNNER_SESSION_IDLE_MS").is_some_and(|v| !v.is_empty());
    let defer_line = (defer > 0.0).then(|| {
        let ceiling = drain_wait.max(BG_GRACE_MS) + MARGIN_MS;
        let early = if idle > 0.0 {
            format!("each is released (parked, resumable) once its user has been idle {} (--release-idle-session-min)", duration(idle))
        } else {
            super::work::early_release_words(idle_explicit).to_string()
        };
        format!(
            "[runner] --defer-shutdown-max-min is set ({}): the FIRST shutdown signal does not start that {budget}s budget \u{2014} the runner stops taking work but keeps serving the attached sessions; {early}, and the runner exits as soon as it holds no session; {} after the signal every remaining session is released at once and anything still attached {} later is drained. If your supervisor's stop timeout ends first, every still-attached session is killed WITHOUT its post-session hook or deregister and is requeued to another runner about a minute later. Size the stop timeout to at least {}s (M + post-ceiling grace + the budget above). A second signal drains immediately.",
            duration(defer),
            duration(defer),
            duration(ceiling),
            ((defer + ceiling) / 1000.0).ceil() as i64 + budget
        )
    });
    if let Some(line) = &defer_line {
        log.line(line);
    }
    let watch = |name: &str, flag: &str, default: Option<f64>, mode: Mode| watchdog(&options, name, flag, default, mode);
    let idle_note = if idle_explicit { "" } else { " unless Anthropic's control plane sends a session an idle limit" };
    log.line(&format!(
        "[runner] watchdog config: idle-release={}{idle_note}; startup-timeout={}; kill-session-after={}; exit-if-unused={}; defer-shutdown-max={}; checkout-hook-timeout={}; bg-result-grace={}; post-turn-settle={}; leftover-hold={}; drain-marker-file={}",
        watch("SELF_HOSTED_RUNNER_SESSION_IDLE_MS", "--release-idle-session-min", None, Mode::Plain),
        watch("SELF_HOSTED_RUNNER_STARTUP_TIMEOUT_MS", "--startup-timeout-min", Some(STARTUP_TIMEOUT_MS), Mode::Plain),
        watch("SELF_HOSTED_RUNNER_MAX_LIFETIME_MS", "--kill-session-after-min", None, Mode::Plain),
        watch("SELF_HOSTED_RUNNER_IDLE_SHUTDOWN_MS", "--exit-if-unused-min", None, Mode::Plain),
        watch("SELF_HOSTED_RUNNER_DEFER_SHUTDOWN_MAX_MS", "--defer-shutdown-max-min", None, Mode::Plain),
        watch("SELF_HOSTED_RUNNER_CHECKOUT_HOOK_TIMEOUT_MS", "--checkout-hook-timeout-min", Some(CHECKOUT_HOOK_MS), Mode::UnlessZero),
        watch("SELF_HOSTED_RUNNER_BG_RESULT_GRACE_MS", "SELF_HOSTED_RUNNER_BG_RESULT_GRACE_MS", Some(BG_RESULT_GRACE_MS), Mode::Always),
        watch("SELF_HOSTED_RUNNER_POST_TURN_SETTLE_MS", "SELF_HOSTED_RUNNER_POST_TURN_SETTLE_MS", Some(POST_TURN_SETTLE_MS), Mode::Always),
        leftover_hold(&options, idle_explicit),
        options.env("SELF_HOSTED_RUNNER_DRAIN_MARKER_FILE").filter(|v| !v.is_empty()).unwrap_or_else(|| "unset".into()),
    ));
    let source = if options.remove_session_state { "--remove-session-state / SELF_HOSTED_RUNNER_REMOVE_SESSION_STATE" } else { "default" };
    let source = if !options.remove_session_state { "default" } else { source };
    if options.remove_session_state {
        log.line(&format!("[runner] per-session state: REMOVED at session end ({source}) \u{2014} each session's _sessions/<id>.claude-config, .tool-server-config, .uploads, .gitconfig, .disk-mark, .environment-setup and <id>/ are deleted when it ends, best-effort"));
    } else {
        log.line(&format!("[runner] per-session state: KEPT at session end ({source}) \u{2014} each session's _sessions/<id>.claude-config, .tool-server-config, .uploads, .gitconfig, .disk-mark, .environment-setup and <id>/ stay under {} until the disk is recycled", options.base_dir));
    }
    let nested_source = if options.diff_finds_nested_repository { "--diff-finds-nested-repository / SELF_HOSTED_RUNNER_DIFF_FINDS_NESTED_REPOSITORY" } else { "the default" };
    if options.diff_finds_nested_repository {
        log.line(&format!("[runner] changes in a repository cloned into a sub-folder: SHOWN ({nested_source}) \u{2014} for a session started with no repository, the web session's Changes pane may show one repository under the session's working folder, only while the session's tool sandbox is off; while a repository is in that folder itself or in a folder above it the pane stays empty, sandbox on or off; a refusal is reported, with the session's id and the reason, in a \"[changes pane] repository not shown\" line in this log"));
    } else {
        log.line(&format!("[runner] changes in a repository cloned into a sub-folder: NOT SHOWN ({nested_source}) \u{2014} for a session started with no repository, the web session's Changes pane may show only a repository in the session's working folder itself or in a folder above it; --diff-finds-nested-repository shows one in a sub-folder instead; its --help entry says what that costs"));
    }
    if options.nested_model_access {
        log.line(&format!(
            "[runner] nested model access: ON (--nested-model-access / SELF_HOSTED_RUNNER_NESTED_MODEL_ACCESS) \u{2014} a Claude Code that a session's commands start can use the model as the session's owner, for up to {} model calls a session, on these models only: {}; those calls are not recorded in the session",
            options.nested_model_call_budget,
            options.nested_model_allow.clone().unwrap_or_default().join(", ")
        ));
    }
    if !options.repository_folders.is_empty() {
        if options.capacity > 1 {
            log.line("[runner:warn] --repository-folder does nothing at --capacity above 1: sessions get worktrees of their own");
        } else {
            let shown: Vec<String> = options.repository_folders.iter().map(|entry| quote_label(&super::session::repo_folders::shown(entry))).collect();
            log.line(&format!("[runner] repositories in folders of the operator's (--repository-folder): {}", shown.join(", ")));
        }
    }
    if options.use_anthropic_git_proxy {
        if options.capacity > 1 {
            log.line("[runner:fatal] --use-anthropic-git-proxy requires --capacity 1 (the proxy URL is per-session and linked worktrees share origin). Omit --use-anthropic-git-proxy or set --capacity 1.");
            return 1;
        }
        if std::env::var("CLAUDE_RUNNER_TRUST_CANONICAL_PREWARM").is_ok_and(|v| !v.is_empty()) && ms_setting(&options, "SELF_HOSTED_RUNNER_DRAIN_GRACE_MS") > 0.0 {
            log.line("[runner:fatal] CLAUDE_RUNNER_TRUST_CANONICAL_PREWARM requires --drain-grace-sec 0 (one-shot). With drain-grace > 0 a second session could reuse this VM after the first's child wrote to the canonical .git/, and the skip would bypass the cross-session-isolation sanitize for an untrusted canonical. Unset the env var or set --drain-grace-sec 0.");
            return 1;
        }
        let found = git_version();
        let usable = found.as_ref().is_some_and(|v| (v.0, v.1) >= (2, 32));
        if !usable {
            log.line(&format!(
                "[runner:fatal] --use-anthropic-git-proxy requires git >= 2.32 (found {}). Older git silently ignores GIT_CONFIG_GLOBAL, which this mode relies on for cross-session isolation.",
                found.as_ref().map(|v| v.2.clone()).filter(|v| !v.is_empty()).unwrap_or_else(|| "<none>".into())
            ));
            return 1;
        }
        let global = std::env::var("GIT_CONFIG_GLOBAL").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| format!("{}/.gitconfig", crate::platform::home_string()));
        if let Ok(meta) = std::fs::metadata(&global) {
            use std::os::unix::fs::FileTypeExt;
            let kind = meta.file_type();
            if kind.is_char_device() || kind.is_block_device() {
                log.line(&format!("[runner:fatal] --use-anthropic-git-proxy requires a writable global git config, but GIT_CONFIG_GLOBAL resolves to {global} which is not a regular file. The proxy flag writes its credential helper there and restores it at each session start. Unset GIT_CONFIG_GLOBAL or point it at a regular file path."));
                return 1;
            }
        }
    }
    if options.configure_git {
        if let Some(why) = super::configure_git::check_git(&log) {
            log.line(&format!("[runner:fatal] --configure-git failed: {why}."));
            return 1;
        }
    }
    if let Err(error) = write_check(std::path::Path::new(&options.base_dir)) {
        log.line(&format!("[runner:fatal] could not write to the base directory {} ({error})", options.base_dir));
        return 1;
    }
    let temp = crate::platform::temp_base();
    if let Err(error) = write_check(&temp) {
        log.line(&format!("[runner:fatal] No usable temporary folder: {} ({error}). Make it writable for this runner's user, or set CLAUDE_CODE_TMPDIR to a directory that this user can write.", temp.display()));
        return 1;
    }
    warn_expiry(&secret.value, "runner", &log);
    let exec_path = options.exec_path.clone().filter(|p| !p.is_empty());
    if let Some(path) = &exec_path {
        let file = std::path::PathBuf::from(path);
        let check = tokio::task::spawn_blocking(move || exec_problem(&file));
        if let Ok(Ok(Some(reason))) = tokio::time::timeout(Duration::from_secs(60), check).await {
            log.line(&format!("[runner:warn] --exec-path (or SELF_HOSTED_RUNNER_EXEC_PATH) names {path}, which {reason}. Sessions start through it, so while that is so every session on this runner fails at its start."));
        }
    }
    let hooks_dir = options.env("SELF_HOSTED_RUNNER_HOOKS_DIR").filter(|v| !v.is_empty());
    let mut command_hook = None;
    if let Some(dir) = hooks_dir.as_deref() {
        let directory = tokio::time::timeout(Duration::from_secs(60), tokio::fs::metadata(dir)).await;
        if directory.is_err() {
            log.line(&format!("[runner:fatal] could not check the hooks directory {dir} in 60 seconds (check NFS/CSI mount health)"));
            return 1;
        }
        let problem = match directory {
            Ok(Ok(meta)) if meta.is_dir() => None,
            Ok(Ok(_)) => Some("is not a directory".to_string()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Some("does not exist".to_string()),
            Ok(Err(e)) => Some(format!("could not be looked into ({})", errno_name(&e))),
            Err(_) => unreachable!(),
        };
        if let Some(reason) = problem {
            log.line(&format!("[runner:warn] the hooks directory {dir} {reason}, so no hooks are run from it. Correct the directory and restart the runner, or drop --hooks-dir (SELF_HOSTED_RUNNER_HOOKS_DIR) if you use no hooks."));
        }
        for name in ["command", "checkout", "post-session"] {
            if name == "command" && exec_path.is_some() {
                continue;
            }
            match check_hook(dir, name, &log).await {
                Ok(found) if name == "command" => command_hook = found,
                Ok(_) => {}
                Err(message) => {
                    log.line(&format!("[runner:fatal] {message}"));
                    return 1;
                }
            }
        }
    }
    let mut exec_shown = exec_path.clone();
    if let Some(hook) = &command_hook {
        exec_shown = Some(hook.to_string_lossy().into_owned());
        log.line(&format!("[runner:hook] using command hook {}", hook.display()));
    }
    let own = std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let exec_display = exec_shown.clone().unwrap_or_else(|| own.clone());
    if options.diff_finds_nested_repository {
        if let Some(path) = &exec_shown {
            log.line(&format!("[runner] --diff-finds-nested-repository is on and sessions start through {path}. If that is a script, it must put nothing before \"$@\" when it starts Claude Code (options after \"$@\" are fine): with an option of its own first, this option is off for the session; the session still runs, and this log then has a \"[changes pane] repository not shown\" line. The Claude Code it starts must be this runner's release or later; an older one exits with \"unknown option '--runner-declares=\u{2026}'\". See \"Pass every argument through\" in the operator guide."));
        }
    }
    let own_binary = exec_shown.is_none();
    for line in gh_lines(&options, own_binary) {
        log.line(&line);
    }
    log.line(&format!("Connecting to {} (capacity={}, baseDir={}, execPath={exec_display})", options.api_url, options.capacity, options.base_dir));
    if options.capacity > 1 && work_order_session(&secret.value).is_some() {
        log.line(&format!(
            "[runner:warn] --capacity {} has no effect on a session-bound runner: this work order is bound to one session, so this runner will serve exactly one session and the extra {} slot(s) will not be used. To run multiple concurrent sessions for the same account per runner, register a fixed-fleet runner with the environment secret \u{2014} see docs/self-hosted-runners-guide.md \u{a7} \"Get started\".",
            options.capacity,
            options.capacity - 1
        ));
    }
    if let Some(warning) = looks_wrong(&secret.value, now_seconds()).map(|seen| {
        format!(
            "[runner:warn] The credential this runner was given looks wrong. It was read from {}. {} The runner will still try to register, because a proxy may replace it on the way, and only the server can say whether what arrives is valid.",
            secret.source, seen.seen
        )
    }) {
        log.line(&warning);
    }
    if let Some(url) = &proxy {
        let direct = options.no_agent_proxy_session_tokens;
        let registers_through = !direct && options.api_url.starts_with("https://");
        log.line(&format!(
            "[runner:warn] Every session on this runner goes through the agent proxy at {}//{}. {}",
            format!("{}:", url.scheme()),
            url.host_str().map(|h| match url.port() { Some(p) => format!("{h}:{p}"), None => h.to_string() }).unwrap_or_default(),
            if registers_through {
                "The runner registers through it too, so it cannot start while the proxy is down. "
            } else {
                "The runner registers directly, so it and its sessions hold real tokens. "
            }
        ));
    }
    if let Some(dir) = options.debug_token_dir.as_deref() {
        match std::fs::DirBuilder::new().recursive(true).create(dir) {
            Ok(()) => log.line(&format!("[runner:debug] debug token dir ready: {dir}")),
            Err(error) => log.line(&format!("[runner:debug] failed to create debug token dir (best-effort): {error}")),
        }
    }
    let egress = match egress {
        Some(configured) => match super::egress::start(&configured, &log).await {
            Ok(listener) => Some(listener),
            Err(error) => {
                log.line(&format!("[runner:fatal] could not start the proxy-authorization listener: {error}"));
                log.flush();
                return 1;
            }
        },
        None => None,
    };
    let capabilities: Vec<&str> = if exec_shown.is_some() { Vec::new() } else { vec!["added_folder_plugins_follow_setting_sources"] };
    log.debug(&format!("[runner] capabilities reported to the server: {}", if capabilities.is_empty() { "none".to_string() } else { capabilities.join(", ") }));
    let label = options.client_label.clone().unwrap_or_else(crate::bridge::host_name);
    if let Some(account) = options.lock_to_account.as_deref().filter(|a| !a.is_empty()) {
        log.line(&format!("Registering locked to account: {account}"));
    }
    if options.use_anthropic_git_proxy {
        log.line("Registering as opted in to Anthropic-managed git (--use-anthropic-git-proxy)");
    }
    if options.server_auto_mode_lists != "no-allow" {
        let what = match options.server_auto_mode_lists.as_str() {
            "all" => "when the server asks, sessions apply all of its auto mode lists, including allow, its exceptions to soft block rules",
            _ => "sessions apply none of the server's auto mode lists, not even its soft_deny restrictions",
        };
        log.line(&format!("Registering with --server-auto-mode-lists {}: {what}", options.server_auto_mode_lists));
    }
    let client = crate::bridge::api::client();
    let mut delay = 1000.0_f64;
    let work_order = jwt_role(&secret.value).as_deref() == Some("pool_spawn");
    let mut attempt = 0;
    let mut hinted = false;
    let registered = loop {
        attempt += 1;
        log.debug("[runner:api] POST /v1/code/runners/self-hosted/runners/register");
        match register_once(&client, &options, &secret.value, &label, &capabilities).await {
            Attempt::Registered(data, date) => break Ok((data, date)),
            Attempt::Failed(failure) => {
                if !register_again(&failure, attempt, work_order) {
                    break Err(failure);
                }
                log.line(&format!("RegisterRunner attempt {attempt} transient failure ({}) \u{2014} retrying", failure.message));
                if !hinted {
                    if let Some(hint) = connectivity_hint(&options.api_url, failure.transport_code) {
                        hinted = true;
                        log.line(&hint);
                    }
                }
                let jitter = 0.75 + rand_unit() * 0.5;
                tokio::time::sleep(Duration::from_millis((delay * jitter) as u64)).await;
                delay = (delay * 2.0).min(16000.0);
            }
        }
    };
    let (data, registered_date) = match registered {
        Ok(registered) => registered,
        Err(failure) => {
            if !hinted {
                if let Some(hint) = connectivity_hint(&options.api_url, failure.transport_code) {
                    log.line(&hint);
                }
            }
            let refusal = work_order_refusal(&failure, &secret.value);
            let line = if let Some((line, _)) = &refusal {
                format!("[runner:fatal] {line}")
            } else if failure.disabled_by_org {
                format!("[runner:fatal] RegisterRunner refused because self-hosted environments are not enabled for this organization. Usually the 'Allow self-hosted environments' setting on the Cloud environments admin page (claude.ai/admin-settings/cloud-environments) is off, and an organization Owner can turn it on. Self-hosted environments also need a Team or Enterprise plan, and the setting usually applies within a few minutes. If this message still appears after that, contact your Anthropic account team. The environment secret was accepted, so do not rotate it. ({})", failure.message)
            } else if failure.auth {
                let explained = auth_failure_line(&failure, &secret).unwrap_or_else(|| {
                    match (failure.status, server_forbidden_reason(&failure.message)) {
                        (Some(403), Some(reason)) => format!("RegisterRunner auth failed \u{2014} the server denied access (HTTP 403): {reason} Check --environment-secret-file or SELF_HOSTED_RUNNER_ENVIRONMENT_SECRET if the reason is about a secret, key, token or claim."),
                        _ => format!("RegisterRunner auth failed \u{2014} environment secret invalid or revoked. Check --environment-secret-file or SELF_HOSTED_RUNNER_ENVIRONMENT_SECRET. ({})", failure.message),
                    }
                });
                format!("[runner:fatal] {explained}")
            } else {
                format!("[runner:fatal] RegisterRunner failed: {}{}", failure.message, lock_to_account_hint(&failure.message))
            };
            log.line(&line);
            log.flush();
            return refusal.map_or(1, |(_, code)| code);
        }
    };
    let runner_id = data.get("runner_id").and_then(Value::as_str).unwrap_or("").to_string();
    log.line(&format!("Registered: runner_id={runner_id}"));
    let runner_token = data.get("runner_token").and_then(Value::as_str).unwrap_or_default().to_string();
    if let Some(dir) = options.debug_token_dir.as_deref() {
        write_debug_token(dir, "runner_token.jwt", &runner_token, &log);
    }
    let api = {
        let debug_log = log.clone();
        std::sync::Arc::new(super::api::Api::new(&options.api_url, capabilities.clone(), Box::new(move |line| debug_log.debug(line))))
    };
    let token = std::sync::Arc::new(std::sync::Mutex::new(runner_token));
    let refresher = tokio::spawn(refresh_runner_token(api.clone(), token.clone(), options.debug_token_dir.clone(), log.clone()));
    let stop_grace = ms("SELF_HOSTED_RUNNER_SESSION_STOP_GRACE_MS", STOP_GRACE_MS);
    let post_hook = ms("SELF_HOSTED_RUNNER_POST_SESSION_HOOK_TIMEOUT_MS", POST_HOOK_MS);
    let checkout_hook = match options.env("SELF_HOSTED_RUNNER_CHECKOUT_HOOK_TIMEOUT_MS").filter(|v| !v.is_empty()) {
        None => CHECKOUT_HOOK_MS,
        Some(text) => {
            let value = ms_setting(&options, "SELF_HOSTED_RUNNER_CHECKOUT_HOOK_TIMEOUT_MS");
            if value > 0.0 || (!text.trim().is_empty() && js_number(&text) == 0.0) {
                value
            } else {
                CHECKOUT_HOOK_MS
            }
        }
    };
    let startup = match options.env("SELF_HOSTED_RUNNER_STARTUP_TIMEOUT_MS").filter(|v| !v.is_empty()) {
        None => STARTUP_TIMEOUT_MS,
        Some(_) => ms_setting(&options, "SELF_HOSTED_RUNNER_STARTUP_TIMEOUT_MS"),
    };
    let order_issued_at = (jwt_role(&secret.value).as_deref() == Some("pool_spawn")).then(|| jwt_payload(&secret.value).and_then(|p| p.get("iat").and_then(Value::as_f64))).flatten();
    let health = std::sync::Arc::new(super::health::Health::new(
        &runner_id,
        &label,
        options.capacity,
        order_issued_at.and_then(|iat| super::health::seconds_since_issue(iat, registered_date.as_deref())),
    ));
    let health_server = if options.health_port > 0 {
        super::health::listen(options.health_port as u16, health.clone(), log.clone()).await
    } else {
        None
    };
    let health_port = health_server.as_ref().map_or(0, |(port, _)| i64::from(*port));
    let host_dir = super::host_config::source_dir(|name| options.env(name));
    let host_snapshot = super::host_snapshot::capture_for_runner(
        &host_dir,
        options.env("SELF_HOSTED_RUNNER_HOST_CONFIG_DIR").is_some_and(|dir| !dir.is_empty()),
        (options.host_config_snapshot == "disk").then(|| std::path::Path::new(&options.base_dir)),
        &log,
        &secret.value,
        options.proxy_authorization_file.clone().or_else(|| options.env(super::egress::FILE_VARIABLE)).as_deref(),
    )
    .map(std::sync::Arc::new);
    let host_settings = super::host_snapshot::settings(host_snapshot.as_deref());
    if let Some(warning) = super::host_config::ignored_mode_warning(&host_dir, &host_settings) {
        log.line(&format!("[runner:warn] {warning}"));
    }
    api.set_host_reports(super::host_config::host_reports(&host_settings, crate::managed_settings::file_settings().as_ref()));
    let own = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let (git_proxy, configure_git) = match git_setup(&options, &own, &log) {
        Ok(prepared) => prepared,
        Err((code, message)) => {
            refresher.abort();
            let runner_token = token.lock().unwrap().clone();
            startup_fatal(&api, &runner_token, &runner_id, &secret.value, code, &message, &log).await;
            log.flush();
            return 1;
        }
    };
    let settings = super::session::Config {
        git_reply: super::session::git_reply::startup(&log).await,
        capacity: options.capacity,
        base_dir: options.base_dir.clone(),
        exec_path: exec_shown.clone().unwrap_or(own),
        exec_args: Vec::new(),
        own_binary,
        use_anthropic_gh: options.use_anthropic_gh,
        use_anthropic_git_proxy: options.use_anthropic_git_proxy,
        git_proxy,
        configure_git,
        hooks_dir: hooks_dir.clone(),
        git_ssh_rewrite_hosts: options.git_ssh_rewrite_hosts.clone(),
        git_host_rewrites: options.git_host_rewrites.clone(),
        trust_workspace: options.trust_workspace,
        remove_session_state: options.remove_session_state,
        push_outcome_on_release: options.push_outcome_on_release,
        diff_finds_nested_repository: options.diff_finds_nested_repository,
        start_dirs: options.start_dirs.clone(),
        repository_folders: options.repository_folders.clone(),
        checkout_hook_timeout_ms: checkout_hook,
        post_session_hook_timeout_ms: post_hook,
        stop_grace_ms: stop_grace,
        max_lifetime_ms: ms_setting(&options, "SELF_HOSTED_RUNNER_MAX_LIFETIME_MS"),
        max_lifetime_grace_ms: ms("SELF_HOSTED_RUNNER_MAX_LIFETIME_GRACE_MS", MAX_LIFETIME_GRACE_MS),
        startup_timeout_ms: startup,
        post_turn_settle_ms: ms("SELF_HOSTED_RUNNER_POST_TURN_SETTLE_MS", super::work::clock::POST_TURN_SETTLE_MS).min(2_147_483_647.0),
        debug_token_dir: options.debug_token_dir.clone(),
        health_port,
        health: (options.health_port > 0).then(|| health.clone()),
        host_snapshot: host_snapshot.clone(),
    };
    let base = std::path::PathBuf::from(&options.base_dir);
    let marker_log = log.clone();
    let markers = tokio::spawn(async move {
        let Some(home) = crate::platform::home_dir() else { return };
        loop {
            if let Err(error) = crate::sandbox::runner_folders::record(&home, &base) {
                marker_log.line(&format!("[runner:startup] The base directory could not be recorded in ~/.claude/state/runner-folders ({}), so other Claude Code sessions of this account are not kept out of it. Check that the runner can write that folder and that no link leads to it. The runner tries again every ten minutes.", errno_name(&error)));
            }
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
    });
    super::work::serve(
        super::work::Serve {
            api,
            runner_id,
            token,
            session: std::sync::Arc::new(settings),
            log: log.clone(),
            capacity: options.capacity,
            started_from_work_order: jwt_role(&secret.value).as_deref() == Some("pool_spawn"),
            drain_grace_ms: ms_setting(&options, "SELF_HOSTED_RUNNER_DRAIN_GRACE_MS"),
            idle_shutdown_ms: ms_setting(&options, "SELF_HOSTED_RUNNER_IDLE_SHUTDOWN_MS"),
            drain_budget_ms: ((stop_grace + post_hook + push + MARGIN_MS) / 1000.0).ceil() * 1000.0,
            drain_marker: options.env("SELF_HOSTED_RUNNER_DRAIN_MARKER_FILE").filter(|v| !v.trim().is_empty()),
            budget_line,
            poll_interval_override_ms: None,
            health: (options.health_port > 0).then_some(health),
            session_order_issued_at: order_issued_at.filter(|_| work_order_session(&secret.value).is_some()),
            retire_at_ms: super::work::retire_at_ms(options.env("SELF_HOSTED_RUNNER_RETIRE_AT").as_deref()),
            release: super::work::clock::Settings {
                idle_ms: idle,
                startup_ms: startup,
                hold_file: options.env("SELF_HOSTED_RUNNER_HOLD_IDLE_FILE").filter(|v| !v.trim().is_empty()),
                max_hold_ms: if options.env("SELF_HOSTED_RUNNER_MAX_HOLD_MS").is_none_or(|v| v.trim().is_empty()) {
                    super::work::clock::MAX_HOLD_MS
                } else {
                    ms_setting(&options, "SELF_HOSTED_RUNNER_MAX_HOLD_MS")
                },
                hold_recheck_ms: super::work::clock::HOLD_RECHECK_MS,
                hold_look_ms: super::work::clock::HOLD_LOOK_MS,
                retry_ms: super::work::clock::RELEASE_RETRY_MS,
                deferred_grace_ms: super::work::clock::DEFERRED_GRACE_MS,
            },
            drain_wait_ms: drain_wait,
            defer_ms: defer,
            defer_line,
            idle_explicit,
            ceiling_grace_ms_override: None,
            test_signals: None,
        },
        true,
    )
    .await;
    markers.abort();
    refresher.abort();
    if let Some(taken) = &host_snapshot {
        super::host_snapshot::remove(taken);
    }
    if let Some((_, server)) = health_server {
        server.abort();
    }
    if let Some(listener) = egress {
        let _ = tokio::time::timeout(Duration::from_millis(2000), super::egress::stop(listener)).await;
    }
    log.flush();
    0
}

fn git_proxy_wipe(options: &Options, log: &Log) -> Result<std::path::PathBuf, (&'static str, String)> {
    use std::path::{Path, PathBuf};
    let home = PathBuf::from(crate::platform::home_string());
    let home_gitconfig = home.join(".gitconfig");
    let mut global = std::env::var("GIT_CONFIG_GLOBAL").ok().filter(|v| !v.is_empty()).map_or_else(|| home_gitconfig.clone(), PathBuf::from);
    let named = global.clone();
    let meta = std::fs::symlink_metadata(&named).ok();
    if meta.as_ref().is_some_and(|m| {
        use std::os::unix::fs::FileTypeExt;
        m.file_type().is_char_device() || m.file_type().is_block_device()
    }) {
        return Err(("gitconfig_wipe_failed", format!("--use-anthropic-git-proxy requires a writable global git config, but GIT_CONFIG_GLOBAL resolves to {} which is not a regular file. The proxy flag writes its credential helper there and restores it at each session start. Unset GIT_CONFIG_GLOBAL or point it at a regular file path.", named.display())));
    }
    let xdg = std::env::var("XDG_CONFIG_HOME").ok().filter(|v| !v.is_empty()).map_or_else(|| home.join(".config"), PathBuf::from);
    let xdg_git_dirs = vec![xdg.join("git")];
    let runner_dir = Path::new(&options.base_dir).join(".runner");
    let folder_note = if meta.as_ref().is_some_and(std::fs::Metadata::is_dir) && named != home_gitconfig { " (a directory: left alone if it is not empty or holds one of the others, unless it lies in one of them)" } else { "" };
    log.line(&format!(
        "[runner:git] --use-anthropic-git-proxy: wiping HOME-level git config ({}{folder_note}, {}, {}) for cross-session isolation. Operator-provisioned git config must live in system config (/etc/gitconfig) or via --configure-git; see \"Git authentication\" in the self-hosted runners guide.",
        named.display(),
        xdg_git_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(", "),
        runner_dir.display()
    ));
    let wiped = super::git_proxy::wipe(&super::git_proxy::Places { global: &named, home_gitconfig: &home_gitconfig, xdg_git_dirs: &xdg_git_dirs, runner_dir: &runner_dir }).map_err(|error| {
        ("gitconfig_wipe_failed", format!("--use-anthropic-git-proxy failed: could not wipe and recreate the HOME-level git config: {}. Check that this account can delete and recreate that path, and that it is not a mount point.", plain(&error.to_string())))
    })?;
    if wiped == super::git_proxy::Wiped::Kept {
        let created = std::fs::OpenOptions::new().write(true).create_new(true).open(&home_gitconfig).map(drop).map_err(|error| super::git_proxy::node_error(error, "open", &home_gitconfig).to_string());
        global = if created.is_ok() { home_gitconfig.clone() } else { runner_dir.join("gitconfig") };
        std::env::set_var("GIT_CONFIG_GLOBAL", &global);
        log.line(&format!(
            "[runner:warn] --use-anthropic-git-proxy: GIT_CONFIG_GLOBAL names {}, {}. The runner has not deleted it, unless it lies in one of the places that it resets. It ignores that value for itself and its sessions, and uses {} as the global git config{}. Point GIT_CONFIG_GLOBAL at a file path{}.",
            named.display(),
            if meta.as_ref().is_some_and(std::fs::Metadata::is_dir) { "which is a directory, not a git config file" } else { "which would hold the places that the runner resets" },
            global.display(),
            created.as_ref().err().map(|why| format!(" ({} could not be written: {why})", home_gitconfig.display())).unwrap_or_default(),
            if created.is_ok() { ", or unset it if HOME is set" } else { " that can be written" }
        ));
    }
    Ok(global)
}

fn git_proxy_credential(options: &Options, log: &Log, global: std::path::PathBuf) -> Result<super::git_proxy::Snapshot, (&'static str, String)> {
    super::git_proxy::configure_credential(&options.base_dir, &options.api_url, log)
        .map_err(|error| ("git_proxy_setup_failed", format!("--use-anthropic-git-proxy failed: {}. Check git is on PATH and {} is writable.", plain(&error), global.display())))?;
    let content = std::fs::read_to_string(&global).unwrap_or_default();
    Ok(super::git_proxy::Snapshot { api_url: options.api_url.clone(), global_config: global, content, helper: super::git_proxy::helper_path(&options.base_dir) })
}

fn git_setup(options: &Options, exec_path: &str, log: &Log) -> Result<(Option<super::git_proxy::Snapshot>, Option<super::configure_git::Artifacts>), (&'static str, String)> {
    let global = if options.use_anthropic_git_proxy { Some(git_proxy_wipe(options, log)?) } else { None };
    let configured = if options.configure_git {
        super::configure_git::configure(&options.base_dir, exec_path, None, log).map_err(|error| {
            let file = global.as_ref().map_or_else(|| "~/.gitconfig".to_string(), |g| g.display().to_string());
            ("configure_git_failed", format!("--configure-git failed: {}. Check git is on PATH and {file} is writable.", plain(&error)))
        })?;
        Some(super::configure_git::Artifacts::new(&options.base_dir, exec_path))
    } else {
        None
    };
    let snapshot = match global {
        Some(global) => Some(git_proxy_credential(options, log, global)?),
        None => None,
    };
    Ok((snapshot, configured))
}

fn startup_reason(code: &str) -> &'static str {
    match code {
        "gitconfig_wipe_failed" | "git_proxy_setup_failed" => "startup_git_proxy_setup_failed",
        "configure_git_failed" => "startup_configure_git_failed",
        _ => "startup_failed",
    }
}

async fn startup_fatal(api: &super::api::Api, token: &str, runner_id: &str, secret: &str, code: &str, message: &str, log: &Log) {
    log.line(&format!("[runner:fatal] {message} (startup_fatal:{code})"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let may_hold_session = jwt_payload(secret).is_none_or(|payload| !payload.is_object() || payload.get("ccr:spawn_session_id").is_some());
    if may_hold_session {
        let report = async {
            let stop = tokio_util::sync::CancellationToken::new();
            let poll = api.poll_work(token, runner_id, 0, &stop, 0).await.map_err(|error| error.message)?;
            if poll.lease_expires_at.is_none() {
                return Err("PollWork: the answer has no lease_expires_at".to_string());
            }
            for id in &poll.assignment_ids {
                let reason = format!("runner startup failed ({code}); the last [runner:fatal] line in that runner's log says why");
                let answer = api.report_session_failure(token, id, &reason, None, None).await.map_err(|error| error.message)?;
                let Some(stuck) = answer.get("stuck").and_then(Value::as_bool) else {
                    return Err("ReportSessionFailure: the answer has no stuck field".to_string());
                };
                log.line(&format!(
                    "[runner:exit] Reported this startup failure for session {id}; the server {}",
                    if stuck { "will not offer it to another runner until an environment admin retries it" } else { "may retry it on another runner" }
                ));
            }
            Ok(())
        };
        let why = match tokio::time::timeout(Duration::from_millis(4000), report).await {
            Ok(Ok(())) => None,
            Ok(Err(message)) => Some(plain(&message)),
            Err(_) => Some("no answer within 4 s".to_string()),
        };
        if let Some(why) = why {
            log.line(&format!("[runner:exit] Could not confirm that the server recorded this startup failure ({why}), so this runner exits without deregistering; after its lease expires the server removes it and takes back any session it holds"));
            return;
        }
    }
    let done = format!("[runner:exit] Deregistered after startup failure (startup_fatal:{code})");
    if let Some(error) = super::work::deregister(api, token, startup_reason(code), None, &done, log).await {
        log.line(&format!("[runner:exit] Could not tell the server this runner is leaving ({}); after its lease expires the server removes it", plain(&error)));
    }
}

async fn refresh_runner_token(api: std::sync::Arc<super::api::Api>, token: std::sync::Arc<std::sync::Mutex<String>>, debug_dir: Option<String>, log: Log) {
    const BUFFER_MS: f64 = 300_000.0;
    const RETRY_MS: f64 = 60_000.0;
    let mut renewed = false;
    loop {
        let current = token.lock().unwrap().clone();
        let Some(exp) = jwt_exp(&current) else { return };
        let now = now_seconds() * 1000.0;
        let lifetime = jwt_payload(&current).and_then(|p| p.get("iat").and_then(Value::as_f64)).filter(|iat| *iat < exp).map_or(f64::INFINITY, |iat| (exp - iat) * 1000.0);
        let left = (exp * 1000.0 - now).min(lifetime);
        let buffer = BUFFER_MS.min((left * 0.2).floor().max(1000.0));
        let due = left - buffer;
        let mut wait = due.max(0.0);
        if renewed && lifetime.is_finite() {
            let floor = if due > 0.0 { RETRY_MS } else { BUFFER_MS };
            wait = due.max(floor.min(lifetime * 0.2));
        }
        tokio::time::sleep(Duration::from_millis(wait as u64)).await;
        loop {
            match api.refresh_token(&current).await {
                Ok(fresh) => {
                    if let Some(dir) = debug_dir.as_deref() {
                        write_debug_token(dir, "runner_token.jwt", &fresh, &log);
                    }
                    *token.lock().unwrap() = fresh;
                    log.debug("[runner:main] runner_token refreshed");
                    renewed = true;
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(RETRY_MS as u64)).await,
            }
        }
    }
}

fn work_order_refusal(failure: &RegisterFailure, secret: &str) -> Option<(String, i32)> {
    const TROUBLESHOOTING: &str = "See https://code.claude.com/docs/en/self-hosted-environments-deploy#troubleshooting";
    let status = failure.status?;
    let words: Vec<&str> = [failure.error_type.as_deref(), failure.error_reason.as_deref()].into_iter().flatten().collect();
    let said = [Some(words.join(", ")).filter(|w| !w.is_empty()), failure.server.clone()].into_iter().flatten().collect::<Vec<_>>().join(": ");
    let answered = format!("The server answered (HTTP {status}) {}", plain(&said)).trim_end().to_string();
    let value = sanitize_secret(secret);
    let (cause, code) = if status == 401 && jwt_role(&value).as_deref() == Some("pool_spawn") {
        let exp = jwt_exp(&value);
        let expired_at = exp.and_then(|s| chrono::DateTime::from_timestamp_millis((s * 1000.0) as i64));
        match expired_at {
            Some(at) if at.timestamp_millis() as f64 <= now_seconds() * 1000.0 => (format!("this work order expired at {}", at.format("%Y-%m-%dT%H:%M:%S%.3fZ")), 1),
            valid => {
                let known = valid.is_some();
                return Some((
                    format!(
                        "RegisterRunner refused because the server did not accept this work order{}. Check the work order{}. A restart alone cannot help. This does not show the environment secret is bad, so do not rotate it. {TROUBLESHOOTING} {answered}",
                        if known { ", which has not expired by this host's clock" } else { ", which may have expired" },
                        if known { ", --api-url, and the clock" } else { " and --api-url" }
                    ),
                    1,
                ));
            }
        }
    } else if status == 409 && failure.error_type.as_deref() == Some("work_order_not_redeemable") {
        let used = ("this work order has already been used, or another runner already has its session".to_string(), 1);
        let gone = ("this work order can no longer be used, so this runner is not needed".to_string(), 0);
        match failure.error_reason.as_deref() {
            Some("already_registered" | "standby_already_redeemed") => used,
            Some("superseded") => ("this work order has been superseded, so this runner is not needed".into(), 1),
            Some("session_paused") => ("the session is paused, so no runner is needed for it right now".into(), 0),
            Some("queue_entry_gone" | "pool_moved" | "standby_gone") => gone,
            _ => ("this work order can no longer be used".into(), 1),
        }
    } else if status == 409 && failure.error_type.as_deref() == Some("session_not_active") {
        ("the session is no longer active, so this runner is not needed".into(), 0)
    } else {
        return None;
    };
    Some((
        format!("RegisterRunner refused because {cause}. {} The environment secret is not at fault, so do not rotate it. {TROUBLESHOOTING} {answered}", super::work::WORK_ORDER_RESTART),
        code,
    ))
}

fn server_forbidden_reason(message: &str) -> Option<String> {
    let rest = message.split_once("Access denied (403): ")?.1;
    let reason = rest.rsplit_once(". ").map(|(reason, _)| reason).unwrap_or(rest);
    Some(if reason.ends_with(['.', '!', '?']) { reason.to_string() } else { format!("{reason}.") })
}

const WSL_MANAGED_DIR: &str = "/mnt/c/Program Files/ClaudeCode";

fn repository_folder_places(options: &Options) -> super::session::repo_folders::Places {
    use super::session::repo_folders::{paths_in, program_variable};
    use std::path::PathBuf;
    let resolved = |path: &str| PathBuf::from(options::resolve_path(path));
    let mut own: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        own.push(exe);
    }
    if let Some(path) = options.exec_path.as_deref().filter(|path| path.contains('/')) {
        own.push(resolved(path));
    }
    if let Some(command) = options.proxy_authorization_command.as_deref() {
        own.extend(paths_in(command));
    }
    let named = [
        options.env("SELF_HOSTED_RUNNER_HOOKS_DIR"),
        Some(super::host_config::source_dir(|name| options.env(name)).to_string_lossy().into_owned()),
        options.debug_token_dir.clone(),
        options.log_file.clone(),
        options.pool_secret_file.clone(),
        options.proxy_authorization_file.clone(),
        std::env::var("CLAUDE_CODE_CLIENT_CERT").ok(),
        std::env::var("CLAUDE_CODE_CLIENT_KEY").ok(),
        Some(crate::managed_settings::root().to_string_lossy().into_owned()),
        Some(WSL_MANAGED_DIR.to_string()),
        options.env("SELF_HOSTED_RUNNER_DRAIN_MARKER_FILE"),
        options.env("SELF_HOSTED_RUNNER_HOLD_IDLE_FILE"),
    ];
    own.extend(named.into_iter().flatten().filter(|path| !path.trim().is_empty()).map(|path| resolved(&path)));
    let programs = std::env::vars().filter(|(name, _)| program_variable(name)).flat_map(|(name, value)| paths_in(&value).into_iter().map(move |path| (path, name.clone()))).collect();
    super::session::repo_folders::Places {
        base_dir: PathBuf::from(&options.base_dir),
        home_dir: dirs::home_dir().unwrap_or_default(),
        temporary_dirs: vec![std::env::temp_dir(), "/tmp".into(), "/var/tmp".into(), "/dev/shm".into()],
        runners_own: own,
        programs,
    }
}

pub(super) fn node_realpath_error(error: &std::io::Error, path: &str) -> String {
    match crate::platform::errno(&error) {
        Some(2) => format!("ENOENT: no such file or directory, realpath '{path}'"),
        Some(13) => format!("EACCES: permission denied, realpath '{path}'"),
        Some(20) => format!("ENOTDIR: not a directory, realpath '{path}'"),
        _ => format!("{}: {error}, realpath '{path}'", errno_name(error)),
    }
}

pub(super) fn rand_unit() -> f64 {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    (nanos % 1000) as f64 / 1000.0
}

fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    // SAFETY: name is NUL-terminated and lives through the call.
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file()) && unsafe { libc::access(name.as_ptr(), libc::X_OK) == 0 }
}

fn git_version() -> Option<(u32, u32, String)> {
    let output = crate::platform::command("git").arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let found = Regex::new(r"(\d+)\.(\d+)").ok()?.captures(&text)?;
    Some((found[1].parse().ok()?, found[2].parse().ok()?, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_drop_zero_parts() {
        assert_eq!(duration(900_000.0), "15m");
        assert_eq!(duration(75_000.0), "1m 15s");
        assert_eq!(duration(3_600_000.0), "1h");
        assert_eq!(duration(30_000.0), "30s");
    }

    #[test]
    fn the_server_word_is_withheld_with_its_period() {
        let body = json!({"error": {"message": "Invalid bearer token"}});
        assert_eq!(server_message(&body).as_deref(), Some("Invalid bearer [REDACTED]"));
        assert_eq!(failure_for(401, &body).message, "RegisterRunner: Authentication failed (401): Invalid bearer [REDACTED] Check your credentials.");
    }

    #[test]
    fn credentials_that_look_wrong_are_named() {
        assert!(looks_wrong("", 0.0).unwrap().seen.starts_with("It is empty"));
        assert!(looks_wrong("Bearer abc", 0.0).unwrap().seen.contains("Bearer"));
        assert!(looks_wrong("ccpool_x", 0.0).unwrap().cure.is_some());
        assert!(looks_wrong("plainvalue", 0.0).is_none());
        assert_eq!(looks_wrong("sk-ant-api03-x", 0.0).unwrap().seen, "It looks like another Anthropic credential, not an environment secret.");
    }

    #[test]
    fn exec_warnings_distinguish_a_missing_file_a_directory_and_permission() {
        let root = crate::util::test_kit::scratch("runner-exec");
        let child = root.join("child");
        assert_eq!(exec_problem(&child).as_deref(), Some("does not exist (ENOENT)"));
        assert_eq!(exec_problem(&root).as_deref(), Some("is not a file"));
        std::fs::write(&child, "").unwrap();
        assert_eq!(exec_problem(&child).as_deref(), Some("cannot be executed by this user (EACCES)"));
        assert_eq!(exec_problem(std::path::Path::new("missing-command-xyz")), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn startup_warns_about_non_executable_hooks_and_accepts_the_fixed_volume() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::util::test_kit::scratch("runner-hooks");
        let hook = dir.join("checkout");
        std::fs::write(&hook, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o644)).unwrap();
        let log = Log::quiet();
        assert_eq!(check_hook(dir.to_str().unwrap(), "checkout", &log).await.unwrap(), None);
        assert!(log.lines().iter().any(|line| line.contains("defaultMode: 0755")));
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check_hook(dir.to_str().unwrap(), "checkout", &log).await.unwrap(), Some(hook));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn work_orders_outlast_the_fixed_fleet_registration_limit() {
        for status in [429, 503] {
            assert!(register_again(&refused(status, Value::Null), 6, true));
            assert!(!register_again(&refused(status, Value::Null), 5, false));
        }
        assert!(!register_again(&refused(403, Value::Null), 1, true));
    }

    #[test]
    fn temp_check_writes_and_removes_its_probe_and_refuses_a_file() {
        let dir = crate::util::test_kit::scratch("runner-temp");
        write_check(&dir).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let bad = dir.join("file");
        std::fs::write(&bad, b"keep").unwrap();
        assert!(write_check(&bad).is_err());
        assert_eq!(std::fs::read(&bad).unwrap(), b"keep");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn expiry_is_reported_for_environment_keys_not_work_orders() {
        use base64::Engine;
        let log = Log::quiet();
        for role in ["pool_spawn", "pool_member"] {
            let data = json!({"ccr:role":role,"exp":now_seconds()+3600.0});
            let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data.to_string());
            let token = format!("x.{payload}.y");
            warn_expiry(&token, "runner", &log);
            assert_eq!(log.lines().len(), usize::from(role == "pool_member"));
            assert!(log.lines().iter().all(|line| !line.contains(&token)));
        }
    }

    fn refused(status: u16, body: Value) -> RegisterFailure {
        failure_for(status, &body)
    }

    #[test]
    fn a_work_order_no_longer_needed_exits_0_and_a_superseded_one_exits_1() {
        use base64::Engine;
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"ccr:role":"pool_spawn","exp":4102444800}"#);
        let order = format!("x.{claims}.y");
        let gone = refused(409, json!({"error": {"type": "work_order_not_redeemable", "reason": "session_paused", "message": "paused"}}));
        let (line, code) = work_order_refusal(&gone, &order).unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            line,
            format!("RegisterRunner refused because the session is paused, so no runner is needed for it right now. {} The environment secret is not at fault, so do not rotate it. See https://code.claude.com/docs/en/self-hosted-environments-deploy#troubleshooting The server answered (HTTP 409) work_order_not_redeemable, session_paused: paused", super::super::work::WORK_ORDER_RESTART)
        );
        let superseded = refused(409, json!({"error": {"type": "work_order_not_redeemable", "reason": "superseded"}}));
        assert_eq!(work_order_refusal(&superseded, &order).unwrap().1, 1);
        let inactive = refused(409, json!({"error": {"type": "session_not_active"}}));
        assert!(work_order_refusal(&inactive, &order).unwrap().0.starts_with("RegisterRunner refused because the session is no longer active, so this runner is not needed."));
        assert_eq!(work_order_refusal(&inactive, &order).unwrap().1, 0);
        let not_taken = refused(401, json!({"error": {"type": "authentication_error"}}));
        let (line, code) = work_order_refusal(&not_taken, &order).unwrap();
        assert_eq!(code, 1);
        assert!(line.starts_with("RegisterRunner refused because the server did not accept this work order, which has not expired by this host's clock. Check the work order, --api-url, and the clock."));
        assert!(work_order_refusal(&refused(401, Value::Null), "plain-secret").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_repository_folder_holding_the_managed_settings_folder_is_refused() {
        let base = std::env::temp_dir().join(format!("claude-runner-own-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let options = options::parse(&[String::from("--base-dir"), base.to_string_lossy().into_owned()]).unwrap();
        let places = repository_folder_places(&options);
        let managed = crate::managed_settings::root();
        assert!(places.runners_own.iter().any(|p| p == managed) && places.runners_own.iter().any(|p| p == std::path::Path::new(WSL_MANAGED_DIR)));
        let parent = managed.parent().unwrap();
        let parent = std::fs::canonicalize(parent).unwrap();
        let entry = ("acme/web".to_string(), parent.to_string_lossy().into_owned());
        let refusal = super::super::session::repo_folders::startup_check(&[entry], &places).unwrap_err();
        assert!(refusal.contains("which the runner or a program of its own reads or runs"), "{refusal}");
        let _ = std::fs::remove_dir_all(&base);
    }
}
