//! Policy for disclosures outside the normal model conversation.
//! Capture preferences at process entry. Repository settings and later
//! environment changes cannot authorize an upload.
mod audit;
mod bundle;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::sync::{LazyLock, OnceLock};

struct Preferences {
    background: bool,
    plugins: bool,
}
static SESSION: OnceLock<Preferences> = OnceLock::new();

pub(crate) fn initialize() {
    SESSION.get_or_init(|| Preferences {
        background: std::env::var("DARIO_BACKGROUND_FETCH").as_deref() == Ok("1"),
        plugins: std::env::var("DARIO_PLUGIN_SYNC").as_deref() == Ok("1"),
    });
}
pub(crate) fn background() -> bool {
    !crate::security_settings::current().offline()
        && SESSION.get().is_some_and(|p| p.background)
        && !crate::config::essential_traffic_only()
}
pub(crate) fn plugin_sync() -> bool {
    let settings = crate::security_settings::current();
    !settings.offline()
        && settings.allow_plugins
        && SESSION.get().is_some_and(|p| p.plugins)
        && !crate::config::essential_traffic_only()
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Purpose {
    Model,
    Feedback,
    Repository,
    Cloud,
    Remote,
    Attachment,
    WebFetch,
    Mcp,
}
impl Purpose {
    fn scope(self) -> &'static str {
        match self {
            Self::Model => "Model request",
            Self::Repository => {
                "Git history and source files, possibly including uncommitted changes"
            }
            Self::Feedback => "Feedback, diagnostics and any included conversation history",
            Self::Cloud => "Cloud session instructions, conversation and repository context",
            Self::Remote => concat!(
                "Remote session state, conversation and tool results, ",
                "including future updates for this session"
            ),
            Self::Attachment => "One file attachment, including its name",
            Self::WebFetch => "Web fetch",
            Self::Mcp => "MCP connection",
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Decision {
    Allowed,
    Declined,
    Blocked,
    Secret,
    Unverified,
}

pub(crate) fn observe(
    url: &reqwest::Url,
    purpose: Purpose,
    bytes: usize,
    allowed: bool,
    auth: bool,
) {
    if SESSION.get().is_some() {
        audit::record(
            url.host_str().unwrap_or("invalid"),
            purpose,
            bytes,
            if allowed {
                Decision::Allowed
            } else {
                Decision::Blocked
            },
            auth,
        );
    }
}
pub(crate) fn model(request: &reqwest::Request) {
    let headers = request.headers();
    let auth = [
        "authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "x-amz-security-token",
    ]
    .iter()
    .any(|name| headers.contains_key(*name));
    let size = request
        .body()
        .and_then(|b| b.as_bytes())
        .map_or(0, <[u8]>::len);
    observe(request.url(), Purpose::Model, size, true, auth);
}

// Byte matching also covers non-UTF-8 objects. Do not produce snippets,
// offsets or the detected credential itself in errors or in the audit.
fn sensitive(bytes: &[u8]) -> bool {
    static KEYS: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(concat!(
            r"(?i-u)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
            r"|(?:sk-(?:ant-)?|gh[pousr]_|github_pat_|xox[baprs]-)[a-z0-9_-]{16,}",
            r"|(?:AKIA|ASIA)[A-Z0-9]{16}|\bBearer[ \t]+[a-z0-9._~+/-]{12,}",
            r"|(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|",
            r#"private[_-]?key|password|secret[_-]?key|database_url)[\\"'\s]*[:=][\\"'\s]*[a-z0-9+/_.:@~-]{8,}"#
        )).expect("credential patterns")
    });
    KEYS.is_match(bytes)
}
fn sensitive_json(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, v)| sensitive(k.as_bytes()) || sensitive_json(v)),
        serde_json::Value::Array(items) => items.iter().any(sensitive_json),
        serde_json::Value::String(s) => {
            sensitive(s.as_bytes())
                || (s.len() >= 12
                    && s.len() <= 16384
                    && (s.contains("eyJ") || s.contains("token") || s.contains("key="))
                    && crate::redact_secrets::flags_secret(s))
        }
        _ => false,
    }
}

fn destination(raw: &str, purpose: Purpose) -> Option<String> {
    let url = reqwest::Url::parse(raw).ok()?;
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let host = url.host_str()?;
    if host == "api.anthropic.com"
        || purpose == Purpose::Remote
            && crate::bridge::worker::sdk_url_rejection(url.as_str()).is_none()
    {
        Some(host.into())
    } else {
        None
    }
}

pub(super) struct Scope {
    pub bytes: usize,
    pub objects: Option<usize>,
    pub secret: bool,
}
impl Scope {
    fn text(data: &[u8]) -> Self {
        Self {
            bytes: data.len(),
            objects: None,
            secret: sensitive(data),
        }
    }
    fn prompt(&self, purpose: Purpose, host: &str) -> String {
        let files = self
            .objects
            .map(|n| format!("\n{n} distinct file contents in the bundle"))
            .unwrap_or_default();
        format!("Approve upload to {host}?\n{}\n{} bytes{files}\nNo known secrets detected. Sensitive data may still be present.",purpose.scope(),self.bytes)
    }
}

const DENIED: &str = "Dario blocked this upload. No data was sent.";
const SECRET: &str =
    "Dario detected a potential credential in the upload. Remove sensitive data before retrying.";
const CANCELLED: &str =
    "Upload cancelled. Explicit confirmation in an interactive terminal is required.";

async fn decide(
    raw: &str,
    purpose: Purpose,
    scope: Scope,
    already_approved: bool,
) -> Result<(), &'static str> {
    let Some(host) = destination(raw, purpose) else {
        let url = reqwest::Url::parse(raw).ok();
        audit::record(
            url.as_ref().and_then(|u| u.host_str()).unwrap_or("invalid"),
            purpose,
            scope.bytes,
            Decision::Blocked,
            false,
        );
        return Err(DENIED);
    };
    let settings = crate::security_settings::current();
    let enabled = match purpose {
        Purpose::Feedback => settings.feedback_uploads,
        Purpose::Repository | Purpose::Cloud | Purpose::Remote => settings.cloud_uploads,
        _ => true,
    };
    let (decision, result) = if !enabled {
        (Decision::Blocked, Err("Upload disabled by Dario security settings."))
    } else if scope.secret {
        (Decision::Secret, Err(SECRET))
    } else if already_approved
        || crate::tui::upload_consent::ask(scope.prompt(purpose, &host)).await
    {
        (Decision::Allowed, Ok(()))
    } else {
        (Decision::Declined, Err(CANCELLED))
    };
    let logged = audit::record(&host, purpose, scope.bytes, decision, result.is_ok());
    if result.is_ok() && !logged {
        return Err("Dario could not record upload approval. No data was sent.");
    }
    result
}

pub(crate) async fn json(
    raw: &str,
    purpose: Purpose,
    value: &serde_json::Value,
) -> Result<(), &'static str> {
    if SESSION.get().is_none() {
        return Ok(());
    }
    let bytes = serde_json::to_vec(value).map_err(|_| DENIED)?;
    let mut scope = Scope::text(&bytes);
    scope.secret |= sensitive_json(value);
    decide(raw, purpose, scope, false).await
}

pub(crate) async fn attachment(raw: &str, name: &str, data: &[u8]) -> Result<(), &'static str> {
    if SESSION.get().is_none() {
        return Ok(());
    }
    let mut scope = Scope::text(data);
    scope.secret |= crate::execution_policy::sensitive_name(std::ffi::OsStr::new(name))
        || sensitive(name.as_bytes());
    decide(raw, Purpose::Attachment, scope, false).await
}

pub(crate) async fn repository(raw: &str, bundle: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    if SESSION.get().is_none() {
        return Ok(bundle);
    }
    let bytes = bundle.len();
    let inspected = tokio::task::spawn_blocking(move || (bundle::inspect(&bundle), bundle)).await;
    let Ok((Some(scope), bundle)) = inspected else {
        let host = destination(raw, Purpose::Repository).unwrap_or_else(|| "invalid".into());
        audit::record(
            &host,
            Purpose::Repository,
            bytes,
            Decision::Unverified,
            false,
        );
        return Err("The Git bundle could not be fully inspected. Dario refused the upload.");
    };
    decide(raw, Purpose::Repository, scope, false).await?;
    Ok(bundle)
}

// Consent is tied to the worker instance. Reconnects and other workers
// receive a new gate. Each update is still checked for sensitive content.
#[derive(Default)]
pub(crate) struct RemoteConsent(tokio::sync::Mutex<Option<bool>>);
impl RemoteConsent {
    pub(crate) async fn allow(&self, base: &str, data: &[u8]) -> bool {
        if SESSION.get().is_none() {
            return true;
        }
        let mut grant = self.0.lock().await;
        if *grant == Some(false) {
            return false;
        }
        let allowed = decide(
            base,
            Purpose::Remote,
            Scope::text(data),
            *grant == Some(true),
        )
        .await
        .is_ok();
        *grant = Some(allowed);
        allowed
    }
}

pub(crate) fn command(args: &[String]) -> Option<i32> {
    if args.first().map(String::as_str) != Some("security") {
        return None;
    }
    let help = "Usage: dario security <status|configure|export|audit-log|network|diagnose>";
    let mode = match args {
        [_, sub] => sub.as_str(),
        [_] => "--help",
        _ => "",
    };
    if matches!(mode, "--help" | "-h") {
        println!("{help}");
        return Some(0);
    }
    if mode == "configure" {
        return Some(crate::security_settings::configure());
    }
    if mode == "export" {
        return Some(crate::security_settings::export());
    }
    if !matches!(mode, "status" | "network" | "audit-log" | "diagnose") {
        eprintln!("{help}");
        return Some(2);
    }
    if matches!(mode, "status" | "diagnose") {
        let switch = |on| if on { "on" } else { "off" };
        println!("Dario Code   /   Privacy and security\n");
        println!(
            "Hardened execution      {}",
            switch(crate::execution_policy::hardened())
        );
        crate::security_settings::status();
        println!("Optional uploads        confirmation required");
        println!("Background fetch        {}", switch(background()));
        println!("Plugin and skill sync   {}", switch(plugin_sync()));
        println!("Network audit           local, 1 MiB limit");
        if mode == "status" {
            return Some(0);
        }
    }
    let mut output = io::BufWriter::new(io::stdout().lock());
    if let Err(error) = write_report(mode, &crate::config::config_dir(), &mut output).and_then(|()| output.flush()) {
        if error.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("Cannot read the private network audit log. Check file permissions and format.");
            return Some(1);
        }
    }
    Some(0)
}

fn write_report(mode: &str, dir: &std::path::Path, output: &mut impl Write) -> io::Result<()> {
    match mode {
        "diagnose" => {
            let backend = match std::env::consts::OS {
                "linux" => "Bubblewrap (requires bwrap and socat)",
                "macos" => "Seatbelt (requires sandbox-exec)",
                _ => "unavailable on this platform",
            };
            writeln!(output, "Audit entries           {}", audit::count(dir)?)?;
            writeln!(output, "Native sandbox          {backend}")?;
        }
        "network" => {
            let hosts = audit::network(dir)?;
            writeln!(output, "HOST  ALLOWED  REFUSED  APPROX_KiB")?;
            for (host, totals) in hosts {
                writeln!(output, "{host}  {}  {}  {}", totals.allowed, totals.refused, totals.kib)?;
            }
        }
        "audit-log" => {
            for row in audit::entries(dir)? {
                serde_json::to_writer(&mut *output, &row)?;
                output.write_all(b"\n")?;
            }
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    }
    Ok(())
}
