mod lockfile;

use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const TOKEN_PATH: &str = "/v1/oauth/token";
const EXCHANGE_BETAS: &str = "oauth-2025-04-20,oidc-federation-2026-04-01";
const REFRESH_AHEAD_SECS: f64 = 120.0;
const EXPIRY_SKEW_SECS: f64 = 30.0;
const ADVISORY_BACKOFF_SECS: f64 = 5.0;
const BODY_LIMIT: usize = 1_048_576;
const ASSERTION_LIMIT: usize = 16_384;
const FAILED_TOKENS_KEPT: usize = 20;
const LOCK_RETRIES: u32 = 15;
const LOCK_STALE: Duration = Duration::from_secs(60);
const LOCK_UPDATE: Duration = Duration::from_secs(5);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
const NO_IDENTITY_TOKEN: &str =
    "oidc_federation config requires an identity token (set authentication.identity_token, ANTHROPIC_IDENTITY_TOKEN_FILE, or ANTHROPIC_IDENTITY_TOKEN)";
const NO_RULE: &str = "oidc_federation config requires 'federation_rule_id'. Set it in authentication.federation_rule_id in your profile, or via ANTHROPIC_FEDERATION_RULE_ID (profile takes precedence).";
const NO_ORGANIZATION: &str = "oidc_federation config requires organization_id (set ANTHROPIC_ORGANIZATION_ID or config.organization_id)";

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Precedence {
    ProfileExplicit,
    EnvQuad,
    ProfileImplicit,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Kind {
    Federation,
    UserOauth,
}

#[derive(Clone, Debug)]
pub(crate) struct Error {
    pub(crate) message: String,
    pub(crate) status: Option<u16>,
    setup: bool,
    on_hold: Option<String>,
}

impl Error {
    fn new(message: impl Into<String>) -> Error {
        Error { message: message.into(), status: None, setup: false, on_hold: None }
    }

    fn http(message: impl Into<String>, status: u16) -> Error {
        Error { message: message.into(), status: Some(status), setup: false, on_hold: None }
    }

    pub(crate) fn retryable(&self) -> bool {
        !self.setup && self.on_hold.is_none() && self.status.is_none_or(|status| status == 401 || status >= 500)
    }

    pub(crate) fn display(&self) -> String {
        match &self.on_hold {
            Some(url) => format!("Your account is on hold and can't use Claude Code. View details or appeal: {url}"),
            None => format!("API Error: {}", self.message),
        }
    }
}

fn account_on_hold(body: &str) -> Option<String> {
    if crate::config::growthbook_feature("tengu_lively_beaver") != Some(Value::Bool(true)) || !body.contains("account_on_hold") {
        return None;
    }
    let parsed: Value = serde_json::from_str(body).ok()?;
    let error = parsed.get("error").and_then(Value::as_str)?;
    if !matches!(error, "invalid_grant" | "access_denied") || parsed.get("error_description").and_then(Value::as_str) != Some("account_on_hold") {
        return None;
    }
    let uri = match parsed.get("error_uri") {
        None => None,
        Some(Value::String(uri)) => Some(uri.as_str()),
        Some(_) => return None,
    };
    Some(crate::oauth::on_hold_url(uri))
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn debug(message: &str) {
    crate::skills::debug_log_line(message);
}

fn warn(message: &str) {
    crate::skills::debug_log_at("WARN", message);
}

fn env_trimmed(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|value| value.trim().to_string()).filter(|value| !value.is_empty())
}

fn env_raw(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn env_quad() -> bool {
    env_trimmed("ANTHROPIC_FEDERATION_RULE_ID").is_some() && env_trimmed("ANTHROPIC_ORGANIZATION_ID").is_some()
}

fn profile_kind(dir: &Path, name: &str) -> Option<Kind> {
    let config: Value = serde_json::from_str(&read_file(&dir.join("configs").join(format!("{name}.json"))).ok()?).ok()?;
    match config.pointer("/authentication/type").and_then(Value::as_str)? {
        "oidc_federation" => Some(Kind::Federation),
        "user_oauth" => {
            let credentials = config
                .pointer("/authentication/credentials_path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| dir.join("credentials").join(format!("{name}.json")));
            read_file(&credentials).ok().filter(|text| !text.trim().is_empty()).map(|_| Kind::UserOauth)
        }
        _ => None,
    }
}

pub(crate) fn precedence() -> Option<Precedence> {
    let dir = crate::oauth::anthropic_config_dir();
    if let Some(name) = env_trimmed("ANTHROPIC_PROFILE") {
        return profile_kind(&dir?, &name).map(|_| Precedence::ProfileExplicit);
    }
    if env_quad() {
        return Some(Precedence::EnvQuad);
    }
    let dir = dir?;
    profile_kind(&dir, &crate::oauth::active_profile(&dir)).map(|_| Precedence::ProfileImplicit)
}

fn profile_name(dir: &Path) -> String {
    env_trimmed("ANTHROPIC_PROFILE").unwrap_or_else(|| crate::oauth::active_profile(dir))
}

fn shadowed(api_key_helper: bool) -> bool {
    ["ANTHROPIC_UNIX_SOCKET", "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"]
        .iter()
        .any(|name| env_raw(name).is_some())
        || api_key_helper
        || !crate::mcp_login::first_party_provider()
}

pub(crate) fn active(api_key_helper: bool) -> Option<Kind> {
    let precedence = precedence()?;
    if shadowed(api_key_helper) {
        return None;
    }
    let kind = match precedence {
        Precedence::EnvQuad => Kind::Federation,
        _ => {
            let dir = crate::oauth::anthropic_config_dir()?;
            profile_kind(&dir, &profile_name(&dir))?
        }
    };
    if precedence == Precedence::ProfileImplicit {
        let claude_ai = kind == Kind::UserOauth && crate::oauth::load()
            .is_some_and(|stored| crate::oauth::inference_scope(&stored.scopes) && !stored.access_token.is_empty());
        if claude_ai || crate::oauth::organization_login_ended() || crate::keychain::read_unavailable() {
            return None;
        }
    }
    Some(kind)
}

pub(crate) fn profile_base_url() -> Option<String> {
    if !matches!(precedence()?, Precedence::ProfileExplicit | Precedence::ProfileImplicit) {
        return None;
    }
    let dir = crate::oauth::anthropic_config_dir()?;
    let config: Value = serde_json::from_str(&read_file(&dir.join("configs").join(format!("{}.json", profile_name(&dir)))).ok()?).ok()?;
    config.get("base_url").and_then(Value::as_str).map(str::trim).filter(|url| !url.is_empty()).map(str::to_string)
}

pub(crate) fn credential_base() -> String {
    let configured = if precedence() == Some(Precedence::EnvQuad) {
        env_trimmed("ANTHROPIC_BASE_URL")
    } else {
        profile_base_url()
    };
    configured.unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
}

fn io_message(error: &std::io::Error, path: &Path) -> String {
    io_message_for(error, "open", path)
}

fn io_message_for(error: &std::io::Error, syscall: &str, path: &Path) -> String {
    let path = path.display();
    match crate::platform::errno(&error) {
        Some(libc::ENOENT) => format!("ENOENT: no such file or directory, {syscall} '{path}'"),
        Some(libc::EACCES) => format!("EACCES: permission denied, {syscall} '{path}'"),
        Some(libc::EPERM) => format!("EPERM: operation not permitted, {syscall} '{path}'"),
        Some(libc::EISDIR) => "EISDIR: illegal operation on a directory, read".to_string(),
        Some(libc::ENOTDIR) => format!("ENOTDIR: not a directory, {syscall} '{path}'"),
        Some(libc::ENOTEMPTY) => format!("ENOTEMPTY: directory not empty, {syscall} '{path}'"),
        _ => error.to_string(),
    }
}

fn read_file(path: &Path) -> std::io::Result<String> {
    std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

fn now_secs() -> f64 {
    chrono::Utc::now().timestamp() as f64
}

fn sha256_hex(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn js_number(value: Option<&Value>) -> f64 {
    match value {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(flag)) => f64::from(u8::from(*flag)),
        Some(Value::Number(number)) => number.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                0.0
            } else {
                text.parse().unwrap_or(f64::NAN)
            }
        }
        Some(Value::Array(items)) => match items.as_slice() {
            [] => 0.0,
            [only] => js_number(Some(only)),
            _ => f64::NAN,
        },
        Some(Value::Object(_)) => f64::NAN,
    }
}

fn json_number(value: f64) -> Value {
    if value.fract() == 0.0 && value.abs() < 9.0e15 {
        Value::from(value as i64)
    } else {
        serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number)
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

fn sanitize(value: &Value) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::String(text) => Value::String(sanitize_text(text)),
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| matches!(key.as_str(), "error" | "error_description" | "error_uri"))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        ),
        _ => Value::Null,
    }
}

fn sanitize_text(text: &str) -> String {
    const KEEP: usize = 2000;
    if let Ok(parsed) = serde_json::from_str::<Value>(text) {
        return sanitize(&parsed).to_string();
    }
    let length = text.encode_utf16().count();
    if length <= KEEP {
        return text.to_string();
    }
    let kept = String::from_utf16_lossy(&text.encode_utf16().take(KEEP).collect::<Vec<_>>());
    format!("{kept}... <{} more chars>", length - KEEP)
}

#[derive(Clone)]
enum Identity {
    File(String),
    Value(String),
}

impl Identity {
    fn read(&self) -> Result<String, Error> {
        match self {
            Identity::Value(token) => Ok(token.clone()),
            Identity::File(path) => {
                let text = read_file(Path::new(path))
                    .map_err(|error| Error::new(format!("Failed to read identity token file at {path}: Error: {}", io_message(&error, Path::new(path)))))?;
                let token = text.trim();
                if token.is_empty() {
                    return Err(Error::new(format!("Identity token file at {path} is empty")));
                }
                Ok(token.to_string())
            }
        }
    }
}

struct Config {
    organization_id: Option<String>,
    workspace_id: Option<String>,
    base_url: Option<String>,
    federation_rule_id: String,
    service_account_id: Option<String>,
    identity_token: Option<Value>,
    scope: Option<String>,
    credentials_path: Option<String>,
}

impl Config {
    fn from_env() -> Option<Config> {
        let federation_rule_id = env_trimmed("ANTHROPIC_FEDERATION_RULE_ID")?;
        let organization_id = env_trimmed("ANTHROPIC_ORGANIZATION_ID")?;
        Some(Config {
            organization_id: Some(organization_id),
            workspace_id: env_trimmed("ANTHROPIC_WORKSPACE_ID"),
            base_url: env_trimmed("ANTHROPIC_BASE_URL"),
            federation_rule_id,
            service_account_id: env_trimmed("ANTHROPIC_SERVICE_ACCOUNT_ID"),
            identity_token: env_trimmed("ANTHROPIC_IDENTITY_TOKEN_FILE").map(|path| serde_json::json!({"source": "file", "path": path})),
            scope: env_trimmed("ANTHROPIC_SCOPE"),
            credentials_path: None,
        })
    }

    fn identity(&self) -> Result<Option<Identity>, Error> {
        if let Some(setting) = self.identity_token.as_ref().filter(|value| truthy(value)) {
            let source = match setting.get("source") {
                Some(Value::String(source)) => source.clone(),
                None => "undefined".to_string(),
                Some(other) => other.to_string(),
            };
            if source != "file" {
                return Err(Error::new(format!("identity_token.source \"{source}\" is not supported by this SDK version (only \"file\")")));
            }
            let path = setting.get("path").and_then(Value::as_str).filter(|path| !path.is_empty());
            let Some(path) = path else {
                return Err(Error::new("identity_token.source \"file\" requires a non-empty path"));
            };
            return Ok(Some(Identity::File(path.to_string())));
        }
        if let Some(path) = env_trimmed("ANTHROPIC_IDENTITY_TOKEN_FILE") {
            return Ok(Some(Identity::File(path)));
        }
        Ok(env_trimmed("ANTHROPIC_IDENTITY_TOKEN").map(Identity::Value))
    }
}

fn check_profile_name(name: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::new("profile name is empty"));
    }
    if name == "." || name == ".." {
        return Err(Error::new(format!("profile name \"{name}\" is not allowed")));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(Error::new(format!("profile name \"{name}\" must not contain path separators")));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
        return Err(Error::new(format!("profile name \"{name}\" contains disallowed characters (allowed: letters, digits, '_', '.', '-')")));
    }
    Ok(())
}

fn sdk_profile(dir: &Path) -> Result<String, Error> {
    if let Some(name) = env_trimmed("ANTHROPIC_PROFILE") {
        return Ok(name);
    }
    let path = dir.join("active_config");
    match read_file(&path) {
        Ok(text) => Ok(Some(text.trim().to_string()).filter(|name| !name.is_empty()).unwrap_or_else(|| "default".into())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok("default".into()),
        Err(error) => Err(Error::new(format!("failed to read {}: Error: {}", path.display(), io_message(&error, &path)))),
    }
}

fn profile_config() -> Result<Option<Config>, Error> {
    let Some(dir) = crate::oauth::anthropic_config_dir() else { return Ok(None) };
    let profile = sdk_profile(&dir)?;
    check_profile_name(&profile)?;
    let path = dir.join("configs").join(format!("{profile}.json"));
    let text = match read_file(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Config::from_env()),
        Err(error) => return Err(Error::new(format!("failed to read config file {}: Error: {}", path.display(), io_message(&error, &path)))),
    };
    let parsed: Value = serde_json::from_str(&text)
        .map_err(|error| Error::new(format!("failed to parse config file {}: SyntaxError: JSON Parse error: {error}", path.display())))?;
    let Some(authentication) = parsed.get("authentication").filter(|value| truthy(value)) else {
        return Err(Error::new(format!("config file {} is missing \"authentication\"", path.display())));
    };
    let kind = match authentication.get("type") {
        Some(Value::String(kind)) => kind.clone(),
        None => "undefined".to_string(),
        Some(other) => other.to_string(),
    };
    if kind != "oidc_federation" && kind != "user_oauth" {
        return Err(Error::new(format!("authentication.type \"{kind}\" is not a known authentication type")));
    }
    if kind != "oidc_federation" {
        return Ok(None);
    }
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_string);
    let identity_token = authentication
        .get("identity_token")
        .filter(|value| truthy(value))
        .cloned()
        .or_else(|| env_trimmed("ANTHROPIC_IDENTITY_TOKEN_FILE").map(|path| serde_json::json!({"source": "file", "path": path})));
    Ok(Some(Config {
        organization_id: text(parsed.get("organization_id")).or_else(|| env_trimmed("ANTHROPIC_ORGANIZATION_ID")),
        workspace_id: text(parsed.get("workspace_id")).or_else(|| env_trimmed("ANTHROPIC_WORKSPACE_ID")),
        base_url: text(parsed.get("base_url")),
        federation_rule_id: text(authentication.get("federation_rule_id"))
            .filter(|rule| !rule.is_empty())
            .or_else(|| env_trimmed("ANTHROPIC_FEDERATION_RULE_ID"))
            .unwrap_or_default(),
        service_account_id: text(authentication.get("service_account_id")).or_else(|| env_trimmed("ANTHROPIC_SERVICE_ACCOUNT_ID")),
        identity_token,
        scope: text(authentication.get("scope")).or_else(|| env_trimmed("ANTHROPIC_SCOPE")),
        credentials_path: text(authentication.get("credentials_path")).filter(|path| !path.is_empty()),
    }))
}

fn cache_dir() -> Option<PathBuf> {
    if let Some(dir) = env_raw("CLAUDE_CODE_FEDERATION_CACHE_DIR") {
        return Some(std::path::absolute(&dir).unwrap_or_else(|_| PathBuf::from(dir)));
    }
    Some(crate::oauth::anthropic_config_dir()?.join("credentials").join("federation"))
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use crate::platform::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn env_cache_path(config: &Config, base: &str) -> Option<PathBuf> {
    let configured = config.identity_token.as_ref().and_then(|setting| setting.get("path")).and_then(Value::as_str);
    let identity = match configured {
        Some(path) => match read_file(Path::new(path)) {
            Ok(text) => Some(text.trim().to_string()),
            Err(error) => {
                debug(&format!("wif: cannot read identity token at {path} ({}); federation token cache disabled", io_message(&error, Path::new(path))));
                return None;
            }
        },
        None => env_trimmed("ANTHROPIC_IDENTITY_TOKEN"),
    };
    let Some(identity) = identity.filter(|token| !token.is_empty()) else {
        debug("wif: no identity token; federation token cache disabled");
        return None;
    };
    let Some(dir) = cache_dir() else {
        debug("wif: no config directory, or a diskless session; federation token cache disabled");
        return None;
    };
    let prepared = (|| -> std::io::Result<Option<String>> {
        create_private_dir(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(&dir)?;
            let mode = meta.mode() & 0o777;
            if mode & 0o077 != 0 {
                return Ok(Some(format!(
                    "wif: {} is mode 0o{mode:o} (filesystem ignores modes, or directory pre-existed shared); federation token cache disabled",
                    dir.display()
                )));
            }
            // SAFETY: getuid has no preconditions.
            let uid = unsafe { libc::getuid() };
            if meta.uid() != uid {
                return Ok(Some(format!("wif: {} is owned by uid {}, not {uid}; federation token cache disabled", dir.display(), meta.uid())));
            }
        }
        Ok(None)
    })();
    match prepared {
        Ok(None) => {}
        Ok(Some(refusal)) => {
            debug(&refusal);
            return None;
        }
        Err(error) => {
            debug(&format!("wif: cannot prepare {} ({error}); federation token cache disabled", dir.display()));
            return None;
        }
    }
    let identity_hash = sha256_hex(&identity);
    let key = serde_json::to_string(&[
        config.federation_rule_id.as_str(),
        config.organization_id.as_deref().unwrap_or_default(),
        config.workspace_id.as_deref().unwrap_or_default(),
        config.service_account_id.as_deref().unwrap_or_default(),
        config.scope.as_deref().unwrap_or_default(),
        base,
        identity_hash.as_str(),
    ])
    .ok()?;
    Some(dir.join(format!("{}.json", sha256_hex(&key))))
}

fn profile_credentials_path(config: &Config) -> Result<Option<PathBuf>, Error> {
    if let Some(path) = &config.credentials_path {
        return Ok(Some(PathBuf::from(path)));
    }
    let Some(dir) = crate::oauth::anthropic_config_dir() else { return Ok(None) };
    let profile = sdk_profile(&dir)?;
    check_profile_name(&profile)?;
    Ok(Some(dir.join("credentials").join(format!("{profile}.json"))))
}

struct Setup {
    http: reqwest::Client,
    user_agent: String,
    endpoint: String,
    identity: Identity,
    federation_rule_id: String,
    organization_id: String,
    service_account_id: Option<String>,
    workspace_id: Option<String>,
    cache: Option<PathBuf>,
    lock_dir: Option<PathBuf>,
}

fn resolve(http: &reqwest::Client, user_agent: &str) -> Result<Option<Setup>, Error> {
    let precedence = precedence();
    let config = match precedence {
        Some(Precedence::EnvQuad) => Config::from_env(),
        _ => profile_config()?,
    };
    let Some(config) = config else { return Ok(None) };
    let base = config.base_url.as_deref().map(str::trim).filter(|url| !url.is_empty()).unwrap_or(DEFAULT_BASE_URL);
    if !crate::api::credential_origin::valid_base(base) {
        return Err(Error::new("Invalid federation credential endpoint"));
    }
    let cache = match config.credentials_path.as_ref() {
        Some(path) => Some(PathBuf::from(path)),
        None if precedence == Some(Precedence::EnvQuad) => env_cache_path(&config, base),
        None => profile_credentials_path(&config)?,
    };
    let Some(identity) = config.identity()? else { return Err(Error::new(NO_IDENTITY_TOKEN)) };
    if config.federation_rule_id.is_empty() {
        return Err(Error::new(NO_RULE));
    }
    let Some(organization_id) = config.organization_id.clone().filter(|org| !org.is_empty()) else {
        return Err(Error::new(NO_ORGANIZATION));
    };
    let lock_dir = cache.as_ref().and_then(|_| cache_dir()).inspect(|dir| {
        if let Err(error) = create_private_dir(dir) {
            warn(&format!("wif: cannot create {} ({error}); the credentials lock may be unavailable", dir.display()));
        }
    });
    Ok(Some(Setup {
        http: http.clone(),
        user_agent: user_agent.to_string(),
        endpoint: base.trim_end_matches('/').to_string(),
        identity,
        federation_rule_id: config.federation_rule_id,
        organization_id,
        service_account_id: config.service_account_id,
        workspace_id: config.workspace_id,
        cache,
        lock_dir,
    }))
}

fn check_endpoint(base: &str) -> Result<(), Error> {
    if base.is_empty() {
        return Ok(());
    }
    let url = reqwest::Url::parse(base)
        .map_err(|_| Error::new(format!("Invalid token endpoint base URL \"{base}\": TypeError: \"{base}\" cannot be parsed as a URL.")))?;
    if url.scheme() == "https" {
        return Ok(());
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if url.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1" | "::1") {
        return Ok(());
    }
    Err(Error::new(format!("Refusing to send credential over non-https token endpoint \"{base}\"")))
}

fn fetch_failure_parts(error: &reqwest::Error) -> (&'static str, String) {
    if error.is_timeout() {
        return ("TimeoutError", "The operation timed out.".to_string());
    }
    let mut source: Option<&dyn std::error::Error> = Some(error);
    let mut unresolved = false;
    while let Some(cause) = source {
        let text = cause.to_string();
        unresolved |= text.contains("dns error") || text.contains("failed to lookup address");
        source = cause.source();
    }
    if unresolved {
        let host = error.url().and_then(|url| url.host_str()).unwrap_or_default();
        return ("TypeError", format!("getaddrinfo ENOTFOUND {host}"));
    }
    if error.is_connect() {
        return ("TypeError", "Unable to connect. Is the computer able to access the url?".to_string());
    }
    ("TypeError", error.to_string())
}

fn fetch_failure(error: &reqwest::Error) -> String {
    let (name, message) = fetch_failure_parts(error);
    format!("{name}: {message}")
}

async fn read_capped(mut response: reqwest::Response) -> Result<String, Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| Error::new(fetch_failure_parts(&error).1))? {
        let room = BODY_LIMIT - body.len();
        if chunk.len() >= room {
            body.extend_from_slice(&chunk[..room]);
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[derive(Clone)]
struct Token {
    value: String,
    expires_at: Option<f64>,
}

async fn exchange(setup: &Setup) -> Result<Token, Error> {
    check_endpoint(&setup.endpoint)?;
    let assertion = setup.identity.read()?;
    let length = assertion.encode_utf16().count();
    if length > ASSERTION_LIMIT {
        return Err(Error::new(format!("Identity token is {} KiB, exceeds the 16 KiB assertion limit", length.div_ceil(1024))));
    }
    let mut body = Map::new();
    body.insert("grant_type".into(), GRANT_TYPE.into());
    body.insert("assertion".into(), assertion.into());
    body.insert("federation_rule_id".into(), setup.federation_rule_id.clone().into());
    body.insert("organization_id".into(), setup.organization_id.clone().into());
    if let Some(account) = setup.service_account_id.as_ref().filter(|account| !account.is_empty()) {
        body.insert("service_account_id".into(), account.clone().into());
    }
    if let Some(workspace) = setup.workspace_id.as_ref().filter(|workspace| !workspace.is_empty()) {
        body.insert("workspace_id".into(), workspace.clone().into());
    }
    let url = format!("{}{TOKEN_PATH}", setup.endpoint);
    let response = setup
        .http
        .post(&url)
        .timeout(EXCHANGE_TIMEOUT)
        .header("content-type", "application/json")
        .header("anthropic-beta", EXCHANGE_BETAS)
        .header("user-agent", &setup.user_agent)
        .body(Value::Object(body).to_string())
        .send()
        .await
        .map_err(|error| Error::new(format!("Failed to reach token endpoint {url}: {}", fetch_failure(&error))))?;
    let status = response.status().as_u16();
    let request_id = response.headers().get("request-id").and_then(|value| value.to_str().ok()).map(str::to_string);
    if !response.status().is_success() {
        let text = response.text().await.unwrap_or_default();
        let detail = sanitize_text(&text);
        let hint = if status == 401 {
            format!(
                " Ensure your federation rule matches your identity token. {}View your authentication events in the Workload identity page of Claude Console for more details.",
                if setup.workspace_id.as_ref().is_some_and(|workspace| !workspace.is_empty()) {
                    ""
                } else {
                    "If your federation rule is scoped to multiple workspaces, set the ANTHROPIC_WORKSPACE_ID environment variable, the 'workspace_id' config key, or the `workspaceId` option. "
                }
            )
        } else {
            String::new()
        };
        let request = request_id.map(|id| format!(" (request-id {id})")).unwrap_or_default();
        let on_hold = if matches!(status, 400 | 401 | 403) { account_on_hold(&detail) } else { None };
        return Err(Error { on_hold, ..Error::http(format!("Token exchange failed with status {status}{request}: {detail}{hint}"), status) });
    }
    let text = read_capped(response).await?;
    let parsed: Value =
        serde_json::from_str(&text).map_err(|_| Error::http(format!("Token endpoint returned non-JSON response (status {status})"), status))?;
    if parsed.is_null() {
        return Err(Error::new("null is not an object (evaluating 's.access_token')"));
    }
    let Some(access_token) = parsed.get("access_token").filter(|token| truthy(token)) else {
        return Err(Error::http(format!("Token endpoint response missing access_token: {}", sanitize(&parsed)), status));
    };
    if let Some(kind) = parsed.get("token_type").filter(|kind| truthy(kind)) {
        let kind = kind.as_str().map_or_else(|| kind.to_string(), str::to_string);
        if kind.to_lowercase() != "bearer" {
            return Err(Error::http(format!("Token endpoint response: unsupported token_type \"{kind}\" (want Bearer)"), status));
        }
    }
    let lifetime = js_number(parsed.get("expires_in"));
    if !lifetime.is_finite() {
        return Err(Error::http(format!("Token endpoint response missing required fields: {}", sanitize(&parsed)), status));
    }
    Ok(Token {
        value: access_token.as_str().map_or_else(|| access_token.to_string(), str::to_string),
        expires_at: Some(now_secs() + lifetime),
    })
}

fn check_permissions(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(real) = crate::platform::canonicalize(path) else { return Ok(()) };
        let Ok(meta) = std::fs::metadata(&real) else { return Ok(()) };
        let mode = meta.mode() & 0o777;
        let real = real.display();
        if mode & 0o022 != 0 {
            return Err(Error::new(format!(
                "Credentials file at {real} is group/world-writable (mode 0o{mode:o}); this allows other local users to plant tokens. Run `chmod 600 {real}`."
            )));
        }
        if mode & 0o044 != 0 {
            return Err(Error::new(format!(
                "Credentials file at {real} is group/world-readable (mode 0o{mode:o}); run `chmod 600 {real}` before retrying."
            )));
        }
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        if meta.uid() != uid {
            warn(&format!("credentials file at {real} is owned by uid {} (current process uid {uid}); verify this is intentional.", meta.uid()));
        }
    }
    Ok(())
}

async fn cached_exchange(setup: &Setup, cache: &Path, force: bool) -> Result<Token, Error> {
    check_permissions(cache)?;
    let previous = match read_file(cache) {
        Ok(text) => serde_json::from_str::<Value>(&text).ok(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            warn(&format!("Error: {}", io_message(&error, cache)));
            None
        }
    };
    if !force {
        let held = previous.as_ref().and_then(|record| record.get("access_token")).and_then(Value::as_str).filter(|token| !token.is_empty());
        if let Some(held) = held {
            let expires_at = previous.as_ref().and_then(|record| record.get("expires_at")).filter(|value| !value.is_null());
            let expires_at = expires_at.map(|value| js_number(Some(value)));
            if expires_at.is_none_or(|at| now_secs() < at - EXPIRY_SKEW_SECS) {
                return Ok(Token { value: held.to_string(), expires_at });
            }
        }
    }
    let token = exchange(setup).await?;
    let mut record = match previous {
        Some(Value::Object(record)) => record,
        _ => Map::new(),
    };
    record.insert("version".into(), "1.0".into());
    record.insert("type".into(), "oauth_token".into());
    record.insert("access_token".into(), token.value.clone().into());
    record.insert("expires_at".into(), token.expires_at.map_or(Value::Null, json_number));
    if let Err(error) = crate::oauth::write_private_json(cache, &Value::Object(record)) {
        warn(&format!("Error: {error}"));
    }
    Ok(token)
}

fn adopt(cache: &Path, refused: &[String]) -> Option<Token> {
    let found = (|| -> Result<Option<Token>, String> {
        check_permissions(cache).map_err(|error| error.message)?;
        let text = read_file(cache).map_err(|error| io_message(&error, cache))?;
        let record: Value = serde_json::from_str(&text).map_err(|error| format!("JSON Parse error: {error}"))?;
        let Some(token) = record.get("access_token").and_then(Value::as_str).filter(|token| !token.is_empty()) else { return Ok(None) };
        let expires_at = record.get("expires_at").filter(|value| !value.is_null()).map(|value| js_number(Some(value)));
        let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
        let usable = !refused.iter().any(|failed| failed == token) && expires_at.is_none_or(|at| now < at - EXPIRY_SKEW_SECS);
        Ok(usable.then(|| Token { value: token.to_string(), expires_at }))
    })();
    match found {
        Ok(Some(token)) => {
            debug("wif: adopting sibling-rotated access token from credentials file; skipping refresh grant");
            Some(token)
        }
        Ok(None) => None,
        Err(error) => {
            debug(&format!("wif: rotated-token adoption check failed: {error}"));
            None
        }
    }
}

fn lock_compromised(reason: &str) {
    crate::skills::debug_log_at("ERROR", &format!("WIF credentials lock compromised: {reason}"));
}

async fn lock(dir: &Path) -> Result<Option<lockfile::Lock>, Error> {
    for attempt in 0.. {
        let options = lockfile::Options { stale: LOCK_STALE, update: LOCK_UPDATE, on_compromised: lock_compromised };
        match lockfile::try_lock(dir, options) {
            lockfile::Acquire::Held(lock) => return Ok(Some(lock)),
            lockfile::Acquire::Unavailable(reason) => {
                debug(&format!(
                    "wif: credentials lock unavailable at {} ({reason}); refreshing without cross-process serialization",
                    dir.display()
                ));
                return Ok(None);
            }
            lockfile::Acquire::Busy if attempt >= LOCK_RETRIES => {
                return Err(Error::new(format!("Could not acquire credentials lock at {} after {LOCK_RETRIES} retries", dir.display())));
            }
            lockfile::Acquire::Busy => {
                let jitter = (uuid::Uuid::new_v4().as_u128() % 1000) as u64;
                tokio::time::sleep(Duration::from_millis(1000 + jitter)).await;
            }
        }
    }
    unreachable!("the lock loop returns")
}

async fn provide(setup: &Setup, force: bool, refused: &[String]) -> Result<Token, Error> {
    let Some(cache) = &setup.cache else { return exchange(setup).await };
    let Some(dir) = &setup.lock_dir else { return cached_exchange(setup, cache, force).await };
    let held = lock(dir).await?;
    let adopted = if force { adopt(cache, refused) } else { None };
    let outcome = match adopted {
        Some(token) => Ok(token),
        None => cached_exchange(setup, cache, force).await,
    };
    if let Some(Err(reason)) = held.map(lockfile::Lock::release) {
        debug(&format!("wif: lock release failed: {reason}"));
    }
    outcome
}

#[derive(Default)]
struct State {
    cached: Option<Token>,
    next_force: bool,
    last_advisory_error: f64,
    generation: u64,
    last_refresh: Option<Result<Token, Error>>,
    refused: VecDeque<String>,
    last: Option<Result<String, Error>>,
}

pub(crate) struct Federation {
    setup: std::sync::OnceLock<Result<Option<Arc<Setup>>, Error>>,
    state: Mutex<State>,
    refreshing: tokio::sync::Mutex<()>,
}

static FEDERATION: Mutex<Option<Arc<Federation>>> = Mutex::new(None);

pub(crate) fn federation() -> Arc<Federation> {
    let mut slot = FEDERATION.lock().unwrap_or_else(|error| error.into_inner());
    slot.get_or_insert_with(|| {
        Arc::new(Federation { setup: std::sync::OnceLock::new(), state: Mutex::default(), refreshing: tokio::sync::Mutex::const_new(()) })
    })
    .clone()
}

pub(crate) fn reset() {
    *FEDERATION.lock().unwrap_or_else(|error| error.into_inner()) = None;
}

impl Federation {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn setup(&self, http: &reqwest::Client, user_agent: &str) -> Result<Option<Arc<Setup>>, Error> {
        self.setup
            .get_or_init(|| {
                resolve(http, user_agent).map(|setup| setup.map(Arc::new)).map_err(|error| {
                    crate::skills::debug_log_at("ERROR", &format!("WIF credential resolution failed: {error}"));
                    Error { setup: true, ..error }
                })
            })
            .clone()
    }

    pub(crate) async fn token(self: &Arc<Self>, http: &reqwest::Client, user_agent: &str) -> Result<String, Error> {
        let outcome = self.fetch(http, user_agent).await;
        self.state().last = Some(outcome.clone());
        outcome
    }

    async fn fetch(self: &Arc<Self>, http: &reqwest::Client, user_agent: &str) -> Result<String, Error> {
        let Some(setup) = self.setup(http, user_agent)? else {
            return Err(Error { setup: true, ..Error::new(crate::api::NOT_LOGGED_IN) });
        };
        let (force, cached) = {
            let mut state = self.state();
            (std::mem::take(&mut state.next_force), state.cached.clone())
        };
        let Some(cached) = cached.filter(|_| !force) else {
            return self.refresh(&setup, force).await.map(|token| token.value);
        };
        let Some(expires_at) = cached.expires_at else { return Ok(cached.value) };
        let remaining = expires_at - now_secs();
        if remaining > REFRESH_AHEAD_SECS {
            return Ok(cached.value);
        }
        if remaining > EXPIRY_SKEW_SECS {
            self.background_refresh(setup);
            return Ok(cached.value);
        }
        self.refresh(&setup, false).await.map(|token| token.value)
    }

    async fn refresh(&self, setup: &Setup, force: bool) -> Result<Token, Error> {
        let seen = self.state().generation;
        let _flight = self.refreshing.lock().await;
        if !force {
            let state = self.state();
            if state.generation != seen {
                if let Some(outcome) = &state.last_refresh {
                    return outcome.clone();
                }
            }
        }
        let refused: Vec<String> = self.state().refused.iter().cloned().collect();
        let outcome = provide(setup, force, &refused).await;
        let mut state = self.state();
        state.generation += 1;
        state.last_refresh = Some(outcome.clone());
        if let Ok(token) = &outcome {
            state.cached = Some(token.clone());
        }
        outcome
    }

    fn background_refresh(self: &Arc<Self>, setup: Arc<Setup>) {
        if self.refreshing.try_lock().is_err() || now_secs() - self.state().last_advisory_error < ADVISORY_BACKOFF_SECS {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let this = self.clone();
        runtime.spawn(async move {
            if let Err(error) = this.refresh(&setup, false).await {
                this.state().last_advisory_error = now_secs();
                warn(&error.message);
            }
        });
    }

    pub(crate) fn issued_for(&self, base: &str) -> bool {
        matches!(self.setup.get(), Some(Ok(Some(setup))) if crate::api::credential_origin::matches(&setup.endpoint, base))
    }

    pub(crate) fn current(&self) -> Option<Result<String, Error>> {
        self.state().last.clone()
    }

    pub(crate) fn invalidate(&self, failed: Option<&str>) {
        if !matches!(self.setup.get(), Some(Ok(Some(_)))) {
            return;
        }
        let mut state = self.state();
        if let Some(failed) = failed.filter(|token| !token.is_empty()) {
            if !state.refused.iter().any(|held| held == failed) {
                state.refused.push_back(failed.to_string());
            }
            if state.refused.len() > FAILED_TOKENS_KEPT {
                state.refused.pop_front();
            }
        }
        state.cached = None;
        state.next_force = true;
    }
}

pub(crate) fn user_agent(entrypoint: &str) -> String {
    let tag = |name: &str, label: &str| {
        std::env::var(name).ok().filter(|value| !value.is_empty()).map(|value| format!(", {label}/{value}")).unwrap_or_default()
    };
    format!(
        "claude-cli/{} (external, {entrypoint}{}{})",
        crate::config::VERSION,
        tag("CLAUDE_AGENT_SDK_VERSION", "agent-sdk"),
        tag("CLAUDE_AGENT_SDK_CLIENT_APP", "client-app")
    )
}

pub(crate) fn session_entrypoint() -> String {
    if !crate::transcript::interactive() {
        return "sdk-cli".to_string();
    }
    env_raw("CLAUDE_CODE_ENTRYPOINT").unwrap_or_else(|| "cli".to_string())
}

static IN_USE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn note_in_use(in_use: bool) {
    IN_USE.store(in_use, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn in_use() -> bool {
    IN_USE.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn dispatch_first_party() -> bool {
    if std::env::var_os("ANTHROPIC_BASE_URL").is_some() || !in_use() {
        return true;
    }
    profile_base_url().is_none_or(|url| reqwest::Url::parse(&url).is_ok_and(|url| url.host_str() == Some("api.anthropic.com") && url.port().is_none()))
}

fn profile_workspace() -> Option<String> {
    let dir = crate::oauth::anthropic_config_dir()?;
    let config: Value = serde_json::from_str(&read_file(&dir.join("configs").join(format!("{}.json", profile_name(&dir)))).ok()?).ok()?;
    config.get("workspace_id").and_then(Value::as_str).map(str::to_string).or_else(|| env_trimmed("ANTHROPIC_WORKSPACE_ID")).filter(|id| !id.is_empty())
}

pub(crate) async fn endpoint_headers(http: &reqwest::Client, entrypoint: &str, api_key_helper: bool, base: &str) -> Option<Result<Vec<(&'static str, String)>, Error>> {
    let kind = active(api_key_helper)?;
    let token = match kind {
        Kind::Federation => {
            let federation = federation();
            let token = federation.token(http, &user_agent(entrypoint)).await;
            if token.is_ok() && !federation.issued_for(base) {
                return Some(Err(Error::new("Federation token origin mismatch")));
            }
            token
        }
        Kind::UserOauth => {
            let profile = crate::oauth::profile_token(false)?;
            if !crate::api::credential_origin::matches(profile.credential_base(), base) {
                return Some(Err(Error::new("OAuth profile origin mismatch")));
            }
            if profile.fresh() {
                Ok(profile.access_token.clone())
            } else {
                profile.refresh().await.map_err(|error| Error::new(error.to_string()))
            }
        }
    };
    Some(token.map(|token| {
        let mut headers = Vec::with_capacity(3);
        if let Some(workspace) = profile_workspace().filter(|_| kind == Kind::UserOauth) {
            headers.push(("anthropic-workspace-id", workspace));
        }
        headers.push(("authorization", format!("Bearer {token}")));
        headers.push(("anthropic-beta", "oauth-2025-04-20".to_string()));
        headers
    }))
}

pub(crate) fn profile_organization() -> Option<String> {
    if matches!(precedence()?, Precedence::EnvQuad) {
        return None;
    }
    let dir = crate::oauth::anthropic_config_dir()?;
    let name = profile_name(&dir);
    let config = read_file(&dir.join("configs").join(format!("{name}.json"))).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok());
    let path = config
        .as_ref()
        .and_then(|config| config.pointer("/authentication/credentials_path"))
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.join("credentials").join(format!("{name}.json")));
    let record: Value = serde_json::from_str(&read_file(&path).ok()?).ok()?;
    record.get("organization_uuid").and_then(Value::as_str).map(str::to_string)
}

pub(crate) fn profile_source(dir: &Path, name: &str) -> String {
    format!("{}\0{name}", std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf()).display())
}

pub(crate) fn source_location(precedence: Option<Precedence>) -> String {
    if precedence == Some(Precedence::EnvQuad) {
        return std::env::var("ANTHROPIC_FEDERATION_RULE_ID").map(|rule| rule.trim().to_string()).unwrap_or_default();
    }
    match (crate::oauth::anthropic_config_dir(), precedence) {
        (Some(dir), Some(_)) => profile_source(&dir, &profile_name(&dir)),
        _ => String::new(),
    }
}

pub(crate) fn status_label() -> String {
    let tail = |id: &str| {
        let units: Vec<u16> = id.encode_utf16().collect();
        if units.len() <= 6 {
            id.to_string()
        } else {
            format!("\u{2026}{}", String::from_utf16_lossy(&units[units.len() - 6..]))
        }
    };
    match precedence() {
        Some(Precedence::EnvQuad) => {
            let workspace = env_trimmed("ANTHROPIC_WORKSPACE_ID")
                .map(|id| format!(" \u{b7} ws {}", if id.starts_with("wrkspc_") { tail(&id) } else { id }))
                .unwrap_or_default();
            let raw = |name: &str| std::env::var(name).unwrap_or_default();
            format!(
                "env-quad \u{b7} org {} \u{b7} rule {}{workspace}",
                tail(&raw("ANTHROPIC_ORGANIZATION_ID")),
                tail(&raw("ANTHROPIC_FEDERATION_RULE_ID"))
            )
        }
        Some(_) => {
            let dir = crate::oauth::anthropic_config_dir();
            let name = dir.as_deref().map_or_else(|| "default".to_string(), profile_name);
            let kind = dir.as_deref().and_then(|dir| profile_kind(dir, &name)).map_or("unknown", |kind| match kind {
                Kind::Federation => "oidc_federation",
                Kind::UserOauth => "user_oauth",
            });
            format!("credentials-file \u{b7} {kind} \u{b7} profile {name}")
        }
        None => "inactive".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_keeps_only_oauth_error_fields() {
        assert_eq!(
            sanitize_text(r#"{"error":"invalid_grant","error_description":"bad","trace":"x"}"#),
            r#"{"error":"invalid_grant","error_description":"bad"}"#
        );
        assert_eq!(sanitize_text("[1,2]"), "null");
        assert_eq!(sanitize_text("plain"), "plain");
        let long = "x".repeat(2005);
        assert_eq!(sanitize_text(&long), format!("{}... <5 more chars>", "x".repeat(2000)));
    }

    #[test]
    fn endpoint_must_be_https_or_loopback() {
        assert!(check_endpoint("https://api.anthropic.com").is_ok());
        assert!(check_endpoint("http://127.0.0.1:8080").is_ok());
        assert!(check_endpoint("http://[::1]:1").is_ok());
        assert_eq!(
            check_endpoint("http://example.com").unwrap_err().message,
            "Refusing to send credential over non-https token endpoint \"http://example.com\""
        );
    }

    #[test]
    fn retry_follows_status() {
        assert!(Error::new("x").retryable());
        assert!(Error::http("x", 401).retryable());
        assert!(Error::http("x", 503).retryable());
        assert!(!Error::http("x", 400).retryable());
        assert!(!Error::http("x", 429).retryable());
        assert!(!Error { setup: true, ..Error::new("x") }.retryable());
    }

    #[test]
    fn numbers_follow_javascript() {
        assert!(js_number(None).is_nan());
        assert_eq!(js_number(Some(&Value::Null)), 0.0);
        assert_eq!(js_number(Some(&Value::from("3600"))), 3600.0);
        assert!(js_number(Some(&Value::from("soon"))).is_nan());
        assert_eq!(json_number(1_800_000_000.0), Value::from(1_800_000_000_i64));
    }

    #[test]
    fn profile_names_are_checked() {
        assert!(check_profile_name("work.prod-1").is_ok());
        assert_eq!(check_profile_name("..").unwrap_err().message, "profile name \"..\" is not allowed");
        assert_eq!(check_profile_name("a/b").unwrap_err().message, "profile name \"a/b\" must not contain path separators");
    }
}
