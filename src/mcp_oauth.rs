use anyhow::{anyhow, Result};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use crate::mcp::ServerConfig;

const PROTOCOL_VERSION: &str = "2025-11-25";
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const FLOW_DISCOVERY_TTL: Duration = Duration::from_secs(600);
const FLOW_TIMEOUT: Duration = Duration::from_secs(300);
const FLOW_REUSE: Duration = Duration::from_secs(180);
const NEEDS_AUTH_TTL_MS: i64 = 900_000;
const NEEDS_AUTH_LONG_TTL_MS: i64 = 14_400_000;
const NEEDS_AUTH_REFRESHABLE_TTL_MS: i64 = 90_000;
const CACHE_SKEW_MS: i64 = 60_000;
const DEFAULT_CALLBACK_PORT: u16 = 3118;
const CLIENT_METADATA_DOCUMENT: &str = "https://claude.ai/oauth/claude-code-client-metadata";

pub const AUTHENTICATE: &str = "authenticate";
pub const COMPLETE_AUTHENTICATION: &str = "complete_authentication";

#[derive(Debug)]
pub struct OAuthError {
    pub code: String,
    pub description: String,
}

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.description.is_empty() { &self.code } else { &self.description })
    }
}

impl std::error::Error for OAuthError {}

#[derive(Debug)]
struct RegistrationDeferred;

impl std::fmt::Display for RegistrationDeferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authentication required; client registration is deferred until the user authenticates")
    }
}

impl std::error::Error for RegistrationDeferred {}

#[derive(Debug)]
struct Unauthorized(&'static str);

impl std::fmt::Display for Unauthorized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Unauthorized {}

#[derive(Debug)]
pub struct AuthenticationCancelled;

impl std::fmt::Display for AuthenticationCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authentication was cancelled")
    }
}

impl std::error::Error for AuthenticationCancelled {}

#[derive(Debug)]
struct MetadataInvalid {
    path: String,
    message: String,
}

impl std::fmt::Display for MetadataInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Server OAuth metadata invalid: {} — {}", if self.path.is_empty() { "(root)" } else { &self.path }, self.message)
    }
}

impl std::error::Error for MetadataInvalid {}

#[derive(Debug)]
pub struct CredentialStoreUnavailable {
    server: String,
    read_too_late: bool,
}

impl CredentialStoreUnavailable {
    pub const CODE: &'static str = "CREDENTIAL_STORE_UNAVAILABLE";
}

impl std::fmt::Display for CredentialStoreUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.read_too_late {
            write!(f, "A request to MCP server \"{}\" was sent without your stored credentials, so the server rejected it. The credentials are available now. Try again.", self.server)
        } else {
            let tail = if cfg!(target_os = "macos") { "If your Mac's keychain is locked, unlock it, then try again." } else { "Try again." };
            write!(f, "Couldn't read the stored credentials for MCP server \"{}\", so the request didn't run. {tail}", self.server)
        }
    }
}

impl std::error::Error for CredentialStoreUnavailable {}

#[derive(Debug)]
struct GrantOriginMismatch {
    issued_by: String,
    endpoint: String,
}

impl std::fmt::Display for GrantOriginMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Refusing to send stored OAuth credentials to {}: they were issued by {}", self.endpoint, self.issued_by)
    }
}

impl std::error::Error for GrantOriginMismatch {}

pub enum Challenge {
    Retry,
    NeedsAuth(Option<String>),
}

fn is_unauthorized(error: &anyhow::Error) -> bool {
    error.downcast_ref::<RegistrationDeferred>().is_some() || error.downcast_ref::<Unauthorized>().is_some()
}

pub(crate) mod xaa;

mod storage {
    use serde_json::Value;

    pub(crate) use crate::keychain::{Inaccessible, StrictRead};

    #[cfg(not(test))]
    pub fn read() -> Value {
        crate::oauth::read_credentials()
    }

    #[cfg(not(test))]
    pub fn read_strict(mode: Inaccessible) -> StrictRead {
        crate::oauth::read_credentials_strict(mode)
    }

    #[cfg(not(test))]
    pub fn mutate(edit: impl FnOnce(&mut Value) -> bool) -> anyhow::Result<bool> {
        crate::oauth::mutate_credentials(edit)
    }

    #[cfg(not(test))]
    pub fn secure_dir() -> std::path::PathBuf {
        crate::keychain::storage_dir()
    }

    #[cfg(not(test))]
    fn cache_path() -> std::path::PathBuf {
        crate::config::config_dir().join("mcp-needs-auth-cache.json")
    }

    #[cfg(not(test))]
    pub fn read_cache() -> Option<String> {
        std::fs::read_to_string(cache_path()).ok()
    }

    #[cfg(not(test))]
    pub fn write_cache(text: &str) {
        let path = cache_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, text);
    }

    #[cfg(not(test))]
    pub fn delete_cache() {
        let _ = std::fs::remove_file(cache_path());
    }

    // Tests never reach the keychain or the user's config dir. `FAILING`
    // makes every strict read fail, as a keychain `security` cannot open.
    #[cfg(test)]
    static STORE: parking_lot::Mutex<Option<Value>> = parking_lot::Mutex::new(None);
    #[cfg(test)]
    static CACHE: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);
    #[cfg(test)]
    thread_local! {
        pub static FAILING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    #[cfg(test)]
    static WRITES: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[cfg(test)]
    pub fn read() -> Value {
        STORE.lock().clone().unwrap_or_else(|| serde_json::json!({}))
    }

    #[cfg(test)]
    pub fn read_strict(_mode: Inaccessible) -> StrictRead {
        if FAILING.with(std::cell::Cell::get) {
            return StrictRead::Failed;
        }
        StrictRead::Present(read())
    }

    #[cfg(test)]
    pub fn mutate(edit: impl FnOnce(&mut Value) -> bool) -> anyhow::Result<bool> {
        let _guard = WRITES.lock();
        let mut root = match read_strict(Inaccessible::FailureIfTransient) {
            StrictRead::Failed => return Err(anyhow::Error::new(crate::oauth::CredentialReadFailed)),
            StrictRead::Present(value) if value.is_object() => value,
            _ => serde_json::json!({}),
        };
        if !edit(&mut root) {
            return Ok(false);
        }
        *STORE.lock() = Some(root);
        Ok(true)
    }

    #[cfg(test)]
    pub fn secure_dir() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("mcp-oauth-tests-{}", std::process::id()))
    }

    #[cfg(test)]
    pub fn read_cache() -> Option<String> {
        CACHE.lock().clone()
    }

    #[cfg(test)]
    pub fn write_cache(text: &str) {
        *CACHE.lock() = Some(text.to_string());
    }

    #[cfg(test)]
    pub fn delete_cache() {
        *CACHE.lock() = None;
    }
}

use crate::util::now_ms_i64 as now_ms;

fn signed_out_fallback() -> bool {
    !matches!(crate::config::growthbook_feature("tengu_mcp_signed_out_fallback"), Some(Value::Bool(false)))
}

fn recent_rejection(at: i64) -> bool {
    let age = now_ms() - at;
    age > -60_000 && age <= 604_800_000
}

static REJECTED_STORED: LazyLock<std::sync::Mutex<HashMap<String, String>>> = LazyLock::new(Default::default);
static SAVED_TOKENS: LazyLock<std::sync::Mutex<HashMap<String, (String, Instant)>>> = LazyLock::new(Default::default);

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

pub fn server_key(name: &str, config: &ServerConfig) -> String {
    let mut object = Map::new();
    if let Some(kind) = &config.kind {
        object.insert("type".into(), json!(kind));
    }
    if let Some(url) = &config.url {
        object.insert("url".into(), json!(url));
    }
    object.insert("headers".into(), json!(config.headers));
    let digest = Sha256::digest(Value::Object(object).to_string().as_bytes());
    let hex: String = digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect();
    format!("{name}|{hex}")
}

fn stored_entry(key: &str) -> Option<Map<String, Value>> {
    storage::read().get("mcpOAuth")?.get(key)?.as_object().cloned()
}

fn mutate_entries(edit: impl FnOnce(&mut Map<String, Value>) -> bool) -> bool {
    storage::mutate(|root| {
        let Some(object) = root.as_object_mut() else { return false };
        let mut entries = object.get("mcpOAuth").and_then(Value::as_object).cloned().unwrap_or_default();
        if !edit(&mut entries) {
            return false;
        }
        object.insert("mcpOAuth".into(), Value::Object(entries));
        true
    })
    .unwrap_or(false)
}

fn put(map: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    match value {
        Some(value) => {
            map.insert(key.to_string(), value);
        }
        None => {
            map.shift_remove(key);
        }
    }
}

fn text(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_str).map(str::to_string)
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

fn oauth_field<'a>(config: &'a ServerConfig, key: &str) -> Option<&'a Value> {
    config.extra.get("oauth")?.get(key)
}

fn configured_client_id(config: &ServerConfig) -> Option<String> {
    non_empty(oauth_field(config, "clientId").and_then(Value::as_str).map(str::to_string))
}

fn configured_callback_port(config: &ServerConfig) -> Option<u16> {
    oauth_field(config, "callbackPort").and_then(Value::as_u64).and_then(|port| u16::try_from(port).ok()).filter(|port| *port > 0)
}

pub(crate) fn configured_metadata_url(config: &ServerConfig) -> Option<String> {
    non_empty(oauth_field(config, "authServerMetadataUrl").and_then(Value::as_str).map(str::to_string))
}

pub(crate) fn configured_scopes(config: &ServerConfig) -> Option<String> {
    non_empty(oauth_field(config, "scopes").and_then(Value::as_str).map(str::to_string))
}

pub fn uses_xaa(config: &ServerConfig) -> bool {
    oauth_field(config, "xaa").and_then(Value::as_bool) == Some(true)
}

fn xaa_enabled() -> bool {
    std::env::var("CLAUDE_CODE_ENABLE_XAA").is_ok_and(|value| matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn has_authorization_header(config: &ServerConfig) -> bool {
    config.headers.keys().any(|name| name.eq_ignore_ascii_case("authorization"))
}

fn has_headers_helper(config: &ServerConfig) -> bool {
    config.extra.get("headersHelper").is_some_and(|helper| !helper.is_null())
}

pub fn can_authenticate(config: &ServerConfig) -> bool {
    !has_authorization_header(config) && config.url.as_deref().is_some_and(|url| reqwest::Url::parse(url).is_ok())
}

pub fn reconnects_while_waiting(config: &ServerConfig) -> bool {
    has_headers_helper(config) || has_authorization_header(config)
}

fn plugin_source(config: &ServerConfig) -> bool {
    config.extra.get("pluginSource").is_some_and(|source| !source.is_null())
}

fn credentials_elsewhere(config: &ServerConfig) -> bool {
    (xaa_enabled() && uses_xaa(config)) || has_headers_helper(config) || !config.headers.is_empty()
}

fn is_remote(config: &ServerConfig) -> bool {
    matches!(config.transport_name().as_str(), "http" | "streamable-http" | "sse")
}

pub fn provides_auth(config: &ServerConfig) -> bool {
    is_remote(config) && !has_authorization_header(config) && !has_headers_helper(config)
}

pub fn client_secret_configured(name: &str, config: &ServerConfig) -> bool {
    storage::read()
        .get("mcpOAuthClientConfig")
        .and_then(|configs| configs.get(server_key(name, config)))
        .and_then(|entry| entry.get("clientSecret"))
        .and_then(Value::as_str)
        .is_some()
}

fn read_cache() -> Map<String, Value> {
    storage::read_cache()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default()
}

fn auth_config_hash(config: &ServerConfig) -> String {
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, config).expect("serializable server configuration");
    format!("{:x}", hash.finalize())
}

pub fn record_needs_auth(name: &str, config: &ServerConfig) {
    let refreshable = matches!(config.transport_name().as_str(), "http" | "streamable-http" | "sse")
        && stored_entry(&server_key(name, config)).is_some_and(|entry| entry.get("refreshToken").and_then(Value::as_str).is_some_and(|token| !token.is_empty()));
    let mut cache = read_cache();
    let mut record = Map::new();
    record.insert("timestamp".into(), json!(now_ms()));
    record.insert("configHash".into(), Value::String(auth_config_hash(config)));
    if config.transport_name() == "claudeai-proxy" {
        if let Some(id) = config.extra.get("id").and_then(Value::as_str) {
            record.insert("id".into(), json!(id));
        }
    }
    if refreshable {
        record.insert("ttlMs".into(), json!(NEEDS_AUTH_REFRESHABLE_TTL_MS));
    }
    cache.insert(name.to_string(), Value::Object(record));
    storage::write_cache(&Value::Object(cache).to_string());
}

pub fn forget_needs_auth(name: &str) {
    let mut cache = read_cache();
    if cache.shift_remove(name).is_some() {
        storage::write_cache(&Value::Object(cache).to_string());
    }
}

pub(crate) fn metadata_found(name: &str, config: &ServerConfig) -> bool {
    stored_entry(&server_key(name, config)).is_some_and(|entry| entry.get("discoveryState").and_then(|s|s.get("oauthMetadataFound")).and_then(Value::as_bool) == Some(true))
}

pub fn clear_needs_auth_cache() {
    storage::delete_cache();
}

fn cached_needs_auth(name: &str, config: &ServerConfig) -> bool {
    let cache = read_cache();
    let Some(record) = cache.get(name) else { return false };
    if record.get("configHash").and_then(Value::as_str) != Some(auth_config_hash(config).as_str()) {
        return false;
    }
    let kind = config.transport_name();
    let id = record.get("id").and_then(Value::as_str);
    if kind == "claudeai-proxy" && id != config.extra.get("id").and_then(Value::as_str) {
        return false;
    }
    if kind == "stdio" {
        return false;
    }
    let remote = matches!(kind.as_str(), "http" | "streamable-http" | "sse");
    if remote && plugin_source(config) && id.is_some() {
        return false;
    }
    let long = kind == "claudeai-proxy" || (plugin_source(config) && remote && !credentials_elsewhere(config));
    let ttl = record.get("ttlMs").and_then(Value::as_i64).unwrap_or(if long { NEEDS_AUTH_LONG_TTL_MS } else { NEEDS_AUTH_TTL_MS });
    let Some(timestamp) = record.get("timestamp").and_then(Value::as_i64) else { return false };
    let age = now_ms() - timestamp;
    age > -CACHE_SKEW_MS && age < ttl
}

fn stub_entry_pending(name: &str, config: &ServerConfig) -> bool {
    stub_entry_pending_with(name, config, config.extra.get("redialToRelearnRegistration").and_then(Value::as_bool) == Some(true))
}

fn stub_entry_pending_with(name: &str, config: &ServerConfig, redial: bool) -> bool {
    if credentials_elsewhere(config) {
        return false;
    }
    let Some(entry) = stored_entry(&server_key(name, config)) else { return false };
    let not_offered = entry.get("discoveryState").and_then(|state| state.get("registrationNotOfferedAt")).and_then(Value::as_i64);
    if redial {
        if let Some(at) = not_offered {
            let age = now_ms() - at;
            if !(age > -CACHE_SKEW_MS && age <= 2_592_000_000) {
                return false;
            }
        }
    }
    non_empty(text(&entry, "accessToken")).is_none()
        && non_empty(text(&entry, "refreshToken")).is_none()
        && entry.get("discoveryState").and_then(|state| state.get("oauthMetadataFound")).and_then(Value::as_bool) == Some(true)
}

pub(crate) fn sign_in_pending_or_lapsed(name: &str, config: &ServerConfig) -> bool {
    if stub_entry_pending_with(name, config, false) {
        return true;
    }
    if credentials_elsewhere(config) {
        return false;
    }
    let Some(entry) = stored_entry(&server_key(name, config)) else { return false };
    non_empty(text(&entry, "accessToken")).is_some()
        && non_empty(text(&entry, "refreshToken")).is_none()
        && entry.get("expiresAt").and_then(Value::as_f64).is_some_and(|at| at < now_ms() as f64)
}

pub fn startup_skip(name: &str, config: &ServerConfig) -> bool {
    let kind = config.transport_name();
    if !matches!(kind.as_str(), "http" | "streamable-http" | "sse" | "claudeai-proxy") {
        return false;
    }
    cached_needs_auth(name, config) || (kind != "claudeai-proxy" && stub_entry_pending(name, config))
}

pub fn clear_tokenless_entry(name: &str, config: &ServerConfig) {
    let key = server_key(name, config);
    let Some(entry) = stored_entry(&key) else { return };
    if non_empty(text(&entry, "accessToken")).is_some() || non_empty(text(&entry, "refreshToken")).is_some() {
        return;
    }
    mutate_entries(|entries| {
        let Some(current) = entries.get(&key).and_then(Value::as_object) else { return false };
        if non_empty(text(current, "accessToken")).is_some() || non_empty(text(current, "refreshToken")).is_some() {
            return false;
        }
        entries.shift_remove(&key).is_some()
    });
}

enum Body {
    Empty,
    Form(Vec<(String, String)>),
    Json(String),
}

struct Answer {
    status: u16,
    body: String,
}

impl Answer {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    fn client_error(&self) -> bool {
        (400..500).contains(&self.status) || self.status == 502
    }
}

// Keep the construction error until a network operation actually needs the
// client. A default client would silently restore automatic redirects.
type OAuthClient = reqwest::Result<reqwest::Client>;

fn http_client() -> OAuthClient {
    crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

fn check_endpoint(url: &reqwest::Url) -> Result<()> {
    if !crate::api::credential_origin::allowed_endpoint(url) {
        return Err(anyhow!("MCP OAuth requires HTTPS or loopback HTTP without embedded credentials"));
    }
    Ok(())
}

fn same_origin(a: &reqwest::Url, b: &str) -> bool {
    reqwest::Url::parse(b).is_ok_and(|b| a.origin() == b.origin())
}

fn form_encode(pairs: &[(String, String)]) -> String {
    let mut serializer = reqwest::Url::parse("http://x/").expect("static url");
    serializer.query_pairs_mut().extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    serializer.query().unwrap_or("").to_string()
}

async fn fetch(
    client: &OAuthClient,
    config: &ServerConfig,
    method: reqwest::Method,
    url: &reqwest::Url,
    headers: &[(&str, String)],
    body: &Body,
) -> Result<Answer> {
    check_endpoint(url)?;
    let client = client.as_ref().map_err(|_| anyhow!("Failed to initialize MCP OAuth HTTP client"))?;
    let build = || {
        let mut request = client.request(method.clone(), url.clone());
        if config.url.as_deref().is_some_and(|server| same_origin(url, server)) {
            for (name, value) in &config.headers {
                if !name.eq_ignore_ascii_case("authorization") {
                    request = request.header(name.as_str(), value.as_str());
                }
            }
        }
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        match body {
            Body::Empty => request,
            Body::Form(pairs) => request.body(form_encode(pairs)),
            Body::Json(text) => request.body(text.clone()),
        }
    };
    let response = match build().send().await {
        Ok(response) => response,
        Err(error) if error.is_connect() || error.is_timeout() => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            build().send().await.map_err(|error| anyhow!(error.without_url()))?
        }
        Err(error) => return Err(anyhow!(error.without_url())),
    };
    // Even a same-origin redirect could replay a grant at a different path.
    if response.status().is_redirection() {
        return Err(anyhow!("Stopped an MCP OAuth redirect (HTTP {})", response.status().as_u16()));
    }
    let status = response.status().as_u16();
    let body = response.text().await.map_err(|error| anyhow!(error.without_url()))?;
    let answer = Answer { status, body };
    Ok(if method == reqwest::Method::POST { normalize_error_body(answer) } else { answer })
}

fn normalize_error_body(answer: Answer) -> Answer {
    if !answer.ok() {
        return answer;
    }
    let Ok(value) = serde_json::from_str::<Value>(&answer.body) else { return answer };
    if is_token_response(&value) {
        return answer;
    }
    let Some(code) = value.get("error").and_then(Value::as_str) else { return answer };
    let description = value.get("error_description").and_then(Value::as_str);
    let body = if matches!(code, "invalid_refresh_token" | "expired_refresh_token" | "token_expired") {
        json!({
            "error": "invalid_grant",
            "error_description": description.map(str::to_string).unwrap_or_else(|| format!("Server returned non-standard error code: {code}")),
        })
    } else {
        value.clone()
    };
    Answer { status: 400, body: body.to_string() }
}

fn is_token_response(value: &Value) -> bool {
    value.get("access_token").is_some_and(Value::is_string) && value.get("token_type").is_some_and(Value::is_string)
}

fn oauth_error(answer: &Answer) -> anyhow::Error {
    let parsed = serde_json::from_str::<Value>(&answer.body).ok();
    match parsed.as_ref().and_then(|value| value.get("error").and_then(Value::as_str).map(|code| (code, value))) {
        Some((code, value)) => anyhow::Error::new(OAuthError {
            code: code.to_string(),
            description: value.get("error_description").and_then(Value::as_str).unwrap_or("").to_string(),
        }),
        None => anyhow::Error::new(OAuthError {
            code: "server_error".into(),
            description: format!("HTTP {}: Invalid OAuth error response. Raw body: {}", answer.status, answer.body),
        }),
    }
}

fn parse_json(answer: &Answer) -> Result<Value> {
    serde_json::from_str(&answer.body).map_err(|error| anyhow!("{error}"))
}

fn unsafe_url(text: &str) -> Option<&'static str> {
    match reqwest::Url::parse(text) {
        Err(_) => Some("URL must be parseable"),
        Ok(url) if matches!(url.scheme(), "javascript" | "data" | "vbscript") => Some("URL cannot use javascript:, data:, or vbscript: scheme"),
        Ok(_) => None,
    }
}

#[derive(Clone, Copy)]
enum Field {
    Text,
    Url,
    OptionalUrl,
    List,
}

const OAUTH_FIELDS: &[(&str, Field)] = &[
    ("issuer", Field::Text),
    ("authorization_endpoint", Field::Url),
    ("token_endpoint", Field::Url),
    ("registration_endpoint", Field::OptionalUrl),
    ("response_types_supported", Field::List),
    ("service_documentation", Field::OptionalUrl),
    ("revocation_endpoint", Field::OptionalUrl),
];

const OIDC_FIELDS: &[(&str, Field)] = &[
    ("issuer", Field::Text),
    ("authorization_endpoint", Field::Url),
    ("token_endpoint", Field::Url),
    ("userinfo_endpoint", Field::OptionalUrl),
    ("jwks_uri", Field::Url),
    ("registration_endpoint", Field::OptionalUrl),
    ("response_types_supported", Field::List),
    ("subject_types_supported", Field::List),
    ("id_token_signing_alg_values_supported", Field::List),
    ("op_policy_uri", Field::OptionalUrl),
    ("op_tos_uri", Field::OptionalUrl),
];

fn check_as_metadata(value: &Value, oidc: bool) -> Result<()> {
    let fields = if oidc { OIDC_FIELDS } else { OAUTH_FIELDS };
    for (field, kind) in fields {
        let found = value.get(*field);
        let message = match (kind, found) {
            (Field::OptionalUrl, None) => None,
            (Field::Text, Some(Value::String(_))) => None,
            (Field::Url | Field::OptionalUrl, Some(Value::String(text))) => unsafe_url(text).map(str::to_string),
            (Field::List, Some(Value::Array(_))) => None,
            (Field::List, found) => Some(missing(found, "array")),
            (_, found) => Some(missing(found, "string")),
        };
        if let Some(message) = message {
            return Err(anyhow::Error::new(MetadataInvalid { path: (*field).into(), message }));
        }
    }
    Ok(())
}

fn check_resource_metadata(value: &Value) -> Result<()> {
    let invalid = |path: String, message: String| Err(anyhow::Error::new(MetadataInvalid { path, message }));
    match value.get("resource") {
        Some(Value::String(text)) if reqwest::Url::parse(text).is_err() => return invalid("resource".into(), "Invalid URL".into()),
        Some(Value::String(_)) => {}
        found => return invalid("resource".into(), missing(found, "string")),
    }
    match value.get("authorization_servers") {
        None => {}
        Some(Value::Array(servers)) => {
            for (index, server) in servers.iter().enumerate() {
                let message = match server {
                    Value::String(text) => unsafe_url(text).map(str::to_string),
                    other => Some(missing(Some(other), "string")),
                };
                if let Some(message) = message {
                    return invalid(format!("authorization_servers.{index}"), message);
                }
            }
        }
        found => return invalid("authorization_servers".into(), missing(found, "array")),
    }
    for field in ["jwks_uri", "resource_policy_uri", "resource_tos_uri"] {
        match value.get(field) {
            None => {}
            Some(Value::String(text)) if reqwest::Url::parse(text).is_ok() => {}
            Some(Value::String(_)) => return invalid(field.into(), "Invalid URL".into()),
            found => return invalid(field.into(), missing(found, "string")),
        }
    }
    Ok(())
}

fn missing(found: Option<&Value>, expected: &str) -> String {
    let received = match found {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    };
    format!("Invalid input: expected {expected}, received {received}")
}

#[derive(Clone, Debug, Default)]
struct Discovery {
    authorization_server_url: String,
    resource_metadata_url: Option<String>,
    resource_metadata: Option<Value>,
    as_metadata: Option<Value>,
}

async fn fetch_resource_metadata(client: &OAuthClient, config: &ServerConfig, server_url: &str, metadata_url: Option<&str>) -> Result<Value> {
    let base = reqwest::Url::parse(server_url)?;
    let headers = [("MCP-Protocol-Version", PROTOCOL_VERSION.to_string())];
    let target = match metadata_url {
        Some(url) => reqwest::Url::parse(url)?,
        None => {
            let path = base.path().strip_suffix('/').unwrap_or(base.path());
            let mut url = base.join(&format!("/.well-known/oauth-protected-resource{path}"))?;
            url.set_query(base.query());
            url
        }
    };
    let mut answer = fetch(client, config, reqwest::Method::GET, &target, &headers, &Body::Empty).await?;
    if metadata_url.is_none() && base.path() != "/" && answer.client_error() {
        let root = base.join("/.well-known/oauth-protected-resource")?;
        answer = fetch(client, config, reqwest::Method::GET, &root, &headers, &Body::Empty).await?;
    }
    if answer.status == 404 {
        return Err(anyhow!("Resource server does not implement OAuth 2.0 Protected Resource Metadata."));
    }
    if !answer.ok() {
        return Err(anyhow!("HTTP {} trying to load well-known OAuth protected resource metadata.", answer.status));
    }
    let value = parse_json(&answer)?;
    check_resource_metadata(&value)?;
    Ok(value)
}

async fn fetch_as_metadata(client: &OAuthClient, config: &ServerConfig, issuer: &str) -> Result<Option<Value>> {
    let base = reqwest::Url::parse(issuer)?;
    let origin = base.join("/")?;
    let mut candidates = Vec::new();
    if base.path() == "/" {
        candidates.push((origin.join("/.well-known/oauth-authorization-server")?, true));
        candidates.push((origin.join("/.well-known/openid-configuration")?, false));
    } else {
        let path = base.path().strip_suffix('/').unwrap_or(base.path());
        candidates.push((origin.join(&format!("/.well-known/oauth-authorization-server{path}"))?, true));
        candidates.push((origin.join(&format!("/.well-known/openid-configuration{path}"))?, false));
        candidates.push((origin.join(&format!("{path}/.well-known/openid-configuration"))?, false));
    }
    let headers = [("MCP-Protocol-Version", PROTOCOL_VERSION.to_string()), ("Accept", "application/json".to_string())];
    for (url, oauth) in candidates {
        let answer = fetch(client, config, reqwest::Method::GET, &url, &headers, &Body::Empty).await?;
        if !answer.ok() {
            if answer.client_error() {
                continue;
            }
            return Err(anyhow!("HTTP {} trying to load {} metadata from {}", answer.status, if oauth { "OAuth" } else { "OpenID provider" }, url));
        }
        let value = parse_json(&answer)?;
        check_as_metadata(&value, !oauth)?;
        return Ok(Some(value));
    }
    Ok(None)
}

async fn discover(client: &OAuthClient, config: &ServerConfig, server_url: &str, metadata_url: Option<&str>) -> Result<Discovery> {
    let resource = fetch_resource_metadata(client, config, server_url, metadata_url).await.ok();
    let authorization_server_url = resource
        .as_ref()
        .and_then(|value| value.get("authorization_servers"))
        .and_then(Value::as_array)
        .and_then(|servers| servers.first())
        .and_then(Value::as_str)
        .map(str::to_string)
        .map_or_else(|| reqwest::Url::parse(server_url).and_then(|url| url.join("/")).map(|url| url.to_string()), Ok)?;
    let as_metadata = fetch_as_metadata(client, config, &authorization_server_url).await?;
    Ok(Discovery { authorization_server_url, resource_metadata_url: metadata_url.map(str::to_string), resource_metadata: resource, as_metadata })
}

async fn flow_metadata(client: &OAuthClient, config: &ServerConfig, server_url: &str, configured: Option<&str>, metadata_url: Option<&str>) -> Result<Option<Value>> {
    if let Some(configured) = configured {
        if !configured.starts_with("https://") {
            return Err(anyhow!("authServerMetadataUrl must use https:// (got: {configured})"));
        }
        let url = reqwest::Url::parse(configured)?;
        let answer = fetch(client, config, reqwest::Method::GET, &url, &[("Accept", "application/json".to_string())], &Body::Empty).await?;
        if answer.ok() {
            let value = parse_json(&answer).map_err(|_| anyhow!("Configured auth server metadata at {configured} is not valid JSON"))?;
            check_as_metadata(&value, false)?;
            return Ok(Some(value));
        }
        return Err(anyhow!("HTTP {} fetching configured auth server metadata from {configured}", answer.status));
    }
    if let Ok(found) = discover(client, config, server_url, metadata_url).await {
        if found.as_metadata.is_some() {
            return Ok(found.as_metadata);
        }
    }
    let url = reqwest::Url::parse(server_url)?;
    if url.path() == "/" {
        return Ok(None);
    }
    Ok(fetch_as_metadata(client, config, url.as_str()).await.ok().flatten())
}

fn origin_of(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    matches!(parsed.scheme(), "http" | "https").then(|| parsed.origin().ascii_serialization())
}

fn merged_discovery(previous: Option<&Map<String, Value>>, url: &str, found: bool, served: Option<&str>) -> Map<String, Value> {
    let usable = previous.filter(|state| state.get("authorizationServerUrl").and_then(Value::as_str).is_some_and(|url| !url.is_empty()));
    let carried = |state: &Map<String, Value>, with_served: bool| {
        let mut out = Map::new();
        for key in ["authorizationServerUrl", "oauthMetadataFound"] {
            if let Some(value) = state.get(key) {
                out.insert(key.into(), value.clone());
            }
        }
        if with_served {
            if let Some(value) = state.get("authServerMetadataUrl") {
                out.insert("authServerMetadataUrl".into(), value.clone());
            }
        }
        out
    };
    if let Some(state) = usable.filter(|state| state.contains_key("authServerMetadataUrl")) {
        return carried(state, true);
    }
    let mut discovered = Map::new();
    discovered.insert("authorizationServerUrl".into(), json!(url));
    discovered.insert("oauthMetadataFound".into(), json!(found));
    if !found || origin_of(url).is_none() {
        return usable.map(|state| carried(state, false)).unwrap_or(discovered);
    }
    if let Some(state) = usable.filter(|state| state.get("oauthMetadataFound") != Some(&json!(true)) && served.is_some()) {
        return carried(state, false);
    }
    discovered.insert("authServerMetadataUrl".into(), served.map_or(Value::Null, |served| json!(served)));
    discovered
}

fn signed_in_discovery(previous: Option<&Map<String, Value>>, sign_in: Option<(&str, bool)>, served: Option<&str>, interactive: bool) -> Option<Map<String, Value>> {
    let usable = |state: Option<&Map<String, Value>>| state.is_some_and(|state| state.get("authorizationServerUrl").and_then(Value::as_str).is_some_and(|url| !url.is_empty()));
    if let Some((url, found)) = sign_in.filter(|(url, _)| origin_of(url).is_some()) {
        if interactive || !usable(previous) {
            let mut out = previous.cloned().unwrap_or_default();
            if interactive || found {
                out.insert("authorizationServerUrl".into(), json!(url));
                out.insert("oauthMetadataFound".into(), json!(found));
                out.insert("authServerMetadataUrl".into(), served.map_or(Value::Null, |served| json!(served)));
            } else {
                if previous.is_none() {
                    out.insert("authorizationServerUrl".into(), json!(""));
                }
                out.shift_remove("authServerMetadataUrl");
                out.insert("authorizationServerUrl".into(), json!(url));
                out.insert("oauthMetadataFound".into(), json!(found));
            }
            return Some(out);
        }
    }
    let previous = previous?;
    if !interactive && previous.get("oauthMetadataFound") != Some(&json!(true)) && !previous.contains_key("authServerMetadataUrl") {
        if let Some((url, true)) = sign_in.filter(|(url, _)| served.is_none() && origin_of(url).is_some()) {
            let mut out = previous.clone();
            out.insert("authorizationServerUrl".into(), json!(url));
            out.insert("oauthMetadataFound".into(), json!(true));
            out.insert("authServerMetadataUrl".into(), Value::Null);
            return Some(out);
        }
        return Some(previous.clone());
    }
    if !usable(Some(previous)) {
        return Some(previous.clone());
    }
    let served = served.map_or(Value::Null, |served| json!(served));
    let keep = if interactive { previous.get("authServerMetadataUrl") == Some(&served) } else { previous.contains_key("authServerMetadataUrl") };
    let mut out = previous.clone();
    if !keep {
        out.insert("authServerMetadataUrl".into(), served);
    }
    Some(out)
}

#[derive(Clone, Debug)]
struct ClientInfo {
    client_id: String,
    client_secret: Option<String>,
    issuer: Option<String>,
}

#[derive(Clone, Debug)]
struct Tokens {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<f64>,
    scope: Option<String>,
    issuer: Option<String>,
    endpoint_origin: Option<String>,
}

const GRANT_ORIGIN: &str = "tokenEndpointOrigin";

fn tokens_from(value: &Value) -> Option<Tokens> {
    Some(Tokens {
        access_token: value.get("access_token")?.as_str()?.to_string(),
        refresh_token: value.get("refresh_token").and_then(Value::as_str).map(str::to_string),
        expires_in: value.get("expires_in").and_then(Value::as_f64),
        scope: value.get("scope").and_then(Value::as_str).map(str::to_string),
        issuer: None,
        endpoint_origin: None,
    })
}

fn same_issuer(a: &str, b: &str) -> bool {
    a == b || a.strip_suffix('/') == Some(b) || b.strip_suffix('/') == Some(a)
}

fn scheme_host(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(parsed) => format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or("")),
        Err(_) => url.to_string(),
    }
}

fn is_loopback_redirect(url: &str) -> bool {
    matches!(scheme_host(url).as_str(), "http://127.0.0.1" | "http://localhost")
}

fn is_document_redirect(url: &str) -> bool {
    is_loopback_redirect(url) && reqwest::Url::parse(url).is_ok_and(|parsed| parsed.path() == "/callback")
}

fn client_metadata_document() -> String {
    non_empty(std::env::var("MCP_OAUTH_CLIENT_METADATA_URL").ok()).unwrap_or_else(|| CLIENT_METADATA_DOCUMENT.to_string())
}

fn is_document_client(client_id: Option<&str>) -> bool {
    client_id.is_some_and(|id| id == CLIENT_METADATA_DOCUMENT || id == client_metadata_document())
}

fn redirect_uri(port: u16) -> String {
    format!("http://localhost:{port}/callback")
}

fn metadata_scope(metadata: Option<&Value>) -> Option<String> {
    let metadata = metadata?;
    metadata.get("scope").and_then(Value::as_str).or_else(|| metadata.get("default_scope").and_then(Value::as_str)).map(str::to_string)
}

fn with_offline_access(scope: Option<String>, metadata: Option<&Value>) -> Option<String> {
    if scope.as_deref().is_some_and(|scope| scope.split(' ').any(|part| part == "offline_access")) {
        return scope;
    }
    let supported = metadata
        .and_then(|metadata| metadata.get("scopes_supported"))
        .and_then(Value::as_array)
        .is_some_and(|scopes| scopes.iter().any(|scope| scope.as_str() == Some("offline_access")));
    if !supported {
        return scope;
    }
    Some(match scope {
        None => "offline_access".to_string(),
        Some(scope) => format!("{scope} offline_access"),
    })
}

fn is_entra(url: &reqwest::Url) -> bool {
    let host = url.host_str().unwrap_or("");
    ["login.microsoftonline.com", "login.microsoftonline.us", "login.partner.microsoftonline.cn", "login.chinacloudapi.cn"].contains(&host)
        || [".b2clogin.com", ".ciamlogin.com"].iter().any(|suffix| host.ends_with(suffix))
}

fn set_query(url: &mut reqwest::Url, key: &str, value: &str) {
    let mut pairs: Vec<(String, String)> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let mut replaced = false;
    pairs.retain_mut(|(k, v)| {
        if k != key {
            return true;
        }
        if replaced {
            return false;
        }
        replaced = true;
        *v = value.to_string();
        true
    });
    if !replaced {
        pairs.push((key.to_string(), value.to_string()));
    }
    url.query_pairs_mut().clear().extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
}

fn remove_query(url: &mut reqwest::Url, key: &str) {
    let pairs: Vec<(String, String)> = url.query_pairs().filter(|(k, _)| k != key).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    if pairs.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; N];
    ring::rand::SystemRandom::new().fill(&mut bytes).map_err(|_| anyhow!("The system random number generator failed"))?;
    Ok(bytes)
}

fn pkce() -> Result<(String, String)> {
    const MASK: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    let verifier: String = random_bytes::<43>()?.iter().map(|byte| MASK[*byte as usize % MASK.len()] as char).collect();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

fn resource_covers(requested: &reqwest::Url, configured: &reqwest::Url) -> bool {
    if requested.origin() != configured.origin() || requested.path().len() < configured.path().len() {
        return false;
    }
    let slash = |path: &str| if path.ends_with('/') { path.to_string() } else { format!("{path}/") };
    slash(requested.path()).starts_with(&slash(configured.path()))
}

type UrlCallback = Arc<dyn Fn(String) + Send + Sync>;

pub struct Provider {
    server: String,
    config: ServerConfig,
    key: String,
    redirect_uri: String,
    interactive: bool,
    skip_browser_open: bool,
    on_authorization_url: Option<UrlCallback>,
    http: OAuthClient,
    state: Option<String>,
    code_verifier: Option<String>,
    metadata: Option<Value>,
    flow: Option<(Discovery, Instant)>,
    flow_from_configured: bool,
    served_override: Option<String>,
    discovered: Option<(String, bool, Option<String>)>,
    registration_offered: bool,
    last_client_id: Option<String>,
    last_access_token: Option<String>,
    last_refresh_token: Option<String>,
    challenged: bool,
}

struct AuthRequest {
    server_url: String,
    authorization_code: Option<String>,
    iss: Option<String>,
    resource_metadata_url: Option<String>,
    scope: Option<String>,
}

pub(crate) fn persist_step_up_scope(server: &str, config: &ServerConfig, scope: &str) {
    let key = server_key(server, config);
    let mut stored = false;
    mutate_entries(|entries| {
        let Some(entry) = entries.get_mut(&key).and_then(Value::as_object_mut) else { return false };
        entry.insert("stepUpScope".into(), json!(scope));
        stored = true;
        true
    });
    if stored {
        crate::skills::debug_log_line(&format!(
            "MCP server \"{server}\": Persisted step-up scope: {}",
            crate::mcp::step_up::shown_scope(scope)
        ));
    }
}

#[derive(Debug, PartialEq)]
enum AuthResult {
    Authorized,
    Redirect,
}

impl Provider {
    fn new(server: &str, config: &ServerConfig, redirect_uri: String, interactive: bool) -> Self {
        Self {
            server: server.to_string(),
            config: config.clone(),
            key: server_key(server, config),
            redirect_uri,
            interactive,
            skip_browser_open: false,
            on_authorization_url: None,
            http: http_client(),
            state: None,
            code_verifier: None,
            metadata: None,
            flow: None,
            flow_from_configured: false,
            served_override: None,
            discovered: None,
            registration_offered: false,
            last_client_id: None,
            last_access_token: None,
            last_refresh_token: None,
            challenged: false,
        }
    }

    pub fn for_connection(server: &str, config: &ServerConfig) -> Option<Self> {
        provides_auth(config).then(|| Self::new(server, config, redirect_uri(DEFAULT_CALLBACK_PORT), false))
    }

    fn server_url(&self) -> String {
        self.config.url.clone().unwrap_or_default()
    }

    fn curated_scope(&self) -> Option<String> {
        metadata_scope(self.metadata.as_ref()).or_else(|| {
            configured_metadata_url(&self.config)?;
            let scopes = self.metadata.as_ref()?.get("scopes_supported")?.as_array()?;
            Some(scopes.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "))
        })
    }

    fn client_metadata(&self) -> Map<String, Value> {
        let mut metadata = Map::new();
        metadata.insert("client_name".into(), json!(format!("Claude Code ({})", self.server)));
        metadata.insert("redirect_uris".into(), json!([self.redirect_uri]));
        metadata.insert("grant_types".into(), json!(["authorization_code", "refresh_token"]));
        metadata.insert("response_types".into(), json!(["code"]));
        metadata.insert("token_endpoint_auth_method".into(), json!("none"));
        if let Some(scope) = self.curated_scope() {
            metadata.insert("scope".into(), json!(scope));
        }
        let native = reqwest::Url::parse(&self.redirect_uri).is_ok_and(|url| {
            !matches!(url.scheme(), "http" | "https") || matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]" | "::1"))
        });
        metadata.insert("application_type".into(), json!(if native { "native" } else { "web" }));
        metadata
    }

    fn client_metadata_url(&self) -> Option<String> {
        is_document_redirect(&self.redirect_uri).then(client_metadata_document)
    }

    fn served_metadata_url(&self) -> Option<String> {
        self.served_override.as_ref().and(configured_metadata_url(&self.config))
    }

    pub fn note_server_answer(&mut self, challenged: bool) {
        self.challenged = challenged;
        self.settle_tokenless_redial(challenged);
    }

    fn redial_without_token(&mut self) -> bool {
        if !signed_out_fallback() || !matches!(self.config.transport_name().as_str(), "http" | "streamable-http" | "sse") {
            return false;
        }
        let Some(sent) = self.last_access_token.clone() else { return false };
        if lock(&REJECTED_STORED).get(&self.key) == Some(&sent) {
            return false;
        }
        if lock(&SAVED_TOKENS).get(&self.key).is_some_and(|(token, at)| *token == sent && at.elapsed() < Duration::from_secs(60)) {
            return false;
        }
        let entry = stored_entry(&self.key);
        let refresh = entry.as_ref().and_then(|entry| non_empty(text(entry, "refreshToken")));
        let rejected_at = entry.as_ref().and_then(|entry| entry.get("discoveryState")?.get("tokenlessRejectedAt")?.as_i64());
        if refresh.is_some() || rejected_at.is_some_and(recent_rejection) {
            return false;
        }
        lock(&REJECTED_STORED).insert(self.key.clone(), sent);
        crate::skills::debug_log_line(&format!(
            "MCP server \"{}\": The server rejected the stored access token and no refresh token is stored; connecting again without a token",
            self.server
        ));
        true
    }

    fn settle_tokenless_redial(&mut self, challenged: bool) {
        let Some(rejected) = lock(&REJECTED_STORED).get(&self.key).cloned() else { return };
        if self.last_access_token.as_ref() != Some(&rejected) {
            return;
        }
        lock(&REJECTED_STORED).remove(&self.key);
        let key = self.key.clone();
        if challenged {
            let at = now_ms();
            mutate_entries(|entries| {
                let Some(entry) = entries.get_mut(&key).and_then(Value::as_object_mut) else { return false };
                let access = non_empty(text(entry, "accessToken"));
                let fresh = entry.get("discoveryState").and_then(|state| state.get("tokenlessRejectedAt")).and_then(Value::as_i64).is_some_and(recent_rejection);
                if non_empty(text(entry, "refreshToken")).is_some() || access.is_some_and(|access| access != rejected) || fresh {
                    return false;
                }
                let Some(state) = entry.get_mut("discoveryState").and_then(Value::as_object_mut) else { return false };
                state.insert("tokenlessRejectedAt".into(), json!(at));
                true
            });
            return;
        }
        crate::skills::debug_log_line(&format!("MCP server \"{}\": Connected without the rejected access token", self.server));
        mutate_entries(|entries| {
            let Some(entry) = entries.get_mut(&key).and_then(Value::as_object_mut) else { return false };
            if non_empty(text(entry, "refreshToken")).is_some() {
                return false;
            }
            let drop_token = text(entry, "accessToken").as_deref() == Some(rejected.as_str());
            let had_mark = entry.get_mut("discoveryState").and_then(Value::as_object_mut).is_some_and(|state| state.shift_remove("tokenlessRejectedAt").is_some());
            if drop_token {
                entry.insert("accessToken".into(), json!(""));
                entry.insert("expiresAt".into(), json!(0));
            }
            drop_token || had_mark
        });
    }

    fn read_store(&self) -> Result<Value> {
        let plain = storage::read();
        // An unchallenged connection can be anonymous. A sign-in or a
        // challenge must still distinguish missing credentials from a failed read.
        if (self.interactive || self.challenged) && crate::keychain::read_unavailable() {
            return Err(anyhow::Error::new(CredentialStoreUnavailable { server: self.server.clone(), read_too_late: false }));
        }
        if self.interactive {
            return Ok(plain);
        }
        let holds_tokens = |root: &Value| {
            root.get("mcpOAuth").and_then(|entries| entries.get(&self.key)).and_then(Value::as_object).is_some_and(|entry| {
                non_empty(text(entry, "accessToken")).is_some() || non_empty(text(entry, "refreshToken")).is_some()
            })
        };
        if holds_tokens(&plain)
            || (!self.challenged && !stub_entry_pending(&self.server, &self.config))
            || crate::transcript::interactive()
        {
            return Ok(plain);
        }
        let unavailable = |read_too_late| anyhow::Error::new(CredentialStoreUnavailable { server: self.server.clone(), read_too_late });
        match storage::read_strict(storage::Inaccessible::Failure) {
            storage::StrictRead::Failed => Err(unavailable(false)),
            storage::StrictRead::Absent => Ok(plain),
            storage::StrictRead::Present(strict) if self.challenged && holds_tokens(&strict) => Err(unavailable(true)),
            storage::StrictRead::Present(strict) => Ok(strict),
        }
    }

    async fn discovery_state(&mut self) -> Result<Option<Discovery>> {
        self.served_override = None;
        if self.challenged {
            self.read_store()?;
        }
        if let Some(configured) = configured_metadata_url(&self.config) {
            if let Ok(Some(metadata)) = flow_metadata(&self.http, &self.config, &self.server_url(), Some(&configured), None).await {
                let issuer = metadata.get("issuer").and_then(Value::as_str).unwrap_or("").to_string();
                let state = Discovery { authorization_server_url: issuer.clone(), as_metadata: Some(metadata), ..Discovery::default() };
                self.served_override = Some(issuer);
                self.flow = Some((state.clone(), Instant::now()));
                self.flow_from_configured = true;
                return Ok(Some(state));
            }
            if self.flow_from_configured {
                self.served_override = self.flow.as_ref().map(|(state, _)| state.authorization_server_url.clone());
            }
            return Ok(self.flow.as_ref().map(|(state, _)| state.clone()));
        }
        if let Some((state, at)) = &self.flow {
            if at.elapsed() < FLOW_DISCOVERY_TTL {
                return Ok(Some(state.clone()));
            }
        }
        let stored = stored_entry(&self.key).and_then(|entry| entry.get("discoveryState").and_then(Value::as_object).cloned());
        if let Some(stored) = stored.filter(|state| state.get("authorizationServerUrl").and_then(Value::as_str).is_some_and(|url| !url.is_empty())) {
            let state = Discovery {
                authorization_server_url: text(&stored, "authorizationServerUrl").unwrap_or_default(),
                resource_metadata_url: text(&stored, "resourceMetadataUrl"),
                resource_metadata: stored.get("resourceMetadata").cloned(),
                as_metadata: stored.get("authorizationServerMetadata").cloned(),
            };
            self.flow_from_configured = false;
            self.flow = Some((state.clone(), Instant::now()));
            return Ok(Some(state));
        }
        Ok(self.flow.as_ref().map(|(state, _)| state.clone()))
    }

    fn save_discovery_state(&mut self, state: &Discovery) {
        self.flow = Some((state.clone(), Instant::now()));
        self.flow_from_configured = false;
        let metadata = state.as_metadata.as_ref();
        self.registration_offered = metadata.is_some_and(|metadata| {
            metadata.get("registration_endpoint").is_some_and(Value::is_string)
                || (metadata.get("client_id_metadata_document_supported") == Some(&json!(true)) && self.client_metadata_url().is_some())
        });
        let served = self.served_metadata_url();
        let found = metadata.is_some();
        self.discovered = Some((state.authorization_server_url.clone(), found, served.clone()));
        let server = self.server.clone();
        let url = self.server_url();
        let key = self.key.clone();
        let not_offered = metadata.map(|metadata| {
            !metadata.get("registration_endpoint").is_some_and(Value::is_string) && metadata.get("client_id_metadata_document_supported") != Some(&json!(true))
        });
        mutate_entries(|entries| {
            let mut entry = entries.get(&key).and_then(Value::as_object).cloned().unwrap_or_default();
            let previous = entry.get("discoveryState").and_then(Value::as_object).cloned();
            let mut discovery = merged_discovery(previous.as_ref(), &state.authorization_server_url, found, served.as_deref());
            put(&mut discovery, "resourceMetadataUrl", state.resource_metadata_url.as_ref().map(|url| json!(url)));
            let not_offered_at = match not_offered {
                None => previous.as_ref().and_then(|state| state.get("registrationNotOfferedAt").cloned()),
                Some(true) => Some(json!(now_ms())),
                Some(false) => None,
            };
            put(&mut discovery, "registrationNotOfferedAt", not_offered_at);
            let access = non_empty(text(&entry, "accessToken")).unwrap_or_default();
            let expires = entry.get("expiresAt").cloned();
            entry.insert("serverName".into(), json!(server));
            entry.insert("serverUrl".into(), json!(url));
            entry.insert("accessToken".into(), json!(access));
            put(&mut entry, "expiresAt", expires);
            entry.insert("discoveryState".into(), Value::Object(discovery));
            entries.insert(key.clone(), Value::Object(entry));
            true
        });
    }

    fn patch_entry(&self, patch: &[(&str, Option<Value>)]) {
        let key = self.key.clone();
        mutate_entries(|entries| {
            let Some(entry) = entries.get_mut(&key).and_then(Value::as_object_mut) else { return false };
            for (name, value) in patch {
                put(entry, name, value.clone());
            }
            true
        });
    }

    fn client_information(&mut self) -> Result<Option<ClientInfo>> {
        let root = self.read_store()?;
        let secret = root.get("mcpOAuthClientConfig").and_then(|configs| configs.get(&self.key)).and_then(|entry| entry.get("clientSecret")).and_then(Value::as_str).map(str::to_string);
        let configured = configured_client_id(&self.config);
        let stored = root.get("mcpOAuth").and_then(|entries| entries.get(&self.key)).and_then(Value::as_object).cloned();
        let stored_id = stored.as_ref().and_then(|entry| non_empty(text(entry, "clientId")));
        let stale_document = self.interactive && is_document_client(stored_id.as_deref()) && !is_document_redirect(&self.redirect_uri);
        if stale_document {
            if let Some(configured) = &configured {
                self.patch_entry(&[("clientId", Some(json!(configured))), ("clientSecret", None), ("redirectUri", Some(json!(self.redirect_uri)))]);
            }
        }
        if let (Some(entry), Some(client_id), false) = (stored.as_ref(), stored_id.clone(), stale_document) {
            let stored_redirect = text(entry, "redirectUri");
            let moved = match &stored_redirect {
                Some(stored) => scheme_host(stored) != scheme_host(&self.redirect_uri),
                None => !self.redirect_uri.starts_with("http://localhost"),
            };
            if self.interactive && moved {
                let Some(configured) = &configured else { return Ok(None) };
                if &client_id != configured {
                    self.patch_entry(&[("clientId", Some(json!(configured))), ("clientSecret", None), ("redirectUri", Some(json!(self.redirect_uri)))]);
                    self.last_client_id = Some(configured.clone());
                    return Ok(Some(ClientInfo { client_id: configured.clone(), client_secret: secret, issuer: text(entry, "issuer") }));
                }
                self.patch_entry(&[("redirectUri", Some(json!(self.redirect_uri)))]);
            }
            self.last_client_id = Some(client_id.clone());
            let client_secret = text(entry, "clientSecret").or(if Some(&client_id) == configured.as_ref() { secret } else { None });
            return Ok(Some(ClientInfo { client_id, client_secret, issuer: text(entry, "issuer") }));
        }
        if let Some(configured) = configured {
            self.last_client_id = Some(configured.clone());
            return Ok(Some(ClientInfo { client_id: configured, client_secret: secret, issuer: None }));
        }
        let has_tokens = stored.as_ref().is_some_and(|entry| non_empty(text(entry, "accessToken")).is_some() || non_empty(text(entry, "refreshToken")).is_some());
        if !self.interactive && self.registration_offered && !has_tokens {
            return Err(anyhow::Error::new(RegistrationDeferred));
        }
        Ok(None)
    }

    fn save_client_information(&mut self, info: &ClientInfo) {
        let key = self.key.clone();
        let server = self.server.clone();
        let url = self.server_url();
        let configured = configured_client_id(&self.config);
        let interactive = self.interactive;
        let redirect = self.redirect_uri.clone();
        if mutate_entries(|entries| {
            let mut entry = entries.get(&key).and_then(Value::as_object).cloned().unwrap_or_default();
            let previous_id = text(&entry, "clientId");
            let same_client = previous_id.as_deref() == Some(info.client_id.as_str());
            let keep_secret_unset = info.issuer.is_some() && same_client && !entry.contains_key("clientSecret") && Some(&info.client_id) == configured.as_ref();
            let issuer = info.issuer.clone().or_else(|| text(&entry, "issuer"));
            let redirect_uri = if !interactive && same_client { text(&entry, "redirectUri") } else { Some(redirect.clone()) };
            let access = non_empty(text(&entry, "accessToken")).unwrap_or_default();
            let expires = entry.get("expiresAt").cloned();
            entry.insert("serverName".into(), json!(server));
            entry.insert("serverUrl".into(), json!(url));
            entry.insert("clientId".into(), json!(info.client_id));
            put(&mut entry, "clientSecret", if keep_secret_unset { None } else { info.client_secret.as_ref().map(|secret| json!(secret)) });
            put(&mut entry, "issuer", issuer.map(|issuer| json!(issuer)));
            put(&mut entry, "redirectUri", redirect_uri.map(|uri| json!(uri)));
            entry.insert("accessToken".into(), json!(access));
            put(&mut entry, "expiresAt", expires);
            entries.insert(key.clone(), Value::Object(entry));
            true
        }) {
            self.last_client_id = Some(info.client_id.clone());
        }
    }

    async fn tokens(&mut self) -> Result<Option<Tokens>> {
        let root = self.read_store()?;
        let entry = root.get("mcpOAuth").and_then(|entries| entries.get(&self.key)).and_then(Value::as_object).cloned();
        // `tokens()`'s XAA branch: a server without a refresh token whose
        // access token is missing or about to expire is re-granted from the
        // cached `id_token` without a browser.
        if xaa_enabled() && uses_xaa(&self.config) {
            let held = entry.as_ref();
            let refresh = held.and_then(|entry| non_empty(text(entry, "refreshToken")));
            let access = held.and_then(|entry| non_empty(text(entry, "accessToken")));
            let expiring = held.and_then(|entry| entry.get("expiresAt")).and_then(Value::as_f64).is_some_and(|at| (at - now_ms() as f64) / 1000.0 <= 300.0);
            if refresh.is_none() && (access.is_none() || expiring) {
                let note = if held.is_some() { "XAA: access_token expiring, attempting silent exchange" } else { "XAA: no access_token yet, attempting silent exchange" };
                crate::skills::debug_log_line(&format!("MCP server \"{}\": {note}", self.server));
                match xaa::silent_refresh(&self.server, &self.config).await {
                    Ok(Some(fresh)) => {
                        if let Some(tokens) = tokens_from(&fresh) {
                            self.last_access_token = Some(tokens.access_token.clone());
                            if tokens.refresh_token.is_some() {
                                self.last_refresh_token = tokens.refresh_token.clone();
                            }
                            return Ok(Some(Tokens { issuer: held.and_then(|entry| text(entry, "issuer")), ..tokens }));
                        }
                    }
                    Ok(None) => {}
                    Err(error) => crate::skills::debug_log_line(&format!("MCP server \"{}\": XAA silent exchange failed: {error}", self.server)),
                }
            }
        }
        let Some(entry) = entry else {
            return Ok(None);
        };
        let Some(access) = non_empty(text(&entry, "accessToken")) else { return Ok(None) };
        let refresh = non_empty(text(&entry, "refreshToken"));
        self.last_access_token = Some(access.clone());
        self.last_refresh_token = refresh.clone();
        if signed_out_fallback() && lock(&REJECTED_STORED).get(&self.key) == Some(&access) {
            return Ok(None);
        }
        let remaining = entry.get("expiresAt").and_then(Value::as_f64).map(|at| (at - now_ms() as f64) / 1000.0);
        if remaining.is_some_and(|remaining| remaining <= 0.0) && refresh.is_none() {
            return Ok(None);
        }
        if refresh.is_some() && remaining.is_some_and(|seconds| seconds <= 300.0) {
            if let Some(fresh) = self.refresh_authorization().await {
                self.last_access_token = Some(fresh.access_token.clone());
                if fresh.refresh_token.is_some() {
                    self.last_refresh_token = fresh.refresh_token.clone();
                }
                return Ok(Some(Tokens { issuer: text(&entry, "issuer"), ..fresh }));
            }
        }
        Ok(Some(Tokens {
            access_token: access,
            refresh_token: refresh,
            expires_in: remaining,
            scope: text(&entry, "scope"),
            issuer: text(&entry, "issuer"),
            endpoint_origin: None,
        }))
    }

    pub async fn access_token(&mut self) -> Result<Option<String>> {
        Ok(self.tokens().await?.map(|tokens| tokens.access_token))
    }

    fn grant_origin(&self) -> Option<String> {
        stored_entry(&self.key).and_then(|entry| text(&entry, GRANT_ORIGIN))
    }

    fn save_tokens(&mut self, tokens: &Tokens) {
        let key = self.key.clone();
        let server = self.server.clone();
        let url = self.server_url();
        let interactive = self.interactive;
        let new_token = Some(&tokens.access_token) != self.last_access_token.as_ref();
        let sign_in = match &self.served_override {
            Some(url) => Some((url.clone(), true)),
            None => self.discovered.as_ref().map(|(url, found, _)| (url.clone(), *found)),
        };
        let served = self.served_metadata_url().or_else(|| self.discovered.as_ref().and_then(|(_, _, served)| served.clone()));
        if mutate_entries(|entries| {
            let mut entry = entries.get(&key).and_then(Value::as_object).cloned().unwrap_or_default();
            let refresh = tokens.refresh_token.clone().or_else(|| text(&entry, "refreshToken"));
            let issuer = tokens.issuer.clone().or_else(|| text(&entry, "issuer"));
            let previous = entry.get("discoveryState").and_then(Value::as_object).cloned();
            let discovery = signed_in_discovery(previous.as_ref(), sign_in.as_ref().map(|(url, found)| (url.as_str(), *found)), served.as_deref(), interactive);
            entry.insert("serverName".into(), json!(server));
            entry.insert("serverUrl".into(), json!(url));
            entry.insert("accessToken".into(), json!(tokens.access_token));
            put(&mut entry, "refreshToken", refresh.map(|token| json!(token)));
            put(&mut entry, "expiresAt", tokens.expires_in.map(|seconds| json!(now_ms() + (seconds * 1000.0) as i64)));
            put(&mut entry, "scope", tokens.scope.as_ref().map(|scope| json!(scope)));
            put(&mut entry, "issuer", issuer.map(|issuer| json!(issuer)));
            put(&mut entry, "discoveryState", discovery.map(Value::Object));
            if let Some(origin) = &tokens.endpoint_origin {
                entry.insert(GRANT_ORIGIN.into(), json!(origin));
            }
            entries.insert(key.clone(), Value::Object(entry));
            true
        }) {
            self.last_access_token = Some(tokens.access_token.clone());
            lock(&REJECTED_STORED).remove(&key);
            lock(&SAVED_TOKENS).insert(key.clone(), (tokens.access_token.clone(), Instant::now()));
            if tokens.refresh_token.is_some() {
                self.last_refresh_token = tokens.refresh_token.clone();
            }
        }
        if new_token {
            self.flow = None;
        }
    }

    fn invalidate(&mut self, scope: &str) {
        if scope == "verifier" {
            self.code_verifier = None;
            return;
        }
        let key = self.key.clone();
        let (client, access, refresh) = (self.last_client_id.clone(), self.last_access_token.clone(), self.last_refresh_token.clone());
        mutate_entries(|entries| {
            let Some(entry) = entries.get(&key).and_then(Value::as_object).cloned() else { return false };
            let stored_access = non_empty(text(&entry, "accessToken"));
            let stored_refresh = non_empty(text(&entry, "refreshToken"));
            let stored_client = text(&entry, "clientId");
            let replacement = match scope {
                "all" => {
                    let foreign = (access.is_some() && stored_access.is_some() && stored_access != access)
                        || (refresh.is_some() && stored_refresh.is_some() && stored_refresh != refresh);
                    let reregistered = client.is_some() && stored_client.is_some() && stored_client != client;
                    if foreign || reregistered || (stored_client.is_none() && stored_refresh.is_none() && text(&entry, "accessToken").as_deref() == Some("")) {
                        return false;
                    }
                    let mut out = Map::new();
                    for name in ["serverName", "serverUrl"] {
                        if let Some(value) = entry.get(name) {
                            out.insert(name.into(), value.clone());
                        }
                    }
                    out.insert("accessToken".into(), json!(""));
                    for name in ["discoveryState", "stepUpScope"] {
                        if let Some(value) = entry.get(name) {
                            out.insert(name.into(), value.clone());
                        }
                    }
                    out
                }
                "client" => {
                    if stored_client.is_some() && stored_client != client {
                        return false;
                    }
                    let mut out = entry.clone();
                    out.shift_remove("clientId");
                    out.shift_remove("clientSecret");
                    out
                }
                "tokens" => {
                    if (refresh.is_some() && stored_refresh.is_some() && stored_refresh != refresh)
                        || (access.is_some() && stored_access.is_some() && stored_access != access)
                        || (client.is_some() && stored_client.is_some() && stored_client != client)
                    {
                        return false;
                    }
                    let mut out = entry.clone();
                    out.insert("accessToken".into(), json!(""));
                    out.shift_remove("refreshToken");
                    out.insert("expiresAt".into(), json!(0));
                    out
                }
                _ => return false,
            };
            entries.insert(key.clone(), Value::Object(replacement));
            true
        });
    }

    async fn refresh_authorization(&mut self) -> Option<Tokens> {
        let _lock = RefreshLock::acquire(&self.key).await?;
        let (entry, fresh) = self.concurrent_winner();
        if fresh.is_some() {
            return fresh;
        }
        let refresh = non_empty(text(&entry?, "refreshToken"))?;
        self.last_refresh_token = Some(refresh.clone());
        self.do_refresh(refresh).await
    }

    fn concurrent_winner(&self) -> (Option<Map<String, Value>>, Option<Tokens>) {
        let entry = stored_entry(&self.key);
        let fresh = entry.as_ref().and_then(|entry| {
            let access = non_empty(text(entry, "accessToken"))?;
            let remaining = entry.get("expiresAt").and_then(Value::as_f64).map(|at| (at - now_ms() as f64) / 1000.0);
            remaining.is_none_or(|remaining| remaining > 300.0).then(|| Tokens {
                access_token: access,
                refresh_token: text(entry, "refreshToken"),
                expires_in: remaining,
                scope: text(entry, "scope"),
                issuer: None,
                endpoint_origin: None,
            })
        });
        (entry, fresh)
    }

    async fn do_refresh(&mut self, refresh: String) -> Option<Tokens> {
        for attempt in 1..=3u32 {
            let mut client_seen = None;
            let result: Result<Option<Tokens>> = async {
                let mut metadata = self.metadata.clone();
                if metadata.is_none() {
                    let state = self.discovery_state().await?;
                    if let Some(state) = state {
                        metadata = match state.as_metadata {
                            Some(metadata) => Some(metadata),
                            None if !state.authorization_server_url.is_empty() => fetch_as_metadata(&self.http, &self.config, &state.authorization_server_url).await?,
                            None => None,
                        };
                    }
                }
                if metadata.is_none() {
                    metadata = flow_metadata(&self.http, &self.config, &self.server_url(), configured_metadata_url(&self.config).as_deref(), None).await?;
                }
                let Some(metadata) = metadata else { return Ok(None) };
                self.metadata = Some(metadata.clone());
                let Some(client) = self.client_information()? else { return Ok(None) };
                client_seen = Some(client.client_id.clone());
                let resource = reqwest::Url::parse(&self.server_url())?;
                let mut tokens = self
                    .token_request(&self.server_url(), Some(&metadata), vec![("grant_type".into(), "refresh_token".into()), ("refresh_token".into(), refresh.clone())], Some(&client), Some(&resource))
                    .await?;
                if tokens.refresh_token.is_none() {
                    tokens.refresh_token = Some(refresh.clone());
                }
                self.save_tokens(&tokens);
                Ok(Some(tokens))
            }
            .await;
            match result {
                Ok(tokens) => return tokens,
                Err(error) => {
                    if let Some(oauth) = error.downcast_ref::<OAuthError>() {
                        if oauth.code == "invalid_grant" {
                            let (_, fresh) = self.concurrent_winner();
                            if fresh.is_some() {
                                return fresh;
                            }
                            self.invalidate("tokens");
                            return None;
                        }
                        if oauth.code == "invalid_client" || oauth.code == "unauthorized_client" {
                            let (entry, fresh) = self.concurrent_winner();
                            if fresh.is_some() {
                                return fresh;
                            }
                            let stored_client = entry.as_ref().and_then(|entry| text(entry, "clientId"));
                            if stored_client.is_some() && client_seen.is_some() && stored_client != client_seen {
                                return None;
                            }
                            self.invalidate("all");
                            return None;
                        }
                    }
                    let message = error.to_string().to_ascii_lowercase();
                    let timeout = ["timeout", "timed out", "etimedout", "econnreset"].iter().any(|needle| message.contains(needle));
                    let transient_oauth = error.downcast_ref::<OAuthError>().is_some_and(|oauth| {
                        matches!(oauth.code.as_str(), "server_error" | "temporarily_unavailable" | "too_many_requests")
                            || !STANDARD_OAUTH_ERRORS.contains(&oauth.code.as_str())
                    });
                    if !(timeout || transient_oauth) || attempt >= 3 {
                        return None;
                    }
                    tokio::time::sleep(Duration::from_millis(1000 * 2u64.pow(attempt - 1))).await;
                }
            }
        }
        None
    }

    async fn token_request(
        &self,
        base: &str,
        metadata: Option<&Value>,
        mut params: Vec<(String, String)>,
        client: Option<&ClientInfo>,
        resource: Option<&reqwest::Url>,
    ) -> Result<Tokens> {
        let endpoint = match metadata.and_then(|metadata| metadata.get("token_endpoint")).and_then(Value::as_str) {
            Some(endpoint) => reqwest::Url::parse(endpoint)?,
            None => reqwest::Url::parse(base)?.join("/token")?,
        };
        let loopback = matches!(endpoint.host_str(), Some("localhost" | "127.0.0.1" | "[::1]" | "::1"));
        if endpoint.scheme() != "https" && !loopback {
            return Err(anyhow!("Refusing to send credentials to non-https token endpoint '{endpoint}'. OAuth token requests MUST use TLS (localhost / 127.0.0.1 / ::1 are exempt)."));
        }
        // A refresh token, or a client secret alongside a stored grant, only
        // goes back to the token endpoint origin that issued the grant.
        let origin = endpoint.origin().ascii_serialization();
        let refreshing = params.iter().any(|(name, value)| name == "grant_type" && value == "refresh_token");
        let secret_sent = client.is_some_and(|client| client.client_secret.is_some());
        if refreshing || secret_sent {
            if let Some(issued_by) = self.grant_origin().filter(|issued_by| issued_by != &origin) {
                return Err(anyhow::Error::new(GrantOriginMismatch { issued_by, endpoint: origin }));
            }
        }
        if let Some(resource) = resource {
            params.push(("resource".into(), resource.to_string()));
        }
        let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded".to_string()), ("Accept", "application/json".to_string())];
        if let Some(client) = client {
            let supported: Vec<&str> = metadata
                .and_then(|metadata| metadata.get("token_endpoint_auth_methods_supported"))
                .and_then(Value::as_array)
                .map(|methods| methods.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let secret = client.client_secret.as_deref();
            let method = if supported.is_empty() {
                if secret.is_some() { "client_secret_basic" } else { "none" }
            } else if secret.is_some() && supported.contains(&"client_secret_basic") {
                "client_secret_basic"
            } else if secret.is_some() && supported.contains(&"client_secret_post") {
                "client_secret_post"
            } else if supported.contains(&"none") {
                "none"
            } else if secret.is_some() {
                "client_secret_post"
            } else {
                "none"
            };
            match method {
                "client_secret_basic" => {
                    let secret = secret.ok_or_else(|| anyhow!("client_secret_basic authentication requires a client_secret"))?;
                    let credentials = base64::engine::general_purpose::STANDARD.encode(format!("{}:{secret}", client.client_id));
                    headers.push(("Authorization", format!("Basic {credentials}")));
                }
                "client_secret_post" => {
                    params.push(("client_id".into(), client.client_id.clone()));
                    if let Some(secret) = secret {
                        params.push(("client_secret".into(), secret.to_string()));
                    }
                }
                _ => params.push(("client_id".into(), client.client_id.clone())),
            }
        }
        let answer = fetch(&self.http, &self.config, reqwest::Method::POST, &endpoint, &headers, &Body::Form(params)).await?;
        if !answer.ok() {
            return Err(oauth_error(&answer));
        }
        let value = parse_json(&answer)?;
        if let Some(mut tokens) = tokens_from(&value).filter(|_| value.get("token_type").is_some_and(Value::is_string)) {
            tokens.endpoint_origin = Some(origin);
            return Ok(tokens);
        }
        if value.get("error").is_some() {
            return Err(oauth_error(&answer));
        }
        Err(anyhow!("Invalid token response: {}", missing(value.get("access_token"), "string")))
    }

    async fn register(&self, as_url: &str, metadata: Option<&Value>, scope: Option<&str>) -> Result<ClientInfo> {
        let endpoint = match metadata {
            Some(metadata) => match metadata.get("registration_endpoint").and_then(Value::as_str) {
                Some(endpoint) => reqwest::Url::parse(endpoint)?,
                None => return Err(anyhow!("Incompatible auth server: does not support dynamic client registration")),
            },
            None => reqwest::Url::parse(as_url)?.join("/register")?,
        };
        let mut body = self.client_metadata();
        if let Some(scope) = scope {
            body.insert("scope".into(), json!(scope));
        }
        let answer = fetch(
            &self.http,
            &self.config,
            reqwest::Method::POST,
            &endpoint,
            &[("Content-Type", "application/json".to_string())],
            &Body::Json(Value::Object(body).to_string()),
        )
        .await?;
        if !answer.ok() {
            return Err(anyhow!("Dynamic Client Registration rejected (HTTP {}): {}", answer.status, answer.body));
        }
        let value = parse_json(&answer)?;
        let client_id = value
            .get("client_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::Error::new(MetadataInvalid { path: "client_id".into(), message: missing(value.get("client_id"), "string") }))?;
        Ok(ClientInfo { client_id: client_id.to_string(), client_secret: value.get("client_secret").and_then(Value::as_str).map(str::to_string), issuer: None })
    }

    fn redirect_to_authorization(&mut self, mut url: reqwest::Url) -> Result<()> {
        let configured = configured_scopes(&self.config).or_else(|| configured_metadata_url(&self.config).and_then(|_| self.curated_scope()));
        let current = url.query_pairs().find(|(k, _)| k == "scope").map(|(_, v)| v.into_owned());
        let scope = configured.or(current.clone());
        if let Some(scope) = scope.map(|scope| with_offline_access(Some(scope), self.metadata.as_ref())).flatten() {
            if Some(&scope) != current.as_ref() {
                set_query(&mut url, "scope", &scope);
            }
        }
        let prompts: Vec<String> = url.query_pairs().filter(|(k, _)| k == "prompt").map(|(_, v)| v.into_owned()).collect();
        let kept: Vec<String> = if is_entra(&url) { prompts.iter().filter(|prompt| prompt.as_str() != "consent").cloned().collect() } else { prompts.clone() };
        if kept.len() != prompts.len() || kept.len() > 1 {
            remove_query(&mut url, "prompt");
            if let Some(last) = kept.last() {
                let value = if kept.iter().any(|prompt| prompt == "consent") { "consent" } else { last.as_str() };
                set_query(&mut url, "prompt", value);
            }
        }
        if !self.interactive {
            return Ok(());
        }
        check_endpoint(&url)?;
        let target = url.to_string();
        if let Some(callback) = &self.on_authorization_url {
            callback(target.clone());
        }
        if self.skip_browser_open || headless() {
            return Ok(());
        }
        open_browser(&target);
        Ok(())
    }

    async fn auth(&mut self, request: &AuthRequest) -> Result<AuthResult> {
        match self.auth_once(request).await {
            Err(error) => {
                let code = error.downcast_ref::<OAuthError>().map(|oauth| oauth.code.clone());
                match code.as_deref() {
                    Some("invalid_client" | "unauthorized_client") => {
                        self.invalidate("client");
                        self.invalidate("tokens");
                        self.auth_once(request).await
                    }
                    Some("invalid_grant") => {
                        self.invalidate("tokens");
                        self.auth_once(request).await
                    }
                    _ => Err(error),
                }
            }
            result => result,
        }
    }

    async fn auth_once(&mut self, request: &AuthRequest) -> Result<AuthResult> {
        let cached = self.discovery_state().await?;
        let metadata_url = request.resource_metadata_url.clone().or_else(|| cached.as_ref().and_then(|state| state.resource_metadata_url.clone()));
        let (as_url, resource_metadata, as_metadata, fresh) = match cached.as_ref().filter(|state| !state.authorization_server_url.is_empty()) {
            Some(state) => {
                let as_metadata = match &state.as_metadata {
                    Some(metadata) => Some(metadata.clone()),
                    None => fetch_as_metadata(&self.http, &self.config, &state.authorization_server_url).await?,
                };
                let resource_metadata = match &state.resource_metadata {
                    Some(metadata) => Some(metadata.clone()),
                    None => fetch_resource_metadata(&self.http, &self.config, &request.server_url, metadata_url.as_deref()).await.ok(),
                };
                if as_metadata != state.as_metadata || resource_metadata != state.resource_metadata {
                    self.save_discovery_state(&Discovery {
                        authorization_server_url: state.authorization_server_url.clone(),
                        resource_metadata_url: metadata_url.clone(),
                        resource_metadata: resource_metadata.clone(),
                        as_metadata: as_metadata.clone(),
                    });
                }
                (state.authorization_server_url.clone(), resource_metadata, as_metadata, None)
            }
            None => {
                let found = discover(&self.http, &self.config, &request.server_url, metadata_url.as_deref()).await?;
                (found.authorization_server_url.clone(), found.resource_metadata.clone(), found.as_metadata.clone(), Some(found))
            }
        };
        let issuer = as_metadata.as_ref().and_then(|metadata| metadata.get("issuer")).and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| as_url.clone());
        if request.authorization_code.is_some() {
            let expected = cached
                .as_ref()
                .and_then(|state| state.as_metadata.as_ref().and_then(|metadata| metadata.get("issuer")).and_then(Value::as_str).map(str::to_string))
                .or_else(|| cached.as_ref().map(|state| state.authorization_server_url.clone()).filter(|url| !url.is_empty()));
            match expected {
                None => return Err(anyhow!("discoveryState was not available on the callback leg; ensure your provider persists discoveryState alongside codeVerifier")),
                Some(expected) if !same_issuer(&expected, &issuer) => return Err(anyhow!("Authorization server changed between the authorization and callback legs: expected {expected}, got {issuer}")),
                Some(_) => {}
            }
        }
        if let Some(fresh) = &fresh {
            self.save_discovery_state(fresh);
        }
        let server_url = reqwest::Url::parse(&request.server_url)?;
        let mut requested = server_url.clone();
        requested.set_fragment(None);
        let resource = match resource_metadata.as_ref().and_then(|metadata| metadata.get("resource")).and_then(Value::as_str) {
            Some(configured) => {
                let configured = reqwest::Url::parse(configured)?;
                if !resource_covers(&requested, &configured) {
                    return Err(anyhow!("Protected resource {configured} does not match expected {requested} (or origin)"));
                }
                Some(configured)
            }
            None => None,
        };
        let client_scope = self.client_metadata().get("scope").and_then(Value::as_str).map(str::to_string);
        let mut scope = request.scope.clone().or_else(|| resource_metadata
            .as_ref()
            .and_then(|metadata| metadata.get("scopes_supported"))
            .and_then(Value::as_array)
            .map(|scopes| scopes.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "))
            .filter(|scope| !scope.is_empty())
            .or(client_scope));
        let offline = as_metadata.as_ref().and_then(|metadata| metadata.get("scopes_supported")).and_then(Value::as_array).is_some_and(|scopes| scopes.iter().any(|scope| scope.as_str() == Some("offline_access")));
        if let Some(current) = &scope {
            if offline && !current.split(' ').any(|part| part == "offline_access") {
                scope = Some(format!("{current} offline_access"));
            }
        }
        let mut client = self.client_information()?.filter(|client| client.issuer.as_deref().is_none_or(|stamp| same_issuer(stamp, &issuer)));
        if let Some(info) = client.as_mut().filter(|info| info.issuer.is_none()) {
            info.issuer = Some(issuer.clone());
            let info = info.clone();
            self.save_client_information(&info);
        }
        if client.is_none() {
            if request.authorization_code.is_some() {
                return Err(anyhow!("Existing OAuth client information is required when exchanging an authorization code"));
            }
            let document = as_metadata.as_ref().and_then(|metadata| metadata.get("client_id_metadata_document_supported")) == Some(&json!(true));
            let document_url = self.client_metadata_url();
            if let Some(url) = &document_url {
                let valid = reqwest::Url::parse(url).is_ok_and(|parsed| parsed.scheme() == "https" && parsed.path() != "/");
                if !valid {
                    return Err(anyhow::Error::new(OAuthError {
                        code: "invalid_client_metadata".into(),
                        description: format!("clientMetadataUrl must be a valid HTTPS URL with a non-root pathname, got: {url}"),
                    }));
                }
            }
            let info = match document_url.filter(|_| document) {
                Some(url) => ClientInfo { client_id: url, client_secret: None, issuer: Some(issuer.clone()) },
                None => {
                    let mut info = self.register(&as_url, as_metadata.as_ref(), scope.as_deref()).await?;
                    info.issuer = Some(issuer.clone());
                    info
                }
            };
            self.save_client_information(&info);
            client = Some(info);
        }
        let Some(client) = client else { return Err(anyhow::Error::new(Unauthorized("Unauthorized"))) };
        if let Some(code) = &request.authorization_code {
            if let Some(expected) = as_metadata.as_ref().and_then(|metadata| metadata.get("issuer")).and_then(Value::as_str) {
                let supported = as_metadata.as_ref().and_then(|metadata| metadata.get("authorization_response_iss_parameter_supported")) == Some(&json!(true));
                match &request.iss {
                    None if supported => return Err(anyhow!("Issuer mismatch in authorization response (RFC 9207): expected {}, received undefined", json!(expected))),
                    Some(iss) if iss != expected => return Err(anyhow!("Issuer mismatch in authorization response (RFC 9207): expected {}, received {}", json!(expected), json!(iss))),
                    _ => {}
                }
            }
            let verifier = self.code_verifier.clone().ok_or_else(|| anyhow!("No code verifier saved"))?;
            let fresh_client = self.client_information()?;
            let params = vec![
                ("grant_type".to_string(), "authorization_code".to_string()),
                ("code".to_string(), code.clone()),
                ("code_verifier".to_string(), verifier),
                ("redirect_uri".to_string(), self.redirect_uri.clone()),
            ];
            let mut tokens = self.token_request(&as_url, as_metadata.as_ref(), params, fresh_client.as_ref(), resource.as_ref()).await?;
            tokens.issuer = Some(issuer.clone());
            self.save_tokens(&tokens);
            return Ok(AuthResult::Authorized);
        }
        let rejected = self.last_access_token.clone();
        let mut tokens = self.tokens().await?.filter(|tokens| tokens.issuer.as_deref().is_none_or(|stamp| same_issuer(stamp, &issuer)));
        if let Some(stamped) = tokens.as_mut().filter(|tokens| tokens.issuer.is_none()) {
            stamped.issuer = Some(issuer.clone());
            let stamped = stamped.clone();
            self.save_tokens(&stamped);
        }
        if let Some(refresh) = tokens.as_ref().and_then(|tokens| tokens.refresh_token.clone()) {
            // A 401 can arrive after a different session rotated the grant.
            // Serialize this exchange with expiry-driven refreshes and clear.
            let _lock = RefreshLock::acquire(&self.key).await.ok_or_else(|| anyhow!("MCP refresh lock unavailable"))?;
            let current = self.read_store()?;
            let entry = &current["mcpOAuth"][&self.key];
            if entry["issuer"].as_str().is_some_and(|stamp| !same_issuer(stamp, &issuer)) {
                return Err(anyhow!("Authorization server changed during refresh"));
            }
            if entry["accessToken"].as_str().is_some_and(|access| !access.is_empty() && Some(access) != rejected.as_deref())
                && entry["expiresAt"].as_f64().is_none_or(|at| at > now_ms() as f64)
                && rejected.is_some()
            {
                return Ok(AuthResult::Authorized);
            }
            if entry["refreshToken"].as_str() != Some(&refresh)
                || entry["clientId"].as_str().is_some_and(|id| id != client.client_id)
            {
                return Err(anyhow!("MCP sign-in changed during refresh"));
            }
            let params = vec![("grant_type".to_string(), "refresh_token".to_string()), ("refresh_token".to_string(), refresh.clone())];
            match self.token_request(&as_url, as_metadata.as_ref(), params, Some(&client), resource.as_ref()).await {
                Ok(mut fresh) => {
                    if fresh.refresh_token.is_none() {
                        fresh.refresh_token = Some(refresh);
                    }
                    fresh.issuer = Some(issuer.clone());
                    self.save_tokens(&fresh);
                    return Ok(AuthResult::Authorized);
                }
                Err(error) => {
                    let server_error = error.downcast_ref::<OAuthError>().is_some_and(|oauth| oauth.code == "server_error");
                    if error.downcast_ref::<OAuthError>().is_some() && !server_error {
                        return Err(error);
                    }
                }
            }
        }
        let state = self.state()?;
        let url = self.authorization_url(&as_url, as_metadata.as_ref(), &client, scope.as_deref(), &state, resource.as_ref())?;
        self.redirect_to_authorization(url)?;
        Ok(AuthResult::Redirect)
    }

    fn state(&mut self) -> Result<String> {
        if let Some(state) = &self.state {
            return Ok(state.clone());
        }
        let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        self.state = Some(state.clone());
        Ok(state)
    }

    fn authorization_url(
        &mut self,
        as_url: &str,
        metadata: Option<&Value>,
        client: &ClientInfo,
        scope: Option<&str>,
        state: &str,
        resource: Option<&reqwest::Url>,
    ) -> Result<reqwest::Url> {
        let mut url = match metadata {
            Some(metadata) => {
                let endpoint = reqwest::Url::parse(metadata.get("authorization_endpoint").and_then(Value::as_str).unwrap_or(""))?;
                let types = metadata.get("response_types_supported").and_then(Value::as_array);
                if !types.is_some_and(|types| types.iter().any(|kind| kind.as_str() == Some("code"))) {
                    return Err(anyhow!("Incompatible auth server: does not support response type code"));
                }
                if let Some(methods) = metadata.get("code_challenge_methods_supported").and_then(Value::as_array) {
                    if !methods.iter().any(|method| method.as_str() == Some("S256")) {
                        return Err(anyhow!("Incompatible auth server: does not support code challenge method S256"));
                    }
                }
                endpoint
            }
            None => reqwest::Url::parse(as_url)?.join("/authorize")?,
        };
        let (verifier, challenge) = pkce()?;
        set_query(&mut url, "response_type", "code");
        set_query(&mut url, "client_id", &client.client_id);
        set_query(&mut url, "code_challenge", &challenge);
        set_query(&mut url, "code_challenge_method", "S256");
        set_query(&mut url, "redirect_uri", &self.redirect_uri);
        set_query(&mut url, "state", state);
        if let Some(scope) = scope {
            set_query(&mut url, "scope", scope);
            if scope.split(' ').any(|part| part == "offline_access") {
                url.query_pairs_mut().append_pair("prompt", "consent");
            }
        }
        if let Some(resource) = resource {
            set_query(&mut url, "resource", resource.as_str());
        }
        self.code_verifier = Some(verifier);
        Ok(url)
    }

    pub async fn on_unauthorized(&mut self, www_authenticate: Option<&str>) -> Result<Challenge> {
        self.challenged = true;
        let resource_metadata_url = www_authenticate.and_then(|header| challenge_param(header, "resource_metadata")).filter(|url| reqwest::Url::parse(url).is_ok());
        let request = AuthRequest { server_url: self.server_url(), authorization_code: None, iss: None, resource_metadata_url, scope: None };
        match self.auth(&request).await {
            Ok(AuthResult::Authorized) => Ok(Challenge::Retry),
            Ok(AuthResult::Redirect) if self.redial_without_token() => Ok(Challenge::Retry),
            Ok(AuthResult::Redirect) => Ok(Challenge::NeedsAuth(None)),
            Err(error) if is_unauthorized(&error) && self.redial_without_token() => Ok(Challenge::Retry),
            Err(error) if is_unauthorized(&error) => Ok(Challenge::NeedsAuth(None)),
            Err(error) => match error.downcast_ref::<MetadataInvalid>() {
                Some(invalid) => Ok(Challenge::NeedsAuth(Some(invalid.to_string()))),
                None => {
                    let shown = redacted_error(&error, &self.server_url());
                    Err(if shown == error.to_string() { error } else { anyhow!(shown) })
                }
            },
        }
    }
}

struct RefreshLock {
    path: std::path::PathBuf,
    touch: tokio::task::JoinHandle<()>,
}

impl RefreshLock {
    const STALE: Duration = Duration::from_secs(60);
    const TOUCH: Duration = Duration::from_secs(5);
    const ATTEMPTS: u32 = 5;

    fn path_for(key: &str) -> std::path::PathBuf {
        let safe: String = key.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        storage::secure_dir().join(format!("mcp-refresh-{safe}.lock.lock"))
    }

    fn stale(path: &std::path::Path) -> bool {
        std::fs::metadata(path).and_then(|meta| meta.modified()).ok().and_then(|at| at.elapsed().ok()).is_some_and(|age| age > Self::STALE)
    }

    async fn acquire(key: &str) -> Option<Self> {
        let path = Self::path_for(key);
        std::fs::create_dir_all(path.parent()?).ok()?;
        for _ in 0..Self::ATTEMPTS {
            match std::fs::create_dir(&path) {
                Ok(()) => return Some(Self::hold(path, None)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if Self::stale(&path) {
                        let _ = std::fs::remove_dir(&path);
                        continue;
                    }
                    let jitter = random_bytes::<2>().map(|bytes| u64::from(u16::from_le_bytes(bytes)) % 1000).unwrap_or(500);
                    tokio::time::sleep(Duration::from_millis(1000 + jitter)).await;
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn hold(path: std::path::PathBuf, limit: Option<Duration>) -> Self {
        let touched = path.clone();
        let touch = tokio::spawn(async move {
            let started = std::time::Instant::now();
            let mut ticks = tokio::time::interval(Self::TOUCH);
            ticks.tick().await;
            loop {
                ticks.tick().await;
                if limit.is_some_and(|limit| started.elapsed() >= limit) {
                    let _ = std::fs::remove_dir(&touched);
                    return;
                }
                if !touched.is_dir() {
                    crate::skills::debug_log_at("ERROR", "Refresh lock was compromised in a clear");
                    return;
                }
                let _ = crate::platform::open_for_times(&touched).and_then(|dir| dir.set_modified(std::time::SystemTime::now()));
            }
        });
        Self { path, touch }
    }

    async fn acquire_for_clear(server: &str, key: &str) -> Option<Self> {
        let path = Self::path_for(key);
        if let Err(error) = std::fs::create_dir_all(path.parent()?) {
            crate::skills::debug_log_at("DEBUG", &format!("MCP server \"{server}\": Clearing without the refresh lock: {}", io_code(&error)));
            return None;
        }
        for _ in 0..20 {
            match std::fs::create_dir(&path) {
                Ok(()) => return Some(Self::hold(path, Some(Duration::from_secs(30)))),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if Self::stale(&path) {
                        let _ = std::fs::remove_dir(&path);
                        continue;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(error) => {
                    crate::skills::debug_log_at("DEBUG", &format!("MCP server \"{server}\": Clearing without the refresh lock: {}", io_code(&error)));
                    return None;
                }
            }
        }
        None
    }
}

fn io_code(error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => "EACCES".to_string(),
        std::io::ErrorKind::NotFound => "ENOENT".to_string(),
        _ => crate::platform::errno(&error).map_or_else(|| "EIO".to_string(), |code| format!("E{code}")),
    }
}

impl Drop for RefreshLock {
    fn drop(&mut self) {
        self.touch.abort();
        let _ = std::fs::remove_dir(&self.path);
    }
}

const STANDARD_OAUTH_ERRORS: [&str; 15] = [
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
    "access_denied",
    "server_error",
    "temporarily_unavailable",
    "unsupported_response_type",
    "unsupported_token_type",
    "invalid_token",
    "method_not_allowed",
    "too_many_requests",
    "invalid_client_metadata",
];

fn looks_secret(text: &str) -> bool {
    static VERSION: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)^v?\d+(?:[._-]\d+)*$").expect("static regex"));
    static SLUG: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"^(?:[a-z]+|[A-Z][a-z]{2,}|[A-Z]+|\d+)(?:[-_](?:[a-z]+|[A-Z][a-z]{2,}|[A-Z]+|\d+))*$").expect("static regex"));
    let token = text.chars().all(|c| c.is_ascii_alphanumeric() || "._~+/=%-".contains(c));
    let letters = text.chars().any(|c| c.is_ascii_alphabetic());
    let mixed = text.chars().any(|c| c.is_ascii_digit()) || (text.chars().any(|c| c.is_ascii_lowercase()) && text.chars().any(|c| c.is_ascii_uppercase()));
    text.len() >= 24 && token && letters && mixed && !VERSION.is_match(text) && !(text.len() <= 32 && SLUG.is_match(text))
}

fn redact_url(url: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else { return "[unparseable url]".into() };
    if !parsed.username().is_empty() {
        let _ = parsed.set_username("REDACTED");
    }
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("REDACTED"));
    }
    if !parsed.cannot_be_a_base() {
        let path: Vec<String> = parsed.path().split('/').map(|segment| if looks_secret(segment) { "REDACTED".to_string() } else { segment.to_string() }).collect();
        parsed.set_path(&path.join("/"));
    }
    let keys: Vec<String> = parsed.query_pairs().map(|(key, _)| if looks_secret(&key) { "REDACTED".to_string() } else { key.into_owned() }).collect();
    if keys.is_empty() {
        parsed.set_query(None);
    } else {
        parsed.query_pairs_mut().clear().extend_pairs(keys.iter().map(|key| (key.as_str(), "REDACTED")));
    }
    parsed.set_fragment(None);
    parsed.to_string()
}

fn redacted_error(error: &anyhow::Error, url: &str) -> String {
    let message = error.to_string();
    let clean = reqwest::Url::parse(url).is_ok_and(|parsed| redact_url(url) == parsed.as_str());
    if clean || error.downcast_ref::<AuthenticationCancelled>().is_some() {
        return message;
    }
    static STATUS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"\bHTTP (\d{3})\b").expect("static regex"));
    let kind = STATUS.captures(&message).map_or_else(|| "Error".to_string(), |captures| format!("HTTP {}", &captures[1]));
    format!("{kind} from the MCP SDK for {}", redact_url(url))
}

fn challenge_param(header: &str, name: &str) -> Option<String> {
    let (scheme, rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || rest.is_empty() {
        return None;
    }
    let pattern = regex::Regex::new(&format!(r#"{}=(?:"([^"]+)"|([^\s,]+))"#, regex::escape(name))).ok()?;
    let captures = pattern.captures(header)?;
    captures.get(1).or_else(|| captures.get(2)).map(|value| value.as_str().to_string())
}

fn headless() -> bool {
    use std::io::IsTerminal;
    if !std::io::stdout().is_terminal() {
        return true;
    }
    if std::env::var("BROWSER").is_ok_and(|browser| !browser.is_empty() && browser != "true") {
        return false;
    }
    if std::env::var("SSH_CONNECTION").is_ok_and(|value| !value.is_empty()) {
        return true;
    }
    cfg!(target_os = "linux") && std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none()
}

fn open_browser(url: &str) {
    crate::platform::opener::spawn_url(url);
}

fn callback_page(ok: bool, heading: &str, message: &str, detail: Option<&str>) -> String {
    fn escape(text: &str) -> String {
        text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
    }
    const STYLE: &str = "*,*::before,*::after{box-sizing:border-box}\n:root{color-scheme:light dark;--bg:#f9f9f7;--card:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--line:rgba(11,11,11,.1)}\n@media (prefers-color-scheme:dark){:root{--bg:#0b0b0b;--card:#151515;--ink:#f0efec;--ink2:#c3c2b7;--line:rgba(255,255,255,.1)}}\nhtml,body{margin:0;padding:0}\nbody{min-height:100vh;background:var(--bg);color:var(--ink);font:15px/1.5 \"Geist\",ui-sans-serif,-apple-system,BlinkMacSystemFont,\"Segoe UI\",Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased;display:flex;align-items:center;justify-content:center;padding:48px 24px 14vh;text-align:center}\nmain{width:100%;max-width:480px}\n.pixelgram{display:block;margin:27px auto 12px;overflow:visible}\n@media (prefers-reduced-motion:reduce){.pixelgram .moving{display:none}.pixelgram .resting{display:inline}}\nh1{font-family:\"Newsreader\",ui-serif,Charter,\"Iowan Old Style\",Georgia,serif;font-weight:400;font-size:34px;line-height:1.15;margin:0 0 10px;text-wrap:balance}\n.sub{margin:0 auto;color:var(--ink2);max-width:44ch;text-wrap:pretty}\n.detail{margin-top:24px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;font:12.5px/1.55 \"Geist Mono\",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--ink2);text-align:left;overflow-wrap:anywhere}\n@media (max-width:520px){h1{font-size:27px}body{padding:32px 20px 14vh}}";
    let detail = detail.map(|detail| format!("<div class=\"detail\">{}</div>", escape(detail))).unwrap_or_default();
    let close = if ok { "<script>setTimeout(function(){try{window.close()}catch(e){}},1500)</script>" } else { "" };
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Dario Code</title><style>\n{STYLE}</style></head><body><main><h1>{}</h1><p class=\"sub\">{}</p>{detail}</main>{close}</body></html>",
        escape(heading),
        escape(message)
    )
}

pub type CallbackSubmitter = Arc<dyn Fn(&str) -> bool + Send + Sync>;

pub struct ActiveFlow {
    pub config_key: String,
    pub started: Instant,
    pub auth_url: tokio::sync::watch::Receiver<Option<String>>,
    pub outcome: tokio::sync::watch::Receiver<Option<Result<(), (String, bool)>>>,
    pub receives_pasted_callbacks: bool,
    cancel: Arc<tokio::sync::Notify>,
}

impl ActiveFlow {
    pub fn cancel(&self) {
        self.cancel.notify_waiters();
        self.cancel.notify_one();
    }

    pub async fn finished(&self) -> Result<(), (String, bool)> {
        let mut outcome = self.outcome.clone();
        loop {
            let current = outcome.borrow().clone();
            if let Some(result) = current {
                return result;
            }
            if outcome.changed().await.is_err() {
                return Err(("Authentication was cancelled".into(), true));
            }
        }
    }
}

static ACTIVE_FLOWS: LazyLock<parking_lot::Mutex<HashMap<String, Arc<ActiveFlow>>>> = LazyLock::new(Default::default);
static SUBMITTERS: LazyLock<parking_lot::Mutex<HashMap<String, (u64, CallbackSubmitter, String)>>> = LazyLock::new(Default::default);
static LISTENERS: LazyLock<parking_lot::Mutex<HashMap<u16, (u64, Arc<tokio::sync::Notify>)>>> = LazyLock::new(Default::default);
static FLOW_IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub fn active_flow(server: &str) -> Option<Arc<ActiveFlow>> {
    ACTIVE_FLOWS.lock().get(server).cloned()
}

pub fn callback_submitter(server: &str) -> Option<CallbackSubmitter> {
    SUBMITTERS.lock().get(server).map(|(_, submit, _)| submit.clone())
}

fn registered_port(entry: Option<&Map<String, Value>>) -> Option<u16> {
    let entry = entry?;
    non_empty(text(entry, "clientId"))?;
    let redirect = text(entry, "redirectUri")?;
    if !is_loopback_redirect(&redirect) {
        return None;
    }
    let port = reqwest::Url::parse(&redirect).ok()?.port()?;
    (port != 0 && redirect.replace("//127.0.0.1:", "//localhost:") == redirect_uri(port)).then_some(port)
}

fn port_free(port: u16) -> Option<u16> {
    std::net::TcpListener::bind(("127.0.0.1", port)).ok().and_then(|listener| listener.local_addr().ok()).map(|address| address.port())
}

fn pick_port(registered: Option<u16>) -> Result<u16> {
    if let Some(port) = crate::env_registry::env_int("MCP_OAUTH_CALLBACK_PORT").and_then(|port| u16::try_from(port).ok()) {
        return Ok(port);
    }
    if let Some(port) = registered.filter(|port| port_free(*port).is_some()) {
        return Ok(port);
    }
    let (min, max) = if cfg!(windows) { (39152u32, 49151u32) } else { (49152u32, 65535u32) };
    let span = max - min + 1;
    for _ in 0..span.min(100) {
        let bytes = random_bytes::<4>()?;
        let port = (min + u32::from_le_bytes(bytes) % span) as u16;
        if port_free(port).is_some() {
            return Ok(port);
        }
    }
    if fixed_fallback_port() && port_free(DEFAULT_CALLBACK_PORT).is_some() {
        return Ok(DEFAULT_CALLBACK_PORT);
    }
    port_free(0).ok_or_else(|| anyhow!("No available ports for OAuth redirect"))
}

/// The fixed fallback port is skipped while `tengu_floating_graham` is on (its
/// default), so a sign-in that finds no free port in the range takes one the
/// system assigns; a provider that accepts only one port needs
/// `--callback-port`.
fn fixed_fallback_port() -> bool {
    !crate::flags::on("tengu_floating_graham")
}

pub struct FlowHooks {
    pub on_authorization_url: UrlCallback,
    pub skip_browser_open: bool,
}

enum Callback {
    Code(String, Option<String>),
    Failed(String),
}

fn query_first(url: &reqwest::Url, key: &str) -> Option<String> {
    url.query_pairs().find(|(k, _)| k == key).map(|(_, v)| v.into_owned())
}

const CALLBACK_READ_TIMEOUT: Duration = Duration::from_secs(10);
const CALLBACK_HEAD_LIMIT: usize = 16 * 1024;

async fn serve_callback(listener: tokio::net::TcpListener, state: String, redirect: String, deliver: tokio::sync::mpsc::UnboundedSender<Callback>) {
    let state: Arc<str> = state.into();
    let redirect: Arc<str> = redirect.into();
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((socket, _)) = accepted else { return };
                connections.spawn(callback_connection(socket, state.clone(), redirect.clone(), deliver.clone()));
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn read_request_head(socket: &mut tokio::net::TcpStream) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let read = socket.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") || head.windows(2).any(|window| window == b"\n\n") {
            break;
        }
        if head.len() > CALLBACK_HEAD_LIMIT {
            return None;
        }
    }
    (!head.is_empty()).then(|| String::from_utf8_lossy(&head).into_owned())
}

async fn callback_connection(mut socket: tokio::net::TcpStream, state: Arc<str>, redirect: Arc<str>, deliver: tokio::sync::mpsc::UnboundedSender<Callback>) {
    use tokio::io::AsyncWriteExt;
    let Ok(Some(head)) = tokio::time::timeout(CALLBACK_READ_TIMEOUT, read_request_head(&mut socket)).await else {
        let _ = socket.shutdown().await;
        return;
    };
    let target = head.lines().next().and_then(|line| line.split_whitespace().nth(1)).unwrap_or("/").to_string();
    let url = reqwest::Url::parse(&format!("http://localhost{target}")).ok();
    let (status, page, outcome) = match url.as_ref().filter(|url| url.path() == "/callback") {
        Some(url) => {
            let code = query_first(url, "code");
            let error = query_first(url, "error");
            if query_first(url, "state").as_deref() != Some(&*state) {
                (400, Some(callback_page(false, "Authentication failed", "Invalid state parameter. Close this tab and try again from Claude Code.", None)), None)
            } else if let Some(error) = error {
                let description = query_first(url, "error_description");
                let detail = format!("{error}: {}", description.clone().unwrap_or_default());
                let mut message = format!("OAuth error: {error}");
                if let Some(description) = description.filter(|description| !description.is_empty()) {
                    message.push_str(&format!(" - {description}"));
                }
                if let Some(uri) = query_first(url, "error_uri").filter(|uri| !uri.is_empty()) {
                    message.push_str(&format!(" (See: {uri})"));
                }
                (200, Some(callback_page(false, "Authentication failed", "Close this tab and try again from Claude Code.", Some(&detail))), Some(Callback::Failed(message)))
            } else if let Some(code) = code.filter(|code| !code.is_empty()) {
                (200, Some(callback_page(true, "Authentication successful", "You can close this tab and return to Claude Code.", None)), Some(Callback::Code(code, query_first(url, "iss"))))
            } else {
                (200, None, None)
            }
        }
        None => (
            404,
            Some(callback_page(
                false,
                "Not found",
                &format!("This is the Claude Code MCP OAuth callback listener. It only handles /callback. If your OAuth provider redirected here, the registered redirect_uri must be {redirect}."),
                None,
            )),
            None,
        ),
    };
    if let Some(page) = page {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            _ => "Not Found",
        };
        let response = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
        let _ = socket.write_all(response.as_bytes()).await;
    }
    let _ = socket.shutdown().await;
    if let Some(outcome) = outcome {
        let _ = deliver.send(outcome);
    }
}

pub async fn perform_flow(server: &str, config: &ServerConfig, hooks: FlowHooks, cancel: Arc<tokio::sync::Notify>, on_waiting: Option<Box<dyn FnOnce(CallbackSubmitter) + Send>>) -> Result<()> {
    let Some(server_url) = config.url.clone().filter(|url| reqwest::Url::parse(url).is_ok()) else {
        return Err(anyhow!("This server's URL is missing or not a valid URL, so sign-in can't start. Fix the URL in its MCP config (or set the environment variable it uses) and try again."));
    };
    if uses_xaa(config) {
        if !xaa_enabled() {
            return Err(anyhow!("XAA is not enabled (set CLAUDE_CODE_ENABLE_XAA=1). Remove 'oauth.xaa' from server '{server}' to use the standard consent flow."));
        }
        return xaa::perform(server, config, &hooks, cancel).await;
    }
    let key = server_key(server, config);
    let original = stored_entry(&key);
    let original_client = original.as_ref().and_then(|entry| text(entry, "clientId"));
    let step_up_scope = original.as_ref().and_then(|entry| non_empty(text(entry, "stepUpScope")));
    let resource_metadata_url = original
        .as_ref()
        .and_then(|entry| entry.get("discoveryState"))
        .and_then(|state| state.get("resourceMetadataUrl"))
        .and_then(Value::as_str)
        .filter(|url| reqwest::Url::parse(url).is_ok())
        .map(str::to_string);
    let port = match configured_callback_port(config) {
        Some(port) => port,
        None => pick_port(registered_port(original.as_ref()))?,
    };
    let redirect = redirect_uri(port);
    // Stored tokens go; a registration made for this redirect stays.
    mutate_entries(|entries| {
        let Some(entry) = entries.get(&key).and_then(Value::as_object).cloned() else { return false };
        let preserve = non_empty(text(&entry, "clientId")).is_some() && (registered_port(Some(&entry)) == Some(port) || text(&entry, "redirectUri").as_deref() == Some(redirect.as_str()));
        if preserve {
            if non_empty(text(&entry, "accessToken")).is_none() && non_empty(text(&entry, "refreshToken")).is_none() {
                return false;
            }
            let mut kept = entry;
            kept.insert("accessToken".into(), json!(""));
            kept.shift_remove("refreshToken");
            kept.insert("expiresAt".into(), json!(0));
            kept.shift_remove("scope");
            kept.shift_remove(GRANT_ORIGIN);
            entries.insert(key.clone(), Value::Object(kept));
        } else {
            entries.shift_remove(&key);
        }
        true
    });
    let flow_id = FLOW_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let listener_cancel = Arc::new(tokio::sync::Notify::new());
    if let Some((_, previous)) = LISTENERS.lock().insert(port, (flow_id, listener_cancel.clone())) {
        previous.notify_one();
    }
    let mut provider = Provider::new(server, config, redirect.clone(), true);
    provider.skip_browser_open = hooks.skip_browser_open;
    provider.on_authorization_url = Some(hooks.on_authorization_url.clone());
    if let Ok(Some(metadata)) = flow_metadata(&provider.http, config, &server_url, configured_metadata_url(config).as_deref(), resource_metadata_url.as_deref()).await {
        provider.metadata = Some(metadata);
    }
    let state = provider.state()?;
    let (deliver, mut delivered) = tokio::sync::mpsc::unbounded_channel::<Callback>();
    let manual_state = state.clone();
    let manual_deliver = deliver.clone();
    let submit: CallbackSubmitter = Arc::new(move |pasted: &str| {
        let Ok(url) = reqwest::Url::parse(pasted) else { return false };
        let code = query_first(&url, "code");
        let error = query_first(&url, "error");
        if code.is_none() && error.is_none() {
            return false;
        }
        if query_first(&url, "state").as_deref() != Some(manual_state.as_str()) {
            return false;
        }
        if let Some(error) = error {
            let description = query_first(&url, "error_description").unwrap_or_default();
            let _ = manual_deliver.send(Callback::Failed(format!("OAuth error: {error} - {description}")));
            return true;
        }
        match code.filter(|code| !code.is_empty()) {
            Some(code) => manual_deliver.send(Callback::Code(code, query_first(&url, "iss"))).is_ok(),
            None => false,
        }
    });
    SUBMITTERS.lock().insert(server.to_string(), (flow_id, submit.clone(), state.clone()));
    if let Some(on_waiting) = on_waiting {
        on_waiting(submit);
    }
    let cleanup = || {
        let mut listeners = LISTENERS.lock();
        if listeners.get(&port).is_some_and(|(id, _)| *id == flow_id) {
            listeners.remove(&port);
        }
        drop(listeners);
        let mut submitters = SUBMITTERS.lock();
        if submitters.get(server).is_some_and(|(id, _, _)| *id == flow_id) {
            submitters.remove(server);
        }
    };
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(listener) => listener,
        Err(error) => {
            cleanup();
            return Err(if error.kind() == std::io::ErrorKind::AddrInUse {
                anyhow!("OAuth callback port {port} is already in use — another process may be holding it. Run `lsof -ti:{port} -sTCP:LISTEN` to find it.")
            } else {
                anyhow!("OAuth callback server failed: {error}")
            });
        }
    };
    let serving = tokio::spawn(serve_callback(listener, state, redirect.clone(), deliver));
    let started = async {
        let request = AuthRequest { server_url: server_url.clone(), authorization_code: None, iss: None, resource_metadata_url: resource_metadata_url.clone(), scope: step_up_scope.clone() };
        match provider.auth(&request).await {
            Ok(_) => Ok(()),
            Err(error) => Err(anyhow!("SDK auth failed: {}", redacted_error(&error, &server_url))),
        }
    };
    let waited: Result<(String, Option<String>)> = async {
        started.await?;
        tokio::select! {
            callback = delivered.recv() => match callback {
                Some(Callback::Code(code, iss)) => Ok((code, iss)),
                Some(Callback::Failed(message)) => Err(anyhow!(message)),
                None => Err(anyhow::Error::new(AuthenticationCancelled)),
            },
            _ = cancel.notified() => Err(anyhow::Error::new(AuthenticationCancelled)),
            _ = listener_cancel.notified() => Err(anyhow::Error::new(AuthenticationCancelled)),
            _ = tokio::time::sleep(FLOW_TIMEOUT) => Err(anyhow!("Authentication timeout")),
        }
    }
    .await;
    serving.abort();
    cleanup();
    let exchanged = match waited {
        Ok((code, iss)) => {
            let request = AuthRequest { server_url: server_url.clone(), authorization_code: Some(code), iss, resource_metadata_url, scope: step_up_scope };
            match provider.auth(&request).await {
                Ok(AuthResult::Authorized) => Ok(()),
                Ok(result) => Err(anyhow!("Unexpected auth result: {}", if result == AuthResult::Redirect { "REDIRECT" } else { "AUTHORIZED" })),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    };
    if let Err(error) = &exchanged {
        let message = error.to_string();
        if let Some(oauth) = error.downcast_ref::<OAuthError>() {
            if oauth.code == "invalid_client" || oauth.code == "unauthorized_client" {
                provider.patch_entry(&[("clientId", None), ("clientSecret", None)]);
            }
        }
        let denied = message.starts_with("OAuth error: access_denied") && (message.len() == "OAuth error: access_denied".len() || message.as_bytes()["OAuth error: access_denied".len()] == b' ');
        if !denied && (message.contains("Authentication timeout") || message.contains("OAuth error:")) {
            mutate_entries(|entries| {
                let Some(entry) = entries.get_mut(&key).and_then(Value::as_object_mut) else { return false };
                let client = text(entry, "clientId");
                if client.is_none() || non_empty(text(entry, "accessToken")).is_some() || non_empty(text(entry, "refreshToken")).is_some() || client != original_client {
                    return false;
                }
                entry.shift_remove("clientId");
                entry.shift_remove("clientSecret");
                true
            });
        }
    }
    exchanged.map_err(|error| {
        let shown = redacted_error(&error, &server_url);
        if shown == error.to_string() { error } else { anyhow!(shown) }
    })
}

pub fn start_flow(server: &str, config: &ServerConfig, skip_browser_open: bool) -> Arc<ActiveFlow> {
    let (url_tx, url_rx) = tokio::sync::watch::channel(None);
    let (outcome_tx, outcome_rx) = tokio::sync::watch::channel(None);
    let cancel = Arc::new(tokio::sync::Notify::new());
    let flow = Arc::new(ActiveFlow {
        config_key: server_key(server, config),
        started: Instant::now(),
        auth_url: url_rx,
        outcome: outcome_rx,
        receives_pasted_callbacks: true,
        cancel: cancel.clone(),
    });
    if let Some(previous) = ACTIVE_FLOWS.lock().insert(server.to_string(), flow.clone()) {
        previous.cancel();
    }
    let name = server.to_string();
    let config = config.clone();
    let registered = flow.clone();
    tokio::spawn(async move {
        let hooks = FlowHooks {
            on_authorization_url: Arc::new(move |url: String| {
                let _ = url_tx.send(Some(url));
            }),
            skip_browser_open,
        };
        let result = perform_flow(&name, &config, hooks, cancel, None).await;
        let outcome = result.map_err(|error| (error.to_string(), error.downcast_ref::<AuthenticationCancelled>().is_some()));
        let _ = outcome_tx.send(Some(outcome));
        let mut flows = ACTIVE_FLOWS.lock();
        if flows.get(&name).is_some_and(|current| Arc::ptr_eq(current, &registered)) {
            flows.remove(&name);
        }
    });
    flow
}

pub async fn url_or_finish(flow: &ActiveFlow) -> Result<Option<String>, (String, bool)> {
    let mut url = flow.auth_url.clone();
    let mut outcome = flow.outcome.clone();
    loop {
        let found = url.borrow().clone();
        if let Some(found) = found {
            return Ok(Some(found));
        }
        let current = outcome.borrow().clone();
        if let Some(result) = current {
            return result.map(|_| None);
        }
        tokio::select! {
            changed = url.changed() => if changed.is_err() { return flow.finished().await.map(|_| None) },
            changed = outcome.changed() => if changed.is_err() { return Err(("Authentication was cancelled".into(), true)) },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Revoked {
    Cleared,
    CredentialStoreFailed,
    KeychainUnreadable,
}

pub fn removal_failure(name: &str, outcome: Revoked, retry: &str) -> Option<String> {
    match outcome {
        Revoked::Cleared => None,
        Revoked::CredentialStoreFailed if cfg!(target_os = "macos") => Some(format!(
            "Couldn't remove the saved sign-in for \"{name}\", so Claude Code may still use it. Claude Code could not read or update its credential store. If the macOS keychain is locked, unlock it, for example with `security unlock-keychain`, then {retry}."
        )),
        Revoked::CredentialStoreFailed => {
            let mut chars = retry.chars();
            let retry = chars.next().map(|first| first.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default();
            Some(format!(
                "Couldn't remove the saved sign-in for \"{name}\", so Claude Code may still use it. Claude Code could not read or update its credential store. {retry}."
            ))
        }
        Revoked::KeychainUnreadable => Some(format!(
            "Couldn't confirm the sign-out from \"{name}\": Claude Code could not read the macOS keychain, so a saved sign-in may still be there. The keychain may be locked. Unlock it, for example with `security unlock-keychain`, then {retry}."
        )),
    }
}

pub async fn revoke_server_tokens(server: &str, config: &ServerConfig) -> Revoked {
    revoke(server, config, false).await
}

pub async fn revoke_server_tokens_preserving_step_up(server: &str, config: &ServerConfig) -> Revoked {
    revoke(server, config, true).await
}

async fn revoke(server: &str, config: &ServerConfig, preserve_step_up: bool) -> Revoked {
    let key = server_key(server, config);
    // A clear holds the refresh lock, so a refresh in another process cannot write the grant back.
    let _clearing = RefreshLock::acquire_for_clear(server, &key).await;
    let root = match storage::read_strict(storage::Inaccessible::FailureIfTransient) {
        storage::StrictRead::Failed => return Revoked::CredentialStoreFailed,
        storage::StrictRead::Present(root) => root,
        storage::StrictRead::Absent => json!({}),
    };
    let Some(entry) = root.get("mcpOAuth").and_then(|entries| entries.get(&key)).and_then(Value::as_object).cloned() else {
        return Revoked::Cleared;
    };
    let access = non_empty(text(&entry, "accessToken"));
    let refresh = non_empty(text(&entry, "refreshToken"));
    if access.is_some() || refresh.is_some() {
        let client = http_client();
        let base = entry
            .get("discoveryState")
            .and_then(|state| state.get("authorizationServerUrl"))
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
            .map(str::to_string)
            .or_else(|| config.url.clone())
            .unwrap_or_default();
        if let Ok(Some(metadata)) = flow_metadata(&client, config, &base, configured_metadata_url(config).as_deref(), None).await {
            // A grant bound to its issuing token endpoint origin is revoked
            // only there.
            let issued_by = text(&entry, GRANT_ORIGIN);
            let endpoint = metadata
                .get("revocation_endpoint")
                .and_then(Value::as_str)
                .and_then(|endpoint| reqwest::Url::parse(endpoint).ok())
                .filter(|endpoint| issued_by.as_deref().is_none_or(|origin| endpoint.origin().ascii_serialization() == origin));
            if let Some(endpoint) = endpoint {
                let methods = metadata
                    .get("revocation_endpoint_auth_methods_supported")
                    .or_else(|| metadata.get("token_endpoint_auth_methods_supported"))
                    .and_then(Value::as_array)
                    .map(|methods| methods.iter().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>());
                let post = methods.as_ref().is_some_and(|methods| !methods.iter().any(|m| m == "client_secret_basic") && methods.iter().any(|m| m == "client_secret_post"));
                let client_id = text(&entry, "clientId");
                let secret = text(&entry, "clientSecret");
                for (token, hint) in [(refresh.clone(), "refresh_token"), (access.clone(), "access_token")] {
                    let Some(token) = token else { continue };
                    let mut params = vec![("token".to_string(), token), ("token_type_hint".to_string(), hint.to_string())];
                    let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded".to_string())];
                    match (&client_id, &secret) {
                        (Some(id), Some(secret)) if post => {
                            params.push(("client_id".into(), id.clone()));
                            params.push(("client_secret".into(), secret.clone()));
                        }
                        (Some(id), Some(secret)) => {
                            let encode = |value: &str| -> String { url_component(value) };
                            let credentials = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", encode(id), encode(secret)));
                            headers.push(("Authorization", format!("Basic {credentials}")));
                        }
                        (Some(id), None) => params.push(("client_id".into(), id.clone())),
                        _ => {}
                    }
                    let answer = fetch(&client, config, reqwest::Method::POST, &endpoint, &headers, &Body::Form(params.clone())).await;
                    if answer.as_ref().is_ok_and(|answer| answer.status == 401) {
                        if let Some(access) = &access {
                            params.retain(|(name, _)| name != "client_id" && name != "client_secret");
                            let headers = vec![("Content-Type", "application/x-www-form-urlencoded".to_string()), ("Authorization", format!("Bearer {access}"))];
                            let _ = fetch(&client, config, reqwest::Method::POST, &endpoint, &headers, &Body::Form(params)).await;
                        }
                    }
                }
            }
        }
    }
    let keeps_state = ["stepUpScope", "discoveryState", "clientId"].iter().any(|name| entry.get(*name).is_some_and(|value| !value.is_null() && value.as_str() != Some("")));
    let written = if preserve_step_up && keeps_state {
        storage::mutate(|root| {
            let Some(object) = root.as_object_mut() else { return false };
            let mut entries = object.get("mcpOAuth").and_then(Value::as_object).cloned().unwrap_or_default();
            let Some(current) = entries.get(&key).and_then(Value::as_object) else { return false };
            if current.get("accessToken") != entry.get("accessToken") || current.get("clientId") != entry.get("clientId") {
                return false;
            }
            let mut kept = Map::new();
            kept.insert("serverName".into(), json!(server));
            put(&mut kept, "serverUrl", config.url.clone().map(Value::String));
            kept.insert("accessToken".into(), json!(""));
            if let Some(client_id) = non_empty(text(&entry, "clientId")) {
                kept.insert("clientId".into(), json!(client_id));
                put(&mut kept, "redirectUri", non_empty(text(&entry, "redirectUri")).map(Value::String));
                put(&mut kept, "clientSecret", entry.get("clientSecret").cloned());
            }
            put(&mut kept, "stepUpScope", non_empty(text(&entry, "stepUpScope")).map(Value::String));
            put(&mut kept, "discoveryState", entry.get("discoveryState").filter(|state| state.is_object()).cloned());
            entries.insert(key.clone(), Value::Object(kept));
            object.insert("mcpOAuth".into(), Value::Object(entries));
            true
        })
    } else {
        storage::mutate(|root| {
            let Some(object) = root.as_object_mut() else { return false };
            let mut entries = object.get("mcpOAuth").and_then(Value::as_object).cloned().unwrap_or_default();
            if entries.shift_remove(&key).is_none() {
                return false;
            }
            object.insert("mcpOAuth".into(), Value::Object(entries));
            true
        })
    };
    match written {
        Ok(_) => Revoked::Cleared,
        Err(error) if !preserve_step_up && error.downcast_ref::<crate::oauth::CredentialReadFailed>().is_some() && cfg!(target_os = "macos") => Revoked::KeychainUnreadable,
        Err(_) => Revoked::CredentialStoreFailed,
    }
}

fn url_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn quoted_name(name: &str) -> String {
    sanitize_text(&name.replace(['\'', '`'], " "), 64)
}

pub(crate) fn sanitize_text(text: &str, limit: usize) -> String {
    const STRIP: &str = "<>\";\u{2018}\u{2019}\u{201A}\u{201C}\u{201D}\u{201E}\u{00AB}\u{00BB}\u{2039}\u{203A}\u{2329}\u{232A}\u{27E8}\u{27E9}\u{27EA}\u{27EB}\u{3008}\u{3009}\u{300A}\u{300B}";
    let cleaned: String = text
        .chars()
        .filter(|c| !(c.is_control() && !c.is_whitespace()) && !matches!(*c, '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{2800}'))
        .map(|c| if STRIP.contains(c) { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > limit {
        let cut: String = collapsed.chars().take(limit).collect();
        format!("{cut}\u{2026}")
    } else {
        collapsed
    }
}

fn endpoint_origin(config: &ServerConfig) -> Option<String> {
    origin_of(config.url.as_deref()?)
}

pub fn authenticate_description(name: &str, config: &ServerConfig) -> String {
    let kind = config.kind.clone().unwrap_or_else(|| "stdio".into());
    let at = match endpoint_origin(config).filter(|origin| origin != &kind) {
        Some(origin) => format!("{kind} at {}", sanitize_text(&origin, 256)),
        None => kind,
    };
    format!(
        "The \"{}\" MCP server ({at}) is installed but requires authentication. Call this tool to start the OAuth flow \u{2014} you'll receive an authorization URL to share with the user. Once the user completes authorization in their browser, the server's real tools will become available automatically.",
        quoted_name(name)
    )
}

pub fn complete_description(name: &str) -> String {
    format!(
        "Complete an in-progress OAuth flow for the \"{}\" MCP server by submitting the callback URL. Call `mcp__{}__{AUTHENTICATE}` first to start the flow and get the authorization URL. After the user authorizes in their browser, the browser is redirected to a `http://localhost:<port>/callback?code=...&state=...` URL \u{2014} on remote sessions that page fails to load, but the URL in the address bar is still valid. Pass that full URL here as `callback_url`. If the user declines this call, do not retry it. If this session cannot ask them, tell them to finish signing in by running /mcp.",
        quoted_name(name),
        crate::mcp::sanitize(name)
    )
}

pub fn authenticate_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

pub fn complete_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "callback_url": {
                "type": "string",
                "description": "The full callback URL from the browser address bar after authorizing, e.g. http://localhost:<port>/callback?code=...&state=..."
            }
        },
        "required": ["callback_url"],
        "additionalProperties": false
    })
}

fn remote_session() -> bool {
    ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"].iter().any(|key| std::env::var(key).is_ok_and(|value| !value.is_empty()))
        || std::env::var("CLAUDE_CODE_REMOTE").is_ok_and(|value| matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn redirect_of(auth_url: &str) -> String {
    reqwest::Url::parse(auth_url).ok().and_then(|url| query_first(&url, "redirect_uri")).unwrap_or_else(|| "http://localhost:<port>/callback".into())
}

const TOOLS_AVAILABLE: &str = "The server's tools should now be available.";

async fn adopt_sign_in(name: String) {
    clear_needs_auth_cache();
    if crate::mcp::status_of(&name).as_deref() == Some("disabled") || crate::mcp::policy_refusal(&name).is_some() {
        return;
    }
    let _ = crate::mcp::reconnect_server(&name).await;
}

fn policy_message(name: &str, refusal: &str) -> String {
    let quoted = quoted_name(name);
    if refusal == "project-approval" {
        format!("\"{quoted}\" is a project-scope MCP server (.mcp.json) that is not approved for this project \u{2014} approve it via /mcp first, then authenticate or reconnect it. Ask the user to approve it; do not retry until they have.")
    } else if let Some(reserved) = crate::mcp::reserved_address_refusal(name) {
        reserved
    } else {
        format!("\"{quoted}\" is blocked by your organization's managed policy \u{2014} it can't be authenticated or reconnected here. Only an organization admin can change this; do not retry or ask the user to enable it.")
    }
}

pub async fn call_authenticate(name: &str, config: &ServerConfig, refused: bool) -> String {
    let quoted = quoted_name(name);
    let refusal = crate::mcp::policy_refusal(name);
    if let Some(refusal) = refusal.filter(|refusal| *refusal == "managed-policy") {
        return policy_message(name, refusal);
    }
    if crate::mcp::status_of(name).as_deref() == Some("disabled") {
        return format!("MCP server {quoted} is disabled. Ask the user to enable it in /mcp before authenticating.");
    }
    if let Some(refusal) = refusal {
        return policy_message(name, refusal);
    }
    let kind = config.transport_name();
    if kind == "claudeai-proxy" {
        return format!("This is a claude.ai MCP connector. Ask the user to run /mcp and select \"{quoted}\" to authenticate.");
    }
    if !matches!(kind.as_str(), "http" | "streamable-http" | "sse") {
        return format!("Server \"{quoted}\" uses {} transport which does not support OAuth from this tool. Ask the user to run /mcp and authenticate manually.", config.kind.clone().unwrap_or_else(|| "stdio".into()));
    }
    let key = server_key(name, config);
    if let Some(existing) = active_flow(name) {
        if existing.receives_pasted_callbacks && existing.config_key == key && existing.started.elapsed() < FLOW_REUSE && existing.outcome.borrow().is_none() {
            return flow_message(name, &existing, true, refused).await;
        }
    }
    let flow = start_flow(name, config, true);
    let watched = flow.clone();
    let server = name.to_string();
    tokio::spawn(async move {
        if watched.finished().await.is_ok() {
            adopt_sign_in(server).await;
        }
    });
    flow_message(name, &flow, false, refused).await
}

async fn flow_message(name: &str, flow: &ActiveFlow, reused: bool, refused: bool) -> String {
    let quoted = quoted_name(name);
    let prefix = if reused {
        format!("A sign-in for {quoted} that started earlier is still in progress, so the link below is that sign-in's link, not a new one. If the user says the sign-in page showed an error before they could approve access, ask them to run /mcp and sign in there instead.\n\n")
    } else {
        String::new()
    };
    match url_or_finish(flow).await {
        Ok(Some(url)) => {
            let complete = format!("mcp__{}__{COMPLETE_AUTHENTICATION}", crate::mcp::sanitize(name));
            let redirect = redirect_of(&url);
            let tail = if refused {
                "\n\nA URL pasted into this conversation cannot finish this sign-in. If the browser shows a connection error on the redirect page, ask the user to run /mcp in this session's terminal, sign in again there, and paste the new redirect URL into the box /mcp shows.".to_string()
            } else if remote_session() {
                format!("\n\nThis session is remote, so after authorizing the browser will try to load `{redirect}?code=...` and show a connection error \u{2014} that's expected. Ask the user to copy the full URL from the browser's address bar and paste it into chat, then call `{complete}` with that URL as `callback_url`.")
            } else {
                format!("\n\nIf the browser shows a connection error on the redirect page, ask the user to paste the full URL from the address bar and call `{complete}` with it.")
            };
            format!("{prefix}Ask the user to open this URL in their browser to authorize the {quoted} MCP server:\n\n{url}\n\nOnce they complete the flow, the server's tools will become available automatically.{tail}")
        }
        Ok(None) => format!("Authentication completed silently for {quoted}. {TOOLS_AVAILABLE}"),
        Err((message, _)) => format!("Failed to start OAuth flow for {quoted}: {}. Ask the user to run /mcp and authenticate manually.", sanitize_text(&message, 200)),
    }
}

pub async fn call_complete(name: &str, input: &Value) -> String {
    let quoted = quoted_name(name);
    let authenticate = format!("mcp__{}__{AUTHENTICATE}", crate::mcp::sanitize(name));
    let callback_url = input.get("callback_url").and_then(Value::as_str).unwrap_or("");
    let Some(submit) = callback_submitter(name) else {
        return no_flow_message(name);
    };
    let carries = carries_code(callback_url);
    if !carries {
        return INVALID_CALLBACK.into();
    }
    let flow = active_flow(name);
    if !submit(callback_url) {
        return state_mismatch_message(name);
    }
    let Some(flow) = flow else {
        return format!("Authentication complete for {quoted}. {TOOLS_AVAILABLE}");
    };
    match flow.finished().await {
        Ok(()) => format!("Authentication complete for {quoted}. {TOOLS_AVAILABLE}"),
        Err((_, true)) => format!("The OAuth flow for {quoted} was cancelled (a newer attempt may have superseded it). Call `{authenticate}` again to restart."),
        Err((message, false)) => format!("Authentication failed for {quoted}: {}", sanitize_text(&message, 200)),
    }
}

fn callback_needs_person() -> bool {
    crate::flags::on("tengu_cobalt_ferrule")
}

pub const CALLBACK_SAFETY_REASON: &str = "Claude submitted this URL. Approve only if you started this sign-in and just copied it from your own browser. A URL from anywhere else can connect this server to someone else's account.";

const PASTED_URL_REFUSED: &str = "A URL pasted into this conversation cannot finish this sign-in. Ask the user to run /mcp in this session's terminal and sign in again there. If the browser then shows a connection error, they should paste the address from the browser's address bar into the box /mcp shows.";

const INVALID_CALLBACK: &str = "Invalid callback URL: missing authorization code. Ask the user to paste the full redirect URL from their browser's address bar, including the `?code=...&state=...` query string.";

fn no_flow_message(name: &str) -> String {
    format!(
        "No OAuth flow is in progress for {}; it may have timed out. Call `mcp__{}__{AUTHENTICATE}` to start a new one, then, once the user has approved it, ask them for the full URL in their browser's address bar.",
        quoted_name(name),
        crate::mcp::sanitize(name)
    )
}

fn state_mismatch_message(name: &str) -> String {
    format!("That callback URL belongs to a different sign-in attempt for {} (its state does not match the flow in progress), or carries no authorization code. The current flow is still waiting: ask the user for the URL from the page this sign-in opened, then retry.", quoted_name(name))
}

fn carries_code(callback_url: &str) -> bool {
    reqwest::Url::parse(callback_url).is_ok_and(|url| {
        query_first(&url, "code").is_some_and(|code| !code.is_empty()) || query_first(&url, "error").is_some_and(|error| !error.is_empty())
    })
}

pub fn confirms_callback(full_name: &str) -> bool {
    full_name.strip_suffix(COMPLETE_AUTHENTICATION).is_some_and(|rest| rest.ends_with("__"))
        && crate::mcp::is_auth_stub(full_name)
        && callback_needs_person()
}

pub fn callback_confirmation(full_name: &str) -> crate::permissions::Denial {
    let server = crate::mcp::tool_origin(full_name).map(|(server, _)| server).unwrap_or_default();
    crate::permissions::Denial {
        message: format!("Finish signing in to {} with a callback URL.", quoted_name(&server)),
        code: "safetyCheck",
        kind: "user-rejected",
        reason_type: Some("safetyCheck"),
        reason: Some(CALLBACK_SAFETY_REASON.into()),
        transcript_reason_type: Some("safetyCheck"),
        stream_reason_type: Some("safetyCheck"),
        hook_source: None,
    }
}

pub fn pasted_url_refused(dont_ask: bool, can_prompt: bool) -> bool {
    callback_needs_person() && (dont_ask || !can_prompt || channels_take_messages())
}

fn channels_take_messages() -> bool {
    if crate::tui::panel::process_channel_refs().is_empty() || crate::tips::provider() != "firstParty" {
        return false;
    }
    let harbor = crate::config::growthbook_feature("tengu_harbor").is_some_and(|value| match value {
        Value::Bool(flag) => flag,
        Value::Null => false,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        _ => true,
    });
    let off = !harbor || matches!(
        crate::policy_limits::deny_kind("allow_channels"),
        Some(crate::policy_limits::DenyKind::OrgDenied | crate::policy_limits::DenyKind::Latched)
    );
    if off {
        return false;
    }
    let policy = crate::managed_settings::resolve();
    let enabled = policy.as_ref().and_then(|policy| policy.get("channelsEnabled")).and_then(Value::as_bool) == Some(true);
    let blocked = if crate::usage_limits::subscriber() {
        matches!(crate::usage_limits::plan().as_deref(), Some("team" | "enterprise")) && !enabled
    } else {
        policy.is_some() && !enabled
    };
    !blocked
}

static PASTED_REFUSED: LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> = LazyLock::new(Default::default);

pub fn take_pasted_refused(tool_use_id: &str) -> bool {
    PASTED_REFUSED.lock().remove(tool_use_id)
}

pub(crate) fn stub_guard(rt: &crate::tools::Runtime, full_name: &str, tool_use_id: &str, input: &Value) -> Option<crate::tools::ToolOutput> {
    if !full_name.starts_with("mcp__") || !crate::mcp::is_auth_stub(full_name) {
        return None;
    }
    let (dont_ask, can_prompt) = rt.policy.lock().map_or((false, true), |policy| (policy.mode == crate::permissions::Mode::DontAsk, policy.interactive));
    let refused = pasted_url_refused(dont_ask, can_prompt);
    if !confirms_callback(full_name) {
        if refused && full_name.ends_with(&format!("__{AUTHENTICATE}")) {
            PASTED_REFUSED.lock().insert(tool_use_id.to_string());
        }
        return None;
    }
    complete_refusal(full_name, input, refused).map(crate::tools::ToolOutput::err)
}

fn complete_refusal(full_name: &str, input: &Value, refused: bool) -> Option<String> {
    if refused {
        return Some(PASTED_URL_REFUSED.into());
    }
    let server = crate::mcp::tool_origin(full_name)?.0;
    let Some(expected) = SUBMITTERS.lock().get(&server).map(|(_, _, state)| state.clone()) else {
        return Some(no_flow_message(&server));
    };
    let callback_url = input.get("callback_url").and_then(Value::as_str).unwrap_or("");
    if !carries_code(callback_url) {
        return Some(INVALID_CALLBACK.into());
    }
    let pasted = active_flow(&server).is_some_and(|flow| flow.receives_pasted_callbacks);
    let state = reqwest::Url::parse(callback_url).ok().and_then(|url| query_first(&url, "state"));
    (pasted && state.as_deref() != Some(expected.as_str())).then(|| state_mismatch_message(&server))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oauth_never_replays_a_grant_or_follows_metadata_redirects() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let client = http_client();
        for method in [reqwest::Method::POST, reqwest::Method::GET] {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = reqwest::Url::parse(&format!("http://{}/oauth", origin.local_addr().unwrap())).unwrap();
            let post = method == reqwest::Method::POST;
            let location = if post { "/other".into() } else { format!("http://{}/other", other.local_addr().unwrap()) };
            let fixture = async {
                let (stream, _) = origin.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" { break; }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut bytes = vec![0; length];
                stream.read_exact(&mut bytes).await.unwrap();
                if post { assert_eq!(bytes, b"refresh_token=synthetic"); }
                let reply = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
            };
            let body = if post { Body::Form(vec![("refresh_token".into(), "synthetic".into())]) } else { Body::Empty };
            let config = ServerConfig::default();
            let send = fetch(&client, &config, method, &url, &[], &body);
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::select! {
                    (_, result) = async { tokio::join!(fixture, send) } => {
                        assert!(result.err().unwrap().to_string().contains("redirect"));
                    }
                    _ = other.accept() => panic!("OAuth request crossed origins"),
                }
            }).await.unwrap();
        }
    }

    #[test]
    fn server_key_hashes_type_url_and_headers() {
        let config = ServerConfig { kind: Some("http".into()), url: Some("http://127.0.0.1:1/mcp".into()), ..ServerConfig::default() };
        let digest = Sha256::digest(br#"{"type":"http","url":"http://127.0.0.1:1/mcp","headers":{}}"#);
        let hex: String = digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(server_key("srv", &config), format!("srv|{hex}"));
    }

    #[test]
    fn challenge_parameters_follow_the_sdk_pattern() {
        let header = r#"Bearer error="invalid_token", resource_metadata="http://h/.well-known/oauth-protected-resource""#;
        assert_eq!(challenge_param(header, "resource_metadata").as_deref(), Some("http://h/.well-known/oauth-protected-resource"));
        assert_eq!(challenge_param("Basic realm=x", "resource_metadata"), None);
        assert_eq!(challenge_param("Bearer scope=read", "scope").as_deref(), Some("read"));
    }

    #[test]
    fn discovery_state_stores_found_metadata_with_a_null_served_url() {
        let state = merged_discovery(None, "http://as/", true, None);
        assert_eq!(Value::Object(state), json!({"authorizationServerUrl": "http://as/", "oauthMetadataFound": true, "authServerMetadataUrl": null}));
        let missing = merged_discovery(None, "http://as/", false, None);
        assert_eq!(Value::Object(missing), json!({"authorizationServerUrl": "http://as/", "oauthMetadataFound": false}));
    }

    #[test]
    fn scope_query_set_replaces_in_place() {
        let mut url = reqwest::Url::parse("http://as/authorize?a=1&scope=x&scope=y").unwrap();
        set_query(&mut url, "scope", "read write");
        assert_eq!(url.as_str(), "http://as/authorize?a=1&scope=read+write");
    }

    #[test]
    fn stub_descriptions_name_the_endpoint_origin() {
        let config = ServerConfig { kind: Some("http".into()), url: Some("http://127.0.0.1:4100/mcp".into()), ..ServerConfig::default() };
        assert!(authenticate_description("srv", &config).starts_with("The \"srv\" MCP server (http at http://127.0.0.1:4100) is installed but requires authentication."));
        assert!(complete_description("srv").contains("Call `mcp__srv__authenticate` first"));
    }

    #[test]
    fn needs_auth_cache_skips_recent_remote_servers_only() {
        let config = ServerConfig { kind: Some("http".into()), url: Some("http://127.0.0.1:4101/mcp".into()), ..ServerConfig::default() };
        let name = "cache-fixture-server";
        assert!(!startup_skip(name, &config));
        record_needs_auth(name, &config);
        assert!(startup_skip(name, &config));
        let mut corrected = config.clone();
        corrected.headers.insert("X-Server".into(), "updated".into());
        assert!(!startup_skip(name, &corrected));
        assert!(!startup_skip(name, &fixture_config(4102)));
        assert!(!storage::read_cache().unwrap().contains("updated"));
        forget_needs_auth(name);
        assert!(!startup_skip(name, &config));
        let stdio = ServerConfig { command: Some("x".into()), ..ServerConfig::default() };
        record_needs_auth("cache-fixture-stdio", &stdio);
        assert!(!startup_skip("cache-fixture-stdio", &stdio));
        forget_needs_auth("cache-fixture-stdio");
    }

    fn fixture_config(port: u16) -> ServerConfig {
        ServerConfig { kind: Some("http".into()), url: Some(format!("http://127.0.0.1:{port}/mcp")), ..ServerConfig::default() }
    }

    #[test]
    fn a_cold_keychain_timeout_does_not_start_an_interactive_mcp_sign_in() {
        let _stub = crate::keychain::stub_security(|_, _| crate::keychain::Run {
            exit: None, timed_out: true, signalled: false, stdout: String::new(), stderr: String::new(),
        });
        let _ = crate::keychain::read();
        let config = fixture_config(4102);
        let mut connection = Provider::for_connection("slow-keychain-fixture", &config).unwrap();
        assert!(connection.read_store().is_ok());
        connection.note_server_answer(true);
        assert!(connection.read_store().unwrap_err().is::<CredentialStoreUnavailable>());
        let provider = Provider::new("slow-keychain-fixture", &config, redirect_uri(DEFAULT_CALLBACK_PORT), true);
        let error = provider.read_store().unwrap_err();
        let unavailable = error.downcast_ref::<CredentialStoreUnavailable>().unwrap();
        assert_eq!(unavailable.server, "slow-keychain-fixture");
        assert!(!unavailable.read_too_late);
    }

    #[test]
    fn failed_credential_read_writes_nothing_and_fails_challenged_connects() {
        let config = fixture_config(4102);
        let key = server_key("read-failure-fixture", &config);
        storage::FAILING.with(|failing| failing.set(true));
        let wrote = mutate_entries(|entries| {
            entries.insert(key.clone(), json!({"accessToken": "should-not-land"}));
            true
        });
        assert!(!wrote);
        storage::FAILING.with(|failing| failing.set(false));
        assert!(stored_entry(&key).is_none());

        let mut provider = Provider::new("read-failure-fixture", &config, redirect_uri(DEFAULT_CALLBACK_PORT), false);
        provider.note_server_answer(true);
        storage::FAILING.with(|failing| failing.set(true));
        let error = provider.read_store().unwrap_err();
        storage::FAILING.with(|failing| failing.set(false));
        assert_eq!(
            error.downcast_ref::<CredentialStoreUnavailable>().map(ToString::to_string).as_deref(),
            Some(if cfg!(target_os = "macos") {
                "Couldn't read the stored credentials for MCP server \"read-failure-fixture\", so the request didn't run. If your Mac's keychain is locked, unlock it, then try again."
            } else {
                "Couldn't read the stored credentials for MCP server \"read-failure-fixture\", so the request didn't run. Try again."
            })
        );
        provider.note_server_answer(false);
        storage::FAILING.with(|failing| failing.set(true));
        assert!(provider.read_store().is_ok());
        storage::FAILING.with(|failing| failing.set(false));
    }

    #[tokio::test]
    async fn a_delayed_unauthorized_response_uses_the_other_sessions_fresh_grant() {
        let config = fixture_config(4143);
        let mut provider = Provider::new("rotated-session", &config, redirect_uri(DEFAULT_CALLBACK_PORT), false);
        let issuer = "http://127.0.0.1:4143";
        let key = provider.key.clone();
        assert!(mutate_entries(|entries| {
            entries.insert(key, json!({
                "clientId":"client", "issuer":issuer, "accessToken":"winner", "refreshToken":"rotated",
                "discoveryState":{
                    "authorizationServerUrl":issuer, "resourceMetadata":{},
                    "authorizationServerMetadata":{"issuer":issuer,"token_endpoint":"http://invalid.invalid/token"}
                }
            }));
            true
        }));
        provider.last_access_token = Some("rejected".into());
        assert!(matches!(provider.on_unauthorized(None).await.unwrap(), Challenge::Retry));
        assert_eq!(provider.access_token().await.unwrap().as_deref(), Some("winner"));
    }

    #[test]
    fn stale_session_cannot_clear_a_rotated_grant_or_new_registration() {
        let config = fixture_config(4142);
        let mut stale = Provider::new("stale-session", &config, redirect_uri(DEFAULT_CALLBACK_PORT), false);
        stale.last_client_id = Some("first".into());
        stale.last_refresh_token = Some("old".into());
        let key = stale.key.clone();
        assert!(mutate_entries(|entries| {
            entries.insert(key.clone(), json!({"clientId":"first","refreshToken":"rotated","accessToken":"active"}));
            true
        }));
        stale.invalidate("all");
        assert_eq!(stored_entry(&key).unwrap()["refreshToken"], "rotated");
        assert!(mutate_entries(|entries| {
            entries.get_mut(&key).unwrap()["clientId"] = json!("second");
            true
        }));
        stale.invalidate("client");
        stale.invalidate("tokens");
        let current = stored_entry(&key).unwrap();
        assert_eq!(current["clientId"], "second");
        assert_eq!(current["accessToken"], "active");
    }

    #[tokio::test]
    async fn stored_grant_is_never_sent_to_another_token_endpoint_origin() {
        let config = fixture_config(4103);
        let key = server_key("grant-origin-fixture", &config);
        assert!(mutate_entries(|entries| {
            entries.insert(key.clone(), json!({"accessToken": "a", "refreshToken": "r", GRANT_ORIGIN: "http://127.0.0.1:4104"}));
            true
        }));
        let provider = Provider::new("grant-origin-fixture", &config, redirect_uri(DEFAULT_CALLBACK_PORT), false);
        let metadata = json!({"token_endpoint": "http://127.0.0.1:1/token"});
        let params = vec![("grant_type".to_string(), "refresh_token".to_string()), ("refresh_token".to_string(), "r".to_string())];
        let client = ClientInfo { client_id: "c".into(), client_secret: None, issuer: None };
        let error = provider.token_request("http://127.0.0.1:4103/", Some(&metadata), params, Some(&client), None).await.unwrap_err();
        assert!(error.downcast_ref::<GrantOriginMismatch>().is_some(), "{error}");
        let secret = ClientInfo { client_id: "c".into(), client_secret: Some("s".into()), issuer: None };
        let code = vec![("grant_type".to_string(), "authorization_code".to_string())];
        let error = provider.token_request("http://127.0.0.1:4103/", Some(&metadata), code, Some(&secret), None).await.unwrap_err();
        assert!(error.downcast_ref::<GrantOriginMismatch>().is_some(), "{error}");
    }

    #[test]
    fn errors_about_credentialed_urls_are_redacted() {
        let error = anyhow!("Protected resource https://x/mcp?token=abc does not match expected https://x/mcp?token=abc");
        assert_eq!(redacted_error(&error, "https://x/mcp?token=abc"), "Error from the MCP SDK for https://x/mcp?token=REDACTED");
        let clean = anyhow!("HTTP 404 trying to load");
        assert_eq!(redacted_error(&clean, "https://x/mcp"), "HTTP 404 trying to load");
    }

    #[test]
    fn pending_or_lapsed_sign_ins_do_not_shadow_connectors() {
        let config = fixture_config(4105);
        let key = server_key("lapsed-fixture", &config);
        assert!(!sign_in_pending_or_lapsed("lapsed-fixture", &config));
        let set = |entry: Value| {
            assert!(mutate_entries(|entries| {
                entries.insert(key.clone(), entry);
                true
            }));
        };
        set(json!({"accessToken": "a", "expiresAt": now_ms() - 1000}));
        assert!(sign_in_pending_or_lapsed("lapsed-fixture", &config));
        set(json!({"accessToken": "a", "refreshToken": "r", "expiresAt": now_ms() - 1000}));
        assert!(!sign_in_pending_or_lapsed("lapsed-fixture", &config));
        set(json!({"accessToken": "a", "expiresAt": now_ms() + 60_000}));
        assert!(!sign_in_pending_or_lapsed("lapsed-fixture", &config));
        let mut redial = config.clone();
        redial.extra.insert("redialToRelearnRegistration".into(), json!(true));
        set(json!({"discoveryState": {"oauthMetadataFound": true, "registrationNotOfferedAt": 0}}));
        assert!(sign_in_pending_or_lapsed("lapsed-fixture", &redial));
        assert!(!stub_entry_pending("lapsed-fixture", &redial));
        let mut headed = config.clone();
        headed.headers.insert("Authorization".into(), "Bearer x".into());
        let headed_key = server_key("lapsed-fixture", &headed);
        assert!(mutate_entries(|entries| {
            entries.insert(headed_key.clone(), json!({"accessToken": "a", "expiresAt": 1}));
            true
        }));
        assert!(!sign_in_pending_or_lapsed("lapsed-fixture", &headed));
    }

    #[test]
    fn claude_submitting_a_callback_url_asks_the_person_even_in_bypass_and_auto_mode() {
        use crate::permissions::{Mode, PermissionPolicy, Verdict};
        crate::mcp::register_test_auth_stubs("callback-confirm-fixture");
        let complete = "mcp__callback-confirm-fixture__complete_authentication";
        let authenticate = "mcp__callback-confirm-fixture__authenticate";
        assert!(confirms_callback(complete));
        assert!(crate::mcp::requires_user_interaction(complete));
        assert!(!confirms_callback(authenticate));
        assert!(!confirms_callback("mcp__unregistered__complete_authentication"));
        let input = json!({"callback_url": "http://localhost:1/callback?code=c&state=s"});
        for mode in [Mode::BypassPermissions, Mode::Auto, Mode::AcceptEdits, Mode::Default, Mode::Plan] {
            let mut policy = PermissionPolicy::new(mode, &[complete.to_string()], &[], &[], std::path::PathBuf::from("."), vec![], true);
            policy.interactive = true;
            assert!(matches!(policy.judge(complete, &input), Verdict::Ask), "{mode:?}");
            let denial = policy.unattended_denial(&std::path::PathBuf::from("."), complete, &input).expect("refusal");
            assert_eq!(denial.message, "Finish signing in to callback-confirm-fixture with a callback URL.");
            assert_eq!((denial.reason_type, denial.reason.as_deref()), (Some("safetyCheck"), Some(CALLBACK_SAFETY_REASON)));
        }
        assert!(pasted_url_refused(true, true) && pasted_url_refused(false, false));
        assert_eq!(complete_refusal(complete, &input, true).as_deref(), Some(PASTED_URL_REFUSED));
        assert_eq!(
            complete_refusal(complete, &input, false).as_deref(),
            Some("No OAuth flow is in progress for callback-confirm-fixture; it may have timed out. Call `mcp__callback-confirm-fixture__authenticate` to start a new one, then, once the user has approved it, ask them for the full URL in their browser's address bar.")
        );
        assert!(carries_code("http://localhost:1/callback?error=access_denied"));
        assert!(!carries_code("http://localhost:1/callback?code=&state=s"));
        assert!(!carries_code("not a url"));
    }
}
