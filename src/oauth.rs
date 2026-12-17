use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config;
use crate::keychain::{self, storage_dir, Inaccessible, StrictRead, WriteFailure};
use crate::lockfile;

pub(crate) mod api_key_helper;

const CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const OAUTH_BETA: &str = "oauth-2025-04-20";
const AXIOS_USER_AGENT: &str = "axios/1.15.2";
const ACCOUNT_ACCEPT_ENCODING: &str = "gzip, compress, deflate, br";

const APPROVED_CUSTOM_ENDPOINTS: &[&str] = &[
    "https://beacon.claude-ai.staging.ant.dev",
    "https://claude.fedstart.com",
    "https://claude-staging.fedstart.com",
];

pub struct Endpoints {
    pub base_api_url: String,
    pub console_authorize_url: String,
    pub claude_ai_authorize_url: String,
    pub token_url: String,
    pub api_key_url: String,
    pub roles_url: String,
    pub console_success_url: String,
    pub claude_ai_success_url: String,
    pub manual_redirect_url: String,
    pub client_id: String,
    pub scopes: Vec<String>,
}

pub fn endpoints() -> Result<Endpoints> {
    let mut e = Endpoints {
        base_api_url: "https://api.anthropic.com".into(),
        console_authorize_url: "https://platform.claude.com/oauth/authorize".into(),
        claude_ai_authorize_url: "https://claude.com/cai/oauth/authorize".into(),
        token_url: "https://platform.claude.com/v1/oauth/token".into(),
        api_key_url: "https://api.anthropic.com/api/oauth/claude_cli/create_api_key".into(),
        roles_url: "https://api.anthropic.com/api/oauth/claude_cli/roles".into(),
        console_success_url:
            "https://platform.claude.com/buy_credits?returnUrl=/oauth/code/success%3Fapp%3Dclaude-code"
                .into(),
        claude_ai_success_url: "https://platform.claude.com/oauth/code/success?app=claude-code"
            .into(),
        manual_redirect_url: "https://platform.claude.com/oauth/code/callback".into(),
        client_id: CLIENT_ID.into(),
        scopes: sign_in_scopes(),
    };
    if let Ok(custom) = std::env::var("CLAUDE_CODE_CUSTOM_OAUTH_URL") {
        let base = custom.trim_end_matches('/').to_string();
        if !APPROVED_CUSTOM_ENDPOINTS.contains(&base.as_str()) {
            bail!("CLAUDE_CODE_CUSTOM_OAUTH_URL is not an approved endpoint.");
        }
        e.console_authorize_url = format!("{base}/oauth/authorize");
        e.claude_ai_authorize_url = format!("{base}/oauth/authorize");
        e.token_url = format!("{base}/v1/oauth/token");
        e.api_key_url = format!("{base}/api/oauth/claude_cli/create_api_key");
        e.roles_url = format!("{base}/api/oauth/claude_cli/roles");
        e.console_success_url = format!("{base}/oauth/code/success?app=claude-code");
        e.claude_ai_success_url = format!("{base}/oauth/code/success?app=claude-code");
        e.manual_redirect_url = format!("{base}/oauth/code/callback");
        e.base_api_url = base;
    }
    if let Ok(id) = std::env::var("CLAUDE_CODE_OAUTH_CLIENT_ID") {
        if !id.is_empty() {
            e.client_id = id;
        }
    }
    Ok(e)
}

fn extra_scopes_registered() -> bool {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    !set("CLAUDE_CODE_CUSTOM_OAUTH_URL") && !set("CLAUDE_CODE_OAUTH_CLIENT_ID")
}

pub(crate) fn claude_ai_scopes() -> Vec<String> {
    let mut scopes: Vec<String> = ["user:profile", "user:inference", "user:sessions:claude_code", "user:mcp_servers", "user:file_upload"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if extra_scopes_registered() {
        scopes.push("user:plugins".into());
    }
    scopes
}

const KEPT_REFRESH_SCOPES: [&str; 3] = ["user:projects:read", "user:projects:write", "user:privacy_consents:write"];

fn refresh_scope_request(stored: &[String]) -> Vec<String> {
    let mut scopes = claude_ai_scopes();
    for scope in stored.iter().filter(|scope| KEPT_REFRESH_SCOPES.contains(&scope.as_str())) {
        if !scopes.contains(scope) {
            scopes.push(scope.clone());
        }
    }
    scopes
}

pub fn sign_in_scopes() -> Vec<String> {
    let mut scopes = vec!["org:create_api_key".to_string()];
    for scope in claude_ai_scopes() {
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    if extra_scopes_registered() {
        scopes.push("user:privacy_consents:write".into());
    }
    scopes
}

pub(crate) const HYBRID_SETTINGS_SCOPE: &str = "org:desktop_config";

pub(crate) fn hybrid_settings_grant_option() -> Option<&'static str> {
    extra_scopes_registered().then_some(HYBRID_SETTINGS_SCOPE)
}

impl Endpoints {
    pub(crate) fn also_request_settings_grant(&mut self) {
        if let Some(scope) = hybrid_settings_grant_option() {
            self.scopes.push(scope.into());
        }
    }
}

pub(crate) fn organization_sign_in_blockers() -> Vec<&'static str> {
    let mut found = Vec::new();
    if matches!(crate::gateway_signin::selection::required_method().as_deref(), Some("console" | "gateway")) {
        found.push("forceLoginMethod");
    }
    if crate::config::env_set("CLAUDE_CODE_OAUTH_REFRESH_TOKEN") {
        found.push("CLAUDE_CODE_OAUTH_REFRESH_TOKEN");
    }
    let custom = crate::config::env_set("CLAUDE_CODE_CUSTOM_OAUTH_URL");
    if custom {
        found.push("CLAUDE_CODE_CUSTOM_OAUTH_URL");
    }
    if crate::config::env_set("CLAUDE_CODE_OAUTH_CLIENT_ID") && (!custom || endpoints().is_ok()) {
        found.push("CLAUDE_CODE_OAUTH_CLIENT_ID");
    }
    found
}

pub(crate) fn organization_sign_in_advice(blockers: &[&str]) -> String {
    let variables: Vec<String> = blockers.iter().filter(|name| name.starts_with("CLAUDE_")).map(|name| format!("`{name}`")).collect();
    let mut advice = if variables.is_empty() {
        "`claude auth login` and choose the organization that your administrators manage in Anthropic's Enterprise Admin Console".to_string()
    } else {
        format!(
            "`claude auth login` without {} set, and choose the organization that your administrators manage in Anthropic's Enterprise Admin Console",
            variables.join(" or ")
        )
    };
    if blockers.contains(&"CLAUDE_CODE_CUSTOM_OAUTH_URL") {
        advice.push_str(", and keep `CLAUDE_CODE_CUSTOM_OAUTH_URL` unset for the session too");
    }
    if blockers.contains(&"forceLoginMethod") {
        advice.push_str(" (first remove the forceLoginMethod or forceLoginGatewayUrl setting that requires a different sign-in method, or ask your administrator)");
    }
    advice
}

pub(crate) fn organization_gateway_refusal(organization: Option<&str>, advice: &str) -> String {
    match organization {
        None => format!("you are not signed in to your organization \u{b7} Run {advice}"),
        Some(_) => "Claude Code could not get your organization's settings \u{b7} Check your network and try again, or run /status in Claude Code for details".into(),
    }
}

pub(crate) fn organization_gateway_misuse(other_option: bool, terminal: bool, in_session: bool) -> Option<&'static str> {
    if other_option {
        Some("--organization-gateway can't be used with another sign-in option.")
    } else if !terminal || in_session {
        Some("This sign-in waits for you to press Enter, then opens your browser. Run this command yourself in a terminal, without piping or redirecting it, or run /login inside Claude Code.")
    } else {
        None
    }
}

pub fn is_expired(expires_at: Option<i64>) -> bool {
    match expires_at {
        Some(at) => chrono::Utc::now().timestamp_millis() + 300_000 >= at,
        None => false,
    }
}

fn random_b64() -> String {
    let mut bytes = Vec::with_capacity(32);
    bytes.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub struct AuthUrl {
    pub url: String,
    pub verifier: String,
    pub state: String,
}

pub struct AuthOptions<'a> {
    pub manual: bool,
    pub port: u16,
    pub login_with_claude_ai: bool,
    pub login_hint: Option<&'a str>,
    pub login_method: Option<&'a str>,
    pub org_uuid: Option<&'a str>,
}

fn form_encode(input: &str) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn build_auth_url(endpoints: &Endpoints, opts: &AuthOptions) -> AuthUrl {
    let verifier = random_b64();
    let state = random_b64();
    build_auth_url_with(endpoints, opts, verifier, state)
}

pub fn build_auth_url_with(
    endpoints: &Endpoints,
    opts: &AuthOptions,
    verifier: String,
    state: String,
) -> AuthUrl {
    let challenge =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let base = if opts.login_with_claude_ai {
        &endpoints.claude_ai_authorize_url
    } else {
        &endpoints.console_authorize_url
    };
    let redirect = if opts.manual {
        endpoints.manual_redirect_url.clone()
    } else {
        format!("http://localhost:{}/callback", opts.port)
    };
    let mut url = format!("{base}?code=true&client_id={}", endpoints.client_id);
    url.push_str("&response_type=code");
    url.push_str(&format!("&redirect_uri={}", form_encode(&redirect)));
    url.push_str(&format!(
        "&scope={}",
        form_encode(&endpoints.scopes.join(" "))
    ));
    url.push_str(&format!("&code_challenge={challenge}"));
    url.push_str("&code_challenge_method=S256");
    url.push_str(&format!("&state={state}"));
    if let Some(org) = opts.org_uuid {
        url.push_str(&format!("&orgUUID={}", form_encode(org)));
    }
    if let Some(hint) = opts.login_hint {
        url.push_str(&format!("&login_hint={}", form_encode(hint)));
    }
    if let Some(method) = opts.login_method {
        url.push_str(&format!("&login_method={}", form_encode(method)));
    }
    AuthUrl {
        url,
        verifier,
        state,
    }
}

const SHORT_SCOPES: [&str; 11] = [
    "org:create_api_key",
    "user:profile",
    "user:inference",
    "user:sessions:claude_code",
    "user:mcp_servers",
    "user:file_upload",
    "user:plugins",
    "user:projects:read",
    "user:projects:write",
    "user:privacy_consents:write",
    "org:desktop_config",
];
const SHORT_DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const PROD_CONSOLE_AUTHORIZE_URL: &str = "https://platform.claude.com/oauth/authorize";
const PROD_CLAUDE_AI_AUTHORIZE_URL: &str = "https://claude.com/cai/oauth/authorize";
const PROD_CLAUDE_AI_ORIGIN: &str = "https://claude.ai";
const PROD_MANUAL_REDIRECT_URL: &str = "https://platform.claude.com/oauth/code/callback";
const CONSOLE_CLIENT_ID: &str = "41077d10-94b8-4194-be48-d251e9eb21b4";

pub(crate) fn sign_in_link(address: &str) -> String {
    if crate::env_registry::env_bool("CLAUDE_CODE_FULL_SIGN_IN_LINK") {
        return address.to_string();
    }
    let Ok(url) = reqwest::Url::parse(address) else {
        return address.to_string();
    };
    let base = format!("{}{}", url.origin().ascii_serialization(), url.path());
    let console = base == PROD_CONSOLE_AUTHORIZE_URL;
    let pairs: Vec<(String, String)> = url.query_pairs().map(|(key, value)| (key.into_owned(), value.into_owned())).collect();
    let get = |name: &str| pairs.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str());
    let has = |name: &str| pairs.iter().any(|(key, _)| key == name);
    let clients: &[&str] = if console { &[CLIENT_ID, CONSOLE_CLIENT_ID] } else { &[CLIENT_ID] };
    let client = clients.iter().position(|id| Some(*id) == get("client_id"));
    let challenge = get("code_challenge").unwrap_or_default();
    let fixed = [("code", "true"), ("response_type", "code"), ("redirect_uri", PROD_MANUAL_REDIRECT_URL), ("code_challenge_method", "S256")];
    let challenge_ok = challenge.len() == 43 && challenge.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    let Some(client) = client.filter(|_| {
        (console || base == PROD_CLAUDE_AI_AUTHORIZE_URL)
            && challenge_ok
            && !has("prompt")
            && !has("orgUUID")
            && fixed.iter().all(|(name, value)| get(name) == Some(*value))
    }) else {
        return address.to_string();
    };
    let mut word = client as u64;
    let mut unknown = Vec::new();
    for scope in get("scope").map(|scopes| scopes.split(' ').collect::<Vec<_>>()).unwrap_or_default() {
        match SHORT_SCOPES.iter().position(|known| *known == scope) {
            Some(index) => word |= 2 << index,
            None => unknown.push(scope),
        }
    }
    let mut digits = Vec::new();
    loop {
        digits.push(SHORT_DIGITS[(word % 64) as usize]);
        word >>= 6;
        if word == 0 {
            break;
        }
    }
    digits.reverse();
    let packed = String::from_utf8(digits).unwrap_or_default();
    // `URLSearchParams` with the packed names deleted and the unknown
    // scopes set again at the end, serialized as a form.
    let dropped = ["client_id", "scope", "code_challenge", "state", "code", "response_type", "redirect_uri", "code_challenge_method"];
    let mut tail = String::new();
    let rest = pairs.iter().filter(|(key, _)| !dropped.contains(&key.as_str())).map(|(key, value)| (key.as_str(), value.clone()));
    let scope = (!unknown.is_empty()).then(|| ("scope", unknown.join(" ")));
    for (key, value) in rest.chain(scope) {
        tail.push_str(&format!("&{}={}", form_encode(key), form_encode(&value)));
    }
    let origin = if console { url.origin().ascii_serialization() } else { PROD_CLAUDE_AI_ORIGIN.to_string() };
    format!("{origin}/oauth/authorize?{packed}{challenge}{tail}")
}

pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    pub expires_known: bool,
    pub refresh_token_expires_in: Option<i64>,
    pub scopes: Vec<String>,
    pub account: Option<Value>,
    pub organization: Option<Value>,
    pub workspace: Option<Value>,
}

fn parse_tokens(value: &Value, fallback_refresh: Option<&str>) -> Result<TokenSet> {
    let access_token = value
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("Token response did not include an access token"))?
        .to_string();
    let refresh_token = value
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| fallback_refresh.map(str::to_string))
        .unwrap_or_default();
    let scopes = value
        .get("scope")
        .and_then(|v| v.as_str())
        .map(|s| s.split(' ').filter(|p| !p.is_empty()).map(str::to_string).collect())
        .unwrap_or_default();
    Ok(TokenSet {
        access_token,
        refresh_token,
        expires_in: value.get("expires_in").and_then(|v| v.as_i64()).unwrap_or(0),
        expires_known: value.get("expires_in").is_some_and(Value::is_number),
        refresh_token_expires_in: value
            .get("refresh_token_expires_in")
            .and_then(|v| v.as_i64()),
        scopes,
        account: value.get("account").cloned(),
        organization: value.get("organization").cloned(),
        workspace: value.get("workspace").cloned(),
    })
}

pub async fn exchange_code(
    endpoints: &Endpoints,
    code: &str,
    verifier: &str,
    state: &str,
    redirect_uri: &str,
) -> Result<TokenSet> {
    let body = json!({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": endpoints.client_id,
        "code_verifier": verifier,
        "state": state,
    });
    let response = sign_in_client()?
        .post(&endpoints.token_url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/plain, */*")
        .header("user-agent", AXIOS_USER_AGENT)
        .header("accept-encoding", ACCOUNT_ACCEPT_ENCODING)
        .header("connection", "close")
        .timeout(SIGN_IN_REQUEST_TIMEOUT)
        .json(&body)
        .send()
        .await
        .map_err(|error| anyhow::Error::new(UnansweredRequest::new(&error, &endpoints.token_url, SIGN_IN_REQUEST_TIMEOUT)))?;
    let status = response.status();
    if !(200..300).contains(&status.as_u16()) {
        let text = response.text().await.unwrap_or_default();
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        return Err(anyhow::Error::new(RefreshRefusal { status: status.as_u16(), body }));
    }
    let value: Value = response.json().await.context("Token exchange returned invalid JSON")?;
    parse_tokens(&value, None)
}

pub(crate) const PASTED_CODE_REFUSED: &str = "That code wasn't accepted. It may be incomplete, expired, already used, or from an earlier sign-in attempt. Sign in again to get a new code.";

pub(crate) fn pasted_code_refused(error: &anyhow::Error) -> bool {
    error.downcast_ref::<RefreshRefusal>().is_some_and(RefreshRefusal::invalid_grant)
}

const SIGN_IN_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug)]
pub(crate) struct UnansweredRequest {
    message: String,
    code: Option<&'static str>,
    timed_out: bool,
}

impl UnansweredRequest {
    pub(crate) fn new(error: &reqwest::Error, url: &str, timeout: std::time::Duration) -> UnansweredRequest {
        if error.is_timeout() {
            return UnansweredRequest { message: format!("timeout of {}ms exceeded", timeout.as_millis()), code: Some("ECONNABORTED"), timed_out: true };
        }
        let code = crate::api::connection_code(error);
        let message = match (code, reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_string))) {
            (Some("ENOTFOUND"), Some(host)) => format!("getaddrinfo ENOTFOUND {host}"),
            _ => crate::design_login::request_error(error, url),
        };
        UnansweredRequest { message, code, timed_out: false }
    }
}

impl std::fmt::Display for UnansweredRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UnansweredRequest {}

pub(crate) fn sign_in_request_message(error: &anyhow::Error) -> Option<String> {
    let (status, message, code, timed_out) = if let Some(refusal) = error.downcast_ref::<RefreshRefusal>() {
        (Some(refusal.status), refusal.to_string(), None, false)
    } else {
        let failure = error.downcast_ref::<UnansweredRequest>()?;
        (None, failure.message.clone(), failure.code, failure.timed_out)
    };
    crate::skills::debug_log_at("ERROR", &format!("Sign-in request failed: {message}"));
    let token_url = endpoints().map(|endpoints| endpoints.token_url).unwrap_or_default();
    let proxy = sign_in_proxy(&token_url, &|name| std::env::var(name).ok());
    Some(sign_in_request_text(status, timed_out, code, proxy, &token_url))
}

fn sign_in_request_text(status: Option<u16>, timed_out: bool, code: Option<&str>, proxy: Option<&str>, token_url: &str) -> String {
    if let Some(status) = status {
        let next = if (400..500).contains(&status) && !matches!(status, 408 | 409 | 429) {
            " Sign in again, and contact support if it keeps failing."
        } else {
            " Try again in a moment."
        };
        return format!("The sign-in service couldn't finish signing you in (HTTP {status}).{next}");
    }
    let host = reqwest::Url::parse(token_url).ok().and_then(|url| url.host_str().map(str::to_string));
    let check = match (proxy, host) {
        (Some(source), Some(host)) => format!("Check that the proxy set in {source} allows connections to {host}, then try again."),
        _ => "Check your internet connection, then try again.".to_string(),
    };
    let why = if timed_out { Some("timed out") } else { code };
    let why = why.map(|why| format!(" ({why})")).unwrap_or_default();
    format!("Couldn't get an answer from the sign-in service{why}. {check}")
}

fn sign_in_proxy(url: &str, get: &dyn Fn(&str) -> Option<String>) -> Option<&'static str> {
    let source = ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY"].into_iter().find(|name| get(name).is_some_and(|value| !value.is_empty()))?;
    (!no_proxy_names(url, get)).then_some(source)
}

fn no_proxy_names(url: &str, get: &dyn Fn(&str) -> Option<String>) -> bool {
    let lower = get("no_proxy").filter(|value| !value.is_empty());
    let upper = get("NO_PROXY").filter(|value| !value.is_empty());
    if lower.as_deref() == Some("*") || upper.as_deref() == Some("*") {
        return true;
    }
    let list = match (lower, upper) {
        (Some(lower), Some(upper)) if lower != upper => format!("{lower},{upper}"),
        (lower, upper) => lower.or(upper).unwrap_or_default(),
    };
    let Ok(url) = reqwest::Url::parse(url) else { return false };
    let Some(host) = url.host_str().map(str::to_lowercase) else { return false };
    let secure = matches!(url.scheme(), "https" | "wss");
    let port = url.port().map_or(if secure { "443" } else { "80" }.to_string(), |port| port.to_string());
    let with_port = format!("{host}:{port}");
    list.to_lowercase().split([',', ' ', '\t', '\n', '\r']).filter(|entry| !entry.is_empty()).any(|entry| {
        if entry.contains(':') {
            with_port == entry
        } else if let Some(domain) = entry.strip_prefix('.') {
            host == domain || host.ends_with(entry)
        } else {
            host == entry
        }
    })
}

pub(crate) fn parse_pasted_code(text: &str) -> std::result::Result<(String, String), &'static str> {
    use regex::Regex;
    use std::sync::LazyLock;
    static LOCAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)https?://(localhost|127\.0\.0\.1|\[::1\])[:/]").unwrap());
    static WEB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)https?://|/magic-link#").unwrap());
    static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{4,10}$").unwrap());
    let text = text.trim();
    if LOCAL.is_match(text) {
        return Err("That address only works in a browser on this machine. Open the sign-in address shown above instead, and paste the code its last page shows.");
    }
    if WEB.is_match(text) {
        return Err("That's a web address, not the code. If it's a sign-in link, open it in your browser. If the last page shows a code, paste it here.");
    }
    let digits: String = text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if DIGITS.is_match(&digits) {
        return Err("That looks like a verification code. Enter it in your browser, on the page that asks for it. If a page then shows a longer code, paste it here.");
    }
    let mut parts = text.split('#');
    match (parts.next(), parts.next()) {
        (Some(code), Some(state)) if !code.is_empty() && !state.is_empty() => Ok((code.to_string(), state.to_string())),
        _ => Err("That doesn't look like the full code. Copy all of it, including the # in the middle."),
    }
}

pub async fn refresh_token(
    endpoints: &Endpoints,
    refresh: &str,
    scopes: &[String],
    client_id: Option<&str>,
) -> Result<TokenSet> {
    refresh_token_expiring(endpoints, refresh, scopes, client_id, None).await
}

pub async fn refresh_token_expiring(
    endpoints: &Endpoints,
    refresh: &str,
    scopes: &[String],
    client_id: Option<&str>,
    expires_in: Option<i64>,
) -> Result<TokenSet> {
    let scope = if scopes.is_empty() { claude_ai_scopes() } else { scopes.to_vec() };
    let mut body = json!({
        "grant_type": "refresh_token",
        "refresh_token": refresh,
        "client_id": client_id.unwrap_or(&endpoints.client_id),
        "scope": scope.join(" "),
    });
    if let Some(seconds) = expires_in {
        body["expires_in"] = json!(seconds);
    }
    let response = sign_in_client()?
        .post(&endpoints.token_url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/plain, */*")
        .header("user-agent", AXIOS_USER_AGENT)
        .header("accept-encoding", ACCOUNT_ACCEPT_ENCODING)
        .header("connection", "close")
        .timeout(std::time::Duration::from_secs(30))
        .json(&body)
        .send()
        .await
        .context("Token refresh request failed")?;
    let status = response.status();
    if !status.is_success() {
        let text = response.text().await.unwrap_or_default();
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        return Err(anyhow::Error::new(RefreshRefusal { status: status.as_u16(), body }));
    }
    if status.as_u16() != 200 {
        let text = status.canonical_reason().unwrap_or_default();
        bail!("Token refresh failed: {text}");
    }
    let value: Value = response.json().await.context("Token refresh returned invalid JSON")?;
    parse_tokens(&value, Some(refresh))
}

#[derive(Debug)]
pub(crate) struct RefreshRefusal {
    pub status: u16,
    pub body: Value,
}

impl std::fmt::Display for RefreshRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Request failed with status code {}", self.status)
    }
}

impl std::error::Error for RefreshRefusal {}

const REFRESH_TOKEN_EXPIRED: &str = "Refresh token expired";
const ACCOUNT_ON_HOLD: &str = "account_on_hold";

impl RefreshRefusal {
    fn code(&self) -> Option<&str> {
        match self.body.as_object()?.get("error")? {
            Value::String(code) => Some(code),
            Value::Object(error) => error.get("type").and_then(Value::as_str),
            _ => None,
        }
    }

    pub(crate) fn invalid_grant(&self) -> bool {
        matches!(self.status, 400 | 401) && self.code() == Some("invalid_grant") && on_hold_appeal(&self.body).is_none()
    }

    fn ended_by_time_limit(&self) -> bool {
        self.invalid_grant() && self.body.get("error_description").and_then(Value::as_str) == Some(REFRESH_TOKEN_EXPIRED)
    }

    fn on_hold(&self) -> Option<String> {
        if !matches!(self.status, 400 | 401 | 403) {
            return None;
        }
        on_hold_appeal(&self.body)
    }

    fn invalid_scope(&self) -> bool {
        self.status == 400 && self.code() == Some("invalid_scope")
    }
}

fn on_hold_appeal(body: &Value) -> Option<String> {
    if config::growthbook_feature("tengu_lively_beaver") != Some(Value::Bool(true)) {
        return None;
    }
    let parsed;
    let body = match body {
        Value::String(text) => {
            if !text.contains(ACCOUNT_ON_HOLD) {
                return None;
            }
            parsed = serde_json::from_str::<Value>(text).ok()?;
            &parsed
        }
        other => other,
    };
    let object = body.as_object()?;
    let uri = object.get("error_uri");
    let refusal = matches!(object.get("error").and_then(Value::as_str), Some("invalid_grant" | "access_denied"))
        && object.get("error_description").and_then(Value::as_str) == Some(ACCOUNT_ON_HOLD)
        && uri.is_none_or(Value::is_string);
    refusal.then(|| on_hold_url(uri.and_then(Value::as_str)))
}

pub struct Profile {
    pub subscription_type: Option<String>,
    pub rate_limit_tier: Option<String>,
    pub raw: Value,
}

pub(crate) fn sign_in_client() -> reqwest::Result<reqwest::Client> {
    crate::onboarding::provider::credential_client(reqwest::Client::builder())
}

pub async fn fetch_profile(endpoints: &Endpoints, access_token: &str) -> Option<Profile> {
    let client = sign_in_client().ok()?;
    let response = client
        .get(format!("{}/api/oauth/profile", endpoints.base_api_url))
        .header("authorization", format!("Bearer {access_token}"))
        .header("user-agent", format!("claude-code/{}", config::VERSION))
        .header("accept-encoding", ACCOUNT_ACCEPT_ENCODING)
        .header("connection", "close")
        .header("accept", "application/json, text/plain, */*")
        .header("content-type", "application/json")
        .header("cache-control", "no-cache")
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let raw: Value = response.json().await.ok()?;
    let organization = raw.get("organization");
    let plan = organization
        .and_then(|o| o.get("organization_type"))
        .and_then(|v| v.as_str());
    Some(Profile {
        subscription_type: plan.and_then(plan_name).map(str::to_string),
        rate_limit_tier: organization
            .and_then(|o| o.get("rate_limit_tier"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        raw,
    })
}

pub async fn organization_uuid() -> Option<String> {
    if let Some(env) = std::env::var("CLAUDE_CODE_ORGANIZATION_UUID").ok().filter(|value| !value.is_empty()) {
        return Some(env);
    }
    let stored_org = config::global_oauth_account()
        .and_then(|account| account.get("organizationUuid")?.as_str().filter(|value| !value.is_empty()).map(str::to_string));
    if stored_org.is_some() {
        return stored_org;
    }
    if std::env::var("CLAUDE_CODE_OAUTH_TOKEN").is_ok_and(|token| !token.trim().is_empty()) {
        return None;
    }
    let stored = load().filter(|stored| stored.scopes.iter().any(|scope| scope == "user:profile"))?;
    let profile = fetch_profile(&endpoints().ok()?, &stored.access_token).await?;
    profile.raw.pointer("/organization/uuid")?.as_str().filter(|value| !value.is_empty()).map(str::to_string)
}

pub fn account_now() -> Option<String> {
    let account = config::global_oauth_account()?;
    let uuid = account.get("accountUuid").and_then(Value::as_str).filter(|id| !id.is_empty())?;
    let org = account.get("organizationUuid").and_then(Value::as_str).unwrap_or_default();
    Some(format!("{uuid}/{org}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginSince {
    Same,
    Missing,
    Other,
}

pub fn login_since(armed_for: Option<&str>) -> LoginSince {
    let on = crate::config::growthbook_feature("tengu_encapsulated_crab")
        .and_then(|value| value.get("safe").and_then(Value::as_bool).or_else(|| value.as_bool()))
        .unwrap_or(true);
    if !on {
        return LoginSince::Same;
    }
    let now = account_now();
    let org_missing = armed_for.is_some_and(|armed| !armed.ends_with('/')) && now.as_deref().is_some_and(|now| now.ends_with('/'));
    if !crate::tools::remote_trigger::claude_ai_subscriber() || armed_for.is_some() && now.is_none() || org_missing {
        return LoginSince::Missing;
    }
    match (now.as_deref(), armed_for) {
        (Some(now), Some(armed)) if now != armed => LoginSince::Other,
        _ => LoginSince::Same,
    }
}

pub fn noted_login() -> Option<String> {
    crate::tools::remote_trigger::claude_ai_subscriber().then(account_now).flatten()
}

pub async fn populate_account_info() {
    static ONCE: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    ONCE.get_or_init(populate_account_record).await;
}

async fn populate_account_record() {
    if let Some(seed) = env_account(|name| std::env::var(name).ok()) {
        if config::global_oauth_account().is_none() {
            let _ = config::transact_global(|root| {
                seed_account(root, seed);
                Ok(())
            });
        }
    }
    let api_key = |name: &str| std::env::var(name).is_ok_and(|value| !value.trim().is_empty());
    if api_key("ANTHROPIC_API_KEY") || api_key("ANTHROPIC_AUTH_TOKEN") || api_key("CLAUDE_CODE_OAUTH_TOKEN") {
        return;
    }
    let Some(stored) = load() else { return };
    if !stored.scopes.iter().any(|scope| scope == "user:profile") {
        return;
    }
    let account = config::global_oauth_account();
    if let Some(account) = &account {
        let complete = ["billingType", "accountCreatedAt", "subscriptionCreatedAt", "ccOnboardingFlags"]
            .iter()
            .all(|key| account.get(*key).is_some());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as i64);
        let fresh = account
            .get("profileFetchedAt")
            .and_then(Value::as_i64)
            .is_some_and(|at| now - at < 86_400_000);
        if complete && fresh {
            return;
        }
    }
    let Ok(endpoints) = endpoints() else { return };
    let Some(profile) = fetch_profile(&endpoints, &stored.access_token).await else { return };
    let (Some(person), Some(organization)) = (profile.raw.get("account"), profile.raw.get("organization")) else {
        return;
    };
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_string);
    let fetched_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64);
    // Absent profile fields drop the key, as spreading `undefined` does.
    let fields: Vec<(&str, Option<Value>)> = vec![
        ("accountUuid", text(person.get("uuid")).map(Value::String)),
        ("emailAddress", text(person.get("email")).map(Value::String)),
        ("organizationUuid", text(organization.get("uuid")).map(Value::String)),
        (
            "hasExtraUsageEnabled",
            Some(organization.get("has_extra_usage_enabled").filter(|v| !v.is_null()).cloned().unwrap_or(json!(false))),
        ),
        ("billingType", organization.get("billing_type").filter(|v| !v.is_null()).cloned()),
        ("accountCreatedAt", person.get("created_at").filter(|v| !v.is_null()).cloned()),
        ("subscriptionCreatedAt", organization.get("subscription_created_at").filter(|v| !v.is_null()).cloned()),
        (
            "ccOnboardingFlags",
            Some(organization.get("cc_onboarding_flags").filter(|v| !v.is_null()).cloned().unwrap_or(json!({}))),
        ),
        ("claudeCodeTrialEndsAt", Some(organization.get("claude_code_trial_ends_at").cloned().unwrap_or(Value::Null))),
        (
            "claudeCodeTrialDurationDays",
            Some(organization.get("claude_code_trial_duration_days").cloned().unwrap_or(Value::Null)),
        ),
        ("seatTier", Some(organization.get("seat_tier").cloned().unwrap_or(Value::Null))),
        ("planDisplayName", text(organization.get("plan_display_name")).map(Value::String)),
        ("displayName", text(person.get("display_name")).filter(|v| !v.is_empty()).map(Value::String)),
        ("fullName", text(person.get("full_name")).filter(|v| !v.is_empty()).map(Value::String)),
        ("profileFetchedAt", Some(json!(fetched_at))),
    ];
    let _ = config::transact_global(|root| {
        let Some(object) = root.as_object_mut() else { return Ok(()) };
        let mut record = object
            .get("oauthAccount")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (key, value) in fields {
            match value {
                Some(value) => {
                    record.insert(key.to_string(), value);
                }
                None if !matches!(key, "displayName" | "fullName") => {
                    record.remove(key);
                }
                None => {}
            }
        }
        object.insert("oauthAccount".into(), Value::Object(record));
        Ok(())
    });
}

fn env_account(env: impl Fn(&str) -> Option<String>) -> Option<Value> {
    let read = |name: &str| env(name).filter(|value| !value.is_empty());
    Some(json!({
        "accountUuid": read("CLAUDE_CODE_ACCOUNT_UUID")?,
        "emailAddress": read("CLAUDE_CODE_USER_EMAIL")?,
        "organizationUuid": read("CLAUDE_CODE_ORGANIZATION_UUID")?,
    }))
}

fn seed_account(root: &mut Value, seed: Value) {
    let Some(object) = root.as_object_mut() else { return };
    if object.get("oauthAccount").is_none_or(Value::is_null) {
        object.insert("oauthAccount".into(), seed);
    }
}

fn plan_name(organization_type: &str) -> Option<&'static str> {
    match organization_type {
        "claude_max" => Some("max"),
        "claude_pro" => Some("pro"),
        "claude_enterprise" => Some("enterprise"),
        "claude_team" => Some("team"),
        _ => None,
    }
}

pub async fn fetch_roles(endpoints: &Endpoints, access_token: &str) -> Option<Value> {
    let response = sign_in_client().ok()?
        .get(&endpoints.roles_url)
        .header("authorization", format!("Bearer {access_token}"))
        .header("user-agent", format!("claude-code/{}", config::VERSION))
        .header("accept-encoding", ACCOUNT_ACCEPT_ENCODING)
        .header("connection", "close")
        .header("accept", "application/json, text/plain, */*")
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.json().await.ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    Acknowledged,
    Retryable,
    NotRetryable,
}

pub async fn revoke(endpoints: &Endpoints, refresh: &str, client_id: Option<&str>) -> RevokeOutcome {
    if refresh.is_empty() {
        return RevokeOutcome::NotRetryable;
    }
    let Ok(client) = sign_in_client() else { return RevokeOutcome::Retryable };
    let answer = client
        .post(format!("{}/revoke", endpoints.token_url))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/plain, */*")
        .header("user-agent", AXIOS_USER_AGENT)
        .header("accept-encoding", ACCOUNT_ACCEPT_ENCODING)
        .header("connection", "close")
        .timeout(std::time::Duration::from_secs(5))
        .json(&json!({
            "token": refresh,
            "token_type_hint": "refresh_token",
            "client_id": client_id.unwrap_or(&endpoints.client_id),
        }))
        .send()
        .await;
    let status = match answer {
        Ok(response) if response.status().is_success() => {
            let stamped = response
                .headers()
                .get("request-id")
                .and_then(|id| id.to_str().ok())
                .is_some_and(crate::api::anthropic_request_id);
            if stamped {
                return RevokeOutcome::Acknowledged;
            }
            crate::skills::debug_log_line("OAuth token revoke answered 2xx without an Anthropic request id; not counted as acknowledged.");
            return RevokeOutcome::NotRetryable;
        }
        Ok(response) => Some(response.status().as_u16()),
        Err(_) => None,
    };
    crate::skills::debug_log_line(&format!(
        "OAuth token revoke failed (status={}); continuing with local logout.",
        status.map_or_else(|| "network".to_string(), |code| code.to_string())
    ));
    if status.is_none_or(|code| code >= 500) { RevokeOutcome::Retryable } else { RevokeOutcome::NotRetryable }
}

pub fn claude_code_settings_url() -> String {
    let origin = std::env::var("CLAUDE_CODE_CUSTOM_OAUTH_URL")
        .ok()
        .map(|custom| custom.trim_end_matches('/').to_string())
        .filter(|base| APPROVED_CUSTOM_ENDPOINTS.contains(&base.as_str()))
        .unwrap_or_else(|| "https://claude.ai".to_string());
    format!("{origin}/settings/claude-code")
}

pub fn revoke_unconfirmed_message() -> String {
    format!(
        "Logged out on this computer, but Anthropic didn't confirm the login was revoked. It may still work until you revoke it at {}",
        claude_code_settings_url()
    )
}

static CREDENTIAL_WRITES: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

fn storage_write_lock() -> Result<lockfile::DirLock> {
    let dir = storage_dir();
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(".storage-write");
    lockfile::lock(&file, &lockfile::Options::storage_write()).map_err(|error| {
        let code = if lockfile::is_locked(&error) { Some("ELOCKED") } else { crate::platform::errno(&error).and_then(errno_name) };
        anyhow::Error::new(StorageLockFailed { lock: dir.join(".storage-write.lock"), code, error })
    })
}

#[derive(Debug)]
pub(crate) struct StorageLockFailed {
    lock: std::path::PathBuf,
    code: Option<&'static str>,
    error: std::io::Error,
}

impl std::fmt::Display for StorageLockFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code == Some("ELOCKED") {
            write!(
                f,
                "{} is blocking the save (ELOCKED). Try again in a minute. If it keeps happening, stop Claude Code everywhere it uses your config directory (other sessions, background agents, editors, the desktop app, and other computers) and delete the lock",
                self.lock.display()
            )
        } else {
            self.error.fmt(f)
        }
    }
}

impl std::error::Error for StorageLockFailed {}

fn errno_name(code: i32) -> Option<&'static str> {
    Some(match code {
        libc::ENOSPC => "ENOSPC",
        #[cfg(unix)]
        libc::EDQUOT => "EDQUOT",
        libc::EACCES => "EACCES",
        libc::EPERM => "EPERM",
        libc::EROFS => "EROFS",
        libc::ENOENT => "ENOENT",
        libc::ENOTDIR => "ENOTDIR",
        libc::EISDIR => "EISDIR",
        libc::ELOOP => "ELOOP",
        libc::ENAMETOOLONG => "ENAMETOOLONG",
        libc::EIO => "EIO",
        libc::EBUSY => "EBUSY",
        libc::ETXTBSY => "ETXTBSY",
        libc::EEXIST => "EEXIST",
        libc::EMFILE => "EMFILE",
        libc::ENFILE => "ENFILE",
        libc::EAGAIN => "EAGAIN",
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SaveFault<'a> {
    pub at: &'static str,
    pub code: &'a str,
}

pub(crate) fn login_not_saved_text(fault: Option<SaveFault>, transient: bool, keychain: bool, config_dir: &str, readable: bool) -> String {
    const UNCONFIRMED: &str = "Couldn't confirm that your login was saved";
    let glt = |body: String, lead: Option<&str>| format!("{}. {body}, then log in again.", lead.unwrap_or("Couldn't save your login"));
    let lead = fault.filter(|fault| fault.at == "file" && !readable).map(|_| UNCONFIRMED);
    let fault = fault.filter(|fault| !fault.code.is_empty() && fault.code.len() <= 64 && fault.code.starts_with(|c: char| c.is_ascii_uppercase()) && fault.code.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'));
    let Some(fault) = fault else {
        return if transient && keychain {
            glt("If your Mac's keychain is locked, unlock it (for example, run `security unlock-keychain`). Make sure Claude Code can write to its config directory (~/.claude by default) and its credential store".into(), Some(UNCONFIRMED))
        } else {
            glt("Make sure Claude Code can write to its config directory (~/.claude by default) and its credential store".into(), lead)
        };
    };
    if config_dir.is_empty() {
        return glt("CLAUDE_CONFIG_DIR is set but empty. Unset it or set it to a folder you can write to".into(), None);
    }
    let code = fault.code;
    if code == "ENOSPC" || code == "EDQUOT" {
        let disk = if code == "EDQUOT" { "Your quota on the disk" } else { "The disk" };
        return glt(format!("{disk} that holds {config_dir} is full ({code}). Free up space"), lead);
    }
    let join = |name: &str| std::path::Path::new(config_dir).join(name).display().to_string();
    if fault.at == "lock" {
        let next = if code == "ELOCKED" {
            "Try again in a minute. If it keeps happening, stop Claude Code everywhere it uses your config directory (other sessions, background agents, editors, the desktop app, and other computers) and delete the lock"
        } else {
            "Delete it"
        };
        return glt(format!("{} is blocking the save ({code}). {next}", join(".storage-write.lock")), None);
    }
    let target = if fault.at == "file" { join(".credentials.json") } else { config_dir.to_string() };
    let remedy = if matches!(code, "ENOENT" | "EACCES" | "EPERM" | "ENOTDIR" | "ELOOP" | "ENAMETOOLONG" | "EROFS" | "EISDIR") {
        format!("Make sure it's a {} you own and can write to, and that nothing else blocks it (a sandbox, security software, another program, a read-only or immutable flag, or its drive)", fault.at)
    } else {
        "Check the drive it's on and that no other program has it open".to_string()
    };
    glt(format!("Claude Code can't write to {target} ({code}). {remedy}"), lead)
}

fn save_folder_named() -> String {
    let steered = std::env::var_os("CLAUDE_SECURESTORAGE_CONFIG_DIR").is_some();
    if !steered && std::env::var_os("CLAUDE_CONFIG_DIR").is_some_and(|dir| dir.is_empty()) {
        return String::new();
    }
    storage_dir().display().to_string()
}

fn save_fault(error: &anyhow::Error) -> (Option<SaveFault<'static>>, bool) {
    if error.downcast_ref::<KeychainLocked>().is_some() || error.downcast_ref::<WriteTransient>().is_some() || error.downcast_ref::<CredentialReadFailed>().is_some() {
        return (None, true);
    }
    if let Some(lock) = error.downcast_ref::<StorageLockFailed>() {
        return (lock.code.map(|code| SaveFault { at: "lock", code }), false);
    }
    let code = error.chain().find_map(|cause| cause.downcast_ref::<std::io::Error>()).and_then(|io| crate::platform::errno(&io)).and_then(errno_name);
    (code.map(|code| SaveFault { at: "file", code }), false)
}

pub(crate) fn save_login(tokens: &TokenSet, profile: Option<&Profile>) -> Result<(), String> {
    if !inference_scope(&tokens.scopes) || tokens.refresh_token.is_empty() || !tokens.expires_known {
        return Ok(());
    }
    let oauth = sign_in_record(tokens, profile);
    let Err(error) = mutate_credentials(|root| {
        root["claudeAiOauth"] = oauth;
        true
    }) else {
        return Ok(());
    };
    keychain::expire_cache();
    let read = read_credentials_strict(Inaccessible::FailureIfTransient);
    if let StrictRead::Present(value) = &read {
        if value.pointer("/claudeAiOauth/accessToken").and_then(Value::as_str) == Some(tokens.access_token.as_str()) {
            return Ok(());
        }
    }
    let (fault, transient) = save_fault(&error);
    Err(login_not_saved_text(fault, transient, cfg!(target_os = "macos"), &save_folder_named(), !matches!(read, StrictRead::Failed)))
}

pub(crate) fn with_storage_lock<T>(body: impl FnOnce() -> T) -> Result<T> {
    let _guard = CREDENTIAL_WRITES.lock();
    let _storage = storage_write_lock()?;
    Ok(body())
}

pub(crate) fn read_credentials() -> Value {
    keychain::read()
}

pub(crate) fn read_credentials_strict(mode: Inaccessible) -> StrictRead {
    keychain::read_strict(mode)
}

fn update_credentials(value: &Value) -> Result<()> {
    match keychain::update(value) {
        Ok(warning) => {
            if let Some(warning) = warning {
                crate::skills::debug_log_at("WARN", warning);
            }
            Ok(())
        }
        Err(WriteFailure::Transient { keychain_locked: true }) => Err(anyhow::Error::new(KeychainLocked)),
        Err(WriteFailure::Transient { keychain_locked: false }) => Err(anyhow::Error::new(WriteTransient)),
        Err(WriteFailure::Failed(error)) => Err(error),
    }
}

#[derive(Debug)]
pub(crate) struct CredentialReadFailed;

impl std::fmt::Display for CredentialReadFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The credential store could not be read; nothing was written")
    }
}

impl std::error::Error for CredentialReadFailed {}

#[derive(Debug)]
pub(crate) struct KeychainLocked;

impl std::fmt::Display for KeychainLocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The keychain is locked; the credentials were not saved")
    }
}

impl std::error::Error for KeychainLocked {}

#[derive(Debug)]
pub(crate) struct WriteTransient;

impl std::fmt::Display for WriteTransient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The keychain did not take the credentials in time; they were not saved")
    }
}

impl std::error::Error for WriteTransient {}

pub(crate) fn mutate_credentials(edit: impl FnOnce(&mut Value) -> bool) -> Result<bool> {
    with_storage_lock(|| mutate_locked(&mut crate::util::once_mut(edit)))?
}

fn mutate_locked(edit: &mut dyn FnMut(&mut Value) -> bool) -> Result<bool> {
    keychain::expire_cache();
    let mut root = match read_credentials_strict(Inaccessible::FailureIfTransient) {
        StrictRead::Failed => return Err(anyhow::Error::new(CredentialReadFailed)),
        StrictRead::Present(value) if value.is_object() => value,
        _ => json!({}),
    };
    if !edit(&mut root) {
        return Ok(false);
    }
    update_credentials(&root)?;
    Ok(true)
}

fn skipped_read(result: Result<bool>) -> Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(error) if error.downcast_ref::<CredentialReadFailed>().is_some() => Ok(()),
        Err(error) => Err(error),
    }
}

fn sign_in_record(tokens: &TokenSet, profile: Option<&Profile>) -> Value {
    let now = chrono::Utc::now().timestamp_millis();
    let refresh_ttl = tokens.refresh_token_expires_in.unwrap_or(30 * 24 * 3600);
    let mut oauth = json!({
        "accessToken": tokens.access_token,
        "refreshToken": tokens.refresh_token,
        "expiresAt": now + tokens.expires_in * 1000,
        "refreshTokenExpiresAt": now + refresh_ttl * 1000,
        "scopes": tokens.scopes,
    });
    if let Some(profile) = profile {
        oauth["subscriptionType"] = json!(profile.subscription_type);
        if profile.subscription_type.is_some() {
            oauth["subscriptionTypeSource"] = json!("profile");
        }
        oauth["rateLimitTier"] = json!(profile.rate_limit_tier);
    } else {
        oauth["subscriptionType"] = Value::Null;
    }
    if let Ok(custom) = std::env::var("CLAUDE_CODE_CUSTOM_OAUTH_URL") {
        oauth["apiOrigin"] = json!(custom.trim_end_matches('/'));
    }
    let identity = Identity::of_sign_in(tokens, profile);
    if let Some(account) = identity.account_uuid {
        oauth["accountUuid"] = json!(account);
    }
    if let Some(organization) = identity.organization_uuid {
        oauth["organizationUuid"] = json!(organization);
    }
    oauth
}

pub fn store_tokens(tokens: &TokenSet, profile: Option<&Profile>) -> Result<()> {
    let oauth = sign_in_record(tokens, profile);
    skipped_read(mutate_credentials(|root| {
        root["claudeAiOauth"] = oauth;
        true
    }))
}

pub(crate) fn storage_backend() -> &'static str {
    crate::keychain::backend_name()
}

pub(crate) fn inference_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == "user:inference")
}

pub(crate) fn save_sign_in_tokens(tokens: &TokenSet, profile: Option<&Profile>) -> Result<(), bool> {
    if !inference_scope(&tokens.scopes) || tokens.refresh_token.is_empty() || !tokens.expires_known {
        return Ok(());
    }
    let oauth = sign_in_record(tokens, profile);
    mutate_credentials(|root| {
        root["claudeAiOauth"] = oauth;
        true
    })
    .map(|_| ())
    .map_err(|error| error.downcast_ref::<CredentialReadFailed>().is_some() || error.downcast_ref::<KeychainLocked>().is_some())
}

pub(crate) const ENDED_LOGIN_KEPT: &str = "Couldn't remove your expired login, so this sign-in didn't go through. Try again. If that fails, make sure your disk has space, your config files (~/.claude and ~/.claude.json by default) are writable and, on a Mac, your keychain is unlocked. Then restart Claude Code and sign in again.";

pub(crate) const DEPARTING_LOGIN_NOTICE: &str = "Sign in again to take your previous account or API key off the config file.";

const DEPARTING_ACCOUNT_FIELDS: [&str; 28] = [
    "oauthAccount",
    "connectorFileSendsAllowedV1",
    "managedSettingsNoticeSeenOrg",
    "trainingConsentSettledAt",
    "firstWeek",
    "additionalModelOptionsCache",
    "additionalModelOptionsAnsweredAt",
    "additionalModelCostsCache",
    "modelAccessCache",
    "orgModelDefaultCache",
    "codeReviewOffer",
    "codeReviewOffOrgUuid",
    "cachedArtifactRoster",
    "artifactRosterDenied",
    "lastSeenOrgDefaultUpdatedAt",
    "leadRecipePointerCache",
    "clientDataCache",
    "clientDataCacheSlots",
    "autoCompactWindowsCache",
    "cachedUsageUtilization",
    "metricsStatusCache",
    "metricsStatusCacheByPrincipal",
    "githubWebConnectionStatusCache",
    "unusedLimitResetStatusCache",
    "apiCreditLinkStatusCache",
    "promoCreditCheck",
    "stopHoldSecondsByAccount",
    "startupPrefetchedAt",
];

fn clear_departing_account(root: &mut Value, incoming: &Identity) {
    let Some(object) = root.as_object_mut() else { return };
    let same_account = object.get("oauthAccount").is_some_and(|account| Identity::of_account(account).same(incoming));
    let kept: Vec<(&str, Value)> = if same_account {
        ["firstWeek", "codeReviewOffer"].into_iter().filter_map(|key| Some((key, object.get(key)?.clone()))).collect()
    } else {
        Vec::new()
    };
    for key in DEPARTING_ACCOUNT_FIELDS {
        object.remove(key);
    }
    if let Some(replaced) = object.get_mut("replacedEndedLogin").and_then(Value::as_object_mut) {
        replaced.retain(|key, _| key == "loginEnd");
    }
    for (key, value) in kept {
        object.insert(key.to_string(), value);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Identity {
    account_uuid: Option<String>,
    organization_uuid: Option<String>,
}

impl Identity {
    pub(crate) fn of_sign_in(tokens: &TokenSet, profile: Option<&Profile>) -> Identity {
        let text = |value: Option<&Value>, key: &str| value.and_then(|value| value.get(key)).and_then(Value::as_str).map(str::to_string);
        let raw = profile.map(|profile| &profile.raw);
        Identity {
            account_uuid: text(raw.and_then(|raw| raw.get("account")), "uuid").or_else(|| text(tokens.account.as_ref(), "uuid")),
            organization_uuid: text(raw.and_then(|raw| raw.get("organization")), "uuid")
                .or_else(|| text(tokens.organization.as_ref(), "uuid")),
        }
    }

    fn of_account(account: &Value) -> Identity {
        let text = |key: &str| account.get(key).and_then(Value::as_str).map(str::to_string);
        Identity { account_uuid: text("accountUuid"), organization_uuid: text("organizationUuid") }
    }

    fn same(&self, other: &Identity) -> bool {
        let org = |identity: &Identity| identity.organization_uuid.clone().filter(|uuid| !uuid.is_empty());
        self.account_uuid.as_deref().is_some_and(|uuid| !uuid.is_empty())
            && self.account_uuid == other.account_uuid
            && org(self) == org(other)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DepartingLogin {
    pub(crate) may_remain: bool,
}

fn departing_login_on_file(path: &std::path::Path) -> bool {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    match serde_json::from_str::<Value>(&text) {
        Ok(Value::Object(object)) => object.contains_key("primaryApiKey") || object.contains_key("oauthAccount"),
        _ => true,
    }
}

pub(crate) async fn clear_for_sign_in(endpoints: &Endpoints, tokens: &TokenSet, profile: Option<&Profile>) -> Result<DepartingLogin, &'static str> {
    let keep_stored_login = inference_scope(&tokens.scopes) && !tokens.refresh_token.is_empty() && tokens.expires_known;
    if !keep_stored_login && refresh_token_blank() {
        let removed = mutate_credentials(|root| {
            blank_refresh(root) && root.as_object_mut().is_some_and(|object| object.remove("claudeAiOauth").is_some())
        });
        if removed.is_err() || refresh_token_blank() {
            return Err(ENDED_LOGIN_KEPT);
        }
    }
    let incoming = Identity::of_sign_in(tokens, profile);
    delete_keychain_api_key();
    let _ = remove_console_profile();
    let design = read_credentials().get("designOauth").cloned();
    if let Some(refresh) = design.as_ref().and_then(|oauth| oauth.get("refreshToken")).and_then(Value::as_str) {
        let client = design.as_ref().and_then(|oauth| oauth.get("clientId")).and_then(Value::as_str);
        revoke(endpoints, refresh, client).await;
    }
    let keep_login = keep_stored_login
        && config::global_oauth_account().is_none_or(|account| Identity::of_account(&account).same(&incoming));
    if keep_stored_login && !keep_login {
        crate::skills::debug_log_line("[performLogout] re-login: the account entry no longer names the account the sign-in judged it by; removing the stored login");
    }
    let _ = mutate_credentials(|root| {
        relogin_prune(root, keep_login);
        true
    });
    let write = || {
        config::transact_global(|root| {
            if let Some(object) = root.as_object_mut() {
                object.remove("primaryApiKey");
            }
            clear_departing_account(root, &incoming);
            Ok(())
        })
    };
    let written = write().is_ok() || !departing_login_on_file(&config::global_config_path()) || write().is_ok();
    let may_remain = !written && departing_login_on_file(&config::global_config_path());
    if may_remain {
        crate::skills::debug_log_at("ERROR", "A sign-in could not take the last account or API key off the config file.");
    }
    Ok(DepartingLogin { may_remain })
}

fn relogin_prune(root: &mut Value, keep_login: bool) {
    let Some(object) = root.as_object_mut() else { return };
    for key in [
        "claudeAiOauth",
        "organizationUuid",
        "trustedDeviceToken",
        "trustedDeviceEnrolledAfterRefusalAtMs",
        "trustedDeviceByAccount",
        "enterpriseGateway",
        "designOauth",
        "chatHistoryOauth",
        "cloudSessionsOauth",
        "cloudSessionsSignInEnded",
        "hybridOauth",
        "removedHybridSignIn",
        "hybridGatewayAuth",
        "hybridGatewayIdp",
    ] {
        if key == "claudeAiOauth" && keep_login {
            continue;
        }
        object.remove(key);
    }
}

fn api_key_format_ok(key: &str) -> bool {
    !key.is_empty() && key.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

fn delete_keychain_api_key() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let _ = keychain::security(&["delete-generic-password", "-a", &keychain::account(), "-s", &keychain::service_for("")], None);
}

pub(crate) fn store_api_key(key: &str) -> Result<()> {
    if std::env::var_os("CLAUDE_CODE_CUSTOM_OAUTH_URL").is_some() {
        bail!("Cannot save a Console API key for a custom OAuth origin");
    }
    if !api_key_format_ok(key) {
        bail!("Invalid API key format. API key must contain only alphanumeric characters, dashes, and underscores.");
    }
    delete_keychain_api_key();
    let keychain = cfg!(target_os = "macos");
    if keychain {
        let hex: String = key.bytes().map(|b| format!("{b:02x}")).collect();
        let script = format!("add-generic-password -U -a \"{}\" -s \"{}\" -X \"{hex}\"\n", keychain::account(), keychain::service_for(""));
        let run = keychain::security(&["-i"], Some(&script));
        if run.exit != Some(0) {
            let text = if run.stderr.is_empty() { run.stdout.as_str() } else { run.stderr.as_str() };
            let lines: Vec<&str> = text.trim().split('\n').map(str::trim).collect();
            let detail = lines.join("; ");
            let detail = if detail.is_empty() { String::new() } else { format!(" ({detail})") };
            bail!("Failed to save API key to macOS Keychain{detail}. Run `claude doctor` to diagnose keychain access.");
        }
    }
    let fingerprint = config::key_fingerprint(key.trim());
    config::transact_global(|root| {
        let Some(object) = root.as_object_mut() else { return Ok(()) };
        let list = |name: &str| -> Vec<Value> {
            object
                .get("customApiKeyResponses")
                .and_then(|responses| responses.get(name))
                .and_then(Value::as_array)
                .map(|items| items.iter().filter(|item| item.is_string()).cloned().collect())
                .unwrap_or_default()
        };
        let mut approved = list("approved");
        let rejected = list("rejected");
        if !approved.iter().any(|item| item.as_str() == Some(fingerprint.as_str())) {
            approved.push(Value::String(fingerprint.clone()));
        }
        if !keychain {
            object.insert("primaryApiKey".into(), Value::String(key.to_string()));
        }
        object.insert("customApiKeyResponses".into(), json!({"approved": approved, "rejected": rejected}));
        Ok(())
    })
}

pub(crate) fn remove_api_key() {
    delete_keychain_api_key();
    let _ = config::transact_global(|root| {
        if let Some(object) = root.as_object_mut() {
            object.remove("primaryApiKey");
        }
        Ok(())
    });
}

pub(crate) fn stored_api_key() -> Option<String> {
    // Console keys have no per-origin metadata.
    if std::env::var_os("CLAUDE_CODE_CUSTOM_OAUTH_URL").is_some() {
        return None;
    }
    if std::env::var_os("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST").is_some_and(|value| !value.is_empty()) || organization_login_ended() || keychain::read_unavailable() {
        return None;
    }
    if cfg!(target_os = "macos") {
        let found = keychain::read_console_key();
        if found.timed_out {
            return None;
        }
        if found.exit == Some(0) {
            let key = found.stdout.trim().to_string();
            if !key.is_empty() {
                return Some(key);
            }
        }
    }
    config::read_global_root()
        .get("primaryApiKey")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .map(str::to_string)
}

const KEY_MINT_NO_REASON: &str = "The server did not create an API key and gave no readable reason. If this keeps happening, contact support.";
const API_MESSAGE_LIMIT: usize = 1000 - "API Error: ".len();

fn api_message_line(message: &str) -> Option<String> {
    let separator = |ch: char| ch.is_control() || ch == ' ' || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}');
    let mut line = String::with_capacity(message.len());
    let mut gap = false;
    for ch in message.chars() {
        if separator(ch) {
            gap = true;
            continue;
        }
        if gap && !line.is_empty() {
            line.push(' ');
        }
        gap = false;
        line.push(ch);
    }
    if line.is_empty() {
        return None;
    }
    let length = line.chars().count();
    if length <= API_MESSAGE_LIMIT {
        return Some(line);
    }
    let cut = |text: &str, width: usize| text.chars().take(width).collect::<String>();
    if let Some(start) = line.rfind("https://") {
        let end = line[start..].find(' ').map_or(line.len(), |offset| start + offset);
        let url = &line[start..end];
        if let Some(room) = API_MESSAGE_LIMIT.checked_sub(url.chars().count() + 2) {
            return Some(format!("{}\u{2026} {url}", cut(&line[..start], room).trim_end()));
        }
    }
    Some(format!("{}\u{2026}", cut(&line, API_MESSAGE_LIMIT - 1)))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyMintFailure {
    Verbatim(String),
    Other(String),
}

pub(crate) async fn create_api_key(endpoints: &Endpoints, access_token: &str) -> Result<Option<String>, KeyMintFailure> {
    let unanswered = |error: anyhow::Error| KeyMintFailure::Other(sign_in_request_message(&error).unwrap_or_else(|| error.to_string()));
    let response = sign_in_client().map_err(|error| unanswered(error.into()))?
        .post(&endpoints.api_key_url)
        .header("authorization", format!("Bearer {access_token}"))
        .header("user-agent", format!("claude-code/{}", config::VERSION))
        .header("accept", "application/json, text/plain, */*")
        .header("accept-encoding", ACCOUNT_ACCEPT_ENCODING)
        .header("connection", "close")
        .timeout(SIGN_IN_REQUEST_TIMEOUT)
        .send()
        .await
        .map_err(|error| unanswered(anyhow::Error::new(UnansweredRequest::new(&error, &endpoints.api_key_url, SIGN_IN_REQUEST_TIMEOUT))))?;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        let Some(key) = body.get("raw_key").and_then(Value::as_str).filter(|key| !key.is_empty()) else {
            return Ok(None);
        };
        store_api_key(key).map_err(|error| KeyMintFailure::Other(error.to_string()))?;
        return Ok(Some(key.to_string()));
    }
    match key_mint_failure(status, &body) {
        KeyMintFailure::Other(_) => Err(unanswered(anyhow::Error::new(RefreshRefusal { status, body }))),
        failure => Err(failure),
    }
}

fn key_mint_failure(status: u16, body: &Value) -> KeyMintFailure {
    let error = body.get("error");
    let raw_message = error.and_then(|error| error.get("message")).and_then(Value::as_str);
    let message = raw_message.filter(|message| !message.is_empty());
    if status == 403
        && error.and_then(|error| error.get("type")).and_then(Value::as_str) == Some("permission_error")
        && error.and_then(|error| error.pointer("/details/error_code")).and_then(Value::as_str) == Some("verification_required")
    {
        if let Some(line) = message.and_then(api_message_line) {
            return KeyMintFailure::Verbatim(line);
        }
    }
    let user_facing = error.and_then(|error| error.pointer("/details/error_visibility")).and_then(Value::as_str) == Some("user_facing");
    if let (Some(message), true, true) = (raw_message, user_facing, (400..500).contains(&status)) {
        return KeyMintFailure::Verbatim(api_message_line(message).unwrap_or_else(|| KEY_MINT_NO_REASON.to_string()));
    }
    KeyMintFailure::Other(format!("Request failed with status code {status}"))
}

const ON_HOLD_FALLBACK_URL: &str = "https://claude.ai/restricted";

pub(crate) fn on_hold_url(uri: Option<&str>) -> String {
    let checked = || -> Option<String> {
        let uri = uri.filter(|uri| uri.len() <= 2048)?;
        let url = reqwest::Url::parse(uri).ok()?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() || url.port().is_some() || url.fragment().is_some() {
            return None;
        }
        let host = url.host_str()?;
        let allowed = host == "claude.ai" || host.ends_with(".claude.ai") || host == "anthropic.com" || host.ends_with(".anthropic.com");
        let href = url.as_str();
        let rest = href.strip_prefix("https://")?;
        let slash = rest.find('/')?;
        let host_ok = slash > 0 && rest[..slash].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        let (path, query) = match rest[slash..].split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (&rest[slash..], None),
        };
        let path_ok = path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._~%-".contains(&b));
        let query_ok = query.is_none_or(|query| query.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~%=&-".contains(&b)));
        let tail_ok = !href.ends_with('.') && !href.ends_with('?');
        (allowed && href.len() <= 2048 && host_ok && path_ok && query_ok && tail_ok).then(|| href.to_string())
    };
    checked().unwrap_or_else(|| ON_HOLD_FALLBACK_URL.to_string())
}

pub(crate) fn on_hold_message(url: &str) -> String {
    format!("Your account is on hold and can't sign in to Claude Code. View details or appeal: {url}")
}

pub(crate) const CONSOLE_PROFILE_CLIENT: &str = "41077d10-94b8-4194-be48-d251e9eb21b4";
pub(crate) const CONSOLE_PROFILE_SCOPES: [&str; 2] = ["user:profile", "user:inference"];
const PROFILE_CREATOR: &str = "claude-code";

pub(crate) struct ProfileRefusal {
    pub message: String,
    class: &'static str,
}

impl ProfileRefusal {
    fn new(message: impl Into<String>, class: &'static str) -> ProfileRefusal {
        ProfileRefusal { message: message.into(), class }
    }

    pub(crate) fn fallback_cause(&self) -> Option<&'static str> {
        match self.class {
            "no_config_dir" => Some("no Anthropic config directory was found"),
            "invalid_profile_name" => Some("the configured profile name isn't valid"),
            "foreign_profile" => Some("the profile on this machine belongs to another tool"),
            "custom_credentials_path" => Some("the existing profile keeps its sign-in somewhere custom"),
            "api_key_env_nondispatching" => Some("ANTHROPIC_API_KEY is set in this environment"),
            _ => None,
        }
    }
}

pub(crate) struct ProfileTarget {
    profile: String,
    config_dir: std::path::PathBuf,
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

pub(crate) fn anthropic_config_dir() -> Option<std::path::PathBuf> {
    let trimmed = |name: &str| std::env::var(name).ok().map(|value| value.trim().to_string()).filter(|value| !value.is_empty());
    if let Some(dir) = trimmed("ANTHROPIC_CONFIG_DIR") {
        return Some(dir.into());
    }
    if let Some(dir) = trimmed("XDG_CONFIG_HOME") {
        return Some(std::path::Path::new(&dir).join("anthropic"));
    }
    trimmed("HOME").map(|home| std::path::Path::new(&home).join(".config").join("anthropic"))
}

fn profile_name_ok(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub(crate) fn active_profile(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join("active_config"))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "default".into())
}

fn read_profile_config(path: &std::path::Path) -> Option<Value> {
    let unreadable = || json!({"authentication": {"type": "unreadable"}});
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(unreadable()),
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else { return Some(unreadable()) };
    let string_or_absent = |value: Option<&Value>| value.is_none_or(Value::is_string);
    let authentication = value.get("authentication");
    let valid = value.is_object()
        && string_or_absent(value.get("created_by"))
        && string_or_absent(value.get("base_url"))
        && authentication.is_some_and(|auth| {
            auth.get("type").is_some_and(Value::is_string)
                && string_or_absent(auth.get("client_id"))
                && string_or_absent(auth.get("credentials_path"))
        });
    Some(if valid { value } else { unreadable() })
}

fn third_party_refusal(provider: &str) -> Option<ProfileRefusal> {
    (provider != "firstParty").then(|| {
        ProfileRefusal::new(
            format!("This session uses {}, which does not use Anthropic Console sign-in.", crate::command_availability::provider_label(provider)),
            "third_party_provider",
        )
    })
}

pub(crate) fn console_profile_target(key_approved: bool, api_key_helper: bool) -> Result<ProfileTarget, ProfileRefusal> {
    let explicit = std::env::var("ANTHROPIC_PROFILE").ok();
    if !explicit.as_deref().is_some_and(profile_name_ok) && env_value("ANTHROPIC_FEDERATION_RULE_ID").is_some() && env_value("ANTHROPIC_ORGANIZATION_ID").is_some() {
        return Err(ProfileRefusal::new(
            "Workload identity federation is configured in this environment (ANTHROPIC_FEDERATION_RULE_ID and ANTHROPIC_ORGANIZATION_ID), and it takes precedence over the default profile. Set ANTHROPIC_PROFILE to a profile name to sign in with a profile that outranks it.",
            "wif_env_quad",
        ));
    }
    if let Some(refusal) = third_party_refusal(crate::tips::provider()) {
        return Err(refusal);
    }
    let env_key = env_value("ANTHROPIC_API_KEY");
    if env_key.is_some() && key_approved {
        return Err(ProfileRefusal::new(
            "ANTHROPIC_API_KEY is set in this environment and takes precedence over a profile, so a profile sign-in would not be used. Unset it to sign in this way.",
            "api_key_env",
        ));
    }
    let shadowed = ["ANTHROPIC_UNIX_SOCKET", "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"]
        .iter()
        .any(|name| env_value(name).is_some());
    if shadowed || api_key_helper {
        return Err(ProfileRefusal::new(
            "Something in this environment \u{2014} an API key helper, an injected token, or a third-party provider setting \u{2014} takes precedence over a profile sign-in, so it would not be used here.",
            "env_credential_shadow",
        ));
    }
    let Some(config_dir) = anthropic_config_dir() else {
        return Err(ProfileRefusal::new("Cannot locate the Anthropic config directory. Set ANTHROPIC_CONFIG_DIR (or HOME) and try again.", "no_config_dir"));
    };
    let profile = explicit.filter(|name| !name.is_empty()).unwrap_or_else(|| active_profile(&config_dir));
    if !profile_name_ok(&profile) {
        return Err(ProfileRefusal::new(
            format!("ANTHROPIC_PROFILE \"{profile}\" is not a valid profile name (letters, digits, '_', '.', '-')"),
            "invalid_profile_name",
        ));
    }
    if let Some(existing) = read_profile_config(&config_dir.join("configs").join(format!("{profile}.json"))) {
        let text = |pointer: &str| existing.pointer(pointer).and_then(Value::as_str);
        if text("/base_url").is_some_and(|url| !url.is_empty() && reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_string)).as_deref() != Some("api.anthropic.com")) {
            return Err(ProfileRefusal::new(
                "This profile is bound to a different Anthropic deployment, so Claude Code will not replace it here. Sign out of it with the tool that created it, then try again.",
                "other_deployment_profile",
            ));
        }
        match text("/authentication/type") {
            Some("oidc_federation") => {
                return Err(ProfileRefusal::new(
                    "This machine is set up for workload identity federation, which signs in on its own. If you need a different sign-in, ask whoever configured it.",
                    "federation_profile",
                ))
            }
            Some("user_oauth") => {}
            _ => {
                return Err(ProfileRefusal::new(
                    "Claude Code cannot read the existing sign-in on this machine, so it will not overwrite it. Check the permissions on your Anthropic config directory, then try again.",
                    "unreadable_profile",
                ))
            }
        }
        if text("/authentication/client_id") != Some(CONSOLE_PROFILE_CLIENT) {
            return Err(ProfileRefusal::new(
                "This machine already has a sign-in from another tool that Claude Code cannot replace. Sign out with that tool, then try again.",
                "foreign_profile",
            ));
        }
        if text("/authentication/credentials_path").is_some_and(|path| !path.is_empty()) {
            return Err(ProfileRefusal::new(
                "This profile keeps its sign-in somewhere custom, so Claude Code cannot replace it. Sign out of it with the tool that created it, then try again.",
                "custom_credentials_path",
            ));
        }
    }
    if env_key.is_some() {
        return Err(ProfileRefusal::new(
            "ANTHROPIC_API_KEY is set in this environment. Unset it to sign in without an API key.",
            "api_key_env_nondispatching",
        ));
    }
    Ok(ProfileTarget { profile, config_dir })
}

fn create_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use crate::platform::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

pub(crate) fn write_private_json(path: &std::path::Path, value: &Value) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let temp = std::path::PathBuf::from(format!("{}.{}.{}.tmp", path.display(), std::process::id(), &uuid::Uuid::new_v4().simple().to_string()[..10]));
    let written = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use crate::platform::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(serde_json::to_string_pretty(value)?.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

pub(crate) struct ProfileSignIn<'a> {
    pub access_token: &'a str,
    pub refresh_token: &'a str,
    pub expires_at_ms: i64,
    pub scopes: &'a [String],
    pub organization_uuid: Option<String>,
    pub organization_name: Option<String>,
    pub account_email: Option<String>,
    pub workspace_id: Option<String>,
    pub workspace_name: Option<String>,
}

pub(crate) fn write_console_profile(sign_in: &ProfileSignIn, key_approved: bool, api_key_helper: bool) -> Result<()> {
    let target = console_profile_target(key_approved, api_key_helper).map_err(|refusal| anyhow!(refusal.message))?;
    let ProfileTarget { profile, config_dir } = target;
    create_private_dir(&config_dir.join("credentials"))?;
    create_private_dir(&config_dir.join("configs"))?;
    let mut config = serde_json::Map::new();
    config.insert("version".into(), json!("1.0"));
    if let Some(org) = &sign_in.organization_uuid {
        config.insert("organization_id".into(), json!(org));
    }
    if let Some(workspace) = &sign_in.workspace_id {
        config.insert("workspace_id".into(), json!(workspace));
    }
    config.insert("authentication".into(), json!({"type": "user_oauth", "client_id": CONSOLE_PROFILE_CLIENT}));
    config.insert("created_by".into(), json!(PROFILE_CREATOR));
    write_private_json(&config_dir.join("configs").join(format!("{profile}.json")), &Value::Object(config))?;
    let mut credentials = serde_json::Map::new();
    credentials.insert("version".into(), json!("1.0"));
    credentials.insert("type".into(), json!("oauth_token"));
    credentials.insert("access_token".into(), json!(sign_in.access_token));
    credentials.insert("refresh_token".into(), json!(sign_in.refresh_token));
    credentials.insert("expires_at".into(), json!(sign_in.expires_at_ms.div_euclid(1000)));
    credentials.insert("scope".into(), json!(sign_in.scopes.join(" ")));
    for (key, value) in [
        ("organization_uuid", &sign_in.organization_uuid),
        ("organization_name", &sign_in.organization_name),
        ("account_email", &sign_in.account_email),
        ("workspace_id", &sign_in.workspace_id),
        ("workspace_name", &sign_in.workspace_name),
    ] {
        if let Some(value) = value {
            credentials.insert(key.into(), json!(value));
        }
    }
    credentials.insert("created_by".into(), json!(PROFILE_CREATOR));
    write_private_json(&config_dir.join("credentials").join(format!("{profile}.json")), &Value::Object(credentials))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        options.mode(0o644);
    }
    match options.open(config_dir.join("active_config")) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(format!("{profile}\n").as_bytes())?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn own_profile_credentials() -> Option<(std::path::PathBuf, Option<String>)> {
    let dir = anthropic_config_dir()?;
    let profile = std::env::var("ANTHROPIC_PROFILE").ok().filter(|name| !name.is_empty()).unwrap_or_else(|| active_profile(&dir));
    if !profile_name_ok(&profile) {
        return None;
    }
    let config = read_profile_config(&dir.join("configs").join(format!("{profile}.json")))?;
    let ours = config.get("created_by").and_then(Value::as_str) == Some(PROFILE_CREATOR)
        && config.pointer("/authentication/type").and_then(Value::as_str) == Some("user_oauth")
        && config.pointer("/authentication/client_id").and_then(Value::as_str) == Some(CONSOLE_PROFILE_CLIENT);
    if !ours {
        return None;
    }
    let path = dir.join("credentials").join(format!("{profile}.json"));
    let record: Value = serde_json::from_str(&std::fs::read_to_string(&path).ok()?).ok()?;
    if record.get("created_by").and_then(Value::as_str) != Some(PROFILE_CREATOR) {
        return None;
    }
    let refresh = record.get("refresh_token").and_then(Value::as_str).map(str::to_string);
    Some((path, refresh))
}

pub(crate) fn console_profile_holds(refresh: &str) -> bool {
    own_profile_credentials().is_some_and(|(_, held)| held.as_deref() == Some(refresh))
}

pub(crate) fn remove_console_profile() -> Option<String> {
    let (path, refresh) = own_profile_credentials()?;
    std::fs::remove_file(path).ok()?;
    crate::wif::reset();
    refresh
}

pub(crate) struct ProfileToken {
    pub access_token: String,
    expires_at: Option<i64>,
    refresh_token: Option<String>,
    client_id: Option<String>,
    base_url: Option<String>,
    path: std::path::PathBuf,
}

pub(crate) fn profile_token(api_key_helper: bool) -> Option<ProfileToken> {
    let shadowed = ["ANTHROPIC_UNIX_SOCKET", "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"]
        .iter()
        .any(|name| env_value(name).is_some());
    if shadowed || api_key_helper || !crate::mcp_login::first_party_provider() {
        return None;
    }
    let dir = anthropic_config_dir()?;
    let profile = match std::env::var("ANTHROPIC_PROFILE").ok().filter(|name| !name.trim().is_empty()) {
        Some(name) => name.trim().to_string(),
        None if organization_login_ended() || keychain::read_unavailable() => return None,
        None => active_profile(&dir),
    };
    let config: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("configs").join(format!("{profile}.json"))).ok()?).ok()?;
    if config.pointer("/authentication/type").and_then(Value::as_str) != Some("user_oauth") {
        return None;
    }
    let path = config
        .pointer("/authentication/credentials_path")
        .and_then(Value::as_str)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| dir.join("credentials").join(format!("{profile}.json")));
    let record: Value = serde_json::from_str(std::fs::read_to_string(&path).ok()?.trim()).ok()?;
    let access_token = record.get("access_token").and_then(Value::as_str).filter(|token| !token.is_empty())?.to_string();
    Some(ProfileToken {
        access_token,
        expires_at: record.get("expires_at").and_then(Value::as_i64),
        refresh_token: record.get("refresh_token").and_then(Value::as_str).filter(|token| !token.is_empty()).map(str::to_string),
        client_id: config.pointer("/authentication/client_id").and_then(Value::as_str).map(str::to_string),
        base_url: config.get("base_url").and_then(Value::as_str).map(str::to_string),
        path,
    })
}

impl ProfileToken {
    pub(crate) fn credential_base(&self) -> &str {
        self.base_url.as_deref().map(str::trim).filter(|base| !base.is_empty()).unwrap_or(crate::api::DEFAULT_BASE_URL)
    }

    pub(crate) fn fresh(&self) -> bool {
        self.expires_at.is_none_or(|at| chrono::Utc::now().timestamp() < at - 30)
    }

    pub(crate) async fn refresh(&self) -> Result<String> {
        let (Some(client_id), Some(refresh)) = (self.client_id.as_deref(), self.refresh_token.as_deref()) else {
            bail!("Access token at {} has expired and no refresh is available", self.path.display());
        };
        let base = self.credential_base();
        if !crate::api::credential_origin::valid_base(base) {
            bail!("Invalid OAuth profile endpoint");
        }
        let response = sign_in_client()?
            .post(format!("{}/v1/oauth/token", base.trim_end_matches('/')))
            .header("content-type", "application/json")
            .header("anthropic-beta", OAUTH_BETA)
            .json(&json!({"grant_type": "refresh_token", "refresh_token": refresh, "client_id": client_id}))
            .send()
            .await
            .context("User OAuth refresh failed to reach token endpoint")?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            bail!("User OAuth refresh failed (HTTP {})", status.as_u16());
        }
        let access = body.get("access_token").and_then(Value::as_str).context("User OAuth refresh response missing access_token")?.to_string();
        let expires_in = body.get("expires_in").and_then(Value::as_i64).context("User OAuth refresh response missing or invalid expires_in")?;
        let mut record: Value = serde_json::from_str(std::fs::read_to_string(&self.path)?.trim())?;
        record["version"] = json!("1.0");
        record["type"] = json!("oauth_token");
        record["access_token"] = json!(access);
        record["expires_at"] = json!(chrono::Utc::now().timestamp() + expires_in);
        record["refresh_token"] = json!(body.get("refresh_token").and_then(Value::as_str).filter(|token| !token.is_empty()).unwrap_or(refresh));
        write_private_json(&self.path, &record)?;
        Ok(access)
    }
}

fn valid_expiry(at: i64, now: i64) -> bool {
    at >= 1_735_689_600_000 && at <= now + 315_360_000_000
}

fn refreshed_record(existing: &Value, tokens: &TokenSet, now: i64) -> Value {
    let stored = |key: &str| existing.get(key).filter(|value| !value.is_null());
    let granted = tokens.refresh_token_expires_in.map(|seconds| now + seconds * 1000).filter(|at| valid_expiry(*at, now));
    let kept_expiry = stored("refreshTokenExpiresAt").and_then(Value::as_i64).filter(|at| valid_expiry(*at, now));
    let mut record = serde_json::Map::new();
    if let Some(origin) = stored("apiOrigin") {
        record.insert("apiOrigin".into(), origin.clone());
    }
    record.insert("accessToken".into(), json!(tokens.access_token));
    record.insert("refreshToken".into(), json!(tokens.refresh_token));
    record.insert("expiresAt".into(), json!(now + tokens.expires_in * 1000));
    if let Some(kept) = kept_expiry {
        record.insert("refreshTokenExpiresAt".into(), json!(granted.map_or(kept, |granted| granted.min(kept))));
    }
    let scopes = if tokens.scopes.is_empty() { stored("scopes").cloned().unwrap_or(Value::Null) } else { json!(tokens.scopes) };
    if !scopes.is_null() {
        record.insert("scopes".into(), scopes);
    }
    record.insert("subscriptionType".into(), stored("subscriptionType").cloned().unwrap_or(Value::Null));
    if stored("subscriptionType").is_some() {
        match stored("subscriptionTypeSource").and_then(Value::as_str) {
            Some("profile") => {
                record.insert("subscriptionTypeSource".into(), json!("profile"));
                if let Some(verified) = stored("subscriptionTypeVerifiedAt") {
                    record.insert("subscriptionTypeVerifiedAt".into(), verified.clone());
                }
            }
            Some(_) => {
                record.insert("subscriptionTypeSource".into(), json!("sign_in"));
            }
            None => {}
        }
    }
    record.insert("rateLimitTier".into(), stored("rateLimitTier").cloned().unwrap_or(Value::Null));
    if let Some(client) = stored("clientId") {
        record.insert("clientId".into(), client.clone());
    }
    let identity_kept = existing.get("refreshToken").and_then(Value::as_str).is_some_and(|token| !token.is_empty());
    if identity_kept {
        for key in ["accountUuid", "organizationUuid"] {
            if let Some(value) = stored(key) {
                record.insert(key.into(), value.clone());
            }
        }
    }
    Value::Object(record)
}

fn store_refreshed(posted: &str, tokens: &TokenSet) -> bool {
    for attempt in 0..3u64 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(100 * attempt));
        }
        let now = chrono::Utc::now().timestamp_millis();
        let result = mutate_credentials(|root| {
            let current = root.get("claudeAiOauth").filter(|record| !record.is_null());
            let Some(current) = current.filter(|record| matches!(record.get("refreshToken").and_then(Value::as_str), Some(token) if token.is_empty() || token == posted)) else {
                return false;
            };
            let record = refreshed_record(current, tokens, now);
            root["claudeAiOauth"] = record;
            true
        });
        if result.is_ok() {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshOutcome {
    Refreshed,
    StoreWriteRefused,
    LockError,
    NotRefreshed,
}

static HELD_BACK: parking_lot::Mutex<Option<(String, i64, RefreshOutcome)>> = parking_lot::Mutex::new(None);

const STORE_PROOF_GATE: &str = "tengu_linked_wreath";

static EXIT_WAITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn exit_pressing() -> bool {
    crate::daemon_client::exiting() || EXIT_WAITING.load(std::sync::atomic::Ordering::SeqCst)
}

async fn store_takes_writes() -> Option<keychain::Proof> {
    if crate::config::growthbook_feature(STORE_PROOF_GATE) == Some(Value::Bool(false)) {
        return Some(keychain::Proof::pass());
    }
    let started = std::time::Instant::now();
    let mut proof = keychain::Proof::transient();
    proof.transient = false;
    for attempt in 1..=3u64 {
        match with_storage_lock(keychain::prove_writes) {
            Ok(found) => {
                let took = started.elapsed();
                let limit = std::time::Duration::from_millis(if exit_pressing() { 250 } else { 30_000 });
                if found.success && took > limit {
                    crate::skills::debug_log_line(&format!(
                        "No refresh token was sent: checking that the Keychain takes a write took {}ms, too long to go on",
                        took.as_millis()
                    ));
                    return Some(keychain::Proof::transient());
                }
                proof = found;
                if proof.success || !proof.transient {
                    break;
                }
            }
            Err(error) => {
                let busy = error.downcast_ref::<StorageLockFailed>().is_some_and(|failed| failed.code == Some("ELOCKED"));
                if attempt == 3 || !busy {
                    crate::skills::debug_log_at("ERROR", &format!("No refresh token was sent: could not take the credential store's write lock: {error}"));
                    return None;
                }
            }
        }
        if attempt < 3 {
            tokio::time::sleep(std::time::Duration::from_millis(100 * attempt)).await;
        }
        if exit_pressing() {
            return Some(keychain::Proof::transient());
        }
    }
    Some(proof)
}

static REFRESH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn refresh_stored(force: bool) -> bool {
    let _guard = REFRESH.lock().await;
    let Some(stored) = load() else { return false };
    if !force && !is_expired(stored.expires_at) {
        return false;
    }
    refresh_and_save(&stored).await == RefreshOutcome::Refreshed
}

pub async fn recover_refused(failed: &str) -> bool {
    renew_refused(failed, false).await.0
}

pub async fn renew_refused(failed: &str, adopt_only: bool) -> (bool, Option<RefreshOutcome>) {
    let _guard = REFRESH.lock().await;
    let Some(stored) = load() else { return (false, None) };
    if stored.refresh_token.is_none() {
        return (false, None);
    }
    if stored.access_token != failed {
        return (true, None);
    }
    if adopt_only {
        return (false, None);
    }
    let outcome = refresh_and_save(&stored).await;
    (outcome == RefreshOutcome::Refreshed, Some(outcome))
}

struct RefreshLocks {
    _current: lockfile::DirLock,
    _legacy: lockfile::DirLock,
    _hold: RefreshHold,
}

fn refresh_locks_once(dir: &std::path::Path) -> std::io::Result<RefreshLocks> {
    let current = lockfile::lock(dir, &lockfile::Options::oauth_refresh(dir.join(".oauth_refresh.lock")))?;
    let real = crate::platform::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut name = real.into_os_string();
    name.push(".lock");
    let legacy_path = std::path::PathBuf::from(name);
    let legacy = lockfile::lock(&legacy_path, &lockfile::Options::oauth_refresh(legacy_path.clone()))?;
    Ok(RefreshLocks { _current: current, _legacy: legacy, _hold: RefreshHold::take() })
}

async fn refresh_locks() -> Option<RefreshLocks> {
    let dir = storage_dir();
    std::fs::create_dir_all(&dir).ok()?;
    for attempt in 0..=5 {
        match refresh_locks_once(&dir) {
            Ok(held) => return Some(held),
            Err(error) if lockfile::is_locked(&error) && attempt < 5 => {
                let pause = 1000 + (uuid::Uuid::new_v4().as_u128() % 1000) as u64;
                tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
            }
            Err(_) => return None,
        }
    }
    None
}

static ON_HOLD: parking_lot::Mutex<std::collections::BTreeMap<String, String>> =
    parking_lot::Mutex::new(std::collections::BTreeMap::new());

pub fn account_on_hold() -> Option<String> {
    let value = read_credentials();
    let refresh = value.get("claudeAiOauth")?.get("refreshToken")?.as_str()?;
    ON_HOLD.lock().get(refresh).cloned()
}

fn refresh_request_scopes(held: &Stored) -> (Vec<String>, bool) {
    let has_inference = held.scopes.iter().any(|scope| scope == "user:inference");
    let default_client = (has_inference || held.subscription_type.is_some()) && held.client_id.is_none();
    if default_client {
        (refresh_scope_request(&held.scopes), has_inference)
    } else {
        (held.scopes.clone(), false)
    }
}

async fn refresh_and_save(stored: &Stored) -> RefreshOutcome {
    let Some(refresh) = stored.refresh_token.as_deref() else { return RefreshOutcome::NotRefreshed };
    // `known_dead_refresh_token`: a token the endpoint refused for good is
    // not sent again; `account_on_hold` likewise.
    if DEAD_REFRESH.lock().contains(refresh) || ON_HOLD.lock().contains_key(refresh) {
        return RefreshOutcome::NotRefreshed;
    }
    let now = chrono::Utc::now().timestamp_millis();
    if let Some((_, _, outcome)) = HELD_BACK.lock().as_ref().filter(|(token, until, _)| token == refresh && now < *until) {
        return *outcome;
    }
    let Ok(endpoints) = endpoints() else { return RefreshOutcome::NotRefreshed };
    let Some(_locks) = refresh_locks().await else { return RefreshOutcome::NotRefreshed };
    keychain::drop_cache();
    if matches!(keychain::read_strict(Inaccessible::Absent), StrictRead::Failed) {
        return RefreshOutcome::LockError;
    }
    let Some(held) = load() else { return RefreshOutcome::NotRefreshed };
    if held.access_token != stored.access_token {
        return RefreshOutcome::Refreshed;
    }
    let refresh = held.refresh_token.as_deref().unwrap_or(refresh).to_string();
    if DEAD_REFRESH.lock().contains(&refresh) || ON_HOLD.lock().contains_key(&refresh) {
        return RefreshOutcome::NotRefreshed;
    }
    let proof = store_takes_writes().await;
    let now = chrono::Utc::now().timestamp_millis();
    match proof {
        None => {
            *HELD_BACK.lock() = Some((refresh, now + 10_000, RefreshOutcome::LockError));
            return RefreshOutcome::LockError;
        }
        Some(proof) if !proof.success => {
            let until = now + if proof.transient { 10_000 } else { 60_000 };
            *HELD_BACK.lock() = Some((refresh, until, RefreshOutcome::StoreWriteRefused));
            return RefreshOutcome::StoreWriteRefused;
        }
        Some(_) => {}
    }
    // `oauth_refresh_not_sent_at_exit`: once an exit that is not running to
    // its own deadline has gone on for the exit wait, no refresh token is
    // sent that the exit could abandon mid-write.
    if !until_deadline() && since_exit_began_ms() >= EXIT_WAIT_MS {
        return RefreshOutcome::LockError;
    }
    let (scopes, retry_stored) = refresh_request_scopes(&held);
    let client_id = held.client_id.as_deref();
    let mut answer = refresh_token(&endpoints, &refresh, &scopes, client_id).await;
    let refused_scope = answer.as_ref().err().and_then(|error| error.downcast_ref::<RefreshRefusal>()).is_some_and(RefreshRefusal::invalid_scope);
    if retry_stored && refused_scope && since_exit_began_ms() < EXIT_WAIT_MS {
        answer = refresh_token(&endpoints, &refresh, &held.scopes, client_id).await;
    }
    match answer {
        Ok(tokens) => {
            keychain::drop_cache();
            if store_refreshed(&refresh, &tokens) { RefreshOutcome::Refreshed } else { RefreshOutcome::NotRefreshed }
        }
        Err(error) => {
            keychain::drop_cache();
            if load().is_some_and(|now| now.access_token != stored.access_token) {
                return RefreshOutcome::Refreshed;
            }
            if let Some(refusal) = error.downcast_ref::<RefreshRefusal>() {
                if refusal.invalid_grant() {
                    mark_refresh_token_dead(&refresh, refusal);
                }
                if let Some(url) = refusal.on_hold() {
                    ON_HOLD.lock().insert(refresh, url);
                }
            }
            RefreshOutcome::NotRefreshed
        }
    }
}

static HELD_REFRESHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static REFRESH_RELEASED: tokio::sync::Notify = tokio::sync::Notify::const_new();
static EXIT_WAIT_SHORTENED: tokio::sync::Notify = tokio::sync::Notify::const_new();

struct RefreshHold;

impl RefreshHold {
    fn take() -> Self {
        HELD_REFRESHES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        RefreshHold
    }
}

impl Drop for RefreshHold {
    fn drop(&mut self) {
        if HELD_REFRESHES.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            EXIT_WAITING.store(false, std::sync::atomic::Ordering::SeqCst);
            REFRESH_RELEASED.notify_waiters();
        }
    }
}

struct ExitState {
    own_deadline_ms: Option<u64>,
    until_deadline: Option<bool>,
    exit_began: Option<std::time::Instant>,
}

static EXIT: parking_lot::Mutex<ExitState> =
    parking_lot::Mutex::new(ExitState { own_deadline_ms: None, until_deadline: None, exit_began: None });

const EXIT_WAIT_MS: u64 = 2000;
const EXIT_DEADLINE_MS: u64 = 8500;

pub fn hold_exit_until_deadline(on: bool, own_deadline_ms: Option<u64>) {
    let mut state = EXIT.lock();
    state.own_deadline_ms = own_deadline_ms;
    state.until_deadline = Some(on && state.until_deadline != Some(false));
}

fn until_deadline() -> bool {
    EXIT.lock().until_deadline == Some(true)
}

pub fn note_exit_began(force: bool) -> bool {
    let mut state = EXIT.lock();
    let until = state.until_deadline == Some(true);
    if until || force {
        state.exit_began.get_or_insert_with(std::time::Instant::now);
    }
    until
}

fn since_exit_began_ms() -> u64 {
    EXIT.lock().exit_began.map_or(0, |began| began.elapsed().as_millis() as u64)
}

fn exit_wait_ms() -> u64 {
    let state = EXIT.lock();
    if state.until_deadline != Some(true) {
        return EXIT_WAIT_MS;
    }
    EXIT_WAIT_MS.max(state.own_deadline_ms.unwrap_or(EXIT_DEADLINE_MS).saturating_sub(process_uptime_ms()))
}

#[cfg(target_os = "macos")]
fn process_uptime_ms() -> u64 {
    // SAFETY: proc_bsdinfo is plain data; all zeroes is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer is a proc_bsdinfo of exactly `size` bytes.
    let read = unsafe { libc::proc_pidinfo(std::process::id() as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
    if read != size {
        return 0;
    }
    let started = std::time::UNIX_EPOCH + std::time::Duration::new(info.pbi_start_tvsec, info.pbi_start_tvusec as u32 * 1000);
    std::time::SystemTime::now().duration_since(started).map_or(0, |elapsed| elapsed.as_millis() as u64)
}

#[cfg(target_os = "linux")]
fn process_uptime_ms() -> u64 {
    let started_ticks = std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(19)?.parse::<f64>().ok()));
    let boot_uptime = std::fs::read_to_string("/proc/uptime").ok().and_then(|text| text.split(' ').next()?.parse::<f64>().ok());
    // SAFETY: sysconf has no preconditions.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    match (started_ticks, boot_uptime) {
        (Some(started), Some(uptime)) if ticks > 0.0 => ((uptime - started / ticks).max(0.0) * 1000.0) as u64,
        _ => 0,
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn process_uptime_ms() -> u64 {
    0
}

async fn wait_for_held_refresh(wait_ms: u64) -> bool {
    let released = REFRESH_RELEASED.notified();
    tokio::pin!(released);
    released.as_mut().enable();
    let held = HELD_REFRESHES.load(std::sync::atomic::Ordering::SeqCst) > 0;
    EXIT_WAITING.store(held, std::sync::atomic::Ordering::SeqCst);
    if !held {
        return true;
    }
    let landed = tokio::time::timeout(std::time::Duration::from_millis(wait_ms), released).await.is_ok();
    if !landed {
        crate::skills::debug_log_line(&format!("OAuth refresh still in flight after the exit waited {wait_ms}ms"));
    }
    landed
}

pub async fn wait_for_held_refresh_at_exit(code: i32) -> bool {
    if HELD_REFRESHES.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return true;
    }
    let wait_ms = if code == 0 { exit_wait_ms() } else { EXIT_WAIT_MS };
    if wait_ms == EXIT_WAIT_MS {
        return wait_for_held_refresh(wait_ms).await;
    }
    let started = tokio::time::Instant::now();
    let shortened = async {
        EXIT_WAIT_SHORTENED.notified().await;
        tokio::time::sleep_until(started + std::time::Duration::from_millis(EXIT_WAIT_MS)).await;
        false
    };
    tokio::select! {
        landed = wait_for_held_refresh(wait_ms) => landed,
        cut = shortened => cut,
    }
}

pub fn shorten_exit_wait() {
    hold_exit_until_deadline(false, None);
    EXIT_WAIT_SHORTENED.notify_waiters();
}

pub async fn exit_refresh_wait() {
    wait_for_held_refresh(exit_wait_ms()).await;
}

pub fn relaunch_refresh_wait() -> bool {
    let wait_ms = exit_wait_ms();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    EXIT_WAITING.store(HELD_REFRESHES.load(std::sync::atomic::Ordering::SeqCst) > 0, std::sync::atomic::Ordering::SeqCst);
    while HELD_REFRESHES.load(std::sync::atomic::Ordering::SeqCst) > 0 {
        if std::time::Instant::now() >= deadline {
            crate::skills::debug_log_line(&format!("OAuth refresh still in flight after the exit waited {wait_ms}ms"));
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    true
}

static DEAD_REFRESH: parking_lot::Mutex<std::collections::BTreeSet<String>> =
    parking_lot::Mutex::new(std::collections::BTreeSet::new());

fn mark_refresh_token_dead(refresh: &str, refusal: &RefreshRefusal) {
    DEAD_REFRESH.lock().insert(refresh.to_string());
    let time_limit = refusal.ended_by_time_limit();
    let mut matched = false;
    let result = mutate_credentials(|root| {
        let Some(record) = root.get_mut("claudeAiOauth").and_then(Value::as_object_mut) else { return false };
        if record.get("refreshToken").and_then(Value::as_str) != Some(refresh) {
            return false;
        }
        matched = true;
        record.insert("refreshToken".into(), json!(""));
        record.insert("accessToken".into(), json!(""));
        record.insert("expiresAt".into(), json!(0));
        if time_limit {
            record.insert("loginEnded".into(), json!("time_limit"));
        } else {
            record.shift_remove("loginEnded");
        }
        true
    });
    match result {
        Ok(_) => {}
        Err(_) if matched => crate::skills::debug_log_at("ERROR", "OAuth dead-token disk clear: backend write failed"),
        Err(error) if error.downcast_ref::<CredentialReadFailed>().is_some() => {}
        Err(error) => crate::skills::debug_log_at("ERROR", &format!("OAuth dead-token disk clear failed: {error}")),
    }
}

fn login_cannot_renew(record: &Value, now: i64) -> bool {
    record.get("expiresAt").and_then(Value::as_i64).is_some_and(|end| end <= now)
        && (record.get("refreshToken").and_then(Value::as_str)
            .is_none_or(|token| token.is_empty() || DEAD_REFRESH.lock().contains(token))
            || record.get("refreshTokenExpiresAt").and_then(Value::as_i64).is_some_and(|end| end <= now))
}

pub(crate) fn notification_login_expired() -> bool {
    read_credentials().get("claudeAiOauth")
        .is_some_and(|record| login_cannot_renew(record, crate::util::now_ms_i64()))
}

pub fn refresh_known_dead() -> bool {
    if std::env::var_os("CLAUDE_CODE_OAUTH_TOKEN").is_some() {
        return false;
    }
    let value = read_credentials();
    let in_use = value
        .get("claudeAiOauth")
        .filter(|record| record.get("accessToken").and_then(Value::as_str).is_some_and(|token| !token.is_empty()));
    match in_use {
        Some(record) => match record.get("refreshToken").and_then(Value::as_str) {
            Some("") => true,
            Some(token) => DEAD_REFRESH.lock().contains(token),
            None => false,
        },
        None => blank_refresh(&value),
    }
}

pub fn login_ended_by_time_limit() -> bool {
    read_credentials().get("claudeAiOauth").and_then(|record| record.get("loginEnded")).and_then(Value::as_str) == Some("time_limit")
}

pub fn dead_login_advice() -> String {
    let next = if crate::env_registry::env_bool("DISABLE_LOGIN_COMMAND") {
        "Run /exit, sign in to the same account with `claude auth login`, then attach to this session again."
    } else {
        "Run /login with the same account, then send your message again."
    };
    format!("The claude.ai sign-in this session was using no longer works. {next}")
}

pub fn store_account(profile: Option<&Profile>, tokens: &TokenSet) -> Result<()> {
    let raw = profile.map(|p| &p.raw);
    let account = raw.and_then(|r| r.get("account"));
    let organization = raw.and_then(|r| r.get("organization"));
    let field = |source: Option<&Value>, key: &str| {
        source
            .and_then(|s| s.get(key))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let org_uuid = organization
        .map(|o| field(Some(o), "uuid"))
        .filter(|v| !v.is_null())
        .or_else(|| tokens.organization.as_ref().map(|o| field(Some(o), "uuid")));
    let account_uuid = account
        .map(|a| field(Some(a), "uuid"))
        .filter(|v| !v.is_null())
        .or_else(|| tokens.account.as_ref().map(|a| field(Some(a), "uuid")));
    let mut email = account.map(|a| field(Some(a), "email"));
    if email.as_ref().map(Value::is_null).unwrap_or(true) {
        email = tokens
            .account
            .as_ref()
            .and_then(|a| a.get("email_address"))
            .cloned();
    }
    let mut entry = json!({
        "accountUuid": account_uuid.unwrap_or(Value::Null),
        "emailAddress": email.unwrap_or(Value::Null),
        "organizationUuid": org_uuid.unwrap_or(Value::Null),
        "hasExtraUsageEnabled": organization.map(|o| field(Some(o), "has_extra_usage_enabled")).unwrap_or(Value::Null),
        "billingType": organization.map(|o| field(Some(o), "billing_type")).unwrap_or(Value::Null),
        "accountCreatedAt": account.map(|a| field(Some(a), "created_at")).unwrap_or(Value::Null),
        "subscriptionCreatedAt": organization.map(|o| field(Some(o), "subscription_created_at")).unwrap_or(Value::Null),
        "ccOnboardingFlags": organization
            .map(|o| field(Some(o), "cc_onboarding_flags"))
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| json!({})),
        "claudeCodeTrialEndsAt": organization.map(|o| field(Some(o), "claude_code_trial_ends_at")).unwrap_or(Value::Null),
        "claudeCodeTrialDurationDays": organization.map(|o| field(Some(o), "claude_code_trial_duration_days")).unwrap_or(Value::Null),
        "seatTier": organization.map(|o| field(Some(o), "seat_tier")).unwrap_or(Value::Null),
        "planDisplayName": organization
            .and_then(|o| o.get("plan_display_name"))
            .cloned()
            .filter(|v| v.is_string())
            .unwrap_or(Value::Null),
        "displayName": account.and_then(|a| a.get("display_name")).cloned().filter(|v| v.is_string()).unwrap_or(Value::Null),
        "fullName": account.and_then(|a| a.get("full_name")).cloned().filter(|v| v.is_string()).unwrap_or(Value::Null),
        "profileFetchedAt": chrono::Utc::now().timestamp_millis(),
    });
    if let Some(object) = entry.as_object_mut() {
        for key in ["accountCreatedAt", "subscriptionCreatedAt", "hasExtraUsageEnabled", "planDisplayName", "displayName", "fullName"] {
            if object.get(key).is_some_and(Value::is_null) {
                object.remove(key);
            }
        }
    }
    config::transact_global(|root| {
        root["oauthAccount"] = entry;
        if root.get("claudeCodeFirstTokenDate").is_none() {
            root["claudeCodeFirstTokenDate"] = Value::Null;
        }
        Ok(())
    })
}

pub async fn fetch_first_token_date(endpoints: &Endpoints, access_token: &str) -> Result<()> {
    let response = sign_in_client()?
        .get(format!(
            "{}/api/organization/claude_code_first_token_date",
            endpoints.base_api_url
        ))
        .header("authorization", format!("Bearer {access_token}"))
        .header(
            "user-agent",
            format!("claude-cli/{} (external, sdk-cli)", config::VERSION),
        )
        .header("accept", "application/json, text/plain, */*")
        .header("accept-encoding", ACCOUNT_ACCEPT_ENCODING)
        .header("anthropic-beta", "oauth-2025-04-20")
        .header("connection", "close")
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await;
    let Ok(response) = response else {
        return Ok(());
    };
    let body: Value = response.json().await.unwrap_or_else(|_| json!({}));
    let date = body
        .get("first_token_date")
        .cloned()
        .filter(|v| v.is_null() || v.is_string())
        .unwrap_or(Value::Null);
    config::transact_global(|root| {
        root["claudeCodeFirstTokenDate"] = date;
        Ok(())
    })
}

pub fn merge_roles(roles: &Value) -> Result<()> {
    config::transact_global(|root| {
        let account = root.get_mut("oauthAccount").and_then(|v| v.as_object_mut())
            .ok_or_else(|| anyhow!("OAuth account is missing from global config"))?;
        for (from, to) in [
            ("organization_role", "organizationRole"),
            ("workspace_role", "workspaceRole"),
            ("organization_name", "organizationName"),
        ] {
            if let Some(value) = roles.get(from).cloned() {
                account.insert(to.into(), value);
            }
        }
        Ok(())
    })
}

#[derive(Clone, Default)]
pub struct Stored {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
    pub refresh_expires_at: Option<i64>,
    pub scopes: Vec<String>,
    pub client_id: Option<String>,
    pub subscription_type: Option<String>,
    pub plan_display_name: Option<String>,
    pub rate_limit_tier: Option<String>,
    pub email: Option<String>,
    pub organization_uuid: Option<String>,
    pub organization_name: Option<String>,
}

// Old logins lack an explicit origin. Never rebind them to a custom
// sign-in service, even when the service is on the approved list.
fn login_matches(oauth: &Value, base: &str) -> bool {
    match oauth.get("apiOrigin") {
        Some(origin) => origin.as_str().is_some_and(|origin| crate::api::credential_origin::matches(origin, base)),
        None => crate::api::credential_origin::matches(crate::api::DEFAULT_BASE_URL, base),
    }
}

pub fn load() -> Option<Stored> {
    let value = read_credentials();
    let oauth = value
        .get("claudeAiOauth")
        .or_else(|| value.get("accessToken").map(|_| &value))?;
    if !login_matches(oauth, &endpoints().ok()?.base_api_url) {
        return None;
    }
    let access_token = oauth.get("accessToken")?.as_str()?.to_string();
    if access_token.is_empty() {
        return None;
    }
    let account = config::global_oauth_account();
    Some(Stored {
        access_token,
        refresh_token: oauth
            .get("refreshToken")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        expires_at: oauth.get("expiresAt").and_then(|v| v.as_i64()),
        refresh_expires_at: oauth
            .get("refreshTokenExpiresAt")
            .and_then(|v| v.as_i64()),
        scopes: oauth
            .get("scopes")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        client_id: oauth
            .get("clientId")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        subscription_type: oauth
            .get("subscriptionType")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        plan_display_name: account
            .as_ref()
            .and_then(|a| a.get("planDisplayName"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        rate_limit_tier: oauth
            .get("rateLimitTier")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        email: account
            .as_ref()
            .and_then(|a| a.get("emailAddress"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        organization_uuid: account
            .as_ref()
            .and_then(|a| a.get("organizationUuid"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        organization_name: account
            .as_ref()
            .and_then(|a| a.get("organizationName"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
    })
}

pub fn refresh_token_blank() -> bool {
    blank_refresh(&read_credentials())
}

// A refused organization login still owns the session after its tokens
// have been cleared. Never silently move the next request to Console.
pub(crate) fn organization_login_ended() -> bool {
    ended_organization_record(&read_credentials())
}

fn ended_organization_record(root: &Value) -> bool {
    let Some(login) = root.get("claudeAiOauth") else { return false };
    if !matches!(login.get("subscriptionType").and_then(Value::as_str), Some("team" | "enterprise")) {
        return false;
    }
    if login.get("loginEnded").and_then(Value::as_str) == Some("time_limit") {
        return true;
    }
    match login.get("refreshToken").and_then(Value::as_str) {
        Some(token) => token.is_empty() || DEAD_REFRESH.lock().contains(token),
        None => login.get("expiresAt").and_then(Value::as_i64).is_some_and(|expires| expires <= crate::util::now_ms_i64()),
    }
}

fn blank_refresh(value: &Value) -> bool {
    value.pointer("/claudeAiOauth/refreshToken").and_then(Value::as_str) == Some("")
}

pub fn clear() -> Result<()> {
    let _guard = CREDENTIAL_WRITES.lock();
    let _storage = storage_write_lock().ok();
    keychain::expire_cache();
    let record = (0..2).find_map(|_| match read_credentials_strict(Inaccessible::FailureIfTransient) {
        StrictRead::Failed => None,
        StrictRead::Present(value) => Some(value),
        StrictRead::Absent => Some(json!({})),
    });
    if record.is_none() {
        crate::skills::debug_log_line("logout: secure storage could not be read, so the device identity is not carried across the wipe");
    }
    keychain::delete();
    if let Some(carried) = record.as_ref().and_then(logout_carry) {
        let mut written = false;
        for _ in 0..2 {
            match keychain::update(&carried) {
                Ok(_) => written = true,
                Err(WriteFailure::Transient { .. }) => continue,
                Err(WriteFailure::Failed(_)) => {}
            }
            break;
        }
        if !written {
            crate::skills::debug_log_line("logout: the device identity could not be written back after the credential wipe");
        }
    }
    keychain::drop_cache();
    Ok(())
}

fn logout_carry(record: &Value) -> Option<Value> {
    let device = record.get("coworkRemoteDevice").filter(|device| device.as_object().is_some_and(|object| !object.is_empty()))?;
    Some(json!({"coworkRemoteDevice": device}))
}

fn env_nonempty(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| !value.trim().is_empty())
}

fn custom_headers_have_auth() -> bool {
    let Ok(raw) = std::env::var("ANTHROPIC_CUSTOM_HEADERS") else {
        return false;
    };
    raw.lines().any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        let key = name.trim();
        !value.trim().is_empty()
            && (key.eq_ignore_ascii_case("x-api-key") || key.eq_ignore_ascii_case("authorization"))
    })
}

fn primary_api_key_in_config() -> bool {
    if env_nonempty("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST") {
        return false;
    }
    config::read_json_cached(&config::global_config_path())
        .and_then(|root| root.get("primaryApiKey").and_then(Value::as_str).map(|key| !key.trim().is_empty()))
        .unwrap_or(false)
}

fn api_key_helper_configured() -> bool {
    config::settings_sources().iter().any(|(_, settings)| {
        settings
            .get("apiKeyHelper")
            .and_then(Value::as_str)
            .is_some_and(|helper| !helper.trim().is_empty() && !crate::helper_trust::refused("apiKeyHelper", helper))
    })
}

pub fn signed_in() -> bool {
    load().is_some()
        || crate::config::env_key_approved()
        || primary_api_key_in_config()
        || env_nonempty("ANTHROPIC_AUTH_TOKEN")
        || env_nonempty("CLAUDE_CODE_OAUTH_TOKEN")
        || api_key_helper_configured()
        || crate::gateway_signin::held().is_some()
        || crate::wif::active(false).is_some()
        || profile_token(false).is_some()
        || env_nonempty("ANTHROPIC_UNIX_SOCKET")
        || crate::env_registry::env_bool("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST")
        || custom_headers_have_auth()
}

pub(crate) const LEFT_ON_FILE: &str = "Your account or API key may still be in the config file. Run claude auth logout.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeftOnFile {
    pub(crate) key: bool,
}

impl std::fmt::Display for LeftOnFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(LEFT_ON_FILE)
    }
}

impl std::error::Error for LeftOnFile {}

fn left_on_file(path: &std::path::Path) -> Option<LeftOnFile> {
    let text = match std::fs::read(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            crate::skills::debug_log_line(&format!("Could not read the config file back: {}", crate::node_path::error_code(&error)));
            return Some(LeftOnFile { key: true });
        }
    };
    match serde_json::from_slice::<Value>(&text) {
        Ok(Value::Object(root)) if root.contains_key("primaryApiKey") => Some(LeftOnFile { key: true }),
        Ok(Value::Object(root)) => root.contains_key("oauthAccount").then_some(LeftOnFile { key: false }),
        Ok(_) => Some(LeftOnFile { key: true }),
        Err(_) => {
            crate::skills::debug_log_line("Could not read the config file back: not JSON");
            Some(LeftOnFile { key: true })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Logout {
    pub revoke_unconfirmed: bool,
}

pub async fn logout(clear_onboarding: bool) -> Result<Logout> {
    let endpoints = endpoints().ok();
    let first_party = crate::tips::provider() == "firstParty";
    let mut revoked = None;
    if let (Some(stored), Some(endpoints)) = (load(), endpoints.as_ref()) {
        if let Some(refresh) = stored.refresh_token.filter(|refresh| !refresh.is_empty()) {
            let outcome = revoke(endpoints, &refresh, stored.client_id.as_deref()).await;
            revoked = Some((refresh, stored.client_id, outcome));
        }
    }
    crate::gateway_signin::logout::revoke_stored().await;
    std::env::remove_var("CLAUDE_CODE_OAUTH_TOKEN");
    remove_api_key();
    if let (Some(refresh), Some(endpoints)) = (remove_console_profile(), endpoints.as_ref()) {
        revoke(endpoints, &refresh, Some(CONSOLE_PROFILE_CLIENT)).await;
    }
    clear()?;
    crate::gateway_signin::logout::forget();
    crate::policy_limits::clear_cache();
    let saved = crate::config::transact_global(|root| {
        let Some(object) = root.as_object_mut() else { return Ok(()) };
        if clear_onboarding {
            object.insert("hasCompletedOnboarding".into(), Value::Bool(false));
            object.insert("subscriptionNoticeCount".into(), json!(0));
            object.insert("hasAvailableSubscription".into(), Value::Bool(false));
            if let Some(responses) = object.get_mut("customApiKeyResponses").and_then(Value::as_object_mut) {
                let rejected = responses.get("rejected").cloned().unwrap_or_else(|| json!([]));
                responses.clear();
                responses.insert("approved".into(), json!([]));
                responses.insert("rejected".into(), rejected);
            }
            if let Some(seen) = object.get_mut("seenNotifications").and_then(Value::as_object_mut) {
                seen.remove("subscription-switch");
            }
        }
        clear_departing_account(root, &Identity::default());
        Ok(())
    })
    .is_ok();
    let mut revoke_unconfirmed = false;
    if let (true, Some((refresh, client_id, first)), Some(endpoints)) = (first_party, revoked, endpoints.as_ref()) {
        let outcome = match first {
            RevokeOutcome::Retryable => revoke(endpoints, &refresh, client_id.as_deref()).await,
            answered => answered,
        };
        revoke_unconfirmed = outcome != RevokeOutcome::Acknowledged;
    }
    if !saved {
        if let Some(left) = left_on_file(&crate::config::global_config_path()) {
            return Err(left.into());
        }
    }
    Ok(Logout { revoke_unconfirmed })
}

const DAY_MS: i64 = 86_400_000;

fn claude_ai_session(api_key_helper: bool) -> bool {
    crate::tips::provider() == "firstParty"
        && !api_key_helper
        && ["ANTHROPIC_UNIX_SOCKET", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"].iter().all(|name| env_value(name).is_none())
        && profile_token(api_key_helper).is_none()
}

pub(crate) fn claude_ai_inference_session() -> bool {
    let helper = crate::config::merged_setting("apiKeyHelper").is_some_and(|value| value.as_str().is_some_and(|text| !text.is_empty()));
    if crate::tips::provider() != "firstParty" || helper || ["ANTHROPIC_UNIX_SOCKET", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"].iter().any(|name| env_value(name).is_some()) {
        return false;
    }
    if env_value("CLAUDE_CODE_OAUTH_TOKEN").is_some() {
        return true;
    }
    profile_token(false).is_none() && load().is_some_and(|stored| inference_scope(&stored.scopes))
}

fn sign_in_end(stored: &Stored, now: i64) -> Option<i64> {
    stored.refresh_token.as_deref().filter(|token| !token.is_empty())?;
    let end = stored.refresh_expires_at.filter(|at| valid_expiry(*at, now))?;
    if stored.expires_at.is_some_and(|at| at > end + 3 * DAY_MS) {
        return None;
    }
    Some(end)
}

pub(crate) fn sign_in_ends_at(api_key_helper: bool) -> Option<i64> {
    if !claude_ai_session(api_key_helper) {
        return None;
    }
    sign_in_end(&load()?, chrono::Utc::now().timestamp_millis())
}

fn end_window(end: i64, now: i64) -> (String, String, i64) {
    let opens = end - 3 * DAY_MS;
    let date = |ms: i64| chrono::DateTime::from_timestamp_millis(ms).map(|at| at.format("%Y-%m-%d").to_string()).unwrap_or_default();
    (date(opens), date(end), opens.div_euclid(DAY_MS) - now.div_euclid(DAY_MS))
}

fn iso_millis(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)).unwrap_or_default()
}

fn expiry_warning_text(end: i64, now: i64) -> Option<String> {
    let left = end - now;
    if left >= 10 * DAY_MS {
        return None;
    }
    let (earliest, latest, days) = end_window(end, now);
    Some(if left <= 0 {
        format!("Warning: this sign-in may have ended between {earliest} and {latest}. If requests are refused, run claude auth login, or use claude setup-token for unattended jobs.\n")
    } else if days < 1 {
        format!("Warning: this sign-in can end at any time from now until {latest}. Renewing it does not move that date. Run claude auth login now, or use claude setup-token for unattended jobs.\n")
    } else {
        format!(
            "Warning: this sign-in ends between {earliest} and {latest} (in {days} {} at the earliest). Renewing it does not move those dates. Run claude auth login before then, or use claude setup-token for unattended jobs.\n",
            if days == 1 { "day" } else { "days" }
        )
    })
}

fn sign_in_end_line_text(end: i64, now: i64) -> String {
    let (earliest, latest, days) = end_window(end, now);
    let lead = if end <= now {
        format!("Sign-in may have ended: between {earliest} and {latest}")
    } else if days < 1 {
        format!("Sign-in ends: any day now, by {latest}")
    } else {
        format!("Sign-in ends: between {earliest} and {latest}")
    };
    format!("{lead} ({})", iso_millis(end))
}

pub(crate) fn warn_sign_in_ending(api_key_helper: bool) {
    if let Some(text) = sign_in_ends_at(api_key_helper).and_then(|end| expiry_warning_text(end, chrono::Utc::now().timestamp_millis())) {
        eprint!("{text}");
    }
}

pub(crate) fn sign_in_end_line(api_key_helper: bool) -> Option<String> {
    sign_in_ends_at(api_key_helper).map(|end| sign_in_end_line_text(end, chrono::Utc::now().timestamp_millis()))
}

pub(crate) fn login_expires_at(api_key_helper: bool) -> Option<String> {
    sign_in_ends_at(api_key_helper).map(iso_millis)
}

fn console_organization(name: Option<&str>) -> String {
    let scrub = |text: &str| text.replace(['\u{b7}', '\u{26a0}'], " ").replace("://", " ");
    let name = name.map(|name| {
        let scrubbed = scrub(name);
        let cut = if scrubbed.chars().count() > 60 { format!("{}\u{2026}", scrubbed.chars().take(60).collect::<String>()) } else { scrubbed };
        let cleaned: String = scrub(&cut).chars().filter(|c| !c.is_control()).map(|c| if matches!(c, '"' | '\u{2bb}' | '\u{2bc}') { '\'' } else { c }).collect();
        cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
    });
    match name.filter(|name| name.chars().any(char::is_alphanumeric)) {
        Some(name) => format!("\u{201c}{name}\u{201d} (Claude Console)"),
        None => "your Claude Console organization".into(),
    }
}

fn ant_profile_warning_text(organization: &str) -> String {
    format!(
        "Warning: the claude.ai login on this machine has ended. This run uses the sign-in from ant auth login instead, and its usage is billed to {organization}. Run claude auth login to sign in again. To keep using the sign-in from ant auth login without this warning, run claude auth logout. That removes the ended login and the other credentials Claude Code has saved, such as MCP server logins and plugin secrets.\n"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfileBilling {
    pub login_ended: bool,
    pub organization: String,
}

pub(crate) fn ant_profile_billing(api_key_helper: bool) -> Option<ProfileBilling> {
    let gate = crate::config::growthbook_feature("tengu_memoized_newt").map_or(true, |value| value.as_bool() != Some(false) && !value.is_null());
    let implicit = std::env::var("ANTHROPIC_PROFILE").ok().is_none_or(|name| name.trim().is_empty())
        && !["ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID"].iter().all(|name| std::env::var(name).is_ok_and(|value| !value.trim().is_empty()));
    let custom_key = custom_headers_name("x-api-key");
    if !gate || !implicit || custom_key || env_value("ANTHROPIC_API_KEY").is_some() || env_value("CLAUDE_CODE_REMOTE").is_some() || !crate::mcp_login::first_party_provider() {
        return None;
    }
    let anthropic_base = std::env::var("ANTHROPIC_BASE_URL").ok().filter(|url| !url.is_empty()).is_none_or(|url| {
        reqwest::Url::parse(&url).is_ok_and(|url| url.host_str() == Some("api.anthropic.com"))
    });
    if !anthropic_base {
        return None;
    }
    let login_ended = refresh_token_blank();
    if !login_ended && load().is_some() {
        return None;
    }
    let token = profile_token(api_key_helper)?;
    let record = std::fs::read_to_string(&token.path).ok().map(|text| serde_json::from_str::<Value>(text.trim()).unwrap_or(Value::Null))?;
    if record.get("created_by").and_then(Value::as_str) == Some(PROFILE_CREATOR) {
        return None;
    }
    Some(ProfileBilling { login_ended, organization: console_organization(record.get("organization_name").and_then(Value::as_str)) })
}

pub(crate) fn warn_ant_profile_billing(api_key_helper: bool) {
    if let Some(billing) = ant_profile_billing(api_key_helper).filter(|billing| billing.login_ended) {
        eprint!("{}", ant_profile_warning_text(&billing.organization));
    }
}

const CUSTOM_KEY_SETTING: &str = "turn off \"Use custom API key\" in /config";

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BothAuthNotice {
    pub headline: String,
    pub detail: Vec<String>,
}

fn token_source(helper: bool) -> &'static str {
    if crate::config::bare_session() {
        return if helper { "apiKeyHelper" } else { "none" };
    }
    if env_value("ANTHROPIC_AUTH_TOKEN").is_some() {
        return "ANTHROPIC_AUTH_TOKEN";
    }
    if env_value("CLAUDE_CODE_OAUTH_TOKEN").is_some() {
        return "CLAUDE_CODE_OAUTH_TOKEN";
    }
    if env_value("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR").is_some() {
        return "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR";
    }
    if helper {
        return "apiKeyHelper";
    }
    if crate::wif::active(false).is_some() {
        return "profile";
    }
    if load().is_some_and(|stored| inference_scope(&stored.scopes) && !stored.access_token.is_empty()) {
        return "claude.ai";
    }
    "none"
}

pub(crate) fn api_key_source(helper: bool) -> &'static str {
    let env_key = env_value("ANTHROPIC_API_KEY");
    if crate::config::bare_session() {
        return if env_key.is_some() { "ANTHROPIC_API_KEY" } else if helper { "apiKeyHelper" } else { "none" };
    }
    if env_key.is_some_and(|key| config::key_response(&key) == Some(true)) {
        return "ANTHROPIC_API_KEY";
    }
    if helper {
        return "apiKeyHelper";
    }
    let claude_ai = load().is_some_and(|stored| inference_scope(&stored.scopes));
    if !claude_ai && stored_api_key().is_some() {
        return "/login managed key";
    }
    "none"
}

fn token_source_remedy(source: &str) -> String {
    match source {
        "claude.ai" => "claude /logout to sign out of claude.ai.".into(),
        "profile" => "Run `ant auth logout`, or remove the active profile under ~/.config/anthropic/configs/.".into(),
        "apiKeyHelper" => "Unset the apiKeyHelper setting.".into(),
        "CCR_OAUTH_TOKEN_FILE" => "This token is injected by the CCR host; check the host session.".into(),
        "none" => String::new(),
        other => format!("Unset the {other} environment variable."),
    }
}

pub(crate) fn api_auth_reason(prefix: &str, suffix: &str) -> String {
    if env_value("ANTHROPIC_UNIX_SOCKET").is_some() && env_value("CLAUDE_CODE_OAUTH_TOKEN").is_none() {
        return format!("{prefix} ANTHROPIC_UNIX_SOCKET is set without CLAUDE_CODE_OAUTH_TOKEN, so requests on the socket carry no claude.ai login (on a claude ssh remote: the local machine is API-key-authed).");
    }
    let helper = crate::config::merged_setting("apiKeyHelper").is_some_and(|value| value.as_str().is_some_and(|text| !text.is_empty()));
    match api_key_source(helper) {
        "ANTHROPIC_API_KEY" => return format!("{prefix} ANTHROPIC_API_KEY is set, so this session is using API-key auth \u{2014} unset it (or run in a shell without it) {suffix}"),
        "apiKeyHelper" => return format!("{prefix} apiKeyHelper is configured, so this session is using API-key auth \u{2014} unset it {suffix}"),
        _ => {}
    }
    if env_value("ANTHROPIC_AUTH_TOKEN").is_some() {
        return format!("{prefix} ANTHROPIC_AUTH_TOKEN is set, so this session is using API-key auth \u{2014} unset it (or run in a shell without it) {suffix}");
    }
    if std::env::var("ANTHROPIC_PROFILE").map_or(true, |name| name.trim().is_empty()) && profile_token(helper).is_some() {
        return format!("{prefix} Run `claude auth login` {suffix}");
    }
    let source = token_source(helper);
    let remedy = token_source_remedy(source);
    let claude_ai = matches!(source, "claude.ai" | "CLAUDE_CODE_OAUTH_TOKEN" | "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR" | "CCR_OAUTH_TOKEN_FILE");
    if source != "none" && !claude_ai && !remedy.is_empty() {
        return format!("{prefix} This session is using {source} auth \u{2014} {remedy}");
    }
    format!("{prefix} Unset ANTHROPIC_API_KEY / apiKeyHelper / ANTHROPIC_AUTH_TOKEN {suffix}")
}

fn console_profile_login_allowed() -> bool {
    let policy = crate::managed_settings::resolve();
    let field = |key: &str| policy.as_ref().and_then(|policy| policy.get(key)).filter(|value| !value.is_null());
    crate::tips::provider() == "firstParty"
        && !crate::managed_settings::load_failed()
        && field("forceLoginOrgUUID").is_none()
        && field("forceLoginMethod").and_then(Value::as_str) != Some("claudeai")
}

pub(crate) fn both_auth_methods_notice(helper: bool) -> Option<BothAuthNotice> {
    let key_source = api_key_source(helper);
    let token = token_source(helper);
    if key_source == "none" || token == "none" || (key_source == "apiKeyHelper" && token == "apiKeyHelper") {
        return None;
    }
    let remote = crate::env_registry::env_bool("CLAUDE_CODE_REMOTE");
    let custom_auth = custom_headers_name("authorization") || custom_headers_name("x-api-key");
    if token == "profile" && !remote && !custom_auth {
        let saved = key_source == "/login managed key";
        let ours = if !saved || crate::wif::active(false) == Some(crate::wif::Kind::Federation) {
            Some(false)
        } else {
            profile_token(false)
                .and_then(|token| std::fs::read_to_string(&token.path).ok())
                .and_then(|text| serde_json::from_str::<Value>(text.trim()).ok())
                .map(|record| record.get("created_by").and_then(Value::as_str) == Some(PROFILE_CREATOR))
        };
        let remedy = if !saved {
            Some(format!("unset ANTHROPIC_API_KEY, or {CUSTOM_KEY_SETTING}"))
        } else if ours == Some(false) {
            Some("/logout to remove the key (also removes MCP server logins and plugin secrets)".to_string())
        } else if ours == Some(true) && !crate::managed_settings::gateway_login() && console_profile_login_allowed() {
            let restart = if env_value("ANTHROPIC_API_KEY").is_some() { "unset ANTHROPIC_API_KEY and restart, then " } else { "" };
            Some(format!("{restart}/login and sign in to Console without an API key (removes the saved key)"))
        } else {
            None
        };
        return Some(both_auth_text(key_source, token, Some(remedy)));
    }
    Some(both_auth_text(key_source, token, None))
}

fn both_auth_text(key_source: &str, token: &str, profile: Option<Option<String>>) -> BothAuthNotice {
    if let Some(remedy) = profile {
        let used = if key_source == "/login managed key" { "the API key saved by /login" } else { key_source };
        return BothAuthNotice {
            headline: format!("Using {used} instead of your Anthropic profile"),
            detail: remedy.map(|remedy| format!("\u{b7} to use the profile: {remedy}")).into_iter().collect(),
        };
    }
    let drop_key = match key_source {
        "ANTHROPIC_API_KEY" => format!("Unset ANTHROPIC_API_KEY, or {CUSTOM_KEY_SETTING}."),
        "apiKeyHelper" => "Unset the apiKeyHelper setting.".to_string(),
        _ => "claude /logout".to_string(),
    };
    BothAuthNotice {
        headline: format!("Both {token} and {key_source} set \u{b7} auth may not work as expected"),
        detail: vec![format!("\u{b7} to use {token}: {drop_key}"), format!("\u{b7} to use {key_source}: {}", token_source_remedy(token))],
    }
}

pub(crate) fn custom_headers_name(name: &str) -> bool {
    std::env::var("ANTHROPIC_CUSTOM_HEADERS")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(header, _)| header.trim().eq_ignore_ascii_case(name))
}

pub fn plan_label(plan_display_name: Option<&str>, subscription_type: Option<&str>) -> String {
    if let Some(name) = plan_display_name.filter(|n| !n.is_empty()) {
        return format!("Claude {name} account");
    }
    match subscription_type {
        Some("pro") => "Claude Pro account".into(),
        Some("max") => "Claude Max account".into(),
        Some("team") => "Claude Team account".into(),
        Some("enterprise") => "Claude Enterprise account".into(),
        _ => "Claude API account".into(),
    }
}

pub const BETA_HEADER: &str = OAUTH_BETA;

#[cfg(test)]
mod tests {
    use super::*;

    const CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";

    #[test]
    fn saved_login_requires_the_recorded_origin() {
        let first_party = crate::api::DEFAULT_BASE_URL;
        let custom = APPROVED_CUSTOM_ENDPOINTS[0];
        assert!(login_matches(&json!({}), first_party));
        assert!(!login_matches(&json!({}), custom));
        assert!(!login_matches(&json!({"apiOrigin":null}), first_party));
        let record = json!({"apiOrigin":custom});
        assert!(login_matches(&record, custom));
        assert!(!login_matches(&record, first_party));
        assert!(!login_matches(&record, APPROVED_CUSTOM_ENDPOINTS[1]));
    }

    #[tokio::test]
    async fn profile_refresh_uses_only_the_profile_endpoint() {
        let mut profile = ProfileToken {
            access_token: "synthetic".into(), refresh_token: Some("synthetic".into()),
            client_id: Some("test".into()), expires_at: None, base_url: None, path: Default::default(),
        };
        assert_eq!(profile.credential_base(), crate::api::DEFAULT_BASE_URL);
        profile.base_url = Some("https://profile.invalid/".into());
        assert_eq!(profile.credential_base(), "https://profile.invalid/");
        profile.base_url = Some("http://profile.invalid".into());
        assert_eq!(profile.refresh().await.unwrap_err().to_string(), "Invalid OAuth profile endpoint");
    }

    #[test]
    fn a_config_the_logout_could_not_save_is_read_back_for_the_key_or_the_account() {
        let dir = std::env::temp_dir().join(format!("logout-left-on-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".claude.json");
        assert_eq!(left_on_file(&file), None);
        std::fs::write(&file, r#"{"primaryApiKey":"sk-ant-x","oauthAccount":{}}"#).unwrap();
        assert_eq!(left_on_file(&file), Some(LeftOnFile { key: true }));
        std::fs::write(&file, r#"{"oauthAccount":{"emailAddress":"a@b.c"}}"#).unwrap();
        assert_eq!(left_on_file(&file), Some(LeftOnFile { key: false }));
        std::fs::write(&file, r#"{"numStartups":3}"#).unwrap();
        assert_eq!(left_on_file(&file), None);
        std::fs::write(&file, "{not json").unwrap();
        assert_eq!(left_on_file(&file), Some(LeftOnFile { key: true }));
        std::fs::write(&file, "[]").unwrap();
        assert_eq!(left_on_file(&file), Some(LeftOnFile { key: true }));
        let error = anyhow::Error::from(LeftOnFile { key: false });
        assert_eq!(error.to_string(), "Your account or API key may still be in the config file. Run claude auth logout.");
        assert!(error.downcast_ref::<LeftOnFile>().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sign_in_address(base: &str, client: &str, scope: &str, extra: &str) -> String {
        format!(
            "{base}?code=true&client_id={client}&response_type=code&redirect_uri=https%3A%2F%2Fplatform.claude.com%2Foauth%2Fcode%2Fcallback&scope={scope}&code_challenge={CHALLENGE}&code_challenge_method=S256&state=xyz{extra}"
        )
    }

    #[test]
    fn pasted_codes_are_checked_like_the_reference() {
        assert_eq!(parse_pasted_code(" abc#def "), Ok(("abc".into(), "def".into())));
        assert_eq!(parse_pasted_code("abc#def#more"), Ok(("abc".into(), "def".into())));
        assert!(parse_pasted_code("123-456").unwrap_err().starts_with("That looks like a verification code."));
        assert!(parse_pasted_code("http://localhost:5432/callback").unwrap_err().starts_with("That address only works"));
        assert!(parse_pasted_code("https://claude.ai/x").unwrap_err().starts_with("That's a web address"));
        assert!(parse_pasted_code("abc").unwrap_err().starts_with("That doesn't look like the full code."));
        assert!(parse_pasted_code("#state").unwrap_err().starts_with("That doesn't look like the full code."));
    }

    #[test]
    fn a_known_sign_in_address_packs_into_a_short_link() {
        let plain = sign_in_address(PROD_CLAUDE_AI_AUTHORIZE_URL, CLIENT_ID, "user%3Ainference", "");
        assert_eq!(sign_in_link(&plain), format!("https://claude.ai/oauth/authorize?I{CHALLENGE}"));
        let more = sign_in_address(PROD_CLAUDE_AI_AUTHORIZE_URL, CLIENT_ID, "user%3Ainference+org%3Adesktop_config+custom%3Ascope", "&lang=fr");
        assert_eq!(sign_in_link(&more), format!("https://claude.ai/oauth/authorize?gI{CHALLENGE}&lang=fr&scope=custom%3Ascope"));
        let console = sign_in_address(PROD_CONSOLE_AUTHORIZE_URL, CONSOLE_CLIENT_ID, "user%3Aprofile", "");
        assert_eq!(sign_in_link(&console), format!("https://platform.claude.com/oauth/authorize?F{CHALLENGE}"));
    }

    #[test]
    fn the_organization_gateway_refusal_names_the_organization_sign_in_to_make() {
        let plain = organization_sign_in_advice(&[]);
        assert_eq!(
            organization_gateway_refusal(None, &plain),
            "you are not signed in to your organization \u{b7} Run `claude auth login` and choose the organization that your administrators manage in Anthropic's Enterprise Admin Console"
        );
        assert_eq!(
            organization_sign_in_advice(&["forceLoginMethod", "CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "CLAUDE_CODE_CUSTOM_OAUTH_URL"]),
            "`claude auth login` without `CLAUDE_CODE_OAUTH_REFRESH_TOKEN` or `CLAUDE_CODE_CUSTOM_OAUTH_URL` set, and choose the organization that your administrators manage in Anthropic's Enterprise Admin Console, and keep `CLAUDE_CODE_CUSTOM_OAUTH_URL` unset for the session too (first remove the forceLoginMethod or forceLoginGatewayUrl setting that requires a different sign-in method, or ask your administrator)"
        );
        assert!(organization_gateway_refusal(Some("org"), &plain).starts_with("Claude Code could not get your organization's settings"));
        assert_eq!(organization_gateway_misuse(true, true, false), Some("--organization-gateway can't be used with another sign-in option."));
        assert!(organization_gateway_misuse(false, false, false).is_some_and(|text| text.starts_with("This sign-in waits for you to press Enter")));
        assert!(organization_gateway_misuse(false, true, true).is_some());
        assert_eq!(organization_gateway_misuse(false, true, false), None);
    }

    #[test]
    fn the_both_auth_warning_names_the_key_in_use_and_how_to_switch() {
        let saved = both_auth_text("/login managed key", "profile", Some(Some("/logout to remove the key (also removes MCP server logins and plugin secrets)".into())));
        assert_eq!(saved.headline, "Using the API key saved by /login instead of your Anthropic profile");
        assert_eq!(saved.detail, vec!["\u{b7} to use the profile: /logout to remove the key (also removes MCP server logins and plugin secrets)".to_string()]);
        let env = both_auth_text("ANTHROPIC_API_KEY", "profile", Some(None));
        assert_eq!(env.headline, "Using ANTHROPIC_API_KEY instead of your Anthropic profile");
        assert!(env.detail.is_empty());
        let both = both_auth_text("ANTHROPIC_API_KEY", "claude.ai", None);
        assert_eq!(both.headline, "Both claude.ai and ANTHROPIC_API_KEY set \u{b7} auth may not work as expected");
        assert_eq!(
            both.detail,
            vec![
                "\u{b7} to use claude.ai: Unset ANTHROPIC_API_KEY, or turn off \"Use custom API key\" in /config.".to_string(),
                "\u{b7} to use ANTHROPIC_API_KEY: claude /logout to sign out of claude.ai.".to_string(),
            ]
        );
    }

    #[test]
    fn a_claude_ai_sign_in_also_asks_for_the_organization_settings_grant() {
        let mut endpoints = endpoints().expect("default endpoints");
        endpoints.also_request_settings_grant();
        assert_eq!(endpoints.scopes.last().map(String::as_str), Some(HYBRID_SETTINGS_SCOPE));
        assert_eq!(endpoints.scopes[..endpoints.scopes.len() - 1], sign_in_scopes()[..]);
        let built = build_auth_url_with(
            &endpoints,
            &AuthOptions { manual: true, port: 0, login_with_claude_ai: true, login_hint: None, login_method: None, org_uuid: None },
            "verifier".into(),
            "state".into(),
        );
        assert!(built.url.contains("user%3Aprivacy_consents%3Awrite+org%3Adesktop_config&code_challenge="));
        assert!(!sign_in_link(&built.url).contains("scope="));
    }

    #[test]
    fn sdk_account_variables_seed_an_absent_oauth_account() {
        let all = |name: &str| match name {
            "CLAUDE_CODE_ACCOUNT_UUID" => Some("acct".to_string()),
            "CLAUDE_CODE_USER_EMAIL" => Some("a@example.com".to_string()),
            "CLAUDE_CODE_ORGANIZATION_UUID" => Some("org".to_string()),
            _ => None,
        };
        let seed = env_account(all).expect("all three set");
        assert_eq!(seed, json!({"accountUuid": "acct", "emailAddress": "a@example.com", "organizationUuid": "org"}));
        assert!(env_account(|name| all(name).filter(|_| name != "CLAUDE_CODE_USER_EMAIL")).is_none());
        assert!(env_account(|name| if name == "CLAUDE_CODE_ORGANIZATION_UUID" { Some(String::new()) } else { all(name) }).is_none());

        let mut root = json!({"theme": "dark", "oauthAccount": null});
        seed_account(&mut root, seed.clone());
        assert_eq!(root["oauthAccount"], seed);
        let mut stored = json!({"oauthAccount": {"accountUuid": "mine"}});
        seed_account(&mut stored, seed);
        assert_eq!(stored["oauthAccount"], json!({"accountUuid": "mine"}));
    }

    #[test]
    fn an_address_the_short_link_does_not_know_stays_whole() {
        let prompted = sign_in_address(PROD_CLAUDE_AI_AUTHORIZE_URL, CLIENT_ID, "user%3Ainference", "&prompt=login");
        assert_eq!(sign_in_link(&prompted), prompted);
        let other_client = sign_in_address(PROD_CLAUDE_AI_AUTHORIZE_URL, CONSOLE_CLIENT_ID, "user%3Ainference", "");
        assert_eq!(sign_in_link(&other_client), other_client);
        let custom = sign_in_address("https://example.com/oauth/authorize", CLIENT_ID, "user%3Ainference", "");
        assert_eq!(sign_in_link(&custom), custom);
        assert_eq!(sign_in_link("not a url"), "not a url");
    }

    fn answer_once(status: &'static str, header: &'static str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let _ = write!(stream, "HTTP/1.1 {status}\r\n{header}content-length: 2\r\nconnection: close\r\n\r\n{{}}");
        });
        format!("http://{address}")
    }

    #[tokio::test]
    async fn only_a_stamped_2xx_acknowledges_a_revoke() {
        let at = |base: String| Endpoints { token_url: base, ..endpoints().unwrap() };
        let outcome = |status, header| async move { revoke(&at(answer_once(status, header)), "rt", None).await };
        assert_eq!(outcome("200 OK", "request-id: req_01abc\r\n").await, RevokeOutcome::Acknowledged);
        assert_eq!(outcome("200 OK", "request-id: abc\r\n").await, RevokeOutcome::NotRetryable);
        assert_eq!(outcome("503 Service Unavailable", "").await, RevokeOutcome::Retryable);
        assert_eq!(outcome("400 Bad Request", "").await, RevokeOutcome::NotRetryable);
        assert_eq!(
            revoke_unconfirmed_message(),
            "Logged out on this computer, but Anthropic didn't confirm the login was revoked. It may still work until you revoke it at https://claude.ai/settings/claude-code"
        );
    }

    fn refusal(status: u16, body: Value) -> RefreshRefusal {
        RefreshRefusal { status, body }
    }

    #[test]
    fn only_a_400_or_401_invalid_grant_marks_the_refresh_token_dead() {
        assert!(refusal(400, json!({"error": "invalid_grant"})).invalid_grant());
        assert!(refusal(401, json!({"error": {"type": "invalid_grant"}})).invalid_grant());
        assert!(!refusal(403, json!({"error": "invalid_grant"})).invalid_grant());
        assert!(!refusal(400, json!({"error": "invalid_scope"})).invalid_grant());
        assert!(!refusal(400, json!("invalid_grant")).invalid_grant());
        assert_eq!(refusal(400, json!({"error": "invalid_grant"})).to_string(), "Request failed with status code 400");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn expired_organization_login_never_selects_a_saved_console_key() {
        let console = keychain::service_for("");
        for plan in ["team", "enterprise", "pro"] {
            let record = json!({"claudeAiOauth":{
                "subscriptionType": plan, "accessToken": "expired", "expiresAt": 1, "scopes": ["user:inference"]
            }}).to_string();
            let service = console.clone();
            let _stub = keychain::stub_security(move |args, _| {
                let stdout = if args.last().copied() == Some(service.as_str()) { "fixture-console-key".into() } else { record.clone() };
                keychain::Run { exit: Some(0), timed_out: false, signalled: false, stdout, stderr: String::new() }
            });
            assert_eq!(stored_api_key().as_deref(), (plan == "pro").then_some("fixture-console-key"), "{plan}");
        }
    }

    #[test]
    fn only_an_ended_organization_login_blocks_implicit_console_billing() {
        for plan in ["team", "enterprise", "pro", "max"] {
            let mut root = json!({"claudeAiOauth":{"subscriptionType":plan,"refreshToken":"","accessToken":"","expiresAt":0}});
            assert_eq!(ended_organization_record(&root), matches!(plan, "team" | "enterprise"));
            root["claudeAiOauth"]["refreshToken"] = json!("renewable");
            assert!(!ended_organization_record(&root));
            root["claudeAiOauth"]["refreshToken"] = Value::Null;
            assert_eq!(ended_organization_record(&root), matches!(plan, "team" | "enterprise"));
            root["claudeAiOauth"]["expiresAt"] = json!(i64::MAX);
            assert!(!ended_organization_record(&root));
            root["claudeAiOauth"]["loginEnded"] = json!("time_limit");
            assert_eq!(ended_organization_record(&root), matches!(plan, "team" | "enterprise"));
        }
        assert!(!ended_organization_record(&json!({})));
    }

    #[test]
    fn remote_notification_hold_tracks_login_recovery() {
        let mut record = json!({"expiresAt": 100, "refreshToken": "renew", "refreshTokenExpiresAt": 120});
        assert!(!login_cannot_renew(&record, 101));
        assert!(login_cannot_renew(&record, 121));
        record["refreshToken"] = json!("");
        assert!(login_cannot_renew(&record, 101));
        record["expiresAt"] = json!(500);
        assert!(!login_cannot_renew(&record, 121));
    }

    #[test]
    fn an_expired_refresh_token_ends_the_login_for_its_time_limit() {
        let expired = refusal(400, json!({"error": "invalid_grant", "error_description": "Refresh token expired"}));
        let revoked = refusal(400, json!({"error": "invalid_grant", "error_description": "Refresh token revoked"}));
        assert!(expired.ended_by_time_limit());
        assert!(!revoked.ended_by_time_limit());
        assert!(!refusal(500, json!({"error": "invalid_grant", "error_description": "Refresh token expired"})).ended_by_time_limit());
    }

    fn verification_body() -> Value {
        json!({"type": "error", "error": {"type": "permission_error", "message": "Verify your email address before creating API keys: https://platform.claude.com/settings/account", "details": {"error_code": "verification_required"}}})
    }

    #[test]
    fn a_verification_required_refusal_keeps_the_servers_words() {
        assert_eq!(
            key_mint_failure(403, &verification_body()),
            KeyMintFailure::Verbatim("Verify your email address before creating API keys: https://platform.claude.com/settings/account".into())
        );
    }

    #[test]
    fn a_user_facing_refusal_keeps_the_servers_words() {
        let body = json!({"type": "error", "error": {"type": "invalid_request_error", "message": "This workspace cannot create API keys.", "details": {"error_visibility": "user_facing"}}});
        assert_eq!(key_mint_failure(400, &body), KeyMintFailure::Verbatim("This workspace cannot create API keys.".into()));
    }

    #[test]
    fn a_user_facing_refusal_without_words_says_so() {
        let body = json!({"type": "error", "error": {"type": "invalid_request_error", "message": "", "details": {"error_visibility": "user_facing"}}});
        assert_eq!(key_mint_failure(400, &body), KeyMintFailure::Verbatim(KEY_MINT_NO_REASON.into()));
    }

    #[test]
    fn a_server_error_reports_its_status() {
        assert_eq!(key_mint_failure(500, &json!({})), KeyMintFailure::Other("Request failed with status code 500".into()));
        let body = json!({"type": "error", "error": {"type": "api_error", "message": "boom"}});
        assert_eq!(key_mint_failure(500, &body), KeyMintFailure::Other("Request failed with status code 500".into()));
    }

    #[test]
    fn a_refusal_without_the_verification_marker_is_not_verbatim() {
        let mut body = verification_body();
        body["error"]["type"] = json!("invalid_request_error");
        assert_eq!(key_mint_failure(403, &body), KeyMintFailure::Other("Request failed with status code 403".into()));
    }

    #[test]
    fn an_api_message_collapses_whitespace() {
        assert_eq!(api_message_line("  too\tmany\n\nkeys  "), Some("too many keys".into()));
        assert_eq!(api_message_line(" \u{200b} "), None);
    }

    #[test]
    fn a_long_api_message_keeps_its_url_on_one_piece() {
        let text = format!("{} https://example.com/a/very/long/path", "word ".repeat(200));
        let line = api_message_line(text.trim()).unwrap();
        assert!(line.chars().count() <= API_MESSAGE_LIMIT);
        assert!(line.contains("https://example.com/a/very/long/path"));
    }

    fn incoming(account: &str, organization: Option<&str>) -> Identity {
        Identity { account_uuid: Some(account.into()), organization_uuid: organization.map(str::to_string) }
    }

    #[test]
    fn a_sign_in_takes_the_departing_account_off_and_trims_the_ended_login_record() {
        let mut root = json!({
            "oauthAccount": {"accountUuid": "a", "organizationUuid": "o"},
            "firstWeek": {"day": 1},
            "codeReviewOffer": {"shown": true},
            "promoCreditCheck": 1,
            "replacedEndedLogin": {"loginEnd": 5, "signIn": "tail"},
            "theme": "dark",
        });
        clear_departing_account(&mut root, &incoming("b", Some("o")));
        assert_eq!(root, json!({"replacedEndedLogin": {"loginEnd": 5}, "theme": "dark"}));
    }

    #[test]
    fn the_same_account_signing_in_again_keeps_its_first_week_and_review_offer() {
        let mut root = json!({
            "oauthAccount": {"accountUuid": "a", "organizationUuid": "o"},
            "firstWeek": {"day": 1},
            "codeReviewOffer": {"shown": true},
            "modelAccessCache": {},
        });
        clear_departing_account(&mut root, &incoming("a", Some("o")));
        assert_eq!(root, json!({"firstWeek": {"day": 1}, "codeReviewOffer": {"shown": true}}));
        let mut root = json!({"oauthAccount": {"accountUuid": "a", "organizationUuid": "o"}, "firstWeek": 1});
        clear_departing_account(&mut root, &incoming("a", Some("p")));
        assert_eq!(root, json!({}));
    }

    #[test]
    fn the_same_account_needs_an_account_and_matching_organizations() {
        assert!(incoming("a", Some("o")).same(&incoming("a", Some("o"))));
        assert!(incoming("a", Some("")).same(&incoming("a", None)));
        assert!(!incoming("a", None).same(&incoming("a", Some("o"))));
        assert!(!Identity::default().same(&Identity::default()));
    }

    #[test]
    fn a_config_holding_a_key_or_an_account_or_unreadable_still_holds_the_departing_login() {
        let dir = std::env::temp_dir().join(format!("claude-departing-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".claude.json");
        assert!(!departing_login_on_file(&path));
        for (text, held) in [
            (r#"{"theme":"dark"}"#, false),
            (r#"{"primaryApiKey":null}"#, true),
            (r#"{"oauthAccount":{}}"#, true),
            ("{not json", true),
            ("[]", true),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(departing_login_on_file(&path), held, "{text}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn a_claude_ai_refresh_asks_for_the_current_scopes_and_keeps_project_ones() {
        let held = Stored { scopes: strings(&["user:inference", "user:projects:read", "org:create_api_key"]), ..Default::default() };
        let (scopes, retry) = refresh_request_scopes(&held);
        assert_eq!(
            scopes,
            strings(&["user:profile", "user:inference", "user:sessions:claude_code", "user:mcp_servers", "user:file_upload", "user:plugins", "user:projects:read"])
        );
        assert!(retry);
        let subscription = Stored { scopes: strings(&["user:profile"]), subscription_type: Some("pro".into()), ..Default::default() };
        assert!(!refresh_request_scopes(&subscription).1);
        let other_client = Stored { scopes: strings(&["user:inference"]), client_id: Some("c".into()), ..Default::default() };
        assert_eq!(refresh_request_scopes(&other_client), (strings(&["user:inference"]), false));
        assert!(refusal(400, json!({"error": "invalid_scope"})).invalid_scope());
        assert!(!refusal(401, json!({"error": "invalid_scope"})).invalid_scope());
    }

    #[test]
    fn sign_in_asks_for_the_privacy_scope() {
        assert_eq!(
            sign_in_scopes(),
            strings(&[
                "org:create_api_key",
                "user:profile",
                "user:inference",
                "user:sessions:claude_code",
                "user:mcp_servers",
                "user:file_upload",
                "user:plugins",
                "user:privacy_consents:write",
            ])
        );
    }

    static HELD_REFRESH_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn exit_waits_for_a_held_refresh_up_to_its_bound() {
        let _serial = HELD_REFRESH_TESTS.lock().await;
        assert!(wait_for_held_refresh_at_exit(1).await);
        let hold = RefreshHold::take();
        let started = std::time::Instant::now();
        assert!(!wait_for_held_refresh(50).await);
        assert!(started.elapsed() >= std::time::Duration::from_millis(50));
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            drop(hold);
        });
        assert!(wait_for_held_refresh_at_exit(1).await);
        release.await.unwrap();
        assert_eq!(HELD_REFRESHES.load(std::sync::atomic::Ordering::SeqCst), 0);
        let hold = RefreshHold::take();
        let started = std::time::Instant::now();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            drop(hold);
        });
        assert!(relaunch_refresh_wait());
        assert!(started.elapsed() >= std::time::Duration::from_millis(30));
        release.join().unwrap();
    }

    #[tokio::test]
    async fn a_locked_keychain_refuses_the_write_check_and_holds_the_refresh_back() {
        let _serial = HELD_REFRESH_TESTS.lock().await;
        let refresh = format!("rt-locked-{}", uuid::Uuid::new_v4());
        let record = json!({"claudeAiOauth": {
            "accessToken": "at-locked",
            "refreshToken": refresh,
            "expiresAt": 4_102_444_800_000i64,
            "scopes": ["user:inference", "user:profile"],
            "subscriptionType": "max",
        }})
        .to_string();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
        let seen = calls.clone();
        let _stub = keychain::stub_security(move |args, input| {
            seen.borrow_mut().push(format!("{} {}", args.join(" "), input.unwrap_or_default()));
            let answer = |exit, stdout: &str| keychain::Run { exit: Some(exit), timed_out: false, signalled: false, stdout: stdout.to_string(), stderr: String::new() };
            match args {
                ["find-generic-password", .., "-w", "-s", _] => answer(0, &record),
                ["find-generic-password", ..] => answer(0, "keychain: \"/Users/test/Library/Keychains/login.keychain-db\"\nclass: \"genp\"\n"),
                ["-i"] => answer(36, ""),
                _ => answer(1, ""),
            }
        });
        assert_eq!(renew_refused("at-locked", false).await, (false, Some(RefreshOutcome::StoreWriteRefused)));
        let checks = calls.borrow().iter().filter(|call| call.starts_with("-i ") && call.contains("Claude Code-write-check")).count();
        assert!(checks >= 1);
        assert!(!calls.borrow().iter().any(|call| call.starts_with("delete-generic-password")));
        let asked = calls.borrow().len();
        assert_eq!(renew_refused("at-locked", false).await, (false, Some(RefreshOutcome::StoreWriteRefused)));
        assert!(!calls.borrow()[asked..].iter().any(|call| call.starts_with("-i ")));
        assert_eq!(renew_refused("at-older", false).await, (true, None));
    }

    #[test]
    fn a_login_save_failure_names_its_fault_and_remedy() {
        let file = |code| Some(SaveFault { at: "file", code });
        assert_eq!(
            login_not_saved_text(None, true, true, "/c", true),
            "Couldn't confirm that your login was saved. If your Mac's keychain is locked, unlock it (for example, run `security unlock-keychain`). Make sure Claude Code can write to its config directory (~/.claude by default) and its credential store, then log in again."
        );
        assert_eq!(
            login_not_saved_text(None, false, true, "/c", true),
            "Couldn't save your login. Make sure Claude Code can write to its config directory (~/.claude by default) and its credential store, then log in again."
        );
        assert_eq!(
            login_not_saved_text(file("ENOSPC"), false, true, "/c", false),
            "Couldn't confirm that your login was saved. The disk that holds /c is full (ENOSPC). Free up space, then log in again."
        );
        assert_eq!(
            login_not_saved_text(file("EDQUOT"), false, true, "/c", true),
            "Couldn't save your login. Your quota on the disk that holds /c is full (EDQUOT). Free up space, then log in again."
        );
        let sep = std::path::MAIN_SEPARATOR;
        assert_eq!(
            login_not_saved_text(file("EACCES"), false, true, "/c", true),
            format!("Couldn't save your login. Claude Code can't write to /c{sep}.credentials.json (EACCES). Make sure it's a file you own and can write to, and that nothing else blocks it (a sandbox, security software, another program, a read-only or immutable flag, or its drive), then log in again.")
        );
        assert_eq!(
            login_not_saved_text(Some(SaveFault { at: "folder", code: "EIO" }), false, true, "/c", true),
            "Couldn't save your login. Claude Code can't write to /c (EIO). Check the drive it's on and that no other program has it open, then log in again."
        );
        assert_eq!(
            login_not_saved_text(Some(SaveFault { at: "lock", code: "ELOCKED" }), false, true, "/c", true),
            format!("Couldn't save your login. /c{sep}.storage-write.lock is blocking the save (ELOCKED). Try again in a minute. If it keeps happening, stop Claude Code everywhere it uses your config directory (other sessions, background agents, editors, the desktop app, and other computers) and delete the lock, then log in again.")
        );
        assert_eq!(
            login_not_saved_text(Some(SaveFault { at: "lock", code: "EACCES" }), false, true, "/c", true),
            format!("Couldn't save your login. /c{sep}.storage-write.lock is blocking the save (EACCES). Delete it, then log in again.")
        );
        assert_eq!(
            login_not_saved_text(file("EACCES"), false, true, "", true),
            "Couldn't save your login. CLAUDE_CONFIG_DIR is set but empty. Unset it or set it to a folder you can write to, then log in again."
        );
    }

    #[test]
    fn a_logout_keeps_only_the_device_identity() {
        let record = json!({
            "claudeAiOauth": {"accessToken": "a"},
            "mcpOAuth": {"srv": {"accessToken": "m"}},
            "pluginSecrets": {"p": "s"},
            "coworkRemoteDevice": {"id": "dev-1"},
        });
        assert_eq!(logout_carry(&record), Some(json!({"coworkRemoteDevice": {"id": "dev-1"}})));
        assert_eq!(logout_carry(&json!({"mcpOAuth": {}, "coworkRemoteDevice": {}})), None);
        assert_eq!(logout_carry(&json!({"claudeAiOauth": {}})), None);
    }

    #[test]
    fn a_relogin_prunes_anthropic_sign_ins_and_keeps_the_rest() {
        let record = || {
            json!({
                "claudeAiOauth": {"accessToken": "a"},
                "hybridOauth": {}, "chatHistoryOauth": {}, "trustedDeviceByAccount": {}, "cloudSessionsSignInEnded": true,
                "mcpOAuth": {"srv": {}}, "pluginSecrets": {}, "coworkRemoteDevice": {"id": "d"},
            })
        };
        let mut kept = record();
        relogin_prune(&mut kept, true);
        assert_eq!(kept, json!({"claudeAiOauth": {"accessToken": "a"}, "mcpOAuth": {"srv": {}}, "pluginSecrets": {}, "coworkRemoteDevice": {"id": "d"}}));
        let mut dropped = record();
        relogin_prune(&mut dropped, false);
        assert_eq!(dropped, json!({"mcpOAuth": {"srv": {}}, "pluginSecrets": {}, "coworkRemoteDevice": {"id": "d"}}));
    }

    #[test]
    fn the_sign_in_end_warning_counts_to_the_window_it_can_end_in() {
        let end = 1_796_860_800_000;
        assert_eq!(
            expiry_warning_text(end, 1_796_472_000_000).as_deref(),
            Some("Warning: this sign-in ends between 2026-12-07 and 2026-12-10 (in 2 days at the earliest). Renewing it does not move those dates. Run claude auth login before then, or use claude setup-token for unattended jobs.\n")
        );
        assert!(expiry_warning_text(end, 1_796_598_000_000).unwrap().contains("(in 1 day at the earliest)"));
        assert_eq!(
            expiry_warning_text(end, 1_796_605_200_000).as_deref(),
            Some("Warning: this sign-in can end at any time from now until 2026-12-10. Renewing it does not move that date. Run claude auth login now, or use claude setup-token for unattended jobs.\n")
        );
        assert_eq!(
            expiry_warning_text(end, 1_796_860_801_000).as_deref(),
            Some("Warning: this sign-in may have ended between 2026-12-07 and 2026-12-10. If requests are refused, run claude auth login, or use claude setup-token for unattended jobs.\n")
        );
        assert_eq!(expiry_warning_text(end, 1_795_910_400_000), None);
        assert_eq!(sign_in_end_line_text(end, 1_795_910_400_000), "Sign-in ends: between 2026-12-07 and 2026-12-10 (2026-12-10T00:00:00.000Z)");
        assert_eq!(sign_in_end_line_text(end, 1_796_605_200_000), "Sign-in ends: any day now, by 2026-12-10 (2026-12-10T00:00:00.000Z)");
        assert_eq!(sign_in_end_line_text(end, 1_796_860_801_000), "Sign-in may have ended: between 2026-12-07 and 2026-12-10 (2026-12-10T00:00:00.000Z)");
    }

    #[test]
    fn only_a_refreshable_login_with_a_credible_end_has_one() {
        let now = 1_796_472_000_000;
        let stored = |refresh: Option<&str>, expires_at: Option<i64>, refresh_expires_at: Option<i64>| Stored {
            access_token: "a".into(),
            refresh_token: refresh.map(str::to_string),
            expires_at,
            refresh_expires_at,
            scopes: vec![],
            client_id: None,
            subscription_type: None,
            plan_display_name: None,
            rate_limit_tier: None,
            email: None,
            organization_uuid: None,
            organization_name: None,
        };
        let end = 1_796_860_800_000;
        assert_eq!(sign_in_end(&stored(Some("r"), Some(now + 3_600_000), Some(end)), now), Some(end));
        assert_eq!(sign_in_end(&stored(None, Some(now), Some(end)), now), None);
        assert_eq!(sign_in_end(&stored(Some("r"), Some(end + 4 * DAY_MS), Some(end)), now), None);
        assert_eq!(sign_in_end(&stored(Some("r"), None, Some(1_000)), now), None);
    }

    #[test]
    fn the_ant_profile_warning_names_the_billed_console_organization() {
        assert_eq!(
            ant_profile_warning_text(&console_organization(Some("Acme  \"Corp\""))),
            "Warning: the claude.ai login on this machine has ended. This run uses the sign-in from ant auth login instead, and its usage is billed to \u{201c}Acme 'Corp'\u{201d} (Claude Console). Run claude auth login to sign in again. To keep using the sign-in from ant auth login without this warning, run claude auth logout. That removes the ended login and the other credentials Claude Code has saved, such as MCP server logins and plugin secrets.\n"
        );
        assert_eq!(console_organization(Some(" \u{b7} ")), "your Claude Console organization");
        assert_eq!(console_organization(None), "your Claude Console organization");
    }

    #[test]
    fn a_third_party_session_refuses_the_console_sign_in() {
        assert!(third_party_refusal("firstParty").is_none());
        let refusal = third_party_refusal("vertex").unwrap();
        assert_eq!(refusal.message, "This session uses Google Vertex AI, which does not use Anthropic Console sign-in.");
        assert_eq!(refusal.class, "third_party_provider");
    }

    #[test]
    fn a_refused_or_unanswered_sign_in_request_says_what_to_do() {
        let token_url = "https://platform.claude.com/v1/oauth/token";
        assert_eq!(
            sign_in_request_text(Some(400), false, None, None, token_url),
            "The sign-in service couldn't finish signing you in (HTTP 400). Sign in again, and contact support if it keeps failing."
        );
        for status in [408, 409, 429, 500, 503] {
            assert_eq!(
                sign_in_request_text(Some(status), false, None, None, token_url),
                format!("The sign-in service couldn't finish signing you in (HTTP {status}). Try again in a moment.")
            );
        }
        assert_eq!(
            sign_in_request_text(None, true, Some("ECONNABORTED"), None, token_url),
            "Couldn't get an answer from the sign-in service (timed out). Check your internet connection, then try again."
        );
        assert_eq!(
            sign_in_request_text(None, false, Some("ECONNREFUSED"), Some("HTTPS_PROXY"), token_url),
            "Couldn't get an answer from the sign-in service (ECONNREFUSED). Check that the proxy set in HTTPS_PROXY allows connections to platform.claude.com, then try again."
        );
        assert_eq!(
            sign_in_request_text(None, false, None, None, token_url),
            "Couldn't get an answer from the sign-in service. Check your internet connection, then try again."
        );

        let env = |pairs: Vec<(&'static str, &'static str)>| move |name: &str| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| value.to_string());
        assert_eq!(sign_in_proxy(token_url, &env(vec![])), None);
        assert_eq!(sign_in_proxy(token_url, &env(vec![("HTTP_PROXY", "http://p:3128"), ("https_proxy", "")])), Some("HTTP_PROXY"));
        assert_eq!(sign_in_proxy(token_url, &env(vec![("HTTPS_PROXY", "http://p:3128"), ("https_proxy", "http://q:3128")])), Some("https_proxy"));
        for exempt in ["*", ".claude.com", "PLATFORM.claude.com", "platform.claude.com:443", "a.example,claude.com platform.claude.com"] {
            assert_eq!(sign_in_proxy(token_url, &env(vec![("HTTPS_PROXY", "http://p:3128"), ("NO_PROXY", exempt)])), None, "{exempt}");
        }
        for kept in ["claude.com", "platform.claude.com:8443", "other.example"] {
            assert_eq!(sign_in_proxy(token_url, &env(vec![("HTTPS_PROXY", "http://p:3128"), ("no_proxy", kept)])), Some("HTTPS_PROXY"), "{kept}");
        }

        let refused = anyhow::Error::new(RefreshRefusal { status: 401, body: json!({}) });
        assert_eq!(
            sign_in_request_message(&refused).as_deref(),
            Some("The sign-in service couldn't finish signing you in (HTTP 401). Sign in again, and contact support if it keeps failing.")
        );
        assert_eq!(sign_in_request_message(&anyhow!("Token response did not include an access token")), None);
    }

    #[tokio::test]
    async fn a_refused_connection_is_an_unanswered_sign_in_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/v1/oauth/token", listener.local_addr().unwrap().port());
        drop(listener);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let error = client.post(&url).send().await.unwrap_err();
        let failure = UnansweredRequest::new(&error, &url, SIGN_IN_REQUEST_TIMEOUT);
        assert_eq!(failure.code, Some("ECONNREFUSED"));
        assert!(!failure.timed_out);
        assert!(failure.message.starts_with("connect ECONNREFUSED 127.0.0.1:"), "{}", failure.message);
    }
}
