use anyhow::{anyhow, Result};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::Duration;

use super::{storage, Body, FlowHooks, MetadataInvalid};
use crate::mcp::ServerConfig;

const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const EXPIRY_SKEW_MS: i64 = 60_000;

const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";

#[derive(Clone, Debug, PartialEq)]
pub struct IdpConfig {
    pub issuer: String,
    pub client_id: String,
    pub callback_port: Option<u16>,
}

pub fn idp_config() -> Option<IdpConfig> {
    let cwd = std::env::current_dir().unwrap_or_default();
    let value = crate::config::skills_settings(&cwd).get("xaaIdp").cloned()?;
    Some(IdpConfig {
        issuer: value.get("issuer")?.as_str()?.to_string(),
        client_id: value.get("clientId")?.as_str()?.to_string(),
        callback_port: value.get("callbackPort").and_then(Value::as_u64).and_then(|port| u16::try_from(port).ok()),
    })
}

pub fn issuer_key(issuer: &str) -> String {
    match reqwest::Url::parse(issuer) {
        Ok(mut url) => {
            let path = url.path().trim_end_matches('/').to_string();
            url.set_path(&path);
            url.to_string()
        }
        Err(_) => issuer.trim_end_matches('/').to_string(),
    }
}

use crate::util::now_ms_i64 as now_ms;

fn log(server: &str, message: &str) {
    crate::skills::debug_log_line(&format!("MCP server \"{server}\": {message}"));
}

fn stored_map(field: &str) -> Map<String, Value> {
    storage::read().get(field).and_then(Value::as_object).cloned().unwrap_or_default()
}

fn mutate_map(field: &str, edit: impl FnOnce(&mut Map<String, Value>) -> bool) -> Result<bool> {
    storage::mutate(|root| {
        let Some(object) = root.as_object_mut() else { return false };
        let mut map = object.get(field).and_then(Value::as_object).cloned().unwrap_or_default();
        if !edit(&mut map) {
            return false;
        }
        object.insert(field.to_string(), Value::Object(map));
        true
    })
}

pub fn cached_id_token(issuer: &str) -> Option<String> {
    let entry = stored_map("mcpXaaIdp").get(&issuer_key(issuer)).cloned()?;
    let expires_at = entry.get("expiresAt").and_then(Value::as_i64)?;
    if expires_at - now_ms() <= EXPIRY_SKEW_MS {
        return None;
    }
    entry.get("idToken").and_then(Value::as_str).map(str::to_string)
}

fn cache_id_token(issuer: &str, id_token: &str, expires_at: i64) -> Result<()> {
    let key = issuer_key(issuer);
    mutate_map("mcpXaaIdp", |map| {
        map.insert(key, json!({ "idToken": id_token, "expiresAt": expires_at }));
        true
    })
    .map(drop)
}

fn jwt_expiry(token: &str) -> Option<i64> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1].trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&payload).ok()?;
    claims.get("exp").and_then(Value::as_f64).map(|exp| exp as i64)
}

pub fn save_id_token_from_jwt(issuer: &str, id_token: &str) -> Result<i64> {
    let expires_at = jwt_expiry(id_token).map(|exp| exp * 1000).unwrap_or_else(|| now_ms() + 3_600_000);
    cache_id_token(issuer, id_token, expires_at)?;
    Ok(expires_at)
}

pub fn clear_id_token(issuer: &str) {
    let key = issuer_key(issuer);
    let _ = mutate_map("mcpXaaIdp", |map| map.shift_remove(&key).is_some());
}

pub fn save_client_secret(issuer: &str, secret: &str) -> Result<(), String> {
    let key = issuer_key(issuer);
    mutate_map("mcpXaaIdpConfig", |map| {
        map.insert(key, json!({ "clientSecret": secret }));
        true
    })
    .map(drop)
    .map_err(|error| error.to_string())
}

pub fn client_secret(issuer: &str) -> Option<String> {
    stored_map("mcpXaaIdpConfig").get(&issuer_key(issuer))?.get("clientSecret")?.as_str().map(str::to_string)
}

pub fn clear_client_secret(issuer: &str) {
    let key = issuer_key(issuer);
    let _ = mutate_map("mcpXaaIdpConfig", |map| map.shift_remove(&key).is_some());
}

fn shown(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.to_string()
        }
        Err(_) => url.to_string(),
    }
}

fn bare(url: &str) -> String {
    reqwest::Url::parse(url).map(|parsed| parsed.to_string()).unwrap_or_else(|_| url.to_string()).trim_end_matches('/').to_string()
}

async fn request(method: reqwest::Method, url: &reqwest::Url, headers: &[(&str, String)], body: &Body) -> Result<super::Answer> {
    let client = super::http_client();
    super::fetch(&client, &ServerConfig::default(), method, url, headers, body).await
}

fn zod_message(error: &MetadataInvalid) -> String {
    let path: Vec<Value> = error.path.split('.').filter(|part| !part.is_empty()).map(|part| part.parse::<u64>().map_or_else(|_| json!(part), |index| json!(index))).collect();
    let issue = match error.message.strip_prefix("Invalid input: expected ") {
        Some(rest) => {
            let expected = rest.split(',').next().unwrap_or("");
            json!({ "expected": expected, "code": "invalid_type", "path": path, "message": error.message })
        }
        None => json!({ "code": "custom", "path": path, "message": error.message }),
    };
    serde_json::to_string_pretty(&json!([issue])).unwrap_or_default()
}

pub async fn oidc_discovery(issuer: &str) -> Result<Value> {
    let base = if issuer.ends_with('/') { issuer.to_string() } else { format!("{issuer}/") };
    let Some(url) = reqwest::Url::parse(&base).ok().and_then(|base| base.join(".well-known/openid-configuration").ok()) else {
        return Err(anyhow!("XAA IdP: OIDC discovery failed: issuer is not a valid URL: {}", shown(issuer)));
    };
    let answer = request(reqwest::Method::GET, &url, &[("Accept", "application/json".to_string())], &Body::Empty).await?;
    if !answer.ok() {
        return Err(anyhow!("XAA IdP: OIDC discovery failed: HTTP {} at {}", answer.status, shown(url.as_str())));
    }
    let metadata: Value = serde_json::from_str(&answer.body).map_err(|_| anyhow!("XAA IdP: OIDC discovery returned non-JSON at {} (captive portal or proxy?)", shown(url.as_str())))?;
    if let Err(error) = super::check_as_metadata(&metadata, true) {
        let message = error.downcast_ref::<MetadataInvalid>().map(zod_message).unwrap_or_else(|| error.to_string());
        return Err(anyhow!("XAA IdP: invalid OIDC metadata: {message}"));
    }
    let token_endpoint = metadata.get("token_endpoint").and_then(Value::as_str).unwrap_or("");
    if reqwest::Url::parse(token_endpoint).map_or(true, |url| url.scheme() != "https") {
        return Err(anyhow!("XAA IdP: refusing non-HTTPS token endpoint: {}", shown(token_endpoint)));
    }
    Ok(metadata)
}

pub struct LoginRequest {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub callback_port: Option<u16>,
    pub on_authorization_url: Arc<dyn Fn(String) + Send + Sync>,
    pub skip_browser_open: bool,
    pub cancel: Option<Arc<tokio::sync::Notify>>,
}

enum Callback {
    Code { code: String, iss: Option<String> },
    Failed(String),
}

fn query_value(url: &reqwest::Url, key: &str) -> Option<String> {
    url.query_pairs().find(|(name, _)| name == key).map(|(_, value)| value.into_owned())
}

async fn callback_connection(mut socket: tokio::net::TcpStream, state: &str) -> Option<Callback> {
    use tokio::io::AsyncWriteExt;
    let head = super::read_request_head(&mut socket).await?;
    let target = head.lines().next()?.split_whitespace().nth(1)?.to_string();
    let url = reqwest::Url::parse("http://localhost").ok()?.join(&target).ok()?;
    let respond = |status: &str, page: Option<String>| {
        let body = page.unwrap_or_default();
        let kind = if body.is_empty() { "" } else { "Content-Type: text/html\r\n" };
        format!("HTTP/1.1 {status}\r\n{kind}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    };
    if url.path() != "/callback" {
        let _ = socket.write_all(respond("404 Not Found", None).as_bytes()).await;
        return None;
    }
    let failed = |message: &str, detail: Option<&str>| Some(super::callback_page(false, "Sign-in failed", message, detail));
    let (status, page, outcome) = if let Some(error) = query_value(&url, "error") {
        let description = query_value(&url, "error_description");
        let detail = format!("{error}: {}", description.clone().unwrap_or_default());
        let message = match description {
            Some(description) => format!("XAA IdP: {error} \u{2014} {description}"),
            None => format!("XAA IdP: {error}"),
        };
        ("400 Bad Request", failed("Close this tab and try again from Claude Code.", Some(&detail)), Callback::Failed(message))
    } else if query_value(&url, "state").as_deref() != Some(state) {
        ("400 Bad Request", failed("State mismatch. Close this tab and try again.", None), Callback::Failed("XAA IdP: state mismatch (possible CSRF)".into()))
    } else if let Some(code) = query_value(&url, "code").filter(|code| !code.is_empty()) {
        let page = super::callback_page(true, "Sign-in complete", "You can close this tab and return to Claude Code.", None);
        ("200 OK", Some(page), Callback::Code { code, iss: query_value(&url, "iss") })
    } else {
        ("400 Bad Request", failed("No authorization code received. Close this tab and try again.", None), Callback::Failed("XAA IdP: callback missing code".into()))
    };
    let _ = socket.write_all(respond(status, page).as_bytes()).await;
    let _ = socket.shutdown().await;
    Some(outcome)
}

async fn await_callback(port: u16, state: &str, cancel: Option<Arc<tokio::sync::Notify>>, on_listening: impl FnOnce()) -> Result<(String, Option<String>)> {
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            let finder = if cfg!(windows) { format!("netstat -ano | findstr :{port}") } else { format!("lsof -ti:{port} -sTCP:LISTEN") };
            return Err(anyhow!("XAA IdP: callback port {port} is already in use. Run `{finder}` to find the holder."));
        }
        Err(error) => return Err(anyhow!("XAA IdP: callback server failed: {error}")),
    };
    on_listening();
    let wait = async {
        loop {
            let Ok((socket, _)) = listener.accept().await else { continue };
            match callback_connection(socket, state).await {
                Some(Callback::Code { code, iss }) => return Ok((code, iss)),
                Some(Callback::Failed(message)) => return Err(anyhow!(message)),
                None => {}
            }
        }
    };
    let cancelled = async {
        match &cancel {
            Some(cancel) => cancel.notified().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        outcome = wait => outcome,
        _ = cancelled => Err(anyhow!("XAA IdP: login cancelled")),
        _ = tokio::time::sleep(LOGIN_TIMEOUT) => Err(anyhow!("XAA IdP: login timed out")),
    }
}

fn client_auth(metadata: &Value, client_id: &str, secret: Option<&str>, params: &mut Vec<(String, String)>, headers: &mut Vec<(&'static str, String)>) {
    let supported: Option<Vec<&str>> = metadata.get("token_endpoint_auth_methods_supported").and_then(Value::as_array).map(|methods| methods.iter().filter_map(Value::as_str).collect());
    let method = match (secret, &supported) {
        (None, _) => "none",
        (Some(_), None) => "client_secret_basic",
        (Some(_), Some(methods)) if methods.contains(&"client_secret_basic") => "client_secret_basic",
        (Some(_), Some(methods)) if methods.contains(&"client_secret_post") => "client_secret_post",
        (Some(_), Some(_)) => "none",
    };
    match (method, secret) {
        ("client_secret_basic", Some(secret)) => {
            let credentials = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", super::url_component(client_id), super::url_component(secret)));
            headers.push(("Authorization", format!("Basic {credentials}")));
        }
        ("client_secret_post", Some(secret)) => {
            params.push(("client_id".into(), client_id.to_string()));
            params.push(("client_secret".into(), secret.to_string()));
        }
        _ => params.push(("client_id".into(), client_id.to_string())),
    }
}

fn check_response_issuer(metadata: &Value, iss: Option<&str>) -> Result<(), (String, Option<String>)> {
    let Some(expected) = metadata.get("issuer").and_then(Value::as_str) else { return Ok(()) };
    match iss {
        None if metadata.get("authorization_response_iss_parameter_supported") == Some(&Value::Bool(true)) => Err((expected.to_string(), None)),
        Some(received) if received != expected => Err((expected.to_string(), Some(received.to_string()))),
        _ => Ok(()),
    }
}

fn js_quoted(value: Option<&str>) -> String {
    value.map_or_else(|| "undefined".to_string(), |value| serde_json::to_string(value).unwrap_or_default())
}

pub async fn acquire_id_token(login: LoginRequest) -> Result<String> {
    if let Some(token) = cached_id_token(&login.issuer) {
        log("xaa", &format!("Using cached id_token for {}", shown(&login.issuer)));
        return Ok(token);
    }
    log("xaa", &format!("No cached id_token for {}; starting OIDC login", shown(&login.issuer)));
    let metadata = oidc_discovery(&login.issuer).await?;
    let port = match login.callback_port {
        Some(port) => port,
        None => super::pick_port(None)?,
    };
    let redirect = format!("http://localhost:{port}/callback");
    let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(super::random_bytes::<32>()?);
    let mut authorize = reqwest::Url::parse(metadata.get("authorization_endpoint").and_then(Value::as_str).unwrap_or(""))?;
    let types = metadata.get("response_types_supported").and_then(Value::as_array).cloned().unwrap_or_default();
    if !types.iter().any(|kind| kind.as_str() == Some("code")) {
        return Err(anyhow!("Incompatible auth server: does not support response type code"));
    }
    if let Some(methods) = metadata.get("code_challenge_methods_supported").and_then(Value::as_array) {
        if !methods.iter().any(|method| method.as_str() == Some("S256")) {
            return Err(anyhow!("Incompatible auth server: does not support code challenge method S256"));
        }
    }
    let (verifier, challenge) = super::pkce()?;
    authorize
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &login.client_id)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("redirect_uri", &redirect)
        .append_pair("state", &state)
        .append_pair("scope", "openid");
    let url = authorize.to_string();
    let announce = login.on_authorization_url.clone();
    let skip = login.skip_browser_open;
    let (code, iss) = await_callback(port, &state, login.cancel.clone(), move || {
        announce(url.clone());
        if !skip {
            log("xaa", "Opening browser to IdP authorization endpoint");
            super::open_browser(&url);
        }
    })
    .await?;
    if let Err((expected, received)) = check_response_issuer(&metadata, iss.as_deref()) {
        if !crate::mcp::negotiation::v1_compat() {
            return Err(anyhow!(
                "Issuer mismatch in authorization response (RFC 9207): expected {}, received {}",
                js_quoted(Some(&expected)),
                js_quoted(received.as_deref())
            ));
        }
        let cut = |text: &str| -> String { shown(text).chars().take(100).collect() };
        log(
            "xaa",
            &format!(
                "Issuer mismatch in the IdP's authorization response (expected {}, received {}). Sign-in continues, because MCP_SDK_GENERATION=v1 turns this check off.",
                cut(&expected),
                received.as_deref().map_or_else(|| "no issuer".to_string(), cut)
            ),
        );
    }
    let endpoint = reqwest::Url::parse(metadata.get("token_endpoint").and_then(Value::as_str).unwrap_or(""))?;
    let mut params = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code),
        ("code_verifier".to_string(), verifier),
        ("redirect_uri".to_string(), redirect),
    ];
    let mut headers: Vec<(&'static str, String)> = vec![("Content-Type", "application/x-www-form-urlencoded".to_string()), ("Accept", "application/json".to_string())];
    client_auth(&metadata, &login.client_id, login.client_secret.as_deref(), &mut params, &mut headers);
    let answer = request(reqwest::Method::POST, &endpoint, &headers, &Body::Form(params)).await?;
    if !answer.ok() {
        return Err(super::oauth_error(&answer));
    }
    let tokens = super::parse_json(&answer)?;
    if !super::is_token_response(&tokens) {
        return Err(super::oauth_error(&answer));
    }
    let Some(id_token) = tokens.get("id_token").and_then(Value::as_str).map(str::to_string) else {
        return Err(anyhow!("XAA IdP: token response missing id_token (check scope=openid)"));
    };
    let expires_at = jwt_expiry(&id_token)
        .map(|exp| exp * 1000)
        .unwrap_or_else(|| now_ms() + tokens.get("expires_in").and_then(Value::as_i64).unwrap_or(3600) * 1000);
    match cache_id_token(&login.issuer, &id_token, expires_at) {
        Ok(()) => {
            let at = chrono::DateTime::from_timestamp_millis(expires_at).map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)).unwrap_or_default();
            log("xaa", &format!("Cached id_token for {} (expires {at})", shown(&login.issuer)));
        }
        Err(error) => log("xaa", &format!("id_token cache write failed: {error}")),
    }
    Ok(id_token)
}

#[derive(Debug)]
struct ExchangeError {
    message: String,
    clears_id_token: bool,
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExchangeError {}

fn redacted(text: &str) -> String {
    static SECRET: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#""(access_token|refresh_token|id_token|assertion|subject_token|client_secret)"\s*:\s*"[^"]*""#).expect("secret field pattern")
    });
    SECRET.replace_all(text, r#""$1":"[REDACTED]""#).into_owned()
}

fn first_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn failure_label(error: &anyhow::Error) -> String {
    let message = error.to_string();
    if let Some(status) = message.strip_prefix("HTTP ").and_then(|rest| rest.get(..3)).filter(|status| status.bytes().all(|b| b.is_ascii_digit())) {
        if message.as_bytes().get(8) == Some(&b' ') {
            return format!("HTTP {status}");
        }
    }
    if error.downcast_ref::<MetadataInvalid>().is_some() {
        "ZodError".into()
    } else if error.downcast_ref::<reqwest::Error>().is_some() || message.contains("error sending request") {
        "TypeError".into()
    } else {
        "Error".into()
    }
}

async fn discover_resource(server_url: &str) -> Result<(String, Vec<String>)> {
    let client = super::http_client();
    let metadata = super::fetch_resource_metadata(&client, &ServerConfig::default(), server_url, None)
        .await
        .map_err(|error| anyhow!("XAA: PRM discovery failed for {} ({})", shown(server_url), failure_label(&error)))?;
    let resource = metadata.get("resource").and_then(Value::as_str).filter(|resource| !resource.is_empty());
    let servers: Vec<String> = metadata.get("authorization_servers").and_then(Value::as_array).map(|list| list.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
    let (Some(resource), Some(_)) = (resource, servers.first()) else {
        return Err(anyhow!("XAA: PRM discovery failed: PRM missing resource or authorization_servers"));
    };
    if bare(resource) != bare(server_url) {
        return Err(anyhow!("XAA: PRM discovery failed: PRM resource mismatch: expected {}, got {}", shown(server_url), shown(resource)));
    }
    Ok((resource.to_string(), servers))
}

async fn discover_authorization_server(issuer: &str) -> Result<Value> {
    let client = super::http_client();
    let metadata = super::fetch_as_metadata(&client, &ServerConfig::default(), issuer)
        .await
        .map_err(|error| anyhow!("XAA: AS metadata discovery failed ({})", failure_label(&error)))?;
    let usable = metadata.filter(|metadata| {
        metadata.get("issuer").and_then(Value::as_str).is_some_and(|issuer| !issuer.is_empty())
            && metadata.get("token_endpoint").and_then(Value::as_str).is_some_and(|endpoint| !endpoint.is_empty())
    });
    let Some(metadata) = usable else {
        return Err(anyhow!("XAA: AS metadata discovery failed: no valid metadata at {}", shown(issuer)));
    };
    let found = metadata.get("issuer").and_then(Value::as_str).unwrap_or("");
    if bare(found) != bare(issuer) {
        return Err(anyhow!("XAA: AS metadata discovery failed: issuer mismatch: expected {}, got {}", shown(issuer), shown(found)));
    }
    let endpoint = metadata.get("token_endpoint").and_then(Value::as_str).unwrap_or("");
    if reqwest::Url::parse(endpoint).map_or(true, |url| url.scheme() != "https") {
        return Err(anyhow!("XAA: refusing non-HTTPS token endpoint: {}", shown(endpoint)));
    }
    Ok(metadata)
}

async fn exchange_for_id_jag(token_endpoint: &str, audience: &str, resource: &str, id_token: &str, client_id: &str, client_secret: Option<&str>) -> Result<String> {
    let endpoint = reqwest::Url::parse(token_endpoint)?;
    let mut params = vec![
        ("grant_type".to_string(), TOKEN_EXCHANGE.to_string()),
        ("requested_token_type".to_string(), ID_JAG.to_string()),
        ("audience".to_string(), audience.to_string()),
        ("resource".to_string(), resource.to_string()),
        ("subject_token".to_string(), id_token.to_string()),
        ("subject_token_type".to_string(), ID_TOKEN.to_string()),
        ("client_id".to_string(), client_id.to_string()),
    ];
    if let Some(secret) = client_secret {
        params.push(("client_secret".to_string(), secret.to_string()));
    }
    let headers = [("Content-Type", "application/x-www-form-urlencoded".to_string())];
    let answer = request(reqwest::Method::POST, &endpoint, &headers, &Body::Form(params)).await?;
    let fail = |message: String, clears_id_token: bool| anyhow::Error::new(ExchangeError { message, clears_id_token });
    if !answer.ok() {
        return Err(fail(format!("XAA: token exchange failed: HTTP {}: {}", answer.status, first_chars(&redacted(&answer.body), 200)), answer.status < 500));
    }
    let value: Value = serde_json::from_str(&answer.body).map_err(|_| fail(format!("XAA: token exchange returned non-JSON (captive portal?) at {}", shown(token_endpoint)), false))?;
    let shape_ok = value.is_object()
        && ["access_token", "issued_token_type", "scope"].iter().all(|field| value.get(*field).is_none_or(Value::is_string))
        && value.get("expires_in").is_none_or(Value::is_number);
    if !shape_ok {
        return Err(fail(format!("XAA: token exchange response did not match expected shape: {}", redacted(&value.to_string())), true));
    }
    let Some(jag) = value.get("access_token").and_then(Value::as_str).filter(|token| !token.is_empty()) else {
        return Err(fail(format!("XAA: token exchange response missing access_token: {}", redacted(&value.to_string())), true));
    };
    let issued = value.get("issued_token_type").and_then(Value::as_str);
    if issued != Some(ID_JAG) {
        return Err(fail(format!("XAA: token exchange returned unexpected issued_token_type: {}", issued.unwrap_or("undefined")), true));
    }
    Ok(jag.to_string())
}

async fn jwt_bearer_grant(token_endpoint: &str, assertion: &str, client_id: &str, client_secret: &str, post: bool) -> Result<Value> {
    let endpoint = reqwest::Url::parse(token_endpoint)?;
    let mut params = vec![("grant_type".to_string(), JWT_BEARER.to_string()), ("assertion".to_string(), assertion.to_string())];
    let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded".to_string())];
    if post {
        params.push(("client_id".to_string(), client_id.to_string()));
        params.push(("client_secret".to_string(), client_secret.to_string()));
    } else {
        let credentials = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", super::url_component(client_id), super::url_component(client_secret)));
        headers.push(("Authorization", format!("Basic {credentials}")));
    }
    let answer = request(reqwest::Method::POST, &endpoint, &headers, &Body::Form(params)).await?;
    if !answer.ok() {
        return Err(anyhow!("XAA: jwt-bearer grant failed: HTTP {}: {}", answer.status, first_chars(&redacted(&answer.body), 200)));
    }
    let value: Value = serde_json::from_str(&answer.body).map_err(|_| anyhow!("XAA: jwt-bearer grant returned non-JSON (captive portal?) at {}", shown(token_endpoint)))?;
    let shape_ok = value.get("access_token").and_then(Value::as_str).is_some_and(|token| !token.is_empty())
        && ["token_type", "scope", "refresh_token"].iter().all(|field| value.get(*field).is_none_or(Value::is_string))
        && value.get("expires_in").is_none_or(Value::is_number);
    if !shape_ok {
        return Err(anyhow!("XAA: jwt-bearer response did not match expected shape: {}", redacted(&value.to_string())));
    }
    Ok(value)
}

struct Grant {
    tokens: Value,
    authorization_server: String,
}

#[allow(clippy::too_many_arguments)]
async fn exchange(server: &str, server_url: &str, client_id: &str, client_secret: &str, idp: &IdpConfig, idp_secret: Option<&str>, id_token: &str, idp_token_endpoint: &str, pinned: Option<&str>) -> Result<Grant> {
    log(server, &format!("XAA: discovering PRM for {}", shown(server_url)));
    let (resource, servers) = discover_resource(server_url).await?;
    log(server, &format!("XAA: discovered resource={} ASes=[{}]", shown(&resource), servers.iter().map(|url| shown(url)).collect::<Vec<_>>().join(", ")));
    let candidates: Vec<&String> = match pinned {
        Some(pinned) => servers.iter().filter(|url| bare(url) == bare(pinned)).collect(),
        None => servers.iter().collect(),
    };
    if let (Some(pinned), true) = (pinned, candidates.is_empty()) {
        return Err(anyhow!(
            "XAA: authorization server changed: signed in with {}, server now names [{}]. If this move is expected, run `claude mcp remove` for this server and add it again with its client secret.",
            shown(pinned),
            servers.iter().map(|url| shown(url)).collect::<Vec<_>>().join(", ")
        ));
    }
    let mut tried = Vec::new();
    let mut chosen = None;
    for candidate in &candidates {
        match discover_authorization_server(candidate).await {
            Err(error) => tried.push(format!("{}: {error}", shown(candidate))),
            Ok(metadata) => {
                let grants: Option<Vec<String>> = metadata.get("grant_types_supported").and_then(Value::as_array).map(|list| list.iter().filter_map(Value::as_str).map(str::to_string).collect());
                match grants {
                    Some(grants) if !grants.iter().any(|grant| grant == JWT_BEARER) => {
                        tried.push(format!("{}: does not advertise jwt-bearer grant (supported: {})", shown(candidate), grants.join(", ")));
                    }
                    _ => {
                        chosen = Some(metadata);
                        break;
                    }
                }
            }
        }
    }
    let Some(metadata) = chosen else {
        return Err(anyhow!("XAA: no authorization server supports jwt-bearer. Tried: {}", tried.join("; ")));
    };
    let methods: Option<Vec<&str>> = metadata.get("token_endpoint_auth_methods_supported").and_then(Value::as_array).map(|list| list.iter().filter_map(Value::as_str).collect());
    let post = methods.as_ref().is_some_and(|methods| !methods.contains(&"client_secret_basic") && methods.contains(&"client_secret_post"));
    let issuer = metadata.get("issuer").and_then(Value::as_str).unwrap_or("").to_string();
    let token_endpoint = metadata.get("token_endpoint").and_then(Value::as_str).unwrap_or("").to_string();
    log(
        server,
        &format!("XAA: AS issuer={} token_endpoint={} auth_method={}", shown(&issuer), shown(&token_endpoint), if post { "client_secret_post" } else { "client_secret_basic" }),
    );
    log(server, "XAA: exchanging id_token for ID-JAG at IdP");
    let jag = exchange_for_id_jag(idp_token_endpoint, &issuer, &resource, id_token, &idp.client_id, idp_secret).await?;
    log(server, "XAA: ID-JAG obtained");
    log(server, "XAA: exchanging ID-JAG for access_token at AS");
    let tokens = jwt_bearer_grant(&token_endpoint, &jag, client_id, client_secret, post).await?;
    log(server, "XAA: access_token obtained");
    Ok(Grant { tokens, authorization_server: issuer })
}

fn pinned_authorization_server(entry: Option<&Map<String, Value>>) -> Option<String> {
    let state = entry?.get("discoveryState")?;
    (state.get("xaaPinned") == Some(&Value::Bool(true)))
        .then(|| state.get("authorizationServerUrl").and_then(Value::as_str).filter(|url| !url.is_empty()).map(str::to_string))
        .flatten()
}

fn server_client_secret(server: &str, config: &ServerConfig) -> Option<String> {
    storage::read().get("mcpOAuthClientConfig")?.get(super::server_key(server, config))?.get("clientSecret")?.as_str().map(str::to_string)
}

fn save_grant(server: &str, config: &ServerConfig, client_id: &str, client_secret: &str, grant: &Grant, interactive: bool) {
    let key = super::server_key(server, config);
    let tokens = &grant.tokens;
    super::mutate_entries(|entries| {
        let previous = entries.get(&key).and_then(Value::as_object).cloned().unwrap_or_default();
        let previous_state = previous.get("discoveryState").and_then(Value::as_object).cloned();
        let mut entry = previous.clone();
        entry.insert("serverName".into(), json!(server));
        super::put(&mut entry, "serverUrl", config.url.clone().map(Value::String));
        entry.insert("accessToken".into(), tokens.get("access_token").cloned().unwrap_or(Value::Null));
        super::put(&mut entry, "refreshToken", tokens.get("refresh_token").cloned().or_else(|| previous.get("refreshToken").cloned()));
        super::put(&mut entry, "expiresAt", tokens.get("expires_in").and_then(Value::as_f64).map(|seconds| json!(now_ms() + (seconds * 1000.0) as i64)));
        super::put(&mut entry, "scope", tokens.get("scope").cloned());
        entry.insert("clientId".into(), json!(client_id));
        entry.insert("clientSecret".into(), json!(client_secret));
        let pinned = pinned_authorization_server(Some(&previous)).unwrap_or_else(|| grant.authorization_server.clone());
        let metadata_url = previous_state.as_ref().and_then(|state| state.get("authServerMetadataUrl")).cloned().filter(|_| !interactive).unwrap_or(Value::Null);
        entry.insert(
            "discoveryState".into(),
            json!({ "authorizationServerUrl": pinned, "oauthMetadataFound": true, "authServerMetadataUrl": metadata_url, "xaaPinned": true }),
        );
        entries.insert(key.clone(), Value::Object(entry));
        true
    });
}

pub async fn perform(server: &str, config: &ServerConfig, hooks: &FlowHooks, cancel: Arc<tokio::sync::Notify>) -> Result<()> {
    if !super::uses_xaa(config) {
        return Err(anyhow!("XAA: oauth.xaa must be set"));
    }
    let Some(idp) = idp_config() else {
        return Err(anyhow!("XAA: no IdP connection configured. Run 'claude mcp xaa setup --issuer <url> --client-id <id> --client-secret' to configure."));
    };
    let Some(client_id) = super::configured_client_id(config) else {
        return Err(anyhow!("XAA: server '{server}' needs an AS client_id. Re-add with --client-id."));
    };
    let Some(client_secret) = server_client_secret(server, config) else {
        return Err(anyhow!("XAA: AS client secret not found for '{server}'. Re-add with --client-secret."));
    };
    let key = super::server_key(server, config);
    let unreadable = || anyhow::Error::new(super::CredentialStoreUnavailable { server: server.to_string(), read_too_late: false });
    let stored = match storage::read_strict(storage::Inaccessible::FailureIfTransient) {
        storage::StrictRead::Failed => return Err(unreadable()),
        storage::StrictRead::Present(root) => root.get("mcpOAuth").and_then(|entries| entries.get(&key)).and_then(Value::as_object).cloned(),
        storage::StrictRead::Absent => None,
    };
    log(server, "XAA: starting cross-app access flow");
    let idp_secret = self::client_secret(&idp.issuer);
    let id_token = acquire_id_token(LoginRequest {
        issuer: idp.issuer.clone(),
        client_id: idp.client_id.clone(),
        client_secret: idp_secret.clone(),
        callback_port: idp.callback_port,
        on_authorization_url: hooks.on_authorization_url.clone(),
        skip_browser_open: hooks.skip_browser_open,
        cancel: Some(cancel.clone()),
    })
    .await
    .map_err(|error| if error.to_string() == "XAA IdP: login cancelled" { anyhow::Error::new(super::AuthenticationCancelled) } else { error })?;
    let oidc = oidc_discovery(&idp.issuer).await?;
    let idp_token_endpoint = oidc.get("token_endpoint").and_then(Value::as_str).unwrap_or("").to_string();
    let pinned = pinned_authorization_server(stored.as_ref());
    let server_url = config.url.clone().unwrap_or_default();
    let grant = match exchange(server, &server_url, &client_id, &client_secret, &idp, idp_secret.as_deref(), &id_token, &idp_token_endpoint, pinned.as_deref()).await {
        Ok(grant) => grant,
        Err(error) => {
            if error.downcast_ref::<ExchangeError>().is_some_and(|error| error.clears_id_token) {
                clear_id_token(&idp.issuer);
                log(server, "XAA: cleared cached id_token after token-exchange failure");
            }
            return Err(error);
        }
    };
    save_grant(server, config, &client_id, &client_secret, &grant, true);
    log(server, "XAA: tokens saved");
    Ok(())
}

pub async fn silent_refresh(server: &str, config: &ServerConfig) -> Result<Option<Value>> {
    let Some(idp) = idp_config() else { return Ok(None) };
    let Some(id_token) = cached_id_token(&idp.issuer) else {
        log(server, "XAA: id_token not cached, needs interactive re-auth");
        return Ok(None);
    };
    let (Some(client_id), Some(client_secret)) = (super::configured_client_id(config), server_client_secret(server, config)) else {
        log(server, "XAA: missing clientId or clientSecret in config \u{2014} skipping silent refresh");
        return Ok(None);
    };
    let key = super::server_key(server, config);
    let stored = match storage::read_strict(storage::Inaccessible::Failure) {
        storage::StrictRead::Failed => {
            log(server, "XAA: stored credentials unreadable");
            return Ok(None);
        }
        storage::StrictRead::Present(root) => root.get("mcpOAuth").and_then(|entries| entries.get(&key)).and_then(Value::as_object).cloned(),
        storage::StrictRead::Absent => None,
    };
    let idp_secret = self::client_secret(&idp.issuer);
    let oidc = match oidc_discovery(&idp.issuer).await {
        Ok(oidc) => oidc,
        Err(error) => {
            log(server, &format!("XAA: OIDC discovery failed in silent refresh: {error}"));
            return Ok(None);
        }
    };
    let idp_token_endpoint = oidc.get("token_endpoint").and_then(Value::as_str).unwrap_or("").to_string();
    let pinned = pinned_authorization_server(stored.as_ref());
    let server_url = config.url.clone().unwrap_or_default();
    match exchange(server, &server_url, &client_id, &client_secret, &idp, idp_secret.as_deref(), &id_token, &idp_token_endpoint, pinned.as_deref()).await {
        Ok(grant) => {
            save_grant(server, config, &client_id, &client_secret, &grant, false);
            let tokens = &grant.tokens;
            Ok(Some(json!({
                "access_token": tokens.get("access_token").cloned().unwrap_or(Value::Null),
                "token_type": "Bearer",
                "expires_in": tokens.get("expires_in").cloned().unwrap_or(Value::Null),
                "scope": tokens.get("scope").cloned().unwrap_or(Value::Null),
                "refresh_token": tokens.get("refresh_token").cloned().unwrap_or(Value::Null),
            })))
        }
        Err(error) => {
            if error.downcast_ref::<ExchangeError>().is_some_and(|error| error.clears_id_token) {
                clear_id_token(&idp.issuer);
                log(server, "XAA: cleared id_token after exchange failure");
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_key_drops_trailing_slashes_and_lowercases_the_host() {
        assert_eq!(issuer_key("https://IdP.Example/tenant//"), "https://idp.example/tenant");
        assert_eq!(issuer_key("https://idp.example"), "https://idp.example/");
        assert_eq!(issuer_key("not a url/"), "not a url");
    }

    #[test]
    fn jwt_expiry_reads_the_exp_claim() {
        assert_eq!(jwt_expiry("eyJhbGciOiJub25lIn0.eyJleHAiOjQxMDI0NDQ4MDB9.x"), Some(4_102_444_800));
        assert_eq!(jwt_expiry("notajwt"), None);
    }

    #[test]
    fn redacted_blanks_tokens_and_secrets() {
        assert_eq!(redacted(r#"{"access_token": "abc","x":"y","client_secret":"s"}"#), r#"{"access_token":"[REDACTED]","x":"y","client_secret":"[REDACTED]"}"#);
    }
}
