use crate::util::ValueExt;
use std::time::Duration;

use serde_json::{json, Value};

use crate::config;

pub const BETA: &str = "environments-2025-11-01";
const SESSIONS_BETA: &str = "ccr-byoc-2025-07-29";
const ACCEPT: &str = "application/json, text/plain, */*";
const ACCEPT_ENCODING: &str = "gzip, compress, deflate, br";
const SIGN_IN_AGAIN: &str =
    "Remote Control is only available with claude.ai subscriptions. Please use `/login` to sign in with your claude.ai account.";

pub fn user_agent() -> String {
    format!("claude-code/{}", config::VERSION)
}

pub fn client() -> reqwest::Client {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        let builder = super::proxy::configure(reqwest::Client::builder(), Duration::from_secs(15));
        crate::onboarding::provider::credential_client(builder).expect("failed to initialize bridge HTTP client")
    });
    CLIENT.clone()
}

#[derive(Debug, Clone)]
pub struct BridgeError {
    pub message: String,
    pub status: u16,
    pub error_type: Option<String>,
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl BridgeError {
    fn transport(error: super::proxy::Failure) -> Self {
        BridgeError { message: error.to_string(), status: 0, error_type: None }
    }

    pub fn expired(&self) -> bool {
        self.error_type.as_deref().is_some_and(|kind| kind.contains("expired") || kind.contains("lifetime"))
    }

    pub fn gone(&self) -> bool {
        matches!(self.status, 404 | 410) || {
            let lower = self.message.to_lowercase();
            lower.contains("environment ") && lower.contains(" not found")
        }
    }
}

fn error_message(body: &Value) -> Option<String> {
    body.pointer("/error/message")
        .or_else(|| body.get("message"))
        .and_then(Value::as_str)
        .filter(|message| !message.is_empty())
        .map(str::to_string)
}

fn error_type(body: &Value) -> Option<String> {
    body.pointer("/error/type").and_then(Value::as_str).map(str::to_string)
}

fn check(status: u16, body: &Value, what: &str) -> Result<(), BridgeError> {
    if status == 200 || status == 204 {
        return Ok(());
    }
    let detail = error_message(body);
    let kind = error_type(body);
    let suffix = detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default();
    let message = match status {
        401 => format!("{what}: Authentication failed (401){suffix}. {SIGN_IN_AGAIN}"),
        403 => {
            if kind.as_deref().is_some_and(|k| k.contains("expired") || k.contains("lifetime")) {
                "Remote Control session expired.".to_string()
            } else {
                format!("{what}: Access denied (403){suffix}. Check your organization permissions.")
            }
        }
        404 => detail.unwrap_or_else(|| {
            format!("{what}: Not found (404). Remote Control may not be available for this organization.")
        }),
        410 => detail.unwrap_or_else(|| "Remote Control session expired.".to_string()),
        429 => format!("{what}: Rate limited (429). Polling too frequently."),
        _ => format!("{what}: Failed with status {status}{suffix}"),
    };
    let error_type = if status == 410 { kind.or(Some("environment_expired".into())) } else { kind };
    Err(BridgeError { message, status, error_type })
}

pub async fn access_token() -> Option<String> {
    crate::oauth::refresh_stored(false).await;
    crate::cloud::claude_ai_token()
}

async fn read(response: reqwest::Response) -> (u16, Value) {
    let status = response.status().as_u16();
    parse((status, response.text().await.unwrap_or_default()))
}

fn parse((status, text): (u16, String)) -> (u16, Value) {
    let body = serde_json::from_str(&text).unwrap_or(if text.is_empty() { Value::Null } else { Value::String(text) });
    (status, body)
}

async fn exchange(request: reqwest::RequestBuilder, timeout_ms: u64) -> Result<(u16, Value), super::proxy::Failure> {
    super::proxy::exchange(request, Duration::from_millis(timeout_ms)).await.map(parse)
}

pub struct Api {
    pub base: String,
}

impl Api {
    pub fn new(base: &str) -> Self {
        Api { base: base.trim_end_matches('/').to_string() }
    }

    fn env_request(&self, builder: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
        builder
            .header("accept", ACCEPT)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-beta", BETA)
            .header("x-environment-runner-version", config::VERSION)
            .header("user-agent", user_agent())
            .header("accept-encoding", ACCEPT_ENCODING)
            .header("connection", "close")
    }

    async fn signed_in<F>(&self, build: F, timeout_ms: u64) -> Result<(u16, Value), BridgeError>
    where
        F: Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    {
        let token = access_token().await.ok_or_else(|| BridgeError {
            message: "No access token".into(),
            status: 0,
            error_type: None,
        })?;
        let client = client();
        let (status, body) = exchange(self.env_request(build(&client), &token), timeout_ms).await.map_err(BridgeError::transport)?;
        if status != 401 || !crate::oauth::refresh_stored(true).await {
            return Ok((status, body));
        }
        let token = crate::cloud::claude_ai_token().unwrap_or(token);
        exchange(self.env_request(build(&client), &token), timeout_ms).await.map_err(BridgeError::transport)
    }

    pub async fn register(&self, body: &Value) -> Result<Value, BridgeError> {
        let url = format!("{}/v1/environments/bridge", self.base);
        crate::privacy::json(&url, crate::privacy::Purpose::Cloud, body).await
            .map_err(|reason| BridgeError { message: reason.into(), status: 0, error_type: Some("privacy".into()) })?;
        let (status, data) = self.signed_in(|client| client.post(&url).json(body), 15_000).await?;
        if status == 409 && error_type(&data).as_deref() == Some("bridge_folder_already_served") {
            return Err(BridgeError {
                message: error_message(&data).unwrap_or_else(|| {
                    "This folder is already served by another Claude Code on this device. Stop it first.".into()
                }),
                status,
                error_type: error_type(&data),
            });
        }
        check(status, &data, "Registration")?;
        Ok(data)
    }

    pub async fn poll(
        &self,
        environment: &str,
        secret: &str,
        reclaim_older_than_ms: u64,
        poll_interval_ms: u64,
    ) -> Result<Option<Value>, BridgeError> {
        let url = format!("{}/v1/environments/{environment}/work/poll", self.base);
        let request = self
            .env_request(client().get(url), secret)
            .query(&[("reclaim_older_than_ms", reclaim_older_than_ms), ("poll_interval_ms", poll_interval_ms)]);
        let (status, data) = exchange(request, 10_000).await.map_err(BridgeError::transport)?;
        check(status, &data, "Poll")?;
        let empty = match &data {
            Value::Null | Value::Bool(false) => true,
            Value::String(text) => text.is_empty(),
            _ => false,
        };
        Ok((!empty).then_some(data))
    }

    async fn work_post(&self, environment: &str, work: &str, action: &str, token: &str, body: Value, what: &str) -> Result<Value, BridgeError> {
        let url = format!("{}/v1/environments/{environment}/work/{work}/{action}", self.base);
        let (status, data) = exchange(self.env_request(client().post(url).json(&body), token), 10_000).await.map_err(BridgeError::transport)?;
        check(status, &data, what)?;
        Ok(data)
    }

    pub async fn acknowledge(&self, environment: &str, work: &str, token: &str) -> Result<(), BridgeError> {
        self.work_post(environment, work, "ack", token, json!({}), "Acknowledge").await.map(drop)
    }

    pub async fn stop_work(&self, environment: &str, work: &str, token: &str, force: bool) -> Result<(), BridgeError> {
        self.work_post(environment, work, "stop", token, json!({"force": force}), "StopWork").await.map(drop)
    }

    pub async fn heartbeat(&self, environment: &str, work: &str, token: &str) -> Result<Value, BridgeError> {
        self.work_post(environment, work, "heartbeat", token, json!({}), "Heartbeat").await
    }

    pub async fn deregister(&self, environment: &str) -> Result<(), BridgeError> {
        let url = format!("{}/v1/environments/bridge/{environment}", self.base);
        let (status, data) = self.signed_in(|client| client.delete(&url), 10_000).await?;
        check(status, &data, "Deregister")
    }

    pub async fn mark_offline(&self, environment: &str, secret: &str) -> Result<(), BridgeError> {
        let url = format!("{}/v1/environments/bridge/{environment}/offline", self.base);
        let (status, data) = exchange(self.env_request(client().post(url), secret), 5_000).await.map_err(BridgeError::transport)?;
        check(status, &data, "MarkOffline")
    }

    pub async fn archive_session(&self, session: &str) -> Result<(), BridgeError> {
        let url = format!("{}/v1/sessions/{}/archive", self.base, session_form(session));
        let (status, data) = self.signed_in(|client| client.post(&url).json(&json!({})), 10_000).await?;
        if status == 409 {
            return Ok(());
        }
        check(status, &data, "ArchiveSession")
    }

    pub async fn reconnect_session(&self, environment: &str, session: &str) -> Result<(), BridgeError> {
        let url = format!("{}/v1/environments/{environment}/bridge/reconnect", self.base);
        let body = json!({"session_id": session});
        let (status, data) = self.signed_in(|client| client.post(&url).json(&body), 10_000).await?;
        check(status, &data, "ReconnectSession")
    }
}

pub fn sdk_url(base: &str, session: &str) -> String {
    format!("{}/v1/code/sessions/{session}", base.trim_end_matches('/'))
}

pub async fn register_worker(sdk_url: &str, token: &str) -> Result<i64, String> {
    let request = client()
        .post(format!("{sdk_url}/worker/register"))
        .header("accept", ACCEPT)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-version", "2023-06-01")
        .header("user-agent", user_agent())
        .header("accept-encoding", ACCEPT_ENCODING)
        .header("connection", "close")
        .json(&json!({}));
    let (status, body) = exchange(request, 10_000).await.map_err(|error| error.to_string())?;
    if !(200..300).contains(&status) {
        return Err(format!("Request failed with status code {status}"));
    }
    let epoch = match body.get("worker_epoch") {
        Some(Value::Number(number)) => number.as_i64(),
        Some(Value::String(text)) => text.parse::<i64>().ok(),
        _ => None,
    };
    epoch.ok_or_else(|| {
        let shown = body.to_string();
        if shown.len() <= 200 && !shown.contains('\n') {
            format!("registerWorker: invalid worker_epoch in response: {shown}")
        } else {
            "registerWorker: invalid worker_epoch in response (the response is not quoted: it is too long or is not one plain line)".to_string()
        }
    })
}

pub fn session_form(id: &str) -> String {
    match id.strip_prefix("cse_") {
        Some(rest) => format!("session_{rest}"),
        None => id.to_string(),
    }
}

pub fn code_session_form(id: &str) -> String {
    match id.strip_prefix("session_") {
        Some(rest) => format!("cse_{rest}"),
        None => id.to_string(),
    }
}

pub fn same_session(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let tail = |id: &str| id.rsplit('_').next().unwrap_or(id).to_string();
    let (x, y) = (tail(a), tail(b));
    x.len() >= 4 && x == y
}

fn sessions_request(builder: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    builder
        .header("accept", ACCEPT)
        .header("content-type", "application/json")
        .header("user-agent", user_agent())
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-client-platform", "claude_code_cli")
        .header("accept-encoding", ACCEPT_ENCODING)
        .header("connection", "close")
}

pub async fn create_session(base: &str, body: &Value) -> Option<String> {
    let token = access_token().await?;
    let org = crate::oauth::organization_uuid().await?;
    crate::privacy::json(base, crate::privacy::Purpose::Cloud, body).await.ok()?;
    let response = sessions_request(client().post(format!("{base}/v1/code/sessions")), &token)
        .header("x-organization-uuid", org)
        .json(body)
        .send()
        .await
        .ok()?;
    let (status, data) = read(response).await;
    if status != 200 && status != 201 {
        return None;
    }
    let id = data.pointer("/session/id").and_then(Value::as_str).filter(|id| !id.is_empty())?;
    Some(session_form(id))
}

pub async fn get_code_session(base: &str, id: &str) -> Result<Value, Option<u16>> {
    let token = access_token().await.ok_or(None)?;
    let request = sessions_request(client().get(format!("{base}/v1/code/sessions/{}", code_session_form(id))), &token);
    let (status, data) = exchange(request, 10_000).await.map_err(|_| None)?;
    if status != 200 {
        return Err(Some(status));
    }
    data.get("response_shape")
        .or_else(|| data.get("session"))
        .filter(|session| session.str_at("id").is_some())
        .cloned()
        .ok_or(Some(status))
}

pub async fn get_share(base: &str, id: &str, timeout: Duration) -> Result<Value, &'static str> {
    async fn ask(base: &str, id: &str, token: &str, timeout: Duration) -> Result<Value, &'static str> {
        let url = format!("{base}/v1/code/sessions/{}/share", code_session_form(id));
        let (status, data) = exchange(sessions_request(client().get(url), token), timeout.as_millis() as u64).await.map_err(|_| "network")?;
        match status {
            200 => Ok(data),
            401 => Err("unauthorized"),
            status if status >= 500 => Err("server_error"),
            _ => Err("client_error"),
        }
    }
    let token = access_token().await.ok_or("no_token")?;
    match ask(base, id, &token, timeout).await {
        Err("unauthorized") if crate::oauth::recover_refused(&token).await => match crate::cloud::claude_ai_token() {
            Some(token) => ask(base, id, &token, timeout).await,
            None => Err("unauthorized"),
        },
        answered => answered,
    }
}

pub async fn get_session(base: &str, id: &str) -> Result<Value, Option<u16>> {
    let token = access_token().await.ok_or(None)?;
    let org = crate::oauth::organization_uuid().await.ok_or(None)?;
    let request = sessions_request(client().get(format!("{base}/v1/sessions/{}", session_form(id))), &token)
        .header("anthropic-beta", SESSIONS_BETA)
        .header("x-organization-uuid", org);
    let (status, data) = exchange(request, 10_000).await.map_err(|_| None)?;
    if status != 200 {
        return Err(Some(status));
    }
    Ok(data)
}

pub async fn update_session_title(base: &str, id: &str, title: &str) -> Option<u16> {
    let token = access_token().await?;
    let org = crate::oauth::organization_uuid().await?;
    let request = sessions_request(client().patch(format!("{base}/v1/sessions/{}", session_form(id))), &token)
        .header("anthropic-beta", SESSIONS_BETA)
        .header("x-organization-uuid", org)
        .json(&json!({"title": title}));
    exchange(request, 10_000).await.ok().map(|(status, _)| status)
}

pub async fn validate_owner(base: &str, token: &str) -> Option<(String, Option<String>)> {
    let request = client()
        .post(format!("{base}/api/oauth/validate"))
        .header("accept", ACCEPT)
        .header("content-type", "application/json")
        .header("user-agent", user_agent())
        .header("authorization", format!("Bearer {token}"))
        .header("accept-encoding", ACCEPT_ENCODING)
        .header("connection", "close")
        .body("null");
    let (status, data) = exchange(request, 3_000).await.ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let account = data.non_empty_str("account_uuid")?.to_string();
    let org = data.non_empty_str("organization_uuid").map(str::to_string);
    Some((account, org))
}
