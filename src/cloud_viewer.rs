use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::cloud;
use crate::config;

const API: &str = "https://api.anthropic.com";
const SESSIONS_AGENT: &str = concat!("claude-code/", env!("CARGO_PKG_VERSION"));
const PRESENCE_AGENT: &str = "axios/1.15.2";
const HISTORY_LIMIT: u32 = 500;
const PRESENCE_INTERVAL: Duration = Duration::from_millis(5000);
const RECONNECT_BUDGET: u32 = 5;
const RECONNECT_BASE_MS: u64 = 1000;
const RECONNECT_CAP_MS: u64 = 30_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_LIMIT_MS: u64 = 75_000;
const SIDE_QUESTION_LIMIT_MS: u64 = 600_000;
pub(crate) const NOT_DELIVERED: &str = "Request was not delivered to the cloud session";

pub async fn gate_on() -> bool {
    config::ensure_growthbook_payload().await;
    ["tengu_remote_backend", "tengu_violin_maple"]
        .iter()
        .any(|flag| matches!(config::growthbook_feature(flag), Some(Value::Bool(true))))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Connecting,
    Connected,
    Reconnecting,
    Disconnected,
}

pub enum Update {
    Refused(String),
    Link(Link),
    Event(Value),
}

#[derive(Debug, PartialEq)]
pub enum Control {
    Answered(Value),
    Refused(String),
    TimedOut(String),
}

type Pending = HashMap<String, oneshot::Sender<Result<Value, String>>>;

struct Credentials {
    token: String,
    org: String,
}

struct Revive {
    exhausted: Arc<AtomicBool>,
    restart: Box<dyn Fn() -> JoinHandle<()> + Send + Sync>,
}

pub struct Viewer {
    pub id: String,
    pub url: String,
    credentials: Option<Credentials>,
    client_id: String,
    connected_at: Option<String>,
    last_pulse: Option<Instant>,
    own: Vec<String>,
    pub link: Link,
    pub created: bool,
    updates: UnboundedReceiver<Update>,
    stream: Option<JoinHandle<()>>,
    pending: Pending,
    revive: Option<Revive>,
}

pub struct Attach {
    pub viewer: Viewer,
    pub history: Vec<Value>,
    pub notes: Vec<String>,
    pub prompt: Option<String>,
}

fn sessions_get(url: String, token: &str) -> reqwest::RequestBuilder {
    cloud::http_client()
        .get(url)
        .bearer_auth(token)
        .header("accept", "application/json, text/plain, */*")
        .header("content-type", "application/json")
        .header("user-agent", SESSIONS_AGENT)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-client-platform", "claude_code_cli")
        .timeout(Duration::from_secs(15))
}

async fn preflight(token: &str, id: &str) -> Result<Option<String>, String> {
    let response = sessions_get(format!("{API}/v1/code/sessions/{id}"), token)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    match status {
        200 => {}
        404 => {
            return Ok(Some(format!(
                "Session not found: {id} \u{2014} it doesn't match a cloud session you can access from this organization."
            )))
        }
        401 => return Ok(Some("Session expired. Please run /login to sign in again.".into())),
        400 if body.pointer("/error/message").and_then(Value::as_str).is_some_and(|m| m.starts_with("invalid session ID")) => {
            return Ok(body.pointer("/error/message").and_then(Value::as_str).map(str::to_string));
        }
        _ => {
            return Err(body
                .pointer("/error/message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("Failed to fetch session: {status}")))
        }
    }
    let session = body.get("response_shape").or_else(|| body.get("session")).filter(|s| s.get("id").is_some());
    let Some(session) = session else {
        return Ok(Some(format!(
            "Session not found: {id} \u{2014} it doesn't match a cloud session you can access from this organization."
        )));
    };
    if session.get("status").and_then(Value::as_str) == Some("archived") {
        return Ok(Some(format!(
            "Cloud session {id} is archived and cannot accept new messages.\nView it at {}",
            cloud::session_url(id)
        )));
    }
    Ok(None)
}

async fn history(token: &str, org: &str, id: &str) -> (Vec<Value>, u64) {
    let request = cloud::http_client()
        .get(format!("{API}/v1/code/sessions/{id}/events"))
        .query(&[("limit", HISTORY_LIMIT.to_string()), ("sort_order", "desc".to_string())])
        .bearer_auth(token)
        .header("accept", "application/json, text/plain, */*")
        .header("content-type", "application/json")
        .header("user-agent", config::user_agent())
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-client-platform", "claude_code_cli")
        .header("x-organization-uuid", org)
        .timeout(Duration::from_secs(30));
    let Ok(response) = request.send().await else { return (Vec::new(), 0) };
    if response.status().as_u16() != 200 {
        return (Vec::new(), 0);
    }
    let Ok(body) = response.json::<Value>().await else { return (Vec::new(), 0) };
    let rows = body.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    let newest = rows.first().map(sequence_of).unwrap_or(0);
    let events = rows
        .iter()
        .rev()
        .filter_map(|row| row.get("payload").filter(|payload| payload.get("type").is_some()).cloned())
        .collect();
    (events, newest)
}

fn sequence_of(row: &Value) -> u64 {
    match row.get("sequence_num") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

pub async fn open(id: &str) -> Attach {
    let (sender, updates) = unbounded_channel();
    let url = cloud::session_url(id);
    let credentials = cloud::claude_ai_token().zip(cloud::organization_uuid());
    let Some((token, org)) = credentials else {
        let _ = sender.send(Update::Refused(cloud::SIGN_IN_REQUIRED.to_string()));
        let _ = sender.send(Update::Link(Link::Disconnected));
        return Attach {
            viewer: Viewer::new(id, url, None, updates, None),
            history: Vec::new(),
            notes: Vec::new(),
            prompt: None,
        };
    };
    let check = tokio::spawn({
        let (token, id) = (token.clone(), id.to_string());
        async move { preflight(&token, &id).await }
    });
    let (events, newest) = history(&token, &org, id).await;
    let from = Arc::new(AtomicU64::new(0));
    let exhausted = Arc::new(AtomicBool::new(false));
    let stream = tokio::spawn({
        let (token, org, id, from, exhausted, sender) = (token.clone(), org.clone(), id.to_string(), from.clone(), exhausted.clone(), sender.clone());
        async move {
            match check.await {
                Ok(Ok(Some(warning))) => {
                    let _ = sender.send(Update::Refused(warning));
                    let _ = sender.send(Update::Link(Link::Disconnected));
                }
                _ => {
                    from.store(newest, Ordering::SeqCst);
                    follow(&token, &org, &id, &from, &exhausted, sender).await;
                }
            }
        }
    });
    let mut viewer = Viewer::new(id, url, Some(Credentials { token: token.clone(), org: org.clone() }), updates, Some(stream));
    viewer.revive = Some(revive(token, org, id.to_string(), from, exhausted, sender));
    Attach {
        viewer,
        history: events,
        notes: Vec::new(),
        prompt: None,
    }
}

fn revive(token: String, org: String, id: String, from: Arc<AtomicU64>, exhausted: Arc<AtomicBool>, sender: UnboundedSender<Update>) -> Revive {
    let flag = exhausted.clone();
    Revive {
        exhausted,
        restart: Box::new(move || {
            let (token, org, id, from, exhausted, sender) = (token.clone(), org.clone(), id.clone(), from.clone(), flag.clone(), sender.clone());
            tokio::spawn(async move { follow(&token, &org, &id, &from, &exhausted, sender).await })
        }),
    }
}

pub fn follow_created(id: &str, token: String, org: String, prompt_uuid: String, notes: Vec<String>, prompt: &str) -> Attach {
    let (sender, updates) = unbounded_channel();
    let (from, exhausted) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(false)));
    let stream = tokio::spawn({
        let (token, org, id, from, exhausted, sender) = (token.clone(), org.clone(), id.to_string(), from.clone(), exhausted.clone(), sender.clone());
        async move { follow(&token, &org, &id, &from, &exhausted, sender).await }
    });
    let mut viewer = Viewer::new(id, cloud::session_url(id), Some(Credentials { token: token.clone(), org: org.clone() }), updates, Some(stream));
    viewer.revive = Some(revive(token, org, id.to_string(), from, exhausted, sender));
    viewer.own.push(prompt_uuid);
    viewer.created = true;
    Attach { viewer, history: Vec::new(), notes, prompt: Some(prompt.to_string()) }
}

async fn follow(token: &str, org: &str, id: &str, from: &AtomicU64, exhausted: &AtomicBool, updates: UnboundedSender<Update>) {
    let mut failures: u32 = 0;
    loop {
        let mut cursor = from.load(Ordering::SeqCst);
        let dial = read_stream(token, org, id, &mut cursor, &updates).await;
        from.store(cursor, Ordering::SeqCst);
        match dial {
            Dial::Ran => failures = 0,
            Dial::Refused => {
                let _ = updates.send(Update::Link(Link::Disconnected));
                return;
            }
            Dial::Failed => {}
        }
        if failures >= RECONNECT_BUDGET {
            exhausted.store(true, Ordering::SeqCst);
            let _ = updates.send(Update::Link(Link::Disconnected));
            return;
        }
        failures += 1;
        if updates.send(Update::Link(Link::Reconnecting)).is_err() {
            return;
        }
        let delay = (RECONNECT_BASE_MS << (failures - 1).min(16)).min(RECONNECT_CAP_MS);
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
}

enum Dial {
    Ran,
    Refused,
    Failed,
}

async fn read_stream(token: &str, org: &str, id: &str, from: &mut u64, updates: &UnboundedSender<Update>) -> Dial {
    let mut request = cloud::http_client()
        .get(format!("{API}/v1/code/sessions/{id}/events/stream"))
        .bearer_auth(token)
        .header("accept", "text/event-stream")
        .header("content-type", "application/json")
        .header("user-agent", SESSIONS_AGENT)
        .header("anthropic-client-platform", "claude_code_cli")
        .header("anthropic-version", "2023-06-01")
        .header("x-organization-uuid", org);
    if *from > 0 {
        request = request.query(&[("from_sequence_num", from.to_string())]).header("last-event-id", from.to_string());
    }
    let response = match tokio::time::timeout(CONNECT_TIMEOUT, request.send()).await {
        Ok(Ok(response)) => response,
        _ => return Dial::Failed,
    };
    let status = response.status().as_u16();
    if status != 200 {
        return if matches!(status, 400 | 403 | 404 | 410) { Dial::Refused } else { Dial::Failed };
    }
    if updates.send(Update::Link(Link::Connected)).is_err() {
        return Dial::Refused;
    }
    let mut response = response;
    let mut parser = SseParser::default();
    while let Ok(Some(chunk)) = response.chunk().await {
        for frame in parser.push(&chunk) {
            if matches!(frame.event.as_str(), "ping" | "heartbeat" | "keepalive") {
                continue;
            }
            let Ok(data) = serde_json::from_str::<Value>(&frame.data) else { continue };
            let sequence = frame.id.as_deref().and_then(|id| id.parse().ok()).unwrap_or_else(|| sequence_of(&data));
            if sequence > *from {
                *from = sequence;
            }
            let payload = data
                .get("payload")
                .filter(|payload| payload.get("type").and_then(Value::as_str).is_some())
                .or_else(|| data.get("type").and_then(Value::as_str).map(|_| &data));
            let Some(payload) = payload else {
                continue;
            };
            if updates.send(Update::Event(payload.clone())).is_err() {
                return Dial::Refused;
            }
        }
    }
    Dial::Ran
}

struct Frame {
    event: String,
    id: Option<String>,
    data: String,
}

#[derive(Default)]
struct SseParser {
    /// Bytes of the line not yet ended. Only whole lines are decoded, so a
    /// character split across network chunks is decoded once it is joined.
    buffer: Vec<u8>,
    event: String,
    id: Option<String>,
    data: Vec<String>,
}

impl SseParser {
    fn push(&mut self, bytes: &[u8]) -> Vec<Frame> {
        self.buffer.extend_from_slice(bytes);
        let mut frames = Vec::new();
        while let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    frames.push(Frame {
                        event: std::mem::take(&mut self.event),
                        id: self.id.take(),
                        data: std::mem::take(&mut self.data).join("\n"),
                    });
                }
                self.event.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => self.event = value.to_string(),
                "id" => self.id = Some(value.to_string()),
                "data" => self.data.push(value.to_string()),
                _ => {}
            }
        }
        frames
    }
}

impl Viewer {
    fn new(
        id: &str,
        url: String,
        credentials: Option<Credentials>,
        updates: UnboundedReceiver<Update>,
        stream: Option<JoinHandle<()>>,
    ) -> Viewer {
        Viewer {
            id: id.to_string(),
            url,
            credentials,
            client_id: uuid::Uuid::new_v4().to_string(),
            connected_at: None,
            last_pulse: None,
            own: Vec::new(),
            link: Link::Connecting,
            created: false,
            updates,
            stream,
            pending: Pending::new(),
            revive: None,
        }
    }

    fn revive_stream(&mut self) -> bool {
        let Some(revive) = &self.revive else { return false };
        if !revive.exhausted.swap(false, Ordering::SeqCst) {
            return false;
        }
        crate::skills::debug_log_line("[SessionsV2Client] Force reconnect");
        if let Some(stream) = self.stream.take() {
            stream.abort();
        }
        self.stream = Some((revive.restart)());
        self.link = Link::Reconnecting;
        true
    }

    #[cfg(test)]
    pub(crate) fn for_test(id: &str) -> Viewer {
        let (_tx, updates) = unbounded_channel();
        Viewer::new(id, cloud::session_url(id), None, updates, None)
    }

    pub fn take_updates(&mut self) -> Vec<Update> {
        let mut out = Vec::new();
        while let Ok(update) = self.updates.try_recv() {
            match &update {
                Update::Link(link) => self.link = *link,
                Update::Refused(_) => self.link = Link::Disconnected,
                Update::Event(payload) => {
                    let echoed = payload.get("type").and_then(Value::as_str) == Some("user")
                        && payload
                            .get("uuid")
                            .and_then(Value::as_str)
                            .is_some_and(|uuid| self.own.iter().any(|own| own == uuid));
                    if echoed {
                        continue;
                    }
                    if self.answer(payload) {
                        continue;
                    }
                }
            }
            out.push(update);
        }
        out
    }

    pub fn send_prompt(&mut self, text: &str) {
        self.revive_stream();
        let Some(credentials) = &self.credentials else { return };
        let uuid = uuid::Uuid::new_v4().to_string();
        self.own.push(uuid.clone());
        let body = json!({"events": [{"payload": {
            "uuid": uuid,
            "session_id": self.id,
            "type": "user",
            "parent_tool_use_id": null,
            "message": {"role": "user", "content": text},
        }}]});
        let request = cloud::http_client()
            .post(format!("{API}/v1/code/sessions/{}/events", self.id))
            .bearer_auth(&credentials.token)
            .header("accept", "application/json, text/plain, */*")
            .header("content-type", "application/json")
            .header("user-agent", SESSIONS_AGENT)
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-client-platform", "claude_code_cli")
            .timeout(Duration::from_secs(30))
            .body(body.to_string());
        tokio::spawn(async move {
            if crate::privacy::json(API, crate::privacy::Purpose::Cloud, &body).await.is_ok() {
                let _ = request.send().await;
            }
        });
    }

    pub fn interrupt(&self) {
        let escape = json!({"subtype": "interrupt", "spare_background_tasks": true});
        let Some(request) = self.control_post(&uuid::Uuid::new_v4().to_string(), escape) else { return };
        tokio::spawn(async move {
            let _ = request.send().await;
        });
    }

    fn control_post(&self, request_id: &str, request: Value) -> Option<reqwest::RequestBuilder> {
        let credentials = self.credentials.as_ref()?;
        let body = json!({"session_id": self.id, "events": [{"payload": {
            "type": "control_request",
            "request_id": request_id,
            "request": request,
            "uuid": uuid::Uuid::new_v4().to_string(),
        }}]});
        Some(
            cloud::http_client()
                .post(format!("{API}/v1/code/sessions/{}/events", self.id))
                .bearer_auth(&credentials.token)
                .header("content-type", "application/json")
                .header("user-agent", SESSIONS_AGENT)
                .header("anthropic-client-platform", "claude_code_cli")
                .header("anthropic-version", "2023-06-01")
                .header("x-organization-uuid", &credentials.org)
                .header("accept", "*/*")
                .timeout(Duration::from_secs(30))
                .body(body.to_string()),
        )
    }

    pub fn control(&mut self, request: Value) -> impl Future<Output = Control> + Send + 'static {
        let subtype = request.get("subtype").and_then(Value::as_str).unwrap_or("").to_string();
        self.revive_stream();
        let request_id = uuid::Uuid::new_v4().to_string();
        let post = self.control_post(&request_id, request);
        let answer = self.expect_answer(&request_id);
        let limit_ms = if subtype == "side_question" { SIDE_QUESTION_LIMIT_MS } else { CONTROL_LIMIT_MS };
        async move {
            let Some(post) = post else {
                return Control::Refused("[RemoteSessionManager] Cannot send: not connected".into());
            };
            let delivered = match post.send().await {
                Ok(response) if response.status().is_success() => true,
                Ok(response) => {
                    let status = response.status().as_u16();
                    let inactive = status == 409
                        && response.json::<Value>().await.is_ok_and(|body| body.pointer("/error/type").and_then(Value::as_str) == Some("session_not_active"));
                    crate::skills::debug_log_line(&format!(
                        "[SessionsV2Client] POST /events returned {status}{}",
                        if inactive { " (session not active)" } else { "" }
                    ));
                    false
                }
                Err(_) => false,
            };
            if !delivered {
                crate::skills::debug_log_line(&format!(
                    "[RemoteSessionManager] control_request {request_id} ({subtype}) was not delivered \u{2014} failing it"
                ));
                return Control::Refused(NOT_DELIVERED.into());
            }
            await_answer(answer, &subtype, limit_ms).await
        }
    }

    fn expect_answer(&mut self, request_id: &str) -> oneshot::Receiver<Result<Value, String>> {
        self.pending.retain(|_, sender| !sender.is_closed());
        let (sender, receiver) = oneshot::channel();
        self.pending.insert(request_id.to_string(), sender);
        receiver
    }

    fn answer(&mut self, payload: &Value) -> bool {
        if payload.get("type").and_then(Value::as_str) != Some("control_response") {
            return false;
        }
        let response = payload.get("response").unwrap_or(&Value::Null);
        let Some(sender) = response.get("request_id").and_then(Value::as_str).and_then(|id| self.pending.remove(id)) else {
            return false;
        };
        let _ = sender.send(if response.get("subtype").and_then(Value::as_str) == Some("success") {
            Ok(response.get("response").cloned().unwrap_or(Value::Null))
        } else {
            Err(refusal_text(response))
        });
        true
    }

    fn presence(&self, body: Value) -> Option<reqwest::RequestBuilder> {
        let credentials = self.credentials.as_ref()?;
        Some(
            cloud::http_client()
                .post(format!("{API}/v1/code/sessions/{}/client/presence", self.id))
                .bearer_auth(&credentials.token)
                .header("accept", "application/json, text/plain, */*")
                .header("content-type", "application/json")
                .header("anthropic-version", "2023-06-01")
                .header("anthropic-client-platform", "claude_code_cli")
                .header("user-agent", PRESENCE_AGENT)
                .timeout(Duration::from_secs(5))
                .body(body.to_string()),
        )
    }

    pub fn pulse(&mut self) {
        if self.last_pulse.is_some_and(|at| at.elapsed() < PRESENCE_INTERVAL) {
            return;
        }
        self.last_pulse = Some(Instant::now());
        let connected_at = self
            .connected_at
            .get_or_insert_with(|| chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
            .clone();
        if let Some(request) = self.presence(json!({"client_id": self.client_id, "connected_at": connected_at})) {
            tokio::spawn(async move {
                let _ = request.send().await;
            });
        }
    }

    pub async fn detach(mut self) {
        if let Some(stream) = self.stream.take() {
            stream.abort();
        }
        if self.created {
            return;
        }
        if self.connected_at.is_some() {
            if let Some(request) = self.presence(json!({"client_id": self.client_id, "clear": true})) {
                let _ = request.send().await;
            }
        }
        let Some(credentials) = &self.credentials else { return };
        let _ = cloud::http_client()
            .post(format!("{API}/v1/code/sessions/{}/mark_read", self.id))
            .bearer_auth(&credentials.token)
            .header("accept", "application/json, text/plain, */*")
            .header("content-type", "application/json")
            .header("user-agent", SESSIONS_AGENT)
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-client-platform", "claude_code_cli")
            .timeout(Duration::from_secs(10))
            .body("{}")
            .send()
            .await;
    }
}

async fn await_answer(answer: oneshot::Receiver<Result<Value, String>>, subtype: &str, limit_ms: u64) -> Control {
    match tokio::time::timeout(Duration::from_millis(limit_ms), answer).await {
        Ok(Ok(Ok(response))) => Control::Answered(response),
        Ok(Ok(Err(refusal))) => Control::Refused(refusal),
        Ok(Err(_)) => Control::Refused(NOT_DELIVERED.into()),
        Err(_) => Control::TimedOut(format!(
            "control_request '{subtype}' got no response after {}s \u{2014} the worker may still apply it",
            limit_ms as f64 / 1000.0
        )),
    }
}

fn refusal_text(response: &Value) -> String {
    let subtype = response.get("subtype");
    if subtype.and_then(Value::as_str) == Some("error") {
        if let Some(error) = response.get("error").and_then(Value::as_str) {
            return error.to_string();
        }
        return "Malformed control_response from worker (non-string error)".into();
    }
    let kind = match subtype {
        Some(Value::String(_)) => "unrecognized",
        None => "undefined",
        Some(Value::Null) => "object",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(_) => "object",
    };
    format!("Malformed control_response from worker (subtype {kind})")
}

impl Drop for Viewer {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            stream.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fed(id: &str) -> (Viewer, UnboundedSender<Update>) {
        let (sender, updates) = unbounded_channel();
        (Viewer::new(id, cloud::session_url(id), None, updates, None), sender)
    }

    #[tokio::test]
    async fn a_control_response_settles_its_request_and_not_the_screen() {
        let (mut viewer, feed) = fed("cse_1");
        let refused = viewer.expect_answer("r1");
        let answered = viewer.expect_answer("r2");
        let silent = viewer.expect_answer("r3");
        let response = |body: Value| Update::Event(json!({"type": "control_response", "response": body}));
        feed.send(response(json!({"subtype": "error", "request_id": "r1", "error": "fast mode is off for this organization"}))).unwrap();
        feed.send(response(json!({"subtype": "success", "request_id": "r2", "response": {"applied": true}}))).unwrap();
        feed.send(response(json!({"subtype": "success", "request_id": "someone-else"}))).unwrap();
        let updates = viewer.take_updates();
        assert_eq!(updates.len(), 1, "only the answer to a request not sent from here reaches the screen");
        assert_eq!(
            await_answer(refused, "apply_flag_settings", 1000).await,
            Control::Refused("fast mode is off for this organization".into())
        );
        assert_eq!(await_answer(answered, "apply_flag_settings", 1000).await, Control::Answered(json!({"applied": true})));
        assert_eq!(
            await_answer(silent, "apply_flag_settings", 50).await,
            Control::TimedOut("control_request 'apply_flag_settings' got no response after 0.05s \u{2014} the worker may still apply it".into())
        );
        assert_eq!(
            refusal_text(&json!({"subtype": "error", "error": 3})),
            "Malformed control_response from worker (non-string error)"
        );
    }

    #[tokio::test]
    async fn a_control_request_without_a_sign_in_is_refused() {
        let mut viewer = Viewer::for_test("cse_1");
        assert_eq!(
            viewer.control(json!({"subtype": "apply_flag_settings", "settings": {"fastMode": true}})).await,
            Control::Refused("[RemoteSessionManager] Cannot send: not connected".into())
        );
    }

    #[tokio::test]
    async fn a_send_after_the_stream_gave_up_dials_it_again() {
        let mut viewer = Viewer::for_test("cse_1");
        let dials = Arc::new(AtomicU64::new(0));
        let exhausted = Arc::new(AtomicBool::new(true));
        viewer.revive = Some(Revive {
            exhausted: exhausted.clone(),
            restart: Box::new({
                let dials = dials.clone();
                move || {
                    dials.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async {})
                }
            }),
        });
        viewer.link = Link::Disconnected;
        let refused = viewer.control(json!({"subtype": "apply_flag_settings", "settings": {"fastMode": true}})).await;
        assert_eq!(refused, Control::Refused("[RemoteSessionManager] Cannot send: not connected".into()));
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert!(viewer.link == Link::Reconnecting && !exhausted.load(Ordering::SeqCst));
        viewer.send_prompt("hello");
        assert_eq!(dials.load(Ordering::SeqCst), 1, "a stream still dialling is not dialled again");
    }

    #[test]
    fn frames_split_on_blank_lines_across_chunks() {
        let mut parser = SseParser::default();
        assert!(parser.push(b"event: client_event\nid: 4\nda").is_empty());
        let frames = parser.push(b"ta: {\"a\":1}\n\n: keepalive\n\nevent: x\ndata: 2\n\n");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].event, "client_event");
        assert_eq!(frames[0].id.as_deref(), Some("4"));
        assert_eq!(frames[0].data, "{\"a\":1}");
        assert_eq!(frames[1].event, "x");
    }

    #[test]
    fn a_character_split_across_chunks_is_decoded_whole() {
        let stream = "event: client_event\ndata: {\"text\":\"caf\u{e9} \u{2014} \u{1f600}\"}\n\n".as_bytes();
        for split in 1..stream.len() {
            let mut parser = SseParser::default();
            let mut frames = parser.push(&stream[..split]);
            frames.extend(parser.push(&stream[split..]));
            assert_eq!(frames.len(), 1, "split at byte {split}");
            assert_eq!(frames[0].data, "{\"text\":\"caf\u{e9} \u{2014} \u{1f600}\"}", "split at byte {split}");
        }
    }

    #[test]
    fn non_ping_typed_sse_frames_are_not_dropped() {
        let mut parser = SseParser::default();
        let frames = parser.push(b"event: ping\ndata: {}\n\nevent: state_update\ndata: {\"type\":\"status\",\"state\":\"running\"}\n\n");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].event, "ping");
        let parsed: serde_json::Value = serde_json::from_str(&frames[1].data).unwrap();
        assert_eq!(parsed.get("type").and_then(|v| v.as_str()), Some("status"));
    }
}
