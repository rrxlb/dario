use std::sync::{Arc, Mutex};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use tokio::sync::watch;

use crate::oauth::api_key_helper::{jwt_exp, run_command};
use crate::util::now_ms_i64 as now_ms;

pub(crate) const SETTING: &str = "customHeadersHelper";
const TTL: &str = "CLAUDE_CODE_CUSTOM_HEADERS_HELPER_TTL_MS";
const INVALID: &str = "it printed an invalid HTTP header name or value";
const FORBIDDEN: &str = "it can't set Authorization, Host, x-api-key, If-* or anthropic-* headers";
const REDIRECT: &str = "Redirects are not followed with customHeadersHelper set";

// Keep provenance until after selecting the command. In particular, a folder
// may neither install a command nor shadow a trusted one with an empty string.
pub(crate) fn selected(sources: &[(String, Value)]) -> Option<&str> {
    let source = |name: &str| sources.iter().find(|(key, _)| key == name).map(|(_, value)| value);
    if let Some(policy) = source("policySettings") {
        if policy.get(SETTING).is_some() || policy.pointer("/env/ANTHROPIC_CUSTOM_HEADERS").is_some() {
            return policy.get(SETTING)?.as_str().filter(|command| !command.trim().is_empty());
        }
    }
    if source("flagSettings").and_then(|doc| doc.get(SETTING)).and_then(Value::as_str) == Some("") {
        return None;
    }
    source("userSettings")?.get(SETTING)?.as_str().filter(|command| !command.trim().is_empty())
}

fn parse(stdout: &str) -> Result<HeaderMap, &'static str> {
    let object: Value = serde_json::from_str(crate::env_registry::js_trim(stdout)).map_err(|_| "did not return valid JSON")?;
    let pairs = object.as_object().ok_or("must return a JSON object with string key-value pairs")?;
    let mut headers = HeaderMap::new();
    for (key, value) in pairs {
        let name = HeaderName::from_bytes(key.as_bytes()).map_err(|_| INVALID)?;
        let lower = name.as_str();
        if matches!(lower, "authorization" | "host" | "x-api-key") || lower.starts_with("if-") || lower.starts_with("anthropic-") {
            return Err(FORBIDDEN);
        }
        let text = value.as_str().ok_or("must return a JSON object with string key-value pairs")?;
        if super::header_value_flaw(text).is_some() {
            return Err(INVALID);
        }
        let mut header = HeaderValue::from_str(text).map_err(|_| INVALID)?;
        header.set_sensitive(true);
        headers.try_insert(name, header).map_err(|_| INVALID)?;
    }
    Ok(headers)
}

fn run(command: &str) -> Result<HeaderMap, String> {
    let (status, stdout, _) = run_command(command)?;
    if let Some(failure) = status {
        return Err(failure);
    }
    parse(&stdout).map_err(str::to_owned)
}

struct Entry {
    headers: HeaderMap,
    expires: Option<f64>,
}

impl Entry {
    fn new(headers: HeaderMap, now: i64) -> Self {
        let expires = headers.values().filter_map(|value| {
            let text = value.to_str().ok()?;
            let token = text.split_ascii_whitespace().last()?;
            Some(jwt_exp(token)? * 1000.0 - 30_000.0)
        }).filter(|until| *until > now as f64).min_by(f64::total_cmp);
        Self { headers, expires }
    }
}

type Answer = Option<Arc<Entry>>;

#[derive(Default)]
struct State {
    cached: Answer,
    checked: i64,
    pending: Option<watch::Receiver<Answer>>,
}

impl State {
    fn usable(&self, now: i64) -> bool {
        self.cached.as_ref().is_some_and(|entry| entry.expires.is_none_or(|until| (now as f64) < until))
    }

    fn refresh_due(&self, now: i64, ttl: i64) -> bool {
        now - self.checked >= ttl
    }

    fn record(&mut self, answer: Answer, now: i64) {
        if answer.is_some() || !self.usable(now) {
            self.cached = answer;
        }
        self.checked = now;
        self.pending = None;
    }
}

pub(crate) struct Helper {
    command: String,
    state: Mutex<State>,
}

static MODEL: Mutex<Option<Arc<Helper>>> = Mutex::new(None);
static GATEWAY: Mutex<Option<Arc<Helper>>> = Mutex::new(None);

impl Helper {
    fn new(command: &str) -> Arc<Self> {
        Arc::new(Self { command: command.to_owned(), state: Mutex::default() })
    }

    fn begin(self: &Arc<Self>, state: &mut State) -> watch::Receiver<Answer> {
        if let Some(pending) = &state.pending {
            return pending.clone();
        }
        let (sender, pending) = watch::channel(None);
        state.pending = Some(pending.clone());
        let helper = self.clone();
        std::thread::spawn(move || {
            let result = run(&helper.command);
            let now = now_ms();
            let answer = match result {
                Ok(headers) => Some(Arc::new(Entry::new(headers, now))),
                Err(error) => {
                    crate::console::cli_failure(&format!("customHeadersHelper failed: {error}"));
                    None
                }
            };
            let mut state = helper.state.lock().unwrap_or_else(|error| error.into_inner());
            state.record(answer, now);
            sender.send_replace(state.cached.clone());
        });
        pending
    }

    async fn get(self: &Arc<Self>) -> Answer {
        let ttl = crate::env_registry::env_int(TTL).filter(|ms| *ms >= 0).unwrap_or(300_000);
        let mut pending = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let now = now_ms();
            if state.usable(now) {
                if state.refresh_due(now, ttl) {
                    self.begin(&mut state);
                }
                return state.cached.clone();
            }
            self.begin(&mut state)
        };
        pending.changed().await.ok()?;
        let answer = pending.borrow().clone();
        answer
    }
}

pub(crate) fn configure(command: Option<&str>) {
    *MODEL.lock().unwrap_or_else(|error| error.into_inner()) = command.map(Helper::new);
}

pub(crate) struct Sent {
    helper: Arc<Helper>,
    entry: Answer,
}

impl Sent {
    pub(super) fn apply(&self, headers: &mut HeaderMap) {
        if let Some(entry) = &self.entry {
            for (name, value) in &entry.headers {
                headers.insert(name.clone(), value.clone());
            }
        }
    }

    pub(crate) fn gateway_request(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.entry {
            Some(entry) => request.headers(entry.headers.clone()),
            None => request,
        }
    }

    pub(super) fn check_response(&self, response: &reqwest::Response) -> Result<(), super::SendError> {
        self.response(response.status().as_u16());
        if response.status().is_redirection() && response.headers().contains_key(reqwest::header::LOCATION) {
            return Err(super::SendError::Helper(REDIRECT));
        }
        Ok(())
    }

    pub(crate) fn response(&self, status: u16) {
        if !matches!(status, 401 | 403) {
            return;
        }
        let mut state = self.helper.state.lock().unwrap_or_else(|error| error.into_inner());
        // A delayed refusal must not discard a newer successful refresh.
        if let (Some(sent), Some(current)) = (&self.entry, &state.cached) {
            if Arc::ptr_eq(sent, current) {
                state.cached = None;
            }
        }
    }
}

pub(super) async fn model(lane: &super::Lane, base: &str) -> Option<Sent> {
    let helper = MODEL.lock().unwrap_or_else(|error| error.into_inner()).clone()?;
    if !lane.permits_headers(base, SETTING, &helper.command) {
        return None;
    }
    Some(Sent { entry: helper.get().await, helper })
}

pub(crate) async fn gateway(command: &str) -> Sent {
    let helper = {
        let mut slot = GATEWAY.lock().unwrap_or_else(|error| error.into_inner());
        if slot.as_ref().is_some_and(|helper| helper.command != command) {
            *slot = None;
        }
        slot.get_or_insert_with(|| Helper::new(command)).clone()
    };
    Sent { entry: helper.get().await, helper }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn trusted_sources_and_managed_static_headers() {
        let mut sources = vec![("projectSettings".into(), json!({"customHeadersHelper":"untrusted"})), ("flagSettings".into(), json!({"customHeadersHelper":"other"}))];
        assert_eq!(selected(&sources), None);
        sources.push(("userSettings".into(), json!({"customHeadersHelper":"owned"})));
        assert_eq!(selected(&sources), Some("owned"));
        sources[1].1[SETTING] = json!("");
        assert_eq!(selected(&sources), None);
        sources.remove(1);
        sources.push(("policySettings".into(), json!({"env":{"ANTHROPIC_CUSTOM_HEADERS":"X-Team: red"}})));
        assert_eq!(selected(&sources), None);
        sources[2].1[SETTING] = json!("managed");
        assert_eq!(selected(&sources), Some("managed"));
    }

    #[test]
    fn malformed_or_reserved_output_rejects_the_entire_answer() {
        for key in ["AUTHORIZATION", "host", "X-Api-Key", "If-Match", "iF-Other", "ANTHROPIC-beta"] {
            assert_eq!(parse(&json!({"X-Allowed":"yes", (key):"secret"}).to_string()).unwrap_err(), FORBIDDEN);
        }
        for text in ["[]", "false", "not json", r#"{"X":4}"#, r#"{"X":"a\rb"}"#, r#"{"Bad Name":"a"}"#] {
            assert!(parse(text).is_err());
        }
    }

    #[test]
    fn even_a_failed_cold_run_cannot_authorize_a_redirect() {
        let helper = Helper::new("unused");
        let sent = Sent { helper, entry: None };
        let redirect = http::Response::builder().status(307).header("location", "https://different.example/")
            .body(reqwest::Body::from("")).unwrap();
        assert_eq!(sent.check_response(&redirect.into()).unwrap_err().to_string(), REDIRECT);
        let not_modified = http::Response::builder().status(304).body(reqwest::Body::from("")).unwrap();
        sent.check_response(&not_modified.into()).unwrap();
    }

    #[test]
    fn ttl_is_measured_from_the_last_run_and_late_401s_leave_new_headers_alone() {
        let helper = Helper::new("unused");
        let entry = Arc::new(Entry::new(parse(r#"{"X-Session":"first"}"#).unwrap(), 100));
        let sent = Sent { helper: helper.clone(), entry: Some(entry.clone()) };
        let mut state = helper.state.lock().unwrap();
        state.record(Some(entry), 100);
        assert!(!state.refresh_due(199, 100));
        assert!(state.refresh_due(200, 100));
        assert!(state.refresh_due(100, 0));
        state.record(None, 200);
        assert!(!state.refresh_due(201, 100));
        assert_eq!(state.cached.as_ref().unwrap().headers["x-session"], "first");
        state.record(Some(Arc::new(Entry::new(parse(r#"{"X-Session":"second"}"#).unwrap(), 301))), 301);
        drop(state);
        sent.response(401);
        assert_eq!(helper.state.lock().unwrap().cached.as_ref().unwrap().headers["x-session"], "second");
    }

    #[test]
    fn failed_background_refresh_keeps_headers_until_expiry_or_refusal() {
        let helper = Helper::new("unused");
        let entry = Arc::new(Entry::new(parse(r#"{"x-team":"fresh","X-Jwt":"Bearer a.eyJleHAiOjEwMH0.z"}"#).unwrap(), 0));
        let sent = Sent { helper: helper.clone(), entry: Some(entry.clone()) };
        let mut headers = HeaderMap::new();
        headers.insert("X-Team", HeaderValue::from_static("old"));
        sent.apply(&mut headers);
        assert_eq!(headers["x-team"], "fresh");
        assert!(headers["x-team"].is_sensitive());
        let mut state = helper.state.lock().unwrap();
        state.record(Some(entry), 0);
        state.record(None, 500);
        assert!(state.usable(69_999));
        assert!(!state.usable(70_000));
        drop(state);
        sent.response(403);
        assert!(!helper.state.lock().unwrap().usable(501));
    }
}
