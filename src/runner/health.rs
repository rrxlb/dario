use crate::plugin_eval::results::{js_number, to_fixed};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PREFIX: &str = "claude_code_self_hosted_runner";
pub(super) const UNKNOWN_PLATFORM: &str = "unknown";
const POLL_ERROR_KINDS: [&str; 5] = ["transport", "timeout", "5xx", "429", "4xx"];
const BUCKETS: [f64; 11] = [1.0, 2.5, 5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 320.0, 640.0, 1280.0];
const TURN_ERRORS: [&str; 16] = [
    "claude_code_version_too_old", "tls_untrusted_ca", "connection_failed", "no_response", "stream_idle_timeout", "gateway_content_type",
    "provider_credentials", "gateway_signin_required", "gateway_session_expired", "stored_login_refused", "invalid_credential_header", "usage_limit_reached",
    "429", "4xx", "5xx", "other",
];
const BODY_MAX: usize = 1_048_576;
const WAIT_BUCKETS: [f64; 14] = [0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 320.0, 640.0, 1280.0, 2560.0, 5120.0];
pub(super) const STEPS: [&str; 5] = ["connect", "prepare", "sources", "branches", "launch"];
pub(super) const REASONS: [&str; 7] = ["timed_out", "could_not_start", "exit_status", "bad_answer", "http_status", "http_no_answer", "other"];

#[derive(Default)]
struct Histogram<const N: usize> where [u64; N]: Default {
    buckets: [u64; N],
    count: u64,
    sum: f64,
}

impl<const N: usize> Histogram<N> where [u64; N]: Default {
    fn observe(&mut self, bounds: &[f64; N], seconds: f64) {
        self.count += 1;
        self.sum += seconds;
        for (bucket, bound) in self.buckets.iter_mut().zip(bounds) {
            *bucket += u64::from(seconds <= *bound);
        }
    }

    fn emit(&self, put: &mut impl FnMut(String), name: &str, label: &str, bounds: &[f64; N]) {
        let sep = if label.is_empty() { "" } else { "," };
        for (bound, count) in bounds.iter().zip(self.buckets) {
            put(format!("{PREFIX}_{name}_bucket{{{label}{sep}le=\"{}\"}} {count}", js_number(*bound)));
        }
        put(format!("{PREFIX}_{name}_bucket{{{label}{sep}le=\"+Inf\"}} {}", self.count));
        let labels = if label.is_empty() { String::new() } else { format!("{{{label}}}") };
        put(format!("{PREFIX}_{name}_sum{labels} {}", js_number(self.sum)));
        put(format!("{PREFIX}_{name}_count{labels} {}", self.count));
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Lifecycle {
    Spawned,
    Completed,
    Failed,
    Interrupted,
}

struct ChildMetric {
    help: String,
    kind: &'static str,
    points: Vec<(String, f64)>,
}

type ByPlatform = Vec<(String, u64)>;

fn bump(counts: &mut ByPlatform, platform: &str) {
    match counts.iter_mut().find(|(name, _)| name == platform) {
        Some((_, count)) => *count += 1,
        None => counts.push((platform.to_string(), 1)),
    }
}

fn ensure(counts: &mut ByPlatform, platform: &str) {
    if !counts.iter().any(|(name, _)| name == platform) {
        counts.push((platform.to_string(), 0));
    }
}

#[derive(Default)]
struct State {
    active_sessions: usize,
    started: ByPlatform,
    completed: ByPlatform,
    failed: ByPlatform,
    interrupted: ByPlatform,
    platforms: HashMap<String, String>,
    last_poll_at: f64,
    locked_account_email: Option<String>,
    order_to_registered_seconds: Option<i64>,
    order_to_first_session_seconds: Option<i64>,
    initializing_sessions: i64,
    ready_idle_sessions: i64,
    session_init_errors: u64,
    init_duration: Histogram<11>,
    steps: [Histogram<11>; 5],
    checkouts: [Histogram<11>; 3],
    queue: Histogram<14>,
    no_verdict: [[[u64; 2]; 7]; 2],
    session_start_hook_errors: u64,
    releases: [u64; 3],
    release_refused: HashMap<String, f64>,
    turn_errors: [u64; TURN_ERRORS.len()],
    poll_errors: [u64; 5],
    session_idle: Vec<(String, Option<f64>)>,
    turn_states: Vec<(String, String)>,
    init_started: HashMap<String, Instant>,
    child_metrics: Option<Vec<(String, ChildMetric)>>,
}

pub(super) struct Health {
    runner_id: String,
    client_label: String,
    capacity: i64,
    started_at: Instant,
    state: Mutex<State>,
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn metric_name(name: &str) -> String {
    let mut out: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

pub(super) fn session_label(id: &str) -> String {
    match id.strip_prefix("cse_") {
        Some(rest) => format!("session_{rest}"),
        None => id.to_string(),
    }
}

pub(super) fn seconds_since_issue(issued_at: f64, date: Option<&str>) -> Option<i64> {
    let date = date?;
    let parsed = chrono::DateTime::parse_from_rfc2822(date).ok()?;
    if parsed.with_timezone(&chrono::Utc).format("%a, %d %b %Y %H:%M:%S GMT").to_string() != date {
        return None;
    }
    let seconds = (parsed.timestamp_millis() as f64 / 1000.0 - issued_at).floor();
    (seconds >= 0.0).then_some(seconds as i64)
}

fn attribute_text(value: &Value) -> Option<String> {
    if let Some(text) = value.get("stringValue").and_then(Value::as_str) {
        return Some(text.to_string());
    }
    if let Some(int) = value.get("intValue").filter(|v| !v.is_null()) {
        return Some(match int {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        });
    }
    if let Some(double) = value.get("doubleValue").and_then(Value::as_f64) {
        return Some(js_number(double));
    }
    value.get("boolValue").and_then(Value::as_bool).map(|flag| flag.to_string())
}

fn attribute(attributes: Option<&Value>, key: &str) -> Option<String> {
    attributes?.as_array()?.iter().find(|a| a.get("key").and_then(Value::as_str) == Some(key)).and_then(|a| attribute_text(a.get("value")?))
}

use crate::util::now_ms_f64 as now_ms;

impl Health {
    pub(super) fn new(runner_id: &str, client_label: &str, capacity: i64, order_to_registered_seconds: Option<i64>) -> Health {
        let unknown = vec![(UNKNOWN_PLATFORM.to_string(), 0)];
        Health {
            runner_id: runner_id.to_string(),
            client_label: client_label.to_string(),
            capacity,
            started_at: Instant::now(),
            state: Mutex::new(State {
                started: unknown.clone(),
                completed: unknown.clone(),
                failed: unknown.clone(),
                interrupted: unknown,
                order_to_registered_seconds,
                ..State::default()
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn polled(&self, active_sessions: usize) {
        let mut state = self.state();
        state.last_poll_at = now_ms();
        state.active_sessions = active_sessions;
    }

    pub(super) fn poll_failed(&self, kind: &str) {
        if let Some(index) = POLL_ERROR_KINDS.iter().position(|k| *k == kind) {
            self.state().poll_errors[index] += 1;
        }
    }

    pub(super) fn polled_at_drain(&self) {
        self.state().last_poll_at = now_ms();
    }

    pub(super) fn set_active_sessions(&self, active_sessions: usize) {
        self.state().active_sessions = active_sessions;
    }

    pub(super) fn first_session(&self, issued_at: f64, date: Option<&str>) {
        self.state().order_to_first_session_seconds = seconds_since_issue(issued_at, date);
    }

    pub(super) fn picked_up(&self, id: &str, platform: &str) {
        let label = session_label(id);
        let mut guard = self.state();
        let state = &mut *guard;
        state.session_idle.retain(|(name, _)| *name != label);
        state.session_idle.push((label.clone(), None));
        state.platforms.insert(label, platform.to_string());
        for counts in [&mut state.started, &mut state.completed, &mut state.failed, &mut state.interrupted] {
            ensure(counts, platform);
        }
    }

    pub(super) fn ended(&self, id: &str, active_sessions: usize) {
        let label = session_label(id);
        let mut state = self.state();
        state.session_idle.retain(|(name, _)| *name != label);
        state.platforms.remove(&label);
        state.release_refused.remove(&label);
        state.turn_states.retain(|(name, _)| *name != label);
        state.active_sessions = active_sessions;
        if let Some(metrics) = state.child_metrics.as_mut() {
            let mark = format!("session_id=\"{}\"", escape(&label));
            for (_, metric) in metrics.iter_mut() {
                metric.points.retain(|(labels, _)| !labels.contains(&mark));
            }
            metrics.retain(|(_, metric)| !metric.points.is_empty());
        }
    }

    pub(super) fn lifecycle(&self, platform: &str, what: Lifecycle) {
        let mut state = self.state();
        let counts = match what {
            Lifecycle::Spawned => &mut state.started,
            Lifecycle::Completed => &mut state.completed,
            Lifecycle::Failed => &mut state.failed,
            Lifecycle::Interrupted => &mut state.interrupted,
        };
        bump(counts, platform);
    }

    pub(super) fn session_start_hook_error(&self) {
        self.state().session_start_hook_errors += 1;
    }

    pub(super) fn ready_idle_change(&self, delta: i64) {
        self.state().ready_idle_sessions += delta;
    }

    pub(super) fn turn_result(&self, line: &serde_json::Map<String, Value>) {
        if line.get("is_error") != Some(&Value::Bool(true)) { return; }
        let name = line.get("api_error").and_then(Value::as_str).filter(|s| !s.is_empty());
        let status = line.get("api_error_status").and_then(Value::as_u64).filter(|s| (100..600).contains(s));
        let index = if let Some(name) = name {
            TURN_ERRORS[..12].iter().position(|s| *s == name).unwrap_or(15)
        } else {
            match status {
                Some(429) => 12,
                Some(400..=499) => 13,
                Some(500..=599) => 14,
                None if line.get("terminal_reason").and_then(Value::as_str) != Some("api_error") => return,
                _ => 15,
            }
        };
        self.state().turn_errors[index] += 1;
    }

    pub(super) fn released(&self, id: &str, answer: Option<bool>, parked: bool) {
        let mut state = self.state();
        state.releases[match answer { Some(true) => 0, Some(false) => 1, None => 2 }] += 1;
        if parked && answer != Some(true) {
            let label = session_label(id);
            if state.session_idle.iter().any(|(name, since)| *name == label && since.is_some()) {
                state.release_refused.entry(label).or_insert_with(now_ms);
            }
        }
    }

    pub(super) fn session_idle(&self, id: &str, idle: bool) {
        let label = session_label(id);
        let mut state = self.state();
        if let Some((_, since)) = state.session_idle.iter_mut().find(|(name, _)| *name == label) {
            if !idle {
                *since = None;
                state.release_refused.remove(&label);
            } else if since.is_none() {
                *since = Some(now_ms());
            }
        }
    }

    pub(super) fn turn_state(&self, id: &str, turn: Option<&str>) {
        let label = session_label(id);
        let mut state = self.state();
        match turn {
            None => state.turn_states.retain(|(name, _)| *name != label),
            Some(turn) => match state.turn_states.iter_mut().find(|(name, _)| *name == label) {
                Some((_, known)) => *known = turn.to_string(),
                None => state.turn_states.push((label, turn.to_string())),
            },
        }
    }

    pub(super) fn init_start(&self, id: &str) {
        let mut state = self.state();
        state.initializing_sessions += 1;
        state.init_started.insert(id.to_string(), Instant::now());
    }

    pub(super) fn init_end(&self, id: &str) {
        let mut state = self.state();
        let Some(began) = state.init_started.remove(id) else { return };
        state.initializing_sessions -= 1;
        state.init_duration.observe(&BUCKETS, began.elapsed().as_millis() as f64 / 1000.0);
    }

    pub(super) fn init_steps(&self, steps: &[Option<f64>; 5]) {
        for (histogram, seconds) in self.state().steps.iter_mut().zip(steps) {
            if let Some(seconds) = seconds {
                histogram.observe(&BUCKETS, *seconds);
            }
        }
    }

    pub(super) fn checkout(&self, failed: bool, timeout: bool, seconds: f64) {
        self.state().checkouts[if timeout { 2 } else { usize::from(failed) }].observe(&BUCKETS, seconds);
    }

    pub(super) fn queued(&self, seconds: f64) {
        self.state().queue.observe(&WAIT_BUCKETS, seconds);
    }

    pub(super) fn no_verdict(&self, managed: bool, reason: usize, refused: bool) {
        self.state().no_verdict[usize::from(!managed)][reason][usize::from(refused)] += 1;
    }

    pub(super) fn exit_before_init(&self, id: &str, failed: bool) {
        let mut state = self.state();
        if state.init_started.remove(id).is_none() {
            return;
        }
        state.initializing_sessions -= 1;
        if failed {
            state.session_init_errors += 1;
        }
    }

    pub(super) fn token_issued(&self, email: Option<String>) {
        let mut state = self.state();
        if state.locked_account_email.is_none() {
            state.locked_account_email = email;
        }
    }

    fn take_child_metrics(&self, body: &Value) {
        let mut state = self.state();
        let metrics = state.child_metrics.get_or_insert_with(Vec::new);
        for resource in body.get("resourceMetrics").and_then(Value::as_array).into_iter().flatten() {
            let attributes = resource.pointer("/resource/attributes");
            let session = attribute(attributes, "session.id");
            let platform = attribute(attributes, "client.platform");
            for scope in resource.get("scopeMetrics").and_then(Value::as_array).into_iter().flatten() {
                for metric in scope.get("metrics").and_then(Value::as_array).into_iter().flatten() {
                    let Some(raw_name) = metric.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()) else { continue };
                    let base = metric_name(raw_name);
                    let (kind, name, points) = if let Some(sum) = metric.get("sum").filter(|s| s.is_object()) {
                        let monotonic = sum.get("isMonotonic").and_then(Value::as_bool).unwrap_or(false);
                        let name = if monotonic && !base.ends_with("_total") { format!("{base}_total") } else { base };
                        (if monotonic { "counter" } else { "gauge" }, name, sum.get("dataPoints"))
                    } else if let Some(gauge) = metric.get("gauge").filter(|g| g.is_object()) {
                        ("gauge", base, gauge.get("dataPoints"))
                    } else {
                        continue;
                    };
                    if name.starts_with(PREFIX) {
                        continue;
                    }
                    let index = match metrics.iter().position(|(existing, _)| *existing == name) {
                        Some(index) => index,
                        None => {
                            let help = metric.get("description").and_then(Value::as_str).unwrap_or_default().to_string();
                            metrics.push((name.clone(), ChildMetric { help, kind, points: Vec::new() }));
                            metrics.len() - 1
                        }
                    };
                    for point in points.and_then(Value::as_array).into_iter().flatten() {
                        let mut labels: Vec<(String, String)> = Vec::new();
                        if let Some(session) = &session {
                            labels.push(("session_id".into(), session.clone()));
                        }
                        if let Some(platform) = &platform {
                            labels.push(("client_platform".into(), platform.clone()));
                        }
                        for attribute in point.get("attributes").and_then(Value::as_array).into_iter().flatten() {
                            let Some(key) = attribute.get("key").and_then(Value::as_str) else { continue };
                            let Some(text) = attribute.get("value").and_then(attribute_text) else { continue };
                            let label = metric_name(key);
                            if label.is_empty() || labels.iter().any(|(name, _)| *name == label) {
                                continue;
                            }
                            labels.push((label, text));
                        }
                        let shown = if labels.is_empty() {
                            String::new()
                        } else {
                            format!("{{{}}}", labels.iter().map(|(name, value)| format!("{name}=\"{}\"", escape(value))).collect::<Vec<_>>().join(","))
                        };
                        let value = match point.get("asDouble").and_then(Value::as_f64) {
                            Some(double) => Some(double),
                            None => point.get("asInt").filter(|v| !v.is_null()).and_then(|int| match int {
                                Value::String(text) => Some(super::options::js_number(text)),
                                other => other.as_f64(),
                            }),
                        };
                        let Some(value) = value.filter(|v| v.is_finite()) else { continue };
                        let entry = &mut metrics[index].1.points;
                        match entry.iter_mut().find(|(existing, _)| *existing == shown) {
                            Some((_, old)) => *old = value,
                            None => entry.push((shown, value)),
                        }
                    }
                }
            }
        }
    }

    pub(super) fn healthz(&self) -> String {
        let state = self.state();
        let now = now_ms();
        let polled = state.last_poll_at > 0.0;
        let last_poll_at = polled
            .then(|| chrono::DateTime::from_timestamp_millis(state.last_poll_at as i64).map(|at| at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()))
            .flatten();
        json!({
            "status": "ok",
            "runner_id": self.runner_id,
            "active_sessions": state.active_sessions,
            "last_poll_at": last_poll_at,
            "last_poll_age_ms": polled.then(|| (now - state.last_poll_at) as i64),
        })
        .to_string()
    }

    pub(super) fn metrics(&self) -> String {
        let state = self.state();
        let now = now_ms();
        let age = if state.last_poll_at > 0.0 { now - state.last_poll_at } else { self.started_at.elapsed().as_secs_f64() * 1000.0 } / 1000.0;
        let o = PREFIX;
        let mut out = String::new();
        let mut put = |line: String| {
            out.push_str(&line);
            out.push('\n');
        };
        let identity = format!("runner_id=\"{}\",version=\"{}\",client_label=\"{}\"", escape(&self.runner_id), escape(crate::config::VERSION), escape(&self.client_label));
        put(format!("# HELP {o}_info Self-hosted runner identity (info-style gauge; value is always 1)."));
        put(format!("# TYPE {o}_info gauge"));
        put(format!("{o}_info{{{identity}}} 1"));
        put(format!("# HELP {o}_capacity Max concurrent sessions this runner accepts (--capacity)."));
        put(format!("# TYPE {o}_capacity gauge"));
        put(format!("{o}_capacity {}", self.capacity));
        put(format!("# HELP {o}_order_to_registered_seconds Seconds from Anthropic issuing this runner's work order (before your spawn-runner hook ran) to Anthropic accepting its registration, by Anthropic's clock unless a proxy rewrites the reply's Date header. No value on a runner whose own credential is not a work order (a fixed-fleet runner's, or a placeholder that a proxy replaces) or without a usable Date header. A runner that registers after the order's lease (--expected-spawn-seconds) is refused and has no value, so a lease that is too short does not show here."));
        put(format!("# TYPE {o}_order_to_registered_seconds gauge"));
        if let Some(seconds) = state.order_to_registered_seconds {
            put(format!("{o}_order_to_registered_seconds {seconds}"));
        }
        put(format!("# HELP {o}_order_to_first_session_seconds Seconds from Anthropic issuing this runner's work order to Anthropic's reply to the poll that gave this runner its first session, by the same clock. No value before then, on a pre-warmed runner, on a runner whose own credential is not a work order (a fixed-fleet runner's, or a placeholder that a proxy replaces) or without a usable Date header."));
        put(format!("# TYPE {o}_order_to_first_session_seconds gauge"));
        if let Some(seconds) = state.order_to_first_session_seconds {
            put(format!("{o}_order_to_first_session_seconds {seconds}"));
        }
        put(format!("# HELP {o}_active_sessions Sessions currently being handled by this runner."));
        put(format!("# TYPE {o}_active_sessions gauge"));
        put(format!("{o}_active_sessions {}", state.active_sessions));
        for (name, counts, help) in [
            ("sessions_started_total", &state.started, "Session child processes spawned over the runner's lifetime. One increment per child spawn; a session that is re-spawned (runner restart, re-assignment) counts again. NOT comparable to the orchestrator's spawn_hooks_total (which counts orchestrator spawn-runner hook runs, including warm hints)."),
            ("sessions_completed_total", &state.completed, "Session child processes that ended cleanly over the runner's lifetime: child exited 0, the server closed the session (archive/delete), or the runner released the slot as a clean handoff (idle release, startup timeout, retire / max-session-age release, server deassign). Drain/SIGTERM and the max-lifetime hard-cap kill are NOT counted (those increment sessions_interrupted_total instead)."),
            ("sessions_failed_total", &state.failed, "Session child processes that exited with a non-zero code over the runner's lifetime (crash, OOM, spawn error). Does NOT include idle-release or a server deassign (those count as completed); a deassign the child notices first via its epoch-409 exit lands here only if the server does not refuse the runner's failure result with the same 409 and no poll drops it first, or if it was killed or left with another code."),
            ("sessions_interrupted_total", &state.interrupted, "Session child processes that were terminated for a non-session-outcome reason over its lifetime (drain/SIGTERM, max-lifetime hard-cap kill, released=false backstop, or an external signal). Watchdog and external-signal kills are additionally reported to the server as session failures, unless it has already refused their failure result as out of date or said that the session is over. Closes the accounting: started - (completed + failed + interrupted) equals the number of session children currently running."),
        ] {
            put(format!("# HELP {o}_{name} {help}"));
            put(format!("# TYPE {o}_{name} counter"));
            for (platform, count) in counts {
                put(format!("{o}_{name}{{client_platform=\"{}\"}} {count}", escape(platform)));
            }
        }
        put(format!("# HELP {o}_locked_account Present (value 1) once the runner is locked to an account; absent while fungible."));
        put(format!("# TYPE {o}_locked_account gauge"));
        if let Some(email) = &state.locked_account_email {
            put(format!("{o}_locked_account{{email=\"{}\"}} 1", escape(email)));
        }
        put(format!("# HELP {o}_last_poll_age_seconds Seconds since the last successful pollWork return, or since the process started if none has succeeded yet."));
        put(format!("# TYPE {o}_last_poll_age_seconds gauge"));
        put(format!("{o}_last_poll_age_seconds {}", js_number(age)));
        put(format!("# HELP {o}_poll_errors_total PollWork request failures by error kind (transport=no HTTP response; timeout=client deadline; 5xx/429/4xx by status). All five series present from process start so rate() works and absent() means process-down."));
        put(format!("# TYPE {o}_poll_errors_total counter"));
        for (kind, count) in POLL_ERROR_KINDS.iter().zip(state.poll_errors) {
            put(format!("{o}_poll_errors_total{{error_kind=\"{kind}\"}} {count}"));
        }
        put(format!("# HELP {o}_initializing_sessions Sessions currently in the init phase (handleSession entry to child system/init)."));
        put(format!("# TYPE {o}_initializing_sessions gauge"));
        put(format!("{o}_initializing_sessions {}", state.initializing_sessions));
        put(format!("# HELP {o}_ready_idle_sessions Those of {o}_initializing_sessions whose Claude Code has reported that it is loaded with nothing to run, and has started no work and written no message since."));
        put(format!("# TYPE {o}_ready_idle_sessions gauge"));
        put(format!("{o}_ready_idle_sessions {}", state.ready_idle_sessions));
        put(format!("# HELP {o}_session_init_errors_total Sessions that exited as failed before the child reached init (checkout hook / git prep / token issue / pre-init child crash)."));
        put(format!("# TYPE {o}_session_init_errors_total counter"));
        put(format!("{o}_session_init_errors_total {}", state.session_init_errors));
        put(format!("# HELP {o}_session_init_duration_seconds Wall-clock seconds from session assignment to child init (successful inits only)."));
        put(format!("# TYPE {o}_session_init_duration_seconds histogram"));
        state.init_duration.emit(&mut put, "session_init_duration_seconds", "", &BUCKETS);
        put(format!("# HELP {o}_session_init_step_duration_seconds Wall-clock seconds from session assignment to child init by step (successful inits only)."));
        put(format!("# TYPE {o}_session_init_step_duration_seconds histogram"));
        for (step, histogram) in STEPS.iter().zip(&state.steps) {
            histogram.emit(&mut put, "session_init_step_duration_seconds", &format!("step=\"{step}\""), &BUCKETS);
        }
        put(format!("# HELP {o}_checkout_hook_duration_seconds Wall-clock seconds of each run of the checkout hook (runs that the session's end cut off are not counted)."));
        put(format!("# TYPE {o}_checkout_hook_duration_seconds histogram"));
        for (result, histogram) in ["ok", "failed", "timeout"].iter().zip(&state.checkouts) {
            histogram.emit(&mut put, "checkout_hook_duration_seconds", &format!("result=\"{result}\""), &BUCKETS);
        }
        put(format!("# HELP {o}_session_queue_wait_seconds Seconds each session waited in the queue before it was assigned to this runner by a poll. A session that is still waiting, or that the runner was given when it registered, is not in it."));
        put(format!("# TYPE {o}_session_queue_wait_seconds histogram"));
        state.queue.emit(&mut put, "session_queue_wait_seconds", "", &WAIT_BUCKETS);
        put(format!("# HELP {o}_session_start_hook_errors_total SessionStart hooks that reported an error outcome (nonzero exit, validation/spawn failure, or HTTP/MCP error; one per failing hook execution)."));
        put(format!("# TYPE {o}_session_start_hook_errors_total counter"));
        put(format!("{o}_session_start_hook_errors_total {}", state.session_start_hook_errors));
        put(format!("# HELP {o}_release_calls_total Calls that hand a session back (ReleaseSession), by how each ended (released; declined=the server kept the session, nearly always because input waits for it; failed=an error or no answer). All three series present from process start. A session can take many calls."));
        put(format!("# TYPE {o}_release_calls_total counter"));
        for (outcome, count) in ["released", "declined", "failed"].iter().zip(state.releases) {
            put(format!("{o}_release_calls_total{{outcome=\"{outcome}\"}} {count}"));
        }
        put(format!("# HELP {o}_session_release_refused_seconds Seconds since a call to release this session was first declined or failed since it last went idle. Only a session at a permission prompt can have one. Absent if no such call was declined or failed, or while a turn is running."));
        put(format!("# TYPE {o}_session_release_refused_seconds gauge"));
        for (label, _) in &state.session_idle {
            if let Some(since) = state.release_refused.get(label) {
                let platform = state.platforms.get(label).map_or(UNKNOWN_PLATFORM, String::as_str);
                put(format!("{o}_session_release_refused_seconds{{session_id=\"{}\",client_platform=\"{}\"}} {}", escape(label), escape(platform), to_fixed((now - since) / 1000.0, 3)));
            }
        }
        put(format!("# HELP {o}_turn_api_errors_total Turns that ended on an API error, by cause: a listed name, 429, 4xx, 5xx, or other. All series present from process start."));
        put(format!("# TYPE {o}_turn_api_errors_total counter"));
        for (kind, count) in TURN_ERRORS.iter().zip(state.turn_errors) {
            put(format!("{o}_turn_api_errors_total{{error_kind=\"{kind}\"}} {count}"));
        }
        put(format!("# HELP {o}_hook_no_verdict_total Times that a PreToolUse hook gave no decision on a tool call by failing, as the session's own process reports them. tier: managed for the organization's hooks (of managed settings, of a plugin that they install and of a plugin that it requires), other for any other. reason exit_status: any exit status but 0, 2, 126 and 127 with no JSON answer that was read, so a hook that exits 1 to give no opinion is counted too. call_refused: whether the failure itself refused the call."));
        put(format!("# TYPE {o}_hook_no_verdict_total counter"));
        for (tier, counts) in ["managed", "other"].iter().zip(&state.no_verdict) {
            for (reason, decisions) in REASONS.iter().zip(counts) {
                for (refused, count) in [false, true].iter().zip(decisions) {
                    put(format!("{o}_hook_no_verdict_total{{tier=\"{tier}\",reason=\"{reason}\",call_refused=\"{refused}\"}} {count}"));
                }
            }
        }
        put(format!("# HELP {o}_session_idle_seconds Seconds since the session went idle (turn-end or awaiting-action); 0 while a turn is running, background work is pending, or the session is initializing. One series per active session; disappears at session end."));
        put(format!("# TYPE {o}_session_idle_seconds gauge"));
        for (label, since) in &state.session_idle {
            let shown = since.map_or_else(|| "0".to_string(), |since| to_fixed((now - since) / 1000.0, 3));
            let platform = state.platforms.get(label).map_or(UNKNOWN_PLATFORM, String::as_str);
            put(format!("{o}_session_idle_seconds{{session_id=\"{}\",client_platform=\"{}\"}} {shown}", escape(label), escape(platform)));
        }
        put(format!("# HELP {o}_session_turn_state The turn state the server reports for a session whose tools this runner hosts, in the state label; the value is always 1. busy: a worker holds the session. waiting: a question is waiting for the user. rest: no worker, and the last one reported idle. lost: no worker, and the last one did not report idle, or none has started."));
        put(format!("# TYPE {o}_session_turn_state gauge"));
        for (label, turn) in &state.turn_states {
            let platform = state.platforms.get(label).map_or(UNKNOWN_PLATFORM, String::as_str);
            put(format!("{o}_session_turn_state{{session_id=\"{}\",client_platform=\"{}\",state=\"{}\"}} 1", escape(label), escape(platform), turn));
        }
        for (name, metric) in state.child_metrics.iter().flatten() {
            put(format!("# HELP {name} {}", metric.help.replace('\\', "\\\\").replace('\n', "\\n")));
            put(format!("# TYPE {name} {}", metric.kind));
            for (labels, value) in &metric.points {
                put(format!("{name}{labels} {}", js_number(*value)));
            }
        }
        out
    }
}

fn local(peer: &std::net::SocketAddr) -> bool {
    match peer.ip() {
        std::net::IpAddr::V4(ip) => ip == std::net::Ipv4Addr::LOCALHOST,
        std::net::IpAddr::V6(ip) => ip == std::net::Ipv6Addr::LOCALHOST || ip.to_ipv4_mapped() == Some(std::net::Ipv4Addr::LOCALHOST),
    }
}

fn ipv6_unavailable(error: &std::io::Error) -> bool {
    matches!(crate::platform::errno(error), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL))
}

fn listen_message(error: &std::io::Error, port: u16) -> String {
    let code = super::start::errno_name(error);
    let words = match code.as_str() {
        "EADDRINUSE" => "address already in use".to_string(),
        "EACCES" => "permission denied".to_string(),
        "EADDRNOTAVAIL" => "address not available".to_string(),
        _ => error.kind().to_string().to_lowercase(),
    };
    format!("listen {code}: {words} :::{port}")
}

fn reply(status: &str, headers: &[(&str, String)], body: &str) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !headers.iter().any(|(name, _)| *name == "Content-Length") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body.as_bytes());
    bytes
}

async fn serve_one(mut stream: tokio::net::TcpStream, peer: std::net::SocketAddr, health: std::sync::Arc<Health>, log: super::start::Log) {
    let mut pending = Vec::new();
    let mut chunk = [0u8; 8192];
    let end = loop {
        if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if pending.len() > 65_536 {
            return;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&pending[..end]).into_owned();
    let mut request_line = head.lines().next().unwrap_or_default().split(' ');
    let (method, url) = (request_line.next().unwrap_or_default().to_string(), request_line.next().unwrap_or_default().to_string());
    let answer = if method == "POST" && url == "/v1/metrics" {
        if !local(&peer) {
            reply("403 Forbidden", &[], "")
        } else {
            let length: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
            let mut body = pending[end + 4..].to_vec();
            if length > BODY_MAX || body.len() > BODY_MAX {
                let _ = stream.write_all(&reply("413 Payload Too Large", &[], "")).await;
                return;
            }
            while body.len() < length {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&chunk[..n]),
                }
            }
            match serde_json::from_slice::<Value>(&body) {
                Ok(parsed) if parsed.is_object() => {
                    health.take_child_metrics(&parsed);
                    reply("200 OK", &[], "")
                }
                Ok(other) => {
                    log.line(&format!("[runner:warn] /v1/metrics rejected malformed body: {} is not an object", if other.is_null() { "null" } else { "the body" }));
                    reply("400 Bad Request", &[], "")
                }
                Err(error) => {
                    log.line(&format!("[runner:warn] /v1/metrics rejected malformed body: JSON Parse error: {error}"));
                    reply("400 Bad Request", &[], "")
                }
            }
        }
    } else if method == "GET" && url == "/metrics" {
        let text = health.metrics();
        reply("200 OK", &[("Content-Type", "text/plain; version=0.0.4; charset=utf-8".into()), ("Content-Length", text.len().to_string())], &text)
    } else if method != "GET" || url != "/healthz" {
        reply("404 Not Found", &[("Content-Type", "text/plain".into())], "not found\n")
    } else {
        let text = health.healthz();
        reply("200 OK", &[("Content-Type", "application/json".into()), ("Content-Length", text.len().to_string())], &text)
    };
    let _ = stream.write_all(&answer).await;
    let _ = stream.shutdown().await;
}

pub(super) async fn listen(port: u16, health: std::sync::Arc<Health>, log: super::start::Log) -> Option<(u16, tokio::task::JoinHandle<()>)> {
    let bound = match tokio::net::TcpListener::bind(("::", port)).await {
        Err(error) if ipv6_unavailable(&error) => tokio::net::TcpListener::bind(("0.0.0.0", port)).await,
        other => other,
    };
    let listener = match bound {
        Ok(listener) => listener,
        Err(error) => {
            log.line(&format!("[runner:warn] /healthz listener failed on port {port}: {} \u{2014} continuing without health endpoint", listen_message(&error, port)));
            return None;
        }
    };
    let bound = listener.local_addr().map(|addr| addr.port()).unwrap_or(port);
    log.line(&format!("[runner:health] /healthz and /metrics listening on :{bound}"));
    let server = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            tokio::spawn(serve_one(stream, peer, health.clone(), log.clone()));
        }
    });
    Some((bound, server))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_count_sessions_by_platform_and_carry_child_metrics() {
        let health = Health::new("runner_1", "ci-host", 2, Some(7));
        health.polled(1);
        health.poll_failed("5xx");
        health.picked_up("cse_abc", "cli");
        health.init_start("cse_abc");
        health.lifecycle("cli", Lifecycle::Spawned);
        health.init_end("cse_abc");
        health.token_issued(Some("dev@example.com".into()));
        health.take_child_metrics(&json!({
            "resourceMetrics": [{
                "resource": { "attributes": [{ "key": "session.id", "value": { "stringValue": "session_abc" } }] },
                "scopeMetrics": [{ "metrics": [
                    { "name": "claude_code.cost.usage", "description": "Cost", "sum": { "isMonotonic": true, "dataPoints": [{ "asDouble": 0.5, "attributes": [{ "key": "model", "value": { "stringValue": "haiku" } }] }] } },
                    { "name": "claude_code_self_hosted_runner_fake", "gauge": { "dataPoints": [{ "asInt": "3" }] } }
                ] }]
            }]
        }));
        let text = health.metrics();
        assert!(text.starts_with("# HELP claude_code_self_hosted_runner_info Self-hosted runner identity (info-style gauge; value is always 1).\n# TYPE claude_code_self_hosted_runner_info gauge\n"));
        assert!(text.contains(&format!("claude_code_self_hosted_runner_info{{runner_id=\"runner_1\",version=\"{}\",client_label=\"ci-host\"}} 1\n", crate::config::VERSION)));
        assert!(text.contains("claude_code_self_hosted_runner_order_to_registered_seconds 7\n"));
        assert!(!text.contains("\nclaude_code_self_hosted_runner_order_to_first_session_seconds "));
        assert!(text.contains("claude_code_self_hosted_runner_sessions_started_total{client_platform=\"unknown\"} 0\nclaude_code_self_hosted_runner_sessions_started_total{client_platform=\"cli\"} 1\n"));
        assert!(text.contains("claude_code_self_hosted_runner_sessions_failed_total{client_platform=\"cli\"} 0\n"));
        assert!(text.contains("claude_code_self_hosted_runner_locked_account{email=\"dev@example.com\"} 1\n"));
        assert!(text.contains("claude_code_self_hosted_runner_poll_errors_total{error_kind=\"transport\"} 0\nclaude_code_self_hosted_runner_poll_errors_total{error_kind=\"timeout\"} 0\nclaude_code_self_hosted_runner_poll_errors_total{error_kind=\"5xx\"} 1\n"));
        assert!(text.contains("claude_code_self_hosted_runner_initializing_sessions 0\n"));
        assert!(text.contains("claude_code_self_hosted_runner_session_init_duration_seconds_bucket{le=\"2.5\"} 1\n"));
        assert!(text.contains("claude_code_self_hosted_runner_session_init_duration_seconds_count 1\n"));
        assert!(text.contains("claude_code_self_hosted_runner_session_idle_seconds{session_id=\"session_abc\",client_platform=\"cli\"} 0\n"));
        assert!(text.contains("# HELP claude_code_cost_usage_total Cost\n# TYPE claude_code_cost_usage_total counter\nclaude_code_cost_usage_total{session_id=\"session_abc\",model=\"haiku\"} 0.5\n"));
        assert!(!text.contains("claude_code_self_hosted_runner_fake"));
        health.ended("cse_abc", 0);
        let text = health.metrics();
        assert!(!text.contains("session_abc"));
        assert!(text.contains("claude_code_self_hosted_runner_active_sessions 0\n"));
    }

    #[test]
    fn runner_metrics_separate_steps_checkout_results_and_hook_decisions() {
        let health = Health::new("runner_1", "host", 1, None);
        health.init_steps(&[Some(0.2), Some(1.5), None, None, Some(0.4)]);
        health.checkout(true, true, 3.0);
        health.queued(7.0);
        health.no_verdict(false, 2, true);
        let text = health.metrics();
        for sample in [
            "session_init_step_duration_seconds_bucket{step=\"prepare\",le=\"1\"} 0",
            "session_init_step_duration_seconds_bucket{step=\"prepare\",le=\"2.5\"} 1",
            "session_init_step_duration_seconds_count{step=\"sources\"} 0",
            "checkout_hook_duration_seconds_sum{result=\"timeout\"} 3",
            "session_queue_wait_seconds_sum 7",
            "hook_no_verdict_total{tier=\"other\",reason=\"exit_status\",call_refused=\"true\"} 1",
        ] {
            assert!(text.contains(&format!("{PREFIX}_{sample}\n")), "{sample}");
        }
    }

    #[test]
    fn named_turn_failures_take_priority_over_http_status() {
        let health = Health::new("runner_1", "host", 1, None);
        for line in [
            json!({"is_error":true,"api_error":"usage_limit_reached","api_error_status":403}),
            json!({"is_error":true,"api_error_status":429}),
            json!({"is_error":false,"api_error_status":403}),
        ] {
            health.turn_result(line.as_object().unwrap());
        }
        let shown = health.metrics();
        for sample in ["usage_limit_reached\"} 1", "429\"} 1", "4xx\"} 0"] {
            assert!(shown.contains(&format!("{PREFIX}_turn_api_errors_total{{error_kind=\"{sample}\n")));
        }
    }

    #[test]
    fn release_failures_last_only_until_the_next_turn() {
        let health = Health::new("runner_1", "host", 1, None);
        health.picked_up("cse_ok", "cli");
        health.session_idle("cse_ok", true);
        health.released("cse_ok", Some(false), true);
        health.released("cse_ok", None, true);
        let sample = "session_release_refused_seconds{session_id=\"session_ok\",client_platform=\"cli\"}";
        assert!(health.metrics().contains(sample));
        health.session_idle("cse_ok", false);
        let shown = health.metrics();
        assert!(!shown.contains(sample));
        assert!(shown.contains("release_calls_total{outcome=\"declined\"} 1\n"));
        assert!(shown.contains("release_calls_total{outcome=\"failed\"} 1\n"));
    }

    #[test]
    fn a_session_that_fails_before_init_is_an_init_error() {
        let health = Health::new("runner_1", "h", 1, None);
        health.init_start("cse_1");
        health.exit_before_init("cse_1", true);
        let text = health.metrics();
        assert!(text.contains("claude_code_self_hosted_runner_session_init_errors_total 1\n"));
        assert!(text.contains("claude_code_self_hosted_runner_initializing_sessions 0\n"));
    }

    #[test]
    fn the_order_delay_needs_a_date_in_utc_string_form() {
        assert_eq!(seconds_since_issue(1_800_000_000.0, Some("Fri, 15 Jan 2027 08:00:05 GMT")), Some(5));
        assert_eq!(seconds_since_issue(1_800_000_000.0, Some("Fri, 15 Jan 2027 08:00:05 +0000")), None);
        assert_eq!(seconds_since_issue(1_800_000_010.0, Some("Fri, 15 Jan 2027 08:00:05 GMT")), None);
        assert_eq!(seconds_since_issue(1_800_000_000.0, None), None);
    }

    #[test]
    fn only_unavailable_ipv6_triggers_ipv4_fallback() {
        for code in [libc::EAFNOSUPPORT, libc::EADDRNOTAVAIL] {
            assert!(ipv6_unavailable(&std::io::Error::from_raw_os_error(code)));
        }
        for code in [libc::EADDRINUSE, libc::EACCES, libc::EMFILE] {
            assert!(!ipv6_unavailable(&std::io::Error::from_raw_os_error(code)));
        }
    }

    async fn start_test_server(health: std::sync::Arc<Health>) -> (u16, tokio::task::JoinHandle<()>) {
        // Let the server reserve its own port. Dropping a separate probe before
        // starting the server lets a parallel test claim the port in between.
        let log = super::super::start::Log::quiet();
        let (port, server) = listen(0, health, log.clone()).await.unwrap_or_else(|| panic!("{:#?}", log.lines()));
        assert_ne!(port, 0);
        assert!(log.lines().iter().any(|l| l == &format!("[runner:health] /healthz and /metrics listening on :{port}")), "{:#?}", log.lines());
        (port, server)
    }

    #[tokio::test]
    async fn an_occupied_health_port_is_reported_without_replacing_the_listener() {
        let health = std::sync::Arc::new(Health::new("runner_9", "h", 1, None));
        let (port, server) = start_test_server(health.clone()).await;
        let log = super::super::start::Log::quiet();
        assert!(listen(port, health, log.clone()).await.is_none());
        assert!(log.lines().iter().any(|line| line.contains("EADDRINUSE")), "{:#?}", log.lines());
        assert!(!server.is_finished());
        server.abort();
    }

    #[tokio::test]
    async fn the_page_answers_healthz_metrics_and_takes_child_metrics_from_this_machine() {
        let health = std::sync::Arc::new(Health::new("runner_9", "h", 1, None));
        let (port, server) = start_test_server(health).await;
        let ask = |request: String| async move {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            out
        };
        let healthz = ask("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n".into()).await;
        assert!(healthz.starts_with("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"), "{healthz}");
        assert!(healthz.ends_with(r#"{"status":"ok","runner_id":"runner_9","active_sessions":0,"last_poll_at":null,"last_poll_age_ms":null}"#), "{healthz}");
        let missing = ask("GET /nope HTTP/1.1\r\n\r\n".into()).await;
        assert!(missing.starts_with("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n") && missing.ends_with("not found\n"), "{missing}");
        let body = r#"{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"x.y","gauge":{"dataPoints":[{"asInt":2}]}}]}]}]}"#;
        let posted = ask(format!("POST /v1/metrics HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len())).await;
        assert!(posted.starts_with("HTTP/1.1 200 OK"), "{posted}");
        let bad = ask("POST /v1/metrics HTTP/1.1\r\nContent-Length: 3\r\n\r\n{x}".into()).await;
        assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
        let metrics = ask("GET /metrics HTTP/1.1\r\n\r\n".into()).await;
        assert!(metrics.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n"), "{metrics}");
        assert!(metrics.ends_with("# HELP x_y \n# TYPE x_y gauge\nx_y 2\n"), "{metrics}");
        server.abort();
    }
}
