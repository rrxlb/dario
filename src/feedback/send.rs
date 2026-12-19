use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{json, Value};
use crate::tools::Runtime;
use super::{gate, report::{self, Report, ReportInput, Scope}};

const MAX_BODY: usize = 8 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Sent { feedback_id: String },
    NotSignedIn,
    PolicyDisabled,
    Cancelled,
    Failed(Option<String>),
}

struct Failure { reason: Option<&'static str>, status: Option<u16>, too_large: bool, is_zdr: bool, unavailable: Option<String> }
enum Attempt { Sent(String), Cancelled, Failed(Failure) }

fn stripped(payload: &Value, keep_raw: bool) -> Value {
    let mut map = serde_json::Map::new();
    if let Some(source) = payload.as_object() {
        for (key, value) in source {
            if matches!(key.as_str(), "transcript" | "subagentTranscripts" | "lastApiRequest" | "recentSessionTranscripts") { continue; }
            if matches!(key.as_str(), "rawTranscriptJsonl" | "debugLog") && (!keep_raw || value.is_null() || value.as_str() == Some("")) { continue; }
            map.insert(key.clone(), value.clone());
        }
    }
    map.insert("transcript".into(), json!([]));
    Value::Object(map)
}

fn failure(reason: Option<&'static str>, status: Option<u16>, too_large: bool) -> Attempt {
    Attempt::Failed(Failure { reason, status, too_large, is_zdr: false, unavailable: None })
}

fn request_session_id(payload: &Value) -> Option<String> {
    let id = payload.get("latestAssistantAPIMessageId")?.as_str()?;
    for line in payload.get("rawTranscriptJsonl")?.as_str()?.lines().rev() {
        let Ok(row) = serde_json::from_str::<Value>(line) else { continue };
        if row.get("type").and_then(Value::as_str) != Some("assistant") || row.pointer("/message/id").and_then(Value::as_str) != Some(id) { continue; }
        let session = row.get("requestSessionId").and_then(Value::as_str)
            .or_else(|| row.pointer("/forkedFrom/sessionId").and_then(Value::as_str))
            .or_else(|| row.get("sessionId").and_then(Value::as_str))?;
        return uuid::Uuid::parse_str(session).ok().map(|_| session.to_owned());
    }
    None
}

fn request_body(report: &Report, session_id: Option<&str>) -> Vec<u8> {
    let mut body = report::content_body(report);
    if let Some(id) = session_id {
        if body.last() == Some(&b'}') {
            body.pop();
            body.extend_from_slice(b",\"session_id\":");
            body.extend_from_slice(serde_json::to_string(id).unwrap().as_bytes());
            body.push(b'}');
        }
    }
    body
}

async fn attempt(rt: &Runtime, report: &Report, cancel: &AtomicBool, session_id: Option<&str>) -> Attempt {
    if cancel.load(Ordering::SeqCst) { return Attempt::Cancelled; }
    if crate::config::essential_traffic_only() { return failure(None, None, false); }
    if !crate::policy_limits::allowed("allow_product_feedback") { return failure(Some("policy_blocked"), None, false); }
    if !rt.api.has_auth() { return failure(Some("auth_error"), None, false); }
    match gate::select("/feedback") {
        gate::Mode::Post => {}
        gate::Mode::Disabled { .. } => return failure(Some("policy_blocked"), None, false),
        gate::Mode::Bundle { cause: "no_creds", .. } => return failure(Some("auth_error"), None, false),
        gate::Mode::Bundle { .. } => return failure(Some("not_first_party"), None, false),
    }
    attempt_http(&rt.api, report, cancel, session_id).await
}

async fn attempt_http(api: &crate::api::ApiClient, report: &Report, cancel: &AtomicBool, session_id: Option<&str>) -> Attempt {
    if cancel.load(Ordering::SeqCst) { return Attempt::Cancelled; }
    let body = request_body(report, session_id);
    if body.len() > MAX_BODY { return failure(Some("payload_too_large_precheck"), None, true); }
    if let Err(reason) = crate::privacy::json(api.base_url(), crate::privacy::Purpose::Feedback, &report.payload).await {
        return failure(Some(reason), None, false);
    }
    if cancel.load(Ordering::SeqCst) { return Attempt::Cancelled; }
    let request = api.feedback_request(body);
    tokio::pin!(request);
    let response = loop {
        tokio::select! {
            result = &mut request => break result,
            _ = tokio::time::sleep(Duration::from_millis(25)) => if cancel.load(Ordering::SeqCst) { return Attempt::Cancelled; },
        }
    };
    let response = match response {
        Ok(response) => response,
        Err(error) => return failure(Some(if error.is_timeout() { "timeout" } else { "network_error" }), None, false),
    };
    let status = response.status().as_u16();
    if status == 413 { return failure(Some("payload_too_large_413"), Some(status), true); }
    let body = response.json::<Value>();
    tokio::pin!(body);
    let data = loop {
        tokio::select! {
            result = &mut body => break result.unwrap_or(Value::Null),
            _ = tokio::time::sleep(Duration::from_millis(25)) => if cancel.load(Ordering::SeqCst) { return Attempt::Cancelled; },
        }
    };
    if status == 200 {
        return match data.get("feedback_id").and_then(Value::as_str).filter(|id| !id.is_empty()) {
            Some(id) => Attempt::Sent(id.to_owned()),
            None => failure(Some("missing_feedback_id"), None, false),
        };
    }
    let code = data.pointer("/error/details/error_code").and_then(Value::as_str);
    let message = data.pointer("/error/message").and_then(Value::as_str).unwrap_or("");
    let zdr = code == Some("feedback_retention_blocked") || (code.is_none() && status == 403 && data.pointer("/error/type").and_then(Value::as_str) == Some("permission_error") && message.contains("Custom data retention settings"));
    let org = matches!(code, Some("feedback_disabled" | "feedback_third_party_blocked"))
        || (code.is_none() && status == 403 && matches!(message, "Feedback submission is disabled by your organization's policy." | "Your organization does not accept feedback."));
    if zdr || code == Some("feedback_disabled") { gate::record_policy_refusal(); }
    let reason = if zdr { "zdr_org" } else if org { "org_refused" } else if code == Some("oauth_scope_insufficient") { "scope_refused" } else if status == 401 { "auth_refused" } else { "http_error" };
    let unavailable = if zdr {
        Some("Feedback collection is not available for organizations with custom data retention policies.".to_owned())
    } else if org {
        Some(if message.is_empty() { "Your organization does not accept feedback.".to_owned() } else { crate::redact_secrets::redact_str(message) })
    } else { None };
    Attempt::Failed(Failure { reason: Some(reason), status: Some(status), too_large: false, is_zdr: zdr, unavailable })
}

fn advance_retry(report: &mut Report, level: &mut u8, result: &Attempt) -> bool {
    let Attempt::Failed(failure) = result else { return false };
    let next = if *level == 0 && failure.too_large { Some(1) }
        else if *level < 2 && (failure.too_large || (failure.reason == Some("timeout") && report::content_body(report).len() > MAX_BODY / 8)) { Some(2) }
        else { None };
    if let Some(next) = next {
        report.payload = stripped(&report.payload, next == 1);
        *level = next;
        true
    } else { false }
}

async fn submit(rt: &Runtime, mut report: Report, cancel: &AtomicBool) -> Attempt {
    let session_id = request_session_id(&report.payload);
    let mut level = 0;
    loop {
        let result = attempt(rt, &report, cancel, session_id.as_deref()).await;
        if !advance_retry(&mut report, &mut level, &result) { return result; }
    }
}

fn post_input(input: &ReportInput) -> ReportInput {
    ReportInput { description: input.description.clone(), scope: match input.scope { Scope::Session => Scope::Session, Scope::Day => Scope::Day, Scope::Week => Scope::Week }, surface: input.surface.clone(), survey: input.survey.clone(), whole_transcript: input.whole_transcript, exclude_third_party: true }
}

pub async fn post(rt: &Runtime, input: &ReportInput, cancel: &AtomicBool) -> SendOutcome {
    crate::policy_limits::wait_for_load().await;
    send_report(rt, report::build(rt, &post_input(input)), cancel).await
}

pub async fn post_with_messages(rt: &Runtime, input: &ReportInput, messages: &[crate::api::Message], cancel: &AtomicBool) -> SendOutcome {
    crate::policy_limits::wait_for_load().await;
    send_report(rt, report::build_with_messages(rt, &post_input(input), messages), cancel).await
}

async fn send_report(rt: &Runtime, report: anyhow::Result<Report>, cancel: &AtomicBool) -> SendOutcome {
    let report = match report { Ok(report) => report, Err(e) => return SendOutcome::Failed(Some(e.to_string())) };
    match submit(rt, report, cancel).await {
        Attempt::Sent(feedback_id) => SendOutcome::Sent { feedback_id },
        Attempt::Cancelled => SendOutcome::Cancelled,
        Attempt::Failed(f) => match f.reason {
            Some("auth_error" | "auth_refused" | "scope_refused") => SendOutcome::NotSignedIn,
            Some("policy_blocked" | "zdr_org" | "org_refused") => SendOutcome::PolicyDisabled,
            reason => SendOutcome::Failed(reason.map(str::to_owned)),
        },
    }
}

fn unavailable(mode: gate::Mode) -> Option<String> {
    const ISSUE: &str = "https://github.com/anthropics/claude-code/issues";
    match mode {
        gate::Mode::Post => None,
        gate::Mode::Disabled { reason } => Some(reason),
        gate::Mode::Bundle { cause: "no_creds", .. } => Some(format!("/feedback requires Anthropic credentials (OAuth or API key). Report issues at {ISSUE}")),
        gate::Mode::Bundle { cause: "provider" | "gateway", label, .. } => Some(format!("/feedback is not available when using {}. Report issues at {ISSUE}", label.unwrap_or("an API gateway"))),
        gate::Mode::Bundle { cause: "hybrid_organization", .. } => Some("/feedback cannot send a report: this conversation or this Claude Code process ran under an organization sign-in (not a claude.ai login), or Claude Code could not check that. In the terminal, /feedback saves the report in a local file.".into()),
        gate::Mode::Bundle { .. } => None,
    }
}

pub fn init_mode() -> Option<&'static str> {
    match gate::select("/feedback") {
        gate::Mode::Post => Some("post"),
        gate::Mode::Bundle { .. } => Some("bundle"),
        gate::Mode::Disabled { .. } if gate::environment_disabled() => Some("disabled"),
        gate::Mode::Disabled { .. } => None,
    }
}

const RESERVED_FIELDS: [&str; 20] = [
    "latestAssistantMessageId", "latestAssistantAPIMessageId", "lastInterruptedAssistantAPIMessageId", "message_count",
    "datetime", "description", "surface", "platform", "gitRepo", "commitSha", "remoteWorkspace", "remoteSessionId",
    "version", "hostEnvironment", "replMode", "transcript", "subagentTranscripts", "rawTranscriptJsonl",
    "recentSessionTranscripts", "debugLog",
];

fn cut_utf16(text: &str, max: usize) -> &str {
    let mut units = 0;
    for (index, c) in text.char_indices() {
        units += c.len_utf16();
        if units > max {
            return &text[..index];
        }
    }
    text
}

fn fields_payload(description: &str, fields: &serde_json::Map<String, Value>, max_description_chars: Option<usize>) -> Value {
    let description = crate::redact_secrets::redact_str(description);
    let description = match max_description_chars {
        Some(max) => cut_utf16(&description, max).to_owned(),
        None => description,
    };
    let mut payload = json!({
        "latestAssistantMessageId": null,
        "latestAssistantAPIMessageId": null,
        "lastInterruptedAssistantAPIMessageId": null,
        "message_count": 0,
        "datetime": crate::transcript::now_iso(),
        "description": description,
        "surface": "cli",
        "platform": crate::platform::node_platform(),
        "gitRepo": false,
        "commitSha": null,
        "version": crate::config::VERSION,
        "transcript": [],
    });
    if let Some(map) = payload.as_object_mut() {
        for (key, value) in fields.iter().filter(|(key, _)| !RESERVED_FIELDS.contains(&key.as_str())) {
            map.insert(key.clone(), value.clone());
        }
    }
    payload
}

pub async fn post_fields(
    rt: &Runtime,
    description: &str,
    fields: serde_json::Map<String, Value>,
    max_description_chars: Option<usize>,
    timeout: Duration,
) -> Result<String, Option<&'static str>> {
    if crate::tips::provider() != "firstParty" {
        return Err(Some("not_first_party"));
    }
    if crate::config::essential_traffic_only() {
        return Err(None);
    }
    if !crate::policy_limits::allowed("allow_product_feedback") {
        return Err(Some("policy_blocked"));
    }
    if !rt.api.has_auth() {
        return Err(Some("auth_error"));
    }
    let report = Report { payload: fields_payload(description, &fields, max_description_chars), transcript_path: None, whole_transcript: false };
    let cancel = AtomicBool::new(false);
    match tokio::time::timeout(timeout, attempt_http(&rt.api, &report, &cancel, None)).await {
        Err(_) => Err(Some("timeout")),
        Ok(Attempt::Sent(id)) => Ok(id),
        Ok(Attempt::Cancelled) => Err(None),
        Ok(Attempt::Failed(failure)) => Err(failure.reason),
    }
}

pub async fn submit_feedback_control(rt: &Runtime, request: &Value) -> Value {
    submit_feedback_control_inner(rt, request, None).await
}

pub async fn submit_feedback_control_with_messages(rt: &Runtime, request: &Value, messages: &[crate::api::Message]) -> Value {
    submit_feedback_control_inner(rt, request, Some(messages)).await
}

async fn submit_feedback_control_inner(rt: &Runtime, request: &Value, messages: Option<&[crate::api::Message]>) -> Value {
    let cancel = AtomicBool::new(false);
    let local = request.get("save_locally").and_then(Value::as_bool) == Some(true) && request.get("draft_id").is_none_or(Value::is_null);
    if !local { crate::policy_limits::wait_for_load().await; }
    let mode = gate::select("/feedback");
    if local {
        if let gate::Mode::Disabled { reason } = &mode {
            if !gate::local_save_allowed() { return json!({"feedback_id": null, "unavailable_reason": reason}); }
        }
    } else if let Some(reason) = unavailable(mode) {
        return json!({"feedback_id": null, "unavailable_reason": reason});
    }
    if let Some(id) = request.get("draft_id").and_then(Value::as_str) {
        return submit_draft(rt, id, request, messages, &cancel).await;
    }
    let input = ReportInput {
        description: request.get("description").and_then(Value::as_str).unwrap_or("").to_owned(),
        surface: request.get("surface").and_then(Value::as_str).unwrap_or("sdk").to_owned(),
        scope: Scope::Session, survey: request.get("survey").filter(|survey| survey.is_object()).cloned(), whole_transcript: false, exclude_third_party: !local,
    };
    let built = match messages { Some(messages) => report::build_with_messages(rt, &input, messages), None => report::build(rt, &input) };
    let report = match built { Ok(report) => report, Err(_) => return json!({"feedback_id":null,"failure_reason": if local { "bundle_write_failed" } else { "report_build_failed" }}) };
    if local {
        return match report::write_bundle(&report, &crate::config::config_dir(), &cancel).await {
            Ok(bundle) => json!({"feedback_id":bundle.bundle_id,"bundle_path":bundle.path}),
            Err(_) => json!({"feedback_id":null,"failure_reason":"bundle_write_failed"}),
        };
    }
    match submit(rt, report, &cancel).await {
        Attempt::Sent(id) => json!({"feedback_id":id}),
        Attempt::Cancelled => json!({"feedback_id":null}),
        Attempt::Failed(f) => {
            let mut response = json!({"feedback_id":null});
            if let Some(reason) = f.reason { response["failure_reason"] = json!(reason); }
            if let Some(status) = f.status { response["status_code"] = json!(status); }
            if f.is_zdr { response["is_zdr_org"] = json!(true); }
            if let Some(reason) = f.unavailable { response["unavailable_reason"] = json!(reason); }
            response
        }
    }
}

fn previous_draft_history(draft: &Value) -> Option<(Value, Value)> {
    let path = super::drafts::previous_transcript_path(draft)?;
    let raw = report::previous_session_transcript(&path)?;
    let session = draft.get("source_session_id")?.as_str()?;
    let cwd = draft.get("cwd")?.as_str()?;
    let rows: Vec<Value> = raw.lines().filter_map(|line| serde_json::from_str(line).ok()).collect();
    if !rows.iter().any(|row| row.get("sessionId").and_then(Value::as_str) == Some(session) && row.get("cwd").and_then(Value::as_str) == Some(cwd)) { return None; }
    let mut messages = Vec::new();
    for row in rows {
        let kind = row.get("type").and_then(Value::as_str);
        if !matches!(kind, Some("user" | "assistant")) || row.get("isSidechain") == Some(&Value::Bool(true))
            || !row.get("uuid").is_some_and(Value::is_string) || !row.get("timestamp").is_some_and(Value::is_string) || row.get("message").is_none() { continue; }
        let mut message = serde_json::Map::new();
        for key in ["type", "uuid", "timestamp", "message", "isMeta", "toolUseResult", "isCompactSummary", "repeatsCompactSummary", "requestId"] {
            if let Some(value) = row.get(key) { message.insert(key.into(), value.clone()); }
        }
        messages.push(Value::Object(message));
    }
    Some((Value::Array(messages), Value::String(raw)))
}

fn suffix_budget(costs: &[usize], budget: usize) -> (usize, usize, Vec<usize>) {
    let mut kept = 0;
    let mut start = costs.len();
    let mut oversized = Vec::new();
    while start > 0 {
        let cost = costs[start - 1];
        if cost > budget { oversized.push(start - 1); start -= 1; continue; }
        if kept + cost > budget { break; }
        kept += cost;
        start -= 1;
    }
    (start, kept, oversized)
}

fn encoded_row_cost(value: &Value) -> usize {
    let inner = serde_json::to_string(value).expect("JSON value");
    serde_json::to_string(&inner).expect("JSON string").len() - 2
}

fn encoded_raw_cost(value: &str) -> usize {
    let inner = serde_json::to_string(value).expect("JSON string");
    serde_json::to_string(&inner[1..inner.len() - 1]).expect("JSON string").len() - 2
}

fn fit_draft(report: &mut Report) {
    let size = report::content_body(report).len();
    if size <= MAX_BODY { return; }
    let Some(map) = report.payload.as_object_mut() else { return };
    let Some(rows) = map.get("transcript").and_then(Value::as_array) else { return };
    let total = rows.len();
    let costs: Vec<usize> = rows.iter().map(|row| encoded_row_cost(row) + 1).collect();
    let row_bytes: usize = costs.iter().sum();
    let raw_bytes = map.get("rawTranscriptJsonl").and_then(Value::as_str).map_or(0, encoded_raw_cost);
    let excess = size - (MAX_BODY - 65_536);
    let budget = if excess <= row_bytes { row_bytes - excess } else { row_bytes.saturating_sub(excess.saturating_sub(raw_bytes)) };
    let (start, kept_bytes, oversized) = suffix_budget(&costs, budget);
    let kept = total - start - oversized.len();
    let removed_bytes = row_bytes - kept_bytes;
    let raw_reduction = excess.saturating_sub(removed_bytes);
    let mut raw = map.get("rawTranscriptJsonl").and_then(Value::as_str).map(str::to_owned);
    let mut raw_state = if raw.is_some() { "untouched" } else { "absent" };
    if raw_reduction > 0 {
        if let Some(text) = &raw {
            let raw_budget = raw_bytes.saturating_sub(raw_reduction);
            if raw_budget == 0 { raw = None; raw_state = "omitted"; }
            else {
                let lines: Vec<&str> = text.split('\n').collect();
                let line_costs: Vec<usize> = lines.iter().map(|line| encoded_raw_cost(&format!("{line}\n"))).collect();
                let (start, _, oversized) = suffix_budget(&line_costs, raw_budget);
                let tail = lines.iter().enumerate().skip(start).filter(|(index, _)| oversized.binary_search_by(|entry| entry.cmp(index).reverse()).is_err()).map(|(_, line)| *line).collect::<Vec<_>>().join("\n");
                if tail.is_empty() { raw = None; raw_state = "omitted"; }
                else { raw = Some(tail); raw_state = "reduced"; }
            }
        }
    }
    let mut notices = Vec::new();
    if kept < total { notices.push(format!("kept {kept} of {total} transcript messages (newest kept first)")); }
    if raw_state == "reduced" {
        let bytes = raw.as_ref().map_or(0, String::len);
        notices.push(format!("kept {} KiB of the raw session log (newest kept first)", ((bytes + 512) / 1024).max(1)));
    } else if raw_state == "omitted" { notices.push("omitted the raw session log".to_owned()); }
    if notices.is_empty() { return; }
    let rows = match map.get_mut("transcript") {
        Some(Value::Array(rows)) => std::mem::take(rows),
        _ => return,
    };
    let kept_rows: Vec<Value> = rows.into_iter().enumerate().skip(start)
        .filter(|(index, _)| oversized.binary_search_by(|entry| entry.cmp(index).reverse()).is_err())
        .map(|(_, row)| row).collect();
    let description = map.get("description").and_then(Value::as_str).unwrap_or("").to_owned();
    map.shift_remove("rawTranscriptJsonl");
    map.insert("message_count".into(), json!(kept));
    map.insert("description".into(), json!(format!("{description}\ntranscript_truncated: {} (trimmed client-side to fit the upload size limit)", notices.join("; "))));
    map.insert("transcript".into(), Value::Array(kept_rows));
    if let Some(raw) = raw { map.insert("rawTranscriptJsonl".into(), Value::String(raw)); }
}

pub async fn submit_draft(rt: &Runtime, id: &str, request: &Value, messages: Option<&[crate::api::Message]>, cancel: &AtomicBool) -> Value {
    submit_draft_detailed(rt, id, request, messages, cancel).await.0
}

pub async fn submit_draft_detailed(rt: &Runtime, id: &str, request: &Value, messages: Option<&[crate::api::Message]>, cancel: &AtomicBool) -> (Value, bool) {
    let mut left_out = false;
    let response = submit_draft_inner(rt, id, request, messages, cancel, &mut left_out).await;
    (response, left_out)
}

async fn submit_draft_inner(rt: &Runtime, id: &str, request: &Value, messages: Option<&[crate::api::Message]>, cancel: &AtomicBool, left_out: &mut bool) -> Value {
    let cwd = rt.cwd.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if !super::drafts::enabled(&cwd) { return json!({"feedback_id":null,"failure_reason":"drafts_disabled"}); }
    let mut draft = match super::drafts::review(id) {
        Ok(Some(draft)) => draft,
        Ok(None) => return json!({"feedback_id":null,"failure_reason":"draft_not_found"}),
        Err(_) => return json!({"feedback_id":null,"failure_reason":"draft_not_found"}),
    };
    if let Some(kind) = request.get("type").and_then(Value::as_str).filter(|kind| matches!(*kind, "bug" | "idea" | "missing_capability")) { draft["type"] = json!(kind); }
    for (source, target) in [("title", "title"), ("area", "area"), ("description", "details")] {
        if let Some(value) = request.get(source).and_then(Value::as_str).filter(|s| !s.is_empty()) { draft[target] = json!(value); }
    }
    let input = ReportInput {
        description: super::drafts::description(&draft),
        surface: request.get("surface").and_then(Value::as_str).unwrap_or("sdk").to_owned(),
        scope: Scope::Session, survey: None, whole_transcript: false, exclude_third_party: true,
    };
    let current = draft.get("source_session_id").and_then(Value::as_str) == Some(rt.owner_session_id.as_str());
    let attach = request.get("attach_transcript").and_then(Value::as_bool).unwrap_or(true) && !draft.get("transcript_ref").is_none_or(Value::is_null);
    let built = match messages { Some(messages) if attach && current => report::build_with_messages(rt, &input, messages), _ => report::build(rt, &input) };
    let mut report = match built {
        Ok(report) => report,
        Err(_) => return json!({"feedback_id":null,"failure_reason":"Couldn't prepare feedback. The draft is still queued."}),
    };
    let (transcript, raw) = if attach && current {
        (report.payload.get("transcript").cloned().unwrap_or(json!([])), report.payload.get("rawTranscriptJsonl").cloned().filter(|v| !v.is_null()))
    } else if attach {
        match previous_draft_history(&draft) { Some((rows, raw)) => (rows, Some(raw)), None => (json!([]), None) }
    } else { (json!([]), None) };
    let count = transcript.as_array().map_or(0, Vec::len);
    *left_out = request.get("attach_transcript").and_then(Value::as_bool) == Some(true) && count == 0 && raw.is_none();
    let latest = draft.get("request_ids").and_then(Value::as_array).and_then(|ids| ids.iter().rev().filter_map(Value::as_str).find(|s| s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))).map(crate::redact_secrets::redact_str);
    report.payload = json!({
        "latestAssistantMessageId": latest, "latestAssistantAPIMessageId": null,
        "lastInterruptedAssistantAPIMessageId": null, "message_count": count,
        "datetime": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "description": input.description, "surface": crate::redact_secrets::redact_str(&input.surface),
        "platform": crate::platform::node_platform(), "gitRepo": false, "commitSha": null,
        "version": draft.get("cli_version").and_then(Value::as_str).map(crate::redact_secrets::redact_str), "transcript": transcript,
    });
    if let Some(raw) = raw { report.payload["rawTranscriptJsonl"] = raw; }
    fit_draft(&mut report);
    match attempt(rt, &report, cancel, None).await {
        Attempt::Sent(id) => { let _ = super::drafts::discard(draft["draft_id"].as_str().unwrap_or("")); json!({"feedback_id": id}) },
        Attempt::Cancelled => json!({"feedback_id":null,"failure_reason":"Cancelled"}),
        Attempt::Failed(f) => {
            let message = if f.too_large { "Feedback payload too large. Try again without the transcript, or shorten the details." }
                else if matches!(f.reason, Some("auth_error" | "auth_refused")) { "Couldn't send feedback: not signed in. Run /login, then retry." }
                else if f.reason == Some("policy_blocked") { "Feedback is disabled by your organization's policy." }
                else if f.reason == Some("timeout") { "Couldn't send feedback (request timed out). The draft is still queued. Try again later." }
                else { "Couldn't send feedback (couldn't reach the service). The draft is still queued. Try again later." };
            let mut response = json!({"feedback_id":null,"failure_reason":message});
            if let Some(reason) = f.unavailable { response["unavailable_reason"] = json!(reason); }
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_fields_report_carries_no_conversation_and_keeps_reserved_keys() {
        let fields = json!({"tui_optout": true, "bounce": false, "transcript": ["x"], "version": "0"}).as_object().cloned().unwrap();
        let payload = fields_payload("too slow \u{1F600} to read", &fields, Some(10));
        assert_eq!(payload["description"], "too slow ");
        assert_eq!(payload["transcript"], json!([]));
        assert_eq!(payload["message_count"], 0);
        assert_eq!(payload["surface"], "cli");
        assert_eq!(payload["version"], crate::config::VERSION);
        let keys: Vec<&str> = payload.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys.len(), 14);
        assert_eq!(&keys[12..], ["tui_optout", "bounce"]);
    }
    #[test]
    fn stripping_preserves_only_raw_and_debug_on_first_retry() {
        let p = json!({"description":"x","transcript":[1],"lastApiRequest":{"model":"x"},"subagentTranscripts":[2],"recentSessionTranscripts":[3],"rawTranscriptJsonl":"raw","debugLog":"debug"});
        assert_eq!(stripped(&p,true), json!({"description":"x","transcript":[],"rawTranscriptJsonl":"raw","debugLog":"debug"}));
        assert_eq!(stripped(&p,false), json!({"description":"x","transcript":[]}));
    }

    #[test]
    fn timeout_retries_only_large_reports_and_strips_directly_to_metadata() {
        let mut report = Report { payload: json!({"transcript":["x".repeat(MAX_BODY / 8)],"rawTranscriptJsonl":"raw","debugLog":"debug"}), transcript_path: None, whole_transcript: false };
        let mut level = 0;
        assert!(advance_retry(&mut report, &mut level, &failure(Some("timeout"), None, false)));
        assert_eq!(level, 2);
        assert_eq!(report.payload, json!({"transcript":[]}));
        assert!(!advance_retry(&mut report, &mut level, &failure(Some("payload_too_large_413"), Some(413), true)));
    }

    #[test]
    fn oversized_draft_discards_oldest_messages_before_upload() {
        let mut report = Report {
            payload: json!({"description":"feedback","transcript":["x".repeat(MAX_BODY), "newest"],"message_count":2,"rawTranscriptJsonl":"tail"}),
            transcript_path: None, whole_transcript: false,
        };
        fit_draft(&mut report);
        assert!(report::content_body(&report).len() <= MAX_BODY);
        assert_eq!(report.payload["transcript"], json!(["newest"]));
        assert_eq!(report.payload["rawTranscriptJsonl"], "tail");
        assert!(report.payload["description"].as_str().unwrap().contains("kept 1 of 2"));
    }


    #[test]
    fn request_body_is_outer_content_string_and_qualifying_session() {
        let id = "e8903be1-d423-4ef3-8517-6f0000000000";
        let raw = json!({"type":"assistant","message":{"id":"msg_1"},"requestSessionId":id}).to_string();
        let report = Report { payload: json!({"latestAssistantAPIMessageId":"msg_1","rawTranscriptJsonl":raw}), transcript_path: None, whole_transcript: false };
        let session = request_session_id(&report.payload);
        assert_eq!(session.as_deref(), Some(id));
        let body: Value = serde_json::from_slice(&request_body(&report, session.as_deref())).unwrap();
        assert_eq!(body["session_id"], id);
        assert_eq!(serde_json::from_str::<Value>(body["content"].as_str().unwrap()).unwrap(), report.payload);
    }

    #[test]
    fn request_session_requires_matching_assistant_and_valid_uuid() {
        let raw = format!("{}\n{}", json!({"type":"assistant","message":{"id":"msg_other"},"sessionId":"e8903be1-d423-4ef3-8517-6f0000000000"}), json!({"type":"assistant","message":{"id":"msg_1"},"sessionId":"not-a-uuid"}));
        assert_eq!(request_session_id(&json!({"latestAssistantAPIMessageId":"msg_1","rawTranscriptJsonl":raw})), None);
    }

    #[tokio::test]
    async fn feedback_post_sends_json_content_and_handles_413() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut bodies = Vec::new();
            for status in [413, 413, 200] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0; 4096];
                let header_end = loop {
                    if let Some(pos) = bytes.windows(4).position(|v| v == b"\r\n\r\n") { break pos + 4; }
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0);
                    bytes.extend_from_slice(&chunk[..count]);
                };
                let header = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
                assert!(header.starts_with("POST /api/claude_cli_feedback "));
                assert!(header.to_ascii_lowercase().contains("content-type: application/json"));
                let length: usize = header.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length").then(|| value.trim().parse().unwrap())
                }).unwrap();
                while bytes.len() < header_end + length {
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0);
                    bytes.extend_from_slice(&chunk[..count]);
                }
                bodies.push(serde_json::from_slice::<Value>(&bytes[header_end..header_end + length]).unwrap());
                let body = if status == 200 { r#"{"feedback_id":"fb_123"}"# } else { "{}" };
                socket.write_all(format!("HTTP/1.1 {status} result\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
            bodies
        });
        let api = crate::api::ApiClient::feedback_test_client(format!("http://{address}"));
        let mut report = Report { payload: json!({"description":"hello","transcript":[{"message":"private"}],"rawTranscriptJsonl":"raw","lastApiRequest":{"model":"x"}}), transcript_path: None, whole_transcript: false };
        let cancel = AtomicBool::new(false);
        let mut level = 0;
        loop {
            let result = attempt_http(&api, &report, &cancel, None).await;
            if !advance_retry(&mut report, &mut level, &result) {
                assert!(matches!(result, Attempt::Sent(id) if id == "fb_123"));
                break;
            }
        }
        let bodies = server.await.unwrap();
        let first: Value = serde_json::from_str(bodies[0]["content"].as_str().unwrap()).unwrap();
        let second: Value = serde_json::from_str(bodies[1]["content"].as_str().unwrap()).unwrap();
        assert_eq!(first["transcript"][0]["message"], "private");
        assert_eq!(second["transcript"], json!([]));
        assert!(second.get("lastApiRequest").is_none());
        assert_eq!(second["rawTranscriptJsonl"], "raw");
        let third: Value = serde_json::from_str(bodies[2]["content"].as_str().unwrap()).unwrap();
        assert_eq!(third["transcript"], json!([]));
        assert!(third.get("rawTranscriptJsonl").is_none());
    }
}
