use crate::util::ValueExt;
use std::time::Duration;

use serde_json::{json, Value};

use super::repl::{self, api_base};

pub const ANSWER_DEADLINE: Duration = Duration::from_millis(8000);
const PROMPT_TITLE_CHARS: usize = 50;
const TITLE_CHARS: usize = 200;
const FORK_SIGN: &str = "\u{2442}";
const FORK_TAG: &str = "remote-control-fork";
const FORK_PARENT_TAG: &str = "remote-control-fork-parent:";
const DISPLAY_ONLY: &str = "display_only";
const UPLOAD_BATCH: usize = 100;
const UPLOAD_FAILURES: u32 = 4;
pub const FAILURE_NOTICE: &str = "This forked session could not be started. Fork the conversation again to retry.";

fn reason_of(error: &str) -> &'static str {
    match error {
        "turn running" => "turn_running",
        "commands queued" => "commands_queued",
        "prompt pending" => "prompt_pending",
        "target not found" => "target_not_found",
        "target splits a tool call" => "target_splits_tool_call",
        "history suppressed" => "history_suppressed",
        _ => "unsupported",
    }
}

pub fn refused(error: &str) -> Value {
    json!({"forked": false, "error": error, "reason": reason_of(error)})
}

pub fn background_unavailable() -> Value {
    json!({"forked": false, "error": "unsupported", "reason": "background_sessions_unavailable"})
}

pub fn fork_failed() -> Value {
    json!({"forked": false, "error": "fork failed", "reason": "fork_failed"})
}

pub fn unsupported_here() -> Value {
    json!({"forked": false, "error": "unsupported", "reason": "requires_remote_control_server"})
}

pub fn request_fields(request: &Value) -> Result<(Option<String>, Option<String>), &'static str> {
    let text = |key: &str, error: &'static str| match request.get(key) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(error),
    };
    Ok((
        text("target_message_uuid", "fork_conversation: target_message_uuid must be a string")?,
        text("title", "fork_conversation: title must be a string")?,
    ))
}

pub fn fork_title(name: &str) -> String {
    let squashed = crate::session_title::clean(name).split_whitespace().collect::<Vec<_>>().join(" ");
    if squashed.is_empty() {
        return String::new();
    }
    let tail = format!(" {FORK_SIGN}");
    let mut forks = 1u64;
    let mut base = squashed.as_str();
    while let Some(rest) = base.strip_suffix(tail.as_str()) {
        base = rest;
        forks += 1;
    }
    if base.replace(FORK_SIGN, "").trim().is_empty() {
        base = &squashed;
        forks = 1;
    }
    static SUFFIX: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^(.*) \(fork(?: (\d{1,15}))?\)$").unwrap());
    let matched = SUFFIX.captures(base);
    let earlier: u64 = matched.as_ref().map_or(0, |caps| caps.get(2).map_or(1, |n| n.as_str().parse().unwrap_or(1)));
    let suffix = if matched.is_some() || forks > 1 { format!(" (fork {})", earlier + forks) } else { " (fork)".to_string() };
    let stem = matched.as_ref().and_then(|caps| caps.get(1)).map_or(base, |stem| stem.as_str());
    let room = TITLE_CHARS.saturating_sub(suffix.chars().count());
    let cut: String = stem.chars().take(room).collect();
    format!("{}{suffix}", cut.trim_end())
}

pub fn session_title<'a>(requested: Option<&str>, session_name: Option<&str>, prompts: impl IntoIterator<Item = &'a str>) -> String {
    let squash = |text: &str| crate::session_title::clean(text).split_whitespace().collect::<Vec<_>>().join(" ");
    if let Some(title) = requested.map(squash).filter(|title| !title.is_empty()) {
        return title;
    }
    let named = fork_title(session_name.unwrap_or(""));
    if !named.is_empty() {
        return named;
    }
    for prompt in prompts {
        let head: String = squash(prompt).chars().take(PROMPT_TITLE_CHARS).collect();
        let head = head.trim();
        if !head.is_empty() {
            return head.to_string();
        }
    }
    "Forked session".to_string()
}

pub fn forked(own: &str, fork: &str, target: Option<&str>, prefill: Option<&str>) -> Value {
    let id = if own.starts_with("cse_") { super::api::code_session_form(fork) } else { super::api::session_form(fork) };
    let mut answer = json!({"forked": true, "sessionId": id});
    if let Some(target) = target {
        answer["targetMessageUuid"] = json!(target);
    }
    if let Some(prefill) = prefill {
        answer["prefillText"] = json!(prefill);
    }
    answer
}

#[derive(Debug, PartialEq, Eq)]
pub struct ForkPoint {
    pub index: usize,
    pub uuid: String,
    pub prefill: Option<String>,
}

fn conversation(rows: &[Value]) -> impl Iterator<Item = &Value> {
    rows.iter().filter(|row| matches!(row.get("type").and_then(Value::as_str), Some("user" | "assistant")))
}

fn typed_text(row: &Value) -> Option<String> {
    if row.str_at("type") != Some("user") || row.bool_at("isMeta") == Some(true) {
        return None;
    }
    match row.pointer("/message/content")? {
        Value::String(text) => Some(text.clone()),
        Value::Array(blocks) => blocks.iter().find(|block| block.str_at("type") == Some("text"))
            .and_then(|block| block.get("text")?.as_str().map(str::to_string)),
        _ => None,
    }
}

fn is_tool_result(row: &Value) -> bool {
    row.pointer("/message/content").and_then(Value::as_array)
        .is_some_and(|blocks| blocks.iter().any(|block| block.str_at("type") == Some("tool_result")))
}

const ID_PREFIX: usize = 24;

pub fn fork_point(rows: &[Value], target: &str) -> Option<ForkPoint> {
    let wanted: String = target.chars().take(ID_PREFIX).collect();
    let rows: Vec<&Value> = conversation(rows).collect();
    let index = rows.iter().position(|row| {
        row.str_at("type") == Some("user")
            && row.str_at("uuid").is_some_and(|uuid| uuid.chars().take(ID_PREFIX).collect::<String>() == wanted)
    })?;
    let row = rows[index];
    let prefill = if is_tool_result(row) { None } else { typed_text(row) };
    Some(ForkPoint { index, uuid: row.get("uuid")?.as_str()?.to_string(), prefill })
}

pub fn splits_tool_call(rows: &[Value], index: usize) -> bool {
    let rows: Vec<&Value> = conversation(rows).collect();
    if rows.get(index).is_some_and(|row| row.str_at("type") == Some("user") && is_tool_result(row)) {
        return true;
    }
    let calls: std::collections::HashSet<&str> = rows[..index.min(rows.len())]
        .iter()
        .filter(|row| row.str_at("type") == Some("assistant"))
        .filter_map(|row| row.pointer("/message/content")?.as_array())
        .flatten()
        .filter(|block| block.str_at("type") == Some("tool_use"))
        .filter_map(|block| block.get("id")?.as_str())
        .collect();
    !calls.is_empty()
        && rows[index.min(rows.len())..].iter().any(|row| {
            row.pointer("/message/content").and_then(Value::as_array).is_some_and(|blocks| {
                blocks.iter().any(|block| {
                    block.str_at("type") == Some("tool_result")
                        && block.str_at("tool_use_id").is_some_and(|id| calls.contains(id))
                })
            })
        })
}

pub fn rows_before(rows: &[Value], index: Option<usize>) -> Vec<Value> {
    let kept: Vec<Value> = conversation(rows).cloned().collect();
    match index {
        Some(index) => kept.into_iter().take(index).collect(),
        None => kept,
    }
}

pub fn prompts(rows: &[Value]) -> Vec<String> {
    rows.iter().filter(|row| !is_tool_result(row)).filter_map(typed_text).collect()
}

pub fn history_events(cse: &str, rows: &[Value]) -> Vec<Value> {
    rows.iter()
        .filter_map(|row| {
            let kind = row.get("type")?.as_str()?;
            let uuid = row.get("uuid")?.as_str()?;
            Some(json!({
                "type": kind,
                "message": row.get("message")?.clone(),
                "parent_tool_use_id": null,
                "uuid": uuid,
                "session_id": cse,
                DISPLAY_ONLY: true,
            }))
        })
        .collect()
}

pub async fn create_session(title: &str, cwd: &str, model: &str, parent: &str) -> Option<String> {
    let tags = [FORK_TAG.to_string(), format!("{FORK_PARENT_TAG}{}", super::api::session_form(parent))];
    match repl::create_code_session(title, cwd, model, &tags).await {
        Ok(cse) => Some(cse),
        Err(failure) => {
            crate::skills::debug_log_line(&format!("[rc-fork] session create failed: {}", failure.detail));
            None
        }
    }
}

pub async fn upload_history(cse: &str, events: Vec<Value>) -> Result<usize, String> {
    if events.is_empty() {
        return Err("history_upload_failed".into());
    }
    let url = format!("{}/v1/code/sessions/{cse}/events", api_base());
    let mut dropped = 0;
    for batch in events.chunks(UPLOAD_BATCH) {
        let body = json!({"events": batch.iter().map(|event| {
            let mut payload = event.clone();
            payload["historical"] = json!(true);
            json!({"payload": payload, "historical": true})
        }).collect::<Vec<_>>()});
        crate::privacy::json(&url, crate::privacy::Purpose::Cloud, &body).await?;
        let mut failures = 0;
        loop {
            match repl::signed_post_timeout(&url, &body, Duration::from_secs(60)).await {
                Ok(Some((200 | 201, _))) => break,
                Ok(Some((400 | 413 | 422, _))) => {
                    crate::skills::debug_log_line(&format!("[sendSessionHistoryEvents] Dropping {} history event(s) the server refused", batch.len()));
                    dropped += batch.len();
                    break;
                }
                _ => {
                    failures += 1;
                    if failures >= UPLOAD_FAILURES {
                        crate::skills::debug_log_line(&format!("[rc-fork] History upload to {cse} failed"));
                        return Err("history_upload_failed".into());
                    }
                    tokio::time::sleep(Duration::from_millis(500 << (failures - 1))).await;
                }
            }
        }
    }
    if dropped == events.len() {
        crate::skills::debug_log_line(&format!("[rc-fork] History upload to {cse} failed: every event refused"));
        return Err("history_upload_failed".into());
    }
    Ok(dropped)
}

pub async fn abandon(cse: &str, answered: bool) {
    if answered {
        let notice = json!({"type": "system", "subtype": "informational", "content": FAILURE_NOTICE, "level": "warning", "uuid": uuid::Uuid::new_v4().to_string(), "session_id": cse, DISPLAY_ONLY: true});
        if upload_history(cse, vec![notice]).await.is_err() {
            crate::skills::debug_log_line(&format!("[rc-fork] Could not post the failure notice to {cse}"));
        }
    }
    repl::archive_fork(cse).await;
}

pub fn reattach_env(cse: &str) -> Vec<(String, String)> {
    vec![("CLAUDE_BRIDGE_REATTACH_SESSION".to_string(), cse.to_string())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fork_of_a_fork_is_numbered_and_a_long_name_keeps_its_suffix() {
        assert_eq!(fork_title("Fix login"), "Fix login (fork)");
        assert_eq!(fork_title("Fix login (fork)"), "Fix login (fork 2)");
        assert_eq!(fork_title("Fix login (fork 2)"), "Fix login (fork 3)");
        assert_eq!(fork_title("Fix login \u{2442}"), "Fix login (fork 2)");
        assert_eq!(fork_title("Fix login (fork) \u{2442} \u{2442}"), "Fix login (fork 4)");
        assert_eq!(fork_title("\u{2442}"), "\u{2442} (fork)");
        assert_eq!(fork_title("  "), "");
        let short = fork_title(&format!("{} (fork)", "x".repeat(190)));
        assert_eq!(short, format!("{} (fork 2)", "x".repeat(190)));
        let title = fork_title(&format!("{} (fork)", "x".repeat(192)));
        assert_eq!(title, format!("{} (fork 2)", "x".repeat(191)));
        assert_eq!(title.chars().count(), TITLE_CHARS);
        assert_eq!(fork_title(&"x".repeat(300)), format!("{} (fork)", "x".repeat(193)));
        assert_eq!(session_title(Some("  My\n fork "), Some("Name"), []), "My fork");
        assert_eq!(session_title(None, Some("Name"), []), "Name (fork)");
        assert_eq!(session_title(None, None, ["", &"word ".repeat(30)]), "word ".repeat(10).trim());
        assert_eq!(session_title(None, None, []), "Forked session");
    }

    #[test]
    fn the_fork_point_is_a_typed_prompt_that_splits_no_tool_call() {
        let rows = vec![
            json!({"type": "user", "uuid": "u1", "message": {"content": "first"}}),
            json!({"type": "assistant", "uuid": "a1", "message": {"content": [{"type": "tool_use", "id": "t1"}]}}),
            json!({"type": "system", "uuid": "s1"}),
            json!({"type": "user", "uuid": "u2", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1"}]}}),
            json!({"type": "user", "uuid": "u3", "message": {"content": [{"type": "text", "text": "again"}]}}),
        ];
        assert_eq!(fork_point(&rows, "u3"), Some(ForkPoint { index: 3, uuid: "u3".into(), prefill: Some("again".into()) }));
        assert!(!splits_tool_call(&rows, 3));
        let point = fork_point(&rows, "u2").unwrap();
        assert!(splits_tool_call(&rows, point.index));
        assert_eq!(fork_point(&rows, "a1"), None);
        assert_eq!(rows_before(&rows, Some(3)).len(), 3);
        assert_eq!(prompts(&rows), ["first", "again"]);
        let events = history_events("cse_f", &rows_before(&rows, Some(1)));
        assert_eq!(events, [json!({"type": "user", "message": {"content": "first"}, "parent_tool_use_id": null, "uuid": "u1", "session_id": "cse_f", "display_only": true})]);
        assert_eq!(request_fields(&json!({"title": 3})), Err("fork_conversation: title must be a string"));
        assert_eq!(forked("cse_a", "session_b", Some("u3"), None), json!({"forked": true, "sessionId": "cse_b", "targetMessageUuid": "u3"}));
        assert_eq!(refused("turn running"), json!({"forked": false, "error": "turn running", "reason": "turn_running"}));
    }
}
