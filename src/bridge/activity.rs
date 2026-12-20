use crate::util::ValueExt;
use serde_json::{json, Map, Value};
#[cfg(unix)]
use std::io::Write;
use std::sync::Mutex;

const WAKEUP_TOOL: &str = "ScheduleWakeup";
const CRON_TOOL: &str = "CronCreate";
const READY_LOOK_MS: u64 = 1000;
const READY_LOOKS: u32 = 3;
const READY_CONDITIONS: [&str; 9] = [
    "loop_waits",
    "reader_waits",
    "stream_heard",
    "no_session_start",
    "no_turn_imminent",
    "no_prompt",
    "no_mcp_request",
    "worker_idle",
    "no_background_task",
];

struct Channel {
    tee: bool,
    fd: Option<i32>,
    alive: Option<tokio::task::JoinHandle<()>>,
}

static CHANNEL: Mutex<Channel> = Mutex::new(Channel { tee: false, fd: None, alive: None });

fn channel() -> std::sync::MutexGuard<'static, Channel> {
    CHANNEL.lock().unwrap_or_else(|error| error.into_inner())
}

fn debug(message: &str) {
    crate::skills::debug_log_at("DEBUG", message);
}

fn errno_message(error: &std::io::Error, call: &str) -> String {
    let Some(code) = crate::platform::errno(&error) else { return error.to_string() };
    let name = match code {
        libc::EBADF => "EBADF",
        libc::EPIPE => "EPIPE",
        libc::EAGAIN => "EAGAIN",
        libc::EINVAL => "EINVAL",
        libc::EIO => "EIO",
        _ => return error.to_string(),
    };
    // SAFETY: `strerror` returns a valid NUL-terminated string for any code.
    let text = unsafe { std::ffi::CStr::from_ptr(libc::strerror(code)) }.to_string_lossy().into_owned();
    let mut chars = text.chars();
    let lowered = chars.next().map(|first| first.to_lowercase().collect::<String>() + chars.as_str()).unwrap_or_default();
    format!("{name}: {lowered}, {call}")
}

pub fn open() {
    let tee = crate::env_registry::env_bool("CLAUDE_CODE_TEE_SDK_STDOUT")
        && crate::env_registry::env_str("CLAUDE_CODE_ENVIRONMENT_KIND").as_deref() != Some("bridge");
    let fd = crate::env_registry::env_int("CLAUDE_RUNNER_ACTIVITY_FD");
    let mut opened = None;
    // The runner's activity pipe is an inherited descriptor; Windows hands
    // none here (the runner is Unix-only in this build).
    #[cfg(unix)]
    if let Some(fd) = fd.filter(|fd| *fd > 2 && *fd <= i64::from(i32::MAX)) {
        let fd = fd as i32;
        // SAFETY: `fstat` only fills `stat` for the descriptor it is given.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let checked = if unsafe { libc::fstat(fd, &mut stat) } != 0 {
            Err(errno_message(&std::io::Error::last_os_error(), "fstat"))
        } else {
            let kind = stat.st_mode & libc::S_IFMT;
            if kind == libc::S_IFIFO || kind == libc::S_IFSOCK {
                Ok(())
            } else {
                Err("not a pipe".to_string())
            }
        };
        match checked {
            Ok(()) => opened = Some(fd),
            Err(why) => debug(&format!("[remote-io] activity fd {fd} unavailable ({why}); falling back to stdout")),
        }
    }
    #[cfg(not(unix))]
    if let Some(fd) = fd {
        debug(&format!("[remote-io] activity fd {fd} unavailable (descriptors are not inherited on Windows); falling back to stdout"));
    }
    {
        let mut channel = channel();
        channel.tee = tee;
        channel.fd = opened;
    }
    if tee && opened.is_some() {
        if let Some(line) = start_folder_line() {
            write(&line);
        }
    }
}

pub fn tells_runner() -> bool {
    channel().tee
}

fn start_folder_line() -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    let folder = crate::session::start_folder::active(&cwd)?;
    let (dev, ino) = crate::platform::path_identity(&folder).ok()?;
    Some(json!({"type": "system", "subtype": "start_folder", "dev": dev.to_string(), "ino": ino.to_string()}).to_string())
}

fn write(line: &str) {
    let fd = channel().fd;
    let Some(fd) = fd else {
        crate::output::write_stdout_line(line);
        return;
    };
    let mut bytes = line.as_bytes().to_vec();
    bytes.push(b'\n');
    // Only `open` sets the descriptor, and only on Unix.
    #[cfg(unix)]
    {
        // SAFETY: the descriptor is the runner's pipe, kept open for the process;
        // `ManuallyDrop` leaves it open after the write.
        let mut file = std::mem::ManuallyDrop::new(unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) });
        if let Err(error) = file.write_all(&bytes) {
            channel().fd = None;
            debug(&format!("[remote-io] activity fd {fd} write error ({}); falling back to stdout", errno_message(&error, "write")));
        }
    }
    #[cfg(not(unix))]
    let _ = (fd, bytes);
}

fn tee(value: &Value) {
    if !tells_runner() {
        return;
    }
    write(&crate::output::escape_invisible(&value.to_string()));
}

fn from_subagent(map: &Map<String, Value>, out: &mut Map<String, Value>) {
    if map.get("parent_tool_use_id").is_some_and(|parent| !parent.is_null()) {
        out.insert("from_subagent".into(), json!(true));
    }
}

fn pick(map: &Map<String, Value>, kind: &str, subtype: Option<&Value>, fields: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("type".into(), json!(kind));
    if let Some(subtype) = subtype {
        out.insert("subtype".into(), subtype.clone());
    }
    for field in fields {
        if let Some(value) = map.get(*field) {
            out.insert((*field).into(), value.clone());
        }
    }
    out
}

fn tool_use<'a>(content: &'a [Value], name: &str) -> Option<&'a Value> {
    content.iter().find(|block| block.str_at("type") == Some("tool_use") && block.str_at("name") == Some(name))
}

pub(crate) fn summary(value: &Value) -> Option<Value> {
    let map = value.as_object()?;
    let kind = map.str_at("type").unwrap_or_default();
    let subtype = map.get("subtype");
    let sub = subtype.and_then(Value::as_str).unwrap_or_default();
    if kind == "result" {
        let mut out = map.clone();
        for key in ["result", "permission_denials", "structured_output", "deferred_tool_use", "errors", "subagent_stats"] {
            out.shift_remove(key);
        }
        return Some(Value::Object(out));
    }
    if kind == "system" && sub == "init" {
        return Some(value.clone());
    }
    if kind == "system" {
        match sub {
            "task_started" => return Some(Value::Object(pick(map, kind, subtype, &["task_id", "task_type", "owned_by_subagent"]))),
            "task_updated" => {
                let mut out = pick(map, kind, subtype, &["task_id"]);
                let patch = map.get("patch");
                let mut picked = Map::new();
                for field in ["status", "is_backgrounded"] {
                    if let Some(value) = patch.and_then(|p| p.get(field)) {
                        picked.insert(field.into(), value.clone());
                    }
                }
                out.insert("patch".into(), Value::Object(picked));
                return Some(Value::Object(out));
            }
            "task_notification" => return Some(Value::Object(pick(map, kind, subtype, &["task_id", "status"]))),
            "background_tasks_changed" => {
                let mut out = pick(map, kind, subtype, &[]);
                let tasks: Vec<Value> = map.array_at("tasks")
                    .map(|tasks| {
                        tasks
                            .iter()
                            .map(|task| {
                                let mut entry = Map::new();
                                if let Some(id) = task.get("task_id") {
                                    entry.insert("task_id".into(), id.clone());
                                }
                                Value::Object(entry)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                out.insert("tasks".into(), Value::Array(tasks));
                return Some(Value::Object(out));
            }
            "hook_response" => return Some(Value::Object(pick(map, kind, subtype, &["hook_event", "outcome"]))),
            "api_retry" | "informational" if map.get("auto_mode_check_block").is_some_and(|block| !matches!(block, Value::Null | Value::Bool(false)) && block.as_str() != Some("")) => {
                return Some(Value::Object(pick(map, kind, subtype, &["auto_mode_check_block"])));
            }
            _ => return None,
        }
    }
    if kind == "user" {
        let mut out = pick(map, kind, subtype, &[]);
        from_subagent(map, &mut out);
        return Some(Value::Object(out));
    }
    if kind == "assistant" {
        let mut out = pick(map, kind, subtype, &[]);
        from_subagent(map, &mut out);
        if let Some(content) = map.get("message").and_then(|m| m.get("content")).and_then(Value::as_array) {
            let cron: Vec<Value> = tool_use(content, CRON_TOOL).map(|_| json!({"type": "tool_use", "name": CRON_TOOL})).into_iter().collect();
            if let Some(wakeup) = tool_use(content, WAKEUP_TOOL) {
                let mut input = Map::new();
                if let Some(delay) = wakeup.get("input").and_then(|input| input.get("delaySeconds")) {
                    input.insert("delaySeconds".into(), delay.clone());
                }
                let mut blocks = vec![json!({"type": "tool_use", "name": WAKEUP_TOOL, "input": input})];
                blocks.extend(cron);
                out.insert("message".into(), json!({"content": blocks}));
            } else if !cron.is_empty() {
                out.insert("message".into(), json!({"content": cron}));
            }
        }
        return Some(Value::Object(out));
    }
    None
}

pub fn frame(value: &Value) {
    if !tells_runner() {
        return;
    }
    if let Some(summary) = summary(value) {
        tee(&summary);
    }
    if value.str_at("type") == Some("system") && value.str_at("subtype") == Some("init") {
        if let Some(alive) = channel().alive.take() {
            alive.abort();
        }
    }
}

pub(crate) fn pre_tool_failure(managed: bool, reason: &str, refused: bool) {
    let tier = if managed { "managed" } else { "other" };
    tee(&json!({"type":"system", "subtype":"hook_no_verdict", "tier":tier, "reason":reason, "callRefused":refused}));
}

pub fn state(state: &str, waiting_on_user: bool) {
    tee(&json!({"type": "system", "subtype": "session_state_changed", "state": state, "waiting_on_user": waiting_on_user}));
}

pub fn turn_starting(mode: &str, task_id: Option<&str>) {
    let mut line = json!({"type": "system", "subtype": "turn_starting", "mode": mode});
    if mode == "task-notification" {
        line["task_id"] = task_id.map_or(Value::Null, |id| json!(id));
    }
    tee(&line);
}

pub fn turn_began_before_init() {
    if !tells_runner() {
        return;
    }
    tee(&json!({"type": "system", "subtype": "turn_began_before_init"}));
    let Some(every) = crate::env_registry::env_int("CLAUDE_RUNNER_ALIVE_EVERY_MS").and_then(|ms| u64::try_from(ms).ok()) else { return };
    let mut channel = channel();
    if channel.alive.is_some() || tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    channel.alive = Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(every));
        tick.tick().await;
        loop {
            tick.tick().await;
            write("{\"type\":\"system\",\"subtype\":\"alive_before_init\"}");
        }
    }));
}

pub struct ReadyState {
    pub held: [bool; 9],
}

pub fn report_ready_idle(read: impl Fn() -> ReadyState + Send + 'static, work_begun: impl Fn() -> bool + Send + 'static) {
    if !crate::env_registry::env_bool("CLAUDE_RUNNER_REPORT_READY_IDLE") || !tells_runner() {
        return;
    }
    tokio::spawn(async move {
        let mut looks_held = 0u32;
        let mut first_unmet: Option<&'static str> = None;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(READY_LOOK_MS)).await;
            if work_begun() {
                return;
            }
            let state = read();
            let unmet = READY_CONDITIONS.iter().zip(state.held).find(|(_, held)| !held).map(|(name, _)| *name);
            if let Some(name) = unmet {
                if first_unmet != Some(name) {
                    debug(&format!("[readyIdle] not reporting ready_idle yet: {name} does not hold"));
                }
            }
            first_unmet = unmet;
            looks_held = if unmet.is_none() { looks_held + 1 } else { 0 };
            if looks_held == READY_LOOKS {
                tee(&json!({"type": "system", "subtype": "ready_idle"}));
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_runner_is_told_a_summary_of_each_line() {
        let result = json!({"type": "result", "subtype": "success", "result": "secret answer", "permission_denials": [], "is_error": false, "session_id": "s"});
        assert_eq!(summary(&result), Some(json!({"type": "result", "subtype": "success", "is_error": false, "session_id": "s"})));
        let started = json!({"type": "system", "subtype": "task_started", "task_id": "t1", "task_type": "local_bash", "description": "x", "uuid": "u"});
        assert_eq!(summary(&started), Some(json!({"type": "system", "subtype": "task_started", "task_id": "t1", "task_type": "local_bash"})));
        let updated = json!({"type": "system", "subtype": "task_updated", "task_id": "t1", "patch": {"status": "completed", "summary": "done"}});
        assert_eq!(summary(&updated), Some(json!({"type": "system", "subtype": "task_updated", "task_id": "t1", "patch": {"status": "completed"}})));
        let sub = json!({"type": "assistant", "parent_tool_use_id": "toolu_1", "message": {"content": [{"type": "text", "text": "hi"}]}});
        assert_eq!(summary(&sub), Some(json!({"type": "assistant", "from_subagent": true})));
        let wakeup = json!({"type": "assistant", "parent_tool_use_id": null, "message": {"content": [
            {"type": "tool_use", "name": "ScheduleWakeup", "input": {"delaySeconds": 300, "reason": "poll"}},
            {"type": "tool_use", "name": "CronCreate", "input": {"cron": "* * * * *"}},
        ]}});
        assert_eq!(
            summary(&wakeup),
            Some(json!({"type": "assistant", "message": {"content": [
                {"type": "tool_use", "name": "ScheduleWakeup", "input": {"delaySeconds": 300}},
                {"type": "tool_use", "name": "CronCreate"},
            ]}}))
        );
        assert_eq!(summary(&json!({"type": "stream_event", "event": {}})), None);
        assert_eq!(summary(&json!({"type": "system", "subtype": "status"})), None);
    }

    #[test]
    fn the_activity_descriptor_rejects_standard_streams_and_durations() {
        let fd = |text: &str| crate::env_registry::env_int_in(&|_| Some(text.into()), "CLAUDE_RUNNER_ACTIVITY_FD");
        assert_eq!(fd("3"), Some(3));
        assert_eq!(fd(" 7x"), Some(7));
        assert_eq!(fd("x7"), None);
        assert_eq!(fd("2"), None);
        assert_eq!(fd("30s"), None);
    }
}
