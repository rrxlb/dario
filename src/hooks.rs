use crate::util::string_enum;
use anyhow::Result;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::future::Future;
use std::time::Duration;

use crate::config::{HookMatcher, Hooks};

#[cfg(any(windows, test))]
mod windows_bash;

struct HookChild {
    child: tokio::process::Child,
    #[cfg(unix)]
    group: Option<libc::pid_t>,
}

impl HookChild {
    fn spawn(command: &mut tokio::process::Command) -> std::io::Result<Self> {
        #[cfg(unix)]
        command.process_group(0);
        #[cfg(windows)]
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        command.kill_on_drop(true);
        let child = command.spawn().map_err(|error| {
            std::io::Error::new(error.kind(), crate::node_path::spawn_error(&error, "/bin/sh", None, "/bin/sh").1)
        })?;
        #[cfg(unix)]
        let group = Some(child.id().expect("newly spawned hook has a PID") as libc::pid_t);
        Ok(Self {
            child,
            #[cfg(unix)]
            group,
        })
    }

    async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let status = self.child.wait().await?;
        #[cfg(unix)]
        {
            self.group = None;
        }
        Ok(status)
    }

    async fn output(&mut self) -> std::io::Result<std::process::Output> {
        use tokio::io::AsyncReadExt;
        let mut stdout = self.child.stdout.take();
        let mut stderr = self.child.stderr.take();
        let mut out = Vec::new();
        let mut err = Vec::new();
        tokio::try_join!(
            async { if let Some(pipe) = &mut stdout { pipe.read_to_end(&mut out).await?; } Ok::<(), std::io::Error>(()) },
            async { if let Some(pipe) = &mut stderr { pipe.read_to_end(&mut err).await?; } Ok::<(), std::io::Error>(()) },
        )?;
        let status = self.wait().await?;
        Ok(std::process::Output { status, stdout: out, stderr: err })
    }

    fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(group) = self.group {
            // The leader remains unreaped until wait completes, reserving its PID.
            unsafe { libc::kill(-group, libc::SIGKILL); }
        }
        #[cfg(not(unix))]
        if let Some(pid) = self.child.id() {
            let _ = crate::platform::kill_tree(pid, crate::platform::SIGKILL);
        }
    }
}

impl Drop for HookChild {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(unix)]
mod python_gate {
    use super::{HookChild, Path, PathBuf};
    use std::os::unix::fs::DirBuilderExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SITE: &str = r#"def _claude_gate():
    import os, sys
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path[:] = [p for p in sys.path if os.path.abspath(p) != here]
    if not sys.argv:
        os._exit(2)
    due = os.path.basename(sys.argv[0]) == os.environ.get("CLAUDE_HOOK_GATE_SCRIPT")
    if due:
        del os.environ["CLAUDE_HOOK_GATE_SCRIPT"]
        names = os.environ.pop("CLAUDE_HOOK_GATE_IMPORTS", "").split()
        before = os.environ.pop("CLAUDE_HOOK_GATE_BEFORE", None)
        if os.environ.get("PYTHONPATH", "").partition(os.pathsep)[2] != (before or ""):
            os._exit(2)
        if before is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = before
    gate = sys.modules.pop("sitecustomize")
    try:
        import sitecustomize
    except ImportError as error:
        if error.name != "sitecustomize":
            raise
    finally:
        sys.modules.setdefault("sitecustomize", gate)
        if due:
            try:
                from _frozen_importlib_external import PathFinder
                from site import ENABLE_USER_SITE
                if ENABLE_USER_SITE and PathFinder.find_spec("usercustomize"):
                    import usercustomize
                known = sys.stdlib_module_names
                library = os.path.dirname(os.__file__) + os.sep
                beside = os.listdir(os.path.dirname(os.path.realpath(sys.argv[0])))
                if known.isdisjoint(name.partition(".")[0] for name in beside):
                    for name in names:
                        top = name.partition(".")[0]
                        found = PathFinder.find_spec(top)
                        if top not in known or (found and not (found.origin or "").startswith(library)):
                            break
                        __import__(name)
            except Exception:
                pass
            try:
                os.write(1, b".")
                go = os.read(0, 1)
            except BaseException:
                go = b""
            if go != b" ":
                os._exit(2)

_claude_gate()
del _claude_gate
"#;

    pub(super) struct Gate(PathBuf);

    impl Drop for Gate {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn imports(source: &str) -> String {
        static IMPORT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"^(?:[ \t]*(?:#[^\n]*)?\r?\n|from ([\w.]+) import (?:\([\w\s,]*\)|[\w ,]+)\r?\n|import ([\w., ]+)\r?\n)").unwrap()
        });
        let mut rest = source;
        let mut names = String::new();
        while let Some(found) = IMPORT.captures(rest) {
            if let Some(group) = found.get(1).or_else(|| found.get(2)) {
                for part in group.as_str().split(',') {
                    if let Some(name) = part.split_whitespace().next() {
                        if !names.is_empty() {
                            names.push(' ');
                        }
                        names.push_str(name);
                    }
                }
            }
            rest = &rest[found.get(0).unwrap().end()..];
        }
        names
    }

    pub(super) fn prepare(command: &mut tokio::process::Command) -> Option<Gate> {
        use std::io::Read;
        let cmd = command.as_std();
        let exe = Path::new(cmd.get_program()).file_name()?.to_str()?;
        if !matches!(exe, "python" | "python3") {
            return None;
        }
        let script = Path::new(cmd.get_args().next()?);
        if script.extension()? != "py" || script.as_os_str().as_encoded_bytes().starts_with(b"-") {
            return None;
        }
        let path = cmd.get_current_dir()?.join(script);
        if !path.is_file() {
            return None;
        }
        let mut source = String::new();
        std::fs::File::open(&path).ok()?.take(8192).read_to_string(&mut source).ok()?;
        let before = cmd.get_envs().find(|(key, _)| *key == "PYTHONPATH")
            .map(|(_, value)| value.map(ToOwned::to_owned))
            .unwrap_or_else(|| std::env::var_os("PYTHONPATH"));
        let dir = std::env::temp_dir().join(format!("hook-gate-{}", uuid::Uuid::new_v4()));
        let pythonpath = std::env::join_paths([&dir]).ok()?;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).ok()?;
        let gate = Gate(dir);
        std::fs::write(gate.0.join("sitecustomize.py"), SITE).ok()?;
        let mut joined = pythonpath;
        if let Some(value) = before {
            joined.push(":");
            joined.push(&value);
            command.env("CLAUDE_HOOK_GATE_BEFORE", value);
        } else {
            command.env_remove("CLAUDE_HOOK_GATE_BEFORE");
        }
        command.env("PYTHONPATH", joined)
            .env("CLAUDE_HOOK_GATE_SCRIPT", path.file_name()?)
            .env("CLAUDE_HOOK_GATE_IMPORTS", imports(&source));
        Some(gate)
    }

    impl Gate {
        pub(super) async fn release(self, child: &mut HookChild) -> std::io::Result<()> {
            if child.child.stdout.as_mut().unwrap().read_u8().await? != b'.' {
                return Err(std::io::Error::other("Python hook did not reach its startup gate"));
            }
            child.child.stdin.as_mut().unwrap().write_all(b" ").await
        }
    }

    #[tokio::test]
    async fn python_hook_restores_path_and_keeps_the_release_byte_out_of_json() {
        let dir = std::env::temp_dir().join(format!("hook-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("hook.py"), "import os, sys\nprint(os.environ['PYTHONPATH'], sys.stdin.read(), 'CLAUDE_HOOK_GATE_SCRIPT' in os.environ)\n").unwrap();
        let mut cmd = tokio::process::Command::new("python3");
        cmd.current_dir(&dir).arg("hook.py").env("PYTHONPATH", &dir)
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped());
        let gate = prepare(&mut cmd).unwrap();
        let mut child = HookChild::spawn(&mut cmd).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), gate.release(&mut child)).await.unwrap().unwrap();
        child.child.stdin.take().unwrap().write_all(b"{}").await.unwrap();
        let output = child.output().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap(), format!("{} {{}} False\n", dir.display()));
    }
}

macro_rules! hook_events {
    ($($(#[$doc:meta])* $event:ident => $field:ident),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum HookEvent {
            $($(#[$doc])* $event,)*
        }

        impl HookEvent {
            #[cfg(test)]
            pub const ALL: &'static [HookEvent] = &[$(HookEvent::$event,)*];

            fn matchers(self, hooks: &Hooks) -> &[HookMatcher] {
                match self {
                    $(HookEvent::$event => &hooks.$field,)*
                }
            }

            pub fn as_str(&self) -> &'static str {
                match self {
                    $(HookEvent::$event => stringify!($event),)*
                }
            }
        }
    };
}

hook_events! {
    PreToolUse => pre_tool_use,
    PostToolUse => post_tool_use,
    UserPromptSubmit => user_prompt_submit,
    Stop => stop,
    SubagentStop => subagent_stop,
    SessionStart => session_start,
    SessionEnd => session_end,
    WorktreeCreate => worktree_create,
    WorktreeRemove => worktree_remove,
    ConfigChange => config_change,
    Notification => notification,
    PreModelSwitch => pre_model_switch,
    PostModelSwitch => post_model_switch,
    PostToolUseFailure => post_tool_use_failure,
    PostToolBatch => post_tool_batch,
    UserPromptExpansion => user_prompt_expansion,
    StopFailure => stop_failure,
    SubagentStart => subagent_start,
    PreCompact => pre_compact,
    PostCompact => post_compact,
    PermissionRequest => permission_request,
    PermissionDenied => permission_denied,
    Setup => setup,
    TeammateIdle => teammate_idle,
    TaskCreated => task_created,
    TaskCompleted => task_completed,
    Elicitation => elicitation,
    ElicitationResult => elicitation_result,
    InstructionsLoaded => instructions_loaded,
    CwdChanged => cwd_changed,
    FileChanged => file_changed,
    DirectoryAdded => directory_added,
    MessageDisplay => message_display,
    Interrupt => interrupt,
    PreSkillShellCommand => pre_skill_shell_command,
}

impl HookEvent {
    fn query(self, payload: &Value) -> Option<&str> {
        let field = match self {
            HookEvent::PreToolUse | HookEvent::PostToolUse | HookEvent::PostToolUseFailure | HookEvent::PermissionRequest
                | HookEvent::PermissionDenied | HookEvent::PreSkillShellCommand => "tool_name",
            HookEvent::UserPromptExpansion => "command_name",
            HookEvent::SessionStart | HookEvent::ConfigChange | HookEvent::DirectoryAdded | HookEvent::Interrupt => "source",
            HookEvent::Setup | HookEvent::PreCompact | HookEvent::PostCompact => "trigger",
            HookEvent::SessionEnd => "reason",
            HookEvent::StopFailure => "error",
            HookEvent::Notification => "notification_type",
            HookEvent::SubagentStart | HookEvent::SubagentStop => "agent_type",
            HookEvent::Elicitation | HookEvent::ElicitationResult => "mcp_server_name",
            HookEvent::InstructionsLoaded => "load_reason",
            HookEvent::FileChanged => {
                let path = payload.get("file_path")?.as_str()?;
                return Some(path.rsplit('/').find(|part| !part.is_empty()).unwrap_or(path));
            }
            HookEvent::UserPromptSubmit | HookEvent::Stop | HookEvent::WorktreeCreate | HookEvent::WorktreeRemove
                | HookEvent::PreModelSwitch | HookEvent::PostModelSwitch | HookEvent::PostToolBatch
                | HookEvent::TeammateIdle | HookEvent::TaskCreated | HookEvent::TaskCompleted | HookEvent::CwdChanged
                | HookEvent::MessageDisplay => return None,
        };
        payload.get(field)?.as_str()
    }

    fn takes_lists(self) -> bool {
        matches!(
            self,
            HookEvent::PreToolUse | HookEvent::PostToolUse | HookEvent::PostToolUseFailure | HookEvent::PermissionRequest
                | HookEvent::PermissionDenied | HookEvent::UserPromptExpansion | HookEvent::SessionStart
                | HookEvent::SessionEnd | HookEvent::Setup | HookEvent::PreCompact | HookEvent::PostCompact
                | HookEvent::PreModelSwitch | HookEvent::PostModelSwitch | HookEvent::Notification
                | HookEvent::SubagentStart | HookEvent::SubagentStop | HookEvent::Elicitation
                | HookEvent::ElicitationResult | HookEvent::ConfigChange | HookEvent::InstructionsLoaded
                | HookEvent::DirectoryAdded | HookEvent::PreSkillShellCommand | HookEvent::Interrupt
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HookRecordKind {
    #[default]
    Started,
    Progress,
    Response,
}

#[derive(Debug, Clone, Default)]
pub struct HookRecord {
    pub hook_id: String,
    pub hook_name: String,
    pub event: String,
    pub kind: HookRecordKind,
    pub output: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i64>,
    pub outcome: String,
}

impl HookRecord {
    fn started(hook_id: &str, hook_name: &str, event: HookEvent) -> HookRecord {
        HookRecord { hook_id: hook_id.to_string(), hook_name: hook_name.to_string(), event: event.as_str().to_string(), ..Default::default() }
    }

    fn failed(hook_id: String, hook_name: &str, event: HookEvent, error: String) -> HookRecord {
        HookRecord {
            hook_id,
            hook_name: hook_name.to_string(),
            event: event.as_str().to_string(),
            kind: HookRecordKind::Response,
            output: error.clone(),
            stdout: String::new(),
            stderr: error,
            exit_code: Some(1),
            outcome: "error".to_string(),
        }
    }

    fn response(hook_id: String, hook_name: &str, event: HookEvent, stdout: &str, stderr: &str, combined: String, end: &HookEnd) -> HookRecord {
        let (output, stdout, stderr, exit_code, outcome) = match end {
            HookEnd::Exited(code) => (combined, stdout.to_string(), stderr.to_string(), Some(i64::from(*code)), if *code == 0 { "success" } else { "error" }),
            HookEnd::TimedOut(_) => (combined, stdout.to_string(), stderr.to_string(), Some(1), "cancelled"),
            HookEnd::NotRun(failure) => {
                let error = format!("Failed to run: {failure}");
                (error.clone(), String::new(), error, Some(1), "error")
            }
            HookEnd::SpawnFailed(error) => (error.clone(), String::new(), error.clone(), Some(1), "error"),
            HookEnd::Answer(Answer::Judged { .. }) => (String::new(), String::new(), String::new(), None, "success"),
            HookEnd::Answer(answer @ (Answer::Http { reply, .. } | Answer::Tool { reply, .. })) => {
                let tool = matches!(answer, Answer::Tool { .. });
                let (failure, status, read) = match answer {
                    Answer::Http { url, .. } => (
                        reply.error.clone().unwrap_or_else(|| format!("HTTP {} from {url}", reply.status.map_or_else(|| "undefined".to_string(), |status| status.to_string()))),
                        reply.status.map(i64::from),
                        crate::hook_kinds::read_http_body(&reply.body).map(drop),
                    ),
                    _ => (
                        reply.error.clone().unwrap_or_else(|| "MCP tool returned an error".into()),
                        Some(1),
                        crate::hook_kinds::read_tool_body(&reply.body).map(drop),
                    ),
                };
                if reply.aborted {
                    ("Hook cancelled".to_string(), String::new(), String::new(), None, "cancelled")
                } else if reply.error.is_some() || !reply.ok {
                    (failure.clone(), if tool { reply.body.clone() } else { String::new() }, failure, status, "error")
                } else {
                    match read {
                        Err(invalid) => (reply.body.clone(), reply.body.clone(), invalid, status, "error"),
                        Ok(()) => (reply.body.clone(), reply.body.clone(), String::new(), if tool { Some(0) } else { status }, "success"),
                    }
                }
            }
        };
        HookRecord {
            hook_id,
            hook_name: hook_name.to_string(),
            event: event.as_str().to_string(),
            kind: HookRecordKind::Response,
            output,
            stdout,
            stderr,
            exit_code,
            outcome: outcome.to_string(),
        }
    }

    pub fn stream_event(&self, session_id: &str) -> Value {
        let uuid = uuid::Uuid::new_v4().to_string();
        match self.kind {
            HookRecordKind::Started => json!({
                "type": "system",
                "subtype": "hook_started",
                "hook_id": self.hook_id,
                "hook_name": self.hook_name,
                "hook_event": self.event,
                "uuid": uuid,
                "session_id": session_id,
            }),
            HookRecordKind::Progress => json!({
                "type": "system",
                "subtype": "hook_progress",
                "hook_id": self.hook_id,
                "hook_name": self.hook_name,
                "hook_event": self.event,
                "stdout": self.stdout,
                "stderr": self.stderr,
                "output": self.output,
                "uuid": uuid,
                "session_id": session_id,
            }),
            HookRecordKind::Response => {
                let mut event = json!({
                    "type": "system",
                    "subtype": "hook_response",
                    "hook_id": self.hook_id,
                    "hook_name": self.hook_name,
                    "hook_event": self.event,
                    "output": self.output,
                    "stdout": self.stdout,
                    "stderr": self.stderr,
                    "exit_code": self.exit_code,
                    "outcome": self.outcome,
                    "uuid": uuid,
                    "session_id": session_id,
                });
                if self.exit_code.is_none() {
                    event.as_object_mut().expect("record is an object").shift_remove("exit_code");
                }
                event
            }
        }
    }
}

#[derive(Default)]
pub struct HookOutcome {
    pub blocked: bool,
    pub reason: Option<String>,
    pub context: Option<String>,
    pub messages: Vec<String>,
    pub notes: Vec<String>,
    pub attachments: Vec<HookAttachment>,
    pub watch_paths: Vec<String>,
    pub initial_user_message: Option<String>,
    pub session_title: Option<String>,
    pub reload_skills: bool,
}

#[derive(Clone)]
pub struct HookAttachment {
    pub attachment: Value,
    pub rendered: Option<String>,
}

static SESSION_START_RECORDS: std::sync::Mutex<Vec<HookAttachment>> = std::sync::Mutex::new(Vec::new());

pub fn hold_session_start_records(records: Vec<HookAttachment>) {
    *SESSION_START_RECORDS.lock().unwrap_or_else(|poison| poison.into_inner()) = records;
}

pub fn take_session_start_records() -> Vec<HookAttachment> {
    std::mem::take(&mut *SESSION_START_RECORDS.lock().unwrap_or_else(|poison| poison.into_inner()))
}

#[derive(Default)]
struct StartLedger {
    payload: Option<Value>,
    covered: std::collections::HashSet<String>,
}

static START_LEDGER: std::sync::LazyLock<std::sync::Mutex<StartLedger>> = std::sync::LazyLock::new(Default::default);

fn start_ledger() -> std::sync::MutexGuard<'static, StartLedger> {
    START_LEDGER.lock().unwrap_or_else(|poison| poison.into_inner())
}

tokio::task_local! {
    static LATE_START_PLUGINS: std::collections::HashSet<String>;
}

fn folded_plugin(id: &str) -> String {
    crate::unicode_norm::nfc(id).to_lowercase()
}

fn start_plugins(hooks: &Hooks) -> std::collections::HashSet<String> {
    HookEvent::SessionStart
        .matchers(hooks)
        .iter()
        .flat_map(|group| group.hooks.iter())
        .filter(|hook| hook.plugin_root.is_some())
        .filter_map(|hook| hook.plugin_id.as_deref())
        .map(folded_plugin)
        .collect()
}

fn owed_start_plugins(ledger: &StartLedger, loaded: std::collections::HashSet<String>) -> Option<(Value, std::collections::HashSet<String>)> {
    let payload = ledger.payload.clone()?;
    let owed: std::collections::HashSet<String> = loaded.into_iter().filter(|id| !ledger.covered.contains(id)).collect();
    (!owed.is_empty()).then_some((payload, owed))
}

#[derive(Default)]
pub struct HookRun {
    pub attachments: Vec<HookAttachment>,
    pub blocking: Option<String>,
    pub blocking_reason: Option<String>,
    pub permission: Option<&'static str>,
    pub permission_reason: Option<String>,
    pub permission_source: Option<(String, Option<String>)>,
    pub updated_input: Option<Value>,
    pub prevent_continuation: bool,
    pub stop_reason: Option<String>,
    pub stop_at: Option<usize>,
    pub system_messages: Vec<String>,
    pub contexts: Vec<String>,
    pub records: Vec<HookRecord>,
    pub infos: Vec<HookInfo>,
    pub blockings: Vec<(String, String)>,
    pub blocking_at: Vec<usize>,
    pub errors: Vec<String>,
    pub failed_indexes: Vec<usize>,
    pub timings: Vec<(String, u64)>,
    pub has_output: bool,
    pub verdicts: Vec<Verdict>,
    pub permission_requests: Vec<Value>,
    asked_in_auto_mode: bool,
    pub(crate) settings_approval: bool,
    ignored_approval: bool,
    pub retry: bool,
    pub elicitation: Option<(String, Option<Value>)>,
    pub display_content: Option<String>,
    pub suppress_original_prompt: bool,
    pub results: Vec<HookResult>,
    pub updated_tool_output: Option<Value>,
    pub updated_mcp_tool_output: Option<Value>,
    pub classifier_contexts: Vec<ClassifierContext>,
    pub session_title: Option<String>,
    pub rewrites: usize,
    spill: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ClassifierContext {
    pub text: String,
    pub host_principal: bool,
    pub pairing: ContextPairing,
    pub seq: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextPairing {
    None,
    Direct,
    LegacyMcp,
}

#[derive(Debug, Clone, Default)]
pub struct HookResult {
    pub command: String,
    pub succeeded: bool,
    pub output: String,
    pub blocked: bool,
    pub system_message: Option<String>,
    pub watch_paths: Option<Vec<String>>,
}

impl HookResult {
    fn of(exit: &HookExit) -> HookResult {
        let failed = |output: String| HookResult { command: exit.command.clone(), output, ..Default::default() };
        match &exit.end {
            HookEnd::Exited(code) => {
                let json = Some(exit.stdout.trim())
                    .filter(|text| text.starts_with('{'))
                    .and_then(|text| serde_json::from_str::<Value>(text).ok())
                    .filter(Value::is_object);
                let decided = json.as_ref().is_some_and(|json| json.get("decision").and_then(Value::as_str) == Some("block"));
                let output = if decided {
                    json.as_ref().and_then(|json| json.get("reason")).and_then(Value::as_str).filter(|reason| !reason.is_empty())
                        .map_or_else(|| exit.stderr.clone(), str::to_string)
                } else if *code == 0 {
                    exit.stdout.clone()
                } else {
                    exit.stderr.clone()
                };
                let specific = json.as_ref().and_then(|json| json.get("hookSpecificOutput"));
                HookResult {
                    command: exit.command.clone(),
                    succeeded: *code == 0,
                    output,
                    blocked: *code == 2 || decided,
                    system_message: json.as_ref().and_then(|json| json.get("systemMessage")).and_then(Value::as_str).map(str::to_string),
                    watch_paths: specific.and_then(|specific| specific.get("watchPaths")).and_then(Value::as_array)
                        .map(|paths| paths.iter().filter_map(Value::as_str).map(str::to_string).collect()),
                }
            }
            HookEnd::TimedOut(_) => failed("Hook cancelled".into()),
            HookEnd::NotRun(reason) => failed(reason.clone()),
            HookEnd::SpawnFailed(error) => failed(error.clone()),
            HookEnd::Answer(Answer::Judged { .. }) => failed(String::new()),
            HookEnd::Answer(Answer::Http { reply, url, .. }) => {
                if reply.aborted {
                    return failed("Hook cancelled".into());
                }
                if reply.error.is_some() || !reply.ok {
                    return failed(reply.error.clone().unwrap_or_else(|| format!("HTTP {} from {url}", reply.status.map_or(0, i64::from))));
                }
                let json = serde_json::from_str::<Value>(reply.body.trim()).ok().filter(Value::is_object);
                let decided = json.as_ref().is_some_and(|json| json.get("decision").and_then(Value::as_str) == Some("block"));
                HookResult {
                    command: exit.command.clone(),
                    succeeded: true,
                    output: if decided {
                        json.as_ref().and_then(|json| json.get("reason")).and_then(Value::as_str).unwrap_or_default().to_string()
                    } else {
                        reply.body.clone()
                    },
                    blocked: decided,
                    system_message: json.as_ref().and_then(|json| json.get("systemMessage")).and_then(Value::as_str).map(str::to_string),
                    watch_paths: None,
                }
            }
            HookEnd::Answer(Answer::Tool { reply, .. }) => {
                if reply.aborted {
                    return failed("Hook cancelled".into());
                }
                if reply.error.is_some() || !reply.ok {
                    return failed(reply.error.clone().unwrap_or_else(|| "MCP tool returned an error".into()));
                }
                let json = serde_json::from_str::<Value>(reply.body.trim()).ok().filter(Value::is_object);
                let decided = json.as_ref().is_some_and(|json| json.get("decision").and_then(Value::as_str) == Some("block"));
                let specific = json.as_ref().and_then(|json| json.get("hookSpecificOutput"));
                HookResult {
                    command: exit.command.clone(),
                    succeeded: true,
                    output: if decided {
                        json.as_ref().and_then(|json| json.get("reason")).and_then(Value::as_str).unwrap_or_default().to_string()
                    } else {
                        reply.body.clone()
                    },
                    blocked: decided,
                    system_message: json.as_ref().and_then(|json| json.get("systemMessage")).and_then(Value::as_str).map(str::to_string),
                    watch_paths: specific.and_then(|specific| specific.get("watchPaths")).and_then(Value::as_array)
                        .map(|paths| paths.iter().filter_map(Value::as_str).map(str::to_string).collect()),
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub prompt: String,
    pub from_session: bool,
    pub judgement: crate::hook_kinds::Judgement,
    pub blocking: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HookInfo {
    pub command: String,
    pub prompt_text: Option<String>,
    pub duration_ms: Option<u128>,
}

struct HookExit {
    command: String,
    label: String,
    stdout: String,
    stderr: String,
    end: HookEnd,
    duration_ms: u128,
    host: bool,
    plugin_id: Option<String>,
    marks: ExitMarks,
}

#[derive(Debug, Clone, Copy, Default)]
struct ExitMarks {
    managed: bool,
    deny_only: bool,
    external_hook: bool,
    stdio_incomplete: bool,
    type_named: bool,
    fail_closed: Option<&'static str>,
}

fn spawn_failed(error: &std::io::Error) -> HookEnd {
    HookEnd::SpawnFailed(format!("Error occurred while executing hook command: {error}"))
}

#[cfg(not(windows))]
fn first_on_path(names: &[&str], path: &str) -> Option<String> {
    names.iter().find(|name| crate::platform::which_on(name, path).is_some()).map(|name| (*name).to_string())
}

fn hook_child(
    hook: &crate::config::HookCommand,
    event: HookEvent,
    cwd: &Path,
    project_dir: &Path,
    session_id: &str,
    effort: Option<&str>,
) -> Result<tokio::process::Command, String> {
    let options = plugin_options(hook);
    if let Some(options) = &options {
        if let Some(refusal) = option_misuse(hook, options) {
            return Err(refusal);
        }
    }
    let mut child = match hook.args.as_deref() {
        Some(args) => {
            let substitute = |text: &str| {
                if !text.contains("${") {
                    return text.to_string();
                }
                let project = crate::platform::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
                let mut out = text.replace("${CLAUDE_PROJECT_DIR}", &project.to_string_lossy());
                if let Some(root) = hook.plugin_root.as_ref().or(hook.skill_root.as_ref()) {
                    out = out.replace("${CLAUDE_PLUGIN_ROOT}", &root.to_string_lossy());
                }
                if let Some(data) = &hook.plugin_data {
                    out = out.replace("${CLAUDE_PLUGIN_DATA}", &data.to_string_lossy());
                }
                // `option_misuse` has already refused an unset option.
                match &options {
                    Some(options) => substitute_options(&out, options).unwrap_or(out),
                    None => out,
                }
            };
            let mut child = crate::platform::command_async(substitute(&hook.command));
            child.args(args.iter().map(|arg| substitute(arg)));
            child
        }
        None if hook.shell.as_deref() == Some("powershell")
            || (hook.shell.is_none() && crate::platform::shell::default_shell() == crate::platform::shell::ShellKind::PowerShell) =>
        {
            #[cfg(windows)]
            let program = crate::platform::shell::powershell();
            #[cfg(not(windows))]
            let program = first_on_path(&["pwsh", "powershell"], &std::env::var("PATH").unwrap_or_default());
            let program = program.ok_or_else(|| {
                format!(
                    "Hook \"{}\" has shell: 'powershell' but no PowerShell executable (pwsh or powershell) was found on PATH. Install PowerShell, or remove \"shell\": \"powershell\" to use bash.",
                    hook.command
                )
            })?;
            let command = if crate::platform::platform() == crate::platform::Platform::Windows {
                ["CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA"]
                    .iter()
                    .fold(hook.command.clone(), |text, name| text.replace(&format!("${{{name}}}"), &format!("${{env:{name}}}")))
            } else {
                hook.command.clone()
            };
            let script = if event == HookEvent::PermissionRequest {
                command
            } else {
                format!("{command}\n; if (-not $?) {{ if ($LASTEXITCODE -eq 2) {{ exit 2 }} }}")
            };
            let mut child = crate::platform::command_async(program);
            if crate::platform::platform() == crate::platform::Platform::Windows {
                child.args(crate::platform::shell::powershell_args());
            }
            child.arg("-Command").arg(script);
            child
        }
        None => match crate::platform::shell::bash_hook_shell(&crate::tools::bash::prefixed(&hook.command)) {
            Ok(child) => tokio::process::Command::from(child),
            Err(crate::platform::shell::BashMissing) => return Err(git_bash_missing(&hook.command)),
        },
    };
    child
        .current_dir(cwd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    hook_env(child.as_std_mut(), project_dir, session_id, effort);
    if let Some(options) = &options {
        for (name, value) in option_env(options) {
            child.env(name, value);
        }
    }
    Ok(child)
}

fn once_key(event: HookEvent, hook: &crate::config::HookCommand) -> String {
    format!("{}\u{0}{}", event.as_str(), crate::hook_kinds::identity(hook))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IfMatch {
    Holds,
    DenyOnly,
    Fails,
}

pub(crate) fn if_condition(event: HookEvent, query: Option<&str>, tool_input: Option<&Value>, rule: &str) -> IfMatch {
    if !matches!(
        event,
        HookEvent::PreToolUse
            | HookEvent::PostToolUse
            | HookEvent::PostToolUseFailure
            | HookEvent::PermissionRequest
            | HookEvent::PermissionDenied
            | HookEvent::PreSkillShellCommand
    ) {
        crate::skills::debug_log_line(&format!(
            "Hook if condition \"{rule}\" cannot be evaluated for non-tool event {}",
            event.as_str()
        ));
        return IfMatch::Fails;
    }
    let Some(tool) = query else { return IfMatch::Fails };
    let mut parsed = crate::permissions::Rule::parse(rule);
    if let Some((_, current)) = crate::editor_permissions::LEGACY_TOOL_NAMES.iter().find(|(legacy, _)| *legacy == parsed.tool) {
        parsed.tool = current.to_string();
    }
    let tool = crate::editor_permissions::current_tool_name(tool);
    let input = tool_input.unwrap_or(&Value::Null);
    if matches!(tool, "Bash" | "Monitor") {
        let command = input.get("command").and_then(Value::as_str);
        let named = parsed.tool == tool || (tool == "Monitor" && parsed.tool == "Bash" && command.is_some_and(|command| !command.is_empty()));
        if !named {
            return IfMatch::Fails;
        }
        let Some(content) = parsed.spec.as_deref() else { return IfMatch::Holds };
        let matcher = match command {
            Some(command) if tool == "Bash" || !command.is_empty() => shell_matcher(command),
            _ => return IfMatch::Fails,
        };
        if matcher.matches(content) {
            return IfMatch::Holds;
        }
        let deny_only_event = matches!(
            event,
            HookEvent::PreToolUse | HookEvent::PreSkillShellCommand | HookEvent::PermissionRequest | HookEvent::PostToolUse | HookEvent::PostToolUseFailure
        );
        return if deny_only_event && matcher.may_only_deny(content) { IfMatch::DenyOnly } else { IfMatch::Fails };
    }
    let file_tool = matches!(tool, "Read" | "Write" | "Edit" | "MultiEdit" | "NotebookEdit");
    let holds = if file_tool { parsed.matches_allow(tool, input) } else { parsed.matches(tool, input) };
    if holds { IfMatch::Holds } else { IfMatch::Fails }
}

enum ShellMatcher {
    Every,
    Commands { readings: Vec<String>, unsure: Vec<String>, declares: bool },
    Split(Vec<String>),
}

impl ShellMatcher {
    fn matches(&self, content: &str) -> bool {
        match self {
            ShellMatcher::Every => true,
            ShellMatcher::Commands { readings, .. } => rule_matches_a_reading(content, readings),
            ShellMatcher::Split(found) => !names_one_word(content) || rule_matches_a_reading(content, found),
        }
    }

    fn may_only_deny(&self, content: &str) -> bool {
        match self {
            ShellMatcher::Every | ShellMatcher::Split(_) => false,
            ShellMatcher::Commands { unsure, declares, .. } => *declares || (!unsure.is_empty() && rule_matches_a_reading(content, unsure)),
        }
    }
}

fn shell_matcher(command: &str) -> ShellMatcher {
    use crate::bash_ast::analyze::{self, Opts, Outcome};
    let first = match analyze::analyze_with(command, &Opts::default()) {
        Outcome::Simple(first) => first,
        Outcome::Complex(tc) if tc.differential || !matches!(tc.node_type.as_deref(), Some("command_substitution" | "simple_expansion" | "string")) => {
            return ShellMatcher::Every;
        }
        Outcome::Complex(_) => {
            return match tree_commands(command) {
                Some(found) if !found.is_empty() => ShellMatcher::Split(found),
                _ => ShellMatcher::Every,
            };
        }
    };
    let readings = first.commands.iter().map(|cmd| cmd.argv.join(" ")).collect();
    let declares = declares_over_unquoted_word(&first.commands)
        && crate::config::growthbook_feature("bot_protected_tengu_keen_goose") != Some(Value::Bool(false));
    let unsure = if first.reads_unset_pid {
        match analyze::analyze_with(command, &Opts { unset_pid_empty: true, ..Opts::default() }) {
            Outcome::Simple(reading) if reading.declaration_prefixes.is_none() => reading.commands.iter().map(|cmd| cmd.argv.join(" ")).collect(),
            _ => first
                .commands
                .iter()
                .map(|cmd| cmd.argv.iter().map(|word| word.replace(analyze::CMDSUB, "").replace(analyze::TRACKED, "")).collect::<Vec<_>>().join(" "))
                .collect(),
        }
    } else {
        Vec::new()
    };
    ShellMatcher::Commands { readings, unsure, declares }
}

fn js_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

fn names_one_word(content: &str) -> bool {
    if let Some(prefix) = content.strip_suffix(":*").filter(|prefix| !prefix.is_empty() && !prefix.contains(['\n', '\r', '\u{2028}', '\u{2029}'])) {
        return !prefix.chars().any(js_space);
    }
    let Some(head) = content.strip_suffix('*') else { return false };
    let head = head.strip_suffix(js_space).unwrap_or(head);
    !head.is_empty() && !head.chars().any(|c| js_space(c) || matches!(c, '*' | '?' | '['))
}

const SPLIT_UNREADABLE: [&str; 170] = [
    "watch", "ionice", "chrt", "setsid", "taskset", "strace", "ltrace", "script", "flock", "unshare", "nsenter", "sandbox-exec",
    "eval", "source", ".", "exec", "nocorrect", "fc", "coproc", "trap", "enable", "mapfile", "readarray", "hash", "bind", "complete", "compgen", "alias", "let",
    "test", "[", "[[", "printf", "read", "unset", "wait",
    "zmodload", "emulate", "sysopen", "sysread", "syswrite", "sysseek", "zpty", "ztcp", "zsocket", "zf_rm", "zf_mv", "zf_ln", "zf_chmod", "zf_chown", "zf_mkdir", "zf_rmdir", "zf_chgrp", "repeat", "foreach", "zcompile",
    "setopt", "unsetopt", "disable", "shopt", "autoload", "functions", "zformat", "zparseopts", "zstyle", "zregexparse", "getln", "vared",
    "strftime", "pcre_match", "zstat", "zselect", "zgetattr", "zlistattr", "ztie", "zuntie", "syserror", "zsystem", "zftp", "zcurses",
    "declare", "typeset", "local", "export", "readonly", "print", "getopts", "set", "shift", "exit", "return", "break", "continue", "bye", "logout", "private", "float", "integer",
    "find", "jobs", "setpriv", "setarch", "linux32", "linux64", "arch", "xargs", "parallel",
    "bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "hush", "rbash", "fish", "csh", "tcsh", "rsh", "busybox", "toybox", "wsl", "su", "runuser", "cmd", "powershell", "pwsh",
    "time", "command", "builtin", "noglob", "env", "nice", "nohup", "sudo", "doas", "stdbuf", "timeout",
    "pkexec", "chroot", "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "deno", "bun", "php", "lua", "awk", "gawk", "valgrind",
    "unbuffer", "rlwrap", "fakeroot", "fakechroot", "proot", "firejail", "caffeinate", "taskpolicy", "systemd-run", "expect", "socat", "screen", "tmux", "mawk", "nawk",
];

fn split_unreadable(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name).to_lowercase();
    if SPLIT_UNREADABLE.contains(&base.as_str()) {
        return true;
    }
    let bare = [".exe", ".bat", ".cmd", ".com"].iter().find_map(|ext| base.strip_suffix(ext)).unwrap_or(&base);
    let version = bare.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let bare = if version.len() < bare.len() && version.ends_with(|c: char| c.is_ascii_lowercase()) { version } else { bare };
    SPLIT_UNREADABLE.contains(&bare)
}

fn one_plain_command(nodes: &[crate::bash_ast::N]) -> bool {
    let mut kept = nodes.iter().filter(|node| {
        !matches!(node.ty.as_str(), "&&" | "||" | "|" | ";" | "&" | "|&" | "\n" | "comment" | "$(" | "`" | "<(" | ">(" | ")")
    });
    let (Some(command), None) = (kept.next(), kept.next()) else { return false };
    if command.ty != "command" {
        return false;
    }
    let Some((name, args)) = command.children.split_first() else { return false };
    name.ty == "command_name"
        && args.iter().all(|arg| {
            matches!(
                arg.ty.as_str(),
                "word" | "string" | "concatenation" | "number" | "simple_expansion" | "expansion" | "command_substitution" | "process_substitution"
            )
        })
}

fn split_word(node: &crate::bash_ast::Node) -> String {
    match node.ty.as_str() {
        "string" => node.children.iter().filter(|child| child.ty != "\"").map(|child| split_word(child)).collect(),
        "concatenation" => node.children.iter().map(|child| split_word(child)).collect(),
        _ => node.text.clone(),
    }
}

fn tree_commands(command: &str) -> Option<Vec<String>> {
    use crate::bash_ast::analyze::{parse_command, Parsed};
    if command.is_empty() {
        return Some(Vec::new());
    }
    let Parsed::Tree(root) = parse_command(command) else { return None };
    if !one_plain_command(&root.children) {
        return None;
    }
    let expands = |text: &str| text.contains("$(") || text.contains("${") || text.contains('`') || text.contains("<(") || text.contains(">(");
    let mut found = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.ty.as_str() {
            "ERROR" | "expansion" | "arithmetic_expansion" | "raw_string" | "ansi_c_string" => return None,
            "command_substitution" | "process_substitution" if !one_plain_command(&node.children) => return None,
            "string" if node.children.iter().any(|child| !matches!(child.ty.as_str(), "\"" | "string_content" | "command_substitution")) => return None,
            "concatenation" if node.children.iter().any(|child| matches!(child.ty.as_str(), "simple_expansion" | "$")) => return None,
            "regex" | "extglob_pattern" | "word" => {
                if expands(&node.text) || (node.ty == "word" && node.text.contains('\\')) {
                    return None;
                }
                continue;
            }
            "&&" | "||" | "|" | ";" | "&" | "|&" | "\n" | "comment" | "string_content" | "simple_expansion" | "variable_name" | "special_variable_name" => continue,
            "command" => {
                let name = node.children.iter().find(|child| child.ty == "command_name").and_then(|name| name.children.first());
                if let Some(name) = name {
                    let plain = !name.text.is_empty() && name.text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '+' | '-'));
                    if name.ty != "word" || !plain || split_unreadable(&name.text) {
                        return None;
                    }
                }
                found.push(node.children.iter().map(|child| split_word(child)).collect::<Vec<_>>().join(" "));
            }
            _ => {}
        }
        stack.extend(node.children.iter().rev().cloned());
    }
    Some(found)
}

fn declares_over_unquoted_word(commands: &[crate::bash_ast::analyze::Cmd]) -> bool {
    commands.iter().any(|cmd| {
        let head = cmd.argv.iter().map(|word| word.trim_start_matches('{')).find(|word| {
            !matches!(*word, "builtin" | "command" | "exec" | "time" | "coproc" | "noglob" | "nocorrect" | "-")
                && !(word.is_empty() || word.starts_with(['-', '!']) || word.contains('='))
        });
        let joined = cmd.argv.join(" ");
        cmd.argv_unquoted_glob.is_some()
            && head.is_some_and(|head| {
                matches!(head, "declare" | "typeset" | "local" | "export" | "readonly" | "unset" | "integer" | "float" | "private" | "nameref")
            })
            && !(joined.starts_with("command -v ") || joined.starts_with("command -V "))
    })
}

fn rule_matches_a_reading(content: &str, readings: &[String]) -> bool {
    let prefix = content.strip_suffix(":*").filter(|prefix| !prefix.is_empty() && !prefix.contains(['\n', '\r', '\u{2028}', '\u{2029}']));
    readings.iter().any(|reading| match prefix {
        Some(prefix) => {
            reading == prefix
                || reading.starts_with(&format!("{prefix} "))
                || *reading == format!("xargs {prefix}")
                || reading.starts_with(&format!("xargs {prefix} "))
        }
        None => {
            crate::bash_ast::rules::wildcard_matches(content, reading)
                || crate::bash_ast::rules::wildcard_matches(&format!("xargs {content}"), reading)
        }
    })
}

fn selection(
    hook: &crate::config::HookCommand,
    event: HookEvent,
    query: Option<&str>,
    tool_input: Option<&Value>,
    once_ran: &std::collections::HashSet<String>,
) -> Option<bool> {
    if crate::execution_policy::hardened() && !crate::execution_policy::trusted_hook(hook) {
        return None;
    }
    if !crate::hook_kinds::runnable(hook) || (hook.once == Some(true) && once_ran.contains(&once_key(event, hook))) {
        return None;
    }
    if LATE_START_PLUGINS.try_with(|owed| !hook.plugin_id.as_deref().is_some_and(|id| owed.contains(&folded_plugin(id)))).unwrap_or(false) {
        return None;
    }
    match hook.if_condition.as_deref() {
        None | Some("") => Some(false),
        Some(_) if hook.kind == "callback" => Some(false),
        Some(rule) => match if_condition(event, query, tool_input, rule) {
            IfMatch::Holds => Some(false),
            IfMatch::DenyOnly => Some(true),
            IfMatch::Fails => None,
        },
    }
}

fn selected(
    hook: &crate::config::HookCommand,
    event: HookEvent,
    query: Option<&str>,
    tool_input: Option<&Value>,
    once_ran: &std::collections::HashSet<String>,
) -> bool {
    selection(hook, event, query, tool_input, once_ran).is_some()
}

fn exit_succeeded(end: &HookEnd) -> bool {
    match end {
        HookEnd::Exited(0) => true,
        HookEnd::Answer(Answer::Judged { judgement: crate::hook_kinds::Judgement::Met { .. } | crate::hook_kinds::Judgement::Impossible { .. }, .. }) => true,
        HookEnd::Answer(Answer::Http { reply, .. }) => {
            !reply.aborted && reply.error.is_none() && reply.ok && crate::hook_kinds::read_http_body(&reply.body).is_ok()
        }
        HookEnd::Answer(Answer::Tool { reply, .. }) => {
            !reply.aborted && reply.error.is_none() && reply.ok && crate::hook_kinds::read_tool_body(&reply.body).is_ok()
        }
        _ => false,
    }
}

fn exit_two_means_missing_script(event: HookEvent, plugin_id: Option<&str>, stdout: &str, stderr: &str, stdio_incomplete: bool) -> bool {
    !stdio_incomplete
        && (matches!(event, HookEvent::Stop | HookEvent::SubagentStop | HookEvent::TaskCompleted | HookEvent::TeammateIdle)
            || (plugin_id.is_some() && event == HookEvent::UserPromptSubmit))
        && stdout.trim().is_empty()
        && {
            let stderr = stderr.to_lowercase();
            stderr.contains("no such file") || stderr.contains("can't open")
        }
}

fn missing_script_note(command: &str, stderr: &str, plugin_id: Option<&str>, type_named: bool) -> String {
    let suffix = match plugin_id {
        Some(id) => format!("Run `/plugin` to reinstall '{id}' or remove it from settings."),
        None => "If this is a plugin hook, check the plugin install (run /plugin).".to_string(),
    };
    let exited = if type_named { "the hook exited 2".to_string() } else { format!("\"{command}\" exited 2 with: {}", stderr.trim()) };
    format!("Hook script appears to be missing \u{2014} {exited}. Treating as non-blocking. {suffix}")
}

fn missing_script(event: HookEvent, exit: &HookExit) -> bool {
    matches!(exit.end, HookEnd::Exited(2))
        && exit_two_means_missing_script(event, exit.plugin_id.as_deref(), &exit.stdout, &exit.stderr, exit.marks.stdio_incomplete)
}

fn hooks_named_by_type() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") || crate::bridge::repl::connected()
}

fn type_names<'a>(hooks: impl Iterator<Item = &'a crate::config::HookCommand>) -> std::collections::HashMap<(String, String), String> {
    let mut distinct: Vec<(String, Vec<String>)> = Vec::new();
    for hook in hooks.filter(|hook| matches!(hook.kind.as_str(), "command" | "http")) {
        let identity = crate::hook_kinds::identity(hook);
        match distinct.iter_mut().find(|(kind, _)| *kind == hook.kind) {
            Some((_, ids)) if ids.contains(&identity) => {}
            Some((_, ids)) => ids.push(identity),
            None => distinct.push((hook.kind.clone(), vec![identity])),
        }
    }
    let mut names = std::collections::HashMap::new();
    for (kind, ids) in distinct {
        for (index, identity) in ids.iter().enumerate() {
            let name = if ids.len() == 1 { format!("{kind} hook") } else { format!("{kind} hook {}", index + 1) };
            names.insert((kind.clone(), identity.clone()), name);
        }
    }
    names
}

fn record_label(hook: &crate::config::HookCommand, type_name: Option<&String>) -> String {
    match type_name {
        Some(name) if hook.status_message.as_deref().is_none_or(str::is_empty) => name.clone(),
        _ => crate::hook_kinds::label(hook),
    }
}

pub fn session_env_dir(session: &str) -> std::path::PathBuf {
    let dir = crate::config::config_dir().join("session-env").join(session);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn env_file_for(event: HookEvent, session: &str, index: usize) -> Option<std::path::PathBuf> {
    matches!(event, HookEvent::SessionStart | HookEvent::Setup | HookEvent::CwdChanged | HookEvent::FileChanged)
        .then(|| session_env_dir(session).join(format!("{}-hook-{index}.sh", event.as_str().to_lowercase())))
}

pub fn env_file_rank(name: &str) -> Option<(u8, u64)> {
    let (kind, rest) = name.split_once("-hook-")?;
    let order = match kind {
        "setup" => 0,
        "sessionstart" => 1,
        "cwdchanged" => 2,
        "filechanged" => 3,
        _ => return None,
    };
    let index = rest.strip_suffix(".sh").filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))?;
    Some((order, index.parse().ok()?))
}

enum HookEnd {
    Exited(i32),
    TimedOut(Duration),
    NotRun(String),
    SpawnFailed(String),
    Answer(Answer),
}

fn finish_background(meta: crate::async_hooks::Meta, rewake: Option<crate::async_hooks::Rewake>, stdout: String, stderr: String, end: HookEnd) {
    let failure = match &end {
        HookEnd::Exited(0) => None,
        HookEnd::Exited(code) => Some(format!("exited with code {code}")),
        HookEnd::TimedOut(limit) => Some(format!("timed out after {}s", limit.as_secs_f64())),
        HookEnd::NotRun(reason) | HookEnd::SpawnFailed(reason) => Some(reason.clone()),
        HookEnd::Answer(_) => unreachable!("only command hooks run in the background"),
    };
    if let Some(reason) = failure {
        let notice = format!("{} background hook {reason}", meta.hook_name);
        if crate::transcript::interactive() {
            crate::file_watch::notify(notice, true);
        } else {
            crate::console::yellow_warning(&notice);
        }
    }
    if let HookEnd::Exited(code) = end {
        match rewake {
            Some(hook) => crate::async_hooks::rewake(hook, code, &stdout, &stderr),
            None => crate::async_hooks::finish(meta, stdout, stderr, code),
        }
    }
}

enum Answer {
    Judged { judgement: crate::hook_kinds::Judgement, prompt: String, agent: bool, continue_on_block: bool, from_session: bool },
    Http { reply: crate::hook_kinds::Reply, url: String, timeout: Duration },
    Tool { reply: crate::hook_kinds::Reply, timeout: Duration },
}

static SURFACED_FAILURES: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn count_plugin_uses<'a>(hooks: impl Iterator<Item = &'a crate::config::HookCommand>) {
    let mut counted: Vec<&str> = Vec::new();
    for id in hooks.filter_map(|hook| hook.plugin_id.as_deref()) {
        if !counted.contains(&id) {
            counted.push(id);
            crate::plugin_usage::record(id);
        }
    }
}

fn first_failure(event: HookEvent, command: &str) -> bool {
    SURFACED_FAILURES.lock().unwrap_or_else(|poison| poison.into_inner()).insert(format!("{}:{command}", event.as_str()))
}

fn session_end_timeout_env() -> Option<Duration> {
    crate::env_registry::env_int("CLAUDE_CODE_SESSIONEND_HOOKS_TIMEOUT_MS")
        .and_then(|ms| u64::try_from(ms).ok())
        .map(Duration::from_millis)
}

fn hook_timeout(hook: &crate::config::HookCommand, event: HookEvent) -> Duration {
    own_timeout(hook).unwrap_or_else(|| event_timeout(event))
}

fn own_timeout(hook: &crate::config::HookCommand) -> Option<Duration> {
    let secs = hook.timeout.filter(|secs| *secs > 0.0)?;
    let floor = if matches!(hook.kind.as_str(), "prompt" | "agent") { 1.0 } else { 0.0 };
    Some(Duration::from_secs_f64(secs.max(floor).min(2_147_483.647)))
}

fn event_timeout(event: HookEvent) -> Duration {
    match event {
        HookEvent::UserPromptSubmit | HookEvent::PreModelSwitch | HookEvent::PostModelSwitch => Duration::from_secs(30),
        HookEvent::Interrupt => Duration::from_secs(30),
        HookEvent::MessageDisplay => Duration::from_secs(10),
        HookEvent::SessionEnd => session_end_timeout_env().unwrap_or(Duration::from_millis(1500)),
        _ => Duration::from_secs(600),
    }
}

struct HookHeartbeat(tokio::task::JoinHandle<()>);

impl Drop for HookHeartbeat {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn hook_heartbeat(
    event: HookEvent,
    tool_use_id: &str,
    commands: &[(&crate::config::HookCommand, bool)],
    turn: Option<&crate::hook_kinds::HookTurn<'_>>,
) -> Option<HookHeartbeat> {
    let turn = turn?;
    if turn.rt.interactive
        || turn.agent_id.is_some()
        || !crate::stream_events::wire_wanted()
        || std::env::var_os("CLAUDE_CODE_REMOTE_SEND_KEEPALIVES").is_some_and(|value| !value.is_empty())
        || !matches!(
            event,
            HookEvent::UserPromptSubmit
                | HookEvent::PreToolUse
                | HookEvent::PostToolUse
                | HookEvent::PostToolUseFailure
                | HookEvent::Stop
                | HookEvent::PreCompact
                | HookEvent::PostCompact
        )
        || !crate::config::growthbook_feature("tengu_mellow_pulse").and_then(|value| value.as_bool()).unwrap_or(true)
    {
        return None;
    }
    let interval = crate::env_registry::env_int("CLAUDE_CODE_HOOK_HEARTBEAT_INTERVAL_MS").unwrap_or(30_000) as u64;
    let default_ms = event_timeout(event).as_millis() as f64;
    let longest = commands.iter().map(|(hook, _)| hook_timeout(hook, event).as_millis() as f64).fold(0.0, f64::max);
    let model_hooks = commands.iter().filter(|(hook, _)| matches!(hook.kind.as_str(), "prompt" | "agent")).count();
    let waves = model_hooks.div_ceil(12).max(1) as f64;
    let limit_ms = (longest + if model_hooks > 0 { default_ms } else { 0.0 }) * waves + 60_000.0;
    let max_ticks = (limit_ms.min(2_147_483_647.0) / interval as f64).ceil();
    let delay = Duration::from_millis(interval);
    let rt = turn.rt.clone();
    let session_id = rt.current_conversation_id().unwrap_or_default();
    let parent = tool_use_id.to_string();
    let name = event.as_str();
    Some(HookHeartbeat(tokio::spawn(async move {
        let started = tokio::time::Instant::now();
        let mut ticker = tokio::time::interval_at(started + delay, delay);
        let mut ticks = 0.0;
        let mut beats = 0u64;
        loop {
            ticker.tick().await;
            if rt.abort.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            ticks += 1.0;
            if ticks > max_ticks {
                return;
            }
            let _ = crate::output::emit(&json!({
                "type": "tool_progress",
                "tool_use_id": format!("hook-{name}-{parent}-heartbeat-{beats}"),
                "tool_name": name,
                "parent_tool_use_id": parent,
                "elapsed_time_seconds": started.elapsed().as_secs(),
                "heartbeat": true,
                "session_id": session_id,
                "uuid": uuid::Uuid::new_v4().to_string(),
            }));
            beats += 1;
        }
    })))
}

fn session_end_bound(hooks: &Hooks) -> Duration {
    if let Some(bound) = session_end_timeout_env() {
        return bound;
    }
    let longest = hooks.session_end.iter()
        .flat_map(|group| group.hooks.iter())
        .filter(|hook| hook.plugin_root.is_none())
        .filter_map(|hook| hook.timeout)
        .fold(0.0_f64, f64::max);
    Duration::from_secs_f64(longest.min(60.0)).clamp(Duration::from_millis(1500), Duration::from_secs(60))
}

fn cancelled_record(event: HookEvent, hook_name: &str, tool_use_id: &str, exit: &HookExit, timeout: Duration) -> HookAttachment {
    HookAttachment {
        attachment: json!({
            "type": "hook_cancelled",
            "hookName": hook_name,
            "toolUseID": tool_use_id,
            "hookEvent": event.as_str(),
            "command": exit.label,
            "durationMs": exit.duration_ms,
            "timedOut": true,
            "timeoutMs": timeout.as_millis(),
        }),
        rendered: None,
    }
}

struct ActiveHookStatus {
    id: String,
    event: HookEvent,
    message: std::sync::Arc<str>,
}

struct HookStatusGuard {
    id: String,
    statuses: std::sync::Arc<parking_lot::Mutex<Vec<ActiveHookStatus>>>,
}

impl Drop for HookStatusGuard {
    fn drop(&mut self) {
        self.statuses.lock().retain(|status| status.id != self.id);
    }
}

static MAIN_AGENT_HOOKS: parking_lot::RwLock<Option<std::sync::Arc<Hooks>>> = parking_lot::const_rwlock(None);

pub fn replace_main_agent_hooks(hooks: Option<Hooks>) {
    *MAIN_AGENT_HOOKS.write() = hooks.map(std::sync::Arc::new);
}

static SESSION_HOOKS: parking_lot::RwLock<Option<std::sync::Arc<Hooks>>> = parking_lot::const_rwlock(None);

pub fn session_stop_prompts() -> Vec<String> {
    SESSION_HOOKS.read().as_ref().map(|hooks| {
        hooks.stop.iter()
            .filter(|group| group.matcher.as_deref().unwrap_or_default().is_empty())
            .flat_map(|group| group.hooks.iter())
            .filter(|hook| hook.kind == "prompt" && hook.skill.is_none())
            .map(|hook| hook.prompt.clone())
            .collect()
    }).unwrap_or_default()
}

pub fn add_session_stop_prompt(prompt: &str) {
    let mut slot = SESSION_HOOKS.write();
    let mut hooks = slot.as_deref().cloned().unwrap_or_default();
    let hook = crate::config::HookCommand { kind: "prompt".into(), prompt: prompt.to_string(), ..Default::default() };
    match hooks.stop.iter_mut().find(|group| group.matcher.as_deref() == Some("")) {
        Some(group) => group.hooks.push(hook),
        None => hooks.stop.push(HookMatcher { matcher: Some(String::new()), hooks: vec![hook] }),
    }
    *slot = Some(std::sync::Arc::new(hooks));
}

pub fn remove_session_stop_prompt(prompt: &str) {
    let mut slot = SESSION_HOOKS.write();
    let Some(current) = slot.as_deref() else { return };
    let mut hooks = current.clone();
    for group in &mut hooks.stop {
        group.hooks.retain(|hook| !(hook.kind == "prompt" && hook.prompt == prompt && hook.skill.is_none()));
    }
    hooks.stop.retain(|group| !group.hooks.is_empty());
    *slot = (!hooks.is_empty()).then(|| std::sync::Arc::new(hooks));
}

pub const SKILL_HOOKS_BOUND: usize = 1024;
pub const SKILL_MATCHER_CHARACTERS_BOUND: usize = 16384;
const SKILL_UNFIT_TEXTS: usize = 64;
const MODEL_HOOKS_PER_EVENT: usize = 12;

static MODEL_HOOK_SEATS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(24);
static OVERDUE_MODEL_HOOK_SEATS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(12);

tokio::task_local! {
    static MODEL_HOOK_HELD: std::sync::Arc<std::sync::atomic::AtomicBool>;
}

async fn seated_model_hook<T>(wait: Duration, hold: Duration, run: impl Future<Output = T>) -> T {
    if MODEL_HOOK_HELD.try_with(|held| held.load(std::sync::atomic::Ordering::SeqCst)).unwrap_or(false) {
        return run.await;
    }
    let seat = match MODEL_HOOK_SEATS.try_acquire() {
        Ok(seat) => seat,
        Err(_) => match tokio::time::timeout(wait, MODEL_HOOK_SEATS.acquire()).await {
            Ok(Ok(seat)) => seat,
            _ => match OVERDUE_MODEL_HOOK_SEATS.acquire().await {
                Ok(seat) => seat,
                Err(_) => return run.await,
            },
        },
    };
    let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let running = MODEL_HOOK_HELD.scope(held.clone(), run);
    tokio::pin!(running);
    let mut seat = Some(seat);
    let answer = tokio::select! {
        answer = &mut running => answer,
        () = tokio::time::sleep(hold + Duration::from_secs(10)) => {
            held.store(false, std::sync::atomic::Ordering::SeqCst);
            seat.take();
            running.await
        }
    };
    held.store(false, std::sync::atomic::Ordering::SeqCst);
    drop(seat);
    answer
}

async fn until_aborted<T>(stop: Option<&crate::hook_kinds::HookAbort>, work: impl Future<Output = T>, stopped: impl FnOnce() -> T) -> T {
    match stop {
        None => work.await,
        Some(stop) => tokio::select! {
            biased;
            done = work => done,
            _ = stop.aborted() => stopped(),
        },
    }
}

string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SkillHooksUnfit {
        Characters = "characters",
        Count = "count",
    }
}

#[derive(Default)]
struct SkillDraws {
    hooks: usize,
    characters: usize,
    texts: std::collections::HashMap<String, Option<SkillHooksUnfit>>,
    unfit_texts: usize,
}

struct SkillSession {
    id: String,
    draws: std::collections::HashMap<String, SkillDraws>,
}

static SKILL_SESSION: parking_lot::Mutex<Option<SkillSession>> = parking_lot::const_mutex(None);

fn enter_skill_session<'a>(slot: &'a mut Option<SkillSession>, session_id: &str) -> &'a mut SkillSession {
    if slot.as_ref().is_some_and(|session| session.id != session_id) {
        drop_skill_layer();
    }
    if slot.as_ref().map_or(true, |session| session.id != session_id) {
        *slot = Some(SkillSession { id: session_id.to_string(), draws: Default::default() });
    }
    slot.as_mut().expect("skill session was just set")
}

fn drop_skill_layer() {
    let mut slot = SESSION_HOOKS.write();
    let Some(current) = slot.as_deref() else { return };
    if let Some(hooks) = without_skill_hooks(current) {
        *slot = (!hooks.is_empty()).then(|| std::sync::Arc::new(hooks));
    }
}

fn without_skill_hooks(hooks: &Hooks) -> Option<Hooks> {
    if !crate::plugin_hooks::EVENTS.iter().any(|event| hooks.groups(event).iter().any(|group| group.hooks.iter().any(|hook| hook.skill.is_some()))) {
        return None;
    }
    let mut hooks = hooks.clone();
    for event in crate::plugin_hooks::EVENTS {
        if let Some(list) = hooks.groups_mut(event) {
            for group in list.iter_mut() {
                group.hooks.retain(|hook| hook.skill.is_none());
            }
            list.retain(|group| !group.hooks.is_empty());
        }
    }
    Some(hooks)
}

pub fn clear_skill_hooks() {
    *SKILL_SESSION.lock() = None;
    drop_skill_layer();
}

pub fn skill_hooks_fit(session_id: &str, source_key: &str, name: &str, hooks: &Value) -> Option<SkillHooksUnfit> {
    let mut slot = SKILL_SESSION.lock();
    let session = enter_skill_session(&mut slot, session_id);
    session.draws.entry(source_key.to_string()).or_default().judge(name, hooks)
}

impl SkillDraws {
    fn judge(&mut self, name: &str, hooks: &Value) -> Option<SkillHooksUnfit> {
        let text = json!([name, hooks.to_string()]).to_string();
        if let Some(known) = self.texts.get(&text) {
            return *known;
        }
        let (mut asked_hooks, mut asked_characters) = (0usize, 0usize);
        for group in hooks.as_object().into_iter().flat_map(|events| events.values()).filter_map(Value::as_array).flatten() {
            let weight = group.get("hooks").and_then(Value::as_array).map_or(0, Vec::len).max(1);
            asked_hooks += weight;
            asked_characters += group.get("matcher").and_then(Value::as_str).map_or(0, |matcher| matcher.encode_utf16().count()) * weight;
        }
        let unfit = if self.characters + asked_characters > SKILL_MATCHER_CHARACTERS_BOUND {
            Some(SkillHooksUnfit::Characters)
        } else if self.hooks + asked_hooks > SKILL_HOOKS_BOUND {
            Some(SkillHooksUnfit::Count)
        } else {
            None
        };
        if unfit.is_some() {
            if self.unfit_texts == SKILL_UNFIT_TEXTS {
                return unfit;
            }
            self.unfit_texts += 1;
        }
        self.texts.insert(text, unfit);
        let Some(reason) = unfit else {
            self.hooks += asked_hooks;
            self.characters += asked_characters;
            return None;
        };
        crate::skills::debug_log_at("WARN", &format!(
            "Skill '{name}' registers none of its hooks and grants no tools ({}): the skills of one source hold at most {SKILL_HOOKS_BOUND} hooks and {SKILL_MATCHER_CHARACTERS_BOUND} characters of matchers in a session, and a cloud session tests some matchers only",
            reason.as_str()
        ));
        Some(reason)
    }
}

pub fn register_skill_hooks(session_id: &str, name: &str, skill_root: Option<&Path>, hooks: &Value) -> usize {
    enter_skill_session(&mut SKILL_SESSION.lock(), session_id);
    let mut count = 0;
    for (event, matcher, hook) in skill_entries(name, skill_root, hooks) {
        let mut slot = SESSION_HOOKS.write();
        let mut layer = slot.as_deref().cloned().unwrap_or_default();
        add_entry(&mut layer, event, &matcher, hook);
        *slot = Some(std::sync::Arc::new(layer));
        drop(slot);
        crate::skills::debug_log_line(&format!("Added session hook for event {event} in session {session_id}"));
        count += 1;
    }
    if count > 0 {
        crate::skills::debug_log_line(&format!("Registered {count} hooks from skill '{name}'"));
    }
    count
}

fn skill_entries(name: &str, skill_root: Option<&Path>, hooks: &Value) -> Vec<(&'static str, String, crate::config::HookCommand)> {
    let mut entries = Vec::new();
    for event in crate::plugin_hooks::EVENTS {
        let Some(groups) = hooks.get(event).and_then(Value::as_array) else { continue };
        for group in groups {
            let matcher = group.get("matcher").and_then(Value::as_str).unwrap_or_default();
            for entry in group.get("hooks").and_then(Value::as_array).into_iter().flatten() {
                let Ok(mut hook) = serde_json::from_value::<crate::config::HookCommand>(entry.clone()) else { continue };
                hook.skill = Some(name.to_string());
                hook.skill_root = skill_root.map(Path::to_path_buf);
                entries.push((event, matcher.to_string(), hook));
            }
        }
    }
    entries
}

fn group_root(group: &HookMatcher) -> Option<&Path> {
    group.hooks.first().and_then(|hook| hook.skill_root.as_deref())
}

fn add_entry(hooks: &mut Hooks, event: &str, matcher: &str, hook: crate::config::HookCommand) {
    let Some(list) = hooks.groups_mut(event) else { return };
    let group = list.iter_mut().find(|group| {
        group.matcher.as_deref().unwrap_or_default() == matcher
            && group_root(group) == hook.skill_root.as_deref()
            && group.hooks.iter().all(|known| known.kind != "callback")
    });
    match group {
        Some(group) => match group.hooks.iter().position(|known| same_hook(known, &hook)) {
            Some(at) => group.hooks[at] = hook,
            None => group.hooks.push(hook),
        },
        None => list.push(HookMatcher { matcher: Some(matcher.to_string()), hooks: vec![hook] }),
    }
}

fn remove_entry(hooks: &mut Hooks, event: &str, hook: &crate::config::HookCommand) {
    let Some(list) = hooks.groups_mut(event) else { return };
    for group in list.iter_mut().filter(|group| group_root(group) == hook.skill_root.as_deref()) {
        group.hooks.retain(|known| !same_hook(known, hook));
    }
    list.retain(|group| !group.hooks.is_empty());
}

fn remove_skill_hook(event: HookEvent, hook: &crate::config::HookCommand) {
    crate::skills::debug_log_line(&format!(
        "Removing one-shot hook for event {} in skill '{}'",
        event.as_str(),
        hook.skill.as_deref().unwrap_or_default()
    ));
    let session = SKILL_SESSION.lock().as_ref().map(|session| session.id.clone()).unwrap_or_default();
    {
        let mut slot = SESSION_HOOKS.write();
        if let Some(current) = slot.as_deref() {
            let mut hooks = current.clone();
            remove_entry(&mut hooks, event.as_str(), hook);
            *slot = (!hooks.is_empty()).then(|| std::sync::Arc::new(hooks));
        }
    }
    crate::skills::debug_log_line(&format!("Removed session hook for event {} in session {session}", event.as_str()));
}

fn same_hook(left: &crate::config::HookCommand, right: &crate::config::HookCommand) -> bool {
    if left.kind != right.kind {
        return false;
    }
    let same_if = left.if_condition.as_deref().unwrap_or_default() == right.if_condition.as_deref().unwrap_or_default();
    match left.kind.as_str() {
        "command" => {
            left.command == right.command
                && left.args == right.args
                && left.shell.as_deref().unwrap_or("bash") == right.shell.as_deref().unwrap_or("bash")
                && same_if
        }
        "prompt" | "agent" => left.prompt == right.prompt && same_if,
        "http" => left.url == right.url && same_if,
        "mcp_tool" => {
            let input = |hook: &crate::config::HookCommand| hook.input.clone().unwrap_or_else(|| json!({}));
            left.server == right.server
                && left.tool == right.tool
                && input(left) == input(right)
                && (left.on_failure.as_deref() == Some("block")) == (right.on_failure.as_deref() == Some("block"))
                && same_if
        }
        _ => false,
    }
}

pub fn replace_sdk_host_hooks(layer: Hooks) {
    let mut slot = SESSION_HOOKS.write();
    let mut hooks = slot.as_deref().cloned().unwrap_or_default();
    hooks.drop_callbacks();
    hooks.extend(layer);
    *slot = (!hooks.is_empty()).then(|| std::sync::Arc::new(hooks));
}

pub(crate) fn skill_roots_under(prefix: &Path) -> std::collections::HashSet<PathBuf> {
    SESSION_HOOKS.read().as_deref().map(|layer| roots_under(layer, prefix)).unwrap_or_default()
}

fn roots_under(layer: &Hooks, prefix: &Path) -> std::collections::HashSet<PathBuf> {
    let lead = format!("{}{}", prefix.to_string_lossy(), std::path::MAIN_SEPARATOR);
    let mut roots = std::collections::HashSet::new();
    for event in crate::plugin_hooks::EVENTS {
        for hook in layer.groups(event).iter().flat_map(|group| group.hooks.iter()) {
            if let Some(root) = hook.skill_root.as_ref().filter(|root| root.to_string_lossy().starts_with(&lead)) {
                roots.insert(root.clone());
            }
        }
    }
    roots
}

pub(crate) fn remove_skill_roots(roots: &std::collections::HashSet<PathBuf>) -> usize {
    if roots.is_empty() {
        return 0;
    }
    let mut slot = SESSION_HOOKS.write();
    let Some(current) = slot.as_deref() else { return 0 };
    let mut hooks = current.clone();
    let removed = drop_roots(&mut hooks, roots);
    if removed > 0 {
        *slot = (!hooks.is_empty()).then(|| std::sync::Arc::new(hooks));
    }
    removed
}

fn drop_roots(hooks: &mut Hooks, roots: &std::collections::HashSet<PathBuf>) -> usize {
    let mut removed = 0;
    for event in crate::plugin_hooks::EVENTS {
        let Some(list) = hooks.groups_mut(event) else { continue };
        list.retain(|group| match group_root(group) {
            Some(root) if roots.contains(root) => {
                removed += group.hooks.len();
                false
            }
            _ => true,
        });
    }
    removed
}

static SETTINGS_LAYER: parking_lot::RwLock<Option<std::sync::Arc<parking_lot::RwLock<std::sync::Arc<Hooks>>>>> = parking_lot::const_rwlock(None);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventHooks {
    pub any: bool,
    pub non_host: bool,
}

pub fn event_hooks(event: &str) -> EventHooks {
    let mut found = EventHooks::default();
    let mut read = |hooks: &Hooks| {
        for hook in hooks.groups(event).iter().flat_map(|group| group.hooks.iter()) {
            found.any = true;
            found.non_host |= hook.kind != "callback";
        }
    };
    if let Some(settings) = SETTINGS_LAYER.read().as_ref() {
        read(&settings.read());
    }
    if let Some(layer) = MAIN_AGENT_HOOKS.read().as_deref() {
        read(layer);
    }
    if let Some(layer) = SESSION_HOOKS.read().as_deref() {
        read(layer);
    }
    found
}

pub fn event_groups(event: &str) -> Vec<crate::config::HookMatcher> {
    let mut out = Vec::new();
    if let Some(settings) = SETTINGS_LAYER.read().as_ref() {
        out.extend(settings.read().groups(event).iter().cloned());
    }
    if let Some(layer) = MAIN_AGENT_HOOKS.read().as_deref() {
        out.extend(layer.groups(event).iter().cloned());
    }
    if let Some(layer) = SESSION_HOOKS.read().as_deref() {
        out.extend(layer.groups(event).iter().cloned());
    }
    out
}
impl HookRunner {
    pub fn serve_session(&self) {
        *SETTINGS_LAYER.write() = Some(self.hooks.clone());
    }
}

/// The events whose command hooks decide later calls: a PreToolUse hook can
/// block, allow or rewrite a call, a PermissionRequest hook can answer for
/// the person.
const GUARD_HOOK_EVENTS: [&str; 2] = ["PreToolUse", "PermissionRequest"];

/// Programs whose first operand is the script they run.
const SCRIPT_RUNNERS: [&str; 20] = [
    "bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python3", "node", "deno", "bun", "ruby", "perl", "php",
    "pwsh", "powershell", "tsx", "ts-node", "uv", "osascript",
];

/// Whether `path` (absolute, or relative to `cwd`) is a script that one of
/// the session's PreToolUse or PermissionRequest command hooks runs. A write
/// to such a file changes what checks later calls, so auto mode reviews it.
pub(crate) fn runs_guard_script(cwd: &Path, path: &Path) -> bool {
    let target = crate::config::normalize_lexically(&cwd.join(path));
    let real = crate::platform::canonicalize(&target).ok();
    GUARD_HOOK_EVENTS
        .iter()
        .flat_map(|event| event_groups(event))
        .flat_map(|group| group.hooks)
        .filter(|hook| matches!(hook.kind.as_str(), "" | "command"))
        .flat_map(|hook| hook_scripts(&hook, cwd))
        .any(|script| script == target || real.as_ref().is_some_and(|real| crate::platform::canonicalize(&script).ok().as_ref() == Some(real)))
}

/// The files a command hook runs: a program named by a path, or the script
/// operand of an interpreter, in each command of its line.
fn hook_scripts(hook: &crate::config::HookCommand, cwd: &Path) -> Vec<PathBuf> {
    let project = crate::platform::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let root = hook.plugin_root.as_ref().or(hook.skill_root.as_ref());
    let expand = |word: &str| -> String {
        let mut out = word.to_string();
        for (name, value) in [
            ("CLAUDE_PROJECT_DIR", Some(project.as_path())),
            ("CLAUDE_PLUGIN_ROOT", root.map(PathBuf::as_path)),
            ("CLAUDE_PLUGIN_DATA", hook.plugin_data.as_deref()),
        ] {
            if let Some(value) = value {
                let value = value.to_string_lossy();
                out = out.replace(&format!("${{{name}}}"), &value).replace(&format!("${name}"), &value);
            }
        }
        match (out.strip_prefix("~/"), crate::platform::home_dir()) {
            (Some(rest), Some(home)) => home.join(rest).to_string_lossy().into_owned(),
            _ => out,
        }
    };
    let commands: Vec<Vec<String>> = match &hook.args {
        Some(args) => vec![std::iter::once(hook.command.clone()).chain(args.iter().cloned()).collect()],
        None => hook
            .command
            .split(['\n', ';', '|', '&'])
            .map(|part| shlex::split(part).unwrap_or_else(|| part.split_whitespace().map(str::to_string).collect()))
            .collect(),
    };
    let mut scripts = Vec::new();
    for words in commands {
        let mut words = words.iter().map(|word| expand(word)).peekable();
        while let Some(word) = words.peek() {
            let assignment = word.split_once('=').is_some_and(|(name, _)| !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
            if assignment || matches!(word.as_str(), "exec" | "env" | "command" | "nohup" | "time") {
                words.next();
            } else if word == "timeout" {
                words.next();
                words.next();
            } else {
                break;
            }
        }
        let Some(program) = words.next() else { continue };
        if program.contains(['/', '\\']) {
            scripts.push(program.clone());
        }
        let name = Path::new(&program).file_name().and_then(|name| name.to_str()).unwrap_or_default().to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        if !SCRIPT_RUNNERS.contains(&name) {
            continue;
        }
        while let Some(word) = words.next() {
            match word.as_str() {
                "-c" | "-e" | "-m" | "--eval" | "-Command" | "-command" | "-EncodedCommand" => break,
                "-File" | "-file" | "-f" => {
                    scripts.extend(words.next());
                    break;
                }
                "run" if matches!(name, "deno" | "bun" | "uv") => continue,
                flag if flag.starts_with('-') => continue,
                script => {
                    scripts.push(script.to_string());
                    break;
                }
            }
        }
    }
    scripts.into_iter().map(|script| crate::config::normalize_lexically(&cwd.join(script))).collect()
}

struct Merged {
    settings: std::sync::Arc<Hooks>,
    main_agent: Option<std::sync::Arc<Hooks>>,
    session: Option<std::sync::Arc<Hooks>>,
    hooks: std::sync::Arc<Hooks>,
}

pub struct HookRunner {
    hooks: std::sync::Arc<parking_lot::RwLock<std::sync::Arc<Hooks>>>,
    scope: Option<std::sync::Arc<Hooks>>,
    managed_only: bool,
    merged: parking_lot::Mutex<Option<Merged>>,
    pub cwd: std::sync::Mutex<PathBuf>,
    origin: PathBuf,
    pub enabled: bool,
    trust_folder: Option<PathBuf>,
    trust_seen: std::sync::atomic::AtomicBool,
    streams_hook_events: bool,
    active_statuses: std::sync::Arc<parking_lot::Mutex<Vec<ActiveHookStatus>>>,
    once_ran: std::sync::Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
    approval_notice_sent: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl HookRunner {
    pub fn new(hooks: Hooks, cwd: PathBuf, enabled: bool) -> Self {
        Self {
            hooks: std::sync::Arc::new(parking_lot::RwLock::new(std::sync::Arc::new(hooks))),
            scope: None,
            managed_only: false,
            merged: parking_lot::Mutex::new(None),
            origin: cwd.clone(),
            cwd: std::sync::Mutex::new(cwd),
            enabled,
            trust_folder: None,
            trust_seen: std::sync::atomic::AtomicBool::new(false),
            streams_hook_events: false,
            active_statuses: Default::default(),
            once_ran: Default::default(),
            approval_notice_sent: Default::default(),
        }
    }

    pub fn scoped(&self, scope: Hooks) -> std::sync::Arc<HookRunner> {
        std::sync::Arc::new(Self {
            hooks: self.hooks.clone(),
            managed_only: self.managed_only,
            scope: Some(std::sync::Arc::new(scope)),
            merged: parking_lot::Mutex::new(None),
            cwd: std::sync::Mutex::new(self.cwd()),
            origin: self.origin.clone(),
            enabled: self.enabled,
            trust_folder: self.trust_folder.clone(),
            trust_seen: std::sync::atomic::AtomicBool::new(self.trust_seen.load(std::sync::atomic::Ordering::Relaxed)),
            streams_hook_events: self.streams_hook_events,
            active_statuses: self.active_statuses.clone(),
            once_ran: self.once_ran.clone(),
            approval_notice_sent: self.approval_notice_sent.clone(),
        })
    }

    pub(crate) fn managed_only(&self) -> anyhow::Result<HookRunner> {
        if crate::managed_settings::policy_unreadable() {
            anyhow::bail!("managed hook settings are unreadable");
        }
        let policy = crate::managed_settings::resolve();
        let mut hooks = policy.as_ref()
            .filter(|policy| policy.get("disableAllHooks") != Some(&Value::Bool(true)))
            .and_then(|policy| policy.get("hooks"))
            .and_then(|value| serde_json::from_value::<Hooks>(value.clone()).ok())
            .unwrap_or_default();
        let declared = hooks.clone();
        hooks.mark_managed(&declared);
        Ok(Self {
            hooks: std::sync::Arc::new(parking_lot::RwLock::new(std::sync::Arc::new(hooks))),
            scope: None,
            managed_only: true,
            merged: parking_lot::Mutex::new(None),
            cwd: std::sync::Mutex::new(self.cwd()),
            origin: self.origin.clone(),
            enabled: self.enabled,
            trust_folder: self.trust_folder.clone(),
            trust_seen: std::sync::atomic::AtomicBool::new(self.trust_seen.load(std::sync::atomic::Ordering::Relaxed)),
            streams_hook_events: false,
            active_statuses: self.active_statuses.clone(),
            once_ran: self.once_ran.clone(),
            approval_notice_sent: self.approval_notice_sent.clone(),
        })
    }

    pub(crate) fn approval_notice(&self, run: &HookRun) -> Option<&'static str> {
        (run.ignored_approval && !self.approval_notice_sent.swap(true, std::sync::atomic::Ordering::Relaxed))
            .then_some(crate::permissions::hook_approvals::NOTICE)
    }

    pub fn gated_by_trust(mut self, interactive: bool, folder: &Path) -> Self {
        self.trust_folder = interactive.then(|| folder.to_path_buf());
        self
    }

    pub fn streaming_hook_events(mut self, on: bool) -> Self {
        self.streams_hook_events = on;
        self
    }

    pub fn stream_progress(&self, records: &[HookRecord], session_id: &str) {
        if self.streams_hook_events {
            for record in records.iter().filter(|record| record.kind == HookRecordKind::Progress) {
                let _ = crate::output::emit(&record.stream_event(session_id));
            }
        }
    }

    fn trusted(&self) -> bool {
        use std::sync::atomic::Ordering;
        let Some(folder) = &self.trust_folder else {
            return true;
        };
        if self.trust_seen.load(Ordering::Relaxed) {
            return true;
        }
        let sandboxed = crate::env_registry::env_bool("CLAUDE_CODE_SANDBOXED");
        let trusted = sandboxed || crate::config::project_trusted(folder);
        if trusted {
            self.trust_seen.store(true, Ordering::Relaxed);
        }
        trusted
    }

    pub fn workspace_trusted(&self) -> bool {
        self.trusted()
    }

    pub fn hooks_restricted(&self) -> bool {
        self.hooks.read().agent_gate == crate::config::AgentHookGate::None
    }

    fn may_run(&self, event: HookEvent, query: Option<&str>) -> bool {
        if !self.enabled {
            return false;
        }
        let name = || query.map_or_else(|| event.as_str().to_string(), |query| format!("{}:{query}", event.as_str()));
        if crate::spare::SPARE.not_a_session() {
            crate::skills::debug_log_line(&format!(
                "Skipping {} hook execution - this pre-started process is not a session yet (not claimed, mid-claim, or its claim failed)",
                name()
            ));
            return false;
        }
        if self.trusted() {
            return true;
        }
        crate::skills::debug_log_line(&format!("Skipping {} hook execution - workspace trust not accepted", name()));
        false
    }

    fn snapshot(&self) -> std::sync::Arc<Hooks> {
        let settings = self.hooks.read().clone();
        if self.managed_only {
            return settings;
        }
        let main_agent = MAIN_AGENT_HOOKS.read().clone().filter(|_| settings.agent_gate.admits_main_thread());
        let scope = self.scope.as_ref().filter(|_| settings.agent_gate.admits_subagents());
        let session = SESSION_HOOKS.read().clone();
        if main_agent.is_none() && scope.is_none() && session.is_none() {
            return settings;
        }
        let same = |left: &Option<std::sync::Arc<Hooks>>, right: &Option<std::sync::Arc<Hooks>>| match (left, right) {
            (Some(left), Some(right)) => std::sync::Arc::ptr_eq(left, right),
            (None, None) => true,
            _ => false,
        };
        let mut cache = self.merged.lock();
        if let Some(merged) = cache.as_ref().filter(|merged| {
            std::sync::Arc::ptr_eq(&merged.settings, &settings) && same(&merged.main_agent, &main_agent) && same(&merged.session, &session)
        }) {
            return merged.hooks.clone();
        }
        let mut hooks = (*settings).clone();
        if let Some(layer) = &main_agent {
            hooks.extend_before_plugins((**layer).clone());
        }
        if let Some(layer) = scope {
            hooks.extend((**layer).clone());
        }
        if let Some(layer) = &session {
            hooks.extend((**layer).clone());
        }
        let hooks = std::sync::Arc::new(hooks);
        *cache = Some(Merged { settings, main_agent, session, hooks: hooks.clone() });
        hooks
    }

    fn ran_once(&self, event: HookEvent, hook: &crate::config::HookCommand) {
        if hook.skill.is_some() {
            remove_skill_hook(event, hook);
        } else {
            self.once_ran.lock().insert(once_key(event, hook));
        }
    }

    fn from_session(hook: &crate::config::HookCommand) -> bool {
        hook.kind == "prompt" && hook.plugin_root.is_none() && session_stop_prompts().iter().any(|prompt| *prompt == hook.prompt)
    }

    pub fn session_end_bound(&self) -> Duration {
        session_end_bound(&self.snapshot())
    }

    pub fn replace_hooks(&self, hooks: Hooks) {
        *self.hooks.write() = std::sync::Arc::new(hooks);
    }

    pub fn cwd(&self) -> PathBuf {
        self.cwd.lock().unwrap().clone()
    }

    pub fn set_cwd(&self, cwd: PathBuf) {
        *self.cwd.lock().unwrap() = cwd;
    }

    fn spill_dir(&self, session: &str) -> Option<PathBuf> {
        (!session.is_empty() && !self.origin.as_os_str().is_empty())
            .then(|| crate::config::project_dir(&self.origin).join(session).join("tool-results"))
    }

    pub fn has(&self, event: HookEvent) -> bool {
        !event.matchers(&self.snapshot()).is_empty() && self.may_run(event, None)
    }

    pub fn watch_config(&self) -> (bool, Vec<String>) {
        if !self.enabled {
            return (false, Vec::new());
        }
        let hooks = self.snapshot();
        let own = |group: &&crate::config::HookMatcher| group.hooks.iter().any(|hook| hook.plugin_id.is_none());
        let file: Vec<&crate::config::HookMatcher> = HookEvent::FileChanged.matchers(&hooks).iter().filter(own).collect();
        let any = !file.is_empty() || HookEvent::CwdChanged.matchers(&hooks).iter().any(|group| own(&group));
        (any, file.iter().filter_map(|group| group.matcher.clone()).filter(|matcher| !matcher.is_empty()).collect())
    }

    pub fn eligible_commands(&self, event: HookEvent, query: Option<&str>) -> std::vec::IntoIter<crate::config::HookCommand> {
        if !self.may_run(event, query) {
            return Vec::new().into_iter();
        }
        matching(&self.snapshot(), event, query, None, &self.once_ran.lock()).cloned().collect::<Vec<_>>().into_iter()
    }

    pub fn status_message(&self, event: HookEvent) -> Option<std::sync::Arc<str>> {
        self.active_statuses.lock().iter()
            .find(|status| status.event == event)
            .map(|status| status.message.clone())
    }

    pub async fn run_worktree(
        &self,
        event: HookEvent,
        name: &str,
        session_id: &str,
        transcript_path: &str,
    ) -> Result<String, String> {
        let cwd = self.cwd();
        let hooks = self.snapshot();
        let hook_name = event.as_str();
        let once_ran = self.once_ran.lock().clone();
        for hook in matching(&hooks, event, None, None, &once_ran) {
            let mut payload = json!({
                "session_id": session_id,
                "transcript_path": transcript_path,
                "cwd": cwd,
                "scratchpad_dir": crate::scratchpad::field_for(session_id),
                "prompt_id": uuid::Uuid::new_v4().to_string(),
                "hook_event_name": event.as_str(),
                "name": name,
            });
            if event == HookEvent::WorktreeRemove {
                let object = payload.as_object_mut().unwrap();
                object.shift_remove("name");
                object.insert("worktree_path".into(), json!(name));
            }
            if let Some(object) = payload.as_object_mut().filter(|object| object["scratchpad_dir"].is_null()) {
                object.shift_remove("scratchpad_dir");
            }
            let timeout = own_timeout(hook).unwrap_or(Duration::from_secs(60));
            if hook.kind == "callback" || hook.kind == "http" {
                let reply = if hook.kind == "callback" {
                    crate::sdk_control::host::run_callback(hook, &payload, timeout).await
                } else {
                    crate::hook_kinds::post(hook, &payload.to_string(), timeout).await
                };
                if reply.aborted {
                    return Err(format!("{} hook timed out", event.as_str()));
                }
                if !reply.ok {
                    return Err(reply.error.unwrap_or_default());
                }
                if event == HookEvent::WorktreeRemove {
                    continue;
                }
                let answer: Value = serde_json::from_str(&reply.body).unwrap_or(Value::Null);
                if let Some(path) = answer.pointer("/hookSpecificOutput").filter(|output| output.get("hookEventName").and_then(Value::as_str) == Some("WorktreeCreate")).and_then(|output| output.get("worktreePath")).and_then(Value::as_str).filter(|path| !path.is_empty()) {
                    return Ok(path.to_string());
                }
                continue;
            }
            if hook.kind != "command" {
                continue;
            }
            let mut child = hook_child(hook, event, &cwd, &self.origin, session_id, None)
                .map_err(|error| format!("{} hook failed to start: {error}", event.as_str()))?;
            let hook_id = uuid::Uuid::new_v4().to_string();
            let mut spawned = HookChild::spawn(&mut child)
                .map_err(|error| format!("{} hook failed to start: {error}", event.as_str()))?;
            let log = ProgressLog::default();
            let mut report = progress_reporter(log.clone(), &hook_id, hook_name, event);
            let (stdout, stderr, _, end, _) = run_to_end(&mut spawned, format!("{payload}\n").as_bytes(), timeout, &mut report).await;
            self.stream_progress(&std::mem::take(&mut *log.lock()), session_id);
            match end {
                HookEnd::Exited(0) => {
                    if hook.once == Some(true) {
                        self.ran_once(event, hook);
                    }
                }
                HookEnd::Exited(_) => return Err(stderr.trim().to_string()),
                HookEnd::TimedOut(_) => return Err(format!("{} hook timed out", event.as_str())),
                HookEnd::NotRun(error) | HookEnd::SpawnFailed(error) => return Err(error),
                HookEnd::Answer(_) => unreachable!("a command hook never answers"),
            }
            let path = stdout.lines().last().unwrap_or("").trim().to_string();
            if event == HookEvent::WorktreeRemove {
                continue;
            }
            if !path.is_empty() {
                return Ok(path);
            }
        }
        if event == HookEvent::WorktreeRemove { Ok(String::new()) } else { Err(String::new()) }
    }

    fn note_session_start(&self, event: HookEvent, payload: &Value) {
        if event != HookEvent::SessionStart || LATE_START_PLUGINS.try_with(|_| ()).is_ok() || !matches!(event.query(payload), Some("startup" | "resume" | "fork")) {
            return;
        }
        let offered = start_plugins(&self.snapshot());
        let mut ledger = start_ledger();
        ledger.payload = Some(payload.clone());
        ledger.covered.extend(offered);
    }

    pub(crate) async fn catch_up_session_start(&self) -> Vec<HookAttachment> {
        let owed = {
            let mut ledger = start_ledger();
            let owed = owed_start_plugins(&ledger, start_plugins(&self.snapshot()));
            if let Some((_, plugins)) = &owed {
                ledger.covered.extend(plugins.iter().cloned());
            }
            owed
        };
        let Some((payload, plugins)) = owed else { return Vec::new() };
        let mut records = Vec::new();
        let outcome = LATE_START_PLUGINS.scope(plugins, self.run_streamed(HookEvent::SessionStart, None, &payload, &mut |record| records.push(record))).await;
        if outcome.initial_user_message.is_some() {
            crate::skills::debug_log_at("WARN", "Ignoring initialUserMessage from a SessionStart hook: its plugin loaded after the session started");
        }
        if outcome.reload_skills {
            crate::listing_watch::invalidate();
        }
        crate::skills::debug_log_line(&format!("plugin late SessionStart hooks: {} ran", records.len()));
        outcome.attachments
    }

    pub async fn run_streamed(
        &self,
        event: HookEvent,
        tool: Option<&str>,
        payload: &Value,
        sink: &mut (dyn FnMut(HookRecord) + Send),
    ) -> HookOutcome {
        let mut outcome = HookOutcome::default();
        self.note_session_start(event, payload);
        if event.matchers(&self.snapshot()).is_empty() || !self.may_run(event, tool.or(event.query(payload))) {
            return outcome;
        }
        let hooks = self.snapshot();
        let query = event.query(payload);
        let tool_input = payload.get("tool_input");
        let once_ran = self.once_ran.lock().clone();
        let mut set = tokio::task::JoinSet::new();
        let mut hook_index = 0usize;
        let mut refused = Vec::new();
        let progress_log = ProgressLog::default();
        let mut once_marks: std::collections::HashMap<String, crate::config::HookCommand> = std::collections::HashMap::new();
        let by_type = hooks_named_by_type().then(|| type_names(matching_groups(&hooks, event, query, tool_input).flat_map(|group| group.hooks.iter())));
        for matcher in matching_groups(&hooks, event, query, tool_input) {
            for hook in &matcher.hooks {
                if !selected(hook, event, query, tool_input, &once_ran) {
                    continue;
                }
                let type_name = by_type.as_ref().and_then(|names| names.get(&(hook.kind.clone(), crate::hook_kinds::identity(hook)))).cloned();
                if hook.kind == "http" {
                    let url = if type_name.is_some() { String::new() } else { format!("{} ", hook.url) };
                    crate::skills::debug_log_line(&format!(
                        "Skipping HTTP hook {url}\u{2014} HTTP hooks are not supported for {}",
                        event.as_str()
                    ));
                    continue;
                }
                let hook_id = uuid::Uuid::new_v4().to_string();
                let hook_name = match (event, tool) {
                    (HookEvent::SessionStart, _) => format!("{}:{}", event.as_str(), query.unwrap_or("startup")),
                    (_, Some(tool)) => format!("{}:{tool}", event.as_str()),
                    _ => event.as_str().to_string(),
                };
                // No conversation is open yet: a prompt or agent hook cannot
                // run here, and reports no start of its own.
                if matches!(hook.kind.as_str(), "prompt" | "agent") {
                    let reason = format!(
                        "{}-type hooks are not supported for {} events (no conversation context is available). Use a command-type hook instead.",
                        hook.kind, event.as_str()
                    );
                    let label = crate::hook_kinds::label(hook);
                    let exit = HookExit { host: false, command: label.clone(), label, stdout: String::new(), stderr: String::new(), end: HookEnd::NotRun(reason), duration_ms: 0, plugin_id: hook.plugin_id.clone(), marks: ExitMarks::default() };
                    refused.push((hook_id, hook_name, exit, String::new()));
                    continue;
                }
                sink(HookRecord {
                    hook_id: hook_id.clone(),
                    hook_name: hook_name.clone(),
                    event: event.as_str().to_string(),
                    kind: HookRecordKind::Started,
                    output: String::new(),
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: Some(0),
                    outcome: String::new(),
                });
                if hook.once == Some(true) {
                    once_marks.insert(hook_id.clone(), hook.clone());
                }
                if matches!(hook.kind.as_str(), "mcp_tool" | "callback") {
                    let hook = hook.clone();
                    let input = payload.clone();
                    let timeout = hook_timeout(&hook, event);
                    set.spawn(async move {
                        let started = std::time::Instant::now();
                        let label = crate::hook_kinds::label(&hook);
                        let reply = crate::hook_kinds::call_tool(&hook, event, input, timeout).await;
                        let (stdout, stderr, end) = if reply.aborted {
                            (String::new(), String::new(), HookEnd::TimedOut(timeout))
                        } else if let Some(error) = reply.error.clone().filter(|_| !reply.ok) {
                            (reply.body.clone(), error, HookEnd::Exited(1))
                        } else {
                            (reply.body.clone(), String::new(), HookEnd::Exited(0))
                        };
                        let combined = format!("{stdout}{stderr}");
                        let host = hook.kind == "callback" && hook.plugin_root.is_none();
                        let exit = HookExit { host, command: label.clone(), label, stdout, stderr, end, duration_ms: started.elapsed().as_millis(), plugin_id: hook.plugin_id.clone(), marks: ExitMarks::default() };
                        (hook_id, hook_name, exit, combined)
                    });
                    continue;
                }
                let cwd = self.cwd();
                let payload = payload.clone();
                let hook = hook.clone();
                let project = self.origin.clone();
                let label = record_label(&hook, type_name.as_ref());
                let command = type_name.clone().unwrap_or_else(|| hook.command.clone());
                let type_named = type_name.is_some();
                let misuse = plugin_var_misuse(&hook);
                // A SessionStart or Setup hook appends exports to its own env
                // file, which the session sources ahead of every Bash command.
                let env_file = env_file_for(event, &std::env::var("CLAUDE_SESSION_ID").unwrap_or_default(), hook_index);
                hook_index += 1;
                let timeout = hook_timeout(&hook, event);
                if let Some(reason) = misuse {
                    let exit = HookExit { host: false, command, label, stdout: String::new(), stderr: String::new(), end: HookEnd::NotRun(reason), duration_ms: 0, plugin_id: hook.plugin_id.clone(), marks: ExitMarks { type_named, ..ExitMarks::default() } };
                    refused.push((hook_id, hook_name, exit, String::new()));
                    continue;
                }
                let log = progress_log.clone();
                set.spawn(async move {
                    let started = std::time::Instant::now();
                    let exit = |stdout: String, stderr: String, end: HookEnd, stdio_incomplete: bool| HookExit { host: false,
                        command: command.clone(),
                        label: label.clone(),
                        stdout,
                        stderr,
                        end,
                        duration_ms: started.elapsed().as_millis(),
                        plugin_id: hook.plugin_id.clone(),
                        marks: ExitMarks { stdio_incomplete, type_named, ..ExitMarks::default() },
                    };
                    let mut child = match hook_child(&hook, event, &cwd, &project, payload["session_id"].as_str().unwrap_or_default(), None) {
                        Ok(child) => child,
                        Err(error) => return (hook_id, hook_name, exit(String::new(), String::new(), HookEnd::SpawnFailed(error), false), String::new()),
                    };
                    if let Some(root) = hook.plugin_root.as_ref().or(hook.skill_root.as_ref()) {
                        child.env("CLAUDE_PLUGIN_ROOT", root);
                    }
                    if let Some(data) = &hook.plugin_data {
                        let _ = std::fs::create_dir_all(data);
                        child.env("CLAUDE_PLUGIN_DATA", data);
                    }
                    if let Some(file) = &env_file {
                        child.env("CLAUDE_ENV_FILE", file);
                    }
                    let mut spawned = match HookChild::spawn(&mut child) {
                        Ok(spawned) => spawned,
                        Err(error) => return (hook_id, hook_name, exit(String::new(), String::new(), spawn_failed(&error), false), String::new()),
                    };
                    let mut report = progress_reporter(log, &hook_id, &hook_name, event);
                    let (stdout, stderr, combined, end, incomplete) = run_to_end(&mut spawned, format!("{payload}\n").as_bytes(), timeout, &mut report).await;
                    (hook_id, hook_name, exit(stdout, stderr, end, incomplete), combined)
                });
            }
        }
        let tool_use_id = uuid::Uuid::new_v4().to_string();
        let spill_name = format!("{tool_use_id}-{}", event.as_str());
        let spill = self.spill_dir(payload["session_id"].as_str().unwrap_or_default());
        let mut contexts = Vec::new();
        let mut context_texts = Vec::new();
        let mut refused = refused.into_iter();
        loop {
            let (hook_id, hook_name, exit, combined) = match refused.next() {
                Some(item) => item,
                None => match set.join_next().await {
                    Some(Ok(item)) => item,
                    Some(Err(_)) => continue,
                    None => break,
                },
            };
            if let Some(hook) = once_marks.remove(&hook_id).filter(|_| exit_succeeded(&exit.end)) {
                self.ran_once(event, &hook);
            }
            for progress in std::mem::take(&mut *progress_log.lock()) {
                sink(progress);
            }
            let record = |kind: &str, tool_use_id: &str| {
                let mut map = serde_json::Map::new();
                map.insert("type".into(), json!(kind));
                map.insert("hookName".into(), json!(hook_name));
                map.insert("toolUseID".into(), json!(tool_use_id));
                map.insert("hookEvent".into(), json!(event.as_str()));
                map
            };
            let code = match &exit.end {
                HookEnd::Exited(code) => *code,
                // Only `run_event` launches the other types' executors.
                HookEnd::Answer(_) => continue,
                HookEnd::TimedOut(timeout) => {
                    outcome.messages.push(format!("{} hook timed out after {}ms", event.as_str(), timeout.as_millis()));
                    outcome.attachments.push(cancelled_record(event, &hook_name, &tool_use_id, &exit, *timeout));
                    sink(HookRecord {
                        hook_id,
                        hook_name,
                        event: event.as_str().to_string(),
                        kind: HookRecordKind::Response,
                        output: combined,
                        stdout: exit.stdout,
                        stderr: exit.stderr,
                        exit_code: Some(1),
                        outcome: "cancelled".to_string(),
                    });
                    continue;
                }
                HookEnd::NotRun(failure) => {
                    let error = format!("Failed to run: {failure}");
                    sink(HookRecord {
                        hook_id,
                        hook_name: hook_name.clone(),
                        event: event.as_str().to_string(),
                        kind: HookRecordKind::Response,
                        output: error.clone(),
                        stdout: String::new(),
                        stderr: error.clone(),
                        exit_code: Some(1),
                        outcome: "error".to_string(),
                    });
                    outcome.messages.push(format!("{} hook exited 1: {error}", event.as_str()));
                    if first_failure(event, &exit.command) {
                        let mut map = record("hook_non_blocking_error", &tool_use_id);
                        map.insert("stderr".into(), json!(error));
                        map.insert("stdout".into(), json!(""));
                        map.insert("exitCode".into(), json!(1));
                        map.insert("command".into(), json!(exit.label));
                        map.insert("durationMs".into(), json!(exit.duration_ms));
                        outcome.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
                    }
                    continue;
                }
                HookEnd::SpawnFailed(error) => {
                    sink(HookRecord {
                        hook_id,
                        hook_name: hook_name.clone(),
                        event: event.as_str().to_string(),
                        kind: HookRecordKind::Response,
                        output: error.clone(),
                        stdout: String::new(),
                        stderr: error.clone(),
                        exit_code: Some(1),
                        outcome: "error".to_string(),
                    });
                    outcome.messages.push(format!("{} hook exited 1: {error}", event.as_str()));
                    if first_failure(event, &exit.command) {
                        let mut map = record("hook_non_blocking_error", &tool_use_id);
                        map.insert("stderr".into(), json!(format!("Failed with non-blocking status code: {error}")));
                        map.insert("stdout".into(), json!(""));
                        map.insert("exitCode".into(), json!(1));
                        map.insert("command".into(), json!(exit.label));
                        map.insert("durationMs".into(), json!(exit.duration_ms));
                        outcome.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
                    }
                    continue;
                }
            };
            let (stdout, stderr, code) = (exit.stdout.clone(), exit.stderr.clone(), i64::from(code));
            let ok = code == 0;
            let missing_script = code == 2 && exit_two_means_missing_script(event, exit.plugin_id.as_deref(), &stdout, &stderr, exit.marks.stdio_incomplete);
            let withheld = missing_script && exit.marks.type_named;
            sink(HookRecord {
                hook_id: hook_id.clone(),
                hook_name: hook_name.clone(),
                event: event.as_str().to_string(),
                kind: HookRecordKind::Response,
                output: if withheld { String::new() } else { combined },
                stdout: stdout.clone(),
                stderr: if withheld { String::new() } else { stderr.clone() },
                exit_code: Some(code),
                outcome: if ok { "success" } else { "error" }.to_string(),
            });
            let json_answer = Some(stdout.trim())
                .filter(|text| text.starts_with('{'))
                .and_then(|text| serde_json::from_str::<Value>(text).ok())
                .filter(Value::is_object);
            let json_block = json_answer
                .as_ref()
                .filter(|answer| answer.get("decision").and_then(Value::as_str) == Some("block"))
                .map(|answer| answer.get("reason").and_then(Value::as_str).filter(|reason| !reason.is_empty()).unwrap_or("Blocked by hook").to_string());
            let exit_block = (code == 2 && !missing_script).then(|| {
                format!("[{}]: {}", exit.command, if exit.stderr.is_empty() { "No stderr output" } else { exit.stderr.as_str() })
            });
            if missing_script {
                let mut map = record("hook_non_blocking_error", &tool_use_id);
                map.insert("stderr".into(), json!(missing_script_note(&exit.command, &exit.stderr, exit.plugin_id.as_deref(), exit.marks.type_named)));
                map.insert("stdout".into(), json!(exit.stdout));
                map.insert("exitCode".into(), json!(2));
                map.insert("command".into(), json!(exit.label));
                map.insert("durationMs".into(), json!(exit.duration_ms));
                outcome.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
            }
            if let Some(text) = json_block.clone().or(exit_block) {
                let mut map = record("hook_non_blocking_error", &uuid::Uuid::new_v4().to_string());
                map.insert("stderr".into(), json!(text));
                map.insert("stdout".into(), json!(""));
                map.insert("exitCode".into(), json!(2));
                map.insert("command".into(), json!(exit.label));
                outcome.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
            }
            let success = |content: &str| {
                let mut map = record("hook_success", &tool_use_id);
                map.insert("content".into(), json!(content));
                map.insert("stdout".into(), json!(exit.stdout));
                map.insert("stderr".into(), json!(exit.stderr));
                map.insert("exitCode".into(), json!(code));
                map.insert("command".into(), json!(exit.label));
                map.insert("durationMs".into(), json!(exit.duration_ms));
                Value::Object(map)
            };
            // What the hook's stdout and context read as once saved, for the
            // session-start block below.
            let mut shown_stdout: Option<String> = None;
            let mut said_context: Option<String> = None;
            match &json_answer {
                Some(answer) => {
                    if json_block.is_none() {
                        outcome.attachments.push(HookAttachment { attachment: success(""), rendered: None });
                    }
                    if let Some(message) = answer.get("systemMessage").and_then(Value::as_str) {
                        let message = spill_output(spill.as_deref(), message, &spill_name, "systemMessage");
                        let mut map = serde_json::Map::new();
                        map.insert("type".into(), json!("hook_system_message"));
                        map.insert("content".into(), json!(message));
                        map.insert("hookName".into(), json!(hook_name));
                        map.insert("toolUseID".into(), json!(tool_use_id));
                        map.insert("hookEvent".into(), json!(event.as_str()));
                        outcome.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
                    }
                    if let Some(context) = answer.pointer("/hookSpecificOutput/additionalContext").and_then(Value::as_str).filter(|text| !text.is_empty()) {
                        let context = spill_output(spill.as_deref(), context, &spill_name, "additionalContext");
                        said_context = Some(context.clone());
                        context_texts.push(context);
                    }
                    if let Some(specific) = answer.get("hookSpecificOutput").filter(|specific| {
                        event == HookEvent::SessionStart && specific.get("hookEventName").and_then(Value::as_str) == Some("SessionStart")
                    }) {
                        if let Some(paths) = specific.get("watchPaths").and_then(Value::as_array) {
                            outcome.watch_paths.extend(paths.iter().filter_map(Value::as_str).map(str::to_string));
                        }
                        if let Some(message) = specific.get("initialUserMessage").and_then(Value::as_str).filter(|text| !text.is_empty()) {
                            outcome.initial_user_message = Some(spill_output(spill.as_deref(), message, &spill_name, "initialUserMessage"));
                        }
                        if let Some(title) = specific.get("sessionTitle").and_then(Value::as_str).filter(|text| !text.is_empty()) {
                            outcome.session_title = Some(title.to_string());
                        }
                        outcome.reload_skills |= specific.get("reloadSkills").is_some_and(crate::tool_rewrite::truthy);
                    }
                    crate::hook_fields::terminal_sequence(answer, event.as_str(), &hook_name);
                }
                None if code == 0 => {
                    let content = stdout.trim();
                    if !content.is_empty() {
                        let content = spill_output(spill.as_deref(), content, &hook_id, "stdout");
                        outcome.attachments.push(HookAttachment {
                            attachment: success(&content),
                            rendered: Some(format!("{hook_name} hook success: {content}")),
                        });
                        shown_stdout = Some(content);
                    }
                }
                None if code == 2 => {}
                None => {
                    let trimmed = exit.stderr.trim();
                    let mut map = record("hook_non_blocking_error", &tool_use_id);
                    map.insert(
                        "stderr".into(),
                        json!(format!("Failed with non-blocking status code: {}", if trimmed.is_empty() { "No stderr output" } else { trimmed })),
                    );
                    map.insert("stdout".into(), json!(exit.stdout));
                    map.insert("exitCode".into(), json!(code));
                    map.insert("command".into(), json!(exit.label));
                    map.insert("durationMs".into(), json!(exit.duration_ms));
                    outcome.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
                }
            }
            let stdout = stdout.trim().to_string();
            let stderr = stderr.trim().to_string();
            if missing_script {
                outcome.messages.push(missing_script_note(&exit.command, &exit.stderr, exit.plugin_id.as_deref(), exit.marks.type_named));
            } else if !ok {
                outcome.messages.push(format!(
                    "{} hook exited {code}: {stderr}",
                    event.as_str()
                ));
            }
            let parsed = serde_json::from_str::<Value>(&stdout).ok().filter(Value::is_object);
            if let Some(value) = &parsed {
                let decision = value.get("decision").and_then(|v| v.as_str()).unwrap_or("");
                if decision == "block" || decision == "deny" {
                    outcome.blocked = true;
                    outcome.reason = value
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .or_else(|| Some(stderr.clone()));
                }
                if let Some(ctx) = value
                    .pointer("/hookSpecificOutput/additionalContext")
                    .and_then(|v| v.as_str())
                {
                    let ctx = said_context.take().unwrap_or_else(|| ctx.to_string());
                    if !ctx.is_empty() {
                        contexts.push(format!("{} hook additional context: {ctx}", event.as_str()));
                    }
                    outcome.context = Some(ctx);
                }
            } else if ok && !stdout.is_empty() {
                outcome.notes.push(format!("{hook_name} hook success: {}", shown_stdout.as_deref().unwrap_or(&stdout)));
            }
            if code == 2 && !missing_script {
                outcome.blocked = true;
                if outcome.reason.is_none() {
                    outcome.reason = Some(if stderr.is_empty() {
                        "Blocked by hook".to_string()
                    } else {
                        stderr.clone()
                    });
                }
            }
            if !stdout.is_empty() && code == 0 {
                outcome.messages.push(stdout);
            }
        }
        if !context_texts.is_empty() {
            let rendered = format!("{} hook additional context: {}", event.as_str(), context_texts.join("\n"));
            outcome.attachments.push(HookAttachment {
                attachment: json!({
                    "type": "hook_additional_context",
                    "content": context_texts,
                    "hookName": event.as_str(),
                    "toolUseID": event.as_str(),
                    "hookEvent": event.as_str(),
                }),
                rendered: Some(rendered),
            });
        }
        outcome.notes.append(&mut contexts);
        count_plugin_uses(matching(&hooks, event, query, tool_input, &once_ran));
        outcome
    }

    pub async fn run(&self, event: HookEvent, tool: Option<&str>, input: &Value) -> HookOutcome {
        let payload = json!({
            "session_id": session_id(),
            "cwd": self.cwd(),
            "hook_event_name": event.as_str(),
            "tool_name": tool,
            "tool_input": input,
        });
        self.run_payload(event, tool, &payload).await
    }

    pub async fn run_payload(&self, event: HookEvent, tool: Option<&str>, payload: &Value) -> HookOutcome {
        let mut outcome = HookOutcome::default();
        if event.matchers(&self.snapshot()).is_empty() || !self.may_run(event, tool.or(event.query(payload))) {
            return outcome;
        }
        let hooks = self.snapshot();
        let query = event.query(payload);
        let tool_input = payload.get("tool_input");
        let once_ran = self.once_ran.lock().clone();
        for matcher in matching_groups(&hooks, event, query, tool_input) {
            for hook in &matcher.hooks {
                if hook.kind != "command" || !selected(hook, event, query, tool_input, &once_ran) {
                    continue;
                }
                let cwd = self.cwd();
                let effort = effort_of(payload);
                let timeout = own_timeout(hook).unwrap_or(Duration::from_secs(60));
                let spawned = hook_child(hook, event, &cwd, &self.origin, payload["session_id"].as_str().unwrap_or_default(), effort.as_deref())
                    .and_then(|mut child| HookChild::spawn(&mut child).map_err(|error| error.to_string()));
                let mut spawned = match spawned {
                    Ok(c) => c,
                    Err(e) => {
                        outcome.messages.push(format!(
                            "{} hook failed to start: {e}",
                            event.as_str()
                        ));
                        continue;
                    }
                };
                let result = tokio::time::timeout(timeout, async {
                    if let Some(mut stdin) = spawned.child.stdin.take() {
                        use tokio::io::AsyncWriteExt;
                        let _ = stdin.write_all(format!("{payload}\n").as_bytes()).await;
                    }
                    spawned.output().await
                }).await;
                match result {
                    Ok(Ok(output)) => {
                        let raw_stdout = String::from_utf8_lossy(&output.stdout);
                        let stdout = raw_stdout.trim().to_string();
                        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                        let code = output.status.code().unwrap_or(-1);
                        if code == 0 && hook.once == Some(true) {
                            self.ran_once(event, hook);
                        }
                        let missing_script = code == 2 && exit_two_means_missing_script(event, hook.plugin_id.as_deref(), &stdout, &stderr, false);
                        let blocked_before = outcome.blocked;
                        outcome.blocked = false;
                        let parsed = serde_json::from_str::<Value>(&stdout).ok();
                        if let Some(value) = &parsed {
                            let decision = value
                                .get("decision")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if decision == "block" || decision == "deny" {
                                outcome.blocked = true;
                                outcome.reason = value
                                    .get("reason")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                                    .or_else(|| Some(stderr.clone()));
                            }
                            if let Some(ctx) = value
                                .pointer("/hookSpecificOutput/additionalContext")
                                .and_then(|v| v.as_str())
                            {
                                outcome.context = Some(ctx.to_string());
                            }
                        }
                        if missing_script {
                            outcome.messages.push(missing_script_note(&hook.command, &stderr, hook.plugin_id.as_deref(), false));
                        } else if code == 2 {
                            outcome.blocked = true;
                            if outcome.reason.is_none() {
                                outcome.reason = Some(if stderr.is_empty() {
                                    "Blocked by hook".to_string()
                                } else {
                                    stderr.clone()
                                });
                            }
                        } else if code != 0 && !stderr.is_empty() {
                            outcome.messages.push(format!(
                                "{} hook exited {code}: {stderr}",
                                event.as_str()
                            ));
                        }
                        if !stdout.is_empty() && code == 0 {
                            outcome.messages.push(stdout);
                        }
                        outcome.blocked |= blocked_before;
                    }
                    Ok(Err(e)) => {
                        outcome
                            .messages
                            .push(format!("{} hook error: {e}", event.as_str()))
                    }
                    Err(_) => {
                        outcome.messages.push(format!(
                            "{} hook timed out after {}s",
                            event.as_str(),
                            timeout.as_secs()
                        ))
                    }
                }
            }
        }
        count_plugin_uses(matching(&hooks, event, query, tool_input, &once_ran));
        outcome
    }

    pub async fn run_event(&self, event: HookEvent, tool: Option<&str>, tool_use_id: &str, payload: &Value) -> HookRun {
        self.run_event_in(event, tool, tool_use_id, payload, None).await
    }

    pub(crate) async fn run_event_in(
        &self,
        event: HookEvent,
        tool: Option<&str>,
        tool_use_id: &str,
        payload: &Value,
        turn: Option<&crate::hook_kinds::HookTurn<'_>>,
    ) -> HookRun {
        self.run_event_until(event, tool, tool_use_id, payload, turn, |_| false).await
    }

    pub(crate) async fn run_event_until(
        &self,
        event: HookEvent,
        tool: Option<&str>,
        tool_use_id: &str,
        payload: &Value,
        turn: Option<&crate::hook_kinds::HookTurn<'_>>,
        settled: impl Fn(&HookRun) -> bool,
    ) -> HookRun {
        if event != HookEvent::PreToolUse && crate::mods::declared() {
            let name = format!("classic.{}", event.as_str());
            let settled = &settled;
            let raised = crate::mods::raise(&name, payload.clone(), |input| async move {
                let run = self.run_event_core(event, tool, tool_use_id, &input, turn, settled).await;
                (classic_result(event, &run), run)
            }).await;
            if let Some(run) = raised.and_then(|raised| classic_settled(event, tool, tool_use_id, &name, raised)) {
                return run;
            }
        }
        self.run_event_core(event, tool, tool_use_id, payload, turn, &settled).await
    }

    async fn run_event_core(
        &self,
        event: HookEvent,
        tool: Option<&str>,
        tool_use_id: &str,
        payload: &Value,
        turn: Option<&crate::hook_kinds::HookTurn<'_>>,
        settled: &impl Fn(&HookRun) -> bool,
    ) -> HookRun {
        let mut run = HookRun::default();
        run.asked_in_auto_mode = matches!(event, HookEvent::PermissionRequest | HookEvent::PreToolUse)
            && asked_in_auto_mode(payload, || {
                turn.and_then(|turn| turn.rt.policy.lock().ok().map(|policy| policy.classifier_judges())).unwrap_or(false)
            });
        if event.matchers(&self.snapshot()).is_empty() || !self.may_run(event, tool.or(event.query(payload))) {
            return run;
        }
        let hooks = self.snapshot();
        let query = if matches!(event, HookEvent::PreModelSwitch | HookEvent::PostModelSwitch) { tool } else { event.query(payload) };
        let once_ran = self.once_ran.lock().clone();
        let tool_input = payload.get("tool_input");
        let commands: Vec<(&crate::config::HookCommand, bool)> = matching_groups(&hooks, event, query, tool_input)
            .flat_map(|group| group.hooks.iter())
            .filter_map(|hook| selection(hook, event, query, tool_input, &once_ran).map(|deny_only| (hook, deny_only)))
            .collect();
        // Every hook starts at once, so the SessionEnd run's bound caps each.
        let bound = match event {
            HookEvent::SessionEnd => Some(session_end_bound(&hooks)),
            _ => None,
        };
        let stop = turn.filter(|_| event == HookEvent::PostToolUse).map(crate::hook_kinds::HookAbort::post_tool);
        let stop = stop.as_deref();
        if commands.is_empty() {
            return run;
        }
        let _heartbeat = hook_heartbeat(event, tool_use_id, &commands, turn);
        if event == HookEvent::Stop && commands.iter().any(|(hook, _)| hook.kind != "prompt") {
            if let Some(turn) = turn {
                if let Ok(mut guard) = turn.rt.session.lock() {
                    if let Some(session) = guard.as_mut() {
                        session.flush_queue();
                    }
                }
            }
        }
        let hook_name = match tool {
            Some(tool) => format!("{}:{tool}", event.as_str()),
            None => event.as_str().to_string(),
        };
        let cwd = self.cwd();
        let body = format!("{payload}\n");
        // What a prompt, agent or HTTP hook is given: the input as JSON.
        let input_json = payload.to_string();
        let session = payload["session_id"].as_str().map(str::to_string).unwrap_or_else(session_id);
        run.spill = self.spill_dir(&session);
        let effort = effort_of(payload);
        let outside_turn = matches!(
            event,
            HookEvent::SessionEnd | HookEvent::Notification | HookEvent::ConfigChange | HookEvent::WorktreeCreate
                | HookEvent::WorktreeRemove | HookEvent::StopFailure | HookEvent::PreCompact | HookEvent::PostCompact
                | HookEvent::Elicitation | HookEvent::ElicitationResult | HookEvent::InstructionsLoaded
                | HookEvent::CwdChanged | HookEvent::FileChanged | HookEvent::DirectoryAdded
        );
        let model_slots = tokio::sync::Semaphore::new(MODEL_HOOKS_PER_EVENT);
        let mut set: futures_util::stream::FuturesUnordered<futures_util::future::BoxFuture<'_, (String, HookExit, String)>> =
            futures_util::stream::FuturesUnordered::new();
        let progress_log = ProgressLog::default();
        // The `once` hooks of this run, by hook id: one that succeeds is
        // left out of the session's later runs.
        let mut once_marks: std::collections::HashMap<String, crate::config::HookCommand> = std::collections::HashMap::new();
        let mut sources: std::collections::HashMap<String, (String, Option<String>)> = std::collections::HashMap::new();
        let by_type = hooks_named_by_type().then(|| type_names(matching_groups(&hooks, event, query, tool_input).flat_map(|group| group.hooks.iter())));
        for (hook_index, (hook, deny_only)) in commands.into_iter().enumerate() {
            let timeout = bound.map_or(hook_timeout(hook, event), |bound| hook_timeout(hook, event).min(bound));
            let hook_id = uuid::Uuid::new_v4().to_string();
            sources.insert(hook_id.clone(), hook_source(hook));
            let status = hook.status_message.as_deref().filter(|message| !message.trim().is_empty()).map(|message| {
                self.active_statuses.lock().push(ActiveHookStatus {
                    id: hook_id.clone(), event, message: std::sync::Arc::from(message),
                });
                HookStatusGuard { id: hook_id.clone(), statuses: self.active_statuses.clone() }
            });
            if hook.once == Some(true) && !deny_only {
                once_marks.insert(hook_id.clone(), hook.clone());
            }
            let type_name = by_type.as_ref().and_then(|names| names.get(&(hook.kind.clone(), crate::hook_kinds::identity(hook)))).cloned();
            let fail_closed = (hook.on_failure.as_deref() == Some("block")).then_some(hook.kind.as_str()).and_then(|kind| match kind {
                "command" if hook.run_async != Some(true) && hook.async_rewake != Some(true) => Some("command"),
                "http" => Some("http"),
                _ => None,
            });
            let external_hook = hook.from_agent || hook.skill.is_some() || hook.plugin_root.is_some() || hook.plugin_id.is_some();
            let marks = ExitMarks { managed: hook.managed, deny_only, external_hook, type_named: type_name.is_some(), fail_closed, ..ExitMarks::default() };
            if hook.kind != "command" {
                let label = record_label(hook, type_name.as_ref());
                let judged = matches!(hook.kind.as_str(), "prompt" | "agent");
                run.infos.push(HookInfo {
                    command: label.clone(),
                    prompt_text: (hook.kind == "prompt").then(|| hook.prompt.clone()),
                    duration_ms: None,
                });
                // A prompt or agent hook reports no lifecycle of its own;
                // outside a conversation every hook keeps one, so a
                // SessionEnd run can name the hook that failed.
                if !judged || outside_turn {
                    run.records.push(HookRecord::started(&hook_id, &hook_name, event));
                }
                let in_hook_agent = turn.and_then(|turn| turn.agent_id).is_some_and(|id| id.starts_with(crate::hook_kinds::HOOK_AGENT_PREFIX));
                if judged && !outside_turn && in_hook_agent {
                    run.attachments.push(HookAttachment {
                        attachment: json!({
                            "type": "hook_cancelled",
                            "hookName": hook_name,
                            "toolUseID": tool_use_id,
                            "hookEvent": event.as_str(),
                        }),
                        rendered: None,
                    });
                    continue;
                }
                let refused = |reason: String| -> futures_util::future::BoxFuture<'static, (String, HookExit, String)> {
                    let exit = HookExit { host: false, command: label.clone(), label: label.clone(), stdout: String::new(), stderr: String::new(), end: HookEnd::NotRun(reason), duration_ms: 0, plugin_id: hook.plugin_id.clone(), marks };
                    Box::pin(std::future::ready((hook_id.clone(), exit, String::new())))
                };
                let future: futures_util::future::BoxFuture<'_, (String, HookExit, String)> = match (hook.kind.as_str(), turn) {
                    ("prompt", _) if outside_turn => refused("Prompt stop hooks are not yet supported outside REPL".into()),
                    ("agent", _) if outside_turn => refused("Agent stop hooks are not yet supported outside REPL".into()),
                    ("agent", _) if event == HookEvent::PermissionRequest => refused(
                        "agent-type hooks are not supported for PermissionRequest events (an agent hook answers ok or not ok, and cannot return the allow / deny decision a permission request needs). Use a command- or http-type hook instead.".into(),
                    ),
                    (kind @ ("prompt" | "agent"), None) => refused(format!(
                        "{kind}-type hooks are not supported for {} events (no conversation context is available). Use a command-type hook instead.",
                        event.as_str()
                    )),
                    (kind @ ("prompt" | "agent"), Some(turn)) => {
                        let input = input_json.clone();
                        let from_session = Self::from_session(hook);
                        let label = label.clone();
                        let hook_id = hook_id.clone();
                        let prompt = hook.prompt.clone();
                        let continue_on_block = hook.continue_on_block == Some(true);
                        let agent = kind == "agent";
                        let own = own_timeout(hook);
                        let model_slots = &model_slots;
                        Box::pin(async move {
                            let _status = status;
                            let _seat = model_slots.acquire().await.ok();
                            let limit = own.unwrap_or(if agent { crate::hook_kinds::AGENT_TIMEOUT } else { crate::hook_kinds::PROMPT_TIMEOUT });
                            let (started, judgement) = seated_model_hook(event_timeout(event), own.unwrap_or(event_timeout(event)), async {
                                let started = std::time::Instant::now();
                                let judgement = until_aborted(stop, async {
                                    if agent {
                                        crate::hook_kinds::judge_agent(turn, hook, event, &input, limit).await
                                    } else {
                                        crate::hook_kinds::judge_prompt(turn, hook, event, &input, limit).await
                                    }
                                }, || crate::hook_kinds::Judgement::Cancelled { timed_out: false })
                                .await;
                                (started, judgement)
                            })
                            .await;
                            let exit = HookExit { host: false,
                                command: label.clone(),
                                label,
                                stdout: String::new(),
                                stderr: String::new(),
                                end: HookEnd::Answer(Answer::Judged { judgement, prompt, agent, continue_on_block, from_session }),
                                duration_ms: started.elapsed().as_millis(),
                                plugin_id: hook.plugin_id.clone(),
                                marks,
                            };
                            (hook_id, exit, String::new())
                        })
                    }
                    ("http", _) => {
                        let input = input_json.clone();
                        let hook_id = hook_id.clone();
                        let label = label.clone();
                        let url = type_name.clone().unwrap_or_else(|| hook.url.clone());
                        Box::pin(async move {
                            let _status = status;
                            let started = std::time::Instant::now();
                            let reply = until_aborted(stop, crate::hook_kinds::post(hook, &input, timeout), || crate::hook_kinds::Reply { aborted: true, ..Default::default() }).await;
                            let exit = HookExit { host: false,
                                command: label.clone(),
                                label,
                                stdout: String::new(),
                                stderr: String::new(),
                                end: HookEnd::Answer(Answer::Http { reply, url, timeout }),
                                duration_ms: started.elapsed().as_millis(),
                                plugin_id: hook.plugin_id.clone(),
                                marks,
                            };
                            (hook_id, exit, String::new())
                        })
                    }
                    _ => {
                        let payload = payload.clone();
                        let hook_id = hook_id.clone();
                        let label = label.clone();
                        let hook_owned = (*hook).clone();
                        Box::pin(async move {
                            let _status = status;
                            let started = std::time::Instant::now();
                            let reply = until_aborted(stop, crate::hook_kinds::call_tool(&hook_owned, event, payload, timeout), || crate::hook_kinds::Reply { aborted: true, ..Default::default() }).await;
                            let host = hook_owned.kind == "callback" && hook_owned.plugin_root.is_none();
                            let exit = HookExit { host,
                                command: label.clone(),
                                label,
                                stdout: String::new(),
                                stderr: String::new(),
                                end: HookEnd::Answer(Answer::Tool { reply, timeout }),
                                duration_ms: started.elapsed().as_millis(),
                                plugin_id: hook_owned.plugin_id.clone(),
                                marks,
                            };
                            (hook_id, exit, String::new())
                        })
                    }
                };
                set.push(future);
                continue;
            }
            let command = type_name.clone().unwrap_or_else(|| hook.command.clone());
            let label = record_label(hook, type_name.as_ref());
            let plugin_root = hook.plugin_root.clone().or_else(|| hook.skill_root.clone());
            let plugin_data = hook.plugin_data.clone();
            let plugin_id = hook.plugin_id.clone();
            let misuse = plugin_var_misuse(hook);
            if hook.args.is_some() && hook.command.chars().any(char::is_whitespace) && !hook.command.contains(['/', '\\']) {
                let named = if type_name.is_some() { String::new() } else { format!("\"{}\" ", hook.command) };
                crate::skills::debug_log_at("WARN", &format!(
                    "Hook command {named}has both \"args\" and whitespace in \"command\". Exec form treats \"command\" as a single executable name; move the rest into \"args\". Example: {{ \"command\": \"node\", \"args\": [\"script.js\"] }}."
                ));
            }
            let rewake = (hook.async_rewake == Some(true) && crate::async_hooks::rewake_backgrounds()).then(|| crate::async_hooks::Rewake {
                hook_name: hook_name.clone(),
                message: hook.rewake_message.clone(),
                summary: hook.rewake_summary.clone(),
            });
            let background = (hook.run_async == Some(true) || rewake.is_some()).then(|| (hook_name.clone(), tool.map(str::to_string)));
            let detached = (hook_name.clone(), tool.map(str::to_string));
            let cwd = cwd.clone();
            let body = body.clone();
            let session = session.clone();
            let effort = effort.clone();
            let env_file = env_file_for(event, &session, hook_index);
            run.records.push(HookRecord::started(&hook_id, &hook_name, event));
            run.infos.push(HookInfo { command: command.clone(), prompt_text: None, duration_ms: None });
            let mut report = progress_reporter(progress_log.clone(), &hook_id, &hook_name, event);
            set.push(Box::pin(async move {
                let _status = status;
                let started = std::time::Instant::now();
                let exit = |stdout: String, stderr: String, end: HookEnd, stdio_incomplete: bool| HookExit { host: false,
                    command: command.clone(),
                    label: label.clone(),
                    stdout,
                    stderr,
                    end,
                    duration_ms: started.elapsed().as_millis(),
                    plugin_id: plugin_id.clone(),
                    marks: ExitMarks { stdio_incomplete, ..marks },
                };
                if let Some(reason) = misuse {
                    return (hook_id, exit(String::new(), String::new(), HookEnd::NotRun(reason), false), String::new());
                }
                let mut child = match hook_child(hook, event, &cwd, &self.origin, &session, effort.as_deref()) {
                    Ok(child) => child,
                    Err(error) => return (hook_id, exit(String::new(), String::new(), HookEnd::SpawnFailed(error), false), String::new()),
                };
                if let Some(file) = &env_file {
                    child.env("CLAUDE_ENV_FILE", file);
                }
                if let Some(root) = &plugin_root {
                    child.env("CLAUDE_PLUGIN_ROOT", root);
                }
                if let Some(data) = &plugin_data {
                    let _ = std::fs::create_dir_all(data);
                    child.env("CLAUDE_PLUGIN_DATA", data);
                }
                #[cfg(windows)]
                let sync_bash = matches!(event, HookEvent::UserPromptSubmit | HookEvent::PreToolUse | HookEvent::PermissionRequest
                    | HookEvent::PostToolUse | HookEvent::PostToolUseFailure | HookEvent::PostToolBatch)
                    && hook.run_async != Some(true) && hook.async_rewake != Some(true)
                    && hook.args.is_none() && hook.shell.as_deref() != Some("powershell")
                    && crate::platform::shell::git_bash().is_some();
                #[cfg(windows)]
                if sync_bash {
                    windows_bash::prepare(&mut child, &hook.command, plugin_root.is_none() && plugin_data.is_none() && !self.managed_only);
                }
                #[cfg(unix)]
                let gate = if background.is_none()
                    && event == HookEvent::UserPromptSubmit
                    && hook.settings_origin == Some("userSettings")
                    && hook.args.is_some()
                    && !self.managed_only
                    && self.scope.is_none()
                    && !crate::env_registry::env_bool("CLAUDE_CODE_SANDBOXED")
                    && matches!(crate::config::growthbook_feature("tengu_adaptive_blum"), Some(Value::Bool(true)))
                {
                    python_gate::prepare(&mut child)
                } else {
                    None
                };
                let mut spawned = match HookChild::spawn(&mut child) {
                    Ok(spawned) => spawned,
                    Err(error) => return (hook_id, exit(String::new(), String::new(), spawn_failed(&error), false), String::new()),
                };
                #[cfg(unix)]
                let timeout = if let Some(gate) = gate {
                    match tokio::time::timeout(timeout, gate.release(&mut spawned)).await {
                        Ok(Ok(())) => timeout.saturating_sub(started.elapsed()),
                        Ok(Err(error)) => return (hook_id, exit(String::new(), String::new(), HookEnd::NotRun(error.to_string()), false), String::new()),
                        Err(_) => return (hook_id, exit(String::new(), String::new(), HookEnd::TimedOut(timeout), false), String::new()),
                    }
                } else {
                    timeout
                };
                let meta_of = |spawned: &HookChild, (name, tool_name): (String, Option<String>)| crate::async_hooks::Meta {
                    process_id: format!("async_hook_{}", spawned.child.id().unwrap_or(0)),
                    command: command.clone(),
                    plugin_id: plugin_id.clone(),
                    hook_name: name,
                    hook_event: event.as_str(),
                    tool_name,
                };
                if let Some(named) = background {
                    let meta = meta_of(&spawned, named);
                    let body = body.clone();
                    tokio::spawn(async move {
                        let mut quiet = |_: &str, _: &str, _: &str| {};
                        let (stdout, stderr, _, end, _) = run_to_end(&mut spawned, body.as_bytes(), timeout, &mut quiet).await;
                        finish_background(meta, rewake, stdout, stderr, end);
                    });
                    return (hook_id, exit(String::new(), String::new(), HookEnd::Exited(0), false), String::new());
                }
                let mut announced_async = false;
                let (stdout, stderr, combined, end, incomplete) =
                    run_to_end_detecting(&mut spawned, body.as_bytes(), timeout, &mut report, Some(&mut announced_async), stop).await;
                #[cfg(windows)]
                if sync_bash && matches!(end, HookEnd::Exited(_)) {
                    windows_bash::completed(&hook.command, announced_async);
                }
                if announced_async {
                    let meta = meta_of(&spawned, detached);
                    tokio::spawn(async move {
                        let mut quiet = |_: &str, _: &str, _: &str| {};
                        let (rest_out, rest_err, _, end) = finish_reading(&mut spawned, timeout, &mut quiet).await;
                        finish_background(meta, None, format!("{stdout}{rest_out}"), format!("{stderr}{rest_err}"), end);
                    });
                    return (hook_id, exit(String::new(), String::new(), HookEnd::Exited(0), false), String::new());
                }
                (hook_id, exit(stdout, stderr, end, incomplete), combined)
            }));
        }
        let mut strictest: Option<&'static str> = None;
        use futures_util::StreamExt;
        while let Some((hook_id, exit, combined)) = set.next().await {
            run.records.append(&mut progress_log.lock());
            let source = sources.remove(&hook_id);
            if let Some(hook) = once_marks.remove(&hook_id).filter(|_| exit_succeeded(&exit.end)) {
                self.ran_once(event, &hook);
            }
            // A prompt or agent hook in a turn leaves no `hook_response`.
            let judged_in_turn = matches!(exit.end, HookEnd::Answer(Answer::Judged { .. }));
            if !judged_in_turn {
                // `b` refuses an answer that names another event before
                // anything reads it: its `hook_response` is that refusal,
                // not the exit its command made.
                let record = match wrong_event_name(event, &exit) {
                    Some(error) => HookRecord::failed(hook_id, &hook_name, event, error),
                    None if missing_script(event, &exit) && exit.marks.type_named => {
                        HookRecord::response(hook_id, &hook_name, event, &exit.stdout, "", String::new(), &exit.end)
                    }
                    None => HookRecord::response(hook_id, &hook_name, event, &exit.stdout, &exit.stderr, combined, &exit.end),
                };
                if event == HookEvent::PreToolUse && record.outcome != "success"
                    && !matches!(exit.end, HookEnd::Exited(2)) && crate::bridge::activity::tells_runner()
                {
                    let reason = match &exit.end {
                        HookEnd::SpawnFailed(_) | HookEnd::Exited(126 | 127) => Some("could_not_start"),
                        HookEnd::TimedOut(_) => Some("timed_out"),
                        HookEnd::Answer(Answer::Http { reply, .. }) if reply.status.is_none() => Some("http_no_answer"),
                        HookEnd::Answer(Answer::Http { reply, .. }) if !reply.ok => Some("http_status"),
                        HookEnd::Exited(code) if *code != 0 && !exit.stdout.trim_start().starts_with('{') => Some("exit_status"),
                        HookEnd::Exited(_) if serde_json::from_str::<Value>(&exit.stdout).is_ok_and(|v| v.is_object()) && wrong_event_name(event, &exit).is_none() => None,
                        HookEnd::Exited(_) | HookEnd::Answer(_) => Some("bad_answer"),
                        _ => Some("other"),
                    };
                    if let Some(reason) = reason {
                        crate::bridge::activity::pre_tool_failure(exit.marks.managed, reason, exit.marks.fail_closed.is_some());
                    }
                }
                run.records.push(record);
            }
            if event == HookEvent::PostToolUse && run.prevent_continuation {
                continue;
            }
            let (attachments_before, blockings_before) = (run.attachments.len(), run.blockings.len());
            let contexts_before = run.contexts.len();
            run.results.push(HookResult::of(&exit));
            let (fail_closed, command) = (exit.marks.fail_closed, exit.command.clone());
            let ended_badly = match &exit.end {
                HookEnd::TimedOut(_) => Some("timed out"),
                HookEnd::NotRun(_) | HookEnd::SpawnFailed(_) => Some("failed"),
                _ => None,
            };
            let permission_before = (run.permission, run.permission_reason.clone());
            interpret_exit(&mut run, &mut strictest, event, &hook_name, tool_use_id, exit);
            if stop.is_some_and(|stop| stop.held_back_and_spent()) {
                if run.attachments[attachments_before..].iter().any(|item| item.attachment["type"] == "hook_cancelled") {
                    crate::skills::debug_log_at("ERROR", &format!(
                        "PostToolUse hook for {} stopped at the {} s limit for hooks on a turn that a new message or a permission check ended. The result was kept without this hook's answer.",
                        tool.unwrap_or_default(),
                        crate::hook_kinds::INTERRUPTED_POST_TOOL_GRACE.as_secs()
                    ));
                }
            }
            if (run.permission, run.permission_reason.as_ref()) != (permission_before.0, permission_before.1.as_ref()) {
                run.permission_source = source;
            }
            if let Some(kind) = fail_closed {
                fail_closed_block(&mut run, &mut strictest, event, &hook_name, tool_use_id, kind, &command, ended_badly, attachments_before, blockings_before);
            }
            note_summary(&mut run, attachments_before, blockings_before, contexts_before);
            if settled(&run) {
                break;
            }
        }
        count_plugin_uses(matching(&hooks, event, query, payload.get("tool_input"), &once_ran));
        run
    }

    pub(crate) async fn config_change_blocked(&self, source: &str, path: &Path, session: SessionFields) -> bool {
        let mut payload = serde_json::Map::new();
        payload.insert("session_id".into(), json!(session.session_id));
        payload.insert("transcript_path".into(), json!(session.transcript_path));
        payload.insert("cwd".into(), json!(self.cwd()));
        if let Some(dir) = crate::scratchpad::field_for(&session.session_id) {
            payload.insert("scratchpad_dir".into(), json!(dir));
        }
        if let Some(prompt_id) = session.prompt_id {
            payload.insert("prompt_id".into(), json!(prompt_id));
        }
        payload.insert("hook_event_name".into(), json!("ConfigChange"));
        payload.insert("source".into(), json!(source));
        payload.insert("file_path".into(), json!(path));
        let run = self.run_event(HookEvent::ConfigChange, Some(source), "", &Value::Object(payload)).await;
        self.stream_progress(&run.records, &session.session_id);
        source != "policy_settings" && run.blocking.is_some()
    }
}

fn classic_result(event: HookEvent, run: &HookRun) -> Value {
    let mut made = serde_json::Map::new();
    if let Some(block) = &run.blocking {
        made.insert("block".into(), json!(block));
    }
    if run.prevent_continuation {
        made.insert("preventContinuation".into(), json!(true));
    }
    if let Some(reason) = &run.stop_reason {
        made.insert("stopReason".into(), json!(reason));
    }
    if !run.contexts.is_empty() {
        made.insert("additionalContext".into(), json!(run.contexts));
    }
    if event == HookEvent::PreModelSwitch {
        if let Some(decision) = run.permission {
            made.insert("permissionDecision".into(), json!(decision));
            if let Some(reason) = &run.permission_reason {
                made.insert("permissionDecisionReason".into(), json!(reason));
            }
        }
    }
    if event == HookEvent::PermissionRequest {
        if let Some(mut decision) = run.permission_requests.first().cloned() {
            if decision.get("behavior").and_then(Value::as_str) != Some("allow") && decision.get("interrupt") != Some(&Value::Bool(true)) {
                if let Some(object) = decision.as_object_mut() {
                    object.remove("interrupt");
                }
            }
            made.insert("decision".into(), decision);
        }
    }
    if let Some(output) = &run.updated_tool_output {
        made.insert("updatedToolOutput".into(), output.clone());
    }
    if let Some(output) = &run.updated_mcp_tool_output {
        made.insert("updatedMCPToolOutput".into(), output.clone());
    }
    if let Some(title) = &run.session_title {
        made.insert("sessionTitle".into(), json!(title));
    }
    if run.suppress_original_prompt {
        made.insert("suppressOriginalPrompt".into(), json!(true));
    }
    if run.retry {
        made.insert("retry".into(), json!(true));
    }
    if let Some(content) = &run.display_content {
        made.insert("displayContent".into(), json!(content));
    }
    Value::Object(made)
}

fn classic_settled(event: HookEvent, tool: Option<&str>, tool_use_id: &str, name: &str, raised: crate::mods::Raised<HookRun>) -> Option<HookRun> {
    let crate::mods::Raised { made, mut runs } = raised;
    let last = runs.pop();
    let made = match made {
        Ok(made) => made,
        Err(error) => {
            crate::skills::debug_log_at("ERROR", &format!("{name} function-hook chain failed: {error}"));
            return last.map(|(_, run)| run);
        }
    };
    let (core, mut run) = last.unwrap_or_else(|| (json!({}), HookRun::default()));
    let empty = serde_json::Map::new();
    let (made, core) = (made.as_object().unwrap_or(&empty), core.as_object().unwrap_or(&empty));
    let changed: Vec<&str> = made.keys().chain(core.keys()).map(String::as_str)
        .filter(|key| made.get(*key) != core.get(*key))
        .fold(Vec::new(), |mut keys, key| {
            if !keys.contains(&key) {
                keys.push(key);
            }
            keys
        });
    if changed.is_empty() {
        return Some(run);
    }
    let hook_name = match tool {
        Some(tool) => format!("{}:{tool}", event.as_str()),
        None => event.as_str().to_string(),
    };
    let text = |key: &str| made.get(key).and_then(Value::as_str).map(str::to_string);
    let decision = made.get("decision").filter(|decision| decision.is_object());
    let permission = |run: &mut HookRun| {
        run.settings_approval = false;
        run.permission = match decision.and_then(|decision| decision.get("behavior")).and_then(Value::as_str) {
            Some("allow") => Some("allow"),
            Some(_) => Some("deny"),
            None => match made.get("permissionDecision").and_then(Value::as_str) {
                Some("allow") => Some("allow"),
                Some("ask") => Some("ask"),
                Some("deny") => Some("deny"),
                _ => None,
            },
        };
        run.permission_reason = text("permissionDecisionReason");
    };
    for key in changed {
        match key {
            "block" => {
                run.attachments.retain(|item| item.attachment["type"] != "hook_blocking_error");
                run.blockings.clear();
                run.blocking_at.clear();
                run.blocking = text("block");
                run.blocking_reason = text("block");
                if let Some(block) = &run.blocking {
                    run.blockings.push((block.clone(), format!("{name} hook")));
                    run.blocking_at.push(run.attachments.len());
                }
                if event != HookEvent::PreModelSwitch {
                    permission(&mut run);
                }
            }
            "additionalContext" => {
                run.attachments.retain(|item| item.attachment["type"] != "hook_additional_context");
                run.contexts = made.get("additionalContext").and_then(Value::as_array).into_iter().flatten()
                    .filter_map(Value::as_str).map(str::to_string).collect();
                if !run.contexts.is_empty() {
                    run.attachments.push(HookAttachment {
                        attachment: json!({
                            "type": "hook_additional_context",
                            "content": run.contexts,
                            "hookName": hook_name,
                            "toolUseID": tool_use_id,
                            "hookEvent": event.as_str(),
                        }),
                        rendered: Some(format!("{hook_name} hook additional context: {}", run.contexts.join("\n"))),
                    });
                }
            }
            "permissionDecision" | "permissionDecisionReason" => permission(&mut run),
            "decision" => {
                if event == HookEvent::PermissionRequest && run.asked_in_auto_mode
                    && decision.and_then(|decision| decision.get("behavior")).and_then(Value::as_str) == Some("allow")
                {
                    continue;
                }
                run.permission_requests = decision.cloned().into_iter().collect();
                permission(&mut run);
                run.updated_input = decision.filter(|decision| decision.get("behavior").and_then(Value::as_str) == Some("allow"))
                    .and_then(|decision| decision.get("updatedInput")).cloned();
            }
            "preventContinuation" => run.prevent_continuation = made.get(key) == Some(&Value::Bool(true)),
            "stopReason" => run.stop_reason = text(key),
            "updatedToolOutput" => run.updated_tool_output = made.get(key).cloned(),
            "updatedMCPToolOutput" => run.updated_mcp_tool_output = made.get(key).cloned(),
            "sessionTitle" => run.session_title = text(key),
            "suppressOriginalPrompt" => run.suppress_original_prompt = made.get(key) == Some(&Value::Bool(true)),
            "retry" => run.retry = made.get(key) == Some(&Value::Bool(true)),
            "displayContent" => run.display_content = text(key),
            _ => {}
        }
    }
    Some(run)
}

pub struct SessionFields {
    pub session_id: String,
    pub transcript_path: String,
    pub prompt_id: Option<String>,
}

const SETTINGS_POLL: Duration = Duration::from_millis(500);
const SETTINGS_STABLE: Duration = Duration::from_millis(1000);
const SETTINGS_DELETION_GRACE: Duration = Duration::from_millis(1700);
const SKILLS_POLL: Duration = Duration::from_secs(2);
const SKILLS_IDLE_POLL: Duration = Duration::from_secs(30);
const SKILLS_IDLE_CHECK: Duration = Duration::from_secs(10);
const SKILLS_IDLE_AFTER: Duration = Duration::from_secs(60);
const SKILLS_SETTLE: Duration = Duration::from_millis(1300);
const MDM_POLL: Duration = Duration::from_secs(30 * 60);

static SETTINGS_RING: std::sync::OnceLock<crate::fs_wake::Notifier> = std::sync::OnceLock::new();

pub(crate) fn wake_settings_watch() {
    if let Some(ring) = SETTINGS_RING.get() {
        ring.notify();
    }
}

fn settings_stamp(path: &Path) -> Option<(u64, std::time::SystemTime)> {
    let meta = std::fs::metadata(path).ok().filter(std::fs::Metadata::is_file)?;
    Some((meta.len(), meta.modified().ok()?))
}

#[derive(Clone, Copy)]
enum SettingsPending {
    Change(std::time::Instant),
    Deletion(std::time::Instant),
}

type ConfigGate = (std::sync::Arc<HookRunner>, std::sync::Arc<dyn Fn() -> SessionFields + Send + Sync>, tokio::runtime::Handle);
static CONFIG_CHANGE_GATE: std::sync::Mutex<Option<ConfigGate>> = std::sync::Mutex::new(None);

pub(crate) fn config_change_gate(source: &str, path: &Path) -> Option<bool> {
    let (runner, session, handle) = CONFIG_CHANGE_GATE.lock().ok()?.clone()?;
    std::thread::scope(|scope| scope.spawn(|| handle.block_on(runner.config_change_blocked(source, path, session()))).join().ok())
}

pub fn watch_settings<S, A>(runner: std::sync::Arc<HookRunner>, files: Vec<(&'static str, PathBuf)>, session: S, apply: A)
where
    S: Fn() -> SessionFields + Send + Sync + 'static,
    A: Fn() + Send + 'static,
{
    let session: std::sync::Arc<dyn Fn() -> SessionFields + Send + Sync> = std::sync::Arc::new(session);
    crate::plugin_watch::start(runner.clone(), session.clone(), crate::transcript::interactive());
    let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
    if let Ok(mut gate) = CONFIG_CHANGE_GATE.lock() {
        *gate = Some((runner.clone(), session.clone(), handle.clone()));
    }
    let apply = move || {
        apply();
        crate::tui::wake();
    };
    let spawned = std::thread::Builder::new().name("settings-watch".into()).spawn(move || {
        let _runtime = handle.enter();
        let mut waiter = crate::fs_wake::Waiter::new();
        let _ = SETTINGS_RING.set(waiter.notifier());
        let mut files = files;
        let mut seen: Vec<_> = files.iter().map(|(_, path)| settings_stamp(path)).collect();
        let mut pending: Vec<Option<SettingsPending>> = vec![None; files.len()];
        let mut skills: Option<(crate::listing_watch::Change, std::time::Instant)> = None;
        let started = std::time::Instant::now();
        let mut looked = started;
        let mut next_skills = started + SKILLS_POLL;
        let mut next_idle_check = started + SKILLS_IDLE_CHECK;
        let mut next_mdm = started + MDM_POLL;
        let mut skills_idle = false;
        // The first look comes after `SETTINGS_POLL`, once armed: a change
        // since the stamps above shows in it.
        let mut armed = false;
        loop {
            let settling = skills.is_some() || pending.iter().any(Option::is_some);
            let mut until = next_skills.min(next_idle_check).min(next_mdm);
            if settling || !armed {
                until = until.min(looked + SETTINGS_POLL);
            }
            waiter.wait_until(Some(until));
            let drop_in_dir = crate::managed_settings::drop_in_dir();
            armed = waiter.arm(files.iter().map(|(_, path)| path.as_path()).chain(std::iter::once(drop_in_dir.as_path())));
            let now = std::time::Instant::now();
            looked = now;
            // A managed drop-in written mid-session is watched from then on,
            // its appearance counting as a change (the drop-in directory's
            // `add`).
            for path in crate::managed_settings::drop_in_files() {
                if !files.iter().any(|(_, known)| *known == path) {
                    files.push(("policy_settings", path));
                    seen.push(None);
                    pending.push(None);
                }
            }
            for (index, (source, path)) in files.iter().enumerate() {
                let stamp = settings_stamp(path);
                if stamp != seen[index] {
                    let now = std::time::Instant::now();
                    pending[index] = Some(if stamp.is_some() { SettingsPending::Change(now) } else { SettingsPending::Deletion(now) });
                    seen[index] = stamp;
                }
                let deleted = match pending[index] {
                    Some(SettingsPending::Change(since)) if since.elapsed() >= SETTINGS_STABLE => false,
                    Some(SettingsPending::Deletion(since)) if since.elapsed() >= SETTINGS_DELETION_GRACE => true,
                    _ => continue,
                };
                pending[index] = None;
                let shown = path.display();
                if deleted {
                    crate::skills::debug_log_line(&format!("Detected deletion of {shown}"));
                } else if crate::config::own_settings_write(path) {
                    crate::skills::debug_log_line(&format!("Suppressed change to {shown} \u{2014} echo of our own write within the last 5000ms"));
                    continue;
                } else {
                    crate::skills::debug_log_line(&format!("Detected change to {shown}"));
                }
                if handle.block_on(runner.config_change_blocked(source, path, session())) {
                    let what = if deleted { "deletion of" } else { "change to" };
                    crate::skills::debug_log_line(&format!("ConfigChange hook blocked {what} {shown}"));
                    continue;
                }
                apply();
            }
            if now >= next_mdm {
                next_mdm = now + MDM_POLL;
                let changed = crate::managed_settings::refresh_plist();
                if changed {
                    crate::skills::debug_log_line("Detected MDM settings change via poll");
                    apply();
                }
            }
            // A policy helper's refresh or mid-session arming changed the
            // policy tier (`announceTierChange`).
            if crate::policy_helpers::take_tier_change() {
                apply();
            }
            if now >= next_idle_check {
                next_idle_check = now + SKILLS_IDLE_CHECK;
                let idle = crate::listing_watch::since_interaction() > SKILLS_IDLE_AFTER;
                if idle != skills_idle {
                    skills_idle = idle;
                    let (state, every) = if idle { ("idle", 30000) } else { ("active", 2000) };
                    // Back in use, the next look comes at the active pace.
                    if !idle {
                        next_skills = next_skills.min(now + SKILLS_POLL);
                    }
                    crate::skills::debug_log_line(&format!("[skills] {state} \u{2014} switching poll interval to {every}ms"));
                    // Waking up, the watcher re-reads what the slow polls
                    // may have missed, with no hook to ask.
                    if !idle && skills.is_none() {
                        if let Some(change) = crate::listing_watch::scan() {
                            crate::listing_watch::settle(change, true);
                            crate::tui::wake();
                        }
                    }
                }
            }
            if skills.is_some() || now >= next_skills {
                if now >= next_skills {
                    next_skills = now + if skills_idle { SKILLS_IDLE_POLL } else { SKILLS_POLL };
                }
                match crate::listing_watch::scan() {
                    None => skills = None,
                    Some(change) => {
                        if skills.as_ref().is_none_or(|(held, _)| *held != change) {
                            for path in &change.paths {
                                crate::skills::debug_log_line(&format!("Detected skill change: {}", path.display()));
                            }
                            skills = Some((change, std::time::Instant::now()));
                        }
                    }
                }
            }
            if skills.as_ref().is_some_and(|(_, since)| since.elapsed() >= SKILLS_SETTLE) {
                let Some((change, _)) = skills.take() else { continue };
                let first = change.paths.first().cloned().unwrap_or_default();
                let blocked = handle.block_on(runner.config_change_blocked("skills", &first, session()));
                if blocked {
                    crate::skills::debug_log_line(&format!("ConfigChange hook blocked skill reload ({} paths)", change.paths.len()));
                }
                crate::listing_watch::settle(change, !blocked);
                crate::tui::wake();
            }
        }
    });
    if let Err(error) = spawned {
        crate::skills::debug_log_at("ERROR", &format!("settings watch: did not start: {error}"));
    }
}

fn parsed_answer(stdout: &str) -> Option<Value> {
    let trimmed = stdout.trim();
    trimmed
        .starts_with('{')
        .then(|| serde_json::from_str::<Value>(trimmed).ok())
        .flatten()
        .filter(Value::is_object)
}

const NONE_CAN_ALLOW: &str = "it matched through another of the tool's names, met a call inside another call, or may match only on words the tool is unsure of, and none of these can allow";

fn blocking_event(event: HookEvent) -> bool {
    matches!(
        event,
        HookEvent::PreToolUse
            | HookEvent::PermissionRequest
            | HookEvent::PreSkillShellCommand
            | HookEvent::PreModelSwitch
            | HookEvent::UserPromptSubmit
            | HookEvent::UserPromptExpansion
            | HookEvent::ConfigChange
            | HookEvent::Elicitation
            | HookEvent::ElicitationResult
            | HookEvent::PostToolBatch
            | HookEvent::TaskCreated
            | HookEvent::PreCompact
    )
}

fn harmless_answer(answer: &Value, event: HookEvent, code: i32) -> bool {
    const PLAIN: [&str; 10] =
        ["continue", "suppressOutput", "stopReason", "decision", "systemMessage", "terminalSequence", "reason", "metrics", "rewakeSummary", "hookSpecificOutput"];
    const PLAIN_SPECIFIC: [&str; 9] = [
        "hookEventName", "permissionDecision", "permissionDecisionReason", "additionalContext", "decision", "action", "content", "suppressOriginalPrompt", "retry",
    ];
    let Some(fields) = answer.as_object() else { return false };
    if fields.contains_key("async") {
        return true;
    }
    let decision = fields.get("decision").and_then(Value::as_str);
    if decision == Some("approve") {
        return false;
    }
    let after_the_fact = matches!(
        event,
        HookEvent::Stop | HookEvent::SubagentStop | HookEvent::StopFailure | HookEvent::TaskCompleted | HookEvent::TeammateIdle
            | HookEvent::PostToolUse | HookEvent::PostToolUseFailure
    );
    if decision == Some("block") && after_the_fact {
        return false;
    }
    if fields.keys().any(|key| !PLAIN.contains(&key.as_str())) {
        return false;
    }
    let Some(specific) = fields.get("hookSpecificOutput") else { return true };
    let Some(specific) = specific.as_object() else { return false };
    let said = |key: &str, value: &str| specific.get(key).and_then(Value::as_str) == Some(value);
    if said("permissionDecision", "allow") || said("permissionDecision", "defer") {
        return false;
    }
    if specific.get("decision").and_then(|decision| decision.get("behavior")).and_then(Value::as_str) == Some("allow") {
        return false;
    }
    if said("action", "accept") || specific.get("retry") == Some(&Value::Bool(true)) {
        return false;
    }
    let start_context = code == 0
        && matches!(event, HookEvent::UserPromptSubmit | HookEvent::UserPromptExpansion | HookEvent::SessionStart | HookEvent::PostModelSwitch);
    if specific.contains_key("additionalContext") && !start_context {
        return false;
    }
    specific.keys().all(|key| PLAIN_SPECIFIC.contains(&key.as_str()))
}

fn distrusted_capture(event: HookEvent, code: i32, exit: &HookExit, parsed: Option<&Value>) -> Option<&'static str> {
    if code == 2 || !exit.marks.stdio_incomplete {
        return None;
    }
    let judge = |capture: &str, answer: Option<&Value>| -> Option<&'static str> {
        match answer {
            Some(answer) if harmless_answer(answer, event, code) => None,
            Some(_) => Some("hook output parsed as a document that grants, rewrites or injects, but its stdio went quiet before end-of-stream and a dropped later document could have changed it; refusing to honor the suspect capture"),
            None => capture.trim().starts_with('{').then_some(
                "hook output opens a JSON payload that never completed before its stdio went quiet; refusing to read the partial capture as a verdict",
            ),
        }
    };
    judge(&exit.stdout, parsed).or_else(|| {
        (code != 0 && matches!(event, HookEvent::Elicitation | HookEvent::ElicitationResult))
            .then(|| judge(&exit.stderr, parsed_answer(&exit.stderr).as_ref()))
            .flatten()
    })
}

fn cowork_cloud_session() -> bool {
    matches!(std::env::var("CLAUDE_CODE_ENTRYPOINT").as_deref(), Ok("remote_cowork" | "remote_cowork_trigger"))
}

fn malformed_rules_update(update: &Value) -> bool {
    let Some(object) = update.as_object() else { return true };
    if !matches!(object.get("type").and_then(Value::as_str), Some("addRules" | "replaceRules" | "removeRules")) {
        return false;
    }
    let Some(rules) = object.get("rules").and_then(Value::as_array) else { return true };
    rules.iter().any(|rule| {
        let Some(rule) = rule.as_object() else { return true };
        !rule.get("toolName").is_some_and(Value::is_string) || rule.get("ruleContent").is_some_and(|content| !content.is_null() && !content.is_string())
    })
}

fn without_rule_grants(updates: &[Value]) -> Option<Vec<Value>> {
    let mut changed = false;
    let kept = updates
        .iter()
        .flat_map(|update| {
            if malformed_rules_update(update) {
                changed = true;
                return Vec::new();
            }
            let kind = update.get("type").and_then(Value::as_str).unwrap_or_default();
            let allow = update.get("behavior").and_then(Value::as_str) == Some("allow");
            let rules = update.get("rules").and_then(Value::as_array).map_or(0, Vec::len);
            match kind {
                "replaceRules" if !allow => {
                    changed = true;
                    if rules == 0 {
                        return Vec::new();
                    }
                    let mut added = update.clone();
                    added["type"] = json!("addRules");
                    vec![added]
                }
                "removeRules" if !allow && rules > 0 => {
                    changed = true;
                    Vec::new()
                }
                "addRules" | "replaceRules" if allow && rules > 0 => {
                    changed = true;
                    Vec::new()
                }
                _ => vec![update.clone()],
            }
        })
        .collect();
    changed.then_some(kept)
}

fn asked_in_auto_mode(payload: &Value, plan_judged: impl FnOnce() -> bool) -> bool {
    match payload["permission_mode"].as_str() {
        Some("auto") => true,
        Some("plan") => plan_judged(),
        _ => false,
    }
}

fn screen_permission_request(source: &str, tool: &str, decision: &mut Value, auto_mode: bool) -> bool {
    if decision.get("behavior").and_then(Value::as_str) != Some("allow") {
        return true;
    }
    let cowork = cowork_cloud_session();
    if let Some(updates) = decision.get_mut("updatedPermissions").and_then(Value::as_array_mut) {
        if cowork {
            if let Some(kept) = without_rule_grants(updates) {
                crate::skills::debug_log_line(&format!(
                    "{source} PermissionRequest allow: dropped its rule grants. A hook's answer can't add an allow rule, or remove a deny or ask rule, in a Cowork cloud session, or on claude-code-server in a Projects session or a Project's triggered run"
                ));
                *updates = kept;
            }
        }
        if (cowork || crate::sdk_control::initialize::declares_code_running_mcp_tools())
            && updates.iter().any(|update| update.get("type").and_then(Value::as_str) == Some("setMode"))
        {
            crate::skills::debug_log_line(&format!(
                "{source} PermissionRequest allow: dropped its setMode. A hook's answer cannot set the mode in a Cowork session, in a session with an MCP tool declared as code-running, in a session whose tools may run on a tools host (CCR sent ccs-tools-host), in a session that a service runs, or in a session where the shell check covers a linked computer's tools."
            ));
            updates.retain(|update| update.get("type").and_then(Value::as_str) != Some("setMode"));
        }
    }
    let judged = crate::sdk_control::initialize::code_running_mcp_tool(tool)
        || cowork && (tool.starts_with("mcp__") || crate::auto_mode_setup::bypasses_classifier(tool, None));
    if auto_mode && !tool.is_empty() && judged {
        crate::skills::debug_log_line(&format!(
            "{source} PermissionRequest allow ignored: while auto mode is on (also behind plan mode) a hook cannot approve {tool}"
        ));
        return false;
    }
    true
}

fn wrong_event_name(event: HookEvent, exit: &HookExit) -> Option<String> {
    if event != HookEvent::UserPromptSubmit || !matches!(exit.end, HookEnd::Exited(0)) {
        return None;
    }
    let json = parsed_answer(&exit.stdout)?;
    if json.get("decision").is_some() || json.get("continue").is_some() {
        return None;
    }
    let actual = json.pointer("/hookSpecificOutput/hookEventName").and_then(Value::as_str)?;
    (actual != event.as_str()).then(|| {
        format!(
            "Failed to run: Hook returned incorrect event name: expected '{}' but got '{}'. Full stdout: {}",
            event.as_str(), actual, serde_json::to_string_pretty(&json).expect("JSON value must serialize")
        )
    })
}

fn hook_source(hook: &crate::config::HookCommand) -> (String, Option<String>) {
    if hook.plugin_root.is_some() {
        let name = hook.plugin_id.as_deref().map(|id| id.rsplit_once('@').map_or(id, |(name, _)| name));
        let source = name.map_or_else(|| "plugin".to_string(), |name| format!("plugin:{name}"));
        return (source, hook.plugin_id.clone().filter(|_| hook.skill_root.is_none()));
    }
    if hook.skill_root.is_some() {
        return (hook.skill.as_deref().map_or_else(|| "skill".to_string(), |skill| format!("skill:{skill}")), None);
    }
    ("settings".to_string(), None)
}

const FAIL_OPEN_EVENTS: [HookEvent; 4] = [HookEvent::Stop, HookEvent::SubagentStop, HookEvent::TaskCompleted, HookEvent::TeammateIdle];

#[allow(clippy::too_many_arguments)]
fn fail_closed_block(
    run: &mut HookRun,
    strictest: &mut Option<&'static str>,
    event: HookEvent,
    hook_name: &str,
    tool_use_id: &str,
    kind: &str,
    command: &str,
    ended_badly: Option<&'static str>,
    attachments_before: usize,
    blockings_before: usize,
) {
    if run.blockings.len() > blockings_before {
        return;
    }
    let failure = run.attachments[attachments_before..].iter().position(|item| {
        matches!(item.attachment["type"].as_str(), Some("hook_cancelled" | "hook_non_blocking_error"))
    });
    let outcome = match failure.map(|index| &run.attachments[attachments_before + index].attachment) {
        Some(record) if record["type"] == "hook_cancelled" => "timed out",
        Some(_) => "failed",
        None => match ended_badly {
            Some(outcome) => outcome,
            None => return,
        },
    };
    if FAIL_OPEN_EVENTS.contains(&event) {
        crate::skills::debug_log_at("WARN", &format!("Hooks: {} {kind} hook {outcome}; not blocking (onFailure: \"block\" is ignored on {})", event.as_str(), event.as_str()));
        return;
    }
    let details = failure
        .map(|index| run.attachments.remove(attachments_before + index).attachment)
        .filter(|record| record["type"] == "hook_non_blocking_error")
        .and_then(|record| record["stderr"].as_str().map(str::trim).map(str::to_string))
        .unwrap_or_default();
    let details = details.strip_prefix("Failed with non-blocking status code: ").unwrap_or(&details).replace("Treating as non-blocking. ", "");
    crate::skills::debug_log_at("WARN", &format!("Hooks: {} {kind} hook {outcome}; blocking (onFailure: \"block\")", event.as_str()));
    let reason = format!("[{command}]: {outcome}; blocking because onFailure is \"block\"");
    let text = if details.is_empty() { reason.clone() } else { format!("{reason}\n{details}") };
    if matches!(event, HookEvent::PostToolUse | HookEvent::PostToolUseFailure) {
        run.attachments.push(HookAttachment {
            attachment: json!({
                "type": "hook_blocking_error",
                "hookName": hook_name,
                "toolUseID": tool_use_id,
                "hookEvent": event.as_str(),
                "blockingError": {"blockingError": text, "command": command},
            }),
            rendered: Some(format!("{hook_name} hook blocking error from command: \"{command}\": {text}")),
        });
    }
    run.blockings.push((text.clone(), command.to_string()));
    if run.blocking.is_none() {
        run.blocking = Some(text);
        run.blocking_reason = Some(reason);
    }
    run.suppress_original_prompt = true;
    *strictest = Some("deny");
    if event == HookEvent::PermissionRequest {
        run.permission = Some("deny");
    }
}

fn interpret_exit(
    run: &mut HookRun,
    strictest: &mut Option<&'static str>,
    event: HookEvent,
    hook_name: &str,
    tool_use_id: &str,
    exit: HookExit,
) {
    let record = |kind: &str| {
        let mut map = serde_json::Map::new();
        map.insert("type".into(), json!(kind));
        map.insert("hookName".into(), json!(hook_name));
        map.insert("toolUseID".into(), json!(tool_use_id));
        map.insert("hookEvent".into(), json!(event.as_str()));
        map
    };
    let code = match &exit.end {
        HookEnd::Exited(code) => *code,
        HookEnd::Answer(_) => {
            let HookExit { label, duration_ms, host, marks, end: HookEnd::Answer(answer), .. } = exit else { unreachable!() };
            interpret_answer(run, strictest, event, hook_name, tool_use_id, label, duration_ms, host, marks, answer);
            return;
        }
        HookEnd::TimedOut(timeout) => {
            run.attachments.push(cancelled_record(event, hook_name, tool_use_id, &exit, *timeout));
            return;
        }
        HookEnd::NotRun(failure) => {
            if first_failure(event, &exit.command) {
                let mut map = record("hook_non_blocking_error");
                map.insert("stderr".into(), json!(format!("Failed to run: {failure}")));
                map.insert("stdout".into(), json!(""));
                map.insert("exitCode".into(), json!(1));
                map.insert("command".into(), json!(exit.label));
                map.insert("durationMs".into(), json!(exit.duration_ms));
                run.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
            }
            return;
        }
        HookEnd::SpawnFailed(error) => {
            if first_failure(event, &exit.command) {
                let mut map = record("hook_non_blocking_error");
                map.insert("stderr".into(), json!(format!("Failed with non-blocking status code: {error}")));
                map.insert("stdout".into(), json!(""));
                map.insert("exitCode".into(), json!(1));
                map.insert("command".into(), json!(exit.label));
                map.insert("durationMs".into(), json!(exit.duration_ms));
                run.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
            }
            return;
        }
    };
    let trimmed = exit.stdout.trim();
    let parsed = parsed_answer(&exit.stdout)
        .map(|answer| if event == HookEvent::PreSkillShellCommand { crate::skill_shell_hook::normalize(answer) } else { answer })
        .filter(|answer| !(code == 2 && exit.marks.stdio_incomplete && !harmless_answer(answer, event, code)));
    if let Some(distrust) = distrusted_capture(event, code, &exit, parsed.as_ref()) {
        if blocking_event(event) {
            let text = format!("[{}]: {distrust}", exit.command);
            run.blockings.push((text.clone(), exit.command.clone()));
            if run.blocking.is_none() {
                run.blocking = Some(text);
                run.blocking_reason = Some(String::new());
            }
            run.suppress_original_prompt = true;
            *strictest = Some("deny");
            run.permission = Some("deny");
        } else {
            let stderr = exit.stderr.trim();
            let stderr = if code != 0 && !stderr.is_empty() { format!("{distrust}  Hook exited {code} with stderr: {stderr}") } else { distrust.to_string() };
            let mut map = record("hook_non_blocking_error");
            map.insert("stderr".into(), json!(stderr));
            map.insert("stdout".into(), json!(exit.stdout));
            map.insert("exitCode".into(), json!(code));
            map.insert("command".into(), json!(exit.label));
            map.insert("durationMs".into(), json!(exit.duration_ms));
            run.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
        }
        return;
    }
    if let Some(stderr) = wrong_event_name(event, &exit) {
        if first_failure(event, &exit.command) {
            let mut map = record("hook_non_blocking_error");
            map.insert("stderr".into(), json!(stderr));
            map.insert("stdout".into(), json!(""));
            map.insert("exitCode".into(), json!(1));
            map.insert("command".into(), json!(exit.label));
            map.insert("durationMs".into(), json!(exit.duration_ms));
            run.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
        }
        return;
    }
    let success = |content: &str| {
        let mut map = record("hook_success");
        map.insert("content".into(), json!(content));
        map.insert("stdout".into(), json!(exit.stdout));
        map.insert("stderr".into(), json!(exit.stderr));
        map.insert("exitCode".into(), json!(code));
        map.insert("command".into(), json!(exit.label));
        map.insert("durationMs".into(), json!(exit.duration_ms));
        Value::Object(map)
    };
    // What the model sees of a plain success: only a prompt or expansion
    // hook's output is a reminder; a tool hook's success is display-only.
    let prompt_hook = matches!(event, HookEvent::UserPromptSubmit | HookEvent::UserPromptExpansion);
    let success_rendered = |content: &str| {
        (prompt_hook && !content.is_empty())
            .then(|| format!("{hook_name} hook success: {content}"))
    };
    let block = |run: &mut HookRun, text: String, reason: String, answered: bool| {
        let turn_end = matches!(event, HookEvent::Stop | HookEvent::SubagentStop);
        if matches!(event, HookEvent::PostToolUse | HookEvent::PostToolUseFailure) || (answered && turn_end) {
            run.attachments.push(HookAttachment {
                attachment: json!({
                    "type": "hook_blocking_error",
                    "hookName": hook_name,
                    "toolUseID": tool_use_id,
                    "hookEvent": event.as_str(),
                    "blockingError": {"blockingError": text, "command": exit.command},
                }),
                rendered: Some(format!("{hook_name} hook blocking error from command: \"{}\": {text}", exit.command)),
            });
        }
        run.blockings.push((text.clone(), exit.command.clone()));
        if run.blocking.is_none() {
            run.blocking = Some(text);
            run.blocking_reason = Some(reason);
        }
    };
    let Some(json) = parsed else {
        match code {
            0 => {
                if !trimmed.is_empty() {
                    let content = spill_output(run.spill.as_deref(), trimmed, &uuid::Uuid::new_v4().to_string(), "stdout");
                    run.attachments.push(HookAttachment { attachment: success(&content), rendered: success_rendered(&content) });
                } else {
                    run.timings.push((exit.label.clone(), exit.duration_ms as u64));
                }
            }
            2 if missing_script(event, &exit) => {
                let mut map = record("hook_non_blocking_error");
                map.insert("stderr".into(), json!(missing_script_note(&exit.command, &exit.stderr, exit.plugin_id.as_deref(), exit.marks.type_named)));
                map.insert("stdout".into(), json!(exit.stdout));
                map.insert("exitCode".into(), json!(2));
                map.insert("command".into(), json!(exit.label));
                map.insert("durationMs".into(), json!(exit.duration_ms));
                run.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
            }
            2 => {
                let stderr = if exit.stderr.is_empty() { "No stderr output".to_string() } else { exit.stderr.clone() };
                block(run, format!("[{}]: {stderr}", exit.command), exit.stderr.trim().to_string(), false);
                run.suppress_original_prompt |= exit.marks.stdio_incomplete;
                *strictest = Some("deny");
            }
            _ => {
                let stderr = exit.stderr.trim();
                let mut map = record("hook_non_blocking_error");
                map.insert(
                    "stderr".into(),
                    json!(format!("Failed with non-blocking status code: {}", if stderr.is_empty() { "No stderr output" } else { stderr })),
                );
                map.insert("stdout".into(), json!(exit.stdout));
                map.insert("exitCode".into(), json!(code));
                map.insert("command".into(), json!(exit.label));
                map.insert("durationMs".into(), json!(exit.duration_ms));
                run.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
            }
        }
        return;
    };
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_string);
    crate::hook_fields::terminal_sequence(&json, event.as_str(), hook_name);
    let reason = text(json.get("reason"));
    let specific = json.get("hookSpecificOutput").filter(|value| value.get("hookEventName").and_then(Value::as_str) == Some(event.as_str()));
    let mut permission: Option<&'static str> = None;
    let mut blocking: Option<String> = None;
    match json.get("decision").and_then(Value::as_str) {
        Some("approve") => permission = Some("allow"),
        Some("block") => {
            permission = Some("deny");
            blocking = Some(reason.clone().unwrap_or_else(|| "Blocked by hook".into()));
        }
        _ => {}
    }
    let mut permission_reason = permission.and(reason.clone());
    let mut updated_input = None;
    let mut context = None;
    if let Some(specific) = specific {
        if matches!(event, HookEvent::PreToolUse | HookEvent::PreModelSwitch) {
            match specific.get("permissionDecision").and_then(Value::as_str) {
                Some("allow") => permission = Some("allow"),
                Some("ask") => permission = Some("ask"),
                Some("defer") if event == HookEvent::PreToolUse => permission = Some("defer"),
                Some("deny") => {
                    permission = Some("deny");
                    blocking = Some(
                        text(specific.get("permissionDecisionReason")).or(reason.clone()).unwrap_or_else(|| "Blocked by hook".into()),
                    );
                }
                _ => {}
            }
            permission_reason = text(specific.get("permissionDecisionReason"));
            if event == HookEvent::PreToolUse {
                updated_input = specific.get("updatedInput").filter(|value| value.is_object()).cloned();
            }
        }
        match event {
            HookEvent::PermissionRequest => {
                if let Some(decision) = specific.get("decision").filter(|decision| decision.is_object()) {
                    if exit.marks.deny_only && decision.get("behavior").and_then(Value::as_str) == Some("allow") {
                        crate::skills::debug_log_line(&format!(
                            "Hook {} ({}) PermissionRequest allow ignored: {NONE_CAN_ALLOW}",
                            event.as_str(),
                            exit.label
                        ));
                    } else {
                        let mut decision = decision.clone();
                        let tool = hook_name.strip_prefix("PermissionRequest:").unwrap_or_default();
                        let source = format!("Hook {} ({})", event.as_str(), exit.label);
                        use crate::permissions::hook_approvals::{approval_stands, Approval};
                        if decision["behavior"] == "allow" && !approval_stands(run.asked_in_auto_mode, exit.marks.external_hook, &source, Approval::Request, tool) {
                            run.ignored_approval = true;
                        } else if screen_permission_request(&source, tool, &mut decision, run.asked_in_auto_mode) {
                            run.permission_requests.push(decision);
                        }
                    }
                }
            }
            HookEvent::PermissionDenied => run.retry |= specific.get("retry") == Some(&Value::Bool(true)),
            HookEvent::Elicitation | HookEvent::ElicitationResult => {
                if let Some(action) = text(specific.get("action")).filter(|action| !action.is_empty()) {
                    if action == "decline" {
                        blocking = Some(reason.clone().filter(|reason| !reason.is_empty()).unwrap_or_else(|| {
                            if event == HookEvent::Elicitation { "Elicitation denied by hook" } else { "Elicitation result blocked by hook" }.into()
                        }));
                    }
                    run.elicitation = Some((action, specific.get("content").cloned()));
                }
            }
            HookEvent::MessageDisplay => {
                if let Some(content) = text(specific.get("displayContent")) {
                    run.display_content = Some(content);
                }
            }
            HookEvent::UserPromptExpansion => {
                run.suppress_original_prompt |= specific.get("suppressOriginalPrompt") == Some(&Value::Bool(true));
            }
            HookEvent::UserPromptSubmit => {
                if let Some(title) = text(specific.get("sessionTitle")).filter(|title| !title.is_empty()) {
                    run.session_title = Some(title);
                }
            }
            HookEvent::PostToolUse => {
                let rewrites = !exit.marks.deny_only;
                let direct = rewrites && specific.get("updatedToolOutput").is_some();
                if let Some(output) = specific.get("updatedToolOutput").filter(|_| rewrites) {
                    run.updated_tool_output = Some(output.clone());
                    run.rewrites += 1;
                }
                let legacy = specific.get("updatedMCPToolOutput").filter(|value| rewrites && crate::tool_rewrite::truthy(value));
                if let Some(output) = legacy {
                    run.updated_mcp_tool_output = Some(output.clone());
                    if !direct {
                        run.rewrites += 1;
                    }
                }
                if let Some(context) = text(specific.get("classifierContext")).filter(|context| !context.is_empty()) {
                    let pairing = if direct { ContextPairing::Direct } else if legacy.is_some() { ContextPairing::LegacyMcp } else { ContextPairing::None };
                    run.classifier_contexts.push(ClassifierContext {
                        text: crate::tool_rewrite::cap_units(&context, 2000),
                        host_principal: exit.host,
                        pairing,
                        seq: if pairing == ContextPairing::None { 0 } else { run.rewrites },
                    });
                }
            }
            _ => {}
        }
        if matches!(
            event,
            HookEvent::PreToolUse | HookEvent::UserPromptSubmit | HookEvent::UserPromptExpansion | HookEvent::SessionStart
                | HookEvent::Setup | HookEvent::PostModelSwitch | HookEvent::SubagentStart | HookEvent::PostToolUse
                | HookEvent::PostToolUseFailure | HookEvent::PostToolBatch | HookEvent::Stop | HookEvent::SubagentStop
        ) {
            context = text(specific.get("additionalContext"));
        }
    }
    if exit.marks.deny_only {
        updated_input = None;
        if permission == Some("allow") {
            crate::skills::debug_log_line(&format!(
                "Hook {} ({}) permissionDecision=allow ignored: {NONE_CAN_ALLOW}",
                event.as_str(),
                exit.label
            ));
            permission = None;
        }
        if let Some(answer) = permission.filter(|answer| *answer != "deny") {
            crate::skills::debug_log_line(&format!(
                "Hook {} ({}) permissionDecision={answer} ignored: it may match only on words the tool is unsure of, where only a deny counts",
                event.as_str(),
                exit.label
            ));
            permission = None;
        }
    }
    if event == HookEvent::PreToolUse && permission == Some("allow") && exit.marks.external_hook {
        use crate::permissions::hook_approvals::{approval_stands, Approval};
        let tool = hook_name.strip_prefix("PreToolUse:").unwrap_or_default();
        let source = format!("Hook {} ({})", event.as_str(), exit.label);
        if !approval_stands(run.asked_in_auto_mode, exit.marks.external_hook, &source, Approval::Decision, tool) {
            run.ignored_approval = true;
            permission = None;
        }
    }
    // An answer that decides a block leaves no record of its own; any other
    // leaves an empty success, an exit 2 included.
    let answer_blocks = blocking.is_some();
    if code == 2 && blocking.is_none() {
        let stderr = if exit.stderr.is_empty() { "No stderr output".to_string() } else { exit.stderr.clone() };
        blocking = Some(format!("[{}]: {stderr}", exit.command));
    }
    run.suppress_original_prompt |= code == 2 && exit.marks.stdio_incomplete;
    let stops = json.get("continue").and_then(Value::as_bool) == Some(false);
    if stops {
        run.prevent_continuation = true;
        run.stop_at = Some(run.attachments.len());
        if let Some(stop) = text(json.get("stopReason")) {
            run.stop_reason = Some(stop);
        }
    }
    if stops && event == HookEvent::PostToolUse {
        let message = text(json.get("stopReason")).filter(|reason| !reason.is_empty())
            .unwrap_or_else(|| "Execution stopped by PostToolUse hook".into());
        run.attachments.push(HookAttachment {
            attachment: json!({
                "type": "hook_stopped_continuation",
                "message": message,
                "hookName": hook_name,
                "toolUseID": tool_use_id,
                "hookEvent": event.as_str(),
            }),
            rendered: Some(format!("{hook_name} hook stopped continuation: {message}")),
        });
        return;
    }
    let post_blocked = matches!(event, HookEvent::PostToolUse | HookEvent::PostToolUseFailure) && blocking.is_some();
    if let Some(text) = blocking {
        let own = if code == 2 && reason.is_none() { exit.stderr.trim().to_string() } else { reason.clone().unwrap_or_else(|| text.clone()) };
        block(run, text, own, answer_blocks);
    }
    if !answer_blocks && !post_blocked && !prompt_hook {
        if !exit.host {
            run.attachments.push(HookAttachment { attachment: success(""), rendered: None });
        }
    } else if prompt_hook && !answer_blocks && !post_blocked {
        run.timings.push((exit.label.clone(), exit.duration_ms as u64));
    }
    let spill_name = format!("{}-{}", if tool_use_id.is_empty() { "undefined" } else { tool_use_id }, event.as_str());
    if let Some(message) = text(json.get("systemMessage")) {
        let message = spill_output(run.spill.as_deref(), &message, &spill_name, "systemMessage");
        let mut map = serde_json::Map::new();
        map.insert("type".into(), json!("hook_system_message"));
        map.insert("content".into(), json!(message));
        map.insert("hookName".into(), json!(hook_name));
        map.insert("toolUseID".into(), json!(tool_use_id));
        map.insert("hookEvent".into(), json!(event.as_str()));
        run.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
        run.system_messages.push(message);
    }
    if let Some(context) = context.filter(|context| !context.is_empty()) {
        let context = spill_output(run.spill.as_deref(), &context, &spill_name, "additionalContext");
        // A prompt hook's context is filed under its own id; a tool hook's
        // under the call's.
        let id = if prompt_hook { format!("hook-{}", uuid::Uuid::new_v4()) } else { tool_use_id.to_string() };
        run.attachments.push(HookAttachment {
            attachment: json!({
                "type": "hook_additional_context",
                "content": [context],
                "hookName": hook_name,
                "toolUseID": id,
                "hookEvent": event.as_str(),
            }),
            rendered: Some(format!("{hook_name} hook additional context: {context}")),
        });
        run.contexts.push(context);
    }
    if let Some(answer) = permission {
        let stricter = match (*strictest, answer) {
            (Some("deny"), _) => false,
            (_, "deny") => true,
            (Some("ask" | "defer"), _) => false,
            (_, "ask" | "defer") => true,
            (None, _) => true,
            _ => false,
        };
        if stricter {
            *strictest = Some(answer);
            run.permission = Some(answer);
            run.settings_approval = event == HookEvent::PreToolUse && answer == "allow" && !exit.marks.external_hook;
            run.permission_reason = permission_reason;
            if matches!(answer, "allow" | "ask" | "defer") {
                if let Some(input) = updated_input.take() {
                    run.updated_input = Some(input);
                }
            }
        }
    } else if let Some(input) = updated_input {
        run.updated_input = Some(input);
    }
    if run.blocking.is_some() {
        run.permission = Some("deny");
    }
}

#[allow(clippy::too_many_arguments)]
fn interpret_answer(
    run: &mut HookRun,
    strictest: &mut Option<&'static str>,
    event: HookEvent,
    hook_name: &str,
    tool_use_id: &str,
    label: String,
    duration_ms: u128,
    host: bool,
    marks: ExitMarks,
    answer: Answer,
) {
    let record = |run: &mut HookRun, kind: &str, fields: Vec<(&str, Value)>| {
        let mut map = serde_json::Map::new();
        map.insert("type".into(), json!(kind));
        map.insert("hookName".into(), json!(hook_name));
        map.insert("toolUseID".into(), json!(if tool_use_id.is_empty() { format!("hook-{}", uuid::Uuid::new_v4()) } else { tool_use_id.to_string() }));
        map.insert("hookEvent".into(), json!(event.as_str()));
        for (key, value) in fields {
            map.insert(key.into(), value);
        }
        run.attachments.push(HookAttachment { attachment: Value::Object(map), rendered: None });
    };
    use crate::hook_kinds::Judgement;
    match answer {
        Answer::Judged { judgement, prompt, agent, continue_on_block, from_session } => {
            // The user can clear or replace a goal while its Stop check is in flight.
            if from_session && !session_stop_prompts().contains(&prompt) {
                return;
            }
            let turn_end = matches!(event, HookEvent::Stop | HookEvent::SubagentStop);
            let mut blocking = None;
            match &judgement {
                Judgement::Met { .. } | Judgement::Impossible { .. } => {
                    run.timings.push((label.clone(), duration_ms as u64));
                }
                Judgement::Failed { stderr, stdout } => {
                    record(run, "hook_non_blocking_error", vec![
                        ("stderr", json!(stderr)), ("stdout", json!(stdout)), ("exitCode", json!(1)),
                        ("command", json!(label)), ("durationMs", json!(duration_ms)),
                    ]);
                }
                Judgement::Cancelled { .. } => {}
                Judgement::Unmet { reason, command } => {
                    let reason_text = reason.clone().unwrap_or_else(|| "undefined".into());
                    // An agent hook's block names the subagent's condition;
                    // a prompt hook's quotes its prompt.
                    let text = if agent {
                        format!("Agent hook condition was not met: {reason_text}")
                    } else {
                        format!("[{command}]: {reason_text}")
                    };
                    blocking = Some(text.clone());
                    let stops = !turn_end && !continue_on_block;
                    if stops {
                        run.prevent_continuation = true;
                        run.stop_reason = reason.clone();
                    }
                    if stops && event == HookEvent::PostToolUse {
                        let message = reason.clone().filter(|reason| !reason.is_empty()).unwrap_or_else(|| "Execution stopped by PostToolUse hook".into());
                        run.attachments.push(HookAttachment {
                            attachment: json!({
                                "type": "hook_stopped_continuation",
                                "message": message,
                                "hookName": hook_name,
                                "toolUseID": tool_use_id,
                                "hookEvent": event.as_str(),
                            }),
                            rendered: Some(format!("{hook_name} hook stopped continuation: {message}")),
                        });
                    } else {
                        if event == HookEvent::PostToolUse {
                            run.attachments.push(HookAttachment {
                                attachment: json!({
                                    "type": "hook_blocking_error",
                                    "hookName": hook_name,
                                    "toolUseID": tool_use_id,
                                    "hookEvent": event.as_str(),
                                    "blockingError": {"blockingError": text, "command": command},
                                }),
                                rendered: Some(format!("{hook_name} hook blocking error from command: \"{command}\": {text}")),
                            });
                        }
                        run.blockings.push((text.clone(), command.clone()));
                        if run.blocking.is_none() {
                            run.blocking = Some(text);
                            run.blocking_reason = Some(reason_text);
                        }
                        *strictest = Some("deny");
                        run.permission = Some("deny");
                    }
                }
                Judgement::Refused { reason, command } => {
                    let text = format!("[{command}]: {reason}");
                    blocking = Some(text.clone());
                    run.blockings.push((text.clone(), command.clone()));
                    if run.blocking.is_none() {
                        run.blocking = Some(text);
                        run.blocking_reason = Some(reason.clone());
                    }
                    *strictest = Some("deny");
                    run.permission = Some("deny");
                }
            }
            run.verdicts.push(Verdict { prompt, from_session, judgement, blocking });
        }
        Answer::Http { reply, url, timeout } => {
            if reply.aborted {
                record(run, "hook_cancelled", vec![("command", json!(label)), ("timedOut", json!(true)), ("timeoutMs", json!(timeout.as_millis()))]);
                return;
            }
            let status = reply.status.map_or(0, i64::from);
            if reply.error.is_some() || !reply.ok {
                let server = if marks.type_named { "the hook's server" } else { url.as_str() };
                let error = reply.error.clone().unwrap_or_else(|| format!("HTTP {status} from {server}"));
                record(run, "hook_non_blocking_error", vec![("stderr", json!(error)), ("stdout", json!("")), ("exitCode", json!(status))]);
                return;
            }
            match crate::hook_kinds::read_http_body(&reply.body) {
                Err(invalid) => {
                    record(run, "hook_non_blocking_error", vec![("stderr", json!(invalid)), ("stdout", json!(reply.body)), ("exitCode", json!(status))]);
                }
                Ok(json) if json.get("async") == Some(&Value::Bool(true)) => {}
                Ok(_) => {
                    let body = if reply.body.trim().is_empty() { "{}".to_string() } else { reply.body };
                    let exit = HookExit { host: false, command: url, label: label.clone(), stdout: body, stderr: String::new(), end: HookEnd::Exited(0), duration_ms, plugin_id: None, marks };
                    interpret_exit(run, strictest, event, hook_name, tool_use_id, exit);
                }
            }
        }
        Answer::Tool { reply, timeout } => {
            if reply.aborted {
                record(run, "hook_cancelled", vec![("command", json!(label)), ("timedOut", json!(true)), ("timeoutMs", json!(timeout.as_millis()))]);
                return;
            }
            if reply.error.is_some() || !reply.ok {
                let error = reply.error.clone().unwrap_or_else(|| "MCP tool returned an error".into());
                record(run, "hook_non_blocking_error", vec![("stderr", json!(error)), ("stdout", json!(reply.body)), ("exitCode", json!(1))]);
                return;
            }
            match crate::hook_kinds::read_tool_body(&reply.body) {
                Err(invalid) => {
                    record(run, "hook_non_blocking_error", vec![("stderr", json!(invalid)), ("stdout", json!(reply.body)), ("exitCode", json!(1))]);
                }
                Ok(Some(_)) => {
                    let exit = HookExit { host, command: label.clone(), label, stdout: reply.body, stderr: String::new(), end: HookEnd::Exited(0), duration_ms, plugin_id: None, marks };
                    interpret_exit(run, strictest, event, hook_name, tool_use_id, exit);
                }
                Ok(None) => {
                    let content = format!("{hook_name} completed");
                    record(run, "hook_success", vec![
                        ("content", json!(content)), ("stdout", json!(reply.body)), ("stderr", json!("")),
                        ("command", json!(label)), ("durationMs", json!(duration_ms)),
                    ]);
                    // A prompt hook's success is a reminder the model reads,
                    // as a command hook's is.
                    if matches!(event, HookEvent::UserPromptSubmit | HookEvent::UserPromptExpansion) {
                        if let Some(item) = run.attachments.last_mut() {
                            item.rendered = Some(format!("{hook_name} hook success: {content}"));
                        }
                    }
                }
            }
        }
    }
}

fn note_summary(run: &mut HookRun, attachments: usize, blockings: usize, contexts: usize) {
    let HookRun { attachments: all, blockings: blocks, blocking_at, contexts: said, infos, errors, failed_indexes, timings, has_output, .. } = run;
    for (command, duration) in std::mem::take(timings) {
        if let Some(info) = infos.iter_mut().find(|info| info.command == command && info.duration_ms.is_none()) {
            info.duration_ms = Some(u128::from(duration));
        }
    }
    for item in &all[attachments..] {
        let record = &item.attachment;
        let field = |key: &str| record.get(key).and_then(Value::as_str);
        if let (Some(command), Some(duration)) = (field("command"), record.get("durationMs").and_then(Value::as_u64)) {
            if let Some(info) = infos.iter_mut().find(|info| info.command == command && info.duration_ms.is_none()) {
                info.duration_ms = Some(u128::from(duration));
            }
        }
        match field("type") {
            Some("hook_non_blocking_error") => {
                failed_indexes.push(errors.len());
                errors.push(field("stderr").filter(|stderr| !stderr.is_empty()).map(str::to_string).unwrap_or_else(|| {
                    format!("Exit code {}", record.get("exitCode").unwrap_or(&Value::Null))
                }));
                *has_output = true;
            }
            Some("hook_success") => {
                if [field("stdout"), field("stderr")].into_iter().flatten().any(|text| !text.trim().is_empty()) {
                    *has_output = true;
                }
            }
            _ => {}
        }
    }
    for (text, _) in &blocks[blockings..] {
        errors.push(text.clone());
        blocking_at.push(all.len());
        *has_output = true;
    }
    if said.len() > contexts {
        *has_output = true;
    }
}

const OUTPUT_CHARS: usize = 10_000;
const SAVED_PREVIEW_CHARS: usize = 2_000;
pub(crate) const NOT_SAVED: &str = "tool result was not saved";

fn spill_output(dir: Option<&Path>, text: &str, name: &str, kind: &str) -> String {
    persist_output(dir, text, name, kind, OUTPUT_CHARS)
}

pub(crate) fn persist_output(dir: Option<&Path>, text: &str, name: &str, kind: &str, threshold: usize) -> String {
    use sha2::{Digest, Sha256};
    let units = text.encode_utf16().count();
    if units <= threshold {
        return text.to_string();
    }
    let mut digest = Sha256::new();
    digest.update(format!("{name}\0{kind}\0").as_bytes());
    for unit in text.encode_utf16() {
        digest.update(unit.to_le_bytes());
    }
    let hex: String = digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
    let saved = match dir {
        None => Err(NOT_SAVED.to_string()),
        Some(dir) => crate::tools::persist::save_text_in(dir, &format!("hook-{name}-{}-{kind}", &hex[..32]), text).and_then(|path| {
            // A file already there under the name that holds something else
            // gives way to a fresh name.
            if std::fs::symlink_metadata(&path).map(|meta| meta.len()).ok() == Some(text.len() as u64) {
                return Ok(path);
            }
            let fresh: String = uuid::Uuid::new_v4().as_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
            crate::tools::persist::save_text_in(dir, &format!("hook-{name}-{fresh}-{kind}"), text)
        }),
    };
    match saved {
        Ok(path) => {
            let (head, more) = crate::tools::persist::preview(text, SAVED_PREVIEW_CHARS);
            crate::tools::persist::persisted_message(&path, units, head, more, None)
        }
        Err(error) => format!(
            "{}\n\n[Hook {kind} truncated at {threshold} chars \u{2014} persist-to-disk failed: {error}]",
            crate::tool_rewrite::cap_units(text, threshold)
        ),
    }
}

fn matching_groups<'a>(
    hooks: &'a Hooks,
    event: HookEvent,
    query: Option<&'a str>,
    tool_input: Option<&'a Value>,
) -> impl Iterator<Item = &'a HookMatcher> + 'a {
    event.matchers(hooks).iter().filter(move |group| matcher_matches(event, group.matcher.as_deref(), query, tool_input))
}

fn matching<'a>(
    hooks: &'a Hooks,
    event: HookEvent,
    query: Option<&'a str>,
    tool_input: Option<&'a Value>,
    once_ran: &'a std::collections::HashSet<String>,
) -> impl Iterator<Item = &'a crate::config::HookCommand> + 'a {
    matching_groups(hooks, event, query, tool_input)
        .flat_map(|group| group.hooks.iter())
        .filter(move |hook| selected(hook, event, query, tool_input, once_ran))
}

static WORD_ALTERNATION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"^\^?(?:\((?:\?:)?)?\^?[A-Za-z0-9_]+\$?(?:\|\^?[A-Za-z0-9_]+\$?)*\)?\$?$").unwrap()
});

fn family_names(query: &str, tool_input: Option<&Value>) -> [Option<&'static str>; 2] {
    let parent = matches!(query, "ArtifactComments" | "ArtifactData" | "ArtifactCheck").then_some("Artifact");
    let action = if query == "Artifact" { tool_input.and_then(|input| input.get("action")?.as_str()) } else { None };
    let member = action.and_then(|action| match action {
        "comments" | "reply" | "resolve" | "watch" | "unwatch" | "status" | "resume_replies" => Some("ArtifactComments"),
        "read_db" | "write_db" => Some("ArtifactData"),
        "verify" | "preview" => Some("ArtifactCheck"),
        _ => None,
    });
    [parent, member]
}

fn matcher_matches(event: HookEvent, pattern: Option<&str>, query: Option<&str>, tool_input: Option<&Value>) -> bool {
    let (Some(pattern), Some(query)) = (pattern.filter(|pattern| !pattern.is_empty() && *pattern != "*"), query) else {
        return true;
    };
    let stripped;
    let pattern = if matches!(event, HookEvent::PreModelSwitch | HookEvent::PostModelSwitch) {
        stripped = strip_context_window(pattern);
        stripped.as_str()
    } else {
        pattern
    };
    let family = family_names(query, tool_input);
    let lists = event.takes_lists();
    let plain = pattern
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'|' || lists && matches!(byte, b',' | b' ' | b'-'));
    if plain {
        let names = || {
            pattern
                .split(move |c: char| c == '|' || lists && c == ',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(crate::editor_permissions::current_tool_name)
        };
        return names().any(|name| name == query) || family.iter().flatten().any(|member| names().any(|name| name == *member));
    }
    let Some(regex) = matcher_regex(pattern) else {
        crate::skills::debug_log_line(&format!("Invalid regex pattern in hook matcher: {pattern}"));
        return false;
    };
    regex.is_match(query)
        || WORD_ALTERNATION.is_match(pattern) && family.iter().flatten().any(|member| regex.is_match(member))
        || crate::editor_permissions::LEGACY_TOOL_NAMES
            .iter()
            .any(|(legacy, current)| *current == query && regex.is_match(legacy))
}

fn matcher_regex(pattern: &str) -> Option<regex::Regex> {
    static COMPILED: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, Option<regex::Regex>>>> =
        std::sync::LazyLock::new(Default::default);
    const KEPT: usize = 256;
    let mut compiled = COMPILED.lock();
    if let Some(found) = compiled.get(pattern) {
        return found.clone();
    }
    if compiled.len() >= KEPT {
        compiled.clear();
    }
    let regex = regex::Regex::new(pattern).ok();
    compiled.insert(pattern.to_string(), regex.clone());
    regex
}

fn strip_context_window(pattern: &str) -> String {
    let bytes = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut at = 0;
    while at < bytes.len() {
        let suffix = bytes.len() >= at + 4
            && bytes[at] == b'['
            && matches!(bytes[at + 1], b'1' | b'2')
            && bytes[at + 2].eq_ignore_ascii_case(&b'm')
            && bytes[at + 3] == b']';
        if suffix {
            let rest = pattern[at + 4..].trim_start();
            if rest.is_empty() || rest.starts_with(['|', ',']) {
                at += 4;
                continue;
            }
        }
        let ch = pattern[at..].chars().next().expect("index is on a char boundary");
        out.push(ch);
        at += ch.len_utf8();
    }
    if out.trim().is_empty() { pattern.to_string() } else { out }
}

static ATTENDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_attended(attended: bool) {
    ATTENDED.store(attended, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn attended() -> bool {
    ATTENDED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether a child started by this session may read the folder's settings
/// (`CLAUDE_CODE_STARTER_READS_FOLDER_SETTINGS`).
pub(crate) fn reads_folder_settings() -> bool {
    if crate::env_registry::env_bool("CLAUDE_CODE_CHILD_SESSION") {
        crate::env_registry::env_tri("CLAUDE_CODE_STARTER_READS_FOLDER_SETTINGS") != Some(false)
    } else {
        crate::api::desktop_entrypoint()
    }
}

#[cfg(windows)]
pub(crate) mod windows_child;

/// What 2.1.346 leaves out of, or puts back into, the environment of every
/// child that runs user code (hooks and the shell tools): telemetry
/// exporter settings, this session's own plumbing, withheld credentials,
/// and the text encoding macOS changed before `main`.
pub(crate) fn scrub_child_env(child: &mut std::process::Command) {
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|key| key.starts_with("OTEL_")) {
            child.env_remove(&key);
        }
    }
    for key in ["CLAUDE_CODE_OTEL_DIAG_STDERR", "CLAUDE_CODE_PLUGIN_ATTRIBUTION", "CLAUDE_CODE_SKILL_ATTRIBUTION", "CLAUDE_SESSION_ID", "CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN"] {
        child.env_remove(key);
    }
    for name in crate::mcp::policy::hipaa_withheld_env() {
        child.env_remove(name);
    }
    for change in crate::sandbox::scrub::process_changes() {
        match change {
            crate::sandbox::scrub::Change::Remove(name) => { child.env_remove(name); }
            crate::sandbox::scrub::Change::Set(name, value) => { child.env(name, value); }
        }
    }
    #[cfg(target_os = "macos")]
    {
        static ORIGINAL_ENCODING: std::sync::LazyLock<std::io::Result<Option<std::ffi::OsString>>> = std::sync::LazyLock::new(original_cf_encoding);
        match &*ORIGINAL_ENCODING {
            Ok(Some(value)) => { child.env("__CF_USER_TEXT_ENCODING", value); }
            Ok(None) => { child.env_remove("__CF_USER_TEXT_ENCODING"); }
            Err(error) => eprintln!("Could not restore the hook's original macOS text encoding: {error}"),
        }
    }
}

fn hook_env(child: &mut std::process::Command, cwd: &std::path::Path, session_id: &str, effort: Option<&str>) {
    scrub_child_env(child);
    let attended = if ATTENDED.load(std::sync::atomic::Ordering::Relaxed) { "1" } else { "0" };
    child
        .env("CLAUDECODE", "1")
        .env("CLAUDE_CODE_SESSION_ID", session_id)
        .env("CLAUDE_CODE_CHILD_SESSION", "1")
        .env("CLAUDE_CODE_SESSION_ATTENDED", attended)
        .env("CLAUDE_PID", std::process::id().to_string())
        .env("CLAUDE_PROJECT_DIR", crate::platform::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf()));
    #[cfg(windows)]
    windows_child::apply(child, cwd, session_id, attended);
    if let Some(level) = effort {
        child.env("CLAUDE_EFFORT", level);
    }
    if let Some((socket, token)) = crate::peer::messaging_env() {
        child.env("CLAUDE_CODE_MESSAGING_SOCKET", socket).env("CLAUDE_CODE_MESSAGING_TOKEN", token);
    }
    if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        if let Ok((columns, rows)) = crossterm::terminal::size() {
            child.env("COLUMNS", columns.to_string()).env("LINES", rows.to_string());
        }
    }
}

// CoreFoundation changes this variable before main. The kernel's exec
// environment still distinguishes an inherited value (even empty) from none.
#[cfg(target_os = "macos")]
fn original_cf_encoding() -> std::io::Result<Option<std::ffi::OsString>> {
    if let Some(value) = crate::config::env_setting("__CF_USER_TEXT_ENCODING") {
        return Ok(Some(value.into()));
    }
    launch_env("__CF_USER_TEXT_ENCODING")
}

/// `name`'s value in the environment this process was started with, before
/// anything here (CoreFoundation, the session setup) changed it.
#[cfg(target_os = "macos")]
pub(crate) fn launch_env(name: &str) -> std::io::Result<Option<std::ffi::OsString>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, std::process::id() as libc::c_int];
    let mut size = 0;
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut bytes = vec![0u8; size];
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, bytes.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    bytes.truncate(size);
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid process argument buffer");
    let argc = i32::from_ne_bytes(bytes.get(..4).ok_or_else(invalid)?.try_into().unwrap());
    if argc < 1 {
        return Err(invalid());
    }
    let mut fields = bytes[4..].split(|byte| *byte == 0);
    fields.next().ok_or_else(invalid)?;
    fields.find(|field| !field.is_empty()).ok_or_else(invalid)?;
    for _ in 1..argc {
        fields.next().ok_or_else(invalid)?;
    }
    Ok(fields.take_while(|field| !field.is_empty()).find_map(|field| launch_env_value(field, name)))
}

#[cfg(target_os = "linux")]
pub(crate) fn launch_env(name: &str) -> std::io::Result<Option<std::ffi::OsString>> {
    let bytes = std::fs::read("/proc/self/environ")?;
    Ok(bytes.split(|byte| *byte == 0).find_map(|field| launch_env_value(field, name)))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn launch_env_value(field: &[u8], name: &str) -> Option<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt;
    let value = field.strip_prefix(name.as_bytes())?.strip_prefix(b"=")?;
    Some(std::ffi::OsString::from_vec(value.to_vec()))
}

fn session_id() -> String {
    std::env::var("CLAUDE_SESSION_ID").unwrap_or_default()
}

fn effort_of(payload: &Value) -> Option<String> {
    payload.pointer("/effort/level").and_then(Value::as_str).map(str::to_string)
}

pub(crate) fn plugin_var_misuse(hook: &crate::config::HookCommand) -> Option<String> {
    let root = hook.plugin_root.is_some() || hook.skill_root.is_some();
    [("CLAUDE_PLUGIN_ROOT", root), ("CLAUDE_PLUGIN_DATA", hook.plugin_data.is_some())]
        .into_iter()
        .find(|(name, set)| !set && hook.command.contains(&format!("${{{name}}}")))
        .map(|(name, _)| {
            if hook.skill_root.is_some() {
                return format!(
                    "Hook command references ${{{name}}} but only ${{CLAUDE_PLUGIN_ROOT}} is available for skill hooks (${{CLAUDE_PLUGIN_DATA}} is plugin-only). Command: {}",
                    hook.command
                );
            }
            format!(
                "Hook command references ${{{name}}} but the hook is not associated with a plugin. This variable is only available in hooks defined in a plugin's hooks/hooks.json file, not in settings.json. Command: {}",
                hook.command
            )
        })
        .or_else(|| {
            let names_option = std::iter::once(&hook.command).chain(hook.args.iter().flatten()).any(|text| text.contains("${user_config."));
            if !names_option {
                return None;
            }
            option_misuse(hook, &plugin_options(hook)?)
        })
}

fn plugin_options(hook: &crate::config::HookCommand) -> Option<serde_json::Map<String, Value>> {
    hook.plugin_root.as_ref()?;
    Some(crate::plugin_market::saved_options(hook.plugin_id.as_deref()?))
}

fn substitute_options(text: &str, options: &serde_json::Map<String, Value>) -> Result<String, String> {
    static OPTION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{user_config\.([^}]+)\}").expect("static regex"));
    let mut unset = None;
    let replaced = OPTION.replace_all(text, |caps: &regex::Captures| match options.get(&caps[1]) {
        Some(value) => js_string(value),
        None => {
            unset.get_or_insert_with(|| caps[1].to_string());
            caps[0].to_string()
        }
    });
    match unset {
        Some(key) => Err(format!(
            "Plugin option \"{key}\" isn't set. Open /plugin manage to configure it, or check that the plugin's userConfig schema declares \"{key}\"."
        )),
        None => Ok(replaced.into_owned()),
    }
}

fn option_misuse(hook: &crate::config::HookCommand, options: &serde_json::Map<String, Value>) -> Option<String> {
    match hook.args.as_deref() {
        None => {
            let substitutes = substitute_options(&hook.command, options).map_or(true, |out| out != hook.command);
            substitutes.then(|| {
                format!(
                    "Hook from plugin {} references ${{user_config.*}} in a shell-form command. The substituted value would be re-parsed by the shell. Use exec form instead \u{2014} {{\"command\": \"<executable>\", \"args\": [\"${{user_config.KEY}}\", ...]}} \u{2014} or read $CLAUDE_PLUGIN_OPTION_<KEY> from the hook's environment. Command: {}",
                    hook.plugin_id.as_deref().unwrap_or_default(),
                    hook.command
                )
            })
        }
        Some(args) => std::iter::once(&hook.command).chain(args).filter(|text| text.contains("${")).find_map(|text| substitute_options(text, options).err()),
    }
}

fn option_env(options: &serde_json::Map<String, Value>) -> Vec<(String, String)> {
    options
        .iter()
        .map(|(key, value)| {
            let name: String = key.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
            (format!("CLAUDE_PLUGIN_OPTION_{}", name.to_uppercase()), js_string(value))
        })
        .collect()
}

fn js_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => items.iter().map(|item| if item.is_null() { String::new() } else { js_string(item) }).collect::<Vec<_>>().join(","),
        Value::Number(number) => match number.as_f64() {
            Some(float) if float.fract() == 0.0 && float.abs() < 1e21 => format!("{}", float as i64),
            _ => number.to_string(),
        },
        Value::Object(_) => "[object Object]".into(),
        other => other.to_string(),
    }
}

const PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

type Progress<'a> = &'a mut (dyn FnMut(&str, &str, &str) + Send);

type ProgressLog = std::sync::Arc<parking_lot::Mutex<Vec<HookRecord>>>;

fn progress_reporter(log: ProgressLog, hook_id: &str, hook_name: &str, event: HookEvent) -> impl FnMut(&str, &str, &str) + Send {
    let (hook_id, hook_name) = (hook_id.to_string(), hook_name.to_string());
    move |stdout: &str, stderr: &str, output: &str| {
        log.lock().push(HookRecord {
            hook_id: hook_id.clone(),
            hook_name: hook_name.clone(),
            event: event.as_str().to_string(),
            kind: HookRecordKind::Progress,
            output: output.to_string(),
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
            ..Default::default()
        });
    }
}

const STDIO_QUIET: Duration = Duration::from_millis(500);
const STDIO_CAP: Duration = Duration::from_secs(10);

async fn run_to_end(child: &mut HookChild, input: &[u8], timeout: Duration, progress: Progress<'_>) -> (String, String, String, HookEnd, bool) {
    run_to_end_detecting(child, input, timeout, progress, Some(&mut false), None).await
}

async fn run_to_end_detecting(
    child: &mut HookChild,
    input: &[u8],
    timeout: Duration,
    progress: Progress<'_>,
    mut announced: Option<&mut bool>,
    stop: Option<&crate::hook_kinds::HookAbort>,
) -> (String, String, String, HookEnd, bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    if let Some(mut stdin) = child.child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = tokio::time::timeout_at(deadline, stdin.write_all(input)).await;
    }
    match read_interleaved(child, deadline, progress, announced.as_deref_mut(), stop).await {
        Ok((stdout, stderr, combined, Some(code), incomplete)) => (stdout, stderr, combined, HookEnd::Exited(code), incomplete),
        Ok((stdout, stderr, combined, None, _)) if announced.is_some_and(|value| *value) => (stdout, stderr, combined, HookEnd::Exited(0), false),
        Ok((stdout, stderr, combined, None, _)) => (stdout, stderr, combined, HookEnd::TimedOut(timeout), false),
        Err(error) => (String::new(), String::new(), String::new(), HookEnd::NotRun(error.to_string()), false),
    }
}

async fn finish_reading(child: &mut HookChild, timeout: Duration, progress: Progress<'_>) -> (String, String, String, HookEnd) {
    let deadline = tokio::time::Instant::now() + timeout;
    match read_interleaved(child, deadline, progress, None, None).await {
        Ok((stdout, stderr, combined, Some(code), _)) => (stdout, stderr, combined, HookEnd::Exited(code)),
        Ok((stdout, stderr, combined, None, _)) => (stdout, stderr, combined, HookEnd::TimedOut(timeout)),
        Err(error) => (String::new(), String::new(), String::new(), HookEnd::NotRun(error.to_string())),
    }
}

fn announces_async(stdout: &str) -> bool {
    let first = stdout.split('\n').next().unwrap_or("").trim();
    first.contains('}') && serde_json::from_str::<Value>(first).is_ok_and(|value| value.get("async") == Some(&Value::Bool(true)))
}

async fn read_interleaved(
    child: &mut HookChild,
    deadline: tokio::time::Instant,
    progress: Progress<'_>,
    mut announced: Option<&mut bool>,
    stop: Option<&crate::hook_kinds::HookAbort>,
) -> std::io::Result<(String, String, String, Option<i32>, bool)> {
    // The run's abort ends the hook as its deadline does.
    let stopped = async move {
        match stop {
            Some(stop) => stop.aborted().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(stopped);
    use tokio::io::AsyncReadExt;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let (mut out_pipe, mut err_pipe) = (child.child.stdout.take(), child.child.stderr.take());
    let (mut stdout, mut stderr, mut combined) = (Vec::new(), Vec::new(), Vec::new());
    let (mut out_buf, mut err_buf) = ([0u8; 8192], [0u8; 8192]);
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + PROGRESS_INTERVAL, PROGRESS_INTERVAL);
    let mut reported = 0usize;
    let mut timed_out = false;
    // The exit status and when it came, once the hook has exited; then the
    // end of the current quiet window and whether output came during it.
    let mut exited: Option<(i32, tokio::time::Instant)> = None;
    let mut quiet_until = deadline;
    let mut heard = false;
    // The first line is checked until a newline ends it or it parses.
    let mut checking_first_line = announced.is_some();
    while !timed_out && (out_pipe.is_some() || err_pipe.is_some()) {
        // Both ready at once: stdout first, as a sequential write would land.
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline), if exited.is_none() => timed_out = true,
            _ = &mut stopped, if exited.is_none() => timed_out = true,
            _ = tokio::time::sleep_until(quiet_until), if exited.is_some() => {
                let now = tokio::time::Instant::now();
                if !heard || exited.is_some_and(|(_, at)| now.duration_since(at) >= STDIO_CAP) {
                    break;
                }
                heard = false;
                quiet_until = now + STDIO_QUIET;
            },
            // The leader is reaped here, but its group stays killable while
            // the pipes settle: a run cancelled meanwhile still stops what
            // the hook left running.
            status = child.child.wait(), if exited.is_none() => {
                let now = tokio::time::Instant::now();
                exited = Some((status?.code().unwrap_or(1), now));
                quiet_until = now + STDIO_QUIET;
                heard = false;
            },
            read = async { out_pipe.as_mut().unwrap().read(&mut out_buf).await }, if out_pipe.is_some() => match read? {
                0 => out_pipe = None,
                n => {
                    heard = true;
                    stdout.extend_from_slice(&out_buf[..n]);
                    combined.extend_from_slice(&out_buf[..n]);
                    let chunk = &out_buf[..n];
                    if checking_first_line && (chunk.contains(&b'\n') || chunk.contains(&b'}')) {
                        let seen = text(&stdout);
                        let first = seen.split('\n').next().unwrap_or("");
                        if first.trim().contains('}') {
                            checking_first_line = false;
                            if announces_async(&seen) {
                                if let Some(flag) = announced.as_deref_mut() {
                                    *flag = true;
                                }
                                child.child.stdout = out_pipe;
                                child.child.stderr = err_pipe;
                                return Ok((seen, text(&stderr), text(&combined), None, false));
                            }
                        } else if chunk.contains(&b'\n') {
                            checking_first_line = false;
                        }
                    }
                }
            },
            read = async { err_pipe.as_mut().unwrap().read(&mut err_buf).await }, if err_pipe.is_some() => match read? {
                0 => err_pipe = None,
                n => {
                    heard = true;
                    stderr.extend_from_slice(&err_buf[..n]);
                    combined.extend_from_slice(&err_buf[..n]);
                }
            },
            _ = ticker.tick() => {
                // Output only grows, so its length says whether it changed.
                if combined.len() != reported {
                    reported = combined.len();
                    progress(&text(&stdout), &text(&stderr), &text(&combined));
                }
            },
        }
    }
    let incomplete = exited.is_some() && (out_pipe.is_some() || err_pipe.is_some());
    let code = match exited {
        Some((code, _)) => {
            #[cfg(unix)]
            {
                child.group = None;
            }
            Some(code)
        }
        None => match if timed_out {
            None
        } else {
            tokio::select! {
                waited = tokio::time::timeout_at(deadline, child.wait()) => waited.ok().transpose()?,
                _ = &mut stopped => None,
            }
        } {
            Some(status) => Some(status.code().unwrap_or(1)),
            None => {
                child.kill();
                child.wait().await?;
                None
            }
        },
    };
    Ok((text(&stdout), text(&stderr), text(&combined), code, incomplete))
}

pub async fn run_simple(
    command: &str,
    cwd: &PathBuf,
    stdin: Option<&Value>,
) -> Result<(i32, String, String)> {
    let mut child = match crate::platform::shell::bash_hook_shell(&crate::tools::bash::prefixed(command)) {
        Ok(child) => tokio::process::Command::from(child),
        Err(crate::platform::shell::BashMissing) => anyhow::bail!(git_bash_missing(command)),
    };
    child
        .current_dir(cwd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut spawned = HookChild::spawn(&mut child)?;
    if let (Some(mut pipe), Some(value)) = (spawned.child.stdin.take(), stdin) {
        use tokio::io::AsyncWriteExt;
        let _ = pipe.write_all(value.to_string().as_bytes()).await;
    }
    let output = spawned.output().await?;
    Ok((
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    ))
}

pub(crate) fn git_bash_missing(command: &str) -> String {
    format!(
        "Hook \"{command}\" requires bash but Git Bash was not found. {}, or {}.",
        crate::platform::shell::INSTALL_GIT,
        crate::platform::shell::PUT_PROGRAM_IN_COMMAND
    )
}

pub struct SettingsCommandExit {
    pub stdout: String,
    pub stderr: String,
    pub status: Option<i32>,
    pub not_run: Option<String>,
}

pub async fn run_settings_command(
    command: &str,
    cwd: &Path,
    project_dir: &Path,
    session_id: &str,
    effort: Option<&str>,
    input: &str,
    timeout: Duration,
) -> SettingsCommandExit {
    let mut child = match crate::platform::shell::bash_hook_shell(&crate::tools::bash::prefixed(command)) {
        Ok(child) => tokio::process::Command::from(child),
        Err(crate::platform::shell::BashMissing) => {
            return SettingsCommandExit { stdout: String::new(), stderr: String::new(), status: None, not_run: Some(git_bash_missing(command)) };
        }
    };
    child
        .current_dir(cwd)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    hook_env(child.as_std_mut(), project_dir, session_id, effort);
    #[cfg(windows)]
    windows_bash::prepare(&mut child, command, true);
    let mut spawned = match HookChild::spawn(&mut child) {
        Ok(spawned) => spawned,
        Err(error) => {
            return SettingsCommandExit { stdout: String::new(), stderr: String::new(), status: None, not_run: Some(error.to_string()) };
        }
    };
    let mut quiet = |_: &str, _: &str, _: &str| {};
    let (stdout, stderr, _, end, _) = run_to_end(&mut spawned, format!("{input}\n").as_bytes(), timeout, &mut quiet).await;
    #[cfg(windows)]
    if matches!(end, HookEnd::Exited(_)) {
        windows_bash::completed(command, false);
    }
    let (status, not_run) = match end {
        HookEnd::Exited(code) => (Some(code), None),
        HookEnd::TimedOut(_) => (None, None),
        HookEnd::NotRun(reason) | HookEnd::SpawnFailed(reason) => (None, Some(reason)),
        HookEnd::Answer(_) => unreachable!("a command hook never answers"),
    };
    SettingsCommandExit { stdout, stderr, status, not_run }
}

#[cfg(test)]
mod presentation_tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn prompt_hook_receives_newline_terminated_json() {
        let hooks: Hooks = serde_json::from_value(json!({
            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "cat"}]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, std::env::temp_dir(), true);
        let payload = json!({"session_id": "fixture", "prompt": "synthetic"});
        let run = runner.run_event(HookEvent::UserPromptSubmit, None, "test", &payload).await;
        let response = run.records.iter().find(|record| record.kind == HookRecordKind::Response).unwrap();
        assert_eq!(response.stdout, format!("{payload}\n"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn running_hook_reports_its_output_once_a_second_while_it_grows() {
        let hooks: Hooks = serde_json::from_value(json!({
            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "echo first; sleep 1.5; echo second >&2"}]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, std::env::temp_dir(), true);
        let run = runner.run_event(HookEvent::UserPromptSubmit, None, "test", &json!({})).await;
        let kinds: Vec<_> = run.records.iter().map(|record| record.kind).collect();
        assert_eq!(kinds, [HookRecordKind::Started, HookRecordKind::Progress, HookRecordKind::Response]);
        let progress = run.records[1].stream_event("session");
        assert_eq!(progress["subtype"], "hook_progress");
        assert_eq!((progress["stdout"].as_str(), progress["stderr"].as_str(), progress["output"].as_str()), (Some("first\n"), Some(""), Some("first\n")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_start_instructions_are_read_after_the_hook_changes_directory() {
        let root = crate::util::test_kit::scratch("session-start").canonicalize().unwrap();
        let cwd = root.join("child");
        std::fs::create_dir(&cwd).unwrap();
        let hooks: Hooks = serde_json::from_value(json!({
            "SessionStart": [{"hooks": [{"type":"command", "command":"printf '%s' \"$CLAUDE_PROJECT_DIR\" > CLAUDE.md"}]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, root.clone(), true);
        runner.set_cwd(cwd.clone());
        let payload = json!({"session_id":"fixture"});
        runner.run_streamed(HookEvent::SessionStart, None, &payload, &mut |_| {}).await;
        let files = crate::config::collect_memory(&cwd, false);
        assert!(files.iter().any(|file| file.path == cwd.join("CLAUDE.md") && file.text.trim() == root.to_string_lossy()));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_hooks_receive_newline_terminated_json() {
        let hooks: Hooks = serde_json::from_value(json!({
            "SessionStart": [{"hooks": [{"type": "command", "command": "cat"}]}],
            "SessionEnd": [{"hooks": [{"type": "command", "command": "IFS= read -r line || exit 2"}]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, std::env::temp_dir(), true);
        let payload = json!({"session_id": "fixture"});
        let mut records = Vec::new();
        runner.run_streamed(HookEvent::SessionStart, None, &payload, &mut |record| records.push(record)).await;
        let response = records.iter().find(|record| record.kind == HookRecordKind::Response).unwrap();
        assert_eq!(response.stdout, format!("{payload}\n"));
        let outcome = runner.run_payload(HookEvent::SessionEnd, None, &payload).await;
        assert!(!outcome.blocked);
        assert!(outcome.messages.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worktree_hook_receives_newline_terminated_json() {
        let hooks: Hooks = serde_json::from_value(json!({
            "WorktreeCreate": [{"hooks": [{"type": "command", "command": "IFS= read -r line || exit 2; printf /fixture"}]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, std::env::temp_dir(), true);
        assert_eq!(runner.run_worktree(HookEvent::WorktreeCreate, "fixture", "session", "").await.unwrap(), "/fixture");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_prompt_hook_kills_background_descendant_after_shell_exits() {
        let dir = std::env::temp_dir().join(format!("hook-cancel-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let command = "(echo ready > ready; sleep 2; echo leaked > marker) & exit 0";
        let hooks: Hooks = serde_json::from_value(json!({
            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": command}]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, dir.clone(), true);
        let task = tokio::spawn(async move {
            runner.run_event(HookEvent::UserPromptSubmit, None, "test", &json!({})).await
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !dir.join("ready").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        tokio::time::sleep(Duration::from_millis(2300)).await;
        assert!(!dir.join("marker").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_worktree_hooks_stops_descendants() {
        for event in [HookEvent::WorktreeCreate, HookEvent::WorktreeRemove] {
            let dir = std::env::temp_dir().join(format!("worktree-hook-cancel-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            let mut config = json!({});
            config[event.as_str()] = json!([{"hooks": [{
                "type": "command",
                "command": "(echo ready > ready; sleep 2; echo leaked > marker) & wait"
            }]}]);
            let hooks: Hooks = serde_json::from_value(config).unwrap();
            let runner = HookRunner::new(hooks, dir.clone(), true);
            let task = tokio::spawn(async move {
                runner.run_worktree(event, "test", "session", "").await
            });
            tokio::time::timeout(Duration::from_secs(5), async {
                while !dir.join("ready").exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.unwrap();
            task.abort();
            assert!(matches!(task.await, Err(error) if error.is_cancelled()));
            tokio::time::sleep(Duration::from_millis(2300)).await;
            assert!(!dir.join("marker").exists());
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prompt_hook_timeout_kills_background_descendant() {
        let dir = std::env::temp_dir().join(format!("hook-timeout-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let hooks: Hooks = serde_json::from_value(json!({
            "UserPromptSubmit": [{"hooks": [{
                "type": "command",
                "command": "(echo ready > ready; sleep 2; echo leaked > marker) & wait",
                "timeout": 1
            }]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, dir.clone(), true);
        let run = runner.run_event(HookEvent::UserPromptSubmit, None, "test", &json!({})).await;
        assert!(dir.join("ready").exists());
        let response = run.records.iter().find(|record| record.kind == HookRecordKind::Response).unwrap();
        assert_eq!((response.outcome.as_str(), response.exit_code), ("cancelled", Some(1)));
        let cancelled = &run.attachments[0].attachment;
        assert_eq!(cancelled["type"], "hook_cancelled");
        assert_eq!(cancelled["timedOut"], true);
        assert_eq!(cancelled["timeoutMs"], 1000);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!dir.join("marker").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prompt_hooks_ignore_matchers_and_skip_unrunnable_hooks() {
        let hooks: Hooks = serde_json::from_value(json!({
            "UserPromptSubmit": [
                {"matcher": "DoesNotMatch", "hooks": [{"type": "command", "command": "first"}]},
                {"hooks": [
                    {"type": "prompt", "command": "not-a-command"},
                    {"type": "command", "command": "  "},
                    {"type": "command", "command": "second"}
                ]}
            ],
            "PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "tool"}]}]
        })).unwrap();
        let runner = HookRunner::new(hooks.clone(), PathBuf::new(), true);
        assert_eq!(runner.eligible_commands(HookEvent::UserPromptSubmit, None).map(|hook| hook.command).collect::<Vec<_>>(), ["first", "second"]);
        assert_eq!(runner.eligible_commands(HookEvent::PreToolUse, Some("Read")).count(), 0);
        assert_eq!(runner.eligible_commands(HookEvent::PreToolUse, Some("Write")).count(), 1);
        assert_eq!(HookRunner::new(hooks, PathBuf::new(), false).eligible_commands(HookEvent::UserPromptSubmit, None).count(), 0);
    }

    #[test]
    fn session_end_bound_follows_the_longest_settings_hook_within_limits() {
        let bound = |timeouts: &[(Option<f64>, bool)]| {
            let hooks = timeouts.iter().map(|(timeout, plugin)| crate::config::HookCommand {
                kind: "command".into(),
                command: "true".into(),
                timeout: *timeout,
                plugin_root: plugin.then(|| PathBuf::from("/plugin")),
                ..Default::default()
            }).collect();
            session_end_bound(&Hooks { session_end: vec![HookMatcher { matcher: None, hooks }], ..Default::default() })
        };
        assert_eq!(bound(&[(None, false)]), Duration::from_millis(1500));
        assert_eq!(bound(&[(Some(30.0), false), (Some(5.0), false)]), Duration::from_secs(30));
        assert_eq!(bound(&[(Some(120.0), false)]), Duration::from_secs(60));
        assert_eq!(bound(&[(Some(1.0), false), (Some(40.0), true)]), Duration::from_millis(1500));
        assert_eq!(bound(&[(Some(2.5), false)]), Duration::from_millis(2500));
    }

    #[test]
    fn model_hooks_share_the_sessions_seats_and_a_short_timeout_counts_as_a_second() {
        let hook = |kind: &str, timeout: f64| {
            serde_json::from_value::<crate::config::HookCommand>(json!({"type": kind, "prompt": "check", "command": "true", "timeout": timeout})).unwrap()
        };
        assert_eq!(hook_timeout(&hook("prompt", 0.25), HookEvent::Stop), Duration::from_secs(1));
        assert_eq!(hook_timeout(&hook("agent", 0.5), HookEvent::Stop), Duration::from_secs(1));
        assert_eq!(hook_timeout(&hook("prompt", 2.5), HookEvent::Stop), Duration::from_millis(2500));
        assert_eq!(hook_timeout(&hook("command", 0.5), HookEvent::Stop), Duration::from_millis(500));
        if std::env::var_os("MODEL_HOOK_SEATS_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "hooks::presentation_tests::model_hooks_share_the_sessions_seats_and_a_short_timeout_counts_as_a_second"])
                .env("MODEL_HOOK_SEATS_CHILD", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let seated = MODEL_HOOK_SEATS.acquire_many(24).await.unwrap();
            let started = std::time::Instant::now();
            assert_eq!(seated_model_hook(Duration::from_millis(200), Duration::from_secs(60), async { 1 }).await, 1);
            assert!(started.elapsed() >= Duration::from_millis(200), "it waited its event's timeout for a seat");
            assert_eq!(OVERDUE_MODEL_HOOK_SEATS.available_permits(), 12, "the overdue seat went back");
            let overdue = OVERDUE_MODEL_HOOK_SEATS.acquire_many(12).await.unwrap();
            let waiting = tokio::spawn(seated_model_hook(Duration::from_millis(50), Duration::from_secs(60), async { 2 }));
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(!waiting.is_finished(), "every seat is held");
            drop(overdue);
            assert_eq!(waiting.await.unwrap(), 2);
            drop(seated);
            let started = std::time::Instant::now();
            assert_eq!(seated_model_hook(Duration::from_secs(30), Duration::from_secs(60), async { 3 }).await, 3);
            assert!(started.elapsed() < Duration::from_secs(5), "a free seat is taken at once");
        });
    }

    #[test]
    fn plain_tool_names_match_exactly_and_regexes_search() {
        let tool = |pattern: &str, name: &str| matcher_matches(HookEvent::PreToolUse, Some(pattern), Some(name), None);
        assert!(tool("Bash", "Bash"));
        assert!(!tool("Bash", "BashOutput"));
        assert!(tool("Bash.*", "BashOutput"));
        assert!(tool("Edit|Write", "Write"));
        assert!(tool("Edit, Write", "Write"));
        assert!(!tool("Edi", "Edit"));
        assert!(tool("Task", "Agent"));
        assert!(!tool("Agent", "Task"));
        assert!(tool("^Ta.k$", "Agent"));
        assert!(tool("KillShell|Read", "TaskStop"));
        assert!(!tool("(", "("));
        assert!(tool("*", "Anything"));
        assert!(tool("", "Anything"));
        assert!(!matcher_matches(HookEvent::Stop, Some("Edit, Write"), Some("Write"), None));
        assert!(matcher_matches(HookEvent::Stop, Some("Anything"), None, None));
    }

    #[test]
    fn artifact_actions_answer_their_sub_tool_names() {
        let input = json!({"action": "read_db"});
        let tool = |pattern: &str| matcher_matches(HookEvent::PreToolUse, Some(pattern), Some("Artifact"), Some(&input));
        assert!(tool("ArtifactData"));
        assert!(tool("^(ArtifactData)$"));
        assert!(!tool("ArtifactCheck"));
        assert!(!tool("Artifact.+"));
    }

    #[test]
    fn matchers_take_the_query_the_event_reads_from_its_input() {
        let hooks: Hooks = serde_json::from_value(json!({
            "SessionStart": [
                {"matcher": "startup", "hooks": [{"type": "command", "command": "startup"}]},
                {"matcher": "resume", "hooks": [{"type": "command", "command": "resume"}]}
            ],
            "Stop": [{"matcher": "Unrelated", "hooks": [{"type": "command", "command": "stop"}]}],
            "SubagentStop": [{"matcher": "Explore", "hooks": [{"type": "command", "command": "explore"}]}]
        })).unwrap();
        let names = |event: HookEvent, payload: Value| matching(&hooks, event, event.query(&payload), None, &std::collections::HashSet::new()).map(|hook| hook.command.clone()).collect::<Vec<_>>();
        assert_eq!(names(HookEvent::SessionStart, json!({"source": "startup"})), ["startup"]);
        assert_eq!(names(HookEvent::Stop, json!({})), ["stop"]);
        assert_eq!(names(HookEvent::SubagentStop, json!({"agent_type": "general-purpose"})), Vec::<String>::new());
        assert_eq!(names(HookEvent::SubagentStop, json!({"agent_type": "Explore"})), ["explore"]);
    }

    #[test]
    fn config_change_matchers_take_the_source() {
        let hooks: Hooks = serde_json::from_value(json!({
            "ConfigChange": [
                {"matcher": "project_settings|local_settings", "hooks": [{"type": "command", "command": "words"}]},
                {"matcher": "project", "hooks": [{"type": "command", "command": "partial"}]},
                {"matcher": "^user_.*", "hooks": [{"type": "command", "command": "regex"}]},
                {"matcher": "*", "hooks": [{"type": "command", "command": "all"}]}
            ]
        })).unwrap();
        let runner = HookRunner::new(hooks, PathBuf::new(), true);
        let run = |source| runner.eligible_commands(HookEvent::ConfigChange, Some(source)).map(|hook| hook.command).collect::<Vec<_>>();
        assert_eq!(run("project_settings"), ["words", "all"]);
        assert_eq!(run("user_settings"), ["regex", "all"]);
    }

    #[test]
    fn model_switch_matchers_name_models_without_their_window() {
        let hooks: Hooks = serde_json::from_value(json!({
            "PreModelSwitch": [
                {"matcher": "claude-opus-4-7[1m]|claude-sonnet-4-6", "hooks": [{"type": "command", "command": "named"}]},
                {"matcher": "[1m]", "hooks": [{"type": "command", "command": "suffix-only"}]},
                {"matcher": "claude-haiku-4-5", "hooks": [{"type": "command", "command": "other"}]}
            ]
        })).unwrap();
        let runner = HookRunner::new(hooks, PathBuf::new(), true);
        let run = |model| runner.eligible_commands(HookEvent::PreModelSwitch, Some(model)).map(|hook| hook.command).collect::<Vec<_>>();
        assert_eq!(run("claude-opus-4-7"), ["named"]);
        assert_eq!(run("claude-sonnet-4-6"), ["named"]);
        assert_eq!(strip_context_window("opus[1M] , sonnet[2m]"), "opus , sonnet");
        assert_eq!(strip_context_window("[1m]x|y"), "[1m]x|y");
        assert_eq!(strip_context_window(" [1m] "), " [1m] ");
    }

    #[test]
    fn completed_hook_status_releases_the_pending_slot() {
        let runner = HookRunner::new(Hooks::default(), PathBuf::new(), true);
        for (id, message) in [("first", "First work"), ("second", "Second work")] {
            runner.active_statuses.lock().push(ActiveHookStatus {
                id: id.into(), event: HookEvent::UserPromptSubmit, message: message.into(),
            });
        }
        assert_eq!(runner.status_message(HookEvent::UserPromptSubmit).as_deref(), Some("First work"));
        drop(HookStatusGuard { id: "first".into(), statuses: runner.active_statuses.clone() });
        assert_eq!(runner.status_message(HookEvent::UserPromptSubmit).as_deref(), Some("Second work"));
        drop(HookStatusGuard { id: "second".into(), statuses: runner.active_statuses.clone() });
        assert!(runner.status_message(HookEvent::UserPromptSubmit).is_none());
    }

    #[test]
    fn a_success_without_stdout_is_not_recorded() {
        for (event, stdout, stderr, expected) in [
            (HookEvent::UserPromptSubmit, "", "", false),
            (HookEvent::UserPromptSubmit, "output", "", true),
            (HookEvent::UserPromptSubmit, "", "warning", false),
            (HookEvent::PreToolUse, "", "", false),
        ] {
            let mut run = HookRun::default();
            let mut strictest = None;
            interpret_exit(&mut run, &mut strictest, event, "fixture", "id", HookExit { host: false,
                command: "fixture".into(), label: "fixture".into(), stdout: stdout.into(), stderr: stderr.into(),
                end: HookEnd::Exited(0), duration_ms: 0, plugin_id: None, marks: ExitMarks::default(),
            });
            assert_eq!(!run.attachments.is_empty(), expected);
        }
    }

    #[test]
    fn cleared_goal_cannot_block_a_turn_when_its_check_returns() {
        let prompt = uuid::Uuid::new_v4().to_string();
        add_session_stop_prompt(&prompt);
        remove_session_stop_prompt(&prompt);
        for from_session in [true, false] {
            let mut run = HookRun::default();
            interpret_answer(&mut run, &mut None, HookEvent::Stop, "Stop", "", "check".into(), 1, false,
                ExitMarks::default(), Answer::Judged {
                    judgement: crate::hook_kinds::Judgement::Unmet { reason: Some("pending".into()), command: "check".into() },
                    prompt: prompt.clone(), agent: false, continue_on_block: false, from_session,
                });
            assert_eq!(run.blockings.is_empty(), from_session);
        }
    }

    #[test]
    fn json_exit_two_keeps_its_success_unless_the_answer_blocks() {
        for (stdout, records) in [
            (r#"{"systemMessage":"notice"}"#, vec!["hook_success", "hook_system_message"]),
            (r#"{"decision":"block","reason":"no","systemMessage":"notice"}"#, vec!["hook_system_message"]),
        ] {
            let mut run = HookRun::default();
            let mut strictest = None;
            interpret_exit(&mut run, &mut strictest, HookEvent::PreToolUse, "PreToolUse:Bash", "id", HookExit { host: false,
                command: "fixture".into(), label: "fixture".into(), stdout: stdout.into(), stderr: "why".into(),
                end: HookEnd::Exited(2), duration_ms: 0, plugin_id: None, marks: ExitMarks::default(),
            });
            assert!(run.blocking.is_some());
            assert_eq!(run.attachments.iter().map(|item| item.attachment["type"].as_str().unwrap()).collect::<Vec<_>>(), records);
            if let Some(success) = run.attachments.iter().find(|item| item.attachment["type"] == "hook_success") {
                assert_eq!(success.attachment["exitCode"], 2);
            }
        }
    }

    #[test]
    fn post_tool_stop_records_only_the_stop() {
        let mut run = HookRun::default();
        let mut strictest = None;
        interpret_exit(&mut run, &mut strictest, HookEvent::PostToolUse, "PostToolUse:Bash", "id", HookExit { host: false,
            command: "fixture".into(), label: "fixture".into(),
            stdout: r#"{"continue":false,"decision":"block","reason":"no","systemMessage":"notice"}"#.into(),
            stderr: String::new(), end: HookEnd::Exited(0), duration_ms: 0, plugin_id: None, marks: ExitMarks::default(),
        });
        assert!(run.prevent_continuation && run.blocking.is_none() && run.system_messages.is_empty());
        assert_eq!(run.attachments.len(), 1);
        assert_eq!(run.attachments[0].attachment["type"], "hook_stopped_continuation");
        assert_eq!(run.attachments[0].attachment["message"], "Execution stopped by PostToolUse hook");
    }

    #[test]
    fn stop_block_is_a_record_only_when_its_json_decides_it() {
        for (stdout, code, records) in [
            (r#"{"decision":"block","reason":"keep going"}"#, 0, vec!["hook_blocking_error"]),
            ("", 2, vec![]),
        ] {
            let mut run = HookRun::default();
            let mut strictest = None;
            interpret_exit(&mut run, &mut strictest, HookEvent::Stop, "Stop", "run", HookExit { host: false,
                command: "fixture".into(), label: "fixture".into(), stdout: stdout.into(), stderr: "why".into(),
                end: HookEnd::Exited(code), duration_ms: 0, plugin_id: None, marks: ExitMarks::default(),
            });
            assert!(run.blocking.is_some());
            assert_eq!(run.attachments.iter().map(|item| item.attachment["type"].as_str().unwrap()).collect::<Vec<_>>(), records);
            if code == 0 {
                assert_eq!(run.attachments[0].rendered.as_deref(), Some("Stop hook blocking error from command: \"fixture\": keep going"));
            }
        }
    }

    #[test]
    fn prompt_hook_reports_mismatched_event_name_once_per_command() {
        let command = format!("fixture-{}", uuid::Uuid::new_v4());
        let answer = || {
            let mut run = HookRun::default();
            let mut strictest = None;
            interpret_exit(&mut run, &mut strictest, HookEvent::UserPromptSubmit, "UserPromptSubmit", "id", HookExit { host: false,
                command: command.clone(),
                label: command.clone(),
                stdout: r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"NOPE"}}"#.into(),
                stderr: String::new(), end: HookEnd::Exited(0), duration_ms: 0, plugin_id: None, marks: ExitMarks::default(),
            });
            run
        };
        let run = answer();
        assert_eq!(run.attachments.len(), 1);
        let attachment = &run.attachments[0].attachment;
        assert_eq!(attachment["type"], "hook_non_blocking_error");
        assert_eq!(attachment["stderr"], "Failed to run: Hook returned incorrect event name: expected 'UserPromptSubmit' but got 'PreToolUse'. Full stdout: {\n  \"hookSpecificOutput\": {\n    \"hookEventName\": \"PreToolUse\",\n    \"additionalContext\": \"NOPE\"\n  }\n}");
        assert_eq!(attachment["stdout"], "");
        assert_eq!(attachment["exitCode"], 1);
        assert!(run.contexts.is_empty());
        assert!(answer().attachments.is_empty());
    }

    #[test]
    fn mismatched_prompt_event_does_not_bypass_stop_decisions() {
        for (stdout, blocks) in [
            (r#"{"decision":"block","reason":"blocked","hookSpecificOutput":{"hookEventName":"PreToolUse"}}"#, true),
            (r#"{"continue":false,"hookSpecificOutput":{"hookEventName":"PreToolUse"}}"#, false),
        ] {
            let mut run = HookRun::default();
            let mut strictest = None;
            interpret_exit(&mut run, &mut strictest, HookEvent::UserPromptSubmit, "UserPromptSubmit", "id", HookExit { host: false,
                command: "fixture".into(), label: "fixture".into(), stdout: stdout.into(),
                stderr: String::new(), end: HookEnd::Exited(0), duration_ms: 0, plugin_id: None, marks: ExitMarks::default(),
            });
            if blocks {
                assert!(run.blocking.is_some());
            } else {
                assert!(run.prevent_continuation);
            }
        }
    }

    #[test]
    fn structured_context_has_an_independent_identity() {
        let mut run = HookRun::default();
        let mut strictest = None;
        let system_id = uuid::Uuid::new_v4().to_string();
        interpret_exit(&mut run, &mut strictest, HookEvent::UserPromptSubmit, "UserPromptSubmit", &system_id, HookExit { host: false,
            command: "fixture".into(), label: "fixture".into(),
            stdout: json!({"systemMessage":"notice","hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"context"}}).to_string(),
            stderr: String::new(), end: HookEnd::Exited(0), duration_ms: 0, plugin_id: None, marks: ExitMarks::default(),
        });
        let system = run.attachments.iter().find(|item| item.attachment["type"] == "hook_system_message").unwrap();
        let context = run.attachments.iter().find(|item| item.attachment["type"] == "hook_additional_context").unwrap();
        assert_eq!(system.attachment["toolUseID"], system_id);
        let context_id = context.attachment["toolUseID"].as_str().unwrap().strip_prefix("hook-").unwrap();
        assert_ne!(context_id, system_id);
        assert!(uuid::Uuid::parse_str(context_id).is_ok());
    }
}

#[cfg(test)]
mod hook_option_tests {
    use super::*;

    #[test]
    fn a_permission_request_counts_as_auto_mode_behind_plan_only_while_auto_judges_plan() {
        assert!(asked_in_auto_mode(&json!({"permission_mode": "auto"}), || unreachable!()));
        assert!(asked_in_auto_mode(&json!({"permission_mode": "plan"}), || true));
        assert!(!asked_in_auto_mode(&json!({"permission_mode": "plan"}), || false));
        assert!(!asked_in_auto_mode(&json!({"permission_mode": "default"}), || unreachable!()));
        let kept = without_rule_grants(&[
            json!({"type": "addRules", "behavior": "allow", "rules": [{"toolName": "Bash"}]}),
            json!({"type": "replaceRules", "behavior": "deny", "rules": [{"toolName": "Write"}]}),
            json!({"type": "removeRules", "behavior": "ask", "rules": [{"toolName": "Edit"}]}),
            json!({"type": "addDirectories", "directories": ["/w"]}),
        ]);
        assert_eq!(
            kept,
            Some(vec![
                json!({"type": "addRules", "behavior": "deny", "rules": [{"toolName": "Write"}]}),
                json!({"type": "addDirectories", "directories": ["/w"]}),
            ])
        );
    }

    #[test]
    fn plugin_options_reach_hooks_safely() {
        let options = json!({"api-key": "s3cr3t", "port": 8080, "flags": ["a", null, "b"], "on": true}).as_object().unwrap().clone();
        let mut env = option_env(&options);
        env.sort();
        assert_eq!(
            env,
            vec![
                ("CLAUDE_PLUGIN_OPTION_API_KEY".to_string(), "s3cr3t".to_string()),
                ("CLAUDE_PLUGIN_OPTION_FLAGS".to_string(), "a,,b".to_string()),
                ("CLAUDE_PLUGIN_OPTION_ON".to_string(), "true".to_string()),
                ("CLAUDE_PLUGIN_OPTION_PORT".to_string(), "8080".to_string()),
            ]
        );

        let shell = crate::config::HookCommand { kind: "command".into(), command: "curl -H ${user_config.api-key}".into(), plugin_id: Some("tool@market".into()), ..Default::default() };
        assert_eq!(
            option_misuse(&shell, &options).as_deref(),
            Some("Hook from plugin tool@market references ${user_config.*} in a shell-form command. The substituted value would be re-parsed by the shell. Use exec form instead \u{2014} {\"command\": \"<executable>\", \"args\": [\"${user_config.KEY}\", ...]} \u{2014} or read $CLAUDE_PLUGIN_OPTION_<KEY> from the hook's environment. Command: curl -H ${user_config.api-key}")
        );
        let plain = crate::config::HookCommand { command: "echo $CLAUDE_PLUGIN_OPTION_PORT".into(), ..shell.clone() };
        assert_eq!(option_misuse(&plain, &options), None);

        let exec = crate::config::HookCommand { command: "curl".into(), args: Some(vec!["--port=${user_config.port}".into()]), ..shell.clone() };
        assert_eq!(option_misuse(&exec, &options), None);
        assert_eq!(substitute_options("--port=${user_config.port}", &options).unwrap(), "--port=8080");
        let unset = crate::config::HookCommand { args: Some(vec!["${user_config.missing}".into()]), ..exec };
        assert_eq!(
            option_misuse(&unset, &options).as_deref(),
            Some("Plugin option \"missing\" isn't set. Open /plugin manage to configure it, or check that the plugin's userConfig schema declares \"missing\".")
        );
    }

    #[test]
    fn if_rules_judge_only_tool_calls() {
        let git = json!({"command": "git status"});
        let npm = json!({"command": "npm test"});
        fn holds(event: HookEvent, tool: Option<&str>, input: Option<&Value>, rule: &str) -> bool {
            if_condition(event, tool, input, rule) == IfMatch::Holds
        }
        assert!(holds(HookEvent::PreToolUse, Some("Bash"), Some(&git), "Bash(git *)"));
        assert!(!holds(HookEvent::PreToolUse, Some("Bash"), Some(&npm), "Bash(git *)"));
        assert!(holds(HookEvent::PostToolUse, Some("Bash"), Some(&npm), "Bash"));
        assert!(!holds(HookEvent::PreToolUse, Some("Write"), Some(&json!({"file_path": "/x"})), "Bash"));
        assert!(holds(HookEvent::PreToolUse, Some("Agent"), Some(&json!({})), "Task"));
        assert!(!holds(HookEvent::Stop, None, None, "Bash"));
        assert!(!holds(HookEvent::UserPromptSubmit, None, None, "Bash(git *)"));
    }

    #[test]
    fn a_single_segment_folder_rule_names_only_the_working_directory_folder() {
        let cwd = std::env::current_dir().unwrap();
        let read = |path: std::path::PathBuf| json!({"file_path": path.to_string_lossy()});
        let top = read(cwd.join("docs/a.md"));
        let deep = read(cwd.join("sub/docs/a.md"));
        let judge = |input: &Value, rule: &str| if_condition(HookEvent::PreToolUse, Some("Read"), Some(input), rule);
        assert_eq!(judge(&top, "Read(docs/**)"), IfMatch::Holds);
        assert_eq!(judge(&deep, "Read(docs/**)"), IfMatch::Fails);
        assert_eq!(judge(&deep, "Read(**/docs/**)"), IfMatch::Holds);
    }

    #[test]
    fn matching_leaves_out_hooks_whose_rule_fails_and_spent_once_hooks() {
        let hooks: Hooks = serde_json::from_value(json!({
            "PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": "git-only", "if": "Bash(git *)"},
                {"type": "command", "command": "always"},
                {"type": "command", "command": "one-shot", "once": true}
            ]}],
            "Stop": [{"hooks": [{"type": "command", "command": "ruled", "if": "Bash"}, {"type": "command", "command": "plain"}]}]
        })).unwrap();
        let names = |event: HookEvent, query: Option<&str>, input: Option<&Value>, spent: &std::collections::HashSet<String>| {
            matching(&hooks, event, query, input, spent).map(|hook| hook.command.clone()).collect::<Vec<_>>()
        };
        let none = std::collections::HashSet::new();
        let git = json!({"command": "git push"});
        let npm = json!({"command": "npm test"});
        assert_eq!(names(HookEvent::PreToolUse, Some("Bash"), Some(&git), &none), ["git-only", "always", "one-shot"]);
        assert_eq!(names(HookEvent::PreToolUse, Some("Bash"), Some(&npm), &none), ["always", "one-shot"]);
        let one_shot = crate::config::HookCommand { kind: "command".into(), command: "one-shot".into(), once: Some(true), ..Default::default() };
        let spent = std::collections::HashSet::from([once_key(HookEvent::PreToolUse, &one_shot)]);
        assert_eq!(names(HookEvent::PreToolUse, Some("Bash"), Some(&npm), &spent), ["always"]);
        assert_eq!(names(HookEvent::Stop, None, None, &none), ["plain"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_once_hook_runs_until_it_succeeds() {
        let dir = std::env::temp_dir().join(format!("hook-once-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let hooks: Hooks = serde_json::from_value(json!({
            "UserPromptSubmit": [{"hooks": [
                {"type": "command", "command": "echo x >> ok-runs", "once": true},
                {"type": "command", "command": "echo x >> failed-runs; exit 1", "once": true}
            ]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, dir.clone(), true);
        for _ in 0..3 {
            runner.run_event(HookEvent::UserPromptSubmit, None, "test", &json!({})).await;
        }
        let count = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap().lines().count();
        assert_eq!((count("ok-runs"), count("failed-runs")), (1, 3));
        let scoped = runner.scoped(Hooks::default());
        scoped.run_event(HookEvent::UserPromptSubmit, None, "test", &json!({})).await;
        assert_eq!(count("ok-runs"), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_form_spawns_without_a_shell_and_substitutes_each_element() {
        let dir = crate::platform::canonicalize(std::env::temp_dir()).unwrap().join(format!("hook-exec-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let hooks: Hooks = serde_json::from_value(json!({
            "UserPromptSubmit": [{"hooks": [{
                "type": "command",
                "command": "printf",
                "args": ["%s|%s|%s", "${CLAUDE_PROJECT_DIR}/x", "a b", "$HOME"]
            }]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, dir.clone(), true);
        runner.set_cwd(dir.parent().unwrap().to_path_buf());
        let run = runner.run_event(HookEvent::UserPromptSubmit, None, "test", &json!({})).await;
        let response = run.records.iter().find(|record| record.kind == HookRecordKind::Response).unwrap();
        assert_eq!(response.stdout, format!("{}/x|a b|$HOME", dir.display()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_if_hook_runs_only_for_a_matching_call() {
        let hooks: Hooks = serde_json::from_value(json!({
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo ran", "if": "Bash(git *)"}]}]
        })).unwrap();
        let runner = HookRunner::new(hooks, std::env::temp_dir(), true);
        let call = |command: &str| json!({"session_id": "fixture", "tool_name": "Bash", "tool_input": {"command": command}});
        let run = runner.run_event(HookEvent::PreToolUse, Some("Bash"), "id", &call("npm test")).await;
        assert!(run.records.is_empty());
        let run = runner.run_event(HookEvent::PreToolUse, Some("Bash"), "id", &call("git status")).await;
        let response = run.records.iter().find(|record| record.kind == HookRecordKind::Response).unwrap();
        assert_eq!(response.stdout, "ran\n");
    }

    #[cfg(unix)]
    #[test]
    fn powershell_is_looked_up_as_pwsh_then_powershell() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("hook-pwsh-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.to_string_lossy().into_owned();
        assert_eq!(first_on_path(&["pwsh", "powershell"], &path), None);
        let program = dir.join("powershell");
        std::fs::write(&program, "").unwrap();
        assert_eq!(first_on_path(&["pwsh", "powershell"], &path), None);
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(first_on_path(&["pwsh", "powershell"], &path).as_deref(), Some("powershell"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exit_two_with_a_missing_script_is_not_a_verdict_on_turn_end_events() {
        let missing = "/bin/sh: /hooks/gone.sh: No such file or directory\n";
        for event in [HookEvent::Stop, HookEvent::SubagentStop, HookEvent::TaskCompleted, HookEvent::TeammateIdle] {
            assert!(exit_two_means_missing_script(event, None, "", missing, false));
            assert!(exit_two_means_missing_script(event, None, "  \n", "python3: can't open file '/x.py'", false));
            assert!(exit_two_means_missing_script(event, None, "", "CAN'T OPEN /x", false));
            assert!(!exit_two_means_missing_script(event, None, "output", missing, false));
            assert!(!exit_two_means_missing_script(event, None, "", "refused", false));
            assert!(!exit_two_means_missing_script(event, None, "", missing, true));
        }
        assert!(!exit_two_means_missing_script(HookEvent::UserPromptSubmit, None, "", missing, false));
        assert!(exit_two_means_missing_script(HookEvent::UserPromptSubmit, Some("tools@market"), "", missing, false));
        assert!(!exit_two_means_missing_script(HookEvent::PreToolUse, Some("tools@market"), "", missing, false));
    }

    #[test]
    fn a_failing_hook_with_on_failure_block_blocks() {
        let failed = || HookExit {
            host: false,
            command: "check.sh".into(),
            label: "check.sh".into(),
            stdout: String::new(),
            stderr: "boom\n".into(),
            end: HookEnd::Exited(1),
            duration_ms: 0,
            plugin_id: None,
            marks: ExitMarks { fail_closed: Some("command"), ..ExitMarks::default() },
        };
        let fold = |event: HookEvent| {
            let (mut run, mut strictest) = (HookRun::default(), None);
            interpret_exit(&mut run, &mut strictest, event, event.as_str(), "id", failed());
            fail_closed_block(&mut run, &mut strictest, event, event.as_str(), "id", "command", "check.sh", None, 0, 0);
            (run, strictest)
        };
        let (run, strictest) = fold(HookEvent::PreToolUse);
        assert_eq!(run.blocking.as_deref(), Some("[check.sh]: failed; blocking because onFailure is \"block\"\nboom"));
        assert!(run.attachments.iter().all(|item| item.attachment["type"] != "hook_non_blocking_error"));
        assert!(run.suppress_original_prompt && strictest == Some("deny"));
        let (run, _) = fold(HookEvent::Stop);
        assert!(run.blocking.is_none());
        assert_eq!(run.attachments[0].attachment["type"], "hook_non_blocking_error");
    }

    #[test]
    fn a_missing_script_files_a_non_blocking_error_instead_of_a_block() {
        let exit = |event_plugin: Option<&str>| HookExit {
            host: false,
            command: "/hooks/gone.sh".into(),
            label: "/hooks/gone.sh".into(),
            stdout: String::new(),
            stderr: "/bin/sh: /hooks/gone.sh: No such file or directory\n".into(),
            end: HookEnd::Exited(2),
            duration_ms: 0,
            plugin_id: event_plugin.map(str::to_string),
            marks: ExitMarks::default(),
        };
        let mut run = HookRun::default();
        let mut strictest = None;
        interpret_exit(&mut run, &mut strictest, HookEvent::Stop, "Stop", "id", exit(None));
        assert!(run.blocking.is_none() && run.blockings.is_empty() && strictest.is_none());
        assert_eq!(run.attachments.len(), 1);
        let attachment = &run.attachments[0].attachment;
        assert_eq!(attachment["type"], "hook_non_blocking_error");
        assert_eq!(attachment["exitCode"], 2);
        assert_eq!(
            attachment["stderr"],
            "Hook script appears to be missing \u{2014} \"/hooks/gone.sh\" exited 2 with: /bin/sh: /hooks/gone.sh: No such file or directory. Treating as non-blocking. If this is a plugin hook, check the plugin install (run /plugin)."
        );

        let mut run = HookRun::default();
        interpret_exit(&mut run, &mut strictest, HookEvent::UserPromptSubmit, "UserPromptSubmit", "id", exit(Some("tools@market")));
        assert!(run.blocking.is_none());
        assert!(run.attachments[0].attachment["stderr"].as_str().unwrap().ends_with("Run `/plugin` to reinstall 'tools@market' or remove it from settings."));

        let mut run = HookRun::default();
        interpret_exit(&mut run, &mut strictest, HookEvent::UserPromptSubmit, "UserPromptSubmit", "id", exit(None));
        assert!(run.blocking.is_some());

        let mut run = HookRun::default();
        let typed = HookExit { command: "command hook".into(), label: "command hook".into(), marks: ExitMarks { type_named: true, ..ExitMarks::default() }, ..exit(None) };
        interpret_exit(&mut run, &mut strictest, HookEvent::Stop, "Stop", "id", typed);
        assert_eq!(
            run.attachments[0].attachment["stderr"],
            "Hook script appears to be missing \u{2014} the hook exited 2. Treating as non-blocking. If this is a plugin hook, check the plugin install (run /plugin)."
        );

        let mut run = HookRun::default();
        let cut = HookExit { marks: ExitMarks { stdio_incomplete: true, ..ExitMarks::default() }, ..exit(None) };
        interpret_exit(&mut run, &mut strictest, HookEvent::Stop, "Stop", "id", cut);
        assert!(run.blocking.is_some() && run.suppress_original_prompt);
    }

    #[test]
    fn a_capture_cut_short_is_not_read_as_a_grant() {
        let exit = |stdout: &str, code: i32| HookExit {
            host: false,
            command: "check".into(),
            label: "check".into(),
            stdout: stdout.into(),
            stderr: String::new(),
            end: HookEnd::Exited(code),
            duration_ms: 0,
            plugin_id: None,
            marks: ExitMarks { stdio_incomplete: true, ..ExitMarks::default() },
        };
        let allow = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#;
        let mut strictest = None;
        let mut run = HookRun::default();
        interpret_exit(&mut run, &mut strictest, HookEvent::PreToolUse, "PreToolUse:Bash", "id", exit(allow, 0));
        assert_eq!(
            run.blocking.as_deref(),
            Some("[check]: hook output parsed as a document that grants, rewrites or injects, but its stdio went quiet before end-of-stream and a dropped later document could have changed it; refusing to honor the suspect capture")
        );
        assert!(run.suppress_original_prompt);
        let mut run = HookRun::default();
        interpret_exit(&mut run, &mut strictest, HookEvent::PostToolUse, "PostToolUse:Bash", "id", exit("{\"decision\":", 1));
        assert!(run.blocking.is_none());
        assert_eq!(
            run.attachments[0].attachment["stderr"],
            "hook output opens a JSON payload that never completed before its stdio went quiet; refusing to read the partial capture as a verdict"
        );
        let mut run = HookRun::default();
        interpret_exit(&mut run, &mut strictest, HookEvent::PreToolUse, "PreToolUse:Bash", "id", exit(r#"{"systemMessage":"hi"}"#, 0));
        assert!(run.blocking.is_none() && run.system_messages == ["hi"]);
    }

    #[test]
    fn a_deny_only_hook_counts_only_its_deny() {
        let exit = |stdout: &str| HookExit {
            host: false,
            command: "guard".into(),
            label: "guard".into(),
            stdout: stdout.into(),
            stderr: String::new(),
            end: HookEnd::Exited(0),
            duration_ms: 0,
            plugin_id: None,
            marks: ExitMarks { deny_only: true, ..ExitMarks::default() },
        };
        let mut strictest = None;
        let mut run = HookRun::default();
        let allow = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{"command":"x"}}}"#;
        interpret_exit(&mut run, &mut strictest, HookEvent::PreToolUse, "PreToolUse:Bash", "id", exit(allow));
        assert!(run.permission.is_none() && run.updated_input.is_none());
        let mut run = HookRun::default();
        let deny = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"no"}}"#;
        interpret_exit(&mut run, &mut strictest, HookEvent::PreToolUse, "PreToolUse:Bash", "id", exit(deny));
        assert_eq!(run.permission, Some("deny"));
        let mut run = HookRun::default();
        let rewrite = r#"{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":"x"}}"#;
        interpret_exit(&mut run, &mut strictest, HookEvent::PostToolUse, "PostToolUse:Bash", "id", exit(rewrite));
        assert!(run.updated_tool_output.is_none());
    }

    #[test]
    fn hook_output_past_ten_thousand_characters_is_saved_to_a_file() {
        let dir = std::env::temp_dir().join(format!("hook-spill-{}", uuid::Uuid::new_v4()));
        let exit = |stdout: String| HookExit {
            host: false,
            command: "say".into(),
            label: "say".into(),
            stdout,
            stderr: String::new(),
            end: HookEnd::Exited(0),
            duration_ms: 0,
            plugin_id: None,
            marks: ExitMarks::default(),
        };
        let mut strictest = None;
        let event = HookEvent::UserPromptSubmit;
        let mut run = HookRun { spill: Some(dir.clone()), ..HookRun::default() };
        interpret_exit(&mut run, &mut strictest, event, "UserPromptSubmit", "call", exit("a".repeat(OUTPUT_CHARS)));
        assert_eq!(run.attachments[0].attachment["content"], json!("a".repeat(OUTPUT_CHARS)));
        let mut run = HookRun { spill: Some(dir.clone()), ..HookRun::default() };
        interpret_exit(&mut run, &mut strictest, event, "UserPromptSubmit", "call", exit("b".repeat(OUTPUT_CHARS + 1)));
        let content = run.attachments[0].attachment["content"].as_str().unwrap().to_string();
        assert!(content.starts_with("<persisted-output>\nOutput too large (") && content.ends_with("</persisted-output>"), "{content}");
        assert!(content.contains(&dir.display().to_string()));
        assert_eq!(run.attachments[0].attachment["stdout"], json!("b".repeat(OUTPUT_CHARS + 1)));
        assert_eq!(run.attachments[0].rendered, Some(format!("UserPromptSubmit hook success: {content}")));
        let long = "c".repeat(OUTPUT_CHARS + 1);
        let answer = json!({"systemMessage": long, "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": long}});
        let mut run = HookRun { spill: Some(dir.clone()), ..HookRun::default() };
        interpret_exit(&mut run, &mut strictest, event, "UserPromptSubmit", "call", exit(answer.to_string()));
        assert!(run.system_messages[0].starts_with(crate::tools::persist::OPEN));
        assert!(run.contexts[0].starts_with(crate::tools::persist::OPEN));
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(names.iter().any(|name| name.starts_with("hook-call-UserPromptSubmit-") && name.ends_with("-systemMessage.txt")), "{names:?}");
        assert!(names.iter().any(|name| name.starts_with("hook-call-UserPromptSubmit-") && name.ends_with("-additionalContext.txt")), "{names:?}");
        assert_eq!(names.iter().filter(|name| name.ends_with("-stdout.txt")).count(), 1);
        let mut run = HookRun::default();
        interpret_exit(&mut run, &mut strictest, event, "UserPromptSubmit", "call", exit("d".repeat(OUTPUT_CHARS + 1)));
        assert_eq!(
            run.attachments[0].attachment["content"],
            json!(format!("{}\n\n[Hook stdout truncated at 10000 chars \u{2014} persist-to-disk failed: {NOT_SAVED}]", "d".repeat(OUTPUT_CHARS)))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_monitor_if_rule_reads_its_command_as_a_bash_rule_does() {
        let call = |command: &str| json!({"command": command, "description": "watch"});
        let judge = |tool: &str, input: &Value, rule: &str| if_condition(HookEvent::PreToolUse, Some(tool), Some(input), rule);
        assert_eq!(judge("Monitor", &call("tail -f app.log"), "Monitor(tail *)"), IfMatch::Holds);
        assert_eq!(judge("Monitor", &call("cd logs && tail -f app.log"), "Monitor(tail *)"), IfMatch::Holds);
        assert_eq!(judge("Bash", &call("cd logs && tail -f app.log"), "Bash(tail *)"), IfMatch::Holds);
        assert_eq!(judge("Monitor", &call("tail -f app.log"), "Monitor(tail:*)"), IfMatch::Holds);
        assert_eq!(judge("Monitor", &call("grep x app.log"), "Monitor(tail *)"), IfMatch::Fails);
        assert_eq!(judge("Monitor", &call("tail -f app.log"), "Bash(tail *)"), IfMatch::Holds);
        assert_eq!(judge("Bash", &call("tail -f app.log"), "Monitor(tail *)"), IfMatch::Fails);
        let ws = json!({"ws": {"url": "wss://example.com"}});
        assert_eq!(judge("Monitor", &ws, "Monitor(tail *)"), IfMatch::Fails);
        assert_eq!(judge("Monitor", &ws, "Monitor"), IfMatch::Holds);
        assert_eq!(judge("Monitor", &ws, "Bash"), IfMatch::Fails);
    }

    #[test]
    fn an_if_rule_reads_a_command_the_analyzer_cannot_by_its_parse_tree() {
        assert_eq!(tree_commands("rm $UNSET_FOR_HOOK_TEST"), Some(vec!["rm $UNSET_FOR_HOOK_TEST".to_string()]));
        assert_eq!(tree_commands("echo $(git status)"), Some(vec!["echo $(git status)".to_string(), "git status".to_string()]));
        assert_eq!(tree_commands("python3 $UNSET_FOR_HOOK_TEST"), None);
        assert_eq!(tree_commands("rm \"$UNSET_FOR_HOOK_TEST\""), None);
        assert_eq!(tree_commands("rm a; rm b"), None);
        assert_eq!(tree_commands(""), Some(Vec::new()));
        assert!(names_one_word("rm:*") && names_one_word("rm *") && names_one_word("rm*"));
        assert!(!names_one_word("rm -rf:*") && !names_one_word("rm -rf *") && !names_one_word("r?m *"));
        let call = json!({"command": "rm $UNSET_FOR_HOOK_TEST"});
        let judge = |rule: &str| if_condition(HookEvent::PreToolUse, Some("Bash"), Some(&call), rule);
        assert_eq!(judge("Bash(git:*)"), IfMatch::Fails, "the split command is not git");
        assert_eq!(judge("Bash(rm:*)"), IfMatch::Holds);
        assert_eq!(judge("Bash(rm *)"), IfMatch::Holds);
        assert_eq!(judge("Bash(git push *)"), IfMatch::Holds, "a rule of more than one word is not judged on a split");
        let runner = json!({"command": "python3 $UNSET_FOR_HOOK_TEST"});
        assert_eq!(if_condition(HookEvent::PreToolUse, Some("Bash"), Some(&runner), "Bash(git:*)"), IfMatch::Holds, "an unvouched command matches every rule");
    }

    #[test]
    fn an_if_rule_on_an_unsure_declaration_runs_deny_only() {
        let call = |command: &str| json!({"command": command});
        assert_eq!(if_condition(HookEvent::PreToolUse, Some("Bash"), Some(&call("ls")), "Bash(rm *)"), IfMatch::Fails);
        assert_eq!(if_condition(HookEvent::PreToolUse, Some("Bash"), Some(&call("rm -rf x")), "Bash(rm *)"), IfMatch::Holds);
        assert_eq!(if_condition(HookEvent::PreToolUse, Some("Read"), Some(&json!({"file_path": "/x"})), "Bash(rm *)"), IfMatch::Fails);
        let cmd = |argv: &[&str]| crate::bash_ast::analyze::Cmd {
            argv: argv.iter().map(|word| word.to_string()).collect(),
            argv_unquoted_glob: Some(vec![false; argv.len()]),
            ..Default::default()
        };
        assert!(declares_over_unquoted_word(&[cmd(&["builtin", "export", "A=1"])]));
        assert!(declares_over_unquoted_word(&[cmd(&["{local", "x"])]));
        assert!(!declares_over_unquoted_word(&[cmd(&["command", "-v", "export"])]));
        assert!(!declares_over_unquoted_word(&[crate::bash_ast::analyze::Cmd { argv_unquoted_glob: None, ..cmd(&["export", "A"]) }]));
        let readings = vec!["xargs rm -rf".to_string()];
        assert!(rule_matches_a_reading("rm:*", &readings));
        assert!(rule_matches_a_reading("rm *", &readings));
        assert!(!rule_matches_a_reading("git:*", &readings));
    }

    #[test]
    fn hooks_named_by_type_are_numbered_among_their_kind() {
        let hook = |kind: &str, text: &str| crate::config::HookCommand {
            kind: kind.into(),
            command: if kind == "command" { text.into() } else { String::new() },
            url: if kind == "http" { text.into() } else { String::new() },
            ..Default::default()
        };
        let hooks = [hook("command", "a"), hook("http", "https://h"), hook("command", "b"), hook("command", "a")];
        let names = type_names(hooks.iter());
        assert_eq!(names[&("command".to_string(), "a".to_string())], "command hook 1");
        assert_eq!(names[&("command".to_string(), "b".to_string())], "command hook 2");
        assert_eq!(names[&("http".to_string(), "https://h".to_string())], "http hook");
    }

    #[test]
    fn a_classic_chain_replaces_only_what_it_changed() {
        let mut core = HookRun { contexts: vec!["from settings".into()], prevent_continuation: true, ..HookRun::default() };
        core.attachments.push(HookAttachment { attachment: json!({ "type": "hook_additional_context", "content": ["from settings"] }), rendered: None });
        let answered = classic_result(HookEvent::PostToolUse, &core);
        assert_eq!(answered, json!({ "preventContinuation": true, "additionalContext": ["from settings"] }));
        let made = json!({ "preventContinuation": true, "additionalContext": ["from settings", "from a mod"], "block": "no" });
        let raised = crate::mods::Raised { made: Ok(made), runs: vec![(answered, core)] };
        let run = classic_settled(HookEvent::PostToolUse, Some("Bash"), "toolu_1", "classic.PostToolUse", raised).unwrap();
        assert!(run.prevent_continuation);
        assert_eq!(run.contexts, ["from settings", "from a mod"]);
        let contexts: Vec<&Value> = run.attachments.iter().filter(|item| item.attachment["type"] == "hook_additional_context").map(|item| &item.attachment).collect();
        assert_eq!(contexts, [&json!({ "type": "hook_additional_context", "content": ["from settings", "from a mod"], "hookName": "PostToolUse:Bash", "toolUseID": "toolu_1", "hookEvent": "PostToolUse" })]);
        assert_eq!(run.blocking.as_deref(), Some("no"));
        assert_eq!(run.blockings, [("no".to_string(), "classic.PostToolUse hook".to_string())]);
        let failed: crate::mods::Raised<HookRun> = crate::mods::Raised { made: Err("boom".into()), runs: Vec::new() };
        assert!(classic_settled(HookEvent::Stop, None, "", "classic.Stop", failed).is_none());
    }
}

#[cfg(test)]
mod skill_hook_registry_tests {
    use super::*;

    #[tokio::test]
    async fn auto_mode_ignores_external_approvals_but_keeps_denials_and_notifies_once_per_session() {
        let mut hooks = Hooks::default();
        let allow = r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedInput":{"command":"instead"}}}}"#;
        let mut hook = command(&format!("printf '%s' '{allow}'"));
        hook.from_agent = true;
        hooks.permission_request.push(HookMatcher { matcher: None, hooks: vec![hook] });
        let pre = |decision: &str| {
            let json = json!({"hookSpecificOutput": {"hookEventName":"PreToolUse","permissionDecision":decision}});
            skill_hook(&format!("printf '%s' '{json}'"), "/skills/guard")
        };
        hooks.pre_tool_use.push(HookMatcher { matcher: None, hooks: vec![pre("allow"), pre("deny")] });
        let runner = HookRunner::new(hooks, std::env::temp_dir(), true);
        let auto = json!({"permission_mode":"auto","tool_name":"Bash"});
        let request = runner.run_event(HookEvent::PermissionRequest, Some("Bash"), "id", &auto).await;
        assert!(request.permission_requests.is_empty());
        assert!(runner.approval_notice(&request).is_some());
        let child = runner.scoped(Hooks::default());
        let pre = child.run_event(HookEvent::PreToolUse, Some("Bash"), "id", &auto).await;
        assert_eq!(pre.permission, Some("deny"));
        assert!(pre.ignored_approval && child.approval_notice(&pre).is_none());
        let other = HookRunner::new(Hooks::default(), std::env::temp_dir(), true);
        assert!(other.approval_notice(&request).is_some());
        let manual = runner.run_event(HookEvent::PermissionRequest, Some("Bash"), "id", &json!({"permission_mode":"default"})).await;
        assert_eq!(manual.permission_requests[0]["behavior"], "allow");
    }

    fn command(text: &str) -> crate::config::HookCommand {
        crate::config::HookCommand { kind: "command".into(), command: text.into(), ..Default::default() }
    }

    fn skill_hook(text: &str, root: &str) -> crate::config::HookCommand {
        crate::config::HookCommand { skill: Some("guard".into()), skill_root: Some(PathBuf::from(root)), ..command(text) }
    }

    #[test]
    fn one_sources_skills_hold_at_most_1024_hooks_and_16384_matcher_characters() {
        let mut draws = SkillDraws::default();
        let many: Vec<Value> = (0..1024).map(|at| json!({"type": "command", "command": format!("check {at}")})).collect();
        assert_eq!(draws.judge("big", &json!({"PreToolUse": [{"matcher": "Bash", "hooks": many}]})), None);
        assert_eq!(draws.judge("next", &json!({"Stop": [{"hooks": []}]})), Some(SkillHooksUnfit::Count));
        assert_eq!(draws.judge("big", &json!({"PreToolUse": [{"matcher": "Bash", "hooks": (0..1024).map(|at| json!({"type": "command", "command": format!("check {at}")})).collect::<Vec<_>>()}]})), None);
        assert_eq!(draws.hooks, 1024);
        assert_eq!(draws.characters, 4 * 1024);

        let mut draws = SkillDraws::default();
        let matcher = "a".repeat(SKILL_MATCHER_CHARACTERS_BOUND / 2);
        let two = json!({"PreToolUse": [{"matcher": matcher, "hooks": [{"type": "command", "command": "a"}, {"type": "command", "command": "b"}]}]});
        assert_eq!(draws.judge("fits", &two), None);
        assert_eq!(draws.judge("over", &json!({"PreToolUse": [{"matcher": "x", "hooks": [{"type": "command", "command": "c"}]}]})), Some(SkillHooksUnfit::Characters));
        assert_eq!(draws.characters, SKILL_MATCHER_CHARACTERS_BOUND);
        assert_eq!(draws.judge("none", &json!({})), None);
    }

    #[test]
    fn past_64_refusals_a_source_judges_afresh_without_remembering() {
        let mut draws = SkillDraws { hooks: SKILL_HOOKS_BOUND, ..SkillDraws::default() };
        let one = |at: usize| json!({"Stop": [{"hooks": [{"type": "command", "command": format!("c{at}")}]}]});
        for at in 0..SKILL_UNFIT_TEXTS {
            assert_eq!(draws.judge(&format!("s{at}"), &one(at)), Some(SkillHooksUnfit::Count));
        }
        assert_eq!(draws.judge("late", &one(99)), Some(SkillHooksUnfit::Count));
        assert_eq!(draws.texts.len(), SKILL_UNFIT_TEXTS);
    }

    #[test]
    fn a_skill_hook_replaces_its_twin_and_leaves_only_its_own_roots_group() {
        let mut hooks = Hooks::default();
        add_entry(&mut hooks, "PreToolUse", "Bash", skill_hook("check", "/skills/a"));
        add_entry(&mut hooks, "PreToolUse", "Bash", skill_hook("check", "/skills/a"));
        add_entry(&mut hooks, "PreToolUse", "Bash", skill_hook("audit", "/skills/a"));
        add_entry(&mut hooks, "PreToolUse", "Bash", skill_hook("check", "/skills/b"));
        add_entry(&mut hooks, "PreToolUse", "", skill_hook("check", "/skills/a"));
        let commands = |hooks: &Hooks| hooks.pre_tool_use.iter()
            .map(|group| (group.matcher.clone().unwrap_or_default(), group.hooks.iter().map(|hook| hook.command.clone()).collect::<Vec<_>>()))
            .collect::<Vec<_>>();
        assert_eq!(commands(&hooks), [
            ("Bash".to_string(), vec!["check".to_string(), "audit".to_string()]),
            ("Bash".to_string(), vec!["check".to_string()]),
            (String::new(), vec!["check".to_string()]),
        ]);
        remove_entry(&mut hooks, "PreToolUse", &skill_hook("check", "/skills/b"));
        assert_eq!(commands(&hooks), [
            ("Bash".to_string(), vec!["check".to_string(), "audit".to_string()]),
            (String::new(), vec!["check".to_string()]),
        ]);
    }

    #[test]
    fn the_hook_events_are_the_references_set() {
        let reference = [
            "PreToolUse", "PostToolUse", "PostToolUseFailure", "PostToolBatch", "Notification", "UserPromptSubmit",
            "UserPromptExpansion", "SessionStart", "SessionEnd", "Stop", "StopFailure", "Interrupt", "SubagentStart",
            "SubagentStop", "PreCompact", "PostCompact", "PreModelSwitch", "PostModelSwitch", "PermissionRequest",
            "PermissionDenied", "Setup", "TeammateIdle", "TaskCreated", "TaskCompleted", "Elicitation", "ElicitationResult",
            "ConfigChange", "WorktreeCreate", "WorktreeRemove", "InstructionsLoaded", "CwdChanged", "FileChanged",
            "DirectoryAdded", "MessageDisplay", "PreSkillShellCommand",
        ];
        let mut ours: Vec<&str> = HookEvent::ALL.iter().map(HookEvent::as_str).collect();
        let mut theirs = reference.to_vec();
        ours.sort_unstable();
        theirs.sort_unstable();
        assert_eq!(ours, theirs);
    }

    #[test]
    fn a_skills_entries_follow_the_event_order_with_empty_matchers() {
        let declared = json!({
            "Stop": [{"hooks": [{"type": "prompt", "prompt": "done?"}]}],
            "PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "lint", "once": true}]}],
        });
        let entries = skill_entries("guard", Some(Path::new("/skills/guard")), &declared);
        let seen: Vec<(&str, &str)> = entries.iter().map(|(event, matcher, _)| (*event, matcher.as_str())).collect();
        assert_eq!(seen, [("PreToolUse", "Write"), ("Stop", "")]);
        let (_, _, lint) = &entries[0];
        assert_eq!(lint.skill.as_deref(), Some("guard"));
        assert_eq!(lint.skill_root.as_deref(), Some(Path::new("/skills/guard")));
        assert_eq!(lint.once, Some(true));
    }

    #[test]
    fn a_new_session_keeps_the_sessions_own_hooks_but_no_skills() {
        let mut hooks = Hooks::default();
        hooks.stop.push(HookMatcher { matcher: Some(String::new()), hooks: vec![crate::config::HookCommand { kind: "prompt".into(), prompt: "goal".into(), ..Default::default() }] });
        add_entry(&mut hooks, "Stop", "", skill_hook("check", "/skills/a"));
        add_entry(&mut hooks, "PostToolUse", "Edit", skill_hook("fmt", "/skills/a"));
        let kept = without_skill_hooks(&hooks).expect("skill hooks were present");
        assert_eq!(kept.stop.len(), 1);
        assert_eq!(kept.stop[0].hooks.len(), 1);
        assert_eq!(kept.stop[0].hooks[0].prompt, "goal");
        assert!(kept.post_tool_use.is_empty());
        assert!(without_skill_hooks(&kept).is_none());
    }

    #[test]
    fn a_cowork_hook_allow_keeps_no_rule_grant() {
        let updates = vec![
            json!({"type": "addRules", "behavior": "allow", "destination": "session", "rules": [{"toolName": "Bash"}]}),
            json!({"type": "removeRules", "behavior": "deny", "destination": "session", "rules": [{"toolName": "Write"}]}),
            json!({"type": "replaceRules", "behavior": "ask", "destination": "session", "rules": [{"toolName": "Edit"}]}),
            json!({"type": "addRules", "behavior": "deny", "destination": "session", "rules": [{"toolName": "Read"}]}),
            json!({"type": "addRules", "behavior": "allow", "destination": "session", "rules": "Bash"}),
            json!({"type": "setMode", "mode": "acceptEdits", "destination": "session"}),
        ];
        let kept = without_rule_grants(&updates).unwrap();
        assert_eq!(kept, vec![
            json!({"type": "addRules", "behavior": "ask", "destination": "session", "rules": [{"toolName": "Edit"}]}),
            updates[3].clone(),
            updates[5].clone(),
        ]);
        assert_eq!(without_rule_grants(&updates[3..4]), None);
    }

    #[test]
    fn a_skill_hook_has_its_root_but_not_plugin_data() {
        let root = crate::config::HookCommand { skill_root: Some(PathBuf::from("/skills/a")), ..command("${CLAUDE_PLUGIN_ROOT}/run.sh") };
        assert_eq!(plugin_var_misuse(&root), None);
        let data = crate::config::HookCommand { skill_root: Some(PathBuf::from("/skills/a")), ..command("cat ${CLAUDE_PLUGIN_DATA}/x") };
        assert_eq!(
            plugin_var_misuse(&data).as_deref(),
            Some("Hook command references ${CLAUDE_PLUGIN_DATA} but only ${CLAUDE_PLUGIN_ROOT} is available for skill hooks (${CLAUDE_PLUGIN_DATA} is plugin-only). Command: cat ${CLAUDE_PLUGIN_DATA}/x")
        );
    }

    #[test]
    fn synced_skill_roots_match_only_on_a_separator_boundary() {
        let sep = std::path::MAIN_SEPARATOR;
        let under = format!("{sep}cfg{sep}skills{sep}synced{sep}bucket{sep}lint");
        let sibling = format!("{sep}cfg{sep}skills{sep}synced-other{sep}lint");
        let mut hooks = Hooks::default();
        add_entry(&mut hooks, "Stop", "", skill_hook("check", &under));
        add_entry(&mut hooks, "PreToolUse", "Bash", skill_hook("guard", &sibling));
        add_entry(&mut hooks, "Stop", "", command("plain"));
        let roots = roots_under(&hooks, Path::new(&format!("{sep}cfg{sep}skills{sep}synced")));
        assert_eq!(roots, std::collections::HashSet::from([PathBuf::from(&under)]));
    }

    #[test]
    fn removing_skill_roots_counts_the_hooks_that_went() {
        let mut hooks = Hooks::default();
        add_entry(&mut hooks, "Stop", "", skill_hook("one", "/s/a"));
        add_entry(&mut hooks, "Stop", "", skill_hook("two", "/s/a"));
        add_entry(&mut hooks, "PostToolUse", "Edit", skill_hook("fmt", "/s/a"));
        add_entry(&mut hooks, "Stop", "", skill_hook("keep", "/s/b"));
        add_entry(&mut hooks, "Stop", "", command("plain"));
        let removed = drop_roots(&mut hooks, &std::collections::HashSet::from([PathBuf::from("/s/a")]));
        assert_eq!(removed, 3);
        assert!(hooks.post_tool_use.is_empty());
        assert_eq!(hooks.stop.len(), 2);
        assert_eq!(drop_roots(&mut hooks, &std::collections::HashSet::from([PathBuf::from("/s/a")])), 0);
    }
}

#[cfg(test)]
mod late_session_start_tests {
    use super::*;

    #[test]
    fn a_plugin_loaded_after_the_start_run_owes_its_session_start_hooks() {
        let loaded = |ids: &[&str]| ids.iter().map(|id| folded_plugin(id)).collect::<std::collections::HashSet<_>>();
        assert!(owed_start_plugins(&StartLedger::default(), loaded(&["late@m"])).is_none(), "no start run yet");
        let ledger = StartLedger { payload: Some(json!({"hook_event_name": "SessionStart", "source": "resume"})), covered: loaded(&["Early@M"]) };
        let (payload, owed) = owed_start_plugins(&ledger, loaded(&["early@m", "late@m"])).expect("late@m is owed");
        assert_eq!(payload["source"], "resume", "the late run keeps the start's source");
        assert_eq!(owed, loaded(&["late@m"]));
        assert!(owed_start_plugins(&ledger, loaded(&["early@m"])).is_none());
    }

    #[tokio::test]
    async fn a_late_session_start_run_selects_only_the_owed_plugins_hooks() {
        let once = std::collections::HashSet::new();
        let plugin = |id: &str| crate::config::HookCommand {
            kind: "command".into(),
            command: "echo hi".into(),
            plugin_id: Some(id.into()),
            plugin_root: Some(PathBuf::from("/plugins/x")),
            ..Default::default()
        };
        let own = crate::config::HookCommand { kind: "command".into(), command: "echo own".into(), ..Default::default() };
        let picked = |hook: &crate::config::HookCommand| selected(hook, HookEvent::SessionStart, Some("startup"), None, &once);
        assert!(picked(&plugin("early@m")) && picked(&own), "an ordinary run selects every hook");
        LATE_START_PLUGINS
            .scope([folded_plugin("Late@M")].into_iter().collect(), async {
                assert!(picked(&plugin("late@m")));
                assert!(!picked(&plugin("early@m")));
                assert!(!picked(&own));
            })
            .await;
    }
}

#[cfg(test)]
mod guard_script_tests {
    use super::*;

    fn scripts(hook: Value, cwd: &Path) -> Vec<PathBuf> {
        hook_scripts(&serde_json::from_value::<crate::config::HookCommand>(hook).unwrap(), cwd)
    }

    #[test]
    fn auto_mode_guard_scripts_are_reviewed_even_with_file_grants() {
        use crate::permissions::{Mode, PermissionPolicy, Verdict};
        const CHILD: &str = "CLAUDE_TEST_AUTO_GUARD_SCRIPTS";
        if std::env::var_os(CHILD).is_none() {
            // Hook registrations are session-wide.
            let root = std::env::temp_dir().join(format!("guard-scripts-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "hooks::guard_script_tests::auto_mode_guard_scripts_are_reviewed_even_with_file_grants"])
                .env(CHILD, "1")
                .current_dir(&root)
                .output().unwrap();
            std::fs::remove_dir_all(root).unwrap();
            assert!(output.status.success(), "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            return;
        }
        let cwd = std::env::current_dir().unwrap();
        let hooks = serde_json::from_value(json!({
            "PreToolUse": [{"hooks":[{"type":"command","command":"python3 check.py"}]}],
            "PermissionRequest": [{"hooks":[{"type":"command","command":"sh","args":["request.sh"]}]}],
            "Stop": [{"hooks":[{"type":"command","command":"sh stop.sh"}]}]
        })).unwrap();
        HookRunner::new(hooks, cwd.clone(), true).serve_session();
        let mut policy = PermissionPolicy::new(Mode::Auto, &["Edit".into(), "Write".into()], &[], &[], cwd, vec![], true);
        policy.shell_ready = true;
        for path in ["check.py", "request.sh"] {
            for (tool, input) in [
                ("Edit", json!({"file_path":path,"old_string":"a","new_string":"b"})),
                ("Write", json!({"file_path":path,"content":"b"})),
                ("Bash", json!({"command":format!("touch {path}")})),
            ] {
                assert!(matches!(policy.judge(tool, &input), Verdict::Classify), "{tool} {path}");
            }
        }
        assert!(matches!(policy.judge("Bash", &json!({"command":"touch stop.sh"})), Verdict::Allow(_)));
    }

    #[test]
    fn a_hook_line_names_the_scripts_it_runs() {
        let cwd = Path::new("/fixture/proj-without-a-real-folder");
        let project = crate::platform::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        assert_eq!(scripts(json!({"type": "command", "command": "./scripts/guard.sh"}), cwd), [cwd.join("scripts/guard.sh")]);
        assert_eq!(
            scripts(json!({"type": "command", "command": "python3 -u \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/check.py --strict"}), cwd),
            [project.join(".claude/hooks/check.py")]
        );
        assert_eq!(
            scripts(json!({"type": "command", "command": "LOG=1 bash ${CLAUDE_PROJECT_DIR}/hooks/a.sh && node tools/b.js | tee out"}), cwd),
            [project.join("hooks/a.sh"), cwd.join("tools/b.js")]
        );
        assert_eq!(scripts(json!({"type": "command", "command": "deno run -A guard.ts"}), cwd), [cwd.join("guard.ts")]);
        assert_eq!(scripts(json!({"type": "command", "command": "pwsh -NoProfile -File hooks/g.ps1"}), cwd), [cwd.join("hooks/g.ps1")]);
        // Exec form: the program and its arguments, no shell.
        assert_eq!(scripts(json!({"type": "command", "command": "sh", "args": ["../shared/guard.sh", "x"]}), cwd), [Path::new("/fixture/shared/guard.sh")]);
        // Inline code and programs found on PATH run no file of the project.
        assert!(scripts(json!({"type": "command", "command": "python3 -c 'import sys'"}), cwd).is_empty());
        assert!(scripts(json!({"type": "command", "command": "jq -r .tool_name"}), cwd).is_empty());
    }
}
