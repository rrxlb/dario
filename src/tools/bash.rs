use anyhow::Result;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

use super::{Runtime, ToolOutput};

#[cfg(windows)]
mod head_start;


pub const SANDBOX_BYPASS_DISABLED: &str = "The `dangerouslyDisableSandbox` parameter is disabled in this session's configuration; setting it does not take a command out of the sandbox.";

pub fn description() -> String {
    let mut text = super::REAL_ASSET.iter().find(|def| def.name == "Bash").expect("Bash catalog entry").description.clone();
    super::bash_search_note(&mut text);
    if !crate::embedded_search::enabled() {
        text = text.replacen("run `cat`, `head`", "run `find`, `grep`, `cat`, `head`", 1);
    }
    if stops_after_reply() {
        text = stops_after_reply_variant(&text);
    }
    if let Some(note) = heredoc_stdin_note() {
        text = text.replacen("\n\n", &format!("\n\n{note}\n\n"), 1);
    }
    text
}

pub(crate) const EXPANSION_DENIAL: &str = "This command's variables and substitutions expand to more text than the permission check reads, so it was not run. Use fewer or shorter ones, or put the long text in a file.";

pub const STOPS_AFTER_REPLY_NOTE: &str = "In this session, once your reply ends and until the user writes again, you may not be told when a background command ends, and a few minutes later the command is likely stopped along with every other process left running here; run in the foreground, with a long enough `timeout`, any command that must finish and can finish within the foreground maximum, and otherwise tell the user it will likely be stopped a few minutes after your reply.";

pub fn stops_after_reply() -> bool {
    let truthy = |key: &str| std::env::var(key).is_ok_and(|value| !value.is_empty() && crate::config::env_flag(key) != Some(false));
    stops_after_reply_with(
        truthy("CLAUDE_CODE_REMOTE_SEND_KEEPALIVES"),
        truthy("CLAUDE_CODE_REMOTE"),
        matches!(crate::config::growthbook_feature("tengu_encapsulated_honey"), Some(Value::Bool(true))),
    )
}

fn stops_after_reply_with(keepalives: bool, remote: bool, flag: bool) -> bool {
    keepalives && remote && flag
}

fn stops_after_reply_variant(text: &str) -> String {
    let agent_hint = if crate::tools::background_tasks_disabled() {
        ""
    } else {
        " Work that must go on after your reply can instead run in a background agent that runs its commands in the foreground (if you are a background agent, run them here in the foreground); the Agent tool's description says how."
    };
    text.replace(
        ": it keeps running across turns and re-invokes you when it exits.",
        ", and you are notified if it exits while you are still working.",
    )
    .replace(
        "at that limit it is stopped and you are re-invoked. No `&` needed.",
        &format!("at that limit it is stopped. {STOPS_AFTER_REPLY_NOTE}{agent_hint} No `&` needed."),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopCause {
    MemoryPressure,
    Deadline,
}

impl StopCause {
    pub fn clause(self) -> &'static str {
        match self {
            StopCause::MemoryPressure => "stopped because the system is running low on memory",
            StopCause::Deadline => "stopped after reaching its background time limit",
        }
    }

    pub fn explanation(self) -> &'static str {
        match self {
            StopCause::MemoryPressure => "This is not a failure of the command. Claude Code stopped it because the system was critically low on memory while the session was idle, which says nothing about the command or its own memory use, so there is nothing in it to debug. Do not start it again on your own, even if the work seems to need it: memory may still be short. Report what was stopped and why, and start it again only when asked. The user can turn this behavior off by starting Claude Code with CLAUDE_CODE_DISABLE_BG_SHELL_PRESSURE_REAP=1 in its environment; setting it from a shell command has no effect.",
            StopCause::Deadline => "If the work in progress still needs it, start it again with `run_in_background` and a longer `timeout`. If it already had the longest `timeout` allowed, do not restart it. Either way, report that it was stopped.",
        }
    }

    pub fn summary(self, label: &str) -> String {
        format!("Background command \"{label}\" was {}", self.clause())
    }

    pub fn note(self, longest_timeout_ms: u64) -> String {
        match self {
            StopCause::Deadline if longest_timeout_ms < DEFAULT_LONGEST_BACKGROUND_TIMEOUT_MS => format!(
                "{} The longest `timeout` allowed in this session is {longest_timeout_ms} ms ({} minutes).",
                self.explanation(),
                (longest_timeout_ms as f64 / 60_000.0).round() as u64,
            ),
            _ => self.explanation().to_string(),
        }
    }
}

const DEFAULT_LONGEST_BACKGROUND_TIMEOUT_MS: u64 = 7_200_000;

const PRESSURE_IDLE_MS: u64 = 1_800_000;
const PRESSURE_REAP_QUIET_MS: u64 = 1_800_000;
const PRESSURE_SKIP_LOG_MS: u64 = 600_000;

pub fn pressure_reap_skip_reason(
    level: crate::memory_pressure::Level,
    idle_ms: u64,
    turn_running: bool,
    delegated_agents_running: bool,
    started_soon_after_earlier_reap: bool,
    scarcity: impl FnOnce() -> (bool, String),
) -> Result<String, (String, Option<String>)> {
    let skip = |reason: &str| Err((reason.to_string(), None));
    if level != crate::memory_pressure::Level::Critical {
        return Err((format!("pressure level {} is not critical", level.as_str()), None));
    }
    if idle_ms < PRESSURE_IDLE_MS {
        return skip("session active in the last 30m");
    }
    if turn_running {
        return skip("a turn is running");
    }
    if delegated_agents_running {
        return skip("delegated agents are running");
    }
    if started_soon_after_earlier_reap {
        return skip("started soon after an earlier pressure reap, no input at the terminal since");
    }
    match scarcity() {
        (true, detail) => Ok(detail),
        (false, detail) => Err(("host memory is not scarce".into(), Some(detail))),
    }
}

static LAST_PRESSURE_REAP_MS: AtomicU64 = AtomicU64::new(0);

fn pressure_reaps(rt: &Runtime, task_id: &str, started_ms: u64, level: crate::memory_pressure::Level, logged: &mut std::collections::HashMap<String, u64>) -> bool {
    if !BACKGROUND.lock().contains_key(task_id) {
        return false;
    }
    let now = crate::transcript::now_millis() as u64;
    let idle = crate::notify::last_interaction().elapsed().as_millis() as u64;
    let last_input = now.saturating_sub(idle);
    let last_reap = LAST_PRESSURE_REAP_MS.load(Ordering::SeqCst);
    let soon = last_reap > last_input && started_ms > last_reap && started_ms - last_reap < PRESSURE_REAP_QUIET_MS;
    let agents = crate::tools::task::listed_subagents(rt).iter().any(|agent| matches!(agent.status, "running" | "stopping"));
    let turn = crate::tools::read_notifications::turn_running();
    match pressure_reap_skip_reason(level, idle, turn, agents, soon, crate::memory_pressure::scarcity) {
        Err((reason, detail)) => {
            if logged.get(&reason).map_or(true, |at| now.saturating_sub(*at) >= PRESSURE_SKIP_LOG_MS) {
                let detail = detail.map(|detail| format!(" ({detail})")).unwrap_or_default();
                crate::skills::debug_log_line(&format!("LocalShellTask {task_id}: memory-pressure reap skipped: {reason}{detail}"));
                logged.insert(reason, now);
            }
            false
        }
        Ok(detail) => {
            crate::skills::debug_log_line(&format!("LocalShellTask {task_id}: reaped under critical memory pressure after {}m idle ({detail})", idle / 60_000));
            LAST_PRESSURE_REAP_MS.store(now, Ordering::SeqCst);
            true
        }
    }
}

async fn next_pressure(source: &mut Option<tokio::sync::broadcast::Receiver<crate::memory_pressure::Level>>) -> crate::memory_pressure::Level {
    loop {
        let Some(receiver) = source.as_mut() else {
            return std::future::pending().await;
        };
        match receiver.recv().await {
            Ok(level) => return level,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::RecvError::Closed) => *source = None,
        }
    }
}

pub fn heredoc_stdin_note() -> Option<String> {
    if !cfg!(target_os = "macos") || executor_shell() != Path::new("/bin/bash") {
        return None;
    }
    let git = std::env::current_dir().map(|cwd| crate::prompt::git_instructions_enabled(&cwd)).unwrap_or(true);
    let (forms, options) = if git {
        (" (`git commit -F - <<'EOF'`, `gh pr create --body-file - <<'EOF'`)", "those options")
    } else {
        (" with `<<'EOF'`", "that")
    };
    Some(format!(
        "This tool runs macOS's /bin/bash (version 3.2), too old to run a heredoc inside `$(...)` reliably. Never write `\"$(cat <<'EOF' \u{2026} EOF)\"`, even where other instructions show it. Pass multi-line text on stdin{forms} and end the command at `EOF`: run what follows as a separate call. Where a command cannot read stdin, or a skill refuses {options}, use one single-quoted string, writing each `'` as `'\\''`."
    ))
}

pub fn with_sandbox_note(description: String) -> String {
    let description = with_maintained_dir(description);
    if note_applies(&crate::sandbox::Policy::session()) {
        add_bypass_note(description)
    } else {
        description
    }
}

pub fn maintain_project_dir() -> bool {
    crate::env_registry::env_bool("CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR")
}

const CD_CARRIES: &str = "`cd` carries to the next call only in the main session, if the command succeeds and ends inside the working directories. Outside them the shell returns to the start folder; otherwise it stays where it was.";
const CD_DOES_NOT_CARRY: &str = "Every call starts in the start folder: a `cd` does not carry over.";

pub fn with_maintained_dir(description: String) -> String {
    if maintain_project_dir() {
        description.replacen(CD_CARRIES, CD_DOES_NOT_CARRY, 1)
    } else {
        description
    }
}

fn add_bypass_note(description: String) -> String {
    format!("{description}\n\n{SANDBOX_BYPASS_DISABLED}")
}

fn note_applies(policy: &crate::sandbox::Policy) -> bool {
    policy.enabled && !policy.allow_unsandboxed
}

#[cfg(test)]
mod description_tests {
    use super::*;

    #[test]
    fn short_shell_timeout_keeps_milliseconds_until_a_whole_second() {
        assert_eq!(timeout_text(Duration::from_millis(300)), "300ms");
        assert_eq!(timeout_text(Duration::from_millis(1999)), "1s");
    }

    #[test]
    fn the_bypass_note_appears_only_when_unsandboxed_commands_are_forbidden() {
        let closed = crate::sandbox::Policy { enabled: true, allow_unsandboxed: false, ..Default::default() };
        assert!(note_applies(&closed));
        let note = format!("\n\n{SANDBOX_BYPASS_DISABLED}");
        let text = description();
        assert_eq!(add_bypass_note(text.clone()), format!("{text}{note}"));
        let open = crate::sandbox::Policy { enabled: true, allow_unsandboxed: true, ..Default::default() };
        assert!(!note_applies(&open));
        let off = crate::sandbox::Policy { enabled: false, allow_unsandboxed: false, ..Default::default() };
        assert!(!note_applies(&off));
    }

    #[test]
    fn the_stops_after_reply_note_needs_keepalives_a_remote_session_and_the_flag() {
        assert!(stops_after_reply_with(true, true, true));
        assert!(!stops_after_reply_with(false, true, true));
        assert!(!stops_after_reply_with(true, false, true));
        assert!(!stops_after_reply_with(true, true, false));
    }

    #[test]
    fn a_session_that_stops_after_the_reply_says_so_in_the_background_bullet() {
        let base = &super::super::REAL_ASSET.iter().find(|def| def.name == "Bash").unwrap().description;
        let text = stops_after_reply_variant(base);
        assert!(text.contains("runs the command detached, and you are notified if it exits while you are still working. With it,"));
        assert!(text.contains(&format!("at that limit it is stopped. {STOPS_AFTER_REPLY_NOTE}")));
        assert!(!text.contains("re-invokes you"));
        assert!(!text.contains("and you are re-invoked"));
        assert!(text.ends_with(&base[base.find("\n\n# Git").unwrap()..]));
    }

    #[test]
    fn a_deadline_stop_tells_the_model_to_restart_with_a_longer_timeout() {
        assert_eq!(
            StopCause::Deadline.summary("build"),
            "Background command \"build\" was stopped after reaching its background time limit"
        );
        assert_eq!(StopCause::Deadline.note(7_200_000), StopCause::Deadline.explanation());
        assert_eq!(
            StopCause::Deadline.note(3_600_000),
            format!("{} The longest `timeout` allowed in this session is 3600000 ms (60 minutes).", StopCause::Deadline.explanation())
        );
    }

    #[test]
    fn a_memory_pressure_stop_says_it_is_not_a_failure_and_must_not_be_restarted() {
        let summary = StopCause::MemoryPressure.summary("server");
        assert_eq!(summary, "Background command \"server\" was stopped because the system is running low on memory");
        let note = StopCause::MemoryPressure.note(7_200_000);
        assert!(note.starts_with("This is not a failure of the command."));
        assert!(note.contains("Do not start it again on your own"));
        assert!(note.ends_with("setting it from a shell command has no effect."));
    }

    #[test]
    fn memory_pressure_only_reaps_an_idle_session_on_a_scarce_host() {
        use crate::memory_pressure::Level;
        let scarce = || (true, "macos: kernel verdict taken as is".to_string());
        let skipped = |reason: &str| Err((reason.to_string(), None));
        assert_eq!(pressure_reap_skip_reason(Level::Warning, 9e9 as u64, false, false, false, scarce), skipped("pressure level warning is not critical"));
        assert_eq!(pressure_reap_skip_reason(Level::Critical, 1_799_999, false, false, false, scarce), skipped("session active in the last 30m"));
        assert_eq!(pressure_reap_skip_reason(Level::Critical, 1_800_000, true, false, false, scarce), skipped("a turn is running"));
        assert_eq!(pressure_reap_skip_reason(Level::Critical, 1_800_000, false, true, false, scarce), skipped("delegated agents are running"));
        assert_eq!(
            pressure_reap_skip_reason(Level::Critical, 1_800_000, false, false, true, scarce),
            skipped("started soon after an earlier pressure reap, no input at the terminal since")
        );
        assert_eq!(
            pressure_reap_skip_reason(Level::Critical, 1_800_000, false, false, false, || (false, "MemAvailable 9 kB of 10 kB".to_string())),
            Err(("host memory is not scarce".to_string(), Some("MemAvailable 9 kB of 10 kB".to_string())))
        );
        assert_eq!(pressure_reap_skip_reason(Level::Critical, 1_800_000, false, false, false, scarce), Ok("macos: kernel verdict taken as is".to_string()));
    }

    #[test]
    fn a_background_subagent_command_moves_after_three_minutes_unless_its_cache_lasts_an_hour() {
        assert_eq!(auto_background_timeout(600_000, false, true, subagent_cap_for_cache("5m"), None), 180_000);
        assert_eq!(auto_background_timeout(120_000, false, true, subagent_cap_for_cache("5m"), None), 120_000);
        assert_eq!(auto_background_timeout(600_000, false, false, subagent_cap_for_cache("5m"), None), 600_000);
        assert_eq!(auto_background_timeout(600_000, false, true, subagent_cap_for_cache("1h"), None), 600_000);
        assert_eq!(auto_background_timeout(600_000, false, true, subagent_cap_for_cache("off"), None), 600_000);
        assert_eq!(auto_background_timeout(600_000, true, true, SUBAGENT_CAP_MS, None), 600_000);
        assert_eq!(auto_background_timeout(600_000, true, true, 0, Some(30_000)), 30_000);
        assert_eq!(auto_background_timeout(600_000, true, true, 0, Some(5)), 2_000);
        assert_eq!(auto_background_timeout(600_000, true, true, 0, Some(-1)), 600_000);
    }

    #[test]
    fn the_model_is_told_why_a_command_left_the_foreground() {
        let path = Path::new("/t/b1.output");
        let usual = Some(crate::tools::MovedLimit { ms: 600_000, default_ms: 600_000 });
        let capped = moved_text(Moved::Timeout { capped: true }, "b1", path, Duration::from_millis(180_000), usual, false);
        assert!(capped.starts_with("Command was moved to the background (ID: b1) after running for 180s. Output is being written to: /t/b1.output. You will be notified when it completes. If it is still running after 10m in the background, it will be stopped and you will be notified."));
        let timed_out = moved_text(Moved::Timeout { capped: false }, "b1", path, Duration::from_millis(120_000), usual, false);
        assert!(timed_out.contains("No output had been read"));
        assert!(timed_out.starts_with("Command did not complete within its 120s timeout and was moved to the background (ID: b1)."));
        let message = moved_text(Moved::Message, "b1", path, Duration::from_millis(120_000), Some(crate::tools::MovedLimit { ms: 720_000, default_ms: 600_000 }), false);
        assert_eq!(
            message,
            "Command was moved to the background (ID: b1) so that a message that arrived while it was running can reach you; it was not interrupted. Output is being written to: /t/b1.output. You will be notified when it completes. If it is still running after 10m in the background (plus the timeout it was started with, up to the background maximum), it will be stopped and you will be notified. It is running now: do not start a second copy while it runs. If it is no longer needed, stop it with TaskStop. To check interim output, use Read on that file path."
        );
        let raised = moved_text(Moved::ForegroundMax, "b1", path, Duration::from_millis(600_000), Some(crate::tools::MovedLimit { ms: 5_400_000, default_ms: 600_000 }), true);
        assert!(raised.contains("600s, the maximum for a foreground command"));
        assert!(!raised.contains("No output had been read"));
        assert!(raised.contains(" If it is still running after 1h 30m in the background, it will be stopped and you will be notified. "), "{raised}");
        let unlimited = moved_text(Moved::User, "b1", path, Duration::from_millis(1_000), None, false);
        assert_eq!(unlimited, "Command was manually backgrounded by user with ID: b1. Output is being written to: /t/b1.output.");
    }

    #[tokio::test]
    async fn ctrl_b_before_the_first_progress_tick_delivers_the_handoff() {
        let id = "toolu_early_manual_handoff";
        let request = Arc::new(tokio::sync::Notify::new());
        let guard = Backgroundable::register(id, Movable {
            request: request.clone(), agent: None, armed: false,
            for_message: Arc::new(AtomicBool::new(false)),
        });
        assert!(background_foreground_command(id));
        tokio::select! {
            biased;
            _ = request.notified() => {}
            _ = std::future::ready(()) => panic!("no handoff queued before progress"),
        }
        drop(guard);
        assert!(!background_foreground_command(id));
    }

    #[test]
    fn a_message_moves_an_agents_commands_only_when_each_can_move() {
        let entry = |agent: &str, armed: bool| Movable {
            request: Arc::new(tokio::sync::Notify::new()),
            agent: Some(agent.to_string()),
            armed,
            for_message: Arc::new(AtomicBool::new(false)),
        };
        let flags: Vec<Arc<AtomicBool>> = {
            let mut commands = BACKGROUNDABLE.lock();
            let (a, b, c) = (entry("agent-move-a", true), entry("agent-move-a", true), entry("agent-move-b", false));
            let flags = vec![a.for_message.clone(), b.for_message.clone(), c.for_message.clone()];
            commands.insert("toolu_move_a1".into(), a);
            commands.insert("toolu_move_a2".into(), b);
            commands.insert("toolu_move_b1".into(), c);
            flags
        };
        assert_eq!(move_agent_commands_for_message("agent-move-a"), 2);
        assert!(flags[0].load(Ordering::SeqCst) && flags[1].load(Ordering::SeqCst));
        assert_eq!(move_agent_commands_for_message("agent-move-b"), 0);
        assert!(!flags[2].load(Ordering::SeqCst));
        assert_eq!(move_agent_commands_for_message("agent-move-none"), 0);
        let mut commands = BACKGROUNDABLE.lock();
        for id in ["toolu_move_a1", "toolu_move_a2", "toolu_move_b1"] {
            commands.remove(id);
        }
    }
}

fn shell_argv(cmd: &str, command: &str) -> Vec<std::ffi::OsString> {
    let exports = session_env_files();
    let mut source = String::new();
    for path in shell_snapshot().iter().chain(&exports) {
        source.push_str("source ");
        source.push_str(&single_quoted(&path.to_string_lossy()));
        source.push_str(" 2>/dev/null || true; ");
    }
    let guard = git_grep_c_locale(command).map(|guard| format!("{guard}; ")).unwrap_or_default();
    let mut cleared = String::new();
    if crate::config::growthbook_safe_gate("tengu_swirling_koala", true) {
        cleared.push_str(&clear_inherited("which"));
    }
    cleared.push_str(&clear_inherited("unsetenv"));
    #[cfg(windows)]
    cleared.push_str(WINDOWS_RM_GUARD);
    let script = format!("{source}{cleared}{guard}{cmd}");
    let script = prefixed(&script);
    vec![executor_shell().as_os_str().to_owned(), "-c".into(), script.into()]
}

// A path can become a drive root only after expansion, beyond what the
// permission check can see. Keep any rm function supplied by the user.
#[cfg(any(windows, test))]
const WINDOWS_RM_GUARD: &str = r#"typeset -f rm >/dev/null || function rm {
  local _cc_path _cc_drive
  for _cc_path in "$@"; do
    if [[ -n $_cc_path && $_cc_path != *[^\\]* ]]; then
      echo "This rm didn't remove anything, because one of its paths is only a backslash, which is the whole drive in Git Bash. If it was meant to continue the line, write the command on one line." >&2
      return 1
    fi
    _cc_drive=${_cc_path//[[:punct:]]}
    if [[ $_cc_drive = [A-Za-z] && ( $_cc_path = /* || $_cc_path = ?:* ) && $_cc_path -ef $_cc_drive:/ ]]; then
      echo "This rm didn't remove anything, because $_cc_path is the whole $_cc_drive: drive. To remove a folder named $_cc_drive:, write ./$_cc_drive: instead." >&2
      return 1
    fi
  done
  command rm "$@"
}
"#;

fn clear_inherited(name: &str) -> String {
    format!("{{ \\builtin unalias -- '{name}'; \\builtin unset -f -- '{name}'; }} >/dev/null 2>&1 || true; ")
}

const EXPORTED_FUNCTIONS: [&str; 6] =
    ["BASH_FUNC_unsetenv%%", "BASH_FUNC_unsetenv()", "__BASH_FUNC<unsetenv>()", "BASH_FUNC_which%%", "BASH_FUNC_which()", "__BASH_FUNC<which>()"];

fn withhold_exported_functions(child: &mut tokio::process::Command) {
    if !crate::config::growthbook_safe_gate("tengu_swirling_koala", true) {
        return;
    }
    for name in EXPORTED_FUNCTIONS {
        if std::env::var_os(name).is_some() {
            child.env_remove(name);
        }
    }
}

const GIT_GREP_FUNCTION: &str = concat!(
    "function git { 'local' _cc_skip= _cc_word; ",
    "for _cc_word in ${1+\"$@\"}; do ",
    "if [ -n \"$_cc_skip\" ]; then _cc_skip=; continue; fi; ",
    "case \"$_cc_word\" in ",
    "-C|-c|--attr-source|--shallow-file|--git-dir|--separate-git-dir|--work-tree|--namespace|--super-prefix|--config-env) _cc_skip=1 ;; ",
    "-*) ;; ",
    "grep) '/usr/bin/env' LC_ALL=C 'git' ${1+\"$@\"}; 'return' ;; ",
    "*) break ;; ",
    "esac; done; ",
    "'command' 'git' ${1+\"$@\"}; }",
);

const GIT_VALUE_OPTIONS: [&str; 10] =
    ["-C", "-c", "--attr-source", "--shallow-file", "--git-dir", "--separate-git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"];

fn single_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn bash_eval_word(on: crate::platform::Platform, command: &str) -> String {
    if on != crate::platform::Platform::Windows || !command.contains(r"\\") {
        return single_quoted(command);
    }
    // Git Bash can collapse adjacent backslashes in the -c argument.
    // Adjacent single-quoted fragments rejoin before eval parses the line.
    let mut word = String::with_capacity(command.len() + 4);
    word.push('\'');
    let mut slash = false;
    for ch in command.chars() {
        if slash && ch == '\\' {
            word.push_str("''");
        }
        if ch == '\'' {
            word.push_str("'\\''");
        } else {
            word.push(ch);
        }
        slash = ch == '\\';
    }
    word.push('\'');
    word
}

fn bash_script(command: &str, stamp: Option<&Path>) -> String {
    let quoted = bash_eval_word(crate::platform::platform(), command);
    match stamp {
        Some(path) => format!("{{ eval {quoted} && pwd -P >| {}; }} 2>&1", single_quoted(&path.to_string_lossy())),
        None => format!("eval {quoted}"),
    }
}

fn git_grep_c_locale(command: &str) -> Option<String> {
    if !cfg!(target_os = "macos") || !command.contains("git") || !command.contains("grep") || command.len() > 1000 || !command.is_ascii() {
        return None;
    }
    let crate::bash_ast::analyze::Outcome::Simple(simple) = crate::bash_ast::analyze::analyze(command) else { return None };
    if !crate::bash_ast::analyze::check_argv(&simple.commands, false, Some(simple.has_loop)).ok
        || !simple.bare_assignment_names.is_empty()
        || simple.commands.iter().any(|cmd| !cmd.env_vars.is_empty())
    {
        return None;
    }
    let greps: Vec<&[String]> = simple
        .commands
        .iter()
        .filter_map(|cmd| {
            let argv = &cmd.argv;
            let at = git_word_index(argv)?;
            let mut next = at + 1;
            while argv.get(next).is_some_and(|word| word.starts_with('-')) {
                next += if GIT_VALUE_OPTIONS.contains(&argv[next].as_str()) { 2 } else { 1 };
            }
            (argv.get(next).map(String::as_str) == Some("grep")).then(|| &argv[next + 1..])
        })
        .collect();
    static UNSAFE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^(?:--p|--op|--textc|-[A-Za-z0-9]*[OPf])").unwrap());
    if greps.is_empty() || greps.iter().flat_map(|args| args.iter()).any(|arg| UNSAFE.is_match(arg)) {
        return None;
    }
    let define = format!(
        "if ! 'typeset' -f 'git' >/dev/null 2>&1 && ! 'alias' 'git' >/dev/null 2>&1 && ( 'eval' {quoted} ) >/dev/null 2>&1; then 'eval' {quoted}; fi",
        quoted = single_quoted(GIT_GREP_FUNCTION)
    );
    Some(format!("{{ 'eval' '{}' 2>/dev/null || 'true'; }}", define.replace('\'', "'\\''")))
}

fn git_word_index(argv: &[String]) -> Option<usize> {
    use std::sync::LazyLock;
    static ASSIGNMENT: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=").unwrap());
    static EXEC_FLAGS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^-[cl]*(?:a(.*))?$").unwrap());
    static NICE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(?:-n|-n?-?\d+|--adjustment(?:=.*)?)$").unwrap());
    static DURATION: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^\+?(?:(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|0[xX](?:[\da-fA-F]+\.?[\da-fA-F]*|\.[\da-fA-F]+)(?:[pP][+-]?\d+)?|[iI][nN][fF](?:[iI][nN][iI][tT][yY])?)[smhd]?$").unwrap()
    });
    static GIT_PATH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?:^|[\\/])git(?:\.exe)?$").unwrap());
    let word = |at: usize| argv.get(at).map(String::as_str);
    let mut at = 0;
    while word(at).is_some_and(|w| ASSIGNMENT.is_match(w)) {
        at += 1;
    }
    while let Some(current) = word(at) {
        match current {
            "noglob" | "nocorrect" => at += 1,
            "builtin" => {
                at += 1;
                if word(at).is_some_and(|w| GIT_PATH.is_match(w)) {
                    return None;
                }
            }
            "command" => {
                at += 1;
                if word(at) == Some("-p") {
                    at += 1;
                }
                if word(at) == Some("--") {
                    at += 1;
                }
            }
            "exec" => {
                at += 1;
                while let Some(flags) = word(at).filter(|w| w.len() > 1 && matches!(w.as_bytes()[1], b'a' | b'c' | b'l')) {
                    let Some(found) = EXEC_FLAGS.captures(flags) else { break };
                    at += if found.get(1).is_some_and(|name| name.as_str().is_empty()) { 2 } else { 1 };
                }
                if word(at) == Some("--") {
                    at += 1;
                }
            }
            "nohup" => {
                at += 1;
                if word(at) == Some("--") {
                    at += 1;
                }
            }
            "time" => {
                at += 1;
                if word(at) == Some("-p") {
                    at += 1;
                }
                if word(at) == Some("--") {
                    at += 1;
                }
                while word(at).is_some_and(|w| ASSIGNMENT.is_match(w)) {
                    at += 1;
                }
            }
            "nice" => {
                at += 1;
                while let Some(flag) = word(at).filter(|w| NICE.is_match(w)) {
                    at += if flag == "-n" || flag == "--adjustment" { 2 } else { 1 };
                }
                if word(at) == Some("--") {
                    at += 1;
                }
            }
            "env" => {
                at += 1;
                while matches!(word(at), Some("-i" | "-" | "--ignore-environment")) {
                    at += 1;
                }
                if word(at) == Some("--") {
                    at += 1;
                }
                while word(at).is_some_and(|w| !w.starts_with(['-', '=']) && w.contains('=')) {
                    at += 1;
                }
                if word(at).is_some_and(|w| w.starts_with('-')) {
                    return None;
                }
            }
            "timeout" | "gtimeout" => {
                at += 1;
                while let Some(flag) = word(at).filter(|w| w.starts_with('-')) {
                    if flag == "--" {
                        at += 1;
                        break;
                    }
                    if matches!(flag, "-k" | "-s" | "--kill-after" | "--signal") {
                        at += 2;
                    } else if matches!(flag, "--preserve-status" | "--foreground" | "-v" | "--verbose")
                        || flag.starts_with("--kill-after=")
                        || flag.starts_with("--signal=")
                        || (flag.len() > 2 && matches!(flag.as_bytes()[1], b'k' | b's') && !flag[2..].contains(char::is_whitespace))
                    {
                        at += 1;
                    } else {
                        return None;
                    }
                }
                let duration = word(at)?;
                if !DURATION.is_match(duration) {
                    return None;
                }
                at += 1;
            }
            "git" => return Some(at),
            _ => return None,
        }
    }
    None
}

fn command_from(argv: &[std::ffi::OsString]) -> tokio::process::Command {
    let mut c = crate::platform::command_async(&argv[0]);
    c.args(&argv[1..]);
    if crate::env_registry::js_truthy("CLAUDE_CODE_DONT_INHERIT_ENV") {
        c.env_clear();
        if let Ok(sh) = std::env::var("SHELL") {
            c.env("SHELL", sh);
        }
        c.env("GIT_EDITOR", "true");
        c.env("CLAUDECODE", "1");
    } else {
        crate::sandbox::scrub::apply(&mut c);
    }
    for (name, value) in crate::agent_proxy::child_env() {
        c.env(name, value);
    }
    for name in crate::mcp::policy::hipaa_withheld_env() {
        c.env_remove(name);
    }
    withhold_exported_functions(&mut c);
    c
}

#[allow(clippy::too_many_arguments)]
fn sandboxed_command(rt: &Runtime, script: &str, command: &str, disable_sandbox: bool, typed: bool, keep: bool, network_lists: Option<Vec<String>>, kind: ShellKind) -> Result<(tokio::process::Command, bool, bool, Option<crate::sandbox::CommandNetworkLists>), String> {
    let policy = &*crate::sandbox::Policy::session();
    let cwd = rt.cwd();
    let roots = rt.policy.lock().unwrap().roots();
    let unsandboxed = |by_request: bool, network_lists: Option<Vec<String>>| {
        crate::sandbox::command_lists::bind(policy, "", network_lists, false).map(|lists| (capped_command(kind.argv(script, command)), by_request, false, lists))
    };
    if typed && !policy.active() && policy.allow_unsandboxed && !crate::env_registry::env_bool("CLAUDE_CODE_EVAL_CONFINED") { return unsandboxed(false, network_lists); }
    match crate::sandbox::confine(policy, &cwd, &roots, command, disable_sandbox, keep) {
        crate::sandbox::Confinement::Sandboxed(wrap) => {
            let mut child = capped_command(crate::sandbox::wrap_argv(&wrap, &kind.argv(script, command)));
            let command_id = policy.set_proxy_env(&mut child, command);
            policy.withhold_credential_env(&mut child);
            let lists = crate::sandbox::command_lists::bind(policy, &command_id, network_lists, true)?;
            Ok((child, false, true, lists))
        }
        crate::sandbox::Confinement::Unsandboxed { by_request } => unsandboxed(by_request, network_lists),
        crate::sandbox::Confinement::Refused(reason) => Err(reason.to_string()),
    }
}

fn capped_command(argv: Vec<std::ffi::OsString>) -> tokio::process::Command {
    let (argv, join) = super::tool_cgroup::place_shell(argv);
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut command = command_from(&argv);
    #[cfg(target_os = "linux")]
    if let Some(dir) = join {
        super::tool_cgroup::join_at_spawn(&mut command, &dir);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = join;
    command
}

fn kept_by_check(tool_use_id: &str, command: &str, disable_sandbox: bool, typed: bool) -> (bool, Option<&'static str>) {
    let keep = crate::sandbox::kept_by_check(tool_use_id, command, disable_sandbox);
    let exempt = keep && !crate::sandbox::counted_as_sandboxed(&crate::sandbox::Policy::session(), command, disable_sandbox);
    (keep, (exempt && !typed).then_some(crate::sandbox::KEPT_BY_CHECK_NOTE))
}

fn session_env_files() -> Vec<PathBuf> {
    if crate::execution_policy::hardened() {
        return Vec::new();
    }
    let session = std::env::var("CLAUDE_SESSION_ID").unwrap_or_default();
    if session.is_empty() {
        return Vec::new();
    }
    let dir = crate::hooks::session_env_dir(&session);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<((u8, u64), PathBuf)> = entries
        .flatten()
        .filter_map(|entry| Some((crate::hooks::env_file_rank(entry.file_name().to_str()?)?, entry.path())))
        .collect();
    files.sort_by_key(|(rank, _)| *rank);
    files.into_iter().map(|(_, path)| path).collect()
}

pub fn remove_shell_snapshot() {
    let held = SNAPSHOT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for path in held.retired.iter().chain(held.current.as_ref().and_then(Option::as_ref).map(|snapshot| &snapshot.path)) {
        let _ = std::fs::remove_file(path);
    }
}

struct Snapshot {
    path: PathBuf,
    bins: Vec<PathBuf>,
}

struct Snapshots {
    current: Option<Option<Snapshot>>,
    retired: Vec<PathBuf>,
}

static SNAPSHOT: std::sync::Mutex<Snapshots> = std::sync::Mutex::new(Snapshots { current: None, retired: Vec::new() });

static PLUGIN_BIN_CHECK_OWED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn plugin_bins_changed() {
    PLUGIN_BIN_CHECK_OWED.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub fn prewarm_shell_snapshot() {
    std::thread::spawn(|| {
        shell_snapshot();
    });
}

fn shell_snapshot() -> Option<PathBuf> {
    if crate::execution_policy::hardened() {
        return None;
    }
    let mut held = SNAPSHOT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut bins = None;
    if PLUGIN_BIN_CHECK_OWED.swap(false, std::sync::atomic::Ordering::SeqCst) {
        if let Some(built) = &held.current {
            let now = crate::plugin_market::enabled_plugin_bin_paths();
            let reason = match built {
                Some(snapshot) if snapshot.bins == now => None,
                Some(_) => Some("plugin bin/ PATH entries changed"),
                None => Some("its snapshot failed or is missing"),
            };
            match reason {
                None => crate::skills::debug_log_at("DEBUG", "Shell snapshot kept across plugin refresh: plugin bin/ PATH entries unchanged"),
                Some(reason) => {
                    crate::skills::debug_log_at("DEBUG", &format!("Shell snapshot dropped on plugin refresh ({reason}); the next Bash exec rebuilds it"));
                    if let Some(Some(old)) = held.current.take() {
                        held.retired.push(old.path);
                    }
                    bins = Some(now);
                }
            }
        }
    }
    if held.current.is_none() {
        let built = build_snapshot(bins.unwrap_or_else(crate::plugin_market::enabled_plugin_bin_paths));
        held.current = Some(built);
    }
    held.current.as_ref()?.as_ref().map(|snapshot| snapshot.path.clone())
}

fn build_snapshot(bins: Vec<PathBuf>) -> Option<Snapshot> {
    let shell = executor_shell();
    let flavor = if shell.to_string_lossy().contains("zsh") {
        "zsh"
    } else if shell.to_string_lossy().contains("bash") {
        "bash"
    } else {
        return None;
    };
    let body = snapshot_body(shell, flavor, snapshot_rc_file(flavor).as_deref(), &bins)?;
    // The reference makes the folder with the default mode and leaves it so
    // (2.1.337 @333993451: `mkdir(dir, {recursive: true})`).
    let dir = crate::config::config_dir().join("shell-snapshots");
    std::fs::create_dir_all(&dir).ok()?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let suffix: String = uuid::Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(6)
        .collect();
    let path = dir.join(format!("snapshot-{flavor}-{stamp}-{suffix}.sh"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(&path).ok()?;
    file.write_all(body.as_bytes()).ok()?;
    file.flush().ok()?;
    Some(Snapshot { path, bins })
}

/// The PATH the snapshot exports: this process's, with each plugin `bin/`
/// it lacks appended once, in order (2.1.337 `B4`/`tc`, chunk@333988900
/// `[337-flow]`). A plugin path holding the delimiter is left out.
fn snapshot_path(path: Option<&std::ffi::OsStr>, bins: &[PathBuf]) -> Option<String> {
    let mut joined = path.map(|path| path.to_string_lossy().into_owned());
    for bin in bins {
        let text = bin.to_string_lossy();
        if text.contains(':') {
            crate::skills::debug_log_at("DEBUG", &format!("Dropping plugin bin path that holds the PATH delimiter: {text}"));
            continue;
        }
        let current = joined.get_or_insert_with(String::new);
        if !current.split(':').any(|dir| dir == text) {
            if !current.is_empty() {
                current.push(':');
            }
            current.push_str(&text);
        }
    }
    joined
}

#[cfg(any(target_os = "macos", all(test, unix)))]
const MAC_PKILL: &str = r#"  local _cc_signal _cc_first _cc_pids _cc_app
  _cc_first=0 _cc_pids= _cc_app=
  _cc_signal="$(printf %s "${1:-}" | LC_ALL=C command tr a-z A-Z 2>/dev/null || true)"
  case "$_cc_signal" in
    -[0-9]|-[0-9][0-9]|-HUP|-SIGHUP|-INT|-SIGINT|-QUIT|-SIGQUIT|-ILL|-SIGILL|-TRAP|-SIGTRAP|-ABRT|-SIGABRT|-EMT|-SIGEMT|-FPE|-SIGFPE|-KILL|-SIGKILL|-BUS|-SIGBUS|-SEGV|-SIGSEGV|-SYS|-SIGSYS|-PIPE|-SIGPIPE|-ALRM|-SIGALRM|-TERM|-SIGTERM|-URG|-SIGURG|-STOP|-SIGSTOP|-TSTP|-SIGTSTP|-CONT|-SIGCONT|-CHLD|-SIGCHLD|-TTIN|-SIGTTIN|-TTOU|-SIGTTOU|-IO|-SIGIO|-XCPU|-SIGXCPU|-XFSZ|-SIGXFSZ|-VTALRM|-SIGVTALRM|-PROF|-SIGPROF|-WINCH|-SIGWINCH|-INFO|-SIGINFO|-USR1|-SIGUSR1|-USR2|-SIGUSR2) _cc_first=1 ;;
    *) _cc_signal=-TERM ;;
  esac
  if ! (shift "$_cc_first"; printf '%s\n' ${1+"$@"}) | command env -u GREP_OPTIONS LC_ALL=C grep -a -E '^[\^]?Claude[^/]*$|Claude[^/]*([.][]]?app| Helper)|^-([LSafilnovx]*[Fd]|$)' >/dev/null; then
    _cc_pids="$(shift "$_cc_first"; command pgrep ${1+"$@"} 2>/dev/null || true)"
  fi
  [ "$(printf '%s\n' "$_cc_pids" | command env -u GREP_OPTIONS LC_ALL=C grep -a -cvx '[0-9][0-9]*' || true)" = 0 ] || _cc_pids=""
  if [ -n "$_cc_pids" ]; then
    _cc_app="$(LC_ALL=C command pgrep -a '^Claude( Help.*)?$' 2>/dev/null || true)"
    if [ -n "$_cc_app" ] && ! (shift "$_cc_first"; printf '%s\n' ${1+"$@"}) | command env -u GREP_OPTIONS LC_ALL=C grep -a -E 'laude( |[^/]*$)' >/dev/null; then
      _cc_app="$(printf '%s\n' "$_cc_app"; command pgrep -a -P "$(printf '%s\n' "$_cc_app" | command paste -sd, -)" '^disclaimer$' 2>/dev/null | while read -r _cc_first; do command pgrep -a -P "$_cc_first" '^claude$' 2>/dev/null && printf '%s\n' "$_cc_first"; done || true)"
    fi
    _cc_app="$(printf '%s\n' "$_cc_app" | command env -u GREP_OPTIONS LC_ALL=C grep -a -xF "$_cc_pids" || true)"
  fi
  if [ -n "$_cc_app" ]; then
    printf 'pkill: skipped PID %s to keep Claude for Mac and its sessions running.\npkill: put options first. macOS reads later ones as patterns.\n' "$(printf '%s\n' "$_cc_app" | command paste -sd, -)" >&2
    printf '%s\n' "$_cc_pids" | { command env -u GREP_OPTIONS LC_ALL=C grep -a -vxF "$_cc_app" || true; } | command env LC_ALL=C /bin/sh -c 'exec 3>&1; s=1; while read -r p; do if e="$(env kill "$0" "$p" 2>&1 >&3)"; then s=0; else case "$e" in *"No such process"*) ;; *"not permitted"*) echo "pkill: operation not permitted on PID $p. Check its owner." >&2 ;; *) echo "pkill: unable to send $0 to PID $p. Check the signal." >&2 ;; esac; fi; done; exit $s' "${_cc_signal/#-SIG/-}"
    return $?
  fi
"#;

#[cfg(unix)]
const PKILL_HEAD: &str = r#"unalias pkill 2>/dev/null || true
function pkill {
  if [ -n "${CLAUDE_PID:-}" ] && [ -r "/proc/${CLAUDE_PID}/comm" ]; then
    local _cc_skip="" _cc_a
    local -a _cc_probe=()
"#;
#[cfg(unix)]
const PKILL_OPTIONS: &str = r#"    for _cc_a in ${1+"$@"}; do
      if [ -n "$_cc_skip" ]; then _cc_skip=""; continue; fi
      case "$_cc_a" in
        --signal) _cc_skip=1 ;;
        --signal=*|-e|--echo) ;;
        -[0-9]*) ;;
"#;
#[cfg(unix)]
const PKILL_PROBE: &str = r#"        -[PUGOF]?*) _cc_probe+=("$_cc_a") ;;
        -[ABCDEFGHIJKLMNOPQRSTUVWXYZ][ABCDEFGHIJKLMNOPQRSTUVWXYZ0-9]*) ;;
        *) _cc_probe+=("$_cc_a") ;;
      esac
    done
    if command pgrep ${_cc_probe[@]+"${_cc_probe[@]}"} 2>/dev/null | command grep -qx "${CLAUDE_PID}"; then
      printf 'pkill: refusing to run — this pattern matches the Claude CLI process (PID %s). Narrow the pattern, or target your own children with `pkill -P $$ ...`.\n' "${CLAUDE_PID}" >&2
      return 1
    fi
"#;
#[cfg(unix)]
const PKILL_TAIL: &str = r#"  command pkill ${1+"$@"}
}
"#;

#[cfg(target_os = "linux")]
const LINUX_DESKTOP_PKILL: &str = r#"    local _cc_found _cc_app _cc_status
    _cc_app=
    _cc_found="$(command pgrep -l ${_cc_probe[@]+"${_cc_probe[@]}"} 2>/dev/null || true)"
    if [[ "$_cc_found" == *" claude-desktop"* ]] && case x in X) false ;; esac && [ "$(printf '%s\n' ${1+"$@"} | command env -u GREP_OPTIONS LC_ALL=C grep -a -cE 'laude.{0,4}esk|^-([^-]*[Fv]|[AHefinox]*p|[Acefinox]+H|H([^U]|$)|io$|-(in|pi|re))' || true)" = 0 ]; then
      _cc_app="$(printf '%s\n' "$_cc_found" | LC_ALL=C command sed -n 's/^\([0-9][0-9]*\) claude-desktop$/\1/p' | command paste -sd, - || true)"
      if [ -n "$_cc_app" ] && [[ "$(command pkill --help 2>&1)" == *--pidfile* ]]; then
        _cc_status=0
        printf '%s\n' "$_cc_found" | LC_ALL=C command sed -n 's/^\([1-9][0-9]\{0,6\}\) .*/\1/p' 2>/dev/null | command /bin/sh -c '
          set +e -C; umask 077
          f=/proc/self/fd/3
          { n="$(command mktemp -u -p /dev/shm)" && command exec 3> "$n" && command rm -f -- "$n" && [ -f "$f" ] && echo >| "$f"; } 2>/dev/null || exit 125
          echo "pkill: skipped PID $0 to keep Claude for Linux running." >&2
          s=1
          while [ $s -lt 2 ] && read -r p; do
            case ",$0," in *",$p,"*) continue ;; esac
            echo "$p" >| "$f" || exit 1
            command pkill -F "$f" "$@" </dev/null
            r=$?; [ $r = 1 ] || s=$r
          done
          exit $s' "$_cc_app" ${1+"$@"} || _cc_status=$?
        [ "$_cc_status" = 125 ] || return "$_cc_status"
      fi
    fi
"#;

#[cfg(unix)]
fn pkill_shadow(ignore_ancestors: bool, protect_desktop: bool) -> String {
    let mut text = String::from(PKILL_HEAD);
    let linux_desktop = cfg!(target_os = "linux") && protect_desktop;
    if linux_desktop {
        text.push_str("    _cc_skip= _cc_probe=()\n");
    }
    text.push_str(PKILL_OPTIONS);
    if linux_desktop {
        text.push_str("        -USR[12]|-usr[12]|-hup|-int|-quit|-kill|-term|-stop|-cont|-sig[a-z]*) ;;\n");
    }
    text.push_str(PKILL_PROBE);
    if ignore_ancestors {
        text.push_str(&ignore_ancestors_lines("pkill", "    "));
    }
    #[cfg(target_os = "linux")]
    if linux_desktop {
        text.push_str(LINUX_DESKTOP_PKILL);
    }
    text.push_str("  fi\n");
    #[cfg(target_os = "macos")]
    if protect_desktop {
        text.push_str(MAC_PKILL);
    }
    text.push_str(PKILL_TAIL);
    text
}

fn ignores_ancestors() -> bool {
    super::artifact_def::cloud_session() && crate::flags::on("tengu_dreamy_sunbeam")
}

fn ignore_ancestors_lines(name: &str, indent: &str) -> String {
    format!("{indent}case \"$(command {name} --help 2>&1)\" in\n{indent}  *--ignore-ancestors*) set -- --ignore-ancestors ${{1+\"$@\"}} ;;\n{indent}esac\n")
}

fn pgrep_shadows() -> String {
    let shell = crate::embedded_search::Shell::current();
    let mut text = String::new();
    for name in ["pgrep", "pidwait"] {
        text.push_str(&format!("unalias {name} 2>/dev/null || true\nif command -v {name} >/dev/null 2>&1; then\n  function {name} {{\n"));
        text.push_str(&ignore_ancestors_lines(name, "    "));
        let run = crate::embedded_search::guarded(&shell, &format!("command {name} ${{1+\"$@\"}}"));
        text.push_str(&format!("    {run}\n  }}\nfi\n"));
    }
    text
}

const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(10);
const SNAPSHOT_MAX_BUFFER: usize = 1_048_576;

fn snapshot_rc_file(flavor: &str) -> Option<PathBuf> {
    let rc = crate::platform::home_dir()?.join(format!(".{flavor}rc"));
    rc.exists().then_some(rc)
}

fn snapshot_script(rc: Option<&Path>, dump: &str) -> String {
    let source = match rc {
        Some(rc) => format!("source \"{}\" < /dev/null", rc.display()),
        None => "# No user config file to source".to_string(),
    };
    format!("{source}\n{dump}")
}

fn snapshot_argv(shell: &Path, script: String) -> Vec<std::ffi::OsString> {
    vec![shell.as_os_str().to_owned(), "-c".into(), "-l".into(), script.into()]
}

/// Runs `command` to completion and returns its stdout, or nothing when it
/// fails, prints more than `cap` bytes, or outlives `timeout`. A probe that
/// is given up on is killed with its whole process group.
fn capture_bounded(mut command: std::process::Command, timeout: Duration, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let started = std::time::Instant::now();
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let Some(mut stdout) = child.stdout.take() else {
        stop_probe(&mut child);
        return None;
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        let mut chunk = [0u8; 8192];
        let complete = loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break true,
                Ok(read) if held.len() + read > cap => break false,
                Ok(read) => held.extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break false,
            }
        };
        let _ = sender.send(complete.then_some(held));
    });
    let Ok(Some(held)) = receiver.recv_timeout(timeout) else {
        stop_probe(&mut child);
        return None;
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success().then_some(held),
            Ok(None) if started.elapsed() < timeout => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                stop_probe(&mut child);
                return None;
            }
        }
    }
}

fn stop_probe(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: the probe leads its own process group; signalling it
        // touches no memory of this process.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// The snapshot file 2.1.346 writes (2.1.337 `SM`, chunk@333990100
/// `[337-flow]`; the bash file without a config file checked byte for byte
/// against 2.1.346 on Linux arm64): the alias reset, what the user's config
/// file defines (only when there is one; bash otherwise just turns alias
/// expansion on), the search and process shadows, and the PATH. The login
/// environment is not replayed: 2.1.346 only reports it to a desktop host
/// (`$4`/`H4`, chunk@333987300), never into the file.
fn snapshot_body(shell: &Path, flavor: &str, rc: Option<&Path>, bins: &[PathBuf]) -> Option<String> {
    let mut body = String::from("# Snapshot file\n# Unset all aliases to avoid conflicts with functions\nunalias -a 2>/dev/null || true\n");
    match rc {
        Some(rc) => body.push_str(&user_config_section(shell, flavor, rc)?),
        None if flavor == "bash" => body.push_str("shopt -s expand_aliases\n"),
        None => {}
    }
    body.push_str(&crate::embedded_search::current_snapshot_section());
    let ignore_ancestors = ignores_ancestors();
    #[cfg(unix)]
    {
        let protect_desktop = crate::config::growthbook_feature("tengu_snappy_parasol") == Some(serde_json::Value::Bool(true));
        body.push_str("# Shadow pkill to refuse patterns matching the CLI process\n");
        body.push_str(&pkill_shadow(ignore_ancestors, protect_desktop));
    }
    if ignore_ancestors {
        body.push_str("# Shadow pgrep and pidwait to leave their own ancestors out of the results\n");
        body.push_str(&pgrep_shadows());
    }
    if let Some(path) = snapshot_path(std::env::var_os("PATH").as_deref(), bins) {
        body.push_str(&format!("export PATH={}\n", quote_word(&path)));
    }
    Some(body)
}

/// What the user's config file leaves defined, read from a login shell that
/// sources it: shell options, functions and aliases.
fn user_config_section(shell: &Path, flavor: &str, rc: &Path) -> Option<String> {
    let dump = if flavor == "zsh" {
        "echo __ALIAS__; alias -L; echo __FUNC__; typeset -f; echo __OPT__; setopt"
    } else {
        "echo __SHOPT__; builtin shopt -p; echo __FUNC__; declare -f; echo __OPT__; builtin set -o; echo __ALIAS__; alias -p"
    };
    let script = snapshot_script(Some(rc), dump);
    let (argv, join) = super::tool_cgroup::place_shell(snapshot_argv(shell, script));
    let mut probe = crate::platform::command(&argv[0]);
    probe.args(&argv[1..]);
    if crate::env_registry::js_truthy("CLAUDE_CODE_DONT_INHERIT_ENV") {
        probe.env_clear();
    }
    #[cfg(target_os = "linux")]
    if let Some(dir) = join {
        super::tool_cgroup::join_std_at_spawn(&mut probe, &dir);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = join;
    // Detach the probe into its own session with no controlling terminal so
    // a shell's job control cannot take foreground ownership of `/dev/tty`
    // away from the TUI setup running alongside it, and so a probe that is
    // given up on can be killed as one process group.
    // SAFETY: setsid is async-signal-safe and touches no shared state.
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        probe.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    probe.env("SHELL", shell).env("GIT_EDITOR", "true").env("CLAUDECODE", "1").env_remove(RUN_MARK);
    let out = capture_bounded(probe, SNAPSHOT_TIMEOUT, SNAPSHOT_MAX_BUFFER)?;
    let text = String::from_utf8_lossy(&out);
    let mut section = "";
    let mut aliases = String::new();
    let mut shopt = String::new();
    let mut functions = String::new();
    let mut options = String::new();
    for line in text.lines() {
        match line.trim_end() {
            "__SHOPT__" => {
                section = "shopt";
                continue;
            }
            "__ALIAS__" => {
                section = "alias";
                continue;
            }
            "__FUNC__" => {
                section = "func";
                continue;
            }
            "__OPT__" => {
                section = "opt";
                continue;
            }
            _ => {}
        }
        if section == "opt" {
            // These builtins print option tables, not executable shell code.
            let mut words = line.split_whitespace();
            if let Some(name) = words.next().filter(|name| name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
                let state = words.next();
                let command = if flavor == "zsh" && matches!(state, None | Some("on")) {
                    Some("setopt ")
                } else if flavor == "bash" && (name == "monitor" || state == Some("on") && name != "keyword") {
                    Some("set -o ")
                } else {
                    None
                };
                if let Some(command) = command {
                    options.push_str(command);
                    options.push_str(name);
                    options.push('\n');
                }
            }
            continue;
        }
        let target = match section {
            "shopt" if line.starts_with("shopt -s ") || line.starts_with("shopt -u ") => &mut shopt,
            "alias" => &mut aliases,
            "func" => &mut functions,
            _ => continue,
        };
        if line.trim().is_empty() {
            continue;
        }
        target.push_str(line);
        target.push('\n');
    }
    let mut defined = shopt;
    defined.push_str(&functions);
    defined.push_str(&options);
    if flavor == "bash" {
        defined.push_str("shopt -s expand_aliases\n");
    }
    defined.push_str(&aliases);
    Some(defined)
}

fn is_bash_or_zsh(path: &Path) -> bool {
    let text = path.to_string_lossy();
    text.contains("bash") || text.contains("zsh")
}

/// The family `$SHELL` names: the text after its last separator decides,
/// then the whole path (2.1.337 `sP`/`Wsr`, chunk@330187508 `[337-flow]`).
fn shell_family(shell: &Path) -> Option<&'static str> {
    let whole = shell.to_string_lossy();
    let name = whole.rsplit(['/', '\\']).next().unwrap_or_default();
    let family = [name, &*whole].into_iter().find_map(|text| {
        if text.contains("zsh") {
            Some("zsh")
        } else if text.contains("bash") {
            Some("bash")
        } else {
            None
        }
    });
    family
}

/// The first usable shell in 2.1.346's detection order (2.1.337 generator `a`,
/// chunk@332106693 `[337-flow]`; strings "No suitable shell found",
/// "Using shell override: " at linux-x64 102665738/102665716, darwin-arm64
/// 82492830/82492808): `CLAUDE_CODE_SHELL` and `$SHELL` when they name bash
/// or zsh, then the preferred shell on `PATH`, then `/bin`, `/usr/bin`,
/// `/usr/local/bin` and `/opt/homebrew/bin` for the preferred shell and then
/// for the other, and only then the other shell on `PATH`. zsh is preferred
/// unless `$SHELL` names bash, so with no `$SHELL` Linux runs `/bin/bash`
/// ahead of a `PATH` that lists `/usr/bin` first.
fn pick_shell(
    override_shell: Option<&Path>,
    user_shell: Option<&Path>,
    which: impl Fn(&str) -> Option<PathBuf>,
    usable: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let named = [override_shell, user_shell].into_iter().flatten().filter(|path| is_bash_or_zsh(path)).map(Path::to_path_buf);
    let (first, second) = if user_shell.and_then(shell_family) == Some("bash") { ("bash", "zsh") } else { ("zsh", "bash") };
    let dirs = ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"];
    named
        .map(Some)
        .chain(std::iter::once_with(|| which(first)))
        .chain([first, second].into_iter().flat_map(|name| dirs.map(|dir| Some(Path::new(dir).join(name)))))
        .chain(std::iter::once_with(|| which(second)))
        .flatten()
        .find(|path| usable(path.as_path()))
}

pub fn executor_shell() -> &'static Path {
    static SHELL: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    SHELL.get_or_init(|| {
        if let Some(bash) = crate::platform::shell::git_bash() {
            return bash.to_path_buf();
        }
        let override_shell = std::env::var_os("CLAUDE_CODE_SHELL").map(PathBuf::from);
        let user_shell = std::env::var_os("SHELL").map(PathBuf::from);
        pick_shell(override_shell.as_deref(), user_shell.as_deref(), crate::platform::which, crate::platform::is_executable)
            .unwrap_or_else(|| PathBuf::from(if Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" }))
    })
}

/// The shell a command runs in. Both run through the same executor; only
/// how the script is built and what is read from its text differ.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ShellKind {
    Bash,
    PowerShell,
}

impl ShellKind {
    fn tool_name(self) -> &'static str {
        match self {
            ShellKind::Bash => "Bash",
            ShellKind::PowerShell => "PowerShell",
        }
    }

    fn argv(self, script: &str, command: &str) -> Vec<std::ffi::OsString> {
        match self {
            ShellKind::Bash => shell_argv(script, command),
            ShellKind::PowerShell => super::powershell::shell_argv(&super::powershell::shell_or_default(), script),
        }
    }
}

pub async fn execute(
    rt: Arc<Runtime>,
    input: Value,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
) -> ToolOutput {
    execute_with_background_policy(rt, input, tool_use_id, tx, true, None, false, None, ShellKind::Bash).await
}

pub(crate) async fn execute_powershell(
    rt: Arc<Runtime>,
    input: Value,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
    allow_background: bool,
) -> ToolOutput {
    execute_with_background_policy(rt, input, tool_use_id, tx, allow_background, None, false, None, ShellKind::PowerShell).await
}

pub async fn execute_typed(
    rt: Arc<Runtime>,
    input: Value,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
) -> ToolOutput {
    execute_with_background_policy(rt, input, tool_use_id, tx, true, None, true, None, ShellKind::Bash).await
}

pub async fn execute_foreground_only(
    rt: Arc<Runtime>,
    input: Value,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
) -> ToolOutput {
    execute_with_background_policy(rt, input, tool_use_id, tx, false, None, false, None, ShellKind::Bash).await
}

pub(crate) async fn execute_script(
    rt: Arc<Runtime>,
    input: Value,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
    wants_whole: bool,
) -> ToolOutput {
    execute_with_background_policy(rt, input, tool_use_id, tx, true, None, false, Some(wants_whole), ShellKind::Bash).await
}

pub(crate) struct CapturedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub success: bool,
    pub bash_edit_diff: Option<Value>,
}

pub(crate) async fn execute_foreground_capture(
    rt: Arc<Runtime>,
    input: Value,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
) -> Result<CapturedOutput> {
    let captured = Arc::new(parking_lot::Mutex::new(None));
    let output = execute_with_background_policy(rt, input, tool_use_id, tx, false, Some(captured.clone()), false, None, ShellKind::Bash).await;
    let result = captured.lock().take();
    result.ok_or_else(|| anyhow::anyhow!("{}", output.content))
}

pub(crate) enum SkillShell {
    Ran(CapturedOutput),
    Moved(String),
}

pub(crate) async fn execute_skill_shell(
    rt: Arc<Runtime>,
    command: &str,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
) -> Result<SkillShell> {
    let captured = Arc::new(parking_lot::Mutex::new(None));
    let output = execute_with_background_policy(rt, json!({ "command": command }), tool_use_id, tx, true, Some(captured.clone()), false, None, ShellKind::Bash).await;
    if let Some(ran) = captured.lock().take() {
        return Ok(SkillShell::Ran(ran));
    }
    if output.result.as_ref().is_some_and(|result| result.get("backgroundTaskId").is_some()) {
        return Ok(SkillShell::Moved(output.content));
    }
    Err(anyhow::anyhow!("{}", output.content))
}

fn foreground_io(cmd: &mut tokio::process::Command, cwd: &Path, session_id: &str, mark: &str) {
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    shell_env(cmd, cwd, session_id);
    // Not in 2.1.346's environment: kept so a process that leaves the
    // command's tree while holding its output pipes can still be ended.
    if !cfg!(windows) {
        cmd.env(RUN_MARK, mark);
    }
}

/// The session's part of a shell tool child's environment (2.1.337 `Msi`,
/// chunk@341397164, with `Fqe`, chunk@332981101): the scrub every user-code
/// child gets, then the session's identity, how it was started, whether
/// someone is watching, and where a nested session may leave notes.
fn shell_env(cmd: &mut tokio::process::Command, cwd: &Path, session_id: &str) {
    crate::hooks::scrub_child_env(cmd.as_std_mut());
    cmd.env("CLAUDECODE", "1").env("CLAUDE_CODE_SESSION_ID", session_id);
    #[cfg(windows)]
    windows_shell_env(cmd, cwd, session_id);
    #[cfg(unix)]
    unix_shell_env(cmd, session_id);
    #[cfg(not(windows))]
    let _ = cwd;
    cmd.env(crate::embedded_search::EXECPATH_ENV, crate::embedded_search::exec_path());
}

#[cfg(unix)]
fn unix_shell_env(cmd: &mut tokio::process::Command, session_id: &str) {
    // The session id this process exported for its own hooks is not the
    // child's; one it was started with passes through.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Ok(Some(inherited)) = crate::hooks::launch_env("CLAUDE_SESSION_ID") {
        cmd.env("CLAUDE_SESSION_ID", inherited);
    }
    cmd.env("GIT_EDITOR", "true")
        .env("CLAUDE_CODE_ENTRYPOINT", crate::config::startup_entrypoint(!crate::transcript::interactive()))
        .env("CLAUDE_CODE_CHILD_SESSION", "1")
        .env("CLAUDE_CODE_SESSION_ATTENDED", if crate::hooks::attended() { "1" } else { "0" })
        .env("CLAUDE_CODE_STARTER_READS_FOLDER_SETTINGS", if crate::hooks::reads_folder_settings() { "1" } else { "0" })
        .env("CLAUDE_PID", std::process::id().to_string())
        .env("AI_AGENT", format!("claude-code_{}_agent", crate::config::VERSION.replace('.', "-")))
        .env_remove("CLAUDE_CODE_CHILD_NOTES_DIR");
    if let Some(dir) = child_notes_dir(session_id) {
        cmd.env("CLAUDE_CODE_CHILD_NOTES_DIR", dir);
    }
}

/// `<project temp folder>/<session>/started`, made 0700 a level at a time
/// and refused when any level is not a real folder (2.1.337 `FPt`/`ovi`,
/// chunk@328957686). At most 128 folders are tried per process.
#[cfg(unix)]
fn child_notes_dir(session_id: &str) -> Option<PathBuf> {
    const MAX_TRIED: usize = 128;
    static TRIED: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<PathBuf, bool>>> =
        std::sync::LazyLock::new(Default::default);
    if session_id.len() != 36 || uuid::Uuid::parse_str(session_id).is_err() {
        return None;
    }
    if crate::config::growthbook_feature("tengu_valiant_honey") == Some(false.into()) {
        return None;
    }
    let dir = crate::scratchpad::project_temp_dir()?.join(session_id).join("started");
    let mut tried = TRIED.lock();
    let made = match tried.get(&dir) {
        Some(made) => *made,
        None if tried.len() >= MAX_TRIED => return None,
        None => {
            let made = make_notes_dir(&dir);
            tried.insert(dir.clone(), made);
            made
        }
    };
    made.then_some(dir)
}

#[cfg(unix)]
fn make_notes_dir(dir: &Path) -> bool {
    use std::os::unix::fs::DirBuilderExt;
    if crate::temp_root::ensure().is_err() {
        return false;
    }
    let (Some(session), Some(project)) = (dir.parent(), dir.parent().and_then(Path::parent)) else { return false };
    [project, session, dir].into_iter().all(|level| {
        let made = std::fs::DirBuilder::new().mode(0o700).create(level);
        (made.is_ok() || made.is_err_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists))
            && std::fs::symlink_metadata(level).is_ok_and(|meta| meta.is_dir())
    })
}

#[cfg(windows)]
fn windows_shell_env(cmd: &mut tokio::process::Command, cwd: &Path, session_id: &str) {
    let child = cmd.as_std_mut();
    crate::hooks::windows_child::shell(child, cwd, session_id);
    child.env("GIT_EDITOR", "true")
        .env_remove(RUN_MARK)
        .env_remove("CLAUDE_SESSION_ID")
        .env_remove("CLAUDE_CODE_SHELL_HANDOVER_PATH")
        .env_remove("CLAUDE_CODE_SHELL_HANDOVER_KEY")
        .env_remove("CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT");
}

fn turn_env(cmd: &mut tokio::process::Command, rt: &Runtime, kind: ShellKind) {
    if !rt.session_persistence {
        cmd.env("CLAUDE_CODE_STARTER_SAVES_NOTHING", "1");
    }
    if kind == ShellKind::PowerShell {
        cmd.env_remove(crate::embedded_search::EXECPATH_ENV);
    } else {
        let effort = rt.effort.lock().unwrap_or_else(|error| error.into_inner());
        if !effort.is_empty() {
            cmd.env("CLAUDE_EFFORT", effort.as_str());
        }
    }
    // The shell the Bash tool runs is the child's `SHELL`; a PowerShell
    // child gets none.
    #[cfg(unix)]
    match kind {
        ShellKind::Bash => cmd.env("SHELL", executor_shell()),
        ShellKind::PowerShell => cmd.env_remove("SHELL"),
    };
}

#[cfg(any(windows, test))]
fn windows_bash_failure_note(output: &str, code: i32, no_status: bool) -> Option<&'static str> {
    if output.trim().is_empty() {
        return Some(if no_status {
            "(Bash returned no output. The shell could not start, or was ended from outside. The exit code above is not the command's own.)"
        } else if code == 124 {
            "(Bash returned no output. A program that `timeout` stops can lose what it has printed but not yet written out. `python -u` writes at once.)"
        } else {
            "(Bash returned no output)"
        });
    }
    static WINDOWS_PATH: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"\b(?:FileNotFoundError: \[|cannot open file )[^\n]{0,200}?['"][\\/]{1,2}(?:tmp|[a-zA-Z])[\\/]|\b(?:ENOENT: no such file or directory, \w+|Cannot find module) '(?:/(?:tmp|[a-zA-Z])/|[A-Za-z]:\\{1,2}(?:tmp|[cde])\\)"#).unwrap()
    });
    WINDOWS_PATH.is_match(output).then_some("[If a Windows program such as python, node or R printed this: it cannot find a Git Bash path (/tmp/... or /c/...) that is written inside code. Pass the path as an argument, which Git Bash converts. /c/x can also be written C:/x, but /tmp is usually not C:/tmp.]")
}

fn shell_exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(-1)
}

#[cfg(unix)]
#[test]
fn a_killed_search_is_not_an_ordinary_no_match_exit() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    assert_eq!(shell_exit_code(ExitStatus::from_raw(1 << 8)), 1);
    assert_eq!(shell_exit_code(ExitStatus::from_raw(libc::SIGKILL)), 137);
    assert_eq!(shell_exit_code(ExitStatus::from_raw(libc::SIGTERM)), 143);
}

#[cfg(any(windows, test))]
fn decode_oem(bytes: &[u8], code_page: impl FnOnce() -> u32) -> std::borrow::Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return std::borrow::Cow::Borrowed(text);
    }
    let encoding = match code_page() {
        932 => encoding_rs::SHIFT_JIS,
        936 => encoding_rs::GBK,
        949 => encoding_rs::EUC_KR,
        950 => encoding_rs::BIG5,
        _ => return String::from_utf8_lossy(bytes),
    };
    encoding.decode_without_bom_handling(bytes).0
}

fn shell_text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    #[cfg(windows)]
    return decode_oem(bytes, || {
        // SAFETY: GetOEMCP takes no arguments and returns the system OEM code page.
        unsafe { windows_sys::Win32::Globalization::GetOEMCP() }
    });
    #[cfg(not(windows))]
    String::from_utf8_lossy(bytes)
}

#[test]
fn windows_shell_prefers_utf8_then_uses_the_oem_code_page() {
    assert_eq!(decode_oem("東京".as_bytes(), || panic!()), "東京");
    assert_eq!(decode_oem(&[0x93, 0xfa], || 932), "日");
    assert_eq!(decode_oem(&[0xd6, 0xd0], || 936), "中");
    assert_eq!(decode_oem(&[0xc7, 0xd1], || 949), "한");
    assert_eq!(decode_oem(&[0xa4, 0xa4], || 950), "中");
    assert_eq!(decode_oem(&[0xff], || 65001), "\u{fffd}");
}

const GH_LIMIT: &str = "<system-reminder>GitHub API rate limit exceeded (5,000/hr shared across all tools and agents). Run `gh api rate_limit --jq .resources` and sleep until reset before further gh calls. If polling in a loop, use ScheduleWakeup instead of retrying.</system-reminder>";

fn github_limit(command: &str, output: &str, now: std::time::Instant, last: &mut Option<std::time::Instant>) -> Option<&'static str> {
    use std::sync::LazyLock;
    static GH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?:^|[;&|]|\b(?:then|do)\b)\s*gh\s+").unwrap());
    static SKIP: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(?:auth|help|version|alias|completion|config)\b").unwrap());
    static LIMIT: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)API rate limit (?:already )?exceeded|exceeded a secondary rate limit|\bRATE_LIMITED\b").unwrap());
    if last.is_some_and(|at| now.duration_since(at).as_secs() < 60)
        || !GH.find_iter(command).any(|m| !SKIP.is_match(&command[m.end()..]))
        || !LIMIT.is_match(output)
    {
        return None;
    }
    *last = Some(now);
    Some(GH_LIMIT)
}

#[test]
fn github_limit_only_for_gh_and_once_a_minute() {
    let now = std::time::Instant::now();
    let mut last = None;
    for cmd in ["echo gh api", "gh auth status", "gh config"] {
        assert_eq!(github_limit(cmd, "RATE_LIMITED", now, &mut last), None);
    }
    assert_eq!(github_limit("gh api", "success", now, &mut last), None);
    assert_eq!(github_limit("cd repo && gh api", "API rate limit already exceeded", now, &mut last),
        Some("<system-reminder>GitHub API rate limit exceeded (5,000/hr shared across all tools and agents). Run `gh api rate_limit --jq .resources` and sleep until reset before further gh calls. If polling in a loop, use ScheduleWakeup instead of retrying.</system-reminder>"));
    assert_eq!(github_limit("gh api", "RATE_LIMITED", now + Duration::from_secs(59), &mut last), None);
    assert_eq!(github_limit("gh api", "RATE_LIMITED", now + Duration::from_secs(60), &mut last), Some(GH_LIMIT));
}

fn piped_test_failed(command: &str, output: &str) -> bool {
    if !command.contains('|') {
        return false;
    }
    static FAILED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"(?m)^(?:\*\* [A-Z ]{1,20} FAILED \*\*",
            r"|\s{0,4}Executed \d+ tests?, with (?:\d+ tests? skipped and )?[1-9]\d* failures?\b",
            r"|\S{1,2} {1,2}Test run with \d+ tests?(?: in \d+ suites?)? failed after ",
            r"|\d+ tests? completed, [1-9]\d* failed\b",
            r"|(?:\[\w+\] +)?BUILD FAILED\b)"
        )).unwrap()
    });
    fn has_pipeline(node: &crate::bash_ast::Node) -> bool {
        node.ty == "pipeline" || node.children.iter().any(|child| has_pipeline(child))
    }
    FAILED.is_match(output) && crate::bash_ast::parser::parse(command).root.is_some_and(|root| has_pipeline(&root))
}

#[test]
fn piped_test_failures_survive_a_successful_formatter() {
    for (command, summary) in [
        ("xcodebuild test", "** TEST EXECUTE FAILED **"),
        ("swift test", "  Executed 4 tests, with 1 test skipped and 2 failures (0 unexpected)"),
        ("swift test", "✘ Test run with 2 tests in 1 suite failed after 0.1 seconds."),
        ("./gradlew test", "12 tests completed, 1 failed"),
        ("./gradlew connectedCheck", "BUILD FAILED in 4s"),
    ] {
        assert!(piped_test_failed(&format!("{command} | tee log"), summary), "{summary}");
        assert!(!piped_test_failed(command, summary));
    }
    assert!(!piped_test_failed("swift test | tee log", "Executed 4 tests, with 0 failures"));
    assert!(!piped_test_failed("./gradlew test | tail", "12 tests completed, 0 failed"));
    assert!(!piped_test_failed("echo 'BUILD FAILED | example'", "BUILD FAILED | example"));
    assert!(!piped_test_failed("swift test || true", "Executed 4 tests, with 1 failure"));
}

async fn execute_with_background_policy(
    rt: Arc<Runtime>,
    input: Value,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
    allow_background: bool,
    captured: Option<Arc<parking_lot::Mutex<Option<CapturedOutput>>>>,
    typed: bool,
    script_output: Option<bool>,
    kind: ShellKind,
) -> ToolOutput {
    let bash = kind == ShellKind::Bash;
    let session_id = match rt.current_conversation_id() {
        Ok(id) => id,
        Err(error) => return ToolOutput::err(format!("Could not obtain conversation ID: {error}")),
    };
    let session_no_background = rt.bare || super::background_tasks_disabled();
    let allow_background = allow_background && !session_no_background;
    let Some(command) = input.get("command").and_then(|v| v.as_str()) else {
        return ToolOutput::err("command is required");
    };
    if command.trim().is_empty() {
        return ToolOutput::err("command must not be empty");
    }
    let _touch = crate::checkpoints::TouchOnDrop(!bash || !matches!(crate::bash_ast::readonly::check(command, false), crate::bash_ast::readonly::RoVerdict::Allow));
    if let Some(message) = crate::bash_guards::worktree::check_bash(&rt, command).filter(|_| bash) {
        return ToolOutput::err_pre_spawn(message);
    }
    let description = input
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or(command)
        .to_string();
    let (default_ms, max_ms) = super::bash_timeout_bounds();
    let requested_timeout = input.get("timeout").and_then(Value::as_f64).filter(|v| *v != 0.0);
    if input.get("run_in_background").and_then(|v| v.as_bool()) == Some(true) {
        if !allow_background {
            return ToolOutput::err(format!("Background {} is unavailable for workflow-origin agents", kind.tool_name()));
        }
        let limit_ms = super::background_limit_ms(requested_timeout.map(|value| value.max(0.0) as u64), rt.single_shot);
        let disable_sandbox = input.get("dangerouslyDisableSandbox").and_then(Value::as_bool) == Some(true);
        let kept = kept_by_check(tool_use_id, command, disable_sandbox, typed);
        return run_background(rt, command, &description, tool_use_id, tx, limit_ms.map(Duration::from_millis), session_id, disable_sandbox, kept, kind)
            .await;
    }
    let timeout_ms = requested_timeout
        .map(|value| value.max(0.0).min(max_ms as f64) as u64)
        .unwrap_or(default_ms);
    // What the call asked for, before the foreground maximum cut it: a moved
    // command keeps what is left of it in the background.
    let asked_ms = requested_timeout.map_or(timeout_ms, |value| value.max(0.0) as u64);

    let mode = rt.policy.lock().unwrap().mode.as_str().to_string();
    let cwd = rt.cwd();
    let cold = !super::bashdiff::warmed(&cwd);
    let model = rt.model.lock().unwrap().clone();
    let tracked = {
        let readers = super::bashdiff::Readers {
            outside: &|| {
                if crate::mods::started() {
                    Some("plugin_loaded")
                } else if crate::mods::declared() {
                    Some("plugins_loading")
                } else {
                    rt.hooks.has(crate::hooks::HookEvent::PostToolUse).then_some("post_tool_use_hook")
                }
            },
            sandbox_on: &|| crate::sandbox::Policy::session().active(),
            subagent_at_work: &|| rt.agent_task_id().is_some() || ["local_agent", "in_process_teammate", "local_workflow"].iter().any(|kind| rt.running_task_count(kind) > 0),
        };
        bash
            && super::bashdiff::enabled(&mode, &model)
            && super::bashdiff::needed(rt.interactive, &readers)
            && !super::bashdiff::moves_tree(command)
            && (cold || super::bashdiff::may_write(command))
    };
    let snapshot = if tracked {
        let snapshot = super::bashdiff::snapshot(&cwd).await;
        if snapshot.is_some() {
            super::bashdiff::mark_warmed(&cwd);
        }
        snapshot
    } else {
        None
    };

    let stamp = if crate::execution_policy::hardened() {
        // The session data directory stays outside the sandbox.
        crate::execution_policy::scratch_dir().join(format!(".bash-cwd-{}", uuid::Uuid::new_v4()))
    } else {
        rt.project_dir.join(format!(".bash-cwd-{tool_use_id}"))
    };
    let disable_sandbox = input.get("dangerouslyDisableSandbox").and_then(Value::as_bool) == Some(true);
    let (keep_sandbox, kept_note) = kept_by_check(tool_use_id, command, disable_sandbox, typed);
    // A served host's `sleepWatch` (Linux, bash, unsandboxed): the one long
    // `sleep` of the command is marked and followed once the shell runs it.
    let sleep_plan = if bash { sleep_watch_plan(command, captured.is_some(), disable_sandbox) } else { None };
    let first_word_sleep = bash && first_statement_sleeps(command);
    let can_auto_background = allow_background && sleep_plan.is_none() && !first_word_sleep;
    let main_agent = rt.agent_task_id().is_none();
    let applied_ms = auto_background_timeout(
        timeout_ms,
        main_agent,
        can_auto_background,
        if main_agent { 0 } else { subagent_cap_ms(&rt) },
        auto_background_env_ms(),
    );
    let subagent_capped = !main_agent && applied_ms < timeout_ms;
    let timeout = Duration::from_millis(applied_ms);
    let exec_command = match &sleep_plan {
        Some((found, config)) if config.mode == crate::bash_guards::sleep_watch::Mode::End => crate::bash_guards::sleep_watch::mark(command, found),
        _ => command.to_string(),
    };
    let script = if !bash {
        match super::powershell::command_string(&exec_command, Some(stamp.as_path())) {
            Ok(script) => script,
            Err(message) => return ToolOutput::err(message),
        }
    } else {
        bash_script(&exec_command, captured.is_none().then_some(stamp.as_path()))
    };
    if bash {
        if let Err(message) = crate::sandbox::scrub::count_script_calls(command) {
            return ToolOutput::err_thrown(message);
        }
    }
    let approved_lists = crate::sandbox::command_lists::take_approved(tool_use_id, command);
    let (mut cmd, sandbox_skipped, sandboxed, network_lists) = match sandboxed_command(&rt, &script, command, disable_sandbox, typed, keep_sandbox, approved_lists, kind) {
        Ok(plan) => plan,
        Err(reason) => return ToolOutput::err_pre_spawn(reason),
    };
    if !bash {
        super::powershell::apply_env(&mut cmd);
    }
    let seatbelt_profile = {
        let std = cmd.as_std();
        let mut args = std.get_args();
        (std.get_program() == crate::sandbox::SANDBOX_EXEC && args.next().is_some_and(|flag| flag == "-p"))
            .then(|| args.next().map(|profile| profile.to_string_lossy().into_owned()))
            .flatten()
    };
    // Every process the command starts carries this mark, which shows it is
    // the command's even once reparented away from the command's tree.
    let mark = uuid::Uuid::new_v4().simple().to_string();
    foreground_io(&mut cmd, &rt.cwd(), &session_id, &mark);
    turn_env(&mut cmd, &rt, kind);
    // A foreground-only command runs in its own process group, killed as a
    // whole once the call ends. Any other command stays in this session's
    // process group, so the terminal's job control (an interrupt, a hangup)
    // reaches it as it reaches the session.
    #[cfg(unix)]
    if !allow_background {
        cmd.process_group(0);
    }

    #[cfg(target_os = "macos")]
    let checkout = if sandboxed && seatbelt_profile.is_some() && captured.is_none() {
        let policy = crate::sandbox::Policy::session();
        if policy.allow_new_repositories && !policy.filesystem_disabled {
            cmd.as_std().get_current_dir().and_then(crate::sandbox::repositories::Checkout::before)
        } else {
            None
        }
    } else {
        None
    };
    #[cfg(windows)]
    let waiting = if !bash && !sandboxed && !sandbox_skipped && network_lists.is_none() {
        match head_start::take(&rt, &cmd, &script).await {
            Ok(waiting) => waiting,
            Err(message) => return ToolOutput::err(message),
        }
    } else {
        None
    };
    #[cfg(windows)]
    let ((mut child, job), mark) = match waiting {
        Some(pair) => pair,
        None => match crate::platform::ShellJob::spawn(&mut cmd) {
            Ok(shell) => (shell, mark),
            Err(e) => return ToolOutput::err(format!("Failed to start command: {e}")),
        },
    };
    #[cfg(windows)]
    let mut job = Some(job);
    #[cfg(not(windows))]
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => return ToolOutput::err(format!("Failed to start command: {e}")),
    };
    let sleep_note: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let sleep_done = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "linux")]
    if let (Some((found, config)), Some(pid)) = (sleep_plan, child.id()) {
        let (note, done) = (sleep_note.clone(), sleep_done.clone());
        tokio::task::spawn_blocking(move || {
            let host = crate::bash_guards::sleep_watch::LinuxHost { pid: std::process::id() };
            let outcome = crate::bash_guards::sleep_watch::watch(
                &host,
                pid,
                &|| !done.load(Ordering::SeqCst),
                found.seconds,
                &found.argument,
                config,
                &crate::bash_guards::sleep_watch::kept_shells,
                &|| true,
            );
            if let crate::bash_guards::sleep_watch::Outcome::Ended { note: Some(text), .. } = outcome {
                *note.lock().unwrap_or_else(|e| e.into_inner()) = Some(text);
            }
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = sleep_plan;
    // Held by the output readers: alive while some process the command
    // started still holds its output open.
    let pipes = Arc::new(());
    // Until the command and its output end or it moves to the background, a
    // call dropped meanwhile (`/background` cutting the turn off) kills all
    // of it, so nothing of it outlives the cut to run beside the session
    // that replays the call.
    #[cfg(unix)]
    let mut tree = child.id().map(|pid| CommandTree::new(pid, !allow_background, mark.clone(), Arc::downgrade(&pipes)));
    rt.policy.lock().unwrap().shell_ready = true;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let task_id = super::monitor::task_id();
    let run_id = super::monitor::run_id();
    let finished = Arc::new(AtomicBool::new(false));
    let announced = Arc::new(AtomicBool::new(false));
    let background_request = Arc::new(tokio::sync::Notify::new());
    let for_message = Arc::new(AtomicBool::new(false));
    let _backgroundable = allow_background.then(|| Backgroundable::register(tool_use_id, Movable {
        request: background_request.clone(),
        agent: rt.agent_task_id().map(str::to_string),
        armed: can_auto_background,
        for_message: for_message.clone(),
    }));
    let watcher = {
        let tx = tx.clone();
        let finished = finished.clone();
        let announced = announced.clone();
        let tool_use_id = tool_use_id.to_string();
        let description = command.to_string();
        let task_id = task_id.clone();
        let run_id = run_id.clone();
        let capture_mode = captured.is_some();
        let parent_task_id = rt.agent_task_id().map(str::to_string);
        tokio::spawn(async move {
            if capture_mode {
                return;
            }
            tokio::time::sleep(BACKGROUND_WAIT).await;
            if finished.load(Ordering::SeqCst) {
                return;
            }
            let polling = PollClock::start();
            polling.tick().await;
            if finished.load(Ordering::SeqCst) {
                return;
            }
            if !capture_mode {
                announced.store(true, Ordering::SeqCst);
                let _ = tx.send(crate::agent::AgentEvent::TaskStarted {
                    task_id,
                    run_id,
                    tool_use_id: tool_use_id.clone(),
                    description,
                    subagent_type: None,
                    spawn_depth: None,
                    parent_task_id,
                    task_type: "local_bash".into(),
                    prompt: None,
                    forked: false,
                    is_backgrounded: false,
                });
            }
        })
    };
    let _watcher_guard = AbortOnDrop(watcher.abort_handle());

    // Output is captured as it arrives: a command that expires is handed to
    // the task system along with everything it has printed so far.
    let limit = captured.as_ref().map(|_| 1024 * 1024);
    let sink = Arc::new(std::sync::Mutex::new(Sink { limit, ..Sink::default() }));
    let err_sink = Arc::new(std::sync::Mutex::new(Sink { limit, ..Sink::default() }));
    let _progress = RunningOutput::register(tool_use_id, &sink, &err_sink);
    // Bash merges the command's stderr into stdout inside its script;
    // PowerShell's two streams are merged here, in arrival order.
    let mut out_reader = stdout.map(|s| spawn_reader(s, sink.clone(), pipes.clone()));
    let mut err_reader = stderr.map(|s| spawn_reader(s, if bash { err_sink.clone() } else { sink.clone() }, pipes.clone()));
    drop(pipes);
    let started = tokio::time::Instant::now();
    let deadline = started + timeout;

    let mut by_user = false;
    let status = tokio::select! {
        status = child.wait() => Some(status),
        _ = tokio::time::sleep_until(deadline) => None,
        _ = background_request.notified(), if allow_background => {
            by_user = true;
            None
        }
    };
    #[cfg(windows)]
    if !allow_background {
        drop(job.take());
    }
    if status.is_none() && !allow_background {
        #[cfg(unix)]
        terminate(&mut child, true, Some(mark.clone())).await;
        #[cfg(windows)]
        for reader in [out_reader.take(), err_reader.take()].into_iter().flatten() {
            reader.abort();
        }
    }
    #[cfg(unix)]
    if status.is_some() || !allow_background {
        if let Some(tree) = tree.as_mut() {
            tree.reaped();
        }
    }
    // A foreground-only command takes what it left running in its group
    // with it.
    #[cfg(unix)]
    if let Some((pid, identity)) = tree.as_ref().filter(|_| !allow_background).and_then(CommandTree::led_group) {
        off_runtime(move || signal_led_group(pid, &identity, libc::SIGKILL)).await;
    }
    // Adopted commands keep their readers; foreground-only commands are reaped.
    if status.is_some() || !allow_background {
        if captured.is_some() {
            let readers = async {
                if let Some(reader) = out_reader.as_mut() {
                    let _ = reader.await;
                }
                if let Some(reader) = err_reader.as_mut() {
                    let _ = reader.await;
                }
            };
            if tokio::time::timeout_at(deadline, readers).await.is_err() {
                #[cfg(unix)]
                drop(tree.take());
                if let Some(reader) = out_reader { reader.abort(); }
                if let Some(reader) = err_reader { reader.abort(); }
                return ToolOutput::err("Skill command output pipes did not settle before timeout");
            }
        } else {
            if let Some(reader) = out_reader {
                let _ = reader.await;
            }
            if let Some(reader) = err_reader {
                let _ = reader.await;
            }
        }
        // The command and its output have ended: whatever it left running
        // is its own business now.
        #[cfg(windows)]
        if let Some(job) = job.take() {
            job.release();
        }
        #[cfg(unix)]
        if let Some(tree) = tree.take() {
            tree.release();
        }
    }
    finished.store(true, Ordering::SeqCst);
    sleep_done.store(true, Ordering::SeqCst);
    if status.is_some() && !typed {
        super::tool_cgroup::after_command();
    }
    watcher.abort();
    // A command that announced itself reports how it ended, whatever that was.
    let announce = |status: &str| {
        if announced.load(Ordering::SeqCst) {
            let _ = tx.send(crate::agent::AgentEvent::TaskNotification {
                task_id: task_id.clone(),
                run_id: run_id.clone(),
                tool_use_id: tool_use_id.to_string(),
                status: status.to_string(),
                output_file: String::new(),
                summary: command.to_string(),
                report_message_uuid: None,
                usage: None,
                forked: false,
                summary_is_report: false,
            });
        }
    };
    let status = match status {
        Some(status) => status,
        None => {
            if !by_user && (!allow_background || first_word_sleep) {
                if allow_background {
                    #[cfg(unix)]
                    terminate(&mut child, false, Some(mark.clone())).await;
                    #[cfg(windows)]
                    drop(job.take());
                }
                // The command is ended and reaped: its pid names nothing now.
                #[cfg(unix)]
                if let Some(tree) = tree.take() {
                    tree.release();
                }
                announce("failed");
                if !allow_background {
                    let _ = std::fs::remove_file(&stamp);
                }
                let captured = if allow_background {
                    String::new()
                } else {
                    let out = sink.lock().unwrap();
                    let err = err_sink.lock().unwrap();
                    format!("{}{}", shell_text(&out.held), shell_text(&err.held))
                };
                let elapsed = timeout_text(timeout);
                let mut output = ToolOutput::err(if session_no_background {
                    let captured = captured.trim_end();
                    format!(
                        "Exit code 143\nCommand timed out after {elapsed}{}{}",
                        if captured.is_empty() { "" } else { "\n" },
                        captured
                    )
                } else if allow_background {
                    format!("Exit code 143\nCommand timed out after {elapsed}")
                } else {
                    format!(
                        "{captured}{}Command timed out after {elapsed}",
                        if captured.is_empty() || captured.ends_with('\n') { "" } else { "\n" }
                    )
                });
                output.blocks = None;
                return output;
            }
            // The command moves to the background (or the user asked), so
            // the work is not thrown away; stopping it kills its tree and
            // everything carrying its mark.
            #[cfg(unix)]
            if let Some(tree) = tree.take() {
                tree.release();
            }
            let moved = if by_user && for_message.load(Ordering::SeqCst) {
                Moved::Message
            } else if by_user {
                Moved::User
            } else if asked_ms > max_ms && applied_ms == max_ms && super::background_deadline() {
                Moved::ForegroundMax
            } else {
                Moved::Timeout { capped: subagent_capped }
            };
            let extended = (moved == Moved::Message && message_moves_extend()).then_some(applied_ms);
            // Only the foreground maximum carries over unused time, not an earlier auto-background timer.
            let remaining = if moved == Moved::ForegroundMax { asked_ms - applied_ms } else { 0 };
            let limit = super::moved_background_limit(rt.single_shot, extended, remaining);
            return adopt_task(
                rt.clone(),
                session_id,
                child,
                #[cfg(windows)]
                job,
                sink.clone(),
                err_sink.clone(),
                task_id.clone(),
                run_id.clone(),
                tool_use_id,
                command,
                &description,
                timeout,
                moved,
                limit,
                announced.load(Ordering::SeqCst),
                tx.clone(),
                mark.clone(),
                network_lists,
            )
            .await;
        }
    };
    let out = std::mem::take(&mut sink.lock().unwrap().held);
    let err = std::mem::take(&mut err_sink.lock().unwrap().held);
    let exceeded = sink.lock().unwrap().exceeded || err_sink.lock().unwrap().exceeded;
    if let Some(captured) = captured {
        if exceeded {
            return ToolOutput::err("Skill command output exceeded the capture limit");
        }
        let success = status.as_ref().is_ok_and(|status| status.success());
        let bash_edit_diff = match &snapshot {
            Some(snapshot) => snapshot.diff().await,
            None => None,
        };
        *captured.lock() = Some(CapturedOutput {
            stdout: out,
            stderr: err,
            success,
            bash_edit_diff,
        });
        return ToolOutput::ok("");
    }
    let read_cap = if script_output == Some(true) { 64 * 1024 * 1024 } else { super::persist::bash_read_cap() };
    let raw_stdout = shell_text(&out[..out.len().min(read_cap)]);
    let stdout = if script_output.is_some() { raw_stdout.trim_end_matches('\n') } else { raw_stdout.trim_end() }.to_string();
    let stdout = match status.as_ref().is_ok_and(|status| !status.success()).then(|| disk_full_note(&rt.tasks_dir().join(format!("{task_id}.output")), out.is_empty())).flatten() {
        Some(note) if stdout.is_empty() => note,
        Some(note) => format!("{note}\n{stdout}"),
        None => stdout,
    };
    let stdout = if bash { crate::tui::ask_queue::take_hints(stdout, command, rt.depth == 0) } else { stdout };
    let stdout = if seatbelt_profile.is_some() { crate::sandbox::annotate_violations(command, &stdout) } else { stdout };
    #[cfg(target_os = "macos")]
    let stdout = match checkout.filter(|_| status.as_ref().is_ok_and(|exit| exit.success())).and_then(crate::sandbox::repositories::Checkout::finish) {
        Some(note) if stdout.is_empty() => note,
        Some(note) => format!("{stdout}\n{note}"),
        None => stdout,
    };
    let stdout = if sandboxed {
        crate::sandbox::git_set_aside::after_command();
        match crate::sandbox::git_set_aside::told() {
            Some(note) if stdout.is_empty() => note,
            Some(note) => format!("{stdout}\n{note}"),
            None => stdout,
        }
    } else {
        stdout
    };
    let stderr = shell_text(&err);
    let mut refused_sandbox = None;
    if let Some(profile) = seatbelt_profile.as_deref().filter(|_| status.as_ref().is_ok_and(|status| !status.success())) {
        let roots = rt.policy.lock().unwrap().roots();
        let printed = format!("{stderr}\n{stdout}");
        refused_sandbox = crate::sandbox::seatbelt_failure_text(&crate::sandbox::Policy::session(), profile, &printed, &rt.cwd(), &roots).await;
    }
    if refused_sandbox.is_none() && !stderr.trim().is_empty() {
        // The wrapper merges command stderr into stdout. A diagnosed sandbox
        // refusal keeps the launcher's exit status through the normal path.
        let _ = std::fs::remove_file(&stamp);
        announce("failed");
        return ToolOutput::err(format!("{stdout}{stderr}"));
    }
    #[cfg(windows)]
    let no_status = status.is_err();
    let raw_code = Some(status.map(shell_exit_code).unwrap_or(if cfg!(windows) { 1 } else { -1 }));
    let condition_false =
        bash && raw_code == Some(1) && crate::permissions::test_status_swallowed(command);
    let code = raw_code.filter(|code| *code != 1 || !condition_false);
    let ended = std::fs::read_to_string(&stamp)
        .ok()
        .map(|dir| dir.trim_start_matches('\u{feff}').trim().to_string())
        .filter(|dir| !dir.is_empty() && Path::new(dir) != rt.cwd());
    let _ = std::fs::remove_file(&stamp);
    // A `cd` that stays inside this session's working directories moves the
    // session with it. One that lands anywhere else is undone and reported.
    let mut reset_note = String::new();
    if let Some(dir) = ended {
        let dir = PathBuf::from(dir);
        if maintain_project_dir() {
            reset_cwd(&rt);
        } else {
            let roots = rt.policy.lock().unwrap().roots();
            if crate::permissions::dir_inside_dirs(&dir, &roots)
                && crate::execution_policy::file_refusal(&dir, &roots).is_none()
            {
                let before = rt.cwd();
                rt.set_cwd(dir.clone());
                rt.policy.lock().unwrap().cwd = dir.clone();
                if rt.depth == 0 {
                    tokio::spawn(crate::file_watch::on_cwd_changed(before, dir));
                }
            } else {
                reset_note = format!("\nShell cwd was reset to {}", reset_cwd(&rt).display());
            }
        }
    }

    fn reset_cwd(rt: &Runtime) -> PathBuf {
        if !crate::session::start_folder::enter(rt) {
            let root = rt.policy.lock().unwrap().root.clone();
            rt.set_cwd(root.clone());
            rt.policy.lock().unwrap().cwd = root;
        }
        rt.cwd()
    }

    #[cfg(windows)]
    if !bash && !sandboxed && !sandbox_skipped && network_lists.is_none() && rt.cwd() == cwd {
        head_start::prewarm_powershell(&rt);
    }

    let printed: std::borrow::Cow<str> = if out.len() > read_cap {
        let tail = String::from_utf8_lossy(&out[out.len().saturating_sub(8192)..]);
        std::borrow::Cow::Owned(format!("{raw_stdout}\n{tail}"))
    } else {
        std::borrow::Cow::Borrowed(&raw_stdout)
    };
    let git_notes = if bash && sandboxed && !typed { crate::sandbox::git_notes::notes(&crate::sandbox::Policy::session(), &printed, raw_code) } else { Vec::new() };
    let code = if bash && code == Some(0) && piped_test_failed(command, &printed) { Some(1) } else { code };
    let run_failed = code.is_some_and(|code| code != 0);
    let notes: Vec<&str> = kept_note.into_iter().chain(git_notes).collect();
    let lead = (!notes.is_empty()).then(|| notes.join(if run_failed { "\n\n" } else { "\n" }));
    let reset_note = match &lead {
        Some(note) if !run_failed && reset_note.is_empty() => format!("\n{note}"),
        Some(note) if !run_failed => format!("\n{note}\n{reset_note}"),
        _ => reset_note,
    };
    let mut combined = refused_sandbox.unwrap_or_else(|| match &lead {
        Some(_) if stdout.is_empty() && !run_failed => reset_note.trim_start().to_string(),
        _ => format!("{stdout}{reset_note}"),
    });
    if let Some(note) = lead.filter(|_| run_failed) {
        combined = if combined.trim_end().is_empty() { note } else { format!("{}\n\n{note}", combined.trim_end()) };
    }
    if let Some(code) = code {
        if code != 0 {
            #[cfg(windows)]
            if bash && !typed {
                if let Some(note) = windows_bash_failure_note(&combined, code, no_status) {
                    combined.push_str("\n\n");
                    combined.push_str(note);
                }
            }
            let thrown = if combined.is_empty() {
                format!("Exit code {code}")
            } else {
                format!("Exit code {code}\n{combined}")
            };
            combined = if typed { thrown } else { super::persist::error_text(&thrown) };
        }
    }
    let failed = code.is_some_and(|code| code != 0);
    // The sleep watcher's own word: the sleep was ended early, and why.
    if let Some(note) = sleep_note.lock().unwrap_or_else(|e| e.into_inner()).take() {
        combined = if combined.is_empty() { note } else { format!("{}\n\n{note}", combined.trim_end()) };
    }
    if combined.is_empty() {
        combined = format!("({} completed with no output)", kind.tool_name());
    }
    let persisted = if !failed && out.len() > read_cap {
        super::persist::save_shell_output(&rt, &session_id, &task_id, &out).map(|path| (path, out.len() as u64))
    } else {
        None
    };
    if bash && out.len() <= read_cap {
        record_printed_files(&rt, command, raw_code, Some(&stdout));
    }
    let patch = match &snapshot {
        Some(snapshot) => snapshot.diff().await,
        None => None,
    };
    if let Some(code) = code.filter(|_| bash) {
        super::git_operation::announce(&rt, &tx, &session_id, command, &printed, code == 0);
    }
    let mut output = if failed {
        let mut err = ToolOutput::err(combined);
        // A command that ran and reported a failure is not a tool error: the
        // text reaches the model unwrapped.
        err.blocks = None;
        err.thrown = Some(super::Thrown::shell());
        err
    } else {
        let mut ok = ToolOutput::ok(combined);
        let mut result = json!({
            "stdout": stdout,
            "stderr": reset_note,
            "interrupted": false,
            "isImage": false,
        });
        if condition_false {
            result["returnCodeInterpretation"] = json!("Condition is false");
        }
        result["noOutputExpected"] = json!(bash && no_output_expected(command));
        if sandbox_skipped {
            result["dangerouslyDisableSandbox"] = json!(true);
        }
        if let Some((path, size)) = &persisted {
            result["persistedOutputPath"] = json!(path);
            result["persistedOutputSize"] = json!(size);
            let lead = stdout.len() - stdout.trim_start().len();
            let me = match stdout[..lead].rfind('\n') {
                Some(newline) => &stdout[newline + 1..],
                None => stdout.as_str(),
            };
            let mut wire = super::persist::shell_message(path, *size, me);
            let note = reset_note.trim();
            if !note.is_empty() {
                wire.push('\n');
                wire.push_str(note);
            }
            ok.blocks = Some(Value::String(wire));
        }
        if bash {
            let operation = super::git_operation::classify(command, &printed);
            super::git_operation::report_state(&tx, &session_id, operation.as_ref(), command, &printed, code.unwrap_or_default(), &rt.cwd());
            if let Some(operation) = operation {
                result["gitOperation"] = operation;
            }
        }
        if let Some(patch) = patch {
            result["bashEditDiff"] = patch;
        }
        ok.result = Some(result);
        ok
    };
    if bash && command.contains("gh") {
        static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
        if let Some(note) = github_limit(command, &printed, std::time::Instant::now(), &mut LAST.lock().unwrap()) {
            if let Some(result) = &mut output.result {
                result["ghRateLimitHint"] = json!(note);
            }
            let text = match &mut output.blocks {
                Some(Value::String(text)) => text,
                _ => &mut output.content,
            };
            text.push('\n');
            text.push_str(note);
        }
    }
    if failed {
        announce("failed");
    } else {
        announce("completed");
    }
    output.summary = Some(
        command
            .lines()
            .next()
            .unwrap_or(command)
            .to_string(),
    );
    output
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const TERM_GRACE: Duration = Duration::from_millis(500);

const GRACE_POLL: Duration = Duration::from_millis(50);

pub(crate) const RUN_MARK: &str = "CLAUDE_CODE_SHELL_RUN";

async fn off_runtime<T: Default + Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.unwrap_or_default()
}

#[cfg(unix)]
fn signal_process(pid: u32, signal: libc::c_int) {
    if pid > 1 && pid != std::process::id() {
        // SAFETY: kill only sends a signal, to the pid checked above.
        unsafe { libc::kill(pid as libc::pid_t, signal) };
    }
}

#[cfg(unix)]
pub(super) fn signal_group(pgid: u32, signal: libc::c_int) {
    // SAFETY: getpgrp has no preconditions.
    if pgid > 1 && pgid as libc::pid_t != unsafe { libc::getpgrp() } {
        // SAFETY: killpg only sends a signal, to the group checked above.
        unsafe { libc::killpg(pgid as libc::pid_t, signal) };
    }
}

#[cfg(unix)]
struct ProcInfo {
    ppid: u32,
    pgid: u32,
    uid: u32,
    exited: bool,
    identity: String,
}

#[cfg(target_os = "macos")]
fn proc_info(pid: u32) -> Option<ProcInfo> {
    if pid == 0 {
        return None;
    }
    // SAFETY: proc_bsdinfo is plain data; all zeroes is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer is a proc_bsdinfo of exactly `size` bytes.
    let read = unsafe {
        libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size)
    };
    (read == size).then(|| ProcInfo {
        ppid: info.pbi_ppid,
        pgid: info.pbi_pgid,
        uid: info.pbi_ruid,
        exited: info.pbi_status == libc::SZOMB,
        identity: format!("{}:{}.{:06}", info.pbi_ruid, info.pbi_start_tvsec, info.pbi_start_tvusec),
    })
}

#[cfg(target_os = "linux")]
fn proc_info(pid: u32) -> Option<ProcInfo> {
    static BOOT: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|id| id.trim().to_string())
    });
    if pid == 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields counted from 3 (the state), after the parenthesised command name.
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let exited = matches!(fields.first().copied(), Some("Z" | "X" | "x"));
    let ppid = fields.get(1)?.parse().ok()?;
    let pgid = fields.get(2)?.parse().ok()?;
    let started: u64 = fields.get(19)?.parse().ok()?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let uid = status.lines().find_map(|line| line.strip_prefix("Uid:"))?.split_whitespace().next()?.parse().ok()?;
    let boot = BOOT.as_deref()?;
    Some(ProcInfo { ppid, pgid, uid, exited, identity: format!("{uid}:{boot}:{started}") })
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn proc_info(_pid: u32) -> Option<ProcInfo> {
    None
}

#[cfg(unix)]
fn started_of(identity: &str) -> Option<u64> {
    let stamp = identity.rsplit(':').next()?;
    match stamp.split_once('.') {
        Some((secs, micros)) => secs.parse::<u64>().ok()?.checked_mul(1_000_000)?.checked_add(micros.parse().ok()?),
        None => stamp.parse().ok(),
    }
}

#[cfg(target_os = "macos")]
fn listed_pids(list: impl Fn(*mut libc::c_void, libc::c_int) -> libc::c_int) -> Vec<u32> {
    let mut buffer: Vec<libc::pid_t> = vec![0; 1024];
    loop {
        let bytes = (buffer.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
        let found = list(buffer.as_mut_ptr().cast(), bytes);
        if found < 0 {
            return Vec::new();
        }
        let found = (found as usize).min(buffer.len());
        if found == buffer.len() && buffer.len() < 1 << 20 {
            buffer = vec![0; buffer.len() * 4];
            continue;
        }
        return buffer[..found].iter().filter(|&&pid| pid > 0).map(|&pid| pid as u32).collect();
    }
}

#[cfg(target_os = "linux")]
fn proc_table() -> Vec<(u32, u32, u32)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
            Some((pid, fields.get(1)?.parse().ok()?, fields.get(2)?.parse().ok()?))
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn all_pids() -> Vec<u32> {
    // SAFETY: the buffer holds `bytes` bytes of pids.
    listed_pids(|buffer, bytes| unsafe { libc::proc_listallpids(buffer, bytes) })
}

#[cfg(target_os = "linux")]
fn all_pids() -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries.flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok()).collect()
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn all_pids() -> Vec<u32> {
    Vec::new()
}

#[cfg(target_os = "macos")]
fn group_pids(pgid: u32) -> Vec<u32> {
    // SAFETY: the buffer holds `bytes` bytes of pids.
    listed_pids(|buffer, bytes| unsafe { libc::proc_listpgrppids(pgid as libc::pid_t, buffer, bytes) })
}

#[cfg(target_os = "linux")]
fn group_pids(pgid: u32) -> Vec<u32> {
    proc_table().into_iter().filter(|(_, _, group)| *group == pgid).map(|(pid, _, _)| pid).collect()
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn group_pids(_pgid: u32) -> Vec<u32> {
    Vec::new()
}

#[cfg(target_os = "macos")]
fn child_pids(parents: &[u32]) -> Vec<(u32, u32)> {
    parents
        .iter()
        .flat_map(|&parent| {
            // SAFETY: the buffer holds `bytes` bytes of pids.
            listed_pids(|buffer, bytes| unsafe { libc::proc_listchildpids(parent as libc::pid_t, buffer, bytes) })
                .into_iter()
                .map(move |child| (parent, child))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn child_pids(parents: &[u32]) -> Vec<(u32, u32)> {
    let mut found = Vec::new();
    for &parent in parents {
        // A parent that is gone has no children to list.
        let Ok(threads) = std::fs::read_dir(format!("/proc/{parent}/task")) else {
            continue;
        };
        for thread in threads.flatten() {
            let Ok(children) = std::fs::read_to_string(thread.path().join("children")) else {
                return proc_table()
                    .into_iter()
                    .filter(|(_, ppid, _)| parents.contains(ppid))
                    .map(|(pid, ppid, _)| (ppid, pid))
                    .collect();
            };
            found.extend(children.split_whitespace().filter_map(|child| child.parse().ok()).map(|child| (parent, child)));
        }
    }
    found
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn child_pids(_parents: &[u32]) -> Vec<(u32, u32)> {
    Vec::new()
}

#[cfg(target_os = "macos")]
fn environment_has(pid: u32, entry: &[u8]) -> bool {
    static ARG_MAX: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
        let mut value: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>();
        // SAFETY: the output is one c_int of `size` bytes.
        let read = unsafe {
            libc::sysctl(mib.as_mut_ptr(), 2, (&mut value as *mut libc::c_int).cast(), &mut size, std::ptr::null_mut(), 0)
        };
        if read == 0 && value > 0 { value as usize } else { 1 << 20 }
    });
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
    let mut buffer = vec![0u8; *ARG_MAX];
    let mut size = buffer.len();
    // SAFETY: the output buffer holds `size` bytes.
    let read = unsafe {
        libc::sysctl(mib.as_mut_ptr(), 3, buffer.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0)
    };
    // The argument count, then the executable path, arguments and
    // environment, each ending in NUL. The value is never an argument a
    // command outside this one could know to pass.
    read == 0 && buffer.get(4..size.min(buffer.len())).is_some_and(|strings| strings.split(|byte| *byte == 0).any(|part| part == entry))
}

#[cfg(target_os = "linux")]
fn environment_has(pid: u32, entry: &[u8]) -> bool {
    std::fs::read(format!("/proc/{pid}/environ")).is_ok_and(|environ| environ.split(|byte| *byte == 0).any(|part| part == entry))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn environment_has(_pid: u32, _entry: &[u8]) -> bool {
    false
}

#[cfg(unix)]
type Member = (u32, Option<String>);

#[cfg(unix)]
fn still_running(member: &Member) -> bool {
    match (&member.1, proc_info(member.0)) {
        (Some(identity), Some(info)) => !info.exited && info.identity == *identity,
        (Some(_), None) => false,
        (None, info) => info.is_none_or(|info| !info.exited),
    }
}

#[cfg(unix)]
fn freeze(member: &Member) -> bool {
    if !still_running(member) || !in_session(member.0) {
        return false;
    }
    signal_process(member.0, libc::SIGSTOP);
    if still_running(member) && in_session(member.0) {
        return true;
    }
    signal_process(member.0, libc::SIGCONT);
    false
}

#[cfg(unix)]
fn walkable(pid: u32) -> bool {
    pid > 1 && pid != std::process::id()
}

#[cfg(unix)]
fn walk_tree(roots: Vec<Member>, frozen: bool) -> Vec<Member> {
    let mut tree: Vec<Member> = Vec::new();
    let take = |member: &Member| if frozen { freeze(member) } else { still_running(member) };
    for root in roots {
        if walkable(root.0) && !tree.iter().any(|member| member.0 == root.0) && take(&root) {
            tree.push(root);
        }
    }
    let mut listed = 0;
    while listed < tree.len() {
        let parents: Vec<u32> = tree[listed..].iter().map(|member| member.0).collect();
        listed = tree.len();
        for (parent, child) in child_pids(&parents) {
            if !walkable(child) || tree.iter().any(|member| member.0 == child) || !in_session(child) {
                continue;
            }
            let Some(info) = proc_info(child) else {
                continue;
            };
            if info.exited || info.ppid != parent {
                continue;
            }
            let member = (child, Some(info.identity));
            if frozen && !freeze(&member) {
                continue;
            }
            tree.push(member);
        }
    }
    tree
}

#[cfg(unix)]
fn signal_frozen(members: &[Member], signal: libc::c_int) {
    for member in members.iter().filter(|member| still_running(member)) {
        signal_process(member.0, signal);
    }
    if signal != libc::SIGKILL {
        for member in members.iter().filter(|member| still_running(member)) {
            signal_process(member.0, libc::SIGCONT);
        }
    }
}

#[cfg(unix)]
fn kill_tree(roots: Vec<Member>) {
    let tree = walk_tree(roots, true);
    signal_frozen(&tree, libc::SIGKILL);
}

#[cfg(unix)]
fn in_session(pid: u32) -> bool {
    // SAFETY: getsid only reads the process table.
    let (own, theirs) = unsafe { (libc::getsid(0), libc::getsid(pid as libc::pid_t)) };
    own > 0 && theirs == own
}

#[cfg(unix)]
fn marked(mark: &str) -> Vec<Member> {
    let entry = format!("{RUN_MARK}={mark}");
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    all_pids()
        .into_iter()
        .filter(|pid| walkable(*pid))
        .filter_map(|pid| {
            let info = proc_info(pid).filter(|info| !info.exited && info.uid == uid)?;
            if !in_session(pid) || !environment_has(pid, entry.as_bytes()) {
                return None;
            }
            proc_info(pid).filter(|again| again.identity == info.identity)?;
            Some((pid, Some(info.identity)))
        })
        .collect()
}

#[cfg(unix)]
fn group_members(pgid: u32, leader: &str) -> Vec<Member> {
    let Some(since) = started_of(leader) else {
        return Vec::new();
    };
    if proc_info(pgid).is_some_and(|info| info.identity != leader) {
        return Vec::new();
    }
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    group_pids(pgid)
        .into_iter()
        .filter(|pid| walkable(*pid))
        .filter_map(|pid| {
            let info = proc_info(pid)?;
            let ours = !info.exited
                && info.pgid == pgid
                && info.uid == uid
                && started_of(&info.identity).is_some_and(|started| started >= since);
            ours.then_some((pid, Some(info.identity)))
        })
        .collect()
}

#[cfg(unix)]
fn signal_led_group(pgid: u32, leader: &str, signal: libc::c_int) {
    let mut stopped: Vec<Member> = Vec::new();
    for _ in 0..64 {
        let found: Vec<Member> = group_members(pgid, leader)
            .into_iter()
            .filter(|member| !stopped.iter().any(|known| known.0 == member.0))
            .filter(freeze)
            .collect();
        if found.is_empty() {
            break;
        }
        stopped.extend(found);
    }
    signal_frozen(&stopped, signal);
}

#[cfg(unix)]
#[derive(Clone)]
struct Run {
    pid: u32,
    own_group: bool,
    identity: Option<String>,
    mark: String,
    pipes: std::sync::Weak<()>,
}

#[cfg(unix)]
impl Run {
    fn kill(&self, unreaped: bool) {
        if self.own_group {
            if unreaped {
                signal_group(self.pid, libc::SIGKILL);
            } else if let Some(identity) = &self.identity {
                signal_led_group(self.pid, identity, libc::SIGKILL);
            }
        }
        let mut roots = marked(&self.mark);
        match (&self.identity, unreaped) {
            (Some(identity), _) => roots.push((self.pid, Some(identity.clone()))),
            (None, true) => roots.push((self.pid, None)),
            (None, false) => {}
        }
        kill_tree(roots);
    }

    fn pipes_open(&self) -> bool {
        self.pipes.strong_count() > 0
    }
}

#[cfg(unix)]
static RUNNING: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, Run>>> =
    std::sync::LazyLock::new(Default::default);

#[cfg(unix)]
static CUT: std::sync::LazyLock<parking_lot::Mutex<Vec<(u64, Run)>>> = std::sync::LazyLock::new(Default::default);

static CUT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn begin_cut() -> u64 {
    CUT_GENERATION.fetch_add(1, Ordering::SeqCst) + 1
}

#[cfg(unix)]
struct CommandTree {
    mark: String,
    reaped: bool,
}

#[cfg(unix)]
impl CommandTree {
    fn new(pid: u32, own_group: bool, mark: String, pipes: std::sync::Weak<()>) -> Self {
        let identity = proc_info(pid).map(|info| info.identity);
        RUNNING.lock().insert(mark.clone(), Run { pid, own_group, identity, mark: mark.clone(), pipes });
        Self { mark, reaped: false }
    }

    fn reaped(&mut self) {
        self.reaped = true;
    }

    fn release(self) {
        RUNNING.lock().remove(&self.mark);
    }

    fn led_group(&self) -> Option<(u32, String)> {
        let running = RUNNING.lock();
        let run = running.get(&self.mark).filter(|run| run.own_group)?;
        Some((run.pid, run.identity.clone()?))
    }
}

#[cfg(unix)]
impl Drop for CommandTree {
    fn drop(&mut self) {
        let Some(run) = RUNNING.lock().remove(&self.mark) else {
            return;
        };
        run.kill(!self.reaped);
        if run.pipes_open() {
            CUT.lock().push((CUT_GENERATION.load(Ordering::SeqCst), run));
        }
    }
}

pub(crate) fn kill_foreground_commands() {
    #[cfg(unix)]
    {
        let runs: Vec<Run> = RUNNING.lock().drain().map(|(_, run)| run).collect();
        for run in runs {
            // Whether its shell is reaped is not known here: only what is
            // identified is killed.
            run.kill(false);
        }
    }
}

pub(crate) async fn settle_cut_commands(cut: u64, limit: Duration) -> usize {
    #[cfg(unix)]
    {
        let deadline = std::time::Instant::now() + limit;
        loop {
            let runs: Vec<Run> = {
                let mut cuts = CUT.lock();
                // Earlier cuts were settled (or refused) in their time.
                cuts.retain(|(generation, run)| *generation >= cut && run.pipes_open());
                cuts.iter().filter(|(generation, _)| *generation == cut).map(|(_, run)| run.clone()).collect()
            };
            if runs.is_empty() {
                return 0;
            }
            if std::time::Instant::now() >= deadline {
                return runs.len();
            }
            off_runtime(move || {
                for run in &runs {
                    run.kill(false);
                }
            })
            .await;
            tokio::time::sleep(GRACE_POLL).await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (cut, limit);
        0
    }
}

#[cfg(unix)]
async fn terminate(child: &mut tokio::process::Child, own_group: bool, mark: Option<String>) {
    if let Some(pid) = child.id() {
        let deadline = std::time::Instant::now() + TERM_GRACE;
        match proc_info(pid).map(|info| info.identity) {
            Some(identity) => {
                let (ask_mark, ask_identity) = (mark.clone(), identity.clone());
                let mut tree = off_runtime(move || {
                    let mut roots = ask_mark.as_deref().map(marked).unwrap_or_default();
                    if own_group {
                        signal_led_group(pid, &ask_identity, libc::SIGTERM);
                        roots.retain(|member| proc_info(member.0).is_none_or(|info| info.pgid != pid));
                    } else {
                        roots.insert(0, (pid, Some(ask_identity)));
                    }
                    let tree = walk_tree(roots, true);
                    signal_frozen(&tree, libc::SIGTERM);
                    tree
                })
                .await;
                loop {
                    let leader = identity.clone();
                    let (left, group_left) = off_runtime(move || {
                        let left = walk_tree(tree, false);
                        let group_left = own_group && !group_members(pid, &leader).is_empty();
                        (left, group_left)
                    })
                    .await;
                    tree = left;
                    if (tree.is_empty() && !group_left) || std::time::Instant::now() >= deadline {
                        break;
                    }
                    tokio::time::sleep(GRACE_POLL).await;
                }
                off_runtime(move || {
                    if own_group {
                        signal_led_group(pid, &identity, libc::SIGKILL);
                    }
                    if let Some(mark) = mark {
                        tree.extend(marked(&mark));
                    }
                    kill_tree(tree);
                })
                .await;
            }
            // Where processes cannot be identified, only what is sound while
            // the shell is unreaped, done here and not off the runtime: the
            // shell, or the group it leads.
            None => {
                let signal = |sig| if own_group { signal_group(pid, sig) } else { signal_process(pid, sig) };
                signal(libc::SIGTERM);
                tokio::time::sleep(TERM_GRACE).await;
                signal(libc::SIGKILL);
            }
        }
    }
    let _ = child.kill().await;
}

type SinkPair = (Arc<std::sync::Mutex<Sink>>, Arc<std::sync::Mutex<Sink>>);

static RUNNING_OUTPUT: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, SinkPair>>> =
    std::sync::LazyLock::new(Default::default);

const BACKGROUND_WAIT: Duration = Duration::from_millis(2000);
const POLL_INTERVAL: Duration = Duration::from_millis(1000);

static POLL_PHASE: parking_lot::Mutex<Option<(tokio::time::Instant, usize)>> = parking_lot::Mutex::new(None);

struct PollClock;

impl PollClock {
    fn start() -> Self {
        let mut phase = POLL_PHASE.lock();
        match phase.as_mut() {
            Some((_, users)) => *users += 1,
            None => *phase = Some((tokio::time::Instant::now(), 1)),
        }
        PollClock
    }

    async fn tick(&self) {
        let Some((origin, _)) = *POLL_PHASE.lock() else { return };
        let ticks = tokio::time::Instant::now().duration_since(origin).as_millis() / POLL_INTERVAL.as_millis() + 1;
        tokio::time::sleep_until(origin + POLL_INTERVAL * ticks as u32).await;
    }
}

impl Drop for PollClock {
    fn drop(&mut self) {
        let mut phase = POLL_PHASE.lock();
        if let Some((_, users)) = phase.as_mut() {
            *users -= 1;
            if *users == 0 {
                *phase = None;
            }
        }
    }
}

static BACKGROUNDABLE: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, Movable>>> =
    std::sync::LazyLock::new(Default::default);

struct Movable {
    request: Arc<tokio::sync::Notify>,
    agent: Option<String>,
    armed: bool,
    for_message: Arc<AtomicBool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Moved {
    User,
    Message,
    ForegroundMax,
    Timeout { capped: bool },
}

const SUBAGENT_CAP_MS: u64 = 180_000;

const AUTO_BACKGROUND_FLOOR_MS: u64 = 2_000;

fn first_statement_sleeps(command: &str) -> bool {
    crate::bash_ast::readonly::le(command)
        .first()
        .and_then(|statement| statement.split_whitespace().next().map(|word| word == "sleep"))
        .unwrap_or(false)
}

fn timeout_text(timeout: Duration) -> String {
    if timeout.as_secs() == 0 {
        format!("{}ms", timeout.as_millis())
    } else {
        crate::fast_mode::duration_text(timeout.as_millis() as i64)
    }
}

fn auto_background_env_ms() -> Option<i64> {
    let spec = crate::env_registry::IntSpec { min: None, max: None, digits_only: false, whole_value: false };
    crate::env_registry::parse_int(crate::env_registry::process_env("CLAUDE_CODE_AUTO_BACKGROUND_TIMEOUT_MS").as_deref(), &spec)
}

fn auto_background_timeout(requested_ms: u64, main_agent: bool, can_auto_background: bool, subagent_cap_ms: u64, env_ms: Option<i64>) -> u64 {
    if !can_auto_background {
        return requested_ms;
    }
    let cap = if main_agent { env_ms.unwrap_or(0) } else { subagent_cap_ms.min(i64::MAX as u64) as i64 };
    if cap <= 0 {
        return requested_ms;
    }
    requested_ms.min((cap as u64).max(AUTO_BACKGROUND_FLOOR_MS))
}

fn subagent_cap_ms(rt: &Runtime) -> u64 {
    let Some(agent) = rt.agent_task_id() else {
        return 0;
    };
    if !super::task::is_background(agent) || super::task::unhosted_print_session() || rt.single_shot || super::task::print_input_closed() {
        return 0;
    }
    subagent_cap_for_cache(subagent_cache_ttl(rt))
}

fn subagent_cap_for_cache(ttl: &str) -> u64 {
    if ttl == "off" || ttl == "1h" { 0 } else { SUBAGENT_CAP_MS }
}

fn subagent_cache_ttl(rt: &Runtime) -> &'static str {
    let model = rt.model.lock().map(|model| model.clone()).unwrap_or_default();
    if !crate::model_switch::caching(&model) {
        return "off";
    }
    let hour = crate::api::cache_ttl_1h(false, rt.api.cache_1h_eligible())
        && crate::env_registry::env_enum("CLAUDE_CODE_MESSAGES_PROMPT_CACHE_TTL") != Some("5m");
    if hour { "1h" } else { "5m" }
}

struct Backgroundable(String);

impl Backgroundable {
    fn register(id: &str, movable: Movable) -> Self {
        BACKGROUNDABLE.lock().insert(id.to_string(), movable);
        Self(id.to_string())
    }
}

impl Drop for Backgroundable {
    fn drop(&mut self) {
        BACKGROUNDABLE.lock().remove(&self.0);
    }
}

pub(crate) fn background_foreground_commands() -> usize {
    let commands = BACKGROUNDABLE.lock();
    for movable in commands.values() {
        movable.request.notify_one();
    }
    commands.len()
}

pub(crate) fn background_foreground_command(tool_use_id: &str) -> bool {
    match BACKGROUNDABLE.lock().get(tool_use_id) {
        Some(movable) => {
            movable.request.notify_one();
            true
        }
        None => false,
    }
}

pub(crate) fn foreground_commands_of(agent: Option<&str>) -> Vec<String> {
    BACKGROUNDABLE.lock().iter().filter(|(_, movable)| movable.agent.as_deref() == agent).map(|(id, _)| id.clone()).collect()
}

pub(crate) fn move_command_for_message(tool_use_id: &str) -> bool {
    match BACKGROUNDABLE.lock().get(tool_use_id) {
        Some(movable) => {
            movable.for_message.store(true, Ordering::SeqCst);
            movable.request.notify_one();
            true
        }
        None => false,
    }
}

pub(crate) fn agent_commands_movable(agent_id: &str) -> Option<usize> {
    let commands = BACKGROUNDABLE.lock();
    let mut held = 0;
    for (tool_use_id, movable) in commands.iter().filter(|(_, movable)| movable.agent.as_deref() == Some(agent_id)) {
        if !movable.armed || super::task::call_queued_behind(tool_use_id) {
            return None;
        }
        held += 1;
    }
    Some(held)
}

pub(crate) fn move_agent_commands_for_message(agent_id: &str) -> usize {
    let commands = BACKGROUNDABLE.lock();
    let held: Vec<(&String, &Movable)> = commands.iter().filter(|(_, movable)| movable.agent.as_deref() == Some(agent_id)).collect();
    if held.iter().any(|(tool_use_id, movable)| !movable.armed || super::task::call_queued_behind(tool_use_id)) {
        return 0;
    }
    for (_, movable) in &held {
        movable.for_message.store(true, Ordering::SeqCst);
        movable.request.notify_one();
    }
    held.len()
}

pub(crate) fn backgroundable(tool_use_id: &str) -> bool {
    BACKGROUNDABLE.lock().contains_key(tool_use_id)
}

pub(crate) fn shown_timeout_ms(input: &Value) -> Option<u64> {
    let asked = input.get("timeout").and_then(Value::as_f64).filter(|ms| *ms != 0.0)?;
    let (_, max_ms) = super::bash_timeout_bounds();
    Some(asked.max(0.0).min(max_ms as f64) as u64)
}

struct RunningOutput(String);

impl RunningOutput {
    fn register(tool_use_id: &str, out: &Arc<std::sync::Mutex<Sink>>, err: &Arc<std::sync::Mutex<Sink>>) -> Self {
        RUNNING_OUTPUT.lock().unwrap_or_else(|error| error.into_inner())
            .insert(tool_use_id.to_string(), (out.clone(), err.clone()));
        RunningOutput(tool_use_id.to_string())
    }
}

impl Drop for RunningOutput {
    fn drop(&mut self) {
        RUNNING_OUTPUT.lock().unwrap_or_else(|error| error.into_inner()).remove(&self.0);
    }
}

pub(crate) fn output_so_far(tool_use_id: &str) -> Option<String> {
    let (out, err) = RUNNING_OUTPUT.lock().unwrap_or_else(|error| error.into_inner()).get(tool_use_id).cloned()?;
    let out = out.lock().unwrap_or_else(|error| error.into_inner());
    let err = err.lock().unwrap_or_else(|error| error.into_inner());
    if out.file.is_some() {
        return None;
    }
    Some(format!("{}{}", shell_text(&out.held), shell_text(&err.held)))
}

#[derive(Default)]
struct Sink {
    file: Option<std::fs::File>,
    held: Vec<u8>,
    limit: Option<usize>,
    exceeded: bool,
}

const MAX_TASK_OUTPUT_BYTES: u64 = 5_368_709_120;
const OUTPUT_CAP_MARKER: &[u8] = b"\n[output truncated: exceeded 5GB disk cap]\n";

static CAPPED_OUTPUTS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<(u64, u64)>>> = std::sync::LazyLock::new(Default::default);

pub(crate) fn append_task_output(file: &mut std::fs::File, bytes: &[u8]) {
    let Ok(meta) = file.metadata() else {
        let _ = file.write_all(bytes);
        return;
    };
    let Ok(key) = crate::platform::file_identity(file) else {
        let _ = file.write_all(bytes);
        return;
    };
    let mut capped = CAPPED_OUTPUTS.lock().unwrap_or_else(|error| error.into_inner());
    if capped.contains(&key) {
        return;
    }
    if meta.len() + bytes.len() as u64 > MAX_TASK_OUTPUT_BYTES {
        capped.insert(key);
        let _ = file.write_all(OUTPUT_CAP_MARKER);
    } else {
        let _ = file.write_all(bytes);
    }
}

pub(crate) fn append_task_trailer(file: &mut std::fs::File, trailer: &str) {
    append_task_output(file, trailer.as_bytes());
    let _ = file.flush();
}

#[cfg(unix)]
static OUTPUT_IDENTITY: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<PathBuf, (u64, u64)>>> =
    std::sync::LazyLock::new(Default::default);

static LINKED_OUTPUTS: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<PathBuf, PathBuf>>> =
    std::sync::LazyLock::new(Default::default);

pub(crate) fn output_identity(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        OUTPUT_IDENTITY.lock().get(path).copied()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

pub(crate) fn linked_output(path: &Path) -> Option<PathBuf> {
    LINKED_OUTPUTS.lock().get(path).cloned()
}

pub(crate) fn create_task_output(path: &Path) -> std::io::Result<std::fs::File> {
    if std::fs::symlink_metadata(path).is_ok() {
        std::fs::remove_file(path)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        options.custom_flags(crate::platform::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(std::io::Error::other("the output file is not a regular file with one name"));
        }
        OUTPUT_IDENTITY.lock().insert(path.to_path_buf(), (meta.dev(), meta.ino()));
    }
    Ok(file)
}

const FREE_SPACE_ADVICE: &str = "Free space on that volume, or restart Claude Code with CLAUDE_CODE_TMPDIR set to a directory on another one, then retry. If this is the user's own computer, tell them before deleting anything to make room.";

struct VolumeSpace {
    free_bytes: u128,
    blocks: u128,
    files: u128,
    free_files: u128,
}

fn disk_full_text(root: &str, space: Option<&VolumeSpace>, printed_nothing: bool, probe: impl FnOnce() -> Option<&'static str>) -> Option<String> {
    let lost = if printed_nothing { "whatever this command printed was lost" } else { "this command's output may be cut short" };
    let so = format!("so {lost} and its own writes may have failed with \"No space left on device\".");
    let read = space.is_some_and(|space| space.blocks > 0);
    if let Some(space) = space.filter(|_| read) {
        let free_mb = space.free_bytes >> 20;
        if free_mb < 10 {
            return Some(format!("Disk full: this computer's volume holding {root} (Claude Code's temporary directory) has {free_mb} MB free, {so} {FREE_SPACE_ADVICE}"));
        }
        if space.files > 0 && space.free_files < 1000 {
            return Some(format!("Nearly out of inodes: this computer's volume holding {root} (Claude Code's temporary directory) has {} free inodes, so creating files there may fail and the command may have failed for that reason. {FREE_SPACE_ADVICE}", space.free_files));
        }
    }
    if read && !printed_nothing {
        return None;
    }
    match probe() {
        Some("EDQUOT") => Some(format!("Disk quota used up: a test write beside this command's output file, on the volume holding {root} (Claude Code's temporary directory), failed with EDQUOT, so {lost} and its own writes may have failed with \"Disk quota exceeded\". Delete files there that are no longer needed, or restart Claude Code with CLAUDE_CODE_TMPDIR set to a directory on another volume, then retry. If this is the user's own computer, tell them before deleting anything to make room.")),
        Some("ENOSPC") => Some(format!("Disk full: a test write beside this command's output file, on the volume holding {root} (Claude Code's temporary directory), failed with ENOSPC (the volume, or the user's quota on it, has no space left), {so} {FREE_SPACE_ADVICE}")),
        _ => None,
    }
}

#[cfg(unix)]
fn volume_space(dir: &Path) -> Option<VolumeSpace> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `path` is NUL-terminated and `stat` is written by a successful call.
    if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the call succeeded, so the struct is filled.
    let stat = unsafe { stat.assume_init() };
    Some(VolumeSpace {
        free_bytes: stat.f_bavail as u128 * stat.f_bsize as u128,
        blocks: stat.f_blocks as u128,
        files: stat.f_files as u128,
        free_files: stat.f_ffree as u128,
    })
}

#[cfg(windows)]
fn volume_space(dir: &Path) -> Option<VolumeSpace> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDiskFreeSpaceW};
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let (mut available, mut total) = (0u64, 0u64);
    // SAFETY: `wide` is NUL-terminated; the outputs are valid for writes.
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, std::ptr::null_mut()) } == 0 {
        return None;
    }
    let (mut sectors, mut bytes, mut free_clusters, mut clusters) = (0u32, 0u32, 0u32, 0u32);
    // SAFETY: as above.
    if unsafe { GetDiskFreeSpaceW(wide.as_ptr(), &mut sectors, &mut bytes, &mut free_clusters, &mut clusters) } == 0 {
        return None;
    }
    let block = u128::from(sectors) * u128::from(bytes);
    if block == 0 {
        return None;
    }
    let available_blocks = u128::from(available) / block;
    Some(VolumeSpace {
        free_bytes: available_blocks * block,
        blocks: u128::from(total) / block,
        files: 0,
        free_files: 0,
    })
}

#[cfg(not(any(unix, windows)))]
fn volume_space(_dir: &Path) -> Option<VolumeSpace> {
    None
}

pub(crate) fn available_disk_bytes(dir: &Path) -> Option<u64> {
    let space = volume_space(dir)?;
    (space.blocks > 0).then_some(space.free_bytes as u64)
}

fn probe_output_write(output: &Path) -> Option<&'static str> {
    let hex: String = uuid::Uuid::new_v4().simple().to_string().chars().take(12).collect();
    let probe = PathBuf::from(format!("{}.{hex}.probe", output.display()));
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&probe).ok()?;
    let written = file.write_all(b"\n");
    drop(file);
    let _ = std::fs::remove_file(&probe);
    let error = written.err()?;
    match error.raw_os_error() {
        #[cfg(unix)]
        Some(libc::EDQUOT) => Some("EDQUOT"),
        #[cfg(unix)]
        Some(libc::ENOSPC) => Some("ENOSPC"),
        #[cfg(windows)]
        Some(39 | 112) => Some("ENOSPC"),
        _ => None,
    }
}

fn disk_full_note(output: &Path, printed_nothing: bool) -> Option<String> {
    let root = crate::temp_root::root_path().display().to_string();
    let space = output.parent().and_then(volume_space);
    disk_full_text(&root, space.as_ref(), printed_nothing, || probe_output_write(output))
}

fn reopen_own_output(path: &Path) -> Option<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.append(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        options.custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let recorded = OUTPUT_IDENTITY.lock().get(path).copied();
        let same = file.metadata().is_ok_and(|meta| meta.is_file() && meta.nlink() == 1 && recorded.is_none_or(|identity| identity == (meta.dev(), meta.ino())));
        if !same {
            crate::skills::debug_log_at("ERROR", &format!("task output swap refused (output file identity changed): {}", path.display()));
            return None;
        }
    }
    Some(file)
}

impl Sink {
    fn push(&mut self, bytes: &[u8]) {
        match self.file.as_mut() {
            Some(file) => {
                append_task_output(file, bytes);
                let _ = file.flush();
                if let Some(limit) = self.limit {
                    self.held.extend_from_slice(&bytes[..bytes.len().min(limit.saturating_sub(self.held.len()))]);
                }
            }
            None => {
                let remaining = self.limit.map_or(bytes.len(), |limit| limit.saturating_sub(self.held.len()));
                self.exceeded |= remaining < bytes.len();
                self.held.extend_from_slice(&bytes[..remaining.min(bytes.len())]);
            }
        }
    }

    fn adopt(&mut self, mut file: std::fs::File) -> Vec<u8> {
        append_task_output(&mut file, &self.held);
        let _ = file.flush();
        self.file = Some(file);
        std::mem::take(&mut self.held)
    }
}

fn spawn_reader<R>(mut reader: R, sink: Arc<std::sync::Mutex<Sink>>, open: Arc<()>) -> tokio::task::JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let _open = open;
        let mut buf = [0u8; 8192];
        loop {
            match tokio::io::AsyncReadExt::read(&mut reader, &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(read) => sink.lock().unwrap().push(&buf[..read]),
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn register_task(
    rt: &Runtime,
    tx: &UnboundedSender<crate::agent::AgentEvent>,
    task_id: &str,
    run_id: &str,
    tool_use_id: &str,
    description: &str,
    is_backgrounded: bool,
) {
    let running = rt.task_started(super::TaskInfo::bash(
        task_id.to_string(),
        run_id.to_string(),
        description.to_string(),
    ));
    let _ = tx.send(crate::agent::AgentEvent::BackgroundTasksChanged {
        tasks: running.iter().map(super::TaskInfo::json).collect(),
    });
    let _ = tx.send(crate::agent::AgentEvent::TaskStarted {
        task_id: task_id.to_string(),
        run_id: run_id.to_string(),
        tool_use_id: tool_use_id.to_string(),
        description: description.to_string(),
        subagent_type: None,
        spawn_depth: None,
        parent_task_id: rt.agent_task_id().map(str::to_string),
        task_type: "local_bash".into(),
        prompt: None,
        forked: false,
        is_backgrounded,
    });
}

struct Background {
    pid: u32,
    #[cfg(windows)]
    job: Option<crate::platform::ShellJob>,
    #[cfg(windows)]
    owner: std::sync::Weak<Runtime>,
    session_id: Option<String>,
    event_session_id: String,
    run_id: String,
    tool_use_id: String,
    output_path: PathBuf,
    label: String,
    command: String,
    adopted: bool,
    message_move: bool,
    started_ms: u64,
    deadline_ms: Option<u64>,
    identity: Option<String>,
    mark: Option<String>,
    main_thread: bool,
    agent_id: Option<String>,
    cwd: PathBuf,
}

pub(crate) struct RunningShell {
    pub task_id: String,
    pub description: String,
    pub command: String,
    pub output_path: PathBuf,
    pub tool_use_id: String,
}

pub(crate) fn background_command(task_id: &str) -> Option<String> {
    BACKGROUND.lock().get(task_id).map(|shell| shell.command.clone())
}

pub(crate) fn running_shells(agent_id: Option<&str>) -> Vec<RunningShell> {
    let shells = BACKGROUND.lock();
    let mut found: Vec<(&String, &Background)> = shells
        .iter()
        .filter(|(_, shell)| shell.agent_id.as_deref() == agent_id && !shell.tool_use_id.is_empty())
        .collect();
    found.sort_by(|(a_id, a), (b_id, b)| a.started_ms.cmp(&b.started_ms).then_with(|| a_id.cmp(b_id)));
    found
        .into_iter()
        .map(|(task_id, shell)| RunningShell {
            task_id: task_id.clone(),
            description: shell.label.clone(),
            command: shell.command.clone(),
            output_path: shell.output_path.clone(),
            tool_use_id: shell.tool_use_id.clone(),
        })
        .collect()
}

pub(crate) fn running_shell_in(dir: &Path) -> Option<String> {
    let canonical = crate::platform::canonicalize(dir).ok();
    let inside = |cwd: &Path| cwd.starts_with(dir) || canonical.as_deref().is_some_and(|dir| crate::platform::canonicalize(cwd).is_ok_and(|cwd| cwd.starts_with(dir)));
    let shells = BACKGROUND.lock();
    shells
        .iter()
        .filter(|(_, shell)| inside(&shell.cwd))
        .min_by(|(a_id, a), (b_id, b)| a.started_ms.cmp(&b.started_ms).then_with(|| a_id.cmp(b_id)))
        .map(|(task_id, _)| task_id.clone())
}

#[cfg(unix)]
fn process_identity(pid: u32) -> Option<String> {
    if pid <= 1 {
        return None;
    }
    let info = proc_info(pid)?;
    // SAFETY: getuid has no preconditions.
    (!info.exited && info.pgid == pid && info.uid == unsafe { libc::getuid() }).then_some(info.identity)
}

#[cfg(not(unix))]
fn process_identity(_pid: u32) -> Option<String> {
    None
}

static BACKGROUND: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, Background>>> =
    std::sync::LazyLock::new(Default::default);

pub(crate) fn background_started(task_id: &str) -> Option<u64> {
    BACKGROUND.lock().get(task_id).map(|shell| shell.started_ms)
}

#[cfg(windows)]
fn stop_windows_shell(pid: u32, job: Option<crate::platform::ShellJob>) {
    if job.is_none() {
        let _ = crate::platform::kill_tree(pid, crate::platform::SIGKILL);
    }
}

#[cfg(any(windows, test))]
fn removed_shell_calls(rows: &[Value]) -> std::collections::HashSet<&str> {
    rows.iter()
        .filter(|row| row["type"] == "assistant")
        .filter_map(|row| row["message"]["content"].as_array())
        .flatten()
        .filter(|block| block["type"] == "tool_use" && matches!(block["name"].as_str(), Some("Bash" | "PowerShell")))
        .filter_map(|block| block["id"].as_str().filter(|id| !id.is_empty()))
        .collect()
}

#[cfg(windows)]
pub(crate) fn stop_rewound_shells(session: &str, rows: &[Value]) {
    if BACKGROUND.lock().is_empty() {
        return;
    }
    let calls = removed_shell_calls(rows);
    let mut shells = BACKGROUND.lock();
    let removed: Vec<_> = shells.extract_if(|_, shell| {
        shell.session_id.as_deref() == Some(session) && calls.contains(shell.tool_use_id.as_str())
    }).collect();
    drop(shells);
    // No notification: the tool call it would answer no longer exists.
    for (id, shell) in removed {
        stop_windows_shell(shell.pid, shell.job);
        if let Some(rt) = shell.owner.upgrade() {
            rt.task_finished(&id);
        }
    }
}

pub(crate) fn stop_background(rt: &Runtime, task_id: &str) -> Option<String> {
    let shell = BACKGROUND.lock().remove(task_id)?;
    #[cfg(unix)]
    if shell.adopted {
        let mut roots = shell.mark.as_deref().map(marked).unwrap_or_default();
        if let Some(identity) = &shell.identity {
            roots.push((shell.pid, Some(identity.clone())));
        }
        kill_tree(roots);
    } else if let Some(identity) = &shell.identity {
        signal_led_group(shell.pid, identity, libc::SIGKILL);
    }
    #[cfg(windows)]
    stop_windows_shell(shell.pid, shell.job);
    if !shell.adopted {
        if let Some(mut file) = reopen_own_output(&shell.output_path) {
            append_task_trailer(&mut file, "\n[killed]\n");
        }
    }
    super::monitor::emit_task_end(
        rt,
        &shell.event_session_id,
        task_id,
        &shell.run_id,
        &shell.tool_use_id,
        &shell.output_path,
        "killed",
        "stopped",
        &shell.label,
    );
    Some(shell.command)
}

pub(crate) fn carried_shells() -> Vec<Value> {
    let mut shells = BACKGROUND.lock();
    shells
        .iter_mut()
        .filter(|(_, shell)| !shell.adopted && shell.pid != 0)
        .filter_map(|(task_id, shell)| {
            let identity = process_identity(shell.pid)?;
            if shell.identity.as_ref().is_some_and(|known| *known != identity) {
                return None;
            }
            // `detach()`: another session runs it now, so this one's exit
            // leaves it running.
            CARRIED.lock().insert(task_id.clone());
            shell.identity = Some(identity.clone());
            Some(json!({
                "taskId": task_id,
                "pid": shell.pid,
                "command": shell.command,
                "description": shell.label,
                "outputPath": shell.output_path,
                "lastReportedTotalLines": 0,
                "toolUseId": shell.tool_use_id,
                "sessionId": shell.session_id,
                "processStart": identity,
                "deadlineMs": shell.deadline_ms,
            }))
        })
        .collect()
}

pub(crate) fn uncarried_shell_count() -> usize {
    BACKGROUND.lock().values().filter(|shell| shell.adopted).count()
}

pub(crate) fn background_shell_count() -> usize {
    BACKGROUND.lock().len()
}

pub(crate) fn stop_uncarried(rt: &Runtime) {
    let ids: Vec<String> = BACKGROUND.lock().iter().filter(|(_, shell)| shell.adopted).map(|(id, _)| id.clone()).collect();
    for id in ids {
        stop_background(rt, &id);
    }
}

fn moved_for_message(shell: &Background, session: &str) -> bool {
    shell.message_move && shell.main_thread && shell.event_session_id == session
}

pub(crate) fn has_message_shell(session: &str) -> bool {
    BACKGROUND.lock().values().any(|shell| moved_for_message(shell, session))
}

pub(crate) fn stop_message_shells(rt: &Runtime, session: &str) {
    let ids: Vec<_> = BACKGROUND.lock().iter()
        .filter(|(_, shell)| moved_for_message(shell, session))
        .map(|(id, _)| id.clone()).collect();
    for id in ids {
        stop_background(rt, &id);
    }
}

pub(crate) fn stop_main_shells(rt: &Runtime) -> usize {
    let ids: Vec<String> = BACKGROUND.lock().iter().filter(|(_, shell)| shell.main_thread).map(|(id, _)| id.clone()).collect();
    ids.iter().filter(|id| stop_background(rt, id).is_some()).count()
}

static CARRIED: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> = std::sync::LazyLock::new(Default::default);

#[cfg(unix)]
const EXIT_GRACE: Duration = Duration::from_millis(1500);
#[cfg(unix)]
const EXIT_POLL: Duration = Duration::from_millis(10);

pub(crate) fn exit_sweep() {
    #[cfg(unix)]
    {
        if !crate::config::growthbook_feature("tengu_tidy_lantern").and_then(|value| value.as_bool()).unwrap_or(true) {
            return;
        }
        // (shell pid, its identity, whether it leads its own group, its mark)
        let mut shells: Vec<(u32, String, bool, Option<String>)> = RUNNING.lock().values()
            .chain(CUT.lock().iter().map(|(_, run)| run))
            .filter_map(|run| Some((run.pid, run.identity.clone()?, run.own_group, Some(run.mark.clone()))))
            .collect();
        let carried = CARRIED.lock().clone();
        shells.extend(BACKGROUND.lock().iter()
            .filter(|(task_id, shell)| shell.pid != 0 && !carried.contains(*task_id))
            .filter_map(|(_, shell)| Some((shell.pid, shell.identity.clone()?, !shell.adopted, shell.mark.clone()))));
        shells.sort_by_key(|shell| shell.0);
        shells.dedup_by_key(|shell| shell.0);
        sweep(&shells, EXIT_GRACE);
    }
}

#[cfg(unix)]
fn sweep(shells: &[(u32, String, bool, Option<String>)], grace: Duration) {
    if shells.is_empty() {
        return;
    }
    let deadline = std::time::Instant::now() + grace;
    // Asked to stop: what each command is made of now, to watch.
    let mut left: Vec<Member> = Vec::new();
    for (pid, identity, own_group, mark) in shells {
        let mut roots = mark.as_deref().map(marked).unwrap_or_default();
        if *own_group {
            left.extend(group_members(*pid, identity));
            signal_led_group(*pid, identity, libc::SIGTERM);
            roots.retain(|member| proc_info(member.0).is_none_or(|info| info.pgid != *pid));
        } else {
            roots.insert(0, (*pid, Some(identity.clone())));
        }
        let tree = walk_tree(roots, true);
        signal_frozen(&tree, libc::SIGTERM);
        left.extend(tree);
    }
    loop {
        left.retain(still_running);
        if left.is_empty() || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(EXIT_POLL.min(deadline.saturating_duration_since(std::time::Instant::now())));
    }
    if left.is_empty() {
        return;
    }
    for (pid, identity, own_group, mark) in shells {
        if *own_group {
            signal_led_group(*pid, identity, libc::SIGKILL);
        }
        let mut roots = mark.as_deref().map(marked).unwrap_or_default();
        roots.push((*pid, Some(identity.clone())));
        kill_tree(roots);
    }
    kill_tree(left);
}

pub(crate) fn adopt_carried(rt: &Arc<Runtime>, tx: &UnboundedSender<crate::agent::AgentEvent>, shells: &[Value], receiving_session_id: &str) -> usize {
    let mut adopted = 0;
    for shell in shells {
        let text = |key: &str| shell.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
        let task_id = text("taskId");
        let pid = shell.get("pid").and_then(Value::as_u64).and_then(|pid| u32::try_from(pid).ok()).unwrap_or(0);
        let recorded = text("processStart");
        let source = PathBuf::from(text("outputPath"));
        if task_id.is_empty()
            || task_id.len() > 256
            || !task_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            || recorded.is_empty()
            || process_identity(pid).as_deref() != Some(recorded.as_str())
            || BACKGROUND.lock().contains_key(&task_id)
        {
            continue;
        }
        let session_id = shell.get("sessionId").and_then(Value::as_str)
            .filter(|id| !id.is_empty()).map(str::to_owned);
        let event_session_id = session_id.clone().unwrap_or_else(|| receiving_session_id.to_owned());
        let deadline_ms = shell.get("deadlineMs").and_then(Value::as_u64);
        let Ok(dir) = rt.create_tasks_dir() else {
            continue;
        };
        let dir = crate::platform::canonicalize(&dir).unwrap_or(dir);
        let output_path = dir.join(format!("{task_id}.output"));
        let same = output_path.exists() && crate::platform::canonicalize(&source).ok() == crate::platform::canonicalize(&output_path).ok();
        #[cfg(unix)]
        if !same {
            let _ = std::fs::remove_file(&output_path);
            if crate::platform::symlink(&source, &output_path).is_err() {
                continue;
            }
        }
        if std::fs::symlink_metadata(&output_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            LINKED_OUTPUTS.lock().insert(output_path.clone(), source.clone());
        }
        #[cfg(not(unix))]
        if !same {
            continue;
        }
        let run_id = super::monitor::run_id();
        let label = text("description");
        let tool_use_id = text("toolUseId");
        register_task(rt, tx, &task_id, &run_id, &tool_use_id, &label, true);
        BACKGROUND.lock().insert(
            task_id.clone(),
            Background {
                pid,
                #[cfg(windows)]
                job: None,
                #[cfg(windows)]
                owner: std::sync::Weak::new(),
                session_id: session_id.clone(),
                event_session_id: event_session_id.clone(),
                run_id: run_id.clone(),
                tool_use_id: tool_use_id.clone(),
                output_path: output_path.clone(),
                label: label.clone(),
                command: text("command"),
                adopted: false,
                message_move: false,
                started_ms: crate::transcript::now_millis() as u64,
                deadline_ms,
                identity: Some(recorded.clone()),
                mark: None,
                main_thread: true,
                agent_id: None,
                cwd: rt.cwd(),
            },
        );
        if session_id.is_none() {
            rt.push_notification(
                format!("Background task {task_id} was recovered, but its original conversation ID is unavailable."),
                json!({"kind": "task-notification", "producer": "session-task", "runId": run_id}),
            );
        }
        let rt = rt.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if !BACKGROUND.lock().contains_key(&task_id) {
                    return;
                }
                let alive = process_identity(pid).as_deref() == Some(recorded.as_str());
                let expired = alive && deadline_ms.is_some_and(|deadline| crate::transcript::now_millis() as u64 >= deadline);
                if alive && !expired {
                    continue;
                }
                if BACKGROUND.lock().remove(&task_id).is_none() {
                    return;
                }
                let (state, summary) = if expired {
                    // Ended as this session's own shells are on expiry: asked
                    // to end, given a short grace, then killed. Only members
                    // of the group shown to be the one the shell handed over
                    // led are signalled, each stopped and confirmed first;
                    // the grace runs out unless none of them is left.
                    #[cfg(unix)]
                    {
                        let leader = recorded.clone();
                        off_runtime(move || signal_led_group(pid, &leader, libc::SIGTERM)).await;
                        let grace = std::time::Instant::now() + TERM_GRACE;
                        loop {
                            let leader = recorded.clone();
                            let left = off_runtime(move || !group_members(pid, &leader).is_empty()).await;
                            if !left || std::time::Instant::now() >= grace {
                                break;
                            }
                            tokio::time::sleep(GRACE_POLL).await;
                        }
                        let leader = recorded.clone();
                        off_runtime(move || signal_led_group(pid, &leader, libc::SIGKILL)).await;
                    }
                    if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(&output_path) {
                        append_task_trailer(&mut file, "\n[killed]\n");
                    }
                    ("stopped", StopCause::Deadline.summary(&label))
                } else {
                    ("completed", format!("Background command \"{label}\" finished"))
                };
                let (text_state, note) = if expired {
                    ("killed", Some(StopCause::Deadline.note(DEFAULT_LONGEST_BACKGROUND_TIMEOUT_MS)))
                } else {
                    (state, None)
                };
                let text = super::monitor::completion_text_noted(&task_id, &tool_use_id, &output_path, text_state, &summary, None, note.as_deref());
                rt.push_notification(text, json!({
                    "kind": "task-notification",
                    "producer": "session-task",
                    "runId": run_id,
                }));
                super::monitor::emit_task_end(&rt, &event_session_id, &task_id, &run_id, &tool_use_id, &output_path, if expired { "killed" } else { state }, state, &summary);
                return;
            }
        });
        adopted += 1;
    }
    adopted
}

#[allow(clippy::too_many_arguments)]
fn watch_task(
    rt: Arc<Runtime>,
    session_id: String,
    task_id: String,
    run_id: String,
    tool_use_id: String,
    output_path: PathBuf,
    label: String,
    command: String,
    mut child: tokio::process::Child,
    #[cfg(windows)] job: Option<crate::platform::ShellJob>,
    timeout: Option<Duration>,
    moved: Option<Moved>,
    mark: Option<String>,
    network_lists: Option<crate::sandbox::CommandNetworkLists>,
) -> tokio::task::JoinHandle<bool> {
    let pid = child.id().unwrap_or(0);
    let adopted = moved.is_some();
    // The shell as identified now, while it is surely this process's own
    // unreaped child, so that whatever stops it later can tell it (and the
    // group it leads) from a process that reuses its pid.
    #[cfg(unix)]
    let identity = proc_info(pid).map(|info| info.identity);
    #[cfg(not(unix))]
    let identity = None;
    let started_ms = crate::transcript::now_millis() as u64;
    BACKGROUND.lock().insert(
        task_id.clone(),
        Background {
            pid,
            #[cfg(windows)]
            job,
            #[cfg(windows)]
            owner: Arc::downgrade(&rt),
            session_id: Some(session_id.clone()),
            event_session_id: session_id.clone(),
            run_id: run_id.clone(),
            tool_use_id: tool_use_id.clone(),
            output_path: output_path.clone(),
            label: label.clone(),
            command,
            adopted,
            message_move: moved == Some(Moved::Message),
            started_ms,
            deadline_ms: timeout.map(|limit| crate::transcript::now_millis() as u64 + limit.as_millis() as u64),
            identity,
            mark: mark.clone(),
            main_thread: rt.depth == 0,
            agent_id: rt.agent_task_id().map(str::to_string),
            cwd: rt.cwd(),
        },
    );
    let mut pressure = (crate::transcript::interactive() && !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_BG_SHELL_PRESSURE_REAP"))
        .then(crate::memory_pressure::subscribe)
        .flatten();
    tokio::spawn(async move {
        // The command's own network list binds until it ends.
        let _network_lists = network_lists;
        let deadline = timeout.map(|limit| tokio::time::Instant::now() + limit);
        let mut replaced = false;
        let mut reaped = false;
        let mut skips_logged = std::collections::HashMap::new();
        let ended = loop {
            let expiry = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                status = child.wait() => break Some(status),
                () = expiry => break None,
                () = tokio::time::sleep(OUTPUT_CHECK_INTERVAL) => {
                    if let Err(why) = verify_own_output(&output_path) {
                        crate::skills::debug_log_at("ERROR", &format!("task output swap refused ({why}): {}", output_path.display()));
                        replaced = true;
                        break None;
                    }
                }
                level = next_pressure(&mut pressure) => {
                    if pressure_reaps(&rt, &task_id, started_ms, level, &mut skips_logged) {
                        reaped = true;
                        break None;
                    }
                }
            }
        };
        let shell = BACKGROUND.lock().remove(&task_id);
        let Some(_shell) = shell else {
            // On Windows the stop path already closed the job. Network
            // redirectors can delay process exit indefinitely.
            #[cfg(unix)]
            let _ = child.wait().await;
            return false;
        };
        #[cfg(windows)]
        if let Some(job) = _shell.job {
            if ended.is_some() {
                job.release();
            }
        }
        let stop = match (ended.is_none(), replaced, reaped) {
            (true, _, true) => Some(StopCause::MemoryPressure),
            (true, false, false) => Some(StopCause::Deadline),
            _ => None,
        };
        let code = match ended {
            Some(status) => status.ok().map(shell_exit_code),
            None => {
                #[cfg(unix)]
                terminate(&mut child, !adopted, mark).await;
                None
            }
        };
        finish_bash_task(&rt, &session_id, &task_id, &run_id, &tool_use_id, &output_path, &label, code, stop);
        code.is_some()
    })
}

const OUTPUT_CHECK_INTERVAL: Duration = Duration::from_millis(5000);

#[cfg(unix)]
pub(crate) fn verify_own_output(path: &Path) -> Result<(), &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let leaf = match std::fs::symlink_metadata(path) {
        Ok(leaf) => leaf,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) if matches!(crate::platform::errno(&error), Some(libc::ELOOP | libc::ENOTDIR)) => return Err("lstat refused a swapped path"),
        Err(_) => return Ok(()),
    };
    if !leaf.is_file() || leaf.nlink() != 1 {
        return Err("not a regular nlink-1 file");
    }
    let file = match std::fs::OpenOptions::new().read(true).custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) if matches!(crate::platform::errno(&error), Some(libc::EACCES | libc::EPERM)) => {
            return if leaf.mode() & 0o400 == 0 { Ok(()) } else { Err("output no longer measurable") };
        }
        Err(error) if matches!(crate::platform::errno(&error), Some(libc::ELOOP | libc::EISDIR | libc::ENOTDIR | libc::ENXIO | libc::EOPNOTSUPP)) => {
            return Err("open refused a swapped path");
        }
        Err(_) => return Ok(()),
    };
    let opened = file.metadata().map_err(|_| "output no longer measurable")?;
    let recorded = OUTPUT_IDENTITY.lock().get(path).copied();
    if !opened.is_file()
        || opened.nlink() != 1
        || (opened.dev(), opened.ino()) != (leaf.dev(), leaf.ino())
        || recorded.is_some_and(|identity| identity != (opened.dev(), opened.ino()))
    {
        return Err("output file identity changed");
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn verify_own_output(_path: &Path) -> Result<(), &'static str> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn own_output_read_refusal(path: &Path, opened: &std::fs::File) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let key = match (path.parent().and_then(|dir| crate::platform::canonicalize(dir).ok()), path.file_name()) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    };
    let recorded = OUTPUT_IDENTITY.lock().get(&key).copied()?;
    let refuse = |why: &str| {
        let message = format!("task output swap refused ({why}): {}", key.display());
        crate::skills::debug_log_at("ERROR", &message);
        Some(message)
    };
    let Ok(leaf) = std::fs::symlink_metadata(&key) else { return refuse("lstat refused a swapped path") };
    if leaf.file_type().is_symlink() {
        return refuse("output is an unregistered symlink made during this session");
    }
    if !leaf.is_file() || leaf.nlink() != 1 {
        return refuse("not a regular nlink-1 file");
    }
    let Ok(opened) = opened.metadata() else { return refuse("output no longer measurable") };
    if !opened.is_file() || (opened.dev(), opened.ino()) != recorded || (leaf.dev(), leaf.ino()) != recorded {
        return refuse("output file identity changed");
    }
    None
}

fn finish_bash_task(
    rt: &Runtime,
    session_id: &str,
    task_id: &str,
    run_id: &str,
    tool_use_id: &str,
    output_path: &PathBuf,
    label: &str,
    code: Option<i32>,
    stop: Option<StopCause>,
) {
    if let Some(mut file) = reopen_own_output(output_path) {
        match code {
            Some(code) => append_task_trailer(&mut file, &format!("\n[exited with code {code}]\n")),
            None => append_task_trailer(&mut file, "\n[killed]\n"),
        }
    }
    let (state, summary) = if let Some(cause) = stop {
        ("stopped", cause.summary(label))
    } else { match code {
        Some(0) => (
            "completed",
            format!("Background command \"{label}\" completed (exit code 0)"),
        ),
        Some(code) => (
            "failed",
            format!("Background command \"{label}\" failed with exit code {code}"),
        ),
        None => (
            "stopped",
            format!("Background command \"{label}\" was stopped"),
        ),
    }};
    let (text_state, note) = if let Some(cause) = stop {
        ("killed", Some(cause.note(DEFAULT_LONGEST_BACKGROUND_TIMEOUT_MS)))
    } else {
        (state, None)
    };
    let text = super::monitor::completion_text_noted(task_id, tool_use_id, output_path, text_state, &summary, None, note.as_deref());
    let origin = json!({
        "kind": "task-notification",
        "producer": "session-task",
        "runId": run_id,
    });
    rt.push_notification(text, origin);
    super::monitor::emit_task_end(
        rt,
        session_id,
        task_id,
        run_id,
        tool_use_id,
        output_path,
        if stop.is_some() { "killed" } else { state },
        state,
        &summary,
    );
}

#[allow(clippy::too_many_arguments)]
async fn adopt_task(
    rt: Arc<Runtime>,
    session_id: String,
    child: tokio::process::Child,
    #[cfg(windows)] job: Option<crate::platform::ShellJob>,
    sink: Arc<std::sync::Mutex<Sink>>,
    err_sink: Arc<std::sync::Mutex<Sink>>,
    task_id: String,
    run_id: String,
    tool_use_id: &str,
    command: &str,
    description: &str,
    timeout: Duration,
    moved: Moved,
    limit: Option<super::MovedLimit>,
    announced: bool,
    tx: UnboundedSender<crate::agent::AgentEvent>,
    mark: String,
    network_lists: Option<crate::sandbox::CommandNetworkLists>,
) -> ToolOutput {
    #[cfg(unix)]
    let mut child = child;
    let dir = match rt.create_tasks_dir() {
        Ok(dir) => dir,
        Err(e) => {
            #[cfg(unix)]
            terminate(&mut child, false, Some(mark)).await;
            return ToolOutput::err(format!("Could not create task directory: {e}"));
        }
    };
    let dir = crate::platform::canonicalize(&dir).unwrap_or(dir);
    let output_path = dir.join(format!("{task_id}.output"));
    let file = match create_task_output(&output_path) {
        Ok(f) => f,
        Err(e) => {
            #[cfg(unix)]
            terminate(&mut child, false, Some(mark)).await;
            return ToolOutput::err(format!("Could not create output file: {e}"));
        }
    };
    // The foreground reader can still observe completion on its first
    // two-second tick, even after the task has been announced.
    let grace = if matches!(moved, Moved::ForegroundMax | Moved::Timeout { .. }) {
        Duration::from_millis(AUTO_BACKGROUND_FLOOR_MS).saturating_sub(timeout)
    } else {
        Duration::ZERO
    };
    let cap = super::persist::bash_read_cap();
    let mut held = {
        let mut stdout = sink.lock().unwrap();
        let held = stdout.adopt(file.try_clone().unwrap());
        stdout.limit = (!grace.is_zero()).then(|| cap.saturating_sub(held.len()));
        held
    };
    err_sink.lock().unwrap().adopt(file);
    crate::goal_checkin::note_command(&task_id, command);
    let running = rt.task_started(super::TaskInfo::bash(
        task_id.clone(),
        run_id.clone(),
        description.to_string(),
    ));
    let _ = tx.send(crate::agent::AgentEvent::BackgroundTasksChanged {
        tasks: running.iter().map(super::TaskInfo::json).collect(),
    });
    if announced {
        // The task was announced as a foreground command; only its state
        // changes, and the change belongs ahead of this call's result.
        let _ = tx.send(crate::agent::AgentEvent::TaskPatch {
            task_id: task_id.clone(),
            run_id: run_id.clone(),
            patch: json!({ "is_backgrounded": true }),
        });
    } else {
        let _ = tx.send(crate::agent::AgentEvent::TaskStarted {
            task_id: task_id.clone(),
            run_id: run_id.clone(),
            tool_use_id: tool_use_id.to_string(),
            description: description.to_string(),
            subagent_type: None,
            spawn_depth: None,
            parent_task_id: rt.agent_task_id().map(str::to_string),
            task_type: "local_bash".into(),
            prompt: None,
            forked: false,
            is_backgrounded: true,
        });
    }
    let watcher = watch_task(
        rt,
        session_id,
        task_id.clone(),
        run_id,
        tool_use_id.to_string(),
        output_path.clone(),
        description.to_string(),
        command.to_string(),
        child,
        #[cfg(windows)]
        job,
        limit.map(|limit| Duration::from_millis(limit.ms)),
        Some(moved),
        Some(mark),
        network_lists,
    );
    let completed = !grace.is_zero() && matches!(tokio::time::timeout(grace, watcher).await, Ok(Ok(true)));
    if !grace.is_zero() {
        let mut stdout = sink.lock().unwrap();
        stdout.limit = None;
        held.append(&mut stdout.held);
    }
    let stdout = shell_text(&held[..held.len().min(cap)]);
    let stdout = stdout.trim_end();
    let text = if completed {
        background_started_text(&task_id, &output_path)
    } else {
        moved_text(moved, &task_id, &output_path, timeout, limit, !stdout.is_empty())
    };
    let mut output = ToolOutput::ok(if stdout.is_empty() { text } else { format!("{stdout}\n{text}") });
    let mut result = json!({
        "stdout": stdout,
        "stderr": "",
        "interrupted": false,
        "isImage": false,
        "noOutputExpected": no_output_expected(command),
        "backgroundTaskId": task_id,
        "backgroundOutputPath": output_path,
    });
    match moved {
        _ if completed => {}
        Moved::User => result["backgroundedByUser"] = json!(true),
        Moved::Message => result["backgroundedToDeliverMessage"] = json!(true),
        Moved::Timeout { .. } | Moved::ForegroundMax => {
            result["timedOutAfterMs"] = json!(timeout.as_millis() as u64);
            if let Some(limit) = limit.filter(|_| moved == Moved::ForegroundMax) {
                result["backgroundLimitMs"] = json!(limit.ms);
            }
            if moved == (Moved::Timeout { capped: true }) {
                result["subagentCapApplied"] = json!(true);
            }
        }
    }
    output.result = Some(result);
    output.summary = Some(format!(
        "background: {}",
        command.lines().next().unwrap_or(command)
    ));
    output
}

/// A command moved to deliver a message keeps its foreground timeout on top
/// of the background limit.
fn message_moves_extend() -> bool {
    crate::flags::on("tengu_velvet_panda") && crate::flags::on("tengu_mellow_minsky")
}

fn background_started_text(id: &str, output_path: &Path) -> String {
    format!(
        "Command running in background with ID: {id}. Output is being written to: {}. You will be notified when it completes. To check interim output, use Read on that file path.",
        output_path.display()
    )
}

fn moved_text(moved: Moved, task_id: &str, output_path: &Path, timeout: Duration, limit: Option<super::MovedLimit>, has_output: bool) -> String {
    let path = output_path.display();
    let seconds = ((timeout.as_millis() as f64 / 1000.0).round() as u64).max(1);
    const RUNNING: &str = "It is running now: do not start a second copy while it runs.";
    const NO_OUTPUT: &str = "No output had been read from it when it was moved. A program that buffers its output, or a pipe into one such as tail, can keep the output file empty until the command finishes.";
    const CHECK: &str = "To check interim output, use Read on that file path.";
    const NOTIFIED: &str = "You will be notified when it completes.";
    // Only where background commands have a time limit; a limit raised for
    // the command's own `timeout` is the one named.
    let stop = |extended: bool| {
        limit.map(|limit| {
            let (shown, plus) = if moved == Moved::ForegroundMax { (limit.ms, false) } else { (limit.default_ms, extended && message_moves_extend()) };
            format!(
                "If it is still running after {} in the background{}, it will be stopped{}.",
                crate::fast_mode::duration_text(shown as i64),
                if plus { " (plus the timeout it was started with, up to the background maximum)" } else { "" },
                if stops_after_reply() { "" } else { " and you will be notified" }
            )
        })
    };
    let parts: Vec<Option<String>> = match moved {
        Moved::User => vec![Some(format!("Command was manually backgrounded by user with ID: {task_id}. Output is being written to: {path}.")), stop(false)],
        Moved::Message => vec![
            Some(format!("Command was moved to the background (ID: {task_id}) so that a message that arrived while it was running can reach you; it was not interrupted. Output is being written to: {path}. {NOTIFIED}")),
            stop(true),
            Some(format!("{RUNNING} If it is no longer needed, stop it with TaskStop. {CHECK}")),
        ],
        Moved::Timeout { .. } | Moved::ForegroundMax => {
            let opening = if moved == Moved::ForegroundMax {
                format!("Command was moved to the background (ID: {task_id}) after running for {seconds}s, the maximum for a foreground command. Output is being written to: {path}.")
            } else if moved == (Moved::Timeout { capped: true }) {
                format!("Command was moved to the background (ID: {task_id}) after running for {seconds}s. Output is being written to: {path}.")
            } else {
                format!("Command did not complete within its {seconds}s timeout and was moved to the background (ID: {task_id}). Output is being written to: {path}.")
            };
            vec![Some(format!("{opening} {NOTIFIED}")), stop(false), Some(RUNNING.into()), (!has_output).then(|| NO_OUTPUT.into()), Some(CHECK.into())]
        }
    };
    parts.into_iter().flatten().collect::<Vec<_>>().join(" ")
}

const SILENT_COMMANDS: &[&str] = &[
    "mv", "cp", "rm", "mkdir", "rmdir", "chmod", "chown", "chgrp", "touch", "ln", "cd",
    "export", "unset", "wait",
];

#[derive(Debug, Default, PartialEq)]
struct FileView {
    path: String,
    start_line: Option<u64>,
    end_line: Option<u64>,
    tail_lines: Option<u64>,
    numbered: bool,
    requires_exit_zero: bool,
    content_not_in_model_context: bool,
}

static PLAIN_STATEMENT: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^\s*(echo|printf|true|:)\b").expect("valid regex"));

fn printed_files(command: &str) -> Vec<FileView> {
    if command.contains(['|', '<', '>']) {
        return vec![];
    }
    let statements = crate::bash_ast::readonly::le(command);
    let single = statements.len() == 1;
    let mut views = Vec::new();
    for statement in &statements {
        let words = crate::bash_ast::readonly::xd(statement);
        let view = sed_view(&words)
            .or_else(|| cat_view(&words))
            .or_else(|| line_count_view(&words, "head"))
            .or_else(|| line_count_view(&words, "tail"))
            .or_else(|| if single { grep_view(&words) } else { None });
        match view {
            Some(view) => views.push(view),
            None if !single && !PLAIN_STATEMENT.is_match(statement) => return vec![],
            None => {}
        }
    }
    views
}

fn sed_view(words: &[String]) -> Option<FileView> {
    if words.first().map(String::as_str) != Some("sed") {
        return None;
    }
    let (mut quiet, mut script, mut file) = (false, None, None);
    for word in &words[1..] {
        if let Some(long) = word.strip_prefix("--") {
            if long == "in-place" || long.starts_with("in-place=") || long == "expression" {
                return None;
            }
            quiet |= long == "quiet" || long == "silent";
            continue;
        }
        if word.starts_with('-') {
            if word.contains('i') || word == "-e" {
                return None;
            }
            quiet |= word.contains('n');
            continue;
        }
        if script.is_none() {
            script = Some(word.as_str());
        } else if file.is_none() {
            file = Some(word.clone());
        } else {
            return None;
        }
    }
    let (true, Some(script), Some(path)) = (quiet, script, file) else {
        return None;
    };
    let body = script.strip_suffix('p')?;
    let number = |text: &str| (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse::<u64>().ok()).flatten();
    let (start, end) = match body.split_once(',') {
        Some((start, end)) => (number(start)?, number(end)?),
        None => {
            let line = number(body)?;
            (line, line)
        }
    };
    Some(FileView { path, start_line: Some(start), end_line: Some(end), ..FileView::default() })
}

fn cat_view(words: &[String]) -> Option<FileView> {
    let allowed: &[&str] = match words.first()?.as_str() {
        "cat" => &["-n", "--number"],
        "nl" => &[],
        "bat" | "batcat" => &["-n", "--number", "-p", "--plain"],
        _ => return None,
    };
    let mut file = None;
    for word in &words[1..] {
        if word.starts_with('-') && word != "-" {
            if !allowed.contains(&word.as_str()) {
                return None;
            }
            continue;
        }
        if file.is_some() {
            return None;
        }
        file = Some(word.clone());
    }
    let path = file.filter(|file| file != "-")?;
    let numbered = words[0] == "nl" || words.iter().any(|word| word == "-n" || word == "--number");
    Some(FileView { path, numbered, ..FileView::default() })
}

fn line_count_view(words: &[String], program: &str) -> Option<FileView> {
    if words.first().map(String::as_str) != Some(program) {
        return None;
    }
    let digits = |text: &str| (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse::<u64>().ok()).flatten();
    let (mut count, mut file) = (None, None);
    let mut index = 1;
    while index < words.len() {
        let word = words[index].as_str();
        if word == "-n" || word == "--lines" {
            index += 1;
            count = Some(digits(words.get(index)?)?);
        } else if let Some(value) = word.strip_prefix("--lines=") {
            count = Some(digits(value)?);
        } else if let Some(value) = word.strip_prefix("-n").filter(|value| digits(value).is_some()) {
            count = digits(value);
        } else if let Some(value) = word.strip_prefix('-').filter(|value| digits(value).is_some()) {
            count = digits(value);
        } else if word.starts_with('-') {
            return None;
        } else if file.is_some() {
            return None;
        } else {
            file = Some(word.to_string());
        }
        index += 1;
    }
    let path = file.filter(|file| file != "-")?;
    let count = match count {
        Some(0) => return None,
        Some(count) => count,
        None => 10,
    };
    Some(if program == "head" {
        FileView { path, start_line: Some(1), end_line: Some(count), ..FileView::default() }
    } else {
        FileView { path, tail_lines: Some(count), ..FileView::default() }
    })
}

fn grep_view(words: &[String]) -> Option<FileView> {
    let rg = match words.first()?.as_str() {
        "rg" => true,
        "grep" | "egrep" | "fgrep" => false,
        _ => return None,
    };
    const GREP_LONG: [&str; 12] = [
        "--line-number", "--ignore-case", "--word-regexp", "--line-regexp", "--extended-regexp", "--fixed-strings",
        "--basic-regexp", "--perl-regexp", "--with-filename", "--no-filename", "--color=never", "--color=auto",
    ];
    const RG_LONG: [&str; 12] = [
        "--ignore-case", "--smart-case", "--case-sensitive", "--word-regexp", "--line-regexp", "--fixed-strings",
        "--line-number", "--no-line-number", "--with-filename", "--no-filename", "--multiline", "--pcre2",
    ];
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let short_flags = |word: &str| {
        let letters = if rg { "iSswxFnNHUP" } else { "niwxEFGPHh" };
        word.len() > 1 && word[1..].chars().all(|letter| letters.contains(letter))
    };
    let (mut pattern, mut path) = (None, None);
    let mut index = 1;
    while index < words.len() {
        let word = words[index].as_str();
        if word.starts_with('-') && word != "-" {
            let context_word = matches!(word, "-A" | "-B" | "-C")
                || (rg && matches!(word, "--after-context" | "--before-context" | "--context"));
            if context_word {
                index += 1;
                if !digits(words.get(index)?) {
                    return None;
                }
            } else {
                let short_context = word.get(..2).is_some_and(|flag| matches!(flag, "-A" | "-B" | "-C")) && word.get(2..).is_some_and(digits);
                let long_context = ["--after-context=", "--before-context=", "--context="]
                    .iter()
                    .any(|prefix| word.strip_prefix(prefix).is_some_and(digits));
                let known = if rg { RG_LONG.contains(&word) } else { GREP_LONG.contains(&word) };
                if !(short_context || long_context || short_flags(word) || known) {
                    return None;
                }
            }
        } else if pattern.is_none() {
            pattern = Some(word);
        } else if path.is_none() {
            path = Some(word.to_string());
        } else {
            return None;
        }
        index += 1;
    }
    pattern?;
    let path = path.filter(|path| path != "-" && !path.contains(['*', '?', '[', '{']))?;
    Some(FileView { path, requires_exit_zero: true, content_not_in_model_context: true, ..FileView::default() })
}

fn viewed_part(text: &str, view: &FileView) -> Option<(String, Option<u64>, Option<u64>)> {
    if let Some(tail) = view.tail_lines {
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        if lines.is_empty() {
            return None;
        }
        let shown = (tail as usize).min(lines.len());
        let first = lines.len() - shown + 1;
        return Some((lines[first - 1..].join("\n"), Some(first as u64), Some(shown as u64)));
    }
    let Some(start) = view.start_line else {
        return Some((text.to_string(), None, None));
    };
    let lines: Vec<&str> = text.split('\n').collect();
    let first = start.max(1);
    let last = view.end_line.unwrap_or(first).max(first);
    if first as usize > lines.len() {
        return None;
    }
    let end = (last as usize).min(lines.len());
    Some((lines[first as usize - 1..end].join("\n"), Some(first), Some(last - first + 1)))
}

fn without_line_number(line: &str) -> &str {
    let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
    let rest = &line[indent..];
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    if digits > 0 && rest[digits..].starts_with([' ', '\t']) {
        return &rest[digits + 1..];
    }
    if line.trim_matches([' ', '\t']).is_empty() { "" } else { line }
}

fn output_shows(output: &str, part: &str, numbered: bool) -> bool {
    let mut part = part;
    while let Some(newline) = part.find('\n').filter(|newline| part[..*newline].trim().is_empty()) {
        part = &part[newline + 1..];
    }
    let part = part.trim_end();
    let output = output.replace("\r\n", "\n");
    output.contains(part) || (numbered && output.split('\n').map(without_line_number).collect::<Vec<_>>().join("\n").contains(part))
}

fn record_printed_files(rt: &Runtime, command: &str, code: Option<i32>, output: Option<&str>) {
    for view in printed_files(command) {
        if view.path.len() > 4096 || (view.requires_exit_zero && code != Some(0)) {
            continue;
        }
        let path = rt.resolve_path(&view.path);
        if rt.was_read(&path) {
            crate::nested_memory::note_read(crate::nested_memory::key_of(rt), &path);
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if !meta.is_file() || meta.len() > 10_485_760 {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text).replace("\r\n", "\n");
        let Some((part, offset, limit)) = viewed_part(&text, &view) else { continue };
        if part.trim().is_empty() && !text.trim().is_empty() {
            continue;
        }
        if output.is_some_and(|output| !view.content_not_in_model_context && !output_shows(output, &part, view.numbered)) {
            continue;
        }
        let timestamp_ms = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_millis() as i64);
        rt.mark_read(&path);
        rt.record_read_state(&path, super::ReadState {
            timestamp_ms,
            offset: offset.map(|offset| offset as i64),
            limit: limit.map(|limit| limit as i64),
            is_partial_view: false,
            content_not_in_model_context: view.content_not_in_model_context || output.is_none(),
        });
        crate::nested_memory::note_read(crate::nested_memory::key_of(rt), &path);
    }
}

fn no_output_expected(command: &str) -> bool {
    let mut any = false;
    for segment in crate::tui::fold::simple_commands(command) {
        let word = segment.split_whitespace().next().unwrap_or("");
        if word.is_empty() {
            continue;
        }
        any = true;
        if !SILENT_COMMANDS.contains(&word) {
            return false;
        }
    }
    any
}

fn sleep_watch_plan(command: &str, capture: bool, disable_sandbox: bool) -> Option<(crate::bash_guards::sleep_watch::Found, crate::bash_guards::sleep_watch::Config)> {
    let config = crate::bash_guards::sleep_watch::current()?;
    if capture || !cfg!(target_os = "linux") || !crate::bash_guards::sleep_watch::bash_shell(executor_shell()) {
        return None;
    }
    let policy = crate::sandbox::Policy::session();
    if policy.active() && matches!(policy.planned(command, disable_sandbox), crate::sandbox::Plan::Confined) {
        return None;
    }
    crate::bash_guards::sleep_watch::find(command).map(|found| (found, config))
}

pub(crate) fn shell_prefix() -> Option<String> {
    std::env::var("CLAUDE_CODE_SHELL_PREFIX").ok().map(|value| value.trim().to_string()).filter(|value| !value.is_empty())
}

fn quote_word(word: &str) -> String {
    if word.is_empty() {
        "''".to_string()
    } else if word.chars().all(|c| c.is_ascii_alphanumeric() || "_./:=@+,-".contains(c)) {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\"'\"'"))
    }
}

pub(crate) fn wrap_with_prefix(prefix: &str, command: &str) -> String {
    match prefix.rfind(" -").filter(|&at| at > 0) {
        Some(at) => format!("{} {} {}", quote_word(&prefix[..at]), &prefix[at + 1..], quote_word(command)),
        None => format!("{} {}", quote_word(prefix), quote_word(command)),
    }
}

pub(crate) fn prefixed(command: &str) -> String {
    match shell_prefix() {
        Some(prefix) => wrap_with_prefix(&prefix, command),
        None => command.to_string(),
    }
}

pub(crate) fn prefixed_mcp(command: &str, args: &[String]) -> Option<(String, Vec<String>)> {
    let prefix = shell_prefix()?;
    let words: Vec<String> = std::iter::once(command).chain(args.iter().map(String::as_str)).map(quote_word).collect();
    Some((prefix, vec![words.join(" ")]))
}

async fn run_background(
    rt: Arc<Runtime>,
    command: &str,
    description: &str,
    tool_use_id: &str,
    tx: UnboundedSender<crate::agent::AgentEvent>,
    timeout: Option<Duration>,
    session_id: String,
    disable_sandbox: bool,
    (keep_sandbox, kept_note): (bool, Option<&'static str>),
    kind: ShellKind,
) -> ToolOutput {
    let script = match kind {
        #[cfg(windows)]
        ShellKind::Bash => bash_script(command, None),
        #[cfg(not(windows))]
        ShellKind::Bash => command.to_string(),
        ShellKind::PowerShell => match super::powershell::command_string(command, None) {
            Ok(script) => script,
            Err(message) => return ToolOutput::err(message),
        },
    };
    let approved_lists = crate::sandbox::command_lists::take_approved(tool_use_id, command);
    let (mut cmd, _, _, network_lists) = match sandboxed_command(&rt, &script, command, disable_sandbox, false, keep_sandbox, approved_lists, kind) {
        Ok(plan) => plan,
        Err(reason) => return ToolOutput::err_pre_spawn(reason),
    };
    if kind == ShellKind::PowerShell {
        super::powershell::apply_env(&mut cmd);
    }
    let id = super::monitor::task_id();
    let run_id = super::monitor::run_id();
    let dir = match rt.create_tasks_dir() {
        Ok(dir) => dir,
        Err(e) => return ToolOutput::err(format!("Could not create task directory: {e}")),
    };
    let dir = crate::platform::canonicalize(&dir).unwrap_or(dir);
    let output_path = dir.join(format!("{id}.output"));
    let file = match create_task_output(&output_path) {
        Ok(f) => f,
        Err(e) => return ToolOutput::err(format!("Could not create output file: {e}")),
    };
    cmd.current_dir(rt.cwd())
        .stdin(Stdio::null())
        .stdout(Stdio::from(file.try_clone().unwrap()))
        .stderr(Stdio::from(file));
    shell_env(&mut cmd, &rt.cwd(), &session_id);
    turn_env(&mut cmd, &rt, kind);
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    let (child, job) = match crate::platform::ShellJob::spawn(&mut cmd) {
        Ok((child, job)) => (child, Some(job)),
        Err(e) => return ToolOutput::err(format!("Failed to start command: {e}")),
    };
    #[cfg(not(windows))]
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return ToolOutput::err(format!("Failed to start command: {e}")),
    };
    #[cfg(unix)]
    if let Some(pid) = child.id().filter(|_| kind == ShellKind::Bash) {
        crate::bash_guards::sleep_watch::keep_shell(pid);
    }
    rt.policy.lock().unwrap().shell_ready = true;
    crate::goal_checkin::note_command(&id, command);
    register_task(
        &rt,
        &tx,
        &id,
        &run_id,
        tool_use_id,
        description,
        true,
    );
    watch_task(
        rt.clone(),
        session_id,
        id.clone(),
        run_id.clone(),
        tool_use_id.to_string(),
        output_path.clone(),
        description.to_string(),
        command.to_string(),
        child,
        #[cfg(windows)]
        job,
        timeout,
        None,
        None,
        network_lists,
    );
    let started = background_started_text(&id, &output_path);
    let mut output = ToolOutput::ok(match kept_note {
        Some(note) => format!("{note}\n{started}"),
        None => started,
    });
    output.result = Some(json!({
        "stdout": "",
        "stderr": kept_note.unwrap_or_default(),
        "interrupted": false,
        "isImage": false,
        "noOutputExpected": false,
        "backgroundTaskId": id,
        "backgroundOutputPath": output_path,
    }));
    output.summary = Some(format!(
        "background: {}",
        command.lines().next().unwrap_or(command)
    ));
    output
}

#[allow(dead_code)]
fn wait_ready(path: &PathBuf) -> Result<bool> {
    Ok(path.exists())
}

#[cfg(test)]
mod running_shell_tests {
    use super::*;

    #[test]
    fn windows_rewind_stops_only_removed_shell_calls() {
        let rows = [
            json!({"type":"assistant","message":{"content":[
                {"type":"tool_use","name":"PowerShell","id":"ps"},
                {"type":"tool_use","name":"Bash","id":"sh"},
                {"type":"tool_use","name":"Agent","id":"other"}
            ]}}),
            json!({"type":"user","message":{"content":[{"type":"tool_use","name":"Bash","id":"fake"}]}}),
        ];
        assert_eq!(removed_shell_calls(&rows), std::collections::HashSet::from(["ps", "sh"]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stopping_a_message_move_leaves_the_user_background_command_running() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let session = rt.current_conversation_id().unwrap();
        let mut ids = Vec::new();
        for reason in [Moved::Message, Moved::User] {
            let id = uuid::Uuid::new_v4().to_string();
            let mut cmd = tokio::process::Command::new("/bin/sleep");
            let child = cmd.arg("30").kill_on_drop(true).spawn().unwrap();
            let pid = child.id().unwrap();
            watch_task(rt.clone(), session.clone(), id.clone(), id.clone(), id.clone(), dir.join(&id),
                "sleep".into(), "sleep 30".into(), child, None, Some(reason), None, None);
            ids.push((id, pid));
        }
        let context = || crate::sdk_control::Ctx {
            rt: rt.clone(),
            session: Default::default(),
            request_id: "test-interrupt".into(),
            cancel: Default::default(),
        };
        let interrupt = |body: Value| crate::sdk_control::session::interrupt::interrupt(context(), body.as_object().unwrap().clone());
        interrupt(json!({"send_now":true})).await.unwrap();
        assert!(has_message_shell(&session));
        interrupt(json!({"spare_background_tasks":true})).await.unwrap();
        assert!(!has_message_shell(&session));
        assert!(background_started(&ids[1].0).is_some());
        stop_background(&rt, &ids[1].0);
        tokio::time::timeout(Duration::from_secs(3), async {
            while ids.iter().any(|(_, pid)| proc_info(*pid).is_some_and(|info| !info.exited)) {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_compaction_sees_only_the_agents_own_running_shells_oldest_first() {
        let agent = format!("agent-{}", uuid::Uuid::new_v4());
        let shell = |tool_use_id: &str, started_ms: u64, agent_id: Option<&str>| Background {
            pid: 0,
            #[cfg(windows)]
            job: None,
            #[cfg(windows)]
            owner: std::sync::Weak::new(),
            session_id: None,
            event_session_id: String::new(),
            run_id: String::new(),
            tool_use_id: tool_use_id.into(),
            output_path: PathBuf::from("/tmp/out"),
            label: "label".into(),
            command: "sleep 9".into(),
            adopted: false,
            message_move: false,
            started_ms,
            deadline_ms: None,
            identity: None,
            mark: None,
            main_thread: false,
            agent_id: agent_id.map(str::to_string),
            cwd: PathBuf::from("/tmp"),
        };
        let ids: Vec<String> = (0..4).map(|index| format!("{agent}-{index}")).collect();
        {
            let mut shells = BACKGROUND.lock();
            shells.insert(ids[0].clone(), shell("toolu_late", 20, Some(&agent)));
            shells.insert(ids[1].clone(), shell("toolu_early", 10, Some(&agent)));
            shells.insert(ids[2].clone(), shell("", 5, Some(&agent)));
            shells.insert(ids[3].clone(), shell("toolu_other", 1, Some("someone-else")));
        }
        let found: Vec<String> = running_shells(Some(&agent)).into_iter().map(|shell| shell.tool_use_id).collect();
        let mut shells = BACKGROUND.lock();
        for id in &ids {
            shells.remove(id);
        }
        assert_eq!(found, ["toolu_early", "toolu_late"]);
    }

    #[test]
    fn a_shell_running_in_a_worktree_holds_its_removal() {
        let root = std::env::temp_dir().join(format!("shell-in-{}", uuid::Uuid::new_v4()));
        let (worktree, elsewhere) = (root.join("wt"), root.join("other"));
        std::fs::create_dir_all(worktree.join("sub")).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        assert_eq!(running_shell_in(&worktree), None);
        let task = format!("b{}", uuid::Uuid::new_v4().simple());
        BACKGROUND.lock().insert(task.clone(), Background {
            pid: 0,
            #[cfg(windows)]
            job: None,
            #[cfg(windows)]
            owner: std::sync::Weak::new(),
            session_id: None,
            event_session_id: String::new(),
            run_id: String::new(),
            tool_use_id: "toolu_in_worktree".into(),
            output_path: PathBuf::from("/tmp/out"),
            label: "label".into(),
            command: "make".into(),
            adopted: false,
            message_move: false,
            started_ms: 1,
            deadline_ms: None,
            identity: None,
            mark: None,
            main_thread: true,
            agent_id: None,
            cwd: worktree.join("sub"),
        });
        let inside = running_shell_in(&worktree);
        let outside = running_shell_in(&elsewhere);
        BACKGROUND.lock().remove(&task);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(inside, Some(task));
        assert_eq!(outside, None);
    }

    #[cfg(unix)]
    #[test]
    fn the_exit_sweep_kills_a_command_still_running_after_its_grace() {
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let spawn = |script: &str| std::process::Command::new("/bin/sh").args(["-c", script]).process_group(0).spawn().unwrap();
        let shell = |child: &std::process::Child| (child.id(), proc_info(child.id()).unwrap().identity, true, None::<String>);
        let mut polite = spawn("sleep 30");
        let mut stubborn = spawn("trap '' TERM; while :; do sleep 0.05; done");
        std::thread::sleep(Duration::from_millis(300));
        let started = std::time::Instant::now();
        sweep(&[shell(&polite)], Duration::from_secs(5));
        assert!(started.elapsed() < Duration::from_secs(2), "a command that ends when asked is not waited on");
        assert_eq!(polite.wait().unwrap().signal(), Some(libc::SIGTERM));
        let started = std::time::Instant::now();
        sweep(&[shell(&stubborn)], Duration::from_millis(400));
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert_eq!(stubborn.wait().unwrap().signal(), Some(libc::SIGKILL));
    }
}

#[cfg(test)]
mod capture_tests {
    use super::{append_task_output, append_task_trailer, Sink, MAX_TASK_OUTPUT_BYTES};
    #[cfg(unix)]
    use super::{create_task_output, own_output_read_refusal, reopen_own_output, verify_own_output};
    #[cfg(unix)]
    use std::io::Write;

    // 2.1.346's bash snapshot without a config file: no option tables, no
    // replayed login environment (whose PATH would override this process's),
    // and this process's PATH last.
    #[cfg(unix)]
    #[test]
    fn a_snapshot_without_a_config_file_holds_only_the_shadows_and_path() {
        let body = super::snapshot_body(std::path::Path::new("/bin/bash"), "bash", None, &[]).expect("a body");
        assert!(body.starts_with("# Snapshot file\n# Unset all aliases to avoid conflicts with functions\nunalias -a 2>/dev/null || true\nshopt -s expand_aliases\n"), "{body}");
        let path = std::env::var("PATH").expect("tests run with a PATH");
        assert!(body.ends_with(&format!("}}\nexport PATH={}\n", super::quote_word(&path))), "{body}");
        for absent in ["declare -x", "shopt -u", "set -o", "claude-code-shell-exports", "ANTHROPIC_API_KEY"] {
            assert!(!body.contains(absent), "{absent}: {body}");
        }
        let zsh = super::snapshot_body(std::path::Path::new("/bin/zsh"), "zsh", None, &[]).expect("a body");
        assert!(zsh.starts_with("# Snapshot file\n# Unset all aliases to avoid conflicts with functions\nunalias -a 2>/dev/null || true\n# "), "{zsh}");
    }

    #[cfg(unix)]
    #[test]
    fn default_snapshot_shadows_pkill_but_leaves_kill_builtin() {
        let output = std::process::Command::new("/bin/bash")
            .args(["-c", &format!("{}type -t pkill; type -t kill", super::pkill_shadow(false, false))])
            .env_clear().output().unwrap();
        assert_eq!(output.stdout, b"function\nbuiltin\n");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn desktop_snapshot_checks_pids_after_the_pattern_probe() {
        let output = std::process::Command::new("/bin/bash")
            .args(["-c", &format!("{}declare -f pkill", super::pkill_shadow(false, true))])
            .env_clear().output().unwrap();
        assert!(String::from_utf8(output.stdout).unwrap().contains(r#"        _cc_pids="$(shift "$_cc_first"; command pgrep ${1+"$@"} 2>/dev/null || true)";
    fi;
    [ "$(printf '%s\n' "$_cc_pids" | command env -u GREP_OPTIONS LC_ALL=C grep -a -cvx '[0-9][0-9]*' || true)" = 0 ] || _cc_pids="";
    if [ -n "$_cc_pids" ]; then"#));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shadowed_pkill_refuses_a_pattern_matching_the_cli_process() {
        if crate::platform::which("pgrep").is_none() || crate::platform::which("bash").is_none() {
            return;
        }
        let marker = format!("cc-pkill-guard-{}", uuid::Uuid::new_v4().simple());
        let mut target = std::process::Command::new("bash").args(["-c", &format!("exec -a {marker} sleep 30")]).spawn().unwrap();
        let pid = target.id().to_string();
        let pkill = |pattern: &str| {
            std::process::Command::new("bash")
                .args(["-c", &format!("{}pkill -f \"$CC_PATTERN\"", super::pkill_shadow(false, true))])
                .env("CLAUDE_PID", &pid)
                .env("CC_PATTERN", pattern)
                .output()
                .unwrap()
        };
        for _ in 0..50 {
            let seen = std::process::Command::new("pgrep").args(["-f", &marker]).output().unwrap();
            if String::from_utf8_lossy(&seen.stdout).lines().any(|line| line == pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let refused = pkill(&marker);
        assert_eq!(refused.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&refused.stderr),
            format!("pkill: refusing to run \u{2014} this pattern matches the Claude CLI process (PID {pid}). Narrow the pattern, or target your own children with `pkill -P $$ ...`.\n")
        );
        assert!(target.try_wait().unwrap().is_none(), "the CLI process survives");
        let passed = pkill(&format!("{marker}-absent"));
        assert_eq!(passed.status.code(), Some(1));
        assert!(passed.stderr.is_empty());
        let _ = target.kill();
        let _ = target.wait();
    }

    #[cfg(unix)]
    #[test]
    fn mac_pkill_filters_desktop_and_session_pids_before_signalling() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pkill-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        for (name, body) in [
            ("pgrep", r#"case "$*" in
              "-a -P 111 ^disclaimer$") echo 222 ;;
              "-a -P 222 ^claude$") echo 333 ;;
              "-a "*) echo 111 ;;
              *) printf '%s\n' 111 222 333 444 ;;
            esac"#),
            ("pkill", "echo unfiltered"),
            ("kill", "echo \"$@\""),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Never put a real signal sender on the fixture's PATH.
        for name in ["env", "tr", "grep", "paste"] {
            std::os::unix::fs::symlink(crate::platform::which(name).unwrap(), dir.join(name)).unwrap();
        }
        let output = std::process::Command::new("/bin/bash")
            .args(["-c", &format!("{}{}{}  fi\n{}{}pkill -sigpipe -f 'worker.*'", super::PKILL_HEAD, super::PKILL_OPTIONS, super::PKILL_PROBE, super::MAC_PKILL, super::PKILL_TAIL)])
            .env_clear()
            .env("GREP_OPTIONS", "-v")
            .env("PATH", &dir)
            .output().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"-PIPE 444\n");
        assert_eq!(output.stderr, b"pkill: skipped PID 111,333,222 to keep Claude for Mac and its sessions running.\npkill: put options first. macOS reads later ones as patterns.\n");
    }

    #[cfg(unix)]
    #[test]
    fn shadowed_pgrep_leaves_out_its_ancestors_only_where_pgrep_can() {
        use std::os::unix::fs::PermissionsExt;
        if crate::platform::which("bash").is_none() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("cc-pgrep-shadow-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("pgrep");
        std::fs::write(&fake, "#!/bin/sh\nif [ \"$1\" = --help ]; then printf '%s\\n' \"$CC_HELP\"; exit 0; fi\nprintf '%s|' \"$@\"; echo\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = |help: &str| {
            let out = std::process::Command::new("bash")
                .args(["-c", &format!("{}pgrep -f 'a b'", super::pgrep_shadows())])
                .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
                .env("CC_HELP", help)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert_eq!(run(" -A, --ignore-ancestors    exclude our ancestors from results"), "--ignore-ancestors|-f|a b|\n");
        assert_eq!(run(" -f, --full    use full process name to match"), "-f|a b|\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn plugin_bins_follow_the_path_once_each_in_order() {
        use std::path::PathBuf;
        let bins = [
            PathBuf::from("/opt/one/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/opt/a:b/bin"),
            PathBuf::from("/opt/two words/bin"),
        ];
        let run = |path: Option<&str>| super::snapshot_path(path.map(std::ffi::OsStr::new), &bins);
        assert_eq!(run(Some("/usr/bin:/bin")).as_deref(), Some("/usr/bin:/bin:/opt/one/bin:/opt/two words/bin"));
        assert_eq!(run(Some("")).as_deref(), Some("/opt/one/bin:/usr/bin:/opt/two words/bin"));
        assert_eq!(run(None).as_deref(), Some("/opt/one/bin:/usr/bin:/opt/two words/bin"));
        assert_eq!(super::snapshot_path(None, &[]), None);
        assert_eq!(super::snapshot_path(None, &[PathBuf::from("/x:y")]), None);
        assert_eq!(super::quote_word("/opt/two words/bin:/usr/bin"), "'/opt/two words/bin:/usr/bin'");
    }

    #[test]
    fn bounded_capture_detects_excess_without_growing() {
        let mut sink = Sink { limit: Some(4), ..Sink::default() };
        sink.push(b"abc");
        assert!(!sink.exceeded);
        sink.push(b"def");
        assert_eq!(sink.held, b"abcd");
        assert!(sink.exceeded);
    }

    #[test]
    fn task_output_stops_at_the_5gb_cap_with_a_marker_and_no_trailer() {
        use std::io::{Read, Seek, SeekFrom};
        let dir = std::env::temp_dir().join(format!("cap-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.output");
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(MAX_TASK_OUTPUT_BYTES - 4).unwrap();
        append_task_output(&mut file, b"abc");
        append_task_output(&mut file, b"defgh");
        append_task_output(&mut file, b"more");
        let mut other = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        append_task_trailer(&mut other, "\n[exited with code 0]\n");
        let mut tail = Vec::new();
        let mut reader = std::fs::File::open(&path).unwrap();
        reader.seek(SeekFrom::Start(MAX_TASK_OUTPUT_BYTES - 4)).unwrap();
        reader.read_to_end(&mut tail).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(tail, b"abc\n[output truncated: exceeded 5GB disk cap]\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_link_at_the_output_path_is_replaced_and_a_swapped_file_gets_no_trailer() {
        let dir = std::env::temp_dir().join(format!("out-link-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "kept").unwrap();
        let path = dir.join("t.output");
        crate::platform::symlink(&elsewhere, &path).unwrap();
        let mut file = create_task_output(&path).unwrap();
        file.write_all(b"out").unwrap();
        assert!(!std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "kept");
        assert!(reopen_own_output(&path).is_some());
        std::fs::remove_file(&path).unwrap();
        crate::platform::symlink(&elsewhere, &path).unwrap();
        assert!(reopen_own_output(&path).is_none(), "a link put in its place is not written through");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "new").unwrap();
        assert!(reopen_own_output(&path).is_none(), "another file at the path is not the one created");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_replaced_output_file_fails_the_running_check_and_the_read_check() {
        let dir = crate::platform::canonicalize(std::env::temp_dir()).unwrap().join(format!("out-swap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.output");
        // A running writer holds the inode open. Without it, unlink can
        // immediately recycle the same identity for the replacement.
        let _writer = create_task_output(&path).unwrap();
        assert_eq!(verify_own_output(&path), Ok(()));
        assert!(own_output_read_refusal(&path, &std::fs::File::open(&path).unwrap()).is_none());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(verify_own_output(&path), Ok(()), "a missing file has nothing to measure");
        std::fs::write(&path, "planted").unwrap();
        assert_eq!(verify_own_output(&path), Err("output file identity changed"));
        let refusal = own_output_read_refusal(&path, &std::fs::File::open(&path).unwrap()).expect("refused");
        assert_eq!(refusal, format!("task output swap refused (output file identity changed): {}", path.display()));
        std::fs::remove_file(&path).unwrap();
        crate::platform::symlink(dir.join("elsewhere"), &path).unwrap();
        assert_eq!(verify_own_output(&path), Err("not a regular nlink-1 file"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod shell_prefix_tests {
    use super::*;

    #[test]
    fn the_git_word_is_found_past_wrappers_and_assignments_only() {
        let argv = |words: &[&str]| words.iter().map(|word| word.to_string()).collect::<Vec<_>>();
        assert_eq!(git_word_index(&argv(&["git", "grep", "x"])), Some(0));
        assert_eq!(git_word_index(&argv(&["FOO=1", "nice", "-n", "5", "git", "grep"])), Some(4));
        assert_eq!(git_word_index(&argv(&["timeout", "-s", "KILL", "10s", "git", "grep"])), Some(4));
        assert_eq!(git_word_index(&argv(&["env", "-u", "X", "git"])), None, "env options hide the program");
        assert_eq!(git_word_index(&argv(&["/usr/bin/git", "grep"])), None, "only the bare name counts");
        assert_eq!(git_word_index(&argv(&["builtin", "git"])), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn git_grep_runs_under_the_c_locale_unless_its_options_open_files() {
        let guard = git_grep_c_locale("git -C repo grep -n needle").expect("a plain git grep is guarded");
        assert!(guard.starts_with("{ 'eval' 'if ! '\\''typeset'\\'' -f '\\''git'\\''"), "{guard}");
        assert!(guard.contains("LC_ALL=C"));
        assert_eq!(git_grep_c_locale("git grep -f patterns.txt"), None);
        assert_eq!(git_grep_c_locale("git grep --open-files-in-pager x"), None);
        assert_eq!(git_grep_c_locale("git log --grep x"), None);
        assert_eq!(git_grep_c_locale("LANG=fr git grep x"), None);
    }

    #[test]
    fn the_command_is_one_quoted_argument_to_the_prefix() {
        assert_eq!(wrap_with_prefix("/opt/wrap", "echo hi"), "/opt/wrap 'echo hi'");
        assert_eq!(wrap_with_prefix("/opt/wrap", "it's"), "/opt/wrap 'it'\"'\"'s'");
    }

    #[test]
    fn flags_after_the_last_dash_stay_outside_the_quotes() {
        assert_eq!(wrap_with_prefix("/opt/wrap -x", "ls"), "/opt/wrap -x ls");
        assert_eq!(wrap_with_prefix("/opt/my wrap -x -y", "ls -l"), "'/opt/my wrap -x' -y 'ls -l'");
        assert_eq!(wrap_with_prefix("-x", "ls"), "-x ls");
    }

    #[test]
    fn a_stdio_server_is_launched_as_one_quoted_command_line() {
        let words: Vec<String> = ["node", "server.js", "--name", "a b"].into_iter().map(String::from).collect();
        let quoted = words.iter().map(|word| quote_word(word)).collect::<Vec<_>>().join(" ");
        assert_eq!(quoted, "node server.js --name 'a b'");
    }

}

#[cfg(test)]
mod shell_pick_tests {
    use super::*;

    fn pick(override_shell: Option<&str>, user_shell: Option<&str>, on_path: &[&str], present: &[&str]) -> Option<String> {
        let which = |name: &str| on_path.iter().find(|path| path.ends_with(&format!("/{name}"))).map(PathBuf::from);
        let usable = |path: &Path| present.iter().chain(on_path).any(|held| Path::new(held) == path);
        pick_shell(override_shell.map(Path::new), user_shell.map(Path::new), which, usable).map(|path| path.to_string_lossy().replace('\\', "/"))
    }

    #[test]
    fn linux_without_shell_runs_bin_bash_before_bash_found_on_path() {
        let linux = ["/bin/bash", "/usr/bin/bash"];
        assert_eq!(pick(None, None, &["/usr/bin/bash"], &linux).as_deref(), Some("/bin/bash"));
        assert_eq!(pick(None, Some("/bin/fish"), &["/usr/bin/bash"], &linux).as_deref(), Some("/bin/bash"));
        assert_eq!(pick(None, None, &["/opt/tools/bash"], &[]).as_deref(), Some("/opt/tools/bash"));
        assert_eq!(pick(None, None, &["/opt/tools/bash", "/opt/tools/zsh"], &linux).as_deref(), Some("/opt/tools/zsh"));
        assert_eq!(pick(None, Some("/usr/local/bin/bash-5"), &["/opt/tools/bash"], &linux).as_deref(), Some("/opt/tools/bash"));
        assert_eq!(pick(None, Some("/opt/zsh-bash/bash"), &["/opt/tools/bash", "/opt/tools/zsh"], &linux).as_deref(), Some("/opt/tools/bash"));
        assert_eq!(pick(None, Some("/opt/bash/zsh"), &["/opt/tools/bash", "/opt/tools/zsh"], &linux).as_deref(), Some("/opt/tools/zsh"));
        assert_eq!(pick(None, Some("/usr/bin/bash"), &[], &linux).as_deref(), Some("/usr/bin/bash"));
        assert_eq!(pick(Some("/opt/zsh"), Some("/usr/bin/bash"), &[], &["/opt/zsh", "/usr/bin/bash"]).as_deref(), Some("/opt/zsh"));
        assert_eq!(pick(Some("/opt/fish"), None, &[], &["/opt/fish"]), None);
        assert_eq!(pick(None, None, &[], &["/bin/zsh", "/bin/bash"]).as_deref(), Some("/bin/zsh"));
    }
}

#[cfg(test)]
mod printed_files_tests {
    use super::*;

    fn view(path: &str) -> FileView {
        FileView { path: path.into(), ..FileView::default() }
    }

    #[test]
    fn only_commands_that_print_files_plainly_count_as_reading_them() {
        assert_eq!(printed_files("cat src/a.rs"), vec![view("src/a.rs")]);
        assert_eq!(printed_files("cat -n a.rs"), vec![FileView { numbered: true, ..view("a.rs") }]);
        assert_eq!(
            printed_files("sed -n '10,20p' a.rs"),
            vec![FileView { start_line: Some(10), end_line: Some(20), ..view("a.rs") }]
        );
        assert_eq!(printed_files("sed -n 7p a.rs"), vec![FileView { start_line: Some(7), end_line: Some(7), ..view("a.rs") }]);
        assert_eq!(printed_files("head -n 5 a.rs"), vec![FileView { start_line: Some(1), end_line: Some(5), ..view("a.rs") }]);
        assert_eq!(printed_files("tail a.rs"), vec![FileView { tail_lines: Some(10), ..view("a.rs") }]);
        assert_eq!(printed_files("cat a.rs && echo --- && cat b.rs"), vec![view("a.rs"), view("b.rs")]);
        assert_eq!(
            printed_files("grep -n foo a.rs"),
            vec![FileView { requires_exit_zero: true, content_not_in_model_context: true, ..view("a.rs") }]
        );
        for command in ["cat a.rs | head", "cat a.rs > b.rs", "sed -i 's/a/b/' a.rs", "sed 5p a.rs", "cat a.rs && ls", "grep foo *.rs", "head -n 0 a.rs", "cat a.rs && grep x b.rs"] {
            assert_eq!(printed_files(command), vec![], "{command}");
        }
    }

    #[test]
    fn the_viewed_part_must_appear_in_the_output() {
        let text = "one\ntwo\nthree\nfour\n";
        let range = FileView { start_line: Some(2), end_line: Some(3), ..view("f") };
        assert_eq!(viewed_part(text, &range), Some(("two\nthree".to_string(), Some(2), Some(2))));
        let tail = FileView { tail_lines: Some(2), ..view("f") };
        assert_eq!(viewed_part(text, &tail), Some(("three\nfour".to_string(), Some(3), Some(2))));
        let past = FileView { start_line: Some(9), end_line: Some(9), ..view("f") };
        assert_eq!(viewed_part(text, &past), None);
        assert!(output_shows("two\nthree", "two\nthree", false));
        assert!(!output_shows("two", "two\nthree", false));
        assert!(output_shows("     2\ttwo\n     3\tthree", "two\nthree", true));
        assert!(!output_shows("     2\ttwo\n     3\tthree", "two\nthree", false));
    }

    #[test]
    fn a_file_printed_by_a_command_queues_its_folder_for_nested_instructions() {
        let dir = std::env::temp_dir().join(format!("nested-cat-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let file = dir.join("sub").join("a.txt");
        std::fs::write(&file, "hello\n").unwrap();
        let rt = Runtime::for_test_session(&dir);
        let path = rt.resolve_path(&file.to_string_lossy());
        let command = format!("cat '{}'", file.to_string_lossy().replace('\\', "/"));
        record_printed_files(&rt, &command, Some(0), Some("hello"));
        assert_eq!(crate::nested_memory::snapshot(&rt), vec![path.clone()]);
        crate::nested_memory::restore(&rt, Vec::new());
        record_printed_files(&rt, &command, Some(0), Some("hello"));
        assert_eq!(crate::nested_memory::snapshot(&rt), vec![path], "a file already read still queues its folder");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod disk_full_tests {
    use super::{disk_full_text, VolumeSpace};

    #[test]
    fn a_full_temp_volume_is_named_in_a_failed_commands_output() {
        let space = |free_mb: u128, free_files| VolumeSpace { free_bytes: free_mb << 20, blocks: 1000, files: 5000, free_files };
        let never = || -> Option<&'static str> { panic!("probe not expected") };
        assert_eq!(
            disk_full_text("/tmp/claude-501", Some(&space(3, 4000)), false, never).unwrap(),
            "Disk full: this computer's volume holding /tmp/claude-501 (Claude Code's temporary directory) has 3 MB free, so this command's output may be cut short and its own writes may have failed with \"No space left on device\". Free space on that volume, or restart Claude Code with CLAUDE_CODE_TMPDIR set to a directory on another one, then retry. If this is the user's own computer, tell them before deleting anything to make room."
        );
        assert!(disk_full_text("/t", Some(&space(500, 10)), false, never).unwrap().starts_with("Nearly out of inodes: this computer's volume holding /t (Claude Code's temporary directory) has 10 free inodes, so creating files"));
        assert_eq!(disk_full_text("/t", Some(&space(500, 4000)), false, never), None);
        assert_eq!(disk_full_text("/t", Some(&space(500, 4000)), true, || None), None);
        assert!(disk_full_text("/t", None, false, || Some("EDQUOT")).unwrap().starts_with("Disk quota used up: a test write beside this command's output file, on the volume holding /t (Claude Code's temporary directory), failed with EDQUOT, so this command's output may be cut short and its own writes may have failed with \"Disk quota exceeded\"."));
        assert!(disk_full_text("/t", Some(&space(500, 4000)), true, || Some("ENOSPC")).unwrap().contains("failed with ENOSPC (the volume, or the user's quota on it, has no space left), so whatever this command printed was lost and"));
    }
}

#[cfg(test)]
mod shell_kind_tests {
    use super::*;

    #[test]
    fn windows_bash_failures_distinguish_no_status_timeout_and_empty_output() {
        let result = |code, lost| format!("Exit code {code}\n\n\n{}", windows_bash_failure_note("", code, lost).unwrap());
        assert_eq!(result(11, false), "Exit code 11\n\n\n(Bash returned no output)");
        assert_eq!(result(124, false).len(), 155);
        assert_eq!(result(1, true).len(), 140);
        assert!(windows_bash_failure_note("Cannot find module '/tmp/report.js'", 1, false).unwrap().contains("Git Bash path"));
        assert_eq!(windows_bash_failure_note("Cannot find module 'report.js'", 1, false), None);
    }

    #[test]
    fn git_bash_parts_only_adjacent_backslashes_before_eval() {
        use crate::platform::Platform;
        let command = r#"printf '%s' 'a\\b' "c\\\d" e\\\\f"#;
        let word = bash_eval_word(Platform::Windows, command);
        assert!(!word.contains(r"\\"));
        assert_eq!(shlex::split(&word).unwrap(), [command]);
        assert_eq!(bash_eval_word(Platform::Linux, command), single_quoted(command));
        assert_eq!(bash_eval_word(Platform::Windows, r"echo one\ two"), r"'echo one\ two'");
    }

    #[test]
    fn git_bash_preserves_backslashes_and_quotes_in_long_paths() {
        let path = r"C:\Users\O'Brien Smith\Temp\shell.env";
        assert_eq!(single_quoted(path), r"'C:\Users\O'\''Brien Smith\Temp\shell.env'");
        let command = r"printf '%s' C:\\work\\out";
        assert_eq!(single_quoted(command), r"'printf '\''%s'\'' C:\\work\\out'");
    }

    #[cfg(unix)]
    #[test]
    fn git_bash_refuses_an_expanded_drive_root_before_invoking_rm() {
        let run = |prefix: &str, command: &str| {
            std::process::Command::new("/bin/bash").env_clear().env("PATH", "/nonexistent")
                .args(["--noprofile", "--norc", "-c", &format!("{prefix}{WINDOWS_RM_GUARD}eval {}",
                    bash_eval_word(crate::platform::Platform::Windows, command))])
                .output().unwrap()
        };
        let refused = run("", r#"path='\'; rm -- ordinary "$path""#);
        assert_eq!(refused.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&refused.stderr).contains("the whole drive in Git Bash"));
        let custom = run("function rm { printf '%s' \"$1\"; }\n", r"rm 'one\\two'");
        assert_eq!(custom.stdout, br"one\\two");
    }

    #[cfg(unix)]
    #[test]
    fn bash_eval_preserves_quoted_paths_and_consumes_only_shell_escapes() {
        let command = r#"printf '%s\n' 'C:\work\a b\' "C:\work\file" C:\\work\\file 'a\\b' one\ two "O'Brien""#;
        let output = std::process::Command::new("/bin/bash")
            .env_clear()
            .args(["--noprofile", "--norc", "-c", &bash_script(command, None)])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"C:\\work\\a b\\\nC:\\work\\file\nC:\\work\\file\na\\\\b\none two\nO'Brien\n");
    }

    #[test]
    fn powershell_commands_run_through_the_shared_executor_with_their_own_script() {
        let argv: Vec<String> = ShellKind::PowerShell.argv("SCRIPT", "Get-Date").iter().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert_eq!(argv[1..3], ["-NoProfile", "-NonInteractive"]);
        assert_eq!(argv[argv.len() - 2..], ["-Command", "SCRIPT"]);
        assert_eq!(ShellKind::PowerShell.tool_name(), "PowerShell");
        assert_eq!(ShellKind::Bash.tool_name(), "Bash");
    }
}

#[cfg(all(test, unix))]
mod snapshot_bounds_tests {
    use super::*;

    fn sh(script: &str) -> std::process::Command {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", script]);
        // SAFETY: setsid is async-signal-safe and touches no shared state.
        unsafe {
            use std::os::unix::process::CommandExt;
            command.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        command
    }

    #[test]
    fn the_snapshot_probe_is_a_login_shell_that_sources_the_rc_file_without_stdin() {
        assert_eq!(snapshot_script(Some(Path::new("/h/.zshrc")), "export -p"), "source \"/h/.zshrc\" < /dev/null\nexport -p");
        assert_eq!(snapshot_script(None, "export -p"), "# No user config file to source\nexport -p");
        let argv: Vec<String> = snapshot_argv(Path::new("/bin/zsh"), "x".into()).iter().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert_eq!(argv, ["/bin/zsh", "-c", "-l", "x"]);
        assert_eq!(SNAPSHOT_TIMEOUT, Duration::from_secs(10));
        assert_eq!(SNAPSHOT_MAX_BUFFER, 1_048_576);
    }

    #[test]
    fn a_probe_that_hangs_overflows_or_fails_is_given_up_on() {
        assert_eq!(capture_bounded(sh("printf hi"), Duration::from_secs(5), 16), Some(b"hi".to_vec()));
        let started = std::time::Instant::now();
        assert_eq!(capture_bounded(sh("sleep 30 & sleep 30"), Duration::from_millis(300), 16), None);
        assert!(started.elapsed() < Duration::from_secs(10), "the hung probe was not killed");
        assert_eq!(capture_bounded(sh("printf 0123456789abcdefXYZ"), Duration::from_secs(5), 16), None);
        assert_eq!(capture_bounded(sh("printf hi; exit 3"), Duration::from_secs(5), 16), None);
    }
}

#[cfg(all(test, unix))]
mod snapshot_probe_tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;

    const CHILD: &str = "SNAPSHOT_PROBE_TTY_CHILD";

    #[test]
    fn the_shell_snapshot_probe_never_takes_the_terminal() {
        if !Path::new("/usr/bin/perl").exists() {
            return;
        }
        if std::env::var_os(CHILD).is_some() {
            return probe_in_own_terminal();
        }
        let dir = std::env::temp_dir().join(format!("snapshot-probe-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: valid out-pointers; a null name, termios and size are allowed.
        let opened = unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        assert_eq!(opened, 0, "openpty: {}", std::io::Error::last_os_error());
        for fd in [master, slave] {
            // SAFETY: fd is open; FD_CLOEXEC keeps it out of other spawns.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        // SAFETY: openpty just returned both descriptors, owned by nothing else.
        let (master, slave) = unsafe { (std::fs::File::from_raw_fd(master), std::fs::File::from_raw_fd(slave)) };
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tools::bash::snapshot_probe_tests::the_shell_snapshot_probe_never_takes_the_terminal", "--test-threads=1"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &dir)
            .env("CLAUDE_CONFIG_DIR", &dir)
            .env("SNAPSHOT_PROBE_DIR", &dir)
            .env(CHILD, "1")
            .current_dir(&dir)
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap());
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        drop(command);
        drop(slave);
        let mut reader = master;
        let output = std::thread::spawn(move || {
            let mut seen = Vec::new();
            let _ = std::io::Read::read_to_end(&mut reader, &mut seen);
            String::from_utf8_lossy(&seen).into_owned()
        });
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > Duration::from_secs(60) {
                let _ = child.kill();
                break child.wait().unwrap();
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let seen = output.join().unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success(), "{status:?}\n{seen}");
    }

    fn probe_in_own_terminal() {
        let dir = PathBuf::from(std::env::var_os("SNAPSHOT_PROBE_DIR").unwrap());
        let shell = dir.join("grabbing-shell");
        std::fs::write(
            &shell,
            "#!/usr/bin/perl\nuse POSIX;\n$SIG{TTOU} = 'IGNORE';\nopen(my $tty, '+<', '/dev/tty') or exit 0;\nsetpgid(0, 0);\nPOSIX::tcsetpgrp(fileno($tty), getpgrp());\nkill 'KILL', $$;\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o700)).unwrap();
        // SAFETY: plain queries of this process and its terminal on fd 0.
        let foreground = || unsafe { libc::tcgetpgrp(0) == libc::getpgrp() };
        assert!(foreground(), "the test session does not lead its terminal");
        let _ = user_config_section(&shell, "bash", &dir.join(".bashrc"));
        assert!(foreground(), "the snapshot probe took the terminal's foreground");
        // SAFETY: a valid termios read from and written back to fd 0.
        unsafe {
            let mut mode: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(0, &mut mode), 0);
            assert_eq!(libc::tcsetattr(0, libc::TCSANOW, &mode), 0, "raw-mode switch: {}", std::io::Error::last_os_error());
        }
    }
}
