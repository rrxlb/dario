use std::ffi::OsStr;
use std::process::Stdio;
use std::time::Duration;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use super::{capped_command, foreground_io, Runtime, ShellKind};

// A private one-shot pipe avoids a command file. Never run a truncated
// script, even if the executor is cancelled during the handover.
const WAIT: &str = r#"
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { 'This command did not run. The shell stopped waiting. Run it again.'; exit 126 }
$__claudeCode = @{
    Until = [datetime]::UtcNow.AddSeconds(60)
    Input = [Console]::OpenStandardInput()
    Bytes = [byte[]]::new(4)
}
[Console]::OpenStandardOutput().WriteByte(1)
try {
    foreach ($__claudeHeader in $true, $false) {
        $__claudeCode.Offset = 0
        while ($__claudeCode.Offset -lt $__claudeCode.Bytes.Length) {
            $__claudeCode.Read = $__claudeCode.Input.ReadAsync($__claudeCode.Bytes, $__claudeCode.Offset, ($__claudeCode.Bytes.Length - $__claudeCode.Offset))
            if (-not $__claudeCode.Read.Wait(($__claudeCode.Until - [datetime]::UtcNow)) -or $__claudeCode.Read.Result -eq 0) { throw }
            $__claudeCode.Offset += $__claudeCode.Read.Result
        }
        if ($__claudeHeader) { $__claudeCode.Bytes = [byte[]]::new([BitConverter]::ToInt32($__claudeCode.Bytes, 0)) }
    }
} catch { 'This command did not run. The shell stopped waiting. Run it again.'; exit 126 }
$__claudeCode = [Text.Encoding]::UTF8.GetString($__claudeCode.Bytes)
Invoke-Expression ('Remove-Variable __claudeHeader,__claudeCode; $Error.Clear()' + [char]10 + $__claudeCode + [char]10 + 'if (-not $? -and -not (Test-Path variable:_ec)) { $host.SetShouldExit(1) }')
"#;

type Shell = (Child, crate::platform::ShellJob);

struct Waiting {
    key: [u8; 32],
    mark: String,
    deadline: tokio::time::Instant,
    ready: oneshot::Receiver<Shell>,
}

#[derive(Default)]
struct Pool {
    waiting: Option<Waiting>,
    idle: u8,
    skip: u8,
    failures: u8,
}

impl Pool {
    fn discard_expired(&mut self, now: tokio::time::Instant) -> bool {
        if !self.waiting.as_ref().is_some_and(|waiting| now >= waiting.deadline) {
            return false;
        }
        self.waiting = None;
        self.expired();
        true
    }

    fn expired(&mut self) {
        self.idle = (self.idle + 1).min(4);
        self.skip = (1 << self.idle) - 1;
    }

    fn can_start(&mut self) -> bool {
        if self.waiting.is_some() || self.failures >= 2 { return false; }
        if self.skip == 0 { return true; }
        self.skip -= 1;
        false
    }
}

static POOL: Mutex<Pool> = Mutex::new(Pool { waiting: None, idle: 0, skip: 0, failures: 0 });

fn eligible(rt: &Runtime, cwd: &std::path::Path) -> bool {
    if rt.bare || rt.depth != 0 || rt.abort.load(std::sync::atomic::Ordering::SeqCst)
        || crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_SHELL_HEAD_START")
        || crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER")
        || crate::config::growthbook_feature("tengu_parallel_trinket") == Some(false.into())
        || crate::env_registry::env_bool("CLAUDE_CODE_EVAL_CONFINED")
        || crate::env_registry::js_truthy("CLAUDE_CODE_DONT_INHERIT_ENV")
    {
        return false;
    }
    let policy = crate::sandbox::Policy::session();
    !policy.enabled && !policy.active() && policy.allow_unsandboxed
        && !crate::sandbox::unsandboxed_commands_disabled()
        && crate::config::project_trusted(cwd)
        && rt.policy.lock().is_ok_and(|policy| !policy.denies_entire_tool("PowerShell"))
}

// Match the approved direct launch, including environment removals,
// without keeping a second copy of the environment in the waiting slot.
fn launch_key(command: &Command, script: &str) -> Option<[u8; 32]> {
    let cmd = command.as_std();
    let mut args = cmd.get_args();
    let flags = args.len().checked_sub(2)?;
    let cwd = cmd.get_current_dir()?;
    let mut hash = Sha256::new();
    let mut field = |tag: u8, value: &OsStr| {
        hash.update([tag]);
        hash.update(value.len().to_le_bytes());
        hash.update(value.as_encoded_bytes());
    };
    field(0, cmd.get_program());
    field(1, cwd.as_os_str());
    field(2, std::fs::canonicalize(cwd).ok()?.as_os_str());
    for arg in args.by_ref().take(flags) {
        field(3, arg);
    }
    if args.next()? != "-Command" || args.next()? != script {
        return None;
    }
    for (name, value) in std::env::vars_os() {
        field(4, &name);
        field(5, &value);
    }
    for (name, value) in cmd.get_envs() {
        field(6, name);
        if let Some(value) = value {
            field(7, value);
        }
    }
    Some(hash.finalize().into())
}

// Start only after an actual PowerShell launch. Merely offering the
// tool must not keep a second runtime resident in every Windows session.
pub(super) fn prewarm_powershell(rt: &Runtime) {
    let cwd = rt.cwd();
    if !eligible(rt, &cwd) || !POOL.lock().can_start() {
        return;
    }
    let Ok(session) = rt.current_conversation_id() else { return };
    let Some(shell) = crate::platform::shell::powershell() else { return };
    // PATH can contain project binaries. Only start an installed host
    // speculatively, never a script or a project-provided shim.
    let desktop = crate::tools::powershell::desktop_shell();
    let core = crate::platform::shell::installed_pwsh();
    if !shell.is_absolute()
        || ![desktop, core].into_iter().flatten()
            .any(|path| path.as_os_str().eq_ignore_ascii_case(shell.as_os_str()))
        || !shell.is_file()
    {
        return;
    }
    let mark = uuid::Uuid::new_v4().simple().to_string();
    let mut cmd = capped_command(ShellKind::PowerShell.argv(WAIT, ""));
    crate::tools::powershell::apply_env(&mut cmd);
    foreground_io(&mut cmd, &cwd, &session, &mark);
    super::turn_env(&mut cmd, rt, ShellKind::PowerShell);
    cmd.stdin(Stdio::piped());
    let Some(key) = launch_key(&cmd, WAIT) else { return };
    let (send, ready) = oneshot::channel();
    let mut pool = POOL.lock();
    if pool.waiting.is_some() {
        return;
    }
    let Ok((mut child, job)) = crate::platform::ShellJob::spawn(&mut cmd) else {
        pool.failures += 1;
        return;
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    pool.waiting = Some(Waiting { key, mark: mark.clone(), deadline, ready });
    tokio::spawn(async move {
        let started = async {
            if child.stdout.as_mut()?.read_u8().await.ok()? != 1 {
                return None;
            }
            send.send((child, job)).ok()
        };
        let ready = matches!(tokio::time::timeout(Duration::from_secs(10), started).await, Ok(Some(())));
        if ready {
            tokio::time::sleep_until(deadline).await;
        }
        let mut pool = POOL.lock();
        if pool.waiting.as_ref().is_some_and(|waiting| waiting.mark == mark) {
            pool.waiting = None;
            if ready { pool.expired(); } else { pool.failures += 1; }
        }
    });
}

pub(super) async fn take(rt: &Runtime, command: &Command, script: &str) -> Result<Option<(Shell, String)>, &'static str> {
    let Some(cwd) = command.as_std().get_current_dir() else { return Ok(None) };
    if POOL.lock().waiting.is_none() || !eligible(rt, cwd) || script.contains('\0') || script.len() > i32::MAX as usize {
        return Ok(None);
    }
    let Some(key) = launch_key(command, script) else { return Ok(None) };
    let ((mut child, job), mark) = {
        let mut pool = POOL.lock();
        if pool.discard_expired(tokio::time::Instant::now()) {
            return Ok(None);
        }
        let slot = &mut pool.waiting;
        let Some(waiting) = slot.as_mut() else { return Ok(None) };
        if waiting.key != key {
            *slot = None;
            return Ok(None);
        }
        let child = match waiting.ready.try_recv() {
            Ok(child) => child,
            Err(oneshot::error::TryRecvError::Empty) => return Ok(None),
            Err(oneshot::error::TryRecvError::Closed) => {
                *slot = None;
                return Ok(None);
            }
        };
        (child, slot.take().unwrap().mark)
    };
    if !matches!(child.try_wait(), Ok(None)) {
        return Ok(None);
    }
    let Some(mut stdin) = child.stdin.take() else { return Ok(None) };
    let handover = async {
        stdin.write_i32_le(script.len() as i32).await?;
        stdin.write_all(script.as_bytes()).await
    };
    if !matches!(tokio::time::timeout(Duration::from_secs(5), handover).await, Ok(Ok(()))) {
        // Retrying after sending bytes could run the command twice.
        POOL.lock().failures = 2;
        return Err("This command couldn't be handed to the shell, and the shell was ended. Check whether the command had begun, then run it again.");
    }
    let mut pool = POOL.lock();
    pool.idle = 0;
    pool.failures = 0;
    Ok(Some(((child, job), mark)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_powershell_is_discarded_before_the_command_can_be_sent() {
        let mut pool = Pool::default();
        let (sender, ready) = oneshot::channel();
        let now = tokio::time::Instant::now();
        pool.waiting = Some(Waiting { key: [0; 32], mark: String::new(), deadline: now + Duration::from_secs(15), ready });
        assert!(!pool.discard_expired(now));
        assert!(!sender.is_closed());
        assert!(pool.discard_expired(now + Duration::from_secs(15)));
        assert!(sender.is_closed());
        assert!(!pool.can_start());
    }

    #[test]
    fn unused_powershells_back_off_and_failed_starts_stop() {
        let mut pool = Pool::default();
        for missed in [1, 3, 7, 15, 15] {
            pool.expired();
            for _ in 0..missed { assert!(!pool.can_start()); }
            assert!(pool.can_start());
        }
        pool.failures = 2;
        assert!(!pool.can_start());
    }

    #[test]
    fn windows_powershell_does_not_leak_handover_or_process_marks() {
        let mut command = Command::new("pwsh.exe");
        let cwd = std::env::temp_dir();
        let hidden = [super::super::RUN_MARK, "CLAUDE_CODE_SHELL_HANDOVER_PATH", "CLAUDE_CODE_SHELL_HANDOVER_KEY", "CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT"];
        for key in hidden {
            command.env(key, "inherited");
        }
        foreground_io(&mut command, &cwd, "", "new-mark");
        for key in hidden {
            assert!(command.as_std().get_envs().any(|(name, value)| name == key && value.is_none()), "{key}");
        }
    }

    #[test]
    fn waiting_shell_rejects_changed_session_flags_and_environment_removals() {
        let command = |flag: &str, session: &str| {
            let mut cmd = Command::new("pwsh.exe");
            cmd.current_dir(std::env::temp_dir())
                .args([flag, "-Command", "Get-Date"])
                .env("CLAUDE_CODE_SESSION_ID", session);
            cmd
        };
        let mut original = command("-NoProfile", "one");
        let key = launch_key(&original, "Get-Date").unwrap();
        assert_eq!(launch_key(&original, "Get-Location"), None);
        assert_ne!(launch_key(&command("-NoProfile", "two"), "Get-Date").unwrap(), key);
        assert_ne!(launch_key(&command("-NonInteractive", "one"), "Get-Date").unwrap(), key);
        original.env_remove("EXAMPLE_PLUGIN_VAR");
        assert_ne!(launch_key(&original, "Get-Date").unwrap(), key);
    }

    #[tokio::test]
    async fn waiting_shell_never_executes_a_truncated_script() {
        let Some(desktop) = crate::tools::powershell::desktop_shell() else { return };
        let script = b"[Console]::Write('first'); [Console]::Write('second')";
        for extra in [0, 1] {
            let mut child = Command::new(&desktop)
                .args(["-NoProfile", "-NonInteractive", "-Command", WAIT])
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                .kill_on_drop(true).spawn().unwrap();
            // Match the real handover. A busy Windows runner can spend more
            // than ten seconds starting PowerShell before it reads any input.
            let ready = tokio::time::timeout(Duration::from_secs(30), child.stdout.as_mut().unwrap().read_u8())
                .await.expect("PowerShell did not signal readiness").expect("PowerShell closed its readiness pipe");
            assert_eq!(ready, 1, "unexpected PowerShell readiness byte");

            let handover = async {
                let mut input = child.stdin.take().unwrap();
                input.write_i32_le(script.len() as i32 + extra).await?;
                input.write_all(script).await?;
                drop(input);
                child.wait_with_output().await
            };
            let result = tokio::time::timeout(Duration::from_secs(10), handover)
                .await.expect("PowerShell did not finish after handover").unwrap();
            if extra == 0 {
                assert_eq!(result.stdout, b"firstsecond");
                assert!(result.status.success());
            } else {
                assert_eq!(String::from_utf8(result.stdout).unwrap().trim_end(), "This command did not run. The shell stopped waiting. Run it again.");
                assert_eq!(result.status.code(), Some(126));
            }
        }
    }
}
