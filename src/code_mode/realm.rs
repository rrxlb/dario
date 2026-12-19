use std::{collections::HashMap, future::Future, pin::Pin, sync::{Arc, atomic::{AtomicU64, Ordering}}, time::{Duration, Instant}};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{io::{AsyncBufReadExt, AsyncWriteExt, BufReader}, process::Child, sync::{mpsc, oneshot}};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolDecl { pub name: String, pub description: String, pub input_schema: Value }
#[derive(Debug, Serialize, Deserialize)]
pub enum HostCall {
    Tool { name: String, input: Value },
    Shell { command: String, timeout_ms: Option<u64>, cwd: Option<String>, #[serde(default)] env: Vec<(String, String)>, #[serde(rename = "wantsWhole")] wants_whole: bool, quiet: bool, throws: bool },
    ReadText { path: String },
    Stat { path: String },
    Write { path: String, content: String },
    ReadFile { path: String },
    EditOnce { path: String, old: String, next: String, all: bool, #[serde(rename = "notesMiss")] notes_miss: bool },
    NoteMissedEdit { path: String, text: String, old: String },
    SearchTools { query: String, max: Option<u64> },
}
async fn host_reply(host: &dyn HostHandler, call: HostCall) -> HostReply {
    let file = matches!(&call, HostCall::ReadText { .. } | HostCall::ReadFile { .. } | HostCall::EditOnce { .. })
        || matches!(&call, HostCall::Tool { name, .. } if matches!(name.as_str(), "Read" | "Edit"));
    let reply = host.call(call);
    if !file {
        return reply.await;
    }
    tokio::time::timeout(Duration::from_secs(300), reply).await
        .map_err(|_| r#"{"code":"TOOL_ERROR","message":"File operation timed out after 300000 ms"}"#.to_string())?
}

pub enum Verdict { Run, Refuse(String), Adjust { source: String } }
pub type HostReply = Result<Value, String>;
pub(super) type WireReply = Result<Box<serde_json::value::RawValue>, String>;
fn wire(reply: HostReply) -> WireReply {
    reply.and_then(|value| serde_json::value::to_raw_value(&value).map_err(|error| error.to_string()))
}
pub trait HostHandler: Send + Sync + 'static {
    fn call(&self, call: HostCall) -> Pin<Box<dyn Future<Output = HostReply> + Send + '_>>;
    fn took_call(&self) {}
    fn lost_call(&self) {}
    fn late_started(&self, _handle: LateHandle) {}
    fn late_output(&self, _text: String) {}
    fn late_event(&self, _event: LateEvent) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LateEvent {
    TimerRefused,
    RanOut,
    CallOver,
    Stopped,
}

pub struct LateHandle { tx: mpsc::WeakUnboundedSender<Message>, id: u64 }

impl LateHandle {
    pub fn end(&self) {
        if let Some(tx) = self.tx.upgrade() { let _ = tx.send(Message::EndLate { id: self.id }); }
    }
}

struct Taken { host: Arc<dyn HostHandler>, open: bool }

impl Drop for Taken {
    fn drop(&mut self) {
        if self.open {
            self.host.lost_call();
        }
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct EvalOutcome {
    pub eval_id: u64, pub ms: u64, pub stdout: String, pub stderr: String,
    pub result: Option<String>, pub error: Option<String>,
    #[serde(default)] pub unexplained: bool,
    #[serde(skip)] pub stopped_by: Option<&'static str>,
    pub fresh_context: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) enum ToChild {
    Init { tools: Vec<ToolDecl> },
    Eval { id: u64, code: String, #[serde(default)] late: bool },
    Drop { id: u64 },
    Stop { id: u64, message: String },
    Reply { id: u64, call_id: u64, reply: WireReply },
}
#[derive(Serialize, Deserialize)]
pub(super) enum FromChild {
    Host { id: u64, call_id: u64, call: HostCall },
    Output { id: u64, stream: String, text: String },
    Run { id: u64 },
    Stopped { id: u64, message: String },
    Idle { id: u64 },
    EngineUnavailable,
    Outcome(EvalOutcome),
    Kept { id: u64 },
    Late { id: u64, event: LateEvent },
}

enum Message {
    Start { id: u64, code: String, timeout: Duration, host: Arc<dyn HostHandler>, cancel: CancellationToken, keep_calls: bool, late: bool, done: oneshot::Sender<EvalOutcome> },
    Reply { id: u64, call_id: u64, reply: HostReply },
    Cancel { id: u64 },
    Warm(Option<Child>),
    Reset,
    EndLate { id: u64 },
}
struct Pending {
    host: Arc<dyn HostHandler>, done: oneshot::Sender<EvalOutcome>, cancel_watch: tokio::task::JoinHandle<()>,
    started: Instant, elapsed: Duration, since: Option<Instant>, timeout: Duration, fresh: bool,
    calls: HashMap<u64, tokio::task::JoinHandle<()>>,
    keep_calls: bool,
    kept: bool,
    stdout: String, stderr: String,
    log_chars: usize, log_truncated: bool,
}
struct Late { host: Arc<dyn HostHandler>, calls: HashMap<u64, tokio::task::JoinHandle<()>> }
struct Process { child: Child, input: mpsc::UnboundedSender<Vec<u8>>, generation: u64 }

pub struct Realm { tx: mpsc::UnboundedSender<Message>, next: AtomicU64, fresh: Arc<std::sync::atomic::AtomicBool> }
impl Realm {
    pub fn spawn(tools: Vec<ToolDecl>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let fresh = Arc::new(std::sync::atomic::AtomicBool::new(true));
        tokio::spawn(worker(tools, tx.downgrade(), rx, fresh.clone()));
        Self { tx, next: AtomicU64::new(1), fresh }
    }
    pub fn is_fresh(&self) -> bool { self.fresh.load(Ordering::Relaxed) }
    pub fn start_eval(&self, code: &str, timeout_ms: u64, host: Arc<dyn HostHandler>, cancel: CancellationToken, keep_calls: bool, late: bool) -> (u64, impl Future<Output = EvalOutcome> + Send + 'static) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (done, rx) = oneshot::channel();
        let timeout = Duration::from_millis(if timeout_ms == 0 { 30_000 } else { timeout_ms.min(600_000) });
        let _ = self.tx.send(Message::Start { id, code: code.to_owned(), timeout, host, cancel, keep_calls, late, done });
        (id, async move { rx.await.unwrap_or_else(|_| failed(id, "REPL: the realm process stopped unexpectedly", false, None, Duration::ZERO)) })
    }
    pub async fn eval(&self, code: &str, timeout_ms: u64, host: Arc<dyn HostHandler>, cancel: CancellationToken) -> EvalOutcome {
        self.start_eval(code, timeout_ms, host, cancel, false, false).1.await
    }
    pub fn reset(&self) { let _ = self.tx.send(Message::Reset); }
    pub fn warm(&self, probe: Option<Child>) { let _ = self.tx.send(Message::Warm(probe)); }
}
fn failed(id: u64, error: &str, fresh: bool, stopped_by: Option<&'static str>, elapsed: Duration) -> EvalOutcome {
    EvalOutcome { eval_id: id, ms: elapsed.as_millis().min(u64::MAX as u128) as u64, stdout: String::new(), stderr: String::new(), result: None, error: Some(error.to_owned()), unexplained: false, stopped_by, fresh_context: fresh }
}
fn send(input: &mpsc::UnboundedSender<Vec<u8>>, msg: &ToChild) -> std::io::Result<()> {
    let mut data = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    data.push(b'\n');
    input.send(data).map_err(std::io::Error::other)
}
pub(super) fn spawn_child(probe: bool) -> std::io::Result<Child> {
    if crate::execution_policy::hardened() {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Dario requires a sandboxed Code Mode realm."));
    }
    let mut command = crate::platform::command_async(std::env::current_exe()?);
    command.env_clear().stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).kill_on_drop(true);
    #[cfg(not(test))]
    command.arg("__code-mode-realm");
    #[cfg(test)]
    command.args(["--exact", "code_mode::realm::tests::child_entry", "--ignored", "--nocapture", "--quiet"]).env("__REALM_CHILD_TEST", "1");
    if probe { command.env("__REALM_PROBE", "1"); }
    command.spawn()
}

fn launch(tools: &[ToolDecl], generation: u64, events: mpsc::Sender<(u64, Option<FromChild>)>, probe: Option<Child>) -> std::io::Result<Process> {
    let mut child = match probe {
        Some(child) => child,
        None => spawn_child(false)?,
    };
    let mut stdin = child.stdin.take().ok_or_else(|| std::io::Error::other("missing realm stdin"))?;
    let output = child.stdout.take().ok_or_else(|| std::io::Error::other("missing realm stdout"))?;
    let (input, mut writes) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer_events = events.clone();
    tokio::spawn(async move {
        while let Some(data) = writes.recv().await {
            if stdin.write_all(&data).await.is_err() { let _ = writer_events.send((generation, None)).await; break; }
        }
    });
    send(&input, &ToChild::Init { tools: tools.to_vec() })?;
    tokio::spawn(async move {
        let mut lines = BufReader::new(output).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Some((_, payload)) = line.split_once("!realm!") else { continue };
            match serde_json::from_str(payload) { Ok(event) => { if events.send((generation, Some(event))).await.is_err() { return; } }, Err(_) => break }
        }
        let _ = events.send((generation, None)).await;
    });
    Ok(Process { child, input, generation })
}
async fn stop(process: &mut Option<Process>, pending: &mut HashMap<u64, Pending>, reason: &str, stopped: Option<&'static str>, timed_out: bool) {
    for (id, p) in pending.drain() {
        p.cancel_watch.abort();
        if !(timed_out && p.keep_calls) {
            for task in p.calls.into_values() { task.abort(); }
        }
        let mut outcome = failed(id, reason, p.fresh, stopped, p.started.elapsed());
        outcome.stdout = p.stdout; outcome.stderr = p.stderr;
        let _ = p.done.send(outcome);
    }
    if let Some(mut p) = process.take() { let _ = p.child.kill().await; let _ = p.child.wait().await; }
}
async fn worker(tools: Vec<ToolDecl>, tx: mpsc::WeakUnboundedSender<Message>, mut rx: mpsc::UnboundedReceiver<Message>, published: Arc<std::sync::atomic::AtomicBool>) {
    let (events_tx, mut events) = mpsc::channel(2);
    let mut process: Option<Process> = None;
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let mut late: HashMap<u64, Late> = HashMap::new();
    let mut generation = 0u64;
    let mut running: Option<(u64, Instant)> = None;
    let mut fresh = true;
    let mut ticker = tokio::time::interval(Duration::from_millis(10));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        published.store(fresh, Ordering::Relaxed);
        // A stopped child takes the code scripts left running with it.
        if process.is_none() {
            for (_, left) in late.drain() {
                for task in left.calls.into_values() { task.abort(); }
                left.host.late_event(LateEvent::Stopped);
            }
        }
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(Message::Start { id, code, timeout, host, cancel, keep_calls, late: late_lane, done }) => {
                    if cancel.is_cancelled() { let _ = done.send(failed(id, "REPL: script stopped by user", fresh, Some("user"), Duration::ZERO)); continue; }
                    if process.is_none() {
                        generation = generation.wrapping_add(1);
                        match launch(&tools, generation, events_tx.clone(), None) {
                            Ok(p) => { process = Some(p); running = None; fresh = true; }
                            Err(e) => { let _ = done.send(failed(id, &format!("REPL: could not start realm: {e}"), true, None, Duration::ZERO)); continue; }
                        }
                    }
                    let watch_tx = tx.clone();
                    let cancel_watch = tokio::spawn(async move { cancel.cancelled().await; if let Some(tx) = watch_tx.upgrade() { let _ = tx.send(Message::Cancel { id }); } });
                    pending.insert(id, Pending { host, done, cancel_watch, started: Instant::now(), elapsed: Duration::ZERO, since: None, timeout, fresh, calls: HashMap::new(), keep_calls, kept: false, stdout: String::new(), stderr: String::new(), log_chars: 0, log_truncated: false });
                    fresh = false;
                    if send(&process.as_ref().expect("started").input, &ToChild::Eval { id, code, late: late_lane }).is_err() {
                        stop(&mut process, &mut pending, "REPL: the realm process stopped unexpectedly", None, false).await; running = None; fresh = true;
                    }
                }
                Some(Message::Warm(probe)) => if process.is_none() {
                    generation = generation.wrapping_add(1);
                    if let Ok(p) = launch(&tools, generation, events_tx.clone(), probe) { process = Some(p); running = None; fresh = true; }
                }
                Some(Message::Reply { id, call_id, reply }) => {
                    if let Some(p) = pending.get_mut(&id) {
                        p.calls.remove(&call_id);
                        let stopped = reply.as_ref().err().and_then(|message| {
                            let value: Value = serde_json::from_str(message).ok()?;
                            (value.get("code")?.as_str()? == "USER_STOP").then_some(value.get("message")?.as_str()?.to_owned())
                        });
                        if let Some(message) = stopped {
                            for task in p.calls.drain().map(|(_, task)| task) { task.abort(); }
                            p.since = None;
                            if let Some(process) = process.as_ref() { let _ = send(&process.input, &ToChild::Stop { id, message }); }
                        } else {
                            if p.calls.is_empty() { p.since = Some(Instant::now()); }
                            if let Some(process) = process.as_ref() { let _ = send(&process.input, &ToChild::Reply { id, call_id, reply: wire(reply) }); }
                        }
                    } else if let Some(left) = late.get_mut(&id) {
                        left.calls.remove(&call_id);
                        if let Some(process) = process.as_ref() { let _ = send(&process.input, &ToChild::Reply { id, call_id, reply: wire(reply) }); }
                    }
                }
                Some(Message::EndLate { id }) => if let Some(left) = late.remove(&id) {
                    for task in left.calls.into_values() { task.abort(); }
                    if let Some(process) = process.as_ref() { let _ = send(&process.input, &ToChild::Drop { id }); }
                },
                Some(Message::Cancel { id }) => if pending.contains_key(&id) { stop(&mut process, &mut pending, "REPL: script stopped by user", Some("user"), false).await; running = None; fresh = true; },
                Some(Message::Reset) => { stop(&mut process, &mut pending, "REPL: context reset", Some("user"), false).await; running = None; fresh = true; }
                None => { stop(&mut process, &mut pending, "REPL: context closed", Some("user"), false).await; break; }
            },
            event = events.recv() => match event {
                Some((generation, event)) if process.as_ref().is_some_and(|p| p.generation == generation) => match event {
                    Some(FromChild::Run { id }) => {
                        if let Some(p) = pending.get_mut(&id) { if p.since.is_none() { p.since = Some(Instant::now()); } }
                        running = Some((id, Instant::now()));
                    },
                    Some(FromChild::Idle { id }) => {
                        if running.is_some_and(|(active, _)| active == id) { running = None; }
                        if let Some(p) = pending.get_mut(&id) {
                            if !p.calls.is_empty() { if let Some(since) = p.since.take() { p.elapsed += since.elapsed(); } }
                        }
                    },
                    Some(FromChild::Host { id, call_id, call }) => {
                        let (host, calls) = match (pending.get_mut(&id), late.get_mut(&id)) {
                            (Some(p), _) => (&p.host, &mut p.calls),
                            (None, Some(left)) => (&left.host, &mut left.calls),
                            (None, None) => continue,
                        };
                        let tx = tx.clone();
                        host.took_call();
                        let mut taken = Taken { host: host.clone(), open: true };
                        let task = tokio::spawn(async move {
                            taken.open = false;
                            let reply = host_reply(taken.host.as_ref(), call).await;
                            if let Some(tx) = tx.upgrade() { let _ = tx.send(Message::Reply { id, call_id, reply }); }
                        });
                        if let Some(old) = calls.insert(call_id, task) { old.abort(); }
                    },
                    Some(FromChild::Output { id, stream: _, text }) if !pending.contains_key(&id) => {
                        if let Some(left) = late.get(&id) { left.host.late_output(text); }
                    },
                    Some(FromChild::Output { id, stream, text }) => {
                        let mut hard_stop = false;
                        if let Some(p) = pending.get_mut(&id) {
                            if !p.log_truncated {
                                const LIMIT: usize = 52_428_800;
                                let mut end = text.len();
                                let mut count = p.log_chars;
                                for (index, ch) in text.char_indices() {
                                    if count + ch.len_utf16() > LIMIT { end = index; break; }
                                    count += ch.len_utf16();
                                }
                                // Accepted hardening: never retain over 64 MiB in the parent.
                                hard_stop = p.stdout.len() + p.stderr.len() + end > 64 * 1024 * 1024;
                                if !hard_stop {
                                    let out = if stream == "stderr" { &mut p.stderr } else { &mut p.stdout };
                                    out.push_str(&text[..end]);
                                    p.log_chars = count;
                                    if end < text.len() || count >= LIMIT {
                                        if !out.ends_with('\n') { out.push('\n'); }
                                        out.push_str("[console output truncated at 50MB]");
                                        p.log_truncated = true;
                                    }
                                }
                            }
                        }
                        if hard_stop {
                            stop(&mut process, &mut pending, "REPL: output exceeded the 64 MiB safety limit", None, false).await;
                            running = None; fresh = true;
                        }
                    },
                    Some(FromChild::Stopped { id, message }) => if let Some(p) = pending.remove(&id) {
                        p.cancel_watch.abort();
                        for task in p.calls.into_values() { task.abort(); }
                        let mut outcome = failed(id, &message, p.fresh, Some("user"), p.started.elapsed());
                        outcome.stdout = p.stdout; outcome.stderr = p.stderr;
                        let _ = p.done.send(outcome);
                    },
                    Some(FromChild::Kept { id }) => if let Some(p) = pending.get_mut(&id) { p.kept = true; },
                    Some(FromChild::Late { id, event }) => if let Some(left) = late.get(&id) { left.host.late_event(event); },
                    Some(FromChild::Outcome(mut outcome)) => if let Some(p) = pending.remove(&outcome.eval_id) {
                        p.cancel_watch.abort();
                        if p.kept {
                            p.host.late_started(LateHandle { tx: tx.clone(), id: outcome.eval_id });
                            late.insert(outcome.eval_id, Late { host: p.host.clone(), calls: p.calls });
                        } else if !p.keep_calls {
                            for task in p.calls.into_values() { task.abort(); }
                        }
                        outcome.ms = p.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                        outcome.stdout = p.stdout; outcome.stderr = p.stderr;
                        outcome.fresh_context = p.fresh; let _ = p.done.send(outcome);
                    },
                    Some(FromChild::EngineUnavailable) => {
                        stop(&mut process, &mut pending, "REPL: engine unavailable", None, false).await; running = None; fresh = true;
                    },
                    None => { stop(&mut process, &mut pending, "REPL: the realm process stopped unexpectedly", None, false).await; running = None; fresh = true; }
                },
                Some(_) => {},
                None => break,
            },
            // Only a script that is pending or running has a clock to watch.
            _ = ticker.tick(), if running.is_some() || !pending.is_empty() => {
                if running.is_some_and(|(_, start)| start.elapsed() >= Duration::from_secs(30)) {
                    stop(&mut process, &mut pending, "REPL: the script's synchronous run took 30000 ms, its wall clock, and was stopped. The step budget counts loops and calls, not the time one built-in call takes, such as a regular expression match over a long input; give such a call less to do.", None, false).await;
                    running = None; fresh = true;
                } else if running.is_none() && pending.values().any(|p| p.elapsed + p.since.map_or(Duration::ZERO, |t| t.elapsed()) >= p.timeout) {
                    // The script's own time is judged between its turns: a turn that is
                    // still running is held to the step budget and the wall clock.
                    stop(&mut process, &mut pending, "REPL: the script exceeded its time limit", None, true).await; running = None; fresh = true;
                }
            }
        }
    }
}

pub(super) const CHECK_PASSED: &str = "!realm-check!passed";

static CHECK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

pub(super) async fn checked(child: &mut Child) -> bool {
    let Some(output) = child.stdout.as_mut() else { return false };
    // The child sends only the readiness marker until it receives Init.
    let mut lines = BufReader::new(output).lines();
    let ready = async {
        while let Ok(Some(line)) = lines.next_line().await {
            if line == CHECK_PASSED { return true; }
        }
        false
    };
    if !tokio::time::timeout(Duration::from_secs(10), ready).await.unwrap_or(false) {
        return false;
    }
    *CHECK.get_or_init(|| true)
}

pub fn self_check() -> bool {
    if crate::execution_policy::hardened() {
        return false;
    }
    *CHECK.get_or_init(|| {
        let Ok(exe) = std::env::current_exe() else { return false };
        let Ok(mut child) = crate::platform::command(exe)
            .arg("__code-mode-realm-check")
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn() else { return false };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() { return false; }
                    let mut text = String::new();
                    if let Some(mut out) = child.stdout.take() {
                        let _ = std::io::Read::read_to_string(&mut out, &mut text);
                    }
                    return text.lines().any(|line| line == CHECK_PASSED);
                }
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                _ => { let _ = child.kill(); let _ = child.wait(); return false; }
            }
        }
    })
}

// The realm child runs inside its operating-system sandbox; see
// `realm_child::enter_sandbox`. Wine, this repository's Windows test runner,
// keeps neither a job object's limits nor a token's integrity level, so there
// the child's read-back fails closed, it reports the engine unavailable, and
// these engine tests have nothing to drive.
#[cfg(all(test, any(target_os = "macos", all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FakeHost { entered: AtomicBool }
    impl FakeHost { fn new() -> Arc<Self> { Arc::new(Self { entered: AtomicBool::new(false) }) } }
    impl HostHandler for FakeHost {
        fn call(&self, call: HostCall) -> Pin<Box<dyn Future<Output = HostReply> + Send + '_>> {
            Box::pin(async move {
                match call {
                    HostCall::Tool { name, input } if name == "Wait" => {
                        self.entered.store(true, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        Ok(input)
                    }
                    HostCall::Tool { name, .. } if name == "Refuse" =>
                        Err(r#"{"code":"USER_STOP","message":"The user doesn't want to proceed with this tool use."}"#.to_owned()),
                    HostCall::Tool { name, .. } if name == "Fail" || name.starts_with("mcp__") =>
                        Err(r#"{"code":"TOOL_ERROR","message":"host failed"}"#.to_owned()),
                    HostCall::Tool { input, .. } => Ok(input),
                    _ => Err(r#"{"code":"TOOL_ERROR","message":"unexpected call"}"#.to_owned()),
                }
            })
        }
    }
    #[tokio::test(start_paused = true)]
    async fn file_helpers_can_wait_past_twenty_seconds_but_not_past_five_minutes() {
        struct Slow;
        impl HostHandler for Slow {
            fn call(&self, call: HostCall) -> Pin<Box<dyn Future<Output = HostReply> + Send + '_>> {
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_secs(if matches!(call, HostCall::ReadFile { .. }) { 299 } else { 301 })).await;
                    Ok(Value::Bool(true))
                })
            }
        }
        assert_eq!(host_reply(&Slow, HostCall::ReadFile { path: "a".into() }).await, Ok(Value::Bool(true)));
        let edit = HostCall::EditOnce { path: "a".into(), old: "x".into(), next: "y".into(), all: false, notes_miss: false };
        assert!(host_reply(&Slow, edit).await.unwrap_err().contains("timed out"));
    }

    fn declarations() -> Vec<ToolDecl> {
        ["Echo", "Wait", "Fail", "Refuse", "mcp__example__fail"].into_iter().map(|name| ToolDecl {
            name: name.to_owned(), description: String::new(), input_schema: serde_json::json!({"type":"object"}),
        }).collect()
    }
    async fn evaluate(realm: &Realm, host: &Arc<FakeHost>, code: &str, timeout_ms: u64) -> EvalOutcome {
        realm.eval(code, timeout_ms, host.clone(), CancellationToken::new()).await
    }
    fn test_precheck(code: &str, meta: &crate::code_mode::precheck::TransformMeta, facts: &crate::code_mode::precheck::RuntimeFacts) -> Verdict {
        if code.starts_with("/* test-refuse */") { Verdict::Refuse("refused by test".to_owned()) }
        else if code.starts_with("/* test-adjust */") { Verdict::Adjust { source: "(async()=>23)()".to_owned() } }
        else { crate::code_mode::precheck::check(code, meta, facts) }
    }

    #[test]
    #[ignore]
    fn child_entry() {
        if std::env::var_os("__REALM_CHILD_TEST").is_some() {
            std::process::exit(crate::code_mode::realm_child::child_main(test_precheck));
        }
    }

    #[tokio::test]
    async fn precheck_verdict_controls_execution() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        assert_eq!(evaluate(&realm, &host, "1 + 1", 2_000).await.result.as_deref(), Some("2"));
        let refused = evaluate(&realm, &host, "/* test-refuse */ globalThis.precheckSideEffect = 1", 2_000).await;
        assert_eq!(refused.error.as_deref(), Some("refused by test"));
        assert_eq!(evaluate(&realm, &host, "typeof precheckSideEffect", 2_000).await.result.as_deref(), Some("undefined"));
        let adjusted = evaluate(&realm, &host, "/* test-adjust */ 2", 2_000).await;
        assert_eq!(adjusted.result.as_deref(), Some("23"));
    }

    #[tokio::test]
    async fn persistent_bindings_and_await() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        let first = evaluate(&realm, &host, "const value = await Promise.resolve(7); value", 2_000).await;
        assert_eq!(first.result.as_deref(), Some("7")); assert!(first.fresh_context);
        let second = evaluate(&realm, &host, "{ let value = 9; } value", 2_000).await;
        assert_eq!(second.result.as_deref(), Some("7")); assert!(!second.fresh_context);
    }

    #[tokio::test]
    async fn promises_console_and_owned_timers() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        let output = evaluate(&realm, &host, "console.log('saved'); log('shown'); ({answer: Promise.resolve(42), outer: {nested: Promise.resolve(43)}, values: [Promise.resolve(17)]})", 2_000).await;
        assert!(output.stdout.contains("shown")); assert!(!output.stdout.contains("saved"));
        let result = output.result.unwrap_or_default();
        assert!(result.contains("answer: 42"), "{result}");
        assert!(!result.contains("43") && result.contains("not awaited"), "{result}");
        assert!(evaluate(&realm, &host, "console.tail(1)", 2_000).await.result.unwrap_or_default().contains("saved"));
        assert!(evaluate(&realm, &host, "setTimeout(() => globalThis.timerLeak = true, 20); 1", 2_000).await.error.is_none());
        assert_eq!(evaluate(&realm, &host, "await sleep(40); typeof timerLeak", 2_000).await.result.as_deref(), Some("undefined"));
    }

    #[tokio::test]
    async fn dynamic_code_and_process_access_are_denied() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        for code in ["eval('1')", "Function('return 1')()", "require('fs')", "process.cwd()", "await import('file:///etc/passwd')", "setTimeout('1', 0)"] {
            assert!(evaluate(&realm, &host, code, 2_000).await.error.is_some(), "{code}");
        }
    }

    #[tokio::test]
    async fn renders_javascript_values() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        assert_eq!(evaluate(&realm, &host, "'hello'", 2_000).await.result.as_deref(), Some("hello"));
        assert!(evaluate(&realm, &host, "undefined", 2_000).await.result.is_none());
        assert_eq!(evaluate(&realm, &host, "123n", 2_000).await.result.as_deref(), Some("123n"));
        assert!(evaluate(&realm, &host, "new Map([['x', 1]])", 2_000).await.result.unwrap_or_default().contains("Map(1)"));
        assert!(evaluate(&realm, &host, "new Set([1, 2])", 2_000).await.result.unwrap_or_default().contains("Set(2)"));
        assert!(evaluate(&realm, &host, "const circle = {}; circle.self = circle; circle", 2_000).await.result.unwrap_or_default().contains("Circular"));
        assert!(evaluate(&realm, &host, "throw new Error('failure')", 2_000).await.error.unwrap_or_default().contains("failure"));
    }

    #[tokio::test]
    async fn host_errors_and_poisoned_prototypes() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        let value = evaluate(&realm, &host, "Object.prototype.polluted = 99; await Echo({value: 3})", 2_000).await;
        assert!(value.result.unwrap_or_default().contains('3'));
        let built_in = evaluate(&realm, &host, "await Fail({})", 2_000).await;
        assert!(built_in.result.unwrap_or_default().contains("host failed"));
        assert!(evaluate(&realm, &host, "await mcp__example__fail({})", 2_000).await.error.is_some());
    }

    #[tokio::test]
    async fn limits_cancellation_and_reset() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        assert!(evaluate(&realm, &host, "const keep = 7", 2_000).await.error.is_none());
        assert!(evaluate(&realm, &host, "function deep(){return deep()} deep()", 2_000).await.error.is_some());
        assert_eq!(evaluate(&realm, &host, "keep", 2_000).await.result.as_deref(), Some("7"));
        let looping = evaluate(&realm, &host, "log('before timeout'); await sleep(5000)", 50).await;
        assert!(looping.error.is_some());
        assert!(looping.stdout.contains("before timeout"));
        let fresh = evaluate(&realm, &host, "typeof value", 2_000).await;
        assert!(fresh.fresh_context);
        assert!(!evaluate(&realm, &host, "1", 2_000).await.fresh_context);
        assert!(evaluate(&realm, &host, "const beforeReset = 1", 2_000).await.error.is_none());
        realm.reset();
        let after = evaluate(&realm, &host, "typeof beforeReset", 2_000).await;
        assert!(after.fresh_context); assert_eq!(after.result.as_deref(), Some("undefined"));
    }

    #[tokio::test]
    async fn host_wait_is_excluded_and_can_be_cancelled() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        let result = evaluate(&realm, &host, "await Wait({answer: 42})", 250).await;
        assert!(result.error.is_none()); assert!(result.result.unwrap_or_default().contains("42"));
        host.entered.store(false, Ordering::SeqCst);
        let cancel = CancellationToken::new();
        let (_, outcome) = realm.start_eval("await Wait({})", 2_000, host.clone(), cancel.clone(), false, false);
        for _ in 0..200 {
            if host.entered.load(Ordering::SeqCst) { break; }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(host.entered.load(Ordering::SeqCst));
        cancel.cancel();
        assert_eq!(outcome.await.stopped_by, Some("user"));
        assert!(evaluate(&realm, &host, "1", 2_000).await.fresh_context);
    }

    #[tokio::test]
    async fn refusal_stops_script_and_other_evals_can_progress() {
        let realm = Realm::spawn(declarations()); let host = FakeHost::new();
        let (_, first) = realm.start_eval("await Wait({answer: 42})", 2_000, host.clone(), CancellationToken::new(), false, false);
        for _ in 0..200 {
            if host.entered.load(Ordering::SeqCst) { break; }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(host.entered.load(Ordering::SeqCst));
        assert_eq!(evaluate(&realm, &host, "1 + 1", 2_000).await.result.as_deref(), Some("2"));
        assert!(first.await.error.is_none());
        let refused = evaluate(&realm, &host, "try { await Refuse({}); } catch (_) {} globalThis.afterRefusal = true", 2_000).await;
        assert_eq!(refused.stopped_by, Some("user"));
        assert_eq!(evaluate(&realm, &host, "typeof afterRefusal", 2_000).await.result.as_deref(), Some("undefined"));
    }
}
