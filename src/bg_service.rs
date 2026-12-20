use crate::bg_host::{self, CONTROL, DATA};
use crate::daemon_client::{self, Modes};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
#[cfg(unix)]
use std::fs::File;
use std::io::{Read, Write};
use crate::platform::{DirBuilderExt, MetadataExt, OpenOptionsExt, UnixListener, UnixStream};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod exec;

const IDLE_GRACE: Duration = Duration::from_secs(5);
const STARTUP_IDLE_GRACE: Duration = Duration::from_secs(50);
const MAX_REQUEST: usize = 1 << 20;
const TAIL_CHUNKS: usize = 2000;
const TAIL_BYTES: usize = 512 * 1024;
const DEFAULT_SIZE: (u16, u16) = (100, 30);
const FOCUS_IN: &[u8] = b"\x1b[I";
const FOCUS_OUT: &[u8] = b"\x1b[O";
const SPARE_SIZE: (u16, u16) = (200, 50);
const NOT_FOUND: &str = "job not found \u{2014} it may have already exited";
const STATE_KEYS: &[&str] = &["state", "tempo", "needs", "detail"];
const RV_BACKOFF_MS: [u64; 5] = [100, 250, 500, 1000, 2000];
const RV_ATTEMPTS: usize = 30;
const CLAIM_RETRY_MS: [u64; 10] = [50, 100, 150, 200, 250, 300, 400, 500, 500, 500];
const SPARE_MIN_LIFE: Duration = Duration::from_secs(2);
const RECENT_INPUT: Duration = Duration::from_secs(3600);
const RECENT_ADOPT: Duration = Duration::from_secs(120);
const PREWARM_DELAY: Duration = Duration::from_secs(15);
const UPGRADE_GRACE: Duration = Duration::from_secs(5);
const STALE_SWEEP: Duration = Duration::from_secs(60);
const LOG_ROTATE_BYTES: u64 = 10 * 1024 * 1024;
const REAP_WAIT: Duration = Duration::from_secs(3);
const RETIRE_IDLE: Duration = Duration::from_secs(3600);
const RETIRE_IDLE_LOW_MEMORY: Duration = Duration::from_secs(60);
const RETIRE_LONG: Duration = Duration::from_secs(8 * 3600);
/// How long a finished session stays ready while an agents view holds a
/// lease (2.1.341+); a warm spare and a session waiting at its prompt keep
/// `RETIRE_IDLE`.
const RETIRE_FINISHED_VIEW_OPEN: Duration = Duration::from_secs(4 * 3600);
const EMPTY_IDLE_GRACE_MS: i64 = 300_000;
static SIGNALLED: AtomicBool = AtomicBool::new(false);

struct Service {
    key: String,
    uid: u32,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    evicting: Mutex<HashSet<String>>,
    leases: Mutex<HashMap<u64, Value>>,
    next_lease: AtomicU64,
    stopping: AtomicBool,
    leave_hosts: AtomicBool,
    cause: Mutex<Option<&'static str>>,
    origin: String,
    spare: Mutex<SpareSlot<Spare>>,
    spares_wanted: AtomicBool,
    dispatches: Mutex<HashMap<String, (Instant, Dispatched)>>,
    last_check_ms: AtomicU64,
    last_sweep_ms: AtomicU64,
}

#[derive(Clone)]
enum Dispatched {
    Pending,
    Started(Value),
    Refused(Value),
}

struct Spare {
    identity: String,
    host_pid: u32,
    pty_socket: PathBuf,
    claim_socket: PathBuf,
    pty_auth: String,
    claim_auth: String,
    started_at: u64,
    cli_version: String,
    account: String,
}

struct SpareSlot<S> {
    spare: Option<S>,
    starting: bool,
}

impl<S> Default for SpareSlot<S> {
    fn default() -> Self {
        Self { spare: None, starting: false }
    }
}

enum Refill<S> {
    Idle,
    End(S),
    Start,
}

fn refill_spare<S>(
    slot: &Mutex<SpareSlot<S>>,
    enabled: bool,
    low_memory: bool,
    can_start: impl FnOnce() -> bool,
) -> Refill<S> {
    let Ok(mut slot) = slot.lock() else { return Refill::Idle };
    if !enabled || low_memory {
        return slot.spare.take().map_or(Refill::Idle, Refill::End);
    }
    if slot.spare.is_some() || slot.starting || !can_start() {
        return Refill::Idle;
    }
    slot.starting = true;
    Refill::Start
}

fn settle_spare_start<S>(slot: &Mutex<SpareSlot<S>>, minted: Option<S>, keep: bool) -> Option<S> {
    let Ok(mut slot) = slot.lock() else { return minted };
    slot.starting = false;
    match minted {
        Some(spare) if keep => {
            slot.spare = Some(spare);
            None
        }
        other => other,
    }
}

struct Session {
    short: String,
    session_id: String,
    cwd: String,
    nonce: String,
    source: String,
    started_at: u64,
    socket: PathBuf,
    host_auth: String,
    rv_socket: PathBuf,
    rv_auth: String,
    cli_version: String,
    via: String,
    dispatch: Map<String, Value>,
    adopted_at: Option<Instant>,
    login_session: Option<u32>,
    adopted_sign_in: Option<AdoptedSignIn>,
    attempt: AtomicU32,
    host_pid: AtomicU32,
    host: Mutex<Option<UnixStream>>,
    rv: Mutex<Option<UnixStream>>,
    rv_rejected: AtomicBool,
    last_input: Mutex<Option<Instant>>,
    host_woke_ms: AtomicU64,
    killed: AtomicBool,
    retiring: Mutex<Option<bool>>,
    upgrading: AtomicBool,
    stall_restart: AtomicBool,
    ready: AtomicBool,
    forced_end: Mutex<Option<String>>,
    ended: AtomicBool,
    inner: Mutex<Inner>,
    pending: Mutex<Option<Pending>>,
    host_identity: Mutex<String>,
    exec: Option<Arc<exec::Tracker>>,
}

#[derive(Clone)]
enum Pending {
    Spawning,
    Claiming(PathBuf),
}

impl Pending {
    fn record(&self) -> Value {
        match self {
            Pending::Spawning => json!({"phase": "spawning"}),
            Pending::Claiming(socket) => json!({"phase": "claiming", "claimSock": socket}),
        }
    }
}

#[derive(Default)]
struct Inner {
    tail: VecDeque<String>,
    tail_bytes: usize,
    partial: Vec<u8>,
    modes: Modes,
    viewers: Vec<Viewer>,
    subscribers: Vec<Outlet>,
    size: (u16, u16),
    patch: Map<String, Value>,
}

struct Viewer {
    attach_id: String,
    outlet: Outlet,
    caps: Value,
    held: Option<Held>,
    ticking: bool,
    seen_output: bool,
}

#[derive(Default)]
struct Held {
    chunks: Vec<Vec<u8>>,
    bytes: usize,
    tail: Vec<u8>,
}

/// The unwritten bytes past which a recipient is cut off when more output
/// comes: the reference daemon's `Me=1048576` (2.1.337 @344110240), checked by
/// `Ne` (@344113808) before each subscriber line and before a viewer's live
/// output or repaint (@344129613); held frames and notices are written unchecked.
const BACKLOG_LIMIT: usize = 1_048_576;

/// What a session sends one subscriber or viewer, written in order by a
/// thread of the recipient's own, so its unwritten bytes can be counted as
/// the reference counts a socket's `writableLength`.
struct Outlet {
    stream: UnixStream,
    shared: Arc<OutletShared>,
}

struct OutletShared {
    queue: Mutex<OutletQueue>,
    ready: std::sync::Condvar,
}

#[derive(Default)]
struct OutletQueue {
    /// Waiting chunks; the front one stays until it is written.
    chunks: VecDeque<Vec<u8>>,
    /// Bytes in `chunks`.
    bytes: usize,
    end: OutletEnd,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum OutletEnd {
    #[default]
    Open,
    /// Write what is queued, then stop, shutting the stream down if asked.
    Drain { shutdown: bool },
    /// Stop now: cut off, or its stream failed.
    Closed,
}

impl Outlet {
    fn new(stream: UnixStream) -> Option<Outlet> {
        let shared = Arc::new(OutletShared { queue: Mutex::new(OutletQueue::default()), ready: std::sync::Condvar::new() });
        let writer = stream.try_clone().ok()?;
        let pumped = shared.clone();
        std::thread::Builder::new().name("bg-outlet".into()).spawn(move || pump(&writer, &pumped)).ok()?;
        Some(Outlet { stream, shared })
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, OutletQueue> {
        self.shared.queue.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Queues `bytes`; false once the outlet is closed or ending. With
    /// `checked`, a backlog already past `BACKLOG_LIMIT` cuts the recipient
    /// off instead, as the reference's `destroy()` does.
    fn send(&self, bytes: &[u8], checked: bool) -> bool {
        let mut queue = self.queue();
        if queue.end != OutletEnd::Open {
            return false;
        }
        if checked && queue.bytes > BACKLOG_LIMIT {
            queue.end = OutletEnd::Closed;
            drop(queue);
            self.shared.ready.notify_all();
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
            return false;
        }
        queue.bytes += bytes.len();
        queue.chunks.push_back(bytes.to_vec());
        drop(queue);
        self.shared.ready.notify_all();
        true
    }

    /// Writes what is queued, then shuts the stream down.
    fn finish(&self) {
        let mut queue = self.queue();
        if queue.end == OutletEnd::Open {
            queue.end = OutletEnd::Drain { shutdown: true };
        }
        drop(queue);
        self.shared.ready.notify_all();
    }
}

impl Drop for Outlet {
    /// A recipient let go still gets what was queued for it, as it did when
    /// the bytes were written before it was let go; its socket is left open.
    fn drop(&mut self) {
        let mut queue = self.queue();
        if queue.end == OutletEnd::Open {
            queue.end = OutletEnd::Drain { shutdown: false };
        }
        drop(queue);
        self.shared.ready.notify_all();
    }
}

fn pump(stream: &UnixStream, shared: &OutletShared) {
    let lock = || shared.queue.lock().unwrap_or_else(|error| error.into_inner());
    loop {
        let chunk = {
            let mut queue = lock();
            loop {
                if queue.end == OutletEnd::Closed {
                    return;
                }
                if let Some(chunk) = queue.chunks.pop_front() {
                    break chunk;
                }
                if let OutletEnd::Drain { shutdown } = queue.end {
                    if shutdown {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                    }
                    return;
                }
                queue = shared.ready.wait(queue).unwrap_or_else(|error| error.into_inner());
            }
        };
        let mut writer = stream;
        let written = writer.write_all(&chunk).is_ok();
        let mut queue = lock();
        // Counted until written, like the bytes a socket still holds.
        queue.bytes -= chunk.len();
        if !written {
            queue.end = OutletEnd::Closed;
            queue.chunks.clear();
            queue.bytes = 0;
            drop(queue);
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return;
        }
    }
}

const CLEAR_SCREEN: &[u8] = b"\x1b[2J";
const HOME_CLEAR_LINE: &[u8] = b"\x1b[H\x1b[2K";
const HELD_LIMIT: usize = 65_536;
const HINT: &str = "\x1b_cc-daemon-hint\x1b\\";

fn repaints(data: &[u8]) -> bool {
    data.windows(CLEAR_SCREEN.len()).any(|window| window == CLEAR_SCREEN)
        || data.windows(HOME_CLEAR_LINE.len()).any(|window| window == HOME_CLEAR_LINE)
}

fn status_screen(text: &str) -> String {
    format!("{HINT}\x1b[2J\x1b[H\n  \x1b[2m{text}\x1b[0m\n{HINT}")
}

fn detach_with(message: &str) -> String {
    format!("\x1b_cc-detach-msg;{message}\x1b\\\x1b_cc-daemon-detach\x1b\\")
}

impl Viewer {
    fn write(&self, bytes: &[u8]) -> bool {
        self.outlet.send(bytes, false)
    }

    fn release(&mut self) -> bool {
        let Some(held) = self.held.take() else { return true };
        held.chunks.iter().all(|chunk| self.write(chunk))
    }

    fn deliver(&mut self, bytes: &[u8], modes: &str) -> bool {
        self.seen_output = true;
        let Some(held) = self.held.as_mut() else {
            self.ticking = false;
            return self.outlet.send(bytes, true);
        };
        let mut joined = std::mem::take(&mut held.tail);
        joined.extend_from_slice(bytes);
        if repaints(&joined) {
            self.ticking = false;
            self.held = None;
            let mut out = modes.as_bytes().to_vec();
            out.extend_from_slice(if repaints(bytes) { bytes } else { &joined });
            return self.outlet.send(&out, true);
        }
        held.chunks.push(bytes.to_vec());
        held.bytes += bytes.len();
        held.tail = joined[joined.len().saturating_sub(6)..].to_vec();
        if held.bytes > HELD_LIMIT {
            return self.release();
        }
        true
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as u64)
}

fn daemon_dir() -> PathBuf {
    crate::config::config_dir().join("daemon")
}

fn namespace_dir(name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let _ = name;
        None
    }
    #[cfg(not(windows))]
    {
        daemon_client::control_socket().parent().map(|dir| dir.join(name))
    }
}

fn trusted_host_socket(socket: &Path) -> bool {
    #[cfg(windows)]
    {
        let prefix = daemon_client::daemon_pipe("pty-").ok();
        let short = prefix.as_deref().and_then(|prefix| socket.to_str()?.strip_prefix(prefix));
        short.is_some_and(|short| short.len() == 8 && is_hex(short))
    }
    #[cfg(not(windows))]
    {
        let parent = socket.parent();
        let name = socket.file_name().and_then(|name| name.to_str()).unwrap_or_default();
        (parent.is_some() && parent == namespace_dir("pty").as_deref() && name.ends_with(".sock"))
            || (parent.is_some() && parent == namespace_dir("spare").as_deref() && name.ends_with(".pty.sock"))
    }
}

fn pty_socket(short: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        daemon_client::daemon_pipe(&format!("pty-{short}")).ok().map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        namespace_dir("pty").map(|dir| dir.join(format!("{short}.sock")))
    }
}

fn rv_socket(short: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        daemon_client::daemon_pipe(&format!("rv-{short}")).ok().map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        namespace_dir("rv").map(|dir| dir.join(format!("{short}.sock")))
    }
}

fn socket_present(socket: &Path) -> bool {
    #[cfg(windows)]
    {
        crate::platform::local_socket::pipe_exists(socket)
    }
    #[cfg(not(windows))]
    {
        socket.exists()
    }
}

fn log_path() -> PathBuf {
    crate::config::config_dir().join("daemon.log")
}

fn log_text(text: &str) -> String {
    let text = text.trim_end();
    if text.contains('\n') {
        return serde_json::to_string(text).unwrap_or_default();
    }
    text.chars()
        .map(|ch| {
            let format = matches!(ch, '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
                | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e000}'..='\u{f8ff}');
            if ch.is_control() || format || ch == '\u{2028}' || ch == '\u{2029}' {
                format!("\\u{:04x}", ch as u32)
            } else {
                ch.to_string()
            }
        })
        .collect()
}

fn write_log(tag: &str, text: &str) {
    static WRITING: Mutex<()> = Mutex::new(());
    let _guard = WRITING.lock();
    let line = format!("[{}] [{tag}] {}\n", crate::transcript::now_iso(), log_text(text));
    if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        let _ = std::io::stdout().write_all(line.as_bytes());
    }
    let path = log_path();
    if std::fs::metadata(&path).is_ok_and(|meta| meta.len() > LOG_ROTATE_BYTES) {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(crate::platform::O_NOFOLLOW)
        .open(path)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

fn supervisor(text: &str) {
    write_log("supervisor", text);
}

fn log(text: &str) {
    write_log("bg", text);
}

fn debug(text: &str) {
    crate::skills::debug_log_line(text);
}

pub fn run(origin: &str, spawned_by: Option<Value>) -> i32 {
    match serve(origin, spawned_by) {
        Ok(code) => code,
        Err(error) => {
            supervisor(&format!("bg manager failed to start: {error} \u{2014} control pipe unavailable; exiting"));
            eprintln!("bg manager failed to start: {error}");
            1
        }
    }
}

#[cfg(unix)]
extern "C" fn on_signal(_: libc::c_int) {
    if SIGNALLED.swap(true, Ordering::SeqCst) {
        const FORCED: &[u8] = b"forced shutdown\n";
        // SAFETY: write and _exit are async-signal-safe.
        unsafe {
            libc::write(libc::STDERR_FILENO, FORCED.as_ptr().cast(), FORCED.len());
            libc::_exit(1);
        }
    }
}

#[cfg(windows)]
unsafe extern "system" fn on_console_event(event: u32) -> windows_sys::core::BOOL {
    use windows_sys::Win32::System::Console::CTRL_C_EVENT;
    if event != CTRL_C_EVENT {
        return 0;
    }
    if SIGNALLED.swap(true, Ordering::SeqCst) {
        let _ = std::io::stderr().write_all(b"forced shutdown\n");
        std::process::exit(1);
    }
    1
}

fn secure_dir(path: &Path, uid: u32) -> Result<(), String> {
    if crate::platform::lstat(path).is_err() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .or_else(|error| if error.kind() == std::io::ErrorKind::AlreadyExists { Ok(()) } else { Err(error) })
            .map_err(|error| format!("creating {}: {error}", path.display()))?;
    }
    let meta = crate::platform::lstat(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!("refusing to use {}: not a directory", path.display()));
    }
    if meta.uid() != uid {
        return Err(format!("refusing to use {}: owned by uid {}", path.display(), meta.uid()));
    }
    if meta.mode() & 0o777 != 0o700 {
        crate::platform::set_mode(path, 0o700).map_err(|error| format!("chmod {}: {error}", path.display()))?;
    }
    Ok(())
}

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buffer = vec![0u8; bytes];
    #[cfg(unix)]
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut buffer))
        .map_err(|error| format!("reading random bytes: {error}"))?;
    #[cfg(windows)]
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut buffer).map_err(|_| "reading random bytes: no randomness".to_string())?;
    Ok(buffer.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn control_key(dir: &Path, uid: u32) -> Result<String, String> {
    let path = dir.join("control.key");
    if let Ok(meta) = crate::platform::lstat(&path) {
        if meta.is_file() && meta.uid() == uid && meta.len() <= 4096 {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let key = text.trim();
            if !key.is_empty() {
                if meta.mode() & 0o777 != 0o600 {
                    crate::platform::set_mode(&path, 0o600).map_err(|error| format!("chmod {}: {error}", path.display()))?;
                }
                return Ok(key.to_string());
            }
        }
        if meta.file_type().is_dir() {
            return Err(format!("refusing to use {}: a directory", path.display()));
        }
        std::fs::remove_file(&path).map_err(|error| format!("removing {}: {error}", path.display()))?;
    }
    let key = random_hex(16)?;
    write_private(&path, key.as_bytes())?;
    Ok(key)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(crate::platform::O_NOFOLLOW)
        .open(&temp)
        .map_err(|error| format!("creating {}: {error}", temp.display()))?;
    file.write_all(bytes).map_err(|error| format!("writing {}: {error}", temp.display()))?;
    std::fs::rename(&temp, path).map_err(|error| format!("renaming {}: {error}", path.display()))
}

const LOCK_SETTLE: Duration = Duration::from_millis(100);

#[derive(Debug, PartialEq)]
enum Claim {
    Won,
    HeldBy(String),
    Lost,
    LostTo(Option<String>),
}

impl Claim {
    fn refusal(&self) -> Option<String> {
        match self {
            Claim::Won => None,
            Claim::HeldBy(pid) => Some(format!("another daemon won the lock race (pid={pid}) \u{2014} exiting")),
            Claim::Lost => Some("another daemon won the lock race \u{2014} exiting".into()),
            Claim::LostTo(holder) => Some(format!(
                "another daemon won the lock race (lock now {}) \u{2014} exiting",
                holder.as_ref().map_or_else(|| "gone".to_string(), |pid| format!("held by pid={pid}"))
            )),
        }
    }
}

fn read_lock(path: &Path) -> Option<Value> {
    std::fs::read_to_string(path).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok())
}

fn names(record: Option<&Value>, lock: &Value) -> bool {
    record.is_some_and(|record| record.get("pid") == lock.get("pid") && record.get("startedAt") == lock.get("startedAt"))
}

fn pid_text(record: &Value) -> String {
    record.get("pid").map(|pid| pid.as_str().map_or_else(|| pid.to_string(), str::to_string)).unwrap_or_default()
}

fn claim_lock(path: &Path, lock: &Value, settle: Duration) -> Result<Claim, String> {
    let bytes = format!("{}\n", serde_json::to_string_pretty(lock).unwrap_or_default());
    let me = lock.get("pid").and_then(Value::as_u64);
    let temp = path.with_extension(format!("lock.tmp{}", me.unwrap_or_default()));
    let _ = std::fs::remove_file(&temp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(crate::platform::O_NOFOLLOW)
        .open(&temp)
        .map_err(|error| format!("creating {}: {error}", temp.display()))?;
    file.write_all(bytes.as_bytes()).map_err(|error| format!("writing {}: {error}", temp.display()))?;
    drop(file);
    match std::fs::hard_link(&temp, path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&temp);
            return Ok(Claim::Won);
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            let _ = std::fs::remove_file(&temp);
            return Err(format!("creating {}: {error}", path.display()));
        }
    }
    // A record naming this pid is a leftover of an earlier process that had
    // it: not another service.
    if let Some(holder) = read_lock(path).filter(|holder| holder.get("pid").and_then(Value::as_u64) != me) {
        if holder_alive(&holder) {
            let _ = std::fs::remove_file(&temp);
            return Ok(Claim::HeldBy(pid_text(&holder)));
        }
    }
    if let Err(error) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("renaming {}: {error}", path.display()));
    }
    if !names(read_lock(path).as_ref(), lock) {
        return Ok(Claim::Lost);
    }
    std::thread::sleep(settle);
    let now = read_lock(path);
    if names(now.as_ref(), lock) {
        Ok(Claim::Won)
    } else {
        Ok(Claim::LostTo(now.as_ref().map(pid_text)))
    }
}

fn status_path() -> PathBuf {
    crate::config::config_dir().join("daemon.status.json")
}

fn lock_path() -> PathBuf {
    crate::config::config_dir().join("daemon.lock")
}

fn lock_holder() -> Option<Value> {
    read_lock(&lock_path()).filter(holder_alive)
}

fn holder_alive(holder: &Value) -> bool {
    let Some(pid) = holder.get("pid").and_then(Value::as_u64).and_then(|pid| i32::try_from(pid).ok()).filter(|pid| *pid > 0) else {
        return false;
    };
    crate::platform::process_exists(pid)
}

// A lock left by a failed start makes clients wait for a sibling daemon.
struct SupervisorFiles;

impl Drop for SupervisorFiles {
    fn drop(&mut self) {
        remove_if_ours(&status_path(), "supervisorPid");
        remove_if_ours(&lock_path(), "pid");
    }
}

fn remove_if_ours(path: &Path, key: &str) {
    let ours = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| value.get(key).and_then(Value::as_u64))
        == Some(u64::from(std::process::id()));
    if ours {
        let _ = std::fs::remove_file(path);
    }
}

fn already_running(holder: &Value, origin: &str, asked_to_yield: bool) -> String {
    let field = |key: &str| holder.get(key).map(|value| value.as_str().map_or_else(|| value.to_string(), str::to_string));
    let held_by = field("origin").unwrap_or_else(|| "unknown".into());
    let why = if asked_to_yield {
        format!("origin={held_by}; asked it to yield but the handover failed (see above)")
    } else if origin == "transient" {
        format!("origin={held_by}; an on-demand daemon never displaces a running one")
    } else {
        format!("origin={held_by}; only a transient daemon can be displaced")
    };
    format!(
        "another daemon is already running (pid={}, version={}, {why}). Run `claude daemon stop` to stop it, then retry.",
        field("pid").unwrap_or_default(),
        field("version").unwrap_or_default(),
    )
}

fn roster_path() -> PathBuf {
    daemon_dir().join("roster.json")
}

fn roster_workers() -> Map<String, Value> {
    std::fs::read_to_string(roster_path())
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|roster| roster.get("workers").and_then(Value::as_object).cloned())
        .unwrap_or_default()
}

pub(crate) fn roster_lists(short: &str) -> bool {
    let text = match std::fs::read_to_string(roster_path()) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    match serde_json::from_str::<Value>(&text).ok().and_then(|roster| roster.get("workers").and_then(Value::as_object).cloned()) {
        Some(workers) => workers.contains_key(short),
        None => true,
    }
}

fn roster_state() -> Result<Option<Map<String, Value>>, ()> {
    let text = match std::fs::read_to_string(roster_path()) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|roster| roster.get("workers").and_then(Value::as_object).cloned())
        .map(Some)
        .ok_or(())
}

fn reference_process_gone(pid: u32, start: &str, anchor_ms: Option<u64>) -> bool {
    if pid <= 1 {
        return false;
    }
    if matches!(crate::platform::kill(pid as i32, 0), Err(error) if crate::platform::errno(&error) == Some(libc::ESRCH))
        || zombie(pid)
    {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(recorded) = start.parse::<i64>() else { return false };
        let Some(current) = crate::platform::process_start(pid) else { return false };
        let Ok(current_ticks) = current.parse::<i64>() else { return false };
        let Some(current_ms) = crate::platform::process_start_ms(pid) else { return false };
        let recorded_ms = current_ms - (current_ticks - recorded) * 10;
        let anchored = anchor_ms.is_some_and(|anchor| (recorded_ms / 1000 - (anchor / 1000) as i64).abs() <= START_ANCHOR_SLACK);
        anchored && current_ticks != recorded
    }
    #[cfg(not(target_os = "linux"))]
    {
        let Some(recorded) = lstart_seconds(start) else { return false };
        let anchored = anchor_ms.is_some_and(|anchor| (recorded - (anchor / 1000) as i64).abs() <= START_ANCHOR_SLACK);
        if !anchored {
            return false;
        }
        crate::platform::process_start(pid).and_then(|current| lstart_seconds(&current)).is_some_and(|current| current != recorded)
    }
}

const START_ANCHOR_SLACK: i64 = 10;

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn lstart_seconds(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let fields: Vec<&str> = text.split_whitespace().collect();
    let [weekday, month, day, time, year] = fields.as_slice() else { return None };
    let month = MONTHS.iter().position(|name| name == month)? as u32 + 1;
    let day: u32 = day.parse().ok()?;
    let year: i32 = year.parse().ok().filter(|year: &i32| year.to_string().len() == 4)?;
    let parts: Vec<u32> = time.split(':').map(|part| part.parse().ok().filter(|_| part.len() == 2)).collect::<Option<_>>()?;
    let [hour, minute, second] = parts.as_slice() else { return None };
    let moment = chrono::NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(*hour, *minute, *second)?;
    // The weekday must agree, or the text isn't the layout it seems.
    use chrono::Datelike;
    if DAYS[moment.weekday().num_days_from_monday() as usize] != *weekday {
        return None;
    }
    Some(moment.and_utc().timestamp())
}

fn entry_pid(entry: &Value, key: &str) -> u32 {
    entry.get(key).and_then(Value::as_u64).and_then(|pid| u32::try_from(pid).ok()).unwrap_or(0)
}

pub(crate) fn roster_worker_gone(short: &str) -> Option<bool> {
    let workers = roster_state().ok()?;
    Some(workers.and_then(|workers| workers.get(short).cloned()).is_some_and(|entry| {
        reference_process_gone(
            entry_pid(&entry, "replPid"),
            entry.get("replProcStart").and_then(Value::as_str).unwrap_or_default(),
            entry.get("startedAt").and_then(Value::as_u64),
        )
    }))
}

pub(crate) fn roster_host_gone(short: &str) -> Option<bool> {
    let Some(workers) = roster_state().ok()? else { return Some(true) };
    let Some(entry) = workers.get(short) else { return Some(true) };
    Some(host_gone(entry))
}

fn host_gone(entry: &Value) -> bool {
    let pid = entry_pid(entry, "pid");
    let ours = entry.get("hostIdentity").and_then(Value::as_str).filter(|identity| !identity.is_empty());
    match ours {
        Some(identity) => process_gone(pid, identity),
        None => reference_process_gone(
            pid,
            entry.get("procStart").and_then(Value::as_str).unwrap_or_default(),
            entry.get("startedAt").and_then(Value::as_u64),
        ),
    }
}

pub(crate) fn roster_live_workers() -> (bool, HashSet<String>) {
    let Ok(Some(workers)) = roster_state() else { return (false, HashSet::new()) };
    let live = workers.iter()
        .filter(|(_, entry)| entry_pid(entry, "pid") > 0 && !host_gone(entry))
        .map(|(short, _)| short.clone())
        .collect();
    (true, live)
}

const PRE_BOOT_STATES: [&str; 4] = ["starting", "resuming", "adopted", "crashed"];
const IDLE_NEEDS: &str = "send a prompt to start";

fn orphan_liveness(pid: u32, roster_entry: Option<&Value>) -> &'static str {
    // Signal 0 only checks the process; nothing is delivered.
    let exists = pid > 0
        && match crate::platform::kill(pid as i32, 0) {
            Ok(()) => true,
            Err(error) => crate::platform::errno(&error) != Some(libc::ESRCH),
        };
    if !exists {
        return "dead_pid";
    }
    let zombie = zombie(pid);
    if !zombie && roster_entry.filter(|entry| entry_pid(entry, "pid") == pid).is_some_and(host_gone) {
        return "procstart_mismatch";
    }
    if zombie { "zombie" } else { "live" }
}

fn orphan_state(record: &Value, serve_child: Option<&str>, now: &str) -> Value {
    let text = |key: &str| record.get(key).and_then(Value::as_str);
    let state = text("state").unwrap_or_default();
    let routine = record.get("routine").filter(|routine| !routine.is_null());
    let (tempo, needs) = if text("tempo") == Some("active") && (state == "running" || PRE_BOOT_STATES.contains(&state)) {
        if routine.is_some() { (Some("idle"), None) } else { (Some("blocked"), Some(IDLE_NEEDS)) }
    } else {
        (text("tempo"), text("needs"))
    };
    let created = match record.get("createdAt").filter(|value| !value.is_null()).or_else(|| record.get("startedAt")) {
        Some(Value::Number(ms)) => ms.as_i64().and_then(chrono::DateTime::from_timestamp_millis),
        Some(Value::String(at)) => chrono::DateTime::parse_from_rfc3339(at).ok().map(|at| at.with_timezone(&chrono::Utc)),
        _ => None,
    }
    .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    let mut out = Map::new();
    out.insert("state".into(), json!(if PRE_BOOT_STATES.contains(&state) { "working" } else { state }));
    out.insert("detail".into(), json!(text("detail").map_or_else(|| "starting\u{2026}".to_string(), crate::redact_secrets::redact_str)));
    out.insert("tempo".into(), json!(tempo.unwrap_or("active")));
    if let Some(needs) = needs {
        out.insert("needs".into(), json!(needs));
    }
    if matches!(state, "done" | "failed" | "stopped") {
        out.insert("inFlight".into(), json!({"tasks": 0, "queued": 0, "kinds": []}));
    }
    out.insert("output".into(), Value::Null);
    out.insert("children".into(), Value::Null);
    out.insert("linkScanOffset".into(), json!(0));
    out.insert("template".into(), json!(text("agent").unwrap_or("bg")));
    if let Some(routine) = routine {
        out.insert("routine".into(), routine.clone());
    }
    out.insert("respawnFlags".into(), json!([]));
    if let Some(marker) = serve_child {
        let marker = if matches!(marker, "owed" | "swept") { "owed" } else { "1" };
        out.insert("providerEnv".into(), json!({"CLAUDE_CODE_MCP_SERVE_CHILD": marker}));
    }
    for key in ["intent", "name"] {
        if let Some(value) = record.get(key).filter(|value| !value.is_null()) {
            out.insert(key.into(), value.clone());
        }
    }
    if let Some(session) = text("sessionId") {
        out.insert("sessionId".into(), json!(session));
        out.insert("resumeSessionId".into(), json!(session));
    }
    out.insert("daemonShort".into(), json!(text("short").unwrap_or_default()));
    if let Some(cwd) = text("cwd") {
        out.insert("cwd".into(), json!(cwd));
    }
    out.insert("createdAt".into(), created.map_or(Value::Null, Value::String));
    out.insert("updatedAt".into(), json!(now));
    out.insert("firstTerminalAt".into(), Value::Null);
    if let Some(path) = text("worktreePath") {
        out.insert("worktreePath".into(), json!(path));
    }
    out.insert("backend".into(), json!("daemon"));
    Value::Object(out)
}

pub(crate) fn adopt_roster_orphans(known: &HashSet<String>) -> Vec<(String, Value)> {
    let list = daemon_client::request(&json!({"op": "list", "proto": 1}));
    let Some(records) = list.get("jobs").and_then(Value::as_array).filter(|_| list.get("ok") == Some(&Value::Bool(true))) else {
        return Vec::new();
    };
    let orphans: Vec<&Value> = records
        .iter()
        .filter(|record| {
            let short = record.get("short").and_then(Value::as_str).unwrap_or_default();
            short.len() == 8
                && short.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                && !known.contains(short)
                && record.get("source").and_then(Value::as_str) != Some("spare")
                && record.get("dying") != Some(&Value::Bool(true))
        })
        .collect();
    if orphans.is_empty() {
        return Vec::new();
    }
    let workers = roster_workers();
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut adopted = Vec::new();
    for record in orphans {
        let short = record.get("short").and_then(Value::as_str).unwrap_or_default().to_string();
        let entry = workers.get(&short);
        let liveness = orphan_liveness(entry_pid(record, "pid"), entry);
        if liveness != "live" {
            crate::skills::debug_log_line(&format!("[adoptRosterOrphans] pruned dead record {short} ({liveness})"));
            continue;
        }
        let serve_child = entry
            .and_then(|entry| entry.pointer("/dispatch/env/CLAUDE_CODE_MCP_SERVE_CHILD"))
            .and_then(Value::as_str)
            .filter(|marker| !marker.is_empty());
        let mut state = orphan_state(record, serve_child, &now);
        let path = crate::config::config_dir().join("jobs").join(&short).join("state.json");
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(crate::platform::O_NOFOLLOW)
            .open(&path)
            .and_then(|mut file| file.write_all(serde_json::to_string(&state).unwrap_or_default().as_bytes()));
        if let Err(error) = &written {
            if !matches!(error.kind(), std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::NotFound) {
                crate::skills::debug_log_at("ERROR", &format!("{error}"));
            }
            state["updatedAt"] = state["createdAt"].clone();
            state["noSavedRecord"] = json!(true);
        }
        adopted.push((short, state));
    }
    adopted
}

pub(crate) fn stop_unserved(short: &str) -> bool {
    let workers = roster_workers();
    // No entry counts as nothing running only when the roster says so; one
    // that can't be read or parsed may still name a host.
    let Some(entry) = workers.get(short) else { return !roster_lists(short) };
    let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    let socket = PathBuf::from(text("ptySock"));
    // A host outside this service's folders can't be reached safely, so its
    // session can't be confirmed ended.
    if !trusted_host_socket(&socket) {
        return false;
    }
    if bg_host::kill_host(&socket, &text("ptyAuth")) {
        return true;
    }
    let pid = entry.get("pid").and_then(Value::as_u64).map_or(0, |pid| pid as u32);
    let identity = text("hostIdentity");
    if process_gone(pid, &identity) {
        return true;
    }
    let started_at = entry.get("startedAt").and_then(Value::as_u64).unwrap_or(0);
    match entry.get("pending").and_then(|pending| pending.get("phase")).and_then(Value::as_str) {
        Some("spawning") if pid == 0 => now_ms().saturating_sub(started_at) >= GATE_SETTLED.as_millis() as u64,
        Some(_) => false,
        // An established host that is gone took its socket with it, unless
        // the very process recorded for it still runs.
        None => {
            !socket_present(&socket) && !(!identity.is_empty() && process_identity(pid).as_deref() == Some(identity.as_str()))
        }
    }
}

fn write_records(sessions: &HashMap<String, Arc<Session>>) {
    let mut workers: Map<String, Value> = sessions
        .values()
        .map(|session| (session.short.clone(), session_record(session)))
        .collect();
    if let Ok(fenced) = FENCED.lock() {
        for (short, entry) in fenced.iter() {
            workers.entry(short.clone()).or_insert_with(|| entry.clone());
        }
    }
    let roster = json!({"proto": 1, "supervisorPid": std::process::id(), "updatedAt": now_ms(), "workers": workers});
    let _ = write_private(&roster_path(), serde_json::to_string_pretty(&roster).unwrap_or_default().as_bytes());
}

#[cfg(target_os = "macos")]
fn login_session() -> Option<u32> {
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SessionGetInfo(caller: u32, session: *mut u32, attributes: *mut u32) -> i32;
    }
    let (mut id, mut attributes) = (0, 0);
    // Only a graphical login defines the lifetime of the user's Aqua domain.
    // SAFETY: both output pointers refer to live u32 values.
    let status = unsafe { SessionGetInfo(u32::MAX, &mut id, &mut attributes) };
    (status == 0 && attributes & 0x10 != 0 && id != 0).then_some(id)
}

#[cfg(not(target_os = "macos"))]
fn login_session() -> Option<u32> {
    None
}

fn changed_login(previous: Option<u32>, current: Option<u32>) -> bool {
    matches!((previous, current), (Some(old), Some(new)) if old != new)
}

fn needs_respawn(session: &Session) -> bool {
    !session.cli_version.is_empty() && (session.cli_version != crate::VERSION
        || session.adopted_at.is_some() && session.login_session.is_some()
            && changed_login(session.login_session, login_session())
            && crate::config::growthbook_gate("tengu_bg_respawn_after_logout"))
}

fn session_record(session: &Session) -> Value {
    let modes = session.inner.lock().map(|inner| inner.modes.on.clone()).unwrap_or_default();
    let mut record = json!({
        "pid": session.host_pid.load(Ordering::SeqCst),
        "sessionId": session.session_id,
        "rendezvousSock": session.rv_socket,
        "ptySock": session.socket,
        "cliVersion": session.cli_version,
        "startedAt": session.started_at,
        "attempt": session.attempt.load(Ordering::SeqCst),
        "cwd": session.cwd,
        "dispatch": session.dispatch,
        "decModes": modes,
        "rvAuth": session.rv_auth,
        "ptyAuth": session.host_auth,
    });
    if let Some(id) = session.login_session {
        record["loginSession"] = json!(id);
    }
    if let Some(pending) = session.pending.lock().ok().and_then(|pending| pending.clone()) {
        record["pending"] = pending.record();
    }
    let identity = session.host_identity.lock().map(|identity| identity.clone()).unwrap_or_default();
    if !identity.is_empty() {
        record["hostIdentity"] = json!(identity);
    }
    record
}

fn save_records(service: &Service) {
    if let Ok(sessions) = service.sessions.lock() {
        write_records(&sessions);
    }
}

fn displace_transient(holder: &Value, origin: &str) -> bool {
    let pid = holder.get("pid").map(Value::to_string).unwrap_or_default();
    supervisor(&format!("transient daemon running (pid={pid}, origin=transient) \u{2014} asking it to yield to origin={origin}"));
    let reply = daemon_client::request(&json!({"proto": 1, "op": "yield"}));
    let ok = reply.get("ok") == Some(&Value::Bool(true));
    if ok && reply.get("op").and_then(Value::as_str) == Some("yield") && reply.get("yielding") == Some(&Value::Bool(true)) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while lock_holder().is_some() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if lock_holder().is_none() {
            return true;
        }
        supervisor("yield acked but lock still held after 5s \u{2014} refusing to start");
    } else if ok {
        supervisor("existing daemon refused to yield (it reports origin!=transient)");
    } else {
        let error = reply.get("error").and_then(Value::as_str).unwrap_or_default();
        supervisor(&format!("existing daemon unreachable on control socket ({error}); not taking over"));
    }
    false
}

fn stop(service: &Service, cause: &'static str) {
    if let Ok(mut current) = service.cause.lock() {
        current.get_or_insert(cause);
    }
    service.stopping.store(true, Ordering::SeqCst);
}

fn spawn_acceptor(
    listener: Arc<UnixListener>,
    stopped: impl Fn() -> bool + Send + 'static,
    serve: impl Fn(UnixStream) + Send + 'static,
    failed: Arc<Mutex<Option<String>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if stopped() {
                    return;
                }
                serve(stream);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                if !stopped() {
                    if let Ok(mut slot) = failed.lock() {
                        *slot = Some(error.to_string());
                    }
                }
                return;
            }
        }
    })
}

pub(crate) const LOCK_START_KEY: &str = if cfg!(windows) { "procStartFt" } else { "procStart" };

fn supervisor_start(mut probe: impl FnMut() -> Option<String>, wait: impl FnOnce(Duration)) -> Option<String> {
    probe().or_else(|| {
        wait(Duration::from_millis(250));
        probe()
    })
}

fn serve(origin: &str, spawned_by: Option<Value>) -> Result<i32, String> {
    let started = Instant::now();
    let started_at = now_ms();
    let uid = crate::platform::getuid().unwrap_or(0);
    let config = crate::config::config_dir();
    std::fs::create_dir_all(&config).map_err(|error| format!("creating {}: {error}", config.display()))?;
    supervisor(&format!(
        "\u{2500}\u{2500}\u{2500} daemon start \u{2500}\u{2500}\u{2500} version={} pid={} origin={origin}",
        crate::VERSION,
        std::process::id()
    ));
    if let Some(holder) = lock_holder().filter(|holder| holder.get("pid").and_then(Value::as_u64) != Some(u64::from(std::process::id()))) {
        let transient = holder.get("origin").and_then(Value::as_str) == Some("transient");
        let asked = transient && origin != "transient";
        if !(asked && displace_transient(&holder, origin)) {
            supervisor(&already_running(&lock_holder().unwrap_or(holder), origin, asked));
            return Ok(1);
        }
    }
    let daemon = daemon_dir();
    secure_dir(&daemon, uid)?;
    let start = supervisor_start(|| crate::platform::process_start(std::process::id()), std::thread::sleep);
    if start.is_none() {
        supervisor("own process start-time probe failed twice \u{2014} writing a procStart-less lock; kill paths will refuse to signal this daemon");
    }
    let mut lock = json!({
        "pid": std::process::id(),
        "version": crate::VERSION,
        "jsonPath": config.join("daemon.json"),
        "logPath": log_path(),
        "startedAt": started_at,
        "origin": origin,
    });
    if let Some(start) = start {
        lock[LOCK_START_KEY] = Value::String(start);
    }
    if let (Some(lock), Some(spawned_by)) = (lock.as_object_mut(), spawned_by) {
        lock.insert("spawnedBy".into(), spawned_by);
    }
    if let (Some(lock), Ok(exe)) = (lock.as_object_mut(), std::env::current_exe()) {
        lock.insert("launchTarget".into(), json!(crate::platform::canonicalize(&exe).unwrap_or(exe)));
    }
    if let Some(lock) = lock.as_object_mut() {
        lock.insert("processWrapper".into(), json!(crate::bg_env::process_wrapper_record()));
    }
    if let Some(refusal) = claim_lock(&lock_path(), &lock, LOCK_SETTLE)?.refusal() {
        supervisor(&refusal);
        return Ok(1);
    }
    let _files = SupervisorFiles;
    let key = control_key(&daemon, uid)?;
    let socket = daemon_client::control_socket();
    // Windows serves on a named pipe: there are no socket folders to make,
    // and a pipe another service holds refuses the bind.
    #[cfg(unix)]
    {
        let namespace = socket.parent().ok_or("socket path has no folder")?.to_path_buf();
        let root = namespace.parent().ok_or("socket path has no root")?.to_path_buf();
        secure_dir(&root, uid)?;
        secure_dir(&namespace, uid)?;
        for folder in ["pty", "rv", "spare"] {
            secure_dir(&namespace.join(folder), uid)?;
        }
    }
    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(&socket) {
        use std::os::unix::fs::FileTypeExt;
        if UnixStream::connect(&socket).is_ok() {
            // Someone else answers here already; they serve this folder.
            supervisor("another daemon won the lock race \u{2014} exiting");
            return Ok(1);
        }
        if !meta.file_type().is_socket() {
            return Err(format!("refusing to replace {}: not a socket", socket.display()));
        }
        std::fs::remove_file(&socket).map_err(|error| format!("removing {}: {error}", socket.display()))?;
    }
    #[cfg(windows)]
    if UnixStream::connect(&socket).is_ok() {
        // Someone else answers here already; they serve this folder.
        supervisor("another daemon won the lock race \u{2014} exiting");
        return Ok(1);
    }
    let status = json!({"supervisorPid": std::process::id(), "writtenAt": now_ms(), "workers": {}});
    let _ = write_private(&status_path(), format!("{}\n", serde_json::to_string_pretty(&status).unwrap_or_default()).as_bytes());
    supervisor("workers=0");
    let listener = UnixListener::bind(&socket).map_err(|error| format!("binding {}: {error}", socket.display()))?;
    #[cfg(unix)]
    crate::platform::set_mode(&socket, 0o600).map_err(|error| format!("chmod {}: {error}", socket.display()))?;
    #[cfg(unix)]
    let bound = std::fs::symlink_metadata(&socket).map(|meta| meta.ino()).ok();
    // SAFETY: the handler only touches an atomic and async-signal-safe calls.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
    // SAFETY: a handler with the signature the console expects, for the
    // life of the process.
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_console_event), 1);
    }
    let service = Arc::new(Service {
        key,
        uid,
        sessions: Mutex::new(HashMap::new()),
        evicting: Mutex::new(HashSet::new()),
        leases: Mutex::new(HashMap::new()),
        next_lease: AtomicU64::new(1),
        stopping: AtomicBool::new(false),
        leave_hosts: AtomicBool::new(false),
        cause: Mutex::new(None),
        origin: origin.to_string(),
        spare: Mutex::new(SpareSlot::default()),
        spares_wanted: AtomicBool::new(false),
        dispatches: Mutex::new(HashMap::new()),
        last_check_ms: AtomicU64::new(now_ms()),
        last_sweep_ms: AtomicU64::new(now_ms()),
    });
    log(&format!("bg: control socket bound at {}", socket.display()));
    adopt(&service);
    let mut last_sweep = Instant::now();
    // When the service last had nothing keeping it up, and whether anything
    // ever did: plain requests do not count, sessions and leases do.
    let mut idle_since = Some(Instant::now());
    let mut ever_kept = false;
    let accept_failed = Arc::new(Mutex::new(None));
    let acceptor_service = service.clone();
    let handler_service = service.clone();
    spawn_acceptor(
        Arc::new(listener),
        move || acceptor_service.stopping.load(Ordering::SeqCst),
        move |stream| {
            let service = handler_service.clone();
            std::thread::spawn(move || handle(&service, stream));
        },
        accept_failed.clone(),
    );
    loop {
        std::thread::sleep(Duration::from_millis(50));
        if let Some(error) = accept_failed.lock().ok().and_then(|mut failed| failed.take()) {
            return Err(format!("accept: {error}"));
        }
        if SIGNALLED.load(Ordering::SeqCst) {
            stop(&service, "signal");
        }
        let now = now_ms();
        if now.saturating_sub(service.last_check_ms.swap(now, Ordering::SeqCst)) > WAKE_GAP_MS {
            note_host_woke(&service, now);
        }
        if last_sweep.elapsed() >= STALE_SWEEP {
            last_sweep = Instant::now();
            let drift = now.saturating_sub(service.last_sweep_ms.swap(now, Ordering::SeqCst)).saturating_sub(STALE_SWEEP.as_millis() as u64);
            if drift > STALE_SWEEP.as_millis() as u64 {
                note_host_woke(&service, now);
                ensure_spare(&service);
                continue;
            }
            let sessions: Vec<Arc<Session>> =
                service.sessions.lock().map(|sessions| sessions.values().cloned().collect()).unwrap_or_default();
            for session in sessions.iter().filter(|session| needs_respawn(session)) {
                respawn_if_idle_stale(session);
            }
            let viewed = service.leases.lock().is_ok_and(|leases| agents_view_open(&leases));
            retire_sweep(&sessions, viewed);
            ensure_spare(&service);
        }
        // Only an on-demand service exits once nothing needs it; a fenced
        // start keeps it up until resolved.
        let kept = service.sessions.lock().map(|sessions| !sessions.is_empty()).unwrap_or(false)
            || service.leases.lock().map(|leases| !leases.is_empty()).unwrap_or(false)
            || FENCED.lock().is_ok_and(|fenced| !fenced.is_empty());
        if kept {
            ever_kept = true;
            idle_since = None;
        } else {
            let since = *idle_since.get_or_insert_with(Instant::now);
            let grace = if ever_kept { IDLE_GRACE } else { STARTUP_IDLE_GRACE };
            if origin == "transient" && since.elapsed() >= grace && !service.stopping.load(Ordering::SeqCst) {
                supervisor(&format!("idle {}s with no clients \u{2014} exiting", grace.as_secs()));
                stop(&service, "idle_exit");
            }
        }
        if service.stopping.load(Ordering::SeqCst) {
            break;
        }
    }
    // The acceptor waits in `accept`: one connection of the service's own
    // wakes it to see the stop and end. A socket another service has since
    // bound is left alone.
    #[cfg(unix)]
    let ours = std::fs::symlink_metadata(&socket).map(|meta| meta.ino()).ok() == bound;
    #[cfg(not(unix))]
    let ours = true;
    if ours {
        let _ = UnixStream::connect(&socket);
    }
    let cause = service.cause.lock().ok().and_then(|cause| *cause).unwrap_or("unknown");
    let live = service.sessions.lock().map(|sessions| sessions.len()).unwrap_or(0);
    let leases = service.leases.lock().map(|leases| leases.len()).unwrap_or(0);
    supervisor(&format!(
        "shutting down (cause={cause}, uptime={}s, leases={leases}, live_workers={live})",
        (started.elapsed().as_millis() as f64 / 1000.0).round() as u64
    ));
    if !service.leave_hosts.load(Ordering::SeqCst) {
        if let Some(spare) = service.spare.lock().ok().and_then(|mut slot| slot.spare.take()) {
            dispose_spare(&spare);
        }
    }
    if !service.leave_hosts.load(Ordering::SeqCst) {
        if let Ok(sessions) = service.sessions.lock() {
            for session in sessions.values() {
                session.killed.store(true, Ordering::SeqCst);
                session.signal(crate::platform::SIGTERM);
            }
        }
        // Give the reaped sessions a moment to report how they ended.
        let deadline = Instant::now() + REAP_WAIT;
        while Instant::now() < deadline && service.sessions.lock().is_ok_and(|sessions| !sessions.is_empty()) {
            std::thread::sleep(Duration::from_millis(20));
        }
    } else {
        save_records(&service);
    }
    // Remove the socket only if it is still the one this process bound; a
    // named pipe goes with its last handle.
    #[cfg(unix)]
    if std::fs::symlink_metadata(&socket).map(|meta| meta.ino()).ok() == bound {
        let _ = std::fs::remove_file(&socket);
    }
    Ok(0)
}

fn initial_inner(state: &str, detail: &str) -> Mutex<Inner> {
    let mut patch = Map::new();
    patch.insert("state".into(), json!(state));
    patch.insert("detail".into(), json!(detail));
    Mutex::new(Inner { size: DEFAULT_SIZE, patch, ..Inner::default() })
}

#[cfg(target_os = "macos")]
fn process_identity(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: proc_bsdinfo is plain data; all zeroes is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer is a proc_bsdinfo of exactly `size` bytes.
    let read = unsafe { libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
    (read == size).then(|| format!("{}:{}.{:06}", info.pbi_uid, info.pbi_start_tvsec, info.pbi_start_tvusec))
}

#[cfg(target_os = "linux")]
fn process_identity(pid: u32) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    if pid == 0 {
        return None;
    }
    let uid = std::fs::metadata(format!("/proc/{pid}")).ok()?.uid();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Field 22, counted after the parenthesised command name (field 2).
    let started = stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.to_string();
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(format!("{uid}:{}:{started}", boot.trim()))
}

#[cfg(windows)]
fn process_identity(pid: u32) -> Option<String> {
    crate::platform::process_start(pid)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn process_identity(_pid: u32) -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn zombie(pid: u32) -> bool {
    pid > 1
        && std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
            .and_then(|stat| stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().next().map(|state| matches!(state, "Z" | "X"))))
            .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn zombie(_pid: u32) -> bool {
    false
}

pub(crate) fn process_gone(pid: u32, identity: &str) -> bool {
    if pid == 0 {
        return false;
    }
    if matches!(crate::platform::kill(pid as i32, 0), Err(error) if crate::platform::errno(&error) == Some(libc::ESRCH)) {
        return true;
    }
    (!identity.is_empty() && process_identity(pid).is_some_and(|current| current != identity)) || zombie(pid)
}

// A legacy session file has no host identity. Bind its launch time to
// the current process before signalling that one PID, never its group.
pub(crate) fn signal_session(pid: u32, started: u64, stamp: Option<&str>) -> bool {
    if pid <= 1 || pid > i32::MAX as u32 || pid == std::process::id() {
        return false;
    }
    let Some(identity) = process_identity(pid) else { return false };
    #[cfg(unix)]
    if identity.split(':').next().and_then(|uid| uid.parse::<u32>().ok()) != crate::platform::geteuid() {
        return false;
    }
    if let Some(stamp) = stamp {
        if crate::platform::process_start(pid).as_deref() != Some(stamp) {
            return false;
        }
    } else {
        #[cfg(target_os = "macos")]
        let seconds = identity.split_once(':').and_then(|(_, time)| time.split_once('.')).and_then(|(s, _)| s.parse::<u64>().ok());
        #[cfg(target_os = "linux")]
        let seconds = crate::platform::process_start_ms(pid).map(|ms| ms as u64 / 1000);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let seconds = crate::platform::process_start(pid).and_then(|s| lstart_seconds(&s)).map(|s| s as u64);
        if seconds.is_none_or(|s| s.abs_diff(started / 1000) > START_ANCHOR_SLACK as u64) {
            return false;
        }
    }
    process_identity(pid).as_ref() == Some(&identity)
        && crate::platform::kill(pid as i32, crate::platform::SIGTERM).is_ok()
}

pub(crate) fn end_lost_worker(pid: u32, identity: &str) -> bool {
    if process_gone(pid, identity) {
        return true;
    }
    if pid <= 1 || pid == std::process::id() || identity.is_empty() {
        return false;
    }
    let signal = |signal: i32| {
        if process_identity(pid).as_deref() != Some(identity) {
            return;
        }
        #[cfg(unix)]
        {
            // SAFETY: getpgid only reads; the pid was just confirmed to be
            // the recorded process.
            let leads = unsafe { libc::getpgid(pid as libc::pid_t) } == pid as libc::pid_t;
            // SAFETY: the target is the recorded process (or the group it
            // leads), confirmed by identity just above, never this process.
            unsafe {
                if leads {
                    libc::killpg(pid as libc::pid_t, signal);
                } else {
                    libc::kill(pid as libc::pid_t, signal);
                }
            }
        }
        // No process groups: the process and everything it started end.
        #[cfg(windows)]
        let _ = crate::platform::kill_tree(pid, signal);
    };
    let gone_within = |wait: Duration| {
        let deadline = Instant::now() + wait;
        loop {
            if process_gone(pid, identity) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    signal(crate::platform::SIGTERM);
    if gone_within(Duration::from_secs(5)) {
        return true;
    }
    signal(crate::platform::SIGKILL);
    gone_within(Duration::from_secs(2))
}

static FENCED: std::sync::LazyLock<Mutex<Map<String, Value>>> = std::sync::LazyLock::new(|| Mutex::new(Map::new()));

fn fenced(short: &str) -> bool {
    FENCED.lock().is_ok_and(|fenced| fenced.contains_key(short))
}

const GATE_SETTLED: Duration = Duration::from_secs(bg_host::GATE_LIMIT.as_secs() + 30);

enum Takeover {
    Adopted,
    Gone,
    Unresolved,
}

fn take_over(service: &Arc<Service>, short: &str, entry: &Value) -> Takeover {
    let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    let socket = PathBuf::from(text("ptySock"));
    let rv = PathBuf::from(text("rendezvousSock"));
    let rv = if rv.parent().is_some() && rv.parent() == namespace_dir("rv").as_deref() {
        rv
    } else {
        rv_socket(short).unwrap_or_default()
    };
    let dispatch = entry.get("dispatch").and_then(Value::as_object).cloned().unwrap_or_default();
    let from_dispatch = |key: &str| dispatch.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    let host_pid = entry.get("pid").and_then(Value::as_u64).map_or(0, |pid| pid as u32);
    let identity = text("hostIdentity");
    let session = Arc::new(Session {
        short: short.to_string(),
        session_id: text("sessionId"),
        cwd: text("cwd"),
        nonce: from_dispatch("nonce"),
        source: from_dispatch("source"),
        started_at: entry.get("startedAt").and_then(Value::as_u64).unwrap_or_else(now_ms),
        socket: socket.clone(),
        host_auth: text("ptyAuth"),
        rv_socket: rv,
        rv_auth: text("rvAuth"),
        cli_version: text("cliVersion"),
        via: "adopted".into(),
        dispatch: dispatch.clone(),
        adopted_at: Some(Instant::now()),
        login_session: entry.get("loginSession").and_then(Value::as_u64).and_then(|id| u32::try_from(id).ok()),
        adopted_sign_in: adopted_sign_in(&dispatch, host_pid, &text("cliVersion"), short),
        attempt: AtomicU32::new(entry.get("attempt").and_then(Value::as_u64).map_or(1, |attempt| attempt as u32)),
        host_pid: AtomicU32::new(host_pid),
        host: Mutex::new(None),
        rv: Mutex::new(None),
        rv_rejected: AtomicBool::new(false),
        last_input: Mutex::new(None),
        host_woke_ms: AtomicU64::new(0),
        killed: AtomicBool::new(false),
        upgrading: AtomicBool::new(false),
        stall_restart: AtomicBool::new(false),
        retiring: Mutex::new(None),
        ready: AtomicBool::new(false),
        forced_end: Mutex::new(None),
        ended: AtomicBool::new(false),
        inner: initial_inner("adopted", "adopted from previous supervisor"),
        pending: Mutex::new(None),
        host_identity: Mutex::new(identity.clone()),
        exec: exec::is_exec(&dispatch).then(|| exec::Tracker::start(short)),
    });
    // The modes the session turned on, as the earlier service saw them.
    if let (Some(modes), Ok(mut inner)) = (entry.get("decModes").and_then(Value::as_array), session.inner.lock()) {
        let text: String = modes.iter().filter_map(Value::as_u64).map(|mode| format!("\x1b[?{mode}h")).collect();
        inner.modes.feed(&text);
    }
    let pending = entry.get("pending");
    let phase = pending.and_then(|pending| pending.get("phase")).and_then(Value::as_str);
    // A job the user asked to stop is only ever ended: its host is sent a
    // `kill` carrying the token, which a host still gated obeys without
    // starting the session. It is gone once that is confirmed.
    if crate::bg::stop_requested(short) {
        let never_started = phase == Some("spawning")
            && host_pid == 0
            && now_ms().saturating_sub(session.started_at) >= GATE_SETTLED.as_millis() as u64;
        if bg_host::kill_host(&socket, &session.host_auth) || process_gone(host_pid, &identity) || never_started {
            return Takeover::Gone;
        }
        return Takeover::Unresolved;
    }
    if phase == Some("claiming") {
        // The spare removes its claim socket once it takes a claim: still
        // there, the spare may not have become the session, or may be
        // becoming it now. Its host is ended through its token, which ends
        // whichever it is; failing that it stays unresolved.
        let claim = pending
            .and_then(|pending| pending.get("claimSock"))
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .filter(|claim| claim.parent().is_some() && claim.parent() == namespace_dir("spare").as_deref());
        if claim.as_ref().is_some_and(|claim| claim.exists()) {
            if bg_host::kill_host(&socket, &session.host_auth) || process_gone(host_pid, &identity) {
                if let Some(claim) = &claim {
                    let _ = std::fs::remove_file(claim);
                }
                return Takeover::Gone;
            }
            return Takeover::Unresolved;
        }
    }
    match connect_host(&socket, &session.host_auth) {
        Ok((stream, greeting)) => {
            session.greet(&greeting);
            if let Ok(mut sessions) = service.sessions.lock() {
                sessions.insert(short.to_string(), session.clone());
            }
            follow_host(service, session.clone(), stream);
            connect_rv(service, session);
            Takeover::Adopted
        }
        Err(_) => match phase {
            // A gated host starts the session only once a holder of its
            // token connects, which the earlier service does only after
            // recording the host's pid. With no pid recorded, the host never
            // started the session, and gives up a while after starting; with
            // one, the session may be running, so only that host's end
            // settles it.
            Some("spawning") if host_pid == 0 => {
                if now_ms().saturating_sub(session.started_at) >= GATE_SETTLED.as_millis() as u64 {
                    Takeover::Gone
                } else {
                    Takeover::Unresolved
                }
            }
            // A spare that took the claim runs the session: likewise.
            Some(_) if !process_gone(host_pid, &identity) => Takeover::Unresolved,
            Some(_) => Takeover::Gone,
            // An established session's host that doesn't answer is taken
            // for dead, unless the very process recorded for it still runs.
            None if !identity.is_empty() && process_identity(host_pid).as_deref() == Some(identity.as_str()) => {
                Takeover::Unresolved
            }
            None => Takeover::Gone,
        },
    }
}

fn bury(short: &str) {
    if crate::bg::stop_requested(short) {
        crate::bg::mark_stopped(short);
        return;
    }
    let stopped = std::fs::read_to_string(crate::config::config_dir().join("jobs").join(short).join("state.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .is_some_and(|state| state.get("state").and_then(Value::as_str) == Some("stopped"));
    if !stopped {
        record_end(short, false, None, "");
    }
}

fn bury_unattended(short: &str) {
    if crate::bg::stop_requested(short) {
        crate::bg::mark_stopped(short);
        return;
    }
    if crate::bg::write_reaped_end(short, "failed", "process gone while supervisor was down", true) == crate::bg::Reaped::DeadEpoch {
        log(&format!("bg adopt: {short} ended while the service was off; left for its next open"));
    }
}

static TAKEOVER: Mutex<()> = Mutex::new(());

fn stop_unregistered(service: &Arc<Service>, short: &str, signal: i32) -> Value {
    let _turn = TAKEOVER.lock();
    if let Some(session) = service.sessions.lock().ok().and_then(|sessions| sessions.get(short).cloned()) {
        session.killed.store(true, Ordering::SeqCst);
        session.signal(signal);
        return json!({"ok": true, "op": "kill"});
    }
    let Some(entry) = FENCED.lock().ok().and_then(|fenced| fenced.get(short).cloned()) else {
        return failure("ENOJOB", NOT_FOUND);
    };
    crate::bg::request_stop(short);
    match take_over(service, short, &entry) {
        Takeover::Unresolved => failure(
            "EPENDING",
            format!("{short}'s terminal host isn't answering \u{2014} it is stopped once its start settles"),
        ),
        // The stop was asked for before this takeover, which therefore only
        // ends the host; were it adopted all the same, it is stopped now.
        Takeover::Adopted => {
            if let Ok(mut fenced) = FENCED.lock() {
                fenced.remove(short);
            }
            save_records(service);
            if let Some(session) = service.sessions.lock().ok().and_then(|sessions| sessions.get(short).cloned()) {
                session.killed.store(true, Ordering::SeqCst);
                session.signal(crate::platform::SIGTERM);
            }
            json!({"ok": true, "op": "kill"})
        }
        Takeover::Gone => {
            if let Ok(mut fenced) = FENCED.lock() {
                fenced.remove(short);
            }
            bury(short);
            save_records(service);
            json!({"ok": true, "op": "kill"})
        }
    }
}

fn resolve_fenced(service: Arc<Service>) {
    loop {
        std::thread::sleep(Duration::from_secs(2));
        if service.stopping.load(Ordering::SeqCst) {
            return;
        }
        let shorts: Vec<String> = FENCED.lock().map(|fenced| fenced.keys().cloned().collect()).unwrap_or_default();
        if shorts.is_empty() {
            return;
        }
        for short in shorts {
            let _turn = TAKEOVER.lock();
            let Some(entry) = FENCED.lock().ok().and_then(|fenced| fenced.get(&short).cloned()) else { continue };
            let outcome = take_over(&service, &short, &entry);
            if matches!(outcome, Takeover::Unresolved) {
                continue;
            }
            if let Ok(mut fenced) = FENCED.lock() {
                fenced.remove(&short);
            }
            match outcome {
                Takeover::Adopted => log(&format!("bg adopt: resolved {short} (adopted)")),
                _ => {
                    log(&format!("bg adopt: resolved {short} (dead)"));
                    bury(&short);
                }
            }
            save_records(&service);
        }
    }
}

fn adopt(service: &Arc<Service>) {
    let roster = roster_workers();
    let (mut adopted, mut dead) = (0usize, 0usize);
    for (short, entry) in &roster {
        let socket = PathBuf::from(entry.get("ptySock").and_then(Value::as_str).unwrap_or_default());
        // Only sockets inside this service's own folders are trusted.
        if short.len() != 8 || !is_hex(short) || !trusted_host_socket(&socket) {
            continue;
        }
        match take_over(service, short, entry) {
            Takeover::Adopted => adopted += 1,
            Takeover::Gone => {
                dead += 1;
                bury_unattended(short);
            }
            Takeover::Unresolved => {
                log(&format!("bg adopt: {short} unresolved \u{2014} fenced until its host settles"));
                if let Ok(mut fenced) = FENCED.lock() {
                    fenced.insert(short.clone(), entry.clone());
                }
            }
        }
    }
    if adopted + dead > 0 {
        log(&format!("bg adopt: adopted={adopted} respawned=0 dead={dead}"));
    }
    let reaped = reap_spare_files(service);
    if reaped > 0 {
        log(&format!("bg orphan-spare reap: {reaped}"));
    }
    save_records(service);
    // A service that took over live sessions keeps a spare from the start.
    if service.sessions.lock().is_ok_and(|sessions| !sessions.is_empty()) {
        service.spares_wanted.store(true, Ordering::SeqCst);
        ensure_spare(service);
    }
    if FENCED.lock().is_ok_and(|fenced| !fenced.is_empty()) {
        let resolver = service.clone();
        std::thread::spawn(move || resolve_fenced(resolver));
    }
    let service = service.clone();
    std::thread::spawn(move || prewarm_burst(&service));
}

fn prewarm_burst(service: &Arc<Service>) {
    std::thread::sleep(PREWARM_DELAY);
    if service.stopping.load(Ordering::SeqCst) {
        return;
    }
    let stale: Vec<Arc<Session>> = service
        .sessions
        .lock()
        .map(|sessions| {
            sessions
                .values()
                .filter(|session| !session.ended.load(Ordering::SeqCst) && needs_respawn(session))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if stale.is_empty() {
        return;
    }
    let started = Instant::now();
    let (mut respawned, mut refused) = (0, 0);
    for session in stale.iter().filter(|session| !session.upgrading.load(Ordering::SeqCst)) {
        if respawn_if_idle_stale(session).get("respawned") == Some(&Value::Bool(true)) {
            respawned += 1;
        } else {
            refused += 1;
        }
    }
    let refused = if refused > 0 { format!(", {refused} refused") } else { String::new() };
    log(&format!(
        "bg: post-takeover prewarm burst \u{2014} respawned {respawned}/{} stale workers{refused} in {}s",
        stale.len(),
        (started.elapsed().as_millis() as f64 / 1000.0).round() as u64
    ));
}

fn reap_spare_files(service: &Service) -> usize {
    let Some(dir) = namespace_dir("spare") else { return 0 };
    let held: Vec<PathBuf> = service
        .sessions
        .lock()
        .map(|sessions| sessions.values().map(|session| session.socket.clone()).collect())
        .unwrap_or_default();
    let Ok(entries) = std::fs::read_dir(&dir) else { return 0 };
    let names: Vec<String> = entries.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
    let mut orphans = 0;
    for name in names.iter().filter(|name| name.ends_with(".pty.sock")) {
        let path = dir.join(name);
        if held.contains(&path) {
            continue;
        }
        orphans += 1;
        if !bg_host::reap_host(&path) {
            let _ = std::fs::remove_file(&path);
        }
    }
    for name in &names {
        let host = bg_host::SIDE_FILES.iter().find_map(|suffix| name.strip_suffix(&format!(".pty.sock.{suffix}")));
        if host.is_some_and(|host| !names.contains(&format!("{host}.pty.sock"))) {
            let _ = std::fs::remove_file(dir.join(name));
        }
        if let Some(id) = name.strip_suffix(".claim.sock") {
            if !held.contains(&dir.join(format!("{id}.pty.sock"))) {
                let _ = std::fs::remove_file(dir.join(name));
            }
        }
    }
    orphans
}

fn same_key(given: &str, key: &str) -> bool {
    bg_host::same_token(given, key)
}

fn send(stream: &mut UnixStream, reply: &Value) {
    let _ = stream.write_all(format!("{reply}\n").as_bytes());
}

fn failure(code: &str, error: impl Into<String>) -> Value {
    json!({"ok": false, "error": error.into(), "code": code})
}

fn requires_key(op: &str) -> bool {
    matches!(op, "attach" | "reply" | "kill" | "guarded-evict-v1" | "dispatch" | "shutdown" | "permission-response" | "check-credential" | "retire-if-empty")
}

fn missing_key_refusal(op: &str) -> Option<Value> {
    if !requires_key(op) {
        return None;
    }
    let error = if op == "reply" {
        "reply rejected: this window didn't present the daemon control key \u{2014} it is likely running a Claude Code older than the daemon (left open across an update?); restart this window and retry, or stop driving the control socket directly".to_string()
    } else if op == "retire-if-empty" {
        "retire-if-empty rejected: the daemon control key is missing or doesn't match".to_string()
    } else {
        format!("{op} rejected: this client didn't present the daemon control key")
    };
    Some(failure("EAUTH", error))
}

fn dispatch_matches_job(source: &str, session_id: &str, state: Option<&Map<String, Value>>) -> bool {
    if !matches!(source, "shell" | "slash" | "fleet") { return true; }
    state.is_some_and(|state| ["sessionId", "resumeSessionId"].iter().any(|key|
        state.get(*key).and_then(Value::as_str).is_some_and(|id| !id.is_empty() && id == session_id)))
}

struct EvictionGuard<'a> {
    service: &'a Service,
    short: String,
}

impl Drop for EvictionGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut evicting) = self.service.evicting.lock() {
            evicting.remove(&self.short);
        }
    }
}

fn guarded_evict(service: &Arc<Service>, short: &str, request: &Map<String, Value>) -> Value {
    if short.len() != 8 || !is_hex(short) || request.get("proto").and_then(Value::as_u64) != Some(1)
        || request.get("evict") != Some(&Value::Bool(true)) {
        return failure("EBADREQUEST", "invalid guarded eviction request");
    }
    let (Some(expected_identity), Some(expected_version)) = (request.get("identity"), request.get("version")) else {
        return failure("EBADREQUEST", "guarded eviction requires job identity and record version");
    };
    let _wake = match crate::bg::lock_wake(short) {
        Ok(lock) => lock,
        Err(error) => return failure("ECHANGED", error),
    };
    let (Some(identity), Some(version)) = (crate::bg::job_identity(short), crate::bg::job_version(short)) else {
        return failure("ECHANGED", "job record is missing or unreadable");
    };
    if identity.wire() != *expected_identity || version.wire() != *expected_version {
        return failure("ECHANGED", "job record changed since confirmation");
    }
    let turn = match TAKEOVER.lock() {
        Ok(turn) => turn,
        Err(_) => return failure("EUNKNOWN", "service state poisoned"),
    };
    let sessions = match service.sessions.lock() {
        Ok(sessions) => sessions,
        Err(_) => return failure("EUNKNOWN", "service state poisoned"),
    };
    let mut evicting = match service.evicting.lock() {
        Ok(evicting) => evicting,
        Err(_) => return failure("EUNKNOWN", "service state poisoned"),
    };
    if evicting.contains(short) {
        return failure("EPENDING", "eviction is already in progress");
    }
    if let Err(error) = crate::bg::request_stop_guarded(short, &identity, &version) {
        return failure("ECHANGED", error);
    }
    evicting.insert(short.to_owned());
    let _eviction = EvictionGuard { service, short: short.to_owned() };
    drop(evicting);
    let session = sessions.get(short).cloned();
    if let Some(session) = &session { session.killed.store(true, Ordering::SeqCst); }
    drop(sessions);
    drop(turn);
    if let Some(session) = session {
        session.signal(crate::platform::SIGTERM);
    } else if fenced(short) {
        let reply = stop_unregistered(service, short, crate::platform::SIGTERM);
        if reply.get("ok") != Some(&Value::Bool(true)) {
            return json!({"ok": false, "accepted": true, "code": reply.get("code"),
                "error": reply.get("error")});
        }
    } else {
        if !stop_unserved(short) {
            return json!({"ok": false, "accepted": true, "code": "EPENDING",
                "error": "stop accepted, but the terminal host has not been confirmed gone"});
        }
        if let Some(state) = crate::bg::job_record(short) {
            if !crate::bg::worker_ended(short, &state) {
                let pid = state.get("workerPid").and_then(Value::as_u64)
                    .and_then(|pid| u32::try_from(pid).ok()).unwrap_or(0);
                let identity = state.get("workerIdentity").and_then(Value::as_str).unwrap_or_default();
                if !end_lost_worker(pid, identity) {
                    return json!({"ok": false, "accepted": true, "code": "EPENDING",
                        "error": "stop accepted, but the worker has not been confirmed gone"});
                }
                crate::bg::mark_stopped(short);
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let absent = service.sessions.lock().is_ok_and(|sessions| !sessions.contains_key(short)) && !fenced(short);
        let ended = crate::bg::job_record(short).is_some_and(|state| crate::bg::worker_ended(short, &state));
        if absent && ended { break; }
        if Instant::now() >= deadline {
            return json!({"ok": false, "accepted": true, "code": "EPENDING",
                "error": "stop accepted, but the worker has not been confirmed gone"});
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if crate::bg::job_identity(short).as_ref() != Some(&identity) {
        return json!({"ok": false, "accepted": true, "code": "ECHANGED",
            "error": "job changed after its stop was accepted"});
    }
    let Some(stopped) = crate::bg::job_version(short) else {
        return json!({"ok": false, "accepted": true, "code": "ECHANGED",
            "error": "job record disappeared after its stop was accepted"});
    };
    let unchanged = || crate::bg::job_version(short).as_ref() == Some(&stopped);
    match crate::bg::remove_job_locked(short, Some(&identity), Some(&stopped.status), Some(&unchanged)) {
        Ok(()) => json!({"ok": true, "op": "guarded-evict-v1", "evicted": true}),
        Err(crate::bg::RemoveError::Changed(error) | crate::bg::RemoveError::Other(error)) =>
            json!({"ok": false, "accepted": true, "code": "EREMOVE", "error": error}),
    }
}

fn read_request(stream: &mut UnixStream) -> Option<(Map<String, Value>, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.iter().position(|byte| *byte == b'\n') {
            let rest = buffer[end + 1..].to_vec();
            let _ = stream.set_read_timeout(None);
            return match serde_json::from_slice::<Value>(&buffer[..end]) {
                Ok(Value::Object(request)) => Some((request, rest)),
                _ => {
                    send(stream, &failure("EUNKNOWN", "bad request: not a JSON object"));
                    None
                }
            };
        }
        if buffer.len() > MAX_REQUEST {
            send(stream, &failure("EUNKNOWN", "bad request: too large"));
            return None;
        }
    }
}

fn handle(service: &Arc<Service>, mut stream: UnixStream) {
    if !bg_host::peer_is(&stream, service.uid) {
        return;
    }
    let Some((request, rest)) = read_request(&mut stream) else {
        return;
    };
    let op = request.get("op").and_then(Value::as_str).unwrap_or_default().to_string();
    let presented = request.get("auth");
    if let Some(given) = presented {
        if !given.as_str().is_some_and(|given| same_key(given, &service.key)) {
            let error = format!(
                "{op} rejected: the presented daemon control key doesn't match \u{2014} retry, and restart the Claude Code daemon if this persists"
            );
            send(&mut stream, &failure("EAUTH", error));
            return;
        }
    }
    if presented.is_none() {
        if let Some(refusal) = missing_key_refusal(&op) {
            send(&mut stream, &refusal);
            return;
        }
    }
    let short = request.get("short").and_then(Value::as_str).unwrap_or_default().to_string();
    let session = service.sessions.lock().ok().and_then(|sessions| sessions.get(&short).cloned());
    let reply = match op.as_str() {
        "ping" => json!({"ok": true, "op": "ping", "version": crate::VERSION, "proto": crate::daemon_client::PROTO}),
        // `check-credential`: whether the sessions this service starts get
        // the sign-in this pin names (`CLAUDE_CODE_OAUTH_TOKEN`). They never
        // do on macOS, where the service leaves the token out.
        "check-credential" => {
            let pin = request.get("pin").and_then(Value::as_str).unwrap_or_default();
            let held = crate::bg::pin_held(pin).unwrap_or_else(|| {
                !cfg!(target_os = "macos")
                    && std::env::var("CLAUDE_CODE_OAUTH_TOKEN").is_ok_and(|token| !token.is_empty() && crate::daemon_client::credential_pin(&token) == pin)
            });
            json!({"ok": true, "op": "check-credential", "held": held})
        }
        "nudge" => json!({
            "ok": true,
            "op": "nudge",
            "restarting": false,
            "upgradePending": false,
            "version": crate::VERSION,
            "processWrapper": crate::bg_env::process_wrapper_record(),
            "guardedEvict": 1,
        }),
        // An on-demand service steps aside for a foreground one, leaving its
        // sessions running for the newcomer to adopt.
        "yield" => {
            let yielding = service.origin == "transient" && !service.stopping.load(Ordering::SeqCst);
            if yielding {
                supervisor("yielding to a foreground/service daemon \u{2014} bg workers will be re-adopted");
                service.leave_hosts.store(true, Ordering::SeqCst);
                stop(service, "yield");
            }
            json!({"ok": true, "op": "yield", "yielding": yielding})
        }
        "lease" => return lease(service, &request, stream),
        "leases" => {
            let clients: Vec<Value> = service.leases.lock().map(|leases| leases.values().cloned().collect()).unwrap_or_default();
            json!({"ok": true, "op": "leases", "clients": clients})
        }
        "list" => {
            let jobs: Vec<Value> = service
                .sessions
                .lock()
                .map(|sessions| sessions.values().map(|session| session.record()).collect())
                .unwrap_or_default();
            json!({"ok": true, "op": "list", "jobs": jobs})
        }
        "has" => {
            // A fenced start may yet be running: present, not ready.
            let present = session.is_some() || fenced(&short);
            json!({"ok": true, "op": "has", "alive": present, "present": present, "ready": session.is_some()})
        }
        "subscribe" => match session {
            Some(session) => return subscribe(session, &request, stream),
            None => failure("ENOJOB", NOT_FOUND),
        },
        "attach" => match session {
            Some(session) if session.stall_restart.load(Ordering::SeqCst) => failure("ERESPAWNING", "worker stalled \u{2014} restarting it; retry attach"),
            Some(session) => return attach(session, &request, stream, rest),
            None => failure("ENOJOB", NOT_FOUND),
        },
        "resize" => match session {
            Some(session) => {
                let attach_id = request.get("attachId").and_then(Value::as_str).unwrap_or_default();
                if session.has_viewer(attach_id) {
                    let (cols, rows) = session.size();
                    session.resize(dimension(&request, "cols", cols), dimension(&request, "rows", rows));
                    json!({"ok": true, "op": "resize"})
                } else {
                    failure("ENOATTACH", "no such attach on this job")
                }
            }
            None => failure("ENOJOB", NOT_FOUND),
        },
        "reply" => match session {
            Some(session) => reply(&session, &request),
            None => failure("ENOJOB", NOT_FOUND),
        },
        "kill" => {
            let signal = match request.get("signal").and_then(Value::as_str) {
                Some("SIGKILL") => crate::platform::SIGKILL,
                Some("SIGINT") => crate::platform::SIGINT,
                Some("SIGHUP") => crate::platform::SIGHUP,
                _ => crate::platform::SIGTERM,
            };
            match session {
                Some(session) => {
                    session.killed.store(true, Ordering::SeqCst);
                    session.signal(signal);
                    // A restart may have replaced it since it was looked up:
                    // the replacement is ended too. (The restart checks the
                    // replaced session's mark after taking its place, so one
                    // of the two always sees the other.)
                    let current = service.sessions.lock().ok().and_then(|sessions| sessions.get(&short).cloned());
                    if let Some(current) = current.filter(|current| !Arc::ptr_eq(current, &session)) {
                        current.killed.store(true, Ordering::SeqCst);
                        current.signal(signal);
                    }
                    json!({"ok": true, "op": "kill"})
                }
                // Looked up before a fenced start may have become a
                // session: decided again in the takeover's turn.
                None => stop_unregistered(service, &short, signal),
            }
        }
        "guarded-evict-v1" => guarded_evict(service, &short, &request),
        "dispatch" => match request.get("d").and_then(Value::as_object) {
            Some(dispatch) => dispatch_once(service, dispatch),
            None => failure("EUNKNOWN", "bad request: dispatch needs d"),
        },
        "await-ack" => await_ack(service, &request),
        "respawn-stale" => match session {
            Some(session) => {
                let mut reply = json!({"ok": true, "op": "respawn-stale"});
                if let (Some(reply), Value::Object(outcome)) = (reply.as_object_mut(), respawn_if_idle_stale(&session)) {
                    reply.extend(outcome);
                }
                reply
            }
            None => failure("ENOJOB", NOT_FOUND),
        },
        "retire-if-empty" => match expect_string(&request, "sessionId") {
            Some(error) => error,
            None => {
                let session_id = request.get("sessionId").and_then(Value::as_str);
                match session.filter(|session| Some(session.session_id.as_str()) == session_id) {
                    Some(session) => json!({"ok": true, "op": "retire-if-empty", "retired": retire_if_empty(service, &session)}),
                    None => failure("ENOJOB", "session not found \u{2014} it may have already ended"),
                }
            }
        },
        "ensure-spare" => match expect_string(&request, "cwd") {
            Some(error) => error,
            None => json!({"ok": true, "op": "ensure-spare"}),
        },
        "shutdown" => {
            let reap = request.get("reapWorkers") != Some(&Value::Bool(false));
            let reaped = service.sessions.lock().map(|sessions| sessions.len()).unwrap_or(0);
            service.leave_hosts.store(!reap, Ordering::SeqCst);
            supervisor("shutdown requested via control socket");
            stop(service, "shutdown_op");
            json!({"ok": true, "op": "shutdown", "reaped": if reap { reaped } else { 0 }})
        }
        "permission-response" => json!({"ok": true, "op": "permission-response"}),
        _ => failure("EUNKNOWN", format!("bad request: unknown op '{op}'")),
    };
    send(&mut stream, &reply);
}

fn expect_string(request: &Map<String, Value>, key: &str) -> Option<Value> {
    let received = match request.get(key) {
        Some(Value::String(_)) => return None,
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    };
    Some(failure("EUNKNOWN", format!("malformed request: Invalid input: expected string, received {received}")))
}

fn dimension(request: &Map<String, Value>, key: &str, fallback: u16) -> u16 {
    request
        .get(key)
        .and_then(Value::as_u64)
        .filter(|value| (1..=1000).contains(value))
        .map_or(fallback, |value| value as u16)
}

const CLOUD_SESSION_LEASE: &str = "cloud session";

fn lease_wants_spares(client: &Value) -> bool {
    client.get("label").and_then(Value::as_str) != Some(CLOUD_SESSION_LEASE)
}

fn lease(service: &Arc<Service>, request: &Map<String, Value>, mut stream: UnixStream) {
    let id = service.next_lease.fetch_add(1, Ordering::SeqCst);
    let client = request.get("client").filter(|client| client.is_object()).cloned().unwrap_or(Value::Null);
    let wants_spares = lease_wants_spares(&client);
    if let Ok(mut leases) = service.leases.lock() {
        leases.insert(id, client);
    }
    if wants_spares && !service.spares_wanted.swap(true, Ordering::SeqCst) {
        ensure_spare(service);
    }
    send(&mut stream, &json!({"ok": true, "op": "lease"}));
    let mut buffer = [0u8; 1024];
    while matches!(stream.read(&mut buffer), Ok(read) if read > 0) {}
    if let Ok(mut leases) = service.leases.lock() {
        leases.remove(&id);
    }
}

const DISPATCH_MEMORY: Duration = Duration::from_secs(600);
const DISPATCH_WAIT: Duration = Duration::from_secs(4);

fn dispatch_once(service: &Arc<Service>, dispatch: &Map<String, Value>) -> Value {
    let field = |key: &str| dispatch.get(key).and_then(Value::as_str).unwrap_or_default();
    let started = |service: &Arc<Service>| match start_session(service, dispatch, None) {
        Ok(session) => json!({
            "ok": true,
            "op": "dispatch",
            "short": session.short,
            "pid": session.host_pid.load(Ordering::SeqCst),
            "messagingSock": "",
            "via": session.via,
        }),
        Err(reply) => reply,
    };
    if field("nonce").is_empty() {
        return started(service);
    }
    let key = format!("{}:{}", field("short"), field("nonce"));
    let first = {
        let Ok(mut table) = service.dispatches.lock() else {
            return failure("EUNKNOWN", "service state poisoned");
        };
        table.retain(|_, (at, outcome)| matches!(outcome, Dispatched::Pending) || at.elapsed() < DISPATCH_MEMORY);
        match table.get(&key).map(|(_, outcome)| outcome.clone()) {
            Some(Dispatched::Started(reply) | Dispatched::Refused(reply)) => return replayed(reply),
            Some(Dispatched::Pending) => false,
            None => {
                // A session this dispatch already started, adopted by this
                // service after the one that started it went away, is the
                // answer; checked before anything else (a fork's transcript
                // existing by now would otherwise refuse it).
                let running = service
                    .sessions
                    .lock()
                    .ok()
                    .and_then(|sessions| sessions.get(field("short")).cloned())
                    .filter(|session| session.nonce == field("nonce"));
                if let Some(session) = running {
                    let reply = json!({
                        "ok": true,
                        "op": "dispatch",
                        "short": session.short,
                        "pid": session.host_pid.load(Ordering::SeqCst),
                        "messagingSock": "",
                        "via": session.via,
                    });
                    table.insert(key.clone(), (Instant::now(), Dispatched::Started(reply.clone())));
                    return reply;
                }
                table.insert(key.clone(), (Instant::now(), Dispatched::Pending));
                true
            }
        }
    };
    if first {
        return settle_dispatch(service, &key, started(service));
    }
    let deadline = Instant::now() + DISPATCH_WAIT;
    loop {
        std::thread::sleep(Duration::from_millis(50));
        let outcome = service.dispatches.lock().ok().and_then(|table| table.get(&key).map(|(_, outcome)| outcome.clone()));
        match outcome {
            Some(Dispatched::Started(reply) | Dispatched::Refused(reply)) => return replayed(reply),
            _ if Instant::now() >= deadline => return failure("EPENDING", "the session is still starting \u{2014} retry"),
            _ => {}
        }
    }
}

fn replayed(mut reply: Value) -> Value {
    if let Some(fields) = reply.as_object_mut() {
        fields.insert("replayed".into(), Value::Bool(true));
    }
    reply
}

fn settle_dispatch(service: &Arc<Service>, key: &str, reply: Value) -> Value {
    let Ok(mut table) = service.dispatches.lock() else { return reply };
    if reply.get("code").and_then(Value::as_str) == Some("EPENDING") {
        table.remove(key);
        return reply;
    }
    let outcome = if reply.get("ok") == Some(&Value::Bool(true)) {
        Dispatched::Started(reply.clone())
    } else {
        Dispatched::Refused(reply.clone())
    };
    table.insert(key.to_string(), (Instant::now(), outcome));
    reply
}

fn await_ack(service: &Arc<Service>, request: &Map<String, Value>) -> Value {
    let short = request.get("short").and_then(Value::as_str).unwrap_or_default();
    let nonce = request.get("nonce").and_then(Value::as_str);
    let wait = request.get("timeoutMs").and_then(Value::as_u64).unwrap_or(5000).min(30_000);
    let deadline = Instant::now() + Duration::from_millis(wait);
    loop {
        let found = service.sessions.lock().ok().and_then(|sessions| sessions.get(short).cloned());
        let found = found.filter(|session| nonce.is_none_or(|nonce| session.nonce == nonce) && session.state() != "starting");
        if let Some(session) = found {
            return json!({
                "ok": true,
                "op": "await-ack",
                "short": short,
                "pid": session.host_pid.load(Ordering::SeqCst),
                "messagingSock": "",
                "via": session.via,
            });
        }
        if Instant::now() >= deadline {
            return failure("ETIMEOUT", "no ack");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn job_state(short: &str) -> Option<Map<String, Value>> {
    std::fs::read_to_string(crate::config::config_dir().join("jobs").join(short).join("state.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| value.as_object().cloned())
}

fn reply(session: &Session, request: &Map<String, Value>) -> Value {
    if session.upgrading.load(Ordering::SeqCst) {
        return failure("ERESPAWNING", "job is restarting on the updated Claude Code; retry reply");
    }
    let next_turn = request.get("nextTurn") == Some(&Value::Bool(true));
    if next_turn && session.cli_version != crate::VERSION {
        return failure("ESKEW", "it runs a different Claude Code build");
    }
    let text = request.get("text").and_then(Value::as_str).unwrap_or_default();
    session.note_input();
    let state = job_state(&session.short);
    let recorded_blocked = session.inner.lock().is_ok_and(|inner| inner.patch.get("tempo").and_then(Value::as_str) == Some("blocked"));
    let blocked = state.as_ref().is_some_and(|state| state.get("tempo").and_then(Value::as_str) == Some("blocked")) || recorded_blocked;
    let message = if next_turn { json!({"type": "reply", "text": text, "nextTurn": true}) } else { json!({"type": "reply", "text": text}) };
    if (state.is_none() || blocked || next_turn) && session.rv_send(&message) {
        return json!({"ok": true, "op": "reply"});
    }
    let refused = failure("ENOREPLY", "job isn't accepting replies \u{2014} it may be in a non-interactive state");
    if next_turn || blocked {
        return refused;
    }
    if session.host.lock().is_ok_and(|host| host.is_some()) {
        session.type_text(text);
        return json!({"ok": true, "op": "reply"});
    }
    if session.rv_send(&message) {
        json!({"ok": true, "op": "reply"})
    } else {
        refused
    }
}

fn version_newer(a: &str, b: &str) -> bool {
    let parse = |version: &str| -> Option<Vec<u64>> {
        version.split(['-', '+']).next()?.split('.').map(|part| part.parse().ok()).collect()
    };
    matches!((parse(a), parse(b)), (Some(a), Some(b)) if a > b)
}

fn stale_respawn_refusal(state: &Map<String, Value>, adopted_recently: bool) -> Option<&'static str> {
    let settled = matches!(state.get("state").and_then(Value::as_str), Some("done" | "failed" | "stopped"));
    if !settled && adopted_recently {
        return Some("busy");
    }
    if settled {
        return Some("settled");
    }
    if state.get("tempo").and_then(Value::as_str) != Some("idle") {
        return Some("busy");
    }
    crate::bg::in_flight_holds(state).then_some("inflight")
}

fn respawn_if_idle_stale(session: &Arc<Session>) -> Value {
    let outcome = |respawned: bool, reason: &str| {
        if respawned {
            json!({"respawned": true})
        } else {
            json!({"respawned": false, "reason": reason})
        }
    };
    if session.exec.is_some() {
        return outcome(false, "not-stale");
    }
    if session.upgrading.load(Ordering::SeqCst) {
        return outcome(false, "in-progress");
    }
    if session.ended.load(Ordering::SeqCst) {
        return outcome(false, "no-state");
    }
    // A worker newer than the service is never downgraded.
    if !session.cli_version.is_empty() && version_newer(&session.cli_version, crate::VERSION) {
        return outcome(false, "not-stale");
    }
    if held_on_gateway(session) || held_on_sign_in(session) {
        return outcome(false, "not-stale");
    }
    if session.inner.lock().is_ok_and(|inner| !inner.viewers.is_empty()) {
        return outcome(false, "attached");
    }
    if !needs_respawn(session) {
        return outcome(false, "not-stale");
    }
    if session.last_input.lock().is_ok_and(|at| at.is_some_and(|at| at.elapsed() < RECENT_INPUT)) {
        return outcome(false, "busy");
    }
    let Some(state) = job_state(&session.short) else {
        return outcome(false, "no-state");
    };
    if let Some(reason) = stale_respawn_refusal(&state, session.adopted_at.is_some_and(|at| at.elapsed() < RECENT_ADOPT)) {
        return outcome(false, reason);
    }
    if session.upgrading.swap(true, Ordering::SeqCst) {
        return outcome(false, "in-progress");
    }
    let asked = session.rv_send(&json!({"type": "shutdown"}));
    debug(&format!("[bg] {} restarting on this build (worker {}, rendezvous {})", session.short, session.cli_version, if asked { "asked" } else { "absent" }));
    let session = session.clone();
    std::thread::spawn(move || {
        std::thread::sleep(UPGRADE_GRACE);
        // Still running past the grace period: end it.
        if !session.ended.load(Ordering::SeqCst) {
            session.signal(crate::platform::SIGTERM);
        }
    });
    outcome(true, "")
}

#[derive(Debug, PartialEq)]
enum Retire {
    Keep(&'static str),
    Retire { cause: &'static str, idle_ms: i64, delete: bool },
}

struct RetireAsk {
    idle: Duration,
    bridged: Duration,
    /// The wait for a finished (done, failed or stopped) session; the other
    /// waits apply to everything else.
    finished: Duration,
    shed_monitoring_only: bool,
    empty_at_quit: bool,
}

fn date_ms(state: &Map<String, Value>, key: &str) -> Option<i64> {
    let text = state.get(key)?.as_str()?;
    chrono::DateTime::parse_from_rfc3339(text).ok().map(|date| date.timestamp_millis())
}

fn retire_verdict(state: &Map<String, Value>, source: &str, exec: bool, stale: bool, ask: &RetireAsk, now_ms: i64) -> Retire {
    let text = |key: &str| state.get(key).and_then(Value::as_str).unwrap_or_default();
    let present = |key: &str| state.get(key).is_some_and(|value| !value.is_null() && value != &Value::Bool(false) && value.as_str() != Some(""));
    let flight = state.get("inFlight").filter(|flight| !flight.is_null());
    let number = |key: &str| flight.and_then(|flight| flight.get(key)).and_then(Value::as_i64);
    let kinds: Vec<&str> = flight.and_then(|flight| flight.get("kinds")).and_then(Value::as_array)
        .map(|kinds| kinds.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    let (state_name, tempo) = (text("state"), text("tempo"));
    if source != "shell" && !present("name") && !present("intent") && !present("worktreePath")
        && text("template") == "bg" && state_name == "working" && tempo == "blocked" && number("tasks").unwrap_or(0) <= 0
    {
        let (created, updated) = (date_ms(state, "createdAt"), date_ms(state, "updatedAt"));
        let since = match (updated, created) {
            (Some(updated), Some(created)) if updated > created => Some(updated),
            _ => created,
        };
        let idle = since.map(|since| now_ms - since);
        if ask.empty_at_quit {
            // An empty session quit from the agents view goes at once,
            // unless it took work after all.
            if present("bridgeSessionId") {
                return Retire::Keep("bridged");
            }
            if number("tasks") != Some(0) || number("queued") != Some(0) {
                return Retire::Keep("inflight");
            }
            if text("needs") != crate::bg::NEEDS_PROMPT || state.get("queuedPrompt").is_some_and(|prompt| !prompt.is_null()) {
                return Retire::Keep("not-empty");
            }
        } else if idle.is_some_and(|idle| idle < EMPTY_IDLE_GRACE_MS) {
            return Retire::Keep("empty-idle-grace");
        }
        let cause = if ask.empty_at_quit { "empty-quit" } else { "empty-idle" };
        return Retire::Retire { cause, idle_ms: idle.unwrap_or(0), delete: true };
    }
    if ask.empty_at_quit {
        return Retire::Keep("not-empty");
    }
    let settled = matches!(state_name, "done" | "failed" | "stopped") && tempo != "active";
    let lineage = state.get("interactiveLineage") == Some(&Value::Bool(true));
    let parked_fork = state_name == "working" && tempo == "blocked" && text("needs") == crate::bg::NEEDS_PROMPT && lineage;
    let resting = settled || (!exec && (tempo == "idle" || (state_name == "blocked" && tempo == "blocked") || parked_fork));
    let updated = date_ms(state, "updatedAt");
    let asks_user = tempo == "blocked" && state_name != "blocked" && state.get("needs").is_some_and(|needs| !needs.is_null())
        && text("needs") != crate::bg::NEEDS_PROMPT;
    let drainable = number("drainableMonitors").unwrap_or(0);
    let abandoned = stale && !exec && tempo != "active" && !asks_user && !present("routine")
        && number("tasks").unwrap_or(0) - drainable == 0 && number("queued").unwrap_or(0) == 0
        && !kinds.contains(&"session_cron")
        && updated.is_some_and(|updated| updated < now_ms - crate::bg::ABANDONED_WORKER_MS);
    if !resting && !abandoned {
        return Retire::Keep("not-settled");
    }
    let shed = if ask.shed_monitoring_only || abandoned { drainable } else { 0 };
    let kinds: Vec<&str> = kinds.into_iter().filter(|kind| *kind != "artifact_watch" || shed == 0).collect();
    let leftovers = settled && !kinds.is_empty() && kinds.iter().all(|kind| crate::bg::LEFTOVER_KINDS.contains(kind));
    let missing = if abandoned && !lineage { 0 } else { 1 };
    if number("queued").unwrap_or(missing) > 0 || (number("tasks").unwrap_or(missing) - shed > 0 && !leftovers) {
        return Retire::Keep("inflight");
    }
    if kinds.contains(&"session_cron") {
        return Retire::Keep("session-cron");
    }
    if present("routine") {
        return Retire::Keep("routine");
    }
    let own = if settled { ask.finished } else { ask.idle };
    let wait = if present("bridgeSessionId") { own.max(ask.bridged) } else { own }.as_millis() as i64;
    let idle = match updated.map(|updated| now_ms - updated) {
        Some(idle) if idle != 0 && idle >= wait => idle,
        _ => return Retire::Keep("grace"),
    };
    let counted = number("tasks").is_some() && number("queued").is_some();
    let cause = if !resting || !counted || (!ask.shed_monitoring_only && shed > 0) {
        "abandoned-stale"
    } else if settled {
        "settled"
    } else {
        "idle-prompt"
    };
    Retire::Retire { cause, idle_ms: idle, delete: false }
}

fn recordless_verdict(source: &str, created_ms: i64, ask: &RetireAsk, now_ms: i64) -> Retire {
    let age = now_ms - created_ms;
    if !ask.empty_at_quit && source == "spare" && age > ask.idle.as_millis() as i64 {
        return Retire::Retire { cause: "stale-spare", idle_ms: age, delete: false };
    }
    Retire::Keep("no-state")
}

fn retire_if_settled(session: &Arc<Session>, ask: &RetireAsk, pins: &[String]) -> Retire {
    let transitioning = session.upgrading.load(Ordering::SeqCst)
        || session.retiring.lock().map_or(true, |retiring| retiring.is_some())
        || session.host_pid.load(Ordering::SeqCst) == 0;
    if transitioning {
        return Retire::Keep("in-progress");
    }
    if session.ended.load(Ordering::SeqCst) {
        return Retire::Keep("no-state");
    }
    if session.inner.lock().map_or(true, |inner| !inner.viewers.is_empty()) {
        return Retire::Keep("attached");
    }
    if pins.contains(&session.short) {
        return Retire::Keep("pinned");
    }
    if session.adopted_at.is_some_and(|at| at.elapsed() < RECENT_ADOPT) {
        return Retire::Keep("recent-adopt");
    }
    if session.last_input.lock().is_ok_and(|at| at.is_some_and(|at| at.elapsed() < ask.idle)) {
        return Retire::Keep("recent-input");
    }
    let now = now_ms() as i64;
    let verdict = match job_state(&session.short) {
        Some(state) => {
            let stale = !session.cli_version.is_empty() && session.cli_version != crate::VERSION
                && !version_newer(&session.cli_version, crate::VERSION);
            retire_verdict(&state, &session.source, session.exec.is_some(), stale, ask, now)
        }
        None => {
            let created = session.dispatch.get("createdAt").and_then(Value::as_i64).unwrap_or(session.started_at as i64);
            recordless_verdict(&session.source, created, ask, now)
        }
    };
    if let Retire::Retire { delete, .. } = verdict {
        match session.retiring.lock() {
            Ok(mut retiring) if retiring.is_none() => *retiring = Some(delete),
            _ => return Retire::Keep("in-progress"),
        }
        if !session.rv_send(&json!({"type": "shutdown"})) {
            session.signal(crate::platform::SIGTERM);
        } else {
            let session = session.clone();
            std::thread::spawn(move || {
                std::thread::sleep(UPGRADE_GRACE);
                if !session.ended.load(Ordering::SeqCst) {
                    session.signal(crate::platform::SIGTERM);
                }
            });
        }
    }
    verdict
}

fn note_retired(session: &Session, verdict: &Retire, why: &str) -> bool {
    let Retire::Retire { cause, idle_ms, .. } = verdict else { return false };
    let minutes = (*idle_ms as f64 / 60_000.0).round() as i64;
    let idle = if minutes >= 120 { format!("{}h", (minutes as f64 / 60.0).round() as i64) } else { format!("{minutes}m") };
    let stale = !session.cli_version.is_empty() && session.cli_version != crate::VERSION;
    let worker = if stale {
        let known = session.cli_version.split(['-', '+']).next().is_some_and(|core| core.split('.').all(|part| part.parse::<u64>().is_ok()));
        format!(", worker {} (daemon {})", if known { session.cli_version.as_str() } else { "unrecognized" }, crate::VERSION)
    } else {
        String::new()
    };
    let why = if why.is_empty() { String::new() } else { format!(" [{why}]") };
    log(&format!("bg retire {}: {cause}, idle {idle}{worker}{why}", session.short));
    true
}

fn retire_if_empty(service: &Service, session: &Arc<Session>) -> bool {
    let since = now_ms().saturating_sub(service.last_sweep_ms.load(Ordering::SeqCst));
    if since > 2 * STALE_SWEEP.as_millis() as u64 {
        log(&format!(
            "bg retire-if-empty {}: kept for now, the last retire sweep was {}s ago (host slept?); the next sweep decides",
            session.short,
            (since as f64 / 1000.0).round() as u64
        ));
        return false;
    }
    let pins = crate::bg::load_pins().unwrap_or_default();
    let ask = RetireAsk { idle: RETIRE_IDLE, bridged: RETIRE_IDLE, finished: RETIRE_IDLE, shed_monitoring_only: false, empty_at_quit: true };
    let deadline = Instant::now() + RETIRE_IF_EMPTY_WAIT;
    let mut verdict = retire_if_settled(session, &ask, &pins);
    while verdict == Retire::Keep("in-progress") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        verdict = retire_if_settled(session, &ask, &pins);
    }
    match verdict {
        Retire::Keep(reason) => {
            log(&format!("bg retire-if-empty {}: kept ({reason})", session.short));
            false
        }
        retired => note_retired(session, &retired, ""),
    }
}

const RETIRE_IF_EMPTY_WAIT: Duration = Duration::from_millis(1000);

fn sibling_build(exe: &Path, versions: Option<&Path>, version: &str) -> Option<PathBuf> {
    static VERSION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^[0-9A-Za-z.+_-]{1,100}$").expect("valid regex"));
    if !VERSION.is_match(version) || version.starts_with('.') {
        return None;
    }
    if let Some(versions) = versions.filter(|versions| exe.starts_with(versions) && exe != *versions) {
        return Some(versions.join(version));
    }
    let dir = exe.parent()?;
    let cask = dir.parent()?;
    (cask.parent()?.file_name()? == "Caskroom" && dir.file_name()? == crate::VERSION).then(|| cask.join(version).join(exe.file_name().unwrap_or_default()))
}

fn build_deleted(version: &str) -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    let versions = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|home| home.join(".local").join("share")))
        .map(|data| data.join("claude").join("versions"));
    sibling_build(&exe, versions.as_deref(), version)
        .is_some_and(|build| std::fs::metadata(&build).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound))
}

/// The lease label an agents view holds while it is open (2.1.337 `KJr`).
pub(crate) const AGENTS_VIEW_LEASE: &str = "claude agents";

fn agents_view_open(leases: &HashMap<u64, Value>) -> bool {
    leases.values().any(|client| client.get("label").and_then(Value::as_str) == Some(AGENTS_VIEW_LEASE))
}

/// The periodic sweep's waits: low memory shortens every one of them, and an
/// open agents view keeps finished sessions ready for longer.
fn sweep_ask(low: bool, agents_view_open: bool) -> RetireAsk {
    if low {
        return RetireAsk {
            idle: RETIRE_IDLE_LOW_MEMORY,
            bridged: RETIRE_IDLE_LOW_MEMORY,
            finished: RETIRE_IDLE_LOW_MEMORY,
            shed_monitoring_only: false,
            empty_at_quit: false,
        };
    }
    let finished = if agents_view_open { RETIRE_FINISHED_VIEW_OPEN } else { RETIRE_IDLE };
    RetireAsk { idle: RETIRE_IDLE, bridged: RETIRE_LONG, finished, shed_monitoring_only: false, empty_at_quit: false }
}

fn retire_sweep(sessions: &[Arc<Session>], agents_view_open: bool) {
    let low = crate::daemon::memory::low_memory();
    let pins = crate::bg::load_pins().unwrap_or_default();
    let ask = sweep_ask(low, agents_view_open);
    let orphaned = RetireAsk {
        idle: RETIRE_IDLE_LOW_MEMORY,
        bridged: RETIRE_IDLE_LOW_MEMORY,
        finished: RETIRE_IDLE_LOW_MEMORY,
        shed_monitoring_only: false,
        empty_at_quit: false,
    };
    let why = if low { "low memory" } else { "" };
    let mut retired = sessions
        .iter()
        .filter(|session| {
            let gateway = held_on_gateway(session);
            if (gateway || held_on_sign_in(session)) && build_deleted(&session.cli_version) {
                let why = format!("kept on its {}; its build was deleted", if gateway { "gateway" } else { "sign-in" });
                return note_retired(session, &retire_if_settled(session, &orphaned, &[]), &why);
            }
            note_retired(session, &retire_if_settled(session, &ask, &pins), why)
        })
        .count();
    if low && retired == 0 && crate::daemon::memory::low_memory() {
        let shed = RetireAsk { idle: RETIRE_LONG, bridged: RETIRE_LONG, finished: RETIRE_LONG, shed_monitoring_only: true, empty_at_quit: false };
        retired += sessions.iter()
            .filter(|session| note_retired(session, &retire_if_settled(session, &shed, &pins), "low memory, monitoring only"))
            .count();
    }
    if low && retired == 0 && crate::daemon::memory::low_memory() {
        let pinned: Vec<&Arc<Session>> = sessions.iter().filter(|session| pins.contains(&session.short)).collect();
        if !pinned.is_empty() {
            log("bg: low memory persists after shedding non-pinned \u{2014} retiring pinned settled workers as a last resort");
            for session in pinned {
                note_retired(session, &retire_if_settled(session, &ask, &[]), "low memory, pinned");
            }
        }
    }
}

fn retire_before_dispatch(service: &Arc<Service>, short: &str) {
    let (low, level) = crate::daemon::memory::status();
    let sessions: Vec<Arc<Session>> = service.sessions.lock().map(|sessions| sessions.values().cloned().collect()).unwrap_or_default();
    if !low || sessions.is_empty() {
        return;
    }
    let pressure = match level {
        Some(level) => format!("macOS memorystatus pressure level {level}"),
        None => format!("{}MB free", crate::daemon::memory::free_mb()),
    };
    log(&format!("bg: low memory ({pressure}) \u{2014} retiring settled workers before spawning {short}"));
    std::thread::spawn(move || {
        let pins = crate::bg::load_pins().unwrap_or_default();
        let ask = RetireAsk {
            idle: RETIRE_IDLE_LOW_MEMORY,
            bridged: RETIRE_IDLE_LOW_MEMORY,
            finished: RETIRE_IDLE_LOW_MEMORY,
            shed_monitoring_only: false,
            empty_at_quit: false,
        };
        for session in &sessions {
            note_retired(session, &retire_if_settled(session, &ask, &pins), "low memory");
        }
    });
}

fn subscribe(session: Arc<Session>, request: &Map<String, Value>, mut stream: UnixStream) {
    let tail = request.get("tail").and_then(Value::as_u64).unwrap_or(200) as usize;
    let snapshot = json!({"type": "snapshot", "record": session.record(), "streamTail": session.tail(tail)});
    {
        let Ok(mut inner) = session.inner.lock() else { return };
        // The snapshot goes out first; the stream follows it in order.
        let Some(subscriber) = stream.try_clone().ok().and_then(Outlet::new) else { return };
        subscriber.send(format!("{snapshot}\n").as_bytes(), true);
        inner.subscribers.push(subscriber);
    }
    let mut buffer = [0u8; 1024];
    while matches!(stream.read(&mut buffer), Ok(read) if read > 0) {}
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn attach(session: Arc<Session>, request: &Map<String, Value>, mut stream: UnixStream, rest: Vec<u8>) {
    let attach_id = request.get("attachId").and_then(Value::as_str).unwrap_or_default().to_string();
    let (cols, rows) = (
        dimension(request, "cols", DEFAULT_SIZE.0),
        dimension(request, "rows", DEFAULT_SIZE.1),
    );
    let caps = request.get("caps").filter(|caps| caps.is_object()).cloned().unwrap_or(Value::Null);
    let Ok(viewer) = stream.try_clone() else {
        return;
    };
    let focus_reporting = {
        let Ok(mut inner) = session.inner.lock() else { return };
        let state = inner.patch.get("state").and_then(Value::as_str).unwrap_or("running").to_string();
        let tempo = inner.patch.get("tempo").and_then(Value::as_str).unwrap_or("active").to_string();
        let stale = !session.cli_version.is_empty() && session.cli_version != crate::VERSION;
        let ack = json!({
            "ok": true,
            "op": "attach",
            "decModes": inner.modes.on,
            "via": session.via,
            "booting": false,
            "tempo": tempo,
            "state": state,
            "cached": false,
            "stale": stale,
            "workerCliVersion": session.cli_version,
        });
        // The acknowledgement goes out before any output can follow it.
        let Some(outlet) = Outlet::new(viewer) else { return };
        outlet.send(format!("{ack}\n").as_bytes(), false);
        // A Claude Code session's output waits for its repaint; a command's
        // is shown as it comes.
        let held = session.exec.is_none().then(Held::default);
        inner.viewers.push(Viewer { attach_id: attach_id.clone(), outlet, caps: caps.clone(), held, ticking: false, seen_output: false });
        inner.modes.on.contains(&1004)
    };
    session.note_input();
    if focus_reporting {
        session.to_host_data(FOCUS_IN);
    }
    session.rv_send(&json!({"type": "attacher-caps", "caps": caps}));
    // The session repaints the whole screen for the newcomer: a size change
    // does it, and so does a repaint request when the size already fits.
    session.repaint_for(cols, rows);
    if session.exec.is_none() {
        let watched = session.clone();
        let holding_frame = request.get("holdingFrame") == Some(&Value::Bool(true));
        let id = attach_id.clone();
        std::thread::spawn(move || watch_first_paint(&watched, &id, holding_frame));
    }
    if !rest.is_empty() {
        session.write_input(&rest);
    }
    let mut buffer = [0u8; 8192];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => session.write_input(&buffer[..read]),
        }
    }
    session.drop_viewer(&attach_id);
}

const FIRST_PAINT: Duration = Duration::from_millis(500);
const STALL_TICK: Duration = Duration::from_millis(1000);
const STALL_RESTARTS: u64 = 2;

fn stall_ticks() -> u64 {
    use crate::tui::agents_panel as panel;
    let flag = crate::config::growthbook_feature("tengu_bg_attach_stall_ms").and_then(|value| value.as_f64()).map(|ms| ms.max(0.0) as u64);
    let launcher = crate::bg_env::process_wrapper().is_ok_and(|argv| !argv.is_empty());
    panel::stall_ticks(panel::attach_stall_ms(flag, launcher))
}

fn watch_first_paint(session: &Arc<Session>, attach_id: &str, holding_frame: bool) {
    std::thread::sleep(FIRST_PAINT);
    if !session.first_paint(attach_id, holding_frame) {
        return;
    }
    let ticks = stall_ticks();
    let mut stalled = 0u64;
    let mut last = Instant::now();
    let mut was_booting = session.booting();
    loop {
        std::thread::sleep(STALL_TICK);
        if !session.still_ticking(attach_id) {
            return;
        }
        if last.elapsed() > STALL_TICK * 3 {
            stalled = 0;
        }
        last = Instant::now();
        let booting = session.booting();
        stalled = if booting || was_booting { 0 } else { stalled + 1 };
        was_booting = booting;
        if ticks > 0 && stalled >= ticks && !session.killed.load(Ordering::SeqCst) && !session.ended.load(Ordering::SeqCst) {
            session.stalled(attach_id);
            return;
        }
        let (cols, rows) = session.size();
        session.repaint_for(cols, rows);
    }
}

impl Session {
    fn repaint_for(&self, cols: u16, rows: u16) {
        if self.size() != (cols, rows) {
            self.resize(cols, rows);
            self.rv_send(&json!({"type": "repaint"}));
        } else if !self.rv_send(&json!({"type": "repaint"})) {
            self.resize(cols, rows.saturating_add(1));
            std::thread::sleep(Duration::from_millis(30));
            self.resize(cols, rows);
        }
    }

    fn first_paint(&self, attach_id: &str, holding_frame: bool) -> bool {
        let Ok(mut inner) = self.inner.lock() else { return false };
        let state = inner.patch.get("state").and_then(Value::as_str).unwrap_or("running").to_string();
        let Some(index) = inner.viewers.iter().position(|viewer| viewer.attach_id == attach_id) else { return false };
        let viewer = &mut inner.viewers[index];
        let silent = viewer.held.as_ref().is_some_and(|held| held.bytes == 0);
        let keep_frame = silent && holding_frame;
        let mut alive = keep_frame || viewer.release();
        if silent {
            if !keep_frame {
                alive = alive && viewer.write(status_screen(crate::tui::agents_panel::waiting_line(&state)).as_bytes());
            }
            viewer.ticking = true;
        }
        if !alive {
            inner.viewers.remove(index);
            return false;
        }
        silent
    }

    fn still_ticking(&self, attach_id: &str) -> bool {
        self.inner.lock().is_ok_and(|inner| inner.viewers.iter().any(|viewer| viewer.attach_id == attach_id && viewer.ticking))
    }

    fn booting(&self) -> bool {
        !self.ended.load(Ordering::SeqCst)
            && (self.upgrading.load(Ordering::SeqCst)
                || self.pending.lock().is_ok_and(|pending| pending.is_some())
                || !self.ready.load(Ordering::SeqCst))
    }

    fn stalled(&self, attach_id: &str) {
        use crate::tui::agents_panel as panel;
        let restarts = self.dispatch.get("attachStallRespawns").and_then(Value::as_u64).unwrap_or(0);
        let tab = {
            let Ok(inner) = self.inner.lock() else { return };
            inner.viewers.iter().find(|viewer| viewer.attach_id == attach_id).and_then(|viewer| viewer.caps.get("sessionTabs")).and_then(Value::as_str).map(str::to_string)
        };
        let tell = |text: &str| {
            if let Ok(inner) = self.inner.lock() {
                if let Some(viewer) = inner.viewers.iter().find(|viewer| viewer.attach_id == attach_id) {
                    viewer.write(text.as_bytes());
                }
            }
        };
        if restarts >= STALL_RESTARTS {
            let job = crate::config::config_dir().join("jobs").join(&self.short);
            let detail = panel::keeps_stalling_detail(&self.short, &job.display().to_string());
            tell(&format!("{}{}", status_screen(panel::KEEPS_STALLING), detach_with(&panel::coded_error("ESTALLED", tab.as_deref(), &detail))));
            if !self.killed.load(Ordering::SeqCst) {
                if let Ok(mut forced) = self.forced_end.lock() {
                    *forced = Some("session keeps stalling at startup".into());
                }
                self.signal(crate::platform::SIGKILL);
            }
            return;
        }
        tell(&status_screen(panel::NOT_RESPONDING_RESTARTING));
        // Only a session that has written nothing since the viewer came is
        // restarted; it comes back resuming its conversation.
        let silent = self.inner.lock().is_ok_and(|inner| inner.viewers.iter().any(|viewer| viewer.attach_id == attach_id && !viewer.seen_output));
        if silent && !self.upgrading.load(Ordering::SeqCst) && !self.stall_restart.swap(true, Ordering::SeqCst) {
            debug(&format!("[bg] {} stalled at startup, restarting it (attempt {restarts})", self.short));
            self.signal(crate::platform::SIGTERM);
        }
        tell(&detach_with(&panel::coded_error("ERESPAWNING", tab.as_deref(), "worker stalled, restarting")));
    }

    fn record(&self) -> Value {
        let patch = self.inner.lock().map(|inner| inner.patch.clone()).unwrap_or_default();
        let field = |key: &str, fallback: &str| patch.get(key).cloned().unwrap_or_else(|| Value::from(fallback));
        let seed = self.dispatch.get("seed");
        let mut record = json!({
            "short": self.short,
            "nonce": self.nonce,
            "sessionId": self.session_id,
            "pid": self.host_pid.load(Ordering::SeqCst),
            "attempt": self.attempt.load(Ordering::SeqCst),
            "startedAt": self.started_at,
            "createdAt": self.dispatch.get("createdAt").cloned().unwrap_or(Value::Null),
            "cwd": self.cwd,
            "backend": "daemon",
            "tempo": field("tempo", "active"),
            "state": field("state", "running"),
            "detail": field("detail", ""),
            "intent": seed.and_then(|seed| seed.get("intent")).cloned().unwrap_or_else(|| json!("")),
            "cliVersion": self.cli_version,
            "source": self.source,
        });
        if let Some(record) = record.as_object_mut() {
            if let Some(name) = seed.and_then(|seed| seed.get("name")).filter(|name| !name.is_null()) {
                record.insert("name".into(), name.clone());
            }
            if let Some(path) = self.dispatch.get("worktree").and_then(|worktree| worktree.get("path")) {
                record.insert("worktreePath".into(), path.clone());
            }
            if let Some(needs) = patch.get("needs") {
                record.insert("needs".into(), needs.clone());
            }
            if record.get("createdAt") == Some(&Value::Null) {
                record.remove("createdAt");
            }
        }
        record
    }

    fn state(&self) -> String {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| inner.patch.get("state").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| "running".into())
    }

    fn greet(&self, greeting: &bg_host::Greeting) {
        self.output(&greeting.replay);
        if let Some(pid) = greeting.repl_pid {
            crate::bg::record_worker(&self.short, pid, &process_identity(pid).unwrap_or_default());
        }
    }

    fn tail(&self, count: usize) -> Vec<String> {
        let Ok(inner) = self.inner.lock() else { return Vec::new() };
        let skip = inner.tail.len().saturating_sub(count);
        inner.tail.iter().skip(skip).cloned().collect()
    }

    fn size(&self) -> (u16, u16) {
        self.inner.lock().map(|inner| inner.size).unwrap_or(DEFAULT_SIZE)
    }

    fn has_viewer(&self, attach_id: &str) -> bool {
        !attach_id.is_empty()
            && self.inner.lock().is_ok_and(|inner| inner.viewers.iter().any(|viewer| viewer.attach_id == attach_id))
    }

    fn drop_viewer(&self, attach_id: &str) {
        let remaining = {
            let Ok(mut inner) = self.inner.lock() else { return };
            inner.viewers.retain(|viewer| viewer.attach_id != attach_id);
            inner.viewers.last().map(|viewer| viewer.caps.clone())
        };
        let caps = match remaining {
            Some(Value::Object(mut caps)) => {
                caps.remove("systemTheme");
                Value::Object(caps)
            }
            Some(_) => Value::Null,
            None => {
                if self.inner.lock().is_ok_and(|inner| inner.modes.on.contains(&1004)) {
                    self.to_host_data(FOCUS_OUT);
                }
                Value::Null
            }
        };
        self.rv_send(&json!({"type": "attacher-caps", "caps": caps}));
    }

    fn note_input(&self) {
        if let Ok(mut at) = self.last_input.lock() {
            *at = Some(Instant::now());
        }
    }

    fn to_host(&self, kind: u8, payload: &[u8]) {
        if let Ok(mut host) = self.host.lock() {
            if let Some(stream) = host.as_mut() {
                if bg_host::write_frame(stream, kind, payload).is_err() {
                    *host = None;
                }
            }
        }
    }

    fn to_host_control(&self, message: &Value) {
        self.to_host(CONTROL, message.to_string().as_bytes());
    }

    fn to_host_data(&self, bytes: &[u8]) {
        for chunk in bytes.chunks(bg_host::MAX_PAYLOAD - 1) {
            self.to_host(DATA, chunk);
        }
    }

    fn rv_send(&self, message: &Value) -> bool {
        let Ok(mut rv) = self.rv.lock() else { return false };
        let Some(stream) = rv.as_mut() else { return false };
        if stream.write_all(format!("{message}\n").as_bytes()).is_ok() {
            true
        } else {
            *rv = None;
            false
        }
    }

    fn resize(&self, cols: u16, rows: u16) {
        self.to_host_control(&json!({"t": "resize", "cols": cols, "rows": rows}));
        if let Ok(mut inner) = self.inner.lock() {
            inner.size = (cols, rows);
        }
    }

    fn write_input(&self, bytes: &[u8]) {
        self.note_input();
        self.to_host_data(bytes);
    }

    fn type_text(&self, text: &str) {
        let pasting = self.inner.lock().is_ok_and(|inner| inner.modes.on.contains(&2004));
        let body = if pasting { format!("\x1b[200~{text}\x1b[201~") } else { text.to_string() };
        self.to_host_data(body.as_bytes());
        std::thread::sleep(Duration::from_millis(10));
        self.to_host_data(b"\r");
    }

    fn signal(&self, signal: i32) {
        let sig = if signal == crate::platform::SIGKILL { "SIGKILL" } else { "SIGTERM" };
        self.to_host_control(&json!({"t": "kill", "sig": sig}));
    }

    fn output(&self, bytes: &[u8]) -> bool {
        let Ok(mut inner) = self.inner.lock() else { return false };
        let fingerprint = |modes: &[u32]| modes.iter().fold(modes.len() as u64, |acc, &mode| acc.wrapping_mul(1_000_003) ^ u64::from(mode));
        let before = fingerprint(&inner.modes.on);
        inner.modes.feed(&bytes.iter().map(|&byte| byte as char).collect::<String>());
        let changed = fingerprint(&inner.modes.on) != before;
        let mut pending = std::mem::take(&mut inner.partial);
        pending.extend_from_slice(bytes);
        let complete = match std::str::from_utf8(&pending) {
            Ok(_) => pending.len(),
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            Err(_) => pending.len(),
        };
        let text = String::from_utf8_lossy(&pending[..complete]).into_owned();
        inner.partial = pending[complete..].to_vec();
        if !text.is_empty() {
            inner.tail_bytes += text.len();
            inner.tail.push_back(text.clone());
            while inner.tail.len() > TAIL_CHUNKS || inner.tail_bytes > TAIL_BYTES {
                let Some(old) = inner.tail.pop_front() else { break };
                inner.tail_bytes -= old.len();
            }
            let line = format!("{}\n", json!({"type": "stream", "line": text}));
            inner.subscribers.retain(|subscriber| subscriber.send(line.as_bytes(), true));
        }
        let modes: String = if inner.viewers.iter().any(|viewer| viewer.held.is_some()) {
            inner.modes.on.iter().map(|mode| format!("\x1b[?{mode}h")).collect()
        } else {
            String::new()
        };
        inner.viewers.retain_mut(|viewer| viewer.deliver(bytes, &modes));
        changed
    }

    fn broadcast_state(&self, patch: &Map<String, Value>) {
        let patch: Map<String, Value> = patch
            .iter()
            .filter(|(key, value)| STATE_KEYS.contains(&key.as_str()) && (value.is_string() || value.is_null()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        self.apply_patch(patch);
    }

    fn apply_patch(&self, patch: Map<String, Value>) {
        let Ok(mut inner) = self.inner.lock() else { return };
        for (key, value) in patch.iter().filter(|(key, _)| STATE_KEYS.contains(&key.as_str())) {
            inner.patch.insert(key.clone(), value.clone());
        }
        let line = format!("{}\n", json!({"type": "state", "patch": patch}));
        inner.subscribers.retain(|subscriber| subscriber.send(line.as_bytes(), true));
    }

    fn close_all(&self, outcome: &str) {
        if let Ok(mut rv) = self.rv.lock() {
            if let Some(stream) = rv.take() {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        }
        let Ok(mut inner) = self.inner.lock() else { return };
        let line = format!("{}\n", json!({"type": "settled", "outcome": outcome}));
        for subscriber in inner.subscribers.drain(..) {
            subscriber.send(line.as_bytes(), true);
            subscriber.finish();
        }
        for viewer in inner.viewers.drain(..) {
            viewer.outlet.finish();
        }
    }
}

fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn connect_host(socket: &Path, auth: &str) -> Result<(UnixStream, bg_host::Greeting), String> {
    let (stream, greeting) = bg_host::connect(socket, auth)?;
    if !greeting.stderr.is_empty() {
        debug(&format!("[bg-pty] pre-connect stderr:\n{}", greeting.stderr));
    }
    Ok((stream, greeting))
}

fn follow_host(service: &Arc<Service>, session: Arc<Session>, stream: UnixStream) {
    let Ok(writer) = stream.try_clone() else { return };
    let _ = writer.set_write_timeout(Some(Duration::from_secs(5)));
    if let Ok(mut host) = session.host.lock() {
        *host = Some(writer);
    }
    let service = service.clone();
    std::thread::spawn(move || {
        let mut stream = stream;
        let mut exit = None;
        while let Ok((kind, payload)) = bg_host::read_frame(&mut stream) {
            if kind == DATA {
                if let Some(tracker) = &session.exec {
                    tracker.feed(&String::from_utf8_lossy(&payload));
                }
                if session.output(&payload) {
                    save_records(&service);
                }
                continue;
            }
            let message = serde_json::from_slice::<Value>(&payload).unwrap_or(Value::Null);
            match bg_host::control_type(&message) {
                "exit" => {
                    exit = Some(message);
                    break;
                }
                "ping" => session.to_host_control(&json!({"t": "pong"})),
                "auth-required" => debug(&format!(
                    "[bg-pty] {}: host rejected auth token \u{2014} roster ptyAuth poisoned; input is dead until the worker is re-keyed",
                    session.short
                )),
                _ => {}
            }
        }
        if service.stopping.load(Ordering::SeqCst) && service.leave_hosts.load(Ordering::SeqCst) {
            return;
        }
        if exit.is_none() {
            let crash = bg_host::take_breadcrumb(&session.socket);
            if !crash.is_empty() {
                debug(&format!("[bg-pty] host crash: {crash}"));
            }
        }
        finish_session(&service, &session, exit.as_ref());
    });
}

fn connect_rv(service: &Arc<Service>, session: Arc<Session>) {
    if session.exec.is_some() || session.rv_auth.is_empty() || session.rv_socket.as_os_str().is_empty() {
        return;
    }
    let uid = service.uid;
    std::thread::spawn(move || {
        let mut failures = 0usize;
        while !session.ended.load(Ordering::SeqCst) {
            let connected = daemon_client::connect_trusted(&session.rv_socket, uid).ok().and_then(|stream| {
                let hello = json!({"proto": 1, "role": "supervisor", "supervisorPid": std::process::id(), "auth": session.rv_auth});
                let mut writer = stream.try_clone().ok()?;
                let _ = writer.set_write_timeout(Some(Duration::from_secs(5)));
                writer.write_all(format!("{hello}\n").as_bytes()).ok()?;
                Some((stream, writer))
            });
            let Some((stream, writer)) = connected else {
                if failures >= RV_ATTEMPTS {
                    debug(&format!("[bg-rv] {}: {failures} connect attempts failed \u{2014} giving up", session.rv_socket.display()));
                    return;
                }
                std::thread::sleep(Duration::from_millis(RV_BACKOFF_MS[failures.min(RV_BACKOFF_MS.len() - 1)]));
                failures += 1;
                continue;
            };
            failures = 0;
            session.rv_rejected.store(false, Ordering::SeqCst);
            session.ready.store(true, Ordering::SeqCst);
            if let Ok(mut rv) = session.rv.lock() {
                *rv = Some(writer);
            }
            let caps = session.inner.lock().ok().and_then(|inner| inner.viewers.last().map(|viewer| viewer.caps.clone()));
            if let Some(caps) = caps {
                session.rv_send(&json!({"type": "attacher-caps", "caps": caps}));
            }
            follow_rv(&session, stream);
            if let Ok(mut rv) = session.rv.lock() {
                *rv = None;
            }
            std::thread::sleep(Duration::from_millis(RV_BACKOFF_MS[0]));
        }
    });
}

fn follow_rv(session: &Session, mut stream: UnixStream) {
    let mut pending = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        pending.extend_from_slice(&chunk[..read]);
        while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            let Ok(message) = serde_json::from_slice::<Value>(&line[..line.len() - 1]) else { continue };
            match message.get("type").and_then(Value::as_str) {
                Some("state") => {
                    if let Some(patch) = message.get("patch").and_then(Value::as_object) {
                        session.broadcast_state(patch);
                    }
                }
                Some(kind @ ("auth-rejected" | "reply-rejected")) => {
                    session.rv_rejected.store(true, Ordering::SeqCst);
                    debug(&format!("[bg-rv] {}: the worker sent {kind}", session.short));
                }
                _ => {}
            }
        }
        if pending.len() > MAX_REQUEST {
            return;
        }
    }
}

fn ensure_spare(service: &Arc<Service>) {
    if claim_spare_start(service) {
        let service = service.clone();
        std::thread::spawn(move || mint_spare(&service));
    }
}

fn claim_spare_start(service: &Service) -> bool {
    let enabled = crate::config::growthbook_gate("tengu_bg_spare_enable");
    let can_start = || {
        !cfg!(windows)
            && service.spares_wanted.load(Ordering::SeqCst)
            && !service.stopping.load(Ordering::SeqCst)
            && crate::bg_env::launcher_runnable()
    };
    match refill_spare(&service.spare, enabled, crate::daemon::memory::low_memory(), can_start) {
        Refill::Start => true,
        Refill::End(spare) => {
            dispose_spare(&spare);
            false
        }
        Refill::Idle => false,
    }
}

fn mint_spare(service: &Arc<Service>) {
    match spawn_spare() {
        Ok((spare, host)) => {
            let started = Instant::now();
            let host_pid = spare.host_pid;
            let keep = !service.stopping.load(Ordering::SeqCst);
            match settle_spare_start(&service.spare, Some(spare), keep) {
                Some(spare) => {
                    dispose_spare(&spare);
                }
                None => log(&format!("bg spare spawned host pid={host_pid}")),
            }
            let service = service.clone();
            std::thread::spawn(move || watch_spare(service, host, host_pid, started));
        }
        Err(error) => {
            debug(&format!("bg-spare spawn failed: {error}"));
            settle_spare_start(&service.spare, None, false);
        }
    }
}

fn watch_spare(service: Arc<Service>, mut host: std::process::Child, host_pid: u32, started: Instant) {
    let _ = host.wait();
    let gone = service.spare.lock().ok().and_then(|mut slot| {
        if slot.spare.as_ref().is_some_and(|spare| spare.host_pid == host_pid) {
            slot.spare.take()
        } else {
            None
        }
    });
    if let Some(spare) = gone {
        remove_spare_files(&spare);
        if started.elapsed() >= SPARE_MIN_LIFE {
            ensure_spare(&service);
        } else {
            debug(&format!("bg spare host pid={host_pid} exited right after spawn"));
        }
    }
}

fn spawn_spare() -> Result<(Spare, std::process::Child), String> {
    let dir = namespace_dir("spare").ok_or("socket path has no folder")?;
    let id = random_hex(4)?;
    let pty_socket = dir.join(format!("{id}.pty.sock"));
    let claim_socket = dir.join(format!("{id}.claim.sock"));
    let pty_auth = random_hex(16)?;
    let claim_auth = random_hex(16)?;
    let service_env: BTreeMap<String, String> = std::env::vars().collect();
    let mut env = crate::bg_env::spare_env(&service_env);
    env.insert("CLAUDE_BG_PTY_AUTH".into(), pty_auth.clone());
    env.insert("CLAUDE_BG_CLAIM_AUTH".into(), claim_auth.clone());
    let exe = std::env::current_exe().map_err(|error| format!("locating this binary: {error}"))?;
    let launch = crate::bg_env::launch_command(&exe);
    let stderr = bg_host::open_breadcrumb(&pty_socket).map_or_else(std::process::Stdio::null, std::process::Stdio::from);
    let mut command = crate::platform::command(&launch[0]);
    #[cfg(unix)]
    command.arg0("claude bg-pty-host");
    command
        .args(&launch[1..])
        .arg("--bg-pty-host")
        .arg(&pty_socket)
        .arg(SPARE_SIZE.0.to_string())
        .arg(SPARE_SIZE.1.to_string())
        .arg("--")
        .args(&launch)
        .arg("--bg-spare")
        .arg(&claim_socket)
        .current_dir(&dir)
        .env_clear()
        .envs(&env)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(stderr);
    detach(&mut command);
    let host = command.spawn().map_err(|error| format!("starting the spare's terminal host: {error}"))?;
    let spare = Spare {
        identity: process_identity(host.id()).unwrap_or_default(),
        host_pid: host.id(),
        pty_socket,
        claim_socket,
        pty_auth,
        claim_auth,
        started_at: now_ms(),
        cli_version: crate::VERSION.to_string(),
        account: signed_in_account(),
    };
    Ok((spare, host))
}

fn dispose_spare(spare: &Spare) -> bool {
    let ended = bg_host::kill_host(&spare.pty_socket, &spare.pty_auth);
    if !ended && !spare.identity.is_empty() && process_identity(spare.host_pid).as_deref() == Some(spare.identity.as_str()) {
        // The pid was just confirmed to be the spare's own host, started by
        // this service, not a process that reused the pid.
        let _ = crate::platform::kill(spare.host_pid as i32, crate::platform::SIGTERM);
    }
    remove_spare_files(spare);
    ended
}

fn remove_spare_files(spare: &Spare) {
    let _ = std::fs::remove_file(&spare.claim_socket);
    for suffix in bg_host::SIDE_FILES {
        let mut path = spare.pty_socket.as_os_str().to_owned();
        path.push(format!(".{suffix}"));
        let _ = std::fs::remove_file(PathBuf::from(path));
    }
}

fn take_spare(service: &Service) -> Option<Spare> {
    if !crate::config::growthbook_gate("tengu_bg_spare_enable") {
        return None;
    }
    let spare = service.spare.lock().ok()?.spare.take()?;
    if spare.cli_version != crate::VERSION {
        let _ = dispose_spare(&spare);
        return None;
    }
    if spare.account != signed_in_account() {
        log("bg: the account may differ from the spare's, discarding the spare");
        let _ = dispose_spare(&spare);
        return None;
    }
    Some(spare)
}

fn signed_in_account() -> String {
    account_key(&crate::config::read_global_root())
}

fn account_key(root: &Value) -> String {
    let field = |key: &str| {
        root.get("oauthAccount").and_then(|account| account.get(key)).and_then(Value::as_str).unwrap_or("undefined").to_string()
    };
    format!("{} {}", field("accountUuid"), field("organizationUuid"))
}

enum Claimed {
    Running(UnixStream, bg_host::Greeting),
    NotClaimed,
    Unsettled,
}

fn claim_spare(
    service: &Service,
    spare: &Spare,
    cwd: &str,
    session_id: &str,
    env: &BTreeMap<String, String>,
    args: &[String],
) -> Claimed {
    let mut claimed = env.clone();
    claimed.remove("CLAUDE_BG_PTY_AUTH");
    let frame = json!({"cwd": cwd, "env": claimed, "argv": args, "sessionId": session_id, "auth": spare.claim_auth});
    // A spare the claim may have reached may run the session: it is ended
    // only through its token, which reports the end, and is otherwise left
    // whole for the start's fence to settle; signalling its host would
    // orphan the session it may run. Its end proves it never became the
    // session only while its claim socket is still there: a spare removes
    // that socket after taking a claim and before becoming the session, and
    // one ended by a signal removes nothing.
    let mut claim_identity = None;
    let end_claimed = |claim_identity: Option<(u64, u64, i64, i64)>| {
        let ended = bg_host::kill_host(&spare.pty_socket, &spare.pty_auth);
        // The very socket the claim went to, not one bound since at the same
        // name; without its identity nothing is proven.
        let never_took = ended && claim_identity.is_some() && socket_identity(&spare.claim_socket) == claim_identity;
        if ended {
            remove_spare_files(spare);
        }
        never_took
    };
    if let Err((delivered, error)) = send_claim(&spare.claim_socket, service.uid, &frame, &mut claim_identity) {
        debug(&format!("[bg-spare] send-claim failed: {error}"));
        if !delivered {
            let _ = dispose_spare(spare);
            return Claimed::NotClaimed;
        }
        return if end_claimed(claim_identity) { Claimed::NotClaimed } else { Claimed::Unsettled };
    }
    match connect_host(&spare.pty_socket, &spare.pty_auth) {
        Ok((stream, greeting)) => {
            let _ = std::fs::remove_file(&spare.claim_socket);
            Claimed::Running(stream, greeting)
        }
        Err(error) => {
            debug(&format!("[bg-spare] claimed spare's host did not answer: {error}"));
            if end_claimed(claim_identity) {
                Claimed::NotClaimed
            } else {
                Claimed::Unsettled
            }
        }
    }
}

fn socket_identity(path: &Path) -> Option<(u64, u64, i64, i64)> {
    crate::platform::lstat(path).ok().map(|meta| (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()))
}

fn send_claim(socket: &Path, uid: u32, frame: &Value, identity: &mut Option<(u64, u64, i64, i64)>) -> Result<(), (bool, String)> {
    let started = Instant::now();
    let mut attempt = 0;
    loop {
        if started.elapsed() > Duration::from_secs(5) {
            return Err((false, "send-claim timeout".into()));
        }
        let before = socket_identity(socket);
        match UnixStream::connect(socket) {
            Ok(mut stream) => {
                if !bg_host::peer_is(&stream, uid) {
                    return Err((false, format!("{} is not this user's", socket.display())));
                }
                *identity = before.filter(|before| socket_identity(socket) == Some(*before));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                return stream.write_all(format!("{frame}\n").as_bytes()).map_err(|error| (true, error.to_string()));
            }
            Err(error)
                if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused)
                    && attempt < CLAIM_RETRY_MS.len() =>
            {
                std::thread::sleep(Duration::from_millis(CLAIM_RETRY_MS[attempt]));
                attempt += 1;
            }
            Err(error) => return Err((false, error.to_string())),
        }
    }
}

fn resume_args(launch: &Map<String, Value>, session_id: &str, cwd: &Path) -> Result<Vec<String>, Value> {
    let bad = |what: String| failure("EUNKNOWN", format!("bad request: {what}"));
    let target = launch.get("sessionId").and_then(Value::as_str).unwrap_or(session_id);
    let resume = if target.starts_with('/') {
        crate::bg::fork_source(Path::new(target), cwd).map_err(|error| bad(format!("launch.sessionId: {error}")))?
    } else if !target.is_empty() && target.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'-') {
        target.to_string()
    } else {
        return Err(bad("launch.sessionId".into()));
    };
    let flags: Vec<String> = match launch.get("flagArgs") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
            items.iter().filter_map(Value::as_str).map(str::to_string).collect()
        }
        Some(_) => return Err(bad("launch.flagArgs must be strings".into())),
    };
    let flags = crate::bg::saved_launch_flags(&flags).map_err(|error| bad(format!("launch.flagArgs: {error}")))?;
    let mut args = vec!["--resume".to_string(), resume.clone()];
    match launch.get("fork") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            let fork = session_id.parse::<uuid::Uuid>().ok();
            if fork.is_none() || fork == resume.parse::<uuid::Uuid>().ok() {
                return Err(bad("a fork needs a new sessionId".into()));
            }
            if crate::config::project_dir(cwd).join(format!("{session_id}.jsonl")).exists() {
                return Err(bad(format!("session {session_id} is already in use")));
            }
            args.extend(["--fork-session".to_string(), "--session-id".to_string(), session_id.to_string()]);
        }
        Some(_) => return Err(bad("launch.fork must be a boolean".into())),
    }
    args.extend(flags);
    Ok(args)
}

fn check_prompt_agents(args: &[String]) -> Result<(), String> {
    if !args.iter().take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--agents" || arg.starts_with("--agents="))
    {
        return Ok(());
    }
    use clap::Parser;

    let cli = crate::Cli::try_parse_from(std::iter::once("claude").chain(args.iter().map(String::as_str)))
        .map_err(|error| error.to_string())?;
    if let Some(value) = cli.agents.last() {
        crate::bg::check_inline_agents(value)?;
    }
    Ok(())
}

fn start_session(
    service: &Arc<Service>,
    dispatch: &Map<String, Value>,
    restart: Option<&Arc<Session>>,
) -> Result<Arc<Session>, Value> {
    let text = |key: &str| dispatch.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    let short = text("short");
    let session_id = text("sessionId");
    let cwd = text("cwd");
    if short.len() != 8 || !is_hex(&short) {
        return Err(failure("EUNKNOWN", "bad request: short must be eight hex digits"));
    }
    if session_id.is_empty() || !session_id.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'-') {
        return Err(failure("EUNKNOWN", "bad request: sessionId"));
    }
    let folder = Path::new(&cwd);
    if !folder.is_absolute() || !folder.is_dir() {
        return Err(failure("ECWDGONE", format!("{cwd} no longer exists")));
    }
    // The service never starts a session in a folder nobody trusted, even
    // for a client that holds the key.
    if !crate::config::project_trusted(folder) {
        return Err(failure(
            "EUNTRUSTED",
            format!("Workspace not trusted. Run `claude` in {cwd} once and accept the trust prompt, then retry."),
        ));
    }
    // A session already running under this id is answered as such before
    // the launch is checked: its fork's transcript existing by now must not
    // read as a refusal of the dispatch that started it.
    if restart.is_none() && service.sessions.lock().is_ok_and(|sessions| sessions.contains_key(&short)) {
        return Err(failure("EALIVE", format!("session {short} is already running")));
    }
    // An earlier start under this id that a previous service left unsettled
    // may still be running, or may yet start: nothing starts beside it.
    if fenced(&short) {
        return Err(failure("EPENDING", format!("an earlier start of {short} is still unresolved \u{2014} retry")));
    }
    if restart.is_none() {
        retire_before_dispatch(service, &short);
    }
    let launch = dispatch.get("launch").and_then(Value::as_object).cloned().unwrap_or_default();
    // An `--exec` command runs as given, under its host, with no worker.
    let exec_program = match launch.get("mode").and_then(Value::as_str) {
        Some("exec") => Some(exec::program(&launch).map_err(|error| failure("EUNKNOWN", error))?),
        _ => None,
    };
    let args: Vec<String> = match launch.get("mode").and_then(Value::as_str) {
        Some("exec") => Vec::new(),
        Some("prompt") => match launch.get("args").and_then(Value::as_array) {
            Some(items) if items.iter().all(Value::is_string) => {
                let args: Vec<String> = items.iter().filter_map(Value::as_str).map(str::to_string).collect();
                check_prompt_agents(&args).map_err(|error| failure("EUNKNOWN", format!("bad request: launch.args: {error}")))?;
                args
            }
            _ => return Err(failure("EUNKNOWN", "bad request: launch.args must be strings")),
        },
        Some("resume") => resume_args(&launch, &session_id, folder)?,
        _ => return Err(failure("EUNKNOWN", "bad request: launch.mode")),
    };
    // Launch flags a later restart keeps: only what a worker may take.
    match dispatch.get("respawnFlags") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
            let flags: Vec<String> = items.iter().filter_map(Value::as_str).map(str::to_string).collect();
            crate::bg::saved_launch_flags(&flags)
                .map_err(|error| failure("EUNKNOWN", format!("bad request: respawnFlags: {error}")))?;
        }
        Some(_) => return Err(failure("EUNKNOWN", "bad request: respawnFlags must be strings")),
    }
    if dispatch.get("source").and_then(Value::as_str) == Some("spare") && crate::daemon::memory::low_memory() {
        if restart.is_none() {
            service.spares_wanted.store(true, Ordering::SeqCst);
        }
        log(&format!("bg: low memory \u{2014} skipping spare dispatch {short}"));
        return Err(failure("ESPAWN", "low memory \u{2014} skipping spare dispatch"));
    }
    if restart.is_none() && !service.spares_wanted.swap(true, Ordering::SeqCst) && claim_spare_start(service) {
        mint_spare(service);
    }
    let mut sessions = service.sessions.lock().map_err(|_| failure("EUNKNOWN", "service state poisoned"))?;
    if service.evicting.lock().map_err(|_| failure("EUNKNOWN", "service state poisoned"))?.contains(&short)
        || crate::bg::stop_requested(&short) {
        return Err(failure("ESPAWN", "the session was stopped while starting"));
    }
    let source = dispatch.get("source").and_then(Value::as_str).unwrap_or("fleet").to_string();
    if !dispatch_matches_job(&source, &session_id, crate::bg::job_record(&short).as_ref()) {
        return Err(failure("ENOJOB", "job record is missing or its session has changed"));
    }
    if let Some(current) = sessions.get(&short) {
        if !restart.is_some_and(|previous| Arc::ptr_eq(previous, current)) {
            return Err(failure("EALIVE", format!("session {short} is already running")));
        }
    }
    let name = dispatch
        .get("seed")
        .and_then(|seed| seed.get("name").or_else(|| seed.get("intent")))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or(&short)
        .to_string();
    let socket = pty_socket(&short).ok_or_else(|| failure("ESPAWN", "socket path has no folder"))?;
    let rv_path = rv_socket(&short).ok_or_else(|| failure("ESPAWN", "socket path has no folder"))?;
    #[cfg(unix)]
    let _ = std::fs::remove_file(&rv_path);
    let host_auth = random_hex(16).map_err(|error| failure("ESPAWN", error))?;
    let rv_auth = random_hex(16).map_err(|error| failure("ESPAWN", error))?;
    let service_env: BTreeMap<String, String> = std::env::vars().collect();
    let dispatch_env = crate::bg_env::worker_dispatch_env(dispatch);
    let job_dir = crate::config::config_dir().join("jobs").join(&short);
    let identity = [
        ("CLAUDE_CODE_SESSION_KIND", "bg".to_string()),
        ("CLAUDE_BG_BACKEND", "daemon".to_string()),
        ("CLAUDE_BG_SOURCE", source.clone()),
        ("CLAUDE_JOB_DIR", job_dir.display().to_string()),
        ("CLAUDE_CODE_SESSION_NAME", crate::bg_env::session_label(&name)),
        ("CLAUDE_BG_RENDEZVOUS_SOCK", rv_path.display().to_string()),
        ("CLAUDE_CONFIG_DIR", crate::config::config_dir().display().to_string()),
        ("FORCE_COLOR", "3".to_string()),
        ("COLORTERM", "truecolor".to_string()),
        ("BROWSER", "true".to_string()),
        ("TERM", "xterm-256color".to_string()),
    ];
    let mut env = crate::bg_env::session_env(&service_env, &dispatch_env, &identity);
    let marked;
    let dispatch = if restart.is_none() {
        let mut fresh = dispatch.clone();
        crate::daemon::gateway::mark_dispatch(&mut fresh, &env, service.origin == "service");
        marked = fresh;
        &marked
    } else {
        dispatch
    };
    crate::daemon::gateway::apply_routed_env(&mut env, dispatch);
    crate::bg_env::apply_credential_pin(&mut env, dispatch);
    let resumes = launch.get("mode").and_then(Value::as_str) == Some("resume");
    // Only the launch record may identify this worker's transcript.
    if resumes && launch.get("fork") != Some(&Value::Bool(true)) {
        if let Some(path) = launch.get("transcriptPath").and_then(Value::as_str) {
            if crate::bg::owned_transcript(Path::new(path), folder).is_ok_and(|id| id == session_id) {
                env.insert("CLAUDE_CODE_RESUME_TRANSCRIPT_PATH".into(), path.to_string());
            }
        }
    }
    // A session restarted after a crash resumes the turn it cut off, told
    // so, when it has a conversation to resume (`CLAUDE_CODE_RESUME_*`).
    if dispatch.get("crashRestart") == Some(&Value::Bool(true)) && resumes {
        env.insert("CLAUDE_CODE_RESUME_INTERRUPTED_TURN".into(), "1".into());
        env.entry("CLAUDE_CODE_RESUME_PROMPT".into()).or_insert_with(|| CRASH_RESUME_PROMPT.into());
    }
    // The session's tokens go in last, past every filter. A command gets
    // the scrubbed environment and only its host's token.
    if exec_program.is_some() {
        exec::scrub_env(&mut env);
    } else {
        env.insert("CLAUDE_BG_RV_AUTH".into(), rv_auth.clone());
    }
    env.insert("CLAUDE_BG_PTY_AUTH".into(), host_auth.clone());
    let size = (
        dimension(dispatch, "cols", SPARE_SIZE.0),
        dimension(dispatch, "rows", SPARE_SIZE.1),
    );
    let spare = if restart.is_none() && exec_program.is_none() { take_spare(service) } else { None };
    let make = |socket: PathBuf, host_auth: String, via: String, attempt: u32, state: &str, detail: &str| {
        Arc::new(Session {
            short: short.clone(),
            session_id: session_id.clone(),
            cwd: cwd.clone(),
            nonce: text("nonce"),
            source: source.clone(),
            started_at: now_ms(),
            socket,
            host_auth,
            rv_socket: rv_path.clone(),
            rv_auth: rv_auth.clone(),
            cli_version: crate::VERSION.to_string(),
            via,
            dispatch: dispatch.clone(),
            adopted_at: None,
            login_session: login_session(),
            adopted_sign_in: None,
            attempt: AtomicU32::new(attempt),
            host_pid: AtomicU32::new(0),
            host: Mutex::new(None),
            rv: Mutex::new(None),
            rv_rejected: AtomicBool::new(false),
            last_input: Mutex::new(None),
            host_woke_ms: AtomicU64::new(0),
            killed: AtomicBool::new(false),
            upgrading: AtomicBool::new(false),
            stall_restart: AtomicBool::new(false),
            retiring: Mutex::new(None),
            ready: AtomicBool::new(false),
            forced_end: Mutex::new(None),
            ended: AtomicBool::new(false),
            inner: initial_inner(state, detail),
            pending: Mutex::new(None),
            host_identity: Mutex::new(String::new()),
            exec: exec_program.is_some().then(|| exec::Tracker::start(&short)),
        })
    };
    // Each start is in the roster, with how far it got, before its host
    // can run the session: a service taking over mid-start then finds it.
    let mark = |session: &Arc<Session>, pending: Option<Pending>| {
        if let Ok(mut current) = session.pending.lock() {
            *current = pending;
        }
    };
    if let Some(spare) = spare {
        let session = make(spare.pty_socket.clone(), spare.pty_auth.clone(), "spare".into(), 1, "starting", "");
        session.host_pid.store(spare.host_pid, Ordering::SeqCst);
        if let Ok(mut identity) = session.host_identity.lock() {
            identity.clone_from(&spare.identity);
        }
        mark(&session, Some(Pending::Claiming(spare.claim_socket.clone())));
        sessions.insert(short.clone(), session.clone());
        write_records(&sessions);
        drop(sessions);
        let claim = claim_spare(service, &spare, &cwd, &session_id, &env, &args);
        if let Claimed::Running(stream, greeting) = claim {
            mark(&session, None);
            session.greet(&greeting);
            let mut patch = Map::new();
            patch.insert("state".into(), json!("running"));
            session.apply_patch(patch);
            save_records(service);
            log(&format!("bg claimed-spare {short} ({source})"));
            crate::bg::mark_running(&short, spare.host_pid);
            // The host is followed only once the session is registered and
            // marked running, so a session that ends at once is still recorded.
            follow_host(service, session.clone(), stream);
            session.resize(size.0, size.1);
            connect_rv(service, session.clone());
            // A `kill` that came while the claim was under way still ends it.
            if session.killed.load(Ordering::SeqCst) {
                session.signal(crate::platform::SIGTERM);
            }
            ensure_spare(service);
            return Ok(session);
        }
        sessions = service.sessions.lock().map_err(|_| failure("EUNKNOWN", "service state poisoned"))?;
        if sessions.get(&short).is_some_and(|current| Arc::ptr_eq(current, &session)) {
            sessions.remove(&short);
        } else if sessions.contains_key(&short) {
            write_records(&sessions);
            return Err(failure("EALIVE", format!("session {short} is already running")));
        }
        if matches!(claim, Claimed::Unsettled) {
            // The spare may run the session: the start is fenced, nothing
            // starts beside it, and a stop ends it, until it is reached or
            // gone.
            if let Ok(mut fenced) = FENCED.lock() {
                fenced.insert(short.clone(), session_record(&session));
            }
            write_records(&sessions);
            drop(sessions);
            let resolver = service.clone();
            std::thread::spawn(move || resolve_fenced(resolver));
            return Err(failure(UNSETTLED, "the warm spare stopped answering after it may have taken the session \u{2014} it may still be running"));
        }
        // The spare never ran the session: it starts cold instead.
        if session.killed.load(Ordering::SeqCst) {
            // Stopped while the claim was under way: not started again.
            write_records(&sessions);
            drop(sessions);
            crate::bg::mark_stopped(&short);
            return Err(failure("ESPAWN", "the session was stopped while starting"));
        }
    }
    let session = match restart {
        Some(previous) => {
            let session = make(socket.clone(), host_auth.clone(), previous.via.clone(), 1, "starting", "upgrading");
            // Replies wait until the restarted worker is up.
            session.upgrading.store(true, Ordering::SeqCst);
            session
        }
        None => make(socket.clone(), host_auth.clone(), "cold".into(), 0, "starting", ""),
    };
    mark(&session, Some(Pending::Spawning));
    sessions.insert(short.clone(), session.clone());
    write_records(&sessions);
    drop(sessions);
    if restart.is_none() {
        log(&format!("bg spawned {short} ({source})"));
    }
    // A `kill` that reached the ending session before this one replaced it
    // ends the restart here, before any host can start the worker; one
    // that reaches it later is caught after the spawn below. (`kill` marks
    // the session it found, then looks again for its replacement, so one of
    // the two always sees it.)
    let stopped_before = |previous: &Arc<Session>| previous.killed.load(Ordering::SeqCst);
    if let Some(previous) = restart.filter(|previous| stopped_before(*previous)) {
        if let Ok(mut sessions) = service.sessions.lock() {
            if sessions.get(&short).is_some_and(|current| Arc::ptr_eq(current, &session)) {
                sessions.insert(short.clone(), previous.clone());
            }
            write_records(&sessions);
        }
        return Err(failure("ESPAWN", "the session was stopped while restarting"));
    }
    // The host's pid is recorded as soon as it exists, before its socket is
    // waited for.
    let spawned = |pid: u32| {
        session.host_pid.store(pid, Ordering::SeqCst);
        if let (Some(found), Ok(mut identity)) = (process_identity(pid), session.host_identity.lock()) {
            *identity = found;
        }
        save_records(service);
    };
    let (program, exec_command) = match &exec_program {
        Some(program) => (program.as_slice(), true),
        None => (args.as_slice(), false),
    };
    let (stream, greeting, host_pid) = match spawn_host(&socket, &host_auth, &cwd, &env, program, exec_command, size, &spawned) {
        Ok(connection) => connection,
        Err(reply) => {
            let unsettled = reply.get("code").and_then(Value::as_str) == Some(UNSETTLED);
            if let Ok(mut sessions) = service.sessions.lock() {
                if sessions.get(&short).is_some_and(|current| Arc::ptr_eq(current, &session)) {
                    match restart {
                        Some(previous) => sessions.insert(short.clone(), previous.clone()),
                        None => sessions.remove(&short),
                    };
                }
                // Its worker may run: the start is fenced, as one an earlier
                // service left unsettled, so nothing starts beside it and a
                // stop ends it, until its host is reached or is gone.
                if unsettled {
                    if let Ok(mut fenced) = FENCED.lock() {
                        fenced.insert(short.clone(), session_record(&session));
                    }
                }
                write_records(&sessions);
            }
            if unsettled {
                let resolver = service.clone();
                std::thread::spawn(move || resolve_fenced(resolver));
            }
            return Err(reply);
        }
    };
    session.host_pid.store(host_pid, Ordering::SeqCst);
    mark(&session, None);
    session.greet(&greeting);
    if let Ok(mut inner) = session.inner.lock() {
        inner.size = size;
    }
    let attempt = session.attempt.fetch_add(1, Ordering::SeqCst) + 1;
    if let Some(previous) = restart {
        // The restarted session's watchers carry on with it.
        let subscribers = previous.inner.lock().map(|mut inner| std::mem::take(&mut inner.subscribers)).unwrap_or_default();
        if let Ok(mut inner) = session.inner.lock() {
            inner.subscribers.extend(subscribers);
        }
    }
    let mut patch = Map::new();
    patch.insert("pid".into(), json!(host_pid));
    patch.insert("attempt".into(), json!(attempt));
    patch.insert("state".into(), json!(if attempt > 1 { "resuming" } else { "running" }));
    patch.insert("detail".into(), json!(""));
    patch.insert("cliVersion".into(), json!(crate::VERSION));
    session.apply_patch(patch);
    session.upgrading.store(false, Ordering::SeqCst);
    save_records(service);
    crate::bg::mark_running(&short, host_pid);
    follow_host(service, session.clone(), stream);
    connect_rv(service, session.clone());
    // A `kill` that came while the host was starting still ends it, also
    // one that reached the session this one replaced.
    if session.killed.load(Ordering::SeqCst) || restart.is_some_and(stopped_before) {
        session.killed.store(true, Ordering::SeqCst);
        session.signal(crate::platform::SIGTERM);
    }
    ensure_spare(service);
    Ok(session)
}

#[allow(clippy::too_many_arguments)]
fn spawn_host(
    socket: &Path,
    host_auth: &str,
    cwd: &str,
    env: &BTreeMap<String, String>,
    args: &[String],
    exec: bool,
    size: (u16, u16),
    spawned: &dyn Fn(u32),
) -> Result<(UnixStream, bg_host::Greeting, u32), Value> {
    let exe = std::env::current_exe().map_err(|error| failure("ESPAWN", format!("locating this binary: {error}")))?;
    let launch = crate::bg_env::launch_command(&exe);
    let stderr = bg_host::open_breadcrumb(socket).map_or_else(std::process::Stdio::null, std::process::Stdio::from);
    let worker: &[String] = if exec { &[] } else { &launch };
    let mut command = crate::platform::command(&launch[0]);
    command
        .args(&launch[1..])
        .arg("--bg-pty-host")
        .arg(socket)
        .arg(size.0.to_string())
        .arg(size.1.to_string())
        .arg("--")
        .args(worker)
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        // The host starts the session only once this service (or one taking
        // over with the roster's token) connects to it.
        .env("CLAUDE_BG_PTY_GATED", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(stderr);
    detach(&mut command);
    let mut host = command.spawn().map_err(|error| failure("ESPAWN", format!("starting the terminal host: {error}")))?;
    let host_pid = host.id();
    spawned(host_pid);
    // Whether any try got through to the host: from then its token may have
    // reached it, and a gated host given the token starts the worker.
    let mut reached = false;
    let connected = (0..100).find_map(|_| {
        let attempt = daemon_client::connect_trusted(socket, crate::platform::getuid().unwrap_or(0)).and_then(|stream| {
            reached = true;
            bg_host::handshake(stream, socket, host_auth)
        });
        match attempt {
            Ok((stream, greeting)) => {
                if !greeting.stderr.is_empty() {
                    debug(&format!("[bg-pty] pre-connect stderr:\n{}", greeting.stderr));
                }
                Some((stream, greeting))
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                None
            }
        }
    });
    // A host never reached never started the worker. One reached may have,
    // once its token got through: only its own report that the session
    // never started (`started: false`, a gated host ended at the gate) makes
    // the failure a plain refusal. A confirmed end of a session that did
    // start is not one: the worker may have acted before it ended.
    let settled = connected.is_some()
        || !reached
        || bg_host::kill_host_report(socket, host_auth).is_some_and(|exit| exit.get("started") == Some(&Value::Bool(false)));
    if connected.is_none() && settled {
        // Ended through its handle, which can't reach another process. An
        // unsettled host is left running: ending it would orphan a worker it
        // may have started, so it stays to be reached or ended by its token.
        let _ = host.kill();
    }
    // The service reaps the host it started; after a restart the host is
    // reparented and reaped by the system.
    std::thread::spawn(move || {
        let _ = host.wait();
    });
    match connected {
        Some((stream, greeting)) => Ok((stream, greeting, host_pid)),
        None if settled => Err(failure("ESPAWN", "the terminal host did not come up")),
        None => Err(failure(
            UNSETTLED,
            "the terminal host stopped answering after its session may have started \u{2014} it may still be running",
        )),
    }
}

fn detach(command: &mut std::process::Command) {
    // SAFETY: setsid is async-signal-safe and touches no shared state.
    #[cfg(unix)]
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
}

pub(crate) const UNSETTLED: &str = "EUNSETTLED";

fn last_output(session: &Session) -> String {
    static ESCAPES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]|[\x00-\x08\x0b-\x1f\x7f]")
            .expect("valid pattern")
    });
    let raw = session.tail(TAIL_CHUNKS).concat();
    let normalized = raw.replace("\r\n", "\n");
    let plain = ESCAPES.replace_all(&normalized, "");
    let lines: Vec<&str> = plain.lines().map(str::trim_end).filter(|line| !line.trim().is_empty()).collect();
    let mut kept = lines[lines.len().saturating_sub(CRASH_OUTPUT_LINES)..].join("\n");
    if kept.len() > CRASH_OUTPUT_BYTES {
        let mut cut = kept.len() - CRASH_OUTPUT_BYTES;
        while !kept.is_char_boundary(cut) {
            cut += 1;
        }
        kept.drain(..cut);
    }
    kept
}

const CRASH_OUTPUT_LINES: usize = 40;
const CRASH_OUTPUT_BYTES: usize = 8 * 1024;

fn record_end(short: &str, killed: bool, exit: Option<&Value>, output: &str) -> (&'static str, &'static str, String) {
    let (state, outcome, detail) = if killed {
        ("stopped", "killed", "stopped".to_string())
    } else {
        match exit {
            Some(exit) => match (exit.get("code").and_then(Value::as_i64), exit.get("signal").and_then(Value::as_str)) {
                (Some(0), None) => ("done", "done", String::new()),
                (Some(code), Some(signal)) => ("failed", "crashed", format!("{signal} ({code})")),
                (Some(code), None) => ("failed", "crashed", format!("exit {code}")),
                _ => ("failed", "crashed", "exited".to_string()),
            },
            None => ("failed", "crashed", daemon_client::HOST_DIED_DETAIL.to_string()),
        }
    };
    // Only the host's exit report says the session's process itself exited.
    let worker_exited = exit.is_some_and(|exit| exit.get("code").and_then(Value::as_i64).is_some());
    crate::bg::mark_ended(short, state, &detail, if outcome == "crashed" { output } else { "" }, worker_exited);
    (state, outcome, detail)
}

const CRASH_RESTART_DELAY: Duration = Duration::from_secs(10);
const SETTLED_GRACE: Duration = Duration::from_secs(3);
const FAST_CRASH_MS: u64 = 5000;
const FAST_CRASHES: u64 = 3;
const SPAWN_CAP: u64 = 20;
const LONG_RUN_MS: u64 = 300_000;
const RESTART_NOTICE: &str = "restarting this session in 10 seconds \u{2014} anything typed before then is lost";
const RESTART_NOW_NOTICE: &str = "restarting this session now";
const NOT_RESTARTED_IDLE: &str = "not restarted \u{2014} this session was idle (the conversation is saved)";
const NOT_RESTARTED_STOPPED: &str = "not restarted \u{2014} this session was stopped (the conversation is saved)";
const NOT_RESTARTED_NO_CONVERSATION: &str = "not restarted \u{2014} this session has no saved conversation to resume";
const HELD_ON_SIGN_IN: &str = "crashed and not restarted, because a restart could change its profile. To continue it, run claude --resume as you started it: same launcher, or same ANTHROPIC_PROFILE";
const NEEDED_RESTARTS: u64 = 3;
const OUTSIDE_STOP_CODES: [i64; 2] = [129, 143];
const STOPPED_OUTSIDE: &str = "stopped by an external signal";
const CRASH_RESUME_PROMPT: &str = "Continue from where you left off. Note: this session was automatically restarted after its process exited unexpectedly; the user has not sent a new message since the restart. Re-verify anything time-sensitive (branch state, running processes, prior partial work) before continuing.";
const WAKE_GAP_MS: u64 = 15_000;
const WOKE_WINDOW_MS: u64 = 60_000;

fn note_host_woke(service: &Service, now: u64) {
    for session in service.sessions.lock().map(|sessions| sessions.values().cloned().collect::<Vec<_>>()).unwrap_or_default() {
        session.host_woke_ms.store(now, Ordering::SeqCst);
    }
}

fn woke_recently(service: &Service, session: &Session, now: u64) -> bool {
    if now.saturating_sub(service.last_check_ms.load(Ordering::SeqCst)) > WAKE_GAP_MS {
        session.host_woke_ms.store(now, Ordering::SeqCst);
    }
    let woke = session.host_woke_ms.load(Ordering::SeqCst);
    woke != 0 && now.saturating_sub(woke) < WOKE_WINDOW_MS
}

fn crash_notice(text: &str) -> String {
    format!("{HINT}\r\n\x1b[2m[{text}]\x1b[0m\r\n{HINT}")
}

enum Ending {
    Exit,
    Crashed(String),
    OnDisk(String, String),
    Retired(bool),
}

fn settled_record(record: &Map<String, Value>) -> bool {
    let text = |key: &str| record.get(key).and_then(Value::as_str).unwrap_or_default();
    matches!(text("state"), "done" | "failed" | "stopped")
        && text("tempo") != "active"
        && !record.get("queuedPrompt").is_some_and(|prompt| !prompt.is_null())
}

#[derive(Clone, Copy, Debug)]
struct CrashFacts {
    own_crash: bool,
    outside_stop: bool,
    held_on_sign_in: bool,
    held_on_gateway: bool,
    restart_gate: bool,
    revival_guard: bool,
}

impl CrashFacts {
    fn of(exit: Option<&Value>, cause: Option<&str>, held_on_sign_in: bool, held_on_gateway: bool, woke: bool) -> Self {
        let code = exit.and_then(|exit| exit.get("code")).and_then(Value::as_i64);
        let signal = exit.and_then(|exit| exit.get("signal")).and_then(Value::as_str);
        let revival_guard = crate::config::growthbook_gate("tengu_bg_revival_guard");
        CrashFacts {
            own_crash: signal.is_none()
                && matches!(code, Some(1 | 70))
                && cause.is_some_and(|cause| cause.starts_with("uncaught:") || cause.starts_with("unhandled:")),
            outside_stop: (signal.is_some() || code.is_some_and(|code| OUTSIDE_STOP_CODES.contains(&code))) && !woke,
            held_on_sign_in,
            held_on_gateway,
            restart_gate: revival_guard && crate::config::growthbook_feature("tengu_bg_settled_crash_restart").is_none_or(|value| value == Value::Bool(true)),
            revival_guard,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Revival {
    Settled { notice: String, state: String, detail: String },
    StoppedOutside,
    HeldOnSignIn,
    Restart { needed: Option<(&'static str, String, String)> },
}

fn revival(record: Option<&Map<String, Value>>, facts: CrashFacts, spawns: u64, needs: impl FnOnce() -> (bool, bool)) -> Revival {
    let text = |record: &Map<String, Value>, key: &str| record.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    let settled = record.filter(|record| settled_record(record));
    let needed_by = settled
        .filter(|&record| text(record, "state") == "done" && facts.own_crash && facts.restart_gate && !facts.held_on_gateway && !facts.held_on_sign_in)
        .and_then(|record| {
            let (attached, pinned) = needs();
            let cron = record.get("inFlight").and_then(|in_flight| in_flight.get("kinds")).and_then(Value::as_array)
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "session_cron"));
            if attached {
                Some("attached")
            } else if cron {
                Some("session_cron")
            } else if pinned {
                Some("pinned")
            } else {
                None
            }
        });
    if let Some(record) = settled {
        if needed_by.is_none() || spawns > NEEDED_RESTARTS {
            let state = text(record, "state");
            let notice = match needed_by {
                Some(_) => format!("not restarted \u{2014} this session crashed again after {} restarts (the conversation is saved)", spawns.saturating_sub(1)),
                None => not_restarted(&state).to_string(),
            };
            return Revival::Settled { notice, state, detail: text(record, "detail") };
        }
    }
    if facts.outside_stop && record.is_some_and(|record| record.get("interactiveLineage") == Some(&Value::Bool(true))) {
        return Revival::StoppedOutside;
    }
    if facts.held_on_sign_in {
        return Revival::HeldOnSignIn;
    }
    Revival::Restart { needed: needed_by.zip(settled).map(|(by, record)| (by, text(record, "state"), text(record, "detail"))) }
}

#[derive(Debug)]
struct AdoptedSignIn {
    selected: Option<HashMap<String, String>>,
    profiles_to_name: bool,
}

const SIGN_IN_RELEASE: &str = "2.1.323";

fn adopted_sign_in(dispatch: &Map<String, Value>, pid: u32, cli_version: &str, short: &str) -> Option<AdoptedSignIn> {
    let env = dispatch.get("env").and_then(Value::as_object);
    let carried = |name: &str| env.and_then(|env| env.get(name)).and_then(Value::as_str).filter(|value| !value.is_empty());
    if exec::is_exec(dispatch)
        || carried("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST").is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        || carried("CLAUDE_BG_SESSION_CREDENTIAL").is_some()
    {
        return None;
    }
    let environ = process_environ(pid);
    let mut selected = HashMap::new();
    for line in &environ {
        for name in crate::bg_env::PROFILE_VARIABLES {
            if let Some(value) = line.strip_prefix(name).and_then(|rest| rest.strip_prefix('=')).map(str::trim).filter(|value| !value.is_empty()) {
                selected.insert(name.to_string(), value.to_string());
            }
        }
    }
    let marker = format!("CLAUDE_JOB_DIR={}", crate::config::config_dir().join("jobs").join(short).display());
    let current = cli_version == SIGN_IN_RELEASE || cli_version == crate::config::VERSION || version_newer(cli_version, SIGN_IN_RELEASE);
    let known = environ.iter().any(|line| *line == marker) || !current;
    Some(if !selected.is_empty() || (!environ.is_empty() && known) {
        AdoptedSignIn { selected: Some(selected), profiles_to_name: false }
    } else {
        AdoptedSignIn { selected: None, profiles_to_name: profiles_to_name() }
    })
}

fn process_environ(pid: u32) -> Vec<String> {
    if !cfg!(target_os = "linux") || pid == 0 {
        return Vec::new();
    }
    std::fs::read(format!("/proc/{pid}/environ"))
        .map(|bytes| bytes.split(|byte| *byte == 0).filter(|entry| !entry.is_empty()).map(|entry| String::from_utf8_lossy(entry).into_owned()).collect())
        .unwrap_or_default()
}

fn profiles_to_name() -> bool {
    let Some(dir) = crate::oauth::anthropic_config_dir() else { return false };
    let configs = dir.join("configs");
    let unreadable = |error: std::io::Error| error.kind() != std::io::ErrorKind::NotFound;
    let names: Vec<String> = match std::fs::read_dir(&configs) {
        Ok(entries) => entries.filter_map(Result::ok).map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.to_lowercase().ends_with(".json")).collect(),
        Err(error) => return unreadable(error),
    };
    match names.as_slice() {
        [] => false,
        [only] if only == "default.json" => match std::fs::read_to_string(configs.join(only)) {
            Ok(text) => serde_json::from_str::<Value>(&text).ok()
                .is_none_or(|config| config.get("created_by").and_then(Value::as_str) != Some("claude-code")),
            Err(error) => unreadable(error),
        },
        _ => true,
    }
}

fn sign_in_held(sign_in: &AdoptedSignIn, value: impl Fn(&str) -> Option<String>) -> bool {
    crate::bg_env::PROFILE_VARIABLES.iter().any(|name| {
        let value = value(name).map(|value| value.trim().to_string()).filter(|value| !value.is_empty());
        match &sign_in.selected {
            None => sign_in.profiles_to_name || value.is_some(),
            Some(selected) => selected.get(*name) != value.as_ref(),
        }
    })
}

fn held_on_sign_in(session: &Session) -> bool {
    let Some(sign_in) = &session.adopted_sign_in else { return false };
    let env = session.dispatch.get("env").and_then(Value::as_object);
    crate::config::growthbook_gate("tengu_tethered_buoy")
        && sign_in_held(sign_in, |name| match env.and_then(|env| env.get(name)).filter(|value| !value.is_null()) {
            Some(value) => Some(value.as_str().unwrap_or_default().to_string()),
            None => std::env::var(name).ok(),
        })
}

fn held_on_gateway(session: &Session) -> bool {
    let service_env: BTreeMap<String, String> = std::env::vars().collect();
    let session_env = crate::bg_env::session_env(&service_env, &crate::bg_env::accepted_dispatch_env(session.dispatch.get("env")), &[]);
    crate::daemon::gateway::held_on_gateway(&session.dispatch, &session_env)
}

fn not_restarted(state: &str) -> &'static str {
    if state == "stopped" { NOT_RESTARTED_STOPPED } else { NOT_RESTARTED_IDLE }
}

fn crash_of(service: &Service, session: &Session, exit: Option<&Value>) -> Option<String> {
    if session.exec.is_some()
        || !session.ready.load(Ordering::SeqCst)
        || session.killed.load(Ordering::SeqCst)
        || service.stopping.load(Ordering::SeqCst)
        || crate::bg::stop_requested(&session.short)
    {
        return None;
    }
    let exit = exit?;
    let code = exit.get("code").and_then(Value::as_i64)?;
    if code == 0 {
        return None;
    }
    Some(match exit.get("signal").and_then(Value::as_str) {
        Some(signal) => format!("{signal} ({code})"),
        None => format!("exit {code}"),
    })
}

fn restart_dispatch(session: &Session, mut dispatch: Map<String, Value>) -> (Map<String, Value>, Option<(String, Map<String, Value>)>) {
    let transcript = crate::config::project_dir(Path::new(&session.cwd)).join(format!("{}.jsonl", session.session_id));
    let forked = dispatch.get("launch").and_then(|launch| launch.get("fork")) == Some(&Value::Bool(true));
    let mut forked_again = None;
    if crate::bg::conversation_saved(&session.short, &transcript) || (!forked && transcript.is_file()) {
        // The session's own launch flags, checked again by start_session.
        let flags = dispatch.get("respawnFlags").filter(|flags| flags.is_array()).cloned().unwrap_or_else(|| json!([]));
        dispatch.insert(
            "launch".into(),
            json!({"mode": "resume", "sessionId": session.session_id, "transcriptPath": transcript, "fork": false, "flagArgs": flags, "restoresTranscript": true}),
        );
    } else if forked && transcript.exists() {
        let fork_id = crate::bg::fresh_fork_id(Path::new(&session.cwd));
        forked_again = crate::bg::record_fork_id(&session.short, &fork_id).map(|before| (fork_id.clone(), before));
        dispatch.insert("sessionId".into(), json!(fork_id));
    }
    for (key, value) in [("short", &session.short), ("sessionId", &session.session_id), ("cwd", &session.cwd)] {
        dispatch.entry(key).or_insert_with(|| json!(value));
    }
    (dispatch, forked_again)
}

fn restart_in_place(service: &Arc<Service>, session: &Arc<Session>, dispatch: Map<String, Value>) -> bool {
    let (dispatch, forked_again) = restart_dispatch(session, dispatch);
    match start_session(service, &dispatch, Some(session)) {
        Ok(_) => {
            session.close_all("respawned");
            true
        }
        Err(reply) => {
            if let Some((fork_id, before)) = &forked_again {
                crate::bg::restore_fork_ids(&session.short, fork_id, before);
            }
            debug(&format!("[bg] {} could not restart: {reply}", session.short));
            false
        }
    }
}

fn finish_session(service: &Arc<Service>, session: &Arc<Session>, exit: Option<&Value>) {
    session.ended.store(true, Ordering::SeqCst);
    let stalled = session.stall_restart.load(Ordering::SeqCst);
    if (session.upgrading.load(Ordering::SeqCst) || stalled)
        && !session.killed.load(Ordering::SeqCst)
        && !service.stopping.load(Ordering::SeqCst)
        && !crate::bg::stop_requested(&session.short)
    {
        session.host_pid.store(0, Ordering::SeqCst);
        session.attempt.store(1, Ordering::SeqCst);
        let mut patch = Map::new();
        patch.insert("pid".into(), json!(0));
        patch.insert("state".into(), json!("starting"));
        patch.insert("detail".into(), json!(if stalled { "" } else { "upgrading" }));
        session.apply_patch(patch);
        let mut dispatch = session.dispatch.clone();
        // Only a restart after a crash resumes the turn it cut off.
        for key in ["crashRestart", "crashSpawns", "fastCrashStreak"] {
            dispatch.remove(key);
        }
        if stalled {
            let restarts = dispatch.get("attachStallRespawns").and_then(Value::as_u64).unwrap_or(0);
            dispatch.insert("source".into(), json!("respawn"));
            dispatch.insert("attachStallRespawns".into(), json!(restarts + 1));
        }
        if restart_in_place(service, session, dispatch) {
            return;
        }
    }
    if let Some(delete) = session.retiring.lock().ok().and_then(|retiring| *retiring) {
        settle_session(service, session, exit, Ending::Retired(delete));
        return;
    }
    let cause = exit_cause(service, session, exit);
    let cause_text = cause.clone();
    if let Some(detail) = gateway_lost(service, session, cause.as_deref()) {
        session.output(crash_notice(&detail).as_bytes());
        settle_session(service, session, exit, Ending::Crashed(detail));
        return;
    }
    if let Some(cause) = crash_of(service, session, exit) {
        let now = now_ms();
        let uptime = now.saturating_sub(session.started_at);
        let count = |key: &str| session.dispatch.get(key).and_then(Value::as_u64).unwrap_or(0);
        // An exit just after the computer woke is the sleep's doing: no
        // stop from outside, and no fast crash.
        let woke = woke_recently(service, session, now);
        let streak = if !woke && uptime < FAST_CRASH_MS { count("fastCrashStreak") + 1 } else { 0 };
        // A run that lasted starts the count of spawns over.
        let spawns = if uptime >= LONG_RUN_MS { 1 } else { count("crashSpawns").max(1) };
        if streak >= FAST_CRASHES {
            settle_session(service, session, exit, Ending::Crashed(format!("{cause} within {}s of spawn \u{d7}{streak}", FAST_CRASH_MS / 1000)));
        } else if spawns >= SPAWN_CAP {
            settle_session(service, session, exit, Ending::Crashed(cause));
        } else {
            let facts = CrashFacts::of(exit, cause_text.as_deref(), held_on_sign_in(session), held_on_gateway(session), woke);
            revive_after_crash(service.clone(), session.clone(), exit.cloned(), cause, streak, spawns, facts);
        }
        return;
    }
    if let Some(detail) = before_init(service, session, exit, cause.as_deref()) {
        settle_session(service, session, exit, Ending::Crashed(detail));
        return;
    }
    settle_session(service, session, exit, Ending::Exit);
}

fn gateway_lost(service: &Service, session: &Session, cause: Option<&str>) -> Option<String> {
    let cause = cause?;
    let job_dir = crate::config::config_dir().join("jobs").join(&session.short);
    let service_env: BTreeMap<String, String> = std::env::vars().collect();
    let session_env = crate::bg_env::session_env(&service_env, &crate::bg_env::accepted_dispatch_env(session.dispatch.get("env")), &[]);
    let detail = crate::daemon::gateway::lost_on_exit(cause, &session.dispatch, &session_env, &session.cwd, service.origin == "service");
    if detail.is_some() {
        let _ = crate::daemon::sidecar::take_detail(&job_dir, cause);
    }
    detail
}

fn exit_cause(service: &Service, session: &Session, exit: Option<&Value>) -> Option<String> {
    if session.exec.is_some() || session.killed.load(Ordering::SeqCst) || service.stopping.load(Ordering::SeqCst) {
        return None;
    }
    let code = exit?.get("code").and_then(Value::as_i64)?;
    if code == 0 {
        return None;
    }
    crate::daemon::sidecar::take_cause(&crate::config::config_dir().join("jobs").join(&session.short))
}

static FOLDER_REFUSED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"\[bg-spare\] post-claim init failed: EPERM: .{0,300}?(?:, chdir '|\b(?:uv_cwd|getcwd)\b)").expect("valid pattern")
});

const PRE_INIT_TAIL: usize = 200;

fn clean(text: &str) -> String {
    static ESCAPES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]").expect("valid pattern")
    });
    ESCAPES.replace_all(text, "").split_whitespace().collect::<Vec<_>>().join(" ")
}

fn pre_init_text(output: &str) -> Option<(String, String)> {
    let text = clean(output);
    if text.is_empty() {
        return None;
    }
    let count = text.chars().count();
    let tail = if count > PRE_INIT_TAIL {
        format!("\u{2026}{}", text.chars().skip(count - PRE_INIT_TAIL).collect::<String>())
    } else {
        text.clone()
    };
    Some((text, tail))
}

fn before_init(service: &Service, session: &Session, exit: Option<&Value>, cause: Option<&str>) -> Option<String> {
    if session.exec.is_some()
        || session.ready.load(Ordering::SeqCst)
        || session.killed.load(Ordering::SeqCst)
        || service.stopping.load(Ordering::SeqCst)
        || crate::bg::stop_requested(&session.short)
    {
        return None;
    }
    let exit = exit?;
    let code = exit.get("code").and_then(Value::as_i64).filter(|code| *code != 0)?;
    let printed = pre_init_text(&session.tail(TAIL_CHUNKS).concat());
    if printed.is_none() && session.attempt.load(Ordering::SeqCst) < 2 {
        return None;
    }
    let folder_refused = cfg!(target_os = "macos")
        && cause == Some("spare_postclaim:EPERM")
        && printed.as_ref().is_some_and(|(text, _)| FOLDER_REFUSED.is_match(text));
    let job_dir = crate::config::config_dir().join("jobs").join(&session.short);
    let detail = cause.and_then(|cause| crate::daemon::sidecar::take_detail(&job_dir, cause));
    let signal = exit.get("signal").and_then(Value::as_str);
    let said = Said { tail: printed.as_ref().map(|(_, tail)| tail.as_str()), detail: detail.as_deref(), cause };
    let low_memory = signal.is_none() && !folder_refused && said.words().is_none() && crate::daemon::memory::low_memory();
    Some(before_init_detail(signal, code, said, folder_refused.then_some(session.cwd.as_str()), low_memory))
}

#[derive(Clone, Copy, Default)]
struct Said<'a> {
    tail: Option<&'a str>,
    detail: Option<&'a str>,
    cause: Option<&'a str>,
}

impl Said<'_> {
    fn words(&self) -> Option<String> {
        if let Some(detail) = self.detail.map(clean).filter(|detail| !detail.is_empty()) {
            let count = detail.chars().count();
            return Some(if count <= 2 * DETAIL_SIDE {
                detail
            } else {
                let head: String = detail.chars().take(DETAIL_SIDE).collect();
                let tail: String = detail.chars().skip(count - DETAIL_SIDE).collect();
                format!("{head} \u{2026} {tail}")
            });
        }
        if let Some(tail) = self.tail {
            return Some(tail.to_string());
        }
        let cause = clean(self.cause?);
        if cause.is_empty() {
            return None;
        }
        Some(if cause.chars().count() <= CAUSE_CHARS { cause } else { format!("{}\u{2026}", cause.chars().take(CAUSE_CHARS - 1).collect::<String>()) })
    }
}

const DETAIL_SIDE: usize = 300;
const CAUSE_CHARS: usize = 80;

fn before_init_detail(signal: Option<&str>, code: i64, said: Said<'_>, refused_folder: Option<&str>, low_memory: bool) -> String {
    let exit = match signal {
        Some(signal) => format!("{signal} ({code})"),
        None => format!("exit {code}"),
    };
    let suffix = match (refused_folder, said.words()) {
        (Some(folder), _) => format!(" \u{2014} Check macOS Privacy & Security for this folder: {}", home_relative(folder)),
        (None, Some(words)) => format!(" \u{2014} {words}"),
        (None, None) if low_memory => " \u{2014} possibly low memory \u{2014} free some up and retry".to_string(),
        (None, None) => String::new(),
    };
    format!("{exit} before init{suffix}")
}

pub(crate) fn home_relative(path: &str) -> String {
    let Some(home) = dirs::home_dir().map(|home| home.to_string_lossy().into_owned()) else { return path.to_string() };
    if path == home {
        "~".into()
    } else if let Some(rest) = path.strip_prefix(&format!("{home}/")) {
        format!("~/{rest}")
    } else {
        path.to_string()
    }
}

fn revive_after_crash(service: Arc<Service>, session: Arc<Session>, exit: Option<Value>, cause: String, streak: u64, spawns: u64, facts: CrashFacts) {
    session.host_pid.store(0, Ordering::SeqCst);
    let mut patch = Map::new();
    patch.insert("pid".into(), json!(0));
    patch.insert("state".into(), json!("crashed"));
    patch.insert("detail".into(), json!(format!("{cause}; respawning")));
    session.apply_patch(patch);
    session.output(crash_notice(&format!("session crashed ({cause})")).as_bytes());
    log(&format!("bg crashed {} ({cause}); respawning", session.short));
    let record = crate::bg::job_record(&session.short);
    let (wait, follow_up) = match revival(record.as_ref(), facts, spawns, revival_needs(&session)) {
        Revival::Settled { notice, .. } => (SETTLED_GRACE, Some(notice)),
        Revival::StoppedOutside | Revival::HeldOnSignIn => (CRASH_RESTART_DELAY, None),
        Revival::Restart { .. } => (CRASH_RESTART_DELAY, (!facts.revival_guard || record.is_some()).then(|| RESTART_NOTICE.to_string())),
    };
    if let Some(text) = &follow_up {
        session.output(crash_notice(text).as_bytes());
    }
    std::thread::spawn(move || {
        let exit = exit.as_ref();
        std::thread::sleep(wait);
        if session.killed.load(Ordering::SeqCst) || service.stopping.load(Ordering::SeqCst) || crate::bg::stop_requested(&session.short) {
            return settle_session(&service, &session, exit, Ending::Exit);
        }
        let notice = |text: &str| {
            if follow_up.as_deref() != Some(text) {
                session.output(crash_notice(text).as_bytes());
            }
        };
        let needed = match revival(crate::bg::job_record(&session.short).as_ref(), facts, spawns, revival_needs(&session)) {
            Revival::Settled { notice: text, state, detail } => {
                notice(&text);
                return settle_session(&service, &session, exit, Ending::OnDisk(state, detail));
            }
            Revival::StoppedOutside => {
                return settle_session(&service, &session, exit, Ending::OnDisk("stopped".into(), STOPPED_OUTSIDE.into()));
            }
            Revival::HeldOnSignIn => {
                session.output(crash_notice(HELD_ON_SIGN_IN).as_bytes());
                return settle_session(&service, &session, exit, Ending::Crashed(HELD_ON_SIGN_IN.into()));
            }
            Revival::Restart { needed } => needed,
        };
        if follow_up.as_deref().is_some_and(|text| text != RESTART_NOTICE) {
            notice(RESTART_NOW_NOTICE);
        }
        let transcript = crate::config::project_dir(Path::new(&session.cwd)).join(format!("{}.jsonl", session.session_id));
        if !crate::bg::conversation_saved(&session.short, &transcript) {
            if let Some((_, state, detail)) = needed {
                notice(NOT_RESTARTED_NO_CONVERSATION);
                return settle_session(&service, &session, exit, Ending::OnDisk(state, detail));
            }
            let created = session.dispatch.get("createdAt").and_then(Value::as_i64).unwrap_or(session.started_at as i64);
            if crate::session::transcript_deleted_since(&transcript, created) {
                notice(NOT_RESTARTED_NO_CONVERSATION);
                return settle_session(&service, &session, exit, Ending::OnDisk("stopped".into(), "stopped".into()));
            }
        }
        let mut dispatch = session.dispatch.clone();
        dispatch.insert("crashRestart".into(), json!(true));
        dispatch.insert("crashSpawns".into(), json!(spawns + 1));
        dispatch.insert("fastCrashStreak".into(), json!(streak));
        if !restart_in_place(&service, &session, dispatch) {
            settle_session(&service, &session, exit, Ending::Crashed(cause));
        }
    });
}

fn revival_needs(session: &Session) -> impl FnOnce() -> (bool, bool) + '_ {
    move || (session.inner.lock().is_ok_and(|inner| !inner.viewers.is_empty()), crate::bg::load_pins().unwrap_or_default().contains(&session.short))
}

fn settle_session(service: &Arc<Service>, session: &Arc<Session>, exit: Option<&Value>, ending: Ending) {
    if let Ok(mut sessions) = service.sessions.lock() {
        if sessions.get(&session.short).is_some_and(|current| Arc::ptr_eq(current, session)) {
            sessions.remove(&session.short);
        }
        write_records(&sessions);
    }
    // A session the user asked to stop ended as stopped, however it went.
    let asked = crate::bg::stop_requested(&session.short);
    let killed = session.killed.load(Ordering::SeqCst) || asked;
    let output = last_output(session);
    let worker_exited = exit.is_some_and(|exit| exit.get("code").and_then(Value::as_i64).is_some());
    let forced = session.forced_end.lock().ok().and_then(|forced| forced.clone());
    let (state, outcome, detail) = match (ending, forced) {
        _ if killed => record_end(&session.short, true, exit, &output),
        (Ending::Retired(delete), _) => {
            crate::bg::mark_retired(&session.short, worker_exited, delete);
            ("done", "done", String::new())
        }
        (Ending::OnDisk(state, detail), _) => {
            crate::bg::mark_ended(&session.short, &state, &detail, "", worker_exited);
            match state.as_str() {
                "done" => ("done", "done", detail),
                "failed" => ("failed", "failed", detail),
                _ => ("stopped", "killed", detail),
            }
        }
        (_, Some(detail)) => {
            crate::bg::mark_ended(&session.short, "failed", &detail, "", worker_exited);
            ("failed", "failed", detail)
        }
        (Ending::Crashed(detail), None) => {
            crate::bg::mark_ended(&session.short, "failed", &detail, &output, worker_exited);
            ("failed", "crashed", detail)
        }
        (Ending::Exit, None) => record_end(&session.short, false, exit, &output),
    };
    if asked {
        crate::bg::mark_stopped(&session.short);
    }
    if outcome == "crashed" && !detail.is_empty() {
        log(&format!("bg settled {} ({outcome}): {}", session.short, detail.replace('\n', " \u{b7} ")));
        // Its last words go to the debug log too.
        if let Some(last) = output.lines().last() {
            debug(&format!("[bg] {} last output: {last}", session.short));
        }
    } else {
        log(&format!("bg settled {} ({outcome})", session.short));
    }
    session.close_all(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_refills_never_keep_two_spare_hosts() {
        let slot = Arc::new(Mutex::new(SpareSlot::<u32>::default()));
        let live = Arc::new(AtomicU32::new(0));
        let most = Arc::new(AtomicU32::new(0));
        let minted = Arc::new(AtomicU32::new(0));
        let threads: Vec<_> = (0..8)
            .map(|index| {
                let (slot, live, most, minted) = (slot.clone(), live.clone(), most.clone(), minted.clone());
                std::thread::spawn(move || {
                    for round in 0..400u32 {
                        if let Refill::Start = refill_spare(&slot, true, false, || true) {
                            let now = live.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(now, Ordering::SeqCst);
                            minted.fetch_add(1, Ordering::SeqCst);
                            std::thread::yield_now();
                            assert!(settle_spare_start(&slot, Some(index * 1000 + round), true).is_none());
                        }
                        if round % 2 == 1 {
                            let mut claimed = slot.lock().unwrap();
                            if claimed.spare.take().is_some() {
                                live.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        std::thread::yield_now();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(minted.load(Ordering::SeqCst) > 1, "the refills never cycled");
        assert_eq!(most.load(Ordering::SeqCst), 1);
        let left = slot.lock().unwrap();
        assert!(!left.starting);
        assert_eq!(live.load(Ordering::SeqCst), u32::from(left.spare.is_some()));
    }

    #[test]
    fn a_refill_during_or_after_a_start_starts_nothing() {
        let slot = Mutex::new(SpareSlot::<u32>::default());
        assert!(matches!(refill_spare(&slot, true, false, || true), Refill::Start));
        assert!(matches!(refill_spare(&slot, true, false, || true), Refill::Idle));
        assert!(settle_spare_start(&slot, Some(1), true).is_none());
        assert!(matches!(refill_spare(&slot, true, false, || true), Refill::Idle));
        assert_eq!(slot.lock().unwrap().spare, Some(1));
        let slot = Mutex::new(SpareSlot::<u32>::default());
        assert!(matches!(refill_spare(&slot, true, false, || true), Refill::Start));
        assert_eq!(settle_spare_start(&slot, Some(2), false), Some(2));
        assert!(matches!(refill_spare(&slot, true, false, || true), Refill::Start));
        assert_eq!(settle_spare_start(&slot, None, false), None);
        assert!(matches!(refill_spare(&slot, true, false, || false), Refill::Idle));
        assert!(!slot.lock().unwrap().starting);
    }

    #[test]
    fn a_refill_ends_the_spare_when_disabled_or_low_on_memory() {
        for (enabled, low_memory) in [(false, false), (true, true), (false, true)] {
            let slot = Mutex::new(SpareSlot { spare: Some(7u32), starting: false });
            assert!(matches!(refill_spare(&slot, enabled, low_memory, || true), Refill::End(7)));
            assert!(slot.lock().unwrap().spare.is_none());
            assert!(matches!(
                refill_spare(&slot, enabled, low_memory, || panic!("no start is considered")),
                Refill::Idle
            ));
            assert!(!slot.lock().unwrap().starting);
        }
        let slot = Mutex::new(SpareSlot::<u32>::default());
        assert!(matches!(refill_spare(&slot, true, false, || true), Refill::Start));
        assert!(matches!(refill_spare(&slot, true, true, || true), Refill::Idle));
        assert!(settle_spare_start(&slot, Some(3), true).is_none());
        assert!(matches!(refill_spare(&slot, true, true, || true), Refill::End(3)));
    }

    #[test]
    fn a_new_viewer_is_shown_the_session_from_its_repaint() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        theirs.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut viewer = Viewer { attach_id: "a".into(), outlet: Outlet::new(ours).unwrap(), caps: Value::Null, held: Some(Held::default()), ticking: true, seen_output: false };
        let read = |stream: &UnixStream| {
            let mut buffer = [0u8; 256];
            let mut stream = stream;
            stream.read(&mut buffer).map(|n| String::from_utf8_lossy(&buffer[..n]).into_owned()).unwrap_or_default()
        };
        assert!(viewer.deliver(b"stale frame ab\x1b[", "\x1b[?2004h"));
        assert_eq!(read(&theirs), "");
        assert!(viewer.ticking);
        assert!(viewer.deliver(b"2Jfresh", "\x1b[?2004h"));
        assert_eq!(read(&theirs), "\x1b[?2004he ab\x1b[2Jfresh");
        assert!(!viewer.ticking && viewer.held.is_none() && viewer.seen_output);
        assert!(viewer.deliver(b"more", ""));
        assert_eq!(read(&theirs), "more");
    }

    fn bare_session(short: &str) -> Arc<Session> {
        Arc::new(Session {
            short: short.into(),
            session_id: String::new(),
            cwd: String::new(),
            nonce: String::new(),
            source: String::new(),
            started_at: 0,
            socket: PathBuf::new(),
            host_auth: String::new(),
            rv_socket: PathBuf::new(),
            rv_auth: String::new(),
            cli_version: String::new(),
            via: "cold".into(),
            dispatch: Map::new(),
            adopted_at: None,
            login_session: None,
            adopted_sign_in: None,
            attempt: AtomicU32::new(1),
            host_pid: AtomicU32::new(0),
            host: Mutex::new(None),
            rv: Mutex::new(None),
            rv_rejected: AtomicBool::new(false),
            last_input: Mutex::new(None),
            host_woke_ms: AtomicU64::new(0),
            killed: AtomicBool::new(false),
            upgrading: AtomicBool::new(false),
            stall_restart: AtomicBool::new(false),
            retiring: Mutex::new(None),
            ready: AtomicBool::new(false),
            forced_end: Mutex::new(None),
            ended: AtomicBool::new(false),
            inner: initial_inner("running", ""),
            pending: Mutex::new(None),
            host_identity: Mutex::new(String::new()),
            exec: None,
        })
    }

    /// Reads one stream until `want` bytes came or it has been quiet for 300 ms.
    fn drain(stream: &UnixStream, want: usize) -> Vec<u8> {
        // macOS refuses the option on a socket whose peer is already shut,
        // and a read from that one ends at once anyway.
        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
        let mut got = Vec::new();
        let mut buffer = [0u8; 65_536];
        let mut stream = stream;
        while got.len() < want {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => got.extend_from_slice(&buffer[..read]),
            }
        }
        got
    }

    #[test]
    fn a_recipient_more_than_a_mebibyte_behind_is_cut_off_when_more_comes() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        // No writer thread: everything sent stays unwritten.
        let outlet = Outlet { stream: ours, shared: Arc::new(OutletShared { queue: Mutex::new(OutletQueue::default()), ready: std::sync::Condvar::new() }) };
        assert!(outlet.send(&vec![b'x'; BACKLOG_LIMIT - 1], true));
        assert!(outlet.send(b"y", true));
        // Exactly 1 MiB behind is not past the limit; the next send finds it past.
        assert!(outlet.send(b"z", true));
        assert_eq!(outlet.queue().bytes, BACKLOG_LIMIT + 1);
        // Unchecked bytes (a held frame, a notice) are queued whatever the backlog.
        assert!(outlet.send(b"notice", false));
        assert!(!outlet.send(b"more", true));
        assert!(outlet.queue().end == OutletEnd::Closed);
        assert!(!outlet.send(b"after", false));
        // The recipient's socket is shut, as `destroy()` shuts it.
        assert_eq!(drain(&theirs, usize::MAX), b"");
    }

    #[test]
    fn a_stalled_subscriber_is_cut_off_and_holds_up_no_one() {
        let session = bare_session("fanout");
        let (stalled_ours, stalled_theirs) = UnixStream::pair().unwrap();
        let (live_ours, live_theirs) = UnixStream::pair().unwrap();
        {
            let mut inner = session.inner.lock().unwrap();
            inner.subscribers.push(Outlet::new(stalled_ours).unwrap());
            inner.subscribers.push(Outlet::new(live_ours).unwrap());
        }
        // 2 MiB of output: far more than a socket buffer holds for the
        // reader that never reads.
        let piece = "x".repeat(4096);
        let line = format!("{}\n", json!({"type": "stream", "line": piece}));
        let want = line.len() * 512;
        let reader = std::thread::spawn(move || drain(&live_theirs, want));
        let started = Instant::now();
        for index in 0..512 {
            session.output(piece.as_bytes());
            // Paced well under what a reading peer takes, so only the
            // reader that never reads falls a mebibyte behind.
            if index % 16 == 15 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        let took = started.elapsed();
        let live = reader.join().unwrap();
        assert_eq!(live, line.repeat(512).into_bytes(), "the reading subscriber got every line, in order");
        assert!(took < Duration::from_secs(2), "output took {took:?}");
        assert_eq!(session.inner.lock().unwrap().subscribers.len(), 1);
        let stalled = drain(&stalled_theirs, usize::MAX);
        // It got what its socket took before it fell behind, then its end.
        assert!(stalled.len() < want, "{}", stalled.len());
    }

    #[test]
    fn a_settled_session_flushes_each_subscriber_before_closing_it() {
        let session = bare_session("settle");
        let (ours, theirs) = UnixStream::pair().unwrap();
        session.inner.lock().unwrap().subscribers.push(Outlet::new(ours).unwrap());
        session.output(b"last words");
        let mut patch = Map::new();
        patch.insert("state".into(), json!("done"));
        session.apply_patch(patch);
        session.close_all("done");
        let got = String::from_utf8(drain(&theirs, usize::MAX)).unwrap();
        assert_eq!(got, concat!(
            "{\"type\":\"stream\",\"line\":\"last words\"}\n",
            "{\"type\":\"state\",\"patch\":{\"state\":\"done\"}}\n",
            "{\"type\":\"settled\",\"outcome\":\"done\"}\n",
        ));
    }

    #[test]
    fn an_adopted_orphan_is_seeded_in_the_references_record_shape() {
        let booting = json!({"short": "abcd1234", "state": "starting", "tempo": "active", "detail": "", "intent": "fix it",
            "sessionId": "s-1", "cwd": "/w", "startedAt": 1_700_000_000_000u64});
        let seeded = orphan_state(&booting, Some("swept"), "2026-12-08T00:00:00.000Z");
        assert_eq!(serde_json::to_string(&seeded).unwrap(), concat!(
            r#"{"state":"working","detail":"","tempo":"blocked","needs":"send a prompt to start","output":null,"children":null,"#,
            r#""linkScanOffset":0,"template":"bg","respawnFlags":[],"providerEnv":{"CLAUDE_CODE_MCP_SERVE_CHILD":"owed"},"#,
            r#""intent":"fix it","sessionId":"s-1","resumeSessionId":"s-1","daemonShort":"abcd1234","cwd":"/w","#,
            r#""createdAt":"2023-11-14T22:13:20.000Z","updatedAt":"2026-12-08T00:00:00.000Z","firstTerminalAt":null,"backend":"daemon"}"#,
        ));
        let done = json!({"short": "abcd1234", "state": "done", "tempo": "idle", "routine": "nightly", "agent": "reviewer",
            "createdAt": "2026-12-07T10:00:00Z"});
        let seeded = orphan_state(&done, Some("x"), "2026-12-08T00:00:00.000Z");
        assert_eq!(seeded["state"], "done");
        assert_eq!(seeded["tempo"], "idle");
        assert_eq!(seeded["detail"], "starting\u{2026}");
        assert_eq!(seeded["inFlight"], json!({"tasks": 0, "queued": 0, "kinds": []}));
        assert_eq!(seeded["template"], "reviewer");
        assert_eq!(seeded["providerEnv"]["CLAUDE_CODE_MCP_SERVE_CHILD"], "1");
        assert_eq!(seeded["createdAt"], "2026-12-07T10:00:00.000Z");
    }

    #[test]
    fn guarded_eviction_requires_the_control_key() {
        assert!(requires_key("guarded-evict-v1"));
        assert!(requires_key("kill"));
        assert!(!requires_key("nudge"));
    }

    #[test]
    fn a_credential_check_without_the_control_key_is_refused() {
        assert_eq!(
            missing_key_refusal("check-credential"),
            Some(json!({"ok": false, "error": "check-credential rejected: this client didn't present the daemon control key", "code": "EAUTH"}))
        );
        assert_eq!(missing_key_refusal("ping"), None);
    }

    #[test]
    fn job_dispatch_rejects_removed_or_replaced_session() {
        let state = json!({"sessionId": "current", "resumeSessionId": "resume"});
        let state = state.as_object().unwrap();
        for source in ["shell", "slash", "fleet"] {
            assert!(dispatch_matches_job(source, "current", Some(state)));
            assert!(dispatch_matches_job(source, "resume", Some(state)));
            assert!(!dispatch_matches_job(source, "old", Some(state)));
            assert!(!dispatch_matches_job(source, "current", None));
        }
        assert!(dispatch_matches_job("spare", "spare", None));
    }

    #[test]
    fn prompt_launch_checks_effective_agents_before_dispatch() {
        let args = |items: &[&str]| items.iter().map(|item| item.to_string()).collect::<Vec<_>>();
        assert!(check_prompt_agents(&args(&["--session-id", "123", "--agents=agents.json", "--", "hello"])).is_err());
        assert!(check_prompt_agents(&args(&["--session-id", "123", "--agents", "agents.json", "--agents={}", "--", "hello"])).is_ok());
        assert!(check_prompt_agents(&args(&["--session-id", "123", "--agents={}", "--agents", "agents.json", "--", "hello"])).is_err());
        assert!(check_prompt_agents(&args(&["--session-id", "123", "--", "--agents=agents.json"])).is_ok());
        assert!(check_prompt_agents(&args(&["--session-id", "123", "--settings=--agents=agents.json", "--", "hello"])).is_ok());
        assert!(check_prompt_agents(&args(&["--unknown", "--agents=agents.json", "--", "hello"])).is_err());
        assert!(check_prompt_agents(&args(&["--unknown", "value", "--", "--agents=agents.json"])).is_ok());
    }

    #[test]
    fn a_crashed_session_is_restarted_only_while_something_still_needs_it() {
        let record = |value: Value| value.as_object().cloned().unwrap();
        let facts = CrashFacts { own_crash: true, outside_stop: false, held_on_sign_in: false, held_on_gateway: false, restart_gate: true, revival_guard: true };
        let done = record(json!({"state": "done", "tempo": "idle", "detail": "d", "inFlight": {"kinds": ["session_cron"]}}));
        assert_eq!(
            revival(Some(&done), facts, 3, || (false, false)),
            Revival::Restart { needed: Some(("session_cron", "done".into(), "d".into())) }
        );
        assert_eq!(
            revival(Some(&done), facts, 4, || (false, false)),
            Revival::Settled { notice: "not restarted \u{2014} this session crashed again after 3 restarts (the conversation is saved)".into(), state: "done".into(), detail: "d".into() }
        );
        let idle = record(json!({"state": "done", "tempo": "idle"}));
        assert_eq!(revival(Some(&idle), facts, 1, || (false, true)), Revival::Restart { needed: Some(("pinned", "done".into(), String::new())) });
        assert!(matches!(revival(Some(&idle), CrashFacts { own_crash: false, ..facts }, 1, || (true, true)), Revival::Settled { notice, .. } if notice == NOT_RESTARTED_IDLE));
        let working = record(json!({"state": "working", "tempo": "active", "interactiveLineage": true}));
        assert_eq!(revival(Some(&working), CrashFacts { outside_stop: true, ..facts }, 1, || (false, false)), Revival::StoppedOutside);
        assert_eq!(revival(Some(&working), CrashFacts { held_on_sign_in: true, ..facts }, 1, || (false, false)), Revival::HeldOnSignIn);
        assert_eq!(revival(Some(&working), facts, 1, || (false, false)), Revival::Restart { needed: None });
        let unknown = AdoptedSignIn { selected: None, profiles_to_name: false };
        assert!(!sign_in_held(&unknown, |_| None));
        assert!(sign_in_held(&unknown, |name| (name == "ANTHROPIC_PROFILE").then(|| "work".into())));
        let read = AdoptedSignIn { selected: Some([("ANTHROPIC_PROFILE".to_string(), "work".to_string())].into()), profiles_to_name: true };
        assert!(!sign_in_held(&read, |name| (name == "ANTHROPIC_PROFILE").then(|| " work ".into())));
        assert!(sign_in_held(&read, |_| None));
    }

    #[test]
    fn a_held_sessions_build_is_looked_for_beside_the_running_one() {
        let versions = Path::new("/home/u/.local/share/claude/versions");
        let installed = versions.join(crate::VERSION);
        assert_eq!(sibling_build(&installed, Some(versions), "2.1.300"), Some(versions.join("2.1.300")));
        assert_eq!(sibling_build(&installed, Some(versions), ".."), None);
        assert_eq!(sibling_build(&installed, Some(versions), "2.1/300"), None);
        let cask = Path::new("/opt/homebrew/Caskroom/claude-code").join(crate::VERSION).join("claude");
        assert_eq!(sibling_build(&cask, Some(versions), "2.1.300"), Some(Path::new("/opt/homebrew/Caskroom/claude-code/2.1.300/claude").to_path_buf()));
        let other_cask = Path::new("/opt/homebrew/Caskroom/claude-code/0.0.1/claude");
        assert_eq!(sibling_build(other_cask, Some(versions), "2.1.300"), None);
        assert_eq!(sibling_build(Path::new("/usr/local/bin/claude"), Some(versions), "2.1.300"), None);
    }

    #[test]
    fn a_gateway_hold_or_a_wake_keeps_a_crash_from_being_read_as_needed_or_stopped() {
        let record = |value: Value| value.as_object().cloned().unwrap();
        let facts = CrashFacts { own_crash: true, outside_stop: false, held_on_sign_in: false, held_on_gateway: true, restart_gate: true, revival_guard: true };
        let done = record(json!({"state": "done", "tempo": "idle", "detail": "d"}));
        assert_eq!(
            revival(Some(&done), facts, 1, || (true, true)),
            Revival::Settled { notice: NOT_RESTARTED_IDLE.into(), state: "done".into(), detail: "d".into() }
        );
        let hup = json!({"code": 129});
        let signal = json!({"code": 1, "signal": "SIGTERM"});
        assert!(CrashFacts::of(Some(&hup), None, false, false, false).outside_stop);
        assert!(CrashFacts::of(Some(&signal), None, false, false, false).outside_stop);
        assert!(!CrashFacts::of(Some(&hup), None, false, false, true).outside_stop);
        assert!(!CrashFacts::of(Some(&signal), None, false, false, true).outside_stop);
        let working = record(json!({"state": "working", "tempo": "active", "interactiveLineage": true}));
        let woke = CrashFacts::of(Some(&signal), None, false, false, true);
        assert_eq!(revival(Some(&working), woke, 1, || (false, false)), Revival::Restart { needed: None });
        if crate::daemon::gateway::mark_enabled() && !crate::bg_env::on_gateway(&BTreeMap::new()) {
            let routed = record(json!({"gatewayRouted": true}));
            assert!(crate::daemon::gateway::held_on_gateway(&routed, &BTreeMap::new()));
            let on_word = record(json!({"gatewayRouted": true, "gatewayOnWord": true}));
            assert!(!crate::daemon::gateway::held_on_gateway(&on_word, &BTreeMap::new()));
            assert!(!crate::daemon::gateway::held_on_gateway(&Map::new(), &BTreeMap::new()));
        }
    }

    #[test]
    fn an_empty_fork_quit_from_the_agents_view_ends_at_once_unless_it_took_work() {
        let state = |value: Value| value.as_object().cloned().unwrap_or_default();
        let now = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:01:00Z").unwrap().timestamp_millis();
        let quit = RetireAsk { idle: RETIRE_IDLE, bridged: RETIRE_IDLE, finished: RETIRE_IDLE, shed_monitoring_only: false, empty_at_quit: true };
        let sweep = sweep_ask(false, false);
        let verdict = |value: &Value, ask: &RetireAsk| retire_verdict(&state(value.clone()), "repl", false, false, ask, now);
        let empty = json!({"state": "working", "tempo": "blocked", "template": "bg", "needs": crate::bg::NEEDS_PROMPT,
            "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z", "inFlight": {"tasks": 0, "queued": 0, "kinds": []}});
        assert_eq!(verdict(&empty, &sweep), Retire::Keep("empty-idle-grace"));
        assert_eq!(verdict(&empty, &quit), Retire::Retire { cause: "empty-quit", idle_ms: 60_000, delete: true });
        let mut bridged = empty.clone();
        bridged["bridgeSessionId"] = json!("b");
        assert_eq!(verdict(&bridged, &quit), Retire::Keep("bridged"));
        let mut queued = empty.clone();
        queued["inFlight"] = json!({"tasks": 0, "queued": 1, "kinds": []});
        assert_eq!(verdict(&queued, &quit), Retire::Keep("inflight"));
        let mut unknown = empty.clone();
        unknown.as_object_mut().unwrap().remove("inFlight");
        assert_eq!(verdict(&unknown, &quit), Retire::Keep("inflight"));
        let mut prompted = empty.clone();
        prompted["queuedPrompt"] = json!("hi");
        assert_eq!(verdict(&prompted, &quit), Retire::Keep("not-empty"));
        let mut asking = empty.clone();
        asking["needs"] = json!("permission");
        assert_eq!(verdict(&asking, &quit), Retire::Keep("not-empty"));
        let mut named = empty.clone();
        named["name"] = json!("work");
        assert_eq!(verdict(&named, &quit), Retire::Keep("not-empty"));
        assert!(requires_key("retire-if-empty"));
        assert_eq!(
            missing_key_refusal("retire-if-empty"),
            Some(json!({"ok": false, "error": "retire-if-empty rejected: the daemon control key is missing or doesn't match", "code": "EAUTH"}))
        );
    }

    #[test]
    fn newer_versions_compare_numerically() {
        assert!(version_newer("2.1.310", "2.1.309"));
        assert!(version_newer("2.10.0", "2.9.9"));
        assert!(!version_newer("2.1.309", "2.1.309"));
        assert!(!version_newer("2.1.200", "2.1.309"));
        assert!(!version_newer("junk", "2.1.309"));
        assert!(version_newer("2.1.310-dev.20261030.t120000", "2.1.309"));
    }

    #[test]
    fn daemon_start_retries_only_a_missing_process_identity() {
        let mut probes = [Some("first".into())].into_iter();
        assert_eq!(supervisor_start(|| probes.next().unwrap(), |_| panic!("unexpected retry")).as_deref(), Some("first"));
        for second in [Some("retry".to_string()), None] {
            let mut probes = [None, second.clone()].into_iter();
            let mut waited = None;
            assert_eq!(supervisor_start(|| probes.next().unwrap(), |duration| waited = Some(duration)), second);
            assert_eq!(waited, Some(Duration::from_millis(250)));
        }
    }

    #[test]
    fn process_starts_read_only_in_the_reference_layout() {
        let spaced = lstart_seconds("Sun Nov  1 13:08:19 2026").unwrap();
        assert_eq!(lstart_seconds(" Sun Nov 1 13:08:19 2026\n"), Some(spaced));
        assert_eq!(lstart_seconds("Sun Nov  1 13:08:20 2026"), Some(spaced + 1));
        assert_eq!(lstart_seconds("Mon Nov  1 13:08:19 2026"), None);
        assert_eq!(lstart_seconds("dim. 1 nov. 13:08:19 2026"), None);
        assert_eq!(lstart_seconds("Sun Nov  1 13:08 2026"), None);
        assert_eq!(lstart_seconds(""), None);
    }

    #[test]
    fn log_text_escapes_like_the_reference() {
        assert_eq!(log_text("bg spawned 1a2b3c4d (shell)  \n"), "bg spawned 1a2b3c4d (shell)");
        assert_eq!(log_text("tab\there\u{1b}[0m\u{200b}"), "tab\\u0009here\\u001b[0m\\u200b");
        assert_eq!(log_text("two\nlines"), "\"two\\nlines\"");
        assert_eq!(log_text("\u{2500}\u{2500} caf\u{e9}"), "\u{2500}\u{2500} caf\u{e9}");
    }

    fn lock_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bgs-lock-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn record(pid: u32, started_at: u64) -> Value {
        json!({"pid": pid, "startedAt": started_at, "origin": "transient"})
    }

    fn sleeper() -> std::process::Child {
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        }
        #[cfg(not(windows))]
        {
            std::process::Command::new("sleep").arg("30").spawn().unwrap()
        }
    }

    fn finished() -> std::process::Child {
        #[cfg(windows)]
        {
            std::process::Command::new("cmd").args(["/c", "exit 0"]).spawn().unwrap()
        }
        #[cfg(not(windows))]
        {
            std::process::Command::new("true").spawn().unwrap()
        }
    }

    fn entries(dir: &Path) -> usize {
        std::fs::read_dir(dir).unwrap().count()
    }

    #[test]
    fn lock_is_created_when_absent_refused_to_a_live_holder_and_replaced_when_stale() {
        let dir = lock_dir();
        let path = dir.join("daemon.lock");
        let mut holder = sleeper();
        let first = record(holder.id(), 1);
        assert_eq!(claim_lock(&path, &first, Duration::ZERO).unwrap(), Claim::Won);
        assert!(names(read_lock(&path).as_ref(), &first));
        let second = record(std::process::id(), 2);
        assert_eq!(claim_lock(&path, &second, Duration::ZERO).unwrap(), Claim::HeldBy(holder.id().to_string()));
        assert!(names(read_lock(&path).as_ref(), &first));
        holder.kill().unwrap();
        holder.wait().unwrap();
        assert_eq!(claim_lock(&path, &second, Duration::ZERO).unwrap(), Claim::Won);
        assert!(names(read_lock(&path).as_ref(), &second));
        assert_eq!(entries(&dir), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unreadable_or_own_pid_locks_are_replaced() {
        let dir = lock_dir();
        let path = dir.join("daemon.lock");
        std::fs::write(&path, "junk").unwrap();
        let mine = record(std::process::id(), 2);
        assert_eq!(claim_lock(&path, &mine, Duration::ZERO).unwrap(), Claim::Won);
        write_private(&path, record(std::process::id(), 1).to_string().as_bytes()).unwrap();
        assert_eq!(claim_lock(&path, &mine, Duration::ZERO).unwrap(), Claim::Won);
        assert!(names(read_lock(&path).as_ref(), &mine));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stale_lock_replaced_twice_keeps_only_the_last_writer() {
        let dir = lock_dir();
        let path = dir.join("daemon.lock");
        let mut gone = finished();
        let gone_pid = gone.id();
        gone.wait().unwrap();
        drop(gone);
        write_private(&path, record(gone_pid, 1).to_string().as_bytes()).unwrap();
        let mut rival = sleeper();
        let rival_record = record(rival.id(), 3);
        let mine = record(std::process::id(), 2);
        let writer = {
            let (path, mine, rival_record) = (path.clone(), mine.clone(), rival_record.clone());
            std::thread::spawn(move || {
                while !names(read_lock(&path).as_ref(), &mine) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                write_private(&path, rival_record.to_string().as_bytes()).unwrap();
            })
        };
        let claim = claim_lock(&path, &mine, Duration::from_millis(500)).unwrap();
        writer.join().unwrap();
        let lost_to_rival = Claim::LostTo(Some(rival.id().to_string()));
        assert!(claim == Claim::Lost || claim == lost_to_rival, "{claim:?}");
        assert!(names(read_lock(&path).as_ref(), &rival_record));
        rival.kill().unwrap();
        rival.wait().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_starts_leave_exactly_one_winner() {
        let dir = lock_dir();
        let path = dir.join("daemon.lock");
        let mut holders: Vec<_> = (0..4).map(|_| sleeper()).collect();
        let barrier = Arc::new(std::sync::Barrier::new(holders.len()));
        let starts: Vec<_> = holders
            .iter()
            .enumerate()
            .map(|(index, holder)| {
                let (path, barrier, lock) = (path.clone(), barrier.clone(), record(holder.id(), index as u64));
                std::thread::spawn(move || {
                    barrier.wait();
                    claim_lock(&path, &lock, Duration::from_millis(50)).unwrap()
                })
            })
            .collect();
        let claims: Vec<Claim> = starts.into_iter().map(|start| start.join().unwrap()).collect();
        assert_eq!(claims.iter().filter(|claim| **claim == Claim::Won).count(), 1);
        let winner = pid_text(&read_lock(&path).unwrap());
        for claim in claims.iter().filter(|claim| **claim != Claim::Won) {
            assert_eq!(*claim, Claim::HeldBy(winner.clone()));
        }
        for holder in &mut holders {
            holder.kill().unwrap();
            holder.wait().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lost_races_use_the_reference_words() {
        assert_eq!(Claim::Won.refusal(), None);
        assert_eq!(
            Claim::HeldBy("7".into()).refusal().as_deref(),
            Some("another daemon won the lock race (pid=7) \u{2014} exiting")
        );
        assert_eq!(Claim::Lost.refusal().as_deref(), Some("another daemon won the lock race \u{2014} exiting"));
        assert_eq!(
            Claim::LostTo(Some("7".into())).refusal().as_deref(),
            Some("another daemon won the lock race (lock now held by pid=7) \u{2014} exiting")
        );
        assert_eq!(
            Claim::LostTo(None).refusal().as_deref(),
            Some("another daemon won the lock race (lock now gone) \u{2014} exiting")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn an_unreaped_worker_counts_as_gone() {
        let mut child = std::process::Command::new("/bin/sh").args(["-c", "exit 0"]).spawn().expect("sh");
        let pid = child.id();
        let identity = process_identity(pid).unwrap_or_default();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !zombie(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(zombie(pid));
        assert!(process_gone(pid, &identity));
        assert!(!process_gone(std::process::id(), &process_identity(std::process::id()).unwrap_or_default()));
        child.wait().expect("reap");
    }

    #[test]
    fn only_a_known_change_of_graphical_login_invalidates_a_worker() {
        assert!(changed_login(Some(42), Some(43)));
        assert!(!changed_login(Some(42), Some(42)));
        assert!(!changed_login(None, Some(42)));
        assert!(!changed_login(Some(42), None));
    }

    #[test]
    fn an_update_leaves_a_session_with_work_in_flight_running() {
        let state = |value: Value| value.as_object().cloned().unwrap_or_default();
        let idle = state(json!({"state": "working", "tempo": "idle", "inFlight": {"tasks": 0, "queued": 0, "kinds": []}}));
        assert_eq!(stale_respawn_refusal(&idle, false), None);
        let waking = state(json!({"state": "working", "tempo": "idle", "inFlight": {"tasks": 1, "queued": 0, "kinds": ["session_cron"]}}));
        assert_eq!(stale_respawn_refusal(&waking, false), Some("inflight"));
        let queued = state(json!({"state": "working", "tempo": "idle", "inFlight": {"tasks": 0, "queued": 2, "kinds": []}}));
        assert_eq!(stale_respawn_refusal(&queued, false), Some("inflight"));
        assert_eq!(stale_respawn_refusal(&state(json!({"state": "done", "tempo": "idle"})), false), Some("settled"));
        assert_eq!(stale_respawn_refusal(&state(json!({"state": "working", "tempo": "active"})), false), Some("busy"));
        assert_eq!(stale_respawn_refusal(&idle, true), Some("busy"));
    }

    #[test]
    fn a_settled_idle_session_is_retired_but_a_pending_loop_wakeup_keeps_it() {
        let state = |value: Value| value.as_object().cloned().unwrap_or_default();
        let now = chrono::DateTime::parse_from_rfc3339("2026-01-01T02:00:00Z").unwrap().timestamp_millis();
        let hour = sweep_ask(false, false);
        let minute = sweep_ask(true, false);
        let verdict = |value: Value, ask: &RetireAsk| retire_verdict(&state(value), "cli", false, false, ask, now);
        let done = json!({"state": "done", "tempo": "idle", "template": "bg", "intent": "fix it",
            "updatedAt": "2026-01-01T00:00:00Z", "inFlight": {"tasks": 0, "queued": 0, "kinds": []}});
        assert_eq!(verdict(done.clone(), &hour), Retire::Retire { cause: "settled", idle_ms: 7_200_000, delete: false });
        let mut prompt = done.clone();
        prompt["state"] = json!("working");
        assert_eq!(verdict(prompt, &hour), Retire::Retire { cause: "idle-prompt", idle_ms: 7_200_000, delete: false });
        let mut recent = done.clone();
        recent["updatedAt"] = json!("2026-01-01T01:30:00Z");
        assert_eq!(verdict(recent.clone(), &hour), Retire::Keep("grace"));
        assert!(matches!(verdict(recent, &minute), Retire::Retire { cause: "settled", .. }));
        let mut waking = done.clone();
        waking["inFlight"] = json!({"tasks": 1, "queued": 0, "kinds": ["session_cron"]});
        assert_eq!(verdict(waking, &minute), Retire::Keep("inflight"));
        let mut cron_only = done.clone();
        cron_only["inFlight"] = json!({"tasks": 0, "queued": 0, "kinds": ["session_cron"]});
        assert_eq!(verdict(cron_only, &minute), Retire::Keep("session-cron"));
        let mut routine = done.clone();
        routine["routine"] = json!({"id": "r"});
        assert_eq!(verdict(routine, &minute), Retire::Keep("routine"));
        let mut active = done.clone();
        active["state"] = json!("working");
        active["tempo"] = json!("active");
        assert_eq!(verdict(active, &minute), Retire::Keep("not-settled"));
        let mut leftover = done.clone();
        leftover["inFlight"] = json!({"tasks": 1, "queued": 0, "kinds": ["local_bash"]});
        assert!(matches!(verdict(leftover, &hour), Retire::Retire { cause: "settled", .. }));
        let empty = json!({"state": "working", "tempo": "blocked", "template": "bg", "needs": "send a prompt to start",
            "createdAt": "2026-01-01T01:50:00Z", "updatedAt": "2026-01-01T01:50:00Z"});
        assert_eq!(verdict(empty, &hour), Retire::Retire { cause: "empty-idle", idle_ms: 600_000, delete: true });
        let fresh = json!({"state": "working", "tempo": "blocked", "template": "bg", "createdAt": "2026-01-01T01:58:00Z"});
        assert_eq!(verdict(fresh, &hour), Retire::Keep("empty-idle-grace"));
    }

    #[test]
    fn an_open_agents_view_keeps_finished_sessions_ready_for_four_hours_but_not_spares_or_waiting_prompts() {
        let state = |value: Value| value.as_object().cloned().unwrap_or_default();
        let at = |time: &str| chrono::DateTime::parse_from_rfc3339(time).unwrap().timestamp_millis();
        let verdict = |value: &Value, ask: &RetireAsk, now: &str| retire_verdict(&state(value.clone()), "cli", false, false, ask, at(now));
        let viewed = sweep_ask(false, true);
        let closed = sweep_ask(false, false);
        let done = json!({"state": "done", "tempo": "idle", "template": "bg", "intent": "fix it",
            "updatedAt": "2026-01-01T00:00:00Z", "inFlight": {"tasks": 0, "queued": 0, "kinds": []}});
        assert_eq!(verdict(&done, &closed, "2026-01-01T02:00:00Z"), Retire::Retire { cause: "settled", idle_ms: 7_200_000, delete: false });
        assert_eq!(verdict(&done, &viewed, "2026-01-01T02:00:00Z"), Retire::Keep("grace"));
        assert_eq!(verdict(&done, &viewed, "2026-01-01T03:59:59Z"), Retire::Keep("grace"));
        assert_eq!(verdict(&done, &viewed, "2026-01-01T04:00:00Z"), Retire::Retire { cause: "settled", idle_ms: 14_400_000, delete: false });
        for finished in ["failed", "stopped"] {
            let mut ended = done.clone();
            ended["state"] = json!(finished);
            assert_eq!(verdict(&ended, &viewed, "2026-01-01T02:00:00Z"), Retire::Keep("grace"));
        }
        // A session waiting at its prompt has not finished: the hour applies.
        let mut waiting = done.clone();
        waiting["state"] = json!("working");
        assert_eq!(verdict(&waiting, &viewed, "2026-01-01T02:00:00Z"), Retire::Retire { cause: "idle-prompt", idle_ms: 7_200_000, delete: false });
        // A bridged session keeps its longer wait.
        let mut bridged = done.clone();
        bridged["bridgeSessionId"] = json!("b");
        assert_eq!(verdict(&bridged, &viewed, "2026-01-01T05:00:00Z"), Retire::Keep("grace"));
        assert!(matches!(verdict(&bridged, &viewed, "2026-01-01T08:00:00Z"), Retire::Retire { cause: "settled", .. }));
        // Low memory wins over an open view.
        let low = sweep_ask(true, true);
        assert_eq!(verdict(&done, &low, "2026-01-01T00:01:00Z"), Retire::Retire { cause: "settled", idle_ms: 60_000, delete: false });
        // A warm spare is not a finished session: it goes after the hour.
        let created = at("2026-01-01T00:00:00Z");
        assert_eq!(recordless_verdict("spare", created, &viewed, created + 3_600_001), Retire::Retire { cause: "stale-spare", idle_ms: 3_600_001, delete: false });
    }

    #[test]
    fn only_an_agents_view_lease_counts_as_an_open_agents_view() {
        let leases = |clients: &[Value]| clients.iter().cloned().enumerate().map(|(id, client)| (id as u64, client)).collect::<HashMap<u64, Value>>();
        assert!(agents_view_open(&leases(&[json!({"label": "cli-bg-dispatch"}), json!({"label": "claude agents", "pid": 7})])));
        assert!(!agents_view_open(&leases(&[json!({"label": "cli-bg-dispatch"}), json!({"label": "cloud session"}), Value::Null])));
        assert!(!agents_view_open(&HashMap::new()));
    }

    #[test]
    fn a_spare_left_without_a_record_is_retired_once_past_the_sweeps_wait() {
        let hour = RetireAsk {
            idle: Duration::from_secs(3600),
            bridged: Duration::from_secs(3600),
            finished: Duration::from_secs(3600),
            shed_monitoring_only: false,
            empty_at_quit: false,
        };
        let created = 1_000_000;
        let later = |ms: i64| created + ms;
        assert_eq!(recordless_verdict("spare", created, &hour, later(3_600_001)), Retire::Retire { cause: "stale-spare", idle_ms: 3_600_001, delete: false });
        assert_eq!(recordless_verdict("spare", created, &hour, later(3_600_000)), Retire::Keep("no-state"));
        assert_eq!(recordless_verdict("cli", created, &hour, later(7_200_000)), Retire::Keep("no-state"));
        let quit = RetireAsk { empty_at_quit: true, ..hour };
        assert_eq!(recordless_verdict("spare", created, &quit, later(7_200_000)), Retire::Keep("no-state"));
    }

    #[test]
    fn a_spare_started_under_another_account_is_not_the_same_account() {
        let signed_in = account_key(&json!({"oauthAccount": {"accountUuid": "a1", "organizationUuid": "o1"}}));
        assert_eq!(signed_in, "a1 o1");
        assert_ne!(account_key(&json!({"oauthAccount": {"accountUuid": "a1", "organizationUuid": "o2"}})), signed_in);
        assert_eq!(account_key(&json!({})), "undefined undefined");
        assert_eq!(account_key(&json!({"oauthAccount": {"accountUuid": "a1"}})), "a1 undefined");
    }

    #[test]
    fn any_lease_but_a_cloud_sessions_starts_the_warm_spare() {
        assert!(lease_wants_spares(&json!({"label": "claude agents", "pid": 1})));
        assert!(lease_wants_spares(&json!({"label": "cli-bg-dispatch"})));
        assert!(lease_wants_spares(&Value::Null));
        assert!(!lease_wants_spares(&json!({"label": "cloud session"})));
    }

    #[test]
    fn a_session_that_dies_before_init_shows_the_start_of_its_error() {
        assert_eq!(pre_init_text(" \x1b[31m\r\n \x1b[0m"), None, "nothing printed: no detail of its own");
        let (text, tail) = pre_init_text("\x1b[31mError:\x1b[0m cannot\r\n   read   config\n").unwrap();
        assert_eq!((text.as_str(), tail.as_str()), ("Error: cannot read config", "Error: cannot read config"));
        let printed = Said { tail: Some(&tail), ..Said::default() };
        assert_eq!(before_init_detail(None, 1, printed, None, false), "exit 1 before init \u{2014} Error: cannot read config");
        assert_eq!(before_init_detail(Some("SIGABRT"), 134, printed, None, false), "SIGABRT (134) before init \u{2014} Error: cannot read config");
        let (_, long) = pre_init_text(&format!("start {}", "x".repeat(300))).unwrap();
        assert_eq!(long, format!("\u{2026}{}", "x".repeat(200)));
        let refusal = "[bg-spare] post-claim init failed: EPERM: operation not permitted, chdir '/' -> '/Users/me/Desktop/p'";
        assert!(FOLDER_REFUSED.is_match(refusal));
        assert!(FOLDER_REFUSED.is_match("[bg-spare] post-claim init failed: EPERM: operation not permitted, uv_cwd"));
        assert!(!FOLDER_REFUSED.is_match("[bg-spare] post-claim init failed: ENOENT: no such file or directory, chdir '/' -> '/gone'"));
        assert_eq!(
            before_init_detail(None, 1, printed, Some("/nowhere/p"), true),
            "exit 1 before init \u{2014} Check macOS Privacy & Security for this folder: /nowhere/p"
        );
    }

    #[test]
    fn a_second_attempt_that_printed_nothing_says_what_it_left() {
        let detail = format!("{}{}", "a".repeat(300), "b".repeat(301));
        let left = Said { tail: Some("printed"), detail: Some(&detail), cause: Some("uncaught:TypeError") };
        assert_eq!(before_init_detail(None, 1, left, None, false), format!("exit 1 before init \u{2014} {} \u{2026} {}", "a".repeat(300), "b".repeat(300)));
        let cause = format!("uncaught:{}", "c".repeat(100));
        let only_cause = Said { cause: Some(&cause), ..Said::default() };
        assert_eq!(before_init_detail(None, 1, only_cause, None, true), format!("exit 1 before init \u{2014} uncaught:{}\u{2026}", "c".repeat(70)));
        assert_eq!(before_init_detail(None, 1, Said::default(), None, true), "exit 1 before init \u{2014} possibly low memory \u{2014} free some up and retry");
        assert_eq!(before_init_detail(None, 1, Said::default(), None, false), "exit 1 before init");
    }

    #[cfg(unix)]
    #[test]
    fn control_requests_are_accepted_at_once_and_the_stop_ends_the_acceptor() {
        let dir = std::env::temp_dir().join(format!("acc-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("c.sock");
        let listener = Arc::new(UnixListener::bind(&socket).unwrap());
        let stopping = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(Mutex::new(None));
        let stopped = stopping.clone();
        let acceptor = spawn_acceptor(
            listener,
            move || stopped.load(Ordering::SeqCst),
            |mut stream: UnixStream| {
                let _ = stream.write_all(b"ok\n");
            },
            failed.clone(),
        );
        let mut took = Vec::new();
        for _ in 0..10 {
            let started = Instant::now();
            let mut client = UnixStream::connect(&socket).unwrap();
            let mut reply = [0u8; 3];
            client.read_exact(&mut reply).unwrap();
            took.push(started.elapsed());
            assert_eq!(&reply, b"ok\n");
        }
        took.sort();
        assert!(took[5] < Duration::from_millis(10), "{took:?}");
        stopping.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&socket);
        let started = Instant::now();
        while !acceptor.is_finished() && started.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(acceptor.is_finished());
        assert!(failed.lock().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
