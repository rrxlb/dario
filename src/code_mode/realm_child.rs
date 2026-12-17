use std::{cell::{Cell, RefCell}, collections::{HashMap, HashSet, VecDeque}, future::Future, io::{BufRead, Write}, pin::Pin, rc::Rc, task::{Context as TaskContext, Poll}, time::{Duration, Instant}};
use boa_engine::{
    builtins::promise::{PromiseState, ResolvingFunctions},
    context::HostHooks,
    job::{IntervalJob, Job, JobCallback, JobExecutor, TimeoutJob},
    object::builtins::{JsFunction, JsPromise},
    realm::Realm as BoaRealm,
    Context, JsArgs, JsNativeError, JsResult, JsString, JsValue, NativeFunction, Source, js_string,
};
use super::realm::{EvalOutcome, FromChild, HostCall, LateEvent, ToChild};

#[derive(Default)]
struct Queue(RefCell<VecDeque<Job>>);
impl JobExecutor for Queue {
    fn enqueue_job(self: Rc<Self>, job: Job, _: &mut Context) { self.0.borrow_mut().push_back(job); }
    fn run_jobs(self: Rc<Self>, context: &mut Context) -> JsResult<()> {
        loop {
            let next = self.0.borrow_mut().pop_front();
            let Some(job) = next else { break };
            run_job(job, context)?;
        }
        Ok(())
    }
}
fn run_job(job: Job, context: &mut Context) -> JsResult<()> {
    match job {
        Job::PromiseJob(job) => { job.call(context)?; }
        Job::GenericJob(job) => { job.call(context)?; }
        Job::FinalizationRegistryCleanupJob(_) => {}
        Job::TimeoutJob(_) | Job::IntervalJob(_) | Job::AsyncJob(_) => return Err(JsNativeError::error().with_message("job requires the realm event loop").into()),
        _ => return Err(JsNativeError::error().with_message("unsupported Boa job").into()),
    }
    Ok(())
}

enum ClockJob { Timeout(TimeoutJob), Interval(IntervalJob) }

struct Hooks { active: Rc<Cell<u64>> }
impl HostHooks for Hooks {
    fn ensure_can_compile_strings(&self, _: BoaRealm, _: &[JsString], _: &JsString, _: bool, _: &mut Context) -> JsResult<()> {
        Err(JsNativeError::typ().with_message("Code generation from strings disallowed for this context").into())
    }
    fn make_job_callback(&self, callback: JsFunction, _: &mut Context) -> JobCallback {
        JobCallback::new(callback, self.active.get())
    }
    fn call_job_callback(&self, callback: &JobCallback, this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
        let id = callback.host_defined().downcast_ref::<u64>().copied().unwrap_or(0);
        if id != 0 && !state(context).borrow().output.contains(&id) {
            return Err(JsNativeError::error().with_message("REPL: script is no longer running").into());
        }
        let old = self.active.replace(id);
        if id != 0 { report_run(id); }
        let result = callback.callback().call(this, args, context);
        self.active.set(old);
        result
    }
}
fn emit(message: &FromChild) {
    let mut output = std::io::stdout().lock();
    if output.write_all(b"!realm!").is_ok() && serde_json::to_writer(&mut output, message).is_ok() { let _ = output.write_all(b"\n"); let _ = output.flush(); }
}
thread_local! {
    static REPORTED: Cell<u64> = const { Cell::new(0) };
}
fn report_run(id: u64) {
    let was = REPORTED.with(|reported| reported.replace(id));
    if was == id { return; }
    if was != 0 { emit(&FromChild::Idle { id: was }); }
    emit(&FromChild::Run { id });
}
fn report_idle() {
    let was = REPORTED.with(|reported| reported.replace(0));
    if was != 0 { emit(&FromChild::Idle { id: was }); }
}
fn unavailable() -> i32 { emit(&FromChild::EngineUnavailable); 2 }
struct Timer { owner: u64, due: Instant, action: TimerAction }
enum TimerAction { Callback(JsFunction), Sleep(ResolvingFunctions) }
struct Script { promise: JsPromise, rendering: bool }
struct State {
    active: Rc<Cell<u64>>, next_call: u64, next_timer: u64,
    calls: HashMap<u64, (u64, ResolvingFunctions)>, timers: HashMap<u64, Timer>,
    output: HashSet<u64>,
    statements: HashMap<u64, Vec<String>>,
    facts: super::precheck::RuntimeFacts,
    late_lane: HashSet<u64>,
    over: HashMap<u64, Over>,
}
#[derive(Default)]
struct Over {
    ran_out: bool,
    told: bool,
    calls_when_over: u32,
    sleeps: Vec<ResolvingFunctions>,
    sleeps_when_over: u32,
}
const CALLS_WHEN_OVER: u32 = 20;
const MAX_DROPPED_SLEEPS: usize = 1000;
const SLEEP_CANCELLED: &str = "sleep() was cancelled: the script that started this code has returned, and the code it left behind can't wait. Await these steps inside one script.";
impl State { fn new(active: Rc<Cell<u64>>) -> Self { Self { active, next_call: 1, next_timer: 1, calls: HashMap::new(), timers: HashMap::new(), output: HashSet::new(), statements: HashMap::new(), facts: Default::default(), late_lane: HashSet::new(), over: HashMap::new() } } }
fn state(context: &Context) -> Rc<RefCell<State>> { context.get_data::<Rc<RefCell<State>>>().expect("realm state").clone() }
fn string_arg(args: &[JsValue], index: usize, context: &mut Context) -> JsResult<String> {
    Ok(args.get_or_undefined(index).to_string(context)?.to_std_string_lossy())
}
fn native_host(_: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let kind = string_arg(args, 0, context)?;
    let payload = string_arg(args, 1, context)?;
    let value: serde_json::Value = serde_json::from_str(&payload).map_err(|e| JsNativeError::typ().with_message(e.to_string()))?;
    let variant = match kind.as_str() { "tool" => "Tool", "shell" => "Shell", "read_text" => "ReadText", "stat" => "Stat", "write" => "Write", "read_file" => "ReadFile", "edit_once" => "EditOnce", "note_missed_edit" => "NoteMissedEdit", "search_tools" => "SearchTools", _ => return Err(JsNativeError::typ().with_message("unknown host operation").into()) };
    let call: HostCall = serde_json::from_value(serde_json::json!({(variant): value})).map_err(|e| JsNativeError::typ().with_message(e.to_string()))?;
    let (promise, resolve) = JsPromise::new_pending(context);
    let state = state(context);
    let mut state = state.borrow_mut();
    let id = state.active.get();
    if id == 0 || !state.output.contains(&id) {
        return Err(JsNativeError::error().with_message("REPL: script is no longer running").into());
    }
    let excess = state.over.get_mut(&id).filter(|over| over.ran_out).map(|over| {
        // The host hears that the code ran out before it is handed this call.
        if !std::mem::replace(&mut over.told, true) { emit(&FromChild::Late { id, event: LateEvent::RanOut }); }
        over.calls_when_over += 1;
        over.calls_when_over.saturating_sub(CALLS_WHEN_OVER)
    });
    if let Some(excess) = excess {
        emit(&FromChild::Late { id, event: LateEvent::CallOver });
        if excess > 0 {
            drop(state);
            if excess <= CALLS_WHEN_OVER {
                let error = boa_engine::JsError::from(JsNativeError::error().with_message(super::bridge::TOO_LATE)).into_opaque(context)?;
                if let Some(object) = error.as_object() { object.set(js_string!("name"), js_string!("ScriptOverError"), false, context)?; }
                resolve.reject.call(&JsValue::undefined(), &[error], context)?;
            }
            return Ok(promise.into());
        }
    }
    let call_id = state.next_call; state.next_call += 1;
    state.calls.insert(call_id, (id, resolve));
    emit(&FromChild::Host { id, call_id, call });
    Ok(promise.into())
}
fn native_emit(_: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let stream = string_arg(args, 0, context)?;
    let text = string_arg(args, 1, context)?;
    let state = state(context); let state = state.borrow();
    let id = state.active.get();
    if !state.output.contains(&id) { return Err(JsNativeError::error().with_message("REPL: script is no longer running").into()); }
    if stream != "stdout" && stream != "stderr" { return Err(JsNativeError::typ().with_message("unknown output stream").into()); }
    emit(&FromChild::Output { id, stream, text });
    Ok(JsValue::undefined())
}
fn delay(args: &[JsValue], index: usize, context: &mut Context) -> JsResult<Duration> {
    let ms = args.get_or_undefined(index).to_number(context)?;
    Ok(Duration::from_millis(if ms.is_finite() { ms.max(0.0).min(600_000.0) as u64 } else { 0 }))
}
fn native_timeout(_: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let function = args.get_or_undefined(0).as_object().ok_or_else(|| JsNativeError::typ().with_message("timer callback must be a function"))?;
    let function = JsFunction::from_object(function).ok_or_else(|| JsNativeError::typ().with_message("timer callback must be a function"))?;
    let duration = delay(args, 1, context)?;
    let state = state(context); let mut state = state.borrow_mut();
    let id = state.next_timer; state.next_timer += 1;
    let owner = state.active.get();
    if state.over.contains_key(&owner) {
        emit(&FromChild::Late { id: owner, event: LateEvent::TimerRefused });
        return Ok(JsValue::from(id as f64));
    }
    state.timers.insert(id, Timer { owner, due: Instant::now() + duration, action: TimerAction::Callback(function) });
    Ok(JsValue::from(id as f64))
}
fn native_clear_timeout(_: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let id = args.get_or_undefined(0).to_number(context)? as u64;
    state(context).borrow_mut().timers.remove(&id);
    Ok(JsValue::undefined())
}
fn native_sleep(_: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let duration = delay(args, 0, context)?;
    let (promise, resolve) = JsPromise::new_pending(context);
    let state = state(context); let mut state = state.borrow_mut();
    let id = state.next_timer; state.next_timer += 1;
    let owner = state.active.get();
    if let Some(over) = state.over.get_mut(&owner) {
        emit(&FromChild::Late { id: owner, event: LateEvent::TimerRefused });
        if !over.ran_out {
            if over.sleeps.len() < MAX_DROPPED_SLEEPS { over.sleeps.push(resolve); }
            return Ok(promise.into());
        }
        over.sleeps_when_over += 1;
        if over.sleeps_when_over <= CALLS_WHEN_OVER {
            if over.sleeps.len() < MAX_DROPPED_SLEEPS { over.sleeps.push(resolve); }
            let sleeps = std::mem::take(&mut over.sleeps);
            drop(state);
            reject_sleeps(sleeps, context);
        }
        return Ok(promise.into());
    }
    state.timers.insert(id, Timer { owner, due: Instant::now() + duration, action: TimerAction::Sleep(resolve) });
    Ok(promise.into())
}
fn reject_sleeps(sleeps: Vec<ResolvingFunctions>, context: &mut Context) {
    for sleep in sleeps {
        let Ok(error) = boa_engine::JsError::from(JsNativeError::error().with_message(SLEEP_CANCELLED)).into_opaque(context) else { continue };
        let _ = sleep.reject.call(&JsValue::undefined(), &[error], context);
    }
}
fn native_progress(_: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let index = args.get_or_undefined(0).to_number(context)? as usize;
    let state = state(context);
    let mut state = state.borrow_mut();
    let id = state.active.get();
    if let Some(script) = state.facts.scripts.get_mut(&id) { script.reached = Some(index); }
    Ok(JsValue::undefined())
}

#[cfg(unix)]
pub(crate) fn restrict_process() -> std::io::Result<()> {
    fn limit(resource: libc::c_int, value: libc::rlim_t) -> std::io::Result<()> {
        let limit = libc::rlimit { rlim_cur: value, rlim_max: value };
        if unsafe { libc::setrlimit(resource as _, &limit) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }
    // Independent OS backstops if the supervising process dies.
    limit(libc::RLIMIT_CORE as _, 0)?;
    #[cfg(target_os = "macos")]
    {
        let mut inherited: libc::rlimit = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut inherited) } != 0 { return Err(std::io::Error::last_os_error()); }
        let (mut low, mut high) = (0, inherited.rlim_cur);
        while low < high {
            let mid = low + (high - low) / 2;
            let probe = libc::rlimit { rlim_cur: mid, rlim_max: inherited.rlim_max };
            if unsafe { libc::setrlimit(libc::RLIMIT_AS, &probe) } == 0 {
                high = mid;
            } else {
                let error = std::io::Error::last_os_error();
                if crate::platform::errno(&error) != Some(libc::EINVAL) { return Err(error); }
                low = mid + 1;
            }
        }
        let cap = high.checked_add(1024 * 1024 * 1024).ok_or_else(|| std::io::Error::other("realm address-space limit overflow"))?
            .min(inherited.rlim_cur).min(inherited.rlim_max);
        limit(libc::RLIMIT_AS as _, cap)?;
    }
    #[cfg(not(target_os = "macos"))]
    limit(libc::RLIMIT_AS as _, 4 * 1024 * 1024 * 1024)?;
    limit(libc::RLIMIT_CPU as _, 600)?;
    // SAFETY: realm helpers have not started threads or opened files yet.
    // Older kernels and restricted containers may require the fd sweep.
    #[cfg(target_os = "linux")]
    if unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) } == 0 { return Ok(()); }
    #[cfg(target_os = "macos")]
    if unsafe { crate::platform::close_inherited_descriptors()? } { return Ok(()); }
    let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(3, 65536);
    for fd in 3..max { unsafe { libc::close(fd as libc::c_int); } }
    Ok(())
}

pub(crate) fn enter_sandbox() -> bool {
    #[cfg(target_os = "macos")]
    { crate::workflow_js::enter_code_mode_sandbox() }
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    { linux::enter() }
    #[cfg(windows)]
    { windows::enter() }
    #[cfg(not(any(target_os = "macos", all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")), windows)))]
    { false }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod linux {
    const NR: u32 = 0;
    const ARCH: u32 = 4;
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const RET_K: u16 = 0x06;
    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_KILL_PROCESS: u32 = 0x8000_0000;
    const RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_SET_MODE_FILTER: libc::c_long = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_long = 1;

    #[cfg(target_arch = "x86_64")]
    mod nr {
        pub(super) const AUDIT_ARCH: u32 = 0xC000_003E;
        pub(super) const X32_BIT: Option<u32> = Some(0x4000_0000);
        pub(super) const ALLOWED: [u32; 30] = [0, 1, 3, 5, 9, 10, 11, 12, 13, 14, 15, 19, 20, 24, 25, 28, 35, 39, 60, 96, 131, 186, 201, 202, 219, 228, 229, 230, 231, 318];
        pub(super) const SECCOMP: libc::c_long = 317;
        pub(super) const OPENAT: libc::c_long = 257;
        pub(super) const SOCKET: libc::c_long = 41;
        pub(super) const EXECVE: libc::c_long = 59;
        pub(super) const CLONE3: libc::c_long = 435;
    }
    #[cfg(target_arch = "aarch64")]
    mod nr {
        pub(super) const AUDIT_ARCH: u32 = 0xC000_00B7;
        pub(super) const X32_BIT: Option<u32> = None;
        pub(super) const ALLOWED: [u32; 29] = [63, 64, 57, 80, 222, 226, 215, 214, 134, 135, 139, 65, 66, 124, 216, 233, 101, 172, 93, 169, 132, 178, 98, 128, 113, 114, 115, 94, 278];
        pub(super) const SECCOMP: libc::c_long = 277;
        pub(super) const OPENAT: libc::c_long = 56;
        pub(super) const SOCKET: libc::c_long = 198;
        pub(super) const EXECVE: libc::c_long = 221;
        pub(super) const CLONE3: libc::c_long = 435;
    }

    const fn op(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    fn program() -> Vec<libc::sock_filter> {
        const JGE_K: u16 = 0x35;
        let allowed = nr::ALLOWED.len();
        let header = if nr::X32_BIT.is_some() { 4 } else { 3 };
        let kill = header + allowed + 2;
        let mut program = Vec::with_capacity(kill + 1);
        program.push(op(LD_W_ABS, 0, 0, ARCH));
        program.push(op(JEQ_K, 0, (kill - 2) as u8, nr::AUDIT_ARCH));
        program.push(op(LD_W_ABS, 0, 0, NR));
        if let Some(bit) = nr::X32_BIT { program.push(op(JGE_K, (kill - 4) as u8, 0, bit)); }
        for (index, number) in nr::ALLOWED.iter().enumerate() {
            program.push(op(JEQ_K, (allowed - index) as u8, 0, *number));
        }
        program.push(op(RET_K, 0, 0, RET_ERRNO | libc::EPERM as u32));
        program.push(op(RET_K, 0, 0, RET_ALLOW));
        program.push(op(RET_K, 0, 0, RET_KILL_PROCESS));
        program
    }

    pub(super) fn enter() -> bool {
        let program = program();
        let filter = libc::sock_fprog { len: program.len() as u16, filter: program.as_ptr() as *mut libc::sock_filter };
        // SAFETY: plain prctl and seccomp calls with a filter that outlives them.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 { return false; }
            if libc::syscall(nr::SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &filter as *const libc::sock_fprog) != 0 { return false; }
        }
        isolation_verified()
    }

    fn isolation_verified() -> bool {
        fn denied(result: libc::c_long) -> bool {
            if result >= 0 {
                // SAFETY: the descriptor the probe just opened.
                unsafe { libc::close(result as libc::c_int); }
                return false;
            }
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        let empty: [*const libc::c_char; 1] = [std::ptr::null()];
        // SAFETY: raw system calls with valid, NUL-terminated arguments.
        unsafe {
            denied(libc::syscall(nr::OPENAT, libc::AT_FDCWD, b"/dev/null\0".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC))
                && denied(libc::syscall(nr::SOCKET, libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0))
                && denied(libc::syscall(nr::EXECVE, b"\0".as_ptr(), empty.as_ptr(), empty.as_ptr()))
                && denied(libc::syscall(nr::CLONE3, std::ptr::null::<u8>(), 0usize))
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation,
        SetTokenInformation, TokenIntegrityLevel, TokenPrivileges, LUID_AND_ATTRIBUTES,
        SE_PRIVILEGE_REMOVED, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_INFORMATION_CLASS,
        TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const SE_GROUP_INTEGRITY: u32 = 0x20;
    const EXTENDED_LIMITS: i32 = 9;
    const UI_RESTRICTIONS: i32 = 4;
    const LIMITS: u32 = 0x2 | 0x8 | 0x100 | 0x400;
    const UI_ALL: u32 = 0xFF;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimits { per_process_user_time: i64, per_job_user_time: i64, flags: u32, min_working_set: usize, max_working_set: usize, active_processes: u32, affinity: usize, priority_class: u32, scheduling_class: u32 }
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimits { basic: BasicLimits, io: [u64; 6], process_memory: usize, job_memory: usize, peak_process_memory: usize, peak_job_memory: usize }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> HANDLE;
        fn SetInformationJobObject(job: HANDLE, class: i32, info: *const c_void, length: u32) -> i32;
        fn QueryInformationJobObject(job: HANDLE, class: i32, info: *mut c_void, length: u32, returned: *mut u32) -> i32;
        fn AssignProcessToJobObject(job: HANDLE, process: HANDLE) -> i32;
        fn IsProcessInJob(process: HANDLE, job: HANDLE, result: *mut i32) -> i32;
    }

    pub(super) fn enter() -> bool {
        // SAFETY: Win32 calls on this process's own job and token, with
        // buffers that outlive each call.
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() { return false; }
            let entered = confine(job);
            CloseHandle(job);
            entered
        }
    }

    unsafe fn confine(job: HANDLE) -> bool {
        let mut limits = ExtendedLimits::default();
        limits.basic.flags = LIMITS;
        limits.basic.active_processes = 1;
        // 600 seconds in 100 ns units, and 4 GiB: the Unix limits.
        limits.basic.per_process_user_time = 600 * 10_000_000;
        limits.process_memory = 4 << 30;
        if SetInformationJobObject(job, EXTENDED_LIMITS, (&limits as *const ExtendedLimits).cast(), std::mem::size_of::<ExtendedLimits>() as u32) == 0 { return false; }
        if SetInformationJobObject(job, UI_RESTRICTIONS, (&UI_ALL as *const u32).cast(), 4) == 0 { return false; }
        if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 { return false; }
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT, &mut token) == 0 { return false; }
        let confined = drop_privileges(token) && lower_integrity(token) && verified(job, token);
        CloseHandle(token);
        confined
    }

    unsafe fn information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
        let mut length = 0;
        GetTokenInformation(token, class, null_mut(), 0, &mut length);
        if length == 0 { return None; }
        let mut buffer = vec![0u64; (length as usize).div_ceil(8)];
        (GetTokenInformation(token, class, buffer.as_mut_ptr().cast(), length, &mut length) != 0).then_some(buffer)
    }

    unsafe fn drop_privileges(token: HANDLE) -> bool {
        let Some(mut buffer) = information(token, TokenPrivileges) else { return false };
        let privileges = buffer.as_mut_ptr().cast::<TOKEN_PRIVILEGES>();
        let count = (*privileges).PrivilegeCount as usize;
        if count == 0 { return true; }
        let entries = std::ptr::addr_of_mut!((*privileges).Privileges).cast::<LUID_AND_ATTRIBUTES>();
        for index in 0..count { (*entries.add(index)).Attributes = SE_PRIVILEGE_REMOVED; }
        AdjustTokenPrivileges(token, 0, privileges, 0, null_mut(), null_mut()) != 0 && GetLastError() == 0
    }

    #[repr(C)]
    struct LabelSid { revision: u8, count: u8, authority: [u8; 6], rid: u32 }

    unsafe fn lower_integrity(token: HANDLE) -> bool {
        let mut sid = LabelSid { revision: 1, count: 1, authority: [0, 0, 0, 0, 0, 16], rid: 0 };
        let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: (&mut sid as *mut LabelSid).cast(), Attributes: SE_GROUP_INTEGRITY } };
        let length = std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(label.Label.Sid);
        SetTokenInformation(token, TokenIntegrityLevel, (&label as *const TOKEN_MANDATORY_LABEL).cast(), length) != 0
    }

    unsafe fn verified(job: HANDLE, token: HANDLE) -> bool {
        let mut member = 0;
        if IsProcessInJob(GetCurrentProcess(), job, &mut member) == 0 || member == 0 { return false; }
        let mut limits = ExtendedLimits::default();
        if QueryInformationJobObject(job, EXTENDED_LIMITS, (&mut limits as *mut ExtendedLimits).cast(), std::mem::size_of::<ExtendedLimits>() as u32, null_mut()) == 0
            || limits.basic.flags & LIMITS != LIMITS || limits.basic.active_processes != 1 { return false; }
        let Some(privileges) = information(token, TokenPrivileges) else { return false };
        if (*privileges.as_ptr().cast::<TOKEN_PRIVILEGES>()).PrivilegeCount != 0 { return false; }
        let Some(label) = information(token, TokenIntegrityLevel) else { return false };
        let sid = (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let count = *GetSidSubAuthorityCount(sid);
        count > 0 && *GetSidSubAuthority(sid, u32::from(count) - 1) == 0
    }
}

fn install(context: &mut Context) -> JsResult<JsFunction> {
    for (name, arity, function) in [
        ("__host", 2, native_host as boa_engine::native_function::NativeFunctionPointer),
        ("__emit", 2, native_emit),
        ("__sleep", 1, native_sleep),
        ("__setTimeout", 2, native_timeout),
        ("__clearTimeout", 1, native_clear_timeout),
    ] {
        context.register_global_builtin_callable(JsString::from(name), arity, NativeFunction::from_fn_ptr(function))?;
    }
    super::inspect_natives::install(context)?;
    context.eval(Source::from_bytes(super::prelude::inspect()))?;
    let bind = context.eval(Source::from_bytes(super::prelude::PRELUDE))?;
    context.eval(Source::from_bytes("Object.freeze(Promise.prototype); Object.freeze(RangeError.prototype);"))?;
    bind.as_function().ok_or_else(|| JsNativeError::typ().with_message("invalid tool installer").into())
}

fn resolve_reply(state: &Rc<RefCell<State>>, context: &mut Context, call_id: u64, reply: super::realm::WireReply) {
    let Some((owner, functions)) = state.borrow_mut().calls.remove(&call_id) else { return };
    let sleeps = {
        let mut state = state.borrow_mut();
        let open = state.calls.values().any(|(other, _)| *other == owner);
        match state.over.get_mut(&owner).filter(|over| !over.ran_out && !open) {
            Some(over) => {
                over.ran_out = true;
                std::mem::take(&mut over.sleeps)
            }
            None => Vec::new(),
        }
    };
    let active = state.borrow().active.clone();
    let old = active.replace(owner);
    let result = match reply {
        Ok(text) => functions.resolve.call(&JsValue::undefined(), &[JsString::from(text.get()).into()], context),
        Err(message) => boa_engine::JsError::from(JsNativeError::error().with_message(message)).into_opaque(context)
            .and_then(|error| functions.reject.call(&JsValue::undefined(), &[error], context)),
    };
    if let Err(error) = result {
        emit(&FromChild::Output { id: owner, stream: "stderr".to_owned(), text: format!("{error}\n") });
    }
    reject_sleeps(sleeps, context);
    active.set(old);
}

fn tell_ran_out(state: &Rc<RefCell<State>>) {
    for (&id, over) in state.borrow_mut().over.iter_mut().filter(|(_, over)| over.ran_out && !over.told) {
        over.told = true;
        emit(&FromChild::Late { id, event: LateEvent::RanOut });
    }
}

fn run_due_timers(state: &Rc<RefCell<State>>, context: &mut Context) {
    let now = Instant::now();
    // Due timers fire in the order they fall due, then in the order they were set.
    let mut due: Vec<_> = state.borrow().timers.iter().filter_map(|(&id, timer)| (timer.due <= now).then_some((timer.due, id))).collect();
    due.sort_unstable();
    for (_, id) in due {
        let Some(timer) = state.borrow_mut().timers.remove(&id) else { continue };
        let active = state.borrow().active.clone();
        let old = active.replace(timer.owner);
        if timer.owner != 0 { report_run(timer.owner); }
        let result = match timer.action {
            TimerAction::Callback(callback) => callback.call(&JsValue::undefined(), &[], context),
            TimerAction::Sleep(resolve) => resolve.resolve.call(&JsValue::undefined(), &[JsValue::undefined()], context),
        };
        if let Err(error) = result {
            emit(&FromChild::Output { id: timer.owner, stream: "stderr".to_owned(), text: format!("{error}\n") });
        }
        active.set(old);
    }
}

fn finish_script(state: &Rc<RefCell<State>>, id: u64, result: Option<String>, error: Option<String>) {
    let mut state = state.borrow_mut();
    state.timers.retain(|_, timer| timer.owner != id);
    if state.late_lane.remove(&id) && error.is_none() && state.calls.values().any(|(owner, _)| *owner == id) {
        state.over.insert(id, Over::default());
        emit(&FromChild::Kept { id });
    } else {
        state.calls.retain(|_, (owner, _)| *owner != id);
        state.output.remove(&id);
    }
    state.facts.finish(id);
    state.statements.remove(&id);
    emit(&FromChild::Outcome(EvalOutcome { eval_id: id, ms: 0, stdout: String::new(), stderr: String::new(), result, error, unexplained: false, stopped_by: None, fresh_context: false }));
}

fn drop_script(state: &Rc<RefCell<State>>, id: u64) {
    let mut state = state.borrow_mut();
    state.calls.retain(|_, (owner, _)| *owner != id);
    state.timers.retain(|_, timer| timer.owner != id);
    state.output.remove(&id);
    state.over.remove(&id);
}

fn refuse_script(state: &Rc<RefCell<State>>, id: u64, message: String) {
    let mut state = state.borrow_mut();
    state.facts.finish(id);
    state.late_lane.remove(&id);
    state.output.remove(&id);
    state.statements.remove(&id);
    emit(&FromChild::Outcome(EvalOutcome { eval_id: id, ms: 0, stdout: String::new(), stderr: String::new(), result: None, error: Some(message), unexplained: true, stopped_by: None, fresh_context: false }));
}

fn stop_script(state: &Rc<RefCell<State>>, scripts: &mut HashMap<u64, Script>, id: u64, message: String) {
    if scripts.remove(&id).is_none() { return; }
    let mut state = state.borrow_mut();
    state.timers.retain(|_, timer| timer.owner != id);
    state.calls.retain(|_, (owner, _)| *owner != id);
    state.facts.finish(id);
    state.late_lane.remove(&id);
    state.output.remove(&id);
    emit(&FromChild::Stopped { id, message });
}

type Precheck = fn(&str, &super::precheck::TransformMeta, &super::precheck::RuntimeFacts) -> super::realm::Verdict;

fn renderer(context: &mut Context, name: &str) -> JsResult<JsFunction> {
    let global = context.global_object();
    let key = JsString::from(name);
    let object = global.get(key.clone(), context)?.as_object().ok_or_else(|| JsNativeError::typ().with_message("invalid renderer"))?;
    let function = JsFunction::from_object(object).ok_or_else(|| JsNativeError::typ().with_message("invalid renderer"))?;
    global.delete_property_or_throw(key, context)?;
    Ok(function)
}

const STEP_BUDGET: u64 = 300_000_000;
const STEP_UNIT: &str = "a step is one pass through a loop or one call of a function";
const TURN: &str = "A turn is the code that runs from the script's start, a tool call's result or a timer's firing until the next tool call's result or timer.";

fn step_budget_log() -> String {
    format!(
        "[The step budget stopped this script's code 1 time: a turn took more than {STEP_BUDGET} steps ({STEP_UNIT}). {TURN} If nothing awaited the stopped code (a timer's callback, an async function called without await), it ended partway with no error. Give one turn less to do, or split it with an await of a tool call or a timer.]"
    )
}

fn thrown_text(id: u64, error: boa_engine::JsError, render_error: &JsFunction, context: &mut Context) -> String {
    if error.to_string().contains("maximum number of iteration loops") {
        emit(&FromChild::Output { id, stream: "stdout".to_owned(), text: step_budget_log() });
        return format!("RangeError: REPL: a turn ran {STEP_BUDGET} steps, its budget ({STEP_UNIT}), and was stopped. {TURN} End the loop, or await a tool call or a timer in it.");
    }
    let text = error.to_string();
    match error.into_opaque(context).and_then(|value| render_error.call(&JsValue::undefined(), &[value], context)).and_then(|value| value.to_string(context)) {
        Ok(rendered) => rendered.to_std_string_lossy(),
        Err(_) => text,
    }
}

fn thrown_where(state: &Rc<RefCell<State>>, id: u64) -> String {
    let state = state.borrow();
    let Some(reached) = state.facts.scripts.get(&id).and_then(|script| script.reached) else { return String::new() };
    let Some(text) = state.statements.get(&id).and_then(|all| all.get(reached)) else { return String::new() };
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() || line == "})();" { return String::new(); }
    let line: String = if line.chars().count() > 200 { line.chars().take(200).collect::<String>() + "\u{2026}" } else { line.to_string() };
    format!("\nThrown at (statements quoted from the script as it ran, which is reformatted):\n  in <anonymous>: {line}")
}

fn start_script(
    id: u64, code: &str, bindings: &mut super::transform::Bindings,
    check: Precheck, inspect: &JsFunction, render_error: &JsFunction, state: &Rc<RefCell<State>>,
    scripts: &mut HashMap<u64, Script>, context: &mut Context,
) {
    let callback_name = format!("__repl_{}", uuid::Uuid::new_v4().simple());
    let transformed = match super::transform::transform(code, bindings, &callback_name) {
        Ok(transformed) => transformed,
        Err(error) => { refuse_script(state, id, format!("Error: {}", error.message)); return; }
    };
    if !transformed.meta.kept_helpers.is_empty() {
        let kept = &transformed.meta.kept_helpers;
        let many = kept.len() > 1;
        let list = kept.iter().map(|name| format!("`{name}`")).collect::<Vec<_>>().join(", ");
        let text = format!(
            "This script's own {list} stayed in this script, because {} here. Later scripts get the {} again, not this script's {}.\n",
            if many { "helpers have those names" } else { "a helper has that name" },
            if many { "helpers" } else { "helper" },
            if many { "values" } else { "value" },
        );
        emit(&FromChild::Output { id, stream: "stderr".to_owned(), text });
    }
    let names = {
        let state = state.borrow();
        state.facts.maybe_unset().into_iter().chain(transformed.meta.outer_declarations.iter().cloned()).collect::<std::collections::HashSet<_>>()
    };
    let mut descriptors = HashMap::new();
    for name in names {
        let value = match inspect.call(&JsValue::undefined(), &[JsString::from(name.as_str()).into()], context) {
            Ok(value) => value,
            Err(error) => { finish_script(state, id, None, Some(error.to_string())); return; }
        };
        let descriptor = match value.as_number().unwrap_or(0.0) as u8 {
            1 => super::precheck::GlobalDescriptor::Undefined,
            2 => super::precheck::GlobalDescriptor::Defined,
            3 => super::precheck::GlobalDescriptor::Getter,
            4 => super::precheck::GlobalDescriptor::Locked,
            _ => super::precheck::GlobalDescriptor::Absent,
        };
        descriptors.insert(name, descriptor);
    }
    let verdict = {
        let mut state = state.borrow_mut();
        state.facts.descriptors = descriptors;
        check(code, &transformed.meta, &state.facts)
    };
    let source = match verdict {
        super::realm::Verdict::Run => transformed.source,
        super::realm::Verdict::Refuse(error) => { refuse_script(state, id, error); return; }
        super::realm::Verdict::Adjust { source } => source,
    };
    if let Err(error) = context.register_global_builtin_callable(JsString::from(callback_name.as_str()), 1, NativeFunction::from_fn_ptr(native_progress)) {
        finish_script(state, id, None, Some(error.to_string()));
        return;
    }
    {
        let mut state = state.borrow_mut();
        state.facts.track(id, &transformed.meta, true);
        if let Some(script) = state.facts.scripts.get_mut(&id) { script.started = true; }
        state.output.insert(id);
        state.statements.insert(id, transformed.meta.statement_text.clone());
    }
    let active = state.borrow().active.clone();
    let old = active.replace(id);
    report_run(id);
    let result = context.eval(Source::from_bytes(source.as_bytes()));
    active.set(old);
    let _ = context.global_object().delete_property_or_throw(JsString::from(callback_name.as_str()), context);
    match result {
        Ok(value) => {
            let promise = match value.as_object().and_then(|object| JsPromise::from_object(object).ok()) {
                Some(promise) => promise,
                None => match JsPromise::resolve(value, context) {
                    Ok(promise) => promise,
                    Err(error) => { finish_script(state, id, None, Some(error.to_string())); return; }
                },
            };
            state.borrow_mut().facts.earlier_lexicals = transformed.bindings.earlier_lexicals.clone();
            *bindings = transformed.bindings;
            scripts.insert(id, Script { promise, rendering: false });
        }
        Err(error) => { let mut text = thrown_text(id, error, render_error, context); text.push_str(&thrown_where(state, id)); finish_script(state, id, None, Some(text)) }
    }
}

fn unwrap_completion(value: JsValue, context: &mut Context) -> JsValue {
    let Some(object) = value.as_object() else { return value };
    if object.prototype().is_some() { return value; }
    let key = boa_engine::property::PropertyKey::from(js_string!("value"));
    match object.own_property_keys(context) {
        Ok(keys) if keys.len() == 1 && keys[0] == key => object.get(key, context).unwrap_or(value),
        _ => value,
    }
}

fn check_scripts(
    state: &Rc<RefCell<State>>, scripts: &mut HashMap<u64, Script>,
    render: &JsFunction, render_error: &JsFunction, context: &mut Context,
) {
    let ready: Vec<_> = scripts.iter().filter_map(|(&id, script)| (!matches!(script.promise.state(), PromiseState::Pending)).then_some(id)).collect();
    for id in ready {
        let Some(mut script) = scripts.remove(&id) else { continue };
        let active = state.borrow().active.clone();
        let old = active.replace(id);
        report_run(id);
        match script.promise.state() {
            PromiseState::Pending => { scripts.insert(id, script); }
            PromiseState::Fulfilled(value) if !script.rendering => {
                let value = unwrap_completion(value, context);
                if let Some(progress) = state.borrow_mut().facts.scripts.get_mut(&id) { progress.returned = true; }
                match render.call(&JsValue::undefined(), &[value], context) {
                    Ok(value) => match value.as_object().and_then(|object| JsPromise::from_object(object).ok()) {
                        Some(promise) => { script.promise = promise; script.rendering = true; scripts.insert(id, script); }
                        None => {
                            let result = if value.is_undefined() { None } else { value.to_string(context).ok().map(|s| s.to_std_string_lossy()) };
                            finish_script(state, id, result, None);
                        }
                    },
                    Err(error) => finish_script(state, id, None, Some(error.to_string())),
                }
            }
            PromiseState::Fulfilled(value) => {
                let result = if value.is_undefined() { None } else { value.to_string(context).ok().map(|s| s.to_std_string_lossy()) };
                finish_script(state, id, result, None);
            }
            PromiseState::Rejected(error) => {
                let text = render_error.call(&JsValue::undefined(), &[error], context)
                    .and_then(|value| value.to_string(context))
                    .map(|s| s.to_std_string_lossy()).unwrap_or_else(|error| error.to_string());
                let text = text + &thrown_where(state, id);
                finish_script(state, id, None, Some(text));
            }
        }
        active.set(old);
    }
}

// Linux applies the filter to every thread at once. Let the reader finish
// libc thread startup (including rseq registration) before that happens,
// then keep stdin untouched until the sandbox has been verified.
#[cfg(target_os = "linux")]
fn sandbox_with_reader(enter: impl FnOnce() -> bool, read: impl FnOnce() + Send + 'static) -> bool {
    let (ready, started) = std::sync::mpsc::sync_channel(0);
    let (release, sandboxed) = std::sync::mpsc::sync_channel(0);
    std::thread::spawn(move || {
        if ready.send(()).is_ok() && sandboxed.recv().is_ok() { read(); }
    });
    started.recv().is_ok() && enter() && release.send(()).is_ok()
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn reader_runs_only_after_sandbox_verification() {
    use std::sync::mpsc::{channel, RecvTimeoutError, TryRecvError};
    for verified in [false, true] {
        let (tx, rx) = channel();
        let entered = sandbox_with_reader(
            || {
                assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
                verified
            },
            move || { let _ = tx.send(()); },
        );
        assert_eq!(entered, verified);
        let expected = if verified { Ok(()) } else { Err(RecvTimeoutError::Disconnected) };
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), expected);
    }
}

pub fn child_main(check: Precheck) -> i32 {
    #[cfg(unix)]
    if restrict_process().is_err() { return unavailable(); }
    let probe = std::env::var_os("__REALM_PROBE").is_some();
    let (tx, rx) = std::sync::mpsc::channel::<ToChild>();
    let read_input = move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let Ok(message) = serde_json::from_str(&line) else { break };
            if tx.send(message).is_err() { break; }
        }
    };
    #[cfg(not(target_os = "linux"))]
    std::thread::spawn(read_input);
    let active = Rc::new(Cell::new(0));
    let queue = Rc::new(Queue::default());
    let hooks = Rc::new(Hooks { active: active.clone() });
    let Ok(mut context) = Context::builder().host_hooks(hooks).job_executor(queue.clone())
        .module_loader(Rc::new(boa_engine::module::IdleModuleLoader)).build() else { return unavailable() };
    context.runtime_limits_mut().set_loop_iteration_limit(300_000_000);
    context.runtime_limits_mut().set_recursion_limit(512);
    context.runtime_limits_mut().set_stack_size_limit(10_240);
    let state = Rc::new(RefCell::new(State::new(active)));
    context.insert_data(state.clone());
    #[cfg(target_os = "linux")]
    if !sandbox_with_reader(enter_sandbox, read_input) { return unavailable(); }
    #[cfg(not(target_os = "linux"))]
    if !enter_sandbox() { return unavailable(); }
    let Ok(bind) = install(&mut context) else { return unavailable() };
    if probe {
        context.runtime_limits_mut().set_loop_iteration_limit(1_000_000);
        if check_context(&mut context) != 0 { return unavailable(); }
        context.runtime_limits_mut().set_loop_iteration_limit(300_000_000);
    }
    let Ok(ToChild::Init { tools }) = rx.recv() else { return 2 };
    let Ok(encoded) = serde_json::to_string(&tools) else { return unavailable() };
    if bind.call(&JsValue::undefined(), &[JsString::from(encoded).into()], &mut context).is_err() {
        return unavailable();
    }
    state.borrow_mut().facts.helper_names = ["log", "preview", "sleep"].into_iter()
        .filter(|name| !tools.iter().any(|tool| tool.name == *name))
        .map(str::to_owned)
        .collect();
    let Ok(render) = renderer(&mut context, "__render") else { return unavailable() };
    let Ok(render_error) = renderer(&mut context, "__renderError") else { return unavailable() };
    let inspector_source = "(function(g,desc,has){return function(n){const d=desc(g,n);if(d===undefined)return 0;if(has(d,'get')&&d.get!==undefined)return 3;if(has(d,'value')&&d.configurable===false&&d.writable===false)return 4;if(has(d,'value')&&d.value!==undefined)return 2;return 1}})(globalThis,Object.getOwnPropertyDescriptor,Object.hasOwn)";
    let Ok(inspect_value) = context.eval(Source::from_bytes(inspector_source)) else { return 2 };
    let Some(inspect_object) = inspect_value.as_object() else { return 2 };
    let Some(inspect) = JsFunction::from_object(inspect_object) else { return 2 };
    let globals = context.eval(Source::from_bytes("JSON.stringify(Object.getOwnPropertyNames(globalThis))"))
        .ok().and_then(|value| value.as_string().map(|text| text.to_std_string_lossy()))
        .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok());
    let Some(globals) = globals else { return unavailable() };
    state.borrow_mut().facts.global_names = globals.into_iter().collect();
    let mut bindings = super::transform::Bindings::default();
    bindings.helpers = state.borrow().facts.helper_names.clone();
    let mut scripts = HashMap::new();
    let context = RefCell::new(&mut context);
    let mut async_jobs: Vec<Pin<Box<dyn Future<Output = JsResult<JsValue>> + '_>>> = Vec::new();
    let mut clock_jobs: Vec<(Instant, ClockJob)> = Vec::new();
    loop {
        // Wait for the host until there is work: a queued job now, a pending
        // native future soon, else the next timer (or nothing at all), so an
        // idle realm does not wake.
        let wait = if !queue.0.borrow().is_empty() || scripts.values().any(|script: &Script| !matches!(script.promise.state(), PromiseState::Pending)) {
            Some(Duration::ZERO)
        } else if !async_jobs.is_empty() {
            Some(Duration::from_millis(2))
        } else {
            let now = Instant::now();
            state.borrow().timers.values().map(|timer| timer.due).chain(clock_jobs.iter().map(|(due, _)| *due)).min()
                .map(|due| due.saturating_duration_since(now))
        };
        let message = match wait {
            Some(wait) => rx.recv_timeout(wait),
            None => rx.recv().map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
        };
        match message {
            Ok(ToChild::Eval { id, code, late }) => {
                if late { state.borrow_mut().late_lane.insert(id); }
                start_script(id, &code, &mut bindings, check, &inspect, &render_error, &state, &mut scripts, &mut context.borrow_mut());
            }
            Ok(ToChild::Reply { id: _, call_id, reply }) => resolve_reply(&state, &mut context.borrow_mut(), call_id, reply),
            Ok(ToChild::Stop { id, message }) => stop_script(&state, &mut scripts, id, message),
            Ok(ToChild::Drop { id }) => drop_script(&state, id),
            Ok(ToChild::Init { .. }) => return 2,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return 0,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
        run_due_timers(&state, &mut context.borrow_mut());
        let now = Instant::now();
        let mut i = 0;
        while i < clock_jobs.len() {
            if clock_jobs[i].0 > now { i += 1; continue; }
            let (_, job) = clock_jobs.swap_remove(i);
            match job {
                ClockJob::Timeout(job) => if !job.cancelled() && job.call(&mut context.borrow_mut()).is_err() { return 2; },
                ClockJob::Interval(job) => if !job.cancelled() {
                    if job.call(&mut context.borrow_mut()).is_err() { return 2; }
                    let next = Instant::now() + Duration::from_millis(job.interval().as_millis());
                    clock_jobs.push((next, ClockJob::Interval(job)));
                },
            }
        }
        for _ in 0..128 {
            let Some(job) = queue.0.borrow_mut().pop_front() else { break };
            match job {
                Job::AsyncJob(job) => async_jobs.push(Box::pin(job.call(&context))),
                Job::TimeoutJob(job) => clock_jobs.push((Instant::now() + Duration::from_millis(job.timeout().as_millis()), ClockJob::Timeout(job))),
                Job::IntervalJob(job) => clock_jobs.push((Instant::now() + Duration::from_millis(job.interval().as_millis()), ClockJob::Interval(job))),
                other => if run_job(other, &mut context.borrow_mut()).is_err() { return 2; },
            }
        }
        let mut task_context = TaskContext::from_waker(futures_util::task::noop_waker_ref());
        let mut failed = false;
        async_jobs.retain_mut(|job| match job.as_mut().poll(&mut task_context) {
            Poll::Pending => true,
            Poll::Ready(Ok(_)) => false,
            Poll::Ready(Err(_)) => { failed = true; false }
        });
        if failed { return 2; }
        check_scripts(&state, &mut scripts, &render, &render_error, &mut context.borrow_mut());
        if queue.0.borrow().is_empty() { tell_ran_out(&state); }
        report_idle();
    }
}

pub fn self_check_main() -> i32 {
    #[cfg(unix)]
    if restrict_process().is_err() { return 2; }
    let active = Rc::new(Cell::new(0));
    let queue = Rc::new(Queue::default());
    let hooks = Rc::new(Hooks { active: active.clone() });
    let Ok(mut context) = Context::builder().host_hooks(hooks).job_executor(queue.clone())
        .module_loader(Rc::new(boa_engine::module::IdleModuleLoader)).build() else { return 2 };
    context.runtime_limits_mut().set_loop_iteration_limit(1_000_000);
    context.runtime_limits_mut().set_recursion_limit(512);
    context.insert_data(Rc::new(RefCell::new(State::new(active))));
    if !enter_sandbox() { return 2; }
    if install(&mut context).is_err() { return 2; }
    check_context(&mut context)
}

fn check_context(context: &mut Context) -> i32 {
    const PROBE: &str = r#"(() => {
        const bad = [];
        for (const name of ['process', 'require', 'module', 'Bun', 'fetch', 'XMLHttpRequest', '__host', '__emit', '__sleep', '__setTimeout', '__clearTimeout', '__tools']) {
            if (typeof globalThis[name] !== 'undefined') bad.push(name);
        }
        const generators = [
            () => (0, eval)('1'),
            () => new Function('return 1'),
            () => (async function () {}).constructor('return 1'),
            () => (function* () {}).constructor('return 1'),
        ];
        for (const generate of generators) {
            try { generate(); bad.push('codegen'); }
            catch (error) { if (!(error instanceof TypeError)) bad.push('codegen-realm'); }
        }
        if (!Object.isFrozen(Promise.prototype) || !Object.isFrozen(RangeError.prototype)) bad.push('prototypes');
        if (typeof file !== 'function' || typeof $ !== 'function') bad.push('prelude');
        return bad.join(',');
    })()"#;
    match context.eval(Source::from_bytes(PROBE)) {
        Ok(value) if value.as_string().is_some_and(|text| text.is_empty()) => {}
        _ => return 2,
    }
    let thenable = context.eval(Source::from_bytes("(async () => (await { then(resolve) { resolve(7); } }) === 7)()"));
    if context.run_jobs().is_err() { return 2; }
    let passed = thenable.ok().and_then(|value| value.as_object().and_then(|object| JsPromise::from_object(object.clone()).ok()))
        .is_some_and(|promise| matches!(promise.state(), PromiseState::Fulfilled(value) if value.as_boolean() == Some(true)));
    if !passed { return 2; }
    println!("{}", super::realm::CHECK_PASSED);
    0
}
