mod home;
pub(crate) mod opener;
mod os;
pub(crate) mod path_cmp;
mod proc_start;
mod proc_tree;
pub(crate) mod pty;
mod realpath;
#[cfg(windows)]
mod registry;
#[cfg(windows)]
mod reparse;
pub(crate) mod shell;
mod signals;
mod temp;
mod which;
#[cfg(windows)]
pub(crate) mod local_socket;
#[cfg(target_os = "linux")]
pub(crate) mod wsl;

pub(crate) const NULL_DEVICE: &str = if cfg!(windows) { "\\\\.\\nul" } else { "/dev/null" };

pub(crate) use home::{anthropic_config_dir, home_dir, home_string};
pub(crate) use os::{node_arch, node_platform, os_version, platform, Platform};
pub(crate) use proc_start::process_start;
#[cfg(target_os = "linux")]
pub(crate) use proc_start::process_start_ms;
pub(crate) use proc_tree::kill_tree;
#[cfg(windows)]
pub(crate) use proc_tree::ShellJob;
pub(crate) use realpath::{canonicalize, canonicalize_async};
pub(crate) use signals::Signals;
pub(crate) use temp::temp_base;
pub(crate) use which::{is_executable, which, which_in, which_on};

use std::io;
use std::path::Path;

#[cfg(windows)]
use std::future::Future;

/// Enumerate and close non-stdio descriptors. `Ok(false)` means the OS
/// couldn't provide a complete list; no descriptors were closed in that case.
///
/// # Safety
/// Only call in a freshly exec'd helper, before starting threads or opening
/// any descriptors it intends to retain.
#[cfg(target_os = "macos")]
pub(crate) unsafe fn close_inherited_descriptors() -> io::Result<bool> {
    let mut entries = [libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; 4096];
    let size = std::mem::size_of_val(&entries) as libc::c_int;
    // SAFETY: the output buffer is writable for `size` bytes.
    let read = unsafe {
        libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDLISTFDS, 0, entries.as_mut_ptr().cast(), size)
    };
    let stride = std::mem::size_of::<libc::proc_fdinfo>();
    if read <= 0 || read >= size || read as usize % stride != 0 { return Ok(false); }
    for entry in &entries[..read as usize / stride] {
        // SAFETY: the caller owns the freshly exec'd process's inherited fds.
        if entry.proc_fd > 2 && unsafe { libc::close(entry.proc_fd) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(true)
}

#[cfg(windows)]
fn awake_ticks() -> Option<u64> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryUnbiasedInterruptTime(ticks: *mut u64) -> i32;
    }
    let mut ticks = 0;
    // SAFETY: Windows writes one 64-bit count of 100 ns intervals.
    (unsafe { QueryUnbiasedInterruptTime(&mut ticks) } != 0).then_some(ticks)
}

// Use the same clock for progress timestamps and the timer checking them.
// Otherwise progress shortly before suspend loses the rest of its new window
// when an older timer fires just after resume.
#[cfg(windows)]
pub(crate) fn awake_now() -> std::time::Instant {
    use std::time::{Duration, Instant};
    static BASE: std::sync::LazyLock<(Instant, Option<u64>)> = std::sync::LazyLock::new(|| (Instant::now(), awake_ticks()));
    let (base, start) = *BASE;
    match (start, awake_ticks()) {
        (Some(start), Some(now)) => base + Duration::from_nanos(now.saturating_sub(start).saturating_mul(100)),
        _ => Instant::now(),
    }
}

#[cfg(not(windows))]
pub(crate) fn awake_now() -> std::time::Instant {
    std::time::Instant::now()
}

#[cfg(any(windows, test))]
fn awake_remaining(limit: std::time::Duration, start: u64, end: u64) -> std::time::Duration {
    let elapsed = std::time::Duration::from_nanos(end.saturating_sub(start).saturating_mul(100));
    limit.saturating_sub(elapsed)
}

#[test]
fn windows_watchdog_does_not_charge_time_asleep() {
    use std::time::Duration;
    let limit = Duration::from_secs(600);
    let start = 1_000_000;
    assert_eq!(awake_remaining(limit, start, start), limit);
    assert_eq!(awake_remaining(limit, start, start + 10_000_000), Duration::from_secs(599));
    assert_eq!(awake_remaining(limit, start, start + 6_000_000_000), Duration::ZERO);
}

// Instant advances through suspend on Windows. On wake the timer queue
// may already be overdue, even though no agent could make progress.
#[cfg(windows)]
pub(crate) async fn awake_sleep(limit: std::time::Duration) {
    let start = awake_ticks();
    let mut remaining = limit;
    while !remaining.is_zero() {
        tokio::time::sleep(remaining).await;
        let (Some(start), Some(end)) = (start, awake_ticks()) else { return };
        remaining = awake_remaining(limit, start, end);
    }
}

#[cfg(windows)]
pub(crate) async fn awake_timeout<F: Future>(limit: std::time::Duration, future: F) -> Result<F::Output, ()> {
    tokio::select! {
        biased;
        result = future => Ok(result),
        () = awake_sleep(limit) => Err(()),
    }
}

#[cfg(not(windows))]
pub(crate) use tokio::time::timeout as awake_timeout;

#[cfg(any(windows, test))]
fn stdin_pipe_error(code: u32, stream_json: bool) -> Option<Result<(), &'static str>> {
    // ERROR_BAD_PIPE, ERROR_PIPE_NOT_CONNECTED, ERROR_PIPE_LISTENING.
    // ERROR_BROKEN_PIPE is EOF after a writer closed its end.
    if !matches!(code, 230 | 233 | 536) {
        return None;
    }
    Some(if stream_json {
        Err("Error: cannot read --input-format=stream-json messages from stdin (EPIPE): stdin is unreadable. stream-json input requires a readable stdin for the lifetime of the session.")
    } else {
        Ok(())
    })
}

#[cfg(windows)]
pub(crate) fn disconnected_stdin(stream_json: bool) -> Option<Result<(), &'static str>> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    let stdin = std::io::stdin();
    let handle = stdin.as_raw_handle();
    // SAFETY: stdin owns the handle and all optional outputs are null.
    unsafe {
        if GetFileType(handle) != FILE_TYPE_PIPE
            || PeekNamedPipe(handle, null_mut(), 0, null_mut(), null_mut(), null_mut()) != 0
        {
            return None;
        }
        stdin_pipe_error(windows_sys::Win32::Foundation::GetLastError(), stream_json)
    }
}

#[test]
fn disconnected_windows_stdin_is_fatal_only_for_stream_json() {
    for code in [230, 233, 536] {
        assert_eq!(stdin_pipe_error(code, false), Some(Ok(())));
        assert!(stdin_pipe_error(code, true).unwrap().is_err());
    }
    assert_eq!(stdin_pipe_error(109, true), None);
    assert_eq!(stdin_pipe_error(0, false), None);
}

#[cfg(unix)]
pub(crate) use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

#[cfg(unix)]
pub(crate) use std::os::unix::process::ExitStatusExt;

#[cfg(windows)]
pub(crate) trait ExitStatusExt {
    fn signal(&self) -> Option<i32>;
}

#[cfg(windows)]
impl ExitStatusExt for std::process::ExitStatus {
    fn signal(&self) -> Option<i32> {
        None
    }
}

pub(crate) fn exit_status(code: i32) -> std::process::ExitStatus {
    #[cfg(unix)]
    {
        std::os::unix::process::ExitStatusExt::from_raw((code & 0xff) << 8)
    }
    #[cfg(windows)]
    {
        std::os::windows::process::ExitStatusExt::from_raw(code as u32)
    }
}

#[cfg(unix)]
pub(crate) use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
pub(crate) use local_socket::{UnixListener, UnixStream};

#[cfg(unix)]
pub(crate) type AsyncLocalStream = tokio::net::UnixStream;
#[cfg(windows)]
pub(crate) use local_socket::AsyncStream as AsyncLocalStream;

pub(crate) fn async_peer_pid(stream: &AsyncLocalStream) -> Option<u32> {
    #[cfg(unix)]
    {
        stream.peer_cred().ok().and_then(|credentials| credentials.pid()).filter(|pid| *pid > 0).map(|pid| pid as u32)
    }
    #[cfg(windows)]
    {
        local_socket::async_client_pid(stream)
    }
}

#[cfg(unix)]
pub(crate) const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
#[cfg(unix)]
pub(crate) const O_CLOEXEC: i32 = libc::O_CLOEXEC;
#[cfg(unix)]
pub(crate) const O_NONBLOCK: i32 = libc::O_NONBLOCK;
#[cfg(unix)]
pub(crate) const O_DIRECTORY: i32 = libc::O_DIRECTORY;
#[cfg(unix)]
pub(crate) const O_NOCTTY: i32 = libc::O_NOCTTY;
#[cfg(unix)]
pub(crate) const O_SYNC: i32 = libc::O_SYNC;
#[cfg(windows)]
pub(crate) const O_NOFOLLOW: i32 = 1;
#[cfg(windows)]
pub(crate) const O_DIRECTORY: i32 = 2;
#[cfg(windows)]
pub(crate) const O_SYNC: i32 = 4;
#[cfg(windows)]
pub(crate) const O_CLOEXEC: i32 = 0;
#[cfg(windows)]
pub(crate) const O_NONBLOCK: i32 = 0;
#[cfg(windows)]
pub(crate) const O_NOCTTY: i32 = 0;

#[cfg(unix)]
pub(crate) fn hung_up(fd: std::os::fd::RawFd) -> bool {
    let mut fd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: fd points to one initialized pollfd, and the timeout is zero.
    unsafe { libc::poll(&mut fd, 1, 0) > 0 && fd.revents & libc::POLLHUP != 0 }
}

#[cfg(unix)]
pub(crate) use libc::{SIGHUP, SIGINT, SIGKILL, SIGTERM};
#[cfg(windows)]
pub(crate) const SIGHUP: i32 = 1;
#[cfg(windows)]
pub(crate) const SIGINT: i32 = 2;
#[cfg(windows)]
pub(crate) const SIGQUIT: i32 = 3;
#[cfg(windows)]
pub(crate) const SIGKILL: i32 = 9;
#[cfg(windows)]
pub(crate) const SIGTERM: i32 = 15;

#[cfg(windows)]
pub(crate) trait OpenOptionsExt {
    fn mode(&mut self, mode: u32) -> &mut Self;
    fn custom_flags(&mut self, flags: i32) -> &mut Self;
}

#[cfg(windows)]
impl OpenOptionsExt for std::fs::OpenOptions {
    fn mode(&mut self, mode: u32) -> &mut Self {
        if mode & 0o200 == 0 {
            std::os::windows::fs::OpenOptionsExt::attributes(self, windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY);
        }
        self
    }

    fn custom_flags(&mut self, flags: i32) -> &mut Self {
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH};
        // libuv's `fs__open` sets `FILE_FLAG_BACKUP_SEMANTICS` on every open,
        // so a folder opens (and `fstat` then names it) with or without
        // `O_DIRECTORY`.
        let mut native = FILE_FLAG_BACKUP_SEMANTICS;
        if flags & O_NOFOLLOW != 0 {
            native |= FILE_FLAG_OPEN_REPARSE_POINT;
        }
        // libuv's `fs__open`: UV_FS_O_SYNC opens write-through.
        if flags & O_SYNC != 0 {
            native |= FILE_FLAG_WRITE_THROUGH;
        }
        std::os::windows::fs::OpenOptionsExt::custom_flags(self, native)
    }
}

pub(crate) fn read_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::read_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        use std::io::Seek;
        let saved = (&*file).stream_position()?;
        let read = std::os::windows::fs::FileExt::seek_read(file, buf, offset);
        (&*file).seek(io::SeekFrom::Start(saved))?;
        read
    }
}

pub(crate) fn write_all_at(file: &std::fs::File, buf: &[u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_all_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        use std::io::Seek;
        let saved = (&*file).stream_position()?;
        let (mut rest, mut at) = (buf, offset);
        let written = loop {
            if rest.is_empty() {
                break Ok(());
            }
            match std::os::windows::fs::FileExt::seek_write(file, rest, at) {
                Ok(0) => break Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(count) => {
                    rest = &rest[count..];
                    at += count as u64;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        };
        (&*file).seek(io::SeekFrom::Start(saved))?;
        written
    }
}

#[cfg(windows)]
pub(crate) trait DirBuilderExt {
    fn mode(&mut self, mode: u32) -> &mut Self;
}

#[cfg(windows)]
impl DirBuilderExt for std::fs::DirBuilder {
    fn mode(&mut self, _mode: u32) -> &mut Self {
        self
    }
}

pub(crate) fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(windows)]
    {
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_readonly(mode & 0o200 == 0);
        std::fs::set_permissions(path, permissions)
    }
}

pub(crate) fn set_file_mode(file: &std::fs::File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
    }
    #[cfg(windows)]
    {
        let mut permissions = file.metadata()?.permissions();
        permissions.set_readonly(mode & 0o200 == 0);
        file.set_permissions(permissions)
    }
}

pub(crate) fn mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::mode(meta)
    }
    #[cfg(windows)]
    {
        let kind = if meta.file_type().is_symlink() {
            0o120000
        } else if meta.is_dir() {
            0o040000
        } else {
            0o100000
        };
        kind | if meta.permissions().readonly() { 0o444 } else { 0o666 }
    }
}

pub(crate) fn is_absolute(path: impl AsRef<Path>) -> bool {
    #[cfg(unix)]
    {
        path.as_ref().is_absolute()
    }
    #[cfg(windows)]
    {
        shell::win32_is_absolute(path.as_ref().as_os_str().as_encoded_bytes())
    }
}

pub(crate) fn symlink(original: impl AsRef<Path>, link: impl AsRef<Path>) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link)
    }
    #[cfg(windows)]
    {
        let (original, link) = (original.as_ref(), link.as_ref());
        let resolved = link.parent().map_or_else(|| original.to_path_buf(), |parent| parent.join(original));
        if resolved.is_dir() {
            std::os::windows::fs::symlink_dir(original, link)
        } else {
            std::os::windows::fs::symlink_file(original, link)
        }
    }
}

pub(crate) fn access_x(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(path.as_os_str().as_bytes())
            // SAFETY: the path is a valid NUL-terminated string for the call's duration.
            .is_ok_and(|path| unsafe { libc::access(path.as_ptr(), libc::X_OK) } == 0)
    }
    #[cfg(windows)]
    {
        std::fs::metadata(path).is_ok()
    }
}

pub(crate) fn access_w(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: the path is a valid NUL-terminated string for the call's duration.
        if unsafe { libc::access(path.as_ptr(), libc::W_OK) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(windows)]
    {
        let meta = std::fs::metadata(path)?;
        if meta.permissions().readonly() && !meta.is_dir() {
            return Err(errno_error(libc::EPERM));
        }
        Ok(())
    }
}

pub(crate) fn is_special(kind: &std::fs::FileType) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        kind.is_fifo() || kind.is_socket() || kind.is_block_device() || kind.is_char_device()
    }
    #[cfg(windows)]
    {
        let _ = kind;
        false
    }
}

pub(crate) fn path_identity(path: &Path) -> io::Result<(u64, u64)> {
    stat(path).map(|stat| (stat.dev(), stat.ino()))
}

pub(crate) fn file_identity(file: &std::fs::File) -> io::Result<(u64, u64)> {
    fstat(file).map(|stat| (stat.dev(), stat.ino()))
}

pub(crate) fn open_for_times(path: &Path) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES};
        let mut options = std::fs::OpenOptions::new();
        std::os::windows::fs::OpenOptionsExt::access_mode(&mut options, FILE_WRITE_ATTRIBUTES);
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, FILE_FLAG_BACKUP_SEMANTICS);
        options.open(path)
    }
}

pub(crate) fn link_identity(path: &Path) -> io::Result<(u64, u64)> {
    lstat(path).map(|stat| (stat.dev(), stat.ino()))
}

pub(crate) fn owned_by_uid(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::uid(meta) == unsafe { libc::getuid() }
    }
    #[cfg(windows)]
    {
        let _ = meta;
        true
    }
}

pub(crate) fn owned_by_euid(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::uid(meta) == unsafe { libc::geteuid() }
    }
    #[cfg(windows)]
    {
        let _ = meta;
        true
    }
}

pub(crate) fn mode_clear(meta: &std::fs::Metadata, mask: u32) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::mode(meta) & mask == 0
    }
    #[cfg(windows)]
    {
        let _ = (meta, mask);
        true
    }
}

pub(crate) fn single_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::nlink(meta) == 1
    }
    #[cfg(windows)]
    {
        let _ = meta;
        true
    }
}

#[cfg(unix)]
pub(crate) type Stat = std::fs::Metadata;
#[cfg(unix)]
pub(crate) use std::os::unix::fs::MetadataExt;

pub(crate) fn stat(path: impl AsRef<Path>) -> io::Result<Stat> {
    #[cfg(unix)]
    {
        std::fs::metadata(path)
    }
    #[cfg(windows)]
    {
        windows_stat::open(path.as_ref(), true).and_then(|file| fstat(&file))
    }
}

pub(crate) fn lstat(path: impl AsRef<Path>) -> io::Result<Stat> {
    #[cfg(unix)]
    {
        std::fs::symlink_metadata(path)
    }
    #[cfg(windows)]
    {
        windows_stat::open(path.as_ref(), false).and_then(|file| fstat(&file))
    }
}

pub(crate) fn fstat(file: &std::fs::File) -> io::Result<Stat> {
    #[cfg(unix)]
    {
        file.metadata()
    }
    #[cfg(windows)]
    {
        windows_stat::of(file)
    }
}

#[cfg(windows)]
pub(crate) use windows_stat::{MetadataExt, Stat};

#[cfg(windows)]
mod windows_stat {
    use std::fs::{File, Metadata};
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx, BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    #[derive(Debug, Clone)]
    pub(crate) struct Stat {
        meta: Metadata,
        dev: u64,
        ino: u64,
        nlink: u64,
        ctime: (i64, i64),
    }

    impl std::ops::Deref for Stat {
        type Target = Metadata;
        fn deref(&self) -> &Metadata {
            &self.meta
        }
    }

    pub(crate) trait MetadataExt {
        fn dev(&self) -> u64;
        fn ino(&self) -> u64;
        fn mode(&self) -> u32;
        fn nlink(&self) -> u64;
        fn uid(&self) -> u32;
        fn gid(&self) -> u32;
        fn size(&self) -> u64;
        fn mtime(&self) -> i64;
        fn mtime_nsec(&self) -> i64;
        fn ctime(&self) -> i64;
        fn ctime_nsec(&self) -> i64;
    }

    impl MetadataExt for Stat {
        fn dev(&self) -> u64 {
            self.dev
        }
        fn ino(&self) -> u64 {
            self.ino
        }
        fn mode(&self) -> u32 {
            super::mode(&self.meta)
        }
        fn nlink(&self) -> u64 {
            self.nlink
        }
        fn uid(&self) -> u32 {
            0
        }
        fn gid(&self) -> u32 {
            0
        }
        fn size(&self) -> u64 {
            self.meta.len()
        }
        fn mtime(&self) -> i64 {
            unix_time(self.meta.modified().ok()).0
        }
        fn mtime_nsec(&self) -> i64 {
            unix_time(self.meta.modified().ok()).1
        }
        fn ctime(&self) -> i64 {
            self.ctime.0
        }
        fn ctime_nsec(&self) -> i64 {
            self.ctime.1
        }
    }

    fn unix_time(at: Option<std::time::SystemTime>) -> (i64, i64) {
        let Some(at) = at else { return (0, 0) };
        match at.duration_since(std::time::UNIX_EPOCH) {
            Ok(after) => (after.as_secs() as i64, i64::from(after.subsec_nanos())),
            Err(before) => {
                let before = before.duration();
                let nanos = i64::from(before.subsec_nanos());
                if nanos == 0 { (-(before.as_secs() as i64), 0) } else { (-(before.as_secs() as i64) - 1, 1_000_000_000 - nanos) }
            }
        }
    }

    pub(super) fn open(path: &Path, follow: bool) -> io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt as _;
        let mut options = std::fs::OpenOptions::new();
        options.access_mode(0);
        let flags = if follow { FILE_FLAG_BACKUP_SEMANTICS } else { FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT };
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, flags);
        options.open(path)
    }

    pub(super) fn of(file: &File) -> io::Result<Stat> {
        let meta = file.metadata()?;
        // SAFETY: plain data the calls fill in; the handle is open for both.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        if unsafe {
            GetFileInformationByHandleEx(file.as_raw_handle(), FileBasicInfo, (&mut basic as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // libuv's FILETIME_TO_TIMESPEC: 100 ns ticks since 1601.
        const EPOCH_TICKS: i64 = 116_444_736_000_000_000;
        let ticks = basic.ChangeTime - EPOCH_TICKS;
        Ok(Stat {
            meta,
            dev: u64::from(info.dwVolumeSerialNumber),
            ino: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            nlink: u64::from(info.nNumberOfLinks),
            ctime: (ticks.div_euclid(10_000_000), ticks.rem_euclid(10_000_000) * 100),
        })
    }
}

pub(crate) fn os_release() -> String {
    #[cfg(unix)]
    {
        let mut name = std::mem::MaybeUninit::<libc::utsname>::uninit();
        // SAFETY: uname fills the structure and NUL-terminates each field on success.
        if unsafe { libc::uname(name.as_mut_ptr()) } != 0 {
            return String::new();
        }
        // SAFETY: uname returned 0, so the structure is initialized and the field NUL-terminated.
        unsafe { std::ffi::CStr::from_ptr(name.assume_init_ref().release.as_ptr()) }.to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        const KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let (Some(major), Some(minor)) = (registry::local_machine_dword(KEY, "CurrentMajorVersionNumber"), registry::local_machine_dword(KEY, "CurrentMinorVersionNumber")) else {
            return String::new();
        };
        let build = registry::local_machine_string(KEY, "CurrentBuildNumber").and_then(|text| text.trim().parse::<u32>().ok()).unwrap_or(0);
        format!("{major}.{minor}.{build}")
    }
}

pub(crate) fn hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buffer = [0u8; 256];
        // SAFETY: the buffer is writable for its whole length.
        if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } != 0 {
            return None;
        }
        let end = buffer.iter().position(|&byte| byte == 0).unwrap_or(buffer.len());
        Some(String::from_utf8_lossy(&buffer[..end]).into_owned())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW};
        let mut buffer = [0u16; 256];
        let mut len = buffer.len() as u32;
        // SAFETY: `len` is the buffer's length in u16s; the call writes at most that.
        if unsafe { GetComputerNameExW(ComputerNameDnsHostname, buffer.as_mut_ptr(), &mut len) } == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..len as usize]))
    }
}

pub(crate) fn getuid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(unsafe { libc::getuid() })
    }
    #[cfg(windows)]
    {
        None
    }
}

pub(crate) fn geteuid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(unsafe { libc::geteuid() })
    }
    #[cfg(windows)]
    {
        None
    }
}

pub(crate) fn parent_pid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: getppid has no preconditions and cannot fail.
        unsafe { libc::getppid() as u32 }
    }
    #[cfg(windows)]
    {
        windows::parent_pid()
    }
}

pub(crate) fn getgid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(unsafe { libc::getgid() })
    }
    #[cfg(windows)]
    {
        None
    }
}

pub(crate) fn getegid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(unsafe { libc::getegid() })
    }
    #[cfg(windows)]
    {
        None
    }
}

pub(crate) fn getgroups() -> Vec<u32> {
    #[cfg(unix)]
    {
        let mut groups = vec![0 as libc::gid_t; unsafe { libc::getgroups(0, std::ptr::null_mut()) }.max(0) as usize];
        // SAFETY: `groups` holds as many entries as the count passed.
        let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
        groups.truncate(count.max(0) as usize);
        groups.into_iter().map(|gid| gid as u32).collect()
    }
    #[cfg(windows)]
    {
        Vec::new()
    }
}

pub(crate) fn user_name() -> Option<String> {
    #[cfg(unix)]
    {
        // SAFETY: getpwuid returns a pointer into static storage or null; the
        // name is copied out before any other call can reuse it.
        unsafe {
            let entry = libc::getpwuid(libc::getuid());
            if entry.is_null() || (*entry).pw_name.is_null() {
                None
            } else {
                Some(std::ffi::CStr::from_ptr((*entry).pw_name).to_string_lossy().into_owned())
            }
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;
        let mut buffer = [0u16; 257];
        let mut len = buffer.len() as u32;
        // SAFETY: `len` is the buffer's length in u16s; the call writes at most that.
        if unsafe { GetUserNameW(buffer.as_mut_ptr(), &mut len) } == 0 || len == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..len as usize - 1]))
    }
}

pub(crate) fn kill(pid: i32, signal: i32) -> io::Result<()> {
    #[cfg(unix)]
    {
        if unsafe { libc::kill(pid, signal) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(windows)]
    {
        windows::kill(pid, signal)
    }
}

/// Exec preserves ignored signals, including INT and QUIT when launched as a
/// background shell job. Start children with the reference's default handlers.
pub(crate) fn command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let command = std::process::Command::new(program);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut command = command;
        // SAFETY: the child callback uses only async-signal-safe operations.
        unsafe { command.pre_exec(reset_child_signals) };
        command
    }
    #[cfg(windows)]
    {
        command
    }
}

pub(crate) fn command_async(program: impl AsRef<std::ffi::OsStr>) -> tokio::process::Command {
    tokio::process::Command::from(command(program))
}

#[cfg(unix)]
fn reset_child_signals() -> io::Result<()> {
    // SAFETY: in the forked child only. Like uv__process_child_init, leave
    // uncatchable signals and libc's internal real-time signals alone.
    unsafe {
        for signal in 1..32 {
            if signal == libc::SIGKILL || signal == libc::SIGSTOP {
                continue;
            }
            if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
        }
        // On Linux direct children inherit the mask. Leave /bin/sh to handle
        // its own mask for shell hooks and status lines (dash clears it).
        #[cfg(target_os = "macos")]
        {
            let mut empty = std::mem::zeroed();
            if libc::sigemptyset(&mut empty) < 0
                || libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn child_signal_state() {
    use std::os::unix::process::CommandExt;

    const STAGE: &str = "DARIO_TEST_CHILD_SIGNALS";
    const TEST: [&str; 2] = ["--exact", "platform::child_signal_state"];
    let exe = std::env::current_exe().unwrap();
    match std::env::var(STAGE).as_deref() {
        Err(_) => {
            // Isolate changes to the process-wide dispositions from other tests.
            let mut parent = std::process::Command::new(exe);
            parent.args(TEST).env(STAGE, "parent");
            // SAFETY: only async-signal-safe operations in the forked process.
            unsafe {
                parent.pre_exec(|| {
                    let mut mask = std::mem::zeroed();
                    if libc::signal(libc::SIGINT, libc::SIG_IGN) == libc::SIG_ERR
                        || libc::signal(libc::SIGQUIT, libc::SIG_IGN) == libc::SIG_ERR
                        || libc::sigemptyset(&mut mask) < 0
                        || libc::sigaddset(&mut mask, libc::SIGUSR2) < 0
                        || libc::sigprocmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut()) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            assert!(parent.status().unwrap().success());
        }
        Ok("parent") => {
            let script = r#""$0" "$@""#;
            let mut bash = command_async("/bin/bash").into_std();
            bash.args(["-c", script]).arg(&exe);
            let mut hook = shell::bash_hook_shell(script).unwrap();
            hook.arg(&exe);
            let mut exec_hook = shell::bash_hook_shell(r#"exec "$0" "$@""#).unwrap();
            exec_hook.arg(&exe);
            for (name, mut child) in [
                ("editor", command(&exe)),
                ("stdio", command_async(&exe).into_std()),
                ("bash", bash),
                ("hook", hook),
                ("exec hook", exec_hook),
            ] {
                assert!(child.args(TEST).env(STAGE, name).status().unwrap().success(), "{name}");
            }
        }
        Ok(name) => {
            // SAFETY: query only, with writable storage for each result.
            unsafe {
                for signal in [libc::SIGINT, libc::SIGQUIT] {
                    let mut action = std::mem::zeroed();
                    assert_eq!(libc::sigaction(signal, std::ptr::null(), &mut action), 0);
                    assert_eq!(action.sa_sigaction, libc::SIG_DFL, "{name}: {signal}");
                }
                let mut mask = std::mem::zeroed();
                assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask), 0);
                // The reference uses the host's /bin/sh for hooks and status lines.
                // dash clears the mask for normal commands, but not explicit exec.
                let dash = name == "hook" && std::fs::canonicalize("/bin/sh").unwrap().ends_with("dash");
                let inherited = !cfg!(target_os = "macos") && !dash;
                assert_eq!(libc::sigismember(&mask, libc::SIGUSR2), i32::from(inherited), "{name}");
            }
        }
    }
}

pub(crate) fn process_group(command: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(unix)]
    {
        std::os::unix::process::CommandExt::process_group(command, 0)
    }
    #[cfg(windows)]
    {
        command
    }
}

pub(crate) fn process_group_async(command: &mut tokio::process::Command) -> &mut tokio::process::Command {
    #[cfg(unix)]
    {
        command.process_group(0)
    }
    #[cfg(windows)]
    {
        command
    }
}

pub(crate) fn kill_group(pid: u32, signal: i32) -> io::Result<()> {
    #[cfg(unix)]
    {
        kill(-(pid as i32), signal)
    }
    #[cfg(windows)]
    {
        kill_tree(pid, signal)
    }
}

pub(crate) fn process_exists(pid: i32) -> bool {
    match kill(pid, 0) {
        Ok(()) => true,
        Err(error) => errno(&error) == Some(libc::EPERM),
    }
}

pub(crate) fn errno(error: &io::Error) -> Option<i32> {
    #[cfg(unix)]
    {
        error.raw_os_error()
    }
    #[cfg(windows)]
    {
        errno::of(error)
    }
}

pub(crate) fn errno_error(code: i32) -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(code)
    }
    #[cfg(windows)]
    {
        errno::error(code)
    }
}

#[cfg(windows)]
mod errno {
    use std::io;

    use windows_sys::Win32::Foundation::*;

    // Winsock codes (WinSock2.h), which `raw_os_error()` carries for socket calls.
    const WSAEINTR: u32 = 10004;
    const WSAEACCES: u32 = 10013;
    const WSAEFAULT: u32 = 10014;
    const WSAEINVAL: u32 = 10022;
    const WSAEMFILE: u32 = 10024;
    const WSAEWOULDBLOCK: u32 = 10035;
    const WSAEALREADY: u32 = 10037;
    const WSAENOTSOCK: u32 = 10038;
    const WSAEMSGSIZE: u32 = 10040;
    const WSAEPROTONOSUPPORT: u32 = 10043;
    const WSAESOCKTNOSUPPORT: u32 = 10044;
    const WSAEPFNOSUPPORT: u32 = 10046;
    const WSAEAFNOSUPPORT: u32 = 10047;
    const WSAEADDRINUSE: u32 = 10048;
    const WSAEADDRNOTAVAIL: u32 = 10049;
    const WSAENETDOWN: u32 = 10050;
    const WSAENETUNREACH: u32 = 10051;
    const WSAECONNABORTED: u32 = 10053;
    const WSAECONNRESET: u32 = 10054;
    const WSAENOBUFS: u32 = 10055;
    const WSAEISCONN: u32 = 10056;
    const WSAENOTCONN: u32 = 10057;
    const WSAESHUTDOWN: u32 = 10058;
    const WSAETIMEDOUT: u32 = 10060;
    const WSAECONNREFUSED: u32 = 10061;
    const WSAEHOSTUNREACH: u32 = 10065;
    const WSANOTINITIALISED: u32 = 10093;
    const WSAHOST_NOT_FOUND: u32 = 11001;
    const WSANO_DATA: u32 = 11004;

    // libuv's codes with no CRT errno (uv-common.h / uv/errno.h).
    const UV_EOF: i32 = -4095;
    const UV_UNKNOWN: i32 = -4094;
    const UV_ECHARSET: i32 = -4080;
    const UV_EFTYPE: i32 = -4028;
    const UV_ESOCKTNOSUPPORT: i32 = -4025;

    #[derive(Debug)]
    struct Errno(i32);

    impl std::fmt::Display for Errno {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{} (os error {})", message(self.0), self.0)
        }
    }

    impl std::error::Error for Errno {}

    pub(super) fn error(code: i32) -> io::Error {
        io::Error::new(kind(code), Errno(code))
    }

    pub(super) fn of(error: &io::Error) -> Option<i32> {
        if let Some(Errno(code)) = error.get_ref().and_then(|inner| inner.downcast_ref::<Errno>()) {
            return Some(*code);
        }
        // As libuv: 0 (success) and negative codes are already translated.
        error.raw_os_error().map(|code| if code <= 0 { code } else { translate(code as u32) })
    }

    fn translate(code: u32) -> i32 {
        match code {
            WSAEACCES | ERROR_ELEVATION_REQUIRED | ERROR_CANT_ACCESS_FILE => libc::EACCES,
            ERROR_ADDRESS_ALREADY_ASSOCIATED | WSAEADDRINUSE => libc::EADDRINUSE,
            WSAEADDRNOTAVAIL => libc::EADDRNOTAVAIL,
            WSAEAFNOSUPPORT => libc::EAFNOSUPPORT,
            WSAEWOULDBLOCK | ERROR_NO_DATA => libc::EAGAIN,
            WSAEALREADY => libc::EALREADY,
            ERROR_INVALID_FLAGS | ERROR_INVALID_HANDLE => libc::EBADF,
            ERROR_LOCK_VIOLATION | ERROR_PIPE_BUSY | ERROR_SHARING_VIOLATION => libc::EBUSY,
            ERROR_OPERATION_ABORTED | WSAEINTR => libc::ECANCELED,
            ERROR_NO_UNICODE_TRANSLATION => UV_ECHARSET,
            ERROR_CONNECTION_ABORTED | WSAECONNABORTED => libc::ECONNABORTED,
            ERROR_CONNECTION_REFUSED | WSAECONNREFUSED => libc::ECONNREFUSED,
            ERROR_NETNAME_DELETED | WSAECONNRESET => libc::ECONNRESET,
            ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS => libc::EEXIST,
            ERROR_NOACCESS | WSAEFAULT => libc::EFAULT,
            ERROR_HOST_UNREACHABLE | WSAEHOSTUNREACH => libc::EHOSTUNREACH,
            ERROR_INSUFFICIENT_BUFFER | ERROR_INVALID_DATA | ERROR_INVALID_PARAMETER | ERROR_SYMLINK_NOT_SUPPORTED | WSAEINVAL
            | WSAEPFNOSUPPORT => libc::EINVAL,
            ERROR_BEGINNING_OF_MEDIA | ERROR_BUS_RESET | ERROR_CRC | ERROR_DEVICE_DOOR_OPEN | ERROR_DEVICE_REQUIRES_CLEANING
            | ERROR_DISK_CORRUPT | ERROR_EOM_OVERFLOW | ERROR_FILEMARK_DETECTED | ERROR_GEN_FAILURE | ERROR_INVALID_BLOCK_LENGTH
            | ERROR_IO_DEVICE | ERROR_NO_DATA_DETECTED | ERROR_NO_SIGNAL_SENT | ERROR_OPEN_FAILED | ERROR_SETMARK_DETECTED
            | ERROR_SIGNAL_REFUSED => libc::EIO,
            WSAEISCONN => libc::EISCONN,
            ERROR_CANT_RESOLVE_FILENAME => libc::ELOOP,
            ERROR_TOO_MANY_OPEN_FILES | WSAEMFILE => libc::EMFILE,
            WSAEMSGSIZE => libc::EMSGSIZE,
            ERROR_BUFFER_OVERFLOW | ERROR_FILENAME_EXCED_RANGE => libc::ENAMETOOLONG,
            WSAENETDOWN | WSANOTINITIALISED => libc::ENETDOWN,
            ERROR_NETWORK_UNREACHABLE | WSAENETUNREACH => libc::ENETUNREACH,
            WSAENOBUFS => libc::ENOBUFS,
            ERROR_BAD_PATHNAME | ERROR_DIRECTORY | ERROR_ENVVAR_NOT_FOUND | ERROR_FILE_NOT_FOUND | ERROR_INVALID_NAME
            | ERROR_INVALID_DRIVE | ERROR_INVALID_REPARSE_DATA | ERROR_MOD_NOT_FOUND | ERROR_PATH_NOT_FOUND | WSAHOST_NOT_FOUND
            | WSANO_DATA => libc::ENOENT,
            ERROR_NOT_ENOUGH_MEMORY | ERROR_OUTOFMEMORY => libc::ENOMEM,
            ERROR_CANNOT_MAKE | ERROR_DISK_FULL | ERROR_EA_TABLE_FULL | ERROR_END_OF_MEDIA | ERROR_HANDLE_DISK_FULL => libc::ENOSPC,
            ERROR_NOT_CONNECTED | WSAENOTCONN => libc::ENOTCONN,
            ERROR_DIR_NOT_EMPTY => libc::ENOTEMPTY,
            WSAENOTSOCK => libc::ENOTSOCK,
            ERROR_NOT_SUPPORTED => libc::ENOTSUP,
            ERROR_BROKEN_PIPE => UV_EOF,
            ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => libc::EPERM,
            ERROR_BAD_PIPE | ERROR_PIPE_NOT_CONNECTED | WSAESHUTDOWN => libc::EPIPE,
            WSAEPROTONOSUPPORT => libc::EPROTONOSUPPORT,
            ERROR_WRITE_PROTECT => libc::EROFS,
            ERROR_SEM_TIMEOUT | WSAETIMEDOUT => libc::ETIMEDOUT,
            ERROR_NOT_SAME_DEVICE => libc::EXDEV,
            ERROR_INVALID_FUNCTION => libc::EISDIR,
            ERROR_META_EXPANSION_TOO_LONG => libc::E2BIG,
            WSAESOCKTNOSUPPORT => UV_ESOCKTNOSUPPORT,
            ERROR_BAD_EXE_FORMAT => UV_EFTYPE,
            _ => UV_UNKNOWN,
        }
    }

    fn kind(code: i32) -> io::ErrorKind {
        use io::ErrorKind as K;
        match code {
            libc::ENOENT => K::NotFound,
            libc::EACCES | libc::EPERM => K::PermissionDenied,
            libc::EEXIST => K::AlreadyExists,
            libc::ENOTDIR => K::NotADirectory,
            libc::EISDIR => K::IsADirectory,
            libc::ENOTEMPTY => K::DirectoryNotEmpty,
            libc::EINVAL => K::InvalidInput,
            libc::EROFS => K::ReadOnlyFilesystem,
            libc::ENOSPC => K::StorageFull,
            libc::EBUSY => K::ResourceBusy,
            libc::EXDEV => K::CrossesDevices,
            libc::EFBIG => K::FileTooLarge,
            libc::ENAMETOOLONG => K::InvalidFilename,
            libc::ENOSYS => K::Unsupported,
            libc::EPIPE => K::BrokenPipe,
            libc::EINTR => K::Interrupted,
            libc::EAGAIN => K::WouldBlock,
            libc::ENOMEM => K::OutOfMemory,
            libc::ETIMEDOUT => K::TimedOut,
            libc::ECONNRESET => K::ConnectionReset,
            libc::ECONNREFUSED => K::ConnectionRefused,
            libc::ECONNABORTED => K::ConnectionAborted,
            libc::ENOTCONN => K::NotConnected,
            libc::EADDRINUSE => K::AddrInUse,
            libc::EADDRNOTAVAIL => K::AddrNotAvailable,
            _ => K::Other,
        }
    }

    fn message(code: i32) -> String {
        let text = match code {
            libc::EADDRINUSE => "Address already in use",
            libc::EADDRNOTAVAIL => "Cannot assign requested address",
            libc::EAFNOSUPPORT => "Address family not supported by protocol",
            libc::EALREADY => "Operation already in progress",
            libc::ECANCELED => "Operation canceled",
            libc::ECONNABORTED => "Software caused connection abort",
            libc::ECONNREFUSED => "Connection refused",
            libc::ECONNRESET => "Connection reset by peer",
            libc::EHOSTUNREACH => "No route to host",
            libc::EISCONN => "Transport endpoint is already connected",
            libc::ELOOP => "Too many levels of symbolic links",
            libc::EMSGSIZE => "Message too long",
            libc::ENETDOWN => "Network is down",
            libc::ENETUNREACH => "Network is unreachable",
            libc::ENOBUFS => "No buffer space available",
            libc::ENOTCONN => "Transport endpoint is not connected",
            libc::ENOTSOCK => "Socket operation on non-socket",
            libc::ENOTSUP => "Operation not supported",
            libc::EPROTONOSUPPORT => "Protocol not supported",
            libc::ETIMEDOUT => "Connection timed out",
            // SAFETY: `strerror` returns a NUL-terminated string the CRT owns.
            _ => return unsafe { std::ffi::CStr::from_ptr(libc::strerror(code)) }.to_string_lossy().into_owned(),
        };
        text.to_string()
    }
}

#[cfg(windows)]
mod windows {
    use std::io;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    pub(super) fn kill(pid: i32, signal: i32) -> io::Result<()> {
        let access = match signal {
            0 => PROCESS_QUERY_LIMITED_INFORMATION,
            super::SIGTERM | super::SIGKILL | super::SIGINT | super::SIGQUIT => PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            _ => return Err(super::errno_error(libc::ENOSYS)),
        };
        // A negative pid, or one OpenProcess rejects as invalid, names no
        // process: libuv answers ESRCH.
        let Ok(pid) = u32::try_from(pid) else {
            return Err(super::errno_error(libc::ESRCH));
        };
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) { super::errno_error(libc::ESRCH) } else { error });
        }
        let mut code = 0u32;
        let result = if unsafe { GetExitCodeProcess(handle, &mut code) } == 0 {
            Err(io::Error::last_os_error())
        } else if code != STILL_ACTIVE as u32 {
            // An exited process whose handle is still open: libuv answers ESRCH.
            Err(super::errno_error(libc::ESRCH))
        } else if signal != 0 && unsafe { TerminateProcess(handle, 1) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        unsafe { CloseHandle(handle) };
        result
    }

    pub(super) fn parent_pid() -> u32 {
        use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // PROCESS_BASIC_INFORMATION: six pointer-sized fields, the parent's
        // id (`InheritedFromUniqueProcessId`) last.
        let mut info = [0usize; 6];
        // SAFETY: the buffer is writable for the length passed.
        let status = unsafe {
            NtQueryInformationProcess(GetCurrentProcess(), ProcessBasicInformation, info.as_mut_ptr().cast(), size_of_val(&info) as u32, std::ptr::null_mut())
        };
        if status < 0 { 0 } else { info[5] as u32 }
    }
}

#[cfg(windows)]
pub(crate) mod at {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};

    pub(crate) fn path_of(file: &File) -> io::Result<PathBuf> {
        let mut buffer = vec![0u16; 512];
        loop {
            // SAFETY: the handle is open and the buffer holds `len` u16s.
            let len = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buffer.as_mut_ptr(), buffer.len() as u32, 0) } as usize;
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            if len < buffer.len() {
                return Ok(PathBuf::from(OsString::from_wide(&buffer[..len])));
            }
            buffer.resize(len + 1, 0);
        }
    }

    pub(crate) fn display_path_of(file: &File) -> io::Result<PathBuf> {
        path_of(file).map(super::realpath::strip_verbatim)
    }

    pub(crate) fn open_nofollow(path: &Path) -> io::Result<File> {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    pub(crate) fn open_child(dir: &File, name: &OsStr) -> io::Result<File> {
        open_nofollow(&path_of(dir)?.join(name))
    }

    pub(crate) fn names(dir: &File) -> io::Result<Vec<OsString>> {
        std::fs::read_dir(path_of(dir)?)?.map(|entry| entry.map(|entry| entry.file_name())).collect()
    }
}
