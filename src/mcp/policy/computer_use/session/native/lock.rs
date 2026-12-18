//! `<config>/computer-use.lock`, shared with 2.1.346 sessions (337 chunk
//! @345,465,753: `T6r` check, `v6r` acquire, `A` release; file name 346
//! @83,291,027). The record is `{"sessionId","pid","acquiredAt"}`, created
//! exclusively; a record whose pid is gone is recovered.
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

const FILE: &str = "computer-use.lock";
const MAX_BYTES: u64 = 64 * 1024;

pub(in crate::mcp::policy::computer_use::session) fn held_message(holder: &str) -> String {
    let short: String = holder.encode_utf16().take(8).map(|unit| char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}')).collect();
    format!("Computer use is in use by another Claude session ({short}\u{2026}). Wait for that session to finish or run /exit there.")
}

fn path() -> PathBuf {
    crate::config::config_dir().join(FILE)
}

/// A readable record: a regular file whose JSON has a string `sessionId`
/// and a numeric `pid` (337 `g`).
fn read(path: &Path) -> Option<(String, f64)> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_BYTES).read_to_string(&mut text).ok()?;
    let record: Value = serde_json::from_str(&text).ok()?;
    Some((record["sessionId"].as_str()?.to_owned(), record["pid"].as_f64()?))
}

/// `process.kill(pid, 0)` succeeds.
fn alive(pid: f64) -> bool {
    #[cfg(unix)]
    {
        if pid.fract() != 0.0 || pid < f64::from(i32::MIN) || pid > f64::from(i32::MAX) {
            return false;
        }
        // SAFETY: signal 0 only checks that the process exists and is signalable.
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    #[cfg(windows)]
    {
        pid.fract() == 0.0 && (1.0..=f64::from(i32::MAX)).contains(&pid)
            && crate::platform::process_exists(pid as i32)
    }
}

/// Exclusive create (`wx`). Private mode and no link following are kept from
/// this crate's earlier lock; the record stays readable by the same user.
fn create(path: &Path, session: &str) -> std::io::Result<bool> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(error),
    };
    let record = json!({"sessionId":session,"pid":std::process::id(),"acquiredAt":chrono::Utc::now().timestamp_millis()});
    file.write_all(record.to_string().as_bytes())?;
    Ok(true)
}

fn remove(path: &Path) {
    let _ = std::fs::remove_file(path);
}

fn recover(path: &Path, holder: &str, pid: f64) {
    crate::skills::debug_log_line(&format!("Recovering stale computer-use lock from session {holder} (PID {})", super::js_number(pid)));
    remove(path);
}

/// This session's hold on the lock, if any.
#[derive(Default)]
pub(super) struct Lock {
    held: Option<String>,
}

pub(super) enum Acquired {
    Held,
    Blocked(String),
}

impl Lock {
    pub(super) fn is_held(&self) -> bool {
        self.held.is_some()
    }

    /// Who else holds the lock (`T6r`); a dead holder's record is removed.
    pub(super) fn other_holder(&self, session: &str) -> Option<String> {
        self.other_holder_at(&path(), session)
    }

    fn other_holder_at(&self, path: &Path, session: &str) -> Option<String> {
        let (holder, pid) = read(path)?;
        if self.held.is_some() || holder == session {
            return None;
        }
        if alive(pid) {
            return Some(holder);
        }
        recover(path, &holder, pid);
        None
    }

    /// `v6r`.
    pub(super) fn acquire(&mut self, session: &str) -> std::io::Result<Acquired> {
        let path = path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        self.acquire_at(&path, session)
    }

    fn acquire_at(&mut self, path: &Path, session: &str) -> std::io::Result<Acquired> {
        if self.held.is_some() {
            return Ok(Acquired::Held);
        }
        if create(path, session)? {
            self.held = Some(session.into());
            return Ok(Acquired::Held);
        }
        let blocked = |path: &Path| Acquired::Blocked(read(path).map_or_else(|| "unknown".into(), |(holder, _)| holder));
        let Some((holder, pid)) = read(path) else {
            remove(path);
            if create(path, session)? {
                self.held = Some(session.into());
                return Ok(Acquired::Held);
            }
            return Ok(blocked(path));
        };
        if holder == session {
            self.held = Some(session.into());
            return Ok(Acquired::Held);
        }
        if alive(pid) {
            return Ok(Acquired::Blocked(holder));
        }
        recover(path, &holder, pid);
        if create(path, session)? {
            self.held = Some(session.into());
            return Ok(Acquired::Held);
        }
        Ok(blocked(path))
    }

    /// `A`: removes the record only while it is still this session's.
    pub(super) fn release(&mut self) {
        self.release_at(&path());
    }

    fn release_at(&mut self, path: &Path) {
        let Some(session) = self.held.take() else { return };
        if read(path).is_none_or(|(holder, _)| holder == session) {
            remove(path);
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--list", "--exact", "nonexistent"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    #[test]
    fn computer_use_lock_interoperates_with_reference_records() {
        let dir = std::env::temp_dir().join(format!("cu-lock-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE);
        std::fs::write(&path, json!({"sessionId":"cubench-other-session-0000","pid":std::process::id(),"acquiredAt":1}).to_string()).unwrap();
        let mut lock = Lock::default();
        assert_eq!(lock.other_holder_at(&path, "mine").as_deref(), Some("cubench-other-session-0000"));
        assert!(matches!(lock.acquire_at(&path, "mine").unwrap(), Acquired::Blocked(holder) if holder == "cubench-other-session-0000"));
        assert_eq!(held_message("cubench-other-session-0000"), "Computer use is in use by another Claude session (cubench-\u{2026}). Wait for that session to finish or run /exit there.");

        std::fs::write(&path, json!({"sessionId":"gone","pid":dead_pid(),"acquiredAt":1}).to_string()).unwrap();
        assert_eq!(lock.other_holder_at(&path, "mine"), None);
        assert!(!path.exists(), "a dead holder's record is recovered");

        assert!(matches!(lock.acquire_at(&path, "mine").unwrap(), Acquired::Held));
        let record: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(record["sessionId"], "mine");
        assert_eq!(record["pid"], std::process::id());
        assert!(record["acquiredAt"].as_i64().unwrap() > 0);
        assert_eq!(record.as_object().unwrap().keys().collect::<Vec<_>>(), ["sessionId", "pid", "acquiredAt"]);
        let mut other = Lock::default();
        assert_eq!(other.other_holder_at(&path, "other").as_deref(), Some("mine"));
        lock.release_at(&path);
        assert!(!path.exists());
        other.release_at(&path);

        std::fs::write(&path, "not json").unwrap();
        assert!(matches!(lock.acquire_at(&path, "mine").unwrap(), Acquired::Held), "an unreadable record is replaced");
        std::fs::write(&path, json!({"sessionId":"later","pid":std::process::id(),"acquiredAt":2}).to_string()).unwrap();
        lock.release_at(&path);
        assert!(path.exists(), "release never removes another session's record");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
