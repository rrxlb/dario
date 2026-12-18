use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use crate::platform::{DirBuilderExt, OpenOptionsExt};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Metadata {
    pub task_id: String,
    pub session_id: String,
    pub run_id: String,
    pub server_name: String,
    pub tool_name: String,
    pub mcp_task_id: String,
    pub tool_use_id: String,
    pub transport_fingerprint: String,
    pub spawned_at: u64,
    pub poll_interval_ms: Option<u64>,
    pub ttl_expires_at: Option<u64>,
    pub protocol: String,
}

impl Metadata {
    pub fn matches(&self, id: &str, session: &str) -> bool {
        self.task_id == id && self.session_id == session && self.protocol == "sep2663"
            && super::tasks::valid_id(&self.mcp_task_id)
            && self.transport_fingerprint.len() == 16
            && self.transport_fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            && [&self.run_id, &self.server_name, &self.tool_name, &self.tool_use_id].iter()
                .all(|name| !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Outcome {
    pub registry_id: String,
    pub session_id: String,
    pub run_id: String,
    pub ended_at: u64,
    pub notification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<Metadata>,
}

pub(super) struct Store(PathBuf);

impl Store {
    pub fn open(transcript: &Path, create: bool) -> Result<Option<Self>> {
        let parent = transcript.parent().context("Missing MCP task project directory")?;
        let session = transcript.file_stem().and_then(|stem| stem.to_str()).context("Missing MCP task session id")?;
        uuid::Uuid::parse_str(session)?;
        if directory(parent, false, false)?.is_none() {
            return Ok(None);
        }
        let owner = parent.join(session);
        if directory(&owner, create, false)?.is_none() {
            return Ok(None);
        }
        let tasks = owner.join("mcp-tasks");
        Ok(directory(&tasks, create, true)?.map(|_| Self(tasks)))
    }

    pub(super) fn event_cursors(&self) -> Result<Option<super::events::Cursors>> {
        read(&self.0.join("mcp-event-cursors.json"))
    }

    pub(super) fn save_event_cursors(&self, cursors: &super::events::Cursors) -> Result<()> {
        write(&self.0.join("mcp-event-cursors.json"), cursors)
    }

    pub fn claim(&self, id: &str) -> Result<Option<Lease>> {
        anyhow::ensure!(valid_registry_id(id), "Invalid MCP task registry id");
        let stem = self.0.join(format!("mcp-task-{id}"));
        let lock = checked_file(&stem.with_extension("lock"), true)?.context("Missing MCP task lock")?;
        if let Err(error) = lock.try_lock() {
            return match error {
                std::fs::TryLockError::WouldBlock => Ok(None),
                std::fs::TryLockError::Error(error) => Err(error.into()),
            };
        }
        Ok(Some(Lease { stem, _lock: lock, finished: parking_lot::Mutex::new(false) }))
    }

    #[cfg(test)]
    pub fn claim_settled(&self, id: &str) -> Lease {
        for _ in 0..200 {
            if let Some(lease) = self.claim(id).unwrap() {
                return lease;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("the lease on {id} was never let go");
    }

    pub fn ids(&self) -> Result<Vec<String>> {
        let mut ids = std::collections::BTreeSet::new();
        for entry in fs::read_dir(&self.0)? {
            let name = entry?.file_name();
            let Some(name) = name.to_str().and_then(|name| name.strip_prefix("mcp-task-")) else { continue };
            let Some(id) = name.strip_suffix(".meta.json").or_else(|| name.strip_suffix(".outcome.json")) else { continue };
            if valid_registry_id(id) {
                ids.insert(id.to_string());
            }
        }
        Ok(ids.into_iter().collect())
    }
}

#[derive(Debug)]
pub(crate) struct Lease {
    stem: PathBuf,
    _lock: File,
    finished: parking_lot::Mutex<bool>,
}

impl Lease {
    pub fn metadata(&self) -> Result<Option<Metadata>> {
        read(&self.stem.with_extension("meta.json"))
    }

    pub fn outcome(&self) -> Result<Option<Outcome>> {
        read(&self.stem.with_extension("outcome.json"))
    }

    pub fn pending(&self, record: &Metadata) -> Result<()> {
        let finished = self.finished.lock();
        if *finished { return Ok(()) }
        write(&self.stem.with_extension("meta.json"), record)
    }

    pub fn finish(&self, record: &Outcome) -> Result<()> {
        let mut finished = self.finished.lock();
        *finished = true;
        let written = write(&self.stem.with_extension("outcome.json"), record);
        if written.is_err() && record.notification.is_some() {
            return written;
        }
        let retired = self.retire_pending();
        written.and(retired)
    }

    pub fn retire_pending(&self) -> Result<()> {
        remove(&self.stem.with_extension("meta.json"))
    }

    pub fn retire_outcome(&self) -> Result<()> {
        remove(&self.stem.with_extension("outcome.json"))
    }
}

fn valid_registry_id(id: &str) -> bool {
    id.len() == 9 && id.starts_with('k') && id.as_bytes()[1..].iter().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

/// A folder on the way to the records. The project and session folders are
/// shared with the transcripts and keep the mode the reference gives them
/// (0775 under a umask of 002): they are made with the default mode and only
/// their owner is checked. The `mcp-tasks` folder is private: 0700, and
/// refused once opened to anyone else.
// On Windows FILE_FLAG_OPEN_REPARSE_POINT opens the link itself. Check
// the resulting handle before using the path for children or lock records.
fn reject_redirect(info: &fs::Metadata) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        anyhow::ensure!(info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0, "MCP task path is a reparse point");
    }
    anyhow::ensure!(!info.is_symlink(), "MCP task path is a symbolic link");
    Ok(())
}

fn directory(path: &Path, create: bool, private: bool) -> Result<Option<File>> {
    if create {
        let made = if private { fs::DirBuilder::new().mode(0o700).create(path) } else { fs::create_dir(path) };
        match made {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error.into()),
            _ => {}
        }
    }
    match OpenOptions::new().read(true).custom_flags(crate::platform::O_DIRECTORY | crate::platform::O_NOFOLLOW | crate::platform::O_CLOEXEC).open(path) {
        Ok(file) => {
            let info = file.metadata()?;
            reject_redirect(&info)?;
            anyhow::ensure!(info.is_dir() && crate::platform::owned_by_euid(&info) && (!private || crate::platform::mode_clear(&info, 0o077)), "MCP task directory is not owned and protected");
            Ok(Some(file))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn checked_file(path: &Path, lock: bool) -> Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true).write(lock).create(lock).mode(0o600)
        .custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK | crate::platform::O_CLOEXEC);
    match options.open(path) {
        Ok(file) => {
            let info = file.metadata()?;
            reject_redirect(&info)?;
            #[cfg(windows)]
            {
                use crate::platform::MetadataExt;
                anyhow::ensure!(crate::platform::fstat(&file)?.nlink() == 1, "MCP task file has multiple links");
            }
            anyhow::ensure!(info.is_file() && crate::platform::owned_by_euid(&info)
                && crate::platform::mode_clear(&info, 0o077) && crate::platform::single_link(&info) && info.len() <= MAX_BYTES, "Invalid private MCP task file");
            Ok(Some(file))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound && !lock => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let Some(file) = checked_file(path, false)? else { return Ok(None) };
    let mut data = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    anyhow::ensure!(data.len() as u64 <= MAX_BYTES, "MCP task record exceeds its size bound");
    Ok(Some(serde_json::from_slice(&data)?))
}

fn write(path: &Path, record: &impl Serialize) -> Result<()> {
    let data = serde_json::to_vec(record)?;
    anyhow::ensure!(data.len() as u64 <= MAX_BYTES, "MCP task record exceeds its size bound");
    crate::config::write_private_atomic(path, &data)?;
    if let Some(parent) = path.parent() {
        let dir = directory(parent, false, true)?.context("Missing MCP task directory")?;
        // Windows can't flush a folder (`FlushFileBuffers` wants write
        // access, which a folder handle doesn't take); NTFS journals the rename.
        #[cfg(unix)]
        dir.sync_all()?;
        #[cfg(windows)]
        drop(dir);
    }
    Ok(())
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn notification_id(text: &str) -> Option<&str> {
    text.strip_prefix("<task-notification>\n<task-id>")?.split_once("</task-id>").map(|(id, _)| id).filter(|id| valid_registry_id(id))
}

pub(super) fn delivered(path: &Path, session: &str) -> Result<HashSet<(String, String)>> {
    let file = OpenOptions::new().read(true).custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK | crate::platform::O_CLOEXEC).open(path)?;
    let info = file.metadata()?;
    anyhow::ensure!(info.is_file() && crate::platform::owned_by_euid(&info) && crate::platform::mode_clear(&info, 0o022), "Untrusted MCP task transcript");
    let mut delivered = HashSet::new();
    for line in BufReader::new(file).lines() {
        let Ok(row) = serde_json::from_str::<serde_json::Value>(&line?) else { continue };
        let identity = (|| {
            if row.get("sessionId")?.as_str() != Some(session) { return None; }
            let (origin, run, text) = match row.get("type")?.as_str()? {
                "attachment" => {
                    let attachment = row.get("attachment")?;
                    if attachment.get("type")?.as_str()? != "queued_command"
                        || attachment.get("commandMode")?.as_str()? != "task-notification"
                    {
                        return None;
                    }
                    (attachment.get("origin")?, attachment.get("runId")?, attachment.get("prompt")?)
                }
                "user" if row.get("rowSource")?.as_str()? == "recorded" => {
                    (row.get("origin")?, row.pointer("/origin/runId")?, row.pointer("/message/content")?)
                }
                _ => return None,
            };
            if origin.get("producer")?.as_str()? != "session-task" || origin.get("kind")?.as_str()? != "task-notification" {
                return None;
            }
            Some((notification_id(text.as_str()?)?.to_string(), run.as_str()?.to_string()))
        })();
        if let Some(identity) = identity { delivered.insert(identity); }
    }
    Ok(delivered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("mcp-task-sidecars-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_finished_task_keeps_its_outcome_but_cannot_be_followed_again() {
        let dir = Fixture::new();
        let session = uuid::Uuid::new_v4().to_string();
        let transcript = dir.0.join(format!("{session}.jsonl"));
        let record = Metadata {
            task_id: "k12345678".into(), session_id: session.clone(), run_id: "run-id".into(),
            server_name: "fixture".into(), tool_name: "job".into(), mcp_task_id: "remote".into(),
            tool_use_id: "toolu_call".into(), transport_fingerprint: "0000000000000000".into(),
            spawned_at: 1000, poll_interval_ms: Some(250), ttl_expires_at: Some(5000), protocol: "sep2663".into(),
        };
        let store = Store::open(&transcript, true).unwrap().unwrap();
        let lease = store.claim(&record.task_id).unwrap().unwrap();
        lease.pending(&record).unwrap();
        assert!(store.claim(&record.task_id).unwrap().is_none());
        assert_eq!(lease.metadata().unwrap().unwrap().ttl_expires_at, Some(5000));
        let notice = "<task-notification>\n<task-id>k12345678</task-id>\n<status>completed</status>\n</task-notification>";
        lease.finish(&Outcome {
            registry_id: record.task_id.clone(), session_id: session.clone(), run_id: record.run_id.clone(),
            ended_at: 1500, notification: Some(notice.to_string()),
            stopped: None,
        }).unwrap();
        lease.pending(&record).unwrap();
        drop(lease);

        let reopened = Store::open(&transcript, false).unwrap().unwrap();
        assert_eq!(reopened.ids().unwrap(), [record.task_id.clone()]);
        let lease = reopened.claim_settled(&record.task_id);
        assert!(lease.metadata().unwrap().is_none());
        assert_eq!(lease.outcome().unwrap().unwrap().notification.as_deref(), Some(notice));

        let fork = uuid::Uuid::new_v4().to_string();
        let origin = json!({"kind":"task-notification","producer":"session-task"});
        let unrelated = json!({"type":"attachment","sessionId":fork,"attachment":{"type":"queued_command","commandMode":"task-notification","origin":origin,"runId":"run-id","prompt":notice}});
        let not_consumed = json!({"type":"queue-operation","sessionId":session,"origin":origin,"runId":"run-id","content":notice});
        fs::write(&transcript, format!("{unrelated}\n{not_consumed}\n")).unwrap();
        crate::platform::set_mode(&transcript, 0o600).unwrap();
        assert!(delivered(&transcript, &session).unwrap().is_empty());
        let owned = json!({"type":"attachment","sessionId":session,"attachment":{"type":"queued_command","commandMode":"task-notification","origin":origin,"runId":"run-id","prompt":notice}});
        fs::write(&transcript, format!("{unrelated}\n{not_consumed}\n{owned}\n")).unwrap();
        assert!(delivered(&transcript, &session).unwrap().contains(&(record.task_id, record.run_id)));
        assert!(Store::open(&dir.0.join(format!("{fork}.jsonl")), false).unwrap().is_none());
    }

    // Project and session folders the reference leaves 0775 under a umask of
    // 002 take task records; the records' own folder is 0700.
    #[cfg(unix)]
    #[test]
    fn group_writable_project_and_session_folders_take_task_records() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Fixture::new();
        let session = uuid::Uuid::new_v4().to_string();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o775)).unwrap();
        fs::create_dir(dir.0.join(&session)).unwrap();
        fs::set_permissions(dir.0.join(&session), fs::Permissions::from_mode(0o775)).unwrap();
        let store = Store::open(&dir.0.join(format!("{session}.jsonl")), true).unwrap().unwrap();
        assert!(store.claim("k12345678").unwrap().is_some());
        let mode = |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.0.join(&session)), 0o775);
        assert_eq!(mode(&dir.0.join(&session).join("mcp-tasks")), 0o700);
        fs::set_permissions(dir.0.join(&session).join("mcp-tasks"), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(Store::open(&dir.0.join(format!("{session}.jsonl")), false).is_err(), "the records' folder stays private");
    }

    #[test]
    fn redirected_task_records_are_refused() {
        let dir = Fixture::new();
        let outside = dir.0.join("unrelated");
        fs::write(&outside, b"untouched").unwrap();
        let record = dir.0.join("record.json");
        fs::hard_link(&outside, &record).unwrap();
        assert!(checked_file(&record, false).is_err());
        assert!(checked_file(&record, true).is_err());
        assert!(directory(&outside, false, false).is_err());
        assert_eq!(fs::read(outside).unwrap(), b"untouched");
    }

    #[test]
    fn a_symlinked_session_directory_is_not_used_for_task_records() {
        let dir = Fixture::new();
        let session = uuid::Uuid::new_v4().to_string();
        let unrelated = dir.0.join("unrelated");
        fs::DirBuilder::new().mode(0o700).create(&unrelated).unwrap();
        crate::platform::symlink(&unrelated, dir.0.join(&session)).unwrap();
        assert!(Store::open(&dir.0.join(format!("{session}.jsonl")), true).is_err());
        assert!(!unrelated.join("mcp-tasks").exists());
    }
}
