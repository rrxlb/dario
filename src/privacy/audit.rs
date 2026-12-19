//! No free-form messages, paths, HTTP headers or payloads belong in this file.
use super::{Decision, Purpose};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAX_LOG: u64 = 1024 * 1024;
const NAME: &str = "network-audit.jsonl";

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub timestamp: i64,
    pub host: String,
    pub purpose: Purpose,
    pub kib: u64,
    pub decision: Decision,
    pub authenticated: bool,
}

fn open(dir: &Path, write: bool) -> io::Result<File> {
    let file = crate::private_file::open(dir, NAME, write)?;
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}

fn append(dir: &Path, entry: &Entry) -> io::Result<()> {
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _writer = WRITER.lock().unwrap_or_else(|e| e.into_inner());
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    let mut file = open(dir, true)?;
    // The bounded log is diagnostic, not a permanent archive.
    if file.metadata()?.len().saturating_add(line.len() as u64) > MAX_LOG {
        file.set_len(0)?;
    }
    file.seek(SeekFrom::End(0))?;
    file.write_all(&line)
}

pub(super) fn record(
    host: &str,
    purpose: Purpose,
    bytes: usize,
    decision: Decision,
    authenticated: bool,
) -> bool {
    let entry = Entry {
        timestamp: chrono::Utc::now().timestamp(),
        host: host.into(),
        purpose,
        kib: (bytes as u64).div_ceil(1024),
        decision,
        authenticated,
    };
    let ok = append(&crate::config::config_dir(), &entry).is_ok();
    if !ok {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            eprintln!(
                "Dario could not write the private network audit log. Check profile permissions."
            )
        });
    }
    ok
}

pub(super) fn entries(dir: &Path) -> io::Result<Vec<Entry>> {
    let file = match open(dir, false) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e),
    };
    let mut data = Vec::new();
    file.take(MAX_LOG + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_LOG {
        return Err(io::ErrorKind::InvalidData.into());
    }
    data.split(|b| *b == b'\n')
        .filter(|s| !s.is_empty())
        .map(|s| {
            let row: Entry = serde_json::from_slice(s).map_err(|_| io::ErrorKind::InvalidData)?;
            if row.host != "invalid"
                && reqwest::Url::parse(&format!("https://{}/", row.host))
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_owned))
                    .as_deref()
                    != Some(&row.host)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(row)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(unix)]
    use crate::platform::MetadataExt;
    #[test]
    fn bounded_single_link_log_keeps_only_typed_metadata() {
        let dir = std::env::temp_dir().join(format!("audit-{}", uuid::Uuid::new_v4()));
        let path = dir.join(NAME);
        let entry = Entry {
            timestamp: 42,
            host: "api.example.com".into(),
            purpose: Purpose::Feedback,
            kib: 4,
            decision: Decision::Declined,
            authenticated: true,
        };
        append(&dir, &entry).unwrap();
        #[cfg(unix)]
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_LOG)
            .unwrap();
        append(&dir, &entry).unwrap();
        assert_eq!(entries(&dir).unwrap().len(), 1);
        fs::hard_link(&path, dir.join("alias")).unwrap();
        assert!(append(&dir, &entry).is_err());
        assert!(entries(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn untrusted_rows_are_never_replayed_as_terminal_output() {
        let dir = std::env::temp_dir().join(format!("audit-{}", uuid::Uuid::new_v4()));
        let entry = Entry {
            timestamp: 42,
            host: "user:secret@example.org/path".into(),
            purpose: Purpose::Cloud,
            kib: 1,
            decision: Decision::Blocked,
            authenticated: false,
        };
        append(&dir, &entry).unwrap();
        assert!(entries(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
