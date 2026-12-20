//! No free-form messages, paths, HTTP headers or payloads belong in this file.
use super::{Decision, Purpose};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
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

// Only return a summary after the entire locked log has passed validation.
// Never send an early row to the terminal before checking later rows.
fn read_log<T>(dir: &Path, mut state: T, mut add: impl FnMut(&mut T, Entry)) -> io::Result<T> {
    let file = match open(dir, false) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(state),
        Err(e) => return Err(e),
    };
    let mut reader = BufReader::new(file.take(MAX_LOG + 1));
    let mut line = Vec::new();
    // Repeated API calls normally use a handful of hosts. Only cache
    // exact, validated strings, and bound memory even for all-unique logs.
    let mut validated = HashSet::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(state);
        }
        if reader.get_ref().limit() == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if line == b"\n" {
            continue;
        }
        let row: Entry = serde_json::from_slice(&line).map_err(|_| io::ErrorKind::InvalidData)?;
        if row.host != "invalid" && !validated.contains(&row.host) {
            let url = reqwest::Url::parse(&format!("https://{}/", row.host))
                .map_err(|_| io::ErrorKind::InvalidData)?;
            if url.host_str() != Some(row.host.as_str()) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if validated.len() < 64 {
                validated.insert(row.host.clone());
            }
        }
        add(&mut state, row);
    }
}

pub(super) fn entries(dir: &Path) -> io::Result<Vec<Entry>> {
    read_log(dir, Vec::new(), Vec::push)
}

pub(super) fn count(dir: &Path) -> io::Result<usize> {
    read_log(dir, 0, |n, _| *n += 1)
}

#[derive(Default)]
pub(super) struct Totals {
    pub allowed: usize,
    pub refused: usize,
    pub kib: u64,
}

pub(super) fn network(dir: &Path) -> io::Result<BTreeMap<String, Totals>> {
    read_log(dir, BTreeMap::new(), |hosts, row| {
        let totals: &mut Totals = hosts.entry(row.host).or_default();
        if row.decision == Decision::Allowed {
            totals.allowed += 1;
            totals.kib = totals.kib.saturating_add(row.kib);
        } else {
            totals.refused += 1;
        }
    })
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
    fn reports_count_every_row_and_only_allowed_bytes() {
        let dir = std::env::temp_dir().join(format!("audit-{}", uuid::Uuid::new_v4()));
        let mut row = Entry {
            timestamp: 42,
            host: "b.example".into(),
            purpose: Purpose::Model,
            kib: u64::MAX,
            decision: Decision::Allowed,
            authenticated: false,
        };
        append(&dir, &row).unwrap();
        append(&dir, &row).unwrap();
        row.host = "a.example".into();
        row.decision = Decision::Blocked;
        append(&dir, &row).unwrap();
        row.decision = Decision::Allowed;
        row.kib = 7;
        append(&dir, &row).unwrap();
        assert_eq!(count(&dir).unwrap(), 4);
        let mut output = Vec::new();
        super::super::write_report("network", &dir, &mut output).unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), format!(
            "HOST  ALLOWED  REFUSED  APPROX_KiB\na.example  1  1  7\nb.example  2  0  {}\n", u64::MAX
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reports_reject_invalid_tails_before_writing_any_rows() {
        let dir = std::env::temp_dir().join(format!("audit-{}", uuid::Uuid::new_v4()));
        let mut row = Entry {
            timestamp: 42,
            host: "api.example.org".into(),
            purpose: Purpose::Model,
            kib: 2,
            decision: Decision::Allowed,
            authenticated: false,
        };
        append(&dir, &row).unwrap();
        row.host.push_str("/private");
        append(&dir, &row).unwrap();
        let reject = || {
            for mode in ["audit-log", "network", "diagnose"] {
                let mut output = Vec::new();
                let error = super::super::write_report(mode, &dir, &mut output).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert!(output.is_empty());
            }
        };
        reject();
        row.host = "api.example.org".into();
        let mut bytes = serde_json::to_vec(&row).unwrap();
        bytes.resize(MAX_LOG as usize, b' ');
        fs::write(dir.join(NAME), &bytes).unwrap();
        assert_eq!(count(&dir).unwrap(), 1);
        bytes.push(b'\n');
        fs::write(dir.join(NAME), &bytes).unwrap();
        reject();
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
