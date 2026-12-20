use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{json, Value};

pub const SKIPPED_LINKS: &str = "the tracked path is (or became) a link or other non-regular file, its directory changed since the checkpoint, it is behind a link in a folder that sandboxed commands can write, or its backup could not be safely read";

pub const CLOUD_REFUSAL: &str =
    "file rewinding is not available in a cloud-hosted session: the cloud agent keeps no file checkpoints";

pub const SNAPSHOT_LIMIT: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub backup_file_name: Option<String>,
    pub version: u64,
    pub backup_time: String,
    pub real_parent_dir: Option<String>,
}

impl Backup {
    pub fn to_value(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("backupFileName".into(), self.backup_file_name.clone().map_or(Value::Null, Value::String));
        map.insert("version".into(), json!(self.version));
        map.insert("backupTime".into(), json!(self.backup_time));
        if let Some(dir) = &self.real_parent_dir {
            map.insert("realParentDir".into(), json!(dir));
        }
        Value::Object(map)
    }

    pub fn from_value(value: &Value) -> Option<Backup> {
        let version = value.get("version").and_then(Value::as_u64)?;
        let backup_file_name = match value.get("backupFileName") {
            Some(Value::String(name)) => Some(name.clone()),
            Some(Value::Null) | None => None,
            _ => return None,
        };
        Some(Backup {
            backup_file_name,
            version,
            backup_time: value.get("backupTime").and_then(Value::as_str).unwrap_or_default().to_string(),
            real_parent_dir: value.get("realParentDir").and_then(Value::as_str).map(str::to_string),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub message_id: String,
    pub tracked: BTreeMap<String, Backup>,
    pub timestamp: String,
    pub pre_checkpoint: bool,
    pub has_untracked_changes: bool,
    pub has_skipped_diff: bool,
}

impl Snapshot {
    pub fn to_value(&self) -> Value {
        let tracked: serde_json::Map<String, Value> =
            self.tracked.iter().map(|(path, backup)| (path.clone(), backup.to_value())).collect();
        let mut snapshot = serde_json::Map::new();
        snapshot.insert("messageId".into(), json!(self.message_id));
        snapshot.insert("trackedFileBackups".into(), Value::Object(tracked));
        snapshot.insert("timestamp".into(), json!(self.timestamp));
        if self.pre_checkpoint {
            snapshot.insert("preCheckpoint".into(), json!(true));
        }
        if self.has_untracked_changes {
            snapshot.insert("hasUntrackedChanges".into(), json!(true));
        }
        if self.has_skipped_diff {
            snapshot.insert("hasSkippedDiff".into(), json!(true));
        }
        Value::Object(snapshot)
    }

    pub fn from_value(value: &Value) -> Option<Snapshot> {
        let message_id = value.get("messageId").and_then(Value::as_str)?.to_string();
        let mut tracked = BTreeMap::new();
        if let Some(map) = value.get("trackedFileBackups").and_then(Value::as_object) {
            for (path, backup) in map {
                if let Some(backup) = Backup::from_value(backup) {
                    tracked.insert(path.clone(), backup);
                }
            }
        }
        let flag = |key: &str| value.get(key).and_then(Value::as_bool).unwrap_or(false);
        Some(Snapshot {
            message_id,
            tracked,
            timestamp: value.get("timestamp").and_then(Value::as_str).unwrap_or_default().to_string(),
            pre_checkpoint: flag("preCheckpoint"),
            has_untracked_changes: flag("hasUntrackedChanges"),
            has_skipped_diff: flag("hasSkippedDiff"),
        })
    }
}

pub fn snapshot_record(snapshot: &Snapshot, is_update: bool) -> Value {
    json!({
        "type": "file-history-snapshot",
        "messageId": snapshot.message_id,
        "snapshot": snapshot.to_value(),
        "isSnapshotUpdate": is_update,
    })
}

pub fn delta_record(message_id: &str, snapshot_message_id: &str, tracking_path: &str, backup: &Backup) -> Value {
    json!({
        "type": "file-history-delta",
        "messageId": message_id,
        "snapshotMessageId": snapshot_message_id,
        "trackingPath": tracking_path,
        "backup": backup.to_value(),
        "timestamp": crate::transcript::now_iso(),
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RewindReport {
    pub files_changed: Vec<String>,
    pub files_failed: Vec<String>,
    pub skipped_links: u64,
}

impl RewindReport {
    pub fn failure(&self) -> Option<String> {
        if self.files_failed.is_empty() || !self.files_changed.is_empty() {
            return None;
        }
        let mut message = format!(
            "No files were restored: {} {} failed (backup missing, or the file could not be updated)",
            self.files_failed.len(),
            if self.files_failed.len() == 1 { "file" } else { "files" },
        );
        if self.skipped_links > 0 {
            message.push_str(&format!(
                ", and {} {} skipped for link safety",
                self.skipped_links,
                if self.skipped_links == 1 { "path was" } else { "paths were" },
            ));
        }
        Some(message)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    pub files_changed: Vec<String>,
    pub insertions: u64,
    pub deletions: u64,
}

#[derive(Clone, Debug)]
pub struct Store {
    pub cwd: PathBuf,
    pub session_id: String,
    pub history: PathBuf,
    pub snapshots: Vec<Snapshot>,
    pub tracked: BTreeSet<String>,
}

impl Store {
    pub fn new(cwd: &Path, session_id: &str) -> Store {
        Store::with_history(cwd, session_id, crate::config::config_dir().join("file-history"))
    }

    pub fn with_history(cwd: &Path, session_id: &str, history: PathBuf) -> Store {
        Store { cwd: cwd.to_path_buf(), session_id: session_id.to_string(), history, snapshots: Vec::new(), tracked: BTreeSet::new() }
    }

    pub fn backup_dir(&self) -> PathBuf {
        self.history.join(&self.session_id)
    }

    pub fn from_rows<'a>(rows: impl IntoIterator<Item = &'a Value>, cwd: &Path, session_id: &str) -> Store {
        let mut store = Store::new(cwd, session_id);
        for row in rows {
            store.feed(row);
        }
        store
    }

    pub fn feed(&mut self, row: &Value) {
        match row.get("type").and_then(Value::as_str) {
            Some("file-history-snapshot") => {
                let Some(snapshot) = row.get("snapshot").and_then(Snapshot::from_value) else { return };
                let update = row.get("isSnapshotUpdate").and_then(Value::as_bool).unwrap_or(false);
                if update {
                    if let Some(existing) = self.snapshots.iter_mut().find(|snapshot| snapshot.message_id == row.get("messageId").and_then(Value::as_str).unwrap_or("")) {
                        *existing = snapshot;
                    } else {
                        self.snapshots.push(snapshot);
                    }
                } else {
                    self.snapshots.push(snapshot);
                }
                self.collect_tracked();
            }
            Some("file-history-delta") => {
                let Some(snapshot_id) = row.get("snapshotMessageId").and_then(Value::as_str) else { return };
                let Some(path) = row.get("trackingPath").and_then(Value::as_str) else { return };
                let Some(backup) = row.get("backup").and_then(Backup::from_value) else { return };
                if let Some(snapshot) = self.snapshots.iter_mut().rev().find(|snapshot| snapshot.message_id == snapshot_id) {
                    snapshot.tracked.insert(path.to_string(), backup);
                }
                self.tracked.insert(path.to_string());
            }
            _ => {}
        }
    }

    fn collect_tracked(&mut self) {
        for snapshot in &self.snapshots {
            for path in snapshot.tracked.keys() {
                self.tracked.insert(path.clone());
            }
        }
    }

    pub fn can_restore(&self, message_id: &str) -> bool {
        self.snapshots.iter().any(|snapshot| snapshot.message_id == message_id)
    }

    pub fn snapshot_for(&self, message_id: &str) -> Option<&Snapshot> {
        self.snapshots.iter().rev().find(|snapshot| snapshot.message_id == message_id)
    }

    pub fn snapshot(&mut self, message_id: &str) -> Snapshot {
        let timestamp = crate::transcript::now_iso();
        let last = self.snapshots.last().cloned();
        let mut tracked = BTreeMap::new();
        if let Some(last) = &last {
            for tracking in self.tracked.clone() {
                let path = resolve_tracking(&self.cwd, &tracking);
                let previous = last.tracked.get(&tracking).cloned();
                if let Some(backup) = self.next_backup(&tracking, &path, previous.as_ref()) {
                    tracked.insert(tracking, backup);
                }
            }
        }
        let snapshot = Snapshot {
            message_id: message_id.to_string(),
            tracked,
            timestamp,
            pre_checkpoint: false,
            has_untracked_changes: false,
            has_skipped_diff: false,
        };
        self.push(snapshot.clone());
        snapshot
    }

    fn next_backup(&self, tracking: &str, path: &Path, previous: Option<&Backup>) -> Option<Backup> {
        let next_version = self.next_version(tracking);
        let metadata = std::fs::metadata(path);
        let exists = metadata.as_ref().is_ok_and(std::fs::Metadata::is_file);
        if !exists {
            if metadata.is_ok() {
                // A directory or other non-regular path is not tracked.
                return None;
            }
            return Some(Backup {
                backup_file_name: None,
                version: next_version,
                backup_time: crate::transcript::now_iso(),
                real_parent_dir: real_parent_dir(path),
            });
        }
        if let Some(previous) = previous {
            if let Some(name) = previous.backup_file_name.as_deref().filter(|name| valid_backup_name(name)) {
                if same_as_backup(path, &self.history, &self.session_id, name) {
                    return Some(previous.clone());
                }
            }
        }
        make_backup(&self.history, &self.session_id, path, next_version).ok()
    }

    fn next_version(&self, tracking: &str) -> u64 {
        let mut highest = 0;
        for snapshot in &self.snapshots {
            if let Some(entry) = snapshot.tracked.get(tracking) {
                highest = highest.max(entry.version);
                if let Some(version) = entry.backup_file_name.as_deref().and_then(version_from_name) {
                    highest = highest.max(version);
                }
            }
        }
        highest + 1
    }

    fn push(&mut self, snapshot: Snapshot) {
        for path in snapshot.tracked.keys() {
            self.tracked.insert(path.clone());
        }
        self.snapshots.push(snapshot);
        if self.snapshots.len() > SNAPSHOT_LIMIT {
            let drop = self.snapshots.len() - SNAPSHOT_LIMIT;
            let evicted: Vec<Snapshot> = self.snapshots.drain(..drop).collect();
            self.evict_backups(&evicted);
        }
    }

    fn evict_backups(&self, evicted: &[Snapshot]) {
        let kept: BTreeSet<String> = self
            .snapshots
            .iter()
            .flat_map(|snapshot| snapshot.tracked.values())
            .filter_map(|backup| backup.backup_file_name.clone())
            .collect();
        for backup in evicted.iter().flat_map(|snapshot| snapshot.tracked.values()) {
            let Some(name) = backup.backup_file_name.as_deref() else { continue };
            if kept.contains(name) || version_from_name(name) == Some(1) || !valid_backup_name(name) {
                continue;
            }
            let _ = std::fs::remove_file(self.backup_dir().join(name));
        }
    }

    pub fn track_edit(&mut self, path: &Path) -> Option<(String, String, Backup)> {
        let tracking = tracking_path(&self.cwd, path);
        let snapshot_id = self.snapshots.last()?.message_id.clone();
        if self.snapshots.iter().any(|snapshot| snapshot.tracked.contains_key(&tracking)) {
            return None;
        }
        let backup = make_backup(&self.history, &self.session_id, path, 1).unwrap_or(Backup {
            backup_file_name: None,
            version: 1,
            backup_time: crate::transcript::now_iso(),
            real_parent_dir: real_parent_dir(path),
        });
        if let Some(last) = self.snapshots.last_mut() {
            last.tracked.insert(tracking.clone(), backup.clone());
        }
        self.tracked.insert(tracking.clone());
        Some((snapshot_id, tracking, backup))
    }

    fn write_tracked<E>(&mut self, path: &Path, write: impl FnOnce() -> Result<(), E>) -> Result<Option<(String, String, Backup)>, E> {
        let tracked = self.track_edit(path);
        if let Err(error) = write() {
            // A refused first write must not give rewind ownership of the user's next change.
            if let Some((_, tracking, backup)) = tracked {
                self.tracked.remove(&tracking);
                if let Some(last) = self.snapshots.last_mut() {
                    last.tracked.remove(&tracking);
                }
                if let Some(name) = backup.backup_file_name {
                    let _ = std::fs::remove_file(self.backup_dir().join(name));
                }
            }
            return Err(error);
        }
        Ok(tracked)
    }

    pub fn rewind(&mut self, message_id: &str, writable: &[PathBuf]) -> Result<RewindReport> {
        let snapshot = self
            .snapshot_for(message_id)
            .cloned()
            .context("The selected snapshot was not found")?;
        let mut report = RewindReport::default();
        let history = self.history.clone();
        for tracking in self.tracked.clone() {
            let path = resolve_tracking(&self.cwd, &tracking);
            let Some(entry) = snapshot.tracked.get(&tracking).cloned().or_else(|| self.version_one(&tracking)) else {
                continue;
            };
            if let Some(reason) = link_verdict(&path, entry.real_parent_dir.as_deref()) {
                crate::skills::debug_log_line(&format!("FileHistory: [Rewind] Refusing to touch {}: {reason}", path.display()));
                report.skipped_links += 1;
                continue;
            }
            if !writable.is_empty() {
                let Some(real_parent) = entry.real_parent_dir.clone().or_else(|| real_parent_dir(&path)) else {
                    let dangling = path.parent().is_some_and(|parent| std::fs::symlink_metadata(parent).is_ok_and(|meta| meta.file_type().is_symlink()));
                    let why = if dangling { "the parent directory of the tracked path is a dangling symlink" } else { "an ancestor of the tracked path is a dangling symlink" };
                    crate::skills::debug_log_line(&format!("FileHistory: [Rewind] Failed to restore {tracking}: FileHistory: {why}"));
                    report.files_failed.push(path.to_string_lossy().into_owned());
                    continue;
                };
                if let Some(reason) = sandbox_link_verdict(&path, &real_parent, writable) {
                    crate::skills::debug_log_line(&format!("FileHistory: [Rewind] Refusing to touch {}: {reason}", path.display()));
                    report.skipped_links += 1;
                    continue;
                }
            }
            let Some(backup_name) = entry.backup_file_name.as_deref() else {
                match std::fs::remove_file(&path) {
                    Ok(()) => report.files_changed.push(path.to_string_lossy().into_owned()),
                    Err(error) => {
                        let code = crate::platform::errno(&error);
                        let not_regular = matches!(code, Some(libc::ENOTDIR) | Some(libc::ELOOP) | Some(libc::EISDIR));
                        let not_file = code == Some(libc::EPERM)
                            && std::fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_file());
                        if not_regular || not_file {
                            report.skipped_links += 1;
                        }
                    }
                }
                continue;
            };
            if !differs_from_backup(&path, &history, &self.session_id, backup_name) {
                continue;
            }
            match restore_backup(&path, &history, &self.session_id, backup_name, entry.real_parent_dir.as_deref()) {
                Restore::Restored => report.files_changed.push(path.to_string_lossy().into_owned()),
                Restore::Refused(reason) => {
                    crate::skills::debug_log_line(&format!("FileHistory: [Rewind] Refusing to restore {}: {reason}", path.display()));
                    report.skipped_links += 1;
                }
                Restore::Failed(reason) => {
                    crate::skills::debug_log_line(&format!("FileHistory: [Rewind] Failed to restore {tracking}: {reason}"));
                    report.files_failed.push(path.to_string_lossy().into_owned());
                }
            }
        }
        Ok(report)
    }

    pub fn preview(&self, message_id: &str) -> Option<Preview> {
        let snapshot = self.snapshot_for(message_id)?;
        let mut preview = Preview::default();
        for tracking in &self.tracked {
            let path = resolve_tracking(&self.cwd, tracking);
            let entry = snapshot.tracked.get(tracking).cloned().or_else(|| self.version_one(tracking));
            let Some(entry) = entry else { continue };
            let backup_name = entry.backup_file_name.as_deref();
            // 2.1.337 `Ion` (@337086731): a file with counts is listed, and so
            // is one that did not exist at the point and exists now.
            match self.restore_stats(&path, backup_name) {
                Some((insertions, deletions)) => {
                    preview.files_changed.push(path.to_string_lossy().into_owned());
                    preview.insertions += insertions;
                    preview.deletions += deletions;
                }
                None if backup_name.is_none() && path.exists() => preview.files_changed.push(path.to_string_lossy().into_owned()),
                None => {}
            }
        }
        Some(preview)
    }

    /// 2.1.337 `q6r` (@337092397): what restoring `path` would change, as the
    /// lines going from the current file to its backup (`m$e(current, backup)`).
    /// Each side is read up to 8 MiB; a changed file past that is counted as
    /// nothing, and an unchanged one has no stats.
    fn restore_stats(&self, path: &Path, backup_name: Option<&str>) -> Option<(u64, u64)> {
        let current = read_limited(path, PREVIEW_MAX_BYTES, false, true);
        let backup = backup_name.map(|name| read_limited(&backup_path(&self.history, &self.session_id, name), PREVIEW_MAX_BYTES, true, false));
        let unread = |read: &Capped| matches!(read, Capped::Unread(metadata) if metadata.is_file());
        if unread(&current) || backup.as_ref().is_some_and(unread) {
            let differs = backup_name.is_none_or(|name| differs_from_backup(path, &self.history, &self.session_id, name));
            return differs.then_some((0, 0));
        }
        let backup_text = backup.as_ref().and_then(Capped::text).unwrap_or_default();
        line_stats(current.text().unwrap_or_default(), backup_text)
    }

    fn version_one(&self, tracking: &str) -> Option<Backup> {
        self.snapshots.iter().find_map(|snapshot| snapshot.tracked.get(tracking).filter(|entry| entry.version == 1).cloned())
    }

    pub fn skipped_diff_since(&self, message_id: &str) -> bool {
        self.snapshots.iter().rposition(|snapshot| snapshot.message_id == message_id)
            .is_some_and(|index| self.snapshots[index..].iter().any(|snapshot| snapshot.has_skipped_diff))
    }

    pub fn turn_diff_stats(&self, message_id: &str, next: Option<&str>, budget: &mut TurnDiffBudget) -> Option<TurnDiffStats> {
        let from_index = self.snapshots.iter().rposition(|snapshot| snapshot.message_id == message_id)?;
        let from = &self.snapshots[from_index];
        let to_index = next.and_then(|next| self.snapshots.iter().rposition(|snapshot| snapshot.message_id == next));
        let to = to_index.map(|index| &self.snapshots[index]);
        let mut unchecked = false;
        let mut pairs = Vec::new();
        for tracking in &self.tracked {
            let before_entry = from.tracked.get(tracking);
            let after_entry = to.and_then(|to| to.tracked.get(tracking));
            if to.is_some() && before_entry.is_none() && after_entry.is_none() {
                continue;
            }
            let Some(before) = before_entry.cloned().or_else(|| self.version_one(tracking)) else {
                unchecked = true;
                continue;
            };
            let after = match to {
                Some(_) => match after_entry.cloned().or_else(|| self.version_one(tracking)) {
                    Some(entry) => Some(entry.backup_file_name),
                    None => {
                        unchecked = true;
                        continue;
                    }
                },
                None => None,
            };
            if after.as_ref() == Some(&before.backup_file_name) {
                continue;
            }
            pairs.push((tracking, before, after));
        }
        let backup = |name: &Option<String>| match name {
            Some(name) => read_capped(&backup_path(&self.history, &self.session_id, name)),
            None => Capped::Missing,
        };
        let mut files = Vec::new();
        let (mut insertions, mut deletions, mut counted) = (0, 0, true);
        for (tracking, before, after) in pairs {
            let path = resolve_tracking(&self.cwd, tracking);
            let late = std::time::Instant::now() >= budget.count_until;
            // `None`: unchanged; `Some(None)`: changed, not counted.
            let counts: Option<Option<(u64, u64)>> = match after {
                None => {
                    if late || link_verdict(&path, before.real_parent_dir.as_deref()).is_some() {
                        unchecked = true;
                        continue;
                    }
                    match (backup(&before.backup_file_name), read_capped(&path)) {
                        (Capped::Failed, _) | (_, Capped::Failed) => {
                            unchecked = true;
                            continue;
                        }
                        (old, new) if old.text().is_some() && new.text().is_some() => {
                            turn_line_counts(old.text().unwrap_or_default(), new.text().unwrap_or_default()).map(Some)
                        }
                        (old, new) => file_changed(new.metadata(), old.metadata(), &before.backup_time).then_some(None),
                    }
                }
                Some(after) => {
                    let key = format!("{}:{}", before.backup_file_name.as_deref().unwrap_or("null"), after.as_deref().unwrap_or("null"));
                    if let Some(cached) = budget.pair_counts.get(&key) {
                        Some(Some(*cached))
                    } else if late {
                        Some(None)
                    } else {
                        match (backup(&before.backup_file_name), backup(&after)) {
                            (old, new) if old.text().is_some() && new.text().is_some() => {
                                let counts = turn_line_counts(old.text().unwrap_or_default(), new.text().unwrap_or_default());
                                if let Some(counts) = counts {
                                    budget.pair_counts.insert(key, counts);
                                }
                                counts.map(Some)
                            }
                            _ => Some(None),
                        }
                    }
                }
            };
            let Some(counts) = counts else { continue };
            files.push(path.to_string_lossy().into_owned());
            match counts {
                Some((added, removed)) => {
                    insertions += added;
                    deletions += removed;
                }
                None => counted = false,
            }
        }
        let span = &self.snapshots[from_index..to_index.unwrap_or(self.snapshots.len()).max(from_index)];
        unchecked |= span.iter().any(|snapshot| snapshot.has_skipped_diff)
            || (files.is_empty() && span.iter().any(|snapshot| snapshot.has_untracked_changes));
        Some(TurnDiffStats {
            files_changed: files,
            insertions: if counted { insertions } else { 0 },
            deletions: if counted { deletions } else { 0 },
            has_unchecked_files: unchecked,
        })
    }
}

pub const TURN_DIFF_MAX_BYTES: u64 = 1_048_576;
/// The rewind preview reads each side of a file up to 8 MiB (2.1.337
/// `U6r=8388608` @337086994, `q6r`'s `maxBytes`).
const PREVIEW_MAX_BYTES: u64 = 8_388_608;
pub const TURN_DIFF_MAX_EDIT: usize = 500;
pub const TURN_DIFF_COUNTING_MS: u64 = 1000;
const TURN_DIFF_MTIME_SLACK_MS: i64 = 2000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TurnDiffStats {
    pub files_changed: Vec<String>,
    pub insertions: u64,
    pub deletions: u64,
    pub has_unchecked_files: bool,
}

pub struct TurnDiffBudget {
    pair_counts: std::collections::HashMap<String, (u64, u64)>,
    count_until: std::time::Instant,
}

impl TurnDiffBudget {
    pub fn new() -> TurnDiffBudget {
        TurnDiffBudget {
            pair_counts: std::collections::HashMap::new(),
            count_until: std::time::Instant::now() + std::time::Duration::from_millis(TURN_DIFF_COUNTING_MS),
        }
    }
}

enum Capped {
    Text(String, std::fs::Metadata),
    Missing,
    Unread(std::fs::Metadata),
    Failed,
}

impl Capped {
    fn text(&self) -> Option<&str> {
        match self {
            Capped::Text(text, _) => Some(text),
            Capped::Missing => Some(""),
            Capped::Unread(_) | Capped::Failed => None,
        }
    }

    fn metadata(&self) -> Option<&std::fs::Metadata> {
        match self {
            Capped::Text(_, metadata) | Capped::Unread(metadata) => Some(metadata),
            Capped::Missing | Capped::Failed => None,
        }
    }
}

fn read_capped(path: &Path) -> Capped {
    read_limited(path, TURN_DIFF_MAX_BYTES, true, false)
}

/// The reference's capped read (2.1.337 `jge` @337108752): a regular file of
/// at most `max` bytes as text; a larger one, one that grew while read, or a
/// non-file unread. `reads_unsized` reads a file that reports size 0 up to the
/// cap (`readsUnsized`) instead of taking it for one that grew.
fn read_limited(path: &Path, max: u64, no_follow: bool, reads_unsized: bool) -> Capped {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        let follow = if no_follow { crate::platform::O_NOFOLLOW } else { 0 };
        options.custom_flags(follow | crate::platform::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    let _ = no_follow;
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Capped::Missing,
        Err(_) => return Capped::Failed,
    };
    let Ok(metadata) = file.metadata() else { return Capped::Failed };
    if !metadata.is_file() || metadata.len() > max {
        return Capped::Unread(metadata);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    if Read::take(&mut file, max + 1).read_to_end(&mut bytes).is_err() {
        return Capped::Failed;
    }
    let limit = if reads_unsized && metadata.len() == 0 { max } else { metadata.len() };
    if bytes.len() as u64 > limit {
        return Capped::Unread(metadata);
    }
    Capped::Text(String::from_utf8_lossy(&bytes).into_owned(), metadata)
}

fn file_changed(current: Option<&std::fs::Metadata>, backup: Option<&std::fs::Metadata>, backup_time: &str) -> bool {
    let (Some(current), Some(backup)) = (current, backup) else {
        return current.is_some() != backup.is_some();
    };
    if !current.is_file() || !backup.is_file() || current.len() != backup.len() {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if current.mode() != backup.mode() {
            return true;
        }
    }
    let millis = |metadata: &std::fs::Metadata| {
        metadata.modified().ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_millis() as i64)
    };
    let (current_ms, backup_ms) = (millis(current), millis(backup));
    if current_ms < backup_ms {
        return false;
    }
    let taken_at = chrono::DateTime::parse_from_rfc3339(backup_time).map_or(i64::MIN, |stamp| stamp.timestamp_millis());
    current_ms != backup_ms || taken_at.saturating_sub(backup_ms) <= TURN_DIFF_MTIME_SLACK_MS
}

fn turn_line_counts(before: &str, after: &str) -> Option<(u64, u64)> {
    let limits = crate::jsdiff::Limits { max_edit_length: Some(TURN_DIFF_MAX_EDIT), timeout: None };
    diff_counts(before, after, limits, crate::jsdiff::Search::default())
}

fn diff_counts(before: &str, after: &str, limits: crate::jsdiff::Limits, search: crate::jsdiff::Search) -> Option<(u64, u64)> {
    if before == after {
        return None;
    }
    fn lines(text: &str) -> Vec<&str> {
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        lines
    }
    if before.is_empty() || after.is_empty() {
        return Some((lines(after).len() as u64, lines(before).len() as u64));
    }
    if let Some(runs) = crate::jsdiff::diff_lines(before, after, limits, search) {
        let count = |op: crate::jsdiff::Op| runs.iter().filter(|(run, _)| *run == op).map(|(_, count)| *count as u64).sum::<u64>();
        return Some((count(crate::jsdiff::Op::Added), count(crate::jsdiff::Op::Removed)));
    }
    let (old, new) = (lines(before), lines(after));
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    for line in &old {
        *counts.entry(line).or_default() += 1;
    }
    let mut insertions = 0;
    for line in &new {
        match counts.get_mut(line) {
            Some(count) if *count > 0 => *count -= 1,
            _ => insertions += 1,
        }
    }
    Some((insertions, old.len() as u64 - (new.len() as u64 - insertions)))
}

/// Lines added and removed going from `before` to `after` (2.1.337 `m$e` with
/// `j6r`, @337077451); none when they are the same.
pub fn line_stats(before: &str, after: &str) -> Option<(u64, u64)> {
    let limits = crate::jsdiff::Limits { max_edit_length: None, timeout: Some(std::time::Duration::from_millis(500)) };
    let search = crate::jsdiff::Search { max_search_steps: Some(12_500_000), skips_search_of_unshared: false };
    diff_counts(before, after, limits, search)
}

pub fn backup_path(history: &Path, session_id: &str, name: &str) -> PathBuf {
    history.join(session_id).join(name)
}

pub fn backup_file_name(file_path: &str, version: u64) -> String {
    let digest = crate::transcript::sha256_prefix(file_path, 16);
    format!("{digest}@v{version}")
}

pub fn valid_backup_name(name: &str) -> bool {
    let Some((hash, version)) = name.split_once("@v") else { return false };
    let hash_ok = (hash.len() == 16 || hash.len() == 64)
        && hash.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    hash_ok && !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit())
}

pub fn version_from_name(name: &str) -> Option<u64> {
    let version: u64 = name.rsplit_once("@v")?.1.parse().ok()?;
    (version >= 1 && version < u64::MAX).then_some(version)
}

pub fn tracking_path(cwd: &Path, path: &Path) -> String {
    let absolute = if path.is_absolute() { path.to_path_buf() } else { cwd.join(path) };
    if let Ok(relative) = absolute.strip_prefix(cwd) {
        return relative.to_string_lossy().into_owned();
    }
    absolute.to_string_lossy().into_owned()
}

pub fn resolve_tracking(cwd: &Path, tracking: &str) -> PathBuf {
    let path = Path::new(tracking);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

pub fn real_parent_dir(path: &Path) -> Option<String> {
    let parent = path.parent()?;
    if let Ok(real) = crate::platform::canonicalize(parent) {
        return Some(real.to_string_lossy().into_owned());
    }
    let mut current = parent;
    loop {
        let next = current.parent()?;
        if next == current {
            return None;
        }
        current = next;
        if std::fs::symlink_metadata(current).is_err() {
            continue;
        }
        let real = crate::platform::canonicalize(current).ok()?;
        let rest = parent.strip_prefix(current).unwrap_or(Path::new(""));
        return Some(real.join(rest).to_string_lossy().into_owned());
    }
}

pub fn make_backup(history: &Path, session_id: &str, path: &Path, version: u64) -> Result<Backup> {
    let name = backup_file_name(&path.to_string_lossy(), version);
    let destination = backup_path(history, session_id, &name);
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Backup {
                backup_file_name: None,
                version,
                backup_time: crate::transcript::now_iso(),
                real_parent_dir: real_parent_dir(path),
            });
        }
        Err(error) => return Err(error).with_context(|| format!("FileHistory: failed to back up {}", path.display())),
    };
    if !metadata.is_file() {
        anyhow::bail!("FileHistory: tracked path is not a regular file");
    }
    let _ = std::fs::remove_file(&destination);
    let copy = std::fs::copy(path, &destination).or_else(|error| {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error);
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(path, &destination)
    });
    copy.with_context(|| format!("FileHistory: failed to back up {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(metadata.permissions().mode()));
    }
    Ok(Backup {
        backup_file_name: Some(name),
        version,
        backup_time: crate::transcript::now_iso(),
        real_parent_dir: real_parent_dir(path),
    })
}

pub fn differs_from_backup(path: &Path, history: &Path, session_id: &str, backup_name: &str) -> bool {
    let destination = std::fs::metadata(path);
    let backup = std::fs::metadata(backup_path(history, session_id, backup_name));
    let (Ok(destination), Ok(backup)) = (destination, backup) else {
        // A missing backup with a file in place counts as changed, so the
        // restore reports the missing backup; both missing is no change.
        let destination_exists = std::fs::symlink_metadata(path).is_ok();
        let backup_exists = std::fs::symlink_metadata(backup_path(history, session_id, backup_name)).is_ok();
        return destination_exists || backup_exists;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if destination.permissions().mode() != backup.permissions().mode() || destination.len() != backup.len() {
            return true;
        }
    }
    if !destination.is_file() || !backup.is_file() {
        return true;
    }
    // An older destination than its backup cannot have become the backup.
    if let (Ok(destination_time), Ok(backup_time)) = (destination.modified(), backup.modified()) {
        if destination_time < backup_time {
            return false;
        }
    }
    match (std::fs::read(path), std::fs::read(backup_path(history, session_id, backup_name))) {
        (Ok(current), Ok(stored)) => current != stored,
        _ => true,
    }
}

fn same_as_backup(path: &Path, history: &Path, session_id: &str, backup_name: &str) -> bool {
    !differs_from_backup(path, history, session_id, backup_name)
}

pub fn link_verdict(path: &Path, expected_real_parent: Option<&str>) -> Option<String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Some("destination is a symlink".into());
            }
            if !metadata.is_file() {
                return Some("destination is not a regular file".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() > 1 {
                    return Some(format!("destination is hard-linked (nlink={})", metadata.nlink()));
                }
            }
        }
        Err(error) => match crate::platform::errno(&error) {
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                return Some(format!("destination path does not resolve ({})", errno_name(&error)));
            }
            _ => {}
        },
    }
    if let Some(expected) = expected_real_parent {
        let parent = path.parent()?;
        let resolved = match crate::platform::canonicalize(parent) {
            Ok(resolved) => Some(resolved),
            Err(error) => match crate::platform::errno(&error) {
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    return Some(format!("parent path does not resolve ({})", errno_name(&error)));
                }
                _ => {
                    if std::fs::symlink_metadata(parent).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
                        return Some("parent directory is a dangling symlink".into());
                    }
                    walk_up_real_parent(parent)
                }
            },
        };
        if let Some(resolved) = resolved {
            let resolved = resolved.to_string_lossy().into_owned();
            if resolved != expected {
                return Some(format!("parent directory moved ({resolved} != {expected})"));
            }
        }
        if std::fs::metadata(parent).is_ok_and(|metadata| !metadata.is_dir()) {
            return Some("parent path is not a directory".into());
        }
    }
    None
}

fn walk_up_real_parent(parent: &Path) -> Option<PathBuf> {
    let mut current = parent;
    loop {
        let next = current.parent()?;
        if next == current {
            return None;
        }
        current = next;
        if std::fs::symlink_metadata(current).is_err() {
            continue;
        }
        let real = crate::platform::canonicalize(current).ok()?;
        let rest = parent.strip_prefix(current).ok()?;
        return Some(real.join(rest));
    }
}

fn volfs_alias(path: &str) -> bool {
    let alias = |part: &str| matches!(part.to_ascii_lowercase().as_str(), ".vol" | ".file" | ".nofollow" | ".resolve");
    if !path.starts_with('/') || !path.split('/').any(alias) {
        return false;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                parts.pop();
                continue;
            }
            _ => parts.push(part),
        }
        if parts.len() == 1 && alias(part) {
            return true;
        }
    }
    false
}

fn joined(base: &Path, tail: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in base.join(tail).components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn folded_within(path: &str, folder: &str) -> bool {
    let fold = |text: &str| text.to_lowercase().replace('\u{131}', "i").replace('\u{17f}', "s");
    let (path, folder) = (fold(path), fold(folder));
    let folder = folder.trim_end_matches('/');
    path.strip_prefix(folder).is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || folder.is_empty())
}

pub fn sandbox_link_verdict(path: &Path, real_parent: &str, writable: &[PathBuf]) -> Option<String> {
    behind_writable_link(path, real_parent, writable, 0)
}

fn nfc_on_macos(text: &str, mac: bool) -> String {
    if mac { crate::unicode_norm::nfc(text) } else { text.to_string() }
}

fn behind_writable_link(path: &Path, real_parent: &str, writable: &[PathBuf], depth: u32) -> Option<String> {
    let mac = cfg!(target_os = "macos");
    let spelled = |path: &Path| crate::permissions::trusted_spelling(&nfc_on_macos(&path.to_string_lossy(), mac));
    let under = |path: &Path| {
        let path = spelled(path);
        writable.iter().any(|folder| folded_within(&path, &spelled(folder)))
    };
    if depth > 8 || volfs_alias(&path.to_string_lossy()) {
        return Some("where it leads cannot be checked".into());
    }
    let parent = path.parent().unwrap_or(path);
    let mut folders: Vec<&Path> = parent.ancestors().collect();
    folders.reverse();
    for folder in folders {
        let anchored = real_parent_dir(&if mac { folder.to_path_buf() } else { folder.join("_") }).map(PathBuf::from);
        let resolved = match (anchored, folder.file_name()) {
            (Some(dir), Some(name)) if mac => dir.join(name),
            (Some(dir), _) => dir,
            (None, _) => folder.to_path_buf(),
        };
        let target = std::fs::read_link(folder).ok().map(|target| {
            let base = real_parent_dir(folder).map_or_else(|| PathBuf::from("/"), PathBuf::from);
            joined(&base, &target)
        });
        if let Some(target) = target.filter(|_| !(mac && under(folder))) {
            let next = joined(&target, path.strip_prefix(folder).unwrap_or(Path::new("")));
            if let Some(refusal) = behind_writable_link(&next, real_parent, writable, depth + 1) {
                return Some(refusal);
            }
        }
        if under(folder) || under(&resolved) {
            let landed = joined(&resolved, parent.strip_prefix(folder).unwrap_or(Path::new("")));
            return (spelled(&landed) != spelled(Path::new(real_parent))).then(|| format!("it is behind a link at or under {}", folder.display()));
        }
    }
    None
}

fn errno_name(error: &std::io::Error) -> &'static str {
    match crate::platform::errno(&error) {
        Some(libc::ELOOP) => "ELOOP",
        Some(libc::ENOTDIR) => "ENOTDIR",
        Some(libc::EISDIR) => "EISDIR",
        Some(libc::ENXIO) => "ENXIO",
        Some(libc::EMLINK) => "EMLINK",
        Some(libc::EPERM) => "EPERM",
        Some(libc::ENOENT) => "ENOENT",
        _ => "EIO",
    }
}

#[derive(Debug)]
pub enum Restore {
    Restored,
    Refused(String),
    Failed(String),
}

pub fn restore_backup(path: &Path, history: &Path, session_id: &str, backup_name: &str, real_parent: Option<&str>) -> Restore {
    let source_path = backup_path(history, session_id, backup_name);
    let source_metadata = match std::fs::metadata(&source_path) {
        Ok(metadata) => metadata,
        Err(error) => return Restore::Failed(format!("backup file not found: {error}")),
    };
    if !source_metadata.is_file() {
        return Restore::Refused("backup source is not a regular file".into());
    }
    #[cfg(unix)]
    let mut source = {
        use crate::platform::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK);
        match options.open(&source_path) {
            Ok(file) => file,
            Err(error) => match crate::platform::errno(&error) {
                Some(libc::ELOOP) | Some(libc::EMLINK) => {
                    return Restore::Refused("backup source became a symlink (O_NOFOLLOW)".into());
                }
                _ => return Restore::Failed(format!("cannot read backup: {error}")),
            },
        }
    };
    #[cfg(not(unix))]
    let mut source = match std::fs::File::open(&source_path) {
        Ok(file) => file,
        Err(error) => return Restore::Failed(format!("cannot read backup: {error}")),
    };
    if !source.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Restore::Refused("backup source is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let open = || {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK);
            options.open(path)
        };
        let mut destination = match open() {
            Ok(file) => file,
            Err(error) => match crate::platform::errno(&error) {
                Some(libc::ELOOP) | Some(libc::EMLINK) => {
                    return Restore::Refused("destination became a symlink (O_NOFOLLOW)".into());
                }
                Some(libc::ENXIO) => return Restore::Refused("destination became a FIFO (ENXIO)".into()),
                Some(libc::EISDIR) | Some(libc::ENOTDIR) => {
                    return Restore::Refused(format!("destination path was changed during restore ({})", errno_name(&error)));
                }
                _ => {
                    if let Some(expected) = real_parent {
                        if real_parent_dir(path).as_deref() != Some(expected) {
                            return Restore::Refused("parent chain changed before directory creation".into());
                        }
                    }
                    if let Some(parent) = path.parent() {
                        match std::fs::create_dir_all(parent) {
                            Ok(()) => {}
                            Err(error) if matches!(crate::platform::errno(&error), Some(libc::ENOTDIR)) || crate::platform::errno(&error) == Some(libc::EEXIST) => {
                                return Restore::Refused(format!("destination path was changed during restore ({})", errno_name(&error)));
                            }
                            Err(error) => return Restore::Failed(format!("cannot create the parent directory: {error}")),
                        }
                    }
                    match open() {
                        Ok(file) => file,
                        Err(error) => match crate::platform::errno(&error) {
                            Some(libc::ELOOP) | Some(libc::EMLINK) => {
                                return Restore::Refused("destination became a symlink (O_NOFOLLOW)".into());
                            }
                            Some(libc::ENXIO) => return Restore::Refused("destination became a FIFO (ENXIO)".into()),
                            _ => return Restore::Failed(format!("cannot open the destination: {error}")),
                        },
                    }
                }
            },
        };
        let result = (|| -> Restore {
            let metadata = match destination.metadata() {
                Ok(metadata) => metadata,
                Err(error) => return Restore::Failed(format!("cannot stat the destination: {error}")),
            };
            if !metadata.is_file() {
                return Restore::Refused("destination is not a regular file".into());
            }
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() > 1 {
                return Restore::Refused(format!("destination is hard-linked (nlink={})", metadata.nlink()));
            }
            if let Some(expected) = real_parent {
                if crate::platform::canonicalize(path.parent().unwrap_or(Path::new("."))).map(|dir| dir.to_string_lossy().into_owned()).ok().as_deref() != Some(expected) {
                    return Restore::Refused("parent directory changed during restore".into());
                }
            }
            let on_disk = std::fs::symlink_metadata(path);
            let same = on_disk.is_ok_and(|on_disk| {
                on_disk.is_file()
                    && on_disk.dev() == metadata.dev()
                    && (metadata.ino() == 0 || on_disk.ino() == metadata.ino())
            });
            if !same {
                return Restore::Refused("destination changed identity during restore (fd/path mismatch)".into());
            }
            if let Err(error) = destination.set_len(0) {
                return Restore::Failed(format!("cannot truncate the destination: {error}"));
            }
            let mut buffer = vec![0u8; 65536];
            loop {
                let read = match source.read(&mut buffer) {
                    Ok(read) => read,
                    Err(error) => return Restore::Failed(format!("cannot read the backup: {error}")),
                };
                if read == 0 {
                    break;
                }
                let mut written = 0;
                while written < read {
                    match destination.write(&buffer[written..read]) {
                        Ok(0) => return Restore::Failed("write returned 0 bytes with data remaining".into()),
                        Ok(count) => written += count,
                        Err(error) => return Restore::Failed(format!("cannot write the destination: {error}")),
                    }
                }
            }
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(source_metadata.permissions().mode()));
            Restore::Restored
        })();
        result
    }
    #[cfg(not(unix))]
    {
        let bytes = match std::fs::read(&source_path) {
            Ok(bytes) => bytes,
            Err(error) => return Restore::Failed(format!("cannot read the backup: {error}")),
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match std::fs::write(path, bytes) {
            Ok(()) => Restore::Restored,
            Err(error) => Restore::Failed(format!("cannot write the destination: {error}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewindPoint {
    pub uuid: String,
    pub text: String,
    pub timestamp: String,
}

pub fn rewind_points(rows: &[Value]) -> Vec<RewindPoint> {
    let mut points = Vec::new();
    for row in rows {
        if row.get("type").and_then(Value::as_str) != Some("user") {
            continue;
        }
        if row.get("isMeta").and_then(Value::as_bool).unwrap_or(false)
            || row.get("isCompactSummary").and_then(Value::as_bool).unwrap_or(false)
            || row.get("isSidechain").and_then(Value::as_bool).unwrap_or(false)
        {
            continue;
        }
        let Some(uuid) = row.get("uuid").and_then(Value::as_str) else { continue };
        let text = match row.pointer("/message/content") {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Array(blocks)) => blocks
                .iter()
                .filter_map(|block| match block.get("type").and_then(Value::as_str) {
                    Some("text") => block.get("text").and_then(Value::as_str),
                    Some("tool_result") => return None,
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n"),
            _ => String::new(),
        };
        if text.is_empty() && row.pointer("/message/content").is_some_and(|content| content.is_array()) {
            continue;
        }
        // Shell output is a separate user row, but belongs to the preceding command.
        if text.starts_with("<bash-stdout>") || text.starts_with("<bash-stderr>") {
            continue;
        }
        points.push(RewindPoint {
            uuid: uuid.to_string(),
            text,
            timestamp: row.get("timestamp").and_then(Value::as_str).unwrap_or_default().to_string(),
        });
    }
    points
}

#[derive(Clone, Debug)]
pub struct ConversationPlan {
    pub kept: usize,
    pub cut_index: usize,
    pub stand_in: Value,
    pub draft: Option<String>,
}

pub fn conversation_plan(rows: &[Value], target_uuid: &str, allow_assistant: bool) -> Option<ConversationPlan> {
    let cut_index = rows.iter().rposition(|row| {
        row.get("uuid").and_then(Value::as_str) == Some(target_uuid)
            && (row_type(row) == Some("user") || (allow_assistant && row_type(row) == Some("assistant")))
    })?;
    let target = &rows[cut_index];
    let draft = if row_type(target) == Some("assistant") {
        if !assistant_rewind_target(rows, cut_index) { return None; }
        None
    } else {
        Some(match target.pointer("/message/content") {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Array(blocks)) => blocks
                .iter()
                .filter_map(|block| block.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
            _ => String::new(),
        })
    };
    Some(ConversationPlan {
        kept: cut_index,
        cut_index,
        stand_in: stand_in_record(target_uuid),
        draft,
    })
}

fn row_type(row: &Value) -> Option<&str> {
    row.get("type").and_then(Value::as_str)
}

fn assistant_rewind_target(rows: &[Value], cut: usize) -> bool {
    let (kept, target) = rows.split_at(cut);
    // Assistant blocks from a single response have distinct row UUIDs but
    // the same message ID. Only the first block can be a rewind target.
    if let Some(id) = target[0].pointer("/message/id").and_then(Value::as_str) {
        if kept.iter().any(|row| row_type(row) == Some("assistant") && row.pointer("/message/id").and_then(Value::as_str) == Some(id)) {
            return false;
        }
    }
    let Some(previous) = kept.iter().rposition(|row| {
        matches!(row_type(row), Some("user" | "assistant"))
            || row.pointer("/attachment/type").and_then(Value::as_str) == Some("queued_command")
    }) else { return false };
    if row_type(&kept[previous]) != Some("user") || rows[previous + 1..].iter().any(|row| {
        row_type(row) == Some("system") && row.get("subtype").and_then(Value::as_str) == Some("compact_boundary")
    }) {
        return false;
    }
    kept[previous].pointer("/message/content").and_then(Value::as_array).is_some_and(|blocks| {
        blocks.iter().any(|block| {
            block.get("type").and_then(Value::as_str) == Some("tool_result")
                && block.get("tool_use_id").and_then(Value::as_str).is_some_and(|id| {
                    !kept[..previous].iter().filter(|row| row_type(row) == Some("assistant"))
                        .filter_map(|row| row.pointer("/message/content").and_then(Value::as_array)).flatten()
                        .any(|call| call.get("type").and_then(Value::as_str) == Some("tool_use")
                            && call.get("id").and_then(Value::as_str) == Some(id)
                            && matches!(call.get("name").and_then(Value::as_str), Some("REPL" | "Eval")))
                })
        })
    })
}

pub fn stand_in_record(source_uuid: &str) -> Value {
    json!({
        "type": "system",
        "subtype": "rewind_stand_in",
        "source_uuid": source_uuid,
        "content": "",
        "level": "info",
        "timestamp": crate::transcript::now_iso(),
        "uuid": uuid::Uuid::new_v4().to_string(),
    })
}

pub fn stand_in_anchor(rows: &[Value]) -> Option<String> {
    rows.iter().rev().find_map(|row| {
        (row.get("type").and_then(Value::as_str) == Some("system")
            && row.get("subtype").and_then(Value::as_str) == Some("rewind_stand_in"))
        .then(|| row.get("source_uuid").and_then(Value::as_str).map(str::to_string))
        .flatten()
    })
}

pub fn enabled(cwd: &Path) -> bool {
    if crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING") {
        return false;
    }
    if crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") {
        return false;
    }
    if !crate::transcript::interactive() {
        return crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_SDK_FILE_CHECKPOINTING");
    }
    setting(cwd, "fileCheckpointingEnabled").and_then(|value| value.as_bool()).unwrap_or(true)
}

fn setting(cwd: &Path, key: &str) -> Option<Value> {
    let mut found = None;
    for path in [
        crate::config::config_dir().join("settings.json"),
        cwd.join(".claude").join("settings.json"),
        crate::config::local_settings_file(cwd),
    ] {
        if let Some(value) = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|value| value.get(key).cloned())
        {
            found = Some(value);
        }
    }
    found
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RewindFilesResult {
    pub can_rewind: bool,
    pub error: Option<String>,
    pub files_changed: Option<Vec<String>>,
    pub insertions: Option<u64>,
    pub deletions: Option<u64>,
    pub skipped_links: Option<u64>,
}

fn session_parts(rt: &crate::tools::Runtime) -> Option<(PathBuf, PathBuf, String)> {
    let guard = rt.session.lock().ok()?;
    let session = guard.as_ref()?;
    Some((session.path.clone(), session.cwd.clone(), session.id.clone()))
}

pub fn rewind_files(rt: &crate::tools::Runtime, message_id: &str, dry_run: bool) -> RewindFilesResult {
    let _touch = TouchOnDrop(!dry_run);
    let Some((path, cwd, session_id)) = session_parts(rt) else {
        return RewindFilesResult { can_rewind: false, error: Some("File rewinding is not enabled.".into()), ..Default::default() };
    };
    let roots = rt.policy.lock().map(|policy| policy.roots()).unwrap_or_default();
    rewind_files_at(&path, &cwd, &roots, &session_id, message_id, dry_run)
}

pub fn rewind_files_at(path: &Path, cwd: &Path, roots: &[PathBuf], session_id: &str, message_id: &str, dry_run: bool) -> RewindFilesResult {
    if !enabled(cwd) {
        return RewindFilesResult { can_rewind: false, error: Some("File rewinding is not enabled.".into()), ..Default::default() };
    }
    let known = with_store(path, cwd, session_id, |store| store.can_restore(message_id));
    if !known {
        return RewindFilesResult {
            can_rewind: false,
            error: Some("No file checkpoint found for this message.".into()),
            ..Default::default()
        };
    }
    if dry_run {
        let preview = with_store(path, cwd, session_id, |store| store.preview(message_id));
        let Some(preview) = preview else {
            return RewindFilesResult {
                can_rewind: false,
                error: Some("No file checkpoint found for this message.".into()),
                ..Default::default()
            };
        };
        return RewindFilesResult {
            can_rewind: true,
            files_changed: Some(preview.files_changed),
            insertions: Some(preview.insertions),
            deletions: Some(preview.deletions),
            ..Default::default()
        };
    }
    let writable = if crate::config::growthbook_safe_gate("tengu_polished_hammock", true) {
        crate::sandbox::rewind_write_folders(&crate::sandbox::Policy::session(), cwd, roots)
    } else {
        Vec::new()
    };
    match with_store(path, cwd, session_id, |store| store.rewind(message_id, &writable)) {
        Ok(report) => RewindFilesResult { can_rewind: true, skipped_links: Some(report.skipped_links), ..Default::default() },
        Err(error) => RewindFilesResult { can_rewind: false, error: Some(format!("Failed to rewind: {error}")), ..Default::default() },
    }
}

pub fn preview(rt: &crate::tools::Runtime, message_id: &str) -> Option<Preview> {
    let (path, cwd, session_id) = session_parts(rt)?;
    if !enabled(&cwd) {
        return None;
    }
    with_store(&path, &cwd, &session_id, |store| store.preview(message_id))
}

pub fn turn_diff_stats(rt: &crate::tools::Runtime, message_id: &str, next: Option<&str>, budget: &mut TurnDiffBudget) -> Option<TurnDiffStats> {
    let (path, cwd, session_id) = session_parts(rt)?;
    if !enabled(&cwd) {
        return None;
    }
    with_store(&path, &cwd, &session_id, |store| store.turn_diff_stats(message_id, next, budget))
}

pub fn skipped_diff_since(rt: &crate::tools::Runtime, message_id: &str) -> bool {
    let Some((path, cwd, session_id)) = session_parts(rt) else { return false };
    with_store(&path, &cwd, &session_id, |store| store.skipped_diff_since(message_id))
}

pub fn write_tracked<E>(rt: &crate::tools::Runtime, path: &Path, write: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
    if crate::memory_extract::fork_owns(path) {
        return write();
    }
    touch();
    if rt.depth > 0 && !crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_SDK_FILE_CHECKPOINTING") {
        return write();
    }
    let Ok(mut guard) = rt.session.lock() else { return write() };
    let Some(session) = guard.as_mut() else { return write() };
    if !enabled(&session.cwd) {
        drop(guard);
        return write();
    }
    let tracked = with_store(&session.path, &session.cwd, &session.id, |store| store.write_tracked(path, write))?;
    if let Some((snapshot_id, tracking, backup)) = tracked {
        let message_id = session.record.last_uuid.clone().unwrap_or_else(|| snapshot_id.clone());
        session.write_record(delta_record(&message_id, &snapshot_id, &tracking, &backup));
    }
    Ok(())
}

static TRACK_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn touch() {
    TRACK_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

pub fn track_sequence() -> u64 {
    TRACK_SEQUENCE.load(std::sync::atomic::Ordering::Relaxed)
}

pub struct TouchOnDrop(pub bool);

impl Drop for TouchOnDrop {
    fn drop(&mut self) {
        if self.0 {
            touch();
        }
    }
}

static STORES: parking_lot::Mutex<Vec<(PathBuf, Store)>> = parking_lot::Mutex::new(Vec::new());

pub fn with_store<R>(path: &Path, cwd: &Path, session_id: &str, f: impl FnOnce(&mut Store) -> R) -> R {
    let mut stores = STORES.lock();
    let index = match stores.iter().position(|(stored, _)| stored == path) {
        Some(index) => index,
        None => {
            let rows = crate::session::shared_rows(path);
            stores.push((path.to_path_buf(), Store::from_rows(&*rows, cwd, session_id)));
            stores.len() - 1
        }
    };
    f(&mut stores[index].1)
}

pub fn forget_store(path: &Path) {
    STORES.lock().retain(|(stored, _)| stored != path);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        crate::util::test_kit::scratch(&format!("checkpoints-{name}"))
    }

    fn store(cwd: &Path) -> Store {
        Store::with_history(cwd, "session-test", cwd.join("history"))
    }

    #[test]
    fn backup_names_are_the_hash_and_version() {
        assert_eq!(
            backup_file_name("/work/project/src/main.rs", 1),
            format!("{}@v1", crate::transcript::sha256_prefix("/work/project/src/main.rs", 16))
        );
        assert!(valid_backup_name(&backup_file_name("a", 12)));
        assert!(!valid_backup_name("not-a-backup"));
        assert_eq!(version_from_name("0123456789abcdef@v3"), Some(3));
        assert_eq!(version_from_name("0123456789abcdef@v0"), None);
    }

    #[test]
    fn tracking_paths_are_relative_under_the_working_directory() {
        let cwd = Path::new("/work/project");
        assert_eq!(tracking_path(cwd, &cwd.join("src/main.rs")), "src/main.rs");
        assert_eq!(tracking_path(cwd, Path::new("/elsewhere/x.rs")), "/elsewhere/x.rs");
        assert_eq!(resolve_tracking(cwd, "src/main.rs"), cwd.join("src/main.rs"));
        assert_eq!(resolve_tracking(cwd, "/elsewhere/x.rs"), PathBuf::from("/elsewhere/x.rs"));
    }

    #[test]
    fn refused_first_edit_does_not_rewind_the_users_later_changes() {
        let cwd = scratch("refused");
        let file = cwd.join("file");
        std::fs::write(&file, "before").unwrap();
        let mut store = store(&cwd);
        store.snapshot("m1");
        assert!(store.write_tracked(&file, || Err(())).is_err());
        std::fs::write(&file, "user").unwrap();
        store.rewind("m1", &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "user");
        store.write_tracked(&file, || std::fs::write(&file, "assistant")).unwrap();
        assert!(store.write_tracked(&file, || Err(())).is_err());
        store.rewind("m1", &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "user");
        std::fs::remove_dir_all(cwd).unwrap();
    }

    #[test]
    fn snapshot_then_edit_then_rewind_round_trips() {
        let cwd = scratch("round-trip");
        let file = cwd.join("a.txt");
        std::fs::write(&file, "one\ntwo\n").unwrap();

        let mut store = store(&cwd);
        store.snapshot("m1");
        store.track_edit(&file).expect("first edit backs the file up");
        std::fs::write(&file, "one\nTWO\n").unwrap();

        let preview = store.preview("m1").expect("preview");
        assert_eq!(preview.files_changed, vec![file.to_string_lossy().into_owned()]);
        assert_eq!((preview.insertions, preview.deletions), (1, 1));

        store.snapshot("m2");
        std::fs::write(&file, "three\n").unwrap();

        let report = store.rewind("m2", &[]).unwrap();
        assert_eq!(report.files_changed, vec![file.to_string_lossy().into_owned()]);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one\nTWO\n");

        let report = store.rewind("m1", &[]).unwrap();
        assert!(report.files_failed.is_empty());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one\ntwo\n");
    }

    #[test]
    fn turn_stats_count_each_turn_against_the_next_point() {
        let cwd = scratch("turn-stats");
        let file = cwd.join("a.txt");
        std::fs::write(&file, "one\ntwo\n").unwrap();
        let mut store = store(&cwd);
        store.snapshot("m1");
        store.track_edit(&file).expect("first edit backs the file up");
        std::fs::write(&file, "one\nTWO\nthree\n").unwrap();
        store.snapshot("m2");
        std::fs::write(&file, "one\nTWO\nthree\nfour\n").unwrap();
        let mut budget = TurnDiffBudget::new();
        let name = file.to_string_lossy().into_owned();

        let first = store.turn_diff_stats("m1", Some("m2"), &mut budget).expect("stats");
        assert_eq!(first, TurnDiffStats { files_changed: vec![name.clone()], insertions: 2, deletions: 1, has_unchecked_files: false });
        let last = store.turn_diff_stats("m2", None, &mut budget).expect("stats");
        assert_eq!(last, TurnDiffStats { files_changed: vec![name], insertions: 1, deletions: 0, has_unchecked_files: false });
        // What the restore does: the current four lines go back to the
        // backup's two, as 2.1.346 shows it (`+1 -3`, rewind_preview_counts).
        let preview = store.preview("m1").expect("preview");
        assert_eq!((preview.insertions, preview.deletions), (1, 3));
        assert!(store.turn_diff_stats("missing", None, &mut budget).is_none());
    }

    #[test]
    fn spent_counting_time_and_skipped_diffs_leave_files_unchecked() {
        let cwd = scratch("turn-stats-budget");
        let file = cwd.join("a.txt");
        std::fs::write(&file, "one\n").unwrap();
        let mut store = store(&cwd);
        store.snapshot("m1");
        store.track_edit(&file).expect("backup");
        std::fs::write(&file, "two\n").unwrap();
        store.snapshot("m2");
        let mut spent = TurnDiffBudget::new();
        spent.count_until = std::time::Instant::now();
        let stats = store.turn_diff_stats("m1", Some("m2"), &mut spent).expect("stats");
        assert_eq!((stats.files_changed.len(), stats.insertions, stats.deletions), (1, 0, 0));
        assert!(!stats.has_unchecked_files);
        assert!(store.turn_diff_stats("m2", None, &mut spent).expect("stats").has_unchecked_files);

        store.snapshots[1].has_skipped_diff = true;
        assert!(store.skipped_diff_since("m1"));
        assert!(store.turn_diff_stats("m2", None, &mut TurnDiffBudget::new()).expect("stats").has_unchecked_files);
    }

    #[test]
    fn turn_line_counts_follow_the_reference_rules() {
        assert_eq!(turn_line_counts("a\n", "a\n"), None);
        assert_eq!(turn_line_counts("", "a\nb\n"), Some((2, 0)));
        assert_eq!(turn_line_counts("a\nb", ""), Some((0, 2)));
        assert_eq!(turn_line_counts("a\nb\nc\n", "a\nB\nc\nd\n"), Some((2, 1)));
        let before: String = (0..600).map(|n| format!("{n}\n")).collect();
        let after: String = (0..600).map(|n| format!("x{n}\n")).collect();
        assert_eq!(turn_line_counts(&before, &after), Some((600, 600)));
    }

    #[test]
    fn a_file_created_after_the_snapshot_is_deleted_on_rewind() {
        let cwd = scratch("created");
        let file = cwd.join("new.txt");
        let mut store = store(&cwd);
        store.snapshot("m1");
        store.track_edit(&file).expect("an absent path is tracked as a deletion marker");
        std::fs::write(&file, "created\n").unwrap();
        store.snapshot("m2");
        assert!(file.exists());
        store.rewind("m1", &[]).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn an_unchanged_file_keeps_its_first_backup() {
        let cwd = scratch("unchanged");
        let file = cwd.join("same.txt");
        std::fs::write(&file, "same\n").unwrap();
        let mut store = store(&cwd);
        store.snapshot("m1");
        store.track_edit(&file);
        let first = store.snapshots[0].tracked.get("same.txt").cloned().unwrap();
        store.snapshot("m2");
        let second = store.snapshots[1].tracked.get("same.txt").cloned().unwrap();
        assert_eq!(first.backup_file_name, second.backup_file_name);
    }

    #[test]
    fn a_symlink_is_skipped_and_reported() {
        #[cfg(unix)]
        {
            let cwd = scratch("symlink");
            let target = cwd.join("target.txt");
            let link = cwd.join("link.txt");
            std::fs::write(&target, "real\n").unwrap();
            crate::platform::symlink(&target, &link).unwrap();
            let mut store = store(&cwd);
            store.snapshot("m1");
            store.track_edit(&link);
            std::fs::write(&target, "changed\n").unwrap();
            let report = store.rewind("m1", &[]).unwrap();
            assert_eq!(report.skipped_links, 1, "the link is left alone");
            assert!(report.files_changed.is_empty());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "changed\n");
            assert!(link_verdict(&link, None).is_some(), "a symlink at the path refuses");
        }
    }

    #[test]
    fn a_file_behind_a_link_in_a_sandbox_writable_folder_is_skipped() {
        #[cfg(unix)]
        {
            let cwd = crate::platform::canonicalize(&scratch("sandbox-link")).unwrap();
            let writable = vec![cwd.join("w")];
            std::fs::create_dir_all(cwd.join("w/real")).unwrap();
            std::fs::create_dir_all(cwd.join("elsewhere")).unwrap();
            crate::platform::symlink(&cwd.join("elsewhere"), &cwd.join("w/link")).unwrap();
            crate::platform::symlink(&cwd.join("w/real"), &cwd.join("outside")).unwrap();
            let plain = cwd.join("w/real/a.txt");
            let linked = cwd.join("w/link/b.txt");
            let from_outside = cwd.join("outside/c.txt");
            for file in [&plain, &linked, &from_outside] {
                std::fs::write(file, "before\n").unwrap();
            }
            let recorded = |file: &Path| real_parent_dir(file).unwrap();
            assert_eq!(sandbox_link_verdict(&plain, &recorded(&plain), &writable), None);
            assert_eq!(sandbox_link_verdict(&from_outside, &recorded(&from_outside), &writable), None);
            assert_eq!(
                sandbox_link_verdict(&linked, &recorded(&linked), &writable),
                Some(format!("it is behind a link at or under {}", cwd.join("w").display()))
            );
            assert_eq!(sandbox_link_verdict(Path::new("/.vol/1/2/x"), "/", &writable).as_deref(), Some("where it leads cannot be checked"));

            let mut store = store(&cwd);
            store.snapshot("m1");
            store.track_edit(&plain);
            store.track_edit(&linked);
            std::fs::write(&plain, "after\n").unwrap();
            std::fs::write(&linked, "after\n").unwrap();
            let report = store.rewind("m1", &writable).unwrap();
            assert_eq!(report.skipped_links, 1);
            assert_eq!(std::fs::read_to_string(&plain).unwrap(), "before\n");
            assert_eq!(std::fs::read_to_string(&linked).unwrap(), "after\n");
            assert_eq!(store.rewind("m1", &[]).unwrap().skipped_links, 0);
            assert_eq!(std::fs::read_to_string(&linked).unwrap(), "before\n");
        }
    }

    #[test]
    fn a_decomposed_spelling_of_a_writable_folder_counts_on_macos() {
        let composed = "caf\u{e9}";
        let decomposed = "cafe\u{301}";
        assert_eq!(nfc_on_macos(decomposed, true), composed);
        assert_eq!(nfc_on_macos(decomposed, false), decomposed);
        #[cfg(target_os = "macos")]
        {
            let base = crate::platform::canonicalize(std::env::temp_dir()).unwrap().join(format!("nfc-link-{}", uuid::Uuid::new_v4().simple()));
            let writable = vec![base.join(composed)];
            let file = base.join(decomposed).join("f.txt");
            let parent = base.join(composed).to_string_lossy().into_owned();
            assert_eq!(sandbox_link_verdict(&file, &parent, &writable), None, "the folder it was recorded in, in either form");
            assert_eq!(
                sandbox_link_verdict(&file, "/elsewhere", &writable),
                Some(format!("it is behind a link at or under {}", base.join(decomposed).display()))
            );
        }
    }

    #[test]
    fn a_hard_linked_file_is_skipped() {
        #[cfg(unix)]
        {
            let cwd = scratch("hardlink");
            let file = cwd.join("hard.txt");
            std::fs::write(&file, "x\n").unwrap();
            std::fs::hard_link(&file, cwd.join("other.txt")).unwrap();
            let verdict = link_verdict(&file, None).unwrap();
            assert!(verdict.starts_with("destination is hard-linked"));
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_moved_parent_directory_refuses_the_restore() {
        let cwd = scratch("moved");
        let nested = cwd.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let file = nested.join("f.txt");
        std::fs::write(&file, "x\n").unwrap();
        let expected = real_parent_dir(&file).unwrap();
        std::fs::rename(&nested, cwd.join("moved-away")).unwrap();
        #[cfg(unix)]
        crate::platform::symlink(cwd.join("moved-away"), &nested).unwrap();
        std::fs::write(&file, "y\n").unwrap();
        let verdict = link_verdict(&file, Some(&expected)).unwrap();
        assert!(verdict.starts_with("parent directory moved"), "{verdict}");
    }

    #[test]
    fn snapshot_records_round_trip_through_feed() {
        let cwd = scratch("feed");
        let file = cwd.join("f.txt");
        std::fs::write(&file, "v1\n").unwrap();
        let mut store = store(&cwd);
        store.snapshot("m1");
        store.track_edit(&file);
        std::fs::write(&file, "v2\n").unwrap();
        let first = snapshot_record(&store.snapshots[0].clone(), false);
        let second = snapshot_record(&store.snapshot("m2"), false);
        let delta = delta_record("m2", "m1", "f.txt", &store.snapshots[0].tracked["f.txt"]);

        let mut rebuilt = Store::from_rows(&[first, delta, second], &cwd, "session-test");
        rebuilt.history = cwd.join("history");
        assert_eq!(rebuilt.snapshots.len(), 2);
        assert!(rebuilt.can_restore("m2"));
        assert!(rebuilt.tracked.contains("f.txt"));
        assert_eq!(rebuilt.snapshots[1].tracked["f.txt"].version, 2);
    }

    #[test]
    fn the_store_keeps_the_newest_hundred_snapshots() {
        let cwd = scratch("limit");
        let mut store = store(&cwd);
        for index in 0..SNAPSHOT_LIMIT + 5 {
            store.snapshot(&format!("m{index}"));
        }
        assert_eq!(store.snapshots.len(), SNAPSHOT_LIMIT);
        assert_eq!(store.snapshots[0].message_id, "m5");
    }

    #[test]
    fn rewind_failure_message_names_the_link_count() {
        let report = RewindReport { files_changed: Vec::new(), files_failed: vec!["a".into(), "b".into()], skipped_links: 2 };
        assert_eq!(
            report.failure().unwrap(),
            "No files were restored: 2 files failed (backup missing, or the file could not be updated), and 2 paths were skipped for link safety"
        );
    }

    fn user_row(uuid: &str, text: &str) -> Value {
        json!({"type": "user", "uuid": uuid, "timestamp": "2026-01-01T00:00:00.000Z", "message": {"role": "user", "content": text}})
    }

    #[test]
    fn conversation_plan_cuts_before_the_chosen_message() {
        let rows = vec![
            user_row("u1", "first"),
            json!({"type": "assistant", "uuid": "a1", "message": {"role": "assistant", "content": [{"type": "text", "text": "hi"}]}}),
            user_row("u2", "second"),
            json!({"type": "assistant", "uuid": "a2", "message": {"role": "assistant", "content": []}}),
        ];
        let plan = conversation_plan(&rows, "u2", false).unwrap();
        assert_eq!(plan.kept, 2);
        assert_eq!(plan.cut_index, 2);
        assert_eq!(plan.draft.as_deref(), Some("second"));
        assert_eq!(plan.stand_in["type"], "system");
        assert_eq!(plan.stand_in["subtype"], "rewind_stand_in");
        assert_eq!(plan.stand_in["source_uuid"], "u2");
        assert_eq!(plan.stand_in["content"], "");
        assert_eq!(plan.stand_in["level"], "info");
        let anchor = stand_in_anchor(&[plan.stand_in, rows[3].clone()]);
        assert_eq!(anchor.as_deref(), Some("u2"));
    }

    #[test]
    fn conversation_plan_ignores_an_unknown_message() {
        let rows = vec![user_row("u1", "first")];
        assert!(conversation_plan(&rows, "missing", false).is_none());
    }

    #[test]
    fn assistant_rewind_requires_the_first_response_row_after_an_ordinary_tool_result() {
        let mut rows = vec![
            user_row("u1", "read the note"),
            json!({"type":"assistant","uuid":"call","message":{"id":"m1","content":[{"type":"tool_use","id":"read","name":"Read"}]}}),
            json!({"type":"user","uuid":"result","message":{"content":[{"type":"tool_result","tool_use_id":"read"}]}}),
            json!({"type":"assistant","uuid":"first","message":{"id":"m2","content":[{"type":"text","text":"first"}]}}),
            json!({"type":"assistant","uuid":"second","message":{"id":"m2","content":[{"type":"text","text":"second"}]}}),
        ];
        assert!(conversation_plan(&rows, "first", false).is_none());
        assert!(conversation_plan(&rows, "second", true).is_none());
        assert!(conversation_plan(&rows, "call", true).is_none());
        let plan = conversation_plan(&rows, "first", true).unwrap();
        assert_eq!(plan.cut_index, 3);
        assert!(plan.draft.is_none());
        rows[1]["message"]["content"][0]["name"] = json!("REPL");
        assert!(conversation_plan(&rows, "first", true).is_none());
        rows[1]["message"]["content"][0]["name"] = json!("Read");
        rows.push(json!({"type":"system","subtype":"compact_boundary"}));
        assert!(conversation_plan(&rows, "first", true).is_none());
    }

    #[test]
    fn rewind_points_skip_tool_results_and_meta_rows() {
        let rows = vec![
            user_row("u1", "hello"),
            json!({"type": "user", "uuid": "t1", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "x", "content": "ok"}]}}),
            json!({"type": "user", "uuid": "m1", "isMeta": true, "message": {"role": "user", "content": "meta"}}),
            user_row("u2", "again"),
        ];
        let points = rewind_points(&rows);
        assert_eq!(points.iter().map(|point| point.uuid.as_str()).collect::<Vec<_>>(), vec!["u1", "u2"]);
    }

    #[test]
    fn rewind_points_offer_shell_commands_without_their_output() {
        let rows = [
            user_row("first", "hello"),
            user_row("shell", "<bash-input>echo hello</bash-input>"),
            user_row("output", "<bash-stdout>hello</bash-stdout><bash-stderr></bash-stderr>"),
            user_row("failed", "<bash-input>oops</bash-input>"),
            json!({"type": "user", "uuid": "error", "message": {"content": [{"type": "text", "text": "<bash-stderr>failed</bash-stderr>"}]}}),
            user_row("last", "explain <bash-stdout>"),
        ];
        let points = rewind_points(&rows);
        assert_eq!(points.iter().map(|point| point.uuid.as_str()).collect::<Vec<_>>(), ["first", "shell", "failed", "last"]);
    }

    /// The preview of a rewind to `m1` after `edit` turned `before` into `after`.
    fn preview_of(name: &str, before: Option<&[u8]>, after: &[u8]) -> Preview {
        let cwd = scratch(name);
        let file = cwd.join("f.txt");
        if let Some(before) = before {
            std::fs::write(&file, before).unwrap();
        }
        let mut store = store(&cwd);
        store.snapshot("m1");
        store.track_edit(&file).unwrap();
        std::fs::write(&file, after).unwrap();
        let preview = store.preview("m1").unwrap();
        std::fs::remove_dir_all(cwd).unwrap();
        preview
    }

    #[test]
    fn the_preview_counts_what_a_restore_does_reading_each_side_up_to_eight_mebibytes() {
        let counts = |preview: &Preview| (preview.files_changed.len(), preview.insertions, preview.deletions);
        // A current file of exactly 8 MiB is read and counted.
        let at_cap = [b"a\n".as_slice(), &vec![b'x'; PREVIEW_MAX_BYTES as usize - 3], b"\n"].concat();
        assert_eq!(at_cap.len() as u64, PREVIEW_MAX_BYTES);
        assert_eq!(counts(&preview_of("preview-at-cap", Some(b"a\n"), &at_cap)), (1, 0, 1));
        // One byte more: listed without counts.
        let over_cap = [at_cap.as_slice(), b"y"].concat();
        assert_eq!(counts(&preview_of("preview-over-cap", Some(b"a\n"), &over_cap)), (1, 0, 0));
        // The same for a backup past the cap.
        assert_eq!(counts(&preview_of("preview-backup-over-cap", Some(&over_cap), b"a\n")), (1, 0, 0));
        // Text that is not UTF-8 still diffs line by line.
        assert_eq!(counts(&preview_of("preview-latin1", Some(b"a\n\xff\n"), b"a\n\xff\nb\n")), (1, 0, 1));
        // A file the turn created goes away: its lines are deletions.
        assert_eq!(counts(&preview_of("preview-created", None, b"p\nq\n")), (1, 0, 2));
        // A file the turn removed comes back: its lines are insertions.
        let cwd = scratch("preview-removed");
        let file = cwd.join("f.txt");
        std::fs::write(&file, "p\nq\nr\n").unwrap();
        let mut store = store(&cwd);
        store.snapshot("m1");
        store.track_edit(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert_eq!(counts(&store.preview("m1").unwrap()), (1, 3, 0));
        std::fs::remove_dir_all(cwd).unwrap();
    }

    #[test]
    fn line_stats_counts_replaced_lines() {
        assert_eq!(line_stats("a\nb\n", "a\nc\n"), Some((1, 1)));
        assert_eq!(line_stats("", "a\n"), Some((1, 0)));
        assert_eq!(line_stats("a\n", ""), Some((0, 1)));
        assert_eq!(line_stats("a\n", "a\n"), None);
    }
}
