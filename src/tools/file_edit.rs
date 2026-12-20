use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;

use super::edit_match;
use super::file_io::{self, Encoding, NotText};
use super::files::{human_bytes, missing_file_message, read_missing_message, tool_result_patch};
use super::path_display::escape_controls;
use super::{ReadState, Runtime, ToolOutput};

pub(super) const NOT_READ: &str = "File has not been read yet. Read it first before writing to it.";
const STALE_READ_VALIDATE: &str = "File has been modified since read, either by the user or by a linter. Read it again before attempting to write it.";
const STALE_READ: &str = "File content has changed since it was last read. This commonly happens when a linter or formatter run via Bash rewrites the file. Call Read on this file to refresh, then retry the edit.";
const EDIT_MAX_BYTES: u64 = 1_073_741_824;
const UNSIZED_EDIT_MAX_BYTES: u64 = 10_485_760;
const NOTEBOOK_MAX_BYTES: u64 = 104_857_600;
const WRITE_NEEDS_WHOLE_READ: &str = "Nothing was written. Nothing shows that you have read all of this file in one call, so a Write could lose text that you have not seen. First Read it in one call with no offset or limit. If Read returns only a page or says the file is too large, Read it again with allow_large: true. If that cannot return all of it, or a Write is still refused, use Edit.";
const WRITE_SAME_FILE_AS_START_ONLY: &str = "Only the start of this file was given in this session, so a Write could lose the rest. Nothing was written. To change it, use Edit. If Edit says that the path is a link, use it on the link's target.";

pub fn mark_start_only(rt: &Runtime, path: &Path) {
    rt.start_only.lock().unwrap_or_else(|e| e.into_inner()).insert(super::normalize(path));
}

fn shows_whole_file(state: &ReadState, text: &str) -> bool {
    if state.offset.unwrap_or(1) > 1 || state.is_partial_view {
        return false;
    }
    match state.limit {
        None => true,
        Some(limit) => !text.is_empty() && (memchr::memchr_iter(b'\n', text.as_bytes()).count() as i64 + 1) < limit,
    }
}

fn whole_and_in_context(state: Option<&ReadState>, text: &str) -> bool {
    state.is_some_and(|state| shows_whole_file(state, text) && !state.content_not_in_model_context)
}

fn marked_start_only(rt: &Runtime, path: &Path) -> bool {
    rt.start_only.lock().unwrap_or_else(|e| e.into_inner()).contains(&super::normalize(path))
}

fn holds_only_start_of(rt: &Runtime, path: &Path) -> bool {
    marked_start_only(rt, path)
        && !std::fs::read(path).is_ok_and(|bytes| {
            whole_and_in_context(rt.read_state(path).as_ref(), &file_io::parse(bytes).content)
        })
}

#[cfg(unix)]
fn same_file_as_start_only(rt: &Runtime, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(mine) = std::fs::metadata(path) else { return false };
    let key = super::normalize(path);
    let others: Vec<PathBuf> = rt
        .start_only
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|other| **other != key)
        .cloned()
        .collect();
    others.iter().any(|other| std::fs::metadata(other).is_ok_and(|theirs| theirs.dev() == mine.dev() && theirs.ino() == mine.ino()))
}

#[cfg(not(unix))]
fn same_file_as_start_only(_rt: &Runtime, _path: &Path) -> bool {
    false
}

fn not_regular_edit(raw: &str) -> String {
    format!(
        "{} exists but is not a regular file (a device, FIFO or socket). Edit only changes regular files.",
        escape_controls(raw)
    )
}

pub(super) fn write_guard(rt: &Runtime, input: &Value) -> Option<ToolOutput> {
    let raw = input.get("file_path").and_then(|v| v.as_str())?;
    let path = rt.resolve_path(raw);
    // The two refusals below follow the link: a symlink to a directory is
    // reported as a directory, and one to a device or FIFO as a special file.
    // A symlink to a regular file passes here and is refused by the permission
    // check that will not write through a link.
    let metadata = std::fs::metadata(&path);
    if metadata.as_ref().err().and_then(crate::platform::errno) == Some(libc::ELOOP) {
        return Some(ToolOutput::err_thrown(format!(
            "Error calling tool (Write): ELOOP: too many symbolic links encountered, stat '{}'",
            path.display()
        )));
    }
    if let Ok(meta) = metadata {
        if meta.is_dir() {
            return Some(ToolOutput::err(format!(
                "{} is a directory, not a file. To create a file inside it, include the file name in file_path.",
                escape_controls(raw)
            )));
        }
        if !meta.is_file() {
            return Some(ToolOutput::err(format!(
                "{} exists but is not a regular file (a device, FIFO or socket). Write only creates or overwrites regular files.",
                escape_controls(raw)
            )));
        }
        if file_io::perforce_read_only(&meta) {
            return Some(ToolOutput::err(file_io::PERFORCE_READ_ONLY));
        }
        if holds_only_start_of(rt, &path) {
            return Some(ToolOutput::err(WRITE_NEEDS_WHOLE_READ));
        }
        if same_file_as_start_only(rt, &path) {
            return Some(ToolOutput::err(WRITE_SAME_FILE_AS_START_ONLY));
        }
        // A read the token cap cut short is not a read of the file.
        if rt.read_state(&path).is_some_and(|state| state.is_partial_view) {
            return Some(ToolOutput::err(NOT_READ));
        }
        // Creating a new file outside the working directories goes straight to the prompt.
        if !rt.was_read(&path) && !write_may_skip_read(rt, raw) {
            return Some(ToolOutput::err(NOT_READ));
        }
    }
    if rt.stamp_changed(&path) {
        return Some(ToolOutput::err(STALE_READ_VALIDATE));
    }
    None
}

fn may_skip_read(rt: &Runtime, raw: &str) -> bool {
    !reads_before_writing(rt) && inside_working_dirs(rt, raw)
}

fn write_may_skip_read(rt: &Runtime, raw: &str) -> bool {
    let trimmed = raw.trim_end_matches(['.', ' ']);
    let notebook = Path::new(trimmed).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ipynb"));
    !notebook && may_skip_read(rt, raw)
}

const READ_FIRST_MODELS: [&str; 10] = [
    "claude-opus-4-6",
    "claude-haiku-4-5",
    "claude-opus-4-5",
    "claude-opus-4-1",
    "claude-opus-4-0",
    "claude-sonnet-4-5",
    "claude-sonnet-4-0",
    "claude-3-7-sonnet",
    "claude-3-5-sonnet",
    "claude-3-5-haiku",
];

fn reads_before_writing(rt: &Runtime) -> bool {
    let model = rt.model.lock().unwrap_or_else(|error| error.into_inner());
    model_reads_before_writing(&model)
}

fn model_reads_before_writing(model: &str) -> bool {
    let id = crate::model::info(model).map_or_else(|| crate::model::canonical(model), |row| row.id.to_string());
    READ_FIRST_MODELS.contains(&id.as_str())
}

fn inside_working_dirs(rt: &Runtime, raw: &str) -> bool {
    let policy = rt.policy.lock().unwrap();
    if policy.mode == crate::permissions::Mode::BypassPermissions {
        return true;
    }
    let roots = policy.roots();
    crate::permissions::path_inside_dirs(&rt.cwd(), &roots, raw)
}

fn record_saved(rt: &Runtime, path: &Path, content_not_in_model_context: bool, content: &str) {
    let text = file_io::lf_text(content.strip_prefix('\u{feff}').unwrap_or(content));
    rt.mark_read_text(path, Some(text.as_ref()));
    rt.record_read_state(
        path,
        ReadState {
            timestamp_ms: std::fs::metadata(path)
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |time| time.as_millis() as i64),
            offset: None,
            limit: None,
            is_partial_view: false,
            content_not_in_model_context,
        },
    );
}

fn is_report_file(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|name| name.to_string_lossy().to_lowercase()) else { return false };
    ["report", "summary", "findings", "analysis"].iter().any(|prefix| name.starts_with(prefix)) && name.ends_with(".md") && !name.contains('\n')
}

pub async fn write(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    let Some(raw) = input.get("file_path").and_then(|v| v.as_str()) else {
        return ToolOutput::err("file_path is required");
    };
    let Some(content) = input.get("content").and_then(|v| v.as_str()) else {
        return ToolOutput::err("content is required");
    };
    let path = rt.resolve_path(raw);
    if let Some(reason) = crate::execution_policy::tool_refusal(&rt, &path) {
        return ToolOutput::err(reason);
    }
    if rt.depth > 0 && is_report_file(&path) {
        return ToolOutput::err("Subagents should return findings as text, not write report files. Include this content in your final response instead.");
    }
    let metadata = std::fs::metadata(&path);
    if metadata.as_ref().is_ok_and(|meta| meta.is_dir()) {
        return ToolOutput::err(format!(
            "{} is a directory, not a file. To create a file inside it, include the file name in file_path.",
            escape_controls(raw)
        ));
    }
    let existed = metadata.is_ok();
    let mut encoding = Encoding::Utf8;
    let original = if existed {
        let file = match std::fs::read(&path) {
            Ok(bytes) => file_io::parse(bytes),
            Err(error) => return ToolOutput::err(format!("Could not read {}: {error}", path.display())),
        };
        if holds_only_start_of(&rt, &path) {
            return ToolOutput::err_bare(WRITE_NEEDS_WHOLE_READ);
        }
        if same_file_as_start_only(&rt, &path) {
            return ToolOutput::err_bare(WRITE_SAME_FILE_AS_START_ONLY);
        }
        let partial = rt.read_state(&path).is_some_and(|state| state.is_partial_view);
        if (!rt.was_read(&path) && !write_may_skip_read(&rt, &path.to_string_lossy())) || partial {
            return ToolOutput::err(NOT_READ);
        }
        if rt.stamp_changed(&path) {
            return ToolOutput::err(STALE_READ);
        }
        // An odd-length UTF-16LE file is the one unreadable shape Write may
        // replace; every other undecodable file is refused.
        match file.not_text {
            Some(NotText::Utf16LeOddLength) | None => {}
            Some(kind) => return ToolOutput::err_bare(file_io::refusal(kind)),
        }
        encoding = file.encoding;
        Some(file)
    } else {
        None
    };
    crate::ide::diagnostics::before_file_edited(&path).await;
    if let Some(parent) = path.parent().filter(|dir| !existed && !dir.is_dir()) {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return file_io::WriteFailure::io(format!("Could not create parent directory: {e}"), &e).into_output(|message| ToolOutput::err(message));
        }
    }
    let written = crate::memory_stamp::stamped(&rt, &path, content);
    let stamped = written.is_some();
    let text = file_io::keep_bom(original.as_ref().map(|file| file.content.as_str()), written.map_or_else(|| content.into(), Into::into));
    let content = text.as_ref();
    let bytes = file_io::encode(content, encoding);
    if let Err(failure) = crate::checkpoints::write_tracked(&rt, &path, || file_io::write_bytes(&path, &bytes)) {
        return failure.into_output(|message| ToolOutput::err_bare(message));
    }
    record_saved(&rt, &path, stamped, content);
    crate::nested_memory::note_read(crate::nested_memory::key_of(&rt), &path);
    crate::turn_reminders::note_saved(&rt, &path, content);
    crate::lsp::notify_written(&path, content);
    let abs = path.display().to_string();
    let patch = original.as_ref().map_or_else(Vec::new, |old| tool_result_patch(&old.content, content));
    let current = if stamped { "" } else { " (file state is current in your context — no need to Read it back)" };
    let mut out = if existed {
        ToolOutput::ok(format!("The file {raw} has been updated successfully.{current}"))
            .with_summary(format!("updated {}", rt.display_path(&path)))
    } else {
        ToolOutput::ok(format!("File created successfully at: {raw}{current}"))
            .with_summary(format!("created {}", rt.display_path(&path)))
    };
    let saved = match text {
        std::borrow::Cow::Owned(saved) => Value::String(saved),
        std::borrow::Cow::Borrowed(_) => {
            let mut input = input;
            input["content"].take()
        }
    };
    let mut result = json!({"type": if existed { "update" } else { "create" }, "filePath": abs});
    result["content"] = saved;
    result["structuredPatch"] = Value::Array(patch);
    result["originalFile"] = original.map_or(Value::Null, |file| Value::String(file.content));
    result["userModified"] = Value::Bool(false);
    if stamped {
        result["memdirStamped"] = json!(true);
    }
    if super::tool_diff::enabled() {
        if let Some(diff) = super::tool_diff::read(&path).await {
            result["gitDiff"] = diff;
        }
    }
    out.result = Some(result);
    out
}

struct EditPlan {
    file: Option<file_io::FileText>,
    actual_old: String,
    updated: String,
    stale: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiskChange {
    None,
    Different,
    Newer,
}

// An Edit matches the current text. Only a newer, changed version takes
// the stale-error/warning path. A mere touch preserves the model's view.
fn disk_change(rt: &Runtime, path: &Path, body: &str) -> DiskChange {
    let stamp = rt.read_files.lock().unwrap().get(&super::normalize(path)).copied();
    let Some(stamp) = stamp else { return DiskChange::None };
    let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    if stamp.digest.map_or(stamp.modified_nanos == modified, |d| d == super::FileStamp::digest(body)) {
        DiskChange::None
    } else if modified / 1_000_000 > stamp.modified_nanos / 1_000_000 {
        DiskChange::Newer
    } else {
        DiskChange::Different
    }
}

enum EditRefusal {
    NotFound,
    Repeated(usize),
}

fn refusal_message(refusal: EditRefusal, old: &str) -> String {
    match refusal {
        EditRefusal::NotFound => {
            let note = if edit_match::mentions_escapes(old) { edit_match::ESCAPE_NOTE } else { "" };
            format!("String to replace not found in file.\nString: {old}{note}")
        }
        EditRefusal::Repeated(count) => format!(
            "Found {count} matches of the string to replace, but replace_all is false. To replace all occurrences, set replace_all to true. To replace only one occurrence, please provide more context to uniquely identify the instance.\nString: {old}"
        ),
    }
}

struct Matched {
    actual: String,
    adapted: String,
    at: usize,
}

impl Matched {
    fn apply(&self, content: &str, replace_all: bool) -> String {
        edit_match::replace(content, &self.actual, self.at, &self.adapted, replace_all)
    }
}

// One search finds the first occurrence; uniqueness counts on from there.
fn replacement(content: &str, old: &str, new: &str, replace_all: bool) -> Result<Matched, EditRefusal> {
    let found = edit_match::find_old(content, old).ok_or(EditRefusal::NotFound)?;
    if !replace_all {
        let count = edit_match::count(content, &found);
        if count > 1 {
            return Err(EditRefusal::Repeated(count));
        }
    }
    let adapted = edit_match::adapt_new_string(old, &found.actual, new);
    if adapted == found.actual {
        return Err(EditRefusal::NotFound);
    }
    Ok(Matched { actual: found.actual, adapted, at: found.at })
}

fn blank_file(content: &str) -> bool {
    content.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}').is_empty()
}

pub async fn edit(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    let Some(raw) = input.get("file_path").and_then(|v| v.as_str()) else {
        return ToolOutput::err("file_path is required");
    };
    let Some(old_string) = input.get("old_string").and_then(|v| v.as_str()) else {
        return ToolOutput::err("old_string is required");
    };
    let Some(new_string) = input.get("new_string").and_then(|v| v.as_str()) else {
        return ToolOutput::err("new_string is required");
    };
    let replace_all = input.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
    let path = rt.resolve_path(raw);
    if let Some(reason) = crate::execution_policy::tool_refusal(&rt, &path) {
        return ToolOutput::err(reason);
    }
    match apply_edit(&rt, &path, old_string, new_string, replace_all).await {
        Ok((plan, in_context)) => {
            let original = plan.file.map(|file| file.content).unwrap_or_default();
            crate::nested_memory::note_read(crate::nested_memory::key_of(&rt), &path);
            crate::lsp::notify_written(&path, &plan.updated);
            let message = if replace_all {
                "has been updated. All occurrences were successfully replaced."
            } else {
                "has been updated successfully."
            };
            let suffix = if plan.stale {
                " (note: the file had been modified on disk since you last read it — the edit applied cleanly, but the file contains other changes not in your context. Read it before edits that depend on surrounding content.)"
            } else if in_context {
                " (file state is current in your context — no need to Read it back)"
            } else {
                ""
            };
            let mut out = ToolOutput::ok(format!("The file {raw} {message}{suffix}"))
                .with_summary(format!("edited {}", rt.display_path(&path)));
            let patch = tool_result_patch(&original, &plan.updated);
            let mut result = json!({"filePath": raw});
            result["oldString"] = Value::String(plan.actual_old);
            result["newString"] = Value::from(new_string);
            result["originalFile"] = Value::String(original);
            result["structuredPatch"] = Value::Array(patch);
            result["userModified"] = Value::Bool(false);
            result["replaceAll"] = Value::Bool(replace_all);
            if !in_context {
                result["contentNotInModelContext"] = Value::Bool(true);
            }
            if super::tool_diff::enabled() {
                if let Some(diff) = super::tool_diff::read(&path).await {
                    result["gitDiff"] = diff;
                }
            }
            out.result = Some(result);
            out
        }
        Err(failure) => failure.into_output(|message| ToolOutput::err_bare(message)),
    }
}

async fn apply_edit(
    rt: &Runtime,
    path: &Path,
    old: &str,
    new: &str,
    replace_all: bool,
) -> Result<(EditPlan, bool), file_io::WriteFailure> {
    let created = !path.exists();
    if created && !old.is_empty() {
        return Err(missing_file_message().into());
    }
    // An empty `old_string` over an existing file only fills a blank one,
    // which needs no read.
    if !created && !old.is_empty() && !rt.was_read(path) && !may_skip_read(rt, &path.to_string_lossy()) {
        return Err(NOT_READ.into());
    }
    if old == new {
        return Err("No changes to make: old_string and new_string are exactly the same.".into());
    }
    let (file, mixed, change) = if created {
        (None, None, DiskChange::None)
    } else {
        let bytes = std::fs::read(path).map_err(|e| file_io::WriteFailure::io(format!("Could not read {}: {e}", path.display()), &e))?;
        let (file, mixed) = file_io::parse_for_edit(bytes);
        let change = disk_change(rt, path, file.content.strip_prefix('\u{feff}').unwrap_or(&file.content));
        (Some(file), mixed, change)
    };
    let stale = change == DiskChange::Newer;
    if let Some(kind) = file.as_ref().and_then(|file| file.not_text) {
        return Err(file_io::refusal(kind).into());
    }
    let content = file.as_ref().map_or("", |file| file.content.as_str());
    let (actual_old, updated) = if old.is_empty() {
        if change != DiskChange::None {
            return Err(STALE_READ.into());
        }
        if !blank_file(content) {
            return Err("Cannot create new file - file already exists.".into());
        }
        (String::new(), file_io::keep_bom(Some(content), new.into()).into_owned())
    } else {
        let matched = replacement(content, old, new, replace_all)
            .map_err(|refusal| if stale { STALE_READ.to_owned() } else { refusal_message(refusal, old) })?;
        let updated = matched.apply(content, replace_all);
        (matched.actual, updated)
    };
    if change != DiskChange::None {
        if let Some(reason) = crate::settings_edit_validation::refused_edit(path, content, &updated) {
            return Err(reason.into());
        }
    }
    // A note in the memory folder is written with its provenance stamped in,
    // which the model has not seen.
    let written = crate::memory_stamp::stamped(rt, path, &updated);
    let stamped = written.is_some();
    let updated = written.unwrap_or(updated);
    let state = rt.read_state(path);
    let in_context = !stamped && change == DiskChange::None && (created || whole_and_in_context(state.as_ref(), content));
    crate::ide::diagnostics::before_file_edited(path).await;
    if created {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| file_io::WriteFailure::io(format!("Could not create parent directory: {e}"), &e))?;
        }
    }
    let encoding = file.as_ref().map_or(Encoding::Utf8, |file| file.encoding);
    let text = match (&file, &mixed) {
        (Some(file), Some(raw)) => file_io::mixed_edit_text(file, raw, &updated)?.into(),
        (Some(file), None) => file_io::with_line_endings(&updated, file.line_ending),
        _ => updated.as_str().into(),
    };
    let bytes = file_io::encode(&text, encoding);
    crate::checkpoints::write_tracked(rt, path, || file_io::write_bytes(path, &bytes))?;
    record_saved(rt, path, !in_context, &updated);
    crate::turn_reminders::note_saved(rt, path, &updated);
    Ok((EditPlan { file, actual_old, updated, stale }, in_context))
}

pub fn edit_guard(rt: &Runtime, name: &str, input: &Value) -> Option<ToolOutput> {
    match name {
        "Edit" => file_edit_guard(rt, input),
        "NotebookEdit" => notebook_edit_guard(rt, input),
        "Write" => write_guard(rt, input),
        _ => None,
    }
}

fn file_edit_guard(rt: &Runtime, input: &Value) -> Option<ToolOutput> {
    let raw = input.get("file_path").and_then(|v| v.as_str())?;
    let old = input.get("old_string").and_then(|v| v.as_str()).unwrap_or("");
    let new = input.get("new_string").and_then(|v| v.as_str()).unwrap_or("");
    let replace_all = input.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
    if old == new {
        return Some(ToolOutput::err("No changes to make: old_string and new_string are exactly the same."));
    }
    let path = rt.resolve_path(raw);
    let mut no_size = false;
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > EDIT_MAX_BYTES {
            return Some(ToolOutput::err(format!(
                "File is too large to edit ({}). Maximum editable file size is {}.",
                human_bytes(meta.len()),
                human_bytes(EDIT_MAX_BYTES)
            )));
        }
        if file_io::perforce_read_only(&meta) {
            return Some(ToolOutput::err(file_io::PERFORCE_READ_ONLY));
        }
        if !meta.is_file() && !meta.is_dir() {
            return Some(ToolOutput::err(not_regular_edit(raw)));
        }
        no_size = meta.is_file() && meta.len() == 0;
    }
    let read = if no_size {
        std::fs::File::open(&path).and_then(|file| {
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut std::io::Read::take(file, UNSIZED_EDIT_MAX_BYTES + 8), &mut bytes).map(|_| bytes)
        })
    } else {
        std::fs::read(&path)
    };
    if no_size && read.as_ref().is_ok_and(|bytes| bytes.len() as u64 > UNSIZED_EDIT_MAX_BYTES) {
        return Some(ToolOutput::err(format!(
            "File is too large to edit: it reports a size of 0 bytes and holds more than {}.",
            human_bytes(UNSIZED_EDIT_MAX_BYTES)
        )));
    }
    let file = match read {
        Ok(bytes) => file_io::parse(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::IsADirectory => {
            return Some(ToolOutput::err_thrown(
                "Error calling tool (Edit): EISDIR: illegal operation on a directory, read",
            ));
        }
        Err(_) => {
            if old.is_empty() {
                return None;
            }
            return Some(ToolOutput::err(read_missing_message(&path)));
        }
    };
    if old.is_empty() {
        if blank_file(&file.content) {
            return None;
        }
        return Some(ToolOutput::err("Cannot create new file - file already exists."));
    }
    if path.extension().map(|ext| ext.eq_ignore_ascii_case("ipynb")).unwrap_or(false) {
        return Some(ToolOutput::err("File is a Jupyter Notebook. Use the NotebookEdit to edit this file."));
    }
    let partial = rt.read_state(&path).is_some_and(|state| state.is_partial_view);
    if (!rt.was_read(&path) || partial) && !may_skip_read(rt, raw) {
        return Some(ToolOutput::err(NOT_READ));
    }
    if let Some(kind) = file.not_text {
        return Some(ToolOutput::err(file_io::refusal(kind)));
    }
    // Validation reads decoded text without its signature. Execution matches
    // again on the complete file, including any interior U+FEFF characters.
    let body = file.content.strip_prefix('\u{feff}').unwrap_or(&file.content);
    let matched = match replacement(body, old, new, replace_all) {
        Ok(matched) => matched,
        Err(refusal) => {
            if disk_change(rt, &path, body) == DiskChange::Newer {
                return Some(ToolOutput::err(STALE_READ_VALIDATE));
            }
            let matched = (body.len() != file.content.len()).then(|| edit_match::actual_old_string(&file.content, old)).flatten();
            return Some(ToolOutput::err(refusal_message(refusal, matched.as_deref().unwrap_or(old))));
        }
    };
    if !crate::settings_edit_validation::is_settings_file(&path) {
        return None;
    }
    let updated = matched.apply(body, replace_all);
    crate::settings_edit_validation::refused_edit(&path, body, &updated).map(ToolOutput::err)
}

pub fn write_symlink_denial(
    rt: &Runtime,
    name: &str,
    input: &Value,
) -> Option<crate::permissions::Denial> {
    let field = match name {
        "Write" | "Edit" => "file_path",
        "NotebookEdit" => "notebook_path",
        "Read" => "file_path",
        _ => return None,
    };
    let raw = input.get(field).and_then(|v| v.as_str())?;
    let path = rt.resolve_path(raw);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }
    let writes = name != "Read";
    let target = std::fs::read_link(&path).ok()?;
    let target = if target.is_absolute() {
        target
    } else {
        path.parent().unwrap_or_else(|| Path::new("/")).join(target)
    };
    let resolved = match crate::platform::canonicalize(&target) {
        Ok(resolved) => Some(resolved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !link_loops(&path) => {
            match crate::platform::canonicalize(target.parent().unwrap_or(Path::new("/"))) {
                Ok(parent) => Some(match target.file_name() {
                    Some(name) => parent.join(name),
                    None => parent,
                }),
                Err(_) => Some(crate::tools::normalize(&target).to_path_buf()),
            }
        }
        Err(_) if link_loops(&path) => None,
        Err(_) => Some(crate::tools::normalize(&target).to_path_buf()),
    };
    // A write through a loop fails at the tool's own `stat` instead.
    if writes && resolved.is_none() {
        return None;
    }
    let Some(resolved) = resolved else {
        let verb = if writes { "write" } else { "read" };
        return Some(crate::permissions::Denial {
            message: format!(
                "Refusing to {verb} {}: where it leads on disk could not be determined (a link on the way could not be examined, or the links do not resolve).",
                path.display()
            ),
            code: "other",
            kind: "permission-rule",
            reason_type: Some("other"),
            reason: Some(format!(
                "Where {} leads on disk could not be determined (a link or directory on the way could not be examined, or the links do not resolve)",
                path.display()
            )),
            transcript_reason_type: Some("other"),
            stream_reason_type: Some("other"),
            hook_source: None,
        });
    };
    if !writes {
        return None;
    }
    Some(crate::permissions::Denial {
        message: format!(
            "Refusing to write {raw}: it is a symbolic link. Write to the link's target path instead: {}.",
            resolved.display()
        ),
        code: "other",
        kind: "permission-rule",
        reason_type: Some("other"),
        reason: Some("Write target is a symbolic link".into()),
        transcript_reason_type: Some("other"),
        stream_reason_type: Some("other"),
        hook_source: None,
    })
}

fn link_loops(path: &Path) -> bool {
    let mut seen = HashSet::new();
    let mut current = path.to_path_buf();
    for _ in 0..64 {
        if !seen.insert(current.clone()) {
            return true;
        }
        let Ok(meta) = std::fs::symlink_metadata(&current) else { return false };
        if !meta.file_type().is_symlink() {
            return false;
        }
        let Ok(next) = std::fs::read_link(&current) else { return false };
        current = if next.is_absolute() {
            next
        } else {
            current.parent().unwrap_or_else(|| Path::new("/")).join(next)
        };
        current = crate::tools::normalize(&current);
    }
    true
}

const NOTEBOOK_SHAPE: &str = "Notebook file is not a valid Jupyter notebook (top-level \"cells\" must be an array of cell objects, each with a string or string-array \"source\").";

fn notebook_shape_ok(value: &Value) -> bool {
    value.get("cells").and_then(Value::as_array).is_some_and(|cells| {
        cells.iter().all(|cell| {
            cell.is_object()
                && match cell.get("source") {
                    Some(Value::String(_)) => true,
                    Some(Value::Array(items)) => items.iter().all(Value::is_string),
                    _ => false,
                }
        })
    })
}

fn find_cell(cells: &[Value], cell_id: Option<&str>, mode: &str) -> Result<usize, String> {
    let inserting = mode == "insert";
    let Some(id) = cell_id.filter(|id| !id.is_empty()) else {
        return if inserting { Ok(0) } else { Err("Cell ID must be specified when not inserting a new cell.".into()) };
    };
    let index = match cells.iter().position(|cell| cell.get("id").and_then(Value::as_str) == Some(id)) {
        Some(index) => index,
        None => {
            let digits = id.strip_prefix("cell-").filter(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()));
            let Some(digits) = digits else {
                return Err(format!("Cell with ID \"{id}\" not found in notebook."));
            };
            let index: usize = digits.parse().unwrap_or(usize::MAX);
            if index >= cells.len() {
                return Err(format!("Cell with index {index} does not exist in notebook."));
            }
            index
        }
    };
    Ok(if inserting { index + 1 } else { index })
}

fn notebook_edit_guard(rt: &Runtime, input: &Value) -> Option<ToolOutput> {
    let raw = input.get("notebook_path").and_then(|v| v.as_str())?;
    let path = rt.resolve_path(raw);
    if !path.extension().map(|ext| ext == "ipynb").unwrap_or(false) {
        return Some(ToolOutput::err(
            "File must be a Jupyter notebook (.ipynb file). For editing other file types, use the FileEdit tool.",
        ));
    }
    let mode = input.get("edit_mode").and_then(|v| v.as_str()).unwrap_or("replace");
    if mode == "insert" && input.get("cell_type").and_then(|v| v.as_str()).is_none_or(str::is_empty) {
        return Some(ToolOutput::err("Cell type is required when using edit_mode=insert."));
    }
    if !rt.was_read(&path) {
        return Some(ToolOutput::err(NOT_READ));
    }
    if let Ok(meta) = std::fs::metadata(&path) {
        if file_io::perforce_read_only(&meta) {
            return Some(ToolOutput::err(file_io::PERFORCE_READ_ONLY));
        }
    }
    if rt.stamp_changed(&path) {
        return Some(ToolOutput::err(STALE_READ_VALIDATE));
    }
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Some(ToolOutput::err("Notebook file does not exist."));
        }
        Err(error) => return Some(ToolOutput::err(format!("Could not read {}: {error}", path.display()))),
    };
    if bytes.len() as u64 > NOTEBOOK_MAX_BYTES {
        return Some(ToolOutput::err(format!(
            "Notebook file exceeds the maximum size this tool can read ({}). Use offset and limit parameters to read specific portions of the file, or search for specific content instead of reading the whole file.",
            human_bytes(NOTEBOOK_MAX_BYTES)
        )));
    }
    let file = file_io::parse(bytes);
    if let Some(kind) = file.not_text {
        return Some(ToolOutput::err(file_io::refusal(kind)));
    }
    let Ok(notebook) = serde_json::from_str::<Value>(file.content.trim_start_matches('\u{FEFF}')) else {
        return Some(ToolOutput::err("Notebook is not valid JSON."));
    };
    if !notebook_shape_ok(&notebook) {
        return Some(ToolOutput::err(NOTEBOOK_SHAPE));
    }
    let cells = notebook.get("cells").and_then(Value::as_array).cloned().unwrap_or_default();
    find_cell(&cells, input.get("cell_id").and_then(Value::as_str), mode).err().map(ToolOutput::err)
}

fn cell_source_text(cell: &Value) -> String {
    match cell.get("source") {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(text)) => text.clone(),
        _ => String::new(),
    }
}

fn has_attachments(cell: &Value) -> bool {
    cell.get("attachments").and_then(Value::as_object).is_some_and(|map| !map.is_empty())
}

fn pretty_one_space(value: &Value) -> String {
    let mut out = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, formatter);
    serde::Serialize::serialize(value, &mut serializer).ok();
    String::from_utf8(out).unwrap_or_default()
}

pub async fn notebook_edit(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    let Some(raw) = input
        .get("notebook_path")
        .and_then(|v| v.as_str())
        .or_else(|| input.get("file_path").and_then(|v| v.as_str()))
    else {
        return ToolOutput::err("notebook_path is required");
    };
    let Some(new_source) = input.get("new_source").and_then(|v| v.as_str()) else {
        return ToolOutput::err("new_source is required");
    };
    let path = rt.resolve_path(raw);
    if let Some(reason) = crate::execution_policy::tool_refusal(&rt, &path) {
        return ToolOutput::err(reason);
    }
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return ToolOutput::err_bare("Notebook file does not exist."),
        Err(error) => return ToolOutput::err_bare(format!("Could not read notebook: {error}")),
    };
    let file = file_io::parse(bytes);
    if let Some(kind) = file.not_text {
        return ToolOutput::err_bare(file_io::refusal(kind));
    }
    let Ok(mut notebook) = serde_json::from_str::<Value>(file.content.trim_start_matches('\u{FEFF}')) else {
        return ToolOutput::err_bare("Notebook is not valid JSON.");
    };
    if !notebook_shape_ok(&notebook) {
        return ToolOutput::err_bare(NOTEBOOK_SHAPE);
    }
    if rt.stamp_changed(&path) {
        return ToolOutput::err_bare(STALE_READ_VALIDATE);
    }
    let edit_mode = input.get("edit_mode").and_then(|v| v.as_str()).unwrap_or("replace").to_string();
    let cell_type = input.get("cell_type").and_then(|v| v.as_str()).map(str::to_string);
    let cell_id = input.get("cell_id").and_then(|v| v.as_str()).map(str::to_string);
    let language = notebook
        .pointer("/metadata/language_info/name")
        .and_then(Value::as_str)
        .unwrap_or("python")
        .to_string();
    let nbformat = notebook.get("nbformat").and_then(Value::as_i64).unwrap_or(4);
    let minor = notebook.get("nbformat_minor").and_then(Value::as_i64).unwrap_or(0);
    let new_cell_id = (nbformat > 4 || (nbformat == 4 && minor >= 5))
        .then(|| uuid::Uuid::new_v4().to_string().chars().take(8).collect::<String>());
    let index = match find_cell(notebook["cells"].as_array().map_or(&[][..], Vec::as_slice), cell_id.as_deref(), &edit_mode) {
        Ok(index) => index,
        Err(message) => return ToolOutput::err_bare(message),
    };
    let reported_id = if edit_mode == "insert" { new_cell_id.clone() } else { cell_id.clone() };
    let old_cell = notebook["cells"].get(index);
    let old_type = old_cell.and_then(|cell| cell.get("cell_type")).and_then(Value::as_str).map(str::to_string);
    let old_source = old_cell.filter(|_| edit_mode != "insert").map(cell_source_text);
    let Some(cells) = notebook.get_mut("cells").and_then(Value::as_array_mut) else {
        return ToolOutput::err_bare(NOTEBOOK_SHAPE);
    };
    match edit_mode.as_str() {
        "delete" => {
            cells.remove(index);
        }
        "insert" => {
            let mut cell = if cell_type.as_deref() == Some("markdown") {
                json!({"cell_type": "markdown", "id": new_cell_id, "source": new_source, "metadata": {}})
            } else {
                json!({"cell_type": "code", "id": new_cell_id, "source": new_source, "metadata": {}, "execution_count": null, "outputs": []})
            };
            if new_cell_id.is_none() {
                cell.as_object_mut().map(|map| map.shift_remove("id"));
            }
            cells.insert(index, cell);
        }
        _ => {
            let cell = &mut cells[index];
            let is_code = cell.get("cell_type").and_then(Value::as_str) == Some("code");
            if cell_type.as_deref() == Some("code") && !is_code && has_attachments(cell) {
                return ToolOutput::err_bare("The notebook was not changed: this cell has attachments (such as pasted images), and a code cell cannot hold attachments. To add code after this cell, use edit_mode=insert with cell_type=code and the same cell_id. To edit this cell's text, leave out cell_type and keep any `attachment:` links in new_source. Deleting this cell loses the attachments, so do that only if the user agrees.");
            }
            cell["source"] = Value::String(new_source.to_string());
            if let Some(kind) = &cell_type {
                cell["cell_type"] = Value::String(kind.clone());
            }
            let kind = cell.get("cell_type").and_then(Value::as_str).unwrap_or("").to_string();
            let attached = has_attachments(cell);
            if let Some(map) = cell.as_object_mut() {
                match kind.as_str() {
                    "code" => {
                        map.insert("execution_count".into(), Value::Null);
                        map.insert("outputs".into(), json!([]));
                        if !attached {
                            map.shift_remove("attachments");
                        }
                    }
                    "markdown" | "raw" => {
                        map.shift_remove("execution_count");
                        map.shift_remove("outputs");
                    }
                    _ => {}
                }
            }
        }
    }
    let original = file.content;
    let mut updated = String::new();
    if original.starts_with('\u{FEFF}') {
        updated.push('\u{FEFF}');
    }
    updated.push_str(&pretty_one_space(&notebook));
    if original.ends_with('\n') {
        updated.push('\n');
    }
    let text = file_io::with_line_endings(&updated, file.line_ending);
    let out_bytes = file_io::encode(&text, file.encoding);
    if out_bytes.len() as u64 > NOTEBOOK_MAX_BYTES {
        return ToolOutput::err_bare(format!(
            "Edit rejected: the updated notebook would exceed the maximum size this tool can read ({}). The file was left unchanged.",
            human_bytes(NOTEBOOK_MAX_BYTES)
        ));
    }
    if let Err(failure) = crate::checkpoints::write_tracked(&rt, &path, || file_io::write_bytes(&path, &out_bytes)) {
        return failure.into_output(|message| ToolOutput::err_bare(message));
    }
    let was_whole = whole_and_in_context(rt.read_state(&path).as_ref(), &original);
    record_saved(&rt, &path, !was_whole, &updated);
    let old_cell_type = old_type.as_deref().map(|kind| if matches!(kind, "code" | "markdown") { kind } else { "raw" });
    let new_kind = if edit_mode == "delete" {
        None
    } else {
        cell_type.clone()
    };
    let shown_type = new_kind.clone().unwrap_or_else(|| if old_cell_type == Some("markdown") { "markdown".into() } else { "code".into() });
    let content = match edit_mode.as_str() {
        "replace" => format!("Updated cell {} with {new_source}", reported_id.clone().unwrap_or_default()),
        "insert" => match &reported_id {
            Some(id) => format!("Inserted cell {id} with {new_source}"),
            None => format!("Inserted a new cell with {new_source}"),
        },
        "delete" => format!("Deleted cell {}", reported_id.clone().unwrap_or_default()),
        _ => "Unknown edit mode".to_string(),
    };
    let mut out = ToolOutput::ok(content).with_summary(format!("edited {}", rt.display_path(&path)));
    let mut result = json!({
        "new_source": new_source,
        "cell_type": shown_type,
        "language": language,
        "edit_mode": edit_mode,
        "error": "",
        "notebook_path": path.display().to_string(),
    });
    result["original_file"] = Value::String(original);
    result["updated_file"] = Value::String(updated);
    if let Some(source) = old_source {
        result["old_source"] = Value::String(source);
    }
    if let Some(kind) = old_cell_type.filter(|_| edit_mode != "insert") {
        result["old_cell_type"] = Value::String(kind.to_string());
    }
    if let Some(id) = reported_id {
        result["cell_id"] = Value::String(id);
    }
    out.result = Some(result);
    out
}

#[cfg(test)]
mod nested_memory_trigger_tests {
    use super::*;

    #[tokio::test]
    async fn stale_edit_compares_normalized_text_and_millisecond_timestamps() {
        let dir = std::env::temp_dir().join(format!("edit-time-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let path = dir.join("file");
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        for (disk, micros, current, stale) in [
            ("\u{feff}a\r\nb", 1000, true, false),
            ("a\nc", 1, false, false),
            ("a\nc", 1000, false, true),
        ] {
            std::fs::write(&path, "a\nb").unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(time).unwrap();
            let read = super::super::files::read(rt.clone(), json!({"file_path":path})).await;
            assert!(!read.is_error, "{}", read.content);
            std::fs::write(&path, disk).unwrap();
            file.set_modified(time + std::time::Duration::from_micros(micros)).unwrap();
            let out = edit(rt.clone(), json!({"file_path":path,"old_string":"a","new_string":"x"})).await;
            assert!(!out.is_error, "{}", out.content);
            assert_eq!(out.content.contains("applied cleanly"), stale);
            assert_eq!(!rt.read_state(&path).unwrap().content_not_in_model_context, current);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), disk.replace('a', "x"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stale_edit_only_replaces_a_clean_match_in_current_text() {
        let dir = std::env::temp_dir().join(format!("stale-edit-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let path = dir.join("file");
        for (disk, old, all, expected) in [
            ("external target\n", "target", false, Some("external NEW\n")),
            ("external target target", "target", true, Some("external NEW NEW")),
            ("external “word”", "\"word\"", false, Some("external NEW")),
            ("aaa", "aa", false, Some("NEWa")),
            ("missing", "target", false, None),
            ("target target", "target", false, None),
        ] {
            std::fs::write(&path, "before\n").unwrap();
            let read = super::super::files::read(rt.clone(), json!({"file_path": path})).await;
            assert!(!read.is_error, "{}", read.content);
            let later = std::fs::metadata(&path).unwrap().modified().unwrap() + std::time::Duration::from_secs(5);
            std::fs::write(&path, disk).unwrap();
            std::fs::File::options().write(true).open(&path).unwrap().set_modified(later).unwrap();
            let input = json!({"file_path":path, "old_string":old, "new_string":"NEW", "replace_all":all});
            assert!(write_guard(&rt, &json!({"file_path":path,"content":"overwrite"})).is_some());
            let guard = file_edit_guard(&rt, &input);
            assert_eq!(guard.is_some(), expected.is_none(), "{disk}");
            let out = edit(rt.clone(), input).await;
            assert_eq!(out.is_error, expected.is_none(), "{}", out.content);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), expected.unwrap_or(disk));
            if expected.is_some() {
                assert!(out.content.contains("applied cleanly"));
                assert!(rt.read_state(&path).unwrap().content_not_in_model_context);
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    // Bytes on disk after an Edit keep the file's BOM, CRLF and per-line
    // endings; repeated matches are refused with their total count.
    #[tokio::test]
    async fn edits_keep_encodings_endings_and_count_repeats() {
        let dir = std::env::temp_dir().join(format!("edit-bytes-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let path = dir.join("file.txt");
        for (disk, old, new, all, expected) in [
            ("\u{feff}a\r\nb\r\n", "b", "c", false, Ok("\u{feff}a\r\nc\r\n")),
            ("a\r\nb\nc\r\n", "b", "B", false, Ok("a\r\nB\nc\r\n")),
            ("caf\u{e9} \u{1F600}\nend\n", "\u{1F600}", "ok", false, Ok("caf\u{e9} ok\nend\n")),
            ("keep\ndrop\nkeep\n", "drop", "", false, Ok("keep\nkeep\n")),
            ("x\nx\nx\n", "x", "y", true, Ok("y\ny\ny\n")),
            ("x\nx\nx\n", "x", "y", false, Err("Found 3 matches of the string to replace, but replace_all is false.")),
            ("aaaa", "aa", "b", false, Err("Found 2 matches of the string to replace")),
            ("say \u{201C}hi\u{201D}\n", "say \"hi\"", "say \"yo\"", false, Ok("say \u{201C}yo\u{201D}\n")),
        ] {
            std::fs::write(&path, disk).unwrap();
            let read = super::super::files::read(rt.clone(), json!({"file_path": path})).await;
            assert!(!read.is_error, "{}", read.content);
            let input = json!({"file_path": path, "old_string": old, "new_string": new, "replace_all": all});
            let guard = file_edit_guard(&rt, &input);
            let out = edit(rt.clone(), input).await;
            match expected {
                Ok(bytes) => {
                    assert!(guard.is_none() && !out.is_error, "{disk:?}: {}", out.content);
                    assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes, "{disk:?}");
                }
                Err(message) => {
                    assert!(guard.is_some_and(|guard| guard.content.starts_with(message)), "{disk:?}");
                    assert!(out.is_error && out.content.starts_with(message), "{disk:?}: {}", out.content);
                    assert_eq!(std::fs::read_to_string(&path).unwrap(), disk);
                }
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn reads_number_lines_without_the_bom_or_carriage_returns() {
        let dir = std::env::temp_dir().join(format!("read-lines-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let path = dir.join("lines.txt");
        std::fs::write(&path, "\u{feff}l1\r\nl2\r\nl3").unwrap();
        let whole = super::super::files::read(rt.clone(), json!({"file_path": path})).await;
        assert!(whole.content.starts_with("1\tl1\n2\tl2\n3\tl3"), "{}", whole.content);
        let file = &whole.result.as_ref().unwrap()["file"];
        assert_eq!((file["content"].as_str(), file["numLines"].as_i64(), file["totalLines"].as_i64()), (Some("l1\nl2\nl3"), Some(3), Some(3)));
        let part = super::super::files::read(rt.clone(), json!({"file_path": path, "offset": 2, "limit": 1})).await;
        assert!(part.content.starts_with("2\tl2"), "{}", part.content);
        let file = &part.result.as_ref().unwrap()["file"];
        assert_eq!((file["content"].as_str(), file["numLines"].as_i64(), file["startLine"].as_i64(), file["totalLines"].as_i64()), (Some("l2"), Some(1), Some(2), Some(3)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn saving_a_file_queues_its_folder_for_nested_instructions() {
        let dir = std::env::temp_dir().join(format!("nested-save-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let created = dir.join("sub").join("new.txt");
        let out = write(rt.clone(), json!({"file_path": created.to_string_lossy(), "content": "one\n"})).await;
        assert!(!out.is_error, "{}", out.content);
        assert!(crate::nested_memory::snapshot(&rt).contains(&created), "Write queues the saved file");

        let fresh = Arc::new(Runtime::for_test_session(&dir));
        fresh.mark_read(&created);
        let read = super::super::files::read(fresh.clone(), json!({"file_path": created.to_string_lossy()})).await;
        assert!(!read.is_error, "{}", read.content);
        crate::nested_memory::restore(&fresh, Vec::new());
        let out = edit(fresh.clone(), json!({"file_path": created.to_string_lossy(), "old_string": "one", "new_string": "two"})).await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(crate::nested_memory::snapshot(&fresh), vec![created.clone()], "Edit queues the saved file");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::model_reads_before_writing;

    #[test]
    fn only_older_models_must_read_before_overwriting() {
        for model in ["claude-opus-4-6", "claude-sonnet-4-5-20250929", "claude-sonnet-4-5[1m]", "claude-3-5-haiku-20241022"] {
            assert!(model_reads_before_writing(model), "{model}");
        }
        for model in ["claude-sonnet-4-6", "claude-opus-4-7", "claude-opus-5-5", "haiku", "sonnet", "claude-fable-5-2"] {
            assert!(!model_reads_before_writing(model), "{model}");
        }
    }
}
