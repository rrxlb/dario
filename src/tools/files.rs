use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{Runtime, ToolOutput};
use super::path_display::escape_controls;
use super::artifact_frame::{saved_pages, saved_read_framing, SavedReadFraming};

pub const READ_DESCRIPTION: &str = r#"Reads a file from the local filesystem. You can access any file directly by using this tool.
Assume this tool is able to read all files on the machine. If the User provides a path to a file assume that path is valid. It is okay to read a file that does not exist; an error will be returned.

Usage:
- The file_path parameter must be an absolute path, not a relative path
- By default, it reads up to 2000 lines starting from the beginning of the file
- When you already know which part of the file you need, only read that part. This can be important for larger files.
- Results are returned using cat -n format, with line numbers starting at 1
- This tool allows Claude Code to read images (eg PNG, JPG, etc). When reading an image file the contents are presented visually as Claude Code is a multimodal LLM.
- This tool can read PDF files (.pdf). For large PDFs (more than 10 pages), you MUST provide the pages parameter to read specific page ranges (e.g., pages: "1-5"). Reading a large PDF without the pages parameter will fail. Maximum 20 pages per request.
- This tool can read Jupyter notebooks (.ipynb files) and returns all cells with their outputs, combining code, text, and visualizations.
- You must Read a file before overwriting it with Write or editing it with Edit."#;

pub const READ_LINE_FORMAT: &str = "Results are returned using cat -n format, with line numbers starting at 1";

pub fn tab_read_sep() -> bool {
    crate::config::growthbook_pinned("tengu_tab_read_sep") == Some(Value::Bool(true))
}

pub const WRITE_DESCRIPTION: &str = r#"Writes a file to the local filesystem.

Usage:
- This tool will overwrite the existing file if there is one at the provided path.
- If this is an existing file, you MUST use the Read tool first to read the file's contents. This tool will fail if you did not read the file first.
- Prefer the Edit tool for modifying existing files - it is much faster and more reliable than writing the whole file.
- NEVER create documentation files (*.md) or README files unless explicitly requested by the User.
- Only use emojis if the user explicitly requests it. Avoid writing emojis to files unless asked."#;

pub const EDIT_DESCRIPTION: &str = r#"Performs exact string replacements in files.

Usage:
- You must use your `Read` tool at least once in the conversation before editing. This tool will error if you attempt an edit without reading the file.
- When editing text from Read tool output, ensure you preserve the exact indentation (tabs/spaces) as it appears AFTER the line number prefix. The line number prefix format is: line number + tab. Everything after that is the actual file content to match. Never include any part of the line number prefix in the old_string or new_string.
- ALWAYS prefer editing existing files in the codebase. NEVER write new files unless explicitly required.
- Only use emojis if the user explicitly requests it. Avoid adding emojis to files unless asked.
- Use `replace_all` for replacing and renaming strings across the file. This parameter is useful if you want to rename a variable for instance."#;

pub const NOTEBOOK_DESCRIPTION: &str = r#"Edits a Jupyter notebook (.ipynb) cell's source, type, or position.
- edit_mode "replace" replaces the cell source (default)
- edit_mode "insert" inserts a new cell after cell_id (or at the beginning when cell_id is omitted)
- edit_mode "delete" removes the cell
- cell_id refers to the notebook's cell id, or a numeric index when no id is present"#;

pub(super) fn missing_file_message() -> String {
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".into());
    format!("File does not exist. Note: your current working directory is {cwd}.")
}

pub(super) fn read_missing_message(path: &Path) -> String {
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".into());
    let mut message =
        format!("File does not exist. Note: your current working directory is {cwd}.");
    if let Some(alt) = misplaced_relative(path) {
        message.push_str(&format!(" Did you mean {alt}?"));
    } else if let Some(name) = similar_sibling(path) {
        message.push_str(&format!(" Did you mean {name}?"));
    }
    message
}

fn misplaced_relative(path: &Path) -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    let parent = cwd.parent()?;
    let dir = path.parent().unwrap_or(Path::new(""));
    let name = path.file_name()?;
    let real_dir = crate::platform::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let spelled = real_dir.join(name);
    let spelled_text = spelled.to_string_lossy();
    let parent_prefix = if parent == Path::new("/") {
        "/".to_string()
    } else {
        format!("{}/", parent.display())
    };
    if !spelled_text.starts_with(&parent_prefix)
        || spelled_text.starts_with(&format!("{}/", cwd.display()))
        || spelled_text == cwd.to_string_lossy()
    {
        return None;
    }
    let candidate = cwd.join(spelled.strip_prefix(parent).ok()?);
    candidate
        .exists()
        .then(|| candidate.display().to_string())
}

fn similar_sibling(path: &Path) -> Option<String> {
    let dir = path.parent()?;
    let requested = path.file_name()?.to_string_lossy().to_string();
    let stem = stem_of(&requested);
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        match extension_of(&name) {
            None => {}
            Some(ext) if ext.is_empty() || !plain_extension(ext) => continue,
            Some(_) => {}
        }
        if stem_of(&name) == stem && dir.join(&name) != path {
            return Some(name);
        }
    }
    None
}

fn extension_of(name: &str) -> Option<&str> {
    let idx = name.rfind('.')?;
    if idx == 0 {
        return None;
    }
    Some(&name[idx + 1..])
}

fn stem_of(name: &str) -> &str {
    match extension_of(name) {
        Some(ext) => &name[..name.len() - ext.len() - 1],
        None => name,
    }
}

fn plain_extension(ext: &str) -> bool {
    !ext.is_empty()
        && ext.chars().count() <= 32
        && ext.chars().all(|c| {
            c.is_alphabetic() || c.is_numeric() || matches!(c, '_' | '+' | '~' | '#' | '-')
        })
}

pub(crate) const READ_MAX_BYTES: u64 = 262_144;
const READ_MAX_TOKENS: i64 = 25_000;
const READ_STREAM_THRESHOLD: u64 = 10 * 1024 * 1024;
const READ_HARD_CAP: u64 = 134_217_728;

const PIPE_WRITER_WAIT: std::time::Duration = std::time::Duration::from_millis(20_000);
const PIPE_POLL: std::time::Duration = std::time::Duration::from_millis(1);
const PIPE_SLOW_POLL: std::time::Duration = std::time::Duration::from_millis(50);
const PIPE_FAST_POLLS: u32 = 30_000;
const NO_PIPE_WRITER: &str = "Nothing is writing to this pipe. Check that the app serving it is running and unlocked.";

#[derive(Debug)]
enum PipeRead {
    Done,
    TooLarge(u64),
    NoWriter,
    Failed(std::io::Error),
}

/// Reads a named pipe opened without blocking: until a writer appears it is
/// polled for up to `writer_wait`, then read until that writer closes it.
async fn read_pipe(file: &mut std::fs::File, bytes: &mut Vec<u8>, writer_wait: std::time::Duration) -> PipeRead {
    let started = std::time::Instant::now();
    let mut chunk = vec![0u8; 524_288];
    let mut writer_seen = false;
    let mut idle_polls = 0u32;
    loop {
        match std::io::Read::read(file, &mut chunk) {
            Ok(0) if writer_seen => return PipeRead::Done,
            Ok(0) => {
                if started.elapsed() >= writer_wait {
                    return PipeRead::NoWriter;
                }
                tokio::time::sleep(PIPE_POLL).await;
            }
            Ok(read) => {
                writer_seen = true;
                idle_polls = 0;
                bytes.extend_from_slice(&chunk[..read]);
                if bytes.len() as u64 > READ_HARD_CAP {
                    return PipeRead::TooLarge(bytes.len() as u64);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                writer_seen = true;
                idle_polls += 1;
                tokio::time::sleep(if idle_polls > PIPE_FAST_POLLS { PIPE_SLOW_POLL } else { PIPE_POLL }).await;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return PipeRead::Failed(error),
        }
    }
}

fn open_for_read(path: &Path, fifo: bool) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    if fifo {
        use std::os::unix::fs::OpenOptionsExt;
        return std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path);
    }
    #[cfg(not(unix))]
    let _ = fifo;
    std::fs::File::open(path)
}

fn too_large_message(total: u64) -> String {
    format!(
        "File content ({}) exceeds maximum allowed size ({}). Use offset and limit parameters to read specific portions of the file, or search for specific content instead of reading the whole file.",
        human_bytes(total),
        human_bytes(READ_HARD_CAP)
    )
}

fn read_capped(file: &mut std::fs::File, bytes: &mut Vec<u8>) -> std::io::Result<Option<u64>> {
    let mut chunk = vec![0u8; 524_288];
    loop {
        let read = match std::io::Read::read(file, &mut chunk) {
            Ok(0) => return Ok(None),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() as u64 > READ_HARD_CAP {
            return Ok(Some(bytes.len() as u64));
        }
    }
}

const TRUNCATED_VIEW: &str = "[Truncated: PARTIAL view \u{2014} ";
const READ_EMPTY: &str = "<system-reminder>Warning: the file exists but the contents are empty.</system-reminder>";

fn read_range(input: &Value) -> (i64, Option<i64>) {
    let offset = read_number(input.get("offset")).filter(|v| *v >= 0.0);
    let has_limit = input
        .get("limit")
        .map(|v| !v.is_null())
        .unwrap_or(false);
    let mut limit = read_number(input.get("limit")).filter(|v| *v > 0.0);
    if limit.is_none() && !has_limit {
        limit = read_number(input.get("length")).filter(|v| *v > 0.0);
    }
    let offset = offset.map(|v| v as i64).unwrap_or(1);
    (offset, limit.map(|v| v as i64))
}

fn read_number(value: Option<&Value>) -> Option<f64> {
    match value? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => {
            let text = s.trim();
            let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                text.parse::<f64>().ok()
            } else {
                None
            }
        }
        Value::Array(items) if items.len() == 1 => read_number(items.first()),
        _ => None,
    }
}

fn modified_ms(path: &Path) -> Option<i64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(modified.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis() as i64)
}

pub async fn read(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    read_with_pdf_artifacts(rt, input, true, None).await
}

pub(crate) async fn read_script(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    let Some(raw) = input.get("file_path").and_then(Value::as_str) else {
        return ToolOutput::err("file_path is required");
    };
    let path = rt.resolve_path(raw);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return ToolOutput::err_bare(read_missing_message(&path)),
        Err(error) => return ToolOutput::err_bare(format!("Could not read {}: {error}", path.display())),
    };
    rt.mark_read(&path);
    let mut output = ToolOutput::ok("");
    output.result = Some(json!({"type":"text","file":{"filePath":raw,"content":text}}));
    output
}

pub async fn read_without_pdf_artifacts(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    read_with_pdf_artifacts(rt, input, false, None).await
}

pub(crate) async fn read_for_mention(rt: Arc<Runtime>, input: Value) -> (ToolOutput, Option<SavedReadFraming>) {
    let mut framing = None;
    let output = read_with_pdf_artifacts(rt, input, true, Some(&mut framing)).await;
    (output, framing)
}

async fn read_with_pdf_artifacts(
    rt: Arc<Runtime>, input: Value, allow_pdf_artifacts: bool, mention_framing: Option<&mut Option<SavedReadFraming>>,
) -> ToolOutput {
    let session_id = match rt.current_conversation_id() {
        Ok(id) => id,
        Err(error) => return ToolOutput::err(format!("Could not obtain conversation ID: {error}")),
    };
    let Some(raw) = input.get("file_path").and_then(|v| v.as_str()) else {
        return ToolOutput::err("file_path is required");
    };
    let (offset, limit) = read_range(&input);
    let path = rt.resolve_path(raw);
    if let Some(reason) = crate::execution_policy::tool_refusal(&rt, &path) {
        return ToolOutput::err(reason);
    }
    crate::nested_memory::note_read(crate::nested_memory::key_of(&rt), &path);

    if let Some(kind) = super::device_paths::classify_spellings(&path) {
        return ToolOutput::err_bare(super::device_paths::refusal(kind, raw));
    }
    if !path.exists() {
        if std::fs::metadata(&path).err().and_then(|error| crate::platform::errno(&error)) == Some(libc::ELOOP) {
            return ToolOutput::err_bare(format!(
                "ELOOP: too many symbolic links encountered, open '{}'",
                path.display()
            ));
        }
        return ToolOutput::err_bare(read_missing_message(&path));
    }
    #[cfg(unix)]
    if std::fs::metadata(&path).is_ok_and(|meta| {
        use std::os::unix::fs::FileTypeExt;
        meta.file_type().is_socket()
    }) {
        return ToolOutput::err_bare("Not a regular file (device, FIFO, or socket)");
    }
    #[cfg(unix)]
    let fifo = std::fs::metadata(&path).is_ok_and(|meta| {
        use std::os::unix::fs::FileTypeExt;
        meta.file_type().is_fifo()
    });
    #[cfg(not(unix))]
    let fifo = false;
    if path.is_dir() {
        return ToolOutput::err_bare(format!(
            "EISDIR: illegal operation on a directory, read '{}'",
            path.display()
        ));
    }
    let mut file = match open_for_read(&path, fifo) {
        Ok(file) => file,
        Err(error) => return ToolOutput::err(format!("Could not read {}: {error}", path.display())),
    };
    #[cfg(unix)]
    if let Some(refusal) = crate::tools::bash::own_output_read_refusal(&path, &file) {
        return ToolOutput::err(refusal);
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let landed = opened_path(&file);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let landed = None::<PathBuf>;
    let before = saved_pages(&rt, &path, landed.as_deref());
    let mut bytes = Vec::new();
    if fifo {
        match read_pipe(&mut file, &mut bytes, PIPE_WRITER_WAIT).await {
            PipeRead::Done => {}
            PipeRead::TooLarge(total) => return ToolOutput::err_bare(too_large_message(total)),
            PipeRead::NoWriter => return ToolOutput::err(NO_PIPE_WRITER),
            PipeRead::Failed(error) => return ToolOutput::err(format!("Could not read {}: {error}", path.display())),
        }
    } else if file.metadata().is_ok_and(|meta| !meta.is_file()) {
        match read_capped(&mut file, &mut bytes) {
            Ok(None) => {}
            Ok(Some(total)) => return ToolOutput::err_bare(too_large_message(total)),
            Err(error) => return ToolOutput::err(format!("Could not read {}: {error}", path.display())),
        }
    } else if let Err(error) = std::io::Read::read_to_end(&mut file, &mut bytes) {
        return ToolOutput::err(format!("Could not read {}: {error}", path.display()));
    }
    drop(file);
    let media = if image_media_type(&path).is_some() || extensionless_image(&path, &bytes) {
        Some(read_image_output(&rt, &path, raw, &bytes))
    } else if super::pdf_read::is_pdf(&path) {
        Some(super::pdf_read::read(&rt, &session_id, &path, &bytes, &input, allow_pdf_artifacts).await)
    } else if is_notebook(&path) {
        let output = read_notebook_tool(&rt, raw, &bytes, offset, limit).await;
        if output.is_error {
            return output;
        }
        rt.record_read_state(
            &path,
            crate::tools::ReadState {
                timestamp_ms: modified_ms(&path).unwrap_or(0),
                offset: Some(offset),
                limit,
                is_partial_view: output.result.as_ref().is_some_and(|result| result["file"].get("part").is_some()),
                content_not_in_model_context: false,
            },
        );
        rt.mark_read(&path);
        Some(output)
    } else {
        None
    };
    if let Some(mut output) = media {
        if !output.is_error {
            let framing = saved_read_framing(&rt, &path, landed.as_deref(), before, &bytes);
            if let Some(slot) = mention_framing {
                *slot = framing;
            } else if let Some(frame) = framing {
                frame.wrap_media(&mut output);
            }
        }
        return output;
    }

    let opted_in = input
        .get("allow_large")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let shown = escape_controls(path.to_string_lossy().trim());
    let ctx = ReadCtx::of(&rt, opted_in);
    let selection = match select_text(&path, &bytes, offset, limit, &ctx) {
        Ok(selection) => selection,
        Err(message) => return ToolOutput::err_bare(message),
    };
    // Count the selected, unnumbered text. Only a genuinely partial read
    // should invalidate the model's whole-file view on subsequent edits.
    let count = if ctx.raised.is_none() {
        Some(file_token_count(&rt, selection.slice.content.as_str(), &selection.extension, ctx.max_tokens).await)
    } else {
        None
    };
    let read = match finish_text(selection, &ctx, &shown, count) {
        Ok(read) => read,
        Err(message) => return ToolOutput::err_bare(message),
    };
    // `read_truncation_notice`: a page that stopped at the token cap owes the
    // conversation the note that says so and how to go on.
    if let Some(banner) = read.banner.clone() {
        rt.context_room.post_notice(banner);
    }
    // A range mention doesn't show changes outside the excerpt. Don't let it
    // acknowledge a newer version of a file the model has already seen.
    let excerpt = offset > 1 || read.truncated || read.num_lines < read.total_lines;
    if !(mention_framing.is_some() && excerpt && rt.stamp_changed(&path)) {
        rt.record_read_state(
            &path,
            crate::tools::ReadState {
                timestamp_ms: modified_ms(&path).unwrap_or(0),
                offset: Some(offset),
                limit: if read.truncated { Some(read.num_lines) } else { limit },
                is_partial_view: read.truncated,
                content_not_in_model_context: false,
            },
        );
        let whole = !excerpt && limit.is_none_or(|limit| read.total_lines < limit);
        rt.mark_read_text(&path, whole.then_some(read.content.as_str()));
    }
    let handover = if super::artifact_handover::is_pending(&path) {
        let first_line = if offset == 0 { 0 } else { offset - 1 };
        let line_count = if read.truncated { read.num_lines - 1 } else { read.num_lines };
        Some(super::artifact_handover::on_read(
            &path,
            first_line.max(0) as usize,
            line_count.max(0) as usize,
            read.total_lines.max(0) as usize,
            modified_ms(&path).unwrap_or(0),
            &super::artifact_frame::Observer::of(&rt),
        ))
    } else {
        None
    };
    let framing = saved_read_framing(&rt, &path, landed.as_deref(), before, &bytes);
    let mut content = match framing {
        Some(frame) => frame.wrap(&read.render()),
        None => read.render(),
    };
    if let Some(slot) = mention_framing {
        *slot = framing;
    }
    if let Some(note) = read.note {
        content.push_str(&note);
    }
    if let Some(note) = handover.as_ref().and_then(|handover| handover.note.as_ref()) {
        content.push_str(&format!("\n\n{note}"));
    }
    let mut output = ToolOutput::ok(content);
    let mut file = serde_json::Map::new();
    file.insert("filePath".into(), json!(raw));
    file.insert("content".into(), Value::String(read.content));
    file.insert("numLines".into(), json!(read.num_lines));
    file.insert("startLine".into(), json!(read.start_line));
    file.insert("totalLines".into(), json!(read.total_lines));
    if read.truncated {
        file.insert("truncatedByTokenCap".into(), json!(true));
    }
    if let Some(kind) = read.not_text {
        file.insert("notText".into(), json!(kind.code()));
    }
    let mut result = json!({ "type": "text", "file": Value::Object(file) });
    if let Some((slug, ver)) = handover.and_then(|handover| handover.viewed) {
        result["artifactRead"] = json!({"slug": slug, "ver": ver});
    }
    output.result = Some(result);
    output
}

// Only a successful whole read still present on the selected branch can
// establish a baseline. Compare the actual rendered result, not just mtime.
pub(crate) fn restore_reads(rt: &Runtime, messages: &[crate::api::Message]) {
    use crate::api::ContentBlock;
    let mut results = std::collections::HashMap::new();
    let mut seen = std::collections::HashSet::new();
    for message in messages.iter().rev() {
        for block in message.content.iter().rev() {
            match block {
                ContentBlock::ToolResult { tool_use_id, content, is_error } if message.role == "user" && *is_error != Some(true) => {
                    if let Some(text) = content.as_str() {
                        results.insert(tool_use_id.as_str(), text);
                    }
                }
                ContentBlock::ToolUse { id, name, input } if message.role == "assistant" && matches!(name.as_str(), "Read" | "Write" | "Edit") => {
                    let Some(text) = results.remove(id.as_str()) else { continue };
                    let Some(raw) = input["file_path"].as_str() else { continue };
                    let path = rt.resolve_path(raw);
                    if !seen.insert(path.clone()) || name == "Edit" || (name == "Read" && read_range(input) != (1, None)) {
                        continue;
                    }
                    let Ok(actual) = crate::platform::canonicalize(&path) else { continue };
                    let allowed = |target: &Path| {
                        let read = json!({"file_path": target});
                        rt.policy.lock().is_ok_and(|policy| matches!(policy.judge_at(&rt.cwd(), "Read", &read), crate::permissions::Verdict::Allow(_)))
                            && super::read_guard(rt, "Read", &read).is_none()
                    };
                    if !allowed(&path) || (actual != path && !allowed(&actual)) { continue; }
                    let Ok(meta) = std::fs::metadata(&actual) else { continue };
                    if !meta.is_file() || meta.len() > READ_MAX_BYTES { continue; }
                    let Some(time) = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()) else { continue };
                    let Some(bytes) = read_landed_file(&path, &actual) else { continue };
                    let Ok(current) = read_text_file(&path, &bytes, 1, None, &ReadCtx::plain(), "") else { continue };
                    if current.truncated || current.not_text.is_some() { continue; }
                    let matches = if name == "Write" { input["content"].as_str() == Some(current.content.as_str()) } else { current.render() == text };
                    if !matches { continue; }
                    rt.read_files.lock().unwrap().insert(super::normalize(&path), super::FileStamp {
                        modified_nanos: time.as_nanos(), len: meta.len(), digest: Some(super::FileStamp::digest(&current.content)),
                    });
                    rt.record_read_state(&path, super::ReadState {
                        timestamp_ms: time.as_millis() as i64, offset: Some(1), limit: None,
                        is_partial_view: false, content_not_in_model_context: false,
                    });
                }
                _ => {}
            }
        }
    }
}

pub(crate) fn reread_whole_text(path: &Path) -> Option<String> {
    let extension = path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase());
    if image_media_type(path).is_some() || super::pdf_read::is_pdf(path) || extension.as_deref() == Some("ipynb") {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if extensionless_image(path, &bytes) {
        return None;
    }
    let read = read_text_file(path, &bytes, 1, None, &ReadCtx::plain(), "").ok()?;
    (!read.truncated).then_some(read.content)
}

pub(crate) enum MentionRead {
    File(Value, Option<String>, Option<SavedReadFraming>, bool),
    Directory(String),
    TooLarge(u64),
    Media(crate::file_mentions::FileMention),
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn read_mention(
    rt: &Runtime,
    path: &Path,
    expected: &Path,
    range: Option<(i64, i64)>,
    budget: &mut u64,
) -> Option<MentionRead> {
    if crate::execution_policy::tool_refusal(rt, path).is_some() {
        return None;
    }
    use std::io::Read;
    use crate::platform::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new().read(true)
        .custom_flags(crate::platform::O_NONBLOCK | crate::platform::O_CLOEXEC)
        .open(path).ok()?;
    let metadata = file.metadata().ok()?;
    let image = image_media_type(path).is_some() || image_media_type(expected).is_some();
    let pdf = super::pdf_read::is_pdf(path) || super::pdf_read::is_pdf(expected);
    let notebook = is_notebook(path) || is_notebook(expected);
    let too_large = metadata.len() > crate::file_mentions::MAX_SIZE_BYTES;
    let directory = metadata.is_dir() && range.is_none();
    if !(metadata.is_file() || directory)
        || !directory && !pdf && !too_large && (*budget == 0 || metadata.len() > *budget || metadata.len() > READ_STREAM_THRESHOLD)
    {
        return None;
    }
    let actual = opened_path(&file)?;
    if actual != expected {
        return None;
    }
    let actual = actual.as_path();
    let inside = std::iter::once(rt.cwd()).chain(rt.additional_dirs.iter().cloned())
        .filter_map(|root| crate::platform::canonicalize(root).ok())
        .any(|root| actual.starts_with(root));
    let input = json!({"file_path": actual.to_string_lossy()});
    if !inside
        || !matches!(rt.policy.lock().ok()?.judge_at(&rt.cwd(), "Read", &input), crate::permissions::Verdict::Allow(_))
        || crate::tools::read_guard(rt, "Read", &input).is_some()
    {
        return None;
    }
    if directory {
        let listing = list_mention_directory(rt, &file, path, actual)?;
        checked_file_metadata(&file, path, actual, &metadata)?;
        if listing.len() as u64 > *budget {
            return None;
        }
        *budget -= listing.len() as u64;
        return Some(MentionRead::Directory(listing));
    }
    if pdf {
        return read_pdf_mention(rt, path, actual, &mut file, &metadata, budget).map(MentionRead::Media);
    }
    if (image || notebook) && too_large {
        return None;
    }
    let read = if too_large {
        None
    } else {
        let before = saved_pages(rt, path, Some(actual));
        let mut bytes = Vec::new();
        let result = (&mut file).take((*budget).min(metadata.len().saturating_add(1))).read_to_end(&mut bytes);
        *budget -= bytes.len() as u64;
        if result.is_err() || bytes.len() as u64 != metadata.len() {
            return None;
        }
        let framing = saved_read_framing(rt, path, Some(actual), before, &bytes);
        if notebook {
            let after = checked_file_metadata(&file, path, actual, &metadata)?;
            let output = read_notebook_output(&path.to_string_lossy(), &bytes);
            let attached = crate::file_mentions::media_attachment(rt, path, Some(actual), output, framing)?;
            let modified = after.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
            rt.read_files.lock().ok()?.insert(crate::tools::normalize(path), crate::tools::FileStamp {
                modified_nanos: modified.as_nanos(),
                len: after.len(),
                digest: None,
            });
            rt.record_read_state(path, crate::tools::ReadState {
                timestamp_ms: modified.as_millis() as i64,
                offset: Some(1), limit: None, is_partial_view: false, content_not_in_model_context: false,
            });
            return Some(MentionRead::Media(attached));
        }
        if image || extensionless_image(path, &bytes) {
            if metadata.len() > crate::file_mentions::MAX_SIZE_BYTES {
                return None;
            }
            checked_file_metadata(&file, path, actual, &metadata)?;
            let output = read_image_output(rt, path, &path.to_string_lossy(), &bytes);
            return crate::file_mentions::media_attachment(rt, path, Some(actual), output, framing).map(MentionRead::Media);
        }
        let (start, limit) = match range {
            Some((start, end)) => (start, Some(end.checked_sub(start)?.checked_add(1)?)),
            None => (1, None),
        };
        let ctx = ReadCtx::plain();
        match read_text_file(path, &bytes, start, limit, &ctx, "") {
            Ok(read) if !read.truncated => Some((read, start, limit, framing, false)),
            Err(error) if !error.contains("exceeds maximum allowed tokens") => return None,
            _ => {
                let limit = Some(crate::file_mentions::FIRST_LINES);
                read_text_file(path, &bytes, start, limit, &ctx, "").ok().map(|read| (read, start, limit, framing, true))
            }
        }
    };
    let after = checked_file_metadata(&file, path, actual, &metadata)?;
    let Some((read, start, limit, framing, truncated)) = read else {
        return Some(MentionRead::TooLarge(after.len()));
    };
    let modified = after.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
    let already_attached = range.is_none() && !read.truncated && rt.read_state(path).is_some_and(|state| {
        state.timestamp_ms == modified.as_millis() as i64
            && state.offset.unwrap_or(1) <= 1
            && !state.is_partial_view
            && !state.content_not_in_model_context
            && state.limit.is_none_or(|limit| !read.content.is_empty() && read.total_lines < limit)
    });
    let excerpt = start > 1 || truncated || read.num_lines < read.total_lines;
    if !(excerpt && rt.stamp_changed(path)) {
        rt.read_files.lock().ok()?.insert(crate::tools::normalize(path), crate::tools::FileStamp {
            modified_nanos: modified.as_nanos(),
            len: after.len(),
            digest: (!excerpt && limit.is_none_or(|limit| read.total_lines < limit)).then(|| super::FileStamp::digest(&read.content)),
        });
        rt.record_read_state(path, crate::tools::ReadState {
            timestamp_ms: modified.as_millis() as i64,
            offset: Some(start),
            limit,
            is_partial_view: truncated,
            content_not_in_model_context: false,
        });
    }
    let rendered = (!already_attached).then(|| {
        let mut rendered = match framing {
            Some(frame) => frame.wrap(&read.render()),
            None => read.render(),
        };
        if let Some(note) = &read.note {
            rendered.push_str(note);
        }
        rendered
    });
    let mut file = json!({
        "filePath": path.to_string_lossy(),
        "content": read.content,
        "numLines": read.num_lines,
        "startLine": read.start_line,
        "totalLines": read.total_lines,
    });
    if let Some(kind) = read.not_text {
        file["notText"] = json!(kind.code());
    }
    Some(MentionRead::File(json!({"type": "text", "file": file}), rendered, framing, truncated))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_pdf_mention(
    rt: &Runtime, path: &Path, actual: &Path, file: &mut std::fs::File, metadata: &std::fs::Metadata, budget: &mut u64,
) -> Option<crate::file_mentions::FileMention> {
    use std::io::Read;
    let size = metadata.len();
    let mut header = [0; 5];
    if *budget < header.len() as u64 || size < header.len() as u64 {
        return None;
    }
    let full = size <= *budget;
    file.read_exact(&mut header).ok()?;
    *budget -= header.len() as u64;
    if &header != b"%PDF-" {
        return None;
    }
    let mut bytes = Vec::new();
    if full {
        bytes.extend_from_slice(&header);
        let remaining = size - header.len() as u64;
        let result = (&mut *file).take(remaining.saturating_add(1).min(*budget)).read_to_end(&mut bytes);
        *budget -= bytes.len() as u64 - header.len() as u64;
        if result.is_err() || bytes.len() as u64 != size {
            return None;
        }
    }
    checked_file_metadata(file, path, actual, metadata)?;
    let handle = tokio::runtime::Handle::try_current().ok()?;
    tokio::task::block_in_place(|| handle.block_on(super::pdf_read::mention_attachment(rt, path, &bytes, size)))
}

#[cfg(target_os = "macos")]
fn opened_path(file: &std::fs::File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let mut buffer = [0u8; libc::PATH_MAX as usize];
    // SAFETY: file owns a live descriptor and buffer has PATH_MAX writable bytes.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buffer.as_mut_ptr()) } != 0 {
        return None;
    }
    let end = buffer.iter().position(|byte| *byte == 0)?;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(&buffer[..end])))
}

#[cfg(target_os = "linux")]
fn opened_path(file: &std::fs::File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn read_landed_file(path: &Path, expected: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    use crate::platform::OpenOptionsExt;

    if [path, expected].iter().any(|path| super::device_paths::classify(&path.to_string_lossy()).is_some()) {
        return None;
    }
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK | crate::platform::O_CLOEXEC)
        .open(expected).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || opened_path(&file)? != expected {
        return None;
    }
    let mut bytes = Vec::new();
    (&file).take(metadata.len().saturating_add(1)).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 != metadata.len() {
        return None;
    }
    checked_file_metadata(&file, path, expected, &metadata)?;
    Some(bytes)
}

#[cfg(windows)]
pub(crate) fn read_landed_file(path: &Path, expected: &Path) -> Option<Vec<u8>> {
    use crate::platform::{at, fstat, stat, MetadataExt};
    use std::io::Read;
    use std::os::windows::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    if [path, expected].iter().any(|p| super::device_paths::classify(&p.to_string_lossy()).is_some()) {
        return None;
    }
    let file = at::open_nofollow(expected).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.len() > READ_MAX_BYTES || at::display_path_of(&file).ok()? != expected {
        return None;
    }
    let before = fstat(&file).ok()?;
    let mut bytes = Vec::new();
    (&file).take(meta.len() + 1).read_to_end(&mut bytes).ok()?;
    let same = |now: crate::platform::Stat| {
        before.ino() != 0 && before.dev() == now.dev() && before.ino() == now.ino()
            && before.size() == now.size() && before.mtime() == now.mtime()
            && before.mtime_nsec() == now.mtime_nsec()
    };
    (bytes.len() as u64 == meta.len() && same(fstat(&file).ok()?) && same(stat(path).ok()?)
        && crate::platform::canonicalize(path).ok()? == expected).then_some(bytes)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub(crate) fn read_landed_file(_path: &Path, _expected: &Path) -> Option<Vec<u8>> {
    None
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn checked_file_metadata(file: &std::fs::File, path: &Path, actual: &Path, baseline: &std::fs::Metadata) -> Option<std::fs::Metadata> {
    use std::os::unix::fs::MetadataExt;
    let after = file.metadata().ok()?;
    let same = |lhs: &std::fs::Metadata, rhs: &std::fs::Metadata| {
        lhs.dev() == rhs.dev() && lhs.ino() == rhs.ino() && lhs.len() == rhs.len()
            && lhs.modified().ok().zip(rhs.modified().ok()).is_some_and(|(a, b)| a == b)
    };
    (same(&after, baseline) && same(&std::fs::metadata(path).ok()?, &after)
        && crate::platform::canonicalize(path).ok()? == actual).then_some(after)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn list_mention_directory(rt: &Runtime, file: &std::fs::File, lexical: &Path, actual: &Path) -> Option<String> {
    use std::ffi::{CStr, OsStr};
    use std::fmt::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    const INSPECT_LIMIT: usize = 10_000;
    const DISPLAY_LIMIT: usize = 1_000;
    struct DirectoryStream(*mut libc::DIR);
    impl Drop for DirectoryStream {
        fn drop(&mut self) {
            // SAFETY: this owns the live stream returned by fdopendir.
            unsafe { libc::closedir(self.0); }
        }
    }
    // SAFETY: file holds a live descriptor; fdopendir takes the duplicate on success only.
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 { return None; }
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        unsafe { libc::close(fd); }
        return None;
    }
    let stream = DirectoryStream(stream);
    #[cfg(target_os = "macos")]
    let errno = unsafe { libc::__error() };
    #[cfg(target_os = "linux")]
    let errno = unsafe { libc::__errno_location() };
    let cwd = rt.cwd();
    let roots: Vec<_> = std::iter::once(&cwd).chain(&rt.additional_dirs)
        .filter_map(|root| crate::platform::canonicalize(root).ok()).collect();
    let allows = |path: &Path| rt.policy.lock().ok().is_some_and(|policy| {
        matches!(policy.judge_at(&cwd, "Read", &json!({"file_path": path.to_string_lossy()})), crate::permissions::Verdict::Allow(_))
    });
    let mut listing = String::new();
    let mut inspected = 0;
    let mut shown = 0;
    let mut omitted = 0;
    loop {
        // SAFETY: errno and the entry belong to this thread and stream. The name is used before the next call.
        unsafe { *errno = 0; }
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            if unsafe { *errno } != 0 { return None; }
            break;
        }
        let entry = unsafe { &*entry };
        let bytes = unsafe { CStr::from_ptr(entry.d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." { continue; }
        if inspected >= INSPECT_LIMIT || shown >= DISPLAY_LIMIT {
            omitted += 1;
            continue;
        }
        inspected += 1;
        let name = OsStr::from_bytes(bytes);
        let entry_path = actual.join(name);
        if !allows(&lexical.join(name)) || lexical != actual && !allows(&entry_path) {
            continue;
        }
        if !matches!(entry.d_type, libc::DT_REG | libc::DT_DIR) {
            let Ok(resolved) = crate::platform::canonicalize(&entry_path) else { continue };
            if !roots.iter().any(|root| resolved.starts_with(root))
                || !allows(&resolved)
                || !std::fs::metadata(&resolved).is_ok_and(|metadata| metadata.is_file() || metadata.is_dir())
            {
                continue;
            }
        }
        if shown > 0 { listing.push('\n'); }
        listing.push_str(&name.to_string_lossy());
        shown += 1;
    }
    if omitted > 0 {
        if shown > 0 { listing.push('\n'); }
        let _ = write!(listing, "\u{2026} and {omitted} more entries");
    }
    Some(listing)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn read_mention(_rt: &Runtime, _path: &Path, _expected: &Path, _range: Option<(i64, i64)>, _budget: &mut u64) -> Option<MentionRead> {
    None
}

struct TextRead {
    content: String,
    num_lines: i64,
    start_line: i64,
    total_lines: i64,
    truncated: bool,
    note: Option<String>,
    banner: Option<String>,
    /// Why Edit and Write would refuse the file; files of 10 MB or more go
    /// unchecked.
    not_text: Option<super::file_io::NotText>,
}

struct ReadCtx<'a> {
    room: Option<&'a super::context_room::Slot>,
    opted_in: bool,
    raised: Option<super::context_room::Raised>,
    max_bytes: u64,
    max_tokens: i64,
}

impl<'a> ReadCtx<'a> {
    fn plain() -> Self {
        Self { room: None, opted_in: false, raised: None, max_bytes: READ_MAX_BYTES, max_tokens: read_max_tokens() }
    }

    fn of(rt: &'a Runtime, opted_in: bool) -> Self {
        let max_tokens = read_max_tokens();
        let raised = if opted_in { rt.context_room.offer(READ_MAX_BYTES, max_tokens).raised } else { None };
        Self { room: Some(&rt.context_room), opted_in, raised, max_bytes: READ_MAX_BYTES, max_tokens }
    }

    fn hint(&self, bytes: Option<u64>, tokens: Option<u64>) -> &'static str {
        let offer = self.room.map_or(
            super::context_room::Offer { room_tokens: None, raised: None },
            |room| room.offer(self.max_bytes, self.max_tokens),
        );
        super::context_room::hint(&offer, self.opted_in, bytes, tokens)
    }
}

impl TextRead {
    fn render(&self) -> String {
        render_text(&self.content, self.start_line, self.num_lines, self.total_lines)
    }
}

fn render_text(content: &str, start: i64, lines: i64, total: i64) -> String {
    if !content.is_empty() {
        return number_lines(content, start);
    }
    if lines >= 1 && total > 1 {
        return format!("{start}\t");
    }
    if lines >= 1 || total == 0 {
        return READ_EMPTY.to_string();
    }
    format!("<system-reminder>Warning: the file exists but is shorter than the provided offset ({start}). The file has {total} lines.</system-reminder>")
}

/// Render validated plugin data without opening any plugin-supplied path.
pub(crate) fn render_read_result(value: Value) -> ToolOutput {
    let file = &value["file"];
    let path = file["filePath"].as_str().unwrap_or_default();
    let size = || human_bytes(file["originalSize"].as_u64().unwrap_or_default());
    let mut output = match value["type"].as_str().unwrap() {
        "text" => {
            use super::file_io::NotText::*;
            let n = |key: &str| file[key].as_f64().unwrap() as i64;
            let mut text = render_text(file["content"].as_str().unwrap(), n("startLine"), n("numLines"), n("totalLines"));
            if let Some(code) = file["notText"].as_str() {
                if let Some(kind) = [Utf16Be, Utf32Le, NotUtf8, Nul, Utf16LeOddLength].into_iter().find(|kind| kind.code() == code) {
                    text.push_str(&super::file_io::read_note(kind));
                }
            }
            ToolOutput::ok(text)
        }
        "image" => {
            let mut output = ToolOutput::ok("Read image");
            output.blocks = Some(json!([{"type":"image","source":{"type":"base64","data":file["base64"],"media_type":file["type"]}}]));
            output
        }
        "pdf" => {
            let mut output = ToolOutput::ok(format!("PDF file read: {path} ({})", size()));
            output.blocks = Some(json!([
                {"type":"text","text":output.content},
                {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":file["base64"]}}
            ]));
            output
        }
        "parts" => ToolOutput::ok(format!("PDF pages extracted: {} page(s) from {path} ({})", file["count"], size())),
        "notebook" => {
            let mut blocks = Vec::new();
            for cell in file["cells"].as_array().unwrap() {
                append_notebook_cell(&mut blocks, cell);
            }
            let text = blocks.iter().filter_map(|block| block["text"].as_str()).collect::<Vec<_>>().join("\n");
            let mut output = ToolOutput::ok(text);
            output.blocks = Some(Value::Array(blocks));
            output
        }
        _ => unreachable!(),
    };
    output.result = Some(value);
    output
}

fn number_lines(content: &str, start: i64) -> String {
    let separator = if tab_read_sep() && (content.starts_with('\t') || content.contains("\n\t")) { b':' } else { b'\t' };
    let mut out = Vec::with_capacity(content.len() + content.len() / 8 + 16);
    let mut number = start;
    let mut digits = [0u8; 20];
    let mut push_line = |out: &mut Vec<u8>, line: &[u8]| {
        // The line number in decimal, as `format!("{number}")` writes it.
        let mut at = digits.len();
        let mut value = number.unsigned_abs();
        loop {
            at -= 1;
            digits[at] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        if number < 0 {
            out.push(b'-');
        }
        out.extend_from_slice(&digits[at..]);
        out.push(separator);
        out.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
        number += 1;
    };
    let bytes = content.as_bytes();
    let mut from = 0;
    for at in memchr::memchr_iter(b'\n', bytes) {
        push_line(&mut out, &bytes[from..at]);
        out.push(b'\n');
        from = at + 1;
    }
    push_line(&mut out, &bytes[from..]);
    // Whole lines of valid UTF-8, split at ASCII bytes, with ASCII added.
    String::from_utf8(out).expect("numbered lines stay UTF-8")
}

fn read_text_file(
    path: &Path,
    bytes: &[u8],
    offset: i64,
    limit: Option<i64>,
    ctx: &ReadCtx<'_>,
    shown: &str,
) -> Result<TextRead, String> {
    finish_text(select_text(path, bytes, offset, limit, ctx)?, ctx, shown, None)
}

struct TextSelection {
    slice: Slice,
    extension: String,
    offset: i64,
    whole_file: bool,
    not_text: Option<super::file_io::NotText>,
    streamed: bool,
}

fn select_text(
    path: &Path,
    bytes: &[u8],
    offset: i64,
    limit: Option<i64>,
    ctx: &ReadCtx<'_>,
) -> Result<TextSelection, String> {
    let size = bytes.len() as u64;
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let (text, not_text) = decode_text(bytes);
    let at = if offset == 0 { 0 } else { offset - 1 };
    let whole_file = offset <= 1 && limit.is_none();
    let max_bytes = ctx.raised.map_or(ctx.max_bytes, |raised| raised.max_size_bytes);
    if limit.is_none() && size < READ_STREAM_THRESHOLD && size > max_bytes {
        return Err(format!(
            "File content ({}) exceeds maximum allowed size ({}). Use offset and limit parameters to read specific portions of the file, or search for specific content instead of reading the whole file.{}",
            human_bytes(size),
            human_bytes(max_bytes),
            ctx.hint(Some(size), None)
        ));
    }

    // A ranged read may select as much as 128 bytes a token of the cap, or
    // what the raised size allows.
    let selected_cap = (ctx.max_tokens.max(0) as u64)
        .saturating_mul(128)
        .max(ctx.raised.map_or(0, |raised| raised.max_size_bytes)) as i64;
    let max_selected = (limit.is_some() && size as i64 > selected_cap).then_some(selected_cap);
    let streamed = size >= READ_STREAM_THRESHOLD;
    let slice = slice_text(&text, at, limit, max_selected, !streamed).map_err(|selected| {
        format!(
            "The requested line range contains over {} of text, more than a read can return. Use a smaller limit \u{2014} or, if a single line is this large, no limit will fit it: search for specific content instead.{}",
            human_bytes(selected as u64),
            ctx.hint(Some(selected as u64), None)
        )
    })?;

    Ok(TextSelection { slice, extension, offset, whole_file, not_text, streamed })
}

fn finish_text(selection: TextSelection, ctx: &ReadCtx<'_>, shown: &str, count: Option<i64>) -> Result<TextRead, String> {
    let TextSelection { slice, extension, offset, whole_file, not_text, streamed } = selection;
    let max_tokens = ctx.raised.map_or(ctx.max_tokens, |raised| raised.max_tokens as i64);
    let mut content = slice.content;
    let mut num_lines = slice.line_count;
    let total_lines = slice.total_lines;
    let mut truncated = false;
    let mut start_line = offset;
    let mut banner = None;

    let verdict = if ctx.raised.is_some() {
        check_tokens_raised(&number_lines(&content, offset.max(1)), &extension, max_tokens, whole_file).and_then(|counted| {
            if let Some(tokens) = counted {
                let limit = ctx.room.and_then(|room| room.offer(ctx.max_bytes, ctx.max_tokens).raised).map_or(ctx.max_tokens, |raised| raised.max_tokens as i64);
                if tokens > limit {
                    return Err(TokenExceeded { count: tokens, max: limit });
                }
                if let Some(room) = ctx.room {
                    room.claim(tokens as u64);
                }
            }
            Ok(())
        })
    } else {
        let count = count.unwrap_or_else(|| estimate_tokens(&content, &extension));
        if count > max_tokens {
            Err(TokenExceeded { count, max: max_tokens })
        } else {
            Ok(())
        }
    };
    match verdict {
        Ok(()) => {}
        Err(exceeded) if whole_file => {
            let length = utf16_len(&content);
            let capped = truncate_to_cap(&content, ctx.max_tokens, exceeded.count);
            content = capped.content;
            num_lines = capped.lines;
            truncated = true;
            start_line = offset.max(1);
            let why = if ctx.raised.is_some() && exceeded.max > ctx.max_tokens {
                format!("allow_large had room for {} tokens this turn", exceeded.max)
            } else {
                format!("cap {}", ctx.max_tokens)
            };
            let hint = ctx.hint(None, Some(exceeded.count.max(0) as u64));
            banner = Some(if !capped.by_chars && num_lines < total_lines {
                format!(
                    "{TRUNCATED_VIEW}{shown}: showing lines 1-{num_lines} of {total_lines} total ({} tokens, {why}). Call Read with offset={} limit={num_lines} for the next page, or Grep to find a specific section.{hint} Do NOT answer from this page alone if the answer may be further in the file.]",
                    exceeded.count,
                    num_lines + 1
                )
            } else {
                format!(
                    "{TRUNCATED_VIEW}{shown}: showing the first {} of {length} characters ({} tokens, {why}); this file has very long lines and cannot be paginated by line. Use Grep to find a specific section, or Read with offset/limit to page through it.{hint} Do NOT answer from this excerpt alone if the answer may be elsewhere in the file.]",
                    utf16_len(&content),
                    exceeded.count
                )
            });
        }
        Err(exceeded) => {
            return Err(format!(
                "File content ({} tokens) exceeds maximum allowed tokens ({}). Use offset and limit parameters to read specific portions of the file, or search for specific content instead of reading the whole file.{}",
                exceeded.count,
                exceeded.max,
                ctx.hint(None, Some(exceeded.count.max(0) as u64))
            ));
        }
    }
    let note = not_text.map(super::file_io::read_note);
    Ok(TextRead {
        content,
        num_lines,
        start_line,
        total_lines,
        truncated,
        note,
        banner,
        not_text: not_text.filter(|_| !streamed),
    })
}

pub(super) fn read_max_tokens() -> i64 {
    crate::env_registry::env_int("CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS")
        .filter(|tokens| *tokens > 0)
        .unwrap_or(READ_MAX_TOKENS)
}

fn decode_text(bytes: &[u8]) -> (std::borrow::Cow<'_, str>, Option<super::file_io::NotText>) {
    let (text, _, not_text) = super::file_io::decode_view(bytes);
    (text, not_text)
}

struct Slice {
    content: String,
    line_count: i64,
    total_lines: i64,
}

fn slice_text(
    text: &str,
    at: i64,
    limit: Option<i64>,
    max_selected: Option<i64>,
    fast_path: bool,
) -> Result<Slice, i64> {
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    // Every line counts, the segment after the last LF included.
    let total = memchr::memchr_iter(b'\n', body.as_bytes()).count() as i64 + 1;
    if fast_path && at == 0 && limit.is_none() && max_selected.is_none() {
        // CRLF folds to LF (the LF count stays), then one trailing CR goes.
        let mut normalized = super::file_io::lf_text(body).into_owned();
        if normalized.ends_with('\r') {
            normalized.pop();
        }
        return Ok(Slice {
            content: normalized,
            line_count: total,
            total_lines: total,
        });
    }
    let end = limit.map(|l| at + l).unwrap_or(i64::MAX);
    let mut lines: Vec<&str> = Vec::new();
    let mut selected_bytes: i64 = 0;
    if at < total {
        let window = line_start(body.as_bytes(), at as usize);
        let mut breaks = memchr::memchr_iter(b'\n', &body.as_bytes()[window..]).map(|found| window + found);
        let mut cursor = window;
        for _ in at..end.min(total) {
            let stop = breaks.next().unwrap_or(body.len());
            select_line(&mut lines, &mut selected_bytes, strip_cr(&body[cursor..stop]), max_selected)?;
            cursor = stop + 1;
        }
    }
    Ok(Slice {
        content: lines.join("\n"),
        line_count: lines.len() as i64,
        total_lines: total,
    })
}

/// Byte offset where line `line` (0-based) starts; `line` is below the line
/// count. Whole 4 KiB blocks are counted with SIMD, then the last is walked.
fn line_start(bytes: &[u8], line: usize) -> usize {
    if line == 0 {
        return 0;
    }
    const BLOCK: usize = 4096;
    let mut seen = 0usize;
    let mut base = 0usize;
    while base < bytes.len() {
        let block = &bytes[base..bytes.len().min(base + BLOCK)];
        let count = memchr::memchr_iter(b'\n', block).count();
        if seen + count >= line {
            let found = memchr::memchr_iter(b'\n', block).nth(line - seen - 1).expect("the block holds that line break");
            return base + found + 1;
        }
        seen += count;
        base += block.len();
    }
    bytes.len()
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn select_line<'a>(
    lines: &mut Vec<&'a str>,
    selected_bytes: &mut i64,
    line: &'a str,
    max_selected: Option<i64>,
) -> Result<(), i64> {
    if let Some(max) = max_selected {
        let separator = if lines.is_empty() { 0 } else { 1 };
        let total = *selected_bytes + separator + line.len() as i64;
        if total > max {
            return Err(total);
        }
        *selected_bytes = total;
    }
    lines.push(line);
    Ok(())
}

struct TokenExceeded {
    count: i64,
    max: i64,
}

fn utf16_len(text: &str) -> i64 {
    super::file_io::utf16_units(text) as i64
}

fn estimate_tokens(content: &str, extension: &str) -> i64 {
    let units = utf16_len(content);
    let divisor = match extension {
        "json" | "jsonl" | "jsonc" => 2.0,
        _ => 4.0,
    };
    (units as f64 / divisor).round() as i64
}

async fn file_token_count(rt: &Runtime, content: impl AsRef<str> + Into<String>, extension: &str, max: i64) -> i64 {
    let estimate = estimate_tokens(content.as_ref(), extension);
    if estimate <= max / 4 || content.as_ref().len() as i64 > max.saturating_mul(128) {
        return estimate;
    }
    let model = rt.model.lock().unwrap_or_else(|error| error.into_inner()).clone();
    let measured = rt.api.count_file_tokens(&model, content.into()).await;
    measured.and_then(|value| i64::try_from(value).ok()).unwrap_or(estimate)
}

fn check_tokens_raised(
    numbered: &str,
    extension: &str,
    max_tokens: i64,
    whole_file: bool,
) -> Result<Option<i64>, TokenExceeded> {
    let estimate = estimate_tokens(numbered, extension);
    let counted = if estimate == 0 { 0 } else { estimate.max((numbered.len() as f64 / 2.0).ceil() as i64) };
    if counted == 0 || (counted as f64) <= max_tokens as f64 / 4.0 {
        return Ok((counted != 0).then_some(counted));
    }
    if (!whole_file && utf16_len(numbered) > max_tokens * 128) || counted > max_tokens {
        return Err(TokenExceeded { count: counted, max: max_tokens });
    }
    Ok(Some(counted))
}

struct Capped {
    content: String,
    lines: i64,
    by_chars: bool,
}

fn truncate_to_cap(content: &str, cap: i64, token_count: i64) -> Capped {
    let cap_f = cap as f64;
    let token_f = token_count.max(1) as f64;
    let ratio = (utf16_len(content) as f64 / token_f).max(0.5);
    let estimate = |text: &str| utf16_len(text) as f64 / ratio;
    let lines: Vec<&str> = content.split('\n').collect();
    let initial = (lines.len() as f64 * cap_f / token_f * 0.85).floor();
    let mut count = initial.max(1.0).min(lines.len() as f64) as i64;
    let mut kept = lines[..count as usize].join("\n");
    for _ in 0..6 {
        if estimate(&kept) <= cap_f || count <= 1 {
            break;
        }
        count = ((count as f64) * 0.7).floor().max(1.0) as i64;
        kept = lines[..count as usize].join("\n");
    }
    if estimate(&kept) > cap_f || kept.trim().is_empty() {
        let mut take = (cap_f * ratio * 0.85).floor().max(1.0) as i64;
        for _ in 0..6 {
            kept = utf16_prefix(content, take);
            if estimate(&kept) <= cap_f {
                break;
            }
            take = ((take as f64) * 0.7).floor().max(1.0) as i64;
        }
        let mut units: Vec<u16> = kept.encode_utf16().collect();
        if units.last().map(|u| (0xD800..=0xDBFF).contains(u)).unwrap_or(false) {
            units.pop();
            kept = String::from_utf16_lossy(&units);
        }
        let lines = kept.matches('\n').count() as i64 + 1;
        return Capped { content: kept, lines, by_chars: true };
    }
    Capped { content: kept, lines: count, by_chars: false }
}

fn utf16_prefix(text: &str, take: i64) -> String {
    let units: Vec<u16> = text.encode_utf16().take(take.max(0) as usize).collect();
    String::from_utf16_lossy(&units)
}

pub(crate) fn human_bytes(bytes: u64) -> String {
    let kib = bytes as f64 / 1024.0;
    if kib < 1.0 {
        return format!("{bytes} bytes");
    }
    let mut value = kib;
    for unit in ["KB", "MB", "GB"] {
        let tenths = (value * 10.0).round() as u64;
        if tenths < 10240 || unit == "GB" {
            return if tenths % 10 == 0 {
                format!("{}{unit}", tenths / 10)
            } else {
                format!("{}.{}{unit}", tenths / 10, tenths % 10)
            };
        }
        value /= 1024.0;
    }
    unreachable!()
}

fn read_image_output(rt: &Runtime, path: &Path, raw: &str, bytes: &[u8]) -> ToolOutput {
    if bytes.is_empty() {
        return ToolOutput::err_bare(format!("Image file is empty: {}", path.display()));
    }
    if crate::image_input::sniff(bytes).is_none() {
        return ToolOutput::err_bare(format!(
            "File has an image extension but its content is not a valid PNG/JPEG/GIF/WebP. Detected: {}. This usually means a download saved an error/login page instead of the image. Use `file \"{}\"` to confirm, or read it as text with Bash (e.g. `head -c 500`).",
            crate::image_input::describe_bytes(bytes),
            path.display()
        ));
    }
    let limits = crate::image_input::limits_for(&rt.model.lock().unwrap_or_else(|error| error.into_inner()));
    let shown = path.display().to_string();
    let image = match crate::image_input::read_image(bytes, &limits, read_max_tokens().max(0) as u64, &shown) {
        Ok(image) => image,
        Err(message) => return ToolOutput::err_bare(message),
    };
    let data = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &image.bytes);
    if !crate::code_mode::defer_image_check(&shown) {
        if let Some(refusal) = rt.media_limits.check(&shown, &data) {
            return ToolOutput::err_bare(refusal);
        }
    }
    let media_type = format!("image/{}", image.subtype);
    let (width, height) = image.dimensions
        .map(|size| (size.original_width, size.original_height))
        .or_else(|| crate::image_input::header_dimensions(bytes))
        .unwrap_or((0, 0));
    let mut output = ToolOutput::ok(format!("Read image {raw} ({width}x{height})"));
    output.blocks = Some(json!([{
        "type": "image",
        "source": { "type": "base64", "data": data, "media_type": media_type },
    }]));
    let mut file = json!({"base64": data, "type": media_type, "originalSize": bytes.len()});
    if let Some(size) = image.dimensions {
        file["dimensions"] = json!({
            "originalWidth": size.original_width,
            "originalHeight": size.original_height,
            "displayWidth": size.display_width,
            "displayHeight": size.display_height,
        });
    }
    output.result = Some(json!({"type": "image", "file": file}));
    output
}

fn image_media_type(path: &Path) -> Option<&'static str> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        _ => None,
    }
}

fn extensionless_image(path: &Path, bytes: &[u8]) -> bool {
    path.extension().is_none_or(|ext| ext.is_empty())
        && bytes.len() >= 4
        && (bytes.starts_with(b"\x89PNG")
            || bytes.starts_with(b"\xff\xd8\xff")
            || bytes.starts_with(b"GIF87a")
            || bytes.starts_with(b"GIF89a")
            || (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP")))
}

fn is_notebook(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ipynb"))
}

fn read_notebook_output(raw: &str, bytes: &[u8]) -> ToolOutput {
    let rendered = notebook_parse(bytes).and_then(|(cells, language)| notebook_render(&cells, 0, &language));
    match rendered {
        Ok(notebook) => notebook_output(raw, notebook, None),
        Err(message) => ToolOutput::err_bare(message),
    }
}

async fn read_notebook_tool(rt: &Runtime, raw: &str, bytes: &[u8], offset: i64, limit: Option<i64>) -> ToolOutput {
    if bytes.len() as u64 > NOTEBOOK_FILE_MAX_BYTES {
        return ToolOutput::err_bare(format!(
            "Notebook file exceeds the maximum size this tool can read ({}). {NOTEBOOK_JQ_HINT}",
            human_bytes(NOTEBOOK_FILE_MAX_BYTES)
        ));
    }
    let (cells, language) = match notebook_parse(bytes) {
        Ok(parsed) => parsed,
        Err(message) => return ToolOutput::err_bare(message),
    };
    let total = cells.len();
    let whole = match notebook_render(&cells, 0, &language) {
        Ok(notebook) => notebook,
        Err(message) => return ToolOutput::err_bare(message),
    };
    // A range is a fallback only when the whole notebook exceeds a limit.
    let Some(error) = notebook_overflow(rt, &whole.cells).await else {
        return notebook_output(raw, whole, None);
    };
    drop(whole);
    let first = (offset.max(1) - 1) as usize;
    let Some(limit) = limit.filter(|&limit| limit > 0 && first < total) else {
        return ToolOutput::err_bare(error.message(&format!(
            "It has {total} cells. To read some of them, set offset to the first cell you want, counting from 1, and limit to how many cells."
        )));
    };
    let end = first.saturating_add(limit as usize).min(total);
    let notebook = match notebook_render(&cells[first..end], first, &language) {
        Ok(notebook) => notebook,
        Err(message) => return ToolOutput::err_bare(message),
    };
    if let Some(error) = notebook_overflow(rt, &notebook.cells).await {
        return ToolOutput::err_bare(error.message(if notebook.cells.len() == 1 {
            "That cell alone is too large, so this tool can't return it."
        } else {
            "Those cells are too large together. Ask for fewer."
        }));
    }
    notebook_output(raw, notebook, Some((first + 1, total)))
}

enum NotebookOverflow {
    Bytes(u64),
    Tokens(TokenExceeded),
}

impl NotebookOverflow {
    fn message(self, hint: &str) -> String {
        match self {
            Self::Bytes(size) => format!(
                "Notebook content ({}) exceeds maximum allowed size ({}). {hint} {NOTEBOOK_JQ_HINT}",
                human_bytes(size), human_bytes(READ_MAX_BYTES)
            ),
            Self::Tokens(exceeded) => format!(
                "File content ({} tokens) exceeds maximum allowed tokens ({}). Use offset and limit parameters to read specific portions of the file, or search for specific content instead of reading the whole file. {hint}",
                exceeded.count, exceeded.max
            ),
        }
    }
}

async fn notebook_overflow(rt: &Runtime, cells: &[Value]) -> Option<NotebookOverflow> {
    let text = serde_json::to_string(cells).expect("notebook cells are JSON values");
    if text.len() as u64 > READ_MAX_BYTES {
        return Some(NotebookOverflow::Bytes(text.len() as u64));
    }
    let max = read_max_tokens();
    let count = file_token_count(rt, text, "ipynb", max).await;
    (count > max).then_some(NotebookOverflow::Tokens(TokenExceeded { count, max }))
}

/// `part` is the first cell shown, counting from 1, and how many cells the
/// notebook has, set when the read shows only some of them.
fn notebook_output(raw: &str, mut notebook: NotebookRead, part: Option<(usize, usize)>) -> ToolOutput {
    if let Some((first, total)) = part {
        let last = first + notebook.cells.len() - 1;
        notebook.blocks.push(json!({"type": "text", "text": format!("\nThese are cells {first} to {last} of {total}.")}));
    }
    let mut text = String::new();
    for block in notebook.blocks.iter().filter_map(|block| block.get("text").and_then(Value::as_str)) {
        if !text.is_empty() { text.push('\n'); }
        text.push_str(block);
    }
    let mut output = ToolOutput::ok(if text.is_empty() { "(Read completed with no output)".into() } else { text });
    output.blocks = Some(Value::Array(notebook.blocks));
    let mut file = json!({"filePath": raw, "cells": notebook.cells});
    if let Some((first, total)) = part {
        file["part"] = json!({"firstCell": first, "totalCells": total});
    }
    output.result = Some(json!({"type": "notebook", "file": file}));
    output
}

const NOTEBOOK_FILE_MAX_BYTES: u64 = 104_857_600;

const NOTEBOOK_JQ_HINT: &str = "Use Bash with jq to read specific portions:
  cat <notebook_path> | jq '.cells[:20]' # First 20 cells
  cat <notebook_path> | jq '.cells[100:120]' # Cells 100-120
  cat <notebook_path> | jq '.cells | length' # Count total cells
  cat <notebook_path> | jq '.cells[] | select(.cell_type==\"code\") | .source' # All code sources";

const NOTEBOOK_SHAPE: &str = "Notebook file is not a valid Jupyter notebook (top-level \
\"cells\" must be an array of cell objects, each with a string or string-array \"source\").";

struct NotebookRead {
    blocks: Vec<Value>,
    cells: Vec<Value>,
}

fn jsc_json_error(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let chars: Vec<char> = text.chars().collect();
    let mut scan = JscScan { chars: &chars, i: 0 };
    // A document the scanner accepts but serde rejected, or one with trailing
    // bytes, is JSC's generic parse failure.
    let message = match scan.value() {
        Ok(()) => "Unable to parse JSON string".to_string(),
        Err(message) => message,
    };
    format!(
        "Notebook file is not valid JSON (it may be truncated, corrupted, or still \
being written): JSON Parse error: {message}"
    )
}

struct JscScan<'a> {
    chars: &'a [char],
    i: usize,
}

impl JscScan<'_> {
    fn error(&self, message: &str) -> String {
        message.to_string()
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            None => Err(self.error("Unexpected EOF")),
            Some('{') => self.object(),
            Some('[') => self.array(),
            Some('"') => self.string(),
            Some('\'') => Err(self.error("Single quotes (') are not allowed in JSON")),
            Some('-') | Some('0'..='9') => self.number(),
            Some(c) if c.is_ascii_alphabetic() => {
                let start = self.i;
                while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == '_') {
                    self.i += 1;
                }
                let word: String = self.chars[start..self.i].iter().collect();
                match word.as_str() {
                    "true" | "false" | "null" => Ok(()),
                    _ => Err(self.error(&format!("Unexpected identifier \"{word}\""))),
                }
            }
            Some(c @ ('}' | ']' | ',' | ':')) => {
                Err(self.error(&format!("Unexpected token '{c}'")))
            }
            Some(c) => Err(self.error(&format!("Unrecognized token '{c}'"))),
        }
    }

    fn object(&mut self) -> Result<(), String> {
        self.i += 1;
        self.skip_ws();
        if self.peek() == Some('}') {
            self.i += 1;
            return Ok(());
        }
        let mut first = true;
        loop {
            self.skip_ws();
            match self.peek() {
                None => return Err(self.error("Unexpected EOF")),
                Some('"') => self.string()?,
                Some('\'') => {
                    return Err(self.error("Single quotes (') are not allowed in JSON"))
                }
                Some('}') if !first => {
                    return Err(self.error("Property name must be a string literal"))
                }
                Some(_) => return Err(self.error("Expected '}'")),
            }
            self.skip_ws();
            match self.peek() {
                Some(':') => self.i += 1,
                None => return Err(self.error("Unexpected EOF")),
                Some(_) => {
                    return Err(self.error(
                        "Expected ':' before value in object property definition",
                    ))
                }
            }
            self.value()?;
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.i += 1;
                    first = false;
                }
                Some('}') => {
                    self.i += 1;
                    return Ok(());
                }
                None => return Err(self.error("Unexpected EOF")),
                Some(_) => return Err(self.error("Expected '}'")),
            }
        }
    }

    fn array(&mut self) -> Result<(), String> {
        self.i += 1;
        self.skip_ws();
        if self.peek() == Some(']') {
            self.i += 1;
            return Ok(());
        }
        let mut first = true;
        loop {
            self.skip_ws();
            if !first && self.peek() == Some(']') {
                return Err(self
                    .error("Unexpected comma at the end of array expression"));
            }
            self.value()?;
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.i += 1;
                    first = false;
                }
                Some(']') => {
                    self.i += 1;
                    return Ok(());
                }
                None => return Err(self.error("Unexpected EOF")),
                Some(_) => return Err(self.error("Expected ']'")),
            }
        }
    }

    fn string(&mut self) -> Result<(), String> {
        self.i += 1;
        loop {
            match self.peek() {
                None => return Err(self.error("Unterminated string")),
                Some('"') => {
                    self.i += 1;
                    return Ok(());
                }
                Some('\\') => {
                    self.i += 1;
                    match self.peek() {
                        None => return Err(self.error("Unterminated string")),
                        Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') => self.i += 1,
                        Some('u') => {
                            self.i += 1;
                            for _ in 0..4 {
                                match self.peek() {
                                    Some(c) if c.is_ascii_hexdigit() => self.i += 1,
                                    None => return Err(self.error("Unterminated string")),
                                    Some(_) => {
                                        return Err(self
                                            .error("Invalid unicode escape sequence"))
                                    }
                                }
                            }
                        }
                        Some(c) => {
                            return Err(self.error(&format!("Invalid escape character {c}")))
                        }
                    }
                }
                Some(c) if (c as u32) < 0x20 => {
                    return Err(self
                        .error(&format!("Unescaped control character '\\u{:04x}'", c as u32)))
                }
                Some(_) => self.i += 1,
            }
        }
    }

    fn number(&mut self) -> Result<(), String> {
        if self.peek() == Some('-') {
            self.i += 1;
        }
        let mut digits = 0;
        // JSC stops after a lone zero, so `01` faults in the parent context
        // (`Expected '}'`) rather than as a malformed number.
        let leading_zero = self.peek() == Some('0');
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.i += 1;
            digits += 1;
            if leading_zero {
                break;
            }
        }
        if digits == 0 {
            return Err(self.error("Unrecognized token '-'"));
        }
        if self.peek() == Some('.') {
            self.i += 1;
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.i += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.i += 1;
            }
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.i += 1;
            }
        }
        Ok(())
    }
}

fn notebook_language(value: &Value) -> String {
    let metadata = value.get("metadata");
    let name = metadata
        .and_then(|m| m.get("language_info"))
        .and_then(|l| l.get("name"))
        .and_then(Value::as_str)
        .or_else(|| {
            metadata
                .and_then(|m| m.get("kernelspec"))
                .and_then(|k| k.get("language"))
                .and_then(Value::as_str)
        })
        .unwrap_or("python");
    if name.to_ascii_lowercase().starts_with("python") {
        "python".to_string()
    } else {
        name.to_string()
    }
}

fn js_text(value: Option<&Value>) -> String {
    match value {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn js_join_item(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

const NOTEBOOK_OUTPUT_LIMIT: usize = 10_000;

fn notebook_output_text(output: &Value) -> Result<String, String> {
    match output.get("output_type").and_then(Value::as_str) {
        Some("stream") => notebook_joinable(output.get("text")),
        Some("execute_result") | Some("display_data") => {
            notebook_joinable(output.get("data").and_then(|data| data.get("text/plain")))
        }
        Some("error") => {
            let traceback = match output.get("traceback") {
                Some(Value::Array(lines)) => lines
                    .iter()
                    .map(js_join_item)
                    .collect::<Vec<_>>()
                    .join("\n"),
                None | Some(Value::Null) => String::new(),
                Some(value) => js_join_item(value),
            };
            let header = format!("{}: {}", js_text(output.get("ename")), js_text(output.get("evalue")));
            Ok(if traceback.is_empty() { header } else { format!("{header}\n{traceback}") })
        }
        _ => Ok(String::new()),
    }
}

fn notebook_joinable(value: Option<&Value>) -> Result<String, String> {
    match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(Value::Array(parts)) => Ok(parts.iter().map(js_join_item).collect()),
        Some(_) => Err("e.slice is not a function. (In 'e.slice(0,r)', 'e.slice' is \
undefined)"
            .into()),
    }
}

fn notebook_number(value: &Value) -> Value {
    if let Some(number) = value.as_f64() {
        if number.fract() == 0.0 && number.abs() < 9.0e15 {
            return json!(number as i64);
        }
    }
    value.clone()
}

fn notebook_output_image(output: &Value) -> Option<Value> {
    let data = output.get("data")?;
    let image = ["image/png", "image/jpeg"].into_iter().find_map(|media| data.get(media)?.as_str())?;
    let image = if image.chars().any(crate::session_title::js_space) {
        std::borrow::Cow::Owned(image.chars().filter(|ch| !crate::session_title::js_space(*ch)).collect::<String>())
    } else {
        std::borrow::Cow::Borrowed(image)
    };
    if !(image.len() % 4 == 0 || !image.ends_with('=') && image.len() % 4 != 1) {
        return None;
    }
    let unpadded = image.trim_end_matches('=');
    if image.len() - unpadded.len() > 2 || !unpadded.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'+' || ch == b'/') {
        return None;
    }
    let media = crate::image_store::recognized_base64_media_type(&image)?;
    Some(json!({"image_data": image, "media_type": media}))
}

fn push_notebook_text(blocks: &mut Vec<Value>, text: &str) {
    if let Some(Value::String(tail)) = blocks.last_mut().and_then(|block| block.get_mut("text")) {
        tail.push('\n');
        tail.push_str(text);
    } else {
        blocks.push(json!({"text": text, "type": "text"}));
    }
}

/// The notebook's cells and kernel language, once every cell has the shape
/// a notebook needs.
fn notebook_parse(bytes: &[u8]) -> Result<(Vec<Value>, String), String> {
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) => return Err(jsc_json_error(bytes)),
    };
    let language = notebook_language(&value);
    let Value::Object(mut fields) = value else { return Err(NOTEBOOK_SHAPE.to_string()) };
    let Some(Value::Array(cells)) = fields.remove("cells") else { return Err(NOTEBOOK_SHAPE.to_string()) };
    let shaped = cells.iter().all(|cell| match cell.get("source") {
        Some(Value::String(_)) => cell.is_object(),
        Some(Value::Array(parts)) => cell.is_object() && parts.iter().all(Value::is_string),
        _ => false,
    });
    if !shaped {
        return Err(NOTEBOOK_SHAPE.to_string());
    }
    Ok((cells, language))
}

/// Renders `cells`, the notebook's cells from index `first` on.
fn notebook_render(cells: &[Value], first: usize, language: &str) -> Result<NotebookRead, String> {
    let mut blocks = Vec::new();
    let mut summary = Vec::with_capacity(cells.len());
    for (index, cell) in (first..).zip(cells) {
        let Some(cell) = cell.as_object() else { return Err(NOTEBOOK_SHAPE.to_string()) };
        let source = match cell.get("source") {
            Some(Value::String(source)) => source.clone(),
            Some(Value::Array(parts)) => parts.iter().filter_map(Value::as_str).collect(),
            _ => return Err(NOTEBOOK_SHAPE.to_string()),
        };
        let kind = match cell.get("cell_type") {
            None | Some(Value::Null) => json!("code"),
            Some(kind) => kind.clone(),
        };
        let is_code = kind.as_str() == Some("code");
        let id = match cell.get("id") {
            None | Some(Value::Null) => json!(format!("cell-{index}")),
            Some(id) => id.clone(),
        };
        let outputs = match cell.get("outputs").filter(|_| is_code) {
            None | Some(Value::Null) => &[][..],
            Some(Value::Array(items)) => items.as_slice(),
            Some(_) => return Err("e.outputs.map is not a function. (In 'e.outputs.map(ZDr)', 'e.outputs.map' is undefined)".into()),
        };

        let mut total = 0;
        let mut rendered = Vec::with_capacity(outputs.len());
        for output in outputs {
            let kind = output.get("output_type").and_then(Value::as_str);
            if !matches!(kind, Some("stream" | "error" | "execute_result" | "display_data")) {
                rendered.push(Value::Null);
                continue;
            }
            let body = notebook_output_text(output)?;
            total += body.encode_utf16().count();
            let mut item = json!({"output_type": kind, "text": body});
            if matches!(kind, Some("execute_result" | "display_data")) {
                if let Some(image) = notebook_output_image(output) {
                    total += image["image_data"].as_str().map_or(0, str::len);
                    item["image"] = image;
                }
            }
            rendered.push(item);
            if total > NOTEBOOK_OUTPUT_LIMIT { break; }
        }
        if total > NOTEBOOK_OUTPUT_LIMIT {
            rendered = vec![json!({"output_type": "stream", "text": format!(
                "Outputs are too large to include. Use Bash with: cat <notebook_path> | jq '.cells[{index}].outputs'"
            )})];
        }

        let mut entry = serde_json::Map::new();
        entry.insert("cellType".into(), kind.clone());
        entry.insert("source".into(), json!(source));
        if let Some(count) = cell.get("execution_count").filter(|v| !v.is_null()) {
            entry.insert("execution_count".into(), notebook_number(count));
        }
        entry.insert("cell_id".into(), id.clone());
        if is_code {
            entry.insert("language".into(), json!(language));
        }

        if !rendered.is_empty() {
            entry.insert("outputs".into(), Value::Array(rendered));
        }
        let cell = Value::Object(entry);
        append_notebook_cell(&mut blocks, &cell);
        summary.push(cell);
    }
    Ok(NotebookRead {
        blocks,
        cells: summary,
    })
}

fn append_notebook_cell(blocks: &mut Vec<Value>, cell: &Value) {
    let id = js_text(cell.get("cell_id"));
    let mut text = format!("<cell id=\"{id}\">");
    if cell.get("cellType").and_then(Value::as_str) == Some("code") {
        if let Some(language) = cell.get("language").and_then(Value::as_str).filter(|l| *l != "python") {
            text.push_str(&format!("<language>{language}</language>"));
        }
    } else {
        text.push_str(&format!("<cell_type>{}</cell_type>", js_text(cell.get("cellType"))));
    }
    match cell.get("source") {
        Some(Value::String(source)) => text.push_str(source),
        other => text.push_str(&js_text(other)),
    }
    text.push_str(&format!("</cell id=\"{id}\">"));
    push_notebook_text(blocks, &text);
    let mut unknown = false;
    for body in cell.get("outputs").and_then(Value::as_array).into_iter().flatten() {
        if body.is_null() {
            unknown = true;
            continue;
        }
        if let Some(body) = body.get("text").and_then(Value::as_str).filter(|body| !body.is_empty()) {
            push_notebook_text(blocks, &format!("\n{body}"));
        }
        if let Some(image) = body.get("image") {
            blocks.push(json!({"type": "image", "source": {
                "type": "base64", "media_type": image["media_type"], "data": image["image_data"],
            }}));
        }
    }
    if unknown {
        push_notebook_text(blocks, "\nOutputs of an unknown type are not shown.");
    }
}

pub use super::file_edit::{edit, edit_guard, mark_start_only, notebook_edit, write, write_symlink_denial};

const AMPERSAND_TOKEN: &str = "<<:AMPERSAND_TOKEN:>>";
const DOLLAR_TOKEN: &str = "<<:DOLLAR_TOKEN:>>";

pub(crate) fn structured_patch(old: &str, new: &str) -> Vec<Value> {
    patch_with(old, new, crate::jsdiff::Search::default())
}

pub(crate) fn tool_result_patch(old: &str, new: &str) -> Vec<Value> {
    patch_with(old, new, crate::jsdiff::TOOL_RESULT_SEARCH)
}

fn patch_with(old: &str, new: &str, search: crate::jsdiff::Search) -> Vec<Value> {
    let limits = crate::jsdiff::Limits { max_edit_length: None, timeout: Some(std::time::Duration::from_secs(5)) };
    let Some(hunks) = crate::jsdiff::structured_patch_with(&diffable(old), &diffable(new), 3, limits, search) else {
        return Vec::new();
    };
    hunks
        .into_iter()
        .map(|hunk| {
            let lines = hunk.lines.into_iter().map(|line| {
                Value::String(if line.contains("<<:") { line.replace(AMPERSAND_TOKEN, "&").replace(DOLLAR_TOKEN, "$") } else { line })
            }).collect();
            let mut patch = json!({
                "oldStart": hunk.old_start,
                "oldLines": hunk.old_lines,
                "newStart": hunk.new_start,
                "newLines": hunk.new_lines,
            });
            patch["lines"] = Value::Array(lines);
            patch
        })
        .collect()
}

/// Tabs that open a line become two spaces; `&` and `$` become tokens. Only
/// the marked bytes are visited: the runs between them are copied whole.
fn diffable(text: &str) -> std::borrow::Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut marks = memchr::memchr3_iter(b'\t', b'&', b'$', bytes).peekable();
    if marks.peek().is_none() {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    let mut start = 0;
    // The last tab that opened a line: a tab right after it opens it too.
    let mut leading_tab = None;
    for at in marks {
        out.push_str(&text[start..at]);
        start = at + 1;
        match bytes[at] {
            b'\t' => {
                let before = &text[..at];
                if at == 0 || leading_tab == Some(at - 1) || before.ends_with(['\n', '\r', '\u{2028}', '\u{2029}']) {
                    out.push_str("  ");
                    leading_tab = Some(at);
                } else {
                    out.push('\t');
                }
            }
            b'&' => out.push_str(AMPERSAND_TOKEN),
            _ => out.push_str(DOLLAR_TOKEN),
        }
    }
    out.push_str(&text[start..]);
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
#[test]
fn tool_patch_preserves_dollars_ampersands_and_nonleading_tabs() {
    let patch = tool_result_patch("one\t&\n", "\t$two\n");
    assert_eq!(patch[0]["lines"], json!(["-one\t&", "+  $two"]));
}

// The char-by-char and line-by-line forms the SIMD paths replace; the fast
// forms must give the same text, counts and refusals.
#[cfg(test)]
mod same_output_tests {
    use super::*;

    fn old_diffable(text: &str) -> String {
        let mut out = String::new();
        let mut line_start = true;
        for ch in text.chars() {
            match ch {
                '\t' if line_start => out.push_str("  "),
                '&' => out.push_str(AMPERSAND_TOKEN),
                '$' => out.push_str(DOLLAR_TOKEN),
                _ => out.push(ch),
            }
            line_start = matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}') || (line_start && ch == '\t');
        }
        out
    }

    fn old_slice(text: &str, at: i64, limit: Option<i64>, max_selected: Option<i64>, fast_path: bool) -> Result<(String, i64, i64), i64> {
        let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
        if fast_path && at == 0 && limit.is_none() && max_selected.is_none() {
            let normalized = if body.contains('\r') { body.replace("\r\n", "\n") } else { body.to_string() };
            let normalized = normalized.strip_suffix('\r').map(str::to_string).unwrap_or(normalized);
            let total = normalized.matches('\n').count() as i64 + 1;
            return Ok((normalized, total, total));
        }
        let end = limit.map(|l| at + l).unwrap_or(i64::MAX);
        let mut lines: Vec<&str> = Vec::new();
        let mut selected_bytes = 0;
        let mut index = 0;
        let mut cursor = 0usize;
        while let Some(found) = body[cursor..].find('\n') {
            let stop = cursor + found;
            if index >= at && index < end {
                select_line(&mut lines, &mut selected_bytes, strip_cr(&body[cursor..stop]), max_selected)?;
            }
            index += 1;
            cursor = stop + 1;
        }
        if index >= at && index < end {
            select_line(&mut lines, &mut selected_bytes, strip_cr(&body[cursor..]), max_selected)?;
        }
        Ok((lines.join("\n"), lines.len() as i64, index + 1))
    }

    fn old_numbered(content: &str, start: i64) -> String {
        content
            .split('\n')
            .enumerate()
            .map(|(index, line)| format!("{}\t{}", start + index as i64, line.strip_suffix('\r').unwrap_or(line)))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn diffable_matches_the_char_walk() {
        for text in [
            "", "\t", "\t\tx", "a\tb", "\n\t\t&$\t", "x\r\t$", "\u{2028}\tq", "\u{2029}\t\t", "&&$$", "a\n\tb\t\n\t", "\t&\tz", "caf\u{e9}\t$\n\t\u{1F600}&",
        ] {
            assert_eq!(diffable(text), old_diffable(text), "{text:?}");
        }
    }

    #[test]
    fn slices_count_and_select_lines_like_a_line_walk() {
        let long: String = (1..=10_000).map(|n| format!("row {n}\n")).collect();
        let texts = [
            "", "\n", "one", "one\n", "\u{FEFF}a\nb", "a\r\nb\r\n", "a\r\nb\r", "\r", "x\n\ny\n\n", "caf\u{e9}\n\u{1F600}\r\nz", long.as_str(),
        ];
        for text in texts {
            for at in [0, 1, 2, 3, 5, 999, 9_998, 9_999, 10_000, 10_001, 20_000] {
                for limit in [None, Some(1), Some(2), Some(40), Some(5_000)] {
                    for max in [None, Some(3), Some(60), Some(1 << 20)] {
                        for fast in [true, false] {
                            let got = slice_text(text, at, limit, max, fast).map(|s| (s.content, s.line_count, s.total_lines));
                            assert_eq!(got, old_slice(text, at, limit, max, fast), "{:?} {at} {limit:?} {max:?} {fast}", &text[..text.len().min(20)]);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn numbering_matches_format() {
        for (content, start) in [("", 1), ("a", 1), ("a\nb\r\nc", 9), ("\n\n", 99), ("x\ny", 1_000_000), ("caf\u{e9}\r", 7), ("x", -3), ("x\ny", 0)] {
            assert_eq!(number_lines(content, start), old_numbered(content, start), "{content:?}");
        }
        let big: String = (0..2_500).map(|n| format!("line {n}\r\n")).collect();
        assert_eq!(number_lines(&big, 1), old_numbered(&big, 1));
    }
}

#[allow(dead_code)]
pub fn path_of(rt: &Runtime, raw: &str) -> PathBuf {
    rt.resolve_path(raw)
}

#[cfg(all(test, unix))]
mod named_pipe_tests {
    use super::*;

    fn fifo(dir: &Path) -> PathBuf {
        let path = dir.join("pipe");
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        path
    }

    #[tokio::test]
    async fn a_named_pipe_is_read_once_a_writer_appears() {
        let dir = std::env::temp_dir().join(format!("read-fifo-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = fifo(&dir);
        let mut file = open_for_read(&path, true).unwrap();
        let writer_path = path.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            std::fs::write(writer_path, "hello\nworld\n").unwrap();
        });
        let mut bytes = Vec::new();
        let outcome = read_pipe(&mut file, &mut bytes, std::time::Duration::from_secs(10)).await;
        writer.join().unwrap();
        assert!(matches!(outcome, PipeRead::Done), "{outcome:?}");
        assert_eq!(bytes, b"hello\nworld\n");

        let mut idle = open_for_read(&path, true).unwrap();
        let mut nothing = Vec::new();
        let outcome = read_pipe(&mut idle, &mut nothing, std::time::Duration::from_millis(100)).await;
        assert!(matches!(outcome, PipeRead::NoWriter), "{outcome:?}");
        assert_eq!(NO_PIPE_WRITER, "Nothing is writing to this pipe. Check that the app serving it is running and unlocked.");
        assert_eq!(PIPE_WRITER_WAIT, std::time::Duration::from_secs(20));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod not_text_tests {
    use super::*;

    #[tokio::test]
    async fn resume_restores_only_a_matching_whole_read() {
        use crate::api::{Message, ContentBlock};
        let dir = crate::util::test_kit::scratch("resume-reads");
        let path = dir.join("file.txt");
        std::fs::write(&path, "before").unwrap();
        let input = json!({"file_path": path});
        let out = read(Arc::new(Runtime::for_test_session(&dir)), input.clone()).await;
        let messages = vec![
            Message::assistant_blocks(vec![ContentBlock::ToolUse { id: "r".into(), name: "Read".into(), input }]),
            Message::user_blocks(vec![ContentBlock::tool_result("r", out.content, false)]),
        ];
        let rt = Runtime::for_test_session(&dir);
        restore_reads(&rt, &messages);
        assert!(rt.was_read(&path));
        assert!(!rt.stamp_changed(&path));
        std::fs::write(&path, "change").unwrap();
        let changed = Runtime::for_test_session(&dir);
        restore_reads(&changed, &messages);
        assert!(!changed.was_read(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_range_mention_does_not_acknowledge_unseen_user_changes() {
        let dir = crate::util::test_kit::scratch("range-mention");
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let path = dir.join("file.txt");
        std::fs::write(&path, "visible\nold").unwrap();
        rt.mark_read(&path);
        std::fs::write(&path, "visible\nuser change").unwrap();
        let (out, _) = read_for_mention(rt.clone(), json!({"file_path": path, "offset": 1, "limit": 1})).await;
        assert!(!out.is_error, "{}", out.content);
        assert!(rt.stamp_changed(&path));
        let out = super::super::file_edit::write(rt.clone(), json!({"file_path": path, "content":"visible\nold"})).await;
        assert!(out.is_error);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "visible\nuser change");
        read(rt.clone(), json!({"file_path": path})).await;
        assert!(!rt.stamp_changed(&path));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_text_read_names_why_edit_and_write_would_refuse_the_file() {
        let dir = std::env::temp_dir().join(format!("read-not-text-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let cases: [(&str, &[u8], Option<&str>); 6] = [
            ("plain.txt", b"plain\r\ntext\n", None),
            ("be.txt", &[0xFE, 0xFF, 0, b'a'], Some("utf16be")),
            ("le32.txt", &[0xFF, 0xFE, 0, 0, b'a', 0, 0, 0], Some("utf32le")),
            ("odd.txt", &[0xFF, 0xFE, b'a', 0, b'b'], Some("utf16le_odd_length")),
            ("nul.txt", b"a\0b\n", Some("nul")),
            ("latin1.txt", &[b'c', b'a', b'f', 0xE9, b'\n'], Some("not_utf8")),
        ];
        for (name, bytes, expected) in cases {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            let out = read(rt.clone(), json!({"file_path": path.to_string_lossy()})).await;
            assert!(!out.is_error, "{name}: {}", out.content);
            let result = out.result.expect("a text read has a result");
            assert_eq!(result["file"].get("notText").and_then(Value::as_str), expected, "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod notebook_part_tests {
    use super::*;

    fn notebook(sources: &[String]) -> String {
        let cells: Vec<Value> = sources.iter().enumerate()
            .map(|(index, source)| json!({"cell_type": "code", "id": format!("c{index}"), "metadata": {}, "outputs": [], "source": source}))
            .collect();
        json!({"cells": cells, "metadata": {}, "nbformat": 4, "nbformat_minor": 5}).to_string()
    }

    async fn read_cells(rt: &Arc<Runtime>, path: &Path, range: Value) -> ToolOutput {
        let mut input = json!({"file_path": path.to_string_lossy()});
        input.as_object_mut().unwrap().extend(range.as_object().unwrap().clone());
        read(rt.clone(), input).await
    }

    #[tokio::test]
    async fn ranges_do_not_truncate_a_notebook_that_fits() {
        let dir = std::env::temp_dir().join(format!("read-nb-part-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let path = dir.join("n.ipynb");
        std::fs::write(&path, notebook(&(0..6).map(|index| format!("x = {index}")).collect::<Vec<_>>())).unwrap();

        let whole = read_cells(&rt, &path, json!({})).await;
        assert!(!whole.is_error, "{}", whole.content);
        let whole = whole.result.unwrap();
        assert_eq!(whole["file"]["cells"].as_array().unwrap().len(), 6);
        assert!(whole["file"].get("part").is_none());

        for range in [json!({"offset": 3, "limit": 2}), json!({"offset": 9, "limit": 2}), json!({"offset": 5})] {
            assert_eq!(read_cells(&rt, &path, range).await.result.as_ref(), Some(&whole));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_notebook_too_large_to_read_whole_can_be_read_in_parts() {
        let dir = std::env::temp_dir().join(format!("read-nb-large-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test_session(&dir));
        let path = dir.join("big.ipynb");
        std::fs::write(&path, notebook(&["x".repeat(300_000), "y".into(), "z".into()])).unwrap();
        for range in [json!({}), json!({"offset": 2}), json!({"offset": 4, "limit": 1})] {
            let output = read_cells(&rt, &path, range).await;
            assert!(output.is_error && output.content.contains("It has 3 cells."), "{}", output.content);
            assert!(output.content.ends_with(NOTEBOOK_JQ_HINT));
        }
        let alone = read_cells(&rt, &path, json!({"limit": 1})).await;
        assert!(alone.is_error && alone.content.contains("That cell alone is too large"));
        let over = read_cells(&rt, &path, json!({"limit": 3})).await;
        assert!(over.is_error && over.content.contains("Those cells are too large together."));
        let tail = read_cells(&rt, &path, json!({"offset": 2, "limit": 9})).await;
        let file = &tail.result.as_ref().unwrap()["file"];
        assert_eq!(file["part"], json!({"firstCell": 2, "totalCells": 3}));
        assert_eq!(file["cells"][0]["cell_id"], "c1");
        assert_eq!(file["cells"][1]["cell_id"], "c2");
        let blocks = tail.blocks.unwrap();
        assert!(blocks[0].to_string().starts_with(r#"{"text":"<cell id=\"#));
        assert_eq!(blocks[1]["text"], "\nThese are cells 2 to 3 of 3.");
        assert!(rt.read_state(&path).unwrap().is_partial_view);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
