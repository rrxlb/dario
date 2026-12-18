use std::io::Read as _;
use crate::platform::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, LazyLock};

use tokio::sync::oneshot::{self, error::TryRecvError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::text::{Line, Span};
use serde_json::json;

use super::markdown::Theme;
use super::vim::VimMode;
use super::{misc_panels, App, ContentBlock, FoldedPaste, InputState, Message, Runtime, SubmissionOrigin, UiItem};
use crate::image_input::{self, Dimensions, Limits};
use crate::session::InteractiveMessageOrigin;

const DEBOUNCE: Duration = Duration::from_millis(50);
const NOTICE_FOR: Duration = Duration::from_millis(1000);
const NOTICE_LONG: Duration = Duration::from_millis(5000);
const TEXT_TIMEOUT: Duration = Duration::from_millis(2000);
const SCREENSHOT: &str = "claude_cli_latest_screenshot.png";

static IMAGE_PATH: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?i)\.(png|jpe?g|gif|webp)$").expect("image path pattern"));
static IMAGE_TRIGGER: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\.(png|jpe?g|gif|webp)").expect("image paste trigger"));
static DROP_ROOT: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^[^ \r\\/]*(?:\\.[^ \r\\/]*)*/[^\r]*$").expect("image drop root"));
static SHELL_APOSTROPHE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r#"'(?:\\'|"'")'"#).expect("shell-quoted apostrophe"));
static SCREENSHOT_PATH: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)/TemporaryItems/.*screencaptureui.*/Screenshot").expect("screenshot pattern")
});

#[derive(Debug, PartialEq)]
pub(super) struct PastedImage {
    base64: String,
    dimensions: Option<Dimensions>,
    source_path: Option<PathBuf>,
}

#[derive(Default)]
pub(super) struct ImagePaste {
    job: Option<Job>,
    clipboard_due: Option<Instant>,
    after_image: bool,
    gesture: Option<Gesture>,
    notice: Option<(String, Instant, Duration)>,
}

struct Gesture {
    before: String,
    after: String,
    follows_pill: bool,
}

fn read_start(app: &mut App) {
    let chars: Vec<char> = app.input.text.chars().collect();
    let at = app.input.cursor.min(chars.len());
    app.image_paste.gesture = Some(Gesture {
        before: chars[..at].iter().collect(),
        after: chars[at..].iter().collect(),
        follows_pill: app.image_paste.after_image,
    });
}

fn gesture_insert(text: &str, gesture: &Gesture, label: &str) -> Option<(usize, String)> {
    let at = gesture.before.chars().count();
    let grew = text.chars().count() > at + gesture.after.chars().count();
    if !grew || !text.starts_with(&gesture.before) || !text.ends_with(&gesture.after) {
        return None;
    }
    let next = text[gesture.before.len()..].chars().next();
    let lead = if gesture.follows_pill { " " } else { "" };
    let trail = if next.is_some_and(|ch| ch.is_whitespace() || ".,?!:;)]".contains(ch)) { "" } else { " " };
    Some((at, format!("{lead}{label}{trail}")))
}

enum Job {
    Paths { text: String, screenshot: bool, absolute: bool, results: oneshot::Receiver<Vec<(usize, Read)>> },
    Clipboard { from_key: bool, results: oneshot::Receiver<Clipboard> },
}

enum Read {
    Image(PastedImage),
    Refused,
    Nothing,
    Threw(String),
}

enum Clipboard {
    Image(PastedImage),
    Text(String),
    Nothing,
    NoTool(&'static str),
}

pub(super) fn pasting(app: &App) -> bool {
    app.image_paste.job.is_some() || app.image_paste.clipboard_due.is_some()
}

pub(super) fn feedback(app: &App) -> Option<String> {
    app.image_paste.notice.as_ref().filter(|(_, at, shown_for)| super::frame_clock::within(*at, *shown_for)).map(|(text, ..)| text.clone())
}

pub(super) fn intercept(app: &mut App, text: &str) -> bool {
    if app.image_paste.job.is_some() {
        app.image_paste.after_image = false;
        return false;
    }
    if text.is_empty() && cfg!(target_os = "macos") {
        app.image_paste.clipboard_due = Some(Instant::now() + DEBOUNCE);
        return true;
    }
    let mut absolute = true;
    let mut screenshot = false;
    let candidates: Vec<_> = split_paths(text).into_iter().enumerate().filter_map(|(index, (piece, allow_path))| {
        if !allow_path { return None; }
        let path = PathBuf::from(image_path(piece)?);
        screenshot |= SCREENSHOT_PATH.is_match(piece);
        if !path.is_absolute() {
            absolute = false;
            if path.file_name() != Some(path.as_os_str()) || path.as_os_str().as_encoded_bytes().contains(&b'\r') { return None; }
        }
        Some((index, path))
    }).collect();
    if candidates.is_empty() {
        app.image_paste.after_image = false;
        return false;
    }
    let rt = app.rt.clone();
    let cwd = app.cwd.clone();
    let limits = image_input::limits_for(&app.model);
    let (tx, results) = oneshot::channel();
    std::thread::spawn(move || {
        let reads = candidates.into_iter().map(|(index, path)| (index, read_candidate(path, &rt, &cwd, &limits))).collect();
        let _ = tx.send(reads);
        super::frame_clock::wake();
    });
    read_start(app);
    app.image_paste.job = Some(Job::Paths {
        text: text.to_string(),
        screenshot,
        absolute,
        results,
    });
    true
}

pub(super) fn key(app: &mut App, key: KeyEvent) -> bool {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    if crate::keybindings::action(&key, app.prompt_contexts()).as_deref() == Some("chat:imagePaste") {
        if !pasting(app) {
            start_clipboard(app, true);
        }
        return true;
    }
    let reading = app.image_paste.clipboard_due.is_some()
        || matches!(app.image_paste.job, Some(Job::Paths { .. } | Job::Clipboard { from_key: false, .. }));
    if reading && key.code == KeyCode::Enter {
        return true;
    }
    if std::mem::take(&mut app.image_paste.after_image) && (!app.vim_enabled || app.vim.mode() == VimMode::Insert) {
        if let KeyCode::Char(ch) = key.code {
            if !ctrl && !alt && !ch.is_whitespace() && !".,?!:;)]".contains(ch) {
                app.input.insert(' ');
            }
        }
    }
    false
}

pub(super) fn poll(app: &mut App) {
    if let Some(due) = app.image_paste.clipboard_due {
        super::frame_clock::pass_at(due);
    }
    if app.image_paste.clipboard_due.is_some_and(|due| Instant::now() >= due) && app.image_paste.job.is_none() {
        app.image_paste.clipboard_due = None;
        start_clipboard(app, false);
    }
    let Some(job) = app.image_paste.job.take() else { return };
    match job {
        Job::Paths { text, screenshot, absolute, mut results } => match results.try_recv() {
            Ok(reads) => finish_paths(app, &text, screenshot, absolute, reads),
            Err(TryRecvError::Empty) => {
                app.image_paste.job = Some(Job::Paths { text, screenshot, absolute, results });
            }
            Err(TryRecvError::Closed) => app.paste_text_into_prompt(&text),
        },
        Job::Clipboard { from_key, mut results } => match results.try_recv() {
            Ok(Clipboard::Image(image)) => add_image(app, image),
            Ok(Clipboard::Text(text)) => app.paste_into_prompt(&text),
            Ok(Clipboard::NoTool(package)) => {
                let text = format!("no image read \u{b7} install {package} to paste images");
                app.image_paste.notice = Some((text, Instant::now(), NOTICE_LONG));
            }
            Ok(Clipboard::Nothing) | Err(TryRecvError::Closed) => {
                if from_key {
                    let (text, shown_for) = if is_ssh() {
                        ("no image over SSH \u{b7} copy the file over, paste its path".to_string(), NOTICE_LONG)
                    } else {
                        let key = crate::keybindings::shortcut("chat:imagePaste", "Chat", "ctrl+v");
                        (format!("no image in clipboard \u{b7} {key} to paste images"), NOTICE_FOR)
                    };
                    app.image_paste.notice = Some((text, Instant::now(), shown_for));
                }
            }
            Err(TryRecvError::Empty) => app.image_paste.job = Some(Job::Clipboard { from_key, results }),
        },
    }
    if app.image_paste.job.is_none() {
        super::frame_clock::changed();
    }
}

fn finish_paths(app: &mut App, text: &str, screenshot: bool, absolute: bool, reads: Vec<(usize, Read)>) {
    if let Some(message) = reads.iter().find_map(|(_, read)| match read {
        Read::Threw(message) => Some(message),
        _ => None,
    }) {
        crate::skills::debug_log_at("ERROR", &format!("Image paste read failed: {message}"));
        app.paste_text_into_prompt(text);
        return;
    }
    let has_image = reads.iter().any(|(_, read)| matches!(read, Read::Image(_)));
    let clipboard = !has_image && screenshot && cfg!(target_os = "macos") && absolute
        && !reads.iter().any(|(_, read)| matches!(read, Read::Refused));
    if !has_image && !clipboard {
        app.paste_text_into_prompt(text);
        return;
    }
    let remaining = remaining_paths(text, reads.iter().filter_map(|(index, read)| matches!(read, Read::Image(_)).then_some(*index)), clipboard);
    for (_, read) in reads {
        if let Read::Image(image) = read {
            add_image(app, image);
        }
    }
    if !remaining.is_empty() {
        app.paste_text_into_prompt(&remaining);
        app.image_paste.after_image = false;
    }
    if clipboard {
        start_clipboard(app, false);
    }
}

fn remaining_paths(text: &str, attached: impl Iterator<Item = usize>, screenshot_fallback: bool) -> String {
    let mut attached = attached.peekable();
    split_paths(text).into_iter().enumerate().filter_map(|(index, (piece, allow_path))| {
        if attached.next_if_eq(&index).is_some()
            || screenshot_fallback && allow_path && SCREENSHOT_PATH.is_match(piece) && image_path(piece).is_some()
        {
            None
        } else {
            Some(piece)
        }
    }).collect::<Vec<_>>().join("\n")
}

fn start_clipboard(app: &mut App, from_key: bool) {
    let limits = image_input::limits_for(&app.model);
    let (tx, results) = oneshot::channel();
    std::thread::spawn(move || {
        let outcome = match clipboard_image(&limits) {
            Some(image) => Clipboard::Image(image),
            None if from_key => match clipboard_text() {
                Some(text) if !text.is_empty() && !binary_garbage(&text) => Clipboard::Text(text),
                _ => missing_clipboard_tool().map_or(Clipboard::Nothing, Clipboard::NoTool),
            },
            None => Clipboard::Nothing,
        };
        let _ = tx.send(outcome);
        super::frame_clock::wake();
    });
    read_start(app);
    app.image_paste.job = Some(Job::Clipboard { from_key, results });
}

fn add_image(app: &mut App, image: PastedImage) {
    let floor = app
        .rt
        .session
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|session| session.record.next_image_id().ok()))
        .unwrap_or(1);
    let id = (app.paste_id as u64 + 1).max(floor);
    app.paste_id = id as usize;
    store(app, id, &image.base64);
    let previous = app.input.clone();
    let label = format!("[Image #{id}]");
    let typed = app.image_paste.gesture.as_ref().and_then(|gesture| {
        gesture_insert(&app.input.text, gesture, &label).map(|insert| (insert, gesture.before.clone(), gesture.after.clone()))
    });
    let image = Some(Arc::new(image));
    let typed_over = typed.is_some();
    if let Some(((at, inserted), before, after)) = typed {
        let cursor = app.input.cursor;
        let added = inserted.chars().count();
        app.input.replace(at, at, &inserted);
        app.input.cursor = if cursor < at { cursor } else { cursor + added };
        let start = at + usize::from(inserted.starts_with(' '));
        let end = start + label.chars().count();
        app.input.pastes.push(FoldedPaste { start, end, id: id as usize, content: label.clone(), image });
        app.image_paste.gesture = Some(Gesture { before: format!("{before}{}", inserted.trim_end()), after, follows_pill: true });
    } else {
        if app.image_paste.after_image {
            app.input.insert(' ');
        }
        let start = app.input.cursor;
        app.input.replace(start, start, &label);
        let end = app.input.cursor;
        app.input.pastes.push(FoldedPaste { start, end, id: id as usize, content: label, image });
        app.image_paste.after_image = true;
    }
    app.input.pastes.sort_by_key(|paste| paste.start);
    super::vim::normalize_input(&mut app.input);
    app.vim.observe_edit(previous, &app.input, Instant::now());
    if app.vim_enabled {
        app.settle_vim_cursor();
    }
    if !typed_over {
        read_start(app);
    }
}

fn store(app: &App, id: u64, data: &str) -> Option<PathBuf> {
    if !app.rt.session_persistence {
        return None;
    }
    let session = app.rt.current_conversation_id().ok()?;
    match crate::image_store::store_pasted(&app.cwd, &session, id, data) {
        Ok(path) => {
            crate::skills::debug_log_line(&format!("Stored image {id} to {}", path.display()));
            Some(path)
        }
        Err(error) => {
            crate::skills::debug_log_line(&format!("Failed to store image: {error:#}"));
            None
        }
    }
}

fn unquote(text: &str) -> &str {
    let quoted = (text.starts_with('"') && text.ends_with('"')) || (text.starts_with('\'') && text.ends_with('\''));
    if !quoted {
        return text;
    }
    if text.len() < 2 { "" } else { &text[1..text.len() - 1] }
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.peek() {
            Some(&next) if !matches!(next, '\n' | '\r' | '\u{2028}' | '\u{2029}') => {
                out.push(next);
                chars.next();
            }
            _ => out.push('\\'),
        }
    }
    out
}

pub(super) fn command_path(text: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    let text = text.trim();
    let inner = unquote(text);
    if inner.len() != text.len() && text.starts_with('\'') {
        return SHELL_APOSTROPHE.replace_all(inner, "'");
    }
    // A POSIX-style drag can use backslash-space on Windows as well.
    // Leave native drive and UNC paths untouched.
    if cfg!(windows) && text == inner && inner.contains('/') && !windows_drive(inner.as_bytes())
        && !inner.starts_with(['/', '\\']) && inner.contains("\\ ")
        && inner.split("\\ ").all(|part| !part.contains('\\'))
    {
        return Cow::Owned(inner.replace("\\ ", " "));
    }
    if cfg!(windows) || windows_drive(inner.as_bytes()) || !inner.contains('\\') {
        return Cow::Borrowed(inner);
    }
    let mut chars = inner.chars().peekable();
    let mut path = String::with_capacity(inner.len());
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek().is_some_and(|c| *c == ' ' || c.is_ascii_punctuation()) {
            path.push(chars.next().unwrap());
        } else {
            path.push(ch);
        }
    }
    Cow::Owned(path)
}

fn image_path(piece: &str) -> Option<String> {
    let source = piece.trim();
    let inner = unquote(source);
    let unescape = |text: &str| {
        #[cfg(target_os = "linux")]
        if crate::platform::platform() == crate::platform::Platform::Wsl && crate::platform::wsl::is_windows_path(text) {
            return text.to_string();
        }
        unescape(text)
    };
    let path = if source.starts_with('\'') && inner.len() != source.len() {
        unescape(&SHELL_APOSTROPHE.replace_all(inner, "'"))
    } else {
        unescape(inner)
    };
    IMAGE_PATH.is_match(&path).then_some(path)
}

fn windows_drive(path: &[u8]) -> bool {
    matches!(path, [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
}

fn is_drop_fragment(piece: &str) -> bool {
    let piece = piece.trim();
    if piece.contains('\r') { return false; }
    let windows = |p: &str| windows_drive(p.as_bytes()) || p.starts_with("\\\\");
    let unquoted = unquote(piece);
    if unquoted.len() != piece.len() {
        return windows(unquoted) || unquoted.strip_prefix('/')
            .and_then(|rest| rest.split_once('/')).is_some_and(|(parent, _)| !parent.is_empty());
    }
    let absolute = windows(piece) || piece.strip_prefix('/').is_some_and(|rest| !rest.starts_with('/') && DROP_ROOT.is_match(rest));
    absolute && (!piece.as_bytes().windows(2).any(|pair| pair[1] == b' ' && pair[0] != b'\\') || image_path(piece).is_some())
}

fn split_paths(text: &str) -> Vec<(&str, bool)> {
    let trigger = if text.contains('\\') {
        IMAGE_TRIGGER.is_match(&text.replace('\\', ""))
    } else {
        IMAGE_TRIGGER.is_match(text)
    };
    if !trigger { return Vec::new(); }
    let mut pieces = Vec::new();
    for line in text.split('\n').filter(|line| !line.trim().is_empty()) {
        let first = pieces.len();
        let mut start = 0;
        for (index, _) in line.match_indices(' ') {
            let rest = &line[index + 1..];
            let path = rest.strip_prefix(['\'', '"']).unwrap_or(rest);
            if path.starts_with('/') || windows_drive(path.as_bytes()) {
                let piece = &line[start..index];
                if !piece.trim().is_empty() { pieces.push((piece, true)); }
                start = index + 1;
            }
        }
        if !line[start..].trim().is_empty() { pieces.push((&line[start..], true)); }
        if pieces.len() > first + 1 && !pieces[first..].iter().all(|(piece, _)| is_drop_fragment(piece)) {
            pieces.truncate(first);
            pieces.push((line, false));
        }
    }
    pieces
}

fn read_candidate(path: PathBuf, rt: &Runtime, cwd: &Path, limits: &Limits) -> Read {
    #[cfg(target_os = "linux")]
    let path = match path.to_str() {
        Some(text) if crate::platform::platform() == crate::platform::Platform::Wsl && crate::platform::wsl::is_windows_path(text) => {
            PathBuf::from(crate::platform::wsl::to_local_path(text, std::env::var("WSL_DISTRO_NAME").ok().filter(|name| !name.is_empty()).as_deref()))
        }
        _ => path,
    };
    let bytes = if path.is_absolute() {
        read_permitted(rt, cwd, &path)
    } else {
        // A bare name is the file the clipboard holds, dropped by name.
        match clipboard_file() {
            Some(file) if Path::new(&file).file_name().is_some_and(|name| name == path.as_os_str()) => {
                read_permitted(rt, cwd, Path::new(&file))
            }
            _ => return Read::Nothing,
        }
    };
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(read) => return read,
    };
    if bytes.is_empty() {
        crate::skills::debug_log_at("WARN", &format!("Image file is empty: {}", path.display()));
        return Read::Nothing;
    }
    let bytes = if image_input::is_bmp(&bytes) {
        match image_input::bmp_to_png(&bytes) {
            Ok(png) => png,
            Err(error) => return Read::Threw(error),
        }
    } else {
        bytes
    };
    if image_input::sniff(&bytes).is_none() {
        crate::skills::debug_log_at(
            "WARN",
            &format!("Pasted path has image extension but content is not a supported image: {}", path.display()),
        );
        return Read::Nothing;
    }
    match image_input::prepare(&bytes, limits) {
        Ok(prepared) => Read::Image(PastedImage {
            base64: base64::engine::general_purpose::STANDARD.encode(&prepared.bytes),
            dimensions: prepared.dimensions,
            source_path: Some(path),
        }),
        Err(message) => Read::Threw(message),
    }
}

fn read_permitted(rt: &Runtime, cwd: &Path, path: &Path) -> Result<Vec<u8>, Read> {
    let refused = || {
        crate::skills::debug_log_at("WARN", "Pasted path is not read: the read is refused");
        Err(Read::Refused)
    };
    let denied = |candidate: &Path| {
        let policy = rt.policy.lock().unwrap_or_else(|error| error.into_inner());
        let input = json!({"file_path": candidate.to_string_lossy()});
        matches!(policy.judge_at(cwd, "Read", &input), crate::permissions::Verdict::Deny(_))
    };
    if denied(path) {
        return refused();
    }
    let network = rt.policy.lock().unwrap_or_else(|error| error.into_inner()).pasted_path_network(path);
    match network {
        Some(true) => {
            return std::fs::read(path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound { Read::Nothing } else { Read::Refused }
            });
        }
        Some(false) => return refused(),
        None => {}
    }
    let real = crate::platform::canonicalize(path);
    if real.as_deref().is_ok_and(|real| denied(real)) {
        return refused();
    }
    let actual = match real {
        Ok(actual) => actual,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(Read::Nothing),
        Err(_) => return Err(Read::Refused),
    };
    crate::tools::files::read_landed_file(path, &actual).ok_or_else(|| {
        crate::skills::debug_log_at("WARN", "Pasted path is not read where it lands");
        Read::Refused
    })
}

fn temp_root() -> Option<PathBuf> {
    match crate::temp_root::ensure() {
        Ok(root) => Some(root),
        Err(error) => {
            crate::skills::debug_log_at("WARN", &format!("The paste folder is not used: {error}"));
            None
        }
    }
}

fn shell_quote(text: &str) -> String {
    if text.is_empty() {
        return "''".into();
    }
    if text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_./:=@+,-".contains(&byte)) {
        return text.into();
    }
    format!("'{}'", text.replace('\'', "'\"'\"'"))
}

struct Commands {
    check: String,
    save: String,
}

fn commands(path: &Path) -> Option<Commands> {
    let shown = path.to_string_lossy().into_owned();
    let quoted = shell_quote(&shown);
    if cfg!(target_os = "macos") {
        let open = format!(
            "set fp to open for access POSIX file \"{}\" with write permission",
            shown.replace('\\', "\\\\").replace('"', "\\\"")
        );
        return Some(Commands {
            check: "osascript -e 'the clipboard as \u{ab}class PNGf\u{bb}'".into(),
            save: format!(
                "osascript -e 'set png_data to (the clipboard as \u{ab}class PNGf\u{bb})' -e {} -e 'write png_data to fp' -e 'close access fp'",
                shell_quote(&open)
            ),
        });
    }
    if cfg!(target_os = "linux") {
        return Some(Commands {
            check: r#"xclip -selection clipboard -t TARGETS -o 2>/dev/null | grep -E "image/(png|jpeg|jpg|gif|webp|bmp)" || wl-paste -l 2>/dev/null | grep -E "image/(png|jpeg|jpg|gif|webp|bmp)""#.into(),
            save: format!(
                "xclip -selection clipboard -t image/png -o > {quoted} 2>/dev/null || wl-paste --type image/png > {quoted} 2>/dev/null || xclip -selection clipboard -t image/bmp -o > {quoted} 2>/dev/null || wl-paste --type image/bmp > {quoted}"
            ),
        });
    }
    None
}

fn shell(command: &str) -> bool {
    crate::platform::command("sh")
        .arg("-c")
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn capture(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let (code, out) = run_within(program, args, timeout)?;
    (code == Some(0)).then_some(out)
}

fn run_within(program: &str, args: &[&str], timeout: Duration) -> Option<(Option<i32>, String)> {
    let mut child = crate::platform::command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.read_to_end(&mut out);
        out
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = reader.join().ok()?;
    Some((status.and_then(|status| status.code()), String::from_utf8_lossy(&out).into_owned()))
}

const POWERSHELL_GET_CLIPBOARD: &str = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-Clipboard -Raw";

const NO_IMAGE_EXIT: i32 = 2;

const SAVE_TIMEOUT: Duration = Duration::from_millis(30_000);

fn powershell_literal(text: &str) -> Option<String> {
    if text.chars().any(|ch| ('\u{2018}'..='\u{201f}').contains(&ch)) {
        return None;
    }
    Some(format!("'{}'", text.replace('\'', "''")))
}

fn windows_save_image(path: &Path) -> Option<Vec<String>> {
    let literal = powershell_literal(&path.to_string_lossy())?;
    let script = format!(
        "$ErrorActionPreference = 'Stop'; try {{ Add-Type -AssemblyName System.Windows.Forms; $img = [System.Windows.Forms.Clipboard]::GetImage() }} catch {{ exit {NO_IMAGE_EXIT} }}; if ($null -eq $img) {{ exit {NO_IMAGE_EXIT} }}; $img.Save({literal}, [System.Drawing.Imaging.ImageFormat]::Png)"
    );
    Some(["powershell", "-NoProfile", "-NonInteractive", "-Sta", "-Command"].into_iter().map(str::to_string).chain([script]).collect())
}

struct ClipboardScratch(PathBuf);

impl Drop for ClipboardScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join(SCREENSHOT));
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn clipboard_image(limits: &Limits) -> Option<PastedImage> {
    let dir = temp_root()?.join(format!("clipboard-{}", uuid::Uuid::new_v4()));
    let path = dir.join(SCREENSHOT);
    let scratch = if cfg!(windows) {
        // No check step on Windows: the save itself exits 2 without an image.
        let argv = windows_save_image(&path)?;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).ok()?;
        let scratch = ClipboardScratch(dir);
        let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        let (code, _) = run_within(&argv[0], &args, SAVE_TIMEOUT)?;
        if code != Some(0) {
            return None;
        }
        scratch
    } else {
        let commands = commands(&path)?;
        if !shell(&commands.check) {
            return None;
        }
        std::fs::DirBuilder::new().mode(0o700).create(&dir).ok()?;
        let scratch = ClipboardScratch(dir);
        if !shell(&commands.save) {
            return None;
        }
        scratch
    };
    let mut bytes = std::fs::read(path).ok()?;
    drop(scratch);
    if image_input::is_bmp(&bytes) {
        bytes = image_input::bmp_to_png(&bytes).ok()?;
    }
    let prepared = image_input::prepare(&bytes, limits).ok()?;
    let base64 = base64::engine::general_purpose::STANDARD.encode(&prepared.bytes);
    Some(PastedImage { base64, dimensions: prepared.dimensions, source_path: None })
}

fn clipboard_file() -> Option<String> {
    let out = if cfg!(windows) {
        // `A.win32`: `Get-Clipboard -Raw` through PowerShell.
        capture("powershell", &["-NoProfile", "-Command", POWERSHELL_GET_CLIPBOARD], SAVE_TIMEOUT)?
    } else {
        let command = if cfg!(target_os = "macos") {
            "osascript -e 'get POSIX path of (the clipboard as \u{ab}class furl\u{bb})'"
        } else if cfg!(target_os = "linux") {
            "xclip -selection clipboard -t text/plain -o 2>/dev/null || wl-paste 2>/dev/null"
        } else {
            return None;
        };
        capture("sh", &["-c", command], Duration::from_secs(60))?
    };
    let trimmed = out.trim();
    (!out.is_empty()).then(|| trimmed.to_string())
}

fn clipboard_text() -> Option<String> {
    if cfg!(target_os = "macos") {
        return capture("pbpaste", &[], TEXT_TIMEOUT);
    }
    if cfg!(target_os = "linux") {
        let readers: [(&str, &[&str]); 3] = [
            ("wl-paste", &["--no-newline"]),
            ("xclip", &["-selection", "clipboard", "-o"]),
            ("xsel", &["--clipboard", "--output"]),
        ];
        return readers.iter().find_map(|(program, args)| capture(program, args, TEXT_TIMEOUT));
    }
    if cfg!(windows) {
        let text = capture("powershell", &["-NoProfile", "-NonInteractive", "-Command", POWERSHELL_GET_CLIPBOARD], TEXT_TIMEOUT)?.replace("\r\n", "\n");
        return Some(text.strip_suffix('\n').map(str::to_string).unwrap_or(text));
    }
    None
}

fn binary_garbage(text: &str) -> bool {
    if text.contains('\0') {
        return true;
    }
    let head: Vec<u16> = text.encode_utf16().take(4096).collect();
    if head.len() < 32 {
        return false;
    }
    let replaced = char::decode_utf16(head.iter().copied()).filter(|ch| matches!(ch, Ok('\u{fffd}'))).count();
    replaced as f64 / head.len() as f64 > 0.05
}

fn missing_clipboard_tool() -> Option<&'static str> {
    if !cfg!(target_os = "linux") || is_ssh() {
        return None;
    }
    if crate::env_registry::js_truthy("WAYLAND_DISPLAY") {
        return crate::terminal_io::which("wl-paste").is_none().then_some("wl-clipboard");
    }
    (crate::env_registry::js_truthy("DISPLAY") && crate::terminal_io::which("xclip").is_none()).then_some("xclip")
}

fn is_ssh() -> bool {
    ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"].iter().any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

pub(super) struct Submission {
    blocks: Vec<ContentBlock>,
    block_count: usize,
    ids: Vec<u64>,
    companions: Vec<String>,
    rows: Vec<UiItem>,
}

pub(super) fn prompt_media(app: &App, input: Option<&InputState>) -> Vec<crate::mods::media::Item> {
    let Some(input) = input else { return Vec::new() };
    let mut images: Vec<(u64, &PastedImage)> = input.pastes.iter().filter_map(|paste| paste.image.as_deref().map(|image| (paste.id as u64, image))).collect();
    images.sort_by_key(|(id, _)| *id);
    let limits = image_input::limits_for(&app.model);
    images
        .into_iter()
        .map(|(_, image)| {
            let bytes = base64::engine::general_purpose::STANDARD.decode(&image.base64).unwrap_or_default();
            let filename = image.source_path.as_deref().and_then(|path| path.file_name()).map(|name| name.to_string_lossy().into_owned());
            crate::mods::media::Item::pasted_image(bytes, filename, limits)
        })
        .collect()
}

pub(super) fn submission(app: &App, input: Option<&InputState>, origin: &SubmissionOrigin) -> Option<Submission> {
    if *origin != SubmissionOrigin::User {
        return None;
    }
    let mut images: Vec<(u64, &PastedImage)> = input?
        .pastes
        .iter()
        .filter_map(|paste| paste.image.as_deref().map(|image| (paste.id as u64, image)))
        .collect();
    if images.is_empty() {
        return None;
    }
    images.sort_by_key(|(id, _)| *id);
    let limits = image_input::limits_for(&app.model);
    let mut submission = Submission { blocks: Vec::new(), block_count: 0, ids: Vec::new(), companions: Vec::new(), rows: Vec::new() };
    for (id, image) in images {
        let stored = store(app, id, &image.base64);
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&image.base64) else { continue };
        let block = image_input::image_block(&bytes, &limits);
        let is_image = block.is_image();
        let dimensions = block.dimensions;
        let Ok(content) = serde_json::from_value::<ContentBlock>(block.block) else { continue };
        if !is_image {
            if let ContentBlock::Text { text, .. } = &content {
                submission.rows.push(UiItem::User(super::Prompt::sent_now(text.clone())));
            }
            submission.blocks.push(content);
            continue;
        }
        submission.blocks.push(content);
        submission.ids.push(id);
        let stored_path = stored.as_deref().map(|path| path.to_string_lossy().into_owned());
        let thumbnail = if thumbnails_enabled() { thumbnail(&bytes, &limits) } else { None };
        submission.rows.push(UiItem::PastedImage(ImageRow { id: Some(id), starts_turn: false, path: stored_path, thumbnail }));
        let source = image.source_path.as_deref().or(stored.as_deref()).map(|path| path.to_string_lossy().into_owned());
        if let Some(line) = image_input::companion(dimensions.or(image.dimensions), source.as_deref()) {
            submission.companions.push(line);
        }
    }
    submission.block_count = submission.blocks.len();
    Some(submission)
}

impl Submission {
    pub(super) fn take_rows(&mut self) -> Vec<UiItem> {
        std::mem::take(&mut self.rows)
    }

    pub(super) fn attach(&mut self, message: &mut Message) -> usize {
        let added = self.block_count + self.companions.len();
        message.content.append(&mut self.blocks);
        message.content.extend(self.companions.iter().cloned().map(ContentBlock::text));
        added
    }
}

pub(super) fn persist(rt: &Runtime, message: &Message, origin: InteractiveMessageOrigin<'_>, images: Option<&Submission>, defer: bool) -> Vec<String> {
    let (permission_mode, starts_query) = match (&origin, images) {
        (InteractiveMessageOrigin::Typed { permission_mode }, Some(_)) => (*permission_mode, true),
        (InteractiveMessageOrigin::Stopped { permission_mode }, Some(_)) => (*permission_mode, false),
        _ => {
            super::persist(rt, message, origin);
            return Vec::new();
        }
    };
    let Some(images) = images else { return Vec::new() };
    let Some(start) = message.content.len().checked_sub(images.companions.len() + images.block_count + 1) else {
        super::persist(rt, message, origin);
        return Vec::new();
    };
    let prompt = &message.content[start..start + images.block_count + 1];
    let projection = match &prompt[0] {
        ContentBlock::Text { text, .. } => text.clone(),
        _ => String::new(),
    };
    let content = crate::transcript::InputContent::Blocks(prompt.to_vec());
    let (now, held): (&[String], Vec<String>) = if defer { (&[], images.companions.clone()) } else { (&images.companions, Vec::new()) };
    if let Ok(mut guard) = rt.session.lock() {
        if let Some(session) = guard.as_mut() {
            if let Err(error) = session.append_typed_content(
                &content,
                &projection,
                permission_mode,
                starts_query,
                &images.ids,
                now,
            ) {
                crate::skills::debug_log_line(&format!("Could not record interactive message: {error}"));
            }
        }
    }
    held
}

pub(super) struct ImageRow {
    id: Option<u64>,
    starts_turn: bool,
    path: Option<String>,
    thumbnail: Option<Thumbnail>,
}

struct Thumbnail {
    key: String,
    source: serde_json::Value,
    width: usize,
    height: usize,
}

fn thumbnails_enabled() -> bool {
    crate::config::env_flag("CLAUDE_CODE_IMAGE_THUMBNAILS") == Some(true)
        && !crate::terminal_setup::screen_reader_on()
}

fn thumbnail(bytes: &[u8], limits: &Limits) -> Option<Thumbnail> {
    let format = image::guess_format(bytes).ok()?;
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(bytes), format);
    // Resumed transcripts need not have gone through the paste size checks.
    // Apply limits before decoding and never forward the original payload.
    let mut bounds = image::Limits::default();
    bounds.max_image_width = Some(limits.reject_max_width);
    bounds.max_image_height = Some(limits.reject_max_height);
    reader.limits(bounds);
    let decoded = reader.decode().ok()?;
    let side = crate::terminal_io::images::DIACRITICS.len() as u32;
    let pixels = if decoded.width().max(decoded.height()) > side {
        decoded.thumbnail(side, side).into_rgba8()
    } else {
        decoded.into_rgba8()
    };
    let width = pixels.width() as usize;
    let height = pixels.height() as usize;
    let png = super::stats_png::encode_png(pixels.as_raw(), width, height);
    let source = json!({"png": base64::engine::general_purpose::STANDARD.encode(png)});
    // Identical images at different transcript positions still need distinct
    // placement IDs (in particular iTerm requires one origin per ID).
    Some(Thumbnail { key: uuid::Uuid::new_v4().to_string(), source, width, height })
}

fn restored_thumbnail(block: &ContentBlock) -> Option<Thumbnail> {
    let ContentBlock::Image { source, .. } = block else { return None };
    if !thumbnails_enabled() || source.get("type")?.as_str()? != "base64" {
        return None;
    }
    let limits = image_input::limits_for("");
    let data = source.get("data")?.as_str()?;
    if data.len() > limits.max_base64_size {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(data).ok()?;
    thumbnail(&bytes, &limits)
}

impl Thumbnail {
    fn cells(&self, room: usize, (cw, ch): (u16, u16)) -> (usize, usize) {
        let (cw, ch) = (usize::from(cw), usize::from(ch));
        let columns = self.width.div_ceil(cw).min(room);
        let rows = (self.height * (columns * cw).min(self.width)).div_ceil(self.width * ch);
        (columns, rows)
    }

    fn append(&self, width: u16, lines: &mut Vec<Line<'static>>) {
        use super::{term_images, term_query};
        if width == 0 || crate::terminal_io::screen_reader::plain() {
            return;
        }
        // The mod API can force a send even without a graphics probe.
        // A transcript preview must not treat that as terminal detection.
        if crate::config::env_flag("CLAUDE_CODE_FORCE_TERMINAL_IMAGES") == Some(true)
            && !crate::terminal_io::images::kitty_graphics_terminal(term_query::version_reply().as_deref())
        {
            return;
        }
        let Some(cell) = term_query::cell_pixels() else { return };
        let (columns, rows) = self.cells(width as usize, cell);
        let Some((id, protocol)) = term_images::image("image_thumbnail", Some(&self.key), &self.source, columns, rows) else { return };
        lines.extend(term_images::placeholder_rows(id, protocol, columns, rows, width as usize).into_iter().map(Line::from));
    }
}

const RESTORED_ID: &str = "imagePasteId";

pub(super) fn stamp_restored(message: &mut Message, record: &serde_json::Value) {
    let Some(ids) = record.get("imagePasteIds").and_then(serde_json::Value::as_array) else { return };
    let mut ids = ids.iter();
    for block in &mut message.content {
        if let ContentBlock::Image { fields, .. } = block {
            match ids.next().and_then(serde_json::Value::as_u64) {
                Some(id) => {
                    fields.insert(RESTORED_ID.into(), json!(id));
                }
                None => break,
            }
        }
    }
}

pub(super) fn restored_row(message: &Message, index: usize) -> UiItem {
    let stamped = match &message.content[index] {
        ContentBlock::Image { fields, .. } => fields.get(RESTORED_ID).and_then(serde_json::Value::as_u64),
        _ => None,
    };
    let place = message.content[..index].iter().filter(|block| matches!(block, ContentBlock::Image { .. })).count() as u64 + 1;
    let thumbnail = restored_thumbnail(&message.content[index]);
    UiItem::PastedImage(ImageRow { id: Some(stamped.unwrap_or(place)), starts_turn: index == 0, path: None, thumbnail })
}

pub(super) fn item_lines(row: &ImageRow, width: u16, theme: &Theme, lines: &mut Vec<Line<'static>>) {
    let label = row.id.map_or_else(|| "[Image]".to_string(), |id| format!("[Image #{id}]"));
    let link = row.path.as_deref().and_then(super::md_link::path_link);
    if row.starts_turn {
        if !lines.is_empty() {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(label, link.unwrap_or_default())));
    } else {
        let start = lines.len();
        lines.extend(misc_panels::result_lines_with(&label, width as usize, theme, true));
        if let Some(link) = link {
            for line in &mut lines[start..] {
                link_label(line, &label, link);
            }
        }
    }
    if let Some(thumbnail) = &row.thumbnail {
        thumbnail.append(width, lines);
    }
}

fn link_label(line: &mut Line<'static>, label: &str, link: ratatui::style::Style) {
    let Some(index) = line.spans.iter().position(|span| span.content.ends_with(label)) else { return };
    let span = line.spans.remove(index);
    let head = &span.content[..span.content.len() - label.len()];
    let mut parts = Vec::with_capacity(2);
    if !head.is_empty() {
        parts.push(Span::styled(head.to_string(), span.style));
    }
    parts.push(Span::styled(label.to_string(), span.style.patch(link)));
    line.spans.splice(index..index, parts);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_row_keeps_the_no_break_gutter() {
        let theme = super::super::markdown::Theme::for_name("dark");
        let row = ImageRow { id: Some(1), starts_turn: false, path: None, thumbnail: None };
        let mut lines = Vec::new();
        item_lines(&row, 100, &theme, &mut lines);
        let text: String = lines[0].spans.iter().map(|span| span.content.as_ref()).collect();
        assert_eq!(text, "  \u{23bf} \u{a0}[Image #1]");
    }

    #[test]
    fn transcript_thumbnails_bound_decoding_and_fit_narrow_cells() {
        let mut limits = image_input::limits_for("");
        let png = super::super::stats_png::encode_png(&vec![255; 64 * 32 * 4], 64, 32);
        let preview = thumbnail(&png, &limits).unwrap();
        assert_eq!(preview.cells(80, (8, 16)), (8, 2));
        assert_eq!(preview.cells(3, (8, 16)), (3, 1));
        let payload = base64::engine::general_purpose::STANDARD.decode(preview.source["png"].as_str().unwrap()).unwrap();
        assert_eq!(image_input::header_dimensions(&payload), Some((64, 32)));
        limits.reject_max_width = 63;
        assert!(thumbnail(&png, &limits).is_none());
        assert!(thumbnail(b"not an image", &limits).is_none());
    }

    #[test]
    fn a_stored_image_label_links_to_its_copy() {
        let link = crate::ansi::link_style(crate::ansi::register_link("file:///tmp/s/1.png").expect("a link id"));
        let mut line = Line::from(vec![Span::raw("  \u{23bf} "), Span::raw("\u{a0}[Image #1]")]);
        link_label(&mut line, "[Image #1]", link);
        let text: String = line.spans.iter().map(|span| span.content.as_ref()).collect();
        assert_eq!(text, "  \u{23bf} \u{a0}[Image #1]");
        let labelled = line.spans.iter().find(|span| span.content == "[Image #1]").expect("the label span");
        assert_eq!(labelled.style.underline_color, link.underline_color);
        assert!(!labelled.style.add_modifier.contains(ratatui::style::Modifier::UNDERLINED));
        assert!(line.spans.iter().filter(|span| span.content != "[Image #1]").all(|span| span.style.underline_color.is_none()));
    }

    #[test]
    fn pasted_paths_split_and_unescape() {
        assert_eq!(split_paths("/a/one.png /b/two.jpg"), vec![("/a/one.png", true), ("/b/two.jpg", true)]);
        assert_eq!(split_paths("note\n\n/a/my\\ pic.png"), vec![("note", true), ("/a/my\\ pic.png", true)]);
        assert_eq!(image_path("'/a/my\\ pic.PNG'").as_deref(), Some("/a/my pic.PNG"));
        assert_eq!(image_path(" \"/x/y.webp\" ").as_deref(), Some("/x/y.webp"));
        assert_eq!(image_path(r#"'/x/it'\''s.png'"#).as_deref(), Some("/x/it's.png"));
        assert_eq!(image_path(r#"'/x/it'"'"'s.png'"#).as_deref(), Some("/x/it's.png"));
        assert_eq!(image_path("/x/y.pdf"), None);
        assert_eq!(unescape(r"C:\\dir\\a.png"), r"C:\dir\a.png");
        assert_eq!(unquote("\""), "");
    }

    #[test]
    fn same_line_drop_groups_quoted_files_but_not_prose() {
        assert_eq!(split_paths(r#""/t/my photo.png" '/t/second photo.jpg'"#),
            vec![(r#""/t/my photo.png""#, true), ("'/t/second photo.jpg'", true)]);
        for prose in ["see /t/photo.png", "/t/one.png isn't the same as /t/two.png"] {
            assert_eq!(split_paths(prose), vec![(prose, false)]);
        }
        assert!(split_paths("/t/upper.PNG").is_empty());
    }

    #[test]
    fn a_partial_image_paste_keeps_every_unattached_piece_in_order() {
        let text = "/t/good.png /t/missing.jpg\nnotes\nnested/picture.png\n/t/also-good.webp\n/t/denied.png";
        assert_eq!(remaining_paths(text, [0, 4].into_iter(), false), "/t/missing.jpg\nnotes\nnested/picture.png\n/t/denied.png");
        let screenshot = "/tmp/TemporaryItems/a_screencaptureui_b/Screenshot.png\nNotes\n/t/missing.png";
        assert_eq!(remaining_paths(screenshot, std::iter::empty(), true), "Notes\n/t/missing.png");
    }

    #[test]
    fn shell_quoting_matches_the_reference() {
        assert_eq!(shell_quote("/tmp/claude-501/claude_cli_latest_screenshot.png"), "/tmp/claude-501/claude_cli_latest_screenshot.png");
        assert_eq!(shell_quote("it's here"), "'it'\"'\"'s here'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn binary_text_is_not_pasted() {
        assert!(binary_garbage("a\0b"));
        assert!(!binary_garbage("short \u{fffd}"));
        assert!(binary_garbage(&"\u{fffd}".repeat(40)));
        assert!(!binary_garbage(&"plain text ".repeat(10)));
    }

    #[test]
    fn resumed_rows_take_their_paste_ids() {
        let image = || serde_json::from_value::<ContentBlock>(json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA=="}})).unwrap();
        let mut message = Message::user_blocks(vec![ContentBlock::text("look [Image #3]"), image(), image()]);
        stamp_restored(&mut message, &json!({"imagePasteIds": [3]}));
        let ids: Vec<_> = (1..3).map(|index| match restored_row(&message, index) {
            UiItem::PastedImage(row) => (row.id, row.starts_turn),
            _ => unreachable!(),
        }).collect();
        assert_eq!(ids, vec![(Some(3), false), (Some(2), false)]);
    }

    #[test]
    fn an_image_read_while_typing_lands_where_it_began_with_a_space_after() {
        let gesture = |before: &str, after: &str, follows_pill| Gesture { before: before.into(), after: after.into(), follows_pill };
        assert_eq!(gesture_insert("see hello!", &gesture("see ", "!", false), "[Image #1]"), Some((4, "[Image #1] ".to_string())));
        assert_eq!(gesture_insert("see , ok", &gesture("see ", "", false), "[Image #2]"), Some((4, "[Image #2]".to_string())));
        assert_eq!(gesture_insert("[Image #1]more", &gesture("[Image #1]", "", true), "[Image #2]"), Some((10, " [Image #2] ".to_string())));
        assert_eq!(gesture_insert("see ", &gesture("see ", "", false), "[Image #1]"), None, "nothing typed");
        assert_eq!(gesture_insert("say hello", &gesture("see ", "", false), "[Image #1]"), None, "the text before changed");
    }

    #[tokio::test]
    async fn an_empty_paste_reads_the_clipboard_after_the_debounce_and_holds_enter() {
        let cwd = std::env::temp_dir().join(format!("empty-paste-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let (mut app, _events) = App::for_test(&cwd);
        assert_eq!(intercept(&mut app, ""), cfg!(target_os = "macos"));
        app.image_paste.clipboard_due = Some(Instant::now() + DEBOUNCE);
        assert!(pasting(&app));
        assert!(key(&mut app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)), "Enter waits for the read");
        poll(&mut app);
        assert!(app.image_paste.job.is_none(), "not before the debounce ends");
        std::thread::sleep(DEBOUNCE);
        poll(&mut app);
        assert!(app.image_paste.clipboard_due.is_none());
        let _ = std::fs::remove_dir_all(&cwd);
    }
}
