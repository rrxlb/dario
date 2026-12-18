use crate::agent::RunOptions;
use crate::api::{ContentBlock, Message};
use crate::tools::{self, Runtime};
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

const FEATURE: &str = "tengu_passport_quail";
const PRINT_FEATURE: &str = "tengu_slate_thimble";
const EVERY_N_TURNS: &str = "tengu_bramble_lintel";
const MAX_ROUNDS: usize = 5;
const PROSE_WORDS: usize = 3;
const LISTED_FILES: usize = 200;
const AMBIENT_NOTE: &str = "This is ambient context \u{2014} do not narrate it to the user unless they ask or it is directly relevant to their request.";
const HEAD_LINES: usize = 30;

#[derive(Default)]
struct State {
    cursor: usize,
    running: bool,
    stash: Option<Stash>,
    turns: u32,
}

struct Stash {
    messages: Vec<Message>,
}

static STATE: Mutex<State> = Mutex::new(State { cursor: 0, running: false, stash: None, turns: 0 });

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|error| error.into_inner())
}

static FORKS: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub fn fork_owns(path: &Path) -> bool {
    FORKS.lock().unwrap_or_else(|error| error.into_inner()).iter().any(|dir| path.starts_with(dir))
}

#[derive(Clone, Debug)]
pub struct Update {
    pub source: &'static str,
    pub summary: String,
    pub paths: Vec<PathBuf>,
    pub in_context: Vec<PathBuf>,
}

static PENDING: Mutex<Vec<Update>> = Mutex::new(Vec::new());

pub fn enqueue(update: Update) {
    PENDING.lock().unwrap_or_else(|error| error.into_inner()).push(update);
}

pub fn take_updates() -> Vec<Update> {
    std::mem::take(&mut *PENDING.lock().unwrap_or_else(|error| error.into_inner()))
}

pub fn attachment(update: &Update) -> Value {
    json!({
        "type": "memory_update",
        "source": update.source,
        "summary": update.summary,
        "paths": update.paths,
        "inContextPaths": update.in_context,
    })
}

fn source_label(source: &str) -> &'static str {
    match source {
        "dream" => "Background memory consolidation",
        "extract" => "Background memory extraction",
        _ => "A background memory process",
    }
}

pub fn note_text(update: &Update) -> String {
    let mut lines = vec![format!("{} updated your memory directory: {}", source_label(update.source), update.summary)];
    let shown = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|path| crate::memory_text::sanitize(&path.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !update.paths.is_empty() {
        lines.push(format!("Files changed: {}", shown(&update.paths)));
    }
    if !update.in_context.is_empty() {
        lines.push(format!(
            "Your loaded copy of {} is now stale relative to disk \u{2014} Read it again if you need current contents.",
            shown(&update.in_context)
        ));
    }
    lines.push(AMBIENT_NOTE.to_string());
    lines.join("\n")
}

fn memory_dir(cwd: &Path, bare: bool) -> Option<String> {
    let dir = crate::config::auto_memory_path(cwd, bare)?;
    let text = dir.to_string_lossy().into_owned();
    Some(if text.ends_with('/') { text } else { format!("{text}/") })
}

pub fn enabled(rt: &Runtime, opts: &RunOptions) -> bool {
    rt.depth == 0
        && opts.task.is_none()
        && !rt.bare
        && matches!(crate::config::growthbook_feature(FEATURE), Some(Value::Bool(true)))
        && (opts.interactive || matches!(crate::config::growthbook_feature(PRINT_FEATURE), Some(Value::Bool(true))))
        && crate::config::auto_memory_enabled()
}

pub fn reset() {
    crate::memory_hosted::reset();
    let mut state = state();
    state.cursor = 0;
    state.stash = None;
    state.turns = 0;
}

fn counted(message: &Message) -> usize {
    match message.role.as_str() {
        "assistant" => message.content.len().max(1),
        "user" => match message.content.iter().filter(|block| matches!(block, ContentBlock::ToolResult { .. })).count() {
            0 => 1,
            results => results,
        },
        _ => 0,
    }
}

fn typed_words(message: &Message) -> usize {
    if message.role != "user" {
        return 0;
    }
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text, .. } if !text.trim_start().starts_with("<system-reminder>") => Some(text.as_str()),
            _ => None,
        })
        .map(|text| text.split_whitespace().count())
        .max()
        .unwrap_or(0)
}

fn has_prose(messages: &[Message], cursor: usize) -> bool {
    let from = if cursor <= messages.len() { cursor } else { 0 };
    messages[from..].iter().any(|message| typed_words(message) >= PROSE_WORDS)
}

fn normalized(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn in_memory(path: &str, dir: &str) -> bool {
    if !(path.starts_with('/') || Path::new(path).is_absolute()) || !path.ends_with(".md") {
        return false;
    }
    let target = normalized(Path::new(path));
    let base = normalized(Path::new(dir));
    let Ok(relative) = target.strip_prefix(&base) else { return false };
    if relative.as_os_str().is_empty() || relative.to_string_lossy().contains(':') {
        return false;
    }
    // A link inside the folder must not lead out of it.
    match target.parent().map(crate::platform::canonicalize) {
        Some(Ok(parent)) => crate::platform::canonicalize(&base).map_or(true, |root| parent.starts_with(root)),
        _ => true,
    }
}

fn file_path(block: &ContentBlock) -> Option<(&str, &str)> {
    let ContentBlock::ToolUse { name, input, .. } = block else { return None };
    if !matches!(name.as_str(), "Edit" | "Write") {
        return None;
    }
    Some((name, input.get("file_path")?.as_str()?))
}

fn wrote_memory_itself(messages: &[Message], cursor: usize, dir: &str) -> bool {
    let from = if cursor <= messages.len() { cursor } else { 0 };
    messages[from..]
        .iter()
        .filter(|message| message.role == "assistant")
        .flat_map(|message| message.content.iter())
        .filter_map(file_path)
        .any(|(_, path)| path.starts_with('/') && normalized(Path::new(path)).starts_with(normalized(Path::new(dir))))
}

const READ_TOOLS: [&str; 3] = ["Read", "Grep", "Glob"];

const READ_ONLY_PROGRAMS: [&str; 15] = [
    "ls", "find", "cat", "stat", "wc", "head", "tail", "grep", "rg", "file", "du", "basename", "dirname", "realpath", "pwd",
];

fn read_only_shell(command: &str) -> bool {
    if command.chars().any(|c| matches!(c, ';' | '&' | '|' | '<' | '>' | '$' | '`' | '\n' | '(' | ')' | '{' | '}')) {
        return false;
    }
    let words: Vec<&str> = command.split_whitespace().collect();
    let Some(first) = words.first() else { return false };
    let program = first.rsplit('/').next().unwrap_or(first);
    if !READ_ONLY_PROGRAMS.contains(&program) {
        return false;
    }
    !(program == "find"
        && words.iter().any(|word| {
            matches!(*word, "-exec" | "-execdir" | "-ok" | "-okdir" | "-delete" | "-fprint" | "-fprintf" | "-fls" | "-fprint0")
        }))
}

fn memory_rm(command: &str, dir: &str) -> bool {
    if command.chars().any(|c| matches!(c, ';' | '&' | '|' | '<' | '>' | '$' | '`' | '\n' | '(' | ')' | '{' | '}')) {
        return false;
    }
    let words: Vec<&str> = command.split_whitespace().collect();
    if words.first() != Some(&"rm") {
        return false;
    }
    let mut targets = 0;
    let mut literal = false;
    for word in &words[1..] {
        if !literal {
            if *word == "--" {
                literal = true;
                continue;
            }
            if word.starts_with('-') {
                if matches!(*word, "-f" | "--force") {
                    continue;
                }
                return false;
            }
        }
        let path = word.trim_matches(|c| c == '"' || c == '\'');
        if path.contains(['*', '?', '[']) || !in_memory(path, dir) {
            return false;
        }
        let relative = normalized(Path::new(path));
        let relative = relative.strip_prefix(normalized(Path::new(dir))).unwrap_or(&relative).to_path_buf();
        if relative.components().any(|part| matches!(part.as_os_str().to_str(), Some(".git" | "agents"))) {
            return false;
        }
        targets += 1;
    }
    targets > 0
}

fn refusal(policy: &crate::permissions::PermissionPolicy, cwd: &Path, name: &str, input: &Value, dir: &str) -> Option<(&'static str, String)> {
    use crate::permissions::{Decision, Verdict};
    if name.starts_with("mcp__") {
        return Some(("mcp_tool", "MCP tools are not available to the memory agent".to_string()));
    }
    match policy.rule_floor(cwd, name, input) {
        Some(Decision::Deny) => {
            let message = match policy.judge_at(cwd, name, input) {
                Verdict::Deny(denial) => denial.message,
                _ => "a configured permission rule blocks this call for the memory agent".to_string(),
            };
            return Some(("permission_rule", message));
        }
        Some(Decision::Ask) => {
            return Some(("permission_rule", format!("Claude requested permissions to use {name}, but you haven't granted it yet.")));
        }
        Some(Decision::Allow) | None => {}
    }
    check(name, input, dir).err().map(|message| (if name == "Bash" { "shell_not_allowed" } else { "tool_not_allowed" }, message))
}

/// A deny or ask rule that would refuse every background write to the memory
/// folder.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Refusing {
    deny: bool,
    value: String,
    source: &'static str,
}

impl Refusing {
    fn of(deny: bool, rule: &crate::permissions::Rule) -> Self {
        let value = crate::editor_permissions::format_rule(&crate::editor_permissions::parse_rule(&rule.raw));
        Refusing { deny, value, source: rule.source }
    }

    pub(crate) fn named(&self) -> String {
        format!("the {} rule \"{}\"", if self.deny { "deny" } else { "ask" }, self.value)
    }

    /// The one-time notice saying why nothing is saved in the background.
    pub(crate) fn warning(&self, dir: &str) -> String {
        let from = format!("{} (from {})", self.named(), crate::permissions::source_display(self.source));
        let why = if self.deny {
            format!("{from} blocks those writes")
        } else {
            format!("{from} needs your approval for each write, and background saving can't ask")
        };
        format!(
            "Claude isn't saving memories to {dir} in the background: {why}. Saving resumes once that rule is removed or no longer covers that folder, and may then include what was skipped."
        )
    }
}

fn spelled(rule: &crate::permissions::Rule) -> String {
    match &rule.spec {
        Some(spec) => format!("{}({spec})", rule.tool),
        None => rule.tool.clone(),
    }
}

/// The first rule that would refuse a background memory write: a whole-tool
/// deny or ask rule on `Write` or `Edit`, then a deny or ask `Edit` path rule
/// covering the folder's index file.
pub(crate) fn refusing_rule(policy: &crate::permissions::PermissionPolicy, cwd: &Path, dir: &str) -> Option<Refusing> {
    for tool in ["Write", "Edit"] {
        if let Some(rule) = policy.deny.iter().find(|rule| rule.denies_entire_tool(tool)) {
            return Some(Refusing::of(true, rule));
        }
        if let Some(rule) = policy.ask.iter().find(|rule| rule.denies_entire_tool(tool)) {
            return Some(Refusing::of(false, rule));
        }
    }
    let index = json!({ "file_path": format!("{}/MEMORY.md", dir.trim_end_matches('/')) });
    for deny in [true, false] {
        let Some(matched) = policy.matched_rule(cwd, "Edit", &index, deny) else { continue };
        let rules = if deny { &policy.deny } else { &policy.ask };
        if let Some(rule) = rules.iter().find(|rule| spelled(rule) == matched) {
            return Some(Refusing::of(deny, rule));
        }
    }
    None
}

fn refusing_now(rt: &Runtime, dir: &str) -> Option<Refusing> {
    let cwd = rt.cwd.lock().map(|cwd| cwd.clone()).unwrap_or_default();
    let policy = rt.policy.lock().unwrap_or_else(|error| error.into_inner());
    refusing_rule(&policy, &cwd, dir)
}

static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn first_warning(warned: &std::sync::atomic::AtomicBool, refusing: &Refusing, dir: &str) -> Option<String> {
    (!warned.swap(true, std::sync::atomic::Ordering::SeqCst)).then(|| refusing.warning(dir))
}

/// Checks the session's rules before a background memory fork. A refused
/// pass is skipped, and the session is told why once.
pub(crate) fn refused_in_background(rt: &Runtime, dir: &str, log_prefix: &str) -> bool {
    let Some(refusing) = refusing_now(rt, dir) else { return false };
    crate::skills::debug_log_line(&format!("{log_prefix} {} would refuse memory writes", refusing.named()));
    if let Some(text) = first_warning(&WARNED, &refusing, dir) {
        WARNINGS.lock().unwrap_or_else(|error| error.into_inner()).push(text);
    }
    true
}

/// Warnings the interactive session shows as system warnings.
pub fn take_warnings() -> Vec<String> {
    std::mem::take(&mut *WARNINGS.lock().unwrap_or_else(|error| error.into_inner()))
}

fn gate(rt: &Runtime, name: &str, input: &Value, dir: &str) -> Result<(), String> {
    if !crate::config::auto_memory_enabled() {
        return Err("Auto memory is disabled.".into());
    }
    let cwd = rt.cwd.lock().map(|cwd| cwd.clone()).unwrap_or_default();
    let refused = {
        let policy = rt.policy.lock().unwrap_or_else(|error| error.into_inner());
        refusal(&policy, &cwd, name, input, dir)
    };
    match refused {
        None => Ok(()),
        Some((reason, message)) => {
            crate::skills::debug_log_line(&format!("[autoMem] denied {name} ({reason}): {message}"));
            Err(message)
        }
    }
}

fn check(name: &str, input: &Value, dir: &str) -> Result<(), String> {
    if READ_TOOLS.contains(&name) {
        return Ok(());
    }
    if name == "Bash" {
        let command = input.get("command").and_then(Value::as_str).unwrap_or_default();
        if read_only_shell(command) || memory_rm(command, dir) {
            return Ok(());
        }
        return Err(format!(
            "Only read-only shell commands and rm (no flags except -f) of .md files under {dir} (not protected subdirectories like .git or agents) are permitted in this context (ls, find, grep, cat, stat, wc, head, tail, and similar)"
        ));
    }
    if matches!(name, "Edit" | "Write") {
        if let Some(path) = input.get("file_path").and_then(Value::as_str) {
            if in_memory(path, dir) {
                return Ok(());
            }
        }
    }
    Err(format!("only Read, Grep, Glob, read-only Bash, and Edit/Write within {dir} are allowed"))
}

pub(crate) struct Listed {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) mtime: std::time::SystemTime,
    pub(crate) kind: Option<String>,
    pub(crate) description: Option<String>,
}

fn walk(root: &Path, relative: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root.join(relative)) else { return };
    for entry in entries.flatten() {
        let path = relative.join(entry.file_name());
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => walk(root, &path, out),
            Ok(kind) if kind.is_file() => out.push(path),
            _ => {}
        }
    }
}

fn head_fields(text: &str) -> (Option<String>, Option<String>) {
    let mut lines = text.lines().take(HEAD_LINES);
    if lines.next().map(str::trim_end) != Some("---") {
        return (None, None);
    }
    let (mut description, mut kind) = (None, None);
    for line in lines {
        if line.trim_end() == "---" {
            break;
        }
        let top = !line.starts_with([' ', '\t']);
        let Some((key, value)) = line.trim().split_once(':') else { continue };
        let value = value.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
        match key {
            "description" if top && !value.is_empty() => description = Some(value),
            "type" if matches!(value.as_str(), "user" | "feedback" | "project" | "reference") => kind = Some(value),
            _ => {}
        }
    }
    (description, kind)
}

pub(crate) fn scan(dir: &str) -> Vec<Listed> {
    let root = Path::new(dir);
    let mut paths = Vec::new();
    walk(root, Path::new(""), &mut paths);
    let mut listed: Vec<Listed> = paths
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "md") && path.file_name().is_some_and(|name| name != "MEMORY.md"))
        .filter_map(|path| {
            let full = root.join(&path);
            let mtime = std::fs::metadata(&full).ok()?.modified().ok()?;
            let text = std::fs::read(&full).ok()?;
            let head: String = String::from_utf8_lossy(&text).lines().take(HEAD_LINES).collect::<Vec<_>>().join("\n");
            let (description, kind) = head_fields(&head);
            Some(Listed { name: path.to_string_lossy().into_owned(), path: full, mtime, kind, description })
        })
        .collect();
    listed.sort_by(|a, b| b.mtime.cmp(&a.mtime));
    listed.truncate(LISTED_FILES);
    listed
}

pub(crate) fn listing(listed: &[Listed]) -> String {
    listed
        .iter()
        .map(|file| {
            let kind = file.kind.as_ref().map(|kind| format!("[{kind}] ")).unwrap_or_default();
            let stamp = chrono::DateTime::<chrono::Utc>::from(file.mtime).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let line = format!("- {kind}{} ({stamp})", file.name);
            match &file.description {
                Some(description) => format!("{line}: {description}"),
                None => line,
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn manifest(dir: &str) -> String {
    listing(&scan(dir))
}

pub(crate) fn rebuilt_index(dir: &Path) -> Option<String> {
    let mut paths = Vec::new();
    walk(dir, Path::new(""), &mut paths);
    let mut notes: Vec<(std::time::SystemTime, String, Option<String>)> = paths
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
        .filter_map(|path| {
            let full = dir.join(&path);
            let mtime = std::fs::metadata(&full).ok()?.modified().ok()?;
            let text = std::fs::read(&full).ok()?;
            let head: String = String::from_utf8_lossy(&text).lines().take(HEAD_LINES).collect::<Vec<_>>().join("\n");
            Some((mtime, path.to_string_lossy().into_owned(), head_fields(&head).0))
        })
        .collect();
    notes.sort_by(|a, b| b.0.cmp(&a.0));
    let mut out = String::new();
    for (_, name, description) in notes.iter().take(LISTED_FILES) {
        if name.contains(['[', ']', '(', ')', '\n', '\r']) {
            continue;
        }
        let line = format!("- [{}]({name})", name.trim_end_matches(".md").rsplit('/').next().unwrap_or(name));
        let description = description.as_deref().map(|d| d.split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_default();
        let room = 150usize.saturating_sub(line.chars().count() + 3);
        if description.is_empty() || room <= 1 {
            out.push_str(&line);
        } else {
            let cut: String = if description.chars().count() > room {
                description.chars().take(room - 1).collect::<String>() + "\u{2026}"
            } else {
                description
            };
            out.push_str(&format!("{line} \u{2014} {cut}"));
        }
        out.push('\n');
    }
    (!out.is_empty()).then_some(out)
}

pub fn prompt(new_messages: usize, existing: &str) -> String {
    let existing = if existing.is_empty() {
        String::new()
    } else {
        format!(
            "\n\n## Existing memory files\n\n{existing}\n\nCheck this list before writing \u{2014} update an existing file rather than creating a duplicate."
        )
    };
    [
        format!("You are now acting as the memory extraction subagent. Analyze the most recent ~{new_messages} messages above and use them to update your persistent memory systems."),
        String::new(),
        "Available tools: Read, Grep, Glob, read-only Bash (ls/find/cat/stat/wc/head/tail and similar), and Edit/Write for paths inside the memory directory only, and Bash rm of .md files inside the memory directory only (outside protected subdirectories like .git or agents; rm takes no flags except -f). All other tools \u{2014} MCP, Agent, write-capable Bash, etc \u{2014} will be denied.".to_string(),
        String::new(),
        "You have a limited turn budget. Edit requires a prior Read of the same file, so the efficient strategy is: turn 1 \u{2014} issue all Read calls in parallel for every file you might update; turn 2 \u{2014} issue all Write/Edit calls in parallel. Do not interleave reads and writes across multiple turns.".to_string(),
        String::new(),
        format!("You MUST only use content from the last ~{new_messages} messages to update your persistent memories. Do not waste any turns attempting to investigate or verify that content further \u{2014} no grepping source files, no reading code to confirm a pattern exists, no git commands.{existing}"),
        String::new(),
        "If nothing is worth saving, output only 'Nothing to save.' Do not explain why.".to_string(),
        String::new(),
        "If the user explicitly asks you to remember something, save it immediately as whichever type fits best. If they ask you to forget something, find and remove the relevant entry.".to_string(),
        String::new(),
        "Apply the memory types, what-not-to-save criteria, and frontmatter format from the Memory section of your system prompt \u{2014} it is already in your context above.".to_string(),
    ]
    .join("\n")
}

pub struct Saved {
    pub written: Vec<PathBuf>,
}

impl Saved {
    pub fn memories(&self) -> Vec<&PathBuf> {
        self.written.iter().filter(|path| path.file_name().is_some_and(|name| name != "MEMORY.md")).collect()
    }
}

pub fn record_saved(rt: &Runtime, saved: &Saved) -> usize {
    let paths: Vec<String> = saved.memories().iter().map(|path| path.to_string_lossy().into_owned()).collect();
    if paths.is_empty() {
        return 0;
    }
    if let Ok(mut guard) = rt.session.lock() {
        if let Some(session) = guard.as_mut() {
            session.record_system(
                vec![("subtype", json!("memory_saved")), ("writtenPaths", json!(paths))],
                vec![("isMeta", json!(false)), ("teamCount", json!(0))],
            );
        }
    }
    paths.len()
}

pub(crate) fn removed_notes(commands: &[String], dir: &str) -> Vec<PathBuf> {
    commands
        .iter()
        .filter(|command| command.trim_start().starts_with("rm") && memory_rm(command, dir))
        .flat_map(|command| command.split_whitespace().skip(1).map(str::to_string).collect::<Vec<_>>())
        .map(|word| word.trim_matches(|c| c == '"' || c == '\'').to_string())
        .filter(|path| in_memory(path, dir))
        .map(PathBuf::from)
        .collect()
}

fn counted_off(text: &str, spent: u64) -> String {
    let digits: String = text.trim_start_matches("<total_tokens>").chars().take_while(char::is_ascii_digit).collect();
    match digits.parse::<u64>() {
        Ok(left) => format!("<total_tokens>{} tokens left</total_tokens>", left.saturating_sub(spent)),
        Err(_) => text.to_string(),
    }
}

pub(crate) struct Fork {
    pub written: Vec<PathBuf>,
    pub attempted: Vec<PathBuf>,
    pub commands: Vec<String>,
    pub failed: bool,
    pub memory_server_writes: usize,
    pub reached_cap: bool,
    pub read_before: std::collections::HashMap<PathBuf, tools::FileStamp>,
}

pub(crate) async fn run_fork(
    rt: &Arc<Runtime>,
    opts: &RunOptions,
    messages: &[Message],
    scope: &crate::api::RequestScope,
    instruction: String,
    dir: &str,
    rounds: usize,
) -> Fork {
    run_fork_gated(rt, opts, messages, scope, instruction, dir, rounds, &|name, input| gate(rt, name, input, dir)).await
}

pub(crate) async fn run_fork_gated(
    rt: &Arc<Runtime>,
    opts: &RunOptions,
    messages: &[Message],
    scope: &crate::api::RequestScope,
    instruction: String,
    dir: &str,
    rounds: usize,
    gate: &(dyn Fn(&str, &Value) -> Result<(), String> + Sync),
) -> Fork {
    let cwd = rt.cwd.lock().map(|cwd| cwd.clone()).unwrap_or_default();
    // The fork reads and writes through the session's own tools; what it
    // touches must not look read, or owed, to the conversation.
    let read_files = rt.read_files.lock().unwrap_or_else(|error| error.into_inner()).clone();
    let read_states = rt.read_states.lock().unwrap_or_else(|error| error.into_inner()).clone();
    let nested = crate::nested_memory::snapshot(rt);

    if !dir.is_empty() {
        FORKS.lock().unwrap_or_else(|error| error.into_inner()).push(dir.to_string());
    }
    let mut tail = vec![Message::user_blocks(vec![ContentBlock::text(instruction)])];
    let mut called: Vec<String> = Vec::new();
    // Tokens the fork has used: the reminder it carries counts them off.
    let mut spent: u64 = 0;
    let mut written: Vec<PathBuf> = Vec::new();
    let mut attempted: Vec<PathBuf> = Vec::new();
    let mut commands: Vec<String> = Vec::new();
    let mut failed = false;
    let mut memory_server_writes = 0;
    let mut reached_cap = false;
    for round in 0..rounds {
        let blocks = match crate::agent::side_fork_blocks(rt, opts, messages, &tail, false, scope).await {
            Ok((blocks, tokens)) => {
                spent += tokens;
                blocks
            }
            Err(_) => {
                failed = true;
                break;
            }
        };
        let uses: Vec<(String, String, Value)> = blocks
            .iter()
            .filter_map(|block| match block {
                ContentBlock::ToolUse { id, name, input } => Some((id.clone(), name.clone(), input.clone())),
                _ => None,
            })
            .collect();
        tail.push(Message::assistant_blocks(blocks.clone()));
        for (_, name, _) in &uses {
            if !called.contains(name) {
                called.push(name.clone());
            }
        }
        if uses.is_empty() {
            break;
        }
        reached_cap = round + 1 == rounds;
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut results = Vec::new();
        for (id, name, mut input) in uses {
            if dir.is_empty() {
                if let Err(message) = crate::memory_hosted::check_call(rt, &id, &name, &mut input).await {
                    results.push(ContentBlock::tool_result(id, message, true));
                    continue;
                }
            }
            match gate(&name, &input) {
                Err(message) => results.push(ContentBlock::tool_result(id, message, true)),
                Ok(()) => {
                    let wrote = file_path(&ContentBlock::ToolUse { id: id.clone(), name: name.clone(), input: input.clone() })
                        .map(|(_, path)| PathBuf::from(path));
                    let wrote_path = wrote.clone();
                    if let Some(path) = &wrote {
                        if !attempted.contains(path) {
                            attempted.push(path.clone());
                        }
                    }
                    if name == "Bash" {
                        commands.extend(input.get("command").and_then(Value::as_str).map(str::to_string));
                    }
                    let output = tools::execute(rt.clone(), &name, input.clone(), &id, tx.clone()).await;
                    // The line totals are the session's, whoever made the edit.
                    if !output.is_error && matches!(name.as_str(), "Write" | "Edit") {
                        if let Some(result) = output.result.as_ref() {
                            let (added, removed) = crate::agent::lines_changed(result);
                            if let Ok(mut guard) = rt.classifier_session.lock() {
                                if let Some(session) = guard.as_mut() {
                                    session.record.lines_added += added;
                                    session.record.lines_removed += removed;
                                }
                            }
                        }
                    }
                    if !output.is_error && crate::memory_hosted::write_tool(&name) {
                        memory_server_writes += 1;
                    }
                    if let (Some(path), false) = (wrote, output.is_error) {
                        if !written.contains(&path) {
                            written.push(path);
                        }
                    }
                    // The fork's context holds no read of the file: the note that
                    // the file state is current is the main thread's.
                    let is_index = wrote_path.as_deref().is_some_and(|path| path.file_name().is_some_and(|name| name == "MEMORY.md"));
                    let content = if is_index {
                        output.content.clone()
                    } else {
                        output.content.replace(" (file state is current in your context \u{2014} no need to Read it back)", "")
                    };
                    results.push(match &output.blocks {
                        Some(blocks) => ContentBlock::tool_result(id, blocks.clone(), output.is_error),
                        None => ContentBlock::tool_result(id, content, output.is_error),
                    });
                }
            }
        }
        tail.push(Message::user_blocks(results));
        if round + 1 < rounds {
            if let Some(text) = crate::prompt::total_tokens_line(&cwd, &opts.model) {
                tail.push(Message::system(counted_off(&text, spent)));
            }
        }
    }

    *rt.read_files.lock().unwrap_or_else(|error| error.into_inner()) = read_files.clone();
    *rt.read_states.lock().unwrap_or_else(|error| error.into_inner()) = read_states;
    crate::nested_memory::restore(rt, nested);
    if !dir.is_empty() {
        let mut forks = FORKS.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(at) = forks.iter().position(|held| held == dir) {
            forks.remove(at);
        }
    }
    // The session's `tools-used` list grows with what the fork called.
    if let Ok(mut guard) = rt.session.lock() {
        if let Some(session) = guard.as_mut() {
            let declared: Vec<String> = called.into_iter().filter(|name| opts.tools.iter().any(|tool| &tool.name == name)).collect();
            let _ = session.record_tools_used(&declared);
        }
    }
    Fork { written, attempted, commands, failed, memory_server_writes, reached_cap, read_before: read_files }
}

pub async fn after_turn(
    rt: Arc<Runtime>,
    opts: RunOptions,
    messages: Vec<Message>,
    scope: crate::api::RequestScope,
) -> Option<Saved> {
    // `CLAUDE_CODE_POST_TURN_MEMORY` with a valid config: the pass reviews the
    // turns with the memory server's tools, never forks onto the folder.
    if let Some(config) = crate::memory_hosted::Config::from_env() {
        crate::memory_hosted::after_turn(config, rt, opts, messages, scope).await;
        return None;
    }
    if !enabled(&rt, &opts) {
        return None;
    }
    let mut messages = messages;
    let mut trailing = false;
    let mut result = None;
    loop {
        if !trailing {
            let mut guard = state();
            if guard.running {
                guard.stash = Some(Stash { messages });
                return None;
            }
        }
        let outcome = pass(&rt, &opts, &messages, &scope, trailing).await;
        if outcome.is_some() {
            result = outcome;
        }
        let next = {
            let mut guard = state();
            guard.running = false;
            guard.stash.take()
        };
        match next {
            Some(stash) if every_n_turns() <= 1 => {
                messages = stash.messages;
                trailing = true;
            }
            _ => return result,
        }
    }
}

fn every_n_turns() -> u32 {
    crate::config::growthbook_feature(EVERY_N_TURNS).and_then(|value| value.as_u64()).map_or(1, |n| n as u32)
}

async fn pass(
    rt: &Arc<Runtime>,
    opts: &RunOptions,
    messages: &[Message],
    scope: &crate::api::RequestScope,
    trailing: bool,
) -> Option<Saved> {
    let cwd = rt.cwd.lock().map(|cwd| cwd.clone()).unwrap_or_default();
    let dir = memory_dir(&cwd, rt.bare)?;
    let (cursor, new_messages) = {
        let mut guard = state();
        if guard.cursor > messages.len() {
            guard.cursor = 0;
        }
        let cursor = guard.cursor;
        (cursor, messages[cursor..].iter().map(counted).sum::<usize>())
    };
    if wrote_memory_itself(messages, cursor, &dir) || !has_prose(messages, cursor) {
        state().cursor = messages.len();
        return None;
    }
    if !trailing {
        let mut guard = state();
        guard.turns += 1;
        if guard.turns < every_n_turns() {
            return None;
        }
        guard.turns = 0;
    }
    if refused_in_background(rt, &dir, "[extractMemories] skipping \u{2014}") {
        return None;
    }
    state().running = true;

    let instruction = prompt(new_messages, &manifest(&dir));
    let fork = run_fork(rt, opts, messages, scope, instruction, &dir, MAX_ROUNDS).await;
    state().cursor = if fork.failed { cursor } else { messages.len() };
    let read_files = fork.read_before;
    let written = fork.written;

    let saved = Saved { written };
    if !saved.written.is_empty() {
        let count = saved.memories().len();
        let summary = if count > 0 {
            format!("saved {count} {}", if count == 1 { "memory" } else { "memories" })
        } else {
            "updated the memory index".to_string()
        };
        let in_context = saved
            .written
            .iter()
            .filter(|path| read_files.contains_key(*path) || path.file_name().is_some_and(|name| name == "MEMORY.md") && path.parent() == Some(Path::new(dir.trim_end_matches('/'))))
            .cloned()
            .collect();
        enqueue(Update { source: "extract", summary, paths: saved.written.clone(), in_context });
    }
    Some(saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_block_of_a_reply_and_every_tool_result_counts_as_a_message() {
        let call = ContentBlock::ToolUse { id: "t1".into(), name: "Read".into(), input: json!({}) };
        let messages = [
            Message::user_blocks(vec![ContentBlock::text("<system-reminder>\nx\n</system-reminder>"), ContentBlock::text("what style do you prefer")]),
            Message::assistant_blocks(vec![ContentBlock::text("reading"), call]),
            Message::user_blocks(vec![ContentBlock::tool_result("t1", "1\tread me", false), ContentBlock::text("<system-reminder>\nrecalled\n</system-reminder>")]),
            Message::assistant_blocks(vec![ContentBlock::text("Done reading.")]),
        ];
        assert_eq!(messages.iter().map(counted).sum::<usize>(), 5);
    }

    const DIR: &str = "/home/u/.claude/projects/p/memory/";

    #[test]
    fn an_open_memory_fork_rechecks_before_writing() {
        const CHILD: &str = "CLAUDE_TEST_MEMORY_FORK_SWITCH";
        if std::env::var_os(CHILD).is_none() {
            let dir = crate::util::test_kit::scratch("memory-fork");
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "memory_extract::tests::an_open_memory_fork_rechecks_before_writing"])
                .env(CHILD, "1").env("CLAUDE_CONFIG_DIR", &dir).env("HOME", &dir)
                .env_remove("CLAUDE_CODE_DISABLE_AUTO_MEMORY").current_dir(&dir).status().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(status.success());
            return;
        }
        let cwd = std::env::current_dir().unwrap();
        let rt = Runtime::for_test_session(&cwd);
        let dir = format!("{}/memory/", cwd.display());
        let input = json!({"file_path":format!("{dir}notes.md"), "content":"remember"});
        crate::config::set_config_setting("autoMemoryEnabled", json!(true));
        crate::config::load_settings(&cwd, None, Some("user"), false);
        assert!(gate(&rt, "Write", &input, &dir).is_ok());
        crate::config::set_config_setting("autoMemoryEnabled", json!(false));
        crate::config::load_settings(&cwd, None, Some("user"), false);
        assert!(gate(&rt, "Write", &input, &dir).is_err());
    }

    #[test]
    fn writes_stay_inside_the_folder() {
        assert!(in_memory("/home/u/.claude/projects/p/memory/a.md", DIR));
        assert!(in_memory("/home/u/.claude/projects/p/memory/sub/a.md", DIR));
        assert!(!in_memory("/home/u/.claude/projects/p/memory/a.txt", DIR));
        assert!(!in_memory("/home/u/.claude/projects/p/memory/../a.md", DIR));
        assert!(!in_memory("/home/u/.claude/projects/p/other/a.md", DIR));
        assert!(!in_memory("a.md", DIR));
        #[cfg(windows)]
        {
            assert!(in_memory(r"C:\project\memory\a.md", r"C:\project\memory"));
            assert!(!in_memory(r"C:\project\memory\..\a.md", r"C:\project\memory"));
            assert!(!in_memory(r"D:\project\memory\a.md", r"C:\project\memory"));
            assert!(!in_memory(r"C:memory\a.md", r"C:\project\memory"));
        }
    }

    #[test]
    fn the_shell_is_read_only_but_for_rm_of_notes() {
        assert!(read_only_shell("ls -la /tmp"));
        assert!(read_only_shell("find . -name '*.md'"));
        assert!(!read_only_shell("find . -delete"));
        assert!(!read_only_shell("cat a > b"));
        assert!(!read_only_shell("rm -rf /tmp/zzz"));
        assert!(memory_rm("rm -f /home/u/.claude/projects/p/memory/a.md", DIR));
        assert!(!memory_rm("rm -rf /home/u/.claude/projects/p/memory/a.md", DIR));
        assert!(!memory_rm("rm /home/u/.claude/projects/p/memory/agents/a.md", DIR));
        assert!(!memory_rm("rm /home/u/.claude/projects/p/memory/*.md", DIR));
        assert!(!memory_rm("rm /tmp/a.md", DIR));
    }

    #[test]
    fn refusals_name_the_rule() {
        let refused = check("Write", &json!({"file_path": "/tmp/x"}), DIR).unwrap_err();
        assert_eq!(refused, format!("only Read, Grep, Glob, read-only Bash, and Edit/Write within {DIR} are allowed"));
        assert!(check("Agent", &json!({}), DIR).is_err());
        assert!(check("Read", &json!({"file_path": "/etc/hosts"}), DIR).is_ok());
    }

    #[test]
    fn the_fork_honors_the_users_deny_and_ask_rules_and_refuses_mcp() {
        use crate::permissions::{Mode, PermissionPolicy};
        let cwd = PathBuf::from("/home/u/project");
        let policy = PermissionPolicy::new(Mode::Default, &[], &["Bash(cat:*)".to_string()], &["Grep".to_string()], cwd.clone(), Vec::new(), false);
        let (reason, message) = refusal(&policy, &cwd, "Bash", &json!({"command": "cat notes.txt"}), DIR).unwrap();
        assert_eq!(reason, "permission_rule");
        assert_eq!(message, match policy.judge_at(&cwd, "Bash", &json!({"command": "cat notes.txt"})) {
            crate::permissions::Verdict::Deny(denial) => denial.message,
            _ => unreachable!("a deny rule refuses"),
        });
        assert_eq!(
            refusal(&policy, &cwd, "Grep", &json!({"pattern": "x"}), DIR),
            Some(("permission_rule", "Claude requested permissions to use Grep, but you haven't granted it yet.".to_string()))
        );
        assert_eq!(
            refusal(&policy, &cwd, "mcp__srv__tool", &json!({}), DIR),
            Some(("mcp_tool", "MCP tools are not available to the memory agent".to_string()))
        );
        assert_eq!(refusal(&policy, &cwd, "Read", &json!({"file_path": "/etc/hosts"}), DIR), None);
        assert_eq!(refusal(&policy, &cwd, "Agent", &json!({}), DIR).map(|(reason, _)| reason), Some("tool_not_allowed"));
    }

    fn sourced(deny: &[&str], ask: &[&str], source: &'static str) -> crate::permissions::PermissionPolicy {
        use crate::permissions::{Mode, PermissionPolicy};
        let deny: Vec<String> = deny.iter().map(|rule| rule.to_string()).collect();
        let ask: Vec<String> = ask.iter().map(|rule| rule.to_string()).collect();
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &deny, &ask, PathBuf::from("/home/u/project"), Vec::new(), false);
        for rule in policy.deny.iter_mut().chain(policy.ask.iter_mut()) {
            rule.source = source;
        }
        policy
    }

    #[test]
    fn a_whole_tool_deny_on_write_refuses_background_saving_with_its_notice() {
        let cwd = Path::new("/home/u/project");
        let policy = sourced(&["Write"], &["Edit(//home/u/.claude/projects/p/memory/**)"], "userSettings");
        let refusing = refusing_rule(&policy, cwd, DIR).expect("the deny rule refuses");
        assert_eq!(refusing.named(), "the deny rule \"Write\"");
        assert_eq!(
            refusing.warning(DIR),
            "Claude isn't saving memories to /home/u/.claude/projects/p/memory/ in the background: the deny rule \"Write\" (from user settings) blocks those writes. Saving resumes once that rule is removed or no longer covers that folder, and may then include what was skipped."
        );
        let starred = sourced(&["Edit(*)"], &[], "policySettings");
        assert_eq!(refusing_rule(&starred, cwd, DIR).map(|refusing| refusing.named()), Some("the deny rule \"Edit\"".to_string()));
    }

    #[test]
    fn an_ask_rule_over_the_folder_needs_approval_background_saving_cannot_give() {
        let cwd = Path::new("/home/u/project");
        let (rule, dir) = if cfg!(windows) {
            ("Edit(//C/home/u/.claude/projects/p/memory/**)", "C:/home/u/.claude/projects/p/memory/")
        } else {
            ("Edit(//home/u/.claude/projects/p/memory/**)", DIR)
        };
        let policy = sourced(&[], &[rule], "localSettings");
        let refusing = refusing_rule(&policy, cwd, dir).expect("the ask rule covers the folder");
        assert_eq!(
            refusing.warning(dir),
            format!("Claude isn't saving memories to {dir} in the background: the ask rule \"{rule}\" (from project local settings) needs your approval for each write, and background saving can't ask. Saving resumes once that rule is removed or no longer covers that folder, and may then include what was skipped.")
        );
        let elsewhere = sourced(&["Edit(//home/u/other/**)", "Bash"], &["Read"], "userSettings");
        assert_eq!(refusing_rule(&elsewhere, cwd, DIR), None, "rules that leave memory writes alone do not skip the pass");
    }

    #[test]
    fn the_background_notice_is_shown_once() {
        let warned = std::sync::atomic::AtomicBool::new(false);
        let refusing = Refusing { deny: true, value: "Write".into(), source: "cliArg" };
        let first = first_warning(&warned, &refusing, DIR).expect("the first refusal is told");
        assert!(first.contains("the deny rule \"Write\" (from CLI argument) blocks those writes"));
        assert_eq!(first_warning(&warned, &refusing, DIR), None);
    }

    #[test]
    fn the_list_of_existing_files_joins_the_prompt() {
        let text = prompt(2, "- [user] a.md (2026-01-01T00:00:00.000Z): prefers tabs");
        assert!(text.contains("Analyze the most recent ~2 messages above"));
        assert!(text.contains("no git commands.\n\n## Existing memory files\n\n- [user] a.md"));
        assert!(!prompt(2, "").contains("Existing memory files"));
    }

    #[test]
    fn prose_is_what_a_person_typed() {
        let reminder = Message::user_blocks(vec![
            ContentBlock::text("<system-reminder>\nthis has many more than three words in it\n</system-reminder>"),
            ContentBlock::text("hi"),
        ]);
        assert!(!has_prose(&[reminder], 0));
        assert!(has_prose(&[Message::user("remember that I prefer tabs")], 0));
    }

    #[test]
    fn a_note_names_what_changed() {
        let update = Update {
            source: "extract",
            summary: "saved 1 memory".into(),
            paths: vec![PathBuf::from("/m/a.md")],
            in_context: vec![PathBuf::from("/m/a.md")],
        };
        let text = note_text(&update);
        assert!(text.starts_with("Background memory extraction updated your memory directory: saved 1 memory\nFiles changed: /m/a.md\nYour loaded copy of /m/a.md is now stale"));
    }
}
