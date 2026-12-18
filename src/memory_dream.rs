use crate::agent::RunOptions;
use crate::api::Message;
use crate::tools::Runtime;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const FEATURE: &str = "tengu_onyx_plover";
const LOCK: &str = ".consolidate-lock";
const LOCK_TTL: Duration = Duration::from_secs(3600);
const SCAN_EVERY: Duration = Duration::from_secs(600);
const MAX_ROUNDS: usize = 100;

static LAST_SCAN: Mutex<Option<std::time::Instant>> = Mutex::new(None);
static RUNNING: Mutex<bool> = Mutex::new(false);

const HEAD: &str = r##"# Dream: Memory Consolidation

You are performing a dream — a reflective pass over your memory files. Synthesize what you've learned recently into durable, well-organized memories so that future sessions can orient quickly.

Memory directory: `"##;
const MID: &str = r##"`
This directory already exists — write to it directly with the Write tool (do not run mkdir or check for its existence).

Session transcripts: `"##;
const BODY: &str = r##"` (large JSONL files — grep narrowly, don't read whole files)

---

## Phase 1 — Orient

- `ls` the memory directory to see what already exists
- Read `MEMORY.md` to understand the current index
- Skim existing topic files so you improve them rather than creating duplicates
- If a `sessions/` subdirectory exists, review recent entries there

## Phase 2 — Gather recent signal

Look for new information worth persisting. Sources in rough priority order:

1. **Existing memories that drifted** — facts that contradict something you see in the codebase now
2. **Transcript search** — if you need specific context (e.g., "what was the error message from yesterday's build failure?"), grep the JSONL transcripts for narrow terms:
   `grep -rn "<narrow term>" "##;
const BODY_REST: &str = r##" --include="*.jsonl" | tail -50`

Don't exhaustively read transcripts. Look only for things you already suspect matter.

## Phase 3 — Consolidate

For each thing worth remembering, write or update a memory file at the top level of the memory directory. Use the memory file format and type conventions from your system prompt's auto-memory section — it's the source of truth for what to save, how to structure it, and what NOT to save.

Focus on:
- Merging new signal into existing topic files rather than creating near-duplicates
- Converting relative dates ("yesterday", "last week") to absolute dates so they remain interpretable after time passes
- Deleting contradicted facts — if today's investigation disproves an old memory, fix it at the source

## Phase 4 — Prune and index

Update `MEMORY.md` so it stays under 200 lines AND under ~25KB. It's an **index**, not a dump — each entry should be one line under ~150 characters: `- [Title](file.md) — one-line hook`. Never write memory content directly into it.

- Remove pointers to memories that are now stale, wrong, or superseded
- Demote verbose entries: if an index line is over ~200 chars, it's carrying content that belongs in the topic file — shorten the line, move the detail
- Add pointers to newly important memories
- Resolve contradictions — if two files disagree, fix the wrong one

### Reconcile memories against CLAUDE.md

Project CLAUDE.md instructions are loaded in your system prompt. For each memory that captures feedback or project conventions (the `feedback`/`project` types, where tagged), check whether it contradicts a CLAUDE.md instruction on the same topic:

- **Memory is stale** — CLAUDE.md and the memory describe different procedures for the same task: CLAUDE.md is the maintained, checked-in source. Delete the memory, or rewrite it to agree if it carries context worth keeping (the *why* is still useful but the *how* is wrong).
- **CLAUDE.md may be stale** — the memory is clearly dated after CLAUDE.md and explicitly corrects it: do NOT edit CLAUDE.md during a dream. Annotate the memory with "contradicts CLAUDE.md — verify which is current" and list it in your summary so the user can update CLAUDE.md.
- **Not a conflict** — the memory adds detail CLAUDE.md doesn't cover, or narrows a CLAUDE.md rule with a stated reason. Leave it.

A `feedback` memory's "Why: the user corrected me" framing is not evidence it's newer than CLAUDE.md — CLAUDE.md may have been updated since.

---

Return a brief summary of what you consolidated, updated, or pruned. If nothing changed (memories are already tight), say so.

"##;

pub fn prompt(memory_dir: &str, transcripts: &str, sessions: &[String]) -> String {
    let list: Vec<String> = sessions.iter().map(|id| format!("- {id}")).collect();
    format!(
        "{HEAD}{memory_dir}{MID}{transcripts}{BODY}{transcripts}/{BODY_REST}## Additional context\n\n\n\n**Tool constraints for this run:** Shell access is restricted to read-only commands (`ls`, `find`, `grep`, `cat`, `stat`, `wc`, `head`, `tail`, and similar) plus deleting `.md` files inside the memory directory (outside protected subdirectories like `.git` or `agents`; `rm` takes no flags except `-f`). Anything else that writes, redirects to a file, or modifies state will be denied. Plan your exploration with this in mind.\n\nSessions since last consolidation ({}):\n{}",
        sessions.len(),
        list.join("\n")
    )
}

fn flag_on(flag: Option<&Value>, key: &str) -> bool {
    flag.and_then(|flag| flag.get(key)).and_then(Value::as_bool) == Some(true)
}

fn offered(flag: Option<&Value>) -> bool {
    flag_on(flag, "enabled") || flag_on(flag, "available")
}

pub fn available() -> bool {
    offered(crate::config::growthbook_feature(FEATURE).as_ref())
}

pub fn enabled() -> bool {
    let flag = crate::config::growthbook_feature(FEATURE);
    if !offered(flag.as_ref()) {
        return false;
    }
    match crate::config::merged_setting("autoDreamEnabled").and_then(|value| value.as_bool()) {
        Some(set) => set,
        None => flag_on(flag.as_ref(), "enabled"),
    }
}

pub fn is_running() -> bool {
    *RUNNING.lock().unwrap_or_else(|error| error.into_inner())
}

pub fn last_dreamt(cwd: &Path, bare: bool) -> f64 {
    memory_dir(cwd, bare).map_or(0.0, |dir| last_consolidated(Path::new(&dir)))
}

pub const RAISE_REFUSED: &str = "can't be turned on here; use a session started outside Claude Code";

fn raise_allowed_in(get: crate::env_registry::Getter<'_>, teammate: bool, stdin_tty: bool, stdout_tty: bool) -> bool {
    let background = get("CLAUDE_CODE_SESSION_KIND").is_some();
    let tool_started = crate::env_registry::env_bool_in(get, "CLAUDE_CODE_CHILD_SESSION")
        || get("CLAUDECODE").is_some_and(|value| !value.is_empty())
            && (crate::env_registry::env_bool_in(get, "CLAUDE_CODE_SKIP_PROMPT_HISTORY") || !stdin_tty && !stdout_tty);
    !(background || teammate) && !tool_started
}

pub fn raise_allowed(rt: &Runtime) -> bool {
    use std::io::IsTerminal;
    let teammate = crate::teams::teammate_of(rt).is_some();
    raise_allowed_in(&crate::env_registry::process_env, teammate, std::io::stdin().is_terminal(), std::io::stdout().is_terminal())
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub status: &'static str,
    pub detail: String,
    pub dim: bool,
    pub toggleable: bool,
}

impl Row {
    pub fn description(&self) -> String {
        if self.dim {
            [self.status, self.detail.as_str()].iter().filter(|part| !part.is_empty()).copied().collect::<Vec<_>>().join(" \u{b7} ")
        } else if self.detail.is_empty() {
            "\u{2026}".to_string()
        } else {
            self.detail.clone()
        }
    }
}

pub fn row(auto_memory_on: bool, enabled: bool, running: bool, last_dream_at: Option<f64>, raise_allowed: bool, now_ms: i64) -> Row {
    if !auto_memory_on {
        return Row { status: "off while auto-memory is off", detail: String::new(), dim: true, toggleable: false };
    }
    if !enabled && !raise_allowed {
        return Row { status: "off", detail: RAISE_REFUSED.to_string(), dim: true, toggleable: false };
    }
    let detail = if running {
        "running".to_string()
    } else {
        match last_dream_at {
            None => String::new(),
            Some(at) if at == 0.0 => "never".to_string(),
            Some(at) => format!("last ran {}", narrow_ago(at.trunc() as i64, now_ms)),
        }
    };
    Row { status: if enabled { "on" } else { "off" }, detail, dim: false, toggleable: true }
}

pub fn now_ms() -> i64 {
    millis(SystemTime::now()) as i64
}

fn narrow_ago(at_ms: i64, now_ms: i64) -> String {
    const UNITS: [(i64, &str); 7] = [(31_536_000, "y"), (2_592_000, "mo"), (604_800, "w"), (86_400, "d"), (3_600, "h"), (60, "m"), (1, "s")];
    let seconds = (at_ms - now_ms) / 1000;
    for (size, unit) in UNITS {
        if seconds.abs() >= size {
            let count = seconds / size;
            return if seconds < 0 { format!("{}{unit} ago", count.abs()) } else { format!("in {count}{unit}") };
        }
    }
    if seconds <= 0 { "0s ago".to_string() } else { "in 0s".to_string() }
}

pub fn has_team_store() -> bool {
    std::env::var("CLAUDE_MEMORY_STORES").ok().is_some_and(|raw| has_team_store_in(&raw))
}

pub fn team_memory_dir(auto_memory_dir: &Path) -> String {
    format!("{}/team/", auto_memory_dir.display().to_string().trim_end_matches(std::path::is_separator))
}

fn has_team_store_in(raw: &str) -> bool {
    let Ok(Value::Array(entries)) = serde_json::from_str::<Value>(raw) else { return false };
    let mut mounts = std::collections::HashSet::new();
    let mut user = false;
    let mut team = false;
    for entry in &entries {
        let Some((path, scope, mount)) = store_entry(entry) else { return false };
        let Some(mount) = mount.map(str::to_string).or_else(|| derived_mount(path)) else { return false };
        if !mounts.insert(mount) {
            return false;
        }
        if scope == "user" {
            if user {
                return false;
            }
            user = true;
        } else {
            team = true;
        }
    }
    team
}

fn store_entry(entry: &Value) -> Option<(&str, &str, Option<&str>)> {
    if let Some(path) = entry.as_str() {
        return host_safe_path(path).then_some((path, "team", None));
    }
    let object = entry.as_object()?;
    let path = object.get("path")?.as_str().filter(|path| host_safe_path(path))?;
    let pick = |key: &str, allowed: &[&'static str], default: &'static str| -> Option<&'static str> {
        match object.get(key) {
            None => Some(default),
            Some(value) => allowed.iter().copied().find(|choice| value.as_str() == Some(*choice)),
        }
    };
    pick("mode", &["rw", "ro"], "rw")?;
    let scope = pick("scope", &["user", "team"], "team")?;
    let mount = match object.get("mount") {
        None => None,
        Some(value) => Some(value.as_str().filter(|mount| !mount.is_empty() && mount.chars().all(mount_char))?),
    };
    if let Some(index) = object.get("promptIndex") {
        index.as_str().filter(|index| segments_ok(index))?;
    }
    if let Some(dirs) = object.get("skillsDirs") {
        let dirs = dirs.as_array().filter(|dirs| dirs.len() <= 10)?;
        if !dirs.iter().all(|dir| dir.as_str().is_some_and(|dir| segments_ok(dir) && dir.rsplit('/').next() == Some("skills"))) {
            return None;
        }
    }
    if let Some(bytes) = object.get("promptIndexMaxBytes") {
        bytes.as_f64().filter(|bytes| bytes.fract() == 0.0 && *bytes > 0.0 && *bytes <= 9_007_199_254_740_991.0)?;
    }
    Some((path, scope, mount))
}

fn mount_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn segments_ok(text: &str) -> bool {
    !text.is_empty()
        && text.split('/').all(|segment| {
            !segment.is_empty() && segment != "." && segment != ".." && segment.chars().all(|c| mount_char(c) || c == '.')
        })
}

fn host_safe_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else { return false };
    let Some(authority) = rest.strip_prefix(['/', '\\']) else { return true };
    let end = authority.find(['/', '\\', '?', '#']).unwrap_or(authority.len());
    let host = authority[..end].rsplit('@').next().unwrap_or_default().to_ascii_lowercase();
    let host = host.strip_suffix(":443").or_else(|| host.strip_suffix(':')).unwrap_or(&host);
    host == "sentinel.invalid"
}

fn derived_mount(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    let last = &trimmed[trimmed.rfind('/').map_or(0, |at| at + 1)..];
    if last.is_empty() {
        return None;
    }
    Some(last.chars().map(|c| if mount_char(c) { c } else { '-' }).collect())
}

fn thresholds() -> (f64, usize) {
    let flag = crate::config::growthbook_feature(FEATURE);
    let number = |key: &str| flag.as_ref().and_then(|flag| flag.get(key)).and_then(Value::as_f64).filter(|n| n.is_finite() && *n > 0.0);
    (number("minHours").unwrap_or(24.0), number("minSessions").map_or(5, |n| n as usize))
}

fn memory_dir(cwd: &Path, bare: bool) -> Option<String> {
    let dir = crate::config::auto_memory_path(cwd, bare)?;
    let text = dir.to_string_lossy().into_owned();
    Some(if text.ends_with('/') { text } else { format!("{text}/") })
}

fn millis(time: SystemTime) -> f64 {
    time.duration_since(SystemTime::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64() * 1000.0)
}

fn last_consolidated(dir: &Path) -> f64 {
    std::fs::metadata(dir.join(LOCK)).and_then(|meta| meta.modified()).map_or(0.0, millis)
}

fn sessions_since(project: &Path, since: f64, current: &str) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(project) else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(".jsonl")?.to_string();
            let modified = entry.metadata().ok()?.modified().ok()?;
            (millis(modified) > since && id != current).then_some(id)
        })
        .collect()
}

fn process_alive(pid: u32) -> bool {
    // Signal 0 only asks whether the process exists.
    crate::platform::command("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn take_lock(dir: &Path) -> Option<f64> {
    let path = dir.join(LOCK);
    let prior = std::fs::metadata(&path).and_then(|meta| meta.modified()).ok();
    let holder = std::fs::read_to_string(&path).ok().and_then(|text| text.trim().parse::<u32>().ok());
    if let Some(modified) = prior {
        let fresh = SystemTime::now().duration_since(modified).is_ok_and(|age| age < LOCK_TTL);
        if fresh && holder.is_some_and(process_alive) {
            return None;
        }
    }
    std::fs::create_dir_all(dir).ok()?;
    std::fs::write(&path, std::process::id().to_string()).ok()?;
    let written = std::fs::read_to_string(&path).ok()?;
    if written.trim().parse::<u32>().ok() != Some(std::process::id()) {
        return None;
    }
    Some(prior.map_or(0.0, millis))
}

fn give_back(dir: &Path, prior: f64) {
    let path = dir.join(LOCK);
    if prior == 0.0 {
        let _ = std::fs::remove_file(&path);
        return;
    }
    if std::fs::write(&path, "").is_ok() {
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs_f64(prior / 1000.0);
        if let Ok(file) = std::fs::File::options().write(true).open(&path) {
            let _ = file.set_modified(time);
        }
    }
}

pub struct Dreamt {
    pub files: Vec<PathBuf>,
}

pub async fn after_turn(
    rt: Arc<Runtime>,
    opts: RunOptions,
    messages: Vec<Message>,
    scope: crate::api::RequestScope,
) -> Option<Dreamt> {
    if rt.depth != 0 || opts.task.is_some() || rt.bare || !crate::config::auto_memory_enabled() || !enabled() {
        return None;
    }
    {
        let running = RUNNING.lock().unwrap_or_else(|error| error.into_inner());
        if *running {
            return None;
        }
    }
    let cwd = rt.cwd.lock().map(|cwd| cwd.clone()).unwrap_or_default();
    let dir = memory_dir(&cwd, rt.bare)?;
    let folder = PathBuf::from(&dir);
    let (min_hours, min_sessions) = thresholds();
    let since = last_consolidated(&folder);
    let hours = (millis(SystemTime::now()) - since) / 3_600_000.0;
    if hours < min_hours {
        return None;
    }
    {
        let mut last = LAST_SCAN.lock().unwrap_or_else(|error| error.into_inner());
        if last.is_some_and(|at| at.elapsed() < SCAN_EVERY) {
            return None;
        }
        *last = Some(std::time::Instant::now());
    }
    let project = crate::config::memory_project_dir(&cwd);
    let current = rt.session.lock().ok().and_then(|guard| guard.as_ref().map(|session| session.id.clone())).unwrap_or_default();
    let sessions = sessions_since(&project, since, &current);
    if sessions.len() < min_sessions {
        return None;
    }
    if crate::memory_extract::refused_in_background(&rt, &dir, "[autoDream] skip \u{2014}") {
        return None;
    }
    let prior = take_lock(&folder)?;
    *RUNNING.lock().unwrap_or_else(|error| error.into_inner()) = true;

    let instruction = prompt(&dir, &project.to_string_lossy(), &sessions);
    let fork = crate::memory_extract::run_fork(&rt, &opts, &messages, &scope, instruction, &dir, MAX_ROUNDS).await;
    *RUNNING.lock().unwrap_or_else(|error| error.into_inner()) = false;
    if fork.failed {
        give_back(&folder, prior);
        return None;
    }
    let mut files = fork.attempted;
    for path in crate::memory_extract::removed_notes(&fork.commands, &dir) {
        if !files.contains(&path) {
            files.push(path);
        }
    }
    if !files.is_empty() {
        let count = files.len();
        crate::memory_extract::enqueue(crate::memory_extract::Update {
            source: "dream",
            summary: format!("consolidated {count} memory file{}", if count == 1 { "" } else { "s" }),
            paths: files.clone(),
            in_context: files.iter().filter(|path| path.file_name().is_some_and(|name| name == "MEMORY.md")).cloned().collect(),
        });
    }
    Some(Dreamt { files })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prompt_names_the_folders_and_the_sessions() {
        let text = prompt("/m/", "/t", &["a".into(), "b".into()]);
        assert!(text.contains("Memory directory: `/m/`\nThis directory already exists"));
        assert!(text.contains("Session transcripts: `/t` (large JSONL files"));
        assert!(text.ends_with("Sessions since last consolidation (2):\n- a\n- b"));
        assert!(text.contains("## Additional context\n\n\n\n**Tool constraints for this run:**"));
    }

    #[test]
    fn a_failed_dream_hands_the_lock_back() {
        let dir = std::env::temp_dir().join(format!("dream-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let prior = take_lock(&dir).unwrap();
        assert_eq!(prior, 0.0);
        assert!(dir.join(LOCK).exists());
        give_back(&dir, prior);
        assert!(!dir.join(LOCK).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| value.to_string())
    }

    #[test]
    fn background_teammate_and_tool_started_sessions_may_not_turn_a_toggle_on() {
        assert!(raise_allowed_in(&env(&[]), false, true, true));
        assert!(!raise_allowed_in(&env(&[("CLAUDE_CODE_SESSION_KIND", "bg")]), false, true, true));
        assert!(!raise_allowed_in(&env(&[]), true, true, true), "a teammate");
        assert!(!raise_allowed_in(&env(&[("CLAUDE_CODE_CHILD_SESSION", "1")]), false, true, true));
        assert!(!raise_allowed_in(&env(&[("CLAUDECODE", "1"), ("CLAUDE_CODE_SKIP_PROMPT_HISTORY", "1")]), false, true, true));
        assert!(!raise_allowed_in(&env(&[("CLAUDECODE", "1")]), false, false, false), "no terminal on either side");
        assert!(raise_allowed_in(&env(&[("CLAUDECODE", "1")]), false, true, false), "a nested interactive session");
    }

    const NOW: i64 = 1_800_000_000_000;

    #[test]
    fn the_auto_dream_row_says_off_while_auto_memory_is_off_and_refuses_a_raise_here() {
        let off = row(false, true, true, Some(5.0), true, NOW);
        assert_eq!(off, Row { status: "off while auto-memory is off", detail: String::new(), dim: true, toggleable: false });
        assert_eq!(off.description(), "off while auto-memory is off");
        let refused = row(true, false, false, Some(0.0), false, NOW);
        assert_eq!((refused.status, refused.dim, refused.toggleable), ("off", true, false));
        assert_eq!(refused.description(), "off \u{b7} can't be turned on here; use a session started outside Claude Code");
        let on_here = row(true, true, false, Some(0.0), false, NOW);
        assert_eq!((on_here.status, on_here.dim, on_here.toggleable), ("on", false, true), "turning it off still works");
        assert_eq!(row(true, false, false, Some(0.0), true, NOW).status, "off");
    }

    #[test]
    fn the_auto_dream_detail_is_running_never_or_the_last_run() {
        assert_eq!(row(true, true, true, Some(0.0), true, NOW).description(), "running");
        assert_eq!(row(true, true, false, Some(0.0), true, NOW).detail, "never");
        let three_hours = (NOW - 3 * 3_600_000 - 5) as f64 + 0.7;
        assert_eq!(row(true, true, false, Some(three_hours), true, NOW).description(), "last ran 3h ago");
        assert_eq!(row(true, false, false, Some((NOW - 2 * 86_400_000) as f64), true, NOW).description(), "last ran 2d ago");
        let unread = row(true, true, false, None, true, NOW);
        assert_eq!(unread.detail, "");
        assert_eq!(unread.description(), "\u{2026}");
    }

    #[test]
    fn narrow_times_take_the_largest_whole_unit() {
        assert_eq!(narrow_ago(NOW, NOW), "0s ago");
        assert_eq!(narrow_ago(NOW - 999, NOW), "0s ago");
        assert_eq!(narrow_ago(NOW - 59_000, NOW), "59s ago");
        assert_eq!(narrow_ago(NOW - 61_000, NOW), "1m ago");
        assert_eq!(narrow_ago(NOW - 13 * 86_400_000, NOW), "1w ago");
        assert_eq!(narrow_ago(NOW - 31 * 86_400_000, NOW), "1mo ago");
        assert_eq!(narrow_ago(NOW - 400 * 86_400_000, NOW), "1y ago");
        assert_eq!(narrow_ago(NOW + 2 * 86_400_000, NOW), "in 2d");
        assert_eq!(narrow_ago(NOW + 500, NOW), "0s ago");
    }

    #[test]
    fn a_team_store_needs_stores_that_parse_and_one_team_scope() {
        assert!(has_team_store_in(r#"["/srv/shared"]"#));
        assert!(has_team_store_in(r#"[{"path":"/me","scope":"user"},{"path":"/srv/shared","mode":"ro"}]"#));
        assert!(has_team_store_in(r#"[{"path":"/a/x","mount":"one"},{"path":"/b/x","mount":"two","promptIndex":"idx/MEMORY.md","skillsDirs":["a/skills"],"promptIndexMaxBytes":4096}]"#));
        assert!(!has_team_store_in(r#"[{"path":"/me","scope":"user"}]"#), "no team scope");
        assert!(!has_team_store_in(""));
        assert!(!has_team_store_in("not json"));
        assert!(!has_team_store_in(r#"{"path":"/a"}"#), "not a list");
        assert!(!has_team_store_in("[]"));
        assert!(!has_team_store_in(r#"["relative/x"]"#));
        assert!(!has_team_store_in(r#"["//evil.example/x"]"#), "another host");
        assert!(has_team_store_in(r#"["//sentinel.invalid/x"]"#), "the base's own host");
        assert!(!has_team_store_in(r#"["/a/x","/b/x"]"#), "duplicate derived mount");
        assert!(!has_team_store_in(r#"[{"path":"/a/my.store/"},{"path":"/b","mount":"my-store"}]"#), "duplicate after the rewrite");
        assert!(!has_team_store_in(r#"[{"path":"/a","scope":"user"},{"path":"/b","scope":"user"},"/c"]"#), "two user stores");
        assert!(!has_team_store_in(r#"[{"path":"/a","mode":"wo"}]"#));
        assert!(!has_team_store_in(r#"[{"path":"/a","scope":null}]"#));
        assert!(!has_team_store_in(r#"[{"path":"/a","mount":"a b"}]"#));
        assert!(!has_team_store_in(r#"[{"path":"/a","promptIndex":"../x"}]"#));
        assert!(!has_team_store_in(r#"[{"path":"/a","skillsDirs":["a/tools"]}]"#));
        assert!(!has_team_store_in(r#"[{"path":"/a","promptIndexMaxBytes":0}]"#));
        assert!(!has_team_store_in(r#"["/"]"#), "no mount to derive");
    }

    #[test]
    fn the_team_folder_sits_inside_the_auto_memory_folder() {
        assert_eq!(team_memory_dir(Path::new("/c/projects/-w/memory")), "/c/projects/-w/memory/team/");
    }
}
