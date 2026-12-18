use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use chrono::{Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde_json::{Map, Value};

use crate::config;

const MAX_STATE_BYTES: u64 = 8_388_608;
const BIRTH_GRACE_MS: i64 = 5_000;
const REDACTED: &str = "[REDACTED]";

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

const VALUE_OPTIONS: &[(&str, &str)] = &[
    ("add-dir", "--add-dir <directory>"),
    ("agent", "--agent <agent>"),
    ("allowedTools", "--allowedTools <tools>"),
    ("disallowedTools", "--disallowedTools <tools>"),
    ("cwd", "--cwd <path>"),
    ("effort", "--effort <level>"),
    ("mcp-config", "--mcp-config <config>"),
    ("model", "--model <model>"),
    ("permission-mode", "--permission-mode <mode>"),
    ("plugin-dir", "--plugin-dir <path>"),
    ("setting-sources", "--setting-sources <sources>"),
    ("settings", "--settings <file-or-json>"),
    ("tools", "--tools <tools>"),
];

const BOOL_OPTIONS: &[&str] = &[
    "all",
    "allow-dangerously-skip-permissions",
    "dangerously-skip-permissions",
    "help",
    "json",
    "restricted",
    "strict-mcp-config",
];

pub struct Args {
    pub json: bool,
    pub all: bool,
    pub cwd: Option<String>,
    pub model: Option<String>,
    settings: Option<String>,
    setting_sources: Option<String>,
    pub(crate) worker_flags: Vec<String>,
}

pub fn parse_args(rest: &[String]) -> Result<Args, String> {
    let mut args = Args {
        json: false,
        all: false,
        cwd: None,
        model: None,
        settings: None,
        setting_sources: None,
        worker_flags: Vec::new(),
    };
    let mut positionals = 0usize;
    let mut index = 0;
    while index < rest.len() {
        let arg = &rest[index];
        if arg == "--" {
            positionals += rest.len() - index - 1;
            break;
        }
        if let Some(body) = arg.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (body, None),
            };
            if let Some((_, flags)) = VALUE_OPTIONS.iter().find(|(flag, _)| *flag == name) {
                let value = match inline {
                    Some(value) => value,
                    None => {
                        index += 1;
                        match rest.get(index) {
                            Some(value) => value.clone(),
                            None => {
                                return Err(format!("error: option '{flags}' argument missing"))
                            }
                        }
                    }
                };
                if name != "cwd" {
                    args.worker_flags.extend([format!("--{name}"), value.clone()]);
                }
                match name {
                    "cwd" => args.cwd = Some(value),
                    "model" => args.model = Some(value),
                    "settings" => args.settings = Some(value),
                    "setting-sources" => args.setting_sources = Some(value),
                    _ => {}
                }
            } else if BOOL_OPTIONS.contains(&name) && inline.is_none() {
                if !matches!(name, "json" | "all" | "help") {
                    args.worker_flags.push(format!("--{name}"));
                }
                match name {
                    "json" => args.json = true,
                    "all" => args.all = true,
                    _ => {}
                }
            } else if !name.is_empty() {
                return Err(format!("error: unknown option '--{body}'"));
            }
        } else if arg == "-h" {
            // `rest_help` already handled help before the action runs.
        } else if arg.starts_with('-') && arg.len() > 1 {
            return Err(format!("error: unknown option '{arg}'"));
        } else {
            positionals += 1;
        }
        index += 1;
    }
    if positionals > 0 {
        return Err(format!(
            "error: too many arguments for 'agents'. Expected 0 arguments but got {positionals}."
        ));
    }
    Ok(args)
}

impl Args {
    pub(crate) fn fleet_respawn_flags(&self, cwd: &Path, mentioned: Option<&str>) -> (String, Vec<String>) {
        let mut values: Vec<(&str, &str)> = Vec::new();
        let mut switches: Vec<&str> = Vec::new();
        let mut index = 0;
        while index < self.worker_flags.len() {
            let name = self.worker_flags[index].trim_start_matches("--");
            if VALUE_OPTIONS.iter().any(|(flag, _)| *flag == name) {
                if let Some(value) = self.worker_flags.get(index + 1) {
                    values.push((name, value));
                }
                index += 2;
            } else {
                switches.push(name);
                index += 1;
            }
        }
        let last = |name: &str| values.iter().rev().find(|(flag, _)| *flag == name).map(|(_, value)| *value);
        let all = |name: &str| values.iter().filter(|(flag, _)| *flag == name).map(|(_, value)| *value).collect::<Vec<_>>();
        let resolve = |value: &str, json: bool| -> String {
            if value.is_empty() || (json && value.trim_start().starts_with('{')) || crate::platform::is_absolute(value) {
                value.to_string()
            } else {
                cwd.join(value).display().to_string()
            }
        };
        let mut flags = Vec::new();
        if let Some(settings) = last("settings") {
            flags.extend(["--settings".to_string(), resolve(settings, true)]);
        }
        for dir in all("plugin-dir") {
            flags.extend(["--plugin-dir".to_string(), resolve(dir, false)]);
        }
        for dir in all("add-dir") {
            flags.extend(["--add-dir".to_string(), resolve(dir, false)]);
        }
        for config in all("mcp-config") {
            flags.extend(["--mcp-config".to_string(), resolve(config, true)]);
        }
        if let Some(sources) = last("setting-sources") {
            flags.push(format!("--setting-sources={sources}"));
        }
        if switches.contains(&"strict-mcp-config") {
            flags.push("--strict-mcp-config".into());
        }
        if switches.contains(&"restricted") {
            flags.push("--restricted".into());
        }
        let template = mentioned.map(str::to_owned).unwrap_or_else(|| fleet_template(last("agent"), cwd));
        flags.extend(["--agent".to_string(), template.clone()]);
        if let Some(model) = last("model") {
            flags.extend(["--model".to_string(), model.to_string()]);
        }
        if let Some(effort) = last("effort") {
            flags.extend(["--effort".to_string(), effort.to_string()]);
        }
        let permission = if switches.contains(&"dangerously-skip-permissions") { Some("bypassPermissions") } else { last("permission-mode") };
        if let Some(mode) = permission {
            flags.extend(["--permission-mode".to_string(), mode.to_string()]);
        }
        if switches.contains(&"allow-dangerously-skip-permissions") {
            flags.push("--allow-dangerously-skip-permissions".into());
        }
        (template, flags)
    }
}

pub(crate) fn fleet_template(agent: Option<&str>, cwd: &Path) -> String {
    const DEFAULT: &str = "claude";
    let Some(agent) = agent else { return DEFAULT.to_string() };
    let wanted = agent.to_lowercase();
    let agents = crate::agents::discover(cwd);
    agents.iter().find(|def| def.agent_type.to_lowercase() == wanted)
        .or_else(|| agents.iter().find(|def| def.agent_type.to_lowercase().ends_with(&format!(":{wanted}"))))
        .map(|def| def.agent_type.clone())
        .unwrap_or_else(|| if agent.contains(':') { agent.to_string() } else { DEFAULT.to_string() })
}

// A resumed session can share its transcript with another worker. Only
// the explicit job claim identifies the worker to merge into a listing.
fn job_session<'a>(sessions: &'a [Session], job: &Job) -> Option<&'a Session> {
    sessions.iter().find(|session| {
        session.kind == SessionKind::Bg && session.claim.as_deref() == Some(job.id.as_str())
    })
}

pub fn run(args: &Args) -> i32 {
    if let Some(message) = disabled_message(args) {
        eprintln!("{message}");
        return 1;
    }
    let root = config::config_dir();
    let sessions = collect_sessions(&root);
    let mut jobs = collect_jobs(&root);

    let claimed: HashSet<String> = sessions.iter().filter_map(|s| s.claim.clone()).collect();
    let now = Utc::now().timestamp_millis();
    for job in &mut jobs {
        reconcile(job, &claimed, now);
    }

    let filter = args.cwd.as_deref().map(CwdFilter::new);
    let mut entries: Vec<Entry> = Vec::new();
    let mut shown: HashSet<i64> = HashSet::new();
    for job in &jobs {
        let merged = job_session(&sessions, job);
        // A merged session is claimed before the job's own cwd is tested, so a
        // filtered job takes its session down with it.
        if let Some(session) = merged {
            shown.insert(session.pid);
        }
        if let Some(filter) = &filter {
            if !filter.keep(&job.filter_path()) {
                continue;
            }
        }
        let status = merged.and_then(|session| session.status.as_deref());
        let state = display_state(job, status);
        if !(args.all || merged.is_some() || matches!(state, "working" | "blocked")) {
            continue;
        }
        entries.push(background_entry(job, merged, state));
    }
    for session in &sessions {
        if session.claim.is_some() || session.parked || shown.contains(&session.pid) {
            continue;
        }
        if let Some(filter) = &filter {
            if !filter.keep(session.cwd.as_deref().unwrap_or("?")) {
                continue;
            }
        }
        entries.push(session_entry(session));
    }

    let listing = ordered_listing(entries);
    match serde_json::to_string_pretty(&listing) {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(_) => 1,
    }
}

fn disabled_message(args: &Args) -> Option<String> {
    disabled_by("claude agents --json", args.settings.as_deref(), args.setting_sources.as_deref())
}

pub fn disabled_by(label: &str, settings: Option<&str>, sources: Option<&str>) -> Option<String> {
    if crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_AGENT_VIEW") {
        return Some(format!("'{label}' is disabled by CLAUDE_CODE_DISABLE_AGENT_VIEW."));
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let settings = config::load_settings(&cwd, settings, sources, false);
    if settings.merged.extra.get("disableAgentView").and_then(Value::as_bool) == Some(true) {
        return Some(format!("'{label}' is disabled by the 'disableAgentView' setting."));
    }
    None
}

struct Job {
    id: String,
    cwd: String,
    state: String,
    tempo: Option<String>,
    template: String,
    intent: String,
    session_id: String,
    resume_session_id: Option<String>,
    worktree_path: Option<String>,
    created_at: String,
    updated_at: String,
    first_terminal_at: Option<String>,
    last_terminal_at: Option<String>,
    sort_order: Option<f64>,
    state_sort_order: Option<f64>,
    name: Option<String>,
    user_named: bool,
    display_intent: Option<String>,
    initial_prompt: Option<String>,
    routine: Option<String>,
    detail: String,
    result: Option<String>,
    pr_count: usize,
    pr_id: Option<String>,
    links: Vec<String>,
    children: Vec<(String, String)>,
    outputs: Vec<String>,
    in_flight_kinds: Vec<String>,
    origin_cwd: Option<String>,
    needs: Option<String>,
    kept_by: bool,
    self_wake: bool,
    respawns_with_flags: bool,
    safe_mode: bool,
}

impl Job {
    fn filter_path(&self) -> String {
        if let Some(origin) = &self.origin_cwd {
            return origin.clone();
        }
        strip_worktree(&self.cwd).to_string()
    }

    fn name(&self) -> Option<&str> {
        self.name
            .as_deref()
            .or(self.display_intent.as_deref())
            .or(Some(self.intent.as_str()))
    }

    fn view_age_ms(&self, state: &str, now: i64) -> i64 {
        let started = parse_date_ms(&self.created_at);
        if matches!(state, "done" | "failed" | "stopped") {
            let terminal = self.first_terminal_at.as_deref().and_then(parse_date_ms);
            let updated = parse_date_ms(&self.updated_at);
            if let Some(start) = started {
                if let Some(end) = terminal.filter(|&end| end >= start)
                    .or_else(|| updated.filter(|&end| end >= start))
                {
                    return end - start;
                }
            }
        }
        now - started.unwrap_or(0)
    }

    /// The detail cell of a row that is not focused (`Na`, 2.1.337
    /// @350558939). The `tempo==="active"&&fn(tail)` step belongs to the
    /// renderer, which reads `ViewRow::tail`.
    fn view_detail(&self, current: bool) -> String {
        let detail = self.detail.as_str();
        if self.state == "done" {
            let result = self.result.as_deref().filter(|result| !result.is_empty() && !is_link(result));
            return self.shown_text(result.unwrap_or(detail));
        }
        let needs = self.needs.as_deref().filter(|needs| self.tempo.as_deref() == Some("blocked") && !needs.is_empty());
        let placeholder = placeholder_detail(detail);
        let resumed = (current && needs == Some(crate::bg::NEEDS_PROMPT) && !detail.is_empty() && !placeholder).then_some(detail);
        let rewritten = (resumed.is_none() && needs.is_none() && !placeholder).then(|| worktree_error_detail(self));
        let shown = self.shown_text(resumed.or(needs).or(rewritten.as_deref()).unwrap_or_default());
        if shown.is_empty() {
            detail_text(detail)
        } else {
            shown
        }
    }

    /// `To` (2.1.337 @350471727): an approval ask keeps its own wording.
    fn shown_text(&self, text: &str) -> String {
        if self.needs.as_deref() == Some(text) && approval_needs(text) {
            needs_text(text)
        } else {
            detail_text(text)
        }
    }

    fn view_needs(&self, state: &str) -> Option<String> {
        if matches!(state, "done" | "failed" | "stopped") {
            return None;
        }
        self.needs.as_deref().and_then(clean_name).filter(|text| !text.is_empty())
    }

    fn view_order(&self) -> f64 {
        self.sort_order.unwrap_or_else(|| parse_date_ms(&self.created_at).unwrap_or(0) as f64)
    }

    fn view_state_order(&self, state: &str) -> f64 {
        self.state_sort_order.unwrap_or_else(|| {
            let stamp = if crate::fleetview::group_of_state(state) == 2 {
                self.last_terminal_at.as_deref().or(self.first_terminal_at.as_deref()).unwrap_or(&self.updated_at)
            } else {
                &self.updated_at
            };
            parse_date_ms(stamp).unwrap_or(0) as f64
        })
    }
}

fn strip_worktree(cwd: &str) -> &str {
    const MARK: &str = "/.claude/worktrees/";
    if let Some(index) = cwd.rfind(MARK) {
        let tail = &cwd[index + MARK.len()..];
        if !tail.is_empty() && !tail.contains('/') {
            return &cwd[..index];
        }
    }
    cwd
}

fn js_number(text: &str) -> Option<f64> {
    let text = text.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}');
    if text.is_empty() {
        return Some(0.0);
    }
    for (prefixes, radix) in [(["0x", "0X"], 16), (["0o", "0O"], 8), (["0b", "0B"], 2)] {
        if let Some(digits) = prefixes.iter().find_map(|prefix| text.strip_prefix(prefix)) {
            if digits.is_empty() || !digits.chars().all(|ch| ch.is_digit(radix)) {
                return None;
            }
            return u128::from_str_radix(digits, radix).ok().map(|value| value as f64).filter(|value| value.is_finite());
        }
    }
    if text.chars().any(|ch| ch.is_ascii_alphabetic() && !matches!(ch, 'e' | 'E')) {
        return None;
    }
    text.parse::<f64>().ok().filter(|value| value.is_finite())
}

fn collect_jobs(root: &Path) -> Vec<Job> {
    read_job_dir(root).unwrap_or_default()
}

fn read_job_dir(root: &Path) -> std::io::Result<Vec<Job>> {
    let entries = match std::fs::read_dir(root.join("jobs")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut jobs = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        let Some(id) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let path = entry.path().join("state.json");
        if let Some(job) = read_job(&path, id) {
            jobs.push(job);
        }
    }
    Ok(jobs)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FleetCounts {
    pub needs_input: usize,
    pub done: usize,
    pub succeeded: usize,
    pub open: usize,
}

pub(crate) fn fleet_counts(current: &str) -> Option<FleetCounts> {
    let jobs = match read_job_dir(&config::config_dir()) {
        Ok(jobs) => jobs,
        Err(error) => {
            let transient = matches!(crate::platform::errno(&error), Some(libc::EBUSY | libc::EMFILE | libc::ENFILE | libc::EAGAIN | libc::EINTR));
            return (!transient).then(FleetCounts::default);
        }
    };
    let mut counts = FleetCounts::default();
    for job in jobs.iter().filter(|job| job.id != current) {
        let succeeded = job.state == "done";
        if is_terminal(job) && !(succeeded && drives_itself(job)) {
            counts.done += 1;
            counts.succeeded += usize::from(succeeded);
            continue;
        }
        counts.open += 1;
        if job.tempo.as_deref() == Some("blocked") && job.needs.as_deref() != Some(crate::bg::NEEDS_PROMPT) {
            counts.needs_input += 1;
        }
    }
    Some(counts)
}

fn collect_fleet_jobs(root: &Path) -> (Vec<Job>, Vec<String>) {
    let mut jobs = collect_jobs(root);
    let known: HashSet<String> = jobs.iter().map(|job| job.id.clone()).collect();
    let mut adopted = Vec::new();
    for (id, state) in crate::bg_service::adopt_roster_orphans(&known) {
        let path = root.join("jobs").join(&id).join("state.json");
        if let Some(job) = job_from_value(&state, &path, id.clone()) {
            jobs.push(job);
            adopted.push(id);
        }
    }
    (jobs, adopted)
}

fn read_job(path: &Path, id: String) -> Option<Job> {
    // A symlinked record is rejected along with anything that is not a plain
    // file of at most 8 MiB.
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_STATE_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    job_from_value(&value, path, id)
}

fn job_from_value(value: &Value, path: &Path, id: String) -> Option<Job> {
    let map = value.as_object()?;

    for key in [
        "state",
        "detail",
        "template",
        "intent",
        "cwd",
        "sessionId",
        "createdAt",
        "updatedAt",
    ] {
        map.get(key)?.as_str()?;
    }
    let optional_string = |key: &str| -> Option<Option<String>> {
        match map.get(key) {
            None => Some(None),
            Some(Value::String(text)) => Some(Some(text.clone())),
            // Present but nil: the whole record is rejected.
            _ => None,
        }
    };
    if map.get("tokens").is_some_and(|value| !value.is_number()) {
        return None;
    }
    if map
        .get("inFlight")
        .is_some_and(|value| !value.is_object())
    {
        return None;
    }
    for key in ["fan", "respawnFlags"] {
        if map.get(key).is_some_and(|value| !value.is_array()) {
            return None;
        }
    }
    if map
        .get("children")
        .is_some_and(|value| !value.is_null() && !value.is_array())
    {
        return None;
    }
    if let Some(children) = map.get("children").and_then(Value::as_array) {
        for child in children {
            let child = child.as_object()?;
            child.get("id")?.as_str()?;
            child.get("href")?.as_str()?;
        }
    }
    if map
        .get("output")
        .is_some_and(|value| !value.is_null() && !value.is_object())
    {
        return None;
    }
    if map.get("firstTerminalAt").is_some_and(|value| {
        !value.is_null() && !value.is_string()
    }) {
        return None;
    }
    if map.get("lastTerminalAt").is_some_and(|value| !value.is_string()) {
        return None;
    }
    if ["sortOrder", "stateSortOrder"].iter().any(|key| map.get(*key).is_some_and(|value| !value.is_number())) {
        return None;
    }
    // The `order`/`stateOrder` sidecars override the record's own values.
    let sidecar = |name: &str| std::fs::read_to_string(path.with_file_name(name)).ok().as_deref().and_then(js_number);
    let sort_order = sidecar("order").or_else(|| map.get("sortOrder").and_then(Value::as_f64));
    let state_sort_order = sidecar("stateOrder").or_else(|| map.get("stateSortOrder").and_then(Value::as_f64));
    if map.get("daemonShort").is_some_and(|value| !value.is_string()) {
        return None;
    }
    let name = optional_string("name")?;
    let display_intent = optional_string("displayIntent")?;
    let initial_prompt = optional_string("initialPrompt")?;
    let routine = optional_string("routine")?;

    let text_field = |key: &str| {
        map.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Some(Job {
        id,
        cwd: text_field("cwd"),
        state: text_field("state"),
        tempo: match map.get("tempo").and_then(Value::as_str) {
            Some("active") => Some("active".to_string()),
            Some("idle") => Some("idle".to_string()),
            Some("blocked") => Some("blocked".to_string()),
            _ => None,
        },
        template: text_field("template"),
        intent: text_field("intent"),
        session_id: text_field("sessionId"),
        resume_session_id: map.get("resumeSessionId").and_then(Value::as_str).map(str::to_string),
        worktree_path: map.get("worktreePath").and_then(Value::as_str).filter(|path| !path.is_empty()).map(str::to_string),
        created_at: text_field("createdAt"),
        updated_at: text_field("updatedAt"),
        first_terminal_at: map.get("firstTerminalAt").and_then(Value::as_str).map(str::to_string),
        last_terminal_at: map.get("lastTerminalAt").and_then(Value::as_str).map(str::to_string),
        sort_order,
        state_sort_order,
        name,
        user_named: map.get("nameSource").and_then(Value::as_str) == Some("user"),
        display_intent,
        initial_prompt,
        routine,
        detail: text_field("detail"),
        result: map.get("output").and_then(|output| output.get("result")).and_then(Value::as_str).map(str::to_string),
        pr_id: lone_link_number(map.get("children").and_then(Value::as_array)),
        pr_count: link_children(map.get("children").and_then(Value::as_array)).count(),
        links: link_children(map.get("children").and_then(Value::as_array))
            .filter_map(|child| child.get("href").and_then(Value::as_str))
            .map(str::to_string)
            .collect(),
        children: map.get("children").and_then(Value::as_array).into_iter().flatten()
            .filter_map(|child| Some((child.get("id")?.as_str()?.to_string(), child.get("href")?.as_str()?.to_string())))
            .filter(|(_, href)| !href.chars().any(char::is_control))
            .collect(),
        outputs: map.get("output").and_then(Value::as_object).into_iter().flatten()
            .filter_map(|(_, value)| value.as_str().map(str::to_string))
            .collect(),
        in_flight_kinds: map
            .get("inFlight")
            .and_then(|value| value.get("kinds"))
            .and_then(Value::as_array)
            .map(|kinds| {
                kinds
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        origin_cwd: map
            .get("originCwd")
            .and_then(Value::as_str)
            .map(str::to_string),
        needs: map.get("needs").and_then(Value::as_str).map(str::to_string),
        kept_by: map.get("keptBy").is_some_and(|value| !value.is_null()),
        self_wake: map.get("selfWake").and_then(Value::as_bool) == Some(true),
        respawns_with_flags: map.get("respawnFlags").and_then(Value::as_array).is_some_and(|flags| !flags.is_empty()),
        safe_mode: map.get("respawnFlags").and_then(Value::as_array)
            .is_some_and(|flags| flags.iter().any(|flag| flag.as_str() == Some("--safe-mode"))),
    })
}

fn link_children(children: Option<&Vec<Value>>) -> impl Iterator<Item = &Value> {
    children.into_iter().flatten().filter(|child| {
        !child.get("href").and_then(Value::as_str).is_some_and(|href| href.chars().any(char::is_control))
            && child.get("kind").and_then(Value::as_str) != Some("frame")
    })
}

fn lone_link_number(children: Option<&Vec<Value>>) -> Option<String> {
    static PATTERNS: std::sync::LazyLock<[regex::Regex; 3]> = std::sync::LazyLock::new(|| {
        [r"^#(\d+)$", r"/pull/(\d+)", r"/-/merge_requests/(\d+)"].map(|pattern| regex::Regex::new(pattern).expect("valid regex"))
    });
    let mut links = link_children(children);
    let link = links.next()?;
    if links.next().is_some() {
        return None;
    }
    let href = link.get("href").and_then(Value::as_str).unwrap_or_default().trim();
    let from_url = (!href.chars().any(char::is_whitespace))
        .then(|| PATTERNS.iter().find_map(|pattern| pattern.captures(href).map(|found| found[1].to_string())))
        .flatten();
    let id = link.get("id").and_then(Value::as_str).filter(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()));
    let digits = from_url.or_else(|| id.map(str::to_string))?;
    Some(digits.parse::<u128>().map_or(digits, |number| number.to_string()))
}

fn is_terminal(job: &Job) -> bool {
    matches!(job.state.as_str(), "done" | "failed" | "stopped")
        && job.tempo.as_deref() != Some("active")
}

fn is_idle_blocked(job: &Job) -> bool {
    job.intent.is_empty()
        && job.needs.as_deref() == Some("send a prompt to start")
        && job.tempo.as_deref() == Some("blocked")
}

fn reconcile_view(job: &mut Job, live: bool, hosted: &HashSet<String>, now: i64) -> bool {
    reconcile(job, hosted, now);
    live && !hosted.contains(&job.id) && is_terminal(job)
}

fn reconcile(job: &mut Job, claimed: &HashSet<String>, now: i64) {
    if is_terminal(job) || claimed.contains(&job.id) || (job.kept_by && is_idle_blocked(job)) {
        return;
    }
    if let Some(created) = parse_date_ms(&job.created_at) {
        if now - created < BIRTH_GRACE_MS {
            return;
        }
    }
    // The documented rule keeps `blocked` unless the record is an `exec`
    // template with no respawn flags, but an exec template with flags was also
    // observed to be rewritten; treat any exec template as terminal-looking.
    if job.state == "blocked" && job.template != "exec" {
        job.tempo = Some("blocked".to_string());
        job.in_flight_kinds.clear();
    } else {
        job.state = "failed".to_string();
        job.tempo = Some("idle".to_string());
        job.needs = None;
        job.in_flight_kinds.clear();
    }
}

fn can_wake(job: &Job) -> bool {
    job.routine.is_some()
        || job.self_wake
        || job.in_flight_kinds.iter().any(|kind| kind == "session_cron")
        || job.intent.starts_with("/loop")
        || job
            .initial_prompt
            .as_deref()
            .is_some_and(|prompt| prompt.starts_with("/loop"))
}

fn display_state(job: &Job, status: Option<&str>) -> &'static str {
    if status == Some("busy") {
        return "working";
    }
    let normalized = match job.state.as_str() {
        "done" => Some("success"),
        "failed" => Some("failure"),
        "stopped" => Some("stopped"),
        _ => None,
    };
    if let Some(kind) = normalized {
        if is_terminal(job) && !(kind == "success" && can_wake(job)) {
            return match kind {
                "success" => "done",
                "failure" => "failed",
                _ => "stopped",
            };
        }
    }
    if job.tempo.as_deref() == Some("blocked") || status == Some("waiting") {
        return "blocked";
    }
    "working"
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionKind {
    Interactive,
    Bg,
}

struct Session {
    pid: i64,
    kind: SessionKind,
    cwd: Option<String>,
    started_at: f64,
    session_id: Option<String>,
    name: Option<String>,
    status: Option<String>,
    waiting_for: Option<String>,
    claim: Option<String>,
    parked: bool,
    /// `parkedJobId` when it is a string: the job this window moved its
    /// session to.
    parked_job: Option<String>,
}

fn collect_sessions(root: &Path) -> Vec<Session> {
    let Ok(entries) = std::fs::read_dir(root.join("sessions")) else {
        return Vec::new();
    };
    let mut live = Liveness::default();
    let mut sessions = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid) = file_name.to_str().and_then(pid_from_filename) else {
            continue;
        };
        let path = entry.path();
        if !std::fs::metadata(&path).map(|meta| meta.is_file()).unwrap_or(false) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some(map) = value.as_object() else {
            continue;
        };
        if !live.alive(pid) {
            sweep_record(&root.join("sessions"), pid, map);
            continue;
        }
        let kind = match map.get("kind").and_then(Value::as_str) {
            Some("interactive") => SessionKind::Interactive,
            Some("bg") => SessionKind::Bg,
            _ => continue,
        };
        if !live.proc_start_matches(pid, map.get("procStart")) {
            continue;
        }
        sessions.push(Session {
            pid,
            kind,
            cwd: map.get("cwd").and_then(Value::as_str).map(str::to_string),
            started_at: map.get("startedAt").and_then(Value::as_f64).unwrap_or(0.0),
            session_id: map
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string),
            name: map.get("name").and_then(Value::as_str).map(str::to_string),
            status: match map.get("status").and_then(Value::as_str) {
                Some("busy") => Some("busy".to_string()),
                Some("idle") => Some("idle".to_string()),
                Some("waiting") => Some("waiting".to_string()),
                _ => None,
            },
            waiting_for: map
                .get("waitingFor")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            // Only a background session can claim a job; an interactive
            // record that happens to carry a jobId still lists on its own.
            claim: if kind == SessionKind::Bg {
                map.get("jobId")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
            } else {
                None
            },
            parked: map.get("parkedJobId").is_some_and(|value| !value.is_null()),
            parked_job: map.get("parkedJobId").and_then(Value::as_str).map(str::to_string),
        });
    }
    sessions
}

static SWEEP_PERMITTED: LazyLock<bool> = LazyLock::new(|| {
    if crate::env_registry::parse_bool(crate::env_registry::env_str("IS_SANDBOX").as_deref())
        || crate::env_registry::env_bool("CLAUDE_CODE_BUBBLEWRAP")
        || Path::new("/.dockerenv").exists()
    {
        return false;
    }
    if cfg!(target_os = "macos") {
        return true;
    }
    if !cfg!(target_os = "linux")
        || std::fs::read_to_string("/proc/version").is_ok_and(|text| text.to_lowercase().contains("microsoft"))
    {
        return false;
    }
    let own = std::fs::read_link("/proc/self").is_ok_and(|link| link == Path::new(&std::process::id().to_string()));
    let processes = std::fs::read_dir("/proc").map_or(0, |entries| {
        entries.flatten().filter(|entry| entry.file_name().to_str().is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))).count()
    });
    own && processes >= 16
});

fn sweep_record(dir: &Path, pid: i64, record: &Map<String, Value>) {
    let own = crate::peer::pid_domain();
    let ours = |map: &Map<String, Value>| map.get("pidDomain").and_then(Value::as_str).is_none_or(|domain| domain == own);
    if pid == i64::from(std::process::id()) || !ours(record) || !*SWEEP_PERMITTED || process_alive(pid) {
        return;
    }
    if std::fs::remove_file(dir.join(format!("{pid}.json"))).is_err() {
        return;
    }
    static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\d+)\.[0-9a-f]{64}\.key$").expect("valid pattern"));
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if KEY.captures(name).and_then(|captures| captures[1].parse::<i64>().ok()) != Some(pid) {
            continue;
        }
        let path = entry.path();
        let sidecar = sidecar_record(&path);
        if sidecar.as_ref().is_some_and(|map| !ours(map)) || process_alive(pid) {
            continue;
        }
        let _ = std::fs::remove_file(path);
    }
}

fn sidecar_record(path: &Path) -> Option<Map<String, Value>> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path).ok()?.take(4096).read_to_string(&mut text).ok()?;
    serde_json::from_str::<Value>(&text).ok()?.as_object().cloned()
}

pub(crate) fn live_job_session(id: &str) -> bool {
    let root = config::config_dir();
    let Ok(entries) = std::fs::read_dir(root.join("sessions")) else { return false };
    let mut live = Liveness::default();
    entries.flatten().any(|entry| {
        let Some(pid) = entry.file_name().to_str().and_then(pid_from_filename) else { return false };
        let Some(map) = std::fs::read_to_string(entry.path()).ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|value| value.as_object().cloned()) else { return false };
        map.get("kind").and_then(Value::as_str) == Some("bg")
            && (map.get("jobId").and_then(Value::as_str) == Some(id)
                || map.get("sessionId").and_then(Value::as_str).is_some_and(|session| session.starts_with(id)))
            && live.alive(pid)
            && live.proc_start_matches(pid, map.get("procStart"))
    })
}

/// Check both spellings before removing a worktree: a session can have
/// entered it through a symlink or moved to the background in this process.
pub(crate) fn worktree_occupant(root: &Path, job_id: &str, real: &Path, recorded: &Path) -> Option<String> {
    let sessions = collect_sessions(root);
    let short_id = |text: &str| text.len() == 8 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    let own: HashSet<i64> = sessions.iter()
        .filter(|session| session.kind == SessionKind::Bg && match session.claim.as_deref() {
            Some(claim) => claim == job_id,
            None => session.session_id.as_deref().is_some_and(|id| id.starts_with(job_id)),
        })
        .map(|session| session.pid)
        .collect();
    let me = i64::from(std::process::id());
    let here = std::env::current_dir().ok().map(|cwd| cwd.display().to_string());
    let inside = |cwd: &Path| cwd.starts_with(real) || cwd.starts_with(recorded);
    sessions.iter().find(|session| {
        if own.contains(&session.pid) || session.parked_job.as_deref() == Some(job_id) {
            return false;
        }
        if session.pid == me && session.parked_job.is_none() {
            return false;
        }
        let cwd = if session.pid == me { here.as_deref() } else { session.cwd.as_deref() };
        let Some(cwd) = cwd.map(Path::new).filter(|cwd| cwd.is_absolute()) else { return false };
        if !inside(cwd) && !crate::platform::canonicalize(cwd).is_ok_and(|path| inside(&path)) {
            return false;
        }
        !(session.kind == SessionKind::Bg && session.claim.as_deref().is_some_and(|claim| short_id(claim) && !has_job(root, claim)))
    }).map(|session| {
        if session.pid == me {
            match session.parked_job.as_deref().filter(|&job| short_id(job)) {
                Some(job) => format!("session {job}, moved to the background from this window, pid {}", session.pid),
                None => format!("a session moved to the background from this window, pid {}", session.pid),
            }
        } else if let Some(job) = session.claim.as_deref().filter(|&job| session.kind == SessionKind::Bg && short_id(job)) {
            format!("background session {job}, pid {}", session.pid)
        } else {
            format!("pid {}, {}", session.pid, if session.kind == SessionKind::Bg { "bg" } else { "interactive" })
        }
    })
}

/// `Xr(Bi(id)) === "missing"` read as its negation: a record exists, or
/// can't be told apart from one that does.
fn has_job(root: &Path, id: &str) -> bool {
    match std::fs::metadata(root.join("jobs").join(id).join("state.json")) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

pub(crate) struct Holder {
    pub interactive: bool,
    pub job: Option<String>,
}

pub(crate) fn session_holders(session_id: &str) -> Vec<Holder> {
    let me = i64::from(std::process::id());
    collect_sessions(&config::config_dir())
        .into_iter()
        .filter(|session| {
            session.pid != me
                && session.session_id.as_deref().is_some_and(|id| id.eq_ignore_ascii_case(session_id))
                && !(session.kind == SessionKind::Interactive && session.parked)
        })
        .map(|session| Holder { interactive: session.kind == SessionKind::Interactive, job: session.claim })
        .collect()
}

pub(crate) fn background_conversations() -> Option<Vec<(String, bool)>> {
    let Ok(entries) = std::fs::read_dir(config::config_dir().join("sessions")) else { return Some(Vec::new()) };
    let own = crate::peer::pid_domain();
    let mut live = Liveness::default();
    let mut held = Vec::new();
    let mut known = true;
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(pid_from_filename) else { continue };
        let Some(map) = std::fs::read_to_string(entry.path()).ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|value| value.as_object().cloned()) else { continue };
        if !live.alive(pid) || !live.proc_start_matches(pid, map.get("procStart")) {
            continue;
        }
        let kind = map.get("kind").and_then(Value::as_str).filter(|kind| !kind.is_empty());
        let session = map.get("sessionId").and_then(Value::as_str).filter(|id| !id.is_empty());
        match (kind, session) {
            (Some("interactive"), _) => {}
            (Some(_), Some(id)) => {
                let provable = map.get("pidDomain").and_then(Value::as_str).is_none_or(|domain| domain == own);
                held.push((id.to_string(), provable));
            }
            _ => known = false,
        }
    }
    known.then_some(held)
}

fn pid_from_filename(file_name: &str) -> Option<i64> {
    let stem = file_name.strip_suffix(".json")?;
    if stem.is_empty()
        || !stem.chars().all(|ch| ch.is_ascii_digit())
        || (stem.len() > 1 && stem.starts_with('0'))
    {
        return None;
    }
    stem.parse::<i64>().ok().filter(|pid| *pid > 0)
}

#[derive(Default)]
struct Liveness {
    alive: HashMap<i64, bool>,
    stamps: HashMap<i64, Option<String>>,
}

impl Liveness {
    fn alive(&mut self, pid: i64) -> bool {
        *self
            .alive
            .entry(pid)
            .or_insert_with(|| process_alive(pid))
    }

    fn proc_start_matches(&mut self, pid: i64, proc_start: Option<&Value>) -> bool {
        match proc_start.and_then(Value::as_str) {
            Some(stored) => self
                .stamp(pid)
                .is_none_or(|actual| actual == stored),
            None => true,
        }
    }

    fn stamp(&mut self, pid: i64) -> Option<String> {
        self.stamps
            .entry(pid)
            .or_insert_with(|| process_start_stamp(pid))
            .clone()
    }
}

fn process_alive(pid: i64) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    pid > 0 && crate::platform::process_exists(pid)
}

/// Off Linux this is `ps -o lstart=` under `LC_ALL=C TZ=UTC`, as `C` (2.1.337
/// @326185452) reads it for `fm`.
fn process_start_stamp(pid: i64) -> Option<String> {
    crate::platform::process_start(u32::try_from(pid).ok()?)
}

pub struct ViewRow {
    pub id: String,
    pub state: String,
    pub cwd: String,
    pub name: String,
    pub detail: String,
    pub prs: usize,
    pub pr_id: Option<String>,
    pub age_ms: i64,
    pub order: f64,
    pub state_order: f64,
    pub updated_age_ms: i64,
    pub needs: Option<String>,
    pub listing: usize,
    pub busy: bool,
    pub pr: crate::fleet_pr::RowPr,
    pub record: RowRecord,
    /// The transcript's latest line (`up`, 2.1.337 @350471936), already put
    /// through `fn`. Only open rows that have not succeeded carry one.
    pub tail: Option<String>,
}

#[derive(Clone, Default)]
pub struct RowRecord {
    pub name: Option<String>,
    pub intent: String,
    pub display_intent: Option<String>,
    pub detail: String,
    pub safe_mode: bool,
    pub template: String,
    pub state: String,
    pub outputs: Vec<String>,
    pub children: Vec<(String, String)>,
    pub intent_text: String,
    pub initial_prompt: Option<String>,
    /// The record's raw `tempo`; empty when it has none.
    pub tempo: String,
    /// The worker outlived its host and must be stopped directly.
    pub unhosted_session: bool,
    pub idle_session: bool,
}

static CURRENT_JOB: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The job the session was handed off to (`originJobId`, 2.1.337
/// @350646958). The handoff gives the job a session id of its own, so the
/// interactive session id never names its row.
static ORIGIN_JOB: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn note_origin_job(short: Option<&str>) {
    if let Some(short) = short.filter(|short| !short.is_empty()) {
        let _ = ORIGIN_JOB.set(short.to_string());
    }
}

pub(crate) fn note_current_session(session_id: &str) {
    let job_id = collect_jobs(&config::config_dir())
        .into_iter()
        .find(|job| job.id == session_id || job.session_id == session_id)
        .map(|job| job.id);
    let _ = CURRENT_SESSION.set(session_id.to_string());
    let _ = CURRENT_JOB.set(job_id.unwrap_or_else(|| session_id.to_string()));
}

static CURRENT_SESSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn is_current(job: &Job) -> bool {
    let session = CURRENT_SESSION.get().map(String::as_str);
    row_is_current(&job.id) || session == Some(job.session_id.as_str())
}

pub(crate) fn row_is_current(id: &str) -> bool {
    ORIGIN_JOB.get().is_some_and(|short| short == id)
        || CURRENT_JOB.get().is_some_and(|job_id| job_id == id)
        || CURRENT_SESSION.get().is_some_and(|session| session == id)
}

fn listing_name(job: &Job, session_name: Option<&str>) -> String {
    let explicit = job.user_named.then_some(job.name.as_deref()).flatten();
    explicit.or(session_name).or_else(|| job.name()).unwrap_or_default().to_string()
}

pub fn view_rows(args: &Args) -> Vec<ViewRow> {
    let root = config::config_dir();
    let sessions = collect_sessions(&root);
    let (mut jobs, adopted) = collect_fleet_jobs(&root);
    let (_, mut hosted) = crate::bg_service::roster_live_workers();
    hosted.extend(adopted);
    let now = Utc::now().timestamp_millis();
    let filter = args.cwd.as_deref().map(CwdFilter::new);
    let mut rows: Vec<(String, ViewRow)> = Vec::new();
    for job in &mut jobs {
        if let Some(filter) = &filter {
            if !filter.keep(&job.filter_path()) {
                continue;
            }
        }
        let merged = job_session(&sessions, job).or_else(|| sessions.iter().find(|session| {
            session.kind == SessionKind::Bg && session.claim.is_none()
                && session.session_id.as_deref().is_some_and(|id| id == job.session_id || Some(id) == job.resume_session_id.as_deref())
        }));
        let status = merged.and_then(|session| session.status.as_deref());
        let unhosted_session = reconcile_view(job, merged.is_some(), &hosted, now);
        let state = display_state(job, status).to_string();
        let current = is_current(job);
        // `tn` (2.1.337 @350526356) reads the record's own `name`; a live
        // session's sidecar name never labels the row.
        let name = notify_label(job, current);
        let record = RowRecord {
            name: job.name.as_deref().filter(|name| !name.is_empty()).map(str::to_lowercase),
            intent: job.intent.to_lowercase(),
            display_intent: job.display_intent.as_deref().map(str::to_lowercase),
            detail: job.detail.to_lowercase(),
            safe_mode: job.safe_mode && !crate::bg::held_in_terminal(&job.id),
            template: job.template.to_lowercase(),
            state: job.state.to_lowercase(),
            outputs: job.outputs.clone(),
            children: job.children.clone(),
            intent_text: job.intent.clone(),
            initial_prompt: job.initial_prompt.clone(),
            tempo: job.tempo.clone().unwrap_or_default(),
            unhosted_session,
            idle_session: status == Some("idle"),
        };
        let started = parse_date_ms(&job.created_at).unwrap_or(0);
        let touched = parse_date_ms(&job.updated_at).unwrap_or(started);
        let age_ms = job.view_age_ms(if unhosted_session { &job.state } else { &state }, now);
        let detail = job.view_detail(current);
        // 2.1.337 polls the tail for every open row; `Na` uses it only when
        // the record has not succeeded.
        let tail = (!is_terminal(job) && job.state != "done").then(|| transcript_tail(job)).flatten();
        let state_order = job.view_state_order(&state);
        rows.push((
            job.created_at.clone(),
            ViewRow {
                id: job.id.clone(),
                needs: job.view_needs(&state),
                state,
                cwd: job.filter_path(),
                name: clean_name(&name).unwrap_or_else(|| name.clone()),
                detail,
                prs: job.pr_count,
                pr_id: job.pr_id.clone(),
                age_ms,
                order: job.view_order(),
                state_order,
                updated_age_ms: now.saturating_sub(touched).max(0),
                listing: 0,
                busy: status == Some("busy"),
                pr: crate::fleet_pr::RowPr {
                    links: job.links.clone(),
                    waiting: status == Some("waiting"),
                    self_driving: can_wake(job),
                    claude_idle: job.template == "claude" && job.tempo.as_deref() != Some("active"),
                    review_order: job.state_sort_order.unwrap_or_else(|| parse_date_ms(&job.updated_at).unwrap_or(0) as f64),
                    ..Default::default()
                },
                record,
                tail,
            },
        ));
    }
    let mut roster: Vec<usize> = (0..rows.len()).collect();
    roster.sort_by(|left, right| rows[*left].1.order.total_cmp(&rows[*right].1.order));
    for (position, index) in roster.into_iter().enumerate() {
        rows[index].1.listing = position;
    }
    // Section first, then the state order (newest first), then the latest
    // creation stamp, then the roster order.
    rows.sort_by(|(left_created, left), (right_created, right)| {
        crate::fleetview::group_of_state(&left.state).cmp(&crate::fleetview::group_of_state(&right.state))
            .then(right.state_order.total_cmp(&left.state_order))
            .then_with(|| right_created.cmp(left_created))
            .then_with(|| left.listing.cmp(&right.listing))
    });
    rows.into_iter().map(|(_, row)| row).collect()
}

pub struct NotifyRow {
    pub id: String,
    pub band: &'static str,
    pub label: String,
    pub needs: Option<String>,
    pub outcome: Option<&'static str>,
    pub self_driving: bool,
}

pub fn notify_rows(args: &Args, initial_job: Option<&str>) -> Vec<NotifyRow> {
    let root = config::config_dir();
    let sessions = collect_sessions(&root);
    let claimed: HashSet<String> = sessions.iter().filter_map(|s| s.claim.clone()).collect();
    let now = Utc::now().timestamp_millis();
    let filter = args.cwd.as_deref().map(CwdFilter::new);
    collect_jobs(&root)
        .into_iter()
        .filter_map(|mut job| {
            reconcile(&mut job, &claimed, now);
            if filter.as_ref().is_some_and(|filter| !filter.keep(&job.filter_path())) {
                return None;
            }
            if job.template == "exec" && !job.respawns_with_flags {
                return None;
            }
            let outcome = match job.state.as_str() {
                "done" => Some("success"),
                "failed" => Some("failure"),
                "stopped" => Some("stopped"),
                _ => None,
            };
            let self_driving = drives_itself(&job);
            let band = if is_terminal(&job) && !(outcome == Some("success") && self_driving) {
                "completed"
            } else if job.tempo.as_deref() == Some("blocked") {
                "blocked"
            } else {
                "active"
            };
            let label = notify_label(&job, initial_job == Some(job.id.as_str()));
            Some(NotifyRow { id: job.id, band, label, needs: job.needs, outcome, self_driving })
        })
        .collect()
}

fn drives_itself(job: &Job) -> bool {
    let looped = |text: Option<&str>| text.is_some_and(|text| text.trim().to_lowercase().starts_with("/loop"));
    job.routine.is_some()
        || job.self_wake
        || job.in_flight_kinds.iter().any(|kind| kind == "session_cron")
        || looped(Some(&job.intent))
        || looped(job.initial_prompt.as_deref())
}

fn notify_label(job: &Job, current: bool) -> String {
    const WIDTH: usize = 25;
    if let Some(name) = job.name.as_deref().filter(|name| !name.is_empty()) {
        return redact(&plain_text(name));
    }
    let intent = redact(&plain_text(job.display_intent.as_deref().unwrap_or(&job.intent)));
    let words: Vec<&str> = intent.split(' ').filter(|word| !word.is_empty()).collect();
    if words.is_empty() {
        if current {
            return "current session".into();
        }
        if matches!(job.template.as_str(), "bg" | "claude") && job.state == "working" {
            return "new session".into();
        }
        return plain_text(&job.template);
    }
    let shown = if words.len() > 3 { format!("{}\u{2026}", words[..3].join(" ")) } else { words.join(" ") };
    if bun_width::width(shown.as_str()) <= WIDTH {
        return shown;
    }
    let mut out = String::new();
    let mut used = 0;
    for cluster in bun_width::graphemes::graphemes(&shown) {
        let width = bun_width::width(cluster);
        if used + width > WIDTH - 1 {
            break;
        }
        out.push_str(cluster);
        used += width;
    }
    out.push('\u{2026}');
    out
}

fn plain_text(text: &str) -> String {
    let js_space = |ch: char| ch.is_whitespace() || ch == '\u{feff}';
    let kept = text.chars().filter(|ch| !matches!(*ch as u32, 0x00..=0x08 | 0x0e..=0x1f | 0x7f..=0x9f));
    let mut out = String::with_capacity(text.len());
    let mut space = false;
    for ch in kept {
        if js_space(ch) {
            space = true;
            continue;
        }
        if space && !out.is_empty() {
            out.push(' ');
        }
        space = false;
        out.push(ch);
    }
    out
}

/// `Ki` (2.1.337 @350471133): the details a session carries before its first
/// turn (`yet`/`Sin`).
pub(crate) fn placeholder_detail(text: &str) -> bool {
    const STARTING: &str = "starting\u{2026}";
    const IDLE: &str = "(idle \u{2014} send a prompt to start)";
    text == STARTING || text == IDLE
}

/// `VXr` (2.1.337 @334756974).
fn approval_needs(text: &str) -> bool {
    text.starts_with("approve ") || text.contains(" \u{b7} approve ")
}

/// JS `\s` and `String.prototype.trim`'s set: Unicode spaces and line
/// terminators plus U+FEFF, without U+0085.
fn js_space(ch: char) -> bool {
    (ch.is_whitespace() && ch != '\u{85}') || ch == '\u{feff}'
}

/// `.replace(/\s+/g," ").trim()`.
fn collapse_js_space(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split(js_space).filter(|word| !word.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// `oe`: the first `units` UTF-16 code units, never splitting a pair.
fn clip_units(text: &str, units: usize) -> &str {
    let mut used = 0;
    for (index, ch) in text.char_indices() {
        used += ch.len_utf16();
        if used > units {
            return &text[..index];
        }
    }
    text
}

/// `Nse` (2.1.337 @333733890, `kk`=800).
fn needs_text(text: &str) -> String {
    const LIMIT: usize = 800;
    static CONTROLS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\p{Cc}\p{Cf}\u{2028}\u{2029}]+").expect("valid pattern"));
    let folded = collapse_js_space(&crate::policy_helpers::strip_ansi(&CONTROLS.replace_all(clip_units(text, 4 * LIMIT), " ")));
    let long = text.encode_utf16().count() > 4 * LIMIT || folded.encode_utf16().count() > LIMIT - 2;
    let mut shown = String::with_capacity(folded.len() + 4);
    for cluster in bun_width::graphemes::graphemes(if long { clip_units(&folded, LIMIT - 2) } else { folded.as_str() }) {
        shown.push_str(if bun_width::width(cluster) == 0 { " " } else { cluster });
    }
    if long {
        shown.push_str(" \u{2026}");
    }
    redact(&collapse_js_space(&crate::policy_helpers::strip_ansi(&shown)))
}

/// `fn` (2.1.337 @350471172): escapes, injected blocks, tags and control
/// characters go; whitespace folds to single spaces.
fn detail_text(text: &str) -> String {
    static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"</?[A-Za-z0-9_-]+>").expect("valid pattern"));
    let unwrapped = strip_injected(&strip_ansi_lines(text));
    let kept: String = TAG
        .replace_all(&unwrapped, " ")
        .chars()
        .filter(|ch| !matches!(*ch as u32, 0x00..=0x08 | 0x0e..=0x1f | 0x7f..=0x9f))
        .collect();
    redact(&collapse_js_space(&kept))
}

/// `Zl`: escape sequences are stripped within each line.
fn strip_ansi_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    for (index, ch) in text.char_indices() {
        if matches!(ch, '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            out.push_str(&crate::policy_helpers::strip_ansi(&text[start..index]));
            out.push(ch);
            start = index + ch.len_utf8();
        }
    }
    out.push_str(&crate::policy_helpers::strip_ansi(&text[start..]));
    out
}

/// `lp` (2.1.337 @350471037):
/// `/<(system-reminder|task-notification)>[\s\S]*?(<\/\1>|$)/g` → `" "`.
fn strip_injected(text: &str) -> String {
    const BLOCKS: [(&str, &str); 2] =
        [("<system-reminder>", "</system-reminder>"), ("<task-notification>", "</task-notification>")];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let Some((at, open, close)) = BLOCKS
            .iter()
            .filter_map(|(open, close)| rest.find(open).map(|at| (at, *open, *close)))
            .min_by_key(|(at, _, _)| *at)
        else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..at]);
        out.push(' ');
        let body = &rest[at + open.len()..];
        match body.find(close) {
            Some(end) => rest = &body[end + close.len()..],
            None => return out,
        }
    }
}

/// `pl` (2.1.337 @350508056): a lone http(s) URL or an absolute path.
fn is_link(text: &str) -> bool {
    let text = text.trim_matches(js_space);
    if text.chars().any(js_space) {
        return false;
    }
    if text.starts_with("http://") || text.starts_with("https://") {
        return !text.chars().any(|ch| matches!(ch as u32, 0x00..=0x1f | 0x7f..=0x9f));
    }
    text == "~" || text.starts_with("~/") || crate::platform::is_absolute(text)
}

/// `Xd` (2.1.337 @350471492, `yb`/`Eb`/`dp` @350471274): a launch that
/// failed creating its worktree reads as the git error, then the exit.
fn worktree_error_detail(job: &Job) -> std::borrow::Cow<'_, str> {
    const RESPAWNING: &str = "; respawning";
    static LAUNCH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new("^(exit [0-9]+)( before init| \u{d7}[0-9]+)? \u{2014} (?:Error creating worktree: ([^\n\r\u{2028}\u{2029}]+)|Error: (Can only use --worktree [^\n\r\u{2028}\u{2029}]*))$")
            .expect("valid pattern")
    });
    static PREPARING: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^Failed to create worktree: Preparing worktree \([^)]*\) (?:fatal: )?").expect("valid pattern"));
    let found = (job.template != "exec" || job.respawns_with_flags).then(|| LAUNCH.captures(&job.detail)).flatten();
    let Some(found) = found else {
        return std::borrow::Cow::Borrowed(&job.detail);
    };
    let exit = found.get(1).map_or("", |group| group.as_str());
    let suffix = found.get(2).map_or("", |group| group.as_str());
    let message = found.get(3).or_else(|| found.get(4)).map_or("", |group| group.as_str());
    let retrying = job.state == "crashed" && suffix.is_empty() && message.ends_with(RESPAWNING);
    let message = if retrying { &message[..message.len() - RESPAWNING.len()] } else { message };
    let stripped = PREPARING.replace(message, "");
    let shown: &str = if stripped.is_empty() { message } else { &stripped };
    std::borrow::Cow::Owned(format!("{}{shown} ({exit}{suffix})", if retrying { "retrying: " } else { "" }))
}

/// `up`/`zs` (2.1.337 @350471936, @350471791): the transcript under the
/// session's folder, then under its worktree.
fn transcript_tail(job: &Job) -> Option<String> {
    let file = format!("{}.jsonl", job.resume_session_id.as_deref().unwrap_or(&job.session_id));
    let mut folders = vec![job.cwd.as_str()];
    if let Some(worktree) = job.worktree_path.as_deref().filter(|worktree| *worktree != job.cwd) {
        folders.push(worktree);
    }
    read_transcript_tail(folders.into_iter().map(|folder| config::project_dir(Path::new(folder)).join(&file)))
}

/// The first readable transcript decides, even when none of its last
/// 16,384 bytes yields a line.
fn read_transcript_tail(paths: impl Iterator<Item = PathBuf>) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL_BYTES: u64 = 16_384;
    for path in paths {
        let read = || -> std::io::Result<Vec<u8>> {
            let mut file = std::fs::File::open(&path)?;
            let size = file.metadata()?.len();
            let start = size.saturating_sub(TAIL_BYTES);
            file.seek(SeekFrom::Start(start))?;
            let mut bytes = Vec::with_capacity((size - start) as usize);
            file.take(size - start).read_to_end(&mut bytes)?;
            Ok(bytes)
        };
        let Ok(bytes) = read() else { continue };
        // Adjacent repeats collapse before the last entry is taken, which
        // leaves the last entry itself.
        let last = String::from_utf8_lossy(&bytes).split('\n').rev().find_map(tail_line)?;
        return Some(detail_text(&last)).filter(|text| !text.is_empty());
    }
    None
}

/// `Sb` (2.1.337 @350470502): an assistant line's first text block, a user
/// line's first non-empty line after `lp`, or the first errored tool
/// result's first line. A shape that would throw in the reference is skipped.
fn tail_line(line: &str) -> Option<String> {
    // `Array.prototype.find` throws on reaching a `null` entry.
    fn find<'a>(blocks: &'a [Value], wanted: impl Fn(&Value) -> bool) -> Result<Option<&'a Value>, ()> {
        for block in blocks {
            if block.is_null() {
                return Err(());
            }
            if wanted(block) {
                return Ok(Some(block));
            }
        }
        Ok(None)
    }
    let is_text = |block: &Value| block.get("type").and_then(Value::as_str) == Some("text");
    let entry: Value = serde_json::from_str(line).ok()?;
    let content = entry.get("message").and_then(|message| message.get("content")).filter(|content| !content.is_null());
    match entry.get("type").and_then(Value::as_str) {
        Some("assistant") => {
            let blocks = match content {
                None => return None,
                Some(content) => content.as_array()?,
            };
            let text = find(blocks, is_text).ok()??.get("text")?.as_str()?;
            (!text.is_empty()).then(|| text.to_string())
        }
        Some("user") => {
            let text = match content {
                None => None,
                Some(Value::String(text)) => Some(text.as_str()),
                Some(Value::Array(blocks)) => match find(blocks, is_text).ok()?.and_then(|block| block.get("text")) {
                    Some(text) if js_truthy(text) => Some(text.as_str()?),
                    _ => None,
                },
                Some(_) => return None,
            };
            let stripped = text.filter(|text| !text.is_empty()).map(strip_injected);
            let first = stripped
                .as_deref()
                .and_then(|text| text.split('\n').map(|line| line.trim_matches(js_space)).find(|line| !line.is_empty()));
            if let Some(first) = first {
                return Some(format!("> {first}"));
            }
            let blocks = content?.as_array()?;
            let errored = find(blocks, |block| {
                block.get("type").and_then(Value::as_str) == Some("tool_result") && block.get("is_error").is_some_and(js_truthy)
            })
            .ok()??;
            let text = match errored.get("content").filter(|content| !content.is_null()) {
                None => return None,
                Some(Value::String(text)) => text.as_str(),
                Some(Value::Array(blocks)) => find(blocks, is_text).ok()??.get("text")?.as_str()?,
                Some(_) => return None,
            };
            (!text.is_empty()).then(|| format!("\u{2717} {}", text.split('\n').next().unwrap_or_default()))
        }
        _ => None,
    }
}

fn js_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0 && !number.is_nan()),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

struct Entry {
    order: Option<f64>,
    value: Value,
}

/// `o.sort((t,e)=>t.startedAt-e.startedAt)` (2.1.337 @385116678; 2.1.346 is
/// AOT, `cli_agents_json` @79638718), in the engine's order when a start time
/// is missing (`NaN`).
fn ordered_listing(mut entries: Vec<Entry>) -> Value {
    let orders: Vec<Option<f64>> = entries.iter().map(|entry| entry.order).collect();
    crate::util::js_sort::sort(&mut entries, |left, right| match (orders[left], orders[right]) {
        (Some(left), Some(right)) => left - right < 0.0,
        _ => false,
    });
    Value::Array(entries.into_iter().map(|entry| entry.value).collect())
}

fn background_entry(job: &Job, session: Option<&Session>, state: &str) -> Entry {
    let started_at = match session {
        Some(session) => json_number(session.started_at),
        None => json_date(parse_date_ms(&job.created_at)),
    };
    let started_key = match session {
        Some(session) => Some(session.started_at),
        None => parse_date_ms(&job.created_at).map(|ms| ms as f64),
    };
    let mut map = Map::new();
    if let Some(session) = session {
        map.insert("pid".to_string(), Value::from(session.pid));
    }
    map.insert("id".to_string(), Value::String(job.id.clone()));
    let cwd = match session {
        Some(session) => session.cwd.clone().unwrap_or_else(|| "?".to_string()),
        None => job.cwd.clone(),
    };
    map.insert("cwd".to_string(), Value::String(cwd));
    map.insert("kind".to_string(), Value::String("background".to_string()));
    map.insert("startedAt".to_string(), started_at);
    let session_id = match session {
        Some(session) => session
            .session_id
            .clone()
            .or_else(|| Some(job.session_id.clone())),
        None => Some(job.session_id.clone()),
    };
    if let Some(session_id) = session_id {
        map.insert("sessionId".to_string(), Value::String(session_id));
    }
    let raw_name = listing_name(job, session.and_then(|session| session.name.as_deref()));
    if let Some(name) = clean_name(&raw_name) {
        map.insert("name".to_string(), Value::String(name));
    }
    if let Some(status) = session.and_then(|session| session.status.clone()) {
        let waiting_for = session
            .filter(|_| status == "waiting")
            .and_then(|session| session.waiting_for.clone());
        map.insert("status".to_string(), Value::String(status));
        if let Some(waiting_for) = waiting_for {
            map.insert("waitingFor".to_string(), Value::String(waiting_for));
        }
    }
    map.insert("state".to_string(), Value::String(state.to_string()));
    Entry {
        order: started_key,
        value: Value::Object(map),
    }
}

fn session_entry(session: &Session) -> Entry {
    let mut map = Map::new();
    map.insert("pid".to_string(), Value::from(session.pid));
    map.insert(
        "cwd".to_string(),
        Value::String(session.cwd.clone().unwrap_or_else(|| "?".to_string())),
    );
    map.insert(
        "kind".to_string(),
        Value::String(
            match session.kind {
                SessionKind::Bg => "background",
                SessionKind::Interactive => "interactive",
            }
            .to_string(),
        ),
    );
    map.insert(
        "startedAt".to_string(),
        json_number(session.started_at),
    );
    if let Some(session_id) = &session.session_id {
        if !session_id.is_empty() {
            map.insert(
                "sessionId".to_string(),
                Value::String(session_id.clone()),
            );
        }
    }
    if let Some(name) = session.name.as_deref().and_then(clean_name) {
        map.insert("name".to_string(), Value::String(name));
    }
    if let Some(status) = &session.status {
        map.insert("status".to_string(), Value::String(status.clone()));
        if status == "waiting" {
            if let Some(waiting_for) = &session.waiting_for {
                map.insert(
                    "waitingFor".to_string(),
                    Value::String(waiting_for.clone()),
                );
            }
        }
    }
    Entry {
        order: Some(session.started_at),
        value: Value::Object(map),
    }
}

fn json_number(value: f64) -> Value {
    if value.fract() == 0.0 && value.abs() < 9.0e15 {
        Value::from(value as i64)
    } else {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

fn json_date(ms: Option<i64>) -> Value {
    ms.map(Value::from).unwrap_or(Value::Null)
}

struct CwdFilter {
    root: PathBuf,
}

impl CwdFilter {
    fn new(raw: &str) -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let resolved = resolve_path(raw, &cwd);
        CwdFilter {
            root: crate::platform::canonicalize(&resolved).unwrap_or(resolved),
        }
    }

    fn keep(&self, raw: &str) -> bool {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        resolve_path(raw, &cwd).starts_with(&self.root)
    }
}

fn resolve_path(raw: &str, cwd: &Path) -> PathBuf {
    let path = Path::new(raw);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    normalize_path(&joined)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
            // The drive (`path.resolve` keeps it), so the root compares
            // against the canonical filter root.
            Component::Prefix(drive) => out.push(drive.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    out
}

fn clean_name(raw: &str) -> Option<String> {
    let mut text = String::with_capacity(raw.len());
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch == '\u{1b}' {
            continue;
        }
        if ch.is_whitespace() {
            pending_space = !text.is_empty();
            continue;
        }
        if pending_space {
            text.push(' ');
            pending_space = false;
        }
        text.push(ch);
    }
    let text = redact(&text);
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

struct SecretRule {
    pattern: Regex,
    group: usize,
    lead: bool,
    trail: bool,
}

const SENSITIVE_KEY: &str = r"(?:api[_-]?key|secret|token|password|passwd|credential|bearer|authorization|auth[_-]?header|memory[_-]?request[_-]?mac|cookie|session[_-]?(?:id|key)|connection[_-]?string|(?:private|ssh|encryption|signing|access|deploy|master|license)[_-]?key|client[_-]?secret)";

const FIXED_RULES: &[(&str, usize, bool, bool)] = &[
    (r#"://([^/@\s"'|,;&`]+)@"#, 1, false, false),
    (
        r"(?i)\b([a-z0-9-]{1,64}@[a-z0-9-]+\.iam\.gserviceaccount\.com)\b",
        1,
        false,
        false,
    ),
    (r"\b(sk-ant-?[A-Za-z0-9_-]{10,})", 1, false, false),
    (
        r"(?i)\b(?:bearer|basic)[ \t]+([A-Za-z0-9+/=._~-]{20,})",
        1,
        false,
        false,
    ),
    (
        r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})",
        1,
        false,
        false,
    ),
    (
        r#"(?i)(?:authorization|auth[_-]?header)["']?[ \t]*[=:][ \t]*((?:bearer|basic)[ \t]+[A-Za-z0-9+/=._~-]+)"#,
        1,
        false,
        false,
    ),
    (
        r#"(?i)\b(?:AWS|GOOGLE|GCP|GCLOUD|AZURE)_[A-Za-z0-9_]+[ \t]*[=:][ \t]*([^\s,;&})"'\\]+)"#,
        1,
        false,
        false,
    ),
    (r"(sk-ant-api03-[A-Za-z0-9_-]{93}AA)", 1, true, true),
    (r"(sk-ant-admin01-[A-Za-z0-9_-]{93}AA)", 1, true, true),
    (r"(sk-ant-(?:oat|ort)[0-9]{2}-[A-Za-z0-9_-]{20,})", 1, true, true),
    (r"((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})", 1, true, true),
    (r"(AIza[A-Za-z0-9_-]{35})", 1, true, true),
    (r"(GOCSPX-[A-Za-z0-9_-]{28})", 1, true, true),
    (r"(dop_v1_[a-f0-9]{64})", 1, true, true),
    (r"(doo_v1_[a-f0-9]{64})", 1, true, true),
    (
        r"(sk-[A-Za-z0-9_-]{8,200}T3BlbkFJ[A-Za-z0-9_-]{8,200})",
        1,
        true,
        true,
    ),
    (r"(sk-[a-zA-Z0-9]{48})", 1, true, true),
    (r"(hf_[a-zA-Z]{34})", 1, true, true),
    (r"(sb_secret_[A-Za-z0-9_-]{20,})", 1, true, true),
    (r"(sbp_[a-z0-9]{40,})", 1, true, true),
    (r"(ghp_[0-9a-zA-Z]{36})", 1, true, true),
    (r"(github_pat_[A-Za-z0-9_]{82})", 1, true, true),
    (r"((?:ghu|ghs)_[0-9a-zA-Z]{36})", 1, true, true),
    (r"(gho_[0-9a-zA-Z]{36})", 1, true, true),
    (r"(ghr_[0-9a-zA-Z]{36})", 1, true, true),
    (
        r"((?:glpat|gldt|glrt|gloas|glptt|glagent|glimt|glsoat|glcbt|glft|glffct)-[A-Za-z0-9_=-]{20,}(?:\.[0-9a-z]{9})?)",
        1,
        true,
        true,
    ),
    (r"(xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)", 1, true, true),
    (
        r"(xox[a-z](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34})",
        1,
        true,
        true,
    ),
    (r"(xoxe(?:\.xox[a-z])?-[0-9]-[A-Za-z0-9-]{28,})", 1, true, true),
    (r"(?i)(xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+)", 1, true, true),
    (r"(xwfp-[a-zA-Z0-9-]{20,})", 1, true, true),
    (
        r"((?:https?://)?hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_-]{40,})",
        1,
        true,
        true,
    ),
    (r"(SK[0-9a-fA-F]{32})", 1, true, true),
    (r"(SG\.[a-zA-Z0-9=_.-]{66})", 1, true, true),
    (r"(npm_[a-zA-Z0-9]{36})", 1, true, true),
    (r"(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000})", 1, true, true),
    (r"(dapi[a-f0-9]{32}(?:-[0-9])?)", 1, true, true),
    (
        r"([a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9_=-]{60,70})",
        1,
        true,
        true,
    ),
    (r"(pul-[a-f0-9]{40})", 1, true, true),
    (r"(PMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34})", 1, true, true),
    (r"(eyJrIjoi[A-Za-z0-9+/]{70,400}={0,3})", 1, true, true),
    (r"(glc_[A-Za-z0-9+/]{32,400}={0,3})", 1, true, true),
    (r"(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})", 1, true, true),
    (r"(sntryu_[a-f0-9]{64})", 1, true, true),
    (
        r"(sntrys_eyJpYXQiO[A-Za-z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)[A-Za-z0-9+/]{10,200}={0,2}_[A-Za-z0-9+/]{43})",
        1,
        true,
        true,
    ),
    (
        r"((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})",
        1,
        true,
        true,
    ),
    (r"(shpat_[a-fA-F0-9]{32})", 1, true, true),
    (r"(shpss_[a-fA-F0-9]{32})", 1, true, true),
];

static SECRET_RULES: LazyLock<Vec<SecretRule>> = LazyLock::new(|| {
    let mut rules: Vec<SecretRule> = Vec::with_capacity(FIXED_RULES.len() + 2);
    for value in [r#"["']([^"']*)["']"#, r#"([^\s,;&})"'\\]+)"#] {
        let pattern = format!(
            r#"(?i){SENSITIVE_KEY}[A-Za-z0-9_.-]{{0,256}}["']?[ \t]*[=:][ \t]*{value}"#
        );
        rules.push(SecretRule {
            pattern: Regex::new(&pattern).expect("agent view redaction pattern"),
            group: 1,
            lead: false,
            trail: false,
        });
    }
    for (pattern, group, lead, trail) in FIXED_RULES {
        rules.push(SecretRule {
            pattern: Regex::new(pattern).expect("agent view redaction pattern"),
            group: *group,
            lead: *lead,
            trail: *trail,
        });
    }
    rules
});

fn secret_spans(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    SECRET_RULES.iter().flat_map(move |rule| {
        rule.pattern.captures_iter(text).filter_map(move |captures| {
            let matched = captures.get(rule.group)?;
            let (start, end) = (matched.start(), matched.end());
            (end > start && boundary_ok(text, start, end, rule.lead, rule.trail)).then_some((start, end))
        })
    })
}

pub(crate) fn contains_secret(text: &str) -> bool {
    secret_spans(text).next().is_some()
}

pub(crate) fn redact(text: &str) -> String {
    let mut spans: Vec<_> = secret_spans(text).collect();
    if spans.is_empty() {
        return text.to_string();
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in merged {
        out.push_str(&text[cursor..start]);
        out.push_str(REDACTED);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn boundary_ok(text: &str, start: usize, end: usize, lead: bool, trail: bool) -> bool {
    if lead {
        if let Some(ch) = text[..start].chars().next_back() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                return false;
            }
        }
    }
    if trail {
        if let Some(ch) = text[end..].chars().next() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '+' | '=') {
                return false;
            }
        }
    }
    true
}

fn parse_date_ms(text: &str) -> Option<i64> {
    if let Some(ms) = parse_iso_datetime(text) {
        return Some(ms);
    }
    static DATE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^(\d{4})-(\d{2})-(\d{2})$").ok());
    if let Some(captures) = DATE.as_ref().and_then(|date| date.captures(text)) {
        let date = iso_date(&captures[1], &captures[2], &captures[3])?;
        let naive = date.and_hms_opt(0, 0, 0)?;
        return Some(Utc.from_utc_datetime(&naive).timestamp_millis());
    }
    if let Some(ms) = parse_loose_local(text) {
        return Some(ms);
    }
    parse_rfc2822_tolerant(text)
}

fn parse_iso_datetime(text: &str) -> Option<i64> {
    static ISO: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?([Zz]|[+-]\d{2}:?\d{2})?$",
        )
        .ok()
    });
    let captures = ISO.as_ref()?.captures(text)?;
    let date = iso_date(&captures[1], &captures[2], &captures[3])?;
    let hour: u32 = captures[4].parse().ok()?;
    let minute: u32 = captures[5].parse().ok()?;
    let second: u32 = captures.get(6).map_or(Ok(0), |m| m.as_str().parse()).ok()?;
    let millis = captures.get(7).map_or(0, |m| fraction_millis(m.as_str()));
    if minute > 59 || second > 59 {
        return None;
    }
    let (date, hour) = match hour {
        24 if minute == 0 && second == 0 && millis == 0 => {
            (date.checked_add_signed(chrono::Duration::days(1))?, 0)
        }
        0..=23 => (date, hour),
        _ => return None,
    };
    let naive = date.and_hms_milli_opt(hour, minute, second, millis)?;
    match captures.get(8).map(|m| m.as_str()) {
        None => local_millis(&naive),
        Some(zone) if zone.eq_ignore_ascii_case("z") => {
            Some(Utc.from_utc_datetime(&naive).timestamp_millis())
        }
        Some(zone) => {
            let offset = parse_zone_offset(zone)?;
            Some(Utc.from_utc_datetime(&naive).timestamp_millis() - offset * 1000)
        }
    }
}

fn iso_date(year: &str, month: &str, day: &str) -> Option<NaiveDate> {
    let year: i32 = year.parse().ok()?;
    let month: u32 = month.parse().ok()?;
    let day: u32 = day.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    NaiveDate::from_ymd_opt(year, month, 1)?
        .checked_add_signed(chrono::Duration::days(i64::from(day) - 1))
}

fn fraction_millis(digits: &str) -> u32 {
    let mut millis = 0u32;
    for (index, digit) in digits.chars().take(3).enumerate() {
        millis += digit.to_digit(10).unwrap_or(0) * 10u32.pow(2 - index as u32);
    }
    millis
}

fn parse_loose_local(text: &str) -> Option<i64> {
    static DATE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^\s*(\d{4})-(\d{1,2})-(\d{1,2})\s*$").ok());
    static DATETIME: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"^\s*(\d{4})-(\d{1,2})-(\d{1,2}) (\d{1,2}):(\d{2})(?::(\d{2}))?\s*$").ok()
    });
    if let Some(captures) = DATE.as_ref().and_then(|date| date.captures(text)) {
        let date = iso_date(&captures[1], &captures[2], &captures[3])?;
        return local_millis(&date.and_hms_opt(0, 0, 0)?);
    }
    let captures = DATETIME.as_ref()?.captures(text)?;
    let date = iso_date(&captures[1], &captures[2], &captures[3])?;
    let naive = date.and_hms_opt(
        captures[4].parse().ok()?,
        captures[5].parse().ok()?,
        captures.get(6).map_or(Ok(0), |m| m.as_str().parse()).ok()?,
    )?;
    local_millis(&naive)
}

fn parse_rfc2822_tolerant(text: &str) -> Option<i64> {
    static RFC: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(?i)^(?:[a-z]{3}, )?(\d{1,2}) ([a-z]{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) ([a-z]{1,4}|[+-]\d{4})$",
        )
        .ok()
    });
    let captures = RFC.as_ref()?.captures(text)?;
    let month = MONTHS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(&captures[2]))?
        as u32
        + 1;
    let date = NaiveDate::from_ymd_opt(captures[3].parse().ok()?, month, captures[1].parse().ok()?)
        .or_else(|| {
            let day: u32 = captures[1].parse().ok()?;
            NaiveDate::from_ymd_opt(captures[3].parse().ok()?, month, 1)?
                .checked_add_signed(chrono::Duration::days(i64::from(day) - 1))
        })?;
    let naive = date.and_hms_opt(
        captures[4].parse().ok()?,
        captures[5].parse().ok()?,
        captures[6].parse().ok()?,
    )?;
    let zone = captures[7].to_ascii_uppercase();
    let offset = match zone.as_str() {
        "Z" | "UTC" | "GMT" => 0,
        other => parse_zone_offset(other)?,
    };
    Some(Utc.from_utc_datetime(&naive).timestamp_millis() - offset * 1000)
}

fn parse_zone_offset(text: &str) -> Option<i64> {
    let compact = text.replace(':', "");
    let bytes = compact.as_bytes();
    if bytes.len() != 5 {
        return None;
    }
    let sign = match bytes[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours: i64 = compact[1..3].parse().ok()?;
    let minutes: i64 = compact[3..5].parse().ok()?;
    Some(sign * (hours * 3600 + minutes * 60))
}

fn local_millis(naive: &NaiveDateTime) -> Option<i64> {
    Local
        .from_local_datetime(naive)
        .earliest()
        .or_else(|| Local.from_local_datetime(naive).latest())
        .map(|time| time.timestamp_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_json_listing_keeps_the_reference_order_through_ties_and_unparsed_dates() {
        // 200 entries, 17 distinct start times and a tenth without one; the
        // order is what Bun 1.4.4 printed for
        // `o.sort((t,e)=>t.startedAt-e.startedAt)` over the same keys.
        let mut seed = 1u64;
        let entries = (0..200).map(|index| {
            seed = seed * 48271 % 2147483647;
            Entry { order: (seed % 10 != 0).then_some((seed % 17) as f64), value: json!(index) }
        }).collect();
        let Value::Array(listed) = ordered_listing(entries) else { panic!("an array") };
        let order: Vec<u64> = listed.iter().filter_map(Value::as_u64).collect();
        assert_eq!(order, [
            5, 48, 74, 122, 143, 147, 152, 153, 154, 176, 191, 2, 25, 29, 41, 78, 106, 121, 184, 194, 19, 34, 53, 57, 73, 75, 76, 136, 137, 144,
            183, 189, 10, 13, 90, 91, 111, 142, 158, 180, 186, 198, 199, 16, 51, 86, 101, 108, 110, 117, 125, 132, 151, 173, 1, 6, 32, 55, 103, 109,
            120, 134, 157, 161, 36, 38, 43, 61, 92, 94, 95, 112, 118, 133, 135, 21, 64, 0, 4, 7, 15, 40, 67, 70, 85, 104, 115, 138, 11, 62, 68, 71,
            113, 126, 45, 114, 116, 42, 54, 77, 87, 102, 3, 23, 24, 37, 82, 89, 99, 100, 127, 14, 18, 20, 31, 33, 47, 66, 98, 107, 119, 8, 9, 12,
            58, 60, 80, 93, 96, 97, 65, 84, 123, 17, 22, 26, 27, 28, 35, 52, 56, 30, 39, 44, 46, 49, 50, 59, 63, 69, 72, 79, 81, 83, 88, 105, 124,
            128, 129, 130, 131, 139, 168, 169, 170, 141, 156, 148, 171, 172, 185, 160, 175, 187, 188, 193, 150, 165, 179, 181, 182, 178, 195, 140,
            174, 167, 145, 146, 149, 162, 177, 155, 159, 163, 164, 166, 190, 197, 192, 196,
        ]);
    }

    #[test]
    fn liveness_checks_the_process_without_accepting_group_or_overflow_pids() {
        assert!(process_alive(i64::from(std::process::id())));
        for pid in [0, -1, i64::MAX] {
            assert!(!process_alive(pid));
        }
    }

    #[test]
    fn agents_retains_worker_restrictions_and_options() {
        let input = ["--restricted", "--settings", "config.json", "--mcp-config=servers.json",
            "--allowedTools", "Read", "--model", "example", "--cwd", "/work"];
        let args = parse_args(&input.iter().map(|item| item.to_string()).collect::<Vec<_>>()).unwrap();
        assert_eq!(args.worker_flags, ["--restricted", "--settings", "config.json", "--mcp-config",
            "servers.json", "--allowedTools", "Read", "--model", "example"]);
        assert_eq!(args.cwd.as_deref(), Some("/work"));
    }

    #[test]
    fn fleet_dispatch_flags_follow_reference_extras_agent_then_defaults() {
        let input = ["--model", "haiku", "--restricted", "--settings", "config.json", "--mcp-config={\"a\":1}",
            "--allowedTools", "Read", "--dangerously-skip-permissions", "--setting-sources", "user", "--add-dir", "/abs"];
        let args = parse_args(&input.iter().map(|item| item.to_string()).collect::<Vec<_>>()).unwrap();
        let (cwd, settings) = if cfg!(windows) { ("C:\\work", "C:\\work\\config.json") } else { ("/work", "/work/config.json") };
        let (template, flags) = args.fleet_respawn_flags(Path::new(cwd), None);
        assert_eq!(template, "claude");
        assert_eq!(flags, ["--settings", settings, "--add-dir", "/abs", "--mcp-config", "{\"a\":1}",
            "--setting-sources=user", "--restricted", "--agent", "claude", "--model", "haiku",
            "--permission-mode", "bypassPermissions"]);
        let plain = parse_args(&["--model".to_string(), "haiku".to_string()]).unwrap();
        assert_eq!(plain.fleet_respawn_flags(Path::new("/work"), None).1, ["--agent", "claude", "--model", "haiku"]);
        assert_eq!(plain.fleet_respawn_flags(Path::new("/work"), Some("Review")).1, ["--agent", "Review", "--model", "haiku"]);
    }

    fn job(overrides: Value) -> Job {
        let mut record = json!({
            "state": "done",
            "detail": "Finished work",
            "template": "agent",
            "intent": "Example",
            "cwd": "/example",
            "sessionId": "session",
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-03T00:00:00Z",
            "tempo": "idle"
        });
        record.as_object_mut().unwrap().extend(overrides.as_object().unwrap().clone());
        let path = std::env::temp_dir().join(format!("agentview-test-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&path, record.to_string()).unwrap();
        let result = read_job(&path, "test".to_string()).unwrap();
        std::fs::remove_file(path).unwrap();
        result
    }

    #[test]
    fn a_resumed_worker_merges_with_its_job_without_hiding_an_interactive_holder() {
        let jobs = [job_as("abcd1234", json!({"resumeSessionId":"prior-session"}))];
        let record = |kind, pid| Session {
            pid, kind, cwd: None, started_at: 0.0, session_id: Some("prior-session".into()),
            name: None, status: Some("busy".into()), waiting_for: None,
            claim: None, parked: false, parked_job: None,
        };
        let mut sessions = [record(SessionKind::Bg, 42), record(SessionKind::Interactive, 43)];
        assert!(job_session(&sessions, &jobs[0]).is_none());
        sessions[0].claim = Some("abcd1234".into());
        let merged = job_session(&sessions, &jobs[0]);
        let entry = background_entry(&jobs[0], merged, "working");
        assert_eq!(entry.value["pid"], 42);
        assert_eq!(entry.value["sessionId"], "prior-session");
    }

    fn job_as(id: &str, overrides: Value) -> Job {
        let mut record = json!({
            "state": "working",
            "detail": "Working",
            "template": "bg",
            "intent": "",
            "cwd": "/example",
            "sessionId": "fresh-session",
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-03T00:00:00Z",
            "tempo": "active"
        });
        record.as_object_mut().unwrap().extend(overrides.as_object().unwrap().clone());
        let path = std::env::temp_dir().join(format!("agentview-missing-{}", uuid::Uuid::new_v4())).join("state.json");
        job_from_value(&record, &path, id.to_string()).unwrap()
    }

    #[test]
    fn json_listing_uses_worker_start_order_and_live_names() {
        let entry = |id: &str, pid, started_at, name: &str| {
            let job = job_as(id, json!({"intent": "initial prompt"}));
            let session = Session {
                pid, kind: SessionKind::Bg, cwd: None, started_at, session_id: None,
                name: Some(name.into()), status: Some("idle".into()), waiting_for: None,
                claim: Some(id.into()), parked: false, parked_job: None,
            };
            background_entry(&job, Some(&session), "working")
        };
        let listing = ordered_listing(vec![entry("aaaa0001", 10, 200.0, "Session 01"), entry("ffff0002", 20, 100.0, "ok")]);
        assert_eq!(listing[0]["name"], "ok");
        assert_eq!(listing[1]["name"], "Session 01");
        assert_eq!(listing[0]["startedAt"], 100);
    }

    #[test]
    fn the_row_label_reads_only_the_record_name() {
        let renamed = job(json!({"name": "User name", "nameSource": "user"}));
        assert_eq!(notify_label(&renamed, false), "User name");
        let generated = job(json!({"name": "Job name", "nameSource": "auto"}));
        assert_eq!(notify_label(&generated, false), "Job name");
        // A live session's sidecar name (`37c9da58`) has no say: an unnamed,
        // unprompted session reads as new, or as current once handed off.
        let unnamed = job_as("37c9da58", json!({}));
        assert_eq!(notify_label(&unnamed, false), "new session");
        assert_eq!(notify_label(&unnamed, true), "current session");
        let intent = job_as("37c9da58", json!({"intent": "fix the flaky login test today"}));
        assert_eq!(notify_label(&intent, false), "fix the flaky\u{2026}");
    }

    #[test]
    fn the_handed_off_job_is_the_current_row() {
        note_origin_job(None);
        note_origin_job(Some(""));
        assert!(!row_is_current("0rigin42"));
        note_origin_job(Some("0rigin42"));
        assert!(row_is_current("0rigin42"));
        assert!(is_current(&job_as("0rigin42", json!({"sessionId": "handoff-session"}))));
        assert!(!row_is_current("other-job"));
        assert!(!is_current(&job_as("other-job", json!({}))));
    }

    #[test]
    fn the_current_unstarted_row_keeps_its_reply_unless_it_is_a_placeholder() {
        let prompt = crate::bg::NEEDS_PROMPT;
        let replied = job_as("a", json!({"tempo": "blocked", "needs": prompt, "detail": "Here is the summary"}));
        assert_eq!(replied.view_detail(true), "Here is the summary");
        assert_eq!(replied.view_detail(false), prompt);
        for placeholder in ["(idle \u{2014} send a prompt to start)", "starting\u{2026}"] {
            assert!(placeholder_detail(placeholder));
            let fresh = job_as("a", json!({"tempo": "blocked", "needs": prompt, "detail": placeholder}));
            assert_eq!(fresh.view_detail(true), prompt);
        }
        // An active row with a placeholder keeps it; the renderer swaps in the
        // transcript tail.
        let starting = job_as("a", json!({"detail": "starting\u{2026}"}));
        assert_eq!(starting.view_detail(false), "starting\u{2026}");
    }

    #[test]
    fn a_done_row_shows_its_result_unless_the_result_is_a_link() {
        let finished = |result: Value| job(json!({"output": {"result": result}})).view_detail(false);
        assert_eq!(finished(json!("All tests pass")), "All tests pass");
        for link in ["https://github.com/o/r/pull/1", " /tmp/report.md ", "~/report.md", "~", ""] {
            assert_eq!(finished(json!(link)), "Finished work", "{link:?}");
        }
        assert_eq!(finished(json!("see https://example.com")), "see https://example.com");
        assert_eq!(job(json!({})).view_detail(false), "Finished work");
    }

    #[test]
    fn a_worktree_launch_error_reads_as_the_git_error_then_the_exit() {
        let detail = |state: &str, template: &str, detail: &str| {
            job_as("a", json!({"state": state, "template": template, "detail": detail})).view_detail(false)
        };
        let preparing = "exit 128 \u{2014} Error creating worktree: Failed to create worktree: Preparing worktree (new branch 'x') fatal: a branch named 'x' already exists";
        assert_eq!(detail("working", "bg", preparing), "a branch named 'x' already exists (exit 128)");
        assert_eq!(
            detail("working", "bg", "exit 1 before init \u{2014} Error: Can only use --worktree in a git repository"),
            "Can only use --worktree in a git repository (exit 1 before init)"
        );
        assert_eq!(detail("crashed", "bg", "exit 1 \u{2014} Error creating worktree: disk full; respawning"), "retrying: disk full (exit 1)");
        assert_eq!(
            detail("crashed", "bg", "exit 1 \u{d7}3 \u{2014} Error creating worktree: disk full; respawning"),
            "disk full; respawning (exit 1 \u{d7}3)"
        );
        assert_eq!(detail("working", "bg", "exit 1 \u{2014} Error creating worktree: Failed to create worktree: Preparing worktree (b) "), "Failed to create worktree: Preparing worktree (b) (exit 1)");
        for unchanged in ["exit 1 \u{2014} Error: something else", "exit 1 \u{2014} Error creating worktree: a\nb"] {
            assert_eq!(detail("working", "bg", unchanged), detail_text(unchanged));
        }
        assert_eq!(detail("working", "exec", preparing), preparing);
    }

    #[test]
    fn details_drop_injected_blocks_and_tags_but_approval_asks_keep_theirs() {
        let shown = |detail: &str| job_as("a", json!({"detail": detail})).view_detail(false);
        assert_eq!(shown("Working <system-reminder>hidden\nstuff</system-reminder> on <b>it</b>\n now"), "Working on it now");
        assert_eq!(shown("a <task-notification>never closed"), "a");
        assert_eq!(shown("\u{1b}[31mred\u{1b}[0m\u{7}"), "red");
        let ask = |needs: &str| job_as("a", json!({"tempo": "blocked", "needs": needs, "detail": "x"})).view_detail(false);
        assert_eq!(ask("approve Bash: ls  <tmp>"), "approve Bash: ls <tmp>");
        assert_eq!(ask("2 asks \u{b7} approve Write: <a>"), "2 asks \u{b7} approve Write: <a>");
        assert_eq!(ask("Choose <x>"), "Choose");
        let long = format!("approve Bash: {}", "y".repeat(900));
        let clipped = ask(&long);
        assert!(clipped.ends_with(" \u{2026}"));
        assert_eq!(clipped.encode_utf16().count(), 798 + 2);
    }

    #[test]
    fn transcript_lines_map_like_the_reference() {
        let line = |value: Value| tail_line(&value.to_string());
        let assistant = |content: Value| line(json!({"type": "assistant", "message": {"content": content}}));
        let user = |content: Value| line(json!({"type": "user", "message": {"content": content}}));
        assert_eq!(assistant(json!([{"type": "tool_use"}, {"type": "text", "text": "Done.\nMore"}])).as_deref(), Some("Done.\nMore"));
        assert_eq!(assistant(json!([{"type": "text", "text": ""}, {"type": "text", "text": "later"}])), None);
        assert_eq!(assistant(json!("plain string")), None);
        assert_eq!(assistant(json!([null, {"type": "text", "text": "x"}])), None);
        assert_eq!(
            user(json!("<system-reminder>x\ny</system-reminder>\n\n  Fix the bug  \nsecond")).as_deref(),
            Some("> Fix the bug")
        );
        assert_eq!(user(json!([{"type": "text", "text": "  first line\nnext"}])).as_deref(), Some("> first line"));
        let errored = json!([
            {"type": "text", "text": "<task-notification>t</task-notification>"},
            {"type": "tool_result", "is_error": false, "content": "fine"},
            {"type": "tool_result", "is_error": true, "content": [{"type": "text", "text": "boom\ntrace"}]}
        ]);
        assert_eq!(user(errored).as_deref(), Some("\u{2717} boom"));
        assert_eq!(user(json!([{"type": "tool_result", "is_error": 1, "content": "denied\nmore"}])).as_deref(), Some("\u{2717} denied"));
        assert_eq!(user(json!([{"type": "tool_result", "content": "ok"}])), None);
        assert_eq!(user(json!({"type": "text"})), None);
        assert_eq!(line(json!({"type": "system", "message": {"content": "x"}})), None);
        assert_eq!(tail_line("{\"type\":\"assistant\""), None);
        assert_eq!(tail_line(""), None);
    }

    #[test]
    fn the_transcript_tail_is_the_last_mapped_line_of_the_last_16_kib() {
        let dir = std::env::temp_dir().join(format!("agentview-tail-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, lines: &[String]| {
            let path = dir.join(name);
            std::fs::write(&path, lines.join("\n") + "\n").unwrap();
            path
        };
        let assistant = |text: &str| json!({"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}).to_string();
        let user = |text: &str| json!({"type": "user", "message": {"content": text}}).to_string();
        let filler = json!({"type": "progress", "data": "x".repeat(1000)}).to_string();
        let missing = dir.join("missing.jsonl");

        let recent = write("recent.jsonl", &[user("start"), assistant("All  done.\n  Next"), assistant("All  done.\n  Next"), filler.clone()]);
        assert_eq!(read_transcript_tail([missing.clone(), recent.clone()].into_iter()).as_deref(), Some("All done. Next"));

        let mut old = vec![assistant("too early")];
        old.extend(std::iter::repeat_n(filler.clone(), 20));
        let old = write("old.jsonl", &old);
        assert!(std::fs::metadata(&old).unwrap().len() > 16_384);
        assert_eq!(read_transcript_tail([old.clone(), recent.clone()].into_iter()), None);

        let mut late = vec![assistant("too early")];
        late.extend(std::iter::repeat_n(filler, 20));
        late.push(user("<system-reminder>r</system-reminder>latest ask"));
        let late = write("late.jsonl", &late);
        assert_eq!(read_transcript_tail([late].into_iter()).as_deref(), Some("> latest ask"));

        assert_eq!(read_transcript_tail([missing].into_iter()), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_live_sidecar_keeps_busy_status_after_losing_its_host() {
        let mut orphan = job(json!({"state":"working","tempo":"active"}));
        assert!(reconcile_view(&mut orphan, true, &HashSet::new(), 1_800_000_000_000));
        assert_eq!(orphan.state, "failed");
        assert_eq!(display_state(&orphan, Some("busy")), "working");
        assert_eq!(display_state(&orphan, Some("idle")), "failed");
    }

    #[test]
    fn finished_duration_uses_first_terminal_not_heartbeat() {
        let job = job(json!({"firstTerminalAt": "2026-01-01T01:34:34Z"}));
        assert_eq!(job.view_age_ms("done", 1_800_000_000_000), 5_674_000);
        let entry = background_entry(&job, None, display_state(&job, None));
        assert_eq!(entry.value["state"], "done");
    }

    #[test]
    fn finished_duration_falls_back_to_updated_at() {
        for terminal in [Value::Null, json!("invalid"), json!("2025-12-31T00:00:00Z")] {
            let job = job(json!({"firstTerminalAt": terminal}));
            assert_eq!(job.view_age_ms("done", 1_800_000_000_000), 172_800_000);
        }
        let job = job(json!({}));
        assert_eq!(job.view_age_ms("done", 1_800_000_000_000), 172_800_000);
    }

    #[test]
    fn blocked_detail_prefers_needs_and_other_states_keep_context() {
        let blocked = job(json!({
            "state": "blocked",
            "tempo": "blocked",
            "needs": "rate limited — wait and retry · resets tomorrow",
            "detail": "resets tomorrow"
        }));
        assert_eq!(blocked.view_detail(false), "rate limited — wait and retry · resets tomorrow");
        let finished = job(json!({"detail": "resets tomorrow"}));
        assert_eq!(finished.view_detail(false), "resets tomorrow");
        let no_needs = job(json!({"state": "blocked", "tempo": "blocked", "needs": "  ", "detail": "Awaiting input"}));
        assert_eq!(no_needs.view_detail(false), "Awaiting input");
        let approval = job(json!({"state": "blocked", "tempo": "blocked", "needs": "Choose an option", "detail": "Approval required"}));
        assert_eq!(approval.view_detail(false), "Choose an option");
    }

    #[test]
    fn wakeable_done_stays_working_and_uses_elapsed_age() {
        let job = job(json!({"selfWake": true, "firstTerminalAt": "2026-01-01T00:00:01Z"}));
        let state = display_state(&job, None);
        assert_eq!(state, "working");
        assert_eq!(job.view_age_ms(state, parse_date_ms("2026-01-01T00:01:00Z").unwrap()), 60_000);
    }

    #[test]
    fn a_gone_sessions_record_and_key_sidecars_are_swept() {
        if !*SWEEP_PERMITTED {
            return;
        }
        let dir = std::env::temp_dir().join(format!("claude-registry-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut child = std::process::Command::new("/bin/sh").args(["-c", "exit 0"]).spawn().unwrap();
        let pid = i64::from(child.id());
        child.wait().unwrap();
        let key = dir.join(format!("{pid}.{}.key", "a".repeat(64)));
        let foreign_key = dir.join(format!("{pid}.{}.key", "b".repeat(64)));
        let other = dir.join(format!("{}.{}.key", pid + 1, "c".repeat(64)));
        std::fs::write(dir.join(format!("{pid}.json")), "{}").unwrap();
        std::fs::write(&key, "{}").unwrap();
        std::fs::write(&foreign_key, r#"{"pidDomain":"elsewhere"}"#).unwrap();
        std::fs::write(&other, "{}").unwrap();

        let foreign = json!({"pidDomain": "elsewhere"});
        sweep_record(&dir, pid, foreign.as_object().unwrap());
        assert!(dir.join(format!("{pid}.json")).exists());

        sweep_record(&dir, pid, &Map::new());
        assert!(!dir.join(format!("{pid}.json")).exists());
        assert!(!key.exists());
        assert!(foreign_key.exists());
        assert!(other.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
