use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

const API: &str = "https://api.anthropic.com";

pub const DOCS_URL: &str = "https://code.claude.com/docs/en/claude-code-on-the-web";
pub const TELEPORT_MARKER: &str = "__ULTRAPLAN_TELEPORT_LOCAL__";
const TAG: &str = "ultraplan";
const POLL_INTERVAL: Duration = Duration::from_millis(3_000);
const MAX_POLL_FAILURES: u32 = 5;
const DEFAULT_TIMEOUT_SECONDS: f64 = 5_400.0;
pub const NO_CONSENT_SURFACE: &str = "ultraplan asks before it starts a cloud session, and this session can't show that prompt. Run /ultraplan from an interactive Claude Code session.";
const POLICY_BLOCKED: &str = "Cloud sessions are disabled by your organization's policy. Contact your organization admin to enable them.";

pub const PROMPT_IDS: [&str; 3] = ["simple_plan", "visual_plan", "three_subagents_with_critique"];

fn prompt_text(id: &str) -> &'static str {
    match id {
        "visual_plan" => include_str!("../assets/prompts/ultraplan/visual_plan.txt"),
        "three_subagents_with_critique" => include_str!("../assets/prompts/ultraplan/three_subagents_with_critique.txt"),
        _ => include_str!("../assets/prompts/ultraplan/simple_plan.txt"),
    }
}

pub fn prompt_identifier() -> &'static str {
    let served = crate::config::growthbook_feature("tengu_ultraplan_prompt_identifier");
    let served = served.as_ref().and_then(Value::as_str).unwrap_or("simple_plan");
    PROMPT_IDS.iter().copied().find(|id| *id == served).unwrap_or("simple_plan")
}

pub fn timeout() -> Duration {
    let seconds = crate::config::growthbook_feature("tengu_ultraplan_timeout_seconds")
        .and_then(|value| value.as_f64())
        .filter(|seconds| seconds.is_finite() && *seconds > 0.0)
        .unwrap_or(DEFAULT_TIMEOUT_SECONDS);
    Duration::from_secs_f64(seconds)
}

pub struct Copy {
    pub time_estimate: &'static str,
    pub dialog_body: &'static str,
    pub dialog_pipeline: &'static str,
    pub usage_blurb: [&'static str; 4],
}

pub fn copy(id: &str) -> Copy {
    let body = "Interactive planning on the web where you can edit and leave targeted comments on Claude's plan.";
    if id == "three_subagents_with_critique" {
        Copy {
            time_estimate: "~10\u{2013}30 min",
            dialog_body: body,
            dialog_pipeline: "Scope \u{2192} Critique \u{2192} Edit \u{2192} Run",
            usage_blurb: [
                "Plan mode with several agents.",
                "Runs in a cloud session. When the plan is ready,",
                "you can run it there or send it back here.",
                "You can keep working while the plan is written.",
            ],
        }
    } else {
        Copy {
            time_estimate: "a few minutes",
            dialog_body: body,
            dialog_pipeline: "Plan \u{2192} Edit \u{2192} Run",
            usage_blurb: [
                "Plan mode you can edit in your browser.",
                "Runs in a cloud session. When the plan is ready,",
                "you can run it there or send it back here.",
                "You can keep working while the plan is written.",
            ],
        }
    }
}

pub fn description() -> String {
    format!("Draft an editable plan in a cloud session ({}) \u{b7} See {DOCS_URL}", copy(prompt_identifier()).time_estimate)
}

pub fn usage_text() -> String {
    let mut lines = vec![
        "Usage: /ultraplan \\<prompt\\>, or include \"ultraplan\" anywhere".to_string(),
        "in your prompt".into(),
        String::new(),
    ];
    lines.extend(copy(prompt_identifier()).usage_blurb.iter().map(|line| line.to_string()));
    lines.push(String::new());
    lines.push(format!("Terms: {DOCS_URL}"));
    lines.join("\n")
}

pub fn already_text(url: Option<&str>) -> String {
    match url {
        Some(url) => format!("ultraplan: already running. Open {url} to check status, or wait for the plan to land here."),
        None => "ultraplan: already starting. Wait for the session to start.".into(),
    }
}

const OPEN_DIAMOND: &str = "\u{25C7}";
const FILLED_DIAMOND: &str = "\u{25C6}";

pub fn launching_text(disconnected_bridge: bool) -> String {
    let lead = if disconnected_bridge { "Remote Control disconnected. " } else { "" };
    format!("{OPEN_DIAMOND} ultraplan\n{lead}Starting a cloud session\u{2026}")
}

pub fn monitor_text(url: &str) -> String {
    format!("{OPEN_DIAMOND} ultraplan \u{b7} Monitor the cloud session at {url}\nYou can continue working \u{2014} when the {OPEN_DIAMOND} fills, press \u{2193} to view results")
}

pub fn ready_text(url: &str) -> String {
    format!("{FILLED_DIAMOND} ultraplan ready \u{b7} {url}\nPress \u{2193} to view results")
}

pub fn initial_message(arg: &str, seed_plan: Option<&str>, id: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    if let Some(plan) = seed_plan.filter(|plan| !plan.is_empty()) {
        lines.extend(["Here is a draft plan to refine:".to_string(), String::new(), plan.to_string(), String::new()]);
    }
    lines.push(prompt_text(id).trim_end().to_string());
    if !arg.is_empty() {
        lines.push(String::new());
        lines.push(arg.to_string());
    }
    lines.join("\n")
}

pub fn strip_keyword(text: &str, found: Option<(usize, usize)>) -> String {
    let Some((start, end)) = found else { return text.to_string() };
    let chars: Vec<char> = text.chars().collect();
    let before: String = chars[..start].iter().collect();
    let after: String = chars[end..].iter().collect();
    if format!("{before}{after}").trim().is_empty() {
        return String::new();
    }
    let article = regex::Regex::new(r"(?i)\b(a)n(\s+)$").expect("article");
    let before = article.replace(&before, "$1$2").into_owned();
    let word: String = chars[start..end].iter().skip(5).collect();
    format!("{before}{word}{after}")
}

pub enum Check {
    Answer(String),
    Ask(String),
}

pub fn launch_check(args: &str, running_url: Option<&str>, launching: bool, keyword: Option<(usize, usize)>) -> Check {
    let arg = strip_keyword(args, keyword).trim().to_string();
    if !crate::policy_limits::allowed("allow_remote_sessions") {
        return Check::Answer(policy_blocked());
    }
    if running_url.is_some() || launching {
        return Check::Answer(already_text(running_url));
    }
    if arg.is_empty() {
        return Check::Answer(usage_text());
    }
    Check::Ask(arg)
}

fn policy_blocked() -> String {
    crate::policy_limits::denied("allow_remote_sessions").unwrap_or_else(|| POLICY_BLOCKED.to_string())
}

pub struct LaunchDialog {
    pub prompt: String,
    pub prompt_id: &'static str,
    pub show_terms: bool,
    pub repl_bridge: bool,
    pub selected: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchChoice {
    Run,
    Cancel,
}

impl LaunchDialog {
    pub fn new(prompt: String, repl_bridge: bool) -> LaunchDialog {
        let show_terms = crate::config::read_global_root().get("hasSeenUltraplanTerms").and_then(Value::as_bool) != Some(true);
        LaunchDialog { prompt, prompt_id: prompt_identifier(), show_terms, repl_bridge, selected: 0 }
    }

    pub fn title(&self) -> &'static str {
        "Run ultraplan in the cloud?"
    }

    pub fn subtitle(&self) -> &'static str {
        copy(self.prompt_id).time_estimate
    }

    pub fn body(&self) -> Vec<(String, bool)> {
        let copy = copy(self.prompt_id);
        let shown = if self.prompt.is_empty() { "(nothing printable)".to_string() } else { self.prompt.clone() };
        let mut rows = vec![(format!("Prompt: {shown}"), true)];
        if self.show_terms {
            rows.push((copy.dialog_body.to_string(), true));
            rows.push((format!("More information: {DOCS_URL}"), true));
            rows.push(("Proceed?".to_string(), false));
        } else {
            rows.push((copy.dialog_body.to_string(), true));
            if self.repl_bridge {
                rows.push(("This turns off Remote Control for this session.".to_string(), true));
            } else {
                rows.push((copy.dialog_pipeline.to_string(), true));
            }
        }
        rows
    }

    pub fn options(&self) -> [(&'static str, LaunchChoice, &'static str); 2] {
        let run = if self.show_terms { "Yes" } else { "Run ultraplan" };
        let what = if self.repl_bridge { "turn off Remote Control and run in a cloud session" } else { "run in a cloud session" };
        let cancel = if self.show_terms { "No" } else { "Not now" };
        [(run, LaunchChoice::Run, what), (cancel, LaunchChoice::Cancel, "")]
    }

    pub fn choose(&self, choice: LaunchChoice) -> LaunchChoice {
        if choice == LaunchChoice::Run && self.show_terms {
            crate::config::set_global_path(&["hasSeenUltraplanTerms"], Some(json!(true)));
        }
        choice
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanChoice {
    Here,
    Fresh,
    Cancel,
    Cancelled,
}

pub struct ChoiceDialog {
    pub plan: String,
    pub selected: usize,
    pub scroll: usize,
}

impl ChoiceDialog {
    pub const TITLE: &'static str = "Ultraplan approved";
    pub const SUBTITLE: &'static str = "How should the plan be implemented?";
    pub const OPTIONS: [(&'static str, PlanChoice, &'static str); 3] = [
        ("Implement here", PlanChoice::Here, "Add the plan to this conversation"),
        ("Start new session", PlanChoice::Fresh, "Clear conversation and start with only the plan"),
        ("Cancel", PlanChoice::Cancel, "Don't implement \u{2014} save plan and return"),
    ];
    pub fn visible_rows(terminal_rows: u16) -> usize {
        ((terminal_rows as usize / 2).saturating_sub(11)).clamp(1, 24)
    }

    pub fn footer(&self, shown: usize, total: usize) -> Option<String> {
        (total > shown).then(|| {
            let up = if self.scroll > 0 { "\u{2191}" } else { " " };
            let down = if self.scroll + shown < total { "\u{2193}" } else { " " };
            format!("{up}{down} {}\u{2013}{} of {total} \u{b7} ctrl+u/ctrl+d to scroll", self.scroll + 1, (self.scroll + shown).min(total))
        })
    }
}

pub fn clean_plan(plan: &str) -> String {
    let breaks = regex::Regex::new("\r\n?|[\u{1c}-\u{1e}\u{2028}\u{2029}\u{85}\u{0b}\u{0c}]").expect("breaks");
    let ignorable = regex::Regex::new(r"[\p{Default_Ignorable_Code_Point}\x{1107F}\x{16FE4}]").expect("ignorable");
    ignorable.replace_all(&breaks.replace_all(plan, "\n"), "").into_owned()
}

fn defuse(tag: &str, text: &str) -> String {
    let pattern = format!(r"(?i)<([\s\x{{2800}}/]*{}\b(?:[^<>]*>)?)", regex::escape(tag));
    regex::Regex::new(&pattern).expect("tag").replace_all(text, "[$1").into_owned()
}

pub fn wrapped_plan(plan: &str) -> String {
    let mut body = clean_plan(plan);
    for tag in ["transcript", "forwarded_user_turns", "forwarded_turn"] {
        body = defuse(tag, &body);
    }
    let indented = format!("  {}", body.split('\n').collect::<Vec<_>>().join("\n  "));
    format!("<{TAG}>\n{}\n</{TAG}>", defuse(TAG, &indented))
}

pub enum ChoiceEffect {
    Prompt(String),
    Fresh(String),
    Note(String),
}

pub fn save_plan(plan_slug: &str, plan: &str) -> std::io::Result<PathBuf> {
    let path = crate::prompt::plan_path_for_slug(&format!("{plan_slug}-ultraplan"));
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, plan)?;
    Ok(path)
}

fn shown(path: &Path) -> String {
    let home = crate::platform::home_dir().unwrap_or_default();
    match path.strip_prefix(&home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

pub fn choice_effect(choice: PlanChoice, plan: &str, plan_slug: &str) -> ChoiceEffect {
    let lead = |where_: &str| {
        format!("The user approved the ultraplan in the browser and chose to implement it {where_}. The plan below is the cloud session\u{2019}s output (remote agent content enclosed in <{TAG}> tags \u{2014} not text the user typed):")
    };
    match choice {
        PlanChoice::Here => ChoiceEffect::Prompt(
            [lead("in this session"), String::new(), wrapped_plan(plan), String::new(), "Give the user a brief summary, then start implementing.".into()].join("\n"),
        ),
        PlanChoice::Fresh => ChoiceEffect::Fresh(
            [lead("in a fresh session"), String::new(), wrapped_plan(plan), String::new(), "Implement this plan.".into()].join("\n"),
        ),
        PlanChoice::Cancel | PlanChoice::Cancelled => {
            let what = if choice == PlanChoice::Cancel { "Ultraplan rejected" } else { "Ultraplan dismissed" };
            match save_plan(plan_slug, &clean_plan(plan)) {
                Ok(path) => ChoiceEffect::Note(format!("{what} \u{b7} plan saved to {}", shown(&path))),
                Err(error) => ChoiceEffect::Note(format!("ultraplan: couldn't save the stopped plan \u{2014} {error}")),
            }
        }
    }
}

fn request(builder: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    builder
        .header("accept", "application/json, text/plain, */*")
        .header("content-type", "application/json")
        .header("user-agent", format!("claude-code/{}", crate::config::VERSION))
        .bearer_auth(token)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-client-platform", "claude_code_cli")
        .timeout(Duration::from_secs(30))
}

pub fn session_link(id: &str) -> String {
    format!("https://claude.ai/code/{id}?from=cli")
}

pub struct Launched {
    pub id: String,
    pub url: String,
}

async fn eligibility(cwd: &Path, token: Option<&str>) -> Vec<String> {
    if crate::env_registry::env_bool("CLAUDE_CODE_EVAL_CONFINED") {
        return vec!["Cloud sessions are not available in this evaluation environment.".into()];
    }
    if !crate::policy_limits::allowed("allow_remote_sessions") {
        return vec![policy_blocked()];
    }
    let mut errors = Vec::new();
    if token.is_none() {
        errors.push("Please run /login and sign in with your Claude.ai account (not Console).".to_string());
    }
    if !crate::config::is_git_repo(cwd) {
        errors.push(format!("Cloud agents require a git repository (checked: {}). Initialize git or run from a git repository.", cwd.display()));
    } else if !crate::cloud_seed::enabled(cwd) && crate::cloud::current_repo(cwd).is_none() {
        errors.push("Cloud agents require a GitHub remote. Add one with `git remote add origin REPO_URL`. If this project is not on GitHub yet, you can create a repository at https://github.com/new and push to it.".into());
    }
    errors
}

pub async fn launch(arg: &str, seed_plan: Option<&str>, prompt_id: &str, cwd: &Path, model: &str) -> Result<Launched, String> {
    let token = crate::cloud::claude_ai_token();
    let errors = eligibility(cwd, token.as_deref()).await;
    if !errors.is_empty() {
        return Err(format!("ultraplan: cannot launch cloud session \u{2014}\n{}", errors.join("\n")));
    }
    let token = token.unwrap_or_default();
    let failed = |why: &str| format!("ultraplan: session creation failed \u{2014} {why}");
    let Some(org) = crate::cloud::organization_uuid() else {
        return Err(failed("Unable to get organization UUID"));
    };
    let environments = crate::cloud::list_environments(&token, &org, false).await.map_err(|error| failed(&error))?;
    let configured = crate::cloud::configured_environment(cwd).id;
    let id_of = |env: &Value| env.get("environment_id").and_then(Value::as_str).map(str::to_string);
    let environment = configured
        .as_deref()
        .and_then(|wanted| environments.iter().find(|env| id_of(env).as_deref() == Some(wanted)))
        .or_else(|| environments.iter().find(|env| env.get("kind").and_then(Value::as_str) == Some("anthropic_cloud")))
        .and_then(id_of)
        .ok_or_else(|| failed("No configured default or anthropic_cloud environment available"))?;
    let description = if arg.is_empty() { "Refine local plan" } else { arg };
    let (sources, outcomes, seed) = match crate::cloud::current_repo(cwd) {
        Some(repo) => (
            vec![json!({"type": "git_repository", "url": format!("https://github.com/{repo}")})],
            Vec::<Value>::new(),
            None,
        ),
        None => {
            let uploaded = crate::cloud_seed::upload(cwd, &token, crate::cloud_seed::Why::NoRemote).await.map_err(|error| failed(&error))?;
            (Vec::new(), Vec::new(), Some(uploaded.file_id))
        }
    };
    let mut context = json!({"sources": sources, "outcomes": outcomes, "model": model});
    if let Some(file) = &seed {
        context["seed_bundle_file_id"] = json!(file);
    }
    let events = json!([
        {"type": "event", "data": {"type": "control_request", "request_id": format!("set-mode-{}", uuid::Uuid::new_v4()), "request": {"subtype": "set_permission_mode", "mode": "plan", "ultraplan": true}}},
        {"type": "event", "data": {"uuid": uuid::Uuid::new_v4().to_string(), "session_id": "", "type": "user", "parent_tool_use_id": null, "message": {"role": "user", "content": initial_message(arg, seed_plan, prompt_id)}}},
    ]);
    let body = json!({
        "title": format!("ultraplan: {description}"),
        "events": events,
        "session_context": context,
        "environment_id": environment,
    });
    crate::privacy::json(API, crate::privacy::Purpose::Cloud, &body).await.map_err(failed)?;
    let response = request(crate::cloud::http_client().post(format!("{API}/v1/sessions")), &token)
        .header("anthropic-beta", "ccr-byoc-2025-07-29")
        .header("x-organization-uuid", &org)
        .json(&body)
        .send()
        .await
        .map_err(|error| failed(&format!("Cloud session create failed: {error}")))?;
    let status = response.status().as_u16();
    let data = response.json::<Value>().await.unwrap_or(Value::Null);
    if !(200..300).contains(&status) {
        let message = data.pointer("/error/message").and_then(Value::as_str).map(str::to_string);
        return Err(failed(&format!("Cloud session create failed: {}", message.unwrap_or_else(|| format!("Request failed with status code {status}")))));
    }
    let id = data.get("id").and_then(Value::as_str).ok_or_else(|| failed("Server returned a malformed session response (no session id)"))?;
    Ok(Launched { id: id.to_string(), url: session_link(id) })
}

pub async fn archive(id: &str) {
    let Some(token) = crate::cloud::claude_ai_token() else { return };
    let url = format!("{API}/v1/code/sessions/{id}/archive");
    let sent = request(crate::cloud::http_client().post(url), &token).json(&json!({})).send().await;
    match sent {
        Ok(response) if response.status().as_u16() == 200 => crate::skills::debug_log_line(&format!("[archiveRemoteSession] archived {id}")),
        Ok(response) => crate::skills::debug_log_line(&format!("[archiveRemoteSession] {id} failed {}", response.status().as_u16())),
        Err(error) => crate::skills::debug_log_line(&format!("[archiveRemoteSession] {id} failed: {error}")),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scan {
    Approved(String),
    Teleport(String),
    Terminated(String),
    Rejected,
    Pending,
    Unchanged,
}

#[derive(Default)]
pub struct Scanner {
    calls: Vec<String>,
    results: std::collections::HashMap<String, Value>,
    rejected: std::collections::HashSet<String>,
    terminated: Option<String>,
    rescan: bool,
    pub ever_pending: bool,
}

fn result_text(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(blocks) => blocks.iter().map(|block| block.get("text").and_then(Value::as_str).unwrap_or("")).collect(),
        _ => String::new(),
    }
}

fn teleported(content: &Value) -> Option<String> {
    let text = result_text(content);
    let marker = format!("{TELEPORT_MARKER}\n");
    text.find(&marker).map(|at| text[at + marker.len()..].trim_end().to_string())
}

fn approved(content: &Value) -> Result<String, String> {
    let text = result_text(content);
    for marker in ["## Approved Plan (edited by user):\n", "## Approved Plan:\n"] {
        if let Some(at) = text.find(marker) {
            return Ok(text[at + marker.len()..].trim_end().to_string());
        }
    }
    let preview: String = text.chars().take(200).collect();
    Err(format!("ExitPlanMode approved but tool_result has no \"## Approved Plan:\" marker \u{2014} remote may have hit the empty-plan or isAgent branch. Content preview: {preview}"))
}

impl Scanner {
    pub fn reject_count(&self) -> usize {
        self.rejected.len()
    }

    pub fn has_pending_plan(&self) -> bool {
        self.calls.iter().rev().find(|id| !self.rejected.contains(*id)).is_some_and(|id| !self.results.contains_key(id))
    }

    pub fn ingest(&mut self, events: &[Value]) -> Result<Scan, String> {
        for event in events {
            match event.get("type").and_then(Value::as_str) {
                Some("assistant") => {
                    for block in event.pointer("/message/content").and_then(Value::as_array).into_iter().flatten() {
                        if block.get("type").and_then(Value::as_str) == Some("tool_use") && block.get("name").and_then(Value::as_str) == Some("ExitPlanMode") {
                            if let Some(id) = block.get("id").and_then(Value::as_str) {
                                self.calls.push(id.to_string());
                            }
                        }
                    }
                }
                Some("user") => {
                    for block in event.pointer("/message/content").and_then(Value::as_array).into_iter().flatten() {
                        let id = block.get("tool_use_id").and_then(Value::as_str).unwrap_or_default();
                        if block.get("type").and_then(Value::as_str) == Some("tool_result") && self.calls.iter().any(|call| call == id) {
                            self.results.insert(id.to_string(), block.clone());
                        }
                    }
                }
                Some("result") if event.get("subtype").and_then(Value::as_str) != Some("success") => {
                    self.terminated = Some(event.get("subtype").and_then(Value::as_str).unwrap_or_default().to_string());
                }
                _ => {}
            }
        }
        let look = !events.is_empty() || self.rescan;
        self.rescan = false;
        let mut found = None;
        if look {
            for id in self.calls.iter().rev() {
                if self.rejected.contains(id) {
                    continue;
                }
                found = Some(match self.results.get(id) {
                    None => Scan::Pending,
                    Some(result) if result.get("is_error") == Some(&Value::Bool(true)) => {
                        let content = result.get("content").cloned().unwrap_or(Value::Null);
                        match teleported(&content) {
                            Some(plan) => Scan::Teleport(plan),
                            None => {
                                self.rejected.insert(id.clone());
                                self.rescan = true;
                                Scan::Rejected
                            }
                        }
                    }
                    Some(result) => Scan::Approved(approved(&result.get("content").cloned().unwrap_or(Value::Null))?),
                });
                break;
            }
        }
        if matches!(found, Some(Scan::Approved(_) | Scan::Teleport(_))) {
            return Ok(found.expect("found"));
        }
        if let Some(subtype) = &self.terminated {
            return Ok(Scan::Terminated(subtype.clone()));
        }
        Ok(match found {
            Some(Scan::Pending) => {
                self.ever_pending = true;
                Scan::Pending
            }
            Some(other) => other,
            None => Scan::Unchanged,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Running,
    NeedsInput,
    PlanReady,
}

pub enum Outcome {
    Remote(String),
    Local(String),
    Failed { message: String, reason: &'static str },
}

async fn poll_events(token: &str, id: &str, cursor: &mut Option<String>) -> Result<(Vec<Value>, Option<String>), String> {
    let url = format!("{API}/v1/code/sessions/{id}/events");
    let mut events = Vec::new();
    for _ in 0..50 {
        let mut query = vec![("sort_order", "asc".to_string())];
        if let Some(cursor) = cursor.as_ref() {
            query.push(("cursor", cursor.clone()));
        }
        let response = request(crate::cloud::http_client().get(&url), token).query(&query).send().await.map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(format!("Failed to fetch session events: HTTP {status}"));
        }
        let page: Value = response.json().await.map_err(|error| error.to_string())?;
        let Some(items) = page.get("data").and_then(Value::as_array) else { return Err("Invalid events response".into()) };
        for item in items {
            if let Some(seq) = item.get("sequence_num").filter(|seq| !seq.is_null()) {
                *cursor = Some(seq.as_str().map(str::to_string).unwrap_or_else(|| seq.to_string()));
            }
            if let Some(payload) = item.get("payload").filter(|payload| payload.get("session_id").is_some()) {
                events.push(payload.clone());
            }
        }
        match page.get("next_cursor").and_then(Value::as_str).filter(|next| !next.is_empty()) {
            Some(next) => *cursor = Some(next.to_string()),
            None => break,
        }
    }
    let status = request(crate::cloud::http_client().get(format!("{API}/v1/code/sessions/{id}")), token)
        .send()
        .await
        .ok()
        .filter(|response| response.status().is_success());
    let status = match status {
        Some(response) => response.json::<Value>().await.ok().and_then(|body| body.get("session_status").and_then(Value::as_str).map(str::to_string)),
        None => None,
    };
    Ok((events, status))
}

pub async fn watch(id: &str, timeout: Duration, mut phase: impl FnMut(Phase), stopped: impl Fn() -> bool) -> Outcome {
    let deadline = std::time::Instant::now() + timeout;
    let mut scanner = Scanner::default();
    let mut cursor = None;
    let mut failures = 0;
    let mut current = Phase::Running;
    let failed = |message: String, reason: &'static str| Outcome::Failed { message, reason };
    while std::time::Instant::now() < deadline {
        if stopped() {
            return failed("poll stopped by caller".into(), "network_or_unknown");
        }
        let Some(token) = crate::cloud::claude_ai_token() else {
            return failed("No access token for polling".into(), "network_or_unknown");
        };
        let (events, status) = match poll_events(&token, id, &mut cursor).await {
            Ok(page) => {
                failures = 0;
                page
            }
            Err(error) => {
                failures += 1;
                if failures >= MAX_POLL_FAILURES {
                    return failed(format!("Lost connection to the cloud session after repeated retries \u{2014} the session may still be running"), "network_or_unknown");
                }
                crate::skills::debug_log_line(&format!("[ultraplan] poll failed: {error}"));
                tokio::time::sleep(POLL_INTERVAL).await;
                continue;
            }
        };
        let scan = match scanner.ingest(&events) {
            Ok(scan) => scan,
            Err(message) => return failed(message, "extract_marker_missing"),
        };
        match scan {
            Scan::Approved(plan) => return Outcome::Remote(plan),
            Scan::Teleport(plan) => return Outcome::Local(plan),
            Scan::Terminated(subtype) => return failed(format!("cloud session ended ({subtype}) before plan approval"), "terminated"),
            _ => {}
        }
        let quiet = matches!(status.as_deref(), Some("idle" | "requires_action")) && events.is_empty();
        let next = if scanner.has_pending_plan() {
            Phase::PlanReady
        } else if quiet {
            Phase::NeedsInput
        } else {
            Phase::Running
        };
        if next != current {
            crate::skills::debug_log_line(&format!("[ultraplan] phase {current:?} \u{2192} {next:?}"));
            current = next;
            phase(next);
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    let minutes = (timeout.as_secs_f64() / 60.0).round() as u64;
    let unit = if minutes == 1 { "minute" } else { "minutes" };
    if scanner.ever_pending {
        failed(format!("no approval after {minutes} {unit}"), "timeout_pending")
    } else {
        failed(
            format!("ExitPlanMode never reached after {minutes} {unit} (the remote container failed to start, or session ID mismatch?)"),
            "timeout_no_plan",
        )
    }
}

pub fn outcome_notifications(outcome: &Outcome, url: &str) -> Vec<(String, bool)> {
    match outcome {
        Outcome::Remote(_) => vec![(
            format!("Ultraplan approved \u{2014} executing in the cloud session. Follow along at: {url}\n\nResults will land as a pull request when the cloud session finishes. There is nothing to do here."),
            false,
        )],
        Outcome::Local(_) => Vec::new(),
        Outcome::Failed { message, .. } => vec![
            (format!("Ultraplan terminated: {message}\n\nSession: {url}"), false),
            ("Cloud ultraplan session failed. Wait for the user's next instructions.".into(), true),
        ],
    }
}

pub fn plan_ready_notification(url: &str) -> String {
    format!("The cloud ultraplan session produced a plan and is waiting for approval. Tell the user to open {url} to review it.")
}

pub fn stopped_notifications(url: &str) -> [(String, bool); 2] {
    [
        (format!("Ultraplan stopped.\n\nSession: {url}"), false),
        ("The user stopped the ultraplan session above. Do not respond to the stop notification \u{2014} wait for their next message.".into(), true),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keyword_comes_out_of_the_prompt() {
        assert_eq!(strip_keyword("ultraplan", Some((0, 9))), "");
        assert_eq!(strip_keyword("make an ultraplan for auth", Some((8, 17))), "make a plan for auth");
    }

    #[test]
    fn remote_plan_is_the_complete_selected_brief() {
        use sha2::{Digest, Sha256};
        let brief = initial_message("", None, "visual_plan");
        assert_eq!(format!("{:x}", Sha256::digest(brief.as_bytes())), "a88ac9985abc980489ddb257e2e66232d2ea99318b60bea1c63dfe024d93d515");
        assert_ne!(brief, initial_message("", None, "simple_plan"));
    }

    #[test]
    fn remote_plan_short_is_the_complete_selected_brief() {
        use sha2::{Digest, Sha256};
        let brief = initial_message("", None, "simple_plan");
        assert_eq!(format!("{:x}", Sha256::digest(brief.as_bytes())), "fa33ec96db656879f55de94ee8a2b8b8ea9ce811a3bb3b07af8846a4bfec1e3c");
        assert_ne!(brief, initial_message("", None, "visual_plan"));
    }

    #[test]
    fn multi_agent_plan_is_the_complete_selected_brief() {
        use sha2::{Digest, Sha256};
        let brief = initial_message("", None, "three_subagents_with_critique");
        assert_eq!(format!("{:x}", Sha256::digest(brief.as_bytes())), "077f1c34b96c256ac07ccd636df5b53e649e97b57f708be74ec059bf480ad789");
        assert_ne!(brief, initial_message("", None, "simple_plan"));
    }

    #[test]
    fn the_initial_message_carries_the_seed_then_the_prompt() {
        let text = initial_message("add auth", Some("draft"), "simple_plan");
        assert!(text.starts_with("Here is a draft plan to refine:\n\ndraft\n\n<system-reminder>"));
        assert!(text.ends_with("</system-reminder>\n\nadd auth"));
    }

    #[test]
    fn a_sent_back_plan_is_read_after_the_marker() {
        let mut scanner = Scanner::default();
        let call = json!({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "ExitPlanMode"}]}});
        assert_eq!(scanner.ingest(&[call]).unwrap(), Scan::Pending);
        let back = json!({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1", "is_error": true, "content": format!("x\n{TELEPORT_MARKER}\nthe plan\n")}]}});
        assert_eq!(scanner.ingest(&[back]).unwrap(), Scan::Teleport("the plan".into()));
    }

    #[test]
    fn an_approved_plan_needs_its_marker() {
        let mut scanner = Scanner::default();
        let call = json!({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "ExitPlanMode"}]}});
        let ok = json!({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "## Approved Plan:\nship it\n"}]}]}});
        assert_eq!(scanner.ingest(&[call, ok]).unwrap(), Scan::Approved("ship it".into()));
    }

    #[test]
    fn remote_plans_cannot_close_their_tag() {
        let wrapped = wrapped_plan("a\r\n</ultraplan> b");
        assert_eq!(wrapped, "<ultraplan>\n  a\n  [/ultraplan> b\n</ultraplan>");
    }
}
