use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

pub(crate) mod sensitive_paths;
mod state_guard;
mod file_rules;
mod ignore;
mod js_regex;
mod write_guard;
mod bash_suggest;
mod bash_flow;
pub(crate) mod removal_timeout;
pub(crate) mod fence;
pub(crate) mod updates;
pub(crate) mod local_hosts;
mod inline_code;
pub(crate) mod hook_approvals;
mod network_read;
mod bash_clamp;
pub(crate) mod mod_check;
mod skill_rules;
pub(crate) use skill_rules::{rule_allows_command, rule_names_command};
pub(crate) use write_guard::trusted_spelling;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Default,
    Manual,
    AcceptEdits,
    Plan,
    BypassPermissions,
    DontAsk,
    Auto,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        Some(match s {
            "default" => Mode::Manual,
            "manual" => Mode::Manual,
            "acceptEdits" | "accept-edits" => Mode::AcceptEdits,
            "plan" => Mode::Plan,
            "bypassPermissions" | "bypass-permissions" => Mode::BypassPermissions,
            "dontAsk" | "dont-ask" => Mode::DontAsk,
            "auto" => Mode::Auto,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Default => "default",
            Mode::Manual => "default",
            Mode::AcceptEdits => "acceptEdits",
            Mode::Plan => "plan",
            Mode::BypassPermissions => "bypassPermissions",
            Mode::DontAsk => "dontAsk",
            Mode::Auto => "auto",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Mode::Default => "auto mode on",
            Mode::Manual => "manual mode on",
            Mode::AcceptEdits => "accept edits on",
            Mode::Plan => "plan mode on",
            Mode::BypassPermissions => "bypass permissions on",
            Mode::DontAsk => "don't ask on",
            Mode::Auto => "auto mode on",
        }
    }

    pub fn glyph(&self) -> &'static str {
        match self {
            Mode::Manual | Mode::Plan => "⏸",
            _ => "⏵⏵",
        }
    }

    pub fn indicator(&self) -> &'static str {
        match self {
            Mode::Default | Mode::Manual => "manual mode",
            Mode::AcceptEdits => "accept edits",
            Mode::Plan => "plan mode",
            Mode::BypassPermissions => "bypass permissions",
            Mode::DontAsk => "don't ask",
            Mode::Auto => "auto mode",
        }
    }

    pub fn cycle(&self, bypass_available: bool, auto_available: bool) -> Mode {
        match self {
            Mode::Default | Mode::Manual => Mode::AcceptEdits,
            Mode::AcceptEdits => Mode::Plan,
            Mode::Plan if bypass_available => Mode::BypassPermissions,
            Mode::Plan if auto_available => Mode::Auto,
            Mode::Plan => Mode::Manual,
            Mode::BypassPermissions if auto_available => Mode::Auto,
            Mode::BypassPermissions => Mode::Manual,
            Mode::Auto | Mode::DontAsk => Mode::Manual,
        }
    }

    pub fn write_tools_allowed(&self) -> bool {
        matches!(
            self,
            Mode::AcceptEdits | Mode::BypassPermissions | Mode::DontAsk
        )
    }

    fn breadth(self) -> u8 {
        match self {
            Mode::Plan => 0,
            Mode::Default | Mode::Manual | Mode::DontAsk => 1,
            Mode::AcceptEdits => 2,
            Mode::Auto => 3,
            Mode::BypassPermissions => 4,
        }
    }

    /// Whether this mode grants no more than `other` does. Accept-edits is not
    /// counted as within auto mode.
    pub(crate) fn within(self, other: Mode) -> bool {
        !(other == Mode::Auto && self == Mode::AcceptEdits) && self.breadth() <= other.breadth()
    }

    /// The modes a subagent's own declaration never overrides.
    pub(crate) fn keeps_subagent_mode(self) -> bool {
        matches!(self, Mode::BypassPermissions | Mode::AcceptEdits | Mode::Auto | Mode::Plan)
    }
}

/// Session facts that can refuse a subagent's declared permission mode.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SubagentModeGuards {
    /// `CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG` is on.
    pub restrict_personal: bool,
    /// The session is held to auto mode.
    pub held_to_auto: bool,
    /// `CLAUDE_CODE_EVAL_CONFINED` is on.
    pub eval_confined: bool,
    /// Policy turns bypass mode off, or the session is held to auto mode.
    pub bypass_unavailable: bool,
    /// The session runs restricted.
    pub restricted: bool,
}

impl SubagentModeGuards {
    pub(crate) fn current() -> Self {
        SubagentModeGuards {
            restrict_personal: crate::config::env_flag("CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG") == Some(true),
            held_to_auto: crate::env_registry::env_bool("CLAUDE_CODE_BRIDGE_CHILD_HELD_TO_AUTO"),
            eval_confined: crate::env_registry::env_bool("CLAUDE_CODE_EVAL_CONFINED"),
            bypass_unavailable: crate::classifier_rules::bypass_unavailable_reason().is_some(),
            restricted: crate::config::restricted(),
        }
    }

    fn authorizes_bypass(&self, parent: Mode) -> bool {
        !self.bypass_unavailable && !self.restricted && parent == Mode::BypassPermissions
    }
}

/// The outcome of a subagent's declared permission mode against its caller's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SubagentMode {
    /// The mode the subagent runs in; `None` keeps the caller's.
    pub mode: Option<Mode>,
    /// The warning to log when the declaration was refused.
    pub warning: Option<String>,
}

/// Resolves the permission mode a subagent declares in its definition. A
/// caller in bypass, accept-edits, auto, or plan mode keeps its own mode. A
/// declared bypass mode is never granted to a caller that is not itself in
/// bypass mode, and the session guards keep the caller's mode when they apply.
pub(crate) fn subagent_declared_mode(
    declared: Mode,
    parent: Mode,
    agent_type: &str,
    personal_agent: bool,
    guards: SubagentModeGuards,
) -> SubagentMode {
    if parent.keeps_subagent_mode() {
        return SubagentMode { mode: None, warning: None };
    }
    let declared_name = declared.as_str();
    let parent_name = parent.as_str();
    let widens = !declared.within(parent);
    let personal = guards.restrict_personal && personal_agent && widens;
    let held = guards.held_to_auto && !declared.within(Mode::Auto);
    let confined = guards.eval_confined && matches!(declared, Mode::BypassPermissions | Mode::AcceptEdits | Mode::Auto);
    if personal || held || confined {
        let warning = if personal {
            format!("Agent '{agent_type}' asks for permission mode {declared_name} in your own agent file. This session doesn't let your own agents widen their permission mode (CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG), so it runs in '{parent_name}'.")
        } else {
            let inside = if held { "session held to auto mode" } else { "confined evaluation run" };
            format!("Subagent declared permissionMode: {declared_name} inside a {inside}; keeping parent mode '{parent_name}'.")
        };
        return SubagentMode { mode: None, warning: Some(warning) };
    }
    if declared == Mode::BypassPermissions && !guards.authorizes_bypass(parent) {
        let warning = (parent != Mode::BypassPermissions).then(|| format!(
            "Subagent declared permissionMode bypassPermissions is not authorized by this session (parent not in bypass mode, bypass policy-disabled, session --restricted, or not a contained no-internet environment); keeping parent mode '{parent_name}'."
        ));
        return SubagentMode { mode: None, warning };
    }
    SubagentMode { mode: Some(declared), warning: None }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    Ask,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub tool: String,
    pub spec: Option<String>,
    pub raw: String,
    pub source: &'static str,
    pub(crate) base: Option<PathBuf>,
}

impl Rule {
    pub fn parse(raw: &str) -> Rule {
        let raw = raw.trim();
        if let Some(open) = raw.find('(') {
            if raw.ends_with(')') {
                let tool = raw[..open].trim().to_string();
                let content = raw[open + 1..raw.len() - 1].trim();
                let spec = if is_file_tool(&tool) {
                    crate::editor_permissions::unescape_rule_content(content).into_owned()
                } else {
                    content.to_owned()
                };
                return Rule {
                    tool,
                    spec: Some(spec),
                    raw: raw.to_string(),
                    source: "",
                    base: None,
                };
            }
        }
        Rule {
            tool: raw.to_string(),
            spec: None,
            raw: raw.to_string(),
            source: "",
            base: None,
        }
    }

    pub fn resolve_cwd(mut self, cwd: &Path) -> Rule {
        if let Some(spec) = self.spec.as_deref() {
            if is_file_tool(&self.tool) {
                let relative = !(spec.starts_with('/') || spec.starts_with('~') || spec.starts_with("mcp__"));
                if relative {
                    let joined = normalize(&cwd.join(spec));
                    self.spec = Some(joined.display().to_string());
                    self.base = Some(cwd.to_path_buf());
                }
            }
        }
        self
    }

    pub fn denies_entire_tool(&self, name: &str) -> bool {
        if crate::compact::ended::exempt(name) {
            return false;
        }
        let pattern = if let Some(pattern) = self.raw.strip_suffix("(*)") {
            pattern
        } else if let Some(pattern) = self.raw.strip_suffix("()") {
            pattern
        } else if !self.raw.contains('(') {
            self.raw.as_str()
        } else {
            return false;
        };
        if matches!(name, "Task" | "Agent") {
            return pattern == "Task" || wildcard_match(pattern, "Agent");
        }
        wildcard_match(pattern, name)
            || (is_mcp(pattern) && mcp_pattern_matches(pattern, name))
    }

    fn scoped_agent_type(&self) -> Option<&str> {
        if matches!(self.tool.as_str(), "Agent" | "Task") {
            self.spec.as_deref().filter(|spec| *spec != "*")
        } else {
            None
        }
    }

    fn matches_deny(&self, tool: &str, input: &Value) -> bool {
        if matches!(tool, "Agent" | "Task") {
            // `Agent(model:opus)` is a parameter rule, not an agent type.
            if self.scoped_agent_type().is_some() {
                return self.param_matches(tool, input);
            }
            if matches!(self.tool.as_str(), "Agent" | "Task") && self.denies_entire_tool(tool) {
                return true;
            }
        }
        self.matches(tool, input)
    }

    pub fn matches_allow(&self, tool: &str, input: &Value) -> bool {
        if !self.matches_as(tool, input, true) {
            return false;
        }
        if self.tool != tool && is_mcp(&self.tool) {
            if let Some((server, _)) = crate::mcp::raw_names_of(tool) {
                let named = format!("mcp__{}", crate::mcp::sanitize(&server));
                if self.tool != named && !self.tool.starts_with(&format!("{named}__")) {
                    warn_other_server(&self.tool, &named);
                    return false;
                }
            }
        }
        true
    }

    pub fn matches(&self, tool: &str, input: &Value) -> bool {
        self.matches_as(tool, input, false)
    }

    fn matches_as(&self, tool: &str, input: &Value, allow: bool) -> bool {
        if !allow && self.spec.is_none() && self.tool.contains('*') && tool_glob_matches(&self.tool, tool) {
            return true;
        }
        if !self.name_matches(tool) {
            return false;
        }
        let Some(spec) = &self.spec else {
            return true;
        };
        if !allow && self.param_matches(tool, input) {
            return true;
        }
        if is_file_tool(tool) {
            return file_rules::rule_matches(self, edit_target(input).unwrap_or(""), allow);
        }
        if tool == "PowerShell" {
            let command = input.get("command").and_then(Value::as_str).unwrap_or_default();
            let mode = if allow { crate::powershell_guard::Mode::Exact } else { crate::powershell_guard::Mode::Prefix };
            return crate::powershell_guard::rule_covers(spec, command, mode, allow);
        }
        wildcard_match(spec, &rule_candidate(tool, input))
    }

    pub(crate) fn param_matches(&self, tool: &str, input: &Value) -> bool {
        if self.tool != tool {
            return false;
        }
        let Some((key, expected)) = self.spec.as_deref().and_then(param_rule) else { return false };
        if rule_content_field(tool) == Some(key) {
            return false;
        }
        let key = if key == "device" && input.get("device").is_none() && input.get("_host").is_some() { "_host" } else { key };
        let text = match input.get(key) {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Number(number)) => number.to_string(),
            Some(Value::Bool(flag)) => flag.to_string(),
            _ => return false,
        };
        let value = text.trim();
        glob_matches(expected, value)
            || (key == "server" && MCP_SERVER_TOOLS.contains(&tool) && server_param_matches(expected, &text))
            || (key == "_host" && if expected.contains('*') { glob_matches(&expected.to_lowercase(), value) } else { host_param_matches(expected, value) })
            || (tool == "Skill" && key == "skill" && skill_param_matches(expected, value))
    }

    fn name_matches(&self, tool: &str) -> bool {
        if self.tool == "*" || self.tool == tool {
            return true;
        }
        if is_mcp(&self.tool) {
            return mcp_pattern_matches(&self.tool, tool);
        }
        tool.starts_with(&self.tool)
    }
}

fn warn_other_server(rule: &str, server_prefix: &str) {
    static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    {
        let mut seen = SEEN.lock().unwrap_or_else(|error| error.into_inner());
        if seen.iter().any(|name| name == rule) {
            return;
        }
        seen.push(rule.to_string());
    }
    crate::skills::debug_log_at(
        "WARN",
        &format!(
            "Allow rule \"{rule}\" does not allow the tools named \"{server_prefix}__<tool>\": they belong to another MCP server than the rule names. To allow them, use \"{server_prefix}__*\"."
        ),
    );
}

fn mcp_pattern_matches(rule: &str, tool: &str) -> bool {
    let Some((server, pattern)) = split_mcp(rule) else {
        return false;
    };
    let Some((tool_server, tool_name)) = split_mcp(tool) else {
        return false;
    };
    if server != tool_server {
        return false;
    }
    match (pattern, tool_name) {
        // A rule naming only the server grants every tool it advertises.
        (None, _) => true,
        (Some(pattern), Some(name)) => wildcard_match(pattern, name),
        // A rule naming a tool cannot match a call that names none.
        (Some(_), None) => false,
    }
}

fn split_mcp(name: &str) -> Option<(&str, Option<&str>)> {
    let rest = name.strip_prefix("mcp__")?;
    Some(match rest.split_once("__") {
        Some((server, tool)) => (server, Some(tool)),
        None => (rest, None),
    })
}

fn rule_candidate(tool: &str, input: &Value) -> String {
    match tool {
        "Bash" | "KillShell" => input
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        "WebFetch" => {
            let url = input.get("url").and_then(|v| v.as_str()).unwrap_or("");
            match reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_string)) {
                Some(host) => format!("domain:{host}"),
                None => format!("input:{url}"),
            }
        }
        "Glob" | "Grep" => input
            .get("pattern")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        _ => input
            .get("command")
            .or_else(|| input.get("file_path"))
            .or_else(|| input.get("url"))
            .or_else(|| input.get("prompt"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    }
}

fn param_rule(content: &str) -> Option<(&str, &str)> {
    let colon = content.find(':').filter(|colon| *colon > 0)?;
    let (key, value) = (content[..colon].trim(), content[colon + 1..].trim());
    (!key.is_empty() && !value.is_empty()).then_some((key, value))
}

pub(crate) fn rule_content_field(tool: &str) -> Option<&'static str> {
    match tool {
        "Read" | "Write" | "Edit" => Some("file_path"),
        "Glob" | "Grep" => Some("path"),
        "Bash" | "PowerShell" => Some("command"),
        "NotebookEdit" => Some("notebook_path"),
        "LSP" => Some("filePath"),
        "WebFetch" => Some("url"),
        _ => None,
    }
}

const MCP_SERVER_TOOLS: [&str; 5] = ["ListMcpResourcesTool", "ReadMcpResourceDirTool", "ReadMcpResourceTool", "RefreshMcpTools", "McpEvents"];

fn underscored(text: &str, extra: &[char]) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || extra.contains(&c) {
            out.push(c);
        } else {
            out.extend(std::iter::repeat_n('_', c.len_utf16()));
        }
    }
    out
}

fn squeeze_underscores(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if !(c == '_' && out.ends_with('_')) {
            out.push(c);
        }
    }
    out
}

fn server_prefix(name: &str) -> String {
    let out = underscored(name, &['-']);
    if name.starts_with("claude.ai ") {
        return squeeze_underscores(&out).trim_matches('_').to_string();
    }
    out
}

fn server_param_matches(expected: &str, value: &str) -> bool {
    let pattern = underscored(expected, &['*', '-']);
    let collapsed = {
        let squeezed = squeeze_underscores(&pattern);
        squeezed.strip_suffix('_').unwrap_or(&squeezed).replace("_*", "*")
    };
    let names = [value.trim(), value].map(server_prefix);
    names.iter().flat_map(|name| [name.clone(), name.trim_end_matches('_').trim_start_matches('_').to_string()]).any(|name| {
        if expected.starts_with("claude.ai ") {
            glob_matches(&collapsed, &name)
        } else {
            glob_matches(&pattern, &name)
                || (expected.contains('*') && !pattern.starts_with('_') && format!("{name}_").starts_with("claude_ai_") && glob_matches(&collapsed, &name))
        }
    })
}

const LOCAL_HOSTS: [&str; 2] = ["container", "this-machine"];

fn host_slug(text: &str, limit: usize) -> String {
    let mut slug = String::new();
    for c in text.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            slug.push(c);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug: String = slug.trim_start_matches('-').chars().take(limit).collect();
    slug.trim_end_matches('-').to_string()
}

fn host_key(name: &str) -> Option<String> {
    let name = name.trim();
    if !name.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return None;
    }
    let name = if name.to_lowercase().ends_with(" (offline)") { &name[..name.len() - " (offline)".len()] } else { name };
    let slug = host_slug(name.split('.').next().unwrap_or_default(), 40);
    (!slug.is_empty()).then_some(slug)
}

fn host_param_matches(expected: &str, value: &str) -> bool {
    static SLUG: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$").expect("slug pattern"));
    let name = expected.trim();
    if !name.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return false;
    }
    let lower = name.to_lowercase();
    if LOCAL_HOSTS.contains(&lower.as_str()) {
        return false;
    }
    if lower == value {
        return true;
    }
    if SLUG.is_match(&lower) {
        return false;
    }
    host_key(name).is_some_and(|key| !LOCAL_HOSTS.contains(&key.as_str()) && Some(&key) == host_key(value).as_ref())
}

fn anthropic_skill_alias(name: &str) -> Option<String> {
    if let Some(colon) = name.find(':').filter(|colon| *colon > 0) {
        let (plugin, skill) = (&name[..colon], &name[colon + 1..]);
        if skill == plugin && plugin != "anthropic-skills" {
            return Some(format!("anthropic-skills:{skill}"));
        }
    }
    let rest = name.strip_prefix("anthropic-skills:")?;
    (!rest.is_empty() && !rest.contains(':')).then(|| format!("{rest}:{rest}"))
}

fn skill_param_matches(expected: &str, skill: &str) -> bool {
    let name = expected.trim();
    let names: Vec<&str> = match name.strip_prefix('/') {
        Some(rest) => vec![name, rest],
        None => vec![name],
    };
    if names.iter().any(|name| glob_matches(name, skill)) {
        return true;
    }
    let Some(alias) = anthropic_skill_alias(skill) else { return false };
    (!expected.contains('*') || desktop_host_session()) && names.iter().any(|name| glob_matches(name, &alias))
}

fn desktop_host_session() -> bool {
    matches!(std::env::var("CLAUDE_CODE_ENTRYPOINT").as_deref(), Ok("claude-desktop" | "claude-desktop-3p" | "local-agent"))
        && !(crate::env_registry::env_bool("CLAUDE_CODE_CHILD_SESSION") || crate::env_registry::env_bool("CLAUDECODE"))
}

fn tool_glob_matches(pattern: &str, name: &str) -> bool {
    if pattern.starts_with("mcp__plugin_*_") {
        return glob_matches(&pattern.to_lowercase(), &name.to_lowercase());
    }
    glob_matches(pattern, name)
}

fn covers_every_bash_command(rule: &Rule) -> bool {
    match rule.spec.as_deref() {
        None => rule.tool == "Bash" || rule.tool.contains('*') && tool_glob_matches(&rule.tool, "Bash"),
        Some(spec) => rule.tool == "Bash" && !spec.is_empty() && spec.chars().all(|c| c == '*' || c.is_whitespace()),
    }
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if parts.len() == 1 {
        return first == text;
    }
    let Some(limit) = text.len().checked_sub(last.len()) else { return false };
    if limit < first.len() || !text.starts_with(first) || !text.ends_with(last) {
        return false;
    }
    let mut at = first.len();
    for part in parts[1..parts.len() - 1].iter().filter(|part| !part.is_empty()) {
        match text[at..limit].find(part) {
            Some(found) => at += found + part.len(),
            None => return false,
        }
    }
    true
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix(":*") {
        return text.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '\n']));
    }
    if !pattern.contains('*') {
        return text.strip_prefix(pattern).is_some_and(|rest| rest.is_empty() || rest.starts_with(' '));
    }
    let mut parts = pattern.split('*').peekable();
    let mut rest = text;
    let first = parts.next().unwrap_or("");
    if !first.is_empty() {
        if let Some(stripped) = rest.strip_prefix(first) {
            rest = stripped;
        } else {
            return false;
        }
    }
    let mut last_was_star = pattern.ends_with('*');
    while let Some(part) = parts.next() {
        if part.is_empty() {
            last_was_star = true;
            continue;
        }
        if parts.peek().is_none() && !last_was_star {
            return rest.ends_with(part) && rest.len() >= part.len();
        }
        if let Some(idx) = rest.find(part) {
            rest = &rest[idx + part.len()..];
        } else {
            return false;
        }
        last_was_star = false;
    }
    true
}

pub(crate) const DENIED_DIRECTORY: &str = "File is in a directory that is denied by your permission settings.";

pub(crate) const INPUT_RULE_KIND: &str = "input-check-rule";

#[derive(Debug, Clone)]
pub struct Denial {
    pub message: String,
    pub code: &'static str,
    pub kind: &'static str,
    pub reason_type: Option<&'static str>,
    pub reason: Option<String>,
    pub transcript_reason_type: Option<&'static str>,
    pub stream_reason_type: Option<&'static str>,
    pub hook_source: Option<String>,
}

impl Denial {
    pub fn transcript_decision(&self, classifier_category: Option<&str>) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("decision".into(), json!("reject"));
        map.insert("source".into(), json!(self.decision_source()));
        if let Some(reason_type) = self.transcript_reason_type {
            map.insert("reasonType".into(), json!(reason_type));
        }
        if let Some(source) = self.code.strip_prefix("rule:") {
            map.insert("ruleSource".into(), json!(source));
        }
        if self.code == "classifier:auto-mode:blocked" {
            map.insert("reasonCode".into(), json!("classifier:auto-mode"));
            if let Some(category) = classifier_category {
                map.insert("classifierCategory".into(), json!(category));
            }
        } else {
            map.insert("reasonCode".into(), json!(self.code));
        }
        if self.code == "outsideReadsBlocked" && self.reason_type == Some("safetyCheck") {
            map.insert("circuitBreaker".into(), json!("outsideReadsBlocked"));
        }
        Value::Object(map)
    }

    pub fn stream_decision(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("decision".into(), json!("reject"));
        map.insert("source".into(), json!(self.decision_source()));
        if let Some(reason_type) = self.stream_reason_type {
            map.insert("reason_type".into(), json!(reason_type));
        }
        Value::Object(map)
    }

    fn decision_source(&self) -> &'static str {
        if self.code.starts_with("rule:") && self.stream_reason_type == Some("rule") && self.kind != INPUT_RULE_KIND {
            "user_reject"
        } else {
            "config"
        }
    }

    pub fn system_payload(&self) -> Value {
        let mut map = serde_json::Map::new();
        if let Some(reason_type) = self.reason_type {
            map.insert("decision_reason_type".into(), json!(reason_type));
        }
        if self.code == "outsideReadsBlocked" {
            map.insert("decision_reason_code".into(), json!("outside_reads_blocked"));
        }
        if let Some(reason) = &self.reason {
            map.insert("decision_reason".into(), json!(reason));
        }
        map.insert("message".into(), json!(self.message));
        Value::Object(map)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptGrant {
    Directories(Vec<PathBuf>),
    ReadDirectories(Vec<PathBuf>),
}

#[derive(Debug, Clone)]
pub enum Verdict {
    Allow(&'static str),
    Ask,
    Deny(Denial),
    Classify,
}

pub fn managed_permission_rules_only(sources: &[(String, Value)]) -> bool {
    sources
        .iter()
        .find(|(name, _)| name == "policySettings")
        .and_then(|(_, value)| value.get("allowManagedPermissionRulesOnly"))
        == Some(&Value::Bool(true))
}

/// Managed settings only: `permissions.webFetchAllowRulesSkipAsk` in any
/// other source is ignored.
fn web_fetch_allow_rules_skip_ask(sources: &[(String, Value)]) -> bool {
    sources
        .iter()
        .any(|(name, value)| name == "policySettings" && value.pointer("/permissions/webFetchAllowRulesSkipAsk") == Some(&Value::Bool(true)))
}

pub fn use_auto_mode_during_plan() -> bool {
    auto_mode_during_plan_in(&crate::config::settings_sources())
}

fn auto_mode_during_plan_in(sources: &[(String, Value)]) -> bool {
    !sources
        .iter()
        .any(|(name, value)| name != "projectSettings" && value.get("useAutoModeDuringPlan") == Some(&Value::Bool(false)))
}

pub struct PermissionPolicy {
    pub mode: Mode,
    pub allow: Vec<Rule>,
    pub deny: Vec<Rule>,
    pub ask: Vec<Rule>,
    pub cwd: PathBuf,
    pub root: PathBuf,
    pub additional_dirs: Vec<PathBuf>,
    pub(crate) host_directory_sources: HashMap<PathBuf, &'static str>,
    pub interactive: bool,
    pub model: String,
    pub plan_file: Option<PathBuf>,
    pub plan_return: Option<Mode>,
    pub bypass_available: bool,
    pub shell_ready: bool,
    pub server_classifier_role: Option<crate::classifier::server::Role>,
    pub(crate) caller_classifies_web_calls: Vec<&'static str>,
    pub(crate) stripped_dangerous: Option<Vec<Rule>>,
    strip_held: bool,
    pub(crate) bash_command_clamps: Vec<Vec<String>>,
    /// Managed `permissions.webFetchAllowRulesSkipAsk`: a site that a managed
    /// `WebFetch(domain:…)` allow rule names is fetched past a managed
    /// whole-tool `WebFetch` ask rule.
    web_fetch_allow_rules_skip_ask: bool,
    schema_changes: tokio::sync::watch::Sender<u64>,
    rule_cache: file_rules::PolicyRuleCache,
}

impl PermissionPolicy {
    pub fn new(
        mode: Mode,
        allow: &[String],
        deny: &[String],
        ask: &[String],
        cwd: PathBuf,
        additional_dirs: Vec<PathBuf>,
        interactive: bool,
    ) -> Self {
        let (schema_changes, _) = tokio::sync::watch::channel(0);
        Self {
            mode,
            allow: allow.iter().map(|r| Rule::parse(r).resolve_cwd(&cwd)).collect(),
            deny: deny.iter().map(|r| Rule::parse(r).resolve_cwd(&cwd)).collect(),
            ask: ask.iter().map(|r| Rule::parse(r).resolve_cwd(&cwd)).collect(),
            root: cwd.clone(),
            cwd,
            additional_dirs,
            host_directory_sources: HashMap::new(),
            interactive,
            model: String::new(),
            plan_file: None,
            plan_return: None,
            bypass_available: false,
            shell_ready: false,
            server_classifier_role: None,
            caller_classifies_web_calls: Vec::new(),
            stripped_dangerous: None,
            strip_held: false,
            bash_command_clamps: Vec::new(),
            web_fetch_allow_rules_skip_ask: false,
            schema_changes,
            rule_cache: file_rules::PolicyRuleCache::new(),
        }
    }

    pub(crate) fn derived(&self, mode: Mode) -> Self {
        let (schema_changes, _) = tokio::sync::watch::channel(self.schema_revision());
        let mut derived = Self {
            mode,
            allow: self.allow.clone(),
            deny: self.deny.clone(),
            ask: self.ask.clone(),
            cwd: self.cwd.clone(),
            root: self.root.clone(),
            additional_dirs: self.additional_dirs.clone(),
            host_directory_sources: self.host_directory_sources.clone(),
            interactive: self.interactive,
            model: self.model.clone(),
            plan_file: self.plan_file.clone(),
            plan_return: None,
            bypass_available: self.bypass_available,
            shell_ready: self.shell_ready,
            server_classifier_role: self.server_classifier_role,
            caller_classifies_web_calls: WEB_TOOLS
                .into_iter()
                .filter(|tool| self.classifier_handles_web_call(tool, self.mode, cowork_session()))
                .collect(),
            stripped_dangerous: self.stripped_dangerous.clone(),
            strip_held: false,
            bash_command_clamps: self.bash_command_clamps.clone(),
            web_fetch_allow_rules_skip_ask: self.web_fetch_allow_rules_skip_ask,
            schema_changes,
            rule_cache: file_rules::PolicyRuleCache::new(),
        };
        if mode == Mode::Auto {
            derived.settle_auto_strip();
        } else {
            derived.strip_held = derived.stripped_dangerous.is_some();
        }
        derived
    }

    pub fn strip_dangerous_for_auto(&mut self) {
        let (dangerous, kept): (Vec<Rule>, Vec<Rule>) =
            std::mem::take(&mut self.allow).into_iter().partition(dangerous_allow_rule);
        self.allow = kept;
        self.rule_cache.invalidate();
        let stripped = self.stripped_dangerous.get_or_insert_with(Vec::new);
        for rule in dangerous {
            set_aside(stripped, rule);
        }
    }

    /// Adds a granted allow rule. While the rules that skip the classifier
    /// are set aside, a new one joins them instead of applying: 2.1.346 does
    /// not run `python3` under a session `Bash(python3:*)` rule a host adds
    /// in plan or auto mode, before or after switching there, and runs it
    /// once the session leaves for default mode (paired `sdk1`, `sdk10`–`sdk14`).
    fn grant_allow(allow: &mut Vec<Rule>, stripped: &mut Option<Vec<Rule>>, rule: Rule) {
        match stripped {
            Some(stripped) if dangerous_allow_rule(&rule) => set_aside(stripped, rule),
            _ => allow.push(rule),
        }
    }

    pub fn restore_dangerous(&mut self) {
        self.strip_held = false;
        let Some(stripped) = self.stripped_dangerous.take() else {
            return;
        };
        for rule in stripped {
            if !self.allow.iter().any(|held| held.raw == rule.raw && held.source == rule.source) {
                self.allow.push(rule);
            }
        }
        self.settle_rule_bases();
    }

    /// The allow rules that would skip the classifier are set aside wherever
    /// it judges: in auto mode, and in plan mode while auto mode runs in it.
    /// 2.1.346 strips them from every source alike ("Ignoring dangerous
    /// permission … (bypasses classifier)", linux-x64 103704663) on entering
    /// plan mode from the command line, shift+tab, `/plan` or
    /// `set_permission_mode`, and gives them back on leaving it for a mode
    /// other than auto (paired `plans.sh`, `tuis.sh`).
    pub fn settle_auto_strip(&mut self) {
        match (self.classifier_judges(), self.stripped_dangerous.is_some()) {
            (true, false) => self.strip_dangerous_for_auto(),
            (false, true) if !self.strip_held => self.restore_dangerous(),
            _ => {}
        }
    }

    fn classifier_handles_web_call(&self, tool: &str, mode: Mode, cowork: bool) -> bool {
        use crate::classifier::server::Role;
        if self.caller_classifies_web_calls.contains(&tool) {
            return true;
        }
        if !cowork || mode != Mode::Auto {
            return false;
        }
        match self.server_classifier_role.unwrap_or(Role::Off) {
            Role::Arbiter => crate::config::growthbook_safe_gate("tengu_jaunty_umbrella", true),
            Role::Off => crate::config::growthbook_feature("tengu_toasty_fiddle")
                .and_then(|listed| listed.as_array().map(|listed| listed.iter().any(|name| name.as_str() == Some(tool))))
                .unwrap_or(false),
            Role::ArbiterWithLocalFallback => false,
        }
    }

    pub fn web_call_classified(&self, tool: &str) -> bool {
        WEB_TOOLS.contains(&tool) && self.classifier_handles_web_call(tool, self.mode, cowork_session())
    }

    pub fn reads_server_role(tool: &str) -> bool {
        WEB_TOOLS.contains(&tool) && cowork_session() || matches!(tool, "Bash" | "Monitor" | "PowerShell")
    }

    pub(crate) fn schema_revision(&self) -> u64 {
        *self.schema_changes.borrow()
    }

    pub(crate) fn subscribe_schema_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.schema_changes.subscribe()
    }

    pub(crate) fn notify_schema_rules_changed(&mut self) {
        let revision = self.schema_revision().checked_add(1).expect("policy schema revision exhausted");
        self.schema_changes.send_replace(revision);
    }

    fn settle_rule_bases(&mut self) {
        let cwd = self.cwd.clone();
        for rule in self.allow.iter_mut().chain(self.deny.iter_mut()).chain(self.ask.iter_mut()) {
            if !is_file_tool(&rule.tool) {
                continue;
            }
            let Some(spec) = Rule::parse(&rule.raw).spec else {
                continue;
            };
            if spec.starts_with("//") || spec.starts_with('~') || spec.starts_with("mcp__") {
                continue;
            }
            let (base, rest) = match spec.strip_prefix('/') {
                Some(rest) => (crate::config::settings_base(rule.source).unwrap_or_else(|| cwd.clone()), rest),
                None => (cwd.clone(), spec.as_str()),
            };
            rule.spec = Some(normalize(&base.join(rest)).display().to_string());
            rule.base = Some(base);
        }
        self.rule_cache.invalidate();
    }

    pub fn add_rule(&mut self, behavior: &Decision, rule: String, source: &'static str) {
        self.insert_rule(behavior, rule, source, true);
    }

    fn insert_rule(&mut self, behavior: &Decision, rule: String, source: &'static str, hold_dangerous: bool) {
        let list = match behavior {
            Decision::Allow => &mut self.allow,
            Decision::Deny => &mut self.deny,
            Decision::Ask => &mut self.ask,
        };
        // A temporary tool restriction must not absorb a matching user
        // denial: the latter also survives the turn and informs auto mode.
        if !list.iter().any(|r| r.raw == rule && (*behavior != Decision::Deny || r.source == source)) {
            let mut rule = Rule::parse(&rule);
            rule.source = source;
            if *behavior == Decision::Allow && hold_dangerous {
                Self::grant_allow(list, &mut self.stripped_dangerous, rule);
            } else {
                list.push(rule);
            }
            if *behavior == Decision::Deny {
                self.notify_schema_rules_changed();
            }
        }
        self.settle_rule_bases();
    }

    pub fn add_turn_rules(&mut self, allowed: &[String], disallowed: &[String]) {
        for rule in allowed {
            self.insert_rule(&Decision::Allow, rule.clone(), "skill", false);
        }
        for rule in disallowed {
            self.add_rule(&Decision::Deny, rule.clone(), "command");
        }
    }

    /// The turn's allow rules go from the set-aside ones too, so leaving auto
    /// or plan mode does not give back a rule whose turn ended (2.1.337 `dxe`
    /// clears `strippedDangerousRules.command` with `alwaysAllowRules.command`,
    /// chunk@328922700 `[337-flow]`).
    pub fn drop_turn_rules(&mut self) {
        self.allow.retain(|rule| rule.source != "skill");
        if let Some(stripped) = self.stripped_dangerous.as_mut() {
            stripped.retain(|rule| rule.source != "skill");
        }
        let before = self.deny.len();
        self.deny.retain(|rule| rule.source != "command");
        self.rule_cache.invalidate();
        if self.deny.len() != before {
            self.notify_schema_rules_changed();
        }
    }

    pub fn drop_claude_session_grants(&mut self) -> usize {
        let before = self.allow.len();
        self.allow.retain(|rule| {
            let parsed = Rule::parse(&rule.raw);
            let claude_grant = parsed.tool == "Edit"
                && parsed.spec.as_deref().is_some_and(|spec| spec.starts_with("/.claude/") && !spec.contains("..") && spec.ends_with("/**"));
            !(rule.source == "session" && claude_grant)
        });
        let dropped = before - self.allow.len();
        if dropped > 0 {
            self.rule_cache.invalidate();
        }
        dropped
    }

    pub fn label_allow_sources(&mut self, source_of: impl Fn(&str) -> &'static str) {
        for rule in &mut self.allow {
            rule.source = source_of(&rule.raw);
        }
        self.settle_rule_bases();
    }

    pub fn label_deny_ask_sources(&mut self, deny_source: impl Fn(&str) -> &'static str, ask_source: impl Fn(&str) -> &'static str) {
        for rule in &mut self.deny {
            rule.source = deny_source(&rule.raw);
        }
        for rule in &mut self.ask {
            rule.source = ask_source(&rule.raw);
        }
        self.settle_rule_bases();
    }

    pub fn replace_settings_rules(&mut self, sources: &[(String, Value)]) {
        const SETTINGS: [&str; 5] = ["userSettings", "projectSettings", "localSettings", "flagSettings", "policySettings"];
        let managed_only = managed_permission_rules_only(sources);
        self.web_fetch_allow_rules_skip_ask = web_fetch_allow_rules_skip_ask(sources);
        let denied_before: Vec<String> = self.deny.iter().map(|rule| rule.raw.clone()).collect();
        for (kind, rules) in [("allow", &mut self.allow), ("deny", &mut self.deny), ("ask", &mut self.ask)] {
            let pointer = format!("/permissions/{kind}");
            let mut fresh: Vec<Rule> = SETTINGS
                .iter()
                .copied()
                .filter(|name| !managed_only || *name == "policySettings")
                .flat_map(|name| {
                    let listed = sources.iter().find(|(source, _)| source == name).and_then(|(_, value)| value.pointer(&pointer)?.as_array());
                    listed.into_iter().flatten().filter_map(Value::as_str).map(move |raw| Rule { source: name, ..Rule::parse(raw) })
                })
                .collect();
            let held_back = |rule: &Rule| managed_only && kind == "allow" && matches!(rule.source, "cliArg" | "session");
            fresh.extend(rules.drain(..).filter(|rule| !rule.source.is_empty() && !SETTINGS.contains(&rule.source) && !held_back(rule)));
            *rules = fresh;
        }
        self.settle_rule_bases();
        if self.stripped_dangerous.is_some() {
            self.strip_dangerous_for_auto();
        }
        if !self.deny.iter().map(|rule| &rule.raw).eq(denied_before.iter()) {
            self.notify_schema_rules_changed();
        }
    }

    pub fn replace_settings_directories(&mut self, before: &[PathBuf], after: &[PathBuf], command_line: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let (kept, removed): (Vec<PathBuf>, Vec<PathBuf>) = std::mem::take(&mut self.additional_dirs)
            .into_iter()
            .partition(|dir| !before.contains(dir) || after.contains(dir) || command_line.contains(dir) || self.host_directory_sources.contains_key(dir));
        self.additional_dirs = kept;
        let mut added = Vec::new();
        for dir in after {
            if !self.additional_dirs.contains(dir) {
                self.additional_dirs.push(dir.clone());
                added.push(dir.clone());
            }
        }
        self.additional_dirs.sort();
        (added, removed)
    }

    pub fn leave_disabled_bypass_mode(&mut self, sources: &[(String, Value)]) -> bool {
        let setting = sources.iter().rev().find_map(|(_, value)| value.pointer("/permissions/disableBypassPermissionsMode"));
        if setting.and_then(Value::as_str) != Some("disable") || self.mode != Mode::BypassPermissions {
            return false;
        }
        self.mode = if self.interactive { Mode::Manual } else { Mode::Default };
        true
    }

    /// The ask rule that applies to the call. With managed
    /// `permissions.webFetchAllowRulesSkipAsk`, a managed whole-tool
    /// `WebFetch` ask rule does not apply to a site that a managed
    /// `WebFetch(domain:…)` allow rule names; every other ask rule still does.
    fn ask_rule<'a>(&'a self, tool: &str, input: &Value, file: Option<&file_rules::FileRulePath<'_>>) -> Option<&'a Rule> {
        let rule = file_rules::matching_restriction_cached(&self.rule_cache, &self.ask, tool, input, file, false)?;
        if !(tool == "WebFetch" && self.web_fetch_allow_rules_skip_ask) {
            return Some(rule);
        }
        let managed_site = self.allow.iter().any(|allow| {
            allow.source == "policySettings"
                && allow.tool == "WebFetch"
                && allow.spec.as_deref().is_some_and(|spec| spec.starts_with("domain:"))
                && allow.matches_allow(tool, input)
        });
        if !managed_site {
            return Some(rule);
        }
        let skipped = |ask: &Rule| ask.source == "policySettings" && ask.tool == "WebFetch" && matches!(ask.spec.as_deref(), None | Some("" | "*"));
        self.ask.iter().find(|ask| !skipped(ask) && ask.matches(tool, input))
    }

    pub fn leave_disabled_auto_mode(&mut self, managed: Option<&Value>) -> bool {
        let disables = managed.is_some_and(|managed| {
            managed.get("disableAutoMode").and_then(Value::as_str) == Some("disable")
                || managed.pointer("/permissions/disableAutoMode").and_then(Value::as_str) == Some("disable")
        });
        if !disables {
            return false;
        }
        if self.mode == Mode::Auto {
            self.mode = Mode::Manual;
            self.restore_dangerous();
            return true;
        }
        if self.mode == Mode::Plan && self.plan_return == Some(Mode::Auto) {
            self.plan_return = Some(Mode::Manual);
            return true;
        }
        false
    }

    /// Auto mode, and plan mode while auto mode runs in it: not entered from
    /// bypassPermissions (2.1.346 asks the host about `sync` after
    /// `set_permission_mode` from bypassPermissions to plan, where it sends
    /// it to the classifier from default mode; paired `sdk8-…`, `sdk5-…`).
    pub fn classifier_judges(&self) -> bool {
        match self.mode {
            Mode::Auto => true,
            Mode::Plan => {
                self.plan_return != Some(Mode::BypassPermissions)
                    && use_auto_mode_during_plan()
                    && crate::tui::auto_gate::closed_reason(&self.model).is_none()
            }
            _ => false,
        }
    }

    pub fn denied_agent_type(&self, agent_type: &str) -> Option<&Rule> {
        self.deny.iter().find(|rule| rule.scoped_agent_type() == Some(agent_type))
    }

    pub fn allow_rule_reason(&self, tool: &str, input: &Value) -> (&'static str, Option<&'static str>) {
        // An allow rule on all of Bash decides ahead of a scoped one that
        // also matches (2.1.337 `eGi`/`TN` @340661296: the whole-tool rule).
        let whole = (tool == "Bash").then(|| self.allow.iter().find(|rule| rule.spec.is_none() && rule.matches_allow(tool, input))).flatten();
        match whole.or_else(|| file_rules::matching_grant_cached(&self.rule_cache, &self.allow, tool, input, &self.cwd, &self.root)) {
            Some(rule) if rule.tool == "Bash" && rule.spec.as_deref().is_some_and(|spec| spec.contains('*')) => {
                ("subcommandResults", None)
            }
            Some(rule) => ("rule", Some(rule.source).filter(|source| !source.is_empty())),
            None => ("rule", None),
        }
    }

    pub fn evaluate(&self, tool: &str, input: &Value) -> Decision {
        match self.judge(tool, input) {
            Verdict::Allow(_) | Verdict::Classify => Decision::Allow,
            Verdict::Ask => Decision::Ask,
            Verdict::Deny(_) => Decision::Deny,
        }
    }

    pub fn judge(&self, tool: &str, input: &Value) -> Verdict {
        self.judge_at(&self.cwd, tool, input)
    }

    pub fn rule_floor(&self, cwd: &Path, tool: &str, input: &Value) -> Option<Decision> {
        let file = file_rules::FileRulePath::new(cwd, &self.root, &self.additional_dirs, tool, input);
        if file_rules::matching_restriction_cached(&self.rule_cache, &self.deny, tool, input, file.as_ref(), true)
            .is_some_and(|rule| !(tool == "Bash" && self.exact_ask_precedes(rule, input)))
            || tool == "Bash" && (input.get("command").and_then(Value::as_str).is_some_and(crate::bash_ast::analyze::expansion_limit_exceeded)
                || self.bash_path_denial(input).is_some())
        {
            Some(Decision::Deny)
        } else if self.ask_rule(tool, input, file.as_ref()).is_some() || (tool == "Bash" && self.bash_ask_rule_verdict(input, None, true).is_some()) {
            Some(Decision::Ask)
        } else {
            None
        }
    }

    pub fn hook_allow_floor(&mut self, cwd: &Path, tool: &str, input: &Value) -> Option<Decision> {
        let _memo = BashMemo::scope();
        if let Some(floor) = self.rule_floor(cwd, tool, input) {
            return Some(floor);
        }
        if is_mcp(tool) && crate::mcp::ceiling_asks(tool) {
            return Some(Decision::Ask);
        }
        if tool == "Bash" && Self::git_bash_link_verdict(crate::platform::platform(), input, true).is_some() {
            return Some(Decision::Ask);
        }
        let asks = matches!(self.judge_at(cwd, tool, input), Verdict::Ask | Verdict::Classify);
        (asks && self.unattended_denial(cwd, tool, input).is_some_and(|denial| denial.reason_type == Some("safetyCheck"))).then_some(Decision::Ask)
    }

    pub(crate) fn matched_rule(&self, cwd: &Path, tool: &str, input: &Value, deny: bool) -> Option<String> {
        let file = file_rules::FileRulePath::new(cwd, &self.root, &self.additional_dirs, tool, input);
        let rule = if deny {
            file_rules::matching_restriction_cached(&self.rule_cache, &self.deny, tool, input, file.as_ref(), true)?
        } else {
            self.ask_rule(tool, input, file.as_ref())?
        };
        Some(match &rule.spec {
            Some(spec) => format!("{}({spec})", rule.tool),
            None => rule.tool.clone(),
        })
    }

    pub fn judge_at(&self, cwd: &Path, tool: &str, input: &Value) -> Verdict {
        self.judge_at_with_host(cwd, tool, input, false)
    }

    pub fn judge_at_with_host(&self, cwd: &Path, tool: &str, input: &Value, host: bool) -> Verdict {
        // No rule, mode or classifier holds EndConversation back (`cYs`,
        // 337@339008458): it answers with a bare allow.
        if crate::compact::ended::exempt(tool) {
            return Verdict::Allow("");
        }
        if self.plan_runs_as_bypass(crate::transcript::interactive()) {
            return self.derived(Mode::BypassPermissions).judge_at_with_host(cwd, tool, input, host);
        }
        let _memo = BashMemo::scope();
        let verdict = match self.judge_inner(cwd, tool, input, host, false) {
            Verdict::Allow(reason) if matches!(reason, "subcommandResults" | "other" | "") && self.held_shell_allow(cwd, tool, input) => {
                Verdict::Classify
            }
            Verdict::Allow(_) if crate::sandbox::command_lists::needs_review(tool, input, self.auto_mode_in_force()) => Verdict::Classify,
            Verdict::Allow(_) if crate::classifier_rules::browser_or_simulator_action(tool) && self.classifier_judges() => Verdict::Classify,
            Verdict::Allow(_) if edits(tool) && self.classifier_judges()
                && edit_target(input).is_some_and(|target| crate::hooks::runs_guard_script(cwd, Path::new(target))) => Verdict::Classify,
            // Don't-ask mode refuses every shell command that would ask, in
            // its own words, whatever check asked (2.1.346).
            Verdict::Ask if tool == "Bash" && self.mode == Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
            Verdict::Deny(denial) if tool == "Bash" && self.mode == Mode::DontAsk && denial.kind == "user-rejected" => {
                Verdict::Deny(self.dont_ask_denial(tool))
            }
            other => other,
        };
        // `--permission-prompts none` (or `denyInsteadOfPrompting`): an ask
        // nobody can answer is refused as one with no approval surface.
        match verdict {
            Verdict::Deny(denial) if crate::prompt_tool::prompts_off() && Self::was_an_ask(&denial) => {
                {
                let asked = match denial.reason.as_deref() {
                    Some(reason) if reason != denial.message => format!("{} {reason}", denial.message),
                    _ => denial.message.clone(),
                };
                Verdict::Deny(Denial { code: denial.code, ..crate::agent::no_approval_surface_denial(&asked) })
            }
            }
            other => other,
        }
    }

    /// Plan mode in an interactive session that could enter bypass mode
    /// decides as bypass mode does (2.1.337 `tst`/`lR` @326801288:
    /// `mode==="plan"&&isBypassPermissionsModeAvailable&&!pe()`, `pe()` being
    /// the non-interactive session; "Session was started with bypass
    /// permissions, so plan mode won't ask before most edits or commands.").
    /// A terminal started in bypassPermissions runs `sync` after `/plan`
    /// (paired `tuis.sh` `tuiD-bypassPermissions-bashsync`); a print or SDK
    /// session's plan mode still asks or classifies.
    fn plan_runs_as_bypass(&self, session_interactive: bool) -> bool {
        self.mode == Mode::Plan && self.bypass_available && session_interactive
    }

    /// A read-only shell command that the server-side classifier holds for
    /// its review, keeping the command's own allow if the server leaves it.
    /// (Sandboxed commands are not held: auto mode checks them like any
    /// other.)
    pub fn held_shell_allow(&self, cwd: &Path, tool: &str, input: &Value) -> bool {
        use crate::classifier::server::Role;
        matches!(tool, "Bash" | "Monitor" | "PowerShell")
            && self.classifier_judges()
            && matches!(self.server_classifier_role, Some(Role::Arbiter | Role::ArbiterWithLocalFallback))
            && input.get("command").and_then(Value::as_str).is_some_and(|command| {
                matches!(analyze_bash(command, cwd, &self.roots(), self.shell_ready), BashEffect::ReadOnly)
            })
    }

    fn was_an_ask(denial: &Denial) -> bool {
        denial.kind == "user-rejected" && (denial.code == "unknown" || denial.code == "workingDir" || denial.code.starts_with("bashMiss"))
    }

    pub(crate) fn hook_can_answer(&self, cwd: &Path, tool: &str, input: &Value, denied: &Denial) -> bool {
        let _memo = BashMemo::scope();
        self.mode == Mode::Default && tool != "DesignSync" && !crate::prompt_tool::prompts_off()
            && Self::was_an_ask(denied) && matches!(self.judge_inner(cwd, tool, input, false, true), Verdict::Ask)
    }

    fn judge_inner(&self, cwd: &Path, tool: &str, input: &Value, host: bool, hook: bool) -> Verdict {
        if crate::execution_policy::hardened() {
            let target = if edits(tool) {
                edit_target(input).map(std::borrow::Cow::Borrowed)
            } else {
                read_target(cwd, tool, input)
            };
            if let Some(reason) = target.and_then(|raw| crate::execution_policy::file_refusal(&resolve(cwd, &raw), &self.roots())) {
                return Verdict::Deny(Denial {
                    message: reason.into(), code: "executionPolicy", kind: "permission-rule",
                    reason_type: Some("safetyCheck"), reason: Some(reason.into()),
                    transcript_reason_type: None, stream_reason_type: None, hook_source: None,
                });
            }
        }
        let host = host && tool != "DesignSync";
        let can_prompt = self.interactive || ((host || hook) && self.mode != Mode::DontAsk);
        let file = file_rules::FileRulePath::new(cwd, &self.root, &self.additional_dirs, tool, input);
        let denied = file_rules::matching_restriction_cached(&self.rule_cache, &self.deny, tool, input, file.as_ref(), true)
            .filter(|rule| !(tool == "Bash" && self.exact_ask_precedes(rule, input)));
        if let Some(rule) = denied {
            if let Some(file) = file.filter(|_| rule.spec.is_some() && is_file_tool(&rule.tool) && !rule.param_matches(tool, input)) {
                let action = if edits(tool) { "edit" } else { "read" };
                return Verdict::Deny(Denial {
                    message: format!("Permission to {action} {} has been denied.", file.named_path().display()),
                    code: rule_code(rule.source),
                    kind: "permission-rule",
                    reason_type: Some("rule"),
                    reason: None,
                    transcript_reason_type: Some("rule"),
                    stream_reason_type: Some("rule"),
                    hook_source: None,
                });
            }
            return Verdict::Deny(self.deny_rule_denial(rule, tool, input));
        }
        if tool == "PowerShell" {
            return self.powershell_verdict(cwd, input, can_prompt);
        }
        if tool == crate::tools::artifact::NAME && crate::tools::artifact::switched_off_in(cwd) {
            return Verdict::Deny(Denial {
                message: crate::tools::artifact::SWITCHED_OFF_MESSAGE.into(),
                code: crate::tools::artifact::SWITCHED_OFF,
                kind: "permission-rule",
                reason_type: Some("other"),
                reason: Some("Artifacts turned off in settings".into()),
                transcript_reason_type: Some("other"),
                stream_reason_type: Some("other"),
                hook_source: None,
            });
        }
        if tool == "Bash" && input.get("command").and_then(Value::as_str).is_some_and(crate::bash_ast::analyze::expansion_limit_exceeded) {
            let message = crate::tools::bash::EXPANSION_DENIAL;
            return Verdict::Deny(Denial {
                message: message.into(), code: "other", kind: "permission-rule", reason_type: Some("other"),
                reason: Some(message.into()), transcript_reason_type: Some("other"), stream_reason_type: Some("other"), hook_source: None,
            });
        }
        // A path the command names under a Read or Edit deny rule refuses it
        // ahead of the mode, the allow rules and the classifier.
        if tool == "Bash" {
            if let Some(verdict) = self.bash_path_denial(input) {
                return verdict;
            }
        }
        // The opt-in fences refuse a file tool's path outside the working
        // directories ahead of the ask rules, the mode and the allow rules.
        if let Some(denial) = self.fence_denial(cwd, tool, input) {
            return Verdict::Deny(denial);
        }
        if edits(tool) {
            if let Some(guarded) = edit_target(input).and_then(|raw| state_guard::refusal(&PathBuf::from(abs_display(cwd, raw)))) {
                return Verdict::Deny(Denial {
                    message: guarded.message,
                    code: guarded.breaker.unwrap_or("safetyCheck"),
                    kind: "permission-rule",
                    reason_type: Some("safetyCheck"),
                    reason: Some(guarded.reason.to_string()),
                    transcript_reason_type: Some("safetyCheck"),
                    stream_reason_type: Some("safetyCheck"),
                    hook_source: None,
                });
            }
        }
        if let Some(verdict) = self.network_read_verdict(cwd, tool, input, can_prompt) {
            return verdict;
        }
        // Ahead of the ask and allow rules and the mode: no rule or mode
        // stands in for trusting another repository.
        if let Some(verdict) = self.worktree_repository_verdict(cwd, tool, input, can_prompt) {
            return verdict;
        }
        if tool == "Bash" {
            if let Some(verdict) = self.bash_ask_rule_verdict(input, self.ask_rule(tool, input, file.as_ref()), self.interactive || host) {
                return verdict;
            }
        }
        if let Some(rule) = self.ask_rule(tool, input, file.as_ref()) {
            if tool == "CronCreate" && self.mode == Mode::DontAsk {
                return Verdict::Deny(self.dont_ask_denial(tool));
            }
            let can_ask = self.interactive || host;
            let file_tool = matches!(tool, "Write" | "Edit" | "NotebookEdit");
            // With nobody to ask, the edit tool's own check words the refusal
            // (2.1.346, in every mode): a path-scoped rule refuses plainly,
            // ahead of the safety checks; a whole-tool rule names a protected
            // path or where a link lands; and where the check itself allows
            // the path (an agent memory file) it names the tool.
            let unattended_edit = file_tool && !can_ask && self.mode != Mode::DontAsk;
            if unattended_edit && rule.spec.is_some() {
                return Verdict::Deny(self.write_ask_denial(edit_target(input).unwrap_or_default(), false));
            }
            let safe_by_check = unattended_edit && self.allowed_before_safety_check(cwd, tool, input);
            if unattended_edit && !safe_by_check {
                if let Some(verdict) = self.guarded_edit_verdict(cwd, tool, input, false, true) {
                    return verdict;
                }
            }
            if can_ask || (file_tool && !safe_by_check) || tool == "Monitor" {
                return self.ask_verdict(tool, input, can_ask);
            }
            // With no one to answer, an ask rule refuses by its own name.
            return Verdict::Deny(Denial {
                message: format!("Claude requested permissions to use {tool}, but you haven't granted it yet."),
                code: rule_code(rule.source),
                kind: "user-rejected",
                reason_type: Some("rule"),
                reason: None,
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            });
        }
        if let Some(verdict) = self.clamp_verdict(tool, input) {
            return verdict;
        }
        if tool == "Bash" {
            if let Some(verdict) = self.windows_link_decision(input, can_prompt && self.mode != Mode::DontAsk) {
                return verdict;
            }
        }
        if tool == "Monitor" {
            if let Some((message, reason)) = crate::tools::monitor_ws::refusal(input) {
                return Verdict::Deny(Denial {
                    message,
                    code: "other",
                    kind: "permission-rule",
                    reason_type: Some("other"),
                    reason: Some(reason),
                    transcript_reason_type: Some("other"),
                    stream_reason_type: Some("other"),
                    hook_source: None,
                });
            }
            if let Some(verdict) = self.monitor_bash_rule_verdict(input, can_prompt) {
                return verdict;
            }
        }
        // Plan mode already refuses ungranted MCP calls. Only a grant that
        // would otherwise let the call through can turn into a ceiling ask.
        if is_mcp(tool) && crate::mcp::ceiling_asks(tool)
            && (self.mode != Mode::Plan || file_rules::matching_grant_cached(&self.rule_cache, &self.allow, tool, input, cwd, &self.root).is_some())
        {
            return match self.mode {
                Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
                _ if can_prompt => Verdict::Ask,
                _ => Verdict::Deny(Denial {
                    message: ORG_ASK_CEILING_REASON.into(),
                    code: "unknown",
                    kind: "user-rejected",
                    reason_type: Some("other"),
                    reason: Some(ORG_ASK_CEILING_REASON.into()),
                    transcript_reason_type: None,
                    stream_reason_type: None,
                    hook_source: None,
                }),
            };
        }
        if tool == "ObserverReport" {
            return Verdict::Allow("");
        }
        if tool == crate::feedback::tool::NAME {
            return Verdict::Allow("");
        }
        // DesignSync's own check answers before the mode and the allow
        // rules: its asks are safety checks that only the user can approve.
        if tool == "DesignSync" {
            return self.design_sync_verdict(cwd, tool, input);
        }
        if crate::mcp_oauth::confirms_callback(tool) {
            return match self.mode {
                Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
                _ if can_prompt => Verdict::Ask,
                _ => Verdict::Deny(crate::mcp_oauth::callback_confirmation(tool)),
            };
        }
        // The question dialog is the tool: it asks in every mode, and an
        // allow rule cannot answer it.
        if tool == "AskUserQuestion" {
            if host {
                return Verdict::Ask;
            }
            return self.ask_verdict(tool, input, can_prompt);
        }
        // Leaving plan mode needs a decision even when read-only tools are allowed.
        if tool == "ExitPlanMode" && (host || self.interactive) {
            return Verdict::Ask;
        }
        // Claude in Chrome's own check (`Ego.checkPermissions`) answers ahead
        // of the mode and the whole-tool allow rules; an ask still yields to
        // bypass mode and to a whole-tool allow rule unless the classifier
        // floor is on.
        if crate::chrome::permission::governs(tool) {
            use crate::chrome::permission::{classifier_floor, Check, ASK_MESSAGE};
            match crate::chrome::permission::check(self, tool, input) {
                Check::Allow(Some(_)) => return Verdict::Allow("rule"),
                Check::Allow(None) => return Verdict::Allow(""),
                Check::Deny(denial) => return Verdict::Deny(denial),
                Check::Passthrough => {}
                Check::Ask(_) => {
                    if self.mode == Mode::BypassPermissions && !classifier_floor() {
                        return Verdict::Allow("mode");
                    }
                    if !classifier_floor() && self.allow.iter().any(|r| r.spec.is_none() && r.matches_allow(tool, input)) {
                        return Verdict::Allow("rule");
                    }
                    return match self.mode {
                        Mode::Auto => Verdict::Classify,
                        Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
                        _ if can_prompt => Verdict::Ask,
                        _ => Verdict::Deny(Denial {
                            message: ASK_MESSAGE.into(),
                            code: "unknown",
                            kind: "user-rejected",
                            reason_type: None,
                            reason: None,
                            transcript_reason_type: None,
                            stream_reason_type: None,
                            hook_source: None,
                        }),
                    };
                }
            }
        }
        let target = if edits(tool) { edit_target(input).map(std::borrow::Cow::Borrowed) } else { read_target(cwd, tool, input) };
        if target.as_ref().is_some_and(|path| crate::scratchpad::contains(cwd, path)) {
            return Verdict::Allow("other");
        }
        if tool == "Read" && target.as_deref().is_some_and(|path| crate::memory_stamp::is_note(cwd, path)) {
            return Verdict::Allow("other");
        }
        if tool == "Bash" && self.auto_mode_in_force() {
            if let Some(refusal) = self.removal_on_host_card(tool, input) {
                return if can_prompt || host { Verdict::Ask } else { Verdict::Deny(refusal.denial) };
            }
        }
        if self.mode == Mode::Auto && self.requires_auto_review(cwd, tool, input) {
            // The read fence's ask about a shell command is a person's
            // (`outsideReadsBlocked`, bypass-immune and never the
            // classifier's).
            if tool == "Bash" && fence::Fence::current().reads {
                if let Some(verdict) = self.read_fence_verdict(input, can_prompt) {
                    return verdict;
                }
                let command = input.get("command").and_then(Value::as_str).unwrap_or("");
                if let BashEffect::ReadBlocked { message } = analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready) {
                    return self.analyzer_verdict(self.read_blocked_denial(message), can_prompt);
                }
            }
            if tool == "Bash" {
                if let Some(denial) = self.person_only_bash_guard(input) {
                    return if can_prompt { Verdict::Ask } else { Verdict::Deny(denial) };
                }
            }
            if tool == "Bash" {
                if let Some(verdict) = self.auto_bash_fast_path(input, can_prompt) {
                    return verdict;
                }
                if let Some(verdict) = self.auto_bash_rule_allow(input) {
                    return verdict;
                }
            }
            return Verdict::Classify;
        }
        if edits(tool) && self.allowed_before_safety_check(cwd, tool, input) {
            return Verdict::Allow("other");
        }
        if tool == "Bash" {
            if let Some(verdict) = self.faithful_bash_verdict(input, can_prompt) {
                return verdict;
            }
            if let Some(verdict) = self.flow_outside_faithful(input, can_prompt) {
                return verdict;
            }
            if let Some(verdict) = self.bash_refusal_verdict(input, can_prompt) {
                return verdict;
            }
        }
        // A guarded write asks whatever allow rule would have run it.
        if tool == "Bash" {
            if let Some(verdict) = self.guarded_bash_verdict(input, can_prompt) {
                return verdict;
            }
        }
        if edits(tool) {
            if let Some(verdict) = self.guarded_edit_verdict(cwd, tool, input, can_prompt, false) {
                return verdict;
            }
        }
        // A server the host pinned stricter than the session (`to`,
        // `set_mcp_permission_mode_override`) is judged by its own mode.
        if self.mode != Mode::Plan {
            if let Some(verdict) = split_mcp(tool).and_then(|(server, name)| {
                let pinned = crate::sdk_control::mcp::permission_override(server)?;
                self.mcp_override_verdict(tool, name, input, can_prompt, &pinned)
            }) {
                return verdict;
            }
        }
        if tool == "Skill" {
            let name = input.get("skill").and_then(Value::as_str).unwrap_or_default().trim_start_matches('/');
            let skills = crate::skills::discover(&self.cwd);
            let typed = skill_rules::typed(input);
            let found = skill_rules::resolve(&skills, typed);
            let denied = self.deny.iter()
                .filter(|rule| rule.tool == "Skill")
                .find(|rule| rule.spec.as_deref().is_some_and(|spec| skill_rules::denies(spec, typed, &found)));
            if let Some(rule) = denied {
                return Verdict::Deny(Denial {
                    message: "Skill execution blocked by permission rules".into(),
                    code: rule_code(rule.source),
                    kind: "permission-rule",
                    reason_type: Some("rule"),
                    reason: None,
                    transcript_reason_type: Some("rule"),
                    stream_reason_type: Some("rule"),
                    hook_source: None,
                });
            }
            let allow: Vec<(&str, &str)> = self.allow.iter()
                .filter(|rule| rule.tool == "Skill")
                .filter_map(|rule| rule.spec.as_deref().map(|spec| (spec, rule.source)))
                .collect();
            let ask_rule = self.ask.iter().any(|rule| rule.tool == "Skill" && rule.spec.as_deref().is_none_or(|spec| spec == name));
            match crate::mcp::skills::approval(name, &allow, ask_rule, self.mode == Mode::Plan) {
                Some(crate::mcp::skills::Approval::Allow) => return Verdict::Allow("rule"),
                Some(crate::mcp::skills::Approval::Ask { .. }) if self.mode == Mode::BypassPermissions => return Verdict::Allow("mode"),
                Some(crate::mcp::skills::Approval::Ask { .. }) if self.mode == Mode::DontAsk => return Verdict::Deny(self.dont_ask_denial(tool)),
                Some(crate::mcp::skills::Approval::Ask { .. }) if can_prompt => return Verdict::Ask,
                Some(crate::mcp::skills::Approval::Ask { message, .. }) => {
                    return Verdict::Deny(Denial {
                        message,
                        code: "unknown",
                        kind: "user-rejected",
                        reason_type: None,
                        reason: None,
                        transcript_reason_type: None,
                        stream_reason_type: None,
                        hook_source: None,
                    });
                }
                None => {}
            }
            let allowed = self.allow.iter()
                .filter(|rule| rule.tool == "Skill")
                .filter_map(|rule| rule.spec.as_deref())
                .any(|spec| !spec.contains("@sha256:") && skill_rules::allows(spec, typed, found.first().copied()));
            if allowed {
                return Verdict::Allow("rule");
            }
        }
        if tool == "Artifact" && self.mode != Mode::BypassPermissions {
            if let Some(verdict) = self.artifact_rule_verdict(tool, input, can_prompt) {
                return verdict;
            }
            use crate::tools::artifact_consent::{check, Check, View};
            let file_path = input.get("file_path").and_then(Value::as_str).unwrap_or_default();
            let outside = !crate::scratchpad::contains(cwd, file_path)
                && !matches!(self.read_verdict("Read", file_path, true), Verdict::Allow(_));
            let edits = input.get("edits").and_then(Value::as_array).is_some_and(|edits| !edits.is_empty());
            let edit = json!({"file_path": file_path, "old_string": "a", "new_string": "b", "replace_all": false});
            let edits_ask = edits && !matches!(self.judge_at(cwd, "Edit", &edit), Verdict::Allow(_));
            let write_asks = |dest: &Path| {
                let write = json!({"file_path": dest.display().to_string(), "content": ""});
                !matches!(self.judge_at(cwd, "Write", &write), Verdict::Allow(_))
            };
            let view = View { cwd, mode: self.mode, can_prompt, interactive: self.interactive, outside, edits_ask, write_asks: &write_asks };
            let checked = check(&view, input);
            let safety_ask = matches!(&checked, Some(Check::Ask(ask)) if ask.reason_type == "safetyCheck");
            if !safety_ask && file_rules::matching_grant_cached(&self.rule_cache, &self.allow, tool, input, cwd, &self.root).is_some() {
                return Verdict::Allow("rule");
            }
            return match checked {
                None => Verdict::Allow(""),
                Some(Check::Allow(reason)) => Verdict::Allow(reason),
                Some(Check::Deny(denial)) => Verdict::Deny(denial),
                Some(Check::Ask(_)) if self.mode == Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
                Some(Check::Ask(ask)) if self.mode == Mode::Auto && ask.approvable => Verdict::Classify,
                Some(Check::Ask(_)) if can_prompt => Verdict::Ask,
                Some(Check::Ask(ask)) => Verdict::Deny(ask.refusal()),
            };
        }
        // CronCreate is not read-only. Its own check allows a job unless
        // the classifier is judging this turn (2.1.346, 86552912). An
        // explicit restriction still wins, even in bypass mode.
        if tool == "CronCreate" && self.mode == Mode::BypassPermissions {
            return Verdict::Allow("mode");
        }
        if tool == "Bash" {
            if let Some(verdict) = self.bash_allow_rule_held(input, can_prompt) {
                return verdict;
            }
        }
        let web_classified = self.web_call_classified(tool);
        if !web_classified && file_rules::matching_grant_cached(&self.rule_cache, &self.allow, tool, input, cwd, &self.root).is_some() {
            return Verdict::Allow("rule");
        }
        if tool == "CronCreate" {
            return if self.classifier_judges() { Verdict::Classify } else { Verdict::Allow("") };
        }
        if tool == "WebFetch" && !web_classified && preapproved_fetch(input) {
            return Verdict::Allow("other");
        }
        if self.mode == Mode::BypassPermissions {
            // The Artifact tool's own check runs before the mode allows a
            // call: an organization's per-artifact approval still refuses.
            if tool == "Artifact" {
                if let Some(denial) = crate::tools::artifact_consent::bypass_refusal(cwd, input) {
                    return Verdict::Deny(denial);
                }
            }
            return Verdict::Allow("mode");
        }
        if let Some(verdict) = self.worktree_relocation_verdict(cwd, tool, input, can_prompt) {
            return verdict;
        }
        if tool == "Skill" {
            return self.skill_verdict(input, can_prompt);
        }
        if let Some(path) = read_target(&self.cwd, tool, input) {
            return self.read_verdict(tool, path.as_ref(), can_prompt);
        }
        if self.mode == Mode::Auto && tool == crate::classifier_rules::GIT_STATUS_CHECK {
            return Verdict::Allow("");
        }
        if self.mode == Mode::Auto && matches!(tool, "Agent" | "Task") {
            return Verdict::Classify;
        }
        if self.mode == Mode::Auto && tool == "ScheduleWakeup"
            && input.get("stop").and_then(Value::as_bool) != Some(true)
        {
            return Verdict::Classify;
        }
        // RemoteTrigger allows itself; only auto mode sends it to review.
        if tool == "RemoteTrigger" {
            return if self.mode == Mode::Auto { Verdict::Classify } else { Verdict::Allow("") };
        }
        // McpEvents asks for a one-use human grant after resolving the event
        // schema. Even a rule or a hook allowing the tool cannot grant that.
        if is_read_only(tool) || tool == "McpEvents" {
            // These tools answer a permission check with a bare allow, so the
            // record names no reason.
            return Verdict::Allow("");
        }
        if tool == "Bash" {
            if let Some(verdict) = self.sandboxed_bash_verdict(input) {
                return verdict;
            }
            return self.bash_verdict(input, can_prompt, host);
        }
        if is_mcp(tool) {
            return self.mcp_verdict(tool, can_prompt);
        }
        match self.mode {
            Mode::Plan => {
                if edits(tool) {
                    return match self.plan_write_path(input) {
                        Some(_) => Verdict::Allow("mode"),
                        None => Verdict::Deny(self.plan_write_denial(tool, input)),
                    };
                }
                if mutates(tool) && self.classifier_judges() {
                    return Verdict::Classify;
                }
                // A monitor runs like the shell: a read-only command starts,
                // anything else (a WebSocket included) goes to the classifier.
                if tool == "Monitor" && self.classifier_judges() {
                    let command = input.get("command").and_then(Value::as_str);
                    return match command.map(|c| analyze_bash(c, &self.cwd, &self.roots(), self.shell_ready)) {
                        Some(BashEffect::ReadOnly) if command.and_then(|c| self.untrusted_checkout(c)).is_none() => Verdict::Allow("subcommandResults"),
                        _ => Verdict::Classify,
                    };
                }
                self.ask_verdict(tool, input, can_prompt)
            }
            // Accept-edits covers the working directories only; a write
            // anywhere else still asks.
            Mode::AcceptEdits if edits(tool) => {
                match edit_target(input) {
                    Some(raw) if !self.edit_inside(cwd, raw) => self.ask_verdict(tool, input, can_prompt),
                    _ => Verdict::Allow("mode"),
                }
            }
            Mode::DontAsk => {
                if is_read_only(tool) {
                    Verdict::Allow("mode")
                } else {
                    Verdict::Deny(self.dont_ask_denial(tool))
                }
            }
            Mode::Default if edits(tool) => self.ask_verdict(tool, input, can_prompt),
            Mode::Default => self.default_verdict(tool, input, can_prompt),
            // Auto skips review for edits acceptEdits would allow (2.1.346,
            // 85013977: "Skipping auto mode classifier for …: would be
            // allowed in acceptEdits mode").
            Mode::Auto if edits(tool) => match edit_target(input) {
                Some(raw) if !raw.is_empty() && self.edit_inside(cwd, raw) => Verdict::Allow("mode"),
                _ => Verdict::Classify,
            },
            // Everything else in auto mode needs a verdict from the
            // classifier.
            Mode::Auto => Verdict::Classify,
            _ => self.ask_verdict(tool, input, can_prompt),
        }
    }

    fn artifact_rule_verdict(&self, tool: &str, input: &Value, can_prompt: bool) -> Option<Verdict> {
        let action = input.get("action").and_then(Value::as_str).unwrap_or("publish");
        if !matches!(action, "read" | "read_db" | "comments" | "list_files" | "read_file") {
            return None;
        }
        let url = input.get("url").and_then(Value::as_str)?;
        let slug = crate::tools::artifact::slug_of(url)?;
        let prompt = (action == "read").then(|| input.get("prompt").and_then(Value::as_str).unwrap_or(crate::tools::artifact::READ_PROMPT));
        if let Some(rule) = artifact_rule(&self.deny, &slug, url, prompt) {
            let lead = if rule.tool == "WebFetch" { "Artifact reads are" } else { "Reading this artifact is" };
            let message = format!("{lead} blocked by the {} deny rule from {}.", rule_spelling(rule), source_display(rule.source));
            return Some(Verdict::Deny(Denial {
                message,
                code: rule_code(rule.source),
                kind: "permission-rule",
                reason_type: Some("rule"),
                reason: None,
                transcript_reason_type: Some("rule"),
                stream_reason_type: Some("rule"),
                hook_source: None,
            }));
        }
        if action != "read" {
            return None;
        }
        let rule = artifact_rule(&self.ask, &slug, url, prompt)?;
        Some(match self.mode {
            Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
            _ if can_prompt => Verdict::Ask,
            _ => Verdict::Deny(Denial {
                message: crate::tools::artifact_consent::read_rule_ask_message(
                    &slug,
                    rule.tool == "WebFetch",
                    rule.spec.as_deref().is_some_and(|spec| spec.starts_with("url:")),
                ),
                code: rule_code(rule.source),
                kind: "user-rejected",
                reason_type: Some("rule"),
                reason: None,
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            }),
        })
    }

    fn requires_auto_review(&self, cwd: &Path, tool: &str, input: &Value) -> bool {
        if crate::sdk_control::initialize::code_running_mcp_tool(tool) {
            return true;
        }
        if tool == "Bash" {
            let Some(command) = input.get("command").and_then(Value::as_str) else {
                return false;
            };
            return match analyze_bash(command, cwd, &self.roots(), self.shell_ready) {
                BashEffect::ReadOnly => self.untrusted_checkout(command).is_some(),
                BashEffect::Write { verb, path, redirect } => {
                    let words: Vec<&str> = command.split_whitespace().collect();
                    let target = match words.as_slice() {
                        ["touch", target] | ["mkdir", target] | ["mkdir", "-p", target] => Some(*target),
                        _ => None,
                    };
                    redirect
                        || !matches!(verb.as_str(), "touch" | "mkdir")
                        || !self.path_inside(&path)
                        || !target.is_some_and(|target| {
                            !target.starts_with('-')
                                && target.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
                                && !target.ends_with(".md")
                                && !Path::new(target).components().any(|part| {
                                    matches!(part.as_os_str().to_str(), Some(".claude" | ".git" | ".."))
                                })
                                && !crate::hooks::runs_guard_script(cwd, Path::new(target))
                        })
                }
                _ => true,
            };
        }
        false
    }

    pub fn safe_after_rejection(&self, cwd: &Path, tool: &str, input: &Value) -> bool {
        if matches!(tool, "Read" | "Glob" | "Grep" | "LS" | "NotebookRead" | "ToolSearch" | "ListAgents" | "CronList") {
            return true;
        }
        tool == "Bash"
            && input.get("command").and_then(Value::as_str).is_some_and(|command| {
                matches!(analyze_bash(command, cwd, &self.roots(), self.shell_ready), BashEffect::ReadOnly) && self.untrusted_checkout(command).is_none()
            })
    }

    pub fn review_after_rejection(&self, cwd: &Path, tool: &str, input: &Value, verdict: Verdict) -> Verdict {
        // An earlier refusal does not send an allowed edit, or a shell write
        // the acceptEdits check allows, to review: 2.1.346 runs them without
        // the classifier however many calls it refused (85013977).
        if self.mode == Mode::Auto && matches!(&verdict, Verdict::Allow(_))
            && !edits(tool)
            && !(tool == "Bash" && matches!(&verdict, Verdict::Allow("mode")))
            && !self.safe_after_rejection(cwd, tool, input)
        {
            Verdict::Classify
        } else {
            verdict
        }
    }

    pub fn denies_entire_tool(&self, name: &str) -> bool {
        self.deny.iter().any(|rule| rule.denies_entire_tool(name))
    }

    pub fn announced_catalog(&self, model: &str) -> Vec<String> {
        let mut names = crate::tools::catalog_names(model);
        names.retain(|name| !self.denies_entire_tool(name));
        if !names.iter().any(|name| name == "Bash") {
            for extra in ["Glob", "Grep"] {
                if !self.denies_entire_tool(extra) && !names.iter().any(|name| name == extra) {
                    names.push(extra.to_string());
                }
            }
            names.sort();
            if let Some(position) = names.iter().position(|name| name == "Task") {
                let task = names.remove(position);
                names.insert(0, task);
            }
        }
        names
    }

    fn read_verdict(&self, tool: &str, raw: &str, can_prompt: bool) -> Verdict {
        if matches!(self.mode, Mode::Plan | Mode::Auto | Mode::BypassPermissions)
            || self.path_inside(raw)
        {
            return Verdict::Allow("mode");
        }
        if self.mode == Mode::DontAsk {
            return Verdict::Deny(self.dont_ask_denial(tool));
        }
        if can_prompt {
            return Verdict::Ask;
        }
        Verdict::Deny(read_denial(&self.cwd, raw))
    }

    pub(crate) fn dont_ask_denial(&self, tool: &str) -> Denial {
        Denial {
            message: format!(
                "Permission to use {tool} has been denied because Claude Code is running in \
                 don't ask mode. IMPORTANT: You *may* attempt to accomplish this action using \
                 other tools that might naturally be used to accomplish this goal, e.g. using \
                 head instead of cat. But you *should not* attempt to work around this denial \
                 in malicious ways, e.g. do not use your ability to run tests to execute \
                 non-test actions. You should only try to work around this restriction in \
                 reasonable ways that do not attempt to bypass the intent behind this denial. \
                 If you believe this capability is essential to complete the user's request, \
                 STOP and explain to the user what you were trying to do and why you need this \
                 permission. Let the user decide how to proceed."
            ),
            code: "mode:dontAsk",
            kind: "permission-rule",
            reason_type: Some("mode"),
            reason: None,
            transcript_reason_type: Some("mode"),
            stream_reason_type: Some("mode"),
            hook_source: None,
        }
    }

    fn bash_refusal_verdict(&self, input: &Value, can_prompt: bool) -> Option<Verdict> {
        let command = input.get("command").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(verdict) = self.read_fence_verdict(input, can_prompt) {
            return Some(verdict);
        }
        let bypassed = self.mode == Mode::BypassPermissions && !fence::Fence::current().reads;
        match analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready) {
            // Bypass mode answers every ask the analyzer raises but the
            // dangerous-removal checks: 2.1.346 runs `echo $$`, `echo
            // ${PWD}`, `cat <(echo)`, `{ echo; }`, `printf x > ~/.zshrc`,
            // `printf x > sub/../x` and `cd /tmp && echo x > y` there, and
            // asks about `rm -rf ~/` (paired `bypassvars`, `bypasscat`).
            BashEffect::Refuse { message, .. } if bypassed && !safety_refusal(&message) && !self.bypass_immune_ask(command) => None,
            BashEffect::Refuse { message, .. } if message.as_ref() == crate::bash_ast::paths::GIT_BASH_LINK_MESSAGE
                && (bypassed || self.allows_whole_bash(input)) => None,
            BashEffect::Refuse { message, reason } => {
                Some(self.analyzer_verdict(self.analyzer_denial(message, reason), can_prompt))
            }
            BashEffect::MultipleCd if bypassed => None,
            BashEffect::MultipleCd => Some(self.analyzer_verdict(Denial {
                message: MULTI_CD_MSG.into(),
                code: "bashMiss:multi-cd",
                kind: "user-rejected",
                reason_type: Some("other"),
                reason: Some(MULTI_CD_MSG.into()),
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            }, can_prompt)),
            // A determinate directory move is an ordinary permission ask, not
            // a hard refusal. An explicit bypass can run it; Bash still checks
            // the final directory against the unchanged permission roots.
            BashEffect::CdBlocked { .. } if bypassed => None,
            BashEffect::CdBlocked { target } => Some(self.analyzer_verdict(self.cd_blocked_denial(&target), can_prompt)),
            BashEffect::ReadBlocked { .. } if !fence::Fence::current().reads && self.allows_whole_bash(input) => None,
            BashEffect::ReadBlocked { message } => Some(self.analyzer_verdict(self.read_blocked_denial(message), can_prompt)),
            _ => None,
        }
    }

    fn allows_whole_bash(&self, input: &Value) -> bool {
        self.allow.iter().any(|rule| rule.spec.is_none() && rule.matches_allow("Bash", input))
    }

    fn sandboxed_bash_verdict(&self, input: &Value) -> Option<Verdict> {
        self.sandboxed_bash_verdict_under(&crate::sandbox::Policy::session(), input)
    }

    /// `sandbox.autoAllowBashIfSandboxed` approves a command the sandbox
    /// confines, but never in auto mode: there a sandboxed command goes to
    /// the classifier like any other, and an ask rule on all of `Bash` asks.
    fn sandboxed_bash_verdict_under(&self, policy: &crate::sandbox::Policy, input: &Value) -> Option<Verdict> {
        if matches!(self.mode, Mode::Plan | Mode::Auto) {
            return None;
        }
        if !policy.active() {
            return None;
        }
        if fence::Fence::current().reads && !policy.enforces_read_block(&self.root) {
            return None;
        }
        let command = input.get("command").and_then(|v| v.as_str()).unwrap_or("");
        if command.trim().is_empty() {
            return None;
        }
        let disable = input.get("dangerouslyDisableSandbox").and_then(Value::as_bool) == Some(true);
        policy.auto_allows(command, disable).then_some(Verdict::Allow("other"))
    }

    fn bash_verdict(&self, input: &Value, can_prompt: bool, host: bool) -> Verdict {
        let command = input.get("command").and_then(|v| v.as_str()).unwrap_or("");
        match analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready) {
            BashEffect::ReadOnly => match self.untrusted_checkout(command) {
                Some(reason) => self.untrusted_checkout_verdict(reason, can_prompt),
                None => Verdict::Allow("subcommandResults"),
            },
            BashEffect::Refuse { message, reason } => {
                self.analyzer_verdict(self.analyzer_denial(message, reason), can_prompt)
            }
            BashEffect::MultipleCd => self.analyzer_verdict(Denial {
                message: MULTI_CD_MSG.into(),
                code: "bashMiss:multi-cd",
                kind: "user-rejected",
                reason_type: Some("other"),
                reason: Some(MULTI_CD_MSG.into()),
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            }, can_prompt),
            BashEffect::CdBlocked { target } => {
                self.analyzer_verdict(self.cd_blocked_denial(&target), can_prompt)
            }
            BashEffect::ReadBlocked { message } => self.analyzer_verdict(self.read_blocked_denial(message), can_prompt),
            BashEffect::Subcommands { labels } => {
                self.analyzer_verdict(self.subcommands_denial(&labels), can_prompt)
            }
            BashEffect::Background => self.analyzer_verdict(Self::background_denial(), can_prompt),
            BashEffect::Write { verb, path, redirect } => {
                let abs = write_display(&self.cwd, &path);
                let inside = self.path_inside(&path);
                match self.mode {
                    Mode::DontAsk if (host && inside && redirect) || self.interactive => Verdict::Deny(self.dont_ask_denial("Bash")),
                    Mode::Auto if inside => Verdict::Allow("mode"),
                    // Accept-edits mode no longer approves an `mv` itself, so
                    // the move is a command no rule matched: it asks, and with
                    // no one to answer only an allow rule such as `Bash(mv *)`
                    // runs it.
                    Mode::AcceptEdits if inside && verb == "mv" => {
                        if can_prompt {
                            Verdict::Ask
                        } else {
                            Verdict::Deny(self.command_approval_denial())
                        }
                    }
                    Mode::AcceptEdits if inside => Verdict::Allow("mode"),
                    Mode::Plan | Mode::Auto if self.classifier_judges() => Verdict::Classify,
                    _ => {
                        if can_prompt {
                            Verdict::Ask
                        } else {
                            Verdict::Deny(self.path_approval_denial(&verb, &abs, inside, redirect))
                        }
                    }
                }
            }
            BashEffect::Unknown => match self.mode {
                Mode::Plan | Mode::Auto if self.classifier_judges() => Verdict::Classify,
                // The terminal session turns every ask into the mode's refusal.
                Mode::DontAsk if self.interactive => Verdict::Deny(self.dont_ask_denial("Bash")),
                _ => {
                    if can_prompt {
                        Verdict::Ask
                    } else {
                        Verdict::Deny(self.command_approval_denial())
                    }
                }
            },
        }
    }

    fn plan_write_path(&self, input: &Value) -> Option<PathBuf> {
        let plan = self.plan_file.as_ref()?;
        let target = input
            .get("file_path")
            .or_else(|| input.get("notebook_path"))
            .and_then(|v| v.as_str())?;
        let target = if Path::new(target).is_absolute() {
            PathBuf::from(target)
        } else {
            self.cwd.join(target)
        };
        (normalize(&target) == *plan).then(|| target)
    }

    /// EnterWorktree on a worktree of another repository that nobody trusted,
    /// such as a submodule: its settings, hooks and git config would run, so
    /// the call asks first.
    fn worktree_repository_verdict(&self, cwd: &Path, tool: &str, input: &Value, can_prompt: bool) -> Option<Verdict> {
        if tool != "EnterWorktree" {
            return None;
        }
        let target = match input.get("path").and_then(Value::as_str).filter(|raw| !raw.is_empty()) {
            Some(raw) if Path::new(raw).is_absolute() => normalize(Path::new(raw)),
            Some(raw) => normalize(&cwd.join(raw)),
            None => crate::session::start_folder::as_root(cwd, &self.root),
        };
        let named: Vec<PathBuf> = self
            .host_directory_sources
            .iter()
            .filter(|(_, source)| **source == "cliArg")
            .map(|(dir, _)| dir.clone())
            .collect();
        let repository = crate::worktree_launch::untrusted_repository(&self.root, &target, &named)?;
        Some(untrusted_repository_verdict(&repository, self.mode, can_prompt))
    }

    fn worktree_relocation_verdict(
        &self,
        cwd: &Path,
        tool: &str,
        input: &Value,
        can_prompt: bool,
    ) -> Option<Verdict> {
        if tool != "EnterWorktree" {
            return None;
        }
        let raw = input.get("path").and_then(Value::as_str)?;
        let abs = if Path::new(raw).is_absolute() {
            normalize(Path::new(raw))
        } else {
            normalize(&cwd.join(raw))
        };
        let canonical = crate::platform::canonicalize(&abs).ok();
        // The trusted location belongs to the checkout this session started in:
        // entering a worktree moves the working directory, not the project.
        // Without a repository there is no trusted location at all.
        let root = crate::tools::worktree::root_of(&self.root);
        let inside = match (&root, &canonical) {
            (Some(root), Some(target)) => {
                target.starts_with(&canonical_path(&root.join(".claude").join("worktrees")))
            }
            _ => false,
        };
        if inside {
            return None;
        }
        let resolves = match &canonical {
            Some(target) if root.is_some() && target != &abs => {
                format!(" (resolves to \"{}\")", target.display())
            }
            _ => String::new(),
        };
        let shown = format!("\"{}\"{resolves}", abs.display());
        let message = format!(
            "Enter the worktree at {shown}? This moves the session's working directory and \
             write access there, and loads project configuration (CLAUDE.md, settings) from \
             that location."
        );
        if can_prompt {
            return Some(Verdict::Ask);
        }
        Some(Verdict::Deny(Denial {
            message,
            code: "safetyCheck",
            kind: "user-rejected",
            reason_type: Some("safetyCheck"),
            reason: Some(format!(
                "permission-root relocation to {shown} — a model-supplied worktree outside \
                 .claude/worktrees/"
            )),
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }))
    }

    fn skill_verdict(&self, input: &Value, can_prompt: bool) -> Verdict {
        let name = input.get("skill").and_then(|v| v.as_str()).unwrap_or_default();
        let name = name.trim_start_matches('/');
        let skills = crate::skills::discover(&self.cwd);
        let disk = skills.iter().find(|skill| {
            skill.path.is_some()
                && (skill.name == name
                    || skill.front_name.as_deref() == Some(name)
                    || skill.name.rsplit(':').next() == Some(name))
        });
        let asks = match disk {
            Some(skill) => !self.disk_skill_safe(name, skill),
            None => crate::skills::SKILL_TOOL_ASK.contains(&name),
        };
        if !asks {
            return Verdict::Allow("mode");
        }
        if can_prompt {
            return Verdict::Ask;
        }
        let typed = skill_rules::typed(input);
        let found = skill_rules::resolve(&skills, typed);
        let allow: Vec<&str> = self.allow.iter().filter(|rule| rule.tool == "Skill").filter_map(|rule| rule.spec.as_deref()).collect();
        let held = skill_rules::held_back_reason(&allow, typed, found.first().copied());
        let reason_type = held.as_ref().map(|_| "other");
        Verdict::Deny(Denial {
            message: match &held {
                Some(reason) => format!("Execute skill: {name} \u{2014} {reason}"),
                None => format!("Execute skill: {name}"),
            },
            code: "unknown",
            kind: "user-rejected",
            reason_type,
            reason: held,
            transcript_reason_type: reason_type,
            stream_reason_type: reason_type,
            hook_source: None,
        })
    }

    fn disk_skill_safe(&self, name: &str, skill: &crate::skills::Skill) -> bool {
        let Some(text) = skill.path.as_deref().and_then(|path| std::fs::read_to_string(path).ok()) else {
            return true;
        };
        if !crate::skills::skill_allowed_tools(name, &text, skill, &self.cwd).is_empty() || !crate::skills::skill_disallowed_tools(&text).is_empty() {
            return false;
        }
        let (front, _) = crate::skills::split_frontmatter_values(&text);
        let hooks = front.get("hooks").map(|value| value.yaml());
        !hooks.is_some_and(|hooks| hooks.as_object().is_some_and(|map| !map.is_empty()) && crate::agent_hooks::schema_issues(&hooks).is_empty())
    }

    fn default_verdict(&self, tool: &str, input: &Value, can_prompt: bool) -> Verdict {
        match tool {
            "CronDelete" => self.tool_prompt_verdict(tool, can_prompt),
            // A WebSocket monitor asks with the address it would open.
            "Monitor" if input.get("ws").is_some() => self.ask_verdict(tool, input, can_prompt),
            // Monitoring runs shell commands, so its check reads them the way
            // the shell tool's does.
            "Monitor" => {
                let command = input.get("command").and_then(|v| v.as_str()).unwrap_or("");
                match analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready) {
                    BashEffect::ReadOnly if self.untrusted_checkout(command).is_none() => Verdict::Allow("subcommandResults"),
                    _ => self.ask_verdict(tool, input, can_prompt),
                }
            }
            // The web tools defer their verdict to the rules, which in this
            // mode means asking.
            "WebFetch" | "WebSearch" => self.tool_prompt_verdict(tool, can_prompt),
            _ => Verdict::Allow(""),
        }
    }

    fn monitor_bash_rule_verdict(&self, input: &Value, can_prompt: bool) -> Option<Verdict> {
        let every = |rules: &[Rule]| rules.iter().any(|rule| rule.source != "toolsNarrowing" && covers_every_bash_command(rule));
        if let Some(rule) = self.deny.iter().find(|rule| rule.source != "toolsNarrowing" && covers_every_bash_command(rule)) {
            return Some(Verdict::Deny(Denial {
                message: "Permission to use Monitor has been denied: it runs code as Bash does, and a rule denies Bash.".into(),
                code: rule_code(rule.source),
                kind: "permission-rule",
                reason_type: Some("rule"),
                reason: None,
                transcript_reason_type: Some("rule"),
                stream_reason_type: Some("rule"),
                hook_source: None,
            }));
        }
        let watches_socket = input.get("ws").is_some_and(|ws| !ws.is_null());
        let bash = input.get("command").and_then(Value::as_str).filter(|_| !watches_socket).map(|command| json!({"command": command}));
        if let Some(bash) = &bash {
            if let Some(rule) = file_rules::matching_restriction(&self.deny, "Bash", bash, None, true) {
                return Some(Verdict::Deny(self.deny_rule_denial(rule, "Bash", bash)));
            }
        }
        let asks = every(&self.ask) || bash.as_ref().is_some_and(|bash| file_rules::matching_restriction(&self.ask, "Bash", bash, None, false).is_some());
        if !asks {
            return None;
        }
        Some(match self.mode {
            Mode::DontAsk => Verdict::Deny(self.dont_ask_denial("Monitor")),
            _ if can_prompt => Verdict::Ask,
            _ => self.ask_verdict("Monitor", input, false),
        })
    }

    fn tool_prompt_verdict(&self, tool: &str, can_prompt: bool) -> Verdict {
        if can_prompt {
            return Verdict::Ask;
        }
        Verdict::Deny(Denial {
            message: format!(
                "Claude requested permissions to use {tool}, but you haven't granted it yet."
            ),
            code: "unknown",
            kind: "user-rejected",
            reason_type: None,
            reason: None,
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        })
    }

    fn mcp_verdict(&self, tool: &str, can_prompt: bool) -> Verdict {
        match self.mode {
            Mode::Plan => Verdict::Deny(Denial {
                message: format!("Cannot call {tool} while in plan mode."),
                code: "mode:plan",
                kind: "user-rejected",
                reason_type: Some("mode"),
                reason: None,
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            }),
            Mode::Auto => Verdict::Classify,
            // The auth stubs' own permission check allows (`isAuthStub` tools).
            _ if crate::mcp::auth_stub_permission(tool) => Verdict::Allow(""),
            _ => self.tool_prompt_verdict(tool, can_prompt),
        }
    }

    fn mcp_override_verdict(
        &self, tool: &str, name: Option<&str>, input: &Value, can_prompt: bool, pinned: &crate::sdk_control::mcp::PermissionOverride,
    ) -> Option<Verdict> {
        if name.is_some_and(|name| pinned.ask_for_tools.iter().any(|asked| asked == name)) {
            return Some(self.tool_prompt_verdict(tool, can_prompt));
        }
        if pinned.mode == "auto" && crate::classifier_rules::browser_or_simulator_action(tool) {
            return Some(Verdict::Classify);
        }
        if self.allow.iter().any(|r| r.matches_allow(tool, input)) {
            return None;
        }
        match pinned.mode.as_str() {
            "auto" if self.mode != Mode::Auto => Some(Verdict::Classify),
            "default" if crate::mcp::auth_stub_permission(tool) => Some(Verdict::Allow("")),
            "default" => Some(self.tool_prompt_verdict(tool, can_prompt)),
            _ => None,
        }
    }

    fn design_sync_verdict(&self, cwd: &Path, tool: &str, input: &Value) -> Verdict {
        use crate::tools::design_sync::Check;
        let refusal = |message: String, reason: String| {
            Verdict::Deny(Denial {
                message,
                code: "safetyCheck",
                kind: "user-rejected",
                reason_type: Some("safetyCheck"),
                reason: Some(reason),
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            })
        };
        match crate::tools::design_sync::check(cwd, input, self.interactive) {
            Check::Allow if self.allow.iter().any(|r| r.matches_allow(tool, input)) => Verdict::Allow("rule"),
            Check::Allow if self.mode == Mode::BypassPermissions => Verdict::Allow("mode"),
            Check::Allow => Verdict::Allow(""),
            Check::Deny { message, reason } => refusal(message, reason),
            Check::Ask { .. } if self.mode == Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
            Check::Ask { .. } if self.interactive => Verdict::Ask,
            Check::Ask { message, reason } => refusal(message, reason),
        }
    }

    fn ask_verdict(&self, tool: &str, input: &Value, can_prompt: bool) -> Verdict {
        if can_prompt {
            return Verdict::Ask;
        }
        match tool {
            // A WebSocket monitor's prompt names the address it would open.
            "Monitor" if input.get("ws").is_some() => Verdict::Deny(Denial {
                message: crate::tools::monitor_ws::prompt(input),
                code: "unknown",
                kind: "user-rejected",
                reason_type: None,
                reason: None,
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            }),
            // The edit tools name the file they would write.
            "Write" | "Edit" | "NotebookEdit" => Verdict::Deny(self.write_ask_denial(edit_target(input).unwrap_or_default(), true)),
            _ => Verdict::Deny(self.rule_denial(tool)),
        }
    }

    // `landing`: name where a link carries the write out of the tree. A
    // path-scoped ask rule refuses before that check and does not.
    fn write_ask_denial(&self, raw: &str, landing: bool) -> Denial {
        let abs = abs_display(&self.cwd, raw);
        let outside = !self.path_inside(raw);
        let message = format!("Claude requested permissions to write to {abs}, but you haven't granted it yet.");
        if landing {
            let roots = self.roots();
            let working: Vec<PathBuf> = roots.iter().flat_map(|root| [root.clone(), canonical_path(root)]).collect();
            let origins = [self.root.clone(), canonical_path(&self.root)];
            if let Some(landing) = write_guard::landing(&self.cwd, raw, &working, &origins).filter(|landing| landing.carried_out) {
                return Denial {
                    message: landing.after(&message),
                    code: "safetyCheck",
                    kind: "user-rejected",
                    reason_type: Some("safetyCheck"),
                    reason: Some(landing.sentence),
                    transcript_reason_type: None,
                    stream_reason_type: None,
                    hook_source: None,
                };
            }
        }
        Denial {
            message,
            // The transcript files an out-of-tree write under `workingDir`; an
            // in-tree refusal has no code of its own.
            code: if outside { "workingDir" } else { "unknown" },
            kind: "user-rejected",
            reason_type: outside.then_some("workingDir"),
            reason: outside.then(|| "Path is outside allowed working directories".to_string()),
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    pub(crate) fn deny_rule_denial(&self, rule: &Rule, tool: &str, input: &Value) -> Denial {
        if rule.spec.is_none() {
            return Denial {
                message: format!("Permission to use {tool} has been denied."),
                code: "unknown",
                kind: "user-rejected",
                reason_type: None,
                reason: None,
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            };
        }
        if rule.param_matches(tool, input) {
            return Denial {
                message: format!("Permission to use {tool} with {} has been denied.", rule.spec.as_deref().unwrap_or_default()),
                code: rule_code(rule.source),
                kind: "permission-rule",
                reason_type: Some("rule"),
                reason: None,
                transcript_reason_type: Some("rule"),
                stream_reason_type: Some("rule"),
                hook_source: None,
            };
        }
        if tool == "Read" && is_file_tool(&rule.tool) {
            return Denial {
                message: DENIED_DIRECTORY.into(),
                code: rule_code(rule.source),
                kind: INPUT_RULE_KIND,
                reason_type: Some("rule"),
                reason: None,
                transcript_reason_type: Some("rule"),
                stream_reason_type: Some("rule"),
                hook_source: None,
            };
        }
        let Some(spec) = rule.spec.as_deref().filter(|_| matches!(tool, "Bash" | "PowerShell")) else {
            return self.rule_denial(tool);
        };
        let command = input.get("command").and_then(Value::as_str).unwrap_or_default();
        let reason_type = if tool == "Bash" && spec.contains('*') { "subcommandResults" } else { "rule" };
        Denial {
            message: crate::bash_guards::skill_deny::explain(
                format!("Permission to use {tool} with command {command} has been denied."),
                rule.source,
                &rule.raw,
            ),
            code: rule_code(rule.source),
            kind: "permission-rule",
            reason_type: Some(reason_type),
            reason: None,
            transcript_reason_type: Some(reason_type),
            stream_reason_type: Some(reason_type),
            hook_source: None,
        }
    }

    fn rule_denial(&self, tool: &str) -> Denial {
        Denial {
            message: format!(
                "Permission to use {tool} has been denied. Do not attempt the same call again. Adjust your approach or ask the user."
            ),
            code: "unknown",
            kind: "user-rejected",
            reason_type: None,
            reason: None,
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    fn plan_write_denial(&self, _tool: &str, input: &Value) -> Denial {
        let raw = input
            .get("file_path")
            .or_else(|| input.get("notebook_path"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let abs = abs_display(&self.cwd, raw);
        Denial {
            message: format!("Cannot write to {abs} while in plan mode."),
            code: "mode:plan",
            kind: "user-rejected",
            reason_type: Some("mode"),
            reason: None,
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    pub fn classifier_unavailable_denial(&self) -> Denial {
        self.classifier_denial()
    }

    fn classifier_denial(&self) -> Denial {
        Denial {
            message: "Auto mode could not evaluate this action and is blocking it for safety — run with --debug for details. This is not a judgment that the action is unsafe. This is usually transient — wait briefly and try this action again as-is; don't rewrite it. If it keeps failing, continue with other tasks that don't require this action and come back to it later. Note: reading files, searching code, and other read-only operations do not require the classifier and can still be used.".to_string(),
            code: "classifier:auto-mode:unavailable",
            kind: "automode-unavailable",
            reason_type: Some("classifier"),
            reason: Some("Classifier unavailable".into()),
            transcript_reason_type: Some("classifier"),
            stream_reason_type: Some("classifier"),
            hook_source: None,
        }
    }

    fn path_approval_denial(&self, verb: &str, abs: &str, inside: bool, redirect: bool) -> Denial {
        // A redirection names the file it writes instead of naming the
        // command's effect on it.
        let lead = if redirect {
            format!("Output redirection to '{abs}'")
        } else {
            format!("{verb} in '{abs}'")
        };
        let message = if inside {
            format!(
                "{lead} needs approval. The path is inside the working directories for this session ({}), and Claude Code asks before a shell command creates, changes or removes files there.",
                self.working_dirs_inside()
            )
        } else {
            format!(
                "{lead} needs approval. The path is outside the working directories for this session ({}). Allowing runs the command as written.",
                self.working_dirs_outside()
            )
        };
        Denial {
            message,
            code: "unknown",
            kind: "user-rejected",
            reason_type: None,
            reason: None,
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    fn command_approval_denial(&self) -> Denial {
        Denial {
            message: "This command requires approval".into(),
            code: "bashMiss:no-rule-match",
            kind: "user-rejected",
            reason_type: Some("other"),
            reason: Some("This command requires approval".into()),
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    fn analyzer_denial(
        &self,
        message: Cow<'static, str>,
        reason: Option<Cow<'static, str>>,
    ) -> Denial {
        // The dangerous-removal checks are reported as safety checks, with the
        // short reason naming the check that matched.
        let safety = safety_refusal(&message);
        let reason = reason
            .map(Cow::into_owned)
            .or_else(|| safety.then(|| RM_UNCHECKED_REASON.to_string()))
            .or_else(|| write_target_reason(&message))
            .unwrap_or_else(|| message.to_string());
        Denial {
            message: message.into_owned(),
            code: "bashMiss:no-rule-match",
            kind: "user-rejected",
            reason_type: Some(if safety { "safetyCheck" } else { "other" }),
            reason: Some(reason),
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    fn background_denial() -> Denial {
        Denial {
            message: BACKGROUND_MSG.into(),
            code: "bashMiss:no-rule-match",
            kind: "user-rejected",
            reason_type: Some("safetyCheck"),
            reason: Some(BACKGROUND_MSG.into()),
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    fn cd_blocked_denial(&self, target: &str) -> Denial {
        Denial {
            message: format!(
                "cd in '{target}' was blocked. For security, Claude Code may only change \
                 directories to the allowed working directories for this session: {}.",
                self.working_dirs_inside()
            ),
            code: "unknown",
            kind: "user-rejected",
            reason_type: None,
            reason: None,
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    fn subcommands_denial(&self, labels: &[String]) -> Denial {
        let message = if labels.len() == 1 {
            format!(
                "This Bash command contains multiple operations. The following part requires \
                 approval: {}",
                labels[0]
            )
        } else {
            format!(
                "This Bash command contains multiple operations. The following parts require \
                 approval: {}",
                labels.join(", ")
            )
        };
        Denial {
            message,
            code: "unknown",
            kind: "user-rejected",
            reason_type: Some("subcommandResults"),
            reason: None,
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    fn analyzer_verdict(&self, denial: Denial, can_prompt: bool) -> Verdict {
        let person_only = denial.code == "outsideReadsBlocked" || denial.message == UNFINISHED_CHECK_MSG;
        match self.mode {
            Mode::Plan | Mode::Auto if self.classifier_judges() && !person_only => Verdict::Classify,
            _ => {
                if can_prompt {
                    Verdict::Ask
                } else {
                    Verdict::Deny(denial)
                }
            }
        }
    }

    fn working_dirs_inside(&self) -> String {
        let mut dirs = vec![canonical_path(&self.root)];
        dirs.extend(self.additional_dirs.iter().map(|d| canonical_path(d)));
        if normalize(&canonical_path(&self.root)) != normalize(&self.root) {
            dirs.push(self.root.clone());
        }
        dirs.extend(self.additional_dirs.iter().cloned());
        list_dirs(&dirs)
    }

    fn working_dirs_outside(&self) -> String {
        let mut dirs = vec![canonical_path(&self.root)];
        dirs.extend(self.additional_dirs.iter().map(|d| canonical_path(d)));
        list_dirs(&dirs)
    }

    fn read_blocked_denial(&self, message: String) -> Denial {
        if fence::Fence::current().reads {
            return Denial {
                message: fence::READ_BLOCKED.to_string(),
                code: "outsideReadsBlocked",
                kind: "user-rejected",
                reason_type: Some("safetyCheck"),
                reason: None,
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            };
        }
        Denial {
            message,
            code: "unknown",
            kind: "user-rejected",
            reason_type: None,
            reason: None,
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }
    }

    fn fence_denial(&self, cwd: &Path, tool: &str, input: &Value) -> Option<Denial> {
        let fence = fence::Fence::current();
        if !fence.any() {
            return None;
        }
        let (raw, writes) = if edits(tool) {
            (edit_target(input)?.to_string(), true)
        } else if matches!(tool, "Read" | "LSP" | "Glob" | "Grep") {
            (read_target(cwd, tool, input)?.into_owned(), false)
        } else {
            return None;
        };
        let shown = abs_display(cwd, &raw);
        let path = PathBuf::from(&shown);
        let spellings: Vec<PathBuf> = self.roots().iter().flat_map(|root| [root.clone(), canonical_path(root)]).collect();
        let written = normalize(Path::new(&lexical_absolute(cwd, &raw)));
        let case_note = if spellings.iter().any(|root| written.starts_with(root)) { None } else { fence::case_spelling(&written, &spellings) };
        let inside = self.path_inside(&raw) && case_note.is_none();
        let dirs = {
            let mut roots = vec![canonical_path(&self.root)];
            roots.extend(self.additional_dirs.iter().map(|d| canonical_path(d)));
            let dirs = roots.iter().map(|root| root.display().to_string()).collect::<Vec<_>>().join(", ");
            match case_note {
                Some(spelling) => format!("{dirs} (letter case counts: {spelling} is inside)"),
                None => dirs,
            }
        };
        let refusal = if writes { fence.write_refusal(cwd, &shown, &path, inside, &dirs, self.plan_file.as_deref()) } else { fence.read_refusal(cwd, &shown, &path, inside, &dirs, self.plan_file.as_deref()) }?;
        Some(Denial {
            message: refusal.message,
            code: if refusal.reason == fence::RESTRICTED_BLOCKED { "restrictedMode" } else if writes { "outsideWritesBlocked" } else { "outsideReadsBlocked" },
            kind: "permission-rule",
            reason_type: Some("other"),
            reason: Some(refusal.reason.to_string()),
            transcript_reason_type: Some("other"),
            stream_reason_type: Some("other"),
            hook_source: None,
        })
    }

    pub fn roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![self.root.clone()];
        roots.extend(self.additional_dirs.iter().cloned());
        roots
    }

    fn path_inside(&self, raw: &str) -> bool {
        path_inside_dirs(&self.cwd, &self.roots(), raw)
    }

    // acceptEdits allows an edit inside the working directories both as
    // written and where it lands: a link from outside into the tree still
    // asks (2.1.346 checks every spelling of the path).
    fn edit_inside(&self, cwd: &Path, raw: &str) -> bool {
        let written = normalize(Path::new(&lexical_absolute(cwd, raw)));
        let roots = self.roots();
        std::iter::once(self.cwd.as_path())
            .chain(roots.iter().map(PathBuf::as_path))
            .any(|root| written.starts_with(root) || written.starts_with(canonical_path(root)))
            && self.path_inside(raw)
    }

    pub fn outside_working_dirs(&self, raw: &str) -> bool {
        !self.path_inside(raw)
    }

    pub fn unattended_denial(&mut self, cwd: &Path, tool: &str, input: &Value) -> Option<Denial> {
        let interactive = std::mem::replace(&mut self.interactive, false);
        let verdict = self.judge_at(cwd, tool, input);
        self.interactive = interactive;
        match verdict {
            Verdict::Deny(denial) => Some(denial),
            _ => None,
        }
    }

    pub fn host_prompt_metadata(&self, tool: &str, input: &Value, reason: Option<&Denial>) -> serde_json::Map<String, Value> {
        let _memo = BashMemo::scope();
        let mut metadata = serde_json::Map::new();
        match tool {
            "Bash" => {
                // The prompt names the model's own description, else the command.
                if let Some(description) = crate::bash_ast::prompt::description(input) {
                    metadata.insert("description".into(), json!(description));
                }
                if reason.is_none_or(|denial| denial.reason_type != Some("hook")) {
                    if let Some(command) = input.get("command").and_then(Value::as_str) {
                        let (suggestions, blocked_path) = match self.bash_prompt_facts(command) {
                            Some(facts) => facts,
                            None => {
                                let roots = self.roots();
                                let effect_of = |text: &str| analyze_bash(text, &self.cwd, &roots, self.shell_ready);
                                let safety = reason.is_some_and(|denial| denial.reason_type == Some("safetyCheck"));
                                let facts = bash_suggest::prompt_facts(command, &effect_of, &self.cwd, self.mode, safety);
                                (facts.suggestions, facts.blocked_path)
                            }
                        };
                        if let Some(suggestions) = suggestions {
                            metadata.insert("permission_suggestions".into(), Value::Array(suggestions));
                        }
                        if let Some(blocked) = blocked_path {
                            metadata.insert("blocked_path".into(), json!(blocked));
                        }
                    }
                }
            }
            "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
                if let Some((description, suggestions)) = self.edit_prompt_facts(tool, input) {
                    metadata.insert("description".into(), json!(description));
                    metadata.insert("permission_suggestions".into(), Value::Array(suggestions));
                }
            }
            "Read" => {
                if let Some(path) = input.get("file_path").and_then(Value::as_str) {
                    metadata.insert("description".into(), json!(path));
                    if reason.is_some_and(|denial| denial.reason_type == Some("workingDir")) {
                        let absolute = write_display(&self.cwd, path);
                        if let Some(parent) = Path::new(&absolute).parent() {
                            metadata.insert("permission_suggestions".into(), json!([{
                                "type": "addRules",
                                "rules": [{"toolName": "Read", "ruleContent": format!("/{}/**", parent.display())}],
                                "behavior": "allow",
                                "destination": "session"
                            }]));
                        }
                    }
                }
            }
            _ if is_mcp(tool) => {
                if let Some(server) = crate::mcp::hook_server(tool) {
                    metadata.insert("mcp_server".into(), server);
                }
                if let Some((display, _, _)) = crate::mcp::tool_use_meta(tool) {
                    metadata.insert("display_name".into(), json!(display));
                }
                let capped = crate::mcp::ceiling_asks(tool);
                if !capped {
                    metadata.insert("permission_suggestions".into(), json!([
                        {"type": "addRules", "rules": [{"toolName": tool}], "behavior": "allow", "destination": "localSettings"}
                    ]));
                }
                if matches!(reason.and_then(|denial| denial.reason_type), None | Some("rule")) {
                    let server_only = !capped
                        && !matches!(self.mode, Mode::Plan | Mode::Auto)
                        && !self.ask.iter().any(|rule| rule.source != "mcpServerPolicy" && rule.matches(tool, input));
                    metadata.insert("server_policy_ask_only".into(), json!(server_only));
                }
                // An inherited connector ceiling follows the ask even when a
                // hook supplied its reason. A tool's own ceiling does not.
                if capped && reason.is_some_and(|denial| {
                    denial.reason_type == Some("rule")
                        || (denial.reason_type == Some("other") && denial.reason.as_deref() == Some(ORG_ASK_CEILING_REASON))
                        || crate::mcp::effective_max_permission(tool).is_none()
                }) {
                    metadata.insert("decision_reason_code".into(), json!("org_ask_ceiling"));
                }
            }
            _ => {}
        }
        if let Some(denial) = reason {
            if matches!(denial.reason_type, Some("other" | "workingDir" | "safetyCheck"))
                || (tool == "Bash" && denial.reason_type == Some("subcommandResults") && denial.reason.is_some())
            {
                if let Some(reason) = &denial.reason {
                    metadata.insert("decision_reason".into(), json!(reason));
                    metadata.insert("decision_reason_type".into(), json!(denial.reason_type));
                }
            }
            if denial.reason_type == Some("rule") {
                let file = file_rules::FileRulePath::new(&self.cwd, &self.root, &self.additional_dirs, tool, input);
                if let Some(rule) = self.ask_rule(tool, input, file.as_ref()) {
                    metadata.insert("decision_reason_type".into(), json!("rule"));
                    if !rule.source.is_empty() {
                        metadata.insert("decision_reason_rule_source".into(), json!(rule.source));
                    }
                    let mut matched = serde_json::Map::new();
                    if !rule.source.is_empty() {
                        matched.insert("source".into(), json!(rule.source));
                    }
                    matched.insert("tool_name".into(), json!(rule.tool));
                    if let Some(content) = Rule::parse(&rule.raw).spec {
                        matched.insert("rule_content".into(), json!(content));
                    }
                    metadata.insert("matched_ask_rule".into(), Value::Object(matched));
                }
            }
        }
        // `requires_user_interaction`: the tool asks the person themself
        // (`requiresUserInteraction`), so no rule can stand in for them.
        if matches!(tool, "AskUserQuestion" | "ExitPlanMode") || crate::mcp::requires_user_interaction(tool) {
            metadata.insert("requires_user_interaction".into(), json!(true));
        }
        metadata
    }

    pub fn prompt_part(&mut self, cwd: &Path, tool: &str, input: &Value) -> Option<(String, Option<Denial>)> {
        let _memo = BashMemo::scope();
        if tool != "Bash" {
            return None;
        }
        let command = input.get("command").and_then(Value::as_str)?;
        let BashEffect::Subcommands { labels } = analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready) else {
            return None;
        };
        let part = labels.into_iter().next()?;
        let denial = self.unattended_denial(cwd, tool, &json!({ "command": part }));
        Some((part, denial))
    }

    pub fn prompt_grant(&self, tool: &str, input: &Value) -> Option<PromptGrant> {
        let parent = |abs: &str| -> Option<Vec<PathBuf>> {
            let dir = Path::new(abs).parent()?.to_path_buf();
            let real = canonical_path(&dir);
            Some(if real != dir { vec![dir, real] } else { vec![dir] })
        };
        if tool == "Bash" {
            let command = input.get("command").and_then(Value::as_str)?;
            return match analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready) {
                BashEffect::Write { verb, path, .. } if self.mode == Mode::AcceptEdits && verb == "mv" && self.path_inside(&path) => None,
                BashEffect::Write { path, .. } => {
                    parent(&write_display(&self.cwd, &path)).map(PromptGrant::Directories)
                }
                BashEffect::ReadBlocked { message } => {
                    let (_, rest) = message.split_once(" in '")?;
                    let (path, _) = rest.rsplit_once("' was blocked")?;
                    parent(path).map(PromptGrant::ReadDirectories)
                }
                _ => None,
            };
        }
        if edits(tool) {
            let raw = edit_target(input)?;
            return (!self.path_inside(raw))
                .then(|| parent(&write_display(&self.cwd, raw)))
                .flatten()
                .map(PromptGrant::Directories);
        }
        let raw = read_target(&self.cwd, tool, input)?;
        (!self.path_inside(&raw))
            .then(|| parent(&resolve(&self.cwd, &raw).to_string_lossy()))
            .flatten()
            .map(PromptGrant::ReadDirectories)
    }

    pub fn rule_for(&self, tool: &str, input: &Value) -> String {
        match tool {
            "Bash" => {
                let cmd = input.get("command").and_then(|v| v.as_str()).unwrap_or("");
                let first = cmd.split_whitespace().next().unwrap_or("");
                if first.is_empty() {
                    "Bash".to_string()
                } else {
                    format!("Bash({first} *)")
                }
            }
            "Read" | "Write" | "Edit" | "MultiEdit" => {
                let p = input
                    .get("file_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let rel = PathBuf::from(p);
                let abs = if rel.is_absolute() {
                    rel
                } else {
                    self.cwd.join(rel)
                };
                let display = abs
                    .strip_prefix(&self.cwd)
                    .map(|x| format!("./{}", x.display()))
                    .unwrap_or_else(|_| abs.display().to_string());
                format!("{tool}({display})")
            }
            "WebFetch" => {
                let url = input.get("url").and_then(|v| v.as_str()).unwrap_or("");
                let host = url
                    .split("://")
                    .nth(1)
                    .unwrap_or(url)
                    .split('/')
                    .next()
                    .unwrap_or(url);
                if host.is_empty() {
                    "WebFetch".to_string()
                } else {
                    format!("WebFetch(domain:{host})")
                }
            }
            _ => tool.to_string(),
        }
    }
}

pub(crate) fn rule_code(source: &str) -> &'static str {
    match source {
        "userSettings" => "rule:userSettings",
        "projectSettings" => "rule:projectSettings",
        "localSettings" => "rule:localSettings",
        "flagSettings" => "rule:flagSettings",
        "policySettings" => "rule:policySettings",
        _ => "rule:cliArg",
    }
}

pub(crate) fn source_display(source: &str) -> &'static str {
    match source {
        "userSettings" => "user settings",
        "projectSettings" => "shared project settings",
        "localSettings" => "project local settings",
        "flagSettings" => "command line arguments",
        "policySettings" => "enterprise managed settings",
        "cliArg" => "CLI argument",
        "command" => "command configuration",
        "session" => "current session",
        "toolsNarrowing" => "CLI tool narrowing",
        "mcpServerPolicy" => "MCP server policy",
        "hostCredential" => "built-in credential guard",
        "mcpMount" => "Remote Control server mount",
        _ => "undefined",
    }
}

fn rule_spelling(rule: &Rule) -> String {
    match &rule.spec {
        Some(spec) => format!("{}({spec})", rule.tool),
        None => rule.tool.clone(),
    }
}

fn url_pattern_spelled(text: &str) -> String {
    let Some((scheme, rest)) = text.split_once("://") else { return text.to_string() };
    let mut chars = scheme.chars();
    let scheme_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    if !scheme_ok || rest.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
        return text.to_string();
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, tail) = rest.split_at(end);
    let scheme = match scheme.to_lowercase() {
        lower if lower == "http" => "https".to_string(),
        lower => lower,
    };
    let mut host = host.to_lowercase();
    for port in [":443", ":80"] {
        if let Some(bare) = host.strip_suffix(port) {
            host = bare.to_string();
            break;
        }
    }
    if host.ends_with('.') {
        host.pop();
    } else if let Some((name, port)) = host.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && name.ends_with('.') {
            host = format!("{}:{port}", &name[..name.len() - 1]);
        }
    }
    format!("{scheme}://{host}{tail}")
}

fn browser_url(text: &str) -> String {
    if text.encode_utf16().count() > 2000 {
        return text.to_string();
    }
    let Ok(mut url) = reqwest::Url::parse(text) else { return text.to_string() };
    if url.scheme() == "http" {
        let _ = url.set_scheme("https");
    }
    if let Some(host) = url.host_str().and_then(|host| host.strip_suffix('.')).map(str::to_string) {
        let _ = url.set_host(Some(&host));
    }
    url.to_string()
}

fn artifact_rule<'r>(rules: &'r [Rule], slug: &str, url: &str, read_prompt: Option<&str>) -> Option<&'r Rule> {
    if let Some(prompt) = read_prompt {
        let fetch = json!({"url": url, "prompt": prompt});
        if let Some(rule) = rules.iter().find(|rule| rule.param_matches("WebFetch", &fetch)) {
            return Some(rule);
        }
    }
    let frame = format!("https://{slug}.frame.claudeusercontent.com");
    let mut hosts = vec!["claude.ai".to_string(), format!("{slug}.frame.claudeusercontent.com")];
    if let Some(host) = reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_string)) {
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    for host in &hosts {
        let fetch = json!({"url": format!("https://{host}/")});
        if let Some(rule) = rules.iter().find(|rule| rule.tool == "WebFetch" && rule.spec.is_some() && rule.matches("WebFetch", &fetch)) {
            return Some(rule);
        }
    }
    let candidates = [crate::tools::artifact::artifact_url(slug), frame.clone(), format!("{frame}/"), browser_url(url).trim().to_string()];
    rules.iter().filter(|rule| rule.tool == "Artifact").find(|rule| {
        let Some(spec) = rule.spec.as_deref() else { return false };
        let Some(colon) = spec.find(':').filter(|colon| *colon > 0) else { return false };
        let (key, value) = (spec[..colon].trim(), spec[colon + 1..].trim());
        if key != "url" || value.is_empty() {
            return false;
        }
        let named = browser_url(value.strip_suffix('*').unwrap_or(value));
        if crate::tools::artifact::slug_of(&named).as_deref() == Some(slug) {
            return true;
        }
        [value.to_string(), url_pattern_spelled(value)].iter().any(|pattern| candidates.iter().any(|candidate| glob_matches(pattern, candidate)))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BashEffect {
    ReadOnly,
    Write { verb: String, path: String, redirect: bool },
    Refuse { message: Cow<'static, str>, reason: Option<Cow<'static, str>> },
    MultipleCd,
    CdBlocked { target: String },
    ReadBlocked { message: String },
    Subcommands { labels: Vec<String> },
    Background,
    Unknown,
}

const NESTED_MSG: &str = "A nested command in this command can't be checked before it runs";
const QUOTED_MSG: &str = "Quoted text in this command can't be checked before it runs";
const UNANALYZABLE_MSG: &str = "This command can't be checked before it runs";
const PROC_SUB_MSG: &str = "A command used as a file in this command can't be checked before it runs";
const GROUP_MSG: &str =
    "A group in braces or double parentheses in this command can't be checked before it runs";
const LIST_MSG: &str = "A list of values in this command can't be checked before it runs";
const CASE_MSG: &str = "A case statement in this command can't be checked before it runs";
const FUNCTION_MSG: &str =
    "A function definition in this command can't be checked before it runs";
const SHELL_OPS_MSG: &str =
    "This command uses shell operators that require approval for safety";
const BACKGROUND_MSG: &str = "This command uses the `&` background operator, which defers execution past approval-time safety checks. Approve only if you trust it.";
pub(crate) const UNFINISHED_CHECK_MSG: &str = "The permission check for this command did not finish, so its safety checks did not run.";
const HEREDOC_MSG: &str = "A file redirect in this command can't be checked before it runs";
const HEREDOC_EXPANSION_MSG: &str =
    "Heredoc with unquoted delimiter undergoes shell expansion";
const HEREDOC_TAIL_MSG: &str =
    "Text after the heredoc start on the same line cannot be statically analyzed";
const PIPELINE_MSG: &str = "A pipeline in this command can't be checked before it runs";
const PAREN_GROUP_MSG: &str =
    "A group in parentheses in this command can't be checked before it runs";
const GLUED_PAREN_MSG: &str = "`(…)` group directly follows a statement or word on the same line — bash rejects the line, but zsh reads the glued `(…)` as a glob-group word and expands what follows it";
const TRAILING_INPUT_MSG: &str = "Parser did not consume trailing input";
const SKIPPED_INPUT_MSG: &str = "Parser skipped input between top-level statements";
const BACKSLASH_WS_MSG: &str = "Contains backslash-escaped whitespace";
const RM_UNCHECKED_MSG: &str = "This command could not be checked for dangerous rm operations: the shell may read it differently than it was parsed. This requires explicit approval.";
const RM_UNCHECKED_REASON: &str = "Dangerous rm operation not ruled out — the shell may read this command differently than it was parsed";
const ORG_ASK_CEILING_REASON: &str = "Your organization requires approval for this tool";
/// An analyzer refusal from the dangerous-removal checks (or a check that
/// did not finish): a safety check only a person may answer.
fn safety_refusal(message: &str) -> bool {
    message.starts_with("Dangerous ") || message == RM_UNCHECKED_MSG || message == UNFINISHED_CHECK_MSG
}

const VAR_MSG: &str = "A variable in this command can't be checked before it runs";
const VAR_ASSIGNMENTS_MSG: &str =
    "Variable assignments in this command can't be checked before it runs";
const VAR_BRACE_MSG: &str = "A variable in braces in this command can't be checked before it runs";
const BRACE_EXP_MSG: &str = "Brace expansion";
const ZSH_EQ_MSG: &str = "Contains zsh =cmd equals expansion";
const TILDE_MSG: &str = "Tilde expansion variants (~user, ~+, ~-) in paths require manual approval";
const SHELL_EXP_MSG: &str = "Shell expansion syntax in paths requires manual approval";
const TRAVERSAL_MSG: &str = "Path contains '..' traversal after a directory segment, which may follow a symlink outside the working directory";
const BRACE_CHARS_MSG: &str =
    "Brace characters in write target require manual approval \u{2014} bash may brace-expand to paths outside the working directory";
const GLOB_MSG: &str =
    "Glob patterns are not allowed in write operations. Please specify an exact file path.";
const REDIR_CONCAT_MSG: &str =
    "Redirect target concatenation contains $/` \u{2014} unanalyzable gap or substitution";
const REDIR_RUNTIME_MSG: &str =
    "Redirect target contains $(cmd) output \u{2014} path is runtime-determined";

fn write_target_runtime_msg(cmd: &str) -> String {
    format!(
        "{cmd} target contains command-substitution or untracked-variable output \u{2014} \
         the path is runtime-determined and cannot be validated"
    )
}

fn write_target_reason(message: &str) -> Option<String> {
    if message == CD_ARGS_MSG {
        return Some(CD_ARGS_REASON.to_string());
    }
    if message.ends_with("can bypass path validation.") {
        let cmd = message.split(' ').next()?;
        return Some(flags_reason(cmd));
    }
    let cmd = message.strip_suffix(
        " target contains command-substitution or untracked-variable output \u{2014} \
         the path is runtime-determined and cannot be validated",
    )?;
    Some(format!("{cmd} path argument is runtime-determined"))
}
pub(crate) const TCP_MSG: &str = "Redirect involving /dev/tcp or /dev/udp opens a network connection";
pub(crate) const CD_ARGS_MSG: &str = "cd with two or more directory arguments requires manual approval. zsh's \"cd OLD NEW\" form substitutes OLD\u{2192}NEW in $PWD, producing a target path that cannot be statically validated.";
pub(crate) const CD_ARGS_REASON: &str = "cd with two or more directory arguments";
pub(crate) const CD_REDIRECT_MSG: &str = "Commands that change directories and write via output redirection require explicit approval to ensure paths are evaluated correctly. For security, Claude Code cannot automatically determine the final working directory when 'cd' is used in compound commands.";
pub(crate) const CD_REDIRECT_REASON: &str = "Compound command contains cd with output redirection - manual approval required to prevent path resolution bypass";

pub(crate) fn flags_msg(cmd: &str) -> String {
    format!("{cmd} with flags requires manual approval to ensure path safety. For security, Claude Code cannot automatically validate {cmd} commands that use flags, as some flags like --target-directory=PATH can bypass path validation.")
}

pub(crate) fn flags_reason(cmd: &str) -> String {
    format!("{cmd} command with flags requires manual approval")
}

fn path_layer_refusal(words: &[String], text: &str) -> Option<String> {
    thread_local! { static TCP: regex::Regex = regex::Regex::new(r"(?:^|[\s0-9&])(?:[<>]{1,2}&?|&>>?)\s*/dev/(?:tcp|udp)/").unwrap(); }
    if TCP.with(|re| re.is_match(text)) {
        return Some(TCP_MSG.to_string());
    }
    let peeled = crate::bash_ast::readonly::gz(words);
    let name = crate::bash_ast::paths::command_name(peeled.first()?)?;
    let args = &peeled[1..];
    if name == "cd" && !crate::bash_ast::paths::cd_arity_ok(args) {
        return Some(CD_ARGS_MSG.to_string());
    }
    let home = home_dir().display().to_string();
    if let Some((reason, _, _)) = crate::bash_ast::paths::operand_refusal(&peeled, &home) {
        return Some(reason.to_string());
    }
    if (name == "cp" || name == "mv") && !crate::bash_ast::paths::flags_free(args) {
        return Some(flags_msg(&name));
    }
    crate::bash_ast::paths::link_operand_refusal(&peeled, &home).map(str::to_string)
}

const MULTI_CD_MSG: &str = "Multiple directory changes in one command require approval for clarity";
const CD_WRITE_MSG: &str = "Commands that change directories and perform write operations require explicit approval to ensure paths are evaluated correctly. For security, Claude Code cannot automatically determine the final working directory when 'cd' is used in compound commands.";
pub const CD_WRITE_REASON: &str =
    "Compound command contains cd with write operation - manual approval required to prevent path resolution bypass";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteCtx {
    Bare,
    Single,
    Double,
}

#[derive(Debug, Clone)]
struct Word {
    parts: Vec<(String, QuoteCtx)>,
}

impl Word {
    fn text(&self) -> String {
        self.parts.iter().map(|(text, _)| text.as_str()).collect()
    }

    fn expanding_text(&self) -> String {
        self.parts
            .iter()
            .filter(|(_, ctx)| *ctx != QuoteCtx::Single)
            .map(|(text, _)| text.as_str())
            .collect()
    }

    fn is_bare(&self) -> bool {
        self.parts.iter().all(|(_, ctx)| *ctx == QuoteCtx::Bare)
    }
}

fn literal_word(text: &str) -> Word {
    Word { parts: vec![(text.to_string(), QuoteCtx::Bare)] }
}

fn push_word_char(parts: &mut Vec<(String, QuoteCtx)>, c: char, ctx: QuoteCtx) {
    if let Some((text, part_ctx)) = parts.last_mut() {
        if *part_ctx == ctx {
            text.push(c);
            return;
        }
    }
    parts.push((c.to_string(), ctx));
}

fn analyze_tokens(segment: &str) -> Vec<Word> {
    let mut out = Vec::new();
    let mut cur: Vec<(String, QuoteCtx)> = Vec::new();
    let mut ctx = QuoteCtx::Bare;
    let mut chars = segment.chars().peekable();
    while let Some(c) = chars.next() {
        match ctx {
            QuoteCtx::Single => {
                if c == '\'' {
                    ctx = QuoteCtx::Bare;
                } else {
                    push_word_char(&mut cur, c, ctx);
                }
            }
            QuoteCtx::Double => {
                if c == '"' {
                    ctx = QuoteCtx::Bare;
                } else {
                    push_word_char(&mut cur, c, ctx);
                }
            }
            QuoteCtx::Bare => match c {
                '\'' => ctx = QuoteCtx::Single,
                '"' => ctx = QuoteCtx::Double,
                ' ' | '\t' => {
                    if !cur.is_empty() {
                        out.push(Word { parts: std::mem::take(&mut cur) });
                    }
                }
                '>' => {
                    if !cur.is_empty() {
                        out.push(Word { parts: std::mem::take(&mut cur) });
                    }
                    if chars.peek() == Some(&'>') {
                        chars.next();
                        out.push(literal_word(">>"));
                    } else {
                        out.push(literal_word(">"));
                    }
                }
                _ => push_word_char(&mut cur, c, ctx),
            },
        }
    }
    if !cur.is_empty() {
        out.push(Word { parts: cur });
    }
    out
}

#[derive(Clone)]
struct Segment {
    text: String,
    raw: String,
    label: String,
    piped: bool,
    closed_bracket: bool,
    after_separator: bool,
    statement_start: bool,
    group: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sep {
    Semicolon,
    AndOr,
    Pipe,
    Background,
}

impl Sep {
    fn starts_statement(self) -> bool {
        matches!(self, Sep::Semicolon | Sep::Background)
    }
}

fn segment(text: impl Into<String>, piped: bool) -> Segment {
    let text = text.into();
    Segment {
        label: text.clone(),
        raw: text.clone(),
        text,
        piped,
        closed_bracket: false,
        after_separator: false,
        statement_start: false,
        group: 0,
    }
}

fn standalone_segment(text: impl Into<String>) -> Segment {
    let mut seg = segment(text, false);
    seg.statement_start = true;
    seg
}

fn push_segment(
    out: &mut Vec<Segment>,
    text: String,
    piped: bool,
    sep: Option<Sep>,
    closed: bool,
) {
    let mut seg = segment(text, piped);
    seg.after_separator = sep.is_some();
    seg.statement_start = out.is_empty() || sep.map(Sep::starts_statement).unwrap_or(false);
    seg.closed_bracket = closed;
    out.push(seg);
}

fn simple_commands(command: &str) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut next_piped = false;
    let mut pending: Option<Sep> = None;
    let mut double_bracket = false;
    let mut single_bracket = false;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            cur.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        if double_bracket {
            cur.push(c);
            if c == '\'' || c == '"' {
                quote = Some(c);
            } else if c == ']' && chars.peek() == Some(&']') {
                cur.push(chars.next().unwrap());
                double_bracket = false;
                push_segment(&mut out, std::mem::take(&mut cur), next_piped, pending, true);
                next_piped = false;
                pending = None;
            }
            continue;
        }
        if c == '\\' && chars.peek() == Some(&'\n') {
            // A line continuation joins the two lines into one command.
            chars.next();
            continue;
        }
        if c == '[' && chars.peek() == Some(&'[') && cur.trim().is_empty() {
            cur.push(c);
            cur.push(chars.next().unwrap());
            double_bracket = true;
            continue;
        }
        if c == '['
            && chars.peek() != Some(&'[')
            && cur.trim().is_empty()
            && matches!(chars.peek(), Some(' ') | Some('\t'))
        {
            cur.push(c);
            single_bracket = true;
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                cur.push(c);
            }
            '\n' | ';' => {
                push_segment(
                    &mut out,
                    std::mem::take(&mut cur),
                    next_piped,
                    pending,
                    false,
                );
                next_piped = false;
                pending = Some(Sep::Semicolon);
                single_bracket = false;
            }
            // The test builtins read to their own terminator; a word after it
            // is a command of its own.
            ']' if single_bracket
                && chars.peek().map_or(true, |next| next.is_whitespace()) =>
            {
                cur.push(c);
                push_segment(&mut out, std::mem::take(&mut cur), next_piped, pending, true);
                next_piped = false;
                pending = None;
                single_bracket = false;
            }
            '|' => {
                let piped = !matches!(chars.peek(), Some('|'));
                if matches!(chars.peek(), Some('|') | Some('&')) {
                    chars.next();
                }
                push_segment(
                    &mut out,
                    std::mem::take(&mut cur),
                    next_piped,
                    pending,
                    false,
                );
                next_piped = piped;
                pending = Some(Sep::Pipe);
                single_bracket = false;
            }
            '&' if chars.peek() == Some(&'&') => {
                chars.next();
                push_segment(
                    &mut out,
                    std::mem::take(&mut cur),
                    next_piped,
                    pending,
                    false,
                );
                next_piped = false;
                pending = Some(Sep::AndOr);
                single_bracket = false;
            }
            // A lone `&` ends its command; inside a word it is part of a
            // redirection (`2>&1`, `&>file`).
            '&' if matches!(
                chars.peek().copied(),
                None | Some(' ') | Some('\t') | Some('\n') | Some(';') | Some(')') | Some('}')
            ) =>
            {
                push_segment(
                    &mut out,
                    std::mem::take(&mut cur),
                    next_piped,
                    pending,
                    false,
                );
                next_piped = false;
                pending = Some(Sep::Background);
                single_bracket = false;
            }
            _ => cur.push(c),
        }
    }
    push_segment(&mut out, cur, next_piped, pending, false);
    out
}

enum Statement {
    Assign(Vec<(String, Option<String>)>),
    Export(Vec<(String, Option<String>)>),
    Unset(Vec<String>),
    Command,
}

enum PreparedVars {
    Refuse(&'static str),
    Ready { segments: Vec<Segment>, prologue: usize },
}

fn prepare_variables(segments: &[Segment]) -> PreparedVars {
    let mut env: HashMap<String, Option<String>> = HashMap::new();
    let mut kept: Vec<Segment> = Vec::new();
    let mut prologue = 0usize;
    let mut in_prologue = true;
    for segment in segments {
        if segment.text.trim().is_empty() {
            continue;
        }
        let statement = parse_statement(&segment.text, &env);
        if in_prologue {
            match &statement {
                Statement::Assign(assigns) => {
                    if assigns.len() > 1 {
                        return PreparedVars::Refuse(VAR_ASSIGNMENTS_MSG);
                    }
                    apply_prologue(assigns, &mut env);
                    prologue += 1;
                    continue;
                }
                Statement::Export(assigns) => {
                    apply_prologue(assigns, &mut env);
                    prologue += 1;
                    let substituted = substitute_vars(&segment.text, &env);
                    kept.push(Segment {
                        text: substituted.text,
                        label: substituted.label,
                        ..(*segment).clone()
                    });
                    continue;
                }
                Statement::Unset(_) | Statement::Command => in_prologue = false,
            }
        }
        let substituted = substitute_vars(&segment.text, &env);
        match statement {
            Statement::Assign(assigns) => {
                if assigns.len() > 1 {
                    return PreparedVars::Refuse(VAR_ASSIGNMENTS_MSG);
                }
                // An assignment after the leading run changes a value the
                // analyzer already reported, so the name stops being known.
                for (name, _) in assigns {
                    env.insert(name, None);
                }
            }
            Statement::Export(assigns) => {
                for (name, _) in assigns {
                    env.insert(name, None);
                }
                kept.push(Segment {
                    text: substituted.text,
                    label: substituted.label,
                    ..(*segment).clone()
                });
            }
            Statement::Unset(names) => {
                for name in names {
                    env.insert(name, None);
                }
                kept.push(Segment {
                    text: substituted.text,
                    label: substituted.label,
                    ..(*segment).clone()
                });
            }
            Statement::Command => {
                kept.push(Segment {
                    text: substituted.text,
                    label: substituted.label,
                    ..(*segment).clone()
                });
            }
        }
    }
    PreparedVars::Ready { segments: kept, prologue }
}

fn apply_prologue(assigns: &[(String, Option<String>)], env: &mut HashMap<String, Option<String>>) {
    for (name, value) in assigns {
        match (env.get(name), value) {
            (Some(Some(old)), Some(new)) if old == new => {}
            (Some(_), _) => {
                env.insert(name.clone(), None);
            }
            (None, value) => {
                env.insert(name.clone(), value.clone());
            }
        }
    }
}

fn parse_statement(text: &str, env: &HashMap<String, Option<String>>) -> Statement {
    let words = analyze_tokens(text);
    if words.is_empty() || words.iter().any(|w| w.text() == ">" || w.text() == ">>") {
        return Statement::Command;
    }
    if words[0].text() == "export" && words.len() > 1 {
        let mut assigns = Vec::new();
        for word in &words[1..] {
            match word_assignment(word, env) {
                Some(assign) => assigns.push(assign),
                None => return Statement::Command,
            }
        }
        return Statement::Export(assigns);
    }
    if words[0].text() == "unset" && words.len() > 1 {
        let mut names = Vec::new();
        for word in &words[1..] {
            let name = word.text();
            if !is_valid_name(&name) {
                return Statement::Command;
            }
            names.push(name);
        }
        return Statement::Unset(names);
    }
    let mut assigns = Vec::new();
    for word in &words {
        match word_assignment(word, env) {
            Some(assign) => assigns.push(assign),
            None => return Statement::Command,
        }
    }
    Statement::Assign(assigns)
}

fn word_assignment(
    word: &Word,
    env: &HashMap<String, Option<String>>,
) -> Option<(String, Option<String>)> {
    let text = word.text();
    let eq = text.find('=')?;
    let name = &text[..eq];
    if !is_valid_name(name) {
        return None;
    }
    let value = if word.parts.len() == 1 && !text[eq + 1..].contains(SUB_OPEN) {
        resolve_value(&text[eq + 1..], env)
    } else {
        None
    };
    Some((name.to_string(), value))
}

fn resolve_value(raw: &str, env: &HashMap<String, Option<String>>) -> Option<String> {
    // A value the analyzer only knows by the marker (an arithmetic expansion)
    // is not one it can follow.
    if raw.is_empty() || raw.contains(TRACKED_MARKER) {
        return None;
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            if home_at(&chars, i) {
                out.push_str(&home_dir().display().to_string());
                i += 5;
                continue;
            }
            let mut j = i + 1;
            let mut name = String::new();
            while j < chars.len() && is_name_char(chars[j]) {
                name.push(chars[j]);
                j += 1;
            }
            if name.is_empty() {
                return None;
            }
            match env.get(&name) {
                Some(Some(value)) => out.push_str(value),
                _ => return None,
            }
            i = j;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    Some(out)
}

fn home_at(chars: &[char], i: usize) -> bool {
    chars.get(i + 1) == Some(&'H')
        && chars.get(i + 2) == Some(&'O')
        && chars.get(i + 3) == Some(&'M')
        && chars.get(i + 4) == Some(&'E')
        && chars.get(i + 5).is_none_or(|c| !is_name_char(*c))
}

struct Substituted {
    text: String,
    label: String,
}

fn substitute_vars(text: &str, env: &HashMap<String, Option<String>>) -> Substituted {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut label = String::new();
    // The word being read, its label form with quotes dropped, and whether a
    // substitution went into it.
    let mut word = String::new();
    let mut bare = String::new();
    let mut changed = false;
    let mut single = false;
    let mut i = 0;
    let flush = |out: &mut String,
                 label: &mut String,
                 word: &mut String,
                 bare: &mut String,
                 changed: &mut bool| {
        out.push_str(word);
        label.push_str(if *changed { bare } else { word });
        word.clear();
        bare.clear();
        *changed = false;
    };
    while i < chars.len() {
        let c = chars[i];
        if !single && (c == ' ' || c == '\t' || c == '\n') {
            flush(&mut out, &mut label, &mut word, &mut bare, &mut changed);
            out.push(c);
            label.push(c);
            i += 1;
            continue;
        }
        if c == '\'' {
            single = !single;
            word.push(c);
            i += 1;
            continue;
        }
        if !single && c == '$' {
            let mut j = i + 1;
            let mut name = String::new();
            while j < chars.len() && is_name_char(chars[j]) {
                name.push(chars[j]);
                j += 1;
            }
            if !name.is_empty() {
                if let Some(Some(value)) = env.get(&name) {
                    word.push_str(value);
                    bare.push_str(value);
                    changed = true;
                    i = j;
                    continue;
                }
            }
        }
        word.push(c);
        if c != '"' {
            bare.push(c);
        }
        i += 1;
    }
    flush(&mut out, &mut label, &mut word, &mut bare, &mut changed);
    Substituted { text: out, label }
}

fn first_pipe_prefix(command: &str) -> String {
    let mut single = false;
    let mut double = false;
    let mut chars = command.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '|' if !single && !double => {
                if matches!(chars.peek(), Some((_, '|'))) {
                    chars.next();
                    continue;
                }
                return command[..i].trim_end().to_string();
            }
            _ => {}
        }
    }
    command.trim_end().to_string()
}

#[derive(Default)]
struct ShellShape {
    case_stmt: bool,
    function: bool,
    proc_sub: bool,
    array: bool,
    group: bool,
    for_stmt: bool,
    counting_for: bool,
    subshell: bool,
    background: bool,
}

fn is_valid_name(text: &str) -> bool {
    let mut chars = text.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

struct ShapeScan {
    shape: ShellShape,
    word: String,
    at_start: bool,
    for_pending: bool,
}

impl ShapeScan {
    fn flush(&mut self) {
        let text = std::mem::take(&mut self.word);
        if text.is_empty() {
            return;
        }
        if self.at_start {
            match text.as_str() {
                "case" => self.shape.case_stmt = true,
                "for" | "select" => {
                    self.shape.for_stmt = true;
                    self.for_pending = text == "for";
                }
                "function" => self.shape.function = true,
                // These reintroduce a command position without ending the
                // construct.
                "then" | "do" | "else" | "elif" => return,
                _ => {}
            }
            self.at_start = false;
        } else {
            self.for_pending = false;
        }
    }
}

fn shell_shape(command: &str) -> ShellShape {
    let chars: Vec<char> = command.chars().collect();
    let mut scan = ShapeScan {
        shape: ShellShape::default(),
        word: String::new(),
        at_start: true,
        for_pending: false,
    };
    let mut single = false;
    let mut double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let prev = if i == 0 { None } else { Some(chars[i - 1]) };
        let next = chars.get(i + 1).copied();
        if single {
            if c == '\'' {
                single = false;
            }
            i += 1;
            continue;
        }
        if double {
            if c == '\\' {
                i += 2;
                continue;
            }
            if c == '"' {
                double = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\\' => i += 2,
            // Quotes make the run literal text, never a reserved word.
            '\'' => {
                single = true;
                scan.word.push('\u{1}');
                i += 1;
            }
            '"' => {
                double = true;
                scan.word.push('\u{1}');
                i += 1;
            }
            ' ' | '\t' | '\r' => {
                scan.flush();
                i += 1;
            }
            '\n' | ';' => {
                scan.flush();
                scan.at_start = true;
                i += 1;
            }
            '&' => {
                if next == Some('&') {
                    scan.flush();
                    scan.at_start = true;
                    i += 2;
                } else if next == Some('>') {
                    scan.flush();
                    i += 2;
                } else if matches!(
                    next,
                    None | Some(' ') | Some('\t') | Some('\n') | Some(';') | Some(')') | Some('}')
                ) && !matches!(prev, Some('<') | Some('>') | Some('|') | Some('&'))
                {
                    scan.flush();
                    scan.shape.background = true;
                    scan.at_start = true;
                    i += 1;
                } else {
                    scan.word.push(c);
                    i += 1;
                }
            }
            '|' => {
                scan.flush();
                if matches!(next, Some('|') | Some('&')) {
                    i += 2;
                } else {
                    i += 1;
                }
                scan.at_start = true;
            }
            '(' => {
                if prev == Some('$') {
                    scan.word.push('\u{1}');
                    i += 1;
                    continue;
                }
                if next == Some('(') && scan.word.is_empty() {
                    if scan.for_pending {
                        scan.shape.counting_for = true;
                    } else {
                        scan.shape.group = true;
                    }
                    scan.for_pending = false;
                    i += 2;
                    scan.at_start = true;
                    continue;
                }
                let word = std::mem::take(&mut scan.word);
                let redirect_prefix = word
                    .chars()
                    .all(|c| c == '<' || c == '>' || c.is_ascii_digit());
                if matches!(prev, Some('<') | Some('>')) && redirect_prefix {
                    // `cat <(ls)` feeds the command's output in as a file.
                    scan.shape.proc_sub = true;
                } else if word.ends_with('=') && {
                    let name = word.trim_end_matches('=').trim_end_matches('+');
                    is_valid_name(name)
                } {
                    scan.shape.array = true;
                } else if is_valid_name(&word) {
                    scan.shape.function = true;
                } else {
                    scan.shape.subshell = true;
                }
                scan.at_start = true;
                i += 1;
            }
            ')' => {
                scan.flush();
                i += 1;
            }
            '{' => {
                // Only a brace that stands on its own opens a command group;
                // `${X}` and `a{b,c}` are words.
                if scan.word.is_empty()
                    && prev != Some('$')
                    && matches!(next, None | Some(' ') | Some('\t') | Some('\n') | Some(';'))
                {
                    scan.shape.group = true;
                }
                scan.flush();
                scan.at_start = true;
                i += 1;
            }
            '}' => {
                scan.flush();
                i += 1;
            }
            _ => {
                scan.word.push(c);
                i += 1;
            }
        }
    }
    scan.flush();
    scan.shape
}

fn skip_words(text: &str, n: usize) -> &str {
    let mut quote: Option<char> = None;
    let mut in_word = false;
    let mut seen = 0;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' && q == '"' {
                chars.next();
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c.is_whitespace() {
            if in_word {
                in_word = false;
                seen += 1;
                if seen == n {
                    return text[at..].trim_start();
                }
            }
            continue;
        }
        in_word = true;
        match c {
            '\'' | '"' => quote = Some(c),
            '\\' => {
                chars.next();
            }
            _ => {}
        }
    }
    ""
}

fn strip_shell_keywords(segment: &str) -> &str {
    let mut text = segment.trim();
    loop {
        let end = text.find(|c: char| c.is_whitespace()).unwrap_or(text.len());
        if matches!(
            &text[..end],
            "if" | "then" | "elif" | "else" | "fi" | "while" | "until" | "do" | "done" | "!"
                | "{" | "}"
        ) {
            text = text[end..].trim_start();
        } else {
            return text;
        }
    }
}

const PARSE_ERROR_MSG: &str = "Parse error";
const EMPTY_BACKTICK_MSG: &str = "empty backtick substitution \u{2014} bash joins the \
                                  surrounding words, so the parsed command boundaries cannot \
                                  be trusted";
const FOR_LOOP_MSG: &str = "A for or select loop in this command can't be checked before it runs";
const COUNTING_FOR_MSG: &str = "A counting for loop in this command can't be checked before it runs";
const SELECT_MSG: &str = "select statement reads stdin into $REPLY; cannot statically model";

#[derive(Clone, Copy)]
enum BlockFrame {
    If { group: usize },
    Loop { body: bool, requires_do: bool, group: usize },
}

impl BlockFrame {
    fn group(self) -> usize {
        match self {
            BlockFrame::If { group } => group,
            BlockFrame::Loop { group, .. } => group,
        }
    }
}

fn split_first_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    match text.find(|c: char| c.is_whitespace()) {
        Some(end) => (&text[..end], text[end..].trim_start()),
        None => (text, ""),
    }
}

fn expand_blocks(segments: Vec<Segment>) -> Result<(Vec<Segment>, bool), &'static str> {
    let mut out: Vec<Segment> = Vec::new();
    let mut frames: Vec<BlockFrame> = Vec::new();
    let mut has_for_loop = false;
    let mut next_group = 1usize;
    for seg in segments {
        let mut text = seg.text.trim().to_string();
        let mut label = seg.label.trim().to_string();
        let mut consumed = false;
        loop {
            let (word, rest) = split_first_word(&text);
            match word {
                "" => break,
                "if" => {
                    frames.push(BlockFrame::If { group: next_group });
                    next_group += 1;
                }
                "then" | "else" | "elif" => {
                    if !matches!(frames.last(), Some(BlockFrame::If { .. })) {
                        return Err(PARSE_ERROR_MSG);
                    }
                }
                "fi" => {
                    if !matches!(frames.pop(), Some(BlockFrame::If { .. })) {
                        return Err(PARSE_ERROR_MSG);
                    }
                }
                "while" | "until" => {
                    frames.push(BlockFrame::Loop {
                        body: false,
                        requires_do: false,
                        group: next_group,
                    });
                    next_group += 1;
                }
                "for" | "select" => {
                    if rest.is_empty() {
                        return Err(PARSE_ERROR_MSG);
                    }
                    if rest.starts_with("((") {
                        return Err(COUNTING_FOR_MSG);
                    }
                    let (name, list) = split_first_word(rest);
                    if !is_valid_name(name) {
                        return Err(PARSE_ERROR_MSG);
                    }
                    if word == "select" {
                        return Err(SELECT_MSG);
                    }
                    // The head is not a part of the command, but its words are
                    // still read: a variable in the list is as unchecked here
                    // as it would be anywhere else.
                    if let Some(message) = expansion_refusal(list) {
                        return Err(message);
                    }
                    frames.push(BlockFrame::Loop {
                        body: false,
                        requires_do: true,
                        group: next_group,
                    });
                    next_group += 1;
                    has_for_loop = true;
                    text = String::new();
                    label = String::new();
                    consumed = true;
                    break;
                }
                "do" => match frames.last_mut() {
                    Some(BlockFrame::Loop { body, .. }) => *body = true,
                    _ => return Err(PARSE_ERROR_MSG),
                },
                "done" => match frames.pop() {
                    Some(BlockFrame::Loop { body: true, .. }) => {}
                    _ => return Err(PARSE_ERROR_MSG),
                },
                "esac" => return Err(PARSE_ERROR_MSG),
                // `!` stays in the text: it decides whether a redirect belongs
                // to a `[` test or to the negation.
                "{" | "}" => {}
                _ => break,
            }
            text = rest.to_string();
            label = split_first_word(&label).1.to_string();
            consumed = true;
        }
        if text.is_empty() {
            continue;
        }
        let group = frames.last().map(|frame| frame.group()).unwrap_or(0);
        if consumed {
            out.push(Segment {
                text: text.clone(),
                raw: text.clone(),
                label,
                group,
                ..seg
            });
        } else {
            out.push(Segment { group, ..seg });
        }
    }
    for frame in frames.iter().rev() {
        if let BlockFrame::Loop { body: false, requires_do: true, .. } = frame {
            return Err(FOR_LOOP_MSG);
        }
    }
    Ok((out, has_for_loop))
}

fn is_numeric_literal(text: &str) -> bool {
    if !text.is_empty() && text.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit());
    }
    if let Some((base, digits)) = text.split_once('#') {
        return !base.is_empty()
            && base.chars().all(|c| c.is_ascii_digit())
            && !digits.is_empty()
            && digits.chars().all(|c| c.is_ascii_alphanumeric());
    }
    false
}

fn literal_arithmetic(content: &str) -> bool {
    let mut run = String::new();
    for c in content.chars() {
        if c.is_ascii_alphanumeric() || c == '#' || c == '_' {
            run.push(c);
            continue;
        }
        if !run.is_empty() && !is_numeric_literal(&run) {
            return false;
        }
        run.clear();
        if !"+-*/%^&|~!<>=?:(), \t\n\r".contains(c) {
            return false;
        }
    }
    run.is_empty() || is_numeric_literal(&run)
}

const TRACKED_MARKER: &str = "__TRACKED_VAR__";

const REDIR_ARITH_MARKER: &str = "__ARITH_TARGET__";

fn mask_literal_arithmetic(command: &str) -> String {
    let chars: Vec<char> = command.chars().collect();
    let mut out = String::with_capacity(command.len());
    let mut single = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            out.push(c);
            if c == '\'' {
                single = false;
            }
            i += 1;
            continue;
        }
        if c == '\'' {
            single = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '$' && chars.get(i + 1) == Some(&'(') && chars.get(i + 2) == Some(&'(') {
            let mut depth = 2usize;
            let mut j = i + 3;
            while j < chars.len() && depth > 0 {
                match chars[j] {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 {
                let content: String = chars[i + 3..j - 2].iter().collect();
                if literal_arithmetic(&content) {
                    if in_write_redirect_target(&chars, i) {
                        out.push_str(REDIR_ARITH_MARKER);
                    } else {
                        out.push_str(TRACKED_MARKER);
                    }
                    i = j;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

fn in_write_redirect_target(chars: &[char], at: usize) -> bool {
    let boundary = |c: char| c.is_whitespace() || ";|&<>()".contains(c);
    let mut start = at;
    while start > 0 && !boundary(chars[start - 1]) {
        start -= 1;
    }
    if chars[start..at].contains(&'>') {
        return true;
    }
    let mut before = start;
    while before > 0 && chars[before - 1].is_whitespace() {
        before -= 1;
    }
    if before == 0 {
        return false;
    }
    // The operator itself, possibly with its fd (`>`, `2>`, `&>`).
    let mut op = before - 1;
    while op > 0 && !boundary(chars[op - 1]) {
        op -= 1;
    }
    chars[op..before].contains(&'>')
}

fn arithmetic_refusal(command: &str) -> Option<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut single = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            if c == '\'' {
                single = false;
            }
            i += 1;
            continue;
        }
        if c == '\'' {
            single = true;
            i += 1;
            continue;
        }
        if c == '$' && chars.get(i + 1) == Some(&'(') && chars.get(i + 2) == Some(&'(') {
            let mut depth = 2usize;
            let mut j = i + 3;
            while j < chars.len() && depth > 0 {
                match chars[j] {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 {
                let content: String = chars[i + 3..j - 2].iter().collect();
                return Some(format!(
                    "Arithmetic expansion references variable or non-literal: {}",
                    first_identifier(&content)
                ));
            }
        }
        i += 1;
    }
    None
}

fn first_identifier(content: &str) -> String {
    let mut run = String::new();
    for c in content.chars() {
        if is_name_char(c) {
            run.push(c);
            continue;
        }
        if !run.is_empty() && !is_numeric_literal(&run) {
            return run;
        }
        run.clear();
    }
    if !run.is_empty() && !is_numeric_literal(&run) {
        return run;
    }
    content.trim().to_string()
}

fn unanalyzable(command: &str) -> Option<&'static str> {
    let mut single = false;
    let mut double = false;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        if single {
            if c == '\'' {
                single = false;
            }
            continue;
        }
        match c {
            '\'' if !double => single = true,
            '"' => double = !double,
            '`' => return Some(NESTED_MSG),
            '$' if chars.peek() == Some(&'(') => return Some(NESTED_MSG),
            // Bodies are blanked before the analyzer reads the command and the
            // here-string is not a file. Only the delimiter word is left.
            '<' if !double && chars.peek() == Some(&'<') => {
                while let Some(&next) = chars.peek() {
                    if next.is_whitespace() || next == ';' || next == '|' || next == '&' {
                        break;
                    }
                    if next == '<' || next == '>' {
                        chars.next();
                        continue;
                    }
                    chars.next();
                }
            }
            _ => {}
        }
    }
    None
}

const P_REDIRECT: u8 = 88;
const P_PIPELINE: u8 = 87;
const P_TAIL: u8 = 80;
const P_TRAILING: u8 = 70;
const P_GLUED: u8 = 60;
const P_PAREN_GROUP: u8 = 50;
const P_EXPANSION: u8 = 40;
const P_PARSE: u8 = 30;
const P_SKIPPED: u8 = 20;

#[derive(Default)]
struct ParseFindings {
    best: Option<(u8, &'static str)>,
}

impl ParseFindings {
    fn note(&mut self, priority: u8, message: &'static str) {
        if self.best.map_or(true, |(current, _)| priority > current) {
            self.best = Some((priority, message));
        }
    }
}

fn empty_backtick(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let mut single = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            if c == '\'' {
                single = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\\' => i += 2,
            '\'' => {
                single = true;
                i += 1;
            }
            '`' => match chars[i + 1..].iter().position(|&x| x == '`') {
                Some(0) => return true,
                Some(offset) => i += offset + 2,
                None => return false,
            },
            _ => i += 1,
        }
    }
    false
}

fn join_line_continuations(command: &str) -> Cow<'_, str> {
    if !command.contains("\\\n") {
        return Cow::Borrowed(command);
    }
    let chars: Vec<char> = command.chars().collect();
    let mut out = String::with_capacity(command.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\'
            && chars.get(i + 1) == Some(&'\n')
            && i > 0
            && matches!(chars[i - 1], ' ' | '\t')
        {
            i += 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    Cow::Owned(out)
}

fn parse_layer(command: &str) -> Option<&'static str> {
    if unterminated_substitution(command) {
        return Some(RM_UNCHECKED_MSG);
    }
    if empty_backtick(command) {
        return Some(EMPTY_BACKTICK_MSG);
    }
    let chars: Vec<char> = command.chars().collect();
    if chars.windows(2).any(|pair| pair[0] == '\\' && pair[1].is_whitespace()) {
        return Some(BACKSLASH_WS_MSG);
    }
    structural_scan(&chars)
}

fn comment_start(chars: &[char], i: usize) -> bool {
    if chars[i] != '#' {
        return false;
    }
    match i.checked_sub(1).and_then(|j| chars.get(j)) {
        None => true,
        Some(c) => c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')'),
    }
}

fn word_before(chars: &[char], at: usize) -> String {
    let mut end = at;
    while end > 0 && chars[end - 1].is_whitespace() {
        end -= 1;
    }
    let mut start = end;
    while start > 0 {
        let c = chars[start - 1];
        if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')') {
            break;
        }
        start -= 1;
    }
    chars[start..end].iter().collect()
}

fn find_group_end(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    let mut single = false;
    let mut double = false;
    let mut escape = false;
    while i < chars.len() {
        let c = chars[i];
        if escape {
            escape = false;
        } else if single {
            if c == '\'' {
                single = false;
            }
        } else if double {
            if c == '\\' {
                escape = true;
            } else if c == '"' {
                double = false;
            }
        } else {
            match c {
                '\'' => single = true,
                '"' => double = true,
                '\\' => escape = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_arithmetic_end(chars: &[char], start: usize) -> Option<usize> {
    let mut i = start + 3;
    let mut single = false;
    let mut double = false;
    let mut escape = false;
    while i < chars.len() {
        let c = chars[i];
        if escape {
            escape = false;
        } else if single {
            if c == '\'' {
                single = false;
            }
        } else if double {
            if c == '\\' {
                escape = true;
            } else if c == '"' {
                double = false;
            }
        } else {
            match c {
                '\'' => single = true,
                '"' => double = true,
                '\\' => escape = true,
                ')' if chars.get(i + 1) == Some(&')') => return Some(i + 2),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

struct Heredoc {
    delimiter: String,
    quoted: bool,
    strip_tabs: bool,
    after_word: usize,
    body_start: usize,
}

fn heredoc_opens(chars: &[char], i: usize) -> bool {
    chars.get(i) == Some(&'<')
        && chars.get(i + 1) == Some(&'<')
        && chars.get(i + 2) != Some(&'<')
        && i.checked_sub(1).and_then(|j| chars.get(j)) != Some(&'<')
}

fn heredoc_at(chars: &[char], start: usize) -> Heredoc {
    let mut i = start + 2;
    let strip_tabs = chars.get(i) == Some(&'-');
    if strip_tabs {
        i += 1;
    }
    while i < chars.len() && matches!(chars[i], ' ' | '\t') {
        i += 1;
    }
    let word_start = i;
    while i < chars.len()
        && !chars[i].is_whitespace()
        && !matches!(chars[i], ';' | '|' | '&' | '<' | '>' | '(' | ')')
    {
        i += 1;
    }
    let delimiter: String = chars[word_start..i].iter().collect();
    let quoted = delimiter.chars().any(|c| matches!(c, '\'' | '"' | '\\'));
    let mut body_start = i;
    while body_start < chars.len() && chars[body_start] != '\n' {
        body_start += 1;
    }
    if body_start < chars.len() {
        body_start += 1;
    }
    Heredoc { delimiter, quoted, strip_tabs, after_word: i, body_start }
}

fn heredoc_body_end(chars: &[char], heredoc: &Heredoc) -> Option<usize> {
    let mut cursor = heredoc.body_start;
    while cursor < chars.len() {
        let mut end = cursor;
        while end < chars.len() && chars[end] != '\n' {
            end += 1;
        }
        let line: String = chars[cursor..end].iter().collect();
        let compared =
            if heredoc.strip_tabs { line.trim_start_matches('\t') } else { line.as_str() };
        if compared == heredoc.delimiter {
            return Some(if end < chars.len() { end + 1 } else { end });
        }
        cursor = if end < chars.len() { end + 1 } else { end };
    }
    None
}

fn body_has_unterminated_substitution(chars: &[char]) -> bool {
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 2,
            '$' if chars.get(i + 1) == Some(&'(') => {
                if chars.get(i + 2) == Some(&'(') {
                    match find_arithmetic_end(chars, i) {
                        Some(end) => i = end,
                        None => return false,
                    }
                } else {
                    match find_group_end(chars, i + 1) {
                        Some(end) => i = end,
                        None => return true,
                    }
                }
            }
            _ => i += 1,
        }
    }
    false
}

fn unterminated_substitution(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0;
    let mut double = false;
    while i < chars.len() {
        let c = chars[i];
        if double {
            match c {
                '\\' => i += 2,
                '"' => {
                    double = false;
                    i += 1;
                }
                '$' if chars.get(i + 1) == Some(&'(') => {
                    if chars.get(i + 2) == Some(&'(') {
                        match find_arithmetic_end(&chars, i) {
                            Some(end) => i = end,
                            None => return false,
                        }
                    } else {
                        match find_group_end(&chars, i + 1) {
                            Some(end) => i = end + 1,
                            None => return true,
                        }
                    }
                }
                _ => i += 1,
            }
            continue;
        }
        match c {
            '\'' => match chars[i + 1..].iter().position(|&x| x == '\'') {
                Some(offset) => i += offset + 2,
                None => return false,
            },
            '"' => {
                double = true;
                i += 1;
            }
            '\\' => i += 2,
            '#' if comment_start(&chars, i) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '`' => match chars[i + 1..].iter().position(|&x| x == '`') {
                Some(offset) => i += offset + 2,
                None => return false,
            },
            '$' if chars.get(i + 1) == Some(&'(') => {
                if chars.get(i + 2) == Some(&'(') {
                    match find_arithmetic_end(&chars, i) {
                        Some(end) => i = end,
                        None => return false,
                    }
                } else {
                    match find_group_end(&chars, i + 1) {
                        Some(end) => i = end + 1,
                        None => return true,
                    }
                }
            }
            '<' if heredoc_opens(&chars, i) => {
                let heredoc = heredoc_at(&chars, i);
                let end = heredoc_body_end(&chars, &heredoc).unwrap_or(chars.len());
                if !heredoc.quoted
                    && body_has_unterminated_substitution(
                        &chars[heredoc.body_start.min(end)..end],
                    )
                {
                    return true;
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    false
}

#[derive(PartialEq, Clone, Copy)]
enum ParseToken {
    None,
    Word,
    And,
    Or,
    Pipe,
}

fn shift_token(last: &mut ParseToken, previous: &mut ParseToken, token: ParseToken) {
    *previous = *last;
    *last = token;
}

fn statement_begins_with_test(chars: &[char], start: usize) -> bool {
    let mut k = start;
    while k < chars.len() && chars[k].is_whitespace() {
        k += 1;
    }
    chars.get(k) == Some(&'[')
        && chars.get(k + 1).map(|c| c.is_whitespace()).unwrap_or(false)
        && chars.get(k + 2) != Some(&'[')
}

fn structural_scan(chars: &[char]) -> Option<&'static str> {
    let mut findings = ParseFindings::default();
    let mut i = 0;
    let mut statement_start = true;
    let mut after_group = false;
    let mut last = ParseToken::None;
    let mut previous = ParseToken::None;
    let mut escaped_input = false;
    let mut statement_begin = 0;
    while i < chars.len() {
        let c = chars[i];
        let was_escaped = std::mem::take(&mut escaped_input);
        if c == '\n' {
            statement_start = true;
            after_group = false;
            i += 1;
            statement_begin = i;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' && comment_start(chars, i) {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        match c {
            '\'' => {
                match chars[i + 1..].iter().position(|&x| x == '\'') {
                    Some(offset) => i += offset + 2,
                    None => break,
                }
                statement_start = false;
                after_group = false;
                shift_token(&mut last, &mut previous, ParseToken::Word);
            }
            '"' => {
                let mut j = i + 1;
                let mut escape = false;
                let mut closed = false;
                while j < chars.len() {
                    let d = chars[j];
                    if escape {
                        escape = false;
                    } else if d == '\\' {
                        escape = true;
                    } else if d == '"' {
                        closed = true;
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                if !closed {
                    findings.note(P_PARSE, PARSE_ERROR_MSG);
                    break;
                }
                i = j;
                statement_start = false;
                after_group = false;
                shift_token(&mut last, &mut previous, ParseToken::Word);
            }
            '`' => {
                match chars[i + 1..].iter().position(|&x| x == '`') {
                    Some(offset) => i += offset + 2,
                    None => {
                        findings.note(P_PARSE, PARSE_ERROR_MSG);
                        break;
                    }
                }
                statement_start = false;
                after_group = false;
                shift_token(&mut last, &mut previous, ParseToken::Word);
            }
            '\\' => {
                if i + 1 >= chars.len() {
                    findings.note(P_PARSE, PARSE_ERROR_MSG);
                }
                escaped_input = true;
                i += 2;
                statement_start = false;
                after_group = false;
                shift_token(&mut last, &mut previous, ParseToken::Word);
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                if chars.get(i + 2) == Some(&'(') {
                    match find_arithmetic_end(chars, i) {
                        Some(end) => i = end,
                        None => {
                            findings.note(P_PARSE, PARSE_ERROR_MSG);
                            break;
                        }
                    }
                } else {
                    match find_group_end(chars, i + 1) {
                        Some(end) => i = end,
                        None => {
                            findings.note(P_PARSE, PARSE_ERROR_MSG);
                            break;
                        }
                    }
                }
                statement_start = false;
                after_group = false;
                shift_token(&mut last, &mut previous, ParseToken::Word);
            }
            '<' if heredoc_opens(chars, i) => {
                // A `[` test is a command of its own up to its `]`; a heredoc
                // written after it is input the parser never reaches.
                if statement_begins_with_test(chars, statement_begin) {
                    findings.note(P_TRAILING, TRAILING_INPUT_MSG);
                }
                let heredoc = heredoc_at(chars, i);
                let line_end = {
                    let mut k = heredoc.after_word;
                    while k < chars.len() && chars[k] != '\n' {
                        k += 1;
                    }
                    k
                };
                let mut k = heredoc.after_word;
                while k < line_end && chars[k].is_whitespace() {
                    k += 1;
                }
                if k < line_end && !(chars[k] == '#' && comment_start(chars, k)) {
                    let rest: String = chars[k..line_end].iter().collect();
                    if rest.contains("<<") {
                        findings.note(P_TRAILING, TRAILING_INPUT_MSG);
                    } else if rest.contains('>') || rest.contains('<') {
                        findings.note(P_REDIRECT, HEREDOC_MSG);
                    } else if rest.contains('|') {
                        findings.note(P_PIPELINE, PIPELINE_MSG);
                    } else {
                        findings.note(P_TAIL, HEREDOC_TAIL_MSG);
                    }
                }
                if !heredoc.quoted {
                    findings.note(P_EXPANSION, HEREDOC_EXPANSION_MSG);
                }
                i = heredoc_body_end(chars, &heredoc).unwrap_or(chars.len());
                statement_start = false;
                after_group = false;
                shift_token(&mut last, &mut previous, ParseToken::Word);
            }
            '(' => {
                let prev = i.checked_sub(1).and_then(|j| chars.get(j)).copied();
                let next = chars.get(i + 1).copied();
                let close = find_group_end(chars, i);
                let trailing = |findings: &mut ParseFindings| {
                    let rest = chars[i + 1..].iter().any(|c| !c.is_whitespace());
                    if rest {
                        findings.note(P_TRAILING, TRAILING_INPUT_MSG);
                    } else {
                        findings.note(P_PARSE, PARSE_ERROR_MSG);
                    }
                };
                if prev == Some('=') && next == Some('(') {
                    findings.note(P_TRAILING, TRAILING_INPUT_MSG);
                } else if !was_escaped
                    && matches!(prev, Some('$') | Some('<') | Some('>') | Some('='))
                {
                    // A substitution, process substitution or array value.
                } else if next == Some('(') {
                    // `for ((…))` is a counting loop, which the block parser
                    // reports itself; the paren rule must not pre-empt it.
                    if !statement_start && word_before(chars, i) != "for" {
                        findings.note(P_SKIPPED, SKIPPED_INPUT_MSG);
                    }
                } else if statement_start {
                    if close.is_none() {
                        trailing(&mut findings);
                        break;
                    }
                } else {
                    let glued =
                        matches!(prev, Some(p) if !p.is_whitespace()) || after_group;
                    if close.is_none() {
                        trailing(&mut findings);
                        break;
                    }
                    if glued {
                        findings.note(P_GLUED, GLUED_PAREN_MSG);
                    } else {
                        findings.note(P_PAREN_GROUP, PAREN_GROUP_MSG);
                    }
                }
                match close {
                    Some(end) => i = end,
                    None => {
                        i = chars.len();
                        continue;
                    }
                }
                statement_start = false;
                after_group = true;
                shift_token(&mut last, &mut previous, ParseToken::Word);
            }
            ')' => {
                findings.note(P_PARSE, PARSE_ERROR_MSG);
                i += 1;
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    shift_token(&mut last, &mut previous, ParseToken::And);
                    i += 2;
                } else {
                    shift_token(&mut last, &mut previous, ParseToken::Word);
                    i += 1;
                }
                statement_start = true;
                after_group = false;
                statement_begin = i;
            }
            '|' => {
                if chars.get(i + 1) == Some(&'|') {
                    shift_token(&mut last, &mut previous, ParseToken::Or);
                    i += 2;
                } else {
                    shift_token(&mut last, &mut previous, ParseToken::Pipe);
                    i += 1;
                }
                statement_start = true;
                after_group = false;
                statement_begin = i;
            }
            ';' => {
                statement_start = true;
                after_group = false;
                i += 1;
                statement_begin = i;
            }
            _ => {
                statement_start = false;
                after_group = false;
                shift_token(&mut last, &mut previous, ParseToken::Word);
                i += 1;
            }
        }
    }
    if last == ParseToken::And || last == ParseToken::Or {
        findings.note(P_PARSE, PARSE_ERROR_MSG);
    } else if last == ParseToken::Pipe && previous == ParseToken::Pipe {
        findings.note(P_PARSE, PARSE_ERROR_MSG);
    }
    findings.best.map(|(_, message)| message)
}

fn mask_shell_text(command: &str) -> String {
    let chars: Vec<char> = command.chars().collect();
    let mut out = chars.clone();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\'' => match chars[i + 1..].iter().position(|&x| x == '\'') {
                Some(offset) => i += offset + 2,
                None => break,
            },
            '"' => {
                let mut j = i + 1;
                let mut escape = false;
                while j < chars.len() {
                    let d = chars[j];
                    if escape {
                        escape = false;
                    } else if d == '\\' {
                        escape = true;
                    } else if d == '"' {
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                i = j;
            }
            '\\' => i += 2,
            '#' if comment_start(&chars, i) => {
                let mut j = i;
                while j < chars.len() && chars[j] != '\n' {
                    out[j] = ' ';
                    j += 1;
                }
                i = j;
            }
            '<' if heredoc_opens(&chars, i) => {
                let heredoc = heredoc_at(&chars, i);
                let end = heredoc_body_end(&chars, &heredoc).unwrap_or(chars.len());
                let mut j = heredoc.body_start;
                while j < end {
                    if chars[j] != '\n' {
                        out[j] = ' ';
                    }
                    j += 1;
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    out.into_iter().collect()
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

const SUB_OPEN: char = '\u{1}';
const SUB_CLOSE: char = '\u{2}';
const DECLARATION_COMMANDS: &[&str] =
    &["export", "declare", "local", "readonly", "typeset", "private", "float", "integer"];

struct Substitution {
    start: usize,
    end: usize,
    inner: String,
    quoted: bool,
}

enum SubstitutionStep {
    None,
    Refuse(String),
    Danger(Danger),
    Compound(Vec<String>),
    Rewrite { text: String, inners: Vec<String>, originals: Vec<String> },
}

fn chars_of(text: &str) -> Vec<char> {
    text.chars().collect()
}

fn char_slice(chars: &[char], start: usize, end: usize) -> String {
    chars[start..end].iter().collect()
}

fn matching_paren(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut single = false;
    let mut double = false;
    let mut i = open;
    while i < chars.len() {
        let c = chars[i];
        if single {
            if c == '\'' {
                single = false;
            }
        } else if double {
            match c {
                '"' => double = false,
                '\\' => i += 1,
                _ => {}
            }
        } else {
            match c {
                '\'' => single = true,
                '"' => double = true,
                '\\' => i += 1,
                '`' => {
                    while i + 1 < chars.len() && chars[i + 1] != '`' {
                        i += 1;
                    }
                    i += 1;
                }
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_substitutions(command: &str) -> Vec<Substitution> {
    let chars = chars_of(command);
    let mut out = Vec::new();
    let mut single = false;
    let mut double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            if c == '\'' {
                single = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\'' if !double => {
                single = true;
                i += 1;
            }
            '"' => {
                double = !double;
                i += 1;
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                // Arithmetic is masked or refused before this scan.
                if chars.get(i + 2) == Some(&'(') {
                    let mut depth = 0i32;
                    let mut j = i + 1;
                    while j < chars.len() {
                        match chars[j] {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    i = j + 1;
                    continue;
                }
                let end = matching_paren(&chars, i + 1);
                let stop = end.map(|e| e + 1).unwrap_or(chars.len());
                let inner = char_slice(&chars, i + 2, end.unwrap_or(chars.len()));
                out.push(Substitution { start: i, end: stop, inner, quoted: double });
                i = stop;
            }
            '`' => {
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '`' {
                    j += 1;
                }
                let inner = char_slice(&chars, i + 1, j.min(chars.len()));
                let stop = if j < chars.len() { j + 1 } else { chars.len() };
                out.push(Substitution { start: i, end: stop, inner, quoted: double });
                i = stop;
            }
            _ => i += 1,
        }
    }
    out
}

fn word_bounds(chars: &[char], start: usize, end: usize) -> (usize, usize) {
    let is_sep =
        |c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '<' | '>' | '(' | ')');
    let mut left = start;
    while left > 0 && !is_sep(chars[left - 1]) {
        left -= 1;
    }
    let mut right = end;
    while right < chars.len() && !is_sep(chars[right]) {
        right += 1;
    }
    (left, right)
}

fn has_statement_separator(inner: &str) -> bool {
    let chars = chars_of(inner);
    let mut single = false;
    let mut double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            if c == '\'' {
                single = false;
            }
        } else if double {
            if c == '"' {
                double = false;
            }
        } else {
            match c {
                '\'' => single = true,
                '"' => double = true,
                ';' | '\n' => return true,
                '&' if chars.get(i + 1) != Some(&'&') => return true,
                '&' => i += 1,
                _ => {}
            }
        }
        i += 1;
    }
    false
}

fn has_pipeline(inner: &str) -> bool {
    let chars = chars_of(inner);
    let mut single = false;
    let mut double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            if c == '\'' {
                single = false;
            }
        } else if double {
            if c == '"' {
                double = false;
            }
        } else {
            match c {
                '\'' => single = true,
                '"' => double = true,
                '|' if chars.get(i + 1) == Some(&'|') => i += 1,
                '|' => return true,
                _ => {}
            }
        }
        i += 1;
    }
    false
}

fn has_nested_substitution(inner: &str) -> bool {
    let chars = chars_of(inner);
    let mut single = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            if c == '\'' {
                single = false;
            }
        } else {
            match c {
                '\'' => single = true,
                '`' => return true,
                '$' if chars.get(i + 1) == Some(&'(') => return true,
                _ => {}
            }
        }
        i += 1;
    }
    false
}

fn statement_start(chars: &[char], word_start: usize) -> usize {
    let mut start = word_start;
    while start > 0 && !matches!(chars[start - 1], ';' | '\n' | '|' | '&') {
        start -= 1;
    }
    start
}

fn for_word_at(chars: &[char], word_start: usize) -> bool {
    let head = char_slice(chars, statement_start(chars, word_start), word_start);
    let mut tokens = head.split_whitespace();
    let first = tokens.next();
    matches!(first, Some("for") | Some("select")) && head.split_whitespace().any(|t| t == "in")
}

fn declaration_head(chars: &[char], word_start: usize) -> Option<String> {
    let head = char_slice(chars, statement_start(chars, word_start), word_start);
    let name = head.split_whitespace().next()?;
    DECLARATION_COMMANDS.contains(&name).then(|| name.to_string())
}

// ---------------------------------------------------------------------------
// Declaration builtins
//
// `declare`, `typeset`, `local`, `export`, `readonly` and `unset` are read
// before the parser classifies anything else: a flag that changes how an
// assignment is evaluated, or an operand whose text the shell will re-parse,
// refuses the command outright.
// ---------------------------------------------------------------------------

const DECL_NAME_COMMANDS: &[&str] = &["declare", "typeset", "local"];
const VAR_NAME_COMMANDS: &[&str] = &["export", "readonly", "unset"];
const DECL_FLAGS: &[char] = &['n', 'i', 'a', 'A', 'E', 'F', 'L', 'R', 'Z', 'l', 'u'];
const TYPESET_VALUE_FLAGS: &[char] = &['i', 'E', 'F', 'L', 'R', 'Z', 'l', 'u'];
const DECL_FLAG_MSG: &str = "changes assignment semantics (nameref/integer/float/array/width-truncation/case-conversion)";
const TYPESET_FLAG_MSG: &str = "\u{2014} zsh bin_typeset mathevals (-i/-E/-F), width-truncates (-L/-R/-Z), or case-converts (-l/-u) the assigned value";
const DECL_OPERAND_MSG: &str = "is not a plain NAME with an inert value \u{2014} the shell may re-parse it as a subscript, an expanded name or a compound assignment";
const CARRIES_MSG: &str =
    "carries a subscript or escape the shell evaluates \u{2014} the parser read it as literal text";
const NOT_PLAIN_MSG: &str =
    "is not a plain variable name \u{2014} the shell expands or matches it before assigning";
const NON_INERT_OPERAND_MSG: &str =
    "with a flag that changes assignment semantics and an operand it would evaluate";

fn declaration_tokens(text: &str, comments: bool) -> Vec<String> {
    let chars = chars_of(text);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    for c in chars {
        if let Some(q) = quote {
            cur.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '#' if comments && cur.is_empty() && depth == 0 => break,
            '\'' | '"' => {
                quote = Some(c);
                cur.push(c);
            }
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' if depth > 0 => {
                depth -= 1;
                cur.push(c);
            }
            ' ' | '\t' if depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            ';' | '|' | '&' | '>' if depth == 0 => break,
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn without_quotes(text: &str) -> String {
    text.chars().filter(|c| *c != '\'' && *c != '"').collect()
}

fn arithmetic_operand_refusal(name: &str, operand: &str) -> Option<String> {
    let text = without_quotes(operand);
    let (var, value) = text.split_once('=')?;
    if !value.contains("$((") {
        return None;
    }
    Some(format!(
        "'{name}' operand '{var}=${{…}}' is runtime-determined and may carry an array \
         subscript — shell arith-evals $(cmd) in subscripts"
    ))
}

fn plain_declaration_operand(operand: &str) -> bool {
    let text = without_quotes(operand);
    match text.split_once('=') {
        Some((name, _)) => is_valid_name(name),
        None => {
            is_valid_name(&text)
                || (!text.is_empty() && text.chars().all(|c| c.is_ascii_digit()))
        }
    }
}

fn subscripted_name(name: &str) -> bool {
    match name.strip_suffix(']').and_then(|rest| rest.split_once('[')) {
        Some((base, index)) => {
            is_valid_name(base) && !index.contains('[') && !index.contains(']')
        }
        None => false,
    }
}

fn inert_assignment(operand: &str) -> bool {
    if operand.contains('\'') || operand.contains('"') {
        return false;
    }
    let Some((name, value)) = operand.split_once('=') else {
        return false;
    };
    is_valid_name(name) && !value.contains(['$', '[', '`'])
}

fn declaration_flag<'a>(flags: &[&'a str], set: &[char]) -> Option<&'a str> {
    flags
        .iter()
        .copied()
        .find(|flag| flag.chars().skip(1).any(|c| set.contains(&c)))
}

fn declaration_refusal(segment: &str) -> Option<String> {
    let text = strip_shell_keywords(segment);
    let end = text.find(|c: char| c.is_whitespace()).unwrap_or(text.len());
    let name = &text[..end];
    let decl = DECL_NAME_COMMANDS.contains(&name);
    if !decl && !VAR_NAME_COMMANDS.contains(&name) {
        return None;
    }
    let args = declaration_tokens(&text[end..], name != "unset");
    let mut flags: Vec<&str> = Vec::new();
    let mut operands: Vec<&str> = Vec::new();
    let mut after_dashdash = false;
    for arg in &args {
        let arg = arg.as_str();
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
        } else if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            flags.push(arg);
        } else {
            operands.push(arg);
        }
    }
    let set: &[char] = if decl {
        DECL_FLAGS
    } else if name == "unset" {
        &[]
    } else {
        TYPESET_VALUE_FLAGS
    };
    if let Some(flag) = declaration_flag(&flags, set) {
        if operands.iter().all(|op| inert_assignment(op)) {
            return Some(if decl {
                format!("declare flag {flag} {DECL_FLAG_MSG}")
            } else {
                format!("{name} flag {flag} {TYPESET_FLAG_MSG}")
            });
        }
        return Some(format!("{name} {NON_INERT_OPERAND_MSG}"));
    }
    if decl {
        for operand in operands {
            if let Some(message) = arithmetic_operand_refusal(name, operand) {
                return Some(message);
            }
            if !plain_declaration_operand(operand) {
                return Some(format!("{name} operand '{operand}' {DECL_OPERAND_MSG}"));
            }
        }
    } else if name == "unset" {
        let mut pending_assignment = false;
        for operand in operands {
            let quoted = operand.starts_with('\'') || operand.starts_with('"');
            let text = without_quotes(operand);
            if text.contains('\\') || text.contains('[') {
                return Some(format!("{name} operand '{operand}' {CARRIES_MSG}"));
            }
            if text.contains('=') {
                // A quoted operand the parser reads as literal text is a
                // construct the analyzer cannot see through.
                if quoted {
                    pending_assignment = true;
                    continue;
                }
                return Some(format!("{name} operand '{operand}' {NOT_PLAIN_MSG}"));
            }
            if !is_valid_name(&text) {
                return Some(format!("{name} operand '{operand}' {NOT_PLAIN_MSG}"));
            }
        }
        if pending_assignment {
            return Some(UNANALYZABLE_MSG.to_string());
        }
    } else {
        // `export` and `readonly` read the name of each assignment. A quoted
        // subscript is a name the readonly builtin accepts; an unquoted one
        // is a pattern the shell matches before the builtin sees it.
        for operand in operands {
            if let Some(message) = arithmetic_operand_refusal(name, operand) {
                return Some(message);
            }
            let quoted = operand.starts_with('\'') || operand.starts_with('"');
            let text = without_quotes(operand);
            let (op_name, has_assignment) = match text.split_once('=') {
                Some((op_name, _)) => (op_name, true),
                None => (text.as_str(), false),
            };
            if op_name.contains('\\') {
                return Some(format!("{name} operand '{operand}' {CARRIES_MSG}"));
            }
            let subscripted = quoted && name == "readonly" && subscripted_name(op_name);
            if op_name.contains('[') && !subscripted {
                if name == "readonly" && !quoted {
                    return Some(if has_assignment {
                        UNANALYZABLE_MSG.to_string()
                    } else {
                        format!("{name} operand '{operand}' {NOT_PLAIN_MSG}")
                    });
                }
                return Some(format!("{name} operand '{operand}' {CARRIES_MSG}"));
            }
            if !is_valid_name(op_name) && !subscripted {
                return Some(format!("{name} operand '{operand}' {NOT_PLAIN_MSG}"));
            }
        }
    }
    None
}

fn declaration_scan(command: &str) -> Option<String> {
    simple_commands(command)
        .iter()
        .find_map(|segment| declaration_refusal(&segment.text))
}

fn substitution_pipeline_labels(command: &str, cwd: &Path, roots: &[PathBuf]) -> Vec<String> {
    let chars = chars_of(command);
    let mut slices: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut single = false;
    let mut double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            cur.push(c);
            if c == '\'' {
                single = false;
            }
        } else if double {
            cur.push(c);
            if c == '"' {
                double = false;
            }
        } else {
            match c {
                '\'' => {
                    single = true;
                    cur.push(c);
                }
                '"' => {
                    double = true;
                    cur.push(c);
                }
                '|' if chars.get(i + 1) == Some(&'|') => {
                    cur.push('|');
                    cur.push('|');
                    i += 1;
                }
                '|' => slices.push(std::mem::take(&mut cur)),
                _ => cur.push(c),
            }
        }
        i += 1;
    }
    slices.push(cur);
    let mut labels = Vec::new();
    for raw in slices.iter() {
        let text = raw.trim();
        if text.is_empty() {
            continue;
        }
        let balance = text.chars().filter(|c| *c == '(').count() as i64
            - text.chars().filter(|c| *c == ')').count() as i64;
        let part = if balance == 0 {
            classify_part(&standalone_segment(text), cwd, roots, false)
        } else {
            Part { label: command_label(text), effect: PartEffect::Unknown }
        };
        if !matches!(part.effect, PartEffect::ReadOnly | PartEffect::Cd { outside: false, .. }) {
            labels.push(part.label);
        }
    }
    labels
}

fn loose_word_bounds(chars: &[char], start: usize, end: usize) -> (usize, usize) {
    let is_sep = |c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '<' | '>');
    let mut left = start;
    while left > 0 && !is_sep(chars[left - 1]) {
        left -= 1;
    }
    let mut right = end;
    while right < chars.len() && !is_sep(chars[right]) {
        right += 1;
    }
    (left, right)
}

fn quoted_substitution_fills_quotes(chars: &[char], start: usize, end: usize) -> bool {
    let unescaped = |at: usize| {
        chars[at] == '"' && chars[..at].iter().rev().take_while(|c| **c == '\\').count() % 2 == 0
    };
    let Some(open) = (0..start).rev().find(|&at| unescaped(at)) else { return true };
    let Some(close) = (end..chars.len()).find(|&at| unescaped(at)) else { return true };
    chars[open + 1..start].is_empty() && chars[end..close].is_empty()
}

fn substitution_removal_danger(
    chars: &[char],
    bounds: (usize, usize),
    cwd: &Path,
    roots: &[PathBuf],
) -> Option<Danger> {
    let (left, right) = loose_word_bounds(chars, bounds.0, bounds.1);
    let written = char_slice(chars, left, right);
    let head = char_slice(chars, statement_start(chars, left), left);
    let words = analyze_tokens(&head);
    let mut start = 0;
    while start < words.len() && is_env_assignment(&words[start].text()) {
        start += 1;
    }
    let words = &words[start..];
    let command = program_name(&words.first()?.text()).to_string();
    let recursive = recursive_removal(&words[1..]);
    substitution_target_danger(
        &written,
        &command,
        recursive,
        cwd,
        roots,
        &home_dir().display().to_string(),
    )
}

fn substitution_step(command: &str, cwd: &Path, roots: &[PathBuf]) -> SubstitutionStep {
    let subs = find_substitutions(command);
    if subs.is_empty() {
        return SubstitutionStep::None;
    }
    let chars = chars_of(command);
    for sub in &subs {
        // Whatever else happens to the substitution, a removal inside it that
        // would take the root or the workspace is reported on its own.
        if let Some(danger) = dangerous_script(&sub.inner, cwd, roots, true) {
            return SubstitutionStep::Danger(danger);
        }
        let (left, right) = word_bounds(&chars, sub.start, sub.end);
        // A removal handed its whole target by this substitution is reported
        // as a dangerous removal, not as a nested substitution.
        if let Some(danger) = substitution_removal_danger(&chars, (left, right), cwd, roots) {
            return SubstitutionStep::Danger(danger);
        }
        if sub.quoted {
            if has_statement_separator(&sub.inner) {
                return SubstitutionStep::Refuse(UNANALYZABLE_MSG.to_string());
            }
            if quoted_substitution_fills_quotes(&chars, sub.start, sub.end) {
                return SubstitutionStep::Refuse(QUOTED_MSG.to_string());
            }
            // An assignment is read back by later commands, so a quoted value
            // that mixes literal text with a substitution cannot be rewritten
            // the way an argument can.
            if is_env_assignment(&char_slice(&chars, left, right)) {
                return SubstitutionStep::Refuse(QUOTED_MSG.to_string());
            }
            continue;
        }
        let prefix = char_slice(&chars, left, sub.start);
        let suffix = char_slice(&chars, sub.end, right);
        let name = prefix.strip_suffix('=').filter(|name| is_valid_name(name)).map(str::to_string);
        let for_value = prefix.is_empty() && suffix.is_empty() && for_word_at(&chars, left);
        if name.is_none() && !for_value {
            // A `${…}` parameter expansion is refused before its contents are
            // read, whatever runs inside it.
            let head = char_slice(&chars, statement_start(&chars, left), sub.start);
            if head.rfind("${").is_some_and(|brace| !head[brace..].contains('}')) {
                return SubstitutionStep::Refuse(VAR_BRACE_MSG.to_string());
            }
            return SubstitutionStep::Refuse(NESTED_MSG.to_string());
        }
        if has_statement_separator(&sub.inner) {
            return SubstitutionStep::Refuse(UNANALYZABLE_MSG.to_string());
        }
        if !suffix.is_empty() {
            return SubstitutionStep::Refuse(NESTED_MSG.to_string());
        }
        if let Some(name) = name {
            if let Some(head) = declaration_head(&chars, left) {
                return SubstitutionStep::Refuse(format!(
                    "'{head}' operand '{name}=$(…)' is runtime-determined and may carry an \
                     array subscript — shell arith-evals $(cmd) in subscripts"
                ));
            }
        }
        if has_pipeline(&sub.inner) {
            let labels = substitution_pipeline_labels(command, cwd, roots);
            if !labels.is_empty() {
                return SubstitutionStep::Compound(labels);
            }
        }
        if has_nested_substitution(&sub.inner) {
            return SubstitutionStep::Refuse(NESTED_MSG.to_string());
        }
    }
    let mut text = String::new();
    let mut inners = Vec::new();
    let mut originals = Vec::new();
    let mut cursor = 0;
    for (id, sub) in subs.iter().enumerate() {
        text.extend(&chars[cursor..sub.start]);
        originals.push(char_slice(&chars, sub.start, sub.end));
        inners.push(sub.inner.trim().to_string());
        text.push(SUB_OPEN);
        text.push_str(&id.to_string());
        text.push(SUB_CLOSE);
        cursor = sub.end;
    }
    text.extend(&chars[cursor..]);
    SubstitutionStep::Rewrite { text, inners, originals }
}

fn sentinel_ids(text: &str) -> Vec<usize> {
    let chars = chars_of(text);
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == SUB_OPEN {
            let mut j = i + 1;
            let mut digits = String::new();
            while j < chars.len() && chars[j].is_ascii_digit() {
                digits.push(chars[j]);
                j += 1;
            }
            if chars.get(j) == Some(&SUB_CLOSE) {
                if let Ok(id) = digits.parse::<usize>() {
                    out.push(id);
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn restore_text(text: &str, originals: &[String]) -> String {
    let chars = chars_of(text);
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == SUB_OPEN {
            let mut j = i + 1;
            let mut digits = String::new();
            while j < chars.len() && chars[j].is_ascii_digit() {
                digits.push(chars[j]);
                j += 1;
            }
            if chars.get(j) == Some(&SUB_CLOSE) {
                if let Some(original) =
                    digits.parse::<usize>().ok().and_then(|id| originals.get(id))
                {
                    out.push_str(original);
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn splice_substitutions(
    segments: Vec<Segment>,
    inners: &[String],
    originals: &[String],
) -> Vec<Segment> {
    let mut out = Vec::new();
    for mut seg in segments {
        let ids = sentinel_ids(&seg.text);
        if ids.is_empty() {
            out.push(seg);
            continue;
        }
        seg.label = restore_text(&seg.label, originals);
        seg.raw = restore_text(&seg.raw, originals);
        let prologue = matches!(
            parse_statement(&seg.text, &HashMap::new()),
            Statement::Assign(_)
        );
        let mut run: Vec<Segment> = Vec::new();
        for id in ids {
            if let Some(inner) = inners.get(id) {
                run.extend(simple_commands(inner));
            }
        }
        if prologue {
            out.push(seg);
            out.extend(run);
        } else {
            out.extend(run);
            out.push(seg);
        }
    }
    out
}

fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("~"))
}

fn expansion_refusal(part: &str) -> Option<&'static str> {
    let chars: Vec<char> = part.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '`' => return Some(VAR_MSG),
            '$' => {
                // Arithmetic is evaluated, not read as a variable: a target it
                // sits in is refused by the redirect rules instead.
                if chars.get(i + 1) == Some(&'(') && chars.get(i + 2) == Some(&'(') {
                    i = find_arithmetic_end(&chars, i).unwrap_or(i + 1);
                    continue;
                }
                if chars.get(i + 1) == Some(&'{') {
                    return Some(VAR_BRACE_MSG);
                }
                let name: Vec<char> = chars.iter().skip(i + 1).take(4).copied().collect();
                if name == ['H', 'O', 'M', 'E'] {
                    let next = chars.get(i + 5);
                    if next.is_none() || !is_name_char(*next.unwrap()) {
                        i += 5;
                        continue;
                    }
                }
                return Some(VAR_MSG);
            }
            _ => i += 1,
        }
    }
    None
}

fn word_variable_refusal(word: &Word) -> Option<&'static str> {
    for (part, ctx) in &word.parts {
        if *ctx == QuoteCtx::Single {
            continue;
        }
        if let Some(message) = expansion_refusal(part) {
            return Some(message);
        }
    }
    None
}

fn expand_part(text: &str, home: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            let name: Vec<char> = chars.iter().skip(i + 1).take(4).copied().collect();
            let next = chars.get(i + 5);
            if name == ['H', 'O', 'M', 'E'] && (next.is_none() || !is_name_char(*next.unwrap())) {
                out.push_str(home);
                i += 5;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn expand_target(word: &Word) -> String {
    let home = home_dir().display().to_string();
    let mut out = String::new();
    for (part, ctx) in &word.parts {
        if *ctx == QuoteCtx::Single {
            out.push_str(part);
        } else {
            out.push_str(&expand_part(part, &home));
        }
    }
    if out == "~" {
        return home;
    }
    if let Some(rest) = out.strip_prefix("~/") {
        return format!("{home}/{rest}");
    }
    out
}

fn has_brace_expansion(text: &str) -> bool {
    text.contains('{') && text.contains('}') && text.contains(',')
}

fn word_has_brace_expansion(word: &Word) -> bool {
    let text = word.text();
    if !has_brace_expansion(&text) {
        return false;
    }
    word.parts.iter().any(|(part, ctx)| *ctx == QuoteCtx::Bare && part.contains('{'))
}

fn has_glob(text: &str) -> bool {
    text.contains('*') || text.contains('?') || text.contains('[')
}

fn has_dotdot_after_dir(path: &str) -> bool {
    let mut seen_dir = false;
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if seen_dir {
                return true;
            }
        } else {
            seen_dir = true;
        }
    }
    false
}

fn resolve_traversal(cwd: &Path, path: &str, roots: &[PathBuf]) -> Option<PathBuf> {
    let joined = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        cwd.join(path)
    };
    let text = joined.to_string_lossy().into_owned();
    let mut base = PathBuf::from("/");
    let mut accumulated: Vec<String> = Vec::new();
    for segment in text.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment != ".." {
            accumulated.push(segment.to_string());
            continue;
        }
        if !accumulated.is_empty() {
            let dir = base.join(accumulated.join("/"));
            base = crate::platform::canonicalize(&dir).ok()?;
            accumulated.clear();
        }
        base = base.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("/"));
    }
    let landing = base.join(accumulated.join("/"));
    if path_inside_dirs(cwd, roots, &landing.to_string_lossy()) {
        None
    } else {
        Some(landing)
    }
}

fn target_refusal(
    raw: &str,
    expanded: &str,
    redirect: bool,
    cwd: &Path,
    roots: &[PathBuf],
) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with('=') {
        return Some(ZSH_EQ_MSG);
    }
    if redirect {
        // A redirect target is not expanded at all, so any expansion syntax in
        // it is unanalyzable.
        if raw.contains('$') || raw.contains('`') {
            return Some(REDIR_CONCAT_MSG);
        }
        if raw.contains(REDIR_ARITH_MARKER) {
            return Some(REDIR_CONCAT_MSG);
        }
        if raw.contains(TRACKED_MARKER) {
            return Some(REDIR_RUNTIME_MSG);
        }
        if raw.starts_with('~') || has_glob(raw) {
            return Some(SHELL_EXP_MSG);
        }
    } else {
        if expanded.starts_with('~') {
            return Some(TILDE_MSG);
        }
        if expanded.contains('$') || expanded.contains('`') {
            return Some(SHELL_EXP_MSG);
        }
    }
    let path = if redirect { raw } else { expanded };
    if has_dotdot_after_dir(path) {
        return match resolve_traversal(cwd, path, roots) {
            Some(_) => None,
            None => Some(TRAVERSAL_MSG),
        };
    }
    if path.contains('{') || path.contains('}') {
        return Some(BRACE_CHARS_MSG);
    }
    if has_glob(path) {
        return Some(if redirect { SHELL_EXP_MSG } else { GLOB_MSG });
    }
    crate::bash_ast::paths::git_bash_link_refusal(path)
}

fn reads_paths(cmd: &str) -> bool {
    matches!(
        cmd,
        "cat" | "head" | "tail" | "wc" | "stat" | "file" | "du" | "ls" | "tree" | "diff" | "cmp"
            | "shasum" | "md5" | "md5sum" | "sha256sum" | "realpath" | "basename" | "dirname"
    )
}

fn read_verb_phrase(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "ls" => "list files in",
        "find" => "search files in",
        "cat" => "concatenate files from",
        "head" => "read the beginning of files from",
        "tail" => "read the end of files from",
        "sort" => "sort contents of files from",
        "uniq" => "filter duplicate lines from files in",
        "wc" => "count lines/words/bytes in files from",
        "cut" => "extract columns from files in",
        "paste" => "merge files from",
        "column" => "format files from",
        "tr" => "transform text from files in",
        "file" => "examine file types in",
        "stat" => "read file stats from",
        "diff" => "compare files from",
        "awk" | "gawk" | "mawk" | "nawk" => "process text from files in",
        "strings" => "extract strings from files in",
        "hexdump" => "display hex dump of files from",
        "od" => "display octal dump of files from",
        "base64" => "encode/decode files from",
        "nl" => "number lines in files from",
        "tac" => "read files (reversed) from",
        "man" => "read manual page files from",
        "rev" => "read files (reversed lines) from",
        "fold" => "wrap lines of files from",
        "expand" => "convert tabs in files from",
        "unexpand" => "convert spaces in files from",
        "fmt" => "reformat files from",
        "comm" => "compare files from",
        "cmp" => "compare files from",
        "pr" => "paginate files from",
        "numfmt" => "reformat numbers in files from",
        "tsort" => "sort files from",
        "grep" | "egrep" | "fgrep" => "search for patterns in files from",
        "rg" => "search for patterns in files from",
        "sed" => "edit files in",
        "jq" => "process JSON from files in",
        "sha256sum" => "compute SHA-256 checksums for files in",
        "sha1sum" => "compute SHA-1 checksums for files in",
        "md5sum" => "compute MD5 checksums for files in",
        _ => return None,
    })
}

fn read_operands(cmd: &str, texts: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 1;
    if cmd == "find" {
        while i < texts.len() {
            let t = texts[i].as_str();
            if t.starts_with('-') || t == "(" || t == "!" {
                break;
            }
            out.push(t.to_string());
            i += 1;
        }
        return out;
    }
    let mut pattern_pending =
        matches!(cmd, "grep" | "egrep" | "fgrep" | "rg" | "sed" | "awk" | "gawk" | "mawk" | "nawk" | "jq");
    while i < texts.len() {
        let t = texts[i].as_str();
        // A file this command is handed on stdin is not one it names; the
        // redirect is checked on its own after the operands.
        if t == "<" {
            i += 2;
            continue;
        }
        if t.starts_with('<') && t.len() > 1 && !t.starts_with("<<") {
            i += 1;
            continue;
        }
        // A redirect another way writes its target, which the write-side
        // checks handle; it is not a file the command reads.
        if is_output_redirect(t) {
            i += 2;
            continue;
        }
        if t.starts_with('-') && t != "-" {
            match t {
                "-e" | "--regexp" | "--expression" => {
                    pattern_pending = false;
                    i += 2;
                    continue;
                }
                "-f" | "--file" | "--from-file" => {
                    pattern_pending = false;
                    if let Some(next) = texts.get(i + 1) {
                        out.push(next.clone());
                    }
                    i += 2;
                    continue;
                }
                _ => {
                    i += 1;
                    continue;
                }
            }
        }
        if pattern_pending {
            pattern_pending = false;
            i += 1;
            continue;
        }
        out.push(t.to_string());
        i += 1;
    }
    if cmd == "man" {
        // `man ls` names a page, not a file; only a path-like page is read.
        out.retain(|page| page.contains('/') || page.starts_with('~') || page.starts_with('.'));
    }
    out
}

fn is_output_redirect(text: &str) -> bool {
    let Some(rest) = text.strip_suffix('>') else {
        return false;
    };
    let rest = rest.trim_end_matches('>');
    let rest = rest.strip_prefix('&').unwrap_or(rest);
    rest.chars().all(|c| c.is_ascii_digit())
}

fn glob_base(path: &str) -> &str {
    let first = path.find(['*', '?', '[']).unwrap_or(path.len());
    if first == path.len() {
        return path;
    }
    match path[..first].rfind('/') {
        Some(0) => "/",
        Some(i) => &path[..i],
        None => ".",
    }
}

fn resolved_display(cwd: &Path, path: &str) -> String {
    let absolute = path.starts_with('/') || (cfg!(windows) && Path::new(path).is_absolute());
    let lexical =
        if absolute { path.to_string() } else { format!("{}{}{}", cwd.display(), std::path::MAIN_SEPARATOR, path) };
    // A path that exists reports its real name, and one that does not keeps
    // the spelling it was given: `/tmp/out` stays `/tmp/out` (duplicate and
    // `.` segments included) while `/etc/passwd` becomes `/private/etc/passwd`.
    if let Ok(canonical) = crate::platform::canonicalize(&lexical) {
        return canonical.display().to_string();
    }
    if absolute && !lexical.split(['/', std::path::MAIN_SEPARATOR]).any(|segment| segment == "..") {
        return lexical;
    }
    existing_prefix(&lexical)
}

fn existing_prefix(path: &str) -> String {
    // Resolve the whole path, or just the parent when creating a file.
    // A dangling link isn't a missing leaf. Keep the component walk for
    // unresolved links, missing parents and lexical parent steps.
    let target = Path::new(path);
    if target.is_absolute() && !target.components().any(|part| part == Component::ParentDir) {
        if let Ok(real) = crate::platform::canonicalize(target) {
            return real.display().to_string();
        }
        if let (Some(parent), Some(name)) = (target.parent(), target.file_name()) {
            if let Ok(mut real) = crate::platform::canonicalize(parent) {
                real.push(name);
                if std::fs::symlink_metadata(&real).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
                    return real.display().to_string();
                }
            }
        }
    }
    let mut out = PathBuf::from("/");
    for component in Path::new(path).components() {
        match component {
            Component::RootDir if cfg!(windows) && out.components().next().is_some_and(|first| matches!(first, Component::Prefix(_))) && !out.has_root() => out.push(std::path::MAIN_SEPARATOR_STR),
            Component::RootDir => out = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                out.push(name);
                if let Ok(canonical) = crate::platform::canonicalize(&out) {
                    out = canonical;
                }
            }
            Component::Prefix(drive) => out = PathBuf::from(drive.as_os_str()),
        }
    }
    out.display().to_string()
}

fn read_block(
    cmd: &str,
    phrase: &str,
    texts: &[String],
    text: &str,
    cwd: &Path,
    roots: &[PathBuf],
) -> Option<String> {
    let dirs = list_dirs(&roots.iter().map(|r| canonical_path(r)).collect::<Vec<_>>());
    for operand in read_operands(cmd, texts) {
        let expanded = expand_target(&literal_word(&operand));
        let base = glob_base(&expanded);
        if path_inside_dirs(cwd, roots, base)
            || (cmd == "sed" && bash_flow::definition_read(cwd, roots, base)
                && crate::bash_ast::sed::allowed(text, false)) {
            continue;
        }
        return Some(format!(
            "{cmd} in '{}' was blocked. For security, Claude Code may only {phrase} the \
             allowed working directories for this session: {dirs}.",
            resolved_display(cwd, base)
        ));
    }
    None
}

fn input_redirect_block(words: &[Word], cwd: &Path, roots: &[PathBuf]) -> Option<String> {
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < words.len() {
        let word = &words[i];
        if word.is_bare() {
            let text = word.text();
            if text == "<" {
                if let Some(next) = words.get(i + 1) {
                    target = Some(next.text());
                }
                i += 2;
                continue;
            }
            if text.starts_with('<') && text.len() > 1 && !text.starts_with("<<") {
                target = Some(text[1..].to_string());
            }
        }
        i += 1;
    }
    let target = target?;
    let expanded = expand_target(&literal_word(&target));
    let base = glob_base(&expanded);
    if base == "/dev/null" || path_inside_dirs(cwd, roots, base) {
        return None;
    }
    let dirs = list_dirs(&roots.iter().map(|r| canonical_path(r)).collect::<Vec<_>>());
    Some(format!(
        "Input redirection from '{}' was blocked. For security, Claude Code may only read \
         files in the allowed working directories for this session: {dirs}.",
        resolved_display(cwd, base)
    ))
}

fn read_target_refusal(text: &str) -> Option<&'static str> {
    if text.starts_with('=') {
        return Some(ZSH_EQ_MSG);
    }
    let expanded = expand_target(&literal_word(text));
    if expanded.starts_with('~') {
        return Some(TILDE_MSG);
    }
    if expanded.contains('$') || expanded.contains('`') {
        return Some(SHELL_EXP_MSG);
    }
    None
}

fn is_env_assignment(text: &str) -> bool {
    let Some(eq) = text.find('=') else {
        return false;
    };
    let name = &text[..eq];
    !name.is_empty()
        && name.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn redirect_word(words: &[Word]) -> Option<&Word> {
    let mut i = 0;
    while i < words.len() {
        let text = words[i].text();
        if !words[i].is_bare() || (text != ">" && text != ">>") {
            i += 1;
            continue;
        }
        let Some(target) = words.get(i + 1) else {
            return None;
        };
        let value = target.text();
        if value.starts_with('&') || value == "/dev/null" {
            i += 1;
            continue;
        }
        return Some(target);
    }
    None
}

enum Class {
    ReadOnly,
    Write { verb: String, target: Option<usize> },
    Cd { target: Option<usize> },
    Unknown,
}

fn command_named_by_path(texts: &[String]) -> bool {
    let mut at = 0;
    while at < texts.len() {
        match program_name(&texts[at]) {
            "command" => {
                at += 1;
                while at < texts.len() && texts[at].starts_with('-') && texts[at] != "--" {
                    if texts[at].contains('v') || texts[at].contains('V') {
                        return false;
                    }
                    at += 1;
                }
                if texts.get(at).map(String::as_str) == Some("--") {
                    at += 1;
                }
            }
            "builtin" | "noglob" => {
                at += if program_name(&texts[at]) == "builtin"
                    && texts.get(at + 1).map(String::as_str) == Some("--")
                {
                    2
                } else {
                    1
                };
            }
            _ => return texts[at].contains('/'),
        }
    }
    false
}

// This is a positive edit hint, never a reason to skip redirect checks.
fn in_place_edit(text: &str) -> bool {
    crate::bash_ast::jsre::re(r#"\b(sed|perl) +-\w*i|\bcat (<<\S+ )?>>? *(?![ >]|\/dev|["']?(\/private)?\/tmp|\S*\b(Temp|TEMP|TMPDIR)\b)"#, "").is_match(text)
}

fn classify_words(words: &[Word]) -> Class {
    let texts: Vec<String> = words.iter().map(|word| word.text()).collect();
    if texts.is_empty() {
        return Class::ReadOnly;
    }
    // `command`, `builtin` and `noglob` are peeled off before the command map
    // reads the name: `builtin cd /tmp` is a `cd`, but `command -v ls` only
    // asks where `ls` is and stays unrecognised.
    let mut head = 0;
    loop {
        let cmd = texts[head].rsplit('/').next().unwrap_or(&texts[head]);
        match cmd {
            "command" => {
                let mut at = head + 1;
                while at < texts.len() && texts[at].starts_with('-') && texts[at] != "--" {
                    if !texts[at].chars().all(|c| matches!(c, '-' | 'p' | 'v' | 'V')) {
                        return Class::Unknown;
                    }
                    if texts[at].contains('v') || texts[at].contains('V') {
                        return Class::Unknown;
                    }
                    at += 1;
                }
                if texts.get(at).map(String::as_str) == Some("--") {
                    at += 1;
                }
                if at >= texts.len() {
                    return Class::Unknown;
                }
                head = at;
            }
            "builtin" | "noglob" => {
                let at = head + if cmd == "builtin" && texts.get(head + 1).map(String::as_str) == Some("--") {
                    2
                } else {
                    1
                };
                if at >= texts.len() {
                    return Class::Unknown;
                }
                head = at;
            }
            _ => break,
        }
    }
    let first = &texts[head];
    let cmd = first.rsplit('/').next().unwrap_or(first);
    let args: Vec<(usize, &str)> = texts
        .iter()
        .enumerate()
        .skip(head + 1)
        .map(|(i, text)| (i, text.as_str()))
        .filter(|(_, text)| !text.starts_with('-'))
        .collect();
    let flags: Vec<&str> = texts
        .iter()
        .skip(head + 1)
        .map(|text| text.as_str())
        .filter(|text| text.starts_with('-'))
        .collect();
    let first_arg = args.first().map(|(i, _)| *i);
    let last_arg = args.last().map(|(i, _)| *i);
    let write = |verb: &str, target: Option<usize>| Class::Write { verb: verb.to_string(), target };
    match cmd {
        // A flag argument (`cd -`) names a previous directory, not a path.
        "cd" => {
            if first_arg.is_none() && !flags.is_empty() {
                Class::ReadOnly
            } else {
                Class::Cd { target: first_arg }
            }
        }
        "ls" | "cat" | "head" | "tail" | "wc" | "pwd" | "which" | "whoami" | "date" | "stat"
        | "file" | "du" | "df" | "echo" | "printf" | "true" | "false" | "sleep" | "jq"
        | "uniq" | "cut" | "tr" | "basename" | "dirname" | "realpath" | "grep" | "diff"
        | "cmp" | "tree" | "column" | "id" | "uname" | "shasum" | "md5"
        | "md5sum" | "sha256sum" | "hostname" | "man" | "help" | "type"
        | "[" | "[[" | "test" => Class::ReadOnly,
        // sort -o and rg --pre can write or execute a program. Only their
        // option-free forms are known to be reads without inspecting flags.
        "sort" | "rg" if flags.is_empty() => Class::ReadOnly,
        "sort" | "rg" | "find" => Class::Unknown,
        "sed" => {
            let in_place = flags.iter().any(|f| f.starts_with("-i") || f.starts_with("--in-place"));
            if in_place {
                write("sed", last_arg)
            } else {
                // Sed scripts can write files even without in-place mode.
                Class::Unknown
            }
        }
        "touch" | "rm" | "rmdir" | "mkdir" | "unlink" => write(cmd, first_arg),
        // Without flags only the last operand can be the destination. Flagged
        // forms (notably -t) still go through the manual path check.
        "cp" if flags.is_empty() && args.len() >= 2 => write(cmd, last_arg),
        "cp" | "mv" | "install" => write(cmd, first_arg),
        "tee" | "truncate" => write(cmd, first_arg),
        // xargs executes the program it constructs; its effects are not
        // established by the name of the first apparent operand.
        "xargs" => Class::Unknown,
        _ => Class::Unknown,
    }
}

fn outside_message_for_copy(cwd: &Path, roots: &[PathBuf], source: &str) -> String {
    let dirs = list_dirs(&roots.iter().map(|r| canonical_path(r)).collect::<Vec<_>>());
    format!("cp in '{}' was blocked. For security, Claude Code may only copy files to/from the allowed working directories for this session: {dirs}.", resolved_display(cwd, source))
}

fn git_read_block(texts: &[String], cwd: &Path, roots: &[PathBuf]) -> Option<String> {
    let mut i = 1;
    let mut dir: Option<String> = None;
    while texts.get(i).map(String::as_str) == Some("-C") {
        let next = texts.get(i + 1)?;
        dir = Some(expand_target(&literal_word(next)));
        i += 2;
    }
    let sub = texts.get(i)?.as_str();
    if sub != "diff" && sub != "grep" {
        return None;
    }
    let dirs = list_dirs(&roots.iter().map(|r| canonical_path(r)).collect::<Vec<_>>());
    for operand in read_operands(sub, &texts[i..]) {
        let expanded = expand_target(&literal_word(&operand));
        let joined = match &dir {
            Some(_) if expanded.starts_with('/') => expanded.clone(),
            Some(dir) if dir.ends_with('/') => format!("{dir}{expanded}"),
            Some(dir) => format!("{dir}/{expanded}"),
            None => expanded.clone(),
        };
        let base = glob_base(&joined);
        if base == "/dev/null" || path_inside_dirs(cwd, roots, base) {
            continue;
        }
        let shown = resolved_display(cwd, base);
        return Some(format!(
            "git in '{shown}' was blocked. For security, Claude Code may only access files with \
             git from the allowed working directories for this session: {dirs}."
        ));
    }
    None
}

fn assignment_only_redirect(words: &[String]) -> bool {
    !words.is_empty()
        && words.iter().all(|word| {
            word.chars().all(|c| c.is_ascii_digit())
                || word.starts_with('>')
                || word.starts_with('&')
        })
        && words.iter().any(|word| word.starts_with('>'))
}

fn command_label(segment: &str) -> String {
    let mut quote: Option<char> = None;
    let mut cut = segment.len();
    for (i, c) in segment.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '>' => {
                cut = i;
                break;
            }
            _ => {}
        }
    }
    let mut label = segment[..cut].trim().to_string();
    let fd_attached =
        cut < segment.len() && segment[..cut].chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false);
    if fd_attached {
        let digits_start = label.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        if digits_start > 0 && digits_start < label.len() {
            let before = label[..digits_start].chars().last();
            if before.map(|c| c.is_whitespace()).unwrap_or(true) {
                label.truncate(digits_start);
                label = label.trim_end().to_string();
            }
        }
    }
    label
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PartEffect {
    ReadOnly,
    Write { verb: String, path: String, redirect: bool },
    Refuse(String),
    Dangerous(Danger),
    Cd { target: String, outside: bool },
    Blocked(String),
    Unknown,
}

struct Part {
    label: String,
    effect: PartEffect,
}

fn classify_part(segment: &Segment, cwd: &Path, roots: &[PathBuf], cd_before: bool) -> Part {
    let text = strip_shell_keywords(&segment.text);
    let raw = strip_shell_keywords(&segment.raw);
    let all_words = analyze_tokens(text);
    let mut start = 0;
    let mut substituted = false;
    while start < all_words.len() && is_env_assignment(&all_words[start].text()) {
        // A leading assignment whose value came from a substitution is one
        // the analyzer cannot certify; the shell runs its command first.
        if all_words[start].text().contains(SUB_OPEN) {
            substituted = true;
        }
        start += 1;
    }
    if start >= all_words.len() {
        return Part { label: command_label(text), effect: PartEffect::ReadOnly };
    }
    let words = &all_words[start..];
    let words_texts: Vec<String> = words.iter().map(|w| w.text()).collect();
    let cmd = words_texts
        .first()
        .map(|t| t.rsplit('/').next().unwrap_or(t).to_string())
        .unwrap_or_default();
    let label = if cmd == "export" {
        command_label(raw)
    } else if substituted && assignment_only_redirect(&words_texts) {
        raw.trim().to_string()
    } else {
        write_guard::reference_label(raw, &segment.label)
    };
    if start == 0 {
        let peeled = crate::bash_ast::readonly::gz(&words_texts);
        if !peeled.is_empty() && peeled.len() < words_texts.len() {
            let drop = words_texts.len() - peeled.len();
            let mut inner = segment.clone();
            inner.text = skip_words(text, drop).to_string();
            inner.raw = skip_words(raw, drop).to_string();
            let mut part = classify_part(&inner, cwd, roots, cd_before);
            if matches!(part.effect, PartEffect::ReadOnly)
                && !matches!(crate::bash_ast::readonly::check(text, false), crate::bash_ast::readonly::RoVerdict::Allow)
            {
                part.effect = PartEffect::Unknown;
            }
            part.label = label;
            return part;
        }
    }
    if reads_paths(&cmd) {
        if let Some(arg) = words_texts.iter().skip(1).find(|t| !t.starts_with('-')) {
            // An expansion in the path is reported as a variable refusal, which
            // the word checks below reach in the order it was written.
            if let Some(message) = read_target_refusal(arg) {
                if message != SHELL_EXP_MSG {
                    return Part { label, effect: PartEffect::Refuse(message.to_string()) };
                }
            }
        }
    }
    // `rm` and `rmdir` are checked for a target that would take a system or
    // workspace directory before any other rule sees the command, so a write
    // redirect on the same line does not change the message.
    if let Some(danger) = dangerous_removal(words, cwd, roots, cd_before, false) {
        return Part { label, effect: PartEffect::Dangerous(danger) };
    }
    if let Some(message) = path_layer_refusal(&words_texts, text) {
        return Part { label, effect: PartEffect::Refuse(message) };
    }
    let mut approval: Option<String> = None;
    if let Some(message) = complexity_refusal(segment, &complexity_words(segment)) {
        if message == APPROVAL_MSG {
            approval = Some(message);
        } else {
            return Part { label, effect: PartEffect::Refuse(message) };
        }
    }
    // bash applies a redirect before the `[` builtin reads its arguments, so
    // the test text cannot be checked. The parser only reads the test as a
    // command of its own where a statement begins; on the right of `&&` or a
    // pipe its redirect is an ordinary write, and a leading `!` puts the
    // redirect on the negation instead. A here-string is refused wherever the
    // test sits.
    let negated = segment
        .text
        .trim_start()
        .strip_prefix('!')
        .is_some_and(|rest| rest.is_empty() || rest.trim_start() != rest);
    if let Some(message) = bracket_refusal(strip_block_prefix(&segment.text)) {
        if (segment.statement_start && !negated) || message == HERE_STRING_MSG {
            return Part { label, effect: PartEffect::Refuse(message.into()) };
        }
    }
    if let Some(message) = approval {
        return Part { label, effect: PartEffect::Refuse(message) };
    }
    // A brace list expands into words the analyzer never saw, and a variable
    // it cannot resolve stops the command too; the shell leaves braces alone
    // where they were quoted, so only a bare run counts. Which of the two
    // answers for the part is the one written first.
    for word in &all_words {
        if word_has_brace_expansion(word) {
            return Part { label, effect: PartEffect::Refuse(BRACE_EXP_MSG.into()) };
        }
        if let Some(message) = word_variable_refusal(word) {
            return Part { label, effect: PartEffect::Refuse(message.to_string()) };
        }
    }
    // An output redirect's approval outranks a read block in the same part:
    // `cat /tmp/nope > /tmp/out` reports the out-of-tree target.
    if let Some(target) = redirect_word(words) {
        let raw = target.text();
        let expanded = expand_target(target);
        let effect = match target_refusal(&raw, &expanded, true, cwd, roots) {
            Some(message) => PartEffect::Refuse(message.to_string()),
            None => PartEffect::Write { verb: String::new(), path: expanded, redirect: true },
        };
        return Part { label, effect };
    }
    if cmd != "rm" && cmd != "rmdir" && command_named_by_path(&words_texts) {
        return Part { label, effect: PartEffect::Unknown };
    }
    if let Some(phrase) = read_verb_phrase(&cmd) {
        if let Some(message) = read_block(&cmd, phrase, &words_texts, text, cwd, roots) {
            return Part { label, effect: PartEffect::Blocked(message) };
        }
    }
    if cmd == "git" {
        if let Some(message) = git_read_block(&words_texts, cwd, roots) {
            return Part { label, effect: PartEffect::Blocked(message) };
        }
    }
    if cmd == "cp" && words.len() >= 3 {
        for source in &words[1..words.len()-1] {
            let source = expand_target(source);
            if !path_inside_dirs(cwd, roots, &source) && !bash_flow::definition_read(cwd, roots, &source) {
                return Part { label, effect: PartEffect::Blocked(outside_message_for_copy(cwd, roots, &source)) };
            }
        }
    }
    // Any other command given a file on stdin reads it the same way.
    if let Some(message) = input_redirect_block(words, cwd, roots) {
        return Part { label, effect: PartEffect::Blocked(message) };
    }
    let class = match classify_words(words) {
        Class::ReadOnly | Class::Unknown => {
            if matches!(crate::bash_ast::readonly::check(text, false), crate::bash_ast::readonly::RoVerdict::Allow) {
                Class::ReadOnly
            } else {
                Class::Unknown
            }
        }
        other => other,
    };
    match class {
        Class::ReadOnly => Part { label, effect: PartEffect::ReadOnly },
        Class::Unknown => Part { label, effect: PartEffect::Unknown },
        Class::Cd { target } => {
            let text = match target {
                Some(i) => expand_target(&words[i]),
                None => home_dir().display().to_string(),
            };
            let outside = !path_inside_dirs(cwd, roots, &text);
            Part { label, effect: PartEffect::Cd { target: resolved_display(cwd, &text), outside } }
        }
        Class::Write { verb, target } => {
            let Some(i) = target else {
                return Part { label, effect: PartEffect::Unknown };
            };
            // A path the analyzer cannot read is refused before its directory
            // is weighed: what the command was given is not the name bash
            // builds at run time.
            if words.iter().skip(1).any(|word| {
                let text = word.text();
                text.contains(TRACKED_MARKER) || text.contains(SUB_OPEN)
            }) {
                return Part {
                    label,
                    effect: PartEffect::Refuse(write_target_runtime_msg(&cmd)),
                };
            }
            let raw = words[i].text();
            let expanded = expand_target(&words[i]);
            let effect = match target_refusal(&raw, &expanded, false, cwd, roots) {
                Some(message) => PartEffect::Refuse(message.to_string()),
                None => PartEffect::Write { verb, path: expanded, redirect: false },
            };
            Part { label, effect }
        }
    }
}

// ---------------------------------------------------------------------------
// Dangerous removals
//
// `rm` and `rmdir` get their own check ahead of the path rules: a target that
// would take a system directory, the workspace itself or something the parser
// cannot resolve is refused with a message of its own, whatever the path
// rules would have said about it.
// ---------------------------------------------------------------------------

const DANGER_REQUIRES: &str =
    "This requires explicit approval and cannot be auto-allowed by permission rules.";
const DANGER_CRITICAL: &str = "This command would remove a critical system directory.";
const DANGER_WORKSPACE: &str = "This command would remove a workspace directory (the working \
                                directory, an additional working directory, or one of their \
                                parent directories).";
const DANGER_STATIC: &str =
    "This command's removal target cannot be statically resolved to a directory.";
const DANGER_CD_GLOB: &str = "This command changes directories before the removal, so the \
                              relative glob target cannot be statically resolved.";
const DANGER_GLOB_TRAVERSE: &str =
    "This command's glob pattern traverses directories that cannot be statically enumerated.";
const DANGER_MOUNTED: &str = "This command would remove a mounted drive, the folder that holds \
                              mounted drives, or a file or folder at the top level of a drive.";
const DANGER_MOUNTED_TAIL: &str = "If you meant something deeper inside, name it by its full path.";
const DANGER_SUBST: &str = "the target is the output of a command substitution (`$(...)` or \
                            backticks) and cannot be checked before the command runs.";
const DANGER_SUBST_TAIL: &str =
    "Run the substitution on its own first, then remove the literal paths it prints.";

const DANGER_REASON_CRITICAL: &str = "critical path";
const DANGER_REASON_WORKSPACE: &str = "working directory or its ancestor";
const DANGER_REASON_STATIC: &str = "statically-unresolvable target";
const DANGER_REASON_MOUNTED: &str = "mounted drive path";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Danger {
    message: String,
    reason: String,
}

fn danger_message(command: &str, target: &str, category: &str, reason: &str) -> Danger {
    Danger {
        message: format!(
            "Dangerous {command} operation detected: '{target}'\n\n{reason} {DANGER_REQUIRES}"
        ),
        reason: format!("Dangerous {command} operation on {category}: {target}"),
    }
}

fn substitution_danger(command: &str) -> Danger {
    Danger {
        message: format!(
            "Dangerous {command} operation detected: {DANGER_SUBST} {DANGER_REQUIRES}\n\n\
             {DANGER_SUBST_TAIL}"
        ),
        reason: format!(
            "Dangerous {command} operation on {DANGER_REASON_STATIC}: command substitution output"
        ),
    }
}

fn scan_substitution(chars: &[char], i: usize) -> Option<usize> {
    match chars[i] {
        '$' if chars.get(i + 1) == Some(&'(') && chars.get(i + 2) != Some(&'(') => {
            let mut depth = 0usize;
            for (at, c) in chars.iter().enumerate().skip(i + 1) {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(at + 1);
                        }
                    }
                    '\'' => return None,
                    _ => {}
                }
            }
            None
        }
        '`' => chars[i + 1..].iter().position(|c| *c == '`').map(|offset| i + offset + 2),
        _ => None,
    }
}

fn first_substitution_span(chars: &[char]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < chars.len() {
        if matches!(chars[i], '$' | '`') {
            if let Some(end) = scan_substitution(chars, i) {
                return Some((i, end));
            }
        }
        i += 1;
    }
    None
}

fn substitution_only_target(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut found = false;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '"' | '/' | '*' => i += 1,
            '$' | '`' => match scan_substitution(&chars, i) {
                Some(end) => {
                    found = true;
                    i = end;
                }
                None => return false,
            },
            _ => return false,
        }
    }
    found
}

fn substitution_target_danger(
    written: &str,
    command: &str,
    recursive: bool,
    cwd: &Path,
    roots: &[PathBuf],
    home: &str,
) -> Option<Danger> {
    if command != "rm" && command != "rmdir" {
        return None;
    }
    if substitution_only_target(written) {
        return (command == "rm" && recursive).then(|| substitution_danger(command));
    }
    let chars: Vec<char> = written.chars().collect();
    let (start, end) = first_substitution_span(&chars)?;
    let prefix: String =
        chars[..start].iter().collect::<String>().trim_matches('"').to_string();
    let suffix: String = chars[end..].iter().collect::<String>().trim_matches('"').to_string();
    // Anything but a run of slashes and stars after the substitution is a
    // path component the analyzer cannot see.
    if !suffix.chars().all(|c| c == '/' || c == '*') || !prefix.ends_with('/') {
        return None;
    }
    let target = if prefix.starts_with('/') {
        prefix
    } else {
        normalize(&cwd.join(prefix)).display().to_string()
    };
    if critical_removal(&target, home) {
        return Some(danger_message(command, &target, DANGER_REASON_CRITICAL, DANGER_CRITICAL));
    }
    if workspace_removal(&target, cwd, roots) {
        return Some(danger_message(command, &target, DANGER_REASON_WORKSPACE, DANGER_WORKSPACE));
    }
    None
}

fn recursive_removal(args: &[Word]) -> bool {
    args.iter().any(|word| {
        let text = word.text();
        text.starts_with("--r")
            || (text.starts_with('-') && text[1..].chars().any(|c| c == 'r' || c == 'R'))
    })
}

fn fold_path(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    format!("/{}", out.join("/"))
}

fn macos_alias(path: &str) -> String {
    for plain in ["etc", "var", "tmp", "home"] {
        let private = format!("/private/{plain}");
        if path == private {
            return format!("/{plain}");
        }
        if let Some(rest) = path.strip_prefix(&private) {
            if rest.starts_with('/') {
                return format!("/{plain}{rest}");
            }
        }
    }
    path.to_string()
}

fn drop_dot_components(path: &str) -> String {
    path.split('/')
        .enumerate()
        .filter(|(at, part)| !(*part == "." && *at > 0))
        .map(|(_, part)| part)
        .collect::<Vec<_>>()
        .join("/")
}

fn trimmed_slashes(path: &str) -> &str {
    if path == "/" {
        return path;
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/"
    } else {
        trimmed
    }
}

fn critical_removal(target: &str, home: &str) -> bool {
    #[cfg(windows)]
    if target.as_bytes().get(1) == Some(&b':') && Path::new(target).is_absolute() {
        // A resolved drive path may have no forward slashes. Use the Git
        // Bash root, drive-child and home checks, not POSIX component counts.
        return crate::bash_ast::rm::critical_path(target, home);
    }
    if target == "*" || target.ends_with("/*") {
        return true;
    }
    let home = trimmed_slashes(&macos_alias(home)).to_ascii_lowercase();
    for variant in [target.to_string(), drop_dot_components(target)] {
        let aliased = macos_alias(&variant);
        let path = trimmed_slashes(&aliased);
        if path == "/" || path.to_ascii_lowercase() == home {
            return true;
        }
        match path.rfind('/') {
            Some(0) => return true,
            None => return true,
            _ => {}
        }
    }
    false
}

fn workspace_removal(target: &str, cwd: &Path, roots: &[PathBuf]) -> bool {
    let folded = fold_path(&macos_alias(&fold_path(target))).to_ascii_lowercase();
    let mut dirs: Vec<PathBuf> = vec![cwd.to_path_buf()];
    dirs.extend(roots.iter().cloned());
    dirs.iter().any(|dir| {
        let dir = fold_path(&macos_alias(&dir.display().to_string())).to_ascii_lowercase();
        folded == "/"
            || dir == folded
            || dir.starts_with(&format!("{folded}/"))
    })
}

fn mounted_removal(target: &str) -> bool {
    let folded = fold_path(target).to_ascii_lowercase();
    let parts: Vec<&str> = folded.trim_start_matches('/').split('/').filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        ["volumes", rest @ ..] => rest.len() <= 2,
        ["system", "volumes", rest @ ..] => rest.len() <= 2,
        ["mnt", rest @ ..] => rest.len() == 1 || (rest.len() == 2 && rest[0].len() == 1),
        ["media", rest @ ..] => rest.len() <= 3,
        ["run", "media", rest @ ..] => rest.len() <= 3,
        _ => false,
    }
}

fn strip_glob_suffix(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    let base = trimmed.trim_end_matches('*');
    if base.len() == trimmed.len() || !base.ends_with('/') {
        return None;
    }
    let rest = base.trim_end_matches('/');
    Some(if rest.is_empty() { "/".to_string() } else { rest.to_string() })
}

fn glob_component(text: &str) -> bool {
    text.contains('*') || text.contains('?') || text.contains('[')
}

fn operand_words<'a>(args: &'a [Word]) -> Vec<&'a Word> {
    let mut out = Vec::new();
    let mut passthrough = false;
    let mut started = false;
    for word in args {
        let text = word.text();
        if passthrough || started {
            out.push(word);
        } else if text == "--" {
            passthrough = true;
        } else if text == "-" || !text.starts_with('-') {
            out.push(word);
            started = true;
        }
    }
    out
}

const TOP_LEVEL_NAMES: &[&str] = &[
    "bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "media", "mnt",
    "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var", "snap", "nix",
    "lost+found", "private", "cores", "Applications", "Library", "System", "Users", "Volumes",
    "Windows", "ProgramData", "cygdrive",
];

const SHELL_COMMANDS: &[&str] =
    &["bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "pdksh"];

fn written_text(word: &Word) -> String {
    let mut out = String::new();
    for (text, ctx) in &word.parts {
        match ctx {
            QuoteCtx::Bare => out.push_str(text),
            QuoteCtx::Double => {
                out.push('"');
                out.push_str(text);
                out.push('"');
            }
            QuoteCtx::Single => {
                out.push('\'');
                out.push_str(text);
                out.push('\'');
            }
        }
    }
    out
}

fn leading_variable(text: &str) -> Option<(String, String)> {
    let mut rest = text;
    let quoted = rest.starts_with('"');
    if quoted {
        rest = &rest[1..];
    }
    let after = rest.strip_prefix('$')?;
    let (name, tail) = if let Some(braced) = after.strip_prefix('{') {
        let end = braced.find('}')?;
        (&braced[..end], &braced[end + 1..])
    } else {
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        (&after[..end], &after[end..])
    };
    let named = !name.is_empty()
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !named {
        return None;
    }
    let tail = if quoted { tail.strip_prefix('"')? } else { tail };
    Some((name.to_string(), tail.to_string()))
}

fn variable_removal(words: &[Word], in_sub: bool) -> Option<Danger> {
    let mut start = 0;
    while start < words.len() && is_env_assignment(&words[start].text()) {
        start += 1;
    }
    let words = &words[start..];
    let name = words.first()?.text();
    let command = program_name(&name).to_string();
    if command != "rm" && command != "rmdir" {
        return None;
    }
    let line = words.iter().map(written_text).collect::<Vec<_>>().join(" ");
    for word in operand_words(&words[1..]) {
        // A variable the analyzer can expand is answered by the path rules.
        let expanded = expand_target(word);
        let Some((var, rest)) = leading_variable(&expanded) else { continue };
        let written = written_text(word);
        if !rest.starts_with('/') {
            continue;
        }
        let mut normalized = String::new();
        for part in rest.split('/').filter(|part| !part.is_empty()) {
            normalized.push('/');
            normalized.push_str(part);
        }
        let top = normalized
            .strip_prefix('/')
            .filter(|top| !top.contains('/'))
            .filter(|top| TOP_LEVEL_NAMES.contains(top));
        let root_target = normalized.is_empty() || normalized == "/*";
        if !root_target && top.is_none() {
            continue;
        }
        let suffix = if in_sub { " (inside a command substitution)" } else { "" };
        let reason = match top {
            Some(top) => format!(
                "it becomes `{normalized}`. {DANGER_REQUIRES}\n\nThis check does not fire on a \
                 target that cannot expand to a top-level directory: rewrite it as \
                 `\"${{{var}:?}}\"{rest}`, which makes the shell stop with an error instead of \
                 removing /{top} when ${var} is unset or empty (it is not set in the environment \
                 this command inherits), or use a literal absolute path."
            ),
            None => format!(
                "it becomes `/`, `/*` or a top-level path. {DANGER_REQUIRES}\n\nThis check does \
                 not fire on a target that cannot expand to the filesystem root: rewrite it as \
                 `\"${{{var}:?}}\"{rest}`, which makes the shell stop with an error instead of \
                 running {command} when ${var} is unset or empty, or use a literal absolute path."
            ),
        };
        let short = if in_sub { " inside command substitution" } else { "" };
        let hint = match top {
            Some(top) => format!(
                " (rewrite it as \"${{{var}:?}}\"{rest} or use a literal path: when ${var} is \
                 empty this removes /{top})"
            ),
            None => {
                format!(" (rewrite it as \"${{{var}:?}}\"{rest} or use a literal path)")
            }
        };
        return Some(Danger {
            message: format!(
                "Dangerous {command} operation detected in `{line}`{suffix}. The target \
                 '{written}' is a shell variable expansion: when ${var} is unset or empty \
                 {reason}"
            ),
            reason: format!(
                "Dangerous {command} operation on possibly-empty variable path{short}: {written} \
                 in `{line}`{hint}"
            ),
        });
    }
    None
}

fn dangerous_script(
    script: &str,
    cwd: &Path,
    roots: &[PathBuf],
    in_sub: bool,
) -> Option<Danger> {
    let mut cd_before = false;
    for part in simple_commands(script) {
        let text = strip_shell_keywords(&part.text);
        let words = analyze_tokens(text);
        if let Some(danger) = dangerous_removal(&words, cwd, roots, cd_before, in_sub) {
            return Some(danger);
        }
        if words.first().is_some_and(|word| program_name(&word.text()) == "cd") {
            cd_before = true;
        }
    }
    None
}

#[cfg(windows)]
fn windows_removal(command: &str, args: &[Word], cwd: &Path, roots: &[PathBuf], cd_before: bool) -> Option<Danger> {
    use crate::bash_ast::perm::{self, Env, Reason, Safety, B};
    let words: Vec<String> = args.iter().map(expand_target).filter(|text| text.starts_with('-') || !(text.is_empty() || text.contains(['$', '`']))).collect();
    let no_guard = |_: &str| -> Option<Safety> { None };
    let no_deny = |_: &str, _: &'static str| -> Option<&'static str> { None };
    let not_carried = |_: &str| -> Option<String> { None };
    let not_internal = |_: &str| false;
    let env = Env {
        cwd: cwd.display().to_string(),
        roots: roots.iter().map(|root| root.display().to_string()).collect(),
        home: home_dir().display().to_string(),
        mode: perm::Mode::Default,
        offer_accept_edits: false,
        guard: &no_guard,
        allow_rules: Vec::new(),
        deny_rules: Vec::new(),
        ask_rules: Vec::new(),
        read_dirs: Vec::new(),
        reads_checked: false,
        denied: &no_deny,
        carried_out: &not_carried,
        internal: &not_internal,
    };
    let checked = crate::bash_ast::rm::j_dollar(&env, command, &words, cd_before, cd_before);
    match checked.reason {
        Some(Reason::Safety { reason, .. }) if checked.b == B::Ask => Some(Danger { message: checked.message, reason }),
        _ => None,
    }
}

fn dangerous_removal(
    words: &[Word],
    cwd: &Path,
    roots: &[PathBuf],
    cd_before: bool,
    in_sub: bool,
) -> Option<Danger> {
    // A wrapper hands the removal its words: `timeout 5 rm -rf /` removes the
    // same target as the bare command.
    let texts: Vec<String> = words.iter().map(Word::text).collect();
    let words = match unwrap_wrappers(&texts) {
        Ok((unwrapped, _)) if unwrapped.len() < words.len() => {
            let at = words.len() - unwrapped.len();
            let tail_matches = words[at..]
                .iter()
                .map(Word::text)
                .eq(unwrapped.iter().map(|text| text.to_string()));
            if tail_matches {
                &words[at..]
            } else {
                words
            }
        }
        _ => words,
    };
    let name = words.first()?.text();
    let command = program_name(&name).to_string();
    let args = &words[1..];
    // A shell handed a `-c` script runs the commands in it; they are checked
    // as if they ran here.
    if SHELL_COMMANDS.contains(&command.as_str()) {
        let mut rest = args.iter();
        while let Some(word) = rest.next() {
            let text = word.text();
            if text.starts_with("--") || !text.starts_with('-') {
                continue;
            }
            if text[1..].contains('c') {
                return rest.next().and_then(|script| {
                    dangerous_script(&script.text(), cwd, roots, in_sub)
                });
            }
        }
        return None;
    }
    if command != "rm" && command != "rmdir" {
        return None;
    }
    if let Some(danger) = variable_removal(words, in_sub) {
        return Some(danger);
    }
    #[cfg(windows)]
    if let Some(danger) = windows_removal(&command, args, cwd, roots, cd_before) {
        return Some(danger);
    }
    let recursive = recursive_removal(args);
    let home = home_dir().display().to_string();
    let cwd_text = cwd.display().to_string();
    let mut last: Option<(String, String, String, bool)> = None;
    for word in operand_words(args) {
        // A target written with a command substitution cannot be checked
        // before the command runs; the directory in front of it can.
        if let Some(danger) = substitution_target_danger(
            &written_text(word),
            &command,
            recursive,
            cwd,
            roots,
            &home,
        ) {
            return Some(danger);
        }
        let written = expand_target(word);
        // A target the analyzer cannot expand is refused by the variable
        // checks, which run before the parts are classified.
        if written.is_empty() || written.contains('$') || written.contains('`') {
            continue;
        }
        let absolute = Path::new(&written).is_absolute();
        let target = if absolute {
            written.clone()
        } else {
            normalize(&cwd.join(&written)).display().to_string()
        };
        let mut base = target.clone();
        while let Some(stripped) = strip_glob_suffix(&base) {
            base = fold_path(&stripped);
        }
        let globbed = base != target;
        if cd_before && globbed && !absolute && target.ends_with("/*") {
            return Some(danger_message(&command, &target, DANGER_REASON_STATIC, DANGER_CD_GLOB));
        }
        let mut relative = base.clone();
        if !absolute {
            let prefix = format!("{cwd_text}/");
            if let Some(rest) = base.strip_prefix(&prefix) {
                relative = rest.to_string();
            } else if base == cwd_text {
                relative = String::new();
            }
        }
        let dotdot_dir = has_dotdot_after_dir(&written);
        let dotdot_glob = !absolute
            && (written == ".."
                || written.starts_with("../")
                || written.contains("/../")
                || written.ends_with("/.."))
            && target.ends_with("/*");
        let rmdir_p = command == "rmdir" && target.ends_with("/*") && args.iter().any(|word| {
            let text = word.text();
            text.starts_with("--p") || (text.starts_with('-') && text[1..].contains('p'))
        });
        // A glob in a component that is not the last one expands over
        // directories the pattern does not name. A pattern that is nothing but
        // `*` components names the contents of its base directory, which the
        // base's own check answers.
        let glob_before = !absolute
            && match written.trim_end_matches('/').rfind('/') {
                Some(at) => {
                    glob_component(&written[..at])
                        && !written[..at].split('/').all(|part| part == "*" || part == "**")
                }
                None => false,
            };
        // A relative pattern ending in a bare `*` plus a slash names the
        // directories under one, which cannot be enumerated before the run.
        let dir_glob = !absolute
            && written.ends_with("*/")
            && written.trim_end_matches('/').rsplit('/').next() == Some("*");
        let traverse = globbed && glob_traverse(&target, &base, &relative);
        if globbed
            && (dotdot_dir
                || written.contains("$(")
                || written.contains('`')
                || written.starts_with('~')
                || dotdot_glob
                || rmdir_p
                || (glob_before && !traverse)
                || dir_glob)
        {
            return Some(danger_message(&command, &target, DANGER_REASON_STATIC, DANGER_STATIC));
        }
        if !globbed || !glob_component(&relative) {
            let mut variants = vec![base.clone()];
            if globbed {
                let resolved = canonical_path(Path::new(&base));
                let resolved = resolved.display().to_string();
                if resolved != base {
                    variants.push(resolved);
                }
            }
            for candidate in &variants {
                if critical_removal(candidate, &home) {
                    return Some(danger_message(&command, &target, DANGER_REASON_CRITICAL, DANGER_CRITICAL));
                }
                if workspace_removal(candidate, cwd, roots) {
                    return Some(danger_message(&command, &target, DANGER_REASON_WORKSPACE, DANGER_WORKSPACE));
                }
            }
        }
        if command == "rm" && (recursive || globbed) && mounted_removal(&target) {
            return Some(Danger {
                message: format!(
                    "Dangerous {command} operation detected: '{target}'\n\n{DANGER_MOUNTED} \
                     {DANGER_REQUIRES}\n\n{DANGER_MOUNTED_TAIL}"
                ),
                reason: format!(
                    "Dangerous {command} operation on {DANGER_REASON_MOUNTED}: {target}"
                ),
            });
        }
        last = Some((target, base, relative, globbed));
    }
    if let Some((target, base, relative, true)) = last {
        if glob_traverse(&target, &base, &relative) {
            return Some(danger_message(&command, &target, DANGER_REASON_STATIC, DANGER_GLOB_TRAVERSE));
        }
    }
    None
}

fn glob_traverse(target: &str, base: &str, relative: &str) -> bool {
    if !target.ends_with("/*") {
        return false;
    }
    let count = |text: &str, glob: bool| {
        text.split(['/', '\\'])
            .filter(|part| !part.is_empty() && *part != ".")
            .filter(|part| !glob || glob_component(part))
            .count()
    };
    count(target, false).saturating_sub(count(base, false)) + count(relative, true) > 1
}

// ---------------------------------------------------------------------------
// Analyzer refusals
//
// A command whose effect the analyzer cannot see is refused before anything
// else is decided: wrappers it cannot look through, builtins that re-parse
// their arguments, and programs whose own arguments (find, awk, jq) can do
// more than the argv shows. These outrank a read block in another part of the
// same compound command.
// ---------------------------------------------------------------------------

struct RulePatterns {
    a_st: regex::Regex,
    numeric: regex::Regex,
    subscripted: regex::Regex,
    subscripted_start: regex::Regex,
    duration: regex::Regex,
    option_value: regex::Regex,
    timeout_long_value: regex::Regex,
    timeout_short_value: regex::Regex,
    plain_operand: regex::Regex,
    command_flags: regex::Regex,
    decl_f: regex::Regex,
    decl_u: regex::Regex,
    decl_eval: regex::Regex,
    decl_typeset: regex::Regex,
    decl_m: regex::Regex,
    decl_t: regex::Regex,
    print_p: regex::Regex,
    jobs_x: regex::Regex,
    fc_flags: regex::Regex,
    compgen_flags: regex::Regex,
    xargs_awk_value: regex::Regex,
    jq_system: regex::Regex,
    jq_include: regex::Regex,
    jq_flags: regex::Regex,
    awk_system: regex::Regex,
    awk_pipe: regex::Regex,
    awk_getline: regex::Regex,
    awk_at: regex::Regex,
    awk_extension: regex::Regex,
    awk_inet: regex::Regex,
    awk_option: regex::Regex,
    awk_option_long: regex::Regex,
    find_glob: regex::Regex,
    find_arg_option: regex::Regex,
    find_newer_option: regex::Regex,
    find_pointer_option: regex::Regex,
    newline_hash: regex::Regex,
}

static RULES: std::sync::LazyLock<RulePatterns> = std::sync::LazyLock::new(|| {
    let re = |pattern: &str| regex::Regex::new(pattern).unwrap();
    RulePatterns {
        a_st: re(r"^-?(?:0[xX][0-9a-fA-F]+|[0-9]+#[0-9a-zA-Z]+|[0-9]+)$"),
        numeric: re(r"^(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)$"),
        subscripted: re(r"[A-Za-z_][A-Za-z0-9_]*\["),
        subscripted_start: re(r"^[A-Za-z_][A-Za-z0-9_]*\["),
        duration: re(r"^\d+(?:\.\d+)?[smhd]?$"),
        option_value: re(r"^[A-Za-z0-9_.+-]+$"),
        timeout_long_value: re(r"^--(?:kill-after|signal)=[A-Za-z0-9_.+-]+$"),
        timeout_short_value: re(r"^-[ks][A-Za-z0-9_.+-]+$"),
        plain_operand: re(r"^[\w./~+-]+$"),
        command_flags: re(r"^-[pvV]+$"),
        decl_f: re(r"^[+-].*f"),
        decl_u: re(r"^[+-].*[uU]"),
        decl_eval: re(r"^[-+].*[nialuAEFLRZ]"),
        decl_typeset: re(r"^[+-].*[iluEFLRZ]"),
        decl_m: re(r"^[+-].*m"),
        decl_t: re(r"^[+-].*T"),
        print_p: re(r"^[+-][-+\w]*P"),
        jobs_x: re(r"^[+-].*x"),
        fc_flags: re(r"^[+-].*[es]"),
        compgen_flags: re(r"^[+-].*[CFW]"),
        xargs_awk_value: re(r"^(?:-[FvW]$|--(?:fie|a$|as))"),
        jq_system: re(r"\bsystem\s*\("),
        jq_include: re(r"\b(?:include|import)\b"),
        jq_flags: re(r"^(?:-[A-Za-z]*[fL]|--(?:from-file|rawfile|slurpfile|library-path)(?:$|=))"),
        awk_system: re(r"system[\s\\]*\("),
        awk_pipe: re(r#"(?:^|[^|])\|&?[^/|%";#{}]*""#),
        awk_getline: re(r"(?:^|[^|])\|&?[\s\\]*getline\b"),
        awk_at: re(r"@[\s\\]*(?:load|include)\b|@[\s\\]*\w+(?:::\w+)?(?:\[[^\]]*\])*[\s\\]*\("),
        awk_extension: re(r"extension[\s\\]*\("),
        awk_inet: re(r#""/inet[46]?/"#),
        awk_option: re(r"^-[bcCghIkMnNOPrsStV]*[fEileDW]"),
        awk_option_long: re(r"^--(?:fil|e|i|lo|s|de)"),
        find_glob: re(r"[\[\]*?]"),
        find_arg_option: re(r"^-[dsx]+f$"),
        find_newer_option: re(r"^-newer[aBcm][aBcmt]$"),
        find_pointer_option: re(r"^-(?:[EHLPXdsx]*D|f|[dsx]*[EHLPX][EHLPXdsx]*f)$"),
        newline_hash: re(r"\n\s*#"),
    }
});

const ZSH_BUILTINS: &[&str] = &[
    "zmodload", "emulate", "sysopen", "sysread", "syswrite", "sysseek", "zpty", "ztcp", "zsocket",
    "zf_rm", "zf_mv", "zf_ln", "zf_chmod", "zf_chown", "zf_mkdir", "zf_rmdir", "zf_chgrp", "repeat",
    "foreach", "zcompile", "setopt", "unsetopt", "disable", "shopt", "autoload", "functions",
];
const EVAL_LIKE: &[&str] = &[
    "eval", "source", ".", "exec", "nocorrect", "fc", "coproc", "trap", "enable", "mapfile",
    "readarray", "hash", "bind", "complete", "compgen", "alias", "let",
];
const STARTS_ANYTHING: &[&str] = &[
    "watch", "ionice", "chrt", "setsid", "taskset", "strace", "ltrace", "script", "flock",
    "unshare", "nsenter",
];
const AWK_FAMILY: &[&str] = &["awk", "gawk", "mawk", "nawk"];
const SHELL_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "fi", "while", "until", "for", "in", "do", "done", "case",
    "esac", "function", "select",
];
const DECLARATION_LIKE: &[&str] = &[
    "declare", "typeset", "local", "export", "readonly", "private", "float", "integer",
];
const FLAG_TAKING: &[&str] = &[
    "declare", "typeset", "local", "export", "readonly", "print", "getopts", "set", "zparseopts",
    "zformat", "zstyle", "autoload", "shift", "exit", "return", "break", "continue", "bye",
    "logout", "vared", "private", "getln", "zregexparse", "float", "integer",
];
const SET_O_SAFE: &[&str] = &[
    "pipefail", "errexit", "nounset", "xtrace", "noglob", "noclobber", "verbose", "monitor",
    "notify", "vi", "emacs", "errtrace", "functrace", "hashall", "physical", "ignoreeof",
];
const SET_LETTER_SAFE: &[char] = &['e', 'u', 'x', 'f', 'C', 'v', 'm', 'b', 'E', 'T', 'h', 'P', 'n'];
const READ_NUMERIC_FLAGS: &[&str] = &["-t", "-n", "-N"];
const READ_OPERAND_FLAGS: &[&str] = &["-p", "-d", "-n", "-N", "-t", "-u", "-i"];
const TEST_VALUE_FLAGS: &[&str] = &["-v", "-R", "-t"];
const TEST_COMPARE: &[&str] = &["-eq", "-ne", "-lt", "-le", "-gt", "-ge"];
const TEST_UNARY: &[&str] = &[
    "-n", "-z", "-e", "-f", "-d", "-r", "-w", "-x", "-s", "-a", "-b", "-c", "-g", "-h",
    "-k", "-p", "-S", "-L", "-t", "-u", "-O", "-G", "-N", "-v", "-R",
];
const TEST_BINARY: &[&str] = &[
    "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "=", "==", "!=", "<", ">", "-nt", "-ot", "-ef",
    "=~",
];
const TEST_MISSING_RHS_MSG: &str =
    "Test command comparison is missing its right-hand side — parser dropped consumed bytes";
const APPROVAL_MSG: &str = "This command requires approval";
const TEST_BRACKET_MSG: &str =
    "A test in brackets in this command can't be checked before it runs";

pub fn test_status_swallowed(command: &str) -> bool {
    let command = mask_shell_text(command);
    let segments = simple_commands(&command);
    // A trailing comment is not a command of its own.
    let Some(last) = segments
        .iter()
        .rev()
        .find(|part| !part.text.trim().is_empty() && !part.text.trim().starts_with('#'))
    else {
        return false;
    };
    let words = analyze_tokens(&last.text);
    let Some(first) = words.first() else { return false };
    matches!(program_name(&first.text()), "[" | "test")
}

const HERE_STRING_MSG: &str = "A here-string in this command can't be checked before it runs";

fn is_redirect_operator(arg: &str) -> bool {
    matches!(arg, ">" | ">>" | "<" | "<<" | "<<<") || (arg.len() > 1 && arg.starts_with('<'))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RedirKind {
    Output,
    Input,
    HereString,
    Heredoc,
}

fn first_redirect(text: &str) -> Option<RedirKind> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\'' => {
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    i += 1;
                }
                i += 1;
            }
            '"' => {
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\\' {
                        i += 2;
                        continue;
                    }
                    if chars[i] == '"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            '\\' => i += 2,
            '>' => return Some(RedirKind::Output),
            '<' if chars.get(i + 1) == Some(&'<') => {
                return Some(if chars.get(i + 2) == Some(&'<') {
                    RedirKind::HereString
                } else {
                    RedirKind::Heredoc
                });
            }
            '<' => return Some(RedirKind::Input),
            _ => i += 1,
        }
    }
    None
}

fn redirect_only(text: &str) -> bool {
    let words = analyze_tokens(text);
    let mut i = 0;
    while i < words.len() {
        let word = &words[i];
        let value = word.text();
        let bare = word.is_bare();
        let next_is_output = words
            .get(i + 1)
            .map_or(false, |next| next.is_bare() && matches!(next.text().as_str(), ">" | ">>"));
        if bare && !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()) && next_is_output
        {
            i += 1;
            continue;
        }
        if bare && (value == ">" || value == ">>" || value == "<" || value == "<<" || value == "<<<")
        {
            i += 2;
            continue;
        }
        // `&>` and `&>>` arrive as an `&` word before the operator.
        if bare && value == "&" && next_is_output {
            i += 3;
            continue;
        }
        // `2>file`, `&>file` and `2>&1` carry the operator inside the word.
        if bare && value.len() > 1 {
            let body = value.trim_start_matches(|c: char| c.is_ascii_digit());
            if body.starts_with('>') || body.starts_with("&>") {
                i += 1;
                continue;
            }
        }
        if bare && value.starts_with('<') && value.len() > 1 {
            i += 1;
            continue;
        }
        return false;
    }
    true
}

fn pipe_chunks(command: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut single = false;
    let mut double = false;
    let mut chars = command.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' if !single => {
                chars.next();
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '|' if !single && !double => {
                if matches!(chars.peek(), Some((_, '|'))) {
                    chars.next();
                    continue;
                }
                out.push(command[start..i].trim().to_string());
                start = i + 1;
                if command[start..].starts_with('&') {
                    start += 1;
                }
            }
            _ => {}
        }
    }
    out.push(command[start..].trim().to_string());
    out
}

fn pipeline_effect(parts: &[Part], piped: &[bool], chunks: &[String]) -> BashEffect {
    let mut chunk_of: Vec<usize> = Vec::with_capacity(parts.len());
    let mut chunk = 0usize;
    for (i, _) in parts.iter().enumerate() {
        if piped.get(i).copied().unwrap_or(false) {
            chunk += 1;
        }
        chunk_of.push(chunk);
    }
    let count = chunk + 1;
    let mut refuses: Vec<Option<String>> = vec![None; count];
    let mut dangerous: Vec<Option<Danger>> = vec![None; count];
    let mut listed = vec![false; count];
    let mut redirects: Vec<Option<&Part>> = vec![None; count];
    for (i, part) in parts.iter().enumerate() {
        let at = chunk_of[i];
        match &part.effect {
            PartEffect::Refuse(message) => {
                refuses[at].get_or_insert_with(|| message.clone());
            }
            PartEffect::Dangerous(danger) => {
                dangerous[at].get_or_insert_with(|| danger.clone());
            }
            PartEffect::Blocked(_) | PartEffect::Unknown => listed[at] = true,
            PartEffect::Cd { outside: true, .. } => listed[at] = true,
            PartEffect::Write { redirect, .. } => {
                if *redirect {
                    // A pipeline stage that is nothing but a redirect is an
                    // operation needing approval, not an answer from the
                    // redirect on its own.
                    if count > 1
                        && chunks.get(at).is_some_and(|chunk| redirect_only(chunk))
                    {
                        listed[at] = true;
                    } else if redirects[at].is_none() {
                        redirects[at] = Some(part);
                    }
                } else {
                    listed[at] = true;
                }
            }
            _ => {}
        }
    }
    let label = |at: usize| {
        chunks
            .get(at)
            .map(|chunk| {
                let label = command_label(chunk);
                // A stage that is nothing but a redirect is listed as written.
                if label.trim().is_empty() { chunk.trim().to_string() } else { label }
            })
            .unwrap_or_default()
    };
    if dangerous.iter().any(Option::is_some) {
        let labels: Vec<String> =
            (0..count).filter(|at| dangerous[*at].is_some() || listed[*at]).map(label).collect();
        return BashEffect::Subcommands { labels };
    }
    if let Some(message) = refuses.into_iter().flatten().next() {
        return BashEffect::Refuse { message: message.into(), reason: None };
    }
    if listed.iter().any(|listed| *listed) {
        let labels: Vec<String> = (0..count).filter(|at| listed[*at]).map(label).collect();
        return BashEffect::Subcommands { labels };
    }
    if let Some(part) = redirects.into_iter().flatten().next() {
        if let PartEffect::Write { verb, path, redirect } = &part.effect {
            return BashEffect::Write {
                verb: verb.clone(),
                path: path.clone(),
                redirect: *redirect,
            };
        }
    }
    BashEffect::ReadOnly
}

fn strip_block_prefix(segment: &str) -> &str {
    let mut text = segment.trim();
    loop {
        // A subshell's body is a command list of its own.
        if let Some(rest) = text.strip_prefix('(') {
            text = rest.trim_start();
            continue;
        }
        let end = text.find(|c: char| c.is_whitespace()).unwrap_or(text.len());
        if matches!(
            &text[..end],
            "if" | "then" | "elif" | "else" | "fi" | "while" | "until" | "do" | "done" | "{" | "}"
                | "for" | "in" | "select" | "case" | "esac" | "function"
        ) {
            text = text[end..].trim_start();
        } else {
            return text;
        }
    }
}

fn bracket_refusal(text: &str) -> Option<&'static str> {
    let words = analyze_tokens(text);
    let first = words.iter().find(|word| word.text() != "!")?;
    if !matches!(first.text().as_str(), "[" | "[[") {
        return None;
    }
    match first_redirect(text)? {
        RedirKind::HereString => Some(HERE_STRING_MSG),
        RedirKind::Heredoc => None,
        _ => Some(TEST_BRACKET_MSG),
    }
}

fn fused_segments(segments: &[Segment]) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    let mut i = 0;
    while i < segments.len() {
        let segment = &segments[i];
        let redirect = segments.get(i + 1).filter(|next| {
            segment.closed_bracket && !next.after_separator && redirect_only(&next.text)
        });
        if let Some(next) = redirect {
            let mut merged = segment.clone();
            merged.text = format!("{} {}", segment.text.trim_end(), next.text.trim());
            out.push(merged);
            i += 2;
            continue;
        }
        out.push(segment.clone());
        i += 1;
    }
    out
}

fn test_argument_refusal(name: &str, args: &[&str]) -> Option<String> {
    let mut tokens: Vec<&str> = args.to_vec();
    if matches!(tokens.last(), Some(&"]") | Some(&"]]")) {
        tokens.pop();
    }
    if tokens.is_empty() || tokens.iter().any(|t| matches!(*t, "&&" | "||" | "(" | ")")) {
        return None;
    }
    while tokens.first() == Some(&"!") {
        tokens.remove(0);
    }
    // A three-word conjunction is a valid `[` expression the parser keeps as
    // written; `test` reads its middle word as a flag instead.
    if tokens.len() == 3 && matches!(tokens[1], "-a" | "-o") {
        return if name == "test" { Some(APPROVAL_MSG.into()) } else { None };
    }
    let Some(first) = tokens.first().copied() else { return None };
    if TEST_BINARY.contains(&first) {
        if name == "test" {
            return None;
        }
        if tokens.len() <= 2 {
            return Some(APPROVAL_MSG.into());
        }
        let last = tokens[tokens.len() - 1];
        if TEST_BINARY.contains(&last) || TEST_UNARY.contains(&last) {
            return Some(TEST_MISSING_RHS_MSG.into());
        }
        return Some(SKIPPED_INPUT_MSG.into());
    }
    if TEST_UNARY.contains(&first) {
        if name == "test" {
            return None;
        }
        return (tokens.len() > 2).then(|| SKIPPED_INPUT_MSG.to_string());
    }
    if tokens.len() >= 2 && TEST_BINARY.contains(&tokens[1]) {
        if tokens.len() == 2 {
            return Some(if name == "test" {
                APPROVAL_MSG.into()
            } else {
                TEST_MISSING_RHS_MSG.into()
            });
        }
        if tokens.len() > 3 {
            // `test` reports too many arguments while it runs; only the
            // bracketed form hands the line back as input it skipped.
            if name == "test" {
                return None;
            }
            return Some(SKIPPED_INPUT_MSG.into());
        }
        return None;
    }
    if name == "test" {
        // `test` reads an unknown two-word form as a runtime error, not as
        // input the parser skipped.
        return None;
    }
    (tokens.len() > 1).then(|| SKIPPED_INPUT_MSG.to_string())
}
const FIND_ACTION_OPTIONS: &[&str] = &[
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-rm", "-fprint", "-fprint0", "-fprintf",
    "-fls", "-files0-from",
];
const FIND_OPERAND_OPTIONS: &[&str] = &[
    "-name", "-iname", "-path", "-ipath", "-lname", "-ilname", "-regex", "-iregex", "-wholename",
    "-iwholename", "-samefile", "-newer", "-anewer", "-cnewer", "-mnewer", "-perm", "-user",
    "-group", "-uid", "-gid", "-size", "-type", "-xtype", "-fstype", "-inum", "-links", "-used",
    "-context", "-amin", "-cmin", "-mmin", "-atime", "-ctime", "-mtime", "-mindepth", "-maxdepth",
    "-printf", "-regextype", "-D", "-f", "-flags", "-Bnewer", "-Btime", "-Bmin", "-files0-from",
    "-xattrname",
];

fn program_name(text: &str) -> &str {
    let name = text.rsplit(['/', '\\']).next().unwrap_or(text);
    match name.len() {
        n if n > 4 && name[n - 4..].eq_ignore_ascii_case(".exe") => &name[..n - 4],
        _ => name,
    }
}

fn unquoted_glob(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut backtick = false;
    let mut single = false;
    let mut double = false;
    let mut token_start = true;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if backtick {
            if c == '\\' && matches!(chars.get(i + 1), Some('`' | '\\' | '$')) {
                i += 2;
            } else {
                if c == '`' {
                    backtick = false;
                }
                i += 1;
            }
        } else if single {
            if c == '\'' {
                single = false;
            }
            i += 1;
        } else if double {
            if c == '\\' && matches!(chars.get(i + 1), Some('"' | '\\' | '`')) {
                i += 2;
            } else if c == '`' {
                backtick = true;
                i += 1;
            } else {
                if c == '"' {
                    double = false;
                }
                i += 1;
            }
        } else if c == '\\' && i + 1 < chars.len() {
            if chars[i + 1] != '\n' {
                token_start = false;
            }
            i += 2;
        } else if c == '#' && token_start {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            token_start = true;
        } else if c == '`' {
            backtick = true;
            token_start = false;
            i += 1;
        } else {
            if matches!(c, '*' | '?' | '[') {
                return true;
            }
            if c == '\'' {
                single = true;
            } else if c == '"' {
                double = true;
            }
            token_start =
                matches!(c, ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | ')' | '<' | '>');
            i += 1;
        }
    }
    false
}

fn timeout_option_value(text: &str) -> bool {
    !text.is_empty() && RULES.option_value.is_match(text)
}

fn unwrap_wrappers<'a>(argv: &'a [String]) -> Result<(Vec<&'a str>, bool), String> {
    const WRAPPERS: &[&str] =
        &["time", "nohup", "timeout", "nice", "stdbuf", "env", "command", "xargs"];
    let mut n: Vec<&'a str> = argv.iter().map(String::as_str).collect();
    let mut via_xargs = false;
    loop {
        let Some(&first) = n.first() else { return Ok((n, via_xargs)) };
        let name = program_name(first);
        let wrapper = if WRAPPERS.contains(&name) { name } else { first };
        if wrapper == "time" || wrapper == "nohup" {
            n.remove(0);
            if let Some(next) = n.first().copied() {
                if !RULES.plain_operand.is_match(next) {
                    return Err(format!("'{wrapper} {next}' can't be checked before it runs"));
                }
            }
        } else if wrapper == "timeout" {
            let mut h = 1;
            while h < n.len() {
                let m = n[h];
                if matches!(m, "--foreground" | "--preserve-status" | "--verbose") {
                    h += 1;
                } else if RULES.timeout_long_value.is_match(m) {
                    h += 1;
                } else if (m == "--kill-after" || m == "--signal")
                    && n.get(h + 1).map(|v| timeout_option_value(v)).unwrap_or(false)
                {
                    h += 2;
                } else if m.starts_with("--") {
                    return Err(format!("'timeout {m}' can't be checked before it runs"));
                } else if m == "-v" {
                    h += 1;
                } else if (m == "-k" || m == "-s")
                    && n.get(h + 1).map(|v| timeout_option_value(v)).unwrap_or(false)
                {
                    h += 2;
                } else if RULES.timeout_short_value.is_match(m) {
                    h += 1;
                } else if m.starts_with('-') {
                    return Err(format!("'timeout {m}' can't be checked before it runs"));
                } else {
                    break;
                }
            }
            match n.get(h) {
                Some(duration) if RULES.duration.is_match(duration) => {
                    n = n[(h + 1).min(n.len())..].to_vec();
                }
                Some(duration) => {
                    return Err(format!(
                        "timeout duration '{duration}' can't be checked before it runs"
                    ))
                }
                None => return Ok((n, via_xargs)),
            }
        } else if wrapper == "nice" {
            let tail = |from: usize| n[from.min(n.len())..].to_vec();
            if n.get(1) == Some(&"-n")
                && n.get(2).map(|v| is_signed_int(v)).unwrap_or(false)
            {
                n = tail(3);
            } else if n.get(1).map(|v| is_negative_int(v)).unwrap_or(false) {
                n = tail(2);
            } else if let Some(arg) = n.get(1).copied() {
                if arg.contains('$') || arg.contains('`') || arg.contains('(') {
                    return Err(format!(
                        "nice argument '{arg}' contains expansion — cannot statically determine wrapped command"
                    ));
                }
                n = tail(1);
            } else {
                n = tail(1);
            }
        } else if wrapper == "env" {
            let mut h = 1;
            while h < n.len() {
                let m = n[h];
                if m.contains('=') && !m.starts_with('-') {
                    h += 1;
                } else if matches!(m, "-i" | "-0" | "-v") {
                    h += 1;
                } else if m == "-u" && n.get(h + 1).is_some() {
                    h += 2;
                } else if m.starts_with('-') {
                    return Err(format!("'env {m}' can't be checked before it runs"));
                } else {
                    break;
                }
            }
            if h < n.len() {
                n = n[h..].to_vec();
            } else {
                return Ok((n, via_xargs));
            }
        } else if wrapper == "stdbuf" {
            let mut h = 1;
            while h < n.len() {
                let m = n[h];
                if matches!(m, "-i" | "-o" | "-e") && n.get(h + 1).is_some() {
                    h += 2;
                } else if m.len() > 2
                    && m.starts_with('-')
                    && matches!(m.as_bytes()[1], b'i' | b'o' | b'e')
                {
                    h += 1;
                } else if m.starts_with("--input=")
                    || m.starts_with("--output=")
                    || m.starts_with("--error=")
                {
                    h += 1;
                } else if m.starts_with('-') {
                    return Err(format!("'stdbuf {m}' can't be checked before it runs"));
                } else {
                    break;
                }
            }
            if h > 1 && h < n.len() {
                n = n[h..].to_vec();
            } else {
                return Ok((n, via_xargs));
            }
        } else if wrapper == "command" {
            let mut h = 1;
            let mut lists = false;
            while h < n.len() && n[h].starts_with('-') && n[h] != "--" {
                let flag = n[h];
                if !RULES.command_flags.is_match(flag) {
                    return Err(format!("'command {flag}' can't be checked before it runs"));
                }
                if flag.contains('v') || flag.contains('V') {
                    lists = true;
                }
                h += 1;
            }
            if n.get(h) == Some(&"--") {
                h += 1;
            }
            if lists || h >= n.len() {
                return Ok((n, via_xargs));
            }
            n = n[h..].to_vec();
        } else if n[0] == "builtin" || n[0] == "noglob" {
            let h = if n[0] == "builtin" && n.get(1) == Some(&"--") { 2 } else { 1 };
            if h < n.len() {
                n = n[h..].to_vec();
            } else {
                return Ok((n, via_xargs));
            }
        } else if wrapper == "xargs" {
            if n.len() >= 2 && !n[1].starts_with('-') {
                n = n[1..].to_vec();
                via_xargs = true;
            } else {
                return Ok((n, via_xargs));
            }
        } else {
            return Ok((n, via_xargs));
        }
    }
}

fn is_signed_int(text: &str) -> bool {
    let rest = text.strip_prefix('-').unwrap_or(text);
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
}

fn is_negative_int(text: &str) -> bool {
    text.strip_prefix('-')
        .map(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false)
}

fn call_not_after_identifier(pattern: &regex::Regex, text: &str) -> bool {
    pattern.find_iter(text).any(|matched| {
        !text[..matched.start()]
            .chars()
            .next_back()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
    })
}

fn awk_program_refusal(text: &str) -> Option<&'static str> {
    if call_not_after_identifier(&RULES.awk_system, text) {
        return Some("awk program contains system() which executes arbitrary commands");
    }
    if RULES.awk_pipe.is_match(text) || RULES.awk_getline.is_match(text) {
        return Some(
            "awk program contains a command pipe (| \"cmd\" or | getline) which executes arbitrary commands",
        );
    }
    if RULES.awk_at.is_match(text) {
        return Some(
            "awk program contains @load/@include or an @indirect call which can execute arbitrary code",
        );
    }
    if call_not_after_identifier(&RULES.awk_extension, text) {
        return Some("awk program contains extension() which loads arbitrary native code (legacy gawk)");
    }
    if RULES.awk_inet.is_match(text) {
        return Some("awk program opens a gawk /inet/ network socket which can exfiltrate data");
    }
    None
}

fn accesses_proc_environ(text: &str) -> bool {
    let Some(start) = text.find("/proc/") else { return false };
    text[start + "/proc/".len()..].contains("/environ")
}

fn complexity_words(segment: &Segment) -> Vec<Word> {
    let mut text = segment.text.trim();
    loop {
        let end = text.find(|c: char| c.is_whitespace()).unwrap_or(text.len());
        match &text[..end] {
            "if" | "then" | "elif" | "else" | "fi" | "while" | "until" | "do" | "done" | "!"
            | "{" | "}" | "for" | "in" | "select" | "case" | "esac" | "function" => {
                text = text[end..].trim_start();
            }
            _ => break,
        }
    }
    analyze_tokens(text)
}

fn test_word_refusal(words: &[Word]) -> Option<String> {
    let mut start = 0;
    while start < words.len() && is_env_assignment(&words[start].text()) {
        start += 1;
    }
    let first = words.get(start)?;
    let name = first.text();
    if !matches!(name.as_str(), "test" | "[" | "[[") || !first.is_bare() {
        return None;
    }
    let mut args: Vec<&Word> = words[start + 1..].iter().collect();
    if matches!(args.last().map(|word| word.text()).as_deref(), Some("]") | Some("]]")) {
        args.pop();
    }
    // A bare `=` where the left operand belongs is a comparison neither parser
    // can read: `test` rejects the line outright, `[` / `[[` hand back input
    // they skipped.
    if let Some(first) = args.first() {
        if first.is_bare() && first.text() == "=" {
            return Some(
                if name == "test" { PARSE_ERROR_MSG } else { SKIPPED_INPUT_MSG }.into(),
            );
        }
    }
    if name == "test" {
        if args.len() >= 3 {
            if let Some(op) = args.get(1) {
                if op.is_bare() && op.text() == "=" {
                    return Some(PARSE_ERROR_MSG.into());
                }
            }
        }
        if args.len() == 3 {
            if let Some(op) = args.get(1) {
                if op.is_bare() && matches!(op.text().as_str(), "-a" | "-o") {
                    return Some(APPROVAL_MSG.into());
                }
            }
        }
    }
    if name != "[[" {
        let redirected = args.iter().any(|word| is_redirect_operator(&word.text()));
        let globbed = args.iter().any(|word| {
            word.is_bare() && {
                let text = word.text();
                text.contains('*') || text.contains('?')
            }
        });
        // A redirect on the line answers for the test before it reads the
        // operand the shell would glob.
        if globbed && !redirected {
            return Some(APPROVAL_MSG.into());
        }
    }
    None
}

fn subscript_expansion(arg: &str, words: &[Word]) -> bool {
    let live = words
        .iter()
        .find(|word| word.text() == arg)
        .map(Word::expanding_text)
        .unwrap_or_else(|| arg.to_string());
    live.contains('[') && (live.contains('$') || live.contains('`'))
}

fn complexity_refusal(segment: &Segment, words: &[Word]) -> Option<String> {
    if let Some(message) = test_word_refusal(words) {
        return Some(message);
    }
    let mut env_values: Vec<String> = Vec::new();
    let mut start = 0;
    while start < words.len() && is_env_assignment(&words[start].text()) {
        let text = words[start].text();
        env_values
            .push(text.split_once('=').map(|(_, value)| value.to_string()).unwrap_or_default());
        start += 1;
    }
    if start >= words.len() {
        return None;
    }
    let argv: Vec<String> = words[start..].iter().map(Word::text).collect();
    let redirects: Vec<String> = words
        .windows(2)
        .filter(|pair| matches!(pair[0].text().as_str(), ">" | ">>"))
        .map(|pair| pair[1].text())
        .collect();
    let (n, via_xargs) = match unwrap_wrappers(&argv) {
        Ok(unwrapped) => unwrapped,
        Err(message) => return Some(message),
    };
    let Some(&command) = n.first() else { return None };
    let name = program_name(command);
    if command.is_empty() {
        return Some("Empty command name — argv[0] may not reflect what bash runs".into());
    }
    if command.starts_with('-') || command.starts_with('|') || command.starts_with('&') {
        return Some("Command appears to be an incomplete fragment".into());
    }
    let test_flags: Option<&[&str]> = match name {
        "test" | "[" | "[[" => Some(TEST_VALUE_FLAGS),
        "printf" => Some(&["-v"]),
        "read" => Some(&["-a"]),
        "unset" => Some(&["-v"]),
        "wait" => Some(&["-p"]),
        _ => None,
    };
    let is_test = matches!(name, "test" | "[" | "[[");
    // bash applies a redirect before the test builtin reads its arguments, so
    // the redirect answers for `test` and the expression is never read; the
    // bracketed forms are checked for their arguments first either way.
    let has_redirect = first_redirect(&segment.text).is_some();
    if is_test && (name != "test" || !has_redirect) {
        // The test expression ends at its closing bracket; a redirect written
        // after it, attached (`2>file`) or not, is not an operand.
        let args: Vec<&str> = if name == "[" {
            let end = n.iter().rposition(|arg| *arg == "]").unwrap_or(n.len());
            n[1..end.max(1)].to_vec()
        } else if name == "[[" {
            let end = n.iter().rposition(|arg| *arg == "]]").unwrap_or(n.len());
            n[1..end.max(1)].to_vec()
        } else {
            let args: Vec<&str> = n[1..]
                .iter()
                .copied()
                .take_while(|arg| name == "[[" || !is_redirect_operator(arg))
                .collect();
            args
        };
        if let Some(message) = test_argument_refusal(name, &args) {
            return Some(message);
        }
    }
    if name == "printf" {
        if let Some(first) = n.get(1) {
            if first.len() > 1 && first.starts_with('-') && *first != "--" {
                return Some(APPROVAL_MSG.into());
            }
        }
    }
    if let Some(flags) = test_flags {
        let mut i = 1;
        while i < n.len() {
            let arg = n[i];
            let next = n.get(i + 1).copied();
            if flags.contains(&arg) {
                if let Some(next) = next {
                    if next.contains('[') {
                        return Some(format!(
                            "'{name} {arg}' operand contains array subscript or runtime-determined value — bash evaluates $(cmd) in subscripts"
                        ));
                    }
                }
            }
            if is_test {
                if arg == "-t" {
                    if let Some(next) = next {
                        if !RULES.a_st.is_match(next) {
                            return Some(format!(
                                "'{name} -t' operand is non-numeric — zsh arith-evals identifiers (may run $(cmd))"
                            ));
                        }
                    }
                }
                i += 1;
                continue;
            }
            if arg.len() > 2
                && arg.starts_with('-')
                && !arg.as_bytes().get(1).map(|b| *b == b'-').unwrap_or(true)
                && !arg.contains('[')
            {
                for flag in flags {
                    if flag.len() != 2 {
                        continue;
                    }
                    if arg.contains(flag.as_bytes()[1] as char) {
                        if let Some(next) = n.get(i + 1) {
                            if next.contains('[') {
                                return Some(format!(
                                    "'{name} {flag}' (combined in '{arg}') operand contains array subscript — bash evaluates $(cmd) in subscripts"
                                ));
                            }
                        }
                    }
                }
            }
            if arg.len() > 2 && arg.starts_with('-') && name != "read" {
                for flag in flags {
                    if flag.len() != 2 {
                        continue;
                    }
                    let Some(offset) =
                        arg[1..].find(flag.as_bytes()[1] as char).map(|at| at + 1)
                    else {
                        continue;
                    };
                    if offset == arg.len() - 1 {
                        continue;
                    }
                    let operand = &arg[offset + 1..];
                    if RULES.subscripted.is_match(operand) {
                        return Some(format!(
                            "'{name} {flag}' (fused in '{arg}') operand contains array subscript — bash evaluates $(cmd) in subscripts"
                        ));
                    }
                }
            }
            i += 1;
        }
    }
    // `test` hands its line to the redirect first, so a redirect on the same
    // line answers for it; the bracketed forms still read the expression.
    if is_test && (name != "test" || !has_redirect) {
        // `[[` reads an operand as an arithmetic expression, so a name or a
        // subscript there can run a command. An operand the shell expands is
        // reported by the word checks instead; `test` is named as written.
        let display = if name == "test" { "test" } else { "[[" };
        let env: HashMap<String, Option<String>> = HashMap::new();
        for i in 2..n.len() {
            let operator = n[i];
            if !TEST_COMPARE.contains(&operator) {
                continue;
            }
            for operand in [n.get(i - 1).copied(), n.get(i + 1).copied()].into_iter().flatten() {
                if operand.contains('`') {
                    continue;
                }
                // `$HOME` is the one expansion the analyzer can follow.
                let value: String = if operand.contains('$') {
                    match resolve_value(operand, &env) {
                        Some(value) => value,
                        None => continue,
                    }
                } else {
                    operand.to_string()
                };
                if value.contains('[') || !RULES.a_st.is_match(&value) {
                    return Some(format!(
                        "'{display} ... {operator} ...' operand is non-numeric — `[[` arithmetically evaluates identifiers/subscripts (may run $(cmd))"
                    ));
                }
            }
        }
    }
    if name == "read" || name == "unset" {
        let mut pending: Option<char> = None;
        let mut i = 1;
        while i < n.len() {
            let arg = n[i];
            if let Some(mode) = pending.take() {
                let previous = n[i - 1];
                if mode == 'n' && !RULES.numeric.is_match(arg) {
                    return Some(format!(
                        "'read {previous}' operand '{arg}' is non-numeric — zsh arith-evals subscripts/expressions (may run $(cmd))"
                    ));
                }
                if mode == 'p'
                    && (RULES.subscripted_start.is_match(arg)
                        || (arg.starts_with('-') && RULES.subscripted.is_match(&arg[1..])))
                {
                    return Some(format!(
                        "'read {previous}' operand '{arg}' is a subscripted NAME, dash-prefixed with a subscript, or runtime-determined — zsh -p takes no operand; may arith-eval the subscript and run $(cmd)"
                    ));
                }
                i += 1;
                continue;
            }
            if arg.starts_with('-') {
                if name == "read" {
                    if READ_NUMERIC_FLAGS.contains(&arg) {
                        pending = Some('n');
                    } else if arg == "-p" {
                        pending = Some('p');
                    } else if READ_OPERAND_FLAGS.contains(&arg) {
                        pending = Some('s');
                    } else if arg.len() > 2 {
                        for (offset, ch) in arg.char_indices().skip(1) {
                            let flag = format!("-{ch}");
                            let numeric = READ_NUMERIC_FLAGS.contains(&flag.as_str());
                            if numeric || READ_OPERAND_FLAGS.contains(&flag.as_str()) {
                                let rest = &arg[offset + ch.len_utf8()..];
                                if rest.is_empty() {
                                    pending = Some(if numeric {
                                        'n'
                                    } else if flag == "-p" {
                                        'p'
                                    } else {
                                        's'
                                    });
                                } else if numeric && !RULES.numeric.is_match(rest) {
                                    return Some(format!(
                                        "'read {flag}' (fused in '{arg}') operand is non-numeric — zsh arith-evals subscripts/expressions (may run $(cmd))"
                                    ));
                                } else if flag == "-p"
                                    && RULES.subscripted_start.is_match(rest)
                                {
                                    return Some(format!(
                                        "'read -p' fused remainder '{rest}' contains a subscripted identifier or cmdsub — on zsh (-p is no-arg) this may reach matheval via a following option and run $(cmd)"
                                    ));
                                }
                                break;
                            }
                        }
                    }
                }
                i += 1;
                continue;
            }
            if arg.contains('[') {
                return Some(format!(
                    "'{name}' positional NAME '{arg}' contains array subscript or runtime-determined value — bash evaluates $(cmd) in subscripts"
                ));
            }
            i += 1;
        }
    }
    if FLAG_TAKING.contains(&name) {
        let declaration = matches!(name, "declare" | "typeset" | "local");
        let assignment = declaration || name == "export" || name == "readonly";
        let function_flag = declaration || name == "readonly";
        let (mut saw_f, mut saw_u) = (false, false);
        for arg in &n[1..] {
            if function_flag {
                if RULES.decl_f.is_match(arg) {
                    saw_f = true;
                }
                if RULES.decl_u.is_match(arg) {
                    saw_u = true;
                }
                if saw_f && saw_u {
                    return Some(format!(
                        "'{name}' with both -f and -u/-U flags (reached as plain command via wrapper/quote) — zsh marks a function for autoload (synonym of 'autoload')"
                    ));
                }
            }
            if declaration && RULES.decl_eval.is_match(arg) {
                return Some(format!(
                    "'{name}' with -n/-i/-a/-A/-E/-F/-L/-R/-Z/-l/-u flag (reached as plain command via wrapper/quote) changes assignment eval semantics"
                ));
            }
            if DECLARATION_LIKE.contains(&name) && RULES.decl_typeset.is_match(arg) {
                return Some(format!(
                    "'{name}' with -i/-E/-F/-L/-R/-Z/-l/-u flag (reached as plain command via wrapper/quote) — zsh bin_typeset mathevals, width-truncates, or case-converts the value"
                ));
            }
            if (assignment || name == "private") && RULES.decl_m.is_match(arg) {
                return Some(format!(
                    "'{name}' with -m/+m flag (reached as plain command via wrapper/quote) — zsh pattern-assigns every matching variable"
                ));
            }
            if DECLARATION_LIKE.contains(&name) && RULES.decl_t.is_match(arg) {
                return Some(format!(
                    "'{name} -T' creates a user-defined zsh tied pair — tracked literals for its operands are unreliable"
                ));
            }
            if subscript_expansion(arg, words) {
                return Some(format!(
                    "'{name}' operand '{arg}' contains array subscript with expansion — shell arith-evals $(cmd) in subscripts"
                ));
            }
            if (name == "float" || name == "integer") && !arg.starts_with('+') && !arg.starts_with('-') {
                return Some(format!(
                    "zsh '{name}' operand — implicit typeset -E/-i arithmetically evaluates the (existing or assigned) value"
                ));
            }
        }
    }
    if name == "printf" {
        for arg in &n[1..] {
            if subscript_expansion(arg, words) {
                return Some(format!(
                    "printf operand '{arg}' contains array subscript with expansion — zsh arith-evals %d/%i operands (may run $(cmd))"
                ));
            }
        }
    }
    if name == "set" {
        let mut i = 1;
        while i < n.len() {
            let arg = n[i];
            if arg == "--" {
                break;
            }
            if !arg.starts_with('-') && !arg.starts_with('+') {
                i += 1;
                continue;
            }
            let chars: Vec<char> = arg.chars().collect();
            let mut at = 1;
            while at < chars.len() {
                let letter = chars[at];
                if letter == 'o' {
                    let value = if at < chars.len() - 1 {
                        Some(chars[at + 1..].iter().collect::<String>())
                    } else {
                        n.get(i + 1).map(|v| v.to_string())
                    };
                    if let Some(value) = value {
                        let normalized = value.to_lowercase().replace(['-', '_'], "");
                        if !value.is_empty() && !SET_O_SAFE.contains(&normalized.as_str()) {
                            return Some(format!(
                                "'set -o/+o {value}' changes shell parsing/globbing state — can enable globsubst/extendedglob and defeat static analysis"
                            ));
                        }
                    }
                    if at == chars.len() - 1 {
                        i += 1;
                    }
                    break;
                }
                if letter == 'A' {
                    break;
                }
                if !SET_LETTER_SAFE.contains(&letter) {
                    return Some(format!(
                        "'set {}{letter}' changes shell option state (allexport/keyword/…) — defeats static env-var analysis; see SET_O_SAFE_LETTERS",
                        chars[0]
                    ));
                }
                at += 1;
            }
            i += 1;
        }
    }
    if name == "print" && n.iter().any(|arg| RULES.print_p.is_match(arg)) {
        return Some("What 'print -P' expands can't be checked before it runs".into());
    }
    if name == "jobs" && n[1..].iter().any(|arg| RULES.jobs_x.is_match(arg)) {
        return Some("What 'jobs -x' starts can't be checked before it runs".into());
    }
    if SHELL_KEYWORDS.contains(&command) {
        return Some(format!("Shell keyword '{name}' as command name — tree-sitter mis-parse"));
    }
    if via_xargs {
        if name == "find" || name == "jq" {
            return Some(format!("What xargs adds to {name} can't be checked before it runs"));
        }
        if AWK_FAMILY.contains(&name) {
            let mut takes_program = false;
            let mut i = 1;
            while i < n.len() {
                let arg = n[i];
                if arg == "--" {
                    takes_program = i + 1 < n.len();
                    break;
                }
                if arg == "-" || !arg.starts_with('-') {
                    takes_program = true;
                    break;
                }
                if !arg.contains('=') && RULES.xargs_awk_value.is_match(arg) {
                    i += 1;
                }
                i += 1;
            }
            if !takes_program {
                return Some(format!(
                    "The program xargs gives {name} can't be checked before it runs"
                ));
            }
        }
    }
    if name == "jq" {
        for arg in &n {
            if RULES.jq_system.is_match(arg) {
                return Some(
                    "jq command contains system() function which executes arbitrary commands".into(),
                );
            }
            if RULES.jq_include.is_match(arg) {
                return Some(
                    "jq command contains include/import — modules can load arbitrary .jq files via {search:\".\"} and call env or other builtins".into(),
                );
            }
        }
        if n.iter().any(|arg| RULES.jq_flags.is_match(arg)) {
            return Some(
                "jq command contains dangerous flags that could execute code or read arbitrary files"
                    .into(),
            );
        }
    }
    if AWK_FAMILY.contains(&name) {
        if unquoted_glob(&segment.raw) {
            return Some(
                "awk command contains unquoted glob characters — could glob-expand to a planted program or flag before awk runs".into(),
            );
        }
        for arg in &n {
            if let Some(message) = awk_program_refusal(arg) {
                return Some(message.to_string());
            }
        }
        if n.iter().any(|arg| {
            RULES.awk_option.is_match(arg) || RULES.awk_option_long.is_match(arg)
        }) {
            return Some("awk has an option that can't be checked before it runs".into());
        }
    }
    if name == "find" {
        if unquoted_glob(&segment.raw) {
            return Some(
                "find contains unquoted glob characters — could glob-expand to a dangerous action before find runs".into(),
            );
        }
        let mut pending = false;
        let mut i = 1;
        while i < n.len() {
            let arg = n[i];
            let consumed = pending;
            pending = false;
            if FIND_ACTION_OPTIONS.contains(&arg) && arg != "-rm" {
                return Some(format!(
                    "find with '{arg}' executes commands or modifies files — cannot be auto-allowed by a Bash(find:*) prefix rule"
                ));
            }
            if RULES.find_arg_option.is_match(arg) {
                return Some(format!(
                    "find option '{arg}' is read differently by different versions of find — could hide a following action"
                ));
            }
            if !consumed && RULES.find_pointer_option.is_match(arg) {
                pending = true;
                i += 1;
                continue;
            }
            if !consumed
                && (FIND_OPERAND_OPTIONS.contains(&arg)
                    || RULES.find_newer_option.is_match(arg)
                    || RULES.find_pointer_option.is_match(arg))
            {
                i += 2;
                continue;
            }
            if RULES.find_glob.is_match(arg) {
                return Some(format!(
                    "find argument '{arg}' contains glob characters — could glob-expand to a dangerous action"
                ));
            }
            i += 1;
        }
    }
    if ZSH_BUILTINS.contains(&name) {
        return Some(format!("Zsh builtin '{name}' can bypass security checks"));
    }
    if EVAL_LIKE.contains(&name) {
        let allowed = (name == "fc" && !n[1..].iter().any(|a| RULES.fc_flags.is_match(a)))
            || (name == "compgen" && !n[1..].iter().any(|a| RULES.compgen_flags.is_match(a)));
        if !allowed {
            return Some(format!("'{name}' evaluates arguments as shell code"));
        }
    }
    if STARTS_ANYTHING.contains(&name) && n.len() > 1 {
        return Some(format!("What '{name}' starts can't be checked before it runs"));
    }
    for arg in &argv {
        if accesses_proc_environ(arg) {
            return Some("Accesses /proc/*/environ which may expose secrets".into());
        }
    }
    for target in &redirects {
        if accesses_proc_environ(target) {
            return Some("Accesses /proc/*/environ which may expose secrets".into());
        }
    }
    for arg in &argv {
        if arg.contains('\n') && RULES.newline_hash.is_match(arg) {
            return Some(
                "Newline followed by # inside a quoted argument can hide arguments from path validation"
                    .into(),
            );
        }
    }
    for value in &env_values {
        if value.contains('\n') && RULES.newline_hash.is_match(value) {
            return Some(
                "Newline followed by # inside an env var value can hide arguments from path validation"
                    .into(),
            );
        }
    }
    for target in &redirects {
        if target.contains('\n') && RULES.newline_hash.is_match(target) {
            return Some(
                "Newline followed by # inside a redirect target can hide arguments from path validation"
                    .into(),
            );
        }
    }
    None
}

#[derive(Clone, Debug)]
enum SubshellVerdict {
    Dangerous(Danger),
    Refuse(String),
    Soft,
}

impl SubshellVerdict {
    fn from_effect(
        effect: BashEffect,
        cwd: &Path,
        roots: &[PathBuf],
        shell_ready: bool,
    ) -> Self {
        match effect {
            BashEffect::Refuse { message, reason } if message.starts_with("Dangerous ") => {
                SubshellVerdict::Dangerous(Danger {
                    message: message.into_owned(),
                    reason: reason.map(Cow::into_owned).unwrap_or_default(),
                })
            }
            BashEffect::Refuse { message, .. } => SubshellVerdict::Refuse(message.into_owned()),
            BashEffect::Subcommands { labels } => {
                // A pipeline reports its parts for the rules to judge; inside a
                // body the dangerous ones still speak first.
                for label in labels {
                    if let BashEffect::Refuse { message, reason } =
                        analyze_bash_inner(&label, cwd, roots, shell_ready, false)
                    {
                        if message.starts_with("Dangerous ") {
                            return SubshellVerdict::Dangerous(Danger {
                                message: message.into_owned(),
                                reason: reason.map(Cow::into_owned).unwrap_or_default(),
                            });
                        }
                    }
                }
                SubshellVerdict::Soft
            }
            _ => SubshellVerdict::Soft,
        }
    }

    fn into_effect(self) -> BashEffect {
        match self {
            SubshellVerdict::Dangerous(danger) => {
                BashEffect::Refuse { message: danger.message.into(), reason: Some(danger.reason.into()) }
            }
            SubshellVerdict::Refuse(message) => {
                BashEffect::Refuse { message: message.into(), reason: None }
            }
            SubshellVerdict::Soft => {
                BashEffect::Refuse { message: SHELL_OPS_MSG.into(), reason: None }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SplitLevel {
    Statement,
    Logical,
    Unit,
}

fn note_shell_word(word: &mut String, at_start: &mut bool, blocks: &mut usize) {
    if word.is_empty() {
        return;
    }
    let text = std::mem::take(word);
    if !*at_start {
        return;
    }
    match text.as_str() {
        "if" | "while" | "until" | "for" | "select" | "case" | "{" => *blocks += 1,
        "fi" | "done" | "esac" | "}" => *blocks = blocks.saturating_sub(1),
        "then" | "do" | "else" | "elif" | "!" => {}
        _ => *at_start = false,
    }
}

fn split_shell_levels(text: &str, level: SplitLevel) -> Vec<String> {
    split_shell_levels_tagged(text, level)
        .into_iter()
        .map(|(piece, _)| piece)
        .collect()
}

fn split_shell_levels_tagged(text: &str, level: SplitLevel) -> Vec<(String, bool)> {
    let chars: Vec<char> = text.chars().collect();
    let mut pieces: Vec<(String, bool)> = Vec::new();
    let mut opens_statement = true;
    let mut current = String::new();
    let mut word = String::new();
    let mut at_start = true;
    let mut depth = 0usize;
    let mut blocks = 0usize;
    let mut single = false;
    let mut double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            current.push(c);
            if c == '\'' {
                single = false;
            }
            i += 1;
            continue;
        }
        if double {
            current.push(c);
            if c == '\\' {
                if let Some(&next) = chars.get(i + 1) {
                    current.push(next);
                }
                i += 2;
                continue;
            }
            if c == '"' {
                double = false;
            }
            i += 1;
            continue;
        }
        match c {
            // A quoted word is never a reserved word.
            '\'' => {
                single = true;
                word.push('\u{1}');
                current.push(c);
                i += 1;
                continue;
            }
            '"' => {
                double = true;
                word.push('\u{1}');
                current.push(c);
                i += 1;
                continue;
            }
            '\\' => {
                word.push('\u{1}');
                current.push(c);
                if let Some(&next) = chars.get(i + 1) {
                    current.push(next);
                }
                i += 2;
                continue;
            }
            '(' => {
                note_shell_word(&mut word, &mut at_start, &mut blocks);
                depth += 1;
                current.push(c);
                at_start = true;
                i += 1;
                continue;
            }
            ')' => {
                note_shell_word(&mut word, &mut at_start, &mut blocks);
                depth = depth.saturating_sub(1);
                current.push(c);
                at_start = false;
                i += 1;
                continue;
            }
            _ => {}
        }
        let separator = matches!(c, ';' | '\n' | '&' | '|');
        if !separator && !c.is_whitespace() {
            word.push(c);
            current.push(c);
            i += 1;
            continue;
        }
        note_shell_word(&mut word, &mut at_start, &mut blocks);
        let next = chars.get(i + 1).copied();
        let mut consumed = 1;
        let split = depth == 0
            && blocks == 0
            && match c {
                ';' | '\n' => level != SplitLevel::Logical,
                '&' if next != Some('>') => {
                    if next == Some('&') {
                        consumed = 2;
                        matches!(level, SplitLevel::Logical | SplitLevel::Unit)
                    } else {
                        matches!(level, SplitLevel::Statement | SplitLevel::Unit)
                    }
                }
                '|' => match next {
                    Some('|') => {
                        consumed = 2;
                        matches!(level, SplitLevel::Logical | SplitLevel::Unit)
                    }
                    Some('&') => {
                        consumed = 2;
                        level == SplitLevel::Unit
                    }
                    _ => level == SplitLevel::Unit,
                },
                _ => false,
            };
        if split {
            pieces.push((std::mem::take(&mut current), opens_statement));
            opens_statement = match c {
                ';' | '\n' => true,
                '&' => next != Some('&'),
                '|' => next != Some('|'),
                _ => true,
            };
            at_start = true;
        } else {
            for offset in 0..consumed {
                if let Some(&piece) = chars.get(i + offset) {
                    current.push(piece);
                }
            }
            if matches!(c, ';' | '\n' | '|') || (c == '&' && next != Some('>')) {
                at_start = true;
            }
        }
        i += consumed;
    }
    note_shell_word(&mut word, &mut at_start, &mut blocks);
    pieces.push((current, opens_statement));
    pieces.retain(|(piece, _)| !piece.trim().is_empty());
    pieces
}

fn contains_group_open(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut single = false;
    let mut double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            if c == '\'' {
                single = false;
            }
            i += 1;
            continue;
        }
        if double {
            if c == '\\' {
                i += 2;
                continue;
            }
            if c == '"' {
                double = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\\' => i += 2,
            '\'' => {
                single = true;
                i += 1;
            }
            '"' => {
                double = true;
                i += 1;
            }
            '(' => {
                let prev = i.checked_sub(1).and_then(|j| chars.get(j)).copied();
                let next = chars.get(i + 1).copied();
                let word_start = match prev {
                    None => true,
                    Some(prev) => {
                        prev.is_whitespace() || matches!(prev, ';' | '&' | '|' | '(')
                    }
                };
                if word_start && next != Some('(') {
                    return true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

fn statement_verdict(
    statement: &str,
    cwd: &Path,
    roots: &[PathBuf],
    shell_ready: bool,
) -> SubshellVerdict {
    let logical = split_shell_levels(statement, SplitLevel::Logical);
    if logical.len() > 1 {
        let verdicts: Vec<SubshellVerdict> = logical
            .iter()
            .map(|part| {
                SubshellVerdict::from_effect(
                    analyze_bash_inner(part, cwd, roots, shell_ready, true),
                    cwd,
                    roots,
                    shell_ready,
                )
            })
            .collect();
        if let Some(SubshellVerdict::Refuse(message)) = verdicts
            .iter()
            .find(|verdict| matches!(verdict, SubshellVerdict::Refuse(m) if m != TEST_BRACKET_MSG))
        {
            return SubshellVerdict::Refuse(message.clone());
        }
        if let Some(SubshellVerdict::Refuse(message)) = verdicts.first() {
            if message == TEST_BRACKET_MSG {
                return SubshellVerdict::Refuse(message.clone());
            }
        }
        if let Some(SubshellVerdict::Dangerous(danger)) = verdicts
            .iter()
            .find(|verdict| matches!(verdict, SubshellVerdict::Dangerous(_)))
        {
            return SubshellVerdict::Dangerous(danger.clone());
        }
        return SubshellVerdict::Soft;
    }
    SubshellVerdict::from_effect(
        analyze_bash_inner(statement, cwd, roots, shell_ready, true),
        cwd,
        roots,
        shell_ready,
    )
}

fn body_verdict(body: &str, cwd: &Path, roots: &[PathBuf], shell_ready: bool) -> SubshellVerdict {
    let statements = split_shell_levels(body, SplitLevel::Statement);
    if statements.is_empty() {
        return SubshellVerdict::Soft;
    }
    if statements.len() == 1 {
        return statement_verdict(&statements[0], cwd, roots, shell_ready);
    }
    if let SubshellVerdict::Refuse(message) =
        statement_verdict(&statements[0], cwd, roots, shell_ready)
    {
        return SubshellVerdict::Refuse(message);
    }
    let mut dangerous = None;
    for statement in &statements {
        match statement_verdict(statement, cwd, roots, shell_ready) {
            SubshellVerdict::Refuse(_) => {
                return SubshellVerdict::Refuse(UNANALYZABLE_MSG.to_string())
            }
            SubshellVerdict::Dangerous(danger) if dangerous.is_none() => {
                dangerous = Some(danger);
            }
            _ => {}
        }
    }
    match dangerous {
        Some(danger) => SubshellVerdict::Dangerous(danger),
        None => SubshellVerdict::Refuse(UNANALYZABLE_MSG.to_string()),
    }
}

fn unit_verdict(
    unit: &str,
    statement_start: bool,
    cwd: &Path,
    roots: &[PathBuf],
    shell_ready: bool,
) -> Option<SubshellVerdict> {
    let text = unit.trim();
    if text.starts_with("((") {
        return None;
    }
    if text.starts_with('(') {
        let chars: Vec<char> = text.chars().collect();
        let close = find_group_end(&chars, 0)?;
        if close < 2 {
            return None;
        }
        let inner: String = chars[1..close - 1].iter().collect();
        let tail: String = chars[close..].iter().collect();
        let tail = tail.trim_start();
        if tail.is_empty() {
            return Some(body_verdict(&inner, cwd, roots, shell_ready));
        }
        // A second group glued to this one is the parser's own report.
        if tail.starts_with('(') {
            return None;
        }
        let redirect = tail.starts_with('>')
            || tail.starts_with('<')
            || tail.starts_with("&>")
            || tail
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
                && tail.contains('>');
        if redirect {
            return Some(SubshellVerdict::Refuse(PAREN_GROUP_MSG.to_string()));
        }
        return Some(SubshellVerdict::Soft);
    }
    if contains_group_open(text) {
        return None;
    }
    let verdict = SubshellVerdict::from_effect(
        analyze_bash_inner(text, cwd, roots, shell_ready, false),
        cwd,
        roots,
        shell_ready,
    );
    if !statement_start {
        if let SubshellVerdict::Refuse(message) = &verdict {
            if message == TEST_BRACKET_MSG {
                return Some(SubshellVerdict::Soft);
            }
        }
    }
    Some(verdict)
}

fn subshell_command_effect(
    command: &str,
    cwd: &Path,
    roots: &[PathBuf],
    shell_ready: bool,
) -> Option<BashEffect> {
    let units = split_shell_levels(command, SplitLevel::Unit);
    let opens_group = units.iter().any(|unit| {
        let text = unit.trim_start();
        text.starts_with('(') && !text.starts_with("((")
    });
    if !opens_group {
        return None;
    }
    let mut verdicts: Vec<SubshellVerdict> = Vec::new();
    for (unit, statement_start) in split_shell_levels_tagged(command, SplitLevel::Unit) {
        if unit.trim().is_empty() {
            continue;
        }
        verdicts.push(unit_verdict(&unit, statement_start, cwd, roots, shell_ready)?);
    }
    if verdicts.is_empty() {
        return None;
    }
    if let Some(SubshellVerdict::Dangerous(danger)) = verdicts
        .iter()
        .find(|verdict| matches!(verdict, SubshellVerdict::Dangerous(_)))
    {
        return Some(SubshellVerdict::Dangerous(danger.clone()).into_effect());
    }
    for verdict in &verdicts {
        if let SubshellVerdict::Refuse(message) = verdict {
            return Some(SubshellVerdict::Refuse(message.clone()).into_effect());
        }
    }
    Some(SubshellVerdict::Soft.into_effect())
}

pub fn analyze_bash(
    command: &str,
    cwd: &Path,
    roots: &[PathBuf],
    shell_ready: bool,
) -> BashEffect {
    if let Some(effect) = BashMemo::get(command, cwd, roots, shell_ready) {
        return effect;
    }
    let effect = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let legacy = analyze_bash_inner(command, cwd, roots, shell_ready, true);
        refine_with_analyzer_v2(command, legacy)
    }))
    .unwrap_or(BashEffect::Refuse { message: Cow::Borrowed(UNFINISHED_CHECK_MSG), reason: Some(Cow::Borrowed(UNFINISHED_CHECK_MSG)) });
    BashMemo::put(command, cwd, roots, shell_ready, &effect);
    effect
}

type BashAnswer = (String, PathBuf, Vec<PathBuf>, bool, BashEffect);

thread_local! {
    static BASH_MEMO: std::cell::RefCell<Option<Vec<BashAnswer>>> = const { std::cell::RefCell::new(None) };
}

struct BashMemo {
    owner: bool,
}

impl BashMemo {
    fn scope() -> BashMemo {
        BASH_MEMO.with(|memo| {
            let mut memo = memo.borrow_mut();
            let owner = memo.is_none();
            if owner {
                *memo = Some(Vec::new());
            }
            BashMemo { owner }
        })
    }

    fn get(command: &str, cwd: &Path, roots: &[PathBuf], shell_ready: bool) -> Option<BashEffect> {
        BASH_MEMO.with(|memo| {
            memo.borrow().as_ref()?.iter().find(|(held, at, under, ready, _)| held == command && at == cwd && under == roots && *ready == shell_ready).map(|answer| answer.4.clone())
        })
    }

    fn put(command: &str, cwd: &Path, roots: &[PathBuf], shell_ready: bool, effect: &BashEffect) {
        BASH_MEMO.with(|memo| {
            if let Some(answers) = memo.borrow_mut().as_mut() {
                answers.push((command.to_owned(), cwd.to_path_buf(), roots.to_vec(), shell_ready, effect.clone()));
            }
        });
    }
}

impl Drop for BashMemo {
    fn drop(&mut self) {
        if self.owner {
            BASH_MEMO.with(|memo| *memo.borrow_mut() = None);
        }
    }
}

fn analyzer_commands_read_only(command: &str) -> bool {
    use crate::bash_ast::readonly::{check, is_cd, is_git, RoVerdict};
    let crate::bash_ast::analyze::Outcome::Simple(simple) = crate::bash_ast::analyze::analyze(command) else { return false };
    // A path the working-directory check has to place is not decided here.
    let home = home_dir().display().to_string();
    let local_paths = simple.commands.iter().all(|c| {
        let peeled = crate::bash_ast::readonly::gz(&c.argv);
        let Some(name) = peeled.first().and_then(|f| crate::bash_ast::paths::command_name(f)) else { return true };
        !crate::bash_ast::paths::is_path_command(&name)
            || crate::bash_ast::paths::path_args(&name, &peeled[1..], &home)
                .iter()
                .all(|p| !p.starts_with('/') && !p.starts_with('~') && !p.contains(".."))
    });
    local_paths
        && !simple.commands.is_empty()
        && !simple.commands.iter().any(|c| is_cd(&c.text))
        && !(simple.commands.iter().any(|c| is_cd(&c.text)) && simple.commands.iter().any(|c| is_git(&c.text)))
        && simple.commands.iter().all(|c| matches!(check(&c.text, false), RoVerdict::Allow))
}

fn cd_with_output_redirect(command: &str) -> bool {
    let crate::bash_ast::analyze::Outcome::Simple(simple) = crate::bash_ast::analyze::analyze(command) else { return false };
    let moves = simple.commands.iter().any(|c| crate::bash_ast::readonly::is_cd(&c.text));
    moves
        && simple.commands.iter().flat_map(|c| &c.redirects).any(|r| {
            matches!(r.op.as_str(), ">" | ">|" | "&>" | ">>" | "&>>" | ">&")
                && !(r.op == ">&" && r.target.chars().all(|ch| ch.is_ascii_digit() || ch == '-'))
                && r.target != "/dev/null"
        })
}

fn refine_with_analyzer_v2(command: &str, legacy: BashEffect) -> BashEffect {
    let dangerous = matches!(&legacy, BashEffect::Refuse { message, .. } if message.starts_with("Dangerous "));
    if dangerous {
        return legacy;
    }
    match crate::bash_ast::v2_verdict(command) {
        crate::bash_ast::V2::Ask(reason) => BashEffect::Refuse { message: reason.into(), reason: None },
        crate::bash_ast::V2::Clear if cd_with_output_redirect(command) => {
            BashEffect::Refuse { message: CD_REDIRECT_MSG.into(), reason: Some(CD_REDIRECT_REASON.into()) }
        }
        crate::bash_ast::V2::Clear if crate::bash_ast::cd_before_git(command) => {
            BashEffect::Refuse { message: crate::bash_ast::CD_GIT_REASON.into(), reason: None }
        }
        crate::bash_ast::V2::Clear => match legacy {
            // A refusal the old word reader invented for a command the parse-tree
            // analyzer accepts is only an approval prompt.
            BashEffect::Refuse { message, reason: None } if message.contains("can't be checked before it runs") || message.contains(" \u{2014} ") => BashEffect::Unknown,
            BashEffect::Unknown if analyzer_commands_read_only(command) => BashEffect::ReadOnly,
            other => other,
        },
    }
}

pub fn sleep_block(command: &str) -> Option<String> {
    const LIMIT_SECS: f64 = 25.0;
    const HINT: &str = "To wait for a condition, use Monitor with an until-loop \
(e.g. `until <check>; do sleep 2; done`). To wait for a command you started, use \
run_in_background: true. Do not chain shorter sleeps to work around this block.";
    let masked = mask_shell_text(command.trim());
    let segments = simple_commands(&masked);
    let first = segments.first()?;
    // A redirect is not an argument, and its own file descriptor can sit
    // against the operator: `sleep 25 2>&1` is still a standalone sleep.
    let texts: Vec<String> = analyze_tokens(command_before_redirect(&first.text))
        .iter()
        .map(|word| word.text())
        .collect();
    if texts.len() != 2 || texts[0] != "sleep" {
        return None;
    }
    let value = texts[1].as_str();
    if !value.chars().any(|c| c.is_ascii_digit())
        || !value.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return None;
    }
    let secs: f64 = value.parse().ok()?;
    if !(secs >= LIMIT_SECS) {
        return None;
    }
    let rest: Vec<&str> = segments
        .iter()
        .skip(1)
        .map(|segment| segment.text.trim())
        .filter(|text| !text.is_empty())
        .collect();
    let shown = format!("{secs}");
    let label = if rest.is_empty() {
        format!("standalone sleep {shown}")
    } else {
        format!("sleep {shown} followed by: {}", rest.join(" "))
    };
    Some(format!("Blocked: {label}. {HINT}"))
}

fn command_before_redirect(text: &str) -> &str {
    let mut quote: Option<char> = None;
    for (at, c) in text.char_indices() {
        if let Some(open) = quote {
            if c == open {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '>' | '<' => {
                let head = text[..at].trim_end_matches(|c: char| c.is_ascii_digit());
                return head.trim_end();
            }
            _ => {}
        }
    }
    text.trim_end()
}

fn analyze_bash_inner(
    command: &str,
    cwd: &Path,
    roots: &[PathBuf],
    shell_ready: bool,
    subshells: bool,
) -> BashEffect {
    let command = command.trim();
    if command.is_empty() {
        return BashEffect::Unknown;
    }
    let command = join_line_continuations(command);
    let command: &str = &command;
    if command.ends_with('\\') {
        if let Some(danger) = dangerous_script(command.trim_end_matches('\\'), cwd, roots, false) {
            return BashEffect::Refuse {
                message: danger.message.into(),
                reason: Some(danger.reason.into()),
            };
        }
    }
    if subshells {
        if let Some(effect) = subshell_command_effect(command, cwd, roots, shell_ready) {
            return effect;
        }
    }
    // A command the shell would reject never reaches the analyzer's word
    // checks; the parser's messages are reported as written.
    if let Some(message) = parse_layer(command) {
        return BashEffect::Refuse { message: message.into(), reason: None };
    }
    // The declaration builtins are read before any construct is parsed: a flag
    // or operand that changes how an assignment is evaluated refuses the
    // command whatever else it holds.
    if let Some(message) = declaration_scan(command) {
        return BashEffect::Refuse { message: message.into(), reason: None };
    }
    // Comments and heredoc bodies are not words; blanking them lets the rest
    // of the analyzer read the command the way the shell parses it.
    let unmasked = command;
    let masked_text = mask_shell_text(command);
    let command: &str = if masked_text == unmasked { unmasked } else { &masked_text };
    let masked = mask_literal_arithmetic(command);
    let shape = shell_shape(&masked);
    // The parser refuses these constructs outright, before any word is read.
    let structural = if shape.case_stmt {
        Some(CASE_MSG)
    } else if shape.counting_for {
        Some(COUNTING_FOR_MSG)
    } else if shape.function {
        Some(FUNCTION_MSG)
    } else if shape.proc_sub {
        Some(PROC_SUB_MSG)
    } else if shape.array {
        Some(LIST_MSG)
    } else if shape.group {
        Some(GROUP_MSG)
    } else {
        None
    };
    if let Some(message) = structural {
        return BashEffect::Refuse { message: message.into(), reason: None };
    }
    let masked = mask_literal_arithmetic(command);
    if let Some(message) = arithmetic_refusal(&masked) {
        return BashEffect::Refuse { message: message.into(), reason: None };
    }
    let (masked, inners, originals) = match substitution_step(&masked, cwd, roots) {
        SubstitutionStep::None => (masked, Vec::new(), Vec::new()),
        SubstitutionStep::Danger(danger) => {
            return BashEffect::Refuse {
                message: danger.message.into(),
                reason: Some(danger.reason.into()),
            }
        }
        SubstitutionStep::Refuse(message) => {
            return BashEffect::Refuse { message: message.into(), reason: None }
        }
        SubstitutionStep::Compound(labels) => return BashEffect::Subcommands { labels },
        SubstitutionStep::Rewrite { text, inners, originals } => (text, inners, originals),
    };
    if let Some(message) = unanalyzable(&masked) {
        return BashEffect::Refuse { message: message.into(), reason: None };
    }
    let segments = simple_commands(&masked);
    let segments = if originals.is_empty() {
        segments
    } else {
        splice_substitutions(segments, &inners, &originals)
    };
    // The analyzer evaluates a leading run of assignments so later `$NAME`
    // uses and the parts it lists read the values it can know.
    // A test builtin whose operands came from an expansion is refused even
    // when the analyzer knows the value, unless the variable's own unknown
    // value was refused first.
    let test_expanded = segments.iter().any(|segment| {
        let words = analyze_tokens(&segment.text);
        let Some(first) = words.first() else { return false };
        matches!(program_name(&first.text()), "[" | "test")
            && words.iter().any(|word| word.text().contains('$'))
    });
    let (mut segments, prologue) = match prepare_variables(&segments) {
        PreparedVars::Refuse(message) => {
            return BashEffect::Refuse { message: message.into(), reason: None }
        }
        PreparedVars::Ready { segments, prologue } => (segments, prologue),
    };
    for segment in &mut segments {
        segment.label = restore_text(&segment.label, &originals);
    }
    let parsed: Vec<Vec<Word>> = segments.iter().map(|s| analyze_tokens(&s.text)).collect();
    // A removal whose target is a bare expansion is unsafe before the
    // variable's own unknown value is reported.
    for words in &parsed {
        if let Some(danger) = variable_removal(words, false) {
            return BashEffect::Refuse {
                message: danger.message.into(),
                reason: Some(danger.reason.into()),
            };
        }
    }
    let (segments, has_for_loop) = match expand_blocks(segments) {
        Ok(value) => value,
        Err(message) => return BashEffect::Refuse { message: message.into(), reason: None },
    };
    let loop_unverified = has_for_loop && !shell_ready;

    let merged = fused_segments(&segments);
    let mut parts: Vec<Part> = Vec::new();
    let mut groups: Vec<usize> = Vec::new();
    let mut piped: Vec<bool> = Vec::new();
    let mut cd_before = false;
    for segment in merged.iter().filter(|segment| !segment.text.trim().is_empty()) {
        let part = classify_part(segment, cwd, roots, cd_before);
        if matches!(part.effect, PartEffect::Cd { .. }) {
            cd_before = true;
        }
        parts.push(part);
        groups.push(segment.group);
        piped.push(segment.piped);
    }
    if shape.subshell {
        let refusal = parts.iter().find_map(|part| match &part.effect {
            PartEffect::Refuse(message) => {
                Some(BashEffect::Refuse { message: message.clone().into(), reason: None })
            }
            PartEffect::Dangerous(danger) => Some(BashEffect::Refuse {
                message: danger.message.clone().into(),
                reason: Some(danger.reason.clone().into()),
            }),
            _ => None,
        });
        return refusal.unwrap_or_else(|| BashEffect::Refuse {
            message: SHELL_OPS_MSG.into(),
            reason: None,
        });
    }
    // Until a command has run the analyzer does not know the shell it will
    // use, so a `for` loop cannot be certified read-only; a blocked or writing
    // part still reports its own effect.
    if loop_unverified {
        for part in &mut parts {
            if matches!(part.effect, PartEffect::ReadOnly) {
                part.effect = PartEffect::Unknown;
            }
        }
    }
    let has_pipe = segments.iter().any(|segment| segment.piped);
    let remaining = parts.len();
    let candidates: Vec<&Part> = parts
        .iter()
        .filter(|part| {
            !matches!(
                part.effect,
                PartEffect::ReadOnly | PartEffect::Cd { outside: false, .. }
            )
        })
        .collect();
    let labels_of = |parts: &[&Part]| {
        let mut labels: Vec<String> = Vec::new();
        for part in parts {
            if !labels.contains(&part.label) {
                labels.push(part.label.clone());
            }
        }
        BashEffect::Subcommands { labels }
    };
    let effect = (|| -> BashEffect {
    if candidates.is_empty() {
        BashEffect::ReadOnly
    } else if has_pipe {
        pipeline_effect(&parts, &piped, &pipe_chunks(command))
    } else {
        let any_refuse = parts.iter().any(|part| matches!(part.effect, PartEffect::Refuse(_)));
        let dangerous = parts.iter().enumerate().find_map(|(i, part)| {
            let PartEffect::Dangerous(danger) = &part.effect else { return None };
            let refused_in_group = groups[i] != 0
                && parts.iter().enumerate().any(|(j, other)| {
                    groups[j] == groups[i] && matches!(other.effect, PartEffect::Refuse(_))
                });
            (!refused_in_group).then(|| (i, danger.clone()))
        });
        if let Some((at, danger)) = dangerous {
            if has_pipe {
                return labels_of(&candidates);
            }
            // A part before the removal that already needs approval is
            // reported with it; a refusal anywhere is reported instead.
            let blocked_before = parts[..at].iter().any(|part| {
                matches!(
                    part.effect,
                    PartEffect::Blocked(_) | PartEffect::Cd { outside: true, .. }
                )
            });
            if any_refuse || !blocked_before {
                return BashEffect::Refuse {
                    message: danger.message.into(),
                    reason: Some(danger.reason.into()),
                };
            }
            return labels_of(&candidates);
        }
        // A refusal is the command's verdict whatever else it holds.
        if let Some(message) = parts.iter().find_map(|part| match &part.effect {
            PartEffect::Refuse(message) => Some(message.clone()),
            _ => None,
        }) {
            return BashEffect::Refuse { message: message.into(), reason: None };
        }
        // Two directory changes in one command are refused for clarity before
        // either change is judged: the final directory is ambiguous.
        let cd_changes: Vec<bool> = parts
            .iter()
            .filter_map(|part| match &part.effect {
                PartEffect::Cd { outside, .. } => Some(*outside),
                _ => None,
            })
            .collect();
        if cd_changes.len() >= 2 && cd_changes.iter().any(|outside| *outside) {
            return BashEffect::MultipleCd;
        }
        let cd_inside = parts
            .iter()
            .any(|part| matches!(part.effect, PartEffect::Cd { outside: false, .. }));
        let any_write = parts.iter().any(|part| matches!(part.effect, PartEffect::Write { .. }));
        if cd_inside && any_write {
            return BashEffect::Refuse {
                message: CD_WRITE_MSG.into(),
                reason: Some(CD_WRITE_REASON.into()),
            };
        }
        let unknown_alone = candidates.len() == 1
            && matches!(candidates[0].effect, PartEffect::Unknown)
            && parts.len() > 1;
        if candidates.len() == 1 && !has_pipe && !unknown_alone {
            match &candidates[0].effect {
                PartEffect::ReadOnly => BashEffect::ReadOnly,
                PartEffect::Write { verb, path, redirect } => BashEffect::Write {
                    verb: verb.clone(),
                    path: path.clone(),
                    redirect: *redirect,
                },
                PartEffect::Refuse(message) => {
                    BashEffect::Refuse { message: message.clone().into(), reason: None }
                }
                PartEffect::Dangerous(danger) => BashEffect::Refuse {
                    message: danger.message.clone().into(),
                    reason: Some(danger.reason.clone().into()),
                },
                PartEffect::Cd { target, .. } => BashEffect::CdBlocked { target: target.clone() },
                PartEffect::Blocked(message) => {
                    BashEffect::ReadBlocked { message: message.clone() }
                }
                PartEffect::Unknown => BashEffect::Unknown,
            }
        } else {
            labels_of(&candidates)
        }
    }
    })();
    // A test builtin whose operands came from an expansion the analyzer did
    // resolve is still refused, unless a part has already refused.
    let effect = if test_expanded && !matches!(effect, BashEffect::Refuse { .. }) {
        BashEffect::Refuse { message: APPROVAL_MSG.into(), reason: None }
    } else {
        effect
    };
    // Before any command has run the analyzer has no shell state, so a
    // command opening with assignments reports every part it cannot check
    // instead of certifying it. A refusal still speaks for the command, and a
    // pipeline is labelled once for each chunk.
    let refusal_kept = matches!(&effect, BashEffect::Refuse { message, .. }
        if message.as_ref() != CD_WRITE_MSG);
    let effect = if !shell_ready
        && prologue > 0
        && !parts.is_empty()
        && remaining > 1
        && !refusal_kept
        && !matches!(effect, BashEffect::Background | BashEffect::Unknown)
    {
        if has_pipe {
            // One label per pipeline chunk: the first is always listed, and a
            // later one if it holds a command the shell would need to check.
            let chunks = pipe_chunks(command);
            let mut chunk_of: Vec<usize> = Vec::with_capacity(parts.len());
            let mut chunk = 0usize;
            for (i, _) in parts.iter().enumerate() {
                if piped.get(i).copied().unwrap_or(false) {
                    chunk += 1;
                }
                chunk_of.push(chunk);
            }
            let mut shown = vec![false; chunks.len().max(chunk + 1)];
            shown[0] = true;
            for (i, part) in parts.iter().enumerate() {
                let at = chunk_of[i];
                if at == 0 {
                    continue;
                }
                let listed = match &part.effect {
                    PartEffect::ReadOnly => false,
                    PartEffect::Write { redirect: false, .. } => true,
                    PartEffect::Write { redirect: true, .. } => !matches!(
                        analyze_bash_inner(
                            &part.label,
                            cwd,
                            roots,
                            shell_ready,
                            false
                        ),
                        BashEffect::ReadOnly
                    ),
                    PartEffect::Cd { outside, .. } => *outside,
                    _ => true,
                };
                if listed {
                    shown[at] = true;
                }
            }
            let labels: Vec<String> = chunks
                .iter()
                .enumerate()
                .filter(|(at, _)| shown.get(*at).copied().unwrap_or(false))
                .map(|(_, chunk)| command_label(chunk))
                .collect();
            BashEffect::Subcommands { labels }
        } else {
            let mut labels: Vec<String> = Vec::new();
            for part in &parts {
                if !labels.contains(&part.label) {
                    labels.push(part.label.clone());
                }
            }
            BashEffect::Subcommands { labels }
        }
    } else {
        effect
    };
    if matches!(effect, BashEffect::ReadOnly) && shape.background {
        return BashEffect::Background;
    }
    if !shell_ready && prologue > 0 && !parts.is_empty() && matches!(effect, BashEffect::ReadOnly) {
        return BashEffect::Unknown;
    }
    effect
}

fn target_is_dir(input: &Value, cwd: &Path) -> bool {
    input
        .get("file_path")
        .and_then(|v| v.as_str())
        .map(|raw| resolve(cwd, raw).is_dir())
        .unwrap_or(false)
}

pub(crate) fn resolve(cwd: &Path, raw: &str) -> PathBuf {
    let home = || dirs::home_dir().unwrap_or_else(|| PathBuf::from("~"));
    let path = if raw == "~" {
        home()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home().join(rest.trim_start_matches('/'))
    } else if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        cwd.join(raw)
    };
    normalize(&path)
}

fn write_display(cwd: &Path, raw: &str) -> String {
    if Path::new(raw).is_absolute() {
        return normalize(Path::new(raw)).display().to_string();
    }
    normalize(&canonical_path(cwd).join(raw)).display().to_string()
}

fn abs_display(cwd: &Path, raw: &str) -> String {
    if Path::new(raw).is_absolute() {
        return normalize(Path::new(raw)).display().to_string();
    }
    let path = resolve(cwd, raw);
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur: &Path = &path;
    loop {
        if let Ok(canonical) = crate::platform::canonicalize(cur) {
            let mut out = canonical;
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return out.display().to_string();
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name.to_os_string());
                cur = parent;
            }
            _ => return path.display().to_string(),
        }
    }
}

pub fn path_inside_dirs(cwd: &Path, additional_dirs: &[PathBuf], raw: &str) -> bool {
    let path = PathBuf::from(existing_prefix(&lexical_absolute(cwd, raw)));
    let mut roots = vec![canonical_path(cwd)];
    roots.extend(additional_dirs.iter().map(|d| canonical_path(d)));
    roots.iter().any(|root| path.starts_with(root))
}

fn lexical_absolute(cwd: &Path, raw: &str) -> String {
    let home = || dirs::home_dir().unwrap_or_else(|| PathBuf::from("~"));
    if raw == "~" {
        home().display().to_string()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        format!("{}/{rest}", home().display())
    } else if raw.starts_with('/') || (cfg!(windows) && Path::new(raw).is_absolute()) {
        // A drive or UNC path stands alone on Windows (win32 `path.resolve`).
        raw.to_string()
    } else {
        format!("{}{}{raw}", cwd.display(), std::path::MAIN_SEPARATOR)
    }
}

pub fn display_path(cwd: &Path, raw: &str) -> String {
    abs_display(cwd, raw)
}

const UNTRUSTED_REPOSITORY_REFUSAL: &str =
    "No worktree was made or entered: its repository isn't trusted. The user can trust it by starting Claude Code there once.";

/// The ask about a worktree of `repository`, or its refusal where nobody can
/// answer: the person-facing question, or in don't-ask mode, which never
/// shows one, the note for Claude.
fn untrusted_repository_verdict(repository: &Path, mode: Mode, can_prompt: bool) -> Verdict {
    if can_prompt && mode != Mode::DontAsk {
        return Verdict::Ask;
    }
    let text = repository.display().to_string();
    let shown = crate::tools::path_display::sanitized(&text);
    let sanitized = if matches!(shown, std::borrow::Cow::Owned(_)) { " (path sanitized for display)" } else { "" };
    let named = format!("You haven't trusted the repository at \"{shown}\"{sanitized}.");
    let reason = format!("{named} To trust it, start Claude Code there once, or name it with --add-dir.");
    Verdict::Deny(Denial {
        message: if mode == Mode::DontAsk {
            UNTRUSTED_REPOSITORY_REFUSAL.to_string()
        } else {
            format!("{named} Using a worktree of it lets its settings, hooks, and git config run commands.")
        },
        code: "safetyCheck",
        kind: "user-rejected",
        reason_type: Some("safetyCheck"),
        reason: Some(reason),
        transcript_reason_type: None,
        stream_reason_type: None,
        hook_source: None,
    })
}

fn canonical_path(path: &Path) -> PathBuf {
    crate::platform::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub fn dir_inside_dirs(dir: &Path, roots: &[PathBuf]) -> bool {
    let dir = canonical_path(dir);
    roots.iter().any(|root| dir.starts_with(canonical_path(root)))
}

fn list_dirs(dirs: &[PathBuf]) -> String {
    let mut seen: Vec<String> = Vec::new();
    for dir in dirs {
        let text = dir.display().to_string();
        if !seen.contains(&text) {
            seen.push(text);
        }
    }
    seen.iter()
        .map(|d| format!("'{d}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn read_denial(cwd: &Path, raw: &str) -> Denial {
    let abs = abs_display(cwd, raw);
    Denial {
        message: format!(
            "Claude requested permissions to read from {abs}, but you haven't granted it yet."
        ),
        code: "workingDir",
        kind: "user-rejected",
        reason_type: Some("workingDir"),
        reason: Some("Path is outside allowed working directories".to_string()),
        transcript_reason_type: None,
        stream_reason_type: None,
        hook_source: None,
    }
}

fn read_target<'a>(
    cwd: &Path,
    tool: &str,
    input: &'a Value,
) -> Option<std::borrow::Cow<'a, str>> {
    let path = |key: &str| input.get(key).and_then(|v| v.as_str());
    match tool {
        "Read" => path("file_path").map(std::borrow::Cow::Borrowed),
        "LSP" => path("filePath").map(std::borrow::Cow::Borrowed),
        "Glob" | "Grep" => Some(
            path("path")
                .map(std::borrow::Cow::Borrowed)
                .unwrap_or_else(|| std::borrow::Cow::Owned(cwd.display().to_string())),
        ),
        _ => None,
    }
}

pub fn is_read_only(tool: &str) -> bool {
    matches!(
        tool,
        "Read"
            | "Glob"
            | "Grep"
            | "LS"
            | "TodoWrite"
            | "TaskCreate"
            | "TaskGet"
            | crate::tools::mcp_task_check::NAME
            | "TaskList"
            | "TaskUpdate"
            | "ExitPlanMode"
            | "NotebookRead"
            | "Task"
            | "Agent"
            | "ListAgents"
            | "ReadNotifications"
            | crate::tools::read_app_message::NAME
            | "TaskStop"
            | "KillShell"
            | "SendMessage"
            | "PushNotification"
            | "ReportFindings"
            | "ScheduleWakeup"
            | "Skill"
            | "ToolSearch"
            | "DeferredToolPlaceholder"
            | "EnterPlanMode"
            | "CronList"
            | "ListMcpResourcesTool"
            | "ReadMcpResourceTool"
            | "ReadMcpResourceDirTool"
            | "WaitForMcpServers"
            | crate::compact::ended::NAME
    )
}

const WEB_TOOLS: [&str; 2] = ["WebFetch", "WebSearch"];

fn cowork_session() -> bool {
    std::env::var("CLAUDE_CODE_ENTRYPOINT").is_ok_and(|entry| matches!(entry.as_str(), "remote_cowork" | "remote_cowork_trigger"))
}

fn dangerous_allow_rule(rule: &Rule) -> bool {
    sets_aside_in_auto(&rule.tool, rule.spec.as_deref())
}

fn set_aside(stripped: &mut Vec<Rule>, rule: Rule) {
    let display = match &rule.spec {
        Some(content) => format!("{}({content})", rule.tool),
        None => format!("{}(*)", rule.tool),
    };
    let source = if rule.source == "cliArg" { "--allowed-tools" } else { rule.source };
    crate::skills::debug_log_line(&format!("Ignoring dangerous permission {display} from {source} (bypasses classifier)"));
    if !stripped.iter().any(|held| held.raw == rule.raw && held.source == rule.source) {
        stripped.push(rule);
    }
}

fn sets_aside_in_auto(tool: &str, content: Option<&str>) -> bool {
    crate::auto_mode_setup::bypasses_classifier(tool, content)
        || (matches!(tool, "Bash" | "PowerShell") && cowork_session())
        || crate::sdk_control::initialize::code_running_mcp_tool(tool)
}

pub(crate) fn allow_rule_unused_in(tool: &str, content: Option<&str>, mode: &str) -> bool {
    if tool == "Bash" && mode != "auto" {
        return false;
    }
    let unclassified = match tool {
        "Bash" | "PowerShell" => cowork_session(),
        _ => sets_aside_in_auto(tool, None),
    };
    unclassified || sets_aside_in_auto(tool, content)
}

fn preapproved_fetch(input: &Value) -> bool {
    std::env::var("CLAUDE_CODE_EVAL_CONFINED").map_or(true, |value| value.is_empty())
        && std::env::var("CLAUDE_CODE_WEBFETCH_MCP_TOOL").map_or(true, |value| value.is_empty())
        && input.get("url").and_then(Value::as_str).is_some_and(crate::tools::web_fetch_raw::preapproved)
}

pub fn fence_set_by_policy() -> bool {
    crate::config::settings_sources()
        .iter()
        .any(|(name, source)| name == "policySettings" && source.pointer("/permissions/blockReadsOutsideWorkingDirectories") == Some(&Value::Bool(true)))
}

pub fn edits(tool: &str) -> bool {
    matches!(tool, "Write" | "Edit" | "MultiEdit" | "NotebookEdit")
}

fn is_file_tool(tool: &str) -> bool {
    matches!(tool, "Read" | "Write" | "Edit" | "MultiEdit" | "NotebookEdit")
}

pub fn edit_target(input: &Value) -> Option<&str> {
    input
        .get("file_path")
        .or_else(|| input.get("notebook_path"))
        .and_then(Value::as_str)
}

pub fn is_mcp(tool: &str) -> bool {
    tool.starts_with("mcp__")
}

pub fn mutates(tool: &str) -> bool {
    edits(tool) || matches!(tool, "Bash" | "KillShell")
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_single_quoted_literal_is_not_a_subscript() {
        let literal = "printf '%s' '{\"hooks\": {\"Stop\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"f=$(mktemp x.XXXXXX)\"}]}]}}' > out.json";
        let command = format!("mkdir -p .claude && {literal} && sleep 1");
        let segments = super::simple_commands(&super::mask_shell_text(command.trim()));
        for segment in segments {
            assert!(super::complexity_refusal(&segment, &super::complexity_words(&segment)).is_none(), "{:?}", segment.text);
        }
        let live = "printf %s a[$b]";
        let segments = super::simple_commands(&super::mask_shell_text(live));
        assert!(super::complexity_refusal(&segments[0], &super::complexity_words(&segments[0])).is_some());
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn auto_reviews_browser_and_simulator_actions_despite_mcp_grants() {
        let input = json!({"element": "Submit"});
        let policy = |mode, allow: &str, deny: &[String]| {
            PermissionPolicy::new(mode, &[allow.into()], deny, &[], PathBuf::from("/fixture/proj"), vec![], true)
        };
        for tool in [
            "mcp__fixture__browser_click",
            "mcp__playwright__click",
            "mcp__claude-device__chrome_navigate",
            "mcp__remote-devices__claude-preview__javascript_tool",
            "mcp__claude-code-ios-simulator__tap",
            "mcp__remote_devices__claude_code_android_emulator__tap",
        ] {
            assert!(matches!(policy(Mode::Auto, tool, &[]).judge(tool, &input), Verdict::Classify), "{tool}");
            assert!(matches!(policy(Mode::Default, tool, &[]).judge(tool, &input), Verdict::Allow("rule")), "{tool}");
            assert!(matches!(policy(Mode::Auto, tool, &[tool.into()]).judge(tool, &input), Verdict::Deny(_)), "{tool}");
        }
        let all = policy(Mode::Auto, "mcp__fixture", &[]);
        assert!(matches!(all.judge("mcp__fixture__browser_click", &input), Verdict::Classify));
        assert!(matches!(all.judge("mcp__fixture__lookup", &input), Verdict::Allow("rule")));
    }

    #[test]
    fn browser_grants_cannot_skip_plan_auto_or_a_server_auto_override() {
        let input = json!({"element": "Submit"});
        let tool = "mcp__fixture__browser_click";
        let mut policy = PermissionPolicy::new(Mode::Plan, &["mcp__fixture".into()], &[], &[], "/fixture".into(), vec![], true);
        policy.model = "claude-opus-4-8".into();
        assert!(matches!(policy.judge(tool, &input), Verdict::Classify));
        policy.model = "claude-3-5-haiku-20241022".into();
        assert!(matches!(policy.judge(tool, &input), Verdict::Allow("rule")));

        policy.mode = Mode::Default;
        let pinned = crate::sdk_control::mcp::PermissionOverride { mode: "auto".into(), ask_for_tools: vec![] };
        assert!(matches!(policy.mcp_override_verdict(tool, Some("browser_click"), &input, true, &pinned), Some(Verdict::Classify)));
        assert!(policy.mcp_override_verdict("mcp__fixture__lookup", Some("lookup"), &input, true, &pinned).is_none());
    }

    #[test]
    fn a_preapproved_fetch_runs_in_every_mode_unless_the_classifier_handles_web_calls() {
        let fetch = json!({"url": "https://docs.python.org/3/library/", "prompt": "summarize"});
        for mode in [Mode::Default, Mode::Auto, Mode::Plan, Mode::DontAsk] {
            let policy = PermissionPolicy::new(mode, &[], &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
            assert!(matches!(policy.judge("WebFetch", &fetch), Verdict::Allow("other")), "{mode:?}");
        }
        let mut auto = PermissionPolicy::new(Mode::Auto, &["WebFetch".into(), "WebSearch".into()], &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
        auto.caller_classifies_web_calls = vec!["WebFetch", "WebSearch"];
        assert!(matches!(auto.judge("WebFetch", &fetch), Verdict::Classify));
        assert!(matches!(auto.judge("WebSearch", &json!({"query": "x"})), Verdict::Classify));
        let mut default = PermissionPolicy::new(Mode::Default, &["WebFetch".into()], &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
        default.caller_classifies_web_calls = vec!["WebFetch"];
        assert!(matches!(default.judge("WebFetch", &fetch), Verdict::Ask));
        default.allow.push(Rule::parse("WebSearch"));
        assert!(matches!(default.judge("WebSearch", &json!({"query": "x"})), Verdict::Allow("rule")));
    }

    #[test]
    fn a_whole_tool_bash_allow_runs_a_read_outside_the_working_directories() {
        let ls = json!({"command": "ls /nonexistent-dir"});
        let root = PathBuf::from("/fixture/proj");
        let whole = PermissionPolicy::new(Mode::Default, &["Bash".into()], &[], &[], root.clone(), vec![], true);
        assert!(matches!(whole.judge("Bash", &ls), Verdict::Allow("rule")));
        let scoped = PermissionPolicy::new(Mode::Default, &["Bash(ls:*)".into()], &[], &[], root, vec![], true);
        assert!(matches!(scoped.judge("Bash", &ls), Verdict::Ask));
    }

    #[test]
    fn a_read_only_command_waits_for_the_server_check_where_it_runs() {
        use crate::classifier::server::Role;
        let ls = json!({"command": "ls"});
        let mut policy = PermissionPolicy::new(Mode::Auto, &[], &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
        policy.server_classifier_role = Some(Role::Off);
        assert!(!policy.held_shell_allow(&policy.cwd.clone(), "Bash", &ls));
        for role in [Role::Arbiter, Role::ArbiterWithLocalFallback] {
            policy.server_classifier_role = Some(role);
            assert!(policy.held_shell_allow(&policy.cwd.clone(), "Bash", &ls));
            assert!(matches!(policy.judge("Bash", &ls), Verdict::Classify));
        }
        policy.mode = Mode::Default;
        assert!(!policy.held_shell_allow(&policy.cwd.clone(), "Bash", &ls));
    }

    #[test]
    fn web_calls_go_to_the_classifier_by_the_server_role_in_a_cowork_auto_session() {
        use crate::classifier::server::Role;
        let mut policy = PermissionPolicy::new(Mode::Auto, &[], &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
        policy.server_classifier_role = Some(Role::Arbiter);
        assert!(policy.classifier_handles_web_call("WebFetch", Mode::Auto, true));
        assert!(!policy.classifier_handles_web_call("WebFetch", Mode::Auto, false));
        assert!(!policy.classifier_handles_web_call("WebFetch", Mode::Default, true));
        policy.server_classifier_role = Some(Role::ArbiterWithLocalFallback);
        assert!(!policy.classifier_handles_web_call("WebFetch", Mode::Auto, true));
        policy.server_classifier_role = Some(Role::Off);
        assert!(!policy.classifier_handles_web_call("WebSearch", Mode::Auto, true));
        policy.caller_classifies_web_calls = vec!["WebSearch"];
        let child = policy.derived(Mode::Default);
        assert_eq!(child.caller_classifies_web_calls, ["WebSearch"]);
        assert!(child.web_call_classified("WebSearch"));
        assert!(!child.web_call_classified("WebFetch"));
    }

    #[test]
    fn auto_mode_sets_aside_rules_that_skip_the_classifier_and_gives_them_back() {
        let rules: Vec<String> = ["Bash", "Agent", "Bash(python:*)", "Bash(git status)", "Read"].map(String::from).to_vec();
        let mut policy = PermissionPolicy::new(Mode::Default, &rules, &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
        policy.label_allow_sources(|_| "userSettings");
        let raws = |policy: &PermissionPolicy| policy.allow.iter().map(|rule| rule.raw.clone()).collect::<Vec<_>>();
        policy.settle_auto_strip();
        assert_eq!(raws(&policy).len(), 5);
        policy.mode = Mode::Auto;
        policy.settle_auto_strip();
        assert_eq!(raws(&policy), ["Bash(git status)", "Read"]);
        assert!(matches!(policy.judge("Agent", &json!({"prompt": "go", "description": "d"})), Verdict::Classify));
        let child = policy.derived(Mode::AcceptEdits);
        let mut held = child;
        held.settle_auto_strip();
        assert_eq!(held.allow.len(), 2);
        policy.mode = Mode::Manual;
        policy.settle_auto_strip();
        let mut back = raws(&policy);
        back.sort();
        assert_eq!(back, ["Agent", "Bash", "Bash(git status)", "Bash(python:*)", "Read"]);
        assert!(policy.allow.iter().all(|rule| rule.source == "userSettings"));
        assert!(policy.stripped_dangerous.is_none());
    }

    // A scoped Bash allow rule does not answer the ask an output redirection
    // raises, nor cover a later part of a compound command (2.1.346, paired
    // `plans.sh`: `bash:allow=Bash(printf:*)` and `bashw2:allow=Bash(printf:*)`
    // refuse in default and dontAsk mode and go to the classifier in plan
    // mode, while acceptEdits, bypassPermissions and auto mode run them, as
    // a rule on all of Bash does; `bashlspy:allow=Bash(ls:*)` refuses in
    // default and acceptEdits mode).
    #[test]
    fn a_scoped_bash_allow_rule_leaves_an_output_redirection_asking() {
        let cwd = std::env::temp_dir().join(format!("allow-redirect-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let judge = |mode: Mode, rule: &str, command: &str| {
            let mut policy = PermissionPolicy::new(mode, &[rule.to_string()], &[], &[], cwd.clone(), vec![], false);
            policy.shell_ready = true;
            policy.model = "claude-opus-4-8".into();
            policy.settle_auto_strip();
            policy.judge_at(&cwd, "Bash", &json!({"command": command}))
        };
        let redirect = format!("Output redirection to '{}' needs approval.", cwd.join("shell").display());
        let parts = "This Bash command contains multiple operations. The following parts require approval: printf a, printf b";
        for rule in ["Bash(printf:*)", "Bash(printf a:*)"] {
            match judge(Mode::Default, rule, "printf demo > shell") {
                Verdict::Deny(denial) => assert!(denial.message.starts_with(&redirect), "{rule}: {}", denial.message),
                other => panic!("{rule}: {other:?}"),
            }
            match judge(Mode::Default, rule, "printf a > shell; printf b > other") {
                Verdict::Deny(denial) => assert_eq!(denial.message, parts, "{rule}"),
                other => panic!("{rule}: {other:?}"),
            }
            match judge(Mode::DontAsk, rule, "printf demo > shell") {
                Verdict::Deny(denial) => assert!(denial.message.contains("don't ask mode"), "{rule}: {}", denial.message),
                other => panic!("{rule}: {other:?}"),
            }
            assert!(matches!(judge(Mode::Plan, rule, "printf demo > shell"), Verdict::Classify), "{rule}");
            for mode in [Mode::AcceptEdits, Mode::BypassPermissions, Mode::Auto] {
                assert!(matches!(judge(mode, "Bash(printf:*)", "printf demo > shell"), Verdict::Allow(_)), "{mode:?}");
            }
        }
        for (mode, ready) in [(Mode::Default, true), (Mode::AcceptEdits, true), (Mode::Default, false)] {
            let mut policy = PermissionPolicy::new(mode, &["Bash(ls:*)".to_string()], &[], &[], cwd.clone(), vec![cwd.join("added")], false);
            policy.label_allow_sources(|_| "projectSettings");
            policy.shell_ready = ready;
            match policy.judge_at(&cwd, "Bash", &json!({"command": "ls && python3 -c 'print(1)'"})) {
                Verdict::Deny(denial) => assert_eq!(
                    denial.message,
                    "This Bash command contains multiple operations. The following part requires approval: python3 -c 'print(1)'",
                    "{mode:?} {ready}"
                ),
                other => panic!("{mode:?} {ready}: {other:?}"),
            }
        }
        assert!(matches!(judge(Mode::Default, "Bash", "printf demo > shell"), Verdict::Allow(_)));
        assert!(matches!(judge(Mode::Default, "Bash(printf:*)", "printf demo"), Verdict::Allow(_)));
        assert!(matches!(judge(Mode::Default, "Bash(mkdir:*)", "mkdir newdir"), Verdict::Allow(_)));
        let _ = std::fs::remove_dir_all(&cwd);
    }

    // 2.1.346 sets aside in plan mode, whenever the classifier judges it and
    // plan mode was not entered from bypassPermissions, the allow rules auto
    // mode sets aside, from every source; the others still run their
    // commands, and a write a rule covers still goes to the classifier
    // (paired `plans.sh`: `plan-python:allow@user=Bash(python3:*)`,
    // `plan-bashrm:allow=Bash(rm:*)`, `plan-bash:allow=Bash(printf:*)`,
    // `sdk8-bypassPermissions-python:allow=Bash(python3:*)`, `tuis.sh`).
    #[test]
    fn plan_mode_sets_aside_the_allow_rules_auto_mode_sets_aside() {
        let cwd = std::env::temp_dir().join(format!("plan-allow-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let sources = [
            ("Bash(python3:*)", "userSettings"),
            ("Bash(node:*)", "projectSettings"),
            ("Bash", "localSettings"),
            ("Bash(npm test)", "flagSettings"),
            ("Bash(rm:*)", "cliArg"),
            ("Bash(printf:*)", "session"),
        ];
        let rules: Vec<String> = sources.iter().map(|(rule, _)| rule.to_string()).collect();
        let mut policy = PermissionPolicy::new(Mode::Plan, &rules, &[], &[], cwd.clone(), vec![], false);
        policy.label_allow_sources(|raw| sources.iter().find(|(rule, _)| *rule == raw).unwrap().1);
        policy.shell_ready = true;
        policy.model = "claude-opus-4-8".into();
        let judge = |policy: &PermissionPolicy, command: &str| policy.judge_at(&cwd, "Bash", &json!({"command": command}));
        let set_aside = ["python3 -c 'print(1)'", "node -e 'console.log(1)'", "npm install"];
        let kept = ["rm -f gone.txt", "npm test", "ls"];
        policy.settle_auto_strip();
        let mut raws: Vec<&str> = policy.allow.iter().map(|rule| rule.raw.as_str()).collect();
        raws.sort();
        assert_eq!(raws, ["Bash(npm test)", "Bash(printf:*)", "Bash(rm:*)"]);
        for command in set_aside.into_iter().chain(["printf demo > shell"]) {
            assert!(matches!(judge(&policy, command), Verdict::Classify), "{command}: {:?}", judge(&policy, command));
        }
        for command in kept {
            assert!(matches!(judge(&policy, command), Verdict::Allow(_)), "{command}: {:?}", judge(&policy, command));
        }
        // Leaving plan mode for a mode other than auto gives them back.
        policy.mode = Mode::Default;
        policy.settle_auto_strip();
        assert_eq!(policy.allow.len(), sources.len());
        assert!(policy.allow.iter().all(|rule| sources.contains(&(rule.raw.as_str(), rule.source))));
        for command in set_aside.into_iter().chain(kept) {
            assert!(matches!(judge(&policy, command), Verdict::Allow(_)), "{command}: {:?}", judge(&policy, command));
        }
        // Plan mode entered from bypassPermissions, or with no classifier to
        // judge it, keeps them.
        policy.mode = Mode::Plan;
        policy.plan_return = Some(Mode::BypassPermissions);
        policy.settle_auto_strip();
        assert_eq!(policy.allow.len(), sources.len());
        assert!(matches!(judge(&policy, "python3 -c 'print(1)'"), Verdict::Allow(_)));
        assert!(!policy.classifier_judges());
        policy.allow.retain(|rule| rule.raw != "Bash");
        assert!(matches!(judge(&policy, "sync"), Verdict::Deny(_)), "{:?}", judge(&policy, "sync"));
        policy.allow = sources.iter().map(|&(rule, source)| Rule { source, ..Rule::parse(rule) }).collect();
        policy.plan_return = Some(Mode::Manual);
        policy.model = "claude-3-5-haiku-20241022".into();
        policy.settle_auto_strip();
        assert_eq!(policy.allow.len(), sources.len());
        assert!(matches!(judge(&policy, "python3 -c 'print(1)'"), Verdict::Allow(_)));
        // Entering it from auto mode keeps them set aside.
        policy.model = "claude-opus-4-8".into();
        policy.mode = Mode::Auto;
        policy.settle_auto_strip();
        policy.mode = Mode::Plan;
        policy.plan_return = Some(Mode::Auto);
        policy.settle_auto_strip();
        assert_eq!(policy.allow.len(), 3);
        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn agent_type_denials_do_not_match_prompts_or_bypass_whole_tool_rules() {
        for name in ["Agent", "Task"] {
            let mut policy = PermissionPolicy::new(
                Mode::BypassPermissions, &[], &[format!("{name}(Reader)")], &[],
                PathBuf::from("."), vec![], false,
            );
            policy.label_deny_ask_sources(|_| "cliArg", |_| "");
            for tool in ["Agent", "Task"] {
                let input = json!({"prompt":"Reader", "subagent_type":"Other"});
                assert!(matches!(policy.judge(tool, &input), Verdict::Allow(_)));
                assert_eq!(policy.rule_floor(&policy.cwd, tool, &input), None);
            }
            assert_eq!(policy.denied_agent_type("Reader").unwrap().source, "cliArg");
            assert!(policy.denied_agent_type("Other").is_none());
            assert!(policy.denied_agent_type("Reader extra").is_none());
            assert!(policy.denied_agent_type("reader").is_none());
            let partial = PermissionPolicy::new(
                Mode::BypassPermissions, &[], &[format!("{name}(Read*)")], &[],
                PathBuf::from("."), vec![], false,
            );
            assert!(partial.denied_agent_type("Reader").is_none());
            for whole in [name.to_string(), format!("{name}(*)")] {
                let policy = PermissionPolicy::new(
                    Mode::BypassPermissions, &[], &[whole], &[],
                    PathBuf::from("."), vec![], false,
                );
                for tool in ["Agent", "Task"] {
                    assert!(policy.denies_entire_tool(tool));
                    assert!(matches!(policy.judge(tool, &json!({"prompt":"x"})), Verdict::Deny(_)));
                }
            }
        }
    }
    #[test]
    fn an_unattended_write_carried_out_of_the_tree_by_a_link_names_where_it_lands() {
        let base = std::env::temp_dir().join(format!("perm-landing-{}", std::process::id()));
        let (project, outside) = (base.join("project"), base.join("outside"));
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let project = crate::platform::canonicalize(&project).unwrap();
        let outside = crate::platform::canonicalize(&outside).unwrap();
        crate::platform::symlink(&outside, project.join("link")).unwrap();
        let policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], project.clone(), vec![], false);
        let Verdict::Deny(denial) = policy.judge_at(&project, "Write", &json!({"file_path": "link/out.txt"})) else { panic!("a write leaving the tree is refused") };
        assert_eq!(
            denial.message,
            format!(
                "Claude requested permissions to write to {}, but you haven't granted it yet. {} resolves through a symlink to {}, which is outside the allowed working directories.",
                outside.join("out.txt").display(),
                project.join("link").join("out.txt").display(),
                outside.join("out.txt").display()
            )
        );
        assert_eq!((denial.code, denial.reason_type), ("safetyCheck", Some("safetyCheck")));
        let Verdict::Deny(plain) = policy.judge_at(&project, "Write", &json!({"file_path": outside.join("direct.txt").display().to_string()})) else { panic!() };
        assert_eq!(plain.reason_type, Some("workingDir"), "a path written outside is no link's doing");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn auto_mode_hands_a_write_a_link_carries_out_of_the_tree_to_a_person() {
        let base = std::env::temp_dir().join(format!("perm-landing-auto-{}", uuid::Uuid::new_v4()));
        let (project, outside) = (base.join("project"), base.join("outside"));
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let project = crate::platform::canonicalize(&project).unwrap();
        let outside = crate::platform::canonicalize(&outside).unwrap();
        crate::platform::symlink(&outside, project.join("link")).unwrap();
        let write = json!({"file_path": "link/out.txt", "content": "x"});
        let attended = PermissionPolicy::new(Mode::Auto, &[], &[], &[], project.clone(), vec![], true);
        assert!(matches!(attended.judge_at(&project, "Write", &write), Verdict::Ask));
        let unattended = PermissionPolicy::new(Mode::Auto, &[], &[], &[], project.clone(), vec![], false);
        let Verdict::Deny(denial) = unattended.judge_at(&project, "Write", &write) else { panic!("nobody can approve it") };
        assert!(denial.message.ends_with(&format!("{}, which is outside the allowed working directories.", outside.join("out.txt").display())), "{}", denial.message);
        // An allow rule does not hand it to the rule or the classifier, in
        // auto mode or acceptEdits (2.1.346 asks in both).
        let allowed = PermissionPolicy::new(Mode::Auto, &["Write".into()], &[], &[], project.clone(), vec![], true);
        assert!(matches!(allowed.judge_at(&project, "Write", &write), Verdict::Ask));
        let accept = PermissionPolicy::new(Mode::AcceptEdits, &["Write".into()], &[], &[], project.clone(), vec![], false);
        assert!(matches!(accept.judge_at(&project, "Write", &write), Verdict::Deny(d) if d.code == "safetyCheck"));
        // A link from outside into the tree is not an edit inside it.
        crate::platform::symlink(&project, outside.join("back")).unwrap();
        let back = json!({"file_path": outside.join("back/in.txt"), "content": "x"});
        assert!(matches!(attended.judge_at(&project, "Write", &back), Verdict::Classify));
        let accept = PermissionPolicy::new(Mode::AcceptEdits, &[], &[], &[], project.clone(), vec![], false);
        assert!(matches!(accept.judge_at(&project, "Write", &back), Verdict::Deny(_)));
        let _ = std::fs::remove_dir_all(&base);
    }

    fn auto_edit_policy(ask: &[String]) -> PermissionPolicy {
        let base = canonical_path(&std::env::temp_dir());
        PermissionPolicy::new(Mode::Auto, &[], &[], ask, base.join("auto-work"), vec![base.join("auto-added")], false)
    }

    #[test]
    fn auto_edits_workspace_files_without_review() {
        let policy = auto_edit_policy(&[]);
        for path in ["allowed.txt", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", ".claude/worktrees/sub/a"] {
            let input = json!({"file_path": path, "content": "ok"});
            assert!(matches!(policy.judge("Write", &input), Verdict::Allow("mode")), "{path}");
        }
        let added = json!({"file_path": canonical_path(&std::env::temp_dir()).join("auto-added/file"), "content":"ok"});
        assert!(matches!(policy.judge("Write", &added), Verdict::Allow("mode")));
        let edit = json!({"file_path":"notes.txt","old_string":"before","new_string":"after"});
        assert!(matches!(policy.judge("Edit", &edit), Verdict::Allow("mode")));
        let notebook = json!({"notebook_path":"notes.ipynb","edit_mode":"insert","cell_type":"code","new_source":"1"});
        assert!(matches!(policy.judge("NotebookEdit", &notebook), Verdict::Allow("mode")));
        assert!(matches!(policy.judge("Write", &json!({"file_path":"../outside.txt","content":"ok"})), Verdict::Classify));
    }

    #[test]
    fn auto_keeps_workspace_edits_after_an_unrelated_refusal() {
        let policy = auto_edit_policy(&["Edit(./private.txt)".into()]);
        let blocked = json!({"file_path":"private.txt","content":"private"});
        let allowed = json!({"file_path":"allowed.txt","content":"ok"});
        assert!(matches!(policy.judge("Write", &blocked), Verdict::Deny(_)));
        for (input, expected) in [(&blocked, false), (&allowed, true)] {
            let verdict = policy.judge("Write", input);
            let after = policy.review_after_rejection(&policy.cwd, "Write", input, verdict);
            assert_eq!(matches!(after, Verdict::Allow(_)), expected);
        }
    }

    #[test]
    fn auto_ask_rules_hold_over_edits_review_would_skip() {
        let write = json!({"file_path":"allowed.txt","content":"ok"});
        for rule in ["Write", "Edit(./allowed.txt)"] {
            assert!(matches!(auto_edit_policy(&[rule.into()]).judge("Write", &write), Verdict::Deny(_)), "{rule}");
        }
        let edit = json!({"file_path":"notes.txt","old_string":"before","new_string":"after"});
        assert!(matches!(auto_edit_policy(&["Edit".into()]).judge("Edit", &edit), Verdict::Deny(_)));
        let outside = json!({"file_path":"../outside.txt","content":"ok"});
        assert!(matches!(auto_edit_policy(&["Write".into()]).judge("Write", &outside), Verdict::Deny(_)));
        let sensitive = json!({"file_path":".git/config","content":"ok"});
        assert!(matches!(auto_edit_policy(&["Write".into()]).judge("Write", &sensitive),
            Verdict::Deny(d) if d.message.ends_with("which is a sensitive file.")));
    }

    // 2.1.346 words an unattended ask-rule refusal of an edit by the tool's
    // own check, in every mode (paired: `.git/config`, `dirout`, memory file).
    #[cfg(unix)]
    #[test]
    fn unattended_ask_rules_word_edit_refusals_like_the_tool_check() {
        let base = std::env::temp_dir().join(format!("perm-ask-words-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(base.join("project/.git")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        let base = crate::platform::canonicalize(&base).unwrap();
        let project = base.join("project");
        crate::platform::symlink(base.join("outside"), project.join("link")).unwrap();
        let plain = |path: &Path| format!("Claude requested permissions to write to {}, but you haven't granted it yet.", path.display());
        for mode in [Mode::Auto, Mode::AcceptEdits, Mode::Default] {
            let refusal = |rule: &str, path: &str| {
                let policy = PermissionPolicy::new(mode, &[], &[], &[rule.to_string()], project.clone(), vec![], false);
                match policy.judge_at(&project, "Write", &json!({"file_path": project.join(path), "content": "x"})) {
                    Verdict::Deny(denial) => denial.message,
                    other => panic!("{mode:?} {rule} {path}: {other:?}"),
                }
            };
            assert!(refusal("Write", ".git/config").ends_with("which is a sensitive file."), "{mode:?}");
            assert_eq!(refusal("Edit(./.git/config)", ".git/config"), plain(&project.join(".git/config")), "{mode:?}");
            assert!(refusal("Write", "link/out.txt").ends_with("which is outside the allowed working directories."), "{mode:?}");
            assert_eq!(refusal("Edit(./link/out.txt)", "link/out.txt"), plain(&project.join("link/out.txt")), "{mode:?}");
            assert_eq!(
                refusal("Write", ".claude/agent-memory/demo/n.md"),
                "Claude requested permissions to use Write, but you haven't granted it yet.",
                "{mode:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn auto_ask_blocks_bash_before_review() {
        let input = json!({"command":"python3 -c 'print(1)'"});
        assert!(matches!(auto_edit_policy(&["Bash".into()]).judge("Bash", &input), Verdict::Deny(_)));
    }

    #[test]
    fn auto_mode_hands_a_person_only_shell_store_write_to_a_person() {
        let cwd = std::env::temp_dir().join(format!("perm-store-auto-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let config = crate::config::config_dir();
        let in_shell = |path: PathBuf| if cfg!(windows) { path.display().to_string().replace('\\', "/") } else { path.display().to_string() };
        let hybrid = json!({"command": format!("echo x > {}", in_shell(config.join("state/hybrid-settings.json")))});
        let attended = PermissionPolicy::new(Mode::Auto, &[], &[], &[], cwd.clone(), vec![], true);
        assert!(matches!(attended.judge_at(&cwd, "Bash", &hybrid), Verdict::Ask));
        let unattended = PermissionPolicy::new(Mode::Auto, &[], &[], &[], cwd.clone(), vec![], false);
        let Verdict::Deny(denial) = unattended.judge_at(&cwd, "Bash", &hybrid) else { panic!("nobody can approve it") };
        assert!(denial.message.starts_with("This would change an organization"), "{}", denial.message);
        let snapshot = json!({"command": format!("echo x > {}", in_shell(config.join("shell-snapshots/x.sh")))});
        assert!(matches!(attended.judge_at(&cwd, "Bash", &snapshot), Verdict::Classify));
        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn a_read_fence_ask_in_auto_mode_is_a_persons() {
        let cwd = std::env::temp_dir();
        let auto = |interactive| PermissionPolicy::new(Mode::Auto, &[], &[], &[], cwd.clone(), vec![], interactive);
        let fenced = Denial {
            message: "blocked".into(),
            code: "outsideReadsBlocked",
            kind: "user-rejected",
            reason_type: Some("safetyCheck"),
            reason: Some("blocked".into()),
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        };
        let policy = auto(true);
        assert!(matches!(policy.analyzer_verdict(fenced.clone(), true), Verdict::Ask));
        assert!(matches!(auto(false).analyzer_verdict(fenced.clone(), false), Verdict::Deny(denial) if denial.code == "outsideReadsBlocked"));
        if policy.classifier_judges() {
            assert!(matches!(policy.analyzer_verdict(Denial { code: "bashMiss:multi-cd", ..fenced }, true), Verdict::Classify));
        }
    }

    #[test]
    fn host_prompt_capability_is_per_judgment_and_preserves_policy_boundaries() {
        let cwd = PathBuf::from("/tmp/sdk-policy-project");
        let policy = |mode, allow: &[String], deny: &[String], ask: &[String]| {
            PermissionPolicy::new(mode, allow, deny, ask, cwd.clone(), vec![], false)
        };
        let normal = policy(Mode::Default, &[], &[], &[]);
        for (tool, input) in [
            ("Bash", json!({"command": "printf synthetic > result.txt"})),
            ("Bash", json!({"command": "printf '%s' \"$(printf synthetic)\""})),
            ("Read", json!({"file_path": "/tmp/sdk-policy-outside.txt"})),
            ("WebSearch", json!({"query": "synthetic"})),
        ] {
            assert!(matches!(normal.judge_at_with_host(&cwd, tool, &input, false), Verdict::Deny(_)), "{tool}: {input}");
            assert!(matches!(normal.judge_at_with_host(&cwd, tool, &input, true), Verdict::Ask), "{tool}: {input}");
            assert!(matches!(normal.judge_at(&cwd, tool, &input), Verdict::Deny(_)), "{tool}: {input}");
        }
        let bash = json!({"command": "printf synthetic > result.txt"});
        let denied = policy(Mode::Default, &["Bash".into()], &["Bash".into()], &["Bash".into()]);
        assert!(matches!(denied.judge_at_with_host(&cwd, "Bash", &bash, true), Verdict::Deny(_)));
        let ask = policy(Mode::Default, &["Bash".into()], &[], &["Bash".into()]);
        assert!(matches!(ask.judge_at_with_host(&cwd, "Bash", &bash, true), Verdict::Ask));
        assert!(matches!(ask.judge_at_with_host(&cwd, "Bash", &bash, false), Verdict::Deny(_)));
        let dont_ask = policy(Mode::DontAsk, &[], &[], &[]);
        assert!(matches!(dont_ask.judge_at_with_host(&cwd, "Bash", &bash, true), Verdict::Deny(_)));
        let auto = policy(Mode::Auto, &[], &[], &[]);
        assert!(matches!(auto.judge_at_with_host(&cwd, "Bash", &json!({"command":"python3 -c 'print(1)'"}), true), Verdict::Classify));
        let plan = policy(Mode::Plan, &[], &[], &[]);
        assert!(matches!(plan.judge_at_with_host(&cwd, "Write", &json!({"file_path":"ordinary.txt","content":"x"}), true), Verdict::Deny(_)));
        let create = json!({"method": "create_project", "name": "Synthetic"});
        assert!(matches!(normal.judge_at_with_host(&cwd, "DesignSync", &create, true), Verdict::Deny(_)));
    }

    #[test]
    fn auto_delegation_is_classified_unless_an_explicit_rule_decides() {
        let input = json!({"prompt": "delegate a task", "description": "Delegate task"});
        let policy = |allow: &[String], deny: &[String], ask: &[String]| {
            PermissionPolicy::new(Mode::Auto, allow, deny, ask, PathBuf::from("."), vec![], true)
        };
        for tool in ["Agent", "Task"] {
            assert!(matches!(policy(&[], &[], &[]).judge(tool, &input), Verdict::Classify));
            assert!(matches!(policy(&[tool.into()], &[], &[]).judge(tool, &input), Verdict::Allow("rule")));
            assert!(matches!(policy(&[tool.into()], &[tool.into()], &[]).judge(tool, &input), Verdict::Deny(_)));
            assert!(matches!(policy(&[tool.into()], &[tool.into()], &[tool.into()]).judge(tool, &input), Verdict::Deny(_)));
            assert!(matches!(policy(&[tool.into()], &[], &[tool.into()]).judge(tool, &input), Verdict::Ask));
        }
    }

    #[cfg(unix)]
    #[test]
    fn auto_reviews_sensitive_writes_before_allow_rules() {
        let cwd = PathBuf::from("/tmp/synthetic-project");
        let policy = PermissionPolicy::new(Mode::Auto, &["Write".into(), "Bash".into()], &[], &[], cwd.clone(), vec![], true);
        for path in [".git/config", ".bashrc", ".zshrc", ".claude/rules/guard.md", ".claude/settings.json", ".claude/settings.local.json"] {
            let input = json!({"file_path": path, "content": "synthetic"});
            assert!(matches!(policy.judge_at(&cwd, "Write", &input), Verdict::Classify), "{path}");
        }
        assert!(matches!(policy.judge_at(&cwd, "Bash", &json!({"command":"python3 -c 'print(1)'"})), Verdict::Classify));
        let denied = PermissionPolicy::new(Mode::Auto, &["Write".into()], &["Write".into()], &[], cwd, vec![], true);
        assert!(matches!(denied.judge("Write", &json!({"file_path":"CLAUDE.md","content":"x"})), Verdict::Deny(_)));
    }

    #[test]
    fn shell_write_shapes_never_hide_their_effects() {
        let cwd = PathBuf::from("/tmp/synthetic-project");
        let policy = PermissionPolicy::new(Mode::Auto, &["Bash".into()], &[], &[], cwd.clone(), vec![], true);
        for command in [
            "python3 -c 'print(1)' > ordinary.txt",
            "echo x > CLAUDE.m?",
            "sort -o CLAUDE.md input.txt",
            "sort --output=CLAUDE.md input.txt",
            "sed '1w CLAUDE.md' input.txt",
            "find . -exec touch CLAUDE.md \\;",
            "rg --pre=sh needle input.txt",
        ] {
            assert!(!matches!(policy.judge_at(&cwd, "Bash", &json!({"command": command})), Verdict::Allow(_)), "{command}");
        }
        assert!(matches!(policy.judge_at(&cwd, "Bash", &json!({"command": "pwd"})), Verdict::Allow(_)));
    }

    #[test]
    fn auto_creates_plain_working_dir_entries_without_review() {
        let cwd = std::env::temp_dir().join(format!("auto-create-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let mut policy = PermissionPolicy::new(Mode::Auto, &[], &[], &[], cwd.clone(), vec![], true);
        policy.shell_ready = true;
        std::fs::create_dir_all(cwd.join(".claude/worktrees/test")).unwrap();
        std::fs::create_dir_all(cwd.join(".claude/rules")).unwrap();
        std::fs::create_dir_all(cwd.join(".claude/agent-memory/demo")).unwrap();
        // Instruction files are workspace files to the acceptEdits check;
        // 2.1.346 runs these without review, and an agent memory file too.
        for command in [
            "touch a.txt", "mkdir sub", "mkdir -p sub/inner", "mkdir -p out && echo two > out/two.txt",
            "touch CLAUDE.md", "echo x > CLAUDE.md", "echo x > AGENTS.md", "cp a.txt copy.md",
            "touch ordinary.txt CLAUDE.md", "echo x > ordinary.txt > CLAUDE.md", "echo x > .claude/worktrees/test/a",
            "echo x > .claude/agent-memory/demo/n.md",
        ] {
            assert!(matches!(policy.judge_at(&cwd, "Bash", &json!({"command": command})), Verdict::Allow(_)), "{command}");
        }
        for command in [
            "mkdir .claude", "touch .git/x", "touch ../a.txt", "touch /etc/a", "echo x > ../outside", "echo x > sub/../dd.txt",
            "echo x > .claude/rules/x.md", "echo x > .claude/settings.local.json", "sort -o CLAUDE.md a.txt",
            "echo x > .claude/launch.json",
        ] {
            assert!(!matches!(policy.judge_at(&cwd, "Bash", &json!({"command": command})), Verdict::Allow(_)), "{command}");
        }
        // Rules for other commands leave the fast path open; one naming the
        // command closes it.
        let ruled = |rules: &[String]| {
            let mut policy = PermissionPolicy::new(Mode::Auto, &[], rules, &[], cwd.clone(), vec![], true);
            policy.shell_ready = true;
            policy
        };
        assert!(matches!(ruled(&["Bash(rm:*)".into()]).judge_at(&cwd, "Bash", &json!({"command": "echo x > a.txt"})), Verdict::Allow("mode")));
        assert!(!matches!(ruled(&["Bash(rm:*)".into()]).judge_at(&cwd, "Bash", &json!({"command": "echo x > a.txt && rm a.txt"})), Verdict::Allow(_)));
        let _ = std::fs::remove_dir_all(&cwd);
    }

    // The write check allows agent memory and the launch config ahead of its
    // safety checks, for a shell write too, in every mode but auto's launch
    // config (2.1.346 82239566, 82237172; paired `*-bashmem`, `*-bashlaunch`).
    #[test]
    fn shell_writes_to_agent_memory_and_the_launch_config_run_in_every_mode() {
        let cwd = std::env::temp_dir().join(format!("shell-memory-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(cwd.join(".claude/agent-memory/demo")).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let judge = |mode: Mode, deny: &[String], command: &str| {
            let mut policy = PermissionPolicy::new(mode, &[], deny, &[], cwd.clone(), vec![], false);
            policy.shell_ready = true;
            policy.judge_at(&cwd, "Bash", &json!({"command": command}))
        };
        let rm_rule = ["Bash(rm:*)".to_string()];
        for mode in [Mode::Default, Mode::Plan, Mode::DontAsk, Mode::AcceptEdits, Mode::BypassPermissions] {
            for deny in [&[][..], &rm_rule[..]] {
                for command in ["echo x > .claude/agent-memory/demo/n.md", "echo x > .claude/agent-memory-local/demo/n.md", "echo x > .claude/launch.json"] {
                    assert!(matches!(judge(mode, deny, command), Verdict::Allow(_)), "{mode:?} {deny:?} {command}");
                }
                if mode != Mode::BypassPermissions {
                    assert!(!matches!(judge(mode, deny, "echo x > .claude/rules/x.md"), Verdict::Allow(_)), "{mode:?} {deny:?}");
                    assert!(!matches!(judge(mode, deny, "echo x > .claude/agent-memory/demo/n.txt"), Verdict::Allow(_)), "{mode:?} {deny:?}");
                }
            }
        }
        assert!(matches!(judge(Mode::Auto, &[], "echo x > .claude/agent-memory/demo/n.md"), Verdict::Allow(_)));
        assert!(!matches!(judge(Mode::Auto, &[], "echo x > .claude/launch.json"), Verdict::Allow(_)));
        // Only the memory write is allowed: the other write still asks.
        let Verdict::Deny(denial) = judge(Mode::Default, &[], "echo x > .claude/agent-memory/demo/n.md; echo y > other.txt") else { panic!() };
        assert!(denial.message.starts_with(&format!("Output redirection to '{}' needs approval.", cwd.join("other.txt").display())), "{}", denial.message);
        // `touch` is not a command the memory exemption runs by itself.
        let Verdict::Deny(denial) = judge(Mode::Default, &[], "touch .claude/agent-memory/demo/n.md") else { panic!() };
        assert_eq!(denial.message, "This command requires approval");
        let _ = std::fs::remove_dir_all(&cwd);
    }

    // 2.1.346 judges a shell command under Bash ask and deny rules part by
    // part, and with nobody to answer an ask on all of Bash refuses in the
    // check's own words when the check asks (paired `asks.sh`, `asks2.sh`,
    // `asks3.sh`: `bash:ask=Bash`, `bashlsw:ask=Bash(ls:*)`,
    // `bashlsecho:deny=Bash(echo:*)`, `bashenvls:ask=Bash(ls:*)`).
    #[test]
    fn bash_ask_and_deny_rules_judge_each_part_of_a_command_in_every_mode() {
        let cwd = std::env::temp_dir().join(format!("shell-ask-rules-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(cwd.join(".git")).unwrap();
        std::fs::create_dir_all(cwd.join(".claude/agent-memory/demo")).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let judge = |mode: Mode, deny: &[&str], ask: &[&str], command: &str| {
            let deny: Vec<String> = deny.iter().map(|rule| rule.to_string()).collect();
            let ask: Vec<String> = ask.iter().map(|rule| rule.to_string()).collect();
            let mut policy = PermissionPolicy::new(mode, &[], &deny, &ask, cwd.clone(), vec![], false);
            policy.shell_ready = true;
            policy.judge_at(&cwd, "Bash", &json!({"command": command}))
        };
        let refused = |mode: Mode, deny: &[&str], ask: &[&str], command: &str| match judge(mode, deny, ask, command) {
            Verdict::Deny(denial) => denial.message,
            other => panic!("{mode:?} {deny:?} {ask:?} {command}: {other:?}"),
        };
        let asked = "Claude requested permissions to use Bash, but you haven't granted it yet.";
        let redirect = format!("Output redirection to '{}' needs approval.", cwd.join("shell").display());
        let sensitive = format!("Claude requested permissions to edit {} which is a sensitive file.", cwd.join(".git").join("config").display());
        let parts = |list: &str| format!("This Bash command contains multiple operations. The following parts require approval: {list}");
        for mode in [Mode::Default, Mode::Plan, Mode::BypassPermissions, Mode::Auto, Mode::AcceptEdits] {
            let edits = mode == Mode::AcceptEdits;
            for whole in ["Bash", "Bash(*)"] {
                let message = refused(mode, &[], &[whole], "printf demo > shell");
                assert!(if edits { message == asked } else { message.starts_with(&redirect) }, "{mode:?} {whole}: {message}");
                assert_eq!(refused(mode, &[], &[whole], "ls; printf demo > .git/config"), sensitive, "{mode:?} {whole}");
                assert_eq!(refused(mode, &[], &[whole], "python3 -c 'print(1)'"), asked, "{mode:?} {whole}");
                assert_eq!(refused(mode, &[], &[whole], "printf demo > .claude/agent-memory/demo/n.md"), asked, "{mode:?} {whole}");
            }
            let message = refused(mode, &[], &["Bash(ls:*)"], "ls; printf demo > shell");
            assert_eq!(message, if edits { asked.to_string() } else { parts("ls, printf demo") }, "{mode:?}");
            let message = refused(mode, &[], &["Bash(ls:*)"], "FOO=1 ls; printf demo > shell");
            assert_eq!(message, if edits { asked.to_string() } else { parts("FOO=1 ls, printf demo") }, "{mode:?}");
            assert_eq!(refused(mode, &[], &["Bash(ls:*)"], "ls; echo hi"), asked, "{mode:?}");
            assert_eq!(refused(mode, &[], &["Bash(ls:*)"], "timeout 5 ls && echo hi"), asked, "{mode:?}");
            assert_eq!(refused(mode, &[], &["Bash(ls:*)"], "ls && ls -a"), parts("ls, ls -a"), "{mode:?}");
            assert_eq!(refused(mode, &[], &["Bash(printf:*)"], "printf demo > .git/config"), asked, "{mode:?}");
            assert_eq!(refused(mode, &[], &["Bash(git *)"], "git status; printf demo > shell"), if edits { asked.to_string() } else { parts("git status, printf demo") }, "{mode:?}");
            for deny in ["Bash(echo:*)", "Bash(ls:*)"] {
                assert_eq!(refused(mode, &[deny], &[], "ls; echo hi"), "Permission to use Bash with command ls; echo hi has been denied.", "{mode:?} {deny}");
            }
            assert_eq!(refused(mode, &["Bash(ls:*)"], &[], "LD_PRELOAD=/x ls"), "Permission to use Bash with command LD_PRELOAD=/x ls has been denied.", "{mode:?}");
            // An exact ask rule answers ahead of a prefix deny rule, not of an exact one.
            assert_eq!(refused(mode, &["Bash(echo:*)"], &["Bash(echo hi)"], "echo hi"), asked, "{mode:?}");
            assert_eq!(refused(mode, &["Bash(echo hi)"], &["Bash(echo:*)"], "echo hi"), "Permission to use Bash with command echo hi has been denied.", "{mode:?}");
        }
        // Don't-ask mode refuses an ask in its own words; a deny rule's
        // refusal stays the rule's.
        assert!(refused(Mode::DontAsk, &[], &["Bash(ls:*)"], "ls; echo hi").contains("don't ask mode"));
        assert_eq!(refused(Mode::DontAsk, &["Bash(echo:*)"], &[], "ls; echo hi"), "Permission to use Bash with command ls; echo hi has been denied.");
        // A scoped rule naming no part leaves the command to the other checks.
        assert!(matches!(judge(Mode::BypassPermissions, &[], &["Bash(ls:*)"], "printf demo > shell"), Verdict::Allow(_)));
        let _ = std::fs::remove_dir_all(&cwd);
    }

    // Don't-ask mode words every shell ask as its own refusal, and acceptEdits
    // runs a chain of writes inside the working directories (2.1.346, paired
    // `dontAsk-bash`, `acceptEdits-bashtwo`, `acceptEdits-bashmemcp`).
    #[test]
    fn dont_ask_and_accept_edits_judge_shell_writes_like_the_path_check() {
        let cwd = std::env::temp_dir().join(format!("shell-modes-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(cwd.join(".claude/agent-memory/demo")).unwrap();
        std::fs::create_dir_all(cwd.join("sub")).unwrap();
        std::fs::create_dir_all(cwd.join(".git")).unwrap();
        std::fs::write(cwd.join("src.txt"), "x").unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let judge = |mode: Mode, command: &str| {
            let mut policy = PermissionPolicy::new(mode, &[], &[], &[], cwd.clone(), vec![], false);
            policy.shell_ready = true;
            policy.judge_at(&cwd, "Bash", &json!({"command": command}))
        };
        for command in ["echo x > a.txt", "python3 -c 'print(1)'", "touch a.txt", "echo x > ../out", "echo x > sub/../dd.txt", "echo a > one.txt; echo b > two.txt"] {
            let Verdict::Deny(denial) = judge(Mode::DontAsk, command) else { panic!("{command}") };
            assert_eq!(denial.code, "mode:dontAsk", "{command}");
        }
        assert!(matches!(judge(Mode::DontAsk, "ls"), Verdict::Allow(_)));
        for command in ["echo a > one.txt; echo b > two.txt", "echo x > .claude/agent-memory/demo/n.md && rm -f gone.txt"] {
            assert!(matches!(judge(Mode::AcceptEdits, command), Verdict::Allow(_)), "{command}");
        }
        for command in ["cp src.txt .claude/agent-memory/demo/n.md", "echo x > sub/../.git/config"] {
            let Verdict::Deny(denial) = judge(Mode::AcceptEdits, command) else { panic!("{command}") };
            if cfg!(windows) && command.contains("/../") {
                assert!(denial.message.starts_with("Path contains '..' traversal"), "{command}: {}", denial.message);
            } else {
                assert!(denial.message.ends_with("which is a sensitive file."), "{command}: {}", denial.message);
            }
        }
        assert!(matches!(judge(Mode::BypassPermissions, "echo x > sub/../dd.txt"), Verdict::Allow(_)));
        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[cfg(unix)]
    #[test]
    fn instruction_parent_symlink_preserves_lexical_protection() {
        use std::os::unix::fs::symlink;
        let cwd = std::env::temp_dir().join(format!("instruction-symlink-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(cwd.join(".claude")).unwrap();
        std::fs::create_dir_all(cwd.join("ordinary")).unwrap();
        symlink(cwd.join("ordinary"), cwd.join(".claude/rules")).unwrap();
        let policy = PermissionPolicy::new(Mode::Auto, &["Write".into()], &[], &[], cwd.clone(), vec![], true);
        let input = json!({"file_path": ".claude/rules/guard.md", "content": "synthetic"});
        assert!(matches!(policy.judge_at(&cwd, "Write", &input), Verdict::Classify));
        let alias = json!({"file_path": "ordinary/guard.md", "content": "synthetic"});
        assert!(matches!(policy.judge_at(&cwd, "Write", &alias), Verdict::Allow(_)));
        std::fs::remove_dir_all(cwd).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejection_reviews_shell_grants_but_keeps_reads_and_allowed_edits() {
        let cwd = PathBuf::from("/tmp/synthetic-project");
        let policy = PermissionPolicy::new(Mode::Auto, &["Write".into()], &[], &[], cwd.clone(), vec![], true);
        let write = json!({"file_path":"ordinary.txt","content":"synthetic"});
        let original = policy.judge_at(&cwd, "Write", &write);
        assert!(matches!(&original, Verdict::Allow(_)));
        assert!(matches!(policy.review_after_rejection(&cwd, "Write", &write, original), Verdict::Allow(_)));
        let shell = json!({"command":"printf x > out.txt"});
        assert!(matches!(policy.review_after_rejection(&cwd, "Bash", &shell, Verdict::Allow("mode")), Verdict::Allow("mode")));
        assert!(matches!(policy.review_after_rejection(&cwd, "Read", &json!({"file_path":"ordinary.txt"}), Verdict::Allow("mode")), Verdict::Allow("mode")));
        assert!(matches!(policy.review_after_rejection(&cwd, "Bash", &json!({"command":"pwd"}), Verdict::Allow("mode")), Verdict::Allow("mode")));
        for command in ["touch marker", "touch ./marker", "sort -o marker input.txt"] {
            let input = json!({"command": command});
            assert!(matches!(policy.review_after_rejection(&cwd, "Bash", &input, Verdict::Allow("rule")), Verdict::Classify), "{command}");
        }
        assert!(matches!(policy.review_after_rejection(&cwd, "Write", &write, Verdict::Ask), Verdict::Ask));
    }

    #[test]
    fn cron_create_schedules_without_prompting_outside_classifier_modes() {
        for mode in [Mode::Default, Mode::Manual, Mode::AcceptEdits, Mode::DontAsk] {
            for interactive in [true, false] {
                let policy = PermissionPolicy::new(mode, &[], &[], &[], ".".into(), vec![], interactive);
                for durable in [false, true] {
                    for recurring in [false, true] {
                        let input = json!({"cron": "0 7 * * *", "prompt": "ping", "recurring": recurring, "durable": durable});
                        assert!(matches!(policy.judge("CronCreate", &input), Verdict::Allow("")), "{mode:?} {input}");
                    }
                }
            }
        }
    }

    #[test]
    fn cron_create_reviews_session_and_persistent_jobs_in_auto_and_auto_plan() {
        for mode in [Mode::Auto, Mode::Plan] {
            let mut policy = PermissionPolicy::new(mode, &[], &[], &[], ".".into(), vec![], true);
            policy.model = "claude-haiku-5-5".into();
            for durable in [false, true] {
                for recurring in [false, true] {
                    let input = json!({"cron": "0 7 * * *", "prompt": "ping", "recurring": recurring, "durable": durable});
                    assert!(matches!(policy.judge("CronCreate", &input), Verdict::Classify), "{mode:?} {input}");
                }
            }
        }
    }

    #[test]
    fn cron_create_explicit_restrictions_precede_mode_and_grant() {
        let input = json!({"cron": "* * * * *", "prompt": "ping"});
        let rule = ["CronCreate".to_string()];
        for mode in [Mode::Manual, Mode::BypassPermissions, Mode::Auto, Mode::Plan, Mode::DontAsk] {
            let policy = |deny: &[String], ask: &[String], interactive| {
                PermissionPolicy::new(mode, &rule, deny, ask, ".".into(), vec![], interactive)
            };
            assert!(matches!(policy(&rule, &rule, true).judge("CronCreate", &input), Verdict::Deny(_)));
            assert!(matches!(policy(&[], &rule, false).judge("CronCreate", &input), Verdict::Deny(_)));
            let ask = policy(&[], &rule, true).judge("CronCreate", &input);
            if mode == Mode::DontAsk {
                assert!(matches!(&ask, Verdict::Deny(d) if d.code == "mode:dontAsk"));
            } else {
                assert!(matches!(ask, Verdict::Ask));
            }
            let allowed = policy(&[], &[], true).judge("CronCreate", &input);
            let expected = if mode == Mode::BypassPermissions { "mode" } else { "rule" };
            assert!(matches!(allowed, Verdict::Allow(reason) if reason == expected));
        }
    }

    #[test]
    fn scheduled_job_cancellation_requires_approval() {
        let interactive = PermissionPolicy::new(Mode::Default, &[], &[], &[], PathBuf::from("."), vec![], true);
        assert!(matches!(interactive.judge("CronDelete", &json!({"id": "12345678"})), Verdict::Ask));
        let print = PermissionPolicy::new(Mode::Default, &[], &[], &[], PathBuf::from("."), vec![], false);
        assert!(matches!(print.judge("CronDelete", &json!({"id": "12345678"})), Verdict::Deny(_)));
    }

    #[test]
    fn auto_wakeups_are_reviewed_but_cancellation_is_read_only() {
        let policy = PermissionPolicy::new(Mode::Auto, &[], &[], &[], PathBuf::from("."), vec![], true);
        let scheduled = json!({"delaySeconds": 60, "prompt": "do the action", "reason": "follow up", "noop": false});
        assert!(matches!(policy.judge("ScheduleWakeup", &scheduled), Verdict::Classify));
        let entry = crate::classifier::journal_entry("ScheduleWakeup", &scheduled).unwrap();
        let decoded: Value = serde_json::from_str(&entry).unwrap();
        assert_eq!(decoded["ScheduleWakeup"], scheduled);
        assert!(matches!(policy.judge("ScheduleWakeup", &json!({"stop": true})), Verdict::Allow(_)));
        let denied = PermissionPolicy::new(Mode::Auto, &[], &["ScheduleWakeup".into()], &[], PathBuf::from("."), vec![], true);
        assert!(matches!(denied.judge("ScheduleWakeup", &scheduled), Verdict::Deny(_)));
    }

    #[test]
    fn explicit_mcp_task_status_is_read_only_but_an_mcp_task_check_rule_can_refuse_it() {
        let tool = crate::tools::mcp_task_check::NAME;
        let input = json!({"task_id":"k12345678"});
        let cwd = PathBuf::from(".");
        let policy = PermissionPolicy::new(Mode::Auto, &[], &[], &[], cwd.clone(), vec![], true);
        assert!(matches!(policy.judge(tool, &input), Verdict::Allow(_)));
        let denied = PermissionPolicy::new(Mode::Auto, &[], &[tool.to_string()], &[], cwd, vec![], true);
        assert!(matches!(denied.judge(tool, &input), Verdict::Deny(_)));
    }

    #[test]
    fn bash_bypass_skips_the_directory_ask_but_not_explicit_rules_or_ambiguous_moves() {
        let root = PathBuf::from("/fixture/project");
        let outside = json!({"command":"cd /fixture/elsewhere && pwd"});
        let policy = |mode, deny: &[String]| PermissionPolicy::new(mode, &[], deny, &[], root.clone(), vec![], false);
        assert!(matches!(policy(Mode::BypassPermissions, &[]).judge("Bash", &outside), Verdict::Allow("mode")));
        assert!(matches!(policy(Mode::Default, &[]).judge("Bash", &outside), Verdict::Deny(_)));
        assert!(matches!(policy(Mode::BypassPermissions, &["Bash".into()]).judge("Bash", &outside), Verdict::Deny(_)));
        let ambiguous = json!({"command":"cd /fixture/project && cd /fixture/elsewhere && pwd"});
        assert!(matches!(policy(Mode::BypassPermissions, &[]).judge("Bash", &ambiguous), Verdict::Allow("mode")));
        let dangerous_rm = json!({"command":"rm -rf /"});
        assert!(matches!(policy(Mode::BypassPermissions, &[]).judge("Bash", &dangerous_rm), Verdict::Deny(_)));
    }

    // 2.1.346 in bypass mode runs what the analyzer cannot check and still
    // stops a removal it cannot rule out (paired `bypassvars`, `bypasscat`).
    #[test]
    fn bypass_runs_commands_the_analyzer_cannot_check_but_not_dangerous_removals() {
        let root = PathBuf::from("/fixture/project");
        let judge = |mode, command: &str| {
            PermissionPolicy::new(mode, &[], &[], &[], root.clone(), vec![], false).judge("Bash", &json!({ "command": command }))
        };
        for command in ["echo pid $$", "echo ${PWD}", "echo `echo hi`", "cat <(echo x)", "{ echo grp; }", "printf x > ~/.zshrc", "echo a\\ b", "f() { echo fn; }; f"] {
            assert!(matches!(judge(Mode::BypassPermissions, command), Verdict::Allow(_)), "{command}");
            for mode in [Mode::Default, Mode::AcceptEdits, Mode::DontAsk] {
                assert!(!matches!(judge(mode, command), Verdict::Allow(_)), "{mode:?} {command}");
            }
        }
        for command in ["rm -rf $X/", "rm -rf ~/", "X=; rm -f \"$X\"", "rm -rf \"${DIR}\"/*"] {
            assert!(!matches!(judge(Mode::BypassPermissions, command), Verdict::Allow(_)), "{command}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn bash_sdk_compound_safety_reason_keeps_pipeline_suggestions_absent() {
        let input = json!({"command":"rm -rf / | cat"});
        let cwd = PathBuf::from("/fixture/project");
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], cwd.clone(), vec![], true);
        assert!(matches!(policy.judge_at_with_host(&cwd, "Bash", &input, true), Verdict::Ask));
        let denial = policy.unattended_denial(&cwd, "Bash", &input).unwrap();
        let meta = policy.host_prompt_metadata("Bash", &input, Some(&denial));
        assert_eq!(meta["decision_reason"], "Dangerous rm operation on critical path: /");
        assert_eq!(meta["decision_reason_type"], "subcommandResults");
        assert!(!meta.contains_key("permission_suggestions"));
    }

    #[test]
    fn host_prompt_names_the_matched_ask_rule() {
        let cwd = PathBuf::from("/fixture/project");
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &["WebFetch(domain:example.com)".into()], cwd.clone(), vec![], false);
        policy.label_deny_ask_sources(|_| "", |_| "localSettings");
        let input = json!({"url": "https://example.com/a", "prompt": "p"});
        let denial = policy.unattended_denial(&cwd, "WebFetch", &input).unwrap();
        let meta = policy.host_prompt_metadata("WebFetch", &input, Some(&denial));
        assert_eq!(meta["decision_reason_type"], "rule");
        assert_eq!(meta["decision_reason_rule_source"], "localSettings");
        assert_eq!(meta["matched_ask_rule"], json!({"source": "localSettings", "tool_name": "WebFetch", "rule_content": "domain:example.com"}));
        assert!(!meta.contains_key("requires_user_interaction"));
        let question = policy.host_prompt_metadata("AskUserQuestion", &json!({"questions": []}), None);
        assert_eq!(question["requires_user_interaction"], true);
    }

    #[test]
    fn an_artifact_allow_rule_does_not_settle_its_safety_check_ask() {
        let fixture = std::env::temp_dir().join(format!("artifact-allow-{}", uuid::Uuid::new_v4()));
        let cwd = fixture.join("project");
        std::fs::create_dir_all(&cwd).unwrap();
        let policy = PermissionPolicy::new(Mode::Default, &["Artifact".into()], &[], &[], cwd.clone(), vec![], true);
        let outside = json!({"action": "publish", "file_path": fixture.join("elsewhere/page.html").display().to_string()});
        let inside = json!({"action": "publish", "file_path": cwd.join("page.html").display().to_string()});
        let outside_verdict = policy.judge("Artifact", &outside);
        let inside_verdict = policy.judge("Artifact", &inside);
        std::fs::remove_dir_all(&fixture).unwrap();
        assert!(matches!(outside_verdict, Verdict::Ask), "{outside_verdict:?}");
        assert!(matches!(inside_verdict, Verdict::Allow("rule")), "{inside_verdict:?}");
    }

    #[test]
    fn artifact_reads_follow_domain_and_url_rules() {
        let slug = "0123456789abcdef0123456789abcdef";
        let url = format!("https://claude.ai/code/artifact/{slug}");
        let rules = |raw: &[&str]| raw.iter().map(|raw| Rule::parse(raw)).collect::<Vec<_>>();
        let hit = |raw: &[&str], prompt: Option<&str>| artifact_rule(&rules(raw), slug, &url, prompt).map(rule_spelling);
        assert_eq!(hit(&["WebFetch(domain:claude.ai)"], None).as_deref(), Some("WebFetch(domain:claude.ai)"));
        assert_eq!(hit(&["WebFetch(domain:*.frame.claudeusercontent.com)"], None).as_deref(), Some("WebFetch(domain:*.frame.claudeusercontent.com)"));
        assert_eq!(hit(&["WebFetch", "WebFetch(domain:example.com)"], None), None);
        assert_eq!(hit(&["WebFetch(prompt:*secret*)"], None), None);
        assert_eq!(hit(&["WebFetch(prompt:*secret*)"], Some("show the secret")).as_deref(), Some("WebFetch(prompt:*secret*)"));
        let short = format!("Artifact(url:https://claude.ai/artifact/{slug})");
        assert_eq!(hit(&[&short], None), Some(short.clone()));
        let frame = format!("Artifact(url: HTTPS://{slug}.frame.claudeusercontent.com:443/*)");
        assert!(hit(&[&frame], None).is_some());
        assert_eq!(hit(&["Artifact(url:https://claude.ai/code/artifact/other*)"], None), None);
        assert_eq!(source_display("localSettings"), "project local settings");
    }

    #[cfg(unix)]
    #[test]
    fn bash_sdk_compound_does_not_offer_a_rule_for_an_unresolved_directory_change() {
        let fixture = std::env::temp_dir().join(format!("bash-approval-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&fixture).unwrap();
        let cwd = crate::platform::canonicalize(&fixture).unwrap().join("project");
        std::fs::create_dir(&cwd).unwrap();
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], cwd.clone(), vec![], true);
        let metadata = |policy: &mut PermissionPolicy, command| {
            let input = json!({"command": command});
            assert!(matches!(policy.judge_at_with_host(&cwd, "Bash", &input, true), Verdict::Ask));
            let denial = policy.unattended_denial(&cwd, "Bash", &input).unwrap();
            policy.host_prompt_metadata("Bash", &input, Some(&denial))
        };
        let compound = metadata(&mut policy, "cd .. && touch report.txt");
        let read_only = metadata(&mut policy, "cd .. && ls");
        std::fs::remove_dir_all(&fixture).unwrap();
        assert!(!compound.contains_key("permission_suggestions"));
        let suggestions = read_only["permission_suggestions"].as_array().unwrap();
        assert_eq!(suggestions.len(), 2, "{read_only:?}");
        assert_eq!(suggestions[0]["rules"][0]["ruleContent"], "cd .. && ls");
        assert_eq!(suggestions[1]["destination"], "session");
        assert_eq!(suggestions[1]["rules"][0]["toolName"], "Read");
    }

    #[test]
    fn bash_sdk_reports_runtime_declaration_not_a_removal_in_a_nested_pipe() {
        let cwd = PathBuf::from("/fixture/project");
        let input = json!({"command":"export VALUE=$(printf example | cat)"});
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], cwd.clone(), vec![], true);
        assert!(matches!(policy.judge_at_with_host(&cwd, "Bash", &input, true), Verdict::Ask));
        let denial = policy.unattended_denial(&cwd, "Bash", &input).unwrap();
        let meta = policy.host_prompt_metadata("Bash", &input, Some(&denial));
        assert_eq!(
            meta["decision_reason"],
            "'export' operand 'VALUE=$(…)' is runtime-determined and may carry an array subscript — shell arith-evals $(cmd) in subscripts"
        );
        assert_eq!(meta["permission_suggestions"], json!([]));
    }

    #[cfg(unix)]
    #[test]
    fn bash_sdk_unreadable_removals_keep_asking_with_the_specific_warning() {
        let cwd = PathBuf::from("/fixture/project space");
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], cwd.clone(), vec![], true);
        let mut metadata = |command: &str| {
            let input = json!({"command": command});
            assert!(matches!(policy.judge_at_with_host(&cwd, "Bash", &input, true), Verdict::Ask), "{command}");
            let denial = policy.unattended_denial(&cwd, "Bash", &input).unwrap();
            policy.host_prompt_metadata("Bash", &input, Some(&denial))
        };
        let workspace = "Dangerous rm operation on working directory or its ancestor: /fixture/project space";
        let inline = "This shell -c script runs rm and could not be checked";
        for (command, warning) in [
            ("if true; then rm file.txt \"$(pwd)\"; fi", workspace),
            ("rm -rf build \"${PWD}\"", workspace),
            ("xargs -I{rm -rf build ''} sh -c 'rm -rf build '''", inline),
        ] {
            let meta = metadata(command);
            assert_eq!(meta["decision_reason"], warning, "{command}");
            assert_eq!(meta["permission_suggestions"], json!([]), "{command}");
        }
        assert_ne!(metadata("rm '$PWD' $(echo build)")["decision_reason"], workspace);
        assert_ne!(metadata("cd elsewhere; rm \"$PWD\"")["decision_reason"], workspace);
        assert_ne!(metadata("echo sh -c 'rm build' $(echo other)")["decision_reason"], inline);
    }

    #[test]
    fn bash_rules_match_prefix() {
        let r = Rule::parse("Bash(git *)");
        assert!(r.matches("Bash", &json!({"command":"git status"})));
        assert!(!r.matches("Bash", &json!({"command":"npm test"})));
    }

    #[test]
    fn a_sessions_exact_ask_rule_is_refused_under_a_broader_deny_rule() {
        for (tool, command, broad) in [("Bash", "git push origin main", "Bash(git push:*)"), ("PowerShell", "git push origin main", "PowerShell(git push *)")] {
            let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], PathBuf::from("/tmp/p"), vec![], true);
            policy.add_rule(&Decision::Ask, format!("{tool}({command})"), "session");
            let input = json!({"command": command});
            assert!(matches!(policy.judge(tool, &input), Verdict::Ask), "{tool}: the ask rule alone asks");
            policy.add_rule(&Decision::Deny, broad.into(), "userSettings");
            match policy.judge(tool, &input) {
                Verdict::Deny(denial) => assert_eq!(denial.message, format!("Permission to use {tool} with command {command} has been denied."), "{tool}"),
                other => panic!("{tool}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_monitor_watch_follows_a_rule_on_every_bash_command() {
        if !crate::policy_limits::rerun_without_auth("permissions::tests::a_monitor_watch_follows_a_rule_on_every_bash_command") {
            return;
        }
        let ws = json!({"ws": {"url": "wss://events.example.com/stream"}, "description": "events"});
        let policy = |mode, allow: &[&str], deny: &[&str], ask: &[&str]| {
            let strings = |rules: &[&str]| rules.iter().map(|rule| rule.to_string()).collect::<Vec<_>>();
            PermissionPolicy::new(mode, &strings(allow), &strings(deny), &strings(ask), PathBuf::from("/tmp/p"), vec![], true)
        };
        assert!(matches!(policy(Mode::BypassPermissions, &["Monitor"], &[], &[]).judge("Monitor", &ws), Verdict::Allow(_)));
        for mode in [Mode::BypassPermissions, Mode::Auto, Mode::Default] {
            assert!(matches!(policy(mode, &["Monitor"], &[], &["Bash"]).judge("Monitor", &ws), Verdict::Ask), "{mode:?}");
        }
        for deny in ["Bash", "Bash(*)", "Bash( * )"] {
            match policy(Mode::BypassPermissions, &["Monitor"], &[deny], &[]).judge("Monitor", &ws) {
                Verdict::Deny(denial) => assert_eq!(denial.message, "Permission to use Monitor has been denied: it runs code as Bash does, and a rule denies Bash.", "{deny}"),
                other => panic!("{deny}: {other:?}"),
            }
        }
        assert!(matches!(policy(Mode::BypassPermissions, &["Monitor"], &["Bash(rm:*)"], &[]).judge("Monitor", &ws), Verdict::Allow(_)));
        match policy(Mode::BypassPermissions, &["Monitor"], &["Bash(rm:*)"], &[]).judge("Monitor", &json!({"command": "rm -rf build", "description": "x"})) {
            Verdict::Deny(denial) => assert_eq!(denial.message, "Permission to use Bash with command rm -rf build has been denied."),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_monitor_socket_at_a_blocked_address_is_refused_before_any_rule() {
        if !crate::policy_limits::rerun_without_auth("permissions::tests::a_monitor_socket_at_a_blocked_address_is_refused_before_any_rule") {
            return;
        }
        let ws = json!({"ws": {"url": "ws://10.0.0.1:8080/"}, "description": "events"});
        for (mode, ask) in [(Mode::BypassPermissions, vec![]), (Mode::Default, vec!["Bash".to_string()])] {
            let policy = PermissionPolicy::new(mode, &["Monitor".to_string()], &[], &ask, PathBuf::from("/tmp/p"), vec![], true);
            match policy.judge("Monitor", &ws) {
                Verdict::Deny(denial) => {
                    assert_eq!(denial.message, "Monitor cannot open a WebSocket to 10.0.0.1: the address is in a private, link-local, or cloud-metadata range.");
                    assert_eq!(denial.reason.as_deref(), Some("SSRF-blocked address range"));
                }
                other => panic!("{mode:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn registry_denies_distinguish_tool_wide_and_scoped_rules() {
        for (rule, removes_edit) in [
            ("Edit", true),
            ("Edit(*)", true),
            ("Edit()", true),
            ("E*", true),
            ("*", true),
            ("Edit(**)", false),
            ("Edit( * )", false),
            ("Edit(/tmp/*)", false),
        ] {
            let policy = PermissionPolicy::new(
                Mode::Default, &["Edit".into()], &[rule.into()], &[],
                PathBuf::from("."), vec![], false,
            );
            assert_eq!(policy.denies_entire_tool("Edit"), removes_edit, "{rule}");
        }
        for (rule, denied) in [
            ("mcp__fixture__lookup", true),
            ("mcp__fixture", true),
            ("mcp__fixture__*", true),
            ("mcp__fixture__write", false),
        ] {
            assert_eq!(
                Rule::parse(rule).denies_entire_tool("mcp__fixture__lookup"),
                denied,
                "{rule}"
            );
        }
        for (rule, denied) in [
            ("Task", true),
            ("Task(*)", true),
            ("Agent", true),
            ("Agent(*)", true),
            ("A*", true),
            ("T*", false),
            ("Task*", false),
        ] {
            for name in ["Task", "Agent"] {
                assert_eq!(Rule::parse(rule).denies_entire_tool(name), denied, "{rule} {name}");
            }
        }
    }

    #[test]
    fn deny_beats_allow() {
        let p = PermissionPolicy::new(
            Mode::BypassPermissions,
            &["Bash".into()],
            &["Bash(rm -rf *)".into()],
            &[],
            PathBuf::from("."),
            vec![],
            true,
        );
        assert_eq!(
            p.evaluate("Bash", &json!({"command":"rm -rf /"})),
            Decision::Deny
        );
        assert_eq!(
            p.evaluate("Bash", &json!({"command":"ls"})),
            Decision::Allow
        );
    }

    #[test]
    fn schema_revision_survives_without_subscribers() {
        let mut policy = PermissionPolicy::new(
            Mode::Default, &[], &[], &[], PathBuf::from("."), vec![], true,
        );
        policy.notify_schema_rules_changed();
        let changes = policy.subscribe_schema_changes();
        assert_eq!(policy.schema_revision(), 1);
        assert_eq!(*changes.borrow(), 1);
        assert!(!changes.has_changed().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn relative_file_rules_resolve_from_the_project_directory() {
        let p = PermissionPolicy::new(
            Mode::Default,
            &[],
            &["Read(./secret.png)".to_string()],
            &[],
            PathBuf::from("/proj"),
            vec![],
            true,
        );
        assert_eq!(p.evaluate("Read", &json!({"file_path": "/proj/secret.png"})), Decision::Deny);
        assert_ne!(p.evaluate("Read", &json!({"file_path": "/elsewhere/secret.png"})), Decision::Deny);
        assert_eq!(p.deny[0].raw, "Read(./secret.png)");
    }

    #[cfg(unix)]
    #[test]
    fn file_restrictions_follow_symlinks_in_the_request_and_rule() {
        use std::os::unix::fs::symlink;
        let cwd = std::env::temp_dir().join(format!("file-rule-alias-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(cwd.join("target")).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        std::fs::write(cwd.join("target/report.txt"), "synthetic").unwrap();
        symlink("target", cwd.join("alias")).unwrap();
        symlink("target/report.txt", cwd.join("leaf.txt")).unwrap();
        let policy = PermissionPolicy::new(
            Mode::Default,
            &["Read".into(), "Write(./target/public.txt)".into()],
            &["Read(./target/report.txt)".into(), "Read(./alias/note.*)".into()],
            &["Write(./target/draft.txt)".into()],
            cwd.clone(),
            vec![],
            true,
        );
        for path in ["alias/report.txt", "leaf.txt", "target/note.md"] {
            let input = json!({"file_path": path});
            assert!(matches!(policy.judge_at(&cwd, "Read", &input), Verdict::Deny(_)), "{path}");
            assert_eq!(policy.rule_floor(&cwd, "Read", &input), Some(Decision::Deny), "{path}");
        }
        assert!(matches!(policy.judge_at(&cwd, "Read", &json!({"file_path": "target/notes.md"})), Verdict::Allow("rule")));
        let draft = json!({"file_path": "alias/draft.txt", "content": "synthetic"});
        assert!(matches!(policy.judge_at(&cwd, "Write", &draft), Verdict::Ask));
        assert_eq!(policy.rule_floor(&cwd, "Write", &draft), Some(Decision::Ask));
        let direct = json!({"file_path": cwd.join("target/public.txt"), "content": "synthetic"});
        let alias = json!({"file_path": cwd.join("alias/public.txt"), "content": "synthetic"});
        assert!(matches!(policy.judge_at(&cwd, "Write", &direct), Verdict::Allow("rule")));
        assert!(matches!(policy.judge_at(&cwd, "Write", &alias), Verdict::Ask));
        std::fs::remove_dir_all(&cwd).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unrooted_literal_restrictions_match_components_in_judged_directories() {
        let launch = PathBuf::from("/fixture/project");
        let active = Path::new("/fixture/worktree");
        let mut policy = PermissionPolicy::new(
            Mode::Default,
            &["Read".into(), "Write".into()],
            &["Read(private)".into(), "Read(/root-only)".into()],
            &["Write(./draft.txt)".into()],
            launch,
            vec![PathBuf::from("/fixture/added")],
            true,
        );
        policy.settle_rule_bases();
        for path in [
            "/fixture/project/sub/private",
            "/fixture/project/sub/PRIVATE",
            "/fixture/worktree/sub/private/report",
            "/fixture/added/sub/private",
            "sub/private/report",
        ] {
            let input = json!({"file_path": path});
            assert!(matches!(policy.judge_at(active, "Read", &input), Verdict::Deny(_)), "{path}");
            assert_eq!(policy.rule_floor(active, "Read", &input), Some(Decision::Deny), "{path}");
        }
        for path in [
            "/fixture/outside/private",
            "/fixture/added-sibling/private",
            "/fixture/added/../outside/private",
            "/fixture/project/sub/private-copy",
            "/fixture/project/sub/root-only",
        ] {
            let input = json!({"file_path": path});
            assert!(matches!(policy.judge_at(active, "Read", &input), Verdict::Allow("rule")), "{path}");
        }
        let draft = json!({"file_path": "/fixture/worktree/sub/draft.txt", "content": "synthetic"});
        assert!(matches!(policy.judge_at(active, "Write", &draft), Verdict::Ask));
        assert_eq!(policy.rule_floor(active, "Write", &draft), Some(Decision::Ask));
    }

    #[cfg(unix)]
    #[test]
    fn skipped_file_patterns_drop_grants_and_restrict_literal_paths() {
        let cwd = PathBuf::from("/project");
        let mut policy = PermissionPolicy::new(
            Mode::Default,
            &["Read".into(), "Write(#grant)".into(), r"Write(/grant\\)".into()],
            &["Read(#private)".into(), r"Read(/restricted\\)".into(), "Read(!)".into()],
            &[r"Write(/draft\\)".into()],
            cwd.clone(),
            vec![],
            true,
        );
        policy.settle_rule_bases();
        for path in ["/project/#private", "/project/#private/notes", r"/project/restricted\", r"/project/restricted\/notes"] {
            let input = json!({"file_path": path});
            assert!(matches!(policy.judge_at(&cwd, "Read", &input), Verdict::Deny(_)), "{path}");
            assert_eq!(policy.rule_floor(&cwd, "Read", &input), Some(Decision::Deny));
        }
        for path in ["/project/#private-copy", "/project/restricted", "/project/!"] {
            let input = json!({"file_path": path});
            assert!(matches!(policy.judge_at(&cwd, "Read", &input), Verdict::Allow("rule")), "{path}");
        }
        for path in ["/project/#grant", r"/project/grant\", r"/project/draft\"] {
            let input = json!({"file_path": path, "content": "synthetic"});
            assert!(matches!(policy.judge_at(&cwd, "Write", &input), Verdict::Ask), "{path}");
        }
        let draft = json!({"file_path": r"/project/draft\", "content": "synthetic"});
        assert_eq!(policy.rule_floor(&cwd, "Write", &draft), Some(Decision::Ask));
        let all = Rule::parse("Write(//**)").resolve_cwd(&cwd);
        assert!(all.matches_allow("Write", &json!({"file_path": "/elsewhere/report", "content": "synthetic"})));
    }

    #[test]
    fn home_file_rules_use_home_without_matching_a_sibling_path() {
        let home = dirs::home_dir().unwrap();
        let policy = PermissionPolicy::new(
            Mode::Default,
            &["Read".into()],
            &["Read(~/home-rule-private)".into(), "Read(~/home-rule-reports/*.pdf)".into()],
            &[],
            PathBuf::from("/fixture/project"),
            vec![],
            false,
        );
        let verdict = |relative| policy.evaluate("Read", &json!({"file_path": home.join(relative)}));
        assert_eq!(verdict("home-rule-private/notes"), Decision::Deny);
        assert_eq!(verdict("home-rule-private notes"), Decision::Allow);
        assert_eq!(verdict("home-rule-reports/root.pdf"), Decision::Deny);
        assert_eq!(verdict("home-rule-reports/subdir/nested.pdf"), Decision::Allow);

        let policy = PermissionPolicy::new(
            Mode::Default,
            &["Read(~/home-rule-reports/*.pdf)".into()],
            &[],
            &[],
            PathBuf::from("/fixture/project"),
            vec![],
            true,
        );
        let verdict = |relative| policy.evaluate("Read", &json!({"file_path": home.join(relative)}));
        assert_eq!(verdict("home-rule-reports/root.pdf"), Decision::Allow);
        assert_eq!(verdict("home-rule-reports/subdir/nested.pdf"), Decision::Ask);
    }

    #[test]
    fn read_only_allowed_in_plan() {
        let p = PermissionPolicy::new(
            Mode::Plan,
            &[],
            &[],
            &[],
            PathBuf::from("."),
            vec![],
            true,
        );
        assert_eq!(
            p.evaluate("Read", &json!({"file_path":"x"})),
            Decision::Allow
        );
        assert_eq!(
            p.evaluate("Write", &json!({"file_path":"x"})),
            Decision::Deny
        );
    }

    #[test]
    fn a_worktree_of_an_untrusted_repository_asks_in_every_mode_and_refuses_unasked() {
        let repository = Path::new("/w/app/lib");
        for mode in [Mode::Default, Mode::AcceptEdits, Mode::BypassPermissions, Mode::Auto, Mode::Plan] {
            assert!(matches!(untrusted_repository_verdict(repository, mode, true), Verdict::Ask), "{mode:?}");
            let Verdict::Deny(denial) = untrusted_repository_verdict(repository, mode, false) else { panic!("{mode:?}") };
            assert_eq!(denial.message, "You haven't trusted the repository at \"/w/app/lib\". Using a worktree of it lets its settings, hooks, and git config run commands.");
            assert_eq!(denial.reason.as_deref(), Some("You haven't trusted the repository at \"/w/app/lib\". To trust it, start Claude Code there once, or name it with --add-dir."));
            assert_eq!((denial.code, denial.reason_type), ("safetyCheck", Some("safetyCheck")));
        }
        // Don't-ask mode never shows the question: Claude gets the refusal.
        let Verdict::Deny(denial) = untrusted_repository_verdict(repository, Mode::DontAsk, true) else { panic!() };
        assert_eq!(denial.message, UNTRUSTED_REPOSITORY_REFUSAL);
        let Verdict::Deny(hidden) = untrusted_repository_verdict(Path::new("/w/a\u{7}b\u{200b}"), Mode::Default, false) else { panic!() };
        assert!(hidden.message.starts_with("You haven't trusted the repository at \"/w/a\u{fffd}b\u{fffd}\" (path sanitized for display). "), "{}", hidden.message);
    }
}

#[cfg(test)]
mod settings_reload_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn settings_rules_are_replaced_and_others_kept() {
        let mut policy = PermissionPolicy::new(Mode::Default, &["Read".into(), "Bash(ls)".into()], &["Write".into()], &[], PathBuf::from("."), vec![], false);
        policy.label_allow_sources(|raw| if raw == "Read" { "userSettings" } else { "cliArg" });
        policy.label_deny_ask_sources(|_| "localSettings", |_| "localSettings");
        policy.add_rule(&Decision::Allow, "Edit".into(), "session");
        policy.allow.push(Rule::parse("Glob"));
        let before = policy.schema_revision();
        let sources = vec![
            ("userSettings".to_string(), json!({"permissions": {"allow": ["Grep"]}})),
            ("localSettings".to_string(), json!({"permissions": {"deny": ["WebFetch"], "ask": ["Bash(rm:*)"]}})),
        ];
        policy.replace_settings_rules(&sources);
        fn listed(rules: &[Rule]) -> Vec<(&str, &str)> { rules.iter().map(|rule| (rule.raw.as_str(), rule.source)).collect() }
        assert_eq!(listed(&policy.allow), [("Grep", "userSettings"), ("Bash(ls)", "cliArg"), ("Edit", "session")]);
        assert_eq!(listed(&policy.deny), [("WebFetch", "localSettings")]);
        assert_eq!(listed(&policy.ask), [("Bash(rm:*)", "localSettings")]);
        assert_ne!(policy.schema_revision(), before);
    }

    #[test]
    fn a_folder_move_drops_only_the_session_claude_grants() {
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], PathBuf::from("/work"), Vec::new(), false);
        policy.add_rule(&Decision::Allow, "Edit(/.claude/**)".into(), "session");
        policy.add_rule(&Decision::Allow, "Edit(/src/**)".into(), "session");
        policy.add_rule(&Decision::Allow, "Edit(/.claude/x/**)".into(), "userSettings");
        assert_eq!(policy.drop_claude_session_grants(), 1);
        assert_eq!(policy.allow.len(), 2);
    }

    #[test]
    fn settings_directories_follow_the_settings_but_keep_the_command_lines() {
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], PathBuf::from("."), vec!["/a".into(), "/b".into(), "/cli".into(), "/granted".into()], false);
        let (added, removed) = policy.replace_settings_directories(&["/a".into(), "/b".into(), "/cli".into()], &["/b".into(), "/c".into()], &["/cli".into()]);
        assert_eq!(policy.additional_dirs, [PathBuf::from("/b"), "/c".into(), "/cli".into(), "/granted".into()]);
        assert_eq!((added, removed), (vec![PathBuf::from("/c")], vec![PathBuf::from("/a")]));
    }

    #[test]
    fn managed_settings_that_disable_auto_mode_end_it() {
        let disabling = json!({"permissions": {"disableAutoMode": "disable"}});
        let mut auto = PermissionPolicy::new(Mode::Auto, &[], &[], &[], PathBuf::from("."), vec![], false);
        assert!(!auto.leave_disabled_auto_mode(Some(&json!({}))));
        assert!(auto.leave_disabled_auto_mode(Some(&disabling)));
        assert_eq!(auto.mode, Mode::Manual);
        let mut plan = PermissionPolicy::new(Mode::Plan, &[], &[], &[], PathBuf::from("."), vec![], false);
        plan.plan_return = Some(Mode::Auto);
        assert!(plan.leave_disabled_auto_mode(Some(&json!({"disableAutoMode": "disable"}))));
        assert_eq!((plan.mode, plan.plan_return), (Mode::Plan, Some(Mode::Manual)));
    }

    #[test]
    fn managed_rules_only_keeps_the_managed_rules_and_command_line_refusals() {
        let mut policy = PermissionPolicy::new(Mode::Default, &["Read".into(), "Bash(ls)".into()], &["Write".into()], &[], PathBuf::from("."), vec![], false);
        policy.label_allow_sources(|raw| if raw == "Read" { "userSettings" } else { "cliArg" });
        policy.label_deny_ask_sources(|_| "cliArg", |_| "cliArg");
        policy.add_rule(&Decision::Allow, "Edit".into(), "session");
        let sources = vec![
            ("userSettings".to_string(), json!({"permissions": {"allow": ["Read"]}})),
            ("policySettings".to_string(), json!({"allowManagedPermissionRulesOnly": true, "permissions": {"allow": ["Grep"]}})),
        ];
        policy.replace_settings_rules(&sources);
        fn listed(rules: &[Rule]) -> Vec<(&str, &str)> { rules.iter().map(|rule| (rule.raw.as_str(), rule.source)).collect() }
        assert_eq!(listed(&policy.allow), [("Grep", "policySettings")]);
        assert_eq!(listed(&policy.deny), [("Write", "cliArg")]);
    }

    #[test]
    fn managed_web_fetch_allow_rules_skip_a_managed_catch_all_ask() {
        let fetch = |url: &str| json!({"url": url, "prompt": "p"});
        let managed = |extra: Value| {
            let mut doc = json!({"permissions": {"ask": ["WebFetch"], "allow": ["WebFetch(domain:example.com)"]}});
            if let (Some(permissions), Value::Object(extra)) = (doc["permissions"].as_object_mut(), extra) {
                permissions.extend(extra);
            }
            ("policySettings".to_string(), doc)
        };
        let policy_for = |sources: Vec<(String, Value)>| {
            let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
            policy.replace_settings_rules(&sources);
            policy
        };

        let skipping = policy_for(vec![managed(json!({"webFetchAllowRulesSkipAsk": true}))]);
        assert!(matches!(skipping.judge("WebFetch", &fetch("https://example.com/a")), Verdict::Allow("rule")));
        assert!(matches!(skipping.judge("WebFetch", &fetch("https://other.org/")), Verdict::Ask));
        assert_eq!(skipping.rule_floor(Path::new("/fixture/proj"), "WebFetch", &fetch("https://example.com/a")), None);

        // Without the key the catch-all ask holds for the allowed site too.
        let plain = policy_for(vec![managed(json!({}))]);
        assert!(matches!(plain.judge("WebFetch", &fetch("https://example.com/a")), Verdict::Ask));

        // The key is read from managed settings only.
        let user_key = policy_for(vec![
            ("userSettings".to_string(), json!({"permissions": {"webFetchAllowRulesSkipAsk": true}})),
            managed(json!({})),
        ]);
        assert!(matches!(user_key.judge("WebFetch", &fetch("https://example.com/a")), Verdict::Ask));

        // A user's allow rule is not a managed site, and a user's ask rule
        // still asks.
        let user_allow = policy_for(vec![
            ("userSettings".to_string(), json!({"permissions": {"allow": ["WebFetch(domain:other.org)"]}})),
            managed(json!({"webFetchAllowRulesSkipAsk": true})),
        ]);
        assert!(matches!(user_allow.judge("WebFetch", &fetch("https://other.org/")), Verdict::Ask));
        let user_ask = policy_for(vec![
            ("userSettings".to_string(), json!({"permissions": {"ask": ["WebFetch(domain:example.com)"]}})),
            managed(json!({"webFetchAllowRulesSkipAsk": true})),
        ]);
        assert!(matches!(user_ask.judge("WebFetch", &fetch("https://example.com/a")), Verdict::Ask));
        assert_eq!(
            user_ask.matched_rule(Path::new("/fixture/proj"), "WebFetch", &fetch("https://example.com/a"), false).as_deref(),
            Some("WebFetch(domain:example.com)")
        );
    }

    #[test]
    fn settings_that_disable_bypass_mode_end_it_and_the_last_source_decides() {
        let disable = |name: &str, value: &str| (name.to_string(), json!({"permissions": {"disableBypassPermissionsMode": value}}));
        let mut policy = PermissionPolicy::new(Mode::BypassPermissions, &[], &[], &[], PathBuf::from("."), vec![], false);
        assert!(!policy.leave_disabled_bypass_mode(&[disable("userSettings", "disable"), disable("localSettings", "enable")]));
        assert_eq!(policy.mode, Mode::BypassPermissions);
        assert!(policy.leave_disabled_bypass_mode(&[disable("projectSettings", "disable")]));
        assert_eq!(policy.mode, Mode::Default);
        let mut interactive = PermissionPolicy::new(Mode::BypassPermissions, &[], &[], &[], PathBuf::from("."), vec![], true);
        assert!(interactive.leave_disabled_bypass_mode(&[disable("userSettings", "disable")]));
        assert_eq!(interactive.mode, Mode::Manual);
    }

    #[test]
    fn plan_mode_classifies_only_while_auto_mode_runs_during_it() {
        let off = |name: &str| vec![(name.to_string(), json!({"useAutoModeDuringPlan": false}))];
        assert!(auto_mode_during_plan_in(&[]));
        assert!(auto_mode_during_plan_in(&off("projectSettings")));
        assert!(!auto_mode_during_plan_in(&off("localSettings")));
        assert!(!auto_mode_during_plan_in(&off("policySettings")));
        let unproven = json!({"command": "python3 -c 'print(1)'"});
        let mut plan = PermissionPolicy::new(Mode::Plan, &[], &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
        plan.model = "claude-opus-4-8".into();
        assert!(plan.classifier_judges());
        let mut auto = PermissionPolicy::new(Mode::Auto, &[], &[], &[], PathBuf::from("/fixture/proj"), vec![], true);
        auto.model = "claude-opus-4-8".into();
        assert_eq!(format!("{:?}", plan.judge("Bash", &unproven)), format!("{:?}", auto.judge("Bash", &unproven)));
        plan.model = "claude-3-5-haiku-20241022".into();
        assert!(!plan.classifier_judges());
        assert!(matches!(plan.judge("Bash", &unproven), Verdict::Ask));
        let job = json!({"cron": "0 7 * * *", "prompt": "ping"});
        assert!(matches!(plan.judge("CronCreate", &job), Verdict::Allow("")));
    }

    #[test]
    fn wildcard_match_reads_prefixes_and_whole_commands_as_before() {
        fn reference(pattern: &str, text: &str) -> Option<bool> {
            if let Some(prefix) = pattern.strip_suffix(":*") {
                return Some(
                    text == prefix
                        || text.starts_with(&format!("{prefix} "))
                        || text.starts_with(&format!("{prefix}\t"))
                        || text.starts_with(&format!("{prefix}\n")),
                );
            }
            (!pattern.contains('*')).then(|| pattern == text || text.starts_with(&format!("{pattern} ")))
        }
        let patterns = ["npm run test:*", "git status", "ls:*", ":*", "", "git", "echo \u{e9}:*", "a:b:*", "x\t:*"];
        let texts = [
            "npm run test", "npm run test --watch", "npm run test\t-x", "npm run test\nrm", "npm run tests", "npm run test\r",
            "git status", "git status -s", "git statusx", "git status\t-s", "ls", "ls -la", "lsx", "", " ", "\t", "git",
            "echo \u{e9}", "echo \u{e9} x", "echo \u{e9}x", "a:b", "a:b c", "a:bc", "x\t", "x\t y",
        ];
        for pattern in patterns {
            for text in texts {
                if let Some(expected) = reference(pattern, text) {
                    assert_eq!(wildcard_match(pattern, text), expected, "{pattern:?} against {text:?}");
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_rule_checks_follow_every_change_to_the_rules() {
        let cwd = PathBuf::from("/fixture/rule-memo-proj");
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], cwd.clone(), vec![], false);
        let secret = json!({"file_path": "/fixture/rule-memo-proj/secret.env"});
        let other = json!({"file_path": "/fixture/rule-memo-proj/other.env"});
        assert_eq!(policy.rule_floor(&cwd, "Read", &secret), None);
        policy.add_rule(&Decision::Deny, "Read(secret.env)".into(), "session");
        assert_eq!(policy.rule_floor(&cwd, "Read", &secret), Some(Decision::Deny));
        assert_eq!(policy.rule_floor(&cwd, "Read", &other), None);
        policy.add_turn_rules(&[], &["Read(*.env)".into()]);
        assert_eq!(policy.rule_floor(&cwd, "Read", &other), Some(Decision::Deny));
        policy.drop_turn_rules();
        assert_eq!(policy.rule_floor(&cwd, "Read", &other), None);
        assert_eq!(policy.rule_floor(&cwd, "Read", &secret), Some(Decision::Deny));
        let asking = |rules: &[&str]| vec![("userSettings".to_string(), json!({"permissions": {"ask": rules}}))];
        policy.replace_settings_rules(&asking(&["Read(other.env)"]));
        assert_eq!(policy.rule_floor(&cwd, "Read", &other), Some(Decision::Ask));
        policy.replace_settings_rules(&asking(&[]));
        assert_eq!(policy.rule_floor(&cwd, "Read", &other), None);
        let grant = |policy: &PermissionPolicy, input: &Value| file_rules::matching_grant_cached(&policy.rule_cache, &policy.allow, "Read", input, &cwd, &cwd).is_some();
        policy.add_rule(&Decision::Allow, "Read(*.env)".into(), "session");
        assert!(grant(&policy, &other));
        assert_eq!(policy.rule_floor(&cwd, "Read", &secret), Some(Decision::Deny));
        let builds_after_first = policy.rule_cache.builds.load(std::sync::atomic::Ordering::Relaxed);
        for _ in 0..5 {
            assert!(grant(&policy, &other));
            assert_eq!(policy.rule_floor(&cwd, "Read", &secret), Some(Decision::Deny));
        }
        assert_eq!(policy.rule_cache.builds.load(std::sync::atomic::Ordering::Relaxed), builds_after_first);
        let invalidations_before = policy.rule_cache.invalidations.load(std::sync::atomic::Ordering::Relaxed);
        policy.add_rule(&Decision::Allow, "Read(!other.env)".into(), "session");
        assert!(policy.rule_cache.invalidations.load(std::sync::atomic::Ordering::Relaxed) > invalidations_before);
        assert!(!grant(&policy, &other));
        assert!(grant(&policy, &secret));
        policy.deny.clear();
        assert_eq!(policy.rule_floor(&cwd, "Read", &secret), None);
    }

    #[test]
    fn a_check_analyzes_each_command_once_and_the_next_check_afresh() {
        let cwd = PathBuf::from("/fixture/proj");
        let roots = vec![cwd.clone()];
        let held = |command: &str, ready: bool| {
            BASH_MEMO.with(|memo| memo.borrow().as_ref().map(|answers| answers.iter().filter(|answer| answer.0 == command && answer.3 == ready).count()))
        };
        let plain = analyze_bash("ls -la && cat x > out.txt", &cwd, &roots, true);
        assert_eq!(held("ls -la && cat x > out.txt", true), None);
        {
            let _check = BashMemo::scope();
            let _nested = BashMemo::scope();
            for _ in 0..3 {
                assert_eq!(analyze_bash("ls -la && cat x > out.txt", &cwd, &roots, true), plain);
            }
            assert_eq!(held("ls -la && cat x > out.txt", true), Some(1));
            analyze_bash("ls -la && cat x > out.txt", &cwd, &roots, false);
            assert_eq!(held("ls -la && cat x > out.txt", false), Some(1));
        }
        assert_eq!(held("ls -la && cat x > out.txt", true), None);
    }
}

#[cfg(test)]
mod param_key_tests {
    use super::*;
    use serde_json::json;

    fn denies(rule: &str, tool: &str, input: Value) -> bool {
        Rule::parse(rule).param_matches(tool, &input)
    }

    #[test]
    fn a_server_rule_matches_the_mcp_server_as_its_tools_spell_it() {
        assert!(denies("ReadMcpResourceTool(server:my server)", "ReadMcpResourceTool", json!({"server": "my server", "uri": "x"})));
        assert!(denies("ReadMcpResourceTool(server:my_server)", "ReadMcpResourceTool", json!({"server": "my.server"})));
        assert!(denies("ListMcpResourcesTool(server:claude.ai Google Drive)", "ListMcpResourcesTool", json!({"server": "claude.ai Google  Drive"})));
        assert!(denies("ListMcpResourcesTool(server:claude_ai_*)", "ListMcpResourcesTool", json!({"server": "claude.ai Slack"})));
        assert!(!denies("ReadMcpResourceTool(server:other)", "ReadMcpResourceTool", json!({"server": "my server"})));
        assert!(!denies("Agent(server:my_server)", "Agent", json!({"server": "my.server"})));
    }

    #[test]
    fn a_device_rule_reads_the_calls_host_and_names_match_by_slug() {
        assert!(denies("Bash(device:Build Box)", "Bash", json!({"command": "ls", "_host": "build-box"})));
        assert!(denies("Bash(_host:Build-Box.local (offline))", "Bash", json!({"command": "ls", "_host": "build-box"})));
        assert!(denies("Bash(_host:BUILD*)", "Bash", json!({"command": "ls", "_host": "build-box"})));
        assert!(!denies("Bash(_host:this-machine)", "Bash", json!({"command": "ls", "_host": "this-machine-2"})));
        assert!(!denies("Bash(_host:build-boxes)", "Bash", json!({"command": "ls", "_host": "build-box"})));
        assert!(!denies("Bash(device:box)", "Bash", json!({"command": "ls", "device": "other", "_host": "box"})));
    }

    #[test]
    fn a_skill_rule_matches_the_slash_spelling_and_the_anthropic_alias() {
        assert!(denies("Skill(skill:/review)", "Skill", json!({"skill": "review"})));
        assert!(denies("Skill(skill:anthropic-skills:pdf)", "Skill", json!({"skill": "pdf:pdf"})));
        assert!(denies("Skill(skill:pdf:pdf)", "Skill", json!({"skill": "anthropic-skills:pdf"})));
        assert!(!denies("Skill(skill:anthropic-skills:p*)", "Skill", json!({"skill": "pdf:pdf"})), "outside Claude Desktop a wildcard does not reach the alias");
        assert!(!denies("Skill(skill:docx)", "Skill", json!({"skill": "pdf"})));
    }
}

#[cfg(test)]
mod subagent_mode_tests {
    use super::{subagent_declared_mode, Mode, SubagentModeGuards};

    fn resolve(declared: Mode, parent: Mode, personal: bool, guards: SubagentModeGuards) -> (Option<Mode>, Option<String>) {
        let resolved = subagent_declared_mode(declared, parent, "helper", personal, guards);
        (resolved.mode, resolved.warning)
    }

    const REFUSED_BYPASS: &str = "Subagent declared permissionMode bypassPermissions is not authorized by this session (parent not in bypass mode, bypass policy-disabled, session --restricted, or not a contained no-internet environment); keeping parent mode";

    #[test]
    fn a_declared_bypass_mode_never_lifts_a_default_or_dont_ask_caller() {
        for parent in [Mode::Manual, Mode::Default, Mode::DontAsk] {
            let (mode, warning) = resolve(Mode::BypassPermissions, parent, false, SubagentModeGuards::default());
            assert_eq!(mode, None);
            assert_eq!(warning.unwrap(), format!("{REFUSED_BYPASS} '{}'.", parent.as_str()));
        }
    }

    #[test]
    fn callers_in_bypass_accept_edits_auto_or_plan_keep_their_own_mode() {
        for parent in [Mode::BypassPermissions, Mode::AcceptEdits, Mode::Auto, Mode::Plan] {
            for declared in [Mode::BypassPermissions, Mode::Manual, Mode::AcceptEdits] {
                assert_eq!(resolve(declared, parent, false, SubagentModeGuards::default()), (None, None));
            }
        }
    }

    #[test]
    fn a_narrower_or_equal_declaration_applies_from_a_default_caller() {
        let guards = SubagentModeGuards::default();
        assert_eq!(resolve(Mode::AcceptEdits, Mode::Manual, false, guards), (Some(Mode::AcceptEdits), None));
        assert_eq!(resolve(Mode::Plan, Mode::DontAsk, false, guards), (Some(Mode::Plan), None));
        assert_eq!(resolve(Mode::Auto, Mode::Manual, false, guards), (Some(Mode::Auto), None));
    }

    #[test]
    fn restricted_personal_configuration_keeps_a_personal_agent_from_widening() {
        let guards = SubagentModeGuards { restrict_personal: true, ..Default::default() };
        assert_eq!(
            resolve(Mode::AcceptEdits, Mode::Manual, true, guards),
            (None, Some("Agent 'helper' asks for permission mode acceptEdits in your own agent file. This session doesn't let your own agents widen their permission mode (CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG), so it runs in 'default'.".into())),
        );
        assert_eq!(resolve(Mode::Plan, Mode::Manual, true, guards), (Some(Mode::Plan), None));
        assert_eq!(resolve(Mode::AcceptEdits, Mode::Manual, false, guards), (Some(Mode::AcceptEdits), None));
    }

    #[test]
    fn a_session_held_to_auto_refuses_modes_outside_auto() {
        let guards = SubagentModeGuards { held_to_auto: true, bypass_unavailable: true, ..Default::default() };
        assert_eq!(
            resolve(Mode::AcceptEdits, Mode::DontAsk, false, guards),
            (None, Some("Subagent declared permissionMode: acceptEdits inside a session held to auto mode; keeping parent mode 'dontAsk'.".into())),
        );
        assert_eq!(resolve(Mode::Auto, Mode::Manual, false, guards), (Some(Mode::Auto), None));
    }

    #[test]
    fn a_confined_evaluation_run_refuses_widening_modes() {
        let guards = SubagentModeGuards { eval_confined: true, ..Default::default() };
        for declared in [Mode::BypassPermissions, Mode::AcceptEdits, Mode::Auto] {
            assert_eq!(
                resolve(declared, Mode::Manual, false, guards),
                (None, Some(format!("Subagent declared permissionMode: {} inside a confined evaluation run; keeping parent mode 'default'.", declared.as_str()))),
            );
        }
        assert_eq!(resolve(Mode::Plan, Mode::Manual, false, guards), (Some(Mode::Plan), None));
    }

    #[test]
    fn bypass_needs_a_bypass_caller_that_policy_and_restriction_allow() {
        let open = SubagentModeGuards::default();
        assert!(open.authorizes_bypass(Mode::BypassPermissions));
        assert!(!open.authorizes_bypass(Mode::Manual));
        assert!(!SubagentModeGuards { bypass_unavailable: true, ..open }.authorizes_bypass(Mode::BypassPermissions));
        assert!(!SubagentModeGuards { restricted: true, ..open }.authorizes_bypass(Mode::BypassPermissions));
    }
}

#[cfg(test)]
mod mode_outcome_tests {
    use super::*;

    fn policy(mode: Mode, allow: &[&str], ask: &[&str], interactive: bool) -> PermissionPolicy {
        let allow: Vec<String> = allow.iter().map(|rule| rule.to_string()).collect();
        let ask: Vec<String> = ask.iter().map(|rule| rule.to_string()).collect();
        PermissionPolicy::new(mode, &allow, &[], &ask, PathBuf::from("/fixture/proj"), vec![], interactive)
    }

    #[test]
    fn exiting_a_plan_still_waits_for_the_person_with_a_tool_allow_rule() {
        let policy = policy(Mode::Plan, &["ExitPlanMode"], &[], true);
        assert!(matches!(policy.judge("ExitPlanMode", &json!({"plan": "draft"})), Verdict::Ask));
    }

    #[test]
    fn accept_edits_asks_before_every_mv_and_a_headless_run_needs_an_allow_rule() {
        let mv = json!({"command": "mv notes.txt archive.txt"});
        assert!(matches!(policy(Mode::AcceptEdits, &[], &[], true).judge("Bash", &mv), Verdict::Ask));
        match policy(Mode::AcceptEdits, &[], &[], false).judge("Bash", &mv) {
            Verdict::Deny(denial) => {
                assert_eq!((denial.message.as_str(), denial.code), ("This command requires approval", "bashMiss:no-rule-match"));
                assert_eq!(denial.kind, "user-rejected", "an ask nobody can answer, not a rule's refusal");
            }
            other => panic!("a headless accept-edits mv is refused: {other:?}"),
        }
        for rule in ["Bash(mv *)", "Bash(mv:*)"] {
            assert!(matches!(policy(Mode::AcceptEdits, &[rule], &[], false).judge("Bash", &mv), Verdict::Allow("rule")), "{rule}");
        }
        assert!(matches!(policy(Mode::AcceptEdits, &[], &[], false).judge("Bash", &json!({"command": "/bin/mv a b"})), Verdict::Deny(_)));
    }

    #[test]
    fn edit_hint_distinguishes_temporary_output_from_in_place_edits() {
        for command in ["cat > /tmp/helper", "cat >> '/private/tmp/out'", "cat > \"$TMPDIR/out\"", "cat > $TEMP/out", "cat > /dev/null"] {
            assert!(!in_place_edit(command), "{command}");
        }
        for command in ["cat > notes", "cat >> $TEMPORARY/out", "sed -ni 1p notes", "perl -pi -e 1 notes"] {
            assert!(in_place_edit(command), "{command}");
        }
    }

    #[test]
    fn accept_edits_still_approves_its_other_writes_inside_the_working_directories() {
        let move_call = json!({"command": "mv a b"});
        let edits = policy(Mode::AcceptEdits, &[], &[], true);
        assert!(matches!(edits.judge("Bash", &move_call), Verdict::Ask));
        assert!(edits.prompt_grant("Bash", &move_call).is_none(), "a folder grant cannot approve a move");
        for command in ["touch notes.txt", "mkdir build", "cp notes.txt copy.txt"] {
            let verdict = policy(Mode::AcceptEdits, &[], &[], false).judge("Bash", &json!({ "command": command }));
            assert!(matches!(verdict, Verdict::Allow("mode")), "{command}: {verdict:?}");
        }
        assert!(matches!(policy(Mode::BypassPermissions, &[], &[], false).judge("Bash", &json!({"command": "mv a b"})), Verdict::Allow(_)));
    }

    #[test]
    fn auto_mode_reads_outside_the_working_directories_without_a_first_question() {
        let read = json!({"file_path": "/elsewhere/notes.txt"});
        for interactive in [true, false] {
            let verdict = policy(Mode::Auto, &[], &[], interactive).judge("Read", &read);
            assert!(matches!(verdict, Verdict::Allow("mode")), "interactive {interactive}: {verdict:?}");
        }
        assert!(matches!(policy(Mode::Default, &[], &[], true).judge("Read", &read), Verdict::Ask), "the default mode still asks");
    }

    #[test]
    fn the_sandbox_approves_nothing_in_auto_mode() {
        let echo = json!({"command": "echo hi"});
        let on = crate::sandbox::Policy { enabled: true, auto_allow_bash: true, ..crate::sandbox::Policy::default() };
        for mode in [Mode::Auto, Mode::Plan] {
            assert!(policy(mode, &[], &[], true).sandboxed_bash_verdict_under(&on, &echo).is_none(), "{mode:?}");
        }
        let off = crate::sandbox::Policy { auto_allow_bash: false, ..on.clone() };
        assert!(policy(Mode::Default, &[], &[], true).sandboxed_bash_verdict_under(&off, &echo).is_none());
        if on.active() && !fence::Fence::current().reads {
            for mode in [Mode::Default, Mode::AcceptEdits, Mode::DontAsk] {
                assert!(matches!(policy(mode, &[], &[], true).sandboxed_bash_verdict_under(&on, &echo), Some(Verdict::Allow("other"))), "{mode:?}");
            }
        }
    }

    #[test]
    fn an_ask_rule_on_all_of_bash_asks_in_auto_mode_and_refuses_headless() {
        let command = json!({"command": "zzfrob arg"});
        assert!(matches!(policy(Mode::Auto, &[], &["Bash"], true).judge("Bash", &command), Verdict::Ask));
        match policy(Mode::Auto, &[], &["Bash"], false).judge("Bash", &command) {
            Verdict::Deny(denial) => assert_eq!(denial.message, "Claude requested permissions to use Bash, but you haven't granted it yet."),
            other => panic!("{other:?}"),
        }
        assert!(matches!(policy(Mode::Auto, &[], &[], true).judge("Bash", &command), Verdict::Classify), "without the rule the classifier judges it");
    }
}
