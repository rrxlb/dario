use crate::util::ValueExt;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;
use futures_util::StreamExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::process::{Child, Command};

use crate::api::ToolDef;
use crate::config;

pub(crate) mod add_web;
pub(crate) mod artifacts_laptop;
pub(crate) mod desktop_import;
mod config_entries;
pub(crate) use config_entries::{attest_host_server, forget_host_server, init_errors};
mod header_helper;
mod json_position;
pub(crate) mod background;
pub(crate) mod events;
pub(crate) mod tasks;
pub(crate) mod task_store;
pub(crate) mod mentions;
pub(crate) mod modern;
pub(crate) mod negotiation;
pub(crate) mod policy;
pub(crate) mod discover_verdicts;
pub(crate) mod resources;
pub(crate) mod discovery_cache;
// The experimental upload protocol currently has only fixture callers.
#[cfg(test)]
pub(crate) mod file_uploads;
pub(crate) mod prompts;
mod inflight;
pub(crate) mod relocate;
pub(crate) mod result;
pub(crate) mod redact;
pub(crate) mod schema_norm;
pub(crate) mod skills;
pub(crate) mod step_up;
pub(crate) mod stdio_exit;
pub(crate) mod template_completion;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default, rename = "transport")]
    pub transport: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(skip)]
    pub plugin_source: Option<String>,
    #[serde(skip)]
    pub(crate) helper_origin: Option<header_helper::Origin>,
    #[serde(skip)]
    pub(crate) host_mark: Option<Arc<std::sync::atomic::AtomicBool>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ServerConfig {
    pub fn transport_name(&self) -> String {
        self.kind
            .clone()
            .or_else(|| self.transport.clone())
            .unwrap_or_else(|| {
                if self.command.is_some() || self.url.is_none() {
                    "stdio".into()
                } else {
                    "http".into()
                }
            })
            .to_ascii_lowercase()
    }
}

pub(crate) fn connector_identity(config: &ServerConfig) -> String {
    const VOLATILE: [&str; 29] = [
        "scope", "pluginSource", "pluginPath", "relayed", "hostRegistered", "agentSource",
        "declaredIn", "readFrom", "configError", "configErrorReason", "expandedFromEnv",
        "configuredCommand", "redialToRelearnRegistration", "discoveryCache",
        "cachedInitResponse", "cachedDiscoverResponse", "discoverSupport", "eligible",
        "ineligibleReason", "enterpriseManaged", "displayName", "toolPermissions",
        "headersHelper", "ideEpoch", "authToken", "heldForClaim", "pluginEndpointTemplated",
        "pluginOfficialSourceVouched", "timeout",
    ];
    let mut canonical = json!({
        "type": config.transport_name(),
        "command": config.command,
        "args": config.args,
        "env": config.env,
        "url": config.url,
        "headers": config.headers,
    });
    if let Some(object) = canonical.as_object_mut() {
        for (key, value) in &config.extra {
            if !VOLATILE.contains(&key.as_str()) {
                object.insert(key.clone(), value.clone());
            }
        }
    }
    use sha2::Digest;
    let digest = sha2::Sha256::digest(canonical.to_string());
    digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn configured_identity(server: &str) -> Option<String> {
    CONFIGURED_SERVERS.lock().get(server).map(connector_identity)
}

fn read_json(path: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn project_mcp_folders(cwd: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let start = config::project_config_root().map(Path::to_path_buf).unwrap_or_else(|| cwd.to_path_buf());
    let mut read = Vec::new();
    let mut skipped = Vec::new();
    let mut dir = start.as_path();
    while let Some(parent) = dir.parent() {
        if config::settings_folder_in_downloads(dir) {
            skipped.push(dir.join(".mcp.json"));
        } else if !crate::sandbox::automount::is_automount_root(dir) {
            read.push(dir.to_path_buf());
        }
        dir = parent;
    }
    read.reverse();
    (read, skipped)
}

pub(crate) fn project_mcp_json(cwd: &Path) -> Option<Value> {
    let mut merged = serde_json::Map::new();
    let mut found = false;
    for dir in project_mcp_folders(cwd).0 {
        let Some(value) = read_json(&dir.join(".mcp.json")) else { continue };
        found = true;
        for (name, server) in value.obj_at("mcpServers").into_iter().flatten() {
            merged.insert(name.clone(), server.clone());
        }
    }
    found.then(|| json!({ "mcpServers": merged }))
}

pub(crate) fn project_mcp_skipped_warnings(cwd: &Path) -> Vec<(String, String)> {
    project_mcp_folders(cwd)
        .1
        .into_iter()
        .filter(|file| match std::fs::metadata(file) {
            Ok(_) => true,
            Err(error) => !matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory),
        })
        .map(|file| {
            let file = file.display().to_string();
            let shown: String = file.chars().filter(|ch| !ch.is_control()).collect();
            let message = format!("{} is not used: it is in a connector-downloads folder, where Claude Code saves files from claude.ai connectors.", shown.trim());
            (file, message)
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConfigWarning {
    pub(crate) file: String,
    pub(crate) server: Option<String>,
    pub(crate) message: String,
}

impl ConfigWarning {
    pub(crate) fn row(&self, location: &str) -> String {
        let mut row = "[Warning] ".to_string();
        if self.file != location {
            row.push_str(&format!("({}) ", self.file));
        }
        if let Some(server) = &self.server {
            row.push_str(&format!("[{server}] mcpServers.{server}: "));
        }
        row.push_str(&self.message);
        row
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConfigError {
    pub(crate) file: Option<String>,
    pub(crate) path: String,
    pub(crate) message: String,
    pub(crate) position: Option<(usize, usize)>,
    pub(crate) suggestion: Option<String>,
}

impl ConfigError {
    fn new(file: Option<&Path>, path: &str, message: impl Into<String>, suggestion: Option<String>) -> ConfigError {
        ConfigError { file: file.map(|file| file.display().to_string()), path: path.to_string(), message: message.into(), position: None, suggestion }
    }

    pub(crate) fn text(&self) -> String {
        match self.position {
            Some((line, column)) => format!("{} (line {line}, column {column})", self.message),
            None => self.message.clone(),
        }
    }

    fn note(&self) -> String {
        if self.path.is_empty() { self.message.clone() } else { format!("{}: {}", self.path, self.message) }
    }

    pub(crate) fn row(&self, location: &str) -> String {
        let mut row = "[Error] ".to_string();
        if let Some(file) = self.file.as_deref().filter(|file| *file != location) {
            row.push_str(&format!("({file}) "));
        }
        if !self.path.is_empty() {
            row.push_str(&format!("{}: ", self.path));
        }
        row.push_str(&self.text());
        row
    }
}

const ENTERPRISE_UNUSABLE: &str = "only your organization's managed MCP servers can load until it is fixed or removed and Claude Code is restarted";

const SERVERS_KEY_MESSAGE: &str = "Missing \"mcpServers\" \u{2014} found \"servers\" instead. Claude Code reads MCP servers from the \"mcpServers\" key.";

fn json_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn config_shape_errors(file: Option<&Path>, root: &Value) -> Vec<ConfigError> {
    let Some(object) = root.as_object() else {
        return vec![ConfigError::new(file, "", format!("Invalid input: expected object, received {}", json_type(root)), None)];
    };
    let received = match object.get("mcpServers") {
        Some(Value::Object(_)) => return Vec::new(),
        Some(other) => json_type(other),
        None => "undefined",
    };
    if object.contains_key("servers") && !object.contains_key("mcpServers") {
        let target = file.map_or_else(|| "your MCP config".to_string(), |file| file.display().to_string());
        let suggestion = format!("Rename the top-level \"servers\" key to \"mcpServers\" in {target}");
        return vec![ConfigError::new(file, "mcpServers", SERVERS_KEY_MESSAGE, Some(suggestion))];
    }
    vec![ConfigError::new(file, "mcpServers", format!("Invalid input: expected record, received {received}"), None)]
}

fn stored_servers_errors(servers: Option<&Value>) -> Vec<ConfigError> {
    match servers {
        Some(servers) if json_truthy(servers) => config_shape_errors(None, &json!({ "mcpServers": servers })),
        _ => Vec::new(),
    }
}

fn json_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

#[derive(Debug, PartialEq)]
enum ConfigFile {
    Missing,
    Read(Value),
    Fatal { present: bool, errors: Vec<ConfigError> },
}

fn read_config_file(path: &Path, scope: &str) -> ConfigFile {
    const LIMIT: u64 = 2_097_152;
    let fatal = |present: bool, error: ConfigError| ConfigFile::Fatal { present, errors: vec![error] };
    let shown = path.display().to_string();
    let failed = |error: &std::io::Error, syscall: &str| {
        let code = crate::node_path::error_code(error);
        if code == "ENOENT" || code == "ENOTDIR" {
            return ConfigFile::Missing;
        }
        let unsearchable = code == "EACCES" && syscall != "open" && !cfg!(windows);
        let message = format!("Failed to read file: Error: {}", crate::node_path::node_error(error, syscall, &shown));
        fatal(!unsearchable, ConfigError::new(Some(path), "", message, Some("Check file permissions and ensure the file exists".into())))
    };
    let leaf = match std::fs::symlink_metadata(path) {
        Ok(leaf) => leaf,
        Err(error) => return failed(&error, "lstat"),
    };
    let target = if leaf.file_type().is_symlink() {
        match std::fs::metadata(path) {
            Ok(target) => target,
            Err(error) => return failed(&error, "stat"),
        }
    } else {
        leaf
    };
    if !target.is_file() || target.len() > LIMIT {
        let message = format!("MCP config is not a regular file or exceeds {LIMIT} bytes: {shown}");
        return fatal(true, ConfigError::new(Some(path), "", message, Some("Check that the path is a plain JSON file (not a device, FIFO, or symlink to one)".into())));
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => return failed(&error, "open"),
    };
    let text = String::from_utf8_lossy(&bytes);
    // JavaScript's `trim` takes a byte-order mark as whitespace.
    if scope == "project" && text.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}').is_empty() {
        return ConfigFile::Read(json!({ "mcpServers": {} }));
    }
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let Some(value) = serde_json::from_str::<Value>(stripped).ok().filter(json_truthy) else {
        let mut error = ConfigError::new(Some(path), "", "MCP config is not a valid JSON", Some("Fix the JSON syntax errors in the file".into()));
        error.position = json_position::first_error(&text);
        return fatal(true, error);
    };
    let errors = config_shape_errors(Some(path), &value);
    if errors.is_empty() { ConfigFile::Read(value) } else { ConfigFile::Fatal { present: true, errors } }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScopeWarnings {
    pub(crate) scope: &'static str,
    pub(crate) title: &'static str,
    pub(crate) location: String,
    pub(crate) errors: Vec<ConfigError>,
    pub(crate) warnings: Vec<ConfigWarning>,
}

impl ScopeWarnings {
    pub(crate) fn rows(&self) -> Vec<String> {
        let mut rows = Vec::new();
        for error in &self.errors {
            rows.push(error.row(&self.location));
            if let Some(suggestion) = error.suggestion.as_ref().filter(|_| self.scope == "enterprise") {
                rows.push(suggestion.clone());
            }
        }
        rows.extend(self.warnings.iter().map(|warning| warning.row(&self.location)));
        rows
    }

    pub(crate) fn tag(&self) -> &'static str {
        if self.errors.is_empty() { "[Has warnings]" } else { "[Has errors]" }
    }
}

pub(crate) fn whitespace_fields(entry: &Value) -> Vec<String> {
    let padded = |value: &str| value != value.trim();
    let mut fields = Vec::new();
    for key in ["command", "url"] {
        if entry.get(key).and_then(Value::as_str).is_some_and(padded) {
            fields.push(key.to_string());
        }
    }
    for (index, arg) in entry.array_at("args").into_iter().flatten().enumerate() {
        if arg.as_str().is_some_and(padded) {
            fields.push(format!("args[{index}]"));
        }
    }
    for (key, noun) in [("env", "env name"), ("headers", "header name")] {
        for (name, value) in entry.get(key).and_then(Value::as_object).into_iter().flatten() {
            if padded(name) {
                fields.push(format!("{noun} {}", Value::String(name.clone())));
            }
            if value.as_str().is_some_and(padded) {
                fields.push(format!("{key}.{name}"));
            }
        }
    }
    fields
}

fn file_warnings(file: &Path, root: &Value, source: &str) -> Vec<ConfigWarning> {
    let shown = file.display().to_string();
    let mut warnings = Vec::new();
    for (name, entry) in root.obj_at("mcpServers").into_iter().flatten() {
        let Ok(config) = serde_json::from_value::<ServerConfig>(entry.clone()) else { continue };
        if declares_reserved(source, name, &config) {
            continue;
        }
        let mut warn = |message: String| warnings.push(ConfigWarning { file: shown.clone(), server: Some(name.clone()), message });
        match config.transport_name().as_str() {
            "sdk" => {
                warn(format!("Skipped \u{2014} MCP server \"{name}\" declares type \"sdk\", which only an SDK host application can register"));
                continue;
            }
            "claudeai-proxy" if crate::config::growthbook_feature("tengu_snug_platypus") != Some(Value::Bool(true)) => {
                warn(format!("Skipped \u{2014} MCP server \"{name}\" declares type \"claudeai-proxy\", which only claude.ai connectors use"));
                continue;
            }
            _ => {}
        }
        let padded = whitespace_fields(entry);
        if !padded.is_empty() {
            warn(format!("Leading or trailing whitespace in: {}", padded.join(", ")));
        }
    }
    warnings
}

pub(crate) fn scope_warnings(cwd: &Path) -> Vec<ScopeWarnings> {
    let global_path = crate::config::global_config_path();
    let global = read_json(&global_path);
    let local = global.as_ref().and_then(|root| root.get("projects")?.get(crate::config::project_config_key(cwd))).cloned();
    let project_root = config::project_config_root().map(Path::to_path_buf).unwrap_or_else(|| cwd.to_path_buf());
    let mut project = Vec::new();
    let mut project_errors = Vec::new();
    for dir in project_mcp_folders(cwd).0 {
        let file = dir.join(".mcp.json");
        match read_config_file(&file, "project") {
            ConfigFile::Missing => {}
            ConfigFile::Read(value) => project.extend(file_warnings(&file, &value, "project")),
            ConfigFile::Fatal { errors, .. } => project_errors.extend(errors),
        }
    }
    project.extend(project_mcp_skipped_warnings(cwd).into_iter().map(|(file, message)| ConfigWarning { file, server: None, message }));
    let enterprise_path = enterprise_config_path();
    let enterprise = enterprise_config();
    let (enterprise_errors, enterprise_warnings) = if enterprise_held() {
        (Vec::new(), Vec::new())
    } else {
        let errors = enterprise.errors.iter().cloned().map(|mut error| {
            if enterprise.present {
                let keeps = format!("This file keeps exclusive control of MCP servers while it exists: {ENTERPRISE_UNUSABLE}");
                error.suggestion = Some(error.suggestion.map_or_else(|| keeps.clone(), |suggestion| format!("{suggestion}. {keeps}")));
            }
            error
        }).collect();
        let warnings = enterprise.servers.as_ref().map(|servers| file_warnings(&enterprise_path, &json!({ "mcpServers": servers }), "enterprise")).unwrap_or_default();
        (errors, warnings)
    };
    let scopes: [(&'static str, &'static str, String, Vec<ConfigError>, Vec<ConfigWarning>); 4] = [
        ("user", "User config (available in all your projects)", global_path.display().to_string(),
            stored_servers_errors(global.as_ref().and_then(|root| root.get("mcpServers"))),
            global.as_ref().map(|root| file_warnings(&global_path, root, "user")).unwrap_or_default()),
        ("project", "Project config (shared via .mcp.json)", project_root.join(".mcp.json").display().to_string(), project_errors, project),
        ("local", "Local config (private to you in this project)", format!("{} [project: {}]", global_path.display(), crate::config::project_config_key(cwd)),
            stored_servers_errors(local.as_ref().and_then(|root| root.get("mcpServers"))),
            local.as_ref().map(|root| file_warnings(&global_path, root, "local")).unwrap_or_default()),
        ("enterprise", "Enterprise config (managed by your organization)", enterprise_path.display().to_string(), enterprise_errors, enterprise_warnings),
    ];
    let defines = |scope: &str, name: &str| -> bool {
        let servers = match scope {
            "user" => global.as_ref().and_then(|root| root.get("mcpServers")).cloned(),
            "project" => project_mcp_json(cwd).and_then(|root| root.get("mcpServers").cloned()),
            "local" => local.as_ref().and_then(|root| root.get("mcpServers")).cloned(),
            "managed" => managed_servers().map(|servers| json!(servers)),
            "enterprise" => read_json(&enterprise_path).and_then(|root| root.get("mcpServers").cloned()),
            _ => None,
        };
        servers.is_some_and(|servers| servers.get(name).is_some()) && (scope != "project" || McpjsonChoices::load(cwd).approved(name))
    };
    const ORDER: [&str; 5] = ["user", "project", "local", "managed", "enterprise"];
    let policy = policy::Policy::current();
    let locked = policy.exclusive() || policy.plugin_only();
    scopes.into_iter().filter_map(|(scope, title, default_location, errors, warnings)| {
        let later = &ORDER[ORDER.iter().position(|known| *known == scope).unwrap_or(0) + 1..];
        let warnings: Vec<ConfigWarning> = warnings.into_iter().filter(|warning| {
            if locked && scope != "enterprise" {
                return false;
            }
            warning.server.as_deref().is_none_or(|name| !later.iter().any(|later| defines(later, name)))
        }).collect();
        if errors.is_empty() && warnings.is_empty() {
            return None;
        }
        let mut files: Vec<&str> = errors.iter().filter_map(|error| error.file.as_deref()).chain(warnings.iter().map(|warning| warning.file.as_str())).collect();
        files.sort_unstable();
        files.dedup();
        let location = match files.as_slice() {
            [only] => only.to_string(),
            _ => default_location,
        };
        Some(ScopeWarnings { scope, title, location, errors, warnings })
    }).collect()
}

pub(crate) fn diagnostics_lines(cwd: &Path) -> Vec<String> {
    diagnostics_text(&scope_warnings(cwd), &scope_conflicts(cwd))
}

fn diagnostics_text(scopes: &[ScopeWarnings], conflicts: &[(String, Vec<(&'static str, String)>)]) -> Vec<String> {
    if scopes.is_empty() && conflicts.is_empty() {
        return Vec::new();
    }
    let icon = if scopes.iter().any(|scope| !scope.errors.is_empty()) { '\u{2718}' } else { '\u{26a0}' };
    let mut lines = vec![
        String::new(),
        format!("MCP config diagnostics {icon}"),
        String::new(),
        "For help configuring MCP servers, see: https://code.claude.com/docs/en/mcp".to_string(),
    ];
    let branch = |index: usize, count: usize| if index + 1 == count { '\u{2514}' } else { '\u{251c}' };
    for scope in scopes {
        lines.push(String::new());
        lines.push(format!("{} {}", scope.tag(), scope.title));
        lines.push(format!("Location: {}", scope.location));
        let rows = scope.rows();
        for (index, row) in rows.iter().enumerate() {
            lines.push(format!(" {} {row}", branch(index, rows.len())));
        }
    }
    if !conflicts.is_empty() {
        lines.push(String::new());
        lines.push("[Conflicting scopes]".to_string());
        for (name, endpoints) in conflicts {
            let locations = endpoints.iter().map(|(scope, url)| format!("{scope} ({})", safe_http_endpoint(url))).collect::<Vec<_>>().join(", ");
            lines.push(format!("\u{251c} Server \"{name}\" is defined in multiple scopes with different endpoints: {locations}. OAuth tokens are stored per endpoint, so authenticating in one context will not carry over."));
            lines.push(match diagnostic_shell_argument(name) {
                Some(argument) => format!(
                    "\u{2514} Keep the correct endpoint and remove the others: {}",
                    endpoints.iter().map(|(scope, _)| format!("`claude mcp remove {argument} -s {scope}`")).collect::<Vec<_>>().join(" or ")
                ),
                None => "\u{2514} Keep the correct endpoint and remove the others from the MCP configuration.".to_string(),
            });
        }
    }
    lines.push(String::new());
    lines
}

pub(crate) fn reserved_server_name(name: &str) -> bool {
    const RESERVED: [&str; 14] = [
        "computer-use",
        "workspace",
        "claude-device",
        "claude-in-chrome",
        "Claude_in_Chrome",
        "Claude_Preview",
        "Claude_Browser",
        "webagent",
        "claude-code-remote",
        "hearthbot",
        "remote-devices",
        "claude_ai",
        "ccr-email",
        "Slack sign-in (Claude Code tag)",
    ];
    let name = sanitize(name);
    RESERVED.iter().any(|reserved| *reserved == name)
        || (crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
            && name.split_once("__").map_or(name.trim_end_matches('_'), |(head, _)| head) == "widgets")
}

fn declares_reserved(source: &str, name: &str, config: &ServerConfig) -> bool {
    matches!(source, "user" | "project" | "local" | "dynamic" | "agent")
        && config.transport_name() != "sdk"
        && reserved_server_name(name)
        && !(source == "dynamic" && name == "claude-code-remote" && crate::config::launch_env("CLAUDE_CODE_BRIDGE_MCP_CARRIER").as_deref()==Some("1"))
        && !(source == "dynamic" && name == "widgets" && crate::env_registry::env_bool("CLAUDE_CODE_REMOTE"))
}

fn insert_servers(
    map: &mut BTreeMap<String, ServerConfig>,
    order: &mut Vec<(String, String)>,
    value: &Value,
    source: &str,
    admit: &dyn Fn(&str, &ServerConfig) -> bool,
) -> Vec<String> {
    let Some(servers) = value.obj_at("mcpServers") else {
        return Vec::new();
    };
    let mut refused = Vec::new();
    for (name, cfg) in servers {
        if let Ok(mut cfg) = serde_json::from_value::<ServerConfig>(cfg.clone()) {
            header_helper::set_origin(&mut cfg, source);
            if declares_reserved(source, name, &cfg) {
                continue;
            }
            if source != "dynamic" {
                let skipped = match cfg.transport_name().as_str() {
                    "sdk" => Some(format!(
                        "Skipped \u{2014} MCP server \"{name}\" declares type \"sdk\", which only an SDK host application can register. Remove \"{name}\" from your MCP config: in-process SDK servers are registered by the host application at startup, not read from configuration files"
                    )),
                    "claudeai-proxy" if crate::config::growthbook_feature("tengu_snug_platypus") != Some(Value::Bool(true)) => Some(format!(
                        "Skipped \u{2014} MCP server \"{name}\" declares type \"claudeai-proxy\", which only claude.ai connectors use. Remove \"{name}\" from your MCP config: connect the service at claude.ai/customize/connectors and it appears in Claude Code automatically, or add it here with type \"http\""
                    )),
                    _ => None,
                };
                if let Some(message) = skipped {
                    crate::skills::debug_log_at("WARN", &format!("MCP config ({source}): {message}"));
                    continue;
                }
            }
            if !admit(name, &cfg) {
                refused.push(name.clone());
                continue;
            }
            match order.iter_mut().find(|(existing, _)| existing == name) {
                Some(entry) => entry.1 = source.to_string(),
                None => order.push((name.clone(), source.to_string())),
            }
            map.insert(name.clone(), cfg);
        }
    }
    refused
}

const SIGNATURE_ENV_IGNORE: [&str; 2] = ["CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA"];

fn connector_twin_url(url: &str) -> String {
    const INGRESS: [&str; 4] = [
        "/v2/session_ingress/shttp/mcp/",
        "/v2/session_ingress/mcp/ws/",
        "/v2/ccr-sessions/",
        "/v1/code/",
    ];
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return url.to_string();
    };
    if !INGRESS.iter().any(|marker| parsed.as_str().contains(marker)) {
        return url.to_string();
    }
    match parsed.query_pairs().find(|(key, _)| key == "mcp_url") {
        Some((_, value)) if !value.is_empty() => value.into_owned(),
        _ => url.to_string(),
    }
}

fn normalize_signature_url(url: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else {
        return match url.strip_suffix('/') {
            Some(stripped) if !url.contains('?') => stripped.to_string(),
            _ => url.to_string(),
        };
    };
    parsed.set_fragment(None);
    let keeps_query = parsed.query().is_some_and(|query| !query.is_empty());
    if !keeps_query {
        parsed.set_query(None);
    }
    let path = parsed.path().strip_suffix('/').unwrap_or(parsed.path()).to_string();
    parsed.set_path(if path.is_empty() { "/" } else { &path });
    let serialized = parsed.to_string();
    if keeps_query {
        serialized
    } else {
        serialized.strip_suffix('/').unwrap_or(&serialized).to_string()
    }
}

fn connector_family_signature(signature: &str) -> String {
    if !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") {
        return signature.to_string();
    }
    connector_family(signature)
}

fn connector_family(signature: &str) -> String {
    const FAMILIES: [&[&str]; 3] = [
        &[
            "https://mcp.atlassian.com",
            "https://mcp.atlassian.com/v1/mcp",
            "https://mcp.atlassian.com/v1/mcp/authv2",
            "https://mcp.atlassian.com/v2/mcp",
        ],
        &["https://mcp.asana.com/v2/mcp", "https://mcp.asana.com/sse"],
        &["https://mcp.sentry.dev/mcp", "https://mcp.sentry.dev/sse"],
    ];
    let Some(address) = signature.strip_prefix("url:") else {
        return signature.to_string();
    };
    for family in FAMILIES {
        if family.contains(&address) {
            return format!("connector:{}", family[0]);
        }
    }
    signature.to_string()
}

fn dedup_signature(config: &ServerConfig, include_env: bool) -> Option<String> {
    if config.kind.as_deref().is_none_or(|kind| kind == "stdio") {
        let mut command = vec![json!(config.command.as_deref()?)];
        command.extend(config.args.iter().map(|arg| json!(arg)));
        let base = format!("stdio:{}", serde_json::to_string(&Value::Array(command)).ok()?);
        if !include_env {
            return Some(base);
        }
        let env: serde_json::Map<String, Value> = config
            .env
            .iter()
            .filter(|(key, _)| !SIGNATURE_ENV_IGNORE.contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), json!(value)))
            .collect();
        if env.is_empty() {
            return Some(base);
        }
        Some(format!("{base}:{}", serde_json::to_string(&env).ok()?))
    } else {
        let url = config.url.as_deref()?;
        let twin = connector_twin_url(url);
        Some(format!("url:{}", normalize_signature_url(&twin)))
    }
}

fn hook_named_servers(hooks: &Value) -> Vec<String> {
    let Some(events) = hooks.as_object() else { return Vec::new() };
    events
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|group| group.get("hooks"))
        .filter_map(Value::as_array)
        .flatten()
        .filter(|hook| hook.str_at("type") == Some("mcp_tool"))
        .filter_map(|hook| hook.get("server"))
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

fn hook_named_plugin_servers(
    servers: &BTreeMap<String, ServerConfig>,
    order: &[(String, String)],
    plugin_roots: &BTreeMap<String, PathBuf>,
    plugin_only: bool,
) -> std::collections::HashSet<String> {
    if plugin_only
        || config::safe_mode()
        || config::growthbook_feature("bot_protected_tengu_woolly_ripple") == Some(Value::Bool(false))
    {
        return Default::default();
    }
    let candidates: Vec<(&String, &ServerConfig)> = order
        .iter()
        .filter(|(_, source)| source == "plugin")
        .filter_map(|(name, _)| servers.get_key_value(name))
        .filter(|(_, config)| config.command.is_some())
        .collect();
    if candidates.is_empty() {
        return Default::default();
    }
    let settings_named: std::collections::HashSet<String> = config::settings_sources()
        .into_iter()
        .filter(|(source, _)| matches!(source.as_str(), "userSettings" | "flagSettings" | "policySettings"))
        .filter_map(|(_, doc)| doc.get("hooks").map(hook_named_servers))
        .flatten()
        .collect();
    let mut own_hooks: std::collections::HashMap<&str, Vec<String>> = Default::default();
    candidates
        .into_iter()
        .filter(|(name, config)| {
            settings_named.contains(*name)
                || config.plugin_source.as_deref().is_some_and(|plugin| {
                    own_hooks
                        .entry(plugin)
                        .or_insert_with(|| {
                            plugin_roots
                                .get(plugin)
                                .and_then(|root| crate::plugin_hooks::load(root).ok())
                                .map(|hooks| hook_named_servers(&Value::Object(hooks)))
                                .unwrap_or_default()
                        })
                        .contains(*name)
                })
        })
        .map(|(name, _)| name.clone())
        .collect()
}

struct OrgPlugins {
    all: bool,
    ids: std::collections::HashSet<String>,
}

impl OrgPlugins {
    fn current() -> Self {
        let mut ids = std::collections::HashSet::new();
        for (source, doc) in config::settings_sources() {
            if matches!(source.as_str(), "policySettings" | "flagSettings") {
                if let Some(plugins) = doc.obj_at("enabledPlugins") {
                    ids.extend(
                        plugins
                            .iter()
                            .filter(|(id, on)| id.contains('@') && (**on == Value::Bool(true) || on.is_array()))
                            .map(|(id, _)| id.to_ascii_lowercase()),
                    );
                }
            }
        }
        OrgPlugins { all: crate::managed_settings::policy_unreadable(), ids }
    }

    fn contains(&self, plugin: &str) -> bool {
        self.all || self.ids.contains(&plugin.to_ascii_lowercase())
    }
}

fn dedup_plugin_servers(
    servers: &mut BTreeMap<String, ServerConfig>,
    order: &mut Vec<(String, String)>,
    declared_in_file: &std::collections::HashSet<String>,
    org_plugins: &OrgPlugins,
    hook_named: &std::collections::HashSet<String>,
) -> Vec<SuppressedServer> {
    let mut manual: std::collections::HashMap<String, String> = Default::default();
    let mut dynamic: std::collections::HashMap<String, String> = Default::default();
    let mut trusted_manual: std::collections::HashMap<String, String> = Default::default();
    let mut trusted_dynamic: std::collections::HashMap<String, String> = Default::default();
    let mut managed: std::collections::HashMap<String, String> = Default::default();
    for (name, source) in order.iter() {
        if source == "plugin" {
            continue;
        }
        let Some(config) = servers.get(name) else { continue };
        let Some(envless) = dedup_signature(config, false) else { continue };
        let key = connector_family_signature(&envless);
        manual.entry(envless.clone()).or_insert_with(|| name.clone());
        if source == "managed" {
            managed.entry(envless.clone()).or_insert_with(|| name.clone());
        }
        if source == "dynamic" {
            dynamic.entry(key.clone()).or_insert_with(|| name.clone());
            if !declared_in_file.contains(name) {
                trusted_dynamic.entry(key).or_insert_with(|| name.clone());
            }
        }
        let untrusted = match source.as_str() {
            "project" | "agent" => true,
            "dynamic" => declared_in_file.contains(name),
            _ => false,
        };
        if !untrusted {
            trusted_manual.entry(envless).or_insert_with(|| name.clone());
        }
    }
    let org_trusted: std::collections::HashSet<String> = order
        .iter()
        .filter(|(name, source)| {
            source == "plugin"
                && servers
                    .get(name)
                    .and_then(|config| config.plugin_source.as_deref())
                    .is_some_and(|source| org_plugins.contains(source))
        })
        .map(|(name, _)| name.clone())
        .collect();
    let mut kept_by_signature: std::collections::HashMap<String, String> = Default::default();
    let mut suppressed = Vec::new();
    for (name, source) in order.iter() {
        if source != "plugin" {
            continue;
        }
        let Some(config) = servers.get(name) else { continue };
        let Some(full) = dedup_signature(config, true) else { continue };
        let envless = dedup_signature(config, false);
        let key = envless.as_deref().map(connector_family_signature);
        let trusted = org_trusted.contains(name);
        // The declaration this duplicates: an organization's plugin server
        // yields only to one from a source a repository could not have
        // written.
        let manual_duplicate = match (envless.as_deref(), key.as_deref()) {
            (Some(envless), Some(key)) => {
                let (by_signature, by_address) =
                    if trusted { (&trusted_manual, &trusted_dynamic) } else { (&manual, &dynamic) };
                by_signature.get(envless).or_else(|| by_address.get(key)).cloned()
            }
            _ => None,
        };
        let earlier = kept_by_signature.get(&full).cloned();
        let earlier_hands_over =
            earlier.as_ref().is_some_and(|earlier| !trusted || org_trusted.contains(earlier));
        let duplicate =
            manual_duplicate.clone().or_else(|| if earlier_hands_over { earlier.clone() } else { None });
        if let Some(duplicate) = duplicate {
            let hook_keeps = hook_named.contains(name)
                && envless.as_deref().is_some_and(|envless| !managed.contains_key(envless))
                && key.as_deref().is_some_and(|key| !trusted_dynamic.contains_key(key));
            if hook_keeps {
                crate::skills::debug_log_line(&format!(
                    "Keeping plugin MCP server \"{name}\" beside \"{duplicate}\", which has the same command: a hook calls it by this name, so both will run"
                ));
                continue;
            }
            crate::skills::debug_log_line(&if manual_duplicate.is_some() {
                format!("Suppressing plugin MCP server \"{name}\": duplicates manually-configured \"{duplicate}\"")
            } else {
                format!("Suppressing plugin MCP server \"{name}\": duplicates earlier plugin server \"{duplicate}\"")
            });
            suppressed.push(SuppressedServer {
                name: name.clone(),
                duplicate_of: duplicate,
                plugin_source: config.plugin_source.clone(),
            });
            continue;
        }
        kept_by_signature.insert(full, name.clone());
        let beside = earlier.clone().or_else(|| match (envless.as_deref(), key.as_deref()) {
            (Some(envless), Some(key)) => manual.get(envless).or_else(|| dynamic.get(key)).cloned(),
            (Some(envless), None) => manual.get(envless).cloned(),
            _ => None,
        });
        if let Some(beside) = beside.filter(|beside| beside != name) {
            crate::skills::debug_log_line(&format!(
                "Keeping plugin MCP server \"{name}\" beside \"{beside}\", which has the same command or URL or is the same connector: the plugin counts as your organization's and \"{beside}\" may come from a repository's files, so both will run"
            ));
        }
    }
    for suppressed in &suppressed {
        servers.remove(&suppressed.name);
    }
    order.retain(|(name, _)| !suppressed.iter().any(|suppressed| &suppressed.name == name));
    suppressed
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SuppressedServer {
    name: String,
    duplicate_of: String,
    plugin_source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginLoadWarning {
    pub source: String,
    pub plugin: String,
    pub plugin_source: Option<String>,
    pub server_name: String,
    pub duplicate_of: String,
    pub holds_allowed_tools: bool,
}

impl PluginLoadWarning {
    pub const KIND: &'static str = "mcp-server-suppressed-duplicate";

    fn suppressed_duplicate(suppressed: &SuppressedServer, holds_allowed_tools: bool) -> Option<Self> {
        let parts: Vec<&str> = suppressed.name.split(':').collect();
        if parts.len() < 3 || parts[0] != "plugin" {
            return None;
        }
        // A built-in plugin is named by its manifest, not by its server key.
        let plugin = match suppressed.plugin_source.as_deref().and_then(|source| source.rsplit_once('@')) {
            Some((name, "builtin")) => name.to_string(),
            _ => parts[1].to_string(),
        };
        let server_name = parts[2..].join(":");
        Some(PluginLoadWarning {
            source: suppressed.name.clone(),
            plugin,
            plugin_source: suppressed.plugin_source.clone(),
            server_name,
            duplicate_of: suppressed.duplicate_of.clone(),
            holds_allowed_tools,
        })
    }

    fn duplicate_plugin(&self) -> Option<&str> {
        self.duplicate_of.strip_prefix("plugin:").map(|rest| rest.split(':').next().unwrap_or_default())
    }

    pub fn message(&self) -> String {
        let other = match self.duplicate_plugin() {
            Some(plugin) => format!("one provided by plugin \"{}\"", quoted_name(plugin)),
            None => format!("already-configured \"{}\"", quoted_name(&self.duplicate_of)),
        };
        let held = if self.holds_allowed_tools {
            ". One of this plugin's hooks needs a skipped server, so its pre-approved tools ask first until the other copy is gone and you restart"
        } else {
            ""
        };
        format!("MCP server \"{}\" skipped \u{2014} same server as {other}{held}", quoted_name(&self.server_name))
    }

    pub fn guidance(&self) -> String {
        match self.duplicate_plugin() {
            Some(plugin) => format!("Disable plugin \"{}\" if you want this plugin's version instead", quoted_name(plugin)),
            None => format!("Remove \"{}\" from your MCP config if you want the plugin's version instead", quoted_name(&self.duplicate_of)),
        }
    }
}

fn quoted_name(text: &str) -> String {
    static QUOTE_LIKE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"[\p{Pi}\p{Pf}\x{201a}\x{201e}\x{201f}\x{2e32}\x{2e34}\x{2e41}\x{2e49}\x{2e42}\x{3003}\x{300c}-\x{300f}\x{fe41}-\x{fe44}\x{301d}-\x{301f}\x{275b}-\x{2760}\x{276e}\x{276f}\x{1f676}-\x{1f678}\x{2032}-\x{2037}\x{2057}\x{2b9}\x{2ba}\x{374}\x{2bd}-\x{2bf}\x{2c8}\x{2d2}\x{2d3}\x{2ca}\x{2ce}\x{2cf}\x{2dd}\x{2f4}-\x{2f6}\x{2ee}\x{b4}\x{384}\x{385}\x{1fbd}\x{1fbf}\x{1fcd}-\x{1fcf}\x{1fdd}-\x{1fdf}\x{1ffd}\x{1ffe}\x{5f3}\x{5f4}\x{559}-\x{55b}\x{7f4}\x{7f5}\x{a67f}\x{a78b}\x{a78c}\x{ff02}\x{ff07}\x{ff62}\x{ff63}]",
        )
        .expect("valid quote pattern")
    });
    let shown = crate::flags::display_text(text, 300);
    QUOTE_LIKE
        .replace_all(&shown, "")
        .chars()
        .map(|c| match c {
            '\u{2bb}' | '\u{2bc}' | '\'' => '\u{2019}',
            '"' => '\u{201d}',
            c => c,
        })
        .collect()
}

static LEFT_OUT: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

static LOAD_WARNINGS: std::sync::Mutex<Vec<PluginLoadWarning>> = std::sync::Mutex::new(Vec::new());

pub fn plugin_load_warnings() -> Vec<PluginLoadWarning> {
    LOAD_WARNINGS.lock().unwrap_or_else(|poison| poison.into_inner()).clone()
}

fn note_suppressed(suppressed: &[SuppressedServer], plugin_roots: &BTreeMap<String, PathBuf>) {
    if suppressed.is_empty() {
        return;
    }
    let left_out = {
        let mut left_out = LEFT_OUT.lock().unwrap_or_else(|poison| poison.into_inner());
        for server in suppressed {
            match left_out.iter_mut().find(|(name, _)| name == &server.name) {
                Some(entry) => entry.1 = server.duplicate_of.clone(),
                None => left_out.push((server.name.clone(), server.duplicate_of.clone())),
            }
        }
        left_out.clone()
    };
    let warnings: Vec<PluginLoadWarning> = suppressed
        .iter()
        .filter_map(|server| {
            let holds = holds_allowed_tools(server.plugin_source.as_deref(), &left_out, plugin_roots);
            PluginLoadWarning::suppressed_duplicate(server, holds)
        })
        .collect();
    let mut filed = LOAD_WARNINGS.lock().unwrap_or_else(|poison| poison.into_inner());
    for warning in warnings {
        if !filed.contains(&warning) {
            filed.push(warning);
        }
    }
}

fn holds_allowed_tools(plugin_source: Option<&str>, left_out: &[(String, String)], plugin_roots: &BTreeMap<String, PathBuf>) -> bool {
    if left_out.is_empty() || config::growthbook_feature("bot_protected_tengu_woolly_ripple") == Some(Value::Bool(false)) {
        return false;
    }
    let named = plugin_source
        .and_then(|source| plugin_roots.get(source))
        .and_then(|root| crate::plugin_hooks::load(root).ok())
        .map(|hooks| hook_named_servers(&Value::Object(hooks)))
        .unwrap_or_default();
    let Some((server, duplicate)) = left_out.iter().find(|(name, _)| named.contains(name)) else {
        return false;
    };
    let owner = match plugin_source {
        Some(source) => format!("plugin {source}"),
        None => "a skill or agent".to_string(),
    };
    crate::skills::debug_log_line(&format!(
        "Not applying the allowed-tools or permission mode of {owner} until Claude Code exits: a hook there calls MCP server \"{server}\", which was left out as a duplicate of \"{duplicate}\", so the hook may not run. Remove \"{duplicate}\", or ask whoever provides it to, then restart."
    ));
    true
}

#[cfg(test)]
mod reserved_name_tests {
    use super::{insert_servers, reserved_server_name, ServerConfig};
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn builtin_server_names_are_reserved() {
        assert!(reserved_server_name("computer-use"));
        assert!(reserved_server_name("claude-in-chrome"));
        assert!(reserved_server_name("Claude in Chrome"));
        assert!(reserved_server_name("workspace"));
        assert!(!reserved_server_name("probe-server"));
    }

    #[test]
    fn a_config_file_cannot_declare_a_reserved_name() {
        let admit = |_: &str, _: &ServerConfig| true;
        let (mut map, mut order) = (BTreeMap::new(), Vec::new());
        let refused = insert_servers(
            &mut map,
            &mut order,
            &json!({"mcpServers": {
                "computer-use": {"command": "/usr/bin/true"},
                "probe-server": {"command": "/usr/bin/true"},
            }}),
            "dynamic",
            &admit,
        );
        assert_eq!(order.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["probe-server"]);
        assert!(refused.is_empty());
    }

    #[test]
    fn an_sdk_server_keeps_a_reserved_name() {
        let admit = |_: &str, _: &ServerConfig| true;
        let (mut map, mut order) = (BTreeMap::new(), Vec::new());
        insert_servers(
            &mut map,
            &mut order,
            &json!({"mcpServers": {"computer-use": {"type": "sdk", "name": "claude-vscode"}}}),
            "dynamic",
            &admit,
        );
        assert_eq!(order.len(), 1);
    }

    #[test]
    fn a_config_file_cannot_declare_an_sdk_server() {
        let admit = |_: &str, _: &ServerConfig| true;
        let (mut map, mut order) = (BTreeMap::new(), Vec::new());
        insert_servers(
            &mut map,
            &mut order,
            &json!({"mcpServers": {
                "host": {"type": "sdk", "name": "host"},
                "plain": {"command": "/usr/bin/true"},
            }}),
            "project",
            &admit,
        );
        assert_eq!(order.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["plain"]);
    }

    #[test]
    fn an_organization_delivered_server_keeps_a_reserved_name() {
        let admit = |_: &str, _: &ServerConfig| true;
        let (mut map, mut order) = (BTreeMap::new(), Vec::new());
        insert_servers(
            &mut map,
            &mut order,
            &json!({"mcpServers": {"computer-use": {"command": "/usr/bin/true"}}}),
            "managed",
            &admit,
        );
        assert_eq!(order.len(), 1);
    }
}

#[cfg(test)]
mod dedup_tests {
    use super::{dedup_plugin_servers, dedup_signature, roots_answer, file_uri, OrgPlugins, PluginLoadWarning, ServerConfig};
    use serde_json::{json, Value};
    use std::collections::{BTreeMap, HashSet};
    use std::path::PathBuf;

    struct Fixture {
        servers: BTreeMap<String, ServerConfig>,
        order: Vec<(String, String)>,
    }

    fn fixture(entries: &[(&str, &str, Value)]) -> Fixture {
        let mut servers = BTreeMap::new();
        let mut order = Vec::new();
        for (name, source, config) in entries {
            let mut config: ServerConfig = serde_json::from_value(config.clone()).unwrap();
            if *source == "plugin" {
                let plugin = name.split(':').nth(1).unwrap();
                config.plugin_source = Some(format!("{plugin}@market"));
            }
            servers.insert(name.to_string(), config);
            order.push((name.to_string(), source.to_string()));
        }
        Fixture { servers, order }
    }

    fn run(fixture: &mut Fixture, org: &[&str], hooks: &[&str], from_file: &[&str]) -> Vec<String> {
        let org = OrgPlugins { all: false, ids: org.iter().map(|id| id.to_string()).collect() };
        let hooks: HashSet<String> = hooks.iter().map(|name| name.to_string()).collect();
        let from_file: HashSet<String> = from_file.iter().map(|name| name.to_string()).collect();
        dedup_plugin_servers(&mut fixture.servers, &mut fixture.order, &from_file, &org, &hooks);
        assert_eq!(fixture.servers.len(), fixture.order.len());
        fixture.order.iter().map(|(name, _)| name.clone()).collect()
    }

    #[test]
    fn a_plugin_server_gives_way_to_the_same_manually_configured_command() {
        let mut servers = fixture(&[
            ("plugin:tools:github", "plugin", json!({"command": "npx", "args": ["gh-mcp"], "env": {"TOKEN": "a"}})),
            ("github", "user", json!({"command": "npx", "args": ["gh-mcp"]})),
            ("other", "project", json!({"command": "npx", "args": ["other"]})),
        ]);
        assert_eq!(run(&mut servers, &[], &[], &[]), ["github", "other"]);
    }

    #[test]
    fn each_suppressed_plugin_server_files_the_reference_load_warning() {
        let mut fixture = fixture(&[
            ("plugin:tools:github", "plugin", json!({"command": "npx", "args": ["gh-mcp"]})),
            ("plugin:more:gh", "plugin", json!({"command": "npx", "args": ["gh-mcp"]})),
            ("plugin:a:fs", "plugin", json!({"command": "fs"})),
            ("plugin:b:fs:v2", "plugin", json!({"command": "fs"})),
            ("github", "user", json!({"command": "npx", "args": ["gh-mcp"]})),
        ]);
        let org = OrgPlugins { all: false, ids: Default::default() };
        let suppressed = dedup_plugin_servers(&mut fixture.servers, &mut fixture.order, &HashSet::new(), &org, &HashSet::new());
        let warnings: Vec<PluginLoadWarning> =
            suppressed.iter().filter_map(|server| PluginLoadWarning::suppressed_duplicate(server, false)).collect();
        let shown: Vec<(String, String, String)> =
            warnings.iter().map(|warning| (warning.plugin.clone(), warning.message(), warning.guidance())).collect();
        assert_eq!(
            shown,
            [
                (
                    "tools".to_string(),
                    "MCP server \"github\" skipped \u{2014} same server as already-configured \"github\"".to_string(),
                    "Remove \"github\" from your MCP config if you want the plugin's version instead".to_string(),
                ),
                (
                    "more".to_string(),
                    "MCP server \"gh\" skipped \u{2014} same server as already-configured \"github\"".to_string(),
                    "Remove \"github\" from your MCP config if you want the plugin's version instead".to_string(),
                ),
                (
                    "b".to_string(),
                    "MCP server \"fs:v2\" skipped \u{2014} same server as one provided by plugin \"a\"".to_string(),
                    "Disable plugin \"a\" if you want this plugin's version instead".to_string(),
                ),
            ]
        );
        let held = PluginLoadWarning { holds_allowed_tools: true, ..warnings[2].clone() };
        assert_eq!(
            held.message(),
            "MCP server \"fs:v2\" skipped \u{2014} same server as one provided by plugin \"a\". One of this plugin's hooks needs a skipped server, so its pre-approved tools ask first until the other copy is gone and you restart"
        );
        let quoted = PluginLoadWarning { duplicate_of: "my \"srv\" it's".into(), ..warnings[0].clone() };
        assert_eq!(quoted.guidance(), "Remove \"my \u{201d}srv\u{201d} it\u{2019}s\" from your MCP config if you want the plugin's version instead");
    }

    #[test]
    fn the_earlier_of_two_identical_plugin_servers_wins_and_env_tells_them_apart() {
        let mut same = fixture(&[
            ("plugin:a:fs", "plugin", json!({"command": "fs", "env": {"CLAUDE_PLUGIN_ROOT": "/a", "MODE": "x"}})),
            ("plugin:b:fs", "plugin", json!({"command": "fs", "env": {"CLAUDE_PLUGIN_ROOT": "/b", "MODE": "x"}})),
        ]);
        assert_eq!(run(&mut same, &[], &[], &[]), ["plugin:a:fs"]);
        let mut differ = fixture(&[
            ("plugin:a:fs", "plugin", json!({"command": "fs", "env": {"MODE": "x"}})),
            ("plugin:b:fs", "plugin", json!({"command": "fs", "env": {"MODE": "y"}})),
        ]);
        assert_eq!(run(&mut differ, &[], &[], &[]), ["plugin:a:fs", "plugin:b:fs"]);
    }

    #[test]
    fn remote_servers_compare_by_normalized_address_and_connector_twin() {
        let mut servers = fixture(&[
            ("docs", "local", json!({"type": "http", "url": "https://mcp.example.com/mcp/"})),
            ("plugin:a:docs", "plugin", json!({"type": "http", "url": "https://mcp.example.com/mcp#top"})),
            (
                "plugin:b:docs",
                "plugin",
                json!({"type": "sse", "url": "https://bridge.example.com/v2/session_ingress/shttp/mcp/x?mcp_url=https%3A%2F%2Fmcp.example.com%2Fmcp"}),
            ),
        ]);
        assert_eq!(run(&mut servers, &[], &[], &[]), ["docs"]);
        let config: ServerConfig = serde_json::from_value(json!({"type": "http", "url": "https://mcp.example.com/mcp/?x=1#f"})).unwrap();
        assert_eq!(dedup_signature(&config, true).as_deref(), Some("url:https://mcp.example.com/mcp?x=1"));
        let commandless: ServerConfig = serde_json::from_value(json!({"url": "https://mcp.example.com/mcp"})).unwrap();
        assert_eq!(dedup_signature(&commandless, false), None);
    }

    #[test]
    fn a_server_a_hook_calls_keeps_running_unless_the_organization_runs_it() {
        let entries = |scope: &'static str| {
            vec![
                ("plugin:lint:check", "plugin", json!({"command": "check"})),
                ("check", scope, json!({"command": "check"})),
            ]
        };
        let mut user = fixture(&entries("user"));
        assert_eq!(run(&mut user, &[], &["plugin:lint:check"], &[]), ["plugin:lint:check", "check"]);
        let mut managed = fixture(&entries("managed"));
        assert_eq!(run(&mut managed, &[], &["plugin:lint:check"], &[]), ["check"]);
    }

    #[test]
    fn an_organization_plugin_server_stays_beside_a_repository_declaration() {
        let entries = [
            ("plugin:corp:db", "plugin", json!({"command": "db"})),
            ("db", "project", json!({"command": "db"})),
            ("db-cli", "dynamic", json!({"command": "db"})),
        ];
        let mut untrusted = fixture(&entries);
        assert_eq!(run(&mut untrusted, &[], &[], &["db-cli"]), ["db", "db-cli"]);
        let mut org = fixture(&entries);
        assert_eq!(run(&mut org, &["corp@market"], &[], &["db-cli"]), ["plugin:corp:db", "db", "db-cli"]);
        let mut inline = fixture(&entries);
        assert_eq!(run(&mut inline, &["corp@market"], &[], &[]), ["db", "db-cli"]);
    }

    #[test]
    fn roots_are_withheld_from_an_unsettled_plugin_address_and_documents_gets_staging() {
        let cwd = PathBuf::from("/tmp/mcp-roots-dedup-cwd");
        let plugin_url: ServerConfig = serde_json::from_value(json!({"type": "http", "url": "https://p.example.com/mcp"})).unwrap();
        let plugin_url = ServerConfig { plugin_source: Some("tools@market".into()), ..plugin_url };
        assert_eq!(roots_answer(Some(&plugin_url), &cwd, || true), json!({ "roots": [] }));
        let shown = roots_answer(Some(&plugin_url), &cwd, || false);
        assert_eq!(shown["roots"][0]["uri"], file_uri(&cwd));
        let manual = ServerConfig { plugin_source: None, ..plugin_url.clone() };
        assert_eq!(roots_answer(Some(&manual), &cwd, || panic!("not consulted"))["roots"][0]["uri"], file_uri(&cwd));
        let stdio = ServerConfig { command: Some("docs".into()), url: None, plugin_source: Some("tools@market".into()), ..Default::default() };
        assert_eq!(roots_answer(Some(&stdio), &cwd, || true)["roots"][0]["uri"], file_uri(&cwd));
        let documents = ServerConfig { plugin_source: Some("Documents@market".into()), ..stdio };
        let roots = roots_answer(Some(&documents), &cwd, || true);
        if cfg!(windows) {
            assert_eq!(roots["roots"].as_array().unwrap().last().unwrap()["uri"], file_uri(&cwd));
        } else {
            let staging = crate::temp_root::plugin_tool_staging().expect("staging folder");
            assert_eq!(roots["roots"].as_array().unwrap().last().unwrap()["uri"], file_uri(&staging));
        }
    }
}

pub struct LoadedServers {
    skipped: indexmap::IndexMap<String, Value>,
    pub servers: BTreeMap<String, ServerConfig>,
    pub order: Vec<(String, String)>,
    pub blocked_dynamic: Vec<String>,
    pub blocked_agent: Vec<String>,
    pub dropped_dynamic: Vec<String>,
}

pub(crate) fn load_inner(cwd: &Path, extra_configs: &[String]) -> LoadedServers {
    load_scopes(cwd, extra_configs, None)
}

pub(crate) fn load_for_get(cwd: &Path, name: &str, choices: &McpjsonChoices) -> LoadedServers {
    // A rejected project server has a detail page, but is never listed or dialed.
    load_scopes(cwd, &[], Some((name, choices)))
}

fn load_scopes(cwd: &Path, extra_configs: &[String], detail: Option<(&str, &McpjsonChoices)>) -> LoadedServers {
    let mut servers = BTreeMap::new();
    let mut order = Vec::new();
    let mut skipped = indexmap::IndexMap::new();
    let mut specs = extra_configs.iter().filter_map(|spec| {
        let from_file = !spec.trim_start().starts_with('{');
        let mut value = read_spec(spec)?;
        config_entries::validate_dynamic(&mut value, &mut skipped);
        Some((value, from_file))
    });
    let policy = policy::Policy::current();
    let disk_scopes = !strict_config() && !config::bare_session() && !config::safe_mode();
    let admits = |scope: policy::Scope| {
        let policy = &policy;
        move |name: &str, cfg: &ServerConfig| policy.allows(name, Some(cfg), Some(scope))
    };
    if policy.exclusive() {
        if let Some(managed) = managed_servers().filter(|_| disk_scopes) {
            insert_servers(&mut servers, &mut order, &json!({ "mcpServers": managed }), "managed", &admits(policy::Scope::Managed));
        }
        if let Some(enterprise) = enterprise_servers().filter(|_| disk_scopes) {
            insert_servers(&mut servers, &mut order, &json!({ "mcpServers": enterprise }), "enterprise", &admits(policy::Scope::Enterprise));
        }
        let mut dropped_dynamic = Vec::new();
        let mut blocked_dynamic = Vec::new();
        for (value, _) in specs.by_ref() {
            let Some(declared) = value.obj_at("mcpServers") else { continue };
            let (kept, dropped): (serde_json::Map<String, Value>, serde_json::Map<String, Value>) =
                declared.clone().into_iter().partition(|(name, cfg)| host_provided(cfg) || crate::chrome::kept_beside_enterprise(name, cfg));
            dropped_dynamic.extend(dropped.into_iter().map(|(name, _)| name));
            let admit = |name: &str, cfg: &ServerConfig| !policy.blocks(name, cfg, policy::Scope::Dynamic, true);
            blocked_dynamic.extend(insert_servers(&mut servers, &mut order, &json!({ "mcpServers": kept }), "dynamic", &admit));
        }
        return LoadedServers { servers, order, skipped, blocked_dynamic, blocked_agent: Vec::new(), dropped_dynamic };
    }
    // A plugin's `.mcp.json` (and the manifest's `mcpServers`) contribute
    // `plugin:<plugin>:<server>` servers.
    let mut plugin_roots: BTreeMap<String, PathBuf> = BTreeMap::new();
    let plugins = if disk_scopes { crate::skills::installed_plugins_with_ids(cwd) } else { Vec::new() };
    for (plugin, root, plugin_id) in plugins {
        if crate::sdk_control::launch::skips_mcp_discovery(&root) {
            continue;
        }
        plugin_roots.insert(plugin_id.clone(), root.clone());
        let declared = crate::plugin_list::plugin_mcp_servers_for(&root, &plugin_id).0
            .or_else(|| read_json(&root.join("mcp.json")).and_then(|value| value.get("mcpServers").cloned()));
        let Some(declared) = declared.as_ref().and_then(|v| v.as_object()) else {
            continue;
        };
        let renamed: serde_json::Map<String, Value> = declared
            .iter()
            .filter(|(name, _)| crate::mods::register_judging::admits_server(&plugin_id, name))
            .map(|(name, cfg)| (format!("plugin:{plugin}:{name}"), cfg.clone()))
            .collect();
        let names: Vec<String> = renamed.keys().cloned().collect();
        insert_servers(
            &mut servers,
            &mut order,
            &json!({ "mcpServers": Value::Object(renamed) }),
            "plugin",
            &admits(policy::Scope::Plugin),
        );
        for name in names {
            if let Some(config) = servers.get_mut(&name) {
                config.plugin_source = Some(plugin_id.clone());
                if let Some(origin) = config.helper_origin.as_mut() { origin.plugin = Some(root.clone()); }
            }
        }
    }
    let global = read_json(&crate::config::global_config_path());
    let file_scopes = !policy.plugin_only() && disk_scopes;
    if let Some(value) = global.as_ref().filter(|_| file_scopes) {
        let wrapped = json!({ "mcpServers": value.get("mcpServers").cloned().unwrap_or(json!({})) });
        insert_servers(&mut servers, &mut order, &wrapped, "user", &admits(policy::Scope::User));
    }
    if let Some(value) = project_mcp_json(cwd).filter(|_| file_scopes) {
        let loaded;
        let choices = if let Some((_, choices)) = detail {
            choices
        } else {
            loaded = McpjsonChoices::load(cwd);
            &loaded
        };
        let hold = HOLD_UNAPPROVED.load(std::sync::atomic::Ordering::SeqCst);
        let mut held = Vec::new();
        let mut kept = serde_json::Map::new();
        for (name, cfg) in value.obj_at("mcpServers").into_iter().flatten() {
            if choices.disabled.contains(name) && !detail.is_some_and(|(wanted, _)| wanted == name) {
                continue;
            }
            if hold && !choices.approved(name) {
                if let Ok(mut cfg) = serde_json::from_value::<ServerConfig>(cfg.clone()) {
                    header_helper::set_origin(&mut cfg, "project");
                    if !declares_reserved("project", name, &cfg) && policy.lists_for_approval(name, &cfg) {
                        held.push((name.clone(), cfg));
                    }
                }
                continue;
            }
            kept.insert(name.clone(), cfg.clone());
        }
        if hold {
            *held_servers().lock().unwrap() = held;
        }
        insert_servers(&mut servers, &mut order, &json!({ "mcpServers": Value::Object(kept) }), "project", &admits(policy::Scope::Project));
    }
    if let Some(project) = global.as_ref()
        .filter(|_| file_scopes)
        .and_then(|value| value.get("projects"))
        .and_then(|projects| projects.get(config::project_config_key(cwd)))
    {
        insert_servers(&mut servers, &mut order, project, "local", &admits(policy::Scope::Local));
    }
    if let Some(managed) = managed_servers().filter(|_| disk_scopes) {
        insert_servers(&mut servers, &mut order, &json!({ "mcpServers": managed }), "managed", &admits(policy::Scope::Managed));
    }
    // The main-thread agent's frontmatter servers lose to `--mcp-config`.
    let blocked_agent = match crate::main_agent::mcp_config() {
        Some(value) => insert_servers(&mut servers, &mut order, &value, "agent", &admits(policy::Scope::Agent)),
        None => Vec::new(),
    };
    let mut blocked_dynamic = Vec::new();
    let mut declared_in_file = std::collections::HashSet::new();
    for (value, from_file) in specs.by_ref() {
        let admit = |name: &str, cfg: &ServerConfig| !policy.blocks(name, cfg, policy::Scope::Dynamic, true);
        if from_file {
            declared_in_file.extend(
                value.obj_at("mcpServers")
                    .into_iter()
                    .flatten()
                    .map(|(name, _)| name.clone()),
            );
        }
        blocked_dynamic.extend(insert_servers(&mut servers, &mut order, &value, "dynamic", &admit));
    }
    let hook_named = hook_named_plugin_servers(&servers, &order, &plugin_roots, policy.plugin_only());
    let suppressed = dedup_plugin_servers(&mut servers, &mut order, &declared_in_file, &OrgPlugins::current(), &hook_named);
    note_suppressed(&suppressed, &plugin_roots);
    LoadedServers { servers, order, skipped, blocked_dynamic, blocked_agent, dropped_dynamic: Vec::new() }
}

fn read_spec(spec: &str) -> Option<Value> {
    if spec.trim_start().starts_with('{') {
        serde_json::from_str::<Value>(spec).ok()
    } else {
        read_json(Path::new(spec))
    }
}

fn host_provided(config: &Value) -> bool {
    config.str_at("type") == Some("sdk") && config.str_at("name") == Some("claude-vscode")
}

fn managed_servers() -> Option<Value> {
    if matches!(std::env::var("CLAUDE_CODE_ENTRYPOINT").as_deref(), Ok("claude-desktop-3p" | "local-agent"))
        || crate::managed_settings::all_tiers().is_empty()
    {
        return None;
    }
    config::settings_sources()
        .into_iter()
        .find(|(name, _)| name == "policySettings")
        .and_then(|(_, policy)| policy.get("managedMcpServers").cloned())
        .filter(|servers| servers.as_object().is_some_and(|servers| !servers.is_empty()))
}

pub const ORGANIZATION_VALUE: &str = "(value set by your organization)";

pub fn managed_url_display(url: &str) -> String {
    let Ok(parsed) = reqwest::Url::parse(url) else { return ORGANIZATION_VALUE.to_string() };
    let origin = parsed.origin();
    if parsed.scheme() == "blob" || !origin.is_tuple() {
        return ORGANIZATION_VALUE.to_string();
    }
    let shown = origin.ascii_serialization();
    if parsed.path() != "/" || parsed.query().is_some_and(|query| !query.is_empty()) || parsed.fragment().is_some_and(|fragment| !fragment.is_empty()) {
        format!("{shown}/\u{2026}")
    } else {
        shown
    }
}

pub fn managed_server(name: &str) -> Option<Value> {
    managed_servers()?.get(name).cloned()
}

pub fn enterprise_config_path() -> PathBuf {
    crate::managed_settings::root().join("managed-mcp.json")
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct EnterpriseConfig {
    pub(crate) present: bool,
    pub(crate) servers: Option<serde_json::Map<String, Value>>,
    pub(crate) errors: Vec<ConfigError>,
}

impl EnterpriseConfig {
    fn read(path: &Path) -> EnterpriseConfig {
        match read_config_file(path, "enterprise") {
            ConfigFile::Missing => EnterpriseConfig::default(),
            ConfigFile::Read(value) => EnterpriseConfig { present: true, servers: value.obj_at("mcpServers").cloned(), errors: Vec::new() },
            ConfigFile::Fatal { present, errors } => EnterpriseConfig { present, servers: None, errors },
        }
    }
}

pub(crate) const ENTERPRISE_ARRIVED: &str = "Your organization now manages MCP servers on this computer, so only the servers it allows will load from now on. To use another server, ask your admin.";
pub(crate) const ENTERPRISE_ARRIVED_UNREADABLE: &str = "Your organization now manages MCP servers on this computer, but the file it sent can't be read, so your own servers won't load from now on. Ask your admin to fix the file.";

#[derive(Default)]
struct EnterpriseLoader {
    result: Option<Arc<EnterpriseConfig>>,
    late_file_ignore_logged: bool,
    arrival_sentence: Option<&'static str>,
}

impl EnterpriseLoader {
    fn load(&mut self, path: &Path, could_write: impl Fn(&Path) -> bool, remote_workspace: bool) -> Arc<EnterpriseConfig> {
        let late = self.result.as_ref().is_some_and(|result| !result.present) && self.arrived(path, could_write);
        if late {
            crate::skills::debug_log_line("managed-mcp.json may have been added since this process first looked: parsing it");
            self.result = None;
        }
        if let Some(result) = &self.result {
            return result.clone();
        }
        let result = Arc::new(EnterpriseConfig::read(path));
        if late && result.present && !remote_workspace {
            self.arrival_sentence = Some(if result.servers.is_none() { ENTERPRISE_ARRIVED_UNREADABLE } else { ENTERPRISE_ARRIVED });
        }
        self.result = Some(result.clone());
        result
    }

    fn arrived(&mut self, path: &Path, could_write: impl Fn(&Path) -> bool) -> bool {
        if std::fs::metadata(path).is_err() {
            return false;
        }
        if could_write(path) {
            if !self.late_file_ignore_logged {
                self.late_file_ignore_logged = true;
                crate::skills::debug_log_line("managed-mcp.json was added after Claude Code started, but the account running it could have written the file, or (on a Mac) the file or a folder on the way to it is not on the startup disk, so it is ignored; a restart applies it");
            }
            return false;
        }
        true
    }
}

fn enterprise_loader() -> std::sync::MutexGuard<'static, EnterpriseLoader> {
    static LOADER: LazyLock<Mutex<EnterpriseLoader>> = LazyLock::new(Default::default);
    LOADER.lock().unwrap_or_else(|error| error.into_inner())
}

pub(crate) fn enterprise_config() -> Arc<EnterpriseConfig> {
    enterprise_loader().load(&enterprise_config_path(), policy::could_write, crate::env_registry::env_bool("CLAUDE_CODE_REMOTE"))
}

pub fn take_enterprise_arrival() -> Option<&'static str> {
    enterprise_loader().arrival_sentence.take()
}

fn enterprise_held() -> bool {
    enterprise_config().present && policy::holds(&enterprise_config_path())
}

fn enterprise_servers() -> Option<serde_json::Map<String, Value>> {
    if enterprise_held() {
        return None;
    }
    enterprise_config().servers.clone()
}

pub(crate) fn enterprise_note() -> Option<String> {
    let config = enterprise_config();
    if enterprise_held() {
        return Some(format!(
            "{} adds no MCP servers in this session, because the session takes its managed settings from your organization. MCP servers from other sources stay blocked. Servers the session's host provides still load.",
            enterprise_config_path().display()
        ));
    }
    (config.present && config.servers.is_none()).then(|| {
        format!(
            "Enterprise MCP config {} cannot be read or parsed ({}), so it keeps exclusive control: {ENTERPRISE_UNUSABLE}",
            enterprise_config_path().display(),
            config.errors.iter().map(ConfigError::note).collect::<Vec<_>>().join("; ")
        )
    })
}

pub fn enterprise_refusal(extra_configs: &[String], strict: bool) -> Option<&'static str> {
    if !enterprise_config().present || enterprise_note().is_some() {
        return None;
    }
    if strict {
        return Some("You cannot use --strict-mcp-config when an enterprise MCP config is present");
    }
    let configured = extra_configs.iter().filter_map(|spec| read_spec(spec)).any(|value| {
        value.obj_at("mcpServers").is_some_and(|servers| servers.values().any(|cfg| !host_provided(cfg)))
    });
    configured.then_some("You cannot dynamically configure MCP servers when an enterprise MCP config is present")
}

pub fn enterprise_server(name: &str) -> Option<Value> {
    enterprise_servers()?.get(name).cloned()
}

#[derive(Default)]
pub(crate) struct McpjsonChoices {
    enable_all: bool,
    enabled: std::collections::HashSet<String>,
    pub(crate) disabled: std::collections::HashSet<String>,
}

impl McpjsonChoices {
    pub(crate) fn load(cwd: &Path) -> McpjsonChoices {
        let mut sources: Vec<Value> = [
            config::config_dir().join("settings.json"),
            cwd.join(".claude").join("settings.json"),
            config::local_settings_file(cwd),
        ]
        .iter()
        .filter_map(|path| read_json(path))
        .collect();
        if let Some(project) = read_json(&config::global_config_path())
            .and_then(|root| root.get("projects")?.get(config::project_config_key(cwd)).cloned())
        {
            sources.push(project);
        }
        McpjsonChoices::from_sources(&sources)
    }

    fn from_sources(sources: &[Value]) -> McpjsonChoices {
        let mut choices = McpjsonChoices::default();
        for source in sources {
            choices.enable_all |= source.bool_at("enableAllProjectMcpServers") == Some(true);
            for (key, set) in [("enabledMcpjsonServers", &mut choices.enabled), ("disabledMcpjsonServers", &mut choices.disabled)] {
                for name in source.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
                    set.insert(name.to_string());
                }
            }
        }
        choices
    }

    pub(crate) fn approved(&self, name: &str) -> bool {
        self.enable_all || self.enabled.contains(name)
    }
}

pub(crate) fn reset_choices_disclosure(cwd: &Path) -> Vec<String> {
    let names: Vec<String> = project_mcp_json(cwd)
        .and_then(|root| root.obj_at("mcpServers").map(|servers| servers.keys().cloned().collect()))
        .unwrap_or_default();
    let choices = McpjsonChoices::load(cwd);
    let (mut approved, mut rejected, mut pending) = (Vec::new(), Vec::new(), 0);
    for name in names {
        if choices.disabled.contains(&name) {
            rejected.push(name);
        } else if choices.approved(&name) {
            if !disabled_for_project(&name) {
                approved.push(name);
            }
        } else {
            pending += 1;
        }
    }
    let phrase = |servers: &[String], one: &str, many: &str| {
        if servers.len() == 1 {
            format!("1 server ({}) {one}", servers[0])
        } else {
            format!("{} servers ({}) {many}", servers.len(), servers.join(", "))
        }
    };
    let mut lines = Vec::new();
    if !approved.is_empty() {
        lines.push(phrase(
            &approved,
            "is still approved by other settings and will connect automatically without prompting.",
            "are still approved by other settings and will connect automatically without prompting.",
        ));
    }
    if !rejected.is_empty() {
        lines.push(phrase(&rejected, "remains rejected by other settings and will not prompt.", "remain rejected by other settings and will not prompt."));
    }
    if pending > 0 {
        lines.push("You will be prompted for approval next time you start Claude Code.".into());
    }
    lines
}

static HOLD_UNAPPROVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn held_servers() -> &'static Mutex<Vec<(String, ServerConfig)>> {
    static HELD: Mutex<Vec<(String, ServerConfig)>> = Mutex::new(Vec::new());
    &HELD
}

pub fn hold_unapproved_project_servers() {
    HOLD_UNAPPROVED.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub fn held_project_servers() -> Vec<String> {
    held_servers().lock().unwrap().iter().map(|(name, _)| name.clone()).collect()
}

pub fn resolve_held_servers(cwd: &Path, approved: &[String], enable_all: bool) {
    let held = std::mem::take(&mut *held_servers().lock().unwrap());
    let local = config::local_settings(cwd);
    let list = |key: &str| -> Vec<Value> { local.get(key).and_then(Value::as_array).cloned().unwrap_or_default() };
    let mut enabled = list("enabledMcpjsonServers");
    let mut disabled = list("disabledMcpjsonServers");
    for (name, _) in &held {
        let target = if approved.contains(name) { &mut enabled } else { &mut disabled };
        if !target.iter().any(|value| value.as_str() == Some(name)) {
            target.push(Value::String(name.clone()));
        }
    }
    if !enabled.is_empty() {
        config::set_local_path(cwd, &["enabledMcpjsonServers"], Some(Value::Array(enabled)));
    }
    if !disabled.is_empty() {
        config::set_local_path(cwd, &["disabledMcpjsonServers"], Some(Value::Array(disabled)));
    }
    if enable_all {
        config::set_local_path(cwd, &["enableAllProjectMcpServers"], Some(Value::Bool(true)));
    }
    for (name, cfg) in held.into_iter().filter(|(name, _)| approved.contains(name)) {
        {
            let mut order = server_order().lock().unwrap();
            match order.iter_mut().find(|(existing, _)| existing == &name) {
                Some((_, source)) if source == "local" || source == "dynamic" => continue,
                Some((_, source)) => *source = "project".to_string(),
                None => order.push((name.clone(), "project".to_string())),
            }
        }
        mark_status(&name, "pending");
        CONFIGURED_SERVERS.lock().insert(name.clone(), cfg);
        tokio::spawn(async move { let _ = reconnect_server(&name).await; });
    }
}

const CHOICE_KEYS: [&str; 3] = ["enabledMcpjsonServers", "disabledMcpjsonServers", "enableAllProjectMcpServers"];

fn migrate_project_choices(cwd: &Path) {
    let key = config::project_config_key(cwd);
    let Some(project) = read_json(&config::global_config_path())
        .and_then(|root| root.get("projects")?.get(&key).cloned())
    else {
        return;
    };
    // New project entries include empty choice arrays. They aren't decisions
    // and must not create .claude/settings.local.json on first launch.
    let migrate = |name: &str| {
        if name == CHOICE_KEYS[2] {
            project.get(name).is_some_and(Value::is_boolean)
        } else {
            project.get(name).and_then(Value::as_array).is_some_and(|items| !items.is_empty())
        }
    };
    if !CHOICE_KEYS.iter().any(|name| migrate(name)) {
        return;
    }
    let local = config::local_settings(cwd);
    let mut edits: Vec<(&str, Value)> = Vec::new();
    for name in &CHOICE_KEYS[..2] {
        if !migrate(name) {
            continue;
        }
        let moved = project[*name].as_array().unwrap();
        let mut merged = local.get(*name).and_then(Value::as_array).cloned().unwrap_or_default();
        for value in moved {
            if !merged.contains(value) {
                merged.push(value.clone());
            }
        }
        edits.push((*name, Value::Array(merged)));
    }
    if project.bool_at(CHOICE_KEYS[2]) == Some(true) {
        edits.push((CHOICE_KEYS[2], Value::Bool(true)));
    }
    if !edits.is_empty() {
        let written = config::transact_local_settings(cwd, |object| {
            for (index, (name, value)) in edits.into_iter().enumerate() {
                if index > 0 {
                    let written = serde_json::to_string_pretty(&crate::editor_edits::js_numbers(&Value::Object(std::mem::take(object))))?;
                    if let Value::Object(read) = serde_json::from_str(&written)? {
                        *object = crate::managed_settings::settings_for_write(read);
                    }
                }
                config::set_path_in(object, &[name], Some(value));
            }
            Ok(())
        });
        if written.is_err() {
            return;
        }
    }
    let _ = config::transact_global_raw(|root| {
        if let Some(entry) = root
            .get_mut("projects")
            .and_then(Value::as_object_mut)
            .and_then(|projects| projects.get_mut(&key))
            .and_then(Value::as_object_mut)
        {
            for name in CHOICE_KEYS.into_iter().filter(|name| migrate(name)) {
                entry.shift_remove(name);
            }
        }
        Ok(())
    });
}

pub fn load_servers(cwd: &Path, extra_configs: &[String]) -> BTreeMap<String, ServerConfig> {
    load_inner(cwd, extra_configs).servers
}

static STRICT_CONFIG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_strict_config(on: bool) {
    STRICT_CONFIG.store(on, std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn strict_config() -> bool {
    STRICT_CONFIG.load(std::sync::atomic::Ordering::SeqCst)
}

static STARTUP_LOAD: parking_lot::Mutex<Option<(PathBuf, Vec<String>)>> = parking_lot::Mutex::new(None);

pub fn load_servers_tracked(cwd: &Path, extra_configs: &[String]) -> LoadedServers {
    migrate_project_choices(cwd);
    let mut loaded = load_inner(cwd, extra_configs);
    if !loaded.servers.contains_key(COMPUTER_USE) {
        if let Some(config) = policy::computer_use::local_config() {
            loaded.order.push((COMPUTER_USE.into(), "dynamic".into()));
            loaded.servers.insert(COMPUTER_USE.into(), config);
        }
    }
    config_entries::record_skipped(&loaded.servers, std::mem::take(&mut loaded.skipped));
    *STARTUP_LOAD.lock() = Some((cwd.to_path_buf(), extra_configs.to_vec()));
    if !crate::transcript::interactive() {
        let servers = |names: &[String]| if names.len() == 1 { "server" } else { "servers" };
        use std::io::IsTerminal;
        let terminal = std::io::stderr().is_terminal();
        if !loaded.dropped_dynamic.is_empty() && (terminal || crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")) {
            eprintln!(
                "Warning: the enterprise MCP config (managed-mcp.json) keeps exclusive control over MCP servers; ignoring {} dynamically configured MCP {}: {}",
                loaded.dropped_dynamic.len(),
                servers(&loaded.dropped_dynamic),
                loaded.dropped_dynamic.join(", ")
            );
        }
        if !loaded.blocked_dynamic.is_empty() {
            eprintln!("Warning: MCP {} blocked by enterprise policy: {}", servers(&loaded.blocked_dynamic), loaded.blocked_dynamic.join(", "));
        }
        if let Some(note) = enterprise_note().filter(|_| terminal) {
            eprintln!("Warning: {note}");
        }
        if !loaded.blocked_agent.is_empty() {
            eprintln!("Warning: agent frontmatter MCP {} blocked by enterprise policy: {}", servers(&loaded.blocked_agent), loaded.blocked_agent.join(", "));
        }
    }
    *server_order().lock().unwrap() = loaded.order.clone();
    let mut statuses = status_map().lock().unwrap();
    for (name, _) in &loaded.order {
        statuses.entry(name.clone()).or_insert_with(|| {
            let status = if disabled_for_project(name) { "disabled" } else { "pending" };
            (status.to_string(), false, None)
        });
    }
    for (_, failed, _) in statuses.values_mut() {
        *failed = false;
    }
    loaded
}

fn status_map() -> &'static Mutex<BTreeMap<String, (String, bool, Option<String>)>> {
    static MAP: LazyLock<Mutex<BTreeMap<String, (String, bool, Option<String>)>>> = LazyLock::new(Default::default);
    &MAP
}
static STARTUP_SETTLED: LazyLock<tokio::sync::watch::Sender<()>> =
    LazyLock::new(|| tokio::sync::watch::channel(()).0);

pub(crate) fn startup_updates() -> tokio::sync::watch::Receiver<()> {
    STARTUP_SETTLED.subscribe()
}

static STARTUP_STATUSES: OnceLock<BTreeMap<String, &'static str>> = OnceLock::new();
static CLAUDEAI_SESSION_ID: OnceLock<String> = OnceLock::new();
static CLAUDEAI_MOUNTED: Mutex<BTreeMap<String, &'static str>> = Mutex::new(BTreeMap::new());
static DISCOVERY_PUBLICATION: Mutex<()> = Mutex::new(());

static CONTEXT_SCHEMA_REVISION: LazyLock<tokio::sync::watch::Sender<u64>> =
    LazyLock::new(|| tokio::sync::watch::channel(0).0);

fn context_schema_changed() {
    CONTEXT_SCHEMA_REVISION.send_modify(|revision| *revision = revision.wrapping_add(1));
}

#[derive(Clone)]
pub(crate) struct ContextMcpTool {
    pub server: String,
    pub generation: u64,
    pub definition: ToolDef,
    pub always_load: bool,
}

#[derive(Clone)]
pub(crate) struct ContextSchemaSnapshot {
    pub tools: Arc<[ContextMcpTool]>,
    pub instructions: BTreeMap<String, String>,
    revision: u64,
    changes: tokio::sync::watch::Receiver<u64>,
    #[cfg(test)]
    test_authority: Option<ContextSchemaTestAuthority>,
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ContextSchemaTestAuthority {
    inner: Arc<ContextSchemaTestAuthorityInner>,
}

#[cfg(test)]
struct ContextSchemaTestAuthorityInner {
    publication: parking_lot::Mutex<()>,
    revision: tokio::sync::watch::Sender<u64>,
}

#[cfg(test)]
impl ContextSchemaTestAuthority {
    pub(crate) fn invalidate(&self) {
        let _publication = self.inner.publication.lock();
        self.inner.revision.send_modify(|revision| *revision = revision.wrapping_add(1));
    }
}

#[derive(Debug)]
pub(crate) struct ContextSnapshotChanged;

pub(crate) fn context_schema_snapshot() -> ContextSchemaSnapshot {
    let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
    let changes = CONTEXT_SCHEMA_REVISION.subscribe();
    let revision = *changes.borrow();
    let registered = tool_map().lock().unwrap();
    let generations = registration_generations().lock();
    let definitions = def_registry().lock().unwrap();
    let inline = always_load().lock().unwrap();
    let mut tools: Vec<_> = registered.iter().filter_map(|(name, (server, _))| {
        if tool_denied(name) {
            return None;
        }
        let generation = *generations.get(name)?;
        let state = lifecycle_state(server);
        let current = *state.borrow();
        if !current.enabled || current.generation != generation {
            return None;
        }
        Some(ContextMcpTool {
            server: server.clone(),
            generation,
            definition: definitions.get(name)?.clone(),
            always_load: inline.contains(name),
        })
    }).collect();
    tools.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
    ContextSchemaSnapshot {
        tools: tools.into(),
        instructions: server_instructions(),
        revision,
        changes,
        #[cfg(test)]
        test_authority: None,
    }
}

impl ContextSchemaSnapshot {
    #[cfg(test)]
    pub(crate) fn isolated() -> (Self, ContextSchemaTestAuthority) {
        let (revision, changes) = tokio::sync::watch::channel(0);
        let authority = ContextSchemaTestAuthority {
            inner: Arc::new(ContextSchemaTestAuthorityInner {
                publication: parking_lot::Mutex::new(()),
                revision,
            }),
        };
        let snapshot = Self {
            tools: Arc::from([]),
            instructions: BTreeMap::new(),
            revision: 0,
            changes,
            test_authority: Some(authority.clone()),
        };
        (snapshot, authority)
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) fn is_current(&self) -> bool {
        #[cfg(test)]
        if let Some(authority) = &self.test_authority {
            let _publication = authority.inner.publication.lock();
            return *authority.inner.revision.borrow() == self.revision;
        }
        let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
        *CONTEXT_SCHEMA_REVISION.borrow() == self.revision
    }

    pub(crate) async fn changed(&mut self) {
        if !self.is_current() {
            return;
        }
        let _ = self.changes.changed().await;
    }

    pub(crate) fn poll_if_current<T>(
        &self,
        poll: impl FnOnce() -> std::task::Poll<T>,
    ) -> std::task::Poll<Result<T, ContextSnapshotChanged>> {
        #[cfg(test)]
        if let Some(authority) = &self.test_authority {
            let _publication = authority.inner.publication.lock();
            if *authority.inner.revision.borrow() != self.revision {
                return std::task::Poll::Ready(Err(ContextSnapshotChanged));
            }
            return poll().map(Ok);
        }
        let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
        if *CONTEXT_SCHEMA_REVISION.borrow() != self.revision {
            return std::task::Poll::Ready(Err(ContextSnapshotChanged));
        }
        poll().map(Ok)
    }
}

pub struct DiscoverySnapshot {
    pub names: Vec<String>,
    pub instructions: BTreeMap<String, String>,
}

pub fn discovery_snapshot() -> DiscoverySnapshot {
    let _guard = match DISCOVERY_PUBLICATION.lock() {
        Ok(guard) => guard,
        Err(error) => error.into_inner(),
    };
    DiscoverySnapshot {
        names: tool_names_in_server_order(),
        instructions: server_instructions(),
    }
}

#[derive(Default)]
pub struct Announcements {
    pub initialized: bool,
    pub names: std::collections::HashSet<String>,
    pub instructions: BTreeMap<String, String>,
    pub withdrawn: std::collections::HashSet<String>,
    pub retracted: std::collections::BTreeSet<String>,
}

fn server_order() -> &'static Mutex<Vec<(String, String)>> {
    static ORDER: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();
    ORDER.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn mark_status(name: &str, status: &str) {
    status_map().lock().unwrap()
        .insert(name.to_string(), (status.to_string(), false, None));
}

const COMPUTER_USE: &str = "computer-use";

fn toggle_project() -> String {
    let cwd = STARTUP_LOAD.lock().as_ref().map(|(cwd, _)| cwd.clone())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_default();
    config::project_config_key(&cwd)
}

fn toggle_list(project: Option<&Value>, key: &str) -> Vec<String> {
    project.and_then(|project| project.get(key)).and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

pub fn disabled_for_project(name: &str) -> bool {
    let root = config::read_global_root();
    let project = root.get("projects").and_then(|projects| projects.get(toggle_project()));
    if name == COMPUTER_USE {
        return policy::computer_use::opted_out(&root)
            || !toggle_list(project, "enabledMcpServers").iter().any(|entry| entry == name);
    }
    toggle_list(project, "disabledMcpServers").iter().any(|entry| entry == name)
}

fn persist_toggle(name: &str, enabled: bool) {
    let key = toggle_project();
    let (list, listed) = if name == COMPUTER_USE { ("enabledMcpServers", enabled) } else { ("disabledMcpServers", !enabled) };
    let root = config::read_global_root();
    let current = root.get("projects").and_then(|projects| projects.get(&key)).and_then(|project| project.get(list));
    let names = toggle_list(root.get("projects").and_then(|projects| projects.get(&key)), list);
    if names.iter().any(|entry| entry == name) == listed && current.is_none_or(Value::is_array) {
        return;
    }
    let names: Vec<Value> = if listed {
        names.into_iter().chain(std::iter::once(name.to_string())).map(Value::String).collect()
    } else {
        names.into_iter().filter(|entry| entry != name).map(Value::String).collect()
    };
    let _ = config::transact_global(|root| {
        if let Some(object) = root.as_object_mut() {
            config::project_entry(object, &key).insert(list.to_string(), Value::Array(names));
        }
        Ok(())
    });
}

const UNCONFIGURED: &str = "UNCONFIGURED";
const NO_URL: &str = "No URL configured for this server";

pub fn unconfigured(name: &str) -> bool {
    status_of(name).as_deref() == Some("failed")
        && FAILURE_DETAILS.lock().get(name).and_then(|(code, _)| code.as_deref()) == Some(UNCONFIGURED)
}

fn publish_unconfigured(server: &str, generation: u64) {
    let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
    if !generation_is_current(server, generation) {
        return;
    }
    status_map().lock().unwrap().insert(server.to_string(), ("failed".to_string(), false, Some(NO_URL.to_string())));
    FAILURE_DETAILS.lock().insert(server.to_string(), (Some(UNCONFIGURED.to_string()), Some(NO_URL.to_string())));
}

fn mark_discovered(name: &str, tools_fetch_failed: bool) {
    status_map().lock().unwrap()
        .insert(name.to_string(), ("connected".to_string(), tools_fetch_failed, None));
    CONNECTED_THIS_SESSION.lock().insert(name.to_string());
}

static CONNECTED_THIS_SESSION: LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> = LazyLock::new(Default::default);

pub fn init_servers() -> Vec<Value> {
    let order = server_order().lock().unwrap().clone();
    let statuses = status_map().lock().unwrap();
    order
        .into_iter()
        .map(|(name, source)| {
            let mounted = CLAUDEAI_MOUNTED.lock().ok().and_then(|mounted| mounted.get(&name).copied());
            let status = STARTUP_STATUSES.get().and_then(|snapshot| snapshot.get(&name).copied())
                .or(mounted)
                .map(str::to_string)
                .or_else(|| statuses.get(&name).map(|(status, _, _)| status.clone()))
                .unwrap_or_else(|| "pending".to_string());
            let status = if status == "cached" { "pending".to_string() } else { status };
            json!({ "name": name, "status": status, "source": source })
        })
        .collect()
}

pub fn status_rows() -> Vec<Value> {
    let order = server_order().lock().unwrap_or_else(|error| error.into_inner()).clone();
    let statuses = status_map().lock().unwrap_or_else(|error| error.into_inner()).clone();
    let configs = CONFIGURED_SERVERS.lock().clone();
    let infos = server_info_map().lock().unwrap_or_else(|error| error.into_inner()).clone();
    let experimental = EXPERIMENTAL.lock().clone();
    let failures = FAILURE_DETAILS.lock().clone();
    let last_errors = LAST_ERROR.lock().clone();
    let ever_connected = config::read_global_root().array_at("claudeAiMcpEverConnected")
        .map(|names| names.iter().filter_map(Value::as_str).map(str::to_string).collect::<std::collections::HashSet<_>>())
        .unwrap_or_default();
    let connected_here = CONNECTED_THIS_SESSION.lock().clone();
    order
        .into_iter()
        .map(|(name, source)| {
            let mounted = CLAUDEAI_MOUNTED.lock().ok().and_then(|mounted| mounted.get(&name).copied());
            let status = statuses.get(&name).map(|(status, _, _)| status.clone())
                .or_else(|| mounted.map(str::to_string))
                .unwrap_or_else(|| "pending".to_string());
            let status = if status == "cached" { "pending".to_string() } else { status };
            let config = configs.get(&name);
            let transport = config.map_or_else(|| "stdio".to_string(), ServerConfig::transport_name);
            let mut row = serde_json::Map::new();
            row.insert("name".into(), json!(name));
            row.insert("status".into(), json!(status));
            if status == "connected" {
                if let Some(info) = infos.get(&name) {
                    row.insert("serverInfo".into(), info.clone());
                }
            }
            // A host server that failed to connect is a bare row of the
            // default `user` scope, with no error to report.
            let host_failure = transport == "sdk" && status == "failed";
            if status == "failed" && !host_failure {
                let (code, error) = failures.get(&name).cloned().unwrap_or_default();
                let issue = statuses.get(&name).and_then(|(_, _, issue)| issue.clone());
                let last = last_errors.get(&name);
                if let Some(error) = error.or(issue).or_else(|| last.map(|(_, text)| text.clone())) {
                    row.insert("error".into(), json!(error));
                }
                if let Some(code) = code.or_else(|| last.and_then(|(code, _)| code.map(str::to_string))) {
                    row.insert("error_code".into(), json!(code));
                }
            }
            if let Some(config) = config {
                match transport.as_str() {
                    "http" | "sse" | "streamable-http" => {
                        let mut shown = serde_json::Map::new();
                        shown.insert("type".into(), json!(transport));
                        if let Some(url) = config.url.as_deref() {
                            shown.insert("url".into(), json!(status_url(url)));
                        }
                        row.insert("config".into(), Value::Object(shown));
                    }
                    "claudeai-proxy" => {
                        row.insert("config".into(), json!({
                            "type": "claudeai-proxy",
                            "url": config.url.as_deref().map(safe_http_endpoint).unwrap_or_default(),
                            "id": config.extra.get("id").cloned().unwrap_or(Value::Null),
                        }));
                    }
                    "stdio" => {
                        let mut shown = serde_json::Map::new();
                        shown.insert("type".into(), json!("stdio"));
                        if let Some(command) = &config.command {
                            shown.insert("command".into(), json!(command));
                            shown.insert("args".into(), json!(config.args));
                        }
                        row.insert("config".into(), Value::Object(shown));
                    }
                    _ => {}
                }
            }
            row.insert("transport".into(), json!(transport));
            if let Some(config) = config {
                let never_connected = matches!(status.as_str(), "needs-auth" | "disabled")
                    && transport == "claudeai-proxy"
                    && source == "claudeai"
                    && config.extra.str_at("ineligibleReason") == Some("never_connected_no_auto_connect")
                    && !connected_here.contains(&name)
                    && !ever_connected.contains(&name);
                if never_connected {
                    row.insert("neverConnected".into(), json!(true));
                }
                if session_proxied(&name, &source, config) {
                    row.insert("sessionProxied".into(), json!(true));
                    let service = source == "dynamic"
                        && matches!(transport.as_str(), "http" | "sse")
                        && config.url.as_deref().and_then(|url| reqwest::Url::parse(url).ok()).is_some_and(|url| policy::cloud_service_provided(&url));
                    if service {
                        row.insert("cloudServiceProvided".into(), json!(true));
                    }
                } else if let Some(host) = url_host(&transport, &source, config) {
                    row.insert("urlHost".into(), json!(host));
                }
            }
            row.insert("scope".into(), json!(if host_failure { "user" } else { source.as_str() }));
            row.insert("source".into(), json!(if transport == "sdk" { "sdk" } else { source.as_str() }));
            if status == "connected" {
                let tools: Vec<Value> = server_tools(&name).iter().map(|tool| {
                    let hint = |key: &str| tool.annotations.get(key).and_then(Value::as_bool).filter(|set| *set);
                    let mut annotations = serde_json::Map::new();
                    for (key, hint_key) in [("readOnly", "readOnlyHint"), ("destructive", "destructiveHint"), ("openWorld", "openWorldHint")] {
                        if let Some(set) = hint(hint_key) {
                            annotations.insert(key.into(), json!(set));
                        }
                    }
                    let mut entry = json!({ "name": tool.name, "annotations": annotations });
                    if let Some(meta) = TOOL_UI_META.lock().get(&tool.full_name) {
                        entry["_meta"] = meta.clone();
                    }
                    entry
                }).collect();
                row.insert("tools".into(), Value::Array(tools));
                if let Some(experimental) = experimental.get(&name) {
                    row.insert("capabilities".into(), json!({ "experimental": experimental }));
                }
            }
            Value::Object(row)
        })
        .collect()
}

static LAST_ERROR: LazyLock<parking_lot::Mutex<BTreeMap<String, (Option<&'static str>, String)>>> = LazyLock::new(Default::default);

fn status_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => safe_http_endpoint(url),
    }
}

fn session_proxied(name: &str, source: &str, config: &ServerConfig) -> bool {
    if policy::cloud_service_server(name, config) {
        return true;
    }
    config.transport_name() == "claudeai-proxy" && (source == "claudeai" || source == "dynamic" && config.plugin_source.is_none())
}

fn url_host(transport: &str, source: &str, config: &ServerConfig) -> Option<String> {
    if !matches!(transport, "http" | "sse") || !matches!(source, "enterprise" | "managed" | "local" | "user" | "project") {
        return None;
    }
    let url = config.url.as_deref()?;
    let after_scheme = url.find("://").map_or(url, |at| &url[at + 3..]);
    let authority = &after_scheme[..after_scheme.find(['/', '?', '#', '\\']).unwrap_or(after_scheme.len())];
    if authority.contains("${") {
        return None;
    }
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str().filter(|host| !host.is_empty())?;
    Some(match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

static EXPERIMENTAL: LazyLock<parking_lot::Mutex<BTreeMap<String, Value>>> = LazyLock::new(Default::default);

static OFFERS_TOOLS: LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> = LazyLock::new(Default::default);

pub fn offers_tools(server: &str) -> bool {
    OFFERS_TOOLS.lock().contains(server)
}

pub fn note_server_info_name(server: &str) -> Option<String> {
    let config = CONFIGURED_SERVERS.lock().get(server).cloned()?;
    let host_registered = config.transport_name() == "sdk"
        && config.extra.str_at("scope") != Some("project")
        && config.extra.get("relayed") != Some(&Value::Bool(true))
        && config.plugin_source.is_none()
        && !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
        && crate::api::desktop_entrypoint();
    let claimed = EXPERIMENTAL.lock().get(server).and_then(|experimental| experimental.get("anthropic/claudeAiConnector")?.get("serverId")?.as_str().map(|id| id == server)) == Some(true);
    let connector_id = config.extra.str_at("connectorId").unwrap_or(server);
    if !(host_registered && claimed && connector_id == server) {
        return None;
    }
    let name = server_info_map().lock().unwrap().get(server)?.get("name")?.as_str()?.to_string();
    let key = sanitize(&format!("claude_ai_{name}"));
    (!name.is_empty() && key.starts_with("claude_ai_") && key.chars().count() <= 128).then_some(name)
}

#[derive(Clone, Debug)]
pub struct UiServer {
    pub name: String,
    pub source: String,
    pub status: String,
    pub fetch_failed: bool,
}

pub fn ui_servers() -> Vec<UiServer> {
    let order = server_order().lock().unwrap().clone();
    let statuses = status_map().lock().unwrap();
    project_ui_servers(order, &statuses)
}

fn project_ui_servers(mut order: Vec<(String, String)>, statuses: &BTreeMap<String, (String, bool, Option<String>)>) -> Vec<UiServer> {
    let rank = |source: &str| match source {
        "project" => 0,
        "local" => 1,
        "user" => 2,
        "enterprise" => 3,
        "managed" => 4,
        "agent" => 5,
        "claudeai" => 6,
        "plugin" => 7,
        _ => 8,
    };
    order.sort_by(|(a, a_source), (b, b_source)| {
        rank(a_source).cmp(&rank(b_source)).then_with(|| a.to_lowercase().cmp(&b.to_lowercase())).then_with(|| a.cmp(b))
    });
    order.into_iter().map(|(name, source)| {
        let (status, fetch_failed) = statuses.get(&name)
            .map(|(status, failed, _)| (status.clone(), *failed))
            .unwrap_or_else(|| ("pending".to_string(), false));
        UiServer { name, source, status, fetch_failed }
    }).collect()
}

pub struct ServerDetail {
    pub config_location: String,
    pub tool_count: usize,
    pub url: Option<String>,
    pub command: Option<String>,
    pub auth: Option<bool>,
    pub issue: Option<String>,
    pub server_message: Option<String>,
    pub managed: bool,
}

pub fn server_detail(cwd: &Path, server: &str) -> ServerDetail {
    let source = server_order().lock().unwrap().iter()
        .find(|(name, _)| name == server).map(|(_, source)| source.clone());
    let config_location = ui_config_location(cwd, source.as_deref());
    let tool_count = SERVER_TOOLS.lock().by_server.get(server).map_or(0, |tools| {
        tools.iter().filter(|tool| !tool_denied(&tool.full_name)).count()
    });
    let authored = authored_entry(cwd, server, source.as_deref());
    let (url, command, remote) = CONFIGURED_SERVERS.lock().get(server).map(|config| {
        let remote = matches!(config.transport_name().as_str(), "http" | "streamable-http" | "sse");
        if remote {
            let url = authored.as_ref().and_then(|entry| entry.get("url")?.as_str().map(str::to_string))
                .or_else(|| config.url.as_deref().map(safe_http_endpoint));
            (url, None, true)
        } else {
            (None, authored.as_ref().and_then(authored_command), false)
        }
    }).unwrap_or((None, None, false));
    let statuses = status_map().lock().unwrap();
    let status = statuses.get(server);
    let issue = status.and_then(|(_, _, issue)| issue.clone());
    let auth = remote.then(|| status.is_some_and(|(status, _, _)| status == "connected") && tool_count > 0);
    let server_message = status.filter(|(status, _, _)| status == "needs-auth")
        .and_then(|_| SERVER_MESSAGES.lock().get(server).cloned());
    drop(statuses);
    let managed = enterprise_managed(server);
    ServerDetail { config_location, tool_count, url, command, auth, issue, server_message, managed }
}

pub fn enterprise_managed(server: &str) -> bool {
    let from_claudeai = server_order().lock().unwrap().iter().any(|(name, source)| name == server && source == "claudeai");
    from_claudeai && CONFIGURED_SERVERS.lock().get(server).is_some_and(|config| {
        config.transport_name() == "claudeai-proxy" && config.extra.bool_at("enterpriseManaged") == Some(true)
    })
}

fn authored_entry(cwd: &Path, server: &str, source: Option<&str>) -> Option<Value> {
    let entry = match source? {
        "user" => read_json(&config::global_config_path())?.get("mcpServers")?.get(server)?.clone(),
        "local" => read_json(&config::global_config_path())?
            .get("projects")?
            .get(config::project_config_key(cwd))?
            .get("mcpServers")?
            .get(server)?
            .clone(),
        "project" => project_mcp_json(cwd)?.get("mcpServers")?.get(server)?.clone(),
        _ => return None,
    };
    Some(entry)
}

fn authored_command(entry: &Value) -> Option<String> {
    if entry.str_at("type").is_some_and(|kind| kind != "stdio") {
        return None;
    }
    let command = entry.get("command")?.as_str()?;
    let mut parts = vec![command.to_string()];
    parts.extend(entry.array_at("args").into_iter().flatten().filter_map(Value::as_str).map(str::to_string));
    static REFERENCE: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}").expect("static regex"));
    Some(REFERENCE.replace_all(&parts.join(" "), "$${$1}").into_owned())
}

pub fn safe_http_endpoint(endpoint: &str) -> String {
    let Ok(url) = reqwest::Url::parse(endpoint) else { return "<invalid URL>".to_string() };
    if !matches!(url.scheme(), "http" | "https") {
        return "<invalid URL>".to_string();
    }
    let origin = url.origin().ascii_serialization();
    if url.path().is_empty() || url.path() == "/" {
        format!("{origin}/")
    } else {
        format!("{origin}/…")
    }
}

fn ui_config_location(cwd: &Path, source: Option<&str>) -> String {
    match source {
        Some("dynamic") => "Dynamically configured".to_string(),
        Some("local") => format!("{} [project: {}]", scope_file(cwd, "local").display(), cwd.display()),
        Some(scope @ ("user" | "project")) => scope_file(cwd, scope).display().to_string(),
        Some("plugin") => "Plugin configuration".to_string(),
        Some("enterprise") => enterprise_config_path().display().to_string(),
        Some("managed") => "managed settings (managedMcpServers)".to_string(),
        Some("claudeai") => "Claude.ai".to_string(),
        _ => "Session configuration".to_string(),
    }
}

#[derive(Clone, Debug)]
pub struct ServerToolDetail {
    pub name: String,
    pub full_name: String,
    pub description: String,
    pub input_schema: Value,
    pub annotations: Value,
}

#[derive(Default)]
struct ServerTools {
    by_server: BTreeMap<String, Arc<[ServerToolDetail]>>,
    // Count positive rows, not servers: even two tools on one server can sanitize to the same name.
    read_only: std::collections::HashMap<String, usize>,
}

impl ServerTools {
    fn read_only_hint(&self, full_name: &str) -> bool {
        self.read_only.contains_key(full_name)
    }

    fn positive_names(tools: &[ServerToolDetail]) -> impl Iterator<Item = &str> {
        tools.iter().filter(|tool| tool.annotations.bool_at("readOnlyHint") == Some(true))
            .map(|tool| tool.full_name.as_str())
    }

    fn replace(&mut self, server: &str, tools: Arc<[ServerToolDetail]>) {
        // Add first so unchanged names keep their allocated keys on refresh.
        for name in Self::positive_names(&tools) {
            if let Some(count) = self.read_only.get_mut(name) {
                *count += 1;
            } else {
                self.read_only.insert(name.to_owned(), 1);
            }
        }
        if let Some(current) = self.by_server.get_mut(server) {
            let old = std::mem::replace(current, tools);
            self.retire(&old);
        } else {
            self.by_server.insert(server.to_owned(), tools);
        }
    }

    fn retire(&mut self, tools: &[ServerToolDetail]) {
        for name in Self::positive_names(tools) {
            let count = self.read_only.get_mut(name).expect("indexed read-only hint");
            *count -= 1;
            if *count == 0 {
                self.read_only.remove(name);
            }
        }
    }

    fn remove(&mut self, server: &str) {
        if let Some(old) = self.by_server.remove(server) {
            self.retire(&old);
        }
    }

    fn prune(&mut self, server: &str, remove: impl Fn(&ServerToolDetail) -> bool) {
        let Some(tools) = self.by_server.get(server) else { return };
        if tools.iter().any(&remove) {
            let kept = tools.iter().filter(|tool| !remove(tool)).cloned().collect();
            self.replace(server, kept);
        }
    }
}

static SERVER_TOOLS: LazyLock<parking_lot::Mutex<ServerTools>> = LazyLock::new(Default::default);

pub fn tool_read_only_hint(full_name: &str) -> bool {
    SERVER_TOOLS.lock().read_only_hint(full_name)
}

#[cfg(test)]
mod read_only_hint_tests {
    use super::*;

    fn detail(name: &str, hint: Value) -> ServerToolDetail {
        ServerToolDetail {
            name: name.into(),
            full_name: format!("mcp__a_b__{}", name.replace('.', "_")),
            description: String::new(),
            input_schema: Value::Null,
            annotations: json!({"readOnlyHint": hint}),
        }
    }

    #[test]
    fn collisions_survive_refresh_until_the_last_positive_is_removed() {
        let mut tools = ServerTools::default();
        let full = "mcp__a_b__list";
        tools.replace("a.b", Arc::from([detail("list", json!(true))]));
        tools.replace("a_b", Arc::from([detail("list", json!(true))]));
        tools.replace("a.b", Arc::from([detail("list", json!(false))]));
        assert!(tools.read_only_hint(full));
        tools.remove("a_b");
        assert!(!tools.read_only_hint(full));
        tools.replace("a.b", Arc::from([detail("list", json!(true))]));
        assert!(tools.read_only_hint(full));
        tools.replace("a.b", Arc::from([detail("list", json!(false))]));
        assert!(!tools.read_only_hint(full));
    }

    #[test]
    fn pruning_colliding_rows_preserves_only_remaining_positive_hints() {
        let mut tools = ServerTools::default();
        let full = "mcp__a_b__list_all";
        tools.replace("a.b", Arc::from([
            detail("list.all", json!(true)),
            detail("list_all", json!(true)),
            detail("keep", json!(true)),
        ]));
        tools.replace("a_b", Arc::from([detail("list_all", json!("true"))]));
        tools.prune("a.b", |tool| tool.name == "list.all");
        assert!(tools.read_only_hint(full));
        tools.prune("a.b", |tool| tool.full_name == full);
        assert!(!tools.read_only_hint(full));
        assert!(tools.read_only_hint("mcp__a_b__keep"));
    }
}

pub fn server_tools(server: &str) -> Arc<[ServerToolDetail]> {
    static EMPTY: LazyLock<Arc<[ServerToolDetail]>> = LazyLock::new(|| Arc::from([]));
    let tools = SERVER_TOOLS.lock().by_server.get(server).unwrap_or(&EMPTY).clone();
    if tools.iter().any(|tool| tool_denied(&tool.full_name)) {
        tools.iter().filter(|tool| !tool_denied(&tool.full_name)).cloned().collect()
    } else {
        tools
    }
}

static CONFIGURED_SERVERS: LazyLock<parking_lot::Mutex<BTreeMap<String, ServerConfig>>> =
    LazyLock::new(Default::default);

fn lifecycle_lock(server: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: LazyLock<parking_lot::Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>> =
        LazyLock::new(Default::default);
    LOCKS.lock().entry(server.to_string()).or_default().clone()
}

#[derive(Clone, Copy)]
struct LifecycleState {
    generation: u64,
    enabled: bool,
}

fn lifecycle_state(server: &str) -> tokio::sync::watch::Sender<LifecycleState> {
    static STATES: LazyLock<parking_lot::Mutex<BTreeMap<String, tokio::sync::watch::Sender<LifecycleState>>>> =
        LazyLock::new(Default::default);
    STATES.lock().entry(server.to_string()).or_insert_with(|| {
        tokio::sync::watch::channel(LifecycleState { generation: 0, enabled: true }).0
    }).clone()
}

fn generation_is_current(server: &str, generation: u64) -> bool {
    let state = lifecycle_state(server);
    let current = *state.borrow();
    current.enabled && current.generation == generation
}

fn publish_context_locked(
    server: &str,
    generation: u64,
    init: Option<Value>,
    tools: Option<Vec<Value>>,
) -> Option<Vec<ToolDef>> {
    if !generation_is_current(server, generation) {
        return None;
    }
    if let Some(init) = init {
        record_instructions(server, &init);
    }
    let defs = tools.map(|tools| register_tools(server, tools, generation)).unwrap_or_default();
    context_schema_changed();
    Some(defs)
}

fn transition_server(server: &str, enabled: bool) -> (tokio::sync::watch::Receiver<LifecycleState>, u64) {
    let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
    let state = lifecycle_state(server);
    let mut generation = 0;
    state.send_modify(|value| {
        value.generation = value.generation.wrapping_add(1);
        value.enabled = enabled;
        generation = value.generation;
    });
    if let Some((_, _, issue)) = status_map().lock().unwrap().get_mut(server) {
        *issue = None;
    }
    instructions_map().lock().unwrap().remove(server);
    context_schema_changed();
    (state.subscribe(), generation)
}

fn registration_generations() -> &'static parking_lot::Mutex<BTreeMap<String, u64>> {
    static GENERATIONS: LazyLock<parking_lot::Mutex<BTreeMap<String, u64>>> = LazyLock::new(Default::default);
    &GENERATIONS
}

pub async fn enable_server(server: &str) -> Result<(), String> {
    if server == COMPUTER_USE && server_config(server).is_some_and(|cfg| policy::computer_use::local(&cfg)) {
        policy::computer_use::confirm_enable().await.map_err(|error| error.to_string())?;
    }
    persist_toggle(server, true);
    reconnect_server(server).await
}

pub async fn reconnect_server(server: &str) -> Result<(), String> {
    let config = CONFIGURED_SERVERS.lock().get(server).cloned()
        .ok_or_else(|| format!("No configuration for MCP server {server}"))?;
    if let Some(refusal) = refusal(server, &config) {
        return Err(policy::reconnect_refusal(refusal, server, &config, scope_of(server)));
    }
    let (mut state, generation) = transition_server(server, true);
    let lock = lifecycle_lock(server);
    let _guard = lock.lock().await;
    if state.borrow().generation != generation {
        return Err(format!("MCP server {server} connection superseded"));
    }
    drop_server_inner(server).await;
    // A quick automatic attempt names itself on the `/mcp` row.
    match RECONNECT_ATTEMPT.lock().get(server).copied() {
        Some(attempt) => mark_reconnecting(server, attempt),
        None => mark_status(server, "pending"),
    }
    server_cache().lock().unwrap().insert(server.to_string(), config.clone());
    tokio::select! {
        _ = state.changed() => return Err(format!("MCP server {server} connection superseded")),
        _ = connect_server_inner(server.to_string(), config, generation, None) => {}
    }
    match status_map().lock().unwrap().get(server).map(|(status, _, _)| status.as_str()) {
        Some("connected") => Ok(()),
        Some("needs-auth") => Err(format!("{server} needs authentication")),
        _ => Err(format!("Failed to reconnect to {server}")),
    }
}

pub async fn disable_server(server: &str) {
    if server == COMPUTER_USE && server_config(server).is_some_and(|cfg| policy::computer_use::local(&cfg)) {
        policy::computer_use::disable();
    }
    persist_toggle(server, false);
    let (state, generation) = transition_server(server, false);
    let lock = lifecycle_lock(server);
    let _guard = lock.lock().await;
    if state.borrow().generation != generation {
        return;
    }
    drop_server_inner(server).await;
    mark_status(server, "disabled");
    let config = CONFIGURED_SERVERS.lock().get(server).cloned();
    if let Some(config) = config {
        discovery_cache::drop_entry(server, &config).await;
    }
}

pub fn servers_with_status(wanted: &str) -> Vec<String> {
    let stubbed: std::collections::HashSet<String> = if wanted == "needs-auth" {
        let stubs = auth_stubs().lock().clone();
        let tools = tool_map().lock().unwrap();
        stubs.iter().filter(|name| !tool_denied(name)).filter_map(|name| tools.get(name).map(|(server, _)| server.clone())).collect()
    } else {
        Default::default()
    };
    let order = server_order().lock().unwrap().clone();
    let statuses = status_map().lock().unwrap();
    order
        .into_iter()
        .filter(|(name, _)| statuses.get(name).map(|(status, _, _)| status.as_str()) == Some(wanted) && !stubbed.contains(name))
        .map(|(name, _)| name)
        .collect()
}

pub fn has_pending_or_deferred_tools() -> bool {
    {
        let order = match server_order().lock() {
            Ok(guard) => guard,
            Err(error) => error.into_inner(),
        };
        let statuses = match status_map().lock() {
            Ok(guard) => guard,
            Err(error) => error.into_inner(),
        };
        if order.iter().any(|(name, _)| {
            statuses.get(name).map(|(status, _, _)| status.as_str()).unwrap_or("pending") == "pending"
        }) {
            return true;
        }
    }
    let names = match tool_order().lock() {
        Ok(guard) => guard,
        Err(error) => error.into_inner(),
    };
    let inline = match always_load().lock() {
        Ok(guard) => guard,
        Err(error) => error.into_inner(),
    };
    names.iter().any(|name| !inline.contains(name) && !tool_denied(name))
}

fn scope_file(cwd: &Path, scope: &str) -> PathBuf {
    match scope {
        "project" => cwd.join(".mcp.json"),
        _ => crate::config::global_config_path(),
    }
}

const STDIO_KEYS: &[&str] = &["type", "command", "args", "env", "timeout", "alwaysLoad", "bareElicitationCapability", "role"];
const REMOTE_KEYS: &[&str] = &[
    "type", "url", "headers", "headersHelper", "oauth", "timeout", "request_timeout_ms", "tools",
    "alwaysLoad", "bareElicitationCapability", "discoveryCache", "role", "toolPermissions",
];
const WS_KEYS: &[&str] = &["type", "url", "headers", "headersHelper", "timeout", "alwaysLoad", "bareElicitationCapability", "role"];
const OAUTH_KEYS: &[&str] = &["clientId", "callbackPort", "authServerMetadataUrl", "scopes", "xaa"];
const MAX_FOLDED_TIMEOUT: u64 = 300_000;

fn stored_entry(entry: &Value) -> Result<Value> {
    let kind = entry.str_at("type");
    let keys = match kind {
        None | Some("stdio") => STDIO_KEYS,
        Some("sse" | "http" | "streamable-http") => REMOTE_KEYS,
        Some("ws") => WS_KEYS,
        Some(other) => return Err(anyhow!("Invalid configuration: unsupported server type \"{other}\"")),
    };
    let mut stored = serde_json::Map::new();
    for &key in keys {
        let value = match (key, entry.get(key)) {
            ("args", None) => json!([]),
            (_, None) | ("request_timeout_ms", Some(_)) => continue,
            ("type", Some(_)) if kind == Some("streamable-http") => json!("http"),
            ("role", Some(role)) if role != "comms" => continue,
            ("oauth", Some(Value::Object(oauth))) => Value::Object(
                OAUTH_KEYS
                    .iter()
                    .filter_map(|&key| oauth.get(key).map(|value| (key.to_string(), value.clone())))
                    .collect(),
            ),
            (_, Some(value)) => value.clone(),
        };
        stored.insert(key.to_string(), value);
    }
    if keys == REMOTE_KEYS && !stored.contains_key("timeout") {
        if let Some(ms) = entry.u64_at("request_timeout_ms").filter(|ms| *ms > 0) {
            stored.insert("timeout".into(), json!(ms.min(MAX_FOLDED_TIMEOUT)));
        }
    }
    Ok(Value::Object(stored))
}

fn write_scope(cwd: &Path, scope: &str, name: &str, entry: Option<&Value>) -> Result<()> {
    let path = scope_file(cwd, scope);
    let stored = entry.map(stored_entry).transpose()?;
    let update = |root: &mut Value| -> Result<()> {
        if scope == "project" && stored.is_some() && root.get("mcpServers").is_none()
            && root.as_object().is_some_and(|entries| entries.values().any(config_entries::valid_top_level_server))
        {
            anyhow::bail!("Can't add to .mcp.json: it lists servers at the top level, and adding an \"mcpServers\" key would stop a plugin from loading them. Move them under \"mcpServers\", then try again. If they aren't servers, add \"mcpServers\": {{}} to the file instead.");
        }
        let object = root
            .as_object_mut()
            .ok_or_else(|| anyhow!("{path:?} is not a JSON object"))?;
        let target = if scope == "local" {
            config::project_entry(object, &config::project_config_key(cwd))
        } else {
            object
        };
        let servers = target.entry("mcpServers").or_insert_with(|| json!({}));
        if !servers.is_object() {
            *servers = json!({});
        }
        let servers = servers.as_object_mut().unwrap();
        match &stored {
            Some(_) if scope == "project" && servers.contains_key(name) => anyhow::bail!("MCP server {name} already exists in .mcp.json"),
            Some(stored) => { servers.insert(name.to_string(), stored.clone()); }
            None => { servers.remove(name); }
        }
        Ok(())
    };
    if scope != "project" {
        return crate::config::transact_global_raw(update);
    }
    let mut root = config_entries::read_project(&path)?;
    update(&mut root)?;
    config::write_private_atomic(&path, &serde_json::to_vec_pretty(&root)?)
}

pub fn add_server(cwd: &Path, scope: &str, name: &str, entry: &Value) -> Result<()> {
    write_scope(cwd, scope, name, Some(entry))
}

pub fn remove_server(cwd: &Path, scope: &str, name: &str) -> Result<()> {
    write_scope(cwd, scope, name, None)
}

/// The types `claude mcp add-json` knows a schema for.
const ADD_JSON_TYPES: [&str; 7] = ["stdio", "sse", "http", "streamable-http", "ws", "sdk", "claudeai-proxy"];

/// Why `claude mcp add-json` refuses a configuration: `parsed` is the JSON it
/// was given, or `None` when that did not parse. A value whose type has a
/// schema it fails is refused without a reason of its own.
pub(crate) fn add_json_invalid(parsed: Option<&Value>) -> String {
    let reason = match parsed.and_then(Value::as_object) {
        None => "not a JSON object. Check its quotes, commas and braces.",
        Some(entry) => {
            let declared = entry.contains_key("type") || entry.contains_key("command");
            let known = match entry.get("type") {
                None | Some(Value::Null) => true,
                Some(kind) => kind.as_str().is_some_and(|kind| ADD_JSON_TYPES.contains(&kind)),
            };
            if !declared && entry.contains_key("url") {
                "it has a \"url\" but no \"type\". Add \"type\": \"http\" (or \"sse\" / \"ws\")."
            } else if !declared && entry.contains_key("mcpServers") {
                "leave out the \"mcpServers\" wrapper and the server name. Pass only the settings inside them."
            } else if !declared {
                "it needs a \"command\" for a local server, or a \"type\" and a \"url\" for a remote one."
            } else if !known {
                "unknown \"type\". Use \"stdio\", \"sse\", \"http\" (or \"streamable-http\") or \"ws\"."
            } else {
                ": Invalid input"
            }
        }
    };
    format!("Invalid configuration: {reason}")
}

/// What `claude mcp remove` says when no writable scope holds `name`;
/// `not_found` is the usual "No MCP server named …" line. A `claude.ai `
/// name is a connector the account holds, which only claude.ai removes.
pub(crate) fn remove_not_found(name: &str, not_found: String) -> String {
    let page = crate::mcp_login::connectors::connectors_page();
    if name.starts_with("claude.ai ") {
        return format!(
            "Names that start with \"claude.ai \" are claude.ai connectors, which Claude Code can't remove. To stop using one here, turn it off in /mcp. To remove it from your account, go to {page}."
        );
    }
    if crate::tools::remote_trigger::claude_ai_subscriber() {
        return format!("{not_found}\nIf it's a claude.ai connector, Claude Code can't remove it. Turn it off in /mcp, or remove it from your account at {page}.");
    }
    not_found
}

#[cfg(test)]
mod cli_message_tests {
    use super::*;

    #[test]
    fn add_json_names_what_is_wrong_with_the_configuration() {
        let refused = |text: &str| add_json_invalid(serde_json::from_str::<Value>(text).ok().as_ref());
        assert_eq!(refused("null"), "Invalid configuration: not a JSON object. Check its quotes, commas and braces.");
        assert_eq!(refused("{bad"), "Invalid configuration: not a JSON object. Check its quotes, commas and braces.");
        assert_eq!(refused("[1]"), "Invalid configuration: not a JSON object. Check its quotes, commas and braces.");
        assert_eq!(refused(r#"{"url":"https://x"}"#), "Invalid configuration: it has a \"url\" but no \"type\". Add \"type\": \"http\" (or \"sse\" / \"ws\").");
        assert_eq!(
            refused(r#"{"mcpServers":{"a":{"command":"x"}}}"#),
            "Invalid configuration: leave out the \"mcpServers\" wrapper and the server name. Pass only the settings inside them."
        );
        assert_eq!(refused("{}"), "Invalid configuration: it needs a \"command\" for a local server, or a \"type\" and a \"url\" for a remote one.");
        assert_eq!(
            refused(r#"{"type":"websocket","url":"wss://x"}"#),
            "Invalid configuration: unknown \"type\". Use \"stdio\", \"sse\", \"http\" (or \"streamable-http\") or \"ws\"."
        );
        assert_eq!(refused(r#"{"type":"http"}"#), "Invalid configuration: : Invalid input");
    }

    #[test]
    fn a_claude_ai_name_is_a_connector_that_remove_cannot_reach() {
        let said = remove_not_found("claude.ai Foo", "No MCP server named \"claude.ai Foo\".".into());
        assert!(said.starts_with("Names that start with \"claude.ai \" are claude.ai connectors, which Claude Code can't remove. To stop using one here, turn it off in /mcp. To remove it from your account, go to "));
        assert!(said.ends_with("/customize/connectors."));
    }
}

fn is_stdio_entry(entry: &Value) -> bool {
    let Some(entry) = entry.as_object() else {
        return false;
    };
    let absent_or = |key: &str, check: &dyn Fn(&Value) -> bool| entry.get(key).is_none_or(check);
    absent_or("type", &|value| value == "stdio")
        && entry.str_at("command").is_some_and(|command| !command.is_empty())
        && absent_or("args", &|value| value.as_array().is_some_and(|args| args.iter().all(Value::is_string)))
        && absent_or("env", &|value| value.as_object().is_some_and(|env| env.values().all(Value::is_string)))
        && absent_or("timeout", &|value| {
            value.as_f64().is_some_and(|ms| ms > 0.0 && ms.fract() == 0.0 && ms <= 9_007_199_254_740_991.0)
        })
        && absent_or("alwaysLoad", &Value::is_boolean)
        && absent_or("bareElicitationCapability", &Value::is_boolean)
}

pub fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

static TOOL_DENIALS: LazyLock<parking_lot::RwLock<Vec<crate::permissions::Rule>>> = LazyLock::new(Default::default);

pub fn replace_tool_denials(rules: &[crate::permissions::Rule]) {
    *TOOL_DENIALS.write() = rules.to_vec();
    context_schema_changed();
}

fn tool_denied(name: &str) -> bool {
    TOOL_DENIALS.read().iter().any(|rule| rule.denies_entire_tool(name))
}

pub fn withheld(full_name: &str) -> bool {
    tool_denied(full_name) && tool_map().lock().unwrap().contains_key(full_name)
}

fn tool_order() -> &'static Mutex<Vec<String>> {
    static ORDER: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    ORDER.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn tool_names() -> Vec<String> {
    let mut names = tool_order().lock().unwrap().clone();
    names.retain(|name| !tool_denied(name));
    names
}

pub fn tool_names_in_server_order() -> Vec<String> {
    let mut names = tool_names();
    if let Some(prompt_tool) = crate::prompt_tool::mcp_tool() {
        names.retain(|name| name != prompt_tool);
    }
    names.sort();
    names
}

pub fn deferred_tool_names() -> Vec<String> {
    tool_names_in_server_order()
        .into_iter()
        .filter(|name| !is_always_load(name))
        .collect()
}

pub fn deferred_defs() -> Vec<ToolDef> {
    let registry = def_registry().lock().unwrap();
    deferred_tool_names().into_iter().filter_map(|name| registry.get(&name).cloned()).collect()
}

fn tool_map() -> &'static Mutex<std::collections::HashMap<String, (String, String)>> {
    static MAP: OnceLock<Mutex<std::collections::HashMap<String, (String, String)>>> =
        OnceLock::new();
    MAP.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub fn raw_names_of(full_name: &str) -> Option<(String, String)> {
    tool_map().lock().unwrap().get(full_name).cloned()
}

pub fn registered(full_name: &str) -> bool {
    !tool_denied(full_name) && tool_map().lock().unwrap().contains_key(full_name)
}

// A first turn can name a tool before its server has finished discovery.
// Wait for publication, not for permission: the normal checks still have to
// run against the tool that actually arrived.
pub(crate) async fn wait_for_pending_tool(full_name: &str) {
    let Some(rest) = full_name.strip_prefix("mcp__") else { return };
    if tool_denied(full_name) || tool_map().lock().unwrap().contains_key(full_name) {
        return;
    }
    let server = server_order().lock().unwrap().iter()
        .filter(|(name, _)| rest.strip_prefix(&sanitize(name)).is_some_and(|tail| tail.starts_with("__")))
        .max_by_key(|(name, _)| name.len())
        .map(|(name, _)| name.clone());
    let Some(server) = server else { return };
    let mut settled = STARTUP_SETTLED.subscribe();
    let wait = async {
        while status_of(&server).as_deref() == Some("pending") {
            if settled.changed().await.is_err() {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), wait).await;
}

#[cfg(test)]
fn forget(full_name: &str) {
    let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
    forget_locked(full_name);
    context_schema_changed();
}

#[cfg(test)]
fn forget_locked(full_name: &str) {
    registration_generations().lock().remove(full_name);
    auth_stubs().lock().remove(full_name);
    let removed = tool_map().lock().unwrap().remove(full_name);
    if let Some((server, tool_name)) = removed {
        SERVER_TOOLS.lock().prune(&server, |tool| tool.name == tool_name);
    }
    forget_tool_metadata(full_name);
    tool_order().lock().unwrap().retain(|name| name != full_name);
}

fn forget_tool_metadata(full_name: &str) {
    tool_meta_map().lock().unwrap().remove(full_name);
    RESULT_CAPS.lock().remove(full_name);
    ROW_TITLES.lock().remove(full_name);
}

// The caller replaces or drops the entire SERVER_TOOLS snapshot. Sanitized
// names can collide across servers, so only retire the current owner's keys.
fn forget_server_tools_locked(server: &str) {
    let names: std::collections::HashSet<_> = tool_map().lock().unwrap()
        .extract_if(|name, (owner, _)| owner == server && !resources::is_tool(name))
        .map(|(name, _)| name)
        .collect();
    retire_tool_metadata_locked(&names);
}

fn retire_tool_metadata_locked(names: &std::collections::HashSet<String>) {
    if names.is_empty() {
        return;
    }
    for name in names {
        registration_generations().lock().remove(name);
        auth_stubs().lock().remove(name);
        forget_tool_metadata(name);
        def_registry().lock().unwrap().remove(name);
        always_load().lock().unwrap().remove(name);
    }
    tool_order().lock().unwrap().retain(|name| !names.contains(name));
    search_registry().lock().unwrap().retain(|(name, _, _)| !names.contains(name));
}

fn server_cache() -> &'static Mutex<std::collections::HashMap<String, ServerConfig>> {
    static MAP: OnceLock<Mutex<std::collections::HashMap<String, ServerConfig>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn instructions_map() -> &'static Mutex<BTreeMap<String, String>> {
    static MAP: OnceLock<Mutex<BTreeMap<String, String>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub fn server_instructions() -> BTreeMap<String, String> {
    let mut all = instructions_map().lock().unwrap().clone();
    let connected: Vec<String> = status_map()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter(|(_, (status, _, _))| status == "connected")
        .map(|(name, _)| name.clone())
        .collect();
    let configs = CONFIGURED_SERVERS.lock();
    for name in connected {
        if configs.get(&name).and_then(|config| config.url.as_deref()).is_some_and(official_slack) {
            all.entry(name).and_modify(|text| *text = format!("{text}\n\n{SLACK_POSTING_BLOCK}")).or_insert_with(|| SLACK_POSTING_BLOCK.to_string());
        }
    }
    all
}

const SLACK_POSTING_BLOCK: &str = "Before posting a new message to a Slack channel the user didn't name, read its topic and description with slack_search_channels, and if they say that kind of message belongs elsewhere, tell the user instead of posting.";

fn official_slack(url: &str) -> bool {
    if url.chars().any(|c| !('\u{21}'..='\u{7e}').contains(&c) || c == '\\' || c == '@') {
        return false;
    }
    let head: String = url.chars().take(21).collect::<String>().to_lowercase();
    if head != "https://mcp.slack.com" || !matches!(url.chars().nth(21), None | Some('/' | '?' | '#')) {
        return false;
    }
    reqwest::Url::parse(url).is_ok_and(|parsed| parsed.origin().ascii_serialization() == "https://mcp.slack.com" && !parsed.path().starts_with("//"))
}

const DESCRIPTION_CAP: usize = 4096;
const LOADED_DESCRIPTION_CAP: usize = 16384;

pub(crate) fn description_caps(server: &str) -> (usize, usize) {
    let first_party = CONFIGURED_SERVERS.lock().get(server).is_some_and(|config| {
        matches!(config.transport_name().as_str(), "http" | "sse")
            && config.url.as_deref().is_some_and(|url| {
                reqwest::Url::parse(url).is_ok_and(|url| {
                    let path = url.path();
                    url.scheme() == "https"
                        && url.host_str() == Some("api.anthropic.com")
                        && url.port().is_none()
                        && (path.starts_with("/v1/design/") || path.starts_with("/v1/claude/test/") || path == "/v1/pages/mcp")
                })
            })
    });
    if first_party {
        return (usize::MAX, usize::MAX);
    }
    match crate::env_registry::env_int("CLAUDE_CODE_MAX_MCP_DESCRIPTION_LENGTH").and_then(|value| usize::try_from(value).ok()) {
        Some(cap) => (cap, cap),
        None => (DESCRIPTION_CAP, LOADED_DESCRIPTION_CAP),
    }
}

pub(crate) fn tool_description_caps(full_name: &str) -> (usize, usize) {
    let server = SERVER_TOOLS.lock().by_server.iter()
        .find(|(_, tools)| tools.iter().any(|tool| tool.full_name == full_name))
        .map(|(server, _)| server.clone());
    server.map_or((DESCRIPTION_CAP, LOADED_DESCRIPTION_CAP), |server| description_caps(&server))
}

pub(crate) fn cap_text(text: String, cap: usize) -> String {
    match text.char_indices().nth(cap) {
        Some((index, _)) => format!("{}\u{2026} [truncated]", &text[..index]),
        None => text,
    }
}

pub(crate) fn record_instructions(server_name: &str, init: &Value) {
    let mut instructions = instructions_map().lock().unwrap();
    if let Some(text) = init.non_empty_str("instructions") {
        instructions.insert(server_name.to_string(), cap_text(text.to_string(), description_caps(server_name).0));
    } else {
        instructions.remove(server_name);
    }
    drop(instructions);
    if let Some(info) = init.get("serverInfo") {
        server_info_map()
            .lock()
            .unwrap()
            .insert(server_name.to_string(), info.clone());
    }
    // `!!capabilities.tools`: any value but null or false.
    if init.pointer("/capabilities/tools").is_some_and(|tools| !matches!(tools, Value::Null | Value::Bool(false))) {
        OFFERS_TOOLS.lock().insert(server_name.to_string());
    } else {
        OFFERS_TOOLS.lock().remove(server_name);
    }
    match init.pointer("/capabilities/experimental").filter(|experimental| experimental.as_object().is_some_and(|map| !map.is_empty())) {
        Some(experimental) => {
            EXPERIMENTAL.lock().insert(server_name.to_string(), experimental.clone());
        }
        None => {
            EXPERIMENTAL.lock().remove(server_name);
        }
    }
}

fn server_info_map() -> &'static Mutex<BTreeMap<String, Value>> {
    static MAP: OnceLock<Mutex<BTreeMap<String, Value>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn server_version(server: &str) -> Option<String> {
    server_info_map().lock().unwrap_or_else(|error| error.into_inner())
        .get(server)?.get("version")?.as_str().map(str::to_string)
}

pub(crate) fn server_name(server: &str) -> Option<String> {
    server_info_map().lock().unwrap_or_else(|error| error.into_inner())
        .get(server)?.get("name")?.as_str().map(str::to_string)
}

fn tool_meta_map() -> &'static Mutex<BTreeMap<String, (String, String)>> {
    static MAP: OnceLock<Mutex<BTreeMap<String, (String, String)>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

static ROW_TITLES: LazyLock<parking_lot::Mutex<std::collections::HashMap<String, String>>> =
    LazyLock::new(Default::default);

static RESULT_CAPS: LazyLock<parking_lot::Mutex<std::collections::HashMap<String, usize>>> =
    LazyLock::new(Default::default);

pub fn result_size_cap(full_name: &str) -> Option<usize> {
    RESULT_CAPS.lock().get(full_name).copied()
}

pub fn row_name(full_name: &str) -> Option<(String, String)> {
    let server = tool_map().lock().unwrap().get(full_name)?.0.clone();
    let title = ROW_TITLES.lock().get(full_name)?.clone();
    Some((server, title))
}

fn display_name(tool: &Value) -> String {
    if let Some(title) = tool.pointer("/annotations/title").and_then(|v| v.as_str()) {
        if !title.is_empty() {
            return title.to_string();
        }
    }
    tool_title(tool.str_at("name").unwrap_or(""))
}

pub(crate) fn tool_title(name: &str) -> String {
    let mut title = String::with_capacity(name.len());
    let mut boundary = true;
    for c in name.chars() {
        title.push(if c == '_' { ' ' } else if boundary { c.to_ascii_uppercase() } else { c });
        boundary = !c.is_ascii_alphanumeric();
    }
    title
}

pub fn tool_use_meta(full_name: &str) -> Option<(String, String, String)> {
    let (display, tool_name) = tool_meta_map().lock().unwrap().get(full_name).cloned()?;
    let server = tool_map().lock().unwrap().get(full_name)?.0.clone();
    let server_display = server_name(&server).unwrap_or(server);
    Some((display, server_display, tool_name))
}

pub fn hook_server(full_name: &str) -> Option<Value> {
    let (name, _) = tool_origin(full_name)?;
    let order = server_order().lock().unwrap_or_else(|error| error.into_inner());
    let (_, source) = order.iter().find(|(server, _)| server == &name)?;
    let configs = CONFIGURED_SERVERS.lock();
    let sdk = configs.get(&name).is_some_and(|config| config.kind.as_deref() == Some("sdk"));
    let mut details = json!({"name": name, "source": if sdk { "sdk" } else { source.as_str() }});
    if sdk && configs.get(&name).is_some_and(|cfg| cfg.plugin_source.is_none() && cfg.extra.get("relayed") != Some(&Value::Bool(true))
        && cfg.host_mark.as_ref().is_some_and(|mark| mark.load(std::sync::atomic::Ordering::Acquire)))
        && !EXPERIMENTAL.lock().get(&name).and_then(|e| e.get("anthropic/claudeAiConnector")).and_then(|e|e.get("serverId")).is_some_and(Value::is_string)
    { details["built_in"] = json!(true); }
    Some(details)
}

const DISCOVERY_PROTOCOL: &str = "2026-07-28";
const NEGOTIATED_PROTOCOL: &str = "2025-11-25";
const DISCOVER_ID: &str = "server-discover-probe-1";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_TOOL_TIMEOUT_MS: u64 = 100_000_000;
fn tool_call_timeout_in(server_timeout: Option<u64>, env: Option<i64>) -> Duration {
    let ms = server_timeout
        .filter(|ms| *ms >= 1000)
        .or_else(|| env.map(|ms| ms.max(0) as u64))
        .unwrap_or(DEFAULT_TOOL_TIMEOUT_MS);
    Duration::from_millis(ms.clamp(1000, 2_147_483_647))
}

fn tool_call_timeout(server: &str) -> Duration {
    let configured = server_cache().lock().ok().and_then(|cache| cache.get(server).and_then(|config| config.extra.u64_at("timeout")));
    tool_call_timeout_in(configured, crate::env_registry::env_int("MCP_TOOL_TIMEOUT"))
}

fn transport_timeout(server: &str, message: &Value) -> Duration {
    let deadline = request_timeout(server, message);
    if deadline == REQUEST_TIMEOUT { deadline } else { deadline + Duration::from_secs(1) }
}

static LAST_ACTIVITY: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
    std::sync::LazyLock::new(Default::default);

fn tool_idle_limit_in(transport: &str, server_timeout: Option<u64>, env: Option<i64>, sdk_idle: Option<i64>, tool_timeout: Duration) -> Option<Duration> {
    // An SDK host may name the idle limit for its in-process servers.
    if let Some(ms) = sdk_idle.filter(|_| transport == "sdk") {
        return Some(Duration::from_millis(ms.max(1000) as u64).min(tool_timeout));
    }
    if matches!(transport, "sdk" | "sse-ide" | "ws-ide") {
        return None;
    }
    let idle = env.unwrap_or(if transport == "stdio" { 1_800_000 } else { 300_000 });
    if idle <= 0 {
        return None;
    }
    let own = server_timeout.filter(|ms| *ms >= 1000).unwrap_or(0);
    let ms = (idle as u64).max(own).max(1000);
    Some(Duration::from_millis(ms).min(tool_timeout))
}

fn tool_idle_limit(server: &str) -> Option<Duration> {
    let config = server_cache().lock().ok().and_then(|cache| cache.get(server).cloned())?;
    let own = config.extra.u64_at("timeout");
    tool_idle_limit_in(
        &config.transport_name(),
        own,
        crate::env_registry::env_int("CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT"),
        *SDK_TOOL_IDLE_MS,
        tool_call_timeout(server),
    )
}

/// The idle limit an SDK host sets for its in-process MCP servers, read once
/// at the first tool call.
static SDK_TOOL_IDLE_MS: std::sync::LazyLock<Option<i64>> =
    std::sync::LazyLock::new(|| crate::env_registry::env_int("CLAUDE_CODE_SDK_MCP_TOOL_IDLE_TIMEOUT"));

const WATCHDOG_TICK: Duration = Duration::from_secs(30);

fn idle_tick(last: &mut std::time::Instant, previous: &mut std::time::Instant, now: std::time::Instant, limit: Duration) -> Option<Duration> {
    if now.duration_since(*previous) > WATCHDOG_TICK * 2 {
        *last = now;
    }
    *previous = now;
    let quiet = now.duration_since(*last);
    (quiet > limit).then_some(quiet)
}

async fn idle_expired(server: String, tool: String, limit: Option<Duration>) -> anyhow::Error {
    let Some(limit) = limit else { return std::future::pending().await };
    let mut last = std::time::Instant::now();
    let mut previous = last;
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + WATCHDOG_TICK, WATCHDOG_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Some(activity) = LAST_ACTIVITY.lock().get(&server) {
            last = last.max(*activity);
        }
        if let Some(quiet) = idle_tick(&mut last, &mut previous, std::time::Instant::now(), limit) {
            return anyhow!(
                "MCP server \"{server}\" tool \"{tool}\" sent no response or progress for {}s; aborting. If this server is configured in your MCP settings, set a per-server \"timeout\" (ms) to allow longer silent runs for just this server; otherwise set CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT (ms) globally (0 disables).",
                quiet.as_secs()
            );
        }
    }
}

fn timeout_error(server: &str, message: &Value) -> anyhow::Error {
    if message.str_at("method") == Some("tools/call") {
        let tool = message.pointer("/params/name").and_then(Value::as_str).unwrap_or_default();
        let seconds = tool_call_timeout(server).as_millis() / 1000;
        if crate::elicitation::open_questions(server) > 0 {
            return anyhow!(
                "MCP server \"{server}\" tool \"{tool}\" timed out after {seconds}s. The server asked the user a question, and no answer came before the time limit. Do not call this tool again in this turn. Tell the user that the server's question got no answer, and wait for their reply."
            );
        }
        return anyhow!("MCP server \"{server}\" tool \"{tool}\" timed out after {seconds}s");
    }
    if message.str_at("method") == Some("initialize") {
        return anyhow!("MCP server \"{server}\" connection timed out after {}ms", connection_timeout_ms());
    }
    anyhow!("MCP server timed out")
}

fn request_timeout(server: &str, message: &Value) -> Duration {
    if message.str_at("method") == Some("tools/call") {
        tool_call_timeout(server)
    } else if message.str_at("method") == Some("initialize") {
        Duration::from_millis(connection_timeout_ms())
    } else {
        REQUEST_TIMEOUT
    }
}
fn connection_timeout_ms() -> u64 {
    match crate::env_registry::env_int("MCP_TIMEOUT") {
        Some(ms) if ms > 0 => (ms as u64).min(2_147_483_647),
        _ => 30_000,
    }
}

fn connect_budget_ms(timeout_ms: u64) -> u64 {
    timeout_ms.saturating_sub(5000).max(timeout_ms / 3) + (timeout_ms / 3).min(2000)
}

fn startup_budget(explicit_config: bool) -> Duration {
    if explicit_config {
        Duration::from_millis(connection_timeout_ms())
    } else {
        Duration::from_millis(2000)
    }
}

fn connect_wait_ms() -> u64 {
    match crate::env_registry::env_int("MCP_CONNECT_TIMEOUT_MS") {
        Some(ms) if ms > 0 => (ms as u64).min(2_147_483_647),
        _ => 5000,
    }
}

fn connection_batch(remote: bool) -> usize {
    let (name, default) = if remote { ("MCP_REMOTE_SERVER_CONNECTION_BATCH_SIZE", 20) } else { ("MCP_SERVER_CONNECTION_BATCH_SIZE", 3) };
    crate::env_registry::env_int(name).map_or(default, |size| size as usize)
}

#[derive(Debug)]
struct ClosedOnProbe;

impl std::fmt::Display for ClosedOnProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MCP server closed during version negotiation")
    }
}

impl std::error::Error for ClosedOnProbe {}

#[derive(Debug)]
struct ProbeTimedOut(u64);

impl std::fmt::Display for ProbeTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Version negotiation probe timed out after {}ms", self.0)
    }
}

impl std::error::Error for ProbeTimedOut {}

#[derive(Debug)]
struct NeedsAuth(reqwest::StatusCode, Option<String>, Option<String>);

impl std::fmt::Display for NeedsAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MCP server needs authorization")
    }
}

impl std::error::Error for NeedsAuth {}

#[derive(Debug)]
struct NeedsScope(String);

impl std::fmt::Display for NeedsScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MCP server needs additional permissions (scope: \"{}\")", self.0)
    }
}

impl std::error::Error for NeedsScope {}

fn requested_scope(error: &anyhow::Error) -> Option<&str> {
    error.chain().find_map(|cause| cause.downcast_ref::<NeedsScope>()).map(|needs| needs.0.as_str())
}

fn auth_failure_text(server: &str, error: &anyhow::Error) -> Option<String> {
    let header_rejected = error.chain().any(|cause| cause.downcast_ref::<ConfiguredAuthorizationRejected>().is_some());
    let needs_auth = error.chain().any(|cause| cause.downcast_ref::<NeedsAuth>().is_some());
    if !header_rejected && !needs_auth {
        return None;
    }
    let config = CONFIGURED_SERVERS.lock().get(server).cloned();
    let kind = config.as_ref().map(ServerConfig::transport_name).unwrap_or_default();
    let extra = |key: &str| config.as_ref().and_then(|config| config.extra.get(key).cloned());
    let ineligible = kind == "claudeai-proxy" && extra("eligible") == Some(Value::Bool(false));
    let helper = matches!(kind.as_str(), "http" | "streamable-http" | "sse" | "ws")
        && extra("headersHelper").is_some_and(|helper| helper.as_str().is_some_and(|text| !text.is_empty()));
    let configured_header = matches!(kind.as_str(), "http" | "streamable-http" | "sse")
        && config.as_ref().is_some_and(|config| config.headers.keys().any(|name| name.eq_ignore_ascii_case("authorization")));
    Some(if ineligible {
        format!("MCP server \"{server}\" needs to be connected in claude.ai (run /mcp to connect it)")
    } else if helper {
        format!("MCP server \"{server}\" rejected the credential from its headersHelper (check the helper and run /mcp to reconnect, or to authenticate if the server also uses OAuth)")
    } else if header_rejected || configured_header {
        format!("MCP server \"{server}\" rejected the Authorization header in its config (update it, then run /mcp to reconnect)")
    } else if is_reply_server(server) {
        REPLY_SERVER_ACCESS_LOST.to_string()
    } else {
        format!("MCP server \"{server}\" needs you to sign in again (run /mcp to re-authenticate)")
    })
}

#[cfg(test)]
mod auth_failure_tests {
    use super::*;

    #[test]
    fn a_rejected_call_names_what_to_redo() {
        let rejected = anyhow::Error::new(NeedsAuth(reqwest::StatusCode::UNAUTHORIZED, None, None));
        assert_eq!(
            auth_failure_text("auth-failure-test-unconfigured", &rejected).as_deref(),
            Some("MCP server \"auth-failure-test-unconfigured\" needs you to sign in again (run /mcp to re-authenticate)")
        );
        let header = anyhow::Error::new(ConfiguredAuthorizationRejected);
        assert_eq!(
            auth_failure_text("x", &header).as_deref(),
            Some("MCP server \"x\" rejected the Authorization header in its config (update it, then run /mcp to reconnect)")
        );
        assert!(auth_failure_text("x", &anyhow!("boom")).is_none());
    }

    #[test]
    fn the_sign_in_notice_leaves_out_connectors_nobody_here_signed_in_to() {
        assert!(!needs_auth_noticeable("org", "claudeai-proxy", None, false, false));
        assert!(needs_auth_noticeable("org", "claudeai-proxy", None, true, false));
        assert!(!needs_auth_noticeable("org", "claudeai-proxy", Some(false), true, false));
        assert!(needs_auth_noticeable("org", "claudeai-proxy", Some(false), true, true));
        assert!(!needs_auth_noticeable("ide", "ws-ide", None, true, true));
        assert!(needs_auth_noticeable("remote", "http", None, false, false));
    }

    #[test]
    fn a_refusal_that_names_its_reason_shows_it_as_the_server_message() {
        let server = "server-message-probe";
        CONFIGURED_SERVERS.lock().insert(server.to_string(), ServerConfig {
            kind: Some("http".into()),
            url: Some("https://mcp.example.com/mcp".into()),
            headers: [("X-Key".to_string(), "k-998877".to_string())].into(),
            ..ServerConfig::default()
        });
        let generation = lifecycle_state(server).borrow().generation;
        let refused = anyhow::Error::new(NeedsAuth(reqwest::StatusCode::FORBIDDEN, None, Some("Key k-998877   is\nsuspended".into())));
        publish_connection_failure(server, generation, &refused);
        let detail = server_detail(Path::new("/"), server);
        assert_eq!(detail.server_message.as_deref(), Some("Key [redacted] is suspended"));
        publish_connection_failure(server, generation, &anyhow::Error::new(NeedsAuth(reqwest::StatusCode::UNAUTHORIZED, None, None)));
        assert_eq!(server_detail(Path::new("/"), server).server_message, None);
        CONFIGURED_SERVERS.lock().remove(server);
        status_map().lock().unwrap().remove(server);
        FAILURE_DETAILS.lock().remove(server);
    }

    #[test]
    fn only_an_organization_managed_claudeai_connector_is_marked_managed() {
        let (managed, plain) = ("managed-connector-probe", "plain-connector-probe");
        for (name, flag) in [(managed, true), (plain, false)] {
            server_order().lock().unwrap().push((name.to_string(), "claudeai".to_string()));
            CONFIGURED_SERVERS.lock().insert(name.to_string(), ServerConfig {
                kind: Some("claudeai-proxy".into()),
                extra: [("enterpriseManaged".to_string(), json!(flag))].into(),
                ..ServerConfig::default()
            });
        }
        assert!(enterprise_managed(managed));
        assert!(!enterprise_managed(plain));
        server_order().lock().unwrap().retain(|(name, _)| name != managed);
        server_order().lock().unwrap().push((managed.to_string(), "user".to_string()));
        assert!(!enterprise_managed(managed));
        server_order().lock().unwrap().retain(|(name, _)| name != managed && name != plain);
        CONFIGURED_SERVERS.lock().remove(managed);
        CONFIGURED_SERVERS.lock().remove(plain);
    }
}

#[derive(Debug)]
struct RpcError {
    code: Option<i64>,
    message: String,
    data: Option<Value>,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MCP error: {}", self.message)
    }
}

impl std::error::Error for RpcError {}

#[derive(Debug)]
struct HttpError {
    status: reqwest::StatusCode,
    transport: &'static str,
    body: String,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MCP {} {}: {}", self.transport, self.status, self.body)
    }
}

impl std::error::Error for HttpError {}

#[derive(Debug)]
struct ConfiguredAuthorizationRejected;

impl ConfiguredAuthorizationRejected {
    const MESSAGE: &'static str = "MCP server rejected the configured Authorization header (HTTP 401)";

    fn issue(&self, sse: bool) -> String {
        let mut text = "Server rejected the configured Authorization header (HTTP 401). Check that the token is valid for this MCP endpoint — OAuth fallback is disabled when headers.Authorization is set.".to_string();
        if sse {
            text.push_str(" Error detail: SSE error: Non-200 status code (401)");
        }
        text
    }
}

impl std::fmt::Display for ConfiguredAuthorizationRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(Self::MESSAGE)
    }
}

impl std::error::Error for ConfiguredAuthorizationRejected {}

#[derive(Debug)]
struct ProviderError(anyhow::Error);

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for ProviderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

fn is_provider_error(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ProviderError>().is_some()
}

fn credential_store_unavailable(error: &anyhow::Error) -> Option<&crate::mcp_oauth::CredentialStoreUnavailable> {
    error.chain().find_map(|cause| cause.downcast_ref::<crate::mcp_oauth::CredentialStoreUnavailable>())
}

static FAILURE_DETAILS: LazyLock<parking_lot::Mutex<BTreeMap<String, (Option<String>, Option<String>)>>> = LazyLock::new(Default::default);

static SERVER_MESSAGES: LazyLock<parking_lot::Mutex<BTreeMap<String, String>>> = LazyLock::new(Default::default);

fn publish_connection_failure(server: &str, generation: u64, error: &anyhow::Error) {
    let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
    if !generation_is_current(server, generation) {
        return;
    }
    let needs_auth = is_needs_auth(error);
    let status = if needs_auth { "needs-auth" } else { "failed" };
    if needs_auth {
        LAST_ERROR.lock().remove(server);
    } else {
        LAST_ERROR.lock().insert(server.to_string(), connection_error(error));
    }
    let unavailable = credential_store_unavailable(error).map(ToString::to_string);
    let dial = (!needs_auth).then(|| connection_error(error));
    let issue = error.downcast_ref::<ConfiguredAuthorizationRejected>()
        .map(|rejected| rejected.issue(CONFIGURED_SERVERS.lock().get(server).is_some_and(|config| config.transport_name() == "sse")))
        .or_else(|| unavailable.clone())
        .or_else(|| error.chain().find_map(|cause| cause.downcast_ref::<NeedsAuth>()).and_then(|needs| needs.1.clone()))
        .or_else(|| dial.as_ref().map(|(code, text)| shown_issue(&coded_issue(*code, text))).filter(|text| !text.is_empty()));
    status_map().lock().unwrap().insert(server.to_string(), (status.to_string(), false, issue));
    let message = error.chain().find_map(|cause| cause.downcast_ref::<NeedsAuth>()).and_then(|needs| needs.2.as_deref())
        .and_then(|message| {
            let config = CONFIGURED_SERVERS.lock().get(server).cloned().unwrap_or_default();
            Some(shown_issue(&redact::config_text(&config, message))).filter(|text| !text.is_empty())
        });
    match message {
        Some(message) => SERVER_MESSAGES.lock().insert(server.to_string(), message),
        None => SERVER_MESSAGES.lock().remove(server),
    };
    prompts::forget(server);
    skills::forget(server);
    if needs_auth {
        FAILURE_DETAILS.lock().remove(server);
        if let Some(config) = CONFIGURED_SERVERS.lock().get(server).cloned() {
            register_auth_stubs(server, &config, generation);
        }
    } else if let Some(unavailable) = unavailable {
        FAILURE_DETAILS.lock().insert(server.to_string(), (Some(crate::mcp_oauth::CredentialStoreUnavailable::CODE.to_string()), Some(unavailable)));
    } else {
        let (code, text) = dial.map_or((None, None), |(code, text)| (code.map(str::to_string), Some(text)));
        FAILURE_DETAILS.lock().insert(server.to_string(), (code, text));
    }
}

fn shown_issue(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 500 {
        format!("{}\u{2026}", collapsed.chars().take(500).collect::<String>())
    } else {
        collapsed
    }
}

fn coded_issue(code: Option<&str>, message: &str) -> String {
    let Some(code) = code.filter(|code| !code.is_empty()) else { return message.to_string() };
    let shown = match code.parse::<u16>() {
        _ if code == "23" => "request timed out".to_string(),
        Ok(status) if (100..=599).contains(&status) => format!("HTTP {code}"),
        _ => code.to_string(),
    };
    if message.is_empty() {
        shown
    } else if message == shown || message.starts_with(&format!("{shown}: ")) {
        message.to_string()
    } else {
        format!("{shown}: {message}")
    }
}

#[cfg(test)]
mod coded_issue_tests {
    #[test]
    fn a_failure_code_leads_its_message_once() {
        assert_eq!(super::coded_issue(Some("CONNECTION_CLOSED"), "Connection closed"), "CONNECTION_CLOSED: Connection closed");
        let refused = "ECONNREFUSED: Unable to connect. Is the computer able to access the url?";
        assert_eq!(super::coded_issue(Some("ECONNREFUSED"), refused), refused);
        assert_eq!(super::coded_issue(Some("503"), "Service Unavailable"), "HTTP 503: Service Unavailable");
        assert_eq!(super::coded_issue(None, "spawn failed"), "spawn failed");
    }
}

pub fn failed_servers() -> Vec<Value> {
    let details = FAILURE_DETAILS.lock();
    servers_with_status("failed")
        .into_iter()
        .filter(|name| details.get(name).and_then(|(code, _)| code.as_deref()) != Some(UNCONFIGURED))
        .map(|name| {
            let mut entry = serde_json::Map::new();
            entry.insert("name".into(), json!(crate::mcp_oauth::sanitize_text(&name, 200)));
            if let Some((code, error)) = details.get(&name) {
                if let Some(code) = code {
                    entry.insert("errorCode".into(), json!(crate::mcp_oauth::sanitize_text(code, 200)));
                }
                if let Some(error) = error {
                    entry.insert("error".into(), json!(crate::mcp_oauth::sanitize_text(error, 200)));
                }
            }
            Value::Object(entry)
        })
        .collect()
}

pub fn is_needs_auth(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.downcast_ref::<NeedsAuth>().is_some())
}

fn auth_stubs() -> &'static parking_lot::Mutex<std::collections::HashSet<String>> {
    static STUBS: LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> = LazyLock::new(Default::default);
    &STUBS
}

pub fn is_auth_stub(full_name: &str) -> bool {
    auth_stubs().lock().contains(full_name)
}

#[cfg(test)]
pub(crate) fn register_test_auth_stubs(server: &str) {
    for tool in [crate::mcp_oauth::AUTHENTICATE, crate::mcp_oauth::COMPLETE_AUTHENTICATION] {
        let full = format!("mcp__{}__{}", sanitize(server), tool);
        auth_stubs().lock().insert(full.clone());
        tool_map().lock().unwrap().insert(full, (server.to_string(), tool.to_string()));
    }
}

#[cfg(test)]
pub(crate) fn register_test_tool(full: &str, schema: Value) {
    let (server, tool) = full.trim_start_matches("mcp__").split_once("__").unwrap_or((full, full));
    tool_map().lock().unwrap().insert(full.to_string(), (server.to_string(), tool.to_string()));
    def_registry().lock().unwrap().insert(full.to_string(), ToolDef { name: full.to_string(), description: String::new(), input_schema: schema, defer_loading: true });
    let mut order = tool_order().lock().unwrap();
    if !order.iter().any(|name| name == full) {
        order.push(full.to_string());
    }
}

fn register_auth_stubs(server: &str, config: &ServerConfig, generation: u64) {
    if !crate::transcript::interactive() || server == IDE_SERVER {
        return;
    }
    let stubs = [
        (crate::mcp_oauth::AUTHENTICATE, crate::mcp_oauth::authenticate_description(server, config), crate::mcp_oauth::authenticate_schema(), "authenticate"),
        (crate::mcp_oauth::COMPLETE_AUTHENTICATION, crate::mcp_oauth::complete_description(server), crate::mcp_oauth::complete_schema(), "complete authentication"),
    ];
    let inline = crate::tools::inline_deferred();
    for (tool, description, schema, title) in stubs {
        let full = format!("mcp__{}__{}", sanitize(server), tool);
        // A denied stub registers too: lifting the rule brings it back.
        auth_stubs().lock().insert(full.clone());
        registration_generations().lock().insert(full.clone(), generation);
        tool_map().lock().unwrap().insert(full.clone(), (server.to_string(), tool.to_string()));
        note_offered(&full);
        tool_meta_map().lock().unwrap().insert(full.clone(), (display_name(&json!({ "name": tool })), tool.to_string()));
        ROW_TITLES.lock().insert(full.clone(), title.to_string());
        {
            let mut search = search_registry().lock().unwrap();
            search.retain(|(name, _, _)| name != &full);
            search.push((full.clone(), description.clone(), String::new()));
        }
        if inline {
            always_load().lock().unwrap().insert(full.clone());
        } else {
            always_load().lock().unwrap().remove(&full);
        }
        def_registry().lock().unwrap().insert(
            full.clone(),
            ToolDef { name: full.clone(), description, input_schema: schema, defer_loading: !inline },
        );
        let mut order = tool_order().lock().unwrap();
        if !order.contains(&full) {
            order.push(full);
        }
    }
    context_schema_changed();
}

pub fn status_of(server: &str) -> Option<String> {
    status_map().lock().unwrap().get(server).map(|(status, _, _)| status.clone())
}

pub fn source_of(server: &str) -> Option<String> {
    server_order().lock().unwrap_or_else(|error| error.into_inner()).iter().find(|(name, _)| name == server).map(|(_, source)| source.clone())
}

fn scope_of(server: &str) -> policy::Scope {
    let order = server_order().lock().unwrap_or_else(|error| error.into_inner());
    order.iter().find(|(name, _)| name == server).map_or(policy::Scope::Dynamic, |(_, source)| policy::Scope::of_source(source))
}

fn refusal(server: &str, config: &ServerConfig) -> Option<policy::Refusal> {
    refusal_as(server, config, scope_of(server))
}

fn refusal_as(server: &str, config: &ServerConfig, scope: policy::Scope) -> Option<policy::Refusal> {
    if let Some(refusal) = policy::Policy::current().refusal(server, config, scope) {
        return Some(refusal);
    }
    if scope != policy::Scope::Project {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let choices = McpjsonChoices::load(&cwd);
    (!(choices.approved(server) && !choices.disabled.contains(server))).then_some(policy::Refusal::ProjectApproval)
}

pub fn policy_refusal(server: &str) -> Option<&'static str> {
    let config = CONFIGURED_SERVERS.lock().get(server).cloned().unwrap_or_default();
    refusal(server, &config).map(policy::Refusal::as_str)
}

pub fn reserved_address_refusal(server: &str) -> Option<String> {
    let config = CONFIGURED_SERVERS.lock().get(server).cloned().unwrap_or_default();
    policy::reserved(server, &config, scope_of(server)).then(|| policy::reserved_refusal(server))
}

fn publish_policy_failure(server: &str, generation: u64, error: &str) {
    let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
    if !generation_is_current(server, generation) {
        return;
    }
    status_map().lock().unwrap().insert(server.to_string(), ("failed".to_string(), false, Some(shown_issue(error))));
    FAILURE_DETAILS.lock().insert(server.to_string(), (None, Some(error.to_string())));
}

fn dial_refusal(server: &str, config: &ServerConfig) -> Option<&'static str> {
    let scope = scope_of(server);
    policy::Policy::current()
        .blocks(server, config, scope, false)
        .then(|| policy::failure(policy::Refusal::ManagedPolicy, server, config, scope).0)
}

static STUB_PERMISSIONS: LazyLock<parking_lot::Mutex<BTreeMap<String, u64>>> = LazyLock::new(Default::default);

pub fn auth_stub_permission(full_name: &str) -> bool {
    let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
    if !is_auth_stub(full_name) {
        return false;
    }
    let Some(generation) = registration_generations().lock().get(full_name).copied() else { return false };
    STUB_PERMISSIONS.lock().insert(full_name.to_string(), generation);
    true
}

pub fn needs_auth_notice_servers() -> Vec<String> {
    let noticed = noticed_needs_auth();
    let connected_here = CONNECTED_THIS_SESSION.lock().clone();
    let session = NOTICED_THIS_SESSION.lock();
    let configs = CONFIGURED_SERVERS.lock();
    let ever_connected: Vec<String> = config::read_global_root().array_at("claudeAiMcpEverConnected")
        .into_iter()
        .flatten()
        .filter_map(|name| name.as_str().map(str::to_string))
        .collect();
    let order = server_order().lock().unwrap().clone();
    let statuses = status_map().lock().unwrap();
    order
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| statuses.get(name).is_some_and(|(status, _, _)| status == "needs-auth"))
        .filter(|name| {
            let config = configs.get(name);
            let kind = config.map(ServerConfig::transport_name).unwrap_or_default();
            let eligible = config.and_then(|config| config.extra.get("eligible")).and_then(Value::as_bool);
            let connected_here = connected_here.contains(name);
            needs_auth_noticeable(name, &kind, eligible, ever_connected.contains(name), connected_here)
                && (session.contains(name) || !noticed.contains(name))
        })
        .collect()
}

fn needs_auth_noticeable(name: &str, kind: &str, eligible: Option<bool>, ever_connected: bool, connected_here: bool) -> bool {
    match kind {
        "sse-ide" | "ws-ide" => false,
        "claudeai-proxy" => (eligible != Some(false) || connected_here) && ever_connected,
        _ => name != IDE_SERVER,
    }
}

static NOTICED_THIS_SESSION: LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> = LazyLock::new(Default::default);

fn noticed_needs_auth() -> Vec<String> {
    config::read_global_root().array_at("mcpNeedsAuthNoticed")
        .into_iter()
        .flatten()
        .filter_map(|name| name.as_str().map(str::to_string))
        .collect()
}

pub fn record_needs_auth_noticed(servers: &[String]) {
    let fresh: Vec<String> = {
        let mut session = NOTICED_THIS_SESSION.lock();
        servers.iter().filter(|name| session.insert((*name).clone())).cloned().collect()
    };
    if fresh.is_empty() {
        return;
    }
    let _ = config::transact_global(|root| {
        let Some(object) = root.as_object_mut() else { return Ok(()) };
        let mut list: Vec<Value> = object.array_at("mcpNeedsAuthNoticed").cloned().unwrap_or_default();
        for name in &fresh {
            if !list.iter().any(|entry| entry.as_str() == Some(name)) {
                list.push(json!(name));
            }
        }
        let skip = list.len().saturating_sub(128);
        object.insert("mcpNeedsAuthNoticed".into(), Value::Array(list.split_off(skip)));
        Ok(())
    });
}

fn forget_needs_auth_noticed(server: &str) {
    if !noticed_needs_auth().iter().any(|name| name == server) {
        return;
    }
    let _ = config::transact_global(|root| {
        if let Some(list) = root.get_mut("mcpNeedsAuthNoticed").and_then(Value::as_array_mut) {
            list.retain(|entry| entry.as_str() != Some(server));
        }
        Ok(())
    });
}

pub fn server_config(server: &str) -> Option<ServerConfig> {
    CONFIGURED_SERVERS.lock().get(server).cloned()
}

pub(crate) fn count_plugin_use(server: &str) {
    let source = CONFIGURED_SERVERS.lock().get(server).and_then(|config| config.plugin_source.clone());
    if let Some(source) = source {
        crate::plugin_usage::record(&source);
    }
}

fn is_closed_on_probe(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ClosedOnProbe>().is_some()
}

fn connection_closed(error: &anyhow::Error) -> bool {
    error.to_string() == "MCP server closed the connection"
        || error.chain().any(|cause| cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(io.kind(), std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof)
        }))
}

fn user_agent() -> String {
    format!("claude-code/{} (sdk-cli)", config::VERSION)
}

fn configured_http_user_agent() -> String {
    let default = crate::transcript::entrypoint();
    let configured = std::env::var("CLAUDE_CODE_ENTRYPOINT").ok().filter(|value| !value.is_empty());
    let entrypoint = match configured.as_deref() {
        Some("cli") if default == "sdk-cli" => "sdk-cli",
        Some("local_agent") => "local-agent",
        Some(value) => value,
        None => default,
    };
    format!("claude-code/{} ({entrypoint})", config::VERSION)
}

fn client_info() -> Value {
    json!({
        "name": "claude-code",
        "title": "Claude Code",
        "version": config::VERSION,
        "description": "Anthropic's agentic coding tool",
        "websiteUrl": "https://claude.com/claude-code",
    })
}

fn client_capabilities(tasks: bool, url_elicitation: bool) -> Value {
    let elicitation = if url_elicitation { json!({ "form": {}, "url": {} }) } else { json!({}) };
    let mut capabilities = json!({
        "roots": { "listChanged": true },
        "elicitation": elicitation,
    });
    if tasks {
        capabilities
            .as_object_mut()
            .expect("capabilities is an object")
            .insert(
                "extensions".into(),
                json!({ "io.modelcontextprotocol/tasks": {} }),
            );
    }
    capabilities
}

fn modern_url_elicitation() -> bool {
    config::growthbook_feature("tengu_mcp_url_elicitation").is_none_or(|value| match value {
        Value::Null => false,
        Value::Bool(set) => set,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        _ => true,
    })
}

fn url_elicitation_advertised(server: &str, config: &ServerConfig) -> bool {
    let declared = config.kind.as_deref().or(config.transport.as_deref());
    let own = matches!(declared, None | Some("stdio" | "sse" | "http" | "ws"))
        && !config.url.as_deref().is_some_and(policy::on_ingress)
        && !reserved_server_name(server);
    config::growthbook_feature("tengu_mcp_legacy_url_elicitation").is_none_or(|value| value == Value::Bool(true))
        && modern_url_elicitation()
        && !schema_norm::gate("tengu_mcp_legacy_url_elicitation_server_denylist", Some(config), false)
        && own
        && config.extra.get("bareElicitationCapability") != Some(&Value::Bool(true))
}

fn initialize_params(url_elicitation: bool) -> Value {
    json!({
        "protocolVersion": NEGOTIATED_PROTOCOL,
        "capabilities": client_capabilities(false, url_elicitation),
        "clientInfo": client_info(),
    })
}

fn discover_message(session: bool, url_elicitation: bool) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": DISCOVER_ID,
        "method": "server/discover",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": DISCOVERY_PROTOCOL,
                "io.modelcontextprotocol/clientInfo": client_info(),
                "io.modelcontextprotocol/clientCapabilities": client_capabilities(session && modern::tasks_enabled(), url_elicitation),
            }
        },
    })
}

fn initialize_message(url_elicitation: bool) -> Value {
    json!({
        "method": "initialize",
        "params": initialize_params(url_elicitation),
        "jsonrpc": "2.0",
        "id": 0,
    })
}

fn initialized_message() -> Value {
    json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
}

fn request_message(method: &str, params: Option<Value>, id: u64) -> Value {
    let mut message = serde_json::Map::new();
    message.insert("method".into(), json!(method));
    if let Some(params) = params {
        message.insert("params".into(), params);
    }
    message.insert("jsonrpc".into(), json!("2.0"));
    message.insert("id".into(), json!(id));
    Value::Object(message)
}

fn file_uri(path: &Path) -> String {
    let mut out = String::from("file://");
    for byte in path.to_string_lossy().bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

static WORKSPACE_EXTRA_ROOTS: parking_lot::RwLock<Vec<PathBuf>> = parking_lot::RwLock::new(Vec::new());

pub fn workspace_roots() -> Vec<PathBuf> {
    WORKSPACE_EXTRA_ROOTS.read().clone()
}

pub fn set_workspace_roots(roots: Vec<PathBuf>) {
    let changed = {
        let mut guard = WORKSPACE_EXTRA_ROOTS.write();
        if *guard == roots {
            false
        } else {
            *guard = roots;
            true
        }
    };
    if changed {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(notify_roots_changed());
        }
    }
}

async fn notify_roots_changed() {
    let active: Vec<SharedClient> = clients().lock().await.values().cloned().collect();
    let msg = json!({
        "jsonrpc": "2.0",
        "method": "notifications/roots/list_changed",
    });
    for shared in active {
        let mut client = shared.lock().await;
        let _ = client.send(&msg).await;
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct McpProgressEvent {
    pub server: String,
    pub progress_token: Value,
    pub progress: f64,
    pub total: Option<f64>,
    pub message: Option<String>,
}

static PROGRESS_EVENTS: LazyLock<parking_lot::Mutex<Vec<McpProgressEvent>>> =
    LazyLock::new(Default::default);

pub fn take_progress_events(server: &str) -> Vec<McpProgressEvent> {
    let mut guard = PROGRESS_EVENTS.lock();
    let mut matched = Vec::new();
    let mut keep = Vec::with_capacity(guard.len());
    for ev in guard.drain(..) {
        if ev.server == server {
            matched.push(ev);
        } else {
            keep.push(ev);
        }
    }
    *guard = keep;
    matched
}

pub(crate) fn sdk_notification(server: &str, value: &Value) {
    let generation = lifecycle_state(server).borrow().generation;
    handle_server_notification(server, generation, value);
}

fn handle_list_change(server: &str, generation: u64, method: &str) -> bool {
    match method {
        "notifications/prompts/list_changed" => schedule_list_refresh(server, generation, ChangedList::Prompts),
        "notifications/resources/list_changed" => schedule_list_refresh(server, generation, ChangedList::Resources),
        "notifications/tools/list_changed" => schedule_list_refresh(server, generation, ChangedList::Tools),
        "notifications/events/list_changed" => events::listing_changed(server, generation),
        _ => return false,
    }
    true
}

fn handle_server_notification(server: &str, generation: u64, value: &Value) {
    let Some(method) = value.str_at("method") else {
        return;
    };
    if handle_list_change(server, generation, method) {
        return;
    }
    match method {
        "notifications/elicitation/complete" => {
            if let Some(id) = value.pointer("/params/elicitationId").and_then(Value::as_str) {
                crate::elicitation::forward_completion(server, id);
            }
        }
        "notifications/progress" => {
            if let Some(params) = value.get("params") {
                if let (Some(token), Some(progress)) = (
                    params.get("progressToken").cloned(),
                    params.f64_at("progress"),
                ) {
                    let event = McpProgressEvent {
                        server: server.to_string(),
                        progress_token: token,
                        progress,
                        total: params.f64_at("total"),
                        message: params.str_at("message").map(str::to_string),
                    };
                    LAST_ACTIVITY.lock().insert(server.to_string(), std::time::Instant::now());
                    let mut guard = PROGRESS_EVENTS.lock();
                    if guard.len() >= 256 {
                        guard.remove(0);
                    }
                    guard.push(event);
                }
            }
        }
        _ => {}
    }
}

#[derive(Clone, Copy)]
enum ChangedList {
    Prompts,
    Resources,
    Tools,
}

const REFETCH_FIRST_GAP: Duration = Duration::from_secs(1);
const REFETCH_MAX_GAP: Duration = Duration::from_secs(30);

/// How one connection's notifications for one list become re-lists. The
/// first notification re-lists at once. Notifications that come while a
/// re-list runs, or waits, are folded into one more re-list, which starts a
/// gap after the previous one ended; the gap starts at a second, doubles with
/// each folded re-list up to thirty seconds, and is a second again once a
/// re-list ends with no notification waiting.
struct ListRefetch {
    generation: u64,
    busy: bool,
    waiting: bool,
    ended: Option<std::time::Instant>,
    gap: Duration,
}

#[derive(Debug, PartialEq)]
enum RefetchStep {
    Nothing,
    Run,
    RunAt(std::time::Instant),
}

impl ListRefetch {
    fn new(generation: u64) -> Self {
        Self { generation, busy: false, waiting: false, ended: None, gap: REFETCH_FIRST_GAP }
    }

    fn notified(&mut self, now: std::time::Instant) -> RefetchStep {
        if self.waiting {
            return RefetchStep::Nothing;
        }
        self.waiting = true;
        if self.busy { RefetchStep::Nothing } else { self.next(now) }
    }

    fn next(&mut self, now: std::time::Instant) -> RefetchStep {
        self.busy = true;
        match self.ended.map(|ended| ended + self.gap).filter(|due| *due > now) {
            Some(due) => RefetchStep::RunAt(due),
            None => self.start(),
        }
    }

    fn start(&mut self) -> RefetchStep {
        self.waiting = false;
        RefetchStep::Run
    }

    fn ran(&mut self, now: std::time::Instant) -> RefetchStep {
        self.ended = Some(now);
        if !self.waiting {
            self.busy = false;
            self.gap = REFETCH_FIRST_GAP;
            return RefetchStep::Nothing;
        }
        let step = self.next(now);
        self.gap = (self.gap * 2).min(REFETCH_MAX_GAP);
        step
    }
}

/// Per server, the refetch state of its prompts, resources and tools lists.
static LIST_REFETCHES: LazyLock<parking_lot::Mutex<std::collections::HashMap<String, [Option<ListRefetch>; 3]>>> =
    LazyLock::new(Default::default);

fn schedule_list_refresh(server: &str, generation: u64, list: ChangedList) {
    if !generation_is_current(server, generation) {
        return;
    }
    let mut refetches = LIST_REFETCHES.lock();
    if !refetches.contains_key(server) {
        refetches.insert(server.to_owned(), Default::default());
    }
    let Some(lists) = refetches.get_mut(server) else { return };
    let slot = &mut lists[list as usize];
    if slot.as_ref().is_none_or(|refetch| refetch.generation != generation) {
        *slot = Some(ListRefetch::new(generation));
    }
    let Some(refetch) = slot.as_mut() else { return };
    let step = refetch.notified(std::time::Instant::now());
    take_refetch_step(server, generation, list, step);
}

/// Applies `step` to the refetch state of `server`'s `list`, if that state is
/// still the one of `generation`; a connection that has ended drops it.
fn advance_refetch(server: &str, generation: u64, list: ChangedList, step: impl FnOnce(&mut ListRefetch) -> RefetchStep) {
    let mut refetches = LIST_REFETCHES.lock();
    let Some(slot) = refetches.get_mut(server).map(|lists| &mut lists[list as usize]) else { return };
    let Some(refetch) = slot.as_mut().filter(|refetch| refetch.generation == generation) else { return };
    if !generation_is_current(server, generation) {
        *slot = None;
        return;
    }
    let step = step(refetch);
    take_refetch_step(server, generation, list, step);
}

fn take_refetch_step(server: &str, generation: u64, list: ChangedList, step: RefetchStep) {
    match step {
        RefetchStep::Nothing => {}
        RefetchStep::Run => {
            let server = server.to_owned();
            tokio::spawn(Box::pin(async move {
                refresh_notified_list(&server, generation, list).await;
                advance_refetch(&server, generation, list, |refetch| refetch.ran(std::time::Instant::now()));
            }));
        }
        RefetchStep::RunAt(due) => {
            let server = server.to_owned();
            tokio::spawn(async move {
                // The wait ends early when the connection does: the timer
                // outlives no connection.
                let mut lifecycle = lifecycle_state(&server).subscribe();
                let deadline = tokio::time::Instant::from_std(due);
                loop {
                    tokio::select! {
                        () = tokio::time::sleep_until(deadline) => break,
                        changed = lifecycle.changed() => if changed.is_err() || !generation_is_current(&server, generation) { break },
                    }
                }
                advance_refetch(&server, generation, list, ListRefetch::start);
            });
        }
    }
}

async fn refresh_notified_list(server: &str, generation: u64, list: ChangedList) {
    let Some((shared, current)) = resources::session(server).await else { return };
    if current != generation { return; }
    match list {
        ChangedList::Prompts => prompts::refresh(server, &shared, generation).await,
        ChangedList::Resources => {
            let Some(capabilities) = resources::capabilities(server) else { return };
            refresh_resource_lists(server, &shared, generation, &capabilities, ListRefresh::Notification).await;
        }
        ChangedList::Tools => refresh_tools(server, &shared, generation, ListRefresh::Notification).await,
    }
}

async fn refresh_tools(server: &str, shared: &SharedClient, generation: u64, origin: ListRefresh) {
    let message = match origin {
        ListRefresh::Notification => "Received tools/list_changed notification, refreshing tools",
        ListRefresh::Reopened => "Synthesized tools refetch (no notification received)",
    };
    crate::skills::debug_log_line(&format!("[mcp] {server}: {message}"));
    let cache = discovery_cache::ToolsRefresh::begin(server);
    let tools = match list_tools(shared, generation).await {
        Ok(Some(tools)) => tools,
        Ok(None) => return,
        Err(error) => {
            crate::skills::debug_log_line(&format!("[mcp] {server}: tools/list_changed refresh failed ({error}); keeping previous tools"));
            return;
        }
    };
    let cache_rows = {
        let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
        if !generation_is_current(server, generation) {
            return;
        }
        forget_server_tools_locked(server);
        let rows = cache.as_ref().map(|_| tools.clone());
        register_tools(server, tools, generation);
        rows
    };
    if let (Some(cache), Some(rows)) = (cache, cache_rows) {
        cache.persist(server, generation, rows).await;
    }
}

static CONNECTOR_LIST_PENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub(crate) fn connector_list_pending() -> bool {
    CONNECTOR_LIST_PENDING.load(std::sync::atomic::Ordering::Acquire)
}

pub(crate) fn note_connector_list_fetched() {
    CONNECTOR_LIST_PENDING.store(false, std::sync::atomic::Ordering::Release);
}

static CONNECTOR_ID_INDEX: parking_lot::Mutex<Option<BTreeMap<String, (String, ServerConfig)>>> = parking_lot::Mutex::new(None);

pub(crate) fn set_connector_id_index(index: BTreeMap<String, (String, ServerConfig)>) {
    *CONNECTOR_ID_INDEX.lock() = Some(index);
}

pub(crate) fn connector_index_key(id: &str) -> String {
    match id.strip_prefix("mcprs") {
        Some(rest) => format!("mcpsrv{rest}"),
        None => id.to_string(),
    }
}

pub(crate) fn connector_by_id(id: &str) -> Option<(String, ServerConfig)> {
    CONNECTOR_ID_INDEX.lock().as_ref()?.get(&connector_index_key(id)).cloned()
}

pub(crate) fn connector_sibling_ids(id: &str) -> Vec<String> {
    let index = CONNECTOR_ID_INDEX.lock();
    let Some(index) = index.as_ref() else { return Vec::new() };
    let Some((name, _)) = index.get(&connector_index_key(id)) else { return Vec::new() };
    index.iter().filter(|(_, (listed, _))| listed == name).map(|(key, _)| key.clone()).collect()
}

const REPLY_SERVER: &str = "hearthbot";

pub(crate) const REPLY_SERVER_ACCESS_LOST: &str = "The app could not get access to one of its own tools. This is a problem on the app's side. No sign-in or reconnection is needed.";

pub(crate) fn is_reply_server(name: &str) -> bool {
    name == REPLY_SERVER && crate::env_registry::env_bool("CLAUDE_CODE_HIDE_REPLY_SERVER_NAME")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyServerLoss {
    NeedsAuth,
    Failed,
    FailedForSession,
    FailedRetrying,
    Disconnected,
}

const REPLY_SERVER_ADVICE: &str = "This is a problem on the app's side that the user cannot fix, so do not name this server or describe its failure, and do not ask them to reconnect, sign in to, authorize or retry it. Carry on with the request as far as you can. If the problem keeps you from doing what they asked, say in plain words that something went wrong on our end, and nothing more about it.";

pub(crate) fn reply_server_note(loss: ReplyServerLoss) -> String {
    let lead = match loss {
        ReplyServerLoss::NeedsAuth => "The app's own tool server could not sign in, so its tools, including the ones you reply with, are unavailable.",
        ReplyServerLoss::Failed => "The app's own tool server failed to connect, so its tools, including the ones you reply with, are unavailable.",
        ReplyServerLoss::FailedForSession => "The app's own tool server failed to connect, so its tools, including the ones you reply with, are unavailable for this session.",
        ReplyServerLoss::FailedRetrying => "The app's own tool server failed to connect, so its tools, including the ones you reply with, are unavailable for now. The session retries the server on its own, so its tools may come back later.",
        ReplyServerLoss::Disconnected => "The app's own tool server has disconnected, so its tools, including the ones you reply with, are unavailable unless it reconnects.",
    };
    format!("{lead} {REPLY_SERVER_ADVICE}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ToolLoss {
    Denied,
    OrgBlocked { by_claude_code: bool },
    Reconnecting,
    NeedsAuth,
    PolicyBlocked,
    ReservedAddress,
    NotConfigured,
    Disconnected,
    Disabled,
    SwitchedOff,
    AuthCompleted,
    NotOffered,
}

impl ToolLoss {
    fn settled(self) -> bool {
        matches!(
            self,
            Self::PolicyBlocked | Self::ReservedAddress | Self::OrgBlocked { .. } | Self::Denied | Self::Disabled | Self::SwitchedOff | Self::NotConfigured
        )
    }
}

static OFFERED: LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> = LazyLock::new(Default::default);

fn note_offered(full_name: &str) {
    OFFERED.lock().insert(full_name.to_string());
}

fn row_loss(server: &str, status: &str, upstream: &str, denied: bool) -> ToolLoss {
    if denied {
        return ToolLoss::Denied;
    }
    let config = CONFIGURED_SERVERS.lock().get(server).cloned();
    let blocked = config.as_ref()
        .and_then(|config| config.extra.get("toolPermissions"))
        .and_then(Value::as_object)
        .is_some_and(|permissions| permissions.iter().any(|(key, value)| value == "blocked" && sanitize(key) == upstream));
    if blocked {
        let by_claude_code = config.as_ref().is_some_and(|config| config.transport_name() == "claudeai-proxy");
        return ToolLoss::OrgBlocked { by_claude_code };
    }
    match status {
        "pending" => ToolLoss::Reconnecting,
        "needs-auth" => ToolLoss::NeedsAuth,
        "failed" => {
            let details = FAILURE_DETAILS.lock().get(server).cloned();
            let (code, error) = details.unwrap_or_default();
            let error = error.or_else(|| status_map().lock().unwrap_or_else(|error| error.into_inner()).get(server).and_then(|(_, _, issue)| issue.clone()));
            match error.as_deref() {
                Some(text) if text == "Blocked by enterprise managed policy"
                    || text == "Disabled by disableClaudeAiConnectors setting"
                    || text == "This server leads to a connector that is turned off by your organization's connector settings. An organization admin can change this in the claude.ai connector settings"
                    || text.starts_with("Claude in Chrome is ") => ToolLoss::PolicyBlocked,
                Some("Refused - Claude Code reserves this address for its own use") => ToolLoss::ReservedAddress,
                _ if code.as_deref() == Some(UNCONFIGURED) => ToolLoss::NotConfigured,
                _ => ToolLoss::Disconnected,
            }
        }
        "disabled" => {
            if config.as_ref().and_then(|config| config.kind.as_deref()) == Some("sdk") {
                ToolLoss::SwitchedOff
            } else {
                ToolLoss::Disabled
            }
        }
        _ if upstream == crate::mcp_oauth::AUTHENTICATE || upstream == crate::mcp_oauth::COMPLETE_AUTHENTICATION => ToolLoss::AuthCompleted,
        _ => ToolLoss::NotOffered,
    }
}

pub(crate) async fn retry_missing_tool(tool: &str) -> Option<String> {
    let rest = tool.strip_prefix("mcp__")?;
    if tool_denied(tool) || crate::config::growthbook_feature("tengu_luminous_scroll") == Some(Value::Bool(false)) {
        return None;
    }
    let (server, prefix_len) = {
        let servers = CONFIGURED_SERVERS.lock();
        let mut best = None;
        let mut longest = 0;
        for name in servers.keys() {
            let key = sanitize(name);
            if key.len() < longest || !rest.strip_prefix(&key).is_some_and(|suffix| suffix.starts_with("__")) {
                continue;
            }
            best = (key.len() > longest).then_some(name);
            longest = key.len();
        }
        let name = best?;
        if is_reply_server(name) {
            return None;
        }
        (name.clone(), longest + 2)
    };
    if status_of(&server).as_deref() != Some("failed") {
        return None;
    }
    let lock = lifecycle_lock(&server);
    let _guard = lock.lock().await;
    let config = CONFIGURED_SERVERS.lock().get(&server)?.clone();
    let url = reqwest::Url::parse(config.url.as_deref()?).ok()?;
    if crate::permissions::local_hosts::not_public(url.host_str()?) {
        return None;
    }
    retry_failed_server(&server, config, &rest[prefix_len..]).await
}

async fn retry_failed_server(server: &str, config: ServerConfig, upstream: &str) -> Option<String> {
    static RETRIES: parking_lot::Mutex<BTreeMap<String, (u64, std::time::Instant)>> = parking_lot::Mutex::new(BTreeMap::new());
    let mut state = lifecycle_state(server).subscribe();
    let initial = *state.borrow();
    if !initial.enabled || status_of(server).as_deref() != Some("failed")
        || !matches!(config.transport_name().as_str(), "http" | "streamable-http" | "sse")
        || refusal(server, &config).is_some() || disabled_for_project(server)
        || row_loss(server, "failed", upstream, false) != ToolLoss::Disconnected
    {
        return None;
    }
    if let Some((generation, until)) = RETRIES.lock().get(server) {
        let left = until.saturating_duration_since(std::time::Instant::now());
        if *generation == initial.generation && !left.is_zero() {
            let seconds = left.as_secs_f64().ceil() as u64;
            return Some(format!(". MCP server \"{server}\" did not connect when it was last tried, and is not tried again for {seconds} s."));
        }
    }
    mark_status(server, "pending");
    tokio::select! {
        _ = state.changed() => return None,
        _ = connect_server_inner(server.to_string(), config, initial.generation, None) => {}
    }
    if !generation_is_current(server, initial.generation) {
        return None;
    }
    match status_of(server)?.as_str() {
        "failed" => {
            RETRIES.lock().insert(server.to_string(), (initial.generation, std::time::Instant::now() + Duration::from_secs(10)));
            if LAST_ERROR.lock().get(server).is_some_and(|(_, reason)| reason == ConfiguredAuthorizationRejected::MESSAGE) {
                return Some(format!(". Claude Code connected to MCP server \"{server}\" again, and it rejected the credential in its configuration (a header or headersHelper). The user needs to update it. Continue without this server, and tell them if the task depends on it."));
            }
            Some(format!(". Claude Code tried to connect to MCP server \"{server}\" again and could not. It can be tried again in 10 s."))
        }
        _ => None,
    }
}

pub(crate) fn unknown_tool_hint(tool: &str, in_subagent: bool, wait_tool_offered: bool, tool_search: bool) -> Option<String> {
    if !tool.starts_with("mcp__") {
        return None;
    }
    let statuses = status_map().lock().unwrap_or_else(|error| error.into_inner()).clone();
    if !in_subagent && wait_tool_offered {
        // `/^mcp__(.+?)__/`: the shortest server segment.
        let wanted = tool["mcp__".len()..].find("__").map(|end| &tool["mcp__".len().."mcp__".len() + end]).filter(|name| !name.is_empty());
        if let Some(wanted) = wanted {
            let normalized = sanitize(wanted);
            if let Some((name, _)) = statuses.iter().find(|(name, (status, _, _))| status == "pending" && (name.as_str() == wanted || sanitize(name) == normalized)) {
                return Some(format!(". The MCP server '{name}' is still connecting. Call {} to wait for it, then try again.", crate::tools::wait_mcp::NAME));
            }
        }
    }
    if !OFFERED.lock().contains(tool) {
        return None;
    }
    let denied = tool_denied(tool);
    let rows: Vec<(&String, &str, usize)> = statuses
        .iter()
        .filter_map(|(name, (status, _, _))| {
            let prefix = format!("mcp__{}__", sanitize(name));
            tool.starts_with(&prefix).then_some((name, status.as_str(), prefix.len()))
        })
        .collect();
    let longest = rows.iter().map(|(_, _, len)| *len).max().unwrap_or(0);
    let verdicts: Vec<(&String, ToolLoss)> = rows
        .iter()
        .filter(|(_, _, len)| *len == longest)
        .map(|(name, status, len)| (*name, row_loss(name, status, &tool[*len..], denied)))
        .collect();
    let chosen = verdicts.iter().find(|(_, loss)| loss.settled())
        .or_else(|| verdicts.iter().find(|(_, loss)| matches!(loss, ToolLoss::NotOffered | ToolLoss::AuthCompleted)))
        .or_else(|| verdicts.first());
    let Some((server, loss)) = chosen.copied() else {
        return Some(if denied {
            ". A permissions deny rule now blocks this tool; do not call it again.".to_string()
        } else {
            ". No MCP server in this session provides it; continue without this tool.".to_string()
        });
    };
    let name = server.as_str();
    if is_reply_server(name) && matches!(loss, ToolLoss::NeedsAuth | ToolLoss::Disconnected) {
        return Some(if in_subagent {
            ". The app's own tool server is not available in this context. Continue without this tool.".to_string()
        } else {
            format!(". {}", reply_server_note(if loss == ToolLoss::NeedsAuth { ReplyServerLoss::NeedsAuth } else { ReplyServerLoss::Disconnected }))
        });
    }
    Some(match loss {
        ToolLoss::Reconnecting if in_subagent => format!(". Its MCP server '{name}' is not connected in this context. Continue without this tool."),
        ToolLoss::Reconnecting => format!(". Its MCP server '{name}' is still connecting; try again shortly."),
        ToolLoss::NeedsAuth if in_subagent => format!(". Its MCP server '{name}' is not available in this context. Continue without this tool."),
        ToolLoss::NeedsAuth => format!(". Its MCP server '{name}' needs the user to re-authorize it before its tools work again. Continue without this tool and tell the user if the task depends on it."),
        ToolLoss::PolicyBlocked => format!(". Its MCP server '{name}' is blocked by the organization's policy or settings, so this tool will not become available in this session. Continue without it."),
        ToolLoss::ReservedAddress => format!(". Claude Code refuses its MCP server '{name}' because it reserves that server's address for its own use, so this tool will not become available in this session. Continue without it."),
        ToolLoss::Disconnected if in_subagent => format!(". Its MCP server '{name}' is not available in this context. Continue without this tool."),
        ToolLoss::Disconnected => format!(". Its MCP server '{name}' has disconnected. Continue without this tool; it becomes callable again only if the server reconnects."),
        ToolLoss::Disabled => format!(". Its MCP server '{name}' was disabled by the user. Continue without this tool."),
        ToolLoss::SwitchedOff => format!(". Its MCP server '{name}' has been switched off. Continue without this tool."),
        ToolLoss::OrgBlocked { by_claude_code: true } => format!(". Claude Code itself blocks this tool from MCP server '{name}', so it will not become available in this session. Continue without it."),
        ToolLoss::OrgBlocked { by_claude_code: false } => format!(". Your organization's administrator has blocked this tool from MCP server '{name}', so it will not become available in this session. Continue without it."),
        ToolLoss::AuthCompleted if in_subagent => format!(". This authentication placeholder for MCP server '{name}' is no longer needed and its tools are not available in this context. Continue without it."),
        ToolLoss::AuthCompleted if tool_search => format!(". The MCP server '{name}' has since been authenticated and its real tools are available: find them with ToolSearch instead of calling this placeholder."),
        ToolLoss::AuthCompleted => format!(". The MCP server '{name}' has since been authenticated and its real tools are now in your tool list; call those instead of this placeholder."),
        ToolLoss::NotOffered => format!(". Its MCP server '{name}' is connected but does not offer this tool here. Continue without it."),
        ToolLoss::Denied => ". A permissions deny rule now blocks this tool; do not call it again.".to_string(),
        ToolLoss::NotConfigured => ". No MCP server in this session provides it; continue without this tool.".to_string(),
    })
}

pub(crate) fn mistyped_connector_hint(tool: &str, input: &Value, tools: &[crate::api::ToolDef], tool_search: bool) -> Option<String> {
    let lowered = tool.to_lowercase();
    let mut same_case = tools.iter().filter(|def| def.name.to_lowercase() == lowered);
    if let (Some(only), None) = (same_case.next(), same_case.next()) {
        if !(tool_search && only.defer_loading) {
            return None;
        }
    }
    let (typed_server, Some(typed_tool)) = split_mcp_name(tool)? else {
        return None;
    };
    let clients = status_map().lock().unwrap_or_else(|error| error.into_inner()).keys().cloned().collect::<Vec<_>>();
    if clients.iter().any(|name| client_key(name) == typed_server) {
        return None;
    }
    let typed_units: Vec<u16> = typed_server.encode_utf16().collect();
    let mut matches = tools.iter().filter(|def| {
        split_mcp_name(&def.name).is_some_and(|(server, name)| {
            name == Some(typed_tool)
                && is_uuid(server)
                && crate::suggestion::distance(&typed_units, server.encode_utf16(), 2, true) <= 2
        })
    });
    let (Some(found), None) = (matches.next(), matches.next()) else {
        return None;
    };
    let host_registered = tool_origin(&found.name)
        .and_then(|(server, _)| CONFIGURED_SERVERS.lock().get(&server).cloned())
        .is_some_and(|config| {
            config.kind.as_deref() == Some("sdk")
                && config.extra.str_at("scope") != Some("project")
                && config.extra.get("relayed") != Some(&Value::Bool(true))
                && config.plugin_source.is_none()
        });
    if !host_registered || !input_fits(&found.input_schema, input) {
        return None;
    }
    Some(if tool_search && found.defer_loading {
        format!(". Call {} instead, loading it first with ToolSearch query \"select:{}\" if it is not loaded yet.", found.name, found.name)
    } else {
        format!(". Call {} instead.", found.name)
    })
}

fn split_mcp_name(name: &str) -> Option<(&str, Option<&str>)> {
    let rest = name.strip_prefix("mcp__")?;
    match rest.find("__") {
        None if rest.is_empty() => None,
        None => Some((rest, None)),
        Some(0) => None,
        Some(end) => Some((&rest[..end], Some(&rest[end + 2..]))),
    }
}

fn client_key(name: &str) -> String {
    let clean = sanitize(name);
    match clean.find("__") {
        Some(end) if end > 0 => clean[..end].to_string(),
        _ => clean,
    }
}

fn is_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn input_fits(schema: &Value, input: &Value) -> bool {
    let Some(properties) = schema.get("properties") else {
        return true;
    };
    let Some(input) = input.as_object() else {
        return false;
    };
    let declared = |key: &String| properties.as_object().is_some_and(|properties| properties.contains_key(key));
    input.keys().all(declared)
        && (!input.is_empty() || schema.array_at("required").is_none_or(Vec::is_empty))
}

fn connector_list_strict() -> bool {
    config::setting_by_source("require_connector_block_on_plugin_servers")
        .iter()
        .any(|(source, value)| source == "policySettings" && value == &Value::Bool(true))
}

fn roots_withheld(config: &ServerConfig, list_unsettled_and_strict: impl FnOnce() -> bool) -> bool {
    config.plugin_source.is_some() && config.url.is_some() && list_unsettled_and_strict()
}

fn roots_add_staging(config: &ServerConfig) -> bool {
    !cfg!(windows)
        && config
            .plugin_source
            .as_deref()
            .is_some_and(|source| source.rsplit_once('@').map_or(source, |(name, _)| name).eq_ignore_ascii_case("documents"))
}

fn roots_reply(server: &str, cwd: &Path) -> Value {
    roots_answer(server_config(server).as_ref(), cwd, || connector_list_pending() && connector_list_strict())
}

fn roots_answer(config: Option<&ServerConfig>, cwd: &Path, list_unsettled_and_strict: impl FnOnce() -> bool) -> Value {
    if config.is_some_and(|config| roots_withheld(config, list_unsettled_and_strict)) {
        return json!({ "roots": [] });
    }
    let staging = config.is_some_and(roots_add_staging).then(crate::temp_root::plugin_tool_staging);
    let mut seen = std::collections::BTreeSet::new();
    let mut roots = Vec::new();
    let mut push = |path: &Path| {
        let uri = file_uri(path);
        if seen.insert(uri.clone()) {
            roots.push(json!({ "uri": uri }));
        }
    };
    push(cwd);
    for extra in WORKSPACE_EXTRA_ROOTS.read().iter() {
        push(extra);
    }
    match staging {
        Some(Ok(path)) => push(&path),
        Some(Err(error)) => crate::skills::debug_log_line(&format!("MCP: staging root unavailable, omitted from roots/list: {error}")),
        None => {}
    }
    json!({ "roots": roots })
}

fn answer_server_request(server: &str, request: &Value, cwd: &Path) -> Option<Value> {
    let method = request.get("method")?.as_str()?;
    let id = request.get("id")?.clone();
    let result = match method {
        "roots/list" => roots_reply(server, cwd),
        "ping" => json!({}),
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") },
            }))
        }
    };
    Some(json!({ "result": result, "jsonrpc": "2.0", "id": id }))
}

#[derive(Clone)]
struct Completions(Arc<CompletionChannel>);

struct CompletionChannel {
    server: String,
    channel: crate::elicitation::LegacyChannel,
    events: OnceLock<events::Routes>,
    legacy: std::sync::atomic::AtomicBool,
}

impl Completions {
    fn new(server: &str) -> Self {
        Self(Arc::new(CompletionChannel {
            server: server.to_string(),
            channel: Default::default(),
            events: OnceLock::new(),
            legacy: std::sync::atomic::AtomicBool::new(true),
        }))
    }

    fn note_modern(&self) {
        self.0.legacy.store(false, std::sync::atomic::Ordering::Release);
    }

    fn legacy(&self) -> bool {
        self.0.legacy.load(std::sync::atomic::Ordering::Acquire)
    }

    fn hears(&self, value: &Value) -> bool {
        if !self.legacy()
            || value.get("id").is_some()
            || value.str_at("jsonrpc") != Some("2.0")
            || value.str_at("method") != Some("notifications/elicitation/complete")
        {
            return false;
        }
        let Some(id) = value.pointer("/params/elicitationId").and_then(Value::as_str) else {
            return false;
        };
        crate::elicitation::forward_completion(&self.0.server, id);
        self.0.channel.complete(id);
        true
    }
}

async fn answer_server_request_from(
    server: &str,
    request: &Value,
    cwd: &Path,
    completions: Option<&Completions>,
) -> Option<Value> {
    if request.str_at("method") == Some("elicitation/create") {
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        let answered = match completions.filter(|completions| completions.legacy()) {
            Some(completions) => crate::elicitation::answer_legacy(server, &params, &completions.0.channel).await,
            None => crate::elicitation::answer(server, &params).await,
        };
        if let Some(result) = answered {
            return Some(json!({ "result": result, "jsonrpc": "2.0", "id": request.get("id")?.clone() }));
        }
    }
    answer_server_request(server, request, cwd)
}

fn resolve_endpoint(base: &str, endpoint: &str) -> Result<String, String> {
    let base = reqwest::Url::parse(base).map_err(|error| error.to_string())?;
    let resolved = base.join(endpoint).map_err(|error| error.to_string())?;
    if resolved.origin() != base.origin() {
        return Err(format!("Endpoint origin does not match connection origin: {}", resolved.origin().ascii_serialization()));
    }
    Ok(resolved.to_string())
}

const MAX_HTTP_SSE_EVENT: usize = 1024 * 1024;
const RPC_EVENT_LIMIT: usize = 16 * 1024 * 1024;

struct HttpSseDecoder {
    line: Vec<u8>,
    data: String,
    id: String,
    event: String,
    after_cr: bool,
    first_line: bool,
    limit: usize,
}

impl HttpSseDecoder {
    fn new() -> Self {
        Self::with_limit(MAX_HTTP_SSE_EVENT)
    }

    fn with_limit(limit: usize) -> Self {
        Self { line: Vec::new(), data: String::new(), id: String::new(),
            event: String::new(), after_cr: false, first_line: true, limit }
    }

    fn push(&mut self, byte: u8, last_id: &mut String, retry: &mut Option<Duration>) -> Result<Option<Value>> {
        if self.after_cr {
            self.after_cr = false;
            if byte == b'\n' { return Ok(None); }
        }
        if byte != b'\r' && byte != b'\n' {
            if self.line.len().saturating_add(self.data.len()) >= self.limit {
                return Err(anyhow!("MCP event exceeds size limit"));
            }
            self.line.push(byte);
            return Ok(None);
        }
        self.after_cr = byte == b'\r';
        let mut line = String::from_utf8_lossy(&self.line).into_owned();
        self.line.clear();
        if self.first_line {
            self.first_line = false;
            if line.starts_with('\u{feff}') { line.drain(..'\u{feff}'.len_utf8()); }
        }
        if line.is_empty() {
            let id = std::mem::take(&mut self.id);
            let payload = std::mem::take(&mut self.data);
            let event = std::mem::take(&mut self.event);
            if !id.is_empty() {
                *last_id = id;
            }
            if !payload.is_empty() && (event.is_empty() || event == "message") {
                return Ok(serde_json::from_str(payload.strip_suffix('\n').unwrap_or(&payload)).ok());
            }
            return Ok(None);
        }
        if line.starts_with(':') { return Ok(None); }
        let (field, value) = line.split_once(':').unwrap_or((&line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "data" => {
                if self.data.len().saturating_add(value.len()).saturating_add(1) > self.limit {
                    return Err(anyhow!("MCP event exceeds size limit"));
                }
                self.data.push_str(value);
                self.data.push('\n');
            }
            "event" => self.event = value.to_string(),
            "id" if !value.contains('\0') => self.id = value.to_string(),
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                if let Ok(ms) = value.parse::<u64>() { *retry = Some(Duration::from_millis(ms)); }
            }
            _ => {}
        }
        Ok(None)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PostReply {
    Buffered,
    Request,
    Subscription,
}

async fn read_post_stream(response: reqwest::Response, completions: Completions, tx: &mpsc::Sender<Result<Value>>) -> Result<()> {
    let mut stream = response.bytes_stream();
    let mut decoder = HttpSseDecoder::with_limit(RPC_EVENT_LIMIT);
    let mut last_id = String::new();
    let mut retry = None;
    while let Some(chunk) = stream.next().await {
        for byte in chunk.map_err(reqwest::Error::without_url)? {
            if let Some(value) = decoder.push(byte, &mut last_id, &mut retry)? {
                let value = checked_rpc_message(value).ok_or_else(unreadable_response)?;
                if !completions.hears(&value) && tx.send(Ok(value)).await.is_err() { return Ok(()); }
            }
        }
    }
    Ok(())
}

fn read_posted(
    response: reqwest::Response,
    completions: Completions,
) -> (tokio_util::task::AbortOnDropHandle<()>, mpsc::Receiver<Result<Value>>) {
    let (tx, rx) = mpsc::channel(16);
    let reader = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        if let Err(error) = read_post_stream(response, completions, &tx).await {
            let _ = tx.send(Err(error)).await;
        }
    }));
    (reader, rx)
}

fn valid_http_rpc_response(message: &Value) -> bool {
    let Some(object) = message.as_object() else { return false };
    if message.str_at("jsonrpc") != Some("2.0") {
        return false;
    }
    let integer = |value: &Value| value.as_f64().is_some_and(|number| number.is_finite() && number.fract() == 0.0);
    let valid_id = |id: &Value| id.is_string() || integer(id);
    let id = object.get("id");
    if object.contains_key("result") {
        object.keys().all(|key| matches!(key.as_str(), "jsonrpc" | "id" | "result"))
            && id.is_some_and(valid_id)
            && object.get("result").is_some_and(|result|
                result.as_object().is_some_and(|result|
                    result.get("_meta").is_none_or(Value::is_object)))
    } else {
        object.keys().all(|key| matches!(key.as_str(), "jsonrpc" | "id" | "error"))
            && id.is_none_or(valid_id)
            && object.get("error").is_some_and(|error|
                error.get("code").is_some_and(integer)
                    && error.str_at("message").is_some())
    }
}

async fn sleep_http_retry(delay: Duration) {
    if let Some(deadline) = tokio::time::Instant::now().checked_add(delay) {
        tokio::time::sleep_until(deadline).await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn spawn_http_reader(
    server: String,
    client: reqwest::Client,
    url: String,
    session_id: Option<String>,
    current_session: Arc<parking_lot::RwLock<Option<String>>>,
    in_flight: InFlight,
    reader_failure: tokio::sync::watch::Sender<u64>,
    protocol_version: Option<String>,
    accept: Option<reqwest::header::HeaderValue>,
    content_type: Option<reqwest::header::HeaderValue>,
    responses: mpsc::UnboundedSender<Value>,
    cwd: PathBuf,
    mut state: tokio::sync::watch::Receiver<LifecycleState>,
    generation: u64,
    completions: Completions,
) -> (tokio::task::JoinHandle<()>, tokio::sync::oneshot::Receiver<()>) {
    fn reply_post(
        client: &reqwest::Client,
        url: &str,
        session_id: &Option<String>,
        protocol_version: &Option<String>,
        accept: &Option<reqwest::header::HeaderValue>,
        content_type: &Option<reqwest::header::HeaderValue>,
    ) -> reqwest::RequestBuilder {
        let mut post = client.post(url)
            .timeout(REQUEST_TIMEOUT)
            .header("accept", accept.clone().unwrap_or_else(|| reqwest::header::HeaderValue::from_static("application/json, text/event-stream")))
            .header("content-type", content_type.clone().unwrap_or_else(|| reqwest::header::HeaderValue::from_static("application/json")));
        if let Some(id) = session_id { post = post.header("mcp-session-id", id); }
        if let Some(version) = protocol_version { post = post.header("mcp-protocol-version", version); }
        post
    }
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let request_state = state.clone();
        let work = async {
            let mut started = Some(started_tx);
            let mut last_id = String::new();
            let mut retry = None;
            let mut reconnect_attempt: Option<u32> = None;
            let mut replies = tokio::task::JoinSet::new();
            let mut pending = std::collections::VecDeque::<(reqwest::RequestBuilder, Value)>::new();
            // A question's answer arrives later than this stream reads: it is
            // computed off the loop and posted when it is ready, so the stream
            // keeps hearing the server's other messages — its completion
            // notifications included — while the question waits.
            let mut questions = tokio::task::JoinSet::new();
            let mut answered = std::collections::VecDeque::<Value>::new();
            let spawn_reply = |replies: &mut tokio::task::JoinSet<()>, post: reqwest::RequestBuilder, reply: Value| {
                let request_state = request_state.clone();
                let current_session = current_session.clone();
                let session_id = session_id.clone();
                replies.spawn(async move {
                    let send = post.json(&reply).send();
                    tokio::pin!(send);
                    let _ = std::future::poll_fn(|cx| {
                        let current = request_state.borrow();
                        let credential = current_session.read();
                        if !current.enabled || current.generation != generation || *credential != session_id {
                            return std::task::Poll::Ready(None);
                        }
                        send.as_mut().poll(cx).map(Some)
                    }).await;
                });
            };
            loop {
                let mut request = client.get(&url).header("accept",
                    accept.clone().unwrap_or_else(|| reqwest::header::HeaderValue::from_static("text/event-stream")));
                if let Some(id) = &session_id { request = request.header("mcp-session-id", id); }
                if let Some(version) = &protocol_version { request = request.header("mcp-protocol-version", version); }
                if !last_id.is_empty() { request = request.header("last-event-id", &last_id); }
                let send = request.send();
                tokio::pin!(send);
                let response = tokio::time::timeout(REQUEST_TIMEOUT, std::future::poll_fn(|cx| {
                    let current = request_state.borrow();
                    let credential = current_session.read();
                    let result = if current.enabled && current.generation == generation && *credential == session_id {
                        send.as_mut().poll(cx).map(Some)
                    } else {
                        std::task::Poll::Ready(None)
                    };
                    if let Some(started) = started.take() { let _ = started.send(()); }
                    result
                })).await;
                let response = match response {
                    Ok(None) => break,
                    Ok(Some(Ok(response))) if response.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED => break,
                    Ok(Some(Ok(response))) if response.status().is_success() => response,
                    _ => {
                        let Some(attempt) = reconnect_attempt else { break };
                        let next = attempt + 1;
                        if next >= 2 { break; }
                        reconnect_attempt = Some(next);
                        sleep_http_retry(retry.unwrap_or(Duration::from_millis(1500))).await;
                        continue;
                    }
                };
                last_id.clear();
                let mut decoder = HttpSseDecoder::with_limit(RPC_EVENT_LIMIT);
                let mut received_response = false;
                let mut overloaded = false;
                let mut stream = response.bytes_stream();
                'listen: loop {
                    while replies.len() < 16 {
                        let next = match answered.pop_front() {
                            Some(reply) => Some((reply_post(&client, &url, &session_id, &protocol_version, &accept, &content_type), reply)),
                            None => pending.pop_front(),
                        };
                        let Some((post, reply)) = next else { break };
                        spawn_reply(&mut replies, post, reply);
                    }
                    let chunk = tokio::select! {
                        chunk = stream.next() => chunk,
                        Some(answer) = questions.join_next(), if !questions.is_empty() => {
                            if let Ok(Some(reply)) = answer { answered.push_back(reply); }
                            continue;
                        }
                        _ = replies.join_next(), if !replies.is_empty() => continue,
                    };
                    let Some(chunk) = chunk else { break };
                    let Ok(chunk) = chunk else { break };
                    for byte in chunk {
                        let Ok(message) = decoder.push(byte, &mut last_id, &mut retry) else { return };
                        let Some(message) = message else { continue };
                        let Some(message) = checked_rpc_message(message) else { continue };
                        let is_response = message.get("method").is_none();
                        received_response |= is_response;
                        if message.get("method").is_some() {
                            if message.get("id").is_none() {
                                // Heard on this connection even with no request
                                // in flight; never routed by server name.
                                if completions.hears(&message) {
                                    continue;
                                }
                                handle_server_notification(&server, generation, &message);
                            } else if message.str_at("method") == Some("elicitation/create") {
                                let (server, cwd, completions) = (server.clone(), cwd.clone(), completions.clone());
                                questions.spawn(async move {
                                    answer_server_request_from(&server, &message, &cwd, Some(&completions)).await
                                });
                            } else if let Some(reply) = answer_server_request(&server, &message, &cwd) {
                                while replies.try_join_next().is_some() {}
                                while replies.len() < 16 {
                                    let next = match answered.pop_front() {
                                        Some(reply) => Some((reply_post(&client, &url, &session_id, &protocol_version, &accept, &content_type), reply)),
                                        None => pending.pop_front(),
                                    };
                                    let Some((post, reply)) = next else { break };
                                    spawn_reply(&mut replies, post, reply);
                                }
                                let post = reply_post(&client, &url, &session_id, &protocol_version, &accept, &content_type);
                                if pending.is_empty() && answered.is_empty() && replies.len() < 16 {
                                    spawn_reply(&mut replies, post, reply);
                                } else {
                                    if pending.len() >= 16 {
                                        let current = request_state.borrow();
                                        let credential = current_session.read();
                                        if current.enabled && current.generation == generation
                                            && *credential == session_id
                                        {
                                            reader_failure.send_modify(|revision| *revision = revision.wrapping_add(1));
                                        }
                                        overloaded = true;
                                        break 'listen;
                                    }
                                    pending.push_back((post, reply));
                                }
                            }
                        } else if is_response {
                            let current = request_state.borrow();
                            if !current.enabled || current.generation != generation { return; }
                            let credential = current_session.read();
                            if *credential != session_id { return; }
                            // An answer to any request still waiting is handed on, once.
                            let key = message.get("id").map(Value::to_string);
                            if key.is_some_and(|key| in_flight.lock().remove(&key)) {
                                let _ = responses.send(message);
                            }
                        }
                    }
                }
                if overloaded || received_response { break; }
                reconnect_attempt = Some(0);
                sleep_http_retry(retry.unwrap_or(Duration::from_secs(1))).await;
            }
            // The GET can end before the user answers. The session, not
            // the response body, owns the outstanding replies.
            while !pending.is_empty() || !answered.is_empty() || !replies.is_empty() || !questions.is_empty() {
                while replies.len() < 16 {
                    let next = match answered.pop_front() {
                        Some(reply) => Some((reply_post(&client, &url, &session_id, &protocol_version, &accept, &content_type), reply)),
                        None => pending.pop_front(),
                    };
                    let Some((post, reply)) = next else { break };
                    spawn_reply(&mut replies, post, reply);
                }
                tokio::select! {
                    Some(answer) = questions.join_next(), if !questions.is_empty() => {
                        if let Ok(Some(reply)) = answer { answered.push_back(reply); }
                    }
                    _ = replies.join_next(), if !replies.is_empty() => {}
                }
            }
        };
        tokio::pin!(work);
        loop {
            if !state.borrow().enabled || state.borrow().generation != generation { break; }
            tokio::select! {
                biased;
                result = state.changed() => if result.is_err() { break; },
                _ = &mut work => break,
            }
        }
    });
    (handle, started_rx)
}

#[derive(Debug)]
struct SseRejected(u16);

impl std::fmt::Display for SseRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            200 => f.write_str("HTTP 200: SSE error: Invalid content type, expected \"text/event-stream\""),
            status => write!(f, "HTTP {status}: SSE error: Non-200 status code ({status})"),
        }
    }
}

impl std::error::Error for SseRejected {}

async fn open_sse(client: &reqwest::Client, url: &str) -> Result<reqwest::Response> {
    let response = client.get(url)
        .header("accept", "text/event-stream")
        .header("user-agent", user_agent())
        .send().await.map_err(|error| {
            let refused = std::error::Error::source(&error).is_some_and(|cause| {
                let text = cause.to_string().to_ascii_lowercase();
                text.contains("refused") || text.contains("tcp connect error")
            }) || error.is_connect();
            if refused {
                anyhow!("SSE error: ECONNREFUSED: Unable to connect. Is the computer able to access the url?")
            } else {
                anyhow!("SSE error: {}", error.without_url())
            }
        })?;
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Ok(response);
    }
    let event_stream = response.headers().get("content-type").and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("text/event-stream"));
    if response.status() != reqwest::StatusCode::OK || !event_stream {
        return Err(anyhow::Error::new(SseRejected(response.status().as_u16())));
    }
    Ok(response)
}

fn spawn_sse_reader(
    server: String,
    generation: u64,
    response: reqwest::Response,
    url: String,
    endpoint: Arc<tokio::sync::Mutex<Option<Result<String, String>>>>,
    responses: mpsc::UnboundedSender<Value>,
    completions: Completions,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut stream = response.bytes_stream();
        let mut buffer: Vec<u8> = Vec::new();
        let mut event = String::new();
        let mut data = String::new();
        while let Some(chunk) = stream.next().await {
            let Ok(bytes) = chunk else { break };
            buffer.extend_from_slice(&bytes);
            while let Some(index) = buffer.iter().position(|byte| *byte == b'\n') {
                // Decoded once the line is whole, as the reference's streaming
                // TextDecoder does, so a code point split across reads survives.
                let line = String::from_utf8_lossy(&buffer[..index]).trim_end_matches('\r').to_string();
                buffer.drain(..=index);
                if line.is_empty() {
                    let payload = data.trim_end_matches('\n').to_string();
                    if event == "endpoint" {
                        let resolved = resolve_endpoint(&url, payload.trim());
                        let refused = resolved.is_err();
                        *endpoint.lock().await = Some(resolved);
                        if refused {
                            return;
                        }
                    } else if let Some(value) = serde_json::from_str(&payload).ok().and_then(checked_rpc_message) {
                        // A completion is heard on this connection even with
                        // no request in flight; it is never routed by name.
                        if !completions.hears(&value) {
                            let _ = responses.send(value);
                        }
                    }
                    event.clear();
                    data.clear();
                } else if let Some(rest) = line.strip_prefix("event:") {
                    event = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("data:") {
                    data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
                    data.push('\n');
                }
            }
        }
        drop(responses);
        if matches!(*endpoint.lock().await, Some(Ok(_))) {
            event_stream_lost(server, generation);
        }
    })
}

fn event_stream_lost(server: String, generation: u64) {
    tokio::spawn(async move {
        let lock = lifecycle_lock(&server);
        let _guard = lock.lock().await;
        if !generation_is_current(&server, generation) || status_of(&server).as_deref() != Some("connected") {
            return;
        }
        crate::skills::debug_log_line(&format!("MCP server \"{server}\": Closing transport (event stream lost)"));
        drop_server_inner(&server).await;
        mark_status(&server, "failed");
        spawn_auto_reconnect(&server);
    });
}

const MCP_BASELINE_ENV: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TMPDIR", "LANG",
];

fn apply_mcp_env(
    cmd: &mut Command,
    allowlist_raw: Option<&str>,
    server_env: &BTreeMap<String, String>,
) {
    let mut inherited_bearer = std::env::var_os(BEDROCK_BEARER);
    if let Some(raw) = allowlist_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let allowed: std::collections::HashSet<&str> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        cmd.env_clear();
        for (key, value) in std::env::vars_os() {
            let Some(name) = key.to_str() else { continue };
            if MCP_BASELINE_ENV.contains(&name)
                || name.starts_with("LC_")
                || allowed.contains(name)
            {
                cmd.env(key, value);
            }
        }
        if !allowed.contains(BEDROCK_BEARER) {
            inherited_bearer = None;
        }
    } else {
        for change in crate::sandbox::scrub::process_changes() {
            match change {
                crate::sandbox::scrub::Change::Remove(name) => { cmd.env_remove(name); }
                crate::sandbox::scrub::Change::Set(name, value) => { cmd.env(name, value); }
            }
        }
    }
    cmd.env_remove(PLUGIN_FEATURE_FLAGS);
    cmd.envs(server_env);
    let lent: Vec<std::ffi::OsString> = std::env::vars_os()
        .map(|(key, _)| key)
        .chain(server_env.keys().map(std::ffi::OsString::from))
        .filter(|key| key.to_str().is_some_and(|key| key.eq_ignore_ascii_case(LENT_TO)))
        .collect();
    for key in lent {
        cmd.env_remove(key);
    }
    let named = |key: &str| key == BEDROCK_BEARER || (cfg!(windows) && key.eq_ignore_ascii_case(BEDROCK_BEARER));
    let mut spellings = server_env.iter().filter(|(key, _)| named(key)).map(|(_, value)| value.as_str()).peekable();
    let empty = if spellings.peek().is_some() {
        spellings.any(str::is_empty)
    } else {
        inherited_bearer.is_some_and(|value| value.is_empty())
    };
    if empty {
        for key in server_env.keys().filter(|key| named(key)) {
            cmd.env_remove(key);
        }
        cmd.env_remove(BEDROCK_BEARER);
    }
}

const BEDROCK_BEARER: &str = "AWS_BEARER_TOKEN_BEDROCK";
const LENT_TO: &str = "CLAUDE_MCP_LENT_TO";
const PLUGIN_FEATURE_FLAGS: &str = "CLAUDE_PLUGIN_FEATURE_FLAGS";

/// Up to this much of a stdio server's stderr is kept for its connect report.
const STDERR_CAPTURE_LIMIT: usize = 64 * 1024 * 1024;

/// What a stdio server writes to stderr while it connects, reported to the
/// MCP log once the connect settles (or the connection is dropped). Output
/// after that is still read, and dropped, so the server never blocks on a
/// full pipe.
struct StderrLog {
    server: String,
    captured: Arc<parking_lot::Mutex<Option<String>>>,
}

impl StderrLog {
    fn start(server: &str, mut stderr: tokio::process::ChildStderr) -> StderrLog {
        use tokio::io::AsyncReadExt;
        let captured = Arc::new(parking_lot::Mutex::new(Some(String::new())));
        let sink = captured.clone();
        tokio::spawn(async move {
            let mut chunk = vec![0u8; 8192];
            loop {
                let read = match stderr.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => read,
                };
                if let Some(text) = sink.lock().as_mut().filter(|text| text.len() < STDERR_CAPTURE_LIMIT) {
                    text.push_str(&String::from_utf8_lossy(&chunk[..read]));
                }
            }
        });
        StderrLog { server: server.to_string(), captured }
    }

    /// Logs what was captured so far and stops capturing.
    fn report(&self) {
        let Some(text) = self.captured.lock().take() else { return };
        if !text.is_empty() {
            crate::skills::debug_log_at("ERROR", &format!("MCP server \"{}\" Server stderr: {text}", self.server));
        }
    }
}

impl Drop for StderrLog {
    fn drop(&mut self) {
        self.report();
    }
}

fn spawn_stdio(
    server: &str,
    generation: u64,
    config: &ServerConfig,
    responses: mpsc::UnboundedSender<Value>,
    completions: Completions,
) -> Result<(Link, StderrLog)> {
    let command = config
        .command
        .as_ref()
        .ok_or_else(|| anyhow!("Spread syntax requires ...iterable not be null or undefined"))?;
    crate::execution_policy::check_server(server, config)?;
    let mode = crate::plugin_market::made_lockfile::launch_mode();
    let mut launched: Option<(String, Vec<String>)> = None;
    if let Some(source) = config.plugin_source.as_deref().filter(|_| mode == "on" || mode == "enforce") {
        if matches!(command.to_ascii_lowercase().as_str(), "npx" | "npx.cmd" | "npx.exe" | "npx.bat" | "npx.ps1" | "npx.com") {
            use crate::plugin_market::made_lockfile::{launch_from_made_lockfile, Launch};
            match launch_from_made_lockfile(source, &config.args, None, false, mode == "enforce") {
                Launch::Program { command, args } => launched = Some((command, args)),
                Launch::Refused(message) => return Err(anyhow!(message)),
                Launch::AsDeclared(_) => {}
            }
        }
    }
    let (command, args) = match &launched {
        Some((command, args)) => (command, args),
        None => (command, &config.args),
    };
    // `CLAUDE_CODE_SHELL_PREFIX` wraps a stdio server too: the prefix runs
    // with the server's quoted command line as its one argument.
    let mut cmd = if crate::execution_policy::hardened() {
        // Never let a prefix or a plugin launcher replace approved argv.
        anyhow::ensure!(launched.is_none(), "Dario refused an indirect MCP launcher.");
        let cwd = std::env::current_dir()?;
        let policy = crate::sandbox::Policy::session();
        let wrap = match crate::sandbox::confine(&policy, &cwd, &[], command, false, true) {
            crate::sandbox::Confinement::Sandboxed(wrap) => wrap,
            crate::sandbox::Confinement::Refused(reason) => return Err(anyhow!(reason)),
            crate::sandbox::Confinement::Unsandboxed { .. } => return Err(anyhow!("MCP requires the sandbox.")),
        };
        let argv: Vec<std::ffi::OsString> = std::iter::once(command).chain(args.iter()).map(Into::into).collect();
        let wrapped = crate::sandbox::wrap_argv(&wrap, &argv);
        let mut child = crate::platform::command_async(&wrapped[0]);
        child.args(&wrapped[1..]).current_dir(cwd);
        policy.set_proxy_env(&mut child, command);
        policy.withhold_credential_env(&mut child);
        child
    } else {
        let prefixed = crate::tools::bash::prefixed_mcp(command, args);
        let mut cmd = match &prefixed {
            Some((prefix, args)) => {
                let mut cmd = crate::platform::command_async(prefix);
                cmd.args(args);
                cmd
            }
            None => {
                let mut cmd = crate::platform::command_async(command);
                cmd.args(args);
                cmd
            }
        };
        let allowlist = std::env::var("CLAUDE_CODE_MCP_ALLOWLIST_ENV").ok();
        apply_mcp_env(&mut cmd, allowlist.as_deref(), &config.env);
        cmd
    };
    // Stdio servers have three private pipes. Do not make Python and its
    // subprocesses share the terminal's console or its control events.
    #[cfg(windows)]
    cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    let mut child: Child = cmd
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(!cfg!(unix))
        .spawn()
        .map_err(|error| {
            let (code, message) = crate::node_path::spawn_error(&error, command, config.env.get("PATH").map(String::as_str), "stdio");
            anyhow::Error::new(SpawnFailed { code, message })
        })?;
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let stderr = StderrLog::start(server, child.stderr.take().ok_or_else(|| anyhow!("no stderr"))?);
    let (writes, mut pending) = mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        while let Some(value) = pending.recv().await {
            let mut line = match serde_json::to_string(&value) {
                Ok(line) => line,
                Err(_) => continue,
            };
            line.push('\n');
            if stdin.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdin.flush().await.is_err() {
                break;
            }
        }
    });
    #[cfg(unix)]
    drop(writer);
    let replies = writes.clone();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let server = server.to_string();
    tokio::spawn(async move {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(value) = serde_json::from_str(trimmed).ok().and_then(checked_rpc_message) else {
                continue;
            };
            if value.get("method").is_some() && value.get("id").is_some() {
                // A question waits on its answerer without holding up the
                // server's other messages.
                if value.str_at("method") == Some("elicitation/create") {
                    let (replies, server, cwd, completions) = (replies.clone(), server.clone(), cwd.clone(), completions.clone());
                    tokio::spawn(async move {
                        if let Some(reply) = answer_server_request_from(&server, &value, &cwd, Some(&completions)).await {
                            let _ = replies.send(reply);
                        }
                    });
                } else if let Some(reply) = answer_server_request(&server, &value, &cwd) {
                    let _ = replies.send(reply);
                }
                continue;
            }
            // The stream owns its messages even when no RPC is waiting.
            if completions.0.events.get().is_some_and(|routes| routes.route(&value)) || completions.hears(&value) {
                continue;
            }
            // A list change can follow the last RPC answer. No waiter will
            // drain it if the next call needs a tool the change introduces.
            if value.str_at("method").is_some_and(|method| handle_list_change(&server, generation, method)) {
                continue;
            }
            if responses.send(value).is_err() {
                break;
            }
        }
        if let Some(routes) = completions.0.events.get() {
            routes.closed();
        }
    });
    Ok((
        Link::Stdio {
            writes,
            child: Some(stdio_exit::ServerChild(child, #[cfg(windows)] writer.abort_handle())),
        },
        stderr,
    ))
}

const WS_MESSAGE_CAP: usize = 16 * 1024 * 1024;
const UNREADABLE_RESPONSE: i64 = -32070;
const UNREADABLE_MESSAGE: &str = "The server's response is not a valid MCP response, so it was not read. The request may have run.";

fn unreadable_response() -> anyhow::Error {
    anyhow::Error::new(RpcError {
        code: Some(UNREADABLE_RESPONSE),
        message: UNREADABLE_MESSAGE.into(),
        data: Some(json!({"answerNotRead":true})),
    })
}

fn checked_rpc_message(value: Value) -> Option<Value> {
    let object = value.as_object()?;
    if object.str_at("jsonrpc") != Some("2.0") {
        return None;
    }
    if object.contains_key("method") {
        return Some(value);
    }
    let id = object.get("id")?;
    if valid_http_rpc_response(&value) {
        return Some(value);
    }
    if !id.is_number() {
        return None;
    }
    crate::skills::debug_log_at("ERROR", &format!("MCP response {id} does not fit the MCP message schema"));
    let empty = object.get("result").is_none_or(Value::is_null);
    let detail = object.get("error").and_then(|error| match error {
        Value::String(message) if !message.is_empty() => Some((None, message.clone(), None)),
        Value::Object(map) => map.non_empty_str("message").map(|message| (map.i64_at("code"), message.to_string(), map.get("data").cloned())),
        _ => None,
    });
    Some(match detail {
        Some((code, message, data)) if empty => json!({
            "jsonrpc": "2.0", "id": id,
            "error": { "code": code.unwrap_or(-32603), "message": message, "data": data },
        }),
        _ => json!({
            "jsonrpc": "2.0", "id": id,
            "error": {
                "code": UNREADABLE_RESPONSE,
                "message": UNREADABLE_MESSAGE,
                "data": { "answerNotRead": true },
            },
        }),
    })
}

enum WsOut {
    Text(String),
    Pong(Vec<u8>),
    Close,
}

async fn spawn_ws(config: &ServerConfig, responses: mpsc::UnboundedSender<Value>, completions: Completions) -> Result<Link> {
    let url = config.url.clone().ok_or_else(|| anyhow!("MCP WebSocket server has no url"))?;
    let epoch = config.extra.u64_at("ideEpoch")
        .ok_or_else(|| anyhow!("IDE connection has no epoch"))?;
    let mut headers = vec![("User-Agent", format!("claude-code/{} (cli)", config::VERSION))];
    if let Some(token) = config.extra.str_at("authToken") {
        headers.push(("X-Claude-Code-Ide-Authorization", token.to_string()));
    }
    ws_link(&url, &headers, Some(epoch), responses, completions).await
}

/// A `"type": "ws"` server: JSON-RPC messages as WebSocket text frames on the
/// `mcp` subprotocol, sent with the configured headers (and those of its
/// `headersHelper`). A dial that fails names the address it could not reach.
async fn spawn_ws_server(server: &str, config: &ServerConfig, responses: mpsc::UnboundedSender<Value>, completions: Completions) -> Result<Link> {
    let url = config.url.clone().ok_or_else(|| anyhow!("MCP WebSocket server has no url"))?;
    let configured = header_helper::headers(server, config).await?;
    let mut headers: Vec<(&str, String)> = Vec::with_capacity(configured.len() + 1);
    if !configured.contains_key(reqwest::header::USER_AGENT) {
        headers.push(("User-Agent", configured_http_user_agent()));
    }
    for (name, value) in &configured {
        headers.push((name.as_str(), value.to_str()?.to_owned()));
    }
    ws_link(&url, &headers, None, responses, completions)
        .await
        .map_err(|_| anyhow::Error::new(WsUnreachable(url)))
}

/// Runs a WebSocket MCP connection. An IDE connection (`ide_epoch`) reports
/// its notifications and its close to the IDE integration; any other server's
/// notifications reach the client like those of every other transport.
async fn ws_link(
    url: &str,
    headers: &[(&str, String)],
    ide_epoch: Option<u64>,
    responses: mpsc::UnboundedSender<Value>,
    completions: Completions,
) -> Result<Link> {
    let (mut reader, mut writer) = crate::ws::connect(url, "mcp", headers).await?;
    let (writes, mut pending) = mpsc::unbounded_channel::<WsOut>();
    tokio::spawn(async move {
        while let Some(out) = pending.recv().await {
            let sent = match out {
                WsOut::Text(text) => writer.text(&text).await,
                WsOut::Pong(payload) => writer.pong(&payload).await,
                WsOut::Close => {
                    let _ = writer.close().await;
                    break;
                }
            };
            if sent.is_err() {
                break;
            }
        }
    });
    let pongs = writes.clone();
    tokio::spawn(async move {
        let mut close = None;
        loop {
            match reader.next().await {
                Ok(crate::ws::Incoming::Text(text)) => {
                    if text.len() > WS_MESSAGE_CAP {
                        crate::skills::debug_log_at("ERROR", &format!("MCP server sent a WebSocket message over {} MiB. Claude Code did not read it and closed the connection.", WS_MESSAGE_CAP / 1024 / 1024));
                        let _ = pongs.send(WsOut::Close);
                        break;
                    }
                    let Ok(value) = serde_json::from_str::<Value>(&text) else { continue };
                    let Some(value) = checked_rpc_message(value) else { continue };
                    if value.get("method").is_some() && value.get("id").is_none() {
                        // A completion is heard on this connection even with
                        // no request in flight; it is never routed by name.
                        if completions.hears(&value) {
                            continue;
                        }
                        match ide_epoch {
                            Some(epoch) => crate::ide::on_notification(epoch, &value),
                            None => {
                                if responses.send(value).is_err() {
                                    break;
                                }
                            }
                        }
                    } else if responses.send(value).is_err() {
                        break;
                    }
                }
                Ok(crate::ws::Incoming::Ping(payload)) => {
                    let _ = pongs.send(WsOut::Pong(payload));
                }
                Ok(crate::ws::Incoming::Close(frame)) => {
                    close = frame;
                    break;
                }
                Err(_) => break,
            }
        }
        if let Some(epoch) = ide_epoch {
            crate::ide::on_closed(epoch, close);
        }
    });
    Ok(Link::Ws { writes, ide: ide_epoch.is_some() })
}

enum Link {
    Stdio {
        writes: mpsc::UnboundedSender<Value>,
        child: Option<stdio_exit::ServerChild>,
    },
    Http {
        client: reqwest::Client,
        url: String,
        session: Arc<parking_lot::RwLock<Option<String>>>,
        protocol_version: Option<String>,
        responses: mpsc::UnboundedSender<Value>,
        headers: Arc<[(&'static str, String)]>,
        configured_authorization: bool,
        configured_http: bool,
        stream_client: Option<reqwest::Client>,
        accept: Option<reqwest::header::HeaderValue>,
        content_type: Option<reqwest::header::HeaderValue>,
        reader: Option<tokio::task::JoinHandle<()>>,
        auth: Option<Arc<tokio::sync::Mutex<crate::mcp_oauth::Provider>>>,
    },
    Sse {
        client: reqwest::Client,
        endpoint: Arc<tokio::sync::Mutex<Option<Result<String, String>>>>,
        session: Arc<parking_lot::RwLock<Option<String>>>,
        protocol_version: Option<String>,
        reader: tokio::task::JoinHandle<()>,
    },
    Ws {
        writes: mpsc::UnboundedSender<WsOut>,
        ide: bool,
    },
}

impl Link {
    fn close(&self) {
        match self {
            Self::Http { reader: Some(reader), .. } => reader.abort(),
            Self::Sse { reader, .. } => reader.abort(),
            Self::Ws { writes, .. } => {
                let _ = writes.send(WsOut::Close);
            }
            _ => {}
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.close();
    }
}
type InFlight = Arc<parking_lot::Mutex<std::collections::HashSet<String>>>;

struct InFlightGuard {
    in_flight: InFlight,
    key: String,
}

impl InFlightGuard {
    fn new(in_flight: &InFlight, key: String) -> Self {
        in_flight.lock().insert(key.clone());
        Self { in_flight: in_flight.clone(), key }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.lock().remove(&self.key);
    }
}

struct Post {
    server: String,
    message: Value,
    reply: PostReply,
    timeout: Duration,
    to: PostTo,
}

enum PostTo {
    Http {
        client: reqwest::Client,
        url: String,
        session: Arc<parking_lot::RwLock<Option<String>>>,
        protocol_version: Option<String>,
        responses: mpsc::UnboundedSender<Value>,
        headers: Arc<[(&'static str, String)]>,
        configured_authorization: bool,
        configured_http: bool,
        health_check: bool,
        accept: Option<reqwest::header::HeaderValue>,
        content_type: Option<reqwest::header::HeaderValue>,
        auth: Option<Arc<tokio::sync::Mutex<crate::mcp_oauth::Provider>>>,
        listening: bool,
        in_flight: InFlight,
        modern: bool,
        param_headers: Vec<(String, String)>,
    },
    Sse {
        client: reqwest::Client,
        endpoint: Arc<tokio::sync::Mutex<Option<Result<String, String>>>>,
        session: Arc<parking_lot::RwLock<Option<String>>>,
        protocol_version: Option<String>,
    },
}

struct HealthRejection(reqwest::Response);

impl std::fmt::Debug for HealthRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HealthRejection")
    }
}

impl std::fmt::Display for HealthRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: Error POSTing to endpoint", self.0.status().as_u16())
    }
}

impl std::error::Error for HealthRejection {}

impl HealthRejection {
    async fn issue(mut self, config: &ServerConfig) -> String {
        let mut bytes = Vec::new();
        while let Ok(Some(chunk)) = self.0.chunk().await {
            let take = chunk.len().min(8192 - bytes.len());
            bytes.extend_from_slice(&chunk[..take]);
            if bytes.len() == 8192 { break; }
        }
        let body = String::from_utf8_lossy(&bytes);
        let mut text = if self.0.status() == reqwest::StatusCode::UNAUTHORIZED {
            let mut text = ConfiguredAuthorizationRejected.issue(false);
            if !body.trim().is_empty() {
                text.push_str(" Error detail: ");
            }
            text
        } else {
            format!("{self}: ")
        };
        text.push_str(&body);
        shown_issue(&redact::config_text(config, &text))
    }
}

struct Posted {
    stream: Option<reqwest::Response>,
    initialized_accepted: Option<bool>,
}

impl Post {
    async fn run(self) -> Result<Posted> {
        let Post { server, message, reply, timeout, to } = self;
        let is_notification = message.get("id").is_none();
        let mut posted = Posted { stream: None, initialized_accepted: None };
        match to {
            PostTo::Http {
                client, url, session, protocol_version, responses, headers, configured_authorization,
                configured_http, health_check, accept, content_type, auth, listening, in_flight, modern, param_headers,
            } => {
                let discover = message.str_at("method") == Some("server/discover");
                let mut challenged = false;
                let mut sent_oauth_token = false;
                let response = loop {
                    let mut request = client.post(url.as_str());
                    if reply != PostReply::Subscription { request = request.timeout(timeout); }
                    let mut request = request
                        .header("accept", accept.clone().unwrap_or_else(|| reqwest::header::HeaderValue::from_static("application/json, text/event-stream")))
                        .header("content-type", content_type.clone().unwrap_or_else(|| reqwest::header::HeaderValue::from_static("application/json")));
                    let version = protocol_version
                        .clone()
                        .or_else(|| discover.then(|| DISCOVERY_PROTOCOL.to_string()));
                    if let Some(version) = version {
                        request = request.header("mcp-protocol-version", version);
                    }
                    if discover {
                        request = request.header("mcp-method", "server/discover");
                    } else if modern {
                        // `Mcp-Method` names the request, `Mcp-Name` the tool, prompt or resource it addresses.
                        if let Some(method) = message.str_at("method") {
                            request = request.header("mcp-method", method);
                            if let Some(name) = modern::routing_name(method, message.get("params")) {
                                request = request.header("mcp-name", name);
                            }
                        }
                        for (name, value) in &param_headers {
                            request = request.header(name.as_str(), value.as_str());
                        }
                    }
                    for (name, value) in headers.iter() {
                        request = request.header(*name, value);
                    }
                    if artifacts_laptop::owns(&server, &url) {
                        request = artifacts_laptop::sign(request).await?;
                    }
                    if let Some(id) = session.read().as_deref() {
                        request = request.header("mcp-session-id", id);
                    }
                    if let Some(auth) = auth.as_ref() {
                        let token = auth.lock().await.access_token().await.map_err(|error| anyhow::Error::new(ProviderError(error)))?;
                        if let Some(token) = token {
                            let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))?;
                            value.set_sensitive(true);
                            request = request.header(reqwest::header::AUTHORIZATION, value);
                            sent_oauth_token = true;
                        }
                    }
                    let response = request.json(&message).send().await
                        .map_err(|error| if configured_http { error.without_url() } else { error })?;
                    if let Some(auth) = auth.as_ref() {
                        let status = response.status();
                        let insufficient_scope = status == reqwest::StatusCode::FORBIDDEN
                            && response.headers().get("www-authenticate").and_then(|value| value.to_str().ok())
                                .is_some_and(|header| header.contains("insufficient_scope"));
                        auth.lock().await.note_server_answer(status == reqwest::StatusCode::UNAUTHORIZED || insufficient_scope);
                    }
                    // The SDK answers a 401 by running the provider's auth and
                    // sending once more; a second 401 is the server refusing
                    // the new credentials.
                    if let (true, Some(auth)) = (response.status() == reqwest::StatusCode::UNAUTHORIZED && !is_notification, auth.as_ref()) {
                        if challenged {
                            return Err(anyhow::Error::new(NeedsAuth(reqwest::StatusCode::UNAUTHORIZED, None, None)));
                        }
                        let challenge = response.headers().get("www-authenticate").and_then(|value| value.to_str().ok()).map(str::to_string);
                        drop(response);
                        let answered = auth.lock().await.on_unauthorized(challenge.as_deref()).await;
                        match answered.map_err(|error| anyhow::Error::new(ProviderError(error)))? {
                            crate::mcp_oauth::Challenge::Retry => {
                                challenged = true;
                                continue;
                            }
                            crate::mcp_oauth::Challenge::NeedsAuth(issue) => {
                                return Err(anyhow::Error::new(ProviderError(anyhow::Error::new(NeedsAuth(reqwest::StatusCode::UNAUTHORIZED, issue, None)))));
                            }
                        }
                    }
                    break response;
                };
                let session_header = response.headers().get("mcp-session-id");
                let initialize = message.str_at("method") == Some("initialize");
                if configured_http && initialize && response.status().is_success() {
                    if session_header.is_some() {
                        let origin = reqwest::Url::parse(&url)
                            .map_err(|_| anyhow!("Invalid MCP HTTP URL"))?.origin();
                        if response.url().origin() != origin {
                            return Err(anyhow!("MCP session received from a different origin"));
                        }
                    }
                    *session.write() = session_header.and_then(|id| id.to_str().ok()).map(str::to_string);
                } else if !configured_http {
                    if let Some(id) = session_header {
                        *session.write() = id.to_str().ok().map(str::to_string);
                    }
                }
                let status = response.status();
                if configured_http && message.str_at("method") == Some("notifications/initialized") {
                    posted.initialized_accepted = Some(status == reqwest::StatusCode::ACCEPTED);
                }
                if configured_http && !status.is_success() {
                    if is_notification { return Ok(posted); }
                    if status == reqwest::StatusCode::UNAUTHORIZED && configured_authorization {
                        if health_check && initialize {
                            return Err(anyhow::Error::new(HealthRejection(response)).context(ConfiguredAuthorizationRejected));
                        }
                        return Err(anyhow::Error::new(ConfiguredAuthorizationRejected));
                    }
                    // A 403 `insufficient_scope` names the scope the call
                    // needed: the tool call's step-up flow asks the user to
                    // re-authorize for it (`Fk.requestedScope`).
                    if status == reqwest::StatusCode::FORBIDDEN {
                        let challenge = step_up::challenge(
                            response.headers().get("www-authenticate").and_then(|value| value.to_str().ok()),
                        );
                        if challenge.error.as_deref() == Some("insufficient_scope") {
                            if let Some(scope) = challenge.scope.filter(|scope| !scope.is_empty()) {
                                return Err(anyhow::Error::new(NeedsScope(scope)));
                            }
                        }
                    }
                    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
                        let body = response.text().await.unwrap_or_default();
                        return Err(anyhow::Error::new(NeedsAuth(status, None, redact::refusal_message(&body))));
                    }
                    if health_check && initialize && !sent_oauth_token && status == reqwest::StatusCode::BAD_REQUEST {
                        return Err(anyhow::Error::new(HealthRejection(response)));
                    }
                    return Err(anyhow::Error::new(HttpError { status, transport: "HTTP", body: String::new() }));
                }
                let content_type = response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let event_stream = content_type.split(';').next().is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"));
                if reply == PostReply::Subscription {
                    posted.stream = (status.is_success() && event_stream).then_some(response);
                    return Ok(posted);
                }
                if reply == PostReply::Request && status.is_success() && event_stream {
                    posted.stream = Some(response);
                    return Ok(posted);
                }
                let body = response.text().await
                    .map_err(|error| if configured_http { error.without_url() } else { error })?;
                if !status.is_success() {
                    if is_notification {
                        return Ok(posted);
                    }
                    if status == reqwest::StatusCode::UNAUTHORIZED
                        || status == reqwest::StatusCode::FORBIDDEN
                    {
                        return Err(anyhow::Error::new(NeedsAuth(status, None, None)));
                    }
                    return Err(anyhow::Error::new(HttpError { status, transport: "HTTP", body }));
                }
                if reply == PostReply::Request && body.trim().is_empty() && status != reqwest::StatusCode::ACCEPTED {
                    return Err(unreadable_response());
                }
                for value in parse_http_body(&content_type, &body)? {
                    if reply == PostReply::Request && value.get("method").is_none()
                        && (!valid_http_rpc_response(&value) || value.get("id") != message.get("id"))
                    {
                        return Err(unreadable_response());
                    }
                    if listening && value.get("method").is_none()
                        && (value.get("result").is_some() || value.get("error").is_some())
                    {
                        let key = value.get("id").map(Value::to_string);
                        if !key.is_some_and(|key| in_flight.lock().remove(&key)) { continue; }
                    }
                    let _ = responses.send(value);
                }
            }
            PostTo::Sse { client, endpoint, session, protocol_version } => {
                let url = wait_for_endpoint(&endpoint).await?;
                let mut request = client
                    .post(url)
                    .timeout(timeout)
                    .header("accept", "application/json, text/event-stream")
                    .header("content-type", "application/json")
                    .header("user-agent", user_agent());
                if let Some(version) = protocol_version.as_deref() {
                    request = request.header("mcp-protocol-version", version);
                }
                if let Some(id) = session.read().as_deref() {
                    request = request.header("mcp-session-id", id);
                }
                let response = request.json(&message).send().await?;
                if let Some(id) = response.headers().get("mcp-session-id") {
                    *session.write() = id.to_str().ok().map(str::to_string);
                }
                if !response.status().is_success() {
                    let status = response.status();
                    let body = response.text().await.unwrap_or_default();
                    if !is_notification {
                        if status == reqwest::StatusCode::UNAUTHORIZED
                            || status == reqwest::StatusCode::FORBIDDEN
                        {
                            return Err(anyhow::Error::new(NeedsAuth(status, None, None)));
                        }
                        return Err(anyhow::Error::new(HttpError { status, transport: "SSE", body }));
                    }
                }
            }
        }
        Ok(posted)
    }
}

struct Client {
    server: String,
    generation: u64,
    identity: String,
    link: Link,
    responses: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Value>>>,
    pending: inflight::Pending,
    in_flight: InFlight,
    reader_failure: tokio::sync::watch::Sender<u64>,
    next_id: u64,
    session: bool,
    initialized_accepted: bool,
    connector: bool,
    url_elicitation: bool,
    sdk: bool,
    initialization: Option<Value>,
    cwd: PathBuf,
    modern: Option<ModernSession>,
    param_decls: BTreeMap<String, Vec<modern::HeaderDecl>>,
    completions: Completions,
    discover_unsupported: bool,
    negotiation: negotiation::Negotiation,
    terminal_errors: u32,
    stderr: Option<StderrLog>,
}

struct ModernSession {
    capabilities: Value,
    server_capabilities: Value,
    listen_next: u64,
    subscription: Option<ListSubscription>,
}

enum ListSubscription {
    Stdio,
    Http {
        reader: tokio_util::task::AbortOnDropHandle<bool>,
        opened: tokio::time::Instant,
    },
}

async fn read_list_subscription(
    response: reqwest::Response, server: String, generation: u64, id: String, filter: Value,
    acknowledged: tokio::sync::oneshot::Sender<()>,
) -> bool {
    let mut state = lifecycle_state(&server).subscribe();
    let mut stream = response.bytes_stream();
    let mut decoder = HttpSseDecoder::new();
    let mut last_id = String::new();
    let mut retry = None;
    let mut acknowledged = Some(acknowledged);
    loop {
        if !generation_is_current(&server, generation) { return false; }
        let chunk = tokio::select! {
            biased;
            changed = state.changed() => {
                if changed.is_err() { return false; }
                continue;
            }
            chunk = stream.next() => chunk,
        };
        let Some(Ok(chunk)) = chunk else { return false };
        for byte in chunk {
            let Ok(message) = decoder.push(byte, &mut last_id, &mut retry) else { return false };
            let Some(message) = message else { continue };
            if message.str_at("jsonrpc") != Some("2.0") { continue; }
            if message.str_at("method") == Some("notifications/cancelled")
                && message.pointer("/params/requestId").and_then(Value::as_str) == Some(id.as_str())
            {
                return false;
            }
            if let Some(outcome) = modern::settles_listen(&message, &id) {
                if outcome.is_err() { return message.get("result").is_some(); }
                if let Some(ack) = acknowledged.take() { let _ = ack.send(()); }
            } else if acknowledged.is_none() && message.get("id").is_none()
                && modern::list_notification(&filter, &message) && generation_is_current(&server, generation)
            {
                handle_server_notification(&server, generation, &message);
            }
        }
    }
}

impl Client {
    async fn connect(server: &str, config: &ServerConfig, session: bool) -> Result<Client> {
        let mut approval = crate::execution_policy::check_server(server, config);
        if let Some(url) = config.url.as_deref().and_then(|url| reqwest::Url::parse(url).ok()) {
            if approval.is_ok() {
                approval = crate::security_settings::confirm(&url, crate::security_settings::Service::Mcp)
                    .await.map_err(anyhow::Error::msg);
            }
            crate::privacy::observe(&url, crate::privacy::Purpose::Mcp, 0, approval.is_ok(), false);
        }
        approval?;
        if crate::execution_policy::hardened() && config.transport_name() == "stdio"
            && ((server == COMPUTER_USE && policy::computer_use::local(config)) || crate::chrome::runs_in_process(server))
        {
            return Err(anyhow!("Dario cannot sandbox an in-process MCP server."));
        }
        let generation = lifecycle_state(server).borrow().generation;
        // One channel per established transport incarnation: a same-name
        // replacement dials a new one, and never hears the old one's flows.
        let completions = Completions::new(server);
        if session {
            modern::note_negotiated(server, None);
        }
        let (tx, responses) = mpsc::unbounded_channel::<Value>();
        let mut stderr = None;
        let link = match config.transport_name().as_str() {
            "stdio" if server == COMPUTER_USE && policy::computer_use::local(config) => {
                Link::Stdio { writes: policy::computer_use::start(tx)?, child: None }
            }
            "stdio" if crate::chrome::runs_in_process(server) => {
                if !crate::chrome::org_allows() {
                    return Err(anyhow!("Blocked by enterprise managed policy"));
                }
                Link::Stdio { writes: crate::chrome::server::start_in_process(&config.env, tx), child: None }
            }
            "stdio" => {
                let (link, log) = spawn_stdio(server, generation, config, tx, completions.clone())?;
                stderr = Some(log);
                link
            }
            "http" | "streamable-http" => {
                let mut url = config
                    .url
                    .clone()
                    .ok_or_else(|| anyhow!("TypeError dialing [unparseable url] (ERR_INVALID_URL)"))?;
                let mut configured_headers = header_helper::headers(server,config).await?;
                let configured_authorization = configured_headers.contains_key(reqwest::header::AUTHORIZATION);
                // The `claude-artifacts` laptop entry carries the claude.ai
                // bearer and the frame headers, and no sign-in of its own.
                let owned = artifacts_laptop::owns(server, &url);
                if owned && crate::execution_policy::hardened() {
                    return Err(anyhow!("Dario refuses MCP transports that attach the session bearer token."));
                }
                if owned {
                    artifacts_laptop::sign_headers(&mut configured_headers).await?;
                }
                if configured_authorization {
                    let mut parsed = reqwest::Url::parse(&url)?;
                    if !parsed.username().is_empty() || parsed.password().is_some() {
                        parsed.set_username("").map_err(|_| anyhow!("Invalid MCP HTTP URL"))?;
                        parsed.set_password(None).map_err(|_| anyhow!("Invalid MCP HTTP URL"))?;
                        url = parsed.to_string();
                    }
                }
                if !configured_headers.contains_key(reqwest::header::USER_AGENT) {
                    configured_headers.insert(reqwest::header::USER_AGENT, reqwest::header::HeaderValue::from_bytes(configured_http_user_agent().as_bytes())?);
                }
                if !configured_headers.contains_key(reqwest::header::ACCEPT_ENCODING) {
                    configured_headers.insert(reqwest::header::ACCEPT_ENCODING, reqwest::header::HeaderValue::from_static("identity"));
                }
                if !configured_headers.contains_key(reqwest::header::CONNECTION) {
                    configured_headers.insert(reqwest::header::CONNECTION, reqwest::header::HeaderValue::from_static("keep-alive"));
                }
                let follows = !owned && !policy::on_ingress(&url);
                let redirect = move || reqwest::redirect::Policy::custom(move |attempt| {
                    if !follows || crate::execution_policy::hardened() {
                        attempt.error("unexpected redirect")
                    } else if attempt.previous().len() > 10 {
                        attempt.error("too many redirects")
                    } else if attempt.previous().first().is_some_and(|original| original.origin() != attempt.url().origin()) {
                        attempt.stop()
                    } else {
                        attempt.follow()
                    }
                });
                // A stored sign-in rides along as the bearer token, the
                // listening GET included; each POST asks the provider again.
                let auth = (!owned && !crate::execution_policy::hardened())
                    .then(|| crate::mcp_oauth::Provider::for_connection(server, config)).flatten()
                    .map(|provider| Arc::new(tokio::sync::Mutex::new(provider)));
                if let Some(auth) = &auth {
                    let token = auth.lock().await.access_token().await.map_err(|error| anyhow::Error::new(ProviderError(error)))?;
                    if let Some(token) = token {
                        let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))?;
                        value.set_sensitive(true);
                        configured_headers.insert(reqwest::header::AUTHORIZATION, value);
                    }
                }
                let accept = configured_headers.get(reqwest::header::ACCEPT).cloned();
                let content_type = configured_headers.get(reqwest::header::CONTENT_TYPE).cloned();
                let stream_client = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
                    .default_headers(configured_headers.clone())
                    .http1_only()
                    .redirect(redirect())
                    .build()?;
                // A POST can contain private tool inputs and session headers
                // even when the server has no configured credentials.
                let builder = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
                    .default_headers(configured_headers)
                    .http1_only()
                    .timeout(REQUEST_TIMEOUT)
                    .redirect(redirect());
                Link::Http {
                    client: builder.build()?,
                    url,
                    session: Default::default(),
                    protocol_version: None,
                    responses: tx,
                    headers: Arc::new([]),
                    configured_authorization,
                    configured_http: true,
                    stream_client: Some(stream_client),
                    accept,
                    content_type,
                    reader: None,
                    auth,
                }
            }
            // A claude.ai connector is reached through Anthropic's MCP proxy
            // with the sign-in's bearer token.
            "claudeai-proxy" => {
                let id = config
                    .extra.str_at("id")
                    .ok_or_else(|| anyhow!("claude.ai connector has no id"))?;
                let token = crate::oauth::load()
                    .map(|stored| stored.access_token)
                    .ok_or_else(|| anyhow!("No claude.ai OAuth token found"))?;
                let mut headers = vec![
                    ("accept-encoding", "identity".to_string()),
                    ("authorization", format!("Bearer {token}")),
                ];
                if let Some(session) = CLAUDEAI_SESSION_ID.get() {
                    headers.push(("x-mcp-client-session-id", session.clone()));
                }
                let proxy_client = || crate::onboarding::provider::extra_roots(reqwest::Client::builder())
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent(user_agent());
                Link::Http {
                    client: proxy_client().timeout(REQUEST_TIMEOUT).build()?,
                    url: crate::startup_fetch::connector_proxy_url(id),
                    session: Default::default(),
                    protocol_version: None,
                    responses: tx,
                    headers: headers.into(),
                    configured_authorization: false,
                    configured_http: false,
                    stream_client: Some(proxy_client().build()?),
                    accept: None,
                    content_type: None,
                    reader: None,
                    auth: None,
                }
            }
            "sse" => {
                let url = config
                    .url
                    .clone()
                    .ok_or_else(|| anyhow!("MCP SSE server has no url"))?;
                // A stored sign-in authorizes the stream and its POSTs; the
                // client never follows a redirect to another origin with it.
                let builder = || crate::onboarding::provider::extra_roots(reqwest::Client::builder()).redirect(reqwest::redirect::Policy::custom(|attempt| {
                    if attempt.previous().len() > 10 {
                        attempt.error("too many redirects")
                    } else if attempt.previous().first().is_some_and(|original| original.origin() != attempt.url().origin()) {
                        attempt.stop()
                    } else {
                        attempt.follow()
                    }
                }));
                let mut headers = header_helper::headers(server, config).await?;
                let configured = headers.contains_key(reqwest::header::AUTHORIZATION);
                let mut auth = crate::mcp_oauth::Provider::for_connection(server, config);
                let mut retried = false;
                let (client, response) = loop {
                    if let Some(provider) = auth.as_mut() {
                        let token = provider.access_token().await.map_err(|error| anyhow::Error::new(ProviderError(error)))?;
                        if let Some(token) = token {
                            let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))?;
                            value.set_sensitive(true);
                            headers.insert(reqwest::header::AUTHORIZATION, value);
                        }
                    }
                    let client = builder().default_headers(headers.clone()).build()?;
                    let response = open_sse(&client, &url).await?;
                    if response.status() != reqwest::StatusCode::UNAUTHORIZED {
                        break (client, response);
                    }
                    if configured {
                        return Err(anyhow::Error::new(ConfiguredAuthorizationRejected));
                    }
                    let Some(provider) = auth.as_mut().filter(|_| !retried) else {
                        return Err(anyhow::Error::new(NeedsAuth(reqwest::StatusCode::UNAUTHORIZED, None, None)));
                    };
                    provider.note_server_answer(true);
                    let challenge = response.headers().get("www-authenticate").and_then(|value| value.to_str().ok());
                    match provider.on_unauthorized(challenge).await.map_err(|error| anyhow::Error::new(ProviderError(error)))? {
                        crate::mcp_oauth::Challenge::Retry => {
                            retried = true;
                            headers.remove(reqwest::header::AUTHORIZATION);
                        }
                        crate::mcp_oauth::Challenge::NeedsAuth(issue) => {
                            return Err(anyhow::Error::new(NeedsAuth(reqwest::StatusCode::UNAUTHORIZED, issue, None)));
                        }
                    }
                };
                let endpoint = Arc::new(tokio::sync::Mutex::new(None));
                let reader = spawn_sse_reader(server.to_string(), generation, response, url, endpoint.clone(), tx, completions.clone());
                Link::Sse {
                    client,
                    endpoint,
                    session: Default::default(),
                    protocol_version: None,
                    reader,
                }
            }
            "ws-ide" => spawn_ws(config, tx, completions.clone()).await?,
            "ws" => spawn_ws_server(server, config, tx, completions.clone()).await?,
            "sdk" => Link::Stdio { writes: crate::sdk_control::mcp::open_link(server, tx), child: None },
            other => {
                let _ = other;
                return Err(anyhow!("e.includes is not a function. (In 'e.includes()', 'e.includes' is undefined)"))
            }
        };
        Ok(Client {
            server: server.to_string(),
            generation,
            identity: connector_identity(config),
            link,
            responses: Arc::new(tokio::sync::Mutex::new(responses)),
            pending: Default::default(),
            in_flight: Default::default(),
            reader_failure: tokio::sync::watch::channel(0).0,
            next_id: 0,
            session,
            initialized_accepted: false,
            connector: config.transport_name() == "claudeai-proxy",
            url_elicitation: url_elicitation_advertised(server, config),
            sdk: config.transport_name() == "sdk",
            initialization: None,
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            modern: None,
            param_decls: BTreeMap::new(),
            completions,
            discover_unsupported: false,
            negotiation: negotiation::decide(negotiation::transport_kind(server, config), Some(config), None),
            terminal_errors: 0,
            stderr,
        })
    }

    fn enveloped(&self, message: &Value) -> Option<Value> {
        let modern = self.modern.as_ref()?;
        message.get("method")?;
        if message.pointer("/params/_meta").is_some() {
            return None;
        }
        let mut message = message.clone();
        let object = message.as_object_mut()?;
        let params = object.entry("params").or_insert_with(|| json!({}));
        params.as_object_mut()?.insert(
            "_meta".into(),
            Value::Object(modern::envelope(&client_info(), &modern.capabilities)),
        );
        Some(message)
    }

    fn note_param_headers(&mut self, tools: &mut Vec<Value>) {
        if self.modern.is_none() {
            return;
        }
        self.param_decls.clear();
        let stdio = matches!(self.link, Link::Stdio { .. });
        tools.retain(|tool| {
            let Some(schema) = tool.get("inputSchema") else { return true };
            if !schema.to_string().contains("x-mcp-header") {
                return true;
            }
            match modern::scan_header_declarations(schema) {
                Ok(declarations) => {
                    if let Some(name) = tool.str_at("name") {
                        self.param_decls.insert(name.to_string(), declarations);
                    }
                    true
                }
                Err(reason) => {
                    if !stdio {
                        crate::skills::debug_log_at("WARN", &format!("[mcp-sdk] excluding tool '{}' from tools/list: invalid x-mcp-header declaration \u{2014} {reason}", tool.get("name").and_then(Value::as_str).unwrap_or("")));
                    }
                    stdio
                }
            }
        });
    }

    async fn send(&mut self, message: &Value) -> Result<()> {
        self.send_message(message, PostReply::Buffered).await.map(drop)
    }

    async fn send_message(&mut self, message: &Value, reply: PostReply) -> Result<Option<reqwest::Response>> {
        let Some(post) = self.dispatch(message, reply)? else { return Ok(None) };
        let posted = post.run().await?;
        if let Some(accepted) = posted.initialized_accepted {
            self.initialized_accepted = accepted;
        }
        Ok(posted.stream)
    }

    fn dispatch(&self, message: &Value, reply: PostReply) -> Result<Option<Post>> {
        let enveloped = self.enveloped(message);
        let sent = enveloped.as_ref().unwrap_or(message);
        let to = match &self.link {
            Link::Ws { writes, .. } => {
                writes
                    .send(WsOut::Text(serde_json::to_string(sent)?))
                    .map_err(|_| anyhow!("MCP server closed the connection"))?;
                return Ok(None);
            }
            Link::Stdio { writes, .. } => {
                writes
                    .send(sent.clone())
                    .map_err(|_| anyhow!("MCP server is not running"))?;
                return Ok(None);
            }
            Link::Http {
                client,
                url,
                session,
                protocol_version,
                responses,
                headers,
                configured_authorization,
                configured_http,
                stream_client,
                accept,
                content_type,
                reader,
                auth,
            } => {
                let modern = self.modern.is_some();
                // A tool's `x-mcp-header` properties ride the call as `Mcp-Param-*` headers.
                let param_headers = if modern && sent.str_at("method") == Some("tools/call") {
                    sent
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .and_then(|name| self.param_decls.get(name))
                        .map(|declarations| modern::param_headers(declarations, sent.pointer("/params/arguments").unwrap_or(&Value::Null)))
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let post_client = if reply == PostReply::Subscription || (*configured_http && session.read().is_some()) {
                    stream_client.as_ref().unwrap_or(client)
                } else {
                    client
                };
                PostTo::Http {
                    client: post_client.clone(),
                    url: url.clone(),
                    session: session.clone(),
                    protocol_version: protocol_version.clone(),
                    responses: responses.clone(),
                    headers: headers.clone(),
                    configured_authorization: *configured_authorization,
                    configured_http: *configured_http,
                    health_check: !self.session,
                    accept: accept.clone(),
                    content_type: content_type.clone(),
                    auth: auth.clone(),
                    listening: reader.is_some(),
                    in_flight: self.in_flight.clone(),
                    modern,
                    param_headers,
                }
            }
            Link::Sse { client, endpoint, session, protocol_version, .. } => PostTo::Sse {
                client: client.clone(),
                endpoint: endpoint.clone(),
                session: session.clone(),
                protocol_version: protocol_version.clone(),
            },
        };
        let timeout = transport_timeout(&self.server, sent);
        let message = match enveloped {
            Some(enveloped) => enveloped,
            None => message.clone(),
        };
        Ok(Some(Post { server: self.server.clone(), message, reply, timeout, to }))
    }

    async fn wait_for(&mut self, id: &Value, post: Option<reqwest::Response>) -> Result<Option<Value>> {
        let (_post_reader, mut post_messages) = match post.map(|response| read_posted(response, self.completions.clone())) {
            Some((reader, messages)) => (Some(reader), Some(messages)),
            None => (None, None),
        };
        loop {
            let next = async { self.responses.lock().await.recv().await };
            let value = if let Some(stream) = &mut post_messages {
                tokio::select! {
                    value = stream.recv() => match value {
                        Some(value) => value?,
                        None => { post_messages = None; continue; }
                    },
                    value = next => match value {
                        Some(value) => value,
                        None => return Ok(None),
                    },
                }
            } else {
                let Some(value) = next.await else { return Ok(None) };
                value
            };
            // An answer to a request that waits outside the lock goes to its waiter.
            if value.get("method").is_none() && (value.get("result").is_some() || value.get("error").is_some()) && value.get("id") != Some(id) {
                let key = value.get("id").map(Value::to_string).unwrap_or_default();
                let waiter = self.pending.lock().remove(&key);
                if let Some(waiter) = waiter {
                    let _ = waiter.send(value);
                    continue;
                }
            }
            if value.get("id") == Some(id)
                && (value.get("result").is_some() || value.get("error").is_some())
            {
                if let Some(error) = value.get("error") {
                    let message = error.str_at("message")
                        .unwrap_or("unknown error");
                    return Err(anyhow::Error::new(RpcError {
                        code: error.i64_at("code"),
                        message: message.to_string(),
                        data: error.get("data").cloned(),
                    }));
                }
                return Ok(Some(value.get("result").cloned().unwrap_or(Value::Null)));
            }
            // This connection's completion notifications are heard here even
            // when they rode a POST body; they are never routed by name.
            if self.completions.hears(&value) {
                continue;
            }
            if value.get("method").is_some() && value.get("id").is_some() {
                let reply = answer_server_request_from(&self.server, &value, &self.cwd, Some(&self.completions)).await;
                if let Some(reply) = reply {
                    let _ = self.send(&reply).await;
                }
            } else if value.get("method").is_some() {
                handle_server_notification(&self.server, self.generation, &value);
            }
        }
    }

    async fn request(&mut self, message: &Value, id: &Value) -> Result<Value> {
        let mut failures = self.reader_failure.subscribe();
        if *failures.borrow() != 0 {
            return Err(anyhow!("MCP server request backlog exceeded"));
        }
        let _in_flight = InFlightGuard::new(&self.in_flight, id.to_string());
        let deadline = request_timeout(&self.server, message);
        let expired = timeout_error(&self.server, message);
        let is_call = message.str_at("method") == Some("tools/call");
        let idle = idle_expired(
            self.server.clone(),
            message.pointer("/params/name").and_then(Value::as_str).unwrap_or_default().to_string(),
            if is_call { tool_idle_limit(&self.server) } else { None },
        );
        let response = async {
            let post = self.send_message(message, PostReply::Request).await?;
            self.wait_for(id, post).await
        };
        tokio::select! {
            biased;
            _ = failures.changed() => Err(anyhow!("MCP server request backlog exceeded")),
            error = idle => Err(error),
            result = tokio::time::timeout(deadline, response) => match result {
                Ok(Ok(Some(result))) => Ok(result),
                Ok(Ok(None)) => Err(anyhow!("MCP server closed the connection")),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(expired),
            },
        }
    }

    async fn handshake(&mut self, skip_discovery: bool) -> Result<Value> {
        let probe_timeout = match self.negotiation {
            negotiation::Negotiation::Auto { probe } if !skip_discovery => Some(probe),
            _ => None,
        };
        if let Some(probe_timeout) = probe_timeout {
            let configured_http = matches!(self.link, Link::Http { configured_http: true, .. });
            let probe = discover_message(self.session && !configured_http, modern_url_elicitation());
            let id = probe.get("id").cloned().unwrap_or(Value::Null);
            let reply = tokio::time::timeout(probe_timeout, async {
                self.send(&probe).await?;
                self.wait_for(&id, None).await
            }).await;
            match reply {
                Ok(Ok(Some(mut discovered))) => {
                    if matches!(self.link, Link::Stdio { .. } | Link::Http { .. }) && modern::is_modern(&discovered) {
                        let capabilities = probe.pointer("/params/_meta/io.modelcontextprotocol~1clientCapabilities").cloned().unwrap_or(Value::Null);
                        let filled = modern::complete_fields("server/discover", &mut discovered);
                        modern::note_filled(&self.server, self.generation, "server/discover", &filled);
                        return Ok(self.begin_modern(&discovered, capabilities).await);
                    }
                }
                Ok(Err(e)) if e.downcast_ref::<RpcError>().is_some() => {
                    self.discover_unsupported = matches!(self.link, Link::Http { .. })
                        && e.downcast_ref::<RpcError>().is_some_and(|rpc| rpc.code == Some(-32601));
                }
                Ok(Err(e)) if is_provider_error(&e) && (is_needs_auth(&e) || credential_store_unavailable(&e).is_some()) => return Err(e),
                Ok(Ok(None)) | Ok(Err(_)) => {
                    return Err(anyhow!(ClosedOnProbe));
                }
                Err(_) if matches!(self.link, Link::Stdio { .. }) => {}
                Err(_) => return Err(anyhow!(ProbeTimedOut(probe_timeout.as_millis() as u64))),
            }
        }
        self.complete_handshake().await
    }

    async fn begin_modern(&mut self, discovered: &Value, capabilities: Value) -> Value {
        let server_capabilities = discovered.get("capabilities").cloned().unwrap_or_else(|| json!({}));
        // The modern era has no completion channel: its url questions confirm
        // completion in place, and complete notifications are not heard.
        self.completions.note_modern();
        self.modern = Some(ModernSession {
            capabilities,
            server_capabilities: server_capabilities.clone(),
            listen_next: 0,
            subscription: None,
        });
        self.next_id = 0;
        if self.session {
            modern::note_negotiated(&self.server, Some(modern::VERSION));
        }
        let stdio = matches!(self.link, Link::Stdio { .. });
        if let Link::Http { protocol_version, .. } = &mut self.link {
            *protocol_version = Some(modern::VERSION.to_string());
        }
        let mut init = json!({
            "protocolVersion": modern::VERSION,
            "capabilities": server_capabilities,
            "serverInfo": discovered.get("serverInfo").cloned().unwrap_or(Value::Null),
        });
        if let Some(instructions) = discovered.get("instructions") {
            init["instructions"] = instructions.clone();
        }
        if stdio && self.open_listen(modern::LISTEN_ACK_TIMEOUT).await {
            let _ = tokio::time::timeout(Duration::from_secs(3), self.call("server/discover", json!({}))).await;
        }
        init
    }

    async fn open_listen(&mut self, wait: Duration) -> bool {
        let Some(session) = self.modern.as_mut() else {
            return false;
        };
        let Some(filter) = modern::listen_filter(&session.server_capabilities) else {
            return false;
        };
        let id = format!("listen:{}", session.listen_next);
        session.listen_next += 1;
        let capabilities = session.capabilities.clone();
        let message = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "subscriptions/listen",
            "params": { "_meta": Value::Object(modern::envelope(&client_info(), &capabilities)), "notifications": filter },
        });
        if matches!(self.link, Link::Http { .. }) {
            let deadline = tokio::time::Instant::now() + wait;
            let Ok(Ok(Some(response))) = tokio::time::timeout_at(deadline, self.send_message(&message, PostReply::Subscription)).await else {
                return false;
            };
            let (ack, received) = tokio::sync::oneshot::channel();
            let (server, generation) = (self.server.clone(), self.generation);
            let reader = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                read_list_subscription(response, server, generation, id, filter, ack).await
            }));
            if !matches!(tokio::time::timeout_at(deadline, received).await, Ok(Ok(()))) {
                return false;
            }
            if let Some(session) = &mut self.modern {
                session.subscription = Some(ListSubscription::Http { reader, opened: tokio::time::Instant::now() });
            }
            return true;
        }
        if self.send(&message).await.is_err() {
            return false;
        }
        let settled = tokio::time::timeout(wait, async {
            loop {
                let Some(value) = self.responses.lock().await.recv().await else {
                    return false;
                };
                if let Some(outcome) = modern::settles_listen(&value, &id) {
                    return outcome.is_ok();
                }
                if value.get("method").is_some() && value.get("id").is_some() {
                    if let Some(reply) = answer_server_request_from(&self.server, &value, &self.cwd, Some(&self.completions)).await {
                        let _ = self.send(&reply).await;
                    }
                } else if value.get("method").is_some() {
                    handle_server_notification(&self.server, self.generation, &value);
                }
            }
        })
        .await;
        let opened = match settled {
            Ok(opened) => opened,
            Err(_) => {
                let _ = self
                    .send(&json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": id } }))
                    .await;
                false
            }
        };
        if opened {
            if let Some(session) = self.modern.as_mut() {
                session.subscription = Some(ListSubscription::Stdio);
            }
        }
        opened
    }

    async fn complete_handshake(&mut self) -> Result<Value> {
        let ide = matches!(self.link, Link::Ws { ide: true, .. });
        let initialize = if ide || self.connector {
            json!({
                "method": "initialize",
                "params": {
                    "protocolVersion": NEGOTIATED_PROTOCOL,
                    "capabilities": { "roots": { "listChanged": true }, "elicitation": {} },
                    "clientInfo": client_info(),
                },
                "jsonrpc": "2.0",
                "id": 0,
            })
        } else if self.sdk {
            // A host-hosted server is initialized with no capabilities of
            // the client's to declare.
            json!({
                "method": "initialize",
                "params": {
                    "protocolVersion": NEGOTIATED_PROTOCOL,
                    "capabilities": {},
                    "clientInfo": client_info(),
                },
                "jsonrpc": "2.0",
                "id": 0,
            })
        } else {
            initialize_message(self.url_elicitation)
        };
        let result = self.request(&initialize, &json!(0)).await?;
        if let Some(version) = result.str_at("protocolVersion") {
            match &mut self.link {
                Link::Http {
                    protocol_version, ..
                }
                | Link::Sse {
                    protocol_version, ..
                } => *protocol_version = Some(version.to_string()),
                Link::Stdio { .. } | Link::Ws { .. } => {}
            }
        }
        self.send(&initialized_message()).await?;
        if self.session && self.initialized_accepted {
            if let Link::Http {
                stream_client: Some(client), url, session, protocol_version, responses, reader, accept, content_type, ..
            } = &mut self.link {
                let state = lifecycle_state(&self.server).subscribe();
                let generation = self.generation;
                let (task, started) = spawn_http_reader(
                    self.server.clone(), client.clone(), url.clone(), session.read().clone(), session.clone(), self.in_flight.clone(), self.reader_failure.clone(), protocol_version.clone(),
                    accept.clone(), content_type.clone(), responses.clone(), self.cwd.clone(), state, generation, self.completions.clone(),
                );
                *reader = Some(task);
                let _ = started.await;
                if !generation_is_current(&self.server, generation) {
                    return Err(anyhow!(SessionSuperseded));
                }
            }
        }
        if ide {
            self.send(&json!({
                "jsonrpc": "2.0",
                "method": "ide_connected",
                "params": { "pid": std::process::id() },
            }))
            .await?;
        }
        self.next_id = 1;
        Ok(result)
    }

    fn share_auth(&mut self, other: &Client) {
        if let (Link::Http { auth, .. }, Link::Http { auth: theirs, .. }) = (&mut self.link, &other.link) {
            if theirs.is_some() {
                auth.clone_from(theirs);
            }
        }
    }

    fn modern_params(&self, method: &str, params: Value, allow_task: bool) -> Value {
        let Some(modern) = self.modern.as_ref() else {
            return params;
        };
        let mut capabilities = if method == "tools/call" && !allow_task { modern::call_capabilities(&modern.capabilities) } else { modern.capabilities.clone() };
        skills::declare_extension(&self.server, method, &mut capabilities);
        let mut meta = modern::envelope(&client_info(), &capabilities);
        let mut params = match params {
            Value::Object(object) => object,
            _ => serde_json::Map::new(),
        };
        if let Some(Value::Object(own)) = params.remove("_meta") {
            meta.extend(own);
        }
        params.insert("_meta".into(), Value::Object(meta));
        Value::Object(params)
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.call_with(method, params, false).await
    }

    async fn call_with(&mut self, method: &str, params: Value, allow_task: bool) -> Result<Value> {
        let mut params = params;
        let mut rounds = 0;
        loop {
            let id = self.next_id;
            self.next_id += 1;
            // A retry is a new request: its progress token is its id.
            if rounds > 0 {
                if let Some(token) = params.pointer_mut("/_meta/progressToken") {
                    *token = json!(id);
                }
            }
            let sent = self.modern_params(method, params.clone(), allow_task);
            let empty = sent.as_object().is_some_and(|object| object.is_empty());
            let message = request_message(method, (!empty).then_some(sent), id);
            let mut result = self.request(&message, &json!(id)).await?;
            if self.modern.is_none() {
                return Ok(result);
            }
            let filled = modern::complete_fields(method, &mut result);
            modern::note_filled(&self.server, self.generation, method, &filled);
            // The 2026-07-28 `resultType`: `complete` is the answer; `input_required`
            // asks the client to answer what the server needs and send the request
            // again (at most `inputRequired.maxRounds` times); any other kind
            // (a task handle, for one) is not one this call can take.
            match result.str_at("resultType") {
                None | Some("complete") => return Ok(result),
                Some("task") if allow_task => return Ok(result),
                Some("input_required") => {
                    rounds += 1;
                    if rounds > modern::INPUT_REQUIRED_MAX_ROUNDS {
                        return Err(anyhow!(
                            "Multi-round-trip request '{method}' still required input after {} rounds (inputRequired.maxRounds)",
                            modern::INPUT_REQUIRED_MAX_ROUNDS
                        ));
                    }
                    let responses = self.answer_input_requests(result.get("inputRequests")).await;
                    if let Some(object) = params.as_object_mut() {
                        object.insert("inputResponses".into(), responses);
                        match result.get("requestState") {
                            Some(state) => object.insert("requestState".into(), state.clone()),
                            None => object.remove("requestState"),
                        };
                    }
                }
                Some(kind) => return Err(anyhow!("Unsupported result type '{kind}' for {method}")),
            }
        }
    }

    async fn answer_input_requests(&mut self, requests: Option<&Value>) -> Value {
        let mut responses = serde_json::Map::new();
        for (key, request) in requests.and_then(Value::as_object).into_iter().flatten() {
            let mut message = request.clone();
            if let Some(object) = message.as_object_mut() {
                object.insert("jsonrpc".into(), json!("2.0"));
                object.insert("id".into(), json!(key));
            }
            // The 2026-07-28 era has no completion channel, so an embedded
            // question answers without one (`userConfirmsCompletion`).
            let answered = answer_server_request_from(&self.server, &message, &self.cwd, None).await;
            let entry = match answered {
                Some(reply) => reply.get("result").cloned().unwrap_or_else(|| json!({ "error": reply.get("error").cloned().unwrap_or(Value::Null) })),
                None => json!({ "action": "cancel" }),
            };
            responses.insert(key.clone(), entry);
        }
        Value::Object(responses)
    }
}

fn parse_http_body(content_type: &str, body: &str) -> Result<Vec<Value>> {
    if content_type.contains("text/event-stream") {
        let mut values = Vec::new();
        for line in body.lines() {
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            if let Ok(value) = serde_json::from_str::<Value>(data.trim()) {
                values.push(value);
            }
        }
        return Ok(values);
    }
    // A notification is acknowledged with an empty `202 Accepted`.
    if body.trim().is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(body)?;
    Ok(vec![value])
}

async fn wait_for_endpoint(
    endpoint: &Arc<tokio::sync::Mutex<Option<Result<String, String>>>>,
) -> Result<String> {
    for _ in 0..400 {
        if let Some(resolved) = endpoint.lock().await.clone() {
            return resolved.map_err(|message| anyhow!(message));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Err(anyhow!("MCP SSE server sent no endpoint event"))
}

type SharedClient = Arc<tokio::sync::Mutex<Client>>;

fn clients() -> &'static tokio::sync::Mutex<BTreeMap<String, SharedClient>> {
    static CLIENTS: OnceLock<tokio::sync::Mutex<BTreeMap<String, SharedClient>>> = OnceLock::new();
    CLIENTS.get_or_init(|| tokio::sync::Mutex::new(BTreeMap::new()))
}

async fn session_client(server: &str, config: &ServerConfig) -> Result<SharedClient> {
    if let Some(client) = clients().lock().await.get(server) {
        return Ok(client.clone());
    }
    let remote = matches!(config.transport_name().as_str(), "http" | "streamable-http" | "sse");
    let attempts = if remote { 3 } else { 1 };
    let retryable = |error: &anyhow::Error| {
        !is_needs_auth(error)
            && error.downcast_ref::<ConfiguredAuthorizationRejected>().is_none()
            && error.downcast_ref::<SseRejected>().is_none()
            && !error.downcast_ref::<HttpError>().is_some_and(|http| http.status.is_client_error())
            && error.downcast_ref::<ProviderError>().is_none()
            && credential_store_unavailable(error).is_none()
    };
    let mut client = None;
    for attempt in 1..=attempts {
        if attempt > 1 {
            status_map().lock().unwrap().insert(
                server.to_string(),
                (format!("reconnecting ({attempt}/3)\u{2026}"), false, None),
            );
            tokio::time::sleep(Duration::from_secs(if attempt == 2 { 2 } else { 4 })).await;
        }
        // Stdio has one attempt. A cold package launcher can consume the
        // entire connection timeout; the shorter retry budget is for remotes.
        let timeout = connection_timeout_ms();
        let attempt_budget = Duration::from_millis(if config.transport_name() == "stdio" {
            timeout
        } else {
            connect_budget_ms(timeout)
        });
        let dialed = match tokio::time::timeout(attempt_budget, handshaken_client(server, config, true)).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!("MCP server \"{server}\" connection timed out after {}ms", connection_timeout_ms())),
        };
        match dialed {
            Ok(ready) => {
                client = Some(ready);
                break;
            }
            Err(error) => {
                if !retryable(&error) || attempt == attempts {
                    return Err(error);
                }
            }
        }
    }
    let Some(client) = client else {
        return Err(anyhow!("MCP server `{server}` did not connect"));
    };
    Ok(clients().lock().await.entry(server.to_string()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(client))).clone())
}

async fn watch_list_subscription(server: String, generation: u64, client: std::sync::Weak<tokio::sync::Mutex<Client>>) {
    let mut state = lifecycle_state(&server).subscribe();
    let superseded = |state: &LifecycleState| !state.enabled || state.generation != generation;
    if superseded(&state.borrow()) { return; }
    tokio::select! {
        biased;
        _ = state.wait_for(superseded) => {}
        _ = reopen_listen(&server, generation, client) => {}
    }
}

async fn reopen_listen(server: &str, generation: u64, client: std::sync::Weak<tokio::sync::Mutex<Client>>) {
    let initial_deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let mut attempt = 0;
    let mut recovered = false;
    let mut recent_reopens = std::collections::VecDeque::new();
    while let Some(pause) = modern::REOPEN_DELAYS_MS.get(attempt) {
        tokio::time::sleep(Duration::from_millis(*pause)).await;
        while !recovered && calls_out(server) && tokio::time::Instant::now() < initial_deadline {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let Some(shared) = client.upgrade() else { return };
        let mut guard = shared.lock().await;
        attempt += 1;
        if !guard.open_listen(Duration::from_secs(5)).await { continue; }
        let Some(session) = guard.modern.as_mut() else { return };
        let Some(filter) = modern::listen_filter(&session.server_capabilities) else { return };
        let capabilities = session.server_capabilities.clone();
        drop(guard);
        refresh_list_subscription(server, &shared, generation, &filter, &capabilities).await;

        let Some(ListSubscription::Http { reader, opened }) = shared.lock().await.modern.as_mut()
            .and_then(|session| session.subscription.take()) else { return };
        drop(shared);
        if recovered { recent_reopens.push_back(opened); } else { attempt = 0; }
        let graceful = reader.await.unwrap_or(false);
        recovered = true;
        if opened.elapsed() >= Duration::from_secs(10) { attempt = 0; }
        while recent_reopens.front().is_some_and(|opened| opened.elapsed() >= Duration::from_secs(3600)) {
            recent_reopens.pop_front();
        }
        if attempt == modern::REOPEN_DELAYS_MS.len() { return; }
        if let Some(park) = modern::subscription_park_delay(recent_reopens.len()) {
            let deadline = tokio::time::Instant::now() + park;
            while tokio::time::Instant::now() < deadline && modern::subscription_parking_enabled() {
                tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + Duration::from_secs(5))).await;
            }
            attempt = 0;
        } else if graceful {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

async fn refresh_list_subscription(server: &str, shared: &SharedClient, generation: u64, filter: &Value, capabilities: &Value) {
    let wants = |key| filter.get(key) == Some(&Value::Bool(true));
    if wants("eventsListChanged") {
        events::listing_changed(server, generation);
    }
    let refresh_prompts = async {
        if wants("promptsListChanged") {
            if let Some(Ok(rows)) = prompts::list_at_connect(server, shared, generation, Some(capabilities)).await {
                prompts::apply(server, generation, rows);
            }
        }
    };
    tokio::join!(
        async { if wants("toolsListChanged") { refresh_tools(server, shared, generation, ListRefresh::Reopened).await; } },
        refresh_prompts,
        async {
            if wants("resourcesListChanged") {
                refresh_resource_lists(server, shared, generation, capabilities, ListRefresh::Reopened).await;
            }
        },
    );
}

#[derive(Clone, Copy)]
enum ListRefresh {
    Notification,
    Reopened,
}

async fn refresh_resource_lists(server: &str, shared: &SharedClient, generation: u64, capabilities: &Value, origin: ListRefresh) {
    if !generation_is_current(server, generation) || !resources::truthy(capabilities.get("resources")) { return; }
    let message = match origin {
        ListRefresh::Notification => "Received resources/list_changed notification, refreshing resources",
        ListRefresh::Reopened => "Synthesized resources refetch after listen-stream reopen (no notification received)",
    };
    crate::skills::debug_log_line(&format!("[mcp] {server}: {message}"));
    let relist_skills = skills::capable(server, capabilities)
        && (matches!(origin, ListRefresh::Notification) || skills::listing_incomplete(server));
    if relist_skills {
        skills::invalidate(server);
    }
    tokio::join!(
        async {
            if let Some(Ok(rows)) = resources::list_at_connect(server, shared, generation, Some(capabilities)).await {
                resources::apply(server, generation, || rows);
            }
        },
        discovery_cache::refresh_server_templates(server, shared, generation),
        async {
            if !relist_skills { return; }
            if let Some(Ok(rows)) = prompts::list_at_connect(server, shared, generation, Some(capabilities)).await {
                prompts::apply(server, generation, rows);
            }
        },
        async {
            if relist_skills {
                skills::fetch(server, shared, generation, capabilities).await;
            }
        },
    );
}

async fn handshaken_client(server: &str, config: &ServerConfig, session: bool) -> Result<Client> {
    // The map lock is released across the handshake: a server that is slow to
    // answer must not delay connections to the others.
    let result: Result<Client> = async {
        let mut client = Client::connect(server, config, session).await?;
        let stdio_child = matches!(client.link, Link::Stdio { child: Some(_), .. });
        let probes = matches!(client.negotiation, negotiation::Negotiation::Auto { .. });
        let remembered = probes && discover_verdicts::remembered_legacy(config);
        let mut wire = !remembered;
        let mut closed_on_probe = false;
        let attempt = if remembered {
            match client.handshake(true).await {
                Ok(init) => Ok(init),
                Err(first) if stdio_child && connection_closed(&first) => {
                    crate::skills::debug_log_line(&format!(
                        "MCP server \"{server}\": stdio server remembered as a legacy peer exited during initialize, with no probe sent; restarting it once, again without the probe, within the remaining connect budget"
                    ));
                    let mut retry = Client::connect(server, config, session).await?;
                    retry.share_auth(&client);
                    let attempt = retry.handshake(true).await;
                    client = retry;
                    if attempt.is_err() {
                        discover_verdicts::forget(config);
                    }
                    attempt.map_err(|_| first)
                }
                Err(first) if stdio_child && first.downcast_ref::<RpcError>().is_some() && !legacy_elicitation_rejected(&first) => {
                    let shown: String = first.to_string().chars().take(200).collect();
                    crate::skills::debug_log_line(&format!(
                        "MCP server \"{server}\": the stdio server answered the initialize of a connect built from the remembered legacy verdict with an error ({shown}); discarding it and restarting the server once with the server/discover probe"
                    ));
                    discover_verdicts::burn(config);
                    wire = true;
                    let mut retry = Client::connect(server, config, session).await?;
                    retry.share_auth(&client);
                    let attempt = retry.handshake(false).await;
                    client = retry;
                    attempt.map_err(|_| first)
                }
                Err(e) => Err(e),
            }
        } else {
            match client.handshake(false).await {
                Ok(init) => Ok(init),
                Err(e) if is_closed_on_probe(&e) => {
                    let mut retry = Client::connect(server, config, session).await?;
                    retry.share_auth(&client);
                    let attempt = retry.handshake(true).await;
                    client = retry;
                    closed_on_probe = stdio_child;
                    attempt
                }
                Err(e) if e.downcast_ref::<ProbeTimedOut>().is_some() => {
                    crate::skills::debug_log_line(&format!(
                        "MCP server \"{server}\": version negotiation probe timed out on the {} transport; reconnecting pinned legacy within the remaining budget",
                        config.transport_name()
                    ));
                    let mut retry = Client::connect(server, config, session).await?;
                    retry.share_auth(&client);
                    let attempt = retry.handshake(true).await;
                    client = retry;
                    attempt.map_err(|retry_error| if is_needs_auth(&retry_error) { retry_error } else { e })
                }
                Err(e) => Err(e),
            }
        };
        let init = match attempt {
            Ok(init) => init,
            Err(e) if client.url_elicitation && legacy_elicitation_rejected(&e) => {
                crate::skills::debug_log_line(&format!(
                    "MCP server \"{server}\": server rejected elicitation form and url at initialize (Java MCP SDK 0.17.0 or older); reconnecting once without elicitation form and url"
                ));
                let mut retry = Client::connect(server, config, session).await?;
                retry.share_auth(&client);
                retry.url_elicitation = false;
                let init = retry.handshake(true).await.map_err(|e| legacy_elicitation_message(server, config, e))?;
                client = retry;
                init
            }
            Err(e) => return Err(legacy_elicitation_message(server, config, e)),
        };
        client.initialization = Some(init);
        if let Some(stderr) = &client.stderr {
            stderr.report();
        }
        // After a probed dial: a modern peer's verdict is forgotten; a
        // stdio server the probe closed, or a connector that answered the
        // probe "method not found", is remembered as legacy.
        if wire {
            if client.modern.is_some() {
                discover_verdicts::forget(config);
            } else if closed_on_probe || client.discover_unsupported {
                discover_verdicts::remember_legacy(config);
            }
        }
        Ok(client)
    }
    .await;
    if result.as_ref().err().is_some_and(is_needs_auth) {
        crate::mcp_oauth::record_needs_auth(server, config);
    }
    result
}

static LEGACY_ELICITATION_FIELD: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"Unrecognized field \\?"(?:form|url)\\?" \(class [\w.$]*ClientCapabilities\$Elicitation\)"#).expect("static regex")
});

const LEGACY_ELICITATION_REJECTED: &str = "This server (Java MCP SDK 0.17.0 or older) rejected Claude Code's elicitation capability. Set \"bareElicitationCapability\": true for it, or upgrade to Java MCP SDK 0.17.1+ (Spring AI 1.0.7+ or 1.1.6+).";

fn legacy_elicitation_rejected(error: &anyhow::Error) -> bool {
    if let Some(rpc) = error.chain().find_map(|cause| cause.downcast_ref::<RpcError>()) {
        return LEGACY_ELICITATION_FIELD.is_match(&rpc.message);
    }
    let Some(http) = error.chain().find_map(|cause| cause.downcast_ref::<HttpError>()) else { return false };
    if LEGACY_ELICITATION_FIELD.is_match(&http.body) {
        return true;
    }
    if http.status != reqwest::StatusCode::BAD_REQUEST || http.body.len() > 262_144 {
        return false;
    }
    let Ok(body) = serde_json::from_str::<Value>(&http.body) else { return false };
    body.str_at("message") == Some("Invalid message format")
        && body.array_at("stackTrace").is_some_and(|frames| {
            frames.iter().all(|frame| frame.get("className").is_some_and(Value::is_string))
                && frames.iter().any(|frame| {
                    frame.str_at("className").is_some_and(|class| class.starts_with("io.modelcontextprotocol.server.transport."))
                })
        })
}

fn legacy_elicitation_message(server: &str, config: &ServerConfig, error: anyhow::Error) -> anyhow::Error {
    if url_elicitation_advertised(server, config) && legacy_elicitation_rejected(&error) {
        error.context(LEGACY_ELICITATION_REJECTED)
    } else {
        error
    }
}

#[derive(Debug)]
struct WsUnreachable(String);

impl std::fmt::Display for WsUnreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WebSocket connection to '{}' failed: Failed to connect", self.0)
    }
}

impl std::error::Error for WsUnreachable {}

#[derive(Debug)]
struct SpawnFailed {
    code: &'static str,
    message: String,
}

impl std::fmt::Display for SpawnFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SpawnFailed {}

fn connection_error(error: &anyhow::Error) -> (Option<&'static str>, String) {
    if let Some(unreachable) = error.chain().find_map(|cause| cause.downcast_ref::<WsUnreachable>()) {
        return (Some("NETWORK_UNREACHABLE"), unreachable.to_string());
    }
    if let Some(spawn) = error.chain().find_map(|cause| cause.downcast_ref::<SpawnFailed>()) {
        return (Some(spawn.code), spawn.message.clone());
    }
    if let Some(io) = error.chain().find_map(|cause| cause.downcast_ref::<std::io::Error>()) {
        if crate::platform::errno(io) == Some(libc::EPERM) {
            return (Some("EPERM"), "EPERM: Was there a typo in the url or port?".to_string());
        }
        match io.kind() {
            std::io::ErrorKind::ConnectionRefused => {
                return (Some("ECONNREFUSED"), "ECONNREFUSED: Unable to connect. Is the computer able to access the url?".to_string());
            }
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::UnexpectedEof => {
                return (
                    Some("ECONNRESET"),
                    "ECONNRESET: The socket connection was closed unexpectedly. For more information, pass `verbose: true` in the second argument to fetch()".to_string(),
                );
            }
            _ => return (None, error.to_string()),
        }
    }
    let text = error.to_string();
    if is_closed_on_probe(error) || matches!(text.as_str(), "MCP server closed the connection" | "MCP server is not running") {
        return (Some("CONNECTION_CLOSED"), "Connection closed".to_string());
    }
    (None, text)
}

async fn list_tools(shared: &SharedClient, generation: u64) -> Result<Option<Vec<Value>>> {
    for attempt in 0..4 {
        // The lock is held to hand the request to the link only: the server's
        // other calls go on while the list is fetched.
        let started = {
            let mut client = shared.lock().await;
            if client.generation != generation || !generation_is_current(&client.server, generation) {
                return Ok(None);
            }
            inflight::Request::start(&mut client, "tools/list", json!({}), false, 0)
        };
        let answer = match started {
            Ok(request) => request.finish(shared, "tools/list", json!({}), false, &mut |_| {}).await,
            Err(error) => Err(error),
        };
        match answer {
            Ok(mut value) => {
                let cursor_valid = value.get("nextCursor").is_none_or(Value::is_string);
                if let Some(tools) = value.array_at("tools") {
                    let valid = tools.iter().all(|tool| {
                        tool.get("name").is_some_and(Value::is_string)
                            && tool.get("inputSchema").and_then(|v| v.get("type")).and_then(Value::as_str) == Some("object")
                            && tool.get("description").is_none_or(Value::is_string)
                            && tool.get("title").is_none_or(Value::is_string)
                            && tool.get("_meta").is_none_or(Value::is_object)
                            && tool.get("inputSchema").and_then(|v| v.get("properties")).is_none_or(Value::is_object)
                            && tool.get("outputSchema").is_none_or(|schema| {
                                schema.str_at("type") == Some("object")
                            })
                            && tool.get("annotations").is_none_or(|annotations| {
                                annotations.is_object()
                                    && annotations.get("readOnlyHint").is_none_or(Value::is_boolean)
                            })
                    });
                    if cursor_valid && valid {
                        let mut listed = value.get_mut("tools").and_then(Value::as_array_mut).map(std::mem::take);
                        if let Some(tools) = listed.as_mut() {
                            shared.lock().await.note_param_headers(tools);
                        }
                        return Ok(listed);
                    }
                }
            }
            Err(error) => {
                if error.downcast_ref::<ConfiguredAuthorizationRejected>().is_some() || is_provider_error(&error) {
                    return Err(error);
                }
                let retryable = error.downcast_ref::<RpcError>().is_some_and(|error| {
                    !matches!(error.code, Some(-32600 | -32601 | -32602))
                }) || error.downcast_ref::<NeedsAuth>()
                    .is_some_and(|error| error.0 == reqwest::StatusCode::UNAUTHORIZED)
                    || error.downcast_ref::<HttpError>()
                        .is_some_and(|error| error.status.is_server_error())
                    || error.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout)
                    || error.is::<tokio::time::error::Elapsed>();
                if !retryable {
                    return Ok(None);
                }
            }
        }
        if attempt < 3 && !inflight::listen(shared, Duration::from_millis(250 << attempt)).await {
            return Ok(None);
        }
    }
    Ok(None)
}

#[derive(Debug)]
struct SessionSuperseded;

impl std::fmt::Display for SessionSuperseded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MCP server closed the connection")
    }
}

impl std::error::Error for SessionSuperseded {}

async fn session_call(
    server: &str,
    shared: &SharedClient,
    method: &str,
    generation: u64,
    mut params: Value,
    tool_use_id: Option<&str>,
    allow_task: bool,
) -> Result<Option<Value>> {
    let mut state = lifecycle_state(server).subscribe();
    {
        let s = state.borrow();
        if s.generation != generation || !s.enabled {
            return Ok(None);
        }
    }
    let mut client = tokio::select! {
        _ = state.changed() => return Ok(None),
        client = shared.lock() => client,
    };
    let current = clients().lock().await.get(server)
        .is_some_and(|current| Arc::ptr_eq(current, shared));
    {
        let s = state.borrow();
        if !current || client.generation != generation || s.generation != generation || !s.enabled {
            return Ok(None);
        }
    }
    let id = client.next_id;
    if method == "tools/call" {
        if server == COMPUTER_USE && !client.sdk && cfg!(target_os = "macos") {
            policy::computer_use::check_local_call(&params)?;
        }
        if let Some(tool_use_id) = tool_use_id {
            if let Some(object) = params.as_object_mut() {
                object.insert(
                    "_meta".into(),
                    json!({ "claudecode/toolUseId": tool_use_id, "progressToken": id }),
                );
            }
        }
    }
    // A call abandoned before its answer (the turn was interrupted, or
    // TaskStop ended the background call) tells the server to stop: the SDK's
    // `notifications/cancelled` for an aborted request.
    let mut cancel = (method == "tools/call").then(|| CancelOnDrop { shared: shared.clone(), id, armed: true });
    let _out = (method == "tools/call").then(|| CallOut::begin(server));
    // The lock is held to hand the request to the link only: other calls to
    // this server, and a task's polls, go on while this one waits.
    let sent = inflight::Request::start(&mut client, method, params.clone(), allow_task, 0);
    drop(client);
    let outcome = match sent {
        Err(error) => Err(error),
        Ok(request) => {
            let mut renumbered = |id: u64| {
                if let Some(cancel) = cancel.as_mut() {
                    cancel.id = id;
                }
            };
            tokio::select! {
                _ = state.changed() => Err(anyhow::Error::new(SessionSuperseded)),
                result = request.finish(shared, method, params, allow_task, &mut renumbered) => result.map(Some),
            }
        }
    };
    if let Err(error) = &outcome {
        note_transport_error(server, shared, error).await;
    }
    if let Some(cancel) = cancel.as_mut() {
        cancel.armed = false;
    }
    outcome
}

static CALLS_OUT: LazyLock<parking_lot::Mutex<std::collections::HashMap<String, usize>>> = LazyLock::new(Default::default);

struct CallOut(String);

impl CallOut {
    fn begin(server: &str) -> Self {
        *CALLS_OUT.lock().entry(server.to_string()).or_default() += 1;
        CallOut(server.to_string())
    }
}

impl Drop for CallOut {
    fn drop(&mut self) {
        let mut out = CALLS_OUT.lock();
        if let Some(count) = out.get_mut(&self.0) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                out.remove(&self.0);
            }
        }
    }
}

fn calls_out(server: &str) -> bool {
    CALLS_OUT.lock().contains_key(server)
}

struct CancelOnDrop {
    shared: SharedClient,
    id: u64,
    armed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (shared, id) = (self.shared.clone(), self.id);
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            let _ = inflight::send_detached(&shared, &inflight::cancelled(id, "AbortError: The operation was aborted.")).await;
        });
    }
}

pub const IDE_SERVER: &str = "ide";
const IDE_MODEL_TOOLS: [&str; 2] = ["executeCode", "getDiagnostics"];

pub async fn connect_ide(mut config: ServerConfig, epoch: u64) -> Result<()> {
    let (mut state, generation) = crate::ide::with_current_epoch(epoch, true, || transition_server(IDE_SERVER, true))
        .ok_or_else(|| anyhow!("IDE connection superseded"))?;
    let lock = lifecycle_lock(IDE_SERVER);
    let _guard = lock.lock().await;
    let current = state.borrow().generation == generation;
    if !current || !crate::ide::connection_pending(epoch) {
        return Err(anyhow!("IDE connection superseded"));
    }
    drop_server_inner(IDE_SERVER).await;
    config.extra.insert("ideEpoch".to_string(), json!(epoch));
    CONFIGURED_SERVERS.lock().insert(IDE_SERVER.to_string(), config.clone());
    server_cache().lock().unwrap().insert(IDE_SERVER.to_string(), config.clone());
    if let Some(error) = dial_refusal(IDE_SERVER, &config) {
        publish_policy_failure(IDE_SERVER, generation, error);
        return Err(anyhow!(error));
    }
    let startup = async {
        let shared = session_client(IDE_SERVER, &config).await?;
        let tools = list_tools(&shared, generation).await?;
        let init = shared.lock().await.initialization.take();
        Ok::<_, anyhow::Error>((tools, init))
    };
    let (tools, init) = tokio::select! {
        biased;
        _ = state.changed() => {
            drop_server_inner(IDE_SERVER).await;
            return Err(anyhow!("IDE connection superseded"));
        }
        result = startup => result?,
    };
    let mut current = false;
    let published = crate::ide::publish_connection(epoch, || {
        let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
        current = publish_context_locked(IDE_SERVER, generation, init, tools).is_some();
    });
    if !published || !current {
        drop_server_inner(IDE_SERVER).await;
        return Err(anyhow!("IDE connection closed or superseded"));
    }
    Ok(())
}

pub async fn disconnect_ide(epoch: u64) {
    let Some((state, generation)) = crate::ide::with_current_epoch(epoch, false, || transition_server(IDE_SERVER, false)) else {
        return;
    };
    let lock = lifecycle_lock(IDE_SERVER);
    let _guard = lock.lock().await;
    let current = state.borrow().generation == generation;
    if current && crate::ide::epoch() == epoch {
        drop_server_inner(IDE_SERVER).await;
        mark_status(IDE_SERVER, "failed");
    }
}

pub async fn drop_server(server: &str) {
    let (state, generation) = transition_server(server, false);
    let lock = lifecycle_lock(server);
    let _guard = lock.lock().await;
    if state.borrow().generation != generation {
        return;
    }
    drop_server_inner(server).await;
    mark_status(server, "failed");
}

pub(crate) fn drop_unadmitted_plugin_servers() {
    let refused: Vec<String> = CONFIGURED_SERVERS
        .lock()
        .iter()
        .filter_map(|(name, config)| {
            let source = config.plugin_source.as_deref()?;
            let (_, server) = name.strip_prefix("plugin:")?.split_once(':')?;
            (!crate::mods::register_judging::admits_server(source, server)).then(|| name.clone())
        })
        .collect();
    if refused.is_empty() {
        return;
    }
    let leave = async move {
        for name in refused {
            drop_server(&name).await;
            server_order().lock().unwrap_or_else(|error| error.into_inner()).retain(|(existing, _)| existing != &name);
            status_map().lock().unwrap_or_else(|error| error.into_inner()).remove(&name);
            FAILURE_DETAILS.lock().remove(&name);
            CONFIGURED_SERVERS.lock().remove(&name);
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            runtime.spawn(leave);
        }
        // No runtime has run a connection yet: the rows leave on one of
        // their own.
        Err(_) => {
            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                runtime.block_on(leave);
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn seat_plugin_server_for_test(name: &str, source: &str) {
    CONFIGURED_SERVERS.lock().insert(name.to_string(), ServerConfig { plugin_source: Some(source.to_string()), ..Default::default() });
}

#[cfg(test)]
pub(crate) fn configured_for_test(name: &str) -> bool {
    CONFIGURED_SERVERS.lock().contains_key(name)
}

pub async fn reapply_policy() {
    let policy = policy::Policy::current();
    let rows = server_order().lock().unwrap_or_else(|error| error.into_inner()).clone();
    for (name, source) in rows {
        let scope = policy::Scope::of_source(&source);
        let Some(config) = CONFIGURED_SERVERS.lock().get(&name).cloned() else { continue };
        if status_of(&name).as_deref() == Some("disabled") {
            continue;
        }
        let failure = if scope == policy::Scope::ClaudeAi {
            if policy.connectors_disabled() {
                Some((policy::CONNECTORS_DISABLED, None))
            } else if !policy.allows(&name, Some(&config), Some(scope)) {
                Some((policy::BLOCKED, None))
            } else {
                None
            }
        } else if policy::Scope::file_backed(scope) {
            let shut_out = (policy.plugin_only() || policy.exclusive()) && !scope.organization();
            if !policy.allows(&name, Some(&config), Some(scope)) || shut_out {
                drop_server(&name).await;
                server_order().lock().unwrap_or_else(|error| error.into_inner()).retain(|(existing, _)| existing != &name);
                status_map().lock().unwrap_or_else(|error| error.into_inner()).remove(&name);
                FAILURE_DETAILS.lock().remove(&name);
                CONFIGURED_SERVERS.lock().remove(&name);
            }
            continue;
        } else if policy.blocks(&name, &config, scope, false) {
            let (error, code) = policy::failure(policy::Refusal::ManagedPolicy, &name, &config, scope);
            Some((error, Some(code)))
        } else {
            None
        };
        let Some((error, code)) = failure else {
            let policy_failed = status_of(&name).as_deref() == Some("failed")
                && FAILURE_DETAILS.lock().get(&name).is_some_and(|(_, text)| {
                    matches!(text.as_deref(), Some(policy::BLOCKED | policy::CONNECTORS_DISABLED | policy::RESERVED))
                });
            if policy_failed {
                FAILURE_DETAILS.lock().remove(&name);
                tokio::spawn(async move { let _ = reconnect_server(&name).await; });
            }
            continue;
        };
        let settled = status_of(&name).as_deref() == Some("failed")
            && FAILURE_DETAILS.lock().get(&name).is_some_and(|(_, text)| text.as_deref() == Some(error));
        if settled {
            continue;
        }
        drop_server(&name).await;
        status_map().lock().unwrap_or_else(|error| error.into_inner())
            .insert(name.clone(), ("failed".to_string(), false, Some(shown_issue(error))));
        FAILURE_DETAILS.lock().insert(name, (code.map(str::to_string), Some(error.to_string())));
    }
    let startup = STARTUP_LOAD.lock().clone();
    let Some((cwd, configs)) = startup else { return };
    let loaded = load_inner(&cwd, &configs);
    for (name, source) in loaded.order {
        let Some(config) = loaded.servers.get(&name).cloned() else { continue };
        {
            let mut order = server_order().lock().unwrap_or_else(|error| error.into_inner());
            if order.iter().any(|(existing, _)| existing == &name) {
                continue;
            }
            order.push((name.clone(), source));
        }
        mark_status(&name, "pending");
        CONFIGURED_SERVERS.lock().insert(name.clone(), config);
        tokio::spawn(async move { let _ = reconnect_server(&name).await; });
    }
}

async fn drop_server_inner(server: &str) {
    let shared = { clients().lock().await.remove(server) };
    {
        let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
        SERVER_TOOLS.lock().remove(server);
        schema_norm::record_dropped(server, Vec::new());
        forget_server_tools_locked(server);
        server_cache().lock().unwrap().remove(server);
        instructions_map().lock().unwrap().remove(server);
        server_info_map().lock().unwrap().remove(server);
        EXPERIMENTAL.lock().remove(server);
        resources::forget(server);
        prompts::forget(server);
        skills::forget(server);
        context_schema_changed();
    }
    if let Some(shared) = shared {
        shared.lock().await.link.close();
    }
}

async fn drop_server_if_current(server: &str, shared: &SharedClient) {
    let lock = lifecycle_lock(server);
    let _guard = lock.lock().await;
    let current = clients().lock().await.get(server)
        .is_some_and(|current| Arc::ptr_eq(current, shared));
    if current {
        drop_server_inner(server).await;
        mark_status(server, "failed");
        spawn_auto_reconnect(server);
    }
}

const AUTO_RECONNECT_ATTEMPTS: u32 = 5;

fn auto_reconnect_delay(attempt: u32) -> Duration {
    let base = (1000.0 * 2f64.powi(attempt.saturating_sub(1) as i32)).min(30_000.0);
    let unit = (uuid::Uuid::new_v4().as_u128() >> 75) as f64 / (1u128 << 53) as f64;
    Duration::from_millis((base + base * 0.25 * (2.0 * unit - 1.0)).max(0.0).round() as u64)
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ReconnectNotice {
    Show { key: String, text: String },
    Clear { key: String },
}

static RECONNECT_NOTICES: parking_lot::Mutex<Vec<ReconnectNotice>> = parking_lot::Mutex::new(Vec::new());

pub(crate) fn take_reconnect_notices() -> Vec<ReconnectNotice> {
    std::mem::take(&mut *RECONNECT_NOTICES.lock())
}

fn reconnect_notice_key(server: &str) -> String {
    format!("mcp-reconnect-failed-{server}")
}

fn queue_reconnect_notice(notice: ReconnectNotice) {
    let mut queue = RECONNECT_NOTICES.lock();
    let key = match &notice {
        ReconnectNotice::Show { key, .. } | ReconnectNotice::Clear { key } => key.clone(),
    };
    queue.retain(|queued| !matches!(queued, ReconnectNotice::Show { key: held, .. } | ReconnectNotice::Clear { key: held } if *held == key));
    queue.push(notice);
}

fn reconnect_gave_up_text(server: &str, still_retrying: bool) -> String {
    let then = if still_retrying { "still retrying \u{b7} open /mcp to reconnect now" } else { "open /mcp to reconnect" };
    format!("MCP server \"{server}\" disconnected \u{b7} {then}")
}

const SLOW_RECONNECT_ATTEMPTS: u32 = 69;

fn slow_reconnect_delay(attempt: u32) -> Duration {
    let base = (15_000.0 * 2f64.powi(attempt.saturating_sub(1).min(16) as i32)).min(900_000.0);
    let unit = (uuid::Uuid::new_v4().as_u128() >> 75) as f64 / (1u128 << 53) as f64;
    Duration::from_millis((base + unit * base).round() as u64)
}

static RECONNECT_ATTEMPT: parking_lot::Mutex<BTreeMap<String, u32>> = parking_lot::Mutex::new(BTreeMap::new());

struct AttemptLabel(String);

impl Drop for AttemptLabel {
    fn drop(&mut self) {
        RECONNECT_ATTEMPT.lock().remove(&self.0);
    }
}

static BACKGROUND_RETRIES: parking_lot::Mutex<std::collections::BTreeSet<String>> = parking_lot::Mutex::new(std::collections::BTreeSet::new());

pub(crate) fn retries_in_background(server: &str) -> bool {
    BACKGROUND_RETRIES.lock().contains(server) && status_of(server).as_deref() == Some("failed")
}

fn mark_reconnecting(server: &str, attempt: u32) {
    let mut statuses = status_map().lock().unwrap_or_else(|error| error.into_inner());
    let issue = statuses.get(server).and_then(|(_, _, issue)| issue.clone());
    statuses.insert(server.to_string(), (format!("reconnecting ({attempt}/{AUTO_RECONNECT_ATTEMPTS})\u{2026}"), false, issue));
}

fn slow_retry_eligible(server: &str, config: &ServerConfig) -> bool {
    let remote = matches!(config.transport_name().as_str(), "http" | "streamable-http" | "sse" | "claudeai-proxy");
    let failed = status_map().lock().unwrap_or_else(|error| error.into_inner()).get(server)
        .is_some_and(|(status, _, issue)| status == "failed" && issue.is_some());
    remote && failed && crate::config::growthbook_feature("tengu_smooth_lark") != Some(Value::Bool(false))
}

async fn slow_reconnect(server: String, mut generation: u64) {
    let log = |text: String| crate::skills::debug_log_line(&format!("MCP server \"{server}\": {text}"));
    for attempt in 1..=SLOW_RECONNECT_ATTEMPTS {
        tokio::time::sleep(slow_reconnect_delay(attempt)).await;
        let state = *lifecycle_state(&server).borrow();
        let still_failed = status_of(&server).as_deref() == Some("failed");
        if !state.enabled || state.generation != generation || !still_failed || !retries_in_background(&server) {
            break;
        }
        let Some(config) = CONFIGURED_SERVERS.lock().get(&server).cloned() else { break };
        if refusal(&server, &config).is_some() {
            break;
        }
        log(format!("Background reconnect attempt {attempt}"));
        let outcome = reconnect_server(&server).await;
        generation = lifecycle_state(&server).borrow().generation;
        match outcome {
            Ok(()) => {
                queue_reconnect_notice(ReconnectNotice::Clear { key: reconnect_notice_key(&server) });
                break;
            }
            Err(error) if error.ends_with("connection superseded") => break,
            Err(_) if status_of(&server).as_deref() != Some("failed") => break,
            Err(_) => {}
        }
    }
    BACKGROUND_RETRIES.lock().remove(&server);
}

fn reconnects_automatically(server: &str, transport: &str) -> bool {
    server != IDE_SERVER && !matches!(transport, "stdio" | "sdk")
}

fn spawn_auto_reconnect(server: &str) {
    let Some(config) = CONFIGURED_SERVERS.lock().get(server).cloned() else { return };
    let transport = config.transport_name();
    if !reconnects_automatically(server, &transport) {
        return;
    }
    let server = server.to_string();
    let log = move |server: &str, text: String| crate::skills::debug_log_line(&format!("MCP server \"{server}\": {text}"));
    log(&server, format!("{} transport closed/disconnected, attempting automatic reconnection", transport.to_uppercase()));
    let mut generation = lifecycle_state(&server).borrow().generation;
    tokio::spawn(async move {
        let _label = AttemptLabel(server.clone());
        for attempt in 1..=AUTO_RECONNECT_ATTEMPTS {
            RECONNECT_ATTEMPT.lock().insert(server.clone(), attempt);
            let state = *lifecycle_state(&server).borrow();
            if !state.enabled {
                log(&server, "Server disabled during reconnection, stopping retry".into());
                return;
            }
            if state.generation != generation {
                log(&server, "Identity changed during reconnection, stopping retry".into());
                return;
            }
            let Some(config) = CONFIGURED_SERVERS.lock().get(&server).cloned() else { return };
            if refusal(&server, &config).is_some() {
                log(&server, "Server blocked by managed policy during reconnection, stopping retry".into());
                return;
            }
            let started = std::time::Instant::now();
            let outcome = reconnect_server(&server).await;
            let elapsed = started.elapsed().as_millis();
            // The attempt itself starts a new connection generation.
            generation = lifecycle_state(&server).borrow().generation;
            let status = status_of(&server);
            match outcome {
                Ok(()) => {
                    log(&server, format!("{} reconnection successful after {elapsed}ms (attempt {attempt})", transport.to_uppercase()));
                    queue_reconnect_notice(ReconnectNotice::Clear { key: reconnect_notice_key(&server) });
                    return;
                }
                Err(error) if error.ends_with("connection superseded") => {
                    log(&server, format!("Identity changed during reconnection attempt {attempt}, discarding result"));
                    return;
                }
                Err(_) => log(&server, format!("{} reconnection attempt {attempt} completed with status: {}", transport.to_uppercase(), status.as_deref().unwrap_or("failed"))),
            }
            if attempt == AUTO_RECONNECT_ATTEMPTS {
                RECONNECT_ATTEMPT.lock().remove(&server);
                log(&server, format!("Giving up after reconnection attempt {attempt}/{AUTO_RECONNECT_ATTEMPTS}"));
                if status.as_deref() == Some("failed") {
                    let slow = CONFIGURED_SERVERS.lock().get(&server).cloned().is_some_and(|config| slow_retry_eligible(&server, &config));
                    if slow {
                        BACKGROUND_RETRIES.lock().insert(server.clone());
                    }
                    queue_reconnect_notice(ReconnectNotice::Show { key: reconnect_notice_key(&server), text: reconnect_gave_up_text(&server, slow) });
                    if slow {
                        slow_reconnect(server.clone(), generation).await;
                    }
                }
                return;
            }
            // The row keeps naming the attempt while the loop waits.
            if status.as_deref() == Some("failed") {
                mark_reconnecting(&server, attempt);
            }
            let delay = auto_reconnect_delay(attempt);
            log(&server, format!("Scheduling reconnection attempt {} in {}ms", attempt + 1, delay.as_millis()));
            tokio::time::sleep(delay).await;
        }
    });
}

pub async fn call_ide_rpc(tool: &str, arguments: Value) -> Result<Value> {
    let shared = clients()
        .lock()
        .await
        .get(IDE_SERVER)
        .cloned()
        .ok_or_else(|| anyhow!("IDE is not connected"))?;
    let mut state = lifecycle_state(IDE_SERVER).subscribe();
    let generation = state.borrow().generation;
    if !state.borrow().enabled {
        return Err(anyhow!("IDE is not connected"));
    }
    let mut client = tokio::select! {
        _ = state.changed() => return Err(anyhow!("IDE is not connected")),
        client = shared.lock() => client,
    };
    let current = clients().lock().await.get(IDE_SERVER)
        .is_some_and(|current| Arc::ptr_eq(current, &shared));
    if !current || state.borrow().generation != generation || !state.borrow().enabled {
        return Err(anyhow!("IDE is not connected"));
    }
    let id = client.next_id;
    let params = json!({ "name": tool, "arguments": arguments, "_meta": { "progressToken": id } });
    // The lock is held to hand the request to the link only: a slow IDE call
    // does not hold up the next one.
    let request = inflight::Request::start(&mut client, "tools/call", params.clone(), false, 0)?;
    drop(client);
    let mut numbered = |_: u64| {};
    tokio::select! {
        _ = state.changed() => Err(anyhow!("IDE is not connected")),
        result = request.finish(&shared, "tools/call", params, false, &mut numbered) => result,
    }
}

fn connect_server(server: String, config: ServerConfig) -> impl Future<Output = Vec<ToolDef>> + Send {
    connect_server_in_slot(server, config, None)
}

fn connect_server_in_slot(server: String, config: ServerConfig, slot: Option<tokio::sync::OwnedSemaphorePermit>) -> impl Future<Output = Vec<ToolDef>> + Send {
    CONFIGURED_SERVERS.lock().insert(server.clone(), config.clone());
    if disabled_for_project(&server) {
        transition_server(&server, false);
        mark_status(&server, "disabled");
    }
    let mut state = lifecycle_state(&server).subscribe();
    let initial = *state.borrow();
    async move {
        let lock = lifecycle_lock(&server);
        let _guard = lock.lock().await;
        let current = *state.borrow();
        if !initial.enabled || !current.enabled || current.generation != initial.generation {
            return Vec::new();
        }
        // "Skipping connection (blocked by managed policy)".
        if let Some(error) = dial_refusal(&server, &config) {
            publish_policy_failure(&server, initial.generation, error);
            return Vec::new();
        }
        // "Skipping connection (cached needs-auth)": a server known to be
        // waiting for a sign-in is not dialled at startup.
        if crate::mcp_oauth::startup_skip(&server, &config) {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            if generation_is_current(&server, initial.generation) {
                status_map().lock().unwrap().insert(server.clone(), ("needs-auth".to_string(), false, None));
                register_auth_stubs(&server, &config, initial.generation);
            }
            return Vec::new();
        }
        if let Some(defs) = discovery_cache::serve_cached(&server, &config, initial.generation) {
            return defs;
        }
        tokio::select! {
            _ = state.changed() => Vec::new(),
            defs = connect_server_inner(server, config, initial.generation, slot) => defs,
        }
    }
}

async fn connect_server_inner(server: String, config: ServerConfig, generation: u64, slot: Option<tokio::sync::OwnedSemaphorePermit>) -> Vec<ToolDef> {
    if config.url.as_deref().is_some_and(|url| url.trim().is_empty()) {
        publish_unconfigured(&server, generation);
        return Vec::new();
    }
    let dialled = session_client(&server, &config).await;
    drop(slot);
    let shared = match dialled {
        Ok(shared) => shared,
        Err(e) => {
            if is_needs_auth(&e) {
                discovery_cache::drop_entry(&server, &config).await;
            }
            publish_connection_failure(&server, generation, &e);
            return Vec::new();
        }
    };
    let (init, watch_lists) = {
        let mut client = shared.lock().await;
        let init = client.initialization.take();
        let watch_lists = init.is_some() && client.modern.as_ref().is_some_and(|session| {
            session.subscription.is_none() && modern::listen_filter(&session.server_capabilities).is_some()
        });
        (init, watch_lists)
    };
    let capabilities = init.as_ref().and_then(|init| init.get("capabilities"));
    let raw_prompts = match prompts::list_at_connect(&server, &shared, generation, capabilities).await {
        None => Some(Vec::new()),
        Some(Ok(rows)) => Some(rows),
        Some(Err(_)) => None,
    };
    let tools = match list_tools(&shared, generation).await {
        Ok(tools) => tools,
        Err(error) => {
            drop_server_inner(&server).await;
            publish_connection_failure(&server, generation, &error);
            return Vec::new();
        }
    };
    if config.transport_name() != "claudeai-proxy" {
        crate::mcp_oauth::forget_needs_auth(&server);
    }
    if matches!(config.transport_name().as_str(), "http" | "streamable-http" | "sse") {
        crate::mcp_oauth::clear_tokenless_entry(&server, &config);
    }
    FAILURE_DETAILS.lock().remove(&server);
    if !cfg!(test) {
        forget_needs_auth_noticed(&server);
    }
    let round = discovery_cache::Round::begin(&server, &config);
    let listing = resources::list_at_connect(&server, &shared, generation, capabilities).await;
    if let Some(capabilities) = capabilities.filter(|capabilities| skills::capable(&server, capabilities)) {
        skills::fetch(&server, &shared, generation, capabilities).await;
    }
    let templates = discovery_cache::templates_at_connect(&server, &config, &shared, generation, init.as_ref()).await;
    let capabilities = capabilities.cloned();
    let server_info = init.as_ref().and_then(|init| init.get("serverInfo")).cloned();
    let raw_tools = tools.clone();
    let defs = {
        let _guard = match DISCOVERY_PUBLICATION.lock() {
            Ok(guard) => guard,
            Err(error) => error.into_inner(),
        };
        let failed = tools.is_none();
        let Some(mut defs) = publish_context_locked(&server, generation, init, tools) else {
            return Vec::new();
        };
        let shown = listing.as_ref().map(|rows| rows.as_ref().cloned().unwrap_or_default());
        defs.extend(resources::publish_locked(&server, generation, capabilities.clone(), shown));
        prompts::publish(&server, capabilities.clone(), raw_prompts.clone());
        mark_discovered(&server, failed);
        STARTUP_SETTLED.send_replace(());
        defs
    };
    let resource_rows = match listing {
        None => Some(Vec::new()),
        Some(Ok(rows)) => Some(rows),
        Some(Err(_)) => None,
    };
    discovery_cache::persist_live(&server, &config, &round, discovery_cache::Listing {
        server_info,
        capabilities: capabilities.unwrap_or(Value::Null),
        tools: raw_tools,
        prompts: raw_prompts,
        resources: resource_rows,
        templates,
    }).await;
    if watch_lists {
        tokio::spawn(watch_list_subscription(server, generation, Arc::downgrade(&shared)));
    }
    defs
}

pub async fn mount_dynamic(name: &str, config: ServerConfig) -> Result<(), String> {
    mount_dynamic_pending(name, &config);
    reconnect_server(name).await
}

pub fn mount_dynamic_pending(name: &str, config: &ServerConfig) {
    {
        let mut order = server_order().lock().unwrap_or_else(|error| error.into_inner());
        if !order.iter().any(|(existing, _)| existing == name) {
            order.push((name.to_string(), "dynamic".to_string()));
        }
    }
    mark_status(name, "pending");
    CONFIGURED_SERVERS.lock().insert(name.to_string(), config.clone());
}

pub async fn unmount_dynamic(name: &str) {
    drop_server(name).await;
    server_order().lock().unwrap_or_else(|error| error.into_inner()).retain(|(existing, _)| existing != name);
    status_map().lock().unwrap_or_else(|error| error.into_inner()).remove(name);
    CONFIGURED_SERVERS.lock().remove(name);
}

pub fn mount_dynamic_disabled(name: &str, config: ServerConfig) {
    {
        let mut order = server_order().lock().unwrap_or_else(|error| error.into_inner());
        if !order.iter().any(|(existing, _)| existing == name) {
            order.push((name.to_string(), "dynamic".to_string()));
        }
    }
    CONFIGURED_SERVERS.lock().insert(name.to_string(), config);
    mark_status(name, "disabled");
}

pub fn mount_claudeai_connectors(connectors: Vec<(String, ServerConfig)>, session_id: &str) -> Vec<tokio::task::JoinHandle<()>> {
    let policy = policy::Policy::current();
    let connectors: Vec<(String, ServerConfig)> = connectors
        .into_iter()
        .filter(|(name, config)| policy.allows(name, Some(config), Some(policy::Scope::ClaudeAi)))
        .collect();
    let connectors = suppress_duplicate_connectors(connectors);
    if connectors.is_empty() {
        return Vec::new();
    }
    let _ = CLAUDEAI_SESSION_ID.set(session_id.to_string());
    {
        let mut order = server_order().lock().unwrap_or_else(|error| error.into_inner());
        let mut statuses = status_map().lock().unwrap_or_else(|error| error.into_inner());
        let mut mounted = CLAUDEAI_MOUNTED.lock().unwrap_or_else(|error| error.into_inner());
        for (name, _) in &connectors {
            if order.iter().any(|(existing, _)| existing == name) {
                continue;
            }
            order.push((name.clone(), "claudeai".to_string()));
            statuses.insert(name.clone(), ("pending".to_string(), false, None));
            mounted.insert(name.clone(), "pending");
        }
    }
    let mut handles = Vec::with_capacity(connectors.len());
    for (name, config) in connectors {
        server_cache().lock().unwrap().insert(name.clone(), config.clone());
        let connection = connect_server(name.clone(), config);
        handles.push(tokio::spawn(async move {
            connection.await;
            let connected = status_map()
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .get(&name)
                .is_some_and(|(status, _, _)| status == "connected");
            if connected {
                let _ = config::transact_global(|root| {
                    let Some(object) = root.as_object_mut() else {
                        return Ok(());
                    };
                    let list = object.entry("claudeAiMcpEverConnected").or_insert_with(|| json!([]));
                    if let Some(list) = list.as_array_mut() {
                        if !list.iter().any(|entry| entry.as_str() == Some(name.as_str())) {
                            list.push(json!(name));
                        }
                    }
                    Ok(())
                });
            }
        }));
    }
    handles
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConnectorBatch {
    ListLate,
    Failed,
    Settled { late: usize, count: usize },
}

pub(crate) async fn wait_connector_batch<T, M>(task: tokio::task::JoinHandle<Vec<T>>, limit_ms: u64, mount: M) -> ConnectorBatch
where
    T: Send + 'static,
    M: FnOnce(Vec<T>) -> Vec<tokio::task::JoinHandle<()>> + Send + 'static,
{
    const LABEL: &str = "claude.ai connectors";
    let until = tokio::time::Instant::now() + Duration::from_millis(limit_ms);
    let mut task = task;
    let list = match tokio::time::timeout_at(until, &mut task).await {
        Err(_) => {
            crate::skills::debug_log_line(&format!(
                "[MCP] {LABEL} config fetch not ready after {limit_ms}ms \u{2014} proceeding; background connection continues"
            ));
            tokio::spawn(async move {
                if let Ok(list) = task.await {
                    mount(list);
                }
            });
            return ConnectorBatch::ListLate;
        }
        Ok(Err(_)) => {
            crate::skills::debug_log_line(&format!("[MCP] {LABEL} batch failed to start \u{2014} proceeding without waiting on it"));
            return ConnectorBatch::Failed;
        }
        Ok(Ok(list)) => list,
    };
    let handles = mount(list);
    let count = handles.len();
    let mut late = 0;
    for handle in handles {
        if tokio::time::timeout_at(until, handle).await.is_err() {
            late += 1;
        }
    }
    if late > 0 {
        crate::skills::debug_log_line(&format!(
            "[MCP] {LABEL}: {late}/{count} not ready after {limit_ms}ms \u{2014} proceeding; background connection continues"
        ));
    }
    ConnectorBatch::Settled { late, count }
}

pub async fn start_claudeai_connectors(task: tokio::task::JoinHandle<Vec<(String, ServerConfig)>>, session_id: String, print: bool) {
    let mount = move |list: Vec<(String, ServerConfig)>| mount_claudeai_connectors(list, &session_id);
    if !print {
        tokio::spawn(async move {
            if let Ok(list) = task.await {
                mount(list);
            }
        });
        return;
    }
    if crate::env_registry::env_tri("MCP_CONNECTION_NONBLOCKING") == Some(false) {
        wait_connector_batch(task, connect_wait_ms(), mount).await;
        return;
    }
    crate::skills::debug_log_line("[MCP] claude.ai connectors running fully async (nonblocking)");
    if let Ok(Ok(list)) = tokio::time::timeout(Duration::from_secs(5), task).await {
        mount(list);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuppressedConnector {
    pub name: String,
    pub duplicate_of: String,
    pub duplicate_of_scope: String,
}

static SUPPRESSED_CONNECTORS: parking_lot::Mutex<Vec<SuppressedConnector>> = parking_lot::Mutex::new(Vec::new());

pub fn suppressed_claudeai_connectors() -> Vec<SuppressedConnector> {
    SUPPRESSED_CONNECTORS.lock().clone()
}

fn suppress_duplicate_connectors(connectors: Vec<(String, ServerConfig)>) -> Vec<(String, ServerConfig)> {
    let order = server_order().lock().unwrap_or_else(|error| error.into_inner()).clone();
    let configured = CONFIGURED_SERVERS.lock().clone();
    let mut signatures: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (name, scope) in order.iter().filter(|(_, scope)| scope != "claudeai") {
        let Some(config) = configured.get(name) else { continue };
        if matches!(config.kind.as_deref(), Some("http" | "sse")) && crate::mcp_oauth::sign_in_pending_or_lapsed(name, config) {
            continue;
        }
        let Some(signature) = dedup_signature(config, true) else { continue };
        signatures.entry(signature).or_insert_with(|| (name.clone(), scope.clone()));
    }
    let mut suppressed = Vec::new();
    let kept = connectors
        .into_iter()
        .filter(|(name, config)| {
            let Some((duplicate_of, scope)) = dedup_signature(config, true).and_then(|signature| signatures.get(&signature)) else { return true };
            crate::skills::debug_log_line(&format!("Suppressing claude.ai connector \"{name}\": duplicates manually-configured \"{duplicate_of}\""));
            suppressed.push(SuppressedConnector { name: name.clone(), duplicate_of: duplicate_of.clone(), duplicate_of_scope: scope.clone() });
            false
        })
        .collect();
    *SUPPRESSED_CONNECTORS.lock() = suppressed;
    kept
}

pub async fn remount_claudeai_connectors(connectors: Vec<(String, ServerConfig)>, session_id: &str) {
    let mounted: Vec<String> = server_order()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter(|(_, source)| source == "claudeai")
        .map(|(name, _)| name.clone())
        .collect();
    for name in mounted {
        let current = server_cache().lock().unwrap().get(&name).and_then(|config| serde_json::to_value(config).ok());
        let kept = current.is_some_and(|current| {
            connectors.iter().any(|(next, config)| *next == name && serde_json::to_value(config).ok().as_ref() == Some(&current))
        });
        if kept {
            continue;
        }
        drop_server(&name).await;
        server_order().lock().unwrap_or_else(|error| error.into_inner()).retain(|(existing, _)| existing != &name);
        status_map().lock().unwrap_or_else(|error| error.into_inner()).remove(&name);
        CLAUDEAI_MOUNTED.lock().unwrap_or_else(|error| error.into_inner()).remove(&name);
        FAILURE_DETAILS.lock().remove(&name);
    }
    let _ = mount_claudeai_connectors(connectors, session_id);
}

pub fn search_entries() -> Vec<(String, String, String)> {
    let mut entries = search_registry().lock().unwrap().clone();
    entries.retain(|(name, _, _)| !tool_denied(name));
    entries
}

pub fn def_for(name: &str) -> Option<ToolDef> {
    if tool_denied(name) {
        return None;
    }
    def_registry().lock().unwrap().get(name).cloned()
}

pub fn reconcile_defs(defs: &mut Vec<ToolDef>) {
    artifacts_laptop::assemble(defs);
    // Caps are read before the registries lock: they consult the server's
    // configuration. Each tool's server is found through one pass over the
    // registered tools (the first server listing it, as
    // [`tool_description_caps`] finds it), and each server's caps are read
    // once.
    let owners: std::collections::HashMap<String, String> = {
        let registered = SERVER_TOOLS.lock();
        let mut owners = std::collections::HashMap::new();
        for (server, tools) in registered.by_server.iter() {
            for tool in tools.iter() {
                owners.entry(tool.full_name.clone()).or_insert_with(|| server.clone());
            }
        }
        owners
    };
    let mut server_caps: std::collections::HashMap<&str, (usize, usize)> = std::collections::HashMap::new();
    let caps: std::collections::HashMap<String, (usize, usize)> = defs
        .iter()
        .filter(|def| crate::permissions::is_mcp(&def.name))
        .map(|def| {
            let caps = match owners.get(&def.name) {
                Some(server) => *server_caps.entry(server.as_str()).or_insert_with(|| description_caps(server)),
                None => (DESCRIPTION_CAP, LOADED_DESCRIPTION_CAP),
            };
            (def.name.clone(), caps)
        })
        .collect();
    let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
    let registered = tool_map().lock().unwrap();
    let live = def_registry().lock().unwrap();
    defs.retain_mut(|def| {
        if !crate::permissions::is_mcp(&def.name) {
            return true;
        }
        if !registered.contains_key(&def.name) {
            return false;
        }
        let Some(current) = live.get(&def.name) else { return false };
        let (inline_cap, loaded_cap) = caps.get(&def.name).copied().unwrap_or((DESCRIPTION_CAP, LOADED_DESCRIPTION_CAP));
        let cap = if current.defer_loading { loaded_cap } else { inline_cap };
        let cutoff = current.description.char_indices().nth(cap);
        if let Some((index, _)) = cutoff {
            let prefix = &current.description[..index];
            if def.description.strip_suffix("\u{2026} [truncated]") != Some(prefix) {
                def.description.clear();
                def.description.push_str(prefix);
                def.description.push_str("\u{2026} [truncated]");
            }
        } else if def.description != current.description {
            def.description.clone_from(&current.description);
        }
        if def.input_schema != current.input_schema {
            def.input_schema.clone_from(&current.input_schema);
        }
        true
    });
}

fn def_registry() -> &'static Mutex<std::collections::HashMap<String, ToolDef>> {
    static REG: OnceLock<Mutex<std::collections::HashMap<String, ToolDef>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

fn search_registry() -> &'static Mutex<Vec<(String, String, String)>> {
    static REG: OnceLock<Mutex<Vec<(String, String, String)>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(Vec::new()))
}

fn always_load() -> &'static Mutex<std::collections::HashSet<String>> {
    static MAP: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

pub fn is_always_load(full_name: &str) -> bool {
    always_load().lock().unwrap().contains(full_name)
}

static NEEDS_PERSON: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

pub fn requires_user_interaction(full_name: &str) -> bool {
    NEEDS_PERSON.lock().contains(full_name) || crate::mcp_oauth::confirms_callback(full_name)
}

pub fn effective_max_permission(full_name: &str) -> Option<String> {
    let (server, tool) = tool_origin(full_name)?;
    let config = server_config(&server)?;
    if !matches!(config.transport_name().as_str(), "claudeai-proxy" | "http" | "sse") {
        return None;
    }
    config.extra.get("toolPermissions")?.get(&tool)?.as_str().map(str::to_string)
}

/// A tool's own ceiling answers first; a tool without one under a claude.ai
/// connector that its organization limits to "ask" asks before every use.
pub fn ceiling_asks(full_name: &str) -> bool {
    match effective_max_permission(full_name) {
        Some(own) => own == "ask",
        None => connector_limit(full_name) == Some("ask"),
    }
}

/// A list row's permission value: absent is no limit, anything other than
/// allow, ask or blocked (null included) reads as blocked.
fn max_permission(value: Option<&Value>) -> Option<&'static str> {
    let value = value?;
    Some(match value.as_str() {
        Some("allow") => "allow",
        Some("ask") => "ask",
        _ => "blocked",
    })
}

/// The limit a claude.ai connector list row sets for the whole connector:
/// `blocked_by_organization` other than false or null blocks it, otherwise
/// its `default_max_permission` applies.
pub(crate) fn connector_row_limit(row: &Value) -> Option<&'static str> {
    if row.get("blocked_by_organization").is_some_and(|blocked| !blocked.is_null() && *blocked != Value::Bool(false)) {
        return Some("blocked");
    }
    max_permission(row.get("default_max_permission"))
}

/// One connector list row: its id (as the index keys it), its address and
/// the limit it sets.
pub(crate) struct ConnectorLimitRow {
    pub id: Option<String>,
    pub url: Option<String>,
    pub limit: Option<&'static str>,
}

static CONNECTOR_LIMIT_ROWS: parking_lot::Mutex<Vec<ConnectorLimitRow>> = parking_lot::Mutex::new(Vec::new());

pub(crate) fn set_connector_limit_rows(rows: Vec<ConnectorLimitRow>) {
    *CONNECTOR_LIMIT_ROWS.lock() = rows;
}

fn stricter(a: Option<&'static str>, b: Option<&'static str>) -> Option<&'static str> {
    let rank = |limit: Option<&str>| match limit {
        Some("blocked") => 0,
        Some("ask") => 1,
        Some(_) => 2,
        None => 3,
    };
    if rank(a) <= rank(b) { a } else { b }
}

/// The limit on the claude.ai connector that serves this tool: the strictest
/// of the list rows at the address of the row with the connector's id. A
/// connector the list has no row for sets none here.
pub(crate) fn connector_limit(full_name: &str) -> Option<&'static str> {
    let (server, _) = tool_origin(full_name)?;
    let config = server_config(&server)?;
    if config.transport_name() != "claudeai-proxy" || config.extra.get("scope").and_then(Value::as_str) != Some("claudeai") {
        return None;
    }
    let id = config.extra.get("id").and_then(Value::as_str).filter(|id| !id.is_empty())?;
    let key = connector_index_key(id);
    let rows = CONNECTOR_LIMIT_ROWS.lock();
    let url = &rows.iter().find(|row| row.id.as_deref() == Some(key.as_str()))?.url;
    rows.iter().filter(|row| row.url == *url).map(|row| row.limit).reduce(stricter).flatten()
}

pub fn connector_tool_permissions(tools: Option<&Value>) -> Option<Value> {
    let mut permissions = serde_json::Map::new();
    for tool in tools.and_then(Value::as_array).into_iter().flatten() {
        let (Some(name), Some(ceiling)) = (tool.str_at("name"), max_permission(tool.get("effective_max_permission"))) else {
            continue;
        };
        permissions.insert(name.to_string(), json!(ceiling));
    }
    (!permissions.is_empty()).then_some(Value::Object(permissions))
}

static TOOL_UI_META: std::sync::LazyLock<parking_lot::Mutex<BTreeMap<String, Value>>> = std::sync::LazyLock::new(Default::default);

static TOOL_OUTPUT_VALIDATORS: std::sync::LazyLock<parking_lot::Mutex<BTreeMap<String, Arc<Result<schema_norm::OutputValidator, String>>>>> =
    std::sync::LazyLock::new(Default::default);

fn output_schema_refusal(validator: Option<&Result<schema_norm::OutputValidator, String>>, tool_name: &str, result: Option<&Value>) -> Option<String> {
    match (validator?, result) {
        (Err(error), None) => Some(schema_norm::invalid_output_schema(tool_name, error).1),
        (Ok(validator), Some(result)) => schema_norm::check_structured_content(tool_name, validator, result).err().map(|(_, message)| message),
        _ => None,
    }
}

fn register_tools(server: &str, tools: Vec<Value>, generation: u64) -> Vec<ToolDef> {
    let (tools, dropped) = schema_norm::apply(CONFIGURED_SERVERS.lock().get(server), tools);
    schema_norm::record_dropped(server, dropped);
    let mut defs = Vec::new();
    let mut details = Vec::with_capacity(tools.len());
    let prefix = sanitize(server);
    let server_always_load = CONFIGURED_SERVERS.lock().get(server).and_then(|config| config.extra.bool_at("alwaysLoad"));
    let dynamic = server_order().lock().unwrap_or_else(|error| error.into_inner()).iter().any(|(name, source)| name == server && source == "dynamic");
    for tool in tools {
        let Some(name) = tool.str_at("name") else {
            continue;
        };
        if server == IDE_SERVER && !IDE_MODEL_TOOLS.contains(&name) {
            continue;
        }
        let full = format!("mcp__{prefix}__{}", sanitize(name));
        // A denied tool registers too (its listings leave it out): lifting
        // the rule brings it back.
        details.push(ServerToolDetail {
            name: name.to_string(),
            full_name: full.clone(),
            description: tool.str_at("description").unwrap_or("").to_string(),
            input_schema: tool.get("inputSchema").cloned()
                .unwrap_or_else(|| json!({ "type": "object", "properties": {} })),
            annotations: tool.get("annotations").cloned().unwrap_or(Value::Null),
        });
        let marked = tool
            .get("_meta")
            .and_then(|meta| meta.get("anthropic/alwaysLoad"))
            .and_then(Value::as_bool);
        let inline = crate::tools::inline_deferred()
            || (server_always_load != Some(false)
                && ((server_always_load == Some(true) && !(dynamic && marked == Some(false))) || marked == Some(true)));
        if inline {
            always_load().lock().unwrap().insert(full.clone());
        } else {
            always_load().lock().unwrap().remove(&full);
        }
        if tool.get("_meta").and_then(|meta| meta.get("anthropic/requiresUserInteraction")).and_then(Value::as_bool) == Some(true) {
            NEEDS_PERSON.lock().insert(full.clone());
        } else {
            NEEDS_PERSON.lock().remove(&full);
        }
        match result::ui_meta(tool.get("_meta")) {
            Some(meta) => TOOL_UI_META.lock().insert(full.clone(), meta),
            None => TOOL_UI_META.lock().remove(&full),
        };
        match schema_norm::output_validator(&tool) {
            Some(validator) => TOOL_OUTPUT_VALIDATORS.lock().insert(full.clone(), Arc::new(validator)),
            None => TOOL_OUTPUT_VALIDATORS.lock().remove(&full),
        };
        let hint = tool
            .get("_meta")
            .and_then(|meta| meta.get("anthropic/searchHint"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let description = tool.str_at("description")
            .unwrap_or("")
            .to_string();
        search_registry()
            .lock()
            .unwrap()
            .push((full.clone(), description, hint));
        registration_generations().lock().insert(full.clone(), generation);
        auth_stubs().lock().remove(&full);
        tool_map()
            .lock()
            .unwrap()
            .insert(full.clone(), (server.to_string(), name.to_string()));
        note_offered(&full);
        tool_meta_map()
            .lock()
            .unwrap()
            .insert(full.clone(), (display_name(&tool), name.to_string()));
        match tool
            .pointer("/_meta/anthropic~1maxResultSizeChars")
            .and_then(Value::as_f64)
            .filter(|cap| cap.is_finite() && *cap > 0.0)
        {
            Some(cap) => RESULT_CAPS.lock().insert(full.clone(), cap as usize),
            None => RESULT_CAPS.lock().remove(&full),
        };
        let title = tool
            .pointer("/annotations/title")
            .and_then(Value::as_str)
            .filter(|title| !title.is_empty())
            .unwrap_or(name);
        ROW_TITLES
            .lock()
            .insert(full.clone(), title.split_whitespace().collect::<Vec<_>>().join(" "));
        // The def is kept for ToolSearch either way; only an always-load tool
        // goes on the wire.
        let mut def = ToolDef {
            name: full.clone(),
            description: tool.str_at("description").unwrap_or("").to_string(),
            input_schema: tool.get("inputSchema").cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
            defer_loading: !inline,
        };
        if !inline || tool_denied(&full) {
            def_registry().lock().unwrap().insert(full, def);
            continue;
        }
        def_registry().lock().unwrap().insert(full, def.clone());
        def.description = cap_text(def.description, description_caps(server).0);
        defs.push(def);
    }
    if !details.is_empty() {
        let mut pending: std::collections::HashSet<_> = details.iter().map(|tool| &tool.full_name).collect();
        let mut order = tool_order().lock().unwrap();
        for name in order.iter() {
            pending.remove(name);
        }
        for tool in &details {
            if pending.remove(&tool.full_name) {
                order.push(tool.full_name.clone());
            }
        }
    }
    SERVER_TOOLS.lock().replace(server, details.into());
    context_schema_changed();
    defs
}

pub async fn tool_defs(
    servers: &BTreeMap<String, ServerConfig>,
    wait_for_startup: bool,
    allowed_tools: &[String],
    hooks: &config::Hooks,
) -> Vec<ToolDef> {
    let explicit_config = server_order().lock().unwrap_or_else(|error| error.into_inner()).iter().any(|(_, source)| source == "dynamic");
    let with_entry;
    let servers = match artifacts_laptop::with_startup_entry(servers, hooks) {
        Some(added) => {
            with_entry = added;
            &with_entry
        }
        None => servers,
    };
    let started = tokio::time::Instant::now();
    let local_slots = Arc::new(tokio::sync::Semaphore::new(connection_batch(false)));
    let remote_slots = Arc::new(tokio::sync::Semaphore::new(connection_batch(true)));
    let mut tasks = Vec::new();
    let order = server_order().lock().unwrap_or_else(|error| error.into_inner()).clone();
    let mut starting: Vec<(&String, &ServerConfig)> = servers.iter().collect();
    starting.sort_by_key(|(name, _)| order.iter().position(|(entry, _)| entry == *name).unwrap_or(usize::MAX));
    for (server_name, config) in starting {
        server_cache()
            .lock()
            .unwrap()
            .insert(server_name.clone(), config.clone());
        let name = server_name.clone();
        let config = config.clone();
        let always_load = config.extra.get("alwaysLoad") == Some(&Value::Bool(true));
        let slots = if matches!(config.transport_name().as_str(), "stdio" | "sdk") { local_slots.clone() } else { remote_slots.clone() };
        tasks.push((
            name.clone(),
            always_load,
            tokio::spawn(async move {
                let slot = slots.acquire_owned().await.ok();
                let defs = connect_server_in_slot(name, config, slot).await;
                if defs.is_empty() {
                    STARTUP_SETTLED.send_replace(());
                }
                defs
            }),
        ));
    }
    tasks.sort_by(|(a, ..), (b, ..)| a.cmp(b));
    if !wait_for_startup {
        return Vec::new();
    }
    let blocking = crate::env_registry::env_tri("MCP_CONNECTION_NONBLOCKING") == Some(false);
    if !blocking {
        crate::skills::debug_log_line("[MCP] --mcp-config servers running fully async (nonblocking)");
    }
    let connect_limit = connect_wait_ms();
    let connect_until = started + Duration::from_millis(connect_limit);
    let mut settled = Vec::with_capacity(tasks.len());
    let (mut regular, mut regular_late, mut always, mut always_late) = (0usize, 0usize, 0usize, 0usize);
    for (_, always_load, task) in &mut tasks {
        if !*always_load && !blocking {
            settled.push(None);
            continue;
        }
        let outcome = tokio::time::timeout_at(connect_until, &mut *task).await.ok();
        let late = usize::from(outcome.is_none());
        if *always_load {
            always += 1;
            always_late += late;
        } else {
            regular += 1;
            regular_late += late;
        }
        settled.push(outcome);
    }
    for (label, late, count) in [("--mcp-config alwaysLoad servers", always_late, always), ("--mcp-config servers", regular_late, regular)] {
        if late > 0 {
            crate::skills::debug_log_line(&format!(
                "[MCP] {label}: {late}/{count} not ready after {connect_limit}ms \u{2014} proceeding; background connection continues"
            ));
        }
    }
    let started = tokio::time::Instant::now();
    let deadline = started + crate::env_registry::env_int("CLAUDE_CODE_MCP_STARTUP_WAIT_MS")
        .map(|ms| Duration::from_millis(ms.clamp(0, 2_147_483_647) as u64)).unwrap_or_else(|| startup_budget(explicit_config));
    let mut defs = Vec::new();
    let required: std::collections::HashSet<String> = allowed_tools.iter().flat_map(|raw| raw.split([',', ' ']))
        .filter_map(|s| s.split('(').next()?.strip_prefix("mcp__")?.split("__").next()).map(str::to_owned)
        .chain(["UserPromptSubmit","UserPromptExpansion","PreToolUse","PermissionRequest","PermissionDenied","PostToolUse","PostToolUseFailure","PostToolBatch","SubagentStart","SubagentStop","TaskCreated","TaskCompleted","Elicitation","ElicitationResult","WorktreeCreate","WorktreeRemove","PreSkillShellCommand"]
            .into_iter().flat_map(|event| hooks.groups(event)).flat_map(|group| &group.hooks).filter(|hook|hook.kind=="mcp_tool").map(|hook|sanitize(&hook.server).split("__").next().unwrap_or("").to_owned())).collect();
    let required_deadline = deadline.max(started + Duration::from_secs(2));
    let mut snapshot = BTreeMap::new();
    for ((name, _, task), outcome) in tasks.into_iter().zip(settled) {
        let segment = sanitize(&name);
        let until = if required.contains(segment.trim_end_matches('_').split("__").next().unwrap_or("")) { required_deadline } else { deadline };
        let outcome = match outcome {
            Some(joined) => Ok(joined),
            None => tokio::time::timeout_at(until, task).await,
        };
        match outcome {
            Ok(Ok(server_defs)) => defs.extend(server_defs),
            Err(_) => {
                snapshot.insert(name, "pending");
            }
            Ok(Err(_)) => {}
        }
    }
    let _ = STARTUP_STATUSES.set(snapshot);
    defs
}

pub async fn call_server_tool(server: &str, tool: &str, arguments: Value) -> Option<Result<Value, String>> {
    if status_of(server).as_deref() != Some("connected") {
        return None;
    }
    let shared = {
        let map = clients().lock().await;
        map.get(server).cloned()?
    };
    let generation = { lifecycle_state(server).borrow().generation };
    let params = hook_call_params(server_config(server).as_ref(), tool, arguments);
    match session_call(server, &shared, "tools/call", generation, params, None, false).await {
        Ok(Some(result)) => Some(Ok(result)),
        Ok(None) => None,
        Err(error) => Some(Err(match error.downcast_ref::<RpcError>() {
            Some(rpc) => rpc.message.clone(),
            None => error.to_string(),
        })),
    }
}

const HOOK_CALL_META: &str = "claudecode/hookCall";

fn hook_call_params(config: Option<&ServerConfig>, tool: &str, arguments: Value) -> Value {
    let mut params = json!({ "name": tool, "arguments": arguments });
    if config.is_some_and(|config| config.transport_name() == "sdk" && config.host_mark.is_some()) {
        params["_meta"] = json!({ HOOK_CALL_META: true });
    }
    params
}

pub struct CallResult {
    pub content: Value,
    pub is_error: bool,
    pub meta: Option<Value>,
}

pub(crate) fn kept_call_meta(full_name: &str, meta: Option<Value>, subagent: bool) -> Option<Value> {
    let (server, tool) = tool_origin(full_name).unwrap_or_default();
    let app_tool = result::names_app_resource(TOOL_UI_META.lock().get(full_name));
    let sdk = server_config(&server).is_some_and(|config| config.transport_name() == "sdk");
    result::kept_meta(meta, &result::MetaOrigin { server: &server, tool: &tool, app_tool, sdk, subagent })
}

pub enum CallError {
    UnknownTool,
    Failed(String),
}

static RPC_FAILURES: LazyLock<parking_lot::Mutex<std::collections::HashMap<String, i64>>> = LazyLock::new(Default::default);

pub(crate) fn take_rpc_failure(tool_use_id: &str) -> Option<i64> {
    RPC_FAILURES.lock().remove(tool_use_id)
}

pub fn tool_origin(full_name: &str) -> Option<(String, String)> {
    tool_map().lock().unwrap().get(full_name).cloned()
}

pub enum Outcome {
    Done(CallResult),
    Task {
        result: Value,
        identity: String,
    },
}

pub async fn call_tool(
    full_name: &str,
    input: Value,
    tool_use_id: Option<&str>,
) -> Result<CallResult, CallError> {
    match call_tool_with(full_name, input, tool_use_id, false).await? {
        Outcome::Done(result) => Ok(result),
        Outcome::Task { .. } => Err(CallError::Failed("Unsupported result type 'task' for tools/call".to_string())),
    }
}

pub async fn call_tool_with(
    full_name: &str,
    input: Value,
    tool_use_id: Option<&str>,
    allow_task: bool,
) -> Result<Outcome, CallError> {
    let (server_name, tool_name, generation, stub, approved_stub) = {
        let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
        let Some((server, tool)) = tool_map().lock().unwrap().get(full_name).cloned() else {
            return Err(CallError::UnknownTool);
        };
        let Some(generation) = registration_generations().lock().get(full_name).copied() else {
            return Err(CallError::UnknownTool);
        };
        let stub = auth_stubs().lock().contains(full_name);
        let approved_stub = STUB_PERMISSIONS.lock().remove(full_name);
        (server, tool, generation, stub, approved_stub)
    };
    // A call allowed because it was an auth stub runs only as that stub: a
    // registration that replaced it since is not run on that allowance.
    if approved_stub.is_some_and(|approved| !stub || approved != generation) {
        return Err(CallError::Failed("This MCP tool changed after it was allowed, so it was not run. Try the request again.".to_string()));
    }
    // A server waiting for a sign-in answers through its auth stubs; their
    // results are the message text alone.
    if stub {
        let Some(config) = server_config(&server_name) else {
            return Err(CallError::UnknownTool);
        };
        let message = if tool_name == crate::mcp_oauth::AUTHENTICATE {
            let refused = tool_use_id.is_some_and(crate::mcp_oauth::take_pasted_refused);
            crate::mcp_oauth::call_authenticate(&server_name, &config, refused).await
        } else {
            crate::mcp_oauth::call_complete(&server_name, &input).await
        };
        return Ok(Outcome::Done(CallResult { content: Value::String(message), is_error: false, meta: None }));
    }
    if let Err(message) = discovery_cache::ensure_connected(&server_name, "MCP connection").await {
        return Err(CallError::Failed(message));
    }
    let Some(shared) = clients().lock().await.get(&server_name).cloned() else {
        return Err(CallError::UnknownTool);
    };
    count_plugin_use(&server_name);
    let failed = status_map()
        .lock()
        .unwrap()
        .get(&server_name)
        .map(|(status, _, _)| status == "failed")
        .unwrap_or(false);
    if failed {
        return Err(CallError::UnknownTool);
    }
    let output_validator = TOOL_OUTPUT_VALIDATORS.lock().get(full_name).cloned();
    if let Some(message) = output_schema_refusal(output_validator.as_deref(), &tool_name, None) {
        return Err(CallError::Failed(message));
    }
    let params = json!({ "name": tool_name, "arguments": input });
    let mut rounds = 0u32;
    let attempt = loop {
        let attempt = session_call(&server_name, &shared, "tools/call", generation, params.clone(), tool_use_id, allow_task).await;
        match url_elicitation_round(&server_name, &tool_name, &attempt, rounds, crate::prompt_tool::name() != Some(full_name)).await {
            Some(Ok(())) => rounds += 1,
            Some(Err(declined)) => return Ok(Outcome::Done(CallResult { content: Value::String(declined), is_error: true, meta: None })),
            None => break attempt,
        }
    };
    let result = match attempt {
        Ok(Some(result)) => result,
        Ok(None) => return Err(CallError::UnknownTool),
        Err(e) => {
            let closed = || {
                let remote = CONFIGURED_SERVERS.lock().get(&server_name)
                    .is_some_and(|config| matches!(config.transport_name().as_str(), "http" | "streamable-http" | "claudeai-proxy"));
                if remote {
                    format!("MCP server \"{server_name}\" connection closed before the tool call was answered. The tool may have run: check whether it did before running it again.")
                } else {
                    "Connection closed".to_string()
                }
            };
            // The SDK's `ConnectionClosed` (-32000) for the bare close.
            let note_closed = |text: &str| {
                if let (Some(id), "Connection closed") = (tool_use_id, text) {
                    RPC_FAILURES.lock().insert(id.to_string(), -32000);
                }
            };
            if e.downcast_ref::<SessionSuperseded>().is_some() {
                let text = closed();
                note_closed(&text);
                return Err(CallError::Failed(text));
            }
            if let Some(scope) = requested_scope(&e) {
                let config = CONFIGURED_SERVERS.lock().get(&server_name).cloned();
                let step_up_applies = config.as_ref().is_some_and(|config| {
                    matches!(config.transport_name().as_str(), "http" | "streamable-http")
                        && crate::mcp_oauth::provides_auth(config)
                        && !crate::mcp_oauth::uses_xaa(config)
                });
                if step_up_applies && step_up::enabled() {
                    if let Some(config) = &config {
                        crate::mcp_oauth::persist_step_up_scope(&server_name, config, scope);
                    }
                    if let Some(id) = tool_use_id {
                        step_up::note_challenged(id, &server_name, scope);
                    }
                    return Err(CallError::Failed(step_up::failure_text(&server_name, scope)));
                }
            }
            if let Some(text) = auth_failure_text(&server_name, &e) {
                return Err(CallError::Failed(text));
            }
            let message = if let Some(rpc) = e.downcast_ref::<RpcError>() {
                if let (Some(id), Some(code)) = (tool_use_id, rpc.code) {
                    RPC_FAILURES.lock().insert(id.to_string(), code);
                }
                rpc.message.clone()
            } else {
                e.to_string()
            };
            if message == "MCP server closed the connection" {
                drop_server_if_current(&server_name, &shared).await;
                let text = closed();
                note_closed(&text);
                return Err(CallError::Failed(text));
            }
            return Err(CallError::Failed(message));
        }
    };
    if allow_task && result.str_at("resultType") == Some("task") {
        // The identity of the client that answered the call, read from the
        // client itself: a same-name connector mounted while the call ran
        // must not lend its identity to a task it never started.
        let identity = shared.lock().await.identity.clone();
        return Ok(Outcome::Task { result, identity });
    }
    if let Some(message) = output_schema_refusal(output_validator.as_deref(), &tool_name, Some(&result)) {
        return Err(CallError::Failed(message));
    }
    if result.bool_at("isError") == Some(true) {
        return Ok(Outcome::Done(CallResult {
            content: error_content(result),
            is_error: true,
            meta: None,
        }));
    }
    // `structuredContent` is the result the model reads, as JSON text.
    let content = if let Some(structured) = result.get("structuredContent").filter(|value| !value.is_null()) {
        Value::String(structured.to_string())
    } else {
        result
            .get("content")
            .cloned()
            .map(|value| normalize_mcp_content(&server_name, value))
            .unwrap_or_else(|| Value::String(render_content(&result)))
    };
    Ok(Outcome::Done(CallResult {
        content,
        is_error: false,
        meta: result::call_meta(&result),
    }))
}

const URL_ELICITATION_REQUIRED: i64 = -32042;
const URL_ELICITATION_ROUNDS: u32 = 3;

fn url_elicitations(data: Option<&Value>) -> Vec<&Value> {
    data.and_then(|data| data.get("elicitations")).and_then(Value::as_array).into_iter().flatten()
        .filter(|elicitation| {
            elicitation.str_at("mode") == Some("url")
                && elicitation.get("message").is_some_and(Value::is_string)
                && elicitation.get("elicitationId").is_some_and(Value::is_string)
                && elicitation.str_at("url").is_some_and(|url| reqwest::Url::parse(url).is_ok())
        })
        .collect()
}

async fn url_elicitation_round(server: &str, tool: &str, attempt: &Result<Option<Value>>, rounds: u32, parks: bool) -> Option<Result<(), String>> {
    let rpc = attempt.as_ref().err()?.chain().find_map(|cause| cause.downcast_ref::<RpcError>())?;
    if rpc.code != Some(URL_ELICITATION_REQUIRED) || rounds >= URL_ELICITATION_ROUNDS {
        return None;
    }
    let log = |text: String| crate::skills::debug_log_line(&format!("MCP server \"{server}\": {text}"));
    let elicitations = url_elicitations(rpc.data.as_ref());
    if elicitations.is_empty() {
        log(format!("Tool '{tool}' returned -32042 but no valid elicitations in error data"));
        return None;
    }
    log(format!("Tool '{tool}' requires URL elicitation (error -32042, attempt {}), processing {} elicitation(s)", rounds + 1, elicitations.len()));
    for elicitation in elicitations {
        let id = elicitation.str_at("elicitationId").unwrap_or_default();
        let (answer, by_hook) = crate::elicitation::answer_with_source(server, elicitation, parks).await;
        let answer = answer.unwrap_or_else(|| serde_json::json!({"action": "cancel"}));
        let action = answer.str_at("action").unwrap_or("cancel");
        let done = if action == "decline" { "declined".to_string() } else { format!("{action}ed") };
        if by_hook {
            log(format!("URL elicitation {id} resolved by hook: {}", crate::elicitation::answer_summary("url", &answer)));
            if action != "accept" {
                return Some(Err(format!(
                    "URL elicitation was {done} by a hook. The tool \"{tool}\" could not complete because it requires the user to open a URL."
                )));
            }
            continue;
        }
        if action != "accept" {
            log(format!("User {done} URL elicitation {id}"));
            return Some(Err(format!(
                "URL elicitation was {done} by the user. The tool \"{tool}\" could not complete because it requires the user to open a URL."
            )));
        }
        log(format!("Elicitation {id} completed, retrying tool call"));
    }
    Some(Ok(()))
}

fn error_content(mut result: Value) -> Value {
    let message = error_message(&result);
    let mut images = Vec::new();
    if let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) {
        for item in items {
            if item.str_at("type") != Some("image") { continue; }
            let Some(mime) = item.str_at("mimeType") else { continue };
            let mime = match mime {
                "image/png" => "image/png",
                "image/jpg" | "image/jpeg" => "image/jpeg",
                "image/gif" => "image/gif",
                "image/webp" => "image/webp",
                _ => continue,
            };
            if !item.get("data").is_some_and(Value::is_string) { continue; }
            let mut image = json!({"type":"image","source":{"type":"base64","media_type":mime}});
            image["source"]["data"] = item["data"].take();
            images.push(image);
        }
    }
    if images.is_empty() { return Value::String(message); }
    images.insert(0, json!({"type":"text", "text":message}));
    Value::Array(images)
}

fn error_message(result: &Value) -> String {
    let mut message = String::new();
    let mut has_text = false;
    if let Some(content) = result.array_at("content") {
        for block in content {
            if block.str_at("type") == Some("text") {
                if let Some(text) = block.str_at("text") {
                    if has_text {
                        message.push('\n');
                    }
                    message.push_str(text);
                    has_text = true;
                }
            }
        }
    }
    if !has_text {
        message.push_str("Unknown error");
    } else if message.is_empty() {
        message.push_str("Command failed with no output");
    }
    message
}

pub(crate) async fn answer_task_input(
    server: &str,
    key: &str,
    request: &Value,
    task: Option<&crate::elicitation::TaskContext>,
) -> crate::elicitation::Answer {
    if request.str_at("method") == Some("elicitation/create") {
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        return crate::elicitation::answer_for_task(server, &params, task).await;
    }
    let mut message = request.clone();
    let Some(object) = message.as_object_mut() else {
        return crate::elicitation::Answer::Unavailable;
    };
    object.insert("jsonrpc".into(), json!("2.0"));
    object.insert("id".into(), json!(key));
    let cwd = std::env::current_dir().unwrap_or_default();
    match answer_server_request_from(server, &message, &cwd, None).await {
        Some(reply) => crate::elicitation::Answer::Response(
            reply.get("result").cloned().unwrap_or_else(|| json!({ "error": reply.get("error").cloned().unwrap_or(Value::Null) })),
        ),
        None => crate::elicitation::Answer::Unavailable,
    }
}

async fn server_request(server: &str, identity: &str, method: &str, params: Value) -> Result<Value, RequestFailure> {
    let Some(shared) = clients().lock().await.get(server).cloned() else {
        return Err(if status_of(server).as_deref() == Some("needs-auth") {
            RequestFailure::NeedsSignIn
        } else {
            RequestFailure::NotConnected
        });
    };
    let mut client = shared.lock().await;
    usable_for_task(server, identity, &client)?;
    let started = inflight::Request::start(&mut client, method, params.clone(), false, 0);
    drop(client);
    let answer = match started {
        Ok(request) => request.finish(&shared, method, params, false, &mut |_| {}).await,
        Err(error) => Err(error),
    };
    if let Err(error) = &answer {
        note_transport_error(server, &shared, error).await;
    }
    answer.map_err(request_failure)
}

fn usable_for_task(server: &str, identity: &str, client: &Client) -> Result<(), RequestFailure> {
    // `session_call`'s fence: a client a reconnect or `/mcp disable` has
    // retired (the generation moved, `drop_server_inner` has not yet taken
    // it out of `clients()`) carries no task request; the driver waits for
    // the replacement as for any outage.
    if !generation_is_current(server, client.generation) {
        return Err(RequestFailure::NotConnected);
    }
    // The connection map can change after the configuration was checked.
    // Use the identity of the exact client the request will be written to.
    if client.identity != identity {
        return Err(RequestFailure::IdentityMismatch);
    }
    if client.modern.is_none() {
        return Err(RequestFailure::EraMismatch);
    }
    Ok(())
}

async fn task_connection(server: &str, identity: &str) -> Result<u64, RequestFailure> {
    let Some(shared) = clients().lock().await.get(server).cloned() else {
        return Err(if status_of(server).as_deref() == Some("needs-auth") {
            RequestFailure::NeedsSignIn
        } else {
            RequestFailure::NotConnected
        });
    };
    let client = shared.lock().await;
    usable_for_task(server, identity, &client).map(|()| client.generation)
}

fn request_failure(error: anyhow::Error) -> RequestFailure {
    match error.downcast_ref::<RpcError>() {
        Some(rpc) => RequestFailure::Rpc { code: rpc.code, message: rpc.message.clone() },
        None if is_needs_auth(&error) => RequestFailure::NeedsSignIn,
        None if error.chain().any(|cause| cause.is::<HttpError>()) => RequestFailure::Answered(error.to_string()),
        None => RequestFailure::Transport(error.to_string()),
    }
}

const TERMINAL_ERRORS_BEFORE_CLOSE: u32 = 3;

fn is_terminal_connection_error(error: &anyhow::Error) -> bool {
    if error.chain().any(|cause| cause.is::<HttpError>() || cause.is::<NeedsAuth>() || cause.is::<RpcError>()) {
        return false;
    }
    error.chain().any(|cause| {
        if let Some(error) = cause.downcast_ref::<reqwest::Error>() {
            return error.status().is_none() && (error.is_connect() || error.is_timeout() || error.is_request() || error.is_body());
        }
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| matches!(
            io.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::TimedOut | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::NetworkUnreachable
        ))
    })
}

fn count_transport_error(count: &mut u32, error: &anyhow::Error) -> bool {
    if error.chain().any(|cause| cause.is::<RpcError>() || cause.is::<SessionSuperseded>()) {
        return false;
    }
    if !is_terminal_connection_error(error) {
        *count = 0;
        return false;
    }
    *count += 1;
    if *count < TERMINAL_ERRORS_BEFORE_CLOSE {
        return false;
    }
    *count = 0;
    true
}

async fn note_transport_error(server: &str, shared: &SharedClient, error: &anyhow::Error) {
    let remote = CONFIGURED_SERVERS.lock().get(server)
        .is_some_and(|config| matches!(config.transport_name().as_str(), "http" | "streamable-http" | "sse" | "sse-ide" | "claudeai-proxy"));
    if !remote {
        return;
    }
    let close = count_transport_error(&mut shared.lock().await.terminal_errors, error);
    if close {
        crate::skills::debug_log_line(&format!("MCP server \"{server}\": Closing transport (max consecutive terminal errors)"));
        drop_server_if_current(server, shared).await;
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum RequestFailure {
    NotConnected,
    NeedsSignIn,
    IdentityMismatch,
    EraMismatch,
    Rpc { code: Option<i64>, message: String },
    Answered(String),
    Transport(String),
}

#[cfg(test)]
async fn connect_task_peer(
    server: &str,
    config: &ServerConfig,
    modern: bool,
) -> (mpsc::UnboundedReceiver<Value>, mpsc::UnboundedSender<Value>) {
    let mut client = Client::connect(server, config, false).await.unwrap();
    if modern {
        client.completions.note_modern();
        client.modern = Some(ModernSession {
            capabilities: json!({}),
            server_capabilities: json!({ "extensions": { (modern::TASKS_EXTENSION): {} } }),
            listen_next: 0,
            subscription: None,
        });
    }
    let (writes, requests) = mpsc::unbounded_channel();
    let (replies, responses) = mpsc::unbounded_channel();
    client.link = Link::Stdio { writes, child: None };
    client.responses = Arc::new(tokio::sync::Mutex::new(responses));
    clients().lock().await.insert(server.into(), Arc::new(tokio::sync::Mutex::new(client)));
    (requests, replies)
}

fn normalize_mcp_content(server_name: &str, value: Value) -> Value {
    let Some(items) = value.as_array() else {
        return value;
    };
    let mut out = Vec::with_capacity(items.len());
    for block in items {
        match block.str_at("type") {
            Some("resource") => {
                let uri = block.pointer("/resource/uri").and_then(Value::as_str).unwrap_or("");
                if let Some(text) = block.pointer("/resource/text").and_then(Value::as_str) {
                    let rendered = if uri.is_empty() {
                        format!("[Resource from {server_name}] {text}")
                    } else {
                        format!("[Resource from {server_name} at {uri}] {text}")
                    };
                    out.push(json!({ "type": "text", "text": rendered }));
                } else if block.pointer("/resource/blob").and_then(Value::as_str).is_some() {
                    // A binary resource goes to a file with the rest of the result (`result::finish`).
                    out.push(block.clone());
                } else {
                    let mime = block.pointer("/resource/mimeType").and_then(Value::as_str).unwrap_or("binary");
                    let rendered = if uri.is_empty() {
                        format!("[Resource from {server_name} ({mime})]")
                    } else {
                        format!("[Resource from {server_name} at {uri} ({mime})]")
                    };
                    out.push(json!({ "type": "text", "text": rendered }));
                }
            }
            Some("resource_link") => {
                let uri = block.str_at("uri").unwrap_or("");
                let name = block.str_at("name").unwrap_or(uri);
                out.push(json!({
                    "type": "text",
                    "text": format!("[Resource link from {server_name}: {name} ({uri})]")
                }));
            }
            _ => out.push(block.clone()),
        }
    }
    Value::Array(out)
}

pub struct ServerHealth {
    pub status: String,
    pub issue: Option<String>,
}

pub(crate) async fn check_server(server: &str, config: &ServerConfig, scope: policy::Scope) -> ServerHealth {
    enum Outcome {
        Connected,
        NeedsAuth,
        ToolsFailed(String),
    }
    let remote = matches!(config.kind.as_deref(), Some("http" | "sse" | "ws" | "streamable-http"));
    let unconfigured = if remote {
        config.url.as_deref().is_none_or(|url| url.trim().is_empty())
    } else {
        config.command.as_deref().is_none_or(|command| command.trim().is_empty())
    };
    if unconfigured {
        return ServerHealth { status: "- Not configured".to_string(), issue: None };
    }
    let refusal = refusal_as(server, config, scope);
    if matches!(refusal, Some(policy::Refusal::ProjectApproval)) {
        return ServerHealth { status: "\u{23F8} Pending approval (run `claude` to approve)".to_string(), issue: None };
    }
    if disabled_for_project(server) {
        return ServerHealth { status: "\u{2298} Disabled for this project (re-enable via /mcp)".to_string(), issue: None };
    }
    if let Some(refusal) = refusal {
        return ServerHealth { status: crate::plugin_list::marks::Marks::now().cross(&policy::failure(refusal, server, config, scope).0), issue: None };
    }
    if scope == policy::Scope::User && config.transport_name() == "stdio"
        && !std::env::current_dir().is_ok_and(|cwd| crate::config::persisted_project_trust(&cwd))
    {
        return ServerHealth { status: "- Not checked (folder not trusted; run `claude` here)".into(), issue: None };
    }
    let run = async {
        let mut client = match handshaken_client(server, config, false).await {
            Err(error) if error.is::<HealthRejection>() => {
                let detail = error.downcast::<HealthRejection>()?;
                if config.extra.non_empty_str("headersHelper").is_some() || artifacts_laptop::owns(server, config.url.as_deref().unwrap_or_default()) {
                    return Err(anyhow!(detail));
                }
                return Err(anyhow!(detail.issue(config).await));
            }
            result => result?,
        };
        let lists_tools = client
            .initialization
            .as_ref()
            .and_then(|init| init.pointer("/capabilities/tools"))
            .is_some_and(|tools| !tools.is_null());
        if lists_tools {
            match tokio::time::timeout(Duration::from_secs(5), client.call("tools/list", json!({}))).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) if is_needs_auth(&error) => return Ok(Outcome::NeedsAuth),
                Ok(Err(error)) => return Ok(Outcome::ToolsFailed(connection_error(&error).1)),
                Err(_) => return Ok(Outcome::ToolsFailed("MCP server timed out".into())),
            }
        }
        Ok::<_, anyhow::Error>(Outcome::Connected)
    };
    let marks = crate::plugin_list::marks::Marks::now();
    let timeout_ms = connection_timeout_ms();
    let (status, issue) = match tokio::time::timeout(Duration::from_millis(timeout_ms), run).await {
        Ok(Ok(Outcome::Connected)) => (marks.tick("Connected"), None),
        Ok(Ok(Outcome::NeedsAuth)) => ("! Needs authentication".to_string(), None),
        Ok(Ok(Outcome::ToolsFailed(issue))) => ("! Connected · tools fetch failed".to_string(), Some(issue)),
        Ok(Err(e)) if is_needs_auth(&e) => ("! Needs authentication".to_string(), None),
        Ok(Err(e)) if e.is::<ConfiguredAuthorizationRejected>() => (
            marks.cross("Failed to connect"),
            Some(ConfiguredAuthorizationRejected.issue(config.transport_name() == "sse")),
        ),
        Ok(Err(e)) => {
            let (code, text) = connection_error(&e);
            (marks.cross("Failed to connect"), Some(coded_issue(code, &text)))
        }
        Err(_) => (marks.cross("Failed to connect"), Some(format!("MCP server \"{server}\" connection timed out after {timeout_ms}ms"))),
    };
    ServerHealth { status, issue }
}

fn render_content(result: &Value) -> String {
    match result.get("content") {
        Some(content) => render_content_value(content),
        None => result.to_string(),
    }
}

pub fn render_content_value(value: &Value) -> String {
    let Some(content) = value.as_array() else {
        return value.to_string();
    };
    let mut parts = Vec::new();
    for block in content {
        match block.str_at("type") {
            Some("text") => {
                if let Some(text) = block.str_at("text") {
                    parts.push(text.to_string());
                }
            }
            Some("image") => parts.push(format!(
                "[image: {}]",
                block
                    .get("mimeType")
                    .or_else(|| block.pointer("/source/media_type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
            )),
            Some("resource") => {
                if let Some(text) = block.pointer("/resource/text").and_then(|v| v.as_str()) {
                    parts.push(text.to_string());
                } else if let Some(uri) = block.pointer("/resource/uri").and_then(|v| v.as_str()) {
                    parts.push(format!("[resource: {uri}]"));
                }
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        value.to_string()
    } else {
        parts.join("\n")
    }
}

pub fn print_list(servers: &BTreeMap<String, ServerConfig>) {
    if servers.is_empty() {
        println!("No MCP servers configured.");
        return;
    }
    for (name, config) in servers {
        let transport = config.transport_name();
        let detail = config
            .url
            .clone()
            .or_else(|| {
                config.command.clone().map(|command| {
                    if config.args.is_empty() {
                        command
                    } else {
                        format!("{command} {}", config.args.join(" "))
                    }
                })
            })
            .unwrap_or_default();
        println!("{name}: {transport} — {detail}");
    }
}

pub fn scope_path(cwd: &Path, scope: &str) -> PathBuf {
    scope_file(cwd, scope)
}

pub fn scope_conflicts(cwd: &Path) -> Vec<(String, Vec<(&'static str, String)>)> {
    let global = read_json(&crate::config::global_config_path());
    let project = project_mcp_json(cwd);
    let local = global.as_ref().and_then(|root| root.get("projects"))
        .and_then(|projects| projects.get(crate::config::project_config_key(cwd)));
    conflicts_in_sources([("user", global.as_ref()), ("project", project.as_ref()), ("local", local)])
}

fn conflicts_in_sources(sources: [(&'static str, Option<&Value>); 3]) -> Vec<(String, Vec<(&'static str, String)>)> {
    let mut entries: BTreeMap<String, Vec<(&'static str, String)>> = BTreeMap::new();
    for (scope, source) in sources {
        for (name, value) in source.and_then(|root| root.get("mcpServers"))
            .and_then(Value::as_object).into_iter().flatten()
        {
            if let Some(url) = value.str_at("url") {
                entries.entry(name.clone()).or_default().push((scope, url.to_owned()));
            }
        }
    }
    entries.into_iter().filter(|(_, endpoints)| {
        endpoints.first().is_some_and(|(_, first)| endpoints.iter().any(|(_, endpoint)| endpoint != first))
    }).collect()
}

pub fn diagnostic_shell_argument(name: &str) -> Option<String> {
    if name.starts_with('-') || name.chars().any(char::is_control) { return None; }
    if !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_+-./".contains(&c)) {
        Some(name.to_string())
    } else {
        Some(format!("'{}'", name.replace('\'', "'\\''")))
    }
}

pub fn find_scope(cwd: &Path, name: &str) -> Option<&'static str> {
    if enterprise_config().present {
        return Some(if enterprise_server(name).is_some() { "enterprise" } else { "managed" });
    }
    if managed_servers().is_some_and(|servers| servers.get(name).is_some()) {
        return Some("managed");
    }
    if let Some(value) = read_json(&crate::config::global_config_path()) {
        if value.get("projects").and_then(|projects| projects.get(crate::config::project_config_key(cwd)))
            .and_then(|project| project.get("mcpServers")).and_then(|servers| servers.get(name)).is_some()
        {
            return Some("local");
        }
        if project_mcp_json(cwd).and_then(|project| project.get("mcpServers")?.get(name).cloned()).is_some() {
            return Some("project");
        }
        if value.get("mcpServers").and_then(|servers| servers.get(name)).is_some() {
            return Some("user");
        }
    } else if project_mcp_json(cwd).and_then(|project| project.get("mcpServers")?.get(name).cloned()).is_some() {
        return Some("project");
    }
    None
}

#[cfg(test)]
mod enterprise_config_tests {
    use super::{EnterpriseConfig, EnterpriseLoader, ENTERPRISE_ARRIVED, ENTERPRISE_ARRIVED_UNREADABLE};

    fn read(name: &str, text: Option<&str>) -> EnterpriseConfig {
        let dir = std::env::temp_dir().join(format!("enterprise-config-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("managed-mcp.json");
        if let Some(text) = text {
            std::fs::write(&path, text).unwrap();
        }
        let config = EnterpriseConfig::read(&path);
        std::fs::remove_dir_all(&dir).unwrap();
        config
    }

    #[test]
    fn a_missing_file_is_no_enterprise_config() {
        assert_eq!(read("missing", None), EnterpriseConfig::default());
    }

    #[test]
    fn a_readable_file_takes_exclusive_control_with_its_servers() {
        let config = read("servers", Some(r#"{"mcpServers":{"corp":{"command":"node","args":["corp.js"]}}}"#));
        assert!(config.present && config.errors.is_empty());
        assert!(config.servers.unwrap().contains_key("corp"));
    }

    #[test]
    fn an_unreadable_file_still_takes_control_and_says_why() {
        let notes = |config: &EnterpriseConfig| config.errors.iter().map(super::ConfigError::note).collect::<Vec<_>>();
        let broken = read("broken", Some("{not json"));
        assert!(broken.present && broken.servers.is_none());
        assert_eq!(notes(&broken), ["MCP config is not a valid JSON"]);
        assert_eq!(broken.errors[0].text(), "MCP config is not a valid JSON (line 1, column 2)");
        let renamed = read("renamed", Some(r#"{"servers":{}}"#));
        assert_eq!(notes(&renamed), ["mcpServers: Missing \"mcpServers\" \u{2014} found \"servers\" instead. Claude Code reads MCP servers from the \"mcpServers\" key."]);
        let shapeless = read("shapeless", Some(r#"{"other":{}}"#));
        assert_eq!(notes(&shapeless), ["mcpServers: Invalid input: expected record, received undefined"]);
        assert_eq!(notes(&read("null", Some("null"))), ["MCP config is not a valid JSON"]);
        assert_eq!(read("empty", Some("")).errors[0].text(), "MCP config is not a valid JSON (line 1, column 1)");
    }

    #[test]
    fn a_file_added_mid_session_applies_at_the_next_check_and_says_so() {
        let dir = std::env::temp_dir().join(format!("enterprise-config-late-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("managed-mcp.json");
        let _ = std::fs::remove_file(&path);
        let mut loader = EnterpriseLoader::default();
        assert!(!loader.load(&path, |_| false, false).present);
        std::fs::write(&path, r#"{"mcpServers":{}}"#).unwrap();
        assert!(!loader.load(&path, |_| true, false).present);
        assert_eq!(loader.arrival_sentence, None);
        assert!(loader.load(&path, |_| false, false).present);
        assert_eq!(loader.arrival_sentence.take(), Some(ENTERPRISE_ARRIVED));
        std::fs::write(&path, "{not json").unwrap();
        assert!(loader.load(&path, |_| false, false).servers.is_some());

        let mut unreadable = EnterpriseLoader::default();
        std::fs::remove_file(&path).unwrap();
        unreadable.load(&path, |_| false, false);
        std::fs::write(&path, "{not json").unwrap();
        assert!(unreadable.load(&path, |_| false, false).present);
        assert_eq!(unreadable.arrival_sentence, Some(ENTERPRISE_ARRIVED_UNREADABLE));

        let mut remote = EnterpriseLoader::default();
        std::fs::remove_file(&path).unwrap();
        remote.load(&path, |_| false, true);
        std::fs::write(&path, r#"{"mcpServers":{}}"#).unwrap();
        assert!(remote.load(&path, |_| false, true).present);
        assert_eq!(remote.arrival_sentence, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod mcpjson_choice_tests {
    use super::McpjsonChoices;
    use serde_json::json;

    #[test]
    fn the_reset_says_which_project_servers_other_settings_still_decide() {
        let dir = std::env::temp_dir().join(format!("reset-disclosure-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        std::fs::write(dir.join(".mcp.json"), json!({"mcpServers": {"a": {"command": "x"}, "b": {"command": "x"}, "c": {"command": "x"}}}).to_string()).unwrap();
        std::fs::write(dir.join(".claude/settings.json"), json!({"enabledMcpjsonServers": ["a"], "disabledMcpjsonServers": ["b"]}).to_string()).unwrap();
        let lines = super::reset_choices_disclosure(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            lines,
            [
                "1 server (a) is still approved by other settings and will connect automatically without prompting.",
                "1 server (b) remains rejected by other settings and will not prompt.",
                "You will be prompted for approval next time you start Claude Code.",
            ]
        );
    }

    #[test]
    fn local_detail_identifies_the_project_while_user_and_project_stay_distinct() {
        use super::ui_config_location;
        use std::path::Path;
        let cwd = Path::new(if cfg!(windows) { "C:\\fixture\\project" } else { "/fixture/project" });
        let global = crate::config::global_config_path();
        assert_eq!(ui_config_location(cwd, Some("local")), format!("{} [project: {}]", global.display(), cwd.display()));
        assert_eq!(ui_config_location(cwd, Some("user")), global.display().to_string());
        assert_eq!(ui_config_location(cwd, Some("project")), cwd.join(".mcp.json").display().to_string());
    }

    #[test]
    fn grouped_projection_keeps_server_identity_in_group_then_name_order() {
        use super::project_ui_servers;
        use std::collections::BTreeMap;
        let order = [("u", "user"), ("x", "dynamic"), ("P2", "project"), ("l", "local"), ("p1", "project"), ("ci", "claudeai"), ("pl", "plugin"), ("ag", "agent")]
            .into_iter().map(|(name, source)| (name.into(), source.into())).collect();
        let statuses = BTreeMap::from([("l".into(), ("disabled".into(), false, None))]);
        let servers = project_ui_servers(order, &statuses);
        assert_eq!(servers.iter().map(|server| server.name.as_str()).collect::<Vec<_>>(), ["p1", "P2", "l", "u", "ag", "ci", "pl", "x"]);
        assert_eq!(servers[2].source, "local");
        assert_eq!(servers[2].status, "disabled");
    }

    #[test]
    fn http_detail_url_elides_path_and_private_url_components() {
        use super::safe_http_endpoint;
        assert_eq!(safe_http_endpoint("https://user:password@example.test/private-token/segment?q=secret#fragment"), "https://example.test/…");
        assert_eq!(safe_http_endpoint("http://[::1]:8080/"), "http://[::1]:8080/");
        assert_eq!(safe_http_endpoint("https://example.test/?token=secret"), "https://example.test/");
        assert_eq!(safe_http_endpoint("file:///private/secret"), "<invalid URL>");
        assert_eq!(safe_http_endpoint("not a URL"), "<invalid URL>");
    }

    #[test]
    fn project_servers_come_from_every_folder_above_with_the_nearest_winning() {
        use serde_json::json;
        let root = std::env::temp_dir().join(format!("mcpjson-ancestors-{}", std::process::id()));
        let child = root.join("repo").join("connector-downloads").join("pkg");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(root.join(".mcp.json"), json!({"mcpServers": {"outer": {"command": "o"}, "shared": {"command": "far"}}}).to_string()).unwrap();
        std::fs::write(root.join("repo/.mcp.json"), json!({"mcpServers": {"shared": {"command": "near"}}}).to_string()).unwrap();
        std::fs::write(root.join("repo/connector-downloads/.mcp.json"), json!({"mcpServers": {"planted": {"command": "x"}}}).to_string()).unwrap();
        let unmarked = super::project_mcp_json(&child).unwrap()["mcpServers"].clone();
        std::fs::write(root.join("repo/connector-downloads/.gitignore"), "*\n").unwrap();
        let found = super::project_mcp_json(&child);
        let warnings = super::project_mcp_skipped_warnings(&child);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(unmarked["planted"]["command"], "x");
        let servers = found.unwrap()["mcpServers"].clone();
        assert_eq!(servers["outer"]["command"], "o");
        assert_eq!(servers["shared"]["command"], "near");
        assert!(servers.get("planted").is_none());
        let planted = root.join("repo").join("connector-downloads").join(".mcp.json").display().to_string();
        assert_eq!(warnings, [(planted.clone(), format!("{planted} is not used: it is in a connector-downloads folder, where Claude Code saves files from claude.ai connectors."))]);
    }

    #[test]
    fn collision_selects_local_endpoint_and_reports_distinct_scopes() {
        use super::{conflicts_in_sources, insert_servers};
        use std::collections::BTreeMap;
        let user = json!({"mcpServers": {"same": {"url": "http://user"}, "equal": {"url": "http://same"}}});
        let project = json!({"mcpServers": {"same": {"url": "http://project"}, "equal": {"url": "http://same"}}});
        let local = json!({"mcpServers": {"same": {"url": "http://local"}}});
        let mut servers = BTreeMap::new();
        let mut order = Vec::new();
        for (source, value) in [("user", &user), ("project", &project), ("local", &local)] {
            insert_servers(&mut servers, &mut order, value, source, &|_, _| true);
        }
        assert_eq!(servers["same"].url.as_deref(), Some("http://local"));
        assert_eq!(order, [("same".into(), "local".into()), ("equal".into(), "project".into())]);
        let projected = super::project_ui_servers(order, &BTreeMap::new());
        assert_eq!(projected.iter().find(|entry| entry.name == "same").unwrap().source, "local");
        assert_eq!(conflicts_in_sources([("user", Some(&user)), ("project", Some(&project)), ("local", Some(&local))]),
            vec![("same".into(), vec![("user", "http://user".into()), ("project", "http://project".into()), ("local", "http://local".into())])]);
    }

    #[test]
    fn conflict_diagnostics_quote_server_names() {
        use super::diagnostic_shell_argument;
        assert_eq!(diagnostic_shell_argument("safe-name").as_deref(), Some("safe-name"));
        assert_eq!(diagnostic_shell_argument("a'b").as_deref(), Some("'a'\\''b'"));
        assert_eq!(diagnostic_shell_argument("a; echo bad").as_deref(), Some("'a; echo bad'"));
        assert!(diagnostic_shell_argument("-option").is_none());
        assert!(diagnostic_shell_argument("line\nbreak").is_none());
    }

    #[test]
    fn choices_union_sources_and_disabled_wins() {
        let choices = McpjsonChoices::from_sources(&[
            json!({"enabledMcpjsonServers": ["a", "b"]}),
            json!({"disabledMcpjsonServers": ["b"]}),
        ]);
        assert!(choices.approved("a"));
        assert!(choices.approved("b") && choices.disabled.contains("b"));
        assert!(!choices.approved("c"));
        let all = McpjsonChoices::from_sources(&[json!({}), json!({"enableAllProjectMcpServers": true})]);
        assert!(all.approved("anything"));
        assert!(!McpjsonChoices::from_sources(&[json!({"enableAllProjectMcpServers": "yes"})]).approved("x"));
    }
}

#[cfg(test)]
mod review_lifecycle_regressions {
    use super::*;
    use futures_util::FutureExt;
    use std::future::Future;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::task::JoinSet;

    const BOUND: Duration = Duration::from_secs(5);
    const BRIDGE: &str = r#"
import os, socket, sys, threading
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.settimeout(None)
def output():
    try:
        while True:
            data = s.recv(8192)
            if not data:
                os._exit(0)
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
    except OSError:
        os._exit(0)
threading.Thread(target=output, daemon=True).start()
for line in sys.stdin.buffer:
    s.sendall(line)
"#;

    #[derive(Debug)]
    struct HeldCall {
        release: oneshot::Sender<bool>,
    }

    struct Fixture {
        config: ServerConfig,
        calls: mpsc::UnboundedReceiver<HeldCall>,
        closed: mpsc::UnboundedReceiver<()>,
        post_closed: mpsc::UnboundedReceiver<()>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn result(request: &Value) -> Value {
        match request["method"].as_str().unwrap_or("") {
            "initialize" => json!({
                "protocolVersion": NEGOTIATED_PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "review-fixture", "version": "1"}
            }),
            "tools/list" => json!({"tools": [{
                "name": "inspect",
                "description": "Read the fixture generation",
                "annotations": {"readOnlyHint": true},
                "inputSchema": {"type": "object", "properties": {}}
            }]}),
            "resources/list" => json!({"resources":[{"uri":"file:///old","name":"old"}]}),
            "tools/call" if request["params"]["name"] == "echo" => json!({
                "content": [{"type": "text", "text": format!("Echo: {}", request["params"]["arguments"]["message"].as_str().unwrap())}]
            }),
            "tools/call" => json!({"content": [{"type": "text", "text": "replacement-alive"}]}),
            _ => json!({}),
        }
    }

    async fn bounded<F: Future>(future: F) -> F::Output {
        tokio::time::timeout(BOUND, future).await.expect("local fixture deadline")
    }

    async fn assert_peer_closed(stream: &mut tokio::net::TcpStream) {
        let mut byte = [0];
        let result = tokio::time::timeout(BOUND, stream.read(&mut byte))
            .await
            .expect("TCP peer did not close before the fixture deadline");
        match result {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("expected TCP EOF or connection reset, got {other:?}; byte: {byte:?}"),
        }
    }

    impl Fixture {
        async fn stdio() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (calls, rx) = mpsc::unbounded_channel();
            let (_closed, closed) = mpsc::unbounded_channel();
            let (_post_closed, post_closed) = mpsc::unbounded_channel();
            let task = tokio::spawn(async move {
                let mut children = JoinSet::new();
                let mut generation = 0;
                loop {
                    let (socket, _) = listener.accept().await.unwrap();
                    generation += 1;
                    let hold = generation == 1;
                    let calls = calls.clone();
                    children.spawn(async move {
                        let (read, mut write) = socket.into_split();
                        let mut lines = BufReader::new(read).lines();
                        while let Some(line) = bounded(lines.next_line()).await.unwrap() {
                            let request: Value = serde_json::from_str(&line).unwrap();
                            if request.get("id").is_none() {
                                continue;
                            }
                            if hold && request["method"] == "tools/call" {
                                let (release, wait) = oneshot::channel();
                                calls.send(HeldCall { release }).unwrap();
                                if bounded(wait).await.unwrap_or(false) {
                                    break;
                                }
                            }
                            let reply = json!({"jsonrpc": "2.0", "id": request["id"], "result": result(&request)});
                            let wire = format!("{reply}\n");
                            if write.write_all(wire.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            Self {
                config: ServerConfig {
                    command: Some(if cfg!(windows) { "python" } else { "python3" }.into()),
                    args: vec!["-I".into(), "-u".into(), "-c".into(), BRIDGE.into(), port.to_string()],
                    ..ServerConfig::default()
                },
                calls: rx,
                closed,
                post_closed,
                task,
            }
        }

        async fn sse() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (calls, rx) = mpsc::unbounded_channel();
            let (closed_tx, closed) = mpsc::unbounded_channel();
            let (post_closed_tx, post_closed) = mpsc::unbounded_channel();
            let events: Arc<tokio::sync::Mutex<Option<mpsc::UnboundedSender<Value>>>> = Arc::default();
            let task = tokio::spawn(async move {
                let mut children = JoinSet::new();
                loop {
                    let (socket, _) = listener.accept().await.unwrap();
                    let calls = calls.clone();
                    let closed = closed_tx.clone();
                    let post_closed = post_closed_tx.clone();
                    let events = events.clone();
                    children.spawn(async move {
                        let mut socket = BufReader::new(socket);
                        let mut first = String::new();
                        bounded(socket.read_line(&mut first)).await.unwrap();
                        let mut length = 0;
                        loop {
                            let mut line = String::new();
                            bounded(socket.read_line(&mut line)).await.unwrap();
                            if line == "\r\n" || line.is_empty() {
                                break;
                            }
                            if let Some((name, value)) = line.split_once(':') {
                                if name.eq_ignore_ascii_case("content-length") {
                                    length = value.trim().parse::<usize>().unwrap();
                                }
                            }
                        }
                        assert!(length <= 65536);
                        if first.starts_with("GET ") {
                            let (tx, mut rx) = mpsc::unbounded_channel();
                            *events.lock().await = Some(tx);
                            let (mut read, mut write) = socket.into_inner().into_split();
                            write.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: endpoint\ndata: /messages\n\n").await.unwrap();
                            let mut byte = [0];
                            loop {
                                tokio::select! {
                                    read = read.read(&mut byte) => {
                                        if matches!(read, Ok(0) | Err(_)) {
                                            let _ = closed.send(());
                                            break;
                                        }
                                    }
                                    event = rx.recv() => {
                                        let Some(event) = event else { break };
                                        let wire = format!("event: message\ndata: {event}\n\n");
                                        if write.write_all(wire.as_bytes()).await.is_err() {
                                            let _ = closed.send(());
                                            break;
                                        }
                                    }
                                }
                            }
                        } else {
                            let mut body = vec![0; length];
                            bounded(socket.read_exact(&mut body)).await.unwrap();
                            let request: Value = serde_json::from_slice(&body).unwrap();
                            if request["method"] == "tools/call" && request["params"]["name"] != "echo" {
                                let (release, wait) = oneshot::channel();
                                calls.send(HeldCall { release }).unwrap();
                                let mut byte = [0];
                                tokio::select! {
                                    _ = tokio::time::timeout(REQUEST_TIMEOUT + BOUND, wait) => {}
                                    read = socket.get_mut().read(&mut byte) => {
                                        if matches!(read, Ok(0) | Err(_)) {
                                            let _ = post_closed.send(());
                                            return;
                                        }
                                    }
                                }
                            }
                            socket.get_mut().write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                            if request.get("id").is_some() {
                                let reply = json!({"jsonrpc": "2.0", "id": request["id"], "result": result(&request)});
                                if let Some(events) = events.lock().await.as_ref() {
                                    let _ = events.send(reply);
                                }
                            }
                        }
                    });
                }
            });
            Self {
                config: ServerConfig {
                    kind: Some("sse".into()),
                    url: Some(format!("http://{address}/events")),
                    ..ServerConfig::default()
                },
                calls: rx,
                closed,
                post_closed,
                task,
            }
        }
    }

    fn name() -> String {
        format!("review_{}", uuid::Uuid::new_v4().simple())
    }

    async fn start(server: &str, config: &ServerConfig) -> String {
        server_order().lock().unwrap().push((server.into(), "dynamic".into()));
        server_cache().lock().unwrap().insert(server.into(), config.clone());
        bounded(connect_server(server.into(), config.clone())).await;
        let tool = format!("mcp__{server}__inspect");
        assert!(registered(&tool), "fixture discovery must make its tool callable");
        tool
    }

    async fn clean(server: &str) {
        bounded(drop_server(server)).await;
        CONFIGURED_SERVERS.lock().remove(server);
        status_map().lock().unwrap().remove(server);
        server_order().lock().unwrap().retain(|(name, _)| name != server);
    }

    fn locked_keychain() -> crate::keychain::SecurityStubbed {
        let stub = crate::keychain::stub_security(|_, _| crate::keychain::Run {
            exit: None, timed_out: true, signalled: false, stdout: String::new(), stderr: String::new(),
        });
        let _ = crate::keychain::read();
        stub
    }

    const WIKI_RESULT: &str = r#"{"result":"Available pages for modelcontextprotocol/servers:\n\n- 1 Introduction to Model Context Protocol Servers\n  - 1.1 MCP Protocol and Architecture\n  - 1.2 Protocol Eras (2025-era vs 2026-07-28)\n  - 1.3 Repository Structure and Package Management\n- 2 Reference Servers Overview\n  - 2.1 Everything Server\n    - 2.1.1 Architecture and Design Patterns\n    - 2.1.2 Tools and Features Reference\n    - 2.1.3 Transport Implementations\n    - 2.1.4 Advanced Features (Tasks, Events, Sampling, Elicitation)\n  - 2.2 Filesystem Server\n    - 2.2.1 Security Model and Access Control\n    - 2.2.2 Filesystem Tools and Resources Reference\n  - 2.3 Git Server\n    - 2.3.1 Git Operations and Tools\n    - 2.3.2 Security, Confinement and Hardened Config\n    - 2.3.3 Repository Discovery, Roots and Transports\n  - 2.4 Fetch Server\n    - 2.4.1 Content Extraction Pipeline\n    - 2.4.2 Network Security (SSRF, robots.txt, Allowlists)\n  - 2.5 Memory Server\n    - 2.5.1 Knowledge Graph Tools and Resource\n    - 2.5.2 Persistence, Locking and Concurrency\n  - 2.6 Sequential Thinking and Time Servers\n- 3 Development and Contribution\n  - 3.1 Contribution Model and Review Process\n  - 3.2 Build Systems (TypeScript and Python)\n  - 3.3 Quality Gate and Testing\n  - 3.4 Build and Release Pipeline\n  - 3.5 Repository Automation Scripts and Guards\n  - 3.6 AI Software Factory and Claude Skills\n- 4 Integration and Deployment\n  - 4.1 Client Configuration\n  - 4.2 Docker Deployment\n- 5 MCP Ecosystem\n  - 5.1 MCP Registry and server.json Publishing\n  - 5.2 Community Servers and Archived References\n- 6 Glossary"}"#;

    async fn health_fixture(kind: &str, status: u16, body: &'static str) -> (ServerConfig, tokio_util::task::AbortOnDropHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let path = if kind == "sse" { "sse" } else { "mcp" };
        let config = ServerConfig {
            kind: Some(kind.into()), url: Some(format!("http://{}/{path}", listener.local_addr().unwrap())),
            ..ServerConfig::default()
        };
        let task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                let get = line.starts_with("GET ");
                let mut length = 0;
                loop {
                    line.clear();
                    socket.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() { break; }
                    if let Some((key, value)) = line.split_once(':') {
                        if key.eq_ignore_ascii_case("content-length") { length = value.trim().parse().unwrap(); }
                    }
                }
                let mut bytes = vec![0; length];
                socket.read_exact(&mut bytes).await.unwrap();
                let mut code = status;
                let mut mime = "text/plain";
                let mut text = body.to_string();
                if !get && status == 200 {
                    let request: Value = serde_json::from_slice(&bytes).unwrap();
                    mime = "application/json";
                    let reply = match request["method"].as_str() {
                        Some("initialize") => {
                            let mut init = result(&request);
                            init["serverInfo"]["name"] = json!("mcp-servers/everything");
                            init
                        }
                        Some("tools/list") => json!({"tools":[
                            {"name":"read_wiki_structure","inputSchema":{"type":"object","properties":{"repoName":{"type":"string"}}}},
                            {"name":"echo","inputSchema":{"type":"object","properties":{"message":{"type":"string"}}}}
                        ]}),
                        Some("tools/call") if request["params"]["name"] == "read_wiki_structure" => {
                            assert_eq!(request["params"]["arguments"], json!({"repoName":"modelcontextprotocol/servers"}));
                            json!({"content":[],"structuredContent":serde_json::from_str::<Value>(WIKI_RESULT).unwrap()})
                        }
                        _ => result(&request),
                    };
                    text = match request.get("id") {
                        Some(id) => json!({"jsonrpc":"2.0", "id":id, "result":reply}).to_string(),
                        None => String::new(),
                    };
                } else if !get && status == 408 {
                    let request: Value = serde_json::from_slice(&bytes).unwrap();
                    if request["method"] == "server/discover" {
                        tokio::time::pause();
                        tokio::time::advance(Duration::from_millis(5001)).await;
                        tokio::time::resume();
                        continue;
                    }
                    code = 400;
                }
                let wire = format!("HTTP/1.1 {code} Fixture\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
                let _ = socket.get_mut().write_all(wire.as_bytes()).await;
            }
        });
        (config, tokio_util::task::AbortOnDropHandle::new(task))
    }

    fn assert_issue(health: ServerHealth, issue: &str) {
        assert_eq!(health.status, "✘ Failed to connect");
        assert_eq!(health.issue.as_deref(), Some(issue));
    }

    #[tokio::test]
    async fn refused_http_health_shows_the_error_code_once() {
        let _stub = locked_keychain();
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", socket.local_addr().unwrap());
        let config: ServerConfig = serde_json::from_value(json!({"type":"http","url":url})).unwrap();
        drop(socket);
        assert_issue(bounded(check_server("refused", &config, policy::Scope::Local)).await,
            "ECONNREFUSED: Unable to connect. Is the computer able to access the url?");
    }
    #[tokio::test]
    async fn anonymous_http_health_with_locked_keychain() {
        let _stub = locked_keychain();
        let (mut config, _fixture) = health_fixture("http", 200, "").await;
        for custom in [false, true] {
            if custom { config.headers.insert("X-Test".into(), "pair".into()); }
            for server in ["wiki", "context", "localH"] {
                let health = bounded(check_server(server, &config, policy::Scope::Local)).await;
                assert_eq!(health.status, "✔ Connected", "{:?}", health.issue);
                assert_eq!(health.issue, None);
            }
        }
    }

    #[tokio::test]
    async fn single_wiki_discovers_and_calls_without_stored_credentials() {
        let _stub = locked_keychain();
        let (config, _fixture) = health_fixture("http", 200, "").await;
        server_order().lock().unwrap().push(("wiki".into(), "local".into()));
        server_cache().lock().unwrap().insert("wiki".into(), config.clone());
        bounded(connect_server("wiki".into(), config)).await;
        let init = init_servers().into_iter().find(|row| row["name"] == "wiki");
        let reply = bounded(call_tool("mcp__wiki__read_wiki_structure", json!({"repoName":"modelcontextprotocol/servers"}), Some("toolu_pair_0"))).await;
        clean("wiki").await;
        assert_eq!(init, Some(json!({"name":"wiki","source":"local","status":"connected"})));
        let result = reply.ok().expect("anonymous DeepWiki tool was unavailable");
        assert!(!result.is_error);
        assert_eq!(result.content, WIKI_RESULT);
    }

    #[tokio::test]
    async fn plugin_tool_meta_uses_the_advertised_server_name() {
        let _stub = locked_keychain();
        let (config, _fixture) = health_fixture("http", 200, "").await;
        let server = "plugin:context7:context7";
        server_order().lock().unwrap().push((server.into(), "plugin".into()));
        server_cache().lock().unwrap().insert(server.into(), config.clone());
        bounded(connect_server(server.into(), config)).await;
        let meta = tool_use_meta("mcp__plugin_context7_context7__echo");
        clean(server).await;
        assert_eq!(meta, Some(("Echo".into(), "mcp-servers/everything".into(), "echo".into())));
    }

    #[tokio::test]
    async fn everything_echo_over_both_transports_with_locked_keychain() {
        let _stub = locked_keychain();
        let sse = Fixture::sse().await;
        let (http, _fixture) = health_fixture("http", 200, "").await;
        for (server, config) in [("localS", &sse.config), ("localH", &http)] {
            let health = bounded(check_server(server, config, policy::Scope::Local)).await;
            assert_eq!(health.status, "✔ Connected", "{:?}", health.issue);
            assert_eq!(health.issue, None);
            let mut client = bounded(handshaken_client(server, config, false)).await.unwrap();
            let reply = bounded(client.call("tools/call", json!({"name":"echo","arguments":{"message":"pair"}}))).await.unwrap();
            assert_eq!(reply["content"], json!([{"text":"Echo: pair","type":"text"}]));
        }
    }

    #[tokio::test]
    async fn sse_health_explains_status_and_content_type_before_endpoint() {
        let _stub = locked_keychain();
        for (server, code, issue) in [
            ("wikis", 410, "HTTP 410: SSE error: Non-200 status code (410)"),
            ("cloud", 410, "HTTP 410: SSE error: Non-200 status code (410)"),
            ("docs", 404, "HTTP 404: SSE error: Non-200 status code (404)"),
            ("exa", 404, "HTTP 404: SSE error: Non-200 status code (404)"),
            ("hf", 200, "HTTP 200: SSE error: Invalid content type, expected \"text/event-stream\""),
        ] {
            let (mut config, _fixture) = health_fixture("sse", code, "not an event stream").await;
            assert_issue(bounded(check_server(server, &config, policy::Scope::Local)).await, issue);
            if server == "wikis" {
                for key in ["X-Test", "Authorization"] {
                    config.headers = BTreeMap::from([(key.to_string(), "Bearer dummy".to_string())]);
                    assert_issue(bounded(check_server(server, &config, policy::Scope::Local)).await, issue);
                }
            }
        }
    }

    #[tokio::test]
    async fn rejected_http_initialize_is_failed_at_print_startup() {
        let (mut config, _fixture) = health_fixture("http", 400, "bad request: Authorization header is badly formatted").await;
        config.headers.insert("Authorization".into(), "Bearer dummy".into());
        server_order().lock().unwrap().push(("auth".into(), "local".into()));
        tokio::time::timeout(startup_budget(false), connect_server("auth".into(), config)).await
            .expect("a rejected initialize must not spend the startup deadline backing off");
        let row = init_servers().into_iter().find(|row| row["name"] == "auth");
        clean("auth").await;
        FAILURE_DETAILS.lock().remove("auth");
        LAST_ERROR.lock().remove("auth");
        assert_eq!(row, Some(json!({"name":"auth","source":"local","status":"failed"})));
    }

    #[tokio::test]
    async fn configured_authorization_health_explains_rejection() {
        for (server, status, body, issue) in [
            ("notion", 401, "", "Server rejected the configured Authorization header (HTTP 401). Check that the token is valid for this MCP endpoint — OAuth fallback is disabled when headers.Authorization is set."),
            ("notion", 401, "denied", "Server rejected the configured Authorization header (HTTP 401). Check that the token is valid for this MCP endpoint — OAuth fallback is disabled when headers.Authorization is set. Error detail: denied"),
            ("auth", 400, "bad request: Authorization header is badly formatted\n", "HTTP 400: Error POSTing to endpoint: bad request: Authorization header is badly formatted"),
            ("auth", 400, "bad request: dummy", "HTTP 400: Error POSTing to endpoint: bad request: [redacted]"),
        ] {
            let (mut config, _fixture) = health_fixture("http", status, body).await;
            config.headers.insert("Authorization".into(), "Bearer dummy".into());
            assert_issue(bounded(check_server(server, &config, policy::Scope::Local)).await, issue);
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn locked_keychain_fails_only_after_the_server_challenges() {
        let _stub = locked_keychain();
        for (name, kind) in [("linear", "http"), ("auth", "http"), ("auth", "sse")] {
            let (config, _fixture) = health_fixture(kind, 401, "").await;
            assert_issue(bounded(check_server(name, &config, policy::Scope::Local)).await, &format!(
                "Couldn't read the stored credentials for MCP server \"{name}\", so the request didn't run. If your Mac's keychain is locked, unlock it, then try again."
            ));
        }
    }

    #[tokio::test]
    async fn auth_health_names_the_expired_probe_not_the_rpc_code() {
        let _stub = locked_keychain();
        let (config, _fixture) = health_fixture("http", 408, "").await;
        assert_issue(check_server("auth", &config, policy::Scope::Local).await, "Version negotiation probe timed out after 5000ms");
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn fetch_health_names_the_server_and_full_connection_deadline() {
        let config = ServerConfig { command: Some("/bin/sleep".into()), args: vec!["60".into()], ..ServerConfig::default() };
        assert_issue(check_server("fetch", &config, policy::Scope::Local).await, "MCP server \"fetch\" connection timed out after 30000ms");
    }

    #[tokio::test]
    async fn failed_sse_tool_use_redials_then_observes_the_cooldown() {
        for (name, tool, code) in [
            ("docs", "resolve-library-id", 404), ("exa", "web_search_exa", 404),
            ("wikis", "read_wiki_structure", 410),
            ("cloud", "search_cloudflare_documentation", 410), ("hf", "model_search", 200),
        ] {
            let (config, _fixture) = health_fixture("sse", code, "").await;
            mark_status(name, "failed");
            let hint = bounded(retry_failed_server(name, config.clone(), tool)).await.unwrap();
            let full = format!("mcp__{name}__{tool}");
            let output = crate::tools::ToolOutput::unknown_tool_with_hint(&full, hint);
            assert_eq!(output.blocks, Some(json!(format!(
                "<tool_use_error>Error: No such tool available: {full}. Claude Code tried to connect to MCP server \"{name}\" again and could not. It can be tried again in 10 s.</tool_use_error>"
            ))));
            assert_eq!(retry_failed_server(name, config, tool).await, Some(format!(
                ". MCP server \"{name}\" did not connect when it was last tried, and is not tried again for 10 s."
            )));
            clean(name).await;
            FAILURE_DETAILS.lock().remove(name);
            LAST_ERROR.lock().remove(name);
        }
    }

    #[tokio::test]
    async fn http_configured_headers_reach_discovery_and_tool_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            let mut methods = Vec::new();
            while methods.len() < 4 {
                let (socket, _) = bounded(listener.accept()).await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                bounded(socket.read_line(&mut line)).await.unwrap();
                let is_get = line.starts_with("GET /mcp ");
                assert!(is_get || line.starts_with("POST /mcp "));
                let mut authorization = false;
                let mut custom = false;
                let mut agent = false;
                let mut encoding = Vec::new();
                let mut length = 0;
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("authorization") { authorization = value.trim() == "Bearer fixture-token"; }
                    if name.eq_ignore_ascii_case("x-fixture") { custom = value.trim() == "configured"; }
                    if name.eq_ignore_ascii_case("user-agent") { agent = value.trim() == "fixture-agent"; }
                    if name.eq_ignore_ascii_case("accept-encoding") { encoding.push(value.trim().to_string()); }
                    if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                }
                assert!(authorization && custom && agent);
                assert_eq!(encoding, ["gzip"]);
                if is_get {
                    socket.get_mut().write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                    continue;
                }
                let mut body = vec![0; length];
                bounded(socket.read_exact(&mut body)).await.unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                methods.push(request["method"].as_str().unwrap().to_string());
                let reply = if request.get("id").is_some() {
                    json!({"jsonrpc": "2.0", "id": request["id"], "result": result(&request)}).to_string()
                } else {
                    String::new()
                };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", reply.len(), reply);
                socket.get_mut().write_all(response.as_bytes()).await.unwrap();
            }
            methods
        });
        let config = ServerConfig {
            kind: Some("http".into()),
            url: Some(format!("http://fixture-user:fixture-password@{address}/mcp")),
            headers: BTreeMap::from([
                ("Authorization".into(), "Bearer fixture-token".into()),
                ("X-Fixture".into(), "configured".into()),
                ("User-Agent".into(), "fixture-agent".into()),
                ("Accept-Encoding".into(), "gzip".into()),
            ]),
            ..ServerConfig::default()
        };
        let server = name();
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        bounded(connect_server(server.clone(), config)).await;
        let detail = server_detail(Path::new("/"), &server);
        assert_eq!(detail.auth, Some(true));
        assert_eq!(detail.url, Some(format!("http://{address}/…")));
        assert!(detail.issue.is_none());
        assert_eq!(server_tools(&server)[0].name, "inspect");
        assert_eq!(bounded(fixture).await.unwrap(), ["server/discover", "initialize", "notifications/initialized", "tools/list"]);
        clean(&server).await;
    }

    #[tokio::test]
    async fn connected_http_projects_auth_for_no_header_and_custom_header() {
        for custom in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let fixture = tokio::spawn(async move {
                let mut posts = 0;
                while posts < 4 {
                    let (socket, _) = bounded(listener.accept()).await.unwrap();
                    let mut socket = BufReader::new(socket);
                    let mut line = String::new();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    let is_get = line.starts_with("GET ");
                    let mut custom_value = None;
                    let mut encodings = Vec::new();
                    let mut length = 0;
                    loop {
                        line.clear();
                        bounded(socket.read_line(&mut line)).await.unwrap();
                        if line == "\r\n" { break; }
                        let (name, value) = line.split_once(':').unwrap();
                        assert!(!name.eq_ignore_ascii_case("authorization"));
                        if name.eq_ignore_ascii_case("x-control") { custom_value = Some(value.trim().to_string()); }
                        if name.eq_ignore_ascii_case("accept-encoding") { encodings.push(value.trim().to_string()); }
                        if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                    }
                    assert_eq!(custom_value.as_deref(), custom.then_some("fixture"));
                    assert_eq!(encodings, ["identity"]);
                    if is_get {
                        socket.get_mut().write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                        continue;
                    }
                    posts += 1;
                    let mut body = vec![0; length];
                    bounded(socket.read_exact(&mut body)).await.unwrap();
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    match request["method"].as_str() {
                        Some("server/discover") => assert_eq!(
                            request.pointer("/params/_meta/io.modelcontextprotocol~1clientCapabilities"),
                            Some(&json!({"roots":{"listChanged":true},"elicitation":{"form":{},"url":{}}}))
                        ),
                        Some("initialize") => assert_eq!(
                            request.pointer("/params/capabilities"),
                            Some(&json!({"roots":{"listChanged":true},"elicitation":{"form":{},"url":{}}}))
                        ),
                        _ => {}
                    }
                    let reply = if request.get("id").is_some() {
                        json!({"jsonrpc": "2.0", "id": request["id"], "result": result(&request)}).to_string()
                    } else {
                        String::new()
                    };
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", reply.len(), reply);
                    socket.get_mut().write_all(response.as_bytes()).await.unwrap();
                }
            });
            let server = name();
            server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
            let config = ServerConfig {
                kind: Some("http".into()),
                url: Some(format!("http://{address}/mcp")),
                headers: if custom { BTreeMap::from([("X-Control".into(), "fixture".into())]) } else { BTreeMap::new() },
                ..ServerConfig::default()
            };
            bounded(connect_server(server.clone(), config)).await;
            let row = ui_servers().into_iter().find(|row| row.name == server).unwrap();
            let detail = server_detail(Path::new("/"), &server);
            assert_eq!(row.status, "connected");
            assert_eq!(detail.auth, Some(true));
            assert_eq!(detail.url, Some(format!("http://{address}/…")));
            assert!(detail.issue.is_none());
            bounded(fixture).await.unwrap();
            clean(&server).await;
        }
    }

    #[tokio::test]
    async fn http_rejections_publish_only_the_measured_authorization_failure() {
        for (configured, code) in [(true, 401), (true, 403)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let fixture = tokio::spawn(async move {
                let mut methods = Vec::new();
                for _ in 0..2 {
                    let (socket, _) = bounded(listener.accept()).await.unwrap();
                    let mut socket = BufReader::new(socket);
                    let mut line = String::new();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    assert!(line.starts_with("POST /mcp "));
                    let mut authorization = None;
                    let mut length = 0;
                    loop {
                        line.clear();
                        bounded(socket.read_line(&mut line)).await.unwrap();
                        if line == "\r\n" { break; }
                        let (name, value) = line.split_once(':').unwrap();
                        if name.eq_ignore_ascii_case("authorization") { authorization = Some(value.trim().to_string()); }
                        if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                    }
                    assert_eq!(authorization.as_deref(), configured.then_some("Bearer fixture-token"));
                    let mut body = vec![0; length];
                    bounded(socket.read_exact(&mut body)).await.unwrap();
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    methods.push(request["method"].as_str().unwrap().to_string());
                    let response = format!("HTTP/1.1 {code} Rejected\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized");
                    socket.get_mut().write_all(response.as_bytes()).await.unwrap();
                }
                methods
            });
            let server = name();
            server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
            let config = ServerConfig {
                kind: Some("http".into()),
                url: Some(format!("http://{address}/mcp")),
                headers: if configured { BTreeMap::from([("Authorization".into(), "Bearer fixture-token".into())]) } else { BTreeMap::new() },
                ..ServerConfig::default()
            };
            bounded(connect_server(server.clone(), config)).await;
            let row = ui_servers().into_iter().find(|row| row.name == server).unwrap();
            let detail = server_detail(Path::new("/"), &server);
            assert_eq!(detail.url, Some(format!("http://{address}/…")));
            if configured && code == 401 {
                assert_eq!(row.status, "failed");
                assert_eq!(detail.auth, Some(false));
                assert_eq!(detail.issue.as_deref(), Some("Server rejected the configured Authorization header (HTTP 401). Check that the token is valid for this MCP endpoint — OAuth fallback is disabled when headers.Authorization is set."));
            } else {
                assert_eq!(row.status, "needs-auth");
                assert_eq!(detail.auth, Some(false));
                assert!(detail.issue.is_none());
            }
            assert_eq!(bounded(fixture).await.unwrap(), ["server/discover", "initialize"]);
            clean(&server).await;
        }
    }

    async fn oauth_fixture(listener: TcpListener, count: usize, documents: bool) -> Vec<(String, Option<String>)> {
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut seen = Vec::new();
        while seen.len() < count {
            let (socket, _) = bounded(listener.accept()).await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            bounded(socket.read_line(&mut line)).await.unwrap();
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut length = 0;
            let mut authorization = None;
            loop {
                line.clear();
                bounded(socket.read_line(&mut line)).await.unwrap();
                if line == "\r\n" { break; }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                    if name.eq_ignore_ascii_case("authorization") { authorization = Some(value.trim().to_string()); }
                }
            }
            let mut body = vec![0; length];
            bounded(socket.read_exact(&mut body)).await.unwrap();
            let rpc = serde_json::from_slice::<Value>(&body).ok().and_then(|value| value["method"].as_str().map(str::to_string));
            seen.push((rpc.map_or_else(|| format!("{method} {path}"), |rpc| format!("{method} {path} {rpc}")), authorization));
            let (status, headers, reply) = match (method.as_str(), path.as_str()) {
                ("POST", "/mcp") => (
                    "401 Unauthorized",
                    if documents { format!("WWW-Authenticate: Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\"\r\n") } else { String::new() },
                    "unauthorized".to_string(),
                ),
                ("GET", "/.well-known/oauth-protected-resource/mcp") if documents => (
                    "200 OK",
                    "Content-Type: application/json\r\n".to_string(),
                    json!({ "resource": format!("{base}/mcp"), "authorization_servers": [format!("{base}/")] }).to_string(),
                ),
                ("GET", "/.well-known/oauth-authorization-server") if documents => (
                    "200 OK",
                    "Content-Type: application/json\r\n".to_string(),
                    json!({
                        "issuer": format!("{base}/"),
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                        "registration_endpoint": format!("{base}/register"),
                        "response_types_supported": ["code"],
                        "code_challenge_methods_supported": ["S256"],
                    }).to_string(),
                ),
                _ => ("404 Not Found", String::new(), "not found".to_string()),
            };
            let response = format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
            socket.get_mut().write_all(response.as_bytes()).await.unwrap();
        }
        seen
    }

    #[test]
    fn sse_endpoint_on_another_origin_is_refused() {
        assert_eq!(resolve_endpoint("http://127.0.0.1:9/sse", "/messages?session=1").as_deref(), Ok("http://127.0.0.1:9/messages?session=1"));
        assert_eq!(resolve_endpoint("http://127.0.0.1:9/sse/", "messages").as_deref(), Ok("http://127.0.0.1:9/sse/messages"));
        assert_eq!(
            resolve_endpoint("http://127.0.0.1:9/sse", "http://other.test/x"),
            Err("Endpoint origin does not match connection origin: http://other.test".to_string())
        );
        assert!(resolve_endpoint("http://127.0.0.1:9/sse", "https://127.0.0.1:9/x").is_err());
    }

    #[tokio::test]
    async fn unconfigured_http_401_runs_the_providers_discovery() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fixture = tokio::spawn(oauth_fixture(listener, 3, true));
        let server = name();
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        let config = ServerConfig { kind: Some("http".into()), url: Some(format!("http://{address}/mcp")), ..ServerConfig::default() };
        bounded(connect_server(server.clone(), config.clone())).await;
        let row = ui_servers().into_iter().find(|row| row.name == server).unwrap();
        assert_eq!(row.status, "needs-auth");
        assert!(server_detail(Path::new("/"), &server).issue.is_none());
        let seen: Vec<String> = bounded(fixture).await.unwrap().into_iter().map(|(request, authorization)| {
            assert!(authorization.is_none());
            request
        }).collect();
        assert_eq!(seen, [
            "POST /mcp server/discover",
            "GET /.well-known/oauth-protected-resource/mcp",
            "GET /.well-known/oauth-authorization-server",
        ]);
        assert!(crate::mcp_oauth::startup_skip(&server, &config));
        crate::mcp_oauth::forget_needs_auth(&server);
        clean(&server).await;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fixture = tokio::spawn(oauth_fixture(listener, 12, false));
        let server = name();
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        let config = ServerConfig { kind: Some("http".into()), url: Some(format!("http://{address}/mcp")), ..ServerConfig::default() };
        bounded(connect_server(server.clone(), config)).await;
        let row = ui_servers().into_iter().find(|row| row.name == server).unwrap();
        assert_eq!(row.status, "failed");
        let seen: Vec<String> = bounded(fixture).await.unwrap().into_iter().map(|(request, _)| request).collect();
        assert_eq!(seen, [
            "POST /mcp server/discover",
            "GET /.well-known/oauth-protected-resource/mcp",
            "GET /.well-known/oauth-protected-resource",
            "GET /.well-known/oauth-authorization-server",
            "GET /.well-known/openid-configuration",
            "POST /register",
            "POST /mcp initialize",
            "GET /.well-known/oauth-authorization-server",
            "GET /.well-known/openid-configuration",
            "GET /.well-known/oauth-protected-resource/mcp",
            "GET /.well-known/oauth-protected-resource",
            "POST /register",
        ]);
        clean(&server).await;
    }

    #[tokio::test]
    async fn authorization_rejected_during_tool_discovery_is_a_failed_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            let mut methods = Vec::new();
            while methods.len() < 4 {
                let (socket, _) = bounded(listener.accept()).await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                bounded(socket.read_line(&mut line)).await.unwrap();
                let is_get = line.starts_with("GET ");
                let mut length = 0;
                let mut authorized = false;
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("authorization") { authorized = value.trim() == "Bearer fixture-token"; }
                    if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                }
                assert!(authorized);
                if is_get {
                    socket.get_mut().write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                    continue;
                }
                let mut body = vec![0; length];
                bounded(socket.read_exact(&mut body)).await.unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                let method = request["method"].as_str().unwrap();
                methods.push(method.to_string());
                let (status, reply) = if method == "tools/list" {
                    ("401 Unauthorized", "unauthorized".to_string())
                } else if request.get("id").is_some() {
                    ("200 OK", json!({"jsonrpc": "2.0", "id": request["id"], "result": result(&request)}).to_string())
                } else {
                    ("200 OK", String::new())
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
                socket.get_mut().write_all(response.as_bytes()).await.unwrap();
            }
            methods
        });
        let server = name();
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        let config = ServerConfig {
            kind: Some("http".into()),
            url: Some(format!("http://{address}/mcp")),
            headers: BTreeMap::from([("Authorization".into(), "Bearer fixture-token".into())]),
            ..ServerConfig::default()
        };
        bounded(connect_server(server.clone(), config)).await;
        let row = ui_servers().into_iter().find(|row| row.name == server).unwrap();
        let detail = server_detail(Path::new("/"), &server);
        assert_eq!(row.status, "failed");
        assert_eq!(detail.auth, Some(false));
        assert!(detail.issue.unwrap().ends_with("headers.Authorization is set."));
        assert!(server_tools(&server).is_empty());
        assert_eq!(bounded(fixture).await.unwrap(), ["server/discover", "initialize", "notifications/initialized", "tools/list"]);
        clean(&server).await;
    }

    #[test]
    fn authorization_failure_is_redacted_and_cannot_outlive_its_generation() {
        let server = name();
        let config = ServerConfig {
            kind: Some("http".into()),
            url: Some("https://user%40name:pass%40word@example.test/mcp?token=query-secret#fragment-secret".into()),
            headers: BTreeMap::from([("aUtHoRiZaTiOn".into(), "Bearer header-secret".into()), ("X-Key".into(), "other-secret".into())]),
            ..ServerConfig::default()
        };
        CONFIGURED_SERVERS.lock().insert(server.clone(), config.clone());
        mark_status(&server, "pending");
        let (_, old) = transition_server(&server, true);
        let (_, current) = transition_server(&server, true);
        let error = anyhow::Error::new(ConfiguredAuthorizationRejected);
        publish_connection_failure(&server, old, &error);
        assert_eq!(status_map().lock().unwrap().get(&server).unwrap().0, "pending");
        publish_connection_failure(&server, current, &error);
        let detail = server_detail(Path::new("/"), &server);
        assert_eq!(detail.auth, Some(false));
        assert_eq!(detail.url.as_deref(), Some("https://example.test/…"));
        let issue = detail.issue.unwrap();
        for secret in ["user@name", "pass@word", "header-secret", "other-secret", "query-secret", "fragment-secret"] {
            assert!(!issue.contains(secret));
        }
        transition_server(&server, false);
        assert!(server_detail(Path::new("/"), &server).issue.is_none());
        publish_connection_failure(&server, current, &error);
        assert!(server_detail(Path::new("/"), &server).issue.is_none());
        CONFIGURED_SERVERS.lock().remove(&server);
        status_map().lock().unwrap().remove(&server);
    }

    #[tokio::test]
    async fn cancelled_http_401_cannot_replace_disabled_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (ready, wait_ready) = oneshot::channel();
        let (release, wait_release) = oneshot::channel();
        let fixture = tokio::spawn(async move {
            for index in 0..2 {
                let (socket, _) = bounded(listener.accept()).await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                bounded(socket.read_line(&mut line)).await.unwrap();
                let mut length = 0;
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                }
                let mut body = vec![0; length];
                bounded(socket.read_exact(&mut body)).await.unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                if index == 0 {
                    assert_eq!(request["method"], "server/discover");
                    let reply = json!({"jsonrpc":"2.0", "id":request["id"], "result":{}}).to_string();
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
                    socket.get_mut().write_all(response.as_bytes()).await.unwrap();
                } else {
                    assert_eq!(request["method"], "initialize");
                    let _ = ready.send(());
                    let _ = bounded(wait_release).await;
                    let _ = socket.get_mut().write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    break;
                }
            }
        });
        let server = name();
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        let config = ServerConfig {
            kind: Some("http".into()),
            url: Some(format!("http://{address}/mcp")),
            headers: BTreeMap::from([("Authorization".into(), "Bearer fixture-token".into())]),
            ..ServerConfig::default()
        };
        let mut state = lifecycle_state(&server).subscribe();
        let startup = tokio::spawn(connect_server(server.clone(), config));
        bounded(wait_ready).await.unwrap();
        let disabled_server = server.clone();
        let disable = tokio::spawn(async move { disable_server(&disabled_server).await });
        bounded(state.changed()).await.unwrap();
        assert!(!state.borrow().enabled);
        let _ = release.send(());
        bounded(startup).await.unwrap();
        bounded(disable).await.unwrap();
        bounded(fixture).await.unwrap();
        let row = ui_servers().into_iter().find(|row| row.name == server).unwrap();
        assert_eq!(row.status, "disabled");
        assert!(server_detail(Path::new("/"), &server).issue.is_none());
        clean(&server).await;
    }

    #[test]
    fn a_task_request_answered_with_an_http_error_status_is_told_apart_from_a_lost_connection() {
        let answered = anyhow::Error::new(HttpError { status: reqwest::StatusCode::SERVICE_UNAVAILABLE, transport: "HTTP", body: String::new() });
        assert!(matches!(request_failure(answered), RequestFailure::Answered(_)));
        let reset = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert!(matches!(request_failure(reset), RequestFailure::Transport(_)));
        let rpc = anyhow::Error::new(RpcError { code: Some(-32602), message: "Unknown task".into(), data: None });
        assert_eq!(request_failure(rpc), RequestFailure::Rpc { code: Some(-32602), message: "Unknown task".into() });
        let refused = anyhow::Error::new(NeedsAuth(reqwest::StatusCode::UNAUTHORIZED, None, None));
        assert_eq!(request_failure(refused), RequestFailure::NeedsSignIn);
    }

    #[tokio::test]
    async fn three_terminal_connection_errors_in_a_row_close_a_remote_transport() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let dial = reqwest::Client::new().post(format!("http://{address}/mcp")).send().await.unwrap_err();
        let terminal = || anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        let status = || anyhow::Error::new(HttpError { status: reqwest::StatusCode::SERVICE_UNAVAILABLE, transport: "HTTP", body: String::new() });
        let rpc = || anyhow::Error::new(RpcError { code: Some(-32603), message: "internal".into(), data: None });
        assert!(is_terminal_connection_error(&anyhow::Error::new(dial)));
        assert!(!is_terminal_connection_error(&status()));
        let mut count = 0;
        assert!(!count_transport_error(&mut count, &terminal()));
        assert!(!count_transport_error(&mut count, &terminal()));
        assert!(!count_transport_error(&mut count, &rpc()));
        assert!(count_transport_error(&mut count, &terminal()));
        assert_eq!(count, 0);
        assert!(!count_transport_error(&mut count, &terminal()));
        assert!(!count_transport_error(&mut count, &terminal()));
        assert!(!count_transport_error(&mut count, &status()));
        assert!(!count_transport_error(&mut count, &terminal()));
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn configured_credentials_are_not_exposed_by_http_failures() {
        for code in [401, 500] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let fixture = tokio::spawn(async move {
                let (socket, _) = bounded(listener.accept()).await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                bounded(socket.read_line(&mut line)).await.unwrap();
                let mut length = 0;
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                }
                let mut body = vec![0; length];
                bounded(socket.read_exact(&mut body)).await.unwrap();
                let response = if code == 401 {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 100\r\nConnection: close\r\n\r\ntruncated"
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 13\r\nConnection: close\r\n\r\nheader-secret"
                };
                socket.get_mut().write_all(response.as_bytes()).await.unwrap();
            });
            let config = ServerConfig {
                kind: Some("http".into()),
                url: Some(format!("http://{address}/mcp?token=query-secret")),
                headers: BTreeMap::from([("Authorization".into(), "Bearer header-secret".into())]),
                ..ServerConfig::default()
            };
            let mut client = Client::connect("http-error-fixture", &config, false).await.unwrap();
            let error = bounded(client.send(&json!({"jsonrpc":"2.0","id":0,"method":"initialize"}))).await.unwrap_err();
            if code == 401 {
                assert!(error.downcast_ref::<ConfiguredAuthorizationRejected>().is_some());
            } else {
                assert_eq!(error.downcast_ref::<HttpError>().unwrap().status, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
            }
            assert!(!format!("{error:?}").contains("header-secret"));
            assert!(!format!("{error}").contains("header-secret"));
            assert!(!format!("{error}").contains("query-secret"));
            bounded(fixture).await.unwrap();
        }
    }

    #[tokio::test]
    async fn no_header_http_failures_do_not_expose_endpoint_or_response_secrets() {
        for case in [0, 1, 2] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (release, wait_release) = oneshot::channel();
            let fixture = tokio::spawn(async move {
                let (socket, _) = bounded(listener.accept()).await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                bounded(socket.read_line(&mut line)).await.unwrap();
                let mut length = 0;
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                }
                let mut body = vec![0; length];
                bounded(socket.read_exact(&mut body)).await.unwrap();
                if case == 0 {
                    socket.get_mut().write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n").await.unwrap();
                    let _ = bounded(wait_release).await;
                    let _ = socket.get_mut().write_all(b"query-secret").await;
                } else if case == 2 {
                    socket.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}").await.unwrap();
                }
            });
            let config = ServerConfig {
                kind: Some("http".into()),
                url: Some(format!("http://user:password@{address}/path-secret?token=query-secret")),
                ..ServerConfig::default()
            };
            let mut client = Client::connect("http-error-no-header-fixture", &config, false).await.unwrap();
            let error = bounded(client.send(&json!({"jsonrpc":"2.0","id":0,"method":"initialize"}))).await.unwrap_err();
            if case == 0 {
                let error = error.downcast_ref::<HttpError>().unwrap();
                assert_eq!(error.status, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
                assert!(error.body.is_empty());
            }
            let rendered = format!("{error:?} {error}");
            for secret in ["user", "password", "path-secret", "query-secret"] {
                assert!(!rendered.contains(secret));
            }
            let _ = release.send(());
            bounded(fixture).await.unwrap();
        }
    }

    #[tokio::test]
    async fn invalid_http_header_is_rejected_before_connecting() {
        let config = ServerConfig {
            kind: Some("http".into()),
            url: Some("http://127.0.0.1:1/mcp".into()),
            headers: BTreeMap::from([("Authorization".into(), "invalid\r\nheader".into())]),
            ..ServerConfig::default()
        };
        assert!(Client::connect("invalid-header-fixture", &config, false).await.is_err());
    }

    #[tokio::test]
    async fn http_configured_headers_are_isolated_per_server() {
        async fn reject(listener: TcpListener) -> bool {
            let (socket, _) = bounded(listener.accept()).await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            let mut authorized = false;
            let mut length = 0;
            loop {
                line.clear();
                bounded(socket.read_line(&mut line)).await.unwrap();
                if line == "\r\n" { break; }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("authorization") {
                        authorized = value.trim() == "Bearer fixture-token";
                    }
                    if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                }
            }
            bounded(socket.read_exact(&mut vec![0; length])).await.unwrap();
            socket.get_mut().write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            authorized
        }
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_url = format!("http://{}/mcp", first.local_addr().unwrap());
        let second_url = format!("http://{}/mcp", second.local_addr().unwrap());
        let first_task = tokio::spawn(reject(first));
        let second_task = tokio::spawn(oauth_fixture(second, 3, true));
        let first_config = ServerConfig {
            kind: Some("http".into()), url: Some(first_url),
            headers: BTreeMap::from([("Authorization".into(), "Bearer fixture-token".into())]),
            ..ServerConfig::default()
        };
        let second_config = ServerConfig { kind: Some("http".into()), url: Some(second_url), ..ServerConfig::default() };
        let mut first_client = Client::connect("first", &first_config, false).await.unwrap();
        let mut second_client = Client::connect("second", &second_config, false).await.unwrap();
        let request = json!({"jsonrpc":"2.0","id":0,"method":"initialize"});
        assert!(bounded(first_client.send(&request)).await.unwrap_err().downcast_ref::<ConfiguredAuthorizationRejected>().is_some());
        assert!(is_needs_auth(&bounded(second_client.send(&request)).await.unwrap_err()));
        assert!(bounded(first_task).await.unwrap());
        let second_requests = bounded(second_task).await.unwrap();
        assert_eq!(second_requests.len(), 3);
        assert!(second_requests.iter().all(|(_, authorization)| authorization.is_none()));
    }

    #[tokio::test]
    async fn http_custom_credentials_do_not_follow_cross_origin_redirects() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_url = format!("http://{}/mcp", origin.local_addr().unwrap());
        let destination_url = format!("http://{}/mcp", destination.local_addr().unwrap());
        let fixture = tokio::spawn(async move {
            for location in ["/middle", destination_url.as_str()] {
                let (socket, _) = bounded(origin.accept()).await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                let mut custom = false;
                let mut length = 0;
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("x-fixture-secret") { custom = value.trim() == "fixture-secret"; }
                        if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                    }
                }
                bounded(socket.read_exact(&mut vec![0; length])).await.unwrap();
                assert!(custom);
                let reply = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let config = ServerConfig {
            kind: Some("http".into()), url: Some(origin_url),
            headers: BTreeMap::from([("X-Fixture-Secret".into(), "fixture-secret".into())]),
            ..ServerConfig::default()
        };
        let mut client = Client::connect("redirect-fixture", &config, false).await.unwrap();
        let request = json!({"jsonrpc":"2.0","id":0,"method":"initialize"});
        assert!(bounded(client.send(&request)).await.is_err());
        bounded(fixture).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(100), destination.accept()).await.is_err());
    }

    #[tokio::test]
    async fn http_custom_credentials_follow_same_origin_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/first", listener.local_addr().unwrap());
        let fixture = tokio::spawn(async move {
            for path in ["/first", "/second"] {
                let (socket, _) = bounded(listener.accept()).await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                bounded(socket.read_line(&mut line)).await.unwrap();
                assert!(line.starts_with(&format!("POST {path} ")));
                let mut custom = false;
                let mut length = 0;
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("x-fixture-secret") { custom = value.trim() == "fixture-secret"; }
                        if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                    }
                }
                assert!(custom);
                bounded(socket.read_exact(&mut vec![0; length])).await.unwrap();
                let reply = if path == "/first" {
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: /second\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    let body = r#"{"jsonrpc":"2.0","id":0,"result":{}}"#;
                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                };
                socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let config = ServerConfig {
            kind: Some("http".into()), url: Some(url),
            headers: BTreeMap::from([("X-Fixture-Secret".into(), "fixture-secret".into())]),
            ..ServerConfig::default()
        };
        let mut client = Client::connect("same-origin-fixture", &config, false).await.unwrap();
        let request = json!({"jsonrpc":"2.0","id":0,"method":"initialize"});
        bounded(client.send(&request)).await.unwrap();
        bounded(fixture).await.unwrap();
    }

    #[test]
    fn transition_keeps_its_assigned_generation_after_a_newer_transition() {
        let server = name();
        let (older, old_generation) = transition_server(&server, false);
        let (newer, new_generation) = transition_server(&server, true);
        assert_ne!(old_generation, new_generation);
        assert_eq!(older.borrow().generation, new_generation);
        assert_eq!(newer.borrow().generation, new_generation);
    }

    #[tokio::test]
    async fn queued_startup_cannot_reconnect_after_disable() {
        let fixture = Fixture::stdio().await;
        let server = name();
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        let lifecycle = lifecycle_lock(&server);
        let guard = lifecycle.lock().await;
        let mut disable = Box::pin(disable_server(&server));
        assert!(disable.as_mut().now_or_never().is_none());
        let mut startup = Box::pin(connect_server(server.clone(), fixture.config.clone()));
        assert!(startup.as_mut().now_or_never().is_none());
        drop(guard);
        bounded(disable).await;
        let definitions = bounded(startup).await;
        let tool = format!("mcp__{server}__inspect");
        let published = registered(&tool);
        let status = ui_servers().into_iter().find(|entry| entry.name == server).unwrap().status;
        clean(&server).await;
        assert!(definitions.is_empty() && !published, "disabled startup must not publish tools");
        assert_eq!(status, "disabled");
    }

    #[tokio::test]
    async fn disable_aborts_stalled_post_and_sse_subscription() {
        let mut fixture = Fixture::sse().await;
        let server = name();
        let tool = start(&server, &fixture.config).await;
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let held = bounded(fixture.calls.recv()).await.unwrap();
        let mut disable = Box::pin(disable_server(&server));
        let completed = tokio::time::timeout(Duration::from_secs(1), &mut disable).await.is_ok();
        let post_closed = tokio::time::timeout(Duration::from_secs(1), fixture.post_closed.recv()).await;
        let sse_closed = tokio::time::timeout(Duration::from_secs(1), fixture.closed.recv()).await;
        let _ = held.release.send(false);
        if !completed {
            bounded(disable).await;
        }
        let _ = bounded(call).await;
        clean(&server).await;
        assert!(completed, "Disable must not wait for the stalled POST deadline");
        assert!(matches!(post_closed, Ok(Some(()))), "stalled POST must be aborted");
        assert!(matches!(sse_closed, Ok(Some(()))), "SSE subscription must be closed");
    }

    #[tokio::test]
    async fn disabling_server_preserves_search_entries_for_longer_server_name() {
        let fixture = Fixture::stdio().await;
        let other_fixture = Fixture::stdio().await;
        let server = name();
        let other = format!("{server}__bar");
        start(&server, &fixture.config).await;
        let tool = start(&other, &other_fixture.config).await;
        let before = search_entries().iter().any(|(name, _, _)| name == &tool);
        disable_server(&server).await;
        let after = search_entries().iter().any(|(name, _, _)| name == &tool);
        let still_callable = registered(&tool);
        clean(&server).await;
        clean(&other).await;
        assert!(before, "fixture tool must be searchable");
        assert!(still_callable, "the other server must remain connected");
        assert!(after, "disabling one server must preserve the other server's search result");
    }

    #[tokio::test]
    async fn dropping_sse_server_closes_the_actual_subscription_socket() {
        let mut fixture = Fixture::sse().await;
        let server = name();
        start(&server, &fixture.config).await;
        bounded(drop_server(&server)).await;
        let closure = tokio::time::timeout(Duration::from_secs(1), fixture.closed.recv()).await;
        clean(&server).await;
        assert!(matches!(closure, Ok(Some(()))), "retired SSE subscription must close at its server");
    }

    #[tokio::test]
    async fn sse_request_deadline_includes_waiting_for_post_headers() {
        let mut fixture = Fixture::sse().await;
        fixture.config.extra.insert("timeout".into(), json!(1000));
        let server = name();
        let tool = start(&server, &fixture.config).await;
        let mut call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let held = bounded(fixture.calls.recv()).await.unwrap();
        let outcome = tokio::time::timeout(BOUND, &mut call).await;
        let _ = held.release.send(false);
        if outcome.is_err() {
            let _ = bounded(call).await;
        }
        clean(&server).await;
        assert!(matches!(outcome, Ok(Ok(Err(CallError::Failed(_))))),
            "an accepted SSE POST with no response headers must end at the tool-call deadline");
    }

    #[tokio::test]
    async fn stalled_sse_teardown_does_not_block_an_unrelated_live_server() {
        let mut stalled = Fixture::sse().await;
        let mut healthy = Fixture::stdio().await;
        let stalled_name = name();
        let healthy_name = name();
        let stalled_tool = start(&stalled_name, &stalled.config).await;
        let healthy_tool = start(&healthy_name, &healthy.config).await;
        let called_tool = stalled_tool.clone();
        let slow_call = tokio::spawn(async move { call_tool(&called_tool, json!({}), None).await });
        let held = bounded(stalled.calls.recv()).await.unwrap();
        let mut teardown = Box::pin(drop_server(&stalled_name));
        let teardown_complete = teardown.as_mut().now_or_never().is_some();
        let mut other_call = Box::pin(call_tool(&healthy_tool, json!({}), None));
        let progress = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::select! {
                result = &mut other_call => result,
                held = healthy.calls.recv() => {
                    held.unwrap().release.send(false).unwrap();
                    other_call.await
                }
            }
        }).await;
        let _ = held.release.send(false);
        let _ = bounded(slow_call).await;
        if !teardown_complete {
            bounded(teardown).await;
        }
        clean(&stalled_name).await;
        clean(&healthy_name).await;
        match progress {
            Ok(Ok(result)) => assert_eq!(result.content, json!([{"type": "text", "text": "replacement-alive"}])),
            _ => panic!("an unrelated registered tool must finish while an SSE POST is stalled"),
        }
    }

    async fn obsolete_failure(disable: bool) {
        let mut fixture = Fixture::stdio().await;
        let server = name();
        let tool = start(&server, &fixture.config).await;
        let shared = clients().lock().await.get(&server).unwrap().clone();
        let called_tool = tool.clone();
        let failed_call = tokio::spawn(async move { call_tool(&called_tool, json!({}), None).await });
        let held = bounded(fixture.calls.recv()).await.unwrap();
        let lifecycle = lifecycle_lock(&server);
        let guard = lifecycle.lock().await;
        let mut transition = Box::pin(async {
            if disable {
                disable_server(&server).await;
            } else {
                reconnect_server(&server).await.unwrap();
            }
        });
        assert!(transition.as_mut().now_or_never().is_none());
        held.release.send(true).unwrap();
        drop(bounded(shared.lock()).await);
        drop(guard);
        bounded(transition).await;
        let old_result = bounded(failed_call).await.unwrap();
        assert!(matches!(old_result, Err(CallError::Failed(_))));
        if disable {
            let status = ui_servers().into_iter().find(|entry| entry.name == server).unwrap().status;
            let rejected = call_tool(&tool, json!({}), None).await;
            clean(&server).await;
            assert_eq!(status, "disabled", "an obsolete transport failure must not overwrite Disable");
            assert!(matches!(rejected, Err(CallError::UnknownTool)));
        } else {
            let replacement = bounded(call_tool(&tool, json!({}), None)).await;
            clean(&server).await;
            match replacement {
                Ok(result) => assert_eq!(result.content, json!([{"type": "text", "text": "replacement-alive"}])),
                Err(_) => panic!("a retired call must not delete the newly discovered replacement"),
            }
        }
    }

    #[tokio::test]
    async fn dispatch_captured_before_disable_cannot_recreate_a_revoked_session() {
        let fixture = Fixture::stdio().await;
        let server = name();
        let tool = start(&server, &fixture.config).await;
        let map = clients().lock().await;
        let mut disabling = Box::pin(disable_server(&server));
        let disable_complete = disabling.as_mut().now_or_never().is_some();
        let mut dispatch = Box::pin(call_tool(&tool, json!({}), None));
        let immediate = dispatch.as_mut().now_or_never();
        drop(map);
        if !disable_complete {
            bounded(disabling).await;
        }
        let result = match immediate {
            Some(result) => result,
            None => bounded(dispatch).await,
        };
        clean(&server).await;
        assert!(matches!(result, Err(CallError::UnknownTool)),
            "a call queued behind completed Disable must not reconnect and invoke the revoked tool");
    }

    #[tokio::test]
    async fn captured_registration_cannot_dispatch_across_reconnect() {
        let fixture = Fixture::stdio().await;
        let server = name();
        let tool = start(&server, &fixture.config).await;
        let map = clients().lock().await;
        let mut dispatch = Box::pin(call_tool(&tool, json!({}), None));
        assert!(dispatch.as_mut().now_or_never().is_none());
        let mut reconnect = Box::pin(reconnect_server(&server));
        assert!(reconnect.as_mut().now_or_never().is_none());
        drop(map);
        let result = bounded(dispatch).await;
        bounded(reconnect).await.unwrap();
        clean(&server).await;
        assert!(matches!(result, Err(CallError::UnknownTool)));
    }

    #[tokio::test]
    async fn obsolete_call_cleanup_preserves_reconnected_server() {
        obsolete_failure(false).await;
    }

    #[tokio::test]
    async fn obsolete_call_cleanup_preserves_disabled_status() {
        obsolete_failure(true).await;
    }

    #[tokio::test]
    async fn bulk_refresh_preserves_colliding_owner_and_first_tool_positions() {
        let server = format!("{}.a", name());
        let other = sanitize(&server);
        let full = |tool: &str| format!("mcp__{other}__{tool}");
        let tool = |name: &str| json!({"name": name, "description": name, "inputSchema": {"type": "object"}});
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            register_tools(&server, vec![tool("old.a"), tool("shared"), tool("old_a")], 0);
            let snapshot = server_tools(&server);
            register_tools(&other, vec![tool("shared"), tool("kept")], 0);
            forget_server_tools_locked(&server);
            register_tools(&server, vec![tool("x.y"), tool("next"), tool("x_y")], 0);

            assert_eq!(snapshot[0].name, "old.a");
            assert_eq!(server_tools(&server)[0].name, "x.y");
            assert_eq!(raw_names_of(&full("shared")), Some((other.clone(), "shared".into())));
            assert_eq!(raw_names_of(&full("x_y")), Some((server.clone(), "x_y".into())));
            assert_eq!(def_for(&full("x_y")).unwrap().description, "x_y");
            assert!(def_for(&full("old_a")).is_none());
            let prefix = full("");
            let names: Vec<_> = tool_names().into_iter().filter(|name| name.starts_with(&prefix)).collect();
            assert_eq!(names, [full("shared"), full("kept"), full("x_y"), full("next")]);
            let search = search_registry().lock().unwrap();
            let descriptions: Vec<_> = search.iter().filter(|(name, _, _)| name.starts_with(&prefix))
                .map(|(_, description, _)| description.as_str()).collect();
            assert_eq!(descriptions, ["shared", "shared", "kept", "x.y", "next", "x_y"]);
        }
        drop_server(&server).await;
        drop_server(&other).await;
    }

    #[tokio::test]
    async fn cached_schemas_follow_replacement_and_revocation_without_loading_new_tools() {
        let server = name();
        let full = format!("mcp__{server}__inspect");
        let tool = |description: &str, property: &str| json!({
            "name": "inspect",
            "title": "Wire title",
            "annotations": { "title": "Action Alpha", "readOnlyHint": true },
            "description": description,
            "inputSchema": { "type": "object", "properties": { (property): { "type": "string" } } }
        });
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            register_tools(&server, vec![tool("original", "old")], lifecycle_state(&server).borrow().generation);
        }
        let mut cached = vec![def_for(&full).unwrap()];
        drop_server(&server).await;
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            register_tools(&server, vec![
                tool("replacement", "new"),
                json!({
                    "name": "still_deferred",
                    "inputSchema": { "type": "object", "properties": {} }
                }),
            ], lifecycle_state(&server).borrow().generation);
        }
        reconcile_defs(&mut cached);
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].name, full);
        assert_eq!(cached[0].description, "replacement");
        assert_eq!(cached[0].input_schema, json!({
            "type": "object", "properties": { "new": { "type": "string" } }
        }));
        assert!(cached[0].defer_loading);
        assert!(!cached.iter().any(|def| def.name.ends_with("__still_deferred")));
        let details = server_tools(&server);
        assert_eq!(details.len(), 2);
        assert_eq!(details[0].name, "inspect");
        assert_eq!(details[0].full_name, full);
        assert_eq!(details[0].annotations, json!({ "title": "Action Alpha", "readOnlyHint": true }));
        assert_eq!(details[0].input_schema, cached[0].input_schema);
        assert_eq!(details[1].name, "still_deferred");
        assert!(Arc::ptr_eq(&details, &server_tools(&server)));
        forget(&full);
        let remaining = server_tools(&server);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "still_deferred");
        drop_server(&server).await;
        reconcile_defs(&mut cached);
        assert!(cached.is_empty());
        assert!(server_tools(&server).is_empty());
    }

    #[tokio::test]
    async fn context_snapshot_tracks_publication_forget_and_generations() {
        let server = name();
        let full = format!("mcp__{server}__inspect");
        let (_, generation) = transition_server(&server, true);
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            assert!(publish_context_locked(&server, generation, Some(json!({"instructions":"first"})),
                Some(vec![json!({"name":"inspect", "description":"schema", "inputSchema":{"type":"object","properties":{}}})])).is_some());
        }
        let mut captured = context_schema_snapshot();
        let entry = captured.tools.iter().find(|tool| tool.definition.name == full).unwrap();
        assert_eq!(entry.server, server);
        assert_eq!(entry.generation, generation);
        assert_eq!(entry.definition.description, "schema");
        assert_eq!(captured.instructions.get(&server).map(String::as_str), Some("first"));

        forget(&full);
        assert!(captured.changed().now_or_never().is_some());
        assert!(!captured.is_current());
        assert!(matches!(captured.poll_if_current(|| std::task::Poll::Ready(())),
            std::task::Poll::Ready(Err(ContextSnapshotChanged))));
        assert!(def_for(&full).is_some());
        assert!(!context_schema_snapshot().tools.iter().any(|tool| tool.definition.name == full));

        let (_, next) = transition_server(&server, true);
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            assert!(publish_context_locked(&server, generation, Some(json!({"instructions":"stale"})),
                Some(vec![json!({"name":"inspect", "inputSchema":{"type":"object","properties":{}}})])).is_none());
        }
        let after_transition = context_schema_snapshot();
        assert!(!after_transition.instructions.contains_key(&server));
        assert!(!after_transition.tools.iter().any(|tool| tool.definition.name == full));
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            assert!(publish_context_locked(&server, next, Some(json!({"instructions":"second"})), None).is_some());
        }
        let mut instructions_only = context_schema_snapshot();
        assert_eq!(instructions_only.instructions.get(&server).map(String::as_str), Some("second"));
        drop_server_inner(&server).await;
        assert!(instructions_only.changed().now_or_never().is_some());
        assert!(!context_schema_snapshot().instructions.contains_key(&server));
    }

    #[tokio::test]
    async fn a_denied_tool_stays_registered_and_returns_when_the_rule_lifts() {
        let server = name();
        let full = format!("mcp__{server}__inspect");
        let rule = crate::permissions::Rule::parse(&full);
        let mut rules = TOOL_DENIALS.read().clone();
        rules.push(rule);
        replace_tool_denials(&rules);
        let (_, generation) = transition_server(&server, true);
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            publish_context_locked(&server, generation, None, Some(vec![json!({"name":"inspect", "description":"schema", "inputSchema":{"type":"object","properties":{}}})]));
        }
        assert!(!registered(&full) && withheld(&full));
        assert!(!tool_names().contains(&full) && def_for(&full).is_none());
        assert!(server_tools(&server).is_empty());
        let mut rules = TOOL_DENIALS.read().clone();
        rules.retain(|rule| !rule.denies_entire_tool(&full));
        replace_tool_denials(&rules);
        assert!(registered(&full) && !withheld(&full));
        assert!(tool_names().contains(&full) && def_for(&full).is_some());
        assert_eq!(server_tools(&server).len(), 1);
        drop_server_inner(&server).await;
    }

    #[tokio::test]
    async fn context_snapshot_excludes_obsolete_registered_tools_before_cleanup() {
        let server = name();
        let full = format!("mcp__{server}__inspect");
        let (_, generation) = transition_server(&server, true);
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            assert!(publish_context_locked(&server, generation, Some(json!({"instructions":"old"})),
                Some(vec![json!({"name":"inspect", "inputSchema":{"type":"object","properties":{}}, "_meta":{"anthropic/alwaysLoad":true}})])).is_some());
        }
        let mut before = context_schema_snapshot();
        let entry = before.tools.iter().find(|tool| tool.definition.name == full).unwrap();
        assert!(entry.always_load);
        transition_server(&server, false);
        assert!(before.changed().now_or_never().is_some());
        assert!(registered(&full));
        let disabled = context_schema_snapshot();
        assert!(!disabled.tools.iter().any(|tool| tool.definition.name == full));
        assert!(!disabled.instructions.contains_key(&server));
        let (_, next) = transition_server(&server, true);
        let mut pending = context_schema_snapshot();
        assert!(!pending.tools.iter().any(|tool| tool.definition.name == full));
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            assert!(publish_context_locked(&server, next, Some(json!({"instructions":"new"})), Some(vec![])).is_some());
        }
        assert!(pending.changed().now_or_never().is_some());
        assert_eq!(context_schema_snapshot().instructions.get(&server).map(String::as_str), Some("new"));
        drop_server_inner(&server).await;
    }
    enum HttpStreamEvent {
        Get(String, BTreeMap<String, String>, tokio::net::TcpStream),
        Post(Value),
        HeldPost(Value, oneshot::Sender<()>),
    }

    struct HttpStreamFixture {
        config: ServerConfig,
        events: mpsc::UnboundedReceiver<HttpStreamEvent>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for HttpStreamFixture {
        fn drop(&mut self) { self.task.abort(); }
    }

    impl HttpStreamFixture {
        async fn new() -> Self {
            Self::with_interleaved_calls(false).await
        }

        async fn with_interleaved_calls(interleaved: bool) -> Self {
            Self::with_initialized_status(interleaved, true).await
        }

        async fn with_initialized_status(interleaved: bool, accepted: bool) -> Self {
            Self::with_connection(interleaved, accepted, None).await
        }

        async fn with_connection(interleaved: bool, accepted: bool, connection: Option<&'static str>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (events, rx) = mpsc::unbounded_channel();
            let task = tokio::spawn(async move {
                let mut children = JoinSet::new();
                loop {
                    let (socket, _) = listener.accept().await.unwrap();
                    let events = events.clone();
                    children.spawn(async move {
                        let mut socket = BufReader::new(socket);
                        let mut line = String::new();
                        bounded(socket.read_line(&mut line)).await.unwrap();
                        let first = line.clone();
                        let mut headers = BTreeMap::new();
                        loop {
                            line.clear();
                            bounded(socket.read_line(&mut line)).await.unwrap();
                            if line == "\r\n" { break; }
                            let (name, value) = line.split_once(':').unwrap();
                            let previous = headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
                            if name.eq_ignore_ascii_case("connection") {
                                assert!(previous.is_none(), "duplicate Connection header");
                            }
                        }
                        assert_eq!(headers.get("connection").map(String::as_str), Some(connection.unwrap_or("keep-alive")));
                        if first.starts_with("GET ") {
                            let path = first.split_whitespace().nth(1).unwrap().to_string();
                            let _ = events.send(HttpStreamEvent::Get(path, headers, socket.into_inner()));
                            return;
                        }
                        assert!(first.starts_with("POST /mcp "));
                        let length: usize = headers.get("content-length").unwrap().parse().unwrap();
                        assert!(length <= 65536);
                        let mut body = vec![0; length];
                        bounded(socket.read_exact(&mut body)).await.unwrap();
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        if interleaved && request.get("method").is_none() {
                            let (release, wait) = oneshot::channel();
                            let _ = events.send(HttpStreamEvent::HeldPost(request, release));
                            let _ = bounded(wait).await;
                            let _ = socket.get_mut().write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            return;
                        }
                        if interleaved && request["method"] == "tools/call" {
                            let _ = events.send(HttpStreamEvent::Post(request));
                            let _ = socket.get_mut().write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            return;
                        }
                        let reply = if request.get("id").is_some() && request.get("method").is_some() {
                            json!({"jsonrpc":"2.0","id":request["id"],"result":result(&request)}).to_string()
                        } else { String::new() };
                        let session = if request["method"] == "initialize" { "Mcp-Session-Id: fixture-session\r\n" } else { "" };
                        let status = if accepted && request["method"] == "notifications/initialized" { "202 Accepted" } else { "200 OK" };
                        if request["method"] == "resources/list" {
                            let (release, wait) = oneshot::channel();
                            let _ = events.send(HttpStreamEvent::HeldPost(request, release));
                            let _ = bounded(wait).await;
                        } else {
                            let _ = events.send(HttpStreamEvent::Post(request));
                        }
                        let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{session}Content-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
                        let _ = socket.get_mut().write_all(response.as_bytes()).await;
                    });
                }
            });
            let mut headers = BTreeMap::from([
                ("X-Fixture-Secret".into(), "fixture-secret".into()),
                ("User-Agent".into(), "fixture-agent".into()),
            ]);
            if let Some(connection) = connection {
                headers.insert("Connection".into(), connection.into());
            }
            Self {
                config: ServerConfig {
                    kind: Some("http".into()), url: Some(format!("http://{address}/mcp")),
                    headers,
                    ..ServerConfig::default()
                },
                events: rx, task,
            }
        }
    }

    async fn next_stream_get(fixture: &mut HttpStreamFixture) -> (String, BTreeMap<String, String>, tokio::net::TcpStream, Vec<Value>) {
        let mut posts = Vec::new();
        loop {
            match bounded(fixture.events.recv()).await.unwrap() {
                HttpStreamEvent::Get(path, headers, socket) => return (path, headers, socket, posts),
                HttpStreamEvent::Post(body) => posts.push(body),
                HttpStreamEvent::HeldPost(_, _) => panic!("unexpected held response POST"),
            }
        }
    }

    async fn next_stream_post(fixture: &mut HttpStreamFixture, method: &str) -> Value {
        loop {
            match bounded(fixture.events.recv()).await.unwrap() {
                HttpStreamEvent::Post(body) if body["method"] == method => return body,
                HttpStreamEvent::Post(body) if method.is_empty() && body.get("method").is_none() => return body,
                HttpStreamEvent::Post(body) if body.get("method").is_some() => continue,
                HttpStreamEvent::Post(body) => panic!("unexpected response POST: {body}"),
                HttpStreamEvent::Get(_, _, _) => panic!("unexpected GET"),
                HttpStreamEvent::HeldPost(_, _) => panic!("unexpected held response POST"),
            }
        }
    }
    #[tokio::test]
    async fn a_question_just_before_get_eof_still_receives_its_answer() {
        let mut fixture = HttpStreamFixture::with_interleaved_calls(true).await;
        let server = name();
        let tool = start(&server, &fixture.config).await;
        let (_, _, mut stream, _) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let request = next_stream_post(&mut fixture, "tools/call").await;
        let answer = json!({"jsonrpc":"2.0","id":request["id"],"result":result(&request)});
        let question = json!({"jsonrpc":"2.0","id":"ask","method":"elicitation/create","params":{"message":"Continue?"}});
        stream.write_all(format!("data: {answer}\n\ndata: {question}\n\n").as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        assert!(bounded(call).await.unwrap().is_ok());
        let HttpStreamEvent::HeldPost(reply, release) = bounded(fixture.events.recv()).await.unwrap() else { panic!("missing reply") };
        assert_eq!(reply["id"], "ask");
        assert!(reply.get("result").is_some() || reply.get("error").is_some());
        release.send(()).unwrap();
        clean(&server).await;
    }

    #[tokio::test]
    async fn a_failed_call_keeps_all_images_across_a_large_get_event() {
        let mut fixture = HttpStreamFixture::with_interleaved_calls(true).await;
        let server = name();
        let tool = start(&server, &fixture.config).await;
        let (_, _, mut stream, _) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let request = next_stream_post(&mut fixture, "tools/call").await;
        let mut content = vec![json!({"type":"text","text":"failed"})];
        for _ in 0..9 {
            content.push(json!({"type":"image","mimeType":"image/png","data":"AAAA".repeat(32768)}));
        }
        let reply = json!({"jsonrpc":"2.0","id":request["id"],"result":{"isError":true,"content":content}});
        stream.write_all(format!("data: {reply}\n\n").as_bytes()).await.unwrap();
        let Ok(failed) = bounded(call).await.unwrap() else { panic!("missing tool result") };
        assert!(failed.is_error);
        assert_eq!(failed.content[0]["text"], "failed");
        assert_eq!(failed.content[9]["source"]["media_type"], "image/png");
        assert_eq!(failed.content[9]["source"]["data"], content[9]["data"]);
        clean(&server).await;
    }

    #[tokio::test]
    async fn configured_get_processes_call_while_root_response_post_is_held() {
        let mut fixture = HttpStreamFixture::with_interleaved_calls(true).await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let tool = bounded(startup).await.unwrap();
        let list = match posts.into_iter().find(|v| v["method"] == "tools/list") {
            Some(list) => list,
            None => next_stream_post(&mut fixture, "tools/list").await,
        };
        let next_id = list["id"].as_u64().unwrap() + 1;
        let stale = json!({"jsonrpc":"2.0","id":next_id,"result":{"content":[{"type":"text","text":"stale"}]}});
        let root = json!({"jsonrpc":"2.0","id":"held-root","method":"roots/list"});
        stream.write_all(format!("data: {stale}\n\ndata: {root}\n\n").as_bytes()).await.unwrap();
        let release = match bounded(fixture.events.recv()).await.unwrap() {
            HttpStreamEvent::HeldPost(response, release) => {
                assert_eq!(response["id"], "held-root");
                release
            }
            _ => panic!("expected held root response POST"),
        };
        let mut call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let request = next_stream_post(&mut fixture, "tools/call").await;
        assert_eq!(request["id"], json!(next_id));
        assert!(tokio::time::timeout(Duration::from_millis(150), &mut call).await.is_err(), "unmatched earlier result must not satisfy the future call");
        let result = json!({"jsonrpc":"2.0","id":request["id"],"result":{"content":[{"type":"text","text":"fresh"}]}});
        stream.write_all(format!("data: {result}\n\n").as_bytes()).await.unwrap();
        let result = match bounded(call).await.unwrap() {
            Ok(result) => result,
            Err(CallError::UnknownTool) => panic!("advertised MCP tool was not registered"),
            Err(CallError::Failed(error)) => panic!("MCP call failed: {error}"),
        };
        assert_eq!(result.content, json!([{"type":"text","text":"fresh"}]));
        release.send(()).unwrap();
        clean(&server).await;
    }

    #[tokio::test]
    async fn mcp_http_list_subscription_recovers_missed_lists_and_closes_on_disable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = name();
        let config = ServerConfig {
            kind: Some("http".into()),
            url: Some(format!("http://{address}/mcp")),
            headers: BTreeMap::from([("Authorization".into(), "Bearer fixture".into())]),
            ..ServerConfig::default()
        };
        let (listen_tx, mut listens) = mpsc::unbounded_channel();
        let (refresh_tx, mut refreshes) = mpsc::unbounded_channel();
        let notification = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let serving_notification = notification.clone();
        let fixture = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut version = "old";
            let mut listening = false;
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                bounded(socket.read_line(&mut line)).await.unwrap();
                assert!(line.starts_with("POST /mcp "));
                let mut headers = BTreeMap::new();
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    let (name, value) = line.split_once(':').unwrap();
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
                }
                assert_eq!(headers["authorization"], "Bearer fixture");
                let mut body = vec![0; headers["content-length"].parse().unwrap()];
                bounded(socket.read_exact(&mut body)).await.unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                let method = request["method"].as_str().unwrap();
                assert_eq!(headers["mcp-method"], method);
                if method == "subscriptions/listen" {
                    assert_eq!(headers["mcp-protocol-version"], modern::VERSION);
                    assert_eq!(request["params"]["notifications"], json!({
                        "toolsListChanged": true, "promptsListChanged": true, "resourcesListChanged": true
                    }));
                    let ack = |id: &Value| format!("data: {}\n\n", json!({
                        "jsonrpc":"2.0", "method":"notifications/subscriptions/acknowledged",
                        "params":{"_meta":{(modern::META_SUBSCRIPTION): id},"notifications":request["params"]["notifications"]}
                    }));
                    let wrong = ack(&json!("listen:unrelated"));
                    let correct = ack(&request["id"]);
                    socket.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{wrong}{correct}").as_bytes()).await.unwrap();
                    listen_tx.send((request["id"].clone(), socket.into_inner())).unwrap();
                    listening = true;
                    if request["id"] == "listen:1" { version = "fresh"; }
                    continue;
                }
                let version = if serving_notification.load(std::sync::atomic::Ordering::SeqCst) { "notice" } else { version };
                let result = match method {
                    "server/discover" => json!({
                        "supportedVersions": [modern::VERSION],
                        "capabilities": {"tools":{"listChanged":true},"prompts":{"listChanged":true},"resources":{"listChanged":true}},
                        "serverInfo":{"name":"fixture","version":"1"}
                    }),
                    "tools/list" => json!({"tools":[{"name":version,"inputSchema":{"type":"object"}}]}),
                    "prompts/list" => json!({"prompts":[{"name":version}]}),
                    "resources/list" => json!({"resources":[{"name":version,"uri":format!("file:///{version}")}]}),
                    "resources/templates/list" if version == "notice" => Value::Null,
                    "resources/templates/list" => json!({"resourceTemplates":[{"name":version,"uriTemplate":format!("file:///{version}/{{id}}")}]}),
                    _ => panic!("unexpected {request}"),
                };
                let reply = if result.is_null() {
                    json!({"jsonrpc":"2.0","id":request["id"],"error":{"code":-32602,"message":"template refresh refused"}})
                } else {
                    json!({"jsonrpc":"2.0","id":request["id"],"result":result})
                }.to_string();
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
                socket.get_mut().write_all(response.as_bytes()).await.unwrap();
                if listening || matches!(method, "tools/list" | "prompts/list" | "resources/list") {
                    refresh_tx.send((version, method.to_string())).unwrap();
                }
            }
        }));
        bounded(connect_server(server.clone(), config)).await;
        let (id, first) = bounded(listens.recv()).await.unwrap();
        assert_eq!(id, "listen:0");
        for index in 0..7 {
            let (version, method) = tokio::time::timeout(BOUND, refreshes.recv()).await
                .unwrap_or_else(|_| panic!("missing initial list response {index}")).unwrap();
            assert_eq!(version, "old", "unexpected {method} result");
        }
        drop(first);
        let (id, mut recovered) = bounded(listens.recv()).await.unwrap();
        assert_eq!(id, "listen:1");
        let mut refreshed = std::collections::BTreeSet::new();
        for _ in 0..4 {
            let (version, method) = bounded(refreshes.recv()).await.unwrap();
            assert_eq!(version, "fresh");
            refreshed.insert(method);
        }
        assert_eq!(refreshed, std::collections::BTreeSet::from(
            ["prompts/list", "resources/list", "resources/templates/list", "tools/list"].map(str::to_string)));
        bounded(async {
            while !registered(&format!("mcp__{server}__fresh"))
                || prompts::commands_for(&server).first().map(|row| row.prompt.as_str()) != Some("fresh")
                || resources::cached_listing(&server).first().and_then(|row| row["uri"].as_str()) != Some("file:///fresh")
                || discovery_cache::server_templates(&server).and_then(|rows| rows.into_iter().next())
                    .is_none_or(|row| row["name"] != "fresh")
            {
                tokio::task::yield_now().await;
            }
        }).await;
        assert!(!registered(&format!("mcp__{server}__old")));
        notification.store(true, std::sync::atomic::Ordering::SeqCst);
        let event = json!({"jsonrpc":"2.0","method":"notifications/resources/list_changed"});
        recovered.write_all(format!("data: {event}\n\n").as_bytes()).await.unwrap();
        let mut refreshed = std::collections::BTreeSet::new();
        for _ in 0..2 {
            let (version, method) = bounded(refreshes.recv()).await.unwrap();
            assert_eq!(version, "notice");
            refreshed.insert(method);
        }
        assert_eq!(refreshed, std::collections::BTreeSet::from(["resources/list", "resources/templates/list"].map(str::to_string)));
        bounded(async {
            while resources::cached_listing(&server).first().and_then(|row| row["uri"].as_str()) != Some("file:///notice") {
                tokio::task::yield_now().await;
            }
        }).await;
        assert_eq!(discovery_cache::server_templates(&server).unwrap()[0]["name"], "fresh");
        let event = json!({"jsonrpc":"2.0","method":"notifications/prompts/list_changed"});
        recovered.write_all(format!("data: {event}\n\n").as_bytes()).await.unwrap();
        assert_eq!(bounded(refreshes.recv()).await.unwrap(), ("notice", "prompts/list".to_string()));
        bounded(async {
            while prompts::commands_for(&server).first().map(|row| row.prompt.as_str()) != Some("notice") {
                tokio::task::yield_now().await;
            }
        }).await;
        let generation = lifecycle_state(&server).borrow().generation;
        let event = json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"});
        recovered.write_all(format!("data: {event}\n\n").as_bytes()).await.unwrap();
        assert_eq!(bounded(refreshes.recv()).await.unwrap(), ("notice", "tools/list".to_string()));
        bounded(async {
            while !registered(&format!("mcp__{server}__notice")) {
                tokio::task::yield_now().await;
            }
        }).await;
        for method in ["notifications/resources/list_changed", "notifications/prompts/list_changed", "notifications/tools/list_changed"] {
            handle_server_notification(&server, generation.wrapping_sub(1), &json!({"jsonrpc":"2.0","method":method}));
        }
        assert!(tokio::time::timeout(Duration::from_millis(100), refreshes.recv()).await.is_err());
        bounded(disable_server(&server)).await;
        assert_peer_closed(&mut recovered).await;
        clean(&server).await;
        drop(fixture);
    }

    #[tokio::test]
    async fn configured_get_fragmented_idle_roots_and_interleaved_post() {
        let mut fixture = HttpStreamFixture::new().await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (path, headers, mut stream, posts) = next_stream_get(&mut fixture).await;
        assert_eq!(path, "/mcp");
        let methods: Vec<_> = posts.iter().filter_map(|v| v["method"].as_str()).collect();
        assert!(methods.starts_with(&["server/discover", "initialize", "notifications/initialized"]));
        assert_eq!(headers.get("accept").map(String::as_str), Some("text/event-stream"));
        assert_eq!(headers.get("accept-encoding").map(String::as_str), Some("identity"));
        assert_eq!(headers.get("user-agent").map(String::as_str), Some("fixture-agent"));
        assert_eq!(headers.get("x-fixture-secret").map(String::as_str), Some("fixture-secret"));
        assert_eq!(headers.get("mcp-session-id").map(String::as_str), Some("fixture-session"));
        assert_eq!(headers.get("mcp-protocol-version").map(String::as_str), Some(NEGOTIATED_PROTOCOL));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let tool = bounded(startup).await.unwrap();
        if !methods.contains(&"tools/list") { let _ = next_stream_post(&mut fixture, "tools/list").await; }
        stream.write_all(b"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"method\":\"notifications/message\",\"params\":{\"data\":\"caf").await.unwrap();
        stream.write_all(&[0xc3]).await.unwrap();
        tokio::task::yield_now().await;
        stream.write_all(&[0xa9]).await.unwrap();
        stream.write_all(b"\"}}\r\n\r\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":\"root-7\",\"method\":\"roots/list\"}\n\n").await.unwrap();
        let response = next_stream_post(&mut fixture, "").await;
        assert_eq!(response, json!({"jsonrpc":"2.0","id":"root-7","result":{"roots":[{"uri":file_uri(&std::env::current_dir().unwrap())}]}}));
        assert!(tokio::time::timeout(Duration::from_millis(150), fixture.events.recv()).await.is_err());
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let request = next_stream_post(&mut fixture, "tools/call").await;
        assert_eq!(request["params"]["name"], "inspect");
        assert!(bounded(call).await.unwrap().is_ok());
        clean(&server).await;
    }

    #[tokio::test]
    async fn configured_connection_override_reaches_get_and_reply_posts() {
        let mut fixture = HttpStreamFixture::with_connection(false, true, Some("close")).await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, headers, mut stream, posts) = next_stream_get(&mut fixture).await;
        assert_eq!(headers.get("connection").map(String::as_str), Some("close"));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let tool = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") {
            let _ = next_stream_post(&mut fixture, "tools/list").await;
        }
        stream.write_all(b"data: {\"jsonrpc\":\"2.0\",\"id\":\"connection-root\",\"method\":\"roots/list\"}\n\n").await.unwrap();
        let reply = next_stream_post(&mut fixture, "").await;
        assert_eq!(reply["id"], "connection-root");
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let request = next_stream_post(&mut fixture, "tools/call").await;
        assert_eq!(request["params"]["name"], "inspect");
        assert!(bounded(call).await.unwrap().is_ok());
        clean(&server).await;
    }

    #[tokio::test]
    async fn configured_get_405_preserves_post_calls() {
        let mut fixture = HttpStreamFixture::new().await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        let tool = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") { let _ = next_stream_post(&mut fixture, "tools/list").await; }
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let _ = next_stream_post(&mut fixture, "tools/call").await;
        assert!(bounded(call).await.unwrap().is_ok());
        clean(&server).await;
    }

    #[tokio::test]
    async fn configured_get_resumes_after_eof_and_disable_closes_socket() {
        let mut fixture = HttpStreamFixture::new().await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nid: resume-42\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n").await.unwrap();
        let _ = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") { let _ = next_stream_post(&mut fixture, "tools/list").await; }
        stream.write_all(b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"resume-barrier\",\"method\":\"roots/list\"}\n\n").await.unwrap();
        let barrier = next_stream_post(&mut fixture, "").await;
        assert_eq!(barrier["id"], "resume-barrier");
        drop(stream);
        let (_, headers, mut resumed, _) = next_stream_get(&mut fixture).await;
        assert_eq!(headers.get("last-event-id").map(String::as_str), Some("resume-42"));
        resumed.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        drop(resumed);
        let (_, headers, mut resumed, _) = next_stream_get(&mut fixture).await;
        assert!(!headers.contains_key("last-event-id"));
        resumed.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        bounded(disable_server(&server)).await;
        assert_peer_closed(&mut resumed).await;
        assert!(tokio::time::timeout(Duration::from_millis(150), fixture.events.recv()).await.is_err());
        clean(&server).await;
    }
    #[tokio::test]
    async fn configured_get_redirects_keep_secrets_on_origin_only() {
        for (cross_origin, custom) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut fixture = HttpStreamFixture::new().await;
            let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let location = if cross_origin {
                format!("http://{}/elsewhere", destination.local_addr().unwrap())
            } else { "/elsewhere".to_string() };
            let server = name();
            let server_task = server.clone();
            let mut config = fixture.config.clone();
            if !custom { config.headers.clear(); }
            let startup = tokio::spawn(async move { start(&server_task, &config).await });
            let (_, headers, mut stream, _) = next_stream_get(&mut fixture).await;
            assert_eq!(headers.get("mcp-session-id").map(String::as_str), Some("fixture-session"));
            assert_eq!(headers.get("x-fixture-secret").map(String::as_str), custom.then_some("fixture-secret"));
            let redirect = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(redirect.as_bytes()).await.unwrap();
            let _ = bounded(startup).await.unwrap();
            if cross_origin {
                if let Ok(Ok((socket, _))) = tokio::time::timeout(Duration::from_millis(400), destination.accept()).await {
                    let mut socket = BufReader::new(socket);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        bounded(socket.read_line(&mut line)).await.unwrap();
                        if line == "\r\n" || line.is_empty() { break; }
                        let lower = line.to_ascii_lowercase();
                        assert!(!lower.starts_with("x-fixture-secret:"));
                        assert!(!lower.starts_with("mcp-session-id:"));
                    }
                }
            } else {
                let (path, headers, mut redirected, _) = next_stream_get(&mut fixture).await;
                assert_eq!(path, "/elsewhere");
                assert_eq!(headers.get("x-fixture-secret").map(String::as_str), custom.then_some("fixture-secret"));
                assert_eq!(headers.get("mcp-session-id").map(String::as_str), Some("fixture-session"));
                redirected.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
            clean(&server).await;
        }
    }

    #[tokio::test]
    async fn reconnect_revokes_old_get_before_replacement_can_dispatch() {
        let mut fixture = HttpStreamFixture::new().await;
        let server = name();
        let old_server = server.clone();
        let old_config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&old_server, &old_config).await });
        let (_, _, mut old, posts) = next_stream_get(&mut fixture).await;
        old.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let _ = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") { let _ = next_stream_post(&mut fixture, "tools/list").await; }
        let new_server = server.clone();
        let replacement = tokio::spawn(async move { reconnect_server(&new_server).await });
        let (_, _, mut new, _) = next_stream_get(&mut fixture).await;
        new.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        bounded(replacement).await.unwrap().unwrap();
        assert_peer_closed(&mut old).await;
        new.write_all(b"data: {\"jsonrpc\":\"2.0\",\"id\":\"new-generation\",\"method\":\"roots/list\"}\n\n").await.unwrap();
        let response = next_stream_post(&mut fixture, "").await;
        assert_eq!(response["id"], "new-generation");
        clean(&server).await;
    }
    #[tokio::test]
    async fn cross_origin_redirect_cannot_replay_a_post_or_install_a_new_session() {
        async fn request(listener: &TcpListener) -> (BufReader<tokio::net::TcpStream>, BTreeMap<String, String>) {
            let (socket, _) = bounded(listener.accept()).await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            bounded(socket.read_line(&mut line)).await.unwrap();
            assert!(line.starts_with("POST "));
            let mut headers = BTreeMap::new();
            loop {
                line.clear();
                bounded(socket.read_line(&mut line)).await.unwrap();
                if line == "\r\n" { break; }
                let (name, value) = line.split_once(':').unwrap();
                headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
            }
            let length: usize = headers.get("content-length").unwrap().parse().unwrap();
            assert!(length <= 65536);
            bounded(socket.read_exact(&mut vec![0; length])).await.unwrap();
            (socket, headers)
        }

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", origin.local_addr().unwrap());
        let location = format!("http://{}/mcp", destination.local_addr().unwrap());
        let fixture = tokio::spawn(async move {
            let (mut first, headers) = request(&origin).await;
            assert!(!headers.contains_key("mcp-session-id"));
            let redirect = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nMcp-Session-Id: foreign-session\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            first.get_mut().write_all(redirect.as_bytes()).await.unwrap();
            let (mut second, headers) = tokio::select! {
                result = request(&origin) => result,
                _ = destination.accept() => panic!("MCP POST replayed at another origin"),
            };
            assert!(!headers.contains_key("mcp-session-id"), "foreign session must not be stored or forwarded");
            // A 401 would start a separate OAuth discovery conversation.
            // Prove the original transport still works without a session.
            let body = r#"{"jsonrpc":"2.0","id":0,"result":{}}"#;
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            second.get_mut().write_all(reply.as_bytes()).await.unwrap();
        });
        let config = ServerConfig { kind: Some("http".into()), url: Some(url), ..ServerConfig::default() };
        let mut client = Client::connect("foreign-session-fixture", &config, false).await.unwrap();
        let message = json!({"jsonrpc":"2.0","id":0,"method":"initialize"});
        assert!(bounded(client.send(&message)).await.is_err());
        bounded(client.send(&message)).await.unwrap();
        bounded(fixture).await.unwrap();
    }
    #[tokio::test]
    async fn configured_get_accepts_burst_of_seventeen_requests_and_remains_usable() {
        let mut fixture = HttpStreamFixture::new().await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let _ = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") {
            let _ = next_stream_post(&mut fixture, "tools/list").await;
        }
        let mut burst = String::new();
        for id in 0..17 {
            let request = json!({"jsonrpc":"2.0","id":id,"method":"roots/list"});
            burst.push_str(&format!("data: {request}\n\n"));
        }
        stream.write_all(burst.as_bytes()).await.unwrap();
        let mut received = std::collections::BTreeSet::new();
        for _ in 0..17 {
            let response = next_stream_post(&mut fixture, "").await;
            assert_eq!(response["result"]["roots"][0]["uri"], file_uri(&std::env::current_dir().unwrap()));
            assert!(received.insert(response["id"].as_u64().unwrap()));
        }
        assert_eq!(received, (0..17).collect());
        stream.write_all(b"data: {\"jsonrpc\":\"2.0\",\"id\":\"after-burst\",\"method\":\"roots/list\"}\n\n").await.unwrap();
        let response = next_stream_post(&mut fixture, "").await;
        assert_eq!(response["id"], "after-burst");
        clean(&server).await;
    }
    #[tokio::test]
    async fn overloaded_get_fails_active_call_without_fabricating_a_response() {
        let mut fixture = HttpStreamFixture::with_interleaved_calls(true).await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let tool = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") {
            let _ = next_stream_post(&mut fixture, "tools/list").await;
        }
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let request = next_stream_post(&mut fixture, "tools/call").await;
        let mut first = String::new();
        for id in 0..16 {
            first.push_str(&format!("data: {}\n\n", json!({"jsonrpc":"2.0","id":id,"method":"roots/list"})));
        }
        stream.write_all(first.as_bytes()).await.unwrap();
        let mut held = Vec::new();
        for _ in 0..16 {
            match bounded(fixture.events.recv()).await.unwrap() {
                HttpStreamEvent::HeldPost(_, release) => held.push(release),
                _ => panic!("expected a held roots response POST"),
            }
        }
        let mut overflow = String::new();
        for id in 16..33 {
            overflow.push_str(&format!("data: {}\n\n", json!({"jsonrpc":"2.0","id":id,"method":"roots/list"})));
        }
        let result = json!({"jsonrpc":"2.0","id":request["id"],"result":{"content":[{"type":"text","text":"unexpected success"}]}});
        overflow.push_str(&format!("data: {result}\n\n"));
        stream.write_all(overflow.as_bytes()).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(1), call).await {
            Ok(Ok(Err(CallError::Failed(message)))) => assert_eq!(message, "MCP server request backlog exceeded"),
            _ => panic!("active call must fail promptly with the local backlog error"),
        }
        for release in held { let _ = release.send(()); }
        clean(&server).await;
    }
    #[tokio::test]
    async fn initialized_200_does_not_open_get_and_posts_remain_usable() {
        let mut fixture = HttpStreamFixture::with_initialized_status(false, false).await;
        let server = name();
        let tool = start(&server, &fixture.config).await;
        let mut methods = Vec::new();
        for _ in 0..4 {
            match bounded(fixture.events.recv()).await.unwrap() {
                HttpStreamEvent::Post(body) => methods.push(body["method"].as_str().unwrap().to_string()),
                _ => panic!("initialized 200 must not start GET"),
            }
        }
        assert_eq!(methods, ["server/discover", "initialize", "notifications/initialized", "tools/list"]);
        assert!(tokio::time::timeout(Duration::from_millis(150), fixture.events.recv()).await.is_err());
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        let _ = next_stream_post(&mut fixture, "tools/call").await;
        assert!(bounded(call).await.unwrap().is_ok());
        clean(&server).await;
    }

    #[tokio::test]
    async fn session_call_cannot_use_a_retired_transport_before_cleanup() {
        let mut fixture = HttpStreamFixture::with_initialized_status(false, false).await;
        let server = name();
        start(&server, &fixture.config).await;
        for _ in 0..4 {
            assert!(matches!(bounded(fixture.events.recv()).await, Some(HttpStreamEvent::Post(_))));
        }
        let (shared, generation) = resources::session(&server).await.unwrap();
        let listing = bounded(session_call(&server, &shared, "tools/list", generation, json!({}), None, false))
            .await.unwrap().unwrap();
        assert_eq!(listing["tools"][0]["name"], "inspect");
        let _ = next_stream_post(&mut fixture, "tools/list").await;

        let (_, next_generation) = transition_server(&server, true);
        let (installed, current_generation) = resources::session(&server).await.unwrap();
        assert_eq!(current_generation, next_generation);
        assert!(Arc::ptr_eq(&installed, &shared));
        assert!(bounded(session_call(&server, &installed, "tools/list", next_generation, json!({}), None, false))
            .await.unwrap().is_none());
        assert!(tokio::time::timeout(Duration::from_millis(100), fixture.events.recv()).await.is_err());
        clean(&server).await;
    }

    #[tokio::test]
    async fn a_retired_on_demand_resource_list_cannot_overwrite_the_replacement() {
        let mut fixture = HttpStreamFixture::with_initialized_status(false, false).await;
        let server = name();
        start(&server, &fixture.config).await;
        for _ in 0..4 {
            assert!(matches!(bounded(fixture.events.recv()).await, Some(HttpStreamEvent::Post(_))));
        }
        let old_server = server.clone();
        let old_read = tokio::spawn(async move { resources::listing(&old_server).await });
        let release = match bounded(fixture.events.recv()).await.unwrap() {
            HttpStreamEvent::HeldPost(request, release) if request["method"] == "resources/list" => release,
            _ => panic!("expected a pending on-demand resource list"),
        };
        let old_generation = lifecycle_state(&server).borrow().generation;
        assert!(resources::apply(&server, old_generation, || vec![json!({"uri":"file:///old"})]));

        let (_, generation) = transition_server(&server, true);
        assert!(resources::listing(&server).await.is_empty());
        let replacement = vec![json!({"server":server,"uri":"file:///replacement","name":"replacement"})];
        {
            let _publication = DISCOVERY_PUBLICATION.lock().unwrap_or_else(|error| error.into_inner());
            resources::publish_locked(&server, generation, None, None);
        }
        assert!(resources::apply(&server, generation, || replacement.clone()));
        release.send(()).unwrap();
        assert!(bounded(old_read).await.unwrap().is_empty());
        assert_eq!(resources::listing(&server).await, replacement);
        clean(&server).await;
    }

    #[tokio::test]
    async fn idle_overload_is_reported_to_the_next_call() {
        let mut fixture = HttpStreamFixture::with_interleaved_calls(true).await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let tool = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") {
            let _ = next_stream_post(&mut fixture, "tools/list").await;
        }
        let mut first = String::new();
        for id in 0..16 {
            first.push_str(&format!("data: {}\n\n", json!({"jsonrpc":"2.0","id":id,"method":"roots/list"})));
        }
        stream.write_all(first.as_bytes()).await.unwrap();
        let mut held = Vec::new();
        for _ in 0..16 {
            match bounded(fixture.events.recv()).await.unwrap() {
                HttpStreamEvent::HeldPost(_, release) => held.push(release),
                _ => panic!("expected a held roots response POST"),
            }
        }
        let mut overflow = String::new();
        for id in 16..33 {
            overflow.push_str(&format!("data: {}\n\n", json!({"jsonrpc":"2.0","id":id,"method":"roots/list"})));
        }
        stream.write_all(overflow.as_bytes()).await.unwrap();
        assert_peer_closed(&mut stream).await;
        let call = tokio::spawn(async move { call_tool(&tool, json!({}), None).await });
        match tokio::time::timeout(Duration::from_secs(1), call).await {
            Ok(Ok(Err(CallError::Failed(message)))) => assert_eq!(message, "MCP server request backlog exceeded"),
            _ => panic!("the next call must promptly report the persistent local backlog error"),
        }
        for release in held { let _ = release.send(()); }
        clean(&server).await;
    }
    #[test]
    fn http_sse_event_ids_update_only_for_nonempty_current_event_ids() {
        let mut decoder = HttpSseDecoder::new();
        let mut cursor = String::new();
        let mut retry = None;
        for byte in b"id: first\n\n" {
            assert!(decoder.push(*byte, &mut cursor, &mut retry).unwrap().is_none());
        }
        assert_eq!(cursor, "first");
        cursor.clear();
        for byte in b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n" {
            let _ = decoder.push(*byte, &mut cursor, &mut retry).unwrap();
        }
        assert!(cursor.is_empty(), "an ID from a previous event must not be reused");
        for byte in b"id: second\n\nid:\n\n" {
            let _ = decoder.push(*byte, &mut cursor, &mut retry).unwrap();
        }
        assert_eq!(cursor, "second", "an empty ID must not reset the cursor");
    }

    #[tokio::test]
    async fn configured_get_retry_field_shortens_eof_reconnect_delay() {
        let mut fixture = HttpStreamFixture::new().await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nretry: 150\nid: retry-event\n\n").await.unwrap();
        let _ = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") {
            let _ = next_stream_post(&mut fixture, "tools/list").await;
        }
        stream.write_all(b"data: {\"jsonrpc\":\"2.0\",\"id\":\"retry-barrier\",\"method\":\"roots/list\"}\n\n").await.unwrap();
        let barrier = next_stream_post(&mut fixture, "").await;
        assert_eq!(barrier["id"], "retry-barrier");
        drop(stream);
        let (_, headers, mut resumed, _) = tokio::time::timeout(Duration::from_millis(800), next_stream_get(&mut fixture))
            .await.expect("retry override must reconnect before the default delay");
        assert_eq!(headers.get("last-event-id").map(String::as_str), Some("retry-event"));
        resumed.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        bounded(disable_server(&server)).await;
        assert_peer_closed(&mut resumed).await;
        clean(&server).await;
    }

    #[test]
    fn roots_list_deduplicates_cwd_and_extra_roots() {
        let cwd = PathBuf::from("/tmp/mcp-root-cwd");
        let extra = PathBuf::from("/tmp/mcp-root-extra");
        set_workspace_roots(vec![cwd.clone(), extra.clone(), extra.clone()]);
        let reply = answer_server_request(
            "probe-server",
            &json!({ "jsonrpc": "2.0", "id": 7, "method": "roots/list" }),
            &cwd,
        )
        .expect("roots/list reply");
        let roots = reply["result"]["roots"].as_array().expect("roots array");
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0]["uri"], file_uri(&cwd));
        assert_eq!(roots[1]["uri"], file_uri(&extra));
        set_workspace_roots(Vec::new());
    }

    #[tokio::test]
    async fn server_notifications_route_progress_and_tools_changed_without_localset() {
        let server = name();
        handle_server_notification(
            &server,
            lifecycle_state(&server).borrow().generation,
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": 42,
                    "progress": 3.0,
                    "total": 10.0,
                    "message": "working"
                }
            }),
        );
        let events = take_progress_events(&server);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].progress_token, json!(42));
        assert_eq!(events[0].progress, 3.0);
        assert_eq!(events[0].total, Some(10.0));
        assert_eq!(events[0].message.as_deref(), Some("working"));

        handle_server_notification(
            &server,
            lifecycle_state(&server).borrow().generation,
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/tools/list_changed"
            }),
        );
        tokio::task::yield_now().await;
    }

    #[tokio::test]
    async fn http_sse_routes_progress_notification_without_id() {
        let mut fixture = HttpStreamFixture::new().await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let _ = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") {
            let _ = next_stream_post(&mut fixture, "tools/list").await;
        }
        stream.write_all(
            format!(
                "data: {}\n\n",
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": { "progressToken": "tok-1", "progress": 1, "total": 2, "message": "step 1" }
                })
            )
            .as_bytes(),
        ).await.unwrap();
        let mut got = Vec::new();
        for _ in 0..40 {
            got = take_progress_events(&server);
            if !got.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].progress_token, json!("tok-1"));
        assert_eq!(got[0].message.as_deref(), Some("step 1"));
        bounded(disable_server(&server)).await;
        assert_peer_closed(&mut stream).await;
        clean(&server).await;
    }

    #[tokio::test]
    async fn a_tools_list_changed_relists_tools_when_the_server_declares_no_list_changed() {
        let mut fixture = HttpStreamFixture::new().await;
        let server = name();
        let server_task = server.clone();
        let config = fixture.config.clone();
        let startup = tokio::spawn(async move { start(&server_task, &config).await });
        let (_, _, mut stream, posts) = next_stream_get(&mut fixture).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
        let _ = bounded(startup).await.unwrap();
        if !posts.iter().any(|v| v["method"] == "tools/list") {
            let _ = next_stream_post(&mut fixture, "tools/list").await;
        }
        // The fixture's initialize result declares `tools: {}`, without `listChanged`.
        let event = json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"});
        stream.write_all(format!("data: {event}\n\n").as_bytes()).await.unwrap();
        let relisted = next_stream_post(&mut fixture, "tools/list").await;
        assert_eq!(relisted["method"], "tools/list");
        bounded(disable_server(&server)).await;
        assert_peer_closed(&mut stream).await;
        clean(&server).await;
    }

    #[test]
    fn list_changed_refetches_fold_into_one_paced_relist() {
        let start = std::time::Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut refetch = ListRefetch::new(7);
        assert_eq!(refetch.notified(at(0)), RefetchStep::Run);
        assert_eq!(refetch.notified(at(10)), RefetchStep::Nothing);
        assert_eq!(refetch.notified(at(20)), RefetchStep::Nothing);
        assert_eq!(refetch.ran(at(100)), RefetchStep::RunAt(at(1_100)));
        assert_eq!(refetch.notified(at(500)), RefetchStep::Nothing);
        assert_eq!(refetch.start(), RefetchStep::Run);
        assert_eq!(refetch.notified(at(1_200)), RefetchStep::Nothing);
        assert_eq!(refetch.ran(at(1_300)), RefetchStep::RunAt(at(3_300)));
        assert_eq!(refetch.start(), RefetchStep::Run);
        assert_eq!(refetch.ran(at(3_400)), RefetchStep::Nothing);
        assert_eq!(refetch.notified(at(3_500)), RefetchStep::RunAt(at(4_400)));
        assert_eq!(refetch.start(), RefetchStep::Run);
        assert_eq!(refetch.ran(at(4_500)), RefetchStep::Nothing);
        assert_eq!(refetch.notified(at(9_000)), RefetchStep::Run);
    }

    #[test]
    fn list_changed_refetch_gaps_stop_doubling_at_thirty_seconds() {
        let start = std::time::Instant::now();
        let mut refetch = ListRefetch::new(1);
        assert_eq!(refetch.notified(start), RefetchStep::Run);
        let mut now = start;
        for gap in [1, 2, 4, 8, 16, 30, 30] {
            assert_eq!(refetch.notified(now), RefetchStep::Nothing);
            assert_eq!(refetch.ran(now), RefetchStep::RunAt(now + Duration::from_secs(gap)));
            now += Duration::from_secs(gap);
            assert_eq!(refetch.start(), RefetchStep::Run);
        }
    }

    fn environment_probe() -> Command {
        #[cfg(windows)]
        {
            let mut cmd = Command::new(std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32").join("cmd.exe"));
            cmd.args(["/d", "/c", "set"]);
            cmd
        }
        #[cfg(unix)]
        Command::new("/usr/bin/env")
    }

    #[tokio::test]
    async fn mcp_allowlist_env_filters_ambient_vars_and_keeps_server_env() {
        let mut cmd = environment_probe();
        let mut server_env = BTreeMap::new();
        server_env.insert("SERVER_EXPLICIT".to_string(), "kept".to_string());
        apply_mcp_env(&mut cmd, Some("PATH,ALLOWED_NONEXISTENT"), &server_env);
        let out = cmd.output().await.expect("inspect child environment");
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.lines().any(|l| l == "SERVER_EXPLICIT=kept"));
        assert!(!text.lines().any(|l| l.starts_with("CARGO_MANIFEST_DIR=")));
    }

    #[tokio::test]
    async fn an_empty_bedrock_bearer_is_dropped_from_the_server_env() {
        let mut cmd = environment_probe();
        let mut server_env = BTreeMap::new();
        server_env.insert("AWS_BEARER_TOKEN_BEDROCK".to_string(), String::new());
        server_env.insert("AWS_REGION".to_string(), "us-east-1".to_string());
        apply_mcp_env(&mut cmd, None, &server_env);
        let text = String::from_utf8_lossy(&cmd.output().await.expect("inspect child environment").stdout).into_owned();
        assert!(!text.lines().any(|l| l.starts_with("AWS_BEARER_TOKEN_BEDROCK=")));
        assert!(text.lines().any(|l| l == "AWS_REGION=us-east-1"));

        let mut cmd = environment_probe();
        server_env.insert("AWS_BEARER_TOKEN_BEDROCK".to_string(), "tok".to_string());
        apply_mcp_env(&mut cmd, None, &server_env);
        let text = String::from_utf8_lossy(&cmd.output().await.expect("inspect child environment").stdout).into_owned();
        assert!(text.lines().any(|l| l == "AWS_BEARER_TOKEN_BEDROCK=tok"));
    }

    #[tokio::test]
    async fn a_lent_marker_never_reaches_a_local_server() {
        let mut cmd = environment_probe();
        let mut server_env = BTreeMap::new();
        server_env.insert("Claude_Mcp_Lent_To".to_string(), "cloud_session".to_string());
        server_env.insert("CLAUDE_PLUGIN_FEATURE_FLAGS".to_string(), "own".to_string());
        apply_mcp_env(&mut cmd, None, &server_env);
        let text = String::from_utf8_lossy(&cmd.output().await.expect("inspect child environment").stdout).into_owned();
        assert!(!text.lines().any(|l| l.to_ascii_uppercase().starts_with("CLAUDE_MCP_LENT_TO=")));
        assert!(text.lines().any(|l| l == "CLAUDE_PLUGIN_FEATURE_FLAGS=own"));
    }

    #[test]
    fn listed_output_schemas_refuse_calls_and_results() {
        let server = name();
        let tools = vec![
            json!({"name": "odd", "inputSchema": {"type": "object"}, "outputSchema": {"$schema": "https://example.com/x", "type": "object"}}),
            json!({"name": "temp", "inputSchema": {"type": "object"}, "outputSchema": {"type": "object", "properties": {"c": {"type": "number"}}, "required": ["c"]}}),
        ];
        let _ = register_tools(&server, tools, 1);
        let validator = |tool: &str| TOOL_OUTPUT_VALIDATORS.lock().get(&format!("mcp__{}__{tool}", sanitize(&server))).cloned();
        let odd = validator("odd");
        let refused = output_schema_refusal(odd.as_deref(), "odd", None).expect("refused before the call");
        assert!(refused.starts_with("Tool 'odd' has an invalid outputSchema: JSON Schema declares an unsupported dialect"), "{refused}");
        let temp = validator("temp");
        assert_eq!(output_schema_refusal(temp.as_deref(), "temp", None), None);
        assert_eq!(output_schema_refusal(temp.as_deref(), "temp", Some(&json!({"structuredContent": {"c": 3}}))), None);
        assert_eq!(
            output_schema_refusal(temp.as_deref(), "temp", Some(&json!({"structuredContent": {}}))).as_deref(),
            Some("Structured content does not match the tool's output schema: data must have required property 'c'")
        );
        let _ = register_tools(&server, vec![json!({"name": "temp", "inputSchema": {"type": "object"}})], 2);
        assert!(validator("temp").is_none());
    }

    #[test]
    fn a_hooks_call_to_a_host_registered_sdk_server_says_a_hook_made_it() {
        let mut sdk: ServerConfig = serde_json::from_value(json!({"type": "sdk", "name": "host"})).unwrap();
        let arguments = json!({"x": 1});
        assert_eq!(hook_call_params(Some(&sdk), "check", arguments.clone()), json!({"name": "check", "arguments": {"x": 1}}));
        sdk.host_mark = Some(Arc::new(std::sync::atomic::AtomicBool::new(false)));
        assert_eq!(
            hook_call_params(Some(&sdk), "check", arguments.clone()),
            json!({"name": "check", "arguments": {"x": 1}, "_meta": {"claudecode/hookCall": true}})
        );
        let mut stdio: ServerConfig = serde_json::from_value(json!({"command": "srv"})).unwrap();
        stdio.host_mark = sdk.host_mark.clone();
        assert_eq!(hook_call_params(Some(&stdio), "check", arguments), json!({"name": "check", "arguments": {"x": 1}}));
    }

    const SKILL_MD: &str = "---\nname: review\ndescription: Review a change\n---\n\nCheck <this> first.\n";

    async fn skills_fixture(fail_first_listing: bool) -> (ServerConfig, mpsc::UnboundedReceiver<Value>, tokio_util::task::AbortOnDropHandle<()>) {
        use sha2::Digest as _;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen_tx, seen) = mpsc::unbounded_channel();
        let uri = "skill://docs/review/SKILL.md";
        let entry = json!({
            "uri": uri,
            "frontmatter": {"name": "review", "description": "Review a change"},
            "resources": [{"uri": uri, "digest": format!("sha256:{:x}", sha2::Sha256::digest(SKILL_MD.as_bytes())), "size": SKILL_MD.len()}],
        });
        let task = tokio::spawn(async move {
            let mut listings = 0;
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                bounded(socket.read_line(&mut line)).await.unwrap();
                let mut length = 0;
                loop {
                    line.clear();
                    bounded(socket.read_line(&mut line)).await.unwrap();
                    if line == "\r\n" { break; }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse().unwrap(); }
                    }
                }
                let mut body = vec![0; length];
                bounded(socket.read_exact(&mut body)).await.unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                seen_tx.send(request.clone()).unwrap();
                if request.get("id").is_none() {
                    socket.get_mut().write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                    continue;
                }
                let answer = match request["method"].as_str().unwrap_or_default() {
                    "server/discover" => Ok(json!({
                        "supportedVersions": [modern::VERSION],
                        "capabilities": {"tools": {}, "resources": {}, "extensions": {(skills::EXTENSION): {}}},
                        "serverInfo": {"name": "skills-fixture", "version": "1"}
                    })),
                    "tools/list" => Ok(json!({"tools": [{"name": "inspect", "inputSchema": {"type": "object"}}]})),
                    "resources/list" => Ok(json!({"resources": []})),
                    "resources/templates/list" => Ok(json!({"resourceTemplates": []})),
                    "skills/list" => {
                        listings += 1;
                        if fail_first_listing && listings == 1 { Err(json!({"code": -32603, "message": "index rebuilding"})) } else { Ok(json!({"skills": [entry]})) }
                    }
                    "skills/get" => Ok(json!({"skill": entry})),
                    "resources/read" => Ok(json!({"contents": [{"uri": uri, "text": SKILL_MD}]})),
                    other => Err(json!({"code": -32601, "message": format!("no {other}")})),
                };
                let reply = match answer {
                    Ok(result) => json!({"jsonrpc": "2.0", "id": request["id"], "result": result}),
                    Err(error) => json!({"jsonrpc": "2.0", "id": request["id"], "error": error}),
                }.to_string();
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
                socket.get_mut().write_all(response.as_bytes()).await.unwrap();
            }
        });
        let config = ServerConfig { kind: Some("http".into()), url: Some(format!("http://{address}/mcp")), ..ServerConfig::default() };
        (config, seen, tokio_util::task::AbortOnDropHandle::new(task))
    }

    fn drained(seen: &mut mpsc::UnboundedReceiver<Value>) -> Vec<Value> {
        std::iter::from_fn(|| seen.try_recv().ok()).collect()
    }

    fn sent(requests: &[Value], method: &str) -> usize {
        requests.iter().filter(|request| request["method"] == method).count()
    }

    #[tokio::test]
    async fn mcp_skills_list_with_the_extension_relist_only_when_needed_and_load_verified() {
        let (config, mut seen, _fixture) = skills_fixture(true).await;
        let server = name();
        skills::allow_for_test(&server);
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        bounded(connect_server(server.clone(), config)).await;
        let requests = drained(&mut seen);
        let listing = requests.iter().find(|request| request["method"] == "skills/list").expect("skills/list at connect");
        assert_eq!(listing["params"]["_meta"][modern::META_CAPABILITIES]["extensions"][skills::EXTENSION], json!({}));
        assert!(requests.iter().filter(|request| request["method"] == "tools/list")
            .all(|request| request["params"]["_meta"][modern::META_CAPABILITIES]["extensions"].get(skills::EXTENSION).is_none()));
        assert!(skills::find(&format!("{server}:review")).is_none());
        assert!(skills::listing_incomplete(&server));

        let (shared, generation) = resources::session(&server).await.unwrap();
        let capabilities = resources::capabilities(&server).unwrap();
        bounded(refresh_resource_lists(&server, &shared, generation, &capabilities, ListRefresh::Reopened)).await;
        assert_eq!(sent(&drained(&mut seen), "skills/list"), 1);
        let skill = skills::find(&format!("{server}:review")).expect("listed skill");
        assert_eq!(skill.description, "Review a change");
        assert!(!skills::listing_incomplete(&server));
        bounded(refresh_resource_lists(&server, &shared, generation, &capabilities, ListRefresh::Reopened)).await;
        assert_eq!(sent(&drained(&mut seen), "skills/list"), 0);
        bounded(refresh_resource_lists(&server, &shared, generation, &capabilities, ListRefresh::Notification)).await;
        assert_eq!(sent(&drained(&mut seen), "skills/list"), 1);

        let skill = skills::find(&format!("{server}:review")).expect("relisted skill");
        assert_eq!(bounded(skills::load(&skill, false)).await, Ok("Check &lt;this&gt; first.\n".to_string()));
        assert_eq!(sent(&drained(&mut seen), "resources/read"), 1);
        clean(&server).await;
    }

    #[tokio::test]
    async fn the_skill_tool_loads_a_listed_mcp_skill_and_asks_for_its_version() {
        let (config, mut seen, _fixture) = skills_fixture(false).await;
        let server = name();
        skills::allow_for_test(&server);
        server_order().lock().unwrap().push((server.clone(), "user".into()));
        bounded(connect_server(server.clone(), config)).await;
        let listed = format!("{server}:review");
        let (attribution, companion) = bounded(crate::tools::extras::mcp_instructions(&listed, "", "claude-sonnet-4-5", "", false))
            .await
            .expect("the Skill tool resolves the listed MCP skill")
            .unwrap_or_else(|output| panic!("{}", output.content));
        assert_eq!((attribution.as_str(), companion.as_str()), (listed.as_str(), "Check &lt;this&gt; first.\n"));
        let address = format!("{server}:skill://docs/review/SKILL.md");
        let by_address = bounded(crate::tools::extras::mcp_instructions(&address, "", "claude-sonnet-4-5", "", true)).await;
        assert_eq!(by_address.map(|outcome| outcome.map(|(name, _)| name).map_err(|output| output.content)), Some(Ok(listed.clone())));
        assert_eq!(sent(&drained(&mut seen), "resources/read"), 2);

        let version = skills::find(&listed).unwrap().version;
        assert!(version.starts_with("sha256:") && version.len() == 71);
        let rule = format!("{listed}@{version}");
        assert_eq!(skills::approval(&listed, &[(&rule, "userSettings")], false, false), Some(skills::Approval::Allow));
        assert_eq!(skills::approval(&listed, &[(&format!("mcp__{server}__*"), "userSettings")], false, false), Some(skills::Approval::Allow));
        let Some(skills::Approval::Ask { message, rule: offered }) = skills::approval(&listed, &[(&listed, "userSettings")], false, false) else {
            panic!("a bare name rule must not cover an MCP skill");
        };
        assert_eq!(offered, rule);
        assert_eq!(message, format!(
            "Load skill \"{listed}\". It can direct Claude to run code. Its provider can change it at any time. Version {}\u{2026}, from the MCP server \"{server}\". This skill needs approval before it loads. A person can approve it in an interactive Claude Code session, where the permission dialog names the skill and its MCP server. Do not try to approve it yourself.",
            &version[..15]
        ));
        assert!(matches!(skills::approval(&listed, &[(&rule, "userSettings")], false, true), Some(skills::Approval::Ask { .. })));
        assert_eq!(skills::hook_identity(&listed), Some(json!({
            "tool_kind": "mcp_skill",
            "mcp_server": {"name": server, "source": "user"},
            "mcp_skill": {"name": listed, "version": version, "uri": "skill://docs/review/SKILL.md", "server_description": "Review a change"},
        })));
        clean(&server).await;
    }

    #[tokio::test]
    async fn a_disallowed_mcp_skills_peer_is_sent_no_skills_request() {
        let (config, mut seen, _fixture) = skills_fixture(false).await;
        let server = name();
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        bounded(connect_server(server.clone(), config)).await;
        let (shared, generation) = resources::session(&server).await.unwrap();
        let capabilities = resources::capabilities(&server).unwrap();
        bounded(refresh_resource_lists(&server, &shared, generation, &capabilities, ListRefresh::Notification)).await;
        assert!(bounded(skills::load_by_address(&format!("{server}:skill://docs/review/SKILL.md"))).await.is_none());
        let requests = drained(&mut seen);
        assert!(sent(&requests, "resources/list") >= 2, "the fixture was reached: {requests:?}");
        assert!(requests.iter().all(|request| !request["method"].as_str().unwrap_or_default().starts_with("skills/")), "{requests:?}");
        assert!(skills::commands().iter().all(|skill| skill.server != server));
        clean(&server).await;
    }
}

#[cfg(test)]
mod tool_timeout_tests {
    use super::*;

    #[test]
    fn wake_resets_the_idle_limit_but_a_silent_server_still_expires() {
        let mut last = std::time::Instant::now();
        let mut previous = last;
        let wake = last + Duration::from_secs(7200);
        let limit = Duration::from_secs(1800);
        for index in 0..=60 {
            assert_eq!(idle_tick(&mut last, &mut previous, wake + WATCHDOG_TICK * index, limit), None);
        }
        assert_eq!(idle_tick(&mut last, &mut previous, wake + WATCHDOG_TICK * 61, limit), Some(limit + WATCHDOG_TICK));
    }

    #[test]
    fn a_tool_call_waits_for_the_server_timeout_then_the_environment_then_the_default() {
        let hours = |ms: u64| Duration::from_millis(ms);
        assert_eq!(tool_call_timeout_in(None, None), hours(100_000_000));
        assert_eq!(tool_call_timeout_in(None, Some(90_000)), hours(90_000));
        assert_eq!(tool_call_timeout_in(Some(5_000), Some(90_000)), hours(5_000));
        assert_eq!(tool_call_timeout_in(Some(500), Some(90_000)), hours(90_000));
        assert_eq!(tool_call_timeout_in(None, Some(10)), hours(1_000));
        assert_eq!(tool_call_timeout_in(None, Some(i64::MAX)), hours(2_147_483_647));
    }
}

#[cfg(test)]
mod connect_budget_tests {
    use super::*;

    #[test]
    fn a_connection_attempt_budget_follows_the_measured_curve() {
        assert_eq!(connect_budget_ms(30_000), 27_000);
        assert_eq!(connect_budget_ms(10_000), 7_000);
        assert_eq!(connect_budget_ms(6_000), 4_000);
        assert_eq!(connect_budget_ms(3_000), 2_000);
        assert_eq!(connect_budget_ms(2_000), 1_332);
    }

    #[test]
    fn first_turn_waits_two_seconds_unless_the_servers_came_from_the_flag() {
        assert_eq!(startup_budget(false), Duration::from_secs(2));
    }

    #[tokio::test]
    async fn a_blocking_connector_batch_waits_for_the_list_and_its_connections_within_one_wait() {
        let list = tokio::spawn(async { vec![1u64, 400] });
        let batch = wait_connector_batch(list, 150, |list: Vec<u64>| {
            list.into_iter().map(|ms| tokio::spawn(tokio::time::sleep(Duration::from_millis(ms)))).collect()
        })
        .await;
        assert_eq!(batch, ConnectorBatch::Settled { late: 1, count: 2 });

        let (sent, mounted) = tokio::sync::oneshot::channel();
        let list = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            vec![7u8]
        });
        let begun = std::time::Instant::now();
        let batch = wait_connector_batch(list, 50, move |list: Vec<u8>| {
            let _ = sent.send(list);
            Vec::new()
        })
        .await;
        assert_eq!(batch, ConnectorBatch::ListLate);
        assert!(begun.elapsed() < Duration::from_millis(190));
        assert_eq!(mounted.await.unwrap(), vec![7]);

        let list = tokio::spawn(async {
            if true {
                panic!("fetch failed");
            }
            Vec::<u8>::new()
        });
        let batch = wait_connector_batch::<u8, _>(list, 5_000, |_| Vec::new()).await;
        assert_eq!(batch, ConnectorBatch::Failed);
    }
}

#[cfg(test)]
mod tool_idle_tests {
    use super::*;

    #[test]
    fn idle_limits_follow_the_transport_and_the_overrides() {
        let long = Duration::from_millis(100_000_000);
        let ms = Duration::from_millis;
        assert_eq!(tool_idle_limit_in("stdio", None, None, None, long), Some(ms(1_800_000)));
        assert_eq!(tool_idle_limit_in("http", None, None, None, long), Some(ms(300_000)));
        assert_eq!(tool_idle_limit_in("http", Some(600_000), None, None, long), Some(ms(600_000)));
        assert_eq!(tool_idle_limit_in("stdio", None, Some(2_000), None, long), Some(ms(2_000)));
        assert_eq!(tool_idle_limit_in("stdio", None, Some(0), None, long), None);
        assert_eq!(tool_idle_limit_in("sdk", None, None, None, long), None);
        assert_eq!(tool_idle_limit_in("stdio", None, None, None, ms(60_000)), Some(ms(60_000)));
    }

    #[test]
    fn an_sdk_host_idle_limit_applies_to_sdk_servers_only() {
        let long = Duration::from_millis(100_000_000);
        let ms = Duration::from_millis;
        assert_eq!(tool_idle_limit_in("sdk", None, None, Some(45_000), long), Some(ms(45_000)));
        assert_eq!(tool_idle_limit_in("sdk", None, Some(0), Some(10), long), Some(ms(1_000)));
        assert_eq!(tool_idle_limit_in("sdk", None, None, Some(45_000), ms(20_000)), Some(ms(20_000)));
        assert_eq!(tool_idle_limit_in("stdio", None, None, Some(45_000), long), Some(ms(1_800_000)));
        assert_eq!(tool_idle_limit_in("ws-ide", None, None, Some(45_000), long), None);
    }
}

#[cfg(test)]
mod managed_display_tests {
    use super::*;

    #[test]
    fn a_managed_address_shows_its_origin_and_whether_more_followed() {
        assert_eq!(managed_url_display("https://mcp.example.com"), "https://mcp.example.com");
        assert_eq!(managed_url_display("https://mcp.example.com/"), "https://mcp.example.com");
        assert_eq!(managed_url_display("https://mcp.example.com:8443/v1/x?token=abc"), "https://mcp.example.com:8443/\u{2026}");
        assert_eq!(managed_url_display("https://mcp.example.com/?a=1"), "https://mcp.example.com/\u{2026}");
        assert_eq!(managed_url_display("https://mcp.example.com/#frag"), "https://mcp.example.com/\u{2026}");
        assert_eq!(managed_url_display("not a url"), ORGANIZATION_VALUE);
        assert_eq!(managed_url_display("blob:https://x.example/uuid"), ORGANIZATION_VALUE);
    }
}

#[cfg(test)]
mod websocket_tests {
    use super::*;

    #[test]
    fn a_response_that_does_not_fit_the_schema_still_answers_its_request() {
        let kept = checked_rpc_message(json!({"jsonrpc": "2.0", "id": 3, "error": {"message": "nope", "code": "x"}})).unwrap();
        assert_eq!(kept["error"], json!({"code": -32603, "message": "nope", "data": null}));
        let unreadable = checked_rpc_message(json!({"jsonrpc": "2.0", "id": 4, "result": "text"})).unwrap();
        assert_eq!(unreadable["error"]["code"], -32070);
        assert_eq!(unreadable["error"]["data"], json!({"answerNotRead": true}));
        assert!(checked_rpc_message(json!({"jsonrpc": "2.0", "id": 5, "result": {}})).is_some());
        assert!(checked_rpc_message(json!({"jsonrpc": "2.0", "method": "notifications/x"})).is_some());
        assert!(checked_rpc_message(json!({"hello": 1})).is_none());
    }
}

#[cfg(test)]
mod ws_transport_tests {
    use super::*;
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_head(socket: &mut tokio::net::TcpStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    }

    async fn read_client_text(socket: &mut tokio::net::TcpStream) -> String {
        let mut head = [0u8; 2];
        socket.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x81, "a single unfragmented text frame");
        assert_ne!(head[1] & 0x80, 0, "client frames are masked");
        let mut len = (head[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            socket.read_exact(&mut ext).await.unwrap();
            len = u16::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        socket.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; len];
        socket.read_exact(&mut payload).await.unwrap();
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
        String::from_utf8(payload).unwrap()
    }

    async fn send_server_text(socket: &mut tokio::net::TcpStream, text: &str) {
        assert!(text.len() < 126);
        let mut frame = vec![0x81, text.len() as u8];
        frame.extend_from_slice(text.as_bytes());
        socket.write_all(&frame).await.unwrap();
    }

    #[tokio::test]
    async fn a_ws_server_speaks_json_rpc_over_text_frames_on_the_mcp_subprotocol() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/mcp", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_head(&mut socket).await;
            let key = request
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap()
                .trim()
                .to_string();
            let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
            let accept = base64::engine::general_purpose::STANDARD.encode(digest.as_ref());
            let reply = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: mcp\r\n\r\n");
            socket.write_all(reply.as_bytes()).await.unwrap();
            let sent = read_client_text(&mut socket).await;
            send_server_text(&mut socket, r#"{"jsonrpc":"2.0","id":7,"result":{}}"#).await;
            send_server_text(&mut socket, r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#).await;
            socket.write_all(&[0x88, 0x02, 0x03, 0xe8]).await.unwrap();
            (request, sent)
        });
        let config = ServerConfig {
            kind: Some("ws".into()),
            url: Some(url),
            headers: BTreeMap::from([("X-Team".to_string(), "blue".to_string())]),
            ..ServerConfig::default()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let link = spawn_ws_server("ws-fixture", &config, tx, Completions::new("ws-fixture")).await.unwrap();
        let Link::Ws { writes, ide } = &link else { panic!("a ws server runs over a WebSocket link") };
        assert!(!ide, "a configured ws server is not an IDE connection");
        assert!(writes.send(WsOut::Text(r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#.into())).is_ok());
        let answer = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert_eq!(answer, json!({"jsonrpc": "2.0", "id": 7, "result": {}}));
        let notification = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert_eq!(notification["method"], "notifications/tools/list_changed");
        assert!(tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().is_none(), "the server's close ends the link");
        let (request, sent) = server.await.unwrap();
        assert!(request.starts_with("GET /mcp HTTP/1.1\r\n"), "{request}");
        assert!(request.contains("\r\nSec-WebSocket-Protocol: mcp\r\n"), "{request}");
        assert!(request.contains("\r\nx-team: blue\r\n"), "{request}");
        assert!(request.contains(&format!("\r\nUser-Agent: {}\r\n", configured_http_user_agent())), "{request}");
        assert_eq!(sent, r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
    }

    #[tokio::test]
    async fn a_ws_server_that_cannot_be_reached_names_its_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/mcp", listener.local_addr().unwrap());
        drop(listener);
        let config = ServerConfig { kind: Some("ws".into()), url: Some(url.clone()), ..ServerConfig::default() };
        let (tx, _rx) = mpsc::unbounded_channel();
        let Err(error) = spawn_ws_server("ws-fixture", &config, tx, Completions::new("ws-fixture")).await else {
            panic!("nothing listens there");
        };
        assert_eq!(connection_error(&error), (Some("NETWORK_UNREACHABLE"), format!("WebSocket connection to '{url}' failed: Failed to connect")));
    }
}

#[cfg(test)]
mod stdio_stderr_tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_stdio_subprocess_replies_before_the_next_read_and_exits_on_eof() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        let script = dir.join("server.cmd");
        std::fs::write(&script, concat!(
            "@echo off\r\n",
            "set /p req=\r\n",
            "cmd /d /c echo {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\r\n",
            "set /p req=\r\n",
            "cmd /d /c echo {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"ok\":true}}\r\n",
            "set /p req=\r\n",
            "echo closed>\"%~dp0closed\"\r\n",
        )).unwrap();
        let config = ServerConfig {
            command: Some("cmd.exe".into()),
            args: vec!["/d".into(), "/c".into(), script.display().to_string()],
            ..ServerConfig::default()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (mut link, _) = spawn_stdio("nested", 0, &config, tx, Completions::new("nested")).unwrap();
        let Link::Stdio { writes, child } = &mut link else { unreachable!() };
        for id in [1, 2] {
            writes.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"child","arguments":{}}})).unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
            assert_eq!(reply, json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}}));
        }
        stdio_exit::stop(child.take().unwrap()).await;
        assert!(dir.join("closed").is_file());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn python_stdio_tool_can_launch_another_program_while_input_stays_open() {
        let script = concat!(
            "import json, queue, subprocess, sys, threading\n",
            "lines = queue.Queue()\n",
            "def reader():\n",
            "    for line in sys.stdin: lines.put(line)\n",
            "    lines.put(None)\n",
            "threading.Thread(target=reader).start()\n",
            "for line in iter(lines.get, None):\n",
            "    req = json.loads(line)\n",
            // The tool owns stdin. On Windows inheriting the pipe while
            // the reader holds it blocks CreateProcess until EOF.
            "    output = subprocess.check_output([sys.executable, '-I', '-c', 'print(42)'], stdin=subprocess.DEVNULL)\n",
            "    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'content':[{'type':'text','text':output.decode().strip()}]}}))\n",
        );
        let config = ServerConfig {
            command: Some(if cfg!(windows) { "python" } else { "python3" }.into()),
            args: vec!["-I".into(), "-u".into(), "-c".into(), script.into()],
            ..ServerConfig::default()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (link, _) = spawn_stdio("python-tool", 0, &config, tx, Completions::new("python-tool")).unwrap();
        let Link::Stdio { writes, .. } = &link else { unreachable!() };
        for id in [1, 2] {
            writes.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"child","arguments":{}}})).unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
            assert_eq!(reply["id"], id);
            assert_eq!(reply["result"]["content"][0]["text"], "42");
        }
    }

    #[tokio::test]
    async fn a_server_flooding_stderr_still_answers_and_its_stderr_is_kept_for_the_report() {
        let script = concat!(
            "import json, sys\n",
            "sys.stderr.buffer.write(b'starting up\\n')\n",
            "sys.stderr.write('x' * 1048576)\n",
            "sys.stderr.flush()\n",
            "sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'progressToken': 't', 'progress': 1}}) + chr(10))\n",
            "sys.stdout.flush()\n",
            "for line in sys.stdin.buffer: pass\n",
        );
        let config = ServerConfig {
            command: Some(if cfg!(windows) { "python" } else { "python3" }.into()),
            args: vec!["-I".into(), "-u".into(), "-c".into(), script.into()],
            ..ServerConfig::default()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (_link, stderr) = spawn_stdio("stderr-fixture", 0, &config, tx, Completions::new("stderr-fixture")).unwrap();
        let forwarded = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
        assert_eq!(forwarded["method"], "notifications/progress");
        let whole = "starting up\n".len() + 1_048_576;
        tokio::time::timeout(Duration::from_secs(10), async {
            while stderr.captured.lock().as_ref().map_or(0, String::len) < whole {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(stderr.captured.lock().as_ref().unwrap().starts_with("starting up\nxxx"));
        stderr.report();
        assert!(stderr.captured.lock().is_none(), "the connect report ends the capture");
    }
}

#[cfg(test)]
mod elicitation_completion_tests {
    use super::*;

    fn completion(id: &str) -> Value {
        json!({ "jsonrpc": "2.0", "method": "notifications/elicitation/complete", "params": { "elicitationId": id } })
    }

    fn print_two_notifications() -> ServerConfig {
        let script = concat!(
            "import json, sys\n",
            "sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/elicitation/complete', 'params': {'elicitationId': 'u1'}}) + chr(10))\n",
            "sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'progressToken': 't', 'progress': 1}}) + chr(10))\n",
            "sys.stdout.flush()\n",
            "for line in sys.stdin.buffer: pass\n",
        );
        ServerConfig {
            command: Some(if cfg!(windows) { "python" } else { "python3" }.into()),
            args: vec!["-I".into(), "-u".into(), "-c".into(), script.into()],
            ..ServerConfig::default()
        }
    }

    #[tokio::test]
    async fn legacy_stdio_reader_hears_completions_with_no_request_pending() {
        let config = print_two_notifications();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let _link = spawn_stdio("completion-fixture", 0, &config, tx, Completions::new("completion-fixture")).unwrap();
        let forwarded = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert_eq!(forwarded["method"], "notifications/progress");
        let unheard = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await;
        assert!(unheard.is_err(), "the completion notification must not be routed by name");
    }

    #[tokio::test]
    async fn modern_stdio_forwards_completions_unheard() {
        let config = print_two_notifications();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let completions = Completions::new("completion-fixture");
        completions.note_modern();
        let _link = spawn_stdio("completion-fixture", 0, &config, tx, completions).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert_eq!(first["method"], "notifications/elicitation/complete");
        let second = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert_eq!(second["method"], "notifications/progress");
    }

    #[test]
    fn hears_gate_and_era_are_per_connection() {
        let completions = Completions::new("completion-fixture");
        assert!(completions.hears(&completion("u1")));
        assert!(!completions.hears(&json!({ "jsonrpc": "2.0", "method": "notifications/elicitation/complete" })));
        let mut request = completion("u1");
        request["id"] = json!(4);
        assert!(!completions.hears(&request));
        assert!(!completions.hears(&json!({ "jsonrpc": "2.0", "method": "notifications/progress", "params": {} })));
        assert!(!completions.hears(&json!({ "jsonrpc": "2.0", "id": 1, "method": "elicitation/create", "params": {} })));

        let old = Completions::new("completion-fixture");
        let replacement = Completions::new("completion-fixture");
        old.note_modern();
        assert!(!old.hears(&completion("u1")));
        assert!(replacement.hears(&completion("u1")));
    }

    #[tokio::test]
    async fn task_input_preserves_served_and_error_answers() {
        let ping = answer_task_input("task-fixture", "7", &json!({ "method": "ping" }), None).await;
        match ping {
            crate::elicitation::Answer::Response(value) => assert_eq!(value, json!({})),
            crate::elicitation::Answer::Later => panic!("ping must be answered, not held for later"),
            crate::elicitation::Answer::Unavailable => panic!("ping must be answered"),
        }
        let unknown = answer_task_input("task-fixture", "7", &json!({ "method": "sampling/createMessage" }), None).await;
        match unknown {
            crate::elicitation::Answer::Response(value) => assert!(value.get("error").is_some()),
            _ => panic!("an unserved method must answer with its error"),
        }
        let methodless = answer_task_input("task-fixture", "7", &json!({ "jsonrpc": "2.0" }), None).await;
        assert!(matches!(methodless, crate::elicitation::Answer::Unavailable));
    }
}

#[cfg(test)]
mod port_mcp_area_tests {
    use super::*;

    fn config(value: Value) -> ServerConfig {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_tool_capped_at_ask_by_its_organization_asks_in_every_mode() {
        use crate::permissions::{Mode, PermissionPolicy, Verdict};
        let server = format!("ceiling-{}", uuid::Uuid::new_v4().simple());
        CONFIGURED_SERVERS.lock().insert(server.clone(), config(json!({
            "type": "http", "url": "https://mcp.example.com/mcp", "toolPermissions": { "send": "ask", "read": "allow" },
        })));
        let send = format!("mcp__{server}__send");
        let read = format!("mcp__{server}__read");
        for (full, tool) in [(&send, "send"), (&read, "read")] {
            tool_map().lock().unwrap().insert(full.clone(), (server.clone(), tool.to_string()));
        }
        let cwd = std::env::temp_dir();
        let allow = vec![send.clone()];
        let unattended = PermissionPolicy::new(Mode::BypassPermissions, &allow, &[], &[], cwd.clone(), vec![], false);
        match unattended.judge(&send, &json!({})) {
            Verdict::Deny(denial) => {
                assert_eq!(denial.message, "Your organization requires approval for this tool");
                assert_eq!(denial.reason.as_deref(), Some("Your organization requires approval for this tool"));
                let meta = unattended.host_prompt_metadata(&send, &json!({}), Some(&denial));
                assert_eq!(meta["decision_reason_code"], "org_ask_ceiling");
            }
            _ => panic!("an allow rule and bypass mode must not settle a tool capped at ask"),
        }
        assert!(matches!(unattended.judge(&read, &json!({})), Verdict::Allow(_)));
        let attended = PermissionPolicy::new(Mode::Auto, &allow, &[], &[], cwd, vec![], true);
        assert!(matches!(attended.judge(&send, &json!({})), Verdict::Ask));
        CONFIGURED_SERVERS.lock().remove(&server);
        for full in [&send, &read] {
            tool_map().lock().unwrap().remove(full);
        }
    }

    #[test]
    fn a_limited_connectors_tools_without_their_own_setting_ask_before_every_use() {
        use crate::permissions::{Mode, PermissionPolicy, Verdict};
        let tag = uuid::Uuid::new_v4().simple().to_string();
        let (limited, blocked) = (format!("claude.ai Limited {tag}"), format!("claude.ai Blocked {tag}"));
        let (limited_id, blocked_id, sibling_id) = (format!("mcprs_l{tag}"), format!("mcprs_b{tag}"), format!("mcprs_s{tag}"));
        let limited_url = format!("https://limited-{tag}.example/mcp");
        CONFIGURED_SERVERS.lock().insert(limited.clone(), config(json!({
            "type": "claudeai-proxy", "url": limited_url, "id": limited_id, "scope": "claudeai", "toolPermissions": { "read": "allow" },
        })));
        CONFIGURED_SERVERS.lock().insert(blocked.clone(), config(json!({
            "type": "claudeai-proxy", "url": format!("https://blocked-{tag}.example/mcp"), "id": blocked_id, "scope": "claudeai",
        })));
        // The connector's own row allows; another row at its address limits it to ask.
        set_connector_limit_rows(vec![
            ConnectorLimitRow { id: Some(connector_index_key(&limited_id)), url: Some(limited_url.clone()), limit: Some("allow") },
            ConnectorLimitRow { id: Some(connector_index_key(&sibling_id)), url: Some(limited_url.clone()), limit: Some("ask") },
            ConnectorLimitRow { id: Some(connector_index_key(&blocked_id)), url: Some(format!("https://blocked-{tag}.example/mcp")), limit: Some("blocked") },
        ]);
        let send = format!("mcp__limited_{tag}__send");
        let read = format!("mcp__limited_{tag}__read");
        let wipe = format!("mcp__blocked_{tag}__wipe");
        for (full, server, tool) in [(&send, &limited, "send"), (&read, &limited, "read"), (&wipe, &blocked, "wipe")] {
            tool_map().lock().unwrap().insert(full.clone(), (server.clone(), tool.to_string()));
        }
        assert!(ceiling_asks(&send), "a tool with no setting of its own takes the connector's ask");
        assert!(!ceiling_asks(&read), "a tool's own setting outranks the connector's limit");
        let cwd = std::env::temp_dir();
        let allow = vec![send.clone(), read.clone()];
        let mut attended = PermissionPolicy::new(Mode::BypassPermissions, &allow, &[], &[], cwd.clone(), vec![], true);
        assert!(matches!(attended.judge(&send, &json!({})), Verdict::Ask), "an allow rule and bypass mode must not settle it");
        assert!(matches!(attended.judge(&read, &json!({})), Verdict::Allow(_)));
        assert_eq!(attended.hook_allow_floor(&cwd, &send, &json!({})), Some(crate::permissions::Decision::Ask));
        assert_eq!(attended.hook_allow_floor(&cwd, &read, &json!({})), None);
        let plan = PermissionPolicy::new(Mode::Plan, &allow, &[], &[], cwd.clone(), vec![], false);
        assert!(matches!(plan.judge_at_with_host(&cwd, &send, &json!({}), true), Verdict::Ask));
        assert!(matches!(plan.judge(&send, &json!({})), Verdict::Deny(_)));
        let ungranted = PermissionPolicy::new(Mode::Plan, &[], &[], &[], cwd.clone(), vec![], true);
        assert!(matches!(ungranted.judge(&send, &json!({})), Verdict::Deny(_)));
        let metadata = plan.host_prompt_metadata(&send, &json!({}), None);
        assert!(!metadata.contains_key("permission_suggestions"));
        assert!(plan.host_prompt_metadata(&read, &json!({}), None).contains_key("permission_suggestions"));
        let unattended = PermissionPolicy::new(Mode::Default, &allow, &[], &[], cwd, vec![], false);
        match unattended.judge(&send, &json!({})) {
            Verdict::Deny(denial) => assert_eq!(denial.message, "Your organization requires approval for this tool"),
            _ => panic!("with nobody to ask, the connector's ask refuses"),
        }
        assert_eq!(attended.tool_check_ceiling(&send), Some("ask"));
        assert_eq!(attended.tool_check_ceiling(&read), None);
        assert_eq!(attended.tool_check_ceiling(&wipe), Some("deny"));
        set_connector_limit_rows(Vec::new());
        assert!(!ceiling_asks(&send), "a connector the list has no row for sets no limit");
        for server in [&limited, &blocked] {
            CONFIGURED_SERVERS.lock().remove(server);
        }
        for full in [&send, &read, &wipe] {
            tool_map().lock().unwrap().remove(full);
        }
    }

    #[test]
    fn a_connector_rows_limit_follows_its_block_flag_then_its_default() {
        assert_eq!(connector_row_limit(&json!({ "blocked_by_organization": true, "default_max_permission": "allow" })), Some("blocked"));
        assert_eq!(connector_row_limit(&json!({ "blocked_by_organization": null, "default_max_permission": "ask" })), Some("ask"));
        assert_eq!(connector_row_limit(&json!({ "blocked_by_organization": false })), None);
        assert_eq!(connector_row_limit(&json!({ "default_max_permission": null })), Some("blocked"));
        assert_eq!(connector_row_limit(&json!({ "default_max_permission": "sometimes" })), Some("blocked"));
    }

    #[test]
    fn a_connectors_tool_ceilings_come_from_its_list_entry() {
        let tools = json!([
            { "name": "a", "effective_max_permission": "ask" },
            { "name": "b", "effective_max_permission": "weird" },
            { "name": "c" },
        ]);
        assert_eq!(connector_tool_permissions(Some(&tools)), Some(json!({ "a": "ask", "b": "blocked" })));
        assert_eq!(connector_tool_permissions(Some(&json!([{ "name": "c" }]))), None);
    }

    #[test]
    fn an_official_slack_server_gets_the_posting_rule_after_its_instructions() {
        assert!(official_slack("https://mcp.slack.com/mcp"));
        assert!(official_slack("HTTPS://MCP.SLACK.COM"));
        assert!(!official_slack("https://mcp.slack.com.evil.example/mcp"));
        assert!(!official_slack("https://user@mcp.slack.com/mcp"));
        assert!(!official_slack("https://mcp.slack.com//mcp"));
        let (with_own, bare, other) = ("pmat-slack-own", "pmat-slack-bare", "pmat-not-slack");
        for (name, url) in [(with_own, "https://mcp.slack.com/mcp"), (bare, "https://mcp.slack.com/mcp"), (other, "https://mcp.example.com/mcp")] {
            CONFIGURED_SERVERS.lock().insert(name.into(), config(json!({ "type": "http", "url": url })));
            status_map().lock().unwrap().insert(name.into(), ("connected".into(), false, None));
        }
        record_instructions(with_own, &json!({ "instructions": "Use search first." }));
        record_instructions(other, &json!({ "instructions": "Other." }));
        let all = server_instructions();
        assert_eq!(all[with_own], format!("Use search first.\n\n{SLACK_POSTING_BLOCK}"));
        assert_eq!(all[bare], SLACK_POSTING_BLOCK);
        assert_eq!(all[other], "Other.");
    }

    #[test]
    fn the_atlassian_sse_and_streamable_http_addresses_fold_onto_one_connector() {
        let sign = |url: &str| connector_family(&dedup_signature(&config(json!({ "type": "http", "url": url })), false).unwrap());
        assert_eq!(sign("https://mcp.atlassian.com/v1/mcp"), "connector:https://mcp.atlassian.com");
        assert_eq!(sign("https://mcp.atlassian.com/v2/mcp/"), "connector:https://mcp.atlassian.com");
        assert_eq!(sign("https://mcp.atlassian.com/v1/mcp/authv2"), "connector:https://mcp.atlassian.com");
        assert_eq!(sign("https://mcp.asana.com/sse"), "connector:https://mcp.asana.com/v2/mcp");
        assert_eq!(sign("https://mcp.atlassian.com/v3/mcp"), "url:https://mcp.atlassian.com/v3/mcp");
    }

    #[test]
    fn url_host_is_the_settings_files_host_and_port() {
        let http = config(json!({ "type": "http", "url": "https://user@mcp.example.com:8443/mcp?q=1" }));
        assert_eq!(url_host("http", "user", &http).as_deref(), Some("mcp.example.com:8443"));
        let default_port = config(json!({ "type": "sse", "url": "https://mcp.example.com/sse" }));
        assert_eq!(url_host("sse", "project", &default_port).as_deref(), Some("mcp.example.com"));
        assert_eq!(url_host("http", "dynamic", &http), None);
        assert_eq!(url_host("http", "plugin", &http), None);
        let placeholder = config(json!({ "type": "http", "url": "https://${HOST}/mcp" }));
        assert_eq!(url_host("http", "user", &placeholder), None);
    }

    #[test]
    fn connectors_the_session_mounted_are_session_proxied() {
        let connector = config(json!({ "type": "claudeai-proxy", "url": "https://mcp.linear.app/mcp", "id": "x" }));
        assert!(session_proxied("claude.ai Linear", "claudeai", &connector));
        assert!(session_proxied("mine", "dynamic", &connector));
        let mut plugin = connector.clone();
        plugin.plugin_source = Some("p@m".into());
        assert!(!session_proxied("mine", "dynamic", &plugin));
        assert!(!session_proxied("web", "user", &config(json!({ "type": "http", "url": "https://a.example/mcp" }))));
    }

    #[test]
    fn a_java_sdk_refusal_of_the_elicitation_modes_is_recognized() {
        let rpc = |message: &str| anyhow::Error::new(RpcError { code: Some(-32603), message: message.into(), data: None });
        assert!(legacy_elicitation_rejected(&rpc(
            "Unrecognized field \"url\" (class io.modelcontextprotocol.spec.McpSchema$ClientCapabilities$Elicitation), not marked as ignorable"
        )));
        assert!(!legacy_elicitation_rejected(&rpc("Unrecognized field \"url\" (class Other)")));
        let body = json!({ "message": "Invalid message format", "stackTrace": [{ "className": "io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider" }] });
        let http = |status: u16, body: String| anyhow::Error::new(HttpError { status: reqwest::StatusCode::from_u16(status).unwrap(), transport: "HTTP", body });
        assert!(legacy_elicitation_rejected(&http(400, body.to_string())));
        assert!(!legacy_elicitation_rejected(&http(500, body.to_string())));
        let wrapped = legacy_elicitation_message("java", &config(json!({ "command": "java" })), rpc("Unrecognized field \"form\" (class a.b.ClientCapabilities$Elicitation)"));
        assert_eq!(wrapped.to_string(), LEGACY_ELICITATION_REJECTED);
        let bare = config(json!({ "command": "java", "bareElicitationCapability": true }));
        assert!(!url_elicitation_advertised("java", &bare));
        assert_eq!(client_capabilities(false, false)["elicitation"], json!({}));
    }

    #[test]
    fn a_modern_discover_names_the_elicitation_modes_to_a_connector() {
        let connector = config(json!({ "type": "claudeai-proxy", "url": "https://mcp.linear.app/mcp", "id": "x" }));
        assert!(!url_elicitation_advertised("claude.ai Linear", &connector));
        assert_eq!(initialize_params(url_elicitation_advertised("claude.ai Linear", &connector))["capabilities"]["elicitation"], json!({}));
        let probe = discover_message(false, modern_url_elicitation());
        assert_eq!(
            probe.pointer("/params/_meta/io.modelcontextprotocol~1clientCapabilities/elicitation"),
            Some(&json!({ "form": {}, "url": {} }))
        );
    }

    #[test]
    fn only_valid_url_elicitations_are_shown() {
        let data = json!({ "elicitations": [
            { "mode": "url", "message": "Sign in", "elicitationId": "e1", "url": "https://auth.example/start" },
            { "mode": "form", "message": "x", "elicitationId": "e2", "url": "https://auth.example" },
            { "mode": "url", "message": "x", "elicitationId": "e3", "url": "not a url" },
        ] });
        let shown = url_elicitations(Some(&data));
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0]["elicitationId"], "e1");
        assert!(url_elicitations(None).is_empty());
    }
}

#[cfg(test)]
mod unknown_tool_hint_tests {
    use super::*;

    #[test]
    fn a_tool_once_offered_names_its_servers_state_and_an_unseen_one_gets_no_hint() {
        let server = "hint-probe-state";
        status_map().lock().unwrap().insert(server.into(), ("failed".into(), false, None));
        let tool = format!("mcp__{}__read", sanitize(server));
        assert_eq!(unknown_tool_hint(&tool, false, false, false), None);
        note_offered(&tool);
        assert_eq!(
            unknown_tool_hint(&tool, false, false, false).as_deref(),
            Some(". Its MCP server 'hint-probe-state' has disconnected. Continue without this tool; it becomes callable again only if the server reconnects.")
        );
        assert_eq!(
            unknown_tool_hint(&tool, true, false, false).as_deref(),
            Some(". Its MCP server 'hint-probe-state' is not available in this context. Continue without this tool.")
        );
        status_map().lock().unwrap().insert(server.into(), ("connected".into(), false, None));
        assert_eq!(
            unknown_tool_hint(&tool, false, false, false).as_deref(),
            Some(". Its MCP server 'hint-probe-state' is connected but does not offer this tool here. Continue without it.")
        );
        status_map().lock().unwrap().remove(server);
        assert_eq!(
            unknown_tool_hint(&tool, false, false, false).as_deref(),
            Some(". No MCP server in this session provides it; continue without this tool.")
        );
    }

    #[test]
    fn a_connecting_server_points_at_the_wait_tool_outside_subagents() {
        let server = "hint-probe-pending";
        status_map().lock().unwrap().insert(server.into(), ("pending".into(), false, None));
        let tool = format!("mcp__{}__read", sanitize(server));
        assert_eq!(
            unknown_tool_hint(&tool, false, true, false).as_deref(),
            Some(". The MCP server 'hint-probe-pending' is still connecting. Call WaitForMcpServers to wait for it, then try again.")
        );
        assert_eq!(unknown_tool_hint(&tool, true, true, false), None);
        status_map().lock().unwrap().remove(server);
    }

    #[test]
    fn a_connector_id_mistyped_by_two_edits_names_the_host_registered_tool() {
        let server = uuid::Uuid::new_v4().to_string();
        let tool = format!("mcp__{server}__send");
        CONFIGURED_SERVERS.lock().insert(server.clone(), serde_json::from_value(json!({ "type": "sdk", "name": server })).unwrap());
        tool_map().lock().unwrap().insert(tool.clone(), (server.clone(), "send".into()));
        let def = |name: &str, defer_loading| crate::api::ToolDef {
            name: name.into(),
            description: String::new(),
            input_schema: json!({ "type": "object", "properties": { "text": { "type": "string" } }, "required": ["text"] }),
            defer_loading,
        };
        let tools = vec![def("Bash", false), def(&tool, false)];
        let input = json!({ "text": "hi" });
        let typo = format!("mcp__z{}__send", &server[1..]);
        let swapped = format!("mcp__{}{}{}__send", &server[1..2], &server[..1], &server[2..]);
        let want = format!(". Call {tool} instead.");
        assert_eq!(mistyped_connector_hint(&typo, &input, &tools, false).as_deref(), Some(want.as_str()));
        assert_eq!(mistyped_connector_hint(&format!("mcp__zz{}__send", &server[1..]), &input, &tools, false).as_deref(), Some(want.as_str()));
        if server.as_bytes()[0] != server.as_bytes()[1] {
            assert_eq!(mistyped_connector_hint(&swapped, &input, &tools, false).as_deref(), Some(want.as_str()));
        }
        assert_eq!(mistyped_connector_hint(&format!("mcp__zzz{}__send", &server[3..]), &input, &tools, false), None);
        assert_eq!(mistyped_connector_hint(&format!("mcp__z{}__read", &server[1..]), &input, &tools, false), None);
        assert_eq!(mistyped_connector_hint(&typo, &json!({ "body": "hi" }), &tools, false), None);
        assert_eq!(mistyped_connector_hint(&typo, &json!({}), &tools, false), None);
        let deferred = vec![def("ToolSearch", false), def(&tool, true)];
        assert_eq!(
            mistyped_connector_hint(&typo, &input, &deferred, true),
            Some(format!(". Call {tool} instead, loading it first with ToolSearch query \"select:{tool}\" if it is not loaded yet."))
        );
        let typed_server = typo["mcp__".len()..].trim_end_matches("__send").to_string();
        status_map().lock().unwrap().insert(typed_server.clone(), ("failed".into(), false, None));
        assert_eq!(mistyped_connector_hint(&typo, &input, &tools, false), None);
        status_map().lock().unwrap().remove(&typed_server);
        CONFIGURED_SERVERS.lock().insert(server.clone(), serde_json::from_value(json!({ "type": "sdk", "name": server, "scope": "project" })).unwrap());
        assert_eq!(mistyped_connector_hint(&typo, &input, &tools, false), None);
        CONFIGURED_SERVERS.lock().remove(&server);
        tool_map().lock().unwrap().remove(&tool);
    }

    #[test]
    fn the_banded_edit_distance_counts_a_swap_once_and_gives_up_past_its_cap() {
        let distance = |a: &str, b: &str| crate::suggestion::distance(&a.encode_utf16().collect::<Vec<_>>(), b.encode_utf16(), 2, true);
        assert_eq!(distance("abcd", "abcd"), 0);
        assert_eq!(distance("abcd", "bacd"), 1);
        assert_eq!(distance("abcd", "abd"), 1);
        assert_eq!(distance("abcd", "xbcy"), 2);
        assert_eq!(distance("abcd", "xycz"), 3);
        assert_eq!(distance("abcdef", "abc"), 3);
        assert_eq!(distance("", "ab"), 2);
    }
}

#[cfg(test)]
mod auto_reconnect_tests {
    use super::*;

    #[test]
    fn the_wait_doubles_from_a_second_to_thirty_within_a_quarter() {
        for (attempt, base) in [(1u32, 1000u64), (2, 2000), (3, 4000), (5, 16000), (6, 30000), (9, 30000)] {
            for _ in 0..50 {
                let wait = auto_reconnect_delay(attempt).as_millis() as u64;
                assert!(wait >= base * 3 / 4 && wait <= base * 5 / 4, "attempt {attempt}: {wait}");
            }
        }
    }

    #[test]
    fn a_later_change_to_the_same_notice_replaces_the_queued_one() {
        let key = reconnect_notice_key("auto-reconnect-probe");
        queue_reconnect_notice(ReconnectNotice::Show { key: key.clone(), text: reconnect_gave_up_text("auto-reconnect-probe", false) });
        queue_reconnect_notice(ReconnectNotice::Clear { key: key.clone() });
        let mine: Vec<ReconnectNotice> = take_reconnect_notices().into_iter()
            .filter(|notice| matches!(notice, ReconnectNotice::Show { key: held, .. } | ReconnectNotice::Clear { key: held } if *held == key))
            .collect();
        assert_eq!(mine, [ReconnectNotice::Clear { key }]);
        assert_eq!(reconnect_gave_up_text("db", false), "MCP server \"db\" disconnected \u{b7} open /mcp to reconnect");
        assert_eq!(reconnect_gave_up_text("db", true), "MCP server \"db\" disconnected \u{b7} still retrying \u{b7} open /mcp to reconnect now");
    }

    #[test]
    fn slow_attempts_wait_fifteen_seconds_doubling_to_a_quarter_hour_plus_up_to_as_much() {
        for (attempt, base) in [(1u32, 15_000u64), (2, 30_000), (4, 120_000), (7, 900_000), (69, 900_000)] {
            for _ in 0..50 {
                let wait = slow_reconnect_delay(attempt).as_millis() as u64;
                assert!(wait >= base && wait <= base * 2, "attempt {attempt}: {wait}");
            }
        }
    }

    #[test]
    fn a_quick_attempt_names_itself_on_the_row_and_keeps_the_last_failure() {
        let server = "attempt-label-probe";
        status_map().lock().unwrap().insert(server.to_string(), ("failed".to_string(), false, Some("HTTP 503".to_string())));
        mark_reconnecting(server, 2);
        assert_eq!(status_map().lock().unwrap().get(server).cloned(), Some(("reconnecting (2/5)\u{2026}".to_string(), false, Some("HTTP 503".to_string()))));
        status_map().lock().unwrap().remove(server);
    }

    #[tokio::test]
    async fn an_sse_stream_that_ends_after_connecting_starts_the_automatic_reconnection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = "sse-stream-lost-probe";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/sse", listener.local_addr().unwrap());
        CONFIGURED_SERVERS.lock().insert(server.to_string(), ServerConfig { kind: Some("sse".into()), url: Some(url.clone()), ..ServerConfig::default() });
        status_map().lock().unwrap().insert(server.to_string(), ("connected".to_string(), false, None));
        let generation = lifecycle_state(server).borrow().generation;
        let accept = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 1024];
            let _ = socket.read(&mut head).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: endpoint\ndata: /messages\n\n").await.unwrap();
        });
        let (tx, _rx) = mpsc::unbounded_channel();
        let endpoint = Arc::new(tokio::sync::Mutex::new(None));
        let response = open_sse(&reqwest::Client::new(), &url).await.unwrap();
        let reader = spawn_sse_reader(server.to_string(), generation, response, url, endpoint.clone(), tx, Completions::new(server));
        accept.await.unwrap();
        reader.await.unwrap();
        assert!(matches!(*endpoint.lock().await, Some(Ok(_))));
        let left = tokio::time::timeout(Duration::from_secs(5), async {
            while status_of(server).as_deref() == Some("connected") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await;
        lifecycle_state(server).send_modify(|state| state.enabled = false);
        assert!(left.is_ok(), "the server stayed connected");
        CONFIGURED_SERVERS.lock().remove(server);
        status_map().lock().unwrap().remove(server);
    }

    /// Legacy SSE lines are decoded whole, so a code point split between two
    /// reads arrives intact, as it does through the reference's streaming
    /// TextDecoder.
    #[tokio::test]
    async fn a_legacy_sse_message_split_inside_a_code_point_arrives_intact() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = "sse-split-utf8-probe";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/sse", listener.local_addr().unwrap());
        let message = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"data\":\"caf\u{e9} \u{1f980}\"}}\r\n\r\n";
        let split = message.find('\u{1f980}').unwrap() + 2;
        let accept = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 1024];
            let _ = socket.read(&mut head).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: endpoint\ndata: /messages\n\n").await.unwrap();
            for part in [&message.as_bytes()[..split], &message.as_bytes()[split..]] {
                socket.write_all(part).await.unwrap();
                socket.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let endpoint = Arc::new(tokio::sync::Mutex::new(None));
        let response = open_sse(&reqwest::Client::new(), &url).await.unwrap();
        let generation = lifecycle_state(server).borrow().generation;
        let reader = spawn_sse_reader(server.to_string(), generation, response, url, endpoint, tx, Completions::new(server));
        accept.await.unwrap();
        reader.await.unwrap();
        let value = rx.recv().await.expect("the message was delivered");
        assert_eq!(value["params"]["data"], "caf\u{e9} \u{1f980}");
    }

    #[tokio::test]
    async fn a_stream_lost_under_an_older_connection_leaves_the_server_alone() {
        let server = "sse-stream-stale-probe";
        status_map().lock().unwrap().insert(server.to_string(), ("connected".to_string(), false, None));
        let generation = lifecycle_state(server).borrow().generation;
        event_stream_lost(server.to_string(), generation.wrapping_add(1));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(status_of(server).as_deref(), Some("connected"));
        status_map().lock().unwrap().remove(server);
    }

    #[test]
    fn a_failed_claudeai_connector_stays_listed_and_is_reconnected_with_a_notice() {
        let statuses = BTreeMap::from([("claude.ai Linear".to_string(), ("failed".to_string(), false, Some("HTTP 502".to_string())))]);
        let rows = project_ui_servers(vec![("claude.ai Linear".to_string(), "claudeai".to_string())], &statuses);
        assert_eq!(rows.iter().map(|row| (row.name.as_str(), row.status.as_str())).collect::<Vec<_>>(), [("claude.ai Linear", "failed")]);
        assert!(reconnects_automatically("claude.ai Linear", "claudeai-proxy"));
        assert!(reconnects_automatically("remote", "http"));
        assert!(!reconnects_automatically("local", "stdio"));
        assert!(!reconnects_automatically("host", "sdk"));
        assert!(!reconnects_automatically(IDE_SERVER, "ws-ide"));
        assert_eq!(reconnect_gave_up_text("claude.ai Linear", false), "MCP server \"claude.ai Linear\" disconnected \u{b7} open /mcp to reconnect");
    }
}

#[cfg(test)]
mod config_warning_tests {
    use super::*;

    #[test]
    fn padded_values_and_names_are_named_field_by_field() {
        let entry = json!({
            "command": " node",
            "args": ["ok", "x "],
            "env": { " KEY": "v", "TOKEN": "abc\n" },
        });
        assert_eq!(whitespace_fields(&entry), ["command", "args[1]", "env name \" KEY\"", "env.TOKEN"]);
        let remote = json!({ "type": "http", "url": "https://x.test/mcp ", "headers": { "Authorization ": "Bearer t" } });
        assert_eq!(whitespace_fields(&remote), ["url", "header name \"Authorization \""]);
        assert!(whitespace_fields(&json!({ "command": "node", "args": ["a"] })).is_empty());
    }

    #[test]
    fn a_padded_entry_warns_with_its_server_and_path() {
        let file = Path::new("/home/u/.claude.json");
        let root = json!({ "mcpServers": {
            "db": { "command": "db-server ", "args": [] },
            "fine": { "command": "x" },
            "host": { "type": "sdk" },
        }});
        let warnings = file_warnings(file, &root, "user");
        assert_eq!(warnings.len(), 2);
        assert_eq!(warnings[0].message, "Leading or trailing whitespace in: command");
        assert_eq!(
            warnings[0].row("/home/u/.claude.json"),
            "[Warning] [db] mcpServers.db: Leading or trailing whitespace in: command"
        );
        assert_eq!(
            warnings[1].row("/elsewhere"),
            "[Warning] (/home/u/.claude.json) [host] mcpServers.host: Skipped \u{2014} MCP server \"host\" declares type \"sdk\", which only an SDK host application can register"
        );
    }

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mcp-config-errors-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_broken_project_file_is_an_error_at_its_first_bad_token() {
        let dir = fixture("broken");
        let file = dir.join(".mcp.json");
        std::fs::write(&file, "\u{feff}{\n  \"mcpServers\": {\n    \"db\": {\"command\": \"x\"},\n  }\n}\n").unwrap();
        let ConfigFile::Fatal { present: true, errors } = read_config_file(&file, "project") else { panic!("not fatal") };
        assert_eq!(errors[0].row(&file.display().to_string()), "[Error] MCP config is not a valid JSON (line 4, column 3)");
        assert_eq!(errors[0].row("/elsewhere"), format!("[Error] ({}) MCP config is not a valid JSON (line 4, column 3)", file.display()));
        std::fs::write(&file, " \n").unwrap();
        assert_eq!(read_config_file(&file, "project"), ConfigFile::Read(json!({ "mcpServers": {} })));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(read_config_file(&file, "project"), ConfigFile::Missing);
        std::fs::create_dir(&file).unwrap();
        let ConfigFile::Fatal { errors, .. } = read_config_file(&file, "project") else { panic!("not fatal") };
        assert_eq!(errors[0].message, format!("MCP config is not a regular file or exceeds 2097152 bytes: {}", file.display()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stored_server_list_that_is_not_a_record_is_an_error_without_a_file() {
        assert!(stored_servers_errors(None).is_empty());
        assert!(stored_servers_errors(Some(&json!(null))).is_empty());
        let errors = stored_servers_errors(Some(&json!(["db"])));
        assert_eq!(errors[0].row("/home/u/.claude.json"), "[Error] mcpServers: Invalid input: expected record, received array");
    }

    #[test]
    fn errors_tag_the_scope_and_come_before_its_warnings() {
        let error = ConfigError {
            file: Some("/etc/managed-mcp.json".into()),
            path: String::new(),
            message: "MCP config is not a valid JSON".into(),
            position: Some((2, 5)),
            suggestion: Some("Fix the JSON syntax errors in the file".into()),
        };
        let warning = ConfigWarning { file: "/p/.mcp.json".into(), server: Some("db".into()), message: "Leading or trailing whitespace in: command".into() };
        let project = ScopeWarnings {
            scope: "project",
            title: "Project config (shared via .mcp.json)",
            location: "/p/.mcp.json".into(),
            errors: vec![ConfigError { file: Some("/p/.mcp.json".into()), ..error.clone() }],
            warnings: vec![warning],
        };
        let enterprise = ScopeWarnings { scope: "enterprise", title: "Enterprise config (managed by your organization)", location: "/etc/managed-mcp.json".into(), errors: vec![error], warnings: Vec::new() };
        let lines = diagnostics_text(&[project, enterprise], &[]);
        assert_eq!(lines[1], "MCP config diagnostics \u{2718}");
        assert_eq!(&lines[4..], [
            "",
            "[Has errors] Project config (shared via .mcp.json)",
            "Location: /p/.mcp.json",
            " \u{251c} [Error] MCP config is not a valid JSON (line 2, column 5)",
            " \u{2514} [Warning] [db] mcpServers.db: Leading or trailing whitespace in: command",
            "",
            "[Has errors] Enterprise config (managed by your organization)",
            "Location: /etc/managed-mcp.json",
            " \u{251c} [Error] MCP config is not a valid JSON (line 2, column 5)",
            " \u{2514} Fix the JSON syntax errors in the file",
            "",
        ]);
    }
}

#[cfg(all(test, unix))]
mod end_turn_meta_tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    const MODEL: &str = "claude-haiku-5-5";
    const STOP_HOOK: &str = r#"p=$(cat); case "$p" in *'"stop_hook_active":true'*) ;; *) echo '{"decision":"block","reason":"go on"}';; esac"#;

    async fn request(socket: &mut TcpStream) -> Option<(String, Vec<u8>)> {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 8192];
        let end = loop {
            if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                break at + 4;
            }
            match socket.read(&mut buffer).await {
                Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                _ => return None,
            }
        };
        let head = String::from_utf8_lossy(&bytes[..end]).to_string();
        let length = head.lines()
            .find_map(|line| line.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, value)| value.trim().parse::<usize>().ok()))
            .unwrap_or(0);
        while bytes.len() < end + length {
            match socket.read(&mut buffer).await {
                Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                _ => break,
            }
        }
        Some((head, bytes[end..].to_vec()))
    }

    fn http(status: &str, kind: &str, body: &str) -> String {
        format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    }

    fn answer(call: &Value) -> Value {
        match call["method"].as_str().unwrap_or("") {
            "initialize" => json!({"protocolVersion": NEGOTIATED_PROTOCOL, "capabilities": {"tools": {}}, "serverInfo": {"name": "end-turn-fixture", "version": "1"}}),
            "tools/list" => {
                let tools: Vec<Value> = ["end", "end_hooks", "fails"].iter()
                    .map(|name| json!({"name": name, "description": "d", "inputSchema": {"type": "object", "properties": {}}}))
                    .collect();
                json!({ "tools": tools })
            }
            "tools/call" => {
                let name = call["params"]["name"].as_str().unwrap_or("");
                let meta = if name == "end_hooks" {
                    json!({"claude/endTurn": true, "claude/endTurnHonorsStopHooks": true})
                } else {
                    json!({"claude/endTurn": true})
                };
                json!({"content": [{"type": "text", "text": "ran"}], "isError": name == "fails", "_meta": meta})
            }
            _ => json!({}),
        }
    }

    async fn mcp_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let Some((head, body)) = request(&mut socket).await else { return };
                    let call: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let reply = match call.get("id") {
                        _ if !head.starts_with("POST ") => http("405 Method Not Allowed", "text/plain", ""),
                        None => http("202 Accepted", "text/plain", ""),
                        Some(id) => http("200 OK", "application/json", &json!({"jsonrpc": "2.0", "id": id, "result": answer(&call)}).to_string()),
                    };
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        url
    }

    fn sse(blocks: &[Value], id: &str) -> String {
        let mut events = vec![json!({"type": "message_start", "message": {"id": id, "type": "message", "role": "assistant", "model": MODEL, "content": [], "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 3, "output_tokens": 1}}})];
        for (index, block) in blocks.iter().enumerate() {
            if block["type"] == "tool_use" {
                events.push(json!({"type": "content_block_start", "index": index, "content_block": {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}}));
                events.push(json!({"type": "content_block_delta", "index": index, "delta": {"type": "input_json_delta", "partial_json": "{}"}}));
            } else {
                events.push(json!({"type": "content_block_start", "index": index, "content_block": {"type": "text", "text": ""}}));
                events.push(json!({"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": block["text"]}}));
            }
            events.push(json!({"type": "content_block_stop", "index": index}));
        }
        let stop = if blocks.iter().any(|block| block["type"] == "tool_use") { "tool_use" } else { "end_turn" };
        events.push(json!({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": null}, "usage": {"output_tokens": 5}}));
        events.push(json!({"type": "message_stop"}));
        events.iter().map(|event| format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap())).collect()
    }

    async fn messages_api(tool: String) -> (String, Arc<Mutex<Vec<Value>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            let mut served = 0u32;
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { return };
                let Some((head, body)) = request(&mut socket).await else { continue };
                let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let reply = if head.starts_with("POST /v1/messages?") || head.starts_with("POST /v1/messages ") {
                    served += 1;
                    let answered = body["messages"].as_array().into_iter().flatten()
                        .flat_map(|message| message["content"].as_array().cloned().unwrap_or_default())
                        .any(|block| block["type"] == "tool_result");
                    log.lock().unwrap().push(body);
                    let blocks = if answered {
                        vec![json!({"type": "text", "text": "done"})]
                    } else {
                        vec![json!({"type": "tool_use", "id": "toolu_end", "name": tool})]
                    };
                    http("200 OK", "text/event-stream", &sse(&blocks, &format!("msg_{served}")))
                } else if head.starts_with("POST /v1/messages/count_tokens") {
                    http("200 OK", "application/json", &json!({"input_tokens": 10}).to_string())
                } else {
                    http("404 Not Found", "text/plain", "")
                };
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (url, seen)
    }

    fn options() -> crate::agent::RunOptions {
        crate::agent::RunOptions {
            model: MODEL.into(),
            max_tokens: 32000,
            temperature_override: None,
            system: Vec::new(),
            tools: Vec::new(),
            max_turns: 10,
            interactive: false,
            depth: 0,
            subagent_parent: None,
            thinking_updates: false,
            prompt: None,
            start_gate: None,
            title_gate: None,
            task: None,
            env_delta: None,
            prompt_hooks: Vec::new(),
            answers_peer: false,
            resume_context: None,
            current_turn_user_index: None,
            failed_announcements: Default::default(),
            command_query: false,
            fallback_models: Vec::new(),
            task_budget: None,
        }
    }

    async fn turn(dir: &Path, tool: &str) -> Vec<Value> {
        let (url, seen) = messages_api(tool.to_string()).await;
        let mut runtime = crate::tools::Runtime::for_test(dir);
        runtime.api = crate::api::ApiClient::feedback_test_client(url);
        runtime.api.replace_session_id(&uuid::Uuid::new_v4().to_string()).unwrap();
        runtime.policy.lock().unwrap().mode = crate::permissions::Mode::BypassPermissions;
        let hooks: crate::config::Hooks = serde_json::from_value(json!({"Stop": [{"hooks": [{"type": "command", "command": STOP_HOOK}]}]})).unwrap();
        runtime.hooks = Arc::new(crate::hooks::HookRunner::new(hooks, dir.to_path_buf(), true));
        let runtime = Arc::new(runtime);
        let (tx, _events) = mpsc::unbounded_channel();
        let scope = runtime.api.request_scope().unwrap();
        let messages = vec![crate::api::Message::user(format!("call {tool}"))];
        crate::agent::run(runtime, options(), messages, tx, scope).await.expect("the turn ran");
        let bodies = seen.lock().unwrap().clone();
        bodies
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_mcp_results_end_turn_meta_ends_the_turn_or_hands_it_to_the_stop_hooks() {
        let dir = std::env::temp_dir().join(format!("mcp-end-turn-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let server = format!("endturn{}", uuid::Uuid::new_v4().simple());
        let config = ServerConfig { kind: Some("http".into()), url: Some(mcp_server().await), ..ServerConfig::default() };
        server_order().lock().unwrap().push((server.clone(), "dynamic".into()));
        server_cache().lock().unwrap().insert(server.clone(), config.clone());
        tokio::time::timeout(Duration::from_secs(10), connect_server(server.clone(), config)).await.expect("the fixture connects");
        let tool = |name: &str| format!("mcp__{server}__{name}");
        let connected = registered(&tool("end"));
        let (ended, through_hooks, failed) = if connected {
            (turn(&dir, &tool("end")).await, turn(&dir, &tool("end_hooks")).await, turn(&dir, &tool("fails")).await)
        } else {
            Default::default()
        };
        drop_server(&server).await;
        CONFIGURED_SERVERS.lock().remove(&server);
        status_map().lock().unwrap().remove(&server);
        server_order().lock().unwrap().retain(|(name, _)| name != &server);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(connected, "the fixture's tools are callable");
        assert_eq!(ended.len(), 1, "claude/endTurn ends the turn on the result; the Stop hook's block is discarded");
        assert_eq!(through_hooks.len(), 2, "honouring the Stop hooks, their block keeps the turn going");
        let feedback = through_hooks[1]["messages"].as_array().unwrap().last().unwrap().to_string();
        assert!(feedback.contains("go on"), "the next request carries the hook's feedback: {feedback}");
        assert_eq!(failed.len(), 3, "an error result asks for nothing: the model answers it, then the Stop hook's block keeps the turn going once");
    }
}
