use indexmap::IndexMap;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

use crate::skills::debug_log_at;

#[derive(Clone, Debug)]
pub(crate) struct ServerConfig {
    pub command: String,
    pub args: Vec<String>,
    pub extension_to_language: IndexMap<String, String>,
    pub env: IndexMap<String, String>,
    pub initialization_options: Option<Value>,
    pub settings: Option<Value>,
    pub workspace_folder: Option<String>,
    pub startup_timeout: Option<u64>,
    pub shutdown_timeout: Option<u64>,
    pub request_timeout: Option<u64>,
    pub restart_on_crash: Option<bool>,
    pub max_restarts: Option<u64>,
    pub diagnostics: Option<bool>,
    pub plugin_source: String,
}

pub(crate) struct Loaded {
    pub servers: IndexMap<String, ServerConfig>,
    pub load_failed: bool,
}

const KEYS: [&str; 14] = [
    "command", "args", "extensionToLanguage", "transport", "env", "initializationOptions", "settings",
    "workspaceFolder", "startupTimeout", "shutdownTimeout", "requestTimeout", "restartOnCrash", "maxRestarts",
    "diagnostics",
];
const MAX_SAFE: u64 = 9_007_199_254_740_991;

fn check_server(value: &Value) -> Result<Map<String, Value>, String> {
    let object = value.as_object().ok_or("expected object")?;
    if let Some(key) = object.keys().find(|key| !KEYS.contains(&key.as_str())) {
        return Err(format!("Unrecognized key: \"{key}\""));
    }
    let text = |key: &str, min: usize| -> Result<(), String> {
        match object.get(key) {
            None => Ok(()),
            Some(Value::String(text)) if text.chars().count() >= min => Ok(()),
            Some(Value::String(_)) => Err(format!("{key}: Too small: expected string to have >={min} characters")),
            Some(_) => Err(format!("{key}: Invalid input: expected string")),
        }
    };
    match object.get("command") {
        Some(Value::String(command)) if command.is_empty() => return Err("command: Too small: expected string to have >=1 characters".into()),
        Some(Value::String(command)) if command.contains(' ') && !command.starts_with('/') => {
            return Err("command: Command should not contain spaces. Use args array for arguments.".into())
        }
        Some(Value::String(_)) => {}
        _ => return Err("command: Invalid input: expected string".into()),
    }
    if let Some(args) = object.get("args") {
        let ok = args.as_array().is_some_and(|args| args.iter().all(|arg| arg.as_str().is_some_and(|arg| !arg.is_empty())));
        if !ok {
            return Err("args: Invalid input".into());
        }
    }
    let Some(Value::Object(extensions)) = object.get("extensionToLanguage") else {
        return Err("extensionToLanguage: Invalid input: expected record".into());
    };
    for (extension, language) in extensions {
        if extension.chars().count() < 2 || !extension.starts_with('.') {
            return Err("extensionToLanguage: File extensions must start with dot (e.g., \".ts\", not \"ts\")".into());
        }
        if !language.as_str().is_some_and(|language| !language.is_empty()) {
            return Err("extensionToLanguage: Invalid input".into());
        }
    }
    if extensions.is_empty() {
        return Err("extensionToLanguage: extensionToLanguage must have at least one mapping".into());
    }
    if let Some(transport) = object.get("transport") {
        if !matches!(transport.as_str(), Some("stdio" | "socket")) {
            return Err("transport: Invalid option: expected one of \"stdio\"|\"socket\"".into());
        }
    }
    if let Some(env) = object.get("env") {
        if !env.as_object().is_some_and(|env| env.values().all(Value::is_string)) {
            return Err("env: Invalid input".into());
        }
    }
    text("workspaceFolder", 0)?;
    for (key, max, positive) in [
        ("startupTimeout", MAX_SAFE, true),
        ("shutdownTimeout", MAX_SAFE, true),
        ("requestTimeout", 2_147_483_647, true),
        ("maxRestarts", MAX_SAFE, false),
    ] {
        if let Some(value) = object.get(key) {
            let ok = value.as_u64().is_some_and(|n| n <= max && (!positive || n > 0));
            if !ok {
                return Err(format!("{key}: Invalid input"));
            }
        }
    }
    for key in ["restartOnCrash", "diagnostics"] {
        if object.get(key).is_some_and(|value| !value.is_boolean()) {
            return Err(format!("{key}: Invalid input: expected boolean"));
        }
    }
    Ok(object.clone())
}

fn check_record(value: &Value) -> Result<IndexMap<String, Map<String, Value>>, String> {
    let object = value.as_object().ok_or("Invalid input: expected record")?;
    let mut out = IndexMap::new();
    for (name, entry) in object {
        out.insert(name.clone(), check_server(entry).map_err(|error| format!("{name}.{error}"))?);
    }
    Ok(out)
}

fn contained(root: &Path, relative: &str) -> Option<PathBuf> {
    if Path::new(relative).is_absolute() {
        return None;
    }
    let root = crate::node_path::resolve(&root.to_string_lossy());
    let full = crate::node_path::resolve_from(&root, relative);
    (full == root || full.starts_with(&format!("{root}/"))).then(|| PathBuf::from(full))
}

fn declared(plugin: &str, root: &Path, manifest: &Value) -> IndexMap<String, Map<String, Value>> {
    let mut out = IndexMap::new();
    let read = |path: &Path, label: &str, out: &mut IndexMap<String, Map<String, Value>>| {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && label == ".lsp.json" => return,
            Err(error) => {
                debug_log_at("ERROR", &format!("Failed to read/parse LSP config from {label} in plugin {plugin}: {error}"));
                return;
            }
        };
        let parsed = serde_json::from_str::<Value>(&text).map_err(|error| error.to_string()).and_then(|value| check_record(&value));
        match parsed {
            Ok(servers) => out.extend(servers),
            Err(error) => debug_log_at("ERROR", &format!("LSP config validation failed for {label} in plugin {plugin}: {error}")),
        }
    };
    read(&root.join(".lsp.json"), ".lsp.json", &mut out);
    let entries: Vec<&Value> = match manifest.get("lspServers") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(entries)) => entries.iter().collect(),
        Some(entry) => vec![entry],
    };
    for entry in entries {
        match entry {
            Value::String(relative) => match contained(root, relative) {
                Some(path) => read(&path, relative, &mut out),
                None => debug_log_at("ERROR", &format!("Security: Path traversal attempt blocked in plugin {plugin}: {relative}")),
            },
            Value::Object(servers) => {
                for (name, server) in servers {
                    match check_server(server) {
                        Ok(server) => {
                            out.insert(name.clone(), server);
                        }
                        Err(error) => debug_log_at("ERROR", &format!("LSP config validation failed for {name} in plugin {plugin}: {error}")),
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn js_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => items.iter().map(|item| if item.is_null() { String::new() } else { js_string(item) }).collect::<Vec<_>>().join(","),
        Value::Number(number) => match number.as_f64() {
            Some(float) if float.fract() == 0.0 && float.abs() < 1e21 => format!("{}", float as i64),
            _ => number.to_string(),
        },
        Value::Object(_) => "[object Object]".into(),
        other => other.to_string(),
    }
}

pub(crate) fn option_values(plugin_id: &str, declared: &Map<String, Value>) -> Map<String, Value> {
    let mut values = Map::new();
    for (key, option) in declared {
        let default = option.get("default");
        if option.get("required") == Some(&Value::Bool(true)) && default.is_none() {
            continue;
        }
        values.insert(key.clone(), default.filter(|value| !value.is_null()).cloned().unwrap_or_else(|| Value::String(String::new())));
    }
    let ids: Vec<String> = match plugin_id.strip_suffix("@inline").filter(|name| !name.is_empty() && !name.contains('@')) {
        Some(name) => vec![name.to_string(), plugin_id.to_string()],
        None => vec![plugin_id.to_string()],
    };
    let mut stored = Map::new();
    for (_, configs) in crate::config::setting_by_source("pluginConfigs") {
        for id in &ids {
            if let Some(options) = configs.get(id).and_then(|entry| entry.get("options")).and_then(Value::as_object) {
                stored.extend(options.clone());
            }
        }
    }
    let secrets = crate::oauth::read_credentials();
    for id in &ids {
        if let Some(options) = secrets.get("pluginSecrets").and_then(|all| all.get(id)).and_then(Value::as_object) {
            stored.extend(options.clone());
        }
    }
    for (key, value) in stored {
        let choices = declared.get(&key).and_then(|option| option.get("options")).and_then(Value::as_array);
        if choices.is_some_and(|choices| !choices.contains(&value)) {
            debug_log_at("WARN", &format!("plugin option {key} holds a value that is not one of {}; it reads as unset", choices.into_iter().flatten().map(js_string).collect::<Vec<_>>().join(", ")));
            continue;
        }
        values.insert(key, value);
    }
    values
}

struct Expander<'a> {
    root: String,
    project: String,
    data: String,
    options: Option<&'a Map<String, Value>>,
    blank: crate::mcp::policy::expand::BlankList,
    missing_spawn: Vec<String>,
    missing_data: Vec<String>,
}

impl Expander<'_> {
    fn expand(&mut self, text: &str, data: bool) -> Result<String, String> {
        let text = text
            .replace("${CLAUDE_PLUGIN_ROOT}", &self.root)
            .replace("${CLAUDE_PROJECT_DIR}", &self.project)
            .replace("${CLAUDE_PLUGIN_DATA}", &self.data);
        let text = match self.options {
            Some(options) => {
                static OPTION: std::sync::LazyLock<regex::Regex> =
                    std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{user_config\.([^}]+)\}").expect("static regex"));
                let mut failure = None;
                let replaced = OPTION.replace_all(&text, |caps: &regex::Captures| match options.get(&caps[1]) {
                    Some(value) => js_string(value),
                    None if data => caps[0].to_string(),
                    None => {
                        failure.get_or_insert_with(|| format!(
                            "Plugin option \"{0}\" isn't set. Open /plugin manage to configure it, or check that the plugin's userConfig schema declares \"{0}\".",
                            &caps[1]
                        ));
                        caps[0].to_string()
                    }
                });
                if let Some(failure) = failure {
                    return Err(failure);
                }
                replaced.into_owned()
            }
            None => text,
        };
        let expansion = crate::mcp::policy::expand::fq(
            &text,
            None,
            None,
            crate::mcp::policy::expand::Options { remote_sink: false, blank_as_live: false, blank_list: Some(&self.blank) },
        );
        if data {
            self.missing_data.extend(expansion.missing);
        } else {
            self.missing_spawn.extend(expansion.missing);
        }
        Ok(expansion.expanded)
    }

    fn expand_value(&mut self, value: &Value) -> Result<Value, String> {
        Ok(match value {
            Value::String(text) => Value::String(self.expand(text, true)?),
            Value::Array(items) => Value::Array(items.iter().map(|item| self.expand_value(item)).collect::<Result<_, _>>()?),
            Value::Object(object) => Value::Object(
                object.iter().map(|(key, item)| Ok((key.clone(), self.expand_value(item)?))).collect::<Result<_, String>>()?,
            ),
            other => other.clone(),
        })
    }
}

fn unique(names: &[String]) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for name in names {
        if !seen.contains(&name.as_str()) {
            seen.push(name);
        }
    }
    seen.join(", ")
}

fn resolve_server(
    name: &str,
    raw: &Map<String, Value>,
    expander: &mut Expander,
    plugin_source: &str,
) -> Result<ServerConfig, String> {
    let written_command = raw.get("command").and_then(Value::as_str).unwrap_or_default().to_string();
    let command = expander.expand(&written_command, false)?;
    let mut args = Vec::new();
    for arg in raw.get("args").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
        args.push(expander.expand(arg, false)?);
    }
    let mut env: IndexMap<String, String> = IndexMap::new();
    env.insert("CLAUDE_PLUGIN_ROOT".into(), expander.root.clone());
    env.insert("CLAUDE_PLUGIN_DATA".into(), expander.data.clone());
    env.insert("CLAUDE_PROJECT_DIR".into(), expander.project.clone());
    for (key, value) in raw.get("env").and_then(Value::as_object).into_iter().flatten() {
        env.insert(key.clone(), value.as_str().unwrap_or_default().to_string());
    }
    for (key, value) in env.iter_mut() {
        if !matches!(key.as_str(), "CLAUDE_PLUGIN_ROOT" | "CLAUDE_PLUGIN_DATA" | "CLAUDE_PROJECT_DIR") {
            *value = expander.expand(value, false)?;
        }
    }
    let workspace_folder = match raw.get("workspaceFolder").and_then(Value::as_str) {
        Some(folder) if !folder.is_empty() => Some(expander.expand(folder, false)?),
        Some(folder) => Some(folder.to_string()),
        None => None,
    };
    let initialization_options = raw.get("initializationOptions").map(|value| expander.expand_value(value)).transpose()?;
    let settings = raw.get("settings").map(|value| expander.expand_value(value)).transpose()?;
    if !expander.missing_spawn.is_empty() {
        debug_log_at("ERROR", &format!("Missing environment variables in plugin LSP config: {}", unique(&expander.missing_spawn)));
    }
    if !expander.missing_data.is_empty() {
        debug_log_at("DEBUG", &format!("Left unexpanded in plugin LSP initializationOptions/settings (not set): {}", unique(&expander.missing_data)));
    }
    expander.missing_spawn.clear();
    expander.missing_data.clear();
    if command.is_empty() {
        return Err(format!(
            "Server {name} 'command' {written_command} resolved to an empty string; set the plugin option or environment variable it references"
        ));
    }
    let extension_to_language: IndexMap<String, String> = raw
        .get("extensionToLanguage")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(extension, language)| (extension.clone(), language.as_str().unwrap_or_default().to_string()))
        .collect();
    if extension_to_language.is_empty() {
        return Err(format!("Server {name} missing required 'extensionToLanguage' field"));
    }
    Ok(ServerConfig {
        command,
        args,
        extension_to_language,
        env,
        initialization_options,
        settings,
        workspace_folder,
        startup_timeout: raw.get("startupTimeout").and_then(Value::as_u64),
        shutdown_timeout: raw.get("shutdownTimeout").and_then(Value::as_u64),
        request_timeout: raw.get("requestTimeout").and_then(Value::as_u64),
        restart_on_crash: raw.get("restartOnCrash").and_then(Value::as_bool),
        max_restarts: raw.get("maxRestarts").and_then(Value::as_u64),
        diagnostics: raw.get("diagnostics").and_then(Value::as_bool),
        plugin_source: plugin_source.to_string(),
    })
}

pub(crate) fn load(cwd: &Path) -> Loaded {
    if crate::execution_policy::hardened() {
        return Loaded { servers: IndexMap::new(), load_failed: false };
    }
    let project = cwd.to_string_lossy().into_owned();
    let mut servers = IndexMap::new();
    let mut load_failed = false;
    for (plugin, root, plugin_id) in crate::skills::installed_plugins_with_ids(cwd) {
        let manifest = std::fs::read_to_string(root.join(".claude-plugin").join("plugin.json"))
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .unwrap_or(Value::Null);
        let declared = declared(&plugin, &root, &manifest);
        if declared.is_empty() {
            continue;
        }
        let options = manifest.get("userConfig").and_then(Value::as_object).map(|declared| option_values(&plugin_id, declared));
        let mut expander = Expander {
            root: root.to_string_lossy().into_owned(),
            project: project.clone(),
            data: crate::plugin_hooks::data_dir(&plugin_id).to_string_lossy().into_owned(),
            options: options.as_ref(),
            blank: crate::mcp::policy::expand::BlankList::current(),
            missing_spawn: Vec::new(),
            missing_data: Vec::new(),
        };
        let mut loaded = 0;
        let mut errors = 0;
        for (name, raw) in &declared {
            match resolve_server(name, raw, &mut expander, &plugin_id) {
                Ok(config) => {
                    servers.insert(format!("plugin:{plugin}:{name}"), config);
                    loaded += 1;
                }
                Err(error) => {
                    debug_log_at("ERROR", &format!("LSP server {name} in plugin {plugin}: {error}"));
                    errors += 1;
                }
            }
        }
        if loaded > 0 {
            crate::skills::debug_log_line(&format!("Loaded {loaded} LSP server(s) from plugin: {plugin}"));
        }
        if errors > 0 {
            load_failed = true;
            crate::skills::debug_log_line(&format!("{errors} error(s) loading LSP servers from plugin: {plugin}"));
        }
    }
    crate::skills::debug_log_line(&format!("Total LSP servers loaded: {}", servers.len()));
    Loaded { servers, load_failed }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_server_schema_is_strict() {
        let ok = json!({"command": "pyright-langserver", "args": ["--stdio"], "extensionToLanguage": {".py": "python"}});
        assert!(check_server(&ok).is_ok());
        assert!(check_server(&json!({"command": "a b", "extensionToLanguage": {".py": "python"}})).is_err());
        assert!(check_server(&json!({"command": "/opt/my tools/ls", "extensionToLanguage": {".py": "python"}})).is_ok());
        assert!(check_server(&json!({"command": "x", "extensionToLanguage": {"py": "python"}})).is_err());
        assert!(check_server(&json!({"command": "x", "extensionToLanguage": {}})).is_err());
        assert!(check_server(&json!({"command": "x", "extensionToLanguage": {".py": "python"}, "extra": 1})).is_err());
        assert!(check_server(&json!({"command": "x", "extensionToLanguage": {".py": "python"}, "requestTimeout": 0})).is_err());
    }

    #[test]
    fn option_values_print_like_javascript() {
        assert_eq!(js_string(&json!(3.0)), "3");
        assert_eq!(js_string(&json!(["a", "b"])), "a,b");
        assert_eq!(js_string(&json!(true)), "true");
    }
}
