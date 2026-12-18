use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::config::{self, VERSION};

type Doc = Map<String, Value>;

const COMPOSITION_KEYS: [&str; 2] = ["managedSourcesBehavior", "wslInheritsWindowsSettings"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    Remote,
    Plist,
    File,
    Parent,
}

fn debug(message: &str) {
    crate::skills::debug_log_line(message);
}

type Customizer = fn(Option<&Value>, &Value, &str) -> Option<Value>;

fn distinct<'a>(values: impl Iterator<Item = &'a Value>) -> Value {
    let mut seen = HashSet::new();
    Value::Array(values.filter(|value| value.is_object() || value.is_array() || seen.insert(*value)).cloned().collect())
}

fn shallow_setting(key: &str) -> bool {
    matches!(key, "extraKnownMarketplaces" | "managedMcpServers")
}

// A change of JSON type discards earlier layers. Union only arrays that
// actually met another array: a single source may contain repeated scalars.
fn merge_layers(key: &str, layers: &[&Value]) -> Value {
    let last = *layers.last().expect("setting has a source");
    if layers.len() == 1 || key == "modelPicker" {
        return last.clone();
    }
    match last {
        Value::Array(_) if key != "fallbackModel" => {
            let start = layers.iter().rposition(|v| !v.is_array()).map_or(0, |i| i + 1);
            if start + 1 == layers.len() {
                return last.clone();
            }
            distinct(layers[start..].iter().flat_map(|v| v.as_array().unwrap()))
        }
        Value::Object(_) => {
            let start = layers.iter().rposition(|v| !v.is_object()).map_or(0, |i| i + 1);
            let docs = layers[start..].iter().map(|v| v.as_object().unwrap());
            if shallow_setting(key) {
                Value::Object(docs.flatten().map(|(k, v)| (k.clone(), v.clone())).collect())
            } else {
                Value::Object(merge_documents(docs))
            }
        }
        _ => last.clone(),
    }
}

fn merge_documents<'a>(docs: impl Iterator<Item = &'a Doc>) -> Doc {
    let mut sources = indexmap::IndexMap::<&str, Vec<&Value>>::new();
    for (key, value) in docs.flatten() {
        sources.entry(key).or_default().push(value);
    }
    sources.into_iter().map(|(key, layers)| (key.to_owned(), merge_layers(key, &layers))).collect()
}

const OWNED_WHOLE: [&str; 7] =
    ["allowedMcpServers", "availableModels", "strictKnownMarketplaces", "allowedChannelPlugins", "allowedProviders", "awsPairs", "ripgrep"];

fn pair_variables(pair: &Value) -> impl Iterator<Item = &str> {
    ["accessKeyIdVar", "secretAccessKeyVar", "sessionTokenVar"].into_iter().filter_map(move |key| pair.get(key)?.as_str())
}

fn suppressor_pairs(lower: &[Value], higher: &[Value]) -> Vec<Value> {
    let mut available = vec!["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"];
    for name in higher.iter().flat_map(pair_variables) {
        available.retain(|&var| var != name);
    }
    lower.iter().flat_map(pair_variables)
        .filter(|name| {
            let Some(index) = available.iter().position(|var| var == name) else { return false };
            available.swap_remove(index);
            true
        })
        .enumerate()
        .map(|(index, name)| json!({"accessKeyIdVar": name, "secretAccessKeyVar": format!("_PARENT_PAIR_SUPPRESSOR_{}_", index + 1)}))
        .collect()
}

fn kr(dst: Option<&Value>, src: &Value, key: &str) -> Option<Value> {
    if key == "awsPairs" {
        if let (Some(Value::Array(lower)), Value::Array(higher)) = (dst, src) {
            let mut pairs = higher.clone();
            pairs.extend(suppressor_pairs(lower, higher));
            return Some(Value::Array(pairs));
        }
    }
    if OWNED_WHOLE.contains(&key) {
        return Some(src.clone());
    }
    if let (Some(Value::Array(a)), Value::Array(b)) = (dst, src) {
        if key != "fallbackModel" {
            return Some(distinct(b.iter().chain(a)));
        }
    }
    (key == "modelPicker" || shallow_setting(key)).then(|| merge_setting(key, dst, src))
}

fn merged_value(key: &str, dst: Option<&Value>, src: &Value, customizer: Customizer) -> Value {
    if let Some(value) = customizer(dst, src, key) {
        return value;
    }
    match src {
        Value::Object(src) => {
            let mut base = match dst {
                Some(Value::Object(dst)) => dst.clone(),
                _ => Map::new(),
            };
            merge_with(&mut base, src, customizer);
            Value::Object(base)
        }
        _ => src.clone(),
    }
}

fn merge_with(dst: &mut Doc, src: &Doc, customizer: Customizer) {
    for (key, value) in src {
        let merged = merged_value(key, dst.get(key), value, customizer);
        dst.insert(key.clone(), merged);
    }
}

pub(crate) fn merge_setting(key: &str, dst: Option<&Value>, src: &Value) -> Value {
    match dst {
        Some(dst) => merge_layers(key, &[dst, src]),
        None => src.clone(),
    }
}

fn get_path<'a>(doc: &'a Doc, path: &[&str]) -> Option<&'a Value> {
    let (first, rest) = path.split_first()?;
    let mut value = doc.get(*first)?;
    for key in rest {
        value = value.as_object()?.get(*key)?;
    }
    Some(value)
}

fn set_path(doc: &mut Doc, path: &[&str], value: Option<Value>) {
    let Some((last, parents)) = path.split_last() else { return };
    match value {
        Some(value) => {
            let mut node = doc;
            for key in parents {
                let entry = node.entry(key.to_string()).or_insert_with(|| Value::Object(Map::new()));
                if !entry.is_object() {
                    *entry = Value::Object(Map::new());
                }
                node = entry.as_object_mut().expect("object");
            }
            node.insert(last.to_string(), value);
        }
        None => {
            fn remove(node: &mut Doc, path: &[&str]) {
                match path {
                    [] => {}
                    [leaf] => {
                        node.remove(*leaf);
                    }
                    [key, rest @ ..] => {
                        if let Some(Value::Object(child)) = node.get_mut(*key) {
                            remove(child, rest);
                            if child.is_empty() {
                                node.remove(*key);
                            }
                        }
                    }
                }
            }
            remove(doc, path);
        }
    }
}

fn omit(doc: &Doc, keys: &[&str]) -> Doc {
    doc.iter().filter(|(key, _)| !keys.contains(&key.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn pick(doc: &Doc, keys: &[&str]) -> Doc {
    doc.iter().filter(|(key, _)| keys.contains(&key.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn has_policy_keys(doc: &Doc) -> bool {
    doc.keys().any(|key| !COMPOSITION_KEYS.contains(&key.as_str()))
}

fn empty_tree(value: &Value) -> bool {
    matches!(value, Value::Object(object) if object.values().all(empty_tree))
}

fn applicable(doc: &Doc) -> bool {
    doc.iter().any(|(key, value)| !COMPOSITION_KEYS.contains(&key.as_str()) && !empty_tree(value))
}

fn rank(doc: Option<&Doc>) -> i32 {
    match doc {
        None => -1,
        Some(doc) if applicable(doc) => 2,
        Some(_) => 0,
    }
}

fn is_true(doc: &Doc, key: &str) -> bool {
    doc.get(key) == Some(&Value::Bool(true))
}

pub(crate) fn root() -> &'static Path {
    Path::new(if cfg!(target_os = "macos") {
        "/Library/Application Support/ClaudeCode"
    } else if cfg!(windows) {
        "C:\\Program Files\\ClaudeCode"
    } else {
        "/etc/claude-code"
    })
}

const MAX_DOCUMENT_BYTES: u64 = 2_097_152;

#[derive(Clone, Debug, PartialEq)]
pub struct Notice {
    file: String,
    path: String,
    message: String,
    fatal: bool,
    pub(crate) status_only: bool,
    pub(crate) startup_fatal: bool,
    denied: bool,
    unguarded: bool,
}

impl Notice {
    pub(crate) fn new(file: &str, path: impl Into<String>, message: String, status_only: bool, startup_fatal: bool) -> Notice {
        Notice { file: file.to_string(), path: path.into(), message, fatal: false, status_only, startup_fatal, denied: false, unguarded: false }
    }

    fn fatal(file: &str, message: String) -> Notice {
        Notice { file: file.to_string(), path: String::new(), message, fatal: true, status_only: false, startup_fatal: false, denied: false, unguarded: false }
    }

    fn error(file: &str, path: impl Into<String>, message: String) -> Notice {
        Notice { path: path.into(), ..Notice::fatal(file, message) }
    }

    fn failed(&self) -> bool {
        self.fatal && !self.unguarded
    }

    fn unreadable(file: &str, message: String, error: &std::io::Error) -> Notice {
        Notice { denied: error.kind() == std::io::ErrorKind::PermissionDenied, ..Notice::fatal(file, format!("Settings file could not be read: {message}")) }
    }

    fn warning(file: &str, path: impl Into<String>, message: String) -> Notice {
        Notice::new(file, path, message, false, false)
    }

    fn status(file: &str, path: impl Into<String>, message: String) -> Notice {
        Notice::new(file, path, message, true, false)
    }

    pub(crate) fn line(&self) -> String {
        let path = if self.path.is_empty() { String::new() } else { format!(" ({})", self.path) };
        format!("  {}{path}: {}", self.file, self.message)
    }

    pub(crate) fn file(&self) -> &str {
        &self.file
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
    }
}

fn node_error(error: &std::io::Error, syscall: &str, path: &Path) -> String {
    match crate::platform::errno(&error) {
        Some(libc::EACCES) => format!("EACCES: permission denied, {syscall} '{}'", path.display()),
        Some(libc::EPERM) => format!("EPERM: operation not permitted, {syscall} '{}'", path.display()),
        Some(libc::EISDIR) => "EISDIR: illegal operation on a directory, read".to_string(),
        _ => error.to_string(),
    }
}

fn absent(error: &std::io::Error) -> bool {
    matches!(crate::platform::errno(&error), Some(libc::ENOENT) | Some(libc::ENOTDIR))
}

fn unparseable(file: &str) -> Notice {
    Notice::fatal(file, "Managed settings document could not be parsed as a JSON object; none of its settings are in effect. Fix or remove it.".into())
}

fn read_document(path: &Path, notices: &mut Vec<Notice>) -> Option<Doc> {
    let file = path.display().to_string();
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if absent(&error) => return None,
        Err(error) => {
            let message = node_error(&error, "stat", path);
            notices.push(Notice::unreadable(&file, message, &error));
            return None;
        }
    };
    if metadata.len() > MAX_DOCUMENT_BYTES {
        return None;
    }
    let text = match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) if absent(&error) => return None,
        Err(error) => {
            let message = node_error(&error, "open", path);
            notices.push(Notice::unreadable(&file, message, &error));
            return None;
        }
    };
    parse_document(&text, &file, notices)
}

fn parse_document(text: &str, file: &str, notices: &mut Vec<Notice>) -> Option<Doc> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim().is_empty() {
        return Some(Doc::new());
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(doc)) => Some(salvage(doc, file, notices)),
        _ => {
            notices.push(unparseable(file));
            None
        }
    }
}

pub(crate) fn drop_in_dir() -> PathBuf {
    root().join("managed-settings.d")
}

fn list_drop_ins() -> std::io::Result<Vec<PathBuf>> {
    let dir = drop_in_dir();
    Ok(drop_in_names(&dir)?.into_iter().map(|name| dir.join(name)).collect())
}

fn drop_in_names(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut names: Vec<String> = std::fs::read_dir(dir)?
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file() || kind.is_symlink()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".json") && !name.starts_with('.'))
        .collect();
    names.sort();
    Ok(names)
}

pub(crate) fn drop_in_files() -> Vec<PathBuf> {
    list_drop_ins().unwrap_or_default()
}

struct FileTier {
    settings: Option<Doc>,
    has_base: bool,
    has_drop_ins: bool,
    notices: Vec<Notice>,
}

fn file_tier() -> FileTier {
    let mut notices = Vec::new();
    let mut layers = Vec::new();
    let mut has_base = false;
    let mut has_drop_ins = false;
    if let Some(doc) = read_document(&root().join("managed-settings.json"), &mut notices) {
        has_base = has_policy_keys(&doc);
        layers.push(doc);
    }
    match list_drop_ins() {
        Ok(paths) => {
            for path in paths {
                if let Some(doc) = read_document(&path, &mut notices) {
                    has_drop_ins |= has_policy_keys(&doc);
                    layers.push(doc);
                }
            }
        }
        Err(error) if absent(&error) => {}
        Err(error) => {
            let dir = drop_in_dir();
            let message = node_error(&error, "scandir", &dir);
            notices.push(Notice::fatal(&dir.display().to_string(), format!("Managed settings drop-in directory could not be read: {message}")));
        }
    }
    let settings = if layers.len() > 1 { Some(merge_documents(layers.iter())) } else { layers.pop() };
    FileTier { settings: settings.filter(has_policy_keys), has_base, has_drop_ins, notices }
}

pub(crate) fn file_settings() -> Option<Doc> {
    file_tier().settings
}

mod policy_schema;

use policy_schema::salvage;
pub(crate) use policy_schema::user_file::{read_file as read_settings_file, FileError as SettingsFileError};
pub(crate) use policy_schema::user_file::Severity as SettingsSeverity;
pub(crate) use policy_schema::user_file::edit_problems as settings_edit_problems;
pub(crate) use policy_schema::{entries_a_write_would_drop, settings_for_write};

type PlistRead = (Option<Doc>, Vec<Notice>);

static MDM: Mutex<Option<PlistRead>> = Mutex::new(None);

fn plist_tier() -> PlistRead {
    if let Some(read) = MDM.lock().unwrap_or_else(|error| error.into_inner()).as_ref() {
        return read.clone();
    }
    let read = read_plists();
    *MDM.lock().unwrap_or_else(|error| error.into_inner()) = Some(read.clone());
    read
}

pub(crate) fn refresh_plist() -> bool {
    let before = resolve();
    let read = read_plists();
    *MDM.lock().unwrap_or_else(|error| error.into_inner()) = Some(read);
    resolve() != before
}

#[cfg(target_os = "macos")]
fn username() -> Option<String> {
    // SAFETY: getpwuid returns a pointer into static storage or null; the
    // name is copied out before anything else could call it.
    unsafe {
        let entry = libc::getpwuid(libc::getuid());
        if entry.is_null() || (*entry).pw_name.is_null() {
            return None;
        }
        std::ffi::CStr::from_ptr((*entry).pw_name).to_str().ok().filter(|name| !name.is_empty()).map(str::to_string)
    }
}

#[cfg(target_os = "macos")]
fn access(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return Err(crate::platform::errno_error(libc::ENOENT));
    };
    // SAFETY: a valid NUL-terminated path.
    if unsafe { libc::access(c_path.as_ptr(), libc::R_OK) } == 0 {
        return Ok(());
    }
    Err(std::io::Error::last_os_error())
}

#[cfg(target_os = "macos")]
const PLUTIL_MAX_OUTPUT: usize = 2_097_152;

#[cfg(target_os = "macos")]
fn plutil(args: &[&str], path: &Path) -> Option<(bool, Vec<u8>)> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::Instant;
    let mut child = crate::platform::command("/usr/bin/plutil")
        .args(args)
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.take(PLUTIL_MAX_OUTPUT as u64 + 1).read_to_end(&mut out);
        out
    });
    let deadline = Instant::now() + Duration::from_millis(5000);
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
    let out = reader.join().unwrap_or_default();
    let status = status?;
    Some((status.success() && out.len() <= PLUTIL_MAX_OUTPUT, out))
}

#[cfg(target_os = "macos")]
fn unread_plist(label: &str, reason: &str) -> Notice {
    Notice::fatal(label, format!("Managed settings document ({label}) could not be read: {reason}; none of its settings are in effect."))
}

#[cfg(any(target_os = "macos", test))]
fn profile_settings(mut doc: Doc, label: &str, notices: &mut Vec<Notice>) -> Doc {
    if let Some(Value::Object(mut nested)) = doc.remove("Settings") {
        // Retention is effective only as a direct managed preference.
        for key in TRANSPORT_KEYS {
            nested.remove(key);
        }
        // A direct preference takes precedence over the wrapper.
        nested.extend(doc);
        doc = nested;
    }
    salvage(doc, label, notices)
}

#[cfg(target_os = "macos")]
fn read_plists() -> PlistRead {
    const DOMAIN: &str = "com.anthropic.claudecode";
    let mut paths = Vec::new();
    if let Some(user) = username() {
        paths.push((PathBuf::from(format!("/Library/Managed Preferences/{user}/{DOMAIN}.plist")), "per-user managed preferences"));
    }
    paths.push((PathBuf::from(format!("/Library/Managed Preferences/{DOMAIN}.plist")), "device-level managed preferences"));
    let mut notices = Vec::new();
    for (path, label) in paths {
        if let Err(error) = access(&path) {
            if !absent(&error) {
                notices.push(unread_plist(label, &node_error(&error, "access", &path)));
            }
            continue;
        }
        let converted = match plutil(&["-convert", "json", "-o", "-", "--"], &path) {
            None => {
                notices.push(unread_plist(label, "plutil did not finish converting it"));
                continue;
            }
            Some((true, out)) => out,
            Some((false, _)) => match plutil(&["-lint", "-s", "--"], &path) {
                None => {
                    notices.push(unread_plist(label, "plutil did not finish checking it"));
                    continue;
                }
                Some((true, _)) => {
                    notices.push(unread_plist(label, "it holds a value plutil cannot convert to JSON (a date or data value)"));
                    continue;
                }
                Some((false, _)) if !path.exists() => continue,
                Some((false, _)) => Vec::new(),
            },
        };
        let doc = match serde_json::from_slice::<Value>(&converted) {
            Ok(Value::Object(doc)) => Some(profile_settings(doc, label, &mut notices)),
            _ => {
                notices.push(unparseable(label));
                None
            }
        };
        return (doc.filter(has_policy_keys), notices);
    }
    (None, notices)
}

#[cfg(not(target_os = "macos"))]
fn read_plists() -> PlistRead {
    (None, Vec::new())
}

static PARENT: Mutex<Option<Result<Doc, ()>>> = Mutex::new(None);

const PARENT_LABEL: &str = "parent managed settings";

pub fn set_parent(text: Option<&str>) {
    let Some(text) = text else { return };
    let parsed = match serde_json::from_str::<Value>(text.trim()) {
        Ok(Value::Object(doc)) => Ok(doc),
        _ => {
            debug("--managed-settings ignored: invalid JSON object");
            Err(())
        }
    };
    *PARENT.lock().unwrap_or_else(|error| error.into_inner()) = Some(parsed);
}

fn parent_invalid() -> bool {
    matches!(*PARENT.lock().unwrap_or_else(|error| error.into_inner()), Some(Err(())))
}

fn parent_tier(notices: &mut Vec<Notice>) -> Option<Doc> {
    let doc = PARENT.lock().unwrap_or_else(|error| error.into_inner()).clone()?.ok().filter(|doc| !doc.is_empty())?;
    let doc = salvage(doc, PARENT_LABEL, notices);
    for key in ["managedMcpServers", "isolation", "attributionProjectPolicy"] {
        if doc.contains_key(key) {
            notices.push(Notice::warning(PARENT_LABEL, key, format!(
                "\"{key}\" is only honored from the organization's managed settings sources (server-managed, MDM, managed-settings.json), not from settings a host passes in, and was ignored here."
            )));
        }
    }
    Some(doc)
}

fn hooks_off(doc: &Doc) -> bool {
    match doc.get("disableAllHooks") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(text)) => text != "false",
        Some(_) => true,
    }
}

const PARENT_ALLOWLISTS: [&str; 4] = ["allowedMcpServers", "availableModels", "strictKnownMarketplaces", "allowedProviders"];

fn carve_out(rule: &str) -> bool {
    static CARVE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(?:Read|Edit)\((?:\./)?!").expect("carve-out pattern"));
    CARVE.is_match(rule)
}

fn trailers_disabled(doc: &Doc) -> bool {
    let attribution = doc.get("attribution").and_then(Value::as_object);
    if let Some(trailers) = attribution.and_then(|a| a.get("commitTrailers")).and_then(Value::as_bool) {
        return !trailers;
    }
    if let Some(attribution) = attribution.filter(|a| a.contains_key("commit") || a.contains_key("pr")) {
        return attribution.get("commit") == Some(&Value::String(String::new()));
    }
    doc.get("includeCoAuthoredBy").and_then(Value::as_bool) == Some(false)
}

fn restrictive_slice(parent: &Doc, admin: &Doc) -> Doc {
    let mut s = Doc::new();
    let admin_sandbox = |section: &str, key: &str| {
        admin.get("sandbox").and_then(|v| v.get(section)).and_then(|v| v.get(key)) == Some(&Value::Bool(true))
    };
    if is_true(parent, "allowManagedHooksOnly") || hooks_off(parent) {
        s.insert("allowManagedHooksOnly".into(), Value::Bool(true));
    }
    if is_true(parent, "disableSkillShellExecution") {
        s.insert("disableSkillShellExecution".into(), Value::Bool(true));
    }
    let option = |id| get_path(parent, &["pluginConfigs", id, "options", "allowManagedModsOnly"]);
    let canonical = crate::config::SEC_DEFAULT_PLUGIN;
    if let Some(value) = option(canonical).or_else(|| option("sec-default@builtin")) {
        if value != &Value::Bool(false) && (value.is_string() || value.is_number() || value.is_boolean() || value.as_array().is_some_and(|a| a.iter().all(Value::is_string))) {
            set_path(&mut s, &["pluginConfigs", canonical, "options", "allowManagedModsOnly"], Some(value.clone()));
        }
    }
    let admin_plugins_on = admin
        .get("enabledPlugins")
        .and_then(Value::as_object)
        .is_some_and(|plugins| plugins.values().any(|on| *on != Value::Bool(false)));
    if admin.get("hooks").is_none() && !admin_plugins_on {
        for key in ["allowedHttpHookUrls", "httpHookAllowedEnvVars"] {
            if parent.get(key).and_then(Value::as_array).is_some_and(Vec::is_empty) {
                s.insert(key.into(), json!([]));
            }
        }
    }
    for key in ["disableCommandPluginSources", "disableSideloadFlags", "allowManagedMcpServersOnly", "disableClaudeAiConnectors"] {
        if is_true(parent, key) {
            s.insert(key.into(), Value::Bool(true));
        }
    }
    for key in ["syncClaudeAiSkills", "syncClaudeAiPlugins"] {
        if parent.get(key) == Some(&Value::Bool(false)) {
            s.insert(key.into(), Value::Bool(false));
        }
    }
    for key in ["allowUnattendedServing", "allowWithoutSandbox"] {
        if parent.get("remoteTools").and_then(|v| v.get(key)) == Some(&Value::Bool(false)) {
            set_path(&mut s, &["remoteTools", key], Some(Value::Bool(false)));
        }
    }
    if !matches!(parent.get("disablePluginDirectory"), None | Some(Value::Bool(false))) {
        s.insert("disablePluginDirectory".into(), Value::Bool(true));
    }
    if is_true(parent, "allowManagedPermissionRulesOnly") {
        s.insert("allowManagedPermissionRulesOnly".into(), Value::Bool(true));
    }
    if parent.get("disableAutoMode") == Some(&Value::String("disable".into())) {
        s.insert("disableAutoMode".into(), Value::String("disable".into()));
    }
    if let Some(profile) = parent.get("remoteControl").and_then(|v| v.get("shareHostProfile")).and_then(Value::as_str) {
        if profile == "off" || profile == "basic" {
            set_path(&mut s, &["remoteControl", "shareHostProfile"], Some(Value::String(profile.into())));
        }
    }
    if trailers_disabled(parent) {
        set_path(&mut s, &["attribution", "commitTrailers"], Some(Value::Bool(false)));
    }
    if parent.get("attribution").and_then(|v| v.get("sessionUrl")) == Some(&Value::Bool(false)) {
        set_path(&mut s, &["attribution", "sessionUrl"], Some(Value::Bool(false)));
    }
    match parent.get("strictPluginOnlyCustomization") {
        Some(Value::Bool(true)) => {
            s.insert("strictPluginOnlyCustomization".into(), Value::Bool(true));
        }
        Some(Value::Array(surfaces)) if !surfaces.is_empty() => {
            s.insert("strictPluginOnlyCustomization".into(), Value::Array(surfaces.clone()));
        }
        _ => {}
    }
    if let Some(denied) = parent.get("deniedMcpServers").filter(|v| !v.is_null()) {
        s.insert("deniedMcpServers".into(), denied.clone());
    }
    for key in ["blockedMarketplaces", "deniedModels"] {
        if let Some(list) = parent.get(key).filter(|v| v.as_array().is_some_and(|list| !list.is_empty())) {
            s.insert(key.into(), list.clone());
        }
    }
    if admin.get("forceLoginOrgUUID").is_none() {
        if let Some(pin) = parent.get("forceLoginOrgUUID").filter(|v| truthy(v)) {
            s.insert("forceLoginOrgUUID".into(), pin.clone());
        }
    }
    for key in PARENT_ALLOWLISTS {
        if admin.get(key).is_none() {
            if let Some(list) = parent.get(key).filter(|v| truthy(v)) {
                s.insert(key.into(), list.clone());
            }
        }
    }
    if is_true(parent, "enforceAvailableModels") {
        s.insert("enforceAvailableModels".into(), Value::Bool(true));
    }
    if parent.get("availableModelsMatch") == Some(&Value::String("exact".into())) {
        s.insert("availableModelsMatch".into(), Value::String("exact".into()));
    }
    if let Some(permissions) = parent.get("permissions").and_then(Value::as_object) {
        let mut p = pick(permissions, &["deny", "ask"]);
        for key in ["deny", "ask"] {
            if let Some(Value::Array(rules)) = p.get(key) {
                let kept: Vec<Value> = rules
                    .iter()
                    .filter(|rule| {
                        let carved = rule.as_str().is_some_and(carve_out);
                        if carved {
                            debug(&format!(
                                "Ignoring {key} rule \"{}\" from the parent process's managed settings: a rule starting with \"!\" removes paths from the rules listed before it instead of restricting anything, so it is not merged into the policy rules. Spell the deny without the exception instead.",
                                rule.as_str().unwrap_or_default()
                            ));
                        }
                        !carved
                    })
                    .cloned()
                    .collect();
                p.insert(key.into(), Value::Array(kept));
            }
        }
        if permissions.get("disableBypassPermissionsMode") == Some(&Value::String("disable".into())) {
            p.insert("disableBypassPermissionsMode".into(), Value::String("disable".into()));
        }
        if permissions.get("disableAutoMode") == Some(&Value::String("disable".into())) {
            p.insert("disableAutoMode".into(), Value::String("disable".into()));
        }
        for fence in ["blockReadsOutsideWorkingDirectories", "blockWritesOutsideWorkingDirectories", "denyInsteadOfPrompting"] {
            if permissions.get(fence) == Some(&Value::Bool(true)) {
                p.insert(fence.into(), Value::Bool(true));
            }
        }
        if !is_true(admin, "allowManagedPermissionRulesOnly") {
            if let Some(allow) = permissions.get("allow").filter(|v| truthy(v)) {
                if !admin_sandbox("network", "allowManagedDomainsOnly") {
                    p.insert("allow".into(), allow.clone());
                }
            }
            if let Some(dirs) = permissions.get("additionalDirectories").filter(|v| truthy(v)) {
                p.insert("additionalDirectories".into(), dirs.clone());
            }
        }
        if !p.is_empty() {
            s.insert("permissions".into(), Value::Object(p));
        }
    }
    if let Some(sandbox) = parent.get("sandbox").and_then(Value::as_object) {
        let mut h = Doc::new();
        if let Some(network) = sandbox.get("network").and_then(Value::as_object) {
            let mut y = pick(network, &["deniedDomains"]);
            if !admin_sandbox("network", "allowManagedDomainsOnly") {
                if let Some(domains) = network.get("allowedDomains").filter(|v| truthy(v)) {
                    y.insert("allowedDomains".into(), domains.clone());
                }
            }
            if !y.is_empty() {
                h.insert("network".into(), Value::Object(y));
            }
        }
        if let Some(filesystem) = sandbox.get("filesystem").and_then(Value::as_object) {
            let mut b = pick(filesystem, &["denyRead", "denyWrite"]);
            if !admin_sandbox("filesystem", "allowManagedReadPathsOnly") {
                if let Some(paths) = filesystem.get("allowRead").filter(|v| truthy(v)) {
                    b.insert("allowRead".into(), paths.clone());
                }
            }
            if !b.is_empty() {
                h.insert("filesystem".into(), Value::Object(b));
            }
        }
        if let Some(credentials) = sandbox.get("credentials").and_then(Value::as_object) {
            let mut r = Doc::new();
            let files: Vec<Value> = credentials
                .get("files")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|file| {
                    let path = file.get("path").cloned().unwrap_or(Value::Null);
                    if file.get("mode") == Some(&Value::String("deny".into())) {
                        json!({"path": path, "mode": "deny"})
                    } else {
                        json!({"path": path, "mode": "mask", "injectHosts": []})
                    }
                })
                .collect();
            if !files.is_empty() {
                r.insert("files".into(), Value::Array(files));
            }
            let vars: Vec<Value> = credentials
                .get("envVars")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|var| var.get("mode") == Some(&Value::String("deny".into())))
                .map(|var| json!({"name": var.get("name").cloned().unwrap_or(Value::Null), "mode": "deny"}))
                .collect();
            if !vars.is_empty() {
                r.insert("envVars".into(), Value::Array(vars));
            }
            if let Some(sigv4) = credentials.get("sigv4").and_then(Value::as_object) {
                let denied: Doc = ["streaming", "presigned", "sigv4a"]
                    .iter()
                    .filter(|key| sigv4.get(**key) == Some(&Value::String("deny".into())))
                    .map(|key| (key.to_string(), Value::String("deny".into())))
                    .collect();
                r.insert("sigv4".into(), Value::Object(denied));
            }
            let lower: Vec<Value> = credentials.get("awsPairs").and_then(Value::as_array).cloned().unwrap_or_default();
            let pairs = suppressor_pairs(&lower, &[]);
            if !pairs.is_empty() {
                r.insert("awsPairs".into(), Value::Array(pairs));
            }
            if !r.is_empty() {
                h.insert("credentials".into(), Value::Object(r));
            }
        }
        let mut slice = Doc::new();
        slice.insert("sandbox".into(), Value::Object(h));
        for restriction in RESTRICTIONS.iter().filter(|restriction| restriction.path[0] == "sandbox") {
            if let Some(value) = get_path(parent, restriction.path).filter(|value| restriction.values.contains(value)) {
                set_path(&mut slice, restriction.path, Some(value.clone()));
            }
        }
        if let Some(sandbox) = slice.remove("sandbox").filter(|sandbox| sandbox.as_object().is_some_and(|h| !h.is_empty())) {
            s.insert("sandbox".into(), sandbox);
        }
    }
    s
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

pub(crate) struct Restriction {
    pub(crate) path: &'static [&'static str],
    pub(crate) values: Vec<Value>,
    pub(crate) boolean_like: bool,
}

pub(crate) static RESTRICTIONS: LazyLock<Vec<Restriction>> = LazyLock::new(|| {
    let on = || vec![Value::Bool(true)];
    let off = || vec![Value::Bool(false)];
    let text = |values: &[&str]| values.iter().map(|v| Value::String(v.to_string())).collect::<Vec<_>>();
    let entry = |path: &'static [&'static str], values: Vec<Value>| Restriction { path, values, boolean_like: false };
    vec![
        entry(&["allowManagedPermissionRulesOnly"], on()),
        entry(&["allowManagedHooksOnly"], on()),
        entry(&["allowManagedMcpServersOnly"], on()),
        entry(&["enforceAvailableModels"], on()),
        entry(&["disableAllHooks"], on()),
        entry(&["disableClaudeAiConnectors"], on()),
        entry(&["disableCommandPluginSources"], on()),
        entry(&["disableSideloadFlags"], on()),
        entry(&["disableSkillShellExecution"], on()),
        entry(&["disableRemoteControl"], on()),
        entry(&["disableAgentView"], on()),
        entry(&["disableWorkflows"], on()),
        entry(&["disableArtifact"], on()),
        entry(&["disableBundledSkills"], on()),
        entry(&["fastModePerSessionOptIn"], on()),
        entry(&["isolatePeerMachines"], on()),
        entry(&["strictPluginOnlyCustomization"], on()),
        entry(&["disableAutoMode"], text(&["disable"])),
        entry(&["disableDeepLinkRegistration"], text(&["disable"])),
        entry(&["permissions", "disableBypassPermissionsMode"], text(&["disable"])),
        entry(&["permissions", "disableAutoMode"], text(&["disable"])),
        entry(&["permissions", "blockReadsOutsideWorkingDirectories"], on()),
        entry(&["permissions", "blockWritesOutsideWorkingDirectories"], on()),
        entry(&["permissions", "denyInsteadOfPrompting"], on()),
        entry(&["disableLocalMcpServers"], on()),
        entry(&["disableWindowsBashCommandSplit"], on()),
        entry(&["disableDirectMcpSkills"], on()),
        entry(&["disableMcpEvents"], on()),
        entry(&["sandbox", "allowManagedExcludedCommandsOnly"], on()),
        entry(&["fileCheckpointingEnabled"], off()),
        entry(&["responseComparisonEnabled"], off()),
        entry(&["autoMode", "classifyAllShell"], on()),
        entry(&["worktree", "bgIsolation"], text(&["worktree"])),
        entry(&["enableArtifact"], off()),
        entry(&["enableWorkflows"], off()),
        entry(&["syncClaudeAiSkills"], off()),
        entry(&["syncClaudeAiPlugins"], off()),
        entry(&["useAutoModeDuringPlan"], off()),
        entry(&["skipDangerousModePermissionPrompt"], off()),
        entry(&["skipAutoPermissionPrompt"], off()),
        entry(&["enableAllProjectMcpServers"], off()),
        entry(&["channelsEnabled"], off()),
        entry(&["skipWebFetchPreflight"], off()),
        entry(&["skipWorkflowUsageWarning"], off()),
        entry(&["autoUploadSessions"], off()),
        entry(&["remoteControlAtStartup"], off()),
        entry(&["remoteTools", "allowUnattendedServing"], off()),
        entry(&["remoteTools", "allowWithoutSandbox"], off()),
        entry(&["autoContinueAtUsageLimit"], off()),
        Restriction { path: &["disablePluginDirectory"], values: on(), boolean_like: true },
        entry(&["attribution", "sessionUrl"], off()),
        entry(&["crossSessionInbound"], text(&["refuse", "hold"])),
        entry(&["remoteControl", "shareHostProfile"], text(&["off", "basic"])),
        entry(&["modelProposedGoals"], text(&["disabled", "alwaysAsk"])),
        entry(&["maxEffortLevel"], text(&["low", "medium", "high", "xhigh", "max"])),
        entry(&["feedbackDrafts"], text(&["off"])),
        entry(&["availableModelsMatch"], text(&["exact"])),
        entry(&["askUserQuestionTimeout"], text(&["never"])),
        entry(&["dialogExpiry"], text(&["never"])),
        entry(&["sandbox", "enabled"], on()),
        entry(&["sandbox", "failIfUnavailable"], on()),
        entry(&["sandbox", "autoAllowBashIfSandboxed"], off()),
        entry(&["sandbox", "allowUnsandboxedCommands"], off()),
        entry(&["sandbox", "enableWeakerNestedSandbox"], off()),
        entry(&["sandbox", "enableWeakerNetworkIsolation"], off()),
        entry(&["sandbox", "allowAppleEvents"], off()),
        entry(&["sandbox", "allowNestedUserNamespaces"], off()),
        entry(&["sandbox", "allowNewRepositories"], off()),
        entry(&["sandbox", "windows", "backend"], text(&["sandboxuser"])),
        entry(&["sandbox", "network", "allowManagedDomainsOnly"], on()),
        entry(&["sandbox", "network", "strictAllowlist"], on()),
        entry(&["sandbox", "network", "allowAllUnixSockets"], off()),
        entry(&["sandbox", "network", "allowLocalBinding"], off()),
        entry(&["sandbox", "filesystem", "allowManagedReadPathsOnly"], on()),
        entry(&["sandbox", "filesystem", "disabled"], off()),
        entry(&["sandbox", "credentials", "allowPlaintextInject"], off()),
        entry(&["sandbox", "credentials", "sigv4", "streaming"], text(&["deny"])),
        entry(&["sandbox", "credentials", "sigv4", "presigned"], text(&["deny"])),
        entry(&["sandbox", "credentials", "sigv4", "sigv4a"], text(&["deny"])),
        entry(&["isolation", "required"], on()),
        entry(&["isolation", "persistHome"], off()),
    ]
});

impl Restriction {
    pub(crate) fn read(&self, doc: &Doc) -> Option<Value> {
        let value = get_path(doc, self.path)?.clone();
        Some(if self.boolean_like && value != Value::Bool(false) { Value::Bool(true) } else { value })
    }
}

fn strictest(merged: &mut Doc, tiers: &[&Doc]) {
    let top = tiers[0];
    for restriction in RESTRICTIONS.iter() {
        let strictest = tiers
            .iter()
            .filter_map(|tier| restriction.read(tier))
            .filter_map(|value| restriction.values.iter().position(|candidate| *candidate == value))
            .min();
        match strictest {
            Some(index) => set_path(merged, restriction.path, Some(restriction.values[index].clone())),
            None if get_path(top, restriction.path).is_none() && get_path(merged, restriction.path).is_some() => {
                set_path(merged, restriction.path, None)
            }
            None => {}
        }
    }
    if merged.get("strictPluginOnlyCustomization") != Some(&Value::Bool(true)) {
        let surfaces = distinct(
            tiers.iter().filter_map(|tier| tier.get("strictPluginOnlyCustomization")?.as_array()).flatten(),
        );
        if surfaces.as_array().is_some_and(|surfaces| !surfaces.is_empty()) {
            merged.insert("strictPluginOnlyCustomization".into(), surfaces);
        } else if top.get("strictPluginOnlyCustomization").is_none() {
            merged.remove("strictPluginOnlyCustomization");
        }
    }
}

pub(crate) const CREDENTIAL_HELPERS: [&str; 7] =
    ["apiKeyHelper", "customHeadersHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper", "proxyAuthHelper"];

fn highest_only(key: &str) -> bool {
    CREDENTIAL_HELPERS.contains(&key)
        || COMPOSITION_KEYS.contains(&key)
        || matches!(
            key,
            "forceLoginOrgUUID"
                | "allowedAdminConsoleOrgUUIDs"
                | "forceLoginMethod"
                | "forceLoginGatewayUrl"
                | "gatewayInternalNetworks"
                | "parentSettingsBehavior"
                | "env"
                | "modelPicker"
                | "policyHelper"
                | "policyHelpers"
        )
}

fn platform() -> &'static str {
    crate::platform::platform().as_str()
}

fn lower_tier(doc: &Doc) -> Doc {
    let mut out: Doc = doc.iter().filter(|(key, _)| !highest_only(key)).map(|(k, v)| (k.clone(), v.clone())).collect();
    for path in [&["permissions", "defaultMode"][..], &["modelPicker", "replaceBuiltInOptions"][..]] {
        set_path(&mut out, path, None);
    }
    let covers_platform = get_path(&out, &["sandbox", "enabledPlatforms"])
        .map(|platforms| platforms.as_array().is_some_and(|platforms| platforms.iter().any(|p| p.as_str() == Some(platform()))));
    match covers_platform {
        Some(true) => set_path(&mut out, &["sandbox", "enabledPlatforms"], None),
        Some(false) => {
            out.remove("sandbox");
        }
        None => {}
    }
    out
}

fn model_overrides(merged: &mut Doc, tiers: &[&Doc]) {
    let models = tiers.iter().position(|tier| tier.contains_key("availableModels"));
    let overrides = tiers.iter().position(|tier| tier.contains_key("modelOverrides"));
    match overrides {
        Some(at) if models.is_none_or(|models| at <= models) => {
            merged.insert("modelOverrides".into(), tiers[at]["modelOverrides"].clone());
        }
        _ => {
            merged.remove("modelOverrides");
        }
    }
}

fn admin_of(tiers: &[&Doc], merge: bool, demoted: usize) -> (Option<Doc>, bool) {
    let Some(top) = tiers.first() else { return (None, false) };
    let winner = omit(top, &["managedSourcesBehavior"]);
    let merging = merge && tiers.len() >= 2;
    if !merging && demoted == 0 {
        return (Some(winner), false);
    }
    let from = if merging { 1 } else { tiers.len() - demoted };
    let lower: Vec<Doc> = tiers[from..].iter().map(|tier| lower_tier(tier)).collect();
    let mut all: Vec<&Doc> = vec![*top];
    all.extend(lower.iter());
    if !merging {
        let mut admin = winner;
        strictest(&mut admin, &all);
        return (Some(admin), false);
    }
    let mut merged = Doc::new();
    for tier in lower.iter().rev() {
        merge_with(&mut merged, tier, kr);
    }
    merge_with(&mut merged, &winner, kr);
    strictest(&mut merged, &all);
    model_overrides(&mut merged, &all);
    (Some(merged), true)
}

fn telemetry_variable(name: &str) -> bool {
    name.starts_with("OTEL_EXPORTER_OTLP_")
        || name.starts_with("ANT_OTEL_EXPORTER_OTLP_")
        || matches!(
            name,
            "OTEL_LOG_RAW_API_BODIES"
                | "OTEL_LOG_USER_PROMPTS"
                | "OTEL_LOG_ASSISTANT_RESPONSES"
                | "OTEL_LOG_TOOL_CONTENT"
                | "OTEL_LOG_TOOL_DETAILS"
                | "OTEL_LOG_MANAGED_SETTINGS"
                | "OTEL_LOGS_EXPORTER"
                | "ENABLE_BETA_TRACING_DETAILED"
                | "BETA_TRACING_ENDPOINT"
                | "ANT_OTEL_LOGS_EXPORTER"
        )
}

fn helper_variables(helper: &str) -> &'static [&'static str] {
    match helper {
        "apiKeyHelper" | "customHeadersHelper" => &["ANTHROPIC_BASE_URL", "_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL"],
        "awsAuthRefresh" | "awsCredentialExport" => &[
            "CLAUDE_CODE_USE_BEDROCK",
            "CLAUDE_CODE_USE_ANTHROPIC_AWS",
            "CLAUDE_CODE_USE_MANTLE",
            "ANTHROPIC_BEDROCK_BASE_URL",
            "ANTHROPIC_AWS_BASE_URL",
            "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
        ],
        "gcpAuthRefresh" => &[
            "CLAUDE_CODE_USE_VERTEX",
            "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
            "ANTHROPIC_VERTEX_BASE_URL",
            "ANTHROPIC_GOOGLE_CLOUD_BASE_URL",
        ],
        _ => &[],
    }
}

fn env_union(tiers: &[&Doc]) -> Doc {
    let mut seen = HashMap::<String, (usize, &Value)>::new();
    let mut out = Doc::new();
    let mut telemetry_claimed = false;
    for (index, tier) in tiers.iter().enumerate() {
        let lower = index > 0;
        let otel_helper = tier.get("otelHeadersHelper").and_then(Value::as_str).is_some_and(|h| !h.trim().is_empty());
        let helper_owned: Vec<&str> = ["apiKeyHelper", "customHeadersHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh"]
            .iter()
            .filter(|helper| tier.get(**helper).and_then(Value::as_str).is_some_and(|h| !h.trim().is_empty()))
            .flat_map(|helper| helper_variables(helper).iter().copied())
            .collect();
        let mut claims_telemetry = otel_helper;
        let Some(env) = tier.get("env").and_then(Value::as_object) else {
            if claims_telemetry {
                telemetry_claimed = true;
            }
            continue;
        };
        for (name, value) in env {
            let upper = name.to_uppercase();
            let telemetry = telemetry_variable(&upper);
            if telemetry && value.as_str().is_some_and(|v| v.trim().is_empty()) {
                continue;
            }
            if telemetry && (telemetry_claimed || (lower && otel_helper)) {
                continue;
            }
            if let Some(&(owner, earlier)) = seen.get(&upper) {
                if owner == index {
                    out.insert(name.clone(), value.clone());
                } else if !out.contains_key(name) {
                    out.insert(name.clone(), earlier.clone());
                }
                continue;
            }
            if lower && helper_owned.contains(&upper.as_str()) {
                continue;
            }
            out.insert(name.clone(), value.clone());
            seen.insert(upper, (index, value));
            if telemetry {
                claims_telemetry = true;
            }
        }
        if claims_telemetry {
            telemetry_claimed = true;
        }
    }
    out
}

struct Composition {
    tiers: Vec<(Doc, Tier)>,
    admin: Option<Doc>,
    parent_slice: Option<Doc>,
    merged: bool,
    present: [bool; 3],
    composed: [bool; 3],
    parent_layers: bool,
}

fn compose(remote: Option<&Doc>, mdm: Option<&Doc>, file: Option<&Doc>, parent: Option<&Doc>) -> Composition {
    compose_ranked(remote, mdm, file, parent, false)
}

fn compose_ranked(remote: Option<&Doc>, mdm: Option<&Doc>, file: Option<&Doc>, parent: Option<&Doc>, substitutes_only: bool) -> Composition {
    let j = remote.filter(|doc| has_policy_keys(doc));
    let h = mdm.filter(|doc| has_policy_keys(doc));
    let s = file.filter(|doc| has_policy_keys(doc));
    let (v, q, ne) = (if substitutes_only { 1 } else { rank(j) }, rank(h), rank(s));
    let remote_leads = j.is_some() && v >= q.max(ne);
    let mdm_leads = h.is_some() && q >= ne;
    let remote_demoted = j.is_some() && !remote_leads;
    let n = if remote_demoted { None } else { j };
    let mdm_demoted = h.is_some() && !mdm_leads && n.is_none();
    let te = if mdm_demoted { None } else { h };
    let merge_mode = [(remote, remote_leads), (mdm, mdm_leads), (file, s.is_some())]
        .into_iter()
        .find(|(doc, leads)| doc.is_some_and(|doc| doc.contains_key("managedSourcesBehavior") || *leads))
        .and_then(|(doc, _)| doc?.get("managedSourcesBehavior")?.as_str())
        == Some("merge");
    let mut tiers: Vec<(Doc, Tier)> = Vec::new();
    for (doc, tier) in [(n, Tier::Remote), (te, Tier::Plist), (s, Tier::File)] {
        if let Some(doc) = doc {
            tiers.push((doc.clone(), tier));
        }
    }
    let mut demoted = 0;
    for (demote, doc, tier) in [(remote_demoted, j, Tier::Remote), (mdm_demoted, h, Tier::Plist)] {
        if let (true, Some(doc)) = (demote, doc) {
            tiers.push((doc.clone(), tier));
            demoted += 1;
        }
    }
    let refs: Vec<&Doc> = tiers.iter().map(|(doc, _)| doc).collect();
    let (mut admin, merged) = admin_of(&refs, merge_mode, demoted);
    if let Some(admin) = &mut admin {
        if let Some(command) = [h, s].into_iter().flatten().find_map(gateway_header_command) {
            admin.insert("customHeadersHelper".into(), Value::String(command.to_owned()));
        }
    }
    let contributes =
        |doc: Option<&Doc>| doc.is_some_and(|doc| refs.first().is_some_and(|top| **top == *doc) || doc.keys().any(|key| !highest_only(key)));
    let composed = [contributes(n), contributes(te), contributes(s)];
    let any = |test: &dyn Fn(&Doc) -> bool| refs.iter().any(|tier| test(tier));
    let mut decided = Doc::new();
    if any(&|tier: &Doc| is_true(tier, "allowManagedPermissionRulesOnly")) {
        decided.insert("allowManagedPermissionRulesOnly".into(), Value::Bool(true));
    }
    if let Some(admin) = &admin {
        for key in ["forceLoginOrgUUID", "hooks", "enabledPlugins", "allowedMcpServers"].iter().chain(PARENT_ALLOWLISTS.iter()) {
            if let Some(value) = admin.get(*key) {
                decided.insert(key.to_string(), value.clone());
            }
        }
    }
    if any(&|tier: &Doc| get_path(tier, &["sandbox", "network", "allowManagedDomainsOnly"]) == Some(&Value::Bool(true))) {
        set_path(&mut decided, &["sandbox", "network", "allowManagedDomainsOnly"], Some(Value::Bool(true)));
    }
    if any(&|tier: &Doc| get_path(tier, &["sandbox", "filesystem", "allowManagedReadPathsOnly"]) == Some(&Value::Bool(true))) {
        set_path(&mut decided, &["sandbox", "filesystem", "allowManagedReadPathsOnly"], Some(Value::Bool(true)));
    }
    let no_admin_tier = !n.is_some_and(applicable) && !te.is_some_and(applicable) && !s.is_some_and(applicable);
    let parent_layers = no_admin_tier
        || admin.as_ref().is_none_or(|admin| admin.get("parentSettingsBehavior").and_then(Value::as_str) == Some("merge"));
    let parent_slice = parent
        .filter(|_| parent_layers)
        .map(|parent| restrictive_slice(parent, &decided))
        .filter(|slice| !slice.is_empty());
    Composition {
        tiers,
        admin,
        parent_slice,
        merged,
        present: [n.is_some(), te.is_some(), s.is_some()],
        composed,
        parent_layers,
    }
}

#[derive(Clone, Debug)]
pub struct Resolution {
    pub winner: Tier,
    pub merged: Option<Vec<Tier>>,
    pub sources: Vec<Tier>,
    file_has_base: bool,
    file_has_drop_ins: bool,
    helper: Option<HelperLabel>,
}

#[derive(Clone, Copy, Debug)]
struct HelperLabel {
    remote_slot: bool,
    default_payload: bool,
    merged_over: Option<Tier>,
}

static LAST: Mutex<Option<Resolution>> = Mutex::new(None);

static LOAD: Mutex<(Vec<Notice>, bool)> = Mutex::new((Vec::new(), false));

static TIERS: Mutex<(Vec<Doc>, Option<Doc>)> = Mutex::new((Vec::new(), None));

pub fn admin_tiers() -> Vec<Doc> {
    TIERS.lock().unwrap_or_else(|error| error.into_inner()).0.clone()
}

pub fn all_tiers() -> Vec<Doc> {
    let tiers = TIERS.lock().unwrap_or_else(|error| error.into_inner());
    tiers.0.iter().cloned().chain(tiers.1.clone()).collect()
}

/// Whether any managed tier of the last load, outranked or not, sets `key` to `value`.
pub(crate) fn any_tier_sets(key: &str, value: &Value) -> bool {
    let tiers = TIERS.lock().unwrap_or_else(|error| error.into_inner());
    tiers.0.iter().chain(tiers.1.iter()).any(|doc| doc.get(key) == Some(value))
}

pub fn policy_unreadable() -> bool {
    if crate::policy_helpers::tier().is_some_and(|tier| !tier.remote_slot) {
        return false;
    }
    let load = LOAD.lock().unwrap_or_else(|error| error.into_inner());
    load.0.iter().any(|notice| notice.fatal) || load.1
}

pub fn models_held_closed() -> bool {
    if crate::policy_helpers::tier().is_some_and(|tier| !tier.remote_slot) {
        return false;
    }
    LOAD.lock().unwrap_or_else(|error| error.into_inner()).0.iter().any(|notice| notice.fatal && !notice.denied)
}

pub(crate) fn load_failed() -> bool {
    let _ = resolve();
    LOAD.lock().unwrap_or_else(|error| error.into_inner()).0.iter().any(|notice| notice.fatal)
}

pub(crate) fn load_records_name(keys: &[&str]) -> bool {
    let _ = resolve();
    records_name(&LOAD.lock().unwrap_or_else(|error| error.into_inner()).0, keys)
}

fn records_name(records: &[Notice], keys: &[&str]) -> bool {
    records.iter().any(|notice| notice.file != PARENT_LABEL && (notice.fatal || keys.contains(&notice.path.as_str())))
}

/// Whether the records of the last settings load keep `key` at its most
/// restrictive: a managed file that did not load, an error, or a warning
/// about `key` itself.
pub(crate) fn load_records_bind(key: &str) -> bool {
    let load = LOAD.lock().unwrap_or_else(|error| error.into_inner());
    records_bind(&load.0, key) || load.1
}

fn records_bind(records: &[Notice], key: &str) -> bool {
    records.iter().any(|notice| notice.path.is_empty() || notice.fatal || (notice.path == key && !notice.status_only))
}

/// Whether a managed tier of this computer sets `key` to `value`: MDM,
/// managed-settings.json with its drop-ins, or a policy helper that does
/// not stand in for server-managed settings.
pub(crate) fn machine_tiers_set(key: &str, value: &Value) -> bool {
    let Read { file, mdm, .. } = read_tiers();
    let helper = crate::policy_helpers::tier().filter(|tier| !tier.remote_slot).map(|tier| tier.settings);
    [mdm, file.settings, helper].into_iter().flatten().any(|doc| doc.get(key) == Some(value))
}

pub(crate) fn admin_sources_set(key: &str) -> bool {
    let Read { file, mdm, remote, .. } = read_tiers();
    let set = [remote.as_ref(), mdm.as_ref(), file.settings.as_ref()].into_iter().flatten().any(|doc| doc.contains_key(key));
    set
}

pub(crate) fn admin_tier_value(key: &str) -> Option<Value> {
    let policy = resolve()?;
    if policy.contains_key(key) {
        return None;
    }
    let Read { file, mdm, parent, .. } = read_tiers();
    [mdm, file.settings, parent].into_iter().flatten().find_map(|mut doc| doc.remove(key))
}

pub(crate) const UNLOADED_HOOKS_NOTICE: &str =
    "Some checks your organization set up (hooks) did not load, so they are not running in this session. Ask your admin to look at Claude Code's managed settings.";

pub(crate) fn unloaded_hooks() -> usize {
    let policy = resolve();
    let disabled = policy.as_ref().is_some_and(|policy| policy.get("disableAllHooks") == Some(&Value::Bool(true)));
    let ruled: Vec<Notice> = {
        let state = remote_state();
        match &state.status {
            Some(Status::StaleCache { failure, .. }) if failure.kind == ErrorKind::RuledEmpty => state.rulings.clone(),
            _ => Vec::new(),
        }
    };
    let load = LOAD.lock().unwrap_or_else(|error| error.into_inner());
    unloaded_hook_records(&load.0, &ruled, disabled)
}

fn unloaded_hook_records(records: &[Notice], ruled: &[Notice], hooks_disabled: bool) -> usize {
    if hooks_disabled {
        return 0;
    }
    records
        .iter()
        .filter(|notice| notice.fatal && (notice.path == "hooks" || notice.path.starts_with("hooks.")))
        .filter(|notice| !ruled.iter().any(|rule| rule.file == notice.file && rule.path == notice.path))
        .count()
}

pub(crate) fn gateway_login() -> bool {
    resolve().is_some_and(|policy| {
        policy.get("forceLoginMethod").and_then(Value::as_str) == Some("gateway") || policy.get("forceLoginGatewayUrl").is_some_and(|url| !url.is_null())
    })
}

pub(crate) fn append_startup_warnings(errors: &mut Vec<SettingsFileError>) {
    let load = LOAD.lock().unwrap_or_else(|error| error.into_inner());
    errors.extend(load.0.iter()
        .filter(|n| !n.status_only && !n.fatal && !n.startup_fatal)
        .map(|n| SettingsFileError::warning(&n.file, n.path.clone(), n.message.clone())));
}

pub fn report_load_errors() {
    let notices = LOAD.lock().unwrap_or_else(|error| error.into_inner()).0.clone();
    let helper = crate::policy_helpers::warnings();
    if notices.is_empty() && helper.is_empty() {
        return;
    }
    let mut blocks = Vec::new();
    if !notices.is_empty() {
        let header = if notices.iter().any(Notice::failed) {
            "Managed settings failed to load; policies from the failed source are NOT in effect:"
        } else {
            "Managed settings contain invalid entries (remaining valid policies are still enforced):"
        };
        let lines: Vec<String> = notices.iter().map(Notice::line).collect();
        blocks.push(format!("{header}\n{}", lines.join("\n")));
    }
    if !helper.is_empty() {
        let lines: Vec<String> = helper.iter().map(Notice::line).collect();
        blocks.push(format!("Managed settings notices:\n{}", lines.join("\n")));
    }
    eprintln!("{}", blocks.join("\n"));
}

pub fn doctor_records() -> (Vec<String>, Vec<String>) {
    let _ = resolve();
    let notices = LOAD.lock().unwrap_or_else(|error| error.into_inner()).0.clone();
    let mut invalid = Vec::new();
    let mut status = Vec::new();
    for notice in notices.iter().chain(crate::policy_helpers::warnings().iter()) {
        if notice.status_only {
            status.push(format!("- {}", notice.message));
        } else {
            let place = [notice.file.as_str(), notice.path.as_str()].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" \u{203a} ");
            invalid.push(if place.is_empty() { format!("- {}", notice.message) } else { format!("- {place}: {}", notice.message) });
        }
    }
    status.extend(sandbox_managed_only_notices().into_iter().map(|notice| format!("- {notice}")));
    status.extend(document_link_warnings(&root()).into_iter().map(|(warning, fix)| format!("- {warning}   {fix}")));
    (invalid, status)
}

pub(crate) fn status_records() -> Vec<String> {
    let _ = resolve();
    let notices = LOAD.lock().unwrap_or_else(|error| error.into_inner()).0.clone();
    let mut status: Vec<String> = notices
        .iter()
        .chain(crate::policy_helpers::warnings().iter())
        .filter(|notice| notice.status_only)
        .map(|notice| notice.message.clone())
        .collect();
    status.extend(sandbox_managed_only_notices());
    status.extend(document_link_warnings(&root()).into_iter().map(|(warning, fix)| format!("{warning} {fix}")));
    status
}

#[derive(Debug, PartialEq)]
enum Link {
    Inside,
    Outside,
    Unverified,
}

fn walk_link(folder: &Path, segments: &[&str]) -> Option<Link> {
    let is_link = |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
    let path = segments.iter().fold(folder.to_path_buf(), |path, segment| path.join(segment));
    if is_link(folder) {
        return Some(Link::Outside);
    }
    let mut walked = folder.to_path_buf();
    if !segments.iter().any(|segment| {
        walked.push(segment);
        is_link(&walked)
    }) {
        return None;
    }
    let real = |path: &Path| match crate::platform::canonicalize(path) {
        Ok(real) => Ok(real),
        Err(error) if absent(&error) => Err(true),
        Err(_) => Err(false),
    };
    match (real(&path), real(folder)) {
        (Err(true), _) | (_, Err(true)) => None,
        (Err(false), _) | (_, Err(false)) => Some(Link::Unverified),
        (Ok(target), Ok(home)) if target.starts_with(&home) => Some(Link::Inside),
        _ => Some(Link::Outside),
    }
}

fn document_link_warnings(folder: &Path) -> Vec<(String, String)> {
    let drop_ins = drop_in_names(&folder.join("managed-settings.d")).unwrap_or_default();
    let mut documents: Vec<Vec<String>> = vec![vec!["managed-settings.json".into()]];
    documents.extend(drop_ins.into_iter().map(|name| vec!["managed-settings.d".to_string(), name]));
    documents.push(vec!["managed-mcp.json".into()]);
    documents
        .into_iter()
        .filter_map(|segments| {
            let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
            let path = segments.iter().fold(folder.to_path_buf(), |path, segment| path.join(segment));
            if std::fs::symlink_metadata(&path).is_err() {
                return None;
            }
            let link = walk_link(folder, &segments)?;
            let named = format!("{}: {} is reached through a link", path.display(), segments.last().copied().unwrap_or_default());
            let warning = match link {
                Link::Inside => return None,
                Link::Outside => format!("{named} that leads outside {}.", folder.display()),
                Link::Unverified => format!("{named}, and Claude Code couldn't tell whether the link leads outside {}.", folder.display()),
            };
            let read = std::fs::read(&path).is_ok();
            Some((
                if read { format!("{warning} Claude Code still reads it.") } else { warning },
                "Suggested fix: Ask your administrator to replace the link with the file or folder it points to.".to_string(),
            ))
        })
        .collect()
}

fn sandbox_managed_only_notices() -> Vec<String> {
    let read = read_tiers();
    let mut tiers: Vec<Value> = [read.file.settings, read.mdm, read.remote, read.parent].into_iter().flatten().map(Value::Object).collect();
    let sources = config::settings_sources();
    tiers.extend(sources.iter().filter(|(name, _)| name == "policySettings").map(|(_, value)| value.clone()));
    let files: Vec<(String, &Value)> = sources
        .iter()
        .filter_map(|(name, value)| {
            let base = config::settings_base(name)?;
            let file = match name.as_str() {
                "userSettings" => base.join("settings.json"),
                "projectSettings" => config::project_config_root().unwrap_or(&base).join(".claude/settings.json"),
                "localSettings" => config::local_settings_file(&base),
                "flagSettings" => base,
                _ => return None,
            };
            Some((file.display().to_string(), value))
        })
        .collect();
    managed_only_notices(&tiers, &files)
}

fn managed_only_notices(tiers: &[Value], files: &[(String, &Value)]) -> Vec<String> {
    const LISTS: [(&str, &str, &str, &str); 3] = [
        ("/sandbox/filesystem/allowManagedReadPathsOnly", "/sandbox/filesystem/allowRead", "allowManagedReadPathsOnly", "allowRead paths"),
        ("/sandbox/network/allowManagedDomainsOnly", "/sandbox/network/allowedDomains", "allowManagedDomainsOnly", "allowed domains (and WebFetch domain rules)"),
        ("/sandbox/allowManagedExcludedCommandsOnly", "/sandbox/excludedCommands", "allowManagedExcludedCommandsOnly", "excluded commands"),
    ];
    let mut notices: Vec<String> = Vec::new();
    for (switch, list, key, what) in LISTS {
        if !tiers.iter().any(|tier| tier.pointer(switch) == Some(&Value::Bool(true))) {
            continue;
        }
        let path = list.trim_start_matches('/').replace('/', ".");
        for (file, settings) in files {
            let count = settings.pointer(list).and_then(Value::as_array).map_or(0, Vec::len);
            if count == 0 {
                continue;
            }
            let entries = if count == 1 { "entry".to_string() } else { format!("{count} entries") };
            let notice = format!(
                "{path} is ignored \u{2014} managed settings set {key}, so only {what} from managed settings are honored. The {entries} in {file} will NOT apply (see https://code.claude.com/docs/en/settings#sandbox-settings)."
            );
            if !notices.contains(&notice) {
                notices.push(notice);
            }
        }
    }
    notices
}

struct Read {
    file: FileTier,
    mdm: Option<Doc>,
    remote: Option<Doc>,
    substitutes_only: bool,
    parent: Option<Doc>,
    notices: Vec<Notice>,
}

pub(crate) fn machine_settings() -> Option<Doc> {
    let file = file_settings();
    let (mdm, _) = plist_tier();
    compose(None, mdm.as_ref(), file.as_ref(), None).admin
}

fn gateway_header_command(doc: &Doc) -> Option<&str> {
    doc.get("forceLoginGatewayUrl")?.as_str().filter(|url| !url.is_empty())?;
    doc.get("customHeadersHelper")?.as_str().filter(|command| !command.trim().is_empty())
}

fn machine_header_command<'a>(doc: &'a Doc, gateway: &str) -> Option<&'a str> {
    if let Some(url) = doc.get("forceLoginGatewayUrl") {
        if !crate::gateway_signin::address::same_gateway(url.as_str(), gateway) {
            return None;
        }
    }
    doc.get("customHeadersHelper")?.as_str().filter(|command| !command.trim().is_empty())
}

pub(crate) async fn gateway_headers(gateway: &str) -> Option<crate::api::custom_headers_helper::Sent> {
    let machine = machine_settings()?;
    let command = machine_header_command(&machine, gateway)?;
    Some(crate::api::custom_headers_helper::gateway(command).await)
}

fn read_tiers() -> Read {
    let file = file_tier();
    let (mdm, mdm_notices) = plist_tier();
    let mut notices = file.notices.clone();
    notices.extend(mdm_notices);
    let machine = compose(None, mdm.as_ref(), file.settings.as_ref(), None).admin;
    notices.extend(machine.as_ref().and_then(ignored_admin_console_list));
    let (remote, substitutes_only) = remote_policy(&mut notices);
    notices.extend(remote_rulings());
    let parent = parent_tier(&mut notices);
    Read { file, mdm, remote, substitutes_only, parent, notices }
}

fn remote_policy(notices: &mut Vec<Notice>) -> (Option<Doc>, bool) {
    let Some(mut doc) = remote_tier() else { return (None, false) };
    doc.remove("allowedAdminConsoleOrgUUIDs");
    let (doc, substitutes_only) = policy_schema::salvage_ranked(doc, "remote managed settings", notices);
    (Some(doc), substitutes_only)
}

fn ignored_admin_console_list(machine: &Doc) -> Option<Notice> {
    (machine.contains_key("forceLoginOrgUUID") && machine.contains_key("allowedAdminConsoleOrgUUIDs")).then(|| {
        Notice::status("managed settings", "allowedAdminConsoleOrgUUIDs", "allowedAdminConsoleOrgUUIDs, because forceLoginOrgUUID is also set on this computer and takes priority".into())
    })
}

pub(crate) fn gateway_refusal() -> Option<&'static str> {
    let policy = resolve();
    if policy_unreadable() {
        return Some("Unable to read managed policy settings, which may restrict the API providers this machine may use (allowedProviders), so the Cloud gateway server will not start here. Contact your administrator.");
    }
    if policy.as_ref().is_some_and(|doc| doc.contains_key("allowedProviders"))
        || all_tiers().iter().any(|doc| doc.contains_key("allowedProviders"))
    {
        return Some("This machine's managed settings restrict which API providers Claude Code may use (allowedProviders), so it cannot run the Cloud gateway server, whose upstreams are configured outside that policy.\n\nTo continue: run `claude gateway` on a host without an allowedProviders policy, or ask your administrator.");
    }
    let read = read_tiers();
    let machine = compose(None, read.mdm.as_ref(), read.file.settings.as_ref(), None);
    if read.notices.iter().any(|notice| notice.path == "enforceAnthropicSignIn") {
        return Some("Unable to read whether this machine's managed settings require a sign-in to Anthropic (enforceAnthropicSignIn), so the Cloud gateway server will not start here. Contact your administrator.");
    }
    if machine.admin.as_ref().is_some_and(|doc| is_true(doc, "enforceAnthropicSignIn")) {
        return Some("This machine's managed settings require a sign-in to Anthropic for each Claude Code session (enforceAnthropicSignIn), so it cannot run the Cloud gateway server, whose upstreams are configured outside that policy.\n\nTo continue: run `claude gateway` on a host without an enforceAnthropicSignIn policy, or ask your administrator.");
    }
    None
}

pub(crate) fn helper_base() -> (Option<Doc>, Option<Tier>, Vec<Notice>) {
    let mut notices = Vec::new();
    let file = file_tier();
    let (mdm, mdm_notices) = plist_tier();
    let (remote, substitutes_only) = remote_policy(&mut Vec::new());
    let parent = parent_tier(&mut Vec::new());
    notices.extend(mdm_notices);
    notices.extend(file.notices.clone());
    let composition = compose_ranked(remote.as_ref(), mdm.as_ref(), file.settings.as_ref(), parent.as_ref(), substitutes_only);
    let [has_remote, has_mdm, has_file] = composition.present;
    let (base, origin) = if has_remote {
        (remote, Some(Tier::Remote))
    } else if has_mdm {
        (mdm, Some(Tier::Plist))
    } else if has_file {
        (file.settings, Some(Tier::File))
    } else if composition.parent_slice.is_some() {
        (parent, Some(Tier::Parent))
    } else {
        (None, None)
    };
    (base, origin, notices)
}

pub(crate) fn remote_doc() -> Option<Doc> {
    remote_tier().map(|doc| salvage(doc, "remote managed settings", &mut Vec::new()))
}

pub(crate) fn strict_issues(doc: &Doc) -> Vec<String> {
    policy_schema::strict_issues(doc)
}

pub(crate) fn salvage_payload(doc: Doc, file: &str) -> (Doc, Vec<Notice>) {
    let mut notices = Vec::new();
    let doc = salvage(doc, file, &mut notices);
    (doc, notices)
}

pub(crate) fn withhold_unverified(doc: Doc) -> Doc {
    unverified_view(doc)
}

const HELPER_WHOLE: [&str; 5] = ["forceLoginOrgUUID", "gatewayInternalNetworks", "allowedHttpHookUrls", "httpHookAllowedEnvVars", "allowRead"];

fn ie(dst: Option<&Value>, src: &Value, key: &str) -> Option<Value> {
    if HELPER_WHOLE.contains(&key) {
        return Some(src.clone());
    }
    kr(dst, src, key)
}

fn helper_over(base: &Doc, helper: &Doc) -> Doc {
    let mut merged = Doc::new();
    merge_with(&mut merged, base, ie);
    merge_with(&mut merged, helper, ie);
    if let (Some(Value::Object(lower)), Some(Value::Object(higher))) = (base.get("env"), helper.get("env")) {
        let mut by_name = HashMap::new();
        for (name, value) in higher {
            by_name.entry(name.to_uppercase()).or_insert(value);
        }
        let mut env = Doc::new();
        for (name, value) in lower {
            let replaced = by_name.get(&name.to_uppercase()).copied().unwrap_or(value);
            env.insert(name.clone(), replaced.clone());
        }
        for (name, value) in higher {
            env.insert(name.clone(), value.clone());
        }
        merged.insert("env".into(), Value::Object(env));
    }
    merged
}

const HOST_MODEL_VARIABLES: [&str; 33] = [
    "ANTHROPIC_MODEL",
    "ANTHROPIC_DEFAULT_MODEL",
    "ANTHROPIC_DEFAULT_FABLE_MODEL",
    "ANTHROPIC_DEFAULT_FABLE_MODEL_DESCRIPTION",
    "ANTHROPIC_DEFAULT_FABLE_MODEL_NAME",
    "ANTHROPIC_DEFAULT_FABLE_MODEL_SUPPORTED_CAPABILITIES",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL_DESCRIPTION",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL_NAME",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL_SUPPORTED_CAPABILITIES",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL_DESCRIPTION",
    "ANTHROPIC_DEFAULT_OPUS_MODEL_NAME",
    "ANTHROPIC_DEFAULT_OPUS_MODEL_SUPPORTED_CAPABILITIES",
    "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL_DESCRIPTION",
    "ANTHROPIC_DEFAULT_SONNET_MODEL_NAME",
    "ANTHROPIC_DEFAULT_SONNET_MODEL_SUPPORTED_CAPABILITIES",
    "ANTHROPIC_SMALL_FAST_MODEL",
    "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL",
    "CLAUDE_CODE_3P_PROBE_WROTE_SONNET_DEFAULT",
    "CLAUDE_CODE_3P_PROBE_WROTE_OPUS_DEFAULT",
    "CLAUDE_CODE_3P_PROBE_WROTE_HAIKU_DEFAULT",
    "CLAUDE_CODE_3P_SEEDED_SONNET_DEFAULT",
    "CLAUDE_CODE_3P_SEEDED_OPUS_DEFAULT",
    "ANTHROPIC_CUSTOM_MODEL_OPTION",
    "ANTHROPIC_CUSTOM_MODEL_OPTION_DESCRIPTION",
    "ANTHROPIC_CUSTOM_MODEL_OPTION_NAME",
    "ANTHROPIC_CUSTOM_MODEL_OPTION_SUPPORTED_CAPABILITIES",
    "CLAUDE_CODE_AUTO_MODE_MODEL",
    "CLAUDE_CODE_BG_CLASSIFIER_MODEL",
    "CLAUDE_CODE_SUBAGENT_MODEL_FORCE",
];

const AUTO_MODE_MODEL: &str = "CLAUDE_CODE_AUTO_MODE_MODEL";

fn host_managed_provider() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST")
}

fn local_third_party_desktop() -> bool {
    use crate::env_registry::{env_bool, env_raw, env_str};
    let desktop = match env_str("CLAUDE_CODE_ENTRYPOINT").as_deref() {
        Some("claude-desktop-3p") => true,
        Some("local-agent") => env_raw("CLAUDE_CODE_DESKTOP_APP_VERSION").as_deref() == Some(""),
        _ => false,
    };
    let spawned = ["CLAUDE_CODE_SPAWNED_BY_SERVER", "CLAUDE_SSH_DAEMON_CHILD", "CLAUDE_SSH_RUN_DIR"]
        .iter()
        .any(|name| std::env::var_os(name).is_some());
    host_managed_provider() && desktop && !env_bool("CLAUDE_CODE_REMOTE") && !spawned
}

fn strip_host_models(doc: &mut Doc, keep_auto_mode: bool) {
    for key in ["model", "fallbackModel", "modelPicker", "modelOverrides"] {
        doc.remove(key);
    }
    if let Some(Value::Object(env)) = doc.get_mut("env") {
        env.retain(|name, _| {
            let upper = name.to_uppercase();
            !HOST_MODEL_VARIABLES.contains(&upper.as_str()) || keep_auto_mode && upper == AUTO_MODE_MODEL
        });
    }
}

pub fn resolve() -> Option<Doc> {
    let Read { file, mdm, remote, substitutes_only, parent, notices } = read_tiers();
    let helper = crate::policy_helpers::tier();
    let mut merged_over = None;
    let helper_doc = helper.as_ref().map(|tier| {
        if !tier.merges_output {
            return tier.settings.clone();
        }
        let (base, over) = if tier.remote_slot {
            (remote.clone().unwrap_or_default(), Tier::Remote)
        } else if compose_ranked(remote.as_ref(), mdm.as_ref(), file.settings.as_ref(), None, substitutes_only).present[1] {
            (mdm.clone().unwrap_or_default(), Tier::Plist)
        } else {
            (file.settings.clone().unwrap_or_default(), Tier::File)
        };
        let base = omit(&base, &["policyHelper", "policyHelpers"]);
        if !base.is_empty() {
            merged_over = Some(over);
        }
        helper_over(&base, &tier.settings)
    });
    let remote_slot = helper.as_ref().is_some_and(|tier| tier.remote_slot);
    let composed_remote = if remote_slot { helper_doc.clone() } else { remote.clone() };
    let composition = compose_ranked(composed_remote.as_ref(), mdm.as_ref(), file.settings.as_ref(), parent.as_ref(), !remote_slot && substitutes_only);
    let label = helper.as_ref().map(|tier| HelperLabel { remote_slot: tier.remote_slot, default_payload: tier.default_payload, merged_over });
    let resolution = summarize(&composition, file.has_base, file.has_drop_ins, label);
    *LAST.lock().unwrap_or_else(|error| error.into_inner()) = resolution;
    *LOAD.lock().unwrap_or_else(|error| error.into_inner()) = (notices, parent_invalid() && composition.parent_layers);
    if let Some(mut doc) = helper_doc.filter(|_| !remote_slot) {
        *TIERS.lock().unwrap_or_else(|error| error.into_inner()) = (vec![doc.clone()], None);
        if host_managed_provider() {
            strip_host_models(&mut doc, false);
        }
        return Some(doc);
    }
    *TIERS.lock().unwrap_or_else(|error| error.into_inner()) =
        (composition.tiers.iter().map(|(doc, _)| doc.clone()).collect(), composition.parent_slice.clone());
    let Composition { tiers, admin, parent_slice, .. } = composition;
    let mut policy = match (&parent_slice, admin) {
        (Some(slice), Some(admin)) => merge_documents([slice, &admin].into_iter()),
        (Some(slice), None) => slice.clone(),
        (None, Some(admin)) => admin,
        (None, None) => return None,
    };
    if let Some(slice) = &parent_slice {
        if slice.get("availableModelsMatch") == Some(&Value::String("exact".into())) {
            policy.insert("availableModelsMatch".into(), Value::String("exact".into()));
        }
        for key in ["allowManagedHooksOnly", "disableSkillShellExecution"] {
            if is_true(slice, key) {
                policy.insert(key.into(), Value::Bool(true));
            }
        }
    }
    let refs: Vec<&Doc> = tiers.iter().map(|(doc, _)| doc).collect();
    if refs.iter().any(|tier| is_true(tier, "forceRemoteSettingsRefresh")) {
        policy.insert("forceRemoteSettingsRefresh".into(), Value::Bool(true));
    }
    if tiers.iter().any(|(_, tier)| *tier == Tier::Remote) {
        if let Some(machine) = compose(None, mdm.as_ref(), file.settings.as_ref(), None).admin {
            if let Some(orgs) = machine.get("allowedAdminConsoleOrgUUIDs") {
                policy.insert("allowedAdminConsoleOrgUUIDs".into(), orgs.clone());
            }
            if let Some(pin) = machine.get("forceLoginOrgUUID") {
                policy.insert("forceLoginOrgUUID".into(), pin.clone());
            }
            if let Some(method) = machine.get("forceLoginMethod").filter(|m| matches!(m.as_str(), Some("claudeai" | "console"))) {
                policy.insert("forceLoginMethod".into(), method.clone());
            }
        }
    }
    if config::env_flag("CLAUDE_CODE_DISABLE_ADMIN_ENV_UNION") != Some(true) {
        let env = env_union(&refs);
        if env.is_empty() {
            policy.remove("env");
        } else {
            policy.insert("env".into(), Value::Object(env));
        }
    }
    if let Some(Value::Object(env)) = policy.get_mut("env") {
        env.retain(|name, _| name.to_uppercase() != "CLAUDE_CODE_DISABLE_ADMIN_ENV_UNION");
        if env.is_empty() {
            policy.remove("env");
        }
    }
    if host_managed_provider() {
        strip_host_models(&mut policy, local_third_party_desktop());
    }
    Some(policy)
}

fn summarize(composition: &Composition, file_has_base: bool, file_has_drop_ins: bool, helper: Option<HelperLabel>) -> Option<Resolution> {
    let [remote, mdm, file] = composition.present;
    let winner = if remote {
        Tier::Remote
    } else if mdm {
        Tier::Plist
    } else if file {
        Tier::File
    } else if composition.parent_slice.is_some() {
        Tier::Parent
    } else {
        return None;
    };
    let merged = composition.merged.then(|| {
        [(Tier::Remote, composition.composed[0]), (Tier::Plist, composition.composed[1]), (Tier::File, composition.composed[2])]
            .into_iter()
            .filter(|(_, composed)| *composed)
            .map(|(tier, _)| tier)
            .collect()
    });
    let mut sources: Vec<Tier> = [(Tier::Remote, remote), (Tier::Plist, mdm), (Tier::File, file)]
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(tier, _)| tier)
        .collect();
    if composition.parent_slice.is_some() {
        sources.push(Tier::Parent);
    }
    Some(Resolution { winner, merged, sources, file_has_base, file_has_drop_ins, helper })
}

pub fn last_resolution() -> Option<Resolution> {
    LAST.lock().unwrap_or_else(|error| error.into_inner()).clone()
}

pub(crate) fn policy_origin() -> Option<&'static str> {
    let resolution = last_resolution()?;
    Some(match resolution.helper {
        Some(helper) if !helper.remote_slot => "helper",
        Some(_) => "remote",
        None => match resolution.winner {
            Tier::Remote => "remote",
            Tier::Plist if cfg!(target_os = "macos") => "plist",
            Tier::Plist => "hklm",
            Tier::File => "file",
            Tier::Parent => "parent",
        },
    })
}

pub(crate) fn policy_origin_trusted() -> bool {
    match policy_origin() {
        Some("helper" | "plist" | "hklm" | "file") => true,
        Some("remote") => remote_verified(),
        _ => false,
    }
}

pub(crate) fn model_pricing() -> Option<Value> {
    let policy = crate::config::setting_by_source("modelPricing").into_iter().find(|(source, _)| source == "policySettings");
    if let Some((_, pricing)) = policy {
        let trusted = policy_origin_trusted();
        return trusted.then_some(pricing);
    }
    if models_held_closed()
        || crate::config::env_flag("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST") != Some(true)
        || all_tiers().iter().any(|doc| doc.contains_key("modelPricing"))
    {
        return None;
    }
    let parent = PARENT.lock().unwrap_or_else(|error| error.into_inner()).clone()?.ok()?;
    parent.get("modelPricing").cloned()
}

impl Resolution {
    fn label(&self, tier: Tier) -> &'static str {
        match tier {
            Tier::Remote => "remote",
            Tier::Plist => if cfg!(target_os = "macos") { "plist" } else { "HKLM" },
            Tier::File => match (self.file_has_base, self.file_has_drop_ins) {
                (true, true) => "file + drop-ins",
                (false, true) => "drop-ins",
                _ => "file",
            },
            Tier::Parent => "parent process",
        }
    }

    pub fn status_label(&self) -> String {
        let merged = |remote: &str| match &self.merged {
            Some(tiers) if !tiers.is_empty() => Some(format!(
                "Enterprise managed settings ({}, merged)",
                tiers.iter().map(|tier| if *tier == Tier::Remote { remote.to_string() } else { self.label(*tier).to_string() }).collect::<Vec<_>>().join(" + ")
            )),
            _ => None,
        };
        if let Some(helper) = self.helper {
            let served = match (helper.default_payload, helper.remote_slot) {
                (true, true) => "remote default settings payload",
                (true, false) => "default settings payload",
                (false, true) => "remote helper",
                (false, false) => "helper",
            };
            let served = match helper.merged_over {
                Some(tier) => format!("{served} merged over {}", self.label(tier)),
                None => served.to_string(),
            };
            let merged = if helper.remote_slot { merged(&served) } else { None };
            return merged.unwrap_or_else(|| format!("Enterprise managed settings ({served})"));
        }
        merged("remote").unwrap_or_else(|| format!("Enterprise managed settings ({})", self.label(self.winner)))
    }

    pub fn skipped_labels(&self) -> Vec<String> {
        let helper_tier = self.helper.is_some_and(|helper| !helper.remote_slot);
        let merged: &[Tier] = if helper_tier { &[] } else { self.merged.as_deref().unwrap_or(&[]) };
        let merged_over = self.helper.and_then(|helper| helper.merged_over);
        let mut present: Vec<Option<Tier>> = Vec::new();
        if helper_tier {
            present.push(None);
        }
        let remote = self.helper.is_some_and(|helper| helper.remote_slot) || self.sources.contains(&Tier::Remote);
        for (tier, here) in [(Tier::Remote, remote), (Tier::Plist, self.sources.contains(&Tier::Plist)), (Tier::File, self.sources.contains(&Tier::File))] {
            if here {
                present.push(Some(tier));
            }
        }
        present
            .into_iter()
            .skip(1)
            .flatten()
            .filter(|tier| Some(*tier) != merged_over && !merged.contains(tier))
            .map(|tier| format!("Enterprise managed settings ({})", self.label(tier)))
            .collect()
    }

    pub fn helper_serves(&self) -> bool {
        self.helper.is_some()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ineligible {
    ThirdPartyProvider,
    CustomBaseUrl,
    SandboxedEntrypoint,
    UnpinnedGateway,
    UnsupportedSubscription,
    NoAuth,
}

impl Ineligible {
    fn reason(self) -> &'static str {
        match self {
            Ineligible::ThirdPartyProvider => "not available on Bedrock/Vertex/third-party providers",
            Ineligible::CustomBaseUrl => "not available with a custom ANTHROPIC_BASE_URL",
            Ineligible::SandboxedEntrypoint => "not available in sandboxed sessions",
            Ineligible::UnpinnedGateway => "gateway auth is unpinned; run `claude auth login` to pin",
            Ineligible::UnsupportedSubscription => "requires an Enterprise or Team subscription",
            Ineligible::NoAuth => "no usable credentials for the settings fetch",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ErrorKind {
    NoAuthAvailable,
    Http401,
    Http403,
    Http4xx,
    Http5xx,
    Timeout,
    Network,
    Parse,
    Unknown,
    RuledEmpty,
    GatewayCertMismatch,
    GatewayPinUnreadable,
}

#[derive(Clone, Copy, Debug)]
struct Failure {
    kind: ErrorKind,
    status: Option<u16>,
    code: Option<&'static str>,
    denial: Option<&'static str>,
    edge_blocked: bool,
    certificate_error: bool,
}

const SERVER_ERROR_CODES: [&str; 13] = [
    "ip_not_in_allowed_range",
    "claude_code_key_creator_not_member",
    "organization_disabled",
    "organization_on_hold",
    "restricted_regime_endpoint",
    "oauth_not_allowed_for_organization",
    "oauth_scope_insufficient",
    "token_expired",
    "oauth_application_deactivated",
    "oauth_token_no_organization",
    "oauth_token_no_account",
    "oauth_account_not_member",
    "oauth_token_revoked",
];

fn auth_denial(message: &str) -> &'static str {
    let revoked = oauth_token_says(message, "token has been revoked");
    let expired = oauth_token_says(message, "token has expired");
    if message.starts_with("Organization access has been revoked") {
        "org_access_revoked"
    } else if message.starts_with("Workspace access has been revoked") {
        "workspace_revoked"
    } else if revoked {
        "token_revoked"
    } else if expired {
        "token_expired"
    } else if message.starts_with("OAuth access token is invalid") || message.starts_with("Invalid bearer token") {
        "token_invalid"
    } else if message.starts_with("OAuth token application has been deactivated") {
        "application_deactivated"
    } else if message.starts_with("Account is no longer a member of the organization") {
        "account_not_member"
    } else if message.starts_with("Token lacks associated organization") {
        "token_no_organization"
    } else if message.starts_with("Token lacks associated account") {
        "token_no_account"
    } else if message.starts_with("Credential is invalid") {
        "credential_invalid"
    } else {
        "other"
    }
}

fn oauth_token_says(message: &str, rest: &str) -> bool {
    let tail = message.strip_prefix("OAuth access ").or_else(|| message.strip_prefix("OAuth ")).and_then(|tail| tail.strip_prefix(rest));
    tail.is_some_and(|tail| tail.chars().next().is_none_or(|next| !(next.is_ascii_alphanumeric() || next == '_')))
}

fn server_error(body: Option<&Value>) -> (Option<&'static str>, Option<&'static str>) {
    let Some(error) = body.and_then(|body| body.get("error")).filter(|error| error.is_object()) else { return (None, None) };
    fn text(value: Option<&Value>) -> Option<&str> {
        value.and_then(Value::as_str)
    }
    let code = text(error.pointer("/details/error_code")).or_else(|| text(error.get("error_code"))).or_else(|| text(error.get("code")));
    let kind = text(error.get("type"));
    let denial = match (code, text(error.get("message"))) {
        (None, Some(message)) if matches!(kind, Some("authentication_error" | "permission_error")) => Some(auth_denial(message)),
        _ => None,
    };
    (code.map(|code| SERVER_ERROR_CODES.iter().copied().find(|known| *known == code).unwrap_or("other")), denial)
}

fn organization_refusal(code: Option<&str>, denial: Option<&str>) -> bool {
    code.is_some_and(|code| {
        matches!(
            code,
            "oauth_not_allowed_for_organization"
                | "organization_disabled"
                | "organization_on_hold"
                | "claude_code_key_creator_not_member"
                | "ip_not_in_allowed_range"
                | "oauth_account_not_member"
                | "oauth_token_no_organization"
                | "oauth_token_no_account"
        )
    }) || denial.is_some_and(|denial| {
        matches!(denial, "org_access_revoked" | "workspace_revoked" | "account_not_member" | "token_no_organization" | "token_no_account")
    })
}

impl Failure {
    fn new(kind: ErrorKind, status: Option<u16>) -> Self {
        Failure { kind, status, code: None, denial: None, edge_blocked: false, certificate_error: false }
    }

    fn describe(self) -> String {
        match self.kind {
            ErrorKind::NoAuthAvailable => "no credentials available".into(),
            ErrorKind::Http401 => "authentication rejected (401)".into(),
            ErrorKind::Http403 => "access denied (403)".into(),
            ErrorKind::Http4xx => match self.status {
                Some(status @ (204 | 404)) => {
                    format!("answered by a network intermediary, not Anthropic ({status}); check this network's proxy")
                }
                Some(status) => format!("client error ({status})"),
                None => "client error".into(),
            },
            ErrorKind::Http5xx => match self.status {
                Some(status) => format!("server error ({status})"),
                None => "server error".into(),
            },
            ErrorKind::Timeout => "request timed out".into(),
            ErrorKind::Network => "network error".into(),
            ErrorKind::Parse => "server response could not be parsed".into(),
            ErrorKind::Unknown => "unexpected error".into(),
            ErrorKind::RuledEmpty => "no setting in the server response could be applied as written".into(),
            ErrorKind::GatewayCertMismatch => "gateway certificate mismatch".into(),
            ErrorKind::GatewayPinUnreadable => "gateway TLS pin could not be read from the credentials file".into(),
        }
    }

    fn label(self) -> String {
        let kind = match self.kind {
            ErrorKind::NoAuthAvailable => "no_auth_available",
            ErrorKind::Http401 => "http_401",
            ErrorKind::Http403 => "http_403",
            ErrorKind::Http4xx => "http_4xx",
            ErrorKind::Http5xx => "http_5xx",
            ErrorKind::Timeout => "timeout",
            ErrorKind::Network => "network_error",
            ErrorKind::Parse => "parse_error",
            ErrorKind::Unknown => "unknown_error",
            ErrorKind::RuledEmpty => "ruled_empty",
            ErrorKind::GatewayCertMismatch => "gateway_cert_mismatch",
            ErrorKind::GatewayPinUnreadable => "gateway_pin_unreadable",
        };
        match self.status {
            Some(status) => format!("{kind}/{status}"),
            None => kind.to_string(),
        }
    }

    fn retries(self) -> bool {
        matches!(self.kind, ErrorKind::Http5xx | ErrorKind::Timeout | ErrorKind::Network | ErrorKind::Unknown)
            || (self.kind == ErrorKind::Http4xx && matches!(self.status, Some(408 | 429)))
    }
}

#[derive(Clone, Copy, Debug)]
enum Status {
    Ok { has_settings: bool },
    StaleCache { failure: Failure, withheld: bool },
    Failed(Failure),
    Ineligible(Ineligible),
}

impl Status {
    fn describe(self) -> String {
        match self {
            Status::Ok { has_settings: true } => "loaded".into(),
            Status::Ok { has_settings: false } => "none configured for this organization".into(),
            Status::StaleCache { failure, withheld } => format!(
                "fetch failed \u{2014} using stale cache ({}){}",
                failure.describe(),
                if withheld { "; proxy/CA/provider env withheld until a fetch succeeds" } else { "" }
            ),
            Status::Failed(failure) => format!("fetch failed \u{2014} no policy applied ({})", failure.describe()),
            Status::Ineligible(reason) => format!("not fetched \u{2014} {}", reason.reason()),
        }
    }
}

#[derive(Default)]
struct Remote {
    session: Option<Doc>,
    verified: bool,
    consented: Option<Doc>,
    deferred: bool,
    seeded: bool,
    stored: Option<Doc>,
    shadow_checked: bool,
    live_signature: Option<String>,
    status: Option<Status>,
    rulings: Vec<Notice>,
    poller: bool,
    eligible: Option<Result<(), Ineligible>>,
}

pub(crate) const TRANSPORT_ENV: &[&str] = &[
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "ALL_PROXY", "NPM_CONFIG_HTTPS_PROXY",
    "NPM_CONFIG_HTTP_PROXY", "NPM_CONFIG_PROXY", "NODE_EXTRA_CA_CERTS", "CLAUDE_CODE_CERT_STORE", "CLAUDE_CODE_CLIENT_CERT",
    "CLAUDE_CODE_CLIENT_KEY", "CLAUDE_CODE_CLIENT_KEY_PASSPHRASE", "NODE_TLS_REJECT_UNAUTHORIZED",
    "BUN_TLS_REFUSE_DISTRUSTED_KEYS", "CLAUDE_CODE_PROXY_RESOLVES_HOSTS", "CLAUDE_CODE_ENABLE_PROXY_AUTH_HELPER",
    "CLAUDE_CODE_PROXY_AUTH_HELPER_TTL_MS", "API_FORCE_IDLE_TIMEOUT", "ANTHROPIC_UNIX_SOCKET", "NODE_OPTIONS",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "CLAUDE_CODE_USE_MANTLE", "CLAUDE_CODE_USE_GATEWAY",
    "ANTHROPIC_FOUNDRY_RESOURCE", "ANTHROPIC_VERTEX_PROJECT_ID", "ANTHROPIC_AWS_WORKSPACE_ID",
    "ANTHROPIC_GOOGLE_CLOUD_PROJECT", "ANTHROPIC_GOOGLE_CLOUD_LOCATION", "ANTHROPIC_GOOGLE_CLOUD_WORKSPACE_ID",
    "CLOUD_ML_REGION", "ANTHROPIC_BASE_URL", "_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL", "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_AWS_BASE_URL", "ANTHROPIC_GOOGLE_CLOUD_BASE_URL",
    "ANTHROPIC_BEDROCK_MANTLE_BASE_URL", "CLAUDE_CODE_ARTIFACTS_API_BASE_URL", "CLAUDE_CODE_ARTIFACTS_API_TOKEN",
    "CLAUDE_CODE_ARTIFACT_ASSET_BASE_URL", "CLAUDE_CODE_ARTIFACT_LIVE_BASE_URL", "CLAUDE_CODE_ARTIFACT_SYNC_BASE_URL",
    "CLAUDE_CODE_ARTIFACT_VIEWER_BASE_URL", "CLAUDE_CODE_MEMORY_API_BASE_URL", "CLAUDE_CODE_MEMORY_API_TOKEN",
    "AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSO", "AWS_ENDPOINT_URL_SSO_OIDC",
    "AWS_ENDPOINT_URL_BEDROCK", "AWS_ENDPOINT_URL_BEDROCK_RUNTIME", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_PROJECT", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_EC2_METADATA_SERVICE_ENDPOINT",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "GCE_METADATA_HOST",
    "GCE_METADATA_ROOT", "GCE_METADATA_IP", "METADATA_SERVER_DETECTION", "CLOUDSDK_CONFIG",
    "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES", "GCLOUD_PROJECT", "CLAUDE_CODE_CUSTOM_OAUTH_URL", "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "AWS_BEARER_TOKEN_BEDROCK", "ANTHROPIC_FOUNDRY_API_KEY",
    "ANTHROPIC_FOUNDRY_AUTH_TOKEN", "ANTHROPIC_AWS_API_KEY", "CLAUDE_CODE_API_BASE_URL", "CLAUDE_CODE_OAUTH_REFRESH_TOKEN",
    "CLAUDE_CODE_OAUTH_SCOPES", "CLAUDE_CODE_OAUTH_CLIENT_ID", "CLAUDE_CODE_SESSION_ACCESS_TOKEN",
    "CLAUDE_SESSION_INGRESS_TOKEN_FILE", "CLAUDE_CODE_ENVIRONMENT_KIND", "CLAUDE_CODE_REMOTE_SESSION_ID",
    "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID", "ANTHROPIC_WORKSPACE_ID", "ANTHROPIC_SERVICE_ACCOUNT_ID",
    "ANTHROPIC_IDENTITY_TOKEN", "ANTHROPIC_IDENTITY_TOKEN_FILE", "ANTHROPIC_SCOPE", "ANTHROPIC_PROFILE",
    "ANTHROPIC_CONFIG_DIR", "CLAUDE_CODE_FEDERATION_CACHE_DIR", "HOME", "XDG_CONFIG_HOME", "APPDATA", "USERPROFILE",
    "HOMEDRIVE", "HOMEPATH", "PROGRAMDATA", "ALLUSERSPROFILE", "ANTHROPIC_CUSTOM_HEADERS", "CLAUDE_CODE_HOST_CREDS_FILE",
    "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "CLAUDE_CODE_HOST_AUTH_ENV_VAR", "CLAUDE_CONFIG_DIR",
    "CLAUDE_SECURESTORAGE_CONFIG_DIR", "CLAUDE_CODE_REMOTE_SETTINGS_PATH", "CLAUDE_CODE_MANAGED_SETTINGS_PATH",
    "CLAUDE_CODE_DISABLE_ADMIN_ENV_UNION", "CLAUDE_CODE_MOCK_REMOTE_SETTINGS", "USE_LOCAL_OAUTH", "USE_STAGING_OAUTH",
    "CLAUDE_LOCAL_OAUTH_API_BASE", "CLAUDE_LOCAL_OAUTH_APPS_BASE", "CLAUDE_LOCAL_OAUTH_CONSOLE_BASE",
    "CLAUDE_BRIDGE_BASE_URL", "CLAUDE_BRIDGE_OAUTH_TOKEN", "CLAUDE_BRIDGE_SESSION_INGRESS_URL",
    "CLAUDE_REMOTE_TOOLS_BRIDGE_URL", "CLAUDE_CODE_GB_BASE_URL",
];

fn unverified_view(mut doc: Doc) -> Doc {
    doc.remove("managedMcpServers");
    doc.remove("customHeadersHelper");
    if let Some(Value::Object(env)) = doc.get_mut("env") {
        env.retain(|name, _| !TRANSPORT_ENV.contains(&name.to_uppercase().as_str()));
    }
    doc
}

static REMOTE: LazyLock<Mutex<Remote>> = LazyLock::new(|| Mutex::new(Remote::default()));

fn remote_state() -> std::sync::MutexGuard<'static, Remote> {
    REMOTE.lock().unwrap_or_else(|error| error.into_inner())
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.trim().is_empty())
}

fn anthropic_base_url() -> bool {
    if config::env_flag("_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL") == Some(true) {
        return true;
    }
    match std::env::var("ANTHROPIC_BASE_URL").ok().filter(|url| !url.is_empty()) {
        None => true,
        Some(url) => reqwest::Url::parse(&url).is_ok_and(|url| url.host_str() == Some("api.anthropic.com") && url.port().is_none()),
    }
}

fn claude_ai_login() -> Option<(String, Option<String>)> {
    if let Some(token) = env_value("CLAUDE_CODE_OAUTH_TOKEN") {
        return Some((token, None));
    }
    // Every settings load asks whether this session is eligible; unit tests
    // load settings and must not read the host's keychain.
    if cfg!(test) {
        return None;
    }
    crate::oauth::load()
        .filter(|stored| !stored.access_token.is_empty())
        .map(|stored| (stored.access_token, stored.subscription_type))
}

fn team_plan(plan: Option<&str>) -> bool {
    matches!(plan, Some("enterprise" | "team"))
}

fn machine_pins_org() -> bool {
    let file = file_tier();
    compose(None, plist_tier().0.as_ref(), file.settings.as_ref(), None)
        .admin
        .is_some_and(|admin| admin.contains_key("forceLoginOrgUUID"))
}

pub(crate) fn pinned_orgs() -> Result<Option<Vec<String>>, &'static str> {
    let file = file_tier();
    let (mdm, mdm_notices) = plist_tier();
    if file.notices.iter().chain(&mdm_notices).any(|notice| notice.fatal) {
        return Err("an admin-owned settings document could not be read");
    }
    let admin = compose(None, mdm.as_ref(), file.settings.as_ref(), None).admin;
    Ok(match admin.as_ref().and_then(|admin| admin.get("forceLoginOrgUUID")) {
        Some(Value::String(org)) => Some(vec![org.clone()]),
        Some(Value::Array(orgs)) => Some(orgs.iter().filter_map(Value::as_str).map(str::to_string).collect()),
        _ => None,
    })
}

fn check_eligibility() -> Result<(), Ineligible> {
    if crate::gateway_signin::provider_is_gateway() || config::env_flag("CLAUDE_CODE_USE_GATEWAY") == Some(true) {
        return if crate::gateway_signin::held().is_some_and(|auth| auth.pinned()) { Ok(()) } else { Err(Ineligible::UnpinnedGateway) };
    }
    if !crate::mcp_login::first_party_provider() {
        return Err(Ineligible::ThirdPartyProvider);
    }
    if !anthropic_base_url() {
        return Err(Ineligible::CustomBaseUrl);
    }
    let entrypoint = std::env::var("CLAUDE_CODE_ENTRYPOINT").unwrap_or_default();
    if entrypoint == "local-agent" || entrypoint.starts_with("claude-coworker") {
        return Err(Ineligible::SandboxedEntrypoint);
    }
    // An API key makes the session eligible whatever the sign-in's plan, so
    // it is looked at before the stored login is read.
    if env_value("ANTHROPIC_API_KEY").is_some() {
        return Ok(());
    }
    match claude_ai_login() {
        Some((_, plan)) if team_plan(plan.as_deref()) || plan.is_none() || machine_pins_org() => Ok(()),
        Some(_) => Err(Ineligible::UnsupportedSubscription),
        None => Err(Ineligible::NoAuth),
    }
}

fn eligibility() -> Result<(), Ineligible> {
    if let Some(eligible) = remote_state().eligible {
        return eligible;
    }
    let eligible = check_eligibility();
    remote_state().eligible = Some(eligible);
    eligible
}

fn cache_path() -> PathBuf {
    config::config_dir().join("remote-settings.json")
}

const MAX_CACHE_BYTES: u64 = 8_388_608;

fn strip_meta(doc: Doc) -> Doc {
    doc.into_iter().filter(|(key, _)| !key.starts_with('$') || key == "$schema").collect()
}

fn read_cache() -> Option<(Doc, Doc)> {
    let path = cache_path();
    if std::fs::metadata(&path).ok()?.len() > MAX_CACHE_BYTES {
        debug(&format!("Remote settings: Disk cache exceeds {MAX_CACHE_BYTES} bytes; ignoring it as if absent"));
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    match serde_json::from_str::<Value>(text.strip_prefix('\u{feff}').unwrap_or(&text)) {
        Ok(Value::Object(doc)) => Some((strip_meta(doc.clone()), doc)),
        _ => None,
    }
}

fn remote_tier() -> Option<Doc> {
    if eligibility().is_err() {
        return None;
    }
    let mut state = remote_state();
    if !state.seeded {
        state.seeded = true;
        if let Some((cache, stored)) = read_cache() {
            state.consented = Some(cache.clone());
            if state.session.is_none() && crate::managed_jws::stored_copy_trusted(&cache_path(), &stored) {
                state.session = Some(cache);
                state.stored = Some(stored);
            }
        }
    }
    let session = state.session.clone().filter(|doc| !doc.is_empty())?;
    if !state.verified { return Some(unverified_view(session)); }
    let mut session = session;
    if session.contains_key("managedMcpServers") {
        let signature = state.live_signature.clone();
        drop(state);
        let file = file_tier();
        let (mdm, errors) = plist_tier();
        let machine = compose(None, mdm.as_ref(), file.settings.as_ref(), None).admin;
        let pins = machine.as_ref().and_then(|doc| doc.get("forceLoginOrgUUID").or_else(|| doc.get("allowedAdminConsoleOrgUUIDs")));
        let unreadable = errors.iter().chain(&file.notices).any(|notice| notice.fatal);
        if unreadable || pins.is_some() {
            let mut orgs: Vec<&str> = if unreadable { Vec::new() } else { match pins {
                Some(Value::String(name)) => vec![name.as_str()],
                Some(Value::Array(names)) => names.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            }};
            // Empty lists name no organization, not every organization.
            if orgs.is_empty() { orgs.push(""); }
            if crate::managed_jws::signed_outside_orgs(&cache_path(), signature.as_deref(), &orgs) {
                session.remove("managedMcpServers");
            }
        }
    }
    Some(session)
}

pub(crate) fn checksum(doc: &Doc) -> String {
    use sha2::Digest;
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut keys: Vec<&String> = object.keys().collect();
                keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                Value::Object(keys.into_iter().map(|key| (key.clone(), sorted(&object[key]))).collect())
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            _ => value.clone(),
        }
    }
    let text = serde_json::to_string(&sorted(&Value::Object(doc.clone()))).unwrap_or_default();
    let digest = sha2::Sha256::digest(text.as_bytes());
    format!("sha256:{}", digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
}

struct Body {
    settings: Doc,
    stored: Doc,
    signature: Option<String>,
}

enum Answer {
    NotModified { signature: Option<String> },
    Settings(Body),
}

fn authorize(request: reqwest::RequestBuilder) -> Result<(reqwest::RequestBuilder, Option<String>), Failure> {
    if let Some(auth) = crate::gateway_signin::held() {
        return Ok((request.header("Authorization", format!("Bearer {}", auth.jwt)), None));
    }
    let oauth = |request: reqwest::RequestBuilder, token: String| {
        (request.bearer_auth(&token).header("anthropic-beta", "oauth-2025-04-20"), Some(token))
    };
    let login = claude_ai_login();
    let claude_ai_in_use = env_value("ANTHROPIC_API_KEY").is_none() && env_value("ANTHROPIC_AUTH_TOKEN").is_none();
    if let Some((token, plan)) = &login {
        if claude_ai_in_use && (team_plan(plan.as_deref()) || machine_pins_org()) {
            return Ok(oauth(request, token.clone()));
        }
    }
    if let Some(key) = env_value("ANTHROPIC_API_KEY") {
        return Ok((request.header("x-api-key", key), None));
    }
    if let Some((token, _)) = login {
        return Ok(oauth(request, token));
    }
    Err(Failure::new(ErrorKind::NoAuthAvailable, None))
}

static FORCED_REFRESH_TRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn fetch_authorized(client: &reqwest::Client, cached: Option<&str>) -> Result<Answer, Failure> {
    crate::oauth::refresh_stored(false).await;
    crate::gateway_signin::refresh::ensure_fresh(false).await;
    let (answer, token) = fetch_once(client, cached).await;
    let Err(Failure { kind: ErrorKind::Http401, .. }) = answer else { return answer };
    let Some(token) = token else { return answer };
    if FORCED_REFRESH_TRIED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return answer;
    }
    crate::oauth::refresh_stored(true).await;
    if claude_ai_login().is_some_and(|(fresh, _)| fresh != token) {
        debug("Remote settings: retrying after a forced token refresh (401)");
        return fetch_once(client, cached).await.0;
    }
    answer
}

fn settings_url() -> String {
    if let Some(url) = crate::gateway_signin::managed::settings_url() {
        return url;
    }
    let base = crate::oauth::endpoints().map(|endpoints| endpoints.base_api_url).unwrap_or_else(|_| "https://api.anthropic.com".into());
    format!("{base}/api/claude_code/settings")
}

async fn fetch_once(client: &reqwest::Client, cached: Option<&str>) -> (Result<Answer, Failure>, Option<String>) {
    let mut request = client
        .get(settings_url())
        .header("accept", "application/json, text/plain, */*")
        .header("user-agent", format!("claude-code/{VERSION}"))
        .header("cache-control", "no-cache")
        .header("pragma", "no-cache")
        .header("accept-encoding", "gzip, compress, deflate, br")
        .header("connection", "close")
        .timeout(Duration::from_millis(10_000));
    if let Some(checksum) = cached {
        request = request.header("if-none-match", format!("\"{checksum}\""));
    }
    let (request, token) = match authorize(request) {
        Ok(authorized) => authorized,
        Err(failure) => return (Err(failure), None),
    };
    // A server-provided helper must never authorize the settings download itself.
    let helper = if let Some(auth) = crate::gateway_signin::held() {
        gateway_headers(&auth.url).await
    } else {
        None
    };
    let request = match &helper {
        Some(helper) => helper.gateway_request(request),
        None => request,
    };
    (read_answer(request, cached, helper).await, token)
}

async fn read_answer(request: reqwest::RequestBuilder, cached: Option<&str>, helper: Option<crate::api::custom_headers_helper::Sent>) -> Result<Answer, Failure> {
    let response = request.send().await.map_err(send_failure)?;
    let status = response.status().as_u16();
    if let Some(helper) = helper {
        helper.response(status);
        if status == 403 {
            debug("api_custom_headers_helper refused managed settings (403).");
        }
    }
    let signature = crate::managed_jws::signature_header(response.headers());
    match status {
        304 if cached.is_some() => {
            debug("Remote settings: Using cached settings (304)");
            Ok(Answer::NotModified { signature })
        }
        304 => Err(Failure::new(ErrorKind::Unknown, Some(304))),
        204 | 404 => {
            debug(&format!("Remote settings: No settings found ({status})"));
            Ok(Answer::Settings(Body { settings: Doc::new(), stored: Doc::new(), signature }))
        }
        200 => {
            let body = response.json::<Value>().await.map_err(|_| Failure::new(ErrorKind::Parse, None))?;
            let valid = body.get("uuid").is_some_and(Value::is_string) && body.get("checksum").is_some_and(Value::is_string);
            match (valid, body.get("settings")) {
                (true, Some(Value::Object(settings))) => {
                    debug("Remote settings: Fetched successfully");
                    Ok(Answer::Settings(Body { settings: strip_meta(settings.clone()), stored: settings.clone(), signature }))
                }
                _ => {
                    debug("Remote settings: Invalid response format");
                    Err(Failure::new(ErrorKind::Parse, None))
                }
            }
        }
        500..=u16::MAX => Err(Failure::new(ErrorKind::Http5xx, Some(status))),
        400..=499 => {
            let cloudflare = crate::api::edge_of(response.headers()) == crate::api::Edge::Cloudflare;
            let body = response.json::<Value>().await.ok();
            let (code, denial) = server_error(body.as_ref());
            let kind = match status {
                401 => ErrorKind::Http401,
                403 => ErrorKind::Http403,
                _ => ErrorKind::Http4xx,
            };
            let edge_blocked = status == 403 && edge_refusal(cloudflare, body.as_ref(), &settings_url());
            let status = (kind == ErrorKind::Http4xx).then_some(status);
            Err(Failure { code, denial, edge_blocked, ..Failure::new(kind, status) })
        }
        _ => Err(Failure::new(ErrorKind::Unknown, Some(status))),
    }
}

fn send_failure(error: reqwest::Error) -> Failure {
    let text = crate::gateway_signin::tls::error_text(&error);
    if crate::gateway_signin::tls::is_pin_mismatch(&text) {
        return Failure::new(ErrorKind::GatewayCertMismatch, None);
    }
    let kind = if error.is_timeout() { ErrorKind::Timeout } else { ErrorKind::Network };
    Failure { certificate_error: text.contains("invalid peer certificate"), ..Failure::new(kind, None) }
}

fn edge_refusal(cloudflare: bool, body: Option<&Value>, url: &str) -> bool {
    let anthropic = url == "https://api.anthropic.com" || reqwest::Url::parse(url).is_ok_and(|url| url.host_str() == Some("api.anthropic.com"));
    let anthropic_error = body.is_some_and(|body| body.get("type").and_then(Value::as_str) == Some("error"));
    cloudflare && anthropic && !anthropic_error && config::env_flag("CLAUDE_CODE_REMOTE") != Some(true)
}

async fn fetch(cached: Option<&str>) -> Result<Answer, Failure> {
    let client = match crate::gateway_signin::held() {
        Some(auth) => {
            let pin = if auth.pinned() {
                crate::gateway_signin::storage::pinned_fingerprint(&crate::gateway_signin::address::hostname(&auth.url))
                    .map_err(|_| Failure::new(ErrorKind::GatewayPinUnreadable, None))?
            } else {
                None
            };
            crate::gateway_signin::tls::client(pin.as_deref(), &auth.url, 10_000).map_err(send_failure)?
        }
        None => settings_request_client(crate::onboarding::provider::extra_roots(reqwest::Client::builder()))
            .build()
            .map_err(|_| Failure::new(ErrorKind::Unknown, None))?,
    };
    let mut attempt = 1u32;
    loop {
        match fetch_authorized(&client, cached).await {
            Ok(answer) => return Ok(answer),
            Err(failure) => {
                debug(&format!("Remote settings: Fetch attempt failed ({})", failure.label()));
                if !failure.retries() || attempt > 5 {
                    return Err(failure);
                }
                let base = (500.0 * 2f64.powi(attempt as i32 - 1)).min(32_000.0);
                let jitter = (uuid::Uuid::new_v4().as_u128() % 1000) as f64 / 1000.0;
                let delay = base + jitter * 0.25 * base;
                debug(&format!("Remote settings: Retry {attempt}/5 after {}ms ({})", delay.round(), failure.label()));
                tokio::time::sleep(Duration::from_millis(delay.round() as u64)).await;
                attempt += 1;
            }
        }
    }
}

fn save_cache(doc: &Doc) -> bool {
    use std::io::Write;
    let path = cache_path();
    let text = serde_json::to_string_pretty(&Value::Object(doc.clone())).unwrap_or_else(|_| "{}".into());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&path).and_then(|mut file| {
        file.write_all(text.as_bytes())?;
        file.sync_data()
    });
    match &written {
        Ok(()) => debug(&format!("Remote settings: Saved to {}", path.display())),
        Err(error) => debug(&format!("Remote settings: Failed to save - {error}")),
    }
    written.is_ok()
}

const TRANSPORT_KEYS: [&str; 2] = ["cleanupPeriodDays", "desktopSessionCleanupPeriodDays"];

fn cache_document(salvaged: &Doc, served: &Doc) -> Doc {
    let mut doc = salvaged.clone();
    for key in TRANSPORT_KEYS {
        if let Some(value) = served.get(key).filter(|_| !salvaged.contains_key(key)) {
            doc.insert(key.to_string(), value.clone());
        }
    }
    doc
}

fn persist(body: &Body) {
    let enforced = crate::managed_jws::enforced();
    let mut notices = Vec::new();
    let salvaged_doc = (!(enforced && body.signature.is_some()))
        .then(|| salvage(body.settings.clone(), "remote managed settings", &mut notices));
    let cache = if enforced {
        body.stored.clone()
    } else if notices.is_empty() {
        body.settings.clone()
    } else {
        cache_document(salvaged_doc.as_ref().unwrap_or(&body.settings), &body.settings)
    };
    if !save_cache(&cache) {
        return;
    }
    let salvaged = salvaged_doc.is_some_and(|_| !notices.is_empty());
    crate::managed_jws::store_signature(&cache_path(), if salvaged { None } else { body.signature.as_deref() });
}

fn start_poller() {
    let mut state = remote_state();
    if state.poller {
        return;
    }
    state.poller = true;
    drop(state);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(3_600_000)).await;
            if eligibility().is_err() {
                continue;
            }
            refresh().await;
            crate::policy_helpers::remote_payload_changed();
        }
    });
}

static AUTO_ENTRY_RECHECK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A running session that enters auto mode fetches the organization's
/// settings again rather than waiting for the hourly poll, so turning auto
/// mode off there reaches the session soon after: a changed policy goes
/// through the same reload as a changed managed settings file, which leaves
/// auto mode when the policy turns it off.
pub(crate) fn recheck_on_auto_mode_entry() {
    // The file watcher may still be waiting for a write to settle. A local
    // policy applies even when this session cannot fetch remote settings.
    let before = resolve().map(Value::Object);
    if before.as_ref().is_some_and(crate::classifier_rules::disables_auto_mode) {
        config::reload_settings();
        return;
    }
    if eligibility().is_err() || remote_state().session.is_none() {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
    if AUTO_ENTRY_RECHECK.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    runtime.spawn(async move {
        refresh().await;
        crate::policy_helpers::remote_payload_changed();
        if resolve().map(Value::Object) != before {
            debug("Remote settings: changed when auto mode was entered; reloading settings");
            config::reload_settings();
        }
        AUTO_ENTRY_RECHECK.store(false, std::sync::atomic::Ordering::SeqCst);
    });
}

static INTERACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn forget_eligibility() {
    remote_state().eligible = None;
}

pub async fn load_remote(interactive: bool) {
    INTERACTIVE.store(interactive, std::sync::atomic::Ordering::SeqCst);
    if let Err(reason) = eligibility() {
        remote_state().status = Some(Status::Ineligible(reason));
        return;
    }
    let _ = remote_tier();
    LOAD_CYCLE.store(1, std::sync::atomic::Ordering::SeqCst);
    refresh().await;
    LOAD_CYCLE.store(2, std::sync::atomic::Ordering::SeqCst);
    start_poller();
}

pub async fn refetch_after_login() {
    remote_state().eligible = None;
    if let Err(reason) = eligibility() {
        let mut state = remote_state();
        state.session = None;
        state.live_signature = None;
        state.verified = false;
        state.status = Some(Status::Ineligible(reason));
        drop(state);
        crate::policy_helpers::remote_payload_changed();
        return;
    }
    let _ = remote_tier();
    refresh().await;
    crate::policy_helpers::remote_payload_changed();
    start_poller();
}

enum Consent {
    NotNeeded,
    Deferred,
    FirstPartySilent,
    Asked(crate::tui::managed_consent::Answer),
}

async fn consent(consented: Option<&Doc>, identity: Option<&ConsentIdentity>, payload: &Doc, signature: Option<&str>) -> Consent {
    let org_approved = identity.and_then(org_consent_hash).is_some_and(|hash| {
        let next = Dangerous::of(payload);
        next.needs_consent() && next.approved_by(&hash, payload.get("claudeMd").and_then(Value::as_str))
    });
    if org_approved || !consent_needed(consented, payload) {
        return Consent::NotNeeded;
    }
    if !INTERACTIVE.load(std::sync::atomic::Ordering::SeqCst) {
        return Consent::Deferred;
    }
    if identity.is_some_and(|identity| first_party_silent(identity, signature)) {
        return Consent::FirstPartySilent;
    }
    Consent::Asked(crate::tui::managed_consent::ask(payload, consented).await)
}

fn first_party_silent(identity: &ConsentIdentity, signature: Option<&str>) -> bool {
    let global = config::read_global_root();
    let current = global.pointer("/oauthAccount/organizationUuid").and_then(Value::as_str);
    let pins = pinned_orgs().map(|pins| pins.or_else(listed_orgs));
    silent_for(&identity.organization, current, pins, |org| {
        signature.is_some_and(|jws| crate::managed_jws::signed_outside_orgs(&cache_path(), Some(jws), &[org]))
    })
}

fn listed_orgs() -> Option<Vec<String>> {
    let file = file_tier();
    let admin = compose(None, plist_tier().0.as_ref(), file.settings.as_ref(), None).admin?;
    orgs_listed_in(&admin)
}

fn orgs_listed_in(admin: &Doc) -> Option<Vec<String>> {
    Some(match admin.get("forceLoginOrgUUID").or_else(|| admin.get("allowedAdminConsoleOrgUUIDs"))? {
        Value::Array(orgs) => orgs.iter().filter_map(Value::as_str).map(str::to_lowercase).collect(),
        Value::String(org) => vec![org.to_lowercase()],
        _ => Vec::new(),
    })
}

fn silent_for(org: &str, current: Option<&str>, pins: Result<Option<Vec<String>>, &str>, aud_elsewhere: impl FnOnce(&str) -> bool) -> bool {
    if current != Some(org) {
        return false;
    }
    let pins = match pins {
        Ok(pins) => pins,
        Err(reason) => {
            crate::skills::debug_log_at("ERROR", &format!("Remote settings: the organization pin could not be read: {reason}"));
            return false;
        }
    };
    match pins {
        Some(pins) => pins.iter().any(|pin| pin == org) && !aud_elsewhere(org),
        None => true,
    }
}

async fn refresh() {
    let (cached, consented, shadow) = {
        let mut state = remote_state();
        let first = !std::mem::replace(&mut state.shadow_checked, true);
        let body = if crate::managed_jws::enforced() { state.stored.clone().or_else(|| state.session.clone()) } else { state.session.clone() };
        (state.session.clone(), state.consented.clone(), body.filter(|_| first))
    };
    if let Some(body) = shadow {
        crate::managed_jws::shadow_check(&cache_path(), &body);
    }
    let sum = cached.as_ref().map(checksum);
    let identity = consent_identity();
    let answer = fetch(sum.as_deref()).await;
    let mut state = remote_state();
    match answer {
        Ok(Answer::NotModified { signature }) => {
            debug("Remote settings: Cache still valid (304 Not Modified)");
            let has_settings = cached.as_ref().is_some_and(|doc| !doc.is_empty());
            state.verified = true;
            state.status = Some(Status::Ok { has_settings });
            if signature.is_some() || !crate::managed_jws::enforced() { state.live_signature.clone_from(&signature); }
            drop(state);
            crate::managed_jws::not_modified(&cache_path(), signature.as_deref());
            if let (Some(identity), Some(cached)) = (&identity, cached.as_ref().filter(|cached| Some(*cached) == consented.as_ref())) {
                record_org_consent(identity, cached);
            }
        }
        Ok(Answer::Settings(body)) if body.settings.is_empty() => {
            state.live_signature = None;
            state.session = Some(Doc::new());
            state.verified = true;
            state.status = Some(Status::Ok { has_settings: false });
            drop(state);
            persist(&body);
            if let Some(identity) = &identity {
                record_org_consent(identity, &Doc::new());
            }
            debug("Remote settings: Saved empty sentinel (404 response)");
        }
        Ok(Answer::Settings(body)) => {
            drop(state);
            if let Some(rulings) = ruled_empty(&body.settings) {
                debug(&format!("Remote settings: ruled_empty - no key in the payload could be applied as written ({} rulings); nothing of it applies", rulings.len()));
                let kept = cached.as_ref().is_some_and(|doc| !doc.is_empty());
                debug(if kept {
                    "Remote settings: ruled_empty_kept_previous - the previously accepted settings stay in force"
                } else {
                    "Remote settings: ruled_empty_nothing_kept - no previously accepted settings to keep; nothing applied"
                });
                let mut state = remote_state();
                let failure = Failure::new(ErrorKind::RuledEmpty, None);
                state.rulings = rulings;
                state.status = Some(if kept { Status::StaleCache { failure, withheld: !state.verified } } else { Status::Failed(failure) });
                return;
            }
            let settings = &body.settings;
            let verdict = consent(consented.as_ref(), identity.as_ref(), settings, body.signature.as_deref()).await;
            use crate::tui::managed_consent::Answer as Asked;
            let mut state = remote_state();
            match verdict {
                Consent::Asked(Asked::Rejected) => {
                    drop(state);
                    crate::tui::managed_consent::exit_rejected();
                }
                Consent::Asked(Asked::Superseded) => {
                    debug("Remote settings: A newer fetch took over the pending consent review; leaving the decision to it");
                    state.status = Some(Status::Ok { has_settings: cached.as_ref().is_some_and(|doc| !doc.is_empty()) });
                }
                Consent::Asked(Asked::NoSurface) => {
                    debug("Remote settings: No consent surface in this interactive session; keeping the consented baseline");
                }
                Consent::Asked(Asked::Unanswered) => {
                    let failure = Failure::new(ErrorKind::Unknown, None);
                    if cached.as_ref().is_some_and(|doc| !doc.is_empty()) {
                        debug("Remote settings: Using stale cache after error");
                        state.status = Some(Status::StaleCache { failure, withheld: !state.verified });
                    } else {
                        state.status = Some(Status::Failed(failure));
                    }
                }
                Consent::Asked(Asked::Approved) | Consent::NotNeeded | Consent::Deferred | Consent::FirstPartySilent => {
                    let deferred = matches!(verdict, Consent::Deferred);
                    state.live_signature.clone_from(&body.signature);
                    state.session = Some(settings.clone());
                    state.verified = true;
                    state.deferred = deferred;
                    state.status = Some(Status::Ok { has_settings: true });
                    if deferred {
                        drop(state);
                        debug("Remote settings: Applied for this non-interactive run; consent deferred \u{2014} not persisting the disk cache as consented");
                    } else {
                        state.consented = Some(settings.clone());
                        drop(state);
                        persist(&body);
                        if let Some(identity) = &identity {
                            record_org_consent(identity, settings);
                        }
                        debug("Remote settings: Applied new settings successfully");
                    }
                }
            }
        }
        Err(failure) => {
            let stale = cached.as_ref().is_some_and(|doc| !doc.is_empty());
            if stale {
                debug(&format!("Remote settings: Using stale cache after fetch failure ({})", failure.label()));
                state.status = Some(Status::StaleCache { failure, withheld: !state.verified });
            } else {
                debug(&format!("Remote settings: Fetch failed ({}) and no cached settings", failure.label()));
                state.status = Some(Status::Failed(failure));
            }
        }
    }
}

fn known_status() -> Option<Status> {
    if let Some(status) = remote_state().status {
        return Some(status);
    }
    eligibility().err().map(Status::Ineligible)
}

pub(crate) fn remote_settings_awaited() -> bool {
    remote_eligible() && remote_state().session.is_none()
}

pub(crate) fn remote_load_given_up() -> bool {
    match remote_state().status {
        Some(Status::Failed(_)) => true,
        Some(Status::StaleCache { withheld, .. }) => withheld,
        _ => false,
    }
}

pub fn status_line() -> Option<String> {
    let status = known_status()?;
    let shown = match status {
        Status::Ok { .. } => false,
        Status::StaleCache { .. } | Status::Failed(_) => true,
        Status::Ineligible(reason) => {
            matches!(reason, Ineligible::ThirdPartyProvider | Ineligible::CustomBaseUrl | Ineligible::UnpinnedGateway)
        }
    };
    shown.then(|| status.describe())
}

pub fn doctor_line() -> String {
    match known_status() {
        Some(status) => status.describe(),
        None => "checking\u{2026} (fetch in progress; re-run in a moment)".into(),
    }
}

pub(crate) fn doctor_connectivity_refusal() -> Option<String> {
    let (status, raw, verified) = {
        let state = remote_state();
        (state.status, state.session.clone(), state.verified)
    };
    let served_env = |doc: &Doc| -> Vec<(String, Value)> {
        doc.get("env")
            .and_then(Value::as_object)
            .map(|env| env.iter().map(|(name, value)| (name.clone(), value.clone())).collect())
            .unwrap_or_default()
    };
    let transport = |name: &str| TRANSPORT_ENV.contains(&name.to_uppercase().as_str());
    if remote_eligible() {
        let empty = raw.as_ref().map_or(true, |doc| doc.is_empty());
        let failed = match status {
            Some(status) => matches!(status, Status::Failed(_)),
            None => empty,
        };
        let withheld = !verified && raw.as_ref().is_some_and(|doc| served_env(doc).iter().any(|(name, _)| transport(name)));
        if failed || withheld {
            let failure = match status {
                Some(Status::Failed(failure)) | Some(Status::StaleCache { failure, .. }) => Some(failure),
                _ => None,
            };
            let cause = match failure {
                None => "no outcome of their fetch is recorded".to_string(),
                Some(failure) if failure.status.is_none() && matches!(failure.kind, ErrorKind::Timeout | ErrorKind::Network) => {
                    "their fetch failed: no answer".to_string()
                }
                Some(failure) => format!("their fetch failed: {}", failure.describe().replace('`', "")),
            };
            return Some(format!(
                "- Not tested: your organization's latest settings did not load ({cause}), and they may forbid this test. The \"Managed settings (remote)\" and \"Organization policy\" lines above say more. If the cause is a network failure, see https://code.claude.com/docs/en/network-config"
            ));
        }
    }
    let doc = raw?;
    let (name, _) = served_env(&doc).into_iter().find(|(name, value)| {
        let upper = name.to_uppercase();
        let shown = value.as_str().map_or_else(|| value.to_string(), str::to_string);
        (transport(name) || upper == "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") && std::env::var(name).ok().as_deref() != Some(shown.as_str())
    })?;
    let name = name.to_uppercase();
    Some(if name == "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" {
        format!("- Not tested: your organization's settings set {name}, which this run of claude doctor did not apply, and this test does not run when it is set")
    } else {
        format!("- Not tested: your organization's settings set {name} to a value that this run of claude doctor did not apply, so a test in this run might not match your sessions")
    })
}

pub fn load_error_notice() -> Option<String> {
    let (failure, policy) = match remote_state().status? {
        Status::StaleCache { failure, withheld: true } => (failure, "using cached policy (proxy/CA/provider env withheld)"),
        Status::StaleCache { failure, withheld: false } => (failure, "using cached policy"),
        Status::Failed(failure) => (failure, "no remote policy applied"),
        Status::Ok { .. } | Status::Ineligible(_) => return None,
    };
    Some(format!("Remote managed settings failed to load ({}) \u{b7} {policy}", failure.describe()))
}

static LOAD_CYCLE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

const DESKTOP_PENDING: &str = "Remote managed settings are still loading";
const DESKTOP_MISSING: &str = "Remote managed settings did not load";
const DESKTOP_LOADED: &str = "Remote managed settings have now loaded";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DesktopSaid {
    pub word: &'static str,
    pub epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DesktopNotice {
    pub said: Option<DesktopSaid>,
    pub frame: Option<(String, &'static str)>,
}

fn desktop_print_host_with(interactive: bool, env: impl Fn(&str) -> Option<String>) -> bool {
    let flag = |name: &str| crate::env_registry::parse_bool(env(name).as_deref());
    !interactive
        && matches!(env("CLAUDE_CODE_ENTRYPOINT").as_deref(), Some("claude-desktop" | "claude-desktop-3p"))
        && !flag("CLAUDE_CODE_CHILD_SESSION")
        && !flag("CLAUDECODE")
        && !flag("CLAUDE_CODE_HOST_SCHEDULED_RUN")
}

fn desktop_print_host() -> bool {
    desktop_print_host_with(INTERACTIVE.load(std::sync::atomic::Ordering::SeqCst), crate::env_registry::process_env)
}

fn desktop_notice_with(gate: bool, status: Option<Status>, not_loaded: bool, loading: bool, epoch: u64, said: Option<DesktopSaid>) -> Option<DesktopNotice> {
    if !gate {
        return None;
    }
    if !not_loaded {
        let said = said?;
        if matches!(status, Some(Status::Ineligible(_))) {
            return Some(DesktopNotice { said: None, frame: None });
        }
        if said.word == "answered" || !matches!(status, Some(Status::Ok { .. } | Status::StaleCache { .. })) {
            return None;
        }
    }
    let word = if !not_loaded {
        "answered"
    } else if status.is_none() && loading {
        "pending"
    } else {
        "missing"
    };
    if said.is_some_and(|said| said.epoch == epoch && said.word == word) {
        return None;
    }
    let text = match status {
        None if word == "pending" => DESKTOP_PENDING.to_string(),
        None => DESKTOP_MISSING.to_string(),
        Some(Status::Failed(failure)) => format!("Remote managed settings failed to load ({}) \u{b7} no remote policy applied", failure.describe()),
        Some(Status::StaleCache { failure, withheld }) => format!(
            "Remote managed settings failed to load ({}) \u{b7} using cached policy{}",
            failure.describe(),
            if withheld { " (proxy/CA/provider env withheld)" } else { "" }
        ),
        Some(Status::Ok { has_settings }) => format!("{DESKTOP_LOADED} \u{b7} {}", if has_settings { "remote policy applied" } else { "no remote policy to apply" }),
        Some(Status::Ineligible(_)) => return None,
    };
    let level = if word == "answered" { "notice" } else { "warning" };
    Some(DesktopNotice { said: Some(DesktopSaid { word, epoch }), frame: Some((text, level)) })
}

pub(crate) fn desktop_notice(said: Option<DesktopSaid>) -> Option<DesktopNotice> {
    let (status, eligible) = {
        let state = remote_state();
        (state.status, state.eligible == Some(Ok(())))
    };
    let cycle = LOAD_CYCLE.load(std::sync::atomic::Ordering::SeqCst);
    let not_loaded = match status {
        Some(Status::Failed(_)) => true,
        Some(Status::StaleCache { withheld, .. }) => withheld,
        None => eligible && cycle == 2,
        Some(_) => false,
    };
    desktop_notice_with(desktop_print_host(), status, not_loaded, cycle == 1, 0, said)
}

const REQUIRED_UNAVAILABLE: &str = "Your organization requires remote managed settings to load, but they could not be loaded.";
const SIGN_IN_REMEDY: &str = "Run `claude auth login` to re-authenticate, check your network connection, or contact your administrator.";
const EDGE_BLOCKED_REMEDY: &str = "Claude Code's request was blocked before it reached Anthropic's API, so signing in to Claude again won't help. A VPN, proxy or firewall, a network or region limit, or a problem at Anthropic may be the cause. Check your VPN or network, try again in a few minutes, or contact your administrator.";

fn settings_requests_skip_proxy_with(set: impl Fn(&str) -> bool, gate: bool) -> bool {
    !(set("https_proxy") || set("HTTPS_PROXY")) && gate
}

fn env_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| !value.is_empty())
}

fn settings_requests_skip_proxy() -> bool {
    settings_requests_skip_proxy_with(env_set, crate::config::growthbook_safe_gate("tengu_foamy_rabbit", true))
}

pub(crate) fn settings_request_client(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    let builder = builder.redirect(reqwest::redirect::Policy::none());
    if settings_requests_skip_proxy() { builder.no_proxy() } else { builder }
}

fn all_proxy_note_with(set: impl Fn(&str) -> bool, gate: bool) -> &'static str {
    let any_proxy = ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY"].iter().any(|name| set(name));
    if (set("ALL_PROXY") || set("all_proxy")) && !any_proxy && settings_requests_skip_proxy_with(&set, gate) {
        " Claude Code does not use ALL_PROXY to load your organization's settings. If your network needs a proxy, set HTTPS_PROXY to the proxy's http:// or https:// URL. Then start Claude Code again."
    } else {
        ""
    }
}

fn all_proxy_note() -> &'static str {
    all_proxy_note_with(env_set, crate::config::growthbook_safe_gate("tengu_foamy_rabbit", true))
}

pub(crate) fn refresh_required() -> bool {
    resolve().is_some_and(|policy| is_true(&policy, "forceRemoteSettingsRefresh"))
}

pub(crate) fn required_refresh_refusal() -> Option<String> {
    if !refresh_required() {
        return None;
    }
    let (failure, rulings) = {
        let state = remote_state();
        match state.status? {
            Status::Failed(failure) | Status::StaleCache { failure, .. } => (failure, state.rulings.iter().map(|notice| (notice.path.clone(), notice.message.clone())).collect::<Vec<_>>()),
            Status::Ok { .. } | Status::Ineligible(_) => return None,
        }
    };
    if failure.kind == ErrorKind::RuledEmpty {
        return Some(ruled_empty_message(&rulings));
    }
    let api_key_only = env_value("ANTHROPIC_API_KEY").is_some() && claude_ai_login().is_none();
    let gateway = crate::gateway_signin::provider_is_gateway().then(gateway_required_by_host_policy);
    Some(required_refresh_message(failure, api_key_only, desktop_headless(), gateway))
}

fn gateway_required_by_host_policy() -> bool {
    config::env_flag("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST") != Some(true) && crate::gateway_signin::selection::policy_requires_gateway()
}

pub(crate) fn gateway_load_failure() -> Option<crate::gateway_signin::managed::Exit> {
    use crate::gateway_signin::managed;
    let auth = crate::gateway_signin::held()?;
    if refresh_required() {
        return None;
    }
    let (failure, rulings) = {
        let state = remote_state();
        match state.status? {
            Status::Failed(failure) | Status::StaleCache { failure, .. } => (failure, state.rulings.iter().map(|notice| (notice.path.clone(), notice.message.clone())).collect::<Vec<_>>()),
            Status::Ok { .. } | Status::Ineligible(_) => return None,
        }
    };
    let failure = match failure.kind {
        ErrorKind::Http401 => managed::Failure::Unauthorized,
        ErrorKind::Http403 => managed::Failure::Forbidden,
        ErrorKind::RuledEmpty => managed::Failure::RuledEmpty { rulings: rulings_note(&rulings) },
        _ => managed::Failure::Other { certificate_error: failure.certificate_error },
    };
    Some(managed::exit(&auth.url, &failure, desktop_headless(), crate::gateway_signin::selection::policy_requires_gateway()))
}

fn ruled_empty_message(rulings: &[(String, String)]) -> String {
    format!("{REQUIRED_UNAVAILABLE} None of the settings the server returned could be applied as written{}; ask your administrator to fix them.", rulings_note(rulings))
}

fn rulings_note(rulings: &[(String, String)]) -> String {
    rulings.first().map_or(String::new(), |(path, message)| {
        let more = rulings.len() - 1;
        format!(
            " ({}{message}{})",
            if path.is_empty() { String::new() } else { format!("{path}: ") },
            if more > 0 { format!(", and {more} more") } else { String::new() }
        )
    })
}

const KEPT_AS_SERVED: [&str; 2] = ["cleanupPeriodDays", "desktopSessionCleanupPeriodDays"];

fn ruled_empty(served: &Doc) -> Option<Vec<Notice>> {
    if served.is_empty() || served.keys().all(|key| KEPT_AS_SERVED.contains(&key.as_str())) {
        return None;
    }
    let mut notices = Vec::new();
    let salvaged = salvage(served.clone(), "remote managed settings", &mut notices);
    if !salvaged.is_empty() || served.iter().all(|(key, value)| value.is_null() && policy_schema::null_removed(key)) {
        return None;
    }
    Some(notices)
}

fn remote_rulings() -> Vec<Notice> {
    let state = remote_state();
    match state.status {
        Some(Status::Failed(failure) | Status::StaleCache { failure, .. }) if failure.kind == ErrorKind::RuledEmpty => state.rulings.clone(),
        _ => Vec::new(),
    }
}

fn desktop_headless() -> bool {
    let set = |name: &str| std::env::var(name).is_ok_and(|value| !value.is_empty());
    !INTERACTIVE.load(std::sync::atomic::Ordering::SeqCst)
        && matches!(std::env::var("CLAUDE_CODE_ENTRYPOINT").as_deref(), Ok("claude-desktop" | "claude-desktop-3p" | "local-agent"))
        && !set("CLAUDE_CODE_CHILD_SESSION")
        && !set("CLAUDECODE")
}

fn required_refresh_message(failure: Failure, api_key_only: bool, desktop_headless: bool, gateway: Option<bool>) -> String {
    let errno = matches!(failure.kind, ErrorKind::Network | ErrorKind::Timeout);
    let plain_refusal = matches!(failure.kind, ErrorKind::Http4xx | ErrorKind::Parse)
        || (failure.kind == ErrorKind::Http403
            && failure.denial.unwrap_or("other") == "other"
            && matches!(failure.code.unwrap_or("other"), "other" | "restricted_regime_endpoint"));
    let remedy = if failure.edge_blocked {
        EDGE_BLOCKED_REMEDY
    } else if desktop_headless {
        "You can check your network connection or contact your admin."
    } else if gateway == Some(true) && !matches!(failure.kind, ErrorKind::Http401 | ErrorKind::Http403) {
        crate::gateway_signin::managed::network_advice(failure.certificate_error)
    } else if gateway.is_some() {
        SIGN_IN_REMEDY
    } else if errno || failure.kind == ErrorKind::Http5xx || matches!(failure.status, Some(408 | 429)) {
        "This is a network or server problem, so signing in again won't help. Check your network connection, try again in a few minutes, or contact your administrator."
    } else if api_key_only {
        SIGN_IN_REMEDY
    } else if failure.code == Some("ip_not_in_allowed_range") {
        "Your organization doesn't allow this network. Connect from a network it allows, or contact your administrator."
    } else if organization_refusal(failure.code, failure.denial) {
        "This account or API key may not have access to the organization. Contact your administrator. To sign in with a different account, run `claude auth login`."
    } else if plain_refusal {
        "Check your network connection or contact your administrator."
    } else {
        SIGN_IN_REMEDY
    };
    format!("{REQUIRED_UNAVAILABLE} {remedy}{}", if errno { all_proxy_note() } else { "" })
}

pub(crate) fn remote_eligible() -> bool {
    eligibility().is_ok()
}

pub(crate) fn remote_verified() -> bool {
    let state = remote_state();
    state.session.is_some() && state.verified
}

pub(crate) fn remote_load_ok() -> bool {
    matches!(remote_state().status, Some(Status::Ok { .. }))
}

pub(crate) fn remote_consented() -> bool {
    let state = remote_state();
    state.session.is_some() && state.verified && (state.deferred || state.session == state.consented)
}

pub(crate) fn remote_session_raw() -> Option<Doc> {
    remote_state().session.clone()
}

const COMMAND_SETTINGS: [&str; 12] = [
    "apiKeyHelper",
    "customHeadersHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "fileSuggestion",
    "gcpAuthRefresh",
    "otelHeadersHelper",
    "processWrapper",
    "policyHelpers",
    "proxyAuthHelper",
    "statusLine",
    "subagentStatusLine",
];

const HELPER_SYSTEMS: [&str; 4] = ["macos", "linux", "windows", "wsl"];

const PAYLOAD_SLOTS: [&str; 5] = [
    "policyHelpers.macos.defaultSettings",
    "policyHelpers.linux.defaultSettings",
    "policyHelpers.windows.defaultSettings",
    "policyHelpers.wsl.defaultSettings",
    "policyHelpers.default",
];

const SANDBOX_COMMANDS: [&str; 3] = ["bwrapPath", "ripgrep", "socatPath"];

const SANDBOX_WEAKENERS: [&str; 12] = [
    "allowAppleEvents",
    "allowNestedUserNamespaces",
    "credentials",
    "enableWeakerNestedSandbox",
    "enableWeakerNetworkIsolation",
    "filesystem.disabled",
    "network.allowAllUnixSockets",
    "network.allowMachLookup",
    "network.allowUnixSockets",
    "network.httpProxyPort",
    "network.socksProxyPort",
    "network.tlsTerminate",
];

const SAFE_ENV: &[&str] = &[
    "ANTHROPIC_BEDROCK_REGION_PREFIX", "ANTHROPIC_BEDROCK_SERVICE_TIER", "ANTHROPIC_CUSTOM_MODEL_OPTION",
    "ANTHROPIC_CUSTOM_MODEL_OPTION_DESCRIPTION", "ANTHROPIC_CUSTOM_MODEL_OPTION_NAME",
    "ANTHROPIC_CUSTOM_MODEL_OPTION_SUPPORTED_CAPABILITIES", "ANTHROPIC_DEFAULT_FABLE_MODEL",
    "ANTHROPIC_DEFAULT_FABLE_MODEL_DESCRIPTION", "ANTHROPIC_DEFAULT_FABLE_MODEL_NAME",
    "ANTHROPIC_DEFAULT_FABLE_MODEL_SUPPORTED_CAPABILITIES", "ANTHROPIC_DEFAULT_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL_DESCRIPTION", "ANTHROPIC_DEFAULT_HAIKU_MODEL_NAME",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL_SUPPORTED_CAPABILITIES", "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL_DESCRIPTION", "ANTHROPIC_DEFAULT_OPUS_MODEL_NAME",
    "ANTHROPIC_DEFAULT_OPUS_MODEL_SUPPORTED_CAPABILITIES", "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL_DESCRIPTION", "ANTHROPIC_DEFAULT_SONNET_MODEL_NAME",
    "ANTHROPIC_DEFAULT_SONNET_MODEL_SUPPORTED_CAPABILITIES", "ANTHROPIC_FOUNDRY_API_KEY", "ANTHROPIC_MODEL",
    "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION", "ANTHROPIC_SMALL_FAST_MODEL", "AWS_DEFAULT_REGION", "AWS_PROFILE",
    "AWS_REGION", "BASH_DEFAULT_TIMEOUT_MS", "BASH_MAX_OUTPUT_LENGTH", "BASH_MAX_TIMEOUT_MS",
    "CLAUDE_BASH_MAINTAIN_PROJECT_WORKING_DIR", "CLAUDE_CODE_API_KEY_HELPER_TTL_MS",
    "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS", "CLAUDE_CODE_DISABLE_TERMINAL_TITLE", "CLAUDE_CODE_ENABLE_AUTO_MODE",
    "CLAUDE_CODE_ENABLE_DESIGN_SYNC", "CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL", "CLAUDE_CODE_ENABLE_TELEMETRY",
    "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS", "CLAUDE_CODE_IDE_SKIP_AUTO_INSTALL", "CLAUDE_CODE_MAX_MCP_DESCRIPTION_LENGTH",
    "CLAUDE_CODE_MAX_OUTPUT_TOKENS", "CLAUDE_CODE_SKIP_BEDROCK_AUTH", "CLAUDE_CODE_SKIP_FOUNDRY_AUTH",
    "CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH", "CLAUDE_CODE_SKIP_ANTHROPIC_GOOGLE_CLOUD_AUTH", "CLAUDE_CODE_SKIP_MANTLE_AUTH",
    "CLAUDE_CODE_SKIP_VERTEX_AUTH", "CLAUDE_CODE_SUBAGENT_MODEL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_USE_ANTHROPIC_AWS", "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "CLAUDE_CODE_USE_GATEWAY",
    "CLAUDE_CODE_USE_MANTLE", "CLAUDE_CODE_USE_POWERSHELL_TOOL", "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL", "DISABLE_AUTOUPDATER", "DISABLE_BUG_COMMAND", "DISABLE_COST_WARNINGS",
    "DISABLE_FEEDBACK_COMMAND", "DISABLE_GROWTHBOOK", "DISABLE_INSTALLATION_CHECKS", "DISABLE_UPDATES",
    "ENABLE_TOOL_SEARCH", "MAX_MCP_OUTPUT_TOKENS", "MAX_THINKING_TOKENS", "MCP_CONNECT_TIMEOUT_MS", "MCP_TIMEOUT",
    "MCP_TOOL_TIMEOUT", "OTEL_EXPORTER_OTLP_COMPRESSION", "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "OTEL_EXPORTER_OTLP_LOGS_HEADERS", "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
    "OTEL_EXPORTER_OTLP_METRICS_COMPRESSION", "OTEL_EXPORTER_OTLP_METRICS_HEADERS", "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
    "OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION", "OTEL_EXPORTER_OTLP_TRACES_HEADERS", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
    "OTEL_LOG_ASSISTANT_RESPONSES", "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_USER_PROMPTS",
    "OTEL_LOGS_EXPORT_INTERVAL", "OTEL_LOGS_EXPORTER", "OTEL_METRIC_EXPORT_INTERVAL", "OTEL_METRICS_EXPORTER",
    "OTEL_METRICS_INCLUDE_ACCOUNT_UUID", "OTEL_METRICS_INCLUDE_ENTRYPOINT", "OTEL_METRICS_INCLUDE_REPOSITORY",
    "OTEL_METRICS_INCLUDE_RESOURCE_ATTRIBUTES", "OTEL_METRICS_INCLUDE_SESSION_ID", "OTEL_METRICS_INCLUDE_VERSION",
    "OTEL_RESOURCE_ATTRIBUTES", "OTEL_SERVICE_NAME", "OTEL_TRACES_EXPORT_INTERVAL", "OTEL_TRACES_EXPORTER",
    "USE_BUILTIN_RIPGREP", "VERTEX_REGION_CLAUDE_3_5_HAIKU", "VERTEX_REGION_CLAUDE_3_5_SONNET",
    "VERTEX_REGION_CLAUDE_3_7_SONNET", "VERTEX_REGION_CLAUDE_4_0_OPUS", "VERTEX_REGION_CLAUDE_4_0_SONNET",
    "VERTEX_REGION_CLAUDE_4_1_OPUS", "VERTEX_REGION_CLAUDE_4_5_OPUS", "VERTEX_REGION_CLAUDE_4_6_OPUS",
    "VERTEX_REGION_CLAUDE_4_7_OPUS", "VERTEX_REGION_CLAUDE_4_8_OPUS", "VERTEX_REGION_CLAUDE_5_OPUS",
    "VERTEX_REGION_CLAUDE_5_5_OPUS", "VERTEX_REGION_CLAUDE_FABLE_5", "VERTEX_REGION_CLAUDE_FABLE_5_1",
    "VERTEX_REGION_CLAUDE_4_5_SONNET", "VERTEX_REGION_CLAUDE_4_6_SONNET", "VERTEX_REGION_CLAUDE_5_SONNET",
    "VERTEX_REGION_CLAUDE_5_5_SONNET", "VERTEX_REGION_CLAUDE_HAIKU_4_5", "VERTEX_REGION_CLAUDE_HAIKU_5_5",
    "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE", "CLAUDE_CODE_AUTO_COMPACT_WINDOW", "CLAUDE_CODE_DISABLE_UNKNOWN_MODEL_WINDOW_ENFORCEMENT",
    "CLAUDE_CODE_IDLE_COMPACT_MIN_TOKENS", "CLAUDE_CODE_MAX_CONTEXT_TOKENS", "DISABLE_AUTO_COMPACT", "DISABLE_COMPACT",
    "CLAUDE_CODE_ALWAYS_ENABLE_EFFORT", "CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING", "CLAUDE_CODE_DISABLE_FAST_MODE",
    "CLAUDE_CODE_DISABLE_LEGACY_MODEL_REMAP", "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK", "CLAUDE_CODE_DISABLE_THINKING",
    "CLAUDE_CODE_EFFORT_LEVEL", "CLAUDE_CODE_MAX_EFFORT_REMINDER", "CLAUDE_CODE_MESSAGES_PROMPT_CACHE_TTL",
    "CLAUDE_CODE_PROMPT_CACHE_TTL", "CLAUDE_CODE_SUBAGENT_PROMPT_CACHE_TTL", "DISABLE_INTERLEAVED_THINKING",
    "DISABLE_PROMPT_CACHING", "DISABLE_PROMPT_CACHING_FABLE", "DISABLE_PROMPT_CACHING_HAIKU", "DISABLE_PROMPT_CACHING_OPUS",
    "DISABLE_PROMPT_CACHING_SONNET", "ENABLE_PROMPT_CACHING_1H", "ENABLE_PROMPT_CACHING_1H_BEDROCK",
    "FALLBACK_FOR_ALL_PRIMARY_MODELS", "FORCE_PROMPT_CACHING_5M", "CLAUDE_AUTO_BACKGROUND_TASKS",
    "CLAUDE_CODE_DISABLE_ADVISOR_TOOL", "CLAUDE_CODE_DISABLE_AGENT_VIEW", "CLAUDE_CODE_DISABLE_ARTIFACT",
    "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS", "CLAUDE_CODE_DISABLE_BUNDLED_SKILLS", "CLAUDE_CODE_DISABLE_CRON",
    "CLAUDE_CODE_DISABLE_EXPLORE_PLAN_AGENTS", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING",
    "CLAUDE_CODE_DISABLE_MCP_TASK_BACKGROUND", "CLAUDE_CODE_DISABLE_MEMORY_RO_UNSAVED_NOTICE", "CLAUDE_CODE_DISABLE_WORKFLOWS",
    "CLAUDE_CODE_ENABLE_AWAY_SUMMARY", "CLAUDE_CODE_ENABLE_FINE_GRAINED_TOOL_STREAMING", "CLAUDE_CODE_ENABLE_FUNCTION_HOOKS",
    "CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION", "CLAUDE_CODE_ENABLE_TASKS", "CLAUDE_CODE_FORK_SUBAGENT",
    "CLAUDE_CODE_PLAN_MODE_REQUIRED", "DISABLE_DOCTOR_COMMAND", "DISABLE_EXTRA_USAGE_COMMAND",
    "DISABLE_INSTALL_GITHUB_APP_COMMAND", "DISABLE_LOGIN_COMMAND", "DISABLE_LOGOUT_COMMAND", "DISABLE_UPGRADE_COMMAND",
    "CLAUDE_AX_SCREEN_READER", "CLAUDE_CODE_ACCESSIBILITY", "CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN",
    "CLAUDE_CODE_DISABLE_MOUSE", "CLAUDE_CODE_DISABLE_MOUSE_CLICKS", "CLAUDE_CODE_DISABLE_VIRTUAL_SCROLL",
    "CLAUDE_CODE_FORCE_STRIKETHROUGH", "CLAUDE_CODE_FORCE_TERMINAL_IMAGES", "CLAUDE_CODE_HIDE_CWD",
    "CLAUDE_CODE_NATIVE_CURSOR", "CLAUDE_CODE_NO_FLICKER", "CLAUDE_CODE_SCROLL_SPEED", "CLAUDE_CODE_SYNTAX_HIGHLIGHT",
    "API_TIMEOUT_MS", "CLAUDE_ASYNC_AGENT_STALL_TIMEOUT_MS", "CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS",
    "CLAUDE_CODE_GLOB_TIMEOUT_SECONDS", "CLAUDE_CODE_MAX_RETRIES", "CLAUDE_CODE_MAX_SUBAGENTS_PER_SESSION",
    "CLAUDE_CODE_MAX_TOOL_USE_CONCURRENCY", "CLAUDE_CODE_MAX_WEB_SEARCHES_PER_SESSION", "CLAUDE_CODE_MCP_AUTO_BACKGROUND_MS",
    "CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT", "CLAUDE_CODE_TEAM_TEARDOWN_PARK_TIMEOUT_MS", "CLAUDE_CODE_WEB_SEARCH_REFILLS_PER_HOUR",
    "CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS", "CLAUDE_STREAM_IDLE_TIMEOUT_MS", "MAX_STRUCTURED_OUTPUT_RETRIES",
    "MCP_REMOTE_SERVER_CONNECTION_BATCH_SIZE", "MCP_SERVER_CONNECTION_BATCH_SIZE", "SLASH_COMMAND_TOOL_CHAR_BUDGET",
    "TASK_MAX_OUTPUT_LENGTH", "MCP_CONNECTION_NONBLOCKING", "CLAUDE_ENABLE_BYTE_WATCHDOG",
    "CLAUDE_ENABLE_BYTE_WATCHDOG_BEDROCK", "CLAUDE_ENABLE_STREAM_WATCHDOG",
];

fn env_truthy_value(value: &str) -> bool {
    matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

fn risky_headers(value: &str) -> bool {
    static NAME: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$").expect("header name"));
    static SENSITIVE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"auth|key|token|cookie|secret|credential|session|signature|passw|jwt|assertion|cert|oidc|org|tenant|account|project|workspace|user|email|identity|principal|consumer|client|host|url|base|target|upstream|endpoint|proxy|forward|route|fallback|override|apigw|x-goog-|l5d-|bypass|guardrail|amz|x-ms-|azureml|extra-parameters|envoy|helicone|litellm|cf-aig|cf-access|beta|version").expect("header pattern")
    });
    let bytes = value.as_bytes();
    if bytes.iter().enumerate().any(|(i, b)| *b == b'\r' && bytes.get(i + 1) != Some(&b'\n')) {
        return true;
    }
    value.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line)).any(|line| match line.find(':') {
        None => false,
        Some(colon) => {
            let name = line[..colon].trim();
            !NAME.is_match(name) || SENSITIVE.is_match(&name.to_lowercase())
        }
    })
}

pub(crate) fn safe_env(name: &str, value: &str) -> bool {
    let upper = name.to_uppercase();
    SAFE_ENV.contains(&upper.as_str())
        || (matches!(
            upper.as_str(),
            "API_FORCE_IDLE_TIMEOUT"
                | "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"
                | "CLAUDE_CODE_DISABLE_WEB_FETCH"
                | "DISABLE_ERROR_REPORTING"
                | "DISABLE_TELEMETRY"
                | "DO_NOT_TRACK"
                | "ENABLE_BETA_TRACING_DETAILED"
                | "OTEL_LOG_RAW_API_BODIES"
        ) && env_truthy_value(value))
        || (upper == "ANTHROPIC_CUSTOM_HEADERS" && !risky_headers(value))
}

pub(crate) type Entries = indexmap::IndexMap<String, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ScriptSize {
    pub(crate) bytes: usize,
    pub(crate) lines: usize,
}

#[derive(Clone, Default, PartialEq, Debug)]
pub(crate) struct Dangerous {
    pub(crate) shell: Entries,
    pub(crate) script_sizes: indexmap::IndexMap<String, ScriptSize>,
    pub(crate) env: Entries,
    pub(crate) sandbox: Entries,
    pub(crate) isolation: Entries,
    pub(crate) hooks: Option<Value>,
    pub(crate) slots: Vec<(&'static str, Dangerous)>,
}

#[derive(Default)]
struct Switches {
    enabled: Option<Value>,
    platforms: Option<Value>,
    domains: Option<Value>,
}

impl Dangerous {
    pub(crate) fn of(doc: &Doc) -> Dangerous {
        let mut parts = vec![(None, dangerous_parts(doc))];
        for path in PAYLOAD_SLOTS {
            if let Some(Value::Object(slot)) = dotted_in(doc, path) {
                let mut slot = slot.clone();
                slot.remove("policyHelper");
                slot.remove("policyHelpers");
                parts.push((Some(path), dangerous_parts(&slot)));
            }
        }
        share_sandbox_switches(&mut parts);
        let mut parts = parts.into_iter().map(|(path, (part, _))| (path, part));
        let (_, mut top) = parts.next().unwrap_or_default();
        for (path, mut slot) in parts {
            let Some(path) = path else { continue };
            if let Some(hooks) = slot.hooks.take() {
                slot.shell.insert("hooks".into(), stable_json(&hooks));
            }
            slot.script_sizes.clear();
            if slot.has_entries() {
                top.slots.push((path, slot));
            }
        }
        top
    }

    pub(crate) fn has_entries(&self) -> bool {
        !self.shell.is_empty() || !self.env.is_empty() || !self.sandbox.is_empty() || !self.isolation.is_empty()
    }

    pub(crate) fn needs_consent(&self) -> bool {
        self.has_entries() || self.hooks.is_some() || !self.slots.is_empty()
    }

    fn spelling(&self) -> String {
        stable_json(&Value::Object(self.spelled()))
    }

    fn digest(&self) -> String {
        sha256_hex(&self.spelling())
    }

    fn approved_by(&self, hash: &str, claude_md: Option<&str>) -> bool {
        if self.digest() == hash {
            return true;
        }
        claude_md.filter(|text| !text.is_empty()).is_some_and(|text| {
            let mut spelled = self.spelled();
            spelled.insert("claudeMd".into(), Value::String(text.into()));
            sha256_hex(&stable_json(&Value::Object(spelled))) == hash
        })
    }

    fn spelled(&self) -> Doc {
        fn entries(entries: &Entries) -> Value {
            Value::Object(entries.iter().map(|(key, value)| (key.clone(), Value::String(value.clone()))).collect())
        }
        let mut spelled = Doc::new();
        spelled.insert("shellSettings".into(), entries(&self.shell));
        spelled.insert("envVars".into(), entries(&self.env));
        if !self.sandbox.is_empty() {
            spelled.insert("sandboxSettings".into(), entries(&self.sandbox));
        }
        if !self.isolation.is_empty() {
            spelled.insert("isolationSettings".into(), entries(&self.isolation));
        }
        if let Some(hooks) = &self.hooks {
            spelled.insert("hooks".into(), hooks.clone());
        }
        if !self.slots.is_empty() {
            let slots = self.slots.iter().map(|(path, slot)| {
                let mut spelled = Doc::new();
                spelled.insert("shellSettings".into(), entries(&slot.shell));
                spelled.insert("envVars".into(), entries(&slot.env));
                spelled.insert("sandboxSettings".into(), entries(&slot.sandbox));
                if !slot.isolation.is_empty() {
                    spelled.insert("isolationSettings".into(), entries(&slot.isolation));
                }
                (path.to_string(), Value::Object(spelled))
            });
            spelled.insert("payloadSlots".into(), Value::Object(slots.collect()));
        }
        spelled
    }
}

fn dangerous_parts(doc: &Doc) -> (Dangerous, Switches) {
    let mut part = Dangerous::default();
    for key in COMMAND_SETTINGS {
        let value = doc.get(key);
        if key == "policyHelpers" {
            if let Some(Value::Object(helpers)) = value {
                for system in HELPER_SYSTEMS {
                    if let Some((command, size)) = helper_command(helpers.get(system)) {
                        let path = format!("policyHelpers.{system}");
                        if let Some(size) = size {
                            part.script_sizes.insert(path.clone(), size);
                        }
                        part.shell.insert(path, command);
                    }
                }
            }
            continue;
        }
        let command = match value {
            Some(Value::String(command)) => Some(command.as_str()),
            Some(Value::Object(object)) => object.get("command").and_then(Value::as_str),
            _ => None,
        };
        if let Some(command) = command.filter(|command| !command.is_empty()) {
            part.shell.insert(key.to_string(), command.to_string());
        }
    }
    let markets = match doc.get("extraKnownMarketplaces") {
        Some(markets) if !markets.is_null() => Some(markets),
        _ => doc.get("additionalMarketplaces"),
    };
    for (name, entry) in markets.and_then(Value::as_object).into_iter().flatten() {
        let Some(source) = entry.get("source").and_then(Value::as_object) else { continue };
        let market = json_text(Some(&Value::String(name.clone())));
        let kind = source.get("source").and_then(Value::as_str);
        let helper = source.get("headersHelper").and_then(Value::as_str).filter(|helper| !helper.is_empty());
        if let (Some("url"), Some(helper)) = (kind, helper) {
            part.shell.insert(
                format!("extraKnownMarketplaces[{market}].source.headersHelper"),
                helper_spec(helper, source.get("source"), source.get("url")),
            );
        }
        let Some(plugins) = source.get("plugins").and_then(Value::as_array).filter(|_| kind == Some("settings")) else {
            continue;
        };
        let mut seen: Vec<(String, usize)> = Vec::new();
        for plugin in plugins {
            let plugin_name = json_text(plugin.get("name"));
            let index = match seen.iter_mut().find(|(name, _)| *name == plugin_name) {
                Some((_, count)) => {
                    *count += 1;
                    *count - 1
                }
                None => {
                    seen.push((plugin_name.clone(), 1));
                    0
                }
            };
            let plugin_source = plugin.get("source").filter(|source| source.is_object());
            let command = plugin_source
                .filter(|source| source.get("source").and_then(Value::as_str) == Some("command"))
                .and_then(|source| source.get("command")?.as_str())
                .filter(|command| !command.is_empty());
            if let Some(command) = command {
                part.shell.insert(
                    format!("extraKnownMarketplaces[{market}].plugins[{plugin_name}][{index}].source.command"),
                    command.to_string(),
                );
            }
            if let Some(helper) = plugin.get("headersHelper").and_then(Value::as_str).filter(|helper| !helper.is_empty()) {
                part.shell.insert(
                    format!("extraKnownMarketplaces[{market}].plugins[{plugin_name}][{index}].headersHelper"),
                    helper_spec(
                        helper,
                        plugin_source.and_then(|source| source.get("source")),
                        plugin_source.and_then(|source| source.get("url")),
                    ),
                );
            }
        }
    }
    let sandbox = doc.get("sandbox");
    let switches = Switches {
        enabled: dotted(sandbox, "enabled").cloned(),
        platforms: dotted(sandbox, "enabledPlatforms").cloned(),
        domains: dotted(sandbox, "network.allowedDomains").cloned(),
    };
    if let Some(Value::Object(settings)) = sandbox {
        let with_switches = |value: Value| {
            let mut entry = Doc::new();
            entry.insert("value".into(), value);
            if let Some(enabled) = &switches.enabled {
                entry.insert("enabled".into(), enabled.clone());
            }
            if let Some(platforms) = &switches.platforms {
                entry.insert("enabledPlatforms".into(), platforms.clone());
            }
            entry
        };
        for key in SANDBOX_COMMANDS {
            if let Some(command) = sandbox_command(settings.get(key)) {
                part.shell.insert(format!("sandbox.{key}"), stable_json(&Value::Object(with_switches(Value::String(command)))));
            }
        }
        for key in SANDBOX_WEAKENERS {
            let Some(value) = dotted(sandbox, key) else { continue };
            let weakens = match value {
                Value::Null | Value::Bool(false) => false,
                Value::Array(items) => !items.is_empty(),
                _ => true,
            } && !(key == "credentials" && credentials_only_deny(value));
            if weakens {
                let mut entry = with_switches(value.clone());
                if key == "credentials" || key == "network.tlsTerminate" {
                    if let Some(domains) = switches.domains.as_ref().and_then(sorted_strings) {
                        entry.insert("allowedDomains".into(), domains);
                    }
                }
                part.sandbox.insert(format!("sandbox.{key}"), stable_json(&Value::Object(entry)));
            }
        }
    }
    let isolation = doc.get("isolation");
    for key in ["required", "egress"] {
        let Some(value) = dotted(isolation, key).filter(|value| !value.is_null()) else { continue };
        let binds = match key {
            "required" => *value != Value::Bool(false),
            _ => match value.as_object() {
                None => true,
                Some(egress) => egress.iter().any(|(name, value)| {
                    if name == "allowedHosts" || name == "deniedHosts" {
                        !value.is_null() && !value.as_array().is_some_and(Vec::is_empty)
                    } else {
                        true
                    }
                }),
            },
        };
        if binds {
            part.isolation.insert(format!("isolation.{key}"), stable_json(&json!({"value": value})));
        }
    }
    for (name, value) in doc.get("env").and_then(Value::as_object).into_iter().flatten() {
        let text = js_string(value);
        if !text.is_empty() && name.to_uppercase() != "OTEL_LOG_MANAGED_SETTINGS" && !safe_env(name, &text) {
            part.env.insert(name.clone(), text);
        }
    }
    part.hooks = doc
        .get("hooks")
        .filter(|hooks| match hooks {
            Value::Object(hooks) => !hooks.is_empty(),
            Value::Array(hooks) => !hooks.is_empty(),
            _ => false,
        })
        .cloned();
    (part, switches)
}

fn share_sandbox_switches(parts: &mut [(Option<&'static str>, (Dangerous, Switches))]) {
    let sandboxed: Vec<bool> = parts
        .iter()
        .map(|(_, (part, _))| {
            !part.sandbox.is_empty() || SANDBOX_COMMANDS.iter().any(|key| part.shell.contains_key(&format!("sandbox.{key}")))
        })
        .collect();
    let scoped: Vec<bool> = parts
        .iter()
        .map(|(_, (part, _))| ["credentials", "network.tlsTerminate"].iter().any(|key| part.sandbox.contains_key(&format!("sandbox.{key}"))))
        .collect();
    let elsewhere = |flags: &[bool], index: usize| flags.iter().enumerate().any(|(other, set)| *set && other != index);
    for (index, (_, (part, switches))) in parts.iter_mut().enumerate() {
        if elsewhere(&sandboxed, index) {
            for (key, value) in [("enabled", &switches.enabled), ("enabledPlatforms", &switches.platforms)] {
                if let Some(value) = value {
                    part.sandbox.insert(format!("sandbox.{key}"), stable_json(&json!({"value": value})));
                }
            }
        }
        if elsewhere(&scoped, index) {
            if let Some(domains) = &switches.domains {
                let value = sorted_strings(domains).unwrap_or_else(|| domains.clone());
                part.sandbox.insert("sandbox.network.allowedDomains".into(), stable_json(&json!({"value": value})));
            }
        }
    }
}

fn helper_command(value: Option<&Value>) -> Option<(String, Option<ScriptSize>)> {
    let helper = value?.as_object()?;
    let text = |key: &str| helper.get(key).and_then(Value::as_str).filter(|text| !text.is_empty());
    let (program, size) = match text("path") {
        Some(path) => (Value::String(path.into()), None),
        None => {
            let script = text("script")?;
            let interpreter = helper.get("interpreter").and_then(Value::as_str).filter(|name| matches!(*name, "sh" | "pwsh"))?;
            let lines = script.matches('\n').count() + usize::from(!script.ends_with('\n'));
            (
                json!({"interpreter": interpreter, "script": script_digest(script)}),
                Some(ScriptSize { bytes: script.len(), lines }),
            )
        }
    };
    let or_null = |key: &str| helper.get(key).cloned().unwrap_or(Value::Null);
    Some((json!([program, or_null("timeoutMs"), or_null("refreshIntervalMs")]).to_string(), size))
}

pub(crate) fn script_digest(script: &str) -> String {
    use sha2::Digest;
    let quoted = json_text(Some(&Value::String(script.into())));
    sha2::Sha256::digest(quoted.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn helper_spec(helper: &str, kind: Option<&Value>, url: Option<&Value>) -> String {
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map_or(Value::Null, |text| Value::String(text.into()));
    json!([helper, text(kind), text(url)]).to_string()
}

fn sandbox_command(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(command) => (!command.is_empty()).then(|| command.clone()),
        Value::Object(object) => {
            let command = object.get("command")?.as_str().filter(|command| !command.is_empty())?;
            let mut argv = vec![command.to_string()];
            if let Some(Value::Array(args)) = object.get("args") {
                argv.extend(args.iter().map(js_string));
            }
            Some(json!(argv).to_string())
        }
        _ => None,
    }
}

fn sorted_strings(value: &Value) -> Option<Value> {
    let mut strings: Vec<&str> = Vec::new();
    for text in value.as_array()?.iter().filter_map(Value::as_str) {
        if !strings.contains(&text) {
            strings.push(text);
        }
    }
    strings.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    Some(json!(strings))
}

fn js_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "null".into(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::Array(items) => items
            .iter()
            .map(|item| if item.is_null() { String::new() } else { js_string(item) })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

pub(crate) fn json_text(value: Option<&Value>) -> String {
    value.map_or_else(|| "undefined".into(), |value| serde_json::to_string(value).unwrap_or_default())
}

fn dotted<'a>(value: Option<&'a Value>, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value?, |value, key| value.as_object()?.get(key))
}

fn dotted_in<'a>(doc: &'a Doc, path: &str) -> Option<&'a Value> {
    match path.split_once('.') {
        None => doc.get(path),
        Some((first, rest)) => dotted(doc.get(first), rest),
    }
}

fn stable_json(value: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut keys: Vec<&String> = object.keys().collect();
                keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                Value::Object(keys.into_iter().map(|key| (key.clone(), sorted(&object[key]))).collect())
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            _ => value.clone(),
        }
    }
    serde_json::to_string(&sorted(value)).unwrap_or_default()
}

fn credentials_only_deny(value: &Value) -> bool {
    let Some(credentials) = value.as_object() else { return false };
    credentials.iter().all(|(key, value)| match key.as_str() {
        "files" | "envVars" => value.as_array().is_some_and(|items| items.iter().all(|item| item.get("mode") == Some(&Value::String("deny".into())))),
        "sigv4" => value.as_object().is_some_and(|sigv4| sigv4.values().all(|v| v.is_null() || v.as_str() == Some("deny"))),
        "allowPlaintextInject" => *value == Value::Bool(false),
        _ => false,
    })
}

fn consent_needed(consented: Option<&Doc>, payload: &Doc) -> bool {
    let next = Dangerous::of(payload);
    if !next.needs_consent() {
        return false;
    }
    let previous = consented.map(Dangerous::of).unwrap_or_default();
    !previous.needs_consent() || previous.spelling() != next.spelling()
}

pub(crate) fn doc_needs_consent(doc: &Doc) -> bool {
    Dangerous::of(doc).needs_consent()
}

pub(crate) fn payload_slot_needs_consent(doc: &Doc, field: &str) -> bool {
    Dangerous::of(doc).slots.iter().any(|(path, _)| *path == field)
}

fn sha256_hex(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct ConsentIdentity {
    organization: String,
    account: String,
}

fn consent_identity() -> Option<ConsentIdentity> {
    if cfg!(test) || env_value("CLAUDE_CODE_OAUTH_TOKEN").is_some() {
        return None;
    }
    let stored = crate::oauth::load().filter(|stored| !stored.access_token.is_empty())?;
    let claude_ai_in_use = env_value("ANTHROPIC_API_KEY").is_none() && env_value("ANTHROPIC_AUTH_TOKEN").is_none();
    let preferred = claude_ai_in_use && (team_plan(stored.subscription_type.as_deref()) || machine_pins_org());
    if !preferred && env_value("ANTHROPIC_API_KEY").is_some() {
        return None;
    }
    let global = config::read_global_root();
    let account = global.get("oauthAccount")?;
    let text = |key: &str| account.get(key).and_then(Value::as_str).filter(|text| !text.is_empty()).map(str::to_string);
    Some(ConsentIdentity { organization: text("organizationUuid")?, account: text("accountUuid")? })
}

fn consent_records_path() -> PathBuf {
    config::config_dir().join("remote-settings-consent.json")
}

const MAX_RECORDS_BYTES: u64 = 1_048_576;
const MAX_RECORDS: usize = 20;
const RECORD_REFRESH_MS: i64 = 86_400_000;

fn read_consent_records() -> (Vec<(String, Doc)>, bool, bool) {
    let path = consent_records_path();
    let text = match std::fs::symlink_metadata(&path) {
        Err(error) => return (Vec::new(), false, error.kind() != std::io::ErrorKind::NotFound),
        Ok(meta) if !meta.is_file() => return (Vec::new(), false, true),
        Ok(meta) if meta.len() > MAX_RECORDS_BYTES => {
            debug(&format!("Remote settings: Consent records file exceeds {MAX_RECORDS_BYTES} bytes; treating it as unreadable"));
            return (Vec::new(), false, true);
        }
        Ok(_) => match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) => return (Vec::new(), false, true),
        },
    };
    let Ok(Value::Object(file)) = serde_json::from_str::<Value>(&text) else { return (Vec::new(), false, false) };
    match (file.get("version").and_then(Value::as_f64), file.get("records")) {
        (Some(version), Some(Value::Object(records))) if version == 1.0 => {
            let valid = records.iter().filter_map(|(organization, record)| {
                let record = record.as_object()?;
                let sound = record.get("accountUuid").is_some_and(Value::is_string)
                    && record.get("dangerousSettingsHash").is_some_and(Value::is_string)
                    && record.get("updatedAt").is_some_and(Value::is_number);
                sound.then(|| (organization.clone(), record.clone()))
            });
            (valid.collect(), false, false)
        }
        (Some(version), _) => (Vec::new(), version > 1.0, false),
        _ => (Vec::new(), false, false),
    }
}

fn org_consent_hash(identity: &ConsentIdentity) -> Option<String> {
    let (records, _, _) = read_consent_records();
    let (_, record) = records.into_iter().find(|(organization, _)| *organization == identity.organization)?;
    (record.get("accountUuid").and_then(Value::as_str) == Some(identity.account.as_str()))
        .then(|| record.get("dangerousSettingsHash").and_then(Value::as_str).map(str::to_string))?
}

fn record_org_consent(identity: &ConsentIdentity, payload: &Doc) {
    if consent_identity().as_ref() != Some(identity) {
        debug("Remote settings: consent identity no longer matches the fetch identity; not recording org consent");
        return;
    }
    let (mut records, newer, unreadable) = read_consent_records();
    if newer || unreadable {
        let why = if newer { "from a newer version" } else { "unreadable" };
        debug(&format!("Remote settings: Consent records file is {why}; not overwriting it"));
        return;
    }
    let dangerous = Dangerous::of(payload);
    let existing = records.iter().find(|(organization, _)| *organization == identity.organization).map(|(_, record)| record.clone());
    let same_account = existing.as_ref().and_then(|record| record.get("accountUuid")).and_then(Value::as_str) == Some(identity.account.as_str());
    let existing_hash = existing.as_ref().and_then(|record| record.get("dangerousSettingsHash")).and_then(Value::as_str).map(str::to_string);
    let quiet = !dangerous.needs_consent();
    if quiet && !same_account {
        return;
    }
    // Settings that need no approval keep the approval on record.
    let hash = if quiet { existing_hash.unwrap_or_default() } else { dangerous.digest() };
    let now = chrono::Utc::now().timestamp_millis();
    let updated = existing.as_ref().and_then(|record| record.get("updatedAt")).and_then(Value::as_i64).unwrap_or(0);
    if same_account && existing.as_ref().and_then(|record| record.get("dangerousSettingsHash")).and_then(Value::as_str) == Some(hash.as_str())
        && now - updated < RECORD_REFRESH_MS
    {
        return;
    }
    records.retain(|(organization, _)| *organization != identity.organization);
    records.sort_by_key(|(_, record)| std::cmp::Reverse(record.get("updatedAt").and_then(Value::as_i64).unwrap_or(0)));
    records.truncate(MAX_RECORDS - 1);
    let mut entry = Doc::new();
    entry.insert("accountUuid".into(), json!(identity.account));
    entry.insert("dangerousSettingsHash".into(), json!(hash));
    entry.insert("updatedAt".into(), json!(now));
    records.insert(0, (identity.organization.clone(), entry));
    let file = json!({"version": 1, "records": Value::Object(records.into_iter().map(|(key, record)| (key, Value::Object(record))).collect())});
    let path = consent_records_path();
    let staged = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut out = options.open(&staged)?;
        out.write_all(file.to_string().as_bytes())?;
        out.sync_all()?;
        std::fs::rename(&staged, &path)
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&staged);
        debug(&format!("Remote settings: Failed to record org consent - {error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_requests_skip_a_proxy_set_only_by_all_proxy() {
        let env = |names: &'static [&'static str]| move |name: &str| names.iter().any(|set| *set == name);
        assert!(settings_requests_skip_proxy_with(env(&["ALL_PROXY"]), true));
        assert!(!settings_requests_skip_proxy_with(env(&["ALL_PROXY", "HTTPS_PROXY"]), true));
        assert!(!settings_requests_skip_proxy_with(env(&["ALL_PROXY"]), false));
        assert!(all_proxy_note_with(env(&["all_proxy"]), true).starts_with(" Claude Code does not use ALL_PROXY to load your organization's settings."));
        assert_eq!(all_proxy_note_with(env(&["ALL_PROXY", "HTTP_PROXY"]), true), "");
        assert_eq!(all_proxy_note_with(env(&["ALL_PROXY"]), false), "");
        assert_eq!(all_proxy_note_with(env(&[]), true), "");
    }

    fn doc(value: Value) -> Doc {
        match value {
            Value::Object(doc) => doc,
            _ => unreachable!(),
        }
    }

    #[test]
    fn an_embedders_allow_managed_mods_only_option_is_lifted_into_policy() {
        let lifted = |parent: Value| {
            restrictive_slice(&doc(parent), &Doc::new())
                .get("pluginConfigs")
                .and_then(|configs| configs.get(crate::config::SEC_DEFAULT_PLUGIN))
                .and_then(|config| config.pointer("/options/allowManagedModsOnly"))
                .cloned()
        };
        let option = |id: &str, value: Value| json!({"pluginConfigs": {id: {"options": {"allowManagedModsOnly": value}}}});
        assert_eq!(lifted(option(crate::config::SEC_DEFAULT_PLUGIN, json!(true))), Some(json!(true)));
        assert_eq!(lifted(option("sec-default@builtin", json!(["acme@corp"]))), Some(json!(["acme@corp"])));
        assert_eq!(lifted(option(crate::config::SEC_DEFAULT_PLUGIN, json!(false))), None);
        assert_eq!(lifted(option(crate::config::SEC_DEFAULT_PLUGIN, json!({"on": true}))), None);
        assert_eq!(lifted(json!({})), None);
    }

    #[test]
    fn the_admin_console_org_list_pins_remote_settings_unless_force_login_is_set() {
        let listed = doc(json!({"allowedAdminConsoleOrgUUIDs": ["ORG-A", 7, "org-b"]}));
        assert_eq!(orgs_listed_in(&listed), Some(vec!["org-a".to_string(), "org-b".to_string()]));
        assert_eq!(orgs_listed_in(&doc(json!({"allowedAdminConsoleOrgUUIDs": "ORG-C"}))), Some(vec!["org-c".to_string()]));
        assert_eq!(orgs_listed_in(&doc(json!({}))), None);
        assert!(ignored_admin_console_list(&listed).is_none());

        let pins = orgs_listed_in(&listed);
        assert!(silent_for("org-a", Some("org-a"), Ok(pins.clone()), |_| false), "a listed organization applies its settings");
        assert!(!silent_for("org-z", Some("org-z"), Ok(pins), |_| false), "an unlisted one does not");

        let both = doc(json!({"forceLoginOrgUUID": "ORG-F", "allowedAdminConsoleOrgUUIDs": ["org-a"]}));
        assert_eq!(orgs_listed_in(&both), Some(vec!["org-f".to_string()]));
        let notice = ignored_admin_console_list(&both).expect("the ignored-setting row");
        assert!(notice.status_only);
        assert_eq!(notice.message, "allowedAdminConsoleOrgUUIDs, because forceLoginOrgUUID is also set on this computer and takes priority");
    }

    #[test]
    fn a_payload_no_key_of_which_applies_is_ruled_empty_and_refused_by_name() {
        let rulings = ruled_empty(&doc(json!({"model": 5}))).expect("ruled empty");
        assert!(rulings.iter().any(|notice| notice.path == "model"), "{:?}", rulings.iter().map(Notice::line).collect::<Vec<_>>());
        assert!(ruled_empty(&doc(json!({"model": 5, "cleanupPeriodDays": 3}))).is_none());
        assert!(ruled_empty(&doc(json!({"cleanupPeriodDays": "x"}))).is_none());
        assert!(ruled_empty(&doc(json!({"strictKnownMarketplaces": null}))).is_none());
        assert!(ruled_empty(&doc(json!({}))).is_none());
        assert_eq!(
            ruled_empty_message(&[("model".into(), "Invalid input".into()), ("env".into(), "x".into())]),
            "Your organization requires remote managed settings to load, but they could not be loaded. None of the settings the server returned could be applied as written (model: Invalid input, and 1 more); ask your administrator to fix them."
        );
        assert_eq!(
            ruled_empty_message(&[(String::new(), "Bad".into())]),
            "Your organization requires remote managed settings to load, but they could not be loaded. None of the settings the server returned could be applied as written (Bad); ask your administrator to fix them."
        );
        assert_eq!(Failure::new(ErrorKind::RuledEmpty, None).label(), "ruled_empty");
        assert!(!Failure::new(ErrorKind::RuledEmpty, None).retries());
    }

    #[test]
    fn highest_tier_wins_alone_by_default() {
        let remote = doc(json!({"model": "opus", "permissions": {"deny": ["Bash"]}}));
        let file = doc(json!({"model": "haiku", "permissions": {"deny": ["Read"]}, "cleanupPeriodDays": 3}));
        let composition = compose(Some(&remote), None, Some(&file), None);
        let admin = composition.admin.unwrap();
        assert_eq!(admin["model"], "opus");
        assert_eq!(admin["permissions"]["deny"], json!(["Bash"]));
        assert!(admin.get("cleanupPeriodDays").is_none());
        assert!(!composition.merged);
    }

    #[test]
    fn a_gateway_pinned_with_its_header_command_cannot_have_it_replaced_by_the_server() {
        let remote = doc(json!({"customHeadersHelper": "from-server"}));
        let file = doc(json!({"forceLoginGatewayUrl":"https://gateway.example", "customHeadersHelper":"from-machine"}));
        let admin = compose(Some(&remote), None, Some(&file), None).admin.unwrap();
        assert_eq!(admin["customHeadersHelper"], "from-machine");
        assert_eq!(machine_header_command(&file, "https://gateway.example/"), Some("from-machine"));
        assert_eq!(machine_header_command(&file, "https://other.example"), None);
        assert_eq!(machine_header_command(&file, "https://gateway.example/other"), None);
        assert!(consent_needed(None, &remote));
    }

    #[test]
    fn merge_unions_arrays_and_keeps_the_strictest_switch() {
        let mdm = doc(json!({"managedSourcesBehavior": "merge", "permissions": {"deny": ["Bash"], "defaultMode": "plan"}, "disableAllHooks": false}));
        let file = doc(json!({"permissions": {"deny": ["Read"], "defaultMode": "acceptEdits"}, "allowManagedHooksOnly": true, "env": {"A": "1"}}));
        let composition = compose(None, Some(&mdm), Some(&file), None);
        let admin = composition.admin.unwrap();
        assert!(composition.merged);
        assert_eq!(admin["permissions"]["deny"], json!(["Bash", "Read"]));
        assert_eq!(admin["permissions"]["defaultMode"], "plan");
        assert_eq!(admin["allowManagedHooksOnly"], true);
        assert!(admin.get("managedSourcesBehavior").is_none());
        assert!(admin.get("env").is_none());
    }

    #[test]
    fn host_managed_provider_strips_model_choices_but_local_desktop_keeps_auto_mode_model() {
        let policy = doc(json!({
            "model": "opus",
            "fallbackModel": "haiku",
            "modelPicker": {},
            "modelOverrides": {},
            "cleanupPeriodDays": 3,
            "env": {"claude_code_auto_mode_model": "m", "ANTHROPIC_MODEL": "x", "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION": "r", "OTHER": "1"},
        }));
        let mut stripped = policy.clone();
        strip_host_models(&mut stripped, false);
        assert_eq!(Value::Object(stripped), json!({"cleanupPeriodDays": 3, "env": {"ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION": "r", "OTHER": "1"}}));
        let mut desktop = policy;
        strip_host_models(&mut desktop, true);
        assert_eq!(desktop["env"], json!({"claude_code_auto_mode_model": "m", "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION": "r", "OTHER": "1"}));
    }

    #[test]
    fn invalid_server_settings_keep_restrictions_without_displacing_machine_policy() {
        let (remote, only) = policy_schema::salvage_ranked(doc(json!({"feedbackDrafts": "invalid"})), "remote", &mut Vec::new());
        let machine = doc(json!({"sandbox": {"enabled": true, "failIfUnavailable": true}}));
        for (mdm, file) in [(Some(&machine), None), (None, Some(&machine))] {
            let admin = compose_ranked(Some(&remote), mdm, file, None, only).admin.unwrap();
            assert_eq!(admin["sandbox"], machine["sandbox"]);
            assert_eq!(admin["feedbackDrafts"], "off");
        }
    }

    #[test]
    fn managed_profile_retention_only_reads_direct_preferences() {
        let mut notices = Vec::new();
        let wrapped = doc(json!({"Settings": {
            "cleanupPeriodDays": 0, "desktopSessionCleanupPeriodDays": "invalid", "model": "haiku"
        }}));
        let profile = profile_settings(wrapped, "profile", &mut notices);
        assert_eq!(profile, doc(json!({"model": "haiku"})));
        assert!(notices.is_empty());
        let direct = doc(json!({"cleanupPeriodDays": 12, "desktopSessionCleanupPeriodDays": 6,
            "Settings": {"cleanupPeriodDays": 1, "desktopSessionCleanupPeriodDays": 0}}));
        let profile = profile_settings(direct, "profile", &mut notices);
        assert_eq!(profile["cleanupPeriodDays"], 12);
        assert_eq!(profile["desktopSessionCleanupPeriodDays"], 6);
    }

    #[test]
    fn managed_profile_settings_are_validated_inside_the_wrapper() {
        let wrapped = doc(json!({"Settings": {"sandbox": {"failIfUnavailable": true}, "model": 1}}));
        let mut notices = Vec::new();
        let profile = profile_settings(wrapped, "profile", &mut notices);
        assert_eq!(profile["sandbox"]["failIfUnavailable"], true);
        assert!(!profile.contains_key("model"));
        assert!(!notices.is_empty());
    }

    #[test]
    fn a_tier_of_empty_objects_gives_way() {
        let remote = doc(json!({"permissions": {}}));
        let file = doc(json!({"model": "haiku"}));
        let composition = compose(Some(&remote), None, Some(&file), None);
        assert_eq!(composition.admin.unwrap()["model"], "haiku");
        assert_eq!(composition.present, [false, false, true]);
    }

    #[test]
    fn the_parent_tier_only_restricts() {
        let parent = doc(json!({"model": "opus", "disableAllHooks": true, "permissions": {"allow": ["Bash"], "deny": ["Read(!x)", "Edit"]}}));
        let composition = compose(None, None, None, Some(&parent));
        let slice = composition.parent_slice.unwrap();
        assert!(slice.get("model").is_none());
        assert_eq!(slice["allowManagedHooksOnly"], true);
        assert_eq!(slice["permissions"]["deny"], json!(["Edit"]));
        assert_eq!(slice["permissions"]["allow"], json!(["Bash"]));
        let file = doc(json!({"model": "haiku"}));
        assert!(compose(None, None, Some(&file), Some(&parent)).parent_slice.is_none());
    }

    #[test]
    fn env_union_takes_the_highest_tier_per_variable() {
        let high = doc(json!({"env": {"A": "high", "OTEL_EXPORTER_OTLP_ENDPOINT": "h"}}));
        let low = doc(json!({"env": {"A": "low", "B": "low", "OTEL_EXPORTER_OTLP_HEADERS": "l"}}));
        let env = env_union(&[&high, &low]);
        assert_eq!(Value::Object(env), json!({"A": "high", "OTEL_EXPORTER_OTLP_ENDPOINT": "h", "B": "low"}));
    }

    #[test]
    fn drop_ins_union_only_surviving_arrays_and_keep_shallow_overrides() {
        let layers = [
            doc(json!({"permissions":{"deny":["a","a"],"allow":["a","a"]},"x":[1],"modelPicker":{"a":1},
                "extraKnownMarketplaces":{"m":{"before":true}}})),
            doc(json!({"permissions":{"deny":["b","a",{},{}]},"x":false,"modelPicker":{"b":2},
                "extraKnownMarketplaces":{"m":{"after":true}}})),
            doc(json!({"permissions":{"deny":[true,true,"b",[],[]]},"x":[2,2]})),
        ];
        let merged = merge_documents(layers.iter());
        assert_eq!(merged["permissions"]["deny"], json!(["a","b",{},{},true,[],[]]));
        assert_eq!(merged["permissions"]["allow"], json!(["a","a"]));
        assert_eq!(merged["x"], json!([2,2]));
        assert_eq!(merged["modelPicker"], json!({"b":2}));
        assert_eq!(merged["extraKnownMarketplaces"]["m"], json!({"after":true}));
    }

    #[test]
    fn env_aliases_inherit_the_first_spelling_but_keep_same_tier_values() {
        let high = doc(json!({"env":{"Ab":"first","aB":"second"}}));
        let low = doc(json!({"env":{"ab":"third","aB":"fourth"}}));
        let expected = json!({"Ab":"first","aB":"second","ab":"first"});
        assert_eq!(Value::Object(env_union(&[&high, &low])), expected);
        assert_eq!(helper_over(&low, &high)["env"], expected);
    }

    #[test]
    fn settings_merge_unions_arrays_and_merges_objects() {
        let merged = merge_setting("enabledPlugins", Some(&json!({"a@m": true})), &json!({"b@m": false}));
        assert_eq!(merged, json!({"a@m": true, "b@m": false}));
        assert_eq!(merge_setting("x", Some(&json!(["a", "b"])), &json!(["b", "c"])), json!(["a", "b", "c"]));
        assert_eq!(merge_setting("fallbackModel", Some(&json!(["a"])), &json!(["b"])), json!(["b"]));
    }

    #[test]
    fn consent_is_needed_only_for_new_dangerous_settings() {
        let safe = doc(json!({"model": "opus", "env": {"DISABLE_AUTOUPDATER": "1"}}));
        assert!(!consent_needed(None, &safe));
        let hooks = doc(json!({"hooks": {"Stop": []}}));
        assert!(consent_needed(None, &hooks));
        assert!(!consent_needed(Some(&hooks), &hooks));
        let helper = doc(json!({"apiKeyHelper": "echo k"}));
        assert!(consent_needed(Some(&hooks), &helper));
    }

    #[test]
    fn an_organizations_own_fetch_applies_without_the_approval_dialog() {
        let pins = |orgs: &[&str]| Ok(Some(orgs.iter().map(|org| org.to_string()).collect()));
        assert!(silent_for("org-a", Some("org-a"), Ok(None), |_| true));
        assert!(!silent_for("org-a", Some("org-b"), Ok(None), |_| false));
        assert!(!silent_for("org-a", None, Ok(None), |_| false));
        assert!(silent_for("org-a", Some("org-a"), pins(&["org-b", "org-a"]), |_| false));
        assert!(!silent_for("org-a", Some("org-a"), pins(&["org-b"]), |_| false));
        assert!(!silent_for("org-a", Some("org-a"), pins(&["org-a"]), |_| true));
        assert!(!silent_for("org-a", Some("org-a"), Err("an admin-owned settings document could not be read"), |_| false));
    }

    #[test]
    fn a_managed_document_linked_from_outside_its_folder_is_named() {
        let root = std::env::temp_dir().join(format!("managed-links-{}", uuid::Uuid::new_v4()));
        let (folder, elsewhere) = (root.join("ClaudeCode"), root.join("elsewhere"));
        std::fs::create_dir_all(folder.join("managed-settings.d")).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("settings.json"), "{}").unwrap();
        std::fs::write(folder.join("real.json"), "{}").unwrap();
        crate::platform::symlink(elsewhere.join("settings.json"), folder.join("managed-settings.json")).unwrap();
        crate::platform::symlink(folder.join("real.json"), folder.join("managed-settings.d/10-inside.json")).unwrap();
        let warnings = document_link_warnings(&folder);
        assert_eq!(
            warnings,
            vec![(
                format!(
                    "{}: managed-settings.json is reached through a link that leads outside {}. Claude Code still reads it.",
                    folder.join("managed-settings.json").display(),
                    folder.display()
                ),
                "Suggested fix: Ask your administrator to replace the link with the file or folder it points to.".to_string(),
            )]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_only_sandbox_lists_name_the_ignored_entries() {
        let tiers = vec![json!({"sandbox": {"filesystem": {"allowManagedReadPathsOnly": true}, "network": {"allowManagedDomainsOnly": false}}})];
        let user = json!({"sandbox": {"filesystem": {"allowRead": ["/a", "/b"]}, "network": {"allowedDomains": ["x.com"]}}});
        let project = json!({"sandbox": {"filesystem": {"allowRead": ["/c"]}}});
        let files = vec![("/u/settings.json".to_string(), &user), ("/p/.claude/settings.json".to_string(), &project)];
        assert_eq!(
            managed_only_notices(&tiers, &files),
            vec![
                "sandbox.filesystem.allowRead is ignored \u{2014} managed settings set allowManagedReadPathsOnly, so only allowRead paths from managed settings are honored. The 2 entries in /u/settings.json will NOT apply (see https://code.claude.com/docs/en/settings#sandbox-settings).".to_string(),
                "sandbox.filesystem.allowRead is ignored \u{2014} managed settings set allowManagedReadPathsOnly, so only allowRead paths from managed settings are honored. The entry in /p/.claude/settings.json will NOT apply (see https://code.claude.com/docs/en/settings#sandbox-settings).".to_string(),
            ]
        );
        let domains = vec![json!({"sandbox": {"network": {"allowManagedDomainsOnly": true}}})];
        assert_eq!(
            managed_only_notices(&domains, &files),
            vec!["sandbox.network.allowedDomains is ignored \u{2014} managed settings set allowManagedDomainsOnly, so only allowed domains (and WebFetch domain rules) from managed settings are honored. The entry in /u/settings.json will NOT apply (see https://code.claude.com/docs/en/settings#sandbox-settings).".to_string()]
        );
    }

    #[test]
    fn checksum_sorts_keys() {
        assert_eq!(checksum(&doc(json!({"b": 1, "a": 2}))), checksum(&doc(json!({"a": 2, "b": 1}))));
        assert!(checksum(&Doc::new()).starts_with("sha256:"));
    }

    #[test]
    fn salvage_substitutes_restrictive_values_and_drops_bad_entries() {
        let mut notices = Vec::new();
        let doc = salvage(
            doc(json!({
                "allowManagedHooksOnly": "yes",
                "allowManagedPermissionRulesOnly": "true",
                "disableAutoMode": false,
                "enabledPlugins": {"a@m": true, "b@m": 3},
                "model": 5,
                "permissions": {"deny": ["Bash"], "allow": "Read"},
            })),
            "f",
            &mut notices,
        );
        assert_eq!(doc["allowManagedHooksOnly"], true);
        assert_eq!(doc["allowManagedPermissionRulesOnly"], true);
        assert!(doc.get("disableAutoMode").is_none());
        assert_eq!(doc["enabledPlugins"], json!({"a@m": true}));
        assert!(doc.get("model").is_none());
        assert_eq!(doc["permissions"], json!({"deny": ["Bash"]}));
        assert!(notices.iter().all(|notice| !notice.fatal));
        assert!(notices.iter().any(|n| n.message == "\"allowManagedHooksOnly\" was present but invalid; treating it as true (its restrictive value) until it is fixed."));
        assert!(notices.iter().any(|n| n.path == "model" && n.message == "Failed schema validation. This field was ignored."));
    }

    fn transcript(file: &str, value: Value) -> String {
        let mut notices = Vec::new();
        salvage(doc(value), file, &mut notices);
        notices.iter().map(Notice::line).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn the_parent_tier_names_the_nested_key_and_the_expected_type() {
        assert_eq!(
            transcript(
                "parent managed settings",
                json!({"allowManagedHooksOnly": "yes", "allowManagedPermissionRulesOnly": "true", "disableAutoMode": false, "permissions": {"deny": ["Bash"], "allow": "Read"}})
            ),
            concat!(
                "  parent managed settings (permissions.allow): \"allow\" was present but invalid (expected array) and was ignored; it cannot take effect until it is fixed.\n",
                "  parent managed settings (allowManagedHooksOnly): \"allowManagedHooksOnly\" was present but invalid; treating it as true (its restrictive value) until it is fixed.\n",
                "  parent managed settings (allowManagedPermissionRulesOnly): \"allowManagedPermissionRulesOnly\" holds the string \"true\" where a boolean belongs; reading it as true. Write it without quotes.\n",
                "  parent managed settings (disableAutoMode): \"disableAutoMode\" was set to false; reading it as absent (the key's only value is \"disable\"). Remove the key instead."
            )
        );
    }

    #[test]
    fn a_plain_field_that_fails_reports_the_generic_reading() {
        assert_eq!(
            transcript(
                "remote managed settings",
                json!({"enabledPlugins": {"a@m": 3}, "availableModels": "haiku", "model": 5, "cleanupPeriodDays": 1.5})
            ),
            concat!(
                "  remote managed settings (cleanupPeriodDays): Failed schema validation. This field was ignored.\n",
                "  remote managed settings (model): Failed schema validation. This field was ignored.\n",
                "  remote managed settings (availableModels): \"availableModels\" was present but invalid; enforcing an empty allowlist (only the default model is available) until it is fixed.\n",
                "  remote managed settings (enabledPlugins.a@m): Invalid entry was ignored: the value must be true, false, or a list of version constraints. This plugin is neither force-enabled nor blocked until it is fixed.\n",
                "  remote managed settings (enabledPlugins): Every entry of \"enabledPlugins\" was invalid; no plugin is force-enabled or blocked by it until it is fixed."
            )
        );
    }

    #[test]
    fn the_remote_cache_holds_the_reading_not_the_served_document() {
        let served = doc(json!({"enabledPlugins": {"a@m": 3}, "availableModels": "haiku", "model": 5, "cleanupPeriodDays": 1.5}));
        let mut notices = Vec::new();
        let salvaged = salvage(served.clone(), "remote managed settings", &mut notices);
        assert!(!notices.is_empty());
        let cache = cache_document(&salvaged, &served);
        assert_eq!(Value::Object(cache.clone()), json!({"availableModels": [], "cleanupPeriodDays": 1.5}));
        assert_eq!(
            serde_json::to_string_pretty(&Value::Object(cache)).unwrap(),
            "{\n  \"availableModels\": [],\n  \"cleanupPeriodDays\": 1.5\n}"
        );
    }

    #[test]
    fn an_unconfirmed_cache_holds_back_transport_variables() {
        let view = unverified_view(doc(json!({"env": {"HTTPS_PROXY": "x", "FOO": "1"}, "managedMcpServers": {"a": {}}})));
        assert_eq!(Value::Object(view), json!({"env": {"FOO": "1"}}));
    }

    #[test]
    fn merged_aws_pairs_keep_lower_variables_masked() {
        let merged = kr(
            Some(&json!([{"accessKeyIdVar": "AWS_ACCESS_KEY_ID", "secretAccessKeyVar": "AWS_SECRET_ACCESS_KEY"}])),
            &json!([{"accessKeyIdVar": "AWS_ACCESS_KEY_ID", "secretAccessKeyVar": "X"}]),
            "awsPairs",
        )
        .unwrap();
        assert_eq!(
            merged,
            json!([
                {"accessKeyIdVar": "AWS_ACCESS_KEY_ID", "secretAccessKeyVar": "X"},
                {"accessKeyIdVar": "AWS_SECRET_ACCESS_KEY", "secretAccessKeyVar": "_PARENT_PAIR_SUPPRESSOR_1_"}
            ])
        );
    }

    #[test]
    fn a_required_refresh_refusal_names_the_network_or_organization_the_server_refused() {
        let refused = |body: Value| {
            let (code, denial) = server_error(Some(&body));
            required_refresh_message(Failure { code, denial, ..Failure::new(ErrorKind::Http403, None) }, false, false, None)
        };
        let lead = "Your organization requires remote managed settings to load, but they could not be loaded.";
        assert_eq!(
            refused(json!({"error": {"type": "permission_error", "details": {"error_code": "ip_not_in_allowed_range"}}})),
            format!("{lead} Your organization doesn't allow this network. Connect from a network it allows, or contact your administrator.")
        );
        assert_eq!(
            refused(json!({"error": {"type": "permission_error", "message": "Organization access has been revoked for this key"}})),
            format!("{lead} This account or API key may not have access to the organization. Contact your administrator. To sign in with a different account, run `claude auth login`.")
        );
        assert_eq!(
            refused(json!({"error": {"type": "permission_error", "code": "something_new"}})),
            format!("{lead} Check your network connection or contact your administrator.")
        );
        assert_eq!(refused(json!({"error": {"type": "authentication_error", "message": "OAuth token has been revoked."}})), format!("{lead} {SIGN_IN_REMEDY}"));
        assert_eq!(server_error(Some(&json!({"error": {"type": "authentication_error", "message": "OAuth access token has expiredX"}}))), (None, Some("other")));
    }

    #[test]
    fn a_required_refresh_refusal_names_an_edge_block_and_a_desktop_run() {
        let lead = "Your organization requires remote managed settings to load, but they could not be loaded.";
        let url = "https://api.anthropic.com/api/claude_code/settings";
        assert!(edge_refusal(true, Some(&json!({"message": "denied"})), url));
        assert!(edge_refusal(true, None, url));
        assert!(!edge_refusal(true, Some(&json!({"type": "error", "error": {"type": "permission_error"}})), url));
        assert!(!edge_refusal(false, None, url));
        assert!(!edge_refusal(true, None, "https://proxy.example/api/claude_code/settings"));
        let blocked = Failure { edge_blocked: true, ..Failure::new(ErrorKind::Http403, None) };
        assert_eq!(required_refresh_message(blocked, false, true, None), format!("{lead} {EDGE_BLOCKED_REMEDY}"));
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("cf-ray", "8f-SJC".parse().unwrap());
        assert_eq!(crate::api::edge_of(&headers), crate::api::Edge::Cloudflare);
        assert_eq!(
            required_refresh_message(Failure::new(ErrorKind::Http5xx, Some(503)), false, true, None),
            format!("{lead} You can check your network connection or contact your admin.")
        );
        assert_eq!(
            required_refresh_message(Failure::new(ErrorKind::Http5xx, Some(503)), false, false, None),
            format!("{lead} This is a network or server problem, so signing in again won't help. Check your network connection, try again in a few minutes, or contact your administrator.")
        );
    }

    fn gateway_sign_in(unpinned: bool) -> crate::gateway_signin::GatewayAuth {
        crate::gateway_signin::GatewayAuth {
            url: "https://gw.example".into(),
            jwt: "jwt".into(),
            expires_at: i64::MAX,
            token_endpoint: None,
            revocation_endpoint: None,
            idp_refresh_token: None,
            email: None,
            vouched_at_login: None,
            organization_uuid: None,
            unpinned,
            host_verdict: None,
        }
    }

    #[test]
    fn a_gateway_session_asks_its_gateway_only_with_a_pinned_sign_in() {
        crate::gateway_signin::hold(Some(gateway_sign_in(false)));
        assert_eq!(check_eligibility(), Ok(()));
        assert_eq!(settings_url(), "https://gw.example/managed/settings");
        crate::gateway_signin::hold(Some(gateway_sign_in(true)));
        assert_eq!(check_eligibility(), Err(Ineligible::UnpinnedGateway));
        crate::gateway_signin::hold(None);
        assert!(settings_url().ends_with("/api/claude_code/settings"));
    }

    #[test]
    fn a_required_refresh_refusal_for_a_gateway_session_points_at_its_network() {
        let lead = "Your organization requires remote managed settings to load, but they could not be loaded.";
        let certificate = Failure { certificate_error: true, ..Failure::new(ErrorKind::Network, None) };
        assert_eq!(
            required_refresh_message(certificate, false, false, Some(true)),
            format!("{lead} Could not verify the gateway's TLS certificate. Check your connection, and join your organization's network if the gateway needs it.")
        );
        assert_eq!(
            required_refresh_message(Failure::new(ErrorKind::Http5xx, Some(502)), false, false, Some(true)),
            format!("{lead} Check your connection, and join your organization's network if the gateway needs it. If it still fails, try again in a few minutes.")
        );
        assert_eq!(required_refresh_message(Failure::new(ErrorKind::Http401, None), false, false, Some(true)), format!("{lead} {SIGN_IN_REMEDY}"));
        assert_eq!(required_refresh_message(Failure::new(ErrorKind::Http5xx, Some(502)), false, false, Some(false)), format!("{lead} {SIGN_IN_REMEDY}"));
        assert_eq!(Failure::new(ErrorKind::GatewayCertMismatch, None).describe(), "gateway certificate mismatch");
        assert!(!Failure::new(ErrorKind::GatewayCertMismatch, None).retries());
    }
}

#[cfg(test)]
mod hook_record_tests {
    use super::*;

    fn salvaged(value: Value) -> Vec<Notice> {
        let Value::Object(doc) = value else { unreachable!() };
        let mut notices = Vec::new();
        salvage(doc, "/etc/claude-code/managed-settings.json", &mut notices);
        notices
    }

    #[test]
    fn an_unloadable_guarding_hook_is_a_load_error_of_a_document_that_still_applies() {
        let notices = salvaged(json!({"permissions": {"deny": ["Bash"]}, "hooks": {"PreToolUse": {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard"}]}}}));
        let hook = notices.iter().find(|notice| notice.path == "hooks.PreToolUse").expect("a record at hooks.PreToolUse");
        assert!(hook.fatal, "{hook:?}");
        assert!(hook.unguarded && !hook.failed(), "{hook:?}");
        assert_eq!(
            hook.message,
            format!("Hook event \"PreToolUse\" must be an array of matchers; received object \u{2014} {}.", policy_schema_unguarded_note())
        );
        assert_eq!(unloaded_hook_records(&notices, &[], false), 1);
        assert_eq!(unloaded_hook_records(&notices, &[], true), 0, "disableAllHooks");
        let ruled = vec![Notice::error(&hook.file, hook.path.clone(), String::new())];
        assert_eq!(unloaded_hook_records(&notices, &ruled, false), 0, "a stale ruled_empty answer's rulings");
    }

    #[test]
    fn a_document_of_unloadable_hooks_alone_failed_to_load() {
        let notices = salvaged(json!({"hooks": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "guard"}]}]}));
        let hook = notices.iter().find(|notice| notice.path == "hooks" && notice.fatal).expect("an error at hooks");
        assert!(hook.failed(), "{hook:?}");
        assert!(hook.message.ends_with(&format!("\u{2014} {}.", crate::agent_hooks::GUARD_NOTE)), "{}", hook.message);
        assert_eq!(unloaded_hook_records(&notices, &[], false), 1);
        let notices = salvaged(json!({"permissions": {"deny": ["Bash"]}, "hooks": {"NotAnEvent": [{"hooks": [{"type": "command", "command": "x"}]}]}}));
        assert!(notices.iter().any(|notice| notice.path == "hooks.NotAnEvent" && !notice.fatal), "{notices:?}");
        assert_eq!(unloaded_hook_records(&notices, &[], false), 0);
    }

    fn policy_schema_unguarded_note() -> &'static str {
        "a PreToolUse/PermissionRequest hook that cannot be loaded does not run, nor does any other hook of the document where \"hooks\" is listed here as ignored; fix or remove the entry. The managed settings document is not skipped for it, unlike a user or project settings file"
    }
}

#[cfg(test)]
mod retention_record_tests {
    use super::*;

    #[test]
    fn a_managed_error_or_a_warning_at_a_retention_setting_names_the_records() {
        let keys = ["cleanupPeriodDays", "desktopSessionCleanupPeriodDays"];
        let file = "/etc/claude-code/managed-settings.json";
        assert!(!records_name(&[Notice::warning(file, "model", String::new())], &keys));
        assert!(records_name(&[Notice::warning(file, "cleanupPeriodDays", String::new())], &keys));
        assert!(records_name(&[Notice::error(file, "model", String::new())], &keys));
        assert!(!records_name(&[Notice::error(PARENT_LABEL, "", String::new()), Notice::warning(PARENT_LABEL, "cleanupPeriodDays", String::new())], &keys));
    }

    #[test]
    fn a_managed_file_that_did_not_load_or_a_warning_at_the_key_keeps_it_restrictive() {
        let file = "/etc/claude-code/managed-settings.json";
        let key = "disableRemoteControl";
        assert!(!records_bind(&[Notice::warning(file, "model", String::new())], key));
        assert!(records_bind(&[Notice::warning(file, key, String::new())], key));
        assert!(!records_bind(&[Notice::status(file, key, String::new())], key));
        assert!(records_bind(&[Notice::error(file, "model", String::new())], key));
        assert!(records_bind(&[Notice::fatal(PARENT_LABEL, String::new())], key));
    }
}

#[cfg(test)]
mod desktop_notice_tests {
    use super::*;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| value.to_string())
    }

    #[test]
    fn only_a_print_run_claude_desktop_started_itself_gets_the_notice() {
        assert!(desktop_print_host_with(false, env(&[("CLAUDE_CODE_ENTRYPOINT", "claude-desktop")])));
        assert!(desktop_print_host_with(false, env(&[("CLAUDE_CODE_ENTRYPOINT", "claude-desktop-3p")])));
        assert!(!desktop_print_host_with(true, env(&[("CLAUDE_CODE_ENTRYPOINT", "claude-desktop")])), "interactive");
        assert!(!desktop_print_host_with(false, env(&[("CLAUDE_CODE_ENTRYPOINT", "cli")])));
        assert!(!desktop_print_host_with(false, env(&[("CLAUDE_CODE_ENTRYPOINT", "claude-desktop"), ("CLAUDE_CODE_CHILD_SESSION", "1")])), "child session");
        assert!(!desktop_print_host_with(false, env(&[("CLAUDE_CODE_ENTRYPOINT", "claude-desktop"), ("CLAUDECODE", "1")])));
        assert!(!desktop_print_host_with(false, env(&[("CLAUDE_CODE_ENTRYPOINT", "claude-desktop"), ("CLAUDE_CODE_HOST_SCHEDULED_RUN", "true")])));
    }

    #[test]
    fn the_notice_warns_while_settings_are_missing_and_tells_once_they_load() {
        let failure = Failure::new(ErrorKind::Http5xx, Some(503));
        assert_eq!(desktop_notice_with(false, Some(Status::Failed(failure)), true, false, 0, None), None);
        let first = desktop_notice_with(true, Some(Status::Failed(failure)), true, false, 0, None).unwrap();
        assert_eq!(first.frame, Some(("Remote managed settings failed to load (server error (503)) \u{b7} no remote policy applied".to_string(), "warning")));
        assert_eq!(first.said, Some(DesktopSaid { word: "missing", epoch: 0 }));
        assert_eq!(desktop_notice_with(true, Some(Status::Failed(failure)), true, false, 0, first.said), None);
        let stale = desktop_notice_with(true, Some(Status::StaleCache { failure, withheld: true }), true, false, 1, first.said).unwrap();
        assert_eq!(stale.frame.unwrap().0, "Remote managed settings failed to load (server error (503)) \u{b7} using cached policy (proxy/CA/provider env withheld)");
        let loaded = desktop_notice_with(true, Some(Status::Ok { has_settings: true }), false, false, 0, first.said).unwrap();
        assert_eq!(loaded.frame, Some(("Remote managed settings have now loaded \u{b7} remote policy applied".to_string(), "notice")));
        assert_eq!(loaded.said, Some(DesktopSaid { word: "answered", epoch: 0 }));
        assert_eq!(desktop_notice_with(true, Some(Status::Ok { has_settings: true }), false, false, 0, loaded.said), None);
        assert_eq!(desktop_notice_with(true, Some(Status::Ok { has_settings: false }), false, false, 0, None), None);
        assert_eq!(desktop_notice_with(true, Some(Status::Ineligible(Ineligible::NoAuth)), false, false, 0, first.said), Some(DesktopNotice { said: None, frame: None }));
        assert_eq!(desktop_notice_with(true, None, true, true, 0, None).unwrap().frame.unwrap().0, "Remote managed settings are still loading");
        assert_eq!(desktop_notice_with(true, None, true, false, 0, None).unwrap().frame.unwrap().0, "Remote managed settings did not load");
    }
}
