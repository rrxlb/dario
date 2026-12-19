use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

mod growthbook_store;
mod settings_write;
mod git_state;
mod settings_guards;
pub(crate) mod project_env;
pub(crate) mod settings_env;
mod migrations;
pub(crate) mod local_grants;
mod local_gitignore;
pub(crate) mod add_dir_plugins;

static GITIGNORE_RUNS: (std::sync::Mutex<usize>, std::sync::Condvar) = (std::sync::Mutex::new(0), std::sync::Condvar::new());

pub(crate) fn queue_local_settings_gitignore_rule(cwd: &Path) {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let (runs, ended) = &GITIGNORE_RUNS;
    *runs.lock().unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
    let cwd = cwd.to_path_buf();
    std::thread::spawn(move || {
        {
            let _held = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            local_gitignore::queue_local_settings_rule(&cwd);
        }
        *runs.lock().unwrap_or_else(std::sync::PoisonError::into_inner) -= 1;
        ended.notify_all();
    });
}

pub(crate) fn await_local_settings_gitignore_rules(limit: std::time::Duration) {
    let (runs, ended) = &GITIGNORE_RUNS;
    let held = runs.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = ended.wait_timeout_while(held, limit, |runs| *runs > 0);
}

pub(crate) fn housekeeping_local_settings_gitignore_rule(cwd: &Path) {
    let file = local_settings_file(cwd);
    let present = std::fs::read_to_string(&file).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok()).is_some_and(|value| value.is_object());
    if project_trusted(cwd) && present && !local_settings_tracked(&local_settings_root(cwd)) {
        queue_local_settings_gitignore_rule(cwd);
    }
}

pub(crate) fn model_migrated_this_session() -> bool {
    let started = crate::tui::process_started().elapsed().as_millis() as i64;
    migrations::model_migrated_since(&global_root_shared(), chrono::Utc::now().timestamp_millis() - started)
}
pub(crate) use settings_guards::DOWNLOADS_REFUSAL;
pub(crate) use settings_guards::settings_folder_in_downloads;
#[cfg(test)]
pub(crate) use settings_guards::downloads_refusal;

pub(crate) use crate::managed_settings::settings_for_write;
pub(crate) use settings_write::update_settings_file;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_SHA: &str = "196f1b6ab6d552e5b8ada44585a9356eef47b312";
pub const BUILD_TIME: &str = "2026-12-11T11:58:12Z";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PermissionsSettings {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub ask: Vec<String>,
    #[serde(default, rename = "defaultMode")]
    pub default_mode: Option<String>,
    #[serde(default, rename = "additionalDirectories")]
    pub additional_directories: Vec<String>,
}

impl Hooks {
    pub fn merge_plugin(&mut self, config: serde_json::Map<String, Value>, root: &Path, plugin_id: &str) {
        let data = crate::plugin_hooks::data_dir(plugin_id);
        for (event, groups) in config {
            let Some((_, list)) = self.lists_mut().into_iter().find(|(name, _)| *name == event) else {
                continue;
            };
            let Ok(groups) = serde_json::from_value::<Vec<HookMatcher>>(groups) else {
                continue;
            };
            for mut group in groups.into_iter().filter(|group| !group.hooks.is_empty()) {
                for hook in group.hooks.iter_mut() {
                    hook.plugin_root = Some(root.to_path_buf());
                    hook.plugin_data = Some(data.clone());
                    hook.plugin_id = Some(plugin_id.to_string());
                }
                list.push(group);
            }
        }
    }

    pub fn extend(&mut self, other: Hooks) {
        for ((_, list), (_, layer)) in self.lists_mut().into_iter().zip(other.into_lists()) {
            list.extend(layer);
        }
    }

    pub fn extend_before_plugins(&mut self, other: Hooks) {
        for ((_, list), (_, layer)) in self.lists_mut().into_iter().zip(other.into_lists()) {
            let at = list.iter()
                .position(|group| group.hooks.iter().any(|hook| hook.plugin_root.is_some()))
                .unwrap_or(list.len());
            list.splice(at..at, layer);
        }
    }

    pub fn mark_managed(&mut self, policy: &Hooks) {
        let declared: Vec<Value> = policy.clone().into_lists().into_iter().flat_map(|(_, list)| list).flat_map(|group| group.hooks).filter_map(|hook| serde_json::to_value(hook).ok()).collect();
        if declared.is_empty() {
            return;
        }
        for (_, list) in self.lists_mut() {
            for hook in list.iter_mut().flat_map(|group| group.hooks.iter_mut()) {
                if hook.plugin_root.is_none() && serde_json::to_value(&*hook).is_ok_and(|value| declared.contains(&value)) {
                    hook.managed = true;
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookCommand {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(rename = "if", default, skip_serializing_if = "Option::is_none")]
    pub if_condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub once: Option<bool>,
    #[serde(default)]
    pub timeout: Option<f64>,
    #[serde(default, rename = "statusMessage", skip_serializing_if = "Option::is_none")]
    pub status_message: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, rename = "continueOnBlock", skip_serializing_if = "Option::is_none")]
    pub continue_on_block: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<serde_json::Map<String, Value>>,
    #[serde(default, rename = "allowedEnvVars", skip_serializing_if = "Option::is_none")]
    pub allowed_env_vars: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<Value>,
    #[serde(default, rename = "onFailure", skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<String>,
    #[serde(default, rename = "whenUnanswered", skip_serializing_if = "Option::is_none")]
    pub when_unanswered: Option<Value>,
    #[serde(default, rename = "async", skip_serializing_if = "Option::is_none")]
    pub run_async: Option<bool>,
    #[serde(default, rename = "asyncRewake", skip_serializing_if = "Option::is_none")]
    pub async_rewake: Option<bool>,
    #[serde(default, rename = "rewakeMessage", skip_serializing_if = "Option::is_none")]
    pub rewake_message: Option<String>,
    #[serde(default, rename = "rewakeSummary", skip_serializing_if = "Option::is_none")]
    pub rewake_summary: Option<String>,
    #[serde(skip)]
    pub plugin_root: Option<std::path::PathBuf>,
    #[serde(skip)]
    pub plugin_data: Option<std::path::PathBuf>,
    #[serde(skip)]
    pub plugin_id: Option<String>,
    #[serde(skip)]
    pub skill: Option<String>,
    #[serde(skip)]
    pub skill_root: Option<std::path::PathBuf>,
    #[serde(skip)]
    pub from_agent: bool,
    #[serde(skip)]
    pub managed: bool,
    #[serde(skip)]
    pub(crate) settings_origin: Option<&'static str>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookMatcher {
    #[serde(default)]
    pub matcher: Option<String>,
    #[serde(default)]
    pub hooks: Vec<HookCommand>,
}

macro_rules! hook_lists {
    ($($field:ident => $name:literal),* $(,)?) => {
        #[derive(Debug, Clone, Default, Serialize, Deserialize)]
        pub struct Hooks {
            $(
                #[serde(default, rename = $name)]
                pub $field: Vec<HookMatcher>,
            )*
            #[serde(skip)]
            pub agent_gate: AgentHookGate,
        }

        impl Hooks {
            fn lists_mut(&mut self) -> Vec<(&'static str, &mut Vec<HookMatcher>)> {
                vec![$(($name, &mut self.$field)),*]
            }

            fn into_lists(self) -> Vec<(&'static str, Vec<HookMatcher>)> {
                vec![$(($name, self.$field)),*]
            }

            pub fn is_empty(&self) -> bool {
                true $(&& self.$field.is_empty())*
            }

            pub fn groups(&self, event: &str) -> &[HookMatcher] {
                match event {
                    $($name => &self.$field,)*
                    _ => &[],
                }
            }

            pub fn groups_mut(&mut self, event: &str) -> Option<&mut Vec<HookMatcher>> {
                match event {
                    $($name => Some(&mut self.$field),)*
                    _ => None,
                }
            }

            pub fn drop_callbacks(&mut self) {
                for (_, matchers) in self.lists_mut() {
                    for group in matchers.iter_mut() {
                        group.hooks.retain(|hook| hook.kind != "callback");
                    }
                    matchers.retain(|group| !group.hooks.is_empty());
                }
            }
        }
    };
}

hook_lists! {
    pre_tool_use => "PreToolUse",
    post_tool_use => "PostToolUse",
    user_prompt_submit => "UserPromptSubmit",
    stop => "Stop",
    subagent_stop => "SubagentStop",
    session_start => "SessionStart",
    session_end => "SessionEnd",
    worktree_create => "WorktreeCreate",
    worktree_remove => "WorktreeRemove",
    config_change => "ConfigChange",
    notification => "Notification",
    pre_model_switch => "PreModelSwitch",
    post_model_switch => "PostModelSwitch",
    post_tool_use_failure => "PostToolUseFailure",
    post_tool_batch => "PostToolBatch",
    user_prompt_expansion => "UserPromptExpansion",
    stop_failure => "StopFailure",
    subagent_start => "SubagentStart",
    pre_compact => "PreCompact",
    post_compact => "PostCompact",
    permission_request => "PermissionRequest",
    permission_denied => "PermissionDenied",
    setup => "Setup",
    teammate_idle => "TeammateIdle",
    task_created => "TaskCreated",
    task_completed => "TaskCompleted",
    elicitation => "Elicitation",
    elicitation_result => "ElicitationResult",
    instructions_loaded => "InstructionsLoaded",
    cwd_changed => "CwdChanged",
    file_changed => "FileChanged",
    directory_added => "DirectoryAdded",
    message_display => "MessageDisplay",
    interrupt => "Interrupt",
    pre_skill_shell_command => "PreSkillShellCommand",
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AgentHookGate {
    #[default]
    All,
    SubagentsOnly,
    None,
}

impl AgentHookGate {
    pub fn admits_main_thread(self) -> bool {
        self == AgentHookGate::All
    }

    pub fn admits_subagents(self) -> bool {
        self != AgentHookGate::None
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default, rename = "smallFastModel")]
    pub small_fast_model: Option<String>,
    #[serde(default)]
    pub permissions: PermissionsSettings,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub hooks: Hooks,
    #[serde(default, rename = "apiKeyHelper")]
    pub api_key_helper: Option<String>,
    #[serde(default, rename = "includeCoAuthoredBy")]
    pub include_co_authored_by: Option<bool>,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default, rename = "statusLine")]
    pub status_line: Option<Value>,
    #[serde(default, rename = "outputStyle")]
    pub output_style: Option<String>,
    #[serde(default, rename = "autoCompact")]
    pub auto_compact: Option<Value>,
    #[serde(default, rename = "cleanupPeriodDays")]
    pub cleanup_period_days: Option<u64>,
    #[serde(default, rename = "hasCompletedOnboarding")]
    pub has_completed_onboarding: Option<bool>,
    #[serde(default, rename = "mcpServers")]
    pub mcp_servers: BTreeMap<String, Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Settings {
    fn merge(&mut self, other: Settings) {
        if other.model.is_some() {
            self.model = other.model;
        }
        if other.small_fast_model.is_some() {
            self.small_fast_model = other.small_fast_model;
        }
        if other.api_key_helper.is_some() {
            self.api_key_helper = other.api_key_helper;
        }
        if other.include_co_authored_by.is_some() {
            self.include_co_authored_by = other.include_co_authored_by;
        }
        if other.theme.is_some() {
            self.theme = other.theme;
        }
        if other.status_line.is_some() {
            self.status_line = other.status_line;
        }
        if other.output_style.is_some() {
            self.output_style = other.output_style;
        }
        if other.auto_compact.is_some() {
            self.auto_compact = other.auto_compact;
        }
        if other.cleanup_period_days.is_some() {
            self.cleanup_period_days = other.cleanup_period_days;
        }
        if other.has_completed_onboarding.is_some() {
            self.has_completed_onboarding = other.has_completed_onboarding;
        }
        if other.permissions.default_mode.is_some() {
            self.permissions.default_mode = other.permissions.default_mode;
        }
        self.permissions.allow.extend(other.permissions.allow);
        self.permissions.deny.extend(other.permissions.deny);
        self.permissions.ask.extend(other.permissions.ask);
        self.permissions
            .additional_directories
            .extend(other.permissions.additional_directories);
        for (k, v) in other.env {
            self.env.insert(k, v);
        }
        self.hooks.extend(other.hooks);
        for (k, v) in other.mcp_servers {
            self.mcp_servers.insert(k, v);
        }
        for (k, v) in other.extra {
            let merged = crate::managed_settings::merge_setting(&k, self.extra.get(&k), &v);
            self.extra.insert(k, merged);
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedSettings {
    pub merged: Settings,
    pub sources: Vec<PathBuf>,
    pub per_source: Vec<(String, Value)>,
}

fn parse_settings_str(text: &str, origin: &str) -> Result<Settings> {
    serde_json::from_str(text).with_context(|| format!("Failed to parse settings from {origin}"))
}

fn read_checked(
    name: &str,
    text: &str,
    errors: &mut Vec<crate::managed_settings::SettingsFileError>,
    adjust: impl FnOnce(&mut Value),
) -> Option<(Settings, Value)> {
    let read = crate::managed_settings::read_settings_file(name, text);
    errors.extend(read.errors);
    let mut value = Value::Object(read.doc?);
    adjust(&mut value);
    let settings = serde_json::from_value::<Settings>(value.clone()).ok()?;
    Some((settings, value))
}

fn apply_privacy_opt_outs(merged: &mut Settings, text: &str) {
    for (name, value) in settings_guards::privacy_opt_outs(text) {
        merged.env.insert(name, value);
    }
}

fn refuse_in_downloads(file: &Path, errors: &mut Vec<crate::managed_settings::SettingsFileError>) {
    let present = std::fs::symlink_metadata(file).map_or_else(|error| error.kind() != std::io::ErrorKind::NotFound, |_| true);
    if present {
        errors.push(settings_guards::downloads_refusal(file));
        crate::skills::debug_log_line(&format!("Settings file {} is not used: it is in a connector-downloads folder", file.display()));
    }
}

static QUIET_TRUST_NOTICES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn quiet_trust_notices() {
    QUIET_TRUST_NOTICES.store(true, std::sync::atomic::Ordering::SeqCst);
}

fn trust_notices_interactive() -> bool {
    use std::io::IsTerminal;
    QUIET_TRUST_NOTICES.load(std::sync::atomic::Ordering::SeqCst)
        || (std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
            && !crate::argv::args().skip(1).any(|arg| arg == "-p" || arg == "--print"))
}

static SETTINGS_SOURCES: std::sync::LazyLock<std::sync::Mutex<Vec<(String, Value)>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

static SETTING_SOURCES_ALLOWED: std::sync::Mutex<(Option<Vec<String>>, bool)> = std::sync::Mutex::new((None, false));

pub fn set_setting_sources(list: Option<&str>, bare: bool) {
    let allowed = list.map(|list| list.split(',').map(|name| name.trim().to_string()).filter(|name| !name.is_empty()).collect());
    *SETTING_SOURCES_ALLOWED.lock().unwrap_or_else(|error| error.into_inner()) = (allowed, bare);
}

pub fn setting_source_enabled(source: &str) -> bool {
    let (allowed, bare) = &*SETTING_SOURCES_ALLOWED.lock().unwrap_or_else(|error| error.into_inner());
    let name = source.strip_suffix("Settings").unwrap_or(source);
    !*bare && allowed.as_ref().is_none_or(|allowed| allowed.iter().any(|allowed| allowed == name))
}

static LAUNCH_SETTINGS: std::sync::Mutex<(Option<String>, Option<String>, bool)> = std::sync::Mutex::new((None, None, false));

pub fn note_launch_settings(settings: Option<String>, sources: Option<String>, bare: bool) {
    *LAUNCH_SETTINGS.lock().unwrap_or_else(|error| error.into_inner()) = (settings, sources, bare);
}

pub fn launch_settings() -> (Option<String>, Option<String>, bool) {
    LAUNCH_SETTINGS.lock().unwrap_or_else(|error| error.into_inner()).clone()
}

static FLAG_OVERLAY: std::sync::LazyLock<std::sync::Mutex<serde_json::Map<String, Value>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(serde_json::Map::new()));

pub fn flag_overlay() -> serde_json::Map<String, Value> {
    FLAG_OVERLAY.lock().unwrap_or_else(|error| error.into_inner()).clone()
}

pub fn set_flag_overlay(overlay: serde_json::Map<String, Value>) {
    *FLAG_OVERLAY.lock().unwrap_or_else(|error| error.into_inner()) = overlay;
}

static SETTINGS_RELOADER: std::sync::OnceLock<std::sync::Arc<dyn Fn() + Send + Sync>> = std::sync::OnceLock::new();

pub fn set_settings_reloader(reload: std::sync::Arc<dyn Fn() + Send + Sync>) {
    let _ = SETTINGS_RELOADER.set(reload);
    if crate::mods::register_judging::take_owed_reload() {
        reload_settings();
    }
}

pub fn reload_settings() -> bool {
    match SETTINGS_RELOADER.get() {
        Some(reload) => {
            reload();
            crate::sandbox::refresh_session();
            true
        }
        None => false,
    }
}

pub fn settings_sources() -> Vec<(String, Value)> {
    SETTINGS_SOURCES.lock().map(|s| s.clone()).unwrap_or_default()
}

pub(crate) fn with_settings_sources<T>(read: impl FnOnce(&[(String, Value)]) -> T) -> T {
    read(&SETTINGS_SOURCES.lock().unwrap_or_else(|error| error.into_inner()))
}

pub fn deny_instead_of_prompting() -> bool {
    settings_sources().iter().any(|(name, source)| {
        matches!(name.as_str(), "userSettings" | "flagSettings" | "policySettings")
            && source.pointer("/permissions/denyInsteadOfPrompting") == Some(&Value::Bool(true))
    })
}

static SETTINGS_BASES: std::sync::LazyLock<std::sync::Mutex<Vec<(String, PathBuf)>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

pub fn settings_base(source: &str) -> Option<PathBuf> {
    SETTINGS_BASES
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .find(|(name, _)| name == source)
        .map(|(_, dir)| dir.clone())
}

pub(crate) fn env_setting(name: &str) -> Option<String> {
    SETTINGS_SOURCES.lock().unwrap_or_else(|error| error.into_inner())
        .iter().rev().find_map(|(_, source)| {
            source.get("env")?.get(name)?.as_str().map(str::to_string)
        })
}

pub(crate) fn setting_by_source(key: &str) -> Vec<(String, Value)> {
    SETTINGS_SOURCES.lock().unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter_map(|(name, source)| Some((name.clone(), source.get(key)?.clone())))
        .collect()
}

const DISABLE_REMOTE_CONTROL: &str = "disableRemoteControl";

static SETTINGS_LOADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A later source cannot undo a disable. Unreadable policy, `--settings`
/// and user settings files keep Remote Control off until fixed.
pub(crate) fn remote_control_off_in_settings() -> bool {
    if !SETTINGS_LOADED.load(std::sync::atomic::Ordering::SeqCst) {
        load_settings(&std::env::current_dir().unwrap_or_default(), None, None, false);
    }
    let by_source = setting_by_source(DISABLE_REMOTE_CONTROL);
    let unlisted_user = (!by_source.iter().any(|(source, _)| source == "userSettings"))
        .then(|| read_json_cached(&config_dir().join("settings.json")))
        .flatten()
        .and_then(|user| user.get(DISABLE_REMOTE_CONTROL).cloned());
    remote_control_off_from(&by_source, unlisted_user.as_ref())
        || crate::managed_settings::any_tier_sets(DISABLE_REMOTE_CONTROL, &Value::Bool(true))
        || crate::managed_settings::load_records_bind(DISABLE_REMOTE_CONTROL)
        || {
            let files = remote_control_watched_files();
            crate::settings_errors::any(|error| file_binds(&error.file, &error.path, error.stops(), &files, DISABLE_REMOTE_CONTROL))
        }
}

fn remote_control_watched_files() -> Vec<String> {
    let mut files = vec![config_dir().join("settings.json").display().to_string()];
    if let Some(explicit) = launch_settings().0 {
        files.push(if explicit.trim_start().starts_with('{') { "--settings (inline JSON)".to_string() } else { explicit });
    }
    files
}

fn remote_control_off_from(by_source: &[(String, Value)], unlisted_user: Option<&Value>) -> bool {
    by_source.iter().any(|(_, value)| value == &Value::Bool(true))
        || unlisted_user == Some(&Value::Bool(true))
}

fn file_binds(file: &str, path: &str, stops: bool, files: &[String], key: &str) -> bool {
    files.iter().any(|watched| watched == file) && (path.is_empty() || stops || path == key)
}

#[cfg(test)]
mod remote_control_off_tests {
    use super::*;
    use serde_json::json;

    fn rows(pairs: &[(&str, Value)]) -> Vec<(String, Value)> {
        pairs.iter().map(|(source, value)| (source.to_string(), value.clone())).collect()
    }

    #[test]
    fn a_true_in_any_source_keeps_remote_control_off_even_where_a_later_source_says_false() {
        assert!(!remote_control_off_from(&[], None));
        assert!(remote_control_off_from(&rows(&[("userSettings", json!(true)), ("localSettings", json!(false))]), None));
        assert!(remote_control_off_from(&rows(&[("flagSettings", json!(true)), ("policySettings", json!(false))]), None));
        assert!(remote_control_off_from(&rows(&[("projectSettings", json!(true))]), None), "the merged value");
        assert!(remote_control_off_from(&rows(&[("projectSettings", json!(true)), ("localSettings", json!(false))]), None));
        assert!(remote_control_off_from(&rows(&[("localSettings", json!(true)), ("policySettings", json!(false))]), None));
        assert!(remote_control_off_from(&[], Some(&json!(true))), "user settings left out by --setting-sources still tighten");
        assert!(!remote_control_off_from(&rows(&[("userSettings", json!("true"))]), None));
    }

    #[test]
    fn an_unreadable_user_or_flag_settings_file_keeps_remote_control_off() {
        let files = vec!["/home/u/.claude/settings.json".to_string(), "--settings (inline JSON)".to_string()];
        assert!(file_binds("/home/u/.claude/settings.json", "", true, &files, DISABLE_REMOTE_CONTROL));
        assert!(file_binds("--settings (inline JSON)", "permissions", true, &files, DISABLE_REMOTE_CONTROL));
        assert!(file_binds("/home/u/.claude/settings.json", "disableRemoteControl", false, &files, DISABLE_REMOTE_CONTROL));
        assert!(!file_binds("/home/u/.claude/settings.json", "model", false, &files, DISABLE_REMOTE_CONTROL));
        assert!(!file_binds("/repo/.claude/settings.json", "", true, &files, DISABLE_REMOTE_CONTROL), "project files are not read this way");
    }
}

static HOOKED_SETTINGS: std::sync::RwLock<Vec<(String, Option<Value>)>> = std::sync::RwLock::new(Vec::new());

pub(crate) fn set_hooked_settings(keys: Vec<(String, Option<Value>)>) {
    *HOOKED_SETTINGS.write().unwrap_or_else(|error| error.into_inner()) = keys;
}

fn hooked_setting(key: &str) -> Option<Option<Value>> {
    HOOKED_SETTINGS.read().unwrap_or_else(|error| error.into_inner()).iter().find(|(hooked, _)| hooked == key).map(|(_, value)| value.clone())
}

pub fn settings_value(cwd: &Path, key: &str) -> Option<Value> {
    if let Some(hooked) = hooked_setting(key) {
        return hooked;
    }
    setting_by_source(key)
        .pop()
        .map(|(_, value)| value)
        .or_else(|| skills_settings_shared(cwd).get(key).cloned())
}

pub fn merged_setting(key: &str) -> Option<Value> {
    if let Some(hooked) = hooked_setting(key) {
        return hooked;
    }
    setting_by_source(key)
        .pop()
        .map(|(_, value)| value)
        .or_else(|| {
            let text = std::fs::read_to_string(config_dir().join("settings.json")).ok()?;
            serde_json::from_str::<Value>(&text).ok()?.get(key).cloned()
        })
}

pub fn fallback_model_setting(cwd: &Path) -> Option<String> {
    let list = settings_value(cwd, "fallbackModel")?;
    let entries: Vec<String> = list
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            if entry.eq_ignore_ascii_case("default") {
                entry.to_string()
            } else {
                normalize_model(entry)
            }
        })
        .collect();
    (!entries.is_empty()).then(|| entries.join(","))
}

pub fn language_setting(cwd: &Path) -> Option<String> {
    settings_value(cwd, "language")
        .and_then(|value| value.as_str().map(str::to_string))
        .filter(|language| !language.trim().is_empty())
}

pub fn disable_skill_shell_execution(cwd: &Path) -> bool {
    settings_value(cwd, "disableSkillShellExecution")
        .and_then(|value| value.as_bool())
        == Some(true)
}

pub fn sweep_old_transcripts(cwd: &Path) -> usize {
    let days = settings_value(cwd, "cleanupPeriodDays")
        .and_then(|value| value.as_f64())
        .unwrap_or(30.0)
        .clamp(0.0, 100_000.0);
    let cutoff =
        std::time::SystemTime::now() - std::time::Duration::from_secs_f64(days * 86_400.0);
    crate::paste_store::sweep(&config_dir(), cutoff);
    let Ok(projects) = std::fs::read_dir(config_dir().join("projects")) else {
        return 0;
    };
    let mut removed = 0;
    let mut temps = crate::retention::SessionTemps::open();
    for project in projects.flatten() {
        let Ok(kind) = project.file_type() else { continue };
        if !kind.is_dir() {
            temps.other_entry(kind.is_file());
            continue;
        }
        let sessions: Vec<std::fs::DirEntry> = match std::fs::read_dir(project.path()) {
            Ok(sessions) => sessions.flatten().collect(),
            Err(error) => {
                temps.other_entry(error.kind() == std::io::ErrorKind::NotFound);
                continue;
            }
        };
        for session in &sessions {
            if let Some(stem) = session.file_name().to_str().and_then(|name| name.strip_suffix(".jsonl")) {
                if !session.file_type().is_ok_and(|kind| kind.is_dir()) {
                    temps.count(stem);
                }
            }
        }
        let project_name = project.file_name().to_string_lossy().into_owned();
        for session in sessions {
            let path = session.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("jsonl") {
                continue;
            }
            let expired = std::fs::metadata(&path).is_ok_and(|meta| {
                meta.is_file() && meta.modified().is_ok_and(|modified| modified < cutoff)
            });
            if !expired {
                continue;
            }
            match std::fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(_) => continue,
            }
            let Some(id) = path.file_stem().and_then(|stem| stem.to_str()) else { continue };
            let is_session = uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.hyphenated().to_string() == id);
            if is_session {
                let folder = project.path();
                let _ = std::fs::remove_file(folder.join(format!("{id}.ccr-tip.json")));
                let _ = std::fs::remove_file(folder.join(format!("{id}.precompact.json")));
                let _ = crate::retention::remove_tree(&folder.join(id));
            }
            temps.removed(&project_name, id, is_session, cutoff);
        }
    }
    temps.finish();
    removed
}

pub(crate) fn max_prose_width() -> Option<usize> {
    SETTINGS_SOURCES.lock().unwrap_or_else(|error| error.into_inner())
        .iter()
        .rev()
        .find_map(|(_, source)| {
            let width = source.get("maxProseWidth")?.as_f64()?;
            (width.fract() == 0.0 && width >= 40.0).then(|| width.min(usize::MAX as f64) as usize)
        })
}

struct CheckoutStandIns {
    pairs: Vec<(PathBuf, PathBuf)>,
    rules_from_checkout: bool,
}

static CHECKOUTS: std::sync::OnceLock<CheckoutStandIns> = std::sync::OnceLock::new();

impl CheckoutStandIns {
    fn mapped(&self, path: &Path) -> Option<PathBuf> {
        self.pairs.iter().find_map(|(checkout, folder)| {
            path.strip_prefix(checkout).ok().map(|suffix| folder.join(suffix))
        })
    }

    fn parse(paths: &[PathBuf], rules_from_checkout: bool, cwd: &Path, root: Option<&Path>) -> Result<Self, &'static str> {
        const LOCATION: &str = "Error: --checkout-stand-in needs the start folder to lie in one of the checkouts, and --project-config-root in the folder that stands in for it";
        const RULES: &str = "Error: --stand-in-rules-from-checkout takes a folder that holds deny rules and nothing else";
        if paths.is_empty() && rules_from_checkout {
            return Err("Error: --stand-in-rules-from-checkout needs --checkout-stand-in");
        }
        let directory = |path: &Path| crate::platform::canonicalize(path).ok().filter(|path| path.is_dir()).ok_or(LOCATION);
        let cwd = directory(cwd)?;
        let root = directory(root.ok_or(LOCATION)?)?;
        let mut pairs = Vec::new();
        for pair in paths.chunks(2) {
            let [checkout, folder] = pair else { return Err(LOCATION) };
            let checkout = directory(checkout)?;
            let folder = directory(folder)?;
            if checkout.starts_with(&folder) || folder.starts_with(&checkout) {
                return Err(LOCATION);
            }
            pairs.push((checkout, folder));
        }
        pairs.sort_by_key(|(checkout, _)| std::cmp::Reverse(checkout.components().count()));
        let (_, folder) = pairs.iter().find(|(checkout, _)| cwd.starts_with(checkout)).ok_or(LOCATION)?;
        if !root.starts_with(folder) || pairs.iter().any(|(checkout, _)| root.starts_with(checkout)) {
            return Err(LOCATION);
        }
        if rules_from_checkout && !deny_only_folder(&root) {
            return Err(RULES);
        }
        Ok(Self { pairs, rules_from_checkout })
    }
}

fn deny_only_folder(root: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else { return false };
    for entry in entries {
        let Ok(entry) = entry else { return false };
        if entry.file_name() != ".claude" || !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            return false;
        }
        let Ok(files) = std::fs::read_dir(entry.path()) else { return false };
        for file in files {
            let Ok(file) = file else { return false };
            if !matches!(file.file_name().to_str(), Some("settings.json" | "settings.local.json"))
                || !file.file_type().is_ok_and(|kind| kind.is_file()) {
                return false;
            }
            let Some(Value::Object(doc)) = std::fs::read(file.path()).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()) else { return false };
            let Some(permissions) = doc.get("permissions").and_then(Value::as_object) else { return false };
            if doc.len() != 1 || permissions.len() != 1 || !permissions.get("deny").and_then(Value::as_array).is_some_and(|rules| rules.iter().all(Value::is_string)) {
                return false;
            }
        }
    }
    true
}

pub(crate) fn set_checkout_stand_ins(paths: &[PathBuf], rules: bool, cwd: &Path, root: Option<&Path>) -> Result<(), &'static str> {
    let checkouts = CheckoutStandIns::parse(paths, rules, cwd, root)?;
    assert!(CHECKOUTS.set(checkouts).is_ok(), "checkout configuration is set once");
    Ok(())
}

pub(crate) fn stand_in_rules_from_checkout() -> bool {
    CHECKOUTS.get().is_some_and(|checkouts| checkouts.rules_from_checkout)
}

pub(crate) fn configuration_path(path: &Path) -> std::borrow::Cow<'_, Path> {
    CHECKOUTS.get().and_then(|checkouts| checkouts.mapped(path)).map_or(std::borrow::Cow::Borrowed(path), std::borrow::Cow::Owned)
}

static PROJECT_CONFIG_ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub fn set_project_config_root(root: PathBuf) {
    let _ = PROJECT_CONFIG_ROOT.set(root);
}

pub(crate) fn project_config_root() -> Option<&'static Path> {
    PROJECT_CONFIG_ROOT.get().map(PathBuf::as_path)
}

static LOCAL_STORE_ROOTS: std::sync::Mutex<Vec<(PathBuf, PathBuf)>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn local_settings_root(cwd: &Path) -> PathBuf {
    if let Some(root) = project_config_root() {
        return PathBuf::from(crate::node_path::resolve(&root.to_string_lossy()));
    }
    let cwd = local_grants::launch_folder().unwrap_or(cwd);
    let mut roots = LOCAL_STORE_ROOTS.lock().unwrap_or_else(|error| error.into_inner());
    if let Some((_, root)) = roots.iter().find(|(folder, _)| folder == cwd) {
        return root.clone();
    }
    let root = canonical_local_store_root(cwd);
    roots.push((cwd.to_path_buf(), root.clone()));
    root
}

pub(crate) fn local_settings_file(cwd: &Path) -> PathBuf {
    local_settings_root(cwd).join(".claude").join("settings.local.json")
}

pub(crate) fn legacy_local_settings_file(cwd: &Path) -> Option<PathBuf> {
    if project_config_root().is_some() {
        return None;
    }
    let here = PathBuf::from(crate::node_path::resolve(&cwd.to_string_lossy()));
    (local_settings_root(cwd) != here).then(|| here.join(".claude").join("settings.local.json"))
}

fn canonical_local_store_root(cwd: &Path) -> PathBuf {
    let here = PathBuf::from(crate::node_path::resolve(&crate::unicode_norm::nfc(&cwd.to_string_lossy())));
    if !could_hold_repository(&here) {
        return here;
    }
    let Some(root) = crate::worktree_launch::main_repo_root(cwd) else { return here };
    let root = PathBuf::from(crate::node_path::resolve(&crate::unicode_norm::nfc(&root.to_string_lossy())));
    if root == here || crate::platform::canonicalize(&here).is_ok_and(|real| real == root) {
        return here;
    }
    let Some(home) = dirs::home_dir().and_then(|home| crate::platform::canonicalize(home).ok()) else { return here };
    if PathBuf::from(crate::unicode_norm::nfc(&home.to_string_lossy())) == root {
        return here;
    }
    if owned_by_process_user(&root) { root } else { here }
}

fn could_hold_repository(dir: &Path) -> bool {
    dir.ancestors().any(|folder| {
        folder.join(".git").symlink_metadata().is_ok()
            || (folder.join("HEAD").is_file() && folder.join("objects").is_dir() && folder.join("refs").is_dir())
    })
}

#[cfg(unix)]
fn owned_by_process_user(root: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let user = unsafe { libc::geteuid() };
    let probe = || -> std::result::Result<(u32, u32, Option<u32>), String> {
        let claude_path = root.join(".claude");
        let claude = match std::fs::symlink_metadata(&claude_path) {
            Ok(metadata) => Some(metadata.uid()),
            Err(error) if matches!(crate::platform::errno(&error), Some(libc::ENOENT | libc::ENOTDIR)) => None,
            Err(error) => return Err(crate::node_path::node_error(&error, "lstat", &claude_path.to_string_lossy())),
        };
        let root_uid = std::fs::metadata(root).map_err(|error| crate::node_path::node_error(&error, "stat", &root.to_string_lossy()))?.uid();
        let git_path = root.join(".git");
        let git = std::fs::symlink_metadata(&git_path).map_err(|error| crate::node_path::node_error(&error, "lstat", &git_path.to_string_lossy()))?.uid();
        Ok((root_uid, git, claude))
    };
    let shown = root.display();
    match probe() {
        Ok((root_uid, git, claude)) if root_uid == user && git == user && claude.is_none_or(|uid| uid == user) => true,
        Ok((root_uid, git, claude)) => {
            let claude = claude.map_or_else(|| "absent".to_string(), |uid| uid.to_string());
            crate::skills::debug_log_at("WARN", &format!("localSettings: not canonicalizing the consent store to {shown} \u{2014} it (uid {root_uid}), its .git entry (uid {git}), or its .claude entry (uid {claude}) is not owned by the current user (uid {user}); the store stays at the session cwd (the pre-canonicalization behavior). If you own this repo, chown it (including .git and .claude) or run from a directory you own."));
            false
        }
        Err(message) => {
            crate::skills::debug_log_at("WARN", &format!("localSettings: not canonicalizing the consent store to {shown} \u{2014} its ownership could not be verified ({message}); the store stays at the session cwd"));
            false
        }
    }
}

#[cfg(not(unix))]
fn owned_by_process_user(root: &Path) -> bool {
    crate::skills::debug_log_at("WARN", &format!("localSettings: not canonicalizing the consent store to {} \u{2014} this platform has no uid semantics to verify directory ownership with, so the store stays at the session cwd (canonicalization is POSIX-only)", root.display()));
    false
}

pub(crate) fn merge_setting_value(key: Option<&str>, base: &mut Value, over: Value) {
    if key == Some("modelPicker") {
        *base = over;
        return;
    }
    match (base, over) {
        (Value::Array(items), Value::Array(more)) => {
            if key == Some("fallbackModel") {
                *items = more;
                return;
            }
            items.extend(more);
            // Objects and arrays have reference identity. Deduplicate only primitives.
            let mut seen = HashSet::new();
            let keep: Vec<bool> = items.iter().map(|item| item.is_object() || item.is_array() || seen.insert(item)).collect();
            let mut keep = keep.into_iter();
            items.retain(|_| keep.next().unwrap());
        }
        (Value::Object(fields), Value::Object(more)) if matches!(key, Some("extraKnownMarketplaces" | "managedMcpServers")) => {
            for (name, value) in more {
                fields.insert(name, value);
            }
        }
        (Value::Object(fields), Value::Object(more)) => {
            for (name, value) in more {
                match fields.get_mut(&name) {
                    Some(slot) => merge_setting_value(Some(&name), slot, value),
                    None => {
                        fields.insert(name, value);
                    }
                }
            }
        }
        (base, over) => *base = over,
    }
}

pub fn load_settings(
    cwd: &Path,
    explicit: Option<&str>,
    setting_sources: Option<&str>,
    bare: bool,
) -> LoadedSettings {
    let launch = launch_settings();
    let (explicit, setting_sources, bare) = if explicit.is_none() && setting_sources.is_none() && !bare {
        (launch.0.as_deref(), launch.1.as_deref(), launch.2)
    } else {
        (explicit, setting_sources, bare)
    };
    let mut merged = Settings::default();
    let mut sources = Vec::new();
    let allowed: Option<Vec<String>> = setting_sources.map(|s| {
        s.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    });
    let source_enabled =
        |name: &str| bare == false && allowed.as_ref().map(|a| a.iter().any(|x| x == name)).unwrap_or(true);

    let mut bases: Vec<(String, PathBuf)> = Vec::new();
    let trusted = project_trusted(cwd);
    let project_root = local_grants::project_root(cwd);
    let project_settings_dir = project_root.unwrap_or(cwd);
    let mut per_source: Vec<(String, Value)> = Vec::new();
    let mut file_errors: Vec<crate::managed_settings::SettingsFileError> = Vec::new();
    let in_downloads = (source_enabled("project") || source_enabled("local")) && settings_guards::settings_folder_in_downloads(project_settings_dir);
    let project_is_user_file = std::path::absolute(project_settings_dir.join(".claude").join("settings.json")).ok()
        == std::path::absolute(config_dir().join("settings.json")).ok();
    let mut user_default_mode: Option<Value> = None;

    if source_enabled("user") {
        let p = config_dir().join("settings.json");
        if let Ok(text) = std::fs::read_to_string(&p) {
            match read_checked(&p.display().to_string(), &text, &mut file_errors, |_| {}) {
                Some((mut s, value)) => {
                    user_default_mode = value.pointer("/permissions/defaultMode").cloned();
                    settings_env::filter("userSettings", &mut s.env);
                    per_source.push(("userSettings".to_string(), value));
                    merged.merge(s);
                    sources.push(p);
                    bases.push(("userSettings".into(), config_dir()));
                }
                None => apply_privacy_opt_outs(&mut merged, &text),
            }
        }
    }
    let explicitly = explicitly_trusted(cwd);
    let strict = explicitly
        && project_root.filter(|_| project_config_root().is_none()).is_none_or(explicitly_trusted)
        && !folder_gated(project_settings_dir);
    let mut gate = local_grants::Gate::new(cwd, trusted, strict, project_is_user_file);
    for (source, enabled, local) in [("projectSettings", source_enabled("project"), false), ("localSettings", source_enabled("local"), true)] {
        if !enabled {
            continue;
        }
        let files: Vec<PathBuf> = if local {
            legacy_local_settings_file(cwd).into_iter().chain([local_settings_file(cwd)]).collect()
        } else {
            vec![project_settings_dir.join(".claude").join("settings.json")]
        };
        let mut layer: Option<Value> = None;
        for p in files {
            if in_downloads {
                refuse_in_downloads(&p, &mut file_errors);
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else { continue };
            let keys = settings_guards::folder_keys_from(source, project_is_user_file);
            let withhold = |value: &mut Value| {
                if crate::execution_policy::hardened() {
                    crate::execution_policy::restrict_project(value);
                }
                settings_guards::withhold_folder_keys(source, keys, value, user_default_mode.as_ref(), source_enabled("user"));
            };
            let Some((mut s, mut value)) = read_checked(&p.display().to_string(), &text, &mut file_errors, withhold) else {
                apply_privacy_opt_outs(&mut merged, &text);
                continue;
            };
            gate.apply(local, &mut s.permissions, &mut value);
            project_env::filter(source, &mut s.env, &|upper| launch_env_ci(upper).is_some());
            settings_env::filter(source, &mut s.env);
            match layer.as_mut() {
                Some(base) => merge_setting_value(None, base, value),
                None => layer = Some(value),
            }
            merged.merge(s);
            sources.push(p);
        }
        if let Some(value) = layer {
            per_source.push((source.to_string(), value));
            bases.push((source.into(), cwd.to_path_buf()));
        }
    }
    gate.report(trust_notices_interactive(), backstop_eligible_with(cwd, || trusted, || explicitly));
    // The flag layer: the `--settings` flag's own settings with what a host
    // applied over it (`apply_flag_settings`).
    let flag_changes = flag_overlay();
    if explicit.is_some() || !flag_changes.is_empty() {
        let inline = explicit.is_some_and(|explicit| explicit.trim_start().starts_with('{'));
        let own = explicit
            .and_then(|explicit| if inline { Some(explicit.to_string()) } else { std::fs::read_to_string(explicit).ok() })
            .and_then(|text| {
                let label = if inline { "--settings (inline JSON)" } else { explicit.unwrap_or_default() };
                let read = crate::managed_settings::read_settings_file(label, &text);
                file_errors.extend(read.errors);
                read.doc.map(|doc| Value::Object(doc).to_string())
            });
        let mut document = match &own {
            Some(text) => serde_json::from_str::<Value>(text).ok().filter(Value::is_object),
            None => Some(Value::Object(serde_json::Map::new())),
        };
        if let Some(Value::Object(map)) = document.as_mut() {
            for (key, value) in &flag_changes {
                if value.is_null() {
                    map.remove(key);
                } else {
                    map.insert(key.clone(), value.clone());
                }
            }
        }
        let text = match (&own, flag_changes.is_empty(), &document) {
            (Some(text), true, _) => Some(text.clone()),
            (_, _, Some(document)) => Some(document.to_string()),
            _ => own.clone(),
        };
        if let Some(text) = text {
            if let Ok(mut s) = parse_settings_str(&text, "cli") {
                settings_env::filter("flagSettings", &mut s.env);
                if let Ok(value) = serde_json::from_str::<Value>(&text) {
                    per_source.push(("flagSettings".to_string(), value));
                }
                merged.merge(s);
                sources.push(PathBuf::from("<cli>"));
                let base = match explicit {
                    Some(explicit) if !inline => std::path::absolute(explicit)
                        .ok()
                        .and_then(|path| path.parent().map(Path::to_path_buf))
                        .unwrap_or_else(|| cwd.to_path_buf()),
                    _ => cwd.to_path_buf(),
                };
                bases.push(("flagSettings".into(), base));
            }
        }
    }
    let policy = crate::managed_settings::resolve()
        .map(Value::Object)
        .and_then(|value| Some((serde_json::from_value::<Settings>(value.clone()).ok()?, value)));
    if let Some((settings, _)) = &policy {
        let mut settings = settings.clone();
        settings_env::filter("policySettings", &mut settings.env);
        merged.merge(settings);
    }
    let policy = policy.map(|(_, value)| value);
    for key in ["managedMcpServers", "isolation", "attributionProjectPolicy", "deniedModels", "availableModelsMatch"] {
        match policy.as_ref().and_then(|policy| policy.get(key)) {
            Some(own) => merged.extra.insert(key.to_string(), own.clone()),
            None => merged.extra.remove(key),
        };
    }
    for key in ["availableModels", "enforceAvailableModels", "modelPicker"] {
        if let Some(own) = policy.as_ref().and_then(|policy| policy.get(key)) {
            merged.extra.insert(key.to_string(), own.clone());
        }
    }
    if let Some(value) = policy {
        per_source.push(("policySettings".to_string(), value));
        bases.push(("policySettings".into(), cwd.to_path_buf()));
    }
    crate::settings_errors::set(file_errors);
    let mut changed = false;
    if let Ok(mut slot) = SETTINGS_SOURCES.lock() {
        // A settings change drops the cached `apiKeyHelper` answer so the next
        // request runs the helper again instead of reusing a key from the old settings.
        if *slot != per_source {
            changed = true;
            crate::oauth::api_key_helper::clear();
            crate::api::custom_headers_helper::configure(crate::api::custom_headers_helper::selected(&per_source));
        }
        slot.clone_from(&per_source);
    }
    // A changed `keepAwakeWhileWorking` applies to a hold in progress.
    if changed {
        crate::sleep_inhibitor::refresh();
    }
    if let Ok(mut slot) = SETTINGS_BASES.lock() {
        slot.clone_from(&bases);
    }
    // The environment Claude Code was started with is kept before any
    // settings `env` block (a repository's included) is applied over it.
    std::sync::LazyLock::force(&LAUNCH_ENV);
    for (k, v) in &merged.env {
        std::env::set_var(k, v);
    }
    SETTINGS_LOADED.store(true, std::sync::atomic::Ordering::SeqCst);
    LoadedSettings { merged, sources, per_source }
}

pub(crate) fn bare_session() -> bool {
    env_truthy("CLAUDE_CODE_SIMPLE") || crate::argv::args().skip(1).take_while(|arg| arg != "--").any(|arg| arg == "--bare")
}

pub(crate) fn serves_cloud_session() -> bool {
    settings_guards::serves_cloud_session_now()
}

pub(crate) fn attachments_disabled() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_ATTACHMENTS")
}

pub(crate) fn safe_mode() -> bool {
    env_truthy("CLAUDE_CODE_SAFE_MODE") || crate::argv::args().skip(1).take_while(|arg| arg != "--").any(|arg| arg == "--safe-mode")
}

pub(crate) fn leave_safe_mode() -> &'static str {
    if !crate::argv::args().any(|arg| arg == "--safe-mode") {
        "unset CLAUDE_CODE_SAFE_MODE"
    } else if std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg") {
        "run /stop, then claude --resume from your shell"
    } else {
        "restart without --safe-mode"
    }
}

pub(crate) fn restricted() -> bool {
    env_truthy("CLAUDE_CODE_RESTRICTED") || crate::argv::args().skip(1).take_while(|arg| arg != "--").any(|arg| arg == "--restricted")
}

pub fn session_hooks(cwd: &Path, loaded: &LoadedSettings) -> Hooks {
    let source = |name: &str| loaded.per_source.iter().find(|(source, _)| source == name).map(|(_, value)| value);
    let set = |value: Option<&Value>, key: &str| value.and_then(|value| value.get(key)) == Some(&Value::Bool(true));
    let hooks_of = |value: Option<&Value>| {
        value
            .and_then(|value| value.get("hooks"))
            .and_then(|hooks| Hooks::deserialize(hooks).ok())
            .unwrap_or_default()
    };
    let policy = source("policySettings");
    let safe = safe_mode();
    let policy_off = set(policy, "disableAllHooks");
    let managed_hooks_only = set(policy, "allowManagedHooksOnly");
    let plugin_only = match policy.and_then(|policy| policy.get("strictPluginOnlyCustomization")) {
        Some(Value::Bool(true)) => true,
        Some(Value::Array(surfaces)) => surfaces.iter().any(|surface| surface == "hooks"),
        _ => false,
    };
    let all_off = loaded.merged.extra.get("disableAllHooks") == Some(&Value::Bool(true));
    let mut hooks = if policy_off {
        Hooks::default()
    } else if managed_hooks_only || safe || plugin_only {
        hooks_of(policy)
    } else if all_off {
        let personal = ["userSettings", "flagSettings", "policySettings"];
        if env_truthy("CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG")
            && personal.iter().all(|name| !set(source(name), "disableAllHooks"))
            && !crate::managed_settings::policy_unreadable()
        {
            let mut kept = Hooks::default();
            for name in personal {
                kept.extend(hooks_of(source(name)));
            }
            kept
        } else {
            hooks_of(policy)
        }
    } else {
        loaded.merged.hooks.clone()
    };
    hooks.mark_managed(&hooks_of(policy));
    let managed_only = safe || managed_hooks_only || all_off && !policy_off;
    hooks.agent_gate = if policy_off || managed_hooks_only || all_off {
        AgentHookGate::None
    } else if safe {
        AgentHookGate::SubagentsOnly
    } else {
        AgentHookGate::All
    };
    let managed_plugins: Option<HashSet<&str>> = policy
        .and_then(|policy| policy.get("enabledPlugins")?.as_object())
        .map(|plugins| plugins.iter().filter(|(id, on)| **on == Value::Bool(true) && id.contains('@')).map(|(id, _)| id.as_str()).collect())
        .filter(|ids: &HashSet<&str>| !ids.is_empty());
    if policy_off || managed_only && (safe || managed_plugins.is_none()) {
        crate::plugin_market::hook_names::record(Vec::new());
        return hooks;
    }
    // The order the description states: `prependPlugins` outermost, then the
    // managed plugins those lists leave out, the person's own, then
    // `appendPlugins`. The first plugin sees every event before any other and
    // every result after it.
    let order = PluginOrder::from_sources(&loaded.per_source);
    let mut records = crate::skills::installed_plugin_records(cwd);
    order.arrange(&mut records, |(key, _, _)| key);
    let mut names = crate::plugin_market::hook_names::Names::default();
    let mut left_out = Vec::new();
    let noted = !all_off && !crate::managed_settings::policy_unreadable();
    let personal_off = env_flag("CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG") == Some(true);
    for (key, root, _) in records {
        if managed_only && !managed_plugins.as_ref().is_some_and(|ids| ids.contains(key.as_str())) {
            continue;
        }
        let Ok(config) = crate::plugin_hooks::load(&root) else { continue };
        let config = crate::mods::register_judging::narrow_hooks(&key, config);
        if config.is_empty() {
            continue;
        }
        if let Some(held_by) = names.claim(&key) {
            let has_hooks = config.values().filter_map(Value::as_array).flatten().any(|group| {
                group.get("hooks").and_then(Value::as_array).is_some_and(|hooks| !hooks.is_empty())
            });
            if noted && has_hooks && !(personal_off && crate::skills::personal_plugin(&key)) {
                left_out.push(crate::plugin_market::hook_names::LeftOut { source: key, held_by });
            }
            continue;
        }
        hooks.merge_plugin(config, &root, &key);
    }
    crate::plugin_market::hook_names::record(left_out);
    hooks
}

pub(crate) fn managed_settings_path() -> PathBuf {
    crate::managed_settings::root().join("managed-settings.json")
}

pub fn watched_settings_files(cwd: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut files = vec![
        ("user_settings", config_dir().join("settings.json")),
        ("project_settings", cwd.join(".claude").join("settings.json")),
        ("local_settings", local_settings_file(cwd)),
        ("policy_settings", managed_settings_path()),
    ];
    files.extend(crate::managed_settings::drop_in_files().into_iter().map(|path| ("policy_settings", path)));
    files
}

const OWN_WRITE_ECHO: std::time::Duration = std::time::Duration::from_secs(5);

static OWN_SETTINGS_WRITES: parking_lot::Mutex<Vec<(PathBuf, std::time::Instant)>> = parking_lot::Mutex::new(Vec::new());

fn write_key(path: &Path) -> PathBuf {
    match (path.parent().and_then(|parent| crate::platform::canonicalize(parent).ok()), path.file_name()) {
        (Some(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

pub(crate) fn note_settings_write(path: &Path) {
    let key = write_key(path);
    let mut writes = OWN_SETTINGS_WRITES.lock();
    writes.retain(|(written, at)| *written != key && at.elapsed() < OWN_WRITE_ECHO);
    writes.push((key, std::time::Instant::now()));
}

pub(crate) fn own_settings_write(path: &Path) -> bool {
    let key = write_key(path);
    let mut writes = OWN_SETTINGS_WRITES.lock();
    let Some(index) = writes.iter().position(|(written, at)| *written == key && at.elapsed() < OWN_WRITE_ECHO) else {
        return false;
    };
    writes.remove(index);
    true
}

static LAUNCH_ENV: std::sync::LazyLock<std::collections::HashMap<std::ffi::OsString, std::ffi::OsString>> =
    std::sync::LazyLock::new(|| std::env::vars_os().collect());

pub(crate) fn launch_env(name: &str) -> Option<String> {
    LAUNCH_ENV.get(std::ffi::OsStr::new(name)).and_then(|value| value.to_str()).map(str::to_string)
}

pub(crate) fn launch_env_os(name: &str) -> Option<std::ffi::OsString> {
    LAUNCH_ENV.get(std::ffi::OsStr::new(name)).cloned()
}

pub(crate) fn launch_env_ci(name: &str) -> Option<String> {
    launch_env(name).or_else(|| {
        LAUNCH_ENV
            .iter()
            .find(|(key, _)| key.to_str().is_some_and(|key| key.to_uppercase() == name))
            .and_then(|(_, value)| value.to_str())
            .map(str::to_string)
    })
}

pub(crate) fn launch_env_vars() -> Vec<(String, String)> {
    LAUNCH_ENV.iter().filter_map(|(name, value)| Some((name.to_str()?.to_string(), value.to_str()?.to_string()))).collect()
}

pub fn logical_path(path: &std::path::Path) -> PathBuf {
    if let Ok(pwd) = std::env::var("PWD") {
        let candidate = PathBuf::from(&pwd);
        if candidate.is_absolute()
            && crate::platform::canonicalize(&candidate)
                .map(|real| real == path)
                .unwrap_or(false)
        {
            return candidate;
        }
    }
    path.to_path_buf()
}

pub fn effective_additional_dirs(cwd: &std::path::Path, raw: &[PathBuf]) -> Vec<PathBuf> {
    let logical = logical_path(cwd);
    let mut seen = HashSet::new();
    std::iter::once(logical.as_path()).chain(raw.iter().map(PathBuf::as_path))
        .filter(|path| !path.starts_with(cwd) && seen.insert(*path) && path.exists())
        .map(Path::to_path_buf)
        .collect()
}

pub const SEC_DEFAULT_PLUGIN: &str = "cc-plugin-sec-default@builtin";

const SEC_DEFAULT_LEGACY: &str = "sec-default@builtin";

pub const BUILTIN_PLUGINS: [&str; 6] = [
    SEC_DEFAULT_PLUGIN,
    "cc-plugin-agents-md@builtin",
    "cc-plugin-telemetry@builtin",
    "cc-plugin-privacy@builtin",
    "cc-plugin-plugin-authoring@builtin",
    "cc-plugin-verbs@builtin",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PluginTier {
    Prepend,
    User,
    Append,
    Builtin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrderSource {
    Policy,
    User,
}

#[derive(Clone, Debug)]
pub(crate) struct PluginOrder {
    prepend: Option<HashMap<String, usize>>,
    append: Option<HashMap<String, usize>>,
    from: OrderSource,
    managed: HashSet<String>,
    sec_default_off: bool,
    policy_present: bool,
    outermost: bool,
}

static SEC_DEFAULT_HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl PluginOrder {
    fn from_docs(policy: Option<&Value>, user: Option<&Value>) -> PluginOrder {
        let policy_present = policy.is_some_and(|doc| doc.as_object().is_some_and(|object| !object.is_empty()));
        let managed = policy
            .and_then(|doc| doc.get("enabledPlugins"))
            .and_then(Value::as_object)
            .map(|table| table.iter().filter(|(_, on)| **on == Value::Bool(true)).map(|(id, _)| canonical_plugin_id(id).to_owned()).collect())
            .unwrap_or_default();
        let sec_default_off = policy
            .and_then(|doc| doc.get("enabledPlugins"))
            .and_then(Value::as_object)
            .and_then(|table| table.get(SEC_DEFAULT_PLUGIN).or_else(|| table.get(SEC_DEFAULT_LEGACY)))
            == Some(&Value::Bool(false));
        // Only the managed settings order plugins while they exist; without
        // them the person's own list applies, and only to their own plugins.
        let (holder, from) = if policy_present { (policy, OrderSource::Policy) } else { (user, OrderSource::User) };
        let list = |key: &str| {
            let items = holder?.get(key)?.as_array()?;
            let mut positions = HashMap::with_capacity(items.len());
            for (index, id) in items.iter().filter_map(Value::as_str).enumerate() {
                positions.entry(canonical_plugin_id(id).to_owned()).or_insert(index);
            }
            Some(positions)
        };
        PluginOrder {
            prepend: list("prependPlugins"),
            append: list("appendPlugins"),
            from,
            managed,
            sec_default_off,
            policy_present,
            outermost: false,
        }
    }

    pub(crate) fn from_sources(sources: &[(String, Value)]) -> PluginOrder {
        let find = |name: &str| sources.iter().rev().find(|(source, _)| source == name).map(|(_, doc)| doc);
        Self::from_docs(find("policySettings"), find("userSettings")).seat()
    }

    pub(crate) fn seats_sec_default(&self, managed_mcp: bool, organization: Option<&str>) -> bool {
        match self.prepend.as_ref().filter(|_| self.from == OrderSource::Policy) {
            Some(list) => list.contains_key(SEC_DEFAULT_PLUGIN),
            None => self.policy_present || managed_mcp || matches!(organization, Some("team" | "enterprise")),
        }
    }

    fn seat(mut self) -> PluginOrder {
        if SEC_DEFAULT_HELD.load(std::sync::atomic::Ordering::Relaxed) {
            self.outermost = true;
            return self;
        }
        // Managed settings settle the seat without asking the sign-in.
        self.outermost = if self.policy_present {
            self.seats_sec_default(false, None)
        } else {
            self.seats_sec_default(managed_mcp_present(), organization().as_deref())
        };
        if self.outermost {
            SEC_DEFAULT_HELD.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self
    }

    pub(crate) fn sec_default_enabled(&self) -> bool {
        !self.sec_default_off
    }

    pub(crate) fn place(&self, id: &str) -> (u8, u8, usize) {
        let id = canonical_plugin_id(id);
        let managed = self.managed.contains(id);
        let applies = match self.from {
            OrderSource::Policy => managed,
            OrderSource::User => !managed,
        };
        let listed = |list: &Option<HashMap<String, usize>>| list.as_ref()?.get(id).copied();
        // The seat takes the first slot of the prepend list unless the
        // managed list names it somewhere (`outermost.filter(K => !b(K))`).
        let named = self.from == OrderSource::Policy
            && self.prepend.as_ref().is_some_and(|ids| ids.contains_key(SEC_DEFAULT_PLUGIN));
        let offset = usize::from(self.outermost && !named);
        if id.ends_with("@builtin") {
            if id == SEC_DEFAULT_PLUGIN && self.outermost {
                // Listed in the managed list it sits where the list puts it;
                // otherwise the seat itself is outermost.
                let at = listed(&self.prepend).filter(|_| applies).unwrap_or(0);
                return (PluginTier::Prepend as u8, 0, at);
            }
            return (PluginTier::Builtin as u8, 0, 0);
        }
        if applies {
            if let Some(at) = listed(&self.prepend) {
                return (PluginTier::Prepend as u8, 0, at + offset);
            }
            if let Some(at) = listed(&self.append) {
                return (PluginTier::Append as u8, 0, at);
            }
        }
        if managed {
            return (PluginTier::Prepend as u8, 1, 0);
        }
        (PluginTier::User as u8, 0, 0)
    }

    pub(crate) fn arrange<T>(&self, items: &mut [T], id: impl Fn(&T) -> &str) {
        if items.is_sorted_by_key(|item| self.place(id(item))) {
            return;
        }
        // Duplicate policy entries can leave holes in the first-slot indices.
        let slots = |list: &Option<HashMap<String, usize>>| {
            list.as_ref().and_then(|m| m.values().max()).map_or(0, |last| last + 1)
        };
        let managed = slots(&self.prepend) + 1;
        let append = managed + 2;
        let builtin = append + slots(&self.append);
        let mut next = vec![0usize; builtin + 1];
        let mut destinations = Vec::with_capacity(items.len());
        for item in items.iter() {
            let (tier, unlisted, slot) = self.place(id(item));
            let bucket = match tier {
                t if t == PluginTier::Prepend as u8 => if unlisted == 0 { slot } else { managed },
                t if t == PluginTier::User as u8 => managed + 1,
                t if t == PluginTier::Append as u8 => append + slot,
                _ => builtin,
            };
            destinations.push(bucket);
            next[bucket] += 1;
        }
        let mut start = 0;
        for count in &mut next {
            let size = *count;
            *count = start;
            start += size;
        }
        // Assign equal ranks in input order before permuting the records in place.
        for slot in &mut destinations {
            let position = &mut next[*slot];
            *slot = *position;
            *position += 1;
        }
        for i in 0..items.len() {
            while destinations[i] != i {
                let target = destinations[i];
                items.swap(i, target);
                destinations.swap(i, target);
            }
        }
    }
}

fn canonical_plugin_id(id: &str) -> &str {
    let id = id.trim();
    if id == SEC_DEFAULT_LEGACY { SEC_DEFAULT_PLUGIN } else { id }
}

fn managed_mcp_present() -> bool {
    crate::mcp::enterprise_config_path().exists()
}

fn organization() -> Option<String> {
    if cfg!(test) {
        return None;
    }
    static PLAN: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(crate::usage_credits::plan);
    (*PLAN).clone()
}

fn settings_docs() -> (Option<Value>, Option<Value>) {
    let (policy, user) = {
        let sources = SETTINGS_SOURCES.lock().unwrap_or_else(|error| error.into_inner());
        (
            sources.iter().rev().find(|(name, _)| name == "policySettings").map(|(_, doc)| doc.clone()),
            sources.iter().rev().find(|(name, _)| name == "userSettings").map(|(_, doc)| doc.clone()),
        )
    };
    (policy, user.or_else(user_settings_document))
}

fn user_settings_document() -> Option<Value> {
    let text = std::fs::read_to_string(config_dir().join("settings.json")).ok()?;
    serde_json::from_str(&text).ok()
}

pub(crate) fn plugin_order() -> PluginOrder {
    let (policy, user) = settings_docs();
    PluginOrder::from_docs(policy.as_ref(), user.as_ref()).seat()
}

pub fn sec_default_seated() -> bool {
    plugin_order().outermost
}

const TERMINAL_BUILTINS: [&str; 8] = [
    "cc-plugin-diff@builtin",
    "cc-plugin-promos@builtin",
    "cc-plugin-title-mark@builtin",
    "cc-plugin-terminal-progress@builtin",
    "cc-plugin-keep-awake@builtin",
    "cc-plugin-example-prompts@builtin",
    "cc-plugin-you-should-know@builtin",
    "cc-plugin-tips@builtin",
];

static INTERACTIVE_SESSION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_interactive_session(on: bool) {
    INTERACTIVE_SESSION.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn enabled_builtin_plugins() -> Vec<&'static str> {
    let mut enabled = launch_builtin_plugins();
    if INTERACTIVE_SESSION.load(std::sync::atomic::Ordering::Relaxed) {
        enabled.extend(TERMINAL_BUILTINS.into_iter().filter(|id| crate::commands::builtin_running(id)));
    }
    enabled
}

pub fn launch_builtin_plugins() -> Vec<&'static str> {
    let (policy, user) = settings_docs();
    let order = PluginOrder::from_docs(policy.as_ref(), user.as_ref()).seat();
    builtin_plugins(&order, user.as_ref(), analytics_disabled())
}

fn builtin_plugins(order: &PluginOrder, user: Option<&Value>, analytics_off: bool) -> Vec<&'static str> {
    let disabled = |name: &str| {
        user.and_then(|doc| doc.get("enabledPlugins"))
            .and_then(Value::as_object)
            .and_then(|table| table.get(name))
            .and_then(Value::as_bool)
            == Some(false)
    };
    BUILTIN_PLUGINS
        .iter()
        .copied()
        .filter(|name| {
            if *name == "cc-plugin-telemetry@builtin" && analytics_off {
                return false;
            }
            if *name == SEC_DEFAULT_PLUGIN {
                return order.outermost && order.sec_default_enabled();
            }
            !disabled(*name)
        })
        .collect()
}

pub(crate) fn telemetry_opt_out() -> Option<&'static str> {
    if essential_traffic_only() {
        Some("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
    } else if crate::env_registry::js_truthy("DISABLE_TELEMETRY") {
        Some("DISABLE_TELEMETRY")
    } else {
        env_truthy("DO_NOT_TRACK").then_some("DO_NOT_TRACK")
    }
}

// Dario does not send first-party analytics. Features that have a local
// alternative to flag evaluation use this default, without setting a process
// variable or changing what is inherited by tools.
pub(crate) const DEFAULT_TELEMETRY_OPT_OUT: &str = "DISABLE_TELEMETRY";

pub fn analytics_disabled() -> bool {
    telemetry_opt_out().is_some()
        || (crate::tips::provider() != "firstParty" && !env_truthy("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"))
        || env_truthy("CLAUDE_CODE_USE_GATEWAY")
        || crate::api::allowed_providers::gateway_required()
        || std::env::var("CLAUDE_CODE_CUSTOM_OAUTH_URL").is_ok_and(|url| !url.trim().is_empty())
}

pub fn skills_settings(cwd: &Path) -> serde_json::Map<String, Value> {
    skills_settings_shared(cwd).as_ref().clone()
}

pub fn skills_settings_shared(cwd: &Path) -> std::sync::Arc<serde_json::Map<String, Value>> {
    use std::sync::{Arc, Mutex};
    type Parses = [Option<Arc<Value>>; 3];
    static LAST: Mutex<Option<(Parses, Arc<serde_json::Map<String, Value>>)>> = Mutex::new(None);
    let parses: Parses = [
        config_dir().join("settings.json"),
        project_config_root().unwrap_or(cwd).join(".claude").join("settings.json"),
        local_settings_file(cwd),
    ]
    .map(|path| read_json_cached(&path));
    let same = |kept: &Parses| {
        kept.iter().zip(&parses).all(|(kept, now)| match (kept, now) {
            (Some(kept), Some(now)) => Arc::ptr_eq(kept, now),
            (None, None) => true,
            _ => false,
        })
    };
    if let Some((_, merged)) = LAST.lock().unwrap_or_else(|error| error.into_inner()).as_ref().filter(|(kept, _)| same(kept)) {
        return merged.clone();
    }
    let mut merged = serde_json::Map::new();
    for parse in parses.iter().flatten() {
        let Value::Object(map) = parse.as_ref() else {
            continue;
        };
        for (key, value) in map {
            if key == "skillOverrides" {
                if let (Some(Value::Object(existing)), Some(overrides)) = (merged.get_mut(key), value.as_object()) {
                    existing.extend(overrides.clone());
                    continue;
                }
            }
            merged.insert(key.clone(), value.clone());
        }
    }
    let merged = Arc::new(merged);
    *LAST.lock().unwrap_or_else(|error| error.into_inner()) = Some((parses, merged.clone()));
    merged
}

pub fn normalize_model(model: &str) -> String {
    match crate::model::family_alias(model) {
        Some(id) => id.to_string(),
        None => crate::model::canonical(model),
    }
}

pub fn max_output_tokens(model: &str) -> u32 {
    crate::model::output_limits(model).0
}

pub fn context_window(model: &str) -> u64 {
    let sized = crate::env_registry::env_int("CLAUDE_CODE_MAX_CONTEXT_TOKENS").filter(|value| *value > 0).map(|value| value as u64);
    if env_flag("DISABLE_COMPACT") == Some(true) {
        if let Some(tokens) = sized {
            return tokens;
        }
    }
    crate::quota_state::credits_held_window(uncapped_context_window(model, sized))
}

fn uncapped_context_window(model: &str, sized: Option<u64>) -> u64 {
    let disable_1m = crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_1M_CONTEXT");
    let served = crate::model::served::window(model);
    if !disable_1m && model.to_ascii_lowercase().contains("[1m]") {
        return served.unwrap_or(0).max(1_000_000);
    }
    if let Some(tokens) = served {
        return tokens;
    }
    if let Some(row) = crate::model::info(model) {
        return if disable_1m { row.context_window.min(200_000) } else { row.context_window };
    }
    match normalize_model(model).as_str() {
        "claude-3-opus" | "claude-3-sonnet" | "claude-3-haiku" => 200_000,
        _ => sized.unwrap_or(if disable_1m { 200_000 } else { 1_000_000 }),
    }
}

pub fn catalog_or_assumed_window(model: &str) -> u64 {
    crate::model::info(model).map_or_else(|| context_window(model), |row| row.context_window)
}

pub fn context_cap_warning(model: &str, betas: &[String]) -> Option<String> {
    const CAP: u64 = 200_000;
    const LONG_CONTEXT: &str = "context-1m-2025-08-07";
    if !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_1M_CONTEXT")
        || env_flag("DISABLE_COMPACT") == Some(true)
        || !crate::compact::auto_enabled()
    {
        return None;
    }
    let recognized = crate::model::recognized(model);
    if !recognized && model.starts_with("arn:") && model.contains(":application-inference-profile/") {
        return None;
    }
    let native = crate::model::info(model).map_or(0, |row| row.context_window);
    let beta = crate::agent::one_m_via_beta(model)
        && (betas.iter().any(|beta| beta == LONG_CONTEXT) || extra_anthropic_betas().iter().any(|beta| beta == LONG_CONTEXT));
    if recognized && native <= CAP && !beta {
        return None;
    }
    let model_max = context_window(model);
    let asked = std::env::var("CLAUDE_CODE_AUTO_COMPACT_WINDOW")
        .ok()
        .and_then(|raw| crate::localcmd::compact_window(raw.trim()))
        .or_else(|| crate::compact::settings_window(model));
    let (window, auto) = match asked {
        Some(tokens) => (model_max.min(tokens), false),
        None if recognized && native > CAP => (CAP, false),
        None if !recognized && !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_UNKNOWN_MODEL_WINDOW_ENFORCEMENT") => (model_max, false),
        None => (model_max, true),
    };
    if !auto && window <= CAP {
        return None;
    }
    let update = if recognized { String::new() } else { format!(" or update to a Claude Code version that recognizes {model}") };
    Some(format!(
        "CLAUDE_CODE_DISABLE_1M_CONTEXT is set, but the {}K limit isn't enforced for {model}, so this session can grow past it. To enforce it, set CLAUDE_CODE_AUTO_COMPACT_WINDOW={CAP} (or the autoCompactWindow setting){update}.",
        CAP / 1000
    ))
}

pub fn supports_total_tokens_reminder(model: &str) -> bool {
    crate::model::has_capability(model, "total_tokens_reminder") == Some(true)
}

pub fn has_claude_ai_account() -> bool {
    read_json_cached(&global_config_path()).is_some_and(|root| root.get("oauthAccount").is_some_and(Value::is_object))
}

fn remote_features() -> &'static std::sync::Mutex<Option<serde_json::Map<String, Value>>> {
    use std::sync::{Mutex, OnceLock};
    static FEATURES: OnceLock<Mutex<Option<serde_json::Map<String, Value>>>> = OnceLock::new();
    FEATURES.get_or_init(|| Mutex::new(None))
}

fn remote_feature(name: &str) -> Option<Value> {
    remote_features()
        .lock()
        .ok()
        .and_then(|payload| payload.as_ref().and_then(|map| map.get(name).cloned()))
}

fn has_remote_payload() -> bool {
    remote_features()
        .lock()
        .map(|payload| payload.is_some())
        .unwrap_or(false)
}

pub fn growthbook_feature(name: &str) -> Option<Value> {
    growthbook_read(name, growthbook_store::ReadOpts::default()).value
}

pub fn growthbook_served(name: &str) -> Option<Value> {
    let read = growthbook_read(name, growthbook_store::ReadOpts::default());
    matches!(read.source, growthbook_store::Source::Payload | growthbook_store::Source::Override)
        .then_some(read.value)
        .flatten()
}

pub fn growthbook_payload(name: &str) -> Option<Value> {
    let read = growthbook_read(name, growthbook_store::ReadOpts::default());
    matches!(read.source, growthbook_store::Source::Payload).then_some(read.value).flatten()
}

pub(crate) fn growthbook_fallback(name: &str) -> bool {
    growthbook_read(name, growthbook_store::ReadOpts::default()).source == growthbook_store::Source::Fallback
}

pub(crate) fn feature_store_expected() -> bool {
    !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_FEATURE_FLAGS")
        && !crate::env_registry::env_bool("DISABLE_GROWTHBOOK")
        && !analytics_disabled()
}

pub(crate) fn growthbook_read(name: &str, opts: growthbook_store::ReadOpts) -> growthbook_store::Read {
    use growthbook_store::{Read, Source};
    if let Some(value) = crate::env_registry::gb_override(name) {
        return Read { value: Some(value), source: Source::Override };
    }
    let disabled = Read { value: None, source: Source::Disabled };
    if crate::env_registry::env_bool("DISABLE_GROWTHBOOK")
        || crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_FEATURE_FLAGS")
    {
        return disabled;
    }
    let traffic_off = crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC");
    let disk_allowed = crate::env_registry::env_bool("CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF");
    if traffic_off && !disk_allowed {
        return disabled;
    }
    if !traffic_off && has_remote_payload() {
        return match remote_feature(name) {
            Some(value) => Read { value: Some(value).filter(|value| !value.is_null()), source: Source::Payload },
            None => Read { value: None, source: Source::Fallback },
        };
    }
    let root = global_root_shared();
    let has_plan = opts.ignores_copy_saved_without_plan && subscription_known();
    growthbook_store::disk_read(&root, name, opts, !traffic_off, has_plan)
}

fn subscription_known() -> bool {
    crate::oauth::load().is_some_and(|stored| stored.subscription_type.is_some())
}

const DEFAULT_FLAG_HOST: bool = true;

pub(crate) fn growthbook_safe_gate(name: &str, safe: bool) -> bool {
    growthbook_store::kill_switch_bool(&growthbook_read(name, Default::default()), safe, DEFAULT_FLAG_HOST)
}

pub(crate) fn growthbook_safe_one_of<'a>(name: &str, safe: &'a str, others: &[&'a str]) -> &'a str {
    growthbook_store::kill_switch_one_of(&growthbook_read(name, Default::default()), safe, others, DEFAULT_FLAG_HOST)
}

pub fn growthbook_pinned(name: &str) -> Option<Value> {
    growthbook_store::pinned(name, || growthbook_feature(name))
}

pub fn growthbook_peek_pinned(name: &str) -> Option<Value> {
    growthbook_store::peek_pinned(name, || growthbook_feature(name))
}

pub fn growthbook_enabled() -> bool {
    !crate::env_registry::env_bool("DISABLE_GROWTHBOOK")
        && !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_FEATURE_FLAGS")
        && !crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
}

pub fn growthbook_gate(name: &str) -> bool {
    if name == "tengu_kairos_push_notifications" {
        return !matches!(growthbook_feature(name), None | Some(Value::Bool(false)));
    }
    !matches!(growthbook_feature(name), Some(Value::Bool(false)))
}

pub fn accessible_partial_disk_cache() -> bool {
    crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
        && crate::env_registry::env_bool("CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF")
        && !crate::env_registry::env_bool("DISABLE_GROWTHBOOK")
        && !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_FEATURE_FLAGS")
        && growthbook_store::saved_flags(&global_root_shared()).is_some_and(Value::is_object)
}

pub fn monitor_gate() -> bool {
    true
}

pub fn extra_anthropic_betas() -> Vec<String> {
    if env_flag("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS").unwrap_or(false) {
        return Vec::new();
    }
    std::env::var("ANTHROPIC_BETAS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn side_chat_enabled() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_SIDE_CHAT")
}

pub fn wrap_up_enabled(prompt_suggestions: bool, cloud_origin: Option<&str>, suggestions_allowed: bool) -> bool {
    !crate::env_registry::env_bool("CLAUDE_CODE_CHILD_SESSION")
        && !crate::env_registry::env_bool("CLAUDECODE")
        && crate::env_registry::env_tri("CLAUDE_CODE_ENABLE_WRAP_UP").unwrap_or(
            prompt_suggestions && matches!(cloud_origin, Some("remote" | "remote_aibo" | "remote_desktop" | "remote_mobile")),
        )
        && suggestions_allowed
}

pub fn remote_recap_enabled() -> bool {
    crate::env_registry::env_tri("CLAUDE_CODE_ENABLE_REMOTE_RECAP")
        .unwrap_or_else(|| matches!(growthbook_feature("tengu_harbor_moth"), Some(Value::Bool(true))))
}

pub fn looking_glass_app(app_id: &str) -> bool {
    let id = app_id.to_ascii_lowercase();
    id.starts_with("com.anthropic.claude")
        && (id.contains(".artifact-app.")
            || crate::env_registry::env_tri("CLAUDE_CODE_LOOKING_GLASS")
                .unwrap_or_else(|| growthbook_gate("bot_protected_tengu_looking_glass")))
}

pub fn observer_subagent_fanout_enabled() -> bool {
    observer_agents_enabled()
        && !matches!(growthbook_feature("tengu_observer_subagent_fanout"), Some(Value::Bool(false)))
}

pub fn observer_origin_directions_enabled() -> bool {
    matches!(growthbook_feature("tengu_keen_umbrella"), Some(Value::Bool(true)))
}

pub fn lazy_worktree_pending() -> bool {
    std::env::var_os("CLAUDE_CODE_LAZY_WORKTREE").is_some()
}

pub fn thinking_resumption_override(squishy_pearl: bool) -> Option<bool> {
    match crate::env_registry::env_tri("CLAUDE_CODE_THINKING_RESUMPTION") {
        Some(true) if crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") && !squishy_pearl => Some(true),
        Some(true) => None,
        value => value,
    }
}

pub fn client_data_value(name: &str) -> Option<Value> {
    client_data_for(None)?.get(name).cloned()
}

pub fn share_bundle_enabled() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_SHARE_BUNDLE")
        || client_data_value("tengu_humming_wave").and_then(|value| value.as_bool()) == Some(true)
}

pub fn menu_kind_lanes_enabled() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_MENU_KIND_LANES")
        || matches!(growthbook_feature("tengu_mint_lanes"), Some(Value::Bool(true)))
}

pub fn observer_agents_enabled() -> bool {
    !crate::tools::background_tasks_disabled()
        && !env_truthy("CLAUDE_CODE_SIMPLE")
        && !crate::argv::args().skip(1).take_while(|arg| arg != "--").any(|arg| arg == "--bare")
        && env_truthy("CLAUDE_CODE_EXPERIMENTAL_OBSERVER_AGENTS")
        && !matches!(growthbook_feature("tengu_observer_agents_enabled"), Some(Value::Bool(false)))
}

pub fn mcp_large_output_files_enabled() -> bool {
    crate::env_registry::env_tri("ENABLE_MCP_LARGE_OUTPUT_FILES").unwrap_or(true)
}

pub fn brief_mode_stop_hook_disabled() -> bool {
    crate::env_registry::env_bool("DISABLE_BRIEF_MODE_STOP_HOOK")
}

pub fn append_subagent_prompt_enabled() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_APPEND_SUBAGENT_PROMPT")
}

pub fn use_anthropic_aws() -> bool {
    env_flag("CLAUDE_CODE_USE_ANTHROPIC_AWS").unwrap_or(false)
}

pub fn use_anthropic_google_cloud() -> bool {
    env_flag("CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD").unwrap_or(false)
}

pub fn use_mantle() -> bool {
    env_flag("CLAUDE_CODE_USE_MANTLE").unwrap_or(false)
}

pub fn use_gateway() -> bool {
    env_flag("CLAUDE_CODE_USE_GATEWAY").unwrap_or(false)
}

pub fn otel_signal_timeout_ms(signal: &str) -> Option<u64> {
    let specific = match signal {
        "logs" => "OTEL_EXPORTER_OTLP_LOGS_TIMEOUT",
        "metrics" => "OTEL_EXPORTER_OTLP_METRICS_TIMEOUT",
        "traces" => "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT",
        _ => return None,
    };
    std::env::var(specific)
        .ok()
        .or_else(|| std::env::var("OTEL_EXPORTER_OTLP_TIMEOUT").ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
}

pub fn payload_gate(name: &str) -> bool {
    if has_remote_payload() {
        return matches!(remote_feature(name), Some(Value::Bool(true)));
    }
    true
}

pub fn recorded_feature(name: &str) -> Option<bool> {
    if name == "tengu_chair_sermon" && crate::env_registry::env_bool("CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF")
        && crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
        && !crate::env_registry::env_bool("DISABLE_GROWTHBOOK")
        && !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_FEATURE_FLAGS")
    {
        return growthbook_feature(name).and_then(|value| value.as_bool());
    }
    if !growthbook_enabled() {
        return Some(false);
    }
    let value = if has_remote_payload() {
        remote_feature(name)
    } else {
        growthbook_store::disk_read(&global_root_shared(), name, Default::default(), true, false).value
    };
    value.map(|value| value == Value::Bool(true))
}

pub fn echo_wire_tool_inputs() -> bool {
    if let Some(flag) = crate::env_registry::env_tri("CLAUDE_CODE_HUMBLE_HAMMOCK") {
        return flag;
    }
    match growthbook_feature("tengu_humble_hammock") {
        Some(Value::Bool(value)) => value,
        _ => false,
    }
}

pub fn recorded_echo_wire_inputs() -> Option<bool> {
    if let Some(flag) = crate::env_registry::env_tri("CLAUDE_CODE_HUMBLE_HAMMOCK") {
        return Some(flag);
    }
    if !crate::env_registry::env_bool("DISABLE_GROWTHBOOK")
        && (!crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
            || crate::env_registry::env_bool("CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF"))
    {
        return growthbook_feature("tengu_humble_hammock")
            .map(|value| value.as_bool().unwrap_or(false));
    }
    Some(false)
}

pub(crate) fn saved_feature_flags(root: &Value) -> Option<&Value> {
    growthbook_store::saved_flags(root)
}

pub fn env_set(name: &str) -> bool {
    matches!(std::env::var(name), Ok(value) if !value.is_empty())
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|value| {
        matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
    })
}

pub fn essential_traffic_only() -> bool {
    crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
}

pub(crate) fn env_flag(name: &str) -> Option<bool> {
    crate::api::transport::tri_bool(name)
}

fn inline_tools_kill_switch() -> bool {
    !matches!(
        growthbook_feature("tengu_foamy_spring"),
        Some(Value::Bool(false))
    )
}

pub fn inline_tools_enabled() -> bool {
    if !inline_tools_kill_switch() || crate::env_registry::env_bool("CCR_SESSION_PROFILE") {
        return false;
    }
    if let Some(flag) = crate::env_registry::env_tri("CLAUDE_CODE_INLINE_TOOLS") {
        return flag;
    }
    !matches!(growthbook_feature("tengu_brisk_meadow"), None | Some(Value::Bool(false)))
}

static SESSION_ADVISOR: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

pub fn set_session_advisor_model(model: &str) {
    *SESSION_ADVISOR.lock() = Some(model.to_string());
}

pub fn advisor_model() -> Option<String> {
    if let Some(model) = SESSION_ADVISOR.lock().clone() {
        return Some(model).filter(|model| !model.is_empty());
    }
    let settings = skills_settings_shared(&std::env::current_dir().unwrap_or_default());
    if let Some(model) = settings.get("advisorModel").and_then(|v| v.as_str()) {
        let model = model.trim();
        if !model.is_empty() {
            return Some(model.to_string());
        }
    }
    None
}

pub fn advisor_tool_enabled() -> bool {
    if crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_ADVISOR_TOOL") {
        return false;
    }
    let provider = crate::tips::provider();
    let platform = matches!(provider, "anthropicAws" | "anthropicGoogleCloud");
    if !(provider == "firstParty" || platform) || crate::api::experimental_betas_off() {
        return false;
    }
    if crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_EXPERIMENTAL_ADVISOR_TOOL") {
        return true;
    }
    match growthbook_feature("tengu_sage_compass2") {
        Some(value) => value.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        None => platform,
    }
}

pub async fn refresh_growthbook(_session_id: &str, print: bool) {
    if crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") {
        return;
    }
    let fetched = crate::model_client_data::track_session_fetch(refresh_bootstrap(print)).await;
    if !bare_session() {
        migrations::move_org_fable_pick(fetched);
    }
}
pub fn has_growthbook_payload() -> bool {
    has_remote_payload()
}

pub fn growthbook_cache_empty() -> bool {
    !has_remote_payload()
        && growthbook_store::saved_flags(&global_root_shared())
            .and_then(|flags| flags.as_object().map(serde_json::Map::is_empty))
            .unwrap_or(true)
}

pub async fn ensure_growthbook_payload() {}

pub async fn refresh_growthbook_after_login(_session_id: &str) {}

#[cfg(test)]
fn growthbook_attributes(session_id: &str, print: bool) -> serde_json::Map<String, Value> {
    let mut attributes = serde_json::Map::new();
    let device_id = machine_id();
    attributes.insert("id".into(), Value::String(device_id.clone()));
    attributes.insert("sessionId".into(), Value::String(session_id.to_string()));
    attributes.insert("deviceID".into(), Value::String(device_id));
    attributes.insert("platform".into(), Value::String(host_platform()));
    if let Some(host) = non_default_api_host() {
        attributes.insert("apiBaseUrlHost".into(), Value::String(host));
    }
    let account = global_oauth_account();
    let signed_in = crate::oauth::load().is_some();
    let organization = organization_uuid(&account, signed_in);
    let account_uuid = account_uuid(&account, signed_in);
    if let Some(value) = &organization {
        attributes.insert("organizationUUID".into(), Value::String(value.clone()));
    }
    if let Some(value) = &account_uuid {
        attributes.insert("accountUUID".into(), Value::String(value.clone()));
    }
    attributes.insert("userType".into(), Value::String("external".into()));
    let stored = if signed_in { crate::oauth::load() } else { None };
    let subscription = stored.as_ref().and_then(|s| s.subscription_type.clone());
    let rate_limit_tier = stored.as_ref().and_then(|s| s.rate_limit_tier.clone());
    if let Some(value) = &subscription {
        attributes.insert("subscriptionType".into(), Value::String(value.clone()));
    }
    if let Some(value) = &rate_limit_tier {
        attributes.insert("rateLimitTier".into(), Value::String(value.clone()));
    }
    let same_identity = account.as_ref().is_some_and(|record| {
        account_uuid
            .as_deref()
            .is_none_or(|id| record.get("accountUuid").and_then(Value::as_str) == Some(id))
            && organization
                .as_deref()
                .is_none_or(|id| record.get("organizationUuid").and_then(Value::as_str) == Some(id))
    });
    if same_identity {
        if let Some(record) = account.as_ref() {
            if let Some(role) = record.get("organizationRole").and_then(Value::as_str) {
                attributes.insert("organizationRole".into(), Value::String(role.to_string()));
            }
            if let Some(ms) = record
                .get("subscriptionCreatedAt")
                .and_then(Value::as_str)
                .and_then(parse_iso_ms)
            {
                attributes.insert("subscriptionCreatedAt".into(), serde_json::json!(ms));
            }
            if subscription.is_some() {
                if let Some(ms) = read_json_cached(&global_config_path())
                    .and_then(|root| root.get("claudeCodeFirstTokenDate").cloned())
                    .and_then(|date| date.as_str().and_then(parse_iso_ms))
                {
                    attributes.insert("firstTokenTime".into(), serde_json::json!(ms));
                }
            }
        }
    }
    attributes.insert("appVersion".into(), Value::String(VERSION.to_string()));
    if env_truthy("GITHUB_ACTIONS") {
        let mut metadata = serde_json::Map::new();
        for (key, env) in [
            ("actor", "GITHUB_ACTOR"),
            ("actorId", "GITHUB_ACTOR_ID"),
            ("repository", "GITHUB_REPOSITORY"),
            ("repositoryId", "GITHUB_REPOSITORY_ID"),
            ("repositoryOwner", "GITHUB_REPOSITORY_OWNER"),
            ("repositoryOwnerId", "GITHUB_REPOSITORY_OWNER_ID"),
        ] {
            if let Ok(value) = std::env::var(env) {
                let value = value.trim();
                if !value.is_empty() {
                    metadata.insert(key.into(), Value::String(value.to_string()));
                }
            }
        }
        attributes.insert("githubActionsMetadata".into(), Value::Object(metadata));
    }
    if let Some(entrypoint) = entrypoint_attribute(print) {
        attributes.insert("entrypoint".into(), Value::String(entrypoint));
    }
    if std::env::var("CLAUDE_CODE_SESSION_ORIGIN").is_ok_and(|value| value.trim() == "claude_ai_chat") {
        attributes.insert("sessionOrigin".into(), Value::String("claude_ai_chat".into()));
    }
    if let Some(root) = read_json_cached(&global_config_path()) {
        let cwd = std::env::current_dir().unwrap_or_default();
        #[cfg(windows)]
        let cwd = crate::platform::canonicalize(&cwd).unwrap_or(cwd);
        if root
            .get("projects")
            .and_then(|projects| projects.get(project_config_key(&cwd)))
            .and_then(|entry| entry.get("hasUsedRemoteSession"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            attributes.insert("hasUsedRemoteSession".into(), Value::Bool(true));
        }
        if root.get("hasRemoteEnvironment").and_then(Value::as_bool) == Some(true) {
            attributes.insert("hasRemoteEnvironment".into(), Value::Bool(true));
        }
    }
    attributes
}

fn entrypoint_attribute(print: bool) -> Option<String> {
    const KNOWN: [&str; 27] = [
        "cli",
        "mcp",
        "sdk-cli",
        "sdk-ts",
        "sdk-py",
        "bench",
        "claude-vscode",
        "claude-code-github-action",
        "local-agent",
        "local_agent",
        "claude-desktop",
        "remote",
        "remote_baku",
        "remote_cowork",
        "remote_trigger",
        "remote_cowork_trigger",
        "remote_desktop",
        "remote_mobile",
        "remote_projects",
        "claude_in_slack",
        "claude-in-slack",
        "claude-in-teams",
        "claude-desktop-3p",
        "claude-security",
        "ssh-remote",
        "claude-coworker",
        "claude-coworker-terminal",
    ];
    let value = startup_entrypoint(print);
    KNOWN.contains(&value.as_str()).then_some(value)
}

pub(crate) fn startup_entrypoint(print: bool) -> String {
    match std::env::var("CLAUDE_CODE_ENTRYPOINT")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        Some(value) if value == "local_agent" => "local-agent".to_string(),
        Some(value) if value == "cli" && print => "sdk-cli".to_string(),
        Some(value) => value,
        None => {
            let args: Vec<String> = crate::argv::args().skip(1).collect();
            let mcp_serve = args
                .iter()
                .position(|arg| arg == "mcp")
                .is_some_and(|index| args.get(index + 1).map(String::as_str) == Some("serve"));
            if mcp_serve {
                "mcp".to_string()
            } else if env_truthy("CLAUDE_CODE_ACTION") {
                "claude-code-github-action".to_string()
            } else if print {
                "sdk-cli".to_string()
            } else {
                "cli".to_string()
            }
        }
    }
}

#[cfg(test)]
fn host_platform() -> String {
    match std::env::var("CLAUDE_CODE_HOST_PLATFORM").as_deref() {
        Ok("win32") => "win32".into(),
        Ok("darwin") => "darwin".into(),
        Ok("linux") => "linux".into(),
        _ => match std::env::consts::OS {
            "macos" => "darwin".into(),
            "windows" => "win32".into(),
            other => other.into(),
        },
    }
}

#[cfg(test)]
fn non_default_api_host() -> Option<String> {
    let url = reqwest::Url::parse(&std::env::var("ANTHROPIC_BASE_URL").ok()?).ok()?;
    let host = url.host_str()?;
    if host == "api.anthropic.com" && url.port().is_none() {
        return None;
    }
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

fn account_uuid(account: &Option<Value>, signed_in: bool) -> Option<String> {
    if signed_in {
        if let Some(id) = account
            .as_ref()
            .and_then(|record| record.get("accountUuid"))
            .and_then(Value::as_str)
        {
            return Some(id.to_string());
        }
    }
    std::env::var("CLAUDE_CODE_ACCOUNT_UUID")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn organization_uuid(account: &Option<Value>, signed_in: bool) -> Option<String> {
    if signed_in {
        if let Some(id) = crate::oauth::load().and_then(|stored| stored.organization_uuid) {
            return Some(id);
        }
        if let Some(id) = account
            .as_ref()
            .and_then(|record| record.get("organizationUuid"))
            .and_then(Value::as_str)
        {
            return Some(id.to_string());
        }
    }
    std::env::var("CLAUDE_CODE_ORGANIZATION_UUID")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn parse_iso_ms(value: &str) -> Option<i64> {
    if let Ok(fixed) = chrono::DateTime::parse_from_rfc3339(value) {
        return Some(fixed.timestamp_millis());
    }
    let naive = chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").ok()?;
    Some(naive.and_utc().timestamp_millis())
}

const BOOTSTRAP_BASE: &str = "https://api.anthropic.com";

enum BootstrapAuth {
    ApiKey(String),
    Bearer(String),
}

pub(crate) async fn refresh_bootstrap(print: bool) -> bool {
    let entrypoint = entrypoint_attribute(print);
    let model = bootstrap_model();
    match fetch_bootstrap_document(print, entrypoint.as_deref(), &model).await {
        Some(payload) => apply_bootstrap_payload(&payload, entrypoint.as_deref(), &model),
        None => false,
    }
}

fn bootstrap_base() -> String {
    #[cfg(test)]
    if let Some(base) = BOOTSTRAP_BASE_FOR_TEST.lock().unwrap_or_else(|error| error.into_inner()).clone() {
        return base;
    }
    BOOTSTRAP_BASE.to_string()
}

#[cfg(test)]
pub(crate) static BOOTSTRAP_BASE_FOR_TEST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

async fn fetch_bootstrap_document(print: bool, entrypoint: Option<&str>, model: &str) -> Option<Value> {
    if crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") {
        return None;
    }
    let client = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_millis(5000))
        .build()
        .ok()?;
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(entrypoint) = entrypoint {
        query.push(("entrypoint", entrypoint));
    }
    query.push(("model", model));
    let request = |base: &str| {
        client
            .get(format!("{}/api/claude_cli/bootstrap", base.trim_end_matches('/')))
            .header("accept", "application/json, text/plain, */*")
            .header("accept-encoding", "gzip, compress, deflate, br")
            .header("connection", "close")
            .header("content-type", "application/json")
            .header("user-agent", format!("claude-code/{VERSION}"))
            .query(&query)
    };
    if crate::tips::provider() == "firstParty" && crate::wif::active(false).is_some() && !bootstrap_api_key() {
        let session_entrypoint = if print { "sdk-cli".to_string() } else { crate::wif::session_entrypoint() };
        let base = crate::wif::credential_base();
        if let Some(headers) = crate::wif::endpoint_headers(&client, &session_entrypoint, false, &base).await {
            let fetched = match headers {
                Err(_) => Err("bp".to_string()),
                Ok(headers) => {
                    let request = headers.into_iter().fold(request(&base), |request, (name, value)| request.header(name, value));
                    match request.send().await {
                        Err(error) => Err(if error.is_timeout() { "ECONNABORTED" } else { "ECONNREFUSED" }.to_string()),
                        Ok(response) if !response.status().is_success() => Err(response.status().as_u16().to_string()),
                        Ok(response) => response.json::<Value>().await.map_err(|_| "SyntaxError".to_string()),
                    }
                }
            };
            return match fetched {
                Ok(payload) => Some(payload),
                Err(reason) => {
                    crate::skills::debug_log_line(&format!("[Bootstrap] WIF fetch failed: {reason}"));
                    None
                }
            };
        }
    }
    if !first_party_provider() {
        return None;
    }
    let mut request = request(&bootstrap_base());
    match bootstrap_auth()? {
        BootstrapAuth::ApiKey(key) => request = request.header("x-api-key", key),
        BootstrapAuth::Bearer(token) => {
            request = request
                .header("authorization", format!("Bearer {token}"))
                .header("anthropic-beta", "oauth-2025-04-20");
        }
    }
    let response = request.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.json::<Value>().await.ok()
}

fn client_data_model(model: Option<&str>) -> String {
    // The session's bootstrap named its model once, at start-up; reads (one
    // per effort lookup) reuse that name rather than reloading settings.
    static SESSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(bootstrap_model);
    let session = SESSION.clone();
    let Some(model) = model.map(str::trim).filter(|model| !model.is_empty()) else {
        return session;
    };
    let bare = |id: &str| {
        let lower = id.to_ascii_lowercase();
        lower.replace("[1m]", "").replace("[2m]", "")
    };
    let resolved = resolve_requested_model(model);
    let plan = crate::plan_model::resolve_with(crate::plan_model::setting().as_deref(), crate::permissions::Mode::Plan, &session, false);
    if model == session || bare(&resolved) == bare(&session) || bare(&resolved) == bare(&plan) {
        session
    } else {
        resolved
    }
}

pub(crate) fn client_data_key(model: Option<&str>) -> String {
    let model = client_data_model(model);
    let root = global_root_shared();
    let organization = root.get("oauthAccount").and_then(|account| account.get("organizationUuid")).and_then(Value::as_str);
    bootstrap_slot_key(entrypoint_attribute(!crate::transcript::interactive()).as_deref(), &model, organization)
}

fn client_data_slot(root: &Value, key: &str) -> Option<Value> {
    root.get("clientDataCacheSlots")?
        .get(key)
        .filter(|slot| slot.get("data").is_some() && slot.get("at").is_some_and(Value::is_number))
        .cloned()
}

const CLIENT_DATA_SLOT_FRESH_MS: f64 = 86_400_000.0;

pub(crate) fn client_data_slot_state(key: &str) -> (bool, bool) {
    let Some(slot) = client_data_slot(&global_root_shared(), key) else {
        return (false, false);
    };
    let at = slot.get("at").and_then(Value::as_f64).unwrap_or(0.0);
    (true, chrono::Utc::now().timestamp_millis() as f64 - at <= CLIENT_DATA_SLOT_FRESH_MS)
}

fn reads_client_data() -> bool {
    match crate::tips::provider() {
        "firstParty" => true,
        "anthropicAws" => std::env::var_os("ANTHROPIC_AWS_BASE_URL").is_none(),
        _ => false,
    }
}

pub fn client_data_for(model: Option<&str>) -> Option<Value> {
    if !reads_client_data() {
        return None;
    }
    let root = global_root_shared();
    let key = client_data_key(model);
    if root.get("clientDataCacheSlots").and_then(Value::as_object).is_some_and(|slots| slots.contains_key(&key)) {
        return client_data_slot(&root, &key).and_then(|slot| slot.get("data").cloned()).filter(|data| !data.is_null());
    }
    if model.is_some() && key != client_data_key(None) {
        return None;
    }
    root.get("clientDataCache").filter(|data| data.is_object()).cloned()
}

pub(crate) async fn fetch_client_data_entry(model: &str) -> bool {
    if crate::tips::provider() != "firstParty" {
        return false;
    }
    let print = !crate::transcript::interactive();
    let model = client_data_model(Some(model));
    let entrypoint = entrypoint_attribute(print);
    let Some(payload) = fetch_bootstrap_document(print, entrypoint.as_deref(), &model).await else {
        return false;
    };
    write_client_data_slot(&payload, entrypoint.as_deref(), &model)
}

fn write_client_data_slot(payload: &Value, entrypoint: Option<&str>, model: &str) -> bool {
    let Some(response) = payload.as_object() else {
        return false;
    };
    if response.get("oauth_account").is_some_and(|account| !account.is_null() && !account.is_object()) {
        return false;
    }
    let path = global_config_path();
    let Ok(_lock) = lock_global(&path) else { return false };
    let Ok(mut root) = read_global_for_update(&path) else { return false };
    let Some(object) = root.as_object_mut() else {
        return false;
    };
    let account = merge_bootstrap_account(object.get("oauthAccount"), response.get("oauth_account"));
    let organization = account.as_ref().and_then(|account| account.get("organizationUuid")).and_then(Value::as_str);
    let key = bootstrap_slot_key(entrypoint, model, organization);
    let now = chrono::Utc::now().timestamp_millis();
    let fresh = object
        .get("clientDataCacheSlots")
        .and_then(|slots| slots.get(&key))
        .filter(|slot| slot.get("data").is_some())
        .and_then(|slot| slot.get("at"))
        .and_then(Value::as_f64)
        .is_some_and(|at| now as f64 - at <= CLIENT_DATA_SLOT_FRESH_MS);
    if fresh {
        return true;
    }
    let slot = serde_json::json!({
        "data": response.get("client_data").cloned().unwrap_or(Value::Null),
        "at": now,
        "entrypoint": entrypoint,
        "model": model,
        "org": organization,
    });
    let slots = merge_bootstrap_slots(object.get("clientDataCacheSlots"), &key, slot);
    object.insert("clientDataCacheSlots".into(), slots);
    write_global_locked(&path, &root).is_ok()
}

fn bootstrap_api_key() -> bool {
    std::env::var("ANTHROPIC_API_KEY").is_ok_and(|key| !key.trim().is_empty())
        || load_settings(&std::env::current_dir().unwrap_or_default(), None, None, false).merged.api_key_helper.is_some()
        || crate::oauth::stored_api_key().is_some()
}

fn first_party_provider() -> bool {
    !env_set("CLAUDE_CODE_USE_BEDROCK")
        && !env_set("CLAUDE_CODE_USE_VERTEX")
        && !env_set("CLAUDE_CODE_USE_FOUNDRY")
        && std::env::var("ANTHROPIC_BASE_URL")
            .ok()
            .filter(|url| !url.trim().is_empty())
            .is_none_or(|url| {
                reqwest::Url::parse(&url).ok().is_some_and(|url| {
                    url.host_str() == Some("api.anthropic.com") && url.port().is_none()
                })
            })
}

fn bootstrap_auth() -> Option<BootstrapAuth> {
    if let Ok(key) = std::env::var("ANTHROPIC_API_KEY") {
        let key = key.trim();
        if !key.is_empty() {
            return Some(BootstrapAuth::ApiKey(key.to_string()));
        }
    }
    if let Ok(token) = std::env::var("ANTHROPIC_AUTH_TOKEN") {
        let token = token.trim();
        if !token.is_empty() {
            return Some(BootstrapAuth::Bearer(token.to_string()));
        }
    }
    let settings = load_settings(&std::env::current_dir().unwrap_or_default(), None, None, false);
    if let Some(helper) = settings.merged.api_key_helper.filter(|helper| !crate::helper_trust::refused("apiKeyHelper", helper)) {
        if let Ok(output) = crate::platform::shell::node_shell(&helper).output()
        {
            if output.status.success() {
                let key = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !key.is_empty() {
                    return Some(BootstrapAuth::ApiKey(key));
                }
            }
        }
    }
    if let Ok(token) = std::env::var("CLAUDE_CODE_OAUTH_TOKEN") {
        let token = token.trim();
        if !token.is_empty() {
            return Some(BootstrapAuth::Bearer(token.to_string()));
        }
    }
    crate::oauth::load().map(|stored| BootstrapAuth::Bearer(stored.access_token))
}

fn bootstrap_model() -> String {
    let requested = cli_model_argument()
        .or_else(|| std::env::var("ANTHROPIC_MODEL").ok())
        .or_else(|| {
            load_settings(&std::env::current_dir().unwrap_or_default(), None, None, false)
                .merged
                .model
        })
        .filter(|value| !value.trim().is_empty());
    match requested {
        Some(requested) => resolve_requested_model(&requested),
        None => crate::agent::default_model(),
    }
}

fn cli_model_argument() -> Option<String> {
    let mut args = crate::argv::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--model" {
            return args.next().filter(|value| !value.is_empty());
        }
        if let Some(value) = arg.strip_prefix("--model=") {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn resolve_requested_model(requested: &str) -> String {
    let trimmed = requested.trim();
    let (base, one_m) = match trimmed.strip_suffix("[1m]") {
        Some(base) => (base, true),
        None => (trimmed, false),
    };
    let resolved = match crate::agent::family_default(base) {
        Some(value) => value,
        None => crate::agent::resolve_model_alias(base),
    };
    if one_m && !resolved.contains('[') {
        format!("{resolved}[1m]")
    } else {
        resolved
    }
}

fn apply_bootstrap_payload(payload: &Value, entrypoint: Option<&str>, model: &str) -> bool {
    let Some(response) = payload.as_object() else {
        return false;
    };
    for key in ["additional_model_options", "model_access"] {
        if let Some(value) = response.get(key) {
            if !value.is_null() && !value.is_array() {
                return false;
            }
        }
    }
    for key in [
        "additional_model_costs",
        "org_model_default",
        "oauth_account",
    ] {
        if let Some(value) = response.get(key) {
            if !value.is_null() && !value.is_object() {
                return false;
            }
        }
    }
    if let Some(value) = response.get("narrowed") {
        if !value.is_null() && !value.is_boolean() {
            return false;
        }
    }
    let narrowed = response
        .get("narrowed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let path = global_config_path();
    let Ok(_lock) = lock_global(&path) else { return false };
    let Ok(mut root) = read_global_for_update(&path) else { return false };
    let Some(object) = root.as_object_mut() else {
        return false;
    };
    let now = chrono::Utc::now().timestamp_millis();
    let options_given = response
        .get("additional_model_options")
        .filter(|value| !value.is_null());
    let costs_given = response
        .get("additional_model_costs")
        .filter(|value| !value.is_null());
    let access_given = response.get("model_access").filter(|value| !value.is_null());
    let org_given = response
        .get("org_model_default")
        .filter(|value| !value.is_null());
    let auto_given = response
        .get("auto_compact_windows")
        .filter(|value| !value.is_null());
    let null = Value::Null;
    let keep_options = narrowed && options_given.is_none();
    let keep_costs = narrowed && costs_given.is_none();
    let keep_access = narrowed && access_given.is_none();
    let keep_org = narrowed && org_given.is_none();
    let auto_kept = narrowed && auto_given.is_none();
    let options = if keep_options {
        object
            .get("additionalModelOptionsCache")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]))
    } else {
        bootstrap_model_options(options_given.unwrap_or(&null))
    };
    let costs = if keep_costs {
        object
            .get("additionalModelCostsCache")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}))
    } else {
        bootstrap_model_costs(costs_given.unwrap_or(&null))
    };
    let access = if keep_access {
        object
            .get("modelAccessCache")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]))
    } else {
        bootstrap_model_access(access_given.unwrap_or(&null))
    };
    let account = merge_bootstrap_account(
        object.get("oauthAccount"),
        response.get("oauth_account"),
    );
    let organization = account
        .as_ref()
        .and_then(|account| account.get("organizationUuid"))
        .and_then(Value::as_str);
    let org_default = if keep_org {
        object
            .get("orgModelDefaultCache")
            .cloned()
            .unwrap_or(Value::Null)
    } else {
        bootstrap_org_default(org_given.unwrap_or(&null), organization)
    };
    let auto_compact = if auto_kept {
        object
            .get("autoCompactWindowsCache")
            .cloned()
            .unwrap_or(Value::Null)
    } else {
        auto_given.cloned().unwrap_or(Value::Null)
    };
    let slot_key = bootstrap_slot_key(entrypoint, model, organization);
    let client_data = response.get("client_data").cloned().unwrap_or(Value::Null);
    let held = object
        .get("clientDataCacheSlots")
        .and_then(|slots| slots.get(&slot_key))
        .filter(|slot| slot.get("data").is_some() && slot.get("at").is_some_and(Value::is_number));
    let slot_fresh = held.is_some_and(|slot| {
        slot.get("at").and_then(Value::as_f64).is_some_and(|at| (now as f64) - at <= 86_400_000.0)
            && slot.get("data").unwrap_or(&Value::Null) == &client_data
    });
    let same = |key: &str, empty: Value, value: &Value| object.get(key).cloned().unwrap_or(empty) == *value;
    let options_same = keep_options
        || (object.get("additionalModelOptionsCache").is_some_and(Value::is_array)
            && object.get("additionalModelOptionsAnsweredAt").is_some_and(Value::is_number)
            && object.get("additionalModelOptionsCache") == Some(&options));
    let account_same = account.as_ref().is_none_or(|account| object.get("oauthAccount") == Some(account));
    if slot_fresh
        && options_same
        && same("additionalModelCostsCache", serde_json::json!({}), &costs)
        && same("modelAccessCache", serde_json::json!([]), &access)
        && same("orgModelDefaultCache", Value::Null, &org_default)
        && same("autoCompactWindowsCache", Value::Null, &auto_compact)
        && account_same
    {
        crate::skills::debug_log_line("[Bootstrap] Cache unchanged, skipping write");
        return true;
    }
    crate::skills::debug_log_line("[Bootstrap] Cache updated, persisting to disk");
    let slot = serde_json::json!({
        "data": client_data,
        "at": now,
        "entrypoint": entrypoint,
        "model": model,
        "org": organization,
    });
    let slots = merge_bootstrap_slots(object.get("clientDataCacheSlots"), &slot_key, slot);
    object.insert("clientDataCacheSlots".into(), slots);
    if !keep_options {
        object.insert("additionalModelOptionsCache".into(), options);
        object.insert("additionalModelOptionsAnsweredAt".into(), serde_json::json!(now));
    }
    if !keep_costs {
        object.insert("additionalModelCostsCache".into(), costs);
    }
    if !keep_access {
        object.insert("modelAccessCache".into(), access);
    }
    if !keep_org {
        object.insert("orgModelDefaultCache".into(), org_default);
    }
    object.insert("autoCompactWindowsCache".into(), auto_compact);
    if let Some(account) = account {
        object.insert("oauthAccount".into(), account);
    }
    write_global_locked(&path, &root).is_ok()
}

fn bootstrap_slot_key(entrypoint: Option<&str>, model: &str, organization: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let key = serde_json::json!([entrypoint, model, VERSION, organization]).to_string();
    let digest = Sha256::digest(key.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("bi1-{}", &hex[..16])
}

fn merge_bootstrap_slots(existing: Option<&Value>, key: &str, slot: Value) -> Value {
    let mut kept: Vec<(String, Value)> = existing
        .and_then(Value::as_object)
        .map(|slots| {
            slots
                .iter()
                .filter(|(name, value)| {
                    name.as_str() != key
                        && name.starts_with("bi1-")
                        && value.get("data").is_some()
                        && value.get("at").is_some_and(Value::is_number)
                })
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect()
        })
        .unwrap_or_default();
    kept.sort_by(|(_, left), (_, right)| {
        let at = |value: &Value| value.get("at").and_then(Value::as_f64).unwrap_or(0.0);
        at(right)
            .partial_cmp(&at(left))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    kept.truncate(11);
    let mut slots = serde_json::Map::new();
    slots.insert(key.to_string(), slot);
    for (name, value) in kept {
        slots.insert(name, value);
    }
    Value::Object(slots)
}

fn bootstrap_model_options(value: &Value) -> Value {
    let Some(options) = value.as_array() else {
        return serde_json::json!([]);
    };
    let items = options
        .iter()
        .filter_map(|entry| {
            let entry = entry.as_object()?;
            let model = entry.get("model").and_then(Value::as_str)?;
            let name = entry.get("name").and_then(Value::as_str)?;
            let description = entry.get("description").and_then(Value::as_str);
            let disabled = entry.get("disabled_reason").and_then(Value::as_str);
            let mut out = serde_json::Map::new();
            out.insert("value".into(), serde_json::json!(model));
            out.insert(
                "label".into(),
                serde_json::json!(if disabled.is_some() {
                    format!("{name} (disabled)")
                } else {
                    name.to_string()
                }),
            );
            let description = match (disabled, description) {
                (Some(reason), Some(text)) => Some(format!("{text} · {reason}")),
                (Some(reason), None) => Some(reason.to_string()),
                (None, text) => text.map(str::to_string),
            };
            if let Some(description) = description {
                out.insert("description".into(), serde_json::json!(description));
            }
            if disabled.is_some() {
                out.insert("disabled".into(), serde_json::json!(true));
            }
            Some(Value::Object(out))
        })
        .collect();
    Value::Array(items)
}

fn bootstrap_model_costs(value: &Value) -> Value {
    let Some(costs) = value.as_object() else {
        return serde_json::json!({});
    };
    let number = |name: &str| costs.get(name).and_then(Value::as_f64);
    let mut out = serde_json::Map::new();
    for (wire, camel) in [
        ("input_tokens", "inputTokens"),
        ("output_tokens", "outputTokens"),
        ("prompt_cache_write_tokens", "promptCacheWriteTokens"),
        ("prompt_cache_read_tokens", "promptCacheReadTokens"),
    ] {
        if let Some(value) = number(wire) {
            out.insert(camel.into(), serde_json::json!(value));
        }
    }
    if let Some(value) = number("prompt_cache_write_1h_tokens") {
        out.insert("promptCacheWrite1hTokens".into(), serde_json::json!(value));
    }
    out.insert(
        "webSearchRequests".into(),
        serde_json::json!(number("web_search_requests").unwrap_or(0.01)),
    );
    Value::Object(out)
}

fn bootstrap_model_access(value: &Value) -> Value {
    let Some(access) = value.as_array() else {
        return serde_json::json!([]);
    };
    let items = access
        .iter()
        .filter_map(|entry| {
            let entry = entry.as_object()?;
            let api_name = entry.get("api_name").and_then(Value::as_str)?;
            let entitled = entry.get("entitled").and_then(Value::as_bool)?;
            let mut out = serde_json::Map::new();
            out.insert("apiName".into(), serde_json::json!(api_name));
            out.insert("entitled".into(), serde_json::json!(entitled));
            if let Some(effort) = entry.get("max_effort_level").and_then(Value::as_str) {
                out.insert("maxEffortLevel".into(), serde_json::json!(effort));
            }
            Some(Value::Object(out))
        })
        .collect();
    Value::Array(items)
}

fn bootstrap_org_default(value: &Value, organization: Option<&str>) -> Value {
    let Some(default) = value.as_object() else {
        return Value::Null;
    };
    let mut out = serde_json::Map::new();
    for key in ["name", "updated_at", "data_source", "override_user_selection", "default_effort_level", "override_user_effort"] {
        if let Some(value) = default.get(key) {
            out.insert(key.into(), value.clone());
        }
    }
    if let Some(organization) = organization {
        out.insert("orgUuid".into(), serde_json::json!(organization));
    }
    Value::Object(out)
}

fn merge_bootstrap_account(existing: Option<&Value>, incoming: Option<&Value>) -> Option<Value> {
    let (Some(existing), Some(incoming)) = (existing, incoming.and_then(Value::as_object)) else {
        return existing.cloned();
    };
    if let Some(uuid) = incoming.get("account_uuid").and_then(Value::as_str) {
        if existing.get("accountUuid").and_then(Value::as_str) != Some(uuid) {
            return Some(existing.clone());
        }
    }
    let Some(mut merged) = existing.as_object().cloned() else {
        return Some(existing.clone());
    };
    for (wire, camel) in [
        ("organization_type", "organizationType"),
        ("organization_rate_limit_tier", "organizationRateLimitTier"),
        ("user_rate_limit_tier", "userRateLimitTier"),
        ("seat_tier", "seatTier"),
    ] {
        merged.insert(camel.into(), incoming.get(wire).cloned().unwrap_or(Value::Null));
    }
    for (wire, camel) in [
        ("account_email", "emailAddress"),
        ("organization_uuid", "organizationUuid"),
        ("organization_name", "organizationName"),
    ] {
        if let Some(value) = incoming.get(wire).filter(|value| !value.is_null()) {
            merged.insert(camel.into(), value.clone());
        }
    }
    Some(Value::Object(merged))
}

pub fn account_email() -> Option<String> {
    // A first-party account only: an API key, a token from `apiKeyHelper`, or
    // no credentials at all leaves the email out of the session context.
    if crate::oauth::load().is_none() && !crate::config::env_key_approved() {
        return None;
    }
    read_json_cached(&global_config_path())?
        .get("oauthAccount")?
        .get("emailAddress")?
        .as_str()
        .map(str::to_string)
}

pub fn config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CLAUDE_CONFIG_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".dario")
}

pub fn global_config_path() -> PathBuf {
    config_dir().join(".claude.json")
}

pub fn user_agent() -> String {
    format!("claude-cli/{} (external, cli)", VERSION)
}

pub fn global_oauth_account() -> Option<serde_json::Value> {
    let root = read_json_cached(&global_config_path())?;
    root.get("oauthAccount").filter(|v| v.is_object()).cloned()
}

fn fresh_hex_id() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn valid_user_id(value: &Value) -> bool {
    value.as_str().is_some_and(|id| {
        id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn seeded_user_id(plugin_usage: bool) -> Option<String> {
    let path = global_config_path();
    let root = read_json_cached(&path)?;
    let object = root.as_object()?;
    let ready = object.contains_key("firstStartTime")
        && object.contains_key("machineID")
        && object.get("migrationVersion").and_then(Value::as_u64) == Some(migrations::MIGRATION_VERSION)
        && (!plugin_usage || object.contains_key("pluginUsage"));
    let id = object.get("userID").filter(|value| ready && valid_user_id(value))?.as_str()?.to_owned();
    // The locked path refuses a symlinked global config.
    std::fs::symlink_metadata(&path).is_ok_and(|meta| !meta.file_type().is_symlink()).then_some(id)
}

pub fn machine_id() -> String {
    if let Some(id) = seeded_user_id(false) {
        return id;
    }
    coalesced(|| {
        init_global_config();
        let mut id = None;
        let _ = transact_global(|root| {
            let object = root.as_object_mut().expect("global config is an object");
            let value = match object.get("userID").filter(|value| valid_user_id(value)) {
                Some(value) => value.as_str().expect("validated user ID").to_string(),
                None => {
                    let value = fresh_hex_id();
                    object.insert("userID".into(), serde_json::json!(value));
                    value
                }
            };
            id = Some(value);
            Ok(())
        });
        id.unwrap_or_else(fresh_hex_id)
    })
}

pub fn ensure_user_id() {
    update_global(|object| {
        if !object.get("userID").is_some_and(valid_user_id) {
            object.insert("userID".into(), serde_json::json!(fresh_hex_id()));
        }
    });
}

pub fn seed_feature_cache() -> String {
    if let Some(id) = seeded_user_id(true) {
        return id;
    }
    coalesced(|| {
        let id = machine_id();
        update_global(|object| {
            if !object.contains_key("pluginUsage") {
                let now_ms = chrono::Utc::now().timestamp_millis();
                // The record names the startup count at the time, which is zero on
                // a profile's first launch.
                let startups = object.get("numStartups").and_then(Value::as_u64).unwrap_or(0);
                let plugin = |name: &str| {
                    (
                        name.to_string(),
                        serde_json::json!({
                            "usageCount": 0, "lastUsedAt": now_ms, "lastUsedNumStartups": startups
                        }),
                    )
                };
                let usage: serde_json::Map<String, serde_json::Value> = launch_builtin_plugins()
                    .into_iter()
                    .map(plugin)
                    .collect();
                object.insert("pluginUsage".into(), serde_json::Value::Object(usage));
            }
        });
        id
    })
}

pub fn record_interactive_plugin_usage() {
    const DIFF: &str = "cc-plugin-diff@builtin";
    let entrypoint = std::env::var("CLAUDE_CODE_ENTRYPOINT").unwrap_or_default();
    if entrypoint == "local-agent" || entrypoint.starts_with("remote") {
        return;
    }
    let disabled = read_config_root()
        .get("enabledPlugins")
        .and_then(|plugins| plugins.get(DIFF))
        .and_then(Value::as_bool)
        == Some(false);
    if disabled {
        return;
    }
    update_global(|object| {
        let startups = object.get("numStartups").and_then(Value::as_u64).unwrap_or(0);
        let usage = object
            .entry("pluginUsage")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(usage) = usage.as_object_mut() {
            if !usage.contains_key(DIFF) {
                usage.insert(
                    DIFF.into(),
                    serde_json::json!({
                        "usageCount": 0,
                        "lastUsedAt": chrono::Utc::now().timestamp_millis(),
                        "lastUsedNumStartups": startups
                    }),
                );
            }
        }
    });
}

struct GlobalLock {
    path: PathBuf,
    _file: std::fs::File,
    _turn: Option<std::sync::MutexGuard<'static, ()>>,
}

impl Drop for GlobalLock {
    fn drop(&mut self) {
        // Unlinked while still locked: a writer that opened the old file
        // finds the name gone once it gets the lock, and starts over.
        let _ = std::fs::remove_file(&self.path);
        if self._turn.is_some() {
            HOLDS_GLOBAL_TURN.with(|holds| holds.set(false));
        }
    }
}

static GLOBAL_TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

thread_local! {
    static HOLDS_GLOBAL_TURN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

const CONFIG_LOCK_RETRY_DELAYS_MS: [u64; 6] = [200, 400, 800, 1600, 3200, 4000];
const CONFIG_LOCK_BOOT_SAVE_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_millis(1500);
const CONFIG_BOOT_PHASE: std::time::Duration = std::time::Duration::from_secs(30);
const CONFIG_READ_RETRY_DELAYS_MS: [u64; 3] = [50, 150, 450];

static CONFIG_BOOT_PHASE_CLOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn mark_config_boot_phase_complete() {
    CONFIG_BOOT_PHASE_CLOSED.store(true, std::sync::atomic::Ordering::Relaxed);
}

fn config_boot_phase_open() -> bool {
    !CONFIG_BOOT_PHASE_CLOSED.load(std::sync::atomic::Ordering::Relaxed) && crate::tui::process_started().elapsed() < CONFIG_BOOT_PHASE
}

#[derive(Debug)]
pub(crate) struct ConfigLockContended;

impl std::fmt::Display for ConfigLockContended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("config lock still held by a live process after retries")
    }
}

impl std::error::Error for ConfigLockContended {}

fn config_write_skipped(caller: &str, reenqueued: bool) {
    let tail = if reenqueued { " and re-enqueueing it through the locked path" } else { "" };
    crate::skills::debug_log_at(
        "ERROR",
        &format!("Config lock still held by a live process after retries; skipping the unlocked fallback write ({caller}) to avoid clobbering the lock holder{tail}. See gh-73364."),
    );
}

fn wait_for_lock(file: &std::fs::File) -> std::io::Result<bool> {
    let started = std::time::Instant::now();
    let budget = config_boot_phase_open().then_some(CONFIG_LOCK_BOOT_SAVE_RETRY_BUDGET);
    let mut delays = CONFIG_LOCK_RETRY_DELAYS_MS.iter();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
        let Some(delay) = delays.next() else { return Ok(false) };
        let mut wait = std::time::Duration::from_millis(*delay);
        if let Some(budget) = budget {
            let left = budget.saturating_sub(started.elapsed());
            if left.is_zero() {
                return Ok(false);
            }
            wait = wait.min(left);
        }
        std::thread::sleep(wait);
    }
}

// Only the Unix inode check retries the loop; elsewhere its first pass returns.
#[cfg_attr(not(unix), allow(clippy::never_loop))]
fn lock_global(path: &Path) -> Result<GlobalLock> {
    // A lock asked for inside this thread's run of saves (a reader the run
    // reached that saves on its own) ends the run first: its saves are
    // written and its lock let go, so this one is not kept waiting on it.
    finish_global_batch();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let lock_path = parent.join(".claude-rust.json.lock");
    let turn = (!HOLDS_GLOBAL_TURN.with(std::cell::Cell::get)).then(|| GLOBAL_TURN.lock().unwrap_or_else(|error| error.into_inner()));
    loop {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use crate::platform::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&lock_path)?;
        if !wait_for_lock(&file)? {
            return Err(anyhow::Error::new(ConfigLockContended));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let held = file.metadata()?;
            match std::fs::symlink_metadata(&lock_path) {
                Ok(current) if current.dev() == held.dev() && current.ino() == held.ino() => {}
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
        }
        if turn.is_some() {
            HOLDS_GLOBAL_TURN.with(|holds| holds.set(true));
        }
        return Ok(GlobalLock { path: lock_path, _file: file, _turn: turn });
    }
}

fn reject_global_symlink(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            anyhow::bail!("refusing to replace symlinked global config: {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn read_global_for_update(path: &Path) -> Result<Value> {
    match read_global_text(path)? {
        Some(text) => global_root_for_update(&text, crate::config_guard::host_owned_folder()),
        None => Ok(serde_json::json!({})),
    }
}

// An online-only file can have a directory entry while opening its data
// returns NotFound. Never treat that as permission to create an empty config.
#[cfg(any(windows, test))]
fn missing_global(path: &Path, error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        && std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

fn read_global_text(path: &Path) -> Result<Option<String>> {
    reject_global_symlink(path)?;
    let mut retries = CONFIG_READ_RETRY_DELAYS_MS.iter();
    loop {
        match std::fs::read_to_string(path) {
            Ok(text) => return Ok(Some(text)),
            #[cfg(windows)]
            Err(error) if missing_global(path, &error) => return Ok(None),
            #[cfg(not(windows))]
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => match retries.next() {
                Some(delay) => std::thread::sleep(std::time::Duration::from_millis(*delay)),
                None => return Err(error.into()),
            },
        }
    }
}

pub(crate) fn global_root_for_update(text: &str, host_owned: bool) -> Result<Value> {
    let root: Value = match serde_json::from_str(text) {
        Ok(root) => root,
        Err(_) if host_owned => return Ok(serde_json::json!({})),
        Err(error) => return Err(error.into()),
    };
    if !root.is_object() {
        anyhow::bail!("global config is not a JSON object");
    }
    Ok(root)
}

pub fn transact_global(f: impl FnOnce(&mut Value) -> Result<()>) -> Result<()> {
    transact_global_inner(f, true)
}

pub fn transact_global_raw(f: impl FnOnce(&mut Value) -> Result<()>) -> Result<()> {
    transact_global_inner(f, false)
}

fn transact_global_inner(f: impl FnOnce(&mut Value) -> Result<()>, normalize: bool) -> Result<()> {
    if let Some(mut root) = batch_root() {
        let original = root.clone();
        f(&mut root)?;
        if root != original {
            if let Err(root) = batch_save(root, normalize) {
                // The run ended while `f` ran (`f` reached a save of its
                // own): this save takes the lock for itself.
                let path = global_config_path();
                let _lock = lock_global(&path)?;
                return save_global(&path, &root, normalize);
            }
        }
        return Ok(());
    }
    let path = global_config_path();
    let _lock = lock_global(&path)?;
    let mut root = read_global_for_update(&path)?;
    let original = root.clone();
    f(&mut root)?;
    if root != original {
        save_global(&path, &root, normalize)?;
    }
    Ok(())
}

fn save_global(path: &Path, root: &Value, normalize: bool) -> Result<()> {
    let written = if normalize { write_global_locked(path, root) } else { write_global_atomic(path, root) };
    if let Err(error) = &written {
        crate::output::note_global_config_save_failed(error);
    }
    written
}

fn write_global_locked(path: &Path, root: &serde_json::Value) -> Result<()> {
    let mut clone = root.clone();
    normalize_global(&mut clone);
    write_global_atomic(path, &clone)
}

fn normalize_global(root: &mut Value) {
    if let Some(object) = root.as_object_mut() {
        if object.get("oauthAccount").is_some_and(|v| !v.is_null() && !v.is_object()) {
            object.remove("oauthAccount");
        }
        if object.get("theme").and_then(Value::as_str) == Some("dark") {
            object.remove("theme");
        }
        if let Some(projects) = object.get_mut("projects").and_then(Value::as_object_mut) {
            for entry in projects.values_mut() {
                if let Some(fields) = entry.as_object_mut() {
                    fields.remove("hasCompletedProjectOnboarding");
                    fields.remove("history");
                }
            }
        }
    }
}

fn write_global_atomic(path: &Path, root: &Value) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let text = serde_json::to_vec_pretty(root)?;
    let temp = parent.join(format!(".claude.json.tmp.{}", uuid::Uuid::new_v4().simple()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        use std::io::Write;
        let mut file = options.open(&temp)?;
        file.write_all(&text)?;
        file.sync_all()?;
        reject_global_symlink(path)?;
        std::fs::rename(&temp, path)?;
        forget_json_cached(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

struct GlobalBatch {
    path: PathBuf,
    root: Value,
    shared: Option<std::sync::Arc<Value>>,
    text: Option<String>,
    dirty: bool,
    migrations: Option<migrations::Prefetched>,
    _lock: GlobalLock,
}

thread_local! {
    static GLOBAL_BATCH: std::cell::RefCell<Option<GlobalBatch>> = const { std::cell::RefCell::new(None) };
}

struct BatchEnd;

impl Drop for BatchEnd {
    fn drop(&mut self) {
        finish_global_batch();
    }
}

pub(crate) fn coalesced<R>(f: impl FnOnce() -> R) -> R {
    if GLOBAL_BATCH.with(|slot| slot.borrow().is_some()) {
        return f();
    }
    // A pending migration run looks up its facts with no lock held.
    let migrations = migrations::prefetch();
    let path = global_config_path();
    let Ok(lock) = lock_global(&path) else { return f() };
    let read = read_global_text(&path).ok().and_then(|text| {
        let root = match text.as_deref() {
            Some(raw) => global_root_for_update(raw, crate::config_guard::host_owned_folder()).ok()?,
            None => serde_json::json!({}),
        };
        Some((root, text))
    });
    let Some((root, text)) = read else {
        drop(lock);
        return f();
    };
    GLOBAL_BATCH.with(|slot| {
        *slot.borrow_mut() = Some(GlobalBatch { path, root, shared: None, text, dirty: false, migrations, _lock: lock });
    });
    let _end = BatchEnd;
    f()
}

fn finish_global_batch() {
    let Some(batch) = GLOBAL_BATCH.with(|slot| slot.borrow_mut().take()) else { return };
    if batch.dirty {
        let _ = save_global(&batch.path, &batch.root, false);
    }
}

fn batch_root() -> Option<Value> {
    GLOBAL_BATCH.with(|slot| slot.borrow().as_ref().map(|batch| batch.root.clone()))
}

fn batch_save(mut root: Value, normalize: bool) -> std::result::Result<(), Value> {
    GLOBAL_BATCH.with(|slot| match slot.borrow_mut().as_mut() {
        Some(batch) => {
            if normalize {
                normalize_global(&mut root);
            }
            batch.root = root;
            batch.shared = None;
            batch.dirty = true;
            Ok(())
        }
        None => Err(root),
    })
}

fn batch_view(path: &Path) -> Option<std::sync::Arc<Value>> {
    GLOBAL_BATCH.with(|slot| {
        let mut slot = slot.try_borrow_mut().ok()?;
        let batch = slot.as_mut().filter(|batch| batch.dirty && batch.path == path)?;
        Some(batch.shared.get_or_insert_with(|| std::sync::Arc::new(batch.root.clone())).clone())
    })
}

fn take_prefetched_migrations() -> Option<migrations::Prefetched> {
    GLOBAL_BATCH.with(|slot| slot.borrow_mut().as_mut().and_then(|batch| batch.migrations.take()))
}

pub fn init_global_config() {
    coalesced(|| {
        if seed_global_config() {
            migrations::run();
        }
    });
}

pub fn init_global_config_with_user_id() {
    coalesced(|| {
        init_global_config();
        ensure_user_id();
    });
}

fn seed_global_config() -> bool {
    let Some(mut root) = batch_root() else { return false };
    if root.get("firstStartTime").is_none() {
        if let Some(object) = root.as_object_mut() {
            if !object.contains_key("firstStartTime") {
                object.insert(
                    "firstStartTime".into(),
                    serde_json::json!(crate::transcript::now_iso()),
                );
            }
            if !object.contains_key("firstStartVersion") {
                object.insert("firstStartVersion".into(), serde_json::json!(VERSION));
            }
        }
        if batch_save(root.clone(), true).is_err() {
            return false;
        }
    }
    let Some(object) = root.as_object_mut() else {
        return false;
    };
    if !object.contains_key("machineID") {
        backup_global();
        object.insert("machineID".into(), serde_json::json!(fresh_hex_id()));
        let _ = batch_save(root, true);
    }
    true
}

fn backup_global() {
    let Some((path, text)) = GLOBAL_BATCH.with(|slot| {
        let slot = slot.borrow();
        let batch = slot.as_ref()?;
        let text = if batch.dirty { String::from_utf8(serde_json::to_vec_pretty(&batch.root).ok()?).ok()? } else { batch.text.clone()? };
        Some((batch.path.clone(), text))
    }) else {
        return;
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return;
    };
    // The backups sit in the configuration folder, not beside the file:
    // `~/.claude/backups` for `~/.claude.json` (2.1.337 @327002446).
    let backups = config_dir().join("backups");
    let _ = std::fs::create_dir_all(&backups);
    let stamp = chrono::Utc::now().timestamp_millis();
    let target = backups.join(format!("{name}.backup.{stamp}"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(&target) {
        use std::io::Write;
        let _ = file.write_all(text.as_bytes());
    }
}

pub fn encode_project_path(path: &Path) -> String {
    encode_project_component(path, 200)
}

fn encode_project_component(path: &Path, prefix: usize) -> String {
    let units: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
    let fold = |unit: u16| match u8::try_from(unit) {
        Ok(byte) if byte.is_ascii_alphanumeric() => char::from(byte),
        _ => '-',
    };
    if units.len() <= prefix {
        return units.iter().copied().map(fold).collect();
    }
    let mut hash = 0i32;
    for unit in &units {
        hash = hash.wrapping_mul(31).wrapping_add(i32::from(*unit));
    }
    let mut encoded: String = units.iter().take(prefix).copied().map(fold).collect();
    encoded.push('-');
    let mut number = hash.unsigned_abs();
    let mut digits = Vec::new();
    loop {
        let digit = (number % 36) as u8;
        digits.push(if digit < 10 { b'0' + digit } else { b'a' + digit - 10 });
        number /= 36;
        if number == 0 {
            break;
        }
    }
    encoded.extend(digits.into_iter().rev().map(char::from));
    encoded
}

fn project_component(cwd: &Path, projects: &Path) -> String {
    let encoded = encode_project_path(cwd);
    // eCryptfs allows 143 bytes per name. Probe only long names, without
    // creating a directory or changing the key on ordinary filesystems.
    if encoded.len() > 143 && projects.join(&encoded).symlink_metadata()
        .is_err_and(|error| crate::platform::errno(&error) == Some(libc::ENAMETOOLONG))
    {
        return encode_project_component(cwd, 135);
    }
    encoded
}

pub fn project_dir(cwd: &Path) -> PathBuf {
    let projects = config_dir().join("projects");
    projects.join(crate::cmd_purge::folder_name_override().unwrap_or_else(|| project_component(cwd, &projects)))
}

pub fn memory_project_dir(cwd: &Path) -> PathBuf {
    project_dir(&repo_root(cwd).unwrap_or_else(|| cwd.to_path_buf()))
}

pub fn auto_memory_enabled() -> bool {
    if safe_mode() || restricted() {
        return false;
    }
    if let Ok(value) = std::env::var("CLAUDE_CODE_DISABLE_AUTO_MEMORY") {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => return false,
            "0" | "false" | "no" | "off" => return true,
            _ => {}
        }
    }
    if env_truthy("CLAUDE_CODE_SIMPLE") {
        return false;
    }
    if env_truthy("CLAUDE_CODE_REMOTE")
        && !env_set("CLAUDE_CODE_REMOTE_MEMORY_DIR")
        && !env_set("CLAUDE_COWORK_MEMORY_PATH_OVERRIDE")
    {
        return false;
    }
    merged_setting("autoMemoryEnabled").and_then(|value| value.as_bool()).unwrap_or(true)
}

fn configured_memory_dir(dir: &str) -> Option<PathBuf> {
    if dir.is_empty() {
        return None;
    }
    let expanded = match dir.strip_prefix("~/").or_else(|| dir.strip_prefix("~\\")) {
        Some(rest) => {
            let rest = if rest.is_empty() { "." } else { rest };
            let folded = normalize_lexically(Path::new(rest));
            if folded == Path::new(".") || folded.starts_with("..") {
                return None;
            }
            dirs_home().join(rest)
        }
        None => PathBuf::from(dir),
    };
    let normalized = normalize_lexically(&expanded);
    let text = normalized.to_string_lossy().trim_end_matches(['/', '\\']).to_string();
    if !crate::platform::is_absolute(&text) || text.len() < 3 || dir.contains('\0') {
        return None;
    }
    Some(PathBuf::from(text))
}

fn auto_memory_directory_setting() -> Option<PathBuf> {
    let by_source = setting_by_source("autoMemoryDirectory");
    ["policySettings", "flagSettings", "userSettings"].iter().find_map(|wanted| {
        let (_, value) = by_source.iter().find(|(source, _)| source == wanted)?;
        let text = value.as_str()?;
        configured_memory_dir(text)
    })
}

pub fn auto_memory_path(cwd: &Path, bare: bool) -> Option<PathBuf> {
    if bare || !auto_memory_enabled() {
        return None;
    }
    if let Some(custom) = auto_memory_directory_setting() {
        return Some(custom);
    }
    let project = memory_project_dir(cwd);
    let name = project.file_name().map(|name| name.to_os_string()).unwrap_or_default();
    let remote = std::env::var_os("CLAUDE_CODE_REMOTE_MEMORY_DIR").filter(|dir| !dir.is_empty());
    Some(match remote {
        Some(remote) => PathBuf::from(remote).join("projects").join(name).join("memory"),
        None => project.join("memory"),
    })
}

pub fn ensure_memory_dir(cwd: &Path, bare: bool) {
    if let Some(dir) = auto_memory_path(cwd, bare) {
        let _ = std::fs::create_dir_all(dir);
    }
}

pub(crate) fn repo_root(cwd: &Path) -> Option<PathBuf> {
    let dir = git_common_dir(cwd)?;
    if dir.file_name()? != ".git" {
        return None;
    }
    Some(dir.parent()?.to_path_buf())
}

/// The repository `cwd` belongs to, read from files as 2.1.337 reads it
/// ([337-flow] `Gh`/`$s`: the root `Je` finds @325733154, then `te`
/// @325734209): `<root>/.git` for a checkout, the main checkout's `.git` for a
/// linked worktree whose admin folder checks out, or the common directory of
/// the bare repository a linked worktree belongs to. No git process is started.
fn git_common_dir(cwd: &Path) -> Option<PathBuf> {
    let root = git_root(cwd)?;
    Some(match git_state::repository(&root) {
        git_state::Repository::Checkout(root) => root.join(".git"),
        git_state::Repository::Bare(common) => common,
    })
}

type PathStamp = Option<(u64, u64, u32, u32, u64, i64, i64, i64, i64)>;

fn path_stamp(path: &Path, follow: bool, identity_only: bool) -> PathStamp {
    let meta = if follow { std::fs::metadata(path) } else { std::fs::symlink_metadata(path) }.ok()?;
    #[cfg(unix)]
    let stamp = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.mode(), meta.uid(), meta.size(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec())
    };
    #[cfg(not(unix))]
    let stamp = {
        let modified = meta.modified().ok().and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok()).unwrap_or_default();
        (0, 0, u32::from(meta.is_dir()) | u32::from(meta.file_type().is_symlink()) << 1, 0, meta.len(), modified.as_secs() as i64, i64::from(modified.subsec_nanos()), 0, 0)
    };
    Some(if identity_only { (stamp.0, stamp.1, stamp.2, stamp.3, 0, 0, 0, 0, 0) } else { stamp })
}

#[derive(Clone, PartialEq, Eq)]
struct DiscoveryFootprint {
    env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    paths: Vec<PathStamp>,
    candidate: bool,
}

impl DiscoveryFootprint {
    fn could_hold_repository(&self) -> bool {
        self.candidate || self.env.iter().any(|(name, _)| name == "GIT_DIR" || name == "GIT_COMMON_DIR")
    }
}

fn discovery_footprint(cwd: &Path) -> DiscoveryFootprint {
    let mut env: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            name.starts_with("GIT_") || matches!(name.as_ref(), "HOME" | "XDG_CONFIG_HOME" | "PATH")
        })
        .collect();
    env.sort();
    let mut paths = Vec::new();
    let mut candidate = false;
    for dir in cwd.ancestors() {
        paths.push(path_stamp(dir, false, true));
        let dot = dir.join(".git");
        // A folder's own times move with every file git writes in it; only
        // which folder it is counts.
        let folder = dot.is_dir();
        let entry = path_stamp(&dot, false, folder);
        paths.push(entry);
        candidate |= entry.is_some();
        if entry.is_some() {
            paths.push(path_stamp(&dot, true, folder));
            if folder {
                paths.push(path_stamp(&dot.join("commondir"), true, false));
                paths.push(path_stamp(&dot.join("HEAD"), false, false));
            } else if let Some(target) = std::fs::read(&dot).ok().filter(|text| text.len() <= 65_536).and_then(|text| {
                String::from_utf8_lossy(&text).trim().strip_prefix("gitdir:").map(|target| dir.join(target.trim()))
            }) {
                paths.push(path_stamp(&target, true, true));
                paths.push(path_stamp(&target.join("commondir"), true, false));
                paths.push(path_stamp(&target.join("HEAD"), false, false));
            }
        }
        let head = path_stamp(&dir.join("HEAD"), false, false);
        paths.push(head);
        candidate |= head.is_some();
        if head.is_some() {
            for part in ["objects", "refs", "commondir"] {
                paths.push(path_stamp(&dir.join(part), true, false));
            }
        }
    }
    let home = crate::platform::home_dir();
    let xdg = std::env::var_os("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty()).map(PathBuf::from).or_else(|| home.as_ref().map(|home| home.join(".config")));
    for config in [home.map(|home| home.join(".gitconfig")), xdg.map(|xdg| xdg.join("git").join("config")), Some(PathBuf::from("/etc/gitconfig"))].into_iter().flatten() {
        paths.push(path_stamp(&config, true, false));
    }
    DiscoveryFootprint { env, paths, candidate }
}

fn bare_worktree_key(cwd: &Path) -> Option<String> {
    bare_key_of(&git_common_dir(cwd)?)
}

fn bare_key_of(common: &Path) -> Option<String> {
    if common.file_name()? == ".git" {
        return None;
    }
    let common = common.to_path_buf();
    let common = crate::platform::canonicalize(&common).unwrap_or(common);
    let text = common.to_string_lossy();
    let named = text.ends_with(".git") || text.ends_with(".git-backup") || text.ends_with("/.bare") || text.contains("/.git/");
    let gate_on = !matches!(growthbook_feature("bot_protected_tengu_sprightly_coral"), Some(Value::Bool(false)));
    if named || common.join(".git").exists() || !gate_on {
        return Some(text.into_owned());
    }
    Some(format!("worktrees:{text}"))
}

pub(crate) fn repository_folder(cwd: &Path) -> Option<PathBuf> {
    repository_folder_of(&git_common_dir(cwd)?)
}

fn repository_folder_of(common: &Path) -> Option<PathBuf> {
    if common.file_name()? == ".git" {
        return common.parent().map(Path::to_path_buf);
    }
    Some(crate::platform::canonicalize(common).unwrap_or_else(|_| common.to_path_buf()))
}

pub fn trust_asked_again(cwd: &Path) -> bool {
    let resolved = crate::platform::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let Some(common) = git_common_dir(&resolved) else { return false };
    let Some(key) = bare_key_of(&common) else { return false };
    let own = crate::platform::canonicalize(&common).unwrap_or(common).to_string_lossy().into_owned();
    let root = global_root_shared();
    let accepted = |key: &str| {
        root.pointer(&format!("/projects/{}/hasTrustDialogAccepted", json_pointer_escape(key)))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    key != own && !accepted(&key) && accepted(&own)
}

fn backstop_eligible(cwd: &Path) -> bool {
    backstop_eligible_with(cwd, || project_trusted(cwd), || explicitly_trusted(cwd))
}

fn backstop_eligible_with(cwd: &Path, trusted: impl FnOnce() -> bool, explicit: impl FnOnce() -> bool) -> bool {
    let sandboxed = launch_env("CLAUDE_CODE_SANDBOXED").is_some_and(|value| !matches!(value.as_str(), "" | "0" | "false"));
    let home = dirs::home_dir().is_some_and(|home| gate_key(&home) == gate_key(cwd));
    !sandboxed && !home && trusted() && !explicit()
}

pub fn gate_launch_folder(cwd: &Path) {
    if backstop_eligible(cwd) {
        gate_folder(cwd);
    }
}

pub fn startup_backstop_due(cwd: &Path) -> bool {
    backstop_eligible(cwd) && declares_gated_grants(cwd)
}

pub fn history_path() -> PathBuf {
    config_dir().join("history.jsonl")
}

const GIT_READ_HARDENING: &[&str] = &[
    "-c",
    "core.askPass=",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "submodule.recurse=false",
    "-c",
    "log.showSignature=false",
    "-c",
    "format.pretty=medium",
    "-c",
    "gc.auto=0",
    "-c",
    "maintenance.auto=false",
    "-c",
    "hook.applypatch-msg.enabled=false",
    "-c",
    "hook.pre-applypatch.enabled=false",
    "-c",
    "hook.post-applypatch.enabled=false",
    "-c",
    "hook.pre-commit.enabled=false",
    "-c",
    "hook.pre-merge-commit.enabled=false",
    "-c",
    "hook.prepare-commit-msg.enabled=false",
    "-c",
    "hook.commit-msg.enabled=false",
    "-c",
    "hook.post-commit.enabled=false",
    "-c",
    "hook.pre-rebase.enabled=false",
    "-c",
    "hook.post-checkout.enabled=false",
    "-c",
    "hook.post-merge.enabled=false",
    "-c",
    "hook.pre-push.enabled=false",
    "-c",
    "hook.pre-receive.enabled=false",
    "-c",
    "hook.update.enabled=false",
    "-c",
    "hook.proc-receive.enabled=false",
    "-c",
    "hook.post-receive.enabled=false",
    "-c",
    "hook.post-update.enabled=false",
    "-c",
    "hook.reference-transaction.enabled=false",
    "-c",
    "hook.push-to-checkout.enabled=false",
    "-c",
    "hook.pre-auto-gc.enabled=false",
    "-c",
    "hook.post-rewrite.enabled=false",
    "-c",
    "hook.sendemail-validate.enabled=false",
    "-c",
    "hook.fsmonitor-watchman.enabled=false",
    "-c",
    "hook.p4-changelist.enabled=false",
    "-c",
    "hook.p4-prepare-changelist.enabled=false",
    "-c",
    "hook.p4-post-changelist.enabled=false",
    "-c",
    "hook.p4-pre-submit.enabled=false",
    "-c",
    "hook.post-index-change.enabled=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=",
];

pub fn git_read_command(cwd: &Path) -> std::process::Command {
    let mut cmd = crate::platform::command("git");
    cmd.args(GIT_READ_HARDENING).arg("-C").arg(cwd);
    crate::sandbox::helper_env::scrub(&mut cmd);
    cmd
}

struct GitProbe {
    is_repo: bool,
}

fn git_probe(cwd: &Path) -> std::sync::Arc<GitProbe> {
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex};
    static CACHE: LazyLock<Mutex<HashMap<PathBuf, Arc<GitProbe>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    let cache = &*CACHE;
    if let Some(hit) = cache.lock().ok().and_then(|m| m.get(cwd).cloned()) {
        return hit;
    }
    // `git_common_dir`'s shortcut: where discovery can find no repository,
    // git is not started to say so.
    let possible = !cwd.is_absolute() || discovery_footprint(cwd).could_hold_repository();
    let is_repo = possible
        && git_read_command(cwd)
            .args(["rev-parse", "--is-inside-work-tree"])
            .output()
            .is_ok_and(|o| o.status.success());
    let probe = Arc::new(GitProbe { is_repo });
    if let Ok(mut guard) = cache.lock() {
        guard.insert(cwd.to_path_buf(), probe.clone());
    }
    probe
}

pub fn git_is_repo(cwd: &Path) -> bool {
    git_probe(cwd).is_repo
}

pub fn git_branch(cwd: &Path) -> Option<String> {
    git_state::branch(cwd)
}

pub fn git_remote_url(cwd: &Path) -> Option<String> {
    git_state::remote_url(cwd)
}

pub fn git_worktree_count(cwd: &Path) -> usize {
    git_state::worktree_count(cwd)
}

/// Whether `cwd` is inside a repository, from files alone: the reference's
/// check ([337-flow] 2.1.337 @325740516) starts no git process.
pub fn is_git_repo(cwd: &Path) -> bool {
    git_root(cwd).is_some()
}

/// The repository root `cwd` is in, from files alone.
pub fn git_root(cwd: &Path) -> Option<PathBuf> {
    std::path::absolute(cwd).ok().and_then(|cwd| git_state::root(&cwd))
}

/// The origin's default branch, read from the repository's files.
pub fn git_default_branch(cwd: &Path) -> String {
    git_state::default_branch(cwd)
}

pub fn project_dirs(cwd: &Path) -> Vec<PathBuf> {
    if let Some((checkout, folder)) = CHECKOUTS.get().and_then(|map| map.pairs.iter().find(|(checkout, _)| cwd.starts_with(checkout))) {
        return cwd.ancestors().map_while(|dir| dir.strip_prefix(checkout).ok().map(|suffix| folder.join(suffix))).collect();
    }
    let home = dirs::home_dir();
    let home_canon = home.as_deref().and_then(|path| std::fs::canonicalize(path).ok());
    let user_cfg = config_dir();
    let mut dirs = Vec::new();
    let mut cur = Some(cwd.to_path_buf());
    while let Some(dir) = cur {
        let is_home = home.as_deref().is_some_and(|home| dir == home)
            || home_canon
                .as_deref()
                .is_some_and(|home| std::fs::canonicalize(&dir).ok().as_deref() == Some(home));
        if is_home || dir.join(".claude") == user_cfg {
            break;
        }
        if !crate::sandbox::automount::is_automount_root(&dir) {
            dirs.push(dir.clone());
        }
        if dir.join(".git").exists() {
            break;
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    dirs
}

/// The project's `.claude/<kind>` folders from `cwd` outward. In a linked git
/// worktree whose own root has no `.claude/<kind>`, the main checkout's
/// `.claude/<kind>` comes last, so untracked skills, commands and agents of
/// the main checkout stay reachable from the worktree.
pub fn project_kind_dirs(cwd: &Path, kind: &str) -> Vec<PathBuf> {
    let dirs = project_dirs(cwd);
    let mut out: Vec<PathBuf> = dirs.iter().map(|dir| dir.join(".claude").join(kind)).collect();
    let fallback = dirs
        .last()
        .filter(|root| CHECKOUTS.get().is_none() && root.join(".git").exists())
        .and_then(|root| main_checkout_kind_dir(root, kind));
    if let Some(fallback) = fallback.filter(|fallback| !out.contains(fallback)) {
        out.push(fallback);
    }
    out
}

fn main_checkout_kind_dir(git_root: &Path, kind: &str) -> Option<PathBuf> {
    let main = linked_worktree_main_root(git_root)?;
    if main == git_root || git_root.join(".claude").join(kind).exists() {
        return None;
    }
    Some(main.join(".claude").join(kind))
}

/// The main checkout of the linked worktree rooted at `root`, read from its
/// `.git` file. The worktree's admin folder must sit under the common
/// directory's `worktrees/` and point back at this `.git` file; anything else
/// is not taken as a linked worktree.
fn linked_worktree_main_root(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    if !std::fs::metadata(&dot_git).ok()?.is_file() {
        return None;
    }
    let text = std::fs::read_to_string(&dot_git).ok()?;
    let gitdir = text.trim().strip_prefix("gitdir:")?.trim();
    if gitdir.is_empty() {
        return None;
    }
    let admin = normalize_lexically(&root.join(gitdir));
    let common = std::fs::read_to_string(admin.join("commondir")).ok()?;
    let common = common.trim();
    if common.is_empty() {
        return None;
    }
    let common = normalize_lexically(&admin.join(common));
    if admin.parent()? != common.join("worktrees") {
        return None;
    }
    let back = std::fs::read_to_string(admin.join("gitdir")).ok()?;
    let back = back.trim();
    if back.is_empty() {
        return None;
    }
    let back = crate::platform::canonicalize(&admin.join(back)).ok()?;
    if back != crate::platform::canonicalize(root).ok()?.join(".git") {
        return None;
    }
    if common.file_name()? != ".git" {
        return (std::fs::symlink_metadata(common.join(".git")).is_err()).then_some(common);
    }
    common.parent().map(Path::to_path_buf)
}

pub fn added_folder_config_dirs() -> Vec<PathBuf> {
    crate::mcp::workspace_roots().into_iter().filter_map(|dir| added_folder_config_dir(&dir)).collect()
}

pub(crate) fn added_folder_config_dir(dir: &Path) -> Option<PathBuf> {
    crate::added_folder_roots::config_folder(dir, added_folder_spelled_plainly).map(|path| {
        CHECKOUTS.get().and_then(|map| map.mapped(&path)).unwrap_or(path)
    })
}

fn added_folder_spelled_plainly(dir: &Path) -> bool {
    use std::sync::Mutex;
    static WARNED: std::sync::OnceLock<Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();
    let spelled = dir.to_string_lossy().into_owned();
    if dir.parent().is_none() {
        return true;
    }
    let stripped = spelled.strip_suffix("/**").or_else(|| spelled.strip_suffix('/')).unwrap_or(&spelled).to_string();
    let wildcard = spelled.contains(['*', '?']);
    let plain = stripped == spelled && !wildcard;
    if plain || !matches!(growthbook_feature("bot_protected_tengu_crispy_flute"), Some(Value::Bool(true))) {
        return true;
    }
    if wildcard {
        let mut warned = WARNED.get_or_init(Default::default).lock().unwrap_or_else(|error| error.into_inner());
        if warned.insert(stripped) {
            crate::skills::debug_log_line("An added folder spelled with * or ? loaded no skills, commands, agents or plugin settings, because the sandbox reads that spelling as a pattern. To load them, add the folder by its plain path.");
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryKind {
    Managed,
    ManagedUnverified,
    User,
    Project,
    Local,
    AutoMem,
}

impl MemoryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MemoryKind::Managed | MemoryKind::ManagedUnverified => "Managed",
            MemoryKind::User => "User",
            MemoryKind::Project => "Project",
            MemoryKind::Local => "Local",
            MemoryKind::AutoMem => "AutoMem",
        }
    }

    pub fn reported_to_hooks(self) -> bool {
        self != MemoryKind::AutoMem
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryFile {
    pub path: PathBuf,
    pub text: String,
    pub kind: MemoryKind,
    pub parent: Option<PathBuf>,
}

pub fn collect_memory(cwd: &Path, bare: bool) -> Vec<MemoryFile> {
    collect_memory_with(cwd, bare, false)
}

pub fn external_includes(cwd: &Path, bare: bool) -> Vec<(PathBuf, PathBuf)> {
    let session = crate::platform::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    collect_memory_with(cwd, bare, true)
        .into_iter()
        .filter(|file| file.kind != MemoryKind::User)
        .filter_map(|file| {
            let parent = file.parent?;
            let real = crate::platform::canonicalize(&file.path).unwrap_or_else(|_| file.path.clone());
            (!real.starts_with(&session)).then_some((file.path, parent))
        })
        .collect()
}

pub fn external_includes_answered(cwd: &Path) -> bool {
    let root = global_root_shared();
    let project = root.get("projects").and_then(|projects| projects.get(project_config_key(cwd)));
    ["hasClaudeMdExternalIncludesApproved", "hasClaudeMdExternalIncludesWarningShown"]
        .iter()
        .any(|key| project.and_then(|project| project.get(*key)).and_then(Value::as_bool).unwrap_or(false))
}

pub fn answer_external_includes(cwd: &Path, approved: bool) {
    let key = project_config_key(cwd);
    update_global(|object| {
        let entry = project_entry(object, &key);
        entry.insert("hasClaudeMdExternalIncludesApproved".into(), Value::Bool(approved));
        entry.insert("hasClaudeMdExternalIncludesWarningShown".into(), Value::Bool(true));
    });
}

fn collect_memory_with(cwd: &Path, bare: bool, allow_external: bool) -> Vec<MemoryFile> {
    if bare
        || safe_mode()
        || crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_CLAUDE_MDS")
    {
        return Vec::new();
    }
    let mut loader = MemoryLoader::new(cwd);
    loader.project_external |= allow_external;
    let managed = crate::managed_settings::root();
    loader.load(&managed.join("CLAUDE.md"), MemoryKind::Managed, false, 0, None);
    if let Some(text) = crate::policy_helpers::claude_md().filter(|text| !text.is_empty()) {
        loader.out.push(MemoryFile { path: PathBuf::from("<policyHelper>"), text, kind: MemoryKind::Managed, parent: None });
    }
    if let Some(text) = managed_claude_md() {
        loader.out.push(MemoryFile { path: PathBuf::from("<managed-settings>"), text, kind: MemoryKind::Managed, parent: None });
    }
    loader.rules(&managed.join(".claude").join("rules"), MemoryKind::Managed);
    for file in loader.out.iter_mut().filter(|file| file.kind == MemoryKind::Managed && !file.path.to_string_lossy().starts_with('<')) {
        if managed_file_unverified(&file.path) {
            file.kind = MemoryKind::ManagedUnverified;
        }
    }
    let user_dir = config_dir();
    loader.load(&user_dir.join("CLAUDE.md"), MemoryKind::User, false, 0, None);
    loader.rules(&user_dir.join("rules"), MemoryKind::User);

    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut cur = Some(cwd.to_path_buf());
    while let Some(d) = cur {
        let d = real_path(&d).unwrap_or(d);
        cur = d.parent().map(Path::to_path_buf);
        if !crate::sandbox::automount::is_automount_root(&d) {
            dirs.push(CHECKOUTS.get().and_then(|map| map.mapped(&d)).unwrap_or(d));
        }
    }
    dirs.reverse();
    let mode = agents_md_mode();
    let agents = match mode {
        Some("claude-md-or-agents-md") => !claude_project(&dirs, &user_dir.join("CLAUDE.md")),
        Some("claude-md-and-agents-md") => true,
        _ => false,
    };
    for dir in dirs {
        let dot = dir.join(".claude");
        let root_claude = dir.join("CLAUDE.md");
        let dot_claude = dot.join("CLAUDE.md");
        if root_claude.is_file() {
            loader.load(&root_claude, MemoryKind::Project, false, 0, None);
        }
        if agents {
            loader.load(&dir.join("AGENTS.md"), MemoryKind::Project, false, 0, None);
        }
        if dot_claude.is_file() {
            loader.load(&dot_claude, MemoryKind::Project, false, 0, None);
        }
        if agents {
            loader.load(&dot.join("AGENTS.md"), MemoryKind::Project, false, 0, None);
        }
        loader.rules(&dot.join("rules"), MemoryKind::Project);
        loader.load(&dir.join("CLAUDE.local.md"), MemoryKind::Local, false, 0, None);
    }
    if crate::env_registry::parse_bool(crate::env_registry::env_str("CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD").as_deref()) {
        for dir in crate::mcp::workspace_roots() {
            let dir = configuration_path(&dir);
            let dot = dir.join(".claude");
            loader.load(&dir.join("CLAUDE.md"), MemoryKind::Project, false, 0, None);
            loader.load(&dot.join("CLAUDE.md"), MemoryKind::Project, false, 0, None);
            loader.rules(&dot.join("rules"), MemoryKind::Project);
            if setting_source_enabled("localSettings") {
                loader.load(&dir.join("CLAUDE.local.md"), MemoryKind::Local, false, 0, None);
            }
        }
    }
    if mode == Some("claude-md-or-agents-md") {
        static LOGGED_ROOT: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
        let loaded: Vec<String> = loader.out.iter()
            .filter(|file| file.parent.is_none() && file.path.file_name().is_some_and(|name| name == "AGENTS.md"))
            .map(|file| file.path.display().to_string())
            .collect();
        let mut logged = LOGGED_ROOT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !loaded.is_empty() && logged.as_deref() != Some(cwd) {
            *logged = Some(cwd.to_path_buf());
            crate::skills::debug_log_at("DEBUG", &format!("no CLAUDE.md found; AGENTS.md loaded: {}", loaded.join(", ")));
        }
    }
    if mode == Some("managed-only") {
        loader.out.retain(|file| !matches!(file.kind, MemoryKind::User | MemoryKind::Project | MemoryKind::Local));
    }
    if let Some(file) = auto_memory_file(cwd) {
        let key = real_path(&file.path).unwrap_or_else(|| file.path.clone());
        if loader.seen.insert(key) {
            loader.out.push(file);
        }
    }
    crate::nested_memory::hold_startup(cwd, loader.out)
}

fn speaks(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() <= MEMORY_MAX_BYTES)
        && std::fs::read_to_string(path).is_ok_and(|text| !text.trim().is_empty())
}

fn claude_project(dirs: &[PathBuf], user_memory: &Path) -> bool {
    dirs.iter().filter(|dir| dir.parent().is_some()).any(|dir| {
        [dir.join("CLAUDE.md"), dir.join(".claude").join("CLAUDE.md"), dir.join("CLAUDE.local.md")]
            .iter()
            .any(|path| path != user_memory && speaks(path))
    })
}

const AGENTS_MD: &str = "cc-plugin-agents-md@builtin";
const AGENTS_MD_MODES: [&str; 4] = ["claude-md", "claude-md-or-agents-md", "claude-md-and-agents-md", "managed-only"];
const AGENTS_MD_DEFAULT: &str = "claude-md-or-agents-md";

fn agents_md_options() -> serde_json::Map<String, Value> {
    let mut options = serde_json::Map::new();
    for (_, configs) in setting_by_source("pluginConfigs") {
        if let Some(saved) = configs.get(AGENTS_MD).and_then(|entry| entry.get("options")).and_then(Value::as_object) {
            options.extend(saved.clone());
        }
    }
    options
}

fn agents_md_reading(options: &serde_json::Map<String, Value>) -> (&'static str, Option<String>) {
    let files = options
        .get("instructionFiles")
        .and_then(Value::as_str)
        .and_then(|value| AGENTS_MD_MODES.into_iter().find(|mode| *mode == value))
        .unwrap_or(AGENTS_MD_DEFAULT);
    let legacy = options.get("projectInstructions").map(|value| match value.as_str() {
        Some("none") => "managed-only",
        Some("agents-fallback") => "claude-md-or-agents-md",
        Some("both") => "claude-md-and-agents-md",
        _ => "claude-md",
    });
    let honoured = legacy.is_some() && files == AGENTS_MD_DEFAULT;
    let mode = if honoured { legacy.unwrap_or(files) } else { files };
    let line = legacy.map(|_| {
        if honoured {
            format!("option projectInstructions in settings is honoured for now, read as instructionFiles {mode}; set instructionFiles to {mode} and remove projectInstructions")
        } else {
            format!("option projectInstructions in settings is not read: instructionFiles {mode} is set; remove projectInstructions")
        }
    });
    (mode, line)
}

pub(crate) fn agents_md_mode() -> Option<&'static str> {
    enabled_builtin_plugins().contains(&AGENTS_MD).then(|| agents_md_reading(&agents_md_options()).0)
}

pub(crate) fn agents_md_deprecation() -> Option<String> {
    enabled_builtin_plugins().contains(&AGENTS_MD).then(|| agents_md_reading(&agents_md_options()).1).flatten()
}

fn managed_folder_held() -> bool {
    std::env::var("CLAUDE_CODE_ENTRYPOINT").is_ok_and(|entry| matches!(entry.as_str(), "remote_cowork" | "remote_cowork_trigger"))
}

fn managed_file_unverified(path: &Path) -> bool {
    if !managed_folder_held() {
        return false;
    }
    if bare_session() {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        return std::fs::metadata(path).map_or(true, |meta| meta.uid() != 0 || meta.mode() & 0o022 != 0);
    }
    #[allow(unreachable_code)]
    true
}

fn managed_claude_md() -> Option<String> {
    setting_by_source("claudeMd")
        .into_iter()
        .rev()
        .find(|(source, _)| source == "policySettings")
        .and_then(|(_, value)| value.as_str().filter(|text| !text.is_empty()).map(str::to_string))
}

fn auto_memory_file(cwd: &Path) -> Option<MemoryFile> {
    let folder = auto_memory_path(cwd, false)?;
    let path = folder.join("MEMORY.md");
    if !path.exists() {
        if let Some(index) = crate::memory_extract::rebuilt_index(&folder) {
            let _ = std::fs::write(&path, index);
        }
    }
    if !std::fs::metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() <= MEMORY_MAX_BYTES) {
        return None;
    }
    let raw = std::fs::read_to_string(&path).ok()?;
    let body = memory_body(&raw)?;
    let text = crate::memory_text::sanitize(&crate::memory_text::truncate_index(&body));
    if crate::memory_recall::replaces_index() {
        return None;
    }
    (!text.is_empty()).then_some(MemoryFile { path, text, kind: MemoryKind::AutoMem, parent: None })
}

fn external_includes_approved(cwd: &Path) -> bool {
    global_root_shared()
        .get("projects")
        .and_then(|projects| projects.get(project_config_key(cwd)))
        .and_then(|project| project.get("hasClaudeMdExternalIncludesApproved"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn memory_excludes(cwd: &Path) -> Option<globset::GlobSet> {
    let patterns = settings_value(cwd, "claudeMdExcludes")?;
    let mut builder = globset::GlobSetBuilder::new();
    let mut any = false;
    for pattern in patterns.as_array()?.iter().filter_map(Value::as_str) {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            continue;
        }
        let Ok(glob) = globset::GlobBuilder::new(pattern).literal_separator(true).build() else {
            continue;
        };
        builder.add(glob);
        any = true;
    }
    any.then(|| builder.build().ok()).flatten()
}

const INCLUDE_DEPTH: usize = 5;
const MEMORY_MAX_BYTES: u64 = 4_194_304;
const INCLUDE_EXTENSIONS: &[&str] = &[
    "md", "txt", "text", "json", "yaml", "yml", "toml", "xml", "csv", "html", "htm", "css", "scss", "sass", "less", "js",
    "ts", "tsx", "jsx", "mjs", "cjs", "mts", "cts", "py", "pyi", "pyw", "rb", "erb", "rake", "go", "rs", "java", "kt",
    "kts", "scala", "c", "cpp", "cc", "cxx", "h", "hpp", "hxx", "cs", "swift", "sh", "bash", "zsh", "fish", "ps1", "bat",
    "cmd", "env", "ini", "cfg", "conf", "config", "properties", "sql", "graphql", "gql", "proto", "vue", "svelte", "astro",
    "ejs", "hbs", "pug", "jade", "php", "pl", "pm", "lua", "r", "dart", "ex", "exs", "erl", "hrl", "clj", "cljs", "cljc",
    "edn", "hs", "lhs", "elm", "ml", "mli", "f", "f90", "f95", "for", "cmake", "make", "makefile", "gradle", "sbt", "rst",
    "adoc", "asciidoc", "org", "tex", "latex", "lock", "log", "diff", "patch",
];

thread_local! {
    /// The real paths looked up inside one `real_paths_held` pass.
    static REAL_PATHS: std::cell::RefCell<Option<HashMap<PathBuf, Option<PathBuf>>>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` with every real path it looks up through `real_path`
/// remembered until it returns, so one pass over the instruction files does
/// not resolve the same folder twice. Nothing is kept between passes.
pub(crate) fn real_paths_held<T>(f: impl FnOnce() -> T) -> T {
    struct Release;
    impl Drop for Release {
        fn drop(&mut self) {
            REAL_PATHS.with(|memo| *memo.borrow_mut() = None);
        }
    }
    if REAL_PATHS.with(|memo| memo.borrow().is_some()) {
        return f();
    }
    REAL_PATHS.with(|memo| *memo.borrow_mut() = Some(HashMap::new()));
    let _release = Release;
    f()
}

/// `crate::platform::canonicalize(path).ok()`, looked up once per
/// `real_paths_held` pass.
pub(crate) fn real_path(path: &Path) -> Option<PathBuf> {
    if let Some(known) = REAL_PATHS.with(|memo| memo.borrow().as_ref().and_then(|memo| memo.get(path).cloned())) {
        return known;
    }
    let real = crate::platform::canonicalize(path).ok();
    REAL_PATHS.with(|memo| {
        if let Some(memo) = memo.borrow_mut().as_mut() {
            memo.insert(path.to_path_buf(), real.clone());
        }
    });
    real
}

/// No entry at all: nothing there to resolve, read or list.
fn missing(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

struct MemoryLoader {
    seen: HashSet<PathBuf>,
    out: Vec<MemoryFile>,
    cwd: PathBuf,
    project_external: bool,
    excludes: Option<globset::GlobSet>,
    conditional: Option<PathBuf>,
    rule_base: PathBuf,
    keep_details: bool,
    details: Vec<MemoryDetail>,
    rule_reads: RuleReads,
}

/// Rule files read during one batch of nested-instruction lookups, with their
/// `paths` globs. A rule that did not match one file is read again for the next.
pub(crate) type RuleReads = HashMap<PathBuf, Option<(String, Option<Vec<String>>)>>;

struct MemoryDetail {
    content: String,
    raw: String,
    differs: bool,
    globs: Option<Vec<String>>,
    is_rule: bool,
}

impl MemoryLoader {
    fn new(cwd: &Path) -> MemoryLoader {
        MemoryLoader {
            seen: HashSet::new(),
            out: Vec::new(),
            cwd: real_path(cwd).unwrap_or_else(|| cwd.to_path_buf()),
            project_external: external_includes_approved(cwd),
            excludes: memory_excludes(cwd),
            conditional: None,
            rule_base: PathBuf::new(),
            keep_details: false,
            details: Vec::new(),
            rule_reads: RuleReads::new(),
        }
    }

    fn rule_matches(&self, globs: &[String], target: &Path) -> bool {
        let Ok(relative) = target.strip_prefix(&self.rule_base) else {
            return false;
        };
        let relative = relative.to_string_lossy();
        if relative.is_empty() || relative.starts_with("..") {
            return false;
        }
        #[cfg(windows)]
        let relative = relative.replace('\\', "/");
        crate::memory_rules::Matcher::new(globs).ignores(&relative)
    }

    fn inside(&self, path: &Path) -> bool {
        path.starts_with(&self.cwd) || crate::platform::canonicalize(path).is_ok_and(|real| real.starts_with(&self.cwd))
    }

    fn load(&mut self, path: &Path, kind: MemoryKind, rule: bool, depth: usize, parent: Option<&Path>) {
        if matches!(kind, MemoryKind::User | MemoryKind::Project | MemoryKind::Local)
            && self.excludes.as_ref().is_some_and(|excludes| excludes.is_match(path))
        {
            return;
        }
        // A file that is not there is neither read nor recorded; a rule
        // records its miss, so it takes the long way.
        if !rule && missing(path) {
            return;
        }
        let key = real_path(path).unwrap_or_else(|| path.to_path_buf());
        if depth >= INCLUDE_DEPTH || self.seen.contains(&key) {
            return;
        }
        let external = kind == MemoryKind::User || self.project_external;
        if depth > 0 && !external && !self.inside(&key) {
            return;
        }
        // `processedPaths` records a file once it is read; a rule that waits
        // for a matching file is not read yet (see below).
        if depth > 0 {
            let extension = path.extension().map(|ext| ext.to_string_lossy().to_lowercase());
            if extension.is_some_and(|ext| !INCLUDE_EXTENSIONS.contains(&ext.as_str())) {
                return;
            }
        }
        let read = || {
            std::fs::metadata(path)
                .is_ok_and(|meta| meta.is_file() && meta.len() <= MEMORY_MAX_BYTES)
                .then(|| std::fs::read_to_string(path).ok())
                .flatten()
        };
        let (raw, globs) = if rule {
            let cached = self.rule_reads.entry(path.to_path_buf()).or_insert_with(|| {
                read().map(|raw| {
                    let globs = crate::memory_rules::frontmatter_globs(&raw);
                    (raw, globs)
                })
            });
            let Some(found) = cached.clone() else {
                return;
            };
            found
        } else {
            let Some(raw) = read() else {
                return;
            };
            (raw, None)
        };
        if rule {
            let wanted = match (&self.conditional, &globs) {
                (None, None) => true,
                (None, Some(_)) | (Some(_), None) => false,
                (Some(target), Some(globs)) => self.rule_matches(globs, target),
            };
            if !wanted {
                return;
            }
        }
        self.seen.insert(key);
        let Some(text) = memory_body(&raw) else {
            return;
        };
        let includes = if text.contains('@') { include_paths(&text, path) } else { Default::default() };
        let mut shown = strip_block_comments(&text);
        if shown != text {
            shown = shown.trim_start().to_string();
        }
        if shown.trim().is_empty() {
            return;
        }
        if self.keep_details {
            let parsed = crate::agent_import::frontmatter::parse(&raw);
            let content = strip_block_comments(&if parsed.matched { parsed.content } else { raw.clone() });
            self.details.push(MemoryDetail { differs: content != raw, content, raw, globs: globs.clone(), is_rule: rule });
        }
        self.out.push(MemoryFile { path: path.to_path_buf(), text: shown, kind, parent: parent.map(Path::to_path_buf) });
        for include in includes {
            if external || self.inside(&include) {
                self.load(&include, kind, false, depth + 1, Some(path));
            }
        }
    }

    fn rules(&mut self, dir: &Path, kind: MemoryKind) {
        if missing(dir) {
            return;
        }
        let dir = real_path(dir).unwrap_or_else(|| dir.to_path_buf());
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                self.rules(&path, kind);
            } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == "md") {
                self.load(&path, kind, true, 0, None);
            }
        }
    }
}

pub(crate) struct NestedFile {
    pub file: MemoryFile,
    pub content: String,
    pub raw: String,
    pub differs: bool,
    pub globs: Option<Vec<String>>,
    pub is_rule: bool,
}

pub(crate) fn nested_candidates(
    touched: &Path,
    cwd: &Path,
    seen: &mut HashSet<PathBuf>,
    rule_reads: &mut RuleReads,
) -> Vec<NestedFile> {
    if crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_CLAUDE_MDS") || safe_mode() {
        return Vec::new();
    }
    let cwd = normalize_lexically(cwd);
    let touched = normalize_lexically(&if touched.is_absolute() { touched.to_path_buf() } else { cwd.join(touched) });
    let real = |path: &Path| real_path(path).unwrap_or_else(|| path.to_path_buf());
    let real_cwd = real(&cwd);
    // The folders between the session's directory and the file's, top down.
    // A file outside the session's directory has none, unless a link on its
    // way leads back inside.
    let mut anchor = touched.clone();
    if !anchor.starts_with(&cwd) {
        let resolved = touched.parent().map(|parent| real(parent).join(touched.file_name().unwrap_or_default()));
        match resolved {
            Some(path) if path.starts_with(&real_cwd) => anchor = cwd.join(path.strip_prefix(&real_cwd).unwrap_or(&path)),
            _ => {}
        }
    }
    let worktree = anchor.parent().and_then(|parent| crate::nested_memory::worktree_of(parent, &cwd));
    let mut nested_dirs = Vec::new();
    let mut dir = anchor.parent().map(|parent| worktree.as_ref().map_or_else(|| parent.to_path_buf(), |worktree| worktree.to_checkout(parent)));
    while let Some(current) = dir {
        if current == cwd || current.parent().is_none() || !current.starts_with(&cwd) {
            break;
        }
        dir = current.parent().map(Path::to_path_buf);
        let mapped = worktree.as_ref().map_or_else(|| current.clone(), |worktree| worktree.to_worktree(&current));
        if !crate::sandbox::automount::is_automount_root(&mapped) {
            nested_dirs.push(mapped);
        }
    }
    nested_dirs.reverse();
    let mut cwd_dirs: Vec<PathBuf> = cwd.ancestors().filter(|dir| !crate::sandbox::automount::is_automount_root(dir)).map(Path::to_path_buf).collect();
    cwd_dirs.reverse();
    // Rules name the file by its real place under their project.
    let target = touched.parent().map(|parent| real(parent).join(touched.file_name().unwrap_or_default())).unwrap_or_else(|| touched.clone());
    // The rules outside the worktree name the file's place in the checkout
    // (`checkoutTargetPath`); the worktree's own folders name the file itself.
    let outer_target = match (&worktree, touched.parent()) {
        (Some(worktree), Some(parent)) => real(&worktree.to_checkout(parent)).join(touched.file_name().unwrap_or_default()),
        _ => target.clone(),
    };

    let mut loader = MemoryLoader::new(&cwd);
    loader.keep_details = true;
    loader.seen = std::mem::take(seen);
    loader.rule_reads = std::mem::take(rule_reads);
    let user_dir = config_dir();
    loader.conditional = Some(outer_target.clone());
    loader.rule_base = real_cwd.clone();
    loader.rules(&crate::managed_settings::root().join(".claude").join("rules"), MemoryKind::Managed);
    loader.rule_base = real_cwd;
    loader.rules(&user_dir.join("rules"), MemoryKind::User);
    for original in &nested_dirs {
        let dir = configuration_path(original);
        loader.conditional = None;
        loader.load(&dir.join("CLAUDE.md"), MemoryKind::Project, false, 0, None);
        loader.load(&dir.join(".claude").join("CLAUDE.md"), MemoryKind::Project, false, 0, None);
        loader.load(&dir.join("CLAUDE.local.md"), MemoryKind::Local, false, 0, None);
        loader.rules(&dir.join(".claude").join("rules"), MemoryKind::Project);
        loader.conditional = Some(target.clone());
        loader.rule_base = real(original);
        loader.rules(&dir.join(".claude").join("rules"), MemoryKind::Project);
    }
    loader.conditional = Some(outer_target);
    for dir in &cwd_dirs {
        loader.rule_base = real(dir);
        loader.rules(&configuration_path(dir).join(".claude").join("rules"), MemoryKind::Project);
    }
    *seen = std::mem::take(&mut loader.seen);
    *rule_reads = std::mem::take(&mut loader.rule_reads);
    loader
        .out
        .into_iter()
        .zip(loader.details)
        .map(|(file, detail)| NestedFile {
            file,
            content: detail.content,
            raw: detail.raw,
            differs: detail.differs,
            globs: detail.globs,
            is_rule: detail.is_rule,
        })
        .collect()
}

#[cfg(test)]
mod rule_reads_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn an_unreadable_link_does_not_hide_user_rules() {
        let root = std::env::temp_dir().join(format!("user-rules-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink("loop.md", root.join("loop.md")).unwrap();
        std::fs::write(root.join("good.md"), "Keep this rule").unwrap();
        let mut loader = MemoryLoader::new(&root);
        loader.rules(&root, MemoryKind::User);
        assert_eq!(loader.out.len(), 1);
        assert!(loader.out[0].path.ends_with("good.md"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_shared_batch_still_attaches_each_files_own_conditional_rule() {
        let root = std::env::temp_dir().join(format!("rule-reads-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join(".claude/rules")).unwrap();
        std::fs::create_dir_all(root.join("src/a")).unwrap();
        std::fs::create_dir_all(root.join("src/b")).unwrap();
        std::fs::write(root.join(".claude/rules/a.md"), "---\npaths: src/a/**\n---\nrule a\n").unwrap();
        std::fs::write(root.join(".claude/rules/b.md"), "---\npaths: src/b/**\n---\nrule b\n").unwrap();
        let root = crate::platform::canonicalize(&root).unwrap();
        let (mut seen, mut reads) = (HashSet::new(), RuleReads::new());
        let names = |files: Vec<NestedFile>| -> Vec<String> {
            files.iter().map(|nested| nested.file.path.file_name().unwrap().to_string_lossy().into_owned()).collect()
        };
        assert_eq!(names(nested_candidates(&root.join("src/a/x.rs"), &root, &mut seen, &mut reads)), ["a.md"]);
        assert_eq!(names(nested_candidates(&root.join("src/b/y.rs"), &root, &mut seen, &mut reads)), ["b.md"]);
        assert!(nested_candidates(&root.join("src/a/z.rs"), &root, &mut seen, &mut reads).is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}

/// Reads instruction files the way the memory walk does (`claudeMdExcludes`,
/// frontmatter and comments, the size cap, `@` imports after their file, an
/// import outside `cwd` only once approved). A file read once is not read
/// again by the same reader.
pub(crate) struct InstructionReader(MemoryLoader);

impl InstructionReader {
    pub(crate) fn new(cwd: &Path) -> InstructionReader {
        InstructionReader(MemoryLoader::new(cwd))
    }

    /// The file and its imports, or nothing when it is excluded, missing,
    /// blank or already read.
    pub(crate) fn read(&mut self, path: &Path, kind: MemoryKind) -> Vec<MemoryFile> {
        let start = self.0.out.len();
        self.0.load(path, kind, false, 0, None);
        self.0.out.split_off(start)
    }
}

fn memory_body(raw: &str) -> Option<String> {
    let Some(rest) = raw
        .strip_prefix("---\n")
        .or_else(|| raw.strip_prefix("---\r\n"))
    else {
        return Some(raw.to_string());
    };
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        let content = line.trim_end_matches(['\n', '\r']);
        if content == "---" {
            return Some(rest[offset + line.len()..].trim().to_string());
        }
        offset += line.len();
    }
    Some(raw.to_string())
}

fn strip_block_comments(content: &str) -> String {
    use pulldown_cmark::{Event, Parser, Tag};
    if !content.contains("<!--") {
        return content.to_string();
    }
    let mut out = String::with_capacity(content.len());
    let mut done = 0;
    for (event, range) in Parser::new(content).into_offset_iter() {
        if !matches!(event, Event::Start(Tag::HtmlBlock)) || range.start < done {
            continue;
        }
        let block = &content[range.clone()];
        if block.trim_start().starts_with("<!--") && block.contains("-->") {
            let rest = strip_html_comments(block);
            out.push_str(&content[done..range.start]);
            if !rest.trim().is_empty() {
                out.push_str(&rest);
            }
            done = range.end;
        }
    }
    if done == 0 {
        return content.to_string();
    }
    out.push_str(&content[done..]);
    out
}

fn include_paths(text: &str, file: &Path) -> indexmap::IndexSet<PathBuf> {
    use pulldown_cmark::{Event, Parser, Tag, TagEnd, TextMergeStream};
    let base = file.parent().unwrap_or(Path::new("/"));
    let mut found = indexmap::IndexSet::new();
    let mut in_code = false;
    for event in TextMergeStream::new(Parser::new(text)) {
        match event {
            Event::Start(Tag::CodeBlock(_)) => in_code = true,
            Event::End(TagEnd::CodeBlock) => in_code = false,
            Event::Text(text) if !in_code => scan_includes(&text, base, &mut found),
            Event::Html(html) | Event::InlineHtml(html) => {
                let opened = html.trim_start();
                if opened.starts_with("<!--") && opened.contains("-->") {
                    let rest = strip_html_comments(&html);
                    if !rest.trim().is_empty() {
                        scan_includes(&rest, base, &mut found);
                    }
                }
            }
            _ => {}
        }
    }
    found
}

fn strip_html_comments(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find("<!--") {
        let Some(end) = rest[start + 4..].find("-->") else { break };
        out.push_str(&rest[..start]);
        rest = &rest[start + 4 + end + 3..];
    }
    out.push_str(rest);
    out
}

#[test]
fn markdown_imports_drop_sentence_punctuation_only_after_md() {
    let paths = include_paths(
        "See @a.md, @b.MD...). @a.md. @c.txt, @d.md.extra `@ignored.md.` @e.md#part. @f.md/. @g.md/ @g.md//#part @h.txt/ @i.md/!",
        Path::new("root/CLAUDE.md"),
    );
    assert!(paths.into_iter().eq(["a.md", "b.MD", "c.txt,", "d.md.extra", "e.md", "g.md", "h.txt"].map(|name| Path::new("root").join(name))));
}

fn scan_includes(text: &str, base: &Path, found: &mut indexmap::IndexSet<PathBuf>) {
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '@' || (index > 0 && !chars[index - 1].is_whitespace()) {
            index += 1;
            continue;
        }
        let mut raw = String::new();
        let mut at = index + 1;
        while at < chars.len() {
            match chars[at] {
                '\\' if chars.get(at + 1) == Some(&' ') => {
                    raw.push_str("\\ ");
                    at += 2;
                }
                ch if ch.is_whitespace() || ch == '\\' => break,
                ch => {
                    raw.push(ch);
                    at += 1;
                }
            }
        }
        index = at.max(index + 1);
        let raw = raw.split('#').next().unwrap_or_default().replace("\\ ", " ");
        let trimmed = raw.trim_end_matches(['.', ',', ';', ':', '?', '!', ')', '}', ']']);
        if trimmed.len() != raw.len() && trimmed.ends_with('/') {
            continue;
        }
        let raw = if Path::new(trimmed).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("md")) {
            trimmed
        } else {
            raw.as_str()
        };
        if raw.is_empty() {
            continue;
        }
        let first = raw.chars().next().unwrap_or_default();
        let shaped = raw.starts_with("./")
            || raw.starts_with("~/")
            || (raw.starts_with('/') && raw != "/")
            || first.is_ascii_alphanumeric()
            || matches!(first, '.' | '_' | '-');
        if !shaped {
            continue;
        }
        let path = match raw.strip_prefix("~/") {
            Some(rest) => dirs_home().join(rest),
            None => base.join(raw),
        };
        found.insert(normalize_lexically(&path));
    }
}

fn dirs_home() -> PathBuf {
    crate::platform::home_dir().unwrap_or_default()
}

pub(crate) fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

pub fn write_settings_local_rule(cwd: &Path, list: &str, rule: &str) -> Result<()> {
    let wrote = update_settings_file(&local_settings_file(cwd), |object| {
        let permissions = object.entry("permissions").or_insert_with(|| serde_json::json!({}));
        if !permissions.is_object() {
            *permissions = serde_json::json!({});
        }
        let entries = &mut permissions[list];
        if !entries.is_array() {
            *entries = serde_json::json!([]);
        }
        if let Some(rules) = entries.as_array_mut() {
            if !rules.iter().any(|v| v.as_str() == Some(rule)) {
                rules.push(Value::String(rule.to_string()));
            }
        }
        Ok(true)
    })?;
    if wrote {
        queue_local_settings_gitignore_rule(cwd);
    }
    Ok(())
}

pub(crate) fn edit_permission_setting(
    cwd: &Path,
    source: crate::editor_edits::Source,
    key: &str,
    edit: impl FnOnce(Option<&Value>) -> Result<Option<Value>>,
) -> Result<bool> {
    use crate::editor_edits::Source;
    if !setting_source_enabled(source.name()) {
        anyhow::bail!("the permission settings source is disabled");
    }
    let path = match source {
        Source::User => config_dir().join("settings.json"),
        Source::Project | Source::Local => {
            let local = source == Source::Local;
            if !project_trusted(cwd) || grants_gated(cwd, local) {
                anyhow::bail!("the workspace's permission settings are not trusted");
            }
            let folder = if local { local_settings_root(cwd) } else { cwd.to_path_buf() }.join(".claude");
            if std::fs::symlink_metadata(&folder).is_ok_and(|meta| meta.is_symlink()) {
                anyhow::bail!("the workspace settings directory is a symbolic link");
            }
            folder.join(if local { "settings.local.json" } else { "settings.json" })
        }
    };
    let wrote = settings_write::update_settings_object(&path, |object| {
        let old = match object.get("permissions") {
            None => None,
            Some(Value::Object(permissions)) => permissions.get(key),
            Some(_) => anyhow::bail!("permissions in settings is not an object"),
        };
        let Some(value) = edit(old)? else { return Ok(false) };
        set_path_in(object, &["permissions", key], Some(value));
        Ok(true)
    })?;
    if wrote && source == Source::Local {
        queue_local_settings_gitignore_rule(cwd);
    }
    Ok(wrote)
}

pub fn read_global_root() -> Value {
    Value::clone(&global_root_shared())
}

pub fn global_root_shared() -> std::sync::Arc<Value> {
    static EMPTY: std::sync::LazyLock<std::sync::Arc<Value>> = std::sync::LazyLock::new(|| std::sync::Arc::new(serde_json::json!({})));
    read_json_cached(&global_config_path()).filter(|root| root.is_object()).unwrap_or_else(|| EMPTY.clone())
}

pub fn with_global_root<R>(f: impl FnOnce(&Value) -> R) -> R {
    f(&global_root_shared())
}

pub(crate) type JsonFileStamp = (u64, u64, u64, i64, i64, i64, i64);

pub(crate) fn json_file_stamp(path: &Path) -> Option<JsonFileStamp> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).ok()?;
        Some((meta.dev(), meta.ino(), meta.size(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec()))
    }
    // libuv's `fs__stat_handle` fills the volume serial, file index and
    // change time on Windows, so a rewrite that keeps the size and modified
    // time still shows.
    #[cfg(not(unix))]
    {
        use crate::platform::MetadataExt;
        let meta = crate::platform::stat(path).ok()?;
        Some((meta.dev(), meta.ino(), meta.size(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec()))
    }
}

struct KeptJson {
    stamp: JsonFileStamp,
    settled: bool,
    bytes: Vec<u8>,
    parsed: Option<std::sync::Arc<Value>>,
}

static KEPT_JSON: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<PathBuf, KeptJson>>> =
    std::sync::LazyLock::new(Default::default);

fn forget_json_cached(path: &Path) {
    if let Ok(mut kept) = KEPT_JSON.lock() {
        kept.remove(path);
    }
}

pub(crate) fn read_json_cached(path: &Path) -> Option<std::sync::Arc<Value>> {
    if let Some(saved) = batch_view(path) {
        return Some(saved);
    }
    let started = std::time::SystemTime::now();
    let before = json_file_stamp(path);
    if let Some(stamp) = before {
        let kept = KEPT_JSON.lock().ok();
        if let Some(entry) = kept.as_ref().and_then(|kept| kept.get(path)).filter(|entry| entry.settled && entry.stamp == stamp) {
            return entry.parsed.clone();
        }
    }
    let bytes = std::fs::read(path).ok()?;
    let same = KEPT_JSON.lock().ok().and_then(|kept| kept.get(path).filter(|entry| entry.bytes == bytes).map(|entry| entry.parsed.clone()));
    let parsed = same.unwrap_or_else(|| {
        std::str::from_utf8(&bytes).ok().and_then(|text| serde_json::from_str::<Value>(text).ok()).map(std::sync::Arc::new)
    });
    if let Some(stamp) = before.filter(|stamp| json_file_stamp(path) == Some(*stamp)) {
        let settled = started
            .duration_since(std::time::UNIX_EPOCH)
            .is_ok_and(|now| stamps_settled(&stamp, now));
        if let Ok(mut kept) = KEPT_JSON.lock() {
            kept.insert(path.to_path_buf(), KeptJson { stamp, settled, bytes, parsed: parsed.clone() });
        }
    }
    parsed
}

pub(crate) fn stamps_settled(stamp: &JsonFileStamp, now: std::time::Duration) -> bool {
    let fine = cfg!(unix) && (stamp.4 != 0 || stamp.6 != 0);
    if !fine {
        return stamp.3.max(stamp.5) < now.as_secs() as i64 - 1;
    }
    let nanos = |secs: i64, nsec: i64| i128::from(secs) * 1_000_000_000 + i128::from(nsec);
    let changed = nanos(stamp.3, stamp.4).max(nanos(stamp.5, stamp.6));
    changed < now.as_nanos() as i128 - 100_000_000
}

pub fn global_theme() -> Option<String> {
    global_root_shared()
        .get("theme")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn update_global<F: FnOnce(&mut serde_json::Map<String, Value>)>(f: F) {
    let saved = transact_global(|root| {
        f(root.as_object_mut().expect("global config is an object"));
        Ok(())
    });
    if saved.is_err_and(|error| error.is::<ConfigLockContended>()) {
        config_write_skipped("save_global", false);
    }
}

pub fn stash_used() -> bool {
    global_root_shared().get("hasUsedStash").and_then(Value::as_bool).unwrap_or(false)
}

pub fn mark_stash_used() {
    if stash_used() {
        return;
    }
    update_global(|object| {
        object.insert("hasUsedStash".into(), Value::Bool(true));
    });
}

pub fn count_auto_mode_denial(cap: u64) {
    let count = global_root_shared().pointer("/autoModeEnvSetup/denials").and_then(Value::as_u64).unwrap_or(0);
    if count >= cap {
        return;
    }
    update_global(|object| {
        let mut setup = match object.get("autoModeEnvSetup") {
            Some(Value::Object(setup)) => setup.clone(),
            _ => serde_json::Map::new(),
        };
        let count = setup.get("denials").and_then(Value::as_u64).unwrap_or(0);
        if count >= cap {
            return;
        }
        setup.insert("denials".into(), Value::from(count + 1));
        object.insert("autoModeEnvSetup".into(), Value::Object(setup));
    });
}

pub fn onboarding_complete() -> bool {
    global_root_shared()
        .get("hasCompletedOnboarding")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub fn mark_onboarding_complete() {
    update_global(|object| {
        object.insert("hasCompletedOnboarding".into(), Value::Bool(true));
        object.insert("lastOnboardingVersion".into(), Value::String(VERSION.into()));
    });
}

pub fn auto_default_notice_seen() -> bool {
    global_root_shared()
        .get("hasSeenAutoDefaultNotice")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub fn auto_mode_entry_warning_seen() -> bool {
    global_root_shared()
        .get("hasSeenAutoModeEntryWarning")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub fn mark_global_flag(key: &str) {
    if global_root_shared().get(key) == Some(&Value::Bool(true)) {
        return;
    }
    update_global(|object| {
        object.insert(key.into(), Value::Bool(true));
    });
}

pub fn auto_classifier_notice_seen() -> bool {
    global_root_shared()
        .get("autoModeClassifierBillingNoticeAcknowledgedAt")
        .is_some()
}

pub fn acknowledge_auto_classifier_notice() {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default();
    update_global(|object| {
        object.insert(
            "autoModeClassifierBillingNoticeAcknowledgedAt".into(),
            serde_json::json!(ms),
        );
    });
}

fn bump_startups(object: &mut serde_json::Map<String, Value>) {
    let count = object.get("numStartups").and_then(Value::as_u64).unwrap_or_default();
    object.insert("numStartups".into(), Value::from(count.saturating_add(1)));
}

pub fn record_session_start(cwd: &std::path::Path, show_auto_notice: bool, show_auto_warning: bool, mark_release_notes_seen: bool) {
    let key = project_config_key(cwd);
    let plugins: Vec<String> = crate::skills::installed_plugins_with_ids(cwd).into_iter().map(|(_, _, id)| id).collect();
    coalesced(|| {
        let saved = transact_global(|root| {
            let object = root.as_object_mut().expect("global config is an object");
            bump_startups(object);
            if mark_release_notes_seen {
                object.insert("lastReleaseNotesSeen".into(), serde_json::json!(VERSION));
            }
            if show_auto_notice {
                object.insert("hasSeenAutoDefaultNotice".into(), Value::Bool(true));
            }
            if show_auto_warning {
                object.insert("hasSeenAutoModeEntryWarning".into(), Value::Bool(true));
            }
            if !object.get("userID").is_some_and(valid_user_id) {
                object.insert("userID".into(), serde_json::json!(fresh_hex_id()));
            }
            let entry = project_entry(object, &key);
            entry.insert("lastGracefulShutdown".into(), Value::Bool(false));
            entry.insert("lastVersionBase".into(), serde_json::json!(VERSION));
            Ok(())
        });
        if saved.as_ref().is_err_and(|error| error.is::<ConfigLockContended>()) {
            config_write_skipped("save_project", true);
            reenqueue_crash_marker(key);
        }
        seed_feature_cache();
        record_interactive_plugin_usage();
        crate::plugin_usage::seed(&plugins);
    });
}

pub fn record_graceful_shutdown(cwd: &std::path::Path) {
    let key = project_config_key(cwd);
    GRACEFUL_EXIT_STAMPED.lock().unwrap_or_else(|error| error.into_inner()).push(key.clone());
    update_global(|object| {
        project_entry(object, &key).insert("lastGracefulShutdown".into(), Value::Bool(true));
    });
}

const CONFIG_CRASH_MARKER_REENQUEUE_DELAYS_MS: [u64; 2] = [30_000, 120_000];

static GRACEFUL_EXIT_STAMPED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn reenqueue_crash_marker(key: String) {
    std::thread::spawn(move || {
        for (attempt, delay) in CONFIG_CRASH_MARKER_REENQUEUE_DELAYS_MS.iter().enumerate() {
            std::thread::sleep(std::time::Duration::from_millis(*delay));
            if GRACEFUL_EXIT_STAMPED.lock().unwrap_or_else(|error| error.into_inner()).contains(&key) {
                return;
            }
            let saved = transact_global(|root| {
                let entry = project_entry(root.as_object_mut().expect("global config is an object"), &key);
                entry.insert("lastGracefulShutdown".into(), Value::Bool(false));
                entry.insert("lastVersionBase".into(), serde_json::json!(VERSION));
                Ok(())
            });
            match saved {
                Ok(()) => return,
                Err(error) if error.is::<ConfigLockContended>() => {
                    config_write_skipped("save_project", attempt + 1 < CONFIG_CRASH_MARKER_REENQUEUE_DELAYS_MS.len());
                }
                Err(error) => {
                    crate::skills::debug_log_at("ERROR", &format!("Crash-marker config re-enqueue failed: {error}"));
                    return;
                }
            }
        }
    });
}

pub fn record_session_totals(cwd: &std::path::Path, fields: &[(&str, Value)]) {
    let key = project_config_key(cwd);
    update_global(|object| {
        let entry = project_entry(object, &key);
        for (name, value) in fields {
            if value.is_null() {
                entry.shift_remove(*name);
            } else {
                entry.insert((*name).to_string(), value.clone());
            }
        }
    });
}

pub fn project_config_key(cwd: &Path) -> String {
    // `repo_root` or else `repository_folder`: both answer a checkout's
    // `.git` folder with its parent, so the latter alone is the same key.
    project_config_key_of(cwd, git_common_dir(cwd).as_deref())
}

fn project_config_key_of(cwd: &Path, common: Option<&Path>) -> String {
    let path = common.and_then(repository_folder_of);
    config_key_text(path.as_deref().unwrap_or(cwd))
}

#[cfg(any(windows, test))]
fn windows_project_path(path: &str) -> String {
    let mut key = path.replace('\\', "/");
    // VS Code supplies a lowercase drive. Components below the drive can
    // be case-sensitive, so folding the whole key would also widen trust.
    if crate::platform::shell::drive_rooted(&key) {
        key[..1].make_ascii_uppercase();
    }
    key
}

pub(crate) fn config_key_text(path: &Path) -> String {
    #[cfg(windows)]
    {
        windows_project_path(&crate::node_path::normalize(&path.to_string_lossy()))
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().into_owned()
    }
}

pub fn trust_key(cwd: &Path) -> String {
    // Write the same key that trust_walk checks, including expanded 8.3 names.
    #[cfg(windows)]
    let resolved = crate::platform::canonicalize(cwd).ok();
    #[cfg(windows)]
    let cwd = resolved.as_deref().unwrap_or(cwd);
    let common = git_common_dir(cwd);
    common.as_deref().and_then(bare_key_of).unwrap_or_else(|| project_config_key_of(cwd, common.as_deref()))
}

pub fn project_entry<'a>(
    object: &'a mut serde_json::Map<String, Value>,
    key: &str,
) -> &'a mut serde_json::Map<String, Value> {
    let projects = object
        .entry("projects")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !projects.is_object() {
        *projects = Value::Object(serde_json::Map::new());
    }
    let entry = projects
        .as_object_mut()
        .expect("projects is an object")
        .entry(key.to_string())
        .or_insert(Value::Null);
    if entry.is_null() {
        *entry = serde_json::json!({
            "allowedTools": [],
            "mcpContextUris": [],
            "mcpServers": {},
            "enabledMcpjsonServers": [],
            "disabledMcpjsonServers": [],
            "hasTrustDialogAccepted": false,
            "hasClaudeMdExternalIncludesApproved": false,
            "hasClaudeMdExternalIncludesWarningShown": false
        });
    }
    if !entry.is_object() {
        *entry = Value::Object(serde_json::Map::new());
    }
    entry.as_object_mut().expect("project entry is an object")
}

/// Persist a digest of the complete key. Storing the last 20 characters
/// exposed short keys verbatim and conflated keys with a common suffix.
pub fn key_fingerprint(key: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{:x}", Sha256::digest(key.as_bytes()))
}

#[cfg(test)]
#[test]
fn api_key_approval_uses_the_whole_key_without_persisting_it() {
    let suffix = "shared-secret-suffix";
    assert!(!key_fingerprint(suffix).contains(suffix));
    assert_ne!(key_fingerprint(&format!("a{suffix}")), key_fingerprint(&format!("b{suffix}")));
    assert_eq!(key_fingerprint("abc"), "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

pub fn env_key_approved() -> bool {
    let key = std::env::var("ANTHROPIC_API_KEY").unwrap_or_default();
    !key.trim().is_empty() && key_response(&key) == Some(true)
}

pub fn key_response(key: &str) -> Option<bool> {
    let fingerprint = key_fingerprint(key);
    // Read in place: the screen asks this every pass, and a copy of the
    // whole global config each time costs more than the lookup.
    let root = read_json_cached(&global_config_path())?;
    let responses = root.get("customApiKeyResponses")?;
    if responses
        .get("approved")
        .and_then(Value::as_array)
        .is_some_and(|list| list.iter().any(|v| v.as_str() == Some(fingerprint.as_str())))
    {
        return Some(true);
    }
    if responses
        .get("rejected")
        .and_then(Value::as_array)
        .is_some_and(|list| list.iter().any(|v| v.as_str() == Some(fingerprint.as_str())))
    {
        return Some(false);
    }
    None
}

fn update_key_response(object: &mut serde_json::Map<String, Value>, fingerprint: &str, approve: bool) {
    let entry = object.entry("customApiKeyResponses")
        .or_insert_with(|| serde_json::json!({"approved": [], "rejected": []}));
    if let Some(map) = entry.as_object_mut() {
        let keep = if approve { "approved" } else { "rejected" };
        let drop_name = if approve { "rejected" } else { "approved" };
        for name in [keep, drop_name] {
            let list = map.entry(name).or_insert_with(|| Value::Array(Vec::new()));
            if let Some(array) = list.as_array_mut() {
                array.retain(|v| v.as_str() != Some(fingerprint));
                if name == keep {
                    array.push(Value::String(fingerprint.to_string()));
                }
            }
        }
    }
}

pub fn record_key_response(key: &str, approve: bool) {
    let fingerprint = key_fingerprint(key);
    update_global(|object| update_key_response(object, &fingerprint, approve));
}

pub(crate) fn record_key_response_checked(key: &str, approve: bool) -> Result<()> {
    let fingerprint = key_fingerprint(key);
    transact_global(|root| {
        let object = root.as_object_mut().context("Global config must be an object")?;
        if let Some(responses) = object.get("customApiKeyResponses") {
            let map = responses.as_object().context("API key responses must be an object")?;
            for name in ["approved", "rejected"] {
                if map.get(name).is_some_and(|value| !value.is_array()) {
                    anyhow::bail!("API key responses must be arrays");
                }
            }
        }
        update_key_response(object, &fingerprint, approve);
        Ok(())
    })
}

pub(crate) fn merge_plugin_usage(uses: &[(String, u64, i64)]) {
    if uses.is_empty() {
        return;
    }
    update_global(|object| {
        let startups = object.get("numStartups").cloned().unwrap_or(Value::Null);
        let usage = object.entry("pluginUsage").or_insert_with(|| serde_json::json!({}));
        let Some(usage) = usage.as_object_mut() else { return };
        for (key, count, last_used) in uses {
            let previous = usage.get(key).and_then(|row| row.get("usageCount")).and_then(Value::as_u64).unwrap_or(0);
            let mut row = serde_json::json!({"usageCount": previous.saturating_add(*count), "lastUsedAt": last_used});
            row["lastUsedNumStartups"] = if startups.is_null() { serde_json::json!(0) } else { startups.clone() };
            usage.insert(key.clone(), row);
        }
    });
}

pub(crate) fn merge_plugin_seed(ids: &[String], last_used_at: i64) {
    if ids.is_empty() {
        return;
    }
    update_global(|object| {
        let startups = object.get("numStartups").cloned().unwrap_or(Value::Null);
        let usage = object.entry("pluginUsage").or_insert_with(|| serde_json::json!({}));
        let Some(usage) = usage.as_object_mut() else { return };
        for id in ids {
            if usage.contains_key(id) {
                continue;
            }
            let mut row = serde_json::json!({"usageCount": 0, "lastUsedAt": last_used_at});
            row["lastUsedNumStartups"] = if startups.is_null() { serde_json::json!(0) } else { startups.clone() };
            usage.insert(id.clone(), row);
        }
    });
}

pub fn record_skill_usage(name: &str) {
    crate::plugin_monitors::skill_invoked(name);
    let now = chrono::Utc::now().timestamp_millis();
    update_global(|object| {
        let entry = object
            .entry("skillUsage")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(map) = entry.as_object_mut() {
            let row = map
                .entry(name.to_string())
                .or_insert_with(|| serde_json::json!({"usageCount": 0, "lastUsedAt": now}));
            if let Some(fields) = row.as_object_mut() {
                let count = fields
                    .get("usageCount")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                fields.insert("usageCount".into(), serde_json::json!(count.saturating_add(1)));
                fields.insert("lastUsedAt".into(), serde_json::json!(now));
            }
        }
    });
}

pub fn skill_usage_ranked() -> Vec<(String, i64, i64)> {
    let root = global_root_shared();
    let Some(map) = root.get("skillUsage").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out: Vec<(String, i64, i64)> = map
        .iter()
        .map(|(name, entry)| {
            let count = entry
                .get("usageCount")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let at = entry
                .get("lastUsedAt")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            (name.clone(), count, at)
        })
        .collect();
    out.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

pub fn skill_usage() -> Vec<(String, i64)> {
    let root = global_root_shared();
    let Some(map) = root.get("skillUsage").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out: Vec<(String, i64)> = map
        .iter()
        .filter_map(|(name, entry)| {
            let at = entry.get("lastUsedAt").and_then(Value::as_i64)?;
            Some((name.clone(), at))
        })
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

static SESSION_TRUST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn trust_session() {
    SESSION_TRUST.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub fn project_trusted(cwd: &std::path::Path) -> bool {
    if SESSION_TRUST.load(std::sync::atomic::Ordering::SeqCst) {
        return true;
    }
    persisted_project_trust(cwd)
}

pub(crate) fn persisted_project_trust(cwd: &Path) -> bool {
    if crate::argv_fast::ignoring_persisted_trust() {
        return false;
    }
    let root = read_json_cached(&global_config_path());
    trust_walk(cwd, |key| trust_accepted(root.as_deref(), key))
}

fn trust_accepted(root: Option<&Value>, key: &str) -> bool {
    root.filter(|root| root.is_object())
        .and_then(|root| root.get("projects"))
        .and_then(|projects| projects.get(key))
        .and_then(|entry| entry.get("hasTrustDialogAccepted"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub(crate) fn trust_would_cover(key: &str, dir: &Path) -> bool {
    trust_walk(dir, |accepted| accepted == key)
}

fn trust_walk(cwd: &Path, accepted: impl Fn(&str) -> bool) -> bool {
    let resolved = crate::platform::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let common = git_common_dir(&resolved);
    if let Some(key) = common.as_deref().and_then(bare_key_of) {
        return accepted(&key);
    }
    let bound = common
        .as_deref()
        .filter(|dir| dir.file_name().is_some_and(|name| name == ".git"))
        .and_then(Path::parent)
        .map(|bound| crate::platform::canonicalize(bound).unwrap_or_else(|_| bound.to_path_buf()));
    if let Some(bound) = bound.as_deref().filter(|bound| !resolved.starts_with(bound)) {
        return accepted(&config_key_text(bound));
    }
    let mut dir = Some(resolved.as_path());
    while let Some(path) = dir {
        if bound.as_deref().is_some_and(|bound| !path.starts_with(bound)) {
            return false;
        }
        if accepted(&config_key_text(path)) {
            return true;
        }
        dir = path.parent();
    }
    false
}

fn json_pointer_escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

pub fn explicitly_trusted(dir: &std::path::Path) -> bool {
    if crate::argv_fast::ignoring_persisted_trust() {
        return false;
    }
    let key = trust_key(&crate::platform::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()));
    trust_accepted(read_json_cached(&global_config_path()).as_deref(), &key)
}

static GATED_FOLDERS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn gate_key(dir: &Path) -> PathBuf {
    crate::platform::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
}

pub fn gate_folder(dir: &Path) {
    let mut gated = GATED_FOLDERS.lock().unwrap_or_else(|error| error.into_inner());
    let key = gate_key(dir);
    if !gated.contains(&key) {
        gated.push(key);
    }
}

pub fn lift_folder_gate(dir: &Path) {
    let key = gate_key(dir);
    GATED_FOLDERS.lock().unwrap_or_else(|error| error.into_inner()).retain(|gated| *gated != key);
}

fn folder_gated(dir: &Path) -> bool {
    GATED_FOLDERS.lock().unwrap_or_else(|error| error.into_inner()).contains(&gate_key(dir))
}

fn grants_gated(dir: &Path, local: bool) -> bool {
    folder_gated(dir) && (!local || local_settings_tracked(&gate_key(dir)))
}

pub(crate) fn local_settings_tracked(cwd: &Path) -> bool {
    git_read_command(cwd)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .args(["ls-files", "--error-unmatch", "--", ".claude/settings.local.json"])
        .output()
        .is_ok_and(|out| out.status.success())
}

pub fn declares_gated_grants(dir: &Path) -> bool {
    let declared = |file: &str, local: bool| {
        let Some(value) = std::fs::read_to_string(dir.join(".claude").join(file)).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok()) else {
            return false;
        };
        let listed = |key: &str| value.pointer(&format!("/permissions/{key}")).and_then(Value::as_array).is_some_and(|list| !list.is_empty());
        (listed("allow") || listed("additionalDirectories")) && (!local || local_settings_tracked(dir))
    };
    declared("settings.json", false) || declared("settings.local.json", true)
}

pub fn trust_project(cwd: &std::path::Path) {
    let key = trust_key(cwd);
    update_global(|object| {
        project_entry(object, &key).insert("hasTrustDialogAccepted".into(), Value::Bool(true));
    });
}

pub fn set_config_setting(key: &str, value: Value) {
    let _ = update_settings_file(&config_dir().join("settings.json"), |object| {
        object.insert(key.to_string(), value);
        Ok(true)
    });
}

pub fn read_config_root() -> Value {
    std::fs::read_to_string(config_dir().join("settings.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}))
}

pub(crate) fn set_user_env(updates: Vec<(&'static str, Option<String>)>) -> Result<()> {
    update_settings_file(&config_dir().join("settings.json"), |object| {
        for (key, value) in updates {
            set_path_in(object, &["env", key], value.map(Value::String));
        }
        Ok(true)
    })
    .map(drop)
}

pub fn set_config_path(path: &[&str], value: Option<Value>) {
    let _ = set_settings_path(&config_dir().join("settings.json"), path, value);
}

fn set_settings_path(file: &Path, path: &[&str], value: Option<Value>) -> Result<bool> {
    let Some((_, parents)) = path.split_last() else { return Ok(false) };
    update_settings_file(file, |object| {
        if value.is_none() {
            let mut node = &*object;
            for key in parents {
                match node.get(*key).and_then(Value::as_object) {
                    Some(child) => node = child,
                    None => return Ok(false),
                }
            }
        }
        set_path_in(object, path, value);
        Ok(true)
    })
}

pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        anyhow::bail!("refusing to replace symlinked settings file: {}", path.display());
    }
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("settings.json");
    let temp = parent.join(format!(".{name}.tmp.{}", uuid::Uuid::new_v4().simple()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        options.mode(0o600).custom_flags(crate::platform::O_NOFOLLOW);
    }
    let result = (|| -> Result<()> {
        use std::io::Write;
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        note_settings_write(path);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

pub fn set_global_setting(key: &str, value: Value) {
    update_global(|object| {
        object.insert(key.to_string(), value);
    });
}

fn read_object(path: &std::path::Path) -> serde_json::Map<String, Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| match value {
            Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default()
}

pub(crate) fn set_path_in(object: &mut serde_json::Map<String, Value>, path: &[&str], value: Option<Value>) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let mut node = object;
    for key in parents {
        if !node.get(*key).map(Value::is_object).unwrap_or(false) {
            if value.is_none() {
                return;
            }
            node.insert((*key).to_string(), serde_json::json!({}));
        }
        node = node
            .get_mut(*key)
            .and_then(Value::as_object_mut)
            .expect("object just created");
    }
    match value {
        Some(value) => node.insert((*last).to_string(), value),
        None => node.shift_remove(*last),
    };
}

pub(crate) fn transact_user_settings(
    f: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<()>,
) -> Result<()> {
    update_settings_file(&config_dir().join("settings.json"), |object| f(object).map(|()| true)).map(drop)
}

pub(crate) fn transact_local_settings(
    cwd: &Path,
    f: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<()>,
) -> Result<()> {
    let wrote = update_settings_file(&local_settings_file(cwd), |object| f(object).map(|()| true))?;
    if wrote {
        queue_local_settings_gitignore_rule(cwd);
    }
    Ok(())
}

pub fn set_global_path(path: &[&str], value: Option<Value>) {
    update_global(|object| set_path_in(object, path, value));
}

pub fn set_local_path(cwd: &std::path::Path, path: &[&str], value: Option<Value>) {
    if set_settings_path(&local_settings_file(cwd), path, value).unwrap_or(false) {
        queue_local_settings_gitignore_rule(cwd);
    }
}

pub fn set_user_path(path: &[&str], value: Option<Value>) {
    set_config_path(path, value);
}

pub fn project_settings(cwd: &std::path::Path) -> Value {
    Value::Object(read_object(&project_config_root().unwrap_or(cwd).join(".claude").join("settings.json")))
}

pub fn local_settings(cwd: &std::path::Path) -> Value {
    Value::Object(read_object(&local_settings_file(cwd)))
}

#[cfg(test)]
mod zz_usage_probe {
    #[test]
    fn dump_usage() {
        let rows = super::skill_usage_ranked();
        println!("USAGE({}) {:?}", rows.len(), &rows[..rows.len().min(5)]);
    }
}

#[cfg(test)]
mod zz_usage_rank {
    #[test]
    fn zz_rank() {
        let rows = super::skill_usage_ranked();
        eprintln!("ROWS {:?}", rows);
    }
}

#[cfg(test)]
mod growthbook_attribute_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn capture_oracle_cases() {
        if let Ok(case) = std::env::var("GROWTHBOOK_ATTRIBUTE_CASE") {
            let attrs = growthbook_attributes("test-session", true);
            let mut expected = json!({
                "id": "a".repeat(64),
                "sessionId": "test-session",
                "deviceID": "a".repeat(64),
                "platform": "linux",
                "userType": "external",
                "appVersion": VERSION,
                "entrypoint": "sdk-cli",
                "hasRemoteEnvironment": true
            });
            match case.as_str() {
                "actions-false" | "actions-zero" | "actions-garbage" => {
                    expected["apiBaseUrlHost"] = json!("127.0.0.1:3456");
                }
                "actions-true" | "actions-on" => {
                    expected["apiBaseUrlHost"] = json!("127.0.0.1:3456");
                    expected["entrypoint"] = json!("claude-code-github-action");
                    expected["githubActionsMetadata"] = json!({
                        "actor": "alice",
                        "actorId": "42"
                    });
                }
                "userinfo" => {
                    expected["apiBaseUrlHost"] = json!("127.0.0.1:3456");
                }
                "query" => {
                    expected["apiBaseUrlHost"] = json!("example.invalid");
                }
                "uuid-trim" => {
                    expected["apiBaseUrlHost"] = json!("127.0.0.1:3456");
                    expected["accountUUID"] = json!("account-id");
                    expected["organizationUUID"] = json!("org-id");
                }
                "uuid-blank" | "entry-blank" => {
                    expected["apiBaseUrlHost"] = json!("127.0.0.1:3456");
                }
                "entry-trim" => {
                    expected["apiBaseUrlHost"] = json!("127.0.0.1:3456");
                    expected["entrypoint"] = json!("remote");
                }
                "id-invalid" | "id-object" => {
                    let stored = read_global_root();
                    let id = stored.get("userID").expect("replacement user ID");
                    assert!(valid_user_id(id));
                    expected["id"] = id.clone();
                    expected["deviceID"] = id.clone();
                }
                "remote-session" => {
                    expected["sessionOrigin"] = json!("claude_ai_chat");
                    expected["hasUsedRemoteSession"] = json!(true);
                }
                "default-host" | "invalid-url" => {}
                _ => panic!("unknown attribute fixture"),
            }
            assert_eq!(Value::Object(attrs), expected, "fixture {case}");
            return;
        }

        for case in [
            "actions-false", "actions-zero", "actions-garbage", "actions-true",
            "actions-on", "userinfo", "query", "default-host", "invalid-url",
            "uuid-trim", "uuid-blank", "entry-trim", "entry-blank",
            "id-invalid", "id-object", "remote-session",
        ] {
            let dir = std::env::temp_dir().join(format!("growthbook-attributes-{}", uuid::Uuid::new_v4()));
            let config = dir.join("config");
            std::fs::create_dir_all(&config).unwrap();
            let mut global = json!({
                "userID": if case == "id-invalid" { "invalid".to_string() } else { "a".repeat(64) },
                "hasUsedRemoteSession": true,
                "hasRemoteEnvironment": true
            });
            if case == "id-object" {
                global["userID"] = json!({"toString": false});
            }
            if case == "remote-session" {
                let key = config_key_text(&crate::platform::canonicalize(&dir).unwrap());
                global["projects"][key.as_str()] = json!({ "hasUsedRemoteSession": true });
            }
            std::fs::write(config.join(".claude.json"), global.to_string()).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child.args(["--exact", "config::growthbook_attribute_tests::capture_oracle_cases", "--nocapture"])
                .env_clear()
                .env("PATH", &dir)
                .env("HOME", &dir)
                .env("CLAUDE_CONFIG_DIR", &config)
                .env("GROWTHBOOK_ATTRIBUTE_CASE", case)
                .env("CLAUDE_CODE_HOST_PLATFORM", "linux")
                .env("CLAUDE_CODE_SESSION_ORIGIN", "origin");
            match case {
                "actions-false" | "actions-zero" | "actions-garbage" => {
                    let value = match case {
                        "actions-zero" => "0",
                        "actions-garbage" => "banana",
                        _ => "false",
                    };
                    child.env("ANTHROPIC_BASE_URL", "http://127.0.0.1:3456")
                        .env("GITHUB_ACTIONS", value)
                        .env("CLAUDE_CODE_ACTION", "false");
                }
                "actions-true" | "actions-on" => {
                    let value = if case == "actions-on" { "on" } else { "yes" };
                    child.env("ANTHROPIC_BASE_URL", "http://127.0.0.1:3456")
                        .env("GITHUB_ACTIONS", value)
                        .env("GITHUB_ACTOR", " alice ")
                        .env("GITHUB_ACTOR_ID", " 42 ")
                        .env("GITHUB_REPOSITORY", "  ")
                        .env("CLAUDE_CODE_ACTION", "yes");
                }
                "userinfo" => {
                    child.env("ANTHROPIC_BASE_URL", "http://user:pass@127.0.0.1:3456/v1");
                }
                "query" => {
                    child.env("ANTHROPIC_BASE_URL", "https://example.invalid?x=y");
                }
                "uuid-trim" | "uuid-blank" => {
                    let (account, org) = if case == "uuid-trim" {
                        ("  account-id  ", "  org-id  ")
                    } else {
                        ("   ", "   ")
                    };
                    child.env("ANTHROPIC_BASE_URL", "http://127.0.0.1:3456")
                        .env("CLAUDE_CODE_ACCOUNT_UUID", account)
                        .env("CLAUDE_CODE_ORGANIZATION_UUID", org);
                }
                "entry-trim" | "entry-blank" => {
                    let value = if case == "entry-trim" { "  remote  " } else { "   " };
                    child.env("ANTHROPIC_BASE_URL", "http://127.0.0.1:3456")
                        .env("CLAUDE_CODE_ENTRYPOINT", value);
                }
                "default-host" => {
                    child.env("ANTHROPIC_BASE_URL", "https://API.ANTHROPIC.COM:443/custom");
                }
                "invalid-url" => {
                    child.env("ANTHROPIC_BASE_URL", "not-a-url");
                }
                "id-invalid" | "id-object" => {}
                "remote-session" => {
                    child.env("CLAUDE_CODE_SESSION_ORIGIN", " claude_ai_chat ");
                }
                _ => unreachable!(),
            }
            let output = child.current_dir(&dir).output().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            assert!(output.status.success(), "fixture {case}: {} {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        }
    }
}

#[cfg(test)]
mod private_write_tests {
    use super::write_private_atomic;
    use crate::platform::DirBuilderExt;

    #[test]
    fn checked_settings_keep_invalid_or_failed_updates_unchanged() {
        let dir = std::env::temp_dir().join(format!("settings-txn-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        std::fs::write(&file, b"{\"verbose\":true}\n").unwrap();
        let error = super::update_settings_file(&file, |object| {
            super::set_path_in(object, &["verbose"], Some(serde_json::json!(false)));
            Err(anyhow::anyhow!("simulated update failure"))
        });
        assert!(error.is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"{\"verbose\":true}\n");
        std::fs::write(&file, b"{invalid").unwrap();
        assert!(super::update_settings_file(&file, |_| Ok(true)).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"{invalid");
        let impossible = file.join("settings.local.json");
        assert!(super::update_settings_file(&impossible, |_| Ok(true)).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checked_user_removal_preserves_other_keys_in_order() {
        let dir = std::env::temp_dir().join(format!("settings-txn-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        std::fs::write(&file, b"{\"unknownZ\":1,\"removeMe\":true,\"unknownA\":2}\n").unwrap();
        super::update_settings_file(&file, |object| {
            super::set_path_in(object, &["removeMe"], None);
            Ok(true)
        }).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        let keys: Vec<_> = value.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["unknownZ", "unknownA"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checked_settings_report_atomic_replace_failure() {
        let dir = std::env::temp_dir().join(format!("settings-txn-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.local.json");
        let saved = dir.join("original");
        std::fs::write(&file, b"{\"prefersReducedMotion\":true}\n").unwrap();
        let result = super::update_settings_file(&file, |object| {
            super::set_path_in(object, &["prefersReducedMotion"], Some(serde_json::json!(false)));
            std::fs::rename(&file, &saved)?;
            std::fs::create_dir(&file)?;
            Ok(true)
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(&saved).unwrap(), b"{\"prefersReducedMotion\":true}\n");
        assert!(file.is_dir());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checked_settings_refuse_to_read_or_replace_symlink() {
        let dir = std::env::temp_dir().join(format!("settings-txn-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        let file = dir.join("settings.local.json");
        std::fs::write(&target, b"{\"prefersReducedMotion\":true}\n").unwrap();
        crate::platform::symlink(&target, &file).unwrap();
        assert!(super::update_settings_file(&file, |object| {
            super::set_path_in(object, &["prefersReducedMotion"], Some(serde_json::json!(false)));
            Ok(true)
        }).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"{\"prefersReducedMotion\":true}\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn writes_0600_and_replaces_contents() {
        let dir = std::env::temp_dir().join(format!("pw-{}", uuid::Uuid::new_v4().simple()));
        let file = dir.join("settings.json");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, "old").unwrap();
        crate::platform::set_mode(&file, 0o644).unwrap();
        write_private_atomic(&file, b"{}\n").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{}\n");
        #[cfg(unix)]
        assert_eq!(crate::platform::mode(&std::fs::metadata(&file).unwrap()) & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_symlinked_target() {
        let dir = std::env::temp_dir().join(format!("pw-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("elsewhere");
        std::fs::write(&target, "keep").unwrap();
        let file = dir.join("settings.json");
        crate::platform::symlink(&target, &file).unwrap();
        assert!(write_private_atomic(&file, b"x").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn provider_env_batch_preserves_order_and_refuses_symlinks() {
        const CHILD: &str = "PROVIDER_ENV_BATCH_TEST";
        const ROOT: &str = "PROVIDER_ENV_BATCH_ROOT";
        const TEST: &str = "config::private_write_tests::provider_env_batch_preserves_order_and_refuses_symlinks";
        let Some(nonce) = std::env::var_os(CHILD) else {
            let nonce = uuid::Uuid::new_v4().simple().to_string();
            let dir = std::env::temp_dir().join(format!("provider-env-{nonce}"));
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            std::fs::write(dir.join("owner"), &nonce).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST])
                .env(CHILD, &nonce)
                .env(ROOT, &dir)
                .env("CLAUDE_CONFIG_DIR", &dir)
                .output()
                .unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        };
        let nonce = nonce.to_str().expect("invalid child nonce");
        assert!(nonce.len() == 32 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
        assert!(crate::argv::args().skip(1).eq(["--exact", TEST]));
        let root = std::path::PathBuf::from(std::env::var_os(ROOT).expect("missing child root"));
        assert_eq!(root, std::env::temp_dir().join(format!("provider-env-{nonce}")));
        assert_eq!(super::config_dir(), root);
        assert!(std::fs::symlink_metadata(&root).unwrap().file_type().is_dir());
        let marker = root.join("owner");
        assert!(std::fs::symlink_metadata(&marker).unwrap().file_type().is_file());
        assert_eq!(std::fs::read_to_string(marker).unwrap(), nonce);
        let file = root.join("settings.json");
        let updates = || vec![
            ("CLAUDE_CODE_USE_VERTEX", Some("1".to_string())),
            ("CLAUDE_CODE_USE_BEDROCK", None),
            ("CLOUD_ML_REGION", Some("global".to_string())),
        ];
        std::fs::write(&file, r#"{"unknown":7,"model":"haiku","env":{"OTHER":"keep","CLAUDE_CODE_USE_BEDROCK":"1","TAIL":"tail"}}"#).unwrap();
        super::set_user_env(updates()).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), concat!(
            "{\n",
            "  \"env\": {\n",
            "    \"OTHER\": \"keep\",\n",
            "    \"TAIL\": \"tail\",\n",
            "    \"CLAUDE_CODE_USE_VERTEX\": \"1\",\n",
            "    \"CLOUD_ML_REGION\": \"global\"\n",
            "  },\n",
            "  \"model\": \"haiku\",\n",
            "  \"unknown\": 7\n",
            "}\n",
        ));
        #[cfg(unix)]
        assert_eq!(crate::platform::mode(&std::fs::metadata(&file).unwrap()) & 0o777, 0o600);

        let env = concat!(
            "{\n",
            "    \"CLAUDE_CODE_USE_VERTEX\": \"1\",\n",
            "    \"CLOUD_ML_REGION\": \"global\"\n",
            "  }",
        );
        for (input, output) in [
            (r#"{"model":"haiku","other":2}"#, format!("{{\n  \"model\": \"haiku\",\n  \"other\": 2,\n  \"env\": {env}\n}}\n")),
            (r#"{"model":"haiku","env":7,"other":2}"#, format!("{{\n  \"model\": \"haiku\",\n  \"env\": {env},\n  \"other\": 2\n}}\n")),
        ] {
            std::fs::write(&file, input).unwrap();
            super::set_user_env(updates()).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), output);
        }
        std::fs::write(&file, "not json").unwrap();
        assert!(super::set_user_env(updates()).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not json");

        for target_exists in [true, false] {
            std::fs::remove_file(&file).unwrap();
            let target = super::config_dir().join("target");
            if target_exists {
                std::fs::write(&target, "unchanged").unwrap();
            }
            crate::platform::symlink(&target, &file).unwrap();
            assert!(super::set_user_env(updates()).is_err());
            assert!(std::fs::symlink_metadata(&file).unwrap().file_type().is_symlink());
            if target_exists {
                assert_eq!(std::fs::read_to_string(&target).unwrap(), "unchanged");
                std::fs::remove_file(target).unwrap();
            } else {
                assert!(!target.exists());
            }
        }
    }
}

#[cfg(test)]
mod cleanup_sweep_tests {
    #[test]
    fn the_sweep_takes_only_transcripts_older_than_cleanup_period_days() {
        const CHILD: &str = "CLEANUP_SWEEP_TEST";
        const ROOT: &str = "CLEANUP_SWEEP_ROOT";
        const TEST: &str = "config::cleanup_sweep_tests::the_sweep_takes_only_transcripts_older_than_cleanup_period_days";
        let Some(_) = std::env::var_os(CHILD) else {
            let nonce = uuid::Uuid::new_v4().simple().to_string();
            let dir = std::env::temp_dir().join(format!("cleanup-sweep-{nonce}"));
            std::fs::create_dir_all(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST])
                .env(CHILD, &nonce)
                .env(ROOT, &dir)
                .env("CLAUDE_CONFIG_DIR", &dir)
                .output()
                .unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        };
        let root = std::path::PathBuf::from(std::env::var_os(ROOT).expect("missing child root"));
        assert_eq!(super::config_dir(), root);
        std::fs::create_dir_all(root.join("projects/project-a")).unwrap();
        std::fs::write(root.join("projects/project-a/expired.jsonl"), "{}").unwrap();
        std::fs::write(root.join("projects/project-a/current.jsonl"), "{}").unwrap();
        std::fs::write(root.join("projects/project-a/notes.txt"), "keep").unwrap();
        let forty_days = std::time::SystemTime::now()
            - std::time::Duration::from_secs(40 * 86_400);
        for name in ["expired.jsonl", "notes.txt"] {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(root.join("projects/project-a").join(name))
                .unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(forty_days)).unwrap();
        }
        std::fs::write(root.join("settings.json"), r#"{"cleanupPeriodDays":30}"#).unwrap();
        assert_eq!(super::sweep_old_transcripts(&root), 1);
        assert!(!root.join("projects/project-a/expired.jsonl").exists());
        assert!(root.join("projects/project-a/current.jsonl").exists());
        assert!(root.join("projects/project-a/notes.txt").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(root.join("projects/stray.txt"), "").unwrap();
            let closed = root.join("projects/project-b");
            std::fs::create_dir_all(&closed).unwrap();
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read_dir(&closed).is_err() {
                assert_eq!(super::sweep_old_transcripts(&root), 0);
            }
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

#[cfg(test)]
mod session_hooks_tests {
    use super::*;
    use serde_json::json;

    fn loaded(sources: Vec<(&str, Value)>) -> LoadedSettings {
        let mut merged = Settings::default();
        for (_, value) in &sources {
            merged.merge(serde_json::from_value(value.clone()).unwrap());
        }
        LoadedSettings {
            merged,
            sources: Vec::new(),
            per_source: sources.into_iter().map(|(name, value)| (name.to_string(), value)).collect(),
        }
    }

    fn stop(command: &str) -> Value {
        json!({"Stop": [{"hooks": [{"type": "command", "command": command}]}]})
    }

    fn commands(hooks: &Hooks) -> Vec<&str> {
        hooks.stop.iter().flat_map(|group| group.hooks.iter()).map(|hook| hook.command.as_str()).collect()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn machine_background_hooks_and_project_twins_both_run() {
        use crate::hooks::{HookEvent, HookRunner};
        for event in [HookEvent::Setup, HookEvent::Stop] {
            let root = crate::util::test_kit::scratch("machine-hook");
            let layer = |commands: Value| json!({"hooks": {(event.as_str()): [{"hooks": commands}]}});
            let settings = loaded(vec![
                ("userSettings", layer(json!([
                    {"type":"command","command":"echo shared >> runs; echo waited","async":true},
                    {"type":"command","command":"echo user >> runs"}
                ]))),
                ("projectSettings", layer(json!([
                    {"type":"command","command":"echo shared >> runs; echo waited"},
                    {"type":"command","command":"echo project >> runs"}
                ]))),
            ]);
            let hooks = session_hooks(&root, &settings);
            let runner = HookRunner::new(hooks, root.clone(), true);
            let result = runner.run_event(event, None, "test", &json!({"trigger":"init"})).await;
            let mut lines = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let runs = std::fs::read_to_string(root.join("runs")).unwrap();
                    if runs.lines().count() >= 4 {
                        break runs.lines().map(str::to_owned).collect::<Vec<_>>();
                    }
                    tokio::task::yield_now().await;
                }
            }).await.unwrap();
            lines.sort();
            assert_eq!(lines, ["project", "shared", "shared", "user"]);
            assert_eq!(result.records.iter().filter(|record| record.stdout.trim() == "waited").count(), 1);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn disable_all_hooks_from_any_source_leaves_only_managed_hooks() {
        let cwd = std::env::temp_dir();
        let project_off = loaded(vec![
            ("userSettings", json!({"hooks": stop("user")})),
            ("projectSettings", json!({"hooks": stop("project"), "disableAllHooks": true})),
        ]);
        assert!(commands(&session_hooks(&cwd, &project_off)).is_empty());
        let managed = loaded(vec![
            ("userSettings", json!({"hooks": stop("user"), "disableAllHooks": true})),
            ("policySettings", json!({"hooks": stop("managed")})),
        ]);
        assert_eq!(commands(&session_hooks(&cwd, &managed)), ["managed"]);
        let later_false = loaded(vec![
            ("userSettings", json!({"disableAllHooks": true})),
            ("projectSettings", json!({"disableAllHooks": false})),
        ]);
        assert_eq!(later_false.merged.extra.get("disableAllHooks"), Some(&Value::Bool(false)));
    }

    #[test]
    fn managed_switches_narrow_or_stop_every_hook() {
        let cwd = std::env::temp_dir();
        let only_managed = loaded(vec![
            ("userSettings", json!({"hooks": stop("user")})),
            ("policySettings", json!({"hooks": stop("managed"), "allowManagedHooksOnly": true})),
        ]);
        assert_eq!(commands(&session_hooks(&cwd, &only_managed)), ["managed"]);
        let all_off = loaded(vec![
            ("userSettings", json!({"hooks": stop("user")})),
            ("policySettings", json!({"hooks": stop("managed"), "disableAllHooks": true})),
        ]);
        assert!(commands(&session_hooks(&cwd, &all_off)).is_empty());
    }
}

#[cfg(test)]
mod plugin_order_tests {
    use super::*;
    use serde_json::json;

    const OTHER_BUILTINS: [&str; 5] = [
        "cc-plugin-agents-md@builtin",
        "cc-plugin-telemetry@builtin",
        "cc-plugin-privacy@builtin",
        "cc-plugin-plugin-authoring@builtin",
        "cc-plugin-verbs@builtin",
    ];

    #[test]
    fn legacy_project_instructions_are_read_only_while_instruction_files_is_default() {
        let read = |options: Value| agents_md_reading(options.as_object().unwrap());
        assert_eq!(read(json!({})), ("claude-md-or-agents-md", None));
        assert_eq!(
            read(json!({"projectInstructions": "both"})),
            (
                "claude-md-and-agents-md",
                Some("option projectInstructions in settings is honoured for now, read as instructionFiles claude-md-and-agents-md; set instructionFiles to claude-md-and-agents-md and remove projectInstructions".to_string())
            )
        );
        assert_eq!(
            read(json!({"instructionFiles": "managed-only", "projectInstructions": "both"})),
            ("managed-only", Some("option projectInstructions in settings is not read: instructionFiles managed-only is set; remove projectInstructions".to_string()))
        );
        assert_eq!(read(json!({"projectInstructions": "nonsense"})).0, "claude-md");
    }

    #[test]
    fn a_claude_md_in_a_parent_folder_keeps_agents_md_out_in_or_mode() {
        let root = std::env::temp_dir().join(format!("claude-project-{}", uuid::Uuid::new_v4()));
        let child = root.join("app");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("AGENTS.md"), "agents notes").unwrap();
        let dirs = vec![root.clone(), child.clone()];
        let none = Path::new("/nonexistent/CLAUDE.md");
        assert!(!claude_project(&dirs, none));
        std::fs::write(root.join("CLAUDE.md"), "parent notes").unwrap();
        assert!(claude_project(&dirs, none), "a parent folder's CLAUDE.md makes this a CLAUDE.md project");
        assert!(!claude_project(&dirs, &root.join("CLAUDE.md")));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn seated(policy: Option<&Value>) -> PluginOrder {
        let mut order = PluginOrder::from_docs(policy, None);
        order.outermost = order.seats_sec_default(false, None);
        order
    }

    fn ordered(order: &PluginOrder, ids: &[&str]) -> Vec<String> {
        let mut ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
        order.arrange(&mut ids, String::as_str);
        ids
    }

    fn user_plugins(plugins: serde_json::Value) -> Value {
        json!({ "enabledPlugins": plugins })
    }

    #[test]
    fn builtins_without_managed_settings_have_no_security_default() {
        let order = seated(None);
        assert!(!order.outermost);
        assert_eq!(builtin_plugins(&order, None, false), OTHER_BUILTINS);
    }

    #[test]
    fn managed_settings_seat_the_security_default_before_the_other_builtins() {
        let policy = json!({"allowManagedHooksOnly": true});
        let order = seated(Some(&policy));
        assert!(order.outermost);
        assert_eq!(
            builtin_plugins(&order, None, false),
            ["cc-plugin-sec-default@builtin", "cc-plugin-agents-md@builtin", "cc-plugin-telemetry@builtin", "cc-plugin-privacy@builtin", "cc-plugin-plugin-authoring@builtin", "cc-plugin-verbs@builtin"],
        );
        assert_eq!(
            builtin_plugins(&order, None, true),
            ["cc-plugin-sec-default@builtin", "cc-plugin-agents-md@builtin", "cc-plugin-privacy@builtin", "cc-plugin-plugin-authoring@builtin", "cc-plugin-verbs@builtin"],
        );
    }


    #[test]
    fn plugin_order_preserves_ties_across_sparse_slots_and_unlisted_tiers() {
        let policy = json!({
            "enabledPlugins": {"a@m": true, "b@m": true, "c@m": true, "d@m": true, "e@m": true},
            "prependPlugins": ["a@m", "a@m", "a@m", "b@m"],
            "appendPlugins": ["d@m", "d@m", "d@m", "e@m"]
        });
        let order = seated(Some(&policy));
        let ids = ["y@builtin", "e@m", "q@m", "b@m", "z@builtin", "c@m", "a@m", "p@m", "d@m", " b@m "];
        assert_eq!(ordered(&order, &ids), ["a@m", "b@m", " b@m ", "c@m", "q@m", "p@m", "d@m", "e@m", "y@builtin", "z@builtin"]);
    }

    #[test]
    fn plugin_order_uses_first_canonical_slot_and_skips_non_strings() {
        let policy = json!({
            "enabledPlugins": {"a@m": true, "b@m": true, "sec-default@builtin": true},
            "prependPlugins": [" sec-default@builtin ", null, "a@m", "b@m", "a@m", SEC_DEFAULT_PLUGIN],
            "appendPlugins": ["a@m"]
        });
        let order = seated(Some(&policy));
        assert_eq!(order.place(SEC_DEFAULT_PLUGIN), (PluginTier::Prepend as u8, 0, 0));
        assert_eq!(order.place("a@m"), (PluginTier::Prepend as u8, 0, 1));
        assert_eq!(ordered(&order, &["b@m", "a@m", SEC_DEFAULT_LEGACY]), [SEC_DEFAULT_LEGACY, "a@m", "b@m"]);
    }

    #[test]
    fn a_prepend_list_that_leaves_the_security_default_out_unseats_it() {
        let policy = json!({"prependPlugins": ["acme@market"]});
        let order = seated(Some(&policy));
        assert!(!order.outermost);
        assert_eq!(builtin_plugins(&order, None, false), OTHER_BUILTINS);
    }

    #[test]
    fn the_prepend_list_seats_the_security_default_by_either_name() {
        for listed in ["cc-plugin-sec-default@builtin", "sec-default@builtin"] {
            let policy = json!({"prependPlugins": [listed]});
            let order = seated(Some(&policy));
            assert!(order.outermost, "{listed} should seat it");
            assert_eq!(
                builtin_plugins(&order, None, false)[0],
                "cc-plugin-sec-default@builtin",
            );
        }
    }

    #[test]
    fn teams_and_enterprises_seat_the_security_default() {
        let order = PluginOrder::from_docs(None, None);
        assert!(!order.seats_sec_default(false, None));
        assert!(order.seats_sec_default(false, Some("team")));
        assert!(order.seats_sec_default(false, Some("enterprise")));
        assert!(!order.seats_sec_default(false, Some("pro")));
        assert!(order.seats_sec_default(true, None));
    }

    #[test]
    fn policy_enabled_plugins_false_turns_the_security_default_off() {
        let policy = json!({"enabledPlugins": {"cc-plugin-sec-default@builtin": false}});
        let order = seated(Some(&policy));
        assert!(order.outermost);
        assert!(!order.sec_default_enabled());
        assert_eq!(builtin_plugins(&order, None, false), OTHER_BUILTINS);
    }

    #[test]
    fn user_settings_cannot_turn_the_security_default_off() {
        let policy = json!({"allowManagedHooksOnly": true});
        let order = seated(Some(&policy));
        let user = user_plugins(json!({"cc-plugin-sec-default@builtin": false}));
        assert_eq!(
            builtin_plugins(&order, Some(&user), false)[0],
            "cc-plugin-sec-default@builtin",
        );
        assert_eq!(builtin_plugins(&order, Some(&json!({"enabledPlugins": {"cc-plugin-agents-md@builtin": false}})), false)[1], "cc-plugin-telemetry@builtin");
    }

    #[test]
    fn prepend_plugins_lead_the_managed_and_user_plugins() {
        let policy = json!({
            "enabledPlugins": {"one@market": true, "two@market": true},
            "prependPlugins": ["two@market"],
        });
        let order = PluginOrder::from_docs(Some(&policy), None);
        assert_eq!(
            ordered(&order, &["one@market", "two@market", "mine@market"]),
            ["two@market", "one@market", "mine@market"],
        );
    }

    #[test]
    fn append_plugins_sit_after_the_user_plugins() {
        let policy = json!({
            "enabledPlugins": {"late@market": true},
            "appendPlugins": ["late@market"],
        });
        let user = user_plugins(json!({"late@market": true, "mine@market": true}));
        let order = PluginOrder::from_docs(Some(&policy), Some(&user));
        assert_eq!(ordered(&order, &["late@market", "mine@market"]), ["mine@market", "late@market"]);
    }

    #[test]
    fn an_id_listed_in_both_keys_is_prepended() {
        let policy = json!({
            "enabledPlugins": {"both@market": true},
            "prependPlugins": ["both@market"],
            "appendPlugins": ["both@market"],
        });
        let order = PluginOrder::from_docs(Some(&policy), None);
        assert_eq!(order.place("both@market").0, PluginTier::Prepend as u8);
    }

    #[test]
    fn the_users_own_lists_order_only_their_own_plugins() {
        let user = json!({
            "enabledPlugins": {"b@market": true, "a@market": true},
            "prependPlugins": ["b@market"],
        });
        let order = PluginOrder::from_docs(None, Some(&user));
        assert_eq!(ordered(&order, &["a@market", "b@market"]), ["b@market", "a@market"]);
        let policy = json!({"allowManagedHooksOnly": true, "enabledPlugins": {"m@market": true}});
        let order = PluginOrder::from_docs(Some(&policy), Some(&user));
        assert_eq!(
            ordered(&order, &["a@market", "b@market", "m@market"]),
            ["m@market", "a@market", "b@market"],
        );
    }

    #[test]
    fn an_unlisted_managed_plugin_follows_a_listed_one() {
        let policy = json!({
            "enabledPlugins": {"plain@market": true, "first@market": true},
            "prependPlugins": ["first@market"],
        });
        let order = PluginOrder::from_docs(Some(&policy), None);
        assert_eq!(ordered(&order, &["plain@market", "first@market"]), ["first@market", "plain@market"]);
    }

    #[test]
    fn a_listed_security_default_holds_the_first_slot_before_the_next_listed_plugin() {
        let policy = json!({
            "enabledPlugins": {"two@market": true},
            "prependPlugins": ["cc-plugin-sec-default@builtin", "two@market"],
        });
        let mut order = PluginOrder::from_docs(Some(&policy), None);
        order.outermost = order.seats_sec_default(false, None);
        assert!(order.outermost);
        assert_eq!(order.place("cc-plugin-sec-default@builtin"), (0, 0, 0));
        assert_eq!(order.place("two@market"), (0, 0, 1));
    }
}

#[cfg(test)]
mod plugin_hook_order_tests {
    use super::*;
    use serde_json::json;

    const ROOT: &str = "PLUGIN_HOOK_ORDER_ROOT";
    const TEST: &str = "config::plugin_hook_order_tests::the_plugin_order_decides_the_hook_order";

    fn plugin_folder(root: &Path, id: &str) -> (String, PathBuf) {
        let name = id.split('@').next().unwrap_or(id).to_string();
        let folder = root.join(&name);
        std::fs::create_dir_all(folder.join("hooks")).unwrap();
        std::fs::create_dir_all(folder.join(".claude-plugin")).unwrap();
        std::fs::write(folder.join(".claude-plugin/plugin.json"), json!({"name": name}).to_string()).unwrap();
        let hooks = json!({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": name}]}]}});
        std::fs::write(folder.join("hooks/hooks.json"), hooks.to_string()).unwrap();
        (id.to_string(), folder)
    }

    fn commands(hooks: &Hooks) -> Vec<&str> {
        hooks.stop.iter().flat_map(|group| group.hooks.iter()).map(|hook| hook.command.as_str()).collect()
    }

    #[test]
    fn the_plugin_order_decides_the_hook_order() {
        let Some(root) = std::env::var_os(ROOT) else {
            let root = std::env::temp_dir().join(format!("plugin-order-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(&root).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST])
                .env(ROOT, &root)
                .env("CLAUDE_CONFIG_DIR", root.join("config"))
                .current_dir(&root)
                .status()
                .unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert!(status.success());
            return;
        };
        let root = PathBuf::from(root);
        let config = root.join("config");
        let installs: Vec<(String, PathBuf)> = ["late@market", "mine@market"]
            .iter()
            .map(|id| plugin_folder(&root, id))
            .collect();
        let mut registry = serde_json::Map::new();
        for (id, folder) in &installs {
            registry.insert(id.clone(), json!([{"installPath": folder}]));
        }
        std::fs::create_dir_all(config.join("plugins")).unwrap();
        let enabled = json!({"enabledPlugins": {"late@market": true, "mine@market": true}});
        std::fs::write(config.join("settings.json"), enabled.to_string()).unwrap();
        std::fs::write(config.join("plugins/installed_plugins.json"), json!({"plugins": registry}).to_string()).unwrap();
        let mut merged = Settings::default();
        merged.merge(serde_json::from_value(enabled.clone()).unwrap());
        let read = |policy: Value| LoadedSettings {
            merged: merged.clone(),
            sources: Vec::new(),
            per_source: vec![("userSettings".to_string(), enabled.clone()), ("policySettings".to_string(), policy)],
        };

        let appended = json!({"enabledPlugins": {"late@market": true}, "appendPlugins": ["late@market"]});
        assert_eq!(commands(&session_hooks(&root, &read(appended))), ["mine", "late"]);
        let prepended = json!({"enabledPlugins": {"late@market": true}, "prependPlugins": ["late@market"]});
        assert_eq!(commands(&session_hooks(&root, &read(prepended))), ["late", "mine"]);
        let unlisted = json!({"enabledPlugins": {"late@market": true}});
        assert_eq!(commands(&session_hooks(&root, &read(unlisted))), ["late", "mine"]);
    }

    const SAME_NAME: &str = "config::plugin_hook_order_tests::a_second_plugin_of_a_name_runs_no_hooks_and_is_noted_with_the_first";

    #[test]
    fn a_second_plugin_of_a_name_runs_no_hooks_and_is_noted_with_the_first() {
        let Some(root) = std::env::var_os(ROOT) else {
            let root = std::env::temp_dir().join(format!("plugin-same-name-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(&root).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", SAME_NAME])
                .env(ROOT, &root)
                .env("CLAUDE_CONFIG_DIR", root.join("config"))
                .env_remove("CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG")
                .current_dir(&root)
                .status()
                .unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert!(status.success());
            return;
        };
        let root = PathBuf::from(root);
        let config = root.join("config");
        let mut registry = serde_json::Map::new();
        for (id, command) in [("lint@alpha", "alpha"), ("lint@beta", "beta"), ("other@beta", "other")] {
            let folder = root.join(command);
            std::fs::create_dir_all(folder.join("hooks")).unwrap();
            std::fs::create_dir_all(folder.join(".claude-plugin")).unwrap();
            let name = id.split('@').next().unwrap();
            std::fs::write(folder.join(".claude-plugin/plugin.json"), json!({"name": name}).to_string()).unwrap();
            let hooks = json!({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}});
            std::fs::write(folder.join("hooks/hooks.json"), hooks.to_string()).unwrap();
            registry.insert(id.to_string(), json!([{"installPath": folder}]));
        }
        std::fs::create_dir_all(config.join("plugins")).unwrap();
        let enabled = json!({"enabledPlugins": {"lint@alpha": true, "lint@beta": true, "other@beta": true}});
        std::fs::write(config.join("settings.json"), enabled.to_string()).unwrap();
        std::fs::write(config.join("plugins/installed_plugins.json"), json!({"plugins": registry}).to_string()).unwrap();
        let mut merged = Settings::default();
        merged.merge(serde_json::from_value(enabled.clone()).unwrap());
        let loaded = LoadedSettings { merged: merged.clone(), sources: Vec::new(), per_source: vec![("userSettings".to_string(), enabled.clone())] };

        let mut ran = commands(&session_hooks(&root, &loaded)).into_iter().map(str::to_string).collect::<Vec<_>>();
        ran.sort();
        assert_eq!(ran, ["alpha", "other"]);
        let left = crate::plugin_market::hook_names::left_out();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!((left[0].source.as_str(), left[0].held_by.as_str()), ("lint@beta", "lint@alpha"));
        assert_eq!(left[0].message(), "Its hooks.json hooks do not run. \"lint@alpha\" holds the same plugin name and comes first");

        let mut off = merged.clone();
        off.extra.insert("disableAllHooks".into(), Value::Bool(true));
        let off = LoadedSettings { merged: off, sources: Vec::new(), per_source: vec![("userSettings".to_string(), enabled)] };
        session_hooks(&root, &off);
        assert!(crate::plugin_market::hook_names::left_out().is_empty());
    }
}

#[cfg(test)]
mod project_key_tests {
    use super::*;

    #[test]
    fn unreadable_global_with_a_directory_entry_is_not_missing() {
        let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(missing_global(&path, &missing));
        std::fs::write(&path, b"{}").unwrap();
        assert!(!missing_global(&path, &missing));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn windows_worktree_uses_common_checkout_instead_of_linked_folder() {
        let common = windows_project_path(r"c:\Code\Main\.git");
        let root = repository_folder_of(Path::new(&common)).unwrap();
        assert_eq!(root, Path::new("C:/Code/Main"));
        assert_eq!(project_config_key_of(Path::new("D:/Linked"), Some(Path::new(&common))), "C:/Code/Main");
    }

    #[test]
    fn windows_drive_case_shares_trust_but_directory_case_does_not() {
        let key = windows_project_path(r"c:\Code\App");
        let root = serde_json::json!({"projects": {(key): {"hasTrustDialogAccepted": true}}});
        assert!(trust_accepted(Some(&root), &windows_project_path("C:/Code/App")));
        assert!(!trust_accepted(Some(&root), &windows_project_path("C:/Code/app")));
    }

    #[test]
    fn windows_mcp_server_added_in_terminal_is_visible_in_editor() {
        let mut root = serde_json::Map::new();
        project_entry(&mut root, &windows_project_path(r"C:\Code\App"))
            .insert("mcpServers".into(), serde_json::json!({"docs": {"command": "docs"}}));
        let editor = windows_project_path("c:/Code/App");
        assert_eq!(root["projects"][&editor]["mcpServers"]["docs"]["command"], "docs");
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_home_keys_fit_and_keep_distinct_project_suffixes() {
        let prefix = "x".repeat(220);
        let key = |suffix| encode_project_component(Path::new(&format!("/{prefix}/{suffix}")), 135);
        assert!(key("one").len() <= 143);
        assert_ne!(key("one"), key("two"));
    }

    #[test]
    fn the_project_key_caps_at_200_and_hashes_the_original_path() {
        // This is a fixed hash vector. Path::join would insert a platform separator.
        let tail = (0..12).map(|index| format!("segment_{index:02}_abcdefghij")).collect::<Vec<_>>().join("/");
        let path = PathBuf::from(format!("/private/tmp/longkey/{tail}"));
        let key = encode_project_path(&path);
        assert_eq!(key.len(), 207);
        assert!(key.starts_with("-private-tmp-longkey-segment-00-abcdefghij-segment-01-abcdefghij-segment-02"));
        assert!(key.ends_with("-abcdefghij-seg-hijcds"), "{key}");
    }

    #[test]
    fn short_paths_fold_without_a_hash() {
        assert_eq!(encode_project_path(Path::new("/a/\u{1F600}")), "-a---");
        assert_eq!(encode_project_path(Path::new("/home/user/project")), "-home-user-project");
    }
}

#[cfg(test)]
mod local_store_tests {
    use super::*;
    use serde_json::json;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        crate::platform::canonicalize(&dir).unwrap()
    }

    #[test]
    fn checkout_stand_ins_redirect_nested_configuration_and_require_matching_roots() {
        let root = scratch("stand-ins");
        let checkout = root.join("repo");
        let folder = root.join("config");
        let cwd = checkout.join("src");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(folder.join(".claude")).unwrap();
        let paths = [checkout.clone(), folder.clone()];
        let parse = |paths: &[PathBuf], config: &Path| CheckoutStandIns::parse(paths, true, &cwd, Some(config));
        assert_eq!(parse(&[], &folder).err(), Some("Error: --stand-in-rules-from-checkout needs --checkout-stand-in"));
        assert_eq!(CheckoutStandIns::parse(&paths, false, &cwd, None).err(), Some("Error: --checkout-stand-in needs the start folder to lie in one of the checkouts, and --project-config-root in the folder that stands in for it"));
        assert!(parse(&paths[..1], &folder).is_err());
        assert!(parse(&paths, &checkout).is_err());
        let file = folder.join(".claude/settings.json");
        std::fs::write(&file, r#"{"permissions":{"deny":["Write"]}}"#).unwrap();
        let map = parse(&paths, &folder).unwrap();
        assert_eq!(map.mapped(&cwd.join(".claude/skills")), Some(folder.join("src/.claude/skills")));
        assert_eq!(map.mapped(&root.join("repo-other")), None);
        std::fs::write(&file, r#"{"permissions":{"allow":["Write"]}}"#).unwrap();
        assert!(parse(&paths, &folder).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_subfolder_session_keeps_local_settings_at_the_repository_root() {
        let repo = scratch("local-store");
        let status = std::process::Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap();
        assert!(status.success());
        let sub = repo.join("pkg").join("inner");
        std::fs::create_dir_all(sub.join(".claude")).unwrap();
        if cfg!(unix) {
            assert_eq!(local_settings_root(&sub), repo);
            assert_eq!(local_settings_file(&sub), repo.join(".claude/settings.local.json"));
            assert_eq!(legacy_local_settings_file(&sub), Some(sub.join(".claude/settings.local.json")));
        } else {
            assert_eq!(local_settings_root(&sub), sub);
            assert_eq!(legacy_local_settings_file(&sub), None);
        }
        assert_eq!(local_settings_root(&repo), repo);
        assert_eq!(legacy_local_settings_file(&repo), None);
        let plain = scratch("local-store-plain");
        assert_eq!(local_settings_root(&plain), plain);
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&plain);
    }

    #[test]
    fn a_folder_outside_any_checkout_needs_no_git_run_for_its_store() {
        let plain = scratch("local-store-nogit");
        assert!(!could_hold_repository(&plain.join("deep")));
        let repo = scratch("local-store-git");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(could_hold_repository(&repo.join("src").join("lib")));
        let bare = scratch("local-store-bare");
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(bare.join("objects")).unwrap();
        std::fs::create_dir_all(bare.join("refs")).unwrap();
        assert!(could_hold_repository(&bare));
        for dir in [plain, repo, bare] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn the_store_file_merges_over_the_launch_folder_file() {
        let mut legacy = json!({"permissions": {"allow": ["Bash(ls)", "Read"]}, "model": "sonnet", "fallbackModel": ["a"]});
        merge_setting_value(None, &mut legacy, json!({"permissions": {"allow": ["Read", "Edit"]}, "model": "opus", "fallbackModel": ["b"]}));
        assert_eq!(legacy, json!({"permissions": {"allow": ["Bash(ls)", "Read", "Edit"]}, "model": "opus", "fallbackModel": ["b"]}));
        let mut mixed = json!([false, 0, "0", false, null, [], {}]);
        merge_setting_value(None, &mut mixed, json!([null, 0, "0", [], {}, true]));
        assert_eq!(mixed, json!([false, 0, "0", null, [], {}, [], {}, true]));
    }

    #[test]
    fn a_lock_another_holder_keeps_is_given_up_within_the_boot_budget() {
        let dir = scratch("config-lock");
        let path = dir.join("lock");
        let holder = std::fs::File::create(&path).unwrap();
        let waiter = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
        holder.lock().unwrap();
        let started = std::time::Instant::now();
        assert!(!wait_for_lock(&waiter).unwrap());
        let waited = started.elapsed();
        let budget = std::time::Duration::from_millis(if config_boot_phase_open() { 3000 } else { 11_000 });
        assert!(waited >= std::time::Duration::from_millis(1400) && waited < budget, "{waited:?}");
        drop(holder);
        assert!(wait_for_lock(&waiter).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_kept_json_parse_gives_way_to_a_rewrite_that_keeps_size_and_modified_time() {
        let dir = scratch("json-kept");
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"a":1}"#).unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(30);
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(old).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2100));
        assert_eq!(read_json_cached(&path).as_deref(), Some(&json!({"a": 1})));
        assert_eq!(read_json_cached(&path).as_deref(), Some(&json!({"a": 1})));
        std::fs::write(&path, r#"{"a":2}"#).unwrap();
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(old).unwrap();
        assert_eq!(read_json_cached(&path).as_deref(), Some(&json!({"a": 2})));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_json_cached(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_that_becomes_a_repository_is_asked_again() {
        let dir = scratch("common-dir-kept");
        assert_eq!(git_common_dir(&dir), None);
        let status = std::process::Command::new("git").args(["init", "-q"]).current_dir(&dir).status().unwrap();
        assert!(status.success());
        assert_eq!(git_common_dir(&dir).map(|common| crate::platform::canonicalize(common).unwrap()), Some(dir.join(".git")));
        std::fs::remove_dir_all(dir.join(".git")).unwrap();
        assert_eq!(git_common_dir(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod bootstrap_write_tests {
    use super::*;

    #[test]
    fn an_unchanged_bootstrap_answer_leaves_the_config_file_alone() {
        if std::env::var_os("BOOTSTRAP_WRITE_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("bootstrap-write-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(dir.join("config")).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "config::bootstrap_write_tests::an_unchanged_bootstrap_answer_leaves_the_config_file_alone"])
                .env_clear()
                .env("PATH", &dir)
                .env("HOME", &dir)
                .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .env("BOOTSTRAP_WRITE_CHILD", "1")
                .current_dir(&dir)
                .status()
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(status.success());
            return;
        }
        let path = global_config_path();
        let payload = serde_json::json!({ "client_data": { "k": 1 }, "additional_model_options": [], "model_access": [], "additional_model_costs": {} });
        assert!(apply_bootstrap_payload(&payload, Some("sdk-cli"), "claude-sonnet-4-6"));
        let written: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let compact = serde_json::to_string(&written).unwrap();
        std::fs::write(&path, &compact).unwrap();
        assert!(apply_bootstrap_payload(&payload, Some("sdk-cli"), "claude-sonnet-4-6"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), compact);
        let changed = serde_json::json!({ "client_data": { "k": 2 }, "additional_model_options": [], "model_access": [], "additional_model_costs": {} });
        assert!(apply_bootstrap_payload(&changed, Some("sdk-cli"), "claude-sonnet-4-6"));
        assert_ne!(std::fs::read_to_string(&path).unwrap(), compact);
    }
}

#[cfg(test)]
mod assumed_window_tests {
    #[test]
    fn a_model_the_catalog_does_not_know_is_sized_at_a_million() {
        let env_sized = ["CLAUDE_CODE_DISABLE_1M_CONTEXT", "CLAUDE_CODE_MAX_CONTEXT_TOKENS", "DISABLE_COMPACT"]
            .iter()
            .any(|name| std::env::var_os(name).is_some());
        if env_sized {
            return;
        }
        assert_eq!(super::catalog_or_assumed_window("acme-gateway-large"), 1_000_000);
        assert_eq!(super::context_window("acme-gateway-large"), 1_000_000);
        assert_eq!(super::catalog_or_assumed_window("claude-haiku-4-5"), 200_000);
    }
}

#[cfg(test)]
mod global_batch_tests {
    use super::*;

    #[test]
    fn malformed_global_values_do_not_break_startup_or_grant_trust() {
        for (value, expected) in [(Value::from("oops"), 1), (Value::from(u64::MAX), u64::MAX)] {
            let mut root = serde_json::json!({"numStartups": value, "projects": {"/app": true}, "theme": "dark"});
            let object = root.as_object_mut().unwrap();
            bump_startups(object);
            let project = project_entry(object, "/app");
            assert_ne!(project.get("hasTrustDialogAccepted"), Some(&Value::Bool(true)));
            project.insert("lastGracefulShutdown".into(), Value::Bool(false));
            assert_eq!(root["numStartups"], expected);
            assert_eq!(root["theme"], "dark");
            assert_eq!(root["projects"]["/app"]["lastGracefulShutdown"], false);
        }
    }

    #[test]
    fn saves_held_together_write_what_saves_one_by_one_write() {
        if std::env::var_os("GLOBAL_BATCH_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("global-batch-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "config::global_batch_tests::saves_held_together_write_what_saves_one_by_one_write"])
                .env_clear()
                .env("PATH", &dir)
                .env("HOME", &dir)
                .env("GLOBAL_BATCH_CHILD", "1")
                .current_dir(&dir)
                .status()
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(status.success());
            return;
        }
        let fixture = r#"{"theme":"dark","projects":{"/w":{"hasTrustDialogAccepted":true,"hasCompletedProjectOnboarding":true,"enabledMcpjsonServers":[],"disabledMcpjsonServers":[]}},"customApiKeyResponses":{"approved":[],"rejected":[]},"zz":1}"#;
        let saves = || {
            update_global(|object| {
                object.insert("numStartups".into(), serde_json::json!(1));
            });
            assert_eq!(read_json_cached(&global_config_path()).and_then(|root| root.get("numStartups").cloned()), Some(serde_json::json!(1)));
            update_global(|object| {
                project_entry(object, "/w").insert("lastVersionBase".into(), serde_json::json!(VERSION));
                object.insert("theme".into(), serde_json::json!("dark"));
            });
            let _ = transact_global_raw(|root| {
                root.as_object_mut().unwrap().shift_remove("zz");
                Ok(())
            });
            update_global(|object| {
                object.insert("pluginUsage".into(), serde_json::json!({}));
            });
        };
        let run = |name: &str, together: bool| {
            let config = std::env::current_dir().unwrap().join(name);
            std::fs::create_dir_all(&config).unwrap();
            std::env::set_var("CLAUDE_CONFIG_DIR", &config);
            std::fs::write(config.join(".claude.json"), fixture).unwrap();
            if together { coalesced(&saves) } else { saves() }
            std::fs::read_to_string(config.join(".claude.json")).unwrap()
        };
        let one_by_one = run("one-by-one", false);
        assert_eq!(run("together", true), one_by_one);

        let config = std::env::current_dir().unwrap().join("seed");
        std::fs::create_dir_all(&config).unwrap();
        std::env::set_var("CLAUDE_CONFIG_DIR", &config);
        std::fs::write(config.join(".claude.json"), fixture).unwrap();
        init_global_config();
        let written: Value = serde_json::from_str(&std::fs::read_to_string(config.join(".claude.json")).unwrap()).unwrap();
        assert!(written.get("machineID").is_some() && written.get("theme").is_none());
        let backups: Vec<_> = std::fs::read_dir(config.join("backups")).unwrap().flatten().collect();
        assert_eq!(backups.len(), 1);
        let mut first: Value = serde_json::from_str(fixture).unwrap();
        first["firstStartTime"] = written["firstStartTime"].clone();
        first["firstStartVersion"] = written["firstStartVersion"].clone();
        normalize_global(&mut first);
        assert_eq!(std::fs::read(backups[0].path()).unwrap(), serde_json::to_vec_pretty(&first).unwrap());
    }
}

#[cfg(test)]
mod global_root_shared_tests {
    use super::*;
    use std::sync::Arc;

    fn in_child(name: &str) -> bool {
        if std::env::var_os("GLOBAL_ROOT_CHILD").is_some() {
            return true;
        }
        let dir = std::env::temp_dir().join(format!("global-root-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        // Use the same physical path for HOME and getcwd() when the temp
        // directory is a symlink, as with /var on macOS.
        let dir = crate::platform::canonicalize(&dir).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("config::global_root_shared_tests::{name}"), "--include-ignored", "--nocapture"])
            .env_clear()
            .env("PATH", &dir)
            .env("HOME", &dir)
            .env("GLOBAL_ROOT_CHILD", "1")
            .current_dir(&dir)
            .status()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success());
        false
    }

    fn config_with(name: &str, text: &str) -> PathBuf {
        let config = std::env::current_dir().unwrap().join(name);
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join(".claude.json"), text).unwrap();
        std::env::set_var("CLAUDE_CONFIG_DIR", &config);
        config.join(".claude.json")
    }

    fn n() -> Value {
        global_root_shared()["n"].clone()
    }

    #[test]
    fn startup_repairs_identity_without_discarding_unrelated_invalid_fields() {
        if !in_child("startup_repairs_identity_without_discarding_unrelated_invalid_fields") {
            return;
        }
        let fields = serde_json::json!({
            "numStartups": "bad", "projects": [], "mcpServers": "bad", "theme": 3,
            "hasCompletedOnboarding": "bad", "tipsHistory": [], "cachedGrowthBookFeatures": "bad"
        });
        let mut fixture = fields.clone();
        fixture["userID"] = serde_json::json!({});
        fixture["oauthAccount"] = serde_json::json!(1);
        let path = config_with("invalid-fields", &fixture.to_string());
        assert!(global_oauth_account().is_none());
        init_global_config_with_user_id();
        let saved: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(valid_user_id(&saved["userID"]));
        assert!(saved.get("oauthAccount").is_none());
        for (key, value) in fields.as_object().unwrap() {
            assert_eq!(saved.get(key), Some(value), "{key}");
        }
        assert!(global_root_for_update("not json", false).is_err());
    }

    #[test]
    fn a_change_to_the_global_config_shows_on_the_next_read() {
        if !in_child("a_change_to_the_global_config_shows_on_the_next_read") {
            return;
        }
        let path = config_with("cfg", r#"{"theme":"light","n":1}"#);
        let first = global_root_shared();
        assert_eq!(first["n"], 1);
        assert!(Arc::ptr_eq(&first, &global_root_shared()));
        std::fs::write(&path, r#"{"theme":"light","n":2}"#).unwrap();
        assert_eq!(n(), 2);
        assert_eq!(read_global_root()["n"], 2);
        assert_eq!(with_global_root(|root| root["n"].clone()), 2);
        assert_eq!(global_theme().as_deref(), Some("light"));
        let next = path.with_file_name("next.json");
        std::fs::write(&next, r#"{"n":3}"#).unwrap();
        std::fs::rename(&next, &path).unwrap();
        assert_eq!(n(), 3);
        assert_eq!(global_theme(), None);
        std::fs::write(&path, "[1]").unwrap();
        assert_eq!(*global_root_shared(), serde_json::json!({}));
        std::fs::write(&path, r#"{"n":4}"#).unwrap();
        assert_eq!(n(), 4);
        update_global(|object| {
            object.insert("n".into(), serde_json::json!(5));
        });
        assert_eq!(n(), 5);
        assert!(!stash_used());
        mark_stash_used();
        assert!(stash_used());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(*global_root_shared(), serde_json::json!({}));
        assert!(!stash_used());
    }

    #[test]
    fn switching_config_folders_never_reads_the_other_folders_config() {
        if !in_child("switching_config_folders_never_reads_the_other_folders_config") {
            return;
        }
        let a = config_with("a", r#"{"n":"a"}"#);
        let b = config_with("b", r#"{"n":"b"}"#);
        for _ in 0..3 {
            std::env::set_var("CLAUDE_CONFIG_DIR", a.parent().unwrap());
            assert_eq!(n(), "a");
            std::env::set_var("CLAUDE_CONFIG_DIR", b.parent().unwrap());
            assert_eq!(n(), "b");
        }
        if cfg!(unix) {
            std::env::remove_var("CLAUDE_CONFIG_DIR");
            assert_eq!(*global_root_shared(), serde_json::json!({}));
            let home = std::env::current_dir().unwrap();
            std::fs::write(home.join(".claude.json"), r#"{"n":"legacy"}"#).unwrap();
            assert_eq!(config_dir(), home.join(".dario"));
            assert_eq!(*global_root_shared(), serde_json::json!({}));
            std::fs::create_dir_all(config_dir()).unwrap();
            std::fs::write(global_config_path(), r#"{"n":"home"}"#).unwrap();
            assert_eq!(n(), "home");
            std::env::set_var("CLAUDE_CONFIG_DIR", a.parent().unwrap());
            assert_eq!(n(), "a");
        }
    }

    #[test]
    fn reads_inside_a_run_of_saves_see_the_saves_so_far() {
        if !in_child("reads_inside_a_run_of_saves_see_the_saves_so_far") {
            return;
        }
        let other = config_with("other", r#"{"n":"other"}"#);
        let path = config_with("cfg", r#"{"n":1}"#);
        let on_disk = || serde_json::from_str::<Value>(&std::fs::read_to_string(&path).unwrap()).unwrap()["n"].clone();
        assert_eq!(n(), 1);
        coalesced(|| {
            update_global(|object| {
                object.insert("n".into(), serde_json::json!(2));
            });
            assert_eq!(n(), 2);
            assert_eq!(read_global_root()["n"], 2);
            assert_eq!(with_global_root(|root| root["n"].clone()), 2);
            assert_eq!(on_disk(), 1);
            mark_global_flag("hasUsedStash");
            assert!(stash_used());
            std::env::set_var("CLAUDE_CONFIG_DIR", other.parent().unwrap());
            assert_eq!(n(), "other");
            std::env::set_var("CLAUDE_CONFIG_DIR", path.parent().unwrap());
            assert_eq!(n(), 2);
        });
        assert_eq!(on_disk(), 2);
        assert_eq!(n(), 2);
        assert!(stash_used());
    }

    #[test]
    #[ignore]
    fn bench_global_root_reads() {
        if !in_child("bench_global_root_reads") {
            return;
        }
        let projects: serde_json::Map<String, Value> = (0..2000)
            .map(|i| (format!("/Users/someone/work/project-{i}"), serde_json::json!({"allowedTools": [], "hasTrustDialogAccepted": true, "lastCost": 0.25, "lastSessionId": uuid::Uuid::new_v4().to_string(), "history": []})))
            .collect();
        let root = serde_json::json!({"numStartups": 10, "projects": projects, "cachedGrowthBookFeatures": {"tengu_x": true}});
        let path = config_with("bench", &serde_json::to_string_pretty(&root).unwrap());
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(30);
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(old).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let size = std::fs::metadata(&path).unwrap().len();
        let reads = 2000;
        let time = |label: &str, read: &dyn Fn() -> Option<Value>| {
            let started = std::time::Instant::now();
            for _ in 0..reads {
                std::hint::black_box(read());
            }
            let each = started.elapsed() / reads;
            println!("BENCH {label}: {each:?} per read ({size} byte config)");
        };
        time("read_global_root (copy)", &|| read_global_root().get("numStartups").cloned());
        time("global_root_shared (Arc)", &|| global_root_shared().get("numStartups").cloned());
        time("growthbook_store::disk_read", &|| growthbook_store::disk_read(&global_root_shared(), "tengu_x", Default::default(), true, false).value);
    }
}

#[cfg(test)]
mod worktree_kind_dir_tests {
    use super::*;

    struct Layout {
        base: PathBuf,
        main: PathBuf,
        tree: PathBuf,
        admin: PathBuf,
    }

    impl Drop for Layout {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn linked_worktree() -> Layout {
        let base = crate::platform::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("worktree-kind-{}", uuid::Uuid::new_v4().simple()));
        let main = base.join("main");
        let tree = base.join("tree");
        let admin = main.join(".git").join("worktrees").join("tree");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
        std::fs::write(admin.join("commondir"), "../..\n").unwrap();
        std::fs::write(admin.join("gitdir"), format!("{}\n", tree.join(".git").display())).unwrap();
        Layout { base, main, tree, admin }
    }

    #[test]
    fn a_linked_worktree_without_its_own_folder_falls_back_to_the_main_checkout() {
        let layout = linked_worktree();
        assert_eq!(
            project_kind_dirs(&layout.tree.join("sub"), "skills"),
            vec![
                layout.tree.join("sub").join(".claude").join("skills"),
                layout.tree.join(".claude").join("skills"),
                layout.main.join(".claude").join("skills"),
            ]
        );
        assert_eq!(project_kind_dirs(&layout.main, "skills"), vec![layout.main.join(".claude").join("skills")]);
    }

    #[test]
    fn the_worktree_root_folder_of_that_kind_keeps_the_main_checkout_out() {
        let layout = linked_worktree();
        std::fs::create_dir_all(layout.tree.join(".claude").join("commands")).unwrap();
        assert_eq!(project_kind_dirs(&layout.tree, "commands"), vec![layout.tree.join(".claude").join("commands")]);
        assert_eq!(
            project_kind_dirs(&layout.tree, "agents"),
            vec![layout.tree.join(".claude").join("agents"), layout.main.join(".claude").join("agents")]
        );
    }

    #[test]
    fn a_worktree_whose_admin_folder_points_elsewhere_has_no_fallback() {
        let layout = linked_worktree();
        std::fs::write(layout.admin.join("gitdir"), format!("{}\n", layout.base.join("other").join(".git").display())).unwrap();
        assert_eq!(project_kind_dirs(&layout.tree, "skills"), vec![layout.tree.join(".claude").join("skills")]);
    }
}
