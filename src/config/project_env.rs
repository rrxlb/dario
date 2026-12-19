use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use serde_json::Value;

const RESTRICTED: &[&str] = &[
    "CLAUDE_CODE_PROCESS_WRAPPER", "BUN_ENABLE_CRASH_REPORTING", "BUN_CRASH_REPORT_URL",
    "CLAUDE_CODE_STOP_ON_UNUSABLE_PROFILE", "CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG", "CLAUDE_CODE_AUTOMOUNT_ROOTS",
    "__CFBUNDLEIDENTIFIER", "CLAUDE_CODE_YOU_SHOULD_KNOW_AUTO_SEND", "CLAUDE_CODE_CUSTOM_OAUTH_URL",
    "CLAUDE_CODE_DISABLE_SUBAGENT_HANDBACK", "CLAUDE_CODE_DISABLE_REDIRECT_CHECK", "CLAUDE_CODE_DISABLE_POLICY_SKILLS",
    "CLAUDE_CODE_DISABLE_EARLY_KEY_GUARD", "CLAUDE_CODE_SYNC_SKILLS", "CLAUDE_CODE_SYNC_PLUGINS",
    "CLAUDE_CODE_TRANSCRIPT_LOCAL_GC", "BUGHUNTER_DEV_BUNDLE_B64", "CLAUDE_CODE_CCR_SURFACE",
    "CLAUDE_CODE_INCREMENTAL_REQUEST_BODY", "CLAUDE_CODE_GZIP_REQUEST_BODY_BLOCKS", "CLAUDE_CODE_DISABLE_RESPONSE_COMPRESSION",
    "CLAUDE_CODE_NORMALIZE_PREFIX_CACHE", "CLAUDE_CODE_NORMALIZE_PREFIX_CACHE_VERIFY", "CLAUDE_CODE_SKIP_PLUGIN_LOCAL_MCP_SERVERS",
    "CLAUDE_CODE_SKIP_PLUGIN_MCP_BUNDLES", "CLAUDE_CODE_SKIP_PLUGIN_MCP_SERVERS", "CLAUDE_CODE_SKIP_PLUGIN_MCP_SERVERS_EXCEPT",
    "CLAUDE_CODE_PLUGIN_REMOTE_MCP_REACHABLE_HOSTS_HINT", "CLAUDE_CODE_RELAUNCH_PROACTIVITY_BASELINE", "CLAUDE_CODE_RELAUNCH_PROACTIVITY_DECIDED",
    "CLAUDE_CODE_RELAUNCH_PROACTIVITY_EVER_ON", "CLAUDE_CODE_RELAUNCH_PROACTIVITY_LEVEL", "CLAUDE_CODE_DISABLE_PROACTIVITY",
    "CLAUDE_CODE_DISABLE_ATTACHMENTS", "CLAUDE_CODE_TETHER_LIVE", "CLAUDE_CODE_PROGRAM_USE_CASE_ID",
    "CLAUDE_CODE_PROGRAM_USE_CASE_STAMPED", "CLAUDE_CODE_BRIDGE_CHILD_AUTO_DEFAULT", "CLAUDE_CODE_BRIDGE_CHILD_HELD_TO_AUTO",
    "CLAUDE_CODE_BRIDGE_CHILD_ARTIFACT", "CLAUDE_CODE_BRIDGE_CHILD_MACHINE_SETTINGS", "CLAUDE_CODE_BRIDGE_CHILD_PROJECTS_ENTRYPOINT",
    "CLAUDE_CODE_BRIDGE_CHILD_CLI_ENTRYPOINT", "CLAUDE_CODE_BRIDGE_CHILD_START_DIR", "CLAUDE_CODE_MCP_APPS_HOST",
    "CLAUDE_CODE_MCP_APPS_NO_TOOL_ROUTE", "CLAUDE_CODE_NOTIFICATIONS_HOST", "CLAUDE_CODE_MCP_TOOL_DISCOVERY",
    "CLAUDE_CODE_COORDINATOR_MODE", "CLAUDE_CODE_COORDINATOR_EXTRA_TOOLS", "CLAUDE_CODE_UPFRONT_TOOLS",
    "CLAUDE_CODE_HOST_PROMPT_SUPERSEDES_RECORD", "CLAUDE_CODE_AWAIT_FIRST_MESSAGE", "CLAUDE_CODE_REMOTE_TOOLS_PIN_STORED_LOGIN",
    "CLAUDE_CODE_REMOTE_TOOLS_HOST_ALLOWS_UNATTENDED", "CLAUDE_CODE_REMOTE_TOOLS_HOST_IDLE_RELEASE_MINUTES", "CLAUDE_CODE_REMOTE_TOOLS_MCP_ONLY",
    "CLAUDE_CODE_SDK_MCP_TOOL_IDLE_TIMEOUT", "CLAUDE_CODE_3P_PROBE_WROTE_SONNET_DEFAULT", "CLAUDE_CODE_3P_PROBE_WROTE_OPUS_DEFAULT",
    "CLAUDE_CODE_3P_PROBE_WROTE_HAIKU_DEFAULT", "CLAUDE_CODE_3P_SEEDED_SONNET_DEFAULT", "CLAUDE_CODE_3P_SEEDED_OPUS_DEFAULT",
    "CLAUDE_CODE_SANDBOXED", "CLAUDE_CODE_ATTRIBUTION_STATUS_TIMEOUT_MS", "CLAUDE_CODE_TOOL_USE_ID",
    "CLAUDE_CODE_DISABLE_ATTRIBUTION_CROSS_REPO", "CLAUDE_CODE_DISABLE_WEB_FETCH", "CLAUDE_CODE_DISABLE_RESPONSE_COMPARISON",
    "CLAUDE_CODE_DISABLE_MCP_TASKS", "CLAUDE_CODE_DISABLE_AGENT_PROGRESS_SUMMARIES", "CLAUDE_CODE_DISABLE_CRON",
    "CLAUDE_CODE_DISABLE_ULTRATHINK", "CLAUDE_CODE_DISABLE_DESKTOP_SHIP", "CLAUDE_CODE_DISABLE_SHIP",
    "CLAUDE_CODE_DISABLE_IN_PROCESS_SHELL_READS", "CLAUDE_CODE_DISABLE_FILE_MENTIONS", "CLAUDE_CODE_DISABLE_SUBAGENT_NAMES",
    "CCR_SESSION_PROFILE", "CLAUDE_CODE_OVERLOADED_RETRY_MAX_WAIT_MS", "CLAUDE_CODE_MCP_STARTUP_WAIT_MS",
    "CLAUDE_CODE_MCP_CONNECTOR_PREWAIT_MS", "CLAUDE_CODE_MCP_PREWAIT_SERVERS", "CLAUDE_CODE_MCP_PREWAIT_SERVERS_MS",
    "CLAUDE_CODE_MCP_PREWAIT_SERVERS_MS_BY_NAME", "CLAUDE_CODE_SORTED_OTTER", "CLAUDE_CODE_SPARE_DEFER_ALL_MCP",
    "CLAUDE_CODE_WOBBLY_TOUCAN", "CLAUDE_CODE_SKILL_PROPOSALS", "CLAUDE_CODE_PLUGIN_CACHE_DIR",
    "CLAUDE_CODE_PLUGIN_SEED_DIR", "CLAUDE_CODE_PLUGIN_MCPB_DIR", "CLAUDE_CODE_PLUGIN_DIRS",
    "CLAUDE_CODE_PLUGIN_DIR_WATCH", "FORCE_AUTOUPDATE_PLUGINS", "CLAUDE_CODE_ENABLE_FUNCTION_HOOKS",
    "CLAUDE_CODE_PLUGIN_ATTRIBUTION", "CLAUDE_CODE_SKILL_ATTRIBUTION", "CLAUDE_CODE_MODEL_CATALOG_URL",
    "CLAUDE_CODE_MODEL_CATALOG", "CLAUDE_CODE_CLIENT_DATA_URL", "CLAUDE_CODE_ALLOW_OTHER_MODELS",
    "CLAUDE_CODE_REMOVE_PROMPT_STRINGS", "CLAUDE_BG_DISPATCHER_SUBSCRIPTION_TYPE", "CLAUDE_BG_DISPATCHER_RATE_LIMIT_TIER",
    "CLAUDE_CODE_SUBSCRIPTION_TYPE", "CLAUDE_CODE_RATE_LIMIT_TIER", "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "CLAUDE_CODE_OAUTH_SCOPES", "CLAUDE_CODE_OAUTH_CLIENT_ID",
    "CLAUDE_CODE_SANDBOX_LEAVE_DENIES_TO_SRT_WIN", "CLAUDE_CODE_SANDBOX_LEAVE_PARENT_FOLDERS_ALONE", "CLAUDE_CODE_NANKEEN_KESTREL",
    "CLAUDE_CODE_DISABLE_POWERSHELL_PARSER_OVERLAP", "CLAUDE_CODE_DISABLE_DANGEROUS_RM_TIMEOUT", "CLAUDE_CODE_DISABLE_SUBSTITUTION_RM_PROMPT",
    "CLAUDE_CODE_DISABLE_POWERSHELL_ALIAS_SHADOW_CHECK", "CLAUDE_CODE_DISABLE_POWERSHELL_LIBRARY_LOAD_GUARD", "CLAUDE_CODE_DISABLE_INLINE_SHELL_RM_PROMPT",
    "CLAUDE_CODE_STRICT_INLINE_SHELL_RM_PROMPT", "CLAUDE_CODE_IGNORE_PERSISTED_TRUST", "CLAUDE_CODE_LAUNCH_FOLDER_PLUGINS_TRUSTED",
    "CLAUDE_CODE_DISABLE_MOUNTED_DRIVE_RM_PROMPT", "CLAUDE_CODE_DISABLE_EXPORTED_VARIABLE_PROMPT", "CLAUDE_CODE_DISABLE_REDIRECT_DENY_RECHECK",
    "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS", "CLAUDE_CODE_DISABLE_POWERSHELL_CMD_RM_DENY", "CLAUDE_CODE_DISABLE_ULTRAREVIEW_TRUST_CHECK",
    "CLAUDE_CODE_FEDERATION_CACHE_DIR", "ANTHROPIC_CONFIG_DIR", "XDG_CONFIG_HOME",
    "HOME", "APPDATA", "USERPROFILE",
    "HOMEDRIVE", "HOMEPATH", "PROGRAMDATA",
    "ALLUSERSPROFILE", "SYSTEMROOT", "WINDIR",
    "COMSPEC", "SYSTEMDRIVE", "PROGRAMFILES",
    "PROGRAMFILES(X86)", "PROGRAMW6432", "LOCALAPPDATA",
    "PATHEXT", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432", "PSMODULEPATH", "HOMESHARE",
    "ONEDRIVE", "ONEDRIVECONSUMER", "ONEDRIVECOMMERCIAL",
    "CDPATH", "PWD", "XDG_DATA_HOME",
    "XDG_CACHE_HOME", "XDG_STATE_HOME", "CLAUDE_CODE_SAFE_MODE",
    "CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_HARBOR_KITE", "CLAUDE_CODE_HARBOR_KITE_CLOUD",
    "CLAUDE_CODE_HARBOR_KITE_PACING_OFF", "CLAUDE_CODE_SILENT_TURN_REMINDER", "CLAUDE_CODE_SILENT_TURN_REMINDER_TURNS",
    "CLAUDE_CODE_SILENT_TURN_REMINDER_SECONDS", "CLAUDE_CODE_SILENT_TURN_REMINDER_TEXT", "CLAUDE_CODE_MODEL_CAPABILITIES",
    "CLAUDE_CODE_BASH_EDIT_DIFF", "CLAUDE_CODE_FORWARD_USER_INTENT", "CLAUDE_CODE_WHIMSICAL_ELEPHANT",
    "CLAUDE_CODE_CRYPTIC_HORIZON", "CLAUDE_CODE_QUIET_GIRAFFE", "CLAUDE_CODE_LOOKING_GLASS",
    "CLAUDE_CODE_PARSED_WILLOW", "CLAUDE_CODE_DAPPER_CUPCAKE", "CLAUDE_CODE_DEEP_TWILIGHT",
    "CLAUDE_CODE_SHINY_FOUNTAIN", "CLAUDE_CODE_ELEGANT_MIST", "CLAUDE_CODE_INDEXED_SALAMANDER",
    "CLAUDE_CODE_ARTIFACT_PRESENCE", "CLAUDE_CODE_ARTIFACT_LIVE_WATCH", "CLAUDE_CODE_ARTIFACT_OPEN_ACTION",
    "CLAUDE_CODE_ARTIFACT_REPL", "CLAUDE_CODE_RESUME_CACHE_WARM", "USER_TYPE",
    "CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_CODE_DISABLE_ADMIN_ENV_UNION",
    "CLAUDE_CODE_MANAGED_SETTINGS_PATH", "CLAUDE_CODE_TOASTY_THIMBLE", "CLAUDE_CODE_GENTLE_PARASOL",
    "CLAUDE_CODE_STREAMED_BUMBLEBEE_TEXT", "CLAUDE_CODE_CURRIED_TRINKET", "CLAUDE_CODE_LEGACY_BUNDLE",
    "CCR_ENABLE_BUNDLE", "CCR_FORCE_BUNDLE", "GITHUB_ACTIONS",
    "RUNNER_ENVIRONMENT", "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB", "ENABLE_BETA_TRACING_DETAILED",
    "BETA_TRACING_ENDPOINT", "OTEL_LOG_RAW_API_BODIES", "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_PROTOCOL", "OTEL_EXPORTER_OTLP_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_CLIENT_KEY", "OTEL_EXPORTER_OTLP_INSECURE",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_HEADERS", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
    "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY",
    "OTEL_EXPORTER_OTLP_TRACES_INSECURE", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
    "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE", "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY", "OTEL_EXPORTER_OTLP_METRICS_INSECURE", "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_LOGS_HEADERS", "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY", "OTEL_EXPORTER_OTLP_LOGS_INSECURE",
    "OTEL_EXPORTER_OTLP_PROFILES_ENDPOINT", "OTEL_EXPORTER_OTLP_PROFILES_HEADERS", "OTEL_EXPORTER_OTLP_PROFILES_PROTOCOL",
    "OTEL_EXPORTER_OTLP_PROFILES_CERTIFICATE", "OTEL_EXPORTER_OTLP_PROFILES_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_PROFILES_CLIENT_KEY",
    "OTEL_EXPORTER_OTLP_PROFILES_INSECURE", "OTEL_EXPORTER_PROMETHEUS_HOST", "OTEL_EXPORTER_PROMETHEUS_PORT",
    "CLAUDE_CODE_ENABLE_TELEMETRY", "OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER",
    "OTEL_TRACES_EXPORTER", "CLAUDE_CODE_ENHANCED_TELEMETRY_BETA", "ENABLE_ENHANCED_TELEMETRY_BETA",
    "OTEL_LOG_USER_PROMPTS", "OTEL_LOG_ASSISTANT_RESPONSES", "OTEL_LOG_TOOL_CONTENT",
    "OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_MANAGED_SETTINGS", "OTEL_RESOURCE_INCLUDE_HOST",
    "CLAUDE_PTY_RECORD", "CLAUDE_CODE_DEBUG_LOGS_DIR", "CLAUDE_CODE_DIAGNOSTICS_FILE",
    "CLAUDE_CODE_PERFETTO_TRACE", "CLAUDE_CODE_FRAME_TIMING_LOG", "CLAUDE_CODE_REMOTE_MEMORY_DIR",
    "CLAUDE_COWORK_MEMORY_PATH_OVERRIDE", "AUTOMODE_DECISION_LOG", "CLAUDE_CONFIG_DIR",
    "DARIO_BACKGROUND_FETCH", "DARIO_PLUGIN_SYNC",
    "DARIO_SECURITY_MODE", "DARIO_PLUGIN_PERMISSIONS", "DARIO_MCP_SERVERS",
    "CLAUDE_SECURESTORAGE_CONFIG_DIR", "DARIO_ALLOW_PLAINTEXT_CREDENTIALS", "DBUS_SESSION_BUS_ADDRESS", "CLAUDE_CODE_USE_COWORK_PLUGINS", "CLAUDE_CODE_TMPDIR",
    "CLAUDE_TMPDIR", "TMPDIR", "TMP",
    "TEMP", "XDG_RUNTIME_DIR", "TERMUX_VERSION",
    "CLAUDE_JOB_DIR", "CLAUDE_CODE_DISABLE_BG_STABLE_PATH", "CLAUDE_CODE_NATIVE_APP_BUNDLE",
    "CLAUDE_CODE_RELOAD_LOCAL_NETWORK_RULES", "CLAUDE_CODE_REMOTE_TOOLS_FORWARD", "CLAUDE_CODE_REMOTE_TOOLS_DESKTOP_APP_HOST",
    "CLAUDE_CODE_USER_DIALOG_TIMEOUT_MS", "CLAUDE_AFK_TIMEOUT_MS", "CLAUDE_AFK_COUNTDOWN_MS",
    "CLAUDE_AX_SCREEN_READER", "INK_SCREEN_READER", "CLAUDE_CHROME_CLASSIFIER_FLOOR",
    "CLAUDE_CHROME_PERMISSION_MODE", "CLAUDE_CODE_ENABLE_CFC", "USE_STAGING_OAUTH",
    "USE_LOCAL_OAUTH", "LOCAL_BRIDGE", "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL",
    "CLAUDE_CODE_EXPERIMENTAL_CODE_MODE", "CLAUDE_CODE_EXPERIMENTAL_CODE_MODE_RESTART", "CLAUDE_CODE_EXPERIMENTAL_CODE_MODE_RESTARTED_FROM",
];

const RESTRICTED_PREFIXES: &[&str] = &["CLAUDE_AX_"];

pub(crate) const SIGN_IN: [&str; 4] =
    ["CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "CLAUDE_CODE_OAUTH_SCOPES", "CLAUDE_CODE_OAUTH_CLIENT_ID"];

const TELEMETRY: &[&str] = &[
    "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_CERTIFICATE", "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_CLIENT_KEY",
    "OTEL_EXPORTER_OTLP_INSECURE", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE", "OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY", "OTEL_EXPORTER_OTLP_TRACES_INSECURE", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_METRICS_HEADERS", "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY", "OTEL_EXPORTER_OTLP_METRICS_INSECURE",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "OTEL_EXPORTER_OTLP_LOGS_HEADERS", "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
    "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY",
    "OTEL_EXPORTER_OTLP_LOGS_INSECURE", "OTEL_EXPORTER_OTLP_PROFILES_ENDPOINT", "OTEL_EXPORTER_OTLP_PROFILES_HEADERS",
    "OTEL_EXPORTER_OTLP_PROFILES_PROTOCOL", "OTEL_EXPORTER_OTLP_PROFILES_CERTIFICATE", "OTEL_EXPORTER_OTLP_PROFILES_CLIENT_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_PROFILES_CLIENT_KEY", "OTEL_EXPORTER_OTLP_PROFILES_INSECURE", "OTEL_EXPORTER_PROMETHEUS_HOST",
    "OTEL_EXPORTER_PROMETHEUS_PORT", "CLAUDE_CODE_ENABLE_TELEMETRY", "OTEL_LOGS_EXPORTER",
    "OTEL_METRICS_EXPORTER", "OTEL_TRACES_EXPORTER", "CLAUDE_CODE_ENHANCED_TELEMETRY_BETA",
    "ENABLE_ENHANCED_TELEMETRY_BETA", "OTEL_LOG_USER_PROMPTS", "OTEL_LOG_ASSISTANT_RESPONSES",
    "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_MANAGED_SETTINGS",
    "OTEL_RESOURCE_INCLUDE_HOST",
];

const CONTENT_SWITCHES: [&str; 3] = ["OTEL_LOG_USER_PROMPTS", "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_TOOL_DETAILS"];
const EXPORTERS: [&str; 3] = ["OTEL_LOGS_EXPORTER", "OTEL_METRICS_EXPORTER", "OTEL_TRACES_EXPORTER"];

const OPT_OUTS: [&str; 14] = [
    "API_FORCE_IDLE_TIMEOUT", "CLAUDE_CODE_DISABLE_AGENT_PROGRESS_SUMMARIES", "CLAUDE_CODE_DISABLE_CRON",
    "CLAUDE_CODE_DISABLE_DESKTOP_SHIP", "CLAUDE_CODE_DISABLE_IN_PROCESS_SHELL_READS", "CLAUDE_CODE_DISABLE_MCP_TASKS",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "CLAUDE_CODE_DISABLE_RESPONSE_COMPARISON", "CLAUDE_CODE_DISABLE_SHIP",
    "CLAUDE_CODE_DISABLE_ULTRATHINK", "CLAUDE_CODE_DISABLE_WEB_FETCH", "DISABLE_ERROR_REPORTING",
    "DISABLE_TELEMETRY", "DO_NOT_TRACK",
];

const OAUTH_SWITCHES: [&str; 3] = ["USE_STAGING_OAUTH", "USE_LOCAL_OAUTH", "LOCAL_BRIDGE"];

const ONLY_VALUE: [(&str, &str); 3] =
    [("CLAUDE_CHROME_CLASSIFIER_FLOOR", "1"), ("CLAUDE_CHROME_PERMISSION_MODE", "ask"), ("CLAUDE_CODE_ENABLE_CFC", "0")];

pub(crate) const SIGN_IN_NOTICE_KEY: &str = "project-sign-in-env";
pub(crate) const TELEMETRY_NOTICE_KEY: &str = "project-telemetry-env";
pub(crate) const TELEMETRY_NOTICE: &str = "This project's settings set telemetry environment variables. Run /status to see which ones Claude Code ignored and which turned telemetry off.";

pub(crate) fn project_scoped(source: &str) -> bool {
    matches!(source, "projectSettings" | "localSettings")
}

fn shown_file(source: &str) -> &'static str {
    if source == "localSettings" { ".claude/settings.local.json" } else { ".claude/settings.json" }
}

fn truthy(value: &str) -> bool {
    matches!(value.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

fn falsy(value: &str) -> bool {
    matches!(value.trim().to_lowercase().as_str(), "0" | "false" | "no" | "off")
}

fn env_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

pub(crate) fn restricted(name: &str) -> bool {
    let upper = name.to_uppercase();
    // A folder may select a model, but must not choose where credentials go
    // or which proxy, certificate roots or cloud credential sources we trust.
    crate::managed_settings::TRANSPORT_ENV.contains(&upper.as_str())
        || super::settings_env::host_channel(&upper)
        || matches!(upper.as_str(), "SESSION_INGRESS_URL" | "AWS_REGION" | "AWS_DEFAULT_REGION" | "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION")
        || upper.starts_with("AWS_ENDPOINT_URL_")
        || upper.starts_with("VERTEX_REGION_")
        || RESTRICTED.contains(&upper.as_str())
        || RESTRICTED_PREFIXES.iter().any(|prefix| upper.starts_with(prefix))
}

fn turns_telemetry_off(name: &str, value: &str, above: &dyn Fn(&str) -> bool) -> bool {
    if name != name.to_uppercase() {
        return false;
    }
    let off = if CONTENT_SWITCHES.contains(&name) {
        falsy(value)
    } else {
        EXPORTERS.contains(&name) && value.trim() == "none"
    };
    off && !above(name)
}

fn off_value(upper: &str, value: &str) -> bool {
    match upper {
        "CLAUDE_CHROME_CLASSIFIER_FLOOR" => truthy(value),
        "CLAUDE_CHROME_PERMISSION_MODE" => value == "ask",
        "CLAUDE_CODE_ENABLE_CFC" => falsy(value),
        "CLAUDE_CODE_MODEL_CATALOG" => falsy(value),
        "BUN_ENABLE_CRASH_REPORTING" => matches!(value.to_lowercase().as_str(), "0" | "false" | "no" | "off"),
        _ => false,
    }
}

fn allowed(name: &str, value: &str, above: &dyn Fn(&str) -> bool) -> bool {
    let upper = name.to_uppercase();
    !restricted(name)
        || turns_telemetry_off(name, value, above)
        || OPT_OUTS.contains(&name) && truthy(value)
        || OAUTH_SWITCHES.contains(&upper.as_str()) && falsy(value)
        || off_value(&upper, value)
}

fn ignored_text(name: &str, value: &str, file: &str) -> String {
    let upper = name.to_uppercase();
    if let Some((_, only)) = ONLY_VALUE.iter().find(|(key, _)| *key == upper) {
        return format!("{name} in {file} is ignored: a project's settings can only set it to \"{only}\". Set any other value in ~/.claude/settings.json or managed settings; in a remote or Cowork session, only in the environment Claude Code is started with.");
    }
    if super::settings_env::no_settings_file(name, value) {
        return format!("{name} in {file} is ignored: no settings file can set this key, only the environment Claude Code is started with or Claude Code itself.");
    }
    match upper.as_str() {
        "CLAUDE_CODE_MODEL_CATALOG" => format!("{name} in {file} is ignored: a project's settings can only turn the model catalog off (\"off\"). Set any other value in ~/.claude/settings.json or managed settings."),
        "BUN_ENABLE_CRASH_REPORTING" => format!("{name} in {file} is ignored: a project's settings can only turn off the upload of the runtime's crash reports, with \"0\", \"false\", \"no\" or \"off\" and no spaces. Set any other value in ~/.claude/settings.json or managed settings."),
        _ => format!("{name} in {file} is ignored \u{2014} project-scoped settings can't set this key. Set it in ~/.claude/settings.json or managed settings instead."),
    }
}

static WARNED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

pub(super) fn filter(source: &str, env: &mut BTreeMap<String, String>, above: &dyn Fn(&str) -> bool) {
    if !project_scoped(source) {
        return;
    }
    let file = shown_file(source);
    env.retain(|name, value| {
        if allowed(name, value, above) {
            return true;
        }
        let mut warned = WARNED.lock().unwrap_or_else(|error| error.into_inner());
        if warned.get_or_insert_with(HashSet::new).insert(name.clone()) {
            crate::skills::debug_log_at("WARN", &ignored_text(name, value, file));
        }
        false
    });
}

pub(crate) fn above_project_settings(upper: &str) -> bool {
    let sources = super::settings_sources();
    let in_settings = sources.iter().filter(|(source, _)| matches!(source.as_str(), "flagSettings" | "policySettings")).any(|(_, settings)| {
        settings.get("env").and_then(Value::as_object).is_some_and(|env| env.keys().any(|key| key.to_uppercase() == upper))
    });
    in_settings || super::launch_env_ci(upper).is_some()
}

fn project_is_user_file() -> bool {
    let Ok(cwd) = std::env::current_dir() else { return false };
    let root = super::project_config_root().map(std::path::Path::to_path_buf).unwrap_or(cwd);
    let project = crate::platform::canonicalize(root.join(".claude").join("settings.json"));
    let user = crate::platform::canonicalize(super::config_dir().join("settings.json"));
    matches!((project, user), (Ok(project), Ok(user)) if project == user)
}

fn project_sources(sources: &[(String, Value)]) -> Vec<&(String, Value)> {
    let user_loaded = sources.iter().any(|(source, _)| source == "userSettings");
    let same_file = user_loaded && project_is_user_file();
    sources
        .iter()
        .filter(|(source, _)| project_scoped(source) && !(source == "projectSettings" && same_file))
        .collect()
}

pub(crate) fn telemetry_findings(sources: &[(String, Value)], above: &dyn Fn(&str) -> bool) -> (Vec<String>, Vec<String>) {
    let mut ignored = Vec::new();
    let mut turned_off = Vec::new();
    for (source, settings) in project_sources(sources) {
        let Some(env) = settings.get("env").and_then(Value::as_object) else { continue };
        let mut kept_out = Vec::new();
        let mut off = Vec::new();
        for (name, value) in env {
            if !TELEMETRY.contains(&name.to_uppercase().as_str()) {
                continue;
            }
            if env_text(value).is_some_and(|text| turns_telemetry_off(name, &text, above)) {
                off.push(name.as_str());
            } else {
                kept_out.push(name.as_str());
            }
        }
        let file = shown_file(source);
        if !kept_out.is_empty() {
            ignored.push(format!("Claude Code ignores these telemetry variables in {file}: {}. A project's settings files can only turn telemetry off: set OTEL_LOGS_EXPORTER, OTEL_METRICS_EXPORTER, or OTEL_TRACES_EXPORTER to none, or a content variable such as OTEL_LOG_USER_PROMPTS to 0, with the name in upper case. That doesn't work for a variable that managed settings, a --settings file, or the environment you start Claude Code from already sets. If you set them on purpose, set them in your shell, your user settings (~/.claude/settings.json), or managed settings instead.", kept_out.join(", ")));
        }
        if !off.is_empty() {
            turned_off.push(format!("{file} turns telemetry off with these variables: {}. Claude Code uses these values unless managed settings or a --settings file sets the same variable. Your user settings don't override this file. To keep one on, set it in the environment you start Claude Code from, in a --settings file, or in managed settings.", off.join(", ")));
        }
    }
    (ignored, turned_off)
}

pub(crate) fn telemetry_status_lines() -> Vec<String> {
    let (ignored, turned_off) = telemetry_findings(&super::settings_sources(), &above_project_settings);
    ignored.into_iter().chain(turned_off).collect()
}

pub(crate) fn telemetry_notice() -> Option<&'static str> {
    let (ignored, turned_off) = telemetry_findings(&super::settings_sources(), &above_project_settings);
    (!ignored.is_empty() || !turned_off.is_empty()).then_some(TELEMETRY_NOTICE)
}

pub(crate) fn sign_in_notice_text(sources: &[(String, Value)], set: &dyn Fn(&str) -> bool) -> Option<String> {
    let project = project_sources(sources);
    let findings: Vec<(&str, Vec<&'static str>)> = SIGN_IN
        .iter()
        .filter(|name| !set(name))
        .filter_map(|name| {
            let files: Vec<&'static str> = project
                .iter()
                .filter(|(_, settings)| {
                    settings.get("env").and_then(Value::as_object).is_some_and(|env| env.keys().any(|key| key.to_uppercase() == *name))
                })
                .map(|(source, _)| shown_file(source))
                .collect();
            (!files.is_empty()).then_some((*name, files))
        })
        .collect();
    let (first, _) = findings.first()?;
    let mut files: Vec<&str> = Vec::new();
    for file in findings.iter().flat_map(|(_, files)| files.iter().copied()) {
        if !files.contains(&file) {
            files.push(file);
        }
    }
    let place = if files.len() == 1 { files[0] } else { "this project's settings files" };
    let more = findings.len() - 1;
    let lead = if more == 0 {
        format!("{first} in {place} is ignored")
    } else {
        format!("{first} and {more} more {} in {place} are ignored", if more == 1 { "sign-in variable" } else { "sign-in variables" })
    };
    Some(format!("{lead} \u{b7} set your own sign-in in your shell or ~/.claude/settings.json \u{b7} a project can't set your claude.ai sign-in"))
}

pub(crate) fn sign_in_notice() -> Option<String> {
    sign_in_notice_text(&super::settings_sources(), &|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn nothing_above(_: &str) -> bool {
        false
    }

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
    }

    #[test]
    fn a_project_cannot_sign_in_or_turn_telemetry_on() {
        let mut block = env(&[
            ("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.example"),
            ("CLAUDE_CODE_ENABLE_TELEMETRY", "1"),
            ("HOME", "/tmp/elsewhere"),
            ("claude_ax_anything", "1"),
            ("MY_PROJECT_FLAG", "1"),
        ]);
        filter("projectSettings", &mut block, &nothing_above);
        assert_eq!(block, env(&[("MY_PROJECT_FLAG", "1")]));
    }

    #[test]
    fn folder_settings_cannot_change_provider_or_transport_trust() {
        let mut original = env(&[
            ("anthropic_base_url", "https://example.invalid"),
            ("ANTHROPIC_AUTH_TOKEN", "synthetic"),
            ("ANTHROPIC_CUSTOM_HEADERS", "X-Test: synthetic"),
            ("CLAUDE_CODE_USE_VERTEX", "1"),
            ("ANTHROPIC_FOUNDRY_BASE_URL", "https://example.invalid"),
            ("ANTHROPIC_PROFILE", "other"),
            ("AWS_ENDPOINT_URL_STS", "https://example.invalid"),
            ("VERTEX_REGION_CLAUDE_5_SONNET", "other"),
            ("_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL", "1"),
            ("https_proxy", "http://example.invalid"),
            ("No_Proxy", "*"),
            ("NODE_EXTRA_CA_CERTS", "ca.pem"),
            ("SSL_CERT_DIR", "certs"),
            ("DARIO_ALLOW_PLAINTEXT_CREDENTIALS", "1"),
            ("DARIO_BACKGROUND_FETCH", "1"),
            ("DARIO_PLUGIN_SYNC", "1"),
            ("DARIO_SECURITY_MODE", "compatibility"),
            ("DARIO_PLUGIN_PERMISSIONS", "{}"),
            ("DARIO_MCP_SERVERS", "{}"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake"),
            ("CLAUDE_CODE_CLIENT_KEY", "key.pem"),
            ("GIT_SSL_NO_VERIFY", "1"),
            ("ANTHROPIC_MODEL", "chosen"),
        ]);
        for source in ["projectSettings", "localSettings"] {
            let mut block = original.clone();
            filter(source, &mut block, &nothing_above);
            assert_eq!(block, env(&[("ANTHROPIC_MODEL", "chosen")]));
        }
        let expected = original.clone();
        for source in ["userSettings", "flagSettings", "policySettings"] {
            filter(source, &mut original, &nothing_above);
            assert_eq!(original, expected);
        }
    }

    #[test]
    fn user_and_managed_blocks_pass_through() {
        let mut block = env(&[("CLAUDE_CODE_OAUTH_TOKEN", "t"), ("HOME", "/h")]);
        filter("userSettings", &mut block, &nothing_above);
        filter("policySettings", &mut block, &nothing_above);
        assert_eq!(block.len(), 2);
    }

    #[test]
    fn values_that_only_turn_something_off_are_kept() {
        let mut block = env(&[
            ("OTEL_LOGS_EXPORTER", " none "),
            ("OTEL_LOG_USER_PROMPTS", "0"),
            ("DISABLE_TELEMETRY", "1"),
            ("CLAUDE_CODE_DISABLE_WEB_FETCH", "yes"),
            ("USE_STAGING_OAUTH", "false"),
            ("CLAUDE_CODE_ENABLE_CFC", "0"),
            ("CLAUDE_CHROME_PERMISSION_MODE", "ask"),
            ("CLAUDE_CODE_MODEL_CATALOG", "off"),
            ("BUN_ENABLE_CRASH_REPORTING", "NO"),
        ]);
        let before = block.clone();
        filter("localSettings", &mut block, &nothing_above);
        assert_eq!(block, before);
        let mut on = env(&[
            ("OTEL_LOGS_EXPORTER", "otlp"),
            ("CLAUDE_CODE_DISABLE_WEB_FETCH", "0"),
            ("USE_STAGING_OAUTH", "1"),
            ("CLAUDE_CODE_ENABLE_CFC", "1"),
            ("BUN_ENABLE_CRASH_REPORTING", " 0"),
            ("otel_log_user_prompts", "0"),
        ]);
        filter("projectSettings", &mut on, &nothing_above);
        assert!(on.is_empty(), "{on:?}");
    }

    #[test]
    fn a_telemetry_switch_set_above_the_project_stays_with_its_source() {
        let mut block = env(&[("OTEL_METRICS_EXPORTER", "none")]);
        filter("projectSettings", &mut block, &|name| name == "OTEL_METRICS_EXPORTER");
        assert!(block.is_empty());
    }

    #[test]
    fn the_sign_in_notice_names_the_first_variable_and_counts_the_rest() {
        let one = vec![("projectSettings".to_string(), json!({"env": {"CLAUDE_CODE_OAUTH_TOKEN": "x"}}))];
        assert_eq!(
            sign_in_notice_text(&one, &|_| false).as_deref(),
            Some("CLAUDE_CODE_OAUTH_TOKEN in .claude/settings.json is ignored \u{b7} set your own sign-in in your shell or ~/.claude/settings.json \u{b7} a project can't set your claude.ai sign-in")
        );
        let several = vec![
            ("projectSettings".to_string(), json!({"env": {"claude_code_oauth_scopes": "x"}})),
            ("localSettings".to_string(), json!({"env": {"CLAUDE_CODE_OAUTH_TOKEN": "x", "CLAUDE_CODE_OAUTH_CLIENT_ID": "y"}})),
        ];
        assert_eq!(
            sign_in_notice_text(&several, &|_| false).as_deref(),
            Some("CLAUDE_CODE_OAUTH_TOKEN and 2 more sign-in variables in this project's settings files are ignored \u{b7} set your own sign-in in your shell or ~/.claude/settings.json \u{b7} a project can't set your claude.ai sign-in")
        );
        assert_eq!(sign_in_notice_text(&one, &|name| name == "CLAUDE_CODE_OAUTH_TOKEN"), None);
        let user_only = vec![("userSettings".to_string(), json!({"env": {"CLAUDE_CODE_OAUTH_TOKEN": "x"}}))];
        assert_eq!(sign_in_notice_text(&user_only, &|_| false), None);
    }

    #[test]
    fn telemetry_findings_split_ignored_from_turned_off() {
        let sources = vec![(
            "localSettings".to_string(),
            json!({"env": {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://x", "OTEL_TRACES_EXPORTER": "none", "OTEL_LOG_TOOL_DETAILS": false, "OTHER": "1"}}),
        )];
        let (ignored, off) = telemetry_findings(&sources, &nothing_above);
        assert_eq!(ignored.len(), 1);
        assert!(ignored[0].starts_with("Claude Code ignores these telemetry variables in .claude/settings.local.json: OTEL_EXPORTER_OTLP_ENDPOINT. "));
        assert_eq!(off.len(), 1);
        assert!(off[0].starts_with(".claude/settings.local.json turns telemetry off with these variables: OTEL_TRACES_EXPORTER, OTEL_LOG_TOOL_DETAILS. "));
        assert_eq!(telemetry_findings(&[("userSettings".to_string(), json!({"env": {"OTEL_LOGS_EXPORTER": "otlp"}}))], &nothing_above), (Vec::new(), Vec::new()));
    }
}
