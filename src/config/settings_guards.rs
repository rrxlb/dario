use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;

const PRIVACY_OPT_OUTS: [&str; 4] = ["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DO_NOT_TRACK", "DISABLE_ERROR_REPORTING"];

fn env_truthy(value: &str) -> bool {
    matches!(value.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

fn js_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "null".into(),
        Value::Bool(on) => on.to_string(),
        Value::Number(number) => match number.as_f64() {
            Some(float) if number.as_i64().is_none() && number.as_u64().is_none() && float.fract() == 0.0 && float.abs() < 1e21 => format!("{float:.0}"),
            _ => number.to_string(),
        },
        Value::Array(items) => items.iter().map(|item| if item.is_null() { String::new() } else { js_string(item) }).collect::<Vec<_>>().join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

fn parse_document(text: &str) -> Option<Value> {
    use serde::Deserialize;
    let mut reader = serde_json::Deserializer::from_str(text);
    reader.disable_recursion_limit();
    let value = Value::deserialize(&mut reader).ok()?;
    reader.end().ok()?;
    Some(value)
}

pub(super) fn privacy_opt_outs(text: &str) -> Vec<(String, String)> {
    let Some(Value::Object(document)) = parse_document(text) else {
        return Vec::new();
    };
    let Some(Value::Object(env)) = document.get("env") else {
        return Vec::new();
    };
    PRIVACY_OPT_OUTS
        .iter()
        .filter_map(|&name| {
            let value = env.get(name).map(js_string).unwrap_or_default();
            let on = match name {
                "DISABLE_ERROR_REPORTING" => !value.is_empty(),
                "DO_NOT_TRACK" => env_truthy(&value),
                _ => !value.is_empty(),
            };
            on.then(|| (name.to_string(), if env_truthy(&value) { value } else { "1".to_string() }))
        })
        .collect()
}

const DOWNLOADS_FOLDER: &str = "connector-downloads";
const CONTAINER_CONNECTOR_DOWNLOADS: &str = "/mnt/user-data/connector-downloads";
const BROWSER_DOWNLOAD_ROOTS: [&str; 2] = ["/mnt/user-data/browser-downloads", "/mnt/user-data/desktop-browser-downloads"];

pub(crate) const DOWNLOADS_REFUSAL: &str = " is not used: it is in a connector-downloads folder, where Claude Code saves files from claude.ai connectors, so no settings are taken from it. To use it, move or rename the folder named connector-downloads.";

fn without_marks(text: &str) -> String {
    text.chars().filter(|c| !matches!(*c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}')).collect()
}

fn is_downloads_folder_name(name: &str) -> bool {
    if name.len() < DOWNLOADS_FOLDER.len() {
        return false;
    }
    let folded = without_marks(&name.to_lowercase().replace('\u{17f}', "s"));
    let Some(rest) = folded.strip_prefix(DOWNLOADS_FOLDER) else {
        return false;
    };
    let rest = rest.trim_start_matches(['.', ' ']);
    rest.is_empty() || rest.starts_with(':')
}

fn segments(path: &str) -> Vec<&str> {
    path.split(['/', '\\']).collect()
}

fn in_browser_downloads(dir: &str) -> bool {
    let normalized = dir.trim_end_matches('/');
    BROWSER_DOWNLOAD_ROOTS.iter().any(|root| normalized == *root || normalized.starts_with(&format!("{root}/")))
}

pub(super) fn named_in_downloads(dir: &str) -> bool {
    segments(dir).into_iter().any(is_downloads_folder_name) || in_browser_downloads(dir)
}

fn work_tree_git_dir(root: &Path) -> Option<PathBuf> {
    let dot = root.join(".git");
    let meta = std::fs::symlink_metadata(&dot).ok()?;
    if meta.is_file() {
        let text = std::fs::read_to_string(&dot).ok()?;
        return Some(root.join(text.trim().strip_prefix("gitdir:")?.trim()));
    }
    Some(dot)
}

fn growthbook_on(name: &str) -> bool {
    super::growthbook_feature(name) != Some(Value::Bool(false))
}

fn repository_at(folder: &Path, downloads: &Path) -> bool {
    if !growthbook_on("bot_protected_tengu_elegant_truffle") || !folder.starts_with(downloads) {
        return false;
    }
    let Some(git_dir) = work_tree_git_dir(folder) else {
        return false;
    };
    !named_in_downloads(&git_dir.to_string_lossy()) && !git_dir.starts_with(downloads)
}

fn saved_download_name(name: &str) -> bool {
    static SAVED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(download-[0-9a-f]{8}(-\d+)?(\.[^./\\]*)?|\..+\.from\.json|\.download-[0-9a-f]{8}(-\d+)?(\.[^./\\]*)?\.part)$").expect("saved-download pattern")
    });
    SAVED.is_match(name)
}

fn marked_as_claude_downloads(folder: &Path) -> bool {
    if repository_at(folder, folder) {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(folder) else {
        return true;
    };
    if entries.flatten().any(|entry| saved_download_name(&entry.file_name().to_string_lossy())) {
        return true;
    }
    let ignore = folder.join(".gitignore");
    let Ok(meta) = std::fs::metadata(&ignore) else {
        return false;
    };
    if !meta.is_file() || meta.len() > 3 {
        return false;
    }
    std::fs::read(&ignore).is_ok_and(|bytes| matches!(bytes.as_slice(), b"*" | b"*\n" | b"*\r\n"))
}

fn in_project_store(folder: &str) -> bool {
    let fold = |part: &str| without_marks(&part.to_lowercase());
    let store: Vec<String> = super::config_dir().join("projects").to_string_lossy().split('/').map(fold).collect();
    let parts: Vec<String> = folder.split('/').map(|part| fold(&part.chars().take(255).collect::<String>())).collect();
    static STORE_NAME: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"\.[0-9a-f]{16}$").expect("store pattern"));
    parts.len() == store.len() + 2 && store.iter().zip(&parts).all(|(own, part)| own == part) && STORE_NAME.is_match(&parts[parts.len() - 2])
}

fn claude_downloads_folder(dir: &str) -> bool {
    if in_browser_downloads(dir) {
        return true;
    }
    let parts = segments(dir);
    let prefixes: Vec<String> = (1..=parts.len()).map(|end| parts[..end].join("/")).filter(|prefix| !prefix.is_empty()).collect();
    (0..parts.len()).filter(|&index| is_downloads_folder_name(parts[index])).any(|index| {
        let folder = parts[..=index].join("/");
        folder == CONTAINER_CONNECTOR_DOWNLOADS
            || in_project_store(&folder)
            || marked_as_claude_downloads(Path::new(&folder)) && !prefixes.iter().any(|prefix| repository_at(Path::new(prefix), Path::new(&folder)))
    })
}

pub(crate) fn settings_folder_in_downloads(dir: &Path) -> bool {
    let spelled = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let spelled = spelled.to_string_lossy();
    named_in_downloads(&spelled) && claude_downloads_folder(&spelled)
}

pub(crate) fn downloads_refusal(file: &Path) -> crate::managed_settings::SettingsFileError {
    let file = file.display().to_string();
    crate::managed_settings::SettingsFileError {
        message: format!("{}{DOWNLOADS_REFUSAL}", file.trim()),
        file,
        path: String::new(),
        severity: crate::managed_settings::SettingsSeverity::Fatal,
        invalid_value: None,
        suggestion: None,
        doc_link: None,
        line: None,
        column: None,
    }
}

pub(crate) const WITHHELD_FOLDER_KEYS: [&str; 15] = [
    "disableAllHooks",
    "enabledPlugins",
    "extraKnownMarketplaces",
    "agent",
    "allowedHttpHookUrls",
    "httpHookAllowedEnvVars",
    "autoMemoryDirectory",
    "modelOverrides",
    "allowedMcpServers",
    "skipWebFetchPreflight",
    "autoUploadSessions",
    "xaaIdp",
    "claudeMdExcludes",
    "enableAllProjectMcpServers",
    "enabledMcpjsonServers",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FolderKeys {
    AsRead,
    None,
    NoneAndOnlyTightens,
}

fn launch_args() -> Vec<String> {
    crate::argv::args().skip(1).take_while(|arg| arg != "--").collect()
}

fn non_interactive(args: &[String]) -> bool {
    use std::io::IsTerminal;
    args.iter().any(|arg| matches!(arg.as_str(), "-p" | "--print" | "--init-only") || arg.starts_with("--sdk-url")) || !std::io::stdout().is_terminal()
}

fn serves_cloud_session(args: &[String]) -> bool {
    let attach = args.iter().any(|arg| arg == "--attach-serve" || arg.starts_with("--attach-serve="));
    let remote = args.iter().any(|arg| arg == "--cloud" || arg == "--remote" || arg.starts_with("--cloud=") || arg.starts_with("--remote="));
    let print = args.iter().any(|arg| arg == "-p" || arg == "--print");
    attach || remote && non_interactive(args) && !print
}

pub(super) fn serves_cloud_session_now() -> bool {
    serves_cloud_session(&launch_args())
}

pub(super) fn folder_keys_from(source: &str, project_is_user_file: bool) -> FolderKeys {
    if source != "projectSettings" && source != "localSettings" {
        return FolderKeys::AsRead;
    }
    let args = launch_args();
    let ignoring_trust = non_interactive(&args) && crate::argv_fast::ignoring_persisted_trust();
    folder_keys(source, project_is_user_file, serves_cloud_session(&args), ignoring_trust)
}

fn folder_keys(source: &str, project_is_user_file: bool, serving: bool, ignoring_trust: bool) -> FolderKeys {
    if !serving && !ignoring_trust || source == "projectSettings" && project_is_user_file {
        return FolderKeys::AsRead;
    }
    if ignoring_trust {
        FolderKeys::NoneAndOnlyTightens
    } else {
        FolderKeys::None
    }
}

fn tightening_list() -> Vec<(&'static [&'static str], Vec<Value>)> {
    let on = || vec![Value::Bool(true)];
    let off = || vec![Value::Bool(false)];
    let text = |values: &[&str]| values.iter().map(|value| Value::String((*value).to_string())).collect::<Vec<_>>();
    vec![
        (&["allowManagedPermissionRulesOnly"], on()),
        (&["allowManagedHooksOnly"], on()),
        (&["allowManagedMcpServersOnly"], on()),
        (&["enforceAvailableModels"], on()),
        (&["disableAllHooks"], on()),
        (&["disableClaudeAiConnectors"], on()),
        (&["disableLocalMcpServers"], on()),
        (&["disableCommandPluginSources"], on()),
        (&["disableSideloadFlags"], on()),
        (&["disableSkillShellExecution"], on()),
        (&["disableWindowsBashCommandSplit"], on()),
        (&["disableRemoteControl"], on()),
        (&["disableAgentView"], on()),
        (&["disableWorkflows"], on()),
        (&["disableArtifact"], on()),
        (&["disableBundledSkills"], on()),
        (&["disableDirectMcpSkills"], on()),
        (&["disableMcpEvents"], on()),
        (&["fastModePerSessionOptIn"], on()),
        (&["isolatePeerMachines"], on()),
        (&["strictPluginOnlyCustomization"], on()),
        (&["disableAutoMode"], text(&["disable"])),
        (&["disableDeepLinkRegistration"], text(&["disable"])),
        (&["permissions", "disableBypassPermissionsMode"], text(&["disable"])),
        (&["permissions", "disableAutoMode"], text(&["disable"])),
        (&["permissions", "blockReadsOutsideWorkingDirectories"], on()),
        (&["permissions", "blockWritesOutsideWorkingDirectories"], on()),
        (&["permissions", "denyInsteadOfPrompting"], on()),
        (&["autoMode", "classifyAllShell"], on()),
        (&["worktree", "bgIsolation"], text(&["worktree"])),
        (&["enableArtifact"], off()),
        (&["enableWorkflows"], off()),
        (&["syncClaudeAiSkills"], off()),
        (&["syncClaudeAiPlugins"], off()),
        (&["useAutoModeDuringPlan"], off()),
        (&["skipDangerousModePermissionPrompt"], off()),
        (&["skipAutoPermissionPrompt"], off()),
        (&["enableAllProjectMcpServers"], off()),
        (&["channelsEnabled"], off()),
        (&["skipWebFetchPreflight"], off()),
        (&["skipWorkflowUsageWarning"], off()),
        (&["autoUploadSessions"], off()),
        (&["fileCheckpointingEnabled"], off()),
        (&["remoteControlAtStartup"], off()),
        (&["remoteMessageReceipts"], text(&["off", "on"])),
        (&["remoteTools", "allowUnattendedServing"], off()),
        (&["autoContinueAtUsageLimit"], off()),
        (&["responseComparisonEnabled"], off()),
        (&["disablePluginDirectory"], on()),
        (&["attribution", "sessionUrl"], off()),
        (&["crossSessionInbound"], text(&["refuse", "hold"])),
        (&["remoteControl", "shareHostProfile"], text(&["off", "basic"])),
        (&["modelProposedGoals"], text(&["disabled", "alwaysAsk"])),
        (&["maxEffortLevel"], text(&["low", "medium", "high", "xhigh", "max"])),
        (&["feedbackDrafts"], text(&["off"])),
        (&["availableModelsMatch"], text(&["exact"])),
        (&["askUserQuestionTimeout"], text(&["never"])),
        (&["dialogExpiry"], text(&["never"])),
    ]
}

fn value_at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(value, |at, key| at.as_object()?.get(*key))
}

fn remove_path(value: &mut Value, path: &[&str]) {
    let Some((last, parents)) = path.split_last() else { return };
    let Some(Value::Object(parent)) = parents.iter().try_fold(&mut *value, |at, key| at.as_object_mut()?.get_mut(*key)) else {
        return;
    };
    parent.remove(*last);
    for depth in (1..path.len()).rev() {
        let empty = value_at(value, &path[..depth]).and_then(Value::as_object).is_some_and(serde_json::Map::is_empty);
        if !empty {
            break;
        }
        if let Some(Value::Object(holder)) = path[..depth - 1].iter().try_fold(&mut *value, |at, key| at.as_object_mut()?.get_mut(*key)) {
            holder.remove(path[depth - 1]);
        }
    }
}

static FOLDER_KEYS_WITHHELD: AtomicBool = AtomicBool::new(false);

pub(crate) const FOLDER_CONFIG_NOT_USED: &str = "This folder's hooks and plugin settings are not used while this computer serves a cloud session. The session may have written them: review them first; put only your own in ~/.claude/settings.json.";

pub(crate) fn folder_config_not_used_notice() -> Option<&'static str> {
    FOLDER_KEYS_WITHHELD.load(Ordering::SeqCst).then_some(FOLDER_CONFIG_NOT_USED)
}

static WARNED_KEYS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub(super) fn withhold_folder_keys(source: &str, keys: FolderKeys, value: &mut Value, user_default_mode: Option<&Value>, user_enabled: bool) -> bool {
    // Even a trusted workspace cannot supply commands that mint credentials
    // or alter the authentication transport. Remove them before deserialization
    // so raw per-source settings and the merged view agree.
    if super::project_env::project_scoped(source) {
        if let Some(object) = value.as_object_mut() {
            for helper in crate::managed_settings::CREDENTIAL_HELPERS {
                object.remove(helper);
            }
        }
    }
    if keys == FolderKeys::AsRead || !value.is_object() {
        return false;
    }
    let withheld: Vec<&str> = WITHHELD_FOLDER_KEYS.iter().copied().filter(|key| value.get(*key).is_some()).collect();
    if let Some(object) = value.as_object_mut() {
        for key in &withheld {
            object.remove(*key);
        }
    }
    let mut loosened: Vec<Vec<&'static str>> = Vec::new();
    if keys == FolderKeys::NoneAndOnlyTightens {
        for (path, restrictive) in tightening_list() {
            if path[0] == "sandbox" {
                continue;
            }
            let Some(current) = value_at(value, path) else { continue };
            let current = if path[0] == "disablePluginDirectory" && *current != Value::Bool(false) { Value::Bool(true) } else { current.clone() };
            if !restrictive.contains(&current) {
                loosened.push(path.to_vec());
            }
        }
        let mode = value_at(value, &["permissions", "defaultMode"]).cloned();
        if let Some(mode) = mode {
            let user_mode = (mode == "plan" && user_enabled).then_some(user_default_mode).flatten();
            if mode != "plan" || user_mode.is_some_and(|user| *user != "bypassPermissions") {
                loosened.push(vec!["permissions", "defaultMode"]);
            }
        }
    }
    if withheld.is_empty() && loosened.is_empty() {
        return false;
    }
    for path in &loosened {
        remove_path(value, path);
    }
    let file = if source == "localSettings" { ".claude/settings.local.json" } else { ".claude/settings.json" };
    let fresh: Vec<String> = {
        let mut warned = WARNED_KEYS.lock().unwrap_or_else(|error| error.into_inner());
        loosened
            .iter()
            .map(|path| path.join("."))
            .filter(|key| {
                let mark = format!("{source}:{key}");
                let new = !warned.contains(&mark);
                if new {
                    warned.push(mark);
                }
                new
            })
            .collect()
    };
    if !fresh.is_empty() {
        crate::skills::debug_log_line(&format!(
            "Ignoring {} in {file}: this session's host does not trust the folder, so these values in that file are not read. To use such a value, set it in user or managed settings.",
            fresh.join(", ")
        ));
    }
    if !withheld.is_empty() {
        FOLDER_KEYS_WITHHELD.store(true, Ordering::SeqCst);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn folder_trust_never_authorizes_credential_helpers() {
        for source in ["projectSettings", "localSettings", "userSettings", "policySettings"] {
            let mut settings = serde_json::json!({"model":"test"});
            for helper in crate::managed_settings::CREDENTIAL_HELPERS {
                settings[helper] = serde_json::json!("command");
            }
            withhold_folder_keys(source, FolderKeys::AsRead, &mut settings, None, true);
            assert_eq!(settings["model"], "test");
            for helper in crate::managed_settings::CREDENTIAL_HELPERS {
                assert_eq!(settings.get(helper).is_some(), matches!(source, "userSettings" | "policySettings"));
            }
        }
    }

    #[test]
    fn a_broken_file_keeps_only_its_privacy_switches() {
        let text = r#"{"env":{"DISABLE_TELEMETRY":0,"DO_NOT_TRACK":"no","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"true","DISABLE_ERROR_REPORTING":false,"OTHER":"1"},"permissions":7}"#;
        assert_eq!(
            privacy_opt_outs(text),
            vec![
                ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(), "true".to_string()),
                ("DISABLE_TELEMETRY".to_string(), "1".to_string()),
                ("DISABLE_ERROR_REPORTING".to_string(), "1".to_string()),
            ]
        );
        assert_eq!(privacy_opt_outs(r#"{"env":{"DO_NOT_TRACK":"YES ","DISABLE_TELEMETRY":""}}"#), vec![("DO_NOT_TRACK".to_string(), "YES ".to_string())]);
        assert_eq!(privacy_opt_outs(r#"{"env":{"DISABLE_TELEMETRY":null,"DO_NOT_TRACK":[1]}}"#), vec![("DISABLE_TELEMETRY".to_string(), "1".to_string()), ("DO_NOT_TRACK".to_string(), "1".to_string())]);
        assert!(privacy_opt_outs(r#"{"env":{"DISABLE_TELEMETRY":"1"},}"#).is_empty(), "text that does not parse has no env block");
        assert!(privacy_opt_outs(r#"{"env":["DISABLE_TELEMETRY"]}"#).is_empty());
    }

    #[test]
    fn downloads_folder_names_are_matched_as_spelled_on_disk() {
        for name in ["connector-downloads", "Connector-Downloads. ", "connector-download\u{17f}", "connector-\u{200d}downloads", "connector-downloads:stream"] {
            assert!(is_downloads_folder_name(name), "{name}");
        }
        for name in ["connector-downloads-old", "connector_downloads", "downloads"] {
            assert!(!is_downloads_folder_name(name), "{name}");
        }
        assert!(saved_download_name("download-0123abcd.pdf") && saved_download_name(".x.from.json") && !saved_download_name("notes.txt"));
    }

    #[test]
    fn a_project_inside_a_marked_downloads_folder_is_refused() {
        let root = std::env::temp_dir().join(format!("downloads-guard-{}", uuid::Uuid::new_v4().simple()));
        let folder = root.join("connector-downloads");
        let project = folder.join("unzipped");
        std::fs::create_dir_all(project.join(".claude")).unwrap();
        assert!(!settings_folder_in_downloads(&project), "an unmarked folder of that name is the person's own");
        std::fs::write(folder.join(".gitignore"), "*\n").unwrap();
        assert!(settings_folder_in_downloads(&project));
        let elsewhere = root.join("elsewhere").join(".git").join("worktrees").join("unzipped");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(project.join(".git"), format!("gitdir: {}\n", elsewhere.display())).unwrap();
        assert!(!settings_folder_in_downloads(&project), "a work tree inside it whose git directory is elsewhere owns the folder");
        std::fs::write(project.join(".git"), format!("gitdir: {}\n", folder.join(".gitdir").display())).unwrap();
        assert!(settings_folder_in_downloads(&project), "a git directory inside the downloads folder does not");
        std::fs::remove_file(project.join(".git")).unwrap();
        std::fs::remove_file(folder.join(".gitignore")).unwrap();
        std::fs::write(folder.join("download-0123abcd.pdf"), "x").unwrap();
        assert!(settings_folder_in_downloads(&project));
        assert!(!settings_folder_in_downloads(&root));
        let record = downloads_refusal(&project.join(".claude/settings.json"));
        assert!(record.stops() && record.message.ends_with(DOWNLOADS_REFUSAL) && record.path.is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_folder_is_withheld_only_where_its_host_does_not_trust_it() {
        assert_eq!(folder_keys("projectSettings", false, false, false), FolderKeys::AsRead);
        assert_eq!(folder_keys("localSettings", false, true, false), FolderKeys::None);
        assert_eq!(folder_keys("projectSettings", false, true, true), FolderKeys::NoneAndOnlyTightens);
        assert_eq!(folder_keys("projectSettings", true, true, true), FolderKeys::AsRead);
        assert_eq!(folder_keys("localSettings", true, false, true), FolderKeys::NoneAndOnlyTightens);
        assert!(serves_cloud_session(&["--attach-serve=cse_1".to_string()]));
        assert!(!serves_cloud_session(&["--remote".to_string(), "-p".to_string()]));
    }

    #[test]
    fn untrusted_folder_settings_can_disable_but_not_enable_remote_control() {
        for source in ["projectSettings", "localSettings"] {
            let mut off = json!({"disableRemoteControl": true, "remoteControlAtStartup": false});
            assert!(!withhold_folder_keys(source, FolderKeys::NoneAndOnlyTightens, &mut off, None, true));
            assert_eq!(off, json!({"disableRemoteControl": true, "remoteControlAtStartup": false}));
            let mut on = json!({"disableRemoteControl": false, "remoteControlAtStartup": true});
            assert!(withhold_folder_keys(source, FolderKeys::NoneAndOnlyTightens, &mut on, None, true));
            assert_eq!(on, json!({}));
        }
    }

    #[test]
    fn withheld_keys_go_and_the_rest_may_only_tighten() {
        let mut served = json!({"hooks": {}, "enabledPlugins": {"a@b": true}, "agent": "x", "model": "opus", "disableAllHooks": false, "permissions": {"defaultMode": "acceptEdits"}});
        assert!(withhold_folder_keys("projectSettings", FolderKeys::None, &mut served, None, true));
        assert_eq!(served, json!({"hooks": {}, "model": "opus", "permissions": {"defaultMode": "acceptEdits"}}));

        let mut untrusted = json!({
            "model": "opus",
            "disableWorkflows": false,
            "disableBundledSkills": true,
            "maxEffortLevel": "high",
            "crossSessionInbound": "accept",
            "disablePluginDirectory": "yes",
            "sandbox": {"enabled": false},
            "worktree": {"bgIsolation": "none"},
            "permissions": {"defaultMode": "bypassPermissions", "allow": ["Read"]}
        });
        assert!(withhold_folder_keys("localSettings", FolderKeys::NoneAndOnlyTightens, &mut untrusted, None, true));
        assert_eq!(
            untrusted,
            json!({
                "model": "opus",
                "disableBundledSkills": true,
                "maxEffortLevel": "high",
                "disablePluginDirectory": "yes",
                "sandbox": {"enabled": false},
                "permissions": {"allow": ["Read"]}
            })
        );

        let mut plan = json!({"permissions": {"defaultMode": "plan"}});
        assert!(!withhold_folder_keys("projectSettings", FolderKeys::NoneAndOnlyTightens, &mut plan, Some(&json!("bypassPermissions")), true));
        assert!(withhold_folder_keys("projectSettings", FolderKeys::NoneAndOnlyTightens, &mut plan, Some(&json!("default")), true));
        assert_eq!(plan, json!({}));
        assert_eq!(folder_config_not_used_notice(), Some(FOLDER_CONFIG_NOT_USED));
    }
}
