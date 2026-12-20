use super::*;
use serde_json::json;
use std::collections::HashMap;


#[test]
fn registry_is_complete_sorted_and_classified() {
    let all = entries();
    assert!(all.windows(2).all(|pair| pair[0].name < pair[1].name), "entries sorted and unique");
    for removed in [
        "CLAUDE_CODE_COLD_COMPACT",
        "CLAUDE_CODE_SUBAGENT_CACHE_EVICT",
        "USE_API_CONTEXT_MANAGEMENT",
        "CLAUDE_CODE_PLAN_V2_AGENT_COUNT",
        "CLAUDE_CODE_PLAN_V2_EXPLORE_AGENT_COUNT",
        "CLAUDE_CODE_ARTIFACT_REPL",
        "CLAUDE_CODE_PARKED_STOP_RETIRES",
        "CLAUDE_CODE_GORSE_PLOVER",
        "CLAUDE_BRIDGE_REATTACH_GROUPING",
        "CLAUDE_CODE_AMBER_ASTROLABE",
        "CLAUDE_CODE_BASALT_COVE",
        "CLAUDE_CODE_CCR_AFFINITY_KEY",
        "CLAUDE_CODE_DISABLE_VITALS_EMITTER",
        "CLAUDE_CODE_FIRST_CALL_THINKING_TITLES",
        "CLAUDE_CODE_FORCE_EVALUATE_MEMORY",
        "SANDBOX_OFFICE_PDF_DIR",
        "SANDBOX_OFFICE_PDF_SEND",
        "VITALS_EMITTER_BIN",
        "CLAUDE_CODE_CREDENTIAL_FILL",
        "CLAUDE_CODE_MARKETPLACE_LOGIN_PASSWORD",
    ] {
        assert!(lookup(removed).is_none(), "{removed} is no longer a setting");
    }
}

#[test]
fn registry_carries_the_oracle_bounds() {
    assert_eq!(
        lookup("CLAUDE_CODE_REMOTE_STALL_CHECK_INTERVAL_MS").unwrap().kind,
        Kind::Int(IntSpec { min: Some(1000), max: Some(5000), digits_only: true, whole_value: false })
    );
    assert_eq!(lookup("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").unwrap().kind, Kind::Bool);
    assert_eq!(lookup("CLAUDE_CODE_PARSED_WILLOW").unwrap().kind, Kind::TriBool);
    assert_eq!(lookup("CLAUDE_CODE_COZY_TEAPOT").unwrap().kind, Kind::Enum(&["strict", "relaxed"]));
    assert!(lookup("NOT_A_REGISTERED_NAME").is_none());
}

fn env_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    let map: HashMap<&str, &str> = pairs.iter().copied().collect();
    move |name| map.get(name).map(|value| value.to_string())
}

#[test]
fn numeric_units_scale_thousands_but_never_truncate_durations() {
    let get = env_of(&[("CLAUDE_CODE_MAX_OUTPUT_TOKENS", "64k"), ("API_TIMEOUT_MS", "60s")]);
    assert_eq!(env_int_in(&get, "CLAUDE_CODE_MAX_OUTPUT_TOKENS"), Some(64_000));
    assert_eq!(env_int_in(&get, "API_TIMEOUT_MS"), None);
    assert_eq!(env_int_in(&|_| Some("1.5k".into()), "BASH_MAX_OUTPUT_LENGTH"), Some(1500));
    assert_eq!(env_int_in(&|_| Some("6k".into()), "CLAUDE_BG_SILENT_PEER_TIMEOUT_MS"), None);
}

#[test]
fn accessors_read_through_the_registry_kind() {
    let get = env_of(&[
        ("CLAUDE_CODE_DISABLE_CLAUDE_MDS", "0"),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "0"),
        ("CLAUDE_CODE_DISABLE_ATTACHMENTS", "true"),
        ("CLAUDE_CODE_PARSED_WILLOW", ""),
        ("CLAUDE_CODE_FIZZY_GROVE", "off"),
        ("BASH_MAX_OUTPUT_LENGTH", "1,000"),
        ("CLAUDE_CODE_COZY_TEAPOT", " relaxed "),
    ]);
    assert!(!env_bool_in(&get, "CLAUDE_CODE_DISABLE_CLAUDE_MDS"));
    assert!(!env_bool_in(&get, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"));
    assert!(env_bool_in(&get, "CLAUDE_CODE_DISABLE_ATTACHMENTS"));
    assert_eq!(env_tri_in(&get, "CLAUDE_CODE_PARSED_WILLOW"), None);
    assert_eq!(env_tri_in(&get, "CLAUDE_CODE_FIZZY_GROVE"), Some(false));
    assert_eq!(env_int_in(&get, "BASH_MAX_OUTPUT_LENGTH"), Some(1000));
    assert_eq!(env_enum_in(&get, "CLAUDE_CODE_COZY_TEAPOT"), Some("relaxed"));
}

#[test]
fn runner_paths_are_raw_but_script_and_package_keys_are_not_typed_settings() {
    let get = env_of(&[
        ("CLAUDE_RUNNER_DENY_READ_FILE", "  /tmp/input  "),
        ("CLAUDE_RUNNER_DENY_READ_REAL_FILE", ""),
        ("CLAUDE_RUNNER_DENY_WRITE_FOLDERS", "a,b "),
        ("CLAUDE_RUNNER_DENY_READ_IN_SANDBOX", "false"),
    ]);
    assert_eq!(env_raw_in(&get, "CLAUDE_RUNNER_DENY_READ_FILE").as_deref(), Some("  /tmp/input  "));
    assert_eq!(env_raw_in(&get, "CLAUDE_RUNNER_DENY_READ_REAL_FILE").as_deref(), Some(""));
    assert_eq!(env_raw_in(&get, "CLAUDE_RUNNER_DENY_WRITE_FOLDERS").as_deref(), Some("a,b "));
    assert!(!env_bool_in(&get, "CLAUDE_RUNNER_DENY_READ_IN_SANDBOX"));
    for name in [
        "CLAUDE_HOOK_GATE",
        "CLAUDE_HOOK_GATE_SCRIPT",
        "CLAUDE_HOOK_GATE_IMPORTS",
        "CLAUDE_HOOK_GATE_BEFORE",
        "CLAUDE_PACKAGE_INDEX_URL",
        "CLAUDE_CONDA_CHANNEL_ALIAS",
        "CLAUDE_SDK_ENV_UPDATE_SKIPPED",
        "CCR_SHR_PROJECT_SETTINGS_FALLBACKC",
    ] {
        assert!(!is_registered(name), "{name} is not exported by the typed registry");
    }
}

#[test]
fn host_and_runner_overrides_preserve_unset_false_and_literal_values() {
    let missing = |_: &str| None;
    let yes = |_: &str| Some(" Yes ".to_string());
    let no = |_: &str| Some("0".to_string());
    for name in [
        "CLAUDE_AGENTS_SELECT_STILL_RUNNING",
        "CLAUDE_CODE_ACCOUNT_CONTENT_VIA_SESSION",
        "CLAUDE_CODE_BLANK_LAUNCH_ENV",
        "CLAUDE_CODE_DESKTOP_CLOUD_READ",
        "CLAUDE_CODE_DISABLE_GIT_REPLY_CHECK",
        "CLAUDE_CODE_DISABLE_STARTUP_TOKEN_ASK",
        "CLAUDE_CODE_ENABLE_BG_SHELL_PRESSURE_REAP",
        "CLAUDE_CODE_EVAL_REVIEW",
        "CLAUDE_CODE_EXIT_CAUSE_ON_STDERR",
        "CLAUDE_CODE_FORK_EACH_MESSAGE",
        "CLAUDE_CODE_HOST_GUARDS_SETUP_TERMINAL",
        "CLAUDE_CODE_INPUT_WAITS_FOR_AUTO_MODE",
        "CLAUDE_CODE_LINEN_TAMARACK",
        "CLAUDE_CODE_OWN_APPENDED_PROMPT",
        "CLAUDE_CODE_PARKED_WAITS_FOR_PERSON",
        "CLAUDE_CODE_PROJECT_CLIENT_DATA",
        "CLAUDE_CODE_REPOSITORY_HOOKS_IN_CHECKOUT",
        "CLAUDE_CODE_SDK_HAS_QUIET_SESSIONS_ASK",
        "CLAUDE_CODE_SIGNED_CALLS_NO_ONE_TO_ASK",
        "CLAUDE_CODE_STREAM_SUBAGENT_TOOL_INPUT",
        "CLAUDE_CODE_USAGE_HOURLY",
        "CLAUDE_CODE_WAIT_FOR_MANAGED_PLUGINS",
        "CLAUDE_RUNNER_DENY_READ_IN_SANDBOX",
        "CLAUDE_RUNNER_DISABLE_GIT_REPLY_CHECK",
        "OTEL_LOG_SYSTEM_PROMPTS",
        "SELF_HOSTED_RUNNER_HOOKS_IN_CHECKOUT",
        "SELF_HOSTED_RUNNER_KEEP_CHECKOUT_SETTINGS",
        "SELF_HOSTED_RUNNER_REQUIRE_DEFAULT_BRANCH_SETTINGS",
    ] {
        assert_eq!(env_parsed_in(&missing, name), Parsed::Bool(false), "{name}");
        assert_eq!(env_parsed_in(&yes, name), Parsed::Bool(true), "{name}");
    }
    for name in [
        "CLAUDE_CODE_DIM_BEHIND_DIALOGS",
        "CLAUDE_CODE_HORIZONTAL_SCROLL",
        "CLAUDE_CODE_IMAGE_THUMBNAILS",
        "CLAUDE_CODE_NEW_PAINTER",
        "CLAUDE_CODE_NEW_VIRTUAL_LIST",
        "CLAUDE_CODE_WORKFLOW_RESEND_STALLED",
        "CLAUDE_CODE_ZSTD_REQUEST_BODIES",
        "CLAUDE_CODE_HOST_KEEPS_PROJECT_CONFIG",
    ] {
        assert_eq!(env_parsed_in(&missing, name), Parsed::Unset, "{name}");
        assert_eq!(env_parsed_in(&no, name), Parsed::Bool(false), "{name}");
    }
    for name in [
        "CCR_MANAGED_OTLP_HEADERS",
        "CLAUDE_AGENTS_RELAUNCH_CHOICES",
        "CLAUDE_BG_LEAD_JOB_DIR",
        "CLAUDE_CODE_ACCOUNT_AUTO_COMPACT_WINDOWS",
        "CLAUDE_CODE_CCR_OWN_TURNS",
        "CLAUDE_CODE_FORCE_PROMPT_REFRESH_VERSION",
        "CLAUDE_CODE_HOST_AUTO_COMPACT_WINDOW",
        "CLAUDE_CODE_HOST_LANGUAGE",
        "CLAUDE_CODE_PANE_FOLDER_HASH",
        "CLAUDE_CODE_PERMISSION_ASKS_REACH_PERSON",
        "CLAUDE_CODE_REMOTE_TOOLS_LINKED_MACHINE",
        "CLAUDE_CODE_RESUME_TRANSCRIPT_PATH",
        "CLAUDE_CODE_RUNNER_FORWARDER_ORIGIN",
        "CLAUDE_CODE_SESSION_OWNER",
        "CLAUDE_CODE_SPEND_TAGS_ORGANIZATION",
        "CLAUDE_RUNNER_GIT_REPLY_CHECK_SAID",
        "CLAUDE_RUNNER_NO_REPOSITORY_FOLDER",
        "CLAUDE_RUNNER_PROJECT_SETTINGS",
        "CLAUDE_SESSION_IDENTITY_TOKEN_FILE",
        "GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES",
        "LC_MESSAGES",
        "MSYS",
        "SELF_HOSTED_RUNNER_SESSION_IDENTITY_TOKEN",
    ] {
        assert_eq!(env_parsed_in(&missing, name), Parsed::Unset, "{name}");
        assert_eq!(env_parsed_in(&yes, name), Parsed::Str("Yes".into()), "{name}");
    }
    for name in [
        "CLAUDE_RUNNER_DENY_READ_FILE",
        "CLAUDE_RUNNER_DENY_READ_REAL_FILE",
        "CLAUDE_RUNNER_DENY_WRITE_FOLDERS",
    ] {
        assert_eq!(env_parsed_in(&missing, name), Parsed::Unset, "{name}");
        assert_eq!(env_parsed_in(&yes, name), Parsed::Str(" Yes ".into()), "{name}");
    }
    for name in ["CLAUDE_CODE_SIGNED_CALLS", "CLAUDE_CODE_AGENT_PROXY_GH_API", "CLAUDE_CODE_CUSTOM_HEADERS_HELPER_TTL_MS", "SELF_HOSTED_RUNNER_DEFAULT_BRANCH_COPY_SECONDS"] {
        assert_eq!(env_parsed_in(&missing, name), Parsed::Unset, "{name}");
        assert_eq!(env_parsed_in(&yes, name), Parsed::Unset, "{name}");
    }
}

#[test]
fn registry_preserves_explicit_false_and_rejects_invalid_policy_values() {
    let get = env_of(&[
        ("IS_DEMO", "0"),
        ("CLAUDE_CODE_DIM_BEHIND_DIALOGS", "off"),
        ("CLAUDE_CODE_IMAGE_THUMBNAILS", "unknown"),
        ("CLAUDE_CODE_SIGNED_CALLS", " Require "),
        ("CLAUDE_CODE_AGENT_PROXY_GH_API", " default "),
        ("CLAUDE_CODE_HOST_KEEPS_PROJECT_CONFIG", " V2 "),
        ("CLAUDE_BRIDGE_REATTACH_SEQ", " 0012 "),
        ("CLAUDE_CODE_CUSTOM_HEADERS_HELPER_TTL_MS", "0"),
        ("SELF_HOSTED_RUNNER_DEFAULT_BRANCH_COPY_SECONDS", "0"),
    ]);
    assert!(!env_bool_in(&get, "IS_DEMO"));
    assert_eq!(env_tri_in(&get, "CLAUDE_CODE_DIM_BEHIND_DIALOGS"), Some(false));
    assert_eq!(env_tri_in(&get, "CLAUDE_CODE_IMAGE_THUMBNAILS"), None);
    assert_eq!(env_enum_in(&get, "CLAUDE_CODE_SIGNED_CALLS"), None);
    assert_eq!(env_enum_in(&get, "CLAUDE_CODE_AGENT_PROXY_GH_API"), Some("default"));
    assert_eq!(env_tri_or_in(&get, "CLAUDE_CODE_HOST_KEEPS_PROJECT_CONFIG"), Some(Err("v2")));
    assert_eq!(env_str_in(&get, "CLAUDE_BRIDGE_REATTACH_SEQ").as_deref(), Some("0012"));
    assert_eq!(env_int_in(&get, "CLAUDE_CODE_CUSTOM_HEADERS_HELPER_TTL_MS"), Some(0));
    assert_eq!(env_int_in(&get, "SELF_HOSTED_RUNNER_DEFAULT_BRANCH_COPY_SECONDS"), None);
}

#[test]
fn call_sites_read_names_as_registered() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    walk(&root.join("src"), &mut files);
    walk(&root.join("crates"), &mut files);
    let qualified = regex::Regex::new(r#"env_registry::(env_(?:bool|tri|int|str|raw|enum|names|tri_or|internal)(?:_in)?)\(\s*(?:[^"()]*,\s*)?"([A-Za-z0-9_]+)""#).unwrap();
    let uses = regex::Regex::new(r"use crate::env_registry::(\{[^}]*\}|\w+);").unwrap();
    let word = regex::Regex::new(r"\w+").unwrap();
    let accessor_kind = regex::Regex::new(r"^env_(\w+?)(?:_in)?$").unwrap();
    let mut checked = 0;
    let mut problems = Vec::new();
    for file in &files {
        if file.ends_with("env_registry/tests.rs") || file.ends_with("src/env_registry.rs") {
            continue;
        }
        let text = std::fs::read_to_string(file).unwrap();
        let mut patterns = vec![qualified.clone()];
        for import in uses.captures_iter(&text) {
            for imported in word.find_iter(&import[1]).map(|found| found.as_str()) {
                if imported.starts_with("env_") {
                    patterns.push(regex::Regex::new(&format!(r#"(?:^|[^\w:])({imported})\(\s*(?:[^"()]*,\s*)?"([A-Za-z0-9_]+)""#)).unwrap());
                }
            }
        }
        for pattern in &patterns {
            for found in pattern.captures_iter(&text) {
                let (accessor, name) = (&found[1], &found[2]);
                let kind_word = &accessor_kind.captures(accessor).unwrap()[1];
                if kind_word == "internal" {
                    if !is_internal(name) || lookup(name).is_some() {
                        problems.push(format!("{}: {name} is not read through the internal shape Xr", file.display()));
                    }
                    checked += 1;
                    continue;
                }
                let Some(entry) = lookup(name) else {
                    problems.push(format!("{}: {name} is not registered", file.display()));
                    continue;
                };
                let ok = match kind_word {
                    "bool" => matches!(entry.kind, Kind::Bool),
                    "tri" => matches!(entry.kind, Kind::TriBool),
                    "tri_or" => matches!(entry.kind, Kind::TriBoolOr(_)),
                    "int" => matches!(entry.kind, Kind::Int(_)),
                    "str" => matches!(entry.kind, Kind::Str),
                    "raw" => matches!(entry.kind, Kind::RawStr),
                    "enum" => matches!(entry.kind, Kind::Enum(_)),
                    "names" => matches!(entry.kind, Kind::Names(_)),
                    _ => true,
                };
                if !ok {
                    problems.push(format!("{}: {accessor}(\"{name}\") but the registry has {:?}", file.display(), entry.kind));
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 100, "{checked} call sites");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn mismatched_reads_fall_back_to_the_registered_kind() {
    if cfg!(debug_assertions) {
        return;
    }
    let get = env_of(&[("CLAUDE_CODE_EMIT_TOOL_USE_SUMMARIES", "0"), ("CLAUDE_CODE_SIMPLE", "1")]);
    assert!(!env_bool_in(&get, "CLAUDE_CODE_EMIT_TOOL_USE_SUMMARIES"));
    assert_eq!(env_tri_in(&get, "CLAUDE_CODE_SIMPLE"), Some(true));
    assert_eq!(env_int_in(&get, "CLAUDE_CODE_SIMPLE"), None);
    assert!(!env_bool_in(&get, "CLAUDE_CODE_NOT_A_THING"));
}

#[test]
fn growthbook_overrides_follow_each_gate_shape() {
    let tri = |value: &'static str| gb_override_in(&|_| Some(value.to_string()), "tengu_parsed_willow");
    assert_eq!(tri("0"), Some(json!(false)));
    assert_eq!(tri("On"), Some(json!(true)));
    assert_eq!(tri("maybe"), None);
    assert_eq!(tri(""), None);
    assert_eq!(gb_override_in(&|_| Some("1".into()), "tengu_gorse_plover"), None);
    let on = |value: &'static str| gb_override_in(&|_| Some(value.to_string()), "tengu_fleetview_simple");
    assert_eq!(on("1"), Some(json!(true)));
    assert_eq!(on("0"), None);
    let off = |value: &'static str| gb_override_in(&|_| Some(value.to_string()), "tengu_glowing_lark");
    assert_eq!(off("true"), Some(json!(false)));
    assert_eq!(off("false"), None);
    let mode = |value: &'static str| gb_override_in(&|_| Some(value.to_string()), "tengu_elegant_mist");
    assert_eq!(mode("messages"), Some(json!("messages")));
    assert_eq!(mode("loud"), None);
    assert_eq!(gb_override_in(&|_| None, "tengu_parsed_willow"), None);
    assert_eq!(gb_override_in(&|_| Some("1".into()), "tengu_unrelated_gate"), None);
}

#[test]
fn growthbook_override_rows_are_sorted_and_typed() {
    let rows = gb_overrides();
    assert!(rows.windows(2).all(|pair| pair[0].gate < pair[1].gate));
    for row in rows {
        let kind = lookup(row.env).unwrap_or_else(|| panic!("{} not registered", row.env)).kind;
        match row.mode {
            GbMode::Tri => assert_eq!(kind, Kind::TriBool, "{}", row.env),
            GbMode::On | GbMode::Off => assert_eq!(kind, Kind::Bool, "{}", row.env),
            GbMode::Enum => assert!(matches!(kind, Kind::Enum(_)), "{}", row.env),
        }
    }
}

#[test]
fn internal_shape_names_read_unset_and_stay_out_of_the_registry() {
    let rows = super::internal::INTERNAL;
    assert_eq!(rows.len(), 60);
    assert!(rows.windows(2).all(|pair| pair[0].0 < pair[1].0), "sorted and unique");
    for (name, offset) in rows {
        assert!(lookup(name).is_none(), "{name} is in both r and Xr");
        assert!(*offset > 320_000_000, "{name} offset {offset}");
        assert_eq!(env_internal(name), Parsed::Unset, "{name}");
    }
    assert!(is_internal("CLAUDE_CODE_ARTIFACT_MCP"));
    assert!(!is_internal("CLAUDE_CODE_ARTIFACT_VERSIONS"));
}
