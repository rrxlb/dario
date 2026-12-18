use super::{Kind, PaneError};
use base64::Engine;
use std::io::Write;

pub fn quote<S: AsRef<str>>(words: &[S]) -> String {
    words
        .iter()
        .map(|word| {
            let word = word.as_ref();
            if word.is_empty() {
                "''".to_string()
            } else if word.chars().all(|c| c.is_ascii_alphanumeric() || "_./:=@+,-".contains(c)) {
                word.to_string()
            } else {
                format!("'{}'", word.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn separate_word(value: &str) -> bool {
    let url = {
        let mut chars = value.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && {
            let scheme: String = value.chars().skip(1).take_while(|c| c.is_ascii_alphanumeric() || "+.-".contains(*c)).collect();
            !scheme.is_empty() && value[1 + scheme.len()..].starts_with("://")
        }
    };
    !value.starts_with('-') && !url && !value.contains('\0')
}

pub fn flag(name: &str, value: &str) -> String {
    let quoted = quote(&[value]);
    let shown = if quoted == value && value.contains(',') { format!("'{value}'") } else { quoted };
    if separate_word(value) {
        format!("{name} {shown}")
    } else {
        format!("{name}={shown}")
    }
}

fn plain(text: &str) -> bool {
    text.chars().all(|c| matches!(c as u32, 0x20 | 0x22 | 0x23 | 0x25..=0x5b | 0x5d..=0x7e))
}

pub fn needs_shell(text: &str) -> bool {
    !plain(text) && crate::flags::on("bot_protected_tengu_sparkling_pike")
}

pub fn cd_then(folder: &str, rest: &str) -> String {
    let line = format!("cd {folder} && env {rest}");
    if needs_shell(&line) {
        format!("cd {folder} && exec env {rest}")
    } else {
        line
    }
}

pub fn respawn_argv(text: &str, shell: Option<&str>) -> Vec<String> {
    if !needs_shell(text) {
        return vec![text.to_string()];
    }
    let shell = shell.filter(|shell| super::tmux::bash_or_zsh(shell)).unwrap_or("/bin/sh");
    vec![shell.to_string(), "-c".to_string(), text.to_string()]
}

pub fn iterm_line(text: &str) -> String {
    if !needs_shell(text) {
        return text.to_string();
    }
    let mut encoder = flate2::GzBuilder::new().operating_system(3).write(Vec::new(), flate2::Compression::default());
    let _ = encoder.write_all(text.as_bytes());
    let packed = encoder.finish().unwrap_or_default();
    let encoded = base64::engine::general_purpose::STANDARD.encode(packed);
    format!("/bin/sh -c 'eval \"`printf %s {encoded} | /usr/bin/base64 --decode| /usr/bin/gunzip`\"'")
}

pub const TEAMMATE_COMMAND: &str = "CLAUDE_CODE_TEAMMATE_COMMAND";

pub fn binary() -> Result<Vec<String>, PaneError> {
    if let Err(error) = crate::bg_env::process_wrapper() {
        return Err(PaneError(format!("{error} \u{2014} the teammate is not started unwrapped; fix the launcher setting, then retry")));
    }
    let program = match std::env::var(TEAMMATE_COMMAND).ok().filter(|value| !value.is_empty()) {
        Some(command) => std::path::PathBuf::from(command),
        None => std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("claude")),
    };
    Ok(crate::bg_env::launch_command(&program))
}

const INHERITED: &[&str] = &[
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
    "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_CODE_USE_GATEWAY",
    "CLAUDE_CODE_BRIDGE_SETTINGS_BINDING",
    "CLAUDE_CODE_BRIDGE_CHILD_HELD_TO_AUTO",
    "ANTHROPIC_AWS_WORKSPACE_ID",
    "ANTHROPIC_AWS_BASE_URL",
    "ANTHROPIC_AWS_API_KEY",
    "CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH",
    "ANTHROPIC_GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_PROJECT",
    "ANTHROPIC_GOOGLE_CLOUD_LOCATION",
    "ANTHROPIC_GOOGLE_CLOUD_WORKSPACE_ID",
    "ANTHROPIC_GOOGLE_CLOUD_BASE_URL",
    "CLAUDE_CODE_SKIP_ANTHROPIC_GOOGLE_CLOUD_AUTH",
    "AWS_BEARER_TOKEN_BEDROCK",
    "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
    "CLAUDE_CODE_SKIP_MANTLE_AUTH",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_PROFILE",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "ANTHROPIC_BEDROCK_SERVICE_TIER",
    "CLAUDE_CODE_AUTO_MODE_SERVER",
    "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS",
    "CLAUDE_CODE_DISABLE_STRUCTURED_OUTPUTS",
    "ANTHROPIC_BEDROCK_REGION_PREFIX",
    "CLAUDE_CODE_SUBAGENT_EFFORT",
    "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_SUBAGENT_MODEL_FORCE",
    "CLAUDE_CODE_SUBAGENT_NO_SMALL_MODELS",
    "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL",
    "CLAUDE_CODE_DISABLE_PROACTIVITY",
    "CLAUDE_CODE_DISABLE_FILE_MENTIONS",
    "CLAUDE_CODE_DISABLE_CRON",
    "CLAUDE_CODE_DISABLE_WEB_FETCH",
    "CLAUDE_CODE_WEBFETCH_MCP_TOOL",
    "CLAUDE_CODE_ENDPOINT_SERVES_WEB_SEARCH",
    "CLAUDE_CODE_DISABLE_MCP_TASKS",
    "CLAUDE_CODE_DISABLE_AGENT_PROGRESS_SUMMARIES",
    "CLAUDE_CODE_DISABLE_IN_PLACE_DELTAS",
    "CLAUDE_CODE_DISABLE_ULTRATHINK",
    "CLAUDE_CODE_DISABLE_SHIP",
    "CLAUDE_CODE_DISABLE_IN_PROCESS_SHELL_READS",
    "DISABLE_COMPACT",
    "CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG",
    "CLAUDE_CODE_HOST_KEEPS_ROUTE",
    "CLAUDE_CODE_HOST_KEPT_ENV",
    "CLAUDE_CODE_KEEP_LAUNCH_SIGN_IN",
    "CLAUDE_CODE_STOP_ON_UNUSABLE_PROFILE",
    "CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG",
    "CLAUDE_CODE_PERSONAL_CONFIG_FIX",
    "CLAUDE_CODE_MODEL_CATALOG",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_REMOTE",
    "CLAUDE_CODE_REMOTE_MEMORY_DIR",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "CLAUDE_CODE_PROXY_RESOLVES_HOSTS",
    "CLAUDE_CODE_DISABLE_RESPONSE_COMPRESSION",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",
    "HTTPLIB2_CA_CERTS",
    "AWS_CA_BUNDLE",
    "DENO_CERT",
    "CARGO_HTTP_CAINFO",
    "PIP_CERT",
    "GIT_SSL_CAINFO",
    "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
    "NIX_SSL_CERT_FILE",
    "HEX_CACERTS_PATH",
    "UV_NATIVE_TLS",
    "DENO_TLS_CA_STORE",
    "CLAUDE_CODE_CERT_STORE",
    "CLAUDE_CODE_DISABLE_LOOPED_CROSS_CERT_DROP",
    "CLAUDE_CODE_DISABLE_SELF_NAMED_CERT_DROP",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "CLAUDE_CODE_DISABLE_FEATURE_FLAGS",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "CLAUDE_CODE_HOST_CREDS_FILE",
    "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
    "CLAUDE_CODE_WITHHOLD_PRODUCT_EVENTS",
    "DISABLE_ERROR_REPORTING",
    "DISABLE_GROWTHBOOK",
    "DISABLE_TELEMETRY",
    "DO_NOT_TRACK",
];

pub trait EnvSource {
    fn get(&self, name: &str) -> Option<String>;
    fn truthy(&self, name: &str) -> bool {
        self.get(name).is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
    }
}

pub struct ProcessEnv;

impl EnvSource for ProcessEnv {
    fn get(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

impl EnvSource for std::collections::BTreeMap<String, String> {
    fn get(&self, name: &str) -> Option<String> {
        std::collections::BTreeMap::get(self, name).cloned()
    }
}

pub fn assignments(env: &dyn EnvSource, backend: Option<Kind>) -> String {
    let mut out = vec!["CLAUDECODE=1".to_string(), "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS=1".to_string()];
    let set = |name: &str| env.get(name).filter(|value| !value.is_empty());
    if let Some(list) = set("CLAUDE_CODE_TASK_LIST_ID") {
        out.push(format!("CLAUDE_CODE_TASK_LIST_ID={}", quote(&[list])));
    }
    if env.truthy("CLAUDE_CODE_HOST_GATEWAY_LINEAGE") && set("CLAUDE_CODE_HOST_CREDS_FILE").is_some() {
        out.push("CLAUDE_CODE_HOST_GATEWAY_LINEAGE=1".into());
    }
    let entry = env.get("CLAUDE_CODE_ENTRYPOINT");
    let off_machine = env.truthy("CLAUDE_CODE_OFF_PERSONS_MACHINE")
        || env.truthy("CLAUDE_CODE_REMOTE")
        || env.get("CLAUDE_SSH_DAEMON_CHILD").is_some()
        || env.get("CLAUDE_SSH_RUN_DIR").is_some()
        || entry.as_deref() == Some("ssh-remote");
    let relayed_remote = env.truthy("CLAUDE_CODE_REMOTE") && !env.truthy("CLAUDE_CODE_OFF_PERSONS_MACHINE") && entry.as_deref() != Some("ssh-remote");
    if off_machine && !relayed_remote {
        out.push("CLAUDE_CODE_OFF_PERSONS_MACHINE=1".into());
    }
    let mut seen = std::collections::HashSet::new();
    for name in INHERITED {
        if !seen.insert(*name) {
            continue;
        }
        if let Some(value) = set(name) {
            out.push(format!("{name}={}", quote(&[value])));
        }
    }
    let profile = set("ANTHROPIC_PROFILE").map(|value| value.trim().to_string()).unwrap_or_default();
    let config_dir = set("ANTHROPIC_CONFIG_DIR")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|dir| std::path::absolute(&dir).map(|path| path.to_string_lossy().into_owned()).unwrap_or(dir))
        .unwrap_or_default();
    out.push(format!("ANTHROPIC_PROFILE={}", quote(&[profile])));
    out.push(format!("ANTHROPIC_CONFIG_DIR={}", quote(&[config_dir])));
    if let Some(dir) = env.get("CLAUDE_SECURESTORAGE_CONFIG_DIR") {
        out.push(format!("CLAUDE_SECURESTORAGE_CONFIG_DIR={}", quote(&[dir])));
    }
    if let Some(tier) = env.get("CLAUDE_CODE_AUTO_MODE_TIER") {
        out.push(format!("CLAUDE_CODE_AUTO_MODE_TIER={}", quote(&[tier])));
    }
    let remote = env.truthy("CLAUDE_CODE_REMOTE");
    let remote_only = |name: &str| if remote { set(name).unwrap_or_default() } else { String::new() };
    out.push(format!("CLAUDE_CODE_ATTRIBUTION_PROJECT={}", quote(&[env.get("CLAUDE_CODE_ATTRIBUTION_PROJECT").unwrap_or_default()])));
    out.push(format!("CLAUDE_PROJECT_UUID={}", quote(&[remote_only("CLAUDE_PROJECT_UUID")])));
    out.push(format!("CLAUDE_CODE_SPEND_PROJECT={}", quote(&[remote_only("CLAUDE_CODE_SPEND_PROJECT")])));
    let iterm = backend == Some(Kind::Iterm2);
    if !iterm {
        out.push(format!("CLAUDE_CODE_SPEND_TAGS={}", quote(&[env.get("CLAUDE_CODE_SPEND_TAGS").unwrap_or_default()])));
    }
    let on_off = |name: &str| if env.truthy(name) { "1" } else { "''" };
    out.push(format!("CLAUDE_CODE_USER_DELEGATED_SESSION_DIRECT_API={}", on_off("CLAUDE_CODE_USER_DELEGATED_SESSION_DIRECT_API")));
    out.push(format!("CLAUDE_CODE_USER_DELEGATED_SESSION={}", on_off("CLAUDE_CODE_USER_DELEGATED_SESSION")));
    out.push(format!("CLAUDE_CODE_USER_DELEGATED_SESSION_ANY_CHECK_MODEL={}", on_off("CLAUDE_CODE_USER_DELEGATED_SESSION_ANY_CHECK_MODEL")));
    for name in [
        "CLAUDE_CODE_USER_DELEGATED_SESSION_SERVER_CHECK_PROVIDERS",
        "CLAUDE_CODE_USER_DELEGATED_SESSION_ROUTINE_SERVER_CHECK_PROVIDERS",
        "CLAUDE_CODE_USER_DELEGATED_SESSION_ALLOWED_CHECK_MODELS",
    ] {
        out.push(format!("{name}={}", quote(&[env.get(name).unwrap_or_default()])));
    }
    out.push("CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS=".into());
    if !iterm {
        out.push("CLAUDE_CODE_LAUNCH_FOLDER_PLUGINS_TRUSTED=".into());
    }
    out.join(" ")
}

pub fn permission_flags(mode: crate::permissions::Mode, plan_required: bool) -> Vec<String> {
    use crate::permissions::Mode;
    if plan_required {
        return vec!["--permission-mode plan".into()];
    }
    match mode {
        Mode::BypassPermissions => vec!["--dangerously-skip-permissions".into()],
        Mode::AcceptEdits => vec!["--permission-mode acceptEdits".into()],
        Mode::Auto => vec!["--permission-mode auto".into()],
        Mode::Plan | Mode::DontAsk | Mode::Default | Mode::Manual => vec!["--permission-mode default".into()],
    }
}

fn values(argv: &[String], name: &str) -> Vec<String> {
    let mut found = Vec::new();
    let glued = format!("{name}=");
    let mut index = 0;
    while index < argv.len() {
        let word = &argv[index];
        if word == "--" {
            break;
        }
        if let Some(value) = word.strip_prefix(&glued) {
            found.push(value.to_string());
        } else if word == name && index + 1 < argv.len() {
            found.push(argv[index + 1].clone());
            index += 1;
        }
        index += 1;
    }
    found
}

fn has(argv: &[String], name: &str) -> bool {
    argv.iter().take_while(|word| *word != "--").any(|word| word == name)
}

fn absolute(cwd: &std::path::Path, value: &str) -> String {
    if value.is_empty() || std::path::Path::new(value).is_absolute() {
        value.to_string()
    } else {
        cwd.join(value).to_string_lossy().into_owned()
    }
}

fn canonical_json(value: &serde_json::Value) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    text.chars().map(|c| if ('\u{7f}'..='\u{9f}').contains(&c) { format!("\\u{:04X}", c as u32) } else { c.to_string() }).collect()
}

pub fn launch_flags(argv: &[String], cwd: &std::path::Path, effort: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let disallowed: Vec<String> = ["--disallowed-tools", "--disallowedTools"].iter().flat_map(|name| values(argv, name)).collect();
    for rule in crate::plugin_eval::fence::split_rules(&disallowed) {
        out.push(flag("--disallowed-tools", &rule));
    }
    for tool in crate::plugin_eval::fence::split_rules(&values(argv, "--tools")) {
        out.push(flag("--tools", &tool));
    }
    if let Some(effort) = effort.map(str::to_string).or_else(|| values(argv, "--effort").pop()) {
        out.push(flag("--effort", &effort));
    }
    if let Some(settings) = values(argv, "--settings").pop() {
        let settings = if settings.trim_start().starts_with('{') { settings } else { absolute(cwd, &settings) };
        out.push(format!("--settings {}", quote(&[settings])));
    }
    if let Some(sources) = values(argv, "--setting-sources").pop() {
        out.push(quote(&[format!("--setting-sources={sources}")]));
    }
    if let Some(managed) = values(argv, "--managed-settings").pop().filter(|managed| !managed.is_empty()) {
        let parsed = serde_json::from_str::<serde_json::Value>(managed.trim()).ok().filter(serde_json::Value::is_object);
        let text = parsed.as_ref().map(canonical_json).unwrap_or_else(|| "invalid".into());
        out.push(format!("--managed-settings {}", quote(&[text])));
    }
    for (from, to) in [("--plugin-dir", "--plugin-dir"), ("--plugin-dir-no-mcp", "--plugin-dir-no-mcp")] {
        for dir in values(argv, from) {
            out.push(format!("{to} {}", quote(&[absolute(cwd, &dir)])));
        }
    }
    for url in values(argv, "--plugin-url") {
        out.push(format!("--plugin-url {}", quote(&[url])));
    }
    if let Some(root) = crate::config::project_config_root() {
        out.push(format!("--project-config-root {}", quote(&[root.to_string_lossy()])));
    }
    for config in values(argv, "--mcp-config") {
        let trimmed = config.trim();
        let inline = trimmed.starts_with('{').then(|| serde_json::from_str::<serde_json::Value>(trimmed).ok()).flatten().filter(serde_json::Value::is_object);
        let text = match inline {
            Some(object) => canonical_json(&object),
            None => config.clone(),
        };
        out.push(format!("--mcp-config {}", quote(&[text])));
    }
    if has(argv, "--strict-mcp-config") {
        out.push("--strict-mcp-config".into());
    }
    if has(argv, "--include-unsupported-models") {
        out.push("--include-unsupported-models".into());
    }
    if has(argv, "--chrome") {
        out.push("--chrome".into());
    } else if has(argv, "--no-chrome") {
        out.push("--no-chrome".into());
    }
    if has(argv, "--restricted") {
        out.push("--restricted".into());
    }
    out
}

pub struct Identity<'a> {
    pub teammate_id: &'a str,
    pub name: &'a str,
    pub team: &'a str,
    pub color: &'a str,
    pub parent_session_id: &'a str,
    pub verify_key: Option<&'a str>,
    pub plan_required: bool,
    pub agent_type: Option<&'a str>,
}

pub fn identity_flags(identity: &Identity<'_>) -> String {
    let mut words = vec![
        flag("--agent-id", identity.teammate_id),
        flag("--agent-name", identity.name),
        flag("--team-name", identity.team),
        format!("--agent-color {}", quote(&[identity.color])),
        format!("--parent-session-id {}", quote(&[identity.parent_session_id])),
    ];
    if let Some(key) = identity.verify_key {
        words.push(flag("--lead-verify-key", key));
    }
    if identity.plan_required {
        words.push("--plan-mode-required".into());
    }
    if let Some(agent_type) = identity.agent_type.filter(|agent_type| !agent_type.is_empty()) {
        words.push(flag("--agent-type", agent_type));
    }
    words.join(" ")
}

pub fn teammate_line(folder: &str, assignments: &str, binary: &[String], identity: &str, flags: &[String], model: &str) -> String {
    let mut session_flags = flags.join(" ");
    let model_flag = flag("--model", model);
    session_flags = if session_flags.is_empty() { model_flag } else { format!("{session_flags} {model_flag}") };
    cd_then(&quote(&[folder]), &format!("{assignments} {} {identity} {session_flags}", quote(binary)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn words_are_quoted_as_the_shell_reads_them() {
        assert_eq!(quote(&["plain/path-1.0:x=y@z+w,v"]), "plain/path-1.0:x=y@z+w,v");
        assert_eq!(quote(&["", "a b", "it's"]), "'' 'a b' 'it'\"'\"'s'");
    }

    #[test]
    fn a_flag_value_that_looks_like_a_flag_or_url_is_glued() {
        assert_eq!(flag("--agent-name", "researcher"), "--agent-name researcher");
        assert_eq!(flag("--tools", "Read,Edit"), "--tools 'Read,Edit'");
        assert_eq!(flag("--effort", "-x"), "--effort=-x");
        assert_eq!(flag("--mcp", "https://example.test/x"), "--mcp=https://example.test/x");
        assert_eq!(flag("--agent-id", "a b@t"), "--agent-id 'a b@t'");
    }

    #[test]
    fn only_a_command_with_shell_specials_runs_whole() {
        assert!(!needs_shell("cd /tmp && env A=1 claude --agent-id x"));
        assert!(needs_shell("echo $HOME"));
        assert!(needs_shell("caf\u{e9}"));
        assert_eq!(respawn_argv("echo hi", None), ["echo hi"]);
        assert_eq!(respawn_argv("echo $X", Some("/bin/zsh")), ["/bin/zsh", "-c", "echo $X"]);
        assert_eq!(respawn_argv("echo $X", Some("/usr/bin/fish")), ["/bin/sh", "-c", "echo $X"]);
        assert_eq!(cd_then("/w", "A=1 c"), "cd /w && env A=1 c");
        assert_eq!(cd_then("'/w!'", "A=1 c"), "cd '/w!' && exec env A=1 c");
    }

    #[test]
    fn an_iterm_command_with_specials_is_packed_and_unpacks_to_itself() {
        use std::io::Read;
        assert_eq!(iterm_line("echo hi"), "echo hi");
        let line = iterm_line("echo $HOME");
        let encoded = line.split("printf %s ").nth(1).unwrap().split(' ').next().unwrap();
        let packed = base64::engine::general_purpose::STANDARD.decode(encoded).unwrap();
        let mut text = String::new();
        flate2::read::GzDecoder::new(&packed[..]).read_to_string(&mut text).unwrap();
        assert_eq!(text, "echo $HOME");
        assert!(line.starts_with("/bin/sh -c 'eval \"`printf %s "));
        assert!(line.ends_with(" | /usr/bin/base64 --decode| /usr/bin/gunzip`\"'"));
    }

    #[test]
    fn the_environment_carries_the_provider_and_the_teams_markers() {
        let env: BTreeMap<String, String> = [
            ("CLAUDE_CODE_USE_BEDROCK", "1"),
            ("AWS_REGION", "us-east-1"),
            ("HTTPS_PROXY", "http://proxy:3128"),
            ("ANTHROPIC_BASE_URL", ""),
            ("CLAUDE_CODE_SPEND_TAGS", "team a"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let tmux = assignments(&env, Some(Kind::Tmux));
        assert!(tmux.starts_with("CLAUDECODE=1 CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS=1 CLAUDE_CODE_USE_BEDROCK=1 AWS_REGION=us-east-1 HTTPS_PROXY=http://proxy:3128 ANTHROPIC_PROFILE='' ANTHROPIC_CONFIG_DIR=''"), "{tmux}");
        assert!(!tmux.contains("ANTHROPIC_BASE_URL"));
        assert!(tmux.contains("CLAUDE_CODE_SPEND_TAGS='team a'"));
        assert!(tmux.ends_with("CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS= CLAUDE_CODE_LAUNCH_FOLDER_PLUGINS_TRUSTED="));
        let iterm = assignments(&env, Some(Kind::Iterm2));
        assert!(!iterm.contains("CLAUDE_CODE_SPEND_TAGS"));
        assert!(iterm.ends_with("CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS="));
    }

    #[test]
    fn the_leaders_mode_becomes_the_teammates_flag() {
        use crate::permissions::Mode;
        assert_eq!(permission_flags(Mode::BypassPermissions, false), ["--dangerously-skip-permissions"]);
        assert_eq!(permission_flags(Mode::AcceptEdits, false), ["--permission-mode acceptEdits"]);
        assert_eq!(permission_flags(Mode::Plan, false), ["--permission-mode default"]);
        assert_eq!(permission_flags(Mode::AcceptEdits, true), ["--permission-mode plan"]);
    }

    #[test]
    fn the_launch_flags_are_replayed_absolute() {
        let argv: Vec<String> = ["claude", "--plugin-dir", "plugins", "--mcp-config={\"mcpServers\": {}}", "--strict-mcp-config", "--disallowed-tools", "Bash(rm:*),WebFetch", "--", "--restricted"]
            .iter()
            .map(|word| word.to_string())
            .collect();
        let flags = launch_flags(&argv, std::path::Path::new("/work"), Some("high"));
        assert_eq!(flags, [
            "--disallowed-tools 'Bash(rm:*)'",
            "--disallowed-tools WebFetch",
            "--effort high",
            if cfg!(windows) { r"--plugin-dir '/work\plugins'" } else { "--plugin-dir /work/plugins" },
            "--mcp-config '{\"mcpServers\":{}}'",
            "--strict-mcp-config",
        ]);
    }

    #[test]
    fn the_line_starts_in_the_folder_and_names_the_model_last() {
        let identity = identity_flags(&Identity {
            teammate_id: "researcher@session-1a2b3c4d",
            name: "researcher",
            team: "session-1a2b3c4d",
            color: "blue",
            parent_session_id: "1a2b3c4d-0000-4000-8000-000000000000",
            verify_key: None,
            plan_required: true,
            agent_type: Some("Explore"),
        });
        assert_eq!(identity, "--agent-id researcher@session-1a2b3c4d --agent-name researcher --team-name session-1a2b3c4d --agent-color blue --parent-session-id 1a2b3c4d-0000-4000-8000-000000000000 --plan-mode-required --agent-type Explore");
        let line = teammate_line("/w x", "CLAUDECODE=1", &["/opt/claude".to_string()], &identity, &["--permission-mode plan".to_string()], "claude-haiku-4-5");
        assert_eq!(line, format!("cd '/w x' && env CLAUDECODE=1 /opt/claude {identity} --permission-mode plan --model claude-haiku-4-5"));
    }
}
