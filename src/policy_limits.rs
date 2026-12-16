mod wif_principal;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::{json, Value};

use crate::config::{self, VERSION};

pub const POLICY_PATH: &str = "/api/claude_code/policy_limits";
const CACHE_FILE: &str = "policy-limits.json";
const STAMP_SUFFIX: &str = ".stamp.json";
const TIMEOUT_MS: u64 = 10_000;
const RETRIES: u32 = 5;
const POLL_MS: u64 = 3_600_000;
const COLD_AWAIT_MS: u64 = 5_000;
const LOADING_TIMEOUT_MS: u64 = 30_000;
const REFUSED_HOLD_MS: i64 = 5_000;
const ACCELERATED_MS: [u64; 6] = [15_000, 15_000, 30_000, 60_000, 180_000, 600_000];
const MAX_TAINTS: usize = 16;
const MAX_HINTS: usize = 256;
const STAMP_SEEN_MAX: usize = 8;
const STAMP_MAX_BYTES: u64 = 4096;
const DENIED: &str = "disabled by your organization's policy";
const LATCHED: &str =
    "disabled for the rest of this session because an organization with a restricted policy was signed in earlier";

fn debug(message: &str) {
    crate::skills::debug_log_line(message);
}

use crate::util::now_ms_i64 as now_ms;

fn sha256_hex(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digest(secret: &str) -> String {
    sha256_hex(secret)[..32].to_string()
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.trim().is_empty())
}

fn served(flag: &str) -> bool {
    !cfg!(test) && config::growthbook_feature(flag) == Some(Value::Bool(true))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Miss {
    Allow,
    Deny,
    Hold,
}

struct Spec {
    key: &'static str,
    denied_under: &'static [&'static str],
    hard_block_under: &'static [&'static str],
    server_populated: bool,
    transcript_scan: bool,
    on_cache_miss: Miss,
    fail_open_deny: bool,
    label: &'static str,
    verb: &'static str,
}

const HIPAA: &[&str] = &["hipaa"];
const HIPAA_ZDR: &[&str] = &["hipaa", "zdr"];

const fn spec(key: &'static str, denied_under: &'static [&'static str], on_cache_miss: Miss, label: &'static str, verb: &'static str) -> Spec {
    Spec {
        key,
        denied_under,
        hard_block_under: &[],
        server_populated: false,
        transcript_scan: false,
        on_cache_miss,
        fail_open_deny: false,
        label,
        verb,
    }
}

impl Spec {
    const fn server(mut self) -> Spec {
        self.server_populated = true;
        self
    }

    const fn scan(mut self) -> Spec {
        self.transcript_scan = true;
        self
    }

    const fn hard(mut self) -> Spec {
        self.hard_block_under = HIPAA;
        self
    }

    const fn fail_open_deny(mut self) -> Spec {
        self.fail_open_deny = true;
        self
    }
}

use Miss::{Allow, Deny, Hold};

static REGISTRY: [Spec; 38] = [
    spec("allow_product_feedback", HIPAA_ZDR, Deny, "Feedback", "is").server(),
    spec("allow_web_fetch", HIPAA, Allow, "Web fetch", "is").server(),
    spec("allow_memory_sync", HIPAA_ZDR, Allow, "Memory sync", "is").hard(),
    spec("allow_design_sync", HIPAA, Allow, "Design sync", "is"),
    spec("allow_channels", HIPAA, Deny, "Channels", "are").fail_open_deny(),
    spec("allow_projects_tool", HIPAA, Hold, "Projects", "are").hard(),
    spec("allow_claude_browser_extension", HIPAA, Allow, "Claude in Chrome", "is").server(),
    spec("allow_remote_sessions", HIPAA, Deny, "Cloud sessions", "are").server(),
    spec("allow_remote_control", HIPAA, Deny, "Remote Control", "is").server(),
    spec("allow_cobalt_plinth", HIPAA_ZDR, Deny, "Artifacts", "are").server(),
    spec("allow_team_onboarding", HIPAA, Hold, "Team onboarding", "is").hard(),
    spec("allow_error_reporting", HIPAA_ZDR, Deny, "Error reporting", "is"),
    spec("allow_auto_mode_sibling_docs", HIPAA, Deny, "Repository lookups", "are"),
    spec("allow_repo_visibility_probe", HIPAA, Hold, "Repository visibility checks", "are"),
    spec("allow_send_file", HIPAA_ZDR, Deny, "File upload", "is"),
    spec("allow_drive_file_references", HIPAA, Deny, "File references for connectors", "are").fail_open_deny(),
    spec("allow_heap_dump", HIPAA_ZDR, Deny, "Heap dumps", "are"),
    spec("allow_local_checkpoint_commit", HIPAA_ZDR, Deny, "Usage-limit checkpoints", "are"),
    spec("allow_plugin_skill_search", HIPAA, Deny, "Plugin and skill search", "is"),
    spec("allow_plugin_directory_search", HIPAA, Deny, "The plugin directory", "is").fail_open_deny(),
    spec("allow_connector_suggest", HIPAA, Deny, "Connector suggestions", "are").fail_open_deny(),
    spec("allow_mcp_task_worker_wake", HIPAA, Deny, "Restarting a worker for a background task", "is"),
    spec("allow_mcp_events", HIPAA, Deny, "MCP events", "are").fail_open_deny(),
    spec("allow_plugin_publish", HIPAA, Deny, "Publishing a plugin from Claude Code", "is").fail_open_deny(),
    spec("allow_account_skills_sync", HIPAA, Deny, "Account skills sync", "is").server(),
    spec("allow_account_plugins_sync", HIPAA, Deny, "Account plugins sync", "is").server(),
    spec("allow_bundled_skills", HIPAA, Allow, "Bundled skills", "are"),
    spec("allow_mycelium", HIPAA_ZDR, Deny, "Peer messaging", "is").hard(),
    spec("allow_usage_transcript_scan", HIPAA, Deny, "Usage patterns", "are").scan(),
    spec("allow_skill_doctor_transcript_scan", HIPAA, Deny, "Skill token counts", "are").scan(),
    spec("allow_insights", HIPAA, Deny, "Insights", "are").scan(),
    spec("allow_stats_transcript_scan", HIPAA, Deny, "Usage stats", "are").scan(),
    spec("allow_model_catalog", HIPAA, Allow, "The model catalog", "is"),
    spec("allow_container_result_files", HIPAA_ZDR, Deny, "Saving large tool results in the tool container", "is"),
    spec("allow_promo_offers", HIPAA, Deny, "Promotional offers", "are"),
    spec("allow_previous_conversation_pointer", HIPAA, Deny, "Linking a new conversation to the one it replaces", "is"),
    spec("allow_api_auth_warm", HIPAA, Deny, "Warming the API credential cache", "is"),
    spec("allow_cache_keepalive", HIPAA, Deny, "Renewing the prompt cache lifetime", "is"),
];

fn spec_of(key: &str) -> Option<&'static Spec> {
    REGISTRY.iter().find(|spec| spec.key == key)
}

pub fn label(key: &str) -> (&str, &'static str) {
    spec_of(key).map_or((key, "is"), |spec| (spec.label, spec.verb))
}

fn server_populated(key: &str) -> bool {
    spec_of(key).is_some_and(|spec| spec.server_populated) && !served("tengu_validated_clover")
}

fn transcript_scan(key: &str) -> bool {
    spec_of(key).is_some_and(|spec| spec.transcript_scan) && !served("tengu_hashed_lark")
}

fn latching(taint: &str) -> bool {
    taint == "hipaa"
}

fn known_regime(taint: &str) -> bool {
    REGISTRY.iter().any(|spec| spec.denied_under.contains(&taint))
}

fn denied_by(key: &str, taints: &[String]) -> bool {
    spec_of(key).is_some_and(|spec| spec.denied_under.iter().any(|regime| taints.iter().any(|taint| taint == regime)))
}

fn hard_blocked_by(key: &str, taints: &[String]) -> bool {
    spec_of(key).is_some_and(|spec| spec.hard_block_under.iter().any(|regime| taints.iter().any(|taint| taint == regime)))
}

fn enforcing_key(key: &str) -> bool {
    key.starts_with("enforce_") || key.starts_with("require_")
}

fn egress_key(key: &str) -> bool {
    matches!(key, "allow_web_fetch" | "allow_design_sync" | "allow_channels")
}

fn restricted(taints: &[String]) -> bool {
    taints.iter().any(|taint| taint == "hipaa")
}

#[derive(Clone, Debug)]
pub struct Body {
    restrictions: HashMap<String, bool>,
    taints: Vec<String>,
    raw: Value,
    lossy: usize,
}

impl Body {
    fn empty() -> Body {
        Body {
            restrictions: HashMap::new(),
            taints: Vec::new(),
            raw: json!({"restrictions": {}, "compliance_taints": [], "monitoring_notice": null, "defaults": {}}),
            lossy: 0,
        }
    }

    fn checksum(&self) -> String {
        match &self.raw {
            Value::Object(object) => crate::managed_settings::checksum(object),
            _ => String::new(),
        }
    }
}

fn sanitize(text: &str, keep_joiners: bool) -> String {
    text.chars()
        .filter(|ch| {
            !ch.is_control()
                && !matches!(*ch, '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
                && (keep_joiners || !matches!(*ch, '\u{200C}' | '\u{200D}'))
        })
        .collect()
}

fn regime_name(raw: &str) -> String {
    let lowered = sanitize(raw, false).to_lowercase();
    let name: String = lowered.chars().take(64).collect::<String>().trim().to_string();
    if !name.is_empty() && name.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-') {
        name
    } else {
        String::new()
    }
}

fn unique(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    items.into_iter().filter(|item| seen.insert(item.clone())).collect()
}

fn parse(raw: &Value) -> Result<Body, &'static str> {
    let object = raw.as_object().ok_or("root")?;
    let mut restrictions = HashMap::new();
    for (key, entry) in object.get("restrictions").and_then(Value::as_object).ok_or("restrictions")? {
        let allowed = entry.get("allowed").and_then(Value::as_bool).ok_or("restrictions")?;
        restrictions.insert(key.clone(), allowed);
    }
    let (taints, lossy) = match object.get("compliance_taints") {
        None => (Vec::new(), 0),
        Some(Value::Array(entries)) => {
            let names: Vec<String> = entries.iter().filter_map(Value::as_str).map(regime_name).filter(|name| !name.is_empty()).collect();
            let malformed = entries.iter().filter(|entry| entry.as_str().is_none_or(|text| regime_name(text).is_empty())).count();
            let names = unique(names);
            if !entries.is_empty() && names.is_empty() {
                return Err("compliance_taints");
            }
            let lossy = malformed + names.len().saturating_sub(MAX_TAINTS);
            (names.into_iter().take(MAX_TAINTS).collect(), lossy)
        }
        Some(_) => return Err("compliance_taints"),
    };
    Ok(Body { restrictions, taints, raw: raw.clone(), lossy })
}

#[derive(Clone, Debug)]
struct Login {
    token: String,
    scopes: Vec<String>,
    plan: Option<String>,
    from_env: bool,
}

#[derive(Clone, Debug, Default)]
struct Auth {
    login: Option<Login>,
    api_key: Option<String>,
    api_key_helper: Option<String>,
    wif: Option<crate::wif::Kind>,
    tunnel: bool,
    auth_token: Option<String>,
    stored_org: Option<String>,
}

fn read_auth(interactive: bool) -> Auth {
    let background = std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg");
    let api_key = env_value("ANTHROPIC_API_KEY").filter(|key| match config::key_response(key) {
        Some(true) => true,
        Some(false) => !interactive && !background,
        None => !background,
    });
    let login = if let Some(token) = env_value("CLAUDE_CODE_OAUTH_TOKEN") {
        Some(Login { token, scopes: vec!["user:inference".into()], plan: None, from_env: true })
    } else if cfg!(test) {
        None
    } else {
        crate::oauth::load().filter(|stored| !stored.access_token.is_empty()).map(|stored| Login {
            token: stored.access_token,
            scopes: stored.scopes,
            plan: stored.subscription_type,
            from_env: false,
        })
    };
    let api_key_helper = config::settings_sources()
        .iter()
        .rev()
        .find_map(|(_, source)| source.get("apiKeyHelper").and_then(Value::as_str).map(str::to_string));
    Auth {
        login,
        api_key,
        wif: if cfg!(test) { None } else { crate::wif::active(api_key_helper.is_some()) },
        tunnel: tunnel(),
        api_key_helper,
        auth_token: env_value("ANTHROPIC_AUTH_TOKEN"),
        stored_org: crate::cloud::organization_uuid(),
    }
}

impl Auth {
    fn claude_ai_enabled(&self) -> bool {
        first_party() && self.auth_token.is_none() && self.api_key.is_none() && self.api_key_helper.is_none()
    }

    fn claude_ai(&self) -> bool {
        self.claude_ai_enabled() && self.login.as_ref().is_some_and(|login| login.scopes.iter().any(|scope| scope == "user:inference"))
    }
}

fn tunnel() -> bool {
    use crate::env_registry::env_str;
    const PLACEHOLDER: &str = "ssh-placeholder";
    if env_str("ANTHROPIC_UNIX_SOCKET").is_none() || env_str("ANTHROPIC_AUTH_TOKEN").is_some() {
        return false;
    }
    let (oauth, key) = (env_str("CLAUDE_CODE_OAUTH_TOKEN"), env_str("ANTHROPIC_API_KEY"));
    oauth.as_deref() == Some(PLACEHOLDER) && key.is_none() || key.as_deref() == Some(PLACEHOLDER) && oauth.is_none()
}

fn first_party() -> bool {
    crate::mcp_login::first_party_provider() && config::env_flag("CLAUDE_CODE_USE_GATEWAY") != Some(true)
}

fn anthropic_base_url() -> bool {
    config::env_flag("_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL") == Some(true) || actual_anthropic_base_url()
}

fn actual_anthropic_base_url() -> bool {
    match env_value("ANTHROPIC_BASE_URL") {
        None => true,
        Some(url) => reqwest::Url::parse(&url).is_ok_and(|url| url.host_str() == Some("api.anthropic.com") && url.port().is_none()),
    }
}

fn machine_pins_org() -> bool {
    !matches!(crate::managed_settings::pinned_orgs(), Ok(None))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ineligible {
    ThirdPartyProvider,
    CustomBaseUrl,
    NoAuth,
    OauthNoInferenceScope,
    ProsumerOauth,
}

fn ineligibility(auth: &Auth) -> Option<Ineligible> {
    if !first_party() {
        return Some(Ineligible::ThirdPartyProvider);
    }
    if !auth.tunnel && !anthropic_base_url() {
        return Some(Ineligible::CustomBaseUrl);
    }
    if auth.tunnel || auth.api_key.is_some() || auth.wif.is_some() {
        return None;
    }
    let Some(login) = &auth.login else { return Some(Ineligible::NoAuth) };
    if !login.scopes.iter().any(|scope| scope == "user:inference") {
        return Some(Ineligible::OauthNoInferenceScope);
    }
    match login.plan.as_deref() {
        None | Some("enterprise" | "team") => None,
        Some(_) if machine_pins_org() => None,
        Some(_) => Some(Ineligible::ProsumerOauth),
    }
}

pub fn eligible() -> bool {
    state().eligible()
}

#[derive(Clone, Debug, PartialEq)]
struct Principal {
    kind: &'static str,
    descriptor: String,
    unclassified: bool,
    orgless: bool,
}

impl Principal {
    fn org(uuid: &str) -> Principal {
        Principal { kind: "org", descriptor: format!("org:{}", uuid.to_lowercase()), unclassified: false, orgless: false }
    }

    fn identity(&self) -> String {
        sha256_hex(&self.descriptor)
    }

    fn loosely_bound(&self) -> bool {
        self.unclassified || self.orgless
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rung {
    None,
    OAuth,
    Helper,
    Key,
    Wif,
    Tunnel,
}

fn principal_of(auth: &Auth) -> (Option<Principal>, Rung) {
    if auth.api_key.is_none() {
        if let Some(login) = auth.login.as_ref().filter(|_| auth.claude_ai()) {
            let token_digest = digest(&login.token);
            let token = |unclassified, orgless| Principal { kind: "token", descriptor: format!("token:{token_digest}"), unclassified, orgless };
            let principal = if login.from_env {
                match env_value("CLAUDE_CODE_ORGANIZATION_UUID") {
                    Some(org) => Principal::org(org.trim()),
                    None => token(false, false),
                }
            } else {
                match auth.stored_org.as_deref() {
                    Some(org) => Principal::org(org),
                    None => token(false, true),
                }
            };
            return (Some(principal), Rung::OAuth);
        }
        if auth.api_key_helper.is_some() {
            return (None, Rung::Helper);
        }
        return (None, Rung::None);
    }
    let key = auth.api_key.as_deref().unwrap_or_default();
    (Some(Principal { kind: "key", descriptor: format!("key:{}", digest(key)), unclassified: false, orgless: false }), Rung::Key)
}

enum Credential {
    OAuth(String),
    ApiKey(String),
    Bearer(String),
    Headers(Vec<(&'static str, String)>),
}

fn run_api_key_helper(helper: &str) -> Option<String> {
    if crate::helper_trust::refused("apiKeyHelper", helper) {
        return None;
    }
    let output = crate::platform::shell::node_shell(helper).output().ok()?;
    let key = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (output.status.success() && !key.is_empty()).then_some(key)
}

fn credential(auth: &Auth) -> Option<Credential> {
    if !first_party() {
        return None;
    }
    if auth.claude_ai() {
        return auth.login.as_ref().map(|login| Credential::OAuth(login.token.clone()));
    }
    if let Some(key) = &auth.api_key {
        return Some(Credential::ApiKey(key.clone()));
    }
    if let Some(key) = auth.api_key_helper.as_deref().and_then(run_api_key_helper) {
        return Some(Credential::ApiKey(key));
    }
    auth.auth_token.clone().filter(|_| anthropic_base_url()).map(Credential::Bearer)
}

fn cache_path() -> PathBuf {
    config::config_dir().join(CACHE_FILE)
}

fn stamp_path() -> PathBuf {
    config::config_dir().join(format!("{CACHE_FILE}{STAMP_SUFFIX}"))
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Evidence {
    seen: Vec<String>,
    incomplete: bool,
    ruled_out: Vec<String>,
}

#[derive(Clone, Debug)]
struct Stamp {
    identity: String,
    sha: String,
    evidence: Evidence,
}

enum StampRead {
    Ok(Stamp),
    Absent,
    Unusable { io: bool },
}

fn hex64(value: &Value) -> Option<String> {
    value.as_str().filter(|text| text.len() == 64 && text.chars().all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch))).map(str::to_string)
}

fn hex_list(value: Option<&Value>) -> Option<Vec<String>> {
    match value {
        None => Some(Vec::new()),
        Some(Value::Array(items)) if items.len() <= STAMP_SEEN_MAX => items.iter().map(hex64).collect(),
        Some(_) => None,
    }
}

fn parse_stamp(text: &str) -> Option<Stamp> {
    let value: Value = serde_json::from_str(text).ok()?;
    if value.get("v")? != &json!(1) {
        return None;
    }
    value.get("kind")?.as_str().filter(|kind| matches!(*kind, "org" | "key" | "wif" | "token"))?;
    let sha = value.get("sha")?.as_str().filter(|sha| (1..=128).contains(&sha.chars().count()))?;
    value.get("confirmed_at")?.as_i64().filter(|at| *at >= 0)?;
    let incomplete = match value.get("hipaa_seen_incomplete") {
        None => false,
        Some(flag) => flag.as_bool()?,
    };
    Some(Stamp {
        identity: hex64(value.get("identity")?)?,
        sha: sha.to_string(),
        evidence: Evidence {
            seen: hex_list(value.get("hipaa_seen"))?,
            incomplete,
            ruled_out: hex_list(value.get("hipaa_ruled_out"))?,
        },
    })
}

fn transient_io(error: &std::io::Error) -> bool {
    matches!(crate::platform::errno(&error), Some(code) if [libc_errno::EMFILE, libc_errno::ENFILE, libc_errno::EAGAIN, libc_errno::EBUSY, libc_errno::EINTR].contains(&code))
}

mod libc_errno {
    pub const EINTR: i32 = 4;
    pub const EBUSY: i32 = 16;
    pub const ENFILE: i32 = 23;
    pub const EMFILE: i32 = 24;
    #[cfg(target_os = "linux")]
    pub const EAGAIN: i32 = 11;
    #[cfg(not(target_os = "linux"))]
    pub const EAGAIN: i32 = 35;
}

fn read_stamp() -> StampRead {
    let path = stamp_path();
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return StampRead::Absent,
        Err(error) => {
            debug(&format!("Policy limits: stamp unreadable ({error}); cache reads as unvouched"));
            return StampRead::Unusable { io: transient_io(&error) };
        }
    };
    if !metadata.is_file() || metadata.len() > STAMP_MAX_BYTES {
        return StampRead::Unusable { io: false };
    }
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_stamp(&text).map_or(StampRead::Unusable { io: false }, StampRead::Ok),
        Err(error) => {
            debug(&format!("Policy limits: stamp unreadable ({error}); cache reads as unvouched"));
            StampRead::Unusable { io: transient_io(&error) }
        }
    }
}

fn prior_evidence(read: &StampRead, known: &Evidence) -> Evidence {
    match read {
        StampRead::Ok(stamp) => stamp.evidence.clone(),
        StampRead::Absent => known.clone(),
        StampRead::Unusable { .. } => Evidence { seen: known.seen.clone(), incomplete: true, ruled_out: Vec::new() },
    }
}

fn stamp_json(identity: &str, kind: &str, sha: &str, confirmed_at: i64, evidence: &Evidence) -> String {
    let skip = evidence.seen.len().saturating_sub(STAMP_SEEN_MAX);
    let mut stamp = json!({
        "v": 1,
        "identity": identity,
        "kind": kind,
        "sha": sha,
        "confirmed_at": confirmed_at,
        "hipaa_seen": evidence.seen[skip..],
    });
    if evidence.incomplete {
        let ruled_skip = evidence.ruled_out.len().saturating_sub(STAMP_SEEN_MAX);
        stamp["hipaa_seen_incomplete"] = json!(true);
        stamp["hipaa_ruled_out"] = json!(evidence.ruled_out[ruled_skip..]);
    }
    stamp.to_string()
}

fn next_evidence(previous: &Evidence, identity: &str, taints: &[String], prior_only: bool) -> Evidence {
    let hipaa = taints.iter().any(|taint| taint == "hipaa");
    if prior_only && !hipaa {
        return previous.clone();
    }
    let mut seen: Vec<String> = previous.seen.iter().filter(|id| *id != identity).cloned().collect();
    let mut ruled_out: Vec<String> = previous.ruled_out.iter().filter(|id| *id != identity).cloned().collect();
    if hipaa {
        seen.push(identity.to_string());
    } else if previous.incomplete {
        ruled_out.push(identity.to_string());
    }
    let incomplete = previous.incomplete || seen.len() > STAMP_SEEN_MAX;
    let skip = seen.len().saturating_sub(STAMP_SEEN_MAX);
    Evidence { seen: seen[skip..].to_vec(), incomplete, ruled_out }
}

fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_data()
}

fn read_disk_body() -> Option<Body> {
    let text = std::fs::read_to_string(cache_path()).ok()?;
    let raw: Value = serde_json::from_str(&text).ok()?;
    parse(&raw).ok()
}

#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    pub success: bool,
    pub error_code: ErrorCode,
    pub http_status: Option<u16>,
    pub host: String,
    pub retrying: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    None,
    AuthFailed,
    Timeout,
    NetworkError,
    RequestFailed,
    ParseFailed,
    Spurious304,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StampVerdict {
    None,
    Legacy,
    Match,
    Torn,
    Foreign,
    Disabled,
}

#[derive(Default)]
struct Store {
    session: Option<Arc<Body>>,
    from_server: bool,
    fail_open: bool,
    disk_suppressed: bool,
    disk_refused_at: Option<i64>,
    stamp_verdict: Option<StampVerdict>,
    disk_checksum: Option<String>,
    attributed: bool,
    attributed_bearer: Option<String>,
    disowned: bool,
    hinted_taints: Vec<String>,
    hinted_denied: Vec<String>,
    hinted_enforced: Vec<String>,
    evidence: Evidence,
    evidence_loaded: bool,
    evidence_unreadable: bool,
    evidence_reread_for: Option<Option<String>>,
    last_outcome: Option<Outcome>,
    settled_without_verdict_for: Option<String>,
    latched: BTreeSet<String>,
    current_taints: Vec<String>,
    revision: u64,
    generation: u64,
    verdict_principal: Option<String>,
    loading: Option<tokio::sync::watch::Receiver<bool>>,
    load_claimed: bool,
    poller: bool,
    cycles: u32,
    accelerated_step: usize,
    accelerated_armed: bool,
    interactive: bool,
    cold_wait_started: Option<std::time::Instant>,
    auth: Option<(Auth, Option<Ineligible>)>,
    wif: wif_principal::Memo,
}

static STORE: LazyLock<Mutex<Store>> = LazyLock::new(|| Mutex::new(Store::default()));

fn state() -> MutexGuard<'static, Store> {
    STORE.lock().unwrap_or_else(|error| error.into_inner())
}

impl Store {
    fn read(&mut self) -> &(Auth, Option<Ineligible>) {
        let interactive = self.interactive;
        self.auth.get_or_insert_with(|| {
            let auth = read_auth(interactive);
            let ineligible = ineligibility(&auth);
            (auth, ineligible)
        })
    }

    fn set_auth(&mut self, auth: Auth) {
        let ineligible = ineligibility(&auth);
        self.auth = Some((auth, ineligible));
    }

    fn auth(&mut self) -> Auth {
        self.read().0.clone()
    }

    fn ineligible(&mut self) -> Option<Ineligible> {
        self.read().1
    }

    fn eligible(&mut self) -> bool {
        self.ineligible().is_none()
    }

    fn principal(&mut self) -> (Option<Principal>, Rung) {
        let auth = self.auth();
        if auth.tunnel {
            return (None, Rung::Tunnel);
        }
        if auth.api_key.is_none() && auth.wif.is_some() {
            return (self.wif.principal(), Rung::Wif);
        }
        principal_of(&auth)
    }

    fn identity(&mut self) -> String {
        self.principal().0.map(|principal| principal.identity()).unwrap_or_default()
    }

    fn bearer_digest(&mut self) -> Option<String> {
        match self.principal() {
            (_, Rung::OAuth) => self.auth().login.map(|login| digest(&login.token)),
            _ => None,
        }
    }

    fn effective_taints(&self) -> Vec<String> {
        let own = self.session.as_ref().map(|body| body.taints.clone()).unwrap_or_default();
        if self.hinted_taints.is_empty() {
            return own;
        }
        unique(self.hinted_taints.iter().cloned().chain(own)).into_iter().take(MAX_TAINTS).collect()
    }

    fn replace_taints(&mut self) {
        let mut current = unique(self.effective_taints());
        current.sort();
        for taint in &current {
            if latching(taint) {
                self.latched.insert(taint.clone());
            }
        }
        self.current_taints = current;
    }

    fn replace_session(&mut self, body: Option<Arc<Body>>, fail_open: bool, keep_attribution: bool) {
        let same = matches!((&body, &self.session), (Some(next), Some(held)) if Arc::ptr_eq(next, held));
        self.fail_open = body.is_some() && (fail_open || self.fail_open && (keep_attribution || same));
        if body.is_none() {
            self.attributed = false;
            self.attributed_bearer = None;
            self.disowned = false;
            self.evidence_reread_for = None;
        }
        self.session = body;
        self.revision += 1;
        self.replace_taints();
    }

    fn install_served(&mut self, body: Option<Arc<Body>>) {
        self.from_server = body.is_some();
        self.replace_session(body, false, false);
    }

    fn install_unattributed(&mut self, body: Arc<Body>) {
        self.from_server = false;
        self.replace_session(Some(body), false, false);
    }

    fn adopt(&mut self, body: Arc<Body>) {
        let held = self.session.is_some();
        if !held {
            self.from_server = false;
            self.attributed = self.stamp_verdict == Some(StampVerdict::Match);
            self.attributed_bearer = if self.attributed { self.bearer_digest() } else { None };
            self.disowned = self.stamp_verdict == Some(StampVerdict::Disabled);
            self.evidence_reread_for = None;
        }
        self.replace_session(Some(body), false, held);
    }

    fn drop_hints(&mut self) {
        if self.hinted_taints.is_empty() && self.hinted_denied.is_empty() && self.hinted_enforced.is_empty() {
            return;
        }
        self.hinted_taints.clear();
        self.hinted_denied.clear();
        self.hinted_enforced.clear();
        self.revision += 1;
        self.replace_taints();
    }

    fn hint_from(&mut self, body: &Body) {
        if self.session.is_some() && self.attributed {
            return;
        }
        let taints = unique(self.hinted_taints.iter().cloned().chain(body.taints.iter().filter(|taint| known_regime(taint)).cloned()));
        let mut denied: Vec<String> = body.restrictions.iter().filter(|(key, allowed)| !**allowed && !enforcing_key(key)).map(|(key, _)| key.clone()).collect();
        denied.sort();
        let denied: Vec<String> = unique(self.hinted_denied.iter().cloned().chain(denied)).into_iter().take(MAX_HINTS).collect();
        let mut enforced: Vec<String> = body.restrictions.iter().filter(|(key, allowed)| **allowed && enforcing_key(key)).map(|(key, _)| key.clone()).collect();
        enforced.sort();
        let enforced: Vec<String> = unique(self.hinted_enforced.iter().cloned().chain(enforced)).into_iter().take(MAX_HINTS).collect();
        if taints.len() == self.hinted_taints.len() && denied.len() == self.hinted_denied.len() && enforced.len() == self.hinted_enforced.len() {
            return;
        }
        self.hinted_taints = taints;
        self.hinted_denied = denied;
        self.hinted_enforced = enforced;
        self.revision += 1;
        self.replace_taints();
    }

    fn note_evidence(&mut self, read: &StampRead) {
        self.evidence_loaded = !matches!(read, StampRead::Unusable { io: true });
        match read {
            StampRead::Ok(stamp) => self.evidence = stamp.evidence.clone(),
            StampRead::Unusable { io: false } => self.evidence_unreadable = true,
            _ => {}
        }
    }

    fn evidence(&mut self) -> Evidence {
        if !self.evidence_loaded {
            self.note_evidence(&read_stamp());
        }
        self.evidence.clone()
    }

    fn admitted_disk(&mut self) -> Option<Arc<Body>> {
        if self.disk_suppressed {
            return self.session.clone();
        }
        if self.disk_refused_at.is_some_and(|at| now_ms() - at < REFUSED_HOLD_MS) {
            return None;
        }
        let stamps_off = served("tengu_twinkling_globe");
        let read = if stamps_off { StampRead::Absent } else { read_stamp() };
        if !self.evidence_loaded && !stamps_off {
            self.note_evidence(&read);
        }
        let body = read_disk_body()?;
        if stamps_off {
            self.stamp_verdict = Some(StampVerdict::Disabled);
            self.disk_refused_at = None;
            return Some(Arc::new(body));
        }
        let checksum = body.checksum();
        self.note_evidence(&read);
        let stamp = match read {
            StampRead::Absent => {
                self.stamp_verdict = Some(StampVerdict::Legacy);
                self.disk_checksum = Some(checksum);
                self.disk_refused_at = None;
                return Some(Arc::new(body));
            }
            StampRead::Ok(stamp) if stamp.sha == checksum => stamp,
            _ => {
                self.stamp_verdict = Some(StampVerdict::Torn);
                self.refuse_disk(&body);
                debug("Policy limits: the cache stamp does not vouch for the cached body; cold start (its compliance taints and explicit denials still deny)");
                return None;
            }
        };
        let identity = self.identity();
        if stamp.identity != identity {
            self.stamp_verdict = Some(StampVerdict::Foreign);
            self.refuse_disk(&body);
            debug("Policy limits: the cache was written under another credential's identity; cold start (its compliance taints and explicit denials still deny until this credential's verdict lands)");
            return None;
        }
        self.stamp_verdict = Some(StampVerdict::Match);
        self.disk_checksum = Some(checksum);
        self.disk_refused_at = None;
        self.drop_hints();
        Some(Arc::new(body))
    }

    fn refuse_disk(&mut self, body: &Body) {
        self.disk_checksum = None;
        self.disk_refused_at = Some(now_ms());
        self.hint_from(body);
    }

    fn verdict(&mut self) -> Option<Arc<Body>> {
        if !self.eligible() {
            return None;
        }
        if let Some(body) = &self.session {
            return Some(body.clone());
        }
        if self.disk_suppressed {
            return None;
        }
        let body = self.admitted_disk()?;
        self.adopt(body.clone());
        Some(body)
    }

    fn verified(&mut self) -> bool {
        self.verdict().is_some() && !self.disowned && !self.fail_open
    }

    fn verdict_absent(&mut self) -> bool {
        if !self.eligible() {
            return false;
        }
        self.verdict().is_none() || self.fail_open
    }

    fn settled_without_verdict(&mut self) -> bool {
        if !self.verdict_absent() {
            return false;
        }
        let Some(settled) = self.settled_without_verdict_for.clone() else { return false };
        settled == self.identity()
    }

    fn seen_under_hipaa(&mut self) -> bool {
        let (principal, _) = self.principal();
        let Some(principal) = principal else { return false };
        let evidence = self.evidence();
        let identity = principal.identity();
        if principal.loosely_bound() {
            let ruled = principal.orgless && !principal.unclassified && evidence.ruled_out.contains(&identity);
            return !evidence.seen.is_empty() || evidence.incomplete && !ruled;
        }
        evidence.seen.contains(&identity) || evidence.incomplete && !evidence.ruled_out.contains(&identity)
    }

    fn hold_stays(&mut self) -> bool {
        match self.principal().0 {
            None => return true,
            Some(principal) if principal.unclassified => return true,
            Some(_) => {}
        }
        if !self.evidence_unreadable {
            self.note_evidence(&read_stamp());
        }
        let seen = self.seen_under_hipaa();
        self.evidence_unreadable || !self.evidence_loaded || seen
    }

    fn egress_withheld_unverified(&mut self, key: &str) -> bool {
        if !egress_key(key) || served("tengu_steady_sunbeam") || !self.eligible() {
            return false;
        }
        if self.session.is_some() && !self.fail_open && !self.disowned {
            return false;
        }
        let (_, rung) = self.principal();
        if rung == Rung::Wif && self.auth().claude_ai() {
            return true;
        }
        if rung == Rung::None && self.auth().auth_token.is_some() && served("tengu_copper_kite") {
            return false;
        }
        matches!(rung, Rung::OAuth | Rung::Tunnel | Rung::None)
    }

    fn egress_withheld_seen(&mut self, key: &str) -> bool {
        if !egress_key(key) || !self.eligible() || served("tengu_tranquil_crescent") {
            return false;
        }
        if self.session.is_some() && self.attributed {
            let bearer = self.auth().login.as_ref().map(|login| digest(&login.token));
            if bearer.is_some() && bearer == self.attributed_bearer {
                return false;
            }
            if self.evidence_reread_for.as_ref() != Some(&bearer) {
                self.evidence_reread_for = Some(bearer);
                self.evidence_loaded = false;
            }
            let evidence = self.evidence();
            let loose = self.principal().0.is_some_and(|principal| principal.loosely_bound());
            if evidence.seen.is_empty() && !evidence.incomplete || !loose {
                return false;
            }
        }
        self.seen_under_hipaa()
    }

    fn egress_withheld(&mut self, key: &str) -> bool {
        let seen = self.egress_withheld_seen(key);
        self.egress_withheld_unverified(key) || seen
    }

    fn allowed_by(&self, body_taints: &[String], restrictions: &HashMap<String, bool>, key: &str, extra: &[String]) -> bool {
        let all: Vec<String> = body_taints.iter().chain(extra).cloned().collect();
        if hard_blocked_by(key, &all) {
            return false;
        }
        if let Some(allowed) = restrictions.get(key) {
            return *allowed;
        }
        if transcript_scan(key) {
            return true;
        }
        let taints: Vec<String> = if server_populated(key) {
            extra
                .iter()
                .filter(|taint| !(latching(taint) && body_taints.contains(taint)))
                .chain(body_taints.iter().filter(|taint| !latching(taint)))
                .cloned()
                .collect()
        } else {
            all
        };
        !denied_by(key, &taints)
    }

    fn denies(&self, key: &str, body: &Body) -> bool {
        if !body.restrictions.contains_key(key) && self.hinted_denied.iter().any(|hinted| hinted == key) {
            return true;
        }
        let own: &[String] = if self.from_server { &body.taints } else { &[] };
        let mut extra: Vec<String> = self.latched.iter().cloned().collect();
        extra.extend(self.hinted_taints.iter().cloned());
        if !self.from_server {
            extra.extend(body.taints.iter().cloned());
        }
        !self.allowed_by(own, &body.restrictions, key, &extra)
    }

    fn allowed(&mut self, key: &str) -> bool {
        let verdict = self.verdict();
        if transcript_scan(key) {
            if let Some(allowed) = verdict.as_ref().and_then(|body| body.restrictions.get(key)) {
                return *allowed;
            }
            return !(self.eligible() && self.hinted_denied.iter().any(|hinted| hinted == key));
        }
        let spec = spec_of(key);
        let Some(body) = verdict else {
            if spec.is_some_and(|spec| spec.on_cache_miss != Miss::Allow) {
                let hold = spec.is_some_and(|spec| spec.on_cache_miss == Miss::Hold);
                if self.eligible() && !(hold && self.settled_without_verdict() && !self.hold_stays()) {
                    return false;
                }
                if key == "allow_product_feedback" && config::essential_traffic_only() && env_value("CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL").is_none() {
                    return false;
                }
            }
            let latched: Vec<String> = self.latched.iter().cloned().collect();
            if denied_by(key, &latched) || self.egress_withheld(key) {
                return false;
            }
            if self.hinted_denied.is_empty() && self.hinted_taints.is_empty() || !self.eligible() {
                return true;
            }
            if self.hinted_denied.iter().any(|hinted| hinted == key) {
                return false;
            }
            return self.allowed_by(&[], &HashMap::new(), key, &self.hinted_taints.clone());
        };
        if spec.is_some_and(|spec| spec.on_cache_miss == Miss::Hold) && self.verdict_absent() && !(self.settled_without_verdict() && !self.hold_stays()) {
            return false;
        }
        if spec.is_some_and(|spec| spec.fail_open_deny) && self.verdict_absent() {
            return false;
        }
        if self.egress_withheld(key) {
            return false;
        }
        !self.denies(key, &body)
    }

    fn enforced(&mut self, key: &str) -> bool {
        let verdict = self.verdict();
        if let Some(body) = &verdict {
            if let Some(allowed) = body.restrictions.get(key) {
                return *allowed;
            }
        }
        self.hinted_enforced.iter().any(|hinted| hinted == key) && (verdict.is_none() || !self.from_server) && self.eligible()
    }

    fn route_missing_outcome(&self) -> bool {
        self.last_outcome.as_ref().is_some_and(|outcome| !outcome.success && outcome.http_status == Some(404))
    }

    fn route_missing(&mut self) -> bool {
        self.eligible() && self.verdict().is_none() && self.route_missing_outcome()
    }

    fn latched_only(&mut self, key: &str) -> bool {
        let latched: Vec<String> = self.latched.iter().cloned().collect();
        if !denied_by(key, &latched) || denied_by(key, &self.current_taints) {
            return false;
        }
        match self.verdict() {
            None => true,
            Some(body) => body.restrictions.get(key) != Some(&false),
        }
    }

    fn deny_kind(&mut self, key: &str) -> Option<DenyKind> {
        if self.allowed(key) {
            return None;
        }
        if self.latched_only(key) {
            return Some(DenyKind::Latched);
        }
        let route = |store: &Store| if store.route_missing_outcome() { DenyKind::RouteMissing } else { DenyKind::CacheMiss };
        let Some(body) = self.verdict() else {
            return Some(if self.route_missing() { DenyKind::RouteMissing } else { DenyKind::CacheMiss });
        };
        let spec = spec_of(key);
        let held = spec.is_some_and(|spec| spec.on_cache_miss == Miss::Hold) || spec.is_some_and(|spec| spec.fail_open_deny) && !self.denies(key, &body);
        if held && self.verdict_absent() {
            return Some(route(self));
        }
        if !self.egress_withheld(key) {
            return Some(DenyKind::OrgDenied);
        }
        Some(route(self))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyKind {
    OrgDenied,
    CacheMiss,
    RouteMissing,
    Latched,
}

pub fn allowed(key: &str) -> bool {
    state().allowed(key)
}

pub fn enforced(key: &str) -> bool {
    state().enforced(key)
}

pub fn command_gate_allows(key: &str) -> bool {
    if spec_of(key).is_none() {
        debug(&format!("[policy] policyGate names unknown policy key \"{key}\"; denying"));
        return false;
    }
    allowed(key)
}

pub fn deny_kind(key: &str) -> Option<DenyKind> {
    state().deny_kind(key)
}

pub fn loaded() -> bool {
    let mut store = state();
    !store.eligible() || store.verdict().is_some()
}

pub fn has_verdict() -> bool {
    state().verdict().is_some()
}

pub(crate) fn verified() -> bool {
    state().verified()
}

// The observer may only fork once the restrictions for this identity are known.
// A stored consumer login has no policy-limits endpoint.
pub(crate) fn observer_allowed() -> bool {
    if !first_party() || !actual_anthropic_base_url() || std::env::var_os("ANTHROPIC_UNIX_SOCKET").is_some()
        || crate::oauth::custom_headers_name("x-api-key") || crate::oauth::custom_headers_name("authorization")
    {
        return false;
    }
    let mut store = state();
    let auth = store.auth();
    if auth.api_key_helper.is_some() {
        return false;
    }
    let verdict = store.verified();
    if auth.auth_token.is_some() {
        let bearer = store.bearer_digest();
        if !verdict || bearer.is_none() || store.attributed_bearer != bearer {
            return false;
        }
    }
    let settled = verdict || (auth.claude_ai()
        && auth.login.as_ref().is_some_and(|login| !login.from_env && matches!(login.plan.as_deref(), Some("pro" | "max")))
        && !machine_pins_org() && !config::bare_session() && auth.wif.is_none());
    observer_clear(&store, settled)
}

fn observer_clear(store: &Store, settled: bool) -> bool {
    settled && !store.latched.iter().chain(&store.current_taints).any(|name| matches!(name.as_str(), "hipaa" | "zdr" | "ldr"))
}

pub fn served_verdict() -> bool {
    let mut store = state();
    store.verdict().is_some() && store.from_server
}

pub(crate) fn computer_use_apps() -> Option<Value> {
    let mut store = state();
    let body = store.verdict()?;
    if store.disowned || !store.from_server {
        return None;
    }
    Some(body.raw.get("computer_use_apps").cloned().unwrap_or_else(|| json!({"denied":[]})))
}

pub(crate) fn principal_identity() -> String {
    state().identity()
}

pub(crate) fn verdict_absent() -> bool {
    let mut store = state();
    store.eligible() && store.verdict().is_none()
}

pub fn route_missing() -> bool {
    state().route_missing()
}

pub fn latched_only(key: &str) -> bool {
    state().latched_only(key)
}

pub fn taints() -> Vec<String> {
    let store = state();
    unique(store.latched.iter().cloned().chain(store.current_taints.iter().cloned()))
}

pub fn tainted(taint: &str) -> bool {
    let store = state();
    store.latched.iter().chain(&store.current_taints).any(|name| name == taint)
}

pub fn currently_tainted(taint: &str) -> bool {
    state().current_taints.iter().any(|name| name == taint)
}

pub(crate) fn upcoming_minimum_version() -> Option<(String, String)> {
    static VERSION: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$").expect("valid regex"));
    static DATE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^20[0-9]{2}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$").expect("valid regex")
    });
    let store = state();
    if store.disowned {
        return None;
    }
    let entry = store.session.as_ref()?.raw.get("upcoming_minimum_version")?.as_object()?;
    let version = entry.get("claude_code")?.as_str().filter(|text| VERSION.is_match(text))?;
    let date = entry.get("date")?.as_str().filter(|text| DATE.is_match(text))?;
    Some((version.to_string(), date.to_string()))
}

pub(crate) fn artifact_create_notice() -> Option<String> {
    let store = state();
    let notice = store.session.as_ref()?.raw.get("artifact_create_notice")?;
    notice.get("text")?.as_str().map(str::to_string)
}

pub(crate) fn residency_evidence(organization: &str) -> (bool, bool) {
    let evidence = state().evidence();
    let seen = evidence.seen.contains(&Principal::org(organization).identity());
    (!evidence.seen.is_empty(), seen)
}

pub(crate) fn residency_covered(current_org: Option<&str>) -> bool {
    let mut store = state();
    if !store.eligible() || env_value("ANTHROPIC_UNIX_SOCKET").is_some() {
        return false;
    }
    let evidence = store.evidence();
    if current_org.is_some_and(|org| evidence.seen.contains(&Principal::org(org).identity())) {
        return true;
    }
    let (principal, _) = store.principal();
    if let Some(principal) = &principal {
        let other = current_org.is_none_or(|org| principal.descriptor != Principal::org(org).descriptor);
        if store.auth().claude_ai_enabled() && principal.kind == "org" && other {
            return false;
        }
    }
    let principal_seen = principal.is_some_and(|principal| !principal.loosely_bound() && evidence.seen.contains(&principal.identity()));
    let hipaa_session = store.session.is_some() && !store.fail_open && !store.disowned
        && store.effective_taints().iter().any(|taint| taint == "hipaa");
    principal_seen || hipaa_session
}

pub const LIMITED_NOTICE: &str = "Per your organization's policy, some features are limited";

pub const HIPAA_FOOTER: &str = "HIPAA configured";

pub fn known_compliance_taints() -> Vec<String> {
    taints().into_iter().filter(|taint| matches!(taint.as_str(), "hipaa" | "zdr")).collect()
}

pub fn configuration_names() -> Vec<&'static str> {
    let taints = taints();
    let mut names: Vec<&'static str> = taints
        .iter()
        .filter_map(|taint| match taint.as_str() {
            "hipaa" => Some("HIPAA"),
            "zdr" => Some("ZDR (Zero Data Retention)"),
            _ => None,
        })
        .collect();
    if names.len() < taints.len() {
        debug(&format!("Unknown compliance_taint values from policyLimits ({})", taints.len() - names.len()));
        names.push("Organization policy");
    }
    names
}

pub fn hinted_denied(key: &str) -> bool {
    let mut store = state();
    if !store.eligible() {
        return false;
    }
    let hints = store.hinted_taints.clone();
    store.hinted_denied.iter().any(|hinted| hinted == key) || !store.allowed_by(&[], &HashMap::new(), key, &hints)
}

pub fn last_outcome() -> Option<Outcome> {
    state().last_outcome.clone()
}

pub(crate) fn status_line() -> String {
    let mut store = state();
    if let Some(reason) = store.ineligible() {
        return match reason {
            Ineligible::ThirdPartyProvider => "not fetched: this session doesn't connect to the Anthropic API directly (Bedrock, Vertex, Foundry, or a gateway)",
            Ineligible::CustomBaseUrl => "not fetched with a custom ANTHROPIC_BASE_URL",
            Ineligible::NoAuth => "not fetched: no API key or claude.ai sign-in for the policy lookup (apiKeyHelper keys are not used for it)",
            Ineligible::OauthNoInferenceScope => "not fetched: this sign-in lacks the inference scope",
            Ineligible::ProsumerOauth => "not applicable to individual subscription plans",
        }.into();
    }
    let cached = store.verdict().is_some() && !store.fail_open;
    let Some(outcome) = &store.last_outcome else {
        return if cached {
            "Using the copy on disk · not refreshed yet this session"
        } else {
            "Not loaded yet · if this persists, check your network or proxy"
        }.into();
    };
    let host = &outcome.host;
    if outcome.success {
        return format!("Loaded from {host}");
    }
    let retry = if outcome.retrying { " yet, still retrying" } else { "" };
    let effect = if cached {
        "using the last copy on this machine"
    } else if store.fail_open {
        "no restrictions applied this session"
    } else {
        "features that must check it first (Remote Control, cloud sessions, /feedback and others) stay off, and some need a restart once it loads"
    };
    let cause = match (outcome.error_code, outcome.http_status) {
        (ErrorCode::Timeout, _) => format!("{host} took too long to answer · Fix: check your network or proxy"),
        (ErrorCode::ParseFailed, _) => format!("The answer from {host} couldn't be read, either because a proxy replaced it or because this version of Claude Code doesn't understand it · Fix: check your proxy settings, or update Claude Code"),
        (ErrorCode::Spurious304, _) => format!("{host} confirmed a cached copy from a previous sign-in, which this session can't use"),
        (_, Some(401)) => format!("{host} rejected this session's credentials (HTTP 401) · Fix: sign in again or check the API key this session uses"),
        (_, Some(403)) => format!("{host}, or a proxy in front of it, refused the request (HTTP 403) · Fix: if you use a web proxy make sure it allows {host}; if your organization restricts by IP, check this machine is allowed"),
        (_, Some(404)) => format!("The request for {POLICY_PATH} on {host} got a 404, which usually means a proxy or gateway between you and the API isn't forwarding that path · Fix: ask your network admin to allow it"),
        (_, Some(407)) => format!("Your proxy asked for authentication before it would forward the request to {host} (HTTP 407) · Fix: check your proxy credentials"),
        (_, Some(status)) => format!("HTTP {status} on the request to {host}"),
        (ErrorCode::AuthFailed, None) => "Couldn't attach credentials to the request · Fix: sign in, set the API key this session should use, or check your workload-identity setup".into(),
        _ => format!("Couldn't complete the request to {host}; if a proxy intercepts TLS, its certificate must be trusted (NODE_EXTRA_CA_CERTS) · Fix: check your network or proxy"),
    };
    let next = if outcome.retrying || outcome.http_status == Some(401) {
        ""
    } else {
        " · Retried hourly while Claude Code runs; restart to retry now"
    };
    format!("Couldn't load{retry} · {effect} · {cause}{next}")
}

pub fn revision() -> u64 {
    state().revision
}

pub fn host() -> String {
    reqwest::Url::parse(&base_url()).ok().and_then(|url| url.host_str().map(str::to_string)).unwrap_or_else(|| "unknown host".into())
}

fn base_url() -> String {
    crate::oauth::endpoints().map(|endpoints| endpoints.base_api_url).unwrap_or_else(|_| "https://api.anthropic.com".into())
}

pub fn org_denied_text(label: &str, verb: &str, custom: Option<&str>) -> String {
    if restricted(&state().current_taints) {
        return format!("{label} {verb} {DENIED}.");
    }
    if let Some(custom) = custom {
        return custom.to_string();
    }
    format!("{label} {verb} {DENIED}. Contact your organization admin to enable {}.", if verb == "are" { "them" } else { "it" })
}

pub fn body_allows(raw: &Value, key: &str) -> Option<bool> {
    let body = parse(raw).ok()?;
    Some(state().allowed_by(&body.taints, &body.restrictions, key, &[]))
}

pub fn latched_text(label: &str, verb: &str) -> String {
    format!("{label} {verb} {LATCHED}. Restart Claude Code to re-evaluate.")
}

pub fn cache_miss_text(label: &str) -> String {
    format!("Couldn't verify your organization's policy for {}. Check your network connection and try again.", label.to_lowercase())
}

pub fn route_missing_text(label: &str) -> String {
    format!(
        "Couldn't load your organization's policy, which governs {}. The request for {POLICY_PATH} got a 404, which usually means a proxy or gateway between you and the API isn't forwarding that path. Ask your network admin to allow it; `claude doctor` (or /status in a session) shows which host was asked.",
        label.to_lowercase()
    )
}

pub fn denied_reason(key: &str, label: &str, verb: &str, custom: Option<&str>) -> Option<String> {
    let kind = deny_kind(key)?;
    if route_missing() {
        return Some(route_missing_text(label));
    }
    Some(match kind {
        DenyKind::RouteMissing => route_missing_text(label),
        DenyKind::CacheMiss => cache_miss_text(label),
        DenyKind::Latched => latched_text(label, verb),
        DenyKind::OrgDenied => org_denied_text(label, verb, custom),
    })
}

pub fn denied(key: &str) -> Option<String> {
    let (label, verb) = label(key);
    denied_reason(key, label, verb, None)
}

pub fn unavailable_text(label: &str, verb: &str, outcome: &Outcome) -> String {
    let lead = format!("{label} {} available", if verb == "are" { "aren't" } else { "isn't" });
    let host = &outcome.host;
    match (outcome.error_code, outcome.http_status) {
        (ErrorCode::ParseFailed, _) => format!(
            "{lead}: Claude Code couldn't read the reply when it asked {host} for your organization's policy, which usually means a network proxy or web filter answered instead."
        ),
        (ErrorCode::NetworkError | ErrorCode::Timeout, _) => {
            format!("{lead}: couldn't reach {host} to load your organization's policy. Check your network or proxy.")
        }
        (ErrorCode::AuthFailed, Some(403)) => {
            format!("{lead}: {host}, or a proxy in front of it, refused the request for your organization's policy (HTTP 403).")
        }
        (ErrorCode::AuthFailed, Some(401)) => {
            format!("{lead}: {host} didn't accept this session's credentials when Claude Code asked for your organization's policy.")
        }
        (ErrorCode::AuthFailed, _) => format!("{lead}: no credentials could be attached to the request for your organization's policy."),
        (ErrorCode::Spurious304, _) => format!(
            "{lead}: the saved copy of your organization's policy belongs to a previous sign-in, and a fresh one hasn't loaded yet."
        ),
        (ErrorCode::RequestFailed | ErrorCode::None, Some(404)) => format!(
            "{lead}: the request for your organization's policy got a 404 from {host}, which usually means a proxy or gateway isn't forwarding {POLICY_PATH}."
        ),
        (ErrorCode::RequestFailed | ErrorCode::None, Some(304)) => {
            format!("{lead}: a caching proxy answered in place of {host} when Claude Code asked for your organization's policy.")
        }
        (ErrorCode::RequestFailed | ErrorCode::None, Some(407)) => format!(
            "{lead}: your proxy asked for authentication before it would forward the request for your organization's policy to {host}."
        ),
        (ErrorCode::RequestFailed | ErrorCode::None, Some(status)) if status >= 500 || status == 429 => {
            format!("{lead}: your organization's policy couldn't be loaded from {host} (HTTP {status}). Try again later.")
        }
        (ErrorCode::RequestFailed | ErrorCode::None, Some(status)) => {
            format!("{lead}: your organization's policy couldn't be loaded from {host} (HTTP {status}). Check your proxy settings.")
        }
        (ErrorCode::RequestFailed | ErrorCode::None, None) => format!(
            "{lead}: the request to {host} for your organization's policy didn't complete. If you use a proxy, check that it lets {host} through."
        ),
    }
}

struct Failure {
    code: ErrorCode,
    status: Option<u16>,
    skip_retry: bool,
}

enum Answer {
    Body { body: Body, signature: Option<String> },
    NotModified { signature: Option<String> },
}

fn client() -> Option<reqwest::Client> {
    crate::managed_settings::settings_request_client(crate::onboarding::provider::extra_roots(reqwest::Client::builder()))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()
}

fn permanent(status: Option<u16>) -> bool {
    status.is_some_and(|status| (400..500).contains(&status) && !matches!(status, 408 | 409 | 429))
}

async fn fetch_once(client: &reqwest::Client, checksum: Option<&str>, auth: &Auth) -> (Result<Answer, Failure>, bool) {
    let mut federated = None;
    let base = base_url();
    if auth.api_key.is_none() && auth.wif.is_some() {
        match crate::wif::endpoint_headers(client, &crate::wif::session_entrypoint(), auth.api_key_helper.is_some(), &base).await {
            Some(Ok(headers)) => {
                state().wif.recheck();
                federated = Some(Credential::Headers(headers));
            }
            Some(Err(error)) => {
                crate::skills::debug_log_at("ERROR", &format!("WIF auth header resolution failed: {}", error.message));
                debug("Policy limits: fetch failed (auth) \u{2014} Authentication required for policy limits");
                return (Err(Failure { code: ErrorCode::AuthFailed, status: None, skip_retry: true }), false);
            }
            None => {}
        }
    }
    let Some(credential) = federated.or_else(|| credential(auth)) else {
        debug("Policy limits: fetch failed (auth) \u{2014} Authentication required for policy limits");
        return (Err(Failure { code: ErrorCode::AuthFailed, status: None, skip_retry: true }), false);
    };
    let mut request = client
        .get(format!("{base}{POLICY_PATH}"))
        .header("accept", "application/json, text/plain, */*")
        .header("user-agent", format!("claude-code/{VERSION}"))
        .header("cache-control", "no-cache")
        .header("pragma", "no-cache")
        .header("accept-encoding", "gzip, compress, deflate, br")
        .header("connection", "close")
        .timeout(Duration::from_millis(TIMEOUT_MS));
    if let Some(checksum) = checksum {
        request = request.header("if-none-match", format!("\"{checksum}\""));
    }
    let stored_login = matches!(&credential, Credential::OAuth(_)) && auth.login.as_ref().is_some_and(|login| !login.from_env);
    request = match credential {
        Credential::OAuth(token) => request.bearer_auth(token).header("anthropic-beta", "oauth-2025-04-20"),
        Credential::ApiKey(key) => request.header("x-api-key", key),
        Credential::Bearer(token) => request.bearer_auth(token),
        Credential::Headers(headers) => headers.into_iter().fold(request, |request, (name, value)| request.header(name, value)),
    };
    let host = host();
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            let (code, kind) = if error.is_timeout() {
                (ErrorCode::Timeout, "timeout")
            } else if error.is_connect() {
                (ErrorCode::NetworkError, "network")
            } else {
                (ErrorCode::RequestFailed, "http")
            };
            debug(&format!("Policy limits: fetch failed ({kind}) from {host} \u{2014} {error}"));
            return (Err(Failure { code, status: None, skip_retry: false }), stored_login);
        }
    };
    let status = response.status().as_u16();
    let signature = crate::managed_jws::signature_header(response.headers());
    match status {
        304 if checksum.is_some() => {
            debug("Policy limits: Using cached restrictions (304)");
            (Ok(Answer::NotModified { signature }), stored_login)
        }
        304 => {
            debug("Policy limits: 304 to an unconditional request");
            (Err(Failure { code: ErrorCode::RequestFailed, status: Some(304), skip_retry: true }), stored_login)
        }
        200 => {
            let content_type = response.headers().get("content-type").and_then(|value| value.to_str().ok()).unwrap_or_default().to_lowercase();
            let text = response.text().await.unwrap_or_default();
            let raw = serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text));
            match parse(&raw) {
                Ok(body) => {
                    if body.lossy > 0 {
                        debug(&format!("Policy limits: Fetched with {} malformed compliance_taints element(s) dropped", body.lossy));
                    } else {
                        debug("Policy limits: Fetched successfully");
                    }
                    (Ok(Answer::Body { body, signature }), stored_login)
                }
                Err(field) => {
                    debug(&format!("Policy limits: Invalid response format - field={field} ct={content_type}"));
                    let skip_retry = served("tengu_shimmying_stardust");
                    (Err(Failure { code: ErrorCode::ParseFailed, status: None, skip_retry }), stored_login)
                }
            }
        }
        401 | 403 => {
            debug(&format!("Policy limits: fetch failed (auth {status}) from {host}"));
            (Err(Failure { code: ErrorCode::AuthFailed, status: Some(status), skip_retry: true }), stored_login)
        }
        _ => {
            debug(&format!("Policy limits: fetch failed (http {status}) from {host}"));
            (Err(Failure { code: ErrorCode::RequestFailed, status: Some(status), skip_retry: permanent(Some(status)) }), stored_login)
        }
    }
}

async fn fetch_authorized(client: &reqwest::Client, checksum: Option<&str>) -> Result<Answer, Failure> {
    let interactive = state().interactive;
    if state().auth().login.as_ref().is_some_and(|login| !login.from_env) {
        crate::oauth::refresh_stored(false).await;
    }
    let auth = read_auth(interactive);
    state().set_auth(auth.clone());
    let (answer, stored_login) = fetch_once(client, checksum, &auth).await;
    if !(stored_login && matches!(answer, Err(Failure { code: ErrorCode::AuthFailed, status: Some(401), .. }))) {
        return answer;
    }
    if !crate::oauth::refresh_stored(true).await {
        return answer;
    }
    let auth = read_auth(interactive);
    state().set_auth(auth.clone());
    fetch_once(client, checksum, &auth).await.0
}

async fn fetch(checksum: Option<&str>, retries: u32) -> Result<Answer, Failure> {
    let Some(client) = client() else {
        return Err(Failure { code: ErrorCode::RequestFailed, status: None, skip_retry: true });
    };
    let mut attempt = 1u32;
    loop {
        let failure = match fetch_authorized(&client, checksum).await {
            Ok(answer) => return Ok(answer),
            Err(failure) => failure,
        };
        if failure.skip_retry || attempt > retries {
            return Err(failure);
        }
        record_outcome(Outcome { success: false, error_code: failure.code, http_status: failure.status, host: host(), retrying: true }, false);
        let base = (500.0 * 2f64.powi(attempt as i32 - 1)).min(32_000.0);
        let jitter = (uuid::Uuid::new_v4().as_u128() % 1000) as f64 / 1000.0;
        let delay = (base + jitter * 0.25 * base).round();
        debug(&format!("Policy limits: Retry {attempt}/{retries} after {delay}ms"));
        tokio::time::sleep(Duration::from_millis(delay as u64)).await;
        attempt += 1;
    }
}

fn transient(outcome: &Outcome) -> bool {
    matches!(outcome.error_code, ErrorCode::NetworkError | ErrorCode::Timeout)
        || outcome.error_code == ErrorCode::RequestFailed
            && outcome.http_status.is_none_or(|status| status >= 500 || status >= 400 && !permanent(Some(status)))
}

fn record_outcome(outcome: Outcome, settles: bool) {
    let mut store = state();
    if !outcome.success && outcome.retrying && store.last_outcome.as_ref().is_some_and(|last| last.success) {
        return;
    }
    if outcome.success {
        store.settled_without_verdict_for = None;
    } else if !outcome.retrying && (settles || !transient(&outcome)) {
        let unreachable = matches!(outcome.error_code, ErrorCode::NetworkError | ErrorCode::Timeout)
            || outcome.error_code == ErrorCode::RequestFailed && outcome.http_status.is_some_and(|status| status == 404 || status >= 500);
        store.settled_without_verdict_for = if unreachable { Some(store.identity()) } else { None };
    }
    store.last_outcome = Some(outcome);
    store.revision += 1;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reason {
    Load,
    Poll,
    Accelerated,
}

fn merged_with_session(stale: Arc<Body>) -> Arc<Body> {
    let mut store = state();
    let Some(session) = store.session.clone() else { return stale };
    for taint in &stale.taints {
        if latching(taint) {
            store.latched.insert(taint.clone());
        }
    }
    let merged: Vec<String> = unique(session.taints.iter().cloned().chain(stale.taints.iter().filter(|taint| !latching(taint)).cloned()))
        .into_iter()
        .take(MAX_TAINTS)
        .collect();
    if merged.len() == session.taints.len() {
        return session;
    }
    let mut body = (*session).clone();
    body.taints = merged;
    Arc::new(body)
}

fn save(body: &Body, principal: &Principal, signature: Option<&str>, prior_only: bool) {
    let read = read_stamp();
    if let StampRead::Unusable { io: true } = read {
        debug("Policy limits: the cache stamp could not be read just now; nothing persisted this cycle");
        return;
    }
    let sha = body.checksum();
    let known = state().evidence.clone();
    let evidence = next_evidence(&prior_evidence(&read, &known), &principal.identity(), &body.taints, prior_only);
    let confirmed_at = now_ms();
    let stamp = stamp_json(&principal.identity(), principal.kind, &sha, confirmed_at, &evidence);
    let path = cache_path();
    let written = write_private(&stamp_path(), &stamp)
        .and_then(|()| write_private(&path, &serde_json::to_string_pretty(&body.raw).unwrap_or_default()));
    if let Err(error) = written {
        debug(&format!("Policy limits: Failed to save - {error}"));
        return;
    }
    debug(&format!("Policy limits: Saved to {}", path.display()));
    crate::managed_jws::store_signature(&path, signature);
    if let Err(error) = write_private(&stamp_path(), &stamp) {
        debug(&format!("Policy limits: Failed to save - {error}"));
        return;
    }
    let mut store = state();
    store.disk_checksum = Some(sha);
    store.evidence = evidence;
    store.evidence_loaded = true;
    store.disk_refused_at = None;
    store.disk_suppressed = false;
}

fn restamp(body: &Body, principal: &Principal, prior_only: bool) {
    let sha = body.checksum();
    if state().disk_checksum.as_deref() != Some(sha.as_str()) {
        return;
    }
    let read = read_stamp();
    match &read {
        StampRead::Absent => {}
        StampRead::Ok(stamp) if stamp.sha == sha => {}
        _ => return,
    }
    let known = state().evidence.clone();
    let evidence = next_evidence(&prior_evidence(&read, &known), &principal.identity(), &body.taints, prior_only);
    let stamp = stamp_json(&principal.identity(), principal.kind, &sha, now_ms(), &evidence);
    if let Err(error) = write_private(&stamp_path(), &stamp) {
        debug(&format!("Policy limits: failed to write the cache stamp - {error}"));
        return;
    }
    let mut store = state();
    store.evidence = evidence;
    store.evidence_loaded = true;
}

async fn cycle(reason: Reason) {
    let (generation, disk, principal) = {
        let mut store = state();
        store.auth = None;
        if !store.eligible() {
            return;
        }
        let disk = if store.disk_suppressed { None } else { store.admitted_disk() };
        if let Some(body) = &disk {
            if store.session.is_none() {
                store.adopt(body.clone());
            }
        }
        (store.generation, disk, store.principal().0)
    };
    let checksum = disk.as_ref().map(|body| body.checksum());
    let retries = if reason == Reason::Accelerated { 0 } else { RETRIES };
    let answer = fetch(checksum.as_deref(), retries).await;
    let moved = {
        let mut store = state();
        if store.generation != generation {
            debug("Policy limits: Discarding a fetch that outlived the account session");
            return;
        }
        store.principal().0 != principal
    };
    if moved {
        debug("Policy limits: the credential changed principal during the fetch; this response is used for the session but not persisted or attributed");
    }
    let host = host();
    match answer {
        Ok(Answer::NotModified { signature }) => {
            let Some(cached) = disk else {
                fail(Failure { code: ErrorCode::Spurious304, status: None, skip_retry: true }, host, reason);
                return;
            };
            debug("Policy limits: Cache still valid (304 Not Modified)");
            let lossy = cached.lossy > 0;
            {
                let mut store = state();
                if moved {
                    disown(&mut store);
                } else {
                    attribute(&mut store);
                }
                if moved || lossy {
                    store.install_unattributed(cached.clone());
                } else {
                    store.install_served(Some(cached.clone()));
                }
                store.verdict_principal = principal.as_ref().map(Principal::identity);
                store.accelerated_step = 0;
            }
            record_outcome(Outcome { success: true, error_code: ErrorCode::None, http_status: None, host, retrying: false }, true);
            crate::managed_jws::not_modified(&cache_path(), signature.as_deref());
            if let (Some(principal), false) = (&principal, moved) {
                restamp(&cached, principal, lossy);
            }
        }
        Ok(Answer::Body { mut body, signature }) => {
            let lossy = body.lossy > 0;
            if lossy {
                let known: Vec<String> = {
                    let store = state();
                    store.session.iter().chain(disk.iter()).flat_map(|held| held.taints.clone()).collect()
                };
                if !known.is_empty() {
                    body.taints = unique(body.taints.iter().cloned().chain(known)).into_iter().take(MAX_TAINTS).collect();
                    debug("Policy limits: lossy compliance_taints \u{2014} kept the known taint set");
                }
            }
            let body = Arc::new(body);
            {
                let mut store = state();
                if moved {
                    disown(&mut store);
                } else {
                    attribute(&mut store);
                }
                if moved || lossy {
                    store.install_unattributed(body.clone());
                } else {
                    store.install_served(Some(body.clone()));
                }
                store.verdict_principal = principal.as_ref().map(Principal::identity);
                store.accelerated_step = 0;
            }
            record_outcome(Outcome { success: true, error_code: ErrorCode::None, http_status: None, host, retrying: false }, true);
            match (&principal, moved) {
                (Some(principal), false) => save(&body, principal, if lossy { None } else { signature.as_deref() }, lossy),
                _ => debug("Policy limits: no server-attributable principal for this credential; the verdict is used for the session and not persisted"),
            }
            debug(if body.restrictions.is_empty() {
                "Policy limits: No restrictions (cached empty)"
            } else {
                "Policy limits: Applied new restrictions successfully"
            });
        }
        Err(failure) => fail(failure, host, reason),
    }
}

fn fail(failure: Failure, host: String, reason: Reason) {
    let status = failure.status;
    record_outcome(Outcome { success: false, error_code: failure.code, http_status: status, host, retrying: false }, reason != Reason::Accelerated);
    let fast_retry = served("tengu_shimmying_stardust");
    let stale = {
        let mut store = state();
        if store.disk_suppressed { store.session.clone() } else { store.admitted_disk().or_else(|| store.session.clone()) }
    };
    if let Some(stale) = stale {
        debug(if failure.code == ErrorCode::Spurious304 {
            "Policy limits: 304 with no outstanding ETag \u{2014} using stale cache"
        } else {
            "Policy limits: Using stale cache after fetch failure"
        });
        let merged = merged_with_session(stale);
        state().adopt(merged);
        return;
    }
    let session_empty = state().session.is_none();
    if matches!(status, Some(404 | 304)) && session_empty && !served("tengu_rustling_orbit") {
        debug(&format!("Policy limits: {} with no cache, no restrictions for this session (not persisted)", status.unwrap_or_default()));
        let mut store = state();
        disown(&mut store);
        store.from_server = false;
        store.replace_session(Some(Arc::new(Body::empty())), true, false);
        let principal = store.principal().0;
        store.verdict_principal = principal.as_ref().map(Principal::identity);
        return;
    }
    if fast_retry && (!failure.skip_retry || failure.code == ErrorCode::ParseFailed) {
        arm_accelerated_retry();
    }
}

fn attribute(store: &mut Store) {
    store.attributed = true;
    store.attributed_bearer = store.bearer_digest();
    store.disowned = false;
    store.evidence_reread_for = None;
    store.drop_hints();
}

fn disown(store: &mut Store) {
    let changed = !store.disowned;
    store.attributed = false;
    store.attributed_bearer = None;
    store.disowned = true;
    store.evidence_reread_for = None;
    if changed {
        store.revision += 1;
    }
}

fn arm_accelerated_retry() {
    let (delay, generation) = {
        let mut store = state();
        if store.accelerated_armed {
            return;
        }
        let Some(base) = ACCELERATED_MS.get(store.accelerated_step).copied() else { return };
        store.accelerated_step += 1;
        store.accelerated_armed = true;
        let ratio = (uuid::Uuid::new_v4().as_u128() % 1000) as f64 / 1000.0;
        let delay = (base as f64 * (0.8 + 0.4 * ratio)).round() as u64;
        debug(&format!("Policy limits: no verdict \u{2014} accelerated retry {}/{} in {}s", store.accelerated_step, ACCELERATED_MS.len(), delay / 1000));
        (delay, store.generation)
    };
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        {
            let mut store = state();
            store.accelerated_armed = false;
            if store.generation != generation || store.session.is_some() {
                return;
            }
        }
        poll(Reason::Accelerated).await;
    });
}

async fn fetch_and_load(reason: Reason) {
    state().cycles += 1;
    cycle(reason).await;
    let mut store = state();
    store.cycles = store.cycles.saturating_sub(1);
}

async fn poll(reason: Reason) {
    {
        let mut store = state();
        store.auth = None;
        if !store.eligible() || store.cycles > 0 {
            return;
        }
        let identity = store.principal().0.map(|principal| principal.identity());
        if store.verdict_principal.is_some() && store.verdict_principal != identity && store.session.is_some() {
            debug("Policy limits: the credential now belongs to a different principal; re-polling");
            disown(&mut store);
        }
    }
    let before = state().session.as_ref().map(|body| body.checksum());
    fetch_and_load(reason).await;
    if state().session.as_ref().map(|body| body.checksum()) != before {
        debug("Policy limits: Changed during background poll");
    }
}

fn start_polling() {
    let generation = {
        let mut store = state();
        if store.poller || !store.eligible() {
            return;
        }
        store.poller = true;
        store.generation
    };
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(POLL_MS)).await;
            if state().generation != generation {
                return;
            }
            poll(Reason::Poll).await;
        }
    });
}

type Done = Arc<tokio::sync::watch::Sender<bool>>;

fn begin_load() -> Option<Done> {
    let mut store = state();
    if store.loading.is_some() || !store.eligible() {
        return None;
    }
    let (done, waiter) = tokio::sync::watch::channel(false);
    store.loading = Some(waiter.clone());
    drop(store);
    let done = Arc::new(done);
    let release = done.clone();
    tokio::spawn(async move {
        let mut waiter = waiter;
        if tokio::time::timeout(Duration::from_millis(LOADING_TIMEOUT_MS), waiter.wait_for(|done| *done)).await.is_err() {
            debug("Policy limits: Loading promise timed out, resolving anyway");
            let _ = release.send(true);
        }
    });
    Some(done)
}

async fn run_load(done: Option<Done>) {
    fetch_and_load(Reason::Load).await;
    if eligible() {
        start_polling();
    }
    if let Some(done) = done {
        state().loading = None;
        let _ = done.send(true);
    }
}

pub async fn wait_for_load() {
    let waiter = state().loading.clone();
    if let Some(mut waiter) = waiter {
        let _ = waiter.wait_for(|done| *done).await;
    }
}

pub async fn hydrate() {
    if state().verdict().is_some() {
        return;
    }
    if let Some(done) = begin_load() {
        tokio::spawn(run_load(Some(done)));
    }
    let _ = tokio::time::timeout(Duration::from_millis(COLD_AWAIT_MS), wait_for_load()).await;
}

fn request_load() {
    {
        let mut store = state();
        if store.load_claimed || !store.eligible() {
            return;
        }
        store.load_claimed = true;
    }
    tokio::spawn(run_load(begin_load()));
}

pub async fn start(interactive: bool) {
    {
        let mut store = state();
        store.interactive = interactive;
        store.auth = None;
    }
    await_cold_start().await;
}

pub async fn await_cold_start() {
    let budget = {
        let mut store = state();
        let cold = store.eligible() && !store.disk_suppressed && store.admitted_disk().is_none();
        cold.then(|| {
            let first = *store.cold_wait_started.get_or_insert_with(std::time::Instant::now);
            Duration::from_millis(COLD_AWAIT_MS).saturating_sub(first.elapsed())
        })
    };
    request_load();
    let Some(budget) = budget else { return };
    if tokio::time::timeout(budget, wait_for_load()).await.is_err() {
        debug("Policy limits: the cold-start verdict did not land within its budget; starting without it");
    }
}

fn stop() {
    let mut store = state();
    store.generation += 1;
    store.verdict_principal = None;
    store.disk_suppressed = true;
    store.disk_checksum = None;
    store.disk_refused_at = None;
    store.evidence_loaded = false;
    store.stamp_verdict = None;
    store.drop_hints();
    store.poller = false;
    store.accelerated_step = 0;
    store.from_server = false;
    store.replace_session(None, false, false);
    store.last_outcome = None;
    store.settled_without_verdict_for = None;
    store.loading = None;
    store.load_claimed = false;
    store.auth = None;
}

pub fn clear_cache() {
    stop();
    let path = cache_path();
    let read = read_stamp();
    if let Err(error) = std::fs::remove_file(&path) {
        if error.kind() != std::io::ErrorKind::NotFound {
            debug(&format!("Policy limits: could not remove the previous account's cache; disk adoption stays suppressed ({error})"));
            return;
        }
    }
    crate::managed_jws::store_signature(&path, None);
    if let StampRead::Unusable { .. } = read {
        return;
    }
    let known = state().evidence.clone();
    let evidence = prior_evidence(&read, &known);
    if evidence.seen.is_empty() && !evidence.incomplete {
        if let Err(error) = std::fs::remove_file(stamp_path()) {
            if error.kind() != std::io::ErrorKind::NotFound {
                debug(&format!("Policy limits: failed to remove the cache stamp - {error}"));
            }
        }
    } else if let Err(error) = write_private(&stamp_path(), &stamp_json(&"0".repeat(64), "token", "none", 0, &evidence)) {
        debug(&format!("Policy limits: failed to write the cache stamp - {error}"));
    }
}

pub async fn refresh_after_login() {
    clear_cache();
    if !eligible() {
        return;
    }
    run_load(begin_load()).await;
    debug("Policy limits: Refreshed after auth change");
}

/// For a test that needs no organization policy in force: runs the test
/// `name` again in a child process without the credentials the shell may
/// carry, and is true only in that child. Signed in, a session whose policy
/// is not loaded yet withholds model-chosen URL egress (337@344860699), and
/// the credentials are read once per process.
#[cfg(test)]
pub(crate) fn rerun_without_auth(name: &str) -> bool {
    const CHILD: &str = "CLAUDE_TEST_POLICY_LIMITS_NO_AUTH";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact"])
        .env(CHILD, "1")
        .env_remove("CLAUDE_CODE_OAUTH_TOKEN")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}{}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("1 passed"), "{stdout}");
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(raw: Value) -> Body {
        parse(&raw).expect("parses")
    }

    #[test]
    fn parse_requires_restrictions() {
        assert_eq!(parse(&json!({})).err(), Some("restrictions"));
        assert_eq!(parse(&json!({"restrictions": {"allow_x": {}}})).err(), Some("restrictions"));
        assert_eq!(parse(&json!([])).err(), Some("root"));
        assert_eq!(parse(&json!({"restrictions": {}, "compliance_taints": ["!!"]})).err(), Some("compliance_taints"));
        let parsed = body(json!({"restrictions": {"allow_web_fetch": {"allowed": false}}, "compliance_taints": ["HIPAA", "hipaa", 3]}));
        assert_eq!(parsed.taints, vec!["hipaa".to_string()]);
        assert_eq!(parsed.lossy, 1);
        assert_eq!(parsed.restrictions.get("allow_web_fetch"), Some(&false));
    }

    #[test]
    fn you_should_know_needs_settled_compliance_and_no_restricted_taint() {
        let mut store = Store::default();
        assert!(!observer_clear(&store, false));
        assert!(observer_clear(&store, true));
        for taint in ["hipaa", "zdr", "ldr"] {
            store.current_taints = vec![taint.into()];
            assert!(!observer_clear(&store, true));
        }
        store.current_taints.clear();
        store.latched.insert("hipaa".into());
        assert!(!observer_clear(&store, true));
    }

    #[test]
    fn taints_deny_unless_restriction_allows() {
        let store = Store::default();
        let taints = vec!["hipaa".to_string()];
        let mut restrictions = HashMap::new();
        assert!(!store.allowed_by(&taints, &restrictions, "allow_design_sync", &[]));
        restrictions.insert("allow_design_sync".to_string(), true);
        assert!(store.allowed_by(&taints, &restrictions, "allow_design_sync", &[]));
        restrictions.insert("allow_memory_sync".to_string(), true);
        assert!(!store.allowed_by(&taints, &restrictions, "allow_memory_sync", &[]));
        assert!(store.allowed_by(&taints, &HashMap::new(), "allow_remote_control", &[]));
        assert!(!store.allowed_by(&[], &HashMap::new(), "allow_remote_control", &taints));
        assert!(store.allowed_by(&taints, &HashMap::new(), "allow_insights", &[]));
    }

    #[test]
    fn stamp_round_trips_in_reference_order() {
        let evidence = Evidence { seen: vec!["a".repeat(64)], incomplete: false, ruled_out: vec![] };
        let text = stamp_json(&"b".repeat(64), "org", "sha256:x", 5, &evidence);
        assert!(text.starts_with("{\"v\":1,\"identity\":"));
        let stamp = parse_stamp(&text).expect("stamp");
        assert_eq!(stamp.evidence, evidence);
        assert_eq!(stamp.sha, "sha256:x");
    }

    #[test]
    fn evidence_records_hipaa_principals() {
        let id = "c".repeat(64);
        let next = next_evidence(&Evidence::default(), &id, &["hipaa".to_string()], false);
        assert_eq!(next.seen, vec![id.clone()]);
        let cleared = next_evidence(&next, &id, &[], false);
        assert!(cleared.seen.is_empty());
        assert_eq!(next_evidence(&next, &id, &[], true), next);
    }

    #[test]
    fn wording() {
        assert_eq!(
            cache_miss_text("Remote Control"),
            "Couldn't verify your organization's policy for remote control. Check your network connection and try again."
        );
        assert_eq!(
            latched_text("Cloud sessions", "are"),
            "Cloud sessions are disabled for the rest of this session because an organization with a restricted policy was signed in earlier. Restart Claude Code to re-evaluate."
        );
        let outcome = Outcome { success: false, error_code: ErrorCode::RequestFailed, http_status: Some(502), host: "api.anthropic.com".into(), retrying: false };
        assert_eq!(
            unavailable_text("Cloud sessions", "are", &outcome),
            "Cloud sessions aren't available: your organization's policy couldn't be loaded from api.anthropic.com (HTTP 502). Try again later."
        );
    }

    #[test]
    fn a_host_socket_session_withholds_web_fetch_until_a_verdict() {
        let mut store = Store::default();
        store.set_auth(Auth { api_key: Some("ssh-placeholder".into()), tunnel: true, ..Auth::default() });
        assert!(store.principal().0.is_none());
        assert!(store.principal().1 == Rung::Tunnel);
        if first_party() {
            assert_eq!(store.ineligible(), None);
            assert!(store.egress_withheld_unverified("allow_web_fetch"));
        }
    }
}
