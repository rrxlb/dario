use std::collections::HashMap;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::{Runtime, ToolOutput};
use crate::api::ToolDef;
use crate::config;

pub const NAME: &str = "Artifact";
pub(crate) const SWITCHED_OFF: &str = "switched_off";
pub(crate) const SWITCHED_OFF_MESSAGE: &str = "Artifacts are turned off in settings, so every Artifact call is refused and this one did nothing. Do not retry it, do not try another Artifact action and do not change the setting; tell the user that Artifacts are off.";

fn claude_ai_login() -> bool {
    if crate::tips::provider() != "firstParty" {
        return false;
    }
    if ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]
        .iter()
        .any(|name| std::env::var(name).is_ok_and(|value| !value.trim().is_empty()))
    {
        return false;
    }
    if std::env::var("CLAUDE_CODE_OAUTH_TOKEN").is_ok_and(|token| !token.trim().is_empty()) {
        return true;
    }
    crate::oauth::load().is_some_and(|stored| stored.scopes.iter().any(|scope| scope == "user:inference"))
}

fn artifact_env() -> Option<bool> {
    let value = std::env::var("CLAUDE_CODE_ARTIFACT").ok()?;
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn switched_off_by_settings(cwd: &Path) -> bool {
    let paths = [
        config::config_dir().join("settings.json"),
        cwd.join(".claude").join("settings.json"),
        config::local_settings_file(cwd),
    ];
    paths.iter().any(|path| {
        let Some(Value::Object(map)) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        else {
            return false;
        };
        let env_off = map
            .get("env")
            .and_then(|env| env.get("CLAUDE_CODE_DISABLE_ARTIFACT"))
            .and_then(Value::as_str)
            .is_some_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"));
        map.get("enableArtifact") == Some(&Value::Bool(false))
            || map.get("disableArtifact") == Some(&Value::Bool(true))
            || env_off
    })
}

pub(crate) fn switched_off_in(cwd: &Path) -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_ARTIFACT")
        || [("enableArtifact", false), ("disableArtifact", true)].iter().any(|(key, off)| {
            config::setting_by_source(key).iter().any(|(source, value)| {
                matches!(source.as_str(), "policySettings" | "flagSettings") && value.as_bool() == Some(*off)
            })
        })
        || switched_off_by_settings(cwd)
}

fn switched_off() -> bool {
    switched_off_in(&std::env::current_dir().unwrap_or_default())
}

fn service_reason() -> Option<&'static str> {
    if crate::tips::provider() != "firstParty" {
        return Some("third_party_provider");
    }
    if config::essential_traffic_only() {
        return Some("essential_traffic_only");
    }
    if artifact_env() == Some(false) {
        return Some("artifact_env_off");
    }
    // Print, SDK, MCP and GitHub Action sessions leave it off unless the
    // environment turns it on.
    let entrypoint = crate::transcript::entrypoint();
    let sdk = matches!(entrypoint, "sdk-ts" | "sdk-py" | "sdk-cli" | "mcp" | "claude-code-github-action");
    if sdk && artifact_env() != Some(true) {
        return Some("sdk_default_off");
    }
    None
}

fn plan_allows() -> bool {
    if !claude_ai_login() {
        return false;
    }
    let plan = crate::oauth::load().and_then(|stored| stored.subscription_type);
    matches!(plan.as_deref(), None | Some("team" | "enterprise" | "pro" | "max"))
}

pub fn switched_on() -> bool {
    if switched_off() || service_reason().is_some() {
        return false;
    }
    if !config::growthbook_gate("tengu_cobalt_plinth") {
        return false;
    }
    plan_allows()
}

pub fn enabled() -> bool {
    claude_ai_login() && switched_on()
}

pub fn eligible() -> bool {
    !switched_off() && claude_ai_login() && !surface_excluded() && service_reason().is_none()
}

fn surface_excluded() -> bool {
    let entrypoint = std::env::var("CLAUDE_CODE_ENTRYPOINT").unwrap_or_default();
    entrypoint == "local-agent" || entrypoint.starts_with("claude-coworker")
}

pub fn hidden_for_mcp() -> bool {
    crate::mcp::artifacts_laptop::hidden()
}

pub(crate) fn off_part() -> Option<&'static str> {
    if !claude_ai_login() {
        return Some("login");
    }
    withholding_gate()
}

pub(crate) fn withholding_gate() -> Option<&'static str> {
    if switched_off() {
        return Some(SWITCHED_OFF);
    }
    if surface_excluded() {
        return Some("surface_excluded");
    }
    if let Some(reason) = service_reason() {
        return Some(reason);
    }
    if !config::growthbook_gate("tengu_cobalt_plinth") {
        return Some("growthbook_off");
    }
    let plan = crate::oauth::load().and_then(|stored| stored.subscription_type);
    let plan_ok = matches!(plan.as_deref(), None | Some("team" | "enterprise" | "pro" | "max"));
    if !plan_ok || !crate::policy_limits::allowed("allow_cobalt_plinth") {
        return Some("admin_policy");
    }
    None
}

pub(crate) fn mcp_frame_headers() -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("x-frame-surface", "code".to_string()),
        ("x-frame-platform", "cli".to_string()),
        ("x-frame-client-version", config::VERSION.to_string()),
    ];
    headers.extend(session_headers(&current_call()));
    headers
}

pub fn def() -> ToolDef {
    super::artifact_def::DEFINITION.clone()
}

const FRAME_ACCEPT: &str = "application/json, application/vnd.ant.frame-refusal+json";
pub(super) const NO_LOGIN: &str = "no claude.ai login";

#[derive(Clone, Default)]
pub(super) struct CallIds {
    pub session: String,
    pub tool_use: Option<String>,
}

tokio::task_local! {
    pub(super) static CALL: CallIds;
}

pub(super) fn conversation_id(rt: &Runtime) -> String {
    rt.current_conversation_id().unwrap_or_else(|_| crate::feedback::drafts::session_id(rt))
}

pub(super) fn current_call() -> CallIds {
    CALL.try_with(Clone::clone).unwrap_or_default()
}

static CLOUD_SESSION_ID: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^(?:session_|cse_)[A-Za-z0-9_-]{1,184}$").unwrap());
static TOOL_USE_ID: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[0-9A-Za-z_-]{1,256}$").unwrap());

fn session_headers(call: &CallIds) -> Vec<(&'static str, String)> {
    let local = if call.session.is_empty() { std::env::var("CLAUDE_SESSION_ID").unwrap_or_default() } else { call.session.clone() };
    let cloud = crate::env_registry::env_str("CLAUDE_CODE_REMOTE_SESSION_ID").filter(|id| CLOUD_SESSION_ID.is_match(id));
    let mut headers = vec![("x-frame-session-id", cloud.unwrap_or_else(|| local.clone())), ("x-frame-claude-code-session-id", local)];
    if let Some(id) = call.tool_use.as_ref().filter(|id| TOOL_USE_ID.is_match(id)) {
        headers.push(("x-frame-tool-use-id", id.clone()));
    }
    headers
}

const LIST_LIMIT: usize = 25;
const LIST_PAGE: usize = 200;

static TITLES: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) struct Answer {
    pub(super) status: u16,
    pub(super) data: Value,
    pub(super) headers: reqwest::header::HeaderMap,
    pub(super) raw: Vec<u8>,
}

async fn frame(method: reqwest::Method, path: &str) -> Result<Answer, String> {
    frame_within(method, path, Duration::from_secs(15)).await
}

async fn frame_within(method: reqwest::Method, path: &str, timeout: Duration) -> Result<Answer, String> {
    frame_send(method, path, None, &[], timeout).await
}

#[derive(Clone, Debug)]
pub(super) struct Link {
    pub base: String,
    pub edge: String,
    pub token: String,
}

impl Link {
    pub(super) fn current() -> Result<Link, String> {
        let token = crate::cloud::claude_ai_token().ok_or_else(|| NO_LOGIN.to_string())?;
        let base = crate::oauth::endpoints()
            .map(|endpoints| endpoints.base_api_url)
            .unwrap_or_else(|_| "https://api.anthropic.com".to_string());
        Ok(Link { base, edge: "https://claude.ai".to_string(), token })
    }
}

pub(super) fn user_agent() -> String {
    format!("claude-cli/{} (external, {})", config::VERSION, crate::transcript::entrypoint())
}

pub(super) async fn frame_send(
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
    extra: &[(&str, String)],
    timeout: Duration,
) -> Result<Answer, String> {
    frame_send_to(&Link::current()?, method, path, body, extra, timeout).await
}

pub(super) async fn frame_send_to(
    link: &Link,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
    extra: &[(&str, String)],
    timeout: Duration,
) -> Result<Answer, String> {
    let Link { base, token, .. } = link;
    if let Some(data) = body {
        crate::privacy::json(base, crate::privacy::Purpose::Cloud, data).await?;
    }
    let mut request = crate::cloud::http_client()
        .request(method, format!("{base}{path}"))
        .header("accept", FRAME_ACCEPT)
        .header("user-agent", user_agent())
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-beta", "oauth-2025-04-20")
        .header("x-frame-cp", "go")
        .header("x-frame-surface", "code")
        .header("x-frame-platform", "cli")
        .header("x-frame-client-version", config::VERSION);
    for (name, value) in session_headers(&current_call()) {
        request = request.header(name, value);
    }
    request = request
        .header("accept-encoding", "gzip, compress, deflate, br")
        .header("connection", "close")
        .timeout(timeout);
    for (name, value) in extra {
        request = request.header(*name, value);
    }
    // A byte body (`{"__bytes": base64}`, an asset upload) goes out raw under
    // the content type the caller named; any other body is JSON.
    match body.and_then(|body| body.get("__bytes")).and_then(Value::as_str) {
        Some(encoded) => {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD.decode(encoded).map_err(|error| error.to_string())?;
            request = request.body(bytes);
        }
        None => {
            if let Some(body) = body {
                request = request.json(body);
            }
        }
    }
    let response = request.send().await.map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let raw = response.bytes().await.map_err(|error| error.to_string())?.to_vec();
    let data = serde_json::from_slice(&raw).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned()));
    Ok(Answer { status, data, headers, raw })
}

const ROSTER_REFRESH_TTL_MS: i64 = 86_400_000;
const ROSTER_DENIED_TTL_MS: i64 = 14_400_000;
const ROSTER_REWRITE_MS: i64 = 3_600_000;
const CONTRACT_LATEST: &str = "/api/frame/contract/latest";

struct RosterIdentity {
    account: String,
    organization: Option<String>,
}

struct Roster {
    version: String,
    capabilities: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Kick {
    Idle,
    Running,
    Failed,
}

static KICK: Mutex<Kick> = Mutex::new(Kick::Idle);

fn env_text(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn roster_identity() -> Option<RosterIdentity> {
    if let (Some(account), Some(organization)) = (env_text("CLAUDE_CODE_ACCOUNT_UUID"), env_text("CLAUDE_CODE_ORGANIZATION_UUID")) {
        return Some(RosterIdentity { account: account.to_lowercase(), organization: Some(organization.to_lowercase()) });
    }
    let account = config::global_oauth_account()?;
    let uuid = account.get("accountUuid").and_then(Value::as_str).filter(|uuid| !uuid.is_empty())?;
    Some(RosterIdentity {
        account: uuid.to_lowercase(),
        organization: account.get("organizationUuid").and_then(Value::as_str).map(str::to_lowercase),
    })
}

fn stored_record(key: &str, fields: &[(&str, fn(&Value) -> bool)]) -> Option<Value> {
    let identity = roster_identity()?;
    let record = config::read_global_root().get(key).cloned()?;
    let organization_ok = match record.get("organizationUuid")? {
        Value::Null => identity.organization.is_none(),
        Value::String(organization) => identity.organization.as_deref() == Some(organization.as_str()),
        _ => false,
    };
    let parses = fields.iter().all(|(name, check)| record.get(*name).is_some_and(check));
    (record.get("accountUuid").and_then(Value::as_str) == Some(identity.account.as_str()) && organization_ok && parses).then_some(record)
}

fn is_number(value: &Value) -> bool {
    value.is_number()
}

fn is_text_list(value: &Value) -> bool {
    value.as_array().is_some_and(|items| items.iter().all(Value::is_string))
}

use crate::util::now_ms_i64 as now_ms;

fn token_expiry() -> Option<i64> {
    crate::oauth::load().and_then(|stored| stored.expires_at)
}

fn roster_fresh(now: i64) -> bool {
    let fields: [(&str, fn(&Value) -> bool); 3] = [("version", Value::is_string), ("capabilities", is_text_list), ("fetchedAt", is_number)];
    stored_record("cachedArtifactRoster", &fields)
        .and_then(|record| record.get("fetchedAt").and_then(Value::as_f64))
        .is_some_and(|fetched| (0.0..ROSTER_REFRESH_TTL_MS as f64).contains(&(now as f64 - fetched)))
}

pub(super) fn roster_capabilities() -> Option<Vec<String>> {
    let fields: [(&str, fn(&Value) -> bool); 2] = [("version", Value::is_string), ("capabilities", is_text_list)];
    let record = stored_record("cachedArtifactRoster", &fields)?;
    record.get("capabilities")?.as_array().map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
}

fn roster_deferred(now: i64) -> bool {
    let fields: [(&str, fn(&Value) -> bool); 3] = [("status", is_number), ("deniedAt", is_number), ("tokenExpiresAt", is_number)];
    let Some(record) = stored_record("artifactRosterDenied", &fields) else {
        return false;
    };
    let denied_at = record.get("deniedAt").and_then(Value::as_f64).unwrap_or(f64::NAN);
    let expires = record.get("tokenExpiresAt").and_then(Value::as_f64).unwrap_or(f64::NAN);
    (0.0..ROSTER_DENIED_TTL_MS as f64).contains(&(now as f64 - denied_at))
        && token_expiry().is_some_and(|current| current as f64 == expires)
        && (now as f64) + 300_000.0 < expires
}

fn should_refresh_roster() -> bool {
    crate::env_registry::env_tri("CLAUDE_CODE_ARTIFACT_ASSETS").is_none() && enabled() && !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
}

pub fn kick_roster() {
    {
        let mut kick = KICK.lock().unwrap_or_else(|error| error.into_inner());
        if *kick == Kick::Running || !should_refresh_roster() {
            return;
        }
        let now = now_ms();
        if roster_identity().is_none() || roster_fresh(now) || roster_deferred(now) {
            return;
        }
        *kick = Kick::Running;
    }
    tokio::spawn(async {
        if !refresh_roster().await {
            *KICK.lock().unwrap_or_else(|error| error.into_inner()) = Kick::Failed;
        }
    });
}

pub(crate) fn account_changed() {
    TITLES.lock().unwrap_or_else(|error| error.into_inner()).clear();
    super::artifact_frame::account_changed();
    super::artifact_consent::account_changed();
}

pub async fn refresh_roster_after_login() {
    crate::mcp::artifacts_laptop::after_login().await;
    if should_refresh_roster() {
        refresh_roster().await;
    }
}

fn contract_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts.iter().zip([4usize, 5, 6]).all(|(part, max)| {
            !part.is_empty() && part.len() <= max && part.bytes().all(|b| b.is_ascii_digit()) && (*part == "0" || !part.starts_with('0'))
        })
}

fn capability_name(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && text.len() <= 24
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

async fn fetch_roster() -> Result<Roster, (&'static str, Option<u16>, String)> {
    let answer = match frame_within(reqwest::Method::GET, CONTRACT_LATEST, Duration::from_millis(5000)).await {
        Ok(answer) => answer,
        Err(error) if error == "no claude.ai login" => return Err(("no_auth", None, format!("unavailable: {error}"))),
        Err(error) => return Err(("transport", None, error)),
    };
    if !(200..300).contains(&answer.status) {
        let cause = match answer.status {
            404 => "http_404",
            500..=u16::MAX => "http_5xx",
            _ => "http_4xx",
        };
        return Err((cause, Some(answer.status), format!("HTTP {}", answer.status)));
    }
    parse_roster(&answer.data)
}

pub(super) async fn latest_contract() -> Result<String, String> {
    fetch_roster().await.map(|roster| roster.version).map_err(|(_, _, message)| message)
}

fn parse_roster(data: &Value) -> Result<Roster, (&'static str, Option<u16>, String)> {
    let version = data.get("version").and_then(Value::as_str).filter(|version| contract_version(version));
    let capabilities: Option<Vec<String>> = data.get("capabilities").and_then(Value::as_array).filter(|items| items.len() <= 256).and_then(|items| {
        items.iter().map(|item| item.as_str().filter(|name| capability_name(name)).map(str::to_string)).collect()
    });
    match (version, capabilities) {
        (Some(version), Some(capabilities)) => Ok(Roster { version: version.to_string(), capabilities }),
        _ => Err(("malformed", None, "malformed contract response".to_string())),
    }
}

fn persist_roster_record(identity: &RosterIdentity, write: impl FnOnce(&mut serde_json::Map<String, Value>, Value, Value)) {
    let result = config::transact_global(|root| {
        if roster_identity().map(|now| now.account) != Some(identity.account.clone()) {
            return Ok(());
        }
        if let Some(object) = root.as_object_mut() {
            write(object, json!(identity.account), json!(identity.organization));
        }
        Ok(())
    });
    if let Err(error) = result {
        crate::skills::debug_log_line(&format!(
            "Could not save the artifact capability roster to config; it will be fetched again next start: {error}"
        ));
    }
}

async fn refresh_roster() -> bool {
    let before = token_expiry();
    let identity = roster_identity();
    match fetch_roster().await {
        Err((cause, status, message)) => {
            crate::skills::debug_log_line(&format!("Artifact roster refresh failed ({cause}): {message}"));
            let after = token_expiry();
            let refused = cause == "http_4xx" && (status == Some(403) || (status == Some(401) && after != before));
            if let (true, Some(expires), Some(identity)) = (refused, after, identity.as_ref()) {
                persist_roster_record(identity, |root, account, organization| {
                    root.insert(
                        "artifactRosterDenied".into(),
                        json!({"accountUuid": account, "organizationUuid": organization, "status": status, "deniedAt": now_ms(), "tokenExpiresAt": expires}),
                    );
                });
            }
            false
        }
        Ok(Roster { version, capabilities }) => {
            let Some(identity) = identity else {
                return true;
            };
            persist_roster_record(&identity, |root, account, organization| {
                let now = now_ms();
                let mut wanted: Vec<&str> = capabilities.iter().map(String::as_str).collect();
                wanted.sort_unstable();
                let unchanged = root.get("artifactRosterDenied").is_none()
                    && root.get("cachedArtifactRoster").is_some_and(|cached| {
                        let mut had: Vec<&str> = cached.get("capabilities").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
                        had.sort_unstable();
                        let fetched = cached.get("fetchedAt").and_then(Value::as_f64).unwrap_or(f64::NAN);
                        cached.get("accountUuid") == Some(&account)
                            && cached.get("organizationUuid") == Some(&organization)
                            && cached.get("version").and_then(Value::as_str) == Some(version.as_str())
                            && had == wanted
                            && fetched <= now as f64
                            && (now as f64 - fetched) < ROSTER_REWRITE_MS as f64
                    });
                if unchanged {
                    return;
                }
                root.insert(
                    "cachedArtifactRoster".into(),
                    json!({"accountUuid": account, "organizationUuid": organization, "version": version, "capabilities": capabilities, "fetchedAt": now}),
                );
                root.remove("artifactRosterDenied");
            });
            true
        }
    }
}

pub(crate) const READ_PROMPT: &str = super::artifact_frame::DEFAULT_READ_PROMPT;

pub(crate) fn artifact_url(slug: &str) -> String {
    format!("https://claude.ai/code/artifact/{slug}")
}

pub(super) fn remember_title(slug: &str, title: &str) {
    if let Ok(mut titles) = TITLES.lock() {
        titles.insert(slug.to_string(), title.to_string());
    }
}

pub(super) fn title_of(slug: &str) -> Option<String> {
    TITLES.lock().ok().and_then(|titles| titles.get(slug).cloned())
}

pub(crate) fn slug_of(url: &str) -> Option<String> {
    let rest = url.trim().strip_prefix("https://claude.ai")?;
    let rest = rest.strip_prefix("/code/artifact/").or_else(|| rest.strip_prefix("/artifact/"))?;
    let slug = rest.split(['/', '?', '#']).next()?;
    (!slug.is_empty() && slug.len() <= 64 && slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .then(|| slug.to_string())
}

fn clean_title(raw: &str) -> Option<String> {
    let spaced: String = raw.chars().map(|c| if (c as u32) <= 31 || (127..=159).contains(&(c as u32)) { ' ' } else { c }).collect();
    let joined = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    (!joined.is_empty()).then_some(joined)
}

pub(crate) async fn browser_call(method: reqwest::Method, path: &str, body: Option<&Value>, timeout: Duration) -> Result<(u16, Value, Option<u64>), BrowserMiss> {
    let link = Link::current().map_err(BrowserMiss::NoLogin)?;
    let answer = frame_send_to(&link, method, path, body, &[], timeout).await.map_err(|_| BrowserMiss::Network)?;
    let retry_after = answer.headers.get("retry-after").and_then(|value| value.to_str().ok()).and_then(|value| value.trim().parse::<f64>().ok()).filter(|secs| *secs >= 0.0).map(|secs| (secs * 1000.0) as u64);
    Ok((answer.status, answer.data, retry_after))
}

pub(crate) enum BrowserMiss {
    NoLogin(String),
    Network,
}

pub(crate) fn browser_title(raw: &str) -> Option<String> {
    clean_title(raw)
}

pub(crate) fn browser_session_pages() -> Vec<(std::path::PathBuf, String, String, i64)> {
    super::artifact_frame::session_pages()
}

pub(crate) async fn browser_attach_watch(rt: &std::sync::Arc<Runtime>, slug: &str) -> (bool, bool) {
    super::artifact_watch::note_runtime(rt);
    let Ok(link) = Link::current() else { return (false, false) };
    let arm = super::artifact_watch::Arm {
        slug: slug.to_string(),
        url: artifact_url(slug),
        explicit: false,
        armed_via: "attach",
        announce: false,
        stop_latched: super::artifact_watch::is_stopped(slug),
        wire: false,
        require_editor: false,
    };
    let outcome = super::artifact_watch::subscribe(rt, link, arm).await;
    let skipped = outcome.get("outcome").and_then(Value::as_str) == Some("skipped");
    (!skipped, skipped && outcome.get("reason").and_then(Value::as_str) == Some("stop_latched"))
}

pub(crate) fn browser_deleted(slug: &str) {
    super::artifact_frame::forget_page(slug);
    super::artifact_watch::deleted(slug);
}

pub(super) fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let kept: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{kept}\u{2026}")
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 { one.to_string() } else { many.to_string() }
}

fn action(input: &Value) -> &str {
    input.get("action").and_then(Value::as_str).unwrap_or("publish")
}

pub async fn execute(rt: &std::sync::Arc<Runtime>, input: &Value, tool_use_id: &str) -> ToolOutput {
    super::artifact_watch::note_runtime(rt);
    let held = super::artifact_watch::held_before(input, rt.agent_task_id().unwrap_or("main"));
    let call = CallIds { session: conversation_id(rt), tool_use: Some(tool_use_id.to_string()) };
    let mut output = CALL.scope(call, run(rt, input, tool_use_id)).await;
    super::artifact_watch::add_notice(held, &mut output);
    output
}

async fn run(rt: &Runtime, input: &Value, tool_use_id: &str) -> ToolOutput {
    if switched_off_in(&rt.cwd()) {
        return ToolOutput::err_bare(SWITCHED_OFF_MESSAGE);
    }
    let approved_dirs = super::artifact_consent::approved_dirs(input);
    let markers = super::artifact_consent::markers(input);
    super::artifact_consent::taken(input, rt.depth);
    match action(input) {
        "publish" => {
            if let Some(refusal) = super::artifact_frame::edit_refusal(input, false) {
                return ToolOutput::err_bare(refusal);
            }
            let confirmed = super::artifact_consent::create_confirmed(&markers, tool_use_id);
            if super::artifact_types::creates_from_type(input) {
                super::artifact_types::execute(rt, input, tool_use_id, approved_dirs, markers, confirmed).await
            } else {
                super::artifact_frame::publish(rt, input, tool_use_id, confirmed).await
            }
        }
        "read" => super::artifact_frame::read(rt, input).await,
        "list" => list(input).await,
        name if super::artifact_types::runs_here(name) => super::artifact_types::execute(rt, input, tool_use_id, approved_dirs, markers, false).await,
        "pin" | "unpin" => pin(input).await,
        other => ToolOutput::err_bare(format!("action \"{other}\" is not available in this session")),
    }
}

fn required_url(input: &Value, hint: &str) -> Result<String, ToolOutput> {
    let name = action(input);
    let Some(url) = input.get("url").and_then(Value::as_str) else {
        return Err(ToolOutput::err(format!(
            "action \"{name}\" requires `url` \u{2014} the artifact's claude.ai URL ({hint})."
        )));
    };
    slug_of(url).ok_or_else(|| ToolOutput::err_bare(format!("not an artifact URL: {url}")))
}

async fn pin(input: &Value) -> ToolOutput {
    let name = action(input);
    let extra: Vec<&str> = input
        .as_object()
        .map(|map| map.iter().filter(|(key, value)| *key != "action" && *key != "url" && !value.is_null()).map(|(key, _)| key.as_str()).collect())
        .unwrap_or_default();
    if !extra.is_empty() {
        return ToolOutput::err(format!("action \"{name}\" takes only `url` \u{2014} remove {}.", extra.join(", ")));
    }
    let slug = match required_url(input, "the publish result has it; action: \"list\" shows earlier ones") {
        Ok(slug) => slug,
        Err(refusal) => return refusal,
    };
    let pinning = name == "pin";
    let method = if pinning { reqwest::Method::POST } else { reqwest::Method::DELETE };
    let answer = match frame(method, &format!("/api/frame/favorite/{slug}")).await {
        Ok(answer) => answer,
        Err(_) => return ToolOutput::err_bare(format!("Couldn't {name} the artifact (network error)")),
    };
    if answer.status == 404 {
        return ToolOutput::err_bare(format!("Couldn't {name} the artifact \u{2014} it may be gone or not readable by the user, or pinning isn't available yet for this account"));
    }
    if !(200..300).contains(&answer.status) {
        return ToolOutput::err_bare(format!("Couldn't {name} the artifact (HTTP {})", answer.status));
    }
    let url = artifact_url(&slug);
    let title = TITLES.lock().ok().and_then(|titles| titles.get(&slug).cloned());
    let quoted = title.as_deref().map(|title| format!(" \"{}\"", clip(title, 300))).unwrap_or_default();
    let text = if pinning {
        format!("Pinned the artifact{quoted} ({url}) to the user's sidebar on claude.ai; it shows there the next time the sidebar loads. Unpin it with action \"unpin\" if the user changes their mind.")
    } else {
        format!("Unpinned the artifact{quoted} ({url}); it no longer appears in the user's pinned list.")
    };
    ToolOutput::ok(text).with_result(json!({"pin": {"action": name, "url": url, "pinned": pinning}}))
}

async fn list(input: &Value) -> ToolOutput {
    let scope = match input.get("scope").and_then(Value::as_str) {
        Some(scope @ ("shared" | "all")) => scope,
        _ => "mine",
    };
    let limit = input.get("limit").and_then(Value::as_u64).map(|n| n as usize).unwrap_or(LIST_LIMIT);
    let path = format!("/api/frame/frames?limit={LIST_PAGE}");
    let mut answer = frame(reqwest::Method::GET, &path).await;
    if answer.as_ref().map_or(true, |answer| answer.status >= 500) {
        tokio::time::sleep(Duration::from_millis(300 + (rand_ms() % 500))).await;
        answer = frame(reqwest::Method::GET, &path).await;
    }
    let answer = match answer {
        Ok(answer) => answer,
        Err(error) => return ToolOutput::err_bare(format!("artifact listing failed: {error}")),
    };
    if !(200..300).contains(&answer.status) {
        return ToolOutput::err_bare(format!("artifact listing failed (HTTP {})", answer.status));
    }
    listing(scope, limit, &answer.data)
}

fn listing(scope: &str, limit: usize, data: &Value) -> ToolOutput {
    let Some(frames) = data.get("frames").map(|frames| frames.as_array().cloned().unwrap_or_default()) else {
        return ToolOutput::err_bare("artifact listing failed: malformed response");
    };
    let pins_enabled = data.get("starsEnabled") == Some(&Value::Bool(true));
    let mut rows: Vec<Map<String, Value>> = Vec::new();
    let mut total = 0usize;
    let mut unreadable = 0usize;
    for frame in &frames {
        let (Some(slug), Some(rel)) = (frame.get("slug").and_then(Value::as_str), frame.get("rel").and_then(Value::as_str)) else {
            unreadable += 1;
            continue;
        };
        if frame.get("softDeleted") == Some(&Value::Bool(true)) || !matches!(rel, "mine" | "shared") {
            continue;
        }
        if scope != "all" && rel != scope {
            continue;
        }
        total += 1;
        if rows.len() >= limit {
            continue;
        }
        let title = frame.get("title").and_then(Value::as_str).and_then(clean_title).unwrap_or_else(|| "Untitled".into());
        if let Ok(mut titles) = TITLES.lock() {
            titles.insert(slug.to_string(), title.clone());
        }
        let mut row = Map::new();
        row.insert("title".into(), json!(title));
        row.insert("url".into(), json!(artifact_url(slug)));
        if let Some(updated) = frame.get("updatedAt").and_then(Value::as_str) {
            row.insert("updatedAt".into(), json!(updated));
        }
        if scope != "mine" {
            row.insert("rel".into(), json!(rel));
        }
        if pins_enabled && frame.get("starred") == Some(&Value::Bool(true)) {
            row.insert("pinned".into(), json!(true));
        }
        const KINDS: [&str; 8] = ["Docs", "Sheets", "Slides", "Design", "Design System", "Whiteboard", "Motion", "Data"];
        let kind = frame.get("type_title").and_then(Value::as_str).filter(|title| KINDS.contains(title)).map(str::to_string)
            .or_else(|| (frame.get("plain_page") == Some(&Value::Bool(true))).then(|| "web page, not a Doc".to_string()));
        if let Some(kind) = kind {
            row.insert("listedKind".into(), json!(kind));
        }
        rows.push(row);
    }
    if !frames.is_empty() && rows.is_empty() && unreadable == frames.len() {
        return ToolOutput::err_bare("artifact listing failed: response rows were unreadable");
    }
    let at_least = frames.len() >= LIST_PAGE || unreadable > 0;
    let truncated = rows.len() < total || at_least;
    let noun = match scope {
        "shared" => "artifacts shared with you",
        "all" => "published or shared artifacts",
        _ => "published artifacts",
    };
    let text = if rows.is_empty() {
        if truncated {
            format!("No {noun} were listed, but not every artifact could be listed: others can exist that no `limit` reaches. If the user means one, ask them for its link.")
        } else {
            format!("No {noun} yet.")
        }
    } else {
        let shown = rows.len();
        let more = (total > shown).then_some(total);
        let count = match more {
            Some(total) => format!("Showing {shown} of {}{total}", if at_least { "at least " } else { "" }),
            None => shown.to_string(),
        };
        let n = more.unwrap_or(shown);
        let label = match scope {
            "shared" => plural(n, "artifact shared with you", "artifacts shared with you"),
            "all" => plural(n, "artifact", "artifacts"),
            _ => plural(n, "published artifact", "published artifacts"),
        };
        let order = match scope {
            "all" => "your own first, most recently opened or updated first; then those shared with you, roughly most recent first",
            "shared" => "roughly most recent first",
            _ => "most recently opened or updated first",
        };
        let width = if shown > 50 { 120 } else { 300 };
        let lines: Vec<String> = rows
            .iter()
            .map(|row| {
                let rel = row.get("rel").and_then(Value::as_str).or(Some("mine"));
                let mut tags: Vec<&str> = rel.into_iter().collect();
                if let Some(kind) = row.get("listedKind").and_then(Value::as_str) {
                    tags.push(kind);
                }
                if row.contains_key("pinned") {
                    tags.push("pinned");
                }
                let title = row.get("title").and_then(Value::as_str).unwrap_or("");
                let url = row.get("url").and_then(Value::as_str).unwrap_or("");
                let updated = row
                    .get("updatedAt")
                    .and_then(Value::as_str)
                    .map(|date| format!(" \u{2014} updated {}", date.chars().take(10).collect::<String>()))
                    .unwrap_or_default();
                format!("- ({}) {} \u{2014} {url}{updated}", tags.join(", "), clip(title, width))
            })
            .collect();
        let shared = scope == "shared" || rows.iter().any(|row| row.get("rel").and_then(Value::as_str).is_some_and(|rel| rel != "mine"));
        let lead = if shared { "<artifact-content-authored-by-others/>\n" } else { "" };
        let mut text = format!(
            "{lead}{count} {label}{} ({order}):\n{}",
            if scope == "all" { ", published by you or shared with you" } else { "" },
            lines.join("\n")
        );
        let ask = "If the user means one that is not here, ask them for its link.";
        if let Some(total) = more {
            let reach = if frames.len() < LIST_PAGE {
                format!("pass a higher `limit` (up to {LIST_PAGE}) to list them.")
            } else {
                format!("one call lists at most {LIST_PAGE} and there is no next page.")
            };
            text.push_str(&format!(
                "\n({}{} more not shown \u{2014} {reach}{})",
                if at_least { "At least " } else { "" },
                total - shown,
                if at_least { String::new() } else { format!(" {ask}") }
            ));
        }
        if !pins_enabled {
            text.push_str("\n(Pinning isn't available for this account: 'pin' and 'unpin' will not work.)");
        }
        text
    };
    let mut data = json!({"artifacts": rows, "total": total, "pins_enabled": pins_enabled});
    if scope != "mine" {
        data["scope"] = json!(scope);
    }
    ToolOutput::ok(text).with_result(data)
}

fn rand_ms() -> u64 {
    uuid::Uuid::new_v4().as_u128() as u64
}

pub fn use_line(input: &Value) -> String {
    let url = || {
        input
            .get("url")
            .and_then(Value::as_str)
            .and_then(slug_of)
            .map(|slug| artifact_url(&slug))
            .unwrap_or_else(|| "(unrecognized address)".into())
    };
    match action(input) {
        "list" => match input.get("scope").and_then(Value::as_str) {
            Some("shared") => "list (shared)".into(),
            Some("all") => "list (mine + shared)".into(),
            _ => "list".into(),
        },
        "list_types" => "list types".into(),
        "read" => format!("read {}", url()),
        "read_db" => format!("read database {}", url()),
        "write_db" => format!("write database {}", url()),
        "status" if input.get("url").is_none() => "status".into(),
        name @ ("pin" | "unpin") => {
            let slug = input.get("url").and_then(Value::as_str).and_then(slug_of);
            let title = slug.and_then(|slug| TITLES.lock().ok().and_then(|titles| titles.get(&slug).cloned()));
            match title {
                Some(title) => format!("{name} \"{title}\" \u{b7} {}", url()),
                None => format!("{name} \u{b7} {}", url()),
            }
        }
        name @ ("status" | "watch" | "unwatch") => format!("{name} {}", url()),
        "publish" => {
            let cwd = std::env::current_dir().unwrap_or_default();
            match input.get("file_path").and_then(Value::as_str) {
                Some(path) => {
                    let path = Path::new(path);
                    let shown = path.strip_prefix(&cwd).unwrap_or(path);
                    format!("\"{}\"", shown.display())
                }
                None => url(),
            }
        }
        other => other.to_string(),
    }
}

pub fn result_line(data: &Value) -> Option<String> {
    if let Some(rows) = data.get("artifacts").and_then(Value::as_array) {
        let scope = data.get("scope").and_then(Value::as_str);
        return Some(if rows.is_empty() {
            match scope {
                Some("shared") => "no shared artifacts listed".into(),
                Some("all") => "no artifacts listed".into(),
                _ => "no published artifacts yet".into(),
            }
        } else if scope.is_some() {
            format!("listed {} {}", rows.len(), plural(rows.len(), "artifact", "artifacts"))
        } else {
            format!("listed {} {}", rows.len(), plural(rows.len(), "published artifact", "published artifacts"))
        });
    }
    if let Some(types) = data.get("artifact_types").and_then(Value::as_array) {
        return Some(if !types.is_empty() {
            format!("listed {} artifact {}", types.len(), plural(types.len(), "type", "types"))
        } else if data.get("unavailable") == Some(&Value::Bool(true)) {
            "artifact types not available to this account".into()
        } else {
            "no artifact types listed".into()
        });
    }
    if let Some(watches) = data.get("watches").and_then(Value::as_array) {
        return Some(format!("{} artifact {}", watches.len(), plural(watches.len(), "watch", "watches")));
    }
    if data.get("watch").is_some() {
        return Some("not watching (flag_off)".into());
    }
    if data.get("unwatch").is_some() {
        return Some("no watch to stop".into());
    }
    if let Some(pinned) = data.get("pin").and_then(|pin| pin.get("pinned")).and_then(Value::as_bool) {
        return Some(if pinned { "pinned to the sidebar".into() } else { "unpinned".into() });
    }
    let url = data.get("url")?.as_str()?;
    let verb = if data.get("updated") == Some(&Value::Bool(true)) { "Updated" } else { "Published" };
    Some(format!("{verb} {url}"))
}

pub fn publishes_left_line(data: &Value) -> Option<String> {
    let remaining = data.get("publishesRemaining")?.as_u64().filter(|remaining| *remaining <= 20)?;
    let reset = data.get("publishesResetAt")?.as_i64().filter(|reset| *reset > 0)?;
    let now = chrono::Utc::now();
    if reset * 1000 <= now.timestamp_millis() || reset > super::artifact_frame::next_utc_midnight(now) + 86_400 {
        return None;
    }
    let count = if remaining == 0 { "No".to_string() } else { remaining.to_string() };
    let line = format!("{count} artifact {} left today on your plan", plural(remaining as usize, "publish", "publishes"));
    Some(match crate::quota_state::reset_time(reset as f64, false, true, false) {
        Some(at) => format!("{line} \u{b7} resets {at}"),
        None => line,
    })
}

pub fn read_received(data: &Value) -> Option<(u64, String)> {
    let read = data.get("read")?;
    let bytes = read.get("bytes")?.as_u64()?;
    let code = read.get("code")?.as_u64()?;
    let text = read.get("codeText")?.as_str()?;
    Some((bytes, format!("{code} {text}")))
}

trait WithResult {
    fn with_result(self, data: Value) -> Self;
}

impl WithResult for ToolOutput {
    fn with_result(mut self, data: Value) -> Self {
        self.result = Some(data);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearing_capabilities_needs_a_complete_contract_before_upload() {
        assert!(parse_roster(&json!({"version":"1.2.3"})).is_err());
        let roster = parse_roster(&json!({"version":"1.2.3","capabilities":[]})).unwrap();
        assert_eq!(roster.version, "1.2.3");
    }

    #[test]
    fn frame_requests_name_the_session_and_a_well_formed_tool_use() {
        let call = CallIds { session: "0b8e7c52-5b8a-4a32-9d63-2f1e3c4b5a69".into(), tool_use: Some("toolu_01AbC".into()) };
        let headers = session_headers(&call);
        assert_eq!(headers[1], ("x-frame-claude-code-session-id", call.session.clone()));
        assert_eq!(headers[2], ("x-frame-tool-use-id", "toolu_01AbC".to_string()));
        let odd = CallIds { tool_use: Some("toolu 01".into()), ..call };
        assert_eq!(session_headers(&odd).len(), 2);
    }

    #[test]
    fn the_publishes_left_row_shows_only_for_a_coming_reset() {
        let reset = super::super::artifact_frame::next_utc_midnight(chrono::Utc::now());
        let row = publishes_left_line(&json!({"publishesRemaining": 3, "publishesResetAt": reset})).unwrap();
        assert!(row.starts_with("3 artifact publishes left today on your plan \u{b7} resets "), "{row}");
        let none = publishes_left_line(&json!({"publishesRemaining": 0, "publishesResetAt": reset})).unwrap();
        assert!(none.starts_with("No artifact publishes left today"), "{none}");
        let one = publishes_left_line(&json!({"publishesRemaining": 1, "publishesResetAt": reset})).unwrap();
        assert!(one.starts_with("1 artifact publish left today"), "{one}");
        assert_eq!(publishes_left_line(&json!({"publishesRemaining": 21, "publishesResetAt": reset})), None);
        assert_eq!(publishes_left_line(&json!({"publishesRemaining": 3, "publishesResetAt": 1_000})), None);
    }

    #[test]
    fn the_listing_marks_web_pages_and_connector_types() {
        let frames = json!({"frames": [
            {"slug": "a1", "rel": "mine", "title": "Launch notes", "plain_page": true, "updatedAt": "2026-12-01T10:00:00Z"},
            {"slug": "b2", "rel": "mine", "title": "Budget", "type_title": "Sheets"},
            {"slug": "c3", "rel": "mine", "title": "Odd", "type_title": "Custom Thing"},
        ], "starsEnabled": true});
        let output = listing("mine", LIST_LIMIT, &frames);
        assert!(output.content.contains("- (mine, web page, not a Doc) Launch notes \u{2014} https://claude.ai/code/artifact/a1 \u{2014} updated 2026-12-01"), "{}", output.content);
        assert!(output.content.contains("- (mine, Sheets) Budget \u{2014} "), "{}", output.content);
        assert!(output.content.contains("- (mine) Odd \u{2014} "), "{}", output.content);
        let rows = output.result.unwrap()["artifacts"].clone();
        assert_eq!(rows[0]["listedKind"], json!("web page, not a Doc"));
        assert_eq!(rows[1]["listedKind"], json!("Sheets"));
        assert!(rows[2].get("listedKind").is_none());
    }
}
