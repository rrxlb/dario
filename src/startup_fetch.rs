use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{json, Value};

use crate::config::{self, VERSION};
use crate::mcp::ServerConfig;

pub(crate) const ACCEPT: &str = "application/json, text/plain, */*";
pub(crate) const ACCEPT_ENCODING: &str = "gzip, compress, deflate, br";
pub(crate) const OAUTH_BETA: &str = "oauth-2025-04-20";
const CACHE_TTL_MS: i64 = 86_400_000;

#[derive(Clone)]
pub struct Session {
    pub print: bool,
    pub claude_ai: bool,
    pub api_key: Option<String>,
}

pub(crate) fn base_api_url() -> String {
    crate::oauth::endpoints()
        .map(|endpoints| endpoints.base_api_url)
        .unwrap_or_else(|_| "https://api.anthropic.com".to_string())
}

pub(crate) fn client(timeout: Duration) -> Option<reqwest::Client> {
    crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .timeout(timeout)
        .build()
        .ok()
}

use crate::util::now_ms_i64 as now_ms;

fn cli_user_agent(print: bool) -> String {
    format!(
        "claude-cli/{VERSION} (external, {})",
        if print { "sdk-cli" } else { "cli" }
    )
}

fn axios(builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    builder
        .header("accept", ACCEPT)
        .header("accept-encoding", ACCEPT_ENCODING)
        .header("connection", "close")
}

fn stored_login() -> Option<crate::oauth::Stored> {
    crate::oauth::load()
}

fn has_scope(stored: &crate::oauth::Stored, scope: &str) -> bool {
    stored.scopes.iter().any(|held| held == scope)
}

fn consumer_plan(stored: &crate::oauth::Stored) -> bool {
    matches!(stored.subscription_type.as_deref(), Some("max" | "pro"))
}

fn account_field(key: &str) -> Option<String> {
    config::global_oauth_account()?
        .get(key)?
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn third_party_provider() -> bool {
    crate::gateway_signin::provider_is_gateway()
        || ["CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY"]
            .iter()
            .any(|name| config::env_flag(name) == Some(true))
}

pub fn spawn_background(session: Session) {
    if !crate::privacy::background() {
        return;
    }
    if crate::env_registry::env_bool("CLAUDE_CODE_EXIT_AFTER_FIRST_RENDER") {
        return;
    }
    if config::essential_traffic_only() {
        return;
    }
    if !third_party_provider() {
        let print = session.print;
        tokio::spawn(async move { fetch_registry(print).await });
    }
    if session.claude_ai {
        let grove = session.clone();
        tokio::spawn(async move { refresh_grove(grove.print).await });
        let passes = session.clone();
        tokio::spawn(async move { refresh_passes(passes.print).await });
    }
    if !session.print {
        tokio::spawn(refresh_changelog());
    }
}

fn official_urls_cell() -> &'static OnceLock<BTreeSet<String>> {
    static URLS: OnceLock<BTreeSet<String>> = OnceLock::new();
    &URLS
}

pub fn is_official_mcp_url(url: &str) -> bool {
    official_urls_cell().get().is_some_and(|urls| normalize_registry_url(url).is_some_and(|url| urls.contains(&url)))
}

fn normalize_registry_url(url: &str) -> Option<String> {
    let mut parsed = reqwest::Url::parse(url).ok()?;
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    parsed.set_fragment(None);
    let path = parsed.path().trim_end_matches('/').to_string();
    parsed.set_path(if path.is_empty() { "/" } else { &path });
    Some(parsed.to_string().trim_end_matches('/').to_string())
}

async fn fetch_registry(print: bool) {
    let visibility = match config::growthbook_feature("tengu_mcp_directory_visibility") {
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => items.iter().any(|item| item.as_str().is_some_and(|s| !s.is_empty())),
        _ => true,
    };
    if !visibility {
        let _ = official_urls_cell().set(BTreeSet::new());
        return;
    }
    let Some(client) = client(Duration::from_millis(5000)) else {
        return;
    };
    let request = axios(client.get(format!("{}/api/directory/server-urls", base_api_url())))
        .header("user-agent", cli_user_agent(print));
    let Ok(response) = request.send().await else { return };
    if !response.status().is_success() { return; }
    let Ok(page) = response.json::<Value>().await else { return };
    let urls = page.get("urls").and_then(Value::as_array).into_iter().flatten()
        .filter_map(Value::as_str)
        .filter_map(normalize_registry_url)
        .collect();
    let _ = official_urls_cell().set(urls);
}

pub(crate) async fn refresh_grove(print: bool) {
    let Some(stored) = stored_login() else {
        return;
    };
    if !consumer_plan(&stored) || !has_scope(&stored, "user:profile") {
        return;
    }
    let Some(account) = account_field("accountUuid") else {
        return;
    };
    let cached = config::read_global_root().pointer(&format!("/groveConfigCache/{account}")).cloned();
    let cached_at = cached.as_ref().and_then(|entry| entry.get("timestamp")).and_then(Value::as_i64);
    if cached_at.is_some_and(|at| now_ms() - at <= CACHE_TTL_MS) {
        return;
    }
    let Some(client) = client(Duration::from_millis(3000)) else {
        return;
    };
    let request = axios(client.get(format!("{}/api/claude_code_grove", base_api_url())))
        .header("user-agent", cli_user_agent(print))
        .header("authorization", format!("Bearer {}", stored.access_token))
        .header("anthropic-beta", OAUTH_BETA);
    let Ok(response) = request.send().await else {
        return;
    };
    let status = response.status();
    if !status.is_success() {
        // An error answer (other than an expired token) still counts as a
        // check: the cached entry, if any, is kept for another day.
        if status != reqwest::StatusCode::UNAUTHORIZED && cached.is_some() {
            let _ = config::transact_global(|root| {
                if let Some(entry) = root.pointer_mut(&format!("/groveConfigCache/{account}")).and_then(Value::as_object_mut) {
                    entry.insert("timestamp".into(), json!(now_ms()));
                }
                Ok(())
            });
        }
        return;
    }
    let Ok(body) = response.json::<Value>().await else {
        return;
    };
    crate::account_commands::remember_grove_config(&body);
    let Some(enabled) = body.get("grove_enabled").and_then(Value::as_bool) else {
        return;
    };
    let _ = config::transact_global(|root| {
        let Some(object) = root.as_object_mut() else {
            return Ok(());
        };
        let cache = object.entry("groveConfigCache").or_insert_with(|| json!({}));
        if !cache.is_object() {
            *cache = json!({});
        }
        if let Some(cache) = cache.as_object_mut() {
            cache.insert(account.clone(), json!({ "grove_enabled": enabled, "timestamp": now_ms() }));
        }
        Ok(())
    });
}

pub(crate) async fn refresh_passes(print: bool) {
    let Some(stored) = stored_login() else {
        return;
    };
    if !consumer_plan(&stored) || !has_scope(&stored, "user:profile") {
        return;
    }
    let Some(org) = account_field("organizationUuid") else {
        return;
    };
    let cached_at = config::read_global_root()
        .pointer(&format!("/passesEligibilityCache/{org}/timestamp"))
        .and_then(Value::as_i64);
    if cached_at.is_some_and(|at| (now_ms() - at).abs() <= CACHE_TTL_MS) {
        return;
    }
    let Some(client) = client(Duration::from_millis(5000)) else {
        return;
    };
    let request = axios(client.get(format!(
        "{}/api/oauth/organizations/{org}/referral/eligibility",
        base_api_url()
    )))
    .query(&[("campaign", "claude_code_guest_pass")])
    .header("content-type", "application/json")
    .header("user-agent", cli_user_agent(print))
    .header("authorization", format!("Bearer {}", stored.access_token))
    .header("anthropic-version", "2023-06-01")
    .header("anthropic-client-platform", if print { "claude_code_sdk" } else { "claude_code_cli" })
    .header("x-organization-uuid", &org);
    let Ok(response) = request.send().await else {
        return;
    };
    let Ok(Value::Object(mut answer)) = response.json::<Value>().await else {
        return;
    };
    answer.insert("timestamp".into(), json!(now_ms()));
    let _ = config::transact_global(|root| {
        let Some(object) = root.as_object_mut() else {
            return Ok(());
        };
        let cache = object.entry("passesEligibilityCache").or_insert_with(|| json!({}));
        if !cache.is_object() {
            *cache = json!({});
        }
        if let Some(cache) = cache.as_object_mut() {
            cache.insert(org.clone(), Value::Object(answer));
        }
        Ok(())
    });
}

const CHANGELOG_URL: &str = "https://raw.githubusercontent.com/anthropics/claude-code/refs/heads/main/CHANGELOG.md";

fn changelog_path() -> std::path::PathBuf {
    config::config_dir().join("cache").join("changelog.md")
}

pub(crate) fn changelog_sections(text: &str) -> Vec<(String, Vec<String>)> {
    let mut notes: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            let version = heading.split(" - ").next().unwrap_or(heading).trim().to_string();
            notes.push((version, Vec::new()));
        } else if let Some(item) = line.trim_start().strip_prefix("- ") {
            if let Some((_, items)) = notes.last_mut() {
                items.push(item.trim().to_string());
            }
        }
    }
    notes.retain(|(_, items)| !items.is_empty());
    let key = |version: &str| -> Vec<u64> { version.split('.').map(|part| part.parse().unwrap_or(0)).collect() };
    notes.sort_by(|a, b| key(&a.0).cmp(&key(&b.0)));
    notes
}

fn changelog_covers(text: &str, version: &str) -> bool {
    let Some(current) = parse_version(version) else {
        return true;
    };
    text.split("\n## ")
        .skip(1)
        .chain(text.strip_prefix("## ").map(|rest| rest.split("\n## ").next().unwrap_or("")))
        .filter_map(|section| section.lines().next())
        .filter_map(|heading| heading.split(" - ").next())
        .filter_map(|heading| parse_version(heading.trim()))
        .any(|listed| listed >= current)
}

fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let core = text.trim().trim_start_matches('v').split(['-', '+', ' ']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

async fn refresh_changelog() {
    let path = changelog_path();
    let cached = std::fs::read_to_string(&path).unwrap_or_default();
    if !cached.is_empty() && changelog_covers(&cached, VERSION) {
        return;
    }
    let Some(client) = client(Duration::from_secs(30)) else {
        return;
    };
    let request = axios(client.get(CHANGELOG_URL)).header("user-agent", "axios/1.15.2");
    let Ok(response) = request.send().await else {
        return;
    };
    if response.status() != reqwest::StatusCode::OK {
        return;
    }
    let Ok(text) = response.text().await else {
        return;
    };
    if text == cached {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::write(&path, &text).is_err() {
        return;
    }
    let _ = config::transact_global(|root| {
        if let Some(object) = root.as_object_mut() {
            object.insert("changelogLastFetched".into(), json!(now_ms()));
        }
        Ok(())
    });
}

const MCP_SERVERS_BETA: &str = "mcp-servers-2025-12-04";
const MCP_PROXY_URL: &str = "https://mcp-proxy.anthropic.com";
const CONNECTOR_TIMEOUT: Duration = Duration::from_millis(5000);
const CONNECTOR_ATTEMPTS: u32 = 3;
const CONNECTOR_RETRY_BUDGET: Duration = Duration::from_millis(12_000);
const CLIENT_CAPABILITIES: &str = r#"{"roots":{"listChanged":true},"elicitation":{}}"#;

pub fn connector_proxy_url(id: &str) -> String {
    format!("{MCP_PROXY_URL}/v1/mcp/{id}")
}

pub(crate) fn connectors_disabled(session: &Session) -> Option<&'static str> {
    if crate::env_registry::env_tri("ENABLE_CLAUDEAI_MCP_SERVERS") == Some(false) {
        return Some("env var");
    }
    if config::skills_settings(&std::env::current_dir().unwrap_or_default())
        .get("disableClaudeAiConnectors")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Some("setting");
    }
    if crate::env_registry::env_bool("CLAUDE_CODE_SAFE_MODE") {
        return Some("safe mode");
    }
    if third_party_provider() {
        return Some("third-party provider");
    }
    if !session.claude_ai {
        return Some("api key precedence");
    }
    None
}

fn normalized_server_name(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect()
}

fn connector_url_key(url: &str) -> String {
    reqwest::Url::parse(url)
        .map(|parsed| parsed.to_string().trim_end_matches('/').to_string())
        .unwrap_or_else(|_| url.to_string())
}

fn transient_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
}

const DISCOVER_PROTOCOL_VERSION: &str = "2026-07-28";

fn discover_projection_prior() -> &'static str {
    match config::growthbook_feature("tengu_mcp_discover_projection_prior").as_ref().and_then(Value::as_str) {
        Some("legacy_only") => "legacy_only",
        Some("all") => "all",
        _ => "off",
    }
}

async fn connector_list_once(client: &reqwest::Client, url: &str, token: &str) -> Result<Value, Option<reqwest::StatusCode>> {
    let mut request = client
        .get(url)
        .header("accept", ACCEPT)
        .header("content-type", "application/json")
        .header("user-agent", format!("claude-code/{VERSION}"))
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-beta", MCP_SERVERS_BETA)
        .header("anthropic-version", "2023-06-01")
        .header("accept-encoding", ACCEPT_ENCODING)
        .header("connection", "close");
    let discover = discover_projection_prior();
    if config::growthbook_feature("tengu_mcp_stateless_skip_init") != Some(Value::Bool(false)) || discover != "off" {
        use base64::Engine as _;
        request = request
            .header(
                "anthropic-mcp-client-capabilities",
                base64::engine::general_purpose::STANDARD.encode(CLIENT_CAPABILITIES),
            )
            .header("mcp-protocol-version", "2025-11-25");
        if discover != "off" {
            request = request.header("anthropic-mcp-discover-protocol-version", DISCOVER_PROTOCOL_VERSION);
        }
    }
    let response = request.send().await.map_err(|_| None)?;
    let status = response.status();
    if !status.is_success() {
        return Err(Some(status));
    }
    response.json::<Value>().await.map_err(|_| Some(status))
}

pub async fn claude_ai_connectors(session: &Session) -> Vec<(String, ServerConfig)> {
    let connectors = try_claude_ai_connectors(session).await.unwrap_or_default();
    if session.print {
        print_cross_org_notice();
    }
    connectors
}

pub(crate) async fn try_claude_ai_connectors(session: &Session) -> Option<Vec<(String, ServerConfig)>> {
    let connectors = try_claude_ai_connectors_once(session).await;
    crate::mcp::note_connector_list_fetched();
    connectors
}

static CROSS_ORG_NOTICE: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

pub(crate) fn note_list_eligibility(session: &Session) {
     // A setup token has inference scope only. It cannot supply connectors,
     // but it isn't a competing API key, regardless of the saved account.
     let notice = (connectors_disabled(session) == Some("api key precedence")
         && !config::env_set("CLAUDE_CODE_OAUTH_TOKEN")
         && stored_login().is_some_and(|stored| has_scope(&stored, "user:mcp_servers")))
    .then(|| CROSS_ORG_NOTICE_TEXT.to_string());
    *CROSS_ORG_NOTICE.lock() = notice;
}

const CROSS_ORG_NOTICE_TEXT: &str = "claude.ai connectors are disabled because ANTHROPIC_API_KEY or another auth source is set and takes precedence over your claude.ai login \u{b7} Unset it to load your organization's connectors";

pub fn take_cross_org_notice() -> Option<String> {
    CROSS_ORG_NOTICE.lock().take()
}

pub fn print_cross_org_notice() {
    if let Some(notice) = take_cross_org_notice() {
        crate::console::yellow_warning(&format!("\u{26a0} {notice}"));
    }
}

async fn try_claude_ai_connectors_once(session: &Session) -> Option<Vec<(String, ServerConfig)>> {
    note_list_eligibility(session);
    if connectors_disabled(session).is_some() {
        return None;
    }
    let Some(stored) = stored_login() else {
        return None;
    };
    if !has_scope(&stored, "user:mcp_servers") {
        return None;
    }
    let Some(client) = client(CONNECTOR_TIMEOUT) else {
        return None;
    };
    let plain = format!("{}/v1/mcp_servers?limit=1000", base_api_url());
    let mut url = format!("{plain}&include_additional_installs=true");
    let started = std::time::Instant::now();
    let mut attempts = 0u32;
    let mut uncounted = 0u32;
    let body = loop {
        attempts += 1;
        match connector_list_once(&client, &url, &stored.access_token).await {
            Ok(body) => break body,
            Err(status) => {
                // A refusal of the additional-installs parameter is asked
                // once more without it.
                let drop_param = |url: &mut String, uncounted: &mut u32| {
                    let Some(code) = status else { return false };
                    if *url == plain || code == reqwest::StatusCode::UNAUTHORIZED || code == reqwest::StatusCode::TOO_MANY_REQUESTS {
                        return false;
                    }
                    *url = plain.clone();
                    if !transient_status(code) {
                        *uncounted += 1;
                    }
                    true
                };
                let transient = status.is_none_or(transient_status);
                let counted = attempts - uncounted;
                if counted >= CONNECTOR_ATTEMPTS || !transient {
                    if drop_param(&mut url, &mut uncounted) {
                        continue;
                    }
                    return None;
                }
                let base = 500u64 * 3u64.pow(counted - 1);
                let jitter = 0.75 + rand_unit() * 0.5;
                let delay = Duration::from_millis((base as f64 * jitter) as u64);
                if started.elapsed() + delay + CONNECTOR_TIMEOUT >= CONNECTOR_RETRY_BUDGET {
                    if drop_param(&mut url, &mut uncounted) {
                        continue;
                    }
                    return None;
                }
                tokio::time::sleep(delay).await;
            }
        }
    };
    let connectors = connectors_from_list(&body);
    crate::mcp::set_connector_id_index(connector_id_index(&body, &connectors));
    crate::mcp::set_connector_limit_rows(connector_limit_rows(&body));
    Some(connectors)
}

/// Every list row, additional installs included, with the limit it sets for
/// its connector.
fn connector_limit_rows(body: &Value) -> Vec<crate::mcp::ConnectorLimitRow> {
    let rows = body.get("data").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    rows.iter()
        .map(|row| crate::mcp::ConnectorLimitRow {
            id: row.get("id").and_then(Value::as_str).map(crate::mcp::connector_index_key),
            url: row.get("url").and_then(Value::as_str).map(connector_url_key),
            limit: crate::mcp::connector_row_limit(row),
        })
        .collect()
}

fn rand_unit() -> f64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    f64::from(nanos % 1000) / 1000.0
}

fn connectors_from_list(body: &Value) -> Vec<(String, ServerConfig)> {
    let entries = body.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut primary: Vec<Value> = Vec::new();
    let mut seen_urls: BTreeMap<String, ()> = BTreeMap::new();
    let mut additional: Vec<Value> = Vec::new();
    for entry in entries {
        if entry.get("additional_install").and_then(Value::as_bool) == Some(true) {
            additional.push(entry);
            continue;
        }
        let key = connector_url_key(entry.get("url").and_then(Value::as_str).unwrap_or(""));
        if seen_urls.insert(key, ()).is_some() {
            continue;
        }
        primary.push(entry);
    }
    let created = |entry: &Value| {
        entry
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
            .map(|at| at.timestamp_millis())
            .unwrap_or(0)
    };
    let id = |entry: &Value| entry.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    additional.sort_by(|a, b| created(a).cmp(&created(b)).then_with(|| id(a).cmp(&id(b))));
    let mut taken: BTreeSet<String> = BTreeSet::from(["claude_ai".to_string()]);
    let mut out = Vec::new();
    for entry in primary.into_iter().chain(additional) {
        let Some(server_id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let display = entry.get("display_name").and_then(Value::as_str).unwrap_or(server_id);
        let base = format!("claude.ai {display}");
        let mut name = base.clone();
        let mut n = 1;
        while taken.contains(&normalized_server_name(&name)) {
            n += 1;
            name = format!("{base} ({n})");
        }
        taken.insert(normalized_server_name(&name));
        let mut extra: BTreeMap<String, Value> = BTreeMap::new();
        extra.insert("id".into(), json!(server_id));
        extra.insert("displayName".into(), json!(display));
        extra.insert("scope".into(), json!("claudeai"));
        let mut copy = |from: &str, to: &str| {
            if let Some(value) = entry.get(from).filter(|value| !value.is_null()) {
                extra.insert(to.into(), value.clone());
            }
        };
        copy("icon_url", "iconUrl");
        copy("stateless", "stateless");
        copy("eligible", "eligible");
        copy("eligibility_reason", "ineligibleReason");
        copy("enterprise_managed", "enterpriseManaged");
        if let Some(permissions) = crate::mcp::connector_tool_permissions(entry.get("tools")) {
            extra.insert("toolPermissions".into(), permissions);
        }
        out.push((
            name,
            ServerConfig {
                kind: Some("claudeai-proxy".into()),
                url: entry.get("url").and_then(Value::as_str).map(str::to_string),
                extra,
                ..ServerConfig::default()
            },
        ));
    }
    out
}

fn connector_id_index(body: &Value, connectors: &[(String, ServerConfig)]) -> BTreeMap<String, (String, ServerConfig)> {
    let mut index = BTreeMap::new();
    let mut by_raw_id: BTreeMap<&str, &(String, ServerConfig)> = BTreeMap::new();
    for entry in connectors {
        let Some(id) = entry.1.extra.get("id").and_then(Value::as_str) else { continue };
        by_raw_id.insert(id, entry);
        index.insert(crate::mcp::connector_index_key(id), entry.clone());
    }
    let rows = body.get("data").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let mut kept: BTreeMap<String, Option<&str>> = BTreeMap::new();
    for row in rows.iter().filter(|row| row.get("additional_install").and_then(Value::as_bool) != Some(true)) {
        let id = row.get("id").and_then(Value::as_str);
        let first = *kept.entry(connector_url_key(row.get("url").and_then(Value::as_str).unwrap_or(""))).or_insert(id);
        let (Some(id), Some(connector)) = (id, first.and_then(|first| by_raw_id.get(first))) else { continue };
        let connector: &(String, ServerConfig) = connector;
        index.entry(crate::mcp::connector_index_key(id)).or_insert_with(|| connector.clone());
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

     #[cfg(target_os = "linux")]
     #[test]
     fn connector_notice_checks_auth_source_not_organization() {
         if let Ok(expected) = std::env::var("__TEST_CONNECTOR_NOTICE") {
             let _stub = crate::keychain::stub_security(|_, _| crate::keychain::Run {
                 exit: Some(0), timed_out: false, signalled: false, stderr: String::new(),
                 stdout: json!({"claudeAiOauth":{"accessToken":"saved-a", "scopes":["user:inference","user:mcp_servers"]}}).to_string(),
             });
             let session = Session { print: true, claude_ai: false, api_key: std::env::var("ANTHROPIC_API_KEY").ok() };
             assert!(has_scope(&stored_login().unwrap(), "user:mcp_servers"));
             note_list_eligibility(&session);
             assert_eq!(take_cross_org_notice().as_deref(), (expected == "yes").then_some(CROSS_ORG_NOTICE_TEXT));
             return;
         }

         // Isolate the credential store, environment and process-wide notice.
         let home = std::env::temp_dir().join(format!("connector-test-{}", uuid::Uuid::new_v4()));
         std::fs::create_dir(&home).unwrap();
         for (org, source, token, expected) in [
             ("a", "CLAUDE_CODE_OAUTH_TOKEN", "saved-a", "no"),
             ("a", "CLAUDE_CODE_OAUTH_TOKEN", "other-a", "no"),
             ("b", "CLAUDE_CODE_OAUTH_TOKEN", "other-a", "no"),
             ("a", "ANTHROPIC_API_KEY", "key", "yes"),
             ("b", "ANTHROPIC_AUTH_TOKEN", "bearer", "yes"),
         ] {
             std::fs::write(home.join(".claude.json"), json!({"oauthAccount":{"organizationUuid":org}}).to_string()).unwrap();
             let status = std::process::Command::new(std::env::current_exe().unwrap())
                 .args(["--exact", "startup_fetch::tests::connector_notice_checks_auth_source_not_organization"])
                 .current_dir(&home).env_clear().env("HOME", &home).env("CLAUDE_CONFIG_DIR", &home)
                 .env(source, token).env("__TEST_CONNECTOR_NOTICE", expected)
                 .status().unwrap();
             assert!(status.success(), "{source}: {org} / {token}");
         }
         std::fs::remove_dir_all(home).unwrap();
     }

     #[test]
     fn connectors_dedupe_and_number_collisions() {
        let body = json!({"data": [
            {"id": "a", "display_name": "Linear", "url": "https://mcp.linear.app/mcp"},
            {"id": "b", "display_name": "Linear", "url": "https://mcp.linear.app/mcp/"},
            {"id": "c", "display_name": "Linear", "url": "https://other.example/mcp"},
            {"id": "d", "display_name": "Linear", "url": "https://mcp.linear.app/mcp", "additional_install": true, "created_at": "2026-01-02T00:00:00Z"},
        ]});
        let names: Vec<String> = connectors_from_list(&body).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["claude.ai Linear", "claude.ai Linear (2)", "claude.ai Linear (3)"]);
    }

    #[test]
    fn connector_limit_rows_keep_every_row_at_its_address() {
        let body = json!({"data": [
            {"id": "mcprs_a", "url": "https://mcp.linear.app/mcp/", "default_max_permission": "ask"},
            {"id": "b", "url": "https://mcp.linear.app/mcp", "additional_install": true, "blocked_by_organization": true},
            {"url": "https://other.example/mcp"},
        ]});
        let rows = connector_limit_rows(&body);
        let seen: Vec<_> = rows.iter().map(|row| (row.id.as_deref(), row.url.as_deref(), row.limit)).collect();
        assert_eq!(seen, [
            (Some("mcpsrv_a"), Some("https://mcp.linear.app/mcp"), Some("ask")),
            (Some("b"), Some("https://mcp.linear.app/mcp"), Some("blocked")),
            (None, Some("https://other.example/mcp"), None),
        ]);
    }

    #[test]
    fn connector_index_files_dropped_rows_under_the_kept_connector() {
        let body = json!({"data": [
            {"id": "mcpsrv_a", "display_name": "Linear", "url": "https://mcp.linear.app/mcp"},
            {"id": "mcprs_b", "display_name": "Linear B", "url": "https://mcp.linear.app/mcp/"},
            {"id": "mcpsrv_d", "display_name": "Linear", "url": "https://mcp.linear.app/mcp", "additional_install": true},
        ]});
        let index = connector_id_index(&body, &connectors_from_list(&body));
        let name = |id: &str| index.get(id).map(|(name, _)| name.as_str());
        assert_eq!(name("mcpsrv_a"), Some("claude.ai Linear"));
        assert_eq!(name("mcpsrv_b"), Some("claude.ai Linear"));
        assert_eq!(name("mcpsrv_d"), Some("claude.ai Linear (2)"));
    }

    #[test]
    fn changelog_coverage_reads_headings() {
        assert!(changelog_covers("# Changelog\n\n## 2.1.309\n\n- x\n", "2.1.309"));
        assert!(!changelog_covers("# Changelog\n\n## 2.1.308\n\n- x\n", "2.1.309"));
    }
}
