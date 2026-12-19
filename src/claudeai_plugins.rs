use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::config;

pub(crate) const DIRECTORY: &str = "anthropic-plugin-directory";
pub(crate) const DIRECTORY_TITLE: &str = "Anthropic Directory";
const PREFIX: &str = "claudeai-";
const SYNC_FLAG: &str = "tengu_claudeai_plugins_sync_enabled";
const NAME_MAX: usize = 128;
const CATALOG_PAGE: usize = 500;
const CATALOG_PAGES: usize = 4;
const LIST_LIMIT: usize = 4 * 1024 * 1024;
const LIST_TIMEOUT: Duration = Duration::from_secs(10);
const RECENT_MS: i64 = 30_000;
const CATALOG_RECENT_MS: i64 = 60_000;
const GONE_RECHECK_MS: i64 = 604_800_000;
const LIST_PARSER: u64 = 1002;
const CATALOG_PARSER: u64 = 2;
const ARCHIVE_LIMIT: usize = 128 * 1024 * 1024;
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(60);

const DIRECTORY_PATH: &str = "/api/directory/plugins";
const DIRECTORY_PAGE: usize = 500;
const DIRECTORY_REQUESTS_PER_PAGE: usize = 3;
const DIRECTORY_PAGES: usize = 40;
const DIRECTORY_TIMEOUT: Duration = Duration::from_millis(8000);
const DIRECTORY_LIMIT: usize = 8 * 1024 * 1024;
const DIRECTORY_CACHE: &str = "plugin-directory-cache-v2.json";
const DIRECTORY_LEGACY_CACHE: &str = "plugin-directory-cache.json";
const DIRECTORY_CACHE_LIMIT: u64 = 16 * 1024 * 1024;
const DIRECTORY_CHOICE: &str = "plugin-directory-marketplace.json";
const DIRECTORY_STALE_EMPTY_MS: i64 = 604_800_000;
const DIRECTORY_NAME_KEEP_MS: i64 = 7_776_000_000;
const SURFACE: &str = "claude_code";

static UUID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$").expect("valid regex"));
static TAGGED_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{1,128}$").expect("valid regex"));
static CONTROL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{Cc}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]").expect("valid regex"));
static REPO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").expect("valid regex"));
static REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\w[\w./-]{0,127}$").expect("valid regex"));
static GIT_URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:https?://|[\w-]{1,64}@[\w.-]+:)[\w.~:/%+-]+$").expect("valid regex"));
static PLUGIN_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][-A-Za-z0-9._]*$").expect("valid regex"));
static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$").expect("valid regex"));
static CURSOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{1,512}$").expect("valid regex"));
static COMMIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{40}$").expect("valid regex"));
static LISTING_URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^https://[A-Za-z0-9._][A-Za-z0-9._-]*/[^\s\\?#%]+$").expect("valid regex"));

fn plugins_dir() -> PathBuf {
    crate::plugin_market::plugins_dir()
}

use crate::util::now_ms_i64 as now_ms;

fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn parse_ms(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text).ok().map(|stamp| stamp.timestamp_millis())
}

fn env_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| !value.is_empty())
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

fn fold(name: &str) -> String {
    let visible: String = name.chars().filter(|c| !matches!(*c as u32, 0x200c..=0x200f | 0x202a..=0x202e | 0x206a..=0x206f | 0xfeff)).collect();
    visible.to_uppercase().to_lowercase().trim_end_matches(['.', ' ']).to_string()
}

fn name_key(name: &str) -> String {
    fold(&crate::unicode_norm::nfc(name))
}

fn dashed(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c.to_ascii_lowercase());
        } else {
            for _ in 0..c.len_utf16() {
                out.push('-');
            }
        }
    }
    out
}

pub(crate) fn uri_component(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn form_component(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"*-._".contains(&byte) {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

use crate::util::plural_s as plural;

fn short_text(value: Option<&Value>, max: usize) -> Option<String> {
    let text = value?.as_str()?;
    (utf16_len(text) <= max && !CONTROL.is_match(text)).then(|| text.to_string())
}

fn read_capped(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    std::fs::read(path).ok()
}

fn read_json(path: &Path, limit: u64) -> Option<Value> {
    serde_json::from_slice(&read_capped(path, limit)?).ok()
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    use crate::platform::OpenOptionsExt;
    let parent = path.parent().ok_or_else(|| std::io::Error::other("no parent folder"))?;
    std::fs::create_dir_all(parent)?;
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let temp = parent.join(format!(".{name}.tmp.{}.{}", std::process::id(), now_ms()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    if let Some(mode) = mode {
        options.mode(mode);
    }
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    let renamed = written.and_then(|()| std::fs::rename(&temp, path));
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    renamed
}

fn pretty(value: &Value) -> Vec<u8> {
    serde_json::to_string_pretty(value).unwrap_or_default().into_bytes()
}

struct Reply {
    status: u16,
    body: Vec<u8>,
    etag: Option<String>,
}

enum Failure {
    Timeout,
    Network,
    TooLarge,
}

impl Failure {
    fn code(&self) -> &'static str {
        match self {
            Failure::Timeout => "timeout",
            Failure::Network => "network",
            Failure::TooLarge => "too_large",
        }
    }
}

fn base_url() -> String {
    crate::oauth::endpoints().map(|endpoints| endpoints.base_api_url).unwrap_or_else(|_| "https://api.anthropic.com".to_string())
}

fn plain_headers() -> Vec<(&'static str, String)> {
    vec![
        ("accept", "application/json, text/plain, */*".into()),
        ("user-agent", config::user_agent()),
        ("accept-encoding", "gzip, compress, deflate, br".into()),
    ]
}

fn org_headers(identity: &Identity) -> Vec<(&'static str, String)> {
    vec![
        ("accept", "application/json, text/plain, */*".into()),
        ("content-type", "application/json".into()),
        ("user-agent", config::user_agent()),
        ("authorization", format!("Bearer {}", identity.token)),
        ("anthropic-version", "2023-06-01".into()),
        ("anthropic-client-platform", "claude_code_cli".into()),
        ("x-organization-uuid", identity.org.clone()),
        ("accept-encoding", "gzip, compress, deflate, br".into()),
    ]
}

fn get(path: &str, headers: Vec<(&'static str, String)>, timeout: Duration, limit: usize) -> Result<Reply, Failure> {
    let url = format!("{}{path}", base_url());
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| Failure::Network)?;
        runtime.block_on(async move {
            let client = crate::bridge::proxy::configure_for(crate::onboarding::provider::extra_roots(reqwest::Client::builder()), "tengu_smooth_avalanche")
                .timeout(timeout)
                .build()
                .map_err(|_| Failure::Network)?;
            let mut request = client.get(&url);
            for (name, value) in &headers {
                request = request.header(*name, value.as_str());
            }
            let classify = |error: reqwest::Error| if error.is_timeout() { Failure::Timeout } else { Failure::Network };
            let mut response = request.send().await.map_err(classify)?;
            let status = response.status().as_u16();
            let etag = response.headers().get(reqwest::header::ETAG).and_then(|value| value.to_str().ok()).map(str::to_string);
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(classify)? {
                if body.len() + chunk.len() > limit {
                    return Err(Failure::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Reply { status, body, etag })
        })
    })
    .join()
    .unwrap_or(Err(Failure::Network))
}

struct Identity {
    org: String,
    bucket: String,
    token: String,
}

fn uuid(text: &str) -> Option<String> {
    UUID.is_match(text).then(|| text.to_lowercase())
}

fn identity() -> Option<Identity> {
    let account = config::global_oauth_account();
    let field = |key: &str| account.as_ref().and_then(|account| account.get(key)).and_then(Value::as_str).map(str::to_string);
    let org = std::env::var("CLAUDE_CODE_ORGANIZATION_UUID").ok().filter(|org| !org.is_empty()).or_else(|| field("organizationUuid"))?;
    let org = uuid(&org)?;
    let account = uuid(&field("accountUuid")?)?;
    let token = crate::cloud::claude_ai_token()?;
    Some(Identity { bucket: format!("{org}_{account}"), org, token })
}

fn lacks_plugins_scope() -> bool {
    if env_set("CLAUDE_CODE_OAUTH_TOKEN") {
        return false;
    }
    crate::oauth::load().is_some_and(|stored| {
        !stored.scopes.iter().any(|scope| scope == "user:plugins")
            && stored.refresh_token.as_deref().is_some_and(|token| !token.is_empty())
            && stored.client_id.is_none()
    })
}

pub(crate) fn claude_ai_sign_in() -> bool {
    if config::bare_session() || crate::tips::provider() != "firstParty" {
        return false;
    }
    if ["ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR"].iter().any(|name| env_set(name)) {
        return false;
    }
    if config::setting_by_source("apiKeyHelper").iter().any(|(_, helper)| helper.as_str().is_some_and(|helper| !helper.is_empty())) {
        return false;
    }
    crate::oauth::load().is_some_and(|stored| stored.scopes.iter().any(|scope| scope == "user:inference") && !stored.access_token.is_empty())
}

fn sync_off() -> bool {
    let switched_off = config::settings_sources().iter().any(|(_, settings)| settings.get("syncClaudeAiPlugins") == Some(&Value::Bool(false)));
    let denied = matches!(
        crate::policy_limits::deny_kind("allow_account_plugins_sync"),
        Some(crate::policy_limits::DenyKind::OrgDenied | crate::policy_limits::DenyKind::Latched)
    );
    let project_file = crate::plugin_market::cwd().join(".claude").join("settings.json");
    let unparsed = crate::settings_errors::all().iter().any(|error| {
        error.severity == crate::managed_settings::SettingsSeverity::Fatal && Path::new(&error.file) != project_file
    });
    switched_off || denied || crate::managed_settings::policy_unreadable() || unparsed
}

pub(crate) fn plugins_usable() -> bool {
    config::growthbook_feature(SYNC_FLAG) == Some(Value::Bool(true))
        && claude_ai_sign_in()
        && !(config::safe_mode() || config::bare_session())
        && config::setting_source_enabled("userSettings")
        && !sync_off()
}

pub(crate) fn sync_enabled() -> bool {
    config::growthbook_feature(SYNC_FLAG) == Some(Value::Bool(true))
        && !env_set("CLAUDE_CODE_OAUTH_TOKEN")
        && crate::tools::remote_trigger::claude_ai_subscriber()
        && !config::settings_sources().iter().any(|(_, settings)| settings.get("syncClaudeAiPlugins") == Some(&Value::Bool(false)))
}

fn synced_dir() -> PathBuf {
    plugins_dir().join("synced")
}

fn bucket_root(bucket: &str) -> PathBuf {
    synced_dir().join(bucket)
}

fn bucket_marker(bucket: &str) -> PathBuf {
    synced_dir().join(format!(".bucket-{bucket}"))
}

fn bucket_ready(bucket: &str) -> bool {
    std::fs::symlink_metadata(bucket_root(bucket)).is_ok_and(|meta| meta.is_dir())
        && std::fs::symlink_metadata(bucket_marker(bucket)).is_ok_and(|meta| meta.is_file())
}

fn ensure_bucket(bucket: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(bucket_root(bucket))?;
    match std::fs::OpenOptions::new().write(true).create_new(true).open(bucket_marker(bucket)) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

const LIST_FILE: &str = ".marketplaces.json";

fn valid_marketplace_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(char::is_whitespace)
}

fn parse_list_row(row: &Value) -> Option<Value> {
    let object = row.as_object()?;
    let name = object.get("name")?.as_str()?;
    if name.is_empty() || utf16_len(name) > NAME_MAX || CONTROL.is_match(name) {
        return None;
    }
    let source = object.get("source")?.as_object()?;
    let text = |key: &str| source.get(key).and_then(Value::as_str);
    let reference = match source.get("ref") {
        None => None,
        Some(Value::String(reference)) if REF.is_match(reference) => Some(reference.clone()),
        Some(_) => return None,
    };
    let source = match text("source")? {
        "github" => {
            let repo = text("repo").filter(|repo| utf16_len(repo) <= NAME_MAX && REPO.is_match(repo))?;
            let mut out = json!({"source": "github", "repo": repo});
            if let Some(reference) = reference { out["ref"] = json!(reference); }
            out
        }
        "git" => {
            let url = text("url").filter(|url| utf16_len(url) <= 2048 && GIT_URL.is_match(url))?;
            let mut out = json!({"source": "git", "url": url});
            if let Some(reference) = reference { out["ref"] = json!(reference); }
            out
        }
        "claudeai" => json!({"source": "claudeai"}),
        _ => return None,
    };
    let id = object.get("id").and_then(Value::as_str).filter(|id| TAGGED_ID.is_match(id));
    let hosted = source["source"] == "claudeai";
    if hosted && id.is_none() || !hosted && !valid_marketplace_name(name) {
        return None;
    }
    let mut out = Map::new();
    out.insert("name".into(), json!(name));
    if let Some(display) = short_text(object.get("display_name"), NAME_MAX) {
        out.insert("display_name".into(), json!(display));
    }
    if let Some(scope) = object.get("scope").and_then(Value::as_str).filter(|scope| matches!(*scope, "org" | "default" | "account")) {
        out.insert("scope".into(), json!(scope));
    }
    out.insert("source".into(), source);
    if let Some(id) = id {
        out.insert("id".into(), json!(id));
    }
    out.insert("updated_at".into(), json!(object.get("updated_at").and_then(Value::as_str).unwrap_or("")));
    Some(Value::Object(out))
}

fn parse_list_rows(rows: &[Value]) -> Vec<Value> {
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    rows.iter().filter_map(parse_list_row).filter(|row| match row.get("id").and_then(Value::as_str).filter(|_| row["source"]["source"] == "claudeai") {
        Some(id) => ids.insert(id.to_string()),
        None => names.insert(name_key(row["name"].as_str().unwrap_or(""))),
    }).collect()
}

fn hosted_slug(name: &str) -> Option<String> {
    static RUNS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9_-]+").expect("valid regex"));
    static DASHES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-{2,}").expect("valid regex"));
    let bare: String = crate::unicode_norm::nfkc(name).chars().filter(|c| !matches!(*c as u32, 0x300..=0x36f | 0x1ab0..=0x1aff | 0x1dc0..=0x1dff | 0x20d0..=0x20ff | 0xfe20..=0xfe2f)).collect();
    let lowered = bare.to_lowercase();
    let replaced = RUNS.replace_all(&lowered, "-");
    let slug = clip(&DASHES.replace_all(&replaced, "-"));
    if slug.is_empty() || !valid_marketplace_name(&slug) {
        return None;
    }
    let name = format!("{PREFIX}{slug}");
    valid_marketplace_name(&name).then_some(name)
}

fn clip(text: &str) -> String {
    text.chars().take(NAME_MAX - PREFIX.len()).collect::<String>().trim_matches('-').to_string()
}

fn hosted_names(rows: &[(String, String)]) -> HashMap<String, String> {
    let mut groups: IndexMap<String, Vec<&str>> = IndexMap::new();
    for (id, name) in rows {
        if let Some(slug) = hosted_slug(name) {
            groups.entry(slug).or_default().push(id);
        }
    }
    let mut chosen = HashMap::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for (slug, ids) in &groups {
        for id in ids {
            let mut name = Some(slug.clone());
            if ids.len() > 1 {
                let alnum: Vec<char> = id.chars().filter(char::is_ascii_alphanumeric).collect();
                let tail: String = alnum[alnum.len().saturating_sub(6)..].iter().collect::<String>().to_lowercase();
                let suffix = format!("-{tail}");
                let head: String = slug.chars().take(NAME_MAX.saturating_sub(suffix.len())).collect();
                let candidate = format!("{}{suffix}", clip(&head));
                name = (!tail.is_empty() && valid_marketplace_name(&candidate)).then_some(candidate);
            }
            if let Some(name) = name {
                *counts.entry(name.clone()).or_default() += 1;
                chosen.insert(id.to_string(), name);
            }
        }
    }
    chosen.into_iter().filter(|(_, name)| counts.get(name) == Some(&1)).collect()
}

pub(crate) struct Hosted {
    pub(crate) name: String,
    pub(crate) display_name: String,
    marketplace_id: String,
    pub(crate) scope: Option<String>,
}

pub(crate) struct Available {
    pub(crate) name: String,
    pub(crate) source: Value,
    pub(crate) scope: Option<String>,
}

pub(crate) struct HostedList {
    pub(crate) available: Vec<Available>,
    pub(crate) hosted: Vec<Hosted>,
    pub(crate) browse_only: Vec<String>,
}

pub(crate) fn hosted_list() -> Option<HostedList> {
    if !sync_enabled() {
        return None;
    }
    let identity = identity()?;
    if !bucket_ready(&identity.bucket) {
        return None;
    }
    let saved = read_json(&bucket_root(&identity.bucket).join(LIST_FILE), LIST_LIMIT as u64)?;
    let rows = parse_list_rows(saved.get("rows").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]));
    let ids: Vec<(String, String)> = rows.iter().filter(|row| row["source"]["source"] == "claudeai")
        .filter_map(|row| Some((row.get("id")?.as_str()?.to_string(), row["name"].as_str()?.to_string()))).collect();
    let names = hosted_names(&ids);
    let mut list = HostedList { available: Vec::new(), hosted: Vec::new(), browse_only: Vec::new() };
    for row in &rows {
        let name = row["name"].as_str().unwrap_or("").to_string();
        let display = row.get("display_name").and_then(Value::as_str).unwrap_or(&name).to_string();
        let scope = row.get("scope").and_then(Value::as_str).map(str::to_string);
        if row["source"]["source"] == "claudeai" {
            let id = row["id"].as_str().unwrap_or("").to_string();
            match names.get(&id) {
                Some(added) => list.hosted.push(Hosted { name: added.clone(), display_name: display, marketplace_id: id, scope }),
                None => list.browse_only.push(display),
            }
        } else if row["source"]["source"] != "git" || crate::plugin_market::checked_git_url(row["source"]["url"].as_str().unwrap_or("")).is_ok() {
            list.available.push(Available { name, source: row["source"].clone(), scope });
        }
    }
    Some(list)
}

pub(crate) fn not_added(list: HostedList, known: &Map<String, Value>) -> HostedList {
    let names: HashSet<String> = known.keys().map(|name| name_key(name)).collect();
    let ids: HashSet<&str> = known.values().filter_map(|entry| {
        let source = entry.get("source")?;
        (source.get("source")? == "claudeai").then(|| source.get("marketplaceId")?.as_str())?
    }).collect();
    HostedList {
        available: list.available.into_iter().filter(|row| !names.contains(&name_key(&row.name))).collect(),
        hosted: list.hosted.into_iter().filter(|row| !names.contains(&name_key(&row.name)) && !ids.contains(row.marketplace_id.as_str())).collect(),
        browse_only: list.browse_only,
    }
}

enum Lookup<'a> {
    Found(&'a Hosted),
    Ambiguous(Vec<String>),
    Missing,
}

fn lookup<'a>(hosted: &'a [Hosted], name: &str) -> Lookup<'a> {
    let key = name_key(name);
    if let Some(found) = hosted.iter().find(|row| name_key(&row.name) == key) {
        return Lookup::Found(found);
    }
    let shown: Vec<&Hosted> = hosted.iter().filter(|row| name_key(&row.display_name) == key).collect();
    match shown.as_slice() {
        [] => Lookup::Missing,
        [one] => Lookup::Found(*one),
        many => Lookup::Ambiguous(many.iter().map(|row| row.name.clone()).collect()),
    }
}

pub(crate) fn scope_label(scope: Option<&str>) -> &'static str {
    match scope {
        Some("org") => "org library",
        Some("account") => "your uploads",
        _ => "claude.ai",
    }
}

fn quoted(name: &str) -> String {
    let plain: String = name.chars().map(|c| if matches!(c, '"' | '\'' | '\u{ab}' | '\u{bb}' | '\u{2018}'..='\u{201f}' | '\u{2039}' | '\u{203a}' | '\u{2033}' | '\u{2036}' | '\u{2057}' | '\u{2e42}' | '\u{300c}'..='\u{300f}' | '\u{301d}'..='\u{301f}' | '\u{fe41}'..='\u{fe44}' | '\u{ff02}' | '\u{ff07}' | '\u{ff62}' | '\u{ff63}' | '\u{2ba}' | '\u{2dd}' | '\u{2ee}' | '\u{5f4}' | '\u{275b}'..='\u{275e}') { '\'' } else { c }).collect();
    format!("\"{plain}\"")
}

pub(crate) fn hosted_title(name: &str, display: &str) -> String {
    if display == name { name.to_string() } else { format!("{name} (listed as {})", quoted(display)) }
}

pub(crate) fn browse_title(display: &str) -> String {
    format!("(no CLI name) \u{b7} listed as {}", quoted(display))
}

pub(crate) fn suggested_source(source: &Value) -> String {
    let reference = source.get("ref").and_then(Value::as_str);
    if source["source"] == "github" {
        format!("{}{}", source["repo"].as_str().unwrap_or(""), reference.map(|r| format!("@{r}")).unwrap_or_default())
    } else {
        format!("{}{}", source["url"].as_str().unwrap_or(""), reference.map(|r| format!("#{r}")).unwrap_or_default())
    }
}

fn registry_path() -> PathBuf {
    plugins_dir().join("known_marketplaces_claudeai.json")
}

fn parse_registry_entry(entry: &Value) -> Option<Value> {
    let object = entry.as_object()?;
    let source = object.get("source")?.as_object()?;
    if source.get("source")? != "claudeai" {
        return None;
    }
    let id = source.get("marketplaceId")?.as_str().filter(|id| TAGGED_ID.is_match(id))?;
    let org = source.get("organizationUuid")?.as_str().filter(|org| UUID.is_match(org))?;
    let scope_of = |value: Option<&Value>| value.and_then(Value::as_str).filter(|scope| matches!(*scope, "org" | "default" | "account")).map(str::to_string);
    let mut normalized_source = json!({"source": "claudeai", "marketplaceId": id, "organizationUuid": org});
    if let Some(scope) = scope_of(source.get("scope")) {
        normalized_source["scope"] = json!(scope);
    }
    let mut out = Map::new();
    out.insert("source".into(), normalized_source);
    if let Some(display) = short_text(object.get("displayName"), NAME_MAX) {
        out.insert("displayName".into(), json!(display));
    }
    if let Some(scope) = scope_of(object.get("scope")) {
        out.insert("scope".into(), json!(scope));
    }
    let updated = object.get("lastUpdated").and_then(Value::as_str).filter(|stamp| utf16_len(stamp) <= 64).unwrap_or("");
    out.insert("lastUpdated".into(), json!(updated));
    if let Some(auto) = object.get("autoUpdate").and_then(Value::as_bool) {
        out.insert("autoUpdate".into(), json!(auto));
    }
    Some(Value::Object(out))
}

fn registry_key(name: &str) -> bool {
    name.starts_with(PREFIX) && valid_marketplace_name(name)
}

fn load_registry() -> Result<Map<String, Value>, String> {
    let bytes = match std::fs::read(registry_path()) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(error) => return Err(error.to_string()),
    };
    let Ok(Value::Object(entries)) = serde_json::from_slice::<Value>(&bytes) else {
        return Err("claude.ai marketplace registry is not a JSON object".into());
    };
    Ok(entries.iter().filter(|(name, _)| registry_key(name)).filter_map(|(name, entry)| Some((name.clone(), parse_registry_entry(entry)?))).collect())
}

pub(crate) fn registry() -> Map<String, Value> {
    load_registry().unwrap_or_default()
}

fn edit_registry(change: impl FnOnce(Map<String, Value>) -> Result<Option<Map<String, Value>>, String>) -> Result<(), String> {
    let current = load_registry()?;
    if let Some(next) = change(current)? {
        write_atomic(&registry_path(), &pretty(&Value::Object(next)), None).map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(crate) fn set_registry_auto_update(name: &str, on: bool) -> Result<(), String> {
    edit_registry(|mut entries| {
        let Some(entry) = entries.get_mut(name).and_then(Value::as_object_mut) else { return Ok(None) };
        entry.insert("autoUpdate".into(), json!(on));
        Ok(Some(entries))
    })
}

fn as_known(name: &str, entry: &Value) -> Value {
    let mut out = json!({
        "source": entry["source"].clone(),
        "installLocation": plugins_dir().join("marketplaces").join(name).display().to_string(),
        "lastUpdated": entry["lastUpdated"].clone(),
    });
    if let Some(auto) = entry.get("autoUpdate") {
        out["autoUpdate"] = auto.clone();
    }
    out
}

pub(crate) fn with_hosted(mut known: Map<String, Value>) -> Map<String, Value> {
    for (name, entry) in registry() {
        if !known.contains_key(&name) {
            let value = as_known(&name, &entry);
            known.insert(name, value);
        }
    }
    if directory_state() == DirectoryState::On && !known.contains_key(DIRECTORY) {
        known.insert(DIRECTORY.into(), directory_entry());
    }
    known
}

pub(crate) fn is_hosted(entry: &Value) -> bool {
    entry.pointer("/source/source").and_then(Value::as_str) == Some("claudeai")
}

pub(crate) fn is_directory(entry: &Value) -> bool {
    entry.pointer("/source/source").and_then(Value::as_str) == Some("pluginDirectory")
}

pub(crate) fn source_label(name: &str) -> String {
    let registry = registry();
    let entry = registry.get(name);
    let scope = entry.and_then(|entry| entry.get("scope")).and_then(Value::as_str);
    let label = if matches!(scope, Some("org" | "account")) { format!("claude.ai ({})", scope_label(scope)) } else { "claude.ai".to_string() };
    match entry.and_then(|entry| entry.get("displayName")).and_then(Value::as_str) {
        Some(display) => format!("{label} \u{b7} listed as {}", quoted(display)),
        None => label,
    }
}

pub(crate) fn registry_scope(name: &str) -> Option<String> {
    registry().get(name)?.get("scope")?.as_str().map(str::to_string)
}

pub(crate) fn is_hosted_market(name: &str) -> bool {
    name == DIRECTORY || registry().contains_key(name)
}

const BINDINGS: &str = "plugin-directory-bindings.json";
const BINDINGS_LIMIT: u64 = 1_048_576;

pub(crate) fn bind_directory_install(id: &str, repository_key: &str) {
    if !directory_built_in() || id.len() > 1024 || repository_key.is_empty() {
        return;
    }
    let path = plugins_dir().join(BINDINGS);
    let mut bindings = Map::new();
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return,
        Ok(_) => {
            let Some(saved) = read_json(&path, BINDINGS_LIMIT) else { return };
            let Some(kept) = saved.get("bindings").and_then(Value::as_object).filter(|_| saved.get("schemaVersion") == Some(&json!(1))) else { return };
            for (key, entry) in kept {
                let repository = entry.get("repositoryKey").and_then(Value::as_str).filter(|key| !key.is_empty() && utf16_len(key) <= 4096);
                if let Some(repository) = repository.filter(|_| key.len() <= 1024) {
                    bindings.insert(key.clone(), json!({"repositoryKey": repository}));
                }
            }
        }
    }
    let directory_id = |key: &str| key.split('@').nth(1) == Some(DIRECTORY) && key.matches('@').count() == 1;
    if bindings.keys().any(|key| directory_id(key) && dashed(key) == dashed(id)) {
        return;
    }
    bindings.insert(id.to_string(), json!({"repositoryKey": repository_key}));
    let text = json!({"schemaVersion": 1, "bindings": bindings}).to_string();
    if text.len() as u64 <= BINDINGS_LIMIT {
        let _ = write_atomic(&path, text.as_bytes(), Some(0o600));
    }
}

#[derive(Clone)]
pub(crate) enum Status {
    Fresh { truncated: bool },
    Cached { truncated: bool },
    Offline { fetched_at: String },
    Gone { code: String },
    IdentityMismatch,
    Inert,
    NoIdentity,
    Empty,
    Failed,
}

impl Status {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Status::Fresh { .. } => "fresh",
            Status::Cached { .. } => "cached",
            Status::Offline { .. } => "offline",
            Status::Gone { .. } => "gone",
            Status::IdentityMismatch => "identity_mismatch",
            Status::Inert => "inert",
            Status::NoIdentity => "no_identity",
            Status::Empty => "empty",
            Status::Failed => "failed",
        }
    }

    pub(crate) fn note(&self) -> Option<String> {
        Some(match self {
            Status::Fresh { truncated } | Status::Cached { truncated } => {
                return truncated.then(|| format!("showing the first {} plugins", CATALOG_PAGE * CATALOG_PAGES));
            }
            Status::Offline { fetched_at } => {
                let day = parse_ms(fetched_at)
                    .and_then(chrono::DateTime::from_timestamp_millis)
                    .map(|stamp| stamp.with_timezone(&chrono::Local).format("%-m/%-d/%Y").to_string())
                    .unwrap_or_else(|| "earlier".into());
                format!("offline (cached {day})")
            }
            Status::Gone { .. } => "no longer available on claude.ai".into(),
            Status::IdentityMismatch => "unavailable (different claude.ai organization)".into(),
            Status::Inert => "requires claude.ai sign-in and plugin sync".into(),
            Status::NoIdentity => "requires claude.ai sign-in".into(),
            Status::Empty => "not loaded yet \u{2014} update the marketplace to fetch its plugins".into(),
            Status::Failed => "could not be loaded from claude.ai".into(),
        })
    }
}

enum Saved {
    Gone { gone_at: String, status: String },
    Rows { etag: Option<String>, rows: Vec<Value>, fetched_at: String, truncated: bool },
}

fn catalog_path(bucket: &str, id: &str) -> PathBuf {
    bucket_root(bucket).join(format!(".marketplace-{id}.json"))
}

fn parse_catalog_row(row: &Value) -> Option<Value> {
    let object = row.as_object()?;
    let id = object.get("id")?.as_str().filter(|id| TAGGED_ID.is_match(id))?;
    let name = object.get("name")?.as_str().filter(|name| utf16_len(name) <= NAME_MAX && PLUGIN_NAME.is_match(name))?;
    let installable = object.get("installable")?.as_bool()?;
    let mut out = Map::new();
    out.insert("id".into(), json!(id));
    out.insert("name".into(), json!(name));
    if let Some(display) = short_text(object.get("display_name"), NAME_MAX) {
        out.insert("display_name".into(), json!(display));
    }
    let description = object.get("description").and_then(Value::as_str).filter(|text| utf16_len(text) <= 4096)
        .map(|text| CONTROL.replace_all(text, " ").chars().take(1024).collect::<String>())
        .unwrap_or_default();
    out.insert("description".into(), json!(description));
    if let Some(version) = object.get("version").and_then(Value::as_str).filter(|version| VERSION.is_match(version)) {
        out.insert("version".into(), json!(version));
    }
    if let Some(authored) = short_text(object.get("authored_version"), NAME_MAX) {
        out.insert("authored_version".into(), json!(authored));
    }
    let updated = object.get("updated_at").and_then(Value::as_str).filter(|stamp| utf16_len(stamp) <= 64).unwrap_or("");
    out.insert("updated_at".into(), json!(updated));
    out.insert("installable".into(), json!(installable));
    Some(Value::Object(out))
}

fn parse_catalog_rows(rows: &[Value]) -> Vec<Value> {
    let mut seen = HashSet::new();
    rows.iter().filter_map(parse_catalog_row).filter(|row| seen.insert(dashed(row["name"].as_str().unwrap_or("")))).collect()
}

fn read_catalog(bucket: &str, id: &str) -> Option<Saved> {
    if !bucket_ready(bucket) {
        return None;
    }
    let saved = read_json(&catalog_path(bucket, id), LIST_LIMIT as u64)?;
    let saved = saved.as_object()?;
    if let Some(gone) = saved.get("gone").and_then(Value::as_object) {
        let gone_at = gone.get("goneAt").and_then(Value::as_str).filter(|stamp| utf16_len(stamp) <= 64);
        let status = gone.get("status").and_then(Value::as_str).filter(|status| matches!(*status, "http_403" | "http_404"));
        if let (Some(gone_at), Some(status)) = (gone_at, status) {
            return Some(Saved::Gone { gone_at: gone_at.into(), status: status.into() });
        }
    }
    let current = saved.get("parserVersion").and_then(Value::as_u64) == Some(CATALOG_PARSER);
    Some(Saved::Rows {
        etag: saved.get("etag").and_then(Value::as_str).filter(|etag| current && !etag.is_empty()).map(str::to_string),
        rows: parse_catalog_rows(saved.get("rows").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])),
        fetched_at: saved.get("fetchedAt").and_then(Value::as_str).filter(|stamp| utf16_len(stamp) <= 64).unwrap_or("").into(),
        truncated: saved.get("truncated").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn write_catalog(bucket: &str, id: &str, saved: &Saved) -> std::io::Result<()> {
    ensure_bucket(bucket)?;
    let value = match saved {
        Saved::Gone { gone_at, status } => json!({"gone": {"goneAt": gone_at, "status": status}, "parserVersion": CATALOG_PARSER}),
        Saved::Rows { etag, rows, fetched_at, truncated } => {
            let mut out = Map::new();
            if let Some(etag) = etag {
                out.insert("etag".into(), json!(etag));
            }
            out.insert("rows".into(), json!(rows));
            out.insert("fetchedAt".into(), json!(fetched_at));
            out.insert("truncated".into(), json!(truncated));
            out.insert("parserVersion".into(), json!(CATALOG_PARSER));
            Value::Object(out)
        }
    };
    write_atomic(&catalog_path(bucket, id), &pretty(&value), None)
}

fn catalog_marketplace(name: &str, rows: &[Value]) -> Value {
    let plugins: Vec<Value> = rows.iter().map(|row| {
        let version = row.get("version").and_then(Value::as_str);
        let installable = row["installable"].as_bool().unwrap_or(false) && version.is_some();
        let mut entry = json!({"name": row["name"], "source": {"source": "claudeai", "pluginId": row["id"], "version": version.unwrap_or(""), "installable": installable}});
        if let Some(version) = version {
            entry["version"] = json!(version);
        }
        if let Some(description) = row.get("description").and_then(Value::as_str).filter(|text| !text.is_empty()) {
            entry["description"] = json!(description);
        }
        entry["strict"] = json!(true);
        entry
    }).collect();
    json!({"name": name, "owner": {"name": "claude.ai"}, "plugins": plugins})
}

pub(crate) struct Catalog {
    pub(crate) marketplace: Option<Value>,
    pub(crate) status: Status,
}

fn catalog_of(name: &str, rows: &[Value], status: Status) -> Catalog {
    let shown = !rows.is_empty() || matches!(status, Status::Fresh { .. } | Status::Cached { .. });
    Catalog { marketplace: shown.then(|| catalog_marketplace(name, rows)), status }
}

#[derive(PartialEq)]
enum Mode {
    CacheOnly,
    Refresh,
}

enum Ready {
    Ready(Identity),
    Not(Status),
}

fn ready(source: &Value) -> Ready {
    if !sync_enabled() {
        return Ready::Not(Status::Inert);
    }
    let Some(identity) = identity() else { return Ready::Not(Status::NoIdentity) };
    if source.get("organizationUuid").and_then(Value::as_str).map(str::to_lowercase).as_deref() != Some(identity.org.as_str()) {
        return Ready::Not(Status::IdentityMismatch);
    }
    Ready::Ready(identity)
}

enum Fetched {
    Ok { rows: Vec<Value>, truncated: bool, etag: Option<String> },
    NotModified,
    Denied(String),
    Unanswered,
}

fn fetch_catalog(identity: &Identity, id: &str, etag: Option<&str>) -> Fetched {
    if lacks_plugins_scope() {
        return Fetched::Unanswered;
    }
    let mut rows = Vec::new();
    let mut cursor: Option<String> = None;
    let mut first_etag = None;
    for page in 0..CATALOG_PAGES {
        let query = match &cursor {
            Some(cursor) => format!("limit={CATALOG_PAGE}&cursor={cursor}"),
            None => format!("limit={CATALOG_PAGE}"),
        };
        let path = format!("/api/oauth/organizations/{}/marketplaces/{}/plugins?{query}", identity.org, uri_component(id));
        let mut headers = org_headers(identity);
        if let (0, Some(etag)) = (page, etag) {
            headers.push(("if-none-match", etag.to_string()));
        }
        let reply = match get(&path, headers, LIST_TIMEOUT, LIST_LIMIT) {
            Ok(reply) => reply,
            Err(_) => return Fetched::Unanswered,
        };
        if reply.status == 304 && page == 0 && etag.is_some() {
            return Fetched::NotModified;
        }
        if matches!(reply.status, 403 | 404) {
            return Fetched::Denied(format!("http_{}", reply.status));
        }
        if !(200..300).contains(&reply.status) {
            return Fetched::Unanswered;
        }
        let Some(body) = serde_json::from_slice::<Value>(&reply.body).ok().filter(|body| body.get("plugins").is_some_and(Value::is_array)) else {
            return Fetched::Unanswered;
        };
        rows.extend(body["plugins"].as_array().into_iter().flatten().cloned());
        let next = body.get("next_cursor").and_then(Value::as_str).filter(|cursor| CURSOR.is_match(cursor)).map(str::to_string);
        if page == 0 {
            first_etag = reply.etag.filter(|etag| !etag.is_empty() && next.is_none());
        }
        cursor = next;
        if cursor.is_none() {
            return Fetched::Ok { rows: parse_catalog_rows(&rows), truncated: false, etag: first_etag };
        }
    }
    Fetched::Ok { rows: parse_catalog_rows(&rows), truncated: true, etag: None }
}

fn catalog(name: &str, source: &Value, mode: Mode, recheck_gone: bool, fresh_within_ms: i64) -> Catalog {
    let Some(id) = source.get("marketplaceId").and_then(Value::as_str).filter(|id| TAGGED_ID.is_match(id)) else {
        return catalog_of(name, &[], Status::Failed);
    };
    let identity = match ready(source) {
        Ready::Ready(identity) => identity,
        Ready::Not(status) => return catalog_of(name, &[], status),
    };
    let saved = read_catalog(&identity.bucket, id);
    let cached = || match &saved {
        None => catalog_of(name, &[], Status::Empty),
        Some(Saved::Gone { status, .. }) => catalog_of(name, &[], Status::Gone { code: status.clone() }),
        Some(Saved::Rows { rows, truncated, .. }) => catalog_of(name, rows, Status::Cached { truncated: *truncated }),
    };
    if mode == Mode::CacheOnly {
        return cached();
    }
    if let Some(saved) = &saved {
        let stamp = match saved {
            Saved::Gone { gone_at, .. } => gone_at,
            Saved::Rows { fetched_at, .. } => fetched_at,
        };
        let age = parse_ms(stamp).map(|at| now_ms() - at);
        if let Some(age) = age.filter(|age| *age >= 0) {
            if fresh_within_ms > 0 && age < fresh_within_ms || matches!(saved, Saved::Gone { .. }) && !recheck_gone && age < GONE_RECHECK_MS {
                return cached();
            }
        }
    }
    let previous = match &saved {
        Some(Saved::Rows { etag, rows, fetched_at, truncated }) => Some((etag.clone(), rows.clone(), fetched_at.clone(), *truncated)),
        _ => None,
    };
    match fetch_catalog(&identity, id, previous.as_ref().and_then(|(etag, ..)| etag.as_deref())) {
        Fetched::Ok { rows, truncated, etag } => {
            let fetched_at = iso(now_ms());
            let _ = write_catalog(&identity.bucket, id, &Saved::Rows { etag, rows: rows.clone(), fetched_at, truncated });
            catalog_of(name, &rows, Status::Fresh { truncated })
        }
        Fetched::NotModified => match previous {
            Some((_, rows, _, truncated)) => catalog_of(name, &rows, Status::Fresh { truncated }),
            None => catalog_of(name, &[], Status::Failed),
        },
        Fetched::Denied(code) => {
            let gone = Saved::Gone { gone_at: iso(now_ms()), status: code.clone() };
            if write_catalog(&identity.bucket, id, &gone).is_err() {
                let _ = std::fs::remove_file(catalog_path(&identity.bucket, id));
            }
            catalog_of(name, &[], Status::Gone { code })
        }
        Fetched::Unanswered => match (&saved, previous) {
            (Some(Saved::Gone { status, .. }), _) => catalog_of(name, &[], Status::Gone { code: status.clone() }),
            (_, Some((_, rows, fetched_at, _))) => catalog_of(name, &rows, Status::Offline { fetched_at }),
            (_, None) => catalog_of(name, &[], Status::Failed),
        },
    }
}

pub(crate) fn saved_catalog(name: &str, source: &Value) -> Catalog {
    catalog(name, source, Mode::CacheOnly, false, 0)
}

pub(crate) fn add(arg: &str, configured: &Map<String, Value>) -> Result<Vec<String>, String> {
    let Some(list) = hosted_list() else {
        return Err("claude.ai marketplaces are not available here \u{2014} sign in to claude.ai (claude /login) with plugin sync on, then run: claude plugin marketplace list".into());
    };
    let row = match lookup(&list.hosted, arg) {
        Lookup::Found(row) => row,
        Lookup::Ambiguous(names) => {
            return Err(format!("claude.ai hosts more than one marketplace called \"{arg}\" for this account \u{2014} add it by its unique name instead: {} (claude plugin marketplace list)", names.join(", ")));
        }
        Lookup::Missing => {
            return Err(format!("claude.ai hosts no marketplace named \"{arg}\" for this account \u{2014} run: claude plugin marketplace list"));
        }
    };
    let name = row.name.clone();
    if !registry_key(&name) {
        return Err(format!("\"{name}\" is not a name a claude.ai-hosted marketplace can be added under"));
    }
    if let Some((added, _)) = registry().iter().find(|(_, entry)| entry["source"]["marketplaceId"] == row.marketplace_id.as_str()) {
        return Err(format!("That claude.ai marketplace is already added as marketplace \"{added}\""));
    }
    let folded = dashed(&fold(&crate::unicode_norm::nfkc(&name)));
    if configured.keys().any(|known| dashed(&fold(&crate::unicode_norm::nfkc(known))) == folded) {
        return Err(format!("A marketplace named \"{name}\" is already configured \u{2014} remove it first: claude plugin marketplace remove {name}"));
    }
    let Some(identity) = identity() else {
        return Err("Sign in to claude.ai to add a marketplace it hosts".into());
    };
    let mut source = json!({"source": "claudeai", "marketplaceId": row.marketplace_id, "organizationUuid": identity.org});
    if let Some(scope) = &row.scope {
        source["scope"] = json!(scope);
    }
    let fetched = catalog(&name, &source, Mode::Refresh, true, 0);
    let marketplace = match (&fetched.status, fetched.marketplace) {
        (Status::Gone { code }, _) => {
            let _ = std::fs::remove_file(catalog_path(&identity.bucket, &row.marketplace_id));
            return Err(format!("Cannot add \"{name}\": it isn't available from claude.ai right now (the catalog endpoint returned {})", code.replacen("http_", "", 1)));
        }
        (status, None) => {
            return Err(format!("Cannot add \"{name}\": {}", status.note().unwrap_or_else(|| "claude.ai did not serve its plugins".into())));
        }
        (_, Some(marketplace)) => marketplace,
    };
    let key = name_key(&name);
    edit_registry(|mut entries| {
        if let Some(added) = entries.iter().find(|(added, entry)| entry["source"]["marketplaceId"] == row.marketplace_id.as_str() || name_key(added) == key).map(|(added, _)| added) {
            return Err(format!("A marketplace named \"{added}\" was added meanwhile \u{2014} run the command again to see it"));
        }
        let mut entry = json!({"source": source});
        if row.display_name != name {
            entry["displayName"] = json!(row.display_name);
        }
        if let Some(scope) = &row.scope {
            entry["scope"] = json!(scope);
        }
        entry["lastUpdated"] = json!(iso(now_ms()));
        entries.insert(name.clone(), entry);
        Ok(Some(entries))
    })?;
    let count = marketplace["plugins"].as_array().map_or(0, Vec::len);
    let note = fetched.status.note().map(|note| format!(" ({note})")).unwrap_or_default();
    Ok(vec![
        format!("\u{2714} Successfully added marketplace: {} \u{2014} hosted on claude.ai, {} \u{2014} {count} {}{note}", hosted_title(&name, &row.display_name), scope_label(row.scope.as_deref()), plural(count, "plugin")),
        format!("  Install its plugins with: claude plugin install <plugin>@{name}"),
    ])
}

pub(crate) fn refresh(name: &str, source: &Value, skip_if_recent: bool) -> Result<(), String> {
    let fetched = catalog(name, source, Mode::Refresh, !skip_if_recent, if skip_if_recent { CATALOG_RECENT_MS } else { 0 });
    if !matches!(fetched.status, Status::Fresh { .. } | Status::Cached { .. }) {
        return Err(format!("Marketplace \"{name}\" was not refreshed: {}", fetched.status.note().unwrap_or_else(|| "claude.ai did not serve its plugins".into())));
    }
    edit_registry(|mut entries| {
        let Some(entry) = entries.get_mut(name) else { return Ok(None) };
        entry["lastUpdated"] = json!(iso(now_ms()));
        Ok(Some(entries))
    })
}

fn recent(stamp: Option<&str>) -> bool {
    stamp.and_then(parse_ms).is_some_and(|at| (0..RECENT_MS).contains(&(now_ms() - at)))
}

pub(crate) fn refresh_before_install(name: &str, entry: &Value) -> Option<Result<(), String>> {
    if crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") {
        return None;
    }
    if is_hosted(entry) {
        if recent(entry.get("lastUpdated").and_then(Value::as_str)) {
            return Some(Ok(()));
        }
        return Some(refresh(name, &entry["source"], true));
    }
    if is_directory(entry) {
        if recent(entry.get("lastUpdated").and_then(Value::as_str)) {
            return Some(Ok(()));
        }
        return Some(refresh_directory());
    }
    None
}

pub(crate) fn forget(name: &str, source: &Value) -> Result<(), String> {
    edit_registry(|mut entries| Ok(entries.shift_remove(name).map(|_| entries)))?;
    if let (Ready::Ready(identity), Some(id)) = (ready(source), source.get("marketplaceId").and_then(Value::as_str).filter(|id| TAGGED_ID.is_match(id))) {
        if bucket_ready(&identity.bucket) {
            let _ = std::fs::remove_file(catalog_path(&identity.bucket, id));
        }
    }
    Ok(())
}

pub(crate) fn fetch_plugin(source: &Value, temp: &Path) -> Result<(PathBuf, String), (String, &'static str)> {
    use sha2::{Digest, Sha256};
    if source.get("installable").and_then(Value::as_bool) != Some(true) {
        return Err(("This plugin is listed on claude.ai but cannot be installed (no published version, or its content scan blocks it).".into(), "not_installable"));
    }
    if lacks_plugins_scope() {
        return Err(("The plugin archive wasn't downloaded: this claude.ai login doesn't have plugin access yet. Access is usually added automatically within a few hours. Try again later.".into(), "no_plugins_scope"));
    }
    let refused = |code: &str| -> (String, &'static str) {
        match code {
            "network" | "timeout" | "empty_body" => ("The plugin archive could not be downloaded from claude.ai. Check your connection, then try again.".into(), "network"),
            "no_auth" | "http_4xx" => ("claude.ai refused the plugin archive download. Sign in again (/login), then try again; if it keeps failing, the plugin may no longer be available to your account.".into(), "http_4xx"),
            "http_5xx" => ("claude.ai could not serve the plugin archive right now (server error). Try again later.".into(), "http_5xx"),
            "too_large" => ("The plugin archive on claude.ai is larger than the download limit. It was not installed.".into(), "too_large"),
            _ => ("claude.ai did not serve an archive for this plugin. It may not be downloadable for your account.".into(), "not_served"),
        }
    };
    let Some(identity) = identity() else { return Err(refused("no_auth")) };
    let plugin = source.get("pluginId").and_then(Value::as_str).unwrap_or("");
    let version = source.get("version").and_then(Value::as_str).filter(|version| !version.is_empty());
    let query = version.map(|version| format!("?version={}", uri_component(version))).unwrap_or_default();
    let path = format!("/api/oauth/organizations/{}/plugins/{}/download{query}", identity.org, uri_component(plugin));
    let attempt = || -> Result<Vec<u8>, String> {
        let reply = get(&path, org_headers(&identity), ARCHIVE_TIMEOUT, ARCHIVE_LIMIT).map_err(|failure| failure.code().to_string())?;
        match reply.status {
            200..=299 if reply.body.is_empty() => Err("empty_body".into()),
            200..=299 if reply.body.starts_with(b"PK") => Ok(reply.body),
            200..=299 => Err("not_served".into()),
            401 | 403 => Err("http_4xx".into()),
            _ => Err("not_served".into()),
        }
    };
    let bytes = match attempt() {
        Ok(bytes) => bytes,
        Err(_) => {
            std::thread::sleep(Duration::from_millis(500));
            attempt().map_err(|code| refused(&code))?
        }
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let tree = temp.join("tree");
    let unsafe_zip = || ("The plugin archive from claude.ai was refused: it is not a safe, well-formed zip.".to_string(), "extract_refused");
    crate::plugin_market::extract_plugin_zip(&bytes, &tree).map_err(|_| unsafe_zip())?;
    if std::fs::symlink_metadata(tree.join(".git")).is_ok() {
        return Err(("The plugin archive from claude.ai was refused: it carries a git repository layout.".into(), "extract_refused"));
    }
    if !crate::plugin_market::plugin_content(&tree) {
        return Err(("The plugin archive from claude.ai has no plugin content at its root. It was not installed.".into(), "no_plugin_content"));
    }
    Ok((tree, digest))
}

pub async fn sync_marketplaces() {
    if !crate::privacy::plugin_sync() {
        return;
    }
    use crate::plugin_market::managed_sync;

    // Publish the running pass before anyone can wait on it. The cloud
    // round registers its plugin directories separately from catalog sync.
    managed_sync::start();
    crate::plugin_market::autoupdate::spawn();
    std::thread::Builder::new().name("claude-test-cleanup".into()).spawn(crate::plugin_market::claude_test_cleanup::run).ok();
    let cloud = tokio::task::spawn_blocking(|| {
        if !sync_enabled() || crate::env_registry::js_truthy("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") {
            return;
        }
        tokio::task::spawn_blocking(refresh_installed_catalogs);
        tokio::task::spawn_blocking(sync_list);
        sync_plugins();
    });
    if crate::env_registry::env_bool("CLAUDE_CODE_WAIT_FOR_MANAGED_PLUGINS") {
        let local = tokio::task::spawn_blocking(|| managed_sync::wait_for_exit(managed_sync::EXIT_WAIT));
        wait_for_managed(local, cloud, managed_sync::EXIT_WAIT).await;
    }
}

async fn wait_for_managed(local: tokio::task::JoinHandle<()>, cloud: tokio::task::JoinHandle<()>, limit: Duration) {
    // Timing out releases startup, not the workers or their exit holds.
    if tokio::time::timeout(limit, async { tokio::join!(local, cloud) }).await.is_err() {
        crate::skills::debug_log_at("WARN", "Waiting for managed plugins: sync_timeout");
    }
}

const LIST_PLUGINS: &str = "plugins/list-plugins?enabled_only=true&compact=true";
const PLUGINS_PAGE: usize = 100;
const DOWNLOAD_CONCURRENCY: usize = 6;
const PLUGINS_PAGES: usize = 20;
const ROUND_MARKER: &str = ".last-complete-round";
const SYNCED_MANIFEST: &str = "manifest.json";
const SIDECAR: &str = ".meta.json";
const STAGING: &str = ".staging";
const GENERATIONS: usize = 16;
const PREFERENCES: [&str; 4] = ["available", "required", "auto_install", "not_available"];

#[derive(Debug, PartialEq)]
enum ListFailure {
    Refused(Option<u16>),
    PageCap,
}

type PageFetch<'a> = &'a dyn Fn(&str) -> Option<(u16, Vec<u8>)>;

fn list_plugins(fetch: PageFetch<'_>, org: &str, required_alone: bool) -> Result<Vec<Value>, ListFailure> {
    let mut rows: Vec<Value> = Vec::new();
    let only = if required_alone { "&installation_preference=required" } else { "" };
    for page in 0..PLUGINS_PAGES {
        let path = format!("/api/oauth/organizations/{org}/{LIST_PLUGINS}{only}&limit={PLUGINS_PAGE}&offset={}", page * PLUGINS_PAGE);
        let (status, body) = fetch(&path).ok_or(ListFailure::Refused(None))?;
        if !(200..300).contains(&status) {
            return Err(ListFailure::Refused(Some(status)));
        }
        let body: Value = serde_json::from_slice(&body).map_err(|_| ListFailure::Refused(None))?;
        let listed = body.get("plugins").and_then(Value::as_array).ok_or(ListFailure::Refused(None))?;
        rows.extend(listed.iter().filter(|row| row.get("enabled") != Some(&Value::Bool(false))).cloned());
        if body.get("has_more") != Some(&Value::Bool(true)) {
            let required = |row: &Value| row.get("installation_preference").and_then(Value::as_str) == Some("required");
            let (first, rest): (Vec<Value>, Vec<Value>) = rows.into_iter().partition(required);
            let rows = first.iter().chain(rest.iter()).filter_map(listed_row);
            return Ok(if required_alone { rows.filter(|row| row_text(row, "installationPreference") == Some("required")).collect() } else { rows.collect() });
        }
    }
    Err(ListFailure::PageCap)
}

fn list_once_more(fetch: PageFetch<'_>, org: &str, required_alone: bool) -> Result<Vec<Value>, ListFailure> {
    match list_plugins(fetch, org, required_alone) {
        Err(ListFailure::Refused(status)) if status != Some(403) => {
            std::thread::sleep(Duration::from_millis(500));
            list_plugins(fetch, org, required_alone)
        }
        other => other,
    }
}

fn list_for_round(fetch: PageFetch<'_>, org: &str) -> Result<(Vec<Value>, bool), ListFailure> {
    match list_once_more(fetch, org, false) {
        Ok(rows) => Ok((rows, false)),
        Err(ListFailure::PageCap) => match list_once_more(fetch, org, true) {
            Ok(required) if !required.is_empty() => Ok((required, true)),
            _ => Err(ListFailure::PageCap),
        },
        Err(failure) => Err(failure),
    }
}

fn listed_row(row: &Value) -> Option<Value> {
    let text = |key: &str| row.get(key).and_then(Value::as_str);
    let mut out = Map::new();
    out.insert("pluginId".into(), json!(text("id")?));
    out.insert("name".into(), json!(text("name")?));
    out.insert("description".into(), json!(text("description").unwrap_or("")));
    out.insert("version".into(), text("version").map_or(Value::Null, |version| json!(version)));
    out.insert("updatedAt".into(), text("updated_at").map_or(Value::Null, |stamp| json!(stamp)));
    if let Some(market) = text("marketplace_name").filter(|market| !market.is_empty()) {
        out.insert("marketplaceName".into(), json!(market));
    }
    if let Some(preference) = text("installation_preference").filter(|preference| PREFERENCES.contains(preference)) {
        out.insert("installationPreference".into(), json!(preference));
    }
    if let Some(presents) = text("presents_as").filter(|presents| !presents.is_empty()) {
        out.insert("presentsAs".into(), json!(presents));
    }
    Some(Value::Object(out))
}

fn manifest_row(row: &Value) -> Option<Value> {
    let object = row.as_object()?;
    let text = |key: &str| object.get(key).and_then(Value::as_str);
    let mut out = Map::new();
    out.insert("pluginId".into(), json!(text("pluginId")?));
    out.insert("name".into(), json!(text("name")?));
    out.insert("description".into(), json!(text("description").unwrap_or("")));
    out.insert("version".into(), text("version").map_or(Value::Null, |version| json!(version)));
    out.insert("updatedAt".into(), text("updatedAt").map_or(Value::Null, |stamp| json!(stamp)));
    if let Some(version) = text("requestedVersion") {
        out.insert("requestedVersion".into(), json!(version));
    }
    if let Some(market) = text("marketplaceName") {
        out.insert("marketplaceName".into(), json!(market));
    }
    if let Some(preference) = text("installationPreference").filter(|preference| PREFERENCES.contains(preference)) {
        out.insert("installationPreference".into(), json!(preference));
    }
    if let Some(presents) = text("presentsAs") {
        out.insert("presentsAs".into(), json!(presents));
    }
    if let Some(generation) = object.get("generation").and_then(Value::as_u64).filter(|generation| *generation >= 2) {
        out.insert("generation".into(), json!(generation));
    }
    Some(Value::Object(out))
}

fn row_text<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row.get(key).and_then(Value::as_str)
}

struct SyncedManifest {
    other: Map<String, Value>,
    last_updated: i64,
    plugins: Vec<Value>,
    stale_dirs: Vec<String>,
}

fn read_synced_manifest(root: &Path) -> Option<SyncedManifest> {
    let saved = read_json(&root.join(SYNCED_MANIFEST), LIST_LIMIT as u64)?;
    let object = saved.as_object()?;
    let strings = |key: &str| object.get(key).and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
    Some(SyncedManifest {
        other: object.iter().filter(|(key, _)| !matches!(key.as_str(), "lastUpdated" | "plugins" | "staleDirs" | "appliedListIds" | "askedListIds")).map(|(key, value)| (key.clone(), value.clone())).collect(),
        last_updated: object.get("lastUpdated").and_then(Value::as_i64).unwrap_or(0),
        plugins: object.get("plugins").and_then(Value::as_array).into_iter().flatten().filter_map(manifest_row).collect(),
        stale_dirs: strings("staleDirs"),
    })
}

fn write_synced_manifest(root: &Path, previous: Option<&SyncedManifest>, last_updated: i64, plugins: &[Value], stale_dirs: &[String]) -> std::io::Result<()> {
    let mut out = previous.map(|manifest| manifest.other.clone()).unwrap_or_default();
    out.insert("lastUpdated".into(), json!(last_updated));
    out.insert("plugins".into(), json!(plugins));
    if !stale_dirs.is_empty() {
        out.insert("staleDirs".into(), json!(stale_dirs));
    }
    write_atomic(&root.join(SYNCED_MANIFEST), &pretty(&Value::Object(out)), None)
}

fn case_fold(name: &str) -> String {
    let visible: String = name.chars().filter(|c| !matches!(*c as u32, 0x200c..=0x200f | 0x202a..=0x202e | 0x206a..=0x206f | 0xfeff)).collect();
    visible.replace('\u{1e9e}', "\u{df}").to_uppercase().to_lowercase()
}

fn synced_dir_for(root: &Path, name: &str, generation: u64) -> Option<PathBuf> {
    static GENERATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"~g(?:[2-9]|[1-9]\d+)$").expect("valid regex"));
    static DEVICE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(?:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?$").expect("valid regex"));
    static BUCKET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}_(?:unbound|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$").expect("valid regex"));
    static SHORT_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"~\d").expect("valid regex"));
    let replaced: String = name.chars().map(|c| if "<>:\"|?*\\/".contains(c) { '_' } else { c }).collect();
    let base = replaced.trim_end_matches(['.', ' ']).to_string();
    let folded = case_fold(&base);
    if base.is_empty() || base.starts_with('.') || base.chars().any(char::is_control) || folded.ends_with(SIDECAR)
        || GENERATION.is_match(&folded) || BUCKET.is_match(&folded) || folded == SYNCED_MANIFEST || folded == STAGING
        || SHORT_NAME.is_match(&folded)
        || DEVICE.is_match(folded.trim_end_matches(' '))
    {
        return None;
    }
    Some(if generation <= 1 { root.join(&base) } else { root.join(format!("{base}~g{generation}")) })
}

fn row_dir(root: &Path, row: &Value) -> Option<PathBuf> {
    synced_dir_for(root, row_text(row, "name")?, row.get("generation").and_then(Value::as_u64).unwrap_or(1))
}

fn dir_name(dir: &Path) -> String {
    dir.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

fn sidecar_path(dir: &Path) -> PathBuf {
    PathBuf::from(format!("{}{SIDECAR}", dir.display()))
}

fn write_sidecars(root: &Path, rows: &[Value]) {
    static PLUGIN_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^plugin_(?:staging_|local_)?[A-Za-z0-9]{1,64}$").expect("valid regex"));
    let mut seen = HashSet::new();
    for row in rows {
        let Some(dir) = row_dir(root, row) else { continue };
        if !seen.insert(case_fold(&dir_name(&dir))) {
            continue;
        }
        let path = sidecar_path(&dir);
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.is_dir() {
                let _ = trash(&path);
            } else if !meta.is_file() {
                let _ = std::fs::remove_file(&path);
            }
        }
        let id = row_text(row, "pluginId").unwrap_or("");
        if !PLUGIN_ID.is_match(id) {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        let mut sidecar = Map::new();
        sidecar.insert("server_plugin_id".into(), json!(id));
        if let Some(market) = row_text(row, "marketplaceName").filter(|market| attribution_name(market)) {
            sidecar.insert("marketplace_name".into(), json!(market));
        }
        if let Some(preference) = row_text(row, "installationPreference") {
            sidecar.insert("installation_preference".into(), json!(preference));
        }
        let text = Value::Object(sidecar).to_string();
        if std::fs::read_to_string(&path).is_ok_and(|saved| saved == text) {
            continue;
        }
        let _ = write_atomic(&path, text.as_bytes(), None);
    }
}

fn attribution_name(name: &str) -> bool {
    let length = name.chars().count();
    (1..=128).contains(&length) && !name.contains('@') && !name.starts_with(char::is_whitespace) && !name.ends_with(char::is_whitespace)
}

fn trash(path: &Path) -> std::io::Result<()> {
    let suffix: String = uuid::Uuid::new_v4().simple().to_string().chars().take(6).collect();
    let holder = plugins_dir().join(".trash").join(format!("{}-{}-{suffix}", now_ms(), std::process::id()));
    std::fs::create_dir_all(&holder)?;
    let moved = std::fs::rename(path, holder.join(path.file_name().unwrap_or_default()));
    if moved.is_err() {
        let _ = std::fs::remove_dir(&holder);
    }
    moved
}

fn unpacked_root(folder: &Path) -> PathBuf {
    let names: Vec<std::fs::DirEntry> = std::fs::read_dir(folder).into_iter().flatten().flatten()
        .filter(|entry| !matches!(entry.file_name().to_str(), Some("__MACOSX" | ".DS_Store")))
        .collect();
    if names.iter().any(|entry| entry.file_name() == ".claude-plugin") {
        return folder.to_path_buf();
    }
    if let [only] = names.as_slice() {
        let wrapper = only.path();
        let entry_name = only.file_name().to_string_lossy().into_owned();
        let component = ["commands", "agents", "skills", "hooks", "output-styles"].contains(&entry_name.as_str());
        if only.file_type().is_ok_and(|kind| kind.is_dir())
            && (wrapper.join(".claude-plugin").exists() || !component && crate::plugin_market::plugin_content(&wrapper))
        {
            return wrapper;
        }
    }
    folder.to_path_buf()
}

fn bare_repository(folder: &Path) -> bool {
    let mut pending = vec![folder.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let entries: Vec<std::fs::DirEntry> = entries.flatten().collect();
        let names: HashSet<String> = entries.iter().map(|entry| entry.file_name().to_string_lossy().to_lowercase()).collect();
        if names.contains("head") && (names.contains("commondir") || names.contains("refs")) {
            return true;
        }
        pending.extend(entries.iter().filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir())).map(std::fs::DirEntry::path));
    }
    false
}

fn download_synced(identity: &Identity, row: &Value) -> Option<Vec<u8>> {
    let id = row_text(row, "pluginId").unwrap_or("");
    let query = row_text(row, "requestedVersion").map(|version| format!("?version={}", uri_component(version))).unwrap_or_default();
    let path = format!("/api/oauth/organizations/{}/plugins/{}/download{query}", identity.org, uri_component(id));
    let attempt = || {
        get(&path, org_headers(identity), ARCHIVE_TIMEOUT, ARCHIVE_LIMIT).ok()
            .filter(|reply| (200..300).contains(&reply.status) && reply.body.starts_with(b"PK"))
            .map(|reply| reply.body)
    };
    attempt().or_else(|| {
        std::thread::sleep(Duration::from_millis(500));
        attempt()
    })
}

fn land(identity: &Identity, root: &Path, row: &Value, previous: Option<&Value>, deferred: bool) -> Option<u64> {
    let target = row_dir(root, &json!({"name": row["name"]}))?;
    let bytes = download_synced(identity, row)?;
    let staging = root.join(STAGING).join(std::process::id().to_string()).join(dir_name(&target));
    let _ = std::fs::remove_dir_all(&staging);
    let unpacked = staging.join(format!("unzip-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]));
    let landed = (|| {
        crate::plugin_market::extract_plugin_zip(&bytes, &unpacked).ok()?;
        let plugin = unpacked_root(&unpacked);
        if bare_repository(&plugin) {
            return None;
        }
        let _ = std::fs::remove_dir_all(plugin.join(".in_use"));
        if deferred {
            // Generations are tried from the first, skipping only the one the
            // previous copy of this plugin holds.
            let held = previous.filter(|prev| prev["name"] == row["name"]).map(|prev| prev.get("generation").and_then(Value::as_u64).unwrap_or(1));
            for generation in (1..=GENERATIONS as u64 + 1).filter(|generation| Some(*generation) != held).take(GENERATIONS) {
                let dir = synced_dir_for(root, row_text(row, "name").unwrap_or(""), generation)?;
                if std::fs::rename(&plugin, &dir).is_ok() {
                    return Some(generation);
                }
            }
            return None;
        }
        if std::fs::rename(&plugin, &target).is_ok() {
            return Some(1);
        }
        let ours = previous.and_then(|prev| row_dir(root, prev)).is_some_and(|dir| case_fold(&dir_name(&dir)) == case_fold(&dir_name(&target)));
        let aside = staging.with_file_name(format!(".replaced-{}-{}", std::process::id(), &uuid::Uuid::new_v4().simple().to_string()[..10]));
        let moved = if ours { std::fs::rename(&target, &aside) } else { trash(&target) };
        moved.ok()?;
        std::fs::rename(&plugin, &target).ok()?;
        let _ = std::fs::remove_dir_all(&aside);
        Some(1)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    landed
}

fn retire(dir: &Path, deferred: bool, stale: &mut Vec<String>) {
    if !std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
        return;
    }
    let name = dir_name(dir);
    if deferred {
        if !stale.contains(&name) {
            stale.push(name);
        }
        return;
    }
    if trash(dir).is_ok() {
        let _ = std::fs::remove_file(sidecar_path(dir));
    } else if !stale.contains(&name) {
        stale.push(name);
    }
}

fn sync_plugins() {
    let Some(identity) = identity() else { return };
    if ensure_bucket(&identity.bucket).is_err() || lacks_plugins_scope() {
        return;
    }
    let root = bucket_root(&identity.bucket);
    let _ = std::fs::remove_dir_all(root.join(STAGING).join(std::process::id().to_string()));
    let fetch = |path: &str| get(path, org_headers(&identity), LIST_TIMEOUT, LIST_LIMIT).ok().map(|reply| (reply.status, reply.body));
    let listed = list_for_round(&fetch, &identity.org);
    let previous = read_synced_manifest(&root);
    let Ok((mut listed, degraded)) = listed else {
        if let Some(manifest) = &previous {
            write_sidecars(&root, &manifest.plugins);
        }
        return;
    };
    let marker = root.join(ROUND_MARKER);
    let _ = std::fs::remove_file(&marker);
    let deferred = synced_lane_opened();
    let prior = previous.as_ref().map(|manifest| manifest.plugins.clone()).unwrap_or_default();
    if degraded {
        let named: HashSet<String> = listed.iter().filter_map(|row| row_text(row, "pluginId")).map(str::to_string).collect();
        listed.extend(prior.iter().filter(|row| !named.contains(row_text(row, "pluginId").unwrap_or("")) && row.get("requestedVersion").is_none()).cloned());
    }
    let by_id: HashMap<&str, &Value> = prior.iter().filter_map(|row| Some((row_text(row, "pluginId")?, row))).collect();
    let listed_ids: HashSet<&str> = listed.iter().filter_map(|row| row_text(row, "pluginId")).collect();
    let mut downloads: Vec<(Value, Option<Value>)> = Vec::new();
    let mut carried: Vec<Value> = Vec::new();
    let mut live = HashSet::new();
    for row in &listed {
        let prev = by_id.get(row_text(row, "pluginId").unwrap_or("")).map(|prev| {
            let mut carry = (*prev).clone();
            for key in ["marketplaceName", "installationPreference"] {
                match row.get(key) {
                    Some(value) => { carry[key] = value.clone(); }
                    None => { carry.as_object_mut().map(|object| object.shift_remove(key)); }
                }
            }
            manifest_row(&carry).unwrap_or(carry)
        });
        let Some(dir) = synced_dir_for(&root, row_text(row, "name").unwrap_or(""), 1) else {
            carried.extend(prev);
            continue;
        };
        if !live.insert(case_fold(&dir_name(&dir))) {
            carried.extend(prev);
            continue;
        }
        match prev {
            Some(prev) if prev["updatedAt"] == row["updatedAt"] && prev["name"] == row["name"] && prev.get("requestedVersion") == row.get("requestedVersion") => {
                let held = row_dir(&root, &prev).filter(|dir| std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()));
                let sidecar_id = held.as_ref().and_then(|dir| read_json(&sidecar_path(dir), 4096)).and_then(|sidecar| sidecar.get("server_plugin_id").and_then(Value::as_str).map(str::to_string));
                if held.is_none() || sidecar_id.is_some_and(|id| Some(id.as_str()) != row_text(&prev, "pluginId")) {
                    downloads.push((row.clone(), Some(prev)));
                } else {
                    carried.push(prev);
                }
            }
            prev => downloads.push((row.clone(), prev)),
        }
    }
    let removed: Vec<Value> = prior.iter().filter(|row| !listed_ids.contains(row_text(row, "pluginId").unwrap_or(""))).cloned().collect();
    let mut stale = previous.as_ref().map(|manifest| manifest.stale_dirs.clone()).unwrap_or_default();
    let current: HashSet<String> = carried.iter().chain(downloads.iter().map(|(row, _)| row)).filter_map(|row| row_dir(&root, row)).map(|dir| case_fold(&dir_name(&dir))).collect();
    let loaded_here = loaded_synced_dirs();
    // An owed removal is retried unless this session loaded the folder; one
    // that names a folder in use again is no longer owed.
    stale.retain(|name| {
        let dir = root.join(name);
        if loaded_here.contains(&dir) {
            return true;
        }
        if current.contains(&case_fold(name)) {
            return false;
        }
        if dir.exists() && trash(&dir).is_err() {
            return true;
        }
        let _ = std::fs::remove_file(sidecar_path(&dir));
        false
    });
    // Up to six plugins land at once; each joins the manifest when it lands,
    // so the manifest lists them in the order they finished.
    let workers = crate::env_registry::env_int("CLAUDE_CODE_SYNC_PLUGINS_DOWNLOAD_CONCURRENCY")
        .and_then(|count| usize::try_from(count).ok()).unwrap_or(DOWNLOAD_CONCURRENCY);
    let finished: std::sync::Mutex<Vec<(usize, Option<u64>)>> = std::sync::Mutex::new(Vec::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers.min(downloads.len()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some((row, prev)) = downloads.get(index) else { break };
                let generation = land(&identity, &root, row, prev.as_ref(), deferred);
                finished.lock().unwrap_or_else(|error| error.into_inner()).push((index, generation));
            });
        }
    });
    let mut failures = 0;
    let mut landed: Vec<Value> = Vec::new();
    let mut kept: Vec<Value> = Vec::new();
    for (index, generation) in finished.into_inner().unwrap_or_else(|error| error.into_inner()) {
        let (row, prev) = &downloads[index];
        match generation {
            Some(generation) => {
                let mut row = manifest_row(row).unwrap_or_else(|| row.clone());
                if generation > 1 {
                    row["generation"] = json!(generation);
                }
                if let (Some(old), Some(new)) = (prev.as_ref().and_then(|prev| row_dir(&root, prev)), row_dir(&root, &row)) {
                    if case_fold(&dir_name(&old)) != case_fold(&dir_name(&new)) {
                        retire(&old, deferred, &mut stale);
                    }
                }
                landed.push(row);
            }
            None => {
                failures += 1;
                kept.extend(prev.clone());
            }
        }
    }
    for row in &removed {
        if let Some(dir) = row_dir(&root, row) {
            retire(&dir, deferred, &mut stale);
        }
    }
    let changed = !downloads.is_empty() || !removed.is_empty();
    let listed: Vec<Value> = landed.into_iter().chain(kept).chain(carried).collect();
    // A round that lands and removes nothing keeps the manifest's own order,
    // each row refreshed from what the listing carried over.
    let rows: Vec<Value> = match previous.as_ref().filter(|_| !changed) {
        Some(manifest) => {
            let by_id: HashMap<&str, &Value> = listed.iter().filter_map(|row| Some((row_text(row, "pluginId")?, row))).collect();
            manifest.plugins.iter().map(|row| row_text(row, "pluginId").and_then(|id| by_id.get(id)).map_or_else(|| row.clone(), |row| (*row).clone())).collect()
        }
        None => listed.clone(),
    };
    write_sidecars(&root, &rows);
    if changed || previous.as_ref().is_some_and(|manifest| manifest.plugins != rows || manifest.stale_dirs != stale) {
        let stamp = if changed { now_ms() } else { previous.as_ref().map_or_else(now_ms, |manifest| manifest.last_updated) };
        let _ = write_synced_manifest(&root, previous.as_ref(), stamp, &rows, &stale);
    }
    if !changed && previous.is_some() {
        let manifest = root.join(SYNCED_MANIFEST);
        let _ = std::fs::File::options().append(true).open(&manifest).and_then(|file| file.set_modified(std::time::SystemTime::now()));
    }
    retire_orphans(&root, &rows, &mut stale, deferred);
    register(&root, &listed);
    let _ = std::fs::remove_dir_all(root.join(STAGING).join(std::process::id().to_string()));
    if failures == 0 && stale.is_empty() && !degraded {
        let token = format!("{} ", uuid::Uuid::new_v4());
        let _ = std::fs::OpenOptions::new().write(true).create_new(true).open(&marker).and_then(|mut file| file.write_all(token.as_bytes()));
    }
}

fn retire_orphans(root: &Path, rows: &[Value], stale: &mut Vec<String>, deferred: bool) {
    let Some(manifest) = read_synced_manifest(root) else { return };
    let known: HashSet<String> = manifest.plugins.iter().chain(rows)
        .filter_map(|row| row_dir(root, row))
        .map(|dir| case_fold(&dir_name(&dir)))
        .chain(manifest.stale_dirs.iter().map(|name| case_fold(name)))
        .collect();
    let orphans: Vec<PathBuf> = std::fs::read_dir(root).into_iter().flatten().flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.') && !known.contains(&case_fold(&entry.file_name().to_string_lossy())))
        .map(|entry| entry.path())
        .collect();
    if orphans.is_empty() {
        return;
    }
    let before = stale.len();
    for dir in &orphans {
        retire(dir, deferred, stale);
    }
    if stale.len() != before {
        let _ = write_synced_manifest(root, Some(&manifest), manifest.last_updated, &manifest.plugins, stale);
    }
}

static SYNCED_LANE: std::sync::Mutex<Option<HashSet<PathBuf>>> = std::sync::Mutex::new(None);

fn synced_lane_opened() -> bool {
    SYNCED_LANE.lock().is_ok_and(|lane| lane.is_some())
}

fn loaded_synced_dirs() -> HashSet<PathBuf> {
    SYNCED_LANE.lock().ok().and_then(|lane| lane.clone()).unwrap_or_default()
}

#[derive(Clone)]
pub(crate) struct SyncedPlugin {
    pub(crate) dir: PathBuf,
    pub(crate) required: bool,
}

impl SyncedPlugin {
    pub(crate) fn manifest(&self) -> Option<Value> {
        std::fs::read_to_string(self.dir.join(".claude-plugin").join("plugin.json")).ok().and_then(|text| serde_json::from_str(&text).ok())
    }

    pub(crate) fn name(&self, manifest: Option<&Value>) -> String {
        static GENERATION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"~g(?:[2-9]|[1-9]\d+)$").expect("valid regex"));
        manifest.and_then(|value| value.get("name")).and_then(Value::as_str).filter(|name| !name.is_empty()).map(str::to_string)
            .unwrap_or_else(|| GENERATION.replace(&dir_name(&self.dir), "").into_owned())
    }
}

static REGISTERED: std::sync::Mutex<Option<Vec<PathBuf>>> = std::sync::Mutex::new(None);

fn register(root: &Path, rows: &[Value]) {
    let mut seen = HashSet::new();
    let dirs = rows.iter().filter_map(|row| row_dir(root, row)).filter(|dir| seen.insert(case_fold(&dir_name(dir)))).collect();
    if let Ok(mut registered) = REGISTERED.lock() {
        *registered = Some(dirs);
    }
}

pub(crate) fn synced_plugins() -> Vec<SyncedPlugin> {
    if !sync_enabled() {
        return Vec::new();
    }
    let Some(identity) = identity() else { return Vec::new() };
    let root = bucket_root(&identity.bucket);
    let registered = REGISTERED.lock().ok().and_then(|registered| registered.clone());
    let dirs = registered.unwrap_or_else(|| {
        let manifest = bucket_ready(&identity.bucket).then(|| read_synced_manifest(&root)).flatten();
        let mut seen = HashSet::new();
        manifest.map(|manifest| manifest.plugins).unwrap_or_default().iter()
            .filter_map(|row| row_dir(&root, row))
            .filter(|dir| seen.insert(case_fold(&dir_name(dir))))
            .collect()
    });
    let plugins: Vec<SyncedPlugin> = dirs.into_iter()
        .map(|dir| {
            let required = read_json(&sidecar_path(&dir), 4096).is_some_and(|sidecar| sidecar.get("installation_preference").and_then(Value::as_str) == Some("required"));
            SyncedPlugin { dir, required }
        })
        .collect();
    if let Ok(mut lane) = SYNCED_LANE.lock() {
        let dirs = lane.get_or_insert_with(HashSet::new);
        for plugin in &plugins {
            if !dirs.contains(&plugin.dir) {
                dirs.insert(plugin.dir.clone());
            }
        }
    }
    plugins
}

fn refresh_installed_catalogs() {
    let installed = crate::plugin_market::load_installed_state().map(|(_, plugins)| plugins).unwrap_or_default();
    let used: HashSet<String> = installed.iter()
        .filter(|(_, records)| records.as_array().is_some_and(|records| !records.is_empty()))
        .filter_map(|(id, _)| id.rsplit_once('@').map(|(_, market)| market.to_string()))
        .collect();
    for (name, entry) in registry() {
        if used.contains(&name) {
            let _ = catalog(&name, &entry["source"], Mode::Refresh, false, 0);
        }
    }
}

fn sync_list() -> bool {
    let Some(identity) = identity() else { return false };
    if ensure_bucket(&identity.bucket).is_err() || lacks_plugins_scope() {
        return false;
    }
    let path = format!("/api/oauth/organizations/{}/marketplaces", identity.org);
    let Ok(reply) = get(&path, org_headers(&identity), LIST_TIMEOUT, LIST_LIMIT) else { return false };
    let list = bucket_root(&identity.bucket).join(LIST_FILE);
    if matches!(reply.status, 403 | 404) {
        let _ = std::fs::remove_file(&list);
        return false;
    }
    if !(200..300).contains(&reply.status) {
        return false;
    }
    let Some(rows) = serde_json::from_slice::<Value>(&reply.body).ok().and_then(|body| body.get("marketplaces")?.as_array().cloned()) else {
        return false;
    };
    let rows = parse_list_rows(&rows);
    let scopes: HashMap<String, Option<String>> = rows.iter()
        .filter_map(|row| Some((row.get("id")?.as_str()?.to_string(), row.get("scope").and_then(Value::as_str).map(str::to_string))))
        .collect();
    let scoped = edit_registry(|mut entries| {
        let mut changed = false;
        for entry in entries.values_mut() {
            if entry["source"]["organizationUuid"].as_str().map(str::to_lowercase).as_deref() != Some(identity.org.as_str()) {
                continue;
            }
            let id = entry["source"]["marketplaceId"].as_str().unwrap_or("").to_string();
            let scope = scopes.get(&id).cloned().flatten();
            let current = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_string);
            if current(entry["source"].get("scope")) == scope && current(entry.get("scope")) == scope {
                continue;
            }
            changed = true;
            let set = |target: &mut Map<String, Value>| match &scope {
                Some(scope) => { target.insert("scope".into(), json!(scope)); }
                None => { target.shift_remove("scope"); }
            };
            if let Some(source) = entry.get_mut("source").and_then(Value::as_object_mut) {
                set(source);
            }
            if let Some(object) = entry.as_object_mut() {
                set(object);
            }
        }
        Ok(changed.then_some(entries))
    }).is_ok();
    let etag = reply.etag.filter(|etag| scoped && !etag.is_empty());
    let saved = read_json(&list, LIST_LIMIT as u64);
    let saved_etag = saved.as_ref().filter(|saved| saved.get("parserVersion").and_then(Value::as_u64) == Some(LIST_PARSER))
        .and_then(|saved| saved.get("etag")?.as_str().map(str::to_string));
    let changed = saved.is_none() || etag.is_none() || saved_etag != etag;
    if changed {
        let mut value = Map::new();
        if let Some(etag) = etag {
            value.insert("etag".into(), json!(etag));
        }
        value.insert("rows".into(), json!(rows));
        value.insert("parserVersion".into(), json!(LIST_PARSER));
        let _ = write_atomic(&list, &pretty(&Value::Object(value)), None);
    }
    changed
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectoryState {
    Unavailable,
    Off,
    On,
}

pub(crate) fn directory_built_in() -> bool {
    directory_default() || config::growthbook_pinned("tengu_spicy_blossom") == Some(Value::Bool(true))
}

fn directory_default() -> bool {
    config::growthbook_pinned("tengu_encapsulated_pebble") != Some(Value::Bool(false))
}

fn choice_path() -> PathBuf {
    plugins_dir().join(DIRECTORY_CHOICE)
}

fn saved_choice() -> Option<bool> {
    read_json(&choice_path(), 4096)?.get("enabled")?.as_bool()
}

pub(crate) fn directory_state() -> DirectoryState {
    if !directory_built_in() {
        return DirectoryState::Unavailable;
    }
    if saved_choice().unwrap_or_else(directory_default) { DirectoryState::On } else { DirectoryState::Off }
}

pub(crate) fn set_directory_enabled(enabled: bool) -> std::io::Result<()> {
    write_atomic(&choice_path(), json!({"enabled": enabled}).to_string().as_bytes(), Some(0o600))
}

pub(crate) fn keep_directory_choice(enabled: bool) {
    if saved_choice().is_none() && directory_default() == enabled {
        let _ = set_directory_enabled(enabled);
    }
}

fn directory_cache_path() -> PathBuf {
    plugins_dir().join(DIRECTORY_CACHE)
}

pub(crate) fn directory_entry() -> Value {
    let updated = std::fs::metadata(directory_cache_path()).ok().filter(std::fs::Metadata::is_file)
        .and_then(|meta| meta.modified().ok())
        .map(|time| chrono::DateTime::<chrono::Utc>::from(time).timestamp_millis())
        .unwrap_or(0);
    json!({
        "source": {"source": "pluginDirectory"},
        "installLocation": plugins_dir().join("marketplaces").join(DIRECTORY).display().to_string(),
        "lastUpdated": iso(updated),
    })
}

#[derive(Clone)]
struct Claim {
    name: String,
    repository_key: Option<String>,
    last_seen: Option<String>,
}

struct DirectoryCache {
    fetched_at: String,
    listings: Vec<Value>,
    names_only: bool,
    names: IndexMap<String, Claim>,
}

fn strip_nulls(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(strip_nulls).collect()),
        Value::Object(object) => Value::Object(object.iter().filter(|(_, value)| !value.is_null()).map(|(key, value)| (key.clone(), strip_nulls(value))).collect()),
        other => other.clone(),
    }
}

fn parse_listing(value: &Value) -> Option<Value> {
    let value = strip_nulls(value);
    let object = value.as_object()?;
    let required = |key: &str| object.get(key).and_then(Value::as_str).filter(|text| !text.is_empty()).map(str::to_string);
    let optional = |key: &str| object.get(key).and_then(Value::as_str).map(str::to_string);
    let mut out = Map::new();
    out.insert("id".into(), json!(required("id")?));
    out.insert("name".into(), json!(required("name")?));
    for key in ["summary", "description"] {
        if let Some(text) = optional(key) {
            out.insert(key.into(), json!(text));
        }
    }
    let nested = |key: &str, field: &str| object.get(key)?.as_object()?.get(field)?.as_str().map(str::to_string);
    if let Some(version) = nested("release", "version") {
        out.insert("release".into(), json!({"version": version}));
    }
    if let Some(name) = nested("publisher", "name") {
        out.insert("publisher".into(), json!({"name": name}));
    }
    if let Some(links) = object.get("links").and_then(Value::as_object) {
        let mut kept = Map::new();
        if let Some(documentation) = links.get("documentation").and_then(Value::as_str) {
            kept.insert("documentation".into(), json!(documentation));
        }
        out.insert("links".into(), Value::Object(kept));
    }
    if let Some(surfaces) = object.get("surfaces").and_then(Value::as_array).filter(|surfaces| surfaces.iter().all(Value::is_string)) {
        out.insert("surfaces".into(), json!(surfaces));
    }
    let source = object.get("source")?.as_object()?;
    if source.get("type")? != "directory" {
        return None;
    }
    let repository = source.get("repository")?.as_object()?;
    let mut kept = Map::new();
    kept.insert("url".into(), json!(repository.get("url")?.as_str().filter(|url| !url.is_empty())?));
    for key in ["path", "reviewed_commit"] {
        match repository.get(key) {
            None => {}
            Some(Value::String(text)) => { kept.insert(key.into(), json!(text)); }
            Some(_) => return None,
        }
    }
    out.insert("source".into(), json!({"type": "directory", "repository": kept}));
    let review = object.get("checks")?.as_object()?.get("review")?.as_object()?;
    let mut checked = Map::new();
    checked.insert("state".into(), json!(review.get("state")?.as_str()?));
    if let Some(kind) = review.get("by").and_then(Value::as_object).and_then(|by| by.get("type")?.as_str()) {
        checked.insert("by".into(), json!({"type": kind}));
    }
    out.insert("checks".into(), json!({"review": checked}));
    Some(Value::Object(out))
}

fn id_fits(listing: &Value) -> bool {
    serde_json::to_string(&listing["id"]).map_or(false, |text| text.len() <= 200)
}

fn listing_id(listing: &Value) -> &str {
    listing["id"].as_str().unwrap_or("")
}

fn read_directory_cache() -> Option<DirectoryCache> {
    let saved = read_json(&directory_cache_path(), DIRECTORY_CACHE_LIMIT)?;
    let saved = saved.as_object()?;
    if saved.get("schemaVersion")?.as_u64()? != 2 {
        return None;
    }
    let fetched_at = iso(parse_ms(saved.get("fetchedAt")?.as_str()?).unwrap_or(0));
    let raw = saved.get("listings")?.as_array()?;
    let names_only = saved.get("listingsOmitted").and_then(Value::as_bool) == Some(true);
    let parsed: Vec<Value> = if names_only { Vec::new() } else { raw.iter().filter_map(parse_listing).filter(id_fits).collect() };
    let mut seen = HashSet::new();
    let listings: Vec<Value> = parsed.iter().filter(|listing| seen.insert(listing_id(listing).to_string())).cloned().collect();
    let claims = saved.get("entryNameClaims").and_then(Value::as_object);
    let mut names = IndexMap::new();
    for (id, name) in saved.get("entryNames").and_then(Value::as_object).into_iter().flatten() {
        let Some(name) = name.as_str().filter(|name| name_fits(name)) else { continue };
        if serde_json::to_string(id).map_or(true, |text| text.len() > 200) {
            continue;
        }
        let claim = claims.and_then(|claims| claims.get(id)).and_then(Value::as_object);
        let text = |key: &str| claim.and_then(|claim| claim.get(key)).and_then(Value::as_str).map(str::to_string);
        names.insert(id.clone(), Claim { name: name.to_string(), repository_key: text("repositoryKey"), last_seen: text("lastSeen") });
    }
    Some(DirectoryCache { fetched_at, listings, names_only, names })
}

fn name_fits(name: &str) -> bool {
    utf16_len(name) <= 128 && PLUGIN_NAME.is_match(name)
}

fn slug(text: &str) -> String {
    static RUNS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9._-]+").expect("valid regex"));
    let lowered = text.to_lowercase();
    RUNS.replace_all(&lowered, "-").trim_matches(['-', '.', '_']).to_string()
}

fn trim_separators(text: &str) -> String {
    text.trim_end_matches(['-', '.', '_']).to_string()
}

fn take(text: &str, count: usize) -> String {
    text.chars().take(count).collect()
}

fn trim_slashes(text: &str) -> &str {
    text.trim_end_matches('/')
}

pub(crate) fn repository_key(url: &str, folder: Option<&str>) -> Option<String> {
    static SHORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$").expect("valid regex"));
    static SCP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^git@([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?):([A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)/?$").expect("valid regex"));
    static HTTPS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^https://(?:[A-Za-z0-9._~-]+(?::[A-Za-z0-9._~-]*)?@)?([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?)(?::[1-9][0-9]{0,4})?((?:/(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})*)*)$").expect("valid regex"));
    static DOT_SEGMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^(?:\.|%2e){1,2}$").expect("valid regex"));
    let short = SHORT.is_match(url);
    let scp = SCP.captures(url);
    let https = HTTPS.captures(url);
    let host = if short { "github.com".to_string() } else { scp.as_ref().or(https.as_ref())?.get(1)?.as_str().to_string() };
    let lower = host.to_lowercase();
    let lower = lower.trim_end_matches('.');
    if host.ends_with('.') && lower != "github.com" && lower != "www.github.com" {
        return None;
    }
    let path = if short {
        format!("/{url}")
    } else if let Some(scp) = &scp {
        format!("/{}", &scp[2])
    } else {
        https.as_ref().and_then(|captures| captures.get(2)).map(|path| path.as_str()).filter(|path| !path.is_empty()).unwrap_or("/").to_string()
    };
    if path.split('/').any(|segment| DOT_SEGMENT.is_match(segment) || short && segment.eq_ignore_ascii_case(".git")) {
        return None;
    }
    let full = if https.is_some() { url.to_string() } else { format!("https://{host}{path}") };
    let parsed = reqwest::Url::parse(&full).ok()?;
    let parsed_host = parsed.host_str()?.to_string();
    if parsed_host != host.to_lowercase() || parsed.path() != path {
        return None;
    }
    let bare = parsed_host.trim_end_matches('.');
    if bare == "ssh.github.com" && scp.is_none() {
        return None;
    }
    let canonical = if bare == "www.github.com" || bare == "ssh.github.com" { "github.com" } else { bare };
    let port = parsed.port().map(|port| format!(":{port}")).unwrap_or_default();
    let fold_case = canonical == "github.com" && port.is_empty();
    let mut decoded = String::new();
    let bytes = parsed.path().as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &parsed.path()[index + 1..index + 3];
            if let Ok(code) = u8::from_str_radix(hex, 16) {
                let c = code as char;
                if c.is_ascii_alphanumeric() || "._~-".contains(c) {
                    decoded.push(c);
                } else {
                    decoded.push_str(&parsed.path()[index..index + 3]);
                }
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index] as char);
        index += 1;
    }
    if decoded.contains('%') {
        return None;
    }
    static SLASHES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/{2,}").expect("valid regex"));
    static GIT_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/?\.git$").expect("valid regex"));
    let cased = if fold_case { decoded.to_lowercase() } else { decoded };
    let collapsed = SLASHES.replace_all(&cased, "/");
    let repo = GIT_SUFFIX.replace(trim_slashes(&collapsed), "").to_string();
    if folder.is_some_and(|folder| folder.contains('\\')) {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in folder.unwrap_or("").split('/') {
        match segment {
            "" | "." => {}
            ".." => { segments.pop()?; }
            other => segments.push(other),
        }
    }
    Some(format!("{canonical}{port}{repo}#{}", segments.join("/")))
}

#[derive(Clone, Copy, Debug)]
enum Skip {
    OtherSurface,
    NoPin,
    BadUrl,
    BadPath,
}

impl Skip {
    fn reason(self) -> &'static str {
        match self {
            Skip::OtherSurface => "it is not offered for Claude Code",
            Skip::NoPin => "it has no listed commit",
            Skip::BadUrl => "its repository address is not one Claude Code installs from",
            Skip::BadPath => "its folder path is not valid",
        }
    }
}

fn folder_segment(segment: &str) -> bool {
    static BAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"[\\:<>"|?*\x00-\x1f]|[^\S ]|^ |[ .]$|~\d"#).expect("valid regex"));
    !segment.is_empty() && segment != "." && segment != ".." && utf16_len(segment) <= 255 && !BAD.is_match(segment) && crate::unicode_norm::nfc(segment) == segment
}

fn listing_source(listing: &Value) -> Result<Value, Skip> {
    let surfaces = listing.get("surfaces").and_then(Value::as_array);
    if surfaces.is_some_and(|surfaces| !surfaces.is_empty() && !surfaces.iter().any(|surface| surface == SURFACE)) {
        return Err(Skip::OtherSurface);
    }
    let repository = &listing["source"]["repository"];
    let url = repository["url"].as_str().unwrap_or("");
    let folder = repository.get("path").and_then(Value::as_str);
    let Some(commit) = repository.get("reviewed_commit").and_then(Value::as_str).filter(|commit| COMMIT.is_match(commit)) else {
        return Err(Skip::NoPin);
    };
    if !LISTING_URL.is_match(url) || crate::plugin_market::checked_git_url(url).is_err() {
        return Err(Skip::BadUrl);
    }
    let after_host = url.trim_start_matches("https://").split_once('/').map_or("", |(_, rest)| rest);
    let host = url.trim_start_matches("https://").split('/').next().unwrap_or("");
    let host_name = host.split(':').next().unwrap_or("");
    if host_name.ends_with('.') || trim_slashes(after_host).split('/').any(|segment| segment.is_empty() || segment == "." || segment == ".." || segment.eq_ignore_ascii_case(".git")) {
        return Err(Skip::BadUrl);
    }
    let trimmed = trim_slashes(url);
    if trimmed.to_lowercase().ends_with(".git") && !trimmed.ends_with(".git") {
        return Err(Skip::BadUrl);
    }
    if repository_key(url, None).is_none() {
        return Err(Skip::BadUrl);
    }
    let folder = folder.map(trim_slashes);
    if let Some(folder) = folder.filter(|folder| !folder.is_empty()) {
        if !folder.split('/').all(folder_segment) {
            return Err(Skip::BadPath);
        }
        return Ok(json!({"source": "git-subdir", "url": trimmed, "path": folder, "sha": commit}));
    }
    Ok(json!({"source": "url", "url": format!("{}.git", trimmed.strip_suffix(".git").unwrap_or(trimmed)), "sha": commit}))
}

fn installable(listing: &Value) -> bool {
    listing_source(listing).is_ok()
}

fn display(text: &str) -> String {
    text.chars().map(|c| if c != '\n' && (c.is_control() || matches!(c as u32, 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069)) { ' ' } else { c }).collect()
}

fn listing_names(listings: &[Value], previous: &IndexMap<String, Claim>) -> Vec<String> {
    struct Item {
        id: String,
        base: String,
        key: Option<String>,
        owner: String,
        tail: String,
        sort_key: String,
    }
    let items: Vec<Item> = listings.iter().map(|listing| {
        let repository = &listing["source"]["repository"];
        let url = repository["url"].as_str().unwrap_or("");
        let folder = repository.get("path").and_then(Value::as_str);
        let parts: Vec<&str> = url.strip_suffix(".git").unwrap_or(url).split('/').filter(|part| !part.is_empty()).collect();
        let folder_last = folder.and_then(|folder| folder.split('/').filter(|part| !part.is_empty()).last()).unwrap_or("");
        let base = [slug(listing["name"].as_str().unwrap_or("")), slug(folder_last), slug(parts.last().copied().unwrap_or(""))]
            .into_iter()
            .map(|candidate| trim_separators(&take(&candidate, 64)))
            .find(|candidate| !candidate.is_empty() && PLUGIN_NAME.is_match(candidate))
            .unwrap_or_else(|| "plugin".into());
        let id = listing_id(listing).to_string();
        let id_slug = slug(&id);
        let chars: Vec<char> = id_slug.chars().collect();
        let tail: String = chars[chars.len().saturating_sub(8)..].iter().collect();
        Item {
            base,
            key: repository_key(url, folder),
            owner: trim_separators(&take(&slug(parts.len().checked_sub(2).and_then(|index| parts.get(index)).copied().unwrap_or("")), 32)),
            tail: if tail.is_empty() { "x".into() } else { tail },
            sort_key: format!("{id}\n{url}\n{}", folder.unwrap_or("")),
            id,
        }
    }).collect();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for item in &items {
        *counts.entry(item.id.as_str()).or_default() += 1;
    }
    let mut owners: IndexMap<String, String> = IndexMap::new();
    let mut by_id: Vec<(&String, &Claim)> = previous.iter().collect();
    by_id.sort_by(|left, right| left.0.cmp(right.0));
    for (id, claim) in by_id {
        if name_fits(&claim.name) && !owners.contains_key(&claim.name) {
            owners.insert(claim.name.clone(), id.clone());
        }
    }
    let mut held: Vec<(String, String)> = owners.into_iter().collect();
    held.sort_by(|left, right| {
        let listed = |id: &str| counts.contains_key(id);
        listed(&right.1).cmp(&listed(&left.1)).then_with(|| left.1.cmp(&right.1))
    });
    let mut claimed: IndexMap<String, (String, String)> = IndexMap::new();
    for (name, id) in held {
        claimed.entry(dashed(&name)).or_insert((name, id));
    }
    let mut unclaimed: HashMap<String, Vec<String>> = HashMap::new();
    for item in &items {
        if let Some(key) = &item.key {
            if counts.get(item.id.as_str()) == Some(&1) && !previous.contains_key(&item.id) {
                unclaimed.entry(key.clone()).or_default().push(item.id.clone());
            }
        }
    }
    for ids in unclaimed.values_mut() {
        ids.sort();
    }
    let mut moved: HashMap<String, String> = HashMap::new();
    let keys: Vec<String> = claimed.keys().cloned().collect();
    for key in keys {
        let (name, id) = claimed[&key].clone();
        let Some(repository) = previous.get(&id).and_then(|claim| claim.repository_key.clone()) else { continue };
        if counts.contains_key(id.as_str()) {
            continue;
        }
        let next = unclaimed.get_mut(&repository).and_then(|ids| (!ids.is_empty()).then(|| ids.remove(0)));
        if let Some(next) = next {
            claimed.insert(key, (name.clone(), next.clone()));
            moved.insert(next, name);
        }
    }
    let kept: Vec<Option<String>> = items.iter().map(|item| {
        let name = moved.get(&item.id).cloned().or_else(|| previous.get(&item.id).map(|claim| claim.name.clone()))?;
        let owner = claimed.get(&dashed(&name))?;
        (owner.0 == name && owner.1 == item.id && counts.get(item.id.as_str()) == Some(&1)).then_some(name)
    }).collect();
    let mut names: Vec<String> = items.iter().zip(&kept).map(|(item, kept)| kept.clone().unwrap_or_else(|| item.base.clone())).collect();
    let clashing = |names: &[String]| -> Vec<usize> {
        let mut uses: HashMap<String, usize> = HashMap::new();
        for name in names {
            *uses.entry(dashed(name)).or_default() += 1;
        }
        (0..items.len()).filter(|&index| {
            let key = dashed(&names[index]);
            kept[index].is_none() && (uses.get(&key).copied().unwrap_or(0) > 1 || claimed.get(&key).is_some_and(|owner| owner.1 != items[index].id))
        }).collect()
    };
    let mut rounds = vec![0usize; items.len()];
    for round in 0..3 {
        for index in clashing(&names) {
            let level = round.max(rounds[index]);
            let level = if level == 0 && items[index].owner.is_empty() { 1 } else { level };
            let label = match level {
                0 => Some(items[index].owner.clone()),
                1 => Some(items[index].tail.clone()),
                _ => None,
            };
            if let Some(label) = label {
                names[index] = format!("{}-{label}", names[index]);
                rounds[index] = level + 1;
            }
        }
    }
    let mut taken: HashSet<String> = claimed.keys().cloned().chain(names.iter().map(|name| dashed(name))).collect();
    let mut remaining = clashing(&names);
    remaining.sort_by(|left, right| items[*left].sort_key.cmp(&items[*right].sort_key));
    for index in remaining {
        let mut number = 2;
        while taken.contains(&dashed(&format!("{}-{number}", names[index]))) {
            number += 1;
        }
        names[index] = format!("{}-{number}", names[index]);
        taken.insert(dashed(&names[index]));
    }
    names
}

fn listing_entry(listing: &Value, name: &str) -> Result<Value, Skip> {
    let source = listing_source(listing)?;
    let text = |value: &Value| value.as_str().unwrap_or("").to_string();
    let summary = listing.get("summary").map(text).filter(|text| !text.is_empty()).or_else(|| listing.get("description").map(text)).unwrap_or_default();
    let description = display(&summary).trim().to_string();
    let shown = display(&text(&listing["name"])).trim().to_string();
    let version = display(&text(&listing["release"]["version"])).trim().to_string();
    let publisher = display(&text(&listing["publisher"]["name"])).trim().to_string();
    let documentation = display(&text(&listing["links"]["documentation"])).trim().to_string();
    let mut entry = json!({"name": name, "source": source});
    if !shown.is_empty() && shown != name {
        entry["displayName"] = json!(shown);
    }
    if !description.is_empty() {
        entry["description"] = json!(description);
    }
    if !version.is_empty() {
        entry["version"] = json!(version);
    }
    if !publisher.is_empty() {
        entry["author"] = json!({"name": publisher});
    }
    if documentation.starts_with("https://") {
        entry["homepage"] = json!(documentation);
    }
    entry["repository"] = listing["source"]["repository"]["url"].clone();
    entry["strict"] = json!(true);
    Ok(entry)
}

pub(crate) fn directory_marketplace() -> Option<Value> {
    let cache = read_directory_cache().filter(|cache| !cache.names_only)?;
    let names = listing_names(&cache.listings, &cache.names);
    let plugins: Vec<Value> = cache.listings.iter().zip(&names).filter_map(|(listing, name)| listing_entry(listing, name).ok()).collect();
    Some(json!({
        "name": DIRECTORY,
        "owner": {"name": "Anthropic"},
        "metadata": {"description": format!("Plugins listed by the {DIRECTORY_TITLE}, installed at their listed commit")},
        "plugins": plugins,
    }))
}

pub(crate) fn not_installable_message(name: &str) -> Option<String> {
    let cache = read_directory_cache()?;
    let names = listing_names(&cache.listings, &cache.names);
    let (listing, _) = cache.listings.iter().zip(&names).find(|(_, listed)| listed.as_str() == name)?;
    let skip = listing_source(listing).err()?;
    Some(format!("\"{name}\" is listed in the {DIRECTORY_TITLE} but cannot be installed by this version of Claude Code ({}).", skip.reason()))
}

struct WalkFailure {
    message: String,
    stale_ok: bool,
}

fn directory_page(token: Option<&str>) -> Result<(Vec<Value>, Option<String>), WalkFailure> {
    let failed = |message: &str| WalkFailure { message: message.into(), stale_ok: true };
    let mut listings = Vec::new();
    let mut next = token.map(str::to_string);
    let continuing = token.is_some();
    let mut requests = 0;
    loop {
        let mut query = format!("limit={DIRECTORY_PAGE}&visibility=public&include=description");
        if let Some(token) = &next {
            query.push_str(&format!("&page={}", form_component(token)));
        }
        let reply = get(&format!("{DIRECTORY_PATH}?{query}"), plain_headers(), DIRECTORY_TIMEOUT, DIRECTORY_LIMIT)
            .map_err(|_| failed("it could not be reached; check your network connection"))?;
        requests += 1;
        if reply.status == 404 {
            return Err(WalkFailure { message: "it is not available for your account yet".into(), stale_ok: false });
        }
        if reply.status >= 400 {
            return Err(failed(&if reply.status == 400 && continuing {
                "it could not continue this results page; search again to start from the first page".to_string()
            } else if reply.status == 429 || reply.status >= 500 {
                "it is temporarily unavailable; try again shortly".to_string()
            } else {
                format!("the request failed (HTTP {})", reply.status)
            }));
        }
        let body: Value = serde_json::from_slice(&reply.body).map_err(|_| failed("it returned a response Claude Code could not read"))?;
        let rows = match body.get("data") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(rows)) => rows.clone(),
            Some(_) => return Err(failed("it returned a response Claude Code could not read")),
        };
        next = match body.get("next_page") {
            None | Some(Value::Null) => None,
            Some(Value::String(token)) if token.is_empty() => None,
            Some(Value::String(token)) => Some(token.clone()),
            Some(_) => return Err(failed("it returned a response Claude Code could not read")),
        };
        listings.extend(rows.iter().filter_map(parse_listing));
        if listings.len() >= DIRECTORY_PAGE || next.is_none() || requests >= DIRECTORY_REQUESTS_PER_PAGE {
            return Ok((listings, next));
        }
    }
}

fn walk_directory() -> Result<Vec<Value>, WalkFailure> {
    let mut listings: Vec<Value> = Vec::new();
    let mut ids = HashSet::new();
    let mut token: Option<String> = None;
    for page in 1..=DIRECTORY_PAGES {
        let (found, next) = directory_page(token.as_deref())?;
        for listing in found.into_iter().filter(id_fits) {
            if !ids.insert(listing_id(&listing).to_string()) {
                return Err(WalkFailure { message: "it listed a plugin twice".into(), stale_ok: true });
            }
            listings.push(listing);
        }
        token = next;
        if token.is_some() && page == DIRECTORY_PAGES {
            return Err(WalkFailure { message: "it returned an incomplete list".into(), stale_ok: true });
        }
        if token.is_none() {
            break;
        }
    }
    Ok(listings)
}

fn installed_directory_names() -> Option<HashSet<String>> {
    let (_, plugins) = crate::plugin_market::load_installed_state().ok()?;
    let suffix = format!("@{DIRECTORY}");
    Some(plugins.keys().filter_map(|id| id.strip_suffix(&suffix).map(str::to_string)).collect())
}

pub(crate) fn refresh_directory() -> Result<(), String> {
    let cached = read_directory_cache();
    let usable = cached.as_ref().filter(|cache| !cache.names_only);
    let listings = match walk_directory() {
        Ok(listings) => listings,
        Err(failure) => {
            return Err(match usable {
                Some(_) if failure.stale_ok => format!("{DIRECTORY_TITLE} could not be refreshed: {}", failure.message),
                _ => format!("{DIRECTORY_TITLE} is unavailable: {}", failure.message),
            });
        }
    };
    let now = now_ms();
    if let Some(cache) = usable {
        let age = parse_ms(&cache.fetched_at).map(|at| now - at);
        if age.is_some_and(|age| (0..DIRECTORY_STALE_EMPTY_MS).contains(&age)) && !listings.iter().any(installable) && cache.listings.iter().any(installable) {
            let reason = if listings.is_empty() { "it returned an empty list" } else { "it returned no plugins this version of Claude Code can install" };
            return Err(format!("{DIRECTORY_TITLE} could not be refreshed: {reason}"));
        }
    }
    let stamp = iso(now);
    let previous = cached.map(|cache| cache.names).unwrap_or_default();
    let names = listing_names(&listings, &previous);
    let mut claims: IndexMap<String, Claim> = IndexMap::new();
    let mut used = HashSet::new();
    for (listing, name) in listings.iter().zip(&names) {
        let repository = &listing["source"]["repository"];
        used.insert(name.clone());
        claims.insert(listing_id(listing).to_string(), Claim {
            name: name.clone(),
            repository_key: repository_key(repository["url"].as_str().unwrap_or(""), repository.get("path").and_then(Value::as_str)),
            last_seen: Some(stamp.clone()),
        });
    }
    let installed = installed_directory_names();
    for (id, claim) in &previous {
        if claims.contains_key(id) || used.contains(&claim.name) {
            continue;
        }
        let seen = claim.last_seen.as_deref().and_then(parse_ms);
        let age = seen.map(|at| now - at);
        if installed.as_ref().is_some_and(|installed| age.is_some_and(|age| age > DIRECTORY_NAME_KEEP_MS) && !installed.contains(&claim.name)) {
            continue;
        }
        let last_seen = match (seen, age) {
            (Some(at), Some(age)) if age >= 0 => iso(at),
            _ => stamp.clone(),
        };
        claims.insert(id.clone(), Claim { last_seen: Some(last_seen), ..claim.clone() });
    }
    let entry_names: Map<String, Value> = claims.iter().map(|(id, claim)| (id.clone(), json!(claim.name))).collect();
    let entry_claims: Map<String, Value> = claims.iter().map(|(id, claim)| {
        let mut value = Map::new();
        if let Some(key) = &claim.repository_key {
            value.insert("repositoryKey".into(), json!(key));
        }
        if let Some(seen) = &claim.last_seen {
            value.insert("lastSeen".into(), json!(seen));
        }
        (id.clone(), Value::Object(value))
    }).collect();
    let saved = json!({
        "schemaVersion": 2,
        "fetchedAt": stamp,
        "listings": listings,
        "entryNames": entry_names,
        "entryNameClaims": entry_claims,
    });
    if write_atomic(&directory_cache_path(), saved.to_string().as_bytes(), Some(0o600)).is_ok() {
        let _ = std::fs::remove_file(plugins_dir().join(DIRECTORY_LEGACY_CACHE));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_opt_out_keeps_account_plugins_and_skills_available() {
        const CHILD: &str = "CLAUDE_TEST_ACCOUNT_SYNC_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("sync-gates-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let root = json!({"cachedGrowthBookFeatures": {
                (SYNC_FLAG): true, "tengu_claudeai_skills_sync_enabled": true
            }});
            std::fs::write(dir.join(".claude.json"), root.to_string()).unwrap();
            for name in ["DISABLE_TELEMETRY", "DO_NOT_TRACK", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "claudeai_plugins::tests::telemetry_opt_out_keeps_account_plugins_and_skills_available", "--nocapture"])
                    .current_dir(&dir)
                    .env_clear()
                    .env("HOME", &dir)
                    .env("CLAUDE_CONFIG_DIR", &dir)
                    .env(CHILD, name)
                    .env(name, "1")
                    .output().unwrap();
                assert!(output.status.success(), "{name}: {}", String::from_utf8_lossy(&output.stderr));
            }
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        let _stub = crate::keychain::stub_security(|_, _| crate::keychain::Run {
            exit: Some(0), timed_out: false, signalled: false, stderr: String::new(),
            stdout: json!({"claudeAiOauth":{"accessToken":"test","subscriptionType":"pro","scopes":["user:inference","user:plugins"]}}).to_string(),
        });
        let enabled = std::env::var(CHILD).unwrap() != "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC";
        assert!(config::analytics_disabled());
        assert_eq!(sync_enabled(), enabled);
        assert_eq!(crate::skills_sync::account_sync(), enabled);
    }

    #[tokio::test]
    async fn managed_startup_wait_joins_both_passes_and_leaves_late_work_running() {
        let (release, pending) = tokio::sync::oneshot::channel();
        let local = tokio::spawn(async {});
        let cloud = tokio::spawn(async { pending.await.unwrap() });
        let waiting = wait_for_managed(local, cloud, Duration::from_secs(30));
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("startup passed a pending cloud registration"),
            _ = tokio::task::yield_now() => {}
        }
        release.send(()).unwrap();
        waiting.await;

        let (release, pending) = tokio::sync::oneshot::channel();
        let (finished, done) = tokio::sync::oneshot::channel();
        let local = tokio::spawn(async move {
            pending.await.unwrap();
            finished.send(()).unwrap();
        });
        wait_for_managed(local, tokio::spawn(async {}), Duration::ZERO).await;
        release.send(()).unwrap();
        done.await.unwrap();
    }

    #[test]
    fn a_listing_past_the_page_cap_syncs_the_required_plugins_alone() {
        let asked = std::sync::Mutex::new(Vec::<String>::new());
        let required_rows = std::sync::Mutex::new(json!([
            {"id": "plugin_req", "name": "req", "installation_preference": "required"},
            {"id": "plugin_opt", "name": "opt"}
        ]));
        let fetch = |path: &str| {
            asked.lock().unwrap().push(path.to_string());
            let body = if path.contains("installation_preference=required") {
                json!({"plugins": required_rows.lock().unwrap().clone(), "has_more": false})
            } else {
                json!({"plugins": [{"id": "plugin_page", "name": "x"}], "has_more": true})
            };
            Some((200, serde_json::to_vec(&body).unwrap()))
        };
        let (rows, degraded) = list_for_round(&fetch, "org-1").unwrap();
        assert!(degraded);
        assert_eq!(rows.iter().filter_map(|row| row_text(row, "pluginId")).collect::<Vec<_>>(), ["plugin_req"]);
        let asked_now = asked.lock().unwrap().clone();
        assert_eq!(asked_now.len(), PLUGINS_PAGES + 1, "the capped listing is not asked again");
        assert_eq!(
            asked_now.last().unwrap(),
            "/api/oauth/organizations/org-1/plugins/list-plugins?enabled_only=true&compact=true&installation_preference=required&limit=100&offset=0"
        );
        *required_rows.lock().unwrap() = json!([{"id": "plugin_opt", "name": "opt"}]);
        assert_eq!(list_for_round(&fetch, "org-1").unwrap_err(), ListFailure::PageCap);
    }

    #[test]
    fn a_refused_listing_is_asked_once_more_except_a_403() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let status = std::sync::atomic::AtomicU16::new(503);
        let fetch = |_: &str| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some((status.load(std::sync::atomic::Ordering::SeqCst), Vec::new()))
        };
        assert_eq!(list_for_round(&fetch, "org").unwrap_err(), ListFailure::Refused(Some(503)));
        assert_eq!(calls.swap(0, std::sync::atomic::Ordering::SeqCst), 2);
        status.store(403, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(list_for_round(&fetch, "org").unwrap_err(), ListFailure::Refused(Some(403)));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn hosted_names_take_the_slug_and_split_shared_ones_by_id() {
        let names = hosted_names(&[("mkt_01Acme".into(), "Acme Tools".into()), ("mkt_aa".into(), "x y".into()), ("mkt_bb".into(), "x-y".into())]);
        assert_eq!(names["mkt_01Acme"], "claudeai-acme-tools");
        assert_eq!(names["mkt_aa"], "claudeai-x-y-mktaa");
        assert_eq!(names["mkt_bb"], "claudeai-x-y-mktbb");
    }

    #[test]
    fn repository_keys_fold_github_paths_only() {
        assert_eq!(repository_key("https://github.com/Acme/Tools.git", Some("plugins/./x/")).as_deref(), Some("github.com/acme/tools#plugins/x"));
        assert_eq!(repository_key("https://claude.ai/Acme/Demo", None).as_deref(), Some("claude.ai/Acme/Demo#"));
        assert_eq!(repository_key("https://claude.ai/a/b", Some("../x")), None);
    }

    #[test]
    fn listings_install_at_their_commit() {
        let listing = parse_listing(&json!({
            "id": "dir_1", "name": "Hello World", "summary": null,
            "source": {"type": "directory", "repository": {"url": "https://claude.ai/acme/demo/", "path": "plugins/hello", "reviewed_commit": "0123456789abcdef0123456789abcdef01234567"}},
            "checks": {"review": {"state": "done"}}, "extra": 1
        })).unwrap();
        assert!(listing.get("summary").is_none() && listing.get("extra").is_none());
        let names = listing_names(std::slice::from_ref(&listing), &IndexMap::new());
        assert_eq!(names, ["hello-world"]);
        let entry = listing_entry(&listing, &names[0]).unwrap();
        assert_eq!(entry["source"], json!({"source": "git-subdir", "url": "https://claude.ai/acme/demo", "path": "plugins/hello", "sha": "0123456789abcdef0123456789abcdef01234567"}));
        assert_eq!(entry["displayName"], "Hello World");
    }
}
