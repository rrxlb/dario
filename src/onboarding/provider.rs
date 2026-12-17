use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const TIER_LABELS: [&str; 4] = ["Sonnet", "Opus", "Haiku", "Fable"];
const TIER_KEYS: [&str; 4] = ["sonnet", "opus", "haiku", "fable"];

struct Model {
    id: &'static str,
    first_party: &'static str,
    bedrock: &'static str,
    vertex: &'static str,
    beta_1m: bool,
}

const fn m(id: &'static str, first_party: &'static str, bedrock: &'static str, vertex: &'static str, beta_1m: bool) -> Model {
    Model { id, first_party, bedrock, vertex, beta_1m }
}

const CATALOG: [Model; 24] = [
    m("claude-3-5-haiku", "claude-3-5-haiku-20241022", "us.anthropic.claude-3-5-haiku-20241022-v1:0", "claude-3-5-haiku@20241022", false),
    m("claude-haiku-4-5", "claude-haiku-4-5-20251001", "us.anthropic.claude-haiku-4-5-20251001-v1:0", "claude-haiku-4-5@20251001", false),
    m("claude-haiku-5-5", "claude-haiku-5-5", "us.anthropic.claude-haiku-5-5", "claude-haiku-5-5", true),
    m("claude-3-5-sonnet", "claude-3-5-sonnet-20241022", "us.anthropic.claude-3-5-sonnet-20241022-v2:0", "claude-3-5-sonnet-v2@20241022", false),
    m("claude-3-7-sonnet", "claude-3-7-sonnet-20250219", "us.anthropic.claude-3-7-sonnet-20250219-v1:0", "claude-3-7-sonnet@20250219", false),
    m("claude-sonnet-4-0", "claude-sonnet-4-20250514", "us.anthropic.claude-sonnet-4-20250514-v1:0", "claude-sonnet-4@20250514", true),
    m("claude-sonnet-4-5", "claude-sonnet-4-5-20250929", "us.anthropic.claude-sonnet-4-5-20250929-v1:0", "claude-sonnet-4-5@20250929", true),
    m("claude-sonnet-4-6", "claude-sonnet-4-6", "us.anthropic.claude-sonnet-4-6", "claude-sonnet-4-6", true),
    m("claude-sonnet-5", "claude-sonnet-5", "us.anthropic.claude-sonnet-5", "claude-sonnet-5", true),
    m("claude-sonnet-5-5", "claude-sonnet-5-5", "us.anthropic.claude-sonnet-5-5", "claude-sonnet-5-5", true),
    m("claude-opus-4-0", "claude-opus-4-20250514", "us.anthropic.claude-opus-4-20250514-v1:0", "claude-opus-4@20250514", false),
    m("claude-opus-4-1", "claude-opus-4-1-20250805", "us.anthropic.claude-opus-4-1-20250805-v1:0", "claude-opus-4-1@20250805", false),
    m("claude-opus-4-5", "claude-opus-4-5-20251101", "us.anthropic.claude-opus-4-5-20251101-v1:0", "claude-opus-4-5@20251101", false),
    m("claude-opus-4-6", "claude-opus-4-6", "us.anthropic.claude-opus-4-6-v1", "claude-opus-4-6", true),
    m("claude-opus-4-7", "claude-opus-4-7", "us.anthropic.claude-opus-4-7", "claude-opus-4-7", true),
    m("claude-opus-4-8", "claude-opus-4-8", "us.anthropic.claude-opus-4-8", "claude-opus-4-8", true),
    m("claude-opus-5", "claude-opus-5", "us.anthropic.claude-opus-5", "claude-opus-5", true),
    m("claude-opus-5-5", "claude-opus-5-5", "us.anthropic.claude-opus-5-5", "claude-opus-5-5", true),
    m("claude-fable-5", "claude-fable-5", "us.anthropic.claude-fable-5", "claude-fable-5", true),
    m("claude-fable-5-1", "claude-fable-5-1", "us.anthropic.claude-fable-5-1", "claude-fable-5-1", true),
    m("claude-fable-5-2", "claude-fable-5-2", "us.anthropic.claude-fable-5-2", "claude-fable-5-2", true),
    m("claude-mythos-5", "claude-mythos-5", "", "", true),
    m("claude-mythos-5-1", "claude-mythos-5-1", "", "", true),
    m("claude-mythos-5-2", "claude-mythos-5-2", "", "", true),
];

pub(crate) const TIER_DEFAULTS: [&str; 4] = ["claude-sonnet-4-5", "claude-opus-5-5", "claude-haiku-4-5", "claude-fable-5-2"];

const REGION_PREFIXES: [&str; 7] = ["us", "eu", "apac", "jp", "au", "us-gov", "global"];

fn catalog(id: &str) -> Option<&'static Model> {
    CATALOG.iter().find(|model| model.id == id)
}

fn region_prefix(region: &str) -> &'static str {
    if region.starts_with("us-gov-") {
        "us-gov"
    } else if region.starts_with("us-") {
        "us"
    } else if region.starts_with("eu-") {
        "eu"
    } else if region.starts_with("ap-") {
        "apac"
    } else {
        "global"
    }
}

fn with_prefix(id: &str, prefix: &str) -> String {
    let base = id.rsplit_once('/').map_or(id, |(_, tail)| tail);
    for current in REGION_PREFIXES {
        if base.starts_with(&format!("{current}.anthropic.")) {
            return id.replacen(&format!("{current}."), &format!("{prefix}."), 1);
        }
    }
    if id.starts_with("anthropic.") {
        return format!("{prefix}.{id}");
    }
    id.to_string()
}

pub fn bedrock_fallbacks(region: &str) -> [String; 4] {
    let prefix = region_prefix(region);
    TIER_DEFAULTS.map(|id| with_prefix(catalog(id).map_or("", |model| model.bedrock), prefix))
}

pub fn vertex_fallbacks() -> [String; 4] {
    TIER_DEFAULTS.map(|id| catalog(id).map_or("", |model| model.vertex).to_string())
}

fn names_version(id: &str, needle: &str) -> bool {
    let mut from = 0;
    while let Some(found) = id[from..].find(needle) {
        let at = from + found;
        let rest = id[at + needle.len()..].as_bytes();
        let minor = rest.first() == Some(&b'-')
            && rest.get(1).is_some_and(u8::is_ascii_digit)
            && match rest.get(2) {
                Some(c) if c.is_ascii_digit() => !rest.get(3).is_some_and(u8::is_ascii_digit),
                _ => true,
            };
        if !rest.first().is_some_and(u8::is_ascii_digit) && !minor {
            return true;
        }
        from = at + 1;
    }
    false
}

fn bedrock_auto(discovered: &[String], tier: usize, region: &str) -> Option<String> {
    let needle = catalog(TIER_DEFAULTS[tier])?.first_party;
    let prefix = format!("{}.", region_prefix(region));
    discovered
        .iter()
        .find(|id| id.starts_with(&prefix) && names_version(id, needle))
        .or_else(|| discovered.iter().find(|id| names_version(id, needle)))
        .cloned()
}

pub fn bedrock_tiers(discovered: &[String], region: &str) -> [(String, String); 4] {
    let fallbacks = bedrock_fallbacks(region);
    let pins = existing_pins();
    std::array::from_fn(|tier| {
        let start = pins[tier]
            .clone()
            .or_else(|| bedrock_auto(discovered, tier, region))
            .unwrap_or_else(|| fallbacks[tier].clone());
        (start, fallbacks[tier].clone())
    })
}

pub fn vertex_tiers() -> [(String, String); 4] {
    let fallbacks = vertex_fallbacks();
    let pins = existing_pins();
    std::array::from_fn(|tier| (pins[tier].clone().unwrap_or_else(|| fallbacks[tier].clone()), fallbacks[tier].clone()))
}

pub fn bedrock_candidates(discovered: &[String], tier: usize) -> Vec<String> {
    let mut ids: Vec<String> = discovered
        .iter()
        .filter(|id| id.to_lowercase().contains(TIER_KEYS[tier]))
        .cloned()
        .collect();
    ids.sort();
    ids.reverse();
    ids
}

pub fn bedrock_discovered_count(discovered: &[String], tier: usize) -> usize {
    bedrock_candidates(discovered, tier).len()
}

pub fn vertex_candidates(tier: usize) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for model in &CATALOG {
        if !model.vertex.is_empty() && model.vertex.to_lowercase().contains(TIER_KEYS[tier]) && !ids.iter().any(|id| id == model.vertex) {
            ids.push(model.vertex.to_string());
        }
    }
    ids.sort();
    ids.reverse();
    ids
}

pub fn existing_pins() -> [Option<String>; 4] {
    ["ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_FABLE_MODEL"]
        .map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}

fn env_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| !value.is_empty())
}

fn canonical(model: &str) -> String {
    let id = model.to_lowercase();
    let id = id.strip_suffix("[1m]").unwrap_or(&id).to_string();
    let exact = |candidate: &str| {
        CATALOG
            .iter()
            .find(|model| [model.first_party, model.bedrock, model.vertex].iter().any(|known| !known.is_empty() && *known == candidate))
            .map(|model| model.id.to_string())
    };
    if let Some(found) = exact(&id) {
        return found;
    }
    for prefix in REGION_PREFIXES {
        if prefix != "us" && id.starts_with(&format!("{prefix}.anthropic.")) {
            if let Some(found) = exact(&format!("us{}", &id[prefix.len()..])) {
                return found;
            }
            break;
        }
    }
    const ORDER: [&str; 20] = [
        "claude-fable-5-2", "claude-fable-5-1", "claude-fable-5", "claude-mythos-5-2", "claude-mythos-5-1", "claude-mythos-5", "claude-opus-5-5", "claude-opus-5",
        "claude-opus-4-8", "claude-opus-4-7", "claude-opus-4-6", "claude-opus-4-5", "claude-opus-4-1", "", "claude-sonnet-5-5",
        "claude-sonnet-5", "claude-sonnet-4-6", "claude-sonnet-4-5", "", "",
    ];
    for name in &ORDER[..13] {
        if id.contains(name) {
            return name.to_string();
        }
    }
    if bare_major(&id, "claude-opus-4") {
        return "claude-opus-4-0".into();
    }
    for name in &ORDER[14..18] {
        if id.contains(name) {
            return name.to_string();
        }
    }
    if bare_major(&id, "claude-sonnet-4") {
        return "claude-sonnet-4-0".into();
    }
    for name in [
        "claude-haiku-5-5", "claude-haiku-4-5", "claude-3-7-sonnet", "claude-3-5-sonnet", "claude-3-5-haiku", "claude-3-opus",
        "claude-3-sonnet", "claude-3-haiku",
    ] {
        if id.contains(name) {
            return name.to_string();
        }
    }
    match id.len().checked_sub(9) {
        Some(at) if id.as_bytes()[at] == b'-' && id[at + 1..].bytes().all(|c| c.is_ascii_digit()) => id[..at].to_string(),
        _ => id,
    }
}

fn bare_major(id: &str, stem: &str) -> bool {
    let mut from = 0;
    while let Some(found) = id[from..].find(stem) {
        let at = from + found + stem.len();
        let rest = id[at..].as_bytes();
        let minor = rest.first() == Some(&b'-')
            && rest.get(1).is_some_and(u8::is_ascii_digit)
            && !rest.get(2).is_some_and(u8::is_ascii_digit);
        if !minor {
            return true;
        }
        from = at;
    }
    false
}

pub fn supports_1m(model: &str) -> bool {
    if env_set("CLAUDE_CODE_DISABLE_1M_CONTEXT") {
        return false;
    }
    let id = canonical(model);
    if id.contains("claude-3-") || ["claude-opus-4-0", "claude-opus-4-1", "claude-opus-4-5", "claude-haiku-4-5"].contains(&id.as_str()) {
        return false;
    }
    if catalog(&id).is_some_and(|model| model.beta_1m) {
        return true;
    }
    let third_party_only = env_set("CLAUDE_CODE_USE_BEDROCK")
        || (env_set("CLAUDE_CODE_USE_VERTEX")
            && !["CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_USE_ANTHROPIC_AWS", "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "CLAUDE_CODE_USE_MANTLE"]
                .iter()
                .any(|name| env_set(name)));
    !third_party_only
}

pub fn with_1m(model: &str) -> String {
    if model.to_lowercase().ends_with("[1m]") {
        model.to_string()
    } else {
        format!("{model}[1m]")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    Auth,
    Permission,
    Model,
    Network,
    Other,
}

pub type Probe = Result<(), Reason>;

pub enum Verified {
    Ok { identity: String, profiles: Vec<String>, note: Option<String> },
    Failed { error: String, command: Option<String> },
}

fn failed(error: impl Into<String>) -> Verified {
    Verified::Failed { error: error.into(), command: None }
}

pub(crate) fn extra_roots(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    crate::api::ca_certs::store::trusting(builder)
}

// Never fall back to Client::default(): it follows redirects, including
// 307/308 responses that replay a POST body containing a refresh token.
pub(crate) fn credential_client(builder: reqwest::ClientBuilder) -> reqwest::Result<reqwest::Client> {
    extra_roots(builder)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

fn client() -> reqwest::Client {
    static CLIENT: std::sync::LazyLock<reqwest::Client> =
        std::sync::LazyLock::new(|| credential_client(reqwest::Client::builder()).expect("failed to initialize provider HTTP client"));
    CLIENT.clone()
}

fn node_os() -> (&'static str, String) {
    (crate::platform::node_platform(), crate::platform::os_release())
}

fn stainless_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    }
}

fn stainless_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "MacOS",
        "linux" => "Linux",
        "windows" => "Windows",
        other => other,
    }
}

fn anthropic_headers(session_id: Option<&str>, timeout_secs: u32) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("accept", "application/json".to_string()),
        ("content-type", "application/json".to_string()),
        ("user-agent", format!("claude-cli/{} (external, cli)", crate::config::VERSION)),
        ("anthropic-version", "2023-06-01".to_string()),
        ("x-app", "cli".to_string()),
    ];
    if let Some(id) = session_id {
        headers.push(("x-claude-code-session-id", id.to_string()));
    }
    headers.extend([
        ("x-stainless-arch", stainless_arch().to_string()),
        ("x-stainless-lang", "js".to_string()),
        ("x-stainless-os", stainless_os().to_string()),
        ("x-stainless-package-version", "0.128.0".to_string()),
        ("x-stainless-retry-count", "0".to_string()),
        ("x-stainless-runtime", "node".to_string()),
        ("x-stainless-runtime-version", "v26.3.0".to_string()),
        ("x-stainless-timeout", timeout_secs.to_string()),
    ]);
    headers
}

fn probe_reason(status: u16) -> Probe {
    match status {
        200..=299 | 429 => Ok(()),
        401 => Err(Reason::Auth),
        403 => Err(Reason::Permission),
        400 | 404 => Err(Reason::Model),
        _ => Err(Reason::Other),
    }
}

fn wire_model(model: &str) -> &str {
    if model.to_lowercase().ends_with("[1m]") {
        &model[..model.len() - 4]
    } else {
        model
    }
}

fn host_of(url: &reqwest::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(data);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn uri_encode(text: &str, keep_slash: bool) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') || (keep_slash && byte == b'/') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[derive(Clone)]
pub struct AwsCreds {
    id: String,
    secret: String,
    token: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn sigv4(
    creds: &AwsCreds,
    region: &str,
    service: &str,
    amz_date: &str,
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(String, String)],
    payload_hash: &str,
) -> String {
    let mut sorted: Vec<&(String, String)> = headers.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_headers: String =
        sorted.iter().map(|(name, value)| format!("{name}:{}\n", value.split_whitespace().collect::<Vec<_>>().join(" "))).collect();
    let signed: Vec<&str> = sorted.iter().map(|(name, _)| name.as_str()).collect();
    let signed = signed.join(";");
    let mut pairs: Vec<(String, String)> = query.iter().map(|(k, v)| (uri_encode(k, false), uri_encode(v, false))).collect();
    pairs.sort();
    let canonical_query = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    let request = format!("{method}\n{}\n{canonical_query}\n{canonical_headers}\n{signed}\n{payload_hash}", uri_encode(path, true));
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(request.as_bytes()));
    let mut key = hmac_sha256(format!("AWS4{}", creds.secret).as_bytes(), date.as_bytes());
    for part in [region, service, "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    let signature = hex(&hmac_sha256(&key, to_sign.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}", creds.id)
}

fn amz_date() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

#[derive(Debug)]
struct AwsError {
    name: String,
    message: String,
}

fn aws_error(name: &str, message: impl Into<String>) -> AwsError {
    AwsError { name: name.to_string(), message: message.into() }
}

fn home() -> std::path::PathBuf {
    dirs::home_dir().unwrap_or_default()
}

fn read_ini(path: &std::path::Path) -> Vec<(String, Vec<(String, String)>)> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut sections: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            sections.push((name.trim().to_string(), Vec::new()));
        } else if let (Some((key, value)), Some(section)) = (line.split_once('='), sections.last_mut()) {
            section.1.push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    sections
}

fn aws_files() -> (std::path::PathBuf, std::path::PathBuf) {
    let config = std::env::var("AWS_CONFIG_FILE").map(Into::into).unwrap_or_else(|_| home().join(".aws").join("config"));
    let credentials =
        std::env::var("AWS_SHARED_CREDENTIALS_FILE").map(Into::into).unwrap_or_else(|_| home().join(".aws").join("credentials"));
    (config, credentials)
}

pub fn shared_config_region() -> Option<String> {
    let profile = std::env::var("AWS_PROFILE").ok().filter(|name| !name.trim().is_empty()).unwrap_or_else(|| "default".into());
    let (config, _) = aws_files();
    read_ini(&config)
        .into_iter()
        .filter(|(name, _)| name.strip_prefix("profile ").map(str::trim).unwrap_or(name) == profile)
        .find_map(|(_, pairs)| pairs.into_iter().find(|(key, _)| key == "region").map(|(_, value)| value))
        .filter(|region| !region.is_empty())
}

pub fn aws_profiles() -> Vec<String> {
    let (config, credentials) = (home().join(".aws").join("config"), home().join(".aws").join("credentials"));
    let mut names: Vec<String> = Vec::new();
    for (path, strip) in [(config, true), (credentials, false)] {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        for line in text.lines() {
            let Some(rest) = line.strip_prefix('[') else { continue };
            let Some(end) = rest.find(']') else { continue };
            let mut name = &rest[..end];
            if strip {
                if let Some(stripped) = name.strip_prefix("profile") {
                    if stripped.starts_with(char::is_whitespace) {
                        name = stripped.trim_start();
                    }
                }
            }
            let name = name.trim();
            if !name.is_empty() && !name.starts_with("sso-session ") && !names.iter().any(|known| known == name) {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    names
}

pub(crate) fn aws_profile(profile: &str) -> Vec<(String, String)> {
    let (config, credentials) = aws_files();
    let mut values: Vec<(String, String)> = Vec::new();
    let sections = read_ini(&config);
    for (name, pairs) in &sections {
        if (name == "default" && profile == "default") || name.strip_prefix("profile ").map(str::trim) == Some(profile) {
            values.extend_from_slice(pairs);
        }
    }
    for (name, pairs) in read_ini(&credentials) {
        if name == profile {
            for (key, value) in pairs {
                values.retain(|(existing, _)| *existing != key);
                values.push((key, value));
            }
        }
    }
    if let Some((_, session)) = values.iter().rev().find(|(key, _)| key == "sso_session") {
        if let Some((_, fields)) = sections.into_iter().find(|(name, _)| name.strip_prefix("sso-session ") == Some(session.as_str())) {
            values.extend(fields.into_iter().filter(|(key, _)| matches!(key.as_str(), "sso_region" | "sso_start_url")));
        }
    }
    values
}

fn profile_creds(profile: &str) -> Result<AwsCreds, AwsError> {
    let values = aws_profile(profile);
    let get = |key: &str| values.iter().rev().find(|(name, _)| name == key).map(|(_, value)| value.clone());
    match (get("aws_access_key_id"), get("aws_secret_access_key")) {
        (Some(id), Some(secret)) => Ok(AwsCreds { id, secret, token: get("aws_session_token") }),
        _ => Err(aws_error(
            "CredentialsProviderError",
            format!("Could not resolve credentials using profile: [{profile}] in configuration/credentials file(s)."),
        )),
    }
}

fn default_chain_creds() -> Result<AwsCreds, AwsError> {
    if let (Ok(id), Ok(secret)) = (std::env::var("AWS_ACCESS_KEY_ID"), std::env::var("AWS_SECRET_ACCESS_KEY")) {
        if !id.is_empty() && !secret.is_empty() {
            return Ok(AwsCreds { id, secret, token: std::env::var("AWS_SESSION_TOKEN").ok().filter(|token| !token.is_empty()) });
        }
    }
    let profile = std::env::var("AWS_PROFILE").ok().filter(|name| !name.is_empty()).unwrap_or_else(|| "default".into());
    profile_creds(&profile).map_err(|_| aws_error("CredentialsProviderError", "Could not load credentials from any providers"))
}

#[derive(Clone)]
pub enum BedrockAuth {
    Profile(String),
    Bearer(String),
    Keys { id: String, secret: String, token: Option<String> },
    Environment,
}

#[derive(Clone)]
pub struct Bedrock {
    pub auth: BedrockAuth,
    pub region: String,
    pub session_id: Option<String>,
}

const AWS_SDK_VERSION: &str = "3.936.0";
const BEDROCK_TIMEOUT: &str = "Bedrock setup verification timed out";

fn chain_timeout() -> Duration {
    Duration::from_millis(crate::env_registry::env_int("CLAUDE_CODE_AWS_CHAIN_RESOLVE_TIMEOUT_MS").unwrap_or(60_000) as u64)
}

impl Bedrock {
    fn wizard_creds(&self) -> Option<Result<AwsCreds, AwsError>> {
        match &self.auth {
            BedrockAuth::Profile(name) => Some(profile_creds(name)),
            BedrockAuth::Keys { id, secret, token } => Some(Ok(AwsCreds { id: id.clone(), secret: secret.clone(), token: token.clone() })),
            BedrockAuth::Bearer(_) | BedrockAuth::Environment => None,
        }
    }

    fn endpoint(&self, service: &str, default_host: &str) -> String {
        let specific = format!("AWS_ENDPOINT_URL_{}", service.to_uppercase());
        std::env::var(&specific)
            .ok()
            .filter(|url| !url.is_empty())
            .or_else(|| std::env::var("AWS_ENDPOINT_URL").ok().filter(|url| !url.is_empty()))
            .unwrap_or_else(|| format!("https://{default_host}.{}.amazonaws.com", self.region))
    }

    async fn aws_call(
        &self,
        creds: &AwsCreds,
        service: &str,
        api: &str,
        method: reqwest::Method,
        base: &str,
        query: &[(String, String)],
        body: Option<(&str, &str)>,
    ) -> Result<(u16, reqwest::header::HeaderMap, String), AwsError> {
        let mut url = reqwest::Url::parse(base).map_err(|error| aws_error("TypeError", error.to_string()))?;
        if url.path().is_empty() {
            url.set_path("/");
        }
        {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        if query.is_empty() {
            url.set_query(None);
        }
        let (platform, release) = node_os();
        let user_agent = format!("aws-sdk-js/{AWS_SDK_VERSION} ua/2.1 os/{platform}#{release} lang/js md/nodejs#26.3.0 api/{api}#{AWS_SDK_VERSION} m/E,e");
        let invocation = uuid::Uuid::new_v4().to_string();
        let payload = body.map_or("", |(_, text)| text);
        let payload_hash = sha256_hex(payload.as_bytes());
        let mut attempt = 1;
        loop {
            let date = amz_date();
            let mut signed: Vec<(String, String)> = Vec::new();
            if let Some((content_type, text)) = body {
                signed.push(("content-type".into(), content_type.into()));
                signed.push(("content-length".into(), text.len().to_string()));
            }
            signed.push(("x-amz-user-agent".into(), format!("aws-sdk-js/{AWS_SDK_VERSION}")));
            signed.push(("host".into(), host_of(&url)));
            signed.push(("amz-sdk-invocation-id".into(), invocation.clone()));
            signed.push(("amz-sdk-request".into(), format!("attempt={attempt}; max=3")));
            signed.push(("x-amz-date".into(), date.clone()));
            if let Some(token) = &creds.token {
                signed.push(("x-amz-security-token".into(), token.clone()));
            }
            signed.push(("x-amz-content-sha256".into(), payload_hash.clone()));
            let authorization = sigv4(creds, &self.region, service, &date, method.as_str(), url.path(), query, &signed, &payload_hash);
            let mut headers: Vec<(String, String)> = Vec::new();
            for (name, value) in &signed {
                headers.push((name.clone(), value.clone()));
                if name == "x-amz-user-agent" {
                    headers.push(("user-agent".into(), user_agent.clone()));
                }
            }
            headers.push(("authorization".into(), authorization));
            headers.push(("connection".into(), "close".into()));
            let sent = super::aws_http::send(
                method.clone(),
                url.as_str(),
                &headers,
                body.map(|_| payload.to_string()),
                Duration::from_secs(30),
            )
            .await;
            let retryable = match sent {
                Ok(response) => {
                    if response.status < 500 || attempt == 3 {
                        return Ok((response.status, response.headers, response.body));
                    }
                    None
                }
                Err(error) if attempt == 3 => Some(error),
                Err(_) => None,
            };
            if let Some(error) = retryable {
                return Err(network_error(error));
            }
            tokio::time::sleep(Duration::from_millis(100 << (attempt - 1))).await;
            attempt += 1;
        }
    }

    async fn caller_identity(&self, creds: &AwsCreds) -> Result<String, AwsError> {
        let base = self.endpoint("sts", "sts");
        let (status, _, text) = self
            .aws_call(
                creds,
                "sts",
                "sts",
                reqwest::Method::POST,
                &base,
                &[],
                Some(("application/x-www-form-urlencoded", "Action=GetCallerIdentity&Version=2011-06-15")),
            )
            .await?;
        if status >= 300 {
            let code = xml_tag(&text, "Code").unwrap_or_else(|| "UnknownError".into());
            let message = xml_tag(&text, "Message").unwrap_or_default();
            return Err(aws_error(&code, message));
        }
        Ok(xml_tag(&text, "Arn").or_else(|| xml_tag(&text, "UserId")).unwrap_or_else(|| "(unknown)".into()))
    }

    async fn inference_profiles(&self, creds: &AwsCreds) -> Result<Vec<String>, AwsError> {
        let base = format!("{}/inference-profiles", self.endpoint("bedrock", "bedrock").trim_end_matches('/'));
        let mut found = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = Vec::new();
            if let Some(next) = &token {
                query.push(("nextToken".to_string(), next.clone()));
            }
            query.push(("type".to_string(), "SYSTEM_DEFINED".to_string()));
            let (status, headers, text) = self.aws_call(creds, "bedrock", "bedrock", reqwest::Method::GET, &base, &query, None).await?;
            let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            if status >= 300 {
                let kind = headers
                    .get("x-amzn-errortype")
                    .and_then(|value| value.to_str().ok())
                    .map(|value| value.split(':').next().unwrap_or(value).to_string())
                    .or_else(|| parsed.get("__type").and_then(Value::as_str).map(|kind| kind.rsplit('#').next().unwrap_or(kind).to_string()))
                    .unwrap_or_else(|| "UnknownError".into());
                let message = parsed
                    .get("message")
                    .or_else(|| parsed.get("Message"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                return Err(aws_error(&kind, message));
            }
            for summary in parsed.get("inferenceProfileSummaries").and_then(Value::as_array).into_iter().flatten() {
                if let Some(id) = summary.get("inferenceProfileId").and_then(Value::as_str) {
                    if id.contains("anthropic") {
                        found.push(id.to_string());
                    }
                }
            }
            token = parsed.get("nextToken").and_then(Value::as_str).map(str::to_string);
            if token.is_none() {
                return Ok(found);
            }
        }
    }

    pub async fn verify(&self) -> Verified {
        if let BedrockAuth::Bearer(_) = &self.auth {
            return self.verify_bearer().await;
        }
        let limit = chain_timeout();
        let work = async {
            let creds = match self.wizard_creds() {
                Some(resolved) => resolved?,
                None => default_chain_creds()?,
            };
            let identity = self.caller_identity(&creds).await?;
            let profiles = self.inference_profiles(&creds).await?;
            Ok::<_, AwsError>((identity, profiles))
        };
        match tokio::time::timeout(limit, work).await {
            Ok(Ok((identity, profiles))) => Verified::Ok { identity, profiles, note: None },
            Ok(Err(error)) => self.describe(error, limit),
            Err(_) => self.describe(aws_error("Error", BEDROCK_TIMEOUT), limit),
        }
    }

    fn describe(&self, error: AwsError, limit: Duration) -> Verified {
        let AwsError { name, message } = error;
        if message == BEDROCK_TIMEOUT {
            return failed(format!(
                "Timed out after {}s waiting for AWS. Check your network and proxy settings; if a credential helper needs longer to prompt you, raise CLAUDE_CODE_AWS_CHAIN_RESOLVE_TIMEOUT_MS.",
                limit.as_millis().div_ceil(1000)
            ));
        }
        if name == "TimeoutError" {
            return failed("A request to AWS timed out. Check your network and proxy settings, then try again.");
        }
        let profile = match &self.auth {
            BedrockAuth::Profile(name) => Some(name.clone()),
            _ => None,
        };
        let sso = profile.as_ref().map(|name| format!("aws sso login --profile {name}"));
        match name.as_str() {
            "CredentialsProviderError" => match &profile {
                Some(name) => Verified::Failed {
                    error: format!("Could not load credentials for profile \"{name}\". If this is an SSO profile, run:"),
                    command: sso,
                },
                None => failed(format!("No AWS credentials found. {message}")),
            },
            "ExpiredTokenException" | "TokenRefreshRequired" => match &profile {
                Some(_) => Verified::Failed { error: "SSO session expired. Run:".into(), command: sso },
                None => failed(format!("Credentials expired. {message}")),
            },
            "ForbiddenException" => match &profile {
                Some(name) => failed(format!(
                    "SSO portal denied access to the role for profile \"{name}\". The permission set may have been revoked — check your AWS access portal."
                )),
                None => failed(format!("Forbidden. {message}")),
            },
            "AccessDeniedException" => failed(format!("Access denied. Your IAM role needs bedrock:ListInferenceProfiles permission. {message}")),
            "UnrecognizedClientException" | "InvalidSignatureException" => failed(format!("Invalid credentials. {message}")),
            "UnknownEndpoint" | "ENOTFOUND" => {
                failed(format!("Cannot reach AWS in region \"{}\". Check the region name and your network.", self.region))
            }
            _ => failed(format!("{name}: {message}")),
        }
    }

    async fn verify_bearer(&self) -> Verified {
        let model = bedrock_fallbacks(&self.region)[2].clone();
        match self.probe(&model).await {
            Ok(()) => Verified::Ok {
                identity: "Bedrock API key".into(),
                profiles: Vec::new(),
                note: Some(format!("Test request to {model} succeeded.")),
            },
            Err(Reason::Auth) => failed("Invalid Bedrock API key. Check the key and try again."),
            Err(Reason::Permission) => {
                failed("API key was rejected. Your IAM policy may be missing bedrock:CallWithBearerToken or bedrock:InvokeModel.")
            }
            Err(Reason::Model) => Verified::Ok {
                identity: "Bedrock API key".into(),
                profiles: Vec::new(),
                note: Some(format!(
                    "The key works, but {model} is not enabled in your account. Pin a model you have access to on the next step."
                )),
            },
            Err(Reason::Network) => {
                failed(format!("Could not reach Bedrock in region \"{}\". Check the region name and your network.", self.region))
            }
            Err(Reason::Other) => failed("The test request failed. Check the key and region."),
        }
    }

    pub async fn probe(&self, model: &str) -> Probe {
        enum Signer {
            Bearer(String),
            Keys(AwsCreds),
        }
        let signer = match &self.auth {
            BedrockAuth::Bearer(token) => Signer::Bearer(token.clone()),
            _ => match self.wizard_creds() {
                Some(Ok(creds)) => Signer::Keys(creds),
                Some(Err(_)) => return Err(Reason::Auth),
                None => match std::env::var("AWS_BEARER_TOKEN_BEDROCK").ok().filter(|token| !token.is_empty()) {
                    Some(token) => Signer::Bearer(token),
                    // The SDK resolves its default chain inside the request,
                    // so a missing credential surfaces without a status.
                    None => match default_chain_creds() {
                        Ok(creds) => Signer::Keys(creds),
                        Err(_) => return Err(Reason::Network),
                    },
                },
            },
        };
        let base = std::env::var("ANTHROPIC_BEDROCK_BASE_URL")
            .ok()
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| format!("https://bedrock-runtime.{}.amazonaws.com", self.region));
        let path_model = wire_model(model);
        let Ok(url) = reqwest::Url::parse(&format!("{}/model/{path_model}/invoke", base.trim_end_matches('/'))) else {
            return Err(Reason::Network);
        };
        let body = r#"{"max_tokens":1,"messages":[{"role":"user","content":"."}],"anthropic_version":"bedrock-2023-05-31"}"#;
        let mut request = client().post(url.clone()).timeout(Duration::from_secs(600));
        let headers = anthropic_headers(self.session_id.as_deref(), 600);
        match signer {
            Signer::Bearer(token) => {
                request = request.header("authorization", format!("Bearer {token}"));
                for (name, value) in &headers {
                    request = request.header(*name, value.as_str());
                }
            }
            Signer::Keys(creds) => {
                let date = amz_date();
                let payload_hash = sha256_hex(body.as_bytes());
                let mut signed: Vec<(String, String)> = headers
                    .iter()
                    .filter(|(name, _)| *name != "user-agent")
                    .map(|(name, value)| (name.to_string(), value.clone()))
                    .collect();
                signed.push(("host".into(), host_of(&url)));
                signed.push(("x-amz-date".into(), date.clone()));
                signed.push(("x-amz-content-sha256".into(), payload_hash.clone()));
                if let Some(token) = &creds.token {
                    signed.push(("x-amz-security-token".into(), token.clone()));
                }
                let authorization = sigv4(&creds, &self.region, "bedrock", &date, "POST", url.path(), &[], &signed, &payload_hash);
                request = request.header("authorization", authorization);
                for (name, value) in &headers {
                    request = request.header(*name, value.as_str());
                }
                for (name, value) in &signed {
                    if name.starts_with("x-amz-") {
                        request = request.header(name.as_str(), value.as_str());
                    }
                }
            }
        }
        request = request.header("connection", "keep-alive").header("accept-encoding", "gzip, deflate, br, zstd").body(body);
        match request.send().await {
            Ok(response) => probe_reason(response.status().as_u16()),
            Err(_) => Err(Reason::Network),
        }
    }
}

fn network_error(error: super::aws_http::Error) -> AwsError {
    let text = match error {
        super::aws_http::Error::Timeout => return aws_error("TimeoutError", "socket hang up"),
        super::aws_http::Error::Network(text) => text,
    };
    if text.contains("failed to lookup") {
        return aws_error("ENOTFOUND", text);
    }
    aws_error("Error", text)
}

fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&format!("</{tag}>"))? + start;
    Some(text[start..end].trim().to_string())
}

#[derive(Clone)]
pub enum VertexAuth {
    Adc,
    ServiceAccount(String),
    Environment,
}

#[derive(Clone)]
pub struct Vertex {
    pub auth: VertexAuth,
    pub project: String,
    pub region: String,
    pub session_id: Option<String>,
}

const CLOUD_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const NO_DEFAULT_CREDENTIALS: &str =
    "Could not load the default credentials. Browse to https://cloud.google.com/docs/authentication/getting-started for more information.";

enum GoogleSource {
    ServiceAccount { email: String, key: String },
    User { client_id: String, client_secret: String, refresh_token: String },
    Metadata,
}

fn gcloud_dir() -> std::path::PathBuf {
    std::env::var("CLOUDSDK_CONFIG").ok().filter(|dir| !dir.is_empty()).map(Into::into).unwrap_or_else(|| home().join(".config").join("gcloud"))
}

fn parse_google_file(text: &str) -> Result<GoogleSource, String> {
    let value: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    crate::api::lane::google_credentials::validate(&value)?;
    let field = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_string);
    match field("type").as_deref() {
        Some("service_account") => match (field("client_email"), field("private_key")) {
            (Some(email), Some(key)) => Ok(GoogleSource::ServiceAccount { email, key }),
            _ => Err("The incoming JSON object does not contain a client_email field".into()),
        },
        Some("authorized_user") => match (field("client_id"), field("client_secret"), field("refresh_token")) {
            (Some(client_id), Some(client_secret), Some(refresh_token)) => Ok(GoogleSource::User { client_id, client_secret, refresh_token }),
            _ => Err("The incoming JSON object does not contain a client_id field".into()),
        },
        other => Err(format!(
            "The incoming JSON object does not have the \"service_account\", \"authorized_user\" type, but \"{}\" type.",
            other.unwrap_or("undefined")
        )),
    }
}

fn metadata_base() -> String {
    let host = std::env::var("GCE_METADATA_IP")
        .ok()
        .filter(|host| !host.is_empty())
        .or_else(|| std::env::var("GCE_METADATA_HOST").ok().filter(|host| !host.is_empty()))
        .unwrap_or_else(|| "169.254.169.254".into());
    let host = if host.starts_with("http://") || host.starts_with("https://") { host } else { format!("http://{host}") };
    format!("{}/computeMetadata/v1", host.trim_end_matches('/'))
}

async fn metadata_get(path: &str, query: &str) -> Result<String, String> {
    metadata_fetch(path, query, Duration::from_secs(60)).await
}

async fn metadata_fetch(path: &str, query: &str, limit: Duration) -> Result<String, String> {
    let url = format!("{}/{path}{query}", metadata_base());
    let response = client()
        .get(url)
        .timeout(limit)
        .header("metadata-flavor", "Google")
        .header("connection", "keep-alive")
        .header("user-agent", "Bun/1.4.4")
        .header("accept", "*/*")
        .header("accept-encoding", "gzip, deflate, br, zstd")
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if response.headers().get("metadata-flavor").and_then(|value| value.to_str().ok()) != Some("Google") {
        return Err("Invalid response from metadata service: incorrect Metadata-Flavor header.".into());
    }
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Unsuccessful response status code. Request failed with status code {}", status.as_u16()));
    }
    Ok(text)
}

async fn metadata_available() -> bool {
    match std::env::var("METADATA_SERVER_DETECTION").map(|value| value.trim().to_lowercase()).as_deref() {
        Ok("assume-present") => return true,
        Ok("none") => return false,
        Ok("bios-only") => return gce_bios(),
        _ => {}
    }
    metadata_fetch("instance", "", Duration::from_secs(3)).await.is_ok()
}

fn gce_bios() -> bool {
    ["/sys/class/dmi/id/bios_vendor", "/sys/class/dmi/id/bios_date"]
        .iter()
        .any(|path| std::fs::read_to_string(path).is_ok_and(|text| text.contains("Google")))
}

async fn google_source(auth: &VertexAuth) -> Result<GoogleSource, String> {
    if let VertexAuth::ServiceAccount(path) = auth {
        let text = std::fs::read_to_string(path).map_err(|_| format!("ENOENT: no such file or directory, open '{path}'"))?;
        return parse_google_file(&text);
    }
    for name in ["GOOGLE_APPLICATION_CREDENTIALS", "google_application_credentials"] {
        if let Some(path) = std::env::var(name).ok().filter(|path| !path.is_empty()) {
            let text = std::fs::read_to_string(&path).map_err(|_| {
                format!("The file at {path} does not exist, or it is not a file. ENOENT: no such file or directory, lstat '{path}'")
            })?;
            return parse_google_file(&text);
        }
    }
    if let Ok(text) = std::fs::read_to_string(gcloud_dir().join("application_default_credentials.json")) {
        return parse_google_file(&text);
    }
    if metadata_available().await {
        return Ok(GoogleSource::Metadata);
    }
    Err(NO_DEFAULT_CREDENTIALS.into())
}

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

async fn google_token_post(body: String, accept: &str) -> Result<String, String> {
    let response = client()
        .post(GOOGLE_TOKEN_URL)
        .timeout(Duration::from_secs(30))
        .header("accept", accept)
        .header("user-agent", "google-api-nodejs-client/10.6.2")
        .header("x-goog-api-client", "gl-node/26.3.0")
        .header("content-type", "application/x-www-form-urlencoded;charset=UTF-8")
        .header("connection", "keep-alive")
        .header("accept-encoding", "gzip, deflate, br, zstd")
        .body(body)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        let error = value.get("error").and_then(Value::as_str).unwrap_or("unknown_error");
        let description = value.get("error_description").and_then(Value::as_str).unwrap_or_default();
        return Err(if description.is_empty() { error.to_string() } else { format!("{error}: {description}") });
    }
    value.get("access_token").and_then(Value::as_str).map(str::to_string).ok_or_else(|| "No access token in response.".into())
}

async fn google_token(source: &GoogleSource) -> Result<String, String> {
    match source {
        GoogleSource::Metadata => {
            let query = format!("?scopes={}", uri_encode(CLOUD_SCOPE, false));
            let text = metadata_get("instance/service-accounts/default/token", &query).await?;
            let value: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
            value.get("access_token").and_then(Value::as_str).map(str::to_string).ok_or_else(|| "No access token in response.".into())
        }
        GoogleSource::ServiceAccount { email, key } => {
            let iat = chrono::Utc::now().timestamp();
            let header = b64url(br#"{"alg":"RS256"}"#);
            let claims = json!({"iss": email, "scope": CLOUD_SCOPE, "aud": GOOGLE_TOKEN_URL, "exp": iat + 3600, "iat": iat});
            let claims = b64url(claims.to_string().as_bytes());
            let input = format!("{header}.{claims}");
            let signature = rsa::sign_sha256(key, input.as_bytes())?;
            let assertion = format!("{input}.{}", b64url(&signature));
            google_token_post(format!(
                "grant_type={}&assertion={}",
                uri_encode("urn:ietf:params:oauth:grant-type:jwt-bearer", false),
                uri_encode(&assertion, false)
            ), "application/json")
            .await
        }
        GoogleSource::User { client_id, client_secret, refresh_token } => {
            google_token_post(format!(
                "refresh_token={}&client_id={}&client_secret={}&grant_type=refresh_token",
                uri_encode(refresh_token, false),
                uri_encode(client_id, false),
                uri_encode(client_secret, false)
            ), "*/*")
            .await
        }
    }
}

impl Vertex {
    fn base_url(&self) -> String {
        if let Some(base) = std::env::var("ANTHROPIC_VERTEX_BASE_URL").ok().filter(|url| !url.is_empty()) {
            return base;
        }
        let host = match self.region.as_str() {
            "global" => "https://aiplatform.googleapis.com".to_string(),
            "us" | "eu" => format!("https://aiplatform.{}.rep.googleapis.com", self.region),
            region => format!("https://{region}-aiplatform.googleapis.com"),
        };
        format!("{host}/v1")
    }

    pub async fn verify(&self) -> Verified {
        let resolve = async {
            let source = google_source(&self.auth).await?;
            google_token(&source).await?;
            let email = match &source {
                GoogleSource::ServiceAccount { email, .. } => Some(email.clone()),
                GoogleSource::Metadata => metadata_get("instance/service-accounts/default/email", "").await.ok(),
                GoogleSource::User { .. } => None,
            };
            Ok::<_, String>(email)
        };
        let identity = match tokio::time::timeout(Duration::from_millis(12_000), resolve).await {
            Ok(Ok(email)) => email.unwrap_or_else(|| match &self.auth {
                VertexAuth::ServiceAccount(path) => format!("service account ({path})"),
                _ => "Application Default Credentials".into(),
            }),
            Ok(Err(message)) => return self.describe(&message),
            Err(_) => return self.describe("Timed out waiting for GCP credentials"),
        };
        let model = vertex_fallbacks()[2].clone();
        let note = match self.probe(&model).await {
            Ok(()) => format!("Test request to {model} succeeded."),
            Err(Reason::Auth) => {
                return failed("Got a token, but Vertex AI rejected it. The credential may lack the cloud-platform scope.");
            }
            Err(Reason::Permission) => {
                return failed(format!(
                    "Permission denied calling Vertex AI in project \"{}\". The principal needs the aiplatform.endpoints.predict permission (Vertex AI User role), and the Vertex AI API must be enabled.",
                    self.project
                ));
            }
            Err(Reason::Model) => format!(
                "Credentials work, but {model} returned not-found in {}. Pin a model you have access to on the next step, or try the 'global' region.",
                self.region
            ),
            Err(Reason::Network) => {
                return failed(format!(
                    "Could not reach Vertex AI in region \"{}\". Check the region name and your network.",
                    self.region
                ));
            }
            Err(Reason::Other) => {
                format!("Credentials work, but the test request to {model} failed. You can pin a different model on the next step.")
            }
        };
        Verified::Ok { identity, profiles: Vec::new(), note: Some(note) }
    }

    fn describe(&self, message: &str) -> Verified {
        const ADC_LOGIN: &str = "gcloud auth application-default login";
        let lower = message.to_lowercase();
        if lower.contains("enoent") || lower.contains("no such file") {
            if let VertexAuth::ServiceAccount(path) = &self.auth {
                if message.contains(path.as_str()) {
                    return failed(format!("Service account key file not found: {path}"));
                }
            }
            let named = ["GOOGLE_APPLICATION_CREDENTIALS", "google_application_credentials"]
                .iter()
                .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()).map(|value| (*name, value)));
            if let Some((name, path)) = named {
                if !matches!(self.auth, VertexAuth::ServiceAccount(_)) && message.contains(&format!("The file at {path} does not exist")) {
                    return failed(format!("Key file named by {name} not found: {path}"));
                }
            }
        }
        if lower.contains("could not load the default credentials") {
            return match self.auth {
                VertexAuth::Adc => Verified::Failed { error: "No Application Default Credentials found. Run:".into(), command: Some(ADC_LOGIN.into()) },
                _ => failed(
                    "No GCP credentials found in the environment. Set GOOGLE_APPLICATION_CREDENTIALS or run gcloud auth application-default login.",
                ),
            };
        }
        if lower.contains("invalid_grant") || lower.contains("token has been expired") || lower.contains("reauth") {
            return match self.auth {
                VertexAuth::ServiceAccount(_) => failed(
                    "Service account credentials have been revoked or expired. Obtain a new key file from GCP IAM (IAM → Service Accounts → Keys → Add Key).",
                ),
                VertexAuth::Adc => Verified::Failed { error: "GCP credentials expired. Run:".into(), command: Some(ADC_LOGIN.into()) },
                VertexAuth::Environment => failed(
                    "GCP credentials in the environment have expired or been revoked. Refresh them (gcloud auth application-default login for ADC, or replace the GOOGLE_APPLICATION_CREDENTIALS key file).",
                ),
            };
        }
        if lower.contains("unable to detect a project id") {
            return failed("Could not determine a GCP project from the credentials. Go back and set the project ID explicitly.");
        }
        if lower.contains("timed out waiting for gcp") {
            return Verified::Failed {
                error: "Timed out resolving GCP credentials (no ADC, no key file, and no GCE metadata server).".into(),
                command: matches!(self.auth, VertexAuth::Adc).then(|| ADC_LOGIN.into()),
            };
        }
        failed(message)
    }

    pub async fn probe(&self, model: &str) -> Probe {
        let token = match google_source(&self.auth).await {
            Ok(source) => google_token(&source).await.map_err(|_| Reason::Network)?,
            Err(_) => return Err(Reason::Network),
        };
        let url = format!(
            "{}/projects/{}/locations/{}/publishers/anthropic/models/{}:rawPredict",
            self.base_url().trim_end_matches('/'),
            self.project,
            self.region,
            wire_model(model)
        );
        let mut request = client().post(url).timeout(Duration::from_secs(15)).header("authorization", format!("Bearer {token}"));
        for (name, value) in anthropic_headers(self.session_id.as_deref(), 15) {
            request = request.header(name, value);
        }
        let body = r#"{"max_tokens":1,"messages":[{"role":"user","content":"."}],"anthropic_version":"vertex-2023-10-16"}"#;
        match request.header("connection", "keep-alive").header("accept-encoding", "gzip, deflate, br, zstd").body(body).send().await {
            Ok(response) => probe_reason(response.status().as_u16()),
            Err(_) => Err(Reason::Network),
        }
    }
}

mod rsa {
    use crate::boring_pem::PrivateKey;

    pub fn sign_sha256(pem: &str, message: &[u8]) -> Result<Vec<u8>, String> {
        let random = ring::rand::SystemRandom::new();
        match crate::boring_pem::read_private_key(pem)? {
            PrivateKey::Rsa { key, der } => match ring::signature::RsaKeyPair::from_der(&der) {
                Ok(pair) => {
                    let mut out = vec![0u8; pair.public().modulus_len()];
                    pair.sign(&ring::signature::RSA_PKCS1_SHA256, &random, message, &mut out)
                        .map_err(|_| "RSA signing failed".to_string())?;
                    Ok(out)
                }
                Err(_) => key.sign_sha256(message),
            },
            PrivateKey::Ec { key, pkcs8 } => {
                let ring_pair = pkcs8.filter(|_| key.curve() == crate::ecdsa_small::P256).and_then(|pkcs8| {
                    ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &random).ok()
                });
                match ring_pair {
                    Some(pair) => pair.sign(&random, message).map(|signature| signature.as_ref().to_vec()).map_err(|_| "ECDSA signing failed".to_string()),
                    None => key.sign_sha256(message),
                }
            }
        }
    }
}
