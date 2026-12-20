pub mod admin_request;
pub mod contributing;
pub mod credit_offer;
// Compatibility scenarios without an active CLI entry point.
#[cfg(test)]
pub mod credits_model;
#[cfg(test)]
pub mod juniper_tide;
pub mod last_known;
pub mod limit_ui;
pub mod low_priority;
#[cfg(test)]
pub mod reset_grants;

use std::future::Future;
use std::time::Duration;

use serde_json::{json, Value};

const OAUTH_BETA: &str = "oauth-2025-04-20";
pub const SEP: &str = " \u{b7} ";

pub(crate) fn rollout(name: &str) -> serde_json::Map<String, Value> {
    match crate::config::growthbook_feature(name) {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    }
}

pub(crate) fn rollout_version(config: &serde_json::Map<String, Value>) -> f64 {
    config.get("version").and_then(Value::as_f64).filter(|v| v.is_finite()).unwrap_or(0.0)
}

pub(crate) fn line(config: &serde_json::Map<String, Value>, key: &str, fallback: &str) -> String {
    match config.get(key) {
        Some(Value::String(text)) if !text.trim().is_empty() => text.clone(),
        _ => fallback.to_string(),
    }
}

pub(crate) fn subscriber() -> bool {
    crate::tools::remote_trigger::claude_ai_subscriber()
}

pub(crate) fn plan() -> Option<String> {
    crate::oauth::load().and_then(|stored| stored.subscription_type)
}

pub(crate) fn tier() -> Option<String> {
    crate::oauth::load().and_then(|stored| stored.rate_limit_tier)
}

fn account_field(key: &str) -> Option<String> {
    crate::config::global_oauth_account()?.get(key)?.as_str().filter(|v| !v.is_empty()).map(str::to_string)
}

pub(crate) fn account_uuid() -> Option<String> {
    account_field("accountUuid")
}

pub(crate) fn organization_uuid() -> Option<String> {
    account_field("organizationUuid")
}

pub(crate) fn usage_based() -> bool {
    account_field("billingType").as_deref() == Some("usage_based")
}

pub(crate) fn profile_scope() -> bool {
    crate::oauth::load().is_some_and(|stored| stored.scopes.iter().any(|s| s == "user:profile"))
}

pub(crate) fn essential_traffic() -> bool {
    crate::config::essential_traffic_only()
}

pub(crate) fn first_party() -> bool {
    crate::tips::provider() == "firstParty"
}

pub(crate) fn claude_ai_login() -> bool {
    let set = |name: &str| std::env::var(name).is_ok_and(|value| !value.trim().is_empty());
    !set("ANTHROPIC_AUTH_TOKEN")
        && !set("CLAUDE_CODE_OAUTH_TOKEN")
        && !set("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR")
        && crate::oauth::load().is_some_and(|stored| stored.scopes.iter().any(|s| s == "user:inference"))
}

pub(crate) fn session_ingress() -> bool {
    std::env::var("CLAUDE_CODE_SESSION_ACCESS_TOKEN").is_ok_and(|token| !token.is_empty())
}

pub(crate) fn background() -> bool {
    crate::bg_rv::background_session()
}

pub(crate) fn hosted() -> bool {
    crate::bridge::repl::enabled() || session_ingress()
}

pub(crate) fn wall_capable() -> bool {
    subscriber()
        && !usage_based()
        && first_party()
        && crate::transcript::interactive()
        && !background()
}

pub(crate) use crate::util::now_ms_frac as now_ms;

pub(crate) fn parse_ms(text: Option<&str>) -> Option<f64> {
    let text = text?;
    chrono::DateTime::parse_from_rfc3339(text).ok().map(|at| at.timestamp_millis() as f64)
}

pub(crate) fn when(seconds: f64, zone: bool, hours: bool, date: bool) -> Option<String> {
    crate::quota_state::reset_time(seconds, zone, hours, date)
}

pub(crate) fn limit_name(window: &str) -> String {
    if window == "seven_day_sonnet" && matches!(plan().as_deref(), Some("pro" | "enterprise")) {
        return "weekly limit".into();
    }
    crate::quota_state::limit_name(window).unwrap_or(window).to_string()
}

#[derive(Clone, Debug, Default)]
pub struct Fill {
    pub kind: Option<String>,
    pub kind_resets: Option<String>,
    pub held: Option<String>,
    pub returns: Option<String>,
    pub done: Option<String>,
    pub left: Option<i64>,
    pub date: Option<String>,
    pub deadline: Option<String>,
    pub week: Option<String>,
    pub limits: Option<String>,
    pub percent: Option<i64>,
    pub limit: Option<String>,
}

pub fn fill(template: &str, values: &Fill) -> String {
    let capital = values.kind.as_ref().map(|kind| {
        let mut chars = kind.chars();
        chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
    });
    let resets = values.left.map(|left| match left {
        0 => "no resets".to_string(),
        1 => "1 reset".to_string(),
        n => format!("{n} resets"),
    });
    let table: Vec<(&str, Option<String>)> = vec![
        ("{kind}", values.kind.clone()),
        ("{Kind}", capital),
        ("{kindResets}", values.kind_resets.clone()),
        ("{held}", values.held.clone()),
        ("{returns}", values.returns.clone()),
        ("{done}", values.done.clone()),
        ("{left}", values.left.map(|n| n.to_string())),
        ("{resets}", resets),
        ("{date}", values.date.clone()),
        ("{deadline}", values.deadline.clone()),
        ("{week}", values.week.clone()),
        ("{limits}", values.limits.clone()),
        ("{percent}", values.percent.map(|n| n.to_string())),
        ("{limit}", values.limit.clone()),
    ];
    let missing: Vec<&str> =
        table.iter().filter(|entry| entry.1.is_none() && template.contains(entry.0)).map(|entry| entry.0).collect();
    let mut text = if missing.is_empty() {
        template.to_string()
    } else {
        let kept: Vec<&str> = template.split(SEP).filter(|part| !missing.iter().any(|key| part.contains(key))).collect();
        let mut trimmed = if kept.is_empty() {
            let clause = regex::Regex::new(r" \([^)]*\{[A-Za-z]+\}[^)]*\)").expect("static regex");
            clause.replace_all(template, "").into_owned()
        } else {
            kept.join(SEP)
        };
        for key in &missing {
            trimmed = trimmed.replace(key, "\u{2026}");
        }
        trimmed
    };
    for (key, value) in &table {
        if let Some(value) = value {
            text = text.replace(key, value);
        }
    }
    text
}

pub fn fill_date(template: &str, date: Option<&str>) -> String {
    if !template.contains("{date}") {
        return template.to_string();
    }
    if let Some(date) = date {
        return template.replace("{date}", date);
    }
    let kept: Vec<&str> = template.split(SEP).filter(|part| !part.contains("{date}")).collect();
    if kept.is_empty() { template.replace("{date}", "later") } else { kept.join(SEP) }
}

pub(crate) fn truncate(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

#[derive(Clone, Debug, PartialEq)]
pub enum CallError {
    NoAuth(String),
    Failed,
}

#[derive(Clone, Debug, Default)]
pub struct Answer {
    pub status: u16,
    pub body: Option<Value>,
    pub retry_after_ms: Option<f64>,
}

impl Answer {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

fn base_url() -> String {
    crate::oauth::endpoints().map(|endpoints| endpoints.base_api_url).unwrap_or_else(|_| "https://api.anthropic.com".into())
}

fn token() -> Option<String> {
    std::env::var("CLAUDE_CODE_OAUTH_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty())
        .or_else(|| crate::oauth::load().map(|stored| stored.access_token).filter(|t| !t.is_empty()))
}

pub async fn call(
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
    headers: &[(&str, String)],
    timeout: Duration,
) -> Result<Answer, CallError> {
    let path = if path.contains(":orgUUID") {
        let Some(org) = organization_uuid() else { return Err(CallError::NoAuth("No organization UUID".into())) };
        path.replace(":orgUUID", &org)
    } else {
        path.to_string()
    };
    let Some(first) = token() else { return Err(CallError::NoAuth("Not signed in to claude.ai".into())) };
    let url = format!("{}{path}", base_url());
    let send = |token: String| {
        let mut builder = crate::cloud::http_client()
            .request(method.clone(), &url)
            .header("accept", "application/json, text/plain, */*")
            .header("user-agent", format!("claude-cli/{} (external, cli)", crate::config::VERSION))
            .header("authorization", format!("Bearer {token}"))
            .header("anthropic-beta", OAUTH_BETA)
            .timeout(timeout);
        for (name, value) in headers {
            builder = builder.header(*name, value);
        }
        if let Some(body) = body {
            builder = builder.json(body);
        }
        builder.send()
    };
    let mut response = send(first.clone()).await.map_err(|_| CallError::Failed)?;
    if response.status() == reqwest::StatusCode::UNAUTHORIZED && crate::oauth::refresh_stored(true).await {
        if let Some(fresh) = token().filter(|fresh| *fresh != first) {
            response = send(fresh).await.map_err(|_| CallError::Failed)?;
        }
    }
    let status = response.status().as_u16();
    let retry_after_ms = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|seconds| seconds.is_finite())
        .map(|seconds| seconds * 1000.0);
    let text = response.text().await.map_err(|_| CallError::Failed)?;
    Ok(Answer { status, body: serde_json::from_str(&text).ok(), retry_after_ms })
}

#[derive(Clone, Debug, PartialEq)]
pub enum UsageRead {
    Plain,
    KindFountain,
    Windows,
    CedarEmber,
    AtWall { surface: String },
    StarryWaterfall { surface: String },
}

impl UsageRead {
    pub fn path(&self) -> String {
        match self {
            UsageRead::Plain => "/api/oauth/usage".into(),
            UsageRead::KindFountain => "/api/oauth/usage?kind_fountain=1".into(),
            UsageRead::Windows => "/api/oauth/usage?skip_spend=1".into(),
            UsageRead::CedarEmber => "/api/oauth/usage?cedar_ember=1&skip_spend=1".into(),
            UsageRead::AtWall { surface } => {
                if credit_offer::enabled() {
                    format!("/api/oauth/usage?at_wall=1&starry_waterfall={surface}&skip_spend=1")
                } else {
                    "/api/oauth/usage?at_wall=1&skip_spend=1".into()
                }
            }
            UsageRead::StarryWaterfall { surface } => format!("/api/oauth/usage?starry_waterfall={surface}&skip_spend=1"),
        }
    }
}

const USAGE_FIELDS: [&str; 9] =
    ["five_hour", "seven_day", "seven_day_oauth_apps", "seven_day_opus", "seven_day_sonnet", "cinder_cove", "wattle_ember", "extra_usage", "limits"];

pub fn usage_answered(body: &Value) -> bool {
    body.as_object().is_some_and(|map| USAGE_FIELDS.iter().any(|key| map.contains_key(*key)))
}

#[derive(Clone, Debug)]
pub enum UsageOutcome {
    Answered(Value),
    NoProfileScope,
    NotAuthorized,
    Failed,
}

pub async fn read_usage(read: &UsageRead, tag: &str) -> UsageOutcome {
    if !profile_scope() {
        return UsageOutcome::NoProfileScope;
    }
    match call(reqwest::Method::GET, &read.path(), None, &[], Duration::from_secs(5)).await {
        Ok(answer) if answer.ok() => match answer.body {
            Some(body) if usage_answered(&body) => UsageOutcome::Answered(body),
            _ => {
                warn(&format!("[{tag}] status fetch returned a fieldless or non-object body (in-band error)"));
                UsageOutcome::Failed
            }
        },
        Ok(answer) if answer.status == 401 || answer.status == 403 => UsageOutcome::NotAuthorized,
        Ok(answer) => {
            warn(&format!("[{tag}] status fetch failed: Request failed with status code {}", answer.status));
            UsageOutcome::Failed
        }
        Err(_) => UsageOutcome::Failed,
    }
}

pub async fn within<T>(ms: u64, future: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(Duration::from_millis(ms), future).await.ok()
}

pub(crate) fn warn(message: &str) {
    crate::skills::debug_log_at("WARN", message);
}

pub(crate) fn debug(message: &str) {
    crate::skills::debug_log_line(message);
}

pub(crate) async fn reset_rate_limits(body: Value, timeout_ms: u64) -> Result<Answer, CallError> {
    let Some(org) = organization_uuid() else { return Err(CallError::NoAuth("no OAuth organization".into())) };
    call(
        reqwest::Method::POST,
        &format!("/api/organizations/{org}/reset_rate_limits"),
        Some(&body),
        &[("content-type", "application/json".into())],
        Duration::from_millis(timeout_ms),
    )
    .await
}

pub(crate) fn object_or_empty(value: Option<&Value>) -> Value {
    value.filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}))
}

pub(crate) fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

pub(crate) fn whole(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(Value::as_f64).filter(|n| n.fract() == 0.0 && *n >= 0.0).map(|n| n as i64)
}

pub(crate) fn one_of(value: Option<&Value>, values: &[&str], fallback: &str) -> String {
    match value.and_then(Value::as_str) {
        Some(text) if values.contains(&text) => text.to_string(),
        _ => fallback.to_string(),
    }
}

pub(crate) fn token_id(text: &str) -> bool {
    (1..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(crate) fn grant_id(text: &str) -> bool {
    (1..=40).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub(crate) fn account_epoch() -> String {
    format!("{}:{}", account_uuid().unwrap_or_default(), organization_uuid().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_drops_parts_naming_a_missing_value() {
        let values = Fill { kind: Some("weekly reset".into()), left: Some(2), ..Default::default() };
        assert_eq!(fill("/limit-reset to use your {kind} \u{b7} {left} left \u{b7} use by {date}", &values), "/limit-reset to use your weekly reset \u{b7} 2 left");
        assert_eq!(fill("{Kind} kept", &values), "Weekly reset kept");
        assert_eq!(fill("Reset used \u{b7} {resets} left", &Fill { left: Some(1), ..Default::default() }), "Reset used \u{b7} 1 reset left");
    }

    #[test]
    fn fill_date_drops_or_says_later() {
        assert_eq!(fill_date("Weekly reset used \u{b7} available again {date}", None), "Weekly reset used");
        assert_eq!(fill_date("available {date}", None), "available later");
        assert_eq!(fill_date("available {date}", Some("Dec 8")), "available Dec 8");
    }
}
