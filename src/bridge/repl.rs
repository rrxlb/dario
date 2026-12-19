use crate::util::ValueExt;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::Digest;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use uuid::Uuid;

use crate::bridge::api;
use crate::bridge::recovery::{self, Close};
use crate::bridge::worker::{Inbound, Registered, WorkerConfig, WorkerTransport};
use crate::config;

pub(crate) fn api_base() -> String {
    crate::oauth::endpoints().map(|endpoints| endpoints.base_api_url).unwrap_or_else(|_| "https://api.anthropic.com".to_string())
}
const ACCEPT: &str = "application/json, text/plain, */*";
const ACCEPT_ENCODING: &str = "gzip, compress, deflate, br";
const SESSIONS_BETA: &str = "ccr-byoc-2025-07-29";
const PLATFORM: &str = "claude_code_cli";
const TAG: &str = "remote-control-repl";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const PRESENCE_INTERVAL: Duration = Duration::from_secs(5);

pub const ACTIVE_LEAD: &str = "/remote-control is active";
pub const ACTIVE_TAIL: &str = " \u{b7} Continue here, on your phone, or at ";
pub const DISCONNECTED: &str = "Remote Control disconnected.";

static STARTUP: Mutex<Option<String>> = Mutex::new(None);
static ACTIVE: Mutex<Option<Arc<Shared>>> = Mutex::new(None);
static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn request_at_startup(name: String) {
    *STARTUP.lock() = Some(name);
}

pub fn take_startup_request() -> Option<String> {
    STARTUP.lock().take()
}

pub fn enabled() -> bool {
    ENABLED.load(std::sync::atomic::Ordering::SeqCst)
}

pub fn connected() -> bool {
    ACTIVE.lock().as_ref().is_some_and(|shared| {
        shared.link.lock().is_some() && !shared.torn_down.load(std::sync::atomic::Ordering::SeqCst)
    })
}

pub fn session_url(cse: &str) -> String {
    format!("https://claude.ai/code/{}", api::session_form(cse))
}

pub(crate) fn attribution_url() -> Option<String> {
    if crate::env_registry::env_bool("CLAUDE_CODE_SUPPRESS_SESSION_ATTRIBUTION")
        || crate::config::merged_setting("attribution").is_some_and(|v| v["sessionUrl"] == false) { return None; }
    let id = if crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") {
        if std::env::var("SESSION_INGRESS_URL").is_ok_and(|s| s.contains("localhost")) { return None; }
        std::env::var("CLAUDE_CODE_REMOTE_SESSION_ID").ok()?
    } else {
        let active = ACTIVE.lock();
        let shared = active.as_ref().filter(|s| !s.torn_down.load(std::sync::atomic::Ordering::SeqCst))?;
        let link = shared.link.lock();
        link.as_ref()?.cse.clone()
    };
    (!id.is_empty() && !id.contains("_local_") && id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))).then(|| session_url(&id))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    Private,
    Shared,
    Unknown,
}

pub const SHARE_CHECK_BUDGET: Duration = Duration::from_millis(5000);

fn share_of(body: &Value) -> Share {
    match body.str_at("effective_visibility") {
        Some("private" | "sealed_owner_only") => Share::Private,
        Some("org_shared" | "sign_in_shared") => Share::Shared,
        _ => Share::Unknown,
    }
}

pub async fn share_check(cse: &str, within: Duration) -> Share {
    if !crate::cloud::first_party_base_url() {
        return Share::Unknown;
    }
    match tokio::time::timeout(within, api::get_share(&api_base(), cse, within)).await {
        Ok(Ok(body)) => share_of(&body),
        Ok(Err(_)) => Share::Unknown,
        Err(_) => {
            crate::skills::debug_log_line("[bridge:repl] Share lookup failed: share lookup timed out");
            Share::Unknown
        }
    }
}

pub fn switch_notice(share: Share) -> Option<&'static str> {
    match share {
        Share::Private => None,
        Share::Shared => Some("Remote Control disconnected: it was connected to a session with a share link, and this terminal is moving to another conversation. Run /remote-control to connect again."),
        Share::Unknown => Some("Remote Control disconnected: this terminal is moving to another conversation, and it could not check whether the connected session has a share link. Run /remote-control to connect again."),
    }
}

pub const LANDING_NOTICE: &str = "Remote Control disconnected: this terminal isn't on the conversation it was connected to, and it could not check whether that session has a share link. Run /remote-control to connect again.";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FailureKind {
    Terminal,
    Auth,
}

#[derive(Clone, Debug)]
pub struct Failure {
    pub detail: String,
    pub kind: FailureKind,
    pub was_connected: bool,
}

impl Failure {
    fn terminal(detail: impl Into<String>) -> Failure {
        Failure { detail: detail.into(), kind: FailureKind::Terminal, was_connected: false }
    }

    fn auth(detail: impl Into<String>) -> Failure {
        Failure { detail: detail.into(), kind: FailureKind::Auth, was_connected: false }
    }

    pub fn transcript(&self) -> String {
        let detail = &self.detail;
        let names_recovery = ["/login", "/remote-control", "restart", "policy", "update"]
            .iter()
            .any(|word| detail.contains(word));
        let tail = match self.kind {
            FailureKind::Auth if detail.contains("/login") => "",
            FailureKind::Auth => " \u{2014} run /login to restore Remote Control",
            FailureKind::Terminal if names_recovery => "",
            FailureKind::Terminal => " \u{2014} run /remote-control to reconnect",
        };
        let detail = if detail.is_empty() { String::new() } else { format!(" \u{2014} {detail}") };
        format!("Remote Control disconnected{detail}{tail}")
    }

    pub fn notice(&self) -> (String, String) {
        let lead = if self.was_connected { "Remote Control disconnected" } else { "Remote Control failed" };
        let detail = if self.detail.is_empty() { "/remote-control" } else { &self.detail };
        (lead.to_string(), format!(" \u{b7} {detail}"))
    }
}

static SETTLED: parking_lot::Mutex<std::collections::VecDeque<String>> = parking_lot::const_mutex(std::collections::VecDeque::new());

fn read_receipts() -> bool {
    crate::config::growthbook_feature("tengu_humble_petal") != Some(Value::Bool(false))
}

fn settle(event_id: &str) {
    if !read_receipts() {
        return;
    }
    let mut settled = SETTLED.lock();
    settled.push_back(event_id.to_lowercase());
    if settled.len() > 64 {
        settled.pop_front();
    }
}

#[derive(Default)]
struct PromptIds(std::collections::VecDeque<uuid::Uuid>);

impl PromptIds {
    fn repeated(&mut self, id: Option<&str>) -> bool {
        let Some(id) = id.and_then(|id| uuid::Uuid::parse_str(id).ok()) else { return false };
        if self.0.contains(&id) { return true; }
        if self.0.len() == 64 { self.0.pop_front(); }
        self.0.push_back(id);
        false
    }
}

#[test]
fn a_redelivered_prompt_after_reconnect_is_not_sent_twice() {
    let mut seen = PromptIds::default();
    let first = "12121212-1212-4121-8121-1212121212ab";
    assert!(!seen.repeated(Some(first)));
    assert!(seen.repeated(Some(&first.to_uppercase())));
    assert!(!seen.repeated(Some("12121212-1212-4121-8121-1212121212ac")));
    assert!(!seen.repeated(None));
    assert!(!seen.repeated(None));
}

fn settled_contains(event_id: &str) -> bool {
    if !read_receipts() {
        return false;
    }
    let wanted = event_id.to_lowercase();
    SETTLED.lock().iter().any(|id| *id == wanted)
}

fn close_reason(code: u16, reason: Option<&str>) -> String {
    match code {
        4090 => match reason {
            Some("superseded_by_worker") => "another connection took over this session (usually another device or Claude Code session) \u{2014} this device is standing down (code 4090)".into(),
            Some("session_not_active") => "this session was ended or archived from another device or app (code 4090)".into(),
            Some("session_not_found") => "the server no longer reports this session \u{2014} it may have been deleted from another device or app (code 4090)".into(),
            Some("epoch_stale") => "the session worker registration went stale \u{2014} no active worker holds it (code 4090)".into(),
            _ => "this connection is no longer the active worker for the session (code 4090)".into(),
        },
        4091 => "transport init failed (code 4091)".into(),
        4092 => "connection dropped \u{2014} no close reason from server (code 4092)".into(),
        4093 => "presence heartbeats to the server kept failing (code 4093)".into(),
        4094 => "worker credential expired or rejected (code 4094)".into(),
        401 => "auth token expired (code 401)".into(),
        403 => "server rejected connection (code 403)".into(),
        404 => "session not found on server (code 404)".into(),
        _ => format!("code {code}"),
    }
}

fn oauth_request(builder: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
    builder
        .header("accept", ACCEPT)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-client-platform", PLATFORM)
        .header("user-agent", api::user_agent())
        .header("accept-encoding", ACCEPT_ENCODING)
        .header("connection", "close")
        .timeout(HTTP_TIMEOUT)
}

async fn read(response: reqwest::Response) -> (u16, Value) {
    let status = response.status().as_u16();
    let text = response.text().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

async fn signed_post(url: &str, body: &Value) -> Result<Option<(u16, Value)>, Failure> {
    signed_post_timeout(url, body, HTTP_TIMEOUT).await
}

pub(crate) async fn signed_post_timeout(url: &str, body: &Value, timeout: Duration) -> Result<Option<(u16, Value)>, Failure> {
    let Some(token) = api::access_token().await else {
        return Err(Failure::auth("Signed out of Claude \u{2014} run /login, then /remote-control"));
    };
    let send = |token: String| {
        let request = oauth_request(api::client().post(url), &token).timeout(timeout).json(body);
        async move {
            match request.send().await {
                Ok(response) => Some(read(response).await),
                Err(_) => None,
            }
        }
    };
    let answer = send(token.clone()).await;
    if matches!(answer, Some((401, _))) && crate::oauth::refresh_stored(true).await {
        let token = crate::cloud::claude_ai_token().unwrap_or(token);
        return Ok(send(token).await);
    }
    Ok(answer)
}

fn transient(status: u16) -> bool {
    matches!(status, 408 | 429) || status >= 500
}

pub(crate) async fn create_code_session(title: &str, cwd: &str, model: &str, tags: &[String]) -> Result<String, Failure> {
    let body = json!({
        "title": title,
        "bridge": {},
        "tags": tags,
        "config": {"cwd": cwd, "model": model},
    });
    let url = format!("{}/v1/code/sessions", api_base());
    crate::privacy::json(&url, crate::privacy::Purpose::Cloud, &body).await.map_err(Failure::terminal)?;
    let mut last = None;
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(500 << attempt)).await;
        }
        match signed_post(&url, &body).await? {
            Some((200 | 201, data)) => {
                let id = data.pointer("/session/id").and_then(Value::as_str).unwrap_or_default();
                if id.starts_with("cse_") && id.len() > 4 {
                    return Ok(id.to_string());
                }
                return Err(Failure::terminal("Session creation failed \u{2014} see debug log"));
            }
            Some((401, _)) => {
                return Err(Failure::auth("Claude.ai login was rejected \u{2014} run /login, then /remote-control"));
            }
            Some((status, _)) if !transient(status) => {
                return Err(Failure::terminal(format!(
                    "Session creation failed (server {status}) \u{2014} see debug log"
                )));
            }
            other => last = other,
        }
    }
    let _ = last;
    Err(Failure::terminal("Session creation failed \u{2014} see debug log"))
}

struct Credentials {
    worker_jwt: String,
    api_base_url: String,
    worker_epoch: u64,
}

fn parse_credentials(data: &Value) -> Option<Credentials> {
    let epoch = match data.get("worker_epoch") {
        Some(Value::Number(number)) => number.as_u64(),
        Some(Value::String(text)) => text.parse().ok(),
        _ => None,
    };
    let jwt = data.str_at("worker_jwt")?;
    let base = data.str_at("api_base_url")?;
    data.f64_at("expires_in")?;
    Some(Credentials { worker_jwt: jwt.to_string(), api_base_url: base.to_string(), worker_epoch: epoch? })
}

const UNEXPECTED_CREDENTIALS: &str = "Remote Control received an unexpected response from the server \u{2014} run /remote-control to retry";

async fn fetch_credentials(cse: &str, reattached: bool) -> Result<Credentials, Failure> {
    let url = format!("{}/v1/code/sessions/{cse}/bridge", api_base());
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(500 << attempt)).await;
        }
        match signed_post(&url, &json!({})).await? {
            Some((200, data)) => {
                return parse_credentials(&data).ok_or_else(|| Failure::terminal(UNEXPECTED_CREDENTIALS));
            }
            Some((401, _)) => {
                return Err(Failure::auth("Claude.ai login expired \u{2014} run /login, then /remote-control"));
            }
            Some((status, _)) if !transient(status) => {
                return Err(Failure::terminal(format!(
                    "Remote Control server rejected the request (HTTP {status}) \u{2014} run /remote-control to retry"
                )));
            }
            _ => {}
        }
    }
    if reattached {
        crate::skills::debug_log_line(&format!("[remote-bridge] Reattach {cse}: /bridge failed after unarchive; surfacing retry prompt"));
        return Err(Failure::terminal(REATTACH_UNREACHABLE));
    }
    Err(Failure::terminal("Remote credentials fetch failed \u{2014} see debug log"))
}

const LOGIN_REJECTED: &str = "Claude.ai login was rejected \u{2014} run /login, then /remote-control";
const NO_OAUTH_TOKEN: &str = "JWT refresh failed: no OAuth token \u{2014} run /login";
const REFRESH_FAILED: &str = "OAuth token refresh failed \u{2014} run /login to re-authenticate";

enum Minted {
    Credentials(Credentials),
    Unreachable,
    Rejected,
    Denied(Failure),
    NoToken,
}

type TokenFuture = std::pin::Pin<Box<dyn Future<Output = Option<String>> + Send>>;
type RefreshFuture = std::pin::Pin<Box<dyn Future<Output = bool> + Send>>;

#[derive(Clone)]
pub(crate) struct Remint {
    base: String,
    token: fn() -> TokenFuture,
    refresh: fn() -> RefreshFuture,
}

impl Remint {
    fn signed_in() -> Remint {
        Remint {
            base: api_base(),
            token: || Box::pin(api::access_token()),
            refresh: || Box::pin(crate::oauth::refresh_stored(true)),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(base: &str, token: fn() -> TokenFuture, refresh: fn() -> RefreshFuture) -> Remint {
        Remint { base: base.to_string(), token, refresh }
    }

    async fn mint(&self, cse: &str) -> Minted {
        let Some(token) = (self.token)().await else { return Minted::NoToken };
        let url = format!("{}/v1/code/sessions/{cse}/bridge", self.base.trim_end_matches('/'));
        let Ok(response) = oauth_request(api::client().post(url), &token).json(&json!({})).send().await else {
            return Minted::Unreachable;
        };
        match read(response).await {
            (200, data) => parse_credentials(&data).map_or_else(|| Minted::Denied(Failure::terminal(UNEXPECTED_CREDENTIALS)), Minted::Credentials),
            (401, _) => Minted::Rejected,
            (status, _) if transient(status) => Minted::Unreachable,
            (status, _) => Minted::Denied(Failure::terminal(format!(
                "Remote Control server rejected the request (HTTP {status}) \u{2014} run /remote-control to retry"
            ))),
        }
    }

    async fn mint_retrying(&self, cse: &str) -> Minted {
        for attempt in 1..=3 {
            let minted = self.mint(cse).await;
            if !matches!(minted, Minted::Unreachable) || attempt == 3 {
                return minted;
            }
            let delay = recovery::jittered(attempt, 500, 4000, recovery::random());
            crate::skills::debug_log_line(&format!(
                "[remote-bridge] fetchRemoteCredentials (recovery) failed (attempt {attempt}/3), retrying in {}ms",
                delay.as_millis()
            ));
            tokio::time::sleep(delay).await;
        }
        Minted::Unreachable
    }

    async fn recover(&self, cse: &str, code: u16, patience: bool) -> Result<Credentials, Failure> {
        let needs_refresh = recovery::needs_oauth_refresh(code);
        let before = (self.token)().await;
        let refreshed = if needs_refresh { (self.refresh)().await } else { true };
        let mut minted = self.mint_retrying(cse).await;
        if needs_refresh && !refreshed && matches!(minted, Minted::Unreachable | Minted::Rejected) {
            let mut adopted = false;
            for attempt in 1..=3 {
                tokio::time::sleep(recovery::jittered(attempt, 2000, u64::MAX, recovery::random())).await;
                let now = (self.token)().await;
                if now.is_some() && now != before {
                    adopted = true;
                    minted = self.mint_retrying(cse).await;
                    break;
                }
            }
            if matches!(minted, Minted::Rejected) && !adopted {
                return Err(Failure::auth(REFRESH_FAILED));
            }
        }
        // A refusal the code's own refresh did not cover gets a late one.
        if matches!(minted, Minted::Rejected) && (!needs_refresh || refreshed) && (self.refresh)().await {
            minted = self.mint_retrying(cse).await;
        }
        if matches!(minted, Minted::Unreachable) {
            minted = self.remint_loop(cse, code, recovery::remint_cap(code, patience)).await;
        }
        match minted {
            Minted::Credentials(credentials) => Ok(credentials),
            Minted::Rejected => Err(Failure::auth(LOGIN_REJECTED)),
            Minted::Denied(failure) => Err(failure),
            Minted::NoToken => Err(Failure::auth(NO_OAUTH_TOKEN)),
            Minted::Unreachable => Err(Failure::terminal(recovery::UNREACHABLE_FOR_30_MINUTES)),
        }
    }

    async fn remint_loop(&self, cse: &str, code: u16, cap: Option<u32>) -> Minted {
        let started = Instant::now();
        let mut unanswered = 0;
        let mut refreshed = false;
        let mut attempt = 1;
        loop {
            tokio::time::sleep(recovery::remint_delay(attempt, recovery::random())).await;
            match self.mint(cse).await {
                Minted::Unreachable => {
                    unanswered += 1;
                    if cap.is_some_and(|cap| unanswered >= cap) {
                        crate::skills::debug_log_line(&format!(
                            "[remote-bridge] Re-mint loop exhausted (code {code}): {unanswered} unreachable attempts, {}s",
                            started.elapsed().as_secs()
                        ));
                        return Minted::Unreachable;
                    }
                }
                Minted::Rejected if !refreshed => {
                    refreshed = true;
                    if (self.refresh)().await {
                        crate::skills::debug_log_line("[remote-bridge] Re-mint rejected after outage \u{2014} OAuth refresh succeeded; retrying with the refreshed credential");
                    } else {
                        return Minted::Rejected;
                    }
                }
                minted => {
                    if matches!(minted, Minted::Credentials(_)) {
                        crate::skills::debug_log_line(&format!(
                            "[remote-bridge] Re-mint loop succeeded (code {code}, attempt {attempt}, {}s)",
                            started.elapsed().as_secs()
                        ));
                    }
                    return minted;
                }
            }
            attempt += 1;
        }
    }
}

async fn session_action(cse: &str, action: &str) -> Option<u16> {
    let token = api::access_token().await?;
    let org = config::global_oauth_account()?
        .get("organizationUuid")?
        .as_str()
        .filter(|value| !value.is_empty())?
        .to_string();
    session_action_as(cse, action, &token, org).await
}

async fn session_action_as(cse: &str, action: &str, token: &str, org: String) -> Option<u16> {
    let url = format!("{}/v1/sessions/{}/{action}", api_base(), api::session_form(cse));
    let response = oauth_request(api::client().post(url), token)
        .header("anthropic-beta", SESSIONS_BETA)
        .header("x-organization-uuid", org)
        .json(&json!({}))
        .send()
        .await
        .ok()?;
    Some(response.status().as_u16())
}

async fn archive(cse: &str) -> Option<u16> {
    session_action(cse, "archive").await
}

async fn archive_abandoned(cse: &str) {
    for attempt in 0..8u32 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis((2_000u64 << (attempt - 1).min(4)).min(30_000))).await;
        }
        if archive(cse).await.is_some_and(|status| (200..300).contains(&status) || status == 409) {
            return;
        }
    }
}

pub async fn archive_stale(cse: &str, owner: &Owner) {
    if !owner.matches(&Owner::of_login()) {
        return;
    }
    if let Some(status) = archive(cse).await {
        crate::skills::debug_log_line(&format!("[remote-bridge] Archived stale session {cse} (status={status})"));
    }
}

pub async fn archive_fork(cse: &str) {
    match archive(cse).await {
        Some(200 | 409) => {}
        status => crate::skills::debug_log_line(&format!(
            "[rc-fork] Could not archive abandoned fork session {cse}: {}",
            status.map_or_else(|| "error".to_string(), |status| status.to_string())
        )),
    }
}

const REATTACH_ENV: [&str; 6] = [
    "CLAUDE_BRIDGE_REATTACH_SESSION",
    "CLAUDE_BRIDGE_REATTACH_SEQ",
    "CLAUDE_BRIDGE_REATTACH_OUTBOUND_ONLY",
    "CLAUDE_BRIDGE_REATTACH_OWNER_ACCT",
    "CLAUDE_BRIDGE_REATTACH_OWNER_ORG",
    "CLAUDE_BRIDGE_REATTACH_NO_BACKFILL",
];

pub fn take_env_reattach() -> Option<Option<Reattach>> {
    let read = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    let cse = read("CLAUDE_BRIDGE_REATTACH_SESSION")?;
    let outbound_only = read("CLAUDE_BRIDGE_REATTACH_OUTBOUND_ONLY").is_some();
    let owner = Owner { account: read("CLAUDE_BRIDGE_REATTACH_OWNER_ACCT"), organization: read("CLAUDE_BRIDGE_REATTACH_OWNER_ORG") };
    for name in REATTACH_ENV {
        std::env::remove_var(name);
    }
    if outbound_only {
        return None;
    }
    let login = Owner::of_login();
    if owner.account.is_some() && login.account.is_some() {
        if !owner.matches(&login) {
            crate::skills::debug_log_line(
                "[bridge:repl] Env-handoff reattach vetoed: the credential store account changed since the handoff was recorded \u{2014} minting fresh, history channels suppressed",
            );
            return Some(None);
        }
        return Some(Some(Reattach { cse, or_fail: false }));
    }
    crate::skills::debug_log_line("[bridge:repl] Env-handoff reattach: owner identity unavailable \u{2014} reattach-or-fail");
    Some(Some(Reattach { cse, or_fail: true }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unarchived {
    Ok,
    Gone(Option<u16>),
    Unknown,
}

fn unarchive_outcome(cse: &str, status: Option<u16>) -> Unarchived {
    let id = cse.strip_prefix("cse_").or_else(|| cse.strip_prefix("session_"));
    if id.is_none_or(str::is_empty) {
        return Unarchived::Gone(None);
    }
    match status {
        Some(status) if status < 300 || status == 409 => Unarchived::Ok,
        Some(status @ (400 | 403 | 404)) => Unarchived::Gone(Some(status)),
        _ => Unarchived::Unknown,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Owner {
    pub account: Option<String>,
    pub organization: Option<String>,
}

impl Owner {
    pub fn of_login() -> Owner {
        let account = config::global_oauth_account();
        let field = |key: &str| {
            account.as_ref().and_then(|account| account.get(key)).and_then(Value::as_str).filter(|value| !value.is_empty()).map(str::to_string)
        };
        Owner { account: field("accountUuid"), organization: field("organizationUuid") }
    }

    pub fn matches(&self, other: &Owner) -> bool {
        self.account.is_some() && self.account == other.account && self.organization == other.organization
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reattach {
    pub cse: String,
    pub or_fail: bool,
}

pub const PREVIOUS_UNAVAILABLE: &str = "Previous session is unavailable \u{2014} run /remote-control to start a new one";
const REATTACH_UNREACHABLE: &str =
    "Couldn't reconnect to your Remote Control session. Retry, or start a fresh session without --resume.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pointer {
    pub cse: String,
    pub seq: u64,
    pub owner: Owner,
}

pub fn pointer_of<'a>(rows: impl IntoIterator<Item = &'a Value, IntoIter: DoubleEndedIterator>) -> Option<Pointer> {
    let row = rows.into_iter().rev().find(|row| row.str_at("type") == Some("bridge-session"))?;
    let text = |key: &str| row.get(key).and_then(Value::as_str).filter(|value| !value.is_empty()).map(str::to_string);
    Some(Pointer {
        cse: text("bridgeSessionId")?,
        seq: row.u64_at("lastSequenceNum").unwrap_or(0),
        owner: Owner { account: text("ownerAccountUuid"), organization: text("ownerOrganizationUuid") },
    })
}

pub fn restored_reattach(pointer: &Pointer, login: &Owner) -> Option<Reattach> {
    let recorded = pointer.owner.account.is_some();
    if recorded && login.account.is_some() && !pointer.owner.matches(login) {
        crate::skills::debug_log_line(
            "[bridge:repl] Restored-pointer reattach vetoed: the credential store account changed since this conversation's pointer was persisted \u{2014} minting fresh, history channels suppressed",
        );
        return None;
    }
    let owned = recorded && pointer.owner.matches(login);
    let fallback = crate::config::growthbook_feature("tengu_sequential_puffin") != Some(Value::Bool(false));
    let or_fail = !owned || !fallback;
    let origin = if owned {
        if or_fail { "restored_owner_match_pinned" } else { "restored_owner_match" }
    } else if recorded {
        "restored_identity_unreadable"
    } else {
        "restored_owner_unknown"
    };
    crate::skills::debug_log_line(&format!(
        "[bridge:repl] Reattaching to persisted bridge session {} at seq {} ({}, {origin})",
        pointer.cse,
        pointer.seq,
        if or_fail { "reattach-or-fail" } else { "fresh-mint fallback" },
    ));
    Some(Reattach { cse: pointer.cse.clone(), or_fail })
}

pub fn cleared_bridge_session_record(local_session: &str) -> Value {
    json!({"type": "bridge-session", "sessionId": local_session, "bridgeSessionId": "", "lastSequenceNum": 0})
}

pub fn now_iso() -> String {
    crate::transcript::now_iso()
}

fn usage_zero() -> Value {
    json!({
        "output_tokens_details": {"thinking_tokens": 0},
        "input_tokens": 0,
        "cache_creation_input_tokens": 0,
        "cache_read_input_tokens": 0,
        "output_tokens": 0,
        "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0},
        "service_tier": "standard",
        "cache_creation": {"ephemeral_1h_input_tokens": 0, "ephemeral_5m_input_tokens": 0},
        "inference_geo": "",
        "iterations": [],
        "speed": "standard",
        "fallback_credit": null,
    })
}

pub fn result_event(cse: &str, user_uuid: Option<&str>, turns: u64, stop_reason: Option<&str>) -> Value {
    let mut value = json!({"type": "result"});
    if let Some(uuid) = user_uuid {
        value["user_message_uuid"] = json!(uuid);
    }
    let fields = json!({
        "duration_ms": 0,
        "duration_api_ms": 0,
        "total_cost_usd": 0,
        "usage": usage_zero(),
        "modelUsage": {},
        "permission_denials": [],
        "session_id": cse,
        "uuid": Uuid::new_v4().to_string(),
    });
    for (key, field) in fields.as_object().unwrap() {
        value[key.as_str()] = field.clone();
    }
    if turns == 0 {
        value["subtype"] = json!("success");
        value["is_error"] = json!(false);
        value["num_turns"] = json!(0);
        value["result"] = json!("");
        value["stop_reason"] = Value::Null;
    } else {
        value["is_error"] = json!(false);
        value["num_turns"] = json!(turns);
        value["stop_reason"] = json!(stop_reason);
        value["terminal_reason"] = json!("completed");
        value["subtype"] = json!("success");
        value["result"] = json!("");
    }
    value
}

pub fn user_event(cse: &str, text: &str, uuid: &str) -> Value {
    json!({
        "type": "user",
        "message": {"role": "user", "content": text},
        "session_id": cse,
        "parent_tool_use_id": null,
        "uuid": uuid,
        "timestamp": now_iso(),
        "origin": {"kind": "human"},
    })
}

#[allow(clippy::too_many_arguments)]
pub fn assistant_event(
    cse: &str,
    raw: &Value,
    id: &str,
    model: &str,
    content: Value,
    stop_reason: Option<&str>,
    usage: &crate::api::Usage,
    answers: Option<&str>,
) -> Value {
    let start = json!({
        "input_tokens": usage.input_tokens,
        "cache_creation_input_tokens": usage.cache_creation_input_tokens,
        "cache_read_input_tokens": usage.cache_read_input_tokens,
    });
    let delta = json!({"output_tokens": usage.output_tokens});
    let message = crate::transcript::echo_assistant_message(
        raw,
        id,
        model,
        content,
        stop_reason,
        crate::transcript::verbose_usage(&start, &delta),
        "stop_details",
    );
    let mut value = json!({
        "type": "assistant",
        "message": message,
        "session_id": cse,
        "parent_tool_use_id": null,
        "uuid": Uuid::new_v4().to_string(),
        "timestamp": now_iso(),
    });
    if let Some(uuid) = answers {
        value["user_message_uuid"] = json!(uuid);
        value["user_message_uuids"] = json!([uuid]);
    }
    value
}

pub fn local_command_event(cse: &str, command: &str, args: &str, text: &str) -> Value {
    json!({
        "type": "assistant",
        "message": {
            "diagnostics": null,
            "id": Uuid::new_v4().to_string(),
            "container": null,
            "model": "<synthetic>",
            "role": "assistant",
            "stop_details": null,
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "type": "message",
            "usage": {
                "output_tokens_details": null,
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_creation_input_tokens": 0,
                "cache_read_input_tokens": 0,
                "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0},
                "service_tier": null,
                "cache_creation": {"ephemeral_1h_input_tokens": 0, "ephemeral_5m_input_tokens": 0},
                "inference_geo": null,
                "iterations": null,
                "speed": null,
                "fallback_credit": null,
            },
            "content": [{"type": "text", "text": text}],
            "context_management": null,
        },
        "parent_tool_use_id": null,
        "local_command_source": format!("<local-command-stdout>{text}</local-command-stdout>"),
        "session_id": cse,
        "uuid": Uuid::new_v4().to_string(),
        "timestamp": now_iso(),
        "local_command_run": {"command": command, "args": args},
    })
}

pub fn local_command_user_events(cse: &str, command: &str, args: &str, text: &str) -> Vec<Value> {
    let user = |content: String| {
        json!({
            "type": "user",
            "message": {"role": "user", "content": content},
            "session_id": cse,
            "parent_tool_use_id": null,
            "uuid": Uuid::new_v4().to_string(),
            "timestamp": now_iso(),
        })
    };
    let mut caveat = user("<local-command-caveat>The command below was run directly in Claude Code, not sent to you as a request, and its output goes straight to the user. It's recorded here as context for later messages.</local-command-caveat>".to_string());
    caveat["isSynthetic"] = json!(true);
    vec![
        caveat,
        user(format!(
            "<command-name>/{command}</command-name>\n            <command-message>{command}</command-message>\n            <command-args>{args}</command-args>"
        )),
        user(format!("<local-command-stdout>{text}</local-command-stdout>")),
    ]
}

pub fn conversation_reset_event(cse: &str) -> Value {
    json!({
        "type": "conversation_reset",
        "session_id": cse,
        "uuid": Uuid::new_v4().to_string(),
    })
}

fn goal_event(cse: &str, goal: Option<&crate::goal::ActiveGoal>) -> Value {
    let value = goal.map(|goal| json!({
        "condition": goal.condition,
        "iterations": goal.iterations,
        "set_at": goal.set_at,
        "origin": goal.origin,
        "last_reason": goal.last_reason,
    }));
    json!({"type": "active_goal", "value": value, "session_id": cse, "uuid": Uuid::new_v4().to_string()})
}

pub(crate) fn publish_goal() {
    mirror_live(|cse| vec![Step::Events(vec![goal_event(cse, crate::goal::active().as_ref())])]);
    if let Some(worker) = super::worker::active() {
        worker.output(&goal_event(worker.transport.session_id(), crate::goal::active().as_ref()));
    }
}

pub fn status_event(cse: &str, permission_mode: &str) -> Value {
    json!({
        "type": "system",
        "subtype": "status",
        "status": null,
        "permissionMode": permission_mode,
        "uuid": Uuid::new_v4().to_string(),
        "session_id": cse,
    })
}

pub fn background_tasks_event(cse: &str) -> Value {
    json!({
        "type": "system",
        "subtype": "background_tasks_changed",
        "tasks": [],
        "uuid": Uuid::new_v4().to_string(),
        "session_id": cse,
    })
}

#[derive(Clone)]
pub struct Profile {
    pub model: String,
    pub permission_mode: String,
    pub effort: String,
    pub slash_commands: Vec<String>,
    pub skills: Vec<String>,
    pub agents: Vec<String>,
    pub product_feedback_disabled: bool,
    pub disable_slash_commands: bool,
}

impl Profile {
    pub fn new(cwd: &std::path::Path, model: &str, permission_mode: &str, effort: &str, disable_slash_commands: bool) -> Profile {
        let (slash, skills, agents) = crate::output::init_inventory(cwd).into_parts();
        const PRINT_ONLY: &[&str] = &[
            "claude-api",
            "agents",
            "auto-mode-setup",
            "heapdump",
            "__remote-workflow",
            "workflow-launch-exec",
            "design-consent",
            "design-revoke",
        ];
        let mut slash_commands: Vec<String> = Vec::new();
        for name in slash.into_iter().filter(|name| !PRINT_ONLY.contains(&name.as_str())) {
            let after: &[&str] = match name.as_str() {
                "dataviz" => &["artifact-diagramming", "artifact-capabilities"],
                "effort" => &["exit"],
                "rename" => &["statusline"],
                _ => &[],
            };
            slash_commands.push(name);
            slash_commands.extend(after.iter().map(|extra| extra.to_string()));
        }
        slash_commands.retain(|name| super::commands::advertised(name));
        let mut repl_skills = Vec::new();
        for name in skills {
            let artifacts = name == "dataviz";
            repl_skills.push(name);
            if artifacts {
                repl_skills.push("artifact-diagramming".into());
                repl_skills.push("artifact-capabilities".into());
            }
        }
        if disable_slash_commands {
            slash_commands.clear();
            repl_skills.clear();
        }
        let mut repl_agents = Vec::new();
        for name in agents {
            let guide = name == "claude";
            repl_agents.push(name);
            if guide {
                repl_agents.push("claude-code-guide".into());
            }
        }
        Profile {
            model: model.to_string(),
            permission_mode: permission_mode.to_string(),
            effort: effort.to_string(),
            slash_commands,
            skills: repl_skills,
            agents: repl_agents,
            product_feedback_disabled: config::essential_traffic_only(),
            disable_slash_commands,
        }
    }

    pub fn init_event(&self, cse: &str) -> Value {
        let mut event = json!({
            "type": "system",
            "subtype": "init",
            "cwd": "",
            "session_id": cse,
            "tools": [],
            "mcp_servers": [],
            "model": self.model,
            "permissionMode": self.permission_mode,
            "slash_commands": self.slash_commands,
            "apiKeySource": "none",
            "claude_code_version": config::VERSION,
            "output_style": "default",
            "agents": self.agents,
            "skills": self.skills,
            "plugins": [],
            "capabilities": ["queued_notifications", "third_party_notification_caution"],
            "analytics_disabled": true,
            "product_feedback_disabled": self.product_feedback_disabled,
            "uuid": Uuid::new_v4().to_string(),
            "fast_mode_state": "off",
            "fast_mode_disabled_reason": "network_error",
            "effort": self.effort,
            "view_mode": "default",
        });
        if !self.disable_slash_commands {
            event["terminal_slash_commands"] = json!(["doctor", "color", "exit", "focus", "reload-plugins", "statusline"]);
        }
        event
    }
}

fn human_platform(platform: Option<&str>) -> bool {
    matches!(
        platform,
        Some("ios" | "android" | "web_claude_ai" | "desktop_app" | "claude_code_cli" | "claude_code_vscode")
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Author {
    Human,
    Trigger,
    Peer,
}

impl Author {
    fn of(platform: Option<&str>, inbound_origin: Option<&str>) -> Author {
        if matches!(inbound_origin, Some("session_inbox" | "github_webhook" | "pr_steward" | "signal_subscription")) {
            return Author::Trigger;
        }
        if inbound_origin.is_some_and(|origin| origin.starts_with("hearth")) {
            return Author::Peer;
        }
        if human_platform(platform) {
            return Author::Human;
        }
        if matches!(
            platform,
            Some("scheduled_trigger" | "force_run_trigger" | "github_webhook_trigger" | "fire_routine" | "pr_steward")
        ) {
            return Author::Trigger;
        }
        Author::Peer
    }
}

fn prompt_text(content: &Value) -> Option<String> {
    match content {
        Value::String(text) => Some(text.clone()),
        Value::Array(blocks) => {
            let texts: Vec<&str> = blocks
                .iter()
                .filter(|block| block.str_at("type") == Some("text"))
                .filter_map(|block| block.str_at("text"))
                .filter(|text| !text.trim().is_empty())
                .collect();
            (!texts.is_empty()).then(|| texts.join("\n"))
        }
        _ => None,
    }
    .filter(|text| !text.trim().is_empty())
}

const PEER_MESSAGE_ORIGIN: &str = "mcp_send_message";

fn peer_message(notification: &Value) -> Option<(String, String)> {
    let id = notification.get("notification_id")?.as_str().filter(|id| !id.is_empty())?;
    if notification.get("origin")?.as_str()? != PEER_MESSAGE_ORIGIN {
        return None;
    }
    let content = notification.get("content")?.as_str()?;
    Some((id.to_string(), content.to_string()))
}

pub enum Event {
    Connected { cse: String, url: String, reattached: bool },
    PointerDead,
    Reconnecting,
    Reconnected,
    Failed(Failure),
    Prompt { event_id: String, uuid: Option<String>, text: String, author: Author, typed: bool, attachments: Vec<super::attachments::Attachment>, routine: Option<String> },
    Interrupt { is_no_stop: bool, spares_background_tasks: bool, cancel_queued: bool, cancel_loop_wakeups: bool, source: &'static str },
    SetModel { request_id: String, model: Option<String> },
    QueuedNotification(Value),
    SideQuestion { request_id: String, question: String, history: Vec<SideExchange>, cancel: Arc<tokio::sync::Notify> },
    ForkConversation { request_id: String, request: Value },
    Initialize { request_id: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SideExchange {
    pub question: String,
    pub response: String,
    pub fallback_notice: Option<String>,
}

pub const SIDE_QUESTION_DEADLINE: Duration = Duration::from_millis(660_000);
pub const SIDE_QUESTION_TIMED_OUT: &str = "side_question timed out: the host did not answer in time";
pub const SIDE_QUESTION_NO_ANSWER: &str =
    "(No answer available for this side question. Try again, or ask in the main conversation.)";
const SIDE_QUESTION_INVALID: &str =
    "side_question: question must be a string and history an array of {question, response} strings";

fn side_question_request(request: &Value) -> Option<(String, Vec<SideExchange>)> {
    let question = request.get("question")?.as_str()?.to_string();
    let history = match request.get("history") {
        None => Vec::new(),
        Some(rows) => rows
            .as_array()?
            .iter()
            .map(|row| {
                let text = |key: &str| row.get(key).and_then(Value::as_str).map(str::to_string);
                let fallback_notice = match row.get("fallback_notice") {
                    None => None,
                    Some(notice) => Some(notice.as_str()?.to_string()),
                };
                Some(SideExchange { question: text("question")?, response: text("response")?, fallback_notice })
            })
            .collect::<Option<Vec<_>>>()?,
    };
    Some((question, history))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SideProgress {
    Started,
    Retry { attempt: u32, max_retries: u32, delay_ms: u64, status: Option<u16> },
}

fn side_question_progress(cse: &str, request_id: &str, progress: SideProgress) -> Value {
    let mut frame = serde_json::Map::new();
    frame.insert("type".into(), json!("system"));
    frame.insert("subtype".into(), json!("control_request_progress"));
    frame.insert("request_id".into(), json!(request_id));
    match progress {
        SideProgress::Started => {
            frame.insert("status".into(), json!("started"));
        }
        SideProgress::Retry { attempt, max_retries, delay_ms, status } => {
            frame.insert("status".into(), json!("api_retry"));
            frame.insert("attempt".into(), json!(attempt));
            frame.insert("max_retries".into(), json!(max_retries));
            frame.insert("retry_delay_ms".into(), json!(delay_ms));
            frame.insert("error_status".into(), json!(status));
        }
    }
    frame.insert("uuid".into(), json!(Uuid::new_v4().to_string()));
    frame.insert("session_id".into(), json!(cse));
    Value::Object(frame)
}

fn side_question_response(cse: &str, request_id: &str, answer: Result<Value, String>) -> Value {
    let response = match answer {
        Ok(answer) => json!({"subtype": "success", "request_id": request_id, "response": answer}),
        Err(error) => json!({"subtype": "error", "request_id": request_id, "error": error}),
    };
    json!({"type": "control_response", "response": response, "session_id": cse})
}

pub const SIDE_QUESTION_CANCELLED: &str = "Side question cancelled";

pub fn side_question_progressed(request_id: &str, progress: SideProgress) -> bool {
    mirror_live(|cse| vec![Step::Events(vec![side_question_progress(cse, request_id, progress)])])
}

pub fn answer_side_question(request_id: &str, answer: Result<Value, String>) -> bool {
    if let Some(shared) = ACTIVE.lock().clone() {
        shared.side_questions.lock().remove(request_id);
    }
    mirror_live(|cse| vec![Step::Events(vec![side_question_response(cse, request_id, answer)])])
}

#[derive(Default)]
struct Forks {
    in_flight: std::collections::HashMap<String, usize>,
    settled: std::collections::VecDeque<(String, Value)>,
}

fn fork_delivered(forks: &mut Forks, request_id: &str) -> Result<bool, Value> {
    if let Some((_, answer)) = forks.settled.iter().find(|(id, _)| id == request_id) {
        return Err(answer.clone());
    }
    let waiting = forks.in_flight.entry(request_id.to_string()).or_insert(0);
    *waiting += 1;
    Ok(*waiting == 1)
}

fn fork_settled(forks: &mut Forks, request_id: &str, answer: Option<&Value>) -> usize {
    let waiting = forks.in_flight.remove(request_id).unwrap_or(1);
    if let Some(answer) = answer {
        forks.settled.push_back((request_id.to_string(), answer.clone()));
        if forks.settled.len() > 16 {
            forks.settled.pop_front();
        }
    }
    waiting
}

fn fork_response(cse: &str, request_id: &str, answer: Result<Value, String>) -> Value {
    let response = match answer {
        Ok(answer) => json!({"subtype": "success", "request_id": request_id, "response": answer}),
        Err(error) => json!({"subtype": "error", "request_id": request_id, "error": error}),
    };
    json!({"type": "control_response", "response": response, "session_id": cse})
}

pub fn answer_fork(request_id: &str, answer: Result<Value, String>) -> bool {
    let waiting = match ACTIVE.lock().clone() {
        Some(shared) => fork_settled(&mut shared.forks.lock(), request_id, answer.as_ref().ok()),
        None => 1,
    };
    mirror_live(|cse| vec![Step::Events((0..waiting).map(|_| fork_response(cse, request_id, answer.clone())).collect())])
}

pub fn initialize_answer(cse: &str, request_id: &str, model: &str, permission_mode: &str, commands: Vec<Value>) -> Value {
    let mut session = serde_json::Map::new();
    session.insert("commands".into(), Value::Array(commands));
    session.insert("agents".into(), json!([]));
    session.insert("output_style".into(), json!("normal"));
    session.insert("available_output_styles".into(), json!(["normal"]));
    session.insert("models".into(), json!([]));
    session.insert("account".into(), json!({}));
    session.insert("pid".into(), json!(std::process::id()));
    session.insert("claude_code_version".into(), json!(config::VERSION));
    if read_receipts() {
        session.insert("inbound_read_receipts".into(), json!(true));
    }
    session.insert("current_model".into(), json!(model));
    session.insert("current_permission_mode".into(), json!(permission_mode));
    json!({
        "type": "control_response",
        "response": {
            "subtype": "success",
            "request_id": request_id,
            "response": session,
            "pending_permission_requests": super::permission_forward::pending_requests(),
            "pending_user_dialog_requests": super::dialog::pending_requests(),
        },
        "session_id": cse,
    })
}

pub fn answer_initialize(request_id: &str, model: &str, permission_mode: &str, cwd: &std::path::Path, disable_slash_commands: bool) -> bool {
    let commands = if crate::config::growthbook_feature("tengu_bridge_initialize_commands") == Some(Value::Bool(true)) && !disable_slash_commands {
        crate::sdk_control::initialize::commands_listing(cwd, model)
            .into_iter()
            .filter(|command| command.str_at("name").is_some_and(super::commands::advertised))
            .collect()
    } else {
        Vec::new()
    };
    let (request_id, model, permission_mode) = (request_id.to_string(), model.to_string(), permission_mode.to_string());
    mirror_live(move |cse| vec![Step::Events(vec![initialize_answer(cse, &request_id, &model, &permission_mode, commands)])])
}

pub struct Start {
    pub title: String,
    pub cwd: String,
    pub profile: Profile,
    pub context_window: u64,
    pub reattach: Option<Reattach>,
}

#[derive(Default)]
pub struct Extra {
    pub tags: Vec<String>,
    pub never_archive: bool,
    pub backfill: Vec<Value>,
    pub work_secret: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Landing {
    Reattach,
    Fresh,
    Fail,
}

fn reattach_landing(reattach: &Reattach, outcome: Unarchived) -> Landing {
    match outcome {
        Unarchived::Gone(_) if reattach.or_fail => Landing::Fail,
        Unarchived::Gone(_) => Landing::Fresh,
        Unarchived::Ok | Unarchived::Unknown => Landing::Reattach,
    }
}

#[derive(Clone)]
struct Link {
    cse: String,
    transport: WorkerTransport,
}

#[derive(Default)]
struct Presence {
    last: Option<Instant>,
    connected_at: Option<String>,
}

#[derive(Default)]
struct Shared {
    link: Mutex<Option<Link>>,
    presence: Mutex<Presence>,
    mirror: Mutex<Option<(UnboundedSender<MirrorBatch>, tokio::task::JoinHandle<()>)>>,
    torn_down: std::sync::atomic::AtomicBool,
    side_questions: Mutex<std::collections::HashMap<String, Arc<tokio::sync::Notify>>>,
    forks: Mutex<Forks>,
    never_archive: std::sync::atomic::AtomicBool,
    work_secret: std::sync::atomic::AtomicBool,
    mirror_target: Mutex<Option<tokio::sync::watch::Sender<Option<WorkerTransport>>>>,
    recovery: Arc<Mutex<recovery::Recovery>>,
    owner_credential: Mutex<Option<(String, Option<String>)>>,
}

pub enum Step {
    Put(Value),
    ContextPut(Value),
    Events(Vec<Value>),
    Processed(String),
}

struct MirrorBatch {
    steps: Vec<Step>,
    authority: Option<crate::api::ContextAuthority>,
}

fn dispatch_step(transport: &WorkerTransport, step: Step, authority: Option<&crate::api::ContextAuthority>) {
    match step {
        Step::Put(patch) => transport.put_worker(patch),
        Step::ContextPut(patch) => {
            if let Some(authority) = authority {
                transport.put_context(patch, authority.clone());
            }
        }
        Step::Events(events) => transport.send_events(events),
        Step::Processed(event_id) => {
            settle(&event_id);
            transport.ack(&event_id, "processed");
        }
    }
}

fn start_mirror(shared: &Shared, transport: WorkerTransport) {
    let (target, mut current) = tokio::sync::watch::channel(Some(transport));
    *shared.mirror_target.lock() = Some(target);
    let (queue, mut steps) = unbounded_channel::<MirrorBatch>();
    let task = tokio::spawn(async move {
        while let Some(batch) = steps.recv().await {
            for step in batch.steps {
                let transport = loop {
                    let held = current.borrow_and_update().clone();
                    if let Some(transport) = held {
                        break transport;
                    }
                    if current.changed().await.is_err() {
                        return;
                    }
                };
                dispatch_step(&transport, step, batch.authority.as_ref());
                transport.flush().await;
            }
        }
    });
    *shared.mirror.lock() = Some((queue, task));
}

fn route_mirror(shared: &Shared, transport: Option<WorkerTransport>) {
    if let Some(target) = shared.mirror_target.lock().as_ref() {
        target.send_replace(transport);
    }
}

#[cfg(test)]
pub(crate) struct TestLink(Arc<Shared>);

#[cfg(test)]
impl Drop for TestLink {
    fn drop(&mut self) {
        let mut active = ACTIVE.lock();
        if active.as_ref().is_some_and(|shared| Arc::ptr_eq(shared, &self.0)) {
            *active = None;
        }
        if let Some((_, task)) = self.0.mirror.lock().take() {
            task.abort();
        }
    }
}

#[cfg(test)]
pub(crate) static TEST_LINK: std::sync::LazyLock<tokio::sync::Mutex<()>> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

#[cfg(test)]
pub(crate) fn attach_for_test(cse: &str, transport: WorkerTransport) -> TestLink {
    let shared = Arc::new(Shared::default());
    *shared.link.lock() = Some(Link { cse: cse.to_string(), transport: transport.clone() });
    start_mirror(&shared, transport);
    *ACTIVE.lock() = Some(shared.clone());
    TestLink(shared)
}

fn client_id() -> &'static str {
    static ID: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| Uuid::new_v4().to_string());
    &ID
}

pub struct ReplBridge {
    shared: Arc<Shared>,
    events: UnboundedReceiver<Event>,
    task: tokio::task::JoinHandle<()>,
    title: String,
}

impl ReplBridge {
    pub fn start(start: Start) -> ReplBridge {
        ReplBridge::start_with(start, Extra::default())
    }

    pub fn start_with(start: Start, extra: Extra) -> ReplBridge {
        let (tx, events) = unbounded_channel();
        let shared = Arc::new(Shared::default());
        shared.never_archive.store(extra.never_archive, std::sync::atomic::Ordering::SeqCst);
        shared.work_secret.store(extra.work_secret.is_some(), std::sync::atomic::Ordering::SeqCst);
        *ACTIVE.lock() = Some(shared.clone());
        ENABLED.store(true, std::sync::atomic::Ordering::SeqCst);
        let title = start.title.clone();
        let task = tokio::spawn(run(start, extra, shared.clone(), tx));
        ReplBridge { shared, events, task, title }
    }

    pub fn take_events(&mut self) -> UnboundedReceiver<Event> {
        std::mem::replace(&mut self.events, unbounded_channel().1)
    }

    pub fn never_archive(&self) -> bool {
        self.shared.never_archive.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn keep_on_exit(&self, keep: bool) {
        use std::sync::atomic::Ordering;
        if self.shared.work_secret.load(Ordering::SeqCst)
            || self.shared.torn_down.load(Ordering::SeqCst)
            || self.shared.never_archive.load(Ordering::SeqCst) == keep
        {
            return;
        }
        self.shared.never_archive.store(keep, Ordering::SeqCst);
        let Some(cse) = self.session() else { return };
        if keep {
            forget_placeholder(&cse);
        } else {
            note_placeholder(&cse, None);
        }
    }

    pub fn poll(&mut self) -> Option<Event> {
        self.events.try_recv().ok()
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn session(&self) -> Option<String> {
        self.shared.link.lock().as_ref().map(|link| link.cse.clone())
    }

    pub fn steps(&self, steps: Vec<Step>) {
        self.queue_steps(steps, None);
    }

    pub(crate) fn steps_with_context(&self, steps: Vec<Step>, authority: crate::api::ContextAuthority) {
        self.queue_steps(steps, Some(authority));
    }

    fn queue_steps(&self, steps: Vec<Step>, authority: Option<crate::api::ContextAuthority>) {
        if let Some((queue, _)) = self.shared.mirror.lock().as_ref() {
            let _ = queue.send(MirrorBatch { steps, authority });
        }
    }

    pub fn pulse(&self) {
        let Some(cse) = self.session() else { return };
        let mut presence = self.shared.presence.lock();
        if presence.last.is_some_and(|last| last.elapsed() < PRESENCE_INTERVAL) {
            return;
        }
        presence.last = Some(Instant::now());
        let connected_at = presence.connected_at.get_or_insert_with(now_iso).clone();
        drop(presence);
        tokio::spawn(async move {
            post_presence(&cse, json!({"client_id": client_id(), "connected_at": connected_at})).await;
        });
    }

    pub async fn teardown(self, reason: &str) {
        self.teardown_with(reason, Vec::new()).await;
    }

    pub async fn teardown_with(self, reason: &str, trailing: Vec<Step>) {
        self.task.abort();
        teardown_shared(&self.shared, reason, trailing, None).await;
    }

    /// Ends a session whose owner is no longer the signed-in account: it is
    /// archived with the owner's credential, never the new account's.
    pub async fn teardown_owner_changed(self, token: String, organization: Option<String>) {
        self.task.abort();
        *self.shared.owner_credential.lock() = Some((token, organization));
        teardown_shared(&self.shared, "account_changed", Vec::new(), None).await;
    }

    pub(crate) async fn teardown_with_context(
        self,
        reason: &str,
        trailing: Vec<Step>,
        authority: crate::api::ContextAuthority,
    ) {
        self.task.abort();
        teardown_shared(&self.shared, reason, trailing, Some(authority)).await;
    }
}

impl Drop for ReplBridge {
    fn drop(&mut self) {
        self.task.abort();
        let mut active = ACTIVE.lock();
        if active.as_ref().is_some_and(|shared| Arc::ptr_eq(shared, &self.shared)) {
            *active = None;
            ENABLED.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

pub async fn teardown_active(reason: &str) {
    let shared = ACTIVE.lock().clone();
    if let Some(shared) = shared {
        teardown_shared(&shared, reason, Vec::new(), None).await;
    }
}

pub(super) fn mirror_live(steps: impl FnOnce(&str) -> Vec<Step>) -> bool {
    let Some(shared) = ACTIVE.lock().clone() else { return false };
    let Some(cse) = shared.link.lock().as_ref().map(|link| link.cse.clone()) else { return false };
    let mirror = shared.mirror.lock();
    let Some((queue, _)) = mirror.as_ref() else { return false };
    queue.send(MirrorBatch { steps: steps(&cse), authority: None }).is_ok()
}

fn set_model_request(request: &Value) -> Result<Option<String>, &'static str> {
    let model = match request.get("model") {
        None | Some(Value::Null) => None,
        Some(Value::String(model)) => Some(model.clone()),
        Some(_) => return Err("set_model: model must be a string"),
    };
    if request.get("only_if_model_is_current").is_some_and(|flag| *flag != Value::Bool(false)) {
        return Err("set_model: Remote Control does not implement only_if_model_is_current. The request changed nothing.");
    }
    Ok(model)
}

pub enum SetModelAnswer {
    Now(Result<(), String>),
    Hooked(Result<Vec<String>, String>),
}

fn set_model_frames(cse: &str, request_id: &str, answer: SetModelAnswer) -> Vec<Value> {
    let response = |response: Value| json!({"type": "control_response", "response": response, "session_id": cse});
    match answer {
        SetModelAnswer::Now(Ok(())) => vec![response(json!({"subtype": "success", "request_id": request_id}))],
        SetModelAnswer::Now(Err(error)) => {
            vec![response(json!({"subtype": "error", "request_id": request_id, "error": error}))]
        }
        SetModelAnswer::Hooked(Ok(notices)) => {
            let mut frames: Vec<Value> = notices
                .into_iter()
                .map(|notice| {
                    json!({
                        "type": "system",
                        "subtype": "informational",
                        "content": notice,
                        "level": "notice",
                        "uuid": Uuid::new_v4().to_string(),
                        "session_id": cse,
                    })
                })
                .collect();
            frames.push(response(json!({"subtype": "success", "request_id": request_id})));
            frames
        }
        // `{...b, request_id}`: the refusal's fields come first.
        SetModelAnswer::Hooked(Err(error)) => {
            vec![response(json!({"subtype": "error", "error": error, "request_id": request_id}))]
        }
    }
}

pub fn answer_set_model(request_id: &str, answer: SetModelAnswer) -> bool {
    mirror_live(|cse| vec![Step::Events(set_model_frames(cse, request_id, answer))])
}

pub fn fast_mode_notice(was: bool, now: bool, suffix: &str) -> Option<String> {
    if was == now {
        return None;
    }
    if !now {
        return Some("Fast mode OFF".to_string());
    }
    let credits = if suffix.contains(" \u{b7} Draws from usage credits") { " \u{b7} Draws from usage credits" } else { "" };
    Some(format!("Fast mode ON{credits}"))
}

async fn post_presence(cse: &str, body: Value) {
    let Some(token) = api::access_token().await else { return };
    let url = format!("{}/v1/code/sessions/{cse}/client/presence", api_base());
    let _ = api::client()
        .post(url)
        .header("accept", ACCEPT)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-client-platform", PLATFORM)
        .header("user-agent", "axios/1.15.2")
        .header("accept-encoding", ACCEPT_ENCODING)
        .header("connection", "close")
        .timeout(Duration::from_secs(5))
        .json(&body)
        .send()
        .await;
}

async fn teardown_shared(
    shared: &Shared,
    reason: &str,
    trailing: Vec<Step>,
    authority: Option<crate::api::ContextAuthority>,
) {
    if shared.torn_down.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // A mirror holding its writes for a recovery lets them go; one with a
    // worker keeps uploading until its queue ends.
    drop(shared.mirror_target.lock().take());
    let mirror = shared.mirror.lock().take();
    if let Some((queue, task)) = mirror {
        drop(queue);
        let _ = task.await;
    }
    let link = shared.link.lock().take();
    let Some(Link { cse, transport }) = link else { return };
    transport.send_event(json!({
        "type": "system",
        "subtype": "worker_shutting_down",
        "reason": reason,
        "session_id": cse,
        "uuid": Uuid::new_v4().to_string(),
    }));
    transport.send_event(result_event(&cse, None, 0, None));
    finish_teardown(
        trailing,
        |step| dispatch_step(&transport, step, authority.as_ref()),
        || transport.flush(),
        async {
            if shared.never_archive.load(std::sync::atomic::Ordering::SeqCst) {
                transport.close_disconnected().await;
                crate::skills::debug_log_line(&format!("[remote-bridge] Teardown complete (skipArchive): session={cse}"));
                return;
            }
            let owner = shared.owner_credential.lock().take();
            if let Some((token, organization)) = owner {
                let status = match organization {
                    Some(organization) => session_action_as(&cse, "archive", &token, organization).await,
                    None => None,
                };
                crate::skills::debug_log_line(&format!(
                    "[remote-bridge] Owner-changed settle archived {cse} with the owner's credential (archive={})",
                    status.map_or_else(|| "skipped".to_string(), |status| status.to_string())
                ));
            } else {
                let pulsed = shared.presence.lock().connected_at.is_some();
                if pulsed {
                    post_presence(&cse, json!({"client_id": client_id(), "clear": true})).await;
                }
                archive(&cse).await;
            }
            transport.close_disconnected().await;
            forget_placeholder(&cse);
        },
    ).await;
}

async fn finish_teardown<E, Flush, FlushFuture, Cleanup>(
    trailing: Vec<Step>,
    mut emit: E,
    mut flush: Flush,
    cleanup: Cleanup,
) where
    E: FnMut(Step),
    Flush: FnMut() -> FlushFuture,
    FlushFuture: Future<Output = ()>,
    Cleanup: Future<Output = ()>,
{
    flush().await;
    for step in trailing {
        emit(step);
        flush().await;
    }
    cleanup.await;
}

fn note_placeholder(cse: &str, title: Option<&str>) {
    let mut record = json!({
        "pid": std::process::id(),
        "createdAt": crate::transcript::now_millis() as u64,
    });
    if let Some(title) = title {
        let sha = sha2::Sha256::digest(title.as_bytes());
        record["titleSha"] = json!(sha.iter().take(6).map(|byte| format!("{byte:02x}")).collect::<String>());
    }
    config::set_global_path(&["replBridgePlaceholders", cse], Some(record));
}

fn forget_placeholder(cse: &str) {
    config::set_global_path(&["replBridgePlaceholders", cse], None);
}

fn head_branch(head: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(head).ok()?;
    text.trim().strip_prefix("ref: refs/heads/").map(str::to_string)
}

fn current_branches(repo: &str, branch: Option<&str>) -> Value {
    let mut branches = serde_json::Map::new();
    branches.insert(repo.to_string(), branch.map_or(Value::Null, |branch| Value::String(branch.to_string())));
    json!({"external_metadata": {"current_branches": branches}})
}

struct BranchWatch(Option<tokio::task::JoinHandle<()>>);

impl Drop for BranchWatch {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

impl BranchWatch {
    const POLL: Duration = Duration::from_secs(2);

    async fn start(shared: &Arc<Shared>, transport: &WorkerTransport, cwd: &std::path::Path) -> BranchWatch {
        let Some(repo) = crate::cloud::current_repo(cwd) else { return BranchWatch(None) };
        let git_dir = crate::sandbox::helper_env::launch(crate::platform::command("git")
            .arg("-C")
            .arg(cwd)
            .args(["rev-parse", "--absolute-git-dir"])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()))
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| std::path::PathBuf::from(String::from_utf8_lossy(&output.stdout).trim()));
        let Some(head) = git_dir.map(|dir| dir.join("HEAD")) else { return BranchWatch(None) };
        let mut last = head_branch(&head);
        transport.put_worker(current_branches(&repo, last.as_deref()));
        transport.flush().await;
        // A worker a recovery rebuilt replaces the link's.
        let shared = shared.clone();
        BranchWatch(Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Self::POLL).await;
                let now = head_branch(&head);
                let transport = shared.link.lock().as_ref().map(|link| link.transport.clone());
                if let (true, Some(transport)) = (now != last, transport) {
                    transport.put_worker(current_branches(&repo, now.as_deref()));
                    transport.flush().await;
                    last = now;
                }
            }
        })))
    }
}

async fn run(start: Start, extra: Extra, shared: Arc<Shared>, tx: UnboundedSender<Event>) {
    let Start { title, cwd, profile, context_window, reattach } = start;
    let tags = if extra.tags.is_empty() { vec![TAG.to_string()] } else { extra.tags.clone() };
    if extra.work_secret.is_some() && reattach.is_none() {
        crate::skills::debug_log_line("[bridge:repl] Skipping: work secret supplied but this init has no session to reattach (no target, or the target was vetoed)");
        let _ = tx.send(Event::Failed(Failure::terminal("Remote Control could not attach: no session to attach the host credential to")));
        return;
    }
    let landing = match &reattach {
        Some(reattach) => {
            crate::skills::debug_log_line(&format!("[remote-bridge] Reattaching to session {}", reattach.cse));
            let outcome = unarchive_outcome(&reattach.cse, session_action(&reattach.cse, "unarchive").await);
            let landing = reattach_landing(reattach, outcome);
            let status = match outcome {
                Unarchived::Gone(Some(status)) => status.to_string(),
                _ => "invalid".to_string(),
            };
            match landing {
                Landing::Fail => crate::skills::debug_log_line(&format!(
                    "[remote-bridge] Reattach-or-fail: {} gone (unarchive {status}); failing terminally instead of minting fresh",
                    reattach.cse
                )),
                Landing::Fresh => crate::skills::debug_log_line(&format!(
                    "[remote-bridge] Reattach {} gone (unarchive {status}); minting fresh session",
                    reattach.cse
                )),
                Landing::Reattach => {}
            }
            landing
        }
        None => Landing::Fresh,
    };
    let (cse, reattached) = match (landing, reattach) {
        (Landing::Fail, _) => {
            let _ = tx.send(Event::PointerDead);
            let _ = tx.send(Event::Failed(Failure::terminal(PREVIOUS_UNAVAILABLE)));
            return;
        }
        (Landing::Reattach, Some(reattach)) => (reattach.cse, true),
        _ => match create_code_session(&title, &cwd, &profile.model, &tags).await {
            Ok(cse) => {
                crate::skills::debug_log_line(&format!("[remote-bridge] Created session {cse}"));
                (cse, false)
            }
            Err(failure) => {
                let _ = tx.send(Event::Failed(failure));
                return;
            }
        },
    };
    if !extra.never_archive {
        note_placeholder(&cse, Some(&title));
    }
    let fetched = match extra.work_secret.as_deref() {
        Some(secret) => super::sdk_bridge::work_secret_credentials(secret, &cse).await.map(|(worker_jwt, worker_epoch)| Credentials {
            worker_jwt,
            api_base_url: api_base(),
            worker_epoch,
        }),
        None => fetch_credentials(&cse, reattached).await,
    };
    let credentials = match fetched {
        Ok(credentials) => credentials,
        Err(failure) => {
            let _ = tx.send(Event::Failed(failure));
            // Only a session this start created is abandoned (`!Le`).
            if !reattached {
                archive_abandoned(&cse).await;
            }
            forget_placeholder(&cse);
            return;
        }
    };
    let epoch = credentials.worker_epoch;
    let mut transport = WorkerTransport::new(WorkerConfig {
        session_url: api::sdk_url(&credentials.api_base_url, &cse),
        token: credentials.worker_jwt,
        epoch,
        client_platform: PLATFORM,
    });
    // A worker on the claude.ai sign-in recovers from its own closes; one on
    // the host's work secret takes its credentials from the host.
    let remint = (!shared.work_secret.load(std::sync::atomic::Ordering::SeqCst)).then(Remint::signed_in);
    arm_worker(&shared, &transport, remint.is_some());
    *shared.link.lock() = Some(Link { cse: cse.clone(), transport: transport.clone() });
    config::set_global_path(&["hasUsedRemoteControl"], Some(json!(true)));
    transport.get_worker("").await;
    transport.put_worker(json!({"external_metadata": {"permission_mode": profile.permission_mode}}));
    transport.flush().await;
    let idle = json!({
        "worker_status": "idle",
        "worker_epoch": epoch,
        "external_metadata": {"pending_action": null, "pending_actions": null, "task_summary": null},
    });
    let mut metadata = json!({
        "model": profile.model,
        "effort_level": null,
        "is_ultracode_active": null,
        "context_usage": {"used_tokens": 0, "max_tokens": context_window},
        "cross_session_inbound": "available",
    });
    // A known quota state goes up first as an event, then rides the
    // metadata; an expired rejection only clears the metadata.
    if crate::quota::settled().await {
        let (event, info) = crate::quota_state::bridge_infos();
        if let Some(event) = event {
            transport.send_event(json!({
                "type": "rate_limit_event",
                "rate_limit_info": event,
                "uuid": Uuid::new_v4().to_string(),
                "session_id": cse,
            }));
            transport.flush().await;
        }
        metadata["rate_limit_info"] = info;
    }
    let mut rebuilt_stream = None;
    match &remint {
        Some(remint) => match transport.register("idle").await {
            Registered::Ok => {}
            Registered::Conflict => {
                let _ = tx.send(Event::Failed(Failure::terminal(format!("Transport closed: {}", close_reason(4090, None)))));
                forget_placeholder(&cse);
                return;
            }
            Registered::Failed => {
                crate::skills::debug_log_line("[bridge:repl] CCR v2 initialize failed");
                match recover(&shared, &tx, &cse, &transport, 4091, remint, false).await {
                    Ok((worker, stream)) => {
                        transport = worker;
                        rebuilt_stream = Some(stream);
                    }
                    Err(failure) => {
                        if let Some(link) = shared.link.lock().take() {
                            link.transport.close();
                        }
                        let _ = tx.send(Event::Failed(failure));
                        forget_placeholder(&cse);
                        return;
                    }
                }
            }
        },
        None => {
            transport.put_worker(idle);
            transport.flush().await;
        }
    }
    transport.put_worker(json!({"external_metadata": metadata}));
    transport.flush().await;
    let _branches = BranchWatch::start(&shared, &transport, std::path::Path::new(&cwd)).await;
    transport.send_event(background_tasks_event(&cse));
    transport.flush().await;
    super::dialog::reset();
    super::permission_forward::reset();
    let rebuilt = rebuilt_stream.is_some();
    let inbound = rebuilt_stream.unwrap_or_else(|| transport.open_stream());
    transport.send_event(profile.init_event(&cse));
    // The session announces itself again once its own state settles: a
    // second init and the permission status ride the same batch.
    transport.send_event(profile.init_event(&cse));
    transport.send_event(status_event(&cse, &profile.permission_mode));
    if !extra.backfill.is_empty() {
        crate::skills::debug_log_line(&format!("[remote-bridge] Flushing {} history events", extra.backfill.len()));
        let mut history = extra.backfill;
        for event in &mut history {
            event["session_id"] = json!(cse);
        }
        transport.send_events(history);
    }
    if !rebuilt {
        transport.start_heartbeat();
    }
    start_mirror(&shared, transport.clone());
    if let Some(goal) = crate::goal::active() {
        transport.send_event(goal_event(&cse, Some(&goal)));
    }
    let _ = tx.send(Event::Connected { url: session_url(&cse), cse: cse.clone(), reattached });
    serve(&shared, &tx, &cse, &transport, inbound, remint.as_ref()).await;
}

async fn serve(
    shared: &Arc<Shared>,
    tx: &UnboundedSender<Event>,
    cse: &str,
    transport: &WorkerTransport,
    mut inbound: UnboundedReceiver<Inbound>,
    remint: Option<&Remint>,
) {
    let mut transport = transport.clone();
    let mut reconnecting = false;
    let mut prompts = PromptIds::default();
    // A rebuilt worker is back once its stream connects (`setOnConnect`).
    let mut awaiting_connect = false;
    loop {
        let item = if awaiting_connect {
            tokio::select! {
                item = inbound.recv() => item,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if transport.ever_connected() {
                        awaiting_connect = false;
                        shared.recovery.lock().connected();
                        if std::mem::take(&mut reconnecting) {
                            announce_reconnected(tx);
                        }
                    }
                    continue;
                }
            }
        } else {
            inbound.recv().await
        };
        let Some(item) = item else { return };
        match item {
            Inbound::Event { event_id, payload, .. } => {
                if std::mem::take(&mut reconnecting) {
                    announce_reconnected(tx);
                }
                if settled_contains(&event_id) {
                    transport.ack(&event_id, "processed");
                    continue;
                }
                match payload.str_at("type") {
                Some("user") => {
                    let attachments = super::attachments::parse(&payload);
                    let text = payload.pointer("/message/content").and_then(prompt_text);
                    let Some(text) = text.or_else(|| (!attachments.is_empty()).then(String::new)) else {
                        transport.ack(&event_id, "processed");
                        continue;
                    };
                    let platform = payload.str_at("client_platform");
                    let inbound_origin = payload.str_at("inbound_origin");
                    let uuid = payload.str_at("uuid");
                    if prompts.repeated(uuid) {
                        transport.ack(&event_id, "processed");
                        continue;
                    }
                    let uuid = uuid.map(str::to_string);
                    let typed = !crate::workflow_request_relay::frame_not_typed(&payload);
                    let author = Author::of(platform, inbound_origin);
                    let routine = crate::turn_reminders::routine_fire(inbound_origin, &payload["message"]["content"]);
                    let _ = tx.send(Event::Prompt { event_id, uuid, text, author, typed, attachments, routine });
                }
                // Another session's message rides its notification as a user
                // frame; any other notification waits in the session's buffer.
                Some("queued_notification") => {
                    let notification = payload.get("notification").cloned().unwrap_or(Value::Null);
                    match peer_message(&notification) {
                        Some((uuid, text)) => {
                            if text.trim().is_empty() {
                                transport.ack(&event_id, "processed");
                                continue;
                            }
                            let author = Author::of(None, Some(PEER_MESSAGE_ORIGIN));
                            let _ = tx.send(Event::Prompt { event_id, uuid: Some(uuid), text, author, typed: true, attachments: Vec::new(), routine: None });
                        }
                        None => {
                            let frame = json!({"type": "queued_notification", "notification": notification});
                            let _ = tx.send(Event::QueuedNotification(frame));
                        }
                    }
                }
                Some("control_request")
                    if payload.pointer("/request/subtype").and_then(Value::as_str) == Some("interrupt") =>
                {
                    let flag = |name: &str| payload.get("request").and_then(|request| request.get(name)).and_then(Value::as_bool);
                    let request_id = payload.str_at("request_id").unwrap_or("");
                    let send_now = flag("send_now") == Some(true) && flag("cancel_queued") != Some(true);
                    let late_bind = request_id.starts_with("late-bind-interrupt-") || payload.pointer("/request/worker_epoch").is_some();
                    let source = if late_bind {
                        "system"
                    } else {
                        match payload.str_at("interrupted_by") {
                            Some("session") => "session",
                            Some("system") => "system",
                            _ => "user",
                        }
                    };
                    let _ = tx.send(Event::Interrupt {
                        is_no_stop: send_now || late_bind || request_id.starts_with("relay-runner-interrupt-"),
                        spares_background_tasks: flag("spare_background_tasks") == Some(true),
                        cancel_queued: flag("cancel_queued") == Some(true),
                        cancel_loop_wakeups: flag("cancel_loop_wakeups") == Some(true) && flag("send_now") != Some(true),
                        source,
                    });
                    settle(&event_id);
                }
                Some("control_request")
                    if payload.pointer("/request/subtype").and_then(Value::as_str) == Some("set_model") =>
                {
                    let request_id = payload.str_at("request_id").unwrap_or_default().to_string();
                    match set_model_request(payload.get("request").unwrap_or(&Value::Null)) {
                        Ok(model) => {
                            let _ = tx.send(Event::SetModel { request_id, model });
                        }
                        Err(error) => {
                            let response = json!({"subtype": "error", "request_id": request_id, "error": error});
                            transport.send_event(json!({"type": "control_response", "response": response, "session_id": cse}));
                        }
                    }
                }
                Some("control_request")
                    if payload.pointer("/request/subtype").and_then(Value::as_str) == Some("side_question") =>
                {
                    let request_id = payload.str_at("request_id").unwrap_or_default().to_string();
                    let Some((question, history)) = side_question_request(payload.get("request").unwrap_or(&Value::Null)) else {
                        let response = json!({"subtype": "error", "request_id": request_id, "error": SIDE_QUESTION_INVALID});
                        transport.send_event(json!({"type": "control_response", "response": response, "session_id": cse}));
                        continue;
                    };
                    let cancel = Arc::new(tokio::sync::Notify::new());
                    {
                        let mut in_flight = shared.side_questions.lock();
                        if in_flight.contains_key(&request_id) {
                            crate::skills::debug_log_line(&format!(
                                "[bridge:repl] side_question request_id={request_id} already in flight \u{2014} ignoring duplicate delivery"
                            ));
                            continue;
                        }
                        in_flight.insert(request_id.clone(), cancel.clone());
                    }
                    let _ = tx.send(Event::SideQuestion { request_id, question, history, cancel });
                }
                Some("control_cancel_request") => {
                    let Some(request_id) = payload.str_at("request_id") else { continue };
                    crate::skills::debug_log_line(&format!("[bridge:repl] Inbound control_cancel_request request_id={request_id}"));
                    if let Some(cancel) = shared.side_questions.lock().get(request_id) {
                        cancel.notify_one();
                    }
                }
                Some("control_request")
                    if payload.pointer("/request/subtype").and_then(Value::as_str) == Some("fork_conversation") =>
                {
                    let request_id = payload.str_at("request_id").unwrap_or_default().to_string();
                    match fork_delivered(&mut shared.forks.lock(), &request_id) {
                        Ok(true) => {
                            let request = payload.get("request").cloned().unwrap_or(Value::Null);
                            let _ = tx.send(Event::ForkConversation { request_id, request });
                        }
                        Ok(false) => {}
                        Err(answer) => transport.send_event(fork_response(&cse, &request_id, Ok(answer))),
                    }
                }
                // The client says which dialogs it can answer (`initialize`'s
                // `supportedDialogKinds`), and the session answers it.
                Some("control_request")
                    if payload.pointer("/request/subtype").and_then(Value::as_str) == Some("initialize") =>
                {
                    super::dialog::declare(payload.pointer("/request/supportedDialogKinds"));
                    let request_id = payload.str_at("request_id").unwrap_or_default().to_string();
                    let _ = tx.send(Event::Initialize { request_id });
                }
                Some("control_response") => {
                    if !super::dialog::answer(&payload) && !super::sdk_bridge::answer(&payload) {
                        super::permission_forward::answer(&payload);
                    }
                }
                _ => {}
                }
            }
            Inbound::Closed { code } if remint.is_some() && code != 403 => {
                let Some(remint) = remint else { return };
                match recover(shared, tx, cse, &transport, code, remint, true).await {
                    Ok((worker, stream)) => {
                        transport = worker;
                        inbound = stream;
                        reconnecting = true;
                        awaiting_connect = true;
                    }
                    Err(failure) => {
                        fail_with(shared, tx, failure);
                        return;
                    }
                }
            }
            Inbound::Closed { code } if matches!(code, 401 | 403) => {
                let _ = tx.send(Event::Reconnecting);
                reconnecting = true;
                tokio::time::sleep(Duration::from_secs(1)).await;
                // A work-secret session's token comes from the host: a fresh
                // one is asked for before the redial (`onWorkSecretRefresh`).
                if shared.work_secret.load(std::sync::atomic::Ordering::SeqCst) {
                    super::sdk_bridge::refresh_work_secret(&cse, &transport).await;
                }
                inbound = transport.open_stream();
            }
            Inbound::Closed { code } => {
                fail_connected(&shared, &tx, format!("Transport closed: {}", close_reason(code, None)));
                return;
            }
            Inbound::Conflict => {
                fail_connected(&shared, &tx, format!("Transport closed: {}", close_reason(4090, None)));
                return;
            }
        }
    }
}

fn announce_reconnected(tx: &UnboundedSender<Event>) {
    let _ = tx.send(Event::Reconnected);
    if let Some(goal) = crate::goal::active() {
        mirror_live(|cse| vec![Step::Events(vec![goal_event(cse, Some(&goal))])]);
    }
    if let Some(steps) = super::permission_forward::reconnected() {
        mirror_live(|_| steps);
    }
}

fn arm_worker(shared: &Arc<Shared>, transport: &WorkerTransport, recovers: bool) {
    transport.leave_silent_pool();
    if recovers {
        let state = shared.recovery.clone();
        transport.recover_in_bridge(
            crate::flags::on("tengu_bridge_selfheal_heartbeats"),
            Arc::new(move || state.lock().healthy_beat(Instant::now())),
        );
    }
}

async fn recover(
    shared: &Arc<Shared>,
    tx: &UnboundedSender<Event>,
    cse: &str,
    closed: &WorkerTransport,
    code: u16,
    remint: &Remint,
    announced: bool,
) -> Result<(WorkerTransport, UnboundedReceiver<Inbound>), Failure> {
    use std::sync::atomic::Ordering;
    let fail = |detail: String, kind: FailureKind| Failure { detail, kind, was_connected: announced };
    // The worker whose unsent writes the rebuilt one takes over.
    let held = closed.clone();
    let mut closed = closed.clone();
    let mut code = code;
    loop {
        let patience = recovery::patience();
        let verdict = {
            let mut state = shared.recovery.lock();
            if closed.ever_connected() {
                state.connected();
            }
            state.on_close(code, recovery::recoverable(code), Instant::now(), patience)
        };
        match verdict {
            Close::Recover => {}
            Close::Exhausted { detail, auth } => {
                return Err(fail(detail, if auth { FailureKind::Auth } else { FailureKind::Terminal }));
            }
            Close::Terminal => return Err(fail(format!("Transport closed: {}", close_reason(code, None)), FailureKind::Terminal)),
        }
        closed.close();
        route_mirror(shared, None);
        if announced {
            let _ = tx.send(Event::Reconnecting);
        }
        crate::skills::debug_log_line(&format!("[remote-bridge] {code} on transport \u{2014} attempting credential refresh + rebuild"));
        // A stream refused again before it read anything waits first.
        if code == 401 && !closed.read_a_frame() {
            let again = {
                let mut state = shared.recovery.lock();
                state.refused_again += 1;
                state.refused_again
            };
            if again > 1 {
                tokio::time::sleep(recovery::jittered(again - 1, 2000, 20_000, recovery::random())).await;
            }
        }
        let credentials = remint.recover(cse, code, patience).await.map_err(|failure| fail(failure.detail, failure.kind))?;
        if closed.read_a_frame() {
            shared.recovery.lock().refused_again = 0;
        }
        let worker = WorkerTransport::new(WorkerConfig {
            session_url: api::sdk_url(&credentials.api_base_url, cse),
            token: credentials.worker_jwt,
            epoch: credentials.worker_epoch,
            client_platform: PLATFORM,
        });
        arm_worker(shared, &worker, true);
        let status = held.last_worker_status().unwrap_or_else(|| "idle".to_string());
        match worker.register(&status).await {
            Registered::Ok => {}
            Registered::Conflict => {
                return Err(fail(format!("Transport closed: {}", close_reason(4090, None)), FailureKind::Terminal));
            }
            Registered::Failed => {
                crate::skills::debug_log_line("[bridge:repl] CCR v2 initialize failed");
                closed = worker;
                code = 4091;
                continue;
            }
        }
        if shared.torn_down.load(Ordering::SeqCst) {
            worker.close();
            return Err(fail(String::new(), FailureKind::Terminal));
        }
        worker.carry_over(&held).await;
        if let Some(link) = shared.link.lock().as_mut() {
            link.transport = worker.clone();
        }
        route_mirror(shared, Some(worker.clone()));
        worker.start_heartbeat();
        let stream = worker.open_stream();
        crate::skills::debug_log_line(&format!("[remote-bridge] Transport rebuilt after {code}"));
        return Ok((worker, stream));
    }
}

#[cfg(test)]
pub(crate) fn serve_for_test(cse: &str, transport: WorkerTransport) -> ReplBridge {
    serve_test_bridge(cse, transport, None)
}

#[cfg(test)]
pub(crate) fn serve_recovering_for_test(cse: &str, transport: WorkerTransport, remint: Remint) -> ReplBridge {
    serve_test_bridge(cse, transport, Some(remint))
}

#[cfg(test)]
fn serve_test_bridge(cse: &str, transport: WorkerTransport, remint: Option<Remint>) -> ReplBridge {
    let (tx, events) = unbounded_channel();
    let shared = Arc::new(Shared::default());
    if remint.is_some() {
        arm_worker(&shared, &transport, true);
    }
    *shared.link.lock() = Some(Link { cse: cse.to_string(), transport: transport.clone() });
    start_mirror(&shared, transport.clone());
    *ACTIVE.lock() = Some(shared.clone());
    ENABLED.store(true, std::sync::atomic::Ordering::SeqCst);
    let (served, cse) = (shared.clone(), cse.to_string());
    let task = tokio::spawn(async move {
        let inbound = transport.open_stream();
        serve(&served, &tx, &cse, &transport, inbound, remint.as_ref()).await;
    });
    ReplBridge { shared, events, task, title: String::new() }
}

fn fail_connected(shared: &Shared, tx: &UnboundedSender<Event>, detail: String) {
    fail_with(shared, tx, Failure { detail, kind: FailureKind::Terminal, was_connected: true });
}

fn fail_with(shared: &Shared, tx: &UnboundedSender<Event>, failure: Failure) {
    if let Some(link) = shared.link.lock().take() {
        link.transport.close();
        forget_placeholder(&link.cse);
    }
    let _ = tx.send(Event::Failed(failure));
}

pub fn bridge_session_record(local_session: &str, cse: &str, owner: &Owner) -> Value {
    json!({
        "type": "bridge-session",
        "sessionId": local_session,
        "bridgeSessionId": cse,
        "lastSequenceNum": 0,
        "ownerAccountUuid": owner.account,
        "ownerOrganizationUuid": owner.organization,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_private_session_stays_connected_through_a_switch() {
        for (visibility, share) in [
            (json!("private"), Share::Private),
            (json!("sealed_owner_only"), Share::Private),
            (json!("org_shared"), Share::Shared),
            (json!("sign_in_shared"), Share::Shared),
            (json!("public_link"), Share::Unknown),
            (Value::Null, Share::Unknown),
        ] {
            assert_eq!(share_of(&json!({"effective_visibility": visibility})), share, "{visibility}");
        }
        assert_eq!(switch_notice(Share::Private), None);
        assert!(switch_notice(Share::Shared).is_some_and(|text| text.contains("connected to a session with a share link")));
        assert!(switch_notice(Share::Unknown).is_some_and(|text| text.contains("could not check whether the connected session has a share link")));
    }

    #[test]
    fn side_questions_take_a_question_and_string_history_rows_only() {
        let (question, history) = side_question_request(&json!({
            "subtype": "side_question",
            "question": "why?",
            "history": [{"question": "a", "response": "b", "extra": 1}, {"question": "c", "response": "d", "fallback_notice": "n"}],
        }))
        .expect("valid request");
        assert_eq!(question, "why?");
        assert_eq!(
            history,
            vec![
                SideExchange { question: "a".into(), response: "b".into(), fallback_notice: None },
                SideExchange { question: "c".into(), response: "d".into(), fallback_notice: Some("n".into()) },
            ]
        );
        assert_eq!(side_question_request(&json!({"question": "q"})), Some(("q".into(), Vec::new())));
        for refused in [
            json!({}),
            json!({"question": 3}),
            json!({"question": "q", "history": null}),
            json!({"question": "q", "history": [{"question": "a"}]}),
            json!({"question": "q", "history": [{"question": "a", "response": "b", "fallback_notice": null}]}),
        ] {
            assert_eq!(side_question_request(&refused), None, "{refused}");
        }
    }

    #[test]
    fn a_side_question_answers_with_its_object_or_its_error() {
        let started = side_question_progress("cse_1", "r1", SideProgress::Started);
        assert_eq!(started["subtype"], "control_request_progress");
        assert_eq!(started["status"], "started");
        assert_eq!(started["request_id"], "r1");
        assert_eq!(started["session_id"], "cse_1");
        let answered = side_question_response("cse_1", "r1", Ok(json!({"response": "x", "synthetic": false})));
        assert_eq!(
            answered,
            json!({"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {"response": "x", "synthetic": false}}, "session_id": "cse_1"})
        );
        let late = side_question_response("cse_1", "r2", Err(SIDE_QUESTION_TIMED_OUT.into()));
        assert_eq!(late["response"], json!({"subtype": "error", "request_id": "r2", "error": "side_question timed out: the host did not answer in time"}));
        let retry = side_question_progress("cse_1", "r1", SideProgress::Retry { attempt: 2, max_retries: 10, delay_ms: 1200, status: Some(529) });
        let keys: Vec<&str> = retry.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["type", "subtype", "request_id", "status", "attempt", "max_retries", "retry_delay_ms", "error_status", "uuid", "session_id"]
        );
        assert_eq!(retry["status"], "api_retry");
        assert_eq!(retry["retry_delay_ms"], 1200);
        assert_eq!(retry["error_status"], 529);
        let unknown = side_question_progress("cse_1", "r1", SideProgress::Retry { attempt: 1, max_retries: 10, delay_ms: 500, status: None });
        assert_eq!(unknown["error_status"], Value::Null);
    }

    #[test]
    fn remote_goal_reports_progress_and_clears_without_the_old_condition() {
        let goal = crate::goal::ActiveGoal {
            condition: "ship".into(), iterations: 2, set_at: 1, origin: "user",
            tokens_at_start: 100, last_reason: Some("tests pending".into()),
        };
        let sent = goal_event("cse_goal", Some(&goal));
        assert_eq!(sent["type"], "active_goal");
        assert_eq!(sent["value"]["condition"], "ship");
        assert_eq!(sent["value"]["iterations"], 2);
        assert_eq!(sent["value"]["last_reason"], "tests pending");
        assert_eq!(goal_event("cse_goal", None).get("value"), Some(&Value::Null));
    }

    #[test]
    fn set_model_requests_are_checked_before_the_session_sees_them() {
        assert_eq!(set_model_request(&json!({"subtype": "set_model"})), Ok(None));
        assert_eq!(set_model_request(&json!({"model": null})), Ok(None));
        assert_eq!(set_model_request(&json!({"model": "opus", "only_if_model_is_current": false})), Ok(Some("opus".into())));
        assert_eq!(set_model_request(&json!({"model": 4})), Err("set_model: model must be a string"));
        for flag in [json!(true), json!(null), json!("yes")] {
            assert_eq!(
                set_model_request(&json!({"model": "opus", "only_if_model_is_current": flag})),
                Err("set_model: Remote Control does not implement only_if_model_is_current. The request changed nothing.")
            );
        }
    }

    #[test]
    fn hooked_set_model_answers_with_its_notices_first() {
        let frames = set_model_frames("cse_1", "r1", SetModelAnswer::Hooked(Ok(vec!["kept".into()])));
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["subtype"], "informational");
        assert_eq!(frames[0]["content"], "kept");
        assert_eq!(frames[0]["level"], "notice");
        assert_eq!(frames[1], json!({"type": "control_response", "response": {"subtype": "success", "request_id": "r1"}, "session_id": "cse_1"}));
        let refused = set_model_frames("cse_1", "r2", SetModelAnswer::Hooked(Err("no".into())));
        assert_eq!(refused[0]["response"].to_string(), r#"{"subtype":"error","error":"no","request_id":"r2"}"#);
        let now = set_model_frames("cse_1", "r3", SetModelAnswer::Now(Err("no".into())));
        assert_eq!(now[0]["response"].to_string(), r#"{"subtype":"error","request_id":"r3","error":"no"}"#);
    }

    #[test]
    fn fast_mode_notice_names_only_a_change() {
        assert_eq!(fast_mode_notice(true, true, " \u{b7} Fast mode ON"), None);
        assert_eq!(fast_mode_notice(false, false, ""), None);
        assert_eq!(fast_mode_notice(true, false, " \u{b7} Fast mode OFF").as_deref(), Some("Fast mode OFF"));
        assert_eq!(fast_mode_notice(false, true, " \u{b7} Fast mode ON").as_deref(), Some("Fast mode ON"));
        assert_eq!(
            fast_mode_notice(false, true, " \u{b7} Fast mode ON \u{b7} Draws from usage credits").as_deref(),
            Some("Fast mode ON \u{b7} Draws from usage credits")
        );
    }

    #[test]
    fn disabled_profile_omits_terminal_commands_but_keeps_agents() {
        let mut profile = Profile {
            model: "model".into(),
            permission_mode: "default".into(),
            effort: "medium".into(),
            slash_commands: vec![],
            skills: vec![],
            agents: vec!["agent".into()],
            product_feedback_disabled: false,
            disable_slash_commands: true,
        };
        let disabled = profile.init_event("session");
        assert_eq!(disabled["slash_commands"], json!([]));
        assert_eq!(disabled["skills"], json!([]));
        assert_eq!(disabled["agents"], json!(["agent"]));
        assert_eq!(disabled["analytics_disabled"], true);
        assert!(disabled.get("terminal_slash_commands").is_none());
        profile.disable_slash_commands = false;
        assert!(profile.init_event("session").get("terminal_slash_commands").is_some());
    }

    #[tokio::test]
    async fn invalidation_during_shutdown_keeps_ordinary_steps_and_cleanup() {
        let authority = Mutex::new(true);
        let calls = Mutex::new(Vec::new());
        let started = tokio::sync::Notify::new();
        let resume = tokio::sync::Notify::new();
        let flushes = std::sync::atomic::AtomicUsize::new(0);
        let teardown = finish_teardown(
            vec![
                Step::ContextPut(json!({"external_metadata": {"context_usage": 123}})),
                Step::Events(vec![json!({"type": "farewell"})]),
            ],
            |step| calls.lock().push(match step {
                Step::ContextPut(_) if !*authority.lock() => "stale context queued",
                Step::Events(_) => "farewell",
                _ => "unexpected",
            }),
            || async {
                if flushes.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    started.notify_one();
                    resume.notified().await;
                }
            },
            async {
                calls.lock().push("archive");
                calls.lock().push("disconnect");
            },
        );
        let invalidate = async {
            started.notified().await;
            *authority.lock() = false;
            resume.notify_one();
        };
        tokio::join!(teardown, invalidate);
        assert_eq!(*calls.lock(), vec!["stale context queued", "farewell", "archive", "disconnect"]);
    }

    #[tokio::test]
    async fn current_trailing_steps_are_flushed_before_cleanup() {
        let calls = Mutex::new(Vec::new());
        finish_teardown(
            vec![Step::Put(json!({"context_usage": 123})), Step::Processed("event".into())],
            |step| calls.lock().push(match step {
                Step::Put(_) => "metadata",
                Step::ContextPut(_) => "context",
                Step::Processed(_) => "processed",
                Step::Events(_) => "events",
            }),
            || async { calls.lock().push("flush") },
            async { calls.lock().push("archive") },
        ).await;
        assert_eq!(*calls.lock(), vec!["flush", "metadata", "flush", "processed", "flush", "archive"]);
    }

    #[test]
    fn failure_lines_follow_the_reference() {
        let rejected = Failure::terminal(
            "Remote Control server rejected the request (HTTP 404) \u{2014} run /remote-control to retry",
        );
        assert_eq!(
            rejected.transcript(),
            "Remote Control disconnected \u{2014} Remote Control server rejected the request (HTTP 404) \u{2014} run /remote-control to retry"
        );
        let created = Failure::terminal("Session creation failed (server 404) \u{2014} see debug log");
        assert_eq!(
            created.transcript(),
            "Remote Control disconnected \u{2014} Session creation failed (server 404) \u{2014} see debug log \u{2014} run /remote-control to reconnect"
        );
        assert_eq!(
            created.notice(),
            (
                "Remote Control failed".to_string(),
                " \u{b7} Session creation failed (server 404) \u{2014} see debug log".to_string()
            )
        );
    }

    #[test]
    fn only_people_on_claude_clients_are_human() {
        assert!(human_platform(Some("web_claude_ai")));
        assert!(human_platform(Some("ios")));
        assert!(!human_platform(None));
        assert!(!human_platform(Some("slack")));
    }

    #[test]
    fn routines_and_inbox_are_triggers_and_the_rest_peers() {
        assert_eq!(Author::of(Some("web_claude_ai"), None), Author::Human);
        assert_eq!(Author::of(Some("scheduled_trigger"), None), Author::Trigger);
        assert_eq!(Author::of(Some("fire_routine"), None), Author::Trigger);
        assert_eq!(Author::of(None, Some("session_inbox")), Author::Trigger);
        assert_eq!(Author::of(Some("ios"), Some("hearth_human")), Author::Peer);
        assert_eq!(Author::of(Some("claude-in-slack"), None), Author::Peer);
        assert_eq!(Author::of(None, None), Author::Peer);
    }

    #[test]
    fn prompt_text_reads_strings_and_text_blocks() {
        assert_eq!(prompt_text(&json!("hi")), Some("hi".into()));
        assert_eq!(prompt_text(&json!([{"type": "text", "text": "a"}, {"type": "image"}])), Some("a".into()));
        assert_eq!(prompt_text(&json!([])), None);
    }

    #[test]
    fn local_commands_mirror_as_the_reference_records_them() {
        let answer = local_command_event("cse_1", "color", "red", "Session color set to: red");
        assert_eq!(answer["message"]["content"], json!([{"type": "text", "text": "Session color set to: red"}]));
        assert_eq!(answer["local_command_source"], "<local-command-stdout>Session color set to: red</local-command-stdout>");
        assert_eq!(answer["local_command_run"], json!({"command": "color", "args": "red"}));
        let users = local_command_user_events("cse_1", "exit", "", "Bye!");
        assert_eq!(users.len(), 3);
        assert_eq!(users[0]["isSynthetic"], true);
        assert_eq!(
            users[1]["message"]["content"],
            "<command-name>/exit</command-name>\n            <command-message>exit</command-message>\n            <command-args></command-args>"
        );
        assert_eq!(users[2]["message"]["content"], "<local-command-stdout>Bye!</local-command-stdout>");
    }

    #[test]
    fn a_late_connection_keeps_the_starting_owner_on_disk() {
        let initial = Owner { account: Some("a".into()), organization: Some("org".into()) };
        let switched = Owner { account: Some("b".into()), organization: Some("org".into()) };
        let pointer = pointer_of(&[bridge_session_record("local", "cse_old", &initial)]).unwrap();
        assert_eq!(pointer.owner, initial);
        assert_eq!(restored_reattach(&pointer, &switched), None);
    }

    #[test]
    fn a_conversation_reattaches_to_its_newest_pointer_unless_another_account_made_it() {
        let owner = |account: &str| Owner { account: Some(account.into()), organization: Some("org".into()) };
        let rows = vec![
            json!({"type": "bridge-session", "bridgeSessionId": "cse_old", "lastSequenceNum": 3, "ownerAccountUuid": "a", "ownerOrganizationUuid": "org"}),
            json!({"type": "user"}),
            json!({"type": "bridge-session", "bridgeSessionId": "cse_new", "lastSequenceNum": 7, "ownerAccountUuid": "a", "ownerOrganizationUuid": "org"}),
        ];
        let pointer = pointer_of(&rows).expect("pointer");
        assert_eq!(pointer, Pointer { cse: "cse_new".into(), seq: 7, owner: owner("a") });
        let mut cleared = rows.clone();
        cleared.push(cleared_bridge_session_record("local"));
        assert_eq!(pointer_of(&cleared), None);
        assert_eq!(restored_reattach(&pointer, &owner("a")), Some(Reattach { cse: "cse_new".into(), or_fail: false }));
        assert_eq!(restored_reattach(&pointer, &owner("b")), None);
        assert_eq!(restored_reattach(&pointer, &Owner::default()), Some(Reattach { cse: "cse_new".into(), or_fail: true }));
        let unowned = Pointer { owner: Owner::default(), ..pointer };
        assert_eq!(restored_reattach(&unowned, &owner("a")), Some(Reattach { cse: "cse_new".into(), or_fail: true }));
    }

    #[test]
    fn a_gone_session_is_replaced_by_a_fresh_one_unless_the_start_must_reattach() {
        let fallback = Reattach { cse: "cse_1".into(), or_fail: false };
        let must = Reattach { cse: "cse_1".into(), or_fail: true };
        for (status, outcome) in [
            (Some(200), Unarchived::Ok),
            (Some(409), Unarchived::Ok),
            (Some(404), Unarchived::Gone(Some(404))),
            (Some(403), Unarchived::Gone(Some(403))),
            (Some(400), Unarchived::Gone(Some(400))),
            (Some(401), Unarchived::Unknown),
            (Some(503), Unarchived::Unknown),
            (None, Unarchived::Unknown),
        ] {
            assert_eq!(unarchive_outcome("cse_1", status), outcome, "{status:?}");
        }
        assert_eq!(unarchive_outcome("bogus", Some(200)), Unarchived::Gone(None));
        assert_eq!(reattach_landing(&fallback, Unarchived::Ok), Landing::Reattach);
        assert_eq!(reattach_landing(&fallback, Unarchived::Unknown), Landing::Reattach);
        assert_eq!(reattach_landing(&fallback, Unarchived::Gone(Some(404))), Landing::Fresh);
        assert_eq!(reattach_landing(&must, Unarchived::Gone(Some(404))), Landing::Fail);
    }

    #[test]
    fn a_redelivered_fork_request_is_made_once_and_answered_for_each_delivery() {
        let mut forks = Forks::default();
        assert_eq!(fork_delivered(&mut forks, "f1"), Ok(true));
        assert_eq!(fork_delivered(&mut forks, "f1"), Ok(false));
        let answer = json!({"forked": true, "sessionId": "cse_x"});
        assert_eq!(fork_settled(&mut forks, "f1", Some(&answer)), 2);
        assert_eq!(fork_delivered(&mut forks, "f1"), Err(answer));
        assert_eq!(fork_delivered(&mut forks, "f2"), Ok(true));
        assert_eq!(fork_settled(&mut forks, "f2", None), 1);
        assert_eq!(fork_delivered(&mut forks, "f2"), Ok(true));
        for id in 0..20 {
            fork_delivered(&mut forks, &id.to_string()).unwrap();
            fork_settled(&mut forks, &id.to_string(), Some(&json!(id)));
        }
        assert_eq!(forks.settled.len(), 16);
    }

    #[test]
    fn current_branches_follow_head_and_a_detached_head_reports_null() {
        let dir = std::env::temp_dir().join(format!("claude-repl-branches-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"])
                .args(args)
                .current_dir(&dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "base"]);
        git(&["checkout", "-q", "-b", "feature/x"]);
        let head = dir.join(".git/HEAD");
        assert_eq!(head_branch(&head).as_deref(), Some("feature/x"));
        assert_eq!(
            current_branches("org/app", head_branch(&head).as_deref()),
            json!({"external_metadata": {"current_branches": {"org/app": "feature/x"}}})
        );
        git(&["checkout", "-q", "--detach"]);
        assert_eq!(head_branch(&head), None);
        assert_eq!(current_branches("org/app", None), json!({"external_metadata": {"current_branches": {"org/app": null}}}));
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn read_fake_request(socket: &mut tokio::net::TcpStream) -> Option<String> {
        use tokio::io::AsyncReadExt;
        let mut bytes = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = socket.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            bytes.extend_from_slice(&buf[..n]);
            if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&bytes[..end]).to_string();
                let length: usize = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if bytes.len() >= end + 4 + length {
                    return Some(String::from_utf8_lossy(&bytes).to_string());
                }
            }
        }
    }

    fn fake_rc_server(listener: tokio::net::TcpListener, base: String) -> UnboundedReceiver<String> {
        use tokio::io::AsyncWriteExt;
        let (seen, requests) = unbounded_channel();
        let minted = Arc::new(std::sync::atomic::AtomicU64::new(1));
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { return };
                let (seen, minted, base) = (seen.clone(), minted.clone(), base.clone());
                tokio::spawn(async move {
                    let Some(request) = read_fake_request(&mut socket).await else { return };
                    let head = request.lines().next().unwrap_or_default().to_string();
                    let _ = seen.send(request.clone());
                    if head.starts_with("POST ") && head.contains("/bridge ") {
                        let epoch = minted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        let body = json!({"worker_jwt": format!("jwt-{epoch}"), "api_base_url": base, "worker_epoch": epoch, "expires_in": 3600}).to_string();
                        let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = socket.write_all(reply.as_bytes()).await;
                        return;
                    }
                    if head.starts_with("GET ") && head.contains("/worker/events/stream") {
                        if request.contains("Bearer jwt-1\r\n") {
                            let _ = socket.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            return;
                        }
                        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n").await;
                        if request.contains("Bearer jwt-2\r\n") {
                            let frame = json!({"event_id": "evt-1", "payload": {"type": "user", "uuid": "p-1", "message": {"role": "user", "content": "hello"}}});
                            let _ = socket.write_all(format!("event: client_event\nid: 1\ndata: {frame}\n\n").as_bytes()).await;
                        }
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        return;
                    }
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await;
                });
            }
        });
        requests
    }

    #[tokio::test]
    async fn a_closed_worker_is_rebuilt_on_fresh_credentials_until_the_hourly_budget_runs_out() {
        let _link = TEST_LINK.lock().await;
        tokio::time::timeout(Duration::from_secs(60), async {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let mut seen = fake_rc_server(listener, base.clone());
            let transport = WorkerTransport::new(WorkerConfig {
                session_url: api::sdk_url(&base, "cse_rc"),
                token: "jwt-1".into(),
                epoch: 1,
                client_platform: PLATFORM,
            });
            let remint = Remint::for_test(&base, || Box::pin(async { Some("oauth-test".to_string()) }), || Box::pin(async { true }));
            let mut bridge = serve_recovering_for_test("cse_rc", transport, remint);
            let mut events = bridge.take_events();
            assert!(matches!(events.recv().await, Some(Event::Reconnecting)), "the 401 starts a recovery");
            assert!(matches!(events.recv().await, Some(Event::Reconnected)));
            match events.recv().await {
                Some(Event::Prompt { text, .. }) => assert_eq!(text, "hello"),
                _ => panic!("the rebuilt worker's stream delivers the prompt"),
            }
            let mut requests = Vec::new();
            while !requests.iter().any(|request: &String| request.starts_with("GET ") && request.contains("Bearer jwt-2\r\n")) {
                requests.push(seen.recv().await.unwrap());
            }
            let mint = requests.iter().find(|request| request.starts_with("POST /v1/code/sessions/cse_rc/bridge ")).expect("fresh credentials minted");
            assert!(mint.contains("Bearer oauth-test\r\n"), "{mint}");
            let register = requests
                .iter()
                .find(|request| request.starts_with("PUT /v1/code/sessions/cse_rc/worker ") && request.contains("Bearer jwt-2\r\n"))
                .expect("the rebuilt worker registers");
            assert!(register.contains("\"worker_status\":\"idle\"") && register.contains("\"worker_epoch\":2"), "{register}");
            let current = || bridge.shared.link.lock().as_ref().map(|link| link.transport.clone()).expect("linked");
            assert_eq!(current().epoch(), 2);
            for epoch in 3..=5 {
                current().close_with(4093);
                assert!(matches!(events.recv().await, Some(Event::Reconnecting)), "heartbeat recovery {epoch}");
                assert!(matches!(events.recv().await, Some(Event::Reconnected)), "heartbeat recovery {epoch} reconnects");
                assert_eq!(current().epoch(), epoch);
            }
            current().close_with(4093);
            match events.recv().await {
                Some(Event::Failed(failure)) => {
                    assert_eq!(failure.detail, recovery::KEPT_DROPPING);
                    assert_eq!(failure.kind, FailureKind::Terminal);
                    assert!(failure.was_connected);
                }
                _ => panic!("the fourth heartbeat recovery in an hour ends the bridge"),
            }
        })
        .await
        .expect("bridge recovery timed out");
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreachable_server_ends_a_heartbeat_recovery_after_about_thirty_minutes() {
        let remint = Remint::for_test("http://127.0.0.1:1", || Box::pin(async { Some("oauth-test".to_string()) }), || Box::pin(async { true }));
        let started = tokio::time::Instant::now();
        let failure = remint.recover("cse_rc", 4093, true).await.err().expect("gives up");
        assert_eq!(failure.detail, "could not reach the Remote Control server for about 30 minutes");
        assert_eq!(failure.kind, FailureKind::Terminal);
        let waited = started.elapsed();
        assert!(waited >= Duration::from_secs(14 * 5) && waited <= Duration::from_secs(3600 + 17 * 30), "{waited:?}");
        assert!(tokio::time::timeout(Duration::from_secs(4 * 3600), remint.recover("cse_rc", 401, true)).await.is_err());
    }
}
