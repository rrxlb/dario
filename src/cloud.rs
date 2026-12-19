use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};

use crate::api::{ApiClient, Message};
use crate::config;

const API: &str = "https://api.anthropic.com";

pub const SIGN_IN_REQUIRED: &str =
    "Cloud sessions need a claude.ai sign-in. Run `claude auth login` (or /login in a local session), then try again.";
const NO_ORGANIZATION: &str = "Unable to get organization UUID";

fn client() -> reqwest::Client {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        crate::onboarding::provider::credential_client(reqwest::Client::builder().connect_timeout(Duration::from_secs(15)))
            .expect("failed to initialize cloud HTTP client")
    });
    CLIENT.clone()
}

pub(crate) fn http_client() -> reqwest::Client {
    client()
}

fn env_token() -> Option<String> {
    std::env::var("CLAUDE_CODE_OAUTH_TOKEN").ok().filter(|token| !token.trim().is_empty())
}

pub fn claude_ai_token() -> Option<String> {
    env_token().or_else(|| crate::oauth::load().map(|stored| stored.access_token))
}

pub(crate) fn organization_uuid() -> Option<String> {
    config::global_oauth_account()?
        .get("organizationUuid")?
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

async fn session_organization_uuid() -> Option<String> {
    let org = crate::oauth::organization_uuid().await?;
    if !org.is_empty() && org.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Some(org);
    }
    crate::skills::debug_log_at("warn", "The organization ID is not one plain path segment; cloud-session requests take it as none");
    None
}

fn platform(print: bool) -> &'static str {
    if print { "claude_code_sdk" } else { "claude_code_cli" }
}

fn cloud_request(builder: reqwest::RequestBuilder, token: &str, print: bool) -> reqwest::RequestBuilder {
    builder
        .header("accept", "application/json, text/plain, */*")
        .header("accept-encoding", "gzip, compress, deflate, br")
        .header("connection", "close")
        .header("content-type", "application/json")
        .header("user-agent", format!("claude-code/{}", config::VERSION))
        .bearer_auth(token)
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-client-platform", platform(print))
        .timeout(Duration::from_secs(20))
}

pub fn session_url(id: &str) -> String {
    format!("https://claude.ai/code/{id}?from=cli&m=0")
}

fn auth_precedence(prefix: &str, suffix: &str) -> Option<String> {
    if std::env::var("ANTHROPIC_API_KEY").is_ok_and(|key| !key.trim().is_empty()) {
        return Some(format!("{prefix} ANTHROPIC_API_KEY is set, so this session is using API-key auth \u{2014} unset it (or run in a shell without it) {suffix}"));
    }
    if api_key_helper_configured() {
        return Some(format!("{prefix} apiKeyHelper is configured, so this session is using API-key auth \u{2014} unset it {suffix}"));
    }
    if std::env::var("ANTHROPIC_AUTH_TOKEN").is_ok_and(|token| !token.trim().is_empty()) {
        return Some(format!("{prefix} ANTHROPIC_AUTH_TOKEN is set, so this session is using API-key auth \u{2014} unset it (or run in a shell without it) {suffix}"));
    }
    None
}

fn api_key_helper_configured() -> bool {
    config::settings_sources().iter().any(|(_, source)| source.get("apiKeyHelper").is_some_and(Value::is_string))
}

fn api_credential_over_login() -> Option<&'static str> {
    if std::env::var_os("ANTHROPIC_UNIX_SOCKET").is_some() {
        return None;
    }
    let login = crate::oauth::load().is_some_and(|stored| !stored.access_token.is_empty() && stored.scopes.iter().any(|scope| scope == "user:inference"));
    if !login {
        return None;
    }
    if std::env::var("ANTHROPIC_API_KEY").is_ok_and(|key| !key.trim().is_empty()) {
        Some("ANTHROPIC_API_KEY")
    } else if api_key_helper_configured() {
        Some("apiKeyHelper")
    } else if std::env::var("ANTHROPIC_AUTH_TOKEN").is_ok_and(|token| !token.trim().is_empty()) {
        Some("ANTHROPIC_AUTH_TOKEN")
    } else {
        None
    }
}

const CLOUD_USES_LOGIN: &str = "Cloud sessions use your claude.ai login.";

fn cloud_refusal() -> Option<String> {
    use crate::policy_limits::{self as policy, DenyKind};
    const KEY: &str = "allow_remote_sessions";
    let (label, verb) = policy::label(KEY);
    let reason = policy::denied_reason(KEY, label, verb, None)?;
    let kind = policy::deny_kind(KEY);
    if kind == Some(DenyKind::OrgDenied) {
        let Some(source) = (policy::served_verdict() && policy::taints().is_empty()).then(api_credential_over_login).flatten() else {
            return Some(reason);
        };
        let short = format!("{label} {verb} disabled by your organization's policy.");
        let noun = match source {
            "apiKeyHelper" => return Some(short),
            "ANTHROPIC_API_KEY" => "key",
            _ => "token",
        };
        return Some(format!(
            "{short} This session is using {source}, so Claude Code checked the policy for the organization that {noun} belongs to. {CLOUD_USES_LOGIN}"
        ));
    }
    let Some(outcome) = policy::last_outcome() else { return Some(reason) };
    if kind != Some(DenyKind::CacheMiss) || outcome.success || outcome.http_status == Some(404) {
        return Some(reason);
    }
    let login_only = || env_token().is_none() && crate::oauth::load().is_some() && auth_precedence("", "").is_none();
    if outcome.retrying {
        return Some(retrying_refusal(reason, &outcome, policy::hinted_denied(KEY), login_only));
    }
    let unavailable = policy::unavailable_text(label, verb, &outcome);
    if outcome.error_code != policy::ErrorCode::AuthFailed || outcome.http_status == Some(403) || policy::hinted_denied(KEY) {
        return Some(unavailable);
    }
    if api_credential_over_login().is_some() {
        if let Some(blocker) = auth_precedence(CLOUD_USES_LOGIN, "to use cloud sessions.") {
            return Some(format!("{unavailable} {blocker}"));
        }
    }
    if outcome.http_status == Some(401) && login_only() {
        return Some(format!("{unavailable} Run `claude auth login` (or /login in a local session), then try again."));
    }
    Some(unavailable)
}

fn retrying_refusal(reason: String, outcome: &crate::policy_limits::Outcome, hinted_denied: bool, login_only: impl FnOnce() -> bool) -> String {
    if outcome.error_code == crate::policy_limits::ErrorCode::AuthFailed && outcome.http_status == Some(401) && !hinted_denied && login_only() {
        return format!("{reason} If that doesn't help, run `claude auth login` (or /login in a local session).");
    }
    reason
}

pub async fn cloud_policy_refusal() -> Option<String> {
    crate::policy_limits::wait_for_load().await;
    cloud_refusal()
}

pub fn parse_session_ref(value: &str) -> Option<String> {
    let value = value.trim();
    let is_id = |id: &str| {
        (id.starts_with("session_") || id.starts_with("cse_"))
            && id.len() > id.find('_').unwrap_or(0) + 1
            && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    if is_id(value) {
        return Some(value.to_string());
    }
    let rest = value.strip_prefix("https://claude.ai/code/")?;
    let id = rest.split(['?', '#', '/']).next()?;
    is_id(id).then(|| id.to_string())
}

pub(crate) fn teleport_argument(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    parse_session_ref(value).ok_or_else(|| "Expected a cloud session ID or https://claude.ai/code/ session URL".into())
}

async fn teleport_token() -> Option<String> {
    if let Some(token) = env_token() {
        return Some(token);
    }
    crate::oauth::refresh_stored(false).await;
    claude_ai_token()
}

async fn session_get(
    token: &str,
    retry_transient: bool,
    build: impl Fn(&str) -> reqwest::RequestBuilder,
) -> Result<reqwest::Response, reqwest::Error> {
    let response = get_with_retry(|| build(token), retry_transient).await?;
    if response.status() == reqwest::StatusCode::UNAUTHORIZED && env_token().is_none()
        && crate::oauth::recover_refused(token).await
    {
        if let Some(fresh) = claude_ai_token().filter(|fresh| fresh != token) {
            return get_with_retry(|| build(&fresh), retry_transient).await;
        }
    }
    Ok(response)
}

async fn fetch_session(token: &str, id: &str, print: bool) -> Result<Value, String> {
    let build = |token: &str| cloud_request(client().get(format!("{API}/v1/code/sessions/{id}")), token, print);
    let response = if print { build(token).send().await } else { session_get(token, false, build).await }
        .map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    if status != 200 {
        let message = response.json::<Value>().await.ok().and_then(|body| api_error_message(&body));
        if status == 404 {
            return Err(format!("Session not found: {id}"));
        }
        if status == 401 {
            return Err("Session expired. Please run /login to sign in again.".into());
        }
        return Err(message.unwrap_or_else(|| format!("Failed to fetch session: HTTP {status}")));
    }
    let body = response.json::<Value>().await.map_err(|error| error.to_string())?;
    body.get("response_shape")
        .or_else(|| body.get("session"))
        .filter(|session| session.get("id").and_then(Value::as_str).is_some())
        .cloned()
        .ok_or_else(|| format!("Session not found: {id}"))
}

fn api_error_message(body: &Value) -> Option<String> {
    body.pointer("/error/message").and_then(Value::as_str).map(str::to_string)
}

pub async fn environment_print_refusal(environment: &str, prompt: &str, cwd: &Path) -> Option<String> {
    let Some(org) = session_organization_uuid().await else {
        return Some("Error: Unable to get organization UUID for cloud session creation".to_string());
    };
    let Some(token) = claude_ai_token() else {
        return Some(format!("Error: {SIGN_IN_REQUIRED}"));
    };
    if repo_context(cwd).repo.is_some() {
        return None;
    }
    let _ = title_and_branch(&token, &org, true, prompt).await;
    Some(format!("Error: The selected environment \"{environment}\" requires a git source, but no GitHub remote was detected. Check that `git remote get-url origin` returns a GitHub URL."))
}

pub async fn print_attach(id: &str, prompt: Option<&str>, output_format: &str) -> i32 {
    if let Some(refusal) = cloud_policy_refusal().await {
        eprintln!("Error: {refusal}");
        return 1;
    }
    if output_format == "stream-json" {
        crate::console::cli_error!("Error: --cloud <session_id> does not support --output-format stream-json");
        return 1;
    }
    let Some(prompt) = prompt.filter(|prompt| !prompt.trim().is_empty()) else {
        crate::console::cli_error!("Error: non-interactive --cloud <session_id> requires a prompt (positional or stdin).");
        return 1;
    };
    let result = send_to_session(id, prompt).await;
    let url = session_url(id);
    match result {
        Ok(()) => {
            if output_format == "json" {
                println!("{}", json!({"ok": true, "session_id": id, "url": url}));
            } else {
                println!("Sent to cloud session.");
                println!("Session ID: {id}");
                println!("View: {url}");
            }
            0
        }
        Err(reason) => {
            if output_format == "json" {
                println!("{}", json!({"ok": false, "session_id": id, "error": reason}));
            }
            eprintln!("Error: failed to send message to cloud session {id}: {reason}");
            1
        }
    }
}

async fn send_to_session(id: &str, prompt: &str) -> Result<(), String> {
    let token = claude_ai_token().ok_or_else(|| SIGN_IN_REQUIRED.to_string())?;
    session_organization_uuid().await.ok_or_else(|| NO_ORGANIZATION.to_string())?;
    tokio::spawn(crate::config::refresh_bootstrap(true));
    let session = fetch_session(&token, id, true).await?;
    if session.get("status").or_else(|| session.get("session_status")).and_then(Value::as_str) == Some("archived") {
        return Err(format!("cloud session {id} is archived and cannot accept new messages"));
    }
    let body = json!({"events": [{"payload": {
        "uuid": uuid::Uuid::new_v4().to_string(),
        "session_id": id,
        "type": "user",
        "parent_tool_use_id": null,
        "message": {"role": "user", "content": prompt},
    }}]});
    crate::privacy::json(API, crate::privacy::Purpose::Cloud, &body).await?;
    let response = cloud_request(client().post(format!("{API}/v1/code/sessions/{id}/events")), &token, true)
        .json(&body)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    if (200..300).contains(&status) {
        return Ok(());
    }
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Err(format!("{} (HTTP {status})", api_error_message(&body).unwrap_or_else(|| "request failed".into())))
}

pub fn print_wrapped(text: &str) {
    println!("{text}");
}

const DEFAULT_ENVIRONMENT: &str = "Default";

pub(crate) async fn list_environments(token: &str, org: &str, print: bool) -> Result<Vec<Value>, String> {
    let mut after: Option<String> = None;
    let mut environments: Vec<Value> = Vec::new();
    for _ in 0..10 {
        let mut query = vec![("limit".to_string(), "100".to_string())];
        if let Some(id) = &after {
            query.push(("after_id".into(), id.clone()));
        }
        let response = cloud_request(client().get(format!("{API}/v1/environment_providers")), token, print)
            .header("x-organization-uuid", org)
            .query(&query)
            .send()
            .await
            .map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!("Request failed with status code {status}"));
        }
        if status != 200 {
            return Err(format!("Failed to fetch environments: HTTP {status}"));
        }
        let page = response.json::<Value>().await.map_err(|error| error.to_string())?;
        let items = page.get("environments").and_then(Value::as_array).cloned().unwrap_or_default();
        let last = page.get("last_id").and_then(Value::as_str).map(str::to_string);
        let more = page.get("has_more").and_then(Value::as_bool) == Some(true);
        let empty = items.is_empty();
        environments.extend(items);
        if !more || empty || last.is_none() {
            break;
        }
        after = last;
    }
    let any = !environments.is_empty();
    if config::read_global_root().get("hasRemoteEnvironment").and_then(Value::as_bool) != Some(any) {
        config::set_global_setting("hasRemoteEnvironment", Value::Bool(any));
    }
    Ok(environments)
}

pub(crate) async fn list_self_hosted_pools(token: &str, org: &str, print: bool) -> Vec<Value> {
    let response = cloud_request(client().get(format!("{API}/v1/code/runners/self-hosted/pools")), token, print)
        .header("anthropic-beta", "ccr-byoc-2025-07-29")
        .header("x-organization-uuid", org)
        .query(&[("limit", "100"), ("view", "POOL_VIEW_SNAPSHOT")])
        .send()
        .await;
    let Ok(response) = response else { return Vec::new() };
    if response.status().as_u16() != 200 {
        return Vec::new();
    }
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    body.get("pools")
        .and_then(Value::as_array)
        .map(|pools| {
            pools
                .iter()
                .map(|pool| {
                    json!({
                        "kind": "self_hosted_pool",
                        "pool_id": pool.get("pool_id").cloned().unwrap_or(Value::Null),
                        "name": pool.get("name").cloned().unwrap_or(Value::Null),
                        "created_at": pool.get("created_at").cloned().unwrap_or(Value::Null),
                        "alive_runner_count": pool.get("alive_runner_count").and_then(Value::as_u64).unwrap_or(0),
                        "caller_can_enqueue": pool.get("caller_can_enqueue").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `GET /v1/code/environment-products`: which environments the organization
/// limits to products other than Claude Code. `None` when it could not be
/// read, and then every environment is listed.
pub(crate) async fn environment_limits(token: &str, org: &str, print: bool) -> Option<Value> {
    match read_environment_limits(token, org, print).await {
        Ok(limits) => Some(limits),
        Err(error) => {
            crate::skills::debug_log_at(
                "debug",
                &format!("Couldn't read which environments the organization limits to other products, so all are listed: {error}"),
            );
            None
        }
    }
}

async fn read_environment_limits(token: &str, org: &str, print: bool) -> Result<Value, String> {
    let response = cloud_request(client().get(format!("{API}/v1/code/environment-products")), token, print)
        .header("anthropic-beta", "ccr-byoc-2025-07-29")
        .header("x-organization-uuid", org)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!("Request failed with status code {status}"));
    }
    response.json::<Value>().await.map_err(|error| error.to_string())
}

/// The environments Claude Code may use: an environment the limits name with
/// a product list that leaves out Claude Code is dropped; one they do not name
/// is open to every product.
pub(crate) fn environments_for_claude_code(environments: Vec<Value>, limits: Option<&Value>) -> Vec<Value> {
    let Some(limited) = limits.and_then(|limits| limits.get("environments")).and_then(Value::as_array) else {
        return environments;
    };
    let elsewhere = |env: &Value| {
        let Some(id) = env.get("environment_id").and_then(Value::as_str) else { return false };
        limited.iter().any(|entry| {
            entry.get("environment_id").and_then(Value::as_str) == Some(id)
                && entry.get("products").and_then(Value::as_array).is_some_and(|products| {
                    !products.is_empty() && !products.iter().any(|product| product.as_str() == Some("claude_code"))
                })
        })
    };
    environments.into_iter().filter(|env| !elsewhere(env)).collect()
}

pub(crate) fn environment_key(env: &Value) -> Option<&str> {
    if env.get("kind").and_then(Value::as_str) == Some("self_hosted_pool") {
        env.get("pool_id").and_then(Value::as_str)
    } else {
        env.get("environment_id").and_then(Value::as_str)
    }
}

pub(crate) struct ConfiguredEnvironment {
    pub id: Option<String>,
    pub source: Option<&'static str>,
    pub ignored_pool: Option<(String, &'static str)>,
}

fn is_pool(id: &str) -> bool {
    id.starts_with("ccpool_")
}

pub(crate) fn configured_environment(cwd: &Path) -> ConfiguredEnvironment {
    let flag = config::settings_sources()
        .into_iter()
        .find(|(name, _)| name == "flagSettings")
        .map(|(_, value)| value)
        .unwrap_or(Value::Null);
    let sources: [(&'static str, Value); 4] = [
        ("flagSettings", flag),
        ("localSettings", config::local_settings(cwd)),
        ("projectSettings", config::project_settings(cwd)),
        ("userSettings", config::read_config_root()),
    ];
    let mut ignored: Option<(String, &'static str)> = None;
    for (source, settings) in sources {
        let Some(id) = settings.pointer("/remote/defaultEnvironmentId").and_then(Value::as_str) else {
            continue;
        };
        if is_pool(id) && matches!(source, "localSettings" | "projectSettings") {
            ignored.get_or_insert_with(|| (id.to_string(), source));
            continue;
        }
        let ignored_pool = ignored.filter(|(pool, _)| pool != id);
        return ConfiguredEnvironment { id: Some(id.to_string()), source: Some(source), ignored_pool };
    }
    ConfiguredEnvironment { id: None, source: None, ignored_pool: ignored }
}

async fn environment_id(token: &str, org: &str, cwd: &Path) -> Result<String, String> {
    let configured = configured_environment(cwd).id;
    if let Some(pool) = configured.as_deref().filter(|id| is_pool(id)) {
        return Ok(pool.to_string());
    }
    let environments = list_environments(token, org, false).await?;
    let id_of = |env: &Value| env.get("environment_id").and_then(Value::as_str).map(str::to_string);
    let kind_of = |env: &Value| env.get("kind").and_then(Value::as_str).map(str::to_string);
    let chosen = configured
        .as_deref()
        .and_then(|wanted| environments.iter().find(|env| id_of(env).as_deref() == Some(wanted)))
        .or_else(|| environments.iter().find(|env| kind_of(env).as_deref() == Some("anthropic_cloud")))
        .or_else(|| environments.iter().find(|env| kind_of(env).as_deref() != Some("bridge")))
        .or_else(|| environments.first());
    if let Some(id) = chosen.and_then(id_of) {
        return Ok(id);
    }
    let created = create_default_environment(token, org, false).await.ok();
    created
        .as_ref()
        .and_then(|env| env.get("environment_id").and_then(Value::as_str))
        .map(str::to_string)
        .ok_or_else(|| {
            "Could not create a cloud environment. Set one up at https://claude.ai/code/onboarding?magic=env-setup".to_string()
        })
}

pub(crate) struct EnvironmentCreateError {
    pub(crate) status: Option<u16>,
    pub(crate) code: Option<String>,
    pub(crate) text: String,
}

impl EnvironmentCreateError {
    pub(crate) fn forbidden_with(&self, code: &str) -> bool {
        self.status == Some(403) && self.code.as_deref() == Some(code)
    }
}

pub(crate) async fn create_default_environment(token: &str, org: &str, print: bool) -> Result<Value, String> {
    create_default_environment_detailed(token, org, print).await.map_err(|error| error.text)
}

pub(crate) async fn create_default_environment_detailed(token: &str, org: &str, print: bool) -> Result<Value, EnvironmentCreateError> {
    let failed = |status: Option<u16>, code: Option<String>, text: String| EnvironmentCreateError { status, code, text };
    let response = cloud_request(client().post(format!("{API}/v1/environment_providers/cloud/create")), token, print)
        .header("anthropic-beta", "ccr-byoc-2025-07-29")
        .header("x-organization-uuid", org)
        .timeout(Duration::from_secs(15))
        .json(&json!({
            "name": DEFAULT_ENVIRONMENT,
            "kind": "anthropic_cloud",
            "description": "Default - trusted network access",
            "config": {
                "environment_type": "anthropic",
                "cwd": "/home/user",
                "init_script": null,
                "environment": {},
                "languages": [{"name": "python", "version": "3.11"}, {"name": "node", "version": "20"}],
                "network_config": {"allowed_hosts": [], "allow_default_hosts": true},
            },
        }))
        .send()
        .await
        .map_err(|error| failed(None, None, format!("AxiosError: {error}")))?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        let code = body.pointer("/error/details/error_code").and_then(Value::as_str).map(str::to_string);
        return Err(failed(Some(status), code, format!("AxiosError: Request failed with status code {status}")));
    }
    response.json::<Value>().await.map_err(|error| failed(Some(status), None, format!("SyntaxError: {error}")))
}

fn git(cwd: &Path, args: &[&str]) -> Option<String> {
    let output = crate::sandbox::helper_env::launch(crate::platform::command("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null()))
        .output()
        .ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn github_repo(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://github.com/")
        .or_else(|| url.strip_prefix("http://github.com/"))
        .or_else(|| url.strip_prefix("ssh://git@github.com/"))
        .or_else(|| url.strip_prefix("git@github.com:"))?;
    let rest = rest.trim_end_matches('/');
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let mut parts = rest.split('/');
    let (owner, repo) = (parts.next()?, parts.next()?);
    (parts.next().is_none() && !owner.is_empty() && !repo.is_empty()).then(|| format!("{owner}/{repo}"))
}

fn origin_repo(cwd: &Path) -> Option<String> {
    github_repo(&git(cwd, &["config", "--get", "remote.origin.url"])?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoteRepo {
    pub host: String,
    pub owner: String,
    pub name: String,
}

impl RemoteRepo {
    pub(crate) fn slug(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
}

fn plain_repo_part(text: &str) -> bool {
    !text.is_empty()
        && text != "."
        && text != ".."
        && !text.starts_with('-')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn plain_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('-')
        && host.contains('.')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && host.rsplit('.').next().is_some_and(|label| !label.is_empty() && label.chars().all(|c| c.is_ascii_alphabetic()))
}

pub(crate) fn parse_remote_repo(url: &str) -> Option<RemoteRepo> {
    static SCP: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^git@([^:/@]+):([^/]+)/([^/]+?)(?:\.git)?/?$").expect("scp remote"));
    static URL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(https?|ssh|git)://(?:[^@/?#]*@)?([^/:?#@]+(?::\d+)?)/([^/]+)/([^/]+?)(?:\.git)?/?$").expect("url remote")
    });
    let url = url.trim();
    let (host, owner, name) = if let Some(caps) = SCP.captures(url) {
        if !plain_host(&caps[1]) {
            return None;
        }
        (caps[1].to_string(), caps[2].to_string(), caps[3].to_string())
    } else {
        let caps = URL.captures(url)?;
        let bare = caps[2].split(':').next().unwrap_or_default();
        if !plain_host(bare) {
            return None;
        }
        let host = if matches!(&caps[1], "https" | "http") { caps[2].to_string() } else { bare.to_string() };
        (host, caps[3].to_string(), caps[4].to_string())
    };
    (plain_repo_part(&owner) && plain_repo_part(&name)).then_some(RemoteRepo { host, owner, name })
}

fn without_port(host: &str) -> &str {
    match host.rfind(':') {
        Some(at) if at + 1 < host.len() && host[at + 1..].bytes().all(|byte| byte.is_ascii_digit()) => &host[..at],
        _ => host,
    }
}

fn code_host(host: &str) -> &'static str {
    let mut host = without_port(host).trim_end_matches('.').to_ascii_lowercase();
    while let Some(rest) = host.strip_prefix("www.") {
        host = rest.to_string();
    }
    match host.as_str() {
        "github.com" | "ssh.github.com" => "github",
        "gitlab.com" | "altssh.gitlab.com" => "gitlab",
        "bitbucket.org" | "altssh.bitbucket.org" | "ssh.bitbucket.org" => "bitbucket",
        _ => "other",
    }
}

pub(crate) fn source_host(host: &str) -> String {
    if host == without_port(host) && code_host(host) == "bitbucket" {
        "bitbucket.org".to_string()
    } else {
        host.to_string()
    }
}

fn compared_host(host: &str) -> String {
    source_host(without_port(&host.to_lowercase()))
}

fn origin_remote(cwd: &Path) -> Option<RemoteRepo> {
    parse_remote_repo(&git(cwd, &["config", "--get", "remote.origin.url"])?)
}

struct RepoContext {
    sources: Vec<Value>,
    repo: Option<String>,
    github: bool,
    diverged: bool,
    note: Option<String>,
}

fn repo_context(cwd: &Path) -> RepoContext {
    if !config::is_git_repo(cwd) {
        return RepoContext {
            sources: Vec::new(),
            repo: None,
            github: false,
            diverged: false,
            note: Some(
                "This folder is not a git repository, so the cloud session starts empty: nothing from this folder is copied into it."
                    .into(),
            ),
        };
    }
    let Some(remote) = origin_remote(cwd) else {
        return RepoContext {
            sources: Vec::new(),
            repo: None,
            github: false,
            diverged: false,
            note: Some(
                "No GitHub repository was found for this folder, so the cloud session starts empty: nothing from this folder is copied into it. If this project is not on GitHub yet, you can create a repository at https://github.com/new and push to it."
                    .into(),
            ),
        };
    };
    let branch = git(cwd, &["symbolic-ref", "--quiet", "--short", "HEAD"]).unwrap_or_else(|| "main".into());
    let default_branch = git(cwd, &["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"])
        .and_then(|name| name.strip_prefix("origin/").map(str::to_string))
        .unwrap_or_else(|| branch.clone());
    let pushed = git(cwd, &["rev-parse", "--verify", "--quiet", &format!("refs/remotes/origin/{branch}")]).is_some();
    let shares_history = pushed && git(cwd, &["merge-base", "HEAD", &format!("refs/remotes/origin/{branch}")]).is_some();
    let (revision, note) = if shares_history {
        (branch, None)
    } else {
        let note = format!(
            "Branch {branch} shares no history with origin as last fetched here, so the cloud session starts from {default_branch} instead; commits and changes that exist only on this machine are not in it."
        );
        (default_branch, Some(note))
    };
    RepoContext {
        sources: vec![json!({"type": "git_repository", "url": format!("https://{}/{}/{}", source_host(&remote.host), remote.owner, remote.name), "revision": revision})],
        repo: Some(remote.slug()),
        github: code_host(&remote.host) == "github",
        diverged: no_shared_history(cwd),
        note,
    }
}

fn no_shared_history(cwd: &Path) -> bool {
    let total = git(cwd, &["rev-list", "--count", "HEAD"]);
    let own = git(cwd, &["rev-list", "--count", "HEAD", "--not", "--remotes=origin"]);
    matches!((total, own), (Some(total), Some(own)) if total == own && total != "0")
}

fn naming_message(task: &str) -> String {
    const LIMIT: usize = 2000;
    const HEAD: usize = 1500;
    let units: Vec<u16> = task.encode_utf16().collect();
    if units.len() <= LIMIT {
        return task.to_string();
    }
    let note = |omitted: usize| format!("\n[\u{2026} {omitted} characters omitted \u{2026}]\n");
    let tail = LIMIT - HEAD - note(units.len()).encode_utf16().count();
    let omitted = units.len() - HEAD - tail;
    let part = |range: std::ops::Range<usize>| String::from_utf16_lossy(&units[range]);
    format!("{}{}{}", part(0..HEAD), note(omitted), part(units.len() - tail..units.len()))
}

async fn title_and_branch(token: &str, org: &str, print: bool, description: &str) -> (String, String) {
    use crate::policy_limits::{tainted, verdict_absent};
    let fallback = || (default_title(description, tainted("ldr")), "claude/task".to_string());
    // Never disclose the prompt to a second service just to generate a title.
    if !crate::privacy::background() { return fallback(); }
    if let Some(why) = naming_held(verdict_absent(), tainted("hipaa"), tainted("zdr") || tainted("ldr")) {
        crate::skills::debug_log_at("debug", &format!("Session name request not sent ({why}); using the default title and branch"));
        return fallback();
    }
    let naming = json!({"first_session_message": naming_message(description)});
    if crate::privacy::json(API, crate::privacy::Purpose::Cloud, &naming).await.is_err() { return fallback(); }
    let response = match cloud_request(client().post(format!("{API}/api/organizations/{org}/dust/generate_title_and_branch")), token, print)
        .header("anthropic-beta", "oauth-2025-04-20")
        .header("x-organization-uuid", org)
        .timeout(Duration::from_secs(15))
        .json(&naming)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            crate::skills::debug_log_at("error", &format!("Error generating title and branch: {error}"));
            return fallback();
        }
    };
    if !response.status().is_success() {
        crate::skills::debug_log_at("debug", &format!("Session name request not sent (HTTP {}); using the default title and branch", response.status().as_u16()));
        return fallback();
    }
    let value: Option<Value> = response.json().await.ok();
    let parsed = value.as_ref().and_then(|value| Some((value.get("title")?.as_str()?, value.get("branch_name")?.as_str()?)));
    let Some((title, branch)) = parsed else {
        crate::skills::debug_log_at("error", "Error generating title and branch: the answer has no title and branch_name");
        return fallback();
    };
    let (default, _) = fallback();
    let title = if title.is_empty() { default } else { title.to_string() };
    let branch = branch.trim();
    let word = |part: &str| {
        let mut chars = part.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
    };
    let parts: Vec<&str> = branch.split('/').collect();
    let branch = if parts.len() >= 2 && parts.iter().all(|part| word(part)) { branch.to_string() } else { "claude/task".to_string() };
    (title, branch)
}

fn naming_held(verdict_absent: bool, hipaa: bool, retention: bool) -> Option<&'static str> {
    if verdict_absent {
        Some("no organization policy verdict held")
    } else if hipaa {
        Some("HIPAA taint in effect for this process")
    } else if retention {
        Some("data-retention taint in effect")
    } else {
        None
    }
}

fn default_title(description: &str, limited_retention: bool) -> String {
    if limited_retention {
        "Remote task".to_string()
    } else {
        crate::scheduled_firing::truncate_width(description, 75)
    }
}

pub fn launch_description(
    description: &str,
    launch_prompt: Option<&str>,
    piped: Option<&crate::tui::piped_launch::PipedLaunchPrompt>,
) -> String {
    match piped {
        Some(piped) if (description.is_empty() || launch_prompt == Some(description)) && crate::tui::piped_launch::gate_on() => {
            piped.as_description(description).text
        }
        _ => description.to_string(),
    }
}

pub enum Created {
    Exit(i32),
    Attach(crate::cloud_viewer::Attach),
}

pub async fn create(api: &ApiClient, description: &str, cwd: &Path, attach: bool) -> Created {
    match create_session(api, description, cwd, attach).await {
        Ok(attached) => Created::Attach(attached),
        Err(code) => Created::Exit(code),
    }
}

async fn create_session(api: &ApiClient, description: &str, cwd: &Path, attach: bool) -> Result<crate::cloud_viewer::Attach, i32> {
    let description = description.trim();
    if description.is_empty() {
        print_wrapped("Error: --cloud requires a description.\nUsage: claude --cloud \"your task description\"");
        return Err(1);
    }
    if let Err(error) = api.request_scope() {
        print_wrapped(&format!("Error: {error}"));
        return Err(1);
    }
    if let Some(refusal) = cloud_policy_refusal().await {
        print_wrapped(&format!("Error: {refusal}"));
        return Err(1);
    }
    let Some(token) = claude_ai_token() else {
        print_wrapped(&format!("Error: {SIGN_IN_REQUIRED}"));
        return Err(1);
    };
    let mut progress = ProgressLine::start();
    create_session_after_progress(api, description, cwd, attach, token, &mut progress).await
}

async fn create_session_after_progress(
    api: &ApiClient,
    description: &str,
    cwd: &Path,
    attach: bool,
    token: String,
    progress: &mut ProgressLine,
) -> Result<crate::cloud_viewer::Attach, i32> {
    let description = description;
    let Some(org) = session_organization_uuid().await else {
        progress.finish();
        return Err(create_failed("Unable to get organization UUID for cloud session creation"));
    };
    let context = repo_context(cwd);
    let placement = async {
        let environment = environment_id(&token, &org, cwd).await?;
        let preflight = match &context.repo {
            Some(repo) if context.github => crate::cloud_seed::github_preflight(&token, &org, repo).await,
            _ => None,
        };
        Ok::<_, String>((environment, preflight))
    };
    let (generated, placement) = tokio::join!(title_and_branch(&token, &org, false, description), placement);
    let (environment, preflight) = match placement {
        Ok(placed) => placed,
        Err(message) => {
            progress.finish();
            print_wrapped(&format!("Error: {message}"));
            return Err(1);
        }
    };
    let (title, branch) = generated;
    let seed_why = if crate::cloud_seed::enabled(cwd) {
        match &context.repo {
            None => Some(crate::cloud_seed::Why::NoRemote),
            Some(_) => preflight.or(context.diverged.then_some(crate::cloud_seed::Why::NoSharedHistory)),
        }
    } else {
        None
    };
    let (seed_file, notes) = match seed_why {
        Some(why) => match crate::cloud_seed::upload(cwd, &token, why).await {
            Ok(uploaded) => (Some(uploaded.file_id), uploaded.notices),
            Err(message) => {
                progress.finish();
                return Err(create_failed(&message));
            }
        },
        None => (None, context.note.into_iter().collect()),
    };
    let (sources, outcomes): (Vec<Value>, Vec<Value>) = match (&seed_file, &context.repo) {
        (Some(_), _) | (None, None) => (Vec::new(), Vec::new()),
        (None, Some(repo)) => (
            context.sources,
            vec![json!({"type": "git_repository", "git_info": {"type": "github", "repo": repo, "branches": [branch]}})],
        ),
    };
    let mut session_context = json!({"sources": sources, "outcomes": outcomes, "model": api.model()});
    if let Some(file_id) = &seed_file {
        session_context["seed_bundle_file_id"] = json!(file_id);
    }
    let prompt_uuid = uuid::Uuid::new_v4().to_string();
    let body = json!({
        "title": title,
        "events": [{"type": "event", "data": {
            "uuid": prompt_uuid,
            "session_id": "",
            "type": "user",
            "parent_tool_use_id": null,
            "message": {"role": "user", "content": description},
        }}],
        "session_context": session_context,
        "environment_id": environment,
    });
    if let Err(message) = crate::privacy::json(API, crate::privacy::Purpose::Cloud, &body).await {
        progress.finish();
        return Err(create_failed(message));
    }
    let response = cloud_request(client().post(format!("{API}/v1/sessions")), &token, false)
        .header("anthropic-beta", "ccr-byoc-2025-07-29")
        .header("x-organization-uuid", &org)
        .json(&body)
        .send()
        .await;
    let mut accepted = false;
    let created = match response {
        Ok(response) => {
            let status = response.status().as_u16();
            let reason = response.status().canonical_reason().unwrap_or("");
            let body = response.json::<Value>().await.unwrap_or(Value::Null);
            accepted = (200..300).contains(&status);
            let message = api_error_message(&body).map(|text| text.trim().to_string()).filter(|text| !text.is_empty());
            if accepted && body.get("id").and_then(Value::as_str).is_some() {
                Ok(body)
            } else if accepted {
                Err("Server returned a malformed session response (no session id)".to_string())
            } else if status >= 500 {
                Err(format!("Cloud session create failed: Request failed with status code {status}"))
            } else if status == 401 {
                Err(format!("{} \u{b7} Run /login, then try again", message.unwrap_or_else(|| "Claude login not accepted".into())))
            } else {
                Err(message.unwrap_or_else(|| format!("{status} {reason}").trim().to_string()))
            }
        }
        Err(error) => Err(format!("Cloud session create failed: {error}")),
    };
    let session = match created {
        Ok(session) => session,
        Err(message) => {
            if let (Some(file_id), false) = (&seed_file, accepted) {
                crate::cloud_seed::discard(&token, file_id).await;
            }
            progress.finish();
            return Err(create_failed(&message));
        }
    };
    let id = session.get("id").and_then(Value::as_str).unwrap_or_default();
    if attach {
        return Ok(crate::cloud_viewer::follow_created(id, token, org, prompt_uuid, notes, description));
    }
    let shown = session.get("title").and_then(Value::as_str).unwrap_or(&title);
    let mut text = format!(
        "Created cloud session: {shown}\nView: {}\nResume with: claude --teleport {id}",
        session_url(id)
    );
    for note in &notes {
        text.push('\n');
        text.push_str(note);
    }
    progress.finish();
    print_wrapped(&text);
    Err(0)
}

fn create_failed(message: &str) -> i32 {
    eprintln!("Error: {message}");
    1
}

struct ProgressLine {
    terminal: bool,
    active: bool,
}

impl ProgressLine {
    fn start() -> ProgressLine {
        use std::io::IsTerminal;
        let terminal = std::io::stderr().is_terminal();
        if terminal {
            eprint!("{}\n", dim("Creating remote session\u{2026}"));
        } else {
            eprintln!("{}", dim("Creating remote session\u{2026}"));
        }
        ProgressLine { terminal, active: true }
    }

    fn finish(&mut self) {
        if std::mem::take(&mut self.active) && self.terminal {
            eprint!("\u{1b}[1A\u{1b}[2K");
        }
    }
}

fn dim(text: &str) -> String {
    use std::io::IsTerminal;
    if crate::daemon_client::color_level(std::io::stdout().is_terminal()) > 0 {
        format!("\x1b[2m{text}\x1b[22m")
    } else {
        text.to_string()
    }
}

pub fn attach_unavailable() -> i32 {
    print_wrapped("Error: Attaching to an existing cloud session is not enabled for your account.");
    1
}

pub struct Teleported {
    pub records: Vec<Value>,
    pub messages: Vec<Message>,
    pub notice: String,
    pub history_warning: Option<String>,
    pub warning: Option<String>,
    pub context_note: String,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TeleportStep {
    Validating,
    FetchingLogs,
    FetchingBranch,
    CheckingOut,
}

pub struct SessionSummary {
    pub id: String,
    pub title: String,
    pub repo: Option<String>,
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
    pub bridge: bool,
}

pub enum ListFailure {
    Refused(String),
    Failed(String),
}

const RETRY_DELAYS_MS: [u64; 4] = [2000, 4000, 8000, 16000];

async fn get_with_retry(build: impl Fn() -> reqwest::RequestBuilder, retry_transient: bool) -> Result<reqwest::Response, reqwest::Error> {
    let mut attempt = 0;
    loop {
        let result = build().send().await;
        let transient = match &result {
            Ok(response) => response.status().is_server_error(),
            Err(_) => true,
        };
        if !retry_transient || !transient || attempt >= RETRY_DELAYS_MS.len() {
            return result;
        }
        tokio::time::sleep(Duration::from_millis(RETRY_DELAYS_MS[attempt])).await;
        attempt += 1;
    }
}

pub fn current_repo(cwd: &Path) -> Option<String> {
    origin_repo(cwd)
}

fn session_title(value: Option<&Value>) -> String {
    let title = value.and_then(Value::as_str).unwrap_or_default();
    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
    if title.is_empty() { "Untitled".to_string() } else { title }
}

fn git_source_repo(sources: Option<&Value>) -> Option<String> {
    sources?
        .as_array()?
        .iter()
        .find(|source| source.get("type").and_then(Value::as_str) == Some("git_repository"))
        .and_then(|source| source.get("url").and_then(Value::as_str))
        .and_then(github_repo)
}

pub async fn list_sessions() -> Result<Vec<SessionSummary>, ListFailure> {
    let token = teleport_token().await.ok_or_else(|| ListFailure::Refused(SIGN_IN_REQUIRED.to_string()))?;
    session_organization_uuid().await.ok_or_else(|| ListFailure::Refused(NO_ORGANIZATION.to_string()))?;
    let response = session_get(&token, true, |token| cloud_request(client().get(format!("{API}/v1/code/sessions")), token, false))
        .await
        .map_err(|error| ListFailure::Failed(if error.is_timeout() { "timeout".into() } else { "network error".into() }))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(ListFailure::Failed(format!("Request failed with status code {status}")));
    }
    let body = response.json::<Value>().await.map_err(|error| ListFailure::Failed(error.to_string()))?;
    let data = body
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| ListFailure::Failed("Cannot read properties of undefined (reading 'map')".into()))?;
    let mut sessions: Vec<SessionSummary> = data
        .iter()
        .map(|session| SessionSummary {
            id: session.get("id").and_then(Value::as_str).unwrap_or_default().to_string(),
            title: session_title(session.get("title")),
            repo: git_source_repo(session.pointer("/config/sources")),
            updated_at: session
                .get("last_event_at")
                .and_then(Value::as_str)
                .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
                .map(|at| at.with_timezone(&chrono::Utc)),
            bridge: session.get("environment_kind").and_then(Value::as_str) == Some("bridge"),
        })
        .collect();
    sessions.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    Ok(sessions)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginElsewhere {
    pub fetches_from: String,
    pub session_repository: String,
}

fn loose_repo(url: &str) -> Option<String> {
    static TAIL: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?:[:/]|^)([^/:]+)/([^/:]+?)(?:\.git)?$").expect("repo tail"));
    static SCHEME: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://[^/]*").expect("scheme"));
    let trimmed = url.trim().trim_end_matches('/');
    let path = SCHEME.replace(trimmed, "");
    let caps = TAIL.captures(&path)?;
    (plain_repo_part(&caps[1]) && plain_repo_part(&caps[2])).then(|| format!("{}/{}", &caps[1], &caps[2]))
}

fn remote_slug(url: &str) -> Option<String> {
    parse_remote_repo(url).map(|remote| remote.slug()).or_else(|| loose_repo(url))
}

fn source_slug(url: &str) -> Option<String> {
    let url = url.trim();
    if let Some(remote) = parse_remote_repo(url) {
        return (code_host(&remote.host) == "github").then(|| remote.slug());
    }
    if url.contains("://") || url.contains('@') {
        return None;
    }
    let (owner, name) = url.split_once('/')?;
    let name = name.strip_suffix(".git").unwrap_or(name);
    (!name.contains('/') && plain_repo_part(owner) && plain_repo_part(name)).then(|| format!("{owner}/{name}"))
}

fn shown_remote(url: &str) -> String {
    static CREDENTIALS: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"://[^/]*@").expect("credentials"));
    let masked = CREDENTIALS.replace(url, "://***@");
    let mut line = String::new();
    let mut breaking = false;
    for c in masked.chars() {
        if c == '\r' || c == '\n' {
            if !breaking {
                line.push(' ');
            }
            breaking = true;
            continue;
        }
        breaking = false;
        if !c.is_control() {
            line.push(c);
        }
    }
    line.chars().take(200).collect()
}

fn origin_elsewhere(id: &str, session_repo: &str, cwd: &Path) -> Result<Option<OriginElsewhere>, String> {
    if config::growthbook_feature("tengu_rippling_frog") == Some(Value::Bool(false)) {
        return Ok(None);
    }
    let fetches = git(cwd, &["config", "--get", "remote.origin.url"]).and_then(|url| remote_slug(&url));
    let pushes = git(cwd, &["remote", "get-url", "--push", "origin"]).and_then(|url| remote_slug(&url));
    let Some(fetches) = fetches.filter(|fetches| !fetches.eq_ignore_ascii_case(session_repo)) else {
        return Ok(None);
    };
    match pushes {
        Some(push) if push.eq_ignore_ascii_case(session_repo) => {
            Ok(Some(OriginElsewhere { fetches_from: fetches, session_repository: session_repo.to_string() }))
        }
        Some(push) if !push.eq_ignore_ascii_case(&fetches) => {
            Err(format!("Run claude --teleport {id} from a checkout of {session_repo}.\nThis repo is {fetches}."))
        }
        _ => Ok(None),
    }
}

fn check_repository(id: &str, session: &Value, cwd: &Path) -> Result<Option<OriginElsewhere>, String> {
    let sources = session.pointer("/config/sources").or_else(|| session.pointer("/session_context/sources"));
    let Some(url) = sources
        .and_then(Value::as_array)
        .and_then(|sources| sources.iter().find(|source| source.get("type").and_then(Value::as_str) == Some("git_repository")))
        .and_then(|source| source.get("url").and_then(Value::as_str))
        .filter(|url| !url.is_empty())
    else {
        return Ok(None);
    };
    let session_remote = parse_remote_repo(url);
    let Some(session_repo) = session_remote.as_ref().map(RemoteRepo::slug).or_else(|| source_slug(url)) else {
        return Ok(None);
    };
    let session_host = session_remote.as_ref().map(|remote| remote.host.clone());
    let elsewhere = |shown: &str, current: &str| format!("Run claude --teleport {id} from a checkout of {shown}.\nThis repo is {current}.");
    let Some(current) = origin_remote(cwd) else {
        let raw = if config::is_git_repo(cwd) { git(cwd, &["config", "--get", "remote.origin.url"]) } else { None };
        if let Some(raw) = raw {
            let shown = shown_remote(&raw);
            if let Some(loose) = loose_repo(&raw) {
                // `host_unverified`: the repository matches but its host
                // could not be read; the teleport goes on.
                if loose.eq_ignore_ascii_case(&session_repo) {
                    return Ok(None);
                }
                return Err(elsewhere(&session_repo, &loose));
            }
            if !shown.is_empty() {
                return Err(format!("{}\nCouldn't parse your git remote: {shown}", not_in_repo(id, &session_repo, session_host.as_deref())));
            }
        }
        return Err(not_in_repo(id, &session_repo, session_host.as_deref()));
    };
    let same_repo = current.slug().eq_ignore_ascii_case(&session_repo);
    let same_host = session_host.as_deref().is_none_or(|host| compared_host(host) == compared_host(&current.host));
    if same_repo && same_host {
        return origin_elsewhere(id, &session_repo, cwd);
    }
    if let Some(host) = session_host.as_deref() {
        let push = git(cwd, &["remote", "get-url", "--push", "origin"]).and_then(|url| parse_remote_repo(&url));
        if push.is_some_and(|push| compared_host(&push.host) == compared_host(host) && push.slug().eq_ignore_ascii_case(&session_repo)) {
            return origin_elsewhere(id, &session_repo, cwd);
        }
    }
    let hosts_differ = session_host.as_deref().is_some_and(|host| !without_port(host).eq_ignore_ascii_case(without_port(&current.host)));
    let (shown, current_shown) = match session_host.as_deref() {
        Some(host) if hosts_differ => (format!("{host}/{session_repo}"), format!("{}/{}", current.host, current.slug())),
        _ => (session_repo.clone(), current.slug()),
    };
    Err(elsewhere(&shown, &current_shown))
}

fn not_in_repo(id: &str, session_repo: &str, session_host: Option<&str>) -> String {
    let shown = match session_host {
        Some(host) if code_host(host) != "github" => format!("{host}/{session_repo}"),
        _ => session_repo.to_string(),
    };
    format!("Run claude --teleport {id} from a checkout of {shown}.")
}

pub async fn check_session(id: &str, cwd: &Path) -> Result<(), String> {
    if let Some(refusal) = cloud_policy_refusal().await {
        return Err(format!("Error: {refusal}"));
    }
    let token = teleport_token().await.ok_or_else(|| SIGN_IN_REQUIRED.to_string())?;
    let session = fetch_session(&token, id, false).await?;
    check_repository(id, &session, cwd).map(|_| ())
}

pub struct Fetched {
    records: Vec<Value>,
    pub branch: Option<String>,
    bridge: bool,
    summarized: bool,
    origin_elsewhere: Option<OriginElsewhere>,
}

impl Fetched {
    pub(crate) fn holds(&self, uuid: &str) -> bool {
        self.records.iter().any(|record| record.get("uuid").and_then(Value::as_str) == Some(uuid))
    }

    #[cfg(test)]
    pub(crate) fn of_records(records: Vec<Value>) -> Fetched {
        Fetched { records, branch: None, bridge: false, summarized: false, origin_elsewhere: None }
    }
}

pub const SUMMARIZED_ROWS_ABSENT: &str = "Loaded from the session's last compaction, so the messages it summarized aren't here.";

fn summarized_rows_absent(events: &[Value]) -> bool {
    let boundary = |event: &Value| {
        event.get("type").and_then(Value::as_str) == Some("system") && event.get("subtype").and_then(Value::as_str) == Some("compact_boundary")
    };
    let Some(last) = events.iter().rposition(boundary) else { return false };
    let kept: Vec<&str> = events[last]
        .pointer("/compactMetadata/preservedMessages/uuids")
        .and_then(Value::as_array)
        .map(|uuids| uuids.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    events[..last].iter().all(|event| event.get("uuid").and_then(Value::as_str).is_some_and(|uuid| kept.contains(&uuid)))
}

async fn teleport_events(token: &str, org: &str, id: &str) -> Result<Vec<Value>, String> {
    let mut events = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..100 {
        let mut query = vec![("limit".to_string(), "1000".to_string())];
        if let Some(cursor) = &cursor {
            query.push(("cursor".into(), cursor.clone()));
        }
        let response = session_get(token, true, |token| {
            cloud_request(client().get(format!("{API}/v1/code/sessions/{id}/teleport-events")), token, false)
                .header("x-organization-uuid", org)
                .query(&query)
        })
        .await
        .map_err(|_| LOGS_FAILED.to_string())?;
        match response.status().as_u16() {
            200 => {}
            404 if events.is_empty() && cursor.is_none() => return session_ingress_logs(token, org, id).await,
            401 => return Err(SESSION_EXPIRED.into()),
            _ => return Err(LOGS_FAILED.into()),
        }
        let page = response.json::<Value>().await.map_err(|_| LOGS_FAILED.to_string())?;
        let data = page.get("data").and_then(Value::as_array).ok_or(LOGS_FAILED)?;
        events.extend(data.iter().filter_map(|event| event.get("payload")).filter(|payload| !payload.is_null()).cloned());
        match page.get("next_cursor").and_then(Value::as_str) {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }
    Ok(events)
}

const LOGS_FAILED: &str = "Failed to fetch session logs";
const SESSION_EXPIRED: &str = "Your session has expired. Please run /login to sign in again.";

async fn session_ingress_logs(token: &str, org: &str, id: &str) -> Result<Vec<Value>, String> {
    let response = session_get(token, false, |token| {
        cloud_request(client().get(format!("{API}/v1/session_ingress/session/{id}")), token, false)
            .header("x-organization-uuid", org)
    })
        .await
        .map_err(|_| LOGS_FAILED.to_string())?;
    match response.status().as_u16() {
        200 => {}
        404 => return Ok(Vec::new()),
        401 => return Err(SESSION_EXPIRED.into()),
        _ => return Err(LOGS_FAILED.into()),
    }
    let body = response.json::<Value>().await.map_err(|_| LOGS_FAILED.to_string())?;
    body.get("loglines").and_then(Value::as_array).cloned().ok_or_else(|| LOGS_FAILED.into())
}

pub async fn fetch_for_teleport(id: &str, cwd: &Path, mut step: impl FnMut(TeleportStep)) -> Result<Fetched, String> {
    if let Some(refusal) = cloud_policy_refusal().await {
        return Err(refusal);
    }
    let token = teleport_token().await.ok_or_else(|| SIGN_IN_REQUIRED.to_string())?;
    let org = session_organization_uuid().await.ok_or_else(|| "Unable to get organization UUID for constructing session URL".to_string())?;
    step(TeleportStep::Validating);
    let session = fetch_session(&token, id, false).await?;
    let origin_elsewhere = check_repository(id, &session, cwd)?;
    step(TeleportStep::FetchingLogs);
    let events = match teleport_events(&token, &org, id).await {
        Ok(events) => events,
        Err(message) if message == SESSION_EXPIRED => return Err(message),
        Err(message) => return Err(format!("Failed to fetch session from Sessions API: {message}")),
    };
    step(TeleportStep::FetchingBranch);
    let branch = session
        .pointer("/config/outcomes")
        .or_else(|| session.pointer("/session_context/outcomes"))
        .and_then(Value::as_array)
        .and_then(|outcomes| {
            outcomes
                .iter()
                .find(|outcome| outcome.get("type").and_then(Value::as_str) == Some("git_repository"))
                .and_then(|outcome| outcome.pointer("/git_info/branches/0").and_then(Value::as_str))
        })
        .map(str::to_string);
    // Preserve conversation rows (including sidechains and summaries) while
    // refusing server-supplied safety and classifier records as local boundaries.
    let summarized = summarized_rows_absent(&events);
    let records = filter_teleport_records(events);
    let bridge = session.get("environment_kind").and_then(Value::as_str) == Some("bridge");
    Ok(Fetched { records, branch, bridge, summarized, origin_elsewhere })
}

fn filter_teleport_records(events: Vec<Value>) -> Vec<Value> {
    events
        .into_iter()
        .filter(|event| matches!(event.get("type").and_then(Value::as_str), Some("user" | "assistant" | "summary")))
        .filter(|event| {
            !matches!(
                event.get("subtype").and_then(Value::as_str),
                Some("classifier" | "safety" | "permission_grant")
            )
        })
        .collect()
}

fn valid_branch(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.starts_with('-')
        && git(Path::new("."), &["check-ref-format", "--branch", branch]).is_some()
}

const GIT_HARDENED: [&str; 4] = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor="];
const UPLOAD_PACK: &str = "--upload-pack=git-upload-pack";

fn git_hardened(cwd: &Path, args: &[&str]) -> Option<std::process::Output> {
    crate::sandbox::helper_env::launch(crate::platform::command("git")
        .arg("-C")
        .arg(cwd)
        .args(GIT_HARDENED)
        .args(args)
        .stdin(std::process::Stdio::null()))
        .output()
        .ok()
}

fn teleport_debug(message: &str) {
    crate::skills::debug_log_at("error", message);
}

fn fetch_session_branch(cwd: &Path, branch: &str) {
    let exact = crate::flags::on("tengu_velvet_seal");
    let source = if exact { format!("refs/heads/{branch}") } else { branch.to_string() };
    let arguments: Vec<String> = if exact {
        vec!["--no-prune".into(), "origin".into(), format!("{source}:{source}")]
    } else {
        vec!["origin".into(), format!("{branch}:{branch}")]
    };
    if exact {
        let Some(listed) = git_hardened(cwd, &["ls-remote", "--heads", UPLOAD_PACK, "origin", &source]) else { return };
        if !listed.status.success() {
            teleport_debug(&format!("Failed to list origin's branches: {}", String::from_utf8_lossy(&listed.stderr)));
            return;
        }
        if !String::from_utf8_lossy(&listed.stdout).split('\n').any(|line| line.split('\t').nth(1) == Some(source.as_str())) {
            teleport_debug(&format!("Not fetching: origin lists no branch {branch}"));
            return;
        }
    }
    let mut fetch = vec!["fetch", UPLOAD_PACK];
    fetch.extend(arguments.iter().map(String::as_str));
    let Some(fetched) = git_hardened(cwd, &fetch) else { return };
    if fetched.status.success() {
        return;
    }
    let stderr = String::from_utf8_lossy(&fetched.stderr);
    if !stderr.contains("refspec") {
        teleport_debug(&format!("Failed to fetch from remote origin: {stderr}"));
        return;
    }
    if let Some(retried) = git_hardened(cwd, &["fetch", UPLOAD_PACK, "origin", &source]).filter(|output| !output.status.success()) {
        teleport_debug(&format!("Failed to fetch from remote origin: {}", String::from_utf8_lossy(&retried.stderr)));
    }
}

fn checkout_named_branch(cwd: &Path, branch: &str) -> Result<(), bool> {
    let ok = |output: Option<std::process::Output>| output.is_some_and(|output| output.status.success());
    if ok(git_hardened(cwd, &["show-ref", "--verify", "--quiet", &format!("refs/heads/{branch}")])) {
        return if ok(git_hardened(cwd, &["checkout", branch, "--"])) { Ok(()) } else { Err(false) };
    }
    let remotes = git_hardened(cwd, &["remote"]).map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string()).unwrap_or_default();
    let remote = if !remotes.is_empty() && !remotes.contains('\n') { remotes.as_str() } else { "origin" };
    let tracking = format!("refs/remotes/{remote}/{branch}");
    let Some(hash) = git_hardened(cwd, &["show-ref", "--verify", "--hash", &tracking]).filter(|output| output.status.success()) else {
        return Err(true);
    };
    let commit = format!("{}^{{commit}}", String::from_utf8_lossy(&hash.stdout).trim());
    if !ok(git_hardened(cwd, &["checkout", "-b", branch, &commit, "--"])) {
        return Err(false);
    }
    git_hardened(cwd, &["branch", "--set-upstream-to", &tracking, branch]);
    Ok(())
}

fn checkout_tracking_branch(cwd: &Path, branch: &str) -> bool {
    let remote = format!("origin/{branch}");
    let ok = |args: &[&str]| git_hardened(cwd, args).is_some_and(|output| output.status.success());
    ok(&["checkout", branch, "--"]) || ok(&["checkout", "-b", branch, "--track", &remote, "--"]) || ok(&["checkout", "--track", &remote, "--"])
}

fn checkout_branch(cwd: &Path, branch: &str) -> Result<(), BranchError> {
    fetch_session_branch(cwd, branch);
    let failed = format!("Couldn't check out branch '{branch}'");
    if crate::flags::on("tengu_cosmic_wren") {
        checkout_named_branch(cwd, branch).map_err(|missing| if missing { BranchError::Missing(failed) } else { BranchError::Failed(failed) })?;
    } else if !checkout_tracking_branch(cwd, branch) {
        return Err(BranchError::Failed(failed));
    }
    let remote = format!("origin/{branch}");
    if git_hardened(cwd, &["rev-parse", "--abbrev-ref", &format!("{branch}@{{upstream}}")]).is_some_and(|output| output.status.success()) {
        return Ok(());
    }
    if git_hardened(cwd, &["rev-parse", "--verify", &remote]).is_some_and(|output| output.status.success()) {
        git_hardened(cwd, &["branch", "--set-upstream-to", &remote, branch]);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BranchError {
    Failed(String),
    Missing(String),
    Root { branch: String, text: String },
    Untrusted { branch: String, text: String },
    Elsewhere { branch: String, text: String },
    LocalOnly { branch: String, text: String },
}

const PROMPT_NOT_RUN: &str = "\nThe prompt was not run.";
const RUN_AGAIN: &str = "\nThe prompt was not run. Run the same claude command again after switching.";

impl BranchError {
    fn notice(&self) -> String {
        match self {
            BranchError::LocalOnly { text, .. } => text.clone(),
            BranchError::Failed(text)
            | BranchError::Missing(text)
            | BranchError::Root { text, .. }
            | BranchError::Untrusted { text, .. }
            | BranchError::Elsewhere { text, .. } => format!("Session resumed without branch: {text}"),
        }
    }

    pub fn message(&self) -> String {
        match self {
            BranchError::Root { text, .. } | BranchError::Untrusted { text, .. } => format!("{text}{PROMPT_NOT_RUN}"),
            BranchError::Elsewhere { text, .. } => format!("{text}{RUN_AGAIN}"),
            BranchError::Failed(text) | BranchError::Missing(text) | BranchError::LocalOnly { text, .. } => text.clone(),
        }
    }

    pub fn stops_print(&self) -> bool {
        matches!(self, BranchError::Root { .. } | BranchError::Untrusted { .. } | BranchError::Elsewhere { .. })
    }

    fn context_suffix(&self) -> String {
        let named = |branch: &str| ug(branch);
        match self {
            BranchError::Failed(_) => String::new(),
            BranchError::Missing(_) => "\n\nThe cloud session's branch is not in this folder and was not checked out, so that session's work may be missing. Do not check it out by name, because git could take a tag or another remote's branch. If the task needs that work, tell the user.".to_string(),
            BranchError::Root { branch, .. } => format!("\n\nThe cloud session's branch {} was not checked out, because a checkout could replace files outside this folder, such as the user's shell config, SSH keys, or settings. This folder may lack that session's work. The user was told why. Do not fetch that branch or switch to it yourself; if the task needs it, ask the user.", named(branch)),
            BranchError::Untrusted { branch, .. } => format!("\n\nThe cloud session's branch {} was not checked out, because this folder isn't trusted here, and its git settings can start programs on the user's computer. This folder may lack that session's work. The user was told why. Do not fetch that branch or switch to it yourself; if the task needs it, ask the user.", named(branch)),
            BranchError::Elsewhere { branch, .. } => format!("\n\nThe cloud session's branch {} was not checked out, because origin fetches from another repository than that session's, so a branch of that name on origin may be someone else's. This folder may lack that session's work. The user was shown how to get it. Do not fetch that branch from origin or switch to it yourself; if the task needs it, ask the user.", named(branch)),
            BranchError::LocalOnly { branch, .. } => format!("\n\nThe local branch named {} is checked out, not the cloud session's copy. Nothing was fetched, because origin fetches from another repository than that session's, so it may lack that session's latest commits. Do not fetch that branch from origin; if the task needs those commits, ask the user.", named(branch)),
        }
    }
}

fn ug(name: &str) -> String {
    let shown = name.split_whitespace().collect::<Vec<_>>().join(" ").replace(['`', '\u{ff40}', '\u{2cb}', '\u{1fef}', '\u{2035}'], "'");
    if shown.is_empty() {
        return "(no printable name)".to_string();
    }
    if shown == name {
        format!("\u{201C}{shown}\u{201D}")
    } else {
        format!("\u{201C}{shown}\u{201D} (not its exact spelling)")
    }
}

fn root_refusal(root: &Path) -> Option<&'static str> {
    let mut spellings = vec![root.to_path_buf()];
    if let Ok(resolved) = crate::platform::canonicalize(root) {
        let resolved = std::path::PathBuf::from(crate::platform::path_cmp::strip_verbatim(&resolved.to_string_lossy()));
        if !spellings.contains(&resolved) {
            spellings.push(resolved);
        }
    }
    if spellings.iter().any(|path| path.parent().is_none()) {
        return Some("is the top of a drive");
    }
    let text = |path: &Path| path.to_string_lossy().into_owned();
    let home = crate::platform::home_dir().map(|home| text(&home));
    let config = text(&config::config_dir());
    for path in spellings.iter().map(|path| text(path)) {
        if home.as_deref().is_some_and(|home| crate::platform::path_cmp::is_within(home, &path)) {
            return Some("is your home folder or above it");
        }
        if crate::platform::path_cmp::is_within(&path, &config) || crate::platform::path_cmp::is_within(&config, &path) {
            return Some("holds Claude Code's configuration or is inside it");
        }
    }
    None
}

fn checkout_root_refusal(cwd: &Path) -> Option<(String, &'static str)> {
    if config::growthbook_feature("tengu_melodic_pony") == Some(Value::Bool(false)) {
        return None;
    }
    let root = git(cwd, &["rev-parse", "--show-toplevel"])?;
    let same = |a: &Path, b: &Path| crate::platform::canonicalize(a).ok().zip(crate::platform::canonicalize(b).ok()).is_some_and(|(a, b)| a == b) || a == b;
    if same(Path::new(&root), cwd) {
        return None;
    }
    root_refusal(Path::new(&root)).map(|refusal| (root, refusal))
}

fn checkout_untrusted(cwd: &Path) -> bool {
    config::growthbook_feature("tengu_purring_graham") != Some(Value::Bool(false))
        && (!config::project_trusted(cwd) || crate::argv_fast::ignoring_persisted_trust())
}

fn switch_commands(branch: &str, elsewhere: bool) -> String {
    let exact = config::growthbook_feature("tengu_velvet_seal") != Some(Value::Bool(false));
    let source = format!("refs/heads/{branch}");
    let arguments: Vec<String> = if exact {
        vec!["--no-prune".into(), "origin".into(), format!("{source}:{source}")]
    } else {
        vec!["origin".into(), format!("{branch}:{branch}")]
    };
    let fetch = arguments
        .iter()
        .map(|argument| if elsewhere && argument == "origin" { "\"$(git remote get-url --push origin)\"".to_string() } else { argument.clone() })
        .collect::<Vec<_>>()
        .join(" ");
    let guess = elsewhere || config::growthbook_feature("tengu_cosmic_wren") != Some(Value::Bool(false));
    format!("  git fetch {fetch}\n  git switch {}{branch}", if guess { "--no-guess " } else { "" })
}

fn checkout_local_only(cwd: &Path, branch: &str, elsewhere: &OriginElsewhere) -> BranchError {
    let OriginElsewhere { fetches_from, session_repository } = elsewhere;
    if git(cwd, &["show-ref", "--verify", "--quiet", &format!("refs/heads/{branch}")]).is_none() {
        let text = format!(
            "Branch '{branch}' wasn't checked out. The origin remote fetches from {fetches_from}, but this session is on {session_repository}, so a branch of that name on origin may be someone else's. If you trust that session, run these in your own terminal to get the branch from origin's push address:\n{}",
            switch_commands(branch, true)
        );
        return BranchError::Elsewhere { branch: branch.to_string(), text };
    }
    if git(cwd, &["checkout", branch, "--"]).is_none() {
        return BranchError::Failed(format!("Couldn't check out branch '{branch}'"));
    }
    let text = format!(
        "Checked out your local branch '{branch}'. It may not have the session's latest commits. Nothing was fetched, because origin fetches from {fetches_from} and this session is on {session_repository}. To update it from origin's push address, run this in your own terminal:\n  git pull --ff-only \"$(git remote get-url --push origin)\" refs/heads/{branch}"
    );
    BranchError::LocalOnly { branch: branch.to_string(), text }
}

fn checkout_session_branch(cwd: &Path, branch: &str, elsewhere: Option<&OriginElsewhere>) -> Result<(), BranchError> {
    if !valid_branch(branch) {
        return Err(BranchError::Failed("Invalid branch name from cloud session".to_string()));
    }
    let current = git(cwd, &["branch", "--show-current"]).unwrap_or_default();
    let root = checkout_root_refusal(cwd);
    if let Some((root, refusal)) = &root {
        if current != branch {
            let text = format!(
                "Branch '{branch}' wasn't checked out: this folder is inside the git repository at {root}, which {refusal}. A checkout could replace files outside this folder, such as your shell config, SSH keys, or settings. If you trust that session, run the same command from {root}."
            );
            return Err(BranchError::Root { branch: branch.to_string(), text });
        }
    }
    let untrusted = checkout_untrusted(cwd);
    if untrusted || root.is_some() {
        if current == branch {
            return Ok(());
        }
        let text = format!(
            "Branch '{branch}' wasn't checked out: this folder isn't trusted here, and its git settings can start programs on your computer. If you trust it, start claude here from your own terminal without CLAUDE_CODE_IGNORE_PERSISTED_TRUST set, accept the trust prompt, then run claude --teleport there."
        );
        return Err(BranchError::Untrusted { branch: branch.to_string(), text });
    }
    if let Some(elsewhere) = elsewhere {
        return Err(checkout_local_only(cwd, branch, elsewhere));
    }
    checkout_branch(cwd, branch)
}

pub fn finish_teleport(mut fetched: Fetched, cwd: &Path) -> Result<Teleported, String> {
    finish_teleport_checked(&mut fetched, cwd).0
}

fn finish_teleport_checked(fetched: &mut Fetched, cwd: &Path) -> (Result<Teleported, String>, Option<BranchError>) {
    let messages = match crate::session::messages_from_scoped_rows(&mut fetched.records) {
        Ok(messages) => messages,
        Err(error) => return (Err(error.to_string()), None),
    };
    let failure = fetched.branch.as_deref().and_then(|branch| checkout_session_branch(cwd, branch, fetched.origin_elsewhere.as_ref()).err());
    let notice = failure.as_ref().map_or_else(|| "Session resumed".to_string(), BranchError::notice);
    let warning = fetched.bridge.then(|| TELEPORT_BRIDGE_WARNING.to_string());
    let history_warning = fetched.summarized.then(|| SUMMARIZED_ROWS_ABSENT.to_string());
    let context_note = format!(
        "This session is being continued from another machine. Application state may have changed. The updated working directory is {}{}",
        cwd.display(),
        failure.as_ref().map(BranchError::context_suffix).unwrap_or_default()
    );
    let records = std::mem::take(&mut fetched.records);
    (Ok(Teleported { messages, records, notice, history_warning, warning, context_note }), failure)
}

pub async fn print_teleport(id: &str, cwd: &Path) -> Result<Teleported, String> {
    if let Some(refusal) = cloud_policy_refusal().await {
        return Err(refusal);
    }
    if id.trim().is_empty() {
        return Err("No session ID provided for teleport".to_string());
    }
    let owned = cwd.to_path_buf();
    tokio::task::spawn_blocking(move || crate::bridge::teleport_stash::validate_print(&owned)).await.map_err(|error| error.to_string())??;
    let mut fetched = fetch_for_teleport(id.trim(), cwd, |_| {}).await?;
    let owned = cwd.to_path_buf();
    let (teleported, failure) = tokio::task::spawn_blocking(move || finish_teleport_checked(&mut fetched, &owned))
    .await
    .map_err(|error| error.to_string())?;
    match failure {
        Some(failure) if failure.stops_print() => Err(failure.message()),
        Some(failure @ BranchError::LocalOnly { .. }) => {
            eprintln!("{}", failure.message());
            teleported
        }
        _ => teleported,
    }
}

pub fn pulled_conversation(mut fetched: Fetched) -> Result<(Vec<Message>, Vec<Value>, Option<&'static str>), String> {
    let messages = crate::session::messages_from_scoped_rows(&mut fetched.records).map_err(|error| error.to_string())?;
    Ok((messages, fetched.records, fetched.summarized.then_some(SUMMARIZED_ROWS_ABSENT)))
}

const TELEPORT_BRIDGE_WARNING: &str = "This terminal now has its own copy of the session: new work here stays local and will not appear in the Claude app. To continue on your phone later, run /remote-control in this session.";

pub(crate) fn first_party_base_url() -> bool {
    match std::env::var("ANTHROPIC_BASE_URL") {
        Ok(url) if !url.trim().is_empty() => {
            let url = url.trim().trim_end_matches('/');
            url == API || url == "https://api.anthropic.com/v1"
        }
        _ => true,
    }
}

const RC_NOT_FIRST_PARTY: &str = "Remote Control is only available when using Claude via api.anthropic.com. ANTHROPIC_BASE_URL is set and does not point at api.anthropic.com, so this session is using a custom endpoint \u{2014} unset it (or run in a shell without it) to use Remote Control.";
const RC_TOKEN_SCOPE: &str = "Remote Control requires a full-scope login token. Long-lived tokens (from `claude setup-token` or CLAUDE_CODE_OAUTH_TOKEN) are limited to inference-only for security reasons. Run `claude auth login` to use Remote Control.";
pub(crate) const RC_FLAGS_DISABLED: &str = "Remote Control requires feature-flag evaluation, which is disabled because ";
const RC_NOT_SIGNED_IN: &str = "Remote Control requires a claude.ai subscription. Run `claude auth login` to sign in with your claude.ai account.";

pub(crate) fn api_key_in_use() -> Option<&'static str> {
    if std::env::var("ANTHROPIC_API_KEY").is_ok_and(|key| !key.trim().is_empty()) {
        Some("ANTHROPIC_API_KEY is set, so this session is using API-key auth \u{2014} unset it (or run in a shell without it)")
    } else if std::env::var("ANTHROPIC_AUTH_TOKEN").is_ok_and(|key| !key.trim().is_empty()) {
        Some("ANTHROPIC_AUTH_TOKEN is set, so this session is using API-key auth \u{2014} unset it (or run in a shell without it)")
    } else {
        None
    }
}

pub(crate) fn remote_control_flags_off_by() -> &'static str {
    crate::command_availability::feature_flags_off_by().unwrap_or(config::DEFAULT_TELEMETRY_OPT_OUT)
}

fn paid_bridge_plan(plan: Option<&str>, flags_allowed: bool, policy_verified: impl FnOnce() -> bool) -> bool {
    flags_allowed && match plan {
        Some("pro" | "max") => true,
        Some("team" | "enterprise") => policy_verified(),
        _ => false,
    }
}

// A telemetry opt-out permits a plan decision. A ban on nonessential
// traffic or on flag evaluation itself does not. Never trust a disk flag
// from a previous login as a grant for the current account.
pub(crate) fn remote_control_by_plan() -> bool {
    if !first_party_base_url() || crate::tips::provider() != "firstParty"
        || env_token().is_some() || api_key_in_use().is_some() || organization_uuid().is_none()
    {
        return false;
    }
    crate::oauth::load().is_some_and(|login| {
        login.scopes.iter().any(|s| s == "user:inference")
            && login.scopes.iter().any(|s| s == "user:profile")
            && paid_bridge_plan(login.subscription_type.as_deref(), config::growthbook_enabled(), crate::policy_limits::verified)
    })
}

pub(crate) fn bridge_flags_disabled() -> String {
    format!(
        "{RC_FLAGS_DISABLED}{} is set. Unset it (or run in a shell without it) to use Remote Control.",
        remote_control_flags_off_by()
    )
}

const RC_POLICY_DENIED: &str = "Remote Control is disabled by your organization's policy. Contact your organization admin for access.";
pub(crate) const RC_SETTINGS_DISABLED: &str = "Remote Control is disabled by your organization's policy (managed setting `disableRemoteControl`).";

fn remote_control_policy_denial() -> String {
    use crate::policy_limits as policy;
    if policy::route_missing() {
        return policy::route_missing_text("Remote Control");
    }
    if policy::latched_only("allow_remote_control") {
        return policy::latched_text("Remote Control", "is");
    }
    if !policy::loaded() {
        return policy::cache_miss_text("Remote Control");
    }
    if !policy::tainted("hipaa") {
        return RC_POLICY_DENIED.to_string();
    }
    let (label, verb) = policy::label("allow_remote_control");
    policy::org_denied_text(label, verb, Some(RC_POLICY_DENIED))
}

pub(crate) fn remote_control_policy_lock() -> Option<String> {
    static HELD: std::sync::Mutex<Option<(u64, Option<String>)>> = std::sync::Mutex::new(None);
    let revision = crate::policy_limits::revision();
    let mut held = HELD.lock().unwrap_or_else(|error| error.into_inner());
    if let Some((_, reason)) = held.as_ref().filter(|(at, _)| *at == revision) {
        return reason.clone();
    }
    let reason = (!crate::policy_limits::allowed("allow_remote_control")).then(remote_control_policy_denial);
    *held = Some((crate::policy_limits::revision(), reason.clone()));
    reason
}

async fn bridge_policy_refusal() -> Option<String> {
    crate::policy_limits::hydrate().await;
    remote_control_policy_lock()
}

pub async fn remote_control_command(args: &[String]) -> i32 {
    if let Some(settings) = crate::last_option_value(args, "--settings") {
        if let Some(message) = crate::settings_option_error(&settings) {
            crate::console::error(&message);
            return 1;
        }
        config::load_settings(&std::env::current_dir().unwrap_or_default(), Some(&settings), None, false);
    }
    if config::remote_control_off_in_settings() {
        crate::console::error(&format!("Error: {RC_SETTINGS_DISABLED}"));
        return 1;
    }
    let signed_in = claude_ai_token().is_some();
    let refusal = if let Some(reason) = crate::org_state::remote_control_hybrid_reason() {
        Some(reason.to_string())
    } else if !signed_in {
        Some("You must be logged in to use Remote Control.\n\nRemote Control is only available with claude.ai subscriptions. Run `claude auth login` to sign in with your claude.ai account.".to_string())
    } else {
        remote_control_refusal().await
    };
    if let Some(refusal) = refusal {
        crate::console::error(&format!("Error: {refusal}"));
        return 1;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{}", include_str!("../assets/subhelp/remote_control.txt"));
        return 0;
    }
    crate::bridge::standalone::run(args).await
}

pub async fn remote_control_refusal() -> Option<String> {
    if let Some(reason) = crate::org_state::remote_control_hybrid_reason() {
        return Some(reason.to_string());
    }
    if !first_party_base_url() {
        return Some(RC_NOT_FIRST_PARTY.to_string());
    }
    if config::remote_control_off_in_settings() {
        return Some(RC_SETTINGS_DISABLED.to_string());
    }
    if claude_ai_token().is_none() {
        return Some(RC_NOT_SIGNED_IN.to_string());
    }
    if let Some(reason) = api_key_in_use() {
        return Some(format!("Remote Control requires claude.ai subscription auth. {reason} to use Remote Control."));
    }
    if env_token().is_some() {
        return Some(RC_TOKEN_SCOPE.to_string());
    }
    if !crate::usage_limits::claude_ai_login() {
        return Some(RC_NOT_SIGNED_IN.to_string());
    }
    if !crate::usage_limits::profile_scope() {
        return Some(RC_TOKEN_SCOPE.to_string());
    }
    if organization_uuid().is_none() {
        return Some("Unable to determine your organization for Remote Control eligibility. Run `claude auth login` to refresh your account information.".to_string());
    }
    if let Some(refusal) = bridge_policy_refusal().await {
        return Some(refusal);
    }
    (!remote_control_by_plan()).then(bridge_flags_disabled)
}

pub fn remote_control_command_listed() -> bool {
    !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
        && !config::remote_control_off_in_settings()
        && remote_control_by_plan()
}

pub fn remote_control_command_enabled(has_credential: bool) -> bool {
    remote_control_command_listed()
        || (!has_credential
            && first_party_base_url()
            && !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
            && !config::remote_control_off_in_settings())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paid_bridge_admission_does_not_override_a_flag_ban_or_unverified_org() {
        for plan in ["pro", "max", "team", "enterprise"] {
            assert!(paid_bridge_plan(Some(plan), true, || true));
            assert!(!paid_bridge_plan(Some(plan), false, || true));
            assert_eq!(paid_bridge_plan(Some(plan), true, || false), matches!(plan, "pro" | "max"));
        }
        for plan in [None, Some("free"), Some("unknown")] {
            assert!(!paid_bridge_plan(plan, true, || true));
        }
    }

    #[test]
    fn a_session_name_the_server_may_not_see_falls_back_to_the_cut_description() {
        assert_eq!(naming_held(true, true, true), Some("no organization policy verdict held"));
        assert_eq!(naming_held(false, true, true), Some("HIPAA taint in effect for this process"));
        assert_eq!(naming_held(false, false, true), Some("data-retention taint in effect"));
        assert_eq!(naming_held(false, false, false), None);
        let long = "a".repeat(80);
        assert_eq!(default_title(&long, false), format!("{}\u{2026}", "a".repeat(74)));
        assert_eq!(default_title("fix the flaky test", false), "fix the flaky test");
        assert_eq!(default_title("fix the flaky test", true), "Remote task");
    }

    #[test]
    fn a_refused_login_still_retrying_also_points_at_claude_auth_login() {
        use crate::policy_limits::{ErrorCode, Outcome};
        let reason = "Cloud sessions are unavailable until your organization's policy loads.".to_string();
        let refused = Outcome { success: false, error_code: ErrorCode::AuthFailed, http_status: Some(401), host: "api.anthropic.com".into(), retrying: true };
        assert_eq!(
            retrying_refusal(reason.clone(), &refused, false, || true),
            format!("{reason} If that doesn't help, run `claude auth login` (or /login in a local session).")
        );
        assert_eq!(retrying_refusal(reason.clone(), &refused, false, || false), reason);
        assert_eq!(retrying_refusal(reason.clone(), &refused, true, || true), reason);
        let forbidden = Outcome { http_status: Some(403), ..refused.clone() };
        assert_eq!(retrying_refusal(reason.clone(), &forbidden, false, || true), reason);
        let timeout = Outcome { error_code: ErrorCode::Timeout, http_status: None, ..refused };
        assert_eq!(retrying_refusal(reason.clone(), &timeout, false, || true), reason);
    }

    fn git_in(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main"])
            .args(args)
            .current_dir(dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    #[test]
    fn an_origin_that_only_pushes_to_the_sessions_repository_checks_out_a_local_branch_alone() {
        let dir = std::env::temp_dir().join(format!("claude-cloud-elsewhere-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        git_in(&dir, &["init", "-q"]);
        git_in(&dir, &["remote", "add", "origin", "https://github.com/fork/app.git"]);
        git_in(&dir, &["remote", "set-url", "--push", "origin", "git@github.com:org/app.git"]);
        git_in(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let session = json!({"session_context": {"sources": [{"type": "git_repository", "url": "https://github.com/org/app"}]}});
        let elsewhere = check_repository("s1", &session, &dir).expect("push address matches").expect("origin elsewhere");
        assert_eq!(elsewhere, OriginElsewhere { fetches_from: "fork/app".into(), session_repository: "org/app".into() });
        let other = json!({"session_context": {"sources": [{"type": "git_repository", "url": "https://github.com/other/app"}]}});
        assert!(check_repository("s1", &other, &dir).is_err());

        let refused = checkout_local_only(&dir, "feature", &elsewhere);
        assert!(refused.stops_print());
        assert_eq!(
            refused.message(),
            "Branch 'feature' wasn't checked out. The origin remote fetches from fork/app, but this session is on org/app, so a branch of that name on origin may be someone else's. If you trust that session, run these in your own terminal to get the branch from origin's push address:\n  git fetch --no-prune \"$(git remote get-url --push origin)\" refs/heads/feature:refs/heads/feature\n  git switch --no-guess feature\nThe prompt was not run. Run the same claude command again after switching."
        );
        assert!(refused.context_suffix().contains("branch \u{201C}feature\u{201D} was not checked out, because origin fetches from another repository"));

        git_in(&dir, &["branch", "feature"]);
        let local = checkout_local_only(&dir, "feature", &elsewhere);
        assert!(matches!(local, BranchError::LocalOnly { .. }));
        assert!(!local.stops_print());
        assert!(local.notice().starts_with("Checked out your local branch 'feature'. It may not have the session's latest commits."));
        assert_eq!(git(&dir, &["branch", "--show-current"]).as_deref(), Some("feature"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refusals_that_leave_the_branch_to_the_user_stop_a_print_run() {
        let root = BranchError::Root { branch: "b".into(), text: "Branch 'b' wasn't checked out: x.".into() };
        assert!(root.stops_print());
        assert_eq!(root.message(), "Branch 'b' wasn't checked out: x.\nThe prompt was not run.");
        assert_eq!(root.notice(), "Session resumed without branch: Branch 'b' wasn't checked out: x.");
        let failed = BranchError::Failed("Couldn't check out branch 'b'".into());
        assert!(!failed.stops_print());
        assert_eq!(failed.context_suffix(), "");
        assert_eq!(root_refusal(Path::new("/")), Some("is the top of a drive"));
        assert_eq!(ug("a`b"), "\u{201C}a'b\u{201D} (not its exact spelling)");
        assert_eq!(switch_commands("main", false), "  git fetch --no-prune origin refs/heads/main:refs/heads/main\n  git switch --no-guess main");
    }

    #[test]
    fn a_session_branch_is_fetched_from_origin_and_a_missing_one_is_not_guessed() {
        let dir = std::env::temp_dir().join(format!("claude-cloud-fetch-{}", uuid::Uuid::new_v4()));
        let (origin, here) = (dir.join("origin"), dir.join("here"));
        std::fs::create_dir_all(&origin).unwrap();
        git_in(&origin, &["init", "-q"]);
        git_in(&origin, &["commit", "-q", "--allow-empty", "-m", "base"]);
        git_in(&origin, &["branch", "feature"]);
        git_in(&dir, &["clone", "-q", origin.to_str().unwrap(), "here"]);
        git_in(&here, &["tag", "nope"]);

        assert_eq!(checkout_branch(&here, "feature"), Ok(()));
        assert_eq!(git(&here, &["branch", "--show-current"]).as_deref(), Some("feature"));
        assert_eq!(git(&here, &["rev-parse", "--abbrev-ref", "feature@{upstream}"]).as_deref(), Some("origin/feature"));

        let missing = checkout_branch(&here, "nope").unwrap_err();
        assert_eq!(missing, BranchError::Missing("Couldn't check out branch 'nope'".into()));
        assert!(!missing.stops_print());
        assert_eq!(missing.notice(), "Session resumed without branch: Couldn't check out branch 'nope'");
        assert!(missing.context_suffix().starts_with("\n\nThe cloud session's branch is not in this folder and was not checked out"));
        assert_eq!(git(&here, &["branch", "--show-current"]).as_deref(), Some("feature"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_without_a_github_remote_is_pointed_at_github_new() {
        let dir = std::env::temp_dir().join(format!("claude-cloud-no-remote-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(std::process::Command::new("git").args(["init", "-q"]).current_dir(&dir).status().unwrap().success());
        let context = repo_context(&dir);
        assert_eq!(
            context.note.as_deref(),
            Some("No GitHub repository was found for this folder, so the cloud session starts empty: nothing from this folder is copied into it. If this project is not on GitHub yet, you can create a repository at https://github.com/new and push to it.")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bitbucket_ssh_checkouts_name_bitbucket_org_and_match_on_teleport() {
        let dir = std::env::temp_dir().join(format!("claude-cloud-bitbucket-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        git_in(&dir, &["init", "-q"]);
        git_in(&dir, &["remote", "add", "origin", "git@ssh.bitbucket.org:acme/web.git"]);
        git_in(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let context = repo_context(&dir);
        assert_eq!(context.sources[0]["url"], "https://bitbucket.org/acme/web");
        assert_eq!(context.repo.as_deref(), Some("acme/web"));
        assert!(!context.github, "the GitHub app is not asked about a Bitbucket source");

        let session = |url: &str| json!({"session_context": {"sources": [{"type": "git_repository", "url": url}]}});
        assert_eq!(check_repository("s1", &session("https://bitbucket.org/acme/web"), &dir), Ok(None));
        assert_eq!(check_repository("s1", &session("ssh://git@altssh.bitbucket.org:443/acme/web.git"), &dir), Ok(None));
        assert_eq!(
            check_repository("s1", &session("https://gitlab.com/acme/web"), &dir),
            Err("Run claude --teleport s1 from a checkout of gitlab.com/acme/web.\nThis repo is ssh.bitbucket.org/acme/web.".into())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_teleport_outside_a_checkout_names_a_non_github_source_host() {
        let dir = std::env::temp_dir().join(format!("claude-cloud-no-checkout-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let session = |url: &str| json!({"session_context": {"sources": [{"type": "git_repository", "url": url}]}});
        assert_eq!(
            check_repository("s1", &session("https://bitbucket.org/acme/web"), &dir),
            Err("Run claude --teleport s1 from a checkout of bitbucket.org/acme/web.".into())
        );
        assert_eq!(
            check_repository("s1", &session("https://github.com/acme/web"), &dir),
            Err("Run claude --teleport s1 from a checkout of acme/web.".into())
        );
        assert_eq!(source_host("ssh.bitbucket.org"), "bitbucket.org");
        assert_eq!(source_host("altssh.bitbucket.org:443"), "altssh.bitbucket.org:443");
        assert_eq!(shown_remote("https://user:tok@host/x\r\n\ny"), "https://***@host/x y");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn teleport_accepts_copied_session_links_without_forwarding_the_query() {
        assert_eq!(teleport_argument(&session_url("session_01XYZ")).unwrap(), "session_01XYZ");
        assert_eq!(teleport_argument(" https://claude.ai/code/cse_abc#event ").unwrap(), "cse_abc");
        assert_eq!(teleport_argument("").unwrap(), "");
        assert!(teleport_argument("https://example.org/code/session_01XYZ").is_err());
    }

    #[test]
    fn session_refs() {
        assert_eq!(parse_session_ref("session_01XYZ").as_deref(), Some("session_01XYZ"));
        assert_eq!(parse_session_ref("cse_abc").as_deref(), Some("cse_abc"));
        assert_eq!(
            parse_session_ref("https://claude.ai/code/session_01XYZ?x=1").as_deref(),
            Some("session_01XYZ")
        );
        assert_eq!(parse_session_ref("x"), None);
        assert_eq!(parse_session_ref("session_"), None);
        assert_eq!(parse_session_ref("fix the bug"), None);
    }

    #[test]
    fn github_repos() {
        assert_eq!(github_repo("https://github.com/acme/widget.git").as_deref(), Some("acme/widget"));
        assert_eq!(github_repo("git@github.com:acme/widget.git").as_deref(), Some("acme/widget"));
        assert_eq!(github_repo("https://gitlab.com/acme/widget.git"), None);
    }

    #[test]
    fn a_session_sent_from_its_last_compaction_warns_that_summarized_messages_are_absent() {
        let boundary = |kept: &[&str]| json!({"type": "system", "subtype": "compact_boundary", "uuid": "b", "compactMetadata": {"preservedMessages": {"uuids": kept}}});
        let row = |uuid: &str| json!({"type": "user", "uuid": uuid, "message": {"role": "user", "content": "hi"}});
        assert!(summarized_rows_absent(&[row("k1"), row("k2"), boundary(&["k1", "k2"]), row("after")]));
        assert!(summarized_rows_absent(&[boundary(&[]), row("after")]));
        assert!(!summarized_rows_absent(&[row("old"), row("k1"), boundary(&["k1"]), row("after")]));
        assert!(!summarized_rows_absent(&[boundary(&[]), row("between"), boundary(&[]), row("after")]));
        assert!(!summarized_rows_absent(&[row("a"), row("b")]));
    }

    #[test]
    fn teleport_filter_preserves_sidechains_and_summaries_but_blocks_safety() {
        let events = vec![
            json!({"type": "user", "message": {"role": "user", "content": "hi"}}),
            json!({"type": "assistant", "isSidechain": true, "message": {"role": "assistant", "content": "sub"}}),
            json!({"type": "summary", "summary": "state"}),
            json!({"type": "user", "subtype": "classifier", "message": {}}),
            json!({"type": "system", "subtype": "permission_grant"}),
        ];
        let kept = filter_teleport_records(events);
        assert_eq!(kept.len(), 3);
        assert_eq!(kept[1]["isSidechain"], json!(true));
        assert_eq!(kept[2]["type"], json!("summary"));
    }

    #[test]
    fn environments_limited_to_other_products_are_not_offered() {
        let env = |id: &str| json!({"environment_id": id, "kind": "anthropic_cloud", "name": id});
        let all = vec![env("env_open"), env("env_code"), env("env_other"), env("env_empty")];
        let limits = json!({"environments": [
            {"environment_id": "env_code", "products": ["claude_code", "cowork"]},
            {"environment_id": "env_other", "products": ["cowork"]},
            {"environment_id": "env_empty", "products": []},
        ]});
        let kept = environments_for_claude_code(all.clone(), Some(&limits));
        let ids: Vec<&str> = kept.iter().filter_map(|env| env["environment_id"].as_str()).collect();
        assert_eq!(ids, ["env_open", "env_code", "env_empty"]);
        // Limits that could not be read list every environment.
        assert_eq!(environments_for_claude_code(all.clone(), None), all);
        assert_eq!(environments_for_claude_code(all.clone(), Some(&json!({"error": "x"}))), all);
    }
}
