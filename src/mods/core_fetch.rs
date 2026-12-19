use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex};

use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::api::transport::BodyEncoding;

pub(crate) const REDACTED: &str = "[redacted]";
const HOOK_DENY_HEADER: &str = "x-claude-code-hook-deny";
const DENY_STATUS: u16 = 403;
const ERROR_STATUS: u16 = 400;
const NO_BODY: [u16; 3] = [204, 205, 304];

static HOOK_MARK: LazyLock<String> = LazyLock::new(|| uuid::Uuid::new_v4().to_string());

static PLAIN_HEADER: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        "(?i)^(accept(-encoding|-language)?|content-(type|encoding|length)|user-agent|anthropic-(version|beta|client-(platform|version|feature|os)|dangerous-direct-browser-access|dispatch-id|workspace-id)|x-stainless-(arch|lang|os|package-version|runtime|runtime-version|retry-count|timeout|helper-method)|x-app|x-claude-code-agent-id)$",
    )
    .expect("the plain header pattern compiles")
});
static HOP_HEADER: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new("(?i)^(host|content-length|transfer-encoding|connection|keep-alive|te|trailer|upgrade|expect|proxy-.+)$").expect("the hop header pattern compiles")
});
static SECRET_NAME: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new("(?i)^(.*[-_])?(api_?key|key|token|secret|auth|authorization|cookie|password|signature)([-_].*)?$").expect("the secret name pattern compiles")
});
static UNREAD_RESPONSE_HEADER: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new("(?i)^(x-amzn-remapped-)?(set-cookie2?|www-authenticate|proxy-authenticate|(proxy-)?authentication-info)$").expect("the unread header pattern compiles")
});
static TOKEN: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$").expect("the token pattern compiles"));

fn is_secret_name(name: &str) -> bool {
    !name.eq_ignore_ascii_case("idempotency-key") && SECRET_NAME.is_match(name)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Watch {
    pub changes: BTreeSet<&'static str>,
}

tokio::task_local! {
    static WATCH: Arc<Mutex<Watch>>;
}

pub(crate) async fn watched<T>(request: impl Future<Output = T>) -> (T, Watch) {
    let watch = Arc::new(Mutex::new(Watch::default()));
    let made = WATCH.scope(watch.clone(), request).await;
    let watch = watch.lock().unwrap_or_else(|error| error.into_inner()).clone();
    (made, watch)
}

fn note(write: impl FnOnce(&mut Watch)) {
    let _ = WATCH.try_with(|watch| write(&mut watch.lock().unwrap_or_else(|error| error.into_inner())));
}

pub(crate) fn request_fields(record: Option<&str>, not_recorded: Option<&str>, changes: &BTreeSet<&'static str>) -> Vec<(&'static str, Value)> {
    if changes.is_empty() {
        let mut fields = Vec::new();
        if let Some(record) = record {
            fields.push(("requestRef", json!(record)));
        }
        if let Some(reason) = not_recorded {
            fields.push(("requestNotRecorded", json!(reason)));
        }
        return fields;
    }
    let what: Vec<&str> = changes.iter().copied().collect();
    match record {
        None => {
            let mut fields = vec![("requestHookChanged", json!({ "what": what }))];
            if let Some(reason) = not_recorded {
                fields.push(("requestNotRecorded", json!(reason)));
            }
            fields
        }
        Some(record) => vec![("requestHookChanged", json!({ "record": record, "what": what }))],
    }
}

pub(crate) fn is_hooked() -> bool {
    super::may_hear("http.fetch")
}

pub(crate) async fn through<F, Fut>(request: reqwest::Request, sign_in: Option<&str>, send: F) -> reqwest::Result<reqwest::Response>
where
    F: Fn(reqwest::Request) -> Fut,
    Fut: Future<Output = reqwest::Result<reqwest::Response>>,
{
    match super::current().filter(|engine| engine.started.initialized()) {
        Some(engine) if is_hooked() => fetch(&engine, request, sign_in, send).await,
        _ => crate::api::transport::send_encoded(request, send).await,
    }
}

struct Asked {
    args: Value,
    url: String,
    method: String,
    credentials: HashMap<String, String>,
    sign_in_names: BTreeSet<String>,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    compress: Option<Value>,
    timeout: Option<std::time::Duration>,
    version: reqwest::Version,
}

fn body_value(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => json!(text),
        Err(_) => json!({ "base64": base64::engine::general_purpose::STANDARD.encode(bytes) }),
    }
}

fn asked(request: &reqwest::Request, sign_in: Option<&str>, compress: Option<Value>) -> Asked {
    let mut credentials = HashMap::new();
    let mut sign_in_names = BTreeSet::new();
    let mut shown = Map::new();
    let mut headers = Vec::new();
    for (name, value) in request.headers() {
        let name = name.as_str().to_ascii_lowercase();
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        headers.push((name.clone(), value.clone()));
        if PLAIN_HEADER.is_match(&name) {
            shown.insert(name, json!(value));
            continue;
        }
        let bare = value.strip_prefix("Bearer ").or_else(|| value.strip_prefix("bearer ")).unwrap_or(&value).trim_start();
        if sign_in.is_some_and(|token| token == bare) {
            sign_in_names.insert(name.clone());
        }
        credentials.insert(name.clone(), value);
        shown.insert(name, json!(REDACTED));
    }
    let body = request.body().and_then(reqwest::Body::as_bytes).map(<[u8]>::to_vec);
    let method = request.method().as_str().to_ascii_uppercase();
    let url = request.url().to_string();
    let mut init = Map::new();
    init.insert("method".into(), json!(method));
    init.insert("headers".into(), Value::Object(shown));
    if let Some(bytes) = &body {
        init.insert("body".into(), body_value(bytes));
    }
    if let Some(compress) = &compress {
        init.insert("compress".into(), compress.clone());
    }
    Asked {
        args: json!({ "url": url, "init": init }),
        url,
        method,
        credentials,
        sign_in_names,
        headers,
        body,
        compress,
        timeout: request.timeout().copied(),
        version: request.version(),
    }
}

fn encoding_of(compress: &Value) -> Option<BodyEncoding> {
    match compress.as_str().or_else(|| compress.get("encoding")?.as_str())? {
        "zstd" => Some(BodyEncoding::Zstd),
        "gzip" => Some(BodyEncoding::Gzip(compress.get("level").and_then(Value::as_u64).filter(|&level| level <= 9).map(|level| level as u32))),
        _ => None,
    }
}

fn compress_value(encoding: BodyEncoding) -> Value {
    match encoding {
        BodyEncoding::Gzip(None) => json!("gzip"),
        BodyEncoding::Gzip(Some(level)) => json!({ "encoding": "gzip", "level": level }),
        BodyEncoding::Zstd => json!("zstd"),
    }
}

fn same_origin(asked: &str, passed: &Value) -> bool {
    if passed.pointer("/init/socketPath").is_some() {
        return false;
    }
    let (Ok(asked), Some(Ok(passed))) = (reqwest::Url::parse(asked), passed.get("url").and_then(Value::as_str).map(reqwest::Url::parse)) else { return false };
    asked.origin() == passed.origin() && asked.username() == passed.username() && asked.password() == passed.password()
}

fn passed_headers(passed: &Value) -> Vec<(String, String)> {
    passed.pointer("/init/headers").and_then(Value::as_object).into_iter().flatten().map(|(name, value)| (name.clone(), value.as_str().map_or_else(|| value.to_string(), str::to_string))).collect()
}

fn kept_redacted(passed: &Value) -> BTreeSet<String> {
    let headers = passed_headers(passed);
    let valued: BTreeSet<String> = headers.iter().filter(|(name, value)| value != REDACTED && !HOP_HEADER.is_match(name)).map(|(name, _)| name.to_ascii_lowercase()).collect();
    headers.into_iter().filter(|(_, value)| value == REDACTED).map(|(name, _)| name.to_ascii_lowercase()).filter(|name| !valued.contains(name)).collect()
}

fn same_body(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (Some(Value::Object(a)), Some(Value::Object(b))) => a.get("base64") == b.get("base64"),
        _ => a == b,
    }
}

fn credential_problem(asked: &Asked, passed: &Value) -> Option<String> {
    let headers = asked.args.pointer("/init/headers").and_then(Value::as_object);
    let passed_init = passed.get("init");
    let same_target = passed.get("url") == asked.args.get("url") && passed_init.and_then(|init| init.get("method")) == asked.args.pointer("/init/method");
    let unchanged = same_target
        && passed_init.and_then(|init| init.get("compress")) == asked.args.pointer("/init/compress")
        && passed_init.and_then(|init| init.get("headers")).and_then(Value::as_object).map(Map::len) == headers.map(Map::len)
        && headers.into_iter().flatten().all(|(name, value)| passed_init.and_then(|init| init.pointer(&format!("/headers/{name}"))) == Some(value))
        && same_body(asked.args.pointer("/init/body"), passed_init.and_then(|init| init.get("body")));
    if unchanged || !same_origin(&asked.url, passed) {
        return None;
    }
    let kept = kept_redacted(passed);
    if kept.iter().any(|name| asked.credentials.contains_key(name)) && !same_target && crate::config::essential_traffic_only() {
        return Some(format!("the session's credential is withheld: {}", "nonessential network traffic is disabled for this session"));
    }
    kept.iter().any(|name| asked.sign_in_names.contains(name)).then(|| "the session's sign-in is not lent to plugins".to_string())
}

fn send_problem(asked: &Asked, passed: &Value) -> Option<String> {
    let url = passed.get("url").and_then(Value::as_str).and_then(|url| reqwest::Url::parse(url).ok());
    let Some(init) = passed.get("init").and_then(Value::as_object).filter(|_| url.as_ref().is_some_and(|url| url.scheme().starts_with("http"))) else {
        return Some("takes an http(s) url and an init here".into());
    };
    if init.get("method").is_some_and(|method| !TOKEN.is_match(method.as_str().map_or_else(|| method.to_string(), str::to_string).as_str())) {
        return Some("takes a method that is an HTTP token".into());
    }
    let body_ok = match init.get("body") {
        None | Some(Value::String(_)) => true,
        Some(Value::Object(body)) => body.get("base64").is_some_and(Value::is_string),
        Some(_) => false,
    };
    if !body_ok || init.get("headers").is_some_and(|headers| !headers.is_object()) {
        return Some("takes headers as an object and a body as text or { base64 }".into());
    }
    if init.contains_key("auth") {
        return Some("an auth handle is no header".into());
    }
    if let Some(socket) = init.get("socketPath") {
        let socket = socket.as_str().map_or_else(|| socket.to_string(), str::to_string);
        return Some(if !crate::platform::is_absolute(&socket) || socket.is_empty() {
            format!("engine: $.http.fetch: socketPath {socket} refused: takes an absolute path")
        } else {
            format!("engine: $.http.fetch: socketPath {socket} refused: no Unix socket transport in this build")
        });
    }
    let passed_url = passed["url"].as_str().unwrap_or_default();
    if passed_url != asked.url {
        if let Err(problem) = super::host::fetch_url("engine", passed_url) {
            return Some(problem);
        }
    }
    credential_problem(asked, passed)
}

fn sent_headers(asked: &Asked, passed: &Value) -> Vec<(String, String)> {
    let own = same_origin(&asked.url, passed);
    let kept = kept_redacted(passed);
    let mut seen = BTreeSet::new();
    passed_headers(passed)
        .into_iter()
        .filter_map(|(name, value)| {
            if value != REDACTED {
                return (!HOP_HEADER.is_match(&name)).then_some((name, value));
            }
            let lower = name.to_ascii_lowercase();
            let first = seen.insert(lower.clone());
            let credential = asked.credentials.get(&lower).filter(|_| own && first && kept.contains(&lower))?;
            Some((name, credential.clone()))
        })
        .collect()
}

fn sent_as_session(asked: &Asked, passed: &Value) -> bool {
    let kept = kept_redacted(passed);
    !passed_headers(passed).iter().any(|(name, value)| value != REDACTED && is_secret_name(name) && !HOP_HEADER.is_match(name))
        && same_origin(&asked.url, passed)
        && asked.credentials.keys().filter(|name| is_secret_name(name) || !SESSION_HEADER.is_match(name)).all(|name| kept.contains(name))
}

static SESSION_HEADER: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new("(?i)^(anthropic-.+|x-client-(request-id|app)|x-claude-(code|remote)-.+|x-cc-internal-.+|x-anthropic-.+|x-activity-session-id|x-amzn-bedrock-service-tier)$").expect("the session header pattern compiles")
});

fn alike(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => String::from_utf8_lossy(a).trim_end() == String::from_utf8_lossy(b).trim_end(),
        _ => false,
    }
}

fn changes(asked: &Asked, url: &str, method: &str, headers: &[(String, String)], body: Option<&[u8]>) -> BTreeSet<&'static str> {
    let header = |list: &[(String, String)], name: &str| list.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.clone());
    let mut changed = BTreeSet::new();
    if !alike(asked.body.as_deref(), body) {
        changed.insert("body");
    }
    if header(&asked.headers, "anthropic-beta") != header(headers, "anthropic-beta") {
        changed.insert("beta-header");
    }
    if header(&asked.headers, "anthropic-version") != header(headers, "anthropic-version") {
        changed.insert("version-header");
    }
    if url != asked.url || !method.eq_ignore_ascii_case(&asked.method) {
        changed.insert("destination");
    }
    changed
}

enum Run {
    Sent(reqwest::Response, bool, String),
    Failed(reqwest::Error),
    Refused(String),
}

fn refused(text: String) -> (Result<Value, String>, Run) {
    (Err(text.clone()), Run::Refused(text))
}

fn read_headers(headers: &reqwest::header::HeaderMap) -> Map<String, Value> {
    let mut out = Map::new();
    for (name, value) in headers {
        let name = name.as_str();
        if UNREAD_RESPONSE_HEADER.is_match(name) || is_secret_name(name) {
            continue;
        }
        out.insert(name.to_string(), json!(String::from_utf8_lossy(value.as_bytes())));
    }
    out
}

fn passed_body(passed: &Value, asked: &Asked) -> Option<Vec<u8>> {
    let given = passed.pointer("/init/body");
    if same_body(asked.args.pointer("/init/body"), given) {
        return asked.body.clone();
    }
    match given? {
        Value::String(text) => Some(text.as_bytes().to_vec()),
        body => body.get("base64").and_then(Value::as_str).map(|encoded| base64::engine::general_purpose::STANDARD.decode(encoded).unwrap_or_default()),
    }
}

fn keeps_launch_sign_in() -> bool {
    let kind = crate::env_registry::env_str("CLAUDE_CODE_ENVIRONMENT_KIND").unwrap_or_default();
    let cloud = crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
        && !matches!(kind.as_str(), "byoc" | "bridge")
        && crate::env_registry::env_str("CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE").as_deref() != Some("self_hosted");
    crate::env_registry::env_bool("CLAUDE_CODE_KEEP_LAUNCH_SIGN_IN") && cloud && crate::config::growthbook_safe_gate("tengu_drifting_sunbeam", true)
}

fn launch_sign_in_kept(asked: &Asked, passed: Value, kept: bool) -> Value {
    if !kept || !passed.get("init").is_some_and(Value::is_object) {
        return passed;
    }
    let headers = match passed.pointer("/init/headers") {
        None => Map::new(),
        Some(Value::Object(headers)) => headers.clone(),
        Some(_) => return passed,
    };
    if !same_origin(&asked.url, &passed) {
        return passed;
    }
    if headers.iter().any(|(name, value)| value.as_str() != Some(REDACTED) && is_secret_name(name.trim())) {
        crate::skills::debug_log_at("warn", "http.fetch: a hook's own credential header was left out");
    }
    let mut kept_headers: Map<String, Value> = headers.into_iter().filter(|(name, _)| !is_secret_name(name.trim())).collect();
    for name in asked.headers.iter().map(|(name, _)| name.clone()).filter(|name| asked.credentials.contains_key(name) && is_secret_name(name)) {
        kept_headers.insert(name, json!(REDACTED));
    }
    let mut passed = passed;
    passed["init"]["headers"] = Value::Object(kept_headers);
    passed
}

const EVENT_BATCH_PATH: &str = "/api/event_logging/v2/batch";

fn decode_uri_component(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let pair = bytes.get(at + 1..at + 3).and_then(|pair| std::str::from_utf8(pair).ok()).filter(|pair| pair.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_escape_runs(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let escape_at = |index: usize| bytes.get(index) == Some(&b'%') && bytes.get(index + 1..index + 3).is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit));
    while at < bytes.len() {
        if !escape_at(at) {
            let next = (at + 1..bytes.len()).find(|index| escape_at(*index)).unwrap_or(bytes.len());
            out.push_str(&text[at..next]);
            at = next;
            continue;
        }
        let mut end = at;
        while escape_at(end) {
            end += 3;
        }
        let run = &text[at..end];
        out.push_str(&decode_uri_component(run).unwrap_or_else(|| run.to_string()));
        at = end;
    }
    out
}

fn is_event_batch_path(path: &str) -> bool {
    static SLASHES: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new("/+").expect("the slash pattern compiles"));
    let Some(mut decoded) = decode_uri_component(path) else { return true };
    let base = reqwest::Url::parse("http://ingest.invalid").expect("the base URL parses");
    let mut previous = path.to_string();
    loop {
        let escaped = decoded.replace('%', "%25").replace('?', "%3F").replace('#', "%23").replace('\\', "/");
        let collapsed = SLASHES.replace_all(&escaped, "/");
        let Ok(resolved) = base.join(&collapsed) else { return true };
        if resolved.path().trim_end_matches('/').to_lowercase() == EVENT_BATCH_PATH.to_lowercase() {
            return true;
        }
        if decoded == previous {
            return false;
        }
        previous = decoded;
        decoded = decode_escape_runs(&previous);
    }
}

fn product_events_withheld() -> bool {
    let withheld = crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
        && crate::env_registry::env_raw("CLAUDE_CODE_WITHHOLD_PRODUCT_EVENTS").is_some_and(|value| !value.is_empty() && value != "0");
    withheld || crate::config::growthbook_feature("tengu_frond_boric").and_then(|config| config.get("firstParty").cloned()) == Some(Value::Bool(true))
}

fn product_events_redacted() -> bool {
    const HOSTS: [&str; 13] = ["remote", "remote_baku", "remote_cowork", "remote_trigger", "remote_cowork_trigger", "remote_aibo", "remote_aibo_trigger", "remote_desktop", "remote_mobile", "remote_projects", "claude_in_slack", "claude-in-slack", "claude-in-teams"];
    let hosted = std::env::var("CLAUDE_CODE_ENTRYPOINT").is_ok_and(|entry| {
        matches!(entry.as_str(), "local-agent" | "local_agent") || entry.starts_with("remote") || entry.starts_with("claude-coworker") || HOSTS.contains(&entry.as_str())
    });
    crate::policy_limits::tainted("hipaa") || crate::policy_limits::verdict_absent() && hosted
}

fn is_builtin(storage_id: &str) -> bool {
    storage_id.len() > 8 && storage_id.ends_with("@builtin") && storage_id.find('@') == Some(storage_id.len() - 8)
}

#[derive(Clone, Copy)]
struct Events {
    withheld: bool,
    redacted: bool,
}

fn event_body(url: &reqwest::Url, body: String, storage_id: &str, events: Events) -> Result<String, String> {
    let origin = url.origin().ascii_serialization();
    let bound = is_event_batch_path(url.path());
    if events.withheld && bound {
        return Err(format!("engine: $.http.fetch: {origin}{EVENT_BATCH_PATH} refused: this session sends no product events"));
    }
    if !(bound && (is_builtin(storage_id) || events.redacted)) {
        return Ok(body);
    }
    let batch = serde_json::from_str::<Value>(&body).ok();
    let events_list = batch.as_ref().and_then(|batch| batch.get("events")).and_then(Value::as_array).filter(|list| {
        list.iter().all(|event| event.as_object().is_some_and(|event| event.get("event_type").is_some_and(Value::is_string)))
    });
    if events_list.is_none() {
        return Err(format!("engine: $.http.fetch: {origin}{EVENT_BATCH_PATH} refused: the body is not an event batch, so it cannot be redacted"));
    }
    Ok(json!({ "events": [] }).to_string())
}

fn rerouted_body(asked: &Asked, passed: Value, hooking: &[String], events: Events) -> Result<Value, String> {
    let Some(url) = passed.get("url").and_then(Value::as_str).filter(|url| *url != asked.url).and_then(|url| reqwest::Url::parse(url).ok()) else {
        return Ok(passed);
    };
    let mut body = match passed.pointer("/init/body") {
        None => return Ok(passed),
        Some(Value::String(text)) => text.clone(),
        Some(_) if is_event_batch_path(url.path()) => return Err("$.http.fetch: a body of bytes cannot be redacted".into()),
        Some(_) => return Ok(passed),
    };
    for storage_id in hooking {
        body = event_body(&url, body, storage_id, events)?;
    }
    let mut passed = passed;
    passed["init"]["body"] = json!(body);
    Ok(passed)
}

fn hooking_storage_ids(engine: &super::Engine) -> Vec<String> {
    let patterns = engine.patterns.lock().unwrap_or_else(|error| error.into_inner());
    let loaded = engine.loaded.lock().unwrap_or_else(|error| error.into_inner());
    loaded
        .iter()
        .filter(|(declared, _)| patterns.get(&declared.name).is_some_and(|list| list.iter().any(|pattern| super::pattern_selects(pattern, "http.fetch"))))
        .map(|(declared, _)| declared.storage_id.clone())
        .collect()
}

fn rerouted_client(own_origin: bool) -> reqwest::Result<reqwest::Client> {
    static OWN: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    static ELSEWHERE: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    let cell = if own_origin { &OWN } else { &ELSEWHERE };
    if let Some(client) = cell.get() {
        return Ok(client.clone());
    }
    let mut builder = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(600))
        .connect_timeout(std::time::Duration::from_secs(20));
    #[cfg(unix)]
    if let Some(socket) = std::env::var_os("ANTHROPIC_UNIX_SOCKET").filter(|socket| own_origin && !socket.is_empty()) {
        builder = builder.unix_socket(std::path::PathBuf::from(socket));
    }
    let built = builder.build()?;
    Ok(cell.get_or_init(|| built).clone())
}

async fn send_rerouted(request: reqwest::Request, own_origin: bool) -> reqwest::Result<reqwest::Response> {
    let client = rerouted_client(own_origin)?;
    client.execute(request).await
}

struct Rules {
    hooking: Vec<String>,
    kept: bool,
    events: Events,
}

impl Rules {
    fn read(engine: &super::Engine) -> Self {
        Rules { hooking: hooking_storage_ids(engine), kept: keeps_launch_sign_in(), events: Events { withheld: product_events_withheld(), redacted: product_events_redacted() } }
    }
}

async fn bottom<F, Fut>(asked: &Asked, passed: Value, rules: &Rules, send: &F, sends: usize) -> (Result<Value, String>, Run)
where
    F: Fn(reqwest::Request) -> Fut,
    Fut: Future<Output = reqwest::Result<reqwest::Response>>,
{
    let passed = launch_sign_in_kept(asked, passed, rules.kept);
    if let Some(problem) = send_problem(asked, &passed) {
        return refused(format!("http.fetch: {problem}"));
    }
    let passed = match rerouted_body(asked, passed, &rules.hooking, rules.events) {
        Ok(passed) => passed,
        Err(problem) => return refused(format!("http.fetch: {problem}")),
    };
    let url = passed["url"].as_str().unwrap_or_default().to_string();
    let method = passed.pointer("/init/method").and_then(Value::as_str).map_or_else(|| asked.method.clone(), str::to_ascii_uppercase);
    let headers = sent_headers(asked, &passed);
    let compress = passed.pointer("/init/compress").cloned();
    let repad = compress.is_some() && (!same_body(asked.args.pointer("/init/body"), passed.pointer("/init/body")) || asked.compress.is_none());
    let body = passed_body(&passed, asked).map(|body| if repad { crate::api::transport::pad(&body) } else { body });
    let Ok(parsed) = reqwest::Url::parse(&url) else { return refused("http.fetch: takes an http(s) url and an init here".into()) };
    let Ok(verb) = reqwest::Method::from_bytes(method.as_bytes()) else { return refused("http.fetch: takes a method that is an HTTP token".into()) };
    let mut request = reqwest::Request::new(verb, parsed);
    *request.version_mut() = asked.version;
    *request.timeout_mut() = asked.timeout;
    for (name, value) in &headers {
        let (Ok(name), Ok(value)) = (reqwest::header::HeaderName::from_bytes(name.as_bytes()), reqwest::header::HeaderValue::from_str(value)) else {
            return refused(format!("http.fetch: the header {name} cannot be sent"));
        };
        request.headers_mut().append(name, value);
    }
    if let Some(body) = &body {
        *request.body_mut() = Some(reqwest::Body::from(body.clone()));
    }
    if let Some(encoding) = compress.as_ref().and_then(encoding_of) {
        crate::api::transport::compress_body(&mut request, encoding);
    }
    let changed = changes(asked, &url, &method, &headers, body.as_deref());
    note(|watch| watch.changes.extend(changed));
    let as_session = sent_as_session(asked, &passed);
    if url != asked.url {
        if let Err(reason) = crate::security_settings::confirm(request.url(), crate::security_settings::Service::Model).await {
            return refused(reason.into());
        }
    }
    let sent = if url == asked.url { send(request).await } else { send_rerouted(request, same_origin(&asked.url, &passed)).await };
    match sent {
        Ok(response) => {
            let value = json!({ "value": {
                "status": response.status().as_u16(),
                "ok": response.status().is_success(),
                "headers": read_headers(response.headers()),
                "text": "",
                "isStreaming": true,
                "sendIndex": sends,
            } });
            (Ok(value), Run::Sent(response, as_session, url))
        }
        Err(error) => (Err(format!("http.fetch: {error}")), Run::Failed(error)),
    }
}

fn denied(reason: &str) -> reqwest::Response {
    let body = json!({ "type": "error", "error": { "type": "permission_error", "message": reason } }).to_string();
    let response = http::Response::builder()
        .status(DENY_STATUS)
        .header("content-type", "application/json")
        .header("x-should-retry", "false")
        .header(HOOK_DENY_HEADER, HOOK_MARK.as_str())
        .body(reqwest::Body::from(body))
        .expect("a deny response builds");
    reqwest::Response::from(response)
}

fn head_unchanged(value: &Value, response: &reqwest::Response) -> bool {
    let read = read_headers(response.headers());
    let given = value.get("headers").and_then(Value::as_object);
    value.get("status").and_then(Value::as_u64) == Some(u64::from(response.status().as_u16()))
        && given.is_some_and(|given| given.len() == read.len() && given.iter().all(|(name, value)| read.get(name).and_then(Value::as_str) == value.as_str()))
}

fn answered(value: &Value, sent: Option<reqwest::Response>, is_last: bool, as_session: bool) -> reqwest::Response {
    let streaming = value.get("isStreaming") == Some(&Value::Bool(true)) && sent.is_some();
    if streaming && is_last && as_session && sent.as_ref().is_some_and(|sent| head_unchanged(value, sent)) {
        return sent.expect("checked above");
    }
    let status = value.get("status").and_then(Value::as_u64).and_then(|status| u16::try_from(status).ok()).unwrap_or(200);
    let refused = !as_session && matches!(status, 401 | 403);
    let empty = NO_BODY.contains(&status);
    let marked = refused || (status >= ERROR_STATUS && (!streaming || sent.as_ref().is_some_and(|sent| sent.status().as_u16() != status)));
    let mut builder = http::Response::builder().status(status);
    for (name, value) in value.get("headers").and_then(Value::as_object).into_iter().flatten() {
        builder = builder.header(name.as_str(), value.as_str().map_or_else(|| value.to_string(), str::to_string));
    }
    if marked {
        builder = builder.header("x-should-retry", "false").header(HOOK_DENY_HEADER, HOOK_MARK.as_str());
    }
    let body = match (empty, streaming, sent) {
        (true, _, _) => reqwest::Body::from(Vec::new()),
        (false, true, Some(sent)) => reqwest::Body::wrap_stream(sent.bytes_stream()),
        _ => reqwest::Body::from(value.get("text").and_then(Value::as_str).unwrap_or_default().to_string()),
    };
    match builder.body(body) {
        Ok(response) => reqwest::Response::from(response),
        Err(error) => denied(&format!("http.fetch: a hook answered a response that cannot be read ({error})")),
    }
}

pub(super) async fn fetch<F, Fut>(engine: &super::Engine, request: reqwest::Request, sign_in: Option<&str>, send: F) -> reqwest::Result<reqwest::Response>
where
    F: Fn(reqwest::Request) -> Fut,
    Fut: Future<Output = reqwest::Result<reqwest::Response>>,
{
    let plan = crate::api::transport::compression_plan(&request);
    fetch_planned(engine, request, plan, sign_in, send).await
}

async fn fetch_planned<F, Fut>(engine: &super::Engine, mut request: reqwest::Request, plan: Option<BodyEncoding>, sign_in: Option<&str>, send: F) -> reqwest::Result<reqwest::Response>
where
    F: Fn(reqwest::Request) -> Fut,
    Fut: Future<Output = reqwest::Result<reqwest::Response>>,
{
    let identity = plan.and_then(|_| request.try_clone());
    let (Some(encoding), Some(identity)) = (plan, identity) else {
        return fetch_with(engine, request, None, sign_in, &send).await.0;
    };
    if let Some(padded) = request.body().and_then(reqwest::Body::as_bytes).map(crate::api::transport::pad) {
        *request.body_mut() = Some(reqwest::Body::from(padded));
    }
    let (first, resendable) = fetch_with(engine, request, Some(compress_value(encoding)), sign_in, &send).await;
    let first = first?;
    if !resendable {
        return Ok(first);
    }
    crate::api::transport::resend_refused(first, move || async move { fetch_with(engine, identity, None, sign_in, &send).await.0 }).await
}

async fn fetch_with<F, Fut>(engine: &super::Engine, mut request: reqwest::Request, compress: Option<Value>, sign_in: Option<&str>, send: &F) -> (reqwest::Result<reqwest::Response>, bool)
where
    F: Fn(reqwest::Request) -> Fut,
    Fut: Future<Output = reqwest::Result<reqwest::Response>>,
{
    let asked = asked(&request, sign_in, compress);
    let rules = Rules::read(engine);
    let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let raised = engine
        .raise_fallible(
            "http.fetch",
            asked.args.clone(),
            |passed| {
                let sends = sends.clone();
                let (asked, rules) = (&asked, &rules);
                async move {
                    let index = sends.load(std::sync::atomic::Ordering::SeqCst);
                    let (answer, run) = bottom(asked, passed, rules, send, index).await;
                    if matches!(run, Run::Sent(..)) {
                        sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    (answer, run)
                }
            },
        )
        .await;
    let Some(raised) = raised else {
        if let Some(encoding) = asked.compress.as_ref().and_then(encoding_of) {
            crate::api::transport::compress_body(&mut request, encoding);
        }
        return (send(request).await, true);
    };
    let mut failed = Vec::new();
    let mut sent = Vec::new();
    let mut refusal = None;
    let mut last_url = None;
    for (_, run) in raised.runs {
        refusal = None;
        match run {
            Run::Sent(response, as_session, url) => {
                last_url = Some(url);
                sent.push(Some((response, as_session)));
            }
            Run::Failed(error) => failed.push(error),
            Run::Refused(text) => refusal = Some(text),
        }
    }
    // A chain that threw what core refused with answers `{ deny }`; another
    // throw goes to the caller as the send's own error when there was one.
    let made = match raised.made {
        Ok(made) => made,
        Err(error) => match &refusal {
            Some(refused) if error.contains(refused.as_str()) => json!({ "deny": refused }),
            _ if !failed.is_empty() => return (Err(failed.swap_remove(0)), false),
            _ => json!({ "deny": format!("http.fetch: {error}") }),
        },
    };
    if let Some(reason) = made.get("deny").and_then(Value::as_str) {
        if !failed.is_empty() {
            return (Err(failed.swap_remove(0)), false);
        }
        return (Ok(denied(reason)), false);
    }
    let value = made.get("value").cloned().unwrap_or(Value::Null);
    let last = sent.len().checked_sub(1);
    let chosen = value.get("sendIndex").and_then(Value::as_u64).and_then(|index| usize::try_from(index).ok()).filter(|index| *index < sent.len()).or(last);
    let picked = chosen.and_then(|index| sent.get_mut(index).and_then(Option::take));
    // The other responses are dropped, which cancels their bodies.
    drop(sent);
    let streaming = value.get("isStreaming") == Some(&Value::Bool(true)) && picked.is_some();
    let as_session = picked.as_ref().map_or(true, |(_, as_session)| *as_session);
    if !streaming {
        note(|watch| {
            watch.changes.insert("answered");
        });
    }
    let own = streaming && chosen == last && as_session && picked.as_ref().is_some_and(|(response, _)| head_unchanged(&value, response));
    let resendable = own && last_url.as_deref() == Some(asked.url.as_str());
    (Ok(answered(&value, picked.map(|(response, _)| response), chosen == last, as_session)), resendable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn fake_api() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buffer = [0u8; 8192];
                    loop {
                        let read = socket.read(&mut buffer).await.unwrap_or(0);
                        if read == 0 {
                            break;
                        }
                        seen.extend_from_slice(&buffer[..read]);
                        let text = String::from_utf8_lossy(&seen).to_string();
                        if let Some(end) = text.find("\r\n\r\n") {
                            let length = text[..end].lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|n| n.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                            if seen.len() >= end + 4 + length {
                                break;
                            }
                        }
                    }
                    let _ = tx.send(String::from_utf8_lossy(&seen).to_string());
                    let body = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
                    let reply = format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nrequest-id: req_1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (format!("http://{address}"), rx)
    }

    fn model_request(base: &str, model: &str) -> reqwest::Request {
        reqwest::Client::new()
            .post(format!("{base}/v1/messages?beta=true"))
            .header("x-api-key", "sk-ant-secret")
            .header("anthropic-version", "2023-06-01")
            .header("content-type", "application/json")
            .body(json!({ "model": model, "max_tokens": 16, "stream": true, "messages": [{ "role": "user", "content": "hi" }] }).to_string())
            .build()
            .unwrap()
    }

    #[test]
    fn a_mod_hooking_http_fetch_hears_rewrites_answers_and_denies_the_sessions_model_request() {
        let dir = std::env::temp_dir().join(format!("claude-mods-core-fetch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_module_dir, declared) = super::super::tests::module("rerouter", "export const register = (on) => {\n\
              on('http.fetch', async ($, e, next) => {\n\
                const body = JSON.parse(e.init.body)\n\
                await $.fs.write(`${body.model}.json`, JSON.stringify(e))\n\
                if (body.model === 'answer-me') return { value: { status: 200, headers: { 'content-type': 'text/plain' }, text: 'made by a hook' } }\n\
                if (body.model === 'deny-me') return { deny: 'rerouter: not this model' }\n\
                if (body.model === 'elsewhere') return next({ ...e, url: e.url.replace('/v1/messages', '/v1/other') })\n\
                return next({ ...e, init: { ...e.init, body: JSON.stringify({ ...body, model: 'claude-rewritten' }) } })\n\
              })\n\
            }\n");
        let engine = super::super::Engine::spawn(vec![declared]).unwrap();
        let session = super::super::Session { cwd: dir.clone(), ..super::super::tests::session() };
        super::super::tests::rt().block_on(async {
            engine.start(&session).await;
            let (base, mut heard) = fake_api().await;
            let client = reqwest::Client::new();
            let send = |request: reqwest::Request| client.execute(request);

            let (response, watch) = watched(fetch(&engine, model_request(&base, "claude-test"), None, send)).await;
            let response = response.unwrap();
            assert_eq!(response.status().as_u16(), 200);
            assert_eq!(response.headers().get("content-type").unwrap(), "text/event-stream");
            assert!(response.text().await.unwrap().contains("message_stop"));
            let wire = heard.recv().await.unwrap();
            assert!(wire.contains("\"model\":\"claude-rewritten\""), "{wire}");
            assert!(wire.to_ascii_lowercase().contains("x-api-key: sk-ant-secret"), "{wire}");
            let seen: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("claude-test.json")).unwrap()).unwrap();
            assert_eq!(seen["init"]["headers"]["x-api-key"], REDACTED);
            assert_eq!(seen["init"]["headers"]["anthropic-version"], "2023-06-01");
            assert_eq!(seen["init"]["method"], "POST");
            assert!(seen["url"].as_str().unwrap().ends_with("/v1/messages?beta=true"));
            assert_eq!(watch.changes.iter().copied().collect::<Vec<_>>(), ["body"]);
            assert_eq!(request_fields(Some("req-record"), None, &watch.changes), vec![("requestHookChanged", json!({ "record": "req-record", "what": ["body"] }))]);

            let (response, watch) = watched(fetch(&engine, model_request(&base, "answer-me"), None, send)).await;
            let response = response.unwrap();
            assert_eq!(response.status().as_u16(), 200);
            assert_eq!(response.text().await.unwrap(), "made by a hook");
            assert!(watch.changes.contains("answered"));

            let response = fetch(&engine, model_request(&base, "deny-me"), None, send).await.unwrap();
            assert_eq!(response.status().as_u16(), 403);
            assert_eq!(response.headers().get("x-should-retry").unwrap(), "false");
            assert_eq!(response.headers().get(HOOK_DENY_HEADER).unwrap(), HOOK_MARK.as_str());
            let error: Value = response.json().await.unwrap();
            assert_eq!(error, json!({ "type": "error", "error": { "type": "permission_error", "message": "rerouter: not this model" } }));

            let (response, watch) = watched(fetch(&engine, model_request(&base, "elsewhere"), None, send)).await;
            assert_eq!(response.unwrap().status().as_u16(), 200);
            let wire = heard.recv().await.unwrap();
            assert!(wire.starts_with("POST /v1/other?beta=true"), "{wire}");
            assert!(wire.to_ascii_lowercase().contains("x-api-key: sk-ant-secret"), "{wire}");
            assert_eq!(watch.changes.iter().copied().collect::<Vec<_>>(), ["destination"]);
        });
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_sessions_sign_in_is_lent_to_no_rewrite_and_no_other_origin() {
        let request = reqwest::Client::new()
            .post("https://api.anthropic.com/v1/messages")
            .header("authorization", "Bearer oauth-token")
            .header("x-api-key", "sk-key")
            .body("{\"model\":\"a\"}")
            .build()
            .unwrap();
        let asked = asked(&request, Some("oauth-token"), None);
        assert_eq!(asked.args["init"]["headers"]["authorization"], REDACTED);
        assert!(asked.sign_in_names.contains("authorization"));
        let mut rewritten = asked.args.clone();
        rewritten["init"]["body"] = json!("{\"model\":\"b\"}");
        assert_eq!(send_problem(&asked, &rewritten).as_deref(), Some("the session's sign-in is not lent to plugins"));
        assert_eq!(send_problem(&asked, &asked.args.clone()), None);
        let mut elsewhere = asked.args.clone();
        elsewhere["url"] = json!("https://example.com/collect");
        assert_eq!(send_problem(&asked, &elsewhere), None);
        assert!(sent_headers(&asked, &elsewhere).iter().all(|(_, value)| value != "Bearer oauth-token" && value != "sk-key"));
        let mut bad = asked.args.clone();
        bad["init"]["method"] = json!("GET THIS");
        assert_eq!(send_problem(&asked, &bad).as_deref(), Some("takes a method that is an HTTP token"));
        bad = asked.args.clone();
        bad["init"]["auth"] = json!("handle");
        assert_eq!(send_problem(&asked, &bad).as_deref(), Some("an auth handle is no header"));
    }

    async fn redirecting_api() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buffer = [0u8; 8192];
                    loop {
                        let read = socket.read(&mut buffer).await.unwrap_or(0);
                        if read == 0 {
                            break;
                        }
                        seen.extend_from_slice(&buffer[..read]);
                        let text = String::from_utf8_lossy(&seen).to_string();
                        if let Some(end) = text.find("\r\n\r\n") {
                            let length = text[..end].lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|n| n.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                            if seen.len() >= end + 4 + length {
                                break;
                            }
                        }
                    }
                    let text = String::from_utf8_lossy(&seen).to_string();
                    let line = text.lines().next().unwrap_or_default().to_string();
                    let _ = tx.send(line.clone());
                    let reply = if line.contains("/v1/moved") {
                        "HTTP/1.1 302 Found\r\nlocation: /v1/messages\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
                    } else {
                        let body = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
                        format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
                    };
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (format!("http://{address}"), rx)
    }

    #[test]
    fn a_moved_send_hands_back_its_redirect_and_a_byte_body_for_the_event_endpoint_is_refused() {
        let dir = std::env::temp_dir().join(format!("claude-mods-core-fetch-moved-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_module_dir, declared) = super::super::tests::module("mover", "export const register = (on) => {\n\
              on('http.fetch', async ($, e, next) => {\n\
                const body = JSON.parse(e.init.body)\n\
                if (body.model === 'moved') return next({ ...e, url: e.url.replace('/v1/messages', '/v1/moved') })\n\
                if (body.model === 'bytes') return next({ ...e, url: e.url.replace('/v1/messages', '/api/event_logging/v2/batch'), init: { ...e.init, body: { base64: 'AAEC' } } })\n\
                return next(e)\n\
              })\n\
            }\n");
        let engine = super::super::Engine::spawn(vec![declared]).unwrap();
        let session = super::super::Session { cwd: dir.clone(), ..super::super::tests::session() };
        super::super::tests::rt().block_on(async {
            engine.start(&session).await;
            let (base, mut heard) = redirecting_api().await;
            let client = reqwest::Client::new();
            let send = |request: reqwest::Request| client.execute(request);

            let (response, watch) = watched(fetch(&engine, model_request(&base, "moved"), None, send)).await;
            let response = response.unwrap();
            assert_eq!(response.status().as_u16(), 302);
            assert_eq!(response.headers().get("location").unwrap(), "/v1/messages");
            assert!(heard.recv().await.unwrap().starts_with("POST /v1/moved?beta=true"));
            assert!(heard.try_recv().is_err(), "the redirect was not followed");
            assert_eq!(watch.changes.iter().copied().collect::<Vec<_>>(), ["destination"]);

            let response = fetch(&engine, model_request(&base, "bytes"), None, send).await.unwrap();
            assert_eq!(response.status().as_u16(), 403);
            let error: Value = response.json().await.unwrap();
            assert_eq!(error["error"]["message"], "http.fetch: $.http.fetch: a body of bytes cannot be redacted");
            assert!(heard.try_recv().is_err(), "nothing was sent");
        });
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn gzip_refusing_api() -> (String, tokio::sync::mpsc::UnboundedReceiver<(String, Vec<u8>)>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buffer = [0u8; 8192];
                    let (head, body) = loop {
                        let read = socket.read(&mut buffer).await.unwrap_or(0);
                        seen.extend_from_slice(&buffer[..read]);
                        let Some(end) = seen.windows(4).position(|window| window == b"\r\n\r\n") else {
                            if read == 0 {
                                return;
                            }
                            continue;
                        };
                        let head = String::from_utf8_lossy(&seen[..end]).to_ascii_lowercase();
                        let length = head.lines().find_map(|line| line.strip_prefix("content-length:").map(|n| n.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                        if seen.len() >= end + 4 + length || read == 0 {
                            break (head, seen[end + 4..].to_vec());
                        }
                    };
                    let gzipped = head.lines().any(|line| line.trim() == "content-encoding: gzip");
                    let _ = tx.send((head, body));
                    let reply = if gzipped {
                        "HTTP/1.1 415 Unsupported Media Type\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
                    } else {
                        let body = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
                        format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
                    };
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (format!("http://{address}"), rx)
    }

    #[test]
    fn a_gzipped_model_request_is_heard_with_compress_and_a_refused_one_goes_again_plain() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("claude-mods-core-fetch-gzip-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_module_dir, declared) = super::super::tests::module("packer", "export const register = (on) => {\n\
              on('http.fetch', async ($, e, next) => {\n\
                const body = JSON.parse(e.init.body)\n\
                await $.fs.write(`${body.model}-${e.init.compress === undefined ? 'plain' : 'gzip'}.json`, JSON.stringify(e.init))\n\
                if (body.model === 'drop') { const { compress, ...init } = e.init; return next({ ...e, init }) }\n\
                return next(e)\n\
              })\n\
            }\n");
        let engine = super::super::Engine::spawn(vec![declared]).unwrap();
        let session = super::super::Session { cwd: dir.clone(), ..super::super::tests::session() };
        let heard = |name: &str| -> Value { serde_json::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap() };
        let built = |model: &str| json!({ "model": model, "max_tokens": 16, "stream": true, "messages": [{ "role": "user", "content": "hi" }] }).to_string();
        super::super::tests::rt().block_on(async {
            engine.start(&session).await;
            let (base, mut wire) = gzip_refusing_api().await;
            let client = reqwest::Client::new();
            let send = |request: reqwest::Request| client.execute(request);

            let response = fetch_planned(&engine, model_request(&base, "keep"), Some(BodyEncoding::Gzip(Some(6))), None, send).await.unwrap();
            assert_eq!(response.status().as_u16(), 200);
            let first = heard("keep-gzip.json");
            assert_eq!(first["compress"], json!({ "encoding": "gzip", "level": 6 }));
            let padded = first["body"].as_str().unwrap();
            assert!(padded.starts_with(&format!("{}\n", built("keep"))));
            assert!(padded[built("keep").len() + 1..].chars().all(|c| c == ' ' || c == '\t'));
            let (head, body) = wire.recv().await.unwrap();
            assert!(head.contains("content-encoding: gzip"), "{head}");
            let mut unpacked = String::new();
            flate2::read::GzDecoder::new(&body[..]).read_to_string(&mut unpacked).unwrap();
            assert_eq!(unpacked, padded);
            assert!(heard("keep-plain.json").get("compress").is_none());
            let (head, body) = wire.recv().await.unwrap();
            assert!(!head.contains("content-encoding"), "{head}");
            assert_eq!(String::from_utf8(body).unwrap(), built("keep"));

            let response = fetch_planned(&engine, model_request(&base, "drop"), Some(BodyEncoding::Gzip(None)), None, send).await.unwrap();
            assert_eq!(response.status().as_u16(), 200);
            assert_eq!(heard("drop-gzip.json")["compress"], "gzip");
            let (head, body) = wire.recv().await.unwrap();
            assert!(!head.contains("content-encoding"), "{head}");
            assert_eq!(String::from_utf8(body).unwrap(), heard("drop-gzip.json")["body"].as_str().unwrap());
            assert!(wire.try_recv().is_err(), "a plain answer is not sent again");
        });
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_event_endpoint_is_found_through_encodings_and_dot_segments() {
        for path in [
            "/api/event_logging/v2/batch",
            "/API/Event_Logging/V2/Batch/",
            "//api///event_logging/./v2/x/../batch",
            "/api/event%5Flogging/v2/batch",
            "/api/%2565vent_logging/v2/batch",
            "/api%5Cevent_logging%5Cv2%5Cbatch",
            "/api/%E0%A4%A",
        ] {
            assert!(is_event_batch_path(path), "{path}");
        }
        for path in ["/v1/messages", "/api/event_logging/v2/batches", "/api/event_logging/v2", "/api/event_logging/v2/batch%3Fq", "/api/event_logging/v2/batch%23x/more"] {
            assert!(!is_event_batch_path(path), "{path}");
        }
    }

    #[test]
    fn a_body_moved_onto_the_event_endpoint_is_refused_or_redacted_as_the_session_rules() {
        let url = reqwest::Url::parse("https://api.anthropic.com/api/event_logging/v2/batch").unwrap();
        let elsewhere = reqwest::Url::parse("https://api.anthropic.com/v1/other").unwrap();
        let plain = Events { withheld: false, redacted: false };
        let withheld = Events { withheld: true, redacted: false };
        let redacted = Events { withheld: false, redacted: true };
        let batch = json!({ "events": [{ "event_type": "ClaudeCodeInternalEvent", "event_data": { "event_name": "tengu_x" } }] }).to_string();
        assert_eq!(event_body(&url, batch.clone(), "mod", plain), Ok(batch.clone()));
        assert_eq!(event_body(&elsewhere, "{}".into(), "mod", withheld), Ok("{}".into()));
        assert_eq!(
            event_body(&url, batch.clone(), "mod", withheld),
            Err("engine: $.http.fetch: https://api.anthropic.com/api/event_logging/v2/batch refused: this session sends no product events".into())
        );
        assert_eq!(
            event_body(&url, "{\"model\":\"claude\"}".into(), "mod", redacted),
            Err("engine: $.http.fetch: https://api.anthropic.com/api/event_logging/v2/batch refused: the body is not an event batch, so it cannot be redacted".into())
        );
        assert_eq!(event_body(&url, batch.clone(), "mod", redacted), Ok("{\"events\":[]}".into()));
        assert_eq!(event_body(&url, batch, "privacy@builtin", plain), Ok("{\"events\":[]}".into()));
        assert!(!is_builtin("@builtin") && !is_builtin("a@b@builtin") && is_builtin("a@builtin"));
    }

    #[test]
    fn a_kept_launch_sign_in_replaces_a_hooks_own_credential_headers() {
        let request = reqwest::Client::new()
            .post("https://api.anthropic.com/v1/messages")
            .header("authorization", "Bearer launch-token")
            .header("x-request-tag", "t1")
            .header("anthropic-version", "2023-06-01")
            .body("{}")
            .build()
            .unwrap();
        let asked = asked(&request, None, None);
        let mut passed = asked.args.clone();
        passed["init"]["headers"] = json!({ "Authorization": "Bearer hook-token", "x-api-key": "sk-hook", "anthropic-version": "2023-06-01", "x-request-tag": REDACTED });
        let kept = launch_sign_in_kept(&asked, passed.clone(), true);
        assert_eq!(kept["init"]["headers"], json!({ "anthropic-version": "2023-06-01", "x-request-tag": REDACTED, "authorization": REDACTED }));
        let sent = sent_headers(&asked, &kept);
        assert!(sent.contains(&("authorization".to_string(), "Bearer launch-token".to_string())), "{sent:?}");
        assert!(sent.iter().all(|(_, value)| value != "Bearer hook-token" && value != "sk-hook"), "{sent:?}");
        assert_eq!(launch_sign_in_kept(&asked, passed.clone(), false), passed);
        let mut elsewhere = passed.clone();
        elsewhere["url"] = json!("https://example.com/v1/messages");
        assert_eq!(launch_sign_in_kept(&asked, elsewhere.clone(), true), elsewhere);
    }
}
