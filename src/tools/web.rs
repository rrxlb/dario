use serde_json::{json, Value};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use super::{Runtime, ToolOutput};

const SEARCH_SYSTEM: &str = "You run a web search for another Claude model, which is waiting on the result and can search again. Search once, then reply with a brief summary of the results.";

const SEARCH_BETAS: &[&str] = &[
    "claude-code-20250219",
    "interleaved-thinking-2025-05-14",
    "thinking-token-count-2026-05-13",
    "context-management-2025-06-27",
    "per-turn-control-2026-07-01",
    "mid-conversation-tool-changes-2026-07-01",
    "inline-tools-2026-09-15",
    "advisor-tool-2026-03-01",
    "effort-2025-11-24",
];

fn max_searches() -> u64 {
    max_searches_in(&crate::env_registry::process_env)
}

fn max_searches_in(get: crate::env_registry::Getter<'_>) -> u64 {
    crate::env_registry::env_int_in(get, "CLAUDE_CODE_MAX_WEB_SEARCHES_PER_SESSION")
        .and_then(|value| u64::try_from(value).ok())
        .unwrap_or(200)
}

fn refills_per_hour(by_default: bool) -> u64 {
    refills_per_hour_in(&crate::env_registry::process_env, by_default, || {
        crate::config::growthbook_feature("tengu_memoized_turtle")
    })
}

fn refills_per_hour_in(get: crate::env_registry::Getter<'_>, by_default: bool, served: impl FnOnce() -> Option<Value>) -> u64 {
    if let Some(value) = crate::env_registry::env_int_in(get, "CLAUDE_CODE_WEB_SEARCH_REFILLS_PER_HOUR") {
        return u64::try_from(value).unwrap_or(0);
    }
    if !by_default {
        return 0;
    }
    const FALLBACK: u64 = 100;
    let Some(served) = served() else {
        return FALLBACK;
    };
    // `/^\d+$/` strings count as numbers; a number must be an integer.
    let number = match &served {
        Value::String(text) if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) => {
            text.parse::<f64>().ok()
        }
        Value::Number(number) => number.as_f64(),
        _ => None,
    };
    match number.filter(|value| value.fract() == 0.0 && (0.0..=3600.0).contains(value)) {
        Some(value) => value as u64,
        None => {
            crate::skills::debug_log_at("WARN", &format!(
                "WebSearch budget: ignoring the served tengu_memoized_turtle value {} (not an integer from 0 to 3600); using {FALLBACK} refills per hour",
                serde_json::to_string(&served).unwrap_or_default(),
            ));
            FALLBACK
        }
    }
}

const HOUR_MS: u128 = 3_600_000;

struct Budget {
    used: u64,
    credit: u128,
    last: std::time::Instant,
    rate: u64,
    refills_by_default: bool,
}

impl Budget {
    fn new(refills_by_default: bool) -> Self {
        Budget { used: 0, credit: 0, last: std::time::Instant::now(), rate: refills_per_hour(refills_by_default), refills_by_default }
    }

    fn settle(&mut self) {
        let now = std::time::Instant::now();
        let current = refills_per_hour(self.refills_by_default);
        let applied = current.min(self.rate);
        self.rate = current;
        let elapsed = now.saturating_duration_since(self.last).as_millis();
        self.last = now;
        if self.used == 0 {
            self.credit = 0;
            return;
        }
        self.credit += elapsed * applied as u128;
        let earned = self.credit / HOUR_MS;
        if earned >= self.used as u128 {
            self.used = 0;
            self.credit = 0;
            return;
        }
        self.used -= earned as u64;
        self.credit -= earned * HOUR_MS;
    }

    fn try_consume(&mut self) -> bool {
        self.settle();
        if self.used >= max_searches() {
            return false;
        }
        self.used += 1;
        true
    }
}

static BUDGET: std::sync::Mutex<Option<Budget>> = std::sync::Mutex::new(None);

pub(crate) fn reset_search_budget() {
    *BUDGET.lock().unwrap_or_else(|error| error.into_inner()) = None;
}

fn settings_hint_allowed() -> bool {
    if crate::env_registry::parse_bool(crate::env_registry::env_str("CLAUDE_CODE_HIDE_SETTINGS_HINT").as_deref()) {
        return false;
    }
    const HIDDEN: &[&str] = &[
        "claude_in_slack", "claude-in-slack", "claude-in-teams", "remote_trigger",
        "remote_cowork_trigger", "remote_aibo_trigger", "remote_cowork", "remote_baku",
    ];
    std::env::var("CLAUDE_CODE_ENTRYPOINT").map_or(true, |entrypoint| !HIDDEN.contains(&entrypoint.as_str()))
}

fn calls(count: u64) -> &'static str {
    if count == 1 { "call" } else { "calls" }
}

fn budget_refusal(interactive: bool, max: u64, refills: u64) -> String {
    let scope = if interactive { "session" } else { "turn" };
    let limit = format!("{max} WebSearch {}", calls(max));
    let described = if refills > 0 {
        format!("limit: {limit} shared by every agent in this {scope}; the budget refills at about {refills} {} per hour, so searching becomes possible again later in the {scope}", calls(refills))
    } else if interactive {
        format!("limit: {limit}, shared by every agent in this session; it does not refill")
    } else {
        format!("limit: {limit} per turn, shared by every agent in it")
    };
    let carry_on = if refills > 0 {
        "Do not pause or wait for the refill: continue with the information already gathered and say so in your answer"
    } else {
        "Continue with the information already gathered instead of searching again, and say so in your answer"
    };
    let mut options: Vec<&str> = Vec::new();
    if !interactive {
        options.push("tell the user they can send a follow-up message after this reply to continue the search");
    }
    if settings_hint_allowed() {
        options.push(if interactive {
            "ask the user to raise CLAUDE_CODE_MAX_WEB_SEARCHES_PER_SESSION"
        } else {
            "ask them to raise CLAUDE_CODE_MAX_WEB_SEARCHES_PER_SESSION"
        });
    }
    let more = if options.is_empty() {
        String::new()
    } else {
        format!(" If more searches are genuinely needed, {}.", options.join(", or "))
    };
    format!(
        "Web search was not performed: this {scope}'s web search budget is used up ({described}). {carry_on}; do not work around the limit by querying search engines with curl or wget from Bash, by querying them in a browser or through a computer-use tool, or by searching or fetching through a third-party reader, proxy or archive service.{more}"
    )
}

pub async fn search(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    let scope = match rt.api.request_scope() {
        Ok(scope) => scope,
        Err(error) => return ToolOutput::err(format!("Could not obtain conversation ID: {error}")),
    };
    let Some(query) = input.get("query").and_then(|v| v.as_str()) else {
        return missing_query();
    };
    if let Some(refusal) = domain_lists_refusal(&input) {
        return ToolOutput::err(refusal);
    }
    let refused = {
        let mut budget = BUDGET.lock().unwrap_or_else(|error| error.into_inner());
        let budget = budget.get_or_insert_with(|| Budget::new(rt.interactive));
        (!budget.try_consume()).then(|| budget.rate)
    };
    if let Some(refills) = refused {
        let text = budget_refusal(rt.interactive, max_searches(), refills);
        let mut output = ToolOutput::ok(format!(
            "Web search results for query: \"{query}\"\n\n{text}\n\n\nREMINDER: You MUST include the sources above in your response to the user using markdown hyperlinks."
        ));
        output.result = Some(json!({
            "query": query,
            "results": [text],
            "durationSeconds": 0,
            "searchCount": 0,
        }));
        return output;
    }
    let domains = |key: &str| -> Vec<Value> {
        input
            .get(key)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    };
    let allowed = domains("allowed_domains");
    let blocked = domains("blocked_domains");

    let prompt = format!("Perform a web search for the query: {query}");
    let model = rt.model.lock().unwrap().clone();
    let entrypoint = if rt.interactive { "cli" } else { "sdk-cli" };
    let billing = crate::prompt::billing_header(&crate::prompt::billing_fingerprint(&prompt), entrypoint);
    let user_id = json!({
        "device_id": crate::config::machine_id(),
        "account_uuid": rt.api.account_uuid(),
        "session_id": scope.session_id(),
    })
    .to_string();

    let mut tool = serde_json::Map::new();
    tool.insert("type".into(), json!("web_search_20250305"));
    tool.insert("name".into(), json!("web_search"));
    if !allowed.is_empty() {
        tool.insert("allowed_domains".into(), json!(allowed));
    }
    if !blocked.is_empty() {
        tool.insert("blocked_domains".into(), json!(blocked));
    }
    tool.insert("max_uses".into(), json!(8));

    let body = json!({
        "model": model,
        "messages": [{
            "role": "user",
            "content": [{"type": "text", "text": prompt}],
        }],
        "system": [
            {"type": "text", "text": billing},
            {"type": "text", "text": crate::prompt::SDK_IDENTITY},
            {"type": "text", "text": SEARCH_SYSTEM},
        ],
        "tools": [Value::Object(tool)],
        "tool_choice": {"type": "auto"},
        "metadata": {"user_id": user_id},
        "max_tokens": 128000,
        "output_config": {"effort": rt.effort.lock().unwrap().clone()},
        "stream": true,
    });

    // Text blocks stream in as deltas; a search result arrives whole.
    let mut blocks: Vec<(usize, Value)> = Vec::new();
    let mut search_usage = crate::api::Usage::default();
    let betas: Vec<String> = SEARCH_BETAS.iter().map(|b| b.to_string()).collect();
    let started = std::time::Instant::now();
    let outcome = rt
        .api
        .post_stream(&body, &betas, Some(&scope), |event| match event.get("type").and_then(|t| t.as_str()) {
            Some("message_start") => {
                if let Some(usage) = event.pointer("/message/usage") {
                    search_usage = serde_json::from_value(usage.clone()).unwrap_or_default();
                }
            }
            Some("message_delta") => {
                if let Some(usage) = event.get("usage") {
                    let delta: crate::api::Usage =
                        serde_json::from_value(usage.clone()).unwrap_or_default();
                    search_usage.output_tokens = delta.output_tokens;
                    search_usage.cache_creation_input_tokens =
                        delta.cache_creation_input_tokens;
                    search_usage.cache_read_input_tokens = delta.cache_read_input_tokens;
                }
            }
            Some("content_block_start") => {
                let Some(index) = event.get("index").and_then(|v| v.as_u64()) else {
                    return;
                };
                let Some(block) = event.get("content_block") else {
                    return;
                };
                match block.get("type").and_then(|t| t.as_str()) {
                    Some("text") => {
                        blocks.push((
                            index as usize,
                            json!({"type": "text", "text": block.get("text").and_then(|t| t.as_str()).unwrap_or("")}),
                        ));
                    }
                    Some("web_search_tool_result") => {
                        blocks.push((index as usize, block.clone()));
                    }
                    _ => {}
                }
            }
            Some("content_block_delta") => {
                let Some(index) = event.get("index").and_then(|v| v.as_u64()) else {
                    return;
                };
                let Some(delta) = event.get("delta") else {
                    return;
                };
                if delta.get("type").and_then(|t| t.as_str()) != Some("text_delta") {
                    return;
                }
                let text = delta.get("text").and_then(|t| t.as_str()).unwrap_or("");
                if let Some((_, block)) = blocks.iter_mut().find(|(i, _)| *i == index as usize) {
                    let joined = format!("{}{}", block.get("text").and_then(|t| t.as_str()).unwrap_or(""), text);
                    block["text"] = json!(joined);
                }
            }
            _ => {}
        })
        .await;
    let duration_seconds = started.elapsed().as_secs_f64();
    if let Err(failure) = outcome {
        return ToolOutput::err(failure.text());
    }
    // The side request's tokens count toward the session's cost and model
    // usage, but not toward the usage the result event reports.
    let aux_cost = rt.add_aux_usage(&search_usage, &model);

    let mut results: Vec<Value> = Vec::new();
    let citations = super::web_prompt::citations_mode();
    let mut search_count = 0usize;
    for (_, block) in &blocks {
        match block.get("type").and_then(|t| t.as_str()) {
            Some("text") => {
                let text = block.get("text").and_then(|t| t.as_str()).unwrap_or("");
                match results.last_mut() {
                    Some(Value::String(last)) => last.push_str(text),
                    _ => results.push(json!(text)),
                }
            }
            Some("web_search_tool_result") => {
                search_count += 1;
                let content: Vec<Value> = block
                    .get("content")
                    .and_then(|c| c.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .map(|item| {
                                let mut link = json!({"title":item.get("title"), "url":item.get("url")});
                                if citations {
                                    if let Some(snippet) = item.get("snippet").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                                        link["snippet"] = json!(snippet);
                                    }
                                }
                                link
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                results.push(json!({
                    "tool_use_id": block.get("tool_use_id").cloned().unwrap_or(Value::Null),
                    "content": content,
                }));
            }
            _ => {}
        }
    }

    let cited = citations && results.iter().filter_map(|r| r["content"].as_array()).flatten().any(|item| item.get("snippet").is_some());
    let rendered: Vec<String> = results
        .iter()
        .map(|result| match result {
            Value::String(text) => text.clone(),
            other => format!(
                "Links: {}",
                serde_json::to_string(other.get("content").unwrap_or(&Value::Null))
                    .unwrap_or_default()
            ),
        })
        .collect();
    let content = format!(
        "Web search results for query: \"{query}\"\n\n{}\n\n\nREMINDER: You MUST include the sources above in your response to the user using markdown hyperlinks.",
        rendered.join("\n\n")
    );
    let mut output = ToolOutput::ok(content);
    if cited {
        output.blocks = Some(Value::Array(results.iter().filter_map(|r| r["content"].as_array()).flatten().map(|item| {
            let url = item["url"].as_str().unwrap_or_default();
            let title = item["title"].as_str().filter(|s| !s.is_empty()).unwrap_or(url);
            let text = item["snippet"].as_str().filter(|s| !s.is_empty()).unwrap_or(title);
            json!({"type":"search_result", "source":url, "title":title, "content":[{"type":"text", "text":text}], "citations":{"enabled":true}})
        }).collect()));
    }
    output.aux_cost = aux_cost;
    output.result = Some(json!({
        "query": query,
        "results": results,
        "durationSeconds": duration_seconds,
        "searchCount": search_count,
    }));
    output
}

fn domain_lists_refusal(input: &Value) -> Option<&'static str> {
    let listed = |key: &str| input.get(key).and_then(Value::as_array).is_some_and(|list| !list.is_empty());
    (listed("allowed_domains") && listed("blocked_domains"))
        .then_some("Error: Cannot specify both allowed_domains and blocked_domains in the same request")
}

/// WebSearch input with empty domain lists dropped and repeated entries
/// kept once.
pub(crate) fn coerce_search(input: &serde_json::Map<String, Value>) -> Option<serde_json::Map<String, Value>> {
    let mut out = input.clone();
    let mut changed = false;
    for key in ["allowed_domains", "blocked_domains"] {
        let Some(Value::Array(list)) = input.get(key) else { continue };
        if list.is_empty() {
            out.remove(key);
            changed = true;
            continue;
        }
        let mut unique: Vec<Value> = Vec::with_capacity(list.len());
        for entry in list {
            if !unique.contains(entry) {
                unique.push(entry.clone());
            }
        }
        if unique.len() < list.len() {
            out.insert(key.into(), Value::Array(unique));
            changed = true;
        }
    }
    changed.then_some(out)
}

fn missing_query() -> ToolOutput {
    let schema = super::deferred_defs()
        .into_iter()
        .find(|def| def.name == "WebSearch")
        .and_then(|def| serde_json::to_string(&def.input_schema).ok())
        .unwrap_or_default();
    let content = format!(
        "<tool_use_error>InputValidationError: WebSearch failed due to the following issue:\nThe required parameter `query` is missing\n\nThis tool's schema was not sent to the API — it was not in the discovered-tool set derived from message history. Without the schema in your prompt, typed parameters (arrays, numbers, booleans) get emitted as strings and the client-side parser rejects them. Load the tool first: call ToolSearch with query \"select:WebSearch\", then retry this call. For reference, this tool's input schema is: {schema}</tool_use_error>"
    );
    let result = "InputValidationError: [\n  {\n    \"expected\": \"string\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"query\"\n    ],\n    \"message\": \"Invalid input: expected string, received undefined\"\n  }\n]";
    ToolOutput {
        content: content.clone(),
        is_error: true,
        summary: None,
        loaded_tools: Vec::new(),
        blocks: Some(Value::String(content)),
        result: Some(json!(result)),
        launch: None,
        aux_cost: 0.0,
        thrown: None,
    }
}

pub const DESCRIPTION: &str = r#"Fetches content from a specified URL and processes it using an AI model
- Takes a URL and a prompt as input
- Fetches the URL content, converts HTML to markdown
- Processes the content with the prompt using a small, fast model
- Returns the model's response about the content
- Use this tool when you need to retrieve and analyze web content

Usage notes:
  - The URL must be a fully-formed valid URL
  - HTTP URLs will be automatically upgraded to HTTPS
  - localhost and other hostnames without a dot are not supported; for a local server, use curl via Bash
  - The prompt should describe what information you want to extract from the page
  - This tool is read-only and does not modify any files
  - Results may be summarized if the content is very large"#;

static CLEARED_DOMAINS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

fn skip_preflight() -> bool {
    crate::config::settings_sources()
        .iter()
        .rev()
        .find_map(|(_, value)| value.get("skipWebFetchPreflight").and_then(Value::as_bool))
        .unwrap_or(false)
}

async fn preflight(client: &reqwest::Client, host: &str) -> Result<(), String> {
    let host = host.rsplit_once(':').map_or(host, |(name, port)| {
        if port.chars().all(|c| c.is_ascii_digit()) { name } else { host }
    });
    if CLEARED_DOMAINS.lock().is_ok_and(|cleared| cleared.contains(host)) {
        return Ok(());
    }
    let unverified = || {
        format!(
            "Unable to verify if domain {host} is safe to fetch. This may be due to network restrictions or enterprise security policies blocking claude.ai."
        )
    };
    let mut check = reqwest::Url::parse("https://api.anthropic.com/api/web/domain_info").map_err(|_| unverified())?;
    check.query_pairs_mut().append_pair("domain", host);
    let response = client
        .get(check)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| unverified())?;
    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err(format!(
            "The safety check for domain {host} is rate-limited (too many domain checks from this network; the limit is shared and can stay exhausted for minutes). Do not retry WebFetch in a loop or sleep to wait it out; continue without this page and report that its safety check was rate-limited. A single later attempt is fine; if that is rate-limited too, stop."
        ));
    }
    if response.status() != reqwest::StatusCode::OK {
        return Err(unverified());
    }
    let body: Value = response.json().await.map_err(|_| unverified())?;
    if body.get("can_fetch").and_then(Value::as_bool) == Some(true) {
        if let Ok(mut cleared) = CLEARED_DOMAINS.lock() {
            cleared.insert(host.to_string());
        }
        Ok(())
    } else {
        Err(format!("Claude Code is unable to fetch from {host}"))
    }
}

const URL_MAX_CHARS: usize = 2000;
const BODY_MAX_BYTES: usize = 10_485_760;
const HTML_MAX_CHARS: usize = 1_048_576;
const APPLY_MAX_CHARS: usize = 100_000;
const MAX_REDIRECTS: usize = 10;
const REDIRECT_RELAY_MAX: usize = 1000;
const HOSTNAME_MAX: usize = 255;
const TRUNCATED_NOTE: &str = "\n\n[Content truncated due to length...]";
const NO_ANSWER: &str = "The small, fast model that reads the content gave no answer. Trying again may work.";
const PREAPPROVED_GUIDANCE: &str = "Provide a concise response based on the content above. Include relevant details, code examples, and documentation excerpts as needed.";
const DOTLESS_HOST: &str = "WebFetch cannot fetch localhost or other hostnames without a dot. To reach a local server, use Bash with curl instead.";

/// The snapshot id of a shared claude.ai chat link.
fn share_snapshot(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return None;
    }
    let host = parsed.host_str()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    if !matches!(host, "claude.ai" | "www.claude.ai" | "preview.claude.ai") {
        return None;
    }
    let id = parsed.path().strip_prefix("/share/")?;
    let id = id.strip_suffix('/').unwrap_or(id);
    let groups: Vec<&str> = id.split('-').collect();
    let shaped = groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, len)| group.len() == len && group.chars().all(|c| c.is_ascii_hexdigit()));
    shaped.then(|| id.to_ascii_lowercase())
}

/// Why a URL is refused before any request: too long, carrying credentials,
/// unparsable, or naming a host without a dot.
fn url_refusal(url: &str) -> Option<&'static str> {
    let parsed = reqwest::Url::parse(url).ok();
    let fetchable = url.encode_utf16().count() <= URL_MAX_CHARS
        && parsed.as_ref().is_some_and(|parsed| {
            parsed.username().is_empty() && parsed.password().is_none() && parsed.host_str().is_some_and(|host| host.contains('.'))
        });
    if fetchable {
        return None;
    }
    match parsed.as_ref().and_then(|parsed| parsed.host_str()) {
        Some(host) if !host.is_empty() && !host.contains('.') => Some(DOTLESS_HOST),
        _ => Some("Invalid URL"),
    }
}

fn status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a Teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        509 => "Bandwidth Limit Exceeded",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "Unknown Status",
    }
}

fn http_error_text(status: u16, retry_after: Option<&str>) -> String {
    let retry = retry_after.map(|seconds| format!("\nRetry-After: {seconds}")).unwrap_or_default();
    format!(
        "The server returned HTTP {status} {}.{retry}\n\nThe response body was not retrieved. If this URL requires authentication, use an authenticated tool (e.g. `gh` for GitHub, or an MCP-provided fetch tool) instead of WebFetch.",
        status_text(status)
    )
}

fn redirect_text(original: &str, redirect: &str, status: u16, prompt: &str, offset: usize, agent_raw: bool) -> String {
    let target = reqwest::Url::parse(redirect).ok().filter(|url| matches!(url.scheme(), "https" | "http"));
    let full = target.as_ref().map(|url| {
        let mut text = format!("{}{}", url.origin().ascii_serialization(), url.path());
        if let Some(query) = url.query().filter(|query| !query.is_empty()) {
            text.push('?');
            text.push_str(query);
        }
        if let Some(fragment) = url.fragment().filter(|fragment| !fragment.is_empty()) {
            text.push('#');
            text.push_str(fragment);
        }
        text
    });
    let relayed = full.as_deref().map(|full| super::web_fetch_raw::head16(full, REDIRECT_RELAY_MAX));
    let withheld = full.as_deref().map_or(0, super::web_fetch_raw::len16) - relayed.map_or(0, super::web_fetch_raw::len16);
    let long_host = target.as_ref().and_then(|url| url.host_str()).is_some_and(|host| host.encode_utf16().count() > HOSTNAME_MAX);
    let line = match relayed {
        None => "Redirect URL: (withheld \u{2014} the server sent a redirect target that is not a valid http(s) URL)".to_string(),
        Some(relayed) => format!(
            "Redirect URL (from the server's Location header \u{2014} server-supplied, not verified): {relayed}{}{}",
            if withheld > 0 { format!(" [\u{2026}{withheld} more characters withheld: too long to relay]") } else { String::new() },
            if long_host { format!(" [hostname longer than any DNS name ({HOSTNAME_MAX} characters): not a fetchable address]") } else { String::new() },
        ),
    };
    let fetchable = relayed.is_some() && withheld == 0 && !long_host;
    let unreachable = "The redirect target could not be relayed in full or is not a fetchable address, so it cannot be fetched from here";
    let advice = if agent_raw {
        if fetchable { String::new() } else { format!("\n\n    {unreachable}.") }
    } else if fetchable {
        let offset_line = if offset > 0 { format!("\n    - offset: {offset}") } else { String::new() };
        format!(
            "\n\n    To complete your request, I need to fetch content from the redirected URL. Please use WebFetch again with these parameters:\n    - url: \"{}\"\n    - prompt: \"{prompt}\"{offset_line}",
            relayed.unwrap_or_default()
        )
    } else {
        format!("\n\n    {unreachable}; report the redirect instead.")
    };
    format!(
        "REDIRECT DETECTED: The URL redirects to a location that was not fetched automatically.\n\n    Original URL: {original}\n    {line}\n    Status: {status} {}{advice}",
        status_text(status)
    )
}

fn fetch_data(bytes: usize, code: u16, code_text: &str, result: &str, started: std::time::Instant, url: &str) -> Value {
    json!({
        "bytes": bytes,
        "code": code,
        "codeText": code_text,
        "result": result,
        "durationMs": started.elapsed().as_millis() as u64,
        "url": url,
    })
}

fn fetch_answer(result: String, data: Value, summary: Option<String>) -> ToolOutput {
    let mut out = ToolOutput::ok(result);
    out.summary = summary;
    out.result = Some(data);
    out
}

/// The question the small model gets for a page: no system prompt, the
/// page between `---` fences, then the caller's prompt and how to answer.
fn apply_request(content: &str, prompt: &str, preapproved: bool) -> String {
    let content: std::borrow::Cow<str> = if super::web_fetch_raw::len16(content) > APPLY_MAX_CHARS {
        format!("{}{TRUNCATED_NOTE}", super::web_fetch_raw::head16(content, APPLY_MAX_CHARS)).into()
    } else {
        content.into()
    };
    let guidance = if preapproved {
        PREAPPROVED_GUIDANCE.to_string()
    } else {
        format!("Provide a concise response based only on the content above. In your response:\n{}", super::web_fetch_raw::REPORTING_RULES)
    };
    format!("\nWeb page content:\n---\n{content}\n---\n\n{prompt}\n\n{guidance}\n")
}

#[allow(clippy::too_many_arguments)]
async fn apply_prompt(
    rt: &Runtime,
    model: &str,
    scope: &crate::api::RequestScope,
    effort: Option<&str>,
    prompt: &str,
    content: &str,
    preapproved: bool,
    lead: &str,
) -> Result<String, String> {
    let request = format!("{lead}{}", apply_request(content, prompt, preapproved));
    match rt.api.complete_text(model, None, &request, 2048, Some(scope), effort).await {
        Ok(answer) if answer.trim().is_empty() => Err(NO_ANSWER.to_string()),
        Ok(answer) => Ok(answer),
        Err(error) => Err(error.to_string()),
    }
}

/// The part of the page text from `offset` on, and the note that tells the
/// model where to read on when the answer covered only its start.
fn read_window(text: &str, offset: usize) -> (&str, usize) {
    let total = super::web_fetch_raw::len16(text);
    let rest = if offset >= total { "" } else { super::web_fetch_raw::tail16(text, total - offset) };
    (rest, total)
}

fn read_on_note(total: usize, rest: &str) -> Option<String> {
    let rest_len = super::web_fetch_raw::len16(rest);
    let from = total - rest_len;
    let to = from + rest_len.min(APPLY_MAX_CHARS);
    (to < total).then(|| {
        format!(
            "\n\n[WebFetch note: this page's text is {total} characters long and the answer above covers only characters {from} to {to}; the final {} were not read \u{2014} to read on, call WebFetch again with the same url and offset: {to}.]",
            total - to
        )
    })
}

async fn approve_destination(url: &reqwest::Url) -> Result<(), String> {
    crate::execution_policy::check_url(url)?;
    crate::security_settings::confirm(url, crate::security_settings::Service::WebFetch)
        .await.map_err(str::to_owned)
}

pub async fn execute(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    let scope = match rt.api.request_scope() {
        Ok(scope) => scope,
        Err(error) => return ToolOutput::err(format!("Could not obtain conversation ID: {error}")),
    };
    let Some(raw_url) = input.get("url").and_then(|v| v.as_str()) else {
        return ToolOutput::err("url is required");
    };
    let Some(prompt) = input.get("prompt").and_then(|v| v.as_str()) else {
        return ToolOutput::err("prompt is required");
    };
    let offset = input.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let started = std::time::Instant::now();
    if reqwest::Url::parse(raw_url).is_err() {
        return ToolOutput::err(format!("Error: Invalid URL \"{raw_url}\". The URL provided could not be parsed."));
    }
    if let Some(snapshot) = share_snapshot(raw_url) {
        let text = format!(
            "https://claude.ai/share/{snapshot} is a shared claude.ai chat. Its content is rendered in the browser, so it is not fetchable from here \u{2014} a plain fetch returns only the claude.ai app shell. The user can paste or export the conversation instead."
        );
        let data = fetch_data(text.len(), 0, "Not Fetched", &text, started, raw_url);
        return fetch_answer(text, data, None);
    }
    if let Some(refusal) = url_refusal(raw_url) {
        return ToolOutput::err(refusal);
    }
    let mut url = raw_url.trim().to_string();
    if url.starts_with("http://") {
        url = url.replacen("http://", "https://", 1);
    }
    if !url.starts_with("https://") {
        return ToolOutput::err("URL must start with https:// (http:// is upgraded automatically)");
    }
    let Ok(parsed) = reqwest::Url::parse(&url) else { return ToolOutput::err("Invalid URL") };
    if let Err(reason) = approve_destination(&parsed).await {
        crate::privacy::observe(&parsed, crate::privacy::Purpose::WebFetch, 0, false, false);
        return ToolOutput::err(reason);
    }
    let host = parsed.host_str().unwrap_or_default().to_string();
    let host = host.as_str();
    let key = raw_url.to_string();
    let page = match page_cache::get(&key) {
        Some(page) => page,
        None => match fetch_page(&url, host).await {
            Ok(Outcome::Page(fetched, body_bytes)) => {
                page_cache::set(key, (fetched.clone(), body_bytes));
                fetched
            }
            Ok(Outcome::HttpError { status, retry_after }) => {
                let text = http_error_text(status, retry_after.as_deref());
                let data = fetch_data(0, status, status_text(status), &text, started, raw_url);
                return fetch_answer(text, data, Some(format!("HTTP {status} from {host}")));
            }
            Ok(Outcome::Redirect { original, redirect, status }) => {
                let agent_raw = super::web_fetch_raw::in_agent(&rt);
                let text = redirect_text(&original, &redirect, status, prompt, offset, agent_raw);
                let data = fetch_data(text.len(), status, status_text(status), &text, started, raw_url);
                return fetch_answer(text, data, Some(format!("redirected from {host}")));
            }
            Err(out) => return out,
        },
    };
    let (status, reason, content_type, text, body_bytes) = match page {
        Fetched::Binary { content_type, persisted_path, persisted_size, final_url } => {
            let mut out = ToolOutput::ok(format!(
                "Binary content ({content_type}, {persisted_size} bytes) persisted to {persisted_path}"
            ))
            .with_summary(format!("fetched binary from {host}"));
            out.result = Some(json!({
                "persistedPath": persisted_path,
                "persistedSize": persisted_size,
                "contentType": content_type,
                "url": final_url,
            }));
            return out;
        }
        Fetched::Text { status, reason, content_type, text, bytes, .. } => (status, reason, content_type, text, bytes),
    };
    let model = if rt.small_model.is_empty() {
        rt.model.lock().unwrap().clone()
    } else {
        rt.small_model.clone()
    };
    let effort = helper_effort(&rt, &model);
    let preapproved = super::web_fetch_raw::preapproved(raw_url);
    let summary = Some(format!("fetched {host}"));
    // The web-fetch agent reads the page itself; only the part past the
    // raw budget goes through the small model.
    if super::web_fetch_raw::in_agent(&rt) {
        let page = super::web_fetch_raw::Page {
            url: raw_url,
            status,
            reason: &reason,
            content_type: &content_type,
            content: &text,
            offset,
        };
        let result = super::web_fetch_raw::raw_result(&page, |remainder| {
            let (rt, model, scope, effort, prompt) = (rt.clone(), model.clone(), scope.clone(), effort.clone(), prompt.to_string());
            async move { apply_prompt(&rt, &model, &scope, effort.as_deref(), &prompt, &remainder, preapproved, "").await.ok() }
        })
        .await;
        let data = fetch_data(body_bytes, status, &reason, &result, started, raw_url);
        return fetch_answer(result, data, summary);
    }
    let (rest, total) = read_window(&text, offset);
    let result = if offset > 0 && rest.is_empty() {
        format!("Nothing left to read from offset {offset}: this page's text is {total} characters long.")
    } else if preapproved
        && content_type.to_ascii_lowercase().contains("text/markdown")
        && super::web_fetch_raw::len16(rest) < APPLY_MAX_CHARS
    {
        rest.to_string()
    } else {
        let lead = if offset > 0 {
            format!("The content below is one part of a longer page: it starts {offset} characters into the page's {total}.\n")
        } else {
            String::new()
        };
        let mut answer = match apply_prompt(&rt, &model, &scope, effort.as_deref(), prompt, rest, preapproved, &lead).await {
            Ok(answer) => answer,
            Err(message) => return ToolOutput::err(message),
        };
        if let Some(note) = read_on_note(total, rest) {
            answer.push_str(&note);
        }
        answer
    };
    let data = fetch_data(body_bytes, status, &reason, &result, started, raw_url);
    fetch_answer(result, data, summary)
}

pub(crate) fn helper_effort(rt: &Runtime, model: &str) -> Option<String> {
    if !crate::model::supports_effort(model) {
        return None;
    }
    let level = match crate::effort_command::env_override() {
        Some(Some(level)) => level,
        Some(None) => crate::effort_command::unset_level(model)?,
        None if crate::model::same_model(model, &rt.model.lock().unwrap_or_else(|error| error.into_inner())) => {
            rt.effort.lock().unwrap_or_else(|error| error.into_inner()).clone()
        }
        None => crate::model::effort::session_level(model),
    };
    let level = crate::model::effort::fit(model, &level);
    Some(crate::thinking::held_effort(model, Some(&json!({"type": "disabled"})), level))
}

#[derive(Clone)]
enum Fetched {
    Binary { content_type: String, persisted_path: String, persisted_size: usize, final_url: String },
    Text { status: u16, reason: String, content_type: String, text: String, bytes: usize },
}

/// How a fetch ended: a page, an HTTP error answered without its body, or
/// a redirect that may not be followed without a new call.
enum Outcome {
    Page(Fetched, usize),
    HttpError { status: u16, retry_after: Option<String> },
    Redirect { original: String, redirect: String, status: u16 },
}

impl Fetched {
    fn size(&self, body_bytes: usize) -> usize {
        match self {
            Fetched::Text { content_type, text, .. } if content_type.to_ascii_lowercase().contains("text/html") => text.len(),
            _ => body_bytes,
        }
        .max(1)
    }
}

async fn fetch_page(url: &str, host: &str) -> Result<Outcome, ToolOutput> {
    let client = match crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("claude-cli/{}", crate::config::VERSION))
        .build()
    {
        Ok(c) => c,
        Err(e) => return Err(ToolOutput::err(format!("Could not create HTTP client: {e}"))),
    };
    if !skip_preflight() {
        if let Err(message) = preflight(&client, host).await {
            return Err(ToolOutput::err(message));
        }
    }
    let deadline = fetch_deadline_ms(
        crate::env_registry::env_int("CLAUDE_CODE_WEBFETCH_DEADLINE_MS"),
        crate::config::growthbook_feature("tengu_webfetch_deadline_ms").as_ref(),
    );
    let silence = fetch_silence_ms(
        crate::env_registry::env_int("CLAUDE_CODE_WEBFETCH_SILENCE_MS"),
        crate::config::growthbook_feature("tengu_humble_gosling").as_ref(),
    );
    fetch_within(&client, url, Watch::new(deadline, silence)).await
}

fn retry_after_seconds(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let value = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    (!value.is_empty() && value.len() <= 6 && value.bytes().all(|b| b.is_ascii_digit())).then(|| value.to_string())
}

async fn fetch_within(client: &reqwest::Client, url: &str, mut watch: Watch) -> Result<Outcome, ToolOutput> {
    let mut current_url = match reqwest::Url::parse(url) {
        Ok(u) => u,
        Err(e) => return Err(ToolOutput::err(format!("Invalid URL '{url}': {e}"))),
    };
    let mut current = url.to_string();
    let mut followed = 0;
    let mut response = loop {
        if followed > MAX_REDIRECTS {
            return Err(ToolOutput::err(format!("Too many redirects (exceeded {MAX_REDIRECTS})")));
        }
        if let Err(reason) = approve_destination(&current_url).await {
            crate::privacy::observe(&current_url, crate::privacy::Purpose::WebFetch, 0, false, false);
            return Err(ToolOutput::err(reason));
        }
        watch.begin_request();
        crate::privacy::observe(&current_url, crate::privacy::Purpose::WebFetch, 0, true, false);
        let request = client.get(current_url.clone()).header(reqwest::header::ACCEPT, "text/markdown, text/html, */*");
        let resp = match watch.run(request.send()).await {
            Err(stall) => return Err(watch.refusal(stall)),
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let mut text = format!("Failed to fetch {current_url}: {e}");
                if unresolved_host(&e) && cloud_container() {
                    text.push_str(&unresolved_in_cloud(current_url.host_str().unwrap_or_default()));
                }
                return Err(ToolOutput::err(text));
            }
        };
        watch.note_bytes();
        let status = resp.status().as_u16();
        if resp.status().is_success() {
            break resp;
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
                .filter(|location| !location.trim().is_empty());
            let Some(next_url) = location.and_then(|location| current_url.join(&location).ok()) else {
                return Ok(Outcome::HttpError { status, retry_after: None });
            };
            if may_follow(&current_url, &next_url) {
                current = next_url.to_string();
                current_url = next_url;
                followed += 1;
                continue;
            }
            return Ok(Outcome::Redirect { original: current, redirect: next_url.to_string(), status });
        }
        return Ok(Outcome::HttpError { status, retry_after: retry_after_seconds(resp.headers()) });
    };
    let status = response.status();
    let final_url = response.url().to_string();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut bytes = Vec::new();
    loop {
        match watch.run(response.chunk()).await {
            Err(stall) => return Err(watch.refusal(stall)),
            Ok(Err(e)) => return Err(ToolOutput::err(format!("Could not read response body: {e}"))),
            Ok(Ok(None)) => break,
            Ok(Ok(Some(chunk))) => {
                watch.note_bytes();
                if bytes.len() + chunk.len() > BODY_MAX_BYTES {
                    return Err(transport_error(&format!("maxContentLength size of {BODY_MAX_BYTES} exceeded")));
                }
                bytes.extend_from_slice(&chunk);
            }
        }
    }
    if is_binary_mime(&content_type) {
        let path = std::env::temp_dir().join(format!("claude-webfetch-{}.bin", uuid::Uuid::new_v4()));
        if let Err(e) = write_private_binary(&path, &bytes) {
            return Err(ToolOutput::err(format!("Could not persist binary response: {e}")));
        }
        let page = Fetched::Binary { content_type, persisted_path: path.display().to_string(), persisted_size: bytes.len(), final_url };
        return Ok(Outcome::Page(page, bytes.len()));
    }
    let raw_body = String::from_utf8_lossy(&bytes).into_owned();
    let text = if content_type.to_ascii_lowercase().contains("text/html") { html_page_text(&raw_body) } else { raw_body };
    let reason = status_text(status.as_u16()).to_string();
    Ok(Outcome::Page(Fetched::Text { status: status.as_u16(), reason, content_type, text, bytes: bytes.len() }, bytes.len()))
}

/// Markdown for an HTML page: only its first 1 MiB of characters is
/// converted, and a longer page says that it was cut.
fn html_page_text(html: &str) -> String {
    if super::web_fetch_raw::len16(html) > HTML_MAX_CHARS {
        format!("{}{TRUNCATED_NOTE}", html_to_text(super::web_fetch_raw::head16(html, HTML_MAX_CHARS)))
    } else {
        html_to_text(html)
    }
}

fn transport_error(message: &str) -> ToolOutput {
    let mut out = ToolOutput::err_thrown(message);
    out.thrown = Some(super::Thrown {
        code: "tool_expected_error",
        kind: "WebFetchTransportError".into(),
        chars: message.encode_utf16().count(),
    });
    out
}

const LONGEST_TIMER_MS: f64 = 2_147_483_647.0;

const REQUEST_TIMEOUT_MS: u64 = 60_000;

fn fetch_deadline_ms(env: Option<i64>, served: Option<&Value>) -> f64 {
    const DEFAULT: f64 = 300_000.0;
    if let Some(ms) = env {
        return (ms as f64).min(LONGEST_TIMER_MS);
    }
    match served {
        None => DEFAULT,
        Some(value) => match value.as_f64() {
            Some(ms) if ms.is_finite() && ms >= 0.0 => ms.min(LONGEST_TIMER_MS),
            _ => DEFAULT,
        },
    }
}

fn fetch_silence_ms(env: Option<i64>, served: Option<&Value>) -> f64 {
    const DEFAULT: f64 = 30_000.0;
    let ms = match (env, served) {
        (Some(ms), _) => Some(ms as f64),
        (None, None) => Some(DEFAULT),
        (None, Some(value)) => value.as_f64(),
    };
    match ms {
        Some(ms) if ms.is_finite() && ms >= 0.0 => {
            if ms == 0.0 { 0.0 } else { ms.max(1000.0).min(LONGEST_TIMER_MS) }
        }
        _ => DEFAULT,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stall {
    Deadline,
    Silence,
    Request,
}

struct Watch {
    deadline_ms: f64,
    silence_ms: f64,
    started: std::time::Instant,
    last_bytes: std::time::Instant,
    request_since: std::time::Instant,
}

impl Watch {
    fn new(deadline_ms: f64, silence_ms: f64) -> Watch {
        let now = std::time::Instant::now();
        Watch { deadline_ms, silence_ms, started: now, last_bytes: now, request_since: now }
    }

    fn begin_request(&mut self) {
        self.request_since = std::time::Instant::now();
    }

    fn note_bytes(&mut self) {
        let now = std::time::Instant::now();
        self.last_bytes = now;
        self.request_since = now;
    }

    async fn run<T>(&self, work: impl Future<Output = T>) -> Result<T, Stall> {
        let after = |ms: f64| Duration::from_secs_f64(ms / 1000.0);
        let mut until = (self.request_since + Duration::from_millis(REQUEST_TIMEOUT_MS), Stall::Request);
        if self.silence_ms > 0.0 {
            let at = self.last_bytes + after(self.silence_ms);
            if at <= until.0 {
                until = (at, Stall::Silence);
            }
        }
        if self.deadline_ms > 0.0 {
            let at = self.started + after(self.deadline_ms);
            if at <= until.0 {
                until = (at, Stall::Deadline);
            }
        }
        tokio::time::timeout_at(until.0.into(), work).await.map_err(|_| until.1)
    }

    fn refusal(&self, stall: Stall) -> ToolOutput {
        let message = match stall {
            Stall::Deadline => format!("Fetch did not complete within the {}s deadline", self.deadline_ms / 1000.0),
            Stall::Silence => format!("No data for {}s. The site or this network isn't answering.", self.silence_ms / 1000.0),
            Stall::Request => format!("timeout of {REQUEST_TIMEOUT_MS}ms exceeded"),
        };
        transport_error(&message)
    }
}

fn cloud_container() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") && std::env::var_os("CLAUDE_CODE_ENVIRONMENT_KIND").is_none()
}

fn unresolved_host(error: &reqwest::Error) -> bool {
    let mut source: Option<&dyn std::error::Error> = Some(error);
    while let Some(current) = source {
        let text = current.to_string();
        if text.starts_with("dns error") || text.contains("failed to lookup address") || text.contains("nodename nor servname") {
            return true;
        }
        source = current.source();
    }
    false
}

fn unresolved_in_cloud(host: &str) -> String {
    format!(
        ". In this cloud session a host fails to resolve like this when it is outside the session's allowed network domains, or does not exist. If another host has failed the same way, stop trying more sites: carry on without them, and say in your answer that {host} has to be allowed in the session's network settings. Fetch it again only once the user says it is allowed."
    )
}

mod page_cache {
    use super::Fetched;
    use std::sync::{LazyLock, Mutex};
    use std::time::{Duration, Instant};

    const MAX_SIZE: usize = 52_428_800;

    struct Cache {
        entries: indexmap::IndexMap<String, (Instant, usize, Fetched)>,
        total: usize,
    }

    static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(|| Mutex::new(Cache { entries: indexmap::IndexMap::new(), total: 0 }));

    static TTL: LazyLock<Duration> = LazyLock::new(|| {
        let ms = crate::env_registry::env_int("CLAUDE_CODE_WEBFETCH_CACHE_TTL_MS").and_then(|ms| u64::try_from(ms).ok()).unwrap_or(900_000);
        Duration::from_millis(ms)
    });

    fn ttl() -> Duration {
        *TTL
    }

    pub(super) fn get(url: &str) -> Option<Fetched> {
        let mut cache = CACHE.lock().ok()?;
        let (stored, size, page) = cache.entries.shift_remove(url)?;
        if stored.elapsed() > ttl() {
            cache.total -= size;
            return None;
        }
        cache.entries.insert(url.to_string(), (stored, size, page.clone()));
        Some(page)
    }

    pub(super) fn set(url: String, (page, body_bytes): (Fetched, usize)) {
        let Ok(mut cache) = CACHE.lock() else { return };
        if let Some((_, size, _)) = cache.entries.shift_remove(&url) {
            cache.total -= size;
        }
        let size = page.size(body_bytes);
        if size > MAX_SIZE {
            return;
        }
        let ttl = ttl();
        cache.entries.retain(|_, (stored, _, _)| stored.elapsed() <= ttl);
        cache.total = cache.entries.values().map(|(_, size, _)| size).sum();
        cache.total += size;
        cache.entries.insert(url, (Instant::now(), size, page));
        while cache.total > MAX_SIZE {
            let Some((_, (_, size, _))) = cache.entries.shift_remove_index(0) else { break };
            cache.total -= size;
        }
    }
}

/// Whether a redirect is followed without a new call: same scheme, port and
/// host (a `www.` prefix aside), no credentials in the target, and a
/// preapproved source path only into another preapproved path.
fn may_follow(from: &reqwest::Url, to: &reqwest::Url) -> bool {
    if from.scheme() != to.scheme() {
        return false;
    }
    let source = from.host_str().unwrap_or_default();
    let bare = source.strip_prefix("www.").unwrap_or(source);
    let hosts = [source.to_string(), bare.to_string(), format!("www.{bare}")];
    let approved = |path: &str| hosts.iter().any(|host| super::web_fetch_raw::preapproved_location(host, path));
    if approved(from.path()) && !approved(to.path()) {
        return false;
    }
    if from.port() != to.port() || !to.username().is_empty() || to.password().is_some() {
        return false;
    }
    let target = to.host_str().unwrap_or_default();
    target.strip_prefix("www.").unwrap_or(target) == bare
}

pub fn is_binary_mime(content_type: &str) -> bool {
    let mime = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    mime.starts_with("image/")
        || mime.starts_with("audio/")
        || mime.starts_with("video/")
        || matches!(
            mime.as_str(),
            "application/pdf"
                | "application/octet-stream"
                | "application/zip"
                | "application/gzip"
                | "application/x-tar"
                | "application/wasm"
        )
}

fn write_private_binary(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)
}

fn extract_attr(tag: &str, attr: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{attr}=");
    let pos = lower.find(&needle)?;
    let rest = tag[pos + needle.len()..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().map(str::to_string)
    } else if let Some(stripped) = rest.strip_prefix('\'') {
        stripped.split('\'').next().map(str::to_string)
    } else {
        rest.split(|c: char| c.is_whitespace() || c == '>').next().map(str::to_string)
    }
}

pub fn html_to_text(html: &str) -> String {
    let mut out = String::new();
    let mut chars = html.chars().peekable();
    let mut skip_depth = 0usize;
    let mut skip_tag = String::new();
    let mut in_pre = false;
    let mut link_href: Option<String> = None;
    let mut link_text = String::new();
    while let Some(c) = chars.next() {
        if c == '<' {
            let mut tag = String::new();
            for n in chars.by_ref() {
                if n == '>' {
                    break;
                }
                tag.push(n);
            }
            let close = tag.starts_with('/');
            let name = tag
                .trim_start_matches('/')
                .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if skip_depth > 0 {
                if close && name == skip_tag {
                    skip_depth = 0;
                }
                continue;
            }
            if matches!(
                name.as_str(),
                "script" | "style" | "noscript" | "iframe" | "svg" | "head" | "template"
            ) && !close
            {
                skip_depth = 1;
                skip_tag = name;
                continue;
            }
            if name == "pre" {
                if !close {
                    in_pre = true;
                    out.push_str("\n```\n");
                } else if in_pre {
                    in_pre = false;
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("```\n");
                }
                continue;
            }
            if name == "a" && !in_pre {
                if !close {
                    link_href = extract_attr(&tag, "href");
                    link_text.clear();
                } else if let Some(href) = link_href.take() {
                    let label = link_text.trim();
                    if !label.is_empty() && !href.is_empty() {
                        out.push('[');
                        out.push_str(label);
                        out.push_str("](");
                        out.push_str(&href);
                        out.push(')');
                    } else {
                        out.push_str(label);
                    }
                    link_text.clear();
                }
                continue;
            }
            if !close && matches!(name.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6") {
                let level = name.as_bytes()[1].saturating_sub(b'0') as usize;
                out.push('\n');
                for _ in 0..level {
                    out.push('#');
                }
                out.push(' ');
                continue;
            }
            if matches!(
                name.as_str(),
                "p" | "div"
                    | "br"
                    | "li"
                    | "tr"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
                    | "section"
                    | "article"
                    | "header"
                    | "footer"
                    | "blockquote"
                    | "table"
                    | "ul"
                    | "ol"
            ) {
                out.push('\n');
            } else if name == "td" || name == "th" {
                out.push('\t');
            }
            continue;
        }
        if skip_depth > 0 {
            continue;
        }
        if link_href.is_some() {
            link_text.push(c);
        } else {
            out.push(c);
        }
    }
    let decoded = decode_entities(&out);
    let mut cleaned = String::new();
    let mut blank = 0;
    let mut in_fence = false;
    for line in decoded.lines() {
        if line.trim() == "```" {
            in_fence = !in_fence;
            cleaned.push_str("```\n");
            blank = 0;
            continue;
        }
        if in_fence {
            cleaned.push_str(line);
            cleaned.push('\n');
            continue;
        }
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        cleaned.push_str(&line);
        cleaned.push('\n');
    }
    cleaned.trim().to_string()
}

fn decode_entities(text: &str) -> String {
    let basic = text
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&mdash;", "—")
        .replace("&ndash;", "–")
        .replace("&hellip;", "…")
        .replace("&rsquo;", "’")
        .replace("&lsquo;", "‘")
        .replace("&ldquo;", "“")
        .replace("&rdquo;", "”");
    let mut out = String::with_capacity(basic.len());
    let mut rest = basic.as_str();
    while let Some(pos) = rest.find("&#") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 2..];
        if let Some(semi) = after.find(';') {
            let code = &after[..semi];
            let parsed = if let Some(hex) = code.strip_prefix('x').or_else(|| code.strip_prefix('X')) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                code.parse::<u32>().ok()
            };
            if let Some(ch) = parsed.and_then(char::from_u32) {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push_str("&#");
        rest = after;
    }
    out.push_str(rest);
    out.replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_read_sends_the_effort_its_model_takes() {
        let dir = std::env::temp_dir().join(format!("web-effort-{}", uuid::Uuid::new_v4()));
        let rt = Runtime::for_test(&dir);
        *rt.model.lock().unwrap() = "claude-opus-4-8".into();
        *rt.effort.lock().unwrap() = "medium".into();
        if crate::effort_command::env_override().is_none() {
            assert_eq!(helper_effort(&rt, "claude-opus-4-8").as_deref(), Some("medium"));
        }
        assert_eq!(helper_effort(&rt, "claude-3-5-haiku-20241022"), None);
        let (body, _) = crate::api::request_body(&crate::api::text_request("claude-opus-4-8", Some("s"), "q", 2048, None, Some("medium")));
        assert_eq!(body["output_config"]["effort"], "medium");
        let (body, _) = crate::api::request_body(&crate::api::text_request("claude-3-5-haiku-20241022", Some("s"), "q", 2048, None, None));
        assert!(body.get("output_config").is_none(), "{body}");
    }

    #[tokio::test]
    async fn an_unresolved_host_is_told_apart_and_the_cloud_advice_names_it() {
        struct NoNames;
        impl reqwest::dns::Resolve for NoNames {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(async { Err::<reqwest::dns::Addrs, _>(Box::new(std::io::Error::new(std::io::ErrorKind::NotFound, "failed to lookup address information")) as Box<dyn std::error::Error + Send + Sync>) })
            }
        }
        let client = reqwest::Client::builder().no_proxy().dns_resolver(std::sync::Arc::new(NoNames)).build().unwrap();
        let unresolved = client.get("http://nowhere.test/").send().await.unwrap_err();
        assert!(unresolved_host(&unresolved), "{unresolved:?}");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let refused = reqwest::Client::builder().no_proxy().build().unwrap().get(format!("http://127.0.0.1:{port}/")).send().await.unwrap_err();
        assert!(!unresolved_host(&refused), "{refused:?}");
        let advice = unresolved_in_cloud("docs.example.com");
        assert!(advice.starts_with(". In this cloud session a host fails to resolve like this"));
        assert!(advice.contains("say in your answer that docs.example.com has to be allowed in the session's network settings."));
    }

    #[test]
    fn html_to_text_preserves_headings_links_pre_and_strips_iframe() {
        let html = "<h1>Title</h1><iframe src='x'>ignored</iframe><p>See <a href=\"https://example.com\">Docs</a> &#x2605;</p><pre>let x = 1;\n  let y = 2;</pre>";
        let md = html_to_text(html);
        assert!(md.contains("# Title"), "got: {md}");
        assert!(!md.contains("ignored"), "got: {md}");
        assert!(md.contains("[Docs](https://example.com)"), "got: {md}");
        assert!(md.contains("★"), "got: {md}");
        assert!(md.contains("```\nlet x = 1;\n  let y = 2;\n```"), "got: {md}");
    }

    #[test]
    fn redirect_policy_allows_same_host_or_www_only() {
        let url = |text: &str| reqwest::Url::parse(text).unwrap();
        let a = url("https://example.com/a");
        assert!(may_follow(&a, &url("https://www.example.com/b")));
        assert!(may_follow(&url("https://www.example.com/b"), &a));
        assert!(!may_follow(&a, &url("https://evil.example.org/b")));
        assert!(!may_follow(&a, &url("https://example.com:8443/b")));
        assert!(!may_follow(&a, &url("http://example.com/a")));
        assert!(!may_follow(&a, &url("https://user:pw@example.com/b")), "credentials in the target");
        let approved = url("https://github.com/anthropics/claude-code");
        assert!(may_follow(&approved, &url("https://github.com/anthropics/other")));
        assert!(!may_follow(&approved, &url("https://github.com/someone/else")), "a preapproved path only into another preapproved path");
        assert!(may_follow(&url("https://github.com/someone/a"), &url("https://github.com/someone/b")));
    }

    #[test]
    fn a_redirect_not_followed_is_relayed_with_the_exact_wording() {
        assert_eq!(
            redirect_text("https://a.example.com/x", "https://b.example.com/y?q=1#f", 301, "Summarize", 0, false),
            "REDIRECT DETECTED: The URL redirects to a location that was not fetched automatically.\n\n    Original URL: https://a.example.com/x\n    Redirect URL (from the server's Location header \u{2014} server-supplied, not verified): https://b.example.com/y?q=1#f\n    Status: 301 Moved Permanently\n\n    To complete your request, I need to fetch content from the redirected URL. Please use WebFetch again with these parameters:\n    - url: \"https://b.example.com/y?q=1#f\"\n    - prompt: \"Summarize\""
        );
        let paged = redirect_text("https://a.example.com/x", "https://b.example.com/y", 302, "p", 40, false);
        assert!(paged.ends_with("- prompt: \"p\"\n    - offset: 40"), "{paged}");
        let long = format!("https://b.example.com/{}", "z".repeat(1200));
        let cut = redirect_text("https://a.example.com/x", &long, 307, "p", 0, false);
        assert!(cut.contains(&format!("{} [\u{2026}222 more characters withheld: too long to relay]", &long[..1000])), "{cut}");
        assert!(cut.ends_with("Status: 307 Temporary Redirect\n\n    The redirect target could not be relayed in full or is not a fetchable address, so it cannot be fetched from here; report the redirect instead."));
        let opaque = redirect_text("https://a.example.com/x", "ftp://b.example.com/y", 308, "p", 0, true);
        assert!(opaque.contains("\n    Redirect URL: (withheld \u{2014} the server sent a redirect target that is not a valid http(s) URL)\n    Status: 308 Permanent Redirect\n\n    The redirect target could not be relayed in full or is not a fetchable address, so it cannot be fetched from here."));
        let host = format!("https://{}.example.com/", "h".repeat(260));
        assert!(redirect_text("https://a.example.com/x", &host, 301, "p", 0, false).contains(" [hostname longer than any DNS name (255 characters): not a fetchable address]"));
    }

    #[test]
    fn an_http_error_is_answered_without_its_body() {
        assert_eq!(
            http_error_text(404, None),
            "The server returned HTTP 404 Not Found.\n\nThe response body was not retrieved. If this URL requires authentication, use an authenticated tool (e.g. `gh` for GitHub, or an MCP-provided fetch tool) instead of WebFetch."
        );
        assert!(http_error_text(429, Some("30")).starts_with("The server returned HTTP 429 Too Many Requests.\nRetry-After: 30\n\nThe response body"));
        assert_eq!(status_text(418), "I'm a Teapot");
        assert_eq!(status_text(599), "Unknown Status");
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, "120".parse().unwrap());
        assert_eq!(retry_after_seconds(&headers).as_deref(), Some("120"));
        headers.insert(reqwest::header::RETRY_AFTER, "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap());
        assert_eq!(retry_after_seconds(&headers), None);
        headers.insert(reqwest::header::RETRY_AFTER, "1234567".parse().unwrap());
        assert_eq!(retry_after_seconds(&headers), None);
    }

    #[test]
    fn urls_with_credentials_long_urls_dotless_hosts_and_share_links_are_refused() {
        assert_eq!(url_refusal("https://example.com/a"), None);
        assert_eq!(url_refusal("https://localhost.example.com/a"), None);
        assert_eq!(url_refusal("https://user:pass@example.com/"), Some("Invalid URL"));
        assert_eq!(url_refusal(&format!("https://example.com/{}", "a".repeat(2000))), Some("Invalid URL"));
        assert_eq!(url_refusal("not a url"), Some("Invalid URL"));
        assert_eq!(
            url_refusal("https://localhost:3000/"),
            Some("WebFetch cannot fetch localhost or other hostnames without a dot. To reach a local server, use Bash with curl instead.")
        );
        assert_eq!(share_snapshot("https://claude.ai/share/0123ABCD-0000-4000-8000-00000000abcd/").as_deref(), Some("0123abcd-0000-4000-8000-00000000abcd"));
        assert_eq!(share_snapshot("https://preview.claude.ai/share/0123abcd-0000-4000-8000-00000000abcd").as_deref(), Some("0123abcd-0000-4000-8000-00000000abcd"));
        assert_eq!(share_snapshot("https://claude.ai/share/not-a-uuid"), None);
        assert_eq!(share_snapshot("https://example.com/share/0123abcd-0000-4000-8000-00000000abcd"), None);
    }

    #[test]
    fn the_small_model_gets_the_page_between_fences_with_the_quoting_rules() {
        assert_eq!(
            apply_request("PAGE", "What?", false),
            "\nWeb page content:\n---\nPAGE\n---\n\nWhat?\n\nProvide a concise response based only on the content above. In your response:\n - Enforce a strict 125-character maximum for quotes from any source document. Open Source Software is ok as long as we respect the license.\n - Use quotation marks for exact language from articles; any language outside of the quotation should never be word-for-word the same.\n - You are not a lawyer and never comment on the legality of your own prompts and responses.\n - Never produce or reproduce exact song lyrics.\n"
        );
        assert_eq!(
            apply_request("PAGE", "What?", true),
            "\nWeb page content:\n---\nPAGE\n---\n\nWhat?\n\nProvide a concise response based on the content above. Include relevant details, code examples, and documentation excerpts as needed.\n"
        );
        let long = format!("{}{}", "a".repeat(100_000), "TAIL");
        let request = apply_request(&long, "q", true);
        assert!(request.contains(&format!("{}\n\n[Content truncated due to length...]\n---", "a".repeat(100_000))));
        assert!(!request.contains("TAIL"), "only the head of a long page is sent");
    }

    #[test]
    fn offset_pages_through_the_text_and_the_answer_says_where_to_read_on() {
        let text = "x".repeat(250_000);
        let (rest, total) = read_window(&text, 0);
        assert_eq!((rest.len(), total), (250_000, 250_000));
        assert_eq!(
            read_on_note(total, rest).as_deref(),
            Some("\n\n[WebFetch note: this page's text is 250000 characters long and the answer above covers only characters 0 to 100000; the final 150000 were not read \u{2014} to read on, call WebFetch again with the same url and offset: 100000.]")
        );
        let (rest, _) = read_window(&text, 200_000);
        assert_eq!(rest.len(), 50_000);
        assert_eq!(read_on_note(total, rest), None, "the rest of the page fits in one answer");
        let (past, _) = read_window(&text, 300_000);
        assert!(past.is_empty());
    }

    #[test]
    fn a_long_html_page_is_converted_from_its_first_mebibyte_only() {
        let html = format!("<p>{}</p>", "a".repeat(1_048_600));
        assert!(html_page_text(&html).ends_with("\n\n[Content truncated due to length...]"));
        assert_eq!(html_page_text("<p>short</p>"), html_to_text("<p>short</p>"));
    }

    #[test]
    fn search_refuses_both_domain_lists_and_drops_repeats() {
        assert_eq!(
            domain_lists_refusal(&json!({"query": "q", "allowed_domains": ["a.com"], "blocked_domains": ["b.com"]})),
            Some("Error: Cannot specify both allowed_domains and blocked_domains in the same request")
        );
        assert_eq!(domain_lists_refusal(&json!({"query": "q", "allowed_domains": ["a.com"], "blocked_domains": []})), None);
        let input = json!({"query": "q", "allowed_domains": ["a.com", "b.com", "a.com"], "blocked_domains": []});
        let coerced = coerce_search(input.as_object().unwrap()).unwrap();
        assert_eq!(Value::Object(coerced), json!({"query": "q", "allowed_domains": ["a.com", "b.com"]}));
        assert!(coerce_search(json!({"query": "q", "allowed_domains": ["a.com"]}).as_object().unwrap()).is_none());
    }

    #[test]
    fn binary_mime_detection_matches_binary_types() {
        assert!(is_binary_mime("application/pdf; charset=binary"));
        assert!(is_binary_mime("image/png"));
        assert!(!is_binary_mime("text/html; charset=utf-8"));
        assert!(!is_binary_mime("application/json"));
    }

    #[test]
    fn a_spent_search_budget_refills_over_time_and_the_refusal_names_every_workaround() {
        let mut session = Budget::new(true);
        assert_eq!(session.rate, 100, "the interactive default rate");
        session.used = max_searches();
        assert!(!session.try_consume(), "spent");
        session.last = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(36)).unwrap();
        assert!(session.try_consume(), "one search refilled");
        assert!(!session.try_consume(), "and only one");

        let mut turn = Budget::new(false);
        assert_eq!(turn.rate, 0);
        turn.used = max_searches();
        turn.last = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(3600)).unwrap();
        assert!(!turn.try_consume(), "a print turn's budget does not refill");

        let refusal = budget_refusal(true, 200, 100);
        assert!(refusal.contains("(limit: 200 WebSearch calls shared by every agent in this session; the budget refills at about 100 calls per hour, so searching becomes possible again later in the session)"));
        assert!(refusal.contains("do not work around the limit by querying search engines with curl or wget from Bash, by querying them in a browser or through a computer-use tool, or by searching or fetching through a third-party reader, proxy or archive service."));
        assert!(budget_refusal(true, 200, 0).contains("it does not refill"));
    }

    #[test]
    fn the_search_cap_and_refill_rate_follow_their_variables() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| value.to_string())
        };
        assert_eq!(max_searches_in(&env(&[])), 200);
        assert_eq!(max_searches_in(&env(&[("CLAUDE_CODE_MAX_WEB_SEARCHES_PER_SESSION", "7")])), 7);
        assert_eq!(max_searches_in(&env(&[("CLAUDE_CODE_MAX_WEB_SEARCHES_PER_SESSION", "0")])), 200);
        assert_eq!(max_searches_in(&env(&[("CLAUDE_CODE_MAX_WEB_SEARCHES_PER_SESSION", "many")])), 200);

        const RATE: &str = "CLAUDE_CODE_WEB_SEARCH_REFILLS_PER_HOUR";
        let unserved = || None;
        assert_eq!(refills_per_hour_in(&env(&[]), true, unserved), 100);
        assert_eq!(refills_per_hour_in(&env(&[]), false, unserved), 0, "claude -p does not refill by default");
        assert_eq!(refills_per_hour_in(&env(&[(RATE, "0")]), true, unserved), 0, "0 turns refills off");
        assert_eq!(refills_per_hour_in(&env(&[(RATE, "12")]), false, unserved), 12, "the variable refills claude -p too");
        assert_eq!(refills_per_hour_in(&env(&[(RATE, "5000")]), true, || Some(json!(7))), 5000, "the variable is not held to 3600");
        assert_eq!(refills_per_hour_in(&env(&[]), true, || Some(json!(7))), 7);
        assert_eq!(refills_per_hour_in(&env(&[]), true, || Some(json!("40"))), 40);
        assert_eq!(refills_per_hour_in(&env(&[]), true, || Some(json!(3601))), 100);
        assert_eq!(refills_per_hour_in(&env(&[]), true, || Some(json!(2.5))), 100);
        assert_eq!(refills_per_hour_in(&env(&[]), true, || Some(json!("-1"))), 100);
    }

    #[tokio::test]
    async fn a_page_that_goes_quiet_or_runs_past_the_deadline_is_cut_off() {
        assert_eq!(fetch_deadline_ms(None, None), 300_000.0);
        assert_eq!(fetch_deadline_ms(Some(0), Some(&json!(5))), 0.0, "0 turns the deadline off");
        assert_eq!(fetch_deadline_ms(Some(9_999_999_999), None), 2_147_483_647.0);
        assert_eq!(fetch_deadline_ms(None, Some(&json!(1234))), 1234.0);
        assert_eq!(fetch_deadline_ms(None, Some(&json!(-1))), 300_000.0);
        assert_eq!(fetch_deadline_ms(None, Some(&json!("9"))), 300_000.0);
        assert_eq!(fetch_silence_ms(None, None), 30_000.0);
        assert_eq!(fetch_silence_ms(Some(0), None), 0.0, "0 turns the silence limit off");
        assert_eq!(fetch_silence_ms(Some(5), None), 1000.0, "held to at least 1 s");
        assert_eq!(fetch_silence_ms(None, Some(&json!(45_000))), 45_000.0);
        assert_eq!(fetch_silence_ms(None, Some(&json!("x"))), 30_000.0);
        assert_eq!(fetch_silence_ms(None, Some(&json!(-3))), 30_000.0);

        fn serve(trickle: bool) -> String {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://127.0.0.1:{}/page", listener.local_addr().unwrap().port());
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100000\r\n\r\nhello");
                for _ in 0..40 {
                    std::thread::sleep(Duration::from_millis(if trickle { 200 } else { 5000 }));
                    if stream.write_all(b"x").is_err() {
                        return;
                    }
                }
            });
            url
        }
        let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let quiet = fetch_within(&client, &serve(false), Watch::new(0.0, 1000.0)).await.err().expect("cut off");
        assert_eq!(quiet.content, "No data for 1s. The site or this network isn't answering.");
        assert_eq!(quiet.result, Some(json!("No data for 1s. The site or this network isn't answering.")));
        let thrown = quiet.thrown.as_ref().unwrap();
        assert_eq!((thrown.code, thrown.kind.as_ref()), ("tool_expected_error", "WebFetchTransportError"));

        let started = std::time::Instant::now();
        let late = fetch_within(&client, &serve(true), Watch::new(1500.0, 1000.0)).await.err().expect("cut off");
        assert_eq!(late.content, "Fetch did not complete within the 1.5s deadline", "bytes kept the silence timer from firing");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    fn serve_once(head: &'static [u8], body_len: usize) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/page", listener.local_addr().unwrap().port());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(head);
            let chunk = vec![b'x'; 65_536];
            let mut sent = 0;
            while sent < body_len {
                let n = chunk.len().min(body_len - sent);
                if stream.write_all(&chunk[..n]).is_err() {
                    return;
                }
                sent += n;
            }
        });
        url
    }

    #[tokio::test]
    async fn a_body_over_ten_mebibytes_is_refused_and_an_error_status_is_not_read() {
        let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let big = serve_once(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n", 11 * 1024 * 1024);
        let refused = fetch_within(&client, &big, Watch::new(0.0, 0.0)).await.err().expect("over the cap");
        assert_eq!(refused.content, "maxContentLength size of 10485760 exceeded");
        assert_eq!(refused.thrown.as_ref().map(|thrown| thrown.kind.as_ref()), Some("WebFetchTransportError"));

        let missing = serve_once(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 9\r\nContent-Length: 0\r\n\r\n", 0);
        match fetch_within(&client, &missing, Watch::new(0.0, 0.0)).await {
            Ok(Outcome::HttpError { status, retry_after }) => assert_eq!((status, retry_after.as_deref()), (503, Some("9"))),
            _ => panic!("an error status is answered without its body"),
        }

        let moved = serve_once(b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example.org/x\r\nContent-Length: 0\r\n\r\n", 0);
        match fetch_within(&client, &moved, Watch::new(0.0, 0.0)).await {
            Ok(Outcome::Redirect { original, redirect, status }) => {
                assert_eq!((original, redirect.as_str(), status), (moved.clone(), "https://elsewhere.example.org/x", 302));
            }
            _ => panic!("a cross-host redirect needs a new call"),
        }
    }
}
