use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Level {
    Off = 0,
    Error = 200,
    Warn = 300,
    Info = 400,
    Debug = 500,
}

impl Level {
    fn parse(value: &str) -> Option<Level> {
        Some(match value {
            "off" => Level::Off,
            "error" => Level::Error,
            "warn" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Level::Off => "off",
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Shown {
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<Shown>),
    Object(Vec<(String, Shown)>),
    Signal,
}

const DEPTH: usize = 2;

const REDACTED: &str = "***";

// Keep diagnostics independent of formatter depth. In particular, system
// prompts can be plain strings, and a body may be compressed or non-JSON.
fn body_record(bytes: &[u8]) -> Shown {
    use serde_json::Value;

    let Ok(Value::Object(fields)) = serde_json::from_slice(bytes) else {
        return Shown::Str(REDACTED.into());
    };
    let mut entries = Vec::new();
    for (key, value) in fields {
        let display = match (key.as_str(), value) {
            ("stream", Value::Bool(flag)) => Shown::Bool(flag),
            ("max_tokens" | "temperature" | "top_k" | "top_p", Value::Number(n)) => Shown::Number(n.as_f64().unwrap_or(f64::NAN)),
            ("model", Value::String(model)) if crate::model_catalog::by_id(&model).is_some() => Shown::Str(model),
            ("messages" | "system" | "stop_sequences" | "tools", Value::Array(items)) => {
                Shown::Array(if items.is_empty() { vec![] } else { vec![Shown::Null] })
            }
            ("metadata" | "context_management", Value::Object(items)) => {
                Shown::Object(if items.is_empty() { vec![] } else { vec![(REDACTED.into(), Shown::Null)] })
            }
            _ => continue,
        };
        entries.push((key, display));
    }
    Shown::Object(entries)
}

fn configured(value: Option<&str>) -> (Level, Option<String>) {
    let Some(value) = value.filter(|value| !value.is_empty()) else { return (Level::Warn, None) };
    match Level::parse(value) {
        Some(level) => (level, None),
        None => (
            Level::Warn,
            Some(format!(
                "process.env['ANTHROPIC_LOG'] was set to {}, expected one of [\"off\",\"error\",\"warn\",\"info\",\"debug\"]",
                serde_json::Value::String(value.to_string())
            )),
        ),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sink {
    DebugLog,
    Console,
}

pub(crate) struct Logger {
    level: Level,
    sink: Sink,
    prefixed: bool,
}

impl Logger {
    pub(crate) fn current() -> Logger {
        let value = std::env::var("ANTHROPIC_LOG").ok();
        let (level, warning) = configured(value.as_deref());
        let logger = Logger {
            level,
            sink: if crate::transcript::interactive() { Sink::DebugLog } else { Sink::Console },
            prefixed: crate::skills::debug_to_stderr(),
        };
        if let Some(warning) = warning {
            logger.write(Level::Warn, &warning, None);
        }
        logger
    }

    fn enabled(&self, level: Level) -> bool {
        self.level != Level::Off && level <= self.level
    }

    fn write(&self, level: Level, message: &str, object: Option<&Shown>) {
        if !self.enabled(level) {
            return;
        }
        let prefix = self.prefixed.then(|| format!("[Anthropic SDK {}]", level.name().to_ascii_uppercase()));
        let words: Vec<&str> = prefix.as_deref().into_iter().chain(std::iter::once(message)).collect();
        let method = if self.prefixed { Level::Error } else { level };
        match self.sink {
            Sink::DebugLog => {
                let line = node_format(&words, object);
                match method {
                    Level::Error => crate::skills::debug_log_at("ERROR", &format!("console.error: {line}")),
                    Level::Warn => crate::skills::debug_log_at("WARN", &format!("console.warn: {line}")),
                    _ => crate::skills::debug_log_line(&format!("console.log: {line}")),
                }
            }
            Sink::Console => {
                let line = bun_format(&words, object);
                if matches!(method, Level::Error | Level::Warn) {
                    eprintln!("{line}");
                } else {
                    println!("{line}");
                }
            }
        }
    }
}

fn headers(map: &reqwest::header::HeaderMap) -> Shown {
    let mut names: Vec<&str> = map.keys().map(|name| name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    Shown::Object(names.into_iter().map(|name| {
        // A custom header can have any name, even one used by the SDK.
        // Only show single, non-sensitive values from the protocol itself.
        let all = map.get_all(name);
        let mut values = all.iter();
        let first = values.next().filter(|v| !v.is_sensitive()).and_then(|v| v.to_str().ok());
        let value = match (name, first, values.next()) {
            ("accept" | "content-type", Some(mime @ ("application/json" | "text/event-stream")), None) => mime,
            ("anthropic-version", Some(super::API_VERSION), None) => super::API_VERSION,
            _ => REDACTED,
        };
        (name.to_string(), Shown::Str(value.into()))
    }).collect())
}

// Provider paths can contain deployment names or keys. Build log URLs from
// the parsed origin and fixed route names, never from a raw URL or error.
fn log_path(url: &reqwest::Url) -> String {
    let route = ["/v1/messages/count_tokens", "/v1/messages", "/v1/models", "/api/claude_cli_feedback"]
        .into_iter().find(|route| url.path().ends_with(*route)).unwrap_or("/***");
    if url.query() == Some("beta=true") { format!("{route}?beta=true") } else { route.to_string() }
}

fn log_url(url: &reqwest::Url) -> String {
    format!("{}{}", url.origin().ascii_serialization(), log_path(url))
}

pub(crate) struct Request {
    logger: Logger,
    id: String,
    method: String,
    url: String,
    started: Instant,
}

const ABORTED: &str = "The operation was aborted.";

fn connection_lines(id: &str, url: &str, elapsed_ms: u128, aborted: bool, message: &str) -> [(Level, String, Option<Shown>); 2] {
    static TIMEOUT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)timed? ?out").unwrap());
    let how = if aborted || TIMEOUT.is_match(message) { "timed out" } else { "failed" };
    let record = Shown::Object(vec![
        ("url".into(), Shown::Str(url.to_string())),
        ("durationMs".into(), Shown::Number(elapsed_ms as f64)),
        ("message".into(), Shown::Str(message.to_string())),
    ]);
    [
        (Level::Info, format!("[{id}] connection {how} - error; no more retries left"), None),
        (Level::Debug, format!("[{id}] connection {how} (error; no more retries left)"), Some(record)),
    ]
}

fn sending_record(request: &reqwest::Request, _base: &str, timeout: std::time::Duration) -> Shown {
    let url = log_url(request.url());
    let path = log_path(request.url());
    let body = request.body().and_then(reqwest::Body::as_bytes).map(body_record);
    let stream = match &body {
        Some(Shown::Object(entries)) => entries.iter().find(|(key, _)| key == "stream").map(|(_, value)| value.clone()).filter(|value| !matches!(value, Shown::Null | Shown::Undefined)),
        _ => None,
    };
    let mut options = vec![("method".to_string(), Shown::Str(request.method().as_str().to_ascii_lowercase())), ("path".to_string(), Shown::Str(path))];
    if let Some(body) = body {
        options.push(("body".to_string(), body));
    }
    options.push(("timeout".to_string(), Shown::Number(timeout.as_millis() as f64)));
    options.push(("signal".to_string(), Shown::Signal));
    options.push(("stream".to_string(), stream.unwrap_or(Shown::Bool(false))));
    Shown::Object(vec![
        ("method".to_string(), Shown::Str(request.method().as_str().to_ascii_uppercase())),
        ("url".to_string(), Shown::Str(url)),
        ("options".to_string(), Shown::Object(options)),
        ("headers".to_string(), headers(request.headers())),
    ])
}

impl Request {
    pub(crate) fn start(request: &reqwest::Request, base: &str, timeout: std::time::Duration) -> Request {
        let random = uuid::Uuid::new_v4().as_u128() as u32 & 0x00ff_ffff;
        let logger = Logger::current();
        let id = format!("log_{random:06x}");
        if logger.enabled(Level::Debug) {
            logger.write(Level::Debug, &format!("[{id}] sending request"), Some(&sending_record(request, base, timeout)));
        }
        Request {
            logger,
            id,
            // `E.method`: the options' own spelling, lower case.
            method: request.method().as_str().to_ascii_lowercase(),
            url: log_url(request.url()),
            started: Instant::now(),
        }
    }

    pub(crate) fn finish(self, result: &reqwest::Result<reqwest::Response>) {
        if !self.logger.enabled(Level::Info) {
            return;
        }
        let elapsed = self.started.elapsed().as_millis();
        let response = match result {
            Ok(response) => response,
            Err(error) if error.is_timeout() => return self.connection_error(true, ABORTED),
            Err(_) => return self.connection_error(false, "error sending request"),
        };
        let status = response.status().as_u16();
        let ok = response.status().is_success();
        let summary = format!(
            "[{}] {} {} {} with status {status} in {elapsed}ms",
            self.id, self.method, self.url, if ok { "succeeded" } else { "failed" }
        );
        let mut record = vec![
            ("url".to_string(), Shown::Str(log_url(response.url()))),
            ("status".to_string(), Shown::Number(f64::from(status))),
            ("headers".to_string(), headers(response.headers())),
        ];
        if ok {
            self.logger.write(Level::Info, &summary, None);
            record.push(("durationMs".into(), Shown::Number(elapsed as f64)));
            self.logger.write(Level::Debug, &format!("[{}] response start", self.id), Some(&Shown::Object(record)));
            return;
        }
        // `shouldRetry` with no retries left (the CLI's clients retry
        // themselves, `maxRetries: 0`).
        let retryable = match response.headers().get("x-should-retry").and_then(|value| value.to_str().ok()) {
            Some("true") => true,
            Some("false") => false,
            _ => matches!(status, 408 | 409 | 429) || status >= 500,
        };
        let verdict = if retryable { "error; no more retries left" } else { "error; not retryable" };
        self.logger.write(Level::Info, &format!("{summary} - {verdict}"), None);
        record.push(("message".into(), Shown::Undefined));
        record.push(("durationMs".into(), Shown::Number(elapsed as f64)));
        self.logger.write(Level::Debug, &format!("[{}] response error ({verdict})", self.id), Some(&Shown::Object(record)));
    }

    pub(crate) fn timed_out(self) {
        self.connection_error(true, ABORTED);
    }

    fn connection_error(self, aborted: bool, message: &str) {
        let elapsed = self.started.elapsed().as_millis();
        for (level, line, record) in connection_lines(&self.id, &self.url, elapsed, aborted, message) {
            self.logger.write(level, &line, record.as_ref());
        }
    }
}

fn identifier(key: &str) -> bool {
    let mut chars = key.chars();
    chars.next().is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn number(value: f64) -> String {
    if value == 0.0 && value.is_sign_negative() {
        "-0".to_string()
    } else if value.fract() == 0.0 && value.abs() < 1e21 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

fn node_string(text: &str) -> String {
    let quote = if !text.contains('\'') {
        '\''
    } else if !text.contains('"') {
        '"'
    } else if !text.contains('`') && !text.contains("${") {
        '`'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for c in text.chars() {
        match c {
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{b}' => out.push_str("\\x0B"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn node_value(value: &Shown, indentation: usize) -> String {
    let collapsed = indentation / 2 > DEPTH;
    match value {
        Shown::Undefined => "undefined".to_string(),
        Shown::Null => "null".to_string(),
        Shown::Bool(value) => value.to_string(),
        Shown::Number(value) => number(*value),
        Shown::Signal => "AbortSignal {}".to_string(),
        Shown::Array(items) if items.is_empty() => "[]".to_string(),
        Shown::Array(_) if collapsed => "[Array]".to_string(),
        Shown::Array(items) => node_entries(items.iter().map(|item| node_value(item, indentation + 2)).collect(), indentation, ['[', ']']),
        Shown::Str(text) => {
            if text.chars().count() > 16 && text.chars().count() > 80usize.saturating_sub(indentation + 4) && text.contains('\n') {
                let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
                if lines.last() == Some(&"") {
                    lines.pop();
                }
                if lines.len() > 1 {
                    return lines.iter().map(|line| node_string(line)).collect::<Vec<_>>().join(&format!(" +\n{}", " ".repeat(indentation + 2)));
                }
            }
            node_string(text)
        }
        Shown::Object(entries) if entries.is_empty() => "{}".to_string(),
        Shown::Object(_) if collapsed => "[Object]".to_string(),
        Shown::Object(entries) => {
            let output: Vec<String> = entries.iter().map(|(key, value)| {
                let key = if identifier(key) { key.clone() } else { node_string(key) };
                format!("{key}: {}", node_value(value, indentation + 2))
            }).collect();
            node_entries(output, indentation, ['{', '}'])
        }
    }
}

fn node_entries(output: Vec<String>, indentation: usize, [open, close]: [char; 2]) -> String {
    let start = output.len() + indentation + 1 + 10;
    let mut total = output.len() + start;
    let mut below = total + output.len() <= 80;
    for entry in &output {
        total += entry.chars().count();
        below &= total <= 80;
    }
    let joined = output.join(", ");
    if below && !joined.contains('\n') {
        return format!("{open} {joined} {close}");
    }
    let pad = format!("\n{}", " ".repeat(indentation));
    format!("{open}{pad}  {}{pad}{close}", output.join(&format!(",{pad}  ")))
}

fn node_format(words: &[&str], object: Option<&Shown>) -> String {
    let mut parts: Vec<String> = words.iter().map(|word| word.to_string()).collect();
    if let Some(object) = object {
        parts.push(node_value(object, 0));
    }
    parts.join(" ")
}

fn bun_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

const BUN_SIGNAL: [(&str, &str); 7] = [
    ("aborted", "false"),
    ("reason", "undefined"),
    ("onabort", "null"),
    ("throwIfAborted", "[Function: throwIfAborted]"),
    ("addEventListener", "[Function: addEventListener]"),
    ("removeEventListener", "[Function: removeEventListener]"),
    ("dispatchEvent", "[Function: dispatchEvent]"),
];

fn bun_value(value: &Shown, indentation: usize) -> String {
    let collapsed = indentation / 2 > DEPTH;
    let block = |entries: Vec<(String, String)>| {
        let pad = " ".repeat(indentation + 2);
        let mut out = String::from("{\n");
        for (key, value) in entries {
            out.push_str(&format!("{pad}{key}: {value},\n"));
        }
        out.push_str(&" ".repeat(indentation));
        out.push('}');
        out
    };
    match value {
        Shown::Undefined => "undefined".to_string(),
        Shown::Null => "null".to_string(),
        Shown::Bool(value) => value.to_string(),
        Shown::Number(value) => number(*value),
        Shown::Str(text) => bun_string(text),
        Shown::Signal => format!("AbortSignal {}", block(BUN_SIGNAL.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect())),
        Shown::Array(items) if items.is_empty() => "[]".to_string(),
        Shown::Array(_) if collapsed => "[Array ...]".to_string(),
        Shown::Array(items) => format!("[ {} ]", items.iter().map(|item| bun_value(item, indentation + 2)).collect::<Vec<_>>().join(", ")),
        Shown::Object(_) if collapsed => "[Object ...]".to_string(),
        Shown::Object(entries) if entries.is_empty() => "{}".to_string(),
        Shown::Object(entries) => block(
            entries
                .iter()
                .map(|(key, value)| (if identifier(key) { key.clone() } else { bun_string(key) }, bun_value(value, indentation + 2)))
                .collect(),
        ),
    }
}

fn bun_format(words: &[&str], object: Option<&Shown>) -> String {
    let mut parts: Vec<String> = words.iter().map(|word| word.to_string()).collect();
    if let Some(object) = object {
        parts.push(bun_value(object, 0));
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(entries: &[(&str, Shown)]) -> Shown {
        Shown::Object(entries.iter().map(|(key, value)| (key.to_string(), value.clone())).collect())
    }

    fn text(value: &str) -> Shown {
        Shown::Str(value.to_string())
    }

    #[test]
    fn the_level_comes_from_anthropic_log_and_an_unknown_one_is_warned_about() {
        assert_eq!(configured(Some("debug")), (Level::Debug, None));
        assert_eq!(configured(Some("off")), (Level::Off, None));
        assert_eq!(configured(None), (Level::Warn, None));
        assert_eq!(configured(Some("")), (Level::Warn, None));
        assert_eq!(
            configured(Some("verbose")),
            (Level::Warn, Some("process.env['ANTHROPIC_LOG'] was set to \"verbose\", expected one of [\"off\",\"error\",\"warn\",\"info\",\"debug\"]".to_string()))
        );
        let logger = Logger { level: Level::Info, sink: Sink::Console, prefixed: false };
        assert!(logger.enabled(Level::Info) && logger.enabled(Level::Warn) && !logger.enabled(Level::Debug));
        assert!(!Logger { level: Level::Off, sink: Sink::Console, prefixed: false }.enabled(Level::Error));
    }

    #[test]
    fn sdk_logs_hide_opaque_headers_and_all_values_of_repeated_headers() {
        let mut map = reqwest::header::HeaderMap::new();
        map.insert("X-Amz-Security-Token", "private-aws".parse().unwrap());
        map.append("X-Corp", "private-first".parse().unwrap());
        map.append("x-corp", "private-second".parse().unwrap());
        map.insert("request-id", "private-id".parse().unwrap());
        map.insert("anthropic-workspace-id", "private-workspace".parse().unwrap());
        map.append("accept", "application/json".parse().unwrap());
        map.append("Accept", "private-accept".parse().unwrap());
        let mut sensitive = reqwest::header::HeaderValue::from_static("application/json");
        sensitive.set_sensitive(true);
        map.insert("content-type", sensitive);
        map.insert("anthropic-version", super::super::API_VERSION.parse().unwrap());

        let record = headers(&map);
        assert_eq!(record, object(&[
            ("accept", text("***")),
            ("anthropic-version", text(super::super::API_VERSION)),
            ("anthropic-workspace-id", text("***")),
            ("content-type", text("***")),
            ("request-id", text("***")),
            ("x-amz-security-token", text("***")),
            ("x-corp", text("***")),
        ]));
        assert_eq!(map.get_all("x-corp").iter().count(), 2);
        assert_eq!(map["x-amz-security-token"], "private-aws");
    }

    #[test]
    fn sdk_logs_only_protocol_routes_and_safe_request_metadata_in_both_formats() {
        let raw = "https://private-user:private-pass@gateway.example/private-path/v1/messages?beta=true&key=private-query#private-fragment";
        let mut request = reqwest::Request::new(reqwest::Method::POST, raw.parse().unwrap());
        request.headers_mut().insert("x-corp", "private-header".parse().unwrap());
        request.headers_mut().insert("x-amz-security-token", "private-aws".parse().unwrap());
        let payload = r#"{"model":"claude-private-model","messages":[{"content":"private-message"}],"system":"private-system",
            "metadata":{"id":"private-id"},"private-field":"private-value","stream":"private-stream","max_tokens":256}"#;
        *request.body_mut() = Some(reqwest::Body::from(payload));
        let record = sending_record(&request, "https://gateway.example", std::time::Duration::from_secs(1));
        for line in [node_format(&["sending"], Some(&record)), bun_format(&["sending"], Some(&record))] {
            assert!(!line.contains("private-"));
            assert!(line.contains("https://gateway.example/v1/messages"));
            assert!(line.contains("max_tokens: 256"));
            assert!(line.contains("x-corp") && line.contains("x-amz-security-token"));
        }
        assert_eq!(request.url().as_str(), raw);
        assert_eq!(request.body().unwrap().as_bytes().unwrap(), payload.as_bytes());
        assert_eq!(log_url(&"https://example.org/private-route?key=private".parse().unwrap()), "https://example.org/***");
    }

    #[test]
    fn sdk_logs_never_use_raw_body_bytes_as_a_fallback() {
        for bytes in [b"private-text".as_slice(), br#""private-string""#, br#"["private-array"]"#, b"\xffprivate-binary"] {
            assert_eq!(body_record(bytes), text("***"));
        }
    }

    #[test]
    fn a_request_is_recorded_as_it_is_sent() {
        let mut request = reqwest::Request::new(reqwest::Method::POST, "https://api.anthropic.com/v1/messages?beta=true".parse().unwrap());
        let headers = request.headers_mut();
        headers.insert("x-api-key", "sk-ant-secret".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("anthropic-version", "2023-06-01".parse().unwrap());
        headers.insert("accept", "application/json".parse().unwrap());
        *request.body_mut() = Some(reqwest::Body::from(
            r#"{"model":"claude-opus-4-6","max_tokens":32000,"messages":[{"role":"user","content":"hi"}],"system":[{"type":"text","text":"s"}],"metadata":{"user_id":"u"},"context_management":{},"stop_sequences":[],"temperature":1,"stream":true}"#,
        ));
        let record = sending_record(&request, "https://api.anthropic.com/", std::time::Duration::from_millis(600_000));
        assert_eq!(
            node_format(&["[log_1] sending request"], Some(&record)),
            "[log_1] sending request {\n  method: 'POST',\n  url: 'https://api.anthropic.com/v1/messages?beta=true',\n  options: {\n    method: 'post',\n    path: '/v1/messages?beta=true',\n    body: {\n      model: 'claude-opus-4-6',\n      max_tokens: 32000,\n      messages: [Array],\n      system: [Array],\n      metadata: [Object],\n      context_management: {},\n      stop_sequences: [],\n      temperature: 1,\n      stream: true\n    },\n    timeout: 600000,\n    signal: AbortSignal {},\n    stream: true\n  },\n  headers: {\n    accept: 'application/json',\n    'anthropic-version': '2023-06-01',\n    'content-type': 'application/json',\n    'x-api-key': '***'\n  }\n}"
        );
        assert_eq!(
            bun_format(&["[log_1] sending request"], Some(&record)),
            "[log_1] sending request {\n  method: \"POST\",\n  url: \"https://api.anthropic.com/v1/messages?beta=true\",\n  options: {\n    method: \"post\",\n    path: \"/v1/messages?beta=true\",\n    body: {\n      model: \"claude-opus-4-6\",\n      max_tokens: 32000,\n      messages: [Array ...],\n      system: [Array ...],\n      metadata: [Object ...],\n      context_management: [Object ...],\n      stop_sequences: [],\n      temperature: 1,\n      stream: true,\n    },\n    timeout: 600000,\n    signal: AbortSignal {\n      aborted: false,\n      reason: undefined,\n      onabort: null,\n      throwIfAborted: [Function: throwIfAborted],\n      addEventListener: [Function: addEventListener],\n      removeEventListener: [Function: removeEventListener],\n      dispatchEvent: [Function: dispatchEvent],\n    },\n    stream: true,\n  },\n  headers: {\n    accept: \"application/json\",\n    \"anthropic-version\": \"2023-06-01\",\n    \"content-type\": \"application/json\",\n    \"x-api-key\": \"***\",\n  },\n}"
        );
        let proxied = reqwest::Request::new(reqwest::Method::POST, "https://gateway.example/anthropic/v1/messages?beta=true".parse().unwrap());
        let Shown::Object(entries) = sending_record(&proxied, "https://gateway.example/anthropic", std::time::Duration::from_millis(5)) else { unreachable!() };
        assert_eq!(
            entries[2].1,
            object(&[
                ("method", text("post")),
                ("path", text("/v1/messages?beta=true")),
                ("timeout", Shown::Number(5.0)),
                ("signal", Shown::Signal),
                ("stream", Shown::Bool(false)),
            ])
        );
    }

    #[test]
    fn records_print_as_node_inspect_and_as_bun_console() {
        let start = object(&[
            ("url", text("http://x/y?a=1")),
            ("status", Shown::Number(200.0)),
            ("headers", object(&[("content-type", text("application/json")), ("request-id", text("req_1")), ("x_y", text("a")), ("a-b", text("it's \"q\"\n\t\\ é \u{7}"))])),
            ("durationMs", Shown::Number(12.0)),
            ("e", object(&[])),
            ("retry", Shown::Undefined),
        ]);
        assert_eq!(
            bun_format(&["[log_1] response start"], Some(&start)),
            "[log_1] response start {\n  url: \"http://x/y?a=1\",\n  status: 200,\n  headers: {\n    \"content-type\": \"application/json\",\n    \"request-id\": \"req_1\",\n    x_y: \"a\",\n    \"a-b\": \"it's \\\"q\\\"\\n\\t\\\\ é \\u0007\",\n  },\n  durationMs: 12,\n  e: {},\n  retry: undefined,\n}"
        );
        let quotes = object(&[
            ("a", text("it's")),
            ("b", text("say \"hi\"")),
            ("c", text("both ' \" ")),
            ("d", text("both ' \" `")),
            ("e", text("\u{7}\n\t\\ é")),
            ("k-1", Shown::Number(1.0)),
            ("e2", object(&[])),
        ]);
        assert_eq!(
            node_format(&["m"], Some(&quotes)),
            "m {\n  a: \"it's\",\n  b: 'say \"hi\"',\n  c: `both ' \" `,\n  d: 'both \\' \" `',\n  e: '\\x07\\n\\t\\\\ é',\n  'k-1': 1,\n  e2: {}\n}"
        );
        let wide = object(&[("h", object(&[("a", text(&"1".repeat(30))), ("b", text(&"2".repeat(30))), ("c", text(&"3".repeat(30)))])), ("z", Shown::Number(1.0))]);
        assert_eq!(
            node_format(&["m"], Some(&wide)),
            "m {\n  h: {\n    a: '111111111111111111111111111111',\n    b: '222222222222222222222222222222',\n    c: '333333333333333333333333333333'\n  },\n  z: 1\n}"
        );
        let narrow = object(&[("h", object(&[("a", text(&"1".repeat(10))), ("b", text(&"2".repeat(10)))])), ("url", text(&"u".repeat(40)))]);
        assert_eq!(
            node_format(&["m"], Some(&narrow)),
            "m {\n  h: { a: '1111111111', b: '2222222222' },\n  url: 'uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu'\n}"
        );
        assert_eq!(node_format(&["[Anthropic SDK INFO]", "[log_1] x"], Some(&object(&[("a", Shown::Number(1.0))]))), "[Anthropic SDK INFO] [log_1] x { a: 1 }");
    }

    #[test]
    fn a_request_cut_off_by_its_limit_is_logged_as_timed_out() {
        let url = "https://api.anthropic.com/v1/messages?beta=true";
        let [(info_level, info, none), (debug_level, debug, record)] = connection_lines("log_1", url, 600_001, true, ABORTED);
        assert_eq!((info_level, info.as_str(), none.is_none()), (Level::Info, "[log_1] connection timed out - error; no more retries left", true));
        assert_eq!(debug_level, Level::Debug);
        assert_eq!(
            node_format(&[debug.as_str()], record.as_ref()),
            "[log_1] connection timed out (error; no more retries left) {\n  url: 'https://api.anthropic.com/v1/messages?beta=true',\n  durationMs: 600001,\n  message: 'The operation was aborted.'\n}"
        );
        assert_eq!(
            bun_format(&[debug.as_str()], record.as_ref()),
            "[log_1] connection timed out (error; no more retries left) {\n  url: \"https://api.anthropic.com/v1/messages?beta=true\",\n  durationMs: 600001,\n  message: \"The operation was aborted.\",\n}"
        );
        assert_eq!(connection_lines("log_2", url, 3, false, "connect timed out")[0].1, "[log_2] connection timed out - error; no more retries left");
        assert_eq!(connection_lines("log_3", url, 3, false, "error sending request")[1].1, "[log_3] connection failed (error; no more retries left)");
    }
}
