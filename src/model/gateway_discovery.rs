use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

use super::PickerRow;

const DEFAULT_TIMEOUT_MS: u64 = 3000;
const DESCRIPTION_LIMIT: usize = 100;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

pub(crate) fn enabled() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY")
        && crate::tips::provider() == "firstParty"
        && !crate::tips::first_party_base_url()
        && env("ANTHROPIC_BASE_URL").is_some()
}

fn cache_path() -> PathBuf {
    crate::config::config_dir().join("cache").join("gateway-models.json")
}

#[derive(Clone, Debug, PartialEq)]
struct Model {
    id: String,
    display_name: Option<String>,
    description: Option<String>,
}

impl Model {
    fn parse(value: &Value) -> Option<Model> {
        let id = value.get("id")?.as_str()?.to_string();
        let optional = |key: &str| match value.get(key) {
            None => Some(None),
            Some(Value::Null) => Some(Some(None)),
            Some(Value::String(text)) => Some(Some(Some(text.clone()))),
            Some(_) => None,
        };
        let display_name = optional("display_name")?.map(|name| name.unwrap_or_default());
        let description = optional("description")?.flatten();
        Some(Model { id, display_name, description })
    }

    fn to_json(&self) -> Value {
        let mut out = json!({"id": self.id});
        if let Some(name) = &self.display_name {
            out["display_name"] = json!(name);
        }
        if let Some(description) = &self.description {
            out["description"] = json!(description);
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Cache {
    base_url: String,
    models: Vec<Model>,
}

fn parse_cache(text: &str) -> Option<Cache> {
    let value: Value = serde_json::from_str(text).ok()?;
    let base_url = value.get("baseUrl")?.as_str()?.to_string();
    value.get("fetchedAt")?.as_f64()?;
    let models = value.get("models")?.as_array()?.iter().map(Model::parse).collect::<Option<Vec<_>>>()?;
    Some(Cache { base_url, models })
}

static READ: Mutex<Option<Option<Cache>>> = Mutex::new(None);

fn cached() -> Option<Cache> {
    let mut read = READ.lock().unwrap_or_else(|error| error.into_inner());
    read.get_or_insert_with(|| std::fs::read_to_string(cache_path()).ok().and_then(|text| parse_cache(&text))).clone()
}

fn cut_at_word(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let head: String = text.chars().take(limit - 1).collect();
    let word = head.char_indices().rev().find(|(_, ch)| ch.is_whitespace()).map_or("", |(at, _)| head[..at].trim_end());
    let kept = if word.chars().count() > limit / 2 { word } else { head.trim_end() };
    format!("{kept}\u{2026}")
}

pub(crate) fn rows() -> Vec<PickerRow> {
    if !enabled() {
        return Vec::new();
    }
    let Some(cache) = cached().filter(|cache| Some(&cache.base_url) == env("ANTHROPIC_BASE_URL").as_ref()) else {
        return Vec::new();
    };
    cache.models.iter().map(row).collect()
}

fn row(model: &Model) -> PickerRow {
    let named = super::access::label(model.display_name.as_deref().unwrap_or_default());
    let label = if named.is_empty() { super::access::label(&model.id) } else { named };
    let description = cut_at_word(&super::access::server_description(model.description.as_deref().unwrap_or_default()), DESCRIPTION_LIMIT);
    PickerRow {
        value: model.id.clone(),
        label,
        desc: if description.is_empty() { "From gateway".to_string() } else { description },
        disabled: false,
        overflow: false,
    }
}

pub(crate) fn named(row: PickerRow) -> PickerRow {
    if row.label != super::access::label(&row.value) {
        return row;
    }
    match super::display(&row.value) {
        Some(name) => PickerRow { desc: format!("{} ({})", row.desc, row.label), label: name, ..row },
        None => row,
    }
}

fn log(message: &str) {
    crate::skills::debug_log_line(&format!("[gatewayDiscovery] {message}"));
}

fn skip_reason() -> String {
    let provider = crate::tips::provider();
    if provider != "firstParty" {
        format!("provider is {provider}")
    } else if env("_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL").is_some() && crate::tips::first_party_base_url() {
        "the base URL is asserted to be the Anthropic API".to_string()
    } else if env("ANTHROPIC_BASE_URL").is_some() {
        "ANTHROPIC_BASE_URL is a first-party host".to_string()
    } else {
        "ANTHROPIC_BASE_URL is unset".to_string()
    }
}

pub fn refresh_in_background(api: &crate::api::ApiClient) {
    if !enabled() {
        if crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY") {
            log(&format!("skipped: {}", skip_reason()));
        }
        return;
    }
    let Some(base) = env("ANTHROPIC_BASE_URL") else { return };
    let timeout_ms = crate::env_registry::env_int("CLAUDE_CODE_GATEWAY_MODEL_DISCOVERY_TIMEOUT_MS").filter(|ms| *ms > 0).map_or(DEFAULT_TIMEOUT_MS, |ms| ms as u64);
    let api = api.clone();
    tokio::spawn(async move {
        match api.gateway_models(&base, Duration::from_millis(timeout_ms)).await {
            Ok(body) => store(&base, &body),
            Err(message) => log(&message),
        }
    });
}

fn store(base: &str, body: &Value) {
    let Some(models) = body.get("data").and_then(Value::as_array).and_then(|data| data.iter().map(Model::parse).collect::<Option<Vec<_>>>()) else {
        log("response body failed validation");
        return;
    };
    let models: Vec<Model> = models.into_iter().filter(|model| model.id.to_ascii_lowercase().contains("claude") || model.id.to_ascii_lowercase().contains("anthropic")).collect();
    if models.is_empty() {
        log("0 usable models after filter");
        return;
    }
    if cached().is_some_and(|cache| cache.base_url == base && cache.models == models) {
        return;
    }
    let path = cache_path();
    let text = json!({
        "baseUrl": base,
        "fetchedAt": chrono::Utc::now().timestamp_millis(),
        "models": models.iter().map(Model::to_json).collect::<Vec<_>>(),
    })
    .to_string();
    let written = crate::config::write_private_atomic(&path, text.as_bytes());
    match written {
        Ok(()) => {
            *READ.lock().unwrap_or_else(|error| error.into_inner()) = None;
            log(&format!("cached {} models", models.len()));
        }
        Err(error) => log(&format!("failed: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_models_become_picker_rows() {
        let parsed = parse_cache(
            r#"{"baseUrl":"https://gw.example","fetchedAt":1,"models":[
                {"id":"claude-gw-1","display_name":"Gateway One","description":"Routed through the team gateway","extra":1},
                {"id":"anthropic.claude-x","display_name":null},
                {"id":"claude-long","description":"word word word word word word word word word word word word word word word word word word word word word word"}]}"#,
        )
        .unwrap();
        assert_eq!(parsed.models[1].display_name.as_deref(), Some(""));
        let rows: Vec<(String, String, String)> = parsed.models.iter().map(row).map(|row| (row.value, row.label, row.desc)).collect();
        assert_eq!(rows[0], ("claude-gw-1".into(), "Gateway One".into(), "Routed through the team gateway".into()));
        assert_eq!(rows[1], ("anthropic.claude-x".into(), "anthropic.claude-x".into(), "From gateway".into()));
        assert_eq!(rows[2].2.chars().count(), 95);
        assert!(rows[2].2.ends_with("word\u{2026}"));
        assert_eq!(parse_cache(r#"{"baseUrl":"x","fetchedAt":1,"models":[{"id":5}]}"#), None);
    }

    #[tokio::test]
    async fn gateway_discovery_rejects_a_different_port_before_connecting() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let api = crate::api::ApiClient::feedback_test_client("http://127.0.0.1:9".into());
        let result = api.gateway_models(&base, Duration::from_secs(5)).await;
        assert_eq!(result, Err("skipped: gateway does not match credential origin".to_string()));
        assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn the_gateway_is_asked_for_its_models_without_following_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut heads = Vec::new();
            for answer in [
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"data\":[{\"id\":\"claude-gw\",\"other\":1}]}",
                "HTTP/1.1 500 Oops\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0; 4096];
                while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0);
                    bytes.extend_from_slice(&chunk[..count]);
                }
                heads.push(String::from_utf8_lossy(&bytes).to_ascii_lowercase());
                socket.write_all(answer.as_bytes()).await.unwrap();
            }
            heads
        });
        let api = crate::api::ApiClient::feedback_test_client(format!("http://{address}"));
        let base = format!("http://{address}/");
        let limit = Duration::from_secs(5);
        let body = api.gateway_models(&base, limit).await.unwrap();
        assert_eq!(body["data"][0]["id"], "claude-gw");
        assert_eq!(api.gateway_models(&base, limit).await, Err("non-OK status 500".to_string()));
        assert!(api.gateway_models(&base, limit).await.unwrap_err().starts_with("failed: "));
        let heads = server.await.unwrap();
        assert!(heads[0].starts_with("get /v1/models?limit=1000 http/1.1\r\n"), "{}", heads[0]);
        assert!(heads[0].contains("\r\nx-api-key: dummy\r\n"));
        assert!(heads[0].contains("\r\nanthropic-version: 2023-06-01\r\n"));
        assert!(heads[0].contains(&format!("\r\nuser-agent: claude-code/{}\r\n", crate::config::VERSION)));
        assert!(!heads[0].contains("\r\nauthorization:"));
    }
}
