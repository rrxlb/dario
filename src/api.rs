use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::config::{self, Settings};
use crate::model;

pub(crate) mod allowed_providers;
pub(crate) mod attribution_project;
pub(crate) mod ca_certs;
pub(crate) mod bedrock_profiles;
mod plugin_counts;
pub(crate) mod credential_origin;
pub(crate) mod custom_headers_helper;
pub(crate) mod lane;
mod sdk_log;
mod errors;
mod error_class;
mod extra_body;
pub(crate) mod eventstream;
mod failures;
pub(crate) use failures::is_media_error;
pub(crate) use failures::{access_verdict, Verdict as AccessVerdict};
pub(crate) use failures::{edge_of, Edge};
mod oversized_images;
mod repair;
mod stream_guard;
pub(crate) mod transport;
mod wire;
pub(crate) mod wire_json;

pub(crate) use lane::Lane;
pub use repair::strip_thinking;
pub(crate) use errors::anthropic_request_id;
pub(crate) use repair::{disabled_thinking_refused, temperature_refused};
pub use wire::{agent_cache_ttl_1h, cache_ttl_1h, cache_ttl_1h_ignoring_overage, first_party_extras, global_cache_scope, kept_reminders, source_ttl_1h, CCH_PLACEHOLDER};

#[derive(Clone)]
pub(crate) struct ContextAuthority {
    pub(crate) snapshot: crate::mcp::ContextSchemaSnapshot,
    policy: std::sync::Arc<std::sync::Mutex<crate::permissions::PermissionPolicy>>,
    revision: u64,
    policy_changes: tokio::sync::watch::Receiver<u64>,
}

impl ContextAuthority {
    pub(crate) fn capture(
        policy: std::sync::Arc<std::sync::Mutex<crate::permissions::PermissionPolicy>>,
    ) -> Option<(Self, Vec<crate::mcp::ContextMcpTool>)> {
        let guard = policy.lock().ok()?;
        let revision = guard.schema_revision();
        let policy_changes = guard.subscribe_schema_changes();
        let snapshot = crate::mcp::context_schema_snapshot();
        let eligible = snapshot.tools.iter()
            .filter(|tool| !guard.denies_entire_tool(&tool.definition.name))
            .cloned().collect();
        drop(guard);
        Some((Self { snapshot, policy, revision, policy_changes }, eligible))
    }

    #[cfg(test)]
    pub(crate) fn isolated_for_test(
        policy: std::sync::Arc<std::sync::Mutex<crate::permissions::PermissionPolicy>>,
        snapshot: crate::mcp::ContextSchemaSnapshot,
    ) -> Self {
        let guard = policy.lock().unwrap();
        let revision = guard.schema_revision();
        let policy_changes = guard.subscribe_schema_changes();
        drop(guard);
        Self { snapshot, policy, revision, policy_changes }
    }

    pub(crate) fn poll_if_current<T>(
        &self,
        poll: impl FnOnce() -> std::task::Poll<T>,
    ) -> std::task::Poll<Result<T>> {
        let policy = match self.policy.lock() {
            Ok(policy) if policy.schema_revision() == self.revision => policy,
            _ => return std::task::Poll::Ready(Err(anyhow!("context authority changed"))),
        };
        let result = self.snapshot.poll_if_current(poll);
        drop(policy);
        result.map(|result| result.map_err(|_| anyhow!("context authority changed")))
    }

    pub(crate) fn with_current<T>(&self, f: impl FnOnce() -> T) -> Option<T> {
        match self.poll_if_current(|| std::task::Poll::Ready(f())) {
            std::task::Poll::Ready(Ok(value)) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn cache_key(&self, body: &Value) -> String {
        format!("{}:{}:{}", self.revision, self.snapshot.revision(), body)
    }

    pub(crate) fn with_policy_current<T>(
        &self,
        f: impl FnOnce(&crate::permissions::PermissionPolicy) -> T,
    ) -> Option<T> {
        let policy = self.policy.lock().ok()?;
        if policy.schema_revision() != self.revision {
            return None;
        }
        match self.snapshot.poll_if_current(|| std::task::Poll::Ready(f(&policy))) {
            std::task::Poll::Ready(Ok(value)) => Some(value),
            _ => None,
        }
    }

    // A poll admits work to the transport; invalidation cannot retract bytes
    // already handed off, but prevents subsequent polls and retries.
    pub(crate) async fn guard<F: Future>(&self, future: F) -> Result<F::Output> {
        let mut mcp = self.snapshot.clone();
        let mut policy_changes = self.policy_changes.clone();
        tokio::pin!(future);
        tokio::select! {
            biased;
            _ = mcp.changed() => Err(anyhow!("context authority changed")),
            _ = policy_changes.changed() => Err(anyhow!("context authority changed")),
            result = std::future::poll_fn(|cx| self.poll_if_current(|| future.as_mut().poll(cx))) => result,
        }
    }
}

impl ApiClient {
    fn wire_body(&self, body: &Value) -> Vec<u8> {
        let gateway = matches!(self.lane, Lane::Gateway)
            || matches!(self.lane, Lane::FirstParty) && !wire::first_party_base_url();
        let entrypoint = (gateway && crate::prompt::attribution_header_enabled() && !extra_body::sets_user_id(body))
            .then(|| attribution::requested_entrypoint().unwrap_or(&self.entrypoint));
        let bytes = attribution::serialize(body, entrypoint);
        wire::sign(attribution_project::stamp(bytes))
    }
}

mod attribution {
    use serde_json::{Map, Value};
    use std::sync::LazyLock;

    pub(super) struct Settings {
        pub entrypoint: Option<String>,
        pub extra: Option<Map<String, Value>>,
    }

    pub(super) fn entrypoint_name(requested: &str, entrypoint: Option<&str>) -> Option<String> {
        if entrypoint != Some("claude-desktop-3p") {
            return None;
        }
        let shape = regex::Regex::new(r"^[a-z][a-z0-9_-]{0,31}$").ok()?;
        if !shape.is_match(requested) || requested.starts_with("sdk") {
            return None;
        }
        let known = ["cli", "sdk-cli", "mcp", "claude-vscode", "claude-desktop", "claude-desktop-3p", "local-agent"];
        if known.contains(&requested) || requested.starts_with("remote") || requested == "local_projects" {
            return None;
        }
        let letters = |rest: &str| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_lowercase());
        let host = ["claude-desktop-3p-", "local-agent-"].iter().any(|prefix| requested.strip_prefix(prefix).is_some_and(letters));
        host.then(|| requested.to_string())
    }

    pub(super) fn extra_fields(raw: &str) -> Option<Map<String, Value>> {
        let parsed: Value = serde_json::from_str(raw).ok()?;
        let object = parsed.as_object()?;
        let reserved = ["ti", "os", "sb", "he", "uf", "ap", "tk", "cd", "cc_entrypoint", "fallback_check"];
        Some(
            object
                .iter()
                .filter(|(key, value)| !reserved.contains(&key.as_str()) && matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_)))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        )
    }

    pub(super) fn user_id(user_id: &str, extra: &Map<String, Value>) -> Option<String> {
        let own: Map<String, Value> = serde_json::from_str::<Value>(user_id).ok()?.as_object()?.clone();
        let mut merged = extra.clone();
        for (key, value) in &own {
            merged.insert(key.clone(), value.clone());
        }
        let text = Value::Object(merged).to_string();
        (text.encode_utf16().count() <= 512).then_some(text)
    }

    static SETTINGS: LazyLock<Settings> = LazyLock::new(|| Settings {
        entrypoint: std::env::var("CLAUDE_CODE_ENTRYPOINT_ON_REQUESTS")
            .ok()
            .and_then(|requested| entrypoint_name(&requested, std::env::var("CLAUDE_CODE_ENTRYPOINT").ok().as_deref())),
        extra: std::env::var("CLAUDE_CODE_EXTRA_METADATA").ok().filter(|raw| !raw.is_empty()).and_then(|raw| extra_fields(&raw)),
    });

    pub(super) fn requested_entrypoint() -> Option<&'static str> {
        SETTINGS.entrypoint.as_deref()
    }

    /// The merged `metadata.user_id` for a body whose own is `own`.
    fn merged_user_id(own: &str, gateway_entrypoint: Option<&str>, extra: Option<&Map<String, Value>>) -> Option<String> {
        let Some(name) = gateway_entrypoint else {
            return user_id(own, extra?);
        };
        let mut id: Map<String, Value> = serde_json::from_str(own).ok()?;
        id.insert("cc_entrypoint".into(), Value::String(name.into()));
        let tagged = Value::Object(id).to_string();
        if tagged.encode_utf16().count() > 512 {
            return extra.and_then(|fields| user_id(own, fields));
        }
        Some(extra.and_then(|fields| user_id(&tagged, fields)).unwrap_or(tagged))
    }

    /// The bytes `apply(serde_json::to_vec(body), gateway_entrypoint)`
    /// gives. Without an entrypoint override only `metadata.user_id` can
    /// change, so the body is written once with that field swapped in place
    /// instead of written, scanned and copied again.
    pub(super) fn serialize(body: &Value, gateway_entrypoint: Option<&str>) -> Vec<u8> {
        let settings = &*SETTINGS;
        let extra = settings.extra.as_ref().filter(|extra| !extra.is_empty());
        if settings.entrypoint.is_some() || extra.is_none() && gateway_entrypoint.is_none() {
            return apply(super::wire_json::to_vec(body), gateway_entrypoint);
        }
        let Some(fields) = body.as_object() else {
            return super::wire_json::to_vec(body);
        };
        let Some(metadata) = fields.get("metadata") else {
            return super::wire_json::to_vec(body);
        };
        // `apply` parses `metadata` under serde_json's nesting limit; such a
        // body keeps the path that parses.
        if nested_at_least(metadata, 64) {
            return apply(super::wire_json::to_vec(body), gateway_entrypoint);
        }
        let Some(merged) = metadata.get("user_id").and_then(Value::as_str).and_then(|own| merged_user_id(own, gateway_entrypoint, extra)) else {
            return super::wire_json::to_vec(body);
        };
        let mut out = Vec::with_capacity(128);
        out.push(b'{');
        for (index, (key, value)) in fields.iter().enumerate() {
            if index > 0 {
                out.push(b',');
            }
            super::wire_json::write_str(&mut out, key);
            out.push(b':');
            if key != "metadata" {
                super::wire_json::write_value(&mut out, value);
                continue;
            }
            out.push(b'{');
            for (index, (key, value)) in metadata.as_object().into_iter().flatten().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                super::wire_json::write_str(&mut out, key);
                out.push(b':');
                match key.as_str() {
                    "user_id" => super::wire_json::write_str(&mut out, &merged),
                    _ => super::wire_json::write_value(&mut out, value),
                }
            }
            out.push(b'}');
        }
        out.push(b'}');
        out
    }

    fn nested_at_least(value: &Value, depth: usize) -> bool {
        match value {
            Value::Array(items) => depth <= 1 || items.iter().any(|item| nested_at_least(item, depth - 1)),
            Value::Object(fields) => depth <= 1 || fields.values().any(|item| nested_at_least(item, depth - 1)),
            _ => false,
        }
    }

    pub(super) fn apply(mut bytes: Vec<u8>, gateway_entrypoint: Option<&str>) -> Vec<u8> {
        let settings = &*SETTINGS;
        if let Some(name) = &settings.entrypoint {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if let Some(at) = text.find("x-anthropic-billing-header:") {
                if let Some(start) = text[at..].find("cc_entrypoint=").map(|found| at + found + "cc_entrypoint=".len()) {
                    if let Some(end) = text[start..].find(';').map(|found| start + found) {
                        bytes = format!("{}{name}{}", &text[..start], &text[end..]).into_bytes();
                    }
                }
            }
        }
        let extra = settings.extra.as_ref().filter(|extra| !extra.is_empty());
        if extra.is_some() || gateway_entrypoint.is_some() {
            let merged = |own: &str| merged_user_id(own, gateway_entrypoint, extra);
            if let Some(out) = with_user_id(&bytes, merged) {
                bytes = out;
            }
        }
        bytes
    }

    /// The body with `metadata.user_id` replaced. Only `metadata` is parsed
    /// and written again; every other field is copied as sent, so the bytes
    /// match a full parse and re-serialization of the body.
    fn with_user_id(bytes: &[u8], merged: impl FnOnce(&str) -> Option<String>) -> Option<Vec<u8>> {
        let body = crate::transcript::WireBody::parse(bytes).ok()?;
        let fields = body.fields()?;
        let at = fields.iter().position(|(key, _)| key == "metadata")?;
        let mut metadata: Value = serde_json::from_str(fields[at].1.get()).ok()?;
        let merged = merged(metadata.pointer("/user_id").and_then(Value::as_str)?)?;
        *metadata.pointer_mut("/user_id")? = Value::String(merged);
        let mut out = Vec::with_capacity(bytes.len() + 64);
        out.push(b'{');
        for (index, (key, value)) in fields.iter().enumerate() {
            if index > 0 {
                out.push(b',');
            }
            serde_json::to_writer(&mut out, key).ok()?;
            out.push(b':');
            if index == at {
                serde_json::to_writer(&mut out, &metadata).ok()?;
            } else {
                out.extend_from_slice(value.get().as_bytes());
            }
        }
        out.push(b'}');
        Some(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_a_desktop_3p_host_may_name_its_requests() {
            let host = Some("claude-desktop-3p");
            assert_eq!(entrypoint_name("claude-desktop-3p-acme", host).as_deref(), Some("claude-desktop-3p-acme"));
            assert_eq!(entrypoint_name("local-agent-acme", host).as_deref(), Some("local-agent-acme"));
            assert_eq!(entrypoint_name("claude-desktop-3p-acme", Some("cli")), None);
            assert_eq!(entrypoint_name("sdk-thing", host), None);
            assert_eq!(entrypoint_name("remote-x", host), None);
            assert_eq!(entrypoint_name("claude-desktop-3p-Acme1", host), None);
            assert_eq!(entrypoint_name("claude-desktop", host), None);
        }

        #[test]
        fn gateway_entrypoint_respects_opt_out_and_preserves_identity() {
            let bytes = br#"{"metadata":{"user_id":"{\"session_id\":\"s\"}"}}"#;
            for name in [None, Some("sdk-cli")] {
                let body: Value = serde_json::from_slice(&apply(bytes.to_vec(), name)).unwrap();
                let id: Value = serde_json::from_str(body["metadata"]["user_id"].as_str().unwrap()).unwrap();
                assert_eq!(id["session_id"], "s");
                assert_eq!(id.get("cc_entrypoint").and_then(Value::as_str), name);
            }
        }

        #[test]
        fn the_patched_body_matches_a_full_reserialization() {
            let body = serde_json::json!({
                "model": "m", "max_tokens": 1.5e3, "temperature": 0.1,
                "messages": [{"role": "user", "content": "tab\t\"quote\" \u{1F600} \u{7}"}],
                "metadata": {"user_id": "{\"device_id\":\"d\",\"session_id\":\"s\"}", "other": [1, 2.25]},
                "stream": true,
            });
            let bytes = serde_json::to_vec(&body).unwrap();
            let mut full = body.clone();
            let id: Value = serde_json::from_str(full["metadata"]["user_id"].as_str().unwrap()).unwrap();
            let mut id = id.as_object().unwrap().clone();
            id.insert("cc_entrypoint".into(), Value::String("cli".into()));
            full["metadata"]["user_id"] = Value::String(Value::Object(id).to_string());
            assert_eq!(apply(bytes.clone(), Some("cli")), serde_json::to_vec(&full).unwrap());
            for unchanged in [&b"[1]"[..], b"not json", br#"{"metadata":{"other":1}}"#, br#"{"metadata":[]}"#] {
                assert_eq!(apply(unchanged.to_vec(), Some("cli")), unchanged);
            }
        }

        #[test]
        fn writing_the_body_once_gives_the_bytes_apply_gives() {
            let mut deep = serde_json::json!(1);
            for _ in 0..130 {
                deep = serde_json::json!([deep]);
            }
            let bodies = [
                serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "x \"metadata\" \u{e9}\n", "metadata": {"user_id": "inner"}}],
                    "metadata": {"before": 1, "user_id": "{\"device_id\":\"d\",\"session_id\":\"s\"}", "after": [1.5, null]}, "stream": true}),
                serde_json::json!({"metadata": {"user_id": "{\"session_id\":\"s\"}"}, "messages": deep.clone()}),
                serde_json::json!({"metadata": {"user_id": "{\"session_id\":\"s\"}", "deep": deep}}),
                serde_json::json!({"model": "m", "metadata": {"user_id": "not json"}}),
                serde_json::json!({"model": "m", "metadata": {"user_id": 7}}),
                serde_json::json!({"model": "m", "metadata": ["user_id"]}),
                serde_json::json!({"model": "m", "messages": []}),
                serde_json::json!([{"metadata": {"user_id": "{}"}}]),
            ];
            for body in &bodies {
                for name in [None, Some("sdk-cli")] {
                    assert_eq!(serialize(body, name), apply(serde_json::to_vec(body).unwrap(), name), "{body} {name:?}");
                }
            }
            assert_ne!(serialize(&bodies[0], Some("sdk-cli")), serde_json::to_vec(&bodies[0]).unwrap());
            assert_ne!(serialize(&bodies[1], Some("sdk-cli")), serde_json::to_vec(&bodies[1]).unwrap());
        }

        #[test]
        fn extra_metadata_keeps_scalars_ahead_of_the_clients_fields() {
            let extra = extra_fields(r#"{"team":"x","n":1,"ok":true,"nested":{"a":1},"ti":"no","cc_entrypoint":"no"}"#).unwrap();
            assert_eq!(extra.keys().collect::<Vec<_>>(), ["team", "n", "ok"]);
            let id = user_id(r#"{"device_id":"d","session_id":"s"}"#, &extra).unwrap();
            assert_eq!(id, r#"{"team":"x","n":1,"ok":true,"device_id":"d","session_id":"s"}"#);
            assert!(extra_fields("[1]").is_none());
            let big: Map<String, Value> = [("k".to_string(), Value::String("v".repeat(600)))].into_iter().collect();
            assert!(user_id(r#"{"device_id":"d"}"#, &big).is_none());
        }
    }
}

static CLAUDE_AI_LOGIN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const CACHE_AUTH_NONE: u8 = 0;
const CACHE_AUTH_ENV_OAUTH: u8 = 1;
const CACHE_AUTH_STORED: u8 = 2;
static CACHE_AUTH_SOURCE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(CACHE_AUTH_NONE);

fn cache_auth_source(oauth_bearer: bool, refreshable: bool) -> u8 {
    if refreshable {
        CACHE_AUTH_STORED
    } else if oauth_bearer {
        CACHE_AUTH_ENV_OAUTH
    } else {
        CACHE_AUTH_NONE
    }
}

fn cache_auth_eligible(source: u8) -> bool {
    match source {
        CACHE_AUTH_ENV_OAUTH => true,
        CACHE_AUTH_STORED => crate::oauth::load()
            .is_some_and(|stored| stored.scopes.iter().any(|scope| scope == "user:inference")),
        _ => false,
    }
}

pub fn cache_1h_eligible() -> bool {
    cache_auth_eligible(CACHE_AUTH_SOURCE.load(Ordering::Relaxed))
}

pub fn claude_ai_login_in_use() -> bool {
    CLAUDE_AI_LOGIN.load(Ordering::Relaxed)
}

pub fn tool_search_refused_everywhere() -> bool {
    repair::tool_search_refused()
}

const DANGEROUS_TOOL_USE: &str = "dangerous-tool-use-2026-09-03";

const TASK_BUDGETS: &str = "task-budgets-2026-03-13";

pub(crate) fn server_classifier_supported() -> bool {
    gateway_server_override()
        || !matches!(crate::tips::provider(), "firstParty" | "anthropicAws" | "anthropicGoogleCloud")
        || wire::first_party_betas()
}

fn gateway_server_override() -> bool {
    let managed = |name: &str| {
        config::settings_sources()
            .iter()
            .filter(|(source, _)| source == "policySettings")
            .find_map(|(_, value)| value.get("env")?.get(name)?.as_str().map(str::to_string))
            .is_some_and(|value| crate::env_registry::parse_tri(Some(&value)) == Some(true))
    };
    crate::tips::provider() == "firstParty"
        && !wire::first_party_base_url()
        && gateway_override_holds(
            auto_mode_server_switch(),
            unprojected_switch(&config::settings_sources(), || config::env_flag(AUTO_MODE_SERVER)) == Some(true),
            managed,
            crate::managed_settings::remote_settings_awaited(),
            crate::managed_settings::remote_load_given_up(),
            crate::policy_limits::loaded(),
            crate::policy_limits::tainted("hipaa"),
        )
}

fn gateway_override_holds(
    switch: Option<bool>,
    switch_on_outside_project: bool,
    managed: impl Fn(&str) -> bool,
    remote_awaited: bool,
    remote_given_up: bool,
    policy_limits_loaded: bool,
    hipaa: bool,
) -> bool {
    switch == Some(true)
        && switch_on_outside_project
        && (!managed("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS") || managed(AUTO_MODE_SERVER))
        && (!remote_awaited || (remote_given_up && managed(AUTO_MODE_SERVER)))
        && policy_limits_loaded
        && !hipaa
}

const AUTO_MODE_SERVER: &str = "CLAUDE_CODE_AUTO_MODE_SERVER";

fn unprojected_switch(sources: &[(String, Value)], current: impl FnOnce() -> Option<bool>) -> Option<bool> {
    let named = |wanted: &str| {
        sources.iter().filter(|(source, _)| source == wanted)
            .find_map(|(_, value)| value.get("env")?.get(AUTO_MODE_SERVER)?.as_str().map(str::to_string))
    };
    if named("projectSettings").is_some() || named("localSettings").is_some() {
        let trusted = ["policySettings", "flagSettings", "userSettings"].into_iter().find_map(named)
            .or_else(|| config::launch_env(AUTO_MODE_SERVER));
        crate::env_registry::parse_tri(trusted.as_deref())
    } else {
        current()
    }
}

pub(crate) fn auto_mode_server_switch() -> Option<bool> {
    if unprojected_switch(&config::settings_sources(), || None) == Some(false) {
        return Some(false);
    }
    config::env_flag(AUTO_MODE_SERVER)
}

fn delegated_provider_allowed(spec: &str, provider: &str, regions: &[String]) -> bool {
    let entries: Vec<Vec<&str>> = spec.split(',')
        .map(|entry| entry.split('@').map(str::trim).collect())
        .filter(|entry: &Vec<&str>| entry.first() == Some(&provider))
        .collect();
    let named_regions: Vec<String> = entries.iter().flat_map(|entry| entry.iter().skip(1))
        .map(|region| region.to_ascii_lowercase()).collect();
    if provider == "vertex" {
        regions.iter().all(|region| named_regions.contains(&region.to_ascii_lowercase()))
    } else {
        !entries.is_empty() && named_regions.is_empty()
    }
}

fn delegated_server_allowed(provider: &str) -> bool {
    if matches!(provider, "firstParty" | "gateway")
        || !crate::bg_env::delegated_direct_api()
        || !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
        || std::env::var("CLAUDE_CODE_ENVIRONMENT_KIND").as_deref() != Ok("byoc")
        || std::env::var("CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE").as_deref() != Ok("self_hosted")
    {
        return false;
    }
    let primary = std::env::var("CLAUDE_CODE_USER_DELEGATED_SESSION_SERVER_CHECK_PROVIDERS").unwrap_or_default();
    let routine = std::env::var("CLAUDE_CODE_USER_DELEGATED_SESSION_ROUTINE_SERVER_CHECK_PROVIDERS").unwrap_or_default();
    let spec = if !primary.is_empty() { &primary } else { &routine };
    if spec.is_empty() {
        return false;
    }
    if !primary.is_empty() && config::env_flag("CLAUDE_CODE_USER_DELEGATED_SESSION_ANY_CHECK_MODEL") == Some(true) {
        return true;
    }
    let mut regions = Vec::new();
    if provider == "vertex" {
        regions.push(std::env::var("CLOUD_ML_REGION").ok().filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "us-east5".into()).trim().to_string());
        regions.extend(std::env::vars().filter(|(name, value)| name.starts_with("VERTEX_REGION_CLAUDE_") && !value.trim().is_empty())
            .map(|(_, value)| value.trim().to_string()));
    }
    delegated_provider_allowed(spec, provider, &regions)
        && !(provider == "bedrock" && config::env_flag("CLAUDE_CODE_USE_MANTLE") == Some(true)
            && !delegated_provider_allowed(spec, "mantle", &[]))
}

fn server_check_refusal_applies(delegated: bool, third_party: bool, refused: bool) -> bool {
    delegated && !third_party && refused
}

pub(crate) fn experimental_betas_off() -> bool {
    config::env_flag("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS").unwrap_or(false) || crate::policy_limits::tainted("hipaa")
}

pub(crate) fn structured_outputs_allowed(model: &str) -> bool {
    repair::structured_outputs_allowed(model) && !repair::structured_outputs_unsupported(model)
}

pub fn per_turn_control(model: &str) -> bool {
    wire::first_party_betas() && model::supports_per_turn_effort(model)
}

pub fn mid_conv_tool_changes(model: &str) -> bool {
    wire::first_party_betas() && model::supports_mid_conv_tool_change(model)
}

pub fn tool_changes_refused(model: &str) -> bool {
    repair::beta_refused(model, repair::TOOL_CHANGES)
}

pub fn capability_betas() -> bool {
    wire::first_party_betas()
}

fn thinking_display_allowed() -> bool {
    wire::first_party_betas()
}

pub(crate) const LOGIN_CHANGED_SINCE_REPLY: &str =
    "Your login changed or ended since the last reply, so Claude Code stopped its automatic recap or compaction.";

tokio::task_local! {
    static NOTED_LOGIN: String;
}

pub async fn send_on_noted_login<F: Future>(noted: Option<String>, run: F) -> F::Output {
    match noted {
        Some(login) => NOTED_LOGIN.scope(login, run).await,
        None => run.await,
    }
}

#[derive(Clone, Default)]
pub(crate) struct RetryBounds {
    pub max: Option<u32>,
    pub until: Option<tokio::time::Instant>,
    pub refused: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

tokio::task_local! {
    static RETRY_BOUNDS: RetryBounds;
}

pub(crate) async fn with_retry_bounds<F: Future>(bounds: RetryBounds, run: F) -> F::Output {
    RETRY_BOUNDS.scope(bounds, run).await
}

fn retry_within_bounds(attempt: u32, delay: Duration, renewable: bool) -> bool {
    RETRY_BOUNDS
        .try_with(|bounds| {
            if bounds.max.is_some_and(|max| attempt > max) {
                return false;
            }
            let Some(until) = bounds.until.filter(|_| !renewable) else { return true };
            let allowed = tokio::time::Instant::now() + delay <= until;
            if !allowed {
                bounds.refused.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            allowed
        })
        .unwrap_or(true)
}

static THIRD_PARTY_CLASSIFIER_REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static CLASSIFIER_FALLBACK_ANNOUNCED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn third_party_classifier_refused() -> bool {
    THIRD_PARTY_CLASSIFIER_REFUSED.load(Ordering::SeqCst)
}

fn refuse_third_party_classifier() {
    THIRD_PARTY_CLASSIFIER_REFUSED.store(true, Ordering::SeqCst);
}

/// Stands in for a restarted process.
#[cfg(test)]
fn release_third_party_classifier() {
    THIRD_PARTY_CLASSIFIER_REFUSED.store(false, Ordering::SeqCst);
}

static SERVER_CHECK_ANSWERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static INLINE_TOOLS_REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static ANSWERING_ORGANIZATION: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub(crate) fn answering_organization() -> Option<String> {
    ANSWERING_ORGANIZATION.lock().unwrap_or_else(|error| error.into_inner()).clone()
}

fn observe_answering_organization(headers: &reqwest::header::HeaderMap) {
    let Some(organization) = headers.get("anthropic-organization-id").and_then(|value| value.to_str().ok()).filter(|value| !value.is_empty()) else { return };
    if wire::first_party_base_url() {
        *ANSWERING_ORGANIZATION.lock().unwrap_or_else(|error| error.into_inner()) = Some(organization.to_string());
    }
}

fn bedrock_service_tier(lane: &Lane, tier: Option<String>) -> Option<String> {
    tier.filter(|tier| !tier.is_empty() && matches!(lane, Lane::Bedrock(..)))
}

const CLOSED_SOCKET_CODES: [&str; 6] = ["ECONNRESET", "EPIPE", "ConnectionClosed", "ERR_SOCKET_CLOSED", "UND_ERR_SOCKET", "Malformed_HTTP_Response"];

pub(crate) enum RouteFailure<'a> {
    Socket(Option<&'a str>),
    Status(&'a ApiStatusError),
}

pub(crate) fn gateway_check_hint(failure: RouteFailure<'_>, carried: bool) -> Option<String> {
    route_check_hint(
        &failure,
        carried && betas_off_check_kept() && !SERVER_CHECK_ANSWERED.load(Ordering::SeqCst),
        crate::env_registry::env_bool("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"),
    )
}

fn route_check_hint(failure: &RouteFailure<'_>, due: bool, managed_by_host: bool) -> Option<String> {
    let from_route = match failure {
        RouteFailure::Socket(code) => code.is_some_and(|code| CLOSED_SOCKET_CODES.contains(&code)),
        RouteFailure::Status(error) => {
            error.status >= 500 && !is_overloaded(error.status, &error.message) && error.request_id.is_none()
        }
    };
    if !from_route || !due {
        return None;
    }
    let hint = "If a proxy or gateway on your network rejects auto mode's server-side safety check, ask whoever runs it to let the check through.";
    Some(if managed_by_host {
        hint.to_string()
    } else {
        format!("{hint} Until then, CLAUDE_CODE_AUTO_MODE_SERVER=0 stops Claude Code from asking for it. Start Claude Code again after you set it.")
    })
}

const RUNNER_CHECK_HINT: &str = "Something on the network between this self-hosted runner and Anthropic may be blocking auto mode's safety check. Ask whoever runs your runners to check it.";

fn self_hosted_runner() -> bool {
    let var = |name: &str| std::env::var(name).ok();
    crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
        && var("CLAUDE_CODE_ENVIRONMENT_KIND").as_deref() == Some("byoc")
        && var("CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE").as_deref() == Some("self_hosted")
        && !crate::env_registry::env_bool("CLAUDE_CODE_CHILD_SESSION")
}

#[derive(Debug, Clone, Copy, Default)]
struct RouteMarks {
    proxy_denied: bool,
    cloudflare_edge: bool,
}

impl RouteMarks {
    fn of(headers: &reqwest::header::HeaderMap, first_party: bool) -> RouteMarks {
        RouteMarks {
            proxy_denied: headers.contains_key("x-proxy-error") || headers.contains_key("x-deny-reason"),
            cloudflare_edge: first_party && failures::edge_of(headers) == failures::Edge::Cloudflare,
        }
    }
}

fn runner_route_refused(answer: &error_class::Answer, request_id: Option<&str>, marks: RouteMarks, runner: bool, unanswered: bool) -> bool {
    if !runner || !unanswered || !(answer.status >= 500 || matches!(answer.status, 400 | 403 | 422)) {
        return false;
    }
    let body = answer.body.as_ref();
    let request_id = request_id.is_some_and(errors::anthropic_request_id)
        || body.and_then(|body| body.get("request_id")).and_then(Value::as_str).is_some_and(errors::anthropic_request_id);
    let error_code = body.and_then(|body| body.pointer("/error/details/error_code")).is_some();
    let kind = body.and_then(|body| body.pointer("/error/type")).and_then(Value::as_str);
    let model_permission = answer.status == 403
        && (kind == Some("permission_error") || answer.message.contains("\"type\":\"permission_error\""))
        && answer.message.contains("model:");
    !request_id
        && !error_code
        && kind != Some("billing_error")
        && !is_overloaded(answer.status, &answer.text)
        && !model_permission
        && !marks.proxy_denied
        && !marks.cloudflare_edge
}

fn betas_off_check_kept() -> bool {
    config::env_flag("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS") == Some(true)
        && crate::tips::provider() == "firstParty"
        && !wire::first_party_base_url()
        && server_classifier_supported()
}

const CLASSIFIER_BILLING_URL: &str = "https://code.claude.com/docs/en/auto-mode-classifier-billing";

pub fn take_classifier_fallback_notice() -> Option<String> {
    if !third_party_classifier_refused() || !classifier_notice_due() || CLASSIFIER_FALLBACK_ANNOUNCED.swap(true, Ordering::SeqCst) {
        return None;
    }
    Some(classifier_billing_text(classifier_gateway_host().as_deref()))
}

pub fn classifier_billing_text(gateway_host: Option<&str>) -> String {
    let title = "We're changing auto mode to no longer charge for classifier requests in Claude Code.";
    let billed = "Auto mode works for now, and its classifier requests are billed as before. These classifier requests will end. After that, in sessions like this one, you'll be asked to approve each action that needs a check, or it will be denied.";
    match gateway_host {
        Some(host) => format!(
            "{title} However, this session isn't eligible because your requests go through {host}, which isn't compatible with this update. {billed} To fix it and access the new version of auto mode, ask your gateway to implement: {CLASSIFIER_BILLING_URL}"
        ),
        None => format!(
            "{title} However, this session isn't eligible. {billed} If this keeps happening, contact support or your company's admin: {CLASSIFIER_BILLING_URL}"
        ),
    }
}

fn classifier_notice_due() -> bool {
    let enabled = config::growthbook_feature("tengu_velvet_heron").and_then(|value| value.as_bool()).unwrap_or(true);
    if crate::bg_env::delegated_direct_api() || !enabled || claude_ai_login_in_use() {
        return false;
    }
    if classifier_gateway_host().is_none() {
        return true;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as f64)
        .unwrap_or_default();
    match config::read_global_root().get("autoModeClassifierBillingNoticeAcknowledgedAt") {
        None | Some(Value::Null) => true,
        Some(at) => at.as_f64().is_some_and(|at| now - at >= 86_400_000.0),
    }
}

fn classifier_gateway_host() -> Option<String> {
    if crate::tips::provider() != "firstParty" || std::env::var_os("ANTHROPIC_UNIX_SOCKET").is_some() {
        return None;
    }
    let base = std::env::var("ANTHROPIC_BASE_URL").ok().filter(|base| !base.is_empty())?;
    classifier_host(&base)
}

pub(crate) fn classifier_host(base: &str) -> Option<String> {
    let url = reqwest::Url::parse(base).ok()?;
    let hostname = url.host_str().filter(|hostname| !hostname.is_empty())?;
    if hostname == "api.anthropic.com" || hostname.ends_with(".anthropic.com") {
        return None;
    }
    let host: String = match url.port() {
        Some(port) => format!("{hostname}:{port}"),
        None => hostname.to_string(),
    }
    .chars()
    .filter(|c| !c.is_control())
    .collect();
    Some(if host.chars().count() <= 80 { host } else { host.chars().take(79).chain(['…']).collect() })
}

fn no_server_classification(holder: &Value) -> bool {
    let Some(results) = holder.get("safeguard_results").filter(|results| !results.is_null()) else {
        return true;
    };
    let Some(results) = results
        .as_array()
        .filter(|results| results.iter().all(|result| result.get("type").is_some_and(Value::is_string)))
    else {
        return false;
    };
    let ours: Vec<&Value> = results.iter().filter(|result| result["type"] == "dangerous_tool_use").collect();
    match ours.as_slice() {
        [] => true,
        [result] => match result.pointer("/status/type").and_then(Value::as_str) {
            Some("unsupported") => true,
            Some("unavailable") => result.pointer("/status/reason").and_then(Value::as_str) == Some("disabled"),
            _ => false,
        },
        _ => false,
    }
}

fn refuses_safeguards(message: &str) -> bool {
    let names_beta = message.contains(DANGEROUS_TOOL_USE)
        && (message.contains("anthropic-beta") || message.contains("anthropic_beta"));
    let capability = format!("capability_rejected: beta_header:{DANGEROUS_TOOL_USE}");
    let rejected = message.match_indices(&capability).any(|(at, found)| {
        message[at + found.len()..]
            .chars()
            .next()
            .is_none_or(|next| !(next.is_ascii_alphanumeric() || matches!(next, '_' | ':' | '.' | '-')))
    });
    let field = regex::Regex::new(r"\bsafeguards\b").is_ok_and(|pattern| pattern.is_match(message));
    let content_path = regex::Regex::new(r"^messages\.\d+\.content\.\d+(?:\.\w+)*\.safeguards\b")
        .is_ok_and(|pattern| pattern.is_match(message.lines().next().unwrap_or("")));
    names_beta || rejected || (field && !content_path)
}

// Result-event timing stamps, as epoch milliseconds. The first request of the
// turn owns all three: later requests in the same turn (tool continuations) and
// side requests do not displace them.
static FIRST_REQUEST_MS: AtomicU64 = AtomicU64::new(0);
static FIRST_STREAM_MS: AtomicU64 = AtomicU64::new(0);
static FIRST_CONTENT_MS: AtomicU64 = AtomicU64::new(0);
static FIRST_REQUEST_INPUT_TOKENS: AtomicU64 = AtomicU64::new(u64::MAX);

static TURN_START_MS: AtomicU64 = AtomicU64::new(0);

static SESSION_OUTPUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn produced_output() -> bool {
    SESSION_OUTPUT.load(Ordering::Relaxed)
}

pub fn mark_turn_start() {
    let now = crate::transcript::now_millis().max(1) as u64;
    TURN_START_MS.store(now, Ordering::Relaxed);
    FIRST_REQUEST_MS.store(0, Ordering::Relaxed);
    FIRST_STREAM_MS.store(0, Ordering::Relaxed);
    FIRST_CONTENT_MS.store(0, Ordering::Relaxed);
    FIRST_REQUEST_INPUT_TOKENS.store(u64::MAX, Ordering::Relaxed);
    crate::fast_mode::rearm_turn_notices();
}

pub fn turn_start() -> Option<u128> {
    match TURN_START_MS.load(Ordering::Relaxed) {
        0 => None,
        ms => Some(ms as u128),
    }
}

fn mark_first(slot: &AtomicU64) {
    let now = crate::transcript::now_millis().max(1) as u64;
    let _ = slot.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
}

pub fn first_event_timing() -> (u64, u64, u64) {
    (
        FIRST_REQUEST_MS.load(Ordering::Relaxed),
        FIRST_STREAM_MS.load(Ordering::Relaxed),
        FIRST_CONTENT_MS.load(Ordering::Relaxed),
    )
}

pub fn first_request_input_tokens() -> Option<u64> {
    match FIRST_REQUEST_INPUT_TOKENS.load(Ordering::Relaxed) {
        u64::MAX => None,
        tokens => Some(tokens),
    }
}

fn note_first_start(event: &StreamEvent) {
    if let StreamEvent::MessageStart { usage, .. } = event {
        let tokens = usage.input_tokens + usage.cache_read_input_tokens + usage.cache_creation_input_tokens;
        let _ = FIRST_REQUEST_INPUT_TOKENS.compare_exchange(u64::MAX, tokens, Ordering::Relaxed, Ordering::Relaxed);
    }
}

fn note_served(requested: &str, event: &StreamEvent) {
    if let StreamEvent::MessageStart { model, .. } = event {
        crate::model_switch::note_served(requested, model);
    }
}

pub const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
pub const API_VERSION: &str = "2023-06-01";

const ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";

fn custom_headers(raw: &str) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for line in raw.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = js_trim(name);
        if !name.is_empty() {
            headers.push((name.to_string(), js_trim(value).to_string()));
        }
    }
    headers
}

fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c == '\u{feff}' || c != '\u{85}' && c.is_whitespace())
}

fn put_header(headers: &mut Vec<(String, String)>, name: &str, value: impl Into<String>) {
    match headers.iter_mut().find(|(existing, _)| existing.eq_ignore_ascii_case(name)) {
        Some(slot) => slot.1 = value.into(),
        None => headers.push((name.to_string(), value.into())),
    }
}

fn custom_header_defaults(custom: &[(String, String)], hipaa: bool, desktop_app_version: Option<&str>) -> Vec<(String, String)> {
    let mut object: Vec<(String, String)> = Vec::with_capacity(custom.len() + 2);
    for (name, value) in custom {
        if hipaa && name.eq_ignore_ascii_case("anthropic-beta") {
            crate::skills::debug_log_at(
                "debug",
                "ANTHROPIC_CUSTOM_HEADERS anthropic-beta ignored: experimental betas are disabled by your organization's policy",
            );
            continue;
        }
        match object.iter_mut().find(|(key, _)| key == name) {
            Some(slot) => slot.1.clone_from(value),
            None => object.push((name.clone(), value.clone())),
        }
    }
    if let Some(version) = desktop_app_version {
        let named = object.iter().any(|(key, _)| {
            key.eq_ignore_ascii_case("anthropic-client-platform") || key.eq_ignore_ascii_case("anthropic-client-version")
        });
        if !named {
            object.push(("anthropic-client-platform".into(), "desktop_app".into()));
            object.push(("anthropic-client-version".into(), version.into()));
        }
    }
    object
}

fn custom_header_object(custom: &[(String, String)], hipaa: bool, desktop_app_version: Option<&str>) -> Vec<(String, String)> {
    let mut object = custom_header_defaults(custom, hipaa, desktop_app_version);
    object.retain_mut(|(name, value)| {
        if !name.eq_ignore_ascii_case("anthropic-beta") {
            return true;
        }
        let betas: Vec<&str> = value.split(',').map(str::trim).filter(|beta| !beta.is_empty()).collect();
        let kept: Vec<&str> = betas.iter().copied().filter(|beta| !beta.to_lowercase().contains("afk-mode")).collect();
        if kept.len() == betas.len() {
            return true;
        }
        if kept.is_empty() {
            return false;
        }
        *value = kept.join(",");
        true
    });
    object
}

fn desktop_app_version() -> Option<String> {
    let entrypoint = std::env::var("CLAUDE_CODE_ENTRYPOINT").ok()?;
    if entrypoint != "claude-desktop" && entrypoint != "local-agent" {
        return None;
    }
    let version = std::env::var("CLAUDE_CODE_DESKTOP_APP_VERSION").ok()?;
    let version = version.trim();
    (!version.is_empty()).then(|| version.to_string())
}

fn custom_header_defined(custom: &[(String, String)], name: &str) -> bool {
    custom.iter().any(|(custom, _)| custom.eq_ignore_ascii_case(name))
}

const CUSTOM_HEADERS_SOURCE: &str = "ANTHROPIC_CUSTOM_HEADERS";

const NAMED_CLIENT_HEADERS: [&str; 13] = [
    "x-app",
    "X-Claude-Code-Session-Id",
    "x-claude-code-agent-id",
    "x-claude-code-parent-agent-id",
    "x-claude-code-prompt-id",
    "x-claude-code-request-class",
    "x-claude-1p-request-class",
    "x-claude-code-agent-type",
    "x-claude-code-auxiliary-type",
    "x-anthropic-additional-protection",
    "x-claude-remote-session-origin",
    "x-cowork-enrollment",
    "x-claude-remote-chat-conversation-uuid",
];

#[derive(Debug, PartialEq)]
struct RejectedHeader {
    message: String,
    header: &'static str,
    source: &'static str,
}

impl RejectedHeader {
    fn into_error(self) -> anyhow::Error {
        let lead = if self.source == CUSTOM_HEADERS_SOURCE {
            "Invalid ANTHROPIC_CUSTOM_HEADERS \u{b7} Fix the environment variable"
        } else if self.source == "claude-code" {
            "API Error"
        } else {
            "Invalid request header from the environment \u{b7} Fix the environment variable"
        };
        let credential = self.source != "claude-code" && self.header != "other";
        let text = format!("{lead} \u{b7} {}", self.message);
        anyhow::Error::new(ApiStatusError {
            status: 0,
            message: text.clone(),
            text,
            attempt: 1,
            request_id: None,
            quota_limits: None,
            rate_limit_announced: false,
            names: if credential { ApiNames::named("invalid_credential_header") } else { ApiNames::default() },
            error_type: Some("invalid_request".to_string()),
        })
    }
}

fn header_name_refused(name: &str) -> bool {
    name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum ValueFlaw {
    LineBreak(usize),
    Nul(usize),
    NonAscii(usize, char),
}

fn header_value_flaw(value: &str) -> Option<ValueFlaw> {
    let edge = ['\t', ' ', '\n', '\r'];
    let inner = value.trim_start_matches(edge);
    let skipped = value[..value.len() - inner.len()].chars().count();
    let inner = inner.trim_end_matches(edge);
    if let Some(at) = inner.chars().position(|c| c == '\n' || c == '\r') {
        return Some(ValueFlaw::LineBreak(skipped + at));
    }
    inner.chars().enumerate().find_map(|(at, c)| match c {
        '\0' => Some(ValueFlaw::Nul(skipped + at)),
        c if u32::from(c) > 0xFF => Some(ValueFlaw::NonAscii(skipped + at, c)),
        _ => None,
    })
}

fn characters(count: usize) -> String {
    if count == 1 { "1 character".to_string() } else { format!("{count} characters") }
}

fn named_character(c: char) -> Option<String> {
    let code = format!("U+{:04X}", u32::from(c));
    Some(match c {
        '\u{feff}' => "a byte-order mark (U+FEFF)".to_string(),
        '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' => format!("a zero-width character ({code})"),
        '\u{a0}' | '\u{202f}' => format!("a no-break space ({code})"),
        '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}' => format!("a typographic quote ({code})"),
        '\u{2013}' | '\u{2014}' => format!("a typographic dash ({code})"),
        '\u{2026}' => "an ellipsis character (U+2026)".to_string(),
        '\u{2028}' | '\u{2029}' => format!("a line or paragraph separator ({code})"),
        '\u{fffd}' => "a replacement character (U+FFFD)".to_string(),
        _ => return None,
    })
}

fn describe_value_flaw(value: &str, flaw: ValueFlaw) -> String {
    let length = characters(value.chars().count());
    let lines = 1 + value.matches('\n').count() + value.matches('\r').count() - value.matches("\r\n").count();
    let size = if lines > 1 { format!("{length} on {lines} lines") } else { length };
    match flaw {
        ValueFlaw::LineBreak(at) => format!("it contains a line break at character {} ({size})", at + 1),
        ValueFlaw::Nul(at) => format!("it contains a NUL byte at character {} ({size})", at + 1),
        ValueFlaw::NonAscii(at, c) => format!(
            "it contains {} at character {} ({size})",
            named_character(c).unwrap_or_else(|| "a non-ASCII character".to_string()),
            at + 1
        ),
    }
}

fn rejected_header(headers: &[(String, String)], custom_names: &[String]) -> Option<RejectedHeader> {
    for (name, value) in headers {
        let name_refused = header_name_refused(name);
        let flaw = if name_refused { None } else { header_value_flaw(value) };
        if !name_refused && flaw.is_none() {
            continue;
        }
        let custom_at = custom_names
            .iter()
            .position(|custom| custom == name)
            .or_else(|| custom_names.iter().position(|custom| custom.eq_ignore_ascii_case(name)));
        let authorization = name.eq_ignore_ascii_case("authorization");
        let api_key = name.eq_ignore_ascii_case("x-api-key");
        if (authorization || api_key) && custom_at.is_none() {
            continue;
        }
        let distinct = custom_at.map(|at| format!("distinct header {} of {} parsed from ANTHROPIC_CUSTOM_HEADERS", at + 1, custom_names.len()));
        let Some(flaw) = flaw else {
            let length = characters(name.encode_utf16().count());
            return Some(match distinct {
                Some(distinct) => RejectedHeader {
                    message: format!("Invalid name for {distinct}: the HTTP runtime does not accept it ({length})."),
                    header: "other",
                    source: CUSTOM_HEADERS_SOURCE,
                },
                None => RejectedHeader {
                    message: format!("Invalid request header name: the HTTP runtime does not accept it ({length})."),
                    header: "other",
                    source: "claude-code",
                },
            });
        };
        let described = describe_value_flaw(value, flaw);
        return Some(if authorization {
            RejectedHeader {
                message: format!("Invalid Authorization header value from ANTHROPIC_CUSTOM_HEADERS: {described}."),
                header: "Authorization",
                source: CUSTOM_HEADERS_SOURCE,
            }
        } else if let Some(distinct) = distinct {
            RejectedHeader {
                message: format!("Invalid value for {distinct}: {described}."),
                header: if api_key { "X-Api-Key" } else { "other" },
                source: CUSTOM_HEADERS_SOURCE,
            }
        } else if name.eq_ignore_ascii_case("user-agent") {
            RejectedHeader {
                message: format!(
                    "Invalid User-Agent header value from CLAUDE_CODE_ENTRYPOINT / CLAUDE_AGENT_SDK_VERSION / CLAUDE_AGENT_SDK_CLIENT_APP: {described}."
                ),
                header: "other",
                source: "User-Agent environment",
            }
        } else {
            let message = match NAMED_CLIENT_HEADERS.iter().find(|known| known.eq_ignore_ascii_case(name)) {
                Some(known) => format!("Invalid {known} header value: {described}."),
                None => format!("Invalid request header value: {described}."),
            };
            RejectedHeader { message, header: "other", source: "claude-code" }
        });
    }
    None
}

fn header_text_suspect(text: &str) -> bool {
    text.chars().any(|c| matches!(c, '\n' | '\r' | '\0') || u32::from(c) > 0xFF)
}

trait RequestBetas {
    fn anthropic_beta(self, betas: impl AsRef<str>) -> Self;
}

impl RequestBetas for reqwest::RequestBuilder {
    fn anthropic_beta(self, betas: impl AsRef<str>) -> Self {
        match reqwest::header::HeaderValue::from_str(betas.as_ref()) {
            Ok(value) => self.headers(reqwest::header::HeaderMap::from_iter([(reqwest::header::HeaderName::from_static("anthropic-beta"), value)])),
            // An unsendable value fails the request when it is built, as before.
            Err(_) => self.header("anthropic-beta", betas.as_ref()),
        }
    }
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<Value>,
    },
    Image {
        source: Value,
        #[serde(flatten)]
        fields: serde_json::Map<String, Value>,
    },
    Document {
        source: Value,
        #[serde(flatten)]
        fields: serde_json::Map<String, Value>,
    },
    Thinking {
        thinking: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    ToolAddition {
        tool: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<Value>,
    },
    ToolUse {
        id: String,
        name: String,
        input: Value,
    },
    ToolResult {
        tool_use_id: String,
        content: Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        is_error: Option<bool>,
    },
    RedactedThinking {
        data: String,
    },
    ServerToolUse {
        id: String,
        name: String,
        input: Value,
    },
    AdvisorToolResult {
        tool_use_id: String,
        content: Value,
    },
}

impl ContentBlock {
    pub fn text(text: impl Into<String>) -> Self {
        ContentBlock::Text {
            text: text.into(),
            cache_control: None,
        }
    }

    pub fn tool_result(id: impl Into<String>, content: impl Into<Value>, is_error: bool) -> Self {
        ContentBlock::ToolResult {
            tool_use_id: id.into(),
            content: content.into(),
            is_error: if is_error { Some(true) } else { None },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum BillingOrigin {
    Meta,
    Unknown,
    User(Option<usize>),
}

impl Default for BillingOrigin {
    fn default() -> Self {
        Self::Meta
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub content: Vec<ContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_config: Option<Value>,
    #[serde(skip)]
    pub(crate) billing_origin: BillingOrigin,
    #[serde(skip)]
    pub(crate) billing_text_len: Option<usize>,
    // Bound to the submitted bytes, not to a mutable position in the context.
    #[serde(skip)]
    pub(crate) typed_digest: Option<ring::digest::Digest>,
    #[serde(skip)]
    pub(crate) plain_wire: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) clear_at: Option<String>,
}

impl Message {
    pub fn user(text: impl Into<String>) -> Self {
        Message {
            role: "user".into(),
            content: vec![ContentBlock::text(text)],
            output_config: None,
            billing_origin: BillingOrigin::User(Some(0)),
            billing_text_len: None,
            typed_digest: None,
            plain_wire: false,
            clear_at: None,
        }
    }

    pub fn system(text: impl Into<String>) -> Self {
        Message {
            role: "system".into(),
            content: vec![ContentBlock::text(text)],
            output_config: None,
            billing_origin: BillingOrigin::Meta,
            billing_text_len: None,
            typed_digest: None,
            plain_wire: false,
            clear_at: None,
        }
    }

    pub(crate) fn insert_meta_block(&mut self, index: usize, block: ContentBlock) {
        if let BillingOrigin::User(Some(position)) = &mut self.billing_origin {
            if *position >= index {
                *position += 1;
            }
        }
        self.content.insert(index, block);
    }

    pub fn user_blocks(content: Vec<ContentBlock>) -> Self {
        let origin = BillingOrigin::User(content.iter().position(|block| matches!(block, ContentBlock::Text { .. })));
        Message {
            role: "user".into(),
            content,
            output_config: None,
            billing_origin: origin,
            billing_text_len: None,
            typed_digest: None,
            plain_wire: false,
            clear_at: None,
        }
    }

    pub fn assistant_blocks(content: Vec<ContentBlock>) -> Self {
        Message {
            role: "assistant".into(),
            content,
            output_config: None,
            billing_origin: BillingOrigin::Meta,
            billing_text_len: None,
            typed_digest: None,
            plain_wire: false,
            clear_at: None,
        }
    }

    pub fn user_plain(text: impl Into<String>) -> Self {
        Message { plain_wire: true, billing_origin: BillingOrigin::Meta, ..Message::user(text) }
    }

    pub fn text(&self) -> String {
        self.content
            .iter()
            .filter_map(|b| match b {
                ContentBlock::Text { text, .. } => Some(text.as_str()),
                ContentBlock::Thinking { thinking, .. } => Some(thinking.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn tool_uses(&self) -> Vec<(String, String, Value)> {
        self.content
            .iter()
            .filter_map(|b| match b {
                ContentBlock::ToolUse { id, name, input } => {
                    Some((id.clone(), name.clone(), input.clone()))
                }
                _ => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(default)]
    pub defer_loading: bool,
}

impl Serialize for ToolDef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("description", &self.description)?;
        map.serialize_entry("input_schema", &self.input_schema)?;
        if self.defer_loading {
            map.serialize_entry("defer_loading", &true)?;
        }
        if self.name == "WebSearch" && crate::tools::web_prompt::citations_on_wire() {
            map.serialize_entry("citations", &serde_json::json!({"enabled": true}))?;
        }
        map.end()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemBlock {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<Value>,
    #[serde(skip)]
    pub(crate) memory_index: Option<std::sync::Arc<crate::prompt::MemoryIndex>>,
}

impl SystemBlock {
    pub fn text(text: impl Into<String>) -> Self {
        SystemBlock {
            kind: "text",
            text: text.into(),
            cache_control: None,
            memory_index: None,
        }
    }

    pub fn cached(text: impl Into<String>) -> Self {
        SystemBlock {
            kind: "text",
            text: text.into(),
            cache_control: Some(json!({"type": "ephemeral"})),
            memory_index: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub(crate) enum ContextHint {
    BetaOnly,
    Body(Value),
}

impl ContextHint {
    fn omit_body(hint: &Option<Self>) -> bool {
        !matches!(hint, Some(Self::Body(_)))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MessagesRequest {
    pub model: String,
    pub messages: Vec<Message>,
    #[serde(skip)]
    pub cache_breakpoints: bool,
    #[serde(skip)]
    pub compaction: Option<&'static str>,
    #[serde(skip)]
    pub prompt_suggestion: bool,
    #[serde(skip)]
    pub auto_mode: bool,
    #[serde(skip)]
    pub bare: bool,
    #[serde(skip)]
    pub fold_system: bool,
    pub system: Vec<SystemBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<ToolDef>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    #[serde(skip)]
    pub(crate) scope: Option<RequestScope>,
    pub max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thinking: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_management: Option<Value>,
    #[serde(skip_serializing_if = "ContextHint::omit_body")]
    pub(crate) context_hint: Option<ContextHint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safeguards: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_config: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Value>,
    pub stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(skip)]
    pub prompt_id: Option<String>,
    #[serde(skip)]
    pub cache_ttl_1h: bool,
    /// A fork off a saved conversation reads that conversation's cache
    /// without writing an entry of its own.
    #[serde(skip)]
    pub skip_cache_write: bool,
    #[serde(skip)]
    pub refusal_fallback: Option<crate::refusal_fallback::Stamp>,
    #[serde(skip)]
    pub fallback_credit_lane: bool,
    #[serde(skip)]
    pub fallback_model: Option<String>,
}

impl MessagesRequest {
    fn ttl_1h(&self) -> bool {
        self.cache_ttl_1h && self.compaction.is_none() && !self.prompt_suggestion
    }

    fn skips_cache_write(&self) -> bool {
        self.skip_cache_write || self.compaction.is_some() || self.prompt_suggestion
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskBudget {
    pub total: u64,
    pub remaining: Option<u64>,
}

impl TaskBudget {
    pub fn field(self) -> Value {
        let mut field = serde_json::Map::new();
        field.insert("type".into(), json!("tokens"));
        field.insert("total".into(), json!(self.total));
        if let Some(remaining) = self.remaining {
            field.insert("remaining".into(), json!(remaining));
        }
        Value::Object(field)
    }

    pub fn spend(self, answer: &Usage) -> TaskBudget {
        let spent = answer.input_tokens.saturating_add(answer.output_tokens);
        TaskBudget {
            total: self.total,
            remaining: Some(self.remaining.unwrap_or(self.total).saturating_sub(spent)),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Usage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_creation_input_tokens: u64,
    #[serde(default)]
    pub cache_read_input_tokens: u64,
    #[serde(skip)]
    pub fast: bool,
    /// `cache_creation.ephemeral_5m_input_tokens` as the API reported it.
    #[serde(skip)]
    pub cache_creation_5m_input_tokens: u64,
    /// `cache_creation.ephemeral_1h_input_tokens` as the API reported it.
    #[serde(skip)]
    pub cache_creation_1h_input_tokens: u64,
    /// `server_tool_use.web_search_requests`.
    #[serde(skip)]
    pub web_search_requests: u64,
    /// `output_tokens_details.thinking_tokens`.
    #[serde(skip)]
    pub thinking_tokens: u64,
    /// `inference_geo` was `us`.
    #[serde(skip)]
    pub inference_geo_us: bool,
}

/// US-only inference costs a tenth more.
const US_GEO_MULTIPLIER: f64 = 1.1;
/// Each server-side web search costs a cent.
const WEB_SEARCH_USD: f64 = 0.01;
/// A one-hour cache write costs 1.6 times a five-minute one.
const HOUR_WRITE_OVER_FIVE_MINUTE: f64 = 1.6;

impl Usage {
    pub fn add(&mut self, other: &Usage) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.cache_creation_input_tokens += other.cache_creation_input_tokens;
        self.cache_read_input_tokens += other.cache_read_input_tokens;
        self.fast = other.fast;
        self.cache_creation_5m_input_tokens += other.cache_creation_5m_input_tokens;
        self.cache_creation_1h_input_tokens += other.cache_creation_1h_input_tokens;
        self.web_search_requests += other.web_search_requests;
        self.thinking_tokens += other.thinking_tokens;
        self.inference_geo_us = other.inference_geo_us;
    }

    /// Takes the per-response details a later usage frame reports: the cache
    /// write split, server tool counts, thinking tokens, and the geography.
    pub(crate) fn absorb_details(&mut self, later: &Usage) {
        if later.cache_creation_5m_input_tokens > 0 || later.cache_creation_1h_input_tokens > 0 {
            self.cache_creation_5m_input_tokens = later.cache_creation_5m_input_tokens;
            self.cache_creation_1h_input_tokens = later.cache_creation_1h_input_tokens;
        }
        if later.web_search_requests > 0 {
            self.web_search_requests = later.web_search_requests;
        }
        if later.thinking_tokens > 0 {
            self.thinking_tokens = later.thinking_tokens;
        }
        self.inference_geo_us |= later.inference_geo_us;
    }

    /// The cache write split into its five-minute and one-hour parts, each
    /// held within the cache-creation total.
    pub fn cache_creation_split(&self) -> (u64, u64) {
        let total = self.cache_creation_input_tokens;
        let one_hour = self.cache_creation_1h_input_tokens.min(total);
        let five_minute = self.cache_creation_5m_input_tokens.min(total - one_hour);
        (five_minute, one_hour)
    }
}

static CONTEXT_1M_REFUSED: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

static USER_BETAS: parking_lot::Mutex<Vec<String>> = parking_lot::Mutex::new(Vec::new());

pub fn set_user_betas(betas: Vec<String>) {
    *USER_BETAS.lock() = betas;
}

fn user_beta(name: &str) -> bool {
    USER_BETAS.lock().iter().any(|beta| beta == name)
}

fn wire_model_id(model: &str) -> String {
    ["[1m]", "[2m]", "[1M]", "[2M]"].iter().fold(model.to_string(), |name, tag| name.replace(tag, ""))
}

fn native_one_million(model: &str) -> bool {
    model::info(&model::canonical(&wire_model_id(model))).is_some_and(|row| row.context_window >= 1_000_000)
}

pub(crate) fn needs_context_beta(model: &str) -> bool {
    model.ends_with("[1m]") && !context_1m_refused(model) && !native_one_million(model)
}

fn context_1m_refused(model: &str) -> bool {
    CONTEXT_1M_REFUSED.lock().contains(&wire_model_id(model))
}

#[derive(Debug)]
pub enum ModelProbeFailure {
    Status { status: u16, body: String },
    Connection,
    Other(String),
}

#[derive(Debug)]
pub struct SideQueryResult {
    pub text: String,
    pub usage: Usage,
    pub model: String,
    pub duration_ms: u64,
    pub stop_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub enum StreamEvent {
    MessageStart {
        id: String,
        usage: Usage,
        model: String,
        raw_usage: Value,
        raw_message: Value,
        whole: bool,
    },
    BlockStart {
        index: usize,
        block: ContentBlock,
    },
    TextDelta {
        index: usize,
        text: String,
    },
    Citation,
    ThinkingDelta {
        index: usize,
        thinking: String,
        estimated_tokens: Option<u64>,
    },
    InputJsonDelta {
        index: usize,
        partial_json: String,
    },
    SignatureDelta {
        index: usize,
        signature: String,
    },
    BlockStop {
        index: usize,
    },
    MessageDelta {
        stop_reason: Option<String>,
        usage: Usage,
        raw_usage: Value,
        stop_details: Option<Value>,
        safeguard_results: Option<Value>,
    },
    MessageStop,
    Ping,
    Headers {
        request_id: Option<String>,
        rate_limit_info: Option<Value>,
    },
    Retry {
        attempt: u32,
        max_retries: u32,
        delay_ms: u64,
        status: Option<u16>,
        kind: String,
        message: Option<String>,
        body: Option<String>,
        check_block: Option<&'static str>,
    },
    Error(String),
    MediaRemoved(String),
    Resend,
    ContextHintMicrocompaction(std::sync::Arc<parking_lot::Mutex<crate::compact::Clearable>>),
    Cut {
        text: String,
        output: bool,
        open_block: Option<usize>,
        api_error: Option<&'static str>,
        server: Option<ServerCut>,
    },
    Wire(Value),
}

#[derive(Clone)]
enum Auth {
    ApiKey(String),
    Bearer(String),
    Federated(std::sync::Arc<crate::wif::Federation>),
}

#[derive(Default)]
struct Credential {
    auth: Option<Auth>,
    additional_auth_token: Option<String>,
    helper_bearer: bool,
    oauth_bearer: bool,
    refreshable: bool,
    env_oauth: bool,
    gateway_spend: bool,
    profile: bool,
    managed_key: bool,
    api_key_helper: Option<String>,
    interactive: bool,
    profile_base_url: Option<String>,
    gateway_base_url: Option<String>,
}

impl Credential {
    fn environment_bearer(&mut self, token: String) -> Auth {
        // This unverified audience is only a display hint. Do not grant
        // subscriber capabilities (in particular the billed startup probe).
        self.gateway_spend = crate::gateway_signin::jwt_payload(&token)
            .is_some_and(|claims| claims.get("aud").and_then(Value::as_str) == Some("claude-gateway"));
        Auth::Bearer(token)
    }

    fn subscriber(&self) -> bool {
        self.refreshable || (self.env_oauth && matches!(self.auth, Some(Auth::Bearer(_))))
    }

    fn limit_reporting(&self) -> (bool, bool) {
        let subscriber = self.subscriber();
        (subscriber, subscriber || self.gateway_spend)
    }

    fn resolve(api_key_helper: Option<&str>, interactive: bool) -> Result<Credential> {
        let mut credential = Credential {
            api_key_helper: api_key_helper.map(str::to_string),
            interactive,
            ..Credential::default()
        };
        if let Some(auth) = crate::gateway_signin::held() {
            credential.gateway_base_url = Some(auth.url.clone());
            credential.auth = Some(Auth::Bearer(auth.jwt.clone()));
            return Ok(credential);
        }
        if crate::gateway_signin::idp::active().is_some() {
            return Ok(credential);
        }
        let mut auth_token = std::env::var("ANTHROPIC_AUTH_TOKEN").ok();
        // A background session cannot answer the approval prompt, so an
        // environment key the profile has not approved is not used there, and
        // no terminal session uses one the profile rejected.
        let background = std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg");
        let env_key = std::env::var("ANTHROPIC_API_KEY")
            .ok()
            .filter(|key| match crate::config::key_response(key) {
                Some(true) => true,
                Some(false) => !interactive && !background,
                None => !background,
            });
        credential.auth = if let Some(key) = env_key {
            if key.trim().is_empty() {
                None
            } else {
                Some(Auth::ApiKey(key))
            }
        } else if let Some(token) = auth_token.take() {
            Some(credential.environment_bearer(token))
        } else if let Some(key) = api_key_helper.and_then(|helper| crate::oauth::api_key_helper::key(helper, !interactive, true)) {
            if key == crate::oauth::api_key_helper::FAILED {
                bail!("apiKeyHelper failed: {}", crate::oauth::api_key_helper::last_failure().unwrap_or_default());
            }
            credential.helper_bearer = true;
            Some(Auth::ApiKey(key))
        } else if let Ok(token) = std::env::var("CLAUDE_CODE_OAUTH_TOKEN") {
            credential.oauth_bearer = true;
            credential.env_oauth = true;
            Some(Auth::Bearer(token))
        } else if let Some(auth) = credential.profile_auth() {
            Some(auth)
        } else {
            let stored = crate::oauth::load();
            let claude_ai = stored.as_ref().is_some_and(|stored| crate::oauth::inference_scope(&stored.scopes));
            match (!claude_ai).then(crate::oauth::stored_api_key).flatten() {
                Some(key) => {
                    credential.managed_key = true;
                    Some(Auth::ApiKey(key))
                }
                None => {
                    credential.refreshable = stored.is_some();
                    credential.oauth_bearer = credential.refreshable;
                    stored.map(|s| Auth::Bearer(s.access_token))
                }
            }
        };
        if matches!(credential.auth, Some(Auth::ApiKey(_))) {
            credential.additional_auth_token = auth_token;
        }
        CLAUDE_AI_LOGIN.store(credential.refreshable, Ordering::Relaxed);
        crate::wif::note_in_use(credential.profile || matches!(credential.auth, Some(Auth::Federated(_))));
        CACHE_AUTH_SOURCE.store(cache_auth_source(credential.oauth_bearer, credential.refreshable), Ordering::Relaxed);
        Ok(credential)
    }

    fn profile_auth(&mut self) -> Option<Auth> {
        let auth = match crate::wif::active(false)? {
            crate::wif::Kind::Federation => {
                self.profile_base_url = Some(crate::wif::credential_base());
                Auth::Federated(crate::wif::federation())
            }
            crate::wif::Kind::UserOauth => {
                let profile = crate::oauth::profile_token(false)?;
                self.profile = true;
                self.profile_base_url = Some(profile.credential_base().to_string());
                Auth::Bearer(profile.access_token)
            }
        };
        self.oauth_bearer = true;
        Some(auth)
    }

    fn check_origin(&self, lane: &Lane, base: &str) -> Result<()> {
        if !lane.uses_session_credential() {
            return Ok(());
        }
        let allowed = if let Some(gateway) = &self.gateway_base_url {
            matches!(lane, Lane::Gateway) && credential_origin::matches(gateway, base)
        } else if let Some(profile) = &self.profile_base_url {
            credential_origin::matches(profile, base)
        } else if self.managed_key || self.env_oauth {
            credential_origin::matches(DEFAULT_BASE_URL, base)
        } else if self.oauth_bearer || self.refreshable {
            credential_origin::matches(&crate::oauth::endpoints()?.base_api_url, base)
        } else {
            match &self.auth {
                Some(Auth::ApiKey(_)) if self.helper_bearer => self.api_key_helper.as_deref()
                    .is_some_and(|helper| credential_origin::paired(base, "apiKeyHelper", helper)),
                Some(Auth::ApiKey(key)) => credential_origin::paired(base, "ANTHROPIC_API_KEY", key),
                Some(Auth::Bearer(token)) => credential_origin::paired(base, "ANTHROPIC_AUTH_TOKEN", token),
                Some(Auth::Federated(_)) => false,
                None => true,
            }
        };
        if !allowed || self.additional_auth_token.as_deref().is_some_and(|token| !credential_origin::paired(base, "ANTHROPIC_AUTH_TOKEN", token)) {
            bail!("Credential is not valid for this API origin. Configure the custom provider URL and its own credential together.");
        }
        Ok(())
    }

    #[cfg(test)]
    fn shared(auth: Option<Auth>) -> std::sync::Arc<std::sync::Mutex<Credential>> {
        std::sync::Arc::new(std::sync::Mutex::new(Credential { auth, ..Credential::default() }))
    }
}

#[derive(Debug, Clone)]
pub enum ApiFailure {
    Http { status: u16, message: String },
    Transport(String),
}

impl ApiFailure {
    fn http(status: u16, message: String) -> Self {
        ApiFailure::Http { status, message }
    }

    fn transport(message: impl Into<String>) -> Self {
        ApiFailure::Transport(message.into())
    }

    pub fn text(&self) -> String {
        match self {
            ApiFailure::Http { status, message } => format!("API Error: {status} {message}"),
            ApiFailure::Transport(message) => message.clone(),
        }
    }
}

pub(crate) const CREDENTIAL_READ_FAILED: &str = "The credential store could not be read. If your Mac's keychain is locked, unlock it, then try again.";
pub const NOT_LOGGED_IN: &str = "Not logged in · Please run /login";
pub const NOT_LOGGED_IN_HINT: &str = "Not logged in · run /login";

fn max_retries() -> u32 {
    transport::max_retries()
}
const OVERLOADED_LIMIT: u32 = 3;
pub(crate) const OVERLOADED_MESSAGE: &str = "Repeated 529 Overloaded errors";
const NO_RESPONSE_RETRIES: u32 = 1;
const CALL_CREDENTIAL_RENEWALS: u32 = 2;
const NON_STREAMING_MAX_TOKENS: u32 = 64_000;
const DISPLAY_PROBE_LIMIT: u32 = 2;
static DISPLAY_PROBE_FAILURES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
pub const TOOL_SEARCH_REFUSED_REMINDER: &str = "ToolSearch is no longer available. Tools listed earlier as deferred that are still available are declared in full: call them directly.";
fn tool_search_refusal_note(named: bool) -> &'static str {
    if named {
        TOOL_SEARCH_REFUSED_REMINDER
    } else {
        "ToolSearch is not available for now. Until it is, tools listed earlier as deferred that are still available are declared in full: call them directly."
    }
}

#[test]
fn catalog_tool_search_refused() {
    assert_eq!(tool_search_refusal_note(false), "ToolSearch is not available for now. Until it is, tools listed earlier as deferred that are still available are declared in full: call them directly.");
    assert_eq!(tool_search_refusal_note(true), "ToolSearch is no longer available. Tools listed earlier as deferred that are still available are declared in full: call them directly.");
}
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

#[derive(Debug)]
pub struct ApiStatusError {
    pub status: u16,
    pub text: String,
    pub message: String,
    pub attempt: u32,
    pub request_id: Option<String>,
    pub quota_limits: Option<crate::quota_state::Limits>,
    pub rate_limit_announced: bool,
    pub error_type: Option<String>,
    pub names: ApiNames,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApiNames {
    pub api_error: Option<String>,
    pub params: Option<Value>,
    pub code: Option<String>,
    pub kind: Option<String>,
    pub frame_kind: Option<&'static str>,
}

pub(crate) fn api_identifier(text: &str) -> Option<String> {
    let mut chars = text.chars();
    let first = chars.next()?;
    (first.is_ascii_lowercase() && text.len() <= 64 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')).then(|| text.to_string())
}

impl ApiNames {
    pub fn named(api_error: &str) -> Self {
        ApiNames { api_error: Some(api_error.to_string()), ..Default::default() }
    }

    pub fn with_params(mut self, params: Value) -> Self {
        self.params = Some(params);
        self
    }

    pub fn from_body(body: &str) -> Self {
        let error = serde_json::from_str::<Value>(body).ok().and_then(|value| value.get("error").cloned());
        let identifier = |value: Option<&Value>| value.and_then(Value::as_str).and_then(api_identifier);
        ApiNames {
            code: identifier(error.as_ref().and_then(|error| error.get("details")).and_then(|details| details.get("error_code"))),
            kind: identifier(error.as_ref().and_then(|error| error.get("type"))),
            ..Default::default()
        }
    }
}

impl std::fmt::Display for ApiStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for ApiStatusError {}

impl ApiStatusError {
    pub fn kind(&self) -> &str {
        if let Some(kind) = self.names.frame_kind {
            return kind;
        }
        match self.error_type.as_deref() {
            Some(kind) if self.status == 0 => kind,
            _ if self.status == 404 && self.error_type.as_deref() == Some("not_found_error") && self.message.contains("model:") => "model_not_found",
            _ if self.status == 403 => "authentication_failed",
            _ => crate::transcript::synthetic_api_error_kind(self.status),
        }
    }

    fn new(status: u16, message: &str, hint: &str, model: &str, picker: &str, org_refusal: impl FnOnce() -> &'static str) -> Self {
        let mut frame_kind = None;
        let text = if message == OVERLOADED_MESSAGE {
            format!(
                "API Error: {OVERLOADED_MESSAGE}. The API is at capacity — this is usually temporary. Try again in a moment.{hint}"
            )
        } else if matches!(status, 401 | 403)
            && message.to_ascii_lowercase().contains("x-api-key")
            && env_api_key()
        {
            "Invalid API key · Fix external API key".to_string()
        } else if matches!(status, 401 | 403) && message.contains(ORG_OAUTH_NOT_ALLOWED) {
            frame_kind = Some("oauth_org_not_allowed");
            org_refusal().to_string()
        } else if status == 401 || status == 403 {
            auth_refused_text(status, message, login_prompt_shown())
        } else if status == 404 {
            format!(
                "There's an issue with the selected model ({model}). It may not exist or you may not have access to it. Run {picker} to pick a different model."
            )
        } else if status == 429 {
            format!("API Error: Request rejected (429) · {message}")
        } else if status >= 500 {
            let trimmed = message.trim_end_matches(['.', '!', '?', '…']);
            format!(
                "API Error: {status} {trimmed}. This is a server-side issue, usually temporary — try again in a moment.{hint}"
            )
        } else if let Some(text) = (status == 400).then(|| crate::thinking::effort_refused_text(message)).flatten() {
            text
        } else {
            format!("API Error: {status} {message}")
        };
        ApiStatusError {
            status,
            text,
            message: message.to_string(),
            attempt: 1,
            request_id: None,
            quota_limits: None,
            rate_limit_announced: false,
            names: ApiNames { frame_kind, ..Default::default() },
            error_type: None,
        }
    }
}

const ORG_OAUTH_NOT_ALLOWED: &str = "OAuth authentication is currently not allowed for this organization";

/// A terminal session points a refused credential at `/login`; print mode
/// and a cloud session have no such command to run.
fn login_prompt_shown() -> bool {
    crate::transcript::interactive() && !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
}

fn auth_refused_text(status: u16, message: &str, login_prompt: bool) -> String {
    if login_prompt {
        format!("Please run /login \u{b7} API Error: {status} {message}")
    } else {
        format!("Failed to authenticate. API Error: {status} {message}")
    }
}

const ORG_DISABLED_SUBSCRIPTION: &str = "Your organization has disabled Claude subscription access for Claude Code \u{b7} Use an Anthropic API key instead, or ask your admin to enable access";

fn org_not_allowed_text(implicit_console_profile: bool, required_method: Option<&str>, plan: Option<&str>) -> &'static str {
    use crate::tui::agents_panel::{CONSOLE_SIGN_IN_ASK_ADMIN, CONSOLE_SIGN_IN_NOT_CONSOLE, SUBSCRIPTION_PAST_DUE};
    if implicit_console_profile {
        return if required_method == Some("console") { CONSOLE_SIGN_IN_ASK_ADMIN } else { CONSOLE_SIGN_IN_NOT_CONSOLE };
    }
    if matches!(plan, Some("pro" | "max")) {
        SUBSCRIPTION_PAST_DUE
    } else {
        ORG_DISABLED_SUBSCRIPTION
    }
}

fn stream_guard_error(text: String, status: Option<u16>, attempt: u32, request_id: Option<String>) -> ApiStatusError {
    let message = text.strip_prefix("API Error: ").unwrap_or(&text).to_string();
    ApiStatusError {
        status: status.unwrap_or(0),
        text,
        message,
        attempt,
        request_id,
        quota_limits: None,
        rate_limit_announced: false,
        names: Default::default(),
        error_type: Some("unknown".to_string()),
    }
}

fn gateway_content_type_error(content_type: &str, attempt: u32, request_id: Option<String>) -> anyhow::Error {
    let shown = serde_json::to_string(content_type).unwrap_or_default();
    let message = format!(
        "Bedrock streaming response has content-type {shown}; expected \"application/vnd.amazon.eventstream\". A gateway or proxy between Claude Code and Bedrock is likely transforming the response body \u{2014} Bedrock's binary event-stream format must be passed through unmodified. Set CLAUDE_CODE_DISABLE_BEDROCK_CONTENT_TYPE_GUARD=1 to suppress this check while the gateway is being fixed."
    );
    anyhow::Error::new(ApiStatusError {
        status: 0,
        text: format!("API Error: {message}"),
        message,
        attempt,
        request_id,
        quota_limits: None,
        rate_limit_announced: false,
            names: ApiNames::named("gateway_content_type"),
        error_type: Some("server_error".to_string()),
    })
}

pub(crate) const CUT_RECOVERIES: u32 = stream_guard::CUT_RECOVERIES;
pub(crate) use stream_guard::{CutWait, ServerCut};

/// `cut_retry`: the wait before the try after `spent` server-error cuts of
/// this turn, or `None` once the retry limit is spent.
pub(crate) fn server_cut_wait(spent: u32, cut: &ServerCut) -> Option<CutWait> {
    stream_guard::plan_server_cut(spent, max_retries(), cut.overloaded, &|attempt, overloaded| {
        retry_delay_within(attempt, None, transport::backoff(overloaded))
    })
}

pub(crate) fn cut_nudge(subagent: bool) -> &'static str {
    if subagent { stream_guard::CUT_NUDGE_SUBAGENT } else { stream_guard::CUT_NUDGE }
}

pub(crate) fn cut_error(text: String, api_error: Option<&'static str>) -> anyhow::Error {
    let mut error = stream_guard_error(text, None, 1, None);
    error.error_type = Some("server_error".to_string());
    error.names.api_error = api_error.map(str::to_string);
    error.into()
}

pub(crate) fn not_logged_in_error() -> anyhow::Error {
    anyhow::Error::new(ApiStatusError {
        status: 0,
        text: NOT_LOGGED_IN.to_string(),
        message: NOT_LOGGED_IN.to_string(),
        attempt: 1,
        request_id: None,
        quota_limits: None,
        rate_limit_announced: false,
        names: ApiNames::named("no_credential"),
        error_type: Some("authentication_failed".to_string()),
    })
}

pub(crate) fn login_ended_error(interactive: bool, time_limit: bool, desktop_host: bool) -> anyhow::Error {
    let text = match (interactive, time_limit) {
        (true, true) => "Login reached its time limit \u{b7} Please run /login",
        (true, false) => "Login expired \u{b7} Please run /login",
        (false, true) if desktop_host => "Failed to authenticate: this login reached its time limit \u{b7} Sign in again to continue",
        (false, true) => "Failed to authenticate: this login reached its time limit and cannot be renewed. Run `claude auth login` to sign in again, or use `claude setup-token` and set CLAUDE_CODE_OAUTH_TOKEN for unattended jobs",
        (false, false) => "Failed to authenticate: OAuth session expired and could not be refreshed",
    };
    anyhow::Error::new(ApiStatusError {
        status: 0,
        text: text.to_string(),
        message: text.to_string(),
        attempt: 1,
        request_id: None,
        quota_limits: None,
        rate_limit_announced: false,
        names: ApiNames { frame_kind: Some("authentication_failed"), ..Default::default() },
        error_type: Some("authentication_failed".to_string()),
    })
}

pub(crate) fn account_on_hold_error(url: &str) -> anyhow::Error {
    let text = format!("Your account is on hold and can't use Claude Code. View details or appeal: {url}");
    anyhow::Error::new(ApiStatusError {
        status: 0,
        message: text.clone(),
        text,
        attempt: 1,
        request_id: None,
        quota_limits: None,
        rate_limit_announced: false,
        names: ApiNames { frame_kind: Some("account_on_hold"), ..Default::default() },
        error_type: Some("account_on_hold".to_string()),
    })
}

pub(crate) fn store_refused_error(interactive: bool) -> anyhow::Error {
    let text = if interactive {
        "Could not refresh your login: can't save to the Keychain \u{b7} If locked, run security unlock-keychain \u{b7} In a sandbox, run claude outside it \u{b7} Otherwise, retry, then /login"
    } else {
        "Failed to refresh OAuth token: can't save to the Keychain. If locked, run `security unlock-keychain`. If sandboxed, use `claude setup-token`. Otherwise, retry, then `claude auth login`"
    };
    anyhow::Error::new(ApiStatusError {
        status: 0,
        text: text.to_string(),
        message: text.to_string(),
        attempt: 1,
        request_id: None,
        quota_limits: None,
        rate_limit_announced: false,
        names: ApiNames { api_error: Some("oauth_refresh_store_refused".into()), frame_kind: Some("invalid_request"), ..Default::default() },
        error_type: Some("invalid_request".to_string()),
    })
}

const UNRECOVERED_RENEWALS: u32 = 2;

#[derive(Default)]
struct LoginRenewal {
    unrecovered: u32,
    refreshed: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum RenewalEnd {
    StoreRefused,
    Exhausted,
}

impl LoginRenewal {
    fn settle(&mut self, sent: &str, outcome: Option<crate::oauth::RefreshOutcome>, stored: Option<&str>, remote: bool, store_hint: bool) -> Result<Option<String>, RenewalEnd> {
        if outcome == Some(crate::oauth::RefreshOutcome::Refreshed) {
            self.refreshed = true;
        }
        if stored != Some(sent) && !(self.refreshed && stored.is_none()) {
            self.unrecovered = 0;
            return Ok(stored.map(str::to_string));
        }
        if !remote {
            self.unrecovered += 1;
            if self.unrecovered >= UNRECOVERED_RENEWALS {
                let refused = outcome == Some(crate::oauth::RefreshOutcome::StoreWriteRefused) && store_hint;
                return Err(if refused { RenewalEnd::StoreRefused } else { RenewalEnd::Exhausted });
            }
        }
        Ok(None)
    }
}

fn refused_login_answer(status: u16, message: &str) -> bool {
    let revoked = status == 403 && message.contains("OAuth token has been revoked")
        || status == 401 && message.contains("OAuth access token has been revoked");
    revoked || status == 401 && !message.contains(ORG_OAUTH_NOT_ALLOWED)
}

fn anthropic_base_url() -> bool {
    match std::env::var("ANTHROPIC_BASE_URL").ok().filter(|url| !url.is_empty()) {
        None => true,
        Some(url) => url == "https://api.anthropic.com"
            || reqwest::Url::parse(&url).is_ok_and(|url| url.host_str() == Some("api.anthropic.com") && url.port().is_none()),
    }
}

fn custom_header_credential(custom: &[(String, String)]) -> bool {
    ["authorization", "x-api-key"].iter().any(|name| {
        custom.iter().rev().find(|(custom, _)| custom.eq_ignore_ascii_case(name)).is_some_and(|(_, value)| !value.is_empty())
    })
}

pub(crate) fn max_output_error_text(max_tokens: u32) -> String {
    format!(
        "API Error: Claude's response exceeded the {max_tokens} output token maximum. To configure this behavior, set the CLAUDE_CODE_MAX_OUTPUT_TOKENS environment variable."
    )
}

pub(crate) fn max_output_error(max_tokens: u32) -> anyhow::Error {
    output_cut_error("max_tokens", max_tokens, false)
}

pub(crate) const CONTEXT_WINDOW_CUT: &str = "model_context_window_exceeded";

/// Whether a stop reason ends the reply short of what the model meant to
/// write: the output limit or the context window.
pub(crate) fn output_cut_reason(stop_reason: &str) -> bool {
    matches!(stop_reason, "max_tokens" | CONTEXT_WINDOW_CUT)
}

/// Whether a reply that came back without streaming carries a cut-short
/// error at all.
pub(crate) fn non_streaming_cut_errors() -> bool {
    !matches!(config::growthbook_feature("tengu_vast_sunset"), Some(Value::Bool(false)))
}

/// The text of the error a cut-short reply ends on once its recoveries are
/// spent. A reply that came back without streaming was capped at the
/// non-streaming limit.
pub(crate) fn output_cut_error_text(stop_reason: &str, max_tokens: u32, non_streaming: bool) -> String {
    if stop_reason == CONTEXT_WINDOW_CUT {
        return "API Error: The model has reached its context window limit.".to_string();
    }
    if non_streaming && max_tokens >= NON_STREAMING_MAX_TOKENS {
        return format!(
            "API Error: Claude's response exceeded the {NON_STREAMING_MAX_TOKENS} output token maximum for a request sent without streaming. The CLAUDE_CODE_MAX_OUTPUT_TOKENS environment variable cannot raise this limit."
        );
    }
    max_output_error_text(max_tokens)
}

pub(crate) fn output_cut_error(stop_reason: &str, max_tokens: u32, non_streaming: bool) -> anyhow::Error {
    let text = output_cut_error_text(stop_reason, max_tokens, non_streaming);
    let cut = if stop_reason == CONTEXT_WINDOW_CUT { "context_window" } else { "output_limit" };
    anyhow::Error::new(ApiStatusError {
        status: 0,
        message: text.trim_start_matches("API Error: ").to_string(),
        text,
        attempt: 1,
        request_id: None,
        quota_limits: None,
        rate_limit_announced: false,
        names: ApiNames::named("max_output_tokens").with_params(json!({ "cut": cut })),
        error_type: Some("max_output_tokens".to_string()),
    })
}

pub(crate) const MALFORMED_TOOL_USE_RETRY: &str = "The previous response failed to produce a valid tool call. Please retry the tool call now.";
pub(crate) const MALFORMED_TOOL_USE_RETRIES: u8 = 2;

pub(crate) fn malformed_tool_use_error() -> anyhow::Error {
    let text = "The model's tool call could not be parsed (retry also failed).".to_string();
    anyhow::Error::new(ApiStatusError {
        status: 0,
        message: text.clone(),
        text,
        attempt: 1,
        request_id: None,
        quota_limits: None,
        rate_limit_announced: false,
        names: ApiNames::named("malformed_tool_use_exhausted"),
        error_type: None,
    })
}

fn env_api_key() -> bool {
    std::env::var("ANTHROPIC_API_KEY")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
}

enum RetryPlan {
    Retry(Duration),
    Overloaded,
    GiveUp,
}

fn overloaded_body(body: &str) -> bool {
    body.contains("\"type\":\"overloaded_error\"") || error_type(body).as_deref() == Some("overloaded_error")
}

fn is_overloaded(status: u16, body: &str) -> bool {
    status == 529 || overloaded_body(body)
}

fn retry_kind(status: u16, body: &str) -> &'static str {
    if is_overloaded(status, body) {
        "overloaded"
    } else if status == 429 {
        "rate_limit"
    } else if status == 401 || status == 403 {
        "authentication_failed"
    } else if status >= 408 {
        "server_error"
    } else {
        "unknown"
    }
}

#[derive(Debug)]
pub(crate) enum SendError {
    Http(reqwest::Error),
    Helper(&'static str),
    TimedOut,
    NoResponse,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Http(error) => error.fmt(f),
            SendError::Helper(message) => f.write_str(message),
            SendError::TimedOut | SendError::NoResponse => f.write_str("request timed out"),
        }
    }
}

impl std::error::Error for SendError {}

impl SendError {
    pub(crate) fn is_timeout(&self) -> bool {
        match self {
            SendError::Http(error) => error.is_timeout(),
            SendError::Helper(_) => false,
            SendError::TimedOut | SendError::NoResponse => true,
        }
    }
}

impl From<reqwest::Error> for SendError {
    fn from(error: reqwest::Error) -> Self {
        SendError::Http(error)
    }
}

fn is_tls_failure(error: &reqwest::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(source) = current {
        let text = source.to_string().to_ascii_lowercase();
        if text.contains("alert") || text.contains("handshake") || text.contains("certificate") || text.contains("tls") {
            return true;
        }
        current = source.source();
    }
    false
}

fn final_transport_text(error: &SendError) -> String {
    if !error.is_timeout() {
        if matches!(error, SendError::Http(inner) if is_tls_failure(inner)) {
            return format!("API Error: {}", network_failure_text(error));
        }
        return format!("API request failed: {error}");
    }
    let limit = match crate::env_registry::env_int("API_TIMEOUT_MS") {
        None => "the limit in force (600000 by default)".to_string(),
        Some(ms) if ms > 0 => ms.to_string(),
        Some(_) => "300000".to_string(),
    };
    format!("Request timed out. If the API is slow to answer, or a proxy or gateway holds responses, set API_TIMEOUT_MS above {limit}.")
}

fn network_failure_text(error: &SendError) -> String {
    match error {
        SendError::Http(error) => connection_failure_text(error),
        SendError::Helper(message) => message.to_string(),
        SendError::TimedOut | SendError::NoResponse => "Request timed out. Check your internet connection and proxy settings".to_string(),
    }
}

fn api_http_client(keep_alive: bool) -> Result<reqwest::Client> {
    let mut http = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .timeout(Duration::from_secs(600))
        .connect_timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none());
    if !keep_alive {
        http = http.pool_max_idle_per_host(0);
    }
    if let Some(socket) = std::env::var_os("ANTHROPIC_UNIX_SOCKET").filter(|socket| !socket.is_empty()) {
        #[cfg(unix)]
        {
            http = http.unix_socket(std::path::PathBuf::from(socket));
        }
        // reqwest has no AF_UNIX connector on Windows: no client is built,
        // so the requests the socket should carry never go to the base URL.
        #[cfg(not(unix))]
        {
            let _ = socket;
            bail!("ANTHROPIC_UNIX_SOCKET is not supported on Windows in this build");
        }
    }
    Ok(http.build()?)
}

static KEEP_ALIVE_DISABLED_BY: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
static FRESH_SOCKET_CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();

fn note_stale_connection(error: &SendError) {
    let SendError::Http(inner) = error else { return };
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(inner);
    let mut stale = false;
    while let Some(source) = current {
        if let Some(io) = source.downcast_ref::<std::io::Error>() {
            stale |= matches!(crate::platform::errno(&io), Some(libc::ECONNRESET | libc::EPIPE | libc::ETIMEDOUT | libc::ECONNABORTED));
        }
        // hyper's `ConnectionClosed`: the socket closed before the answer.
        stale |= source.to_string().to_ascii_lowercase().contains("connection closed before message completed");
        current = source.source();
    }
    if stale && KEEP_ALIVE_DISABLED_BY.get().is_none() {
        crate::skills::debug_log_line("Stale connection \u{2014} disabling keep-alive for retry");
        let _ = KEEP_ALIVE_DISABLED_BY.set("earlier_drop");
    }
}

fn keep_alive_disabled_client() -> Option<&'static reqwest::Client> {
    KEEP_ALIVE_DISABLED_BY.get()?;
    FRESH_SOCKET_CLIENT.get_or_init(|| api_http_client(false).ok()).as_ref()
}

fn helper_http_client() -> Result<&'static reqwest::Client, SendError> {
    use std::sync::LazyLock;
    static NORMAL: LazyLock<Result<reqwest::Client>> = LazyLock::new(|| api_http_client(true));
    static FRESH: LazyLock<Result<reqwest::Client>> = LazyLock::new(|| api_http_client(false));
    let slot = if KEEP_ALIVE_DISABLED_BY.get().is_none() { &NORMAL } else { &FRESH };
    slot.as_ref().map_err(|_| SendError::Helper("Failed to build a no-redirect HTTP client for customHeadersHelper"))
}

pub(crate) fn connection_code(error: &reqwest::Error) -> Option<&'static str> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    let mut code = None;
    let mut lookup_failed = false;
    while let Some(source) = current {
        if let Some(io) = source.downcast_ref::<std::io::Error>() {
            code = crate::platform::errno(&io);
            if code.is_some() {
                break;
            }
        }
        let msg = source.to_string().to_ascii_lowercase();
        lookup_failed |= msg.starts_with("dns error")
            || msg.contains("failed to lookup address")
            || msg.contains("invalid dns")
            || msg.contains("invalid domain");
        current = source.source();
    }
    match code {
        Some(libc::EPERM) => Some("EPERM"),
        Some(libc::ECONNREFUSED) => Some("ECONNREFUSED"),
        Some(libc::ECONNRESET) => Some("ECONNRESET"),
        Some(libc::EPIPE) => Some("EPIPE"),
        Some(libc::ENETUNREACH) => Some("ENETUNREACH"),
        Some(libc::ENETDOWN) => Some("ENETDOWN"),
        Some(libc::EHOSTUNREACH) => Some("EHOSTUNREACH"),
        #[cfg(unix)]
        Some(libc::EHOSTDOWN) => Some("EHOSTDOWN"),
        _ => lookup_failed.then_some("ENOTFOUND"),
    }
}

pub(crate) fn undecodable_code(error: &reqwest::Error, content_encoding: Option<&str>) -> Option<&'static str> {
    if !error.is_decode() || connection_code(error).is_some() {
        return None;
    }
    let encoding = content_encoding?.to_ascii_lowercase();
    let last = encoding.split(',').map(str::trim).filter(|coding| !coding.is_empty() && *coding != "identity").last()?;
    match last {
        "gzip" | "x-gzip" | "deflate" => Some("ZlibError"),
        "br" => Some("BrotliDecompressionError"),
        "zstd" => Some("ZstdDecompressionError"),
        _ => None,
    }
}

pub(crate) fn connection_failure_text(error: &reqwest::Error) -> String {
    if let Some(code) = tls_certificate_code(error) {
        if !is_certificate_code(code) {
            return format!("Unable to connect to API ({code})");
        }
        return certificate_failure_text(code, desktop_entrypoint());
    }
    match connection_code(error) {
        Some(code @ ("ECONNRESET" | "EPIPE")) => format!("Connection dropped ({code})"),
        Some("ECONNREFUSED") => {
            "Connection refused \u{2014} a firewall or proxy may be blocking it (ECONNREFUSED)".to_string()
        }
        Some(code @ ("ENOTFOUND" | "EAI_AGAIN")) => {
            format!("Can't reach the API server \u{2014} check your internet or DNS ({code})")
        }
        Some(code @ ("ENETUNREACH" | "ENETDOWN" | "EHOSTUNREACH" | "EHOSTDOWN")) => {
            format!("No internet route \u{2014} check your connection or VPN ({code})")
        }
        Some(code) => format!("Unable to connect to API ({code})"),
        None if is_tls_failure(error) => "Unable to connect to API (EPROTO)".to_string(),
        None if error.is_timeout() => {
            "Request timed out. Check your internet connection and proxy settings".to_string()
        }
        None => "Unable to connect to API. Check your internet connection".to_string(),
    }
}

/// The codes the reference counts as certificate failures (2.1.337 `n`
/// "certificate" class @325911254 [337-flow]); any other verify code, such as
/// `INVALID_PURPOSE`, is reported as a plain connection failure.
const CERTIFICATE_CODES: [&str; 19] = [
    "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    "UNABLE_TO_GET_ISSUER_CERT",
    "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
    "CERT_SIGNATURE_FAILURE",
    "CERT_NOT_YET_VALID",
    "CERT_HAS_EXPIRED",
    "CERT_REVOKED",
    "CERT_REJECTED",
    "CERT_UNTRUSTED",
    "DEPTH_ZERO_SELF_SIGNED_CERT",
    "SELF_SIGNED_CERT_IN_CHAIN",
    "CERT_CHAIN_TOO_LONG",
    "PATH_LENGTH_EXCEEDED",
    "ERR_TLS_CERT_ALTNAME_INVALID",
    "HOSTNAME_MISMATCH",
    "PERMITTED_VIOLATION",
    "EXCLUDED_VIOLATION",
    "NAME_CONSTRAINTS_WITHOUT_SANS",
    "UNSUPPORTED_CONSTRAINT_TYPE",
];

pub(crate) fn is_certificate_code(code: &str) -> bool {
    CERTIFICATE_CODES.contains(&code)
}

pub(crate) fn tls_certificate_code(error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    let mut text = String::new();
    while let Some(current) = source {
        text.push_str(&current.to_string());
        text.push('\n');
        source = current.source();
    }
    if !text.contains("invalid peer certificate") {
        return None;
    }
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    let unanchored = [
        (ca_certs::store::Unanchored::DepthZeroSelfSignedCert, "DEPTH_ZERO_SELF_SIGNED_CERT"),
        (ca_certs::store::Unanchored::SelfSignedCertInChain, "SELF_SIGNED_CERT_IN_CHAIN"),
        (ca_certs::store::Unanchored::UnableToVerifyLeafSignature, "UNABLE_TO_VERIFY_LEAF_SIGNATURE"),
    ];
    if let Some((_, code)) = unanchored.iter().find(|(kind, _)| text.contains(&format!("OtherError({kind:?})"))) {
        return Some(code);
    }
    Some(if has(&["InvalidPurpose", "does not allow extended key usage"]) {
        "INVALID_PURPOSE"
    } else if has(&["certificate expired", "Expired"]) {
        "CERT_HAS_EXPIRED"
    } else if has(&["certificate not valid yet", "NotValidYet"]) {
        "CERT_NOT_YET_VALID"
    } else if has(&["certificate not valid for name", "NotValidForName"]) {
        "ERR_TLS_CERT_ALTNAME_INVALID"
    } else if has(&["certificate revoked", "Revoked"]) {
        "CERT_REVOKED"
    } else if has(&["bad signature", "BadSignature"]) {
        "CERT_SIGNATURE_FAILURE"
    } else if has(&["NameConstraintViolation", "name constraint"]) {
        "PERMITTED_VIOLATION"
    } else {
        "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"
    })
}

pub(crate) fn desktop_entrypoint() -> bool {
    matches!(std::env::var("CLAUDE_CODE_ENTRYPOINT").as_deref(), Ok("claude-desktop" | "claude-desktop-3p" | "local-agent"))
}

fn signature_failure_advice(desktop: bool) -> String {
    let fix = if desktop {
        "Ask your IT team to re-issue the certificates with authority key identifiers, or, if only one of the two CAs still signs your servers' certificates, to trust only that one in this computer's certificate store and the CA file that your organization configured."
    } else {
        "Have the certificates re-issued with authority key identifiers, or, if only one of the two CAs still signs your servers' certificates, trust only that one in the system certificate store and the NODE_EXTRA_CA_CERTS file."
    };
    format!("After a CA renewal, this can mean that this computer trusts two CA certificates with the same name but different keys, and the server's certificates don't say which key signed them. {fix} If no CA was renewed, don't work around this error, because it can also mean that something on the network changed the connection.")
}

fn name_constraint_advice(code: &str) -> &'static str {
    match code {
        "NAME_CONSTRAINTS_WITHOUT_SANS" => "A certificate authority in the server's chain limits the names that it may certify (a name constraint), and under such an authority this client needs the server's certificate to list its names as subject alternative names, and it lists none. Whoever runs the server, proxy or gateway can fix this with a new certificate that lists them.",
        "UNSUPPORTED_CONSTRAINT_TYPE" => "A certificate authority in the server's chain limits the names that it may certify (a name constraint), and the limit covers a kind of name that this client can't check, usually IP addresses. This client refuses any certificate under such an authority that lists a name of that kind, whether or not the name fits. Whoever runs the server, proxy or gateway can fix this with a new certificate whose chain, including the trusted root, has no such limit, or with one that lists only DNS names that every authority in the chain allows, which clients must then use to reach the server.",
        _ => "A certificate authority in the server's chain limits the names that it may certify (a name constraint), and a name in the server's certificate breaks that limit. If the certificate has no DNS subject alternative name, its common name can be checked as a DNS name, even if it's an address. Whoever runs the server, proxy or gateway can fix this with a new certificate whose names all fit the limit, or one whose chain, including the trusted root, has no such limit.",
    }
}

fn certificate_failure_text(code: &str, desktop: bool) -> String {
    let trust = if desktop {
        "ask your IT team to add that CA to this computer's certificate store or to the CA file that your organization configured."
    } else {
        "set NODE_EXTRA_CA_CERTS to that CA bundle, or add it to the system certificate store \u{b7} see https://code.claude.com/docs/en/network-config"
    };
    match code {
        "UNABLE_TO_GET_ISSUER_CERT" => {
            let fix = if desktop {
                "ask your IT team to remove it from this computer's certificate store or the CA file that your organization configured, or to add its issuer there."
            } else {
                "remove it from the system certificate store or the NODE_EXTRA_CA_CERTS file, or add its issuer there."
            };
            format!("Unable to connect to API: SSL certificate verification failed ({code}). The certificates this computer trusts include a CA certificate whose own issuer is missing, often a leftover from a renewal: {fix}")
        }
        "UNABLE_TO_GET_ISSUER_CERT_LOCALLY" if ca_certs::store::signer_missing() => ca_certs::store::signer_missing_text(code, desktop),
        "UNABLE_TO_VERIFY_LEAF_SIGNATURE" | "UNABLE_TO_GET_ISSUER_CERT_LOCALLY" => format!(
            "Unable to connect to API: SSL certificate verification failed ({code}). The certificates the server sent don't lead to a trusted authority. If the server leaves out an intermediate certificate, which browsers fetch by themselves, whoever runs it must have it send its full chain. If it is a TLS-inspecting corporate proxy or a gateway signed by a private CA, {trust}"
        ),
        "CERT_HAS_EXPIRED" => "Unable to connect to API: SSL certificate has expired".to_string(),
        "CERT_REVOKED" => "Unable to connect to API: SSL certificate has been revoked".to_string(),
        "DEPTH_ZERO_SELF_SIGNED_CERT" | "SELF_SIGNED_CERT_IN_CHAIN" => format!(
            "Unable to connect to API: Self-signed certificate detected ({code}). The certificate comes from an authority Claude Code doesn't trust, usually a TLS-inspecting corporate proxy or a gateway signed by a private CA: {trust}"
        ),
        "ERR_TLS_CERT_ALTNAME_INVALID" | "HOSTNAME_MISMATCH" => "Unable to connect to API: SSL certificate hostname mismatch".to_string(),
        "CERT_NOT_YET_VALID" => "Unable to connect to API: SSL certificate is not yet valid".to_string(),
        "PERMITTED_VIOLATION" | "EXCLUDED_VIOLATION" | "NAME_CONSTRAINTS_WITHOUT_SANS" | "UNSUPPORTED_CONSTRAINT_TYPE" => {
            format!("Unable to connect to API: SSL certificate verification failed ({code}). {}", name_constraint_advice(code))
        }
        "CERT_SIGNATURE_FAILURE" => format!("Unable to connect to API: SSL certificate verification failed ({code}). {}", signature_failure_advice(desktop)),
        _ => format!("Unable to connect to API: SSL error ({code})"),
    }
}

fn is_retryable(status: u16, body: &str, should_retry: Option<&str>) -> bool {
    // An overloaded body is retried even when the server says not to.
    if overloaded_body(body) {
        return true;
    }
    if should_retry == Some("false") {
        return false;
    }
    if should_retry == Some("true") {
        return true;
    }
    matches!(status, 401 | 408 | 409 | 429) || status >= 500
}

fn overload_limited(model: &str, subscriber: bool) -> bool {
    let id = crate::model::canonical(model);
    !subscriber && ["opus", "fable", "mythos"].iter().any(|family| id.contains(family))
}

fn retry_delay(attempt: u32, retry_after: Option<&str>) -> Duration {
    retry_delay_within(attempt, retry_after, transport::backoff(false))
}

fn retry_delay_within(attempt: u32, retry_after: Option<&str>, bounds: transport::Backoff) -> Duration {
    let base = if attempt == 0 {
        bounds.base_ms / 2
    } else {
        bounds.base_ms.saturating_mul(2u64.saturating_pow(attempt - 1))
    }.min(bounds.cap_ms);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // Sleep wakes on millisecond boundaries, so mix the whole clock value.
    let mut seed = nanos ^ 0x9E37_79B9_7F4A_7C15;
    seed = (seed ^ (seed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    seed = (seed ^ (seed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    seed ^= seed >> 31;
    let unit = (seed >> 11) as f64 / (1u64 << 53) as f64;
    let jittered = base + (unit * base as f64 * 0.25) as u64;
    let millis = match retry_after.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(secs) => jittered.max(secs.saturating_mul(1000)),
        None => jittered,
    };
    Duration::from_millis(millis)
}

fn plan_retry(
    attempt: u32,
    status: u16,
    body: &str,
    retry_after: Option<&str>,
    should_retry: Option<&str>,
    overloads: &mut u32,
    overload_limit: bool,
) -> RetryPlan {
    if overload_limit && is_overloaded(status, body) {
        *overloads += 1;
        if *overloads >= OVERLOADED_LIMIT {
            return RetryPlan::Overloaded;
        }
    }
    if attempt > max_retries() || !is_retryable(status, body, should_retry) {
        return RetryPlan::GiveUp;
    }
    let bounds = transport::backoff(is_overloaded(status, body));
    let delay = retry_delay_within(attempt, retry_after, bounds);
    if delay > bounds.retry_after_limit {
        return RetryPlan::GiveUp;
    }
    RetryPlan::Retry(delay)
}

fn error_message(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/message")
                .and_then(|m| m.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| body.to_string())
}

fn error_type(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .pointer("/error/type")?
        .as_str()
        .map(str::to_string)
}

fn header_value(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

#[derive(Clone, Copy, PartialEq)]
enum DisplayProbe {
    Idle,
    Retrying,
    Spent,
}

#[derive(Clone, Copy, Debug, Default)]
struct StickyRefusals {
    display: bool,
    thinking_token_count: bool,
    system_turns: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct PreviousResponse {
    message_id: String,
    position: Option<(u64, u64)>,
}

const BILLING_HEADER: &str = "x-anthropic-billing-header:";

fn billing_position(system: &[SystemBlock]) -> Option<(u64, u64)> {
    let header = system.iter().find(|block| block.text.starts_with(BILLING_HEADER))?;
    let field = |name: &str| -> Option<u64> {
        let start = header.text.find(&format!(" {name}="))? + name.len() + 2;
        header.text[start..].split(';').next()?.parse().ok()
    };
    Some((field("cc_prompt_index")?, field("cc_turn_index")?))
}

fn with_previous_response(header: &str, previous: &PreviousResponse) -> String {
    let mut header = header.to_string();
    let id_ok = previous
        .message_id
        .strip_prefix("msg_")
        .is_some_and(|rest| (1..=64).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    if id_ok {
        header.push_str(&format!(" cc_prev_msg={};", previous.message_id));
    }
    if let Some((prompt, turn)) = previous.position.filter(|(_, turn)| *turn >= 1) {
        header.push_str(&format!(" cc_prev_prompt_index={prompt}; cc_prev_turn_index={turn};"));
    }
    header
}

#[derive(Debug, Default)]
struct Recovery {
    session_id: Option<std::sync::Arc<str>>,
    sticky: StickyRefusals,
    tool_search_refused: bool,
    dangerous_tool_use_refused: bool,
    dangerous_tool_use_sent: bool,
    classifier_beta_epoch: u64,
    tool_search_named: bool,
    pending_context_compacted: Option<&'static str>,
    last_main_response: Option<PreviousResponse>,
    response_before_compaction: Option<PreviousResponse>,
    fallback_credit: bool,
    inline_tools_refused: Option<Option<std::sync::Arc<str>>>,
    short_schemas: repair::ShortSchemas,
}

#[derive(Clone, Debug)]
pub struct RequestScope {
    session_id: std::sync::Arc<str>,
    classifier_beta_epoch: u64,
    dangerous_tool_use_refused: bool,
    dangerous_tool_use_sent: bool,
    sticky: StickyRefusals,
    owner: std::sync::Weak<std::sync::Mutex<Recovery>>,
}

impl RequestScope {
    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }
}

pub(crate) struct SessionIdentityGuard<'a>(
    std::sync::MutexGuard<'a, Recovery>,
    std::sync::Weak<std::sync::Mutex<Recovery>>,
);

impl std::ops::Deref for SessionIdentityGuard<'_> {
    type Target = Option<std::sync::Arc<str>>;

    fn deref(&self) -> &Self::Target {
        &self.0.session_id
    }
}

impl std::ops::DerefMut for SessionIdentityGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0.session_id
    }
}

impl SessionIdentityGuard<'_> {
    pub(crate) fn matches_scope(&self, scope: &RequestScope) -> bool {
        std::sync::Weak::ptr_eq(&self.1, &scope.owner)
            && self.0.session_id.as_deref() == Some(scope.session_id())
            && self.0.classifier_beta_epoch == scope.classifier_beta_epoch
    }

    pub(crate) fn advance_classifier_epoch_preserving_beta(&mut self) {
        self.0.classifier_beta_epoch = self.0.classifier_beta_epoch.wrapping_add(1);
    }

    pub(crate) fn reset_classifier_beta(&mut self) {
        self.advance_classifier_epoch_preserving_beta();
        // The new conversation's beta set starts empty: it asks for the
        // classifier beta again only while the gateway latch is off.
        self.0.dangerous_tool_use_refused = false;
        self.0.dangerous_tool_use_sent = false;
        self.0.sticky = StickyRefusals::default();
        self.0.pending_context_compacted = None;
        self.0.fallback_credit = false;
        CONTEXT_1M_REFUSED.lock().clear();
        repair::clear_thinking_off_field_refusals();
    }

    pub(crate) fn arm_context_compacted(&mut self, trigger: &'static str) {
        self.0.pending_context_compacted = Some(trigger);
        let before = self.0.last_main_response.clone().or_else(|| self.0.response_before_compaction.take());
        self.0.response_before_compaction = before;
    }

    pub(crate) fn refresh_scope(&self, old: &RequestScope) -> Result<RequestScope> {
        if !std::sync::Weak::ptr_eq(&self.1, &old.owner)
            || self.0.session_id.as_deref() != Some(old.session_id())
            || self.0.classifier_beta_epoch != old.classifier_beta_epoch.wrapping_add(1)
        {
            bail!("request scope is no longer current");
        }
        Ok(RequestScope {
            session_id: old.session_id.clone(),
            classifier_beta_epoch: self.0.classifier_beta_epoch,
            dangerous_tool_use_refused: self.0.dangerous_tool_use_refused,
            dangerous_tool_use_sent: self.0.dangerous_tool_use_sent,
            sticky: self.0.sticky,
            owner: self.1.clone(),
        })
    }
}

#[derive(Debug)]
pub struct SystemTurnsRefused;

impl std::fmt::Display for SystemTurnsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("system messages refused")
    }
}

impl std::error::Error for SystemTurnsRefused {}

#[derive(Debug)]
pub struct ThinkingRefused;

impl std::fmt::Display for ThinkingRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("thinking signature refused")
    }
}

impl std::error::Error for ThinkingRefused {}

#[derive(Debug, thiserror::Error)]
#[error("context hint refused")]
pub(crate) struct ContextHintResend {
    pub microcompact: bool,
}

#[derive(Debug)]
pub struct ToolSearchRefused {
    pub status: Box<ApiStatusError>,
}

impl std::fmt::Display for ToolSearchRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.status.text)
    }
}

impl std::error::Error for ToolSearchRefused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.status.as_ref())
    }
}

fn names_defer_loading(message: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    message.match_indices("defer_loading").any(|(at, found)| {
        !message[..at].chars().next_back().is_some_and(word)
            && !message[at + found.len()..].chars().next().is_some_and(word)
    })
}

fn message_events(message: &Value) -> Vec<Value> {
    let mut start = message.clone();
    if let Some(object) = start.as_object_mut() {
        object.insert("content".into(), json!([]));
        object.insert("stop_reason".into(), Value::Null);
        object.insert("stop_sequence".into(), Value::Null);
        if let Some(usage) = object.get_mut("usage").and_then(Value::as_object_mut) {
            usage.insert("output_tokens".into(), json!(0));
        }
    }
    let mut events = vec![json!({"type": "message_start", "message": start})];
    let empty = Vec::new();
    let blocks = message.get("content").and_then(Value::as_array).unwrap_or(&empty);
    for (index, block) in blocks.iter().enumerate() {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                events.push(json!({"type": "content_block_start", "index": index, "content_block": {"type": "text", "text": ""}}));
                events.push(json!({"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": block.get("text").cloned().unwrap_or(json!(""))}}));
            }
            Some("thinking") => {
                events.push(json!({"type": "content_block_start", "index": index, "content_block": {"type": "thinking", "thinking": ""}}));
                events.push(json!({"type": "content_block_delta", "index": index, "delta": {"type": "thinking_delta", "thinking": block.get("thinking").cloned().unwrap_or(json!(""))}}));
                if let Some(signature) = block.get("signature") {
                    events.push(json!({"type": "content_block_delta", "index": index, "delta": {"type": "signature_delta", "signature": signature}}));
                }
            }
            _ => events.push(json!({"type": "content_block_start", "index": index, "content_block": block})),
        }
        events.push(json!({"type": "content_block_stop", "index": index}));
    }
    events.push(json!({
        "type": "message_delta",
        "delta": {
            "stop_reason": message.get("stop_reason").cloned().unwrap_or(Value::Null),
            "stop_sequence": message.get("stop_sequence").cloned().unwrap_or(Value::Null),
        },
        "usage": {"output_tokens": message.pointer("/usage/output_tokens").cloned().unwrap_or(json!(0))},
    }));
    if let Some(results) = message.get("safeguard_results").filter(|results| !results.is_null()) {
        if let Some(delta) = events.last_mut().and_then(|event| event.get_mut("delta")).and_then(Value::as_object_mut) {
            delta.insert("safeguard_results".into(), results.clone());
        }
    }
    events.push(json!({"type": "message_stop"}));
    events
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct QueryLabel {
    pub source: String,
    pub teammate: bool,
    pub workflow: bool,
}

const MAIN_THREAD_SOURCES: [&str; 7] = [
    "repl_main_thread",
    "repl_main_thread:outputStyle:custom",
    "repl_main_thread:outputStyle:Concise",
    "repl_main_thread:outputStyle:Proactive",
    "repl_main_thread:outputStyle:Explanatory",
    "repl_main_thread:outputStyle:Learning",
    "sdk",
];

const MAIN_CLASS_SOURCES: [&str; 16] = [
    "agent:custom",
    "agent:default",
    "agent:builtin",
    "compact",
    "hook_agent",
    "hook_prompt",
    "side_question",
    "app_side_question",
    "web_search_tool",
    "web_fetch_apply",
    "auto_mode",
    "compact_fab_check",
    "auto_mode_critique",
    "auto_mode_setup_propose",
    "chrome_mcp",
    "artifact_comment_reply",
];

const SUMMARY_SOURCES: [&str; 26] = [
    "agent_classifier",
    "agent_namer",
    "agent_summary",
    "artifact_comment_analyst",
    "artifact_comment_fast_ack",
    "artifact_comment_triage",
    "auto_dream",
    "away_summary",
    "extract_memories",
    "extract_memories_first_look",
    "generate_session_title",
    "issue_candidates",
    "mcp_datetime_parse",
    "memdir_relevance",
    "model_validation",
    "plugin_eval_judge",
    "plugin_eval_mock",
    "quota_check",
    "rename_generate_name",
    "subagent_config_classifier",
    "task_ticker_close",
    "task_ticker_confirm",
    "task_ticker_step",
    "teleport_generate_title",
    "tool_use_summary_generation",
    "verify_api_key",
];

fn source_kind(source: &str) -> &'static str {
    if source.starts_with("repl_main_thread") || source == "sdk" {
        "main"
    } else if source.starts_with("agent:") || source == "hook_agent" {
        "subagent"
    } else {
        "auxiliary"
    }
}

fn request_class(source: &str, label: Option<&QueryLabel>) -> &'static str {
    if source == "compact" {
        return "compaction";
    }
    let kind = source_kind(source);
    if kind == "subagent" && label.is_some_and(|label| !label.teammate && label.workflow) {
        return "workflow";
    }
    kind
}

fn first_party_request_class(source: &str, label: Option<&QueryLabel>) -> Option<&'static str> {
    if source == "hook_agent" {
        return Some("blocking-subagent");
    }
    if source.starts_with("agent:") {
        let workflow = label.is_some_and(|label| !label.teammate && label.workflow);
        return Some(if workflow { "background-task" } else { "blocking-subagent" });
    }
    if matches!(source, "feedback" | "insights" | "issue_enhancement" | "cache_touch" | "resume_cache_warm" | "auto_mode_investigator")
        || MAIN_THREAD_SOURCES.contains(&source)
        || MAIN_CLASS_SOURCES.contains(&source)
    {
        return Some("main");
    }
    if source == "prompt_suggestion" {
        return Some("followup-generation");
    }
    SUMMARY_SOURCES.contains(&source).then_some("summary-extraction")
}

fn agent_type_header(source: &str, label: Option<&QueryLabel>) -> Option<String> {
    if !source.starts_with("agent:") {
        return None;
    }
    if label.is_some_and(|label| label.teammate) {
        return Some("teammate".to_string());
    }
    if let Some(kind) = source.strip_prefix("agent:builtin:") {
        return (!kind.is_empty()).then(|| kind.to_string());
    }
    source.starts_with("agent:custom").then(|| "custom".to_string())
}

#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base_url: String,
    lane: Lane,
    credential: std::sync::Arc<std::sync::Mutex<Credential>>,
    refresh_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub model: String,
    entrypoint: String,
    print_mode: bool,
    agent_id: Option<String>,
    parent_agent_id: Option<String>,
    query_label: Option<QueryLabel>,
    io: Option<tokio::runtime::Handle>,
    pub classifier_probe: std::sync::Arc<std::sync::Mutex<crate::classifier::ModelProbe>>,
    recovery: std::sync::Arc<std::sync::Mutex<Recovery>>,
}

pub struct ClassifyHttpError {
    pub status: Option<u16>,
    pub kind: String,
    pub retry: bool,
    pub retry_after_ms: Option<u64>,
    pub too_long_ms: Option<u64>,
    pub message: String,
}

fn retry_after_ms(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let accepted = |ms: f64| (ms > 0.0 && ms <= 2_147_483_647.0).then_some(ms.round() as u64);
    if let Some(ms) = headers
        .get("retry-after-ms")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<f64>().ok())
        .and_then(accepted)
    {
        return Some(ms);
    }
    let value = headers.get("retry-after")?.to_str().ok()?.trim();
    value.parse::<f64>().ok().and_then(|seconds| accepted(seconds * 1000.0))
}

#[derive(Default)]
struct SseLines {
    buffer: Vec<u8>,
}

impl SseLines {
    fn push(&mut self, chunk: &[u8], mut on_value: impl FnMut(&Value) -> bool) -> bool {
        self.buffer.extend_from_slice(chunk);
        let mut consumed = 0;
        let mut stopped = false;
        while let Some(pos) = self.buffer[consumed..].iter().position(|&byte| byte == b'\n') {
            let end = consumed + pos;
            let line = String::from_utf8_lossy(&self.buffer[consumed..end]);
            let line = line.strip_suffix('\r').unwrap_or(&line);
            if let Some(data) = line.strip_prefix("data:") {
                let data = data.trim();
                if !data.is_empty() {
                    if let Ok(value) = serde_json::from_str::<Value>(data) {
                        stopped = on_value(&value);
                    }
                }
            }
            consumed = end + 1;
            if stopped {
                break;
            }
        }
        self.buffer.drain(..consumed);
        stopped
    }
}

impl ApiClient {
    pub fn preconnect(&self) {
        static FIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if FIRED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if !crate::mcp_login::first_party_provider() || crate::managed_settings::gateway_login() || crate::managed_settings::load_failed() {
            return;
        }
        if config::essential_traffic_only() {
            return;
        }
        let set = |name: &str| std::env::var(name).is_ok_and(|value| !value.is_empty());
        if ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ANTHROPIC_UNIX_SOCKET", "CLAUDE_CODE_CLIENT_CERT", "CLAUDE_CODE_CLIENT_KEY"].into_iter().any(set) {
            return;
        }
        let base = match std::env::var("ANTHROPIC_BASE_URL").ok().filter(|base| !base.is_empty()) {
            Some(base) => base,
            None => match crate::oauth::endpoints() {
                Ok(endpoints) => endpoints.base_api_url.clone(),
                Err(_) => return,
            },
        };
        let url = format!("{}/api/hello", base.trim_end_matches('/'));
        let request = self.http.head(url).timeout(Duration::from_secs(10));
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = request.send().await;
            });
        }
    }

    pub fn from_settings(settings: &Settings, model_override: Option<&str>, interactive: bool) -> Result<Self> {
        let credential = Credential::resolve(settings.api_key_helper.as_deref(), interactive)?;
        let model = model_override
            .map(|s| s.to_string())
            .or_else(|| std::env::var("ANTHROPIC_MODEL").ok())
            .or_else(|| settings.model.clone())
            .unwrap_or_else(|| "claude-sonnet-5-5".to_string());
        let configured = std::env::var("ANTHROPIC_BASE_URL")
            .ok()
            .or_else(|| credential.profile_base_url.clone());
        let lane = Lane::resolve(&model);
        let base_url = lane.base_url(configured.as_deref()).trim_end_matches('/').to_string();
        if lane.refusal().is_none() && !credential_origin::valid_base(&base_url) {
            bail!("API base URL requires HTTPS (or HTTP on loopback), without credentials, query or fragment.");
        }
        credential.check_origin(&lane, &base_url)?;
        if lane.refusal().as_ref().is_none_or(lane::credential_refusal) && !lane.permits_cloud_auth(&base_url) {
            bail!("Provider credentials are not authorized for this origin. Configure a dedicated credential with the custom endpoint.");
        }
        transport::report_invalid_proxy();
        let http = api_http_client(true)?;
        repair::select_provider(lane.name());
        Ok(ApiClient {
            http,
            base_url,
            lane,
            credential: std::sync::Arc::new(std::sync::Mutex::new(credential)),
            refresh_lock: Default::default(),
            model,
            entrypoint: config::startup_entrypoint(false),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: tokio::runtime::Handle::try_current().ok(),
            classifier_probe: Default::default(),
            recovery: Default::default(),
        })
    }

    /// Gives this client its own conversation. A fork starts from a copy of
    /// its parent's classifier beta state; any other agent starts empty.
    pub fn set_agent_id(&mut self, id: String, scope: &RequestScope, fork: bool) -> Result<()> {
        if !std::sync::Weak::ptr_eq(&scope.owner, &std::sync::Arc::downgrade(&self.recovery)) {
            bail!("request scope belongs to another conversation");
        }
        let session_id = Some(scope.session_id.clone());
        let (dangerous_tool_use_refused, dangerous_tool_use_sent) = if fork { self.classifier_beta_state(Some(scope)) } else { (false, false) };
        self.recovery = std::sync::Arc::new(std::sync::Mutex::new(Recovery {
            session_id,
            dangerous_tool_use_refused,
            dangerous_tool_use_sent,
            ..Recovery::default()
        }));
        self.parent_agent_id = self.agent_id.replace(id);
        self.query_label = None;
        Ok(())
    }

    pub fn set_query_label(&mut self, label: QueryLabel) {
        self.query_label = Some(label);
    }

    fn query_source(&self, request: &MessagesRequest) -> String {
        if request.compaction.is_some() {
            return "compact".to_string();
        }
        if request.prompt_suggestion {
            return "prompt_suggestion".to_string();
        }
        if self.agent_id.is_some() {
            return self.query_label.as_ref().map_or_else(|| "agent:default".to_string(), |label| label.source.clone());
        }
        if self.print_mode { "sdk" } else { "repl_main_thread" }.to_string()
    }

    pub fn agent_id(&self) -> Option<&str> {
        self.agent_id.as_deref()
    }

    async fn send(&self, builder: reqwest::RequestBuilder) -> Result<reqwest::Response, SendError> {
        self.send_built(builder.build()?).await
    }

    async fn send_built(&self, request: reqwest::Request) -> Result<reqwest::Response, SendError> {
        self.send_built_within(request, transport::header_timeout(), None).await
    }

    async fn send_built_within(
        &self,
        mut request: reqwest::Request,
        limit: Duration,
        signing: Option<(&[u8], Option<&str>)>,
    ) -> Result<reqwest::Response, SendError> {
        if self.lane.uses_session_credential() && !credential_origin::matches(&self.base_url, request.url().as_str()) {
            return Err(SendError::Helper("Request does not match credential origin"));
        }
        crate::security_settings::confirm(request.url(), crate::security_settings::Service::Model)
            .await.map_err(SendError::Helper)?;
        let helper = custom_headers_helper::model(&self.lane, &self.base_url).await;
        let client = if helper.is_some() {
            helper_http_client()?
        } else {
            if let Some((payload, region)) = signing {
                self.sign_lane_in(&mut request, payload, region);
            }
            match keep_alive_disabled_client() {
                Some(fresh) => fresh,
                None => &self.http,
            }
        };
        let log = sdk_log::Request::start(&request, limit);
        // Insert helper secrets only at the original destination, after logging
        // and mod routing, but before the provider signs the final headers.
        let dispatch = |mut request: reqwest::Request| {
            if let Some(helper) = &helper {
                helper.apply(request.headers_mut());
                if let Some((payload, region)) = signing {
                    self.sign_lane_in(&mut request, payload, region);
                }
            }
            self.dispatch(client, request)
        };
        let sent = async {
            if !crate::mods::core_fetch::is_hooked() {
                return transport::send_encoded(request, dispatch).await;
            }
            let sign_in = self.sign_in_token();
            crate::mods::core_fetch::through(request, sign_in.as_deref(), dispatch).await
        };
        match crate::platform::awake_timeout(limit, sent).await {
            Ok(result) => {
                log.finish(&result);
                if let (Some(helper), Ok(response)) = (&helper, &result) {
                    helper.check_response(response)?;
                }
                result.map_err(SendError::Http)
            }
            Err(_) => {
                log.timed_out();
                Err(SendError::TimedOut)
            }
        }
    }

    fn sign_in_token(&self) -> Option<String> {
        match &self.credential().auth {
            Some(Auth::Bearer(token)) if std::env::var_os("ANTHROPIC_AUTH_TOKEN").is_none() => Some(token.clone()),
            _ => None,
        }
    }

    async fn dispatch(&self, client: &reqwest::Client, mut request: reqwest::Request) -> reqwest::Result<reqwest::Response> {
        // Attach the organization token after request hooks, and only to
        // the provider origin for which this organization obtained it.
        if let Some(route) = crate::gateway_signin::idp::active() {
            if self.lane.name() == route.provider() && self.base_url == route.base
                && request.url().as_str().strip_prefix(&route.base).is_some_and(|path| path.starts_with('/'))
            {
                if let Some(mut value) = route.bearer().and_then(|token| reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).ok()) {
                    value.set_sensitive(true);
                    request.headers_mut().insert(reqwest::header::AUTHORIZATION, value);
                }
            }
        }
        crate::privacy::model(&request);
        let foreign = |io: &&tokio::runtime::Handle| {
            tokio::runtime::Handle::try_current().map_or(true, |current| current.id() != io.id())
        };
        let Some(io) = self.io.as_ref().filter(foreign) else {
            return client.execute(request).await;
        };
        let client = client.clone();
        let mut task = AbortOnDrop(io.spawn(async move { client.execute(request).await }));
        match (&mut task.0).await {
            Ok(response) => response,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            // Cancelled: the main runtime is shutting down with the process.
            Err(_) => std::future::pending().await,
        }
    }

    fn bedrock_stream_kind(&self, headers: &reqwest::header::HeaderMap) -> Result<Option<eventstream::Decoder>, String> {
        if !matches!(self.lane, Lane::Bedrock(..)) {
            return Ok(None);
        }
        let declared = headers.get("content-type").and_then(|value| value.to_str().ok()).filter(|value| !value.is_empty());
        let content_type = match declared {
            Some(declared) => declared.to_string(),
            None if !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_BEDROCK_CONTENT_TYPE_DEFAULT") => "application/vnd.amazon.eventstream".to_string(),
            None => return Ok(None),
        };
        if content_type.to_ascii_lowercase().contains("vnd.amazon.eventstream") {
            return Ok(Some(eventstream::Decoder::default()));
        }
        if crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_BEDROCK_CONTENT_TYPE_GUARD") {
            return Ok(None);
        }
        Err(content_type)
    }

    fn stream_idle_limit(&self) -> Option<Duration> {
        let first_party = matches!(self.lane, Lane::FirstParty) && wire::first_party_base_url();
        let bedrock = matches!(self.lane, Lane::Bedrock(..));
        [transport::sse_idle(), transport::byte_idle(first_party, bedrock)].into_iter().flatten().min()
    }

    fn first_byte_window_armed(&self, non_streaming: bool, body: &[u8]) -> (Duration, bool) {
        let ceiling = transport::header_timeout();
        let gateway = matches!(self.lane, Lane::Gateway)
            && transport::first_byte_ms_in(&|name| std::env::var(name).ok()).is_some()
            && transport::byte_watchdog_on(&|name| std::env::var(name).ok(), !matches!(crate::config::growthbook_feature("tengu_stream_watchdog_default_on"), Some(serde_json::Value::Bool(false))));
        if non_streaming {
            return (transport::nonstreaming_timeout(), false);
        }
        if !(gateway || matches!(self.lane, Lane::Bedrock(..)) && transport::byte_idle(false, true).is_some()) {
            return (ceiling, false);
        }
        let first_byte = transport::first_byte_ms_in(&|name| std::env::var(name).ok())
            .or_else(|| transport::byte_idle(false, true).map(|idle| idle.as_millis() as u64));
        let timeout_ms = i64::try_from(ceiling.as_millis()).unwrap_or(i64::MAX);
        match first_byte.and_then(|ms| transport::first_byte_window(ms, body.len(), timeout_ms)) {
            Some(window) if window < ceiling => (window, true),
            _ => (ceiling, false),
        }
    }

    fn overload_limit(&self, model: &str) -> bool {
        overload_limited(model, self.refreshable())
    }

    fn usage_recheck_eligible(&self, headers: &reqwest::header::HeaderMap, body: &str) -> bool {
        if !config::growthbook_gate("tengu_bright_wall")
            || config::essential_traffic_only()
            || !self.claude_ai_login()
            || !matches!(self.lane, Lane::FirstParty)
        {
            return false;
        }
        let rejected = headers.get("anthropic-ratelimit-unified-status").and_then(|value| value.to_str().ok()) == Some("rejected");
        let limits = crate::quota_state::refused_limits(headers, &serde_json::from_str(body).unwrap_or(Value::Null));
        let overage = limits.error_code.is_some()
            || limits.is_using_overage
            || limits.overage_in_use && limits.rate_limit_type.as_deref() != Some("overage");
        let now_ms = crate::quota_state::now_ms();
        rejected
            && !overage
            && matches!(limits.rate_limit_type.as_deref(), Some("five_hour" | "seven_day"))
            && limits.resets_at.is_some_and(|at| at.is_finite() && at * 1000.0 > now_ms)
    }

    async fn sleep_usage_limit_wait(&self, wait: Duration, interval_ms: u64, lifts: u32) -> Duration {
        const STEP: Duration = Duration::from_millis(30_000);
        let bounds = transport::Backoff { base_ms: interval_ms, cap_ms: 10_800_000, retry_after_limit: Duration::MAX };
        let mut left = wait;
        let mut countdown = Duration::ZERO;
        let mut probe_spent = Duration::ZERO;
        while !left.is_zero() {
            if countdown.is_zero() {
                countdown = retry_delay_within(1 + lifts, None, bounds);
            }
            let step = left.min(STEP);
            tokio::time::sleep(step.saturating_sub(probe_spent)).await;
            probe_spent = Duration::ZERO;
            left -= step;
            countdown = countdown.saturating_sub(step);
            if countdown.is_zero() && left > STEP {
                let started = std::time::Instant::now();
                let model = crate::model::family_default("haiku");
                if let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(3000), crate::quota::probe(self, &model)).await {
                    crate::skills::debug_log_line("[usage limit recheck] probe admitted: the request is sent again now");
                    return left;
                }
                crate::skills::debug_log_line("[usage limit recheck] probe refused: the request sleeps on");
                probe_spent = started.elapsed();
            }
        }
        Duration::ZERO
    }

    pub fn set_entrypoint(&mut self, print: bool) {
        self.entrypoint = config::startup_entrypoint(print);
        self.print_mode = print;
    }

    pub(crate) fn session_identity_guard(&self) -> Result<SessionIdentityGuard<'_>> {
        self.recovery.lock()
            .map(|guard| SessionIdentityGuard(guard, std::sync::Arc::downgrade(&self.recovery)))
            .map_err(|_| anyhow!("conversation state lock poisoned"))
    }

    pub(crate) fn replace_session_id(&self, id: &str) -> Result<()> {
        let mut slot = self.session_identity_guard()?;
        *slot = Some(std::sync::Arc::from(id));
        Ok(())
    }

    fn credential(&self) -> std::sync::MutexGuard<'_, Credential> {
        self.credential.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn auth(&self) -> Option<Auth> {
        let (auth, helper, interactive) = {
            let credential = self.credential();
            let helper = credential.helper_bearer.then(|| credential.api_key_helper.clone()).flatten();
            (credential.auth.clone(), helper, credential.interactive)
        };
        let Some(helper) = helper else {
            return auth;
        };
        match crate::oauth::api_key_helper::key(&helper, !interactive, true) {
            Some(key) if key != crate::oauth::api_key_helper::FAILED => {
                let fresh = Auth::ApiKey(key);
                self.credential().auth = Some(fresh.clone());
                Some(fresh)
            }
            _ => auth,
        }
    }

    fn refreshable(&self) -> bool {
        self.credential().refreshable
    }

    /// A claude.ai subscriber's token: a stored login, or the long-lived
    /// token `CLAUDE_CODE_OAUTH_TOKEN` carries, whose scopes include
    /// inference. Its responses carry the account's rate-limit headers.
    pub fn claude_ai_subscriber(&self) -> bool {
        self.credential().subscriber()
    }

    pub fn reload_credential(&self) -> Result<()> {
        let (helper, interactive) = {
            let credential = self.credential();
            (credential.api_key_helper.clone(), credential.interactive)
        };
        let next = Credential::resolve(helper.as_deref(), interactive)?;
        next.check_origin(&self.lane, &self.base_url)?;
        *self.credential() = next;
        // A sign-in may switch accounts: the old account's grace zone ends.
        crate::quota_state::reset_grace();
        crate::model::access::credentials_changed();
        Ok(())
    }

    pub fn is_bearer(&self) -> bool {
        matches!(self.credential().auth, Some(Auth::Bearer(_)))
    }

    fn uses_oauth_beta(&self) -> bool {
        let credential = self.credential();
        credential.oauth_bearer && matches!(credential.auth, Some(Auth::Bearer(_) | Auth::Federated(_)))
    }

    pub fn api_key(&self) -> Option<String> {
        match self.auth()? {
            Auth::ApiKey(key) => Some(key),
            Auth::Bearer(_) | Auth::Federated(_) => None,
        }
    }

    pub fn helper_betas(&self, model: &str) -> Vec<String> {
        let bearer = self.is_bearer();
        let mut betas = Vec::with_capacity(12);
        if !crate::model::is_haiku_family(model) {
            betas.push("claude-code-20250219");
        }
        betas.extend(["interleaved-thinking-2025-05-14", "redact-thinking-2026-02-12", "context-management-2025-06-27"]);
        if bearer {
            betas.push("prompt-caching-scope-2026-01-05");
        }
        betas.extend(["per-turn-control-2026-07-01", "mid-conversation-tool-changes-2026-07-01", "thinking-token-count-2026-05-13"]);
        if bearer {
            betas.push("mid-conversation-system-clear-at-2026-08-21");
        }
        betas.extend(["effort-2025-11-24", "structured-outputs-2025-12-15"]);
        if bearer {
            betas.push("cache-diagnosis-2026-04-07");
        }
        betas.into_iter().map(str::to_string).collect()
    }

    async fn ensure_fresh(&self) {
        if matches!(self.lane, Lane::Gateway) && crate::gateway_signin::held().is_some() {
            if let Ok(Some((base, jwt))) = crate::gateway_signin::refresh::bearer().await {
                if credential_origin::matches(&base, &self.base_url) {
                    self.credential().auth = Some(Auth::Bearer(jwt));
                }
            }
            return;
        }
        if let Some(federation) = self.federation() {
            let _ = federation.token(&self.http, &crate::wif::user_agent(&self.entrypoint)).await;
            return;
        }
        if self.credential().profile {
            let _guard = self.refresh_lock.lock().await;
            let Some(profile) = crate::oauth::profile_token(false) else { return };
            if !credential_origin::matches(profile.credential_base(), &self.base_url) {
                return;
            }
            let token = if profile.fresh() { Some(profile.access_token.clone()) } else { profile.refresh().await.ok() };
            if let Some(token) = token {
                self.credential().auth = Some(Auth::Bearer(token));
            }
            return;
        }
        if !self.refreshable() {
            return;
        }
        let _guard = self.refresh_lock.lock().await;
        if crate::oauth::refresh_stored(false).await {
            if let Some(stored) = crate::oauth::load() {
                self.adopt_stored_token(stored.access_token);
            }
        }
    }

    fn adopt_stored_token(&self, token: String) {
        let mut credential = self.credential();
        if credential.refreshable && crate::oauth::endpoints().is_ok_and(|e| credential_origin::matches(&e.base_api_url, &self.base_url)) {
            credential.auth = Some(Auth::Bearer(token));
        }
    }

    fn federation(&self) -> Option<std::sync::Arc<crate::wif::Federation>> {
        match &self.credential().auth {
            Some(Auth::Federated(federation)) => Some(federation.clone()),
            _ => None,
        }
    }

    pub fn has_auth(&self) -> bool {
        !self.lane.uses_session_credential()
            || crate::config::use_anthropic_aws()
            || crate::config::use_anthropic_google_cloud()
            || crate::config::use_mantle()
            || crate::config::use_gateway()
            || self.auth().is_some()
    }

    pub fn profile_status(&self) -> Option<String> {
        let (helper, in_use) = {
            let credential = self.credential();
            (credential.api_key_helper.is_some(), credential.profile || matches!(credential.auth, Some(Auth::Federated(_))))
        };
        crate::wif::active(helper)?;
        Some(format!("{}{}", crate::wif::status_label(), if in_use { "" } else { " \u{b7} not in use" }))
    }

    pub fn forget_rejected_env_key(&self) {
        let Ok(key) = std::env::var("ANTHROPIC_API_KEY") else { return };
        if crate::config::key_response(&key) != Some(false) {
            return;
        }
        let mut credential = self.credential();
        if matches!(credential.auth.as_ref(), Some(Auth::ApiKey(held)) if *held == key) {
            credential.auth = None;
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(crate) async fn feedback_request(&self, body: Vec<u8>) -> Result<reqwest::Response, SendError> {
        self.ensure_fresh().await;
        let base = if cfg!(test) { self.base_url.clone() } else { crate::oauth::endpoints().map_err(|_| SendError::Helper("Invalid OAuth endpoint"))?.base_api_url };
        if !self.lane.uses_session_credential() || !credential_origin::matches(&self.base_url, &base) {
            return Err(SendError::Helper("Feedback endpoint does not match credential origin"));
        }
        let mut request = self.http.post(format!("{base}/api/claude_cli_feedback"))
            .header("content-type", "application/json")
            .timeout(std::time::Duration::from_secs(30))
            .body(body);
        {
            let credential = self.credential();
            request = match &credential.auth {
                Some(Auth::ApiKey(key)) => {
                    let request = request.header("x-api-key", key.as_str());
                    match &credential.additional_auth_token {
                        Some(token) => request.bearer_auth(token),
                        None if credential.helper_bearer => request.bearer_auth(key),
                        None => request,
                    }
                },
                Some(Auth::Bearer(token)) => request.bearer_auth(token),
                Some(Auth::Federated(federation)) => match federation.current().filter(|_| federation.issued_for(&base)) {
                    Some(Ok(token)) => request.bearer_auth(token),
                    _ => request,
                },
                None => request,
            };
        }
        request.send().await.map_err(SendError::Http)
    }

    #[cfg(test)]
    pub(crate) fn feedback_test_client(base_url: String) -> Self {
        Self {
            http: reqwest::Client::new(),
            base_url,
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "sdk-cli".into(),
            print_mode: true,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        }
    }

    pub fn auth_source(&self) -> Option<&'static str> {
        let managed_key = self.credential().managed_key;
        match self.auth().as_ref()? {
            Auth::ApiKey(_) if managed_key => Some("/login managed key"),
            Auth::ApiKey(_) => Some(if std::env::var("ANTHROPIC_API_KEY").is_ok() {
                "ANTHROPIC_API_KEY"
            } else {
                "apiKeyHelper"
            }),
            Auth::Bearer(_) => Some(if std::env::var("ANTHROPIC_AUTH_TOKEN").is_ok() {
                "ANTHROPIC_AUTH_TOKEN"
            } else {
                "OAuth token"
            }),
            Auth::Federated(_) => None,
        }
    }
    pub fn request_route(&self) -> (&'static str, &'static str) {
        let env_nonempty = |key: &str| {
            std::env::var(key).ok().is_some_and(|v| !v.trim().is_empty())
        };
        let flag = |key: &str| crate::config::env_flag(key).unwrap_or(false);
        if flag("CLAUDE_CODE_USE_GATEWAY") {
            return ("gateway", "gateway");
        }
        if flag("CLAUDE_CODE_USE_BEDROCK") {
            let prov = if env_nonempty("ANTHROPIC_BEDROCK_BASE_URL") { "customEndpoint" } else { "bedrock" };
            return (prov, "cloud");
        }
        if flag("CLAUDE_CODE_USE_FOUNDRY") {
            let prov = if env_nonempty("ANTHROPIC_FOUNDRY_BASE_URL") { "customEndpoint" } else { "foundry" };
            return (prov, "cloud");
        }
        if flag("CLAUDE_CODE_USE_ANTHROPIC_AWS") {
            let prov = if env_nonempty("ANTHROPIC_BASE_URL") { "customEndpoint" } else { "anthropicAws" };
            return (prov, "cloud");
        }
        if flag("CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD") {
            let prov = if env_nonempty("ANTHROPIC_BASE_URL") { "customEndpoint" } else { "other" };
            return (prov, "cloud");
        }
        if flag("CLAUDE_CODE_USE_MANTLE") {
            let prov = if env_nonempty("ANTHROPIC_BASE_URL") { "customEndpoint" } else { "mantle" };
            return (prov, "cloud");
        }
        if flag("CLAUDE_CODE_USE_VERTEX") {
            let prov = if env_nonempty("ANTHROPIC_VERTEX_BASE_URL") { "customEndpoint" } else { "vertex" };
            return (prov, "cloud");
        }
        let custom_first_party = std::env::var("ANTHROPIC_BASE_URL")
            .ok()
            .map(|v| v.trim().trim_end_matches('/').to_string())
            .is_some_and(|v| !v.is_empty() && v != "https://api.anthropic.com");
        let prov = if custom_first_party { "customEndpoint" } else { "anthropic" };
        let cred = match self.auth().as_ref() {
            Some(Auth::ApiKey(_)) => "key",
            Some(Auth::Bearer(_)) => {
                if env_nonempty("ANTHROPIC_AUTH_TOKEN") {
                    "token"
                } else {
                    "login"
                }
            }
            Some(Auth::Federated(_)) => "cloud",
            None => "none",
        };
        (prov, cred)
    }

    pub fn entrypoint(&self) -> &str {
        &self.entrypoint
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn set_model(&mut self, model: String) {
        self.model = model;
    }

    pub fn session_id(&self) -> Option<String> {
        self.recovery.lock().ok().and_then(|state| state.session_id.as_deref().map(str::to_string))
    }

    pub(crate) fn current_session_id(&self) -> Result<String> {
        let state = self.recovery.lock().map_err(|_| anyhow!("conversation state lock poisoned"))?;
        state.session_id.as_deref().map(str::to_string)
            .ok_or_else(|| anyhow!("session identity is not initialized"))
    }

    pub(crate) fn request_scope(&self) -> Result<RequestScope> {
        let state = self.recovery.lock().map_err(|_| anyhow!("conversation state lock poisoned"))?;
        let session_id = state.session_id.clone().ok_or_else(|| anyhow!("session identity is not initialized"))?;
        Ok(RequestScope {
            session_id,
            classifier_beta_epoch: state.classifier_beta_epoch,
            dangerous_tool_use_refused: state.dangerous_tool_use_refused,
            dangerous_tool_use_sent: state.dangerous_tool_use_sent,
            sticky: state.sticky,
            owner: std::sync::Arc::downgrade(&self.recovery),
        })
    }

    pub(crate) fn refresh_scope(&self, scope: &RequestScope) -> Result<RequestScope> {
        self.scope_session(Some(scope))?;
        let guard = self.session_identity_guard()?;
        if !guard.matches_scope(scope) {
            bail!("request scope is no longer current");
        }
        Ok(RequestScope {
            session_id: scope.session_id.clone(),
            classifier_beta_epoch: guard.0.classifier_beta_epoch,
            dangerous_tool_use_refused: guard.0.dangerous_tool_use_refused,
            dangerous_tool_use_sent: guard.0.dangerous_tool_use_sent,
            sticky: guard.0.sticky,
            owner: scope.owner.clone(),
        })
    }

    fn scope_session<'a>(&self, scope: Option<&'a RequestScope>) -> Result<Option<&'a str>> {
        if let Some(scope) = scope {
            if !std::sync::Weak::ptr_eq(&scope.owner, &std::sync::Arc::downgrade(&self.recovery)) {
                bail!("request scope belongs to another conversation");
            }
        }
        Ok(scope.map(RequestScope::session_id))
    }

    pub async fn quota_probe(&self, body: &Value, betas: &str, scope: Option<&RequestScope>) -> Option<(u16, reqwest::header::HeaderMap)> {
        let session_id = self.scope_session(scope).ok()?;
        self.ensure_fresh().await;
        self.require_auth().ok()?;
        let url = format!("{}/v1/messages?beta=true", self.base_url);
        let builder = self
            .headers_retry(self.http.post(&url), "", 0, "keep-alive", true, session_id)
            .header("x-stainless-timeout", transport::stainless_timeout(false))
            .anthropic_beta(betas)
            .header("x-claude-code-request-class", "auxiliary")
            .header("x-client-request-id", uuid::Uuid::new_v4().to_string())
            .body(self.wire_body(body));
        let response = self.send(builder).await.ok()?;
        let status = response.status();
        (status.is_success() || status.as_u16() == 429).then(|| (status.as_u16(), response.headers().clone()))
    }

    pub(crate) async fn gateway_models(&self, base: &str, timeout: Duration) -> std::result::Result<Value, String> {
        if !self.lane.uses_session_credential() || !credential_origin::matches(&self.base_url, base) {
            return Err("skipped: gateway does not match credential origin".to_string());
        }
        let (bearer, key) = {
            let credential = self.credential();
            match &credential.auth {
                Some(Auth::ApiKey(key)) => (credential.additional_auth_token.clone().or_else(|| credential.helper_bearer.then(|| key.clone())), Some(key.clone())),
                Some(Auth::Bearer(token)) if !credential.oauth_bearer && !credential.refreshable && !credential.profile => (Some(token.clone()), None),
                _ => (None, None),
            }
        };
        if bearer.is_none() && key.is_none() {
            return Err("skipped: no credential (ANTHROPIC_AUTH_TOKEN, apiKeyHelper, or API key)".to_string());
        }
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(bearer) = bearer {
            headers.push(("Authorization".into(), format!("Bearer {bearer}")));
        }
        if let Some(key) = key {
            headers.push(("x-api-key".into(), key));
        }
        headers.push(("anthropic-version".into(), "2023-06-01".into()));
        headers.push(("User-Agent".into(), format!("claude-code/{}", config::VERSION)));
        for (name, value) in self.scoped_headers().into_iter().filter(|(_, value)| !value.is_empty()) {
            headers.retain(|(own, _)| !own.eq_ignore_ascii_case(&name));
            headers.push((name, value));
        }
        let failed = |error: reqwest::Error| if error.is_timeout() { format!("failed: timed out after {}ms", timeout.as_millis()) } else { format!("failed: {error}") };
        let client = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
            .redirect(reqwest::redirect::Policy::custom(|attempt| attempt.error("redirect mode is set to error")))
            .build()
            .map_err(failed)?;
        let mut request = client.get(format!("{}/v1/models?limit=1000", base.trim_end_matches('/'))).timeout(timeout);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(failed)?;
        if !response.status().is_success() {
            return Err(format!("non-OK status {}", response.status().as_u16()));
        }
        response.json::<Value>().await.map_err(failed)
    }

    pub async fn probe_model(&self, model: &str, scope: Option<&RequestScope>) -> Result<(), ModelProbeFailure> {
        let session_id = self.scope_session(scope).map_err(|error| ModelProbeFailure::Other(error.to_string()))?;
        if matches!(self.lane, Lane::Bedrock(..) | Lane::Vertex(..) | Lane::Foundry(..)) {
            if let Some(route) = crate::gateway_signin::idp::active() {
                route.prepare(self.print_mode).await.map_err(|error| ModelProbeFailure::Other(error.into()))?;
            }
            lane::refresh::prepare(&self.lane).await;
            if let Some(refusal) = self.lane.refusal() {
                return Err(ModelProbeFailure::Other(refusal.text));
            }
        }
        self.ensure_fresh().await;
        if let Err(error) = self.require_auth() {
            let refused_header = error.downcast_ref::<ApiStatusError>().is_some_and(|failure| failure.error_type.as_deref() == Some("invalid_request"));
            return Err(ModelProbeFailure::Other(if refused_header {
                error.to_string()
            } else {
                "Could not resolve authentication method. Expected one of apiKey, authToken, credentials, config, or profile to be set. Or for one of the \"X-Api-Key\" or \"Authorization\" headers to be explicitly omitted".into()
            }));
        }
        let account = crate::config::global_oauth_account()
            .and_then(|record| record.get("accountUuid").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default();
        let wire_model = wire_model_id(model);
        let mut body = json!({
            "model": wire_model,
            "max_tokens": 1,
            "system": [
                {"type": "text", "text": crate::prompt::billing_header(&crate::prompt::billing_fingerprint("Hi"), self.entrypoint())},
                {"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."},
            ],
            "messages": [{"role": "user", "content": [{"type": "text", "text": "Hi", "cache_control": {"type": "ephemeral"}}]}],
            "metadata": {"user_id": json!({
                "device_id": crate::config::machine_id(),
                "account_uuid": account,
                "session_id": session_id.map(str::to_string).or_else(|| self.session_id()).unwrap_or_default(),
            }).to_string()},
        });
        const LONG_CONTEXT: &str = "context-1m-2025-08-07";
        let mut betas = self.helper_betas(&wire_model);
        if model.to_ascii_lowercase().contains("[1m]") && crate::config::env_flag("CLAUDE_CODE_DISABLE_1M_CONTEXT") != Some(true) && !context_1m_refused(model) {
            let at = usize::from(betas.first().is_some_and(|beta| beta == "claude-code-20250219"));
            betas.insert(at, LONG_CONTEXT.to_string());
        }
        let own_host = std::env::var_os("_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL").is_some_and(|value| !value.is_empty())
            || crate::cloud::first_party_base_url();
        let url = self.lane.prepare_model_probe(&self.base_url, &wire_model, &self.model, &mut body);
        let region = self.lane.request_region(&wire_model, &self.model);
        let payload = hyper::body::Bytes::from(self.wire_body(&body));
        let mut refreshed = false;
        let mut resent_without_1m = false;
        loop {
            let headers = if matches!(self.lane, Lane::Bedrock(..) | Lane::Vertex(..) | Lane::Foundry(..)) {
                self.lane.betas(betas.clone(), false, false).join(",")
            } else {
                self.side_betas(&betas)
            };
            let request = self
                .headers_retry(self.http.post(&url), "600", 0, "keep-alive", true, session_id)
                .anthropic_beta(headers)
                .body(payload.clone())
                .build().map_err(|_| ModelProbeFailure::Connection)?;
            let response = self.send_built_within(request, transport::header_timeout(), Some((&payload, region.as_deref())))
                .await.map_err(|_| ModelProbeFailure::Connection)?;
            let status = response.status().as_u16();
            if (200..300).contains(&status) {
                if resent_without_1m {
                    CONTEXT_1M_REFUSED.lock().insert(wire_model.clone());
                }
                return Ok(());
            }
            let text = response.text().await.unwrap_or_default();
            let message = error_message(&text);
            let beta_refused = status == 400
                && (message.contains(LONG_CONTEXT) || message.contains("long context beta") || message.to_lowercase().contains("invalid beta flag"));
            if beta_refused && !own_host && betas.iter().any(|beta| beta == LONG_CONTEXT) {
                betas.retain(|beta| beta != LONG_CONTEXT);
                resent_without_1m = true;
                continue;
            }
            let refused_token = status == 401 || status == 403 && message.contains("OAuth token has been revoked");
            let bearer = match self.auth() {
                Some(Auth::Bearer(token)) if self.refreshable() && std::env::var_os("ANTHROPIC_UNIX_SOCKET").is_none() => Some(token),
                _ => None,
            };
            if refused_token && !refreshed {
                if let Some(token) = bearer {
                    if crate::oauth::recover_refused(&token).await {
                        if let Some(stored) = crate::oauth::load() {
                            self.adopt_stored_token(stored.access_token);
                        }
                        refreshed = true;
                        continue;
                    }
                }
            }
            return Err(ModelProbeFailure::Status { status, body: text });
        }
    }

    fn headers_for_session(&self, req: reqwest::RequestBuilder, timeout: &str, session_id: Option<&str>) -> reqwest::RequestBuilder {
        self.headers_retry(req, timeout, 0, "keep-alive", true, session_id)
    }

    fn request_url(&self, model: &str, stream: bool) -> String {
        self.lane.request_url(&self.base_url, model, &self.model, stream)
    }

    fn scoped_headers(&self) -> Vec<(String, String)> {
        let Ok(raw) = std::env::var(CUSTOM_HEADERS_SOURCE) else { return Vec::new() };
        if !self.lane.permits_headers(&self.base_url, CUSTOM_HEADERS_SOURCE, &raw) {
            return Vec::new();
        }
        custom_headers(&raw)
    }

    fn headers_retry(
        &self,
        req: reqwest::RequestBuilder,
        timeout: &str,
        retry: u32,
        connection: &str,
        include_agent_id: bool,
        session_id: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let custom = self.scoped_headers();
        let mut req = req;
        for (name, value) in self.header_list(timeout, retry, connection, include_agent_id, session_id, &custom) {
            req = req.header(name, value);
        }
        req
    }

    fn header_list(
        &self,
        timeout: &str,
        retry: u32,
        connection: &str,
        include_agent_id: bool,
        session_id: Option<&str>,
        custom: &[(String, String)],
    ) -> Vec<(String, String)> {
        let mut headers: Vec<(String, String)> = Vec::with_capacity(24 + custom.len());
        put_header(&mut headers, "accept", "application/json");
        put_header(&mut headers, "accept-encoding", ACCEPT_ENCODING);
        put_header(&mut headers, "connection", connection);
        put_header(&mut headers, "anthropic-version", API_VERSION);
        put_header(&mut headers, "content-type", "application/json");
        put_header(&mut headers, "anthropic-dangerous-direct-browser-access", "true");
        put_header(&mut headers, "x-app", if crate::bg_rv::background_session() { "cli-bg" } else { "cli" });
        put_header(
            &mut headers,
            "user-agent",
            format!("claude-cli/{} (external, {})", config::VERSION, attribution::requested_entrypoint().unwrap_or(&self.entrypoint)),
        );
        put_header(&mut headers, "x-stainless-arch", stainless_arch());
        put_header(&mut headers, "x-stainless-lang", "js");
        put_header(&mut headers, "x-stainless-os", stainless_os());
        put_header(&mut headers, "x-stainless-package-version", "0.128.0");
        put_header(&mut headers, "x-stainless-retry-count", retry.to_string());
        put_header(&mut headers, "x-stainless-runtime", "node");
        put_header(&mut headers, "x-stainless-runtime-version", "v26.3.0");
        // The SDK reports `trunc(timeout / 1000)`: the client timeout
        // (`API_TIMEOUT_MS`, default 600 s) for a streamed request, the plain
        // request's own (300 s unless `API_TIMEOUT_MS` is positive) otherwise.
        let timeout = match timeout {
            "600" => transport::stainless_timeout(false),
            "300" => transport::stainless_timeout(true),
            other => other.to_string(),
        };
        if !timeout.is_empty() {
            put_header(&mut headers, "x-stainless-timeout", timeout);
        }
        if let Some(id) = session_id {
            put_header(&mut headers, "x-claude-code-session-id", id);
        }
        let hipaa = crate::policy_limits::tainted("hipaa");
        for (name, value) in custom_header_object(custom, hipaa, desktop_app_version().as_deref()) {
            put_header(&mut headers, &name, value);
        }
        if !custom_header_defined(custom, "accept-encoding") && transport::identity_encoding(&self.base_url) {
            put_header(&mut headers, "accept-encoding", "identity");
        }
        if crate::env_registry::env_bool("CLAUDE_CODE_ADDITIONAL_PROTECTION") {
            put_header(&mut headers, "x-anthropic-additional-protection", "true");
        }
        if include_agent_id {
            if let Some(id) = &self.agent_id {
                put_header(&mut headers, "x-claude-code-agent-id", id);
            }
            if let Some(id) = &self.parent_agent_id {
                put_header(&mut headers, "x-claude-code-parent-agent-id", id);
            }
        }
        let credential = self.credential();
        if self.lane.uses_session_credential() {
            match &credential.auth {
                Some(Auth::ApiKey(key)) => {
                    if !custom_header_defined(custom, "x-api-key") {
                        put_header(&mut headers, "x-api-key", key.as_str());
                    }
                    match &credential.additional_auth_token {
                        Some(token) => put_header(&mut headers, "authorization", format!("Bearer {token}")),
                        None if credential.helper_bearer => put_header(&mut headers, "authorization", format!("Bearer {key}")),
                        None => {}
                    }
                }
                // The caller's beta list leads with `oauth-2025-04-20`.
                Some(Auth::Bearer(token)) => put_header(&mut headers, "authorization", format!("Bearer {token}")),
                Some(Auth::Federated(federation)) => {
                    if let Some(Ok(token)) = federation.current().filter(|_| federation.issued_for(&self.base_url)) {
                        put_header(&mut headers, "authorization", format!("Bearer {token}"));
                    }
                }
                None => {}
            }
        } else {
            // Provider lanes carry their own credentials.
            drop(credential);
            self.lane_auth(&mut headers, custom_header_defined(custom, "x-api-key"));
        }
        headers
    }

    fn lane_auth(&self, headers: &mut Vec<(String, String)>, custom_api_key: bool) {
        if crate::gateway_signin::idp::active().is_some() {
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization") && !name.eq_ignore_ascii_case("x-api-key"));
            return;
        }
        let key = self.lane.api_key().or_else(|| {
            self.lane
                .passes_env_api_key()
                .then(|| std::env::var("ANTHROPIC_API_KEY").ok())
                .flatten()
                .filter(|key| !key.trim().is_empty() && credential_origin::paired_at(
                    "ANTHROPIC_VERTEX_BASE_URL", &self.base_url, "ANTHROPIC_API_KEY", key,
                ))
        });
        if let Some(key) = key {
            if !custom_api_key {
                put_header(headers, "x-api-key", key);
            }
        }
        if let Some(authorization) = self.lane.authorization() {
            put_header(headers, "authorization", authorization);
        }
        if let Some(workspace) = self.lane.workspace_id() {
            put_header(headers, "anthropic-workspace-id", workspace);
        }
        if let Some(tier) = bedrock_service_tier(&self.lane, std::env::var("ANTHROPIC_BEDROCK_SERVICE_TIER").ok()) {
            put_header(headers, "x-amzn-bedrock-service-tier", tier);
        }
    }

    fn sign_lane_in(&self, request: &mut reqwest::Request, payload: &[u8], region: Option<&str>) {
        let (Some((lane_region, service)), Some(creds)) = (self.lane.signing(), self.lane.creds()) else {
            return;
        };
        let region = region.unwrap_or(lane_region);
        // Headers the SDK never signs: the transport's own framing and the
        // user agent.
        const UNSIGNED: [&str; 5] = ["user-agent", "accept-encoding", "connection", "content-length", "host"];
        let url = request.url().clone();
        let mut headers: Vec<(String, String)> = request
            .headers()
            .iter()
            .filter(|(name, _)| !UNSIGNED.contains(&name.as_str()))
            .filter_map(|(name, value)| value.to_str().ok().map(|value| (name.as_str().to_string(), value.to_string())))
            .collect();
        headers.push(("host".into(), lane::host_of(&url)));
        let (authorization, date) = lane::sign(&creds, region, service, request.method().as_str(), &format!("{}{}", url.path(), url.query().map(|q| format!("?{q}")).unwrap_or_default()), &headers, payload);
        let content_hash = lane::payload_hash(payload);
        let target = request.headers_mut();
        for (name, value) in [
            ("authorization", authorization),
            ("x-amz-date", date),
            ("x-amz-content-sha256", content_hash),
        ] {
            if let Ok(value) = reqwest::header::HeaderValue::from_str(&value) {
                if let Ok(name) = reqwest::header::HeaderName::from_bytes(name.as_bytes()) {
                    target.insert(name, value);
                }
            }
        }
        if let Some(token) = creds.session_token.as_deref() {
            if let Ok(value) = reqwest::header::HeaderValue::from_str(token) {
                target.insert(reqwest::header::HeaderName::from_static("x-amz-security-token"), value);
            }
        }
    }

    pub async fn settle_bedrock_profiles(&self) {
        if !matches!(self.lane, Lane::Bedrock(..)) {
            return;
        }
        let provider_id = crate::model::served::bedrock_profile_prefix(&self.model).is_some() || self.model.starts_with("arn:");
        if provider_id && std::env::var_os("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST").is_some_and(|value| !value.is_empty()) {
            let (http, lane) = (self.http.clone(), self.lane.clone());
            tokio::spawn(async move { bedrock_profiles::settle(&http, &lane).await });
            return;
        }
        bedrock_profiles::settle(&self.http, &self.lane).await;
    }

    pub async fn check_bedrock_defaults(&self, session_id: &str) -> Vec<String> {
        let Lane::Bedrock(bedrock, refusal) = &self.lane else { return Vec::new() };
        if (self.print_mode && refusal.is_none() && matches!(bedrock.auth, lane::BedrockAuth::Skip))
            || std::env::var_os("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST").is_some_and(|v| !v.is_empty())
        {
            return Vec::new();
        }
        lane::refresh::prepare(&self.lane).await;
        if self.lane.refusal().is_some() {
            return Vec::new();
        }
        let metadata = json!({"user_id": json!({
            "device_id": config::machine_id(),
            "account_uuid": config::global_oauth_account()
                .and_then(|record| record.get("accountUuid").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_default(),
            "session_id": session_id,
            "cc_entrypoint": attribution::requested_entrypoint().unwrap_or(self.entrypoint()),
        }).to_string()});
        let check = async {
            let (sonnet, opus, haiku) = tokio::join!(
                self.check_bedrock_tier("sonnet", Some(&metadata)),
                self.check_bedrock_tier("opus", Some(&metadata)),
                self.check_bedrock_tier("haiku", Some(&metadata)),
            );
            [sonnet, opus, haiku]
        };
        let fallbacks = tokio::time::timeout(Duration::from_secs(20), check).await.unwrap_or_default();
        let mut lines = Vec::new();
        for fallback in fallbacks.into_iter().flatten() {
            if std::env::var_os(fallback.env).is_some_and(|value| !value.is_empty()) {
                continue;
            }
            crate::model::ladder::set_probed_default(fallback.env, &fallback.model);
            if fallback.cross_tier {
                std::env::set_var("ANTHROPIC_DEFAULT_OPUS_MODEL_NAME", fallback.fallback_name);
                std::env::set_var("ANTHROPIC_DEFAULT_OPUS_MODEL_DESCRIPTION", format!("Opus unavailable \u{2014} using {}", fallback.fallback_name));
            }
            lines.push(fallback.notice("the Bedrock console"));
        }
        STARTUP_MODEL_NOTICES.lock().unwrap_or_else(|error| error.into_inner()).extend(lines.iter().cloned());
        lines
    }

    fn recheck_bedrock_tier(&self, request: &MessagesRequest, message: &str) {
        if !matches!(self.lane, Lane::Bedrock(..)) || self.lane.refusal().is_some()
            || failures::access_verdict("bedrock", 403, message, None) != failures::Verdict::Unknown
            || crate::model::ladder::disabled()
            || !crate::model::ladder::never_answered(&request.model)
            || std::env::var_os("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST").is_some_and(|v| !v.is_empty())
        {
            return;
        }
        let Some(key) = crate::model_catalog::key_for_spelling(&request.model) else { return };
        let Some(tier) = crate::model_catalog::tier_of(key) else { return };
        let Some(default) = crate::model_catalog::alias_default(tier, "bedrock") else { return };
        if self.lane.wire_model(&request.model) != self.lane.wire_model(default) {
            return;
        }
        // The check warms model-access memory during backoff. It must not
        // spend an attempt or change the model of the request being retried.
        let client = self.clone();
        let metadata = request.metadata.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(20), client.check_bedrock_tier(tier, metadata.as_ref())).await;
        });
    }

    async fn check_bedrock_tier(&self, tier: &'static str, metadata: Option<&Value>) -> Option<TierFallback> {
        let settings: &[&str] = match tier {
            "sonnet" => &["ANTHROPIC_DEFAULT_SONNET_MODEL"],
            "opus" => &["ANTHROPIC_DEFAULT_OPUS_MODEL"],
            "haiku" => &["ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL"],
            _ => return None,
        };
        if settings.iter().any(|setting| std::env::var_os(setting).is_some_and(|value| !value.is_empty())) {
            return None;
        }
        let env = *settings.last()?;
        let id = crate::model_catalog::alias_default(tier, "bedrock")?;
        let default = crate::model_catalog::by_id(id)?;
        let overrides = crate::config::setting_by_source("modelOverrides");
        let overridden = |first_party: &str| overrides.iter().any(|(_, value)| value.get(first_party).is_some());
        if overridden(default.first_party) {
            return None;
        }
        let wire_default = self.lane.wire_model(default.id);
        if !crate::model::access::permitted(&wire_default) {
            return None;
        }
        let verdict = self.probe_bedrock_default(&wire_default, metadata).await?;
        if verdict == failures::Verdict::Outdated {
            return None;
        }
        let mut rungs: Vec<(&'static str, bool)> = crate::model_catalog::older_in_tier(default.key, tier, false).into_iter().map(|key| (key, false)).collect();
        if tier == "opus" {
            rungs.push(("sonnet45", true));
            rungs.extend(crate::model_catalog::older_in_tier("sonnet45", "sonnet", false).into_iter().map(|key| (key, true)));
        }
        for (key, cross_tier) in rungs {
            let Some(entry) = crate::model_catalog::by_key(key) else { continue };
            if overridden(entry.first_party) {
                continue;
            }
            let Some(provider_id) = entry.bedrock else { continue };
            let model = match (wire_default.split_once(".anthropic."), provider_id.split_once(".anthropic.")) {
                (Some((prefix, _)), Some((_, rest))) => format!("{prefix}.anthropic.{rest}"),
                _ => provider_id.to_string(),
            };
            if !crate::model::access::permitted(&model) {
                continue;
            }
            if self.probe_bedrock_default(&model, metadata).await.is_none() {
                return Some(TierFallback { tier, env, default_name: default.display_name, fallback_name: entry.display_name, model, cross_tier });
            }
        }
        None
    }

    pub async fn check_vertex_defaults(&self) -> Vec<String> {
        let Lane::Vertex(vertex, refusal) = &self.lane else { return Vec::new() };
        if refusal.is_some()
            || config::env_flag("CLAUDE_CODE_SKIP_VERTEX_AUTH") == Some(true)
            || std::env::var_os("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST").is_some_and(|v| !v.is_empty())
        {
            return Vec::new();
        }
        let Some(project) = vertex.project.as_deref() else { return Vec::new() };
        let check = async {
            let (sonnet, opus, haiku) = tokio::join!(
                self.check_vertex_tier(project, "sonnet", &["ANTHROPIC_DEFAULT_SONNET_MODEL"]),
                self.check_vertex_tier(project, "opus", &["ANTHROPIC_DEFAULT_OPUS_MODEL"]),
                self.check_vertex_tier(project, "haiku", &["ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL"]),
            );
            [sonnet, opus, haiku]
        };
        let fallbacks = tokio::time::timeout(Duration::from_secs(20), check).await.unwrap_or_default();
        let mut lines = Vec::new();
        for fallback in fallbacks.into_iter().flatten() {
            if std::env::var_os(fallback.env).is_some_and(|value| !value.is_empty()) {
                continue;
            }
            crate::model::ladder::set_probed_default(fallback.env, &fallback.model);
            if fallback.cross_tier {
                std::env::set_var("ANTHROPIC_DEFAULT_OPUS_MODEL_NAME", fallback.fallback_name);
                std::env::set_var("ANTHROPIC_DEFAULT_OPUS_MODEL_DESCRIPTION", format!("Opus unavailable \u{2014} using {}", fallback.fallback_name));
            }
            lines.push(fallback.notice("Model Garden"));
        }
        STARTUP_MODEL_NOTICES.lock().unwrap_or_else(|error| error.into_inner()).extend(lines.iter().cloned());
        lines
    }

    async fn check_vertex_tier(&self, project: &str, tier: &'static str, settings: &[&'static str]) -> Option<TierFallback> {
        if settings.iter().any(|setting| std::env::var_os(setting).is_some_and(|value| !value.is_empty())) {
            return None;
        }
        let env = *settings.last()?;
        let default = crate::model_catalog::by_id(crate::model_catalog::alias_default(tier, "vertex")?)?;
        let overrides = crate::config::setting_by_source("modelOverrides");
        let overridden = |first_party: &str| overrides.iter().any(|(_, value)| value.get(first_party).is_some());
        if overridden(default.first_party) {
            return None;
        }
        let default_id = default.vertex?;
        if !crate::model::access::permitted(default_id) {
            return None;
        }
        let verdict = self.probe_vertex_default(project, default_id).await?;
        if verdict == failures::Verdict::Outdated {
            return None;
        }
        let mut rungs: Vec<(&'static str, bool)> = crate::model_catalog::older_in_tier(default.key, tier, false).into_iter().map(|key| (key, false)).collect();
        if tier == "opus" {
            rungs.push(("sonnet55", true));
            rungs.extend(crate::model_catalog::older_in_tier("sonnet55", "sonnet", false).into_iter().map(|key| (key, true)));
        }
        for (key, cross_tier) in rungs {
            let Some(entry) = crate::model_catalog::by_key(key) else { continue };
            let Some(model) = entry.vertex.filter(|_| !overridden(entry.first_party)) else { continue };
            if !crate::model::access::permitted(model) {
                continue;
            }
            if self.probe_vertex_default(project, model).await.is_none() {
                return Some(TierFallback { tier, env, default_name: default.display_name, fallback_name: entry.display_name, model: model.to_string(), cross_tier });
            }
        }
        None
    }

    async fn remembered_probe<F>(&self, provider: &str, parts: Vec<Option<String>>, model: &str, probe: F) -> Option<failures::Verdict>
    where
        F: Future<Output = Option<failures::Verdict>>,
    {
        let fingerprint = crate::model::memory::fingerprint(provider, &parts);
        let now = chrono::Utc::now().timestamp_millis();
        if let Some(ok) = fingerprint.as_deref().and_then(|key| crate::model::memory::remembered(key, model, now)) {
            crate::skills::debug_log_line(&format!("[3p-model-memory] {provider} {model}: {} (remembered)", if ok { "ok" } else { "refused" }));
            return (!ok).then_some(failures::Verdict::Refused);
        }
        let verdict = probe.await;
        if let Some(key) = fingerprint.as_deref() {
            match verdict {
                None => crate::model::memory::remember(key, model, true, now),
                Some(failures::Verdict::Refused) => crate::model::memory::remember(key, model, false, now),
                _ => {}
            }
        }
        verdict
    }

    async fn probe_vertex_default(&self, project: &str, model: &str) -> Option<failures::Verdict> {
        let env = |name: &str| std::env::var(name).ok();
        let parts = vec![
            Some(project.to_string()),
            Some(lane::vertex_region_for(model)),
            env("ANTHROPIC_VERTEX_BASE_URL"),
            env("GOOGLE_APPLICATION_CREDENTIALS"),
            env("CLOUDSDK_CONFIG"),
            env("CLAUDE_CODE_SKIP_VERTEX_AUTH").map(|_| "skip-auth".to_string()),
        ];
        self.remembered_probe("vertex", parts, model, self.probe_vertex_live(project, model)).await
    }

    async fn probe_vertex_live(&self, project: &str, model: &str) -> Option<failures::Verdict> {
        let region = lane::vertex_region_for(model);
        // The Vertex SDK's base (`AnthropicVertex`): the variable as it is,
        // else the region's host with `/v1`.
        let base = std::env::var("ANTHROPIC_VERTEX_BASE_URL").ok().filter(|url| !url.is_empty()).unwrap_or_else(|| {
            let host = match region.as_str() {
                "global" => "https://aiplatform.googleapis.com".to_string(),
                "us" | "eu" => format!("https://aiplatform.{region}.rep.googleapis.com"),
                region => format!("https://{region}-aiplatform.googleapis.com"),
            };
            format!("{host}/v1")
        });
        let url = format!("{}/projects/{project}/locations/{region}/publishers/anthropic/models/{model}:rawPredict", base.trim_end_matches('/'));
        let body = json!({
            "anthropic_version": "vertex-2023-10-16",
            "max_tokens": 1,
            "messages": [{"role": "user", "content": "."}]
        });
        let builder = self.headers_for_session(self.http.post(url), "8", self.session_id().as_deref()).timeout(Duration::from_secs(8)).body(self.wire_body(&body));
        let request = match builder.build() {
            Ok(request) => request,
            Err(_) => return Some(failures::Verdict::Credential),
        };
        let response = match self.send_built(request).await {
            Ok(response) => response,
            Err(_) => return Some(failures::Verdict::Credential),
        };
        let status = response.status().as_u16();
        if (200..300).contains(&status) || status == 429 {
            return None;
        }
        let body = response.text().await.unwrap_or_default();
        Some(failures::access_verdict("vertex", status, &error_message(&body), None))
    }

    pub async fn find_upgrade_candidates(&self) {
        let provider: &'static str = match &self.lane {
            Lane::Bedrock(_, None) => "bedrock",
            Lane::Vertex(vertex, None) if vertex.project.is_some() => "vertex",
            _ => return,
        };
        if std::env::var_os("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST").is_some_and(|v| !v.is_empty()) {
            return;
        }
        let policy_env = crate::config::setting_by_source("env")
            .into_iter()
            .find(|(source, _)| source == "policySettings")
            .map(|(_, env)| env)
            .unwrap_or(Value::Null);
        let pins = crate::model::upgrade::stale_pins(provider, |name| std::env::var(name).ok(), &policy_env);
        if pins.is_empty() {
            return;
        }
        let probe_all = async {
            let mut found = Vec::new();
            for pin in pins {
                let (Some(to), Some(from)) = (crate::model_catalog::by_key(pin.default_key), crate::model_catalog::by_key(pin.pinned_key)) else { continue };
                let to_id = match &self.lane {
                    Lane::Vertex(..) => match to.vertex {
                        Some(id) => id.to_string(),
                        None => continue,
                    },
                    _ => self.lane.wire_model(to.id),
                };
                if !crate::model::access::permitted(&to_id) {
                    crate::skills::debug_log_line(&format!("[{provider}-upgrade] {}: not offering an upgrade to {to_id} because managed settings do not allow this id as spelled here", pin.tier));
                    continue;
                }
                let refused = match &self.lane {
                    Lane::Vertex(vertex, _) => match vertex.project.as_deref() {
                        Some(project) => self.probe_vertex_default(project, &to_id).await,
                        None => continue,
                    },
                    _ => self.probe_bedrock_default(&to_id, None).await,
                };
                if refused.is_some() {
                    continue;
                }
                found.push(crate::model::upgrade::Candidate {
                    tier: pin.tier,
                    env_var: pin.env_var,
                    from_key: pin.pinned_key,
                    from_name: from.display_name,
                    to_key: pin.default_key,
                    to_name: to.display_name,
                    to_id,
                });
            }
            found
        };
        let found = tokio::time::timeout(Duration::from_secs(20), probe_all).await.unwrap_or_default();
        let pending = crate::model::upgrade::not_declined(provider, found, &crate::config::read_global_root());
        crate::model::upgrade::set_pending(provider, pending);
    }

    async fn probe_bedrock_default(&self, model: &str, metadata: Option<&Value>) -> Option<failures::Verdict> {
        let env = |name: &str| std::env::var(name).ok();
        let setting = |key: &str| crate::config::merged_setting(key).map(|value| value.to_string());
        let region = match &self.lane {
            Lane::Bedrock(bedrock, _) => Some(bedrock.region.clone()),
            _ => None,
        };
        let parts = vec![
            region,
            env("ANTHROPIC_BEDROCK_BASE_URL"),
            env("CLAUDE_CODE_SKIP_BEDROCK_AUTH").map(|_| "skip-auth".to_string()),
            env("AWS_PROFILE"),
            env("AWS_CONFIG_FILE"),
            env("AWS_SHARED_CREDENTIALS_FILE"),
            env("AWS_ACCESS_KEY_ID"),
            env("AWS_ROLE_ARN"),
            env("AWS_WEB_IDENTITY_TOKEN_FILE"),
            env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
            env("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
            setting("awsCredentialExport"),
            setting("awsAuthRefresh"),
        ];
        self.remembered_probe("bedrock", parts, model, self.probe_bedrock_live(model, metadata)).await
    }

    async fn probe_bedrock_live(&self, model: &str, metadata: Option<&Value>) -> Option<failures::Verdict> {
        let mut body = json!({
            "max_tokens": 1,
            "messages": [{"role": "user", "content": "."}],
        });
        if let Some(metadata) = metadata {
            body["system"] = json!([
                {"type": "text", "text": crate::prompt::billing_header(&crate::prompt::billing_fingerprint("."), self.entrypoint())},
                {"type": "text", "text": crate::prompt::IDENTITY},
            ]);
            body["metadata"] = metadata.clone();
        }
        body["anthropic_version"] = json!("bedrock-2023-05-31");
        let payload = self.wire_body(&body);
        let url = format!("{}/model/{model}/invoke", self.base_url);
        let builder = self.headers_for_session(self.http.post(url), "8", self.session_id().as_deref())
            .timeout(Duration::from_secs(8))
            .body(payload.clone());
        let request = match builder.build() {
            Ok(request) => request,
            Err(_) => return Some(failures::Verdict::Credential),
        };
        let response = match self.send_built_within(request, transport::header_timeout(), Some((&payload, None))).await {
            Ok(response) => response,
            Err(_) => return Some(failures::Verdict::Credential),
        };
        let status = response.status().as_u16();
        if (200..300).contains(&status) || status == 429 {
            return None;
        }
        let error_type = header_value(response.headers(), "x-amzn-errortype");
        let body = response.text().await.unwrap_or_default();
        Some(failures::access_verdict("bedrock", status, &error_message(&body), error_type.as_deref()))
    }

    async fn probe_mantle_default(&self) {
        let Lane::Mantle(_, _) = &self.lane else { return };
        if config::env_flag("CLAUDE_CODE_SKIP_MANTLE_AUTH") == Some(true)
            || config::env_flag("CLAUDE_CODE_SKIP_BEDROCK_AUTH") == Some(true)
            || config::env_flag("CLAUDE_CODE_SKIP_VERTEX_AUTH") == Some(true)
            || config::env_flag("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST") == Some(true)
        {
            return;
        }
        static PROBED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
            std::sync::LazyLock::new(Default::default);
        let seen = &*PROBED;
        if !seen.lock().unwrap_or_else(|e| e.into_inner()).insert(self.base_url.clone()) {
            return;
        }
        let model = std::env::var("ANTHROPIC_DEFAULT_OPUS_MODEL")
            .ok().filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "anthropic.claude-opus-5-5".to_string());
        let body = json!({"model": model, "max_tokens": 1, "messages": [{"role": "user", "content": "."}]});
        let payload = self.wire_body(&body);
        let url = format!("{}/v1/messages", self.base_url);
        let builder = self.headers_retry(self.http.post(url), "8", 0, "keep-alive", false, None)
            .body(payload.clone()).timeout(Duration::from_secs(8));
        let result = match builder.build() {
            Ok(request) => self.send_built_within(request, transport::header_timeout(), Some((&payload, None))).await,
            Err(error) => Err(SendError::Http(error)),
        };
        if !result.as_ref().is_ok_and(|response| response.status().is_success() || response.status().as_u16() == 429) {
            seen.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.base_url);
        }
    }

    fn lane_refusal(&self, refusal: lane::Refusal) -> ApiStatusError {
        ApiStatusError {
            status: 0,
            text: refusal.text.clone(),
            message: refusal.text,
            attempt: refusal.retries.max(1),
            request_id: None,
            quota_limits: None,
            rate_limit_announced: false,
            names: Default::default(),
            error_type: Some(refusal.kind.to_string()),
        }
    }

    fn sign_in_holds(&self) -> Result<()> {
        if let Some(message) = crate::bg::session_sign_in_hold(crate::tips::provider() == "firstParty") {
            bail!(message);
        }
        if let Some(message) = self.session_id().and_then(|id| crate::session_owner::hold::send_hold(&id)) {
            bail!(message);
        }
        Ok(())
    }

    fn require_auth(&self) -> Result<()> {
        self.sign_in_holds()?;
        // A provider lane signs with its own credential (an AWS key pair, an
        // Azure key or a Google token), so a session without a claude.ai
        // sign-in still has one.
        if !self.lane.uses_session_credential() {
            return Ok(());
        }
        if matches!(self.lane, Lane::Gateway) {
            if let Some(message) = crate::gateway_signin::refresh::expired_message() {
                bail!(message);
            }
        }
        self.require_auth_with(&self.scoped_headers())
    }

    fn require_auth_with(&self, custom: &[(String, String)]) -> Result<()> {
        let unsigned = !custom_header_defined(custom, "authorization");
        match self.auth() {
            None => {
                // A stored login refused for good ends the request as such
                // rather than as a missing sign-in.
                if unsigned && (crate::oauth::refresh_known_dead() || crate::oauth::organization_login_ended()) {
                    return Err(self.login_ended_error());
                }
                if !custom_header_credential(custom) {
                    if crate::keychain::login_read_unavailable() {
                        bail!(CREDENTIAL_READ_FAILED);
                    }
                    return Err(not_logged_in_error());
                }
            }
            Some(Auth::Federated(federation)) => match federation.current() {
                Some(Ok(_)) => {}
                Some(Err(error)) => bail!(error.display()),
                None => return Err(not_logged_in_error()),
            },
            Some(Auth::Bearer(_)) if self.refreshable() => {
                if unsigned && (crate::oauth::organization_login_ended() || (crate::oauth::load().is_none() && crate::oauth::refresh_known_dead())) {
                    return Err(self.login_ended_error());
                }
                if let Some(url) = crate::oauth::account_on_hold() {
                    return Err(account_on_hold_error(&url));
                }
            }
            Some(_) => {}
        }
        self.check_headers()
    }

    fn login_ended_error(&self) -> anyhow::Error {
        let interactive = self.credential().interactive;
        login_ended_error(interactive, crate::oauth::login_ended_by_time_limit(), self.desktop_agent())
    }

    fn desktop_agent(&self) -> bool {
        let entrypoint = attribution::requested_entrypoint().unwrap_or(&self.entrypoint);
        matches!(entrypoint, "claude-desktop" | "claude-desktop-3p" | "local-agent")
    }

    fn continuation(&self) -> crate::quota_state::Continuation {
        let non_interactive = !crate::transcript::interactive();
        let slash_off = crate::async_hooks::bound_runtime().is_some_and(|rt| rt.disable_slash_commands);
        let picker = if self.print_mode { Some("--model") } else if slash_off { None } else { Some("/model") };
        crate::quota_state::Continuation::now(non_interactive, self.desktop_agent(), slash_off, picker)
    }

    fn stored_login_bearer(&self) -> Option<String> {
        let custom = self.scoped_headers();
        match self.auth() {
            Some(Auth::Bearer(token))
                if self.refreshable()
                    && std::env::var_os("ANTHROPIC_UNIX_SOCKET").is_none()
                    && !custom_header_defined(&custom, "authorization") =>
            {
                Some(token)
            }
            _ => None,
        }
    }

    async fn renew_refused_login(&self, renewal: &mut LoginRenewal, sent: &str, status: u16, message: &str) -> Result<bool> {
        let (_, outcome) = crate::oauth::renew_refused(sent, renewal.refreshed).await;
        if let Some(url) = crate::oauth::account_on_hold() {
            return Err(account_on_hold_error(&url));
        }
        if crate::oauth::organization_login_ended() {
            return Err(self.login_ended_error());
        }
        let stored = crate::oauth::load();
        let custom = self.scoped_headers();
        let store_hint = refused_login_answer(status, message)
            && stored.as_ref().is_some_and(|stored| crate::oauth::inference_scope(&stored.scopes))
            && anthropic_base_url()
            && !custom_header_defined(&custom, "x-api-key")
            && !custom_header_defined(&custom, "authorization");
        let remote = crate::env_registry::env_bool("CLAUDE_CODE_REMOTE");
        match renewal.settle(sent, outcome, stored.as_ref().map(|stored| stored.access_token.as_str()), remote, store_hint) {
            Ok(Some(token)) => {
                self.adopt_stored_token(token);
                Ok(true)
            }
            Ok(None) => Ok(true),
            Err(RenewalEnd::StoreRefused) => Err(store_refused_error(self.credential().interactive)),
            Err(RenewalEnd::Exhausted) => Ok(false),
        }
    }

    fn check_headers(&self) -> Result<()> {
        let custom = self.scoped_headers();
        let desktop = desktop_app_version();
        let entrypoint = attribution::requested_entrypoint().unwrap_or(&self.entrypoint);
        let suspect = custom.iter().any(|(name, value)| header_name_refused(name) || header_text_suspect(value))
            || desktop.as_deref().is_some_and(header_text_suspect)
            || header_text_suspect(entrypoint);
        if !suspect {
            return Ok(());
        }
        let hipaa = crate::policy_limits::tainted("hipaa");
        let names: Vec<String> = custom_header_defaults(&custom, hipaa, desktop.as_deref()).into_iter().map(|(name, _)| name).collect();
        match rejected_header(&self.header_list("", 0, "keep-alive", true, None, &custom), &names) {
            Some(rejected) => Err(rejected.into_error()),
            None => Ok(()),
        }
    }

    fn gateway_hint(&self) -> String {
        let host = self.base_url.split("://").nth(1).unwrap_or(&self.base_url);
        let host = host.split('/').next().unwrap_or(host);
        format!(" If it persists, check your inference gateway ({host}).")
    }

    fn status_error(&self, status: u16, message: &str, model: &str, attempt: u32, request_id: Option<String>) -> anyhow::Error {
        anyhow::Error::new(self.status_failure(status, message, model, attempt, request_id))
    }

    fn tool_search_error(&self, request: &MessagesRequest, status: u16, body: &str, edge: failures::Edge, message: &str, attempt: u32) -> anyhow::Error {
        let mut failure = self.status_failure(status, message, &request.model, attempt, None);
        if let Some(over) = self.failure_override(request, status, body, error_type(body).as_deref(), edge) {
            Self::apply_override(&mut failure, over);
        }
        anyhow::Error::new(ToolSearchRefused { status: Box::new(failure) })
    }

    fn provider_refusal_source(&self) -> Option<(failures::Provider, bool)> {
        let skipped = |name: &str| config::env_flag(name) == Some(true);
        Some(match &self.lane {
            Lane::Bedrock(..) => (failures::Provider::Bedrock, skipped("CLAUDE_CODE_SKIP_BEDROCK_AUTH")),
            Lane::AnthropicAws(..) => (failures::Provider::AnthropicAws, skipped("CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH")),
            Lane::Mantle(..) => (failures::Provider::Mantle, skipped("CLAUDE_CODE_SKIP_MANTLE_AUTH")),
            Lane::Vertex(..) => (failures::Provider::Vertex, skipped("CLAUDE_CODE_SKIP_VERTEX_AUTH")),
            Lane::AnthropicGoogleCloud(..) => (failures::Provider::GoogleCloud, skipped("CLAUDE_CODE_SKIP_ANTHROPIC_GOOGLE_CLOUD_AUTH")),
            Lane::Foundry(..) => (failures::Provider::Foundry, skipped("CLAUDE_CODE_SKIP_FOUNDRY_AUTH")),
            Lane::Gateway => (failures::Provider::Gateway, false),
            Lane::FirstParty => return None,
        })
    }

    fn status_failure(&self, status: u16, message: &str, model: &str, attempt: u32, request_id: Option<String>) -> ApiStatusError {
        // `-p` runs name the flag; an interactive session names the command.
        let picker = if self.print_mode {
            "--model"
        } else {
            "/model"
        };
        if status == 401 && lane::refresh::waits(&self.lane) == Some(lane::refresh::Waits::Gcp) {
            lane::refresh::note_gcp_rejected();
        }
        let wire_model = (status == 404).then(|| self.lane.wire_model(model));
        let org_refusal = || {
            let (profile, claude_ai) = {
                let credential = self.credential();
                (credential.profile, credential.refreshable)
            };
            let implicit = profile && crate::wif::precedence() == Some(crate::wif::Precedence::ProfileImplicit);
            let plan = if claude_ai { crate::usage_limits::plan() } else { None };
            org_not_allowed_text(implicit, crate::gateway_signin::selection::required_method().as_deref(), plan.as_deref())
        };
        let mut error = ApiStatusError::new(status, message, &self.gateway_hint(), wire_model.as_deref().unwrap_or(model), picker, org_refusal);
        if matches!(status, 401 | 403) {
            if let Some(route) = crate::gateway_signin::idp::active() {
                error.names.frame_kind = Some("authentication_failed");
                error.attempt = attempt;
                error.request_id = request_id;
                error.text = if status == 401 {
                    let advice = if self.print_mode { "Run claude auth login --organization-gateway in a terminal." } else { "Run /login in Claude Code." };
                    format!("{} did not accept your sign-in. {advice} API Error: {status} {message}", route.label())
                } else {
                    format!("API Error: {status} {message}")
                };
                return error;
            }
        }
        let provider = self.provider_refusal_source().filter(|_| error.names.frame_kind != Some("oauth_org_not_allowed"));
        if let Some((provider, skipped)) = provider {
            let setting = match provider {
                failures::Provider::Bedrock | failures::Provider::AnthropicAws | failures::Provider::Mantle => Some("awsAuthRefresh"),
                failures::Provider::Vertex | failures::Provider::GoogleCloud => Some("gcpAuthRefresh"),
                _ => None,
            };
            let host_managed = std::env::var_os("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST").is_some_and(|value| !value.is_empty());
            let refresh = setting.filter(|_| !host_managed).and_then(crate::helper_trust::shown_command);
            let context = failures::ProviderContext {
                auth_skipped: skipped,
                refresh_command: refresh.as_deref(),
                host_managed,
                non_interactive: !crate::transcript::interactive(),
            };
            let line = format!("{status} {message}");
            if let Some(over) = failures::provider_auth_failure(provider, status, &line, Some(picker), context) {
                Self::apply_override(&mut error, over);
            } else if provider == failures::Provider::Bedrock {
                let session_model = crate::async_hooks::bound_runtime().map(|rt| rt.model.lock().unwrap_or_else(|error| error.into_inner()).clone());
                let profiles = bedrock_profiles::settled();
                let region_prefix = failures::bedrock_region_prefix(&lane::aws_region());
                let catalog_id = |entry: &crate::model_catalog::Entry| failures::bedrock_catalog_id(entry, profiles.as_deref(), &region_prefix);
                let context = failures::BedrockContext {
                    wire: &|name: &str| self.lane.wire_model(name),
                    session_model: session_model.as_deref(),
                    main_thread: self.agent_id.is_none(),
                    stepped_from_session: session_model.as_deref().is_some_and(|session| crate::model::ladder::stepped_down_from(session, model)),
                    profiles: profiles.as_deref(),
                    region_prefix: &region_prefix,
                    suggestion: failures::suggested_replacement(model, &catalog_id, &failures::retired_id),
                };
                if let Some(over) = failures::bedrock_model_failure(status, &line, model, Some(picker), &context) {
                    Self::apply_override(&mut error, over);
                }
            }
        }
        error.attempt = attempt;
        error.request_id = request_id;
        error
    }

    fn failure_override(
        &self,
        request: &MessagesRequest,
        status: u16,
        body: &str,
        error_type: Option<&str>,
        edge: failures::Edge,
    ) -> Option<failures::Override> {
        let conversation_tokens = crate::agent::estimate_conversation_tokens(&request.messages) as u64;
        failures::override_text(&failures::Failure {
            status,
            body,
            error_type,
            edge,
            first_party: wire::first_party(),
            direct: matches!(self.lane, Lane::FirstParty),
            non_interactive: !crate::transcript::interactive(),
            remote: crate::env_registry::env_bool("CLAUDE_CODE_REMOTE"),
            env_key: env_api_key() && !self.refreshable(),
            saved_login: crate::oauth::load().is_some(),
            single_exchange: !request.messages.iter().any(|message| message.role == "assistant"),
            conversation_tokens,
            fallback: self.fallback_credential(),
        })
    }

    fn fallback_credential(&self) -> Option<String> {
        let credential = self.credential();
        if credential.managed_key {
            Some("your saved Claude Console API key".to_string())
        } else if credential.profile {
            Some("your Claude Console organization".to_string())
        } else {
            None
        }
    }

    fn credential_renewal(&self, status: u16) -> Option<(bool, u32)> {
        if status != 403 {
            return None;
        }
        match &self.lane {
            Lane::Bedrock(..) | Lane::AnthropicAws(..) | Lane::Mantle(..) => Some((true, max_retries().saturating_add(2))),
            Lane::Foundry(..) => Some((false, 1)),
            _ => None,
        }
    }

    fn apply_override(failure: &mut ApiStatusError, over: failures::Override) {
        failure.text = over.text;
        failure.names.api_error = over.names.api_error;
        failure.names.params = over.names.params;
        failure.names.frame_kind = Some(over.kind);
    }

    pub fn claude_ai_login(&self) -> bool {
        self.refreshable()
    }

    pub fn cache_1h_eligible(&self) -> bool {
        let credential = self.credential();
        cache_auth_eligible(cache_auth_source(credential.oauth_bearer, credential.refreshable))
    }

    pub fn account_uuid(&self) -> String {
        if crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") {
            if let Some(id) = std::env::var("CLAUDE_CODE_ACCOUNT_UUID").ok().filter(|id| !id.is_empty()) {
                return id;
            }
        }
        if !self.refreshable() {
            return String::new();
        }
        config::global_oauth_account()
            .and_then(|account| account.get("accountUuid").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default()
    }

    fn first_party_key(&self) -> bool {
        let own_host = reqwest::Url::parse(&self.base_url)
            .is_ok_and(|url| url.host_str() == Some("api.anthropic.com") && url.port().is_none());
        own_host && std::env::var_os("ANTHROPIC_UNIX_SOCKET").is_none() && matches!(self.auth(), Some(Auth::ApiKey(_)))
    }

    pub(crate) fn third_party_classifier(&self) -> bool {
        if crate::tips::provider() != "firstParty" {
            return true;
        }
        if std::env::var_os("ANTHROPIC_UNIX_SOCKET").is_some() {
            return std::env::var("CLAUDE_CODE_ENTRYPOINT").as_deref() != Ok("ssh-remote");
        }
        !config::env_flag("_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL").unwrap_or(false)
            && !reqwest::Url::parse(&self.base_url)
                .is_ok_and(|url| url.host_str() == Some("api.anthropic.com") && url.port().is_none())
    }

    pub(crate) fn server_check_only(&self, role_off: bool, handoff_review: bool) -> bool {
        if self.local_classifier_switched_off(handoff_review, false) {
            return true;
        }
        if crate::bg_env::delegated_direct_api()
            || crate::code_mode::accepted()
            || crate::code_mode::active()
            || !config::growthbook_feature("tengu_wise_origami").and_then(|value| value.as_bool()).unwrap_or(false)
        {
            return false;
        }
        if !role_off {
            return true;
        }
        let third_party = self.third_party_classifier();
        if crate::bg_env::user_delegated_session() && third_party {
            return false;
        }
        auto_mode_server_switch().unwrap_or_else(|| third_party || crate::classifier::server::rollout_on())
    }

    pub(crate) fn no_allowed_classifier_model(&self) -> bool {
        crate::bg_env::user_delegated_session() && crate::classifier::no_allowed_check_model(&self.model)
    }

    pub(crate) fn local_classifier_switched_off(&self, handoff_review: bool, outside_auto_mode: bool) -> bool {
        if self.no_allowed_classifier_model() {
            return true;
        }
        if crate::bg_env::delegated_direct_api() || crate::tips::provider() != "firstParty" {
            return false;
        }
        let base_url_first_party = !self.third_party_classifier();
        if crate::bg_env::user_delegated_session() && !base_url_first_party {
            return false;
        }
        let set = |name: &str| std::env::var(name).is_ok_and(|value| !value.is_empty());
        let flags_off = crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_FEATURE_FLAGS") || crate::env_registry::env_bool("DISABLE_GROWTHBOOK");
        let reduced_privacy = set("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") || set("DISABLE_TELEMETRY") || config::env_flag("DO_NOT_TRACK") == Some(true);
        let rollout = config::growthbook_safe_one_of("tengu_bright_dragonfly", "off", &["direct", "all", "direct_and_handoffs", "all_and_handoffs"]);
        let own_state = set("CLAUDE_CODE_CUSTOM_OAUTH_URL")
            || (crate::env_registry::env_bool("CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF") && !flags_off && reduced_privacy)
            || config::env_flag("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST") == Some(true);
        let implied = rollout == "off" && (reduced_privacy || flags_off) && !own_state;
        let kept = if implied { "all" } else { rollout };
        if kept == "off" || ((handoff_review || outside_auto_mode) && matches!(kept, "direct" | "all")) {
            return false;
        }
        if !crate::policy_limits::loaded() || experimental_betas_off() {
            return false;
        }
        let switch = auto_mode_server_switch();
        if config::growthbook_safe_gate("tengu_iridescent_crystal", false)
            || (switch.is_none() && base_url_first_party && !config::growthbook_safe_gate("tengu_smooth_chipmunk", true))
        {
            return false;
        }
        if implied && switch == Some(false) {
            return false;
        }
        matches!(kept, "all" | "all_and_handoffs") || base_url_first_party
    }

    pub(crate) fn delegated_server_off(&self) -> bool {
        crate::bg_env::user_delegated_session() && self.third_party_classifier()
            && !delegated_server_allowed(crate::tips::provider())
    }

    #[cfg(test)]
    pub(crate) fn reset_classifier_beta(&self) {
        if let Ok(mut guard) = self.session_identity_guard() {
            guard.reset_classifier_beta();
        }
    }

    pub(crate) fn fallback_credit_lane(&self, armed: bool) -> bool {
        match self.recovery.lock() {
            Ok(mut recovery) => {
                recovery.fallback_credit |= armed;
                recovery.fallback_credit
            }
            Err(_) => armed,
        }
    }

    pub fn tool_search_refused(&self) -> bool {
        repair::tool_search_refused()
            || self.recovery.lock().is_ok_and(|recovery| recovery.tool_search_refused)
    }

    pub(crate) fn tool_search_refusal_note(&self) -> &'static str {
        tool_search_refusal_note(self.recovery.lock().is_ok_and(|state| state.tool_search_named))
    }

    pub fn note_tool_search_refused(&self) {
        if let Ok(mut recovery) = self.recovery.lock() {
            recovery.tool_search_refused = true;
            if std::mem::take(&mut recovery.tool_search_named) {
                repair::refuse_tool_search();
            }
        }
    }

    pub fn system_turns_refused(&self, scope: &RequestScope) -> bool {
        self.sticky_refusals(Some(scope)).system_turns
    }

    fn sticky_refusals(&self, scope: Option<&RequestScope>) -> StickyRefusals {
        match (self.recovery.lock(), scope) {
            (Ok(recovery), Some(scope)) if self.scope_is_current(&recovery, scope) => recovery.sticky,
            (_, Some(scope)) => scope.sticky,
            (Ok(recovery), None) => recovery.sticky,
            (Err(_), None) => StickyRefusals::default(),
        }
    }

    fn scope_is_current(&self, recovery: &Recovery, scope: &RequestScope) -> bool {
        std::ptr::eq(scope.owner.as_ptr(), std::sync::Arc::as_ptr(&self.recovery))
            && recovery.session_id.as_deref() == Some(scope.session_id())
            && recovery.classifier_beta_epoch == scope.classifier_beta_epoch
    }

    fn take_context_compacted(&self, scope: Option<&RequestScope>) -> Option<&'static str> {
        let mut recovery = self.recovery.lock().ok()?;
        if scope.is_some_and(|scope| !self.scope_is_current(&recovery, scope)) {
            return None;
        }
        recovery.pending_context_compacted.take()
    }

    fn take_response_before_compaction(&self) -> Option<PreviousResponse> {
        self.recovery.lock().ok()?.response_before_compaction.take()
    }

    fn note_main_response(&self, request: &MessagesRequest, event: &StreamEvent) {
        let StreamEvent::MessageStart { id, .. } = event else { return };
        if request.compaction.is_some() || request.prompt_suggestion || self.agent_id.is_some() || !request.cache_breakpoints {
            return;
        }
        if let Ok(mut recovery) = self.recovery.lock() {
            recovery.last_main_response = Some(PreviousResponse { message_id: id.clone(), position: billing_position(&request.system) });
        }
    }

    fn insert_tool_provenance(&self, betas: &mut Vec<String>) {
        if !wire::first_party_extras()
            || (self.api_key().is_some() && !self.cache_1h_eligible())
            || crate::wif::in_use()
            || crate::env_registry::env_bool("CCR_SESSION_PROFILE")
            || (crate::env_registry::env_bool("CLAUDE_CODE_REMOTE")
                && config::growthbook_feature("tengu_woven_kestrel") != Some(json!(true)))
            || config::growthbook_pinned("tengu_snappy_noodle") == Some(json!(false))
        {
            return;
        }
        let at = betas.iter().position(|beta| matches!(beta.as_str(),
            "thinking-token-count-2026-05-13" | "advanced-tool-use-2025-11-20"
                | "mid-conversation-system-clear-at-2026-08-21" | "effort-2025-11-24"
        )).unwrap_or(betas.len());
        betas.insert(at, repair::TOOL_PROVENANCE.into());
    }

    pub fn request_betas(&self, request: &MessagesRequest) -> Vec<String> {
        let mut betas = request_betas(request);
        if self.delegated_server_off() || self.classifier_beta_withheld(None) {
            betas.retain(|beta| beta != DANGEROUS_TOOL_USE);
        }
        self.insert_tool_provenance(&mut betas);
        if self.uses_oauth_beta() {
            insert_oauth_beta(&mut betas);
        }
        betas
    }

    pub(crate) fn inline_tools_on(&self, request: &MessagesRequest) -> bool {
        self.request_betas_for_scope(request).iter().any(|beta| beta == error_class::INLINE_TOOLS)
    }

    fn request_betas_for_scope(&self, request: &MessagesRequest) -> Vec<String> {
        let mut betas = request_betas(request);
        self.insert_tool_provenance(&mut betas);
        if self.uses_oauth_beta() {
            insert_oauth_beta(&mut betas);
        }
        if self.delegated_server_off() || self.classifier_beta_withheld(request.scope.as_ref()) {
            betas.retain(|beta| beta != DANGEROUS_TOOL_USE);
        }
        if self.recovery.lock().is_ok_and(|recovery| recovery.inline_tools_refused.as_ref() == Some(&recovery.session_id)) {
            betas.retain(|beta| beta != error_class::INLINE_TOOLS);
        }
        betas
    }

    pub(crate) fn classifier_beta_refused_now(&self) -> bool {
        self.recovery.lock().is_ok_and(|recovery| recovery.dangerous_tool_use_refused)
    }

    fn classifier_scope_current(&self, recovery: &Recovery, scope: &RequestScope) -> bool {
        std::ptr::eq(scope.owner.as_ptr(), std::sync::Arc::as_ptr(&self.recovery))
            && recovery.classifier_beta_epoch == scope.classifier_beta_epoch
    }

    /// The conversation's classifier beta state, as (refused, sent): the live
    /// state while the scope is current, else the state the scope captured.
    fn classifier_beta_state(&self, scope: Option<&RequestScope>) -> (bool, bool) {
        match (self.recovery.lock(), scope) {
            (Ok(recovery), Some(scope)) if self.classifier_scope_current(&recovery, scope) => {
                (recovery.dangerous_tool_use_refused, recovery.dangerous_tool_use_sent)
            }
            (_, Some(scope)) => (scope.dangerous_tool_use_refused, scope.dangerous_tool_use_sent),
            (Ok(recovery), None) => (recovery.dangerous_tool_use_refused, recovery.dangerous_tool_use_sent),
            (Err(_), None) => (false, false),
        }
    }

    fn classifier_beta_refused(&self, scope: &RequestScope) -> bool {
        self.classifier_beta_state(Some(scope)).0
    }

    /// A conversation carries the classifier beta once a request of its own
    /// has asked for it, until the API refuses it. While the gateway latch is
    /// set no request asks, so a conversation that has not sent it yet never
    /// does (2.1.337: asking needs `!cD()` @340375893, only asking enters the
    /// beta @340376041, and the header follows the set @340376176).
    fn classifier_beta_withheld(&self, scope: Option<&RequestScope>) -> bool {
        let (refused, sent) = self.classifier_beta_state(scope);
        refused || (!sent && third_party_classifier_refused())
    }

    /// Whether a side query on the conversation's behalf names the classifier
    /// beta: a copy of the conversation's beta set, so only one the
    /// conversation itself still carries.
    pub(crate) fn side_query_classifier_beta(&self, scope: &RequestScope, safeguards: bool) -> bool {
        safeguards && server_classifier_supported() && !self.classifier_beta_withheld(Some(scope))
    }

    /// A request that went out naming the classifier beta enters it into its
    /// conversation's set. A compaction or prompt suggestion works on a copy
    /// of that set (2.1.337 `CF(Uo())` @338759371), so it leaves the
    /// conversation's alone.
    fn note_classifier_beta_sent(&self, request: &mut std::borrow::Cow<'_, MessagesRequest>, betas: &[String]) {
        if !betas.iter().any(|beta| beta == DANGEROUS_TOOL_USE) {
            return;
        }
        if request.compaction.is_none() && !request.prompt_suggestion {
            if let Ok(mut recovery) = self.recovery.lock() {
                if request.scope.as_ref().is_none_or(|scope| self.classifier_scope_current(&recovery, scope)) {
                    recovery.dangerous_tool_use_sent = true;
                }
            }
        }
        // The request's own scope keeps it for its later attempts, which
        // still belong to that set once /clear or /compact has moved on.
        if request.scope.as_ref().is_some_and(|scope| !scope.dangerous_tool_use_sent) {
            if let Some(scope) = request.to_mut().scope.as_mut() {
                scope.dangerous_tool_use_sent = true;
            }
        }
    }

    pub(crate) fn delegated_server_check_refused(&self, scope: Option<&RequestScope>) -> bool {
        server_check_refusal_applies(
            crate::bg_env::user_delegated_session(),
            self.third_party_classifier(),
            scope.is_some_and(|scope| self.classifier_beta_refused(scope)),
        )
    }

    pub async fn stream(
        &self,
        request: &MessagesRequest,
        previous_tool_durations: Option<&str>,
        on_attempt: impl FnMut(&[u8], &[String]) -> Result<()>,
        on_event: impl FnMut(StreamEvent),
    ) -> Result<()> {
        self.stream_inner(request, previous_tool_durations, on_attempt, on_event, 0).await
    }

    pub(crate) async fn stream_continuation(
        &self,
        request: &MessagesRequest,
        appended_turns: usize,
        on_event: impl FnMut(StreamEvent),
    ) -> Result<()> {
        self.stream_inner(request, None, |_, _| Ok(()), on_event, appended_turns).await
    }

    async fn stream_inner(
        &self,
        request: &MessagesRequest,
        previous_tool_durations: Option<&str>,
        mut on_attempt: impl FnMut(&[u8], &[String]) -> Result<()>,
        mut on_event: impl FnMut(StreamEvent),
        appended_turns: usize,
    ) -> Result<()> {
        let session_id = self.scope_session(request.scope.as_ref())?;
        if let Some(message) = allowed_providers::route_refusal() {
            bail!(message);
        }
        if request.compaction.is_none() && !request.prompt_suggestion && self.agent_id.is_none() {
            crate::model::note_unrecognized_request(&request.model);
        }
        let classifier_snapshot = request.scope.as_ref()
            .map(|scope| (scope.classifier_beta_epoch, scope.dangerous_tool_use_refused));
        let context_compacted = if request.compaction.is_none() && !request.prompt_suggestion && self.agent_id.is_none() {
            self.take_context_compacted(request.scope.as_ref())
        } else {
            None
        };
        let federation = self.federation();
        if federation.is_none() {
            self.ensure_fresh().await;
            self.require_auth()?;
        } else {
            self.sign_in_holds()?;
            self.check_headers()?;
        }
        if let Ok(changed) = NOTED_LOGIN.try_with(|noted| crate::oauth::login_since(Some(noted)) != crate::oauth::LoginSince::Same) {
            if changed {
                bail!(LOGIN_CHANGED_SINCE_REPLY);
            }
        }
        crate::org_state::note_live_hybrid_organization();
        if !request.prompt_suggestion && self.agent_id.is_none() && self.refreshable() {
            if let Some(org) = crate::oauth::load().and_then(|credentials| credentials.organization_uuid) {
                crate::org_state::note_credential_org(&org);
            }
        }
        let mut exchange_refusals = 0;
        if let Some(route) = crate::gateway_signin::idp::active() {
            if let Err(message) = route.prepare(self.print_mode).await {
                return Err(anyhow::Error::new(self.lane_refusal(lane::Refusal {
                    text: message.into(), kind: "authentication_failed", retries: 0,
                })));
            }
        }
        lane::refresh::prepare(&self.lane).await;
        if let Some(refusal) = self.lane.refusal() {
            for attempt in 1..=refusal.retries {
                let delay = retry_delay(attempt, None);
                on_event(StreamEvent::Retry {
                    attempt,
                    max_retries: refusal.retries,
                    delay_ms: delay.as_millis() as u64,
                    status: None,
                    kind: refusal.kind.to_string(),
                    message: None,
                    body: None,
                    check_block: None,
                });
                tokio::time::sleep(delay).await;
            }
            return Err(anyhow::Error::new(self.lane_refusal(refusal)));
        }
        self.probe_mantle_default().await;
        let logical_display_updates = repair::display(request) == Some("updates");
        let mut request = std::borrow::Cow::Borrowed(request);
        repair::apply_latches(&mut request, true, &[]);
        if let Some(previous) = context_compacted.and_then(|_| self.take_response_before_compaction()).filter(|_| crate::tips::first_party_backend()) {
            if let Some(block) = request.to_mut().system.iter_mut().find(|block| block.text.starts_with(BILLING_HEADER)) {
                block.text = with_previous_response(&block.text, &previous);
            }
        }
        let sticky = self.sticky_refusals(request.scope.as_ref());
        if repair::display(&request) == Some("updates") && sticky.display {
            repair::strip_display(request.to_mut());
        }
        if repair::display(&request).is_some() && !thinking_display_allowed() {
            repair::strip_display(request.to_mut());
        }
        let declares_tool_search = request
            .tools
            .as_ref()
            .is_some_and(|tools| tools.iter().any(|tool| tool.name == "ToolSearch"));
        let thinking_token_count_refused = sticky.thinking_token_count;
        let mut dropped_dangerous_tool_use = false;
        // The beta and the field were dropped to learn whether they caused
        // an unexplained 400; an answer to the resend says they did.
        let mut refusal_test = false;
        let mut carried_check = false;
        let mut route_refusals = error_class::RouteRefusals::default();
        let mut repairs = repair::QueryRepairs::default();
        let fast = std::sync::Mutex::new(crate::fast_mode::Attempts::begin(
            &request.model,
            request.cache_breakpoints && request.compaction.is_none() && !request.prompt_suggestion,
            &session_id.map(str::to_string).or_else(|| self.session_id()).unwrap_or_default(),
        ));
        let wire = |request: &MessagesRequest, repairs: &repair::QueryRepairs, non_streaming: bool, dropped_dangerous_tool_use: bool| {
            let (mut body, _one_million) = prepared_body(request, appended_turns);
            if let Some(max_tokens) = repairs.max_tokens {
                body["max_tokens"] = json!(max_tokens);
            }
            if let Some(learned) = repair::learned_max_tokens(&request.model) {
                if body.get("max_tokens").and_then(Value::as_u64).is_some_and(|max| max > u64::from(learned)) {
                    body["max_tokens"] = json!(learned);
                }
            }
            // `fallback_credit_token`: the refusal's credit pays for its retry.
            if let Some(token) = request.refusal_fallback.as_ref().and_then(|stamp| stamp.credit_token.as_deref()) {
                body["fallback_credit_token"] = json!(token);
            }
            if non_streaming {
                body["stream"] = json!(false);
                body["max_tokens"] = json!(repairs.max_tokens.unwrap_or(request.max_tokens).min(NON_STREAMING_MAX_TOKENS));
            }
            let mut betas = self.request_betas_for_scope(request);
            crate::spend_tags::apply(session_id, &mut body, &mut betas);
            if logical_display_updates
                && repair::display(request) != Some("updates")
                && !self.print_mode
                && wire::first_party_betas()
                && model::supports_thinking(&request.model)
                && matches!(request.thinking.as_ref().and_then(|value| value.get("type")).and_then(Value::as_str), Some("adaptive" | "enabled"))
                && crate::config::setting_by_source("showThinkingSummaries").last().map(|(_, value)| value) != Some(&Value::Bool(true))
            {
                if let Some(index) = betas.iter().position(|beta| beta == "interleaved-thinking-2025-05-14") {
                    betas.insert(index + 1, "redact-thinking-2026-02-12".into());
                }
            }
            if dropped_dangerous_tool_use {
                betas.retain(|beta| beta != DANGEROUS_TOOL_USE);
            }
            let attempts = fast.lock().unwrap_or_else(|error| error.into_inner());
            attempts.place_beta(&mut betas);
            if attempts.speed(&request.model) {
                crate::fast_mode::place_speed(&mut body);
            }
            betas.retain(|beta| (!non_streaming || beta != crate::compact::CONTEXT_HINT_BETA)
                && repair::keep_beta(&request.model, beta, repairs, thinking_token_count_refused));
            // A deployment that spells the model in the path carries the set
            // in the body's `anthropic_beta` as well as advertising it.
            let body_betas = self.lane.body_betas(&betas);
            let web_search = request
                .tools
                .as_ref()
                .is_some_and(|tools| tools.iter().any(|tool| tool.name == "WebSearch"));
            let tool_search = request
                .tools
                .as_ref()
                .is_some_and(|tools| tools.iter().any(|tool| tool.defer_loading));
            betas = self.lane.betas(betas, web_search, tool_search);
            if let Some(map) = body.as_object_mut() {
                if !betas.iter().any(|beta| beta == DANGEROUS_TOOL_USE) || third_party_classifier_refused() {
                    map.shift_remove("safeguards");
                }
                if !betas.iter().any(|beta| beta == "context-management-2025-06-27") {
                    map.shift_remove("context_management");
                }
                if !betas.iter().any(|beta| beta == crate::compact::CONTEXT_HINT_BETA) {
                    map.shift_remove("context_hint");
                }
                if !betas.iter().any(|beta| beta == "per-turn-control-2026-07-01") {
                    for message in map.get_mut("messages").and_then(Value::as_array_mut).into_iter().flatten() {
                        if let Some(message) = message.as_object_mut() {
                            message.shift_remove("output_config");
                        }
                    }
                }
            }
            self.lane.prepare_body(&mut body, !non_streaming);
            if let Some(body_betas) = body_betas {
                body["anthropic_beta"] = body_betas;
            }
            extra_body::merge(&mut body, &mut betas, !non_streaming);
            if let Ok(state) = self.recovery.lock() {
                state.short_schemas.apply(session_id.or(state.session_id.as_deref()), &mut body);
            }
            if matches!(self.lane, Lane::Bedrock(..)) {
                repair::apply_eager_input_streaming_latch(&mut body, &request.model);
            }
            (body, betas)
        };
        oversized_images::apply_recorded(&mut request);
        let (mut body, mut betas) = wire(&*request, &repairs, false, dropped_dangerous_tool_use);
        let mut image_strips = 0u32;
        let mut cache_probe = crate::prompt_cache::Probe::start(
            session_id.map(str::to_string).or_else(|| self.session_id()).as_deref(),
            self.agent_id.is_none(),
            request.skips_cache_write(),
            &request.model,
            request.auto_mode,
            request.ttl_1h(),
            &body,
            &betas,
        );
        let mut display_probe = DisplayProbe::Idle;
        let mut non_streaming = false;
        let mut attempt = 0;
        let mut served_chain_read = false;
        let mut overloads = 0;
        // What the reply guard decides over the whole query: the retries a
        // stream failure has spent, and how the stream failed that the plain
        // request now stands in for.
        let mut stream_counts = stream_guard::Counts::default();
        let mut stream_origin: Option<errors::Originating> = None;
        let overload_budget = if transport::retry_watchdog() {
            // `CLAUDE_CODE_RETRY_WATCHDOG`: every capacity failure (and, unless
            // the scope says `capacity`, every retryable one) waits on the
            // watchdog's budget instead of the retry count.
            Some(transport::watchdog_budget_in(&|name| std::env::var(name).ok()))
        } else {
            (request.cache_breakpoints && request.compaction.is_none() && !request.prompt_suggestion && self.agent_id.is_none())
                .then(transport::overload_wait_budget)
                .flatten()
        };
        let watchdog_scope_all = transport::watchdog_all_errors_in(&|name| std::env::var(name).ok());
        let mut overload_waits = 0u32;
        let mut overload_spent = Duration::ZERO;
        let mut credential_renewals = 0u32;
        let mut usage_spent = Duration::ZERO;
        let mut rate_limit_announced = false;
        let mut nonstreaming_timeouts = 0u32;
        let mut stream_outlasted_timeout = false;
        let mut usage_lifts = 0u32;
        let mut usage_lift_seen = false;
        let mut no_response_retries = 0u32;
        let mut call_renewals_left = CALL_CREDENTIAL_RENEWALS;
        let mut login_renewal = LoginRenewal::default();
        loop {
            attempt += 1;
            let attempt_started = crate::platform::awake_now();
            let federated_token = match &federation {
                None => None,
                Some(federation) => match federation.token(&self.http, &crate::wif::user_agent(&self.entrypoint)).await {
                    Ok(token) => Some(token),
                    Err(error) => {
                        let refused = error.status == Some(401);
                        if attempt > max_retries() || !error.retryable() || refused && exchange_refusals >= 1 {
                            return Err(anyhow!(error.display()));
                        }
                        exchange_refusals += usize::from(refused);
                        federation.invalidate(None);
                        let delay = retry_delay(attempt, None);
                        on_event(StreamEvent::Retry {
                            attempt,
                            max_retries: max_retries(),
                            delay_ms: delay.as_millis() as u64,
                            status: None,
                            kind: "unknown".to_string(),
                            message: None,
                            body: None,
                            check_block: None,
                        });
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                },
            };
            let mut builder = self
                .headers_for_session(self.http.post(self.request_url(&request.model, !non_streaming)), if non_streaming { "300" } else { "600" }, session_id)
                .anthropic_beta(betas.join(","));
            if wire::hint_headers() {
                let source = self.query_source(&request);
                let label = self.query_label.as_ref().filter(|_| self.agent_id.is_some());
                builder = builder.header("x-claude-code-request-class", request_class(&source, label));
                if let Some(class) = first_party_request_class(&source, label) {
                    builder = builder.header("x-claude-1p-request-class", class);
                }
                if let Some(kind) = agent_type_header(&source, label) {
                    builder = builder.header("x-claude-code-agent-type", kind);
                }
                if let Some(id) = request.prompt_id.as_deref().filter(|id| uuid::Uuid::parse_str(id).is_ok()) {
                    builder = builder.header("x-claude-code-prompt-id", id);
                }
                let profile_base_url = self.credential().profile_base_url.clone();
                if let Some(checksum) = wire::managed_settings_checksum(profile_base_url.as_deref()) {
                    builder = builder.header("x-claude-code-managed-settings-checksum", checksum);
                }
            }
            if wire::first_party() {
                let client_request_id = uuid::Uuid::new_v4().to_string();
                builder = builder.header("x-client-request-id", client_request_id);
                // After the main thread fell back from a `cyber` refusal,
                // every request says so (`x-is-refusal-fallback`).
                for (name, value) in crate::refusal_fallback::latched_headers() {
                    builder = builder.header(name, value);
                }
            }
            // A retry after a refusal says which model refused, why, and in
            // answer to which request (`fallbackStamp*`).
            if let Some(stamp) = &request.refusal_fallback {
                for (name, value) in stamp.headers() {
                    builder = builder.header(name, value);
                }
            }
            for (kind, internal, hint) in [
                (context_compacted, "x-cc-context-compacted", "x-claude-code-context-compacted"),
                (request.compaction, "x-cc-compaction-request", "x-claude-code-compaction"),
            ] {
                let Some(kind) = kind else { continue };
                if wire::first_party() {
                    builder = builder.header(internal, kind);
                }
                if wire::hint_headers() {
                    builder = builder.header(hint, kind);
                }
            }
            if let Some(durations) = previous_tool_durations.filter(|_| wire::hint_headers()) {
                builder = builder.header("x-claude-code-prev-tool-durations", durations);
            }
            // Reqwest's total timeout includes suspend on Windows, even
            // after headers arrive. Keep the same 600s cap on awake time.
            #[cfg(windows)]
            let body_deadline = crate::platform::awake_now() + Duration::from_secs(600);
            #[cfg(windows)]
            let builder = builder.timeout(Duration::from_millis(i32::MAX as u64));
            let signed = hyper::body::Bytes::from(self.wire_body(&body));
            let response = match builder.body(signed.clone()).build() {
                Ok(built) => {
                    let region = self.lane.request_region(&request.model, &self.model);
                    self.note_classifier_beta_sent(&mut request, &betas);
                    on_attempt(&signed, &betas)?;
                    mark_first(&FIRST_REQUEST_MS);
                    let (window, first_byte_armed) = self.first_byte_window_armed(non_streaming, &signed);
                    #[cfg(windows)]
                    let window = window.min(body_deadline.saturating_duration_since(crate::platform::awake_now()));
                    match self.send_built_within(built, window, Some((&signed, region.as_deref()))).await {
                        Err(SendError::TimedOut) if first_byte_armed => Err(SendError::NoResponse),
                        other => other,
                    }
                }
                Err(error) => Err(SendError::Http(error)),
            };
            carried_check |= betas.iter().any(|beta| beta == DANGEROUS_TOOL_USE);
            let response = match response {
                Ok(r) => r,
                Err(SendError::Helper(message)) => bail!(message),
                Err(e) => {
                    route_refusals.observe(None, false);
                    if non_streaming && e.is_timeout() {
                        let cap = transport::nonstreaming_timeout_retries_in(&|name| std::env::var(name).ok(), stream_outlasted_timeout);
                        let limit = transport::nonstreaming_timeout();
                        if let Some(cap) = cap.filter(|_| crate::platform::awake_now().duration_since(attempt_started).as_secs_f64() >= limit.as_secs_f64() * 0.9) {
                            if nonstreaming_timeouts >= cap {
                                return Err(anyhow!(final_transport_text(&e)));
                            }
                            nonstreaming_timeouts += 1;
                        }
                    }
                    if matches!(e, SendError::NoResponse) && !watchdog_scope_all {
                        if no_response_retries >= NO_RESPONSE_RETRIES {
                            return Err(anyhow!(final_transport_text(&e)));
                        }
                        no_response_retries += 1;
                    }
                    // A refusal that may come from a cross-certificate the
                    // CA list cut reads the certificates the server sent; one
                    // that brings it back goes again without counting.
                    if let SendError::Http(inner) = &e {
                        if !served_chain_read && tls_certificate_code(inner).is_some_and(ca_certs::store::names_a_missing_issuer) {
                            served_chain_read = true;
                            if ca_certs::store::read_served_chain(&self.base_url) {
                                attempt -= 1;
                                continue;
                            }
                        }
                    }
                    if attempt > max_retries() {
                        if let SendError::Http(inner) = &e {
                            if let Some(code) = connection_code(inner) {
                                let line = connection_failure_text(inner);
                                let (text, names) = failures::transport_failure(Some(code), &line);
                                let text = match gateway_check_hint(RouteFailure::Socket(Some(code)), carried_check) {
                                    Some(hint) => format!("{text}\n\n{hint}"),
                                    None => text,
                                };
                                let mut failure = stream_guard_error(text, None, attempt, None);
                                failure.names = names;
                                failure.error_type = Some("server_error".to_string());
                                return Err(failure.into());
                            }
                            // A refused TLS handshake ends the turn as an API
                            // error too, typed by its certificate code (2.1.337
                            // @338503999 [337-flow]).
                            if is_tls_failure(inner) {
                                let mut failure = stream_guard_error(final_transport_text(&e), None, attempt, None);
                                failure.names = failures::tls_failure_names(tls_certificate_code(inner));
                                failure.error_type = Some("server_error".to_string());
                                return Err(failure.into());
                            }
                        }
                        return Err(anyhow!(final_transport_text(&e)));
                    }
                    // A request that never got an answer is retried like any
                    // other failure, and the retry is reported without a
                    // status: `error_status: null`, `error: "unknown"`.
                    let delay = retry_delay(attempt, None);
                    on_event(StreamEvent::Retry {
                        attempt,
                        max_retries: max_retries(),
                        delay_ms: delay.as_millis() as u64,
                        status: None,
                        kind: "unknown".to_string(),
                        message: Some(network_failure_text(&e)),
                        body: None,
                        check_block: None,
                    });
                    tokio::time::sleep(delay).await;
                    note_stale_connection(&e);
                    continue;
                }
            };
            let status = response.status();
            if !status.is_success() {
                let code = status.as_u16();
                if let Some(federation) = federation.as_ref().filter(|_| code == 401) {
                    federation.invalidate(federated_token.as_deref());
                }
                // A refused key is asked of the helper again on the retry.
                if code == 401 {
                    crate::oauth::api_key_helper::clear();
                }
                let mut should_retry = header_value(response.headers(), "x-should-retry");
                let retry_after = header_value(response.headers(), "retry-after");
                let request_id = header_value(response.headers(), "request-id");
                let overage = header_value(response.headers(), "anthropic-ratelimit-unified-overage-disabled-reason");
                let refused_headers = (code == 429).then(|| response.headers().clone());
                let edge = failures::edge_of(response.headers());
                let route_marks = RouteMarks::of(response.headers(), wire::first_party());
                #[cfg(windows)]
                let body_text = crate::platform::awake_timeout(body_deadline.saturating_duration_since(crate::platform::awake_now()), response.text())
                    .await.ok().and_then(Result::ok).unwrap_or_default();
                #[cfg(not(windows))]
                let body_text = response.text().await.unwrap_or_default();
                let message = error_message(&body_text);
                if crate::spend_tags::refuse(code, &message, &betas) {
                    (body, betas) = wire(&request, &repairs, non_streaming, dropped_dangerous_tool_use);
                    continue;
                }
                let shown = failures::summarize_message(code, &body_text);
                let answer = error_class::Answer::new(code, &body_text, route_marks.cloudflare_edge);
                let route_refused = {
                    let source = self.query_source(&request);
                    let runner_refusal = runner_route_refused(
                        &answer,
                        request_id.as_deref(),
                        route_marks,
                        self_hosted_runner() && crate::tips::provider() == "firstParty",
                        !SERVER_CHECK_ANSWERED.load(Ordering::SeqCst),
                    );
                    error_class::refused_on_route(&answer, &error_class::Query {
                        main_thread: source_kind(&source) == "main",
                        carried_check,
                        entry_on_wire: body.get("safeguards").is_some()
                            && betas.iter().any(|beta| beta == DANGEROUS_TOOL_USE)
                            && request.tools.as_ref().is_some_and(|tools| !tools.is_empty())
                            && !crate::env_registry::env_bool("CLAUDE_CODE_SIMULATE_PROXY_USAGE"),
                        runner_refusal,
                        source: &source,
                        model: &request.model,
                        fast: fast.lock().unwrap_or_else(|error| error.into_inner()).speed(&request.model),
                        fast_refused_before: request.refusal_fallback.is_some() || crate::fast_mode::ever_rejected(&request.model),
                    })
                };
                route_refusals.observe(Some(code), route_refused);
                // A gateway's spend-limit line names the UTC day its cap
                // resets; the reset header gives the local time instead.
                let shown = refused_headers.as_ref()
                    .and_then(|headers| headers.get("anthropic-ratelimit-unified-reset")?.to_str().ok()?.trim().parse::<f64>().ok())
                    .and_then(|reset| failures::local_spend_reset(&shown, reset))
                    .unwrap_or(shown);
                let mut refusal = None;
                let mut credit_refusal: Option<(String, &'static str, Option<Value>)> = None;
                if let Some(headers) = &refused_headers {
                    let (subscriber, tracks_limits) = self.credential().limit_reporting();
                    let error_body: Value = serde_json::from_str(&body_text).unwrap_or(Value::Null);
                    let main_thread = request.cache_breakpoints
                        && request.compaction.is_none()
                        && !request.prompt_suggestion
                        && self.agent_id.is_none();
                    rate_limit_announced |= crate::quota_state::observe_rejection(headers, &error_body, tracks_limits, main_thread);
                    if subscriber {
                        let reason = headers.get("anthropic-ratelimit-unified-overage-disabled-reason").and_then(|value| value.to_str().ok());
                        crate::fable_consent::note_refusal(&request.model, &crate::quota_state::refused_limits(headers, &error_body), reason, &body_text);
                    }
                    let named = crate::quota_state::named_refusal(headers);
                    let enterprise = crate::usage_credits::plan().as_deref() == Some("enterprise");
                    if subscriber && !enterprise && (named.is_some() || overage.is_some()) {
                        should_retry = Some("false".to_string());
                    }
                    let refused = crate::quota_state::refused_limits(headers, &error_body);
                    let long_context = crate::fable_consent::long_context_credits(&body_text);
                    let extra = crate::rate_limits::parse(headers);
                    let refusing = named.clone().or_else(|| extra.daily_cap_paused.then(|| crate::quota_state::refusal_fields(headers)));
                    let credits_model = subscriber
                        && crate::fable_consent::credits_family(&request.model).is_some()
                        && !long_context
                        && !extra.daily_cap_paused
                        && refused.error_code.as_deref() == Some("credits_required")
                        && matches!(named.as_ref().and_then(|named| named.rate_limit_type.as_deref()), None | Some("overage"));
                    refusal = refusing.as_ref().filter(|_| subscriber && !credits_model && !(long_context && named.is_none())).and_then(|named| {
                        let line = if extra.daily_cap_paused {
                            crate::usage_limits::admin_request::PAUSED.to_string()
                        } else {
                            crate::quota_state::refusal_line(named)?
                        };
                        let window_rejected = ["5h", "7d"].iter().any(|window| {
                            headers.get(format!("anthropic-ratelimit-unified-{window}-status")).and_then(|value| value.to_str().ok()) == Some("rejected")
                        });
                        let more = crate::quota_state::fable_limit_continuation(named, &line, refused.upgrade_paths.as_deref(), window_rejected, &self.continuation());
                        let shown = format!("{line}{more}");
                        let params = crate::quota_state::usage_limit_params(named, &extra, &line, &shown);
                        Some((shown, refused.clone(), params))
                    });
                    if subscriber && long_context && named.is_none() {
                        crate::quota_state::clamp_long_context();
                    }
                    if credits_model {
                        let reason = headers
                            .get("anthropic-ratelimit-unified-overage-disabled-reason")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string)
                            .or_else(|| refused.overage_disabled_reason.clone())
                            .or_else(|| config::read_global_root().get("cachedExtraUsageDisabledReason").and_then(Value::as_str).map(str::to_string));
                        let model = crate::fable_consent::display_name(&request.model);
                        let params = crate::quota_state::credits_refusal_params(refusing.as_ref().map(|named| (named, &extra)), &error_body);
                        credit_refusal = Some((crate::quota_state::credits_model_refusal(reason.as_deref(), &model, named.as_ref(), &self.continuation()), "model_requires_usage_credits", Some(params)));
                    } else if subscriber && long_context && named.is_none() {
                        credit_refusal = Some((crate::quota_state::long_context_refusal(&self.continuation()), "long_context_credits_required", None));
                    }
                }
                let fast_retry = fast.lock().unwrap_or_else(|error| error.into_inner()).after_error(
                    &request.model, code, is_overloaded(code, &body_text), &message, overage.as_deref(), retry_after.as_deref(),
                );
                match fast_retry {
                    crate::fast_mode::Retry::Standard => {
                        (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                        continue;
                    }
                    crate::fast_mode::Retry::Wait(delay_ms) if attempt <= max_retries() => {
                        on_event(StreamEvent::Retry {
                            attempt,
                            max_retries: max_retries(),
                            delay_ms,
                            status: Some(code),
                            kind: retry_kind(code, &body_text).to_string(),
                            message: Some(message.clone()),
                            body: Some(body_text.clone()),
                            check_block: None,
                        });
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    _ => {}
                }
                if code == 400 && image_strips < oversized_images::STRIPS_PER_QUERY && error_type(&body_text).as_deref() != Some("billing_error") {
                    let removed = if let Some(listing) = oversized_images::listing(code, &body_text) {
                        oversized_images::strip_listed(request.to_mut(), &body, &listing)
                            .then(|| failures::media_removed("image", !crate::transcript::interactive()))
                    } else if failures::is_media_error(&message) {
                        oversized_images::strip_refused(request.to_mut(), &body, &message)
                    } else { None };
                    if let Some(notice) = removed {
                        image_strips += 1;
                        (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                        on_event(StreamEvent::MediaRemoved(notice));
                        on_event(StreamEvent::Resend);
                        attempt -= 1;
                        continue;
                    }
                }
                let repairable = matches!(code, 400 | 422)
                    && error_type(&body_text).as_deref() != Some("billing_error")
                    && !(code == 400 && crate::thinking::needs_newer_version(&message))
                    && error_class::class_of(&answer) != "claude_code_version_too_old";
                if repairable {
                    if crate::compact::is_prompt_too_long(&message) {
                        let limit = crate::compact::prompt_too_long_counts(&message.to_ascii_lowercase())
                            .map_or_else(|| crate::config::context_window(&request.model), |(_, limit)| limit);
                        let retry = self.recovery.lock().is_ok_and(|mut state| {
                            let current = state.session_id.clone();
                            session_id.is_none_or(|id| Some(id) == current.as_deref())
                                && state.short_schemas.recover(current.as_deref(), &mut body, limit)
                        });
                        if retry {
                            (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                            on_event(StreamEvent::Resend);
                            attempt -= 1;
                            continue;
                        }
                    }
                    let inline_cause = betas.iter().any(|beta| beta == error_class::INLINE_TOOLS)
                        .then(|| error_class::inline_tools_strip_cause(&answer))
                        .flatten();
                    if let Some(cause) = inline_cause {
                        if let Ok(mut recovery) = self.recovery.lock() {
                            recovery.inline_tools_refused = Some(recovery.session_id.clone());
                        }
                        if matches!(cause, "header_rejected" | "unsupported_on_platform") {
                            INLINE_TOOLS_REFUSED.store(true, Ordering::SeqCst);
                        }
                        crate::skills::debug_log_at("WARN", &format!("[inline-tools] tool_definition rejected ({cause}) \u{2014} falling back to declaring late tools in tools[] and showing them by reference, off for the rest of this conversation (carried through a compaction; /clear starts afresh)"));
                        crate::agent::inline_tools_fallback(request.to_mut());
                        (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                        on_event(StreamEvent::Resend);
                        attempt -= 1;
                        continue;
                    }
                    if repair::refuse_eager_input_streaming(code, &message, &body, &request.model) {
                        (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                        on_event(StreamEvent::Resend);
                        attempt -= 1;
                        continue;
                    }
                    match repairs.repair(code, &message, &request, &betas) {
                        Some(repair::Repair::Resend) => {
                            repair::apply_latches(&mut request, false, repairs.dropped());
                            (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                            on_event(StreamEvent::Resend);
                            attempt -= 1;
                            continue;
                        }
                        Some(repair::Repair::ToolSearch) => {
                            if let Ok(mut recovery) = self.recovery.lock() {
                                recovery.tool_search_named = true;
                            }
                            return Err(self.tool_search_error(&request, code, &body_text, edge, &message, attempt));
                        }
                        Some(repair::Repair::Thinking) => return Err(anyhow::Error::new(ThinkingRefused)),
                        Some(repair::Repair::SystemTurns) => return Err(anyhow::Error::new(SystemTurnsRefused)),
                        None => {}
                    }
                    if code == 400
                        && betas.iter().any(|beta| beta == DANGEROUS_TOOL_USE)
                        && refuses_safeguards(&message)
                    {
                        dropped_dangerous_tool_use = true;
                        if let Ok(mut recovery) = self.recovery.lock() {
                            if classifier_snapshot.is_some_and(|(epoch, _)| epoch == recovery.classifier_beta_epoch) {
                                recovery.dangerous_tool_use_refused = true;
                            }
                        }
                        if self.third_party_classifier() && !self.server_check_only(false, false) {
                            refuse_third_party_classifier();
                        }
                        request.to_mut().safeguards = None;
                        (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                        on_event(StreamEvent::Resend);
                        attempt -= 1;
                        continue;
                    }
                }
                if request.context_hint.is_some() && betas.iter().any(|beta| beta == crate::compact::CONTEXT_HINT_BETA) {
                    use crate::compact::ContextHintReply::{Microcompact, Retry, Stop};
                    match crate::compact::context_hint_reply(code, &message) {
                        Some(reply @ (Microcompact | Retry)) => {
                            return Err(ContextHintResend { microcompact: reply == Microcompact }.into());
                        }
                        Some(Stop) => {
                            request.to_mut().context_hint = None;
                            (body, betas) = wire(&request, &repairs, non_streaming, dropped_dangerous_tool_use);
                        }
                        None => {}
                    }
                }
                if code != 401
                    && !is_overloaded(code, &body_text)
                    && error_type(&body_text).as_deref() != Some("policy_blocked")
                    && repairs
                        .lower_output_limit(&message, &request.model, body.get("max_tokens").and_then(Value::as_u64).and_then(|max| u32::try_from(max).ok()).unwrap_or(request.max_tokens))
                        .is_some()
                {
                    (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                    on_event(StreamEvent::Resend);
                    attempt -= 1;
                    continue;
                }
                if repairable {
                    let unclaimed = !self.first_party_key()
                        && !repair::recognised(&message, error_type(&body_text).as_deref());
                    let tool_search = declares_tool_search
                        && !repair::recognised(&message, error_type(&body_text).as_deref())
                        && (!self.first_party_key() || names_defer_loading(&message));
                    if unclaimed && betas.iter().any(|beta| beta == repair::THINKING_TOKEN_COUNT) {
                        repairs.drop_thinking_token_count = true;
                        (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                        on_event(StreamEvent::Resend);
                        attempt -= 1;
                        continue;
                    }
                    match display_probe {
                        DisplayProbe::Retrying => {
                            display_probe = DisplayProbe::Spent;
                            if !tool_search {
                                DISPLAY_PROBE_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        DisplayProbe::Idle
                            if unclaimed
                                && repair::display(&request) == Some("updates")
                                && DISPLAY_PROBE_FAILURES.load(std::sync::atomic::Ordering::Relaxed) < DISPLAY_PROBE_LIMIT =>
                        {
                            display_probe = DisplayProbe::Retrying;
                            repair::strip_display(request.to_mut());
                            (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                            on_event(StreamEvent::Resend);
                            attempt -= 1;
                            continue;
                        }
                        _ => {}
                    }
                    let reject_dangerous = code == 400 && unclaimed
                        && self.third_party_classifier()
                        && betas.iter().any(|beta| beta == DANGEROUS_TOOL_USE);
                    if code == 400 && unclaimed && (request.safeguards.is_some() || reject_dangerous) {
                        if reject_dangerous {
                            dropped_dangerous_tool_use = true;
                            refusal_test = true;
                        }
                        if request.safeguards.is_some() {
                            request.to_mut().safeguards = None;
                        }
                        (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                        on_event(StreamEvent::Resend);
                        attempt -= 1;
                        continue;
                    }
                    if tool_search {
                        return Err(self.tool_search_error(&request, code, &body_text, edge, &message, attempt));
                    }
                }
                // A context overflow shrinks the output allowance and goes
                // again at once, whatever `x-should-retry` says.
                if attempt <= max_retries() && repairs.shrink_max_tokens(code, &message).is_some() {
                    (body, betas) = wire(&*request, &repairs, non_streaming, dropped_dangerous_tool_use);
                    on_event(StreamEvent::Resend);
                    continue;
                }
                // Under the overloaded wait budget a 529 sits out its backoff
                // (500 ms doubling to five minutes, `retry-after` as a floor)
                // until the budget is spent, then fails as the answer itself.
                // A watchdog request on a 429: a limit no wait cures ends the
                // query; a rejected subscription limit waits for its reset
                // within `..._MAX_USAGE_LIMIT_WAIT_MS` (the per-model
                // subagent limit for an agent), the plain backoff otherwise.
                let mut usage_plan = None;
                let mut usage_recheck: Option<u64> = None;
                if let (true, Some(headers)) = (transport::retry_watchdog() && code == 429, refused_headers.as_ref()) {
                    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
                    let claim = header("anthropic-ratelimit-unified-representative-claim");
                    let rejected = header("anthropic-ratelimit-unified-status").unwrap_or("rejected") == "rejected";
                    let end_at_admin = crate::env_registry::env_bool("CLAUDE_CODE_RETRY_WATCHDOG_END_AT_ADMIN_LIMIT");
                    let reason = header("anthropic-ratelimit-unified-overage-disabled-reason");
                    if transport::terminal_429(&message, reason, claim, rejected, end_at_admin) {
                        usage_plan = Some(RetryPlan::GiveUp);
                    } else if let Some(reset_ms) = header("anthropic-ratelimit-unified-reset")
                        .and_then(|value| value.trim().parse::<f64>().ok())
                        .filter(|value| value.is_finite())
                        .map(|epoch| epoch * 1000.0 - std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |now| now.as_millis() as f64))
                        .filter(|ms| *ms > 0.0)
                        .map(|ms| ms.round() as u64)
                    {
                        if rejected {
                            let ms = |name: &str| crate::env_registry::env_int(name).map(|value| value as u64);
                            let status = header("anthropic-ratelimit-unified-overage-status");
                            let limit = transport::UsageLimit {
                                reset_ms,
                                overage_allowed: matches!(status, Some("allowed" | "allowed_warning")),
                                reason_fetch_error: reason == Some("fetch_error"),
                                max_wait_ms: ms("CLAUDE_CODE_RETRY_WATCHDOG_MAX_USAGE_LIMIT_WAIT_MS"),
                                subagent_wait_ms: (self.agent_id.is_some() && claim.is_some_and(transport::claim_is_model_limit))
                                    .then(|| ms("CLAUDE_CODE_RETRY_WATCHDOG_MAX_SUBAGENT_MODEL_LIMIT_WAIT_MS"))
                                    .flatten(),
                                spent_ms: usage_spent.as_millis() as u64,
                                backoff_ms: retry_delay_within(overload_waits + 1, None, transport::Backoff { base_ms: 500, cap_ms: transport::OVERLOAD_WAIT_CAP_MS, retry_after_limit: Duration::MAX }).as_millis() as u64,
                            };
                            usage_plan = Some(match transport::usage_limit_wait(&limit) {
                                transport::UsageWait::GiveUp => RetryPlan::GiveUp,
                                transport::UsageWait::Wait(wait) => {
                                    let wait = wait.min(Duration::from_millis(21_600_000));
                                    usage_spent += wait;
                                    if usage_lift_seen {
                                        usage_lifts += 1;
                                        usage_lift_seen = false;
                                    }
                                    usage_recheck = crate::env_registry::env_int("CLAUDE_CODE_RETRY_WATCHDOG_USAGE_LIMIT_RECHECK_MS")
                                        .filter(|_| self.usage_recheck_eligible(headers, &body_text))
                                        .map(|ms| ms as u64);
                                    RetryPlan::Retry(wait)
                                }
                            });
                        }
                    }
                }
                let budgeted = usage_plan.or_else(|| overload_budget.filter(|_| {
                    is_overloaded(code, &body_text)
                        || (transport::retry_watchdog() && (code == 429 || watchdog_scope_all && is_retryable(code, &body_text, should_retry.as_deref())))
                }).map(|budget| {
                    let remaining = budget.saturating_sub(overload_spent);
                    let wanted = retry_after.as_deref().and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_secs);
                    if remaining.is_zero() || wanted.is_some_and(|wanted| wanted > remaining) {
                        return RetryPlan::GiveUp;
                    }
                    overload_waits += 1;
                    let bounds = transport::Backoff {
                        base_ms: 500,
                        cap_ms: transport::OVERLOAD_WAIT_CAP_MS,
                        retry_after_limit: Duration::MAX,
                    };
                    let delay = retry_delay_within(overload_waits, retry_after.as_deref(), bounds).min(remaining);
                    overload_spent += delay;
                    RetryPlan::Retry(delay)
                }));
                if let Some((announced, limit)) = self.credential_renewal(code)
                    .filter(|_| !failures::access_refusal_is_final(self.lane.name(), code, &message))
                {
                    if credential_renewals < limit {
                        if credential_renewals == 1 {
                            self.recheck_bedrock_tier(&request, &message);
                        }
                        credential_renewals += 1;
                        if lane::refresh::waits(&self.lane) == Some(lane::refresh::Waits::Aws) {
                            lane::refresh::note_aws_refused();
                            lane::refresh::prepare(&self.lane).await;
                        }
                        if announced {
                            // AWS spends the normal retry budget, then two refresh
                            // attempts at the last advertised backoff (even for zero).
                            let ceiling = limit - 2;
                            let attempt = credential_renewals.min(ceiling);
                            let delay = retry_delay(attempt, retry_after.as_deref());
                            on_event(StreamEvent::Retry {
                                attempt,
                                max_retries: ceiling,
                                delay_ms: delay.as_millis() as u64,
                                status: Some(code),
                                kind: retry_kind(code, &body_text).to_string(),
                                message: Some(shown.clone()),
                                body: Some(body_text.clone()),
                                check_block: None,
                            });
                            tokio::time::sleep(delay).await;
                        }
                        attempt -= 1;
                        continue;
                    }
                }
                let plan = budgeted.unwrap_or_else(|| plan_retry(
                    attempt,
                    code,
                    &body_text,
                    retry_after.as_deref(),
                    should_retry.as_deref(),
                    &mut overloads,
                    self.overload_limit(&request.model) || request.fallback_model.is_some(),
                ));
                let plan = match plan {
                    RetryPlan::GiveUp
                        if code == 401
                            && attempt > max_retries()
                            && call_renewals_left > 0
                            && self.refreshable()
                            && is_retryable(code, &body_text, should_retry.as_deref()) =>
                    {
                        call_renewals_left -= 1;
                        attempt -= 1;
                        RetryPlan::Retry(retry_delay(attempt.max(1), retry_after.as_deref()))
                    }
                    plan => plan,
                };
                let refused_login = code == 401 || code == 403 && message.contains("OAuth token has been revoked");
                if !refused_login && login_renewal.refreshed {
                    login_renewal.unrecovered = 0;
                }
                let sent = if refused_login { self.stored_login_bearer() } else { None };
                let plan = match (sent, plan) {
                    (Some(sent), RetryPlan::Retry(delay)) => {
                        on_event(StreamEvent::Retry {
                            attempt,
                            max_retries: max_retries(),
                            delay_ms: delay.as_millis() as u64,
                            status: Some(code),
                            kind: retry_kind(code, &body_text).to_string(),
                            message: Some(shown.clone()),
                            body: Some(body_text.clone()),
                            check_block: route_refusals.check_block(),
                        });
                        tokio::time::sleep(delay).await;
                        match self.renew_refused_login(&mut login_renewal, &sent, code, &message).await {
                            Ok(true) => continue,
                            Ok(false) => RetryPlan::GiveUp,
                            Err(error) => return Err(error),
                        }
                    }
                    (_, plan) => plan,
                };
                match plan {
                    RetryPlan::Retry(delay) => {
                        on_event(StreamEvent::Retry {
                            attempt,
                            max_retries: max_retries(),
                            delay_ms: delay.as_millis() as u64,
                            status: Some(code),
                            kind: retry_kind(code, &body_text).to_string(),
                            message: Some(shown.clone()),
                            body: Some(body_text.clone()),
                            check_block: route_refusals.check_block(),
                        });
                        match usage_recheck {
                            Some(interval_ms) => {
                                let left = self.sleep_usage_limit_wait(delay, interval_ms, usage_lifts).await;
                                if !left.is_zero() {
                                    usage_spent = usage_spent.saturating_sub(left);
                                    usage_lift_seen = true;
                                }
                            }
                            None => tokio::time::sleep(delay).await,
                        }
                        continue;
                    }
                    RetryPlan::Overloaded => {
                        let mut failure = self.status_failure(code, OVERLOADED_MESSAGE, &request.model, attempt, request_id);
                        let stamps = ApiNames::from_body(&body_text);
                        failure.names.code = stamps.code;
                        failure.names.kind = stamps.kind;
                        return Err(anyhow::Error::new(failure));
                    }
                    // A gateway that cannot stream answers 404; the request
                    // goes once more as a plain one.
                    RetryPlan::GiveUp if code == 404 && !non_streaming => {
                        non_streaming = true;
                        (body, betas) = wire(&*request, &repairs, true, dropped_dangerous_tool_use);
                        on_event(StreamEvent::Resend);
                        continue;
                    }
                    RetryPlan::GiveUp => {
                        let mut status = self.status_failure(code, &shown, &request.model, attempt, request_id);
                        status.error_type = error_type(&body_text);
                        let stamps = ApiNames::from_body(&body_text);
                        status.names.code = stamps.code;
                        status.names.kind = stamps.kind;
                        if let Some(reason @ ("dlp_request_denied" | "claude_code_version_too_old")) = status.names.code.as_deref() {
                            status.text = format!("API Error: {code} {}", shown.trim_end());
                            status.names.api_error = Some(reason.into());
                            if reason == "dlp_request_denied" {
                                status.names.kind = None;
                            }
                            status.names.frame_kind = Some("invalid_request");
                        } else if code == 401 && crate::gateway_signin::idp::active().is_some() && failures::sign_in_cannot_help(&body_text) {
                            status.text = format!("API Error: {code} {shown}");
                        } else if let Some(over) = self.failure_override(&request, code, &body_text, status.error_type.as_deref(), edge) {
                            status.text = over.text;
                            status.names.api_error = over.names.api_error;
                            status.names.params = over.names.params;
                            status.names.frame_kind = Some(over.kind);
                        }
                        if let Some((line, limits, params)) = refusal {
                            status.text = line;
                            status.quota_limits = Some(limits);
                            if let Some(params) = params {
                                status.names.api_error = Some("usage_limit_reached".into());
                                status.names.params = Some(params);
                            }
                        } else if let Some((line, name, params)) = credit_refusal {
                            status.text = line;
                            status.names.api_error = Some(name.to_string());
                            status.names.params = params;
                        }
                        status.rate_limit_announced = rate_limit_announced;
                        let refused_on_route = route_refused && status.names.api_error.is_none();
                        let hints: Vec<String> = gateway_check_hint(RouteFailure::Status(&status), carried_check)
                            .into_iter()
                            .chain(refused_on_route.then(|| RUNNER_CHECK_HINT.to_string()))
                            .collect();
                        if refused_on_route {
                            status.names.api_error = Some("check_refused_on_route".into());
                        }
                        if !hints.is_empty() {
                            status.text = format!("{}\n\n{}", status.text, hints.join("\n\n"));
                        }
                        return Err(anyhow::Error::new(status));
                    }
                }
            }
            if request.safeguards.is_some() {
                SERVER_CHECK_ANSWERED.store(true, Ordering::SeqCst);
            }
            // The resend without the beta and the field was answered, so they
            // caused the refusal: the conversation sends neither again, and
            // past a third-party base URL whose local check is more than a
            // fallback, nor does the process (2.1.337 `A$o` @340128900, latch
            // @340129257). A resend refused again settles nothing and the next
            // request asks again (@340356048).
            if refusal_test {
                if let Ok(mut recovery) = self.recovery.lock() {
                    if classifier_snapshot.is_some_and(|(epoch, _)| epoch == recovery.classifier_beta_epoch) {
                        recovery.dangerous_tool_use_refused = true;
                    }
                }
                if crate::tips::provider() == "firstParty" && self.third_party_classifier() && !self.server_check_only(false, false) {
                    refuse_third_party_classifier();
                }
            }
            // The heal latches on the conversation the request belongs to;
            // one that has since been cleared or compacted starts clean.
            if let Ok(mut recovery) = self.recovery.lock() {
                let current = request.scope.as_ref().is_none_or(|scope| self.scope_is_current(&recovery, scope));
                if current {
                    if display_probe == DisplayProbe::Retrying {
                        recovery.sticky.display = true;
                    }
                    if repairs.drop_thinking_token_count {
                        recovery.sticky.thinking_token_count = true;
                    }
                    if request.fold_system {
                        recovery.sticky.system_turns = true;
                    }
                }
            }
            repairs.commit(&request.model);
            let classified = body.get("safeguards").is_some() && betas.iter().any(|beta| beta == DANGEROUS_TOOL_USE);
            let before = crate::quota_state::generation();
            crate::quota_state::observe_grace(response.headers(), !request.prompt_suggestion);
            let (subscriber, tracks_limits) = self.credential().limit_reporting();
            crate::quota_state::observe_response(response.headers(), tracks_limits);
            observe_answering_organization(response.headers());
            let mut overage_watch = None;
            if subscriber {
                crate::fable_consent::observe_response(response.headers());
                crate::fable_consent::observe_overage_in_use(&request.model, &crate::quota_state::current());
                overage_watch = Some(crate::fable_consent::OverageWatch::new(&request.model, &crate::quota_state::current()));
            }
            let rate_limit_info = (tracks_limits && crate::quota_state::generation() != before)
                .then(|| crate::quota_state::event_info(&crate::quota_state::current()))
                .flatten();
            on_event(StreamEvent::Headers {
                request_id: header_value(response.headers(), "request-id"),
                rate_limit_info,
            });
            if non_streaming {
                let status_code = response.status().as_u16();
                let reply_headers = response.headers().clone();
                let content_type = header_value(&reply_headers, "content-type");
                #[cfg(windows)]
                let read = crate::platform::awake_timeout(body_deadline.saturating_duration_since(crate::platform::awake_now()), response.text())
                    .await.map_err(|_| anyhow!(network_failure_text(&SendError::TimedOut)))?;
                #[cfg(not(windows))]
                let read = response.text().await;
                let text = match read {
                    Ok(text) => text,
                    Err(error) => match undecodable_code(&error, header_value(&reply_headers, "content-encoding").as_deref()) {
                        Some(code) => {
                            let text = stream_guard::undecodable_text(code);
                            return Err(stream_guard_error(format!("API Error: {text}"), None, attempt, header_value(&reply_headers, "request-id")).into());
                        }
                        None => return Err(anyhow::Error::from(error).context("response read failed")),
                    },
                };
                mark_first(&FIRST_STREAM_MS);
                let message = match errors::read_body(content_type.as_deref(), text) {
                    errors::Body::Json(value) if errors::is_message(&value) => value,
                    other => {
                        let text = errors::unexpected_response(&other, status_code, &reply_headers, stream_origin.take().as_ref());
                        let mut failure = stream_guard_error(format!("API Error: {text}"), None, attempt, header_value(&reply_headers, "request-id"));
                        failure.names = errors::unexpected_response_names(&other);
                        return Err(failure.into());
                    }
                };
                if classified && no_server_classification(&message) && self.third_party_classifier() && !self.server_check_only(false, false) {
                    refuse_third_party_classifier();
                }
                for value in message_events(&message) {
                    if let Some(mut event) = parse_stream_event(&value) {
                        if let StreamEvent::MessageStart { whole, .. } = &mut event {
                            *whole = true;
                        }
                        if matches!(event, StreamEvent::BlockStart { .. }) {
                            mark_first(&FIRST_CONTENT_MS);
                        }
                        note_first_start(&event);
                        note_served(&request.model, &event);
                        self.note_main_response(&request, &event);
                        cache_probe.observe(&event, false);
                        if let Some(watch) = &mut overage_watch {
                            watch.observe(&event);
                        }
                        on_event(event);
                    }
                }
                return Ok(());
            }
            let mut eventstream = match self.bedrock_stream_kind(response.headers()) {
                Ok(decoder) => decoder,
                Err(content_type) => {
                    return Err(gateway_content_type_error(&content_type, attempt, header_value(response.headers(), "request-id")));
                }
            };
            let mut decoder_done = false;
            let stream_request_id = header_value(response.headers(), "request-id");
            let content_encoding = header_value(response.headers(), "content-encoding");
            let mut stream = response.bytes_stream();
            let mut splitter = stream_guard::FrameSplitter::default();
            let mut guard = stream_guard::Guard::new();
            let mut progress = stream_guard::Progress::default();
            let mut frames: Vec<stream_guard::Frame> = Vec::new();
            let mut fault: Option<stream_guard::Fault> = None;
            let stream_began = Instant::now();
            let mut events_received = 0u64;
            let mut first_event_ms: Option<u64> = None;
            let mut last_event_at: Option<Instant> = None;
            let mut drain_deadline = None;
            let mut unclassified: Option<bool> = None;
            // The longest the stream may go without a chunk: the SSE idle
            // limit and, on the first-party API, the byte watchdog's.
            let idle_limit = self.stream_idle_limit();
            let mut idle_cut = false;
            let mut saw_block = false;
            'read: loop {
                #[cfg(windows)]
                let idle_limit = {
                    let remaining = body_deadline.saturating_duration_since(crate::platform::awake_now());
                    if remaining.is_zero() && drain_deadline.is_none() {
                        fault = Some(stream_guard::Fault::Connection);
                        break;
                    }
                    Some(idle_limit.map_or(remaining, |idle| idle.min(remaining)))
                };
                let next = if let Some(deadline) = drain_deadline {
                    match tokio::time::timeout_at(deadline, stream.next()).await {
                        Ok(next) => next,
                        Err(_) => break,
                    }
                } else if let Some(limit) = idle_limit {
                    match crate::platform::awake_timeout(limit, stream.next()).await {
                        Ok(next) => next,
                        #[cfg(windows)]
                        Err(_) if crate::platform::awake_now() >= body_deadline => {
                            fault = Some(stream_guard::Fault::Connection);
                            break;
                        }
                        Err(_) => {
                            idle_cut = true;
                            break;
                        }
                    }
                } else {
                    stream.next().await
                };
                let Some(chunk) = next else { break };
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    // Past `message_stop` the turn no longer depends on the
                    // tail, so a broken read there is not an error.
                    Err(_) if drain_deadline.is_some() => break,
                    Err(error) => {
                        fault = Some(match undecodable_code(&error, content_encoding.as_deref()) {
                            Some(code) => stream_guard::Fault::Undecodable(code),
                            None => stream_guard::Fault::Connection,
                        });
                        break;
                    }
                };
                if drain_deadline.is_some() {
                    continue;
                }
                mark_first(&FIRST_STREAM_MS);
                let mut decode_fault: Option<stream_guard::Fault> = None;
                match eventstream.as_mut() {
                    Some(decoder) => {
                        let mut sse = Vec::new();
                        match decoder.push(&chunk, &mut sse) {
                            Ok(eventstream::Step::More) => {}
                            Ok(eventstream::Step::Ended) => decoder_done = true,
                            Err(message) => {
                                decoder_done = true;
                                decode_fault = Some(stream_guard::Fault::Decode(message));
                            }
                        }
                        splitter.push(&sse, &mut frames);
                    }
                    None => splitter.push(&chunk, &mut frames),
                }
                for frame in frames.drain(..) {
                    let value = match guard.observe(&frame) {
                        Ok(stream_guard::Observed::Event(value)) => value,
                        Ok(stream_guard::Observed::Skip) => continue,
                        Ok(stream_guard::Observed::ApiError(error)) | Err(error) => {
                            fault = Some(error);
                            break 'read;
                        }
                    };
                    if let Err(error) = progress.observe(&value) {
                        fault = Some(error);
                        break 'read;
                    }
                    events_received += 1;
                    first_event_ms.get_or_insert_with(|| stream_began.elapsed().as_millis() as u64);
                    last_event_at = Some(Instant::now());
                    if classified && unclassified.is_none() && value.get("type").and_then(Value::as_str) == Some("message_delta") {
                        if let Some(delta) = value.get("delta").filter(|delta| delta.get("safeguard_results").is_some()) {
                            unclassified = Some(no_server_classification(delta));
                        }
                    }
                    if crate::stream_events::wire_wanted() {
                        on_event(StreamEvent::Wire(value.clone()));
                    }
                    let Some(event) = parse_stream_event(&value) else {
                        if !crate::stream_events::wire_wanted() && value.get("type").and_then(Value::as_str) == Some("content_block_start") {
                            on_event(StreamEvent::Wire(value));
                        }
                        continue;
                    };
                    if matches!(event, StreamEvent::BlockStart { .. }) {
                        mark_first(&FIRST_CONTENT_MS);
                        saw_block = true;
                    }
                    note_first_start(&event);
                    note_served(&request.model, &event);
                    self.note_main_response(&request, &event);
                    let stop = matches!(event, StreamEvent::MessageStop);
                    cache_probe.observe(&event, true);
                    if let Some(watch) = &mut overage_watch {
                        watch.observe(&event);
                    }
                    on_event(event);
                    if stop {
                        // A completed stream without a safeguard_results field
                        // means the same as a non-streaming reply without it.
                        if classified && unclassified.unwrap_or(true) && self.third_party_classifier() && !self.server_check_only(false, false) {
                            refuse_third_party_classifier();
                        }
                        drain_deadline = Some(tokio::time::Instant::now() + DRAIN_TIMEOUT);
                        break;
                    }
                }
                if drain_deadline.is_none() {
                    if let Some(error) = decode_fault {
                        fault = Some(error);
                        break;
                    }
                    if decoder_done {
                        break;
                    }
                }
            }
            // A body that ended inside a frame is a failure of its own.
            if fault.is_none() && !idle_cut && !decoder_done && drain_deadline.is_none() {
                if let Some(Err(message)) = eventstream.as_ref().map(eventstream::Decoder::finish) {
                    fault = Some(stream_guard::Fault::Decode(message));
                }
            }
            if idle_cut {
                cache_probe.unfinished();
                if non_streaming || transport::nonstreaming_fallback_disabled() {
                    return Err(anyhow!(transport::idle_error(saw_block)));
                }
                non_streaming = true;
                (body, betas) = wire(&*request, &repairs, true, dropped_dangerous_tool_use);
                on_event(StreamEvent::Resend);
                continue;
            }
            // A stream that closed without `message_stop` still began an
            // answer; it is recorded like a broken one.
            cache_probe.unfinished();
            // An end the stream's own shape does not excuse is a failure too.
            if fault.is_none() {
                fault = progress.end_of_stream().err();
            }
            let Some(fault) = fault else { return Ok(()) };
            stream_counts.retries = attempt.saturating_sub(1);
            let limits = stream_guard::Limits {
                max_retries: max_retries(),
                max_overloaded: OVERLOADED_LIMIT,
                max_output_filtered: u32::from(config::growthbook_gate("tengu_eager_rain")),
                has_fallback_model: request.fallback_model.is_some(),
            };
            let backoff = |attempt: u32| retry_delay(attempt, None);
            match stream_guard::resolve(
                &fault,
                &progress,
                &mut stream_counts,
                limits,
                !transport::nonstreaming_fallback_disabled(),
                &backoff,
            ) {
                stream_guard::Resolution::Complete => return Ok(()),
                stream_guard::Resolution::Retry { delay, visible } => {
                    if let Some((retry, limit)) = visible {
                        on_event(StreamEvent::Retry {
                            attempt: retry,
                            max_retries: limit,
                            delay_ms: delay.as_millis() as u64,
                            status: None,
                            kind: "unknown".to_string(),
                            message: Some(stream_guard::retry_line(&fault)),
                            body: None,
                            check_block: None,
                        });
                    }
                    tokio::time::sleep(delay).await;
                    on_event(StreamEvent::Resend);
                    continue;
                }
                stream_guard::Resolution::Plain => {
                    let (error_name, connection_code) = fault.names();
                    stream_origin = Some(errors::Originating {
                        request_id: stream_request_id.clone(),
                        cause: stream_guard::fallback_cause(&fault).to_string(),
                        error_name: Some(error_name.to_string()),
                        connection_code: connection_code.map(str::to_string),
                        events_received,
                        ms_to_first_event: first_event_ms,
                        ms_since_last_event: last_event_at.map(|at| at.elapsed().as_millis() as u64),
                    });
                    if request.context_hint.is_some()
                        && betas.iter().any(|beta| beta == crate::compact::CONTEXT_HINT_BETA)
                        && matches!(&fault, stream_guard::Fault::Api { error_type, .. } if error_type.as_deref() == Some("invalid_request_error"))
                    {
                        if let Some(plan) = crate::compact::keep_recent_plan(&request.messages) {
                            let plan = std::sync::Arc::new(parking_lot::Mutex::new(plan));
                            on_event(StreamEvent::ContextHintMicrocompaction(plan.clone()));
                            plan.lock().apply(&mut request.to_mut().messages);
                        }
                    }
                    stream_outlasted_timeout = fault.api_type() == Some("api_error")
                        && crate::platform::awake_now().duration_since(attempt_started) >= transport::nonstreaming_timeout();
                    non_streaming = true;
                    (body, betas) = wire(&*request, &repairs, true, dropped_dangerous_tool_use);
                    on_event(StreamEvent::Resend);
                    continue;
                }
                stream_guard::Resolution::Keep { text, output, open_block } => {
                    let api_error = matches!(fault, stream_guard::Fault::Truncated | stream_guard::Fault::Connection)
                        .then_some("connection_failed");
                    let server = stream_guard::server_cut(&fault, output);
                    on_event(StreamEvent::Cut { text, output, open_block, api_error, server });
                    return Ok(());
                }
                stream_guard::Resolution::Fail => {
                    let (text, status, kind) = stream_guard::fault_failure(&fault);
                    let mut failure = stream_guard_error(text, status, attempt, stream_request_id);
                    failure.error_type = Some(kind.to_string());
                    failure.message = fault.message();
                    failure.names = match &fault {
                        stream_guard::Fault::Truncated | stream_guard::Fault::Connection => ApiNames::named("connection_failed"),
                        stream_guard::Fault::Api { error_type, .. } => ApiNames { kind: error_type.as_deref().and_then(api_identifier), ..Default::default() },
                        _ => ApiNames::default(),
                    };
                    return Err(failure.into());
                }
            }
        }
    }

    pub async fn post_stream(
        &self,
        body: &Value,
        betas: &[String],
        scope: Option<&RequestScope>,
        on_value: impl FnMut(&Value),
    ) -> Result<(), ApiFailure> {
        let session_id = self.scope_session(scope).map_err(|error| ApiFailure::transport(error.to_string()))?;
        self.post_stream_as(body, betas, false, None, session_id, on_value).await
    }

    pub async fn side_query(
        &self,
        body: &Value,
        betas: &[String],
        auxiliary: bool,
        opened: Option<&tokio::sync::Notify>,
        scope: Option<&RequestScope>,
    ) -> Result<SideQueryResult, ApiFailure> {
        let session_id = self.scope_session(scope).map_err(|error| ApiFailure::transport(error.to_string()))?;
        let started = Instant::now();
        let mut result = SideQueryResult {
            text: String::new(),
            usage: Usage::default(),
            model: String::new(),
            duration_ms: 0,
            stop_reason: None,
        };
        let streamed = self
            .post_stream_as(body, betas, auxiliary, opened, session_id, |event| {
                match event.get("type").and_then(Value::as_str) {
                    Some("message_start") => {
                        result.usage = parse_usage(event.pointer("/message/usage"));
                        result.model = event.pointer("/message/model").and_then(Value::as_str).unwrap_or("").to_string();
                    }
                    Some("message_delta") => {
                        let usage = parse_usage(event.get("usage"));
                        result.usage.input_tokens = result.usage.input_tokens.max(usage.input_tokens);
                        result.usage.output_tokens = result.usage.output_tokens.max(usage.output_tokens);
                        result.usage.cache_creation_input_tokens = result.usage.cache_creation_input_tokens.max(usage.cache_creation_input_tokens);
                        result.usage.cache_read_input_tokens = result.usage.cache_read_input_tokens.max(usage.cache_read_input_tokens);
                    }
                    _ => {}
                }
                if let Some(delta) = event.pointer("/delta/text").and_then(Value::as_str) {
                    result.text.push_str(delta);
                }
            })
            .await;
        match streamed {
            Ok(()) => {
                result.duration_ms = started.elapsed().as_millis() as u64;
                return Ok(result);
            }
            Err(ApiFailure::Http { status: 404, .. }) => {}
            Err(failure) => return Err(failure),
        }
        let mut body = body.clone();
        let cap = body.get("max_tokens").and_then(Value::as_u64).unwrap_or(0).min(NON_STREAMING_MAX_TOKENS as u64);
        body["stream"] = json!(false);
        body["max_tokens"] = json!(cap);
        self.side_message_as(&body, betas, auxiliary, session_id, started, result).await
    }

    pub async fn side_message(
        &self,
        body: &Value,
        betas: &[String],
        scope: Option<&RequestScope>,
    ) -> Result<SideQueryResult, ApiFailure> {
        let session_id = self.scope_session(scope).map_err(|error| ApiFailure::transport(error.to_string()))?;
        self.ensure_fresh().await;
        if let Err(error) = self.require_auth() {
            return Err(ApiFailure::transport(error.to_string()));
        }
        let result = SideQueryResult { text: String::new(), usage: Usage::default(), model: String::new(), duration_ms: 0, stop_reason: None };
        self.side_message_as(body, betas, false, session_id, Instant::now(), result).await
    }

    async fn side_message_as(
        &self,
        body: &Value,
        betas: &[String],
        auxiliary: bool,
        session_id: Option<&str>,
        started: Instant,
        mut result: SideQueryResult,
    ) -> Result<SideQueryResult, ApiFailure> {
        let mut body = std::borrow::Cow::Borrowed(body);
        let mut betas = betas.to_vec();
        repair::apply_side_latches(&mut body, &mut betas);
        let reply = loop {
            let mut builder = self
                .headers_for_session(self.http.post(format!("{}/v1/messages?beta=true", self.base_url)), "300", session_id)
                .anthropic_beta(self.side_betas(&betas));
            if auxiliary {
                builder = builder
                    .header("x-claude-code-request-class", "auxiliary")
                    .header("x-client-request-id", uuid::Uuid::new_v4().to_string());
            }
            let builder = builder.body(self.wire_body(&*body));
            let response = self.send(builder).await.map_err(|error| ApiFailure::transport(format!("API request failed: {error}")))?;
            let status = response.status();
            let reply = response.text().await.unwrap_or_default();
            if status.is_success() {
                break reply;
            }
            let message = error_message(&reply);
            if !repair::repair_side_body(status.as_u16(), &message, &mut body, &mut betas) {
                return Err(ApiFailure::http(status.as_u16(), message));
            }
        };
        let reply: Value = serde_json::from_str(&reply).map_err(|error| ApiFailure::transport(error.to_string()))?;
        result.text = reply
            .get("content")
            .and_then(Value::as_array)
            .map(|blocks| blocks.iter().filter_map(|block| block.get("text").and_then(Value::as_str)).collect())
            .unwrap_or_default();
        result.usage = parse_usage(reply.get("usage"));
        result.model = reply.get("model").and_then(Value::as_str).unwrap_or("").to_string();
        result.stop_reason = reply.get("stop_reason").and_then(Value::as_str).map(str::to_string);
        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }

    fn side_betas(&self, betas: &[String]) -> String {
        let mut betas = betas.to_vec();
        if self.uses_oauth_beta() {
            insert_oauth_beta(&mut betas);
        }
        betas.join(",")
    }

    async fn post_stream_as(
        &self,
        body: &Value,
        betas: &[String],
        auxiliary: bool,
        opened: Option<&tokio::sync::Notify>,
        session_id: Option<&str>,
        mut on_value: impl FnMut(&Value),
    ) -> Result<(), ApiFailure> {
        self.ensure_fresh().await;
        if let Err(error) = self.require_auth() {
            return Err(ApiFailure::transport(error.to_string()));
        }
        let search = matches!(self.lane, Lane::Vertex(..)) && body.pointer("/tools/0/name").and_then(Value::as_str) == Some("web_search");
        let mut body = std::borrow::Cow::Borrowed(body);
        let (url, mut betas) = if search {
            (self.lane.vertex_search(&self.base_url, body.to_mut()), self.lane.betas(Vec::new(), true, false))
        } else {
            (format!("{}/v1/messages?beta=true", self.base_url), betas.to_vec())
        };
        repair::apply_side_latches(&mut body, &mut betas);
        let mut beta_header = self.side_betas(&betas);
        let mut attempt = 0;
        let mut overloads = 0;
        loop {
            attempt += 1;
            let mut builder = self
                .headers_for_session(self.http.post(&url), "600", session_id)
                .anthropic_beta(beta_header.clone());
            if auxiliary {
                builder = builder
                    .header("x-claude-code-request-class", "auxiliary")
                    .header("x-client-request-id", uuid::Uuid::new_v4().to_string());
            }
            let builder = builder.body(self.wire_body(&*body));
            let response = match self.send(builder).await {
                Ok(r) => r,
                Err(e) => {
                    let delay = retry_delay(attempt, None);
                    if attempt > max_retries() || !retry_within_bounds(attempt, delay, false) {
                        return Err(ApiFailure::transport(format!("API request failed: {e}")));
                    }
                    tokio::time::sleep(delay).await;
                    continue;
                }
            };
            if let Some(opened) = opened {
                opened.notify_one();
            }
            let status = response.status();
            if !status.is_success() {
                let should_retry = header_value(response.headers(), "x-should-retry");
                let retry_after = header_value(response.headers(), "retry-after");
                if status.as_u16() == 401 {
                    crate::oauth::api_key_helper::clear();
                }
                let text = response.text().await.unwrap_or_default();
                let message = error_message(&text);
                if repair::repair_side_body(status.as_u16(), &message, &mut body, &mut betas) {
                    beta_header = self.side_betas(&betas);
                    attempt -= 1;
                    continue;
                }
                match plan_retry(
                    attempt,
                    status.as_u16(),
                    &text,
                    retry_after.as_deref(),
                    should_retry.as_deref(),
                    &mut overloads,
                    self.overload_limit(body.get("model").and_then(Value::as_str).unwrap_or("")),
                ) {
                    RetryPlan::Retry(delay) => {
                        if !retry_within_bounds(attempt, delay, status.as_u16() == 401 && self.uses_oauth_beta()) {
                            return Err(ApiFailure::http(status.as_u16(), message));
                        }
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    RetryPlan::Overloaded => {
                        return Err(ApiFailure::http(
                            status.as_u16(),
                            OVERLOADED_MESSAGE.to_string(),
                        ))
                    }
                    RetryPlan::GiveUp => {
                        return Err(ApiFailure::http(status.as_u16(), message))
                    }
                }
            }
            // A non-streaming mod completion can still receive SSE from a gateway.
            if body.get("stream") != Some(&Value::Bool(true))
                && !header_value(response.headers(), "content-type").is_some_and(|kind| {
                    kind.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("text/event-stream")
                })
            {
                let headers = response.headers().clone();
                let text = response.text().await.map_err(|error| ApiFailure::transport(error.to_string()))?;
                match errors::read_body(header_value(&headers, "content-type").as_deref(), text) {
                    errors::Body::Json(message) if errors::is_message(&message) => {
                        for event in message_events(&message) {
                            on_value(&event);
                        }
                        return Ok(());
                    }
                    other => return Err(ApiFailure::transport(errors::unexpected_response(&other, status.as_u16(), &headers, None))),
                }
            }
            let mut stream = response.bytes_stream();
            let mut buffer = SseLines::default();
            // Same reason as `stream`: read the tail so the connection returns
            // to the pool for the next request.
            let mut drain_deadline = None;
            loop {
                let next = if let Some(deadline) = drain_deadline {
                    match tokio::time::timeout_at(deadline, stream.next()).await {
                        Ok(next) => next,
                        Err(_) => break,
                    }
                } else {
                    stream.next().await
                };
                let Some(chunk) = next else { break };
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    Err(_) if drain_deadline.is_some() => break,
                    Err(error) => {
                        return Err(ApiFailure::transport(format!("stream read failed: {error}")))
                    }
                };
                if drain_deadline.is_some() {
                    continue;
                }
                if buffer.push(&chunk, |value| {
                    let stop = value.get("type").and_then(|t| t.as_str()) == Some("message_stop");
                    on_value(value);
                    stop
                }) {
                    drain_deadline = Some(tokio::time::Instant::now() + DRAIN_TIMEOUT);
                }
            }
            return Ok(());
        }
    }

    pub async fn complete(&self, request: &MessagesRequest) -> Result<(Message, Usage)> {
        let session_id = self.scope_session(request.scope.as_ref())?;
        self.ensure_fresh().await;
        self.ensure_fresh().await;
        self.require_auth()?;
        let url = format!("{}/v1/messages?beta=true", self.base_url);
        let (mut body, _one_million) = request_body(request);
        let mut betas = self.request_betas_for_scope(request);
        extra_body::merge(&mut body, &mut betas, false);
        if matches!(self.lane, Lane::Bedrock(..)) {
            repair::apply_eager_input_streaming_latch(&mut body, &request.model);
        }
        let beta_header = betas.join(",");
        self.note_classifier_beta_sent(&mut std::borrow::Cow::Borrowed(request), &betas);
        let mut attempt = 0;
        let mut overloads = 0;
        loop {
            attempt += 1;
            let builder = self
                .headers_for_session(self.http.post(&url), "600", session_id)
                .anthropic_beta(beta_header.clone())
                .body(self.wire_body(&body));
            let response = self.send(builder).await;
            let response = match response {
                Ok(r) => r,
                Err(e) if attempt <= max_retries() => {
                    tokio::time::sleep(retry_delay(attempt, None)).await;
                    let _ = e;
                    continue;
                }
                Err(e) => return Err(anyhow!("API request failed: {e}")),
            };
            let status = response.status();
            if !status.is_success() {
                let should_retry = header_value(response.headers(), "x-should-retry");
                let retry_after = header_value(response.headers(), "retry-after");
                let request_id = header_value(response.headers(), "request-id");
                let reply = response.text().await.unwrap_or_default();
                let message = error_message(&reply);
                let code = status.as_u16();
                if code == 400 && repair::refuse_eager_input_streaming(code, &message, &body, &request.model) {
                    repair::apply_eager_input_streaming_latch(&mut body, &request.model);
                    attempt -= 1;
                    continue;
                }
                match plan_retry(
                    attempt,
                    code,
                    &reply,
                    retry_after.as_deref(),
                    should_retry.as_deref(),
                    &mut overloads,
                    self.overload_limit(&request.model),
                ) {
                    RetryPlan::Retry(delay) => {
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    RetryPlan::Overloaded => {
                        return Err(self.status_error(status.as_u16(), OVERLOADED_MESSAGE, &request.model, attempt, request_id))
                    }
                    RetryPlan::GiveUp => {
                        let mut failure = self.status_failure(code, &message, &request.model, attempt, request_id);
                        if matches!(code, 401 | 403) {
                            let prompt = login_prompt_shown() && wire::first_party();
                            let gateway = code == 401 && crate::gateway_signin::idp::active().is_some();
                            let direct = matches!(self.lane, Lane::FirstParty);
                            if let Some(over) = failures::login_refusal(code, &reply, prompt || gateway, direct) {
                                Self::apply_override(&mut failure, over);
                            }
                        }
                        return Err(failure.into());
                    }
                }
            }
            let body = response.text().await.unwrap_or_default();
            let value: Value = serde_json::from_str(&body).context("invalid JSON response")?;
            let usage: Usage =
                serde_json::from_value(value.get("usage").cloned().unwrap_or(json!({})))
                    .unwrap_or_default();
            let message: Message = serde_json::from_value(value)
                .context("could not decode assistant message")?;
            return Ok((message, usage));
        }
    }

    pub(crate) async fn count_file_tokens(&self, model: &str, content: String) -> Option<u64> {
        if !self.lane.uses_session_credential() || !self.has_auth() {
            return None;
        }
        let scope = self.request_scope().ok()?;
        let mut body = json!({
            "model": model.strip_suffix("[1m]").unwrap_or(model),
            "messages": [{"role": "user"}],
            "tools": [],
        });
        body["messages"][0]["content"] = Value::String(content);
        self.count_tokens(&body, Some(&scope)).await.ok().filter(|count| *count != 0)
    }

    pub(crate) async fn count_tokens_checked(
        &self,
        body: &Value,
        authority: &ContextAuthority,
        scope: Option<&RequestScope>,
    ) -> Result<u64> {
        authority.guard(self.count_tokens(body, scope)).await?
    }

    pub async fn count_tokens(&self, body: &Value, scope: Option<&RequestScope>) -> Result<u64> {
        let url = format!("{}/v1/messages/count_tokens?beta=true", self.base_url);
        let betas = if self.refreshable() {
            "oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27,token-counting-2024-11-01"
        } else {
            "interleaved-thinking-2025-05-14,context-management-2025-06-27,token-counting-2024-11-01"
        };
        self.count_tokens_at(&url, body, scope, betas, "").await
    }

    async fn count_tokens_at(&self, url: &str, body: &Value, scope: Option<&RequestScope>, betas: &str, timeout: &str) -> Result<u64> {
        let session_id = self.scope_session(scope)?;
        if self.lane.uses_session_credential() && !credential_origin::matches(&self.base_url, url) {
            bail!("Token count request does not match credential origin");
        }
        crate::security_settings::confirm(&reqwest::Url::parse(url)?, crate::security_settings::Service::Model)
            .await.map_err(anyhow::Error::msg)?;
        self.ensure_fresh().await;
        self.require_auth()?;
        for attempt in 0..=2 {
            let request = self.headers_retry(self.http.post(url), timeout, attempt, "close", true, session_id)
                .anthropic_beta(betas)
                .json(body);
            let helper = custom_headers_helper::model(&self.lane, &self.base_url).await;
            let mut request = request.build()?;
            if let Some(helper) = &helper {
                helper.apply(request.headers_mut());
            }
            if self.lane.signing().is_some() {
                let body = request.body_mut().take().expect("JSON count request");
                self.sign_lane_in(&mut request, body.as_bytes().expect("buffered JSON"), None);
                *request.body_mut() = Some(body);
            }
            crate::privacy::model(&request);
            let result = if let Some(helper) = helper {
                let response = helper_http_client()?.execute(request).await;
                if let Ok(response) = &response {
                    helper.check_response(response)?;
                }
                response
            } else {
                self.http.execute(request).await
            };
            let response = match result {
                Ok(response) => response,
                Err(_error) if attempt < 2 => {
                    tokio::time::sleep(retry_delay(attempt + 1, None)).await;
                    continue;
                }
                Err(error) => return Err(anyhow!("Token count request failed: {error}")),
            };
            let status = response.status();
            let should_retry = header_value(response.headers(), "x-should-retry");
            let retry_after = header_value(response.headers(), "retry-after");
            let text = match response.text().await {
                Ok(text) => text,
                Err(error) if attempt < 2 => {
                    if !status.is_success()
                        && retry_delay(attempt + 1, retry_after.as_deref()) > Duration::from_secs(60)
                    {
                        return Err(error).context("reading token count response");
                    }
                    tokio::time::sleep(retry_delay(attempt + 1, None)).await;
                    continue;
                }
                Err(error) => return Err(error).context("reading token count response"),
            };
            if !status.is_success() {
                let message = error_message(&text);
                if attempt < 2 && is_retryable(status.as_u16(), &text, should_retry.as_deref()) {
                    let delay = retry_delay(attempt + 1, retry_after.as_deref());
                    if delay > Duration::from_secs(60) {
                        return Err(anyhow!("Token count API error {}: {}", status.as_u16(), message));
                    }
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Err(anyhow!("Token count API error {}: {}", status.as_u16(), message));
            }
            let value: Value = serde_json::from_str(&text).context("invalid token count response")?;
            return value.get("input_tokens").and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("Token count response is missing input_tokens"));
        }
        unreachable!()
    }

    pub async fn classify_once(
        &self,
        body: &Value,
        betas: &str,
        retry: u32,
        stainless_timeout: &str,
        scope: Option<&RequestScope>,
    ) -> std::result::Result<Value, ClassifyHttpError> {
        let session_id = self.scope_session(scope).map_err(|error| ClassifyHttpError {
            status: None,
            kind: "connection_error".into(),
            retry: false,
            retry_after_ms: None,
            too_long_ms: None,
            message: error.to_string(),
        })?;
        self.ensure_fresh().await;
        self.require_auth().map_err(|e| ClassifyHttpError {
            status: None,
            kind: "connection_error".into(),
            retry: false,
            retry_after_ms: None,
            too_long_ms: None,
            message: e.to_string(),
        })?;
        let url = format!("{}/v1/messages?beta=true", self.base_url);
        let mut body = std::borrow::Cow::Borrowed(body);
        let mut betas: Vec<String> = betas.split(',').filter(|beta| !beta.is_empty()).map(str::to_string).collect();
        repair::apply_side_latches(&mut body, &mut betas);
        loop {
            let builder = self
                .headers_retry(self.http.post(&url), stainless_timeout, retry, "keep-alive", false, session_id)
                .anthropic_beta(self.side_betas(&betas))
                .timeout(std::time::Duration::from_secs(60))
                .body(self.wire_body(&*body));
            let response = self
                .send(builder)
                .await
                .map_err(|e| ClassifyHttpError {
                    status: None,
                    kind: if e.is_timeout() {
                        "wall_clock_timeout".into()
                    } else {
                        "connection_error".into()
                    },
                    retry: true,
                    retry_after_ms: None,
                    too_long_ms: None,
                    message: e.to_string(),
                })?;
            let status = response.status();
            let retry_after_ms = retry_after_ms(response.headers());
            let too_long_ms = response
                .headers()
                .get("x-cc-retry-after-too-long")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            let should_retry_header = response
                .headers()
                .get("x-should-retry")
                .and_then(|v| v.to_str().ok())
                .map(|v| v != "false")
                .unwrap_or(true);
            let text = response.text().await.unwrap_or_default();
            if status.is_success() {
                return serde_json::from_str(&text).map_err(|e| ClassifyHttpError {
                    status: None,
                    kind: "other".into(),
                    retry: false,
                    retry_after_ms: None,
                    too_long_ms: None,
                    message: e.to_string(),
                });
            }
            let code = status.as_u16();
            if repair::repair_side_body(code, &error_message(&text), &mut body, &mut betas) {
                continue;
            }
            let retryable = (matches!(code, 408 | 409 | 429) || code >= 500) && should_retry_header;
            return Err(ClassifyHttpError {
                status: Some(code),
                kind: format!("http_{code}"),
                retry: retryable,
                retry_after_ms,
                too_long_ms,
                message: text,
            });
        }
    }

    pub async fn complete_text(
        &self,
        model: &str,
        system: Option<&str>,
        prompt: &str,
        max_tokens: u32,
        scope: Option<&RequestScope>,
        effort: Option<&str>,
    ) -> Result<String> {
        let request = text_request(model, system, prompt, max_tokens, scope, effort);
        let (message, _) = self.complete(&request).await?;
        Ok(message.text())
    }
}

pub(crate) fn text_request(model: &str, system: Option<&str>, prompt: &str, max_tokens: u32, scope: Option<&RequestScope>, effort: Option<&str>) -> MessagesRequest {
    MessagesRequest {
        model: model.to_string(),
        max_tokens,
        cache_breakpoints: false,
        compaction: None,
        prompt_suggestion: false,
        fold_system: false,
        auto_mode: false,
        bare: false,
        system: system.map(|s| vec![SystemBlock::text(s)]).unwrap_or_default(),
        messages: vec![Message::user(prompt)],
        tools: None,
        stream: false,
        temperature: None,
        metadata: None,
        scope: scope.cloned(),
        thinking: None,
        context_management: None,
        context_hint: None,
        safeguards: None,
        output_config: effort.map(|effort| serde_json::json!({ "effort": effort })),
        diagnostics: None,
        prompt_id: None,
        cache_ttl_1h: false,
        skip_cache_write: false,
        refusal_fallback: None,
        fallback_credit_lane: false,
        fallback_model: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TierFallback {
    tier: &'static str,
    env: &'static str,
    default_name: &'static str,
    fallback_name: &'static str,
    model: String,
    cross_tier: bool,
}

impl TierFallback {
    fn notice(&self, console: &str) -> String {
        let tier = match self.tier {
            "sonnet" => "Sonnet",
            "opus" => "Opus",
            "haiku" => "Haiku",
            _ => "Fable",
        };
        if self.cross_tier {
            format!("{tier}: {} not available \u{2014} using {}. Enable {} in {console} to upgrade.", self.default_name, self.fallback_name, self.default_name)
        } else {
            format!("{tier}: {} not available \u{2014} using {} for this session", self.default_name, self.fallback_name)
        }
    }
}

#[cfg(test)]
mod tier_fallback_tests {
    use super::TierFallback;

    #[test]
    fn a_fallback_names_the_default_and_where_to_enable_it() {
        let fallback = |tier, fallback_name, cross_tier| TierFallback {
            tier,
            env: "ANTHROPIC_DEFAULT_OPUS_MODEL",
            default_name: "Opus 5.5",
            fallback_name,
            model: "us.anthropic.claude-sonnet-4-5-20250929-v1:0".into(),
            cross_tier,
        };
        assert_eq!(
            fallback("opus", "Sonnet 4.5", true).notice("the Bedrock console"),
            "Opus: Opus 5.5 not available \u{2014} using Sonnet 4.5. Enable Opus 5.5 in the Bedrock console to upgrade."
        );
        assert_eq!(
            fallback("opus", "Sonnet 4.5", true).notice("Model Garden"),
            "Opus: Opus 5.5 not available \u{2014} using Sonnet 4.5. Enable Opus 5.5 in Model Garden to upgrade."
        );
        assert_eq!(fallback("opus", "Opus 5", false).notice("the Bedrock console"), "Opus: Opus 5.5 not available \u{2014} using Opus 5 for this session");
    }
}

static STARTUP_MODEL_NOTICES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn take_startup_model_notices() -> Vec<String> {
    std::mem::take(&mut *STARTUP_MODEL_NOTICES.lock().unwrap_or_else(|error| error.into_inner()))
}

pub(crate) fn request_body(request: &MessagesRequest) -> (Value, bool) {
    prepared_body(request, 0)
}

pub(crate) fn prepared_body(request: &MessagesRequest, appended_turns: usize) -> (Value, bool) {
    let mut value = serde_json::to_value(request).unwrap_or_else(|_| json!({}));
    if eager_input_streaming(&request.model) {
        stamp_eager_input_streaming(&mut value, &request.model);
    }
    if let Some(tools) = request.tools.as_ref() {
        let model = request.model.as_str();
        let auxiliary = request.compaction.is_some() || request.prompt_suggestion;
        let session = request.scope.as_ref().map(RequestScope::session_id);
        if let Some(declared) = crate::advisor::declare(session, model, auxiliary) {
            let header = !model::canonical(model).starts_with("claude-3-") && !request.bare && !request.fold_system && mid_conv_tool_changes(model);
            let inline = tools.iter().any(|tool| !tool.defer_loading);
            if let Some(advisor) = crate::advisor::entry(&declared, header, inline) {
                if let Some(tools) = value.get_mut("tools").and_then(|v| v.as_array_mut()) {
                    tools.push(advisor);
                }
            }
        }
    }
    let one_million = request.model.ends_with("[1m]");
    if one_million {
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "model".into(),
                json!(request.model.trim_end_matches("[1m]")),
            );
        }
    }
    if model::supports_mid_conv_system(&request.model) && !gets_tool_loaded_text(&request.model) {
        strip_tool_loaded_text(&mut value);
    }
    // A message built as a bare string never joins the turn that follows it.
    if let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) {
        for (message, source) in messages.iter_mut().zip(&request.messages).filter(|(_, source)| source.plain_wire) {
            if let Some(text) = message.pointer("/content/0/text").cloned().filter(|_| source.content.len() == 1) {
                message["content"] = text;
            }
        }
    }
    coalesce_user_turns(&mut value);
    if let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) {
        repair_tool_pairing(messages);
    }
    if !request.cache_breakpoints && request.system.iter().any(|b| b.text == crate::prompt::DYNAMIC_BOUNDARY) {
        if let Some(mut blocks) = wire::shape_system(&request.system, wire::global_cache_scope(), false) {
            for block in &mut blocks { block.as_object_mut().unwrap().remove("cache_control"); }
            value["system"] = Value::Array(blocks);
        }
    }
    if request.cache_breakpoints {
        apply_cache_breakpoints(&mut value, request.skips_cache_write(), appended_turns);
        if let Some(system) = wire::shape_system(&request.system, wire::global_cache_scope(), request.ttl_1h()) {
            value["system"] = Value::Array(system);
        }
        if wire::messages_ttl_1h(request.ttl_1h()) {
            if let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) {
                for block in messages.iter_mut().filter_map(|m| m.get_mut("content")).filter_map(Value::as_array_mut).flatten() {
                    if let Some(control) = block.get_mut("cache_control").and_then(Value::as_object_mut) {
                        control.insert("ttl".into(), json!("1h"));
                    }
                }
            }
        }
    }
    if !crate::model_switch::caching(&request.model) {
        strip_cache_control(&mut value);
    }
    if let Some(val) = crate::env_registry::env_int("CLAUDE_CODE_MAX_OUTPUT_TOKENS").filter(|&v| v > 0) {
        value["max_tokens"] = json!(val);
    }
    collapse_text_blocks(&mut value, appended_turns);
    (value, one_million)
}

fn strip_cache_control(value: &mut Value) {
    match value {
        Value::Object(object) => {
            object.remove("cache_control");
            // A tool call's own arguments are the model's, not ours.
            object.iter_mut().filter(|(key, _)| key.as_str() != "input").for_each(|(_, child)| strip_cache_control(child));
        }
        Value::Array(items) => items.iter_mut().for_each(strip_cache_control),
        _ => {}
    }
}

fn eager_input_streaming(model: &str) -> bool {
    eager_input_streaming_in(model, crate::tips::provider(), &crate::env_registry::process_env)
}

fn eager_input_streaming_in(model: &str, provider: &str, get: crate::env_registry::Getter<'_>) -> bool {
    let forced = crate::env_registry::env_tri_in(get, "CLAUDE_CODE_ENABLE_FINE_GRAINED_TOOL_STREAMING");
    if forced == Some(false) || repair::eager_input_streaming_refused(model) {
        return false;
    }
    let (bedrock, vertex) = model::eager_input_streaming(model);
    let lane = match provider {
        "firstParty" => wire::first_party_base_url() && config::growthbook_feature("tengu_fgts") == Some(Value::Bool(true)),
        "vertex" => vertex && get("ANTHROPIC_VERTEX_BASE_URL").is_none_or(|url| url.is_empty()),
        "bedrock" => bedrock && allowed_providers::own_bedrock_endpoint(get("ANTHROPIC_BEDROCK_BASE_URL").as_deref()),
        _ => false,
    };
    lane || forced == Some(true)
}

fn stamp_eager_input_streaming(value: &mut Value, model: &str) {
    let Some(tools) = value.get_mut("tools").and_then(Value::as_array_mut) else {
        return;
    };
    let whole_file = crate::tips::provider() == "firstParty"
        && model::has_capability(model, "send_user_file_input_whole") == Some(true)
        && config::growthbook_pinned("tengu_silly_hamster") != Some(Value::Bool(false));
    for tool in tools {
        let Some(entry) = tool.as_object_mut().filter(|entry| {
            entry.contains_key("input_schema")
                && entry.get("name").and_then(Value::as_str) != Some("DeferredToolPlaceholder")
        }) else {
            continue;
        };
        let eager = !(whole_file && entry.get("name").and_then(Value::as_str) == Some("SendUserFile"));
        let fields = std::mem::take(entry);
        for (key, field) in fields {
            let before_flag = !matches!(key.as_str(), "name" | "description" | "input_schema" | "strict");
            if before_flag && !entry.contains_key("eager_input_streaming") {
                entry.insert("eager_input_streaming".into(), Value::Bool(eager));
            }
            entry.insert(key, field);
        }
        entry.entry("eager_input_streaming").or_insert(Value::Bool(eager));
    }
}

fn gets_tool_loaded_text(model: &str) -> bool {
    model::has_capability(model, "tool_loaded_text")
        .unwrap_or_else(|| model::canonical(model).contains("claude-mythos-preview"))
}

fn strip_tool_loaded_text(value: &mut Value) {
    static LOADED: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^Tool loaded\.(?:\n\[id:[^\]\n]+\])*\n?$").unwrap());
    let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };
    for message in messages.iter_mut().filter(|m| m.get("role").and_then(Value::as_str) == Some("user")) {
        let Some(content) = message.get_mut("content").and_then(Value::as_array_mut) else {
            continue;
        };
        let loads_tools = content.iter().any(|block| {
            block.get("type").and_then(Value::as_str) == Some("tool_result")
                && block.get("content").and_then(Value::as_array).is_some_and(|items| {
                    items.iter().any(|item| item.get("type").and_then(Value::as_str) == Some("tool_reference"))
                })
        });
        if loads_tools {
            content.retain(|block| {
                block.get("type").and_then(Value::as_str) != Some("text")
                    || !block.get("text").and_then(Value::as_str).is_some_and(|text| LOADED.is_match(text))
            });
        }
    }
}
fn coalesce_user_turns(value: &mut Value) {
    let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };
    let mut written = 0;
    for read in 0..messages.len() {
        let mergeable = |message: &Value| {
            message.get("role").and_then(Value::as_str) == Some("user")
                && message.as_object().is_some_and(|object| object.len() == 2)
                && message.get("content").and_then(Value::as_array).is_some()
        };
        if written > 0 && mergeable(&messages[written - 1]) && mergeable(&messages[read]) {
            let (earlier, later) = messages.split_at_mut(read);
            let previous = earlier[written - 1]["content"].as_array_mut().unwrap();
            let next = later[0]["content"].as_array_mut().unwrap();
            if next.first().and_then(|block| block.get("type")).and_then(Value::as_str) == Some("text") {
                if let Some(last) = previous.last_mut().filter(|block| {
                    block.get("type").and_then(Value::as_str) == Some("text")
                }) {
                    if let Some(Value::String(text)) = last.get_mut("text") {
                        text.push('\n');
                    }
                }
            }
            previous.append(next);
        } else {
            messages.swap(written, read);
            written += 1;
        }
    }
    messages.truncate(written);
}

pub(crate) const TOOL_RESULT_MISSING: &str = "[Tool result missing due to internal error]";
const ORPHANED_TOOL_RESULT: &str = "[Orphaned tool result removed due to conversation resume]";
const TOOL_USE_REMOVED: &str = "[Tool use removed]";
const TOOL_USE_INTERRUPTED: &str = "[Tool use interrupted]";
const NO_CONTENT: &str = "(no content)";

fn role_of(message: &Value) -> Option<&str> {
    message.get("role").and_then(Value::as_str)
}

fn block_type(block: &Value) -> Option<&str> {
    block.get("type").and_then(Value::as_str)
}

fn text_block(text: &str) -> Value {
    json!({"type": "text", "text": text})
}

/// Makes every `tool_use` in the history answered by exactly one
/// `tool_result` in the user turn that follows it before the request goes
/// out. An unanswered call gets a placeholder error result; results with no
/// call, repeated results, and calls whose id was already used are dropped;
/// server tool calls with no result in their own turn are removed.
pub(crate) fn repair_tool_pairing(messages: &mut Vec<Value>) {
    let original_len = messages.len();
    let input = std::mem::take(messages);
    let mut out: Vec<Value> = Vec::with_capacity(input.len() + 1);
    let mut repaired = false;
    let mut seen_ids = indexmap::IndexSet::<String>::new();
    let mut after_assistant = false;
    let mut structure = Vec::new();
    let mut iter = input.into_iter().enumerate().peekable();
    while let Some((index, mut message)) = iter.next() {
        let role = role_of(&message).unwrap_or("");
        if role != "assistant" {
            let orphan_turn = role == "user" && !after_assistant;
            if role != "system" {
                after_assistant = false;
            }
            let label = format!("[{index}] {role}");
            if orphan_turn {
                if let Some(blocks) = message.get_mut("content").and_then(Value::as_array_mut) {
                    if blocks.iter().any(|block| block_type(block) == Some("tool_result")) {
                        let orphans: Vec<&str> = blocks.iter().filter(|block| block_type(block) == Some("tool_result")).filter_map(|block| block.get("tool_use_id").and_then(Value::as_str)).collect();
                        structure.push(format!("[{index}] user(tool_results=[{}])", orphans.join(", ")));
                        repaired = true;
                        blocks.retain(|block| block_type(block) != Some("tool_result"));
                        if blocks.is_empty() {
                            if !out.is_empty() {
                                continue;
                            }
                            blocks.push(text_block(ORPHANED_TOOL_RESULT));
                        }
                        out.push(message);
                        continue;
                    }
                }
            }
            structure.push(label);
            out.push(message);
            continue;
        }
        after_assistant = true;
        let (mut blocks, untouched) = match message.get_mut("content").map(Value::take) {
            Some(Value::Array(blocks)) => (blocks, None),
            other => (Vec::new(), other),
        };
        // Parallel tool calls form the suffix of an assistant turn, even
        // when the stream closed with a text block after the calls.
        if let Some(first) = blocks.iter().position(|block| block_type(block) == Some("tool_use")) {
            if blocks[first + 1..].iter().any(|block| block_type(block) == Some("text")) {
                blocks[first..].sort_by_key(|block| block_type(block) == Some("tool_use"));
            }
        }
        let answered_here: std::collections::HashSet<&str> = blocks
            .iter()
            .filter(|block| block_type(block) != Some("tool_result"))
            .filter_map(|block| block.get("tool_use_id").and_then(Value::as_str))
            .collect();
        let calls: Vec<&str> = blocks.iter().filter(|block| block_type(block) == Some("tool_use")).filter_map(|block| block.get("id").and_then(Value::as_str)).collect();
        structure.push(format!("[{index}] assistant(tool_uses=[{}])", calls.join(", ")));
        // The suffix added by this turn is also the order of any missing results.
        let first = seen_ids.len();
        let mut removed = Vec::new();
        for (at, block) in blocks.iter().enumerate() {
            let id = block.get("id").and_then(Value::as_str).unwrap_or("");
            let drop = match block_type(block) {
                Some("tool_use") => !seen_ids.insert(id.to_string()),
                Some("server_tool_use" | "mcp_tool_use") => !answered_here.contains(id),
                Some("tool_result") => true,
                _ => false,
            };
            if drop {
                let thinking = |neighbor: Option<&Value>| matches!(neighbor.and_then(block_type), Some("thinking" | "redacted_thinking"));
                let bridge = at > 0 && thinking(blocks.get(at - 1)) && thinking(blocks.get(at + 1));
                removed.push((at, bridge));
            }
        }
        if !removed.is_empty() {
            repaired = true;
            let mut at = 0;
            let mut removed = removed.into_iter().peekable();
            blocks.retain_mut(|block| {
                let removal = removed.next_if(|&(index, _)| index == at);
                at += 1;
                match removal {
                    Some((_, true)) => {
                        *block = text_block(TOOL_USE_REMOVED);
                        true
                    }
                    Some((_, false)) => false,
                    None => true,
                }
            });
            if blocks.is_empty() {
                blocks.push(text_block(TOOL_USE_INTERRUPTED));
            }
        }
        if let Some(original) = untouched {
            message["content"] = original;
        } else if message.get("content").is_some() {
            message["content"] = Value::Array(blocks);
        }
        out.push(message);
        let next_is_user = iter.peek().is_some_and(|(_, next)| role_of(next) == Some("user"));
        let mut answered = indexmap::IndexSet::new();
        let mut filter_results = false;
        if next_is_user {
            if let Some(blocks) = iter.peek().and_then(|(_, next)| next.get("content")).and_then(Value::as_array) {
                for block in blocks.iter().filter(|block| block_type(block) == Some("tool_result")) {
                    let id = block.get("tool_use_id").and_then(Value::as_str).unwrap_or("");
                    if !answered.insert(id) || !seen_ids.get_index_of(id).is_some_and(|at| at >= first) {
                        filter_results = true;
                    }
                }
            }
        }
        let issued = &seen_ids.as_slice()[first..];
        let placeholders: Vec<Value> = issued.iter()
            .filter(|id| !answered.contains(id.as_str()))
            .map(|id| json!({"type": "tool_result", "tool_use_id": id, "content": TOOL_RESULT_MISSING, "is_error": true}))
            .collect();
        if placeholders.is_empty() && !filter_results {
            continue;
        }
        repaired = true;
        if next_is_user {
            let ids = answered.into_iter().collect::<Vec<_>>().join(", ");
            let (next_index, mut next) = iter.next().expect("peeked user turn");
            let mut content = match next.get_mut("content").map(Value::take) {
                Some(Value::Array(blocks)) => blocks,
                Some(Value::String(text)) => vec![text_block(&text)],
                _ => Vec::new(),
            };
            if filter_results {
                let mut delivered = vec![false; issued.len()];
                content.retain(|block| {
                    if block_type(block) != Some("tool_result") {
                        return true;
                    }
                    let id = block.get("tool_use_id").and_then(Value::as_str).unwrap_or("");
                    let Some(at) = seen_ids.get_index_of(id).and_then(|at| at.checked_sub(first)) else {
                        return false;
                    };
                    !std::mem::replace(&mut delivered[at], true)
                });
            }
            structure.push(format!("[{next_index}] user(tool_results=[{ids}])"));
            let mut merged = placeholders;
            merged.extend(content);
            next["content"] = if merged.is_empty() { Value::Array(vec![text_block(NO_CONTENT)]) } else { Value::Array(merged) };
            out.push(next);
        } else {
            out.push(json!({"role": "user", "content": placeholders}));
        }
        after_assistant = false;
    }
    if repaired {
        crate::skills::debug_log_at(
            "ERROR",
            &format!(
                "ensureToolResultPairing: repaired missing tool_result blocks ({original_len} -> {} messages). Message structure: {}",
                out.len(),
                structure.join("; "),
            ),
        );
    }
    *messages = out;
}

fn insert_oauth_beta(betas: &mut Vec<String>) {
    let at = usize::from(betas.first().is_some_and(|beta| beta == "claude-code-20250219"));
    betas.insert(at, "oauth-2025-04-20".to_string());
}

pub fn request_betas(request: &MessagesRequest) -> Vec<String> {
    let model = &request.model;
    let haiku = model::is_haiku_family(model);
    let mut betas = Vec::new();
    // The haiku family reaches the request through the small-model path, which
    // builds its beta list without `claude-code` and appends it after context
    // management.
    if !haiku {
        betas.push("claude-code-20250219".into());
    }
    if needs_context_beta(model) || user_beta("context-1m-2025-08-07") {
        betas.push("context-1m-2025-08-07".into());
    }
    // `{beta: L_n, when: !r.DISABLE_INTERLEAVED_THINKING && e.interleavedThinking}`.
    if request.thinking.is_some() && !crate::env_registry::env_bool("DISABLE_INTERLEAVED_THINKING") {
        betas.push("interleaved-thinking-2025-05-14".into());
    }
    if request.context_management.is_some() && !experimental_betas_off() {
        betas.push("context-management-2025-06-27".into());
    }
    if wire::global_cache_scope() {
        betas.push("prompt-caching-scope-2026-01-05".into());
    }
    // A haiku fork (a compaction's summarize request, a prompt suggestion)
    // leaves `claude-code` out.
    if haiku && request.compaction.is_none() && !request.prompt_suggestion {
        betas.push("claude-code-20250219".into());
    }
    if per_turn_control(model) && !request.fold_system {
        betas.push("per-turn-control-2026-07-01".into());
    }
    if request.tools.is_some() {
        // The 3.x family predates both capabilities, whatever the catalog says.
        let legacy = model::canonical(model).starts_with("claude-3-");
        let tool_changes = !legacy && !request.fold_system && !request.bare && mid_conv_tool_changes(model);
        if tool_changes {
            betas.push(error_class::TOOL_CHANGES.into());
        }
        if tool_changes && !tool_changes_refused(model) && !INLINE_TOOLS_REFUSED.load(Ordering::SeqCst) && config::inline_tools_enabled() {
            betas.push(error_class::INLINE_TOOLS.into());
        }
        if config::advisor_tool_enabled()
            || matches!(crate::tips::provider(), "anthropicAws" | "anthropicGoogleCloud")
        {
            betas.push("advisor-tool-2026-03-01".into());
        }
        if request.thinking.is_some() && wire::thinking_token_count() {
            betas.push("thinking-token-count-2026-05-13".into());
        }
        // The deferred-tools beta goes with the ToolSearch capability: without
        // the tool the schemas travel inline and the beta is not sent.
        if model::supports_tool_search(model) && !crate::tools::inline_deferred()
            && request.tools.as_ref().is_some_and(|tools| tools.iter().any(|tool| tool.name == "ToolSearch"))
        {
            betas.push("advanced-tool-use-2025-11-20".into());
        }
    } else if request.thinking.is_some() && wire::thinking_token_count() {
        betas.push("thinking-token-count-2026-05-13".into());
    }
    // Reminders kept across turns need system turns and the first-party API.
    if !request.fold_system && model::supports_mid_conv_system(model) && wire::kept_reminders() {
        betas.push("mid-conversation-system-clear-at-2026-08-21".into());
    }
    if request.output_config.as_ref().is_some_and(|config| config.get("effort").is_some()) {
        betas.push("effort-2025-11-24".into());
    }
    if request.output_config.as_ref().is_some_and(|config| config.get("task_budget").is_some())
        && !betas.iter().any(|beta| beta == TASK_BUDGETS)
    {
        betas.push(TASK_BUDGETS.into());
    }
    // A request whose refusal would fall back (or whose conversation latched
    // the lane) carries the fallback-credit beta, as does any other model's
    // fork; a retry after a refusal adds it to spend the refusal's credit.
    let credit_lane = request.fallback_credit_lane || match &request.refusal_fallback {
        Some(stamp) => stamp.credit_token.is_some(),
        None => request.compaction.is_some() || request.prompt_suggestion,
    };
    if credit_lane && !haiku {
        betas.push("fallback-credit-2026-06-01".into());
    }
    let server_classifier = request.auto_mode && server_classifier_supported();
    if server_classifier {
        betas.push(DANGEROUS_TOOL_USE.into());
    }
    if request.thinking.is_some() && wire::first_party_extras() && crate::wif::dispatch_first_party() {
        betas.push("thinking-binding-controls-2026-08-01".into());
    }
    if request
        .thinking
        .as_ref()
        .and_then(|thinking| thinking.get("display"))
        .and_then(|display| display.as_str())
        == Some("updates")
        && thinking_display_allowed()
    {
        betas.push("thinking-display-updates-2026-08-18".into());
    }
    if server_classifier && !request.prompt_suggestion && request.compaction.is_none() {
        betas.push("afk-mode-2026-01-31".into());
    }
    if request.ttl_1h() && wire::first_party_betas() {
        betas.push(EXTENDED_CACHE_TTL.into());
    }
    if request.context_hint.is_some() && !experimental_betas_off() {
        betas.push(crate::compact::CONTEXT_HINT_BETA.into());
    }
    if wire::first_party_extras() {
        betas.push("cache-diagnosis-2026-04-07".into());
    }
    for extra in config::extra_anthropic_betas() {
        if !betas.iter().any(|b| b == &extra) {
            betas.push(extra);
        }
    }
    betas
}

const EXTENDED_CACHE_TTL: &str = "extended-cache-ttl-2025-04-11";

/// A side query's own prompt-cache lane: when its source takes the hour,
/// every cache marker that names no TTL takes `1h`, and a first-party lane
/// needs the extended-TTL beta.
pub(crate) fn side_query_cache_ttl(source: &str, subscriber: bool, body: &mut Value) -> Option<&'static str> {
    hour_cache_lane(wire::source_ttl_1h(source, subscriber, None), wire::first_party_betas(), body)
}

pub(crate) fn hour_cache_lane(ttl_1h: bool, first_party_betas: bool, body: &mut Value) -> Option<&'static str> {
    if !ttl_1h {
        return None;
    }
    let system = body.get_mut("system").and_then(Value::as_array_mut).into_iter().flatten();
    let mut stamp = |block: &mut Value| {
        if let Some(control) = block.get_mut("cache_control").and_then(Value::as_object_mut) {
            control.entry("ttl").or_insert_with(|| json!("1h"));
        }
    };
    system.for_each(&mut stamp);
    let messages = body.get_mut("messages").and_then(Value::as_array_mut).into_iter().flatten();
    messages.filter_map(|message| message.get_mut("content").and_then(Value::as_array_mut)).flatten().for_each(stamp);
    first_party_betas.then_some(EXTENDED_CACHE_TTL)
}

fn apply_cache_breakpoints(value: &mut Value, skip_cache_write: bool, appended_turns: usize) {
    let Some(messages) = value.get_mut("messages").and_then(|m| m.as_array_mut()) else {
        return;
    };
    normalize_tool_results(messages);
    for message in messages.iter_mut() {
        if let Some(blocks) = message.get_mut("content").and_then(|c| c.as_array_mut()) {
            for block in blocks.iter_mut() {
                if let Some(object) = block.as_object_mut() {
                    object.remove("cache_control");
                }
            }
        }
    }
    let step_back = |messages: &[Value], from: Option<usize>| from.and_then(|from| (0..=from).rev().find(|&at| holds_marker(&messages[at])));
    let mut tail = step_back(&messages[..], messages.len().checked_sub(1));
    // A fork that only reads (a compaction's summarize request, a side
    // question) marks the turn before its own, the conversation's tail.
    if skip_cache_write {
        // The whole continuation, including a turn merged into the prefix,
        // is new. Its own assistant replies must not receive a cache mark.
        let before = if appended_turns == 0 {
            tail
        } else {
            messages.iter().enumerate().rev().filter(|(_, message)| role_of(message) != Some("system"))
                .nth(appended_turns - 1).map(|(index, _)| index)
        };
        tail = step_back(&messages[..], before.and_then(|at| at.checked_sub(1)));
        if let Some(tail) = tail {
            mark_last_block(&mut messages[tail]);
        }
        return;
    }
    // A trailing system turn takes the marker where the API allows it; a
    // trailing message with nothing in it (a bare session's per-turn control
    // carrier) holds none.
    let has_blocks = |m: &Value| m.get("content").and_then(|c| c.as_array()).is_none_or(|blocks| !blocks.is_empty());
    if tail.is_some() && can_mark_api_system() {
        if let Some(last) = messages.iter().rposition(has_blocks).filter(|&at| messages[at].get("role").and_then(Value::as_str) == Some("system")) {
            tail = Some(last);
        }
    }
    if let Some(tail) = tail {
        mark_last_block(&mut messages[tail]);
    }
    let fork_pin = match config::growthbook_feature("tengu_basalt_spur") {
        Some(Value::Bool(false)) => false,
        Some(_) => true,
        None => false,
    };
    if fork_pin {
        if let Some(index) = messages
            .iter()
            .rposition(|m| m.get("role").and_then(|r| r.as_str()) == Some("assistant") && holds_marker(m))
        {
            if Some(index) != tail {
                mark_last_block(&mut messages[index]);
            }
        }
    }
}

fn can_mark_api_system() -> bool {
    !experimental_betas_off() && !crate::env_registry::env_bool("CLAUDE_CODE_SIMULATE_PROXY_USAGE")
}

fn collapse_text_blocks(value: &mut Value, mut appended_turns: usize) {
    let Some(messages) = value.get_mut("messages").and_then(|m| m.as_array_mut()) else {
        return;
    };
    for message in messages.iter_mut().rev() {
        if appended_turns > 0 && role_of(message) != Some("system") {
            appended_turns -= 1;
            continue;
        }
        if message.get("role").and_then(|r| r.as_str()) == Some("assistant") {
            continue;
        }
        let plain = message
            .get("content")
            .and_then(|c| c.as_array())
            .map(|blocks| {
                blocks.len() == 1
                    && blocks[0].get("type").and_then(|t| t.as_str()) == Some("text")
                    && blocks[0].get("cache_control").is_none()
            })
            .unwrap_or(false);
        if plain {
            let text = message["content"][0]["text"].clone();
            message["content"] = text;
        }
    }
}

fn normalize_tool_results(messages: &mut Vec<Value>) {
    let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for message in messages.iter_mut() {
        let Some(blocks) = message.get_mut("content").and_then(|c| c.as_array_mut()) else {
            continue;
        };
        for block in blocks.iter_mut() {
            if block.get("type").and_then(|t| t.as_str()) != Some("tool_use") {
                continue;
            }
            // The wire tool is `Agent`; the model may still call it by its
            // legacy name, which the transcript and stream keep.
            match block.get("name").and_then(Value::as_str) {
                Some("Task") => block["name"] = json!("Agent"),
                Some("Bash") if block["input"].get("timeout").is_some() && block["input"].get("description").is_some() => {
                    block["input"] = crate::output::normalize_recorded_input("Bash", &block["input"]);
                }
                _ => {}
            }
            if let (Some(id), Some(name)) = (
                block.get("id").and_then(|v| v.as_str()),
                block.get("name").and_then(|v| v.as_str()),
            ) {
                names.insert(id.to_string(), name.to_string());
            }
        }
    }
    for message in messages.iter_mut() {
        let Some(blocks) = message.get_mut("content").and_then(|c| c.as_array_mut()) else {
            continue;
        };
        for block in blocks.iter_mut() {
            if block.get("type").and_then(|t| t.as_str()) != Some("tool_result") {
                continue;
            }
            let id = block
                .get("tool_use_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            // The block is rebuilt below; its content moves into the new one.
            let content = block.get_mut("content").map_or(Value::Null, Value::take);
            let is_error = block.get("is_error").and_then(|v| v.as_bool()) == Some(true);
            let tool = names.get(&id).map(String::as_str).unwrap_or("");
            let shape = if is_error {
                ToolResultShape::Error
            } else if tool == "ToolSearch" {
                ToolResultShape::Search
            } else if matches!(tool, "EnterWorktree" | "ExitWorktree" | "EnterPlanMode" | "ExitPlanMode" | "AskUserQuestion") {
                ToolResultShape::Worktree
            } else if matches!(
                tool,
                "SendMessage"
                    | "ListAgents"
                    | "PushNotification"
                    | "TaskStop"
                    | "KillShell"
                    | "CronCreate"
                    | "CronDelete"
                    | "CronList"
                    | "ScheduleWakeup"
                    | "WebSearch"
                    | "Task"
                    | "Agent"
            ) {
                ToolResultShape::Structured
            } else {
                ToolResultShape::Execution
            };
            let mut rebuilt = serde_json::Map::new();
            match shape {
                ToolResultShape::Error => {
                    rebuilt.insert("type".into(), json!("tool_result"));
                    rebuilt.insert("content".into(), content);
                    rebuilt.insert("is_error".into(), json!(true));
                    rebuilt.insert("tool_use_id".into(), json!(id));
                }
                ToolResultShape::Search => {
                    rebuilt.insert("type".into(), json!("tool_result"));
                    rebuilt.insert("tool_use_id".into(), json!(id));
                    rebuilt.insert("content".into(), content);
                }
                ToolResultShape::Worktree => {
                    rebuilt.insert("type".into(), json!("tool_result"));
                    rebuilt.insert("content".into(), content);
                    rebuilt.insert("tool_use_id".into(), json!(id));
                }
                ToolResultShape::Structured => {
                    rebuilt.insert("tool_use_id".into(), json!(id));
                    rebuilt.insert("type".into(), json!("tool_result"));
                    rebuilt.insert("content".into(), content);
                }
                ToolResultShape::Execution => {
                    rebuilt.insert("tool_use_id".into(), json!(id));
                    rebuilt.insert("type".into(), json!("tool_result"));
                    rebuilt.insert("content".into(), content);
                    // Bash and ObserverReport state the negative case.
                    if matches!(tool, "Bash" | "ObserverReport" | "REPL" | "Eval") {
                        rebuilt.insert("is_error".into(), json!(false));
                    }
                }
            }
            *block = Value::Object(rebuilt);
        }
    }
}

enum ToolResultShape {
    Error,
    Search,
    Worktree,
    Structured,
    Execution,
}

fn blank_text(block: &Value) -> bool {
    block.get("type").and_then(Value::as_str) == Some("text") && block.get("text").and_then(Value::as_str).is_none_or(|text| text.trim().is_empty())
}

/// Whether the message-level cache marker can land on this turn: never a
/// system turn or an empty one, nor an assistant turn whose last block is
/// thinking or empty text.
fn holds_marker(message: &Value) -> bool {
    let role = message.get("role").and_then(Value::as_str);
    match message.get("content") {
        _ if role == Some("system") => false,
        Some(Value::String(text)) => role != Some("assistant") || !text.is_empty(),
        Some(Value::Array(blocks)) if role == Some("assistant") => blocks.last().is_some_and(|block| match block.get("type").and_then(Value::as_str) {
            Some("text") => block.get("text").and_then(Value::as_str).is_some_and(|text| !text.is_empty()),
            Some("thinking" | "redacted_thinking" | "fallback") => false,
            _ => true,
        }),
        Some(Value::Array(blocks)) => !blocks.is_empty(),
        _ => false,
    }
}

/// Marks a turn's last block, whatever its type; a user turn skips trailing
/// blank text.
fn mark_last_block(message: &mut Value) {
    let user = message.get("role").and_then(Value::as_str) == Some("user");
    if let Some(text) = message.get("content").and_then(Value::as_str).map(str::to_owned) {
        message["content"] = json!([{"type": "text", "text": text, "cache_control": {"type": "ephemeral"}}]);
        return;
    }
    let Some(blocks) = message.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    let last = blocks.len().checked_sub(1);
    let at = if user { blocks.iter().rposition(|block| !blank_text(block)).or(last) } else { last };
    if let Some(block) = at.and_then(|at| blocks[at].as_object_mut()) {
        block.insert("cache_control".into(), json!({"type": "ephemeral"}));
    }
}

fn parse_usage(value: Option<&Value>) -> Usage {
    let Some(v) = value else {
        return Usage::default();
    };
    Usage {
        input_tokens: v.get("input_tokens").and_then(|x| x.as_u64()).unwrap_or(0),
        output_tokens: v
            .get("output_tokens")
            .and_then(|x| x.as_u64())
            .unwrap_or(0),
        cache_creation_input_tokens: v
            .get("cache_creation_input_tokens")
            .and_then(|x| x.as_u64())
            .unwrap_or(0),
        cache_read_input_tokens: v
            .get("cache_read_input_tokens")
            .and_then(|x| x.as_u64())
            .unwrap_or(0),
        fast: v.get("speed").and_then(Value::as_str) == Some("fast"),
        cache_creation_5m_input_tokens: v.pointer("/cache_creation/ephemeral_5m_input_tokens").and_then(Value::as_u64).unwrap_or(0),
        cache_creation_1h_input_tokens: v.pointer("/cache_creation/ephemeral_1h_input_tokens").and_then(Value::as_u64).unwrap_or(0),
        web_search_requests: v.pointer("/server_tool_use/web_search_requests").and_then(Value::as_u64).unwrap_or(0),
        thinking_tokens: v.pointer("/output_tokens_details/thinking_tokens").and_then(Value::as_u64).unwrap_or(0),
        inference_geo_us: v.get("inference_geo").and_then(Value::as_str) == Some("us"),
    }
}

fn parse_stream_event(value: &Value) -> Option<StreamEvent> {
    let kind = value.get("type")?.as_str()?;
    match kind {
        "message_start" => {
            let message = value.get("message")?;
            Some(StreamEvent::MessageStart {
                id: message
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                usage: parse_usage(message.get("usage")),
                model: message
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                raw_usage: message.get("usage").cloned().unwrap_or(json!({})),
                raw_message: message.clone(),
                whole: false,
            })
        }
        "content_block_start" => {
            let index = value.get("index")?.as_u64()? as usize;
            let block = value.get("content_block")?;
            let btype = block.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let content = match btype {
                "text" => ContentBlock::Text {
                    cache_control: None,
                    text: block
                        .get("text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                },
                "thinking" => ContentBlock::Thinking {
                    thinking: block
                        .get("thinking")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    signature: None,
                },
                "tool_use" => ContentBlock::ToolUse {
                    id: block
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    name: block
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    input: block.get("input").cloned().unwrap_or(json!({})),
                },
                "redacted_thinking" => ContentBlock::RedactedThinking {
                    data: block.get("data").and_then(Value::as_str).unwrap_or("").to_string(),
                },
                "server_tool_use" => ContentBlock::ServerToolUse {
                    id: block.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
                    name: block.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                    input: block.get("input").cloned().unwrap_or(json!({})),
                },
                "advisor_tool_result" => ContentBlock::AdvisorToolResult {
                    tool_use_id: block.get("tool_use_id").and_then(Value::as_str).unwrap_or("").to_string(),
                    content: block.get("content").cloned().unwrap_or(Value::Null),
                },
                _ => return None,
            };
            Some(StreamEvent::BlockStart {
                index,
                block: content,
            })
        }
        "content_block_delta" => {
            let index = value.get("index")?.as_u64()? as usize;
            let delta = value.get("delta")?;
            match delta.get("type")?.as_str()? {
                "citations_delta" if delta.get("citation").is_some_and(Value::is_object) => Some(StreamEvent::Citation),
                "text_delta" => Some(StreamEvent::TextDelta {
                    index,
                    text: delta
                        .get("text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                }),
                "thinking_delta" => Some(StreamEvent::ThinkingDelta {
                    index,
                    thinking: delta
                        .get("thinking")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    estimated_tokens: delta.get("estimated_tokens").and_then(Value::as_u64),
                }),
                "input_json_delta" => Some(StreamEvent::InputJsonDelta {
                    index,
                    partial_json: delta
                        .get("partial_json")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                }),
                "signature_delta" => Some(StreamEvent::SignatureDelta {
                    index,
                    signature: delta
                        .get("signature")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                }),
                _ => None,
            }
        }
        "content_block_stop" => Some(StreamEvent::BlockStop {
            index: value.get("index")?.as_u64()? as usize,
        }),
        "message_delta" => {
            if value.pointer("/usage/output_tokens").and_then(Value::as_u64).is_some_and(|tokens| tokens > 0) {
                SESSION_OUTPUT.store(true, Ordering::Relaxed);
            }
            Some(StreamEvent::MessageDelta {
                stop_reason: value.pointer("/delta/stop_reason").and_then(|v| v.as_str()).map(|s| s.to_string()),
                usage: parse_usage(value.get("usage")),
                raw_usage: value.get("usage").cloned().unwrap_or(json!({})),
                stop_details: value.pointer("/delta/stop_details").filter(|details| !details.is_null()).cloned(),
                safeguard_results: value.pointer("/delta/safeguard_results").filter(|results| !results.is_null()).cloned(),
            })
        }
        "message_stop" => Some(StreamEvent::MessageStop),
        "ping" => Some(StreamEvent::Ping),
        "error" => Some(StreamEvent::Error(
            value
                .pointer("/error/message")
                .and_then(|v| v.as_str())
                .unwrap_or("stream error")
                .to_string(),
        )),
        _ => None,
    }
}

pub fn model_prices(model: &str) -> (f64, f64, f64, f64) {
    crate::model::rates(model)
}

pub fn cost_usd(model: &str, usage: &Usage) -> f64 {
    cost_with(crate::model_switch::OrgPricing::load().as_ref(), model, usage)
}

fn cost_with(org: Option<&crate::model_switch::OrgPricing>, model: &str, usage: &Usage) -> f64 {
    let prompt =
        usage.input_tokens + usage.cache_creation_input_tokens + usage.cache_read_input_tokens;
    let (input, output, read, write, write_1h) = match org.and_then(|org| org.row(model)).map(|row| row.tier(prompt)) {
        Some(rates) => (rates.input, rates.output, rates.cache_read, rates.write_5m, rates.write_1h),
        None => {
            let fast = usage.fast.then(|| crate::fast_mode::tier_rates(&crate::model::canonical(model))).flatten();
            let (input, output, read, write) = fast
                .or_else(|| crate::model::long_context_rates(model, prompt))
                .unwrap_or_else(|| model_prices(model));
            (input, output, read, write, write * HOUR_WRITE_OVER_FIVE_MINUTE)
        }
    };
    let per_million = |tokens: u64| tokens as f64 / 1_000_000.0;
    let (_, one_hour) = usage.cache_creation_split();
    let writes = per_million(one_hour) * write_1h + per_million(usage.cache_creation_input_tokens - one_hour) * write;
    let tokens_usd = per_million(usage.input_tokens) * input
        + per_million(usage.output_tokens) * output
        + per_million(usage.cache_read_input_tokens) * read
        + writes;
    let geo = if usage.inference_geo_us { US_GEO_MULTIPLIER } else { 1.0 };
    let usd = tokens_usd * geo + usage.web_search_requests as f64 * WEB_SEARCH_USD;
    match org {
        Some(org) => usd * org.multiplier,
        None => usd,
    }
}

#[cfg(test)]
pub(crate) fn isolated_network_test() -> std::process::Command {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child.env_clear();
    // Winsock needs SystemRoot to load the local TCP provider.
    #[cfg(windows)]
    child.env("SystemRoot", std::env::var_os("SystemRoot").expect("Windows system directory"));
    // Unoptimized async test frames can exceed the default worker stack.
    #[cfg(any(debug_assertions, unoptimized_test_frames))]
    child.env("RUST_MIN_STACK", "33554432");
    child
}

#[cfg(test)]
mod stream_drain_tests {
    use super::*;

    fn full_stream(text: &str) -> String {
        let frame = |event: &str, data: Value| format!("event: {event}\ndata: {data}\n\n");
        [
            frame("message_start", json!({"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "m", "content": [], "usage": {"input_tokens": 1, "output_tokens": 1}}})),
            frame("content_block_start", json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})),
            frame("content_block_delta", json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}})),
            frame("content_block_stop", json!({"type": "content_block_stop", "index": 0})),
            frame("message_delta", json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}})),
            frame("message_stop", json!({"type": "message_stop"})),
        ]
        .concat()
    }

    async fn read_post(listener: &tokio::net::TcpListener) -> (tokio::net::TcpStream, String, Value) {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                break pos + 4;
            }
            let count = socket.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0);
            bytes.extend_from_slice(&buffer[..count]);
        };
        let headers = String::from_utf8_lossy(&bytes[..header_end]);
        let length = headers.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap())
        }).unwrap();
        let headers = headers.into_owned();
        while bytes.len() < header_end + length {
            let count = socket.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0);
            bytes.extend_from_slice(&buffer[..count]);
        }
        let body = serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap();
        (socket, headers, body)
    }

    async fn epoch_request(listener: &tokio::net::TcpListener) -> (tokio::net::TcpStream, String, String, Value) {
        let (socket, headers, body) = read_post(listener).await;
        let header = |wanted: &str| headers.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case(wanted).then(|| value.trim().to_string())
        }).unwrap();
        (socket, header("anthropic-beta"), header("x-claude-code-session-id"), body)
    }

    #[tokio::test]
    async fn telemetry_off_announces_a_long_retry_before_sleeping() {
        const CHILD: &str = "CLAUDE_TEST_QUIET_RETRY";
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("retry-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            let output = isolated_network_test()
                .args(["--exact", "api::stream_drain_tests::telemetry_off_announces_a_long_retry_before_sleeping"])
                .current_dir(&dir).env("HOME", &dir).env("USERPROFILE", &dir)
                .env("CLAUDE_CONFIG_DIR", &dir).env("DISABLE_TELEMETRY", "1")
                .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1").env(CHILD, "1")
                .output().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            return;
        }
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let client = ApiClient::feedback_test_client(format!("http://{}", listener.local_addr().unwrap()));
        client.replace_session_id("retry-session").unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _, _) = read_post(&listener).await;
            socket.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 20\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy").await.unwrap();
        });
        let mut request = text_request(&client.model, None, "hi", 32, None, None);
        request.stream = true;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let stream = client.stream(&request, None, |_, _| Ok(()), |event| {
            if let StreamEvent::Retry { attempt, status, delay_ms, .. } = event {
                tx.send((attempt, status, delay_ms)).unwrap();
            }
        });
        tokio::select! {
            result = stream => panic!("stream ended before retry: {:?}", result.err()),
            notice = rx.recv() => assert_eq!(notice, Some((1, Some(503), 20_000))),
            () = tokio::time::sleep(Duration::from_secs(3)) => panic!("retry wait was silent"),
        }
        server.await.unwrap();
    }

    #[test]
    fn credential_refresh_with_zero_retry_budget_uses_half_the_first_delay() {
        let bounds = transport::backoff(false);
        assert!((250..313).contains(&retry_delay_within(0, None, bounds).as_millis()));
        assert!((500..625).contains(&retry_delay_within(1, None, bounds).as_millis()));
    }

    #[tokio::test]
    async fn skip_auth_defers_tier_checks_until_bedrock_refuses_twice() {
        const CHILD: &str = "CLAUDE_TEST_PROVIDER_TIER_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("provider-tier-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let output = isolated_network_test()
                .args(["--exact", "api::stream_drain_tests::skip_auth_defers_tier_checks_until_bedrock_refuses_twice"])
                .current_dir(&dir)
                .env("HOME", &dir)
                .env("USERPROFILE", &dir)
                .env("CLAUDE_CONFIG_DIR", &dir)
                .env("CLAUDE_CODE_SKIP_VERTEX_AUTH", "1")
                .env("CLAUDE_CODE_USE_BEDROCK", "1")
                .env("CLAUDE_CODE_SKIP_BEDROCK_AUTH", "1")
                .env("AWS_CONFIG_FILE", dir.join("config"))
                .env("AWS_SHARED_CREDENTIALS_FILE", dir.join("credentials"))
                .env("CLAUDE_CODE_MAX_RETRIES", "1")
                .env(CHILD, "1")
                .output().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            return;
        }

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::env::set_var("ANTHROPIC_VERTEX_BASE_URL", &base);
        std::env::set_var("ANTHROPIC_BEDROCK_BASE_URL", &base);
        let mut client = ApiClient::feedback_test_client(base.clone());
        client.model = "claude-haiku-4-5".into();
        client.replace_session_id("provider-tier").unwrap();
        client.lane = Lane::Vertex(lane::Vertex {
            region: "us-east5".into(), project: Some("test-project".into()), base_url: base.clone(), token: None,
        }, None);
        let mut posts = Vec::new();
        let recovered = std::cell::Cell::new(false);
        let serve = async {
            loop {
                let (mut socket, headers, body) = read_post(&listener).await;
                let path = headers.split_whitespace().nth(1).unwrap().to_string();
                posts.push((path, body));
                let (status, text) = if recovered.get() {
                    ("200 OK", "{}")
                } else {
                    ("403 Forbidden", r#"{"message":"User is not authorized to perform this action"}"#)
                };
                let reply = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        };
        let mut retries = 0;
        let run = async {
            client.check_vertex_defaults().await;
            client.lane = Lane::Bedrock(lane::Bedrock {
                region: "us-west-2".into(), base_url: base, auth: lane::BedrockAuth::Skip,
            }, None);
            client.check_bedrock_defaults("provider-tier").await;
            let mut request = text_request(&client.model, None, "hi", 32, None, None);
            request.stream = true;
            request.metadata = Some(json!({"user_id": "test-user"}));
            let error = client.stream(&request, None, |_, _| Ok(()), |event| {
                if matches!(event, StreamEvent::Retry { status: Some(403), .. }) {
                    retries += 1;
                }
            }).await.unwrap_err();
            assert_eq!(error.downcast_ref::<ApiStatusError>().unwrap().status, 403);

            // An ambiguous 403 isn't saved. The next success is.
            recovered.set(true);
            let model = client.lane.wire_model(&request.model);
            for _ in 0..2 {
                assert_eq!(client.probe_bedrock_default(&model, request.metadata.as_ref()).await, None);
            }
        };
        tokio::select! {
            _ = serve => unreachable!(),
            result = tokio::time::timeout(Duration::from_secs(6), run) => result.unwrap(),
        }
        let stream = "/model/us.anthropic.claude-haiku-4-5-20251001-v1:0/invoke-with-response-stream";
        let probe = "/model/us.anthropic.claude-haiku-4-5-20251001-v1:0/invoke";
        assert_eq!(posts.iter().map(|(path, _)| path.as_str()).collect::<Vec<_>>(), [
            stream, stream, probe, "/model/us.anthropic.claude-3-5-haiku-20241022-v1:0/invoke",
            stream, stream, probe,
        ]);
        assert_eq!(retries, 3);
        for (_, body) in &posts[2..4] {
            assert_eq!(body["max_tokens"], 1);
            assert_eq!(body["messages"], json!([{"role": "user", "content": "."}]));
            assert_eq!(body["metadata"], posts[0].1["metadata"]);
            assert_eq!(body["anthropic_version"], "bedrock-2023-05-31");
            assert!(body.get("tools").is_none() && body.get("stream").is_none());
        }
    }

    /// The wire bytes of multi-turn conversations (tool calls, results with
    /// escapes and images, thinking, cache breakpoints, compaction requests)
    /// are the ones the `Value` path wrote: `serde_json::to_vec`, then the
    /// gateway's `metadata.user_id` merge as a parse and rewrite.
    #[test]
    fn multi_turn_bodies_are_written_as_the_value_path_wrote_them() {
        let read_output = (1..=40).map(|line| format!("{line:>6}\tlet s = \"caf\u{e9} \u{1F600}\\n\";\r\n")).collect::<String>();
        let turns = vec![
            Message::user("Run the tools.\u{0}\u{1f}"),
            Message::assistant_blocks(vec![
                ContentBlock::Thinking { thinking: "plan \"quoted\"\n\tstep".into(), signature: Some("sig==".into()) },
                ContentBlock::RedactedThinking { data: "opaque".into() },
                ContentBlock::text("Reading."),
                ContentBlock::ToolUse { id: "toolu_1".into(), name: "Read".into(), input: json!({"file_path": "/tmp/a b/\u{2028}x.rs", "offset": 3, "limit": 2.5}) },
                ContentBlock::ToolUse { id: "toolu_2".into(), name: "Write".into(), input: json!({"file_path": "/tmp/w.rs", "content": read_output.clone()}) },
            ]),
            Message::user_blocks(vec![
                ContentBlock::tool_result("toolu_1", read_output.clone(), false),
                ContentBlock::tool_result("toolu_2", json!([{"type": "text", "text": "wrote \\ \"w.rs\""}, {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}}]), true),
                ContentBlock::text("<system-reminder>\nnote\n</system-reminder>\n"),
                ContentBlock::text("next"),
            ]),
            Message::assistant_blocks(vec![ContentBlock::ToolUse { id: "toolu_3".into(), name: "Bash".into(), input: json!({"command": "printf '%s\\n' a && echo \"$HOME\" | wc -l"}) }]),
            Message::user_blocks(vec![ContentBlock::tool_result("toolu_3", "1\n", false)]),
            Message::system("context \u{7f}"),
        ];
        let mut request = MessagesRequest {
            model: "claude-haiku-5-5".into(),
            messages: turns,
            cache_breakpoints: true,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: false,
            bare: false,
            system: vec![SystemBlock::text("x-anthropic-billing-header: cc_version=1; cch=00000;"), SystemBlock::cached("You are Claude.\n\nBe brief.")],
            tools: Some(vec![
                ToolDef { name: "Read".into(), description: "Reads \"files\".\n".into(), input_schema: json!({"type": "object", "properties": {"file_path": {"type": "string"}}, "required": ["file_path"]}), defer_loading: false },
                ToolDef { name: "mcp__x__y".into(), description: "deferred".into(), input_schema: json!({"type": "object"}), defer_loading: true },
            ]),
            metadata: Some(json!({"user_id": "{\"device_id\":\"d\",\"account_uuid\":\"\",\"session_id\":\"s\"}"})),
            scope: None,
            max_tokens: 32000,
            thinking: Some(json!({"type": "enabled", "budget_tokens": 1024})),
            context_management: None,
            context_hint: None,
            safeguards: None,
            output_config: None,
            stream: true,
            temperature: Some(1.0),
            diagnostics: None,
            prompt_id: None,
            cache_ttl_1h: true,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        };
        let mut bodies = Vec::new();
        for appended in [0, 2] {
            bodies.push(prepared_body(&request, appended).0);
        }
        request.compaction = Some("auto");
        request.messages.push(Message::user("Summarize the conversation."));
        bodies.push(prepared_body(&request, 0).0);
        request.cache_breakpoints = false;
        bodies.push(prepared_body(&request, 1).0);
        for body in &bodies {
            let old = serde_json::to_vec(body).unwrap();
            assert_eq!(wire_json::to_vec(body), old);
            for name in [None, Some("cli"), Some("sdk-cli")] {
                let swapped = attribution::serialize(body, name);
                assert_eq!(swapped, attribution::apply(old.clone(), name));
            }
        }
    }

    #[test]
    fn request_body_coalesces_user_turns_before_cache_placement() {
        let mut request = MessagesRequest {
            model: "claude-haiku-5-5".into(),
            messages: vec![Message::user("first"), Message::user("second")],
            cache_breakpoints: true,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: false,
            bare: false,
            system: Vec::new(),
            tools: None,
            metadata: None,
            scope: None,
            max_tokens: 32,
            thinking: None,
            context_management: None,
            context_hint: None,
            safeguards: None,
            output_config: None,
            stream: true,
            temperature: None,
            diagnostics: None,
            prompt_id: None,
            cache_ttl_1h: false,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        };
        let original = serde_json::to_value(&request).unwrap();
        let (body, _) = request_body(&request);
        assert_eq!(body["messages"], json!([{"role": "user", "content": [
            {"type": "text", "text": "first\n"},
            {"type": "text", "text": "second", "cache_control": {"type": "ephemeral"}}
        ]}]));
        assert_eq!(serde_json::to_value(&request).unwrap(), original);

        request.prompt_suggestion = true;
        request.messages = vec![
            Message::assistant_blocks(vec![ContentBlock::text("previous")]),
            Message::user("first"),
            Message::user("one"),
            Message::assistant_blocks(vec![ContentBlock::text("two")]),
            Message::user("three"),
            Message::system("context"),
        ];
        let (body, _) = prepared_body(&request, 3);
        assert_eq!(body["messages"], json!([
            {"role":"assistant","content":[{"type":"text","text":"previous","cache_control":{"type":"ephemeral"}}]},
            {"role":"user","content":[{"type":"text","text":"first\n"},{"type":"text","text":"one"}]},
            {"role":"assistant","content":[{"type":"text","text":"two"}]},
            {"role":"user","content":[{"type":"text","text":"three"}]},
            {"role":"system","content":"context"}
        ]));

        request.prompt_suggestion = false;
        request.cache_breakpoints = false;
        request.messages = vec![
            Message::assistant_blocks(vec![ContentBlock::ToolUse {
                id: "call".into(),
                name: "Read".into(),
                input: json!({"file_path": "/example"}),
            }]),
            Message::user_blocks(vec![ContentBlock::tool_result("call", "result", false)]),
            Message::user("after tool"),
            Message::assistant_blocks(vec![ContentBlock::text("assistant")]),
            Message::user("before empty"),
            Message::user_blocks(Vec::new()),
            Message::user("after empty"),
            Message::system("system"),
            Message::user("after system"),
        ];
        let original = serde_json::to_value(&request).unwrap();
        let (body, _) = request_body(&request);
        assert_eq!(body["messages"], json!([
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "call", "name": "Read", "input": {"file_path": "/example"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "call", "content": "result"},
                {"type": "text", "text": "after tool"}
            ]},
            {"role": "assistant", "content": [{"type": "text", "text": "assistant"}]},
            {"role": "user", "content": [
                {"type": "text", "text": "before empty\n"},
                {"type": "text", "text": "after empty"}
            ]},
            {"role": "system", "content": "system"},
            {"role": "user", "content": "after system"}
        ]));
        assert_eq!(serde_json::to_value(&request).unwrap(), original);
    }

    fn marked(messages: Value, skip_cache_write: bool) -> Vec<(usize, Value)> {
        let mut value = json!({"messages": messages});
        apply_cache_breakpoints(&mut value, skip_cache_write, 0);
        value["messages"].as_array().unwrap().iter().enumerate()
            .flat_map(|(at, message)| message["content"].as_array().cloned().unwrap_or_default().into_iter().map(move |block| (at, block)))
            .filter(|(_, block)| block.get("cache_control").is_some())
            .map(|(at, mut block)| { block.as_object_mut().unwrap().remove("cache_control"); (at, block) })
            .collect()
    }

    #[test]
    fn the_tail_marker_lands_on_any_last_block() {
        let reference = json!({"type": "tool_reference", "tool_name": "mcp__fixture__lookup"});
        let loaded = marked(json!([
            {"role": "user", "content": [{"type": "text", "text": "find the tool"}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "ToolSearch", "input": {"query": "lookup"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": [reference.clone()]}]},
        ]), false);
        assert_eq!(loaded, [(2, json!({"type": "tool_result", "tool_use_id": "toolu_1", "content": [reference]}))]);
        let image = json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}});
        let pasted = marked(json!([
            {"role": "user", "content": [{"type": "text", "text": "hello"}]},
            {"role": "assistant", "content": [{"type": "text", "text": "hi"}]},
            {"role": "user", "content": [image.clone()]},
        ]), false);
        assert_eq!(pasted, [(2, image)]);
        let blank_tail = marked(json!([{"role": "user", "content": [{"type": "text", "text": "real"}, {"type": "text", "text": "  "}]}]), false);
        assert_eq!(blank_tail, [(0, json!({"type": "text", "text": "real"}))]);
        let bare = marked(json!([{"role": "user", "content": "plain"}]), false);
        assert_eq!(bare, [(0, json!({"type": "text", "text": "plain"}))]);
    }

    #[test]
    fn the_tail_marker_steps_back_past_unmarkable_turns() {
        let thinking = marked(json!([
            {"role": "user", "content": [{"type": "text", "text": "question"}]},
            {"role": "assistant", "content": [{"type": "thinking", "thinking": "hmm", "signature": "s"}]},
        ]), false);
        assert_eq!(thinking, [(0, json!({"type": "text", "text": "question"}))]);
        let side = marked(json!([
            {"role": "user", "content": [{"type": "text", "text": "hello"}]},
            {"role": "assistant", "content": [{"type": "text", "text": "hi"}]},
            {"role": "user", "content": [{"type": "text", "text": "side question"}]},
        ]), true);
        assert_eq!(side, [(1, json!({"type": "text", "text": "hi"}))], "a read-only fork marks the conversation's tail, not its own turn");
        assert!(marked(json!([{"role": "user", "content": [{"type": "text", "text": "alone"}]}]), true).is_empty());
    }

    #[test]
    fn a_side_question_keeps_the_main_ttl_on_the_shared_prefix_only() {
        let mut request = MessagesRequest {
            model: "claude-haiku-5-5".into(),
            messages: vec![Message::user("hello"), Message::assistant_blocks(vec![ContentBlock::text("hi")]), Message::user("side question")],
            cache_breakpoints: true,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: false,
            bare: false,
            system: Vec::new(),
            tools: None,
            metadata: None,
            scope: None,
            max_tokens: 32,
            thinking: None,
            context_management: None,
            context_hint: None,
            safeguards: None,
            output_config: None,
            stream: true,
            temperature: None,
            diagnostics: None,
            prompt_id: None,
            cache_ttl_1h: true,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        };
        assert!(request.ttl_1h());
        request.skip_cache_write = true;
        let (body, _) = request_body(&request);
        assert_eq!(body["messages"][1]["content"][0]["cache_control"]["ttl"], "1h");
        assert!(body["messages"][2]["content"][0].get("cache_control").is_none());
        request.prompt_suggestion = true;
        assert!(!request.ttl_1h());
        let (body, _) = request_body(&request);
        assert!(!body.to_string().contains("\"ttl\""), "{body}");
        assert_eq!(body["messages"][1]["content"][0]["cache_control"], json!({"type": "ephemeral"}));
        assert!(!request_betas(&request).iter().any(|beta| beta == EXTENDED_CACHE_TTL));
    }

    #[tokio::test]
    async fn unclaimed_400_drops_display_then_safeguards_before_tool_search_fallback() {
        const CHILD: &str = "CLAUDE_TEST_SAFEGUARDS_PROBE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let config = std::env::temp_dir().join(format!("safeguards-probe-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&config).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "api::stream_drain_tests::unclaimed_400_drops_display_then_safeguards_before_tool_search_fallback"])
                .env(CHILD, "1")
                .env("CLAUDE_CONFIG_DIR", &config)
                .env_remove("_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL")
                .env_remove("ANTHROPIC_UNIX_SOCKET")
                .env_remove("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS")
                .env_remove("CLAUDE_CODE_USE_GATEWAY")
                .env_remove("CLAUDE_CODE_USE_BEDROCK")
                .env_remove("CLAUDE_CODE_USE_FOUNDRY")
                .env_remove("CLAUDE_CODE_USE_ANTHROPIC_AWS")
                .env_remove("CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD")
                .env_remove("CLAUDE_CODE_USE_MANTLE")
                .env_remove("CLAUDE_CODE_USE_VERTEX")
                .output()
                .unwrap();
            std::fs::remove_dir_all(&config).unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut bodies = Vec::new();
            let mut beta_headers = Vec::new();
            let mut session_headers = Vec::new();
            for index in 0..13 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut buffer = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let count = socket.read(&mut buffer).await.unwrap();
                    assert_ne!(count, 0);
                    bytes.extend_from_slice(&buffer[..count]);
                };
                let headers = String::from_utf8_lossy(&bytes[..header_end]);
                let length = headers.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap())
                }).unwrap();
                beta_headers.push(headers.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("anthropic-beta").then(|| value.trim().to_string())
                }).unwrap());
                session_headers.push(headers.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("x-claude-code-session-id").then(|| value.trim().to_string())
                }).unwrap());
                while bytes.len() < header_end + length {
                    let count = socket.read(&mut buffer).await.unwrap();
                    assert_ne!(count, 0);
                    bytes.extend_from_slice(&buffer[..count]);
                }
                bodies.push(serde_json::from_slice::<Value>(&bytes[header_end..header_end + length]).unwrap());
                let response = if index == 12 {
                    let events = full_stream("ok");
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{events}", events.len())
                } else {
                    let error = r#"{"error":{"message":"owned nonretryable control error 982417","type":"invalid_request_error"},"type":"error"}"#;
                    format!("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{error}", error.len())
                };
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            (bodies, beta_headers, session_headers)
        });
        let client = ApiClient {
            http: reqwest::Client::new(),
            base_url: format!("http://{address}"),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        };
        client.replace_session_id("old-session").unwrap();
        let request = MessagesRequest {
            model: "claude-haiku-5-5".into(),
            messages: vec![Message::user("hello cch=00000;")],
            cache_breakpoints: false,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: true,
            bare: false,
            system: Vec::new(),
            tools: Some(vec![ToolDef {
                name: "ToolSearch".into(),
                description: "Find a tool".into(),
                input_schema: json!({"type": "object"}),
                defer_loading: false,
            }]),
            metadata: Some(json!({"user_id": json!({"session_id": "old-session"}).to_string()})),
            scope: Some(client.request_scope().unwrap()),
            max_tokens: 32,
            thinking: Some(json!({"type": "adaptive", "display": "updates"})),
            context_management: None,
            context_hint: None,
            safeguards: Some(json!([{"type": "dangerous_tool_use", "classifier_context": "original"}])),
            output_config: None,
            stream: true,
            temperature: None,
            diagnostics: None,
            prompt_id: None,
            cache_ttl_1h: false,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        };
        let original = serde_json::to_value(&request).unwrap();
        assert!(original.get("session_id").is_none());
        assert!(original.get("scope").is_none());
        let mut resends = 0;
        let mut retries = 0;
        let mut attempts = Vec::new();
        let result = tokio::time::timeout(Duration::from_secs(5), client.stream(&request, None, |body, betas| {
            attempts.push((serde_json::from_slice::<Value>(body)?, betas.to_vec()));
            Ok(())
        }, |event| {
            match event {
                StreamEvent::Resend => {
                    resends += 1;
                    if resends == 1 {
                        client.replace_session_id("new-session").unwrap();
                    }
                }
                StreamEvent::Retry { .. } => retries += 1,
                _ => {}
            }
        })).await.unwrap();
        assert!(result.unwrap_err().downcast_ref::<ToolSearchRefused>().is_some());
        assert_eq!((resends, retries), (3, 0));
        assert_eq!(serde_json::to_value(&request).unwrap(), original);
        let mut fallback = request.clone();
        fallback.tools = None;
        let mut fallback_resends = 0;
        let fallback_result = tokio::time::timeout(Duration::from_secs(5), client.stream(&fallback, None, |body, betas| {
            attempts.push((serde_json::from_slice::<Value>(body)?, betas.to_vec()));
            Ok(())
        }, |event| {
            if matches!(event, StreamEvent::Resend) {
                fallback_resends += 1;
            }
        })).await.unwrap();
        let error = fallback_result.unwrap_err();
        assert!(error.downcast_ref::<ApiStatusError>().is_some());
        assert_eq!(fallback_resends, 3);
        let mut ordinary_client = client.clone();
        ordinary_client.recovery = Default::default();
        ordinary_client.replace_session_id("old-session").unwrap();
        let mut ordinary = fallback.clone();
        ordinary.safeguards = None;
        ordinary.scope = Some(ordinary_client.request_scope().unwrap());
        let ordinary_original = serde_json::to_value(&ordinary).unwrap();
        let mut ordinary_resends = 0;
        let ordinary_result = tokio::time::timeout(Duration::from_secs(5), ordinary_client.stream(&ordinary, None, |body, betas| {
            attempts.push((serde_json::from_slice::<Value>(body)?, betas.to_vec()));
            Ok(())
        }, |event| {
            if matches!(event, StreamEvent::Resend) {
                ordinary_resends += 1;
            }
        })).await.unwrap();
        assert!(ordinary_result.unwrap_err().downcast_ref::<ApiStatusError>().is_some());
        // Each resend without the beta and the field was refused too, so
        // nothing latched: a new conversation asks again.
        assert_eq!(ordinary_resends, 3);
        assert_eq!(serde_json::to_value(&ordinary).unwrap(), ordinary_original);
        let mut new_request = request.clone();
        new_request.scope = Some(client.request_scope().unwrap());
        new_request.metadata = Some(json!({"user_id": json!({"session_id": "new-session"}).to_string()}));
        client.stream(&new_request, None, |body, betas| {
            attempts.push((serde_json::from_slice::<Value>(body)?, betas.to_vec()));
            Ok(())
        }, |_| {}).await.unwrap();
        // No resend without the beta was answered, so no 400 latched; the
        // classified reply that came back without safeguard_results did.
        assert!(third_party_classifier_refused());
        let (bodies, beta_headers, session_headers) = tokio::time::timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
        assert_eq!(attempts.iter().map(|(body, _)| body).collect::<Vec<_>>(), bodies.iter().collect::<Vec<_>>());
        assert_eq!(attempts.iter().map(|(_, betas)| betas.join(",")).collect::<Vec<_>>(), beta_headers);
        assert!(session_headers[..12].iter().all(|id| id == "old-session"));
        assert_eq!(session_headers[12], "new-session");
        for (index, body) in bodies.iter().enumerate() {
            let metadata: Value = serde_json::from_str(body["metadata"]["user_id"].as_str().unwrap()).unwrap();
            assert_eq!(metadata["session_id"], session_headers[index]);
        }
        let has_beta = |index: usize, beta: &str| attempts[index].1.iter().any(|value| value == beta);
        for start in [0, 4, 8] {
            assert!(has_beta(start, repair::THINKING_TOKEN_COUNT));
            assert!(!has_beta(start + 1, repair::THINKING_TOKEN_COUNT));
            assert!(!has_beta(start, "redact-thinking-2026-02-12"));
            assert!(!has_beta(start + 1, "redact-thinking-2026-02-12"));
            assert!(has_beta(start + 2, "redact-thinking-2026-02-12"));
            assert!(has_beta(start + 3, "redact-thinking-2026-02-12"));
            assert!(has_beta(start, "dangerous-tool-use-2026-09-03"));
            assert!(has_beta(start + 1, "dangerous-tool-use-2026-09-03"));
            assert!(has_beta(start + 2, "dangerous-tool-use-2026-09-03"));
            assert!(!has_beta(start + 3, "dangerous-tool-use-2026-09-03"));
        }
        assert!(has_beta(12, "dangerous-tool-use-2026-09-03"));
        assert_ne!(bodies[0]["messages"][0]["content"], "hello cch=00000;");
        let mut normalized = bodies.clone();
        for body in &mut normalized {
            body["messages"][0]["content"] = json!("hello cch=00000;");
        }
        let mut expected = normalized[0].clone();
        assert_eq!(expected["thinking"]["display"], "updates");
        assert_eq!(expected["safeguards"], original["safeguards"]);
        assert_eq!(expected["tools"].as_array().unwrap().len(), 1);
        assert_eq!(normalized[1], expected);
        expected["thinking"].as_object_mut().unwrap().remove("display");
        assert_eq!(normalized[2], expected);
        expected.as_object_mut().unwrap().remove("safeguards");
        assert_eq!(normalized[3], expected);
        let mut expected_fallback = normalized[4].clone();
        assert_eq!(expected_fallback["thinking"]["display"], "updates");
        assert_eq!(expected_fallback["safeguards"], original["safeguards"]);
        assert!(expected_fallback.get("tools").is_none());
        assert_eq!(normalized[5], expected_fallback);
        expected_fallback["thinking"].as_object_mut().unwrap().remove("display");
        assert_eq!(normalized[6], expected_fallback);
        expected_fallback.as_object_mut().unwrap().remove("safeguards");
        assert_eq!(normalized[7], expected_fallback);
        assert_eq!(normalized[8], normalized[9]);
        assert_eq!(normalized[10], normalized[11]);

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut blocked_client = client.clone();
        blocked_client.base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut called = false;
        let error = blocked_client.stream(&request, None, |_, _| {
            called = true;
            Err(anyhow!("journal write failed"))
        }, |_| {}).await.unwrap_err();
        assert!(called);
        assert_eq!(error.to_string(), "journal write failed");
        assert!(tokio::time::timeout(Duration::from_millis(100), listener.accept()).await.is_err());

        let mut next_request = request.clone();
        next_request.safeguards = None;
        next_request.scope = Some(blocked_client.request_scope().unwrap());
        next_request.metadata = Some(json!({"user_id": json!({"session_id": "new-session"}).to_string()}));
        let mut fresh_client = blocked_client.clone();
        fresh_client.recovery = Default::default();
        fresh_client.replace_session_id("new-session").unwrap();
        let mut fresh_request = next_request.clone();
        fresh_request.scope = Some(fresh_client.request_scope().unwrap());
        let mut ordinary_betas = Vec::new();
        assert!(fresh_client.stream(&fresh_request, None, |_, betas| {
            ordinary_betas = betas.to_vec();
            Err(anyhow!("stop ordinary query"))
        }, |_| {}).await.is_err());
        assert!(!ordinary_betas.iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));
        let mut next_betas = Vec::new();
        assert!(blocked_client.stream(&next_request, None, |_, betas| {
            next_betas = betas.to_vec();
            Err(anyhow!("stop next query"))
        }, |_| {}).await.is_err());
        assert!(next_betas.iter().any(|beta| beta == "thinking-display-updates-2026-08-18"));
        assert!(!next_betas.iter().any(|beta| beta == "redact-thinking-2026-02-12"));
        // The conversation that already sent the beta keeps the header.
        assert!(next_betas.iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));
        assert!(next_betas.iter().any(|beta| beta == "afk-mode-2026-01-31"));

        let captured_child_scope = blocked_client.request_scope().unwrap();
        let mut child = blocked_client.clone();
        blocked_client.replace_session_id("later-session").unwrap();
        child.set_agent_id("child".into(), &captured_child_scope, false).unwrap();
        assert_eq!(child.current_session_id().unwrap(), "new-session");
        assert_eq!(blocked_client.current_session_id().unwrap(), "later-session");
        assert!(!child.request_betas(&next_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"),
            "a subagent started under the latch never asks");
        assert!(blocked_client.request_betas(&next_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));
        blocked_client.note_tool_search_refused();
        blocked_client.reset_classifier_beta();
        assert!(!blocked_client.request_betas(&next_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"),
            "a new conversation does not lift the gateway latch");
        // From here on, as in a restarted process, only each conversation's
        // own refusal is in play.
        release_third_party_classifier();
        assert!(child.request_betas(&next_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));
        blocked_client.reset_classifier_beta();
        assert!(blocked_client.request_betas(&next_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));
        assert!(blocked_client.tool_search_refused());

        let mut race_client = blocked_client.clone();
        race_client.recovery = Default::default();
        race_client.replace_session_id("race-session").unwrap();
        let mut race_request = next_request.clone();
        race_request.thinking = None;
        race_request.tools = None;
        race_request.scope = Some(race_client.request_scope().unwrap());
        race_request.metadata = Some(json!({"user_id": json!({"session_id": "race-session"}).to_string()}));
        let race_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        race_client.base_url = format!("http://{}", race_listener.local_addr().unwrap());
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
        let race_server = tokio::spawn(async move {
            let (mut socket, beta, _, _) = epoch_request(&race_listener).await;
            ready_tx.send(beta).unwrap();
            continue_rx.await.unwrap();
            socket.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
        });
        let mut old_betas = Vec::new();
        let old = race_client.stream(&race_request, None, |_, betas| {
            old_betas.push(betas.join(","));
            if old_betas.len() == 2 { Err(anyhow!("stop stale resend")) } else { Ok(()) }
        }, |_| {});
        let reset = async {
            let beta = ready_rx.await.unwrap();
            race_client.reset_classifier_beta();
            continue_tx.send(()).unwrap();
            beta
        };
        let (old_result, sent_beta) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(old, reset)
        }).await.unwrap();
        assert_eq!(old_result.unwrap_err().to_string(), "stop stale resend");
        assert_eq!(sent_beta, old_betas[0]);
        assert!(old_betas[0].contains("dangerous-tool-use-2026-09-03"));
        assert!(!old_betas[1].contains("dangerous-tool-use-2026-09-03"));
        race_server.await.unwrap();
        assert!(!third_party_classifier_refused());
        assert!(race_client.request_betas(&race_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));

        let old_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        race_client.base_url = format!("http://{}", old_listener.local_addr().unwrap());
        race_request.tools = request.tools.clone();
        race_request.scope = Some(race_client.request_scope().unwrap());
        let (old_ready_tx, old_ready_rx) = tokio::sync::oneshot::channel();
        let (old_continue_tx, old_continue_rx) = tokio::sync::oneshot::channel();
        let old_server = tokio::spawn(async move {
            let (mut first, first_beta, _, _) = epoch_request(&old_listener).await;
            first.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
            let (mut second, second_beta, _, _) = epoch_request(&old_listener).await;
            old_ready_tx.send((first_beta, second_beta)).unwrap();
            old_continue_rx.await.unwrap();
            second.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
        });
        let mut old_betas = Vec::new();
        let old = race_client.stream(&race_request, None, |_, betas| {
            old_betas.push(betas.join(","));
            Ok(())
        }, |_| {});
        let new_conversation = async {
            let headers = old_ready_rx.await.unwrap();
            release_third_party_classifier();
            race_client.reset_classifier_beta();
            let new_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let mut new_client = race_client.clone();
            new_client.base_url = format!("http://{}", new_listener.local_addr().unwrap());
            let new_server = tokio::spawn(async move {
                let (mut socket, beta, _, _) = epoch_request(&new_listener).await;
                socket.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
                beta
            });
            let mut new_request = race_request.clone();
            new_request.tools = None;
            new_request.scope = Some(new_client.request_scope().unwrap());
            let mut new_betas = Vec::new();
            let result = new_client.stream(&new_request, None, |_, betas| {
                new_betas.push(betas.join(","));
                if new_betas.len() == 2 { Err(anyhow!("stop new resend")) } else { Ok(()) }
            }, |_| {}).await;
            assert_eq!(result.unwrap_err().to_string(), "stop new resend");
            assert_eq!(new_server.await.unwrap(), new_betas[0]);
            assert!(new_betas[0].contains("dangerous-tool-use-2026-09-03"));
            assert!(!new_betas[1].contains("dangerous-tool-use-2026-09-03"));
            old_continue_tx.send(()).unwrap();
            headers
        };
        let (old_result, old_headers) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(old, new_conversation)
        }).await.unwrap();
        assert!(old_result.unwrap_err().downcast_ref::<ToolSearchRefused>().is_some());
        assert_eq!((old_betas[0].clone(), old_betas[1].clone()), old_headers);
        old_server.await.unwrap();
        // Neither resend was answered: nothing is settled, so the beta stays.
        assert!(!third_party_classifier_refused());
        assert!(race_client.request_betas(&race_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));

        release_third_party_classifier();
        race_client.reset_classifier_beta();
        race_request.scope = Some(race_client.request_scope().unwrap());
        let old_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        race_client.base_url = format!("http://{}", old_listener.local_addr().unwrap());
        race_request.tools = None;
        let (old_ready_tx, old_ready_rx) = tokio::sync::oneshot::channel();
        let (old_continue_tx, old_continue_rx) = tokio::sync::oneshot::channel();
        let old_server = tokio::spawn(async move {
            let (mut socket, beta, _, _) = epoch_request(&old_listener).await;
            old_ready_tx.send(beta).unwrap();
            old_continue_rx.await.unwrap();
            socket.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
        });
        let mut old_betas = Vec::new();
        let old = race_client.stream(&race_request, None, |body, betas| {
            old_betas.push((serde_json::from_slice::<Value>(body)?, betas.join(",")));
            if old_betas.len() == 2 { Err(anyhow!("stop old fallback")) } else { Ok(()) }
        }, |_| {});
        let new_conversation = async {
            let header = old_ready_rx.await.unwrap();
            race_client.reset_classifier_beta();
            let new_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let mut new_client = race_client.clone();
            new_client.base_url = format!("http://{}", new_listener.local_addr().unwrap());
            let new_server = tokio::spawn(async move {
                let (mut socket, beta, _, _) = epoch_request(&new_listener).await;
                socket.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
                beta
            });
            let mut new_request = race_request.clone();
            new_request.scope = Some(new_client.request_scope().unwrap());
            let mut new_betas = Vec::new();
            let result = new_client.stream(&new_request, None, |_, betas| {
                new_betas.push(betas.join(","));
                if new_betas.len() == 2 { Err(anyhow!("stop new fallback")) } else { Ok(()) }
            }, |_| {}).await;
            assert_eq!(result.unwrap_err().to_string(), "stop new fallback");
            assert_eq!(new_server.await.unwrap(), new_betas[0]);
            assert!(!new_betas[1].contains("dangerous-tool-use-2026-09-03"));
            old_continue_tx.send(()).unwrap();
            header
        };
        let (old_result, old_header) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(old, new_conversation)
        }).await.unwrap();
        assert_eq!(old_result.unwrap_err().to_string(), "stop old fallback");
        assert_eq!(old_betas[0].1, old_header);
        assert!(old_betas[1].1.contains("dangerous-tool-use-2026-09-03"));
        assert_eq!(old_betas[1].0["stream"], false);
        old_server.await.unwrap();
        assert!(race_client.request_betas(&race_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));

        let mut unpolled_client = blocked_client.clone();
        unpolled_client.recovery = Default::default();
        unpolled_client.replace_session_id("same-session").unwrap();
        let mut unpolled_request = race_request.clone();
        unpolled_request.scope = Some(unpolled_client.request_scope().unwrap());
        unpolled_client.recovery.lock().unwrap().dangerous_tool_use_refused = true;
        assert!(!unpolled_client.request_betas_for_scope(&unpolled_request)
            .iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));
        let refreshed = unpolled_client.refresh_scope(unpolled_request.scope.as_ref().unwrap()).unwrap();
        assert!(refreshed.dangerous_tool_use_refused);
        unpolled_request.metadata = Some(json!({"user_id": json!({"session_id": "same-session"}).to_string()}));
        let unpolled_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        unpolled_client.base_url = format!("http://{}", unpolled_listener.local_addr().unwrap());
        let unpolled_server = tokio::spawn(async move {
            let (mut socket, beta, session, body) = epoch_request(&unpolled_listener).await;
            socket.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
            (beta, session, body)
        });
        let mut unpolled_attempts = Vec::new();
        let unpolled = unpolled_client.stream(&unpolled_request, None, |body, betas| {
            unpolled_attempts.push((serde_json::from_slice::<Value>(body)?, betas.join(",")));
            if unpolled_attempts.len() == 2 { Err(anyhow!("stop unpolled resend")) } else { Ok(()) }
        }, |_| {});
        release_third_party_classifier();
        {
            let mut guard = unpolled_client.session_identity_guard().unwrap();
            let old_scope = unpolled_request.scope.as_ref().unwrap();
            assert!(guard.matches_scope(old_scope));
            guard.advance_classifier_epoch_preserving_beta();
            let failed_compaction_scope = guard.refresh_scope(old_scope).unwrap();
            assert!(failed_compaction_scope.dangerous_tool_use_refused);
            assert!(!guard.matches_scope(old_scope));
            assert!(guard.matches_scope(&failed_compaction_scope));
            guard.reset_classifier_beta();
            let compacted_scope = guard.refresh_scope(&failed_compaction_scope).unwrap();
            assert!(!compacted_scope.dangerous_tool_use_refused);
            assert!(guard.matches_scope(&compacted_scope));
        }
        assert!(unpolled_client.refresh_scope(unpolled_request.scope.as_ref().unwrap()).is_err());
        let error = tokio::time::timeout(Duration::from_secs(5), unpolled).await.unwrap().unwrap_err();
        assert_eq!(error.to_string(), "stop unpolled resend");
        let (sent_beta, sent_session, sent_body) = unpolled_server.await.unwrap();
        assert_eq!(sent_beta, unpolled_attempts[0].1);
        assert!(sent_beta.contains("dangerous-tool-use-2026-09-03"));
        assert_eq!(sent_session, "same-session");
        assert_eq!(sent_body, unpolled_attempts[0].0);
        let metadata: Value = serde_json::from_str(sent_body["metadata"]["user_id"].as_str().unwrap()).unwrap();
        assert_eq!(metadata["session_id"], sent_session);
        assert!(!unpolled_attempts[1].1.contains("dangerous-tool-use-2026-09-03"));
        assert!(unpolled_client.request_betas(&unpolled_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));

        let abort = std::sync::atomic::AtomicBool::new(true);
        let mut prepared = false;
        assert!(blocked_client.stream(&request, None, |_, _| {
            crate::agent::prepare_unless_aborted(&abort, || {
                prepared = true;
                Ok(())
            })
        }, |_| {}).await.is_err());
        assert!(!prepared);
        assert!(tokio::time::timeout(Duration::from_millis(100), listener.accept()).await.is_err());

        blocked_client.credential = Credential::shared(None);
        let mut called = false;
        assert!(blocked_client.stream(&request, None, |_, _| {
            called = true;
            Ok(())
        }, |_| {}).await.is_err());
        assert!(!called);

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut fallback_client = client.clone();
        fallback_client.base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    break pos + 4;
                }
                let count = socket.read(&mut buffer).await.unwrap();
                assert_ne!(count, 0);
                bytes.extend_from_slice(&buffer[..count]);
            };
            let headers = String::from_utf8_lossy(&bytes[..header_end]);
            let length = headers.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap())
            }).unwrap();
            while bytes.len() < header_end + length {
                let count = socket.read(&mut buffer).await.unwrap();
                assert_ne!(count, 0);
                bytes.extend_from_slice(&buffer[..count]);
            }
            socket.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
            listener
        });
        let mut attempts = Vec::new();
        let error = fallback_client.stream(&request, None, |body, betas| {
            attempts.push((serde_json::from_slice::<Value>(body)?, betas.to_vec()));
            if attempts.len() == 2 { Err(anyhow!("stop fallback")) } else { Ok(()) }
        }, |_| {}).await.unwrap_err();
        assert_eq!(error.to_string(), "stop fallback");
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0].0["stream"], true);
        assert_eq!(attempts[1].0["stream"], false);
        assert_eq!(attempts[0].1, attempts[1].1);
        let listener = server.await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(100), listener.accept()).await.is_err());

        // A completed classified stream without safeguard_results latches the
        // gateway refusal until restart; a new conversation does not lift it.
        release_third_party_classifier();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut dropped_client = client.clone();
        dropped_client.recovery = Default::default();
        dropped_client.replace_session_id("dropped-session").unwrap();
        dropped_client.base_url = format!("http://{}", listener.local_addr().unwrap());
        let mut dropped_request = request.clone();
        dropped_request.scope = Some(dropped_client.request_scope().unwrap());
        dropped_request.metadata = Some(json!({"user_id": json!({"session_id": "dropped-session"}).to_string()}));
        let server = tokio::spawn(async move {
            let (mut socket, beta, _, _) = epoch_request(&listener).await;
            let events = full_stream("ok");
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{events}", events.len());
            socket.write_all(response.as_bytes()).await.unwrap();
            beta
        });
        tokio::time::timeout(Duration::from_secs(5), dropped_client.stream(&dropped_request, None, |_, _| Ok(()), |_| {})).await.unwrap().unwrap();
        assert!(server.await.unwrap().contains("dangerous-tool-use-2026-09-03"));
        assert!(third_party_classifier_refused());
        // The conversation that sent the beta keeps the header; only the
        // safeguards field stops.
        assert!(dropped_client.request_betas(&dropped_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));
        dropped_client.reset_classifier_beta();
        assert!(!dropped_client.request_betas(&dropped_request).iter().any(|beta| beta == "dangerous-tool-use-2026-09-03"));
    }

    /// The classifier latch is process-wide: each latch test runs alone in a
    /// child process. True in the child, where the test goes on.
    fn latch_child(test: &str) -> bool {
        const CHILD: &str = "CLAUDE_TEST_CLASSIFIER_LATCH_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return true;
        }
        let config = std::env::temp_dir().join(format!("classifier-latch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&config).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("api::stream_drain_tests::{test}")])
            .env(CHILD, "1")
            .env("CLAUDE_CONFIG_DIR", &config)
            .env_remove("_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL")
            .env_remove("ANTHROPIC_UNIX_SOCKET")
            .env_remove("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS")
            .env_remove("CLAUDE_CODE_USE_GATEWAY")
            .env_remove("CLAUDE_CODE_USE_BEDROCK")
            .env_remove("CLAUDE_CODE_USE_FOUNDRY")
            .env_remove("CLAUDE_CODE_USE_ANTHROPIC_AWS")
            .env_remove("CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD")
            .env_remove("CLAUDE_CODE_USE_MANTLE")
            .env_remove("CLAUDE_CODE_USE_VERTEX")
            .output()
            .unwrap();
        std::fs::remove_dir_all(&config).unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}{}", String::from_utf8_lossy(&output.stderr));
        false
    }

    const UNEXPLAINED_400: &str = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

    /// A completed reply that carries its classification result, so a request
    /// that asked is answered without the no-result latch.
    fn latch_ok() -> String {
        let frame = |event: &str, data: Value| format!("event: {event}\ndata: {data}\n\n");
        let events = [
            frame("message_start", json!({"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": "m", "content": [], "usage": {"input_tokens": 1, "output_tokens": 1}}})),
            frame("content_block_start", json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})),
            frame("content_block_delta", json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}})),
            frame("content_block_stop", json!({"type": "content_block_stop", "index": 0})),
            frame("message_delta", json!({"type": "message_delta", "delta": {"stop_reason": "end_turn", "safeguard_results": [{"type": "dangerous_tool_use", "status": {"type": "complete"}}]}, "usage": {"output_tokens": 1}})),
            frame("message_stop", json!({"type": "message_stop"})),
        ]
        .concat();
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{events}", events.len())
    }

    /// A conversation of its own on a local gateway.
    fn latch_conversation(address: std::net::SocketAddr, session: &str) -> ApiClient {
        let client = ApiClient::feedback_test_client(format!("http://{address}"));
        client.replace_session_id(session).unwrap();
        client
    }

    /// An auto-mode request that asks the server classifier.
    fn asking_request(client: &ApiClient) -> MessagesRequest {
        let session = client.current_session_id().unwrap();
        MessagesRequest {
            model: "claude-haiku-5-5".into(),
            messages: vec![Message::user("hello")],
            cache_breakpoints: false,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: true,
            bare: false,
            system: Vec::new(),
            tools: None,
            metadata: Some(json!({"user_id": json!({"session_id": session}).to_string()})),
            scope: Some(client.request_scope().unwrap()),
            max_tokens: 32,
            thinking: None,
            context_management: None,
            context_hint: None,
            safeguards: Some(json!([{"type": "dangerous_tool_use", "classifier_context": "context"}])),
            output_config: None,
            stream: true,
            temperature: None,
            diagnostics: None,
            prompt_id: None,
            cache_ttl_1h: false,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        }
    }

    /// Sends `request` and answers each attempt in turn; what went on the
    /// wire, as (anthropic-beta, body) per attempt.
    async fn on_the_wire(listener: &tokio::net::TcpListener, client: &ApiClient, request: &MessagesRequest, replies: &[&str]) -> Vec<(String, Value)> {
        let serve = async {
            let mut seen = Vec::new();
            for reply in replies {
                let (mut socket, beta, _, body) = epoch_request(listener).await;
                socket.write_all(reply.as_bytes()).await.unwrap();
                seen.push((beta, body));
            }
            seen
        };
        let (seen, sent) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(serve, client.stream(request, None, |_, _| Ok(()), |_| {}))
        }).await.unwrap();
        sent.unwrap();
        seen
    }

    fn asks(seen: &(String, Value)) -> (bool, bool) {
        (seen.0.split(',').any(|beta| beta == DANGEROUS_TOOL_USE), seen.1.get("safeguards").is_some())
    }

    /// The gateway answers the classifier beta with an unexplained 400; the
    /// request goes again without the beta and the field, and the gateway
    /// latch holds from then on.
    async fn latch_by_unexplained_400(listener: &tokio::net::TcpListener, client: &ApiClient) {
        assert!(!third_party_classifier_refused());
        let seen = on_the_wire(listener, client, &asking_request(client), &[UNEXPLAINED_400, &latch_ok()]).await;
        assert_eq!(seen.iter().map(asks).collect::<Vec<_>>(), [(true, true), (false, false)]);
        assert!(third_party_classifier_refused());
    }

    #[tokio::test]
    async fn a_latched_gateway_keeps_the_main_conversation_off_the_classifier_beta() {
        if !latch_child("a_latched_gateway_keeps_the_main_conversation_off_the_classifier_beta") {
            return;
        }
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let main = latch_conversation(listener.local_addr().unwrap(), "main-session");
        latch_by_unexplained_400(&listener, &main).await;
        let next = on_the_wire(&listener, &main, &asking_request(&main), &[&latch_ok()]).await;
        assert_eq!(asks(&next[0]), (false, false));
        // `/clear` starts a new conversation, which never asks under the latch.
        main.reset_classifier_beta();
        let cleared = on_the_wire(&listener, &main, &asking_request(&main), &[&latch_ok()]).await;
        assert_eq!(asks(&cleared[0]), (false, false));
        // Nor does a conversation the process starts afresh.
        let fresh = latch_conversation(listener.local_addr().unwrap(), "fresh-session");
        let started = on_the_wire(&listener, &fresh, &asking_request(&fresh), &[&latch_ok()]).await;
        assert_eq!(asks(&started[0]), (false, false));
    }

    #[tokio::test]
    async fn a_latched_gateway_keeps_new_subagents_off_the_classifier_beta() {
        if !latch_child("a_latched_gateway_keeps_new_subagents_off_the_classifier_beta") {
            return;
        }
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let parent = latch_conversation(address, "parent-session");
        let asked = on_the_wire(&listener, &parent, &asking_request(&parent), &[&latch_ok()]).await;
        assert_eq!(asks(&asked[0]), (true, true));
        let other = latch_conversation(address, "other-session");
        latch_by_unexplained_400(&listener, &other).await;
        // The parent already carries the beta: it keeps the header, and the
        // latch stops the field.
        let kept = on_the_wire(&listener, &parent, &asking_request(&parent), &[&latch_ok()]).await;
        assert_eq!(asks(&kept[0]), (true, false));
        let scope = parent.request_scope().unwrap();
        let mut agent = parent.clone();
        agent.set_agent_id("agent-1".into(), &scope, false).unwrap();
        let fresh = on_the_wire(&listener, &agent, &asking_request(&agent), &[&latch_ok()]).await;
        assert_eq!(asks(&fresh[0]), (false, false));
        // A fork starts from a copy of its parent's set.
        let mut fork = parent.clone();
        fork.set_agent_id("fork-1".into(), &scope, true).unwrap();
        let forked = on_the_wire(&listener, &fork, &asking_request(&fork), &[&latch_ok()]).await;
        assert_eq!(asks(&forked[0]), (true, false));
        let mut refused_fork = other.clone();
        refused_fork.set_agent_id("fork-2".into(), &other.request_scope().unwrap(), true).unwrap();
        let refused = on_the_wire(&listener, &refused_fork, &asking_request(&refused_fork), &[&latch_ok()]).await;
        assert_eq!(asks(&refused[0]), (false, false));
    }

    #[tokio::test]
    async fn a_latched_gateway_keeps_side_queries_off_the_classifier_beta() {
        if !latch_child("a_latched_gateway_keeps_side_queries_off_the_classifier_beta") {
            return;
        }
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let carrying = latch_conversation(address, "carrying-session");
        let asked = on_the_wire(&listener, &carrying, &asking_request(&carrying), &[&latch_ok()]).await;
        assert_eq!(asks(&asked[0]), (true, true));
        assert!(title_names_the_beta(&listener, &carrying).await);
        let refused = latch_conversation(address, "refused-session");
        latch_by_unexplained_400(&listener, &refused).await;
        assert!(title_names_the_beta(&listener, &carrying).await, "a copy of a set that carries the beta still names it");
        assert!(!title_names_the_beta(&listener, &refused).await);
        assert!(!title_names_the_beta(&listener, &latch_conversation(address, "never-session")).await);
    }

    /// Whether the conversation's title query names the classifier beta.
    async fn title_names_the_beta(listener: &tokio::net::TcpListener, client: &ApiClient) -> bool {
        let scope = client.request_scope().unwrap();
        let serve = async {
            let (mut socket, beta, _, _) = epoch_request(listener).await;
            socket.write_all(latch_ok().as_bytes()).await.unwrap();
            beta
        };
        let (_, beta) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(crate::session_title::generate(client, &scope, "Fix the login bug in the auth service", true, None), serve)
        }).await.unwrap();
        beta.split(',').any(|beta| beta == DANGEROUS_TOOL_USE)
    }

    #[tokio::test]
    async fn a_latched_gateway_keeps_compaction_off_the_classifier_beta() {
        if !latch_child("a_latched_gateway_keeps_compaction_off_the_classifier_beta") {
            return;
        }
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let compaction = |client: &ApiClient| MessagesRequest { compaction: Some("manual"), ..asking_request(client) };
        // A compaction asks on a copy of its conversation's set: the
        // conversation itself has still not asked.
        let compacted = latch_conversation(address, "compacted-session");
        let first = on_the_wire(&listener, &compacted, &compaction(&compacted), &[&latch_ok()]).await;
        assert_eq!(asks(&first[0]), (true, true));
        let carrying = latch_conversation(address, "carrying-session");
        let asked = on_the_wire(&listener, &carrying, &asking_request(&carrying), &[&latch_ok()]).await;
        assert_eq!(asks(&asked[0]), (true, true));
        let refused = latch_conversation(address, "refused-session");
        latch_by_unexplained_400(&listener, &refused).await;
        let after = on_the_wire(&listener, &compacted, &compaction(&compacted), &[&latch_ok()]).await;
        assert_eq!(asks(&after[0]), (false, false));
        let main = on_the_wire(&listener, &compacted, &asking_request(&compacted), &[&latch_ok()]).await;
        assert_eq!(asks(&main[0]), (false, false));
        let kept = on_the_wire(&listener, &carrying, &compaction(&carrying), &[&latch_ok()]).await;
        assert_eq!(asks(&kept[0]), (true, false));
        let refused_compaction = on_the_wire(&listener, &refused, &compaction(&refused), &[&latch_ok()]).await;
        assert_eq!(asks(&refused_compaction[0]), (false, false));
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn sse_lines_preserve_unicode_at_every_split() {
        let input = "event: ignored\r\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"café 雪 🦀\"}}\r\n\r\ndata: {\"type\":\"message_stop\"}\r\n";
        for split in 0..=input.len() {
            let mut lines = SseLines::default();
            let mut values = Vec::new();
            for chunk in [&input.as_bytes()[..split], &input.as_bytes()[split..]] {
                lines.push(chunk, |value| {
                    values.push(value.clone());
                    false
                });
            }
            assert_eq!(values.len(), 2, "split at byte {split}");
            assert_eq!(values[0]["delta"]["text"], "café 雪 🦀", "split at byte {split}");
            assert_eq!(values[1]["type"], "message_stop");
        }
    }

    #[tokio::test]
    async fn both_stream_consumers_preserve_unicode_in_byte_chunks() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let count = socket.read(&mut buffer).await.unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&buffer[..count]);
                }
                let events = full_stream("café 雪 🦀");
                let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
                for byte in events.bytes() {
                    response.extend_from_slice(b"1\r\n");
                    response.push(byte);
                    response.extend_from_slice(b"\r\n");
                }
                response.extend_from_slice(b"0\r\n\r\n");
                socket.write_all(&response).await.unwrap();
            }
        });
        let client = ApiClient {
            http: reqwest::Client::new(),
            base_url: format!("http://{address}"),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        };
        let request = MessagesRequest {
            model: "claude-haiku-5-5".into(),
            messages: vec![Message::user("hello")],
            cache_breakpoints: false,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: false,
            bare: false,
            system: Vec::new(),
            tools: None,
            metadata: None,
            scope: None,
            max_tokens: 32,
            thinking: None,
            context_management: None,
            context_hint: None,
            safeguards: None,
            output_config: None,
            stream: true,
            temperature: None,
            diagnostics: None,
            prompt_id: None,
            cache_ttl_1h: false,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        };
        let mut text = String::new();
        let mut saw_stop = false;
        client.stream(&request, None, |_, _| Ok(()), |event| match event {
            StreamEvent::TextDelta { text: delta, .. } => text.push_str(&delta),
            StreamEvent::MessageStop => saw_stop = true,
            _ => {}
        }).await.unwrap();
        assert_eq!(text, "café 雪 🦀");
        assert!(saw_stop);
        let mut values = Vec::new();
        client.post_stream(&json!({"model": "claude-haiku-5-5", "messages": [], "max_tokens": 32, "stream": true}), &[], None,
            |value| values.push(value.clone())).await.unwrap();
        assert_eq!(values.len(), 6);
        assert_eq!(values[2]["delta"]["text"], "café 雪 🦀");
        assert_eq!(values[5]["type"], "message_stop");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn side_queries_preserve_streamed_and_fallback_response_usage() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for index in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let count = socket.read(&mut buffer).await.unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&buffer[..count]);
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let length = headers.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap())
                }).unwrap();
                while request.len() < header_end + length {
                    let count = socket.read(&mut buffer).await.unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&buffer[..count]);
                }
                let body: Value = serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
                assert_eq!(body["stream"], index != 2);
                if index == 2 {
                    assert_eq!(body["max_tokens"], NON_STREAMING_MAX_TOKENS);
                }
                let message = json!({
                    "id": "msg_side_query",
                    "model": "claude-haiku-5-5-response",
                    "content": [{"type": "text", "text": "{\"title\":\"Usage retained\"}"}],
                    "usage": {
                        "input_tokens": 1000, "output_tokens": 10,
                        "cache_creation_input_tokens": 20, "cache_read_input_tokens": 30,
                    },
                    "stop_reason": "end_turn",
                });
                let (status, content_type, reply) = match index {
                    0 => {
                        let mut events = message_events(&message);
                        let delta = json!({"type": "message_delta", "usage": message["usage"]});
                        events.insert(events.len() - 1, delta.clone());
                        events.insert(events.len() - 1, delta);
                        let reply = events.into_iter().map(|event| format!("data: {event}\n\n")).collect::<String>();
                        ("200 OK", "text/event-stream", reply)
                    }
                    1 => ("404 Not Found", "application/json", "{}".into()),
                    _ => ("200 OK", "application/json", message.to_string()),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len(),
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let client = ApiClient {
            http: reqwest::Client::new(),
            base_url: format!("http://{address}"),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        };
        let body = json!({"model": "claude-haiku-5-5", "messages": [], "max_tokens": 100_000, "stream": true});
        let opened = tokio::sync::Notify::new();
        for _ in 0..2 {
            let reply = client.side_query(&body, &[], true, Some(&opened), None).await.unwrap();
            assert_eq!(reply.text, "{\"title\":\"Usage retained\"}");
            assert_eq!(reply.model, "claude-haiku-5-5-response");
            assert_eq!(reply.usage.input_tokens, 1000);
            assert_eq!(reply.usage.output_tokens, 10);
            assert_eq!(reply.usage.cache_creation_input_tokens, 20);
            assert_eq!(reply.usage.cache_read_input_tokens, 30);
            tokio::time::timeout(Duration::from_millis(100), opened.notified()).await.unwrap();
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn trickling_tail_does_not_block_the_next_request() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for index in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 4096];
                    while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                        let Ok(count) = socket.read(&mut buffer).await else { return };
                        if count == 0 { return; }
                        request.extend_from_slice(&buffer[..count]);
                    }
                    let stop_owned = full_stream("ok").into_bytes();
                    let stop = stop_owned.as_slice();
                    let headers = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                        stop.len()
                    );
                    if socket.write_all(headers.as_bytes()).await.is_err()
                        || socket.write_all(stop).await.is_err()
                        || socket.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                    if index == 2 {
                        let _ = socket.write_all(b"0\r\n\r\n").await;
                    } else {
                        loop {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            if socket.write_all(b"1\r\n \r\n").await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });
        let client = ApiClient {
            http: reqwest::Client::new(),
            base_url: format!("http://{address}"),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        };
        let request = MessagesRequest {
            model: "claude-haiku-5-5".into(),
            messages: vec![Message::user("hello")],
            cache_breakpoints: false,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: false,
            bare: false,
            system: Vec::new(),
            tools: None,
            metadata: None,
            scope: None,
            max_tokens: 32,
            thinking: None,
            context_management: None,
            context_hint: None,
            safeguards: None,
            output_config: None,
            stream: true,
            temperature: None,
            diagnostics: None,
            prompt_id: None,
            cache_ttl_1h: false,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        };
        let completed = tokio::time::timeout(Duration::from_secs(3), async {
            let mut saw_stop = false;
            client.stream(&request, None, |_, _| Ok(()), |event| saw_stop |= matches!(event, StreamEvent::MessageStop)).await.unwrap();
            assert!(saw_stop);
            let mut side_stop = false;
            client.post_stream(&json!({"model": "claude-haiku-5-5", "messages": [], "max_tokens": 32, "stream": true}), &[], None,
                |event| side_stop |= event["type"] == "message_stop").await.unwrap();
            assert!(side_stop);
            let mut final_stop = false;
            client.post_stream(&json!({"model": "claude-haiku-5-5", "messages": [], "max_tokens": 32, "stream": true}), &[], None,
                |event| final_stop |= event["type"] == "message_stop").await.unwrap();
            assert!(final_stop);
        }).await;
        assert!(completed.is_ok(), "post-stop tail held up the next request");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn agent_thread_requests_reuse_one_connection() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { return };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut buffer = [0u8; 4096];
                    loop {
                        let header_end = loop {
                            if let Some(pos) = pending.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            match socket.read(&mut buffer).await {
                                Ok(0) | Err(_) => return,
                                Ok(count) => pending.extend_from_slice(&buffer[..count]),
                            }
                        };
                        let headers = String::from_utf8_lossy(&pending[..header_end]).to_string();
                        let length = headers.lines().find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok()).flatten()
                        }).unwrap_or(0);
                        while pending.len() < header_end + length {
                            match socket.read(&mut buffer).await {
                                Ok(0) | Err(_) => return,
                                Ok(count) => pending.extend_from_slice(&buffer[..count]),
                            }
                        }
                        pending.drain(..header_end + length);
                        let stop = b"data: {\"type\":\"message_stop\"}\n\n";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                            stop.len(),
                            String::from_utf8_lossy(stop)
                        );
                        if socket.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let client = ApiClient {
            http: reqwest::Client::new(),
            base_url: format!("http://{address}"),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: Some(tokio::runtime::Handle::current()),
            classifier_probe: Default::default(),
            recovery: Default::default(),
        };
        let body = json!({"model": "claude-haiku-5-5", "messages": [], "max_tokens": 32, "stream": true});
        let agent = client.clone();
        let agent_body = body.clone();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                for _ in 0..3 {
                    agent.post_stream(&agent_body, &[], None, |_| {}).await.unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                }
            });
        });
        tokio::task::spawn_blocking(move || thread.join()).await.unwrap().unwrap();
        client.post_stream(&body, &[], None, |_| {}).await.unwrap();
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn count_retries_interrupted_body_and_rejects_excessive_retry_after() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for index in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                let header_end = loop {
                    let count = socket.read(&mut buffer).await.unwrap();
                    if count == 0 { return; }
                    request.extend_from_slice(&buffer[..count]);
                    if let Some(pos) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let length = headers.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok()).flatten()
                }).unwrap_or(0);
                while request.len() < header_end + length {
                    let count = socket.read(&mut buffer).await.unwrap();
                    if count == 0 { return; }
                    request.extend_from_slice(&buffer[..count]);
                }
                let response: &[u8] = match index {
                    0 => b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nx-should-retry: false\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"error",
                    1 => b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"input_tokens\":123}",
                    _ => b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 120\r\nContent-Length: 100\r\nConnection: close\r\n\r\nbusy",
                };
                socket.write_all(response).await.unwrap();
            }
        });
        let client = ApiClient {
            http: reqwest::Client::new(),
            base_url: format!("http://{address}"),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            assert_eq!(client.count_tokens(&json!({}), None).await.unwrap(), 123);
            assert!(client.count_tokens(&json!({}), None).await.is_err());
            server.await.unwrap();
        }).await.expect("count retry waited on an excessive Retry-After");
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn govcloud_streaming_respects_the_explicit_opt_out() {
        for (setting, expected) in [(None, true), (Some("0"), false)] {
            let get = |name: &str| match name {
                "ANTHROPIC_BEDROCK_BASE_URL" => Some("https://bedrock-runtime.us-gov-west-1.amazonaws.com".into()),
                "CLAUDE_CODE_ENABLE_FINE_GRAINED_TOOL_STREAMING" => setting.map(str::to_owned),
                _ => None,
            };
            assert_eq!(super::eager_input_streaming_in("claude-sonnet-4-6", "bedrock", &get), expected);
        }
        assert!(!super::allowed_providers::own_bedrock_endpoint(Some("https://bedrock-runtime.us-gov-west-1.amazonaws.com.example.org")));
        assert!(!super::allowed_providers::own_bedrock_endpoint(Some("https://s3.us-gov-west-1.amazonaws.com")));
    }

    #[test]
    fn independent_auth_header_and_oauth_beta() {
        let client = ApiClient {
            http: reqwest::Client::new(),
            base_url: "http://127.0.0.1".into(),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("key".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        };
        client.credential().additional_auth_token = Some("token".into());
        let request = client.headers_for_session(client.http.post("http://127.0.0.1"), "", None).build().unwrap();
        assert_eq!(request.headers()["x-api-key"], "key");
        assert_eq!(request.headers()["authorization"], "Bearer token");
        assert_eq!(client.api_key().as_deref(), Some("key"));
        assert_eq!(client.side_betas(&[]), "");
        assert!(!client.cache_1h_eligible());

        client.credential().additional_auth_token = None;
        client.credential().helper_bearer = true;
        let request = client.headers_for_session(client.http.post("http://127.0.0.1"), "", None).build().unwrap();
        assert_eq!(request.headers()["x-api-key"], "key");
        assert_eq!(request.headers()["authorization"], "Bearer key");
        assert_eq!(client.side_betas(&[]), "");

        client.credential().auth = Some(Auth::Bearer("token".into()));
        assert_eq!(client.side_betas(&[]), "");
        assert!(!client.cache_1h_eligible());
        client.credential().oauth_bearer = true;
        assert_eq!(client.side_betas(&[]), "oauth-2025-04-20");
        assert!(client.cache_1h_eligible());
    }

    #[test]
    fn oauth_beta_follows_the_claude_code_beta() {
        let mut betas = vec!["claude-code-20250219".to_string(), "interleaved-thinking-2025-05-14".to_string()];
        insert_oauth_beta(&mut betas);
        assert_eq!(betas, ["claude-code-20250219", "oauth-2025-04-20", "interleaved-thinking-2025-05-14"]);
        let mut betas = vec!["interleaved-thinking-2025-05-14".to_string()];
        insert_oauth_beta(&mut betas);
        assert_eq!(betas, ["oauth-2025-04-20", "interleaved-thinking-2025-05-14"]);
    }

    #[test]
    fn a_refused_login_the_keychain_would_not_renew_ends_with_the_unlock_hint() {
        use crate::oauth::RefreshOutcome::{NotRefreshed, Refreshed, StoreWriteRefused};
        let mut renewal = LoginRenewal::default();
        assert_eq!(renewal.settle("old", Some(StoreWriteRefused), Some("old"), false, true), Ok(None));
        assert_eq!(renewal.settle("old", Some(StoreWriteRefused), Some("old"), false, true), Err(RenewalEnd::StoreRefused));
        let mut renewal = LoginRenewal::default();
        renewal.settle("old", Some(StoreWriteRefused), Some("old"), false, false).unwrap();
        assert_eq!(renewal.settle("old", Some(StoreWriteRefused), Some("old"), false, false), Err(RenewalEnd::Exhausted));
        let mut renewal = LoginRenewal::default();
        renewal.settle("old", Some(NotRefreshed), Some("old"), false, true).unwrap();
        assert_eq!(renewal.settle("old", None, Some("new"), false, true), Ok(Some("new".into())));
        assert_eq!(renewal.settle("new", Some(StoreWriteRefused), Some("new"), false, true), Ok(None));
        let mut renewal = LoginRenewal::default();
        for _ in 0..3 {
            assert_eq!(renewal.settle("old", Some(StoreWriteRefused), Some("old"), true, true), Ok(None));
        }
        let mut renewal = LoginRenewal::default();
        assert_eq!(renewal.settle("old", Some(Refreshed), Some("new"), false, true), Ok(Some("new".into())));
        assert!(renewal.refreshed);
        renewal.settle("new", None, None, false, true).unwrap();
        assert_eq!(renewal.settle("new", None, None, false, true), Err(RenewalEnd::Exhausted));

        assert!(refused_login_answer(401, "Invalid bearer token"));
        assert!(refused_login_answer(403, "OAuth token has been revoked. Please obtain a new token."));
        assert!(!refused_login_answer(403, "Request not allowed"));
        assert!(!refused_login_answer(401, "OAuth authentication is currently not allowed for this organization."));

        let shown = |interactive| {
            let error = store_refused_error(interactive);
            let status = error.downcast_ref::<ApiStatusError>().unwrap();
            assert_eq!(status.names.api_error.as_deref(), Some("oauth_refresh_store_refused"));
            assert_eq!(status.error_type.as_deref(), Some("invalid_request"));
            status.text.clone()
        };
        assert_eq!(
            shown(true),
            "Could not refresh your login: can't save to the Keychain \u{b7} If locked, run security unlock-keychain \u{b7} In a sandbox, run claude outside it \u{b7} Otherwise, retry, then /login"
        );
        assert_eq!(
            shown(false),
            "Failed to refresh OAuth token: can't save to the Keychain. If locked, run `security unlock-keychain`. If sandboxed, use `claude setup-token`. Otherwise, retry, then `claude auth login`"
        );
    }

    #[test]
    fn gateway_spend_uses_reply_headers_without_a_subscriber_probe() {
        use base64::Engine;
        let token = |aud: &str| format!("header.{}.signature", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json!({"aud":aud}).to_string()));
        let reporting = |token| {
            let mut credential = Credential::default();
            credential.auth = Some(credential.environment_bearer(token));
            credential.limit_reporting()
        };
        let gateway = token("claude-gateway");
        assert_eq!(reporting(format!("sk-ant-si-{gateway}")), (false, true));
        assert_eq!(reporting(gateway), (false, true));
        assert_eq!(reporting(token("other")), (false, false));
        assert_eq!(reporting("opaque".into()), (false, false));
        let subscriber = Credential { auth: Some(Auth::Bearer("oauth".into())), env_oauth: true, ..Default::default() };
        assert_eq!(subscriber.limit_reporting(), (true, true));
    }


    #[test]
    fn an_organization_that_refuses_oauth_is_named_and_told_what_to_sign_in_with() {
        let refusal = r#"{"type":"error","error":{"type":"authentication_error","message":"OAuth authentication is currently not allowed for this organization."}}"#;
        for status in [401, 403] {
            let error = ApiStatusError::new(status, refusal, "", "claude-haiku-5-5", "/model", || ORG_DISABLED_SUBSCRIPTION);
            assert_eq!(error.kind(), "oauth_org_not_allowed");
            assert_eq!(error.text, ORG_DISABLED_SUBSCRIPTION);
        }
        let plain = ApiStatusError::new(401, "Invalid bearer token", "", "claude-haiku-5-5", "/model", || unreachable!());
        assert_eq!(plain.kind(), "authentication_failed");
        assert_eq!(plain.text, "Failed to authenticate. API Error: 401 Invalid bearer token");

        use crate::tui::agents_panel::{CONSOLE_SIGN_IN_ASK_ADMIN, CONSOLE_SIGN_IN_NOT_CONSOLE, SUBSCRIPTION_PAST_DUE};
        assert_eq!(org_not_allowed_text(true, Some("console"), Some("max")), CONSOLE_SIGN_IN_ASK_ADMIN);
        assert_eq!(org_not_allowed_text(true, Some("claudeai"), None), CONSOLE_SIGN_IN_NOT_CONSOLE);
        assert_eq!(org_not_allowed_text(true, None, None), CONSOLE_SIGN_IN_NOT_CONSOLE);
        assert_eq!(org_not_allowed_text(false, Some("console"), Some("pro")), SUBSCRIPTION_PAST_DUE);
        assert_eq!(org_not_allowed_text(false, None, Some("max")), SUBSCRIPTION_PAST_DUE);
        assert_eq!(org_not_allowed_text(false, None, Some("team")), ORG_DISABLED_SUBSCRIPTION);
        assert_eq!(org_not_allowed_text(false, None, None), ORG_DISABLED_SUBSCRIPTION);
        assert_eq!(
            ORG_DISABLED_SUBSCRIPTION,
            "Your organization has disabled Claude subscription access for Claude Code \u{b7} Use an Anthropic API key instead, or ask your admin to enable access"
        );
    }

    #[test]
    fn overloaded_body_overrides_should_retry_false() {
        let overloaded = r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#;
        let server = r#"{"type":"error","error":{"type":"api_error","message":"boom"}}"#;
        assert!(is_retryable(529, overloaded, Some("false")));
        assert!(is_retryable(400, overloaded, None));
        assert!(!is_retryable(500, server, Some("false")));
        assert!(is_retryable(400, server, Some("true")));
        assert!(!is_retryable(404, server, None));
    }

    #[test]
    fn only_large_families_stop_after_three_overloads() {
        assert!(!overload_limited("claude-haiku-5-5", false));
        assert!(!overload_limited("claude-sonnet-5-5", false));
        assert!(overload_limited("claude-opus-5-5", false));
        assert!(!overload_limited("claude-opus-5-5", true));
    }

    #[test]
    fn defer_loading_must_be_a_word() {
        assert!(names_defer_loading("tools.3.defer_loading: unexpected"));
        assert!(!names_defer_loading("tools.3.defer_loading_x: unexpected"));
        assert!(!names_defer_loading("probe bad request"));
    }

    #[test]
    fn non_streaming_message_replays_as_stream_events() {
        let message = json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "m",
            "content": [
                {"type": "text", "text": "hi"},
                {"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {"file_path": "/x"}},
            ],
            "stop_reason": "tool_use", "stop_sequence": null,
            "usage": {"input_tokens": 7, "output_tokens": 3},
        });
        let events: Vec<StreamEvent> = message_events(&message).iter().filter_map(parse_stream_event).collect();
        assert!(matches!(&events[0], StreamEvent::MessageStart { usage, .. } if usage.input_tokens == 7 && usage.output_tokens == 0));
        assert!(matches!(&events[2], StreamEvent::TextDelta { index: 0, text } if text == "hi"));
        assert!(matches!(&events[4], StreamEvent::BlockStart { index: 1, block: ContentBlock::ToolUse { input, .. } } if input["file_path"] == "/x"));
        assert!(matches!(&events[6], StreamEvent::MessageDelta { stop_reason: Some(reason), usage, .. } if reason == "tool_use" && usage.output_tokens == 3));
        assert!(matches!(events.last(), Some(StreamEvent::MessageStop)));
    }
}

// Keep the security harness in the binary's test crate so it exercises
// the same private request path as the CLI without exporting test hooks.
#[cfg(test)]
#[path = "../tests/security/mod.rs"]
mod security;

#[cfg(test)]
mod custom_headers_tests {
    use super::*;

    pub(super) fn client(lane: Lane) -> ApiClient {
        ApiClient {
            http: reqwest::Client::new(),
            base_url: "http://127.0.0.1".into(),
            lane,
            credential: Credential::shared(Some(Auth::ApiKey("key".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        }
    }

    fn pairs(raw: &str) -> Vec<(String, String)> {
        custom_headers(raw)
    }

    fn sent(client: &ApiClient, raw: &str, betas: Option<&str>) -> reqwest::header::HeaderMap {
        let mut req = client.http.post("http://127.0.0.1");
        for (name, value) in client.header_list("", 0, "keep-alive", true, None, &pairs(raw)) {
            req = req.header(name, value);
        }
        if let Some(betas) = betas {
            req = req.anthropic_beta(betas);
        }
        req.build().unwrap().headers().clone()
    }

    #[test]
    fn stored_credentials_are_bound_to_their_own_origin() {
        for credential in [
            Credential { auth: Some(Auth::ApiKey("synthetic".into())), managed_key: true, ..Credential::default() },
            Credential { auth: Some(Auth::Bearer("synthetic".into())), env_oauth: true, ..Credential::default() },
        ] {
            assert!(credential.check_origin(&Lane::FirstParty, DEFAULT_BASE_URL).is_ok());
            assert!(credential.check_origin(&Lane::FirstParty, "https://other.invalid").is_err());
            assert!(credential.check_origin(&Lane::Gateway, "http://127.0.0.1:8090").is_err());
        }
        let profile = Credential {
            auth: Some(Auth::Bearer("synthetic".into())),
            profile_base_url: Some("https://profile.invalid".into()),
            profile: true,
            ..Credential::default()
        };
        assert!(profile.check_origin(&Lane::FirstParty, "https://profile.invalid:443/path").is_ok());
        assert!(profile.check_origin(&Lane::FirstParty, DEFAULT_BASE_URL).is_err());
    }

    #[tokio::test]
    async fn model_and_oauth_clients_do_not_replay_redirected_requests() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        for client in [api_http_client(true).unwrap(), api_http_client(false).unwrap(), crate::oauth::sign_in_client().unwrap()] {
            let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/start", source.local_addr().unwrap());
            let destination = target.local_addr().unwrap();
            let responder = tokio::spawn(async move {
                let (mut socket, _) = source.accept().await.unwrap();
                let mut bytes = [0; 4096];
                let mut used = 0;
                while !bytes[..used].windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = socket.read(&mut bytes[used..]).await.unwrap();
                    assert!(n > 0);
                    used += n;
                }
                let response = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{destination}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                socket.write_all(response.as_bytes()).await.unwrap();
            });
            let response = client.post(url).header("x-api-key", "synthetic")
                .body("refresh_token=synthetic").timeout(Duration::from_secs(5)).send().await.unwrap();
            assert_eq!(response.status().as_u16(), 307);
            responder.await.unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(50), target.accept()).await.is_err());
        }
    }

    #[test]
    fn custom_headers_parse_like_the_reference() {
        assert_eq!(
            custom_headers("X-One: a\nX-Two:  b \r\n\r\nno colon\n: novalue\nX-Three:\nX-Url: http://h:1"),
            [
                ("X-One".to_string(), "a".to_string()),
                ("X-Two".to_string(), "b".to_string()),
                ("X-Three".to_string(), String::new()),
                ("X-Url".to_string(), "http://h:1".to_string()),
            ]
        );
    }

    #[test]
    fn custom_headers_ride_every_request() {
        let headers = sent(&client(Lane::FirstParty), "X-One: a\nX-Two: b", None);
        assert_eq!(headers["x-one"], "a");
        assert_eq!(headers["x-two"], "b");
    }

    #[test]
    fn last_duplicate_wins_and_a_custom_header_overrides_client_defaults() {
        let headers = sent(&client(Lane::FirstParty), "x-app: mine\nx-app: yours\nanthropic-version: 9.9.9", None);
        assert_eq!(headers.get_all("x-app").iter().count(), 1);
        assert_eq!(headers["x-app"], "yours");
        assert_eq!(headers["anthropic-version"], "9.9.9");
    }

    #[test]
    fn object_keys_are_case_sensitive_before_the_merge() {
        let object = custom_header_object(&pairs("X-A: 1\nx-a: 2\nX-A: 3"), false, None);
        assert_eq!(object, [("X-A".to_string(), "3".to_string()), ("x-a".to_string(), "2".to_string())]);
        assert_eq!(sent(&client(Lane::FirstParty), "X-A: 1\nx-a: 2\nX-A: 3", None)["x-a"], "2");
    }

    #[test]
    fn custom_anthropic_beta_follows_policy_and_drops_afk_mode() {
        assert!(custom_header_object(&pairs("anthropic-beta: a,b"), true, None).is_empty());
        assert_eq!(
            custom_header_object(&pairs("anthropic-beta: a , X-AFK-MODE-1, b"), false, None),
            [("anthropic-beta".to_string(), "a,b".to_string())]
        );
        assert!(custom_header_object(&pairs("anthropic-beta: afk-mode-2026"), false, None).is_empty());
        assert_eq!(
            custom_header_object(&pairs("anthropic-beta: a , b"), false, None),
            [("anthropic-beta".to_string(), "a , b".to_string())]
        );
    }

    #[test]
    fn a_request_beta_replaces_the_custom_one() {
        let client = client(Lane::FirstParty);
        let headers = sent(&client, "anthropic-beta: custom-1", Some("own-1,own-2"));
        assert_eq!(headers.get_all("anthropic-beta").iter().count(), 1);
        assert_eq!(headers["anthropic-beta"], "own-1,own-2");
        assert_eq!(sent(&client, "anthropic-beta: custom-1", None)["anthropic-beta"], "custom-1");
    }

    #[test]
    fn desktop_hosts_add_their_client_pair_unless_named() {
        assert_eq!(
            custom_header_object(&[], false, Some("1.2.3")),
            [
                ("anthropic-client-platform".to_string(), "desktop_app".to_string()),
                ("anthropic-client-version".to_string(), "1.2.3".to_string()),
            ]
        );
        assert_eq!(
            custom_header_object(&pairs("Anthropic-Client-Version: 9"), false, Some("1.2.3")),
            [("Anthropic-Client-Version".to_string(), "9".to_string())]
        );
    }

    #[test]
    fn request_classes_follow_the_query_source_and_agent_context() {
        let classes = |source: &str, label: Option<&QueryLabel>| {
            (request_class(source, label), first_party_request_class(source, label), agent_type_header(source, label))
        };
        assert_eq!(classes("repl_main_thread", None), ("main", Some("main"), None));
        assert_eq!(classes("sdk", None), ("main", Some("main"), None));
        assert_eq!(classes("compact", None), ("compaction", Some("main"), None));
        assert_eq!(classes("prompt_suggestion", None), ("auxiliary", Some("followup-generation"), None));
        assert_eq!(classes("generate_session_title", None), ("auxiliary", Some("summary-extraction"), None));
        assert_eq!(classes("hook_agent", None), ("subagent", Some("blocking-subagent"), None));
        let explore = QueryLabel { source: "agent:builtin:Explore".into(), ..Default::default() };
        assert_eq!(classes(&explore.source, Some(&explore)), ("subagent", Some("blocking-subagent"), Some("Explore".into())));
        let workflow = QueryLabel { source: "agent:custom".into(), workflow: true, ..Default::default() };
        assert_eq!(classes(&workflow.source, Some(&workflow)), ("workflow", Some("background-task"), Some("custom".into())));
        let teammate = QueryLabel { source: "agent:custom".into(), teammate: true, workflow: true };
        assert_eq!(classes(&teammate.source, Some(&teammate)), ("subagent", Some("blocking-subagent"), Some("teammate".into())));
        assert_eq!(classes("agent:default", None), ("subagent", Some("blocking-subagent"), None));
    }

    #[test]
    fn certificate_refusals_name_their_node_code_and_remedy() {
        let refused = |text: &str| tls_certificate_code(&std::io::Error::other(text.to_string()));
        assert_eq!(refused("invalid peer certificate: Expired"), Some("CERT_HAS_EXPIRED"));
        assert_eq!(refused("invalid peer certificate: NotValidForName"), Some("ERR_TLS_CERT_ALTNAME_INVALID"));
        assert_eq!(refused("invalid peer certificate: UnknownIssuer"), Some("UNABLE_TO_GET_ISSUER_CERT_LOCALLY"));
        assert_eq!(refused("invalid peer certificate: InvalidPurpose"), Some("INVALID_PURPOSE"));
        assert_eq!(
            refused("invalid peer certificate: certificate does not allow extended key usage for server authentication, allows client authentication"),
            Some("INVALID_PURPOSE")
        );
        let unanchored = |kind| tls_certificate_code(&std::io::Error::other(tokio_rustls::rustls::Error::InvalidCertificate(tokio_rustls::rustls::CertificateError::Other(tokio_rustls::rustls::OtherError(std::sync::Arc::new(kind))))));
        assert_eq!(unanchored(ca_certs::store::Unanchored::DepthZeroSelfSignedCert), Some("DEPTH_ZERO_SELF_SIGNED_CERT"));
        assert_eq!(unanchored(ca_certs::store::Unanchored::SelfSignedCertInChain), Some("SELF_SIGNED_CERT_IN_CHAIN"));
        assert_eq!(unanchored(ca_certs::store::Unanchored::UnableToVerifyLeafSignature), Some("UNABLE_TO_VERIFY_LEAF_SIGNATURE"));
        assert!(!is_certificate_code("INVALID_PURPOSE"));
        assert_eq!(
            certificate_failure_text("DEPTH_ZERO_SELF_SIGNED_CERT", false),
            "Unable to connect to API: Self-signed certificate detected (DEPTH_ZERO_SELF_SIGNED_CERT). The certificate comes from an authority Claude Code doesn't trust, usually a TLS-inspecting corporate proxy or a gateway signed by a private CA: set NODE_EXTRA_CA_CERTS to that CA bundle, or add it to the system certificate store \u{b7} see https://code.claude.com/docs/en/network-config"
        );
        assert_eq!(refused("received fatal alert: HandshakeFailure"), None);
        assert_eq!(certificate_failure_text("CERT_HAS_EXPIRED", false), "Unable to connect to API: SSL certificate has expired");
        assert_eq!(certificate_failure_text("ERR_TLS_CERT_ALTNAME_INVALID", false), "Unable to connect to API: SSL certificate hostname mismatch");
        assert_eq!(
            certificate_failure_text("UNABLE_TO_GET_ISSUER_CERT_LOCALLY", false),
            "Unable to connect to API: SSL certificate verification failed (UNABLE_TO_GET_ISSUER_CERT_LOCALLY). The certificates the server sent don't lead to a trusted authority. If the server leaves out an intermediate certificate, which browsers fetch by themselves, whoever runs it must have it send its full chain. If it is a TLS-inspecting corporate proxy or a gateway signed by a private CA, set NODE_EXTRA_CA_CERTS to that CA bundle, or add it to the system certificate store \u{b7} see https://code.claude.com/docs/en/network-config"
        );
        assert!(certificate_failure_text("UNABLE_TO_GET_ISSUER_CERT_LOCALLY", true).ends_with("a gateway signed by a private CA, ask your IT team to add that CA to this computer's certificate store or to the CA file that your organization configured."));
        assert_eq!(certificate_failure_text("CERT_UNTRUSTED", false), "Unable to connect to API: SSL error (CERT_UNTRUSTED)");
        // The turn's API error names the refusal's kind; a code outside the
        // certificate list, or a handshake failure, names none.
        let kind = |code| failures::tls_failure_names(code).api_error;
        assert_eq!(kind(Some("DEPTH_ZERO_SELF_SIGNED_CERT")).as_deref(), Some("tls_untrusted_ca"));
        assert_eq!(kind(Some("UNABLE_TO_GET_ISSUER_CERT_LOCALLY")).as_deref(), Some("tls_untrusted_ca"));
        assert_eq!(kind(Some("CERT_SIGNATURE_FAILURE")).as_deref(), Some("tls_cert_signature_failure"));
        assert_eq!(kind(Some("CERT_HAS_EXPIRED")).as_deref(), Some("tls_cert_invalid"));
        assert_eq!(kind(Some("ERR_TLS_CERT_ALTNAME_INVALID")).as_deref(), Some("tls_cert_invalid"));
        assert_eq!(kind(Some("INVALID_PURPOSE")), None);
        assert_eq!(kind(None), None);
    }

    #[test]
    fn failed_keychain_read_does_not_authorize_a_plaintext_login() {
        const CHILD: &str = "CLAUDE_TEST_PLAINTEXT_LOGIN_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("plaintext-login-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "api::custom_headers_tests::failed_keychain_read_does_not_authorize_a_plaintext_login"])
                .env_clear().current_dir(&dir).env("HOME", &dir).env("USERPROFILE", &dir)
                .env("CLAUDE_CONFIG_DIR", &dir).env(CHILD, "1")
                .output().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            return;
        }
        let _stub = crate::keychain::stub_security(|_, _| crate::keychain::Run {
            exit: None, timed_out: false, signalled: false, stdout: String::new(), stderr: String::new(),
        });
        let client = client(Lane::FirstParty);
        *client.credential() = Credential::resolve(None, false).unwrap();
        assert_eq!(client.require_auth_with(&[]).unwrap_err().to_string(), CREDENTIAL_READ_FAILED);
        let login = json!({"claudeAiOauth": {
            "accessToken": "plain-token", "refreshToken": "plain-refresh", "expiresAt": 4102444800000_i64,
            "scopes": ["user:inference", "user:profile"], "subscriptionType": "max",
        }});
        std::fs::write(crate::keychain::plaintext_path(), login.to_string()).unwrap();
        crate::keychain::drop_cache();
        *client.credential() = Credential::resolve(None, false).unwrap();
        assert!(client.auth().is_none());
        assert!(crate::keychain::login_read_unavailable());
        assert_eq!(client.require_auth_with(&[]).unwrap_err().to_string(), CREDENTIAL_READ_FAILED);
    }

    #[test]
    fn a_custom_header_credential_signs_a_request_without_a_login() {
        let client = client(Lane::FirstParty);
        client.credential().auth = None;
        assert!(client.require_auth_with(&pairs("Authorization: Bearer token")).is_ok());
        assert!(client.require_auth_with(&pairs("x-api-key: key")).is_ok());
        let refused = |raw: &str| client.require_auth_with(&pairs(raw)).unwrap_err().to_string();
        assert_eq!(refused("X-Other: a"), NOT_LOGGED_IN);
        assert_eq!(refused("x-api-key:"), NOT_LOGGED_IN);
        assert_eq!(refused("x-api-key: key\nX-Api-Key:"), NOT_LOGGED_IN);
    }

    #[test]
    fn session_headers_cannot_be_overridden_by_a_custom_one() {
        let mut client = client(Lane::FirstParty);
        client.agent_id = Some("real".into());
        let headers = sent(&client, "x-claude-code-agent-id: fake\nx-api-key: custom", None);
        assert_eq!(headers["x-claude-code-agent-id"], "real");
        assert!(headers.get("x-claude-code-parent-agent-id").is_none());
        client.parent_agent_id = Some("parent".into());
        let nested = sent(&client, "x-claude-code-parent-agent-id: fake", None);
        assert_eq!(nested["x-claude-code-parent-agent-id"], "parent");
        client.parent_agent_id = None;
        assert_eq!(headers.get_all("x-api-key").iter().count(), 1);
        assert_eq!(headers["x-api-key"], "custom");
        assert!(headers.get("authorization").is_none());
        client.credential().additional_auth_token = Some("token".into());
        let headers = sent(&client, "authorization: custom", None);
        assert_eq!(headers.get_all("authorization").iter().count(), 1);
        assert_eq!(headers["authorization"], "Bearer token");
    }

    #[test]
    fn custom_header_halves_trim_like_javascript() {
        assert_eq!(custom_headers("\u{feff}X-A:\u{feff} v\u{85}"), [("X-A".to_string(), "v\u{85}".to_string())]);
    }

    #[test]
    fn value_flaws_are_described_without_the_value() {
        let describe = |value: &str| header_value_flaw(value).map(|flaw| describe_value_flaw(value, flaw));
        assert_eq!(describe("ab\ncd\r\nef\rg").as_deref(), Some("it contains a line break at character 3 (11 characters on 4 lines)"));
        assert_eq!(describe("x\0").as_deref(), Some("it contains a NUL byte at character 2 (2 characters)"));
        assert_eq!(describe("caf\u{2019}").as_deref(), Some("it contains a typographic quote (U+2019) at character 4 (4 characters)"));
        assert_eq!(describe("\u{1f600}").as_deref(), Some("it contains a non-ASCII character at character 1 (1 character)"));
        assert_eq!(describe("caf\u{e9}\u{1}"), None);
        assert_eq!(describe("\r\n v \t"), None);
    }

    fn rejected(client: &ApiClient, raw: &str) -> Option<RejectedHeader> {
        let custom = pairs(raw);
        let names: Vec<String> = custom_header_defaults(&custom, false, None).into_iter().map(|(name, _)| name).collect();
        rejected_header(&client.header_list("", 0, "keep-alive", true, None, &custom), &names)
    }

    #[test]
    fn a_malformed_custom_header_is_named_by_its_line() {
        let client = client(Lane::FirstParty);
        assert_eq!(rejected(&client, "X-Ok: fine\nX-Caf: caf\u{e9}"), None);
        let found = rejected(&client, "X-Ok: fine\nX-Bad: caf\u{2019}\nBad Name: v").expect("the first refused header");
        assert_eq!(
            found,
            RejectedHeader {
                message: "Invalid value for distinct header 2 of 3 parsed from ANTHROPIC_CUSTOM_HEADERS: it contains a typographic quote (U+2019) at character 4 (4 characters).".into(),
                header: "other",
                source: CUSTOM_HEADERS_SOURCE,
            }
        );
        assert_eq!(
            rejected(&client, "Bad Name: v").map(|found| found.message).as_deref(),
            Some("Invalid name for distinct header 1 of 1 parsed from ANTHROPIC_CUSTOM_HEADERS: the HTTP runtime does not accept it (8 characters).")
        );
        let failure = found.into_error();
        let failure = failure.downcast_ref::<ApiStatusError>().expect("an API failure");
        assert_eq!(
            failure.text,
            "Invalid ANTHROPIC_CUSTOM_HEADERS \u{b7} Fix the environment variable \u{b7} Invalid value for distinct header 2 of 3 parsed from ANTHROPIC_CUSTOM_HEADERS: it contains a typographic quote (U+2019) at character 4 (4 characters)."
        );
        assert_eq!(failure.status, 0);
        assert_eq!(failure.kind(), "invalid_request");
        assert_eq!(failure.names.api_error, None);
    }

    #[test]
    fn a_malformed_custom_credential_header_is_a_credential_failure() {
        let client = client(Lane::FirstParty);
        let found = rejected(&client, "authorization: tok\u{2028}en").expect("refused");
        assert_eq!(found.header, "Authorization");
        assert_eq!(
            found.message,
            "Invalid Authorization header value from ANTHROPIC_CUSTOM_HEADERS: it contains a line or paragraph separator (U+2028) at character 4 (6 characters)."
        );
        let found = rejected(&client, "X-Api-Key: k\u{0}ey").expect("refused");
        assert_eq!(found.header, "X-Api-Key");
        let failure = found.into_error();
        let failure = failure.downcast_ref::<ApiStatusError>().expect("an API failure");
        assert_eq!(failure.names.api_error.as_deref(), Some("invalid_credential_header"));
    }

    #[test]
    fn the_user_agent_names_the_variables_it_is_built_from() {
        let mut client = client(Lane::FirstParty);
        client.entrypoint = "cli\u{201c}".into();
        let found = rejected(&client, "").expect("refused");
        assert_eq!(found.source, "User-Agent environment");
        assert!(found.message.starts_with(
            "Invalid User-Agent header value from CLAUDE_CODE_ENTRYPOINT / CLAUDE_AGENT_SDK_VERSION / CLAUDE_AGENT_SDK_CLIENT_APP: it contains a typographic quote (U+201C) at character "
        ));
        assert!(found.into_error().to_string().starts_with("Invalid request header from the environment \u{b7} Fix the environment variable \u{b7} "));
    }

    #[test]
    fn managed_rows_price_the_session_at_their_tier_and_the_multiplier_scales_list_prices() {
        let usage = Usage { input_tokens: 150_000, output_tokens: 1_000_000, cache_read_input_tokens: 0, cache_creation_input_tokens: 100_000, ..Usage::default() };
        let org = crate::model_switch::OrgPricing::compile(
            &json!({"multiplier": 2, "overrides": {"gw-model": {
                "input": 1, "output": 2, "cacheRead": 0.1, "cacheWrite": 1,
                "longPrompt": {"input": 2, "output": 4, "cacheRead": 0.2, "abovePromptTokens": 200000, "cacheWrite5m": 3, "cacheWrite1h": 6},
            }}}),
            serde_json::Map::new(),
        );
        let long = (0.15 * 2.0 + 1.0 * 4.0 + 0.1 * 3.0) * 2.0;
        assert!((cost_with(org.as_ref(), "gw-model", &usage) - long).abs() < 1e-9);
        let short = Usage { input_tokens: 50_000, ..usage.clone() };
        let base = (0.05 * 1.0 + 1.0 * 2.0 + 0.1 * 1.0) * 2.0;
        assert!((cost_with(org.as_ref(), "gw-model", &short) - base).abs() < 1e-9);
        let list = cost_with(None, "claude-opus-4-8", &usage);
        assert!((cost_with(org.as_ref(), "claude-opus-4-8", &usage) - list * 2.0).abs() < 1e-9);
    }

    #[test]
    fn the_bedrock_service_tier_rides_only_bedrock_requests() {
        use crate::api::lane::{Bedrock, BedrockAuth};
        let bedrock = Lane::Bedrock(
            Bedrock { region: "us-east-1".into(), base_url: "https://bedrock.us-east-1.amazonaws.com".into(), auth: BedrockAuth::Skip },
            None,
        );
        assert_eq!(bedrock_service_tier(&bedrock, Some("priority".into())).as_deref(), Some("priority"));
        assert_eq!(bedrock_service_tier(&bedrock, Some(String::new())), None);
        assert_eq!(bedrock_service_tier(&bedrock, None), None);
        assert_eq!(bedrock_service_tier(&Lane::Gateway, Some("priority".into())), None);
    }
}

#[cfg(test)]
mod context_authority_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::task::Poll;

    fn policy() -> Arc<Mutex<crate::permissions::PermissionPolicy>> {
        Arc::new(Mutex::new(crate::permissions::PermissionPolicy::new(
            crate::permissions::Mode::Default, &[], &[], &[], ".".into(), vec![], true,
        )))
    }

    fn isolated_authority(
        policy: Arc<Mutex<crate::permissions::PermissionPolicy>>,
        snapshot: crate::mcp::ContextSchemaSnapshot,
    ) -> ContextAuthority {
        ContextAuthority::isolated_for_test(policy, snapshot)
    }

    #[test]
    fn deny_aba_cannot_readmit_an_old_snapshot() {
        let policy = policy();
        let (snapshot, _) = crate::mcp::ContextSchemaSnapshot::isolated();
        let authority = isolated_authority(policy.clone(), snapshot);
        {
            let mut guard = policy.lock().unwrap();
            guard.deny.push(crate::permissions::Rule::parse("mcp__server__tool"));
            guard.notify_schema_rules_changed();
            guard.deny.clear();
            guard.notify_schema_rules_changed();
        }
        let mut polled = false;
        assert!(matches!(authority.poll_if_current(|| {
            polled = true;
            Poll::Ready(())
        }), Poll::Ready(Err(_))));
        assert!(!polled);
        let fresh = isolated_authority(policy, authority.snapshot.clone());
        assert_ne!(authority.cache_key(&json!({})), fresh.cache_key(&json!({})));
    }

    #[test]
    fn invalidation_stops_polling_a_held_request_or_retry() {
        let policy = policy();
        let (snapshot, _) = crate::mcp::ContextSchemaSnapshot::isolated();
        let authority = isolated_authority(policy.clone(), snapshot);
        let mut polls = 0;
        assert!(authority.poll_if_current(|| {
            polls += 1;
            Poll::<()>::Pending
        }).is_pending());
        policy.lock().unwrap().notify_schema_rules_changed();
        assert!(matches!(authority.poll_if_current(|| {
            polls += 1;
            Poll::Ready(())
        }), Poll::Ready(Err(_))));
        assert_eq!(polls, 1);
        assert!(authority.with_current(|| 123).is_none());
    }

    #[tokio::test]
    async fn mcp_invalidation_wakes_a_held_request() {
        let (snapshot, mcp) = crate::mcp::ContextSchemaSnapshot::isolated();
        let authority = isolated_authority(policy(), snapshot);
        let (started, wait) = tokio::sync::oneshot::channel();
        let held = tokio::spawn(async move {
            authority.guard(async move {
                let _ = started.send(());
                std::future::pending::<()>().await
            }).await
        });
        tokio::time::timeout(Duration::from_secs(3), wait).await.unwrap().unwrap();
        mcp.invalidate();
        assert!(tokio::time::timeout(Duration::from_secs(3), held).await.unwrap().unwrap().is_err());
    }

    async fn invalidated_http_count(response: &'static [u8]) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let policy = policy();
        let (snapshot, _) = crate::mcp::ContextSchemaSnapshot::isolated();
        let authority = isolated_authority(policy.clone(), snapshot);
        let client = ApiClient {
            http: reqwest::Client::new(),
            base_url: format!("http://{address}"),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        };
        let count = tokio::spawn(async move {
            client.count_tokens_checked(&json!({"model":"claude-haiku-5-5","messages":[]}), &authority, None).await
        });
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await.unwrap().unwrap();
        let mut request = [0; 4096];
        assert!(tokio::time::timeout(Duration::from_secs(3), socket.read(&mut request)).await.unwrap().unwrap() > 0);
        tokio::time::timeout(Duration::from_secs(3), socket.write_all(response)).await.unwrap().unwrap();
        {
            let mut guard = policy.lock().unwrap();
            guard.deny.push(crate::permissions::Rule::parse("mcp__server__tool"));
            guard.notify_schema_rules_changed();
            guard.deny.clear();
            guard.notify_schema_rules_changed();
        }
        assert!(tokio::time::timeout(Duration::from_secs(3), count).await.unwrap().unwrap().is_err());
        assert!(tokio::time::timeout(Duration::from_millis(150), listener.accept()).await.is_err());
    }

    #[tokio::test]
    async fn held_response_is_discarded_after_deny_aba() {
        invalidated_http_count(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n").await;
    }

    #[tokio::test]
    async fn retry_is_not_admitted_after_deny_aba() {
        invalidated_http_count(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy").await;
    }
}

#[cfg(test)]
mod billing_origin_tests {
    use super::*;

    #[test]
    fn provenance_is_not_serialized_and_insertions_preserve_selection() {
        let mut message = Message::user_blocks(vec![
            ContentBlock::tool_result("tool", "result", false),
            ContentBlock::text("first"),
            ContentBlock::text("second"),
        ]);
        assert!(matches!(message.billing_origin, BillingOrigin::User(Some(1))));
        message.insert_meta_block(0, ContentBlock::text("reminder"));
        assert!(matches!(message.clone().billing_origin, BillingOrigin::User(Some(2))));
        let wire = serde_json::to_value(&message).unwrap();
        assert!(wire.get("billing_origin").is_none());
        assert_eq!(wire["content"][2]["text"], "first");
        let decoded: Message = serde_json::from_value(wire).unwrap();
        assert!(matches!(decoded.billing_origin, BillingOrigin::Meta));
    }

    #[test]
    fn image_and_document_blocks_round_trip_without_changing_payload() {
        for block in [
            json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="},"cache_control":{"type":"ephemeral"}}),
            json!({"type":"image","source":{"type":"url","url":"https://example.invalid/image.png"}}),
            json!({"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="},"title":"Report","context":"context","citations":{"enabled":true}}),
            json!({"type":"document","source":{"type":"text","media_type":"text/plain","data":"body"}}),
        ] {
            let parsed: ContentBlock = serde_json::from_value(block.clone()).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), block);
        }
        assert!(serde_json::from_value::<ContentBlock>(json!({"type":"image"})).is_err());
        assert!(serde_json::from_value::<ContentBlock>(json!({"type":"text"})).is_err());
        assert!(serde_json::from_value::<ContentBlock>(json!({"type":"tool_use","id":"x"})).is_err());
    }

    #[test]
    fn no_text_is_an_eligible_origin() {
        let message = Message::user_blocks(vec![ContentBlock::tool_result("tool", "result", false)]);
        assert!(matches!(message.billing_origin, BillingOrigin::User(None)));
        assert!(matches!(Message::user("").billing_origin, BillingOrigin::User(Some(0))));
        assert!(matches!(Message::system("system").billing_origin, BillingOrigin::Meta));
        assert!(matches!(Message::assistant_blocks(vec![]).billing_origin, BillingOrigin::Meta));
    }
}

#[cfg(test)]
mod sticky_refusal_tests {
    use super::*;

    #[test]
    fn reset_starts_refusals_over_and_isolates_stale_scopes() {
        let client = client();
        client.replace_session_id("old").unwrap();
        client.recovery.lock().unwrap().sticky = StickyRefusals { display: true, thinking_token_count: true, system_turns: true };
        let old = client.request_scope().unwrap();
        assert!(client.system_turns_refused(&old));
        {
            let mut identity = client.session_identity_guard().unwrap();
            *identity = Some("new".into());
            identity.reset_classifier_beta();
        }
        let new = client.request_scope().unwrap();
        let fresh = client.sticky_refusals(Some(&new));
        assert!(!fresh.display && !fresh.thinking_token_count && !fresh.system_turns);
        let stale = client.sticky_refusals(Some(&old));
        assert!(stale.display && stale.thinking_token_count && stale.system_turns);
        assert!(!client.scope_is_current(&client.recovery.lock().unwrap(), &old));
        assert!(client.scope_is_current(&client.recovery.lock().unwrap(), &new));
    }

    #[test]
    fn compaction_notice_goes_to_the_next_current_query_once() {
        let client = client();
        client.replace_session_id("session").unwrap();
        let before = client.request_scope().unwrap();
        {
            let mut identity = client.session_identity_guard().unwrap();
            identity.reset_classifier_beta();
            identity.arm_context_compacted("manual");
        }
        assert_eq!(client.take_context_compacted(Some(&before)), None);
        let after = client.request_scope().unwrap();
        assert_eq!(client.take_context_compacted(Some(&after)), Some("manual"));
        assert_eq!(client.take_context_compacted(Some(&after)), None);
        client.session_identity_guard().unwrap().arm_context_compacted("auto");
        {
            let mut identity = client.session_identity_guard().unwrap();
            *identity = Some("cleared".into());
            identity.reset_classifier_beta();
        }
        assert_eq!(client.take_context_compacted(None), None);
    }

    #[test]
    fn the_query_after_a_compaction_names_the_answer_before_it() {
        let client = client();
        client.replace_session_id("session").unwrap();
        let mut request = MessagesRequest {
            model: "claude-opus-5-5".into(),
            messages: Vec::new(),
            cache_breakpoints: true,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: false,
            bare: false,
            system: vec![SystemBlock::text("x-anthropic-billing-header: cc_version=2.1.337.abc; cc_entrypoint=cli; cch=00000; cc_prompt_index=3; cc_turn_index=2;")],
            tools: None,
            metadata: None,
            scope: None,
            max_tokens: 64,
            thinking: None,
            context_management: None,
            context_hint: None,
            safeguards: None,
            output_config: None,
            diagnostics: None,
            stream: true,
            temperature: None,
            prompt_id: None,
            cache_ttl_1h: false,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        };
        let start = |id: &str| StreamEvent::MessageStart { id: id.into(), usage: Usage::default(), model: String::new(), raw_usage: json!({}), raw_message: json!({}), whole: false };
        client.note_main_response(&request, &start("msg_01Abc"));
        client.session_identity_guard().unwrap().arm_context_compacted("auto");
        let previous = client.take_response_before_compaction().unwrap();
        assert_eq!(previous, PreviousResponse { message_id: "msg_01Abc".into(), position: Some((3, 2)) });
        assert_eq!(client.take_response_before_compaction(), None);
        assert_eq!(
            with_previous_response("x-anthropic-billing-header: cc_version=v; cc_entrypoint=cli;", &previous),
            "x-anthropic-billing-header: cc_version=v; cc_entrypoint=cli; cc_prev_msg=msg_01Abc; cc_prev_prompt_index=3; cc_prev_turn_index=2;"
        );
        let odd = PreviousResponse { message_id: "msg-1".into(), position: Some((0, 0)) };
        assert_eq!(with_previous_response("h;", &odd), "h;");
        request.cache_breakpoints = false;
        client.note_main_response(&request, &start("msg_side"));
        assert_eq!(client.recovery.lock().unwrap().last_main_response.as_ref().map(|r| r.message_id.as_str()), Some("msg_01Abc"));
    }

    #[tokio::test]
    async fn a_held_compaction_stops_once_its_login_changed() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut client = client();
        client.base_url = format!("http://{}", listener.local_addr().unwrap());
        let request = MessagesRequest {
            model: "claude-haiku-5-5".into(),
            messages: vec![Message::user("hi")],
            cache_breakpoints: false,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: false,
            bare: false,
            system: Vec::new(),
            tools: None,
            metadata: None,
            scope: None,
            max_tokens: 64,
            thinking: None,
            context_management: None,
            context_hint: None,
            safeguards: None,
            output_config: None,
            diagnostics: None,
            stream: true,
            temperature: None,
            prompt_id: None,
            cache_ttl_1h: false,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        };
        let mut attempted = false;
        let held = send_on_noted_login(Some("account/org".into()), client.stream(&request, None, |_, _| {
            attempted = true;
            Ok(())
        }, |_| {}))
        .await;
        assert_eq!(held.unwrap_err().to_string(), LOGIN_CHANGED_SINCE_REPLY);
        assert!(!attempted);
        let free = client.stream(&request, None, |_, _| Err(anyhow!("sent")), |_| {}).await;
        assert_eq!(free.unwrap_err().to_string(), "sent");
    }

    fn client() -> ApiClient {
        ApiClient {
            http: reqwest::Client::new(),
            base_url: "http://127.0.0.1:1".into(),
            lane: Lane::FirstParty,
            credential: Credential::shared(Some(Auth::ApiKey("dummy".into()))),
            refresh_lock: Default::default(),
            model: "claude-haiku-5-5".into(),
            entrypoint: "cli".into(),
            print_mode: false,
            agent_id: None,
            parent_agent_id: None,
            query_label: None,
            io: None,
            classifier_probe: Default::default(),
            recovery: Default::default(),
        }
    }
}

#[cfg(test)]
mod task_budget_tests {
    use super::{request_betas, Message, MessagesRequest, TaskBudget, Usage};

    fn request(output_config: Option<serde_json::Value>) -> MessagesRequest {
        MessagesRequest {
            model: "claude-opus-5-5".into(),
            messages: vec![Message::user("hi")],
            cache_breakpoints: false,
            compaction: None,
            prompt_suggestion: false,
            fold_system: false,
            auto_mode: false,
            bare: false,
            system: Vec::new(),
            tools: None,
            metadata: None,
            scope: None,
            max_tokens: 64,
            thinking: None,
            context_management: None,
            context_hint: None,
            safeguards: None,
            output_config,
            diagnostics: None,
            stream: true,
            temperature: None,
            prompt_id: None,
            cache_ttl_1h: false,
            skip_cache_write: false,
            refusal_fallback: None,
            fallback_credit_lane: false,
            fallback_model: None,
        }
    }

    #[test]
    fn compaction_keeps_server_check_but_not_interactive_auto_beta() {
        let mut query = request(None);
        query.auto_mode = true;
        let ordinary = request_betas(&query);
        query.compaction = Some("manual");
        let compact = request_betas(&query);
        assert!(ordinary.iter().any(|beta| beta == "afk-mode-2026-01-31"));
        assert!(!compact.iter().any(|beta| beta == "afk-mode-2026-01-31"));
        assert!(compact.iter().any(|beta| beta == super::DANGEROUS_TOOL_USE));
    }

    #[test]
    fn the_first_request_names_only_the_total() {
        let budget = TaskBudget { total: 64_000, remaining: None };
        assert_eq!(budget.field(), serde_json::json!({"type": "tokens", "total": 64_000}));
        let spent = budget.spend(&Usage { input_tokens: 1_000, output_tokens: 500, ..Usage::default() });
        assert_eq!(spent.field(), serde_json::json!({"type": "tokens", "total": 64_000, "remaining": 62_500}));
        let overspent = spent.spend(&Usage { input_tokens: 90_000, output_tokens: 1, ..Usage::default() });
        assert_eq!(overspent.remaining, Some(0));
    }

    #[test]
    fn the_budget_beta_rides_only_a_request_that_carries_it() {
        let budget = TaskBudget { total: 64_000, remaining: None };
        let with = request(Some(serde_json::json!({"task_budget": budget.field()})));
        let betas = request_betas(&with);
        assert!(betas.iter().any(|beta| beta == "task-budgets-2026-03-13"));
        assert!(!betas.iter().any(|beta| beta == "effort-2025-11-24"));

        let with_effort = request(Some(serde_json::json!({
            "effort": "high",
            "task_budget": budget.field(),
        })));
        let betas = request_betas(&with_effort);
        let effort_at = betas.iter().position(|beta| beta == "effort-2025-11-24").expect("effort");
        let budget_at = betas.iter().position(|beta| beta == "task-budgets-2026-03-13").expect("budget");
        assert!(effort_at < budget_at, "the budget beta follows the effort beta");

        let without = request(Some(serde_json::json!({"effort": "high"})));
        assert!(!request_betas(&without).iter().any(|beta| beta == "task-budgets-2026-03-13"));
    }
}

#[cfg(test)]
mod delegated_server_gate_tests {
    use super::{delegated_provider_allowed, gateway_override_holds, route_check_hint, runner_route_refused, server_check_refusal_applies, unprojected_switch, ApiNames, ApiStatusError, RouteFailure, RouteMarks};
    use serde_json::json;

    #[test]
    fn a_refused_route_names_who_can_let_the_server_check_through() {
        let error = |status: u16, message: &str, request_id: Option<&str>| ApiStatusError {
            status,
            text: String::new(),
            message: message.to_string(),
            attempt: 1,
            request_id: request_id.map(str::to_string),
            quota_limits: None,
            rate_limit_announced: false,
            error_type: None,
            names: ApiNames::default(),
        };
        let full = "If a proxy or gateway on your network rejects auto mode's server-side safety check, ask whoever runs it to let the check through. Until then, CLAUDE_CODE_AUTO_MODE_SERVER=0 stops Claude Code from asking for it. Start Claude Code again after you set it.";
        assert_eq!(route_check_hint(&RouteFailure::Socket(Some("ECONNRESET")), true, false).as_deref(), Some(full));
        assert_eq!(
            route_check_hint(&RouteFailure::Socket(Some("EPIPE")), true, true).as_deref(),
            Some("If a proxy or gateway on your network rejects auto mode's server-side safety check, ask whoever runs it to let the check through.")
        );
        assert_eq!(route_check_hint(&RouteFailure::Status(&error(502, "Bad Gateway", None)), true, false).as_deref(), Some(full));
        assert_eq!(route_check_hint(&RouteFailure::Status(&error(500, "boom", Some("req_1"))), true, false), None);
        assert_eq!(route_check_hint(&RouteFailure::Status(&error(529, "Overloaded", None)), true, false), None);
        assert_eq!(route_check_hint(&RouteFailure::Status(&error(503, r#"{"type":"overloaded_error"}"#, None)), true, false), None);
        assert_eq!(route_check_hint(&RouteFailure::Status(&error(403, "Forbidden", None)), true, false), None);
        assert_eq!(route_check_hint(&RouteFailure::Socket(Some("ETIMEDOUT")), true, false), None);
        assert_eq!(route_check_hint(&RouteFailure::Socket(Some("ECONNRESET")), false, false), None);
    }

    #[test]
    fn a_self_hosted_runner_names_a_route_that_refuses_the_check() {
        let answer = |status: u16, body: &str| super::error_class::Answer::new(status, body, false);
        let none = RouteMarks::default();
        assert!(runner_route_refused(&answer(502, "<html>"), None, none, true, true));
        assert!(runner_route_refused(&answer(403, "Forbidden"), None, none, true, true));
        assert!(!runner_route_refused(&answer(502, "Bad Gateway"), None, none, false, true));
        assert!(!runner_route_refused(&answer(502, "Bad Gateway"), None, none, true, false));
        assert!(!runner_route_refused(&answer(404, "Not Found"), None, none, true, true));
        assert!(!runner_route_refused(&answer(500, "boom"), Some("req_011abc"), none, true, true));
        assert!(!runner_route_refused(&answer(400, r#"{"request_id":"req_1","error":{}}"#), None, none, true, true));
        assert!(!runner_route_refused(&answer(400, r#"{"error":{"type":"invalid_request_error","details":{"error_code":"x"}}}"#), None, none, true, true));
        assert!(!runner_route_refused(&answer(400, r#"{"error":{"details":{"error_code":null}}}"#), None, none, true, true));
        assert!(!runner_route_refused(&answer(400, r#"{"error":{"type":"billing_error"}}"#), None, none, true, true));
        assert!(!runner_route_refused(&answer(529, "Overloaded"), None, none, true, true));
        assert!(!runner_route_refused(&answer(403, r#"{"type":"error","error":{"type":"permission_error","message":"no model:claude-x"}}"#), None, none, true, true));
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut map = reqwest::header::HeaderMap::new();
            for (name, value) in pairs {
                map.insert(*name, reqwest::header::HeaderValue::from_static(value));
            }
            map
        };
        let denied = RouteMarks::of(&headers(&[("x-deny-reason", "host_not_allowed")]), true);
        assert!(!runner_route_refused(&answer(403, "Forbidden"), None, denied, true, true));
        let proxy = RouteMarks::of(&headers(&[("x-proxy-error", "blocked-by-allowlist")]), false);
        assert!(!runner_route_refused(&answer(502, "Bad Gateway"), None, proxy, true, true));
        let edge = RouteMarks::of(&headers(&[("cf-ray", "8a1b2c3d4e5f-SJC")]), true);
        assert!(!runner_route_refused(&answer(403, "Forbidden"), None, edge, true, true));
        let custom_edge = RouteMarks::of(&headers(&[("cf-ray", "8a1b2c3d4e5f-SJC")]), false);
        assert!(runner_route_refused(&answer(403, "Forbidden"), None, custom_edge, true, true));
    }

    #[test]
    fn provider_and_vertex_region_admission() {
        let regions = vec!["US-EAST5".to_string(), "europe-west1".to_string()];
        assert!(delegated_provider_allowed("bedrock, vertex@us-east5@europe-west1", "vertex", &regions));
        assert!(!delegated_provider_allowed("vertex@us-east5", "vertex", &regions));
        assert!(delegated_provider_allowed("bedrock,mantle", "bedrock", &[]));
        assert!(!delegated_provider_allowed("bedrock@us-east-1", "bedrock", &[]));
        assert!(!delegated_provider_allowed("mantle", "bedrock", &[]));
    }

    #[test]
    fn refused_server_check_does_not_fall_back_locally() {
        assert!(server_check_refusal_applies(true, false, true));
        assert!(!server_check_refusal_applies(true, false, false));
        assert!(!server_check_refusal_applies(true, true, true));
        assert!(!server_check_refusal_applies(false, false, true));
    }

    #[test]
    fn a_gateway_keeps_the_server_check_only_when_the_switch_and_the_organization_allow_it() {
        let none = |_: &str| false;
        let betas_off = |name: &str| name == "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS";
        let both = |name: &str| matches!(name, "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS" | "CLAUDE_CODE_AUTO_MODE_SERVER");
        assert!(gateway_override_holds(Some(true), true, none, false, false, true, false));
        assert!(!gateway_override_holds(Some(true), true, betas_off, false, false, true, false));
        assert!(gateway_override_holds(Some(true), true, both, false, false, true, false));
        assert!(!gateway_override_holds(Some(true), true, none, true, true, true, false));
        assert!(!gateway_override_holds(Some(true), true, both, true, false, true, false));
        assert!(gateway_override_holds(Some(true), true, both, true, true, true, false));
        assert!(!gateway_override_holds(Some(true), true, none, false, false, false, false));
        assert!(!gateway_override_holds(Some(true), true, none, false, false, true, true));
        assert!(!gateway_override_holds(None, true, none, false, false, true, false));
        assert!(!gateway_override_holds(Some(true), false, none, false, false, true, false));

        let project_only = vec![("projectSettings".to_string(), json!({"env": {"CLAUDE_CODE_AUTO_MODE_SERVER": "1"}}))];
        assert_eq!(unprojected_switch(&project_only, || Some(true)), None);
        let user_too = vec![
            ("userSettings".to_string(), json!({"env": {"CLAUDE_CODE_AUTO_MODE_SERVER": "1"}})),
            ("projectSettings".to_string(), json!({"env": {"CLAUDE_CODE_AUTO_MODE_SERVER": "0"}})),
        ];
        assert_eq!(unprojected_switch(&user_too, || Some(false)), Some(true));
        assert_eq!(unprojected_switch(&[], || Some(true)), Some(true));
    }
}

pub const NOTIFICATION_PREFERENCES_PATH: &str = "/api/claude_code/notification/preferences";

const NOTIFICATION_PREFERENCES_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PushReachability {
    pub has_active_channel: bool,
    pub platforms: Vec<String>,
    pub most_recent_token_refresh: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationPreferences {
    pub agent_push_enabled: Option<bool>,
    pub input_needed_enabled: Option<bool>,
    pub push_reachability: Option<PushReachability>,
}

pub fn notification_preferences_patch_body(
    agent_push: Option<bool>,
    input_needed: Option<bool>,
) -> Option<Value> {
    let mut feature_preference = serde_json::Map::new();
    if let Some(enabled) = agent_push {
        feature_preference.insert("bogosort".into(), json!({ "enable_push": enabled }));
    }
    if let Some(enabled) = input_needed {
        feature_preference.insert("code_requires_action".into(), json!({ "enable_push": enabled }));
    }
    if feature_preference.is_empty() {
        return None;
    }
    Some(json!({ "preferences": { "feature_preference": feature_preference } }))
}

pub fn parse_notification_preferences(body: &Value) -> NotificationPreferences {
    let feature = body.pointer("/preferences/feature_preference");
    let agent_push_enabled = feature
        .and_then(|node| node.pointer("/bogosort/enable_push"))
        .and_then(Value::as_bool);
    let input_needed_enabled = feature
        .and_then(|node| node.pointer("/code_requires_action/enable_push"))
        .and_then(Value::as_bool);
    let push_reachability = body.get("push_reachability").and_then(|node| {
        let has_active_channel = node.get("has_active_channel").and_then(Value::as_bool)?;
        let platforms = node
            .get("platforms")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let most_recent_token_refresh = node
            .get("most_recent_token_refresh")
            .and_then(Value::as_str)
            .map(str::to_string);
        Some(PushReachability {
            has_active_channel,
            platforms,
            most_recent_token_refresh,
        })
    });
    NotificationPreferences {
        agent_push_enabled,
        input_needed_enabled,
        push_reachability,
    }
}

fn read_notification_preferences_local() -> (Option<bool>, Option<bool>) {
    let sources = crate::config::settings_sources();
    let global = crate::config::read_global_root();
    let user_fallback = sources.is_empty().then(crate::config::read_config_root);
    let read = |key: &str| {
        sources
            .iter()
            .rev()
            .find_map(|(_, src)| src.get(key).and_then(Value::as_bool))
            .or_else(|| user_fallback.as_ref().and_then(|u| u.get(key).and_then(Value::as_bool)))
            .or_else(|| global.get(key).and_then(Value::as_bool))
    };
    (read("agentPushNotifEnabled"), read("inputNeededNotifEnabled"))
}

fn notification_prefs_oauth_token(base: &str) -> Option<String> {
    if crate::config::essential_traffic_only() {
        return None;
    }
    let third_party = [
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY",
        "CLAUDE_CODE_USE_ANTHROPIC_AWS",
        "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
        "CLAUDE_CODE_USE_MANTLE",
        "CLAUDE_CODE_USE_GATEWAY",
    ]
    .iter()
    .any(|var| crate::config::env_flag(var) == Some(true));
    if third_party || !credential_origin::matches(&crate::oauth::endpoints().ok()?.base_api_url, base) {
        return None;
    }
    let stored = crate::oauth::load()?;
    if stored.access_token.is_empty() || !stored.scopes.iter().any(|scope| scope == "user:inference") {
        return None;
    }
    Some(stored.access_token)
}

fn notification_prefs_base_url() -> String {
    std::env::var("ANTHROPIC_BASE_URL")
        .ok()
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
}

async fn patch_notification_preferences_with(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
    body: &Value,
) -> Result<(), String> {
    let url = format!("{}{NOTIFICATION_PREFERENCES_PATH}", base_url.trim_end_matches('/'));
    let response = client
        .patch(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-beta", "oauth-2025-04-20")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/plain, */*")
        .header("user-agent", format!("claude-cli/{} (external, cli)", crate::config::VERSION))
        .timeout(NOTIFICATION_PREFERENCES_TIMEOUT)
        .json(body)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    Ok(())
}

pub async fn patch_notification_preferences(base_url: &str, token: &str, body: &Value) -> Result<(), String> {
    patch_notification_preferences_with(&crate::cloud::http_client(), base_url, token, body).await
}

async fn fetch_notification_preferences_with(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
) -> Result<NotificationPreferences, String> {
    let url = format!("{}{NOTIFICATION_PREFERENCES_PATH}", base_url.trim_end_matches('/'));
    let response = client
        .get(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-beta", "oauth-2025-04-20")
        .header("accept", "application/json, text/plain, */*")
        .header("user-agent", format!("claude-cli/{} (external, cli)", crate::config::VERSION))
        .timeout(NOTIFICATION_PREFERENCES_TIMEOUT)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    let body: Value = response.json().await.map_err(|error| error.to_string())?;
    Ok(parse_notification_preferences(&body))
}

pub async fn fetch_notification_preferences(base_url: &str, token: &str) -> Result<NotificationPreferences, String> {
    fetch_notification_preferences_with(&crate::cloud::http_client(), base_url, token).await
}

pub fn sync_notification_preferences_background() {
    let base_url = notification_prefs_base_url();
    let Some(token) = notification_prefs_oauth_token(&base_url) else {
        return;
    };
    let (agent_push, input_needed) = read_notification_preferences_local();
    let Some(body) = notification_preferences_patch_body(agent_push, input_needed) else {
        return;
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            match patch_notification_preferences(&base_url, &token, &body).await {
                Ok(()) => crate::skills::debug_log_line("[notif-prefs] notif_prefs_patch_ok"),
                Err(error) => crate::skills::debug_log_line(&format!("[notif-prefs] notif_prefs_patch_failed: {error}")),
            }
        });
    }
}

pub async fn hydrate_notification_preferences() -> Option<NotificationPreferences> {
    let base_url = notification_prefs_base_url();
    let token = notification_prefs_oauth_token(&base_url)?;
    let prefs = match fetch_notification_preferences(&base_url, &token).await {
        Ok(prefs) => prefs,
        Err(error) => {
            crate::skills::debug_log_line(&format!("[notif-prefs] notif_prefs_hydrate_skipped: {error}"));
            return None;
        }
    };
    let (local_agent, local_input) = read_notification_preferences_local();
    let seed_agent = local_agent.is_none().then_some(prefs.agent_push_enabled).flatten();
    let seed_input = local_input.is_none().then_some(prefs.input_needed_enabled).flatten();
    if seed_agent.is_some() || seed_input.is_some() {
        let _ = crate::config::transact_user_settings(|object| {
            if let Some(enabled) = seed_agent {
                crate::config::set_path_in(object, &["agentPushNotifEnabled"], Some(Value::Bool(enabled)));
            }
            if let Some(enabled) = seed_input {
                crate::config::set_path_in(object, &["inputNeededNotifEnabled"], Some(Value::Bool(enabled)));
            }
            Ok(())
        });
    }
    Some(prefs)
}

#[cfg(test)]
mod notification_preferences_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn patch_body_matches_reference_feature_preference_schema() {
        assert_eq!(notification_preferences_patch_body(None, None), None);
        assert_eq!(
            notification_preferences_patch_body(Some(true), None),
            Some(json!({
                "preferences": {
                    "feature_preference": {
                        "bogosort": { "enable_push": true }
                    }
                }
            }))
        );
        assert_eq!(
            notification_preferences_patch_body(None, Some(false)),
            Some(json!({
                "preferences": {
                    "feature_preference": {
                        "code_requires_action": { "enable_push": false }
                    }
                }
            }))
        );
        assert_eq!(
            notification_preferences_patch_body(Some(false), Some(true)),
            Some(json!({
                "preferences": {
                    "feature_preference": {
                        "bogosort": { "enable_push": false },
                        "code_requires_action": { "enable_push": true }
                    }
                }
            }))
        );
    }

    #[test]
    fn parse_reads_feature_preferences_and_reachability() {
        let parsed = parse_notification_preferences(&json!({
            "account_id": "acct_1",
            "preferences": {
                "feature_preference": {
                    "bogosort": { "enable_push": true, "enable_email": false },
                    "code_requires_action": { "enable_push": false }
                }
            },
            "push_reachability": {
                "has_active_channel": true,
                "platforms": ["ios", "android"],
                "most_recent_token_refresh": "2026-12-12T00:00:00Z"
            }
        }));
        assert_eq!(parsed.agent_push_enabled, Some(true));
        assert_eq!(parsed.input_needed_enabled, Some(false));
        assert_eq!(
            parsed.push_reachability,
            Some(PushReachability {
                has_active_channel: true,
                platforms: vec!["ios".into(), "android".into()],
                most_recent_token_refresh: Some("2026-12-12T00:00:00Z".into()),
            })
        );
        assert_eq!(parse_notification_preferences(&json!({})), NotificationPreferences::default());
    }

    #[tokio::test]
    async fn patch_and_get_send_expected_method_path_headers_and_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for index in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let read = socket.read(&mut buf).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..read]);
                    if let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_str = String::from_utf8_lossy(&raw[..split]);
                        let content_len = header_str
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= split + 4 + content_len {
                            break;
                        }
                    }
                }
                captured.push(String::from_utf8_lossy(&raw).into_owned());
                let response = if index == 0 {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
                } else {
                    let payload = r#"{"preferences":{"feature_preference":{"bogosort":{"enable_push":true},"code_requires_action":{"enable_push":false}}}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    )
                };
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            captured
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://{address}");
        let body = notification_preferences_patch_body(Some(true), Some(false)).unwrap();
        patch_notification_preferences_with(&client, &base, "tok-secret", &body).await.unwrap();
        let fetched = fetch_notification_preferences_with(&client, &base, "tok-secret").await.unwrap();
        assert_eq!(fetched.agent_push_enabled, Some(true));
        assert_eq!(fetched.input_needed_enabled, Some(false));
        let requests = server.await.unwrap();
        assert!(requests[0].starts_with("PATCH /api/claude_code/notification/preferences HTTP/1.1"));
        assert!(requests[0].to_ascii_lowercase().contains("authorization: bearer tok-secret"));
        assert!(requests[0].to_ascii_lowercase().contains("anthropic-beta: oauth-2025-04-20"));
        let sent_json: Value = serde_json::from_str(requests[0].split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(sent_json, body);
        assert!(requests[1].starts_with("GET /api/claude_code/notification/preferences HTTP/1.1"));
        assert!(requests[1].to_ascii_lowercase().contains("authorization: bearer tok-secret"));
    }
}

#[cfg(test)]
mod answering_organization_tests {
    use super::*;

    #[test]
    fn an_answers_organization_header_names_the_answering_organization() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("anthropic-organization-id", reqwest::header::HeaderValue::from_static("org-b"));
        observe_answering_organization(&headers);
        assert_eq!(answering_organization().as_deref(), Some("org-b"));
        headers.insert("anthropic-organization-id", reqwest::header::HeaderValue::from_static(""));
        observe_answering_organization(&headers);
        assert_eq!(answering_organization().as_deref(), Some("org-b"));
    }
}

#[cfg(test)]
mod pairing_and_cost_tests {
    use super::*;

    #[test]
    fn bash_continuation_uses_the_recorded_parameter_order() {
        let mut messages = vec![json!({"role":"assistant","content":[{"type":"tool_use","name":"Bash","id":"b",
            "input":{"command":"pwd","timeout":2400000,"description":"Check directory"}}]})];
        normalize_tool_results(&mut messages);
        assert_eq!(messages[0]["content"][0]["input"].to_string(),
            r#"{"command":"pwd","description":"Check directory","timeout":2400000}"#);
    }

    #[test]
    fn an_unanswered_call_gets_the_missing_result_placeholder() {
        let mut messages = vec![
            json!({"role": "user", "content": [{"type": "text", "text": "go"}]}),
            json!({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Read", "input": {}}]}),
            json!({"role": "user", "content": [{"type": "text", "text": "next"}]}),
        ];
        repair_tool_pairing(&mut messages);
        assert_eq!(messages[2]["content"][0], json!({"type": "tool_result", "tool_use_id": "a", "content": "[Tool result missing due to internal error]", "is_error": true}));
        assert_eq!(messages[2]["content"][1]["text"], "next");
    }

    #[test]
    fn orphans_and_repeats_are_dropped_and_a_lone_orphan_turn_says_so() {
        let mut messages = vec![
            json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "gone", "content": "x"}]}),
            json!({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Read", "input": {}}]}),
            json!({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "a", "content": "1"},
                {"type": "tool_result", "tool_use_id": "a", "content": "2"},
                {"type": "tool_result", "tool_use_id": "z", "content": "3"},
            ]}),
            json!({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Read", "input": {}}]}),
        ];
        repair_tool_pairing(&mut messages);
        assert_eq!(messages[0]["content"], json!([{"type": "text", "text": "[Orphaned tool result removed due to conversation resume]"}]));
        assert_eq!(messages[2]["content"], json!([{"type": "tool_result", "tool_use_id": "a", "content": "1"}]));
        assert_eq!(messages[3]["content"], json!([{"type": "text", "text": "[Tool use interrupted]"}]));
    }

    #[test]
    fn pairing_is_local_to_the_turn_and_preserves_both_orders() {
        let mut messages = vec![
            json!({"role":"assistant","content":[{"type":"tool_use","id":"old"}]}),
            json!({"role":"user","content":[{"type":"tool_result","tool_use_id":"old"}]}),
            json!({"role":"assistant","content":[
                {"type":"tool_use","id":"z"}, {"type":"thinking"}, {"type":"tool_use","id":"old"},
                {"type":"redacted_thinking"}, {"type":"tool_use","id":"y"}, {"type":"tool_use","id":"a"},
                {"type":"tool_use","id":"b"}
            ]}),
            json!({"role":"user","content":[
                {"type":"tool_result","tool_use_id":"b","content":"first"}, {"type":"text","text":"between"},
                {"type":"tool_result","tool_use_id":"old"}, {"type":"tool_result","tool_use_id":"y"},
                {"type":"tool_result","tool_use_id":"b","content":"second"}
            ]}),
        ];
        repair_tool_pairing(&mut messages);
        assert_eq!(messages[2]["content"][2], text_block(TOOL_USE_REMOVED));
        assert_eq!(messages[3]["content"], json!([
            {"type":"tool_result","tool_use_id":"z","content":TOOL_RESULT_MISSING,"is_error":true},
            {"type":"tool_result","tool_use_id":"a","content":TOOL_RESULT_MISSING,"is_error":true},
            {"type":"tool_result","tool_use_id":"b","content":"first"}, {"type":"text","text":"between"},
            {"type":"tool_result","tool_use_id":"y"}
        ]));
    }

    #[test]
    fn a_paired_history_is_left_as_it_is() {
        let original = vec![
            json!({"role": "user", "content": "hi"}),
            json!({"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "Read", "input": {}}]}),
            json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": "ok"}]}),
            json!({"role": "assistant", "content": "done"}),
        ];
        let mut messages = original.clone();
        repair_tool_pairing(&mut messages);
        assert_eq!(messages, original);
    }

    #[test]
    fn cut_short_errors_use_the_exact_wording() {
        assert_eq!(output_cut_error_text(CONTEXT_WINDOW_CUT, 32_000, false), "API Error: The model has reached its context window limit.");
        assert_eq!(
            output_cut_error_text("max_tokens", 128_000, true),
            "API Error: Claude's response exceeded the 64000 output token maximum for a request sent without streaming. The CLAUDE_CODE_MAX_OUTPUT_TOKENS environment variable cannot raise this limit."
        );
        assert_eq!(output_cut_error_text("max_tokens", 32_000, true), max_output_error_text(32_000));
        assert_eq!(malformed_tool_use_error().to_string(), "The model's tool call could not be parsed (retry also failed).");
    }

    #[test]
    fn hour_writes_web_searches_and_us_geography_are_priced() {
        let usage = parse_usage(Some(&json!({
            "input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 1_000_000,
            "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 1_000_000},
            "server_tool_use": {"web_search_requests": 3},
            "output_tokens_details": {"thinking_tokens": 7},
            "inference_geo": "us",
        })));
        assert_eq!((usage.thinking_tokens, usage.web_search_requests, usage.cache_creation_split()), (7, 3, (0, 1_000_000)));
        let (_, _, _, write) = model_prices("claude-sonnet-4-5");
        let cost = cost_with(None, "claude-sonnet-4-5", &usage);
        assert!((cost - (write * 1.6 * 1.1 + 0.03)).abs() < 1e-9, "{cost}");
    }

    #[test]
    fn redacted_thinking_and_server_tool_blocks_are_parsed() {
        let start = |block: Value| parse_stream_event(&json!({"type": "content_block_start", "index": 0, "content_block": block}));
        assert!(matches!(start(json!({"type": "redacted_thinking", "data": "abc"})), Some(StreamEvent::BlockStart { block: ContentBlock::RedactedThinking { data }, .. }) if data == "abc"));
        assert!(matches!(start(json!({"type": "server_tool_use", "id": "s", "name": "advisor", "input": {}})), Some(StreamEvent::BlockStart { block: ContentBlock::ServerToolUse { .. }, .. })));
        assert!(matches!(start(json!({"type": "advisor_tool_result", "tool_use_id": "s", "content": {"type": "advisor_result"}})), Some(StreamEvent::BlockStart { block: ContentBlock::AdvisorToolResult { .. }, .. })));
    }
}
