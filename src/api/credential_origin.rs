use reqwest::Url;
use serde_json::Value;

use crate::config;
use super::DEFAULT_BASE_URL;

// Parse both sides with the same URL parser as the transport. Paths may
// differ, but credentials must never cross schemes, hosts or effective ports.
fn endpoint(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    allowed_endpoint(&url).then_some(url)
}

pub(crate) fn allowed_endpoint(url: &Url) -> bool {
    let Some(host) = url.host_str() else { return false };
    let local = host == "localhost" || host == "[::1]"
        || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
    url.username().is_empty() && url.password().is_none()
        && (url.scheme() == "https" || url.scheme() == "http" && local)
}

pub(crate) fn valid_base(value: &str) -> bool {
    endpoint(value).is_some_and(|url| url.query().is_none() && url.fragment().is_none())
}

pub(crate) fn matches(base: &str, destination: &str) -> bool {
    let (Some(expected), Some(actual)) = (endpoint(base), endpoint(destination)) else { return false };
    expected.query().is_none() && expected.fragment().is_none() && expected.origin() == actual.origin()
}

// A custom endpoint alone is not permission to forward an unrelated key.
// Require the same trusted settings layer (or the launch environment) to
// supply both the endpoint and the credential.
pub(super) fn paired(base: &str, name: &str, value: &str) -> bool {
    if matches(DEFAULT_BASE_URL, base) {
        return true;
    }
    paired_at("ANTHROPIC_BASE_URL", base, name, value)
}

fn is_helper(name: &str) -> bool {
    matches!(name, "apiKeyHelper" | super::custom_headers_helper::SETTING)
}

pub(super) fn paired_at(variable: &str, base: &str, name: &str, value: &str) -> bool {
    if !is_helper(name)
        && config::launch_env(variable).is_some_and(|url| matches(&url, base))
        && config::launch_env(name).as_deref() == Some(value)
    {
        return true;
    }
    config::with_settings_sources(|sources| paired_setting(sources, variable, base, name, value))
}

fn paired_setting(sources: &[(String, Value)], variable: &str, base: &str, name: &str, value: &str) -> bool {
    sources.iter().any(|(source, settings)| {
        if !matches!(source.as_str(), "userSettings" | "flagSettings" | "policySettings") {
            return false;
        }
        let credential = if is_helper(name) {
            settings.get(name)
        } else {
            settings.get("env").and_then(|env| env.get(name))
        };
        credential.and_then(Value::as_str) == Some(value)
            && settings.get("env").and_then(|env| env.get(variable)).and_then(Value::as_str).is_some_and(|url| matches(url, base))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compares_parsed_https_origins_and_allows_explicit_local_endpoints() {
        assert!(matches(DEFAULT_BASE_URL, "https://API.ANTHROPIC.COM:443/v1/messages?beta=true"));
        for other in [
            "https://api.anthropic.com.example.invalid", "https://api.anthropic.com:8443",
            "https://api.anthropic.com@example.invalid", "https://user@api.anthropic.com",
            "http://api.anthropic.com", "not a URL",
        ] {
            assert!(!matches(DEFAULT_BASE_URL, other));
        }
        assert!(!valid_base("https://example.invalid?x=1"));
        assert!(!valid_base("https://example.invalid#fragment"));
        assert!(!valid_base("http://localhost.example.invalid"));
        assert!(valid_base("http://127.0.0.1:8090"));
        assert!(valid_base("http://[::1]:8090"));
        assert!(!matches("http://127.0.0.1:8090", "http://127.0.0.1:8091"));
    }

    #[test]
    fn a_custom_provider_key_must_be_paired_in_one_trusted_source() {
        let base = "https://provider.invalid/v1";
        let key = "ANTHROPIC_API_KEY";
        let setting = json!({
            "apiKeyHelper":"helper", "customHeadersHelper":"get-headers",
            "env":{"ANTHROPIC_BASE_URL":base, "ANTHROPIC_API_KEY":"synthetic", "ANTHROPIC_CUSTOM_HEADERS":"X-Token: test"}
        });
        for source in ["userSettings", "flagSettings", "policySettings"] {
            let sources = [(source.into(), setting.clone())];
            assert!(paired_setting(&sources, "ANTHROPIC_BASE_URL", base, key, "synthetic"));
            assert!(paired_setting(&sources, "ANTHROPIC_BASE_URL", base, "apiKeyHelper", "helper"));
            for (name, value) in [("customHeadersHelper", "get-headers"), ("ANTHROPIC_CUSTOM_HEADERS", "X-Token: test")] {
                assert!(paired_setting(&sources, "ANTHROPIC_BASE_URL", base, name, value));
                assert!(!paired_setting(&sources, "ANTHROPIC_BASE_URL", "https://other.invalid", name, value));
            }
            assert!(!paired_setting(&sources, "ANTHROPIC_BASE_URL", base, key, "other"));
            assert!(!paired_setting(&sources, "ANTHROPIC_BASE_URL", "https://other.invalid", key, "synthetic"));
        }
        let sources = [
            ("projectSettings".into(), setting.clone()), ("localSettings".into(), setting),
            ("userSettings".into(), json!({"env":{"ANTHROPIC_API_KEY":"synthetic"}})),
            ("flagSettings".into(), json!({"env":{"ANTHROPIC_BASE_URL":base}})),
        ];
        assert!(!paired_setting(&sources, "ANTHROPIC_BASE_URL", base, key, "synthetic"));
    }
}
