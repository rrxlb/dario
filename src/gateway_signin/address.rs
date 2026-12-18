use reqwest::Url;

pub(crate) fn loopback_name(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

pub(crate) fn normalize(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    let lower = trimmed.to_ascii_lowercase();
    let full = if lower.starts_with("http://") || lower.starts_with("https://") { trimmed.to_string() } else { format!("https://{trimmed}") };
    let url = Url::parse(&full).map_err(|_| "Invalid gateway URL.".to_string())?;
    if url.scheme() == "http" && !loopback_name(url.host_str().unwrap_or_default()) {
        return Err("Gateway URL must use https:// (got http://). Plain HTTP is only allowed for localhost during development.".into());
    }
    if !crate::api::credential_origin::valid_base(url.as_str()) {
        return Err("Gateway URL must not contain credentials, a query or a fragment.".into());
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

pub(crate) fn same_gateway(named: Option<&str>, url: &str) -> bool {
    let Some(named) = named.filter(|named| !named.is_empty()) else { return false };
    matches!((normalize(named), normalize(url)), (Ok(a), Ok(b)) if a == b)
}

pub(crate) fn hostname(url: &str) -> String {
    Url::parse(url).ok().and_then(|url| url.host_str().map(|host| host.trim_start_matches('[').trim_end_matches(']').to_string())).unwrap_or_default()
}

pub(crate) fn same_origin(base: &str, endpoint: Option<&str>) -> Option<String> {
    let endpoint = endpoint.filter(|endpoint| !endpoint.is_empty())?;
    crate::api::credential_origin::matches(base, endpoint).then(|| endpoint.to_string())
}

pub(crate) fn endpoint_or_default(base: &str, advertised: Option<&str>, default_path: &str) -> String {
    if let Some(endpoint) = same_origin(base, advertised) {
        return endpoint;
    }
    if advertised.is_some_and(|value| !value.is_empty()) {
        super::log("DEBUG", &format!("[gateway-login] ignoring untrusted advertised endpoint, using {default_path}"));
    }
    format!("{base}{default_path}")
}

pub(crate) fn shown(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) => format!("{}{}", parsed.origin().ascii_serialization(), parsed.path()).trim_end_matches('/').to_string(),
        Err(_) => url.to_string(),
    }
}
