use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use serde_json::{json, Map, Value};

use super::check::{self, log, Policies};
use super::http::{self, Request, Response};
use super::js::Js;
use super::net::{self, Range};
use super::session::{self, Key, Session};
use super::store::{self, Backend};
use super::upstream::{self, Upstream};
use super::{oidc, pages};
use crate::env_registry::Getter;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn audit(event: &str, fields: Value) {
    let mut line = Map::new();
    line.insert("ts".into(), json!(chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()));
    line.insert("evt".into(), json!(event));
    if let Value::Object(fields) = fields {
        for (key, value) in fields {
            line.insert(key, value);
        }
    }
    #[cfg(test)]
    check::LINES.lock().unwrap().push(format!("audit {}", Value::Object(line.clone())));
    eprintln!("{}", Value::Object(line));
}

#[derive(Default)]
pub struct Throttle(Mutex<HashMap<String, Instant>>);

impl Throttle {
    pub fn warn(&self, message: &str) {
        let mut seen = self.0.lock().unwrap();
        let now = Instant::now();
        if seen.get(message).is_some_and(|at| now.duration_since(*at) < Duration::from_secs(60)) {
            return;
        }
        if seen.len() >= 100 {
            seen.clear();
        }
        seen.insert(message.to_string(), now);
        log("warn", &format!("{message} (repeats logged at most once a minute)"));
    }
}

#[derive(Default)]
struct Once(Mutex<std::collections::HashSet<String>>);

impl Once {
    fn claim(&self, key: &str) -> bool {
        self.0.lock().unwrap().insert(key.to_string())
    }
}

#[derive(Default)]
pub struct Options {
    pub store: Option<Arc<dyn Backend>>,
    pub allow_loopback: Option<bool>,
    pub skip_metadata_probe: bool,
    pub discovery: Option<String>,
    pub sts_endpoint: Option<String>,
    pub azure_imds: Option<String>,
    pub env: Option<HashMap<String, String>>,
}

fn str_list(value: &Js) -> Vec<String> {
    value.as_arr().map(|list| list.iter().map(Js::key_string).collect()).unwrap_or_default()
}

fn num(value: &Js, default: f64) -> f64 {
    value.as_num().unwrap_or(default)
}

fn proxy_url(get: Getter<'_>) -> Option<String> {
    ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"].into_iter().find_map(|name| crate::env_registry::env_str_in(get, name))
}

fn no_proxy(get: Getter<'_>) -> Option<String> {
    ["NO_PROXY", "no_proxy"].into_iter().find_map(|name| crate::env_registry::env_str_in(get, name))
}

fn egress_boundary(get: Getter<'_>) {
    if !crate::env_registry::env_bool_in(get, "CLAUDE_GATEWAY_PROXY_IS_EGRESS_BOUNDARY") {
        return;
    }
    let Some(proxy) = proxy_url(get) else {
        log("warn", "CLAUDE_GATEWAY_PROXY_IS_EGRESS_BOUNDARY is set but no usable HTTPS_PROXY/HTTP_PROXY is set on the gateway, so it is NOT active and hostnames are still resolved and checked locally; set HTTPS_PROXY to your forward proxy");
        return;
    };
    if crate::env_registry::env_bool_in(get, "CLAUDE_GATEWAY_ALLOW_LOOPBACK") {
        log("warn", "CLAUDE_GATEWAY_PROXY_IS_EGRESS_BOUNDARY is set but so is CLAUDE_GATEWAY_ALLOW_LOOPBACK, so it is NOT active; a loopback sidecar cannot be combined with proxy-only egress \u{2014} give the collector or IdP an address the proxy can reach and unset CLAUDE_GATEWAY_ALLOW_LOOPBACK");
        return;
    }
    if let Some(list) = no_proxy(get) {
        log("warn", &format!("CLAUDE_GATEWAY_PROXY_IS_EGRESS_BOUNDARY is set but NO_PROXY=\"{list}\", so it is NOT active; with this setting every destination, internal ones included, goes through the proxy: set NO_PROXY and no_proxy to an empty value on the gateway pod (that overrides one your platform injects) and allow those hosts in the proxy instead"));
        return;
    }
    let host = reqwest::Url::parse(&proxy).ok().map(|url| match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or("")),
        None => url.host_str().unwrap_or("").to_string(),
    });
    log("info", &format!("network: proxy {} is the egress boundary; outbound requests hand it hostnames and rely on its allowlist instead of the gateway's own address check", host.unwrap_or_default()));
}

fn unreachable_store(message: &str) -> bool {
    let lower = message.to_lowercase();
    lower.contains("connect") || lower.contains("econnrefused") || lower.contains("enotfound") || lower.contains("etimedout")
}

fn outbound_limit(get: Getter<'_>) -> u64 {
    let Some(value) = get("BUN_CONFIG_MAX_HTTP_REQUESTS") else { return 256 };
    let digits = value.strip_prefix('+').unwrap_or(&value);
    let valid = digits.starts_with(|c: char| c.is_ascii_digit()) && digits.ends_with(|c: char| c.is_ascii_digit()) && digits.chars().all(|c| c.is_ascii_digit() || c == '_');
    if !valid {
        return 256;
    }
    match digits.replace('_', "").parse::<u64>() {
        Ok(number) if (1..=65535).contains(&number) => number,
        _ => 256,
    }
}

pub struct Gateway {
    config: Js,
    trusted: Vec<Range>,
    allow: Vec<Range>,
    deny: Vec<Range>,
    private: Vec<Range>,
    warned_public: AtomicBool,
    warned_forwarded: AtomicBool,
    rate_warned: Mutex<HashMap<&'static str, Instant>>,
    refusal_checked: Mutex<Option<Instant>>,
    grace: f64,
    ready_warned: AtomicBool,
    outage_since: Mutex<Option<Instant>>,
    not_ready_warned: AtomicBool,
    repeats: Throttle,
    once: Once,
    outbound: u64,
    open_warned: Mutex<Option<Instant>>,
    policies: Option<Policies>,
    store: Arc<dyn Backend>,
    admin_keys: super::admin::Keys,
    meter: Option<Arc<super::meter::Meter>>,
    keys: Vec<Key>,
    public_url: Option<String>,
    idp: Option<oidc::Idp>,
    google_groups: Option<super::meter::GoogleGroups>,
    upstreams: Vec<Arc<Upstream>>,
    tls: bool,
    idp_origins: String,
    cookie: &'static str,
    cookie_attributes: String,
    scope: String,
    desktop_configured: bool,
    client: reqwest::Client,
    allow_loopback: bool,
    telemetry: super::meter::Fanout,
    pending: AtomicU64,
    assertion: Option<oidc::Assertion>,
    load_test: Option<Arc<super::load_test::LoadTest>>,
}

pub struct Running {
    pub port: u16,
    pub gateway: Arc<Gateway>,
    server: http::Server,
}

impl Running {
    pub fn stop(&self) {
        self.server.stop_now();
        self.gateway.store.close();
        if let Some(test) = &self.gateway.load_test {
            test.close();
        }
    }

    pub async fn drain(&self, ms: u64) -> usize {
        let _ = tokio::time::timeout(Duration::from_millis(ms), self.server.stop_gracefully()).await;
        let cut = self.server.pending_requests();
        self.server.stop_now();
        if let Some(meter) = &self.gateway.meter {
            meter.flush().await;
        }
        self.gateway.store.close();
        if let Some(test) = &self.gateway.load_test {
            test.close();
        }
        cut
    }
}

pub async fn start(path: &str, config: Js, options: Options) -> Result<Running, String> {
    audit("config.load", json!({"path": path, "sha256": session::sha256_hex(&config.to_json())}));
    let env = options.env.clone();
    let get = move |name: &str| match &env {
        Some(map) => map.get(name).cloned(),
        None => crate::env_registry::process_env(name),
    };
    egress_boundary(&get);
    let listen = config.get("listen");
    let access = config.get("access_control");
    let trusted = net::ranges(&str_list(listen.get("trusted_proxies")));
    let allow = net::ranges(&str_list(access.get("allow_cidrs")));
    let deny = net::ranges(&str_list(access.get("deny_cidrs")));
    let private_list: Vec<String> = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fc00::/7", "169.254.0.0/16", "fe80::/10"].iter().map(|text| text.to_string()).collect();
    let private = net::ranges(&private_list);
    let outbound = outbound_limit(&get);
    let policies = check::policies(&config)?;
    let store_config = config.get("store");
    let admin = config.get("admin");
    let store: Arc<dyn Backend> = match options.store {
        Some(store) => store,
        None => {
            let url = store_config.get("postgres_url").key_string();
            let store_options = store::Options {
                audit_retention_days: admin.get("audit_retention_days").as_num(),
                max_connections: num(store_config.get("max_connections"), 5.0) as usize,
                connect_timeout_seconds: num(store_config.get("connect_timeout_seconds"), 5.0),
                username: store_config.get("username").as_str().map(str::to_string),
                password: store_config.get("password").as_str().map(str::to_string),
                spend_retention_months: admin.get("spend_retention_months").as_num(),
                identity_retention_days: admin.get("identity_retention_days").as_num(),
            };
            let mut attempt = 1;
            let connected = loop {
                match store::Postgres::connect(&url, &store_options).await {
                    Ok(store) => break Ok(store),
                    Err(error) if attempt < 3 && unreachable_store(&error.message) && !error.invalid_url => {
                        log("warn", &format!("could not connect to Postgres at boot, attempt {attempt} of 3: {}. Trying again in 2s", error.message));
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        attempt += 1;
                    }
                    Err(error) => break Err(error),
                }
            };
            match connected {
                Ok(store) => Arc::new(store),
                Err(error) if error.invalid_url => {
                    return Err(format!("store.postgres_url in {path} is not a URL the gateway can read. It takes one host, as postgres://host:port/database; a comma-separated list of hosts is not supported. A password containing / ? # or % goes in store.password, not in the URL"));
                }
                Err(error) if unreachable_store(&error.message) => {
                    log(
                        "error",
                        &format!(
                            "could not connect to Postgres at boot: {}. Check store.postgres_url. If the database needs longer to become reachable, raise store.connect_timeout_seconds (now {}s)",
                            error.message,
                            super::js::number(num(store_config.get("connect_timeout_seconds"), 5.0))
                        ),
                    );
                    return Err(format!("could not connect to Postgres: {}. Check store.postgres_url in {path}", error.message));
                }
                Err(error) => return Err(error.message),
            }
        }
    };
    let load_test = if config.get("load_test_mode").get("enabled").truthy() {
        match super::load_test::start(config.get("load_test_mode"), store.as_ref()).await {
            Ok(test) => Some(test),
            Err(error) => {
                store.close();
                return Err(error);
            }
        }
    } else {
        None
    };
    if config.get("cri").get("enabled") == &Js::Bool(true) {
        store.close();
        return Err("customer-routed inference (cri) is not supported by this build of the gateway".into());
    }
    let meter = if admin.is_undefined() { None } else { Some(Arc::new(super::meter::Meter::new(store.clone(), &config, load_test.clone()))) };
    let keys = session::keys(&str_list(config.get("session").get("jwt_secret")));
    let public_url = listen.get("public_url").as_str().map(str::to_string);
    let oidc_config = config.get("oidc");
    let allow_loopback = options.allow_loopback.unwrap_or_else(net::loopback_allowed);
    let discovery = options.discovery.clone();
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let Some(pem) = oidc_config.get("ca_cert_pem").as_str() {
        match reqwest::Certificate::from_pem_bundle(pem.as_bytes()) {
            Ok(certificates) if !certificates.is_empty() => {
                for certificate in certificates {
                    builder = builder.add_root_certificate(certificate);
                }
            }
            _ => {
                store.close();
                return Err("oidc.ca_cert_pem holds no PEM certificate the gateway can use (each needs a -----BEGIN CERTIFICATE----- line, base64 lines, and a -----END CERTIFICATE----- line of its own, with no stray markers or NUL bytes around it), so the gateway cannot verify the identity provider. Set it to the identity provider's CA certificates in PEM form.".into());
            }
        }
    }
    let client = builder.build().map_err(|error| error.to_string())?;
    let google_groups = match oidc_config.get("google_groups").as_obj() {
        Some(_) => Some(super::meter::GoogleGroups::load(oidc_config.get("google_groups"), client.clone()).inspect_err(|_| store.close())?),
        None => None,
    };
    let tls_files = listen.get("tls");
    let idp_future = async {
        if oidc_config.is_undefined() {
            return Ok(None);
        }
        oidc_warnings(oidc_config, &get);
        oidc::discover(oidc_config, client.clone(), allow_loopback, discovery.as_deref()).await.map(Some)
    };
    let tls_future = async {
        if tls_files.is_undefined() {
            return Ok(None);
        }
        let cert = super::read_text(&tls_files.get("cert").key_string())?;
        let key = super::read_text(&tls_files.get("key").key_string())?;
        http::tls_acceptor(&cert, &key).map(Some)
    };
    let upstreams = upstream::build(&str_list_js(config.get("upstreams")), options.sts_endpoint.as_deref(), options.azure_imds.as_deref(), allow_loopback);
    let (idp, tls) = futures_util::join!(idp_future, tls_future);
    let (idp, tls, upstreams) = match (idp, tls, upstreams) {
        (Ok(idp), Ok(tls), Ok(upstreams)) => (idp, tls, upstreams),
        (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => {
            store.close();
            return Err(error);
        }
    };
    let assertion = match (&idp, oidc_config.get("token_endpoint_auth_method").as_str(), oidc_config.get("client_assertion")) {
        (Some(idp), Some("private_key_jwt"), block) if !block.is_undefined() => {
            match oidc::Assertion::new(&oidc_config.get("client_id").key_string(), block, idp.token_endpoint(), Box::new(|| chrono::Utc::now().timestamp_millis())) {
                Ok(assertion) => Some(assertion),
                Err(error) => {
                    store.close();
                    return Err(error);
                }
            }
        }
        _ => None,
    };
    let ttl = num(config.get("session").get("ttl_hours"), 1.0);
    if let Some(idp) = &idp {
        let scopes = oidc_config.get("scopes");
        let advertised = idp.metadata.get("scopes_supported").and_then(Value::as_array).is_some_and(|list| list.iter().any(|scope| scope.as_str() == Some("offline_access")));
        if scopes.as_arr().is_some_and(|list| !list.iter().any(|scope| scope.as_str() == Some("offline_access"))) && advertised {
            log("warn", &format!("oidc.scopes omits offline_access but the IdP advertises it \u{2014} refresh tokens will not be issued; developers re-run the browser login every {}h (session.ttl_hours)", super::js::number(ttl)));
        }
        let google = idp.issuer().starts_with("https://accounts.google.com");
        let extra = oidc_config.get("extra_auth_params");
        if google && (extra.get("access_type").as_str() != Some("offline") || !extra.get("prompt").as_str().unwrap_or("").split(' ').any(|part| part == "consent")) {
            log("warn", &format!("oidc.issuer is accounts.google.com \u{2014} Google ignores offline_access and needs extra_auth_params: {{ access_type: offline, prompt: consent }} and scopes: [openid, profile, email] for refresh tokens. Without both params developers re-run the browser login every {}h (session.ttl_hours); without prompt: consent specifically, refresh tokens are issued only on each user\u{2019}s first login.", super::js::number(ttl)));
        }
        if google && !str_list(oidc_config.get("allowed_groups")).is_empty() && oidc_config.get("google_groups").is_undefined() {
            log("warn", "oidc.allowed_groups is set but Google ID tokens do not carry a groups claim \u{2014} every login will be denied. Set oidc.google_groups to fetch Workspace groups via the Admin SDK, or use allowed_email_domains instead.");
        }
        if !oidc_config.get("google_groups").is_undefined() && !google {
            log("warn", "oidc.google_groups is set but oidc.issuer is not accounts.google.com \u{2014} the Directory API only returns groups for Google Workspace users, so every login will be refused");
        }
    }
    let idp_origins = match &idp {
        Some(idp) => {
            let endpoint = idp.metadata.get("authorization_endpoint").and_then(Value::as_str).unwrap_or(idp.issuer());
            let mut origins = vec![reqwest::Url::parse(endpoint).map(|url| url.origin().ascii_serialization()).unwrap_or_default()];
            for origin in str_list(oidc_config.get("form_action_origins")) {
                if !origins.contains(&origin) {
                    origins.push(origin);
                }
            }
            origins.join(" ")
        }
        None => String::new(),
    };
    let secure = tls.is_some() || public_url.as_deref().is_some_and(|url| url.starts_with("https:"));
    let scopes = match oidc_config.get("scopes").as_arr() {
        Some(list) => list.iter().map(Js::key_string).collect::<Vec<_>>(),
        None => vec!["openid".into(), "profile".into(), "email".into(), "offline_access".into()],
    };
    let mut unique_scopes: Vec<String> = Vec::new();
    for scope in scopes {
        if !unique_scopes.contains(&scope) {
            unique_scopes.push(scope);
        }
    }
    let desktop_configured = policies.as_ref().is_some_and(|policies| policies.served.iter().any(|policy| !policy.desktop.is_undefined()));
    let gateway = Arc::new(Gateway {
        trusted,
        allow,
        deny,
        private,
        warned_public: AtomicBool::new(false),
        warned_forwarded: AtomicBool::new(false),
        rate_warned: Mutex::new(HashMap::new()),
        refusal_checked: Mutex::new(None),
        grace: num(store_config.get("readiness_grace_seconds"), 0.0),
        ready_warned: AtomicBool::new(false),
        outage_since: Mutex::new(None),
        not_ready_warned: AtomicBool::new(false),
        repeats: Throttle::default(),
        once: Once::default(),
        outbound,
        open_warned: Mutex::new(None),
        policies,
        store: store.clone(),
        admin_keys: super::admin::Keys::from_config(admin),
        meter,
        keys,
        public_url,
        idp,
        google_groups,
        upstreams,
        tls: tls.is_some(),
        idp_origins,
        cookie: if secure { "__Host-gw_dev" } else { "gw_dev" },
        cookie_attributes: format!("HttpOnly; SameSite=Lax; Path=/{}", if secure { "; Secure" } else { "" }),
        scope: unique_scopes.join(" "),
        desktop_configured,
        client,
        allow_loopback,
        telemetry: super::meter::Fanout::default(),
        pending: AtomicU64::new(0),
        assertion,
        load_test,
        config,
    });
    let host = gateway.config.get("listen").get("host").key_string();
    let port = num(gateway.config.get("listen").get("port"), 8080.0) as u16;
    let max_body = num(gateway.config.get("limits").get("max_request_bytes"), 33554432.0) as usize;
    let handler_gateway = gateway.clone();
    let handler: http::Handler = Arc::new(move |request: Request| {
        let gateway = handler_gateway.clone();
        async move { gateway.fetch(request).await }.boxed()
    });
    let server = match http::serve(&host, port, tls, max_body, handler).await {
        Ok(server) => server,
        Err(error) => {
            store.close();
            return Err(error);
        }
    };
    startup_lines(&gateway.config, gateway.tls, &server.hostname, server.port, gateway.policies.is_some(), outbound, &get);
    for warning in check::warnings(&gateway.config, gateway.policies.as_ref().map(|policies| policies.served.as_slice()), &get) {
        log("warn", &warning);
    }
    if !allow_loopback && !options.skip_metadata_probe {
        tokio::spawn(async {
            let probe = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_millis(200)).build();
            if let Ok(probe) = probe {
                if probe.get("http://169.254.169.254/").send().await.is_ok() {
                    log("warn", "pod can reach cloud metadata endpoint (169.254.169.254); apply egress NetworkPolicy (see src/gateway/docs/docker/network-policy.yaml)");
                }
            }
        });
    }
    Ok(Running { port: server.port, gateway, server })
}

fn str_list_js(value: &Js) -> Vec<Js> {
    value.as_arr().cloned().unwrap_or_default()
}

fn oidc_warnings(oidc_config: &Js, get: Getter<'_>) {
    let proxy = proxy_url(get);
    let use_proxy = oidc_config.get("use_proxy");
    let connect_by_hostname = crate::env_registry::env_bool_in(get, "CLAUDE_GATEWAY_IDP_CONNECT_BY_HOSTNAME");
    if use_proxy == &Js::Bool(true) && proxy.is_none() {
        log("warn", "oidc.use_proxy is set but no usable HTTPS_PROXY/HTTP_PROXY is set; IdP requests go direct");
    } else if use_proxy.is_undefined() && proxy.is_some() && !no_proxy_matches(oidc_config.get("issuer").as_str().unwrap_or(""), get) {
        log("warn", "oidc: a proxy is set (HTTPS_PROXY/HTTP_PROXY) but IdP requests currently go direct; this will follow the proxy by default in a future release \u{2014} set oidc.use_proxy: true to adopt now, or false to keep direct and silence this warning");
    }
    let through_proxy = use_proxy == &Js::Bool(true) && proxy.is_some();
    if through_proxy {
        let host = proxy.as_deref().and_then(|proxy| reqwest::Url::parse(proxy).ok()).map(|url| match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or("")),
            None => url.host_str().unwrap_or("").to_string(),
        });
        log("info", &format!("oidc: IdP requests use proxy {}; hosts in NO_PROXY go direct", host.unwrap_or_default()));
        if connect_by_hostname {
            log("info", "oidc: CLAUDE_GATEWAY_IDP_CONNECT_BY_HOSTNAME is on: the gateway sends IdP hostnames that NO_PROXY does not match to the proxy unresolved, so for those the proxy's allowlist replaces the gateway's own address check. The proxy must allow the IdP's hosts (issuer, discovery_url, JWKS, token, userinfo) and nothing the gateway does not need, and refuse any name that resolves to a loopback, unspecified (0.0.0.0), link-local or cloud metadata address");
        }
    } else if connect_by_hostname {
        log("warn", "oidc: CLAUDE_GATEWAY_IDP_CONNECT_BY_HOSTNAME is set but has no effect: IdP requests go direct. It needs oidc.use_proxy: true and HTTPS_PROXY set to your forward proxy");
    }
}

fn no_proxy_matches(url: &str, get: Getter<'_>) -> bool {
    let Some(list) = no_proxy(get) else { return false };
    let Some(host) = reqwest::Url::parse(url).ok().and_then(|url| url.host_str().map(str::to_lowercase)) else { return false };
    list.split([',', ' ']).map(str::trim).filter(|entry| !entry.is_empty()).any(|entry| {
        let entry = entry.to_lowercase();
        entry == "*" || host == entry.trim_start_matches('.') || host.ends_with(&format!(".{}", entry.trim_start_matches('.').trim_start_matches("*.")))
    })
}

fn banner() -> String {
    let lines: String = ["Claude apps gateway", "", BANNER[0], BANNER[1]].iter().map(|line| format!("\u{2551}  {line:<74}\u{2551}\n")).collect();
    format!("\n\u{2554}{}\u{2557}\n{lines}\u{255a}{}\u{255d}\n", "\u{2550}".repeat(76), "\u{2550}".repeat(76))
}

const BANNER: [&str; 2] = ["This gateway can push settings that run commands on developer machines.", "Keep it on your private network. Never expose it to the public internet."];

fn startup_lines(config: &Js, tls: bool, hostname: &str, port: u16, managed: bool, outbound: u64, get: Getter<'_>) {
    if !check::json_logs() {
        eprint!("{}", banner());
    } else {
        log("warn", &BANNER.join(" "));
    }
    let destinations = config.get("telemetry").get("forward_to").as_arr().cloned().unwrap_or_default();
    let signals: Vec<&str> = ["metrics", "logs", "traces"].into_iter().filter(|signal| destinations.iter().any(|destination| destination.get(signal).truthy())).collect();
    log("info", &format!("claude gateway listening on {}://{hostname}:{port}", if tls { "https" } else { "http" }));
    let listen = config.get("listen");
    if let Some(url) = listen.get("public_url").as_str() {
        log("info", &format!("public_url {url}"));
    }
    let proxies = listen.get("trusted_proxies").as_arr().map_or(0, Vec::len);
    log(
        "info",
        &if proxies == 0 { "client IPs: TCP peer address (listen.trusted_proxies empty)".to_string() } else { format!("client IPs: X-Forwarded-For via listen.trusted_proxies ({proxies} {})", if proxies == 1 { "entry" } else { "entries" }) },
    );
    let oidc_config = config.get("oidc");
    if oidc_config.is_undefined() {
        log("info", "oidc: not configured (customer-routed inference only)");
    } else {
        log("info", &format!("oidc issuer {}", oidc_config.get("issuer").key_string()));
        let domains = str_list(oidc_config.get("allowed_email_domains"));
        log("info", &format!("email domains {}", if domains.is_empty() { "(unrestricted)".into() } else { domains.join(",") }));
        let groups = str_list(oidc_config.get("allowed_groups"));
        log("info", &format!("allowed groups {}", if groups.is_empty() { "(unrestricted)".into() } else { groups.join(",") }));
    }
    let upstreams = config.get("upstreams").as_arr().cloned().unwrap_or_default();
    let named: Vec<String> = upstreams
        .iter()
        .map(|upstream| {
            let groups = str_list(upstream.get("groups"));
            format!("{}({}{})", upstream.get("name").key_string(), upstream.get("provider").key_string(), if upstream.get("groups").is_undefined() { String::new() } else { format!(", groups: {}", groups.join(", ")) })
        })
        .collect();
    log("info", &format!("upstreams {}: {}", upstreams.len(), named.join(", ")));
    log(
        "info",
        &if destinations.is_empty() {
            "telemetry relay: not configured".to_string()
        } else {
            format!("telemetry relay: {} destination(s), signals enabled: {}", destinations.len(), if signals.is_empty() { "none".to_string() } else { signals.join(",") })
        },
    );
    for destination in &destinations {
        let url = destination.get("url").key_string();
        if let Ok(parsed) = reqwest::Url::parse(&url) {
            let host = parsed.host_str().unwrap_or("").trim_start_matches('[').trim_end_matches(']').to_string();
            if net::parse(&host).is_none() && proxy_url(get).is_some() && no_proxy_matches(&url, get) {
                let shown = match parsed.port() {
                    Some(port) => format!("{}:{port}", parsed.host_str().unwrap_or("")),
                    None => parsed.host_str().unwrap_or("").to_string(),
                };
                log("info", &format!("telemetry relay: {shown} matches NO_PROXY; exports to it skip the proxy"));
            }
        }
    }
    log("info", &format!("managed settings: {}", if managed { "configured" } else { "not configured" }));
    log("info", &format!("upstream requests: at most {outbound} at once per process (set BUN_CONFIG_MAX_HTTP_REQUESTS to change)"));
    let timeouts = config.get("timeouts");
    let cloud: Vec<String> = upstreams.iter().filter(|upstream| upstream.get("provider").as_str() != Some("anthropic")).map(|upstream| upstream.get("name").key_string()).collect();
    if timeouts.get("operator_set").truthy() && !cloud.is_empty() {
        log(
            "info",
            &format!(
                "timeouts.upstream_ttfb_ms: {} ms also applies to streaming and count_tokens requests on {} (older gateways applied it to provider: anthropic upstreams only)",
                timeouts.get("upstream_ttfb_ms").key_string(),
                cloud.join(", ")
            ),
        );
    }
    let grace = config.get("store").get("readiness_grace_seconds").as_num().unwrap_or(0.0);
    if grace > 0.0 {
        log("info", &format!("readiness: /readyz keeps reporting ready for up to {}s after Postgres stops answering (store.readiness_grace_seconds)", super::js::number(grace)));
    }
}

fn no_store(response: Response) -> Response {
    response.with_header("cache-control", "no-store").with_header("pragma", "no-cache")
}

fn oauth_error(error: &str, status: u16, description: Option<&str>) -> Response {
    let mut body = Map::new();
    body.insert("error".into(), json!(error));
    if let Some(description) = description {
        body.insert("error_description".into(), json!(description));
    }
    no_store(Response::json(status, &Value::Object(body)))
}

fn not_found() -> Response {
    Response::text(404, "not found")
}

fn hardened(mut response: Response, tls: bool) -> Response {
    for (name, value) in [("x-content-type-options", "nosniff"), ("x-frame-options", "DENY"), ("referrer-policy", "no-referrer"), ("cross-origin-opener-policy", "same-origin")] {
        if !response.headers.has(name) {
            response.headers.set(name, value);
        }
    }
    if tls && !response.headers.has("strict-transport-security") {
        response.headers.set("strict-transport-security", "max-age=31536000; includeSubDomains");
    }
    response
}

fn request_id_ok(text: &str) -> bool {
    (1..=64).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn form_field(body: &[u8], name: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(&format!("http://localhost/?{}", String::from_utf8_lossy(body))).ok()?;
    let value = parsed.query_pairs().find(|(key, _)| key == name).map(|(_, value)| value.into_owned());
    value
}

impl Gateway {
    async fn fetch(self: Arc<Self>, request: Request) -> Response {
        let open = self.pending.fetch_add(1, Ordering::SeqCst) + 1;
        self.open_requests(open);
        let peer = request.peer.map(|ip| match ip {
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(|v4| v4.to_string()).unwrap_or_else(|| v6.to_string()),
            other => other.to_string(),
        });
        let forwarded = request.headers.get("x-forwarded-for");
        let (client_ip, bad_hop) = net::client_ip(peer.as_deref(), forwarded.as_deref(), &self.trusted);
        let untrusted_forward = forwarded.as_deref().is_some_and(|value| !value.is_empty()) && peer.is_some() && !net::listed(peer.as_deref(), &self.trusted);
        let request_id = request.headers.get("x-client-request-id").filter(|id| request_id_ok(id)).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let mut response = self.handle(request, client_ip, bad_hop, &request_id, untrusted_forward).await;
        self.pending.fetch_sub(1, Ordering::SeqCst);
        response.headers.set("x-request-id", request_id);
        hardened(response, self.tls)
    }

    fn open_requests(&self, open: u64) {
        if open <= self.outbound {
            return;
        }
        let mut last = self.open_warned.lock().unwrap();
        if last.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
            return;
        }
        *last = Some(Instant::now());
        log("warn", &format!("{open} client requests are open on this gateway process, more than the {} it sends upstream at once. Requests past that limit wait inside the gateway for a free slot, so developers see slow or stalled responses, or a 502 after a long wait. Add replicas, or raise BUN_CONFIG_MAX_HTTP_REQUESTS and the replica's memory limit together.", self.outbound));
    }

    fn rate_limited_warning(&self, kind: &'static str, client_ip: Option<&str>, forwarded: bool) {
        {
            let mut warned = self.rate_warned.lock().unwrap();
            if warned.get(kind).is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
                return;
            }
            warned.insert(kind, Instant::now());
        }
        let limits = self.config.get("rate_limits").get(kind);
        let max = limits.get("max").key_string();
        let window = limits.get("window_seconds").key_string();
        let address = client_ip.unwrap_or("unknown address");
        let hint = if forwarded {
            format!(" This request carried X-Forwarded-For, which the gateway ignored because {address} is not in listen.trusted_proxies. If {address} is your load balancer and adds the connecting address to that header itself, list it there first so each developer is counted separately. If it is your load balancer but does not, or many developers still share an address after that")
        } else {
            " If many developers share that address".to_string()
        };
        log(
            "warn",
            &format!(
                "sign-in refused: {address} went over rate_limits.{kind}.max ({max} per {window}s per client address).{hint}, for example behind a NAT, raise rate_limits.{kind}.max.{} Logged at most once a minute; every refusal has an audit event with \"result\":\"rate_limited\".",
                if kind == "device_verify" { " If they do not, someone may be guessing sign-in codes." } else { "" }
            ),
        );
    }

    async fn readyz(&self) -> Response {
        if self.grace == 0.0 {
            return match self.store.get("__readyz_probe__").await {
                Ok(_) => {
                    self.ready_warned.store(false, Ordering::SeqCst);
                    Response::text(200, "ready")
                }
                Err(error) => {
                    if !self.ready_warned.swap(true, Ordering::SeqCst) {
                        log("warn", &format!("Postgres is not answering ({}), so /readyz reports not ready and whatever checks /readyz may stop sending this replica traffic or replace it. To keep reporting ready through a short outage such as a database failover, set store.readiness_grace_seconds to more seconds than the outage lasts (at most 3600)", error.message));
                    }
                    Response::text(503, "store unavailable")
                }
            };
        }
        let probe = tokio::time::timeout(Duration::from_millis(500), tokio::time::timeout(Duration::from_millis(5000), self.store.get("__readyz_probe__"))).await;
        match probe {
            Ok(Ok(Ok(_))) => {
                let mut since = self.outage_since.lock().unwrap();
                if let Some(start) = since.take() {
                    log("info", &format!("Postgres is answering again after about {}s; /readyz reports ready", start.elapsed().as_secs_f64().round()));
                }
                self.not_ready_warned.store(false, Ordering::SeqCst);
            }
            Ok(Ok(Err(error))) => self.outage(&error.message),
            Ok(Err(_)) => self.outage("no reply within 5s"),
            Err(_) => {}
        }
        let since = *self.outage_since.lock().unwrap();
        match since {
            None => Response::text(200, "ready"),
            Some(start) if start.elapsed().as_secs_f64() <= self.grace => Response::text(200, "ready"),
            Some(_) => {
                if !self.not_ready_warned.swap(true, Ordering::SeqCst) {
                    log("warn", &format!("Postgres has not answered for more than {}s (store.readiness_grace_seconds), so /readyz now reports not ready and whatever checks /readyz may stop sending this replica traffic or replace it", super::js::number(self.grace)));
                }
                Response::text(503, "store unavailable")
            }
        }
    }

    fn outage(&self, message: &str) {
        let mut since = self.outage_since.lock().unwrap();
        if since.is_none() {
            *since = Some(Instant::now());
            let meter_note = match &self.meter {
                None => "inference is not affected".to_string(),
                Some(_) if self.config.get("enforcement").get("fail_closed_on_error").truthy() => {
                    "signed-in developers' inference is refused with 429 'spend limit unavailable' (enforcement.fail_closed_on_error is true)".to_string()
                }
                Some(_) => "spend limits are not enforced, signed-in developers' requests pass unchecked (enforcement.fail_closed_on_error is false)".to_string(),
            };
            let until = if self.idp.is_some() || !self.config.get("oidc").is_undefined() { format!("new sign-ins fail; {meter_note}") } else { meter_note };
            log("warn", &format!("Postgres is not answering ({message}). /readyz keeps reporting ready for up to {}s (store.readiness_grace_seconds), then reports not ready. Until Postgres is back: {until}", super::js::number(self.grace)));
        }
    }

    async fn handle(&self, request: Request, client_ip: Option<String>, bad_hop: Option<String>, request_id: &str, untrusted_forward: bool) -> Response {
        let ip = client_ip.as_deref();
        let event = |name: &str, fields: Value| {
            let mut all = Map::new();
            all.insert("request_id".into(), json!(request_id));
            if let Value::Object(fields) = fields {
                all.extend(fields);
            }
            audit(name, Value::Object(all));
        };
        let url = request.parsed_url();
        let path = url.path().to_string();
        let method = request.method.as_str();
        if path == "/v1/messages" && method == "POST" {
            if let Some(test) = &self.load_test {
                test.arrived();
            }
        }
        let health = method == "GET" && (path == "/healthz" || path == "/readyz");
        let limited = !self.deny.is_empty() || (!self.allow.is_empty() && !health);
        if let Some(hop) = &bad_hop {
            if self.once.claim("gateway_xff_unparseable") {
                log(
                    "warn",
                    &format!(
                        "X-Forwarded-For via trusted proxy {} contained '{hop}', which is not an IP address, so the real client is unknown; {}Either a proxy writes something other than 'ip', 'ipv4:port' or '[ipv6]:port' (for example 'unknown', a hostname, or an IPv6 address with a port and no brackets), or listen.trusted_proxies covers hosts that are not your proxies.",
                        ip.unwrap_or("undefined"),
                        if !self.deny.is_empty() || !self.allow.is_empty() { "access_control is set, so such requests get 403 (audit reason xff_unparseable). " } else { "per-IP rate limits and audit client_ip use the proxy address instead. " }
                    ),
                );
            }
            if limited {
                event("access.denied", json!({"reason": "xff_unparseable", "client_ip": ip, "xff_hop": hop}));
                return Response::text(403, "forbidden");
            }
        }
        if ip.is_none() && limited {
            event("access.denied", json!({"reason": "client_ip_unknown"}));
            return Response::text(403, "forbidden");
        }
        if net::listed(ip, &self.deny) {
            event("access.denied", json!({"reason": "ip_denylist", "client_ip": ip}));
            return Response::text(403, "forbidden");
        }
        if method == "GET" && path == "/healthz" {
            return Response::text(200, "ok");
        }
        if method == "GET" && path == "/readyz" {
            return self.readyz().await;
        }
        if !self.allow.is_empty() && !net::listed(ip, &self.allow) {
            event("access.denied", json!({"reason": "ip_not_allowlisted", "client_ip": ip}));
            return Response::text(403, "forbidden");
        }
        let refusal = {
            let mut checked = self.refusal_checked.lock().unwrap();
            if checked.is_none_or(|at| at.elapsed() > Duration::from_secs(60)) {
                *checked = Some(Instant::now());
            }
            crate::managed_settings::gateway_refusal()
        };
        if let Some(refusal) = refusal {
            if self.once.claim("gateway_provider_policy_refusal") {
                log("error", &refusal.to_string());
            }
            event("access.denied", json!({"reason": "provider_policy", "client_ip": ip}));
            return Response::text(503, "service unavailable");
        }
        if self.allow.is_empty() && ip.is_some() && !net::listed(ip, &self.private) && !self.warned_public.swap(true, Ordering::SeqCst) {
            event("access.public_client", json!({"client_ip": ip}));
            log("warn", &format!("request from {}, which is not a private address: this gateway may be reachable from the public internet. It must not be: it can push settings that run commands on developer machines. Check the network in front of it, then set access_control.allow_cidrs (behind a proxy that adds X-Forwarded-For itself, set listen.trusted_proxies first so the gateway sees real client addresses)", ip.unwrap_or("")));
        }
        if untrusted_forward && !self.warned_forwarded.swap(true, Ordering::SeqCst) {
            let address = ip.unwrap_or("");
            log(
                "warn",
                &format!(
                    "request from {address} carried an X-Forwarded-For header, but {}, so the gateway ignored the header and used {address} as the client address. If {address} is your load balancer or ingress, every developer behind it shares one sign-in rate limit (rate_limits), and access_control and audit events see only that address. List its source range, and nothing wider, in listen.trusted_proxies only if it adds the connecting address to the header itself, or if clients can reach it only through another proxy that does. If it only passes on what clients send, listing it lets them fake their address and get past access_control and rate_limits. Have it add the address to the header first if it can.",
                    if self.trusted.is_empty() { "listen.trusted_proxies is not set".to_string() } else { format!("{address} is not in listen.trusted_proxies") }
                ),
            );
        }
        let limits = self.config.get("limits");
        if limits.get("max_url_length").as_num().is_some_and(|max| request.url.encode_utf16().count() as f64 > max) {
            return Response::text(414, "uri too long");
        }
        if let Some(max) = limits.get("max_request_header_bytes").as_num() {
            let total: usize = request.headers.iter().map(|(name, value)| name.len() + value.len() + 4).sum();
            if total as f64 > max {
                return Response::text(431, "request header fields too large");
            }
        }
        let origin = self.public_url.clone().unwrap_or_else(|| url.origin().ascii_serialization());
        if path == "/" && method == "GET" {
            return pages::landing(&origin, self.config.get("oidc").get("issuer").as_str(), VERSION);
        }
        if path == "/.well-known/oauth-authorization-server" {
            let mut body = Map::new();
            body.insert("issuer".into(), json!(origin));
            if self.config.get("oidc").is_undefined() {
                body.insert("grant_types_supported".into(), json!([]));
            } else {
                body.insert("device_authorization_endpoint".into(), json!(format!("{origin}/oauth/device_authorization")));
                body.insert("token_endpoint".into(), json!(format!("{origin}/oauth/token")));
                body.insert("grant_types_supported".into(), json!(["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"]));
            }
            body.insert("response_types_supported".into(), json!([]));
            body.insert("token_endpoint_auth_methods_supported".into(), json!(["none"]));
            body.insert("scopes_supported".into(), json!(["openid", "profile", "email"]));
            body.insert("gateway_protocol_version".into(), json!(1));
            return Response::json(200, &Value::Object(body));
        }
        if path == "/protocol" && method == "GET" {
            let mut response = Response::text(200, super::protocol(!self.config.get("oidc").is_undefined(), false));
            response.headers.set("content-type", "text/markdown; charset=utf-8");
            return response;
        }
        let length = request.headers.get("content-length");
        if length.is_none() && request.headers.get("transfer-encoding").is_some_and(|value| !value.is_empty()) {
            return Response::text(411, "length required");
        }
        if let Some(length) = &length {
            let parsed = length.trim().parse::<f64>().unwrap_or(f64::NAN);
            if !parsed.is_finite() || parsed < 0.0 || parsed > num(limits.get("max_request_bytes"), 33554432.0) || request.body_skipped {
                return Response::text(413, "payload too large");
            }
        }
        let admin = self.config.get("admin");
        if !admin.is_undefined() && super::admin::is_admin_path(&path) {
            let authorization = request.headers.get("authorization");
            let mut oidc_admin = None;
            if !str_list(admin.get("admin_groups")).is_empty() && request.headers.get("x-api-key").is_none() {
                if let Some(token) = authorization.as_deref().and_then(|value| value.strip_prefix("Bearer ")) {
                    if let Some(session) = session::verify(token, &self.keys, self.public_url.as_deref()) {
                        if spend_admin(session.groups.as_deref(), admin) {
                            oidc_admin = Some(session.sub);
                        }
                    }
                }
            }
            let mode = admin.get("group_limit_mode").as_str().unwrap_or("min").to_string();
            return super::admin::handle(&self.store, &self.admin_keys, &request, &url, oidc_admin.as_deref(), ip, &mode).await;
        }
        if path == "/oauth/device_authorization" && method == "POST" {
            let Some(_) = &self.idp else { return not_found() };
            let rates = self.config.get("rate_limits").get("device_authorization");
            let count = match self.store.incr(&session::rate_key("devauth", ip.unwrap_or("unknown")), num(rates.get("window_seconds"), 600.0)).await {
                Ok(count) => count,
                Err(error) => return self.store_failure(&error.message, request_id),
            };
            if count as f64 > num(rates.get("max"), 30.0) {
                event("device.authorize", json!({"result": "rate_limited", "client_ip": ip}));
                self.rate_limited_warning("device_authorization", ip, untrusted_forward);
                return oauth_error("slow_down", 429, Some("Too many sign-in attempts came from your network, which other people may share."));
            }
            let device_code = session::random_token();
            let user_code = session::user_code();
            let record = json!({"status": "pending", "user_code": user_code, "created_at": chrono::Utc::now().timestamp_millis(), "client_ip": ip});
            let key = session::device_code_key(&device_code);
            let sealed = self.grant(record);
            let (first, second) = futures_util::join!(self.store.set(&key, &sealed, session::GRANT_SECONDS as f64), self.store.set(&session::user_code_key(&user_code), &key, session::GRANT_SECONDS as f64));
            if let Err(error) = first.and(second) {
                return self.store_failure(&error.message, request_id);
            }
            event("device.authorize", json!({"result": "success", "client_ip": ip}));
            let mut body = json!({
                "device_code": device_code,
                "user_code": user_code,
                "verification_uri": format!("{origin}/device"),
                "verification_uri_complete": format!("{origin}/device?user_code={}", url::form_urlencoded_component(&user_code)),
                "expires_in": session::GRANT_SECONDS,
                "interval": session::POLL_INTERVAL,
            });
            if let Some(notice) = self.config.get("login_notice").as_str() {
                body["login_notice"] = json!(notice);
            }
            return no_store(Response::json(200, &body));
        }
        let notice_host = reqwest::Url::parse(&origin).ok().and_then(|url| url.host_str().map(str::to_string)).unwrap_or_default();
        let notice = self.config.get("login_notice").as_str().map(|text| pages::Notice { text, host: &notice_host });
        if path == "/device" && method == "GET" {
            if self.idp.is_none() {
                return not_found();
            }
            let prefill = url.query_pairs().find(|(key, _)| key == "user_code").map(|(_, value)| value.into_owned());
            return pages::device(prefill.as_deref(), None, notice.as_ref(), &self.idp_origins);
        }
        let deny_path = path == "/device/deny";
        if (path == "/device" || deny_path) && method == "POST" {
            return self.verify_device(&request, &origin, deny_path, ip, untrusted_forward, notice.as_ref(), request_id).await;
        }
        if path == "/oauth/callback" {
            return self.callback(&request, &url, &origin, ip, request_id).await;
        }
        if path == "/oauth/token" && method == "POST" {
            return self.token(&request, ip, request_id).await;
        }
        let authorization = request.headers.get("authorization");
        let bearer = authorization.as_deref().and_then(|value| value.strip_prefix("Bearer "));
        let session = bearer.and_then(|token| session::verify(token, &self.keys, self.public_url.as_deref()));
        let Some(session) = session else {
            event("auth.denied", json!({"reason": if authorization.is_some() { "invalid_token" } else { "missing_token" }, "path": path, "client_ip": ip}));
            return upstream::error(401, "authentication_error", "invalid token", Some(request_id), &[]);
        };
        let groups = session.groups.clone().unwrap_or_default();
        let allowed_upstreams: Vec<Arc<Upstream>> = self
            .upstreams
            .iter()
            .filter(|upstream| upstream.config.get("groups").as_arr().is_none_or(|wanted| wanted.iter().any(|group| group.as_str().is_some_and(|group| groups.iter().any(|own| own == group)))))
            .cloned()
            .collect();
        let all_models = self.config.get("models").as_arr().cloned().unwrap_or_default();
        let models: Vec<Js> = all_models
            .into_iter()
            .filter(|model| {
                allowed_upstreams.iter().any(|upstream| model.get("upstream_model").as_obj().is_some_and(|map| map.contains_key(&upstream.name)))
                    || (!allowed_upstreams.is_empty() && crate::model_catalog::by_provider_id(&model.get("id").key_string()).is_some())
            })
            .collect();
        if path == "/managed/settings" {
            return self.managed_settings(&request, &session, request_id);
        }
        if path == "/api/oauth/usage" && method == "GET" {
            return match &self.meter {
                None => no_store(Response::text(404, "not configured")).with_header("pragma", "no-cache"),
                Some(meter) => meter.usage(&session, request_id).await,
            };
        }
        if path == "/user/bootstrap" && method == "GET" {
            return self.bootstrap(&session, &allowed_upstreams, &models, &origin, request_id);
        }
        if let Some(signal) = match path.as_str() {
            "/v1/metrics" => Some("metrics"),
            "/v1/logs" => Some("logs"),
            "/v1/traces" => Some("traces"),
            _ => None,
        }
        .filter(|_| method == "POST")
        {
            let destinations: Vec<Js> = self.config.get("telemetry").get("forward_to").as_arr().cloned().unwrap_or_default().into_iter().filter(|destination| destination.get(signal).truthy()).collect();
            if destinations.is_empty() {
                return Response::empty(200);
            }
            let content_type = request.headers.get("content-type").unwrap_or_else(|| "application/x-protobuf".into());
            let encoding = request.headers.get("content-encoding");
            self.telemetry.fanout(&self.client, &path, request.body.clone(), content_type, encoding, destinations, self.allow_loopback);
            return Response::empty(200);
        }
        let matched = self.policies.as_ref().and_then(|policies| policies.matching(&groups, session.email.as_deref()));
        let policy = matched.as_ref().map(|matched| matched.policy.as_ref());
        if path == "/v1/models" && method == "GET" {
            let windows = !policy.is_some_and(|policy| disables_1m(&policy.settings));
            return upstream::models_response(&models, &allowed_upstreams, self.config.get("auto_include_builtin_models").truthy(), policy, windows);
        }
        if (path == "/v1/messages" || path == "/v1/messages/count_tokens") && method == "POST" {
            return self.inference(&request, &url, &path, &session, &allowed_upstreams, &models, policy, request_id).await;
        }
        not_found()
    }

    fn store_failure(&self, message: &str, request_id: &str) -> Response {
        log("error", &format!("unhandled request_id={request_id}: {message}"));
        upstream::error(500, "api_error", "internal server error", Some(request_id), &[])
    }

    fn grant(&self, record: Value) -> String {
        let mut payload = Map::new();
        payload.insert("r".into(), record);
        session::seal("device_grant", payload, &self.keys, session::GRANT_SECONDS)
    }

    fn open_grant(&self, sealed: &str) -> Option<Value> {
        session::open("device_grant", sealed, &self.keys).and_then(|mut claims| claims.remove("r")).filter(|record| !record.is_null())
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_device(&self, request: &Request, origin: &str, deny_path: bool, ip: Option<&str>, forwarded: bool, notice: Option<&pages::Notice<'_>>, request_id: &str) -> Response {
        let event = |name: &str, fields: Value| {
            let mut all = Map::new();
            all.insert("request_id".into(), json!(request_id));
            if let Value::Object(fields) = fields {
                all.extend(fields);
            }
            audit(name, Value::Object(all));
        };
        if self.idp.is_none() {
            return not_found();
        }
        let page_error = |message: &str| pages::device(None, Some(message), notice, &self.idp_origins);
        let origin_header = request.headers.get("origin");
        let fetch_site = request.headers.get("sec-fetch-site");
        let same_site = match fetch_site.as_deref() {
            Some(site) => site == "same-origin" || site == "none",
            None => origin_header.as_deref() == Some(origin),
        };
        if !same_site {
            event("device.verify", json!({"result": "csrf_rejected", "client_ip": ip}));
            return page_error("This request came from another site and was blocked. Open the verification link directly.");
        }
        let rates = self.config.get("rate_limits").get("device_verify");
        let count = match self.store.incr(&session::rate_key("device", ip.unwrap_or("unknown")), num(rates.get("window_seconds"), 600.0)).await {
            Ok(count) => count,
            Err(error) => return self.store_failure(&error.message, request_id),
        };
        if count as f64 > num(rates.get("max"), 10.0) {
            event("device.verify", json!({"result": "rate_limited", "client_ip": ip}));
            self.rate_limited_warning("device_verify", ip, forwarded);
            return page_error("Too many attempts came from your network, which other people may share. Wait a few minutes and try again.");
        }
        let user_code = form_field(&request.body, "user_code");
        let device_key = match &user_code {
            Some(code) if !code.is_empty() => self.store.get(&session::user_code_key(code)).await.ok().flatten(),
            _ => None,
        };
        if deny_path {
            if let Some(key) = &device_key {
                if let Some(sealed) = self.store.get(key).await.ok().flatten() {
                    if let Some(record) = self.open_grant(&sealed).filter(|record| record.get("status").and_then(Value::as_str) == Some("pending")) {
                        let replaced = self.grant(json!({"status": "denied", "user_code": record["user_code"], "created_at": record["created_at"]}));
                        if self.store.set_if_unchanged(key, &sealed, &replaced, session::GRANT_SECONDS as f64).await.unwrap_or(false) {
                            let requested_at = record.get("created_at").and_then(Value::as_i64).and_then(chrono::DateTime::from_timestamp_millis).map(|at| at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string());
                            let mut fields = json!({"result": "denied", "client_ip": ip, "requested_from": record.get("client_ip")});
                            if let Some(at) = requested_at {
                                fields["requested_at"] = json!(at);
                            }
                            event("device.deny", fields);
                            self.forget_user_code(record.get("user_code").and_then(Value::as_str).unwrap_or(""), request_id).await;
                            return pages::denied(true);
                        }
                    }
                }
            }
        }
        if deny_path || device_key.is_none() {
            event("device.verify", json!({"result": "unknown_code", "client_ip": ip}));
            if deny_path {
                return pages::denied(false);
            }
            return page_error("That code was not recognized \u{2014} it may have expired. Check your device and try again.");
        }
        let idp = self.idp.as_ref().expect("checked above");
        let oidc_config = self.config.get("oidc");
        let verifier = session::random_token();
        let nonce = session::random_token();
        let browser = session::base64url(&session::random_bytes(32));
        let mut state = Map::new();
        state.insert("deviceCodeKey".into(), json!(device_key));
        state.insert("idpCodeVerifier".into(), json!(verifier));
        state.insert("nonce".into(), json!(nonce));
        state.insert("browserHash".into(), json!(session::sha256_hex(&browser)));
        let state = session::seal("oauth_state", state, &self.keys, session::STATE_SECONDS);
        let mut params: Vec<(String, String)> = oidc_config.get("extra_auth_params").as_obj().map(|map| map.iter().map(|(key, value)| (key.clone(), value.key_string())).collect()).unwrap_or_default();
        params.push(("redirect_uri".into(), format!("{origin}/oauth/callback")));
        params.push(("state".into(), state));
        params.push(("nonce".into(), nonce));
        if oidc_config.get("use_pkce").truthy() {
            params.push(("code_challenge".into(), oidc::code_challenge(&verifier)));
            params.push(("code_challenge_method".into(), "S256".into()));
        }
        params.push(("scope".into(), self.scope.clone()));
        params.push(("response_mode".into(), "query".into()));
        event("device.verify", json!({"result": "redirect", "client_ip": ip}));
        let mut response = Response::empty(302);
        response.headers.set("set-cookie", format!("{}={browser}; Max-Age=600; {}", self.cookie, self.cookie_attributes));
        response.headers.set("location", idp.authorization_url(&params));
        response
    }

    async fn forget_user_code(&self, code: &str, request_id: &str) {
        if let Err(error) = self.store.del(&session::user_code_key(code)).await {
            log("warn", &format!("user_code cleanup failed request_id={request_id}: {}", error.message));
        }
    }

    fn browser_cookie(&self, request: &Request) -> Option<String> {
        let header = request.headers.get("cookie").unwrap_or_default();
        header.split(';').find_map(|part| {
            let at = part.find('=')?;
            (at > 0 && part[..at].trim() == self.cookie).then(|| part[at + 1..].trim().to_string())
        })
    }

    async fn mint(&self, claims: &Map<String, Value>, event_name: &str, ip: Option<&str>, request_id: &str, userinfo: Option<&Map<String, Value>>, no_id_token: bool) -> Result<String, oidc::Failure> {
        let oidc_config = self.config.get("oidc");
        let groups_claim = oidc_config.get("groups_claim").as_str().unwrap_or("groups");
        let groups_path = oidc_config.get("groups_jsonpath").as_str();
        let email_claims: Vec<String> = match oidc_config.get("email_claim") {
            Js::Arr(list) => list.iter().map(Js::key_string).collect(),
            Js::Str(name) => vec![name.clone()],
            _ => vec!["email".into()],
        };
        let user_claim = oidc_config.get("user_id_claim").as_str().unwrap_or("sub");
        let fail = |message: &str| oidc::Failure { message: message.to_string(), ..Default::default() };
        let groups_of = |source: &Map<String, Value>| -> Option<Value> {
            match groups_path {
                Some(path) => oidc::jsonpath(source, path),
                None => oidc::claim(source, groups_claim).cloned(),
            }
        };
        let email_of = |source: &Map<String, Value>| email_claims.iter().find_map(|name| oidc::claim(source, name).filter(|value| !value.is_null()).cloned());
        let mut names: Vec<&String> = claims.keys().collect();
        names.sort();
        let mut line = format!("oidc id_token claim names request_id={request_id}: {}", names.iter().map(|name| name.as_str()).collect::<Vec<_>>().join(","));
        if let Some(info) = userinfo {
            let mut info_names: Vec<&String> = info.keys().collect();
            info_names.sort();
            line.push_str(&format!("; userinfo claim names: {}", info_names.iter().map(|name| name.as_str()).collect::<Vec<_>>().join(",")));
        }
        log("debug", &line);
        let email = email_of(claims).or_else(|| userinfo.and_then(email_of));
        let verified = claims.get("email_verified").or_else(|| userinfo.and_then(|info| info.get("email_verified")));
        if let Some(verified) = verified {
            if verified != &Value::Bool(true) && verified != &json!("true") {
                return Err(fail("id_token email is not verified"));
            }
        }
        let domains = str_list(oidc_config.get("allowed_email_domains"));
        if !domains.is_empty() {
            let Some(text) = email.as_ref().and_then(Value::as_str).filter(|text| text.contains('@')) else {
                return Err(fail("id_token missing email claim \u{2014} configure your IdP to include `email` in the id_token, or set oidc.email_claim if it uses a different claim name"));
            };
            if !domains.contains(&text[text.rfind('@').unwrap() + 1..].to_lowercase()) {
                return Err(fail("email domain not allowed"));
            }
        }
        if !claims.get("sub").and_then(Value::as_str).is_some_and(|sub| !sub.is_empty()) {
            return Err(fail("IdP claims missing required `sub`"));
        }
        let Some(sub) = oidc::claim(claims, user_claim).and_then(Value::as_str).filter(|sub| !sub.is_empty()).map(str::to_string) else {
            return Err(oidc::Failure {
                message: format!("oidc.user_id_claim names `{user_claim}`, which the IdP did not send as a non-empty string. Check oidc.scopes, and oidc.scope_on_refresh if only refreshes fail"),
                code: Some("USER_ID_CLAIM_MISSING".into()),
                ..Default::default()
            });
        };
        let email_text = email.as_ref().and_then(Value::as_str).map(str::to_string);
        let normalize = |value: Option<Value>| -> Option<Vec<String>> {
            match value? {
                Value::String(text) => (!text.is_empty()).then(|| vec![text]),
                Value::Array(list) => {
                    let out: Vec<String> = list.iter().filter_map(|item| item.as_str().filter(|text| !text.is_empty()).map(str::to_string)).collect();
                    (!out.is_empty()).then_some(out)
                }
                _ => None,
            }
        };
        let groups = if let Some(google) = &self.google_groups {
            let Some(address) = &email_text else {
                return Err(oidc::Failure { message: "oidc.google_groups is configured but the id_token has no email \u{2014} check oidc.email_claim and that the email scope is requested".into(), code: Some("GOOGLE_GROUPS_UNAVAILABLE".into()), ..Default::default() });
            };
            Some(google.lookup(address).await?)
        } else {
            let has_groups = groups_of(claims).is_some();
            let groups = if has_groups { normalize(groups_of(claims)) } else { userinfo.and_then(|info| normalize(groups_of(info))) };
            if event_name == "session.refresh" && !has_groups && userinfo.is_none() && self.upstreams.iter().any(|upstream| !upstream.config.get("groups").is_undefined()) {
                log(
                    "info",
                    &format!(
                        "refresh request_id={request_id}: no groups claim for sub={sub}, so only upstreams without groups serve them. {}",
                        if no_id_token {
                            "Your IdP sent no id_token on this refresh, and its userinfo response had no groups. If this developer is in a group, set your IdP to add groups to its userinfo response. Some IdPs send an id_token on refresh only when oidc.scope_on_refresh is true"
                        } else {
                            "If your IdP leaves groups out of the refreshed id_token, set oidc.userinfo_fallback: true"
                        }
                    ),
                );
            }
            groups
        };
        let allowed_groups = str_list(oidc_config.get("allowed_groups"));
        if !allowed_groups.is_empty() && !groups.as_ref().is_some_and(|groups| groups.iter().any(|group| allowed_groups.contains(group))) {
            return Err(fail("user is not a member of an allowed group"));
        }
        let name = claims.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()).or_else(|| userinfo.and_then(|info| info.get("name")).and_then(Value::as_str).filter(|name| !name.is_empty()));
        let tag = self.config.get("admin").get("billing_group_tag").as_str();
        let identity = session::Identity { sub: &sub, email: email_text.as_deref(), name, groups: groups.as_deref(), billing_group_tag: tag };
        let ttl = num(self.config.get("session").get("ttl_hours"), 1.0);
        let token = session::mint(&identity, &self.keys, ttl, self.public_url.as_deref());
        audit(event_name, json!({"request_id": request_id, "result": "success", "sub": sub, "email": email_text, "client_ip": ip, "ttl_hours": ttl}));
        Ok(token)
    }

    async fn userinfo_fallback(&self, claims: &Map<String, Value>, access_token: Option<&str>) -> Result<Option<Map<String, Value>>, oidc::Failure> {
        let oidc_config = self.config.get("oidc");
        let (Some(idp), Some(token)) = (&self.idp, access_token) else { return Ok(None) };
        if !oidc_config.get("userinfo_fallback").truthy() {
            return Ok(None);
        }
        let email_claims: Vec<String> = match oidc_config.get("email_claim") {
            Js::Arr(list) => list.iter().map(Js::key_string).collect(),
            Js::Str(name) => vec![name.clone()],
            _ => vec!["email".into()],
        };
        let has_email = email_claims.iter().any(|name| oidc::claim(claims, name).is_some_and(|value| !value.is_null()));
        let has_groups = match oidc_config.get("groups_jsonpath").as_str() {
            Some(path) => oidc::jsonpath(claims, path).is_some(),
            None => oidc::claim(claims, oidc_config.get("groups_claim").as_str().unwrap_or("groups")).is_some(),
        };
        if has_email && (self.google_groups.is_some() || has_groups) {
            return Ok(None);
        }
        let info = idp.userinfo(token).await?;
        if info.get("sub").and_then(Value::as_str) != claims.get("sub").and_then(Value::as_str) || info.get("sub").and_then(Value::as_str).is_none() {
            return Err(oidc::Failure { message: "userinfo sub missing or does not match id_token sub".into(), ..Default::default() });
        }
        Ok(Some(info))
    }

    async fn callback(&self, request: &Request, url: &reqwest::Url, origin: &str, ip: Option<&str>, request_id: &str) -> Response {
        let Some(idp) = &self.idp else { return not_found() };
        let event = |name: &str, fields: Value| {
            let mut all = Map::new();
            all.insert("request_id".into(), json!(request_id));
            if let Value::Object(fields) = fields {
                all.extend(fields);
            }
            audit(name, Value::Object(all));
        };
        let param = |name: &str| url.query_pairs().find(|(key, _)| key == name).map(|(_, value)| value.into_owned());
        if let Some(error) = param("error").filter(|error| !error.is_empty()) {
            return pages::result(Some(&match param("error_description").filter(|text| !text.is_empty()) {
                Some(description) => format!("{error}: {description}"),
                None => format!("Identity provider returned: {error}"),
            }));
        }
        let code = param("code").filter(|code| !code.is_empty());
        let state = param("state").filter(|state| !state.is_empty()).and_then(|state| session::open("oauth_state", &state, &self.keys));
        let (Some(code), Some(state)) = (code, state) else {
            return pages::result(Some("This sign-in link has expired. Try again from your device."));
        };
        let clear = format!("{}=; Max-Age=0; {}", self.cookie, self.cookie_attributes);
        let expected = state.get("browserHash").and_then(Value::as_str).unwrap_or("");
        let presented = self.browser_cookie(request).map(|cookie| session::sha256_hex(&cookie));
        let matches = expected.len() == 64 && presented.as_deref().is_some_and(|presented| session::constant_time_eq(presented.as_bytes(), expected.as_bytes()));
        if !matches {
            event("device.callback", json!({"result": "browser_mismatch", "client_ip": ip}));
            return pages::result(Some("This sign-in link was started in a different browser. Open the verification link on the same device that showed the code.")).with_header("set-cookie", clear);
        }
        let key = state.get("deviceCodeKey").and_then(Value::as_str).unwrap_or("").to_string();
        let sealed = self.store.get(&key).await.ok().flatten();
        let record = sealed.as_deref().and_then(|sealed| self.open_grant(sealed));
        let (Some(sealed), Some(record)) = (sealed, record.filter(|record| record.get("status").and_then(Value::as_str) == Some("pending"))) else {
            return pages::result(Some("This device code has already been used or has expired."));
        };
        let user_code = record.get("user_code").and_then(Value::as_str).unwrap_or("").to_string();
        let created_at = record.get("created_at").cloned().unwrap_or(Value::Null);
        let oidc_config = self.config.get("oidc");
        let verifier = oidc_config.get("use_pkce").truthy().then(|| state.get("idpCodeVerifier").and_then(Value::as_str).unwrap_or("").to_string());
        let nonce = state.get("nonce").and_then(Value::as_str).unwrap_or("").to_string();
        let iss = param("iss").filter(|iss| !iss.is_empty());
        let exchanged = async {
            let extra = match &self.assertion {
                Some(assertion) => assertion.fields()?,
                None => Vec::new(),
            };
            let tokens = idp.callback(&format!("{origin}/oauth/callback"), &code, iss.as_deref(), verifier.as_deref(), &nonce, extra).await?;
            let claims = tokens.claims.clone().unwrap_or_default();
            let info = self.userinfo_fallback(&claims, tokens.access_token.as_deref()).await?;
            let token = self.mint(&claims, "session.mint", ip, request_id, info.as_ref(), false).await?;
            Ok::<_, oidc::Failure>((tokens, token))
        }
        .await;
        match exchanged {
            Ok((tokens, token)) => {
                let mut complete = json!({"status": "complete", "user_code": user_code, "created_at": created_at, "access_token": token});
                if let Some(refresh) = &tokens.refresh_token {
                    complete["refresh_token"] = json!(refresh);
                }
                complete["expires_in"] = json!(num(self.config.get("session").get("ttl_hours"), 1.0) * 3600.0);
                let stored = self.store.set_if_unchanged(&key, &sealed, &self.grant(complete), session::GRANT_SECONDS as f64).await.unwrap_or(false);
                if stored {
                    self.forget_user_code(&user_code, request_id).await;
                } else {
                    event("device.callback", json!({"result": "not_pending", "client_ip": ip}));
                }
                pages::result(if stored { None } else { Some("This device code has already been used or has expired.") }).with_header("set-cookie", clear)
            }
            Err(failure) => {
                log("warn", &format!("token exchange failed request_id={request_id}: {}", failure.message));
                event("session.mint", json!({"result": "fail", "client_ip": ip, "err": failure.message}));
                if self.store.set_if_unchanged(&key, &sealed, &self.grant(json!({"status": "denied", "user_code": user_code, "created_at": created_at})), session::GRANT_SECONDS as f64).await.unwrap_or(false) {
                    self.forget_user_code(&user_code, request_id).await;
                }
                pages::result(Some("Sign-in could not be completed."))
            }
        }
    }

    async fn token(&self, request: &Request, ip: Option<&str>, request_id: &str) -> Response {
        let Some(idp) = &self.idp else { return not_found() };
        let grant = form_field(&request.body, "grant_type");
        if grant.as_deref() == Some("urn:ietf:params:oauth:grant-type:device_code") {
            let Some(code) = form_field(&request.body, "device_code").filter(|code| !code.is_empty()) else { return oauth_error("invalid_request", 400, None) };
            let key = session::device_code_key(&code);
            let sealed = match self.store.get(&key).await {
                Ok(sealed) => sealed,
                Err(error) => return self.store_failure(&error.message, request_id),
            };
            let Some(record) = sealed.as_deref().and_then(|sealed| self.open_grant(sealed)) else { return oauth_error("expired_token", 400, None) };
            match record.get("status").and_then(Value::as_str) {
                Some("pending") => {
                    let polls = self.store.incr(&session::rate_key("poll", &key), (session::POLL_INTERVAL - 1) as f64).await.unwrap_or(0);
                    if polls > 1 {
                        return oauth_error("slow_down", 429, None);
                    }
                    return oauth_error("authorization_pending", 400, None);
                }
                Some("denied") => {
                    let _ = self.store.del(&key).await;
                    return oauth_error("access_denied", 400, None);
                }
                _ => {
                    let _ = self.store.del(&key).await;
                    let mut body = Map::new();
                    body.insert("access_token".into(), record.get("access_token").cloned().unwrap_or(Value::Null));
                    if let Some(refresh) = record.get("refresh_token") {
                        body.insert("refresh_token".into(), refresh.clone());
                    }
                    body.insert("token_type".into(), json!("Bearer"));
                    body.insert("expires_in".into(), record.get("expires_in").cloned().unwrap_or(Value::Null));
                    return no_store(Response::json(200, &Value::Object(body)));
                }
            }
        }
        if grant.as_deref() == Some("refresh_token") {
            let Some(refresh) = form_field(&request.body, "refresh_token").filter(|token| !token.is_empty()) else { return oauth_error("invalid_request", 400, None) };
            let mut step = "token_endpoint";
            let mut extra: Vec<(String, String)> = if self.config.get("oidc").get("scope_on_refresh").truthy() { vec![("scope".into(), self.scope.clone())] } else { Vec::new() };
            let outcome = async {
                if let Some(assertion) = &self.assertion {
                    extra.extend(assertion.fields()?);
                }
                let tokens = idp.refresh(&refresh, extra).await?;
                let (claims, info, no_id_token) = match &tokens.claims {
                    None => {
                        let Some(access) = &tokens.access_token else { return Err(oidc::Failure { message: "IdP refresh response had neither id_token nor access_token".into(), ..Default::default() }) };
                        step = "userinfo_no_id_token";
                        (idp.userinfo(access).await?, None, true)
                    }
                    Some(claims) => {
                        step = "userinfo_fallback";
                        let info = self.userinfo_fallback(claims, tokens.access_token.as_deref()).await?;
                        (claims.clone(), info, false)
                    }
                };
                step = "claims";
                let token = self.mint(&claims, "session.refresh", ip, request_id, info.as_ref(), no_id_token).await?;
                Ok::<_, oidc::Failure>((token, tokens.refresh_token))
            }
            .await;
            return match outcome {
                Ok((token, rotated)) => {
                    let ttl = num(self.config.get("session").get("ttl_hours"), 1.0);
                    no_store(Response::json(200, &json!({"access_token": token, "refresh_token": rotated.unwrap_or(refresh), "token_type": "Bearer", "expires_in": ttl * 3600.0})))
                }
                Err(failure) => {
                    let idp_side = failure.response || failure.code.is_some() || failure.rp;
                    let invalid = failure.error.as_deref() == Some("invalid_grant");
                    let answer = if idp_side && !invalid { "temporarily_unavailable" } else { "invalid_grant" };
                    log("warn", &format!("refresh failed request_id={request_id}: {} (at {step}, answered {answer})", failure.message));
                    audit("session.refresh", json!({"request_id": request_id, "result": "fail", "client_ip": ip, "err": failure.message, "step": step, "answer": answer}));
                    oauth_error(answer, if answer == "temporarily_unavailable" { 503 } else { 401 }, None)
                }
            };
        }
        oauth_error("unsupported_grant_type", 400, None)
    }

    fn managed_settings(&self, request: &Request, session: &Session, request_id: &str) -> Response {
        let version_headers = |response: Response| response.with_header("x-cc-gateway-version", VERSION).with_header("vary", "User-Agent");
        let not_here = |body: &str| no_store(version_headers(Response::text(404, body)));
        let Some(policies) = &self.policies else { return not_here("not configured") };
        let groups = session.groups.clone().unwrap_or_default();
        let Some(matched) = policies.matching(&groups, session.email.as_deref()) else {
            log("warn", &format!("no managed policy matched for sub={} (groups: {}) request_id={request_id}", session.sub, if groups.is_empty() { "none".to_string() } else { groups.join(",") }));
            return not_here("no policy matched");
        };
        let policy = &matched.policy;
        let desktop_agent = request.headers.get("user-agent").is_some_and(|agent| desktop_session(&agent));
        if desktop_agent && !policy.desktop_session {
            if policy.serve_to_desktop != Js::Bool(false) {
                log("info", &format!("managed policy {} withheld from a Claude Desktop session for sub={}: it has no `code` settings request_id={request_id}", matched.index, session.sub));
            }
            return not_here("not served to Claude Desktop sessions");
        }
        let etag = format!("\"{}\"", policy.checksum);
        let presented = request.headers.get("if-none-match");
        if presented.as_deref() == Some("*") && policy.under_code && policy.desktop_session {
            log("info", &format!("Claude Desktop's Code tab doesn't start for sub={}: managed policy {} has `code` settings, and Claude Code on that machine doesn't take this gateway's settings. To let the Code tab start, name this gateway in forceLoginGatewayUrl in that machine's Claude Code managed settings, and make sure the machine resolves the gateway's hostname itself and reaches it over HTTPS on a private network. request_id={request_id}", session.sub, matched.index));
            return no_store(version_headers(Response::empty(304)));
        }
        if presented.as_deref() == Some(etag.as_str()) {
            return version_headers(Response::empty(304));
        }
        let mut fields = json!({"request_id": request_id, "sub": session.sub, "email": session.email, "policy_index": matched.index});
        if let Some(indexes) = &matched.indexes {
            fields["policy_indexes"] = json!(indexes);
        }
        fields["checksum"] = json!(policy.checksum);
        audit("managed.serve", fields);
        version_headers(Response::json(200, &policy.payload)).with_header("etag", etag)
    }

    fn bootstrap(&self, session: &Session, upstreams: &[Arc<Upstream>], models: &[Js], origin: &str, request_id: &str) -> Response {
        let denied = |reason: &str, message: &str| {
            audit("desktop_bootstrap.denied", json!({"request_id": request_id, "reason": reason, "sub": session.sub, "email": session.email}));
            no_store(upstream::error(404, "not_found_error", message, Some(request_id), &[]))
        };
        let Some(policies) = self.policies.as_ref().filter(|_| self.desktop_configured) else {
            return denied("not_configured", "Claude Desktop is not configured on this gateway \u{2014} add a \"desktop:\" block to a managed policy");
        };
        let groups = session.groups.clone().unwrap_or_default();
        let matched = policies.matching(&groups, session.email.as_deref());
        let Some(matched) = matched.filter(|matched| !matched.policy.desktop.is_undefined()) else {
            let found = policies.matching(&groups, session.email.as_deref()).is_some();
            log("warn", &format!("no desktop-enabled managed policy matched for sub={} (groups: {}) request_id={request_id}", session.sub, if groups.is_empty() { "none".to_string() } else { groups.join(",") }));
            audit("desktop_bootstrap.denied", json!({"request_id": request_id, "reason": if found { "policy_not_opted_in" } else { "no_policy_matched" }, "sub": session.sub, "email": session.email}));
            return no_store(upstream::error(404, "not_found_error", if found { "the policy matching this user does not opt into desktop \u{2014} add a \"desktop:\" block to it" } else { "no policy matched" }, Some(request_id), &[]));
        };
        let body = super::meter::desktop_bootstrap(&self.config, upstreams, models, &matched.policy, session, origin);
        let admin = spend_admin(session.groups.as_deref(), self.config.get("admin"));
        let mut fields = json!({"request_id": request_id, "sub": session.sub, "email": session.email, "policy_index": matched.index});
        if let Some(indexes) = &matched.indexes {
            fields["policy_indexes"] = json!(indexes);
        }
        audit("desktop_bootstrap.serve", fields);
        no_store(Response::json(200, &body)).with_header("x-gateway-spend-admin", admin.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    async fn inference(&self, request: &Request, url: &reqwest::Url, path: &str, session: &Session, upstreams: &[Arc<Upstream>], models: &[Js], policy: Option<&check::Served>, request_id: &str) -> Response {
        let load_test = self.load_test.as_deref();
        let renamed;
        let session = match load_test.and(request.headers.get("x-load-test-user")) {
            Some(number) => {
                static DIGITS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^[0-9]{1,7}$").expect("static regex"));
                if !DIGITS.is_match(&number) {
                    audit(
                        "inference",
                        json!({"request_id": request_id, "sub": session.sub, "email": session.email, "path": path, "model": null, "upstream": null, "upstream_request_id": null, "upstream_cloud_request_id": null, "load_test": true, "status": 400, "ms": 0}),
                    );
                    return upstream::error(400, "invalid_request_error", "x-load-test-user must be a whole number of at most 7 digits", Some(request_id), &[]);
                }
                renamed = Session { sub: format!("{}+loadtest-{}", session.sub, number.parse::<u64>().unwrap_or(0)), ..session.clone() };
                &renamed
            }
            None => session,
        };
        let mut prechecked = None;
        if let (Some(meter), "/v1/messages") = (&self.meter, path) {
            match meter.precheck(session, request_id).await {
                super::meter::Precheck::Blocked(response) => return response,
                super::meter::Precheck::Pass { headers, paying_group } => prechecked = Some((headers, paying_group)),
            }
        }
        let started = Instant::now();
        if let (Some(test), "/v1/messages") = (load_test, path) {
            test.body_read(request.body.len(), &session.sub);
        }
        let refused = |message: &str| {
            let mut fields = json!({"request_id": request_id, "sub": session.sub, "email": session.email, "path": path, "model": null, "upstream": null, "upstream_request_id": null, "upstream_cloud_request_id": null});
            if load_test.is_some() {
                fields["load_test"] = json!(true);
            }
            fields["status"] = json!(400);
            fields["ms"] = json!(started.elapsed().as_millis() as u64);
            audit("inference", fields);
            upstream::error(400, "invalid_request_error", message, Some(request_id), &[])
        };
        let text = String::from_utf8_lossy(&request.body).to_string();
        let Ok(mut parsed) = serde_json::from_str::<Value>(&text) else { return refused("invalid JSON") };
        if !parsed.is_object() {
            return refused("request body must be a JSON object");
        }
        let mut headers = request.headers.clone();
        let tag = session.billing_group_tag.clone().or_else(|| self.config.get("admin").get("billing_group_tag").as_str().map(str::to_string));
        let mut billing = None;
        let mut body = request.body.clone();
        if let Some(tag) = &tag {
            let beta = headers.get("anthropic-beta");
            let parts: Vec<String> = beta.clone().unwrap_or_default().split(',').map(|part| part.trim().to_string()).collect();
            if parts.iter().any(|part| part == "request-tags-2026-08-21") {
                let rest: Vec<String> = parts.into_iter().filter(|part| !part.is_empty() && part != "request-tags-2026-08-21").collect();
                if rest.is_empty() {
                    headers.delete("anthropic-beta");
                } else {
                    headers.set("anthropic-beta", rest.join(","));
                }
            }
            if let Some(tags) = parsed.get("tags").cloned() {
                if path == "/v1/messages" {
                    let chosen = tags.as_object().and_then(|object| object.get(tag));
                    billing = chosen.map(|value| match value.as_str() {
                        Some(group) if session.groups.as_ref().is_some_and(|groups| groups.iter().any(|own| own == group)) => json!({"billing_group": group}),
                        _ => json!({"billing_group_ignored": true}),
                    });
                }
                parsed.as_object_mut().unwrap().remove("tags");
                body = parsed.to_string().into_bytes();
            }
        }
        let metered_body = (self.meter.is_some() && path == "/v1/messages" && parsed.get("stream") != Some(&Value::Bool(true))).then(|| parsed.clone());
        let fast = metered_body.as_ref().is_some_and(|body| body.get("speed").and_then(Value::as_str) == Some("fast"));
        let search = url.query().map(|query| format!("?{query}")).unwrap_or_default();
        let timeouts = self.config.get("timeouts");
        let route = upstream::Route {
            path,
            search: &search,
            method: &request.method,
            headers: &headers,
            signal: &request.signal,
            upstreams,
            models,
            auto_include: self.config.get("auto_include_builtin_models").truthy(),
            policy,
            ttfb_ms: num(timeouts.get("upstream_ttfb_ms"), 120000.0) as u64,
            ttfb_on_sdk: timeouts.get("operator_set").truthy(),
            request_id,
            user: Some((&session.sub, session.email.as_deref())),
            client: &self.client,
            allow_loopback: self.allow_loopback,
            load_test,
        };
        let sent = Instant::now();
        let mut response = upstream::send(&route, &body, &parsed).await;
        let header = |name: &str| response.headers.get(name);
        let id_of = |value: Option<String>| value.and_then(|value| {
            static ID: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"[A-Za-z0-9._-]{1,64}").expect("static regex"));
            ID.find(&value).map(|found| found.as_str().to_string())
        });
        let model = header("x-gateway-model");
        let upstream_name = header("x-gateway-upstream");
        let wire = header("x-gateway-upstream-model");
        let mut fields = json!({
            "request_id": request_id,
            "sub": session.sub,
            "email": session.email,
            "path": path,
            "model": model,
            "upstream": upstream_name,
            "upstream_request_id": id_of(header("x-gateway-upstream-request-id")),
            "upstream_cloud_request_id": id_of(header("x-gateway-upstream-cloud-request-id")),
        });
        if let Some(Value::Object(billing)) = &billing {
            for (key, value) in billing {
                fields[key] = value.clone();
            }
        }
        if load_test.is_some() {
            fields["load_test"] = json!(true);
        }
        fields["status"] = json!(response.status);
        fields["ms"] = json!(sent.elapsed().as_millis() as u64);
        audit("inference", fields);
        for name in upstream::ROUTING {
            response.headers.delete(name);
        }
        response.headers.delete("x-cri-upstream-kind");
        if response.ok() {
            if let Some((headers, _)) = &prechecked {
                for (name, value) in headers {
                    response.headers.set(name, value.clone());
                }
            }
            response.headers.set("request-id", request_id.to_string());
        }
        if response.status == 501 {
            self.repeats.warn(&format!("upstream 501 on {path}"));
        }
        if let (Some(meter), "/v1/messages") = (&self.meter, path) {
            let paying = prechecked.and_then(|(_, group)| group);
            return meter.meter(response, session, paying, request_id, billing, upstream_name, wire, model, metered_body, upstreams.to_vec(), models.to_vec(), fast);
        }
        response
    }
}

fn desktop_session(agent: &str) -> bool {
    static AGENT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^claude-(?:cli|code)/\S+ \(([^)]*)\)").expect("static regex"));
    AGENT.captures(agent).is_some_and(|captures| captures[1].split(',').any(|part| matches!(part.trim(), "claude-desktop" | "claude-desktop-3p" | "local-agent" | "local_agent")))
}

pub fn spend_admin(groups: Option<&[String]>, admin: &Js) -> bool {
    let wanted = str_list(admin.get("admin_groups"));
    !admin.is_undefined() && !wanted.is_empty() && groups.unwrap_or_default().iter().any(|group| wanted.contains(group))
}

pub fn disables_1m(settings: &Js) -> bool {
    let value = settings.get("env").get("CLAUDE_CODE_DISABLE_1M_CONTEXT");
    let text = match value {
        Js::Str(text) => Some(text.clone()),
        Js::Bool(flag) => Some(flag.to_string()),
        Js::Num(number) => Some(super::js::number(*number)),
        _ => None,
    };
    crate::env_registry::parse_bool(text.as_deref())
}

fn drain_window(value: Option<i64>) -> u64 {
    value.filter(|ms| *ms > 0).unwrap_or(25000) as u64
}

pub async fn drain_on_signal(running: Running) -> i32 {
    let window = drain_window(crate::env_registry::env_int("CLAUDE_GATEWAY_DRAIN_TIMEOUT_MS"));
    let mut signals = crate::platform::Signals::new(&[crate::platform::SIGTERM, crate::platform::SIGINT]).expect("SIGTERM and SIGINT handlers");
    let name = |signal: i32| if signal == crate::platform::SIGTERM { "SIGTERM" } else { "SIGINT" };
    let first = name(signals.recv().await);
    log("info", &format!("{first} received: shutting down. Refusing new connections; open requests get up to {}s to finish (set by CLAUDE_GATEWAY_DRAIN_TIMEOUT_MS)", super::js::number(window as f64 / 1000.0)));
    let deadline = window + 3000;
    let drained = tokio::select! {
        cut = running.drain(window) => Some(cut),
        second = signals.recv() => {
            let second = name(second);
            log("warn", &format!("{second} received while shutting down: not waiting any longer, closing open requests now and exiting"));
            running.stop();
            None
        }
        _ = tokio::time::sleep(Duration::from_millis(deadline)) => {
            log("warn", &format!("shutdown still not finished {}s after the signal: exiting now. Requests still open are cut and their spend may not be recorded", super::js::number(deadline as f64 / 1000.0)));
            None
        }
    };
    if let Some(cut) = drained {
        if cut == 0 {
            log("info", "shutdown complete: every open request finished, none was cut");
        } else {
            log("warn", &format!("drain window over after {}s: cut {cut} request(s) still open. Raise CLAUDE_GATEWAY_DRAIN_TIMEOUT_MS and the orchestrator's grace period together to give streams longer", super::js::number(window as f64 / 1000.0)));
        }
    }
    0
}

mod url {
    pub fn form_urlencoded_component(text: &str) -> String {
        text.bytes().map(|byte| if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) { (byte as char).to_string() } else { format!("%{byte:02X}") }).collect()
    }
}

#[cfg(test)]
mod rows;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    pub(super) const SECRET: &str = "0123456789abcdef0123456789abcdef";

    pub(super) type Seen = Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Vec<u8>)>>>;

    pub(super) async fn fake(answer: impl Fn(&Request) -> Response + Send + Sync + 'static) -> (http::Server, Seen) {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let answer = Arc::new(answer);
        let handler: http::Handler = Arc::new(move |request: Request| {
            let reply = answer(&request);
            let url = request.parsed_url();
            record.lock().unwrap().push((request.method.clone(), format!("{}{}", url.path(), url.query().map(|query| format!("?{query}")).unwrap_or_default()), request.headers.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(), request.body.clone()));
            async move { reply }.boxed()
        });
        (http::serve("127.0.0.1", 0, None, 1 << 20, handler).await.unwrap(), seen)
    }

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    pub(super) async fn gateway(yaml: &str, store: Arc<store::Memory>, discovery: Option<String>) -> (Running, String, String) {
        gateway_with(yaml, store, discovery, Options::default()).await
    }

    pub(super) async fn gateway_with(yaml: &str, store: Arc<store::Memory>, discovery: Option<String>, options: Options) -> (Running, String, String) {
        let dir = std::env::temp_dir().join(format!("gateway-serve-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gateway.yaml");
        std::fs::write(&path, yaml).unwrap();
        let path = path.to_str().unwrap().to_string();
        let mut config = super::super::load(&path).unwrap();
        if let Js::Obj(root) = &mut config {
            if let Some(Js::Arr(upstreams)) = root.get_mut("upstreams") {
                for upstream in upstreams {
                    if let Js::Obj(fields) = upstream {
                        if let Some(Js::Str(url)) = fields.get_mut("base_url") {
                            *url = url.replace("https://loopback.test:", "http://127.0.0.1:");
                        }
                    }
                }
            }
        }
        let discovery = match discovery {
            Some(url) => url,
            None => {
                let idp_base = Arc::new(Mutex::new(String::new()));
                let (idp, _) = fake(idp_answer(idp_base.clone())).await;
                *idp_base.lock().unwrap() = format!("http://127.0.0.1:{}", idp.port);
                let url = idp_base.lock().unwrap().clone();
                url
            }
        };
        let options = Options { store: Some(store), allow_loopback: Some(true), skip_metadata_probe: true, discovery: Some(discovery), ..options };
        let running = start(&path, config, options).await.unwrap();
        let base = format!("http://127.0.0.1:{}", running.port);
        (running, base, path)
    }

    pub(super) fn config(port: u16, extra: &str) -> String {
        format!(
            "listen:\n  host: 127.0.0.1\n  port: 0\nupstreams:\n  - provider: anthropic\n    base_url: https://loopback.test:{port}\n    auth: {{api_key: sk-test}}\nsession:\n  jwt_secret: \"{SECRET}\"\nstore:\n  postgres_url: postgres://localhost/gw\noidc:\n  issuer: https://idp.example.com\n  client_id: gw\n  client_secret: s3cret\n{extra}"
        )
    }

    pub(super) fn token(sub: &str, email: &str, groups: &[&str]) -> String {
        let groups: Vec<String> = groups.iter().map(|group| group.to_string()).collect();
        session::mint(&session::Identity { sub, email: Some(email), name: None, groups: Some(&groups), billing_group_tag: None }, &session::keys(&[SECRET.to_string()]), 1.0, None)
    }

    pub(super) fn logged(needle: &str) -> bool {
        check::LINES.lock().unwrap().iter().any(|line| line.contains(needle))
    }

    pub(super) fn idp_answer(base: Arc<Mutex<String>>) -> impl Fn(&Request) -> Response + Send + Sync + 'static {
        move |request: &Request| {
            let base = base.lock().unwrap().clone();
            match request.parsed_url().path() {
                "/.well-known/openid-configuration" => Response::json(
                    200,
                    &json!({"issuer": "https://idp.example.com", "authorization_endpoint": format!("{base}/authorize"), "token_endpoint": format!("{base}/token"), "jwks_uri": format!("{base}/jwks"), "userinfo_endpoint": format!("{base}/userinfo")}),
                ),
                _ => Response::text(404, "nope"),
            }
        }
    }

    #[tokio::test]
    async fn health_landing_discovery_protocol_and_refusals_answer_as_the_reference() {
        let (upstream, _) = fake(|_| Response::text(200, "{}")).await;
        let (running, base, _) = gateway(&config(upstream.port, ""), Arc::new(store::Memory::default()), None).await;
        let client = reqwest::Client::new();
        let health = client.get(format!("{base}/healthz")).header("x-client-request-id", "trace.1").send().await.unwrap();
        assert_eq!(health.headers()["x-request-id"], "trace.1");
        assert_eq!(health.headers()["x-frame-options"], "DENY");
        assert_eq!(health.headers()["referrer-policy"], "no-referrer");
        assert_eq!(health.text().await.unwrap(), "ok");
        assert_eq!(client.get(format!("{base}/readyz")).send().await.unwrap().text().await.unwrap(), "ready");
        let landing = client.get(format!("{base}/")).send().await.unwrap().text().await.unwrap();
        assert!(landing.contains(&format!("Running at {base}\n")) && landing.contains("Identity provider   idp.example.com") && landing.contains(&format!("Version             {VERSION}")));
        let known: Value = client.get(format!("{base}/.well-known/oauth-authorization-server")).send().await.unwrap().json().await.unwrap();
        assert_eq!(
            known.to_string(),
            format!("{{\"issuer\":\"{base}\",\"device_authorization_endpoint\":\"{base}/oauth/device_authorization\",\"token_endpoint\":\"{base}/oauth/token\",\"grant_types_supported\":[\"urn:ietf:params:oauth:grant-type:device_code\",\"refresh_token\"],\"response_types_supported\":[],\"token_endpoint_auth_methods_supported\":[\"none\"],\"scopes_supported\":[\"openid\",\"profile\",\"email\"],\"gateway_protocol_version\":1}}")
        );
        let protocol = client.get(format!("{base}/protocol")).send().await.unwrap();
        assert_eq!(protocol.headers()["content-type"], "text/markdown; charset=utf-8");
        assert!(protocol.text().await.unwrap().starts_with("# Claude Code gateway protocol\n"));
        let denied = client.get(format!("{base}/v1/models")).send().await.unwrap();
        assert_eq!(denied.status(), 401);
        let id = denied.headers()["x-request-id"].to_str().unwrap().to_string();
        assert_eq!(denied.text().await.unwrap(), format!("{{\"type\":\"error\",\"request_id\":\"{id}\",\"error\":{{\"type\":\"authentication_error\",\"message\":\"invalid token\"}}}}"));
        assert!(logged(&format!("\"evt\":\"auth.denied\",\"request_id\":\"{id}\",\"reason\":\"missing_token\",\"path\":\"/v1/models\"")));
        let missing = client.get(format!("{base}/nothing")).bearer_auth(token("u1", "u1@example.com", &[])).send().await.unwrap();
        assert_eq!((missing.status().as_u16(), missing.text().await.unwrap()), (404, "not found".to_string()));
        assert!(logged(&format!("info claude gateway listening on http://127.0.0.1:{}", running.port)));
        assert!(logged("info upstreams 1: anthropic(anthropic)"));
        assert!(logged("info managed settings: not configured"));
        assert!(logged("info upstream requests: at most 256 at once per process (set BUN_CONFIG_MAX_HTTP_REQUESTS to change)"));
        assert!(logged("info client IPs: TCP peer address (listen.trusted_proxies empty)"));
        running.stop();
    }

    #[tokio::test]
    async fn the_model_list_leads_with_opus_4_6_then_sonnet_5_5() {
        let (upstream, _) = fake(|_| Response::text(200, "{}")).await;
        let (running, base, _) = gateway(&config(upstream.port, ""), Arc::new(store::Memory::default()), None).await;
        let listed: Value = reqwest::Client::new().get(format!("{base}/v1/models")).bearer_auth(token("u1", "u1@example.com", &[])).send().await.unwrap().json().await.unwrap();
        let rows = listed["data"].as_array().unwrap();
        let ids: Vec<&str> = rows.iter().map(|row| row["id"].as_str().unwrap()).collect();
        assert_eq!(&ids[..4], ["claude-opus-4-6", "claude-sonnet-5-5", "claude-haiku-4-5-20251001", "claude-fable-5-2"]);
        assert!(!ids.contains(&"claude-sonnet-4-0"));
        assert_eq!(rows[0].get("max_input_tokens"), None, "Opus 4.6's 1M window is opt-in, so its window is not certain");
        assert_eq!(rows[1]["max_input_tokens"], 1000000);
        assert_eq!(rows[2]["max_input_tokens"], 200000);
        assert_eq!(rows[1]["display_name"], "claude-sonnet-5-5");
        assert_eq!((listed["has_more"].clone(), listed["first_id"].clone()), (json!(false), Value::Null));
        running.stop();
    }

    #[tokio::test]
    async fn inference_passes_through_with_the_gateway_headers_and_audit_event() {
        let (upstream, seen) = fake(|_| Response::json(200, &json!({"id": "msg_1", "type": "message", "usage": {"input_tokens": 3, "output_tokens": 5}})).with_header("request-id", "req_upstream_1")).await;
        let (running, base, _) = gateway(&config(upstream.port, ""), Arc::new(store::Memory::default()), None).await;
        let reply = reqwest::Client::new()
            .post(format!("{base}/v1/messages?beta=true"))
            .bearer_auth(token("u1", "u1@example.com", &[]))
            .header("user-agent", format!("claude-cli/{VERSION} (external, cli)"))
            .header("anthropic-version", "2023-06-01")
            .header("x-stainless-lang", "js")
            .body("{\"model\":\"claude-sonnet-5-5\",\"max_tokens\":8,\"messages\":[]}")
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 200);
        let gateway_id = reply.headers()["x-request-id"].to_str().unwrap().to_string();
        assert_eq!(reply.headers()["request-id"], gateway_id.as_str());
        assert!(reply.headers().get("x-gateway-upstream").is_none() && reply.headers().get("x-gateway-model").is_none());
        assert_eq!(reply.json::<Value>().await.unwrap()["id"], "msg_1");
        let (method, path, headers, body) = seen.lock().unwrap()[0].clone();
        assert_eq!((method.as_str(), path.as_str()), ("POST", "/v1/messages?beta=true"));
        let header = |name: &str| headers.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone());
        assert_eq!(header("x-api-key").as_deref(), Some("sk-test"));
        assert_eq!(header("authorization"), None);
        assert_eq!(header("user-agent"), Some(format!("claude-cli/{VERSION} (external, cli) cc-gateway/{VERSION}")));
        assert_eq!(header("x-stainless-lang").as_deref(), Some("js"));
        assert_eq!(String::from_utf8(body).unwrap(), "{\"model\":\"claude-sonnet-5-5\",\"max_tokens\":8,\"messages\":[]}");
        assert!(logged(&format!("\"evt\":\"inference\",\"request_id\":\"{gateway_id}\",\"sub\":\"u1\",\"email\":\"u1@example.com\",\"path\":\"/v1/messages\",\"model\":\"claude-sonnet-5-5\",\"upstream\":\"anthropic\",\"upstream_request_id\":\"req_upstream_1\",\"upstream_cloud_request_id\":null,\"status\":200")));
        let refused = reqwest::Client::new().post(format!("{base}/v1/messages")).bearer_auth(token("u1", "u1@example.com", &[])).body("{\"max_tokens\":8}").send().await.unwrap();
        let refused_id = refused.headers()["x-request-id"].to_str().unwrap().to_string();
        assert_eq!(refused.text().await.unwrap(), format!("{{\"type\":\"error\",\"request_id\":\"{refused_id}\",\"error\":{{\"type\":\"invalid_request_error\",\"message\":\"model is required\"}}}}"));
        running.stop();
    }

    #[tokio::test]
    async fn every_upstream_failing_answers_502_and_logs_why() {
        let (failing, _) = fake(|_| Response::text(500, "boom")).await;
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = closed.local_addr().unwrap().port();
        drop(closed);
        let yaml = format!(
            "listen:\n  host: 127.0.0.1\n  port: 0\nupstreams:\n  - provider: anthropic\n    name: first\n    base_url: https://loopback.test:{}\n    auth: {{api_key: sk-a}}\n  - provider: anthropic\n    name: second\n    base_url: https://loopback.test:{dead}\n    auth: {{api_key: sk-b}}\nsession:\n  jwt_secret: \"{SECRET}\"\nstore:\n  postgres_url: postgres://localhost/gw\noidc:\n  issuer: https://idp.example.com\n  client_id: gw\n  client_secret: s3cret\n",
            failing.port
        );
        let (running, base, _) = gateway(&yaml, Arc::new(store::Memory::default()), None).await;
        let reply = reqwest::Client::new().post(format!("{base}/v1/messages")).bearer_auth(token("u2", "u2@example.com", &[])).body("{\"model\":\"claude-opus-4-6\",\"messages\":[]}").send().await.unwrap();
        assert_eq!(reply.status(), 502);
        let id = reply.headers()["x-request-id"].to_str().unwrap().to_string();
        assert_eq!(reply.json::<Value>().await.unwrap()["error"], json!({"type": "api_error", "message": "all upstreams failed (2 attempted)"}));
        assert!(logged(&format!("warn upstream failed, trying next request_id={id}: second: ")));
        assert!(logged(&format!("warn all upstreams failed request_id={id}: first: 500 Internal Server Error; second: ")));
        running.stop();
    }

    #[tokio::test]
    async fn a_reached_spend_limit_answers_429_with_its_error_code_and_usage() {
        let (upstream, seen) = fake(|_| Response::json(200, &json!({"id": "msg_2", "usage": {"input_tokens": 1, "output_tokens": 1}}))).await;
        let extra = "admin:\n  write_keys:\n    - id: ops\n      key: \"wk_0123456789abcdef0123456789abcdef\"\n";
        let (running, base, _) = gateway(&config(upstream.port, extra), Arc::new(store::Memory::default()), None).await;
        let client = reqwest::Client::new();
        let created = client
            .post(format!("{base}/v1/organizations/spend_limits"))
            .header("x-api-key", "wk_0123456789abcdef0123456789abcdef")
            .body("{\"scope\":{\"type\":\"user\",\"user_id\":\"u3\"},\"amount\":\"0\"}")
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 200);
        assert!(created.headers()["request-id"].to_str().unwrap().starts_with("req_"));
        let row: Value = created.json().await.unwrap();
        assert_eq!((row["type"].clone(), row["amount"].clone(), row["period"].clone(), row["scope"].clone()), (json!("spend_limit"), json!("0"), json!("monthly"), json!({"type": "user", "user_id": "u3"})));
        assert!(logged("\"evt\":\"admin.limit.upsert\",\"actor\":\"admin-key:ops\""));
        let blocked = client.post(format!("{base}/v1/messages")).bearer_auth(token("u3", "u3@example.com", &[])).body("{\"model\":\"claude-opus-4-6\",\"messages\":[]}").send().await.unwrap();
        assert_eq!(blocked.status(), 429);
        assert_eq!(blocked.headers()["x-should-retry"], "false");
        assert_eq!(blocked.headers()["anthropic-ratelimit-unified-status"], "rejected");
        assert_eq!(blocked.headers()["anthropic-ratelimit-unified-overage-disabled-reason"], "org_spend_cap_reached");
        assert_eq!(blocked.json::<Value>().await.unwrap(), json!({"type": "error", "error": {"type": "billing_error", "message": "spend limit reached", "details": {"error_code": "spend_limit_reached"}}}));
        assert!(seen.lock().unwrap().is_empty(), "a blocked request is not sent upstream");
        let usage: Value = client.get(format!("{base}/api/oauth/usage")).bearer_auth(token("u3", "u3@example.com", &[])).send().await.unwrap().json().await.unwrap();
        assert_eq!(usage["extra_usage"]["monthly_limit"], json!(0.0));
        assert_eq!(usage["limits"][0]["severity"], "critical");
        let unauthorized = client.get(format!("{base}/v1/organizations/spend_limits")).send().await.unwrap();
        assert_eq!(unauthorized.status(), 401);
        assert_eq!(unauthorized.json::<Value>().await.unwrap()["error"], json!({"type": "authentication_error", "message": "missing or invalid admin credentials"}));
        running.stop();
    }

    #[tokio::test]
    async fn the_device_flow_issues_codes_polls_pending_and_redirects_to_the_idp() {
        let idp_base = Arc::new(Mutex::new(String::new()));
        let (idp, _) = fake(idp_answer(idp_base.clone())).await;
        *idp_base.lock().unwrap() = format!("http://127.0.0.1:{}", idp.port);
        let (upstream, _) = fake(|_| Response::text(200, "{}")).await;
        let extra = "login_notice: \"Use your work account\"\n";
        let (running, base, _) = gateway(&config(upstream.port, extra), Arc::new(store::Memory::default()), Some(format!("http://127.0.0.1:{}", idp.port))).await;
        let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let issued = client.post(format!("{base}/oauth/device_authorization")).send().await.unwrap();
        assert_eq!(issued.headers()["cache-control"], "no-store");
        let issued: Value = issued.json().await.unwrap();
        let user_code = issued["user_code"].as_str().unwrap().to_string();
        assert_eq!(issued["verification_uri"], format!("{base}/device"));
        assert_eq!(issued["verification_uri_complete"], format!("{base}/device?user_code={user_code}"));
        assert_eq!((issued["expires_in"].clone(), issued["interval"].clone(), issued["login_notice"].clone()), (json!(600), json!(5), json!("Use your work account")));
        let device_code = issued["device_code"].as_str().unwrap().to_string();
        let poll = || client.post(format!("{base}/oauth/token")).form(&[("grant_type", "urn:ietf:params:oauth:grant-type:device_code"), ("device_code", device_code.as_str())]).send();
        let first = poll().await.unwrap();
        assert_eq!((first.status().as_u16(), first.text().await.unwrap()), (400, "{\"error\":\"authorization_pending\"}".to_string()));
        let second = poll().await.unwrap();
        assert_eq!((second.status().as_u16(), second.text().await.unwrap()), (429, "{\"error\":\"slow_down\"}".to_string()));
        let page = client.get(format!("{base}/device?user_code={user_code}")).send().await.unwrap();
        assert_eq!(page.headers()["content-type"], "text/html; charset=utf-8");
        let page = page.text().await.unwrap();
        assert!(page.contains("<h1>Approve sign-in?</h1>") && page.contains("<p>Notice from 127.0.0.1</p><p dir=\"auto\">Use your work account</p>"));
        let foreign = client.post(format!("{base}/device")).header("sec-fetch-site", "cross-site").form(&[("user_code", user_code.as_str())]).send().await.unwrap();
        assert!(foreign.text().await.unwrap().contains("This request came from another site and was blocked. Open the verification link directly."));
        let approved = client.post(format!("{base}/device")).header("sec-fetch-site", "same-origin").form(&[("user_code", user_code.as_str())]).send().await.unwrap();
        assert_eq!(approved.status(), 302);
        let cookie = approved.headers()["set-cookie"].to_str().unwrap().to_string();
        assert!(cookie.starts_with("gw_dev=") && cookie.ends_with("; Max-Age=600; HttpOnly; SameSite=Lax; Path=/"));
        let location = reqwest::Url::parse(approved.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(location.path(), "/authorize");
        let params: Vec<(String, String)> = location.query_pairs().map(|(key, value)| (key.into_owned(), value.into_owned())).collect();
        let names: Vec<&str> = params.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(names, ["client_id", "scope", "response_type", "redirect_uri", "state", "nonce", "code_challenge", "code_challenge_method", "response_mode"]);
        assert_eq!(params[7].1, "S256");
        assert_eq!(params[1].1, "openid profile email offline_access");
        assert_eq!(params[3].1, format!("{base}/oauth/callback"));
        let deny = client.post(format!("{base}/device/deny")).header("sec-fetch-site", "same-origin").form(&[("user_code", user_code.as_str())]).send().await.unwrap();
        assert!(deny.text().await.unwrap().contains("You stopped this sign-in."));
        let third = poll().await.unwrap();
        assert_eq!(third.text().await.unwrap(), "{\"error\":\"access_denied\"}");
        running.stop();
    }

    #[tokio::test]
    async fn an_unreachable_database_is_retried_then_named_in_the_start_error() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let yaml = format!("listen:\n  host: 127.0.0.1\n  port: 0\nupstreams:\n  - provider: anthropic\n    auth: {{api_key: sk-test}}\nsession:\n  jwt_secret: \"{SECRET}\"\nstore:\n  postgres_url: postgres://127.0.0.1:{port}/gw?sslmode=disable\n  connect_timeout_seconds: 10\noidc:\n  issuer: https://idp.example.com\n  client_id: gw\n  client_secret: s3cret\n");
        let dir = std::env::temp_dir().join(format!("gateway-pg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gateway.yaml");
        std::fs::write(&path, yaml).unwrap();
        let path = path.to_str().unwrap().to_string();
        let config = super::super::load(&path).unwrap();
        let options = Options { store: None, allow_loopback: Some(true), skip_metadata_probe: true, discovery: None, ..Default::default() };
        let error = start(&path, config, options).await.err().unwrap();
        assert_eq!(error, format!("could not connect to Postgres: Failed to connect. Check store.postgres_url in {path}"));
        assert!(logged("warn could not connect to Postgres at boot, attempt 1 of 3: Failed to connect. Trying again in 2s"));
        assert!(logged("warn could not connect to Postgres at boot, attempt 2 of 3: Failed to connect. Trying again in 2s"));
        assert!(logged("error could not connect to Postgres at boot: Failed to connect. Check store.postgres_url. If the database needs longer to become reachable, raise store.connect_timeout_seconds (now 10s)"));
    }
}
