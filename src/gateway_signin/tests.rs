use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::device::{Request, SignIn, Status};
use super::host::NamedBy;
use super::*;

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }
}

type Handler = Arc<dyn Fn(&Seen, usize) -> (u16, Value) + Send + Sync>;

struct Fake {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Fake {
    async fn start(handler: impl Fn(&Seen, usize) -> (u16, Value) + Send + Sync + 'static) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let handler: Handler = Arc::new(handler);
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { return };
                let (log, handler) = (log.clone(), handler.clone());
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buffer = [0u8; 4096];
                    let head_end = loop {
                        let read = socket.read(&mut buffer).await.unwrap_or(0);
                        if read == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buffer[..read]);
                        if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                            break at + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                    let mut lines = head.split("\r\n");
                    let mut first = lines.next().unwrap_or_default().split(' ');
                    let method = first.next().unwrap_or_default().to_string();
                    let path = first.next().unwrap_or_default().to_string();
                    let headers: Vec<(String, String)> = lines.filter_map(|line| line.split_once(": ").map(|(k, v)| (k.to_string(), v.to_string()))).collect();
                    let length = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.parse::<usize>().ok()).unwrap_or(0);
                    while raw.len() < head_end + length {
                        let read = socket.read(&mut buffer).await.unwrap_or(0);
                        if read == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buffer[..read]);
                    }
                    let body = String::from_utf8_lossy(&raw[head_end..]).into_owned();
                    let request = Seen { method, path: path.clone(), headers, body };
                    let nth = {
                        let mut log = log.lock().unwrap();
                        log.push(request.clone());
                        log.iter().filter(|seen| seen.path == path).count()
                    };
                    let (status, answer) = handler(&request, nth);
                    let text = answer.to_string();
                    let response = format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}", text.len());
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Fake { base, seen }
    }

    fn requests(&self, path: &str) -> Vec<Seen> {
        self.seen.lock().unwrap().iter().filter(|seen| seen.path.starts_with(path)).cloned().collect()
    }
}

fn fresh() {
    hold(None);
    storage::reset();
}

fn form(body: &str) -> Vec<(String, String)> {
    reqwest::Url::parse(&format!("http://x/?{body}")).unwrap().query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

async fn wait_for(sign_in: &SignIn, done: impl Fn(&Status) -> bool) -> Status {
    let mut statuses = sign_in.subscribe();
    let wait = async {
        loop {
            let status = statuses.borrow_and_update().clone();
            if done(&status) {
                return status;
            }
            statuses.changed().await.unwrap();
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), wait).await.expect("sign-in state")
}

fn gateway(pending_polls: usize, email: Option<&'static str>) -> impl Fn(&Seen, usize) -> (u16, Value) + Send + Sync + 'static {
    move |request, nth| match request.path.as_str() {
        "/.well-known/oauth-authorization-server" => (200, json!({"device_authorization_endpoint": "/ignored-relative", "revocation_endpoint": "https://elsewhere.example/revoke"})),
        "/oauth/device_authorization" => (200, json!({"device_code": "dev-1", "user_code": "ABCD-EFGH", "verification_uri": "http://127.0.0.1/device", "verification_uri_complete": "http://127.0.0.1/device?user_code=ABCD-EFGH", "expires_in": 600, "interval": 1, "login_notice": "Use your \x1b[31mcorp\x1b[0m account"})),
        "/oauth/token" if nth <= pending_polls => (400, json!({"error": "authorization_pending"})),
        "/oauth/token" => {
            let mut tokens = json!({"access_token": "jwt-1", "expires_in": 3600, "refresh_token": "idp-r1"});
            if let Some(email) = email {
                tokens["email"] = json!(email);
            }
            (200, tokens)
        }
        _ => (404, json!({})),
    }
}

#[tokio::test]
async fn a_token_endpoint_on_another_origin_receives_no_form() {
    let other = Fake::start(|_, _| (200, json!({}))).await;
    let client = tls::client(None, &other.base, 1000).unwrap();
    let endpoint = format!("{}/oauth/token", other.base);
    let result = device::post_form(&client, "https://gateway.example", &endpoint, &[("surface", "cli")]).await;
    assert!(matches!(result, Err(device::Failure::Other(_))));
    assert!(other.requests("/oauth/token").is_empty());
}

#[tokio::test]
async fn a_device_sign_in_pins_the_gateway_confirms_the_account_and_saves_it() {
    fresh();
    let fake = Fake::start(gateway(1, Some("dev@corp.example"))).await;
    let opened: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen_pages = opened.clone();
    let sign_in = SignIn::new(move |url| seen_pages.lock().unwrap().push(url.to_string()));
    sign_in.connect(Request { url: format!("{}/", fake.base), named_by: NamedBy::Developer, internal_networks: Vec::new() });
    let prompt = wait_for(&sign_in, |status| matches!(status, Status::TrustPrompt { .. } | Status::Error { .. })).await;
    let Status::TrustPrompt { hostname, fingerprint, previously_pinned, endpoints, .. } = prompt else { panic!("{prompt:?}") };
    assert_eq!((hostname.as_str(), fingerprint.as_str(), previously_pinned), ("127.0.0.1", "http-loopback", None));
    assert_eq!(endpoints.device_authorization, format!("{}/oauth/device_authorization", fake.base));
    assert_eq!(endpoints.revocation, None);
    sign_in.trust();
    let polling = wait_for(&sign_in, |status| matches!(status, Status::Polling { .. } | Status::Error { .. })).await;
    let Status::Polling { user_code, login_notice, browser_url, .. } = polling else { panic!("{polling:?}") };
    assert_eq!(user_code, "ABCD-EFGH");
    assert_eq!(login_notice.as_deref(), Some("Use your corp account"));
    assert_eq!(opened.lock().unwrap().clone(), vec![browser_url]);
    let device = fake.requests("/oauth/device_authorization").remove(0);
    assert_eq!(form(&device.body), vec![("surface".to_string(), "claude_code".to_string())]);
    assert_eq!(device.header("user-agent"), Some(format!("claude-code/{}", crate::config::VERSION).as_str()));
    let confirm = wait_for(&sign_in, |status| matches!(status, Status::ConfirmAccount { .. } | Status::Error { .. })).await;
    let Status::ConfirmAccount { email, .. } = confirm else { panic!("{confirm:?}") };
    assert_eq!(email, "dev@corp.example");
    assert!(held().is_none());
    assert!(storage::read().get(STORAGE_KEY).is_none());
    sign_in.confirm_account().unwrap().await.unwrap();
    assert_eq!(sign_in.status(), Status::Done { email: Some("dev@corp.example".into()) });
    let polls = fake.requests("/oauth/token");
    assert_eq!(polls.len(), 2);
    assert_eq!(form(&polls[0].body), vec![("grant_type".to_string(), "urn:ietf:params:oauth:grant-type:device_code".to_string()), ("device_code".to_string(), "dev-1".to_string())]);
    let record = storage::read();
    assert_eq!(record["gatewayTrust"]["127.0.0.1"], json!("http-loopback"));
    let stored = &record[STORAGE_KEY];
    assert_eq!((stored["url"].clone(), stored["jwt"].clone(), stored["idpRefreshToken"].clone(), stored["email"].clone()), (json!(fake.base), json!("jwt-1"), json!("idp-r1"), json!("dev@corp.example")));
    assert_eq!(stored["tokenEndpoint"], json!(format!("{}/oauth/token", fake.base)));
    assert_eq!(stored["vouchedAtLogin"], json!(false));
    assert_eq!(held().unwrap().jwt, "jwt-1");
    assert!(provider_is_gateway());
    assert_eq!(status::rows(), vec![("Gateway URL", fake.base.clone()), ("Gateway account", "dev@corp.example".to_string())]);
}

#[tokio::test]
async fn a_gateway_limiting_sign_ins_is_named_without_its_settings() {
    fresh();
    let fake = Fake::start(|request, _| match request.path.as_str() {
        "/.well-known/oauth-authorization-server" => (200, json!({})),
        "/oauth/device_authorization" => (429, json!({"error": "slow_down", "error_description": "rate_limits.device_authorization \x07exceeded"})),
        _ => (404, json!({})),
    })
    .await;
    storage::save_pin("127.0.0.1", "http-loopback").unwrap();
    let sign_in = SignIn::new(|_| {});
    sign_in.connect(Request { url: fake.base.clone(), named_by: NamedBy::Developer, internal_networks: Vec::new() });
    let ended = wait_for(&sign_in, |status| matches!(status, Status::Error { .. } | Status::Polling { .. })).await;
    assert_eq!(ended, Status::Error { message: device::SIGN_IN_LIMITED.into(), detail: Some("rate_limits.device_authorization exceeded".into()) });
}

#[tokio::test]
async fn a_denied_or_failing_sign_in_says_why_and_stores_nothing() {
    fresh();
    let fake = Fake::start(|request, _| match request.path.as_str() {
        "/.well-known/oauth-authorization-server" => (200, json!({})),
        "/oauth/device_authorization" => (200, json!({"device_code": "d", "user_code": "U", "verification_uri": "http://127.0.0.1/device", "expires_in": 60, "interval": 1})),
        "/oauth/token" => (400, json!({"error": "access_denied"})),
        _ => (404, json!({})),
    })
    .await;
    storage::save_pin("127.0.0.1", "http-loopback").unwrap();
    let sign_in = SignIn::new(|_| {});
    sign_in.connect(Request { url: fake.base.clone(), named_by: NamedBy::Developer, internal_networks: Vec::new() });
    let ended = wait_for(&sign_in, |status| matches!(status, Status::Error { .. } | Status::Done { .. })).await;
    assert_eq!(ended, Status::Error { message: "Sign-in was denied in the browser.".into(), detail: None });
    assert!(storage::read().get(STORAGE_KEY).is_none());
    let missing = Fake::start(|_, _| (503, json!({}))).await;
    let sign_in = SignIn::new(|_| {});
    sign_in.connect(Request { url: missing.base.clone(), named_by: NamedBy::Developer, internal_networks: Vec::new() });
    let ended = wait_for(&sign_in, |status| matches!(status, Status::Error { .. })).await;
    assert_eq!(ended, Status::Error { message: "The gateway answered HTTP 503. Wait a few minutes and try again.".into(), detail: None });
}

#[tokio::test]
async fn a_sign_in_without_an_account_name_saves_at_once_and_a_failed_save_takes_it_back() {
    fresh();
    let fake = Fake::start(gateway(0, None)).await;
    storage::save_pin("127.0.0.1", "http-loopback").unwrap();
    let sign_in = SignIn::new(|_| {});
    sign_in.connect(Request { url: fake.base.clone(), named_by: NamedBy::Developer, internal_networks: Vec::new() });
    assert_eq!(wait_for(&sign_in, |status| matches!(status, Status::Done { .. } | Status::Error { .. })).await, Status::Done { email: None });
    assert_eq!(storage::read()[STORAGE_KEY]["jwt"], json!("jwt-1"));
    hold(None);
    storage::FAILING.with(|failing| failing.set(true));
    let sign_in = SignIn::new(|_| {});
    sign_in.connect(Request { url: fake.base.clone(), named_by: NamedBy::Developer, internal_networks: Vec::new() });
    let ended = wait_for(&sign_in, |status| matches!(status, Status::Done { .. } | Status::Error { .. })).await;
    storage::FAILING.with(|failing| failing.set(false));
    assert!(matches!(ended, Status::Error { .. }), "{ended:?}");
    assert!(held().is_none());
}

#[test]
fn only_loopback_may_use_plain_http_and_addresses_normalize() {
    assert_eq!(address::normalize(" gw.corp.example/ ").unwrap(), "https://gw.corp.example");
    assert_eq!(address::normalize("http://localhost:8080/").unwrap(), "http://localhost:8080");
    assert_eq!(
        address::normalize("http://gw.corp.example").unwrap_err(),
        "Gateway URL must use https:// (got http://). Plain HTTP is only allowed for localhost during development."
    );
    for url in ["https://secret@gw.example", "https://gw.example/?key=secret", "https://gw.example/#secret"] {
        assert!(!address::normalize(url).unwrap_err().contains("secret"));
    }
    assert_eq!(address::same_origin("https://gw.example", Some("https://secret@gw.example/token")), None);
    assert!(address::same_gateway(Some("https://GW.corp.example/"), "gw.corp.example"));
    assert_eq!(address::same_origin("https://gw.example", Some("https://gw.example/revoke")).as_deref(), Some("https://gw.example/revoke"));
    assert_eq!(address::same_origin("https://gw.example", Some("https://gw.example:8443/revoke")), None);
}

#[test]
fn declared_internal_networks_are_checked_as_the_reference_words_them() {
    let list = |items: &[&str]| items.iter().map(|item| item.to_string()).collect::<Vec<_>>();
    assert_eq!(networks::declared(&list(&[" 8.8.0.0/16", "1.0.0.0/8", "8.8.0.0/16"])).unwrap(), vec!["8.8.0.0/16".to_string(), "1.0.0.0/8".to_string()]);
    let refusal = |items: &[&str]| networks::declared(&list(items)).unwrap_err();
    assert_eq!(refusal(&["(unreadable)"]), "gatewayInternalNetworks in managed settings is not a list of CIDR strings; sign-in is refused until it is fixed.");
    assert_eq!(refusal(&["8.8.8.1/24"]), "gatewayInternalNetworks in managed settings entry \"8.8.8.1/24\" is not an IPv4 block written as first-address/prefix, /8 to /32 (like 203.0.113.0/24, but your own).");
    assert_eq!(refusal(&["8.0.0.0/7"]), "gatewayInternalNetworks in managed settings entry \"8.0.0.0/7\" is not an IPv4 block written as first-address/prefix, /8 to /32 (like 203.0.113.0/24, but your own).");
    assert_eq!(refusal(&["10.1.0.0/16"]), "gatewayInternalNetworks in managed settings entry \"10.1.0.0/16\" overlaps private address space (10.0.0.0/8), where /login accepts a gateway without this key; declare only the public block your network is numbered from.");
    assert_eq!(refusal(&["203.0.113.0/24"]), "gatewayInternalNetworks in managed settings entry \"203.0.113.0/24\" overlaps 203.0.113.0/24, a documentation example range that is no one's network.");
    assert_eq!(refusal(&["198.18.0.0/16"]), "gatewayInternalNetworks in managed settings entry \"198.18.0.0/16\" overlaps 198.18.0.0/15, which VPN and NAT64 clients use locally.");
    assert_eq!(refusal(&["224.1.0.0/16"]), "gatewayInternalNetworks in managed settings entry \"224.1.0.0/16\" overlaps 224.0.0.0/4, reserved address space no network is numbered from.");
    assert_eq!(refusal(&["8.0.0.0/8", "8.8.0.0/16"]), "gatewayInternalNetworks in managed settings entries \"8.0.0.0/8\" and \"8.8.0.0/16\" overlap; list disjoint blocks.");
    assert_eq!(refusal(&["1.0.0.0/16", "2.0.0.0/16", "3.0.0.0/16", "4.0.0.0/16", "5.0.0.0/16"]), "gatewayInternalNetworks in managed settings lists 5 blocks; at most 4 are accepted.");
    assert!(networks::private("127.0.0.1") && networks::private("::1") && networks::private("fd00::1") && networks::private("::ffff:192.168.1.1"));
    assert!(!networks::private("8.8.8.8") && !networks::private("2001:db8::1"));
    assert!(networks::contains("::ffff:8.8.4.4", "8.8.0.0/16") && !networks::contains("8.9.0.1", "8.8.0.0/16"));
}

#[tokio::test]
async fn a_host_on_a_declared_public_block_passes_and_a_public_one_is_refused() {
    let declared = vec!["8.8.8.0/24".to_string()];
    assert_eq!(host::judge("https://8.8.8.8", &declared, NamedBy::Administrator).await, Ok(host::Basis::Network(Some("8.8.8.0/24".into()))));
    let refused = host::judge("https://9.9.9.9:8443", &declared, NamedBy::Developer).await.unwrap_err();
    assert_eq!(
        refused,
        host::Refusal::PublicAddress("Gateway hosts must be on your organization's private network; 9.9.9.9 resolves to the public (or unrecognized) address 9.9.9.9, outside the networks declared in managed settings (8.8.8.0/24). Use your gateway's private (internal) address or DNS name instead.".into())
    );
    let invalid = host::judge("https://gw.corp.example", &["(unreadable)".to_string()], NamedBy::Administrator).await.unwrap_err();
    assert_eq!(invalid.message(), "gatewayInternalNetworks in managed settings is not a list of CIDR strings; sign-in is refused until it is fixed.");
    assert_eq!(host::judge("http://127.0.0.1:9", &[], NamedBy::Developer).await, Ok(host::Basis::Network(None)));
}

#[test]
fn the_gateway_offered_follows_the_policy_then_the_developer_settings() {
    let policy = |value: Value| value.as_object().cloned();
    let pins = selection::Pins::from_policy(policy(json!({"forceLoginMethod": "gateway", "gatewayInternalNetworks": ["8.8.8.0/24", 3]})).as_ref());
    let target = selection::target_from(&pins, None, Some("https://mine".into())).unwrap();
    assert_eq!((target.url, target.named_by, target.internal_networks), (None, NamedBy::Administrator, vec!["8.8.8.0/24".to_string(), "(unreadable)".to_string()]));
    let user = json!({"forceLoginMethod": "gateway", "forceLoginGatewayUrl": "https://gw.dev.example"});
    assert_eq!(selection::developer_gateway_from(Some(&user), None, false).as_deref(), Some("https://gw.dev.example"));
    assert_eq!(selection::developer_gateway_from(Some(&user), policy(json!({"permissions": {}})).as_ref(), false), None);
    assert_eq!(selection::developer_gateway_from(Some(&user), None, true), None);
    let developer = selection::target_from(&selection::Pins::default(), None, Some("https://gw.dev.example".into())).unwrap();
    assert_eq!(developer.caption("~/.claude/settings.json"), "Gateway URL from your settings file (~/.claude/settings.json), not from your organization's managed settings.");
    assert_eq!(selection::target_from(&selection::Pins::default(), Some("claudeai"), Some("https://gw.dev.example".into())), None);
    let named = policy(json!({"forceLoginGatewayUrl": "https://gw.corp.example"}));
    assert!(!selection::refused_from("https://gw.corp.example/", named.as_ref(), None));
    assert!(selection::refused_from("https://other.example", named.as_ref(), None));
    assert!(!selection::refused_from("https://other.example", None, None));
}

fn expiring(url: &str) -> GatewayAuth {
    GatewayAuth {
        url: url.to_string(),
        jwt: "old".into(),
        expires_at: now_ms() + 60_000,
        token_endpoint: Some(format!("{url}/oauth/token")),
        revocation_endpoint: Some(format!("{url}/oauth/revoke")),
        idp_refresh_token: Some("r0".into()),
        email: Some("a@b".into()),
        vouched_at_login: Some(false),
        organization_uuid: None,
        unpinned: false,
        host_verdict: None,
    }
}

#[tokio::test]
async fn a_token_about_to_end_is_renewed_and_saved_and_a_refused_refresh_token_is_cleared() {
    fresh();
    let fake = Fake::start(|request, nth| match (request.path.as_str(), nth) {
        ("/oauth/token", 1) => (200, json!({"access_token": "new", "expires_in": 3600, "refresh_token": "r1"})),
        ("/oauth/token", _) => (400, json!({"error": "invalid_grant"})),
        _ => (404, json!({})),
    })
    .await;
    let auth = expiring(&fake.base);
    storage::mutate(|root| {
        root[STORAGE_KEY] = auth.to_json();
        true
    })
    .unwrap();
    hold(Some(auth));
    assert_eq!(refresh::bearer().await, Ok(Some((fake.base.clone(), "new".to_string()))));
    let sent = form(&fake.requests("/oauth/token")[0].body);
    assert_eq!(sent, vec![("grant_type".to_string(), "refresh_token".to_string()), ("refresh_token".to_string(), "r0".to_string())]);
    let stored = &storage::read()[STORAGE_KEY];
    assert_eq!((stored["jwt"].clone(), stored["idpRefreshToken"].clone(), stored["email"].clone()), (json!("new"), json!("r1"), json!("a@b")));
    refresh::ensure_fresh(false).await;
    assert_eq!(fake.requests("/oauth/token").len(), 1);
    refresh::ensure_fresh(true).await;
    assert_eq!(held().unwrap().idp_refresh_token, None);
    assert_eq!(storage::read()[STORAGE_KEY]["idpRefreshToken"], Value::Null);
}

#[tokio::test]
async fn an_ended_sign_in_fails_as_expired_and_a_renewal_another_terminal_stored_is_adopted() {
    fresh();
    let mut ended = expiring("http://127.0.0.1:9");
    ended.expires_at = now_ms() - 1;
    ended.idp_refresh_token = None;
    ended.jwt = "a.eyJzdWIiOiJ1MSJ9.s".into();
    hold(Some(ended.clone()));
    assert_eq!(refresh::bearer().await, Err(SESSION_EXPIRED));
    let mut renewed = ended.clone();
    renewed.jwt = "b.eyJzdWIiOiJ1MSJ9.s".into();
    renewed.expires_at = now_ms() + 3_600_000;
    storage::mutate(|root| {
        root[STORAGE_KEY] = renewed.to_json();
        root["gatewayTrust"] = json!({"127.0.0.1": "http-loopback"});
        true
    })
    .unwrap();
    assert_eq!(refresh::bearer().await, Ok(Some(("http://127.0.0.1:9".to_string(), "b.eyJzdWIiOiJ1MSJ9.s".to_string()))));
}

#[tokio::test]
async fn the_stored_sign_in_is_restored_only_when_its_gateway_is_still_trusted() {
    fresh();
    let auth = expiring("http://127.0.0.1:9");
    storage::mutate(|root| {
        root[STORAGE_KEY] = auth.to_json();
        true
    })
    .unwrap();
    let restored = restore::at_startup(false).await.unwrap();
    assert_eq!((restored.saved_sign_in_found, restored.restored_from_store), (true, false));
    assert!(held().is_none());
    storage::save_pin("127.0.0.1", "http-loopback").unwrap();
    let restored = restore::at_startup(false).await.unwrap();
    assert!(restored.restored_from_store);
    assert_eq!(held().unwrap().jwt, "old");
    hold(None);
    storage::save_pin("127.0.0.1", "abc123").unwrap();
    assert!(!restore::at_startup(false).await.unwrap().restored_from_store);
}

#[tokio::test]
async fn logout_revokes_the_session_and_refresh_tokens_at_the_gateway() {
    fresh();
    let fake = Fake::start(|_, _| (200, json!({}))).await;
    let auth = expiring(&fake.base);
    storage::mutate(|root| {
        root[STORAGE_KEY] = auth.to_json();
        true
    })
    .unwrap();
    hold(Some(auth));
    logout::revoke_stored().await;
    logout::forget();
    let mut revoked: Vec<Vec<(String, String)>> = fake.requests("/oauth/revoke").iter().map(|seen| form(&seen.body)).collect();
    revoked.sort();
    assert_eq!(
        revoked,
        vec![vec![("token".to_string(), "old".to_string())], vec![("token".to_string(), "r0".to_string()), ("token_type_hint".to_string(), "refresh_token".to_string())]]
    );
    assert!(fake.requests("/oauth/revoke").iter().all(|seen| seen.method == "POST"));
    assert!(held().is_none());
    let quiet = Fake::start(|_, _| (200, json!({}))).await;
    let mut local = expiring(&quiet.base);
    local.revocation_endpoint = None;
    save::revoke(&local, true).await;
    assert_eq!(quiet.requests("/").iter().map(|seen| seen.path.clone()).collect::<Vec<_>>(), vec!["/.well-known/oauth-authorization-server".to_string()]);
}

#[tokio::test]
async fn gateway_usage_is_read_with_the_sign_in_and_shown_in_its_currency() {
    fresh();
    let fake = Fake::start(|request, _| match request.path.as_str() {
        "/api/oauth/usage" => (200, json!({"extra_usage": {"monthly_limit": null, "used_credits": 3175, "utilization": null, "currency": "usd", "daily": {"limit": null, "used_credits": 120}, "weekly": {"limit": null, "used_credits": 800}}})),
        _ => (404, json!({})),
    })
    .await;
    let mut auth = expiring(&fake.base);
    auth.expires_at = now_ms() + 3_600_000;
    hold(Some(auth));
    let spend = usage::read().await.unwrap();
    assert_eq!(spend, usage::Spend::Unlimited { currency: "USD".into(), daily: 120.0, weekly: 800.0, monthly: 3175.0 });
    assert_eq!(usage::usage_paragraph(&spend, None), "\n\nSpend (UTC): $1.20 today \u{b7} $8.00 this week \u{b7} $31.75 this month");
    assert_eq!(fake.requests("/api/oauth/usage")[0].header("authorization"), Some("Bearer old"));
    assert_eq!(usage::last(), Some(spend));
    let mut other = expiring(&fake.base);
    other.jwt = "other".into();
    hold(Some(other));
    assert_eq!(usage::last(), None);
}

#[test]
fn a_spend_limit_reads_into_dollars_for_usage_and_the_status_line() {
    let body = json!({
        "extra_usage": {"monthly_limit": 50000, "used_credits": 27140, "utilization": 54.28, "currency": "USD"},
        "limits": [{"group": "weekly", "is_active": false}, {"group": "monthly", "resets_at": "2027-01-01T00:00:00Z", "is_active": true}],
    });
    let spend = usage::parse(&body).unwrap();
    assert_eq!(usage::usage_paragraph(&spend, Some("Jan 1, 2027")), "\n\nSpend limit: $271.40 / $500.00 spent this month (54%) \u{b7} resets Jan 1, 2027");
    assert_eq!(Value::Object(usage::status_line_fields(&spend)), json!({"used_usd": 271.4, "limit_usd": 500.0, "period": "monthly"}));
    assert_eq!(usage::limit_text(30000.0, 50000.0, "EUR", None), "\u{20ac}300 / \u{20ac}500 spent");
    assert_eq!(usage::parse(&json!({"extra_usage": {"monthly_limit": 1, "used_credits": 0, "utilization": null}})), None);
    assert_eq!(usage::parse(&json!({"limits": []})), None);
}

#[tokio::test]
async fn the_json_driver_reports_each_state_and_follows_the_hosts_answers() {
    fresh();
    let fake = Fake::start(gateway(0, Some("dev@corp.example"))).await;
    let target = selection::Target { url: Some(fake.base.clone()), named_by: NamedBy::Developer, internal_networks: Vec::new() };
    let (mut feed, input) = tokio::io::duplex(4096);
    let lines: Arc<Mutex<Vec<Value>>> = Arc::default();
    let written = lines.clone();
    let base = fake.base.clone();
    let answers = tokio::spawn(async move {
        let mut answered = 0;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let snapshot = lines.lock().unwrap().clone();
            let Some(last) = snapshot.last().cloned() else { continue };
            let prompts = snapshot.iter().filter(|line| line.get("shown").is_some()).count();
            if prompts > answered {
                answered = prompts;
                let answer = json!({"state": last["state"], "shown": last["shown"], "accept": true});
                feed.write_all(format!("{answer}\n").as_bytes()).await.unwrap();
            }
            if matches!(last["state"].as_str(), Some("done" | "error")) {
                return snapshot;
            }
        }
    });
    let ok = json_login::run(target, tokio::io::BufReader::new(input), move |line| written.lock().unwrap().push(serde_json::from_str(&line).unwrap()), std::future::pending()).await;
    let snapshot = answers.await.unwrap();
    assert!(ok, "{snapshot:?}");
    let states: Vec<&str> = snapshot.iter().filter_map(|line| line["state"].as_str()).collect();
    assert_eq!(states.first(), Some(&"url_input"));
    assert!(states.contains(&"trust_prompt") && states.contains(&"polling") && states.contains(&"confirm_account"));
    assert_eq!(states.last(), Some(&"done"));
    assert_eq!(snapshot[0], json!({"version": 1, "state": "url_input", "shown": base, "shownLabel": "Gateway URL:", "title": "Sign in to Cloud gateway?", "confirmLabel": "Sign in", "cancelLabel": "Cancel sign-in"}));
    let confirm = snapshot.iter().find(|line| line["state"] == "confirm_account").unwrap();
    assert_eq!((confirm["shown"].clone(), confirm["title"].clone()), (json!("dev@corp.example"), json!("Signed in to Cloud gateway")));
    let polling = snapshot.iter().find(|line| line["state"] == "polling").unwrap();
    assert_eq!(polling["userCode"], json!("ABCD-EFGH"));
    let mut out = Vec::new();
    let none = selection::Target { url: None, named_by: NamedBy::Administrator, internal_networks: Vec::new() };
    assert!(!json_login::run(none, tokio::io::BufReader::new(tokio::io::empty()), |line| out.push(line), std::future::pending()).await);
    assert_eq!(out, vec![json!({"version": 1, "state": "error", "message": device::NO_GATEWAY_URL}).to_string()]);
}

#[test]
fn an_account_name_is_cleaned_and_cut_and_an_operator_notice_is_one_safe_line() {
    assert_eq!(device::shown_email(" dev\u{7}@corp.example "), "dev@corp.example");
    let long = "a".repeat(300);
    assert_eq!(device::shown_email(&long), format!("{}\u{2026}", "a".repeat(254)));
    assert_eq!(display_text("Use `corp`\n\nSSO\u{1b}[2J", 500), "Use 'corp' SSO");
    assert_eq!(display_text(&"x".repeat(600), 500), format!("{}\u{2026}", "x".repeat(500)));
}

#[test]
fn the_customer_allowlist_counts_until_its_date() {
    assert_eq!(host::current_entries(1_796_860_800_000).len(), 4);
    assert_eq!(host::current_entries(1_826_928_000_000).len(), 0);
}

#[test]
fn a_required_gateway_that_cannot_be_reached_points_to_the_network_and_its_certificate() {
    let url = "https://gw.corp.example/";
    let other = |certificate_error| managed::Failure::Other { certificate_error };
    assert_eq!(
        managed::exit(url, &other(true), false, true).message,
        "Couldn't load settings from Cloud gateway https://gw.corp.example. Could not verify the gateway's TLS certificate. Check your connection, and join your organization's network if the gateway needs it."
    );
    assert_eq!(
        managed::exit(url, &other(false), false, true).message,
        "Couldn't load settings from Cloud gateway https://gw.corp.example. Check your connection, and join your organization's network if the gateway needs it. If it still fails, try again in a few minutes."
    );
    assert_eq!(managed::exit(url, &other(false), false, false).message, "Couldn't load settings from Cloud gateway https://gw.corp.example. Check your network connection, or run `claude auth login` to re-authenticate.");
    let ended = managed::exit(url, &managed::Failure::Unauthorized, false, true);
    assert_eq!((ended.ended_session, ended.reason), (true, "gateway_signin_required"));
    assert_eq!(ended.message, "Cloud gateway https://gw.corp.example no longer accepts this session. Start `claude` and sign in again with /login.");
    assert_eq!(managed::exit(url, &managed::Failure::Forbidden, true, true).reason, "gateway_access_denied");
    fresh();
    assert_eq!(managed::settings_url(), None);
    hold(Some(expiring("https://gw.corp.example")));
    assert_eq!(managed::settings_url().as_deref(), Some("https://gw.corp.example/managed/settings"));
    assert_eq!(managed::authorization().map(|(header, _)| header).as_deref(), Some("Bearer old"));
}
