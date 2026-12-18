use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;

use super::host::{self, Basis, NamedBy};
use super::save::{self, Outcome};
use super::{storage, tls, GatewayAuth};

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const SURFACE: &str = "claude_code";
const EMAIL_LIMIT: usize = 254;
const NOTICE_LIMIT: usize = 500;

pub(crate) const CONFIRM_TIMED_OUT: &str = "Sign-in timed out while waiting for you to continue. Try again.";
pub(crate) const NO_GATEWAY_URL: &str = "Gateway login is required by your organization's policy, but no gateway URL is configured. Contact your IT administrator.";
pub(crate) const FIRST_TRUST: &str = "You haven't connected to this gateway before. Once trusted, it can push settings to this machine that execute commands and change your environment. Only continue if this is your organization's gateway.";
pub(crate) const CERTIFICATE_CHANGED: &str = "The TLS certificate for this gateway has changed since you last connected. Only continue if your administrator has confirmed a certificate rotation.";
pub(crate) const FINGERPRINT_LABEL: &str = "Certificate fingerprint (SHA-256):";
pub(crate) const TRUST_LABEL: &str = "Yes, trust this gateway";
pub(crate) const CONFIRM_CODE: &str = "A browser window should have opened. After signing in with your identity provider, confirm this code on the verification page:";
pub(crate) const BROWSER_FALLBACK: &str = "Browser didn't open? Visit:";
pub(crate) const ACCOUNT_WARNING: &str = "Continue only if this is your account; that organization's settings will then apply to this machine. Otherwise go back: nothing is saved, and you can sign in again.";
pub(crate) const CONTINUE_LABEL: &str = "Yes, continue";
pub(crate) const PIN_CHANGED_DURING_SIGN_IN: &str = "The gateway's TLS certificate changed during sign-in: it no longer matches the one you trusted. Aborting without storing credentials; start the sign-in again to review the new certificate.";
pub(crate) const SIGN_IN_LIMITED: &str = "The gateway is limiting sign-in attempts right now. Wait a few minutes and try again.";

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Endpoints {
    pub device_authorization: String,
    pub token: String,
    pub revocation: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Status {
    UrlInput,
    Connecting,
    TrustPrompt { url: String, hostname: String, fingerprint: String, previously_pinned: Option<String>, endpoints: Endpoints, allowlist_entry: Option<String>, route: Option<String> },
    Polling { url: String, user_code: String, verification_uri: String, browser_url: String, login_notice: Option<String> },
    ConfirmAccount { auth: GatewayAuth, allowlist_entry: Option<String>, email: String },
    Saving { email: Option<String> },
    Done { email: Option<String> },
    Cancelled,
    Error { message: String, detail: Option<String> },
}

impl Status {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Status::UrlInput => "url_input",
            Status::Connecting => "connecting",
            Status::TrustPrompt { .. } => "trust_prompt",
            Status::Polling { .. } => "polling",
            Status::ConfirmAccount { .. } => "confirm_account",
            Status::Saving { .. } => "saving",
            Status::Done { .. } => "done",
            Status::Cancelled => "cancelled",
            Status::Error { .. } => "error",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Request {
    pub url: String,
    pub named_by: NamedBy,
    pub internal_networks: Vec<String>,
}

#[derive(Debug)]
pub(crate) enum Failure {
    Http { status: u16, body: Option<Value> },
    Network(String),
    Timeout,
    Other(String),
}

impl Failure {
    pub(crate) fn from_request(error: &reqwest::Error) -> Failure {
        let text = tls::error_text(error);
        if error.is_timeout() {
            return Failure::Timeout;
        }
        let lower = text.to_ascii_lowercase();
        if error.is_connect() && (lower.contains("connection refused") || lower.contains("dns error") || lower.contains("failed to lookup")) {
            return Failure::Network(text);
        }
        Failure::Other(text)
    }

    fn text(&self) -> String {
        match self {
            Failure::Http { status, .. } => format!("Request failed with status code {status}"),
            Failure::Network(text) | Failure::Other(text) => text.clone(),
            Failure::Timeout => "timeout of 10000ms exceeded".into(),
        }
    }

    pub(crate) fn oauth_error(&self) -> Option<&str> {
        match self {
            Failure::Http { body: Some(body), .. } => body.get("error").and_then(Value::as_str),
            _ => None,
        }
    }

    pub(crate) fn detail(&self) -> Option<String> {
        let Failure::Http { body: Some(body), .. } = self else { return None };
        let description = body.get("error_description")?.as_str()?;
        let shown = super::cut_utf16(&super::strip_controls(description), 300).trim().to_string();
        (!shown.is_empty()).then_some(shown)
    }

    pub(crate) fn message(&self) -> String {
        let text = self.text();
        super::log("DEBUG", &format!("[gateway-login] {text}"));
        if text.contains(storage::PIN_STORE_SYMLINK) {
            return "Claude Code's credentials file (where a gateway's TLS pin is kept) is a symlink, which it does not follow. Replace the link with the file itself and try again.".into();
        }
        if text.contains(storage::PIN_STORE_UNREADABLE) {
            return "Claude Code's credentials file (where a gateway's TLS pin is kept) could not be read. Try again; if it keeps failing, check the file.".into();
        }
        if tls::is_pin_mismatch(&text) {
            return PIN_CHANGED_DURING_SIGN_IN.into();
        }
        match self {
            Failure::Http { status, .. } => format!("The gateway answered HTTP {status}.{}", if *status >= 500 { " Wait a few minutes and try again." } else { "" }),
            Failure::Network(_) | Failure::Timeout => "Couldn't connect to the gateway. Check that you're on your organization's network, then try again.".into(),
            Failure::Other(text) => text.clone(),
        }
    }

    pub(crate) fn certificate_message(&self) -> Option<String> {
        let text = self.text();
        if text.contains("BadSignature") || text.to_ascii_lowercase().contains("certificate signature failure") {
            return Some(format!(
                "Could not verify the gateway's TLS certificate. After a CA renewal, this can mean that this computer trusts two CA certificates with the same name but different keys, and the server's certificates don't say which key signed them. Have the certificates re-issued with authority key identifiers, or, if only one of the two CAs still signs your servers' certificates, trust only that one in the system certificate store and the NODE_EXTRA_CA_CERTS file. If no CA was renewed, don't work around this error, because it can also mean that something on the network changed the connection."
            ));
        }
        let untrusted = ["UnknownIssuer", "self signed", "self-signed", "unable to verify the first", "unable to get issuer", "unable to get local issuer", "certificate not trusted"];
        if !untrusted.iter().any(|needle| text.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())) {
            return None;
        }
        Some(
            "Could not verify the gateway's TLS certificate. If your gateway uses a private CA or self-signed certificate: Claude Code reads your OS trust store by default on the native binary and Node \u{2265}22.15, so if the CA is already installed there, upgrade to a current runtime. Otherwise set NODE_EXTRA_CA_CERTS to the CA certificate PEM file before starting \u{2014} e.g. `export NODE_EXTRA_CA_CERTS=/path/to/ca.pem` \u{2014} or add it under `env.NODE_EXTRA_CA_CERTS` in your user settings (~/.claude/settings.json)."
                .into(),
        )
    }
}

pub(crate) async fn answer(sent: Result<reqwest::Response, reqwest::Error>) -> Result<Value, Failure> {
    let response = sent.map_err(|error| Failure::from_request(&error))?;
    let status = response.status().as_u16();
    let text = response.text().await.map_err(|error| Failure::from_request(&error))?;
    let body = serde_json::from_str::<Value>(&text).ok();
    if !(200..300).contains(&status) {
        return Err(Failure::Http { status, body });
    }
    Ok(body.unwrap_or(Value::String(text)))
}

async fn send(request: reqwest::RequestBuilder, helper: Option<crate::api::custom_headers_helper::Sent>) -> Result<Value, Failure> {
    let Some(helper) = helper else { return answer(request.send().await).await };
    let sent = helper.gateway_request(request).send().await;
    if let Ok(response) = &sent {
        helper.response(response.status().as_u16());
    }
    answer(sent).await
}

pub(crate) async fn post_form(client: &reqwest::Client, gateway: &str, url: &str, form: &[(&str, &str)]) -> Result<Value, Failure> {
    if super::address::same_origin(gateway, Some(url)).is_none() {
        return Err(Failure::Other("The token endpoint is not on the gateway host.".into()));
    }
    let body = form.iter().map(|(key, value)| format!("{}={}", save::urlencode(key), save::urlencode(value))).collect::<Vec<_>>().join("&");
    let request = client.post(url).header("content-type", "application/x-www-form-urlencoded").header("user-agent", super::user_agent()).body(body);
    send(request, crate::managed_settings::gateway_headers(gateway).await).await
}

fn optional_text(body: &Value, key: &str) -> Result<Option<String>, ()> {
    match body.get(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(()),
    }
}

fn nullish_text(body: &Value, key: &str) -> Result<Option<String>, ()> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(()),
    }
}

struct DeviceCode {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    interval: Option<f64>,
    login_notice: Option<String>,
}

fn device_code(body: &Value) -> Option<DeviceCode> {
    let text = |key: &str| body.get(key).and_then(Value::as_str).map(str::to_string);
    body.get("expires_in")?.as_f64()?;
    let interval = match body.get("interval") {
        None => None,
        Some(value) => Some(value.as_f64()?),
    };
    Some(DeviceCode {
        device_code: text("device_code")?,
        user_code: text("user_code")?,
        verification_uri: text("verification_uri")?,
        verification_uri_complete: optional_text(body, "verification_uri_complete").ok()?,
        interval,
        login_notice: body.get("login_notice").and_then(Value::as_str).map(str::to_string),
    })
}

pub(crate) struct Tokens {
    pub access_token: String,
    pub expires_in: f64,
    pub refresh_token: Option<String>,
    pub email: Option<String>,
}

pub(crate) fn tokens(body: &Value) -> Option<Tokens> {
    Some(Tokens {
        access_token: body.get("access_token")?.as_str()?.to_string(),
        expires_in: body.get("expires_in")?.as_f64()?,
        refresh_token: nullish_text(body, "refresh_token").ok()?,
        email: nullish_text(body, "email").unwrap_or(None),
    })
}

fn metadata(body: &Value) -> Option<(Option<String>, Option<String>, Option<String>)> {
    if !body.is_object() {
        return None;
    }
    Some((
        optional_text(body, "device_authorization_endpoint").ok()?,
        optional_text(body, "token_endpoint").ok()?,
        nullish_text(body, "revocation_endpoint").unwrap_or(None),
    ))
}

pub(crate) fn shown_email(email: &str) -> String {
    let head = super::cut_utf16(email, 16 * EMAIL_LIMIT);
    let cleaned = super::clean(&head);
    if super::utf16_len(&head) < super::utf16_len(email) || super::utf16_len(&cleaned) > EMAIL_LIMIT {
        format!("{}\u{2026}", super::cut_utf16(&cleaned, EMAIL_LIMIT))
    } else {
        cleaned
    }
}

struct Inner {
    status: watch::Sender<Status>,
    generation: AtomicU64,
    vouched_at_login: AtomicBool,
    open_page: Box<dyn Fn(&str) + Send + Sync>,
    revoking: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Clone)]
pub(crate) struct SignIn {
    inner: Arc<Inner>,
}

impl SignIn {
    pub(crate) fn new(open_page: impl Fn(&str) + Send + Sync + 'static) -> SignIn {
        let (status, _) = watch::channel(Status::UrlInput);
        SignIn {
            inner: Arc::new(Inner { status, generation: AtomicU64::new(0), vouched_at_login: AtomicBool::new(false), open_page: Box::new(open_page), revoking: parking_lot::Mutex::new(None) }),
        }
    }

    pub(crate) fn status(&self) -> Status {
        self.inner.status.borrow().clone()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Status> {
        self.inner.status.subscribe()
    }

    fn move_to(&self, status: Status) {
        self.inner.status.send_replace(status);
    }

    fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::SeqCst)
    }

    fn next_generation(&self) -> u64 {
        self.inner.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub(crate) fn take_revoking(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.inner.revoking.lock().take()
    }

    pub(crate) fn restart(&self) {
        if matches!(self.status(), Status::Saving { .. } | Status::Done { .. } | Status::Cancelled) {
            return;
        }
        self.next_generation();
        self.move_to(Status::UrlInput);
    }

    pub(crate) fn cancel(&self) {
        if matches!(self.status(), Status::Done { .. }) {
            return;
        }
        self.next_generation();
        self.move_to(Status::Cancelled);
    }

    pub(crate) fn trust(&self) -> Option<tokio::task::JoinHandle<()>> {
        let Status::TrustPrompt { url, hostname, fingerprint, endpoints, allowlist_entry, .. } = self.status() else { return None };
        let this = self.clone();
        let generation = self.generation();
        Some(tokio::spawn(async move {
            match storage::save_pin(&hostname, &fingerprint) {
                Ok(()) if generation == this.generation() => this.start_device_auth(url, endpoints, Some(fingerprint), allowlist_entry).await,
                Ok(()) => {}
                Err(message) if generation == this.generation() => this.move_to(Status::Error { message, detail: None }),
                Err(_) => {}
            }
        }))
    }

    pub(crate) fn confirm_account(&self) -> Option<tokio::task::JoinHandle<()>> {
        let Status::ConfirmAccount { auth, allowlist_entry, .. } = self.status() else { return None };
        if auth.expires_at <= super::now_ms() && auth.idp_refresh_token.is_none() {
            self.move_to(Status::Error { message: CONFIRM_TIMED_OUT.into(), detail: None });
            return None;
        }
        let this = self.clone();
        let generation = self.generation();
        Some(tokio::spawn(async move { this.complete(auth, allowlist_entry, generation).await }))
    }

    pub(crate) fn connect(&self, request: Request) -> Option<tokio::task::JoinHandle<()>> {
        if self.status() != Status::UrlInput {
            return None;
        }
        let generation = self.next_generation();
        self.move_to(Status::Connecting);
        let this = self.clone();
        Some(tokio::spawn(async move {
            if let Err(failure) = this.connect_steps(&request, generation).await {
                if generation != this.generation() {
                    return;
                }
                this.move_to(match failure.certificate_message() {
                    Some(message) => Status::Error { message, detail: Some(failure.text()) },
                    None => Status::Error { message: failure.message(), detail: None },
                });
            }
        }))
    }

    async fn connect_steps(&self, request: &Request, generation: u64) -> Result<(), Failure> {
        let url = super::address::normalize(&request.url).map_err(Failure::Other)?;
        let basis = host::judge(&url, &request.internal_networks, request.named_by).await.map_err(|refusal| Failure::Other(refusal.message().to_string()))?;
        if generation != self.generation() {
            return Ok(());
        }
        self.inner.vouched_at_login.store(basis == Basis::Vouched, Ordering::SeqCst);
        let network = match &basis {
            Basis::Network(network) => network.clone(),
            _ => None,
        };
        let (allowlist_entry, mut judged) = match &basis {
            Basis::Allowlisted { entry, judged } => (Some(entry.clone()), Some(judged.clone())),
            _ => (None, None),
        };
        if judged.is_none() {
            if let Some(network) = &network {
                judged = Some(tls::probe(&url, 10_000, Some(network), None).await.map_err(Failure::Other)?);
            }
        }
        if generation != self.generation() {
            return Ok(());
        }
        let helper = crate::managed_settings::gateway_headers(&url).await;
        let metadata_client = match &basis {
            Basis::Allowlisted { judged, .. } => tls::client(Some(&judged.fingerprint), &url, 10_000),
            _ => tls::client(None, &url, 10_000),
        }.map_err(|error| Failure::from_request(&error))?;
        let request = metadata_client.get(format!("{url}/.well-known/oauth-authorization-server")).header("user-agent", super::user_agent());
        let document = send(request, helper).await?;
        if generation != self.generation() {
            return Ok(());
        }
        let (device, token, revocation) = metadata(&document).unwrap_or((None, None, None));
        let revocation_endpoint = super::address::same_origin(&url, revocation.as_deref());
        if revocation.is_some() && revocation_endpoint.is_none() {
            super::log("DEBUG", "[gateway-login] ignoring untrusted revocation endpoint");
        }
        let endpoints = Endpoints {
            device_authorization: super::address::endpoint_or_default(&url, device.as_deref(), "/oauth/device_authorization"),
            token: super::address::endpoint_or_default(&url, token.as_deref(), "/oauth/token"),
            revocation: revocation_endpoint,
        };
        let probe = match judged {
            Some(judged) => judged,
            None => tls::probe(&url, 10_000, None, None).await.map_err(Failure::Other)?,
        };
        if generation != self.generation() {
            return Ok(());
        }
        let pinned = storage::pinned_fingerprint(&probe.hostname).map_err(Failure::Other)?;
        if generation != self.generation() {
            return Ok(());
        }
        if pinned.as_deref() == Some(probe.fingerprint.as_str()) {
            self.start_device_auth(url, endpoints, Some(probe.fingerprint), allowlist_entry).await;
            return Ok(());
        }
        let route = network.map(|network| format!("from {} to {}, both inside declared {network}", probe.local_address, probe.remote_address));
        self.move_to(Status::TrustPrompt { url, hostname: probe.hostname, fingerprint: probe.fingerprint, previously_pinned: pinned, endpoints, allowlist_entry, route });
        Ok(())
    }

    async fn start_device_auth(&self, url: String, endpoints: Endpoints, pin: Option<String>, allowlist_entry: Option<String>) {
        let generation = self.next_generation();
        self.move_to(Status::Connecting);
        let result = async {
            let client = tls::client(pin.as_deref(), &endpoints.device_authorization, 10_000).map_err(|error| Failure::from_request(&error))?;
            let body = post_form(&client, &url, &endpoints.device_authorization, &[("surface", SURFACE)]).await?;
            if generation != self.generation() {
                return Ok(None);
            }
            device_code(&body).map(Some).ok_or_else(|| Failure::Other("gateway device authorization endpoint returned malformed response".into()))
        }
        .await;
        let code = match result {
            Ok(Some(code)) => code,
            Ok(None) => return,
            Err(failure) => {
                if generation != self.generation() {
                    return;
                }
                let message = if failure.oauth_error() == Some("slow_down") { SIGN_IN_LIMITED.to_string() } else { failure.message() };
                self.move_to(Status::Error { message, detail: failure.detail() });
                return;
            }
        };
        let browser_url = code.verification_uri_complete.clone().unwrap_or_else(|| code.verification_uri.clone());
        (self.inner.open_page)(&browser_url);
        self.move_to(Status::Polling {
            url: url.clone(),
            user_code: code.user_code.clone(),
            verification_uri: code.verification_uri.clone(),
            browser_url,
            login_notice: code.login_notice.as_deref().filter(|notice| !notice.is_empty()).map(|notice| super::display_text(notice, NOTICE_LIMIT)),
        });
        self.poll(&url, &endpoints, &code.device_code, code.interval.unwrap_or(5.0), generation, pin.as_deref(), allowlist_entry).await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn poll(&self, url: &str, endpoints: &Endpoints, device_code: &str, interval: f64, generation: u64, pin: Option<&str>, allowlist_entry: Option<String>) {
        let mut seconds = interval.max(1.0);
        let client = tls::client(pin, &endpoints.token, 10_000);
        while generation == self.generation() {
            tokio::time::sleep(Duration::from_millis((seconds * 1000.0) as u64)).await;
            if generation != self.generation() {
                return;
            }
            let result = async {
                let client = client.as_ref().map_err(Failure::from_request)?;
                let body = post_form(client, url, &endpoints.token, &[("grant_type", DEVICE_GRANT), ("device_code", device_code)]).await?;
                if generation != self.generation() {
                    return Ok(());
                }
                let tokens = tokens(&body).ok_or_else(|| Failure::Other("gateway token endpoint returned malformed response".into()))?;
                self.finish(url, endpoints, tokens, generation, allowlist_entry.clone()).await
            }
            .await;
            let failure = match result {
                Ok(()) => return,
                Err(failure) => failure,
            };
            if generation != self.generation() {
                return;
            }
            match failure.oauth_error() {
                Some("authorization_pending") => continue,
                Some("slow_down") => {
                    seconds += 5.0;
                    continue;
                }
                Some("expired_token") => self.move_to(Status::Error { message: "Sign-in timed out before the browser flow completed. Try again.".into(), detail: None }),
                Some("access_denied") => self.move_to(Status::Error { message: "Sign-in was denied in the browser.".into(), detail: None }),
                _ => self.move_to(Status::Error { message: failure.message(), detail: failure.detail() }),
            }
            return;
        }
    }

    async fn finish(&self, url: &str, endpoints: &Endpoints, tokens: Tokens, generation: u64, allowlist_entry: Option<String>) -> Result<(), Failure> {
        let email = shown_email(tokens.email.as_deref().unwrap_or(""));
        let auth = GatewayAuth {
            url: url.to_string(),
            jwt: tokens.access_token,
            expires_at: super::now_ms() + (tokens.expires_in * 1000.0) as i64,
            token_endpoint: Some(endpoints.token.clone()),
            revocation_endpoint: endpoints.revocation.clone(),
            idp_refresh_token: tokens.refresh_token,
            email: (!email.is_empty()).then(|| email.clone()),
            vouched_at_login: Some(self.inner.vouched_at_login.load(Ordering::SeqCst)),
            organization_uuid: None,
            unpinned: false,
            host_verdict: None,
        };
        let probe = tls::probe(url, 10_000, None, None).await.map_err(Failure::Other)?;
        if generation != self.generation() {
            return Ok(());
        }
        let pinned = storage::pinned_fingerprint(&probe.hostname).map_err(Failure::Other)?;
        if generation != self.generation() {
            return Ok(());
        }
        if pinned.as_deref() != Some(probe.fingerprint.as_str()) {
            self.move_to(Status::Error { message: PIN_CHANGED_DURING_SIGN_IN.into(), detail: None });
            return Ok(());
        }
        if !email.is_empty() {
            self.move_to(Status::ConfirmAccount { auth, allowlist_entry, email });
            return Ok(());
        }
        self.complete(auth, allowlist_entry, generation).await;
        Ok(())
    }

    async fn complete(&self, auth: GatewayAuth, allowlist_entry: Option<String>, generation: u64) {
        self.move_to(Status::Saving { email: auth.email.clone() });
        let previous = super::held();
        let outcome = save::save(&auth, allowlist_entry.as_deref());
        let saved = matches!(outcome, Outcome::Saved { .. });
        if !saved || generation != self.generation() {
            save::undo(&auth, previous.clone(), &outcome);
            let (undone, before, kept) = (auth.clone(), previous.as_deref().cloned(), outcome.clone());
            *self.inner.revoking.lock() = Some(tokio::spawn(async move { save::revoke_undone(&undone, before.as_ref(), &kept, true).await }));
            if let (false, true) = (saved, generation == self.generation()) {
                let message = outcome.message().unwrap_or_default().to_string();
                super::log("ERROR", &format!("[gateway-login] secureStorage write failed: {message}"));
                self.move_to(Status::Error { message, detail: None });
            }
            return;
        }
        self.move_to(Status::Done { email: auth.email.clone() });
    }
}
