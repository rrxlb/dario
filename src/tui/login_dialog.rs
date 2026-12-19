use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use bun_width::StringWidth;

use super::markdown::Theme;
use super::misc_panels::{head, hint, wrap};
use super::{memory_panel, App, UiItem};
use crate::onboarding::{OauthFlow, ProviderSetup, SessionAuth, SetupOutcome, SignInError, SignedIn, StorageFailure};
use crate::setup_token::{respond, serve_callback, Incoming};

const LEAD: &str = "Claude Code can be used with your Claude subscription or billed based on API usage through your Console account.";
pub(crate) const PASTE_LABEL: &str = "Paste code here if prompted";
pub(crate) const PASTE_LABEL_NO_LISTENER: &str = "Paste code here";
pub(crate) const NO_LISTENER: &str = "The browser can't return the sign-in to Claude Code automatically. After you sign in, paste the code shown.";
pub(crate) const SIGN_IN_LEAD: &str = "Browser didn't open? Use the URL below to sign in ";
pub(crate) const SIGN_IN_LEAD_NO_LISTENER: &str = "Use the URL below to sign in ";
const FOUNDRY_DOCS: &str = "https://code.claude.com/docs/en/microsoft-foundry";
const ENV_TOKEN_TAIL: &str = "but if that variable is set in your shell profile or a Claude Code settings file, new `claude` sessions will keep using the old token until you remove it there.";
const KEY_MINT_FALLBACK: &str = "The recommended sign-in isn't available on this machine";
const LOGGED_OUT: &str = "Successfully logged out from your Anthropic account.";
const REVEAL_AFTER: Duration = Duration::from_secs(3);
const RETRY_AFTER: Duration = Duration::from_secs(1);
pub(crate) const COPIED_FOR: Duration = Duration::from_secs(2);
const EXIT_WINDOW: Duration = Duration::from_millis(800);
const LOGOUT_EXIT_AFTER: Duration = Duration::from_millis(200);
const POLICY_REFRESH_TIMEOUT: Duration = Duration::from_millis(5000);

#[derive(Default)]
pub(super) struct Login {
    dialog: Option<Dialog>,
    logged_out_at: Option<Instant>,
    logout: Option<Logout>,
}

struct Logout {
    outcome: oneshot::Receiver<Result<SignedOut, String>>,
    _task: JoinHandle<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignedOut {
    Out { revoke_unconfirmed: bool },
    LeftOnFile,
}

static LOGOUT_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn logout_failed() -> bool {
    LOGOUT_FAILED.load(std::sync::atomic::Ordering::SeqCst)
}

impl Login {
    pub(super) fn active(&self) -> bool {
        self.dialog.is_some() || self.logged_out_at.is_some()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    ClaudeAi,
    Console,
}

#[derive(Clone, Copy)]
enum Retry {
    Idle,
    ConsoleMethod,
    Start,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Platform {
    Bedrock,
    AwsRefresh,
    Foundry,
    Vertex,
}

impl Platform {
    fn title(self) -> &'static str {
        match self {
            Platform::Bedrock => "Amazon Bedrock",
            Platform::AwsRefresh => "Claude Platform on AWS",
            Platform::Foundry => "Microsoft Foundry",
            Platform::Vertex => "Google Vertex AI",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Platform::Bedrock | Platform::Vertex => "interactive setup",
            Platform::AwsRefresh => "refresh credentials",
            Platform::Foundry => "opens docs",
        }
    }

    fn providers(self) -> &'static [&'static str] {
        match self {
            Platform::Bedrock => &["bedrock"],
            Platform::AwsRefresh => &["anthropicAws", "bedrock", "mantle"],
            Platform::Foundry => &["foundry"],
            Platform::Vertex => &["vertex"],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MethodRow {
    Organization(&'static str),
    ClaudeAi,
    Console,
    Platform,
}

fn method_rows(first_party_allowed: bool, any_platform: bool) -> Vec<MethodRow> {
    let mut rows = Vec::with_capacity(3);
    if first_party_allowed {
        rows.extend([MethodRow::ClaudeAi, MethodRow::Console]);
    }
    if any_platform {
        rows.push(MethodRow::Platform);
    }
    rows
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Copied {
    Native,
    TmuxBuffer,
    Osc52,
    None,
}

struct Waiting {
    url: String,
    started: Instant,
    reveal: bool,
    no_listener: bool,
    typed: CodeField,
    paste_problem: Option<&'static str>,
    revealed_end: std::cell::Cell<bool>,
    copied: Option<(Copied, Instant)>,
    codes: mpsc::UnboundedSender<String>,
    outcome: oneshot::Receiver<Result<SignedIn, Failure>>,
    task: JoinHandle<()>,
}

enum Failure {
    Error { message: String, verbatim: bool },
    OnHold(String),
}

#[derive(Default)]
struct AuthOutput {
    output: Vec<String>,
    error: Option<String>,
}

enum Notification {
    Success,
    StorageFailure { transient: bool },
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct GatewayScreen {
    sign_in: crate::gateway_signin::device::SignIn,
    target: crate::gateway_signin::selection::Target,
    locked: bool,
    caption: String,
    sel: usize,
    shown: &'static str,
    copied: Option<(Copied, Instant)>,
}

impl GatewayScreen {
    fn new(target: crate::gateway_signin::selection::Target) -> GatewayScreen {
        let user_settings = crate::config::config_dir().join("settings.json");
        GatewayScreen {
            sign_in: crate::gateway_signin::device::SignIn::new(crate::setup_token::open_browser),
            caption: target.caption(&user_settings.display().to_string()),
            target,
            locked: crate::gateway_signin::selection::policy_requires_gateway(),
            sel: 1,
            shown: "url_input",
            copied: None,
        }
    }
}

impl Drop for GatewayScreen {
    fn drop(&mut self) {
        self.sign_in.cancel();
    }
}

enum State {
    Idle { sel: usize },
    ConsoleMethod { sel: usize },
    PlatformSetup { sel: usize },
    AwsRefreshRunning(oneshot::Receiver<bool>, AbortOnDrop, Arc<Mutex<AuthOutput>>),
    AwsRefreshDone(bool),
    Provider(Box<ProviderSetup>),
    ProviderDone(String),
    Waiting(Waiting),
    Gateway(Box<GatewayScreen>),
    Organization {
        progress: tokio::sync::watch::Receiver<String>,
        result: oneshot::Receiver<Result<(), &'static str>>,
        _task: AbortOnDrop,
    },
    GatewayDone { finishing: bool },
    AboutToRetry { since: Instant, next: Retry },
    Success(Option<String>, Option<&'static str>),
    StorageFailed(StorageFailure, bool),
    AccountOnHold(String),
    Error { message: String, verbatim: bool, retry: Option<Retry> },
}

struct Dialog {
    state: State,
    forced: Option<Method>,
    org_uuid: Option<String>,
    method_setting: Option<String>,
    claude_ai: bool,
    console_choice: bool,
    console_profile: bool,
    key_mint_fallback: Option<(String, String)>,
    key_approved: bool,
    api_key_helper: bool,
    notification: Option<Notification>,
    left_picker: bool,
    authed: bool,
    platforms: Vec<Platform>,
    aws_refresh: Option<(String, bool)>,
    first_party_allowed: bool,
    starting_message: Option<String>,
    env_token_was_set: bool,
    previous_account: Option<(String, Option<String>)>,
    exit_pending: Option<(Instant, &'static str)>,
    command: &'static str,
    renamed: Option<&'static str>,
}

fn settings_sources(cwd: &std::path::Path) -> Vec<(String, serde_json::Value)> {
    let _ = crate::config::load_settings(cwd, None, None, false);
    crate::config::settings_sources()
}

fn setting(sources: &[(String, serde_json::Value)], key: &str) -> Option<String> {
    sources.iter().rev().find_map(|(_, value)| value.get(key)).and_then(serde_json::Value::as_str).map(str::to_string)
}

fn account(app: &App) -> Option<(String, Option<String>)> {
    if !app.rt.api.claude_ai_login() {
        return None;
    }
    let account = crate::config::global_oauth_account()?;
    let uuid = account.get("accountUuid")?.as_str()?.to_string();
    let org = account.get("organizationUuid").and_then(serde_json::Value::as_str).map(str::to_string);
    Some((uuid, org))
}

fn same_account(previous: &Option<(String, Option<String>)>, current: &Option<(String, Option<String>)>) -> bool {
    match (previous, current) {
        (Some((a, a_org)), Some((b, b_org))) => !a.is_empty() && a == b && a_org.as_deref().filter(|o| !o.is_empty()) == b_org.as_deref().filter(|o| !o.is_empty()),
        _ => false,
    }
}

pub(crate) fn no_browser() -> bool {
    use std::io::IsTerminal;
    if !std::io::stdout().is_terminal() {
        return true;
    }
    if std::env::var("BROWSER").is_ok_and(|browser| !browser.is_empty() && browser != "true") {
        return false;
    }
    if std::env::var_os("SSH_CONNECTION").is_some() {
        return true;
    }
    cfg!(target_os = "linux") && std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none()
}

fn native_copy_modifier() -> &'static str {
    let term = std::env::var("TERM_PROGRAM").unwrap_or_default();
    match term.as_str() {
        "Apple_Terminal" => "Fn",
        "iTerm.app" => "Option",
        "vscode" | "cursor" | "windsurf" | "antigravity" | "codium" => {
            if cfg!(target_os = "macos") { "Option" } else { "Shift" }
        }
        "ghostty" | "kitty" | "WezTerm" | "alacritty" | "xterm" | "gnome-terminal" | "vte-based" | "konsole" | "windows-terminal" | "mintty" => "Shift",
        _ if std::env::var("LC_TERMINAL").as_deref() == Ok("iTerm2") => "Option",
        _ if cfg!(target_os = "macos") || std::env::var_os("TMUX").is_some() || std::env::var_os("SSH_CONNECTION").is_some() => {
            "Shift (Option in iTerm2, Fn in Terminal.app)"
        }
        _ => "Shift",
    }
}

struct AbortOnDrop(Option<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

async fn attempt(
    flow: OauthFlow,
    listener: Option<(tokio::net::TcpListener, u16)>,
    mut codes: mpsc::UnboundedReceiver<String>,
    done: oneshot::Sender<Result<SignedIn, Failure>>,
) {
    let (deliver, mut incoming) = mpsc::unbounded_channel();
    let port = listener.as_ref().map_or(0, |(_, port)| *port);
    let state = flow.state().to_string();
    let server = AbortOnDrop(listener.map(|(listener, _)| tokio::spawn(serve_callback(listener, state, deliver))));
    let (code, socket) = tokio::select! {
        Some(arrived) = incoming.recv() => match arrived {
            Incoming::Code(code, socket) => (code, socket),
            Incoming::Failed(message) => {
                let _ = done.send(Err(Failure::Error { message, verbatim: false }));
                return;
            }
            Incoming::Denied { error, description, uri } => {
                let failure = if description.as_deref() == Some(crate::setup_token::ACCOUNT_ON_HOLD) {
                    Failure::OnHold(crate::oauth::on_hold_message(&crate::oauth::on_hold_url(uri.as_deref())))
                } else {
                    Failure::Error { message: crate::setup_token::denial_message(&error, description.as_deref()), verbatim: false }
                };
                let _ = done.send(Err(failure));
                return;
            }
        },
        Some(code) = codes.recv() => (code, None),
        else => return,
    };
    drop(server);
    let redirect = if socket.is_some() { format!("http://localhost:{port}/callback") } else { flow.manual_redirect().to_string() };
    let result = flow.redeem(&code, &redirect).await;
    if let Some(mut socket) = socket {
        let landing = flow.landing_url(result.as_ref().ok().map(|signed| signed.scopes.as_slice()));
        respond(&mut socket, "302 Found", &format!("Location: {landing}\r\n"), "").await;
    }
    let _ = done.send(result.map_err(|error| match error {
        SignInError::Message(message) => Failure::Error { message, verbatim: false },
        SignInError::Verbatim(message) => Failure::Error { message, verbatim: true },
    }));
}

async fn pump_auth_output(mut pipe: impl tokio::io::AsyncRead + Unpin, status: Arc<Mutex<AuthOutput>>, errors: bool) {
    use tokio::io::AsyncReadExt;
    let mut buffer = vec![0u8; 8192];
    while let Ok(read) = pipe.read(&mut buffer).await {
        if read == 0 {
            break;
        }
        let chunk = String::from_utf8_lossy(&buffer[..read]);
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        let entry = crate::api::lane::refresh::status_entry(chunk);
        if entry.is_empty() {
            continue;
        }
        let mut status = status.lock().unwrap_or_else(|error| error.into_inner());
        if errors {
            status.error = Some(entry);
        } else {
            status.output.push(entry);
        }
    }
}

async fn aws_refresh(command: String, cwd: std::path::PathBuf, status: Arc<Mutex<AuthOutput>>) -> bool {
    let child = crate::platform::shell::node_shell_async(&command)
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let Ok(mut child) = child else { return false };
    let stdout = child.stdout.take().map(|pipe| tokio::spawn(pump_auth_output(pipe, status.clone(), false)));
    let stderr = child.stderr.take().map(|pipe| tokio::spawn(pump_auth_output(pipe, status, true)));
    let _pumps = (AbortOnDrop(stdout), AbortOnDrop(stderr));
    matches!(tokio::time::timeout(Duration::from_secs(180), child.wait()).await, Ok(Ok(exit)) if exit.success())
}

impl Dialog {
    fn new(cwd: &std::path::Path, previous_account: Option<(String, Option<String>)>) -> Dialog {
        let sources = settings_sources(cwd);
        let method_setting = setting(&sources, "forceLoginMethod");
        let forced = match method_setting.as_deref() {
            Some("claudeai") => Some(Method::ClaudeAi),
            Some("console") => Some(Method::Console),
            _ => None,
        };
        let org_uuid = setting(&sources, "forceLoginOrgUUID");
        let first_party = crate::mcp_login::first_party_provider();
        let aws_refresh = setting(&sources, "awsAuthRefresh").filter(|command| !command.trim().is_empty()).map(|command| {
            let from_project = sources.iter().any(|(name, value)| {
                matches!(name.as_str(), "projectSettings" | "localSettings")
                    && value.get("awsAuthRefresh").and_then(serde_json::Value::as_str) == Some(command.as_str())
            });
            (command, from_project)
        });
        let allowed: Option<Vec<String>> = sources
            .iter()
            .find(|(name, _)| name == "policySettings")
            .and_then(|(_, value)| value.get("allowedProviders"))
            .and_then(serde_json::Value::as_array)
            .map(|list| list.iter().filter_map(serde_json::Value::as_str).map(str::to_string).collect());
        let admits = |names: &[&str]| allowed.as_ref().is_none_or(|list| names.iter().any(|name| list.iter().any(|entry| entry == name)));
        let mut platforms = vec![Platform::Bedrock];
        if aws_refresh.is_some() {
            platforms.push(Platform::AwsRefresh);
        }
        platforms.extend([Platform::Foundry, Platform::Vertex]);
        platforms.retain(|platform| admits(platform.providers()));
        let first_party_allowed = admits(&["anthropic"]);
        let env_token = std::env::var_os("CLAUDE_CODE_OAUTH_TOKEN").is_some_and(|token| !token.is_empty());
        let key_approved = std::env::var("ANTHROPIC_API_KEY").is_ok_and(|key| !key.is_empty() && crate::config::key_response(&key) == Some(true));
        let api_key_helper = setting(&sources, "apiKeyHelper").is_some_and(|helper| !helper.is_empty());
        let mut dialog = Dialog {
            state: State::Idle { sel: 0 },
            forced,
            console_choice: first_party && org_uuid.is_none() && forced != Some(Method::ClaudeAi),
            console_profile: false,
            key_mint_fallback: None,
            key_approved,
            api_key_helper,
            notification: None,
            org_uuid,
            method_setting,
            claude_ai: forced == Some(Method::ClaudeAi),
            left_picker: false,
            authed: false,
            platforms,
            aws_refresh,
            first_party_allowed,
            starting_message: env_token.then(|| {
                format!("Warning: CLAUDE_CODE_OAUTH_TOKEN is set in your environment. This session will switch to your new credentials after logging in, {ENV_TOKEN_TAIL}")
            }),
            env_token_was_set: env_token,
            previous_account,
            exit_pending: None,
            command: "login",
            renamed: None,
        };
        if crate::gateway_signin::idp::active().is_some() {
            return dialog;
        }
        if forced.is_some() {
            dialog.state = dialog.start();
        } else if let Some(target) = crate::gateway_signin::selection::target() {
            let screen = GatewayScreen::new(target);
            dialog.left_picker = screen.locked;
            dialog.state = State::Gateway(Box::new(screen));
        }
        dialog
    }

    fn forced_message(&self) -> Option<&'static str> {
        match self.forced {
            Some(Method::ClaudeAi) => Some("Login method pre-selected: Subscription Plan (Claude Pro/Max)"),
            Some(Method::Console) => Some("Login method pre-selected: API usage billing (Anthropic Console)"),
            None => None,
        }
    }

    fn org_pin(&self) -> Option<String> {
        let mismatched = self.method_setting.as_deref().is_some_and(|method| self.claude_ai != (method == "claudeai"));
        if mismatched { None } else { self.org_uuid.clone() }
    }

    fn retry_after_failure(&self) -> Retry {
        match self.forced {
            Some(Method::ClaudeAi) => Retry::Start,
            Some(Method::Console) if !self.console_choice => Retry::Start,
            Some(Method::Console) => Retry::ConsoleMethod,
            None => Retry::Idle,
        }
    }

    fn start(&mut self) -> State {
        self.left_picker = true;
        self.key_mint_fallback = None;
        let prepared = if self.console_profile {
            match crate::oauth::console_profile_target(self.key_approved, self.api_key_helper) {
                Ok(_) => OauthFlow::prepare_console_profile(self.org_pin(), self.key_approved, self.api_key_helper),
                Err(refusal) => match refusal.fallback_cause() {
                    Some(cause) => {
                        self.key_mint_fallback = Some((cause.to_string(), refusal.message));
                        OauthFlow::prepare(false, self.org_pin())
                    }
                    None => {
                        return State::Error { message: refusal.message, verbatim: false, retry: Some(self.retry_after_failure()) };
                    }
                },
            }
        } else {
            OauthFlow::prepare_login(self.claude_ai, self.org_pin())
        };
        let flow = match prepared {
            Ok(flow) => flow,
            Err(error) => {
                return State::Error { message: error.to_string(), verbatim: false, retry: Some(self.retry_after_failure()) };
            }
        };
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|listener| {
                listener.set_nonblocking(true)?;
                let port = listener.local_addr()?.port();
                Ok((tokio::net::TcpListener::from_std(listener)?, port))
            })
            .ok();
        let no_listener = listener.is_none();
        let url = crate::oauth::sign_in_link(&flow.url);
        if let Some((_, port)) = &listener {
            crate::setup_token::open_browser(&flow.callback_url(*port));
        }
        let (codes, codes_rx) = mpsc::unbounded_channel();
        let (done, outcome) = oneshot::channel();
        let task = tokio::spawn(attempt(flow, listener, codes_rx, done));
        State::Waiting(Waiting {
            url,
            started: Instant::now(),
            reveal: no_listener || no_browser(),
            no_listener,
            typed: CodeField::default(),
            paste_problem: None,
            revealed_end: std::cell::Cell::new(false),
            copied: None,
            codes,
            outcome,
            task,
        })
    }

    fn retry(&mut self, next: Retry) {
        self.state = match next {
            Retry::Idle => State::Idle { sel: 0 },
            Retry::ConsoleMethod => State::ConsoleMethod { sel: 0 },
            Retry::Start => self.start(),
        };
    }

    fn methods(&self) -> Vec<MethodRow> {
        if let Some(route) = crate::gateway_signin::idp::active() {
            return vec![MethodRow::Organization(route.label())];
        }
        method_rows(self.first_party_allowed, !self.platforms.is_empty())
    }

    fn choose_method(&mut self, index: usize) {
        match self.methods().get(index) {
            Some(MethodRow::Organization(_)) => {
                let Some(route) = crate::gateway_signin::idp::active() else { return };
                let (progress, view) = tokio::sync::watch::channel(format!("Sign in to {}\u{2026}", route.label()));
                let (send, result) = oneshot::channel();
                let task = tokio::spawn(async move {
                    let _ = send.send(route.login(progress).await);
                });
                self.state = State::Organization { progress: view, result, _task: AbortOnDrop(Some(task)) };
            }
            Some(MethodRow::ClaudeAi) => {
                self.claude_ai = true;
                self.console_profile = false;
                self.state = self.start();
            }
            Some(MethodRow::Console) if self.console_choice => self.state = State::ConsoleMethod { sel: 0 },
            Some(MethodRow::Console) => {
                self.claude_ai = false;
                self.console_profile = false;
                self.state = self.start();
            }
            Some(MethodRow::Platform) => self.state = State::PlatformSetup { sel: 0 },
            None => {}
        }
    }

    fn choose_console(&mut self, index: usize) {
        match index {
            0 | 1 => {
                self.claude_ai = false;
                self.console_profile = index == 0;
                self.state = self.start();
            }
            _ => self.state = State::Idle { sel: 0 },
        }
    }

    fn choose_platform(&mut self, index: usize, app_cwd: &std::path::Path, session_id: &str) {
        let Some(platform) = self.platforms.get(index).copied() else {
            self.state = State::Idle { sel: 0 };
            return;
        };
        self.state = match platform {
            Platform::Bedrock => State::Provider(Box::new(ProviderSetup::new(false, session_id))),
            Platform::Vertex => State::Provider(Box::new(ProviderSetup::new(true, session_id))),
            Platform::Foundry => {
                crate::setup_token::open_browser(FOUNDRY_DOCS);
                State::Idle { sel: 0 }
            }
            Platform::AwsRefresh => {
                let (command, from_project) = self.aws_refresh.clone().unwrap_or_default();
                if from_project && !crate::config::project_trusted(app_cwd) {
                    State::AwsRefreshDone(false)
                } else {
                    let (sender, receiver) = oneshot::channel();
                    let cwd = app_cwd.to_path_buf();
                    let output = Arc::new(Mutex::new(AuthOutput::default()));
                    let status = output.clone();
                    let task = tokio::spawn(async move {
                        let _ = sender.send(aws_refresh(command, cwd, status).await);
                    });
                    State::AwsRefreshRunning(receiver, AbortOnDrop(Some(task)), output)
                }
            }
        };
    }

    fn submit(&mut self) {
        let State::Waiting(waiting) = &mut self.state else { return };
        let typed = waiting.typed.text();
        if typed.trim().is_empty() {
            waiting.typed.clear();
            return;
        }
        match crate::oauth::parse_pasted_code(&typed) {
            Ok((code, _)) => {
                let _ = waiting.codes.send(code);
            }
            Err(problem) => {
                waiting.typed.clear();
                waiting.paste_problem = Some(problem);
            }
        }
    }

    fn typed_changed(&mut self) {
        let State::Waiting(waiting) = &mut self.state else { return };
        if !waiting.reveal || !waiting.typed.only_c() {
            return;
        }
        waiting.typed.clear();
        waiting.copied = Some((copy_url(&waiting.url), Instant::now()));
    }

    fn tick(&mut self) {
        match &mut self.state {
            State::Waiting(waiting) => {
                if !waiting.reveal && waiting.started.elapsed() >= REVEAL_AFTER {
                    waiting.reveal = true;
                }
                if waiting.copied.is_some_and(|(via, at)| via == Copied::Native && at.elapsed() >= COPIED_FOR) {
                    waiting.copied = None;
                }
                match waiting.outcome.try_recv() {
                    Ok(Ok(SignedIn { storage: Some(failure), departing_login_may_remain, .. })) => {
                        // `fresh`: signed in for this process, so the
                        // dialog finishes as a sign-in.
                        self.authed = failure.session == SessionAuth::Fresh;
                        self.notification = Some(Notification::StorageFailure { transient: failure.transient });
                        self.state = State::StorageFailed(failure, departing_login_may_remain);
                    }
                    Ok(Ok(SignedIn { storage: None, departing_login_may_remain, .. })) => {
                        self.authed = true;
                        self.notification = Some(Notification::Success);
                        let named = !self.console_profile || self.key_mint_fallback.is_some();
                        let email = named
                            .then(crate::config::global_oauth_account)
                            .flatten()
                            .and_then(|account| account.get("emailAddress").and_then(serde_json::Value::as_str).map(str::to_string))
                            .filter(|email| !email.is_empty());
                        let notice = departing_login_may_remain.then_some(crate::oauth::DEPARTING_LOGIN_NOTICE);
                        self.state = State::Success(email, notice);
                    }
                    Ok(Err(Failure::OnHold(message))) => self.state = State::AccountOnHold(message),
                    Ok(Err(Failure::Error { message, verbatim })) => {
                        let retry = self.retry_after_failure();
                        self.state = State::Error { message, verbatim, retry: Some(retry) };
                    }
                    Err(oneshot::error::TryRecvError::Empty) => {}
                    Err(oneshot::error::TryRecvError::Closed) => {
                        let retry = self.retry_after_failure();
                        self.state = State::Error { message: "The sign-in stopped".into(), verbatim: false, retry: Some(retry) };
                    }
                }
            }
            State::AboutToRetry { since, .. } if since.elapsed() >= RETRY_AFTER => {
                let State::AboutToRetry { next, .. } = std::mem::replace(&mut self.state, State::Idle { sel: 0 }) else { return };
                self.retry(next);
            }
            State::AwsRefreshRunning(receiver, ..) => match receiver.try_recv() {
                Ok(ok) => self.state = State::AwsRefreshDone(ok),
                Err(oneshot::error::TryRecvError::Closed) => self.state = State::AwsRefreshDone(false),
                Err(oneshot::error::TryRecvError::Empty) => {}
            },
            State::Provider(setup) => setup.poll(),
            State::Organization { result, .. } => match result.try_recv() {
                Ok(Ok(())) => {
                    self.authed = true;
                    self.notification = Some(Notification::Success);
                    self.state = State::Success(None, None);
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
                other => {
                    let message = other.ok().and_then(Result::err).unwrap_or("The sign-in stopped");
                    self.state = State::Error { message: message.into(), verbatim: true, retry: Some(Retry::Idle) };
                }
            },
            State::Gateway(screen) => {
                let status = screen.sign_in.status();
                if status.name() != screen.shown {
                    screen.shown = status.name();
                    screen.sel = 1;
                    screen.copied = None;
                }
                if screen.copied.is_some_and(|(via, at)| via == Copied::Native && at.elapsed() >= COPIED_FOR) {
                    screen.copied = None;
                }
                match status {
                    crate::gateway_signin::device::Status::Done { .. } => {
                        self.authed = true;
                        self.notification = Some(Notification::Success);
                        self.state = State::GatewayDone { finishing: false };
                    }
                    crate::gateway_signin::device::Status::Cancelled if !screen.locked => self.state = State::Idle { sel: 0 },
                    _ => {}
                }
            }
            _ => {}
        }
        if self.exit_pending.is_some_and(|(at, _)| at.elapsed() >= EXIT_WINDOW) {
            self.exit_pending = None;
        }
    }

    fn fresh_picker(&self) -> bool {
        matches!(self.state, State::Idle { .. }) && !self.left_picker
    }
}

impl App {
    fn reset_cost_ledger(&mut self) {
        *self.rt.total_cost.lock().unwrap() = 0.0;
        *self.rt.usage.lock().unwrap() = Default::default();
        self.rt.session_usage.lock().unwrap().clear();
        self.rt.usage_reported.lock().unwrap().clear();
        self.rt.cost_since_result.lock().unwrap().clear();
        if let Ok(mut guard) = self.rt.session.lock() {
            if let Some(session) = guard.as_mut() {
                let record = &mut session.record;
                record.model_usage.clear();
                record.total_cost = 0.0;
                record.api_ms = 0;
                record.api_ms_without_retries = 0;
                record.tool_ms = 0;
                record.lines_added = 0;
                record.lines_removed = 0;
            }
        }
        self.usage = Default::default();
        self.cost = 0.0;
    }

    fn run_post_login_hooks(&mut self, previous: &Option<(String, Option<String>)>) -> (bool, bool) {
        let _ = self.rt.api.reload_credential();
        tokio::spawn(crate::managed_settings::refetch_after_login());
        crate::fast_mode::clear_rejected();
        self.reset_cost_ledger();
        let session_id = self.session_id.clone();
        tokio::spawn(async move {
            let refresh = tokio::time::timeout(POLICY_REFRESH_TIMEOUT, crate::policy_limits::refresh_after_login());
            let _ = tokio::join!(refresh, super::auto_gate::refresh_after_login(session_id));
            tokio::join!(
                crate::tools::artifact::refresh_roster_after_login(),
                crate::mcp::policy::computer_use::refresh_after_login(),
            );
        });
        let current = account(self);
        let switched = previous.is_some() && !same_account(previous, &current);
        let mut disconnected = false;
        if switched {
            crate::tools::artifact::account_changed();
            disconnected = self.rc_account_switched();
            self.ur.overage_confirmed = false;
        }
        if !disconnected {
            self.rc_check_hybrid_refusal();
        }
        crate::terminal_io::program_status::login_completed();
        self.ask_about_session_owner();
        if !self.rt.bare {
            let session = crate::startup_fetch::Session {
                print: false,
                claude_ai: self.rt.api.claude_ai_login(),
                api_key: self.rt.api.api_key(),
            };
            let session_id = self.session_id.clone();
            let signed_in = self.rt.api.has_auth();
            tokio::spawn(async move {
                let list = if signed_in && crate::privacy::background() { crate::startup_fetch::claude_ai_connectors(&session).await } else { Vec::new() };
                crate::mcp::remount_claudeai_connectors(list, &session_id).await;
            });
        }
        (disconnected, switched)
    }
}

pub(super) fn auth_failed_reply(records: &[serde_json::Value]) -> bool {
    records
        .iter()
        .rev()
        .filter(|record| record.get("isSidechain").and_then(serde_json::Value::as_bool) != Some(true))
        .find(|record| record.get("type").and_then(serde_json::Value::as_str) == Some("assistant"))
        .is_some_and(|record| {
            record.get("isApiErrorMessage").and_then(serde_json::Value::as_bool) == Some(true)
                && record.get("error").and_then(serde_json::Value::as_str) == Some("authentication_failed")
        })
}

impl App {
    fn requery_after_login(&mut self) {
        let message = super::context_history::pending_message(std::mem::take(&mut self.context_pending));
        self.messages.push(message);
        self.begin_turn();
        self.spawn_agent(None);
    }
}

pub(super) fn open(app: &mut App) {
    if app.rt.bare && crate::mcp_login::first_party_provider() {
        let how = if crate::argv::args().skip(1).take_while(|arg| arg != "--").any(|arg| arg == "--bare") {
            if std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg") {
                "run /stop, then claude --resume from your shell".to_string()
            } else {
                "restart without --bare".to_string()
            }
        } else {
            "unset CLAUDE_CODE_SIMPLE".to_string()
        };
        app.push_system(format!(
            "Bare mode doesn't use the sign-in from /login. It reads ANTHROPIC_API_KEY or an apiKeyHelper from --settings: set or change one and restart, or {how} to sign in."
        ));
        return;
    }
    app.login.dialog = Some(Dialog::new(&app.cwd, account(app)));
    app.repin();
}

pub(super) fn open_following(app: &mut App, command: &'static str, starting_message: &'static str, renamed: Option<&'static str>) {
    let mut dialog = Dialog::new(&app.cwd, account(app));
    dialog.starting_message = Some(starting_message.to_string());
    dialog.env_token_was_set = false;
    dialog.command = command;
    dialog.renamed = renamed;
    app.login.dialog = Some(dialog);
    app.repin();
}

fn finish(app: &mut App, signed_in: bool) {
    let Some(dialog) = app.login.dialog.take() else { return };
    let mut requery = false;
    if signed_in && code_mode_sign_in_restart(app) {
        return;
    }
    let text = if signed_in {
        let (disconnected, switched) = app.run_post_login_hooks(&dialog.previous_account);
        app.reread_instructions("account_change");
        tokio::spawn(crate::privacy_checkup::refresh());
        requery = !switched && app.auth_failed_reply;
        let lead = if disconnected {
            format!("Login successful. {}", crate::bridge::repl::DISCONNECTED)
        } else {
            "Login successful".to_string()
        };
        let note = format!("Note: CLAUDE_CODE_OAUTH_TOKEN was set in your environment when /login started. This session will use your new credentials, {ENV_TOKEN_TAIL}");
        match (dialog.env_token_was_set, requery) {
            (true, false) => format!("{lead}\n\n{note}"),
            (true, true) => {
                app.push_notice(note);
                lead
            }
            (false, _) => lead,
        }
    } else {
        let _ = app.rt.api.reload_credential();
        "Login interrupted".to_string()
    };
    let text = match dialog.renamed {
        Some(notice) => format!("{notice}\n\n{text}"),
        None => text,
    };
    memory_panel::record_local(app, dialog.command, &text);
    app.items.push(UiItem::DialogResult(text));
    app.hint_at = Instant::now();
    app.effort_announced = None;
    app.repin();
    if requery {
        app.requery_after_login();
    }
}

pub(super) async fn logout(app: &mut App) {
    if app.login.logout.is_some() {
        return;
    }
    app.streaming = true;
    app.turn_started = Some(Instant::now());
    let gerund = app.pick_gerund();
    app.turn_gerund = gerund;
    let (sender, outcome) = oneshot::channel();
    let task = tokio::spawn(async move {
        let outcome = match crate::oauth::logout(true).await {
            Ok(logout) => Ok(SignedOut::Out { revoke_unconfirmed: logout.revoke_unconfirmed }),
            Err(error) if error.downcast_ref::<crate::oauth::LeftOnFile>().is_some() => Ok(SignedOut::LeftOnFile),
            Err(error) => Err(error.to_string()),
        };
        let _ = sender.send(outcome);
    });
    app.login.logout = Some(Logout { outcome, _task: task });
    app.repin();
}

fn logout_finished(app: &mut App, result: Result<SignedOut, String>) {
    app.streaming = false;
    app.turn_started = None;
    match result {
        Ok(outcome) => {
            let _ = app.rt.api.reload_credential();
            let background = crate::bg_rv::background_session();
            let (shown, after_exit) = match outcome {
                SignedOut::Out { revoke_unconfirmed } => farewell(revoke_unconfirmed, background, app.fullscreen),
                SignedOut::LeftOnFile => {
                    LOGOUT_FAILED.store(!background, std::sync::atomic::Ordering::SeqCst);
                    (Some(crate::oauth::LEFT_ON_FILE.to_string()), Some(format!("{}\n", crate::oauth::LEFT_ON_FILE)))
                }
            };
            if let Some(shown) = shown {
                app.items.push(UiItem::CommandMessage(shown));
            }
            *EXIT_STDERR.lock().unwrap_or_else(|error| error.into_inner()) = after_exit;
            app.login.logged_out_at = Some(Instant::now());
        }
        Err(error) => app.items.push(UiItem::Error(error)),
    }
    app.repin();
}

fn farewell(revoke_unconfirmed: bool, background: bool, fullscreen: bool) -> (Option<String>, Option<String>) {
    if revoke_unconfirmed {
        let notice = crate::oauth::revoke_unconfirmed_message();
        return (background.then(|| notice.clone()), Some(format!("{notice}\n")));
    }
    (Some(LOGGED_OUT.to_string()), fullscreen.then(|| format!("\n{LOGGED_OUT}\n")))
}

pub(super) fn service(app: &mut App) {
    if let Some(at) = app.login.logged_out_at {
        super::frame_clock::pass_at(at + LOGOUT_EXIT_AFTER);
    }
    if app.login.logged_out_at.is_some_and(|at| at.elapsed() >= LOGOUT_EXIT_AFTER) {
        if !app.quit {
            app.quit_from_prompt();
        }
        return;
    }
    let finished = app.login.logout.as_mut().and_then(|pending| match pending.outcome.try_recv() {
        Ok(result) => Some(result),
        Err(oneshot::error::TryRecvError::Empty) => None,
        Err(oneshot::error::TryRecvError::Closed) => Some(Err("The logout request stopped".to_string())),
    });
    if let Some(result) = finished {
        app.login.logout = None;
        super::frame_clock::changed();
        logout_finished(app, result);
    } else if app.login.logout.is_some() {
        return;
    }
    let Some(dialog) = app.login.dialog.as_mut() else { return };
    match dialog.poll() {
        Some(Notification::Success) => crate::notify::auth_success(&app.rt),
        Some(Notification::StorageFailure { transient }) => crate::notify::auth_storage_failure(&app.rt, transient),
        None => {}
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Close {
    Finished(bool),
    Exit,
    Restart,
}

impl Dialog {
    fn poll(&mut self) -> Option<Notification> {
        self.tick();
        let notification = self.notification.take();
        let outcome = match &self.state {
            State::Provider(setup) => setup.outcome(),
            _ => None,
        };
        if let Some(outcome) = outcome {
            self.state = match outcome {
                // The wizard's own cancel returns to the platform list.
                SetupOutcome::Back => State::PlatformSetup { sel: 0 },
                SetupOutcome::Done(message) => State::ProviderDone(message),
            };
        }
        notification
    }

    async fn key(&mut self, key: KeyEvent, cwd: &std::path::Path, session_id: &str) -> Option<Close> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('d')) {
            let name = if key.code == KeyCode::Char('c') { "Ctrl-C" } else { "Ctrl-D" };
            if self.exit_pending.is_some_and(|(at, pending)| pending == name && at.elapsed() < EXIT_WINDOW) {
                self.exit_pending = None;
                return Some(if self.fresh_picker() { Close::Finished(false) } else { Close::Exit });
            }
            self.exit_pending = Some((Instant::now(), name));
            return None;
        }
        self.exit_pending = None;
        let method_count = self.methods().len();
        match &mut self.state {
            State::Idle { sel } => {
                if key.code == KeyCode::Esc {
                    return Some(Close::Finished(false));
                }
                if method_count > 0 {
                    if let Some(index) = select_key(sel, method_count, key) {
                        self.choose_method(index);
                    }
                }
            }
            State::ConsoleMethod { sel } => {
                if key.code == KeyCode::Esc {
                    // Esc cancels the sign-in (`confirm:no`): its rows go back
                    // with "Go back", not with the escape key.
                    return Some(Close::Finished(false));
                }
                if let Some(index) = select_key(sel, 3, key) {
                    self.choose_console(index);
                }
            }
            State::PlatformSetup { sel } => {
                let count = self.platforms.len() + 1;
                if key.code == KeyCode::Esc {
                    return Some(Close::Finished(false));
                }
                if let Some(index) = select_key(sel, count, key) {
                    self.choose_platform(index, cwd, session_id);
                }
            }
            State::AwsRefreshRunning(..) | State::Organization { .. } => {
                if key.code == KeyCode::Esc {
                    return Some(Close::Finished(false));
                }
            }
            State::AwsRefreshDone(_) => match key.code {
                KeyCode::Enter => self.state = State::PlatformSetup { sel: 0 },
                KeyCode::Esc => return Some(Close::Finished(false)),
                _ => {}
            },
            State::Provider(setup) => {
                if key.code == KeyCode::Esc {
                    // The dialog keeps its own Esc: the wizard's "Go back" row
                    // is what steps back inside it.
                    return Some(Close::Finished(false));
                }
                setup.key(key).await
            }
            State::ProviderDone(_) => match key.code {
                KeyCode::Enter => {
                    crate::config::mark_onboarding_complete();
                    return Some(Close::Restart);
                }
                KeyCode::Esc => return Some(Close::Finished(false)),
                _ => {}
            },
            State::Gateway(screen) => {
                use crate::gateway_signin::device::{Request, Status};
                let status = screen.sign_in.status();
                let mut back = false;
                match &status {
                    Status::UrlInput => match key.code {
                        KeyCode::Enter => {
                            if let Some(url) = screen.target.url.clone() {
                                let _ = screen.sign_in.connect(Request { url, named_by: screen.target.named_by, internal_networks: screen.target.internal_networks.clone() });
                            }
                        }
                        KeyCode::Esc => back = !screen.locked,
                        _ => {}
                    },
                    Status::TrustPrompt { .. } | Status::ConfirmAccount { .. } => {
                        let trust = matches!(status, Status::TrustPrompt { .. });
                        match key.code {
                            KeyCode::Up | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab => screen.sel = 1 - screen.sel.min(1),
                            KeyCode::Enter if screen.sel == 0 => {
                                let _ = if trust { screen.sign_in.trust() } else { screen.sign_in.confirm_account() };
                            }
                            KeyCode::Enter | KeyCode::Esc => {
                                if !trust {
                                    crate::gateway_signin::log("DEBUG", "[gateway-login] signed-in account declined; nothing saved");
                                }
                                back = true;
                            }
                            _ => {}
                        }
                    }
                    Status::Saving { .. } | Status::Done { .. } => {}
                    Status::Polling { verification_uri, .. } if key.code == KeyCode::Char('c') && !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER) => {
                        if let Ok(parsed) = reqwest::Url::parse(verification_uri) {
                            screen.copied = Some((copy_url(parsed.as_str()), Instant::now()));
                        }
                    }
                    _ => back = key.code == KeyCode::Esc,
                }
                if back {
                    if screen.locked {
                        screen.sign_in.restart();
                    } else {
                        screen.sign_in.cancel();
                        self.state = State::Idle { sel: 0 };
                    }
                }
            }
            State::GatewayDone { finishing } => {
                if key.code == KeyCode::Enter {
                    *finishing = true;
                    return Some(Close::Finished(true));
                }
            }
            State::Waiting(waiting) => match key.code {
                KeyCode::Esc if waiting.typed.has_code() => waiting.typed.clear(),
                KeyCode::Esc => return Some(Close::Finished(false)),
                KeyCode::Enter => self.submit(),
                _ if waiting.reveal => {
                    if waiting.typed.key(&key) {
                        self.typed_changed();
                    }
                }
                _ => {}
            },
            State::AboutToRetry { .. } => {
                if key.code == KeyCode::Esc {
                    return Some(Close::Finished(false));
                }
            }
            State::Success(..) => {
                if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
                    return Some(Close::Finished(true));
                }
            }
            // `fresh` finishes signed in; otherwise Enter tries again from
            // the start (`about_to_retry`).
            State::StorageFailed(failure, _) => match key.code {
                KeyCode::Enter if failure.session == SessionAuth::Fresh => return Some(Close::Finished(true)),
                KeyCode::Enter => {
                    let next = if self.forced.is_some() { Retry::Start } else { Retry::Idle };
                    self.state = State::AboutToRetry { since: Instant::now(), next };
                }
                KeyCode::Esc => return Some(Close::Finished(self.authed)),
                _ => {}
            },
            State::AccountOnHold(_) => match key.code {
                KeyCode::Enter => self.state = State::Idle { sel: 0 },
                KeyCode::Esc => return Some(Close::Finished(false)),
                _ => {}
            },
            State::Error { retry, .. } => match key.code {
                KeyCode::Enter if retry.is_some() => {
                    let State::Error { retry: Some(next), .. } = std::mem::replace(&mut self.state, State::Idle { sel: 0 }) else { return None };
                    self.state = State::AboutToRetry { since: Instant::now(), next };
                }
                KeyCode::Esc => return Some(Close::Finished(false)),
                _ => {}
            },
        }
        None
    }

    fn paste(&mut self, text: &str) {
        match &mut self.state {
            State::Waiting(waiting) if waiting.reveal => {
                waiting.typed.insert(text);
                self.typed_changed();
            }
            State::Provider(setup) => setup.paste(text),
            _ => {}
        }
    }
}

fn select_key(sel: &mut usize, count: usize, key: KeyEvent) -> Option<usize> {
    match super::panel::select_code(key.code) {
        KeyCode::Up => *sel = (*sel + count - 1) % count,
        KeyCode::Down | KeyCode::Tab => *sel = (*sel + 1) % count,
        KeyCode::Enter => return Some(*sel),
        KeyCode::Char(ch) if ch.is_ascii_digit() && ch != '0' => {
            let index = ch as usize - '1' as usize;
            if index < count {
                *sel = index;
                return Some(index);
            }
        }
        _ => {}
    }
    None
}

pub(super) async fn key(app: &mut App, key: KeyEvent) {
    if app.login.logged_out_at.is_some() {
        return;
    }
    let cwd = app.cwd.clone();
    let session_id = app.session_id.clone();
    let Some(dialog) = app.login.dialog.as_mut() else { return };
    match dialog.key(key, &cwd, &session_id).await {
        Some(Close::Finished(signed_in)) => finish(app, signed_in),
        Some(Close::Exit) => app.request_exit(),
        Some(Close::Restart) => {
            app.login.dialog = None;
            app.relaunch_requested = true;
            app.quit_from_prompt();
        }
        None => {}
    }
}

pub(super) fn paste(app: &mut App, text: &str) {
    if let Some(dialog) = app.login.dialog.as_mut() {
        dialog.paste(text);
    }
}

pub(crate) struct Hosted {
    dialog: Dialog,
    cwd: std::path::PathBuf,
    session_id: String,
}

impl Hosted {
    pub(crate) fn open(cwd: &std::path::Path, session_id: &str) -> Hosted {
        Hosted { dialog: Dialog::new(cwd, None), cwd: cwd.to_path_buf(), session_id: session_id.to_string() }
    }

    pub(crate) fn lines(&self, width: usize, theme: &Theme, fullscreen: bool, blurred: bool) -> Vec<Line<'static>> {
        dialog_lines(&self.dialog, width, theme, fullscreen, blurred)
    }

    pub(crate) fn key(&mut self, key: KeyEvent) -> Option<Close> {
        let future = self.dialog.key(key, &self.cwd, &self.session_id);
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| handle.block_on(future))
            }
            _ => match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime.block_on(future),
                Err(_) => None,
            },
        }
    }

    pub(crate) fn paste(&mut self, text: &str) {
        self.dialog.paste(text);
    }

    pub(crate) fn poll(&mut self) -> Option<crate::notify::Notification> {
        self.dialog.poll().map(|notification| match notification {
            Notification::Success => crate::notify::auth_success_notice(),
            Notification::StorageFailure { transient } => crate::notify::auth_storage_failure_notice(transient),
        })
    }
}

pub(crate) fn settings_reload_line(theme: &Theme) -> Line<'static> {
    Line::from(vec![
        Span::raw(" "),
        Span::styled(spinner_glyph(), Style::default().fg(theme.text)),
        Span::raw(" Loading your organization's managed settings\u{2026}"),
    ])
}

pub(crate) fn spinner_glyph() -> &'static str {
    super::mcp_panel::spinner_frame()
}

type Pieces = Vec<(String, bool)>;

fn select_rows(out: &mut Vec<Line<'static>>, rows: &[Pieces], sel: usize, inner: usize, theme: &Theme) {
    let accent = Style::default().fg(theme.suggestion);
    let dim = theme.dim_style();
    let number_width = format!("{}. ", rows.len()).len();
    for (index, pieces) in rows.iter().enumerate() {
        let focused = index == sel;
        let plain = if focused { accent } else { Style::default() };
        let lead = 2 + number_width;
        let cap = inner.saturating_add(2).saturating_sub(lead).max(1);
        let mut rows_out: Vec<Vec<(String, Style)>> = vec![Vec::new()];
        let mut used = 0;
        for (text, is_dim) in pieces {
            let style = if *is_dim { dim } else { plain };
            for word in text.split_inclusive(' ') {
                let width = word.trim_end().width();
                if used > 0 && used + width > cap {
                    // The space the wrap consumed goes with the row break, so
                    // a full row is not pushed past the dialog's width.
                    if let Some(last) = rows_out.last_mut().and_then(|row| row.last_mut()) {
                        last.0.truncate(last.0.trim_end().len());
                    }
                    rows_out.push(Vec::new());
                    used = 0;
                }
                let word = if used == 0 { word.trim_start() } else { word };
                used += word.width();
                rows_out.last_mut().unwrap().push((word.to_string(), style));
            }
        }
        for (row_index, spans) in rows_out.into_iter().enumerate() {
            let mut line = vec![Span::raw("  ")];
            if row_index == 0 {
                line.push(if focused { Span::styled("\u{276f}", accent) } else { Span::raw(" ") });
                line.push(Span::raw(" "));
                line.push(Span::styled(format!("{:<number_width$}", format!("{}.", index + 1)), dim));
            } else {
                line.push(Span::raw(" ".repeat(lead)));
            }
            line.extend(spans.into_iter().map(|(text, style)| Span::styled(text, style)));
            out.push(Line::from(line));
        }
    }
}

fn text_rows(out: &mut Vec<Line<'static>>, text: &str, inner: usize, style: Style) {
    let rows = wrap(text, inner);
    let last = rows.len().saturating_sub(1);
    for (index, row) in rows.into_iter().enumerate() {
        let row = if index == last { row } else { format!("{row} ") };
        out.push(Line::from(vec![Span::raw("  "), Span::styled(row, style)]));
    }
}

fn auth_box(out: &mut Vec<Line<'static>>, status: &AuthOutput, inner: usize, theme: &Theme) {
    status_box(out, "Authentication", &status.output, status.error.as_deref(), inner, theme);
}

pub(super) fn sign_in_box(status: &crate::api::lane::refresh::AuthStatus, inner: usize, theme: &Theme) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    if let Some((output, error)) = status.shown() {
        status_box(&mut out, "Sign-in", output, error, inner, theme);
    }
    out
}

fn status_box(out: &mut Vec<Line<'static>>, title: &str, output: &[String], error: Option<&str>, inner: usize, theme: &Theme) {
    let border = Style::default().fg(theme.suggestion);
    let dim = theme.dim_style();
    // The box hugs its widest row, four columns of border and padding.
    let cap = inner.saturating_sub(4).max(1);
    let mut body: Vec<Vec<Span<'static>>> = vec![vec![Span::styled(title.to_string(), border.add_modifier(Modifier::BOLD))]];
    let shown = &output[output.len().saturating_sub(5)..];
    if !shown.is_empty() {
        body.push(Vec::new());
        for entry in shown {
            for row in entry.split('\n').flat_map(|line| wrap(line, cap)) {
                let spans = match row.find("http://").or_else(|| row.find("https://")) {
                    Some(start) => {
                        let end = row[start..].find(char::is_whitespace).map_or(row.len(), |offset| start + offset);
                        let url = &row[start..end];
                        let link = crate::ansi::register_link(url).map(crate::ansi::link_style).unwrap_or_default();
                        vec![
                            Span::styled(row[..start].to_string(), dim),
                            Span::styled(url.to_string(), dim.patch(link)),
                            Span::styled(row[end..].to_string(), dim),
                        ]
                    }
                    None => vec![Span::styled(row, dim)],
                };
                body.push(spans);
            }
        }
    }
    if let Some(error) = error {
        body.push(Vec::new());
        for row in error.split('\n').flat_map(|line| wrap(line, cap)) {
            body.push(vec![Span::styled(row, Style::default().fg(theme.error))]);
        }
    }
    let used = |spans: &[Span<'static>]| -> usize { spans.iter().map(|span| span.content.width()).sum() };
    let text_width = body.iter().map(|spans| used(spans)).max().unwrap_or(0).min(cap);
    let width = text_width + 4;
    let rule = "\u{2500}".repeat(width - 2);
    out.push(Line::default());
    out.push(Line::from(vec![Span::raw("  "), Span::styled(format!("\u{256d}{rule}\u{256e}"), border)]));
    for spans in body {
        let used = used(&spans);
        let mut line = vec![Span::raw("  "), Span::styled("\u{2502} ", border)];
        line.extend(spans);
        line.push(Span::raw(" ".repeat(text_width.saturating_sub(used))));
        line.push(Span::styled(" \u{2502}", border));
        out.push(Line::from(line));
    }
    out.push(Line::from(vec![Span::raw("  "), Span::styled(format!("\u{2570}{rule}\u{256f}"), border)]));
    out.push(Line::default());
}

fn is_section_rule(line: &Line<'_>) -> bool {
    let text: String = line.spans.iter().map(|span| span.content.as_ref()).collect();
    !text.is_empty() && text.chars().all(|ch| ch == '\u{2500}')
}

fn rule_rows(width: usize) -> [usize; 2] {
    let first = width.saturating_sub(4).max(1);
    [first, width.saturating_sub(first).max(1)]
}

fn press_enter(lead: &str, tail: &str, style: Style) -> Line<'static> {
    Line::from(vec![
        Span::raw("  "),
        Span::styled(lead.to_string(), style),
        Span::styled("Enter", style.add_modifier(Modifier::BOLD)),
        Span::styled(tail.to_string(), style),
    ])
}

impl App {
    pub(super) fn login_lines(&self, width: usize) -> Vec<Line<'static>> {
        if self.login.logged_out_at.is_some() {
            // The farewell is the command's own message in the transcript;
            // the prompt block is gone.
            return Vec::new();
        }
        let Some(dialog) = &self.login.dialog else { return Vec::new() };
        dialog_lines(dialog, width, &self.theme, self.fullscreen, self.terminal_blurred)
    }
}

fn dialog_lines(dialog: &Dialog, width: usize, theme: &Theme, fullscreen: bool, blurred: bool) -> Vec<Line<'static>> {
    let inner = width.saturating_sub(4).max(1);
    let dim = theme.dim_style();
    let accent = Style::default().fg(theme.suggestion);
    let mut out = Vec::new();
    if let Some(notice) = dialog.renamed {
        out.push(Line::from(Span::styled(notice, theme.dim_style())));
    }
    out.extend(head(width, "Login", ratatui::style::Color::Reset));
    out.push(Line::default());
    match &dialog.state {
        State::Idle { sel } => {
            let lead = if crate::gateway_signin::idp::active().is_some() {
                "Sign in with your organization's identity provider."
            } else { dialog.starting_message.as_deref().unwrap_or(LEAD) };
            text_rows(&mut out, lead, inner, Style::default().add_modifier(Modifier::BOLD));
            out.push(Line::default());
            if !dialog.first_party_allowed && dialog.platforms.is_empty() {
                text_rows(
                    &mut out,
                    "Your organization's managed settings (allowedProviders) admit no sign-in this screen can offer; ask your administrator.",
                    inner,
                    Style::default().fg(theme.error),
                );
                out.push(Line::default());
            }
            out.push(Line::from("  Select login method:"));
            out.push(Line::default());
            let platforms: Vec<&str> = dialog.platforms.iter().map(|platform| match platform {
                Platform::Bedrock => "Bedrock",
                other => other.title(),
            }).collect();
            let rows: Vec<Pieces> = dialog
                .methods()
                .into_iter()
                .map(|row| match row {
                    MethodRow::Organization(label) => vec![(format!("Sign in with {label}"), false)],
                    MethodRow::ClaudeAi => vec![("Claude account with subscription \u{b7} ".to_string(), false), ("Individual, Team, or Enterprise".to_string(), true)],
                    MethodRow::Console => vec![("Anthropic Console account \u{b7} ".to_string(), false), ("API usage billing".to_string(), true)],
                    MethodRow::Platform => vec![("3rd-party platform \u{b7} ".to_string(), false), (platforms.join(", "), true)],
                })
                .collect();
            select_rows(&mut out, &rows, *sel, inner, theme);
        }
        State::ConsoleMethod { sel } => {
            out.push(Line::from(vec![Span::raw("  "), Span::styled("Anthropic Console account", Style::default().add_modifier(Modifier::BOLD))]));
            out.push(Line::default());
            out.push(Line::from("  How do you want to sign in?"));
            out.push(Line::default());
            let rows = vec![
                vec![("Sign in with your Console account ".to_string(), false), ("(recommended)".to_string(), true)],
                vec![
                    ("Create an API key ".to_string(), false),
                    ("(legacy)".to_string(), true),
                    (" \u{b7} ".to_string(), false),
                    ("adds a key to your Console workspace".to_string(), true),
                ],
                vec![("Go back".to_string(), false)],
            ];
            select_rows(&mut out, &rows, *sel, inner, theme);
        }
        State::PlatformSetup { sel } => {
            out.push(Line::from(vec![Span::raw("  "), Span::styled("Using 3rd-party platforms", Style::default().add_modifier(Modifier::BOLD))]));
            out.push(Line::default());
            let mut rows: Vec<Pieces> = dialog
                .platforms
                .iter()
                .map(|platform| vec![(platform.title().to_string(), false), (" \u{b7} ".to_string(), false), (platform.hint().to_string(), true)])
                .collect();
            rows.push(vec![("Go back".to_string(), false)]);
            select_rows(&mut out, &rows, *sel, inner, theme);
            if dialog.platforms.contains(&Platform::Foundry) {
                out.push(Line::default());
                let link = crate::ansi::register_link(FOUNDRY_DOCS).map(crate::ansi::link_style).unwrap_or_default();
                out.push(Line::from(vec![Span::raw("  "), Span::styled("Foundry: ", dim), Span::styled(FOUNDRY_DOCS, dim.patch(link))]));
            }
        }
        State::AwsRefreshRunning(_, _, status) => {
            out.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(super::mcp_panel::spinner_frame(), Style::default().fg(theme.text)),
                Span::raw(" Running awsAuthRefresh\u{2026}"),
            ]));
            out.push(Line::default());
            auth_box(&mut out, &status.lock().unwrap_or_else(|error| error.into_inner()), inner, theme);
        }
        State::AwsRefreshDone(ok) => {
            if *ok {
                out.push(Line::from(vec![Span::raw("  "), Span::styled("AWS credentials refreshed.", Style::default().fg(theme.success))]));
            } else {
                text_rows(
                    &mut out,
                    "awsAuthRefresh failed. Check the command in your settings and try running it in a separate terminal.",
                    inner,
                    Style::default().fg(theme.error),
                );
            }
            out.push(Line::default());
            out.push(press_enter("Press ", " to continue.", dim));
        }
        State::Provider(setup) => {
            let mut lines = setup.lines(inner as u16);
            if let Some(at) = lines.iter().take(2).position(is_section_rule) {
                let mut end = at;
                while lines.get(end).is_some_and(is_section_rule) {
                    end += 1;
                }
                let border = Style::default().fg(theme.suggestion);
                let [first, tail] = rule_rows(width);
                lines.splice(
                    at..end,
                    [
                        Line::from(Span::styled("\u{2500}".repeat(first), border)),
                        Line::from(Span::styled("\u{2500}".repeat(tail), border)),
                    ],
                );
            }
            for mut line in lines {
                // A blank body row stays one row: the indent below would
                // make it whitespace-only, which the paragraph renderer
                // draws twice.
                if line.spans.iter().all(|span| span.content.chars().all(char::is_whitespace)) {
                    out.push(Line::default());
                    continue;
                }
                line.spans.insert(0, Span::raw("  "));
                out.push(line);
            }
        }
        State::ProviderDone(message) => {
            text_rows(&mut out, message, inner, Style::default().fg(theme.success));
            out.push(Line::default());
            out.push(press_enter("Press ", " to restart Claude Code.", dim));
        }
        State::Waiting(waiting) => waiting_lines(&mut out, dialog, waiting, (width, inner), theme, fullscreen, blurred),
        State::Organization { progress, .. } => {
            for line in progress.borrow().lines() {
                text_rows(&mut out, line, inner, Style::default().fg(theme.text));
            }
        }
        State::Gateway(screen) => gateway_lines(&mut out, screen, (width, inner), theme, fullscreen),
        State::GatewayDone { finishing } => {
            out.push(Line::from(vec![Span::raw("  "), Span::styled("\u{2714} Connected to Cloud gateway", Style::default().fg(theme.success))]));
            out.push(Line::default());
            if *finishing {
                out.push(Line::from(vec![Span::raw("  "), Span::styled(spinner_glyph(), Style::default().fg(theme.text)), Span::raw(" Finishing sign-in\u{2026}")]));
            } else {
                out.push(press_enter("Press ", " to continue\u{2026}", dim));
            }
        }
        State::AboutToRetry { .. } => out.push(Line::from(vec![Span::raw("  "), Span::styled("Retrying\u{2026}", accent)])),
        State::Success(email, notice) => {
            if let Some(email) = email {
                out.push(Line::from(vec![Span::raw("  "), Span::styled("Logged in as ", dim), Span::raw(email.clone())]));
            }
            out.push(press_enter("Login successful. Press ", " to continue\u{2026}", Style::default().fg(theme.success)));
            if let Some(notice) = notice {
                text_rows(&mut out, notice, inner, Style::default().fg(theme.warning));
            }
        }
        State::StorageFailed(failure, departing_login_may_remain) => {
            let store = failure.store_name();
            if failure.session == SessionAuth::Fresh {
                let warning = Style::default().fg(theme.warning);
                text_rows(&mut out, &failure.headline(), inner, warning);
                let tail = if failure.transient {
                    "This login may expire mid-session and may not persist after you exit Claude Code."
                } else {
                    "This login may expire mid-session and will not persist after you exit Claude Code."
                };
                text_rows(&mut out, tail, inner, warning);
            } else {
                text_rows(&mut out, &failure.headline(), inner, Style::default().fg(theme.error));
                let note = if failure.session == SessionAuth::Previous {
                    "(Your new sign-in did not replace the existing credentials.)"
                } else {
                    "(No previous login on this machine is usable right now either.)"
                };
                text_rows(&mut out, note, inner, dim);
            }
            if *departing_login_may_remain {
                text_rows(&mut out, crate::oauth::DEPARTING_LOGIN_NOTICE, inner, Style::default().fg(theme.warning));
            }
            out.push(Line::default());
            text_rows(&mut out, "To avoid having to log in again each session:", inner, dim);
            text_rows(&mut out, &format!("  \u{2022} fix access to {store}, then run /login again"), inner, dim);
            text_rows(&mut out, "  \u{2022} or run claude setup-token and set CLAUDE_CODE_OAUTH_TOKEN", inner, dim);
            out.push(Line::default());
            if failure.session == SessionAuth::Fresh {
                out.push(press_enter("Press ", " to continue\u{2026}", accent));
            } else {
                out.push(press_enter("Press ", " to retry. ", accent));
            }
        }
        State::AccountOnHold(message) => {
            text_rows(&mut out, message, inner, Style::default().fg(theme.warning));
            out.push(Line::default());
            out.push(press_enter("Press ", " to go back to login options.", dim));
        }
        State::Error { message, verbatim, retry, .. } => {
            let text = if *verbatim { message.clone() } else { format!("OAuth error: {message}") };
            text_rows(&mut out, &text, inner, Style::default().fg(theme.error));
            if let Some((_, refusal)) = &dialog.key_mint_fallback {
                out.push(Line::default());
                text_rows(&mut out, &format!("{KEY_MINT_FALLBACK}: {refusal}"), inner, dim);
            }
            if retry.is_some() {
                out.push(Line::default());
                out.push(Line::default());
                out.push(press_enter("Press ", " to retry. ", accent));
            }
        }
    }
    if let Some((_, name)) = dialog.exit_pending {
        let verb = if dialog.fresh_picker() { "cancel" } else { "exit" };
        out.push(Line::default());
        out.push(hint(&format!("Press {name} again to {verb}"), theme));
    } else if !dialog.authed && !matches!(dialog.state, State::Gateway(_)) {
        out.push(Line::default());
        out.push(hint("esc to cancel", theme));
    }
    out
}

fn gateway_lines(out: &mut Vec<Line<'static>>, screen: &GatewayScreen, (width, inner): (usize, usize), theme: &Theme, fullscreen: bool) {
    use crate::gateway_signin::device::{self, Status};
    let dim = theme.dim_style();
    let bold = Style::default().add_modifier(Modifier::BOLD);
    let accent = Style::default().fg(theme.suggestion);
    let mut blocks: Vec<Vec<Line<'static>>> = Vec::new();
    let rows = |text: &str, style: Style| -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        text_rows(&mut lines, text, inner, style);
        lines
    };
    let status = |icon: &str, text: &str, style: Style| -> Vec<Line<'static>> {
        wrap(text, inner.saturating_sub(2).max(1))
            .into_iter()
            .enumerate()
            .map(|(index, row)| Line::from(vec![Span::raw("  "), Span::styled(if index == 0 { format!("{icon} ") } else { "  ".into() }, style), Span::styled(row, style)]))
            .collect()
    };
    let spinner = |message: &str| vec![Line::from(vec![Span::raw("  "), Span::styled(spinner_glyph(), Style::default().fg(theme.text)), Span::raw(format!(" {message}"))])];
    let answers = |confirm: &str| -> Vec<Line<'static>> {
        let cancel = if screen.locked { "No, go back" } else { "No, cancel login" };
        [confirm, cancel]
            .into_iter()
            .enumerate()
            .map(|(index, label)| {
                let focused = index == screen.sel;
                Line::from(vec![
                    Span::raw("  "),
                    if focused { Span::styled("\u{276f}", accent) } else { Span::raw(" ") },
                    Span::raw(" "),
                    Span::styled(label.to_string(), if focused { accent } else { Style::default() }),
                ])
            })
            .collect()
    };
    let esc_hint = (!screen.locked).then(|| vec![Line::from(vec![Span::raw("  "), Span::styled("esc to cancel", dim)])]);
    match screen.sign_in.status() {
        Status::UrlInput => match &screen.target.url {
            None => {
                blocks.push(rows("Cloud gateway", bold));
                blocks.push(status("\u{26a0}", device::NO_GATEWAY_URL, Style::default().fg(theme.warning)));
            }
            Some(url) => {
                blocks.push(rows("Cloud gateway", bold));
                blocks.push(rows(&screen.caption, Style::default()));
                blocks.push(vec![Line::from(vec![Span::raw("  "), Span::styled("Gateway:", bold), Span::raw("  "), Span::raw(url.clone())])]);
                let keys = if screen.locked { "enter to connect" } else { "enter to connect \u{b7} esc to go back" };
                blocks.push(vec![Line::from(vec![Span::raw("  "), Span::styled(keys, dim)])]);
            }
        },
        Status::Connecting => {
            blocks.push(spinner("Connecting to gateway\u{2026}"));
            blocks.extend(esc_hint);
        }
        Status::TrustPrompt { hostname, fingerprint, previously_pinned, route, .. } => {
            let warning = Style::default().fg(theme.warning).add_modifier(Modifier::BOLD);
            blocks.push(vec![Line::from(vec![
                Span::raw("  "),
                Span::styled("Trust gateway ", warning),
                Span::styled(hostname, accent.add_modifier(Modifier::BOLD)),
                Span::styled("?", warning),
            ])]);
            blocks.push(if previously_pinned.is_some() {
                status("\u{26a0}", device::CERTIFICATE_CHANGED, Style::default().fg(theme.warning))
            } else {
                rows(device::FIRST_TRUST, Style::default())
            });
            if let Some(route) = route.filter(|route| !route.is_empty()) {
                blocks.push(rows(&format!("Connecting {route}"), dim));
            }
            let shown: String = fingerprint.chars().take(16).collect();
            blocks.push(rows(&format!("{} {shown}\u{2026}", device::FINGERPRINT_LABEL), dim));
            blocks.push(answers(device::TRUST_LABEL));
        }
        Status::Polling { url, user_code, verification_uri, login_notice, .. } => {
            blocks.push(rows("Cloud gateway \u{b7} sign in", bold));
            blocks.push(rows(device::CONFIRM_CODE, Style::default()));
            blocks.push(vec![Line::from(vec![Span::raw("  "), Span::styled("Code:", bold), Span::raw("  "), Span::raw(crate::gateway_signin::strip_controls(&user_code))])]);
            match reqwest::Url::parse(&verification_uri) {
                Ok(parsed) => {
                    let mut lines = Vec::new();
                    sign_in_link(&mut lines, "  ", SIGN_IN_LEAD, parsed.as_str(), screen.copied, width, theme, fullscreen);
                    blocks.push(lines);
                }
                Err(_) => {
                    let mut lines = rows(device::BROWSER_FALLBACK, Style::default());
                    lines.extend(rows(&verification_uri, dim));
                    blocks.push(lines);
                }
            }
            if let Some(notice) = login_notice.filter(|notice| !notice.is_empty()) {
                let host = crate::gateway_signin::address::hostname(&url);
                let mut lines = rows(&format!("Notice from {host}:"), dim);
                for row in wrap(&notice, inner.saturating_sub(2).max(1)) {
                    lines.push(Line::from(vec![Span::raw("    "), Span::raw(row)]));
                }
                blocks.push(lines);
            }
            blocks.push(spinner("Waiting for sign-in to complete in your browser\u{2026}"));
            blocks.extend(esc_hint);
        }
        Status::ConfirmAccount { email, .. } => {
            let permission = accent.add_modifier(Modifier::BOLD);
            blocks.push(vec![Line::from(vec![Span::raw("  "), Span::styled("Signed in to Cloud gateway as ", permission), Span::styled(email, permission)])]);
            blocks.push(rows(device::ACCOUNT_WARNING, Style::default()));
            blocks.push(answers(device::CONTINUE_LABEL));
        }
        Status::Saving { email } | Status::Done { email } => {
            if let Some(email) = email.filter(|email| !email.is_empty()) {
                blocks.push(vec![Line::from(vec![Span::raw("  "), Span::styled("Signed in to Cloud gateway as ", bold), Span::styled(email, accent.add_modifier(Modifier::BOLD))])]);
            }
            blocks.push(spinner("Finishing sign-in\u{2026}"));
        }
        Status::Cancelled => {}
        Status::Error { message, detail } => {
            let mut lines = status("\u{2718}", &message, Style::default().fg(theme.error));
            if let Some(detail) = detail.filter(|detail| !detail.is_empty()) {
                for row in wrap(&detail, inner.saturating_sub(2).max(1)) {
                    lines.push(Line::from(vec![Span::raw("    "), Span::styled(row, dim)]));
                }
            }
            blocks.push(lines);
            blocks.extend(esc_hint);
        }
    }
    for (index, block) in blocks.into_iter().enumerate() {
        if index > 0 {
            out.push(Line::default());
        }
        out.extend(block);
    }
}

fn waiting_lines(out: &mut Vec<Line<'static>>, dialog: &Dialog, waiting: &Waiting, (width, inner): (usize, usize), theme: &Theme, fullscreen: bool, blurred: bool) {
    let dim = theme.dim_style();
    let mut blocks: Vec<Vec<Line<'static>>> = Vec::new();
    if let Some(message) = dialog.forced_message() {
        blocks.push(vec![Line::from(vec![Span::raw("  "), Span::styled(message, dim)])]);
    }
    let key_mint = dialog.key_mint_fallback.as_ref().map(|(cause, _)| {
        let mut lines = Vec::new();
        text_rows(&mut lines, &format!("{KEY_MINT_FALLBACK} ({cause}), so this sign-in will create an API key."), inner, dim);
        lines
    });
    if fullscreen {
        blocks.extend(key_mint.clone());
    }
    if waiting.reveal {
        if waiting.no_listener {
            let mut lines = Vec::new();
            text_rows(&mut lines, NO_LISTENER, inner, Style::default());
            blocks.push(lines);
        }
        let lead = if waiting.no_listener { SIGN_IN_LEAD_NO_LISTENER } else { SIGN_IN_LEAD };
        let problem = waiting.paste_problem.filter(|_| !waiting.typed.has_code());
        let mut lines = Vec::new();
        sign_in_link(&mut lines, "  ", lead, &waiting.url, waiting.copied, width, theme, fullscreen && problem.is_none());
        lines.push(Line::default());
        let label = if waiting.no_listener { PASTE_LABEL_NO_LISTENER } else { PASTE_LABEL };
        code_field(&mut lines, "  ", label, &waiting.typed, !blurred, problem, width, theme);
        blocks.push(lines);
    } else {
        blocks.push(vec![Line::from(vec![
            Span::raw("  "),
            Span::styled(super::mcp_panel::spinner_frame(), Style::default().fg(theme.text)),
            Span::raw(" Opening browser to sign in\u{2026}"),
        ])]);
    }
    if !fullscreen {
        blocks.extend(key_mint);
    }
    for (index, block) in blocks.into_iter().enumerate() {
        if index > 0 {
            out.push(Line::default());
        }
        out.extend(block);
    }
}

impl App {
    pub(super) fn login_reveals_end(&self) -> Option<bool> {
        let State::Waiting(waiting) = &self.login.dialog.as_ref()?.state else { return None };
        let problem = waiting.paste_problem.is_some() && !waiting.typed.has_code();
        if waiting.reveal && (waiting.typed.has_code() || problem) {
            waiting.revealed_end.set(true);
        }
        waiting.revealed_end.get().then_some(problem)
    }
}

pub(crate) fn copy_url(url: &str) -> Copied {
    use crate::terminal_io::clipboard::{self, CopyPath};
    let predicted = clipboard::predicted_path();
    if let Err(error) = clipboard::copy(url) {
        crate::skills::debug_log_line(&format!("clipboard: writing the copy sequence failed: {error}"));
    }
    let shown = if predicted == CopyPath::Osc52 && crate::terminal_io::prints_unknown_sequences() {
        if clipboard::predicted_path() == CopyPath::Native { CopyPath::Native } else { CopyPath::None }
    } else {
        predicted
    };
    match shown {
        CopyPath::Native => Copied::Native,
        CopyPath::TmuxBuffer => Copied::TmuxBuffer,
        CopyPath::Osc52 => Copied::Osc52,
        CopyPath::None => Copied::None,
    }
}

pub(crate) fn fullscreen_renderer() -> bool {
    super::fullscreen_renderer()
}

pub(crate) fn sign_in_lead(out: &mut Vec<Line<'static>>, indent: &'static str, lead: &str, copied: Option<Copied>, theme: &Theme) {
    let dim = theme.dim_style();
    let mut first = vec![Span::raw(indent), Span::raw(lead.to_string())];
    match copied {
        Some(Copied::Native) => first.push(Span::styled("(Copied!)", Style::default().fg(theme.success))),
        None => first.push(Span::styled("(c to copy)", dim)),
        Some(_) => {}
    }
    out.push(Line::from(first));
    match copied {
        Some(Copied::TmuxBuffer) => out.push(Line::from(vec![Span::raw(indent), Span::styled("(Copied to tmux buffer \u{b7} select the URL manually if paste fails)", dim)])),
        Some(Copied::Osc52) => out.push(Line::from(vec![Span::raw(indent), Span::styled("(Sent via OSC 52 \u{b7} select the URL manually if paste fails)", dim)])),
        Some(Copied::None) => out.push(Line::from(vec![Span::raw(indent), Span::styled("(Couldn't copy \u{b7} select the URL and copy it with your terminal)", dim)])),
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_in_link(out: &mut Vec<Line<'static>>, indent: &'static str, lead: &str, url: &str, copied: Option<(Copied, Instant)>, width: usize, theme: &Theme, fullscreen: bool) {
    let dim = theme.dim_style();
    sign_in_lead(out, indent, lead, copied.map(|(via, _)| via), theme);
    out.push(Line::default());
    let link = crate::ansi::register_link(url).map(crate::ansi::link_style).unwrap_or_default();
    let chars: Vec<char> = url.chars().collect();
    for chunk in chars.chunks(width.max(1)) {
        out.push(Line::from(Span::styled(chunk.iter().collect::<String>(), dim.patch(link))));
    }
    let mouse_off = crate::env_registry::env_tri("CLAUDE_CODE_DISABLE_MOUSE") == Some(true);
    if fullscreen && !mouse_off {
        out.push(Line::default());
        let hint = format!("Hold {} while selecting to use your terminal's native copy", native_copy_modifier());
        for row in wrap(&hint, width.saturating_sub(2 * indent.len())) {
            out.push(Line::from(vec![Span::raw(indent), Span::styled(row, dim)]));
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CodeField {
    text: Vec<char>,
    cursor: usize,
}

impl CodeField {
    pub(crate) fn text(&self) -> String {
        self.text.iter().collect()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
    }

    pub(crate) fn only_c(&self) -> bool {
        !self.text.is_empty() && self.text.iter().all(|ch| *ch == 'c')
    }

    pub(crate) fn has_code(&self) -> bool {
        !self.text.is_empty() && !self.only_c()
    }

    pub(crate) fn insert(&mut self, text: &str) {
        let chars: Vec<char> = text.chars().filter(|ch| !matches!(ch, '\r' | '\n')).collect();
        let count = chars.len();
        self.text.splice(self.cursor..self.cursor, chars);
        self.cursor += count;
    }

    pub(crate) fn key(&mut self, key: &KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char(ch) if !ctrl && !alt => self.insert(&ch.to_string()),
            KeyCode::Backspace | KeyCode::Char('h') if key.code == KeyCode::Backspace || ctrl => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.text.remove(self.cursor);
                }
            }
            KeyCode::Delete | KeyCode::Char('d') if key.code == KeyCode::Delete || ctrl => {
                if self.cursor < self.text.len() {
                    self.text.remove(self.cursor);
                }
            }
            KeyCode::Left | KeyCode::Char('b') if key.code == KeyCode::Left || ctrl => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('f') if key.code == KeyCode::Right || ctrl => self.cursor = (self.cursor + 1).min(self.text.len()),
            KeyCode::Home | KeyCode::Char('a') if key.code == KeyCode::Home || ctrl => self.cursor = 0,
            KeyCode::End | KeyCode::Char('e') if key.code == KeyCode::End || ctrl => self.cursor = self.text.len(),
            KeyCode::Char('u') if ctrl => {
                self.text.drain(..self.cursor);
                self.cursor = 0;
            }
            KeyCode::Char('k') if ctrl => self.text.truncate(self.cursor),
            _ => return false,
        }
        true
    }
}

fn first_sentence(text: &str) -> (&str, &str) {
    let at = text.char_indices().find(|&(at, ch)| ch == '\n' || matches!(ch, '.' | '!' | '?') && text[at + 1..].starts_with(' '));
    match at {
        None => (text, ""),
        Some((at, '\n')) => (&text[..at], &text[at + 1..]),
        Some((at, _)) => (&text[..at + 1], text[at + 1..].trim_start()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn code_field(out: &mut Vec<Line<'static>>, indent: &'static str, label: &str, field: &CodeField, caret: bool, problem: Option<&str>, width: usize, theme: &Theme) {
    out.push(Line::from(vec![Span::raw(indent), Span::raw(label.to_string())]));
    let columns = width.saturating_sub(indent.len() + 2).max(2);
    let reversed = Style::default().add_modifier(Modifier::REVERSED);
    let mut cells: Vec<(char, Style)> = (0..field.text.len()).map(|at| ('*', if caret && at == field.cursor { reversed } else { Style::default() })).collect();
    if caret && field.cursor == field.text.len() {
        cells.push((' ', reversed));
    }
    if cells.is_empty() {
        cells.push((' ', Style::default()));
    }
    for (index, row) in cells.chunks(columns).enumerate() {
        let mut spans = if index == 0 {
            vec![Span::raw(indent), Span::styled(">", theme.dim_style()), Span::raw(" ")]
        } else {
            vec![Span::raw(indent), Span::raw("  ")]
        };
        spans.extend(row.iter().map(|(ch, style)| Span::styled(ch.to_string(), *style)));
        out.push(Line::from(spans));
    }
    problem_rows(out, indent, problem, width, theme);
}

pub(crate) fn problem_rows(out: &mut Vec<Line<'static>>, indent: &'static str, problem: Option<&str>, width: usize, theme: &Theme) {
    let Some(problem) = problem.map(str::trim).filter(|problem| !problem.is_empty()) else { return };
    let (lead, rest) = first_sentence(problem);
    let cap = width.saturating_sub(indent.len() + 2).max(1);
    let error = Style::default().fg(theme.error);
    for (index, row) in wrap(lead, cap).into_iter().enumerate() {
        let icon = if index == 0 { Span::styled("\u{2718} ", error) } else { Span::raw("  ") };
        out.push(Line::from(vec![Span::raw(indent), icon, Span::styled(row, error)]));
    }
    for row in rest.lines().filter(|line| !line.is_empty()).flat_map(|line| wrap(line, cap)) {
        out.push(Line::from(vec![Span::raw(indent), Span::raw("  "), Span::styled(row, theme.dim_style())]));
    }
}

static RESTART_RESUMING: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static RESTART_NOTE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static ENDING_NOTE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static EXIT_STDERR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static RESTART_ENV: std::sync::Mutex<Vec<(&'static str, Option<String>)>> = std::sync::Mutex::new(Vec::new());
static RESTART_ADD_DIRS: std::sync::Mutex<Option<(&'static str, String)>> = std::sync::Mutex::new(None);

pub(crate) fn carry_relaunch_env(key: &'static str, value: String) {
    RESTART_ENV.lock().unwrap_or_else(|error| error.into_inner()).push((key, Some(value)));
}

pub(super) fn restart_on_session(app: &mut App, env: Vec<(&'static str, Option<String>)>) {
    carry_session(app);
    *RESTART_ENV.lock().unwrap_or_else(|error| error.into_inner()) = env;
    app.relaunch_requested = true;
    app.quit_from_prompt();
}

fn carry_session(app: &App) {
    let cwd = app.rt.cwd();
    let id = app.session_id.clone();
    let on_disk = crate::config::project_dir(&cwd).join(format!("{id}.jsonl")).exists();
    *RESTART_RESUMING.lock().unwrap_or_else(|error| error.into_inner()) = on_disk.then_some(id);
    let carried = crate::relaunch_session_add_dirs_env(&app.rt.policy.lock().unwrap_or_else(|error| error.into_inner()), &cwd);
    *RESTART_ADD_DIRS.lock().unwrap_or_else(|error| error.into_inner()) = carried;
}

pub(super) fn take_ending_note() -> Option<String> {
    ENDING_NOTE.lock().unwrap_or_else(|error| error.into_inner()).take()
}

pub(super) fn take_exit_stderr() -> Option<String> {
    EXIT_STDERR.lock().unwrap_or_else(|error| error.into_inner()).take()
}

fn code_mode_sign_in_restart(app: &mut App) -> bool {
    if !crate::code_mode::accepted() || crate::code_mode::signed_in_as_when_kept() {
        return false;
    }
    if let Some(why) = crate::code_mode::restart_blocker() {
        *ENDING_NOTE.lock().unwrap_or_else(|error| error.into_inner()) = Some(crate::code_mode::text::signed_in_ending(&why));
        app.quit_from_prompt();
        return true;
    }
    if let Some(refusal) = relaunch_refusal() {
        app.items.push(UiItem::Error(refusal));
        return false;
    }
    carry_session(app);
    *RESTART_NOTE.lock().unwrap_or_else(|error| error.into_inner()) = Some(crate::code_mode::text::signed_in_restarting());
    app.relaunch_requested = true;
    app.quit_from_prompt();
    true
}

#[cfg(unix)]
static CHILD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn forward_signal(signal: libc::c_int) {
    let pid = CHILD.load(std::sync::atomic::Ordering::SeqCst);
    if pid > 0 {
        unsafe {
            libc::kill(pid, signal);
        }
    }
}

const RESTART_FAILED_RESUMABLE: &str = "Claude Code couldn't restart. Your conversation is saved. Start Claude Code again and run /resume to pick it up.";
const RESTART_FAILED: &str = "Claude Code couldn't restart. Start Claude Code again.";

pub(super) fn relaunch_refusal() -> Option<String> {
    refusal_for(crate::bg_env::launcher_runnable(), crate::bg_env::process_wrapper())
}

fn refusal_for(runnable: bool, wrapper: Result<Vec<String>, String>) -> Option<String> {
    if runnable {
        return None;
    }
    Some(match wrapper {
        Err(error) => error,
        Ok(argv) => format!(
            "{}: launcher `{}` was deleted or is not executable \u{2014} restore it (or fix the setting), then retry; this session was left running",
            crate::bg_env::PROCESS_WRAPPER,
            argv.first().map(String::as_str).unwrap_or_default()
        ),
    })
}

pub(crate) fn relaunch() -> ! {
    let without = crate::onboarding::added_folders::take_start_without();
    if let Some(refusal) = relaunch_refusal() {
        eprintln!("\n{}", without.as_ref().map_or(refusal, |plan| plan.failed_line.clone()));
        std::process::exit(1);
    }
    let program = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("claude"));
    let argv = crate::bg_env::launch_command(&program);
    let mut command = crate::platform::command(&argv[0]);
    command.args(&argv[1..]);
    let resuming = RESTART_RESUMING.lock().unwrap_or_else(|error| error.into_inner()).take();
    let failed_line: String = match &without {
        Some(plan) => plan.failed_line.clone(),
        None if resuming.is_some() => RESTART_FAILED_RESUMABLE.into(),
        None => RESTART_FAILED.into(),
    };
    match (&without, resuming) {
        (Some(plan), _) => {
            command.args(&plan.args);
        }
        (None, Some(id)) => {
            // The conversation goes on under its own id: the arguments that
            // would pick another one give way to `--resume <id>`.
            let mut args = crate::argv::args_os().skip(1).peekable();
            while let Some(arg) = args.next() {
                match arg.to_str() {
                    Some("--resume" | "-r" | "--session-id") => {
                        if args.peek().is_some_and(|next| !next.to_string_lossy().starts_with('-')) { args.next(); }
                    }
                    Some("--continue" | "-c" | "--fork-session") => {}
                    Some(text) if text.starts_with("--resume=") || text.starts_with("--session-id=") => {}
                    _ => { command.arg(arg); }
                }
            }
            command.args(["--resume", &id]);
        }
        (None, None) => { command.args(crate::argv::args_os().skip(1)); }
    }
    if let Some(note) = RESTART_NOTE.lock().unwrap_or_else(|error| error.into_inner()).take() {
        println!("\n{note}");
    }
    if let Some(plan) = &without {
        print!("{}", plan.note);
        let _ = std::io::Write::flush(&mut std::io::stdout());
        command.env(crate::onboarding::added_folders::StartWithout::ENV, &plan.left_out);
    }
    for key in [
        "CLAUDE_CODE_RELAUNCH_TERMINAL_SIZE",
        "CLAUDE_CODE_RELAUNCH_PROACTIVITY_BASELINE",
        "CLAUDE_CODE_RELAUNCH_PROACTIVITY_DECIDED",
        "CLAUDE_CODE_RELAUNCH_PROACTIVITY_EVER_ON",
        "CLAUDE_CODE_RELAUNCH_PROACTIVITY_LEVEL",
    ] {
        command.env_remove(key);
    }
    command.env_remove(crate::sandbox::root_move_hold::ENV);
    if let Some((key, value)) = crate::sandbox::root_move_hold::relaunch_env() {
        command.env(key, value);
    }
    // The process that takes this one's place on the terminal reports its
    // own OSC 7577 command.
    if let Some((key, value)) = crate::terminal_io::program_resume::relaunch_env() {
        command.env(key, value);
    }
    if let Some((key, value)) = RESTART_ADD_DIRS.lock().unwrap_or_else(|error| error.into_inner()).take() {
        command.env(key, value);
    }
    for (key, value) in RESTART_ENV.lock().unwrap_or_else(|error| error.into_inner()).drain(..) {
        match value {
            Some(value) => command.env(key, value),
            None => command.env_remove(key),
        };
    }
    crate::oauth::relaunch_refresh_wait();
    if let Ok((columns, rows)) = crossterm::terminal::size() {
        if columns > 0 && rows > 0 {
            command.env("CLAUDE_CODE_RELAUNCH_TERMINAL_SIZE", format!("{columns}x{rows}"));
        }
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            crate::skills::debug_log_line(&format!("Failed to relaunch: {error}"));
            eprintln!("\n{failed_line}");
            std::process::exit(1);
        }
    };
    #[cfg(unix)]
    {
        CHILD.store(child.id() as i32, std::sync::atomic::Ordering::SeqCst);
        for fd in 0..32 {
            if fd == 1 || fd == 2 {
                continue;
            }
            unsafe {
                if libc::isatty(fd) == 1 {
                    libc::close(fd);
                }
            }
        }
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            unsafe {
                libc::signal(signal, forward_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
            }
        }
    }
    // Ctrl+C reaches every process on the console, the child too: the
    // waiting parent ignores it. Set after the spawn, so the child does not
    // inherit the ignore.
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(None, 1);
    }
    let code = match child.wait() {
        Ok(status) => {
            use crate::platform::ExitStatusExt;
            status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
        }
        Err(error) => {
            crate::skills::debug_log_line(&format!("Failed to relaunch: {error}"));
            eprintln!("\n{failed_line}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_background_sign_out_shows_the_unconfirmed_revoke_under_the_command() {
        let notice = crate::oauth::revoke_unconfirmed_message();
        assert_eq!(farewell(true, true, false), (Some(notice.clone()), Some(format!("{notice}\n"))));
        assert_eq!(farewell(true, false, false), (None, Some(format!("{notice}\n"))));
        assert_eq!(farewell(false, true, false), (Some(LOGGED_OUT.to_string()), None));
        assert_eq!(farewell(false, false, true), (Some(LOGGED_OUT.to_string()), Some(format!("\n{LOGGED_OUT}\n"))));
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn gateway_screen(url: Option<&str>, locked: bool) -> GatewayScreen {
        let mut screen = GatewayScreen::new(crate::gateway_signin::selection::Target {
            url: url.map(str::to_string),
            named_by: crate::gateway_signin::host::NamedBy::Administrator,
            internal_networks: Vec::new(),
        });
        screen.locked = locked;
        screen
    }

    fn plain(lines: &[Line]) -> Vec<String> {
        lines.iter().map(|line| line.spans.iter().map(|span| span.content.as_ref()).collect::<String>()).collect()
    }

    #[test]
    fn the_gateway_screen_names_its_gateway_and_keys() {
        let theme = Theme::for_name("dark");
        let mut out = Vec::new();
        gateway_lines(&mut out, &gateway_screen(Some("https://gw.example"), false), (100, 96), &theme, false);
        assert_eq!(
            plain(&out),
            vec![
                "  Cloud gateway",
                "",
                "  Your organization's gateway URL, set by managed settings.",
                "",
                "  Gateway:  https://gw.example",
                "",
                "  enter to connect \u{b7} esc to go back",
            ]
        );
        let mut out = Vec::new();
        gateway_lines(&mut out, &gateway_screen(Some("https://gw.example"), true), (100, 96), &theme, false);
        assert_eq!(plain(&out).last().map(String::as_str), Some("  enter to connect"));
        let mut out = Vec::new();
        gateway_lines(&mut out, &gateway_screen(None, true), (204, 200), &theme, false);
        assert_eq!(plain(&out), vec!["  Cloud gateway".to_string(), String::new(), format!("  \u{26a0} {}", crate::gateway_signin::device::NO_GATEWAY_URL)]);
    }

    #[test]
    fn the_sign_in_address_says_c_copies_it_and_how_the_copy_went() {
        let theme = Theme::for_name("dark");
        let lead = SIGN_IN_LEAD;
        let url = "https://gw.example/device?user_code=ABCD-EFGH";
        let shown = |copied: Option<Copied>, width: usize, fullscreen: bool| {
            let mut out = Vec::new();
            sign_in_link(&mut out, "  ", lead, url, copied.map(|via| (via, Instant::now())), width, &theme, fullscreen);
            plain(&out)
        };
        assert_eq!(shown(None, 100, false), vec![format!("  {lead}(c to copy)"), String::new(), url.to_string()]);
        assert_eq!(shown(Some(Copied::Native), 100, false)[0], format!("  {lead}(Copied!)"));
        assert_eq!(shown(Some(Copied::Osc52), 100, false)[..2], [format!("  {lead}"), "  (Sent via OSC 52 \u{b7} select the URL manually if paste fails)".to_string()]);
        assert_eq!(shown(Some(Copied::None), 100, false)[1], "  (Couldn't copy \u{b7} select the URL and copy it with your terminal)");
        assert_eq!(shown(Some(Copied::TmuxBuffer), 100, false)[..2], [format!("  {lead}"), "  (Copied to tmux buffer \u{b7} select the URL manually if paste fails)".to_string()]);
        assert_eq!(shown(None, 20, false)[2..], ["https://gw.example/d", "evice?user_code=ABCD", "-EFGH"]);
        if crate::env_registry::env_tri("CLAUDE_CODE_DISABLE_MOUSE") != Some(true) {
            let full = shown(None, 100, true);
            assert_eq!(full[3], "");
            let hint = &full[4..];
            assert!(hint.iter().all(|row| row.starts_with("  ") && !row.starts_with("   ")), "{full:?}");
            assert!(hint.iter().all(|row| row.chars().count() <= 98), "{full:?}");
            let joined = hint.iter().map(|row| row.trim_start()).collect::<Vec<_>>().join(" ");
            assert!(joined.starts_with("Hold ") && joined.ends_with(" while selecting to use your terminal's native copy"), "{full:?}");
        }
        let mut out = Vec::new();
        sign_in_link(&mut out, "  ", lead, url, None, 100, &theme, false);
        assert_eq!(out[0].spans[1].style, Style::default());
        assert_eq!(out[0].spans[2].style, theme.dim_style());
        assert!(out[2].spans[0].style.add_modifier.contains(theme.dim_style().add_modifier) && out[2].spans[0].style.fg == theme.dim_style().fg);
    }

    #[test]
    fn the_paste_field_masks_the_code_and_says_why_a_paste_was_refused() {
        let theme = Theme::for_name("dark");
        let mut field = CodeField::default();
        field.insert("ab\ncd");
        assert_eq!(field.text(), "abcd");
        assert!(field.key(&key(KeyCode::Left)));
        assert!(field.key(&key(KeyCode::Char('x'))));
        assert_eq!(field.text(), "abcxd");
        let mut out = Vec::new();
        code_field(&mut out, "  ", PASTE_LABEL, &field, true, None, 8, &theme);
        assert_eq!(plain(&out), ["  Paste code here if prompted", "  > ****", "    *"]);
        assert!(out[2].spans[2].style.add_modifier.contains(Modifier::REVERSED), "the caret sits on the last character");
        let problem = crate::oauth::parse_pasted_code("https://claude.ai/x").unwrap_err();
        let mut out = Vec::new();
        code_field(&mut out, "  ", PASTE_LABEL, &CodeField::default(), false, Some(problem), 200, &theme);
        assert_eq!(
            plain(&out),
            [
                "  Paste code here if prompted",
                "  >  ",
                "  \u{2718} That's a web address, not the code.",
                "    If it's a sign-in link, open it in your browser. If the last page shows a code, paste it here.",
            ]
        );
        assert_eq!(out[2].spans[2].style.fg, Some(theme.error));
        assert_eq!(first_sentence("one\ntwo"), ("one", "two"));
        let mut only_c = CodeField::default();
        only_c.insert("cc");
        assert!(only_c.only_c() && !only_c.has_code());
    }

    #[test]
    fn pasting_in_a_short_fullscreen_window_scrolls_the_field_into_view() {
        let cwd = crate::platform::canonicalize(&std::env::temp_dir()).unwrap().join(format!("login-reveal-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let (mut app, _events) = App::for_test(&cwd);
        app.fullscreen = true;
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let (codes, _codes) = mpsc::unbounded_channel();
        let (_done, outcome) = oneshot::channel();
        let mut dialog = Dialog::new(&cwd, None);
        dialog.state = State::Waiting(Waiting {
            url: "https://claude.com/cai/oauth/authorize?code=true".to_string(),
            started: Instant::now(),
            reveal: true,
            no_listener: false,
            typed: CodeField::default(),
            paste_problem: None,
            revealed_end: std::cell::Cell::new(false),
            copied: None,
            codes,
            outcome,
            task: runtime.spawn(async {}),
        });
        app.login.dialog = Some(dialog);
        fn screen(app: &mut App) -> Vec<String> {
            let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 10)).unwrap();
            terminal.draw(|f| app.draw(f)).unwrap();
            let buffer = terminal.backend().buffer().clone();
            (0..buffer.area.height)
                .map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol().to_string()).collect::<String>().trim_end().to_string())
                .collect()
        }
        fn waiting(app: &mut App) -> &mut Waiting {
            match &mut app.login.dialog.as_mut().unwrap().state {
                State::Waiting(waiting) => waiting,
                _ => unreachable!(),
            }
        }
        let shows = |rows: &[String], text: &str| rows.iter().any(|row| row.contains(text));
        let arrow = |rows: &[String], arrow: char| rows.iter().any(|row| row.ends_with(arrow));

        let rows = screen(&mut app);
        assert!(shows(&rows, "Login") && !shows(&rows, PASTE_LABEL), "{}", rows.join("\n"));
        assert!(arrow(&rows, '↓') && !arrow(&rows, '↑'), "{}", rows.join("\n"));

        waiting(&mut app).typed.insert("abc#def");
        let rows = screen(&mut app);
        assert!(!shows(&rows, "Login") && shows(&rows, "> *******") && shows(&rows, "esc to cancel"), "{}", rows.join("\n"));
        assert!(arrow(&rows, '↑') && !arrow(&rows, '↓'), "{}", rows.join("\n"));

        let problem = crate::oauth::parse_pasted_code("https://claude.ai/x").unwrap_err();
        waiting(&mut app).typed.clear();
        waiting(&mut app).paste_problem = Some(problem);
        let rows = screen(&mut app);
        assert!(!shows(&rows, "Login") && shows(&rows, "That's a web address, not the code."), "{}", rows.join("\n"));
        assert!(!arrow(&rows, '↑') && !arrow(&rows, '↓'), "{}", rows.join("\n"));

        waiting(&mut app).paste_problem = None;
        let rows = screen(&mut app);
        assert!(!shows(&rows, "Login") && shows(&rows, PASTE_LABEL), "{}", rows.join("\n"));
        assert!(arrow(&rows, '↑'), "{}", rows.join("\n"));
        std::mem::forget(app);
    }

    #[tokio::test]
    async fn esc_leaves_only_an_unlocked_gateway_screen() {
        let cwd = std::env::temp_dir();
        for locked in [true, false] {
            let mut dialog = Dialog::new(&cwd, None);
            dialog.state = State::Gateway(Box::new(gateway_screen(Some("https://gw.example"), locked)));
            assert_eq!(dialog.key(key(KeyCode::Esc), &cwd, "session").await, None);
            assert_eq!(matches!(dialog.state, State::Gateway(_)), locked);
            assert_eq!(matches!(dialog.state, State::Idle { .. }), !locked);
        }
    }

    #[test]
    fn the_method_list_follows_the_allowlist() {
        assert_eq!(method_rows(true, true), vec![MethodRow::ClaudeAi, MethodRow::Console, MethodRow::Platform]);
        assert_eq!(method_rows(true, false), vec![MethodRow::ClaudeAi, MethodRow::Console]);
        assert_eq!(method_rows(false, true), vec![MethodRow::Platform]);
        assert!(method_rows(false, false).is_empty());
    }

    #[test]
    fn arrows_wrap_and_tab_moves_down() {
        let mut sel = 0;
        assert_eq!(select_key(&mut sel, 3, key(KeyCode::Down)), None);
        assert_eq!(sel, 1);
        assert_eq!(select_key(&mut sel, 3, key(KeyCode::Tab)), None);
        assert_eq!(sel, 2);
        assert_eq!(select_key(&mut sel, 3, key(KeyCode::Down)), None);
        assert_eq!(sel, 0);
        assert_eq!(select_key(&mut sel, 3, key(KeyCode::Up)), None);
        assert_eq!(sel, 2);
    }

    #[test]
    fn digits_pick_a_row_and_enter_takes_the_cursor() {
        let mut sel = 0;
        assert_eq!(select_key(&mut sel, 3, key(KeyCode::Char('2'))), Some(1));
        assert_eq!(sel, 1);
        assert_eq!(select_key(&mut sel, 3, key(KeyCode::Enter)), Some(1));
        assert_eq!(select_key(&mut sel, 3, key(KeyCode::Char('4'))), None);
        assert_eq!(sel, 1);
        assert_eq!(select_key(&mut sel, 3, key(KeyCode::Char('0'))), None);
    }

    #[test]
    fn a_pasted_code_needs_both_halves() {
        assert_eq!(crate::onboarding::OauthFlow::pasted_code("code#state"), Some("code"));
        assert_eq!(crate::onboarding::OauthFlow::pasted_code("code#state#more"), Some("code"));
        assert_eq!(crate::onboarding::OauthFlow::pasted_code("code"), None);
        assert_eq!(crate::onboarding::OauthFlow::pasted_code("#state"), None);
        assert_eq!(crate::onboarding::OauthFlow::pasted_code("code#"), None);
    }

    #[test]
    fn the_wizard_rule_stops_two_columns_short() {
        assert_eq!(rule_rows(100), [96, 4]);
        assert_eq!(rule_rows(80), [76, 4]);
        assert_eq!(rule_rows(4), [1, 3]);
    }

    #[test]
    fn the_same_account_needs_the_same_organization() {
        let account = Some(("acc".to_string(), Some("org".to_string())));
        assert!(same_account(&account, &account));
        assert!(!same_account(&account, &Some(("acc".to_string(), Some("other".to_string())))));
        assert!(!same_account(&account, &Some(("other".to_string(), Some("org".to_string())))));
        assert!(!same_account(&None, &account));
    }

    #[test]
    fn a_restart_through_a_gone_launcher_is_refused_and_the_session_stays() {
        assert_eq!(refusal_for(true, Ok(vec!["/opt/launch".into()])), None);
        assert_eq!(
            refusal_for(false, Ok(vec!["/opt/launch".into(), "--wrap".into()])).as_deref(),
            Some("CLAUDE_CODE_PROCESS_WRAPPER: launcher `/opt/launch` was deleted or is not executable \u{2014} restore it (or fix the setting), then retry; this session was left running")
        );
        assert_eq!(refusal_for(false, Err("CLAUDE_CODE_PROCESS_WRAPPER: bad".into())).as_deref(), Some("CLAUDE_CODE_PROCESS_WRAPPER: bad"));
        assert_eq!(RESTART_FAILED_RESUMABLE, "Claude Code couldn't restart. Your conversation is saved. Start Claude Code again and run /resume to pick it up.");
    }
}
