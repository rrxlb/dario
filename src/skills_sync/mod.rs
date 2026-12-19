pub(crate) mod activity;
mod api;
mod gates;
mod land;
mod names;
mod plan;
mod round;
mod schedule;
mod store;
#[cfg(test)]
mod tests;

use crate::util::string_enum;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;

pub(crate) use api::Credentials;
pub(crate) use gates::{account_sync, interactive_gate, print_gate, sync_vetoed};

string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Trigger {
        Startup = "startup",
        Resync = "resync",
        WakeSettle = "wake_settle",
        Reload = "reload",
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RoundRequest {
    pub trigger: Trigger,
    pub tick_late_ms: Option<i64>,
    pub woken: bool,
}

impl RoundRequest {
    pub(crate) fn new(trigger: Trigger) -> RoundRequest {
        RoundRequest { trigger, tick_late_ms: None, woken: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bucket {
    pub name: String,
    pub shared: bool,
}

pub(crate) trait Probe: Send + Sync {
    fn gate_open(&self) -> bool;
    fn policy_pending(&self) -> bool;
    fn bucket(&self) -> Option<Bucket>;
    fn credentials(&self) -> Option<Credentials>;
    fn traffic_held(&self) -> Option<&'static str>;
    fn flag(&self, name: &str) -> Option<Value>;
    fn idle_for(&self, ms: i64) -> bool;
    fn background_work(&self) -> bool;
    fn activity(&self) -> (Instant, u64);
}

pub(crate) struct Ctx {
    pub config_home: PathBuf,
    pub client: api::Client,
    pub env_sync: bool,
    pub reuse_within_ms: Option<i64>,
    pub headless: bool,
    pub remote_interactive: bool,
    pub probe: Arc<dyn Probe>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Placeholder {
    pub name: String,
    pub description: String,
    pub user_invocable: bool,
    pub disable_model_invocation: bool,
    pub dir: PathBuf,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct Report {
    pub outcome: &'static str,
    pub reused: bool,
    pub no_changes: bool,
    pub downloaded: usize,
    pub removed: usize,
    pub failed: usize,
    pub held_back: usize,
    pub deferred: usize,
    pub total: usize,
}

#[derive(Default)]
pub(crate) struct State {
    syncing: bool,
    first_sync_started: bool,
    first_round_settled: bool,
    first_listed: bool,
    last_round_no_changes: Option<bool>,
    consecutive_failed_rounds: u32,
    failed_landings: HashMap<String, plan::FailedLanding>,
    bucket_generation: Option<String>,
    placeholders: HashMap<String, Placeholder>,
    pending_downloads: HashMap<String, Option<Result<(), String>>>,
    resync: Option<schedule::Armed>,
    timer_ids: u64,
    timer_thread: bool,
    awaiting_activity: Option<(Instant, u64)>,
    activity_after_round: bool,
    stopped: bool,
    last_report: Option<Report>,
}

pub(crate) struct Engine {
    ctx: Ctx,
    state: Mutex<State>,
    changed: Condvar,
}

impl Engine {
    pub(crate) fn new(ctx: Ctx) -> Arc<Engine> {
        Arc::new(Engine { ctx, state: Mutex::new(State::default()), changed: Condvar::new() })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn wait<'a>(&self, guard: MutexGuard<'a, State>, timeout: Option<Duration>) -> MutexGuard<'a, State> {
        match timeout {
            Some(timeout) => self.changed.wait_timeout(guard, timeout).map(|(guard, _)| guard).unwrap_or_else(|error| error.into_inner().0),
            None => self.changed.wait(guard).unwrap_or_else(|error| error.into_inner()),
        }
    }

    pub(crate) fn run(self: &Arc<Self>, request: RoundRequest) {
        let mut state = self.lock();
        if state.syncing {
            while state.syncing {
                state = self.wait(state, None);
            }
            return;
        }
        state.syncing = true;
        drop(state);
        let report = round::run(self, request);
        let mut state = self.lock();
        state.syncing = false;
        state.last_report = Some(report);
        if std::mem::take(&mut state.activity_after_round) {
            self.on_activity(&mut state);
        }
        self.changed.notify_all();
    }

    fn first_round(self: &Arc<Self>) {
        self.run(RoundRequest::new(Trigger::Startup));
        self.lock().first_round_settled = true;
        self.changed.notify_all();
    }

    fn start_first_round(self: &Arc<Self>) {
        let mut state = self.lock();
        if std::mem::replace(&mut state.first_sync_started, true) {
            return;
        }
        drop(state);
        let engine = Arc::clone(self);
        std::thread::Builder::new().name("skills-sync".into()).spawn(move || engine.first_round()).ok();
    }

    pub(crate) fn start(self: &Arc<Self>) {
        self.start_first_round();
        self.arm_first();
    }

    pub(crate) fn start_print(self: &Arc<Self>) {
        self.start_first_round();
    }

    fn resolve_first_list(&self) {
        let mut state = self.lock();
        if !state.first_listed {
            state.first_listed = true;
            self.changed.notify_all();
        }
    }

    pub(crate) fn wait_first_list(&self, started: Instant, timeout: Duration) -> bool {
        let deadline = started + timeout;
        let mut state = self.lock();
        while !state.first_listed {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            state = self.wait(state, Some(deadline - now));
        }
        true
    }

    pub(crate) fn reload(self: &Arc<Self>, keep_landing_waits: bool) {
        {
            let mut state = self.lock();
            while state.syncing {
                state = self.wait(state, None);
            }
            if !keep_landing_waits {
                state.failed_landings.clear();
            }
        }
        self.run(RoundRequest::new(Trigger::Reload));
    }

    fn reload_commands(&self) {
        crate::listing_watch::invalidate();
    }

    pub(crate) fn placeholders(&self) -> Vec<Placeholder> {
        let mut out: Vec<Placeholder> = self.lock().placeholders.values().cloned().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub(crate) fn await_download(&self, folder: &str, timeout: Duration) -> Result<(), String> {
        let key = names::fold(folder);
        let deadline = Instant::now() + timeout;
        let mut state = self.lock();
        loop {
            match state.pending_downloads.get(&key) {
                None => return Ok(()),
                Some(Some(answer)) => return answer.clone(),
                Some(None) => {}
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("timed out".into());
            }
            state = self.wait(state, Some(deadline - now));
        }
    }

    fn begin_download(&self, state: &mut State, folder: &str) {
        state.pending_downloads.insert(names::fold(folder), None);
    }

    fn settle_download(&self, folder: &str, answer: Result<(), String>) {
        let mut state = self.lock();
        let key = names::fold(folder);
        if let Some(slot) = state.pending_downloads.get_mut(&key) {
            if slot.is_none() {
                *slot = Some(answer);
            }
        }
        self.changed.notify_all();
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn last_report(&self) -> Option<Report> {
        self.lock().last_report.clone()
    }

    #[cfg(test)]
    fn stop(&self) {
        self.lock().stopped = true;
        self.changed.notify_all();
    }
}

static ENGINE: OnceLock<Arc<Engine>> = OnceLock::new();

const ENTRYPOINTS: [&str; 29] = [
    "cli", "mcp", "sdk-cli", "sdk-ts", "sdk-py", "bench", "claude-vscode", "claude-code-github-action", "local-agent", "local_agent",
    "claude-desktop", "remote", "remote_baku", "remote_cowork", "remote_trigger", "remote_cowork_trigger", "remote_aibo",
    "remote_aibo_trigger", "remote_desktop", "remote_mobile", "remote_projects", "claude_in_slack", "claude-in-slack", "claude-in-teams",
    "claude-desktop-3p", "claude-security", "ssh-remote", "claude-coworker", "claude-coworker-terminal",
];

const REMOTE_ENTRYPOINTS: [&str; 13] = [
    "remote", "remote_baku", "remote_cowork", "remote_trigger", "remote_cowork_trigger", "remote_aibo", "remote_aibo_trigger", "remote_desktop",
    "remote_mobile", "remote_projects", "claude_in_slack", "claude-in-slack", "claude-in-teams",
];

const INTERACTIVE_ENTRYPOINTS: [&str; 17] = [
    "claude-vscode", "claude-desktop", "claude-desktop-3p", "local-agent", "local_agent", "remote", "remote_aibo", "remote_desktop", "remote_mobile",
    "remote_projects", "remote_cowork", "ssh-remote", "claude-in-slack", "claude_in_slack", "claude-in-teams", "claude-coworker", "claude-coworker-terminal",
];

fn entrypoint() -> String {
    crate::env_registry::env_str("CLAUDE_CODE_ENTRYPOINT")
        .filter(|entrypoint| ENTRYPOINTS.contains(&entrypoint.as_str()))
        .unwrap_or_else(|| crate::transcript::entrypoint().to_string())
}

fn session_ctx(interactive: bool) -> Ctx {
    let entrypoint = entrypoint();
    let child = crate::env_registry::env_bool("CLAUDE_CODE_CHILD_SESSION");
    let ide_hosted = entrypoint == "claude-vscode" && !child && !crate::env_registry::env_bool("CLAUDECODE");
    let background = matches!(crate::env_registry::env_str("CLAUDE_CODE_SESSION_KIND").as_deref(), Some("bg" | "daemon" | "daemon-worker"));
    let client_interactive = !background && (interactive || !child && INTERACTIVE_ENTRYPOINTS.contains(&entrypoint.as_str()));
    Ctx {
        config_home: crate::config::config_dir(),
        client: api::Client {
            base_url: crate::oauth::endpoints().map(|endpoints| endpoints.base_api_url).unwrap_or_else(|_| "https://api.anthropic.com".into()),
            interactive,
            entrypoint: Some(entrypoint.clone()),
        },
        env_sync: crate::env_registry::env_bool("CLAUDE_CODE_SYNC_SKILLS"),
        reuse_within_ms: crate::env_registry::env_int("CLAUDE_CODE_SYNC_REUSE_WITHIN_MS").filter(|ms| *ms > 0),
        headless: !interactive && !ide_hosted,
        remote_interactive: REMOTE_ENTRYPOINTS.contains(&entrypoint.as_str()) && client_interactive,
        probe: Arc::new(gates::SessionProbe),
    }
}

fn engine(interactive: bool) -> &'static Arc<Engine> {
    ENGINE.get_or_init(|| Engine::new(session_ctx(interactive)))
}

pub(crate) fn start_interactive() {
    if !crate::privacy::plugin_sync() { return; }
    let account = account_sync();
    if account || interactive_gate() {
        engine(true).start();
    } else if sync_vetoed() {
        crate::listing_watch::invalidate();
        std::thread::Builder::new()
            .name("skills-sync-prune".into())
            .spawn(|| {
                if round::prune_for_closed_gate(&crate::config::config_dir()) {
                    crate::listing_watch::invalidate();
                }
            })
            .ok();
    }
}

pub(crate) fn start_print() -> Option<Instant> {
    if !crate::privacy::plugin_sync() { return None; }
    if !print_gate() {
        return None;
    }
    let started = Instant::now();
    engine(false).start_print();
    Some(started)
}

fn wait_timeout() -> Duration {
    Duration::from_millis(crate::env_registry::env_int("CLAUDE_CODE_SYNC_SKILLS_WAIT_TIMEOUT_MS").filter(|ms| *ms > 0).unwrap_or(5000) as u64)
}

pub(crate) fn install_timeout() -> Duration {
    Duration::from_millis(crate::env_registry::env_int("CLAUDE_CODE_SYNC_SKILLS_INSTALL_TIMEOUT_MS").filter(|ms| *ms > 0).unwrap_or(30_000) as u64)
}

pub(crate) async fn print_join(started: Instant) -> bool {
    let Some(engine) = ENGINE.get().cloned() else { return false };
    let timeout = wait_timeout();
    let listed = tokio::task::spawn_blocking(move || engine.wait_first_list(started, timeout)).await.unwrap_or(false);
    crate::listing_watch::invalidate();
    listed
}

pub(crate) async fn reload() -> Option<bool> {
    let engine = ENGINE.get().cloned()?;
    let waiting = Arc::clone(&engine);
    let ran = tokio::time::timeout(install_timeout(), tokio::task::spawn_blocking(move || waiting.reload(false))).await;
    crate::listing_watch::invalidate();
    ran.ok().and_then(|_| engine.lock().last_round_no_changes)
}

pub(crate) fn placeholders() -> Vec<Placeholder> {
    ENGINE.get().map(|engine| engine.placeholders()).unwrap_or_default()
}

pub(crate) fn await_download(folder: &str) -> Result<(), String> {
    match ENGINE.get() {
        Some(engine) => engine.await_download(folder, Duration::from_millis(api::DOWNLOAD_TIMEOUT_MS + 60_000)),
        None => Ok(()),
    }
}

pub(crate) fn synced_root() -> PathBuf {
    store::synced_root(&crate::config::config_dir())
}

pub(crate) fn current_bucket_root() -> Option<PathBuf> {
    gates::current_bucket().map(|bucket| synced_root().join(bucket.name))
}
