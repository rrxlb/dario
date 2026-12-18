use std::collections::HashMap;
use std::future::Future;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::watch;

const WAIT_MS: u64 = 1500;
const SINGLE_SHOT_WAIT_MS: u64 = 10_000;

enum Fetch {
    Running(watch::Receiver<bool>),
    Over,
}

static FETCHES: LazyLock<Mutex<HashMap<String, Fetch>>> = LazyLock::new(Default::default);

fn fetches() -> MutexGuard<'static, HashMap<String, Fetch>> {
    FETCHES.lock().unwrap_or_else(|error| error.into_inner())
}

fn fetches_client_data() -> bool {
    !crate::config::bare_session() && crate::tips::provider() == "firstParty"
}

fn register(key: &str, done: &watch::Receiver<bool>) -> bool {
    let mut fetches = fetches();
    if matches!(fetches.get(key), Some(Fetch::Running(_))) {
        return false;
    }
    fetches.insert(key.to_string(), Fetch::Running(done.clone()));
    true
}

fn finish(key: &str, done: &watch::Receiver<bool>) {
    let mut fetches = fetches();
    if let Some(entry) = fetches.get_mut(key) {
        if matches!(entry, Fetch::Running(current) if current.same_channel(done)) {
            *entry = Fetch::Over;
        }
    }
}

fn give_up(done: &watch::Receiver<bool>) {
    for entry in fetches().values_mut() {
        if matches!(entry, Fetch::Running(current) if current.same_channel(done)) {
            *entry = Fetch::Over;
        }
    }
}

pub(crate) async fn track_session_fetch(fetch: impl Future<Output = bool>) -> bool {
    let key = crate::config::client_data_key(None);
    let (sent, done) = watch::channel(false);
    let held = register(&key, &done);
    let fetched = fetch.await;
    let _ = sent.send(true);
    if held {
        finish(&key, &done);
    }
    fetched
}

pub(crate) async fn wait_for_model(model: &str, single_shot: bool) {
    if !fetches_client_data() {
        return;
    }
    let key = crate::config::client_data_key(Some(model));
    let (held, fresh) = crate::config::client_data_slot_state(&key);
    let done = {
        let mut fetches = fetches();
        if !fetches.contains_key(&key) && !fresh {
            let (sent, done) = watch::channel(false);
            fetches.insert(key.clone(), Fetch::Running(done.clone()));
            let (key, model) = (key.clone(), model.to_string());
            tokio::spawn(async move {
                crate::config::fetch_client_data_entry(&model).await;
                let _ = sent.send(true);
                finish(&key, &done);
            });
        }
        match fetches.get(&key) {
            Some(Fetch::Running(done)) if !held => done.clone(),
            _ => return,
        }
    };
    let budget = Duration::from_millis(if single_shot { SINGLE_SHOT_WAIT_MS } else { WAIT_MS });
    let mut landed = done.clone();
    if tokio::time::timeout(budget, landed.wait_for(|finished| *finished)).await.is_err() {
        give_up(&done);
    }
}

pub(crate) async fn wait_with_session_fetch<T>(model: &str, single_shot: bool, fetch: impl Future<Output = T>) {
    let key = crate::config::client_data_key(Some(model));
    if !fetches_client_data() || crate::config::client_data_slot_state(&key).0 || matches!(fetches().get(&key), Some(Fetch::Over)) {
        return;
    }
    let budget = Duration::from_millis(if single_shot { SINGLE_SHOT_WAIT_MS } else { WAIT_MS });
    if tokio::time::timeout(budget, fetch).await.is_err() {
        fetches().insert(key, Fetch::Over);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn fake_bootstrap(delays: Vec<(&'static str, u64)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (seen, delays) = (seen.clone(), delays.clone());
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 8192];
                    let read = socket.read(&mut buffer).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buffer[..read]).to_string();
                    let target = head.split_whitespace().nth(1).unwrap_or_default().to_string();
                    let model = target.split("model=").nth(1).unwrap_or_default().split('&').next().unwrap_or_default().to_string();
                    seen.lock().unwrap().push(model.clone());
                    let delay = delays.iter().find(|(name, _)| *name == model).map_or(0, |(_, ms)| *ms);
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    let body = serde_json::json!({ "client_data": { "default_effort": "low", "asked_for": model } }).to_string();
                    let reply = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (base, asked)
    }

    #[test]
    fn the_first_subagent_on_a_model_waits_for_that_models_client_data() {
        if std::env::var_os("MODEL_CLIENT_DATA_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("model-client-data-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(dir.join("config")).unwrap();
            let status = crate::api::isolated_network_test()
                .args(["--exact", "model_client_data::tests::the_first_subagent_on_a_model_waits_for_that_models_client_data"])
                .env("PATH", &dir)
                .env("HOME", &dir)
                .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .env("ANTHROPIC_API_KEY", "sk-ant-api03-fake-for-test")
                .env("MODEL_CLIENT_DATA_CHILD", "1")
                .current_dir(&dir)
                .status()
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(status.success());
            return;
        }
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let (base, asked) = fake_bootstrap(vec![("claude-sonnet-4-5", 3000), ("claude-opus-4-6", 2500)]).await;
            *crate::config::BOOTSTRAP_BASE_FOR_TEST.lock().unwrap() = Some(base);
            let count = || asked.lock().unwrap().len();

            assert_eq!(crate::config::client_data_for(Some("claude-haiku-4-5")), None);
            wait_for_model("claude-haiku-4-5", false).await;
            let data = crate::config::client_data_for(Some("claude-haiku-4-5")).expect("the model's slot is saved before it starts");
            assert_eq!(data["asked_for"], "claude-haiku-4-5");
            assert_eq!(crate::config::client_data_for(None), None, "the session's model reads its own slot, not the subagent's");
            wait_for_model("claude-haiku-4-5", false).await;
            assert_eq!(count(), 1, "a slot under a day old is not asked for again");

            let started = Instant::now();
            wait_for_model("claude-sonnet-4-5", false).await;
            let waited = started.elapsed();
            assert!(waited >= Duration::from_millis(1400) && waited < Duration::from_millis(2900), "waited {waited:?}");
            assert_eq!(crate::config::client_data_for(Some("claude-sonnet-4-5")), None);
            let started = Instant::now();
            wait_for_model("claude-sonnet-4-5", false).await;
            assert!(started.elapsed() < Duration::from_millis(500), "a wait that ran out is not repeated");
            tokio::time::sleep(Duration::from_millis(2000)).await;
            assert_eq!(crate::config::client_data_for(Some("claude-sonnet-4-5")).unwrap()["asked_for"], "claude-sonnet-4-5");
            assert_eq!(count(), 2);

            let started = Instant::now();
            wait_for_model("claude-opus-4-6", true).await;
            assert!(started.elapsed() >= Duration::from_millis(2400), "a single-shot run waits past 1.5 seconds");
            assert_eq!(crate::config::client_data_for(Some("claude-opus-4-6")).unwrap()["asked_for"], "claude-opus-4-6");
            let (held, fresh) = crate::config::client_data_slot_state(&crate::config::client_data_key(Some("claude-opus-4-6")));
            assert!(held && fresh);
        });
    }

    #[test]
    fn a_print_prompt_waits_for_the_session_fetch_only_where_wte_would() {
        if std::env::var_os("MODEL_CLIENT_DATA_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("model-client-data-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(dir.join("config")).unwrap();
            let status = crate::api::isolated_network_test()
                .args(["--exact", "model_client_data::tests::a_print_prompt_waits_for_the_session_fetch_only_where_wte_would"])
                .env("PATH", &dir)
                .env("HOME", &dir)
                .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .env("ANTHROPIC_API_KEY", "sk-ant-api03-fake-for-test")
                .env("MODEL_CLIENT_DATA_CHILD", "1")
                .current_dir(&dir)
                .status()
                .unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(status.success());
            return;
        }
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let (base, asked) = fake_bootstrap(Vec::new()).await;
            *crate::config::BOOTSTRAP_BASE_FOR_TEST.lock().unwrap() = Some(base);

            let landed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let started = Instant::now();
            wait_with_session_fetch("claude-haiku-4-5", true, {
                let landed = landed.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    landed.store(true, Ordering::SeqCst);
                }
            })
            .await;
            assert!(landed.load(Ordering::SeqCst) && started.elapsed() >= Duration::from_millis(300), "the prompt waits for the flags to land");

            let started = Instant::now();
            wait_with_session_fetch("claude-sonnet-4-5", false, tokio::time::sleep(Duration::from_millis(3000))).await;
            let waited = started.elapsed();
            assert!(waited >= Duration::from_millis(1400) && waited < Duration::from_millis(2900), "waited {waited:?}");
            let started = Instant::now();
            wait_for_model("claude-sonnet-4-5", false).await;
            assert!(started.elapsed() < Duration::from_millis(500), "the turn's own wait does not start again");
            assert!(asked.lock().unwrap().is_empty(), "the wait asks for nothing of its own");

            wait_for_model("claude-opus-4-6", false).await;
            assert!(crate::config::client_data_slot_state(&crate::config::client_data_key(Some("claude-opus-4-6"))).0);
            let started = Instant::now();
            wait_with_session_fetch("claude-opus-4-6", true, tokio::time::sleep(Duration::from_millis(3000))).await;
            assert!(started.elapsed() < Duration::from_millis(500), "a saved slot starts at once");
        });
    }
}
