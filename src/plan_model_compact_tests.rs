use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::agent::RunOptions;
use crate::api::{ContentBlock, Message};
use crate::permissions::Mode;
use crate::tools::Runtime;

const COMPACTION_MARKER: &str = "Respond with TEXT ONLY. Do NOT call any tools.";

fn is_compaction(body: &Value) -> bool {
    body.to_string().contains(COMPACTION_MARKER)
}

fn sse(model: &str, text: &str, message_id: &str) -> String {
    let events = [
        json!({"type": "message_start", "message": {"id": message_id, "type": "message", "role": "assistant", "model": model, "content": [], "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 3, "output_tokens": 1}}}),
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}),
        json!({"type": "content_block_stop", "index": 0}),
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": null}, "usage": {"output_tokens": 5}}),
        json!({"type": "message_stop"}),
    ];
    events.iter().map(|event| format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap())).collect()
}

async fn messages_api() -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        let mut served = 0u32;
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 8192];
            let header_end = loop {
                if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    break Some(at + 4);
                }
                match socket.read(&mut buffer).await {
                    Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                    _ => break None,
                }
            };
            let Some(header_end) = header_end else { continue };
            let headers = String::from_utf8_lossy(&bytes[..header_end]).to_string();
            let length = headers
                .lines()
                .find_map(|line| line.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, value)| value.trim().parse::<usize>().ok()))
                .unwrap_or(0);
            while bytes.len() < header_end + length {
                match socket.read(&mut buffer).await {
                    Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                    _ => break,
                }
            }
            let body: Value = serde_json::from_slice(&bytes[header_end..]).unwrap_or(Value::Null);
            let response = if headers.starts_with("POST /v1/messages?") || headers.starts_with("POST /v1/messages ") {
                served += 1;
                log.lock().unwrap().push(body.clone());
                let text = if is_compaction(&body) {
                    "<analysis>planning so far</analysis>\n<summary>The user is planning the parser rewrite.</summary>"
                } else {
                    "done"
                };
                let stream = sse(body["model"].as_str().unwrap_or_default(), text, &format!("msg_{served}"));
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nrequest-id: req_{served}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{stream}", stream.len())
            } else if headers.starts_with("POST /v1/messages/count_tokens") {
                let answer = json!({"input_tokens": 10}).to_string();
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len())
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
            };
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    (url, seen)
}

fn options(model: &str) -> RunOptions {
    RunOptions {
        model: model.into(),
        max_tokens: 8192,
        temperature_override: None,
        system: Vec::new(),
        tools: Vec::new(),
        max_turns: 5,
        interactive: false,
        depth: 0,
        subagent_parent: None,
        thinking_updates: false,
        prompt: None,
        start_gate: None,
        title_gate: None,
        task: None,
        env_delta: None,
        prompt_hooks: Vec::new(),
        answers_peer: false,
        resume_context: None,
        current_turn_user_index: None,
        failed_announcements: Default::default(),
        command_query: false,
        fallback_models: Vec::new(),
        task_budget: None,
    }
}

fn conversation() -> Vec<Message> {
    vec![
        Message::user("Let's plan the parser rewrite."),
        Message::assistant_blocks(vec![ContentBlock::text("Noted: the tokenizer first.")]),
        Message::user("Then the grammar."),
        Message::assistant_blocks(vec![ContentBlock::text("Noted: the grammar second.")]),
        Message::user("Write the plan down."),
    ]
}

async fn compacting_turn(url: &str, seen: &Mutex<Vec<Value>>, dir: &std::path::Path, mode: Mode, base: &str) -> (String, String) {
    let mut rt = Runtime::for_test(dir);
    rt.api = crate::api::ApiClient::feedback_test_client(url.to_string());
    let session_id = uuid::Uuid::new_v4().to_string();
    rt.api.replace_session_id(&session_id).unwrap();
    rt.policy.lock().unwrap().mode = mode;
    let mut session = crate::session::Session::create(dir, base, Some(&session_id), None).unwrap();
    session.write_record(json!({
        "type": "assistant",
        "uuid": uuid::Uuid::new_v4().to_string(),
        "message": {"id": "msg_prior", "role": "assistant", "model": base, "content": [{"type": "text", "text": "Noted: the grammar second."}], "usage": {"input_tokens": 50_000, "output_tokens": 10}},
    }));
    *rt.session.lock().unwrap() = Some(session);
    let rt = Arc::new(rt);
    let before = seen.lock().unwrap().len();
    let (tx, _events) = tokio::sync::mpsc::unbounded_channel();
    let scope = rt.api.request_scope().unwrap();
    crate::agent::run(rt, options(base), conversation(), tx, scope).await.expect("the turn ran");
    let bodies: Vec<Value> = seen.lock().unwrap()[before..].to_vec();
    let compaction = bodies.iter().find(|body| is_compaction(body)).unwrap_or_else(|| panic!("the loop compacted: {bodies:#?}"));
    let turn = bodies.iter().rfind(|body| !is_compaction(body)).expect("the turn's own request");
    (compaction["model"].as_str().unwrap().to_string(), turn["model"].as_str().unwrap().to_string())
}

#[test]
fn an_automatic_compaction_in_plan_mode_asks_the_plan_mode_model() {
    if std::env::var_os("PLAN_COMPACT_CHILD").is_none() {
        let dir = std::env::temp_dir().join(format!("plan-compact-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("config")).unwrap();
        let status = crate::api::isolated_network_test()
            .args(["--exact", "plan_model::compact_tests::an_automatic_compaction_in_plan_mode_asks_the_plan_mode_model"])
            .env("PATH", &dir)
            .env("HOME", &dir)
            .env("CLAUDE_CONFIG_DIR", dir.join("config"))
            .env("CLAUDE_AUTOCOMPACT_PCT_OVERRIDE", "1")
            .env("PLAN_COMPACT_CHILD", "1")
            .current_dir(&dir)
            .status()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success());
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (url, seen) = messages_api().await;
        let dir = std::env::current_dir().unwrap();
        let base = crate::agent::resolve_model_alias("sonnet");
        super::set_setting(Some("opusplan"));
        let wire = |model: &str| model.trim_end_matches("[1m]").to_string();
        let planned = wire(&super::resolve(Mode::Plan, &base, false));
        assert!(planned.starts_with("claude-opus") && planned != wire(&base), "{planned}");

        let (compaction, turn) = compacting_turn(&url, &seen, &dir, Mode::Plan, &base).await;
        assert_eq!(compaction, planned, "plan mode compacts with the model answering in plan mode");
        assert_eq!(turn, planned);

        let (compaction, turn) = compacting_turn(&url, &seen, &dir, Mode::Default, &base).await;
        assert_eq!(compaction, wire(&base));
        assert_eq!(turn, wire(&base));
        super::set_setting(None);
    });
}
