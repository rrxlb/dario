use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const MODEL: &str = "claude-haiku-5-5";

async fn fake_api(delay: Duration) -> (String, Arc<Mutex<Vec<&'static str>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let log: Arc<Mutex<Vec<&'static str>>> = Arc::default();
    let seen = log.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let mut buffer = [0u8; 8192];
                let header_end = loop {
                    if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                        break at + 4;
                    }
                    match socket.read(&mut buffer).await {
                        Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                        _ => return,
                    }
                };
                let head = String::from_utf8_lossy(&bytes[..header_end]).to_string();
                let length = head
                    .lines()
                    .find_map(|line| line.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, value)| value.trim().parse::<usize>().ok()))
                    .unwrap_or(0);
                while bytes.len() < header_end + length {
                    match socket.read(&mut buffer).await {
                        Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                        _ => break,
                    }
                }
                let reply = if head.starts_with("GET /api/claude_cli/bootstrap") {
                    tokio::time::sleep(delay).await;
                    seen.lock().unwrap().push("bootstrap");
                    let body = json!({"client_data": {"default_effort": "low"}}).to_string();
                    format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
                } else if head.starts_with("POST /v1/messages?") || head.starts_with("POST /v1/messages ") {
                    seen.lock().unwrap().push("messages");
                    let events = [
                        json!({"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": MODEL, "content": [], "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 3, "output_tokens": 1}}}),
                        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
                        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "done"}}),
                        json!({"type": "content_block_stop", "index": 0}),
                        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": null}, "usage": {"output_tokens": 1}}),
                        json!({"type": "message_stop"}),
                    ];
                    let stream: String = events.iter().map(|event| format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap())).collect();
                    format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nrequest-id: req_1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{stream}", stream.len())
                } else {
                    "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
                };
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (base, log)
}

fn options() -> agent::RunOptions {
    agent::RunOptions {
        model: MODEL.into(),
        max_tokens: 1024,
        temperature_override: None,
        system: Vec::new(),
        tools: Vec::new(),
        max_turns: 1,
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

#[test]
fn a_single_shot_turn_with_no_saved_client_data_waits_for_it_before_its_first_request() {
    if std::env::var_os("PRINT_CLIENT_DATA_CHILD").is_none() {
        let dir = std::env::temp_dir().join(format!("print-client-data-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("config")).unwrap();
        let status = crate::api::isolated_network_test()
            .args(["--exact", "output::client_data_wait_tests::a_single_shot_turn_with_no_saved_client_data_waits_for_it_before_its_first_request"])
            .env("PATH", &dir)
            .env("HOME", &dir)
            .env("CLAUDE_CONFIG_DIR", dir.join("config"))
            .env("ANTHROPIC_API_KEY", "sk-ant-api03-fake-for-test")
            .env("PRINT_CLIENT_DATA_CHILD", "1")
            .current_dir(&dir)
            .status()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success());
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (base, log) = fake_api(Duration::from_millis(1500)).await;
        *crate::config::BOOTSTRAP_BASE_FOR_TEST.lock().unwrap() = Some(base.clone());
        let cwd = std::env::current_dir().unwrap();
        let cfg = PrintConfig {
            format: OutputFormat::Json,
            include_partial: false,
            verbose: false,
            include_hook_events: false,
            max_budget_usd: None,
            max_turns: None,
            session_id: "s".into(),
            model: MODEL.into(),
            init_model: None,
            cwd: cwd.clone(),
            additional_dirs: Vec::new(),
            permission_mode: "default".into(),
            auth_source: "none".into(),
            mcp_servers: Vec::new(),
            print_init: false,
            bare: false,
            announced_tools: Vec::new(),
            hold_result: false,
            stream_input: false,
            origin: None,
            output_style: "default".into(),
            local: None,
            inventory: None,
            disable_slash_commands: false,
        };
        let mut rt = crate::tools::Runtime::for_test(&cwd);
        rt.api = crate::api::ApiClient::feedback_test_client(base);
        rt.api.replace_session_id(&uuid::Uuid::new_v4().to_string()).unwrap();
        rt.single_shot = true;
        *rt.model.lock().unwrap() = MODEL.into();
        let rt = Arc::new(rt);
        let prompt = || vec![Message::user("hi")];
        run(rt.clone(), options(), prompt(), cfg.clone()).await.expect("the turn ran");
        let first = log.lock().unwrap().clone();
        assert_eq!(first.first(), Some(&"bootstrap"), "{first:?}");
        assert!(first.contains(&"messages"), "{first:?}");
        let before = first.len();
        run(rt, options(), prompt(), cfg).await.expect("the second turn ran");
        let second = log.lock().unwrap().clone();
        assert!(second.len() > before && second[before..].iter().all(|entry| *entry == "messages"), "a saved slot is not waited for or asked again: {second:?}");
    });
}
