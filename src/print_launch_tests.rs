//! Whole `-p` launches, each run in a child test process against a local
//! Messages endpoint with a private home, config folder and working folder:
//! what text output prints, and what a resumed transcript sends.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use std::os::unix::fs::PermissionsExt;

use clap::Parser;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHILD: &str = "PRINT_LAUNCH_CHILD";
const BODIES: &str = "PRINT_LAUNCH_BODIES";
const MODEL: &str = "claude-haiku-5-5";

/// The parent's half: runs `name` again in a child process and returns its
/// stdout and the main-loop request bodies it recorded. `None` in the child.
fn run_in_child(name: &str) -> Option<(String, Vec<Value>)> {
    if std::env::var_os(CHILD).is_some() {
        return None;
    }
    let root = std::env::temp_dir().join(format!("print-launch-{}", uuid::Uuid::new_v4()));
    let (home, config, work) = (root.join("home"), root.join("config"), root.join("work"));
    for dir in [&home, &config, &work] {
        std::fs::create_dir_all(dir).unwrap();
    }
    // The keychain CLI answers nothing.
    let security = root.join("security");
    std::fs::write(&security, "#!/bin/sh\nexit 44\n").unwrap();
    std::fs::set_permissions(&security, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(config.join("settings.json"), r#"{"disableDeepLinkRegistration":"disable"}"#).unwrap();
    let bodies = root.join("bodies.json");
    let output = crate::api::isolated_network_test()
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .env(BODIES, &bodies)
        .env("HOME", &home)
        .env("TMPDIR", &root)
        .env("PATH", std::env::join_paths([root.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap())
        .env("CLAUDE_CONFIG_DIR", &config)
        .env("ANTHROPIC_API_KEY", "sk-ant-api03-print-launch-test-only")
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .env("DISABLE_AUTOUPDATER", "1")
        .stdin(std::process::Stdio::null())
        .current_dir(&work)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let recorded = std::fs::read_to_string(&bodies).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    Some((stdout, recorded))
}

/// One streamed reply: text, then a tool call when one is given.
fn reply(text: &str, call: Option<(&str, Value)>, index: usize) -> String {
    let mut events = vec![json!({"type": "message_start", "message": {"id": format!("msg_launch_{index}"), "type": "message", "role": "assistant", "model": MODEL, "content": [], "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 100, "output_tokens": 1}}})];
    events.push(json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}));
    events.push(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}));
    events.push(json!({"type": "content_block_stop", "index": 0}));
    let stop = match &call {
        Some((name, input)) => {
            events.push(json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": format!("toolu_launch_{index}"), "name": name, "input": {}}}));
            events.push(json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": input.to_string()}}));
            events.push(json!({"type": "content_block_stop", "index": 1}));
            "tool_use"
        }
        None => "end_turn",
    };
    events.push(json!({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": null}, "usage": {"output_tokens": 10}}));
    events.push(json!({"type": "message_stop"}));
    events.iter().map(|event| format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap())).collect()
}

/// A Messages endpoint answering the main loop's requests (those declaring
/// tools) in turn from `replies`, any other request with "ok".
async fn messages_endpoint(replies: Vec<(String, Option<(String, Value)>)>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = seen.clone();
    let replies = Arc::new(replies);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (log, replies) = (log.clone(), replies.clone());
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let mut buffer = [0u8; 65536];
                let header_end = loop {
                    if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                        break at + 4;
                    }
                    match socket.read(&mut buffer).await {
                        Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                        _ => return,
                    }
                };
                let head = String::from_utf8_lossy(&bytes[..header_end]).to_ascii_lowercase();
                let header = |name: &str| head.lines().find_map(|line| line.strip_prefix(name).map(|value| value.trim().to_string()));
                let length = header("content-length:").and_then(|value| value.parse::<usize>().ok()).unwrap_or(0);
                while bytes.len() < header_end + length {
                    match socket.read(&mut buffer).await {
                        Ok(count) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                        _ => break,
                    }
                }
                let mut body = bytes[header_end..].to_vec();
                if header("content-encoding:").as_deref() == Some("gzip") {
                    let mut plain = Vec::new();
                    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&body[..]), &mut plain).unwrap();
                    body = plain;
                }
                let response = if head.starts_with("post /v1/messages?") || head.starts_with("post /v1/messages ") {
                    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let main = body.get("tools").and_then(Value::as_array).is_some_and(|tools| !tools.is_empty());
                    let stream = if main {
                        let index = {
                            let mut log = log.lock().unwrap();
                            log.push(body);
                            log.len() - 1
                        };
                        match replies.get(index) {
                            Some((text, call)) => reply(text, call.as_ref().map(|(name, input)| (name.as_str(), input.clone())), index),
                            None => reply("done", None, index),
                        }
                    } else {
                        reply("ok", None, 900)
                    };
                    format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nrequest-id: req_launch\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{stream}", stream.len())
                } else {
                    "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
                };
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (base, seen)
}

/// The child's half: the launch `args` against `replies`; the main-loop
/// request bodies go to the parent through a file.
fn launch(args: &[&str], replies: Vec<(String, Option<(String, Value)>)>, before: impl FnOnce(&Path)) {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (base, seen) = messages_endpoint(replies).await;
        std::env::set_var("ANTHROPIC_BASE_URL", &base);
        let cwd = std::env::current_dir().unwrap();
        before(&cwd);
        let cli = crate::Cli::try_parse_from(std::iter::once("claude").chain(args.iter().copied())).unwrap();
        let code = crate::real_main(cli, None).await.expect("the launch ran");
        assert_eq!(code, 0);
        let bodies = seen.lock().unwrap().clone();
        std::fs::write(PathBuf::from(std::env::var_os(BODIES).unwrap()), serde_json::to_string(&bodies).unwrap()).unwrap();
    });
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
}

#[test]
fn a_text_run_prints_only_its_final_result_not_each_turns_text() {
    const NAME: &str = "print_launch_tests::a_text_run_prints_only_its_final_result_not_each_turns_text";
    if let Some((stdout, bodies)) = run_in_child(NAME) {
        // 2.1.346 `-p` text output: `done-2\n`, after two tool turns that
        // said "step 0" and "step 1".
        assert_eq!(bodies.len(), 3, "{stdout}");
        assert!(stdout.contains("done-2\n"), "{stdout}");
        assert!(!stdout.contains("step 0") && !stdout.contains("step 1"), "{stdout}");
        return;
    }
    let read = |cwd: &Path| json!({"file_path": cwd.join("notes.txt").to_string_lossy()});
    let cwd = std::env::current_dir().unwrap();
    std::fs::write(cwd.join("notes.txt"), "notes\n").unwrap();
    let replies = vec![
        ("step 0".to_string(), Some(("Read".to_string(), read(&cwd)))),
        ("step 1".to_string(), Some(("Read".to_string(), read(&cwd)))),
        ("done-2".to_string(), None),
    ];
    launch(&["-p", "go", "--model", "haiku", "--permission-mode", "bypassPermissions"], replies, |_| {});
}

#[test]
fn a_resumed_transcript_without_request_rows_sends_one_token_reminder() {
    const NAME: &str = "print_launch_tests::a_resumed_transcript_without_request_rows_sends_one_token_reminder";
    if let Some((stdout, bodies)) = run_in_child(NAME) {
        // 2.1.346 resuming this transcript: the transcript's reminder, then
        // the resumed turn's once, closing the system message after "hi".
        let messages = bodies.first().and_then(|body| body["messages"].as_array()).unwrap_or_else(|| panic!("{stdout}"));
        let wire = serde_json::to_string(messages).unwrap();
        assert_eq!(wire.matches("<total_tokens>").count(), 2, "{wire}");
        let last = messages.last().unwrap();
        assert_eq!(last["role"], "system", "{wire}");
        let text = last["content"][0]["text"].as_str().unwrap_or_default();
        assert!(text.ends_with("<total_tokens>15000000 tokens left</total_tokens>"), "{wire}");
        assert_eq!(text.matches("<total_tokens>").count(), 1, "{wire}");
        return;
    }
    let session = "4f1d3c2a-6b7e-4c8d-9a0b-1c2d3e4f5a6b";
    launch(
        &["--resume", session, "-p", "hi", "--model", "haiku", "--permission-mode", "bypassPermissions"],
        vec![("ok".to_string(), None)],
        |cwd| {
            // A transcript 2.1.346 wrote for `-p go`, its request rows left out.
            let folder = crate::config::project_dir(cwd);
            std::fs::create_dir_all(&folder).unwrap();
            let cwd = cwd.to_string_lossy();
            let row = |value: Value| value.to_string();
            let attachment = |uuid: &str, parent: &str, attachment: Value, rendered: &str| row(json!({
                "parentUuid": parent, "isSidechain": false, "attachment": attachment, "type": "attachment", "uuid": uuid,
                "timestamp": "2026-12-15T12:54:16.549Z", "rendered": [{"content": format!("<system-reminder>\n{rendered}\n</system-reminder>")}],
                "renderedRole": "system", "userType": "external", "entrypoint": "sdk-cli", "cwd": cwd, "sessionId": session,
                "version": "2.1.346", "gitBranch": "HEAD",
            }));
            let today = chrono::Local::now().format("%Y-%m-%d").to_string();
            let environment = format!("# Environment\nYou have been invoked in the following environment: \n - Primary working directory: {cwd}\n - Is a git repository: false");
            let rows = [
                row(json!({"parentUuid": null, "isSidechain": false, "type": "user", "message": {"role": "user", "content": "go"}, "uuid": "2634c22b-c82b-4eeb-a338-9939c5e25beb", "timestamp": "2026-12-15T12:54:16.549Z", "permissionMode": "bypassPermissions", "userType": "external", "entrypoint": "sdk-cli", "cwd": cwd, "sessionId": session, "version": "2.1.346", "gitBranch": "HEAD"})),
                attachment(
                    "e0ff70c6-323c-4e05-86a3-b5a4cb830108", "2634c22b-c82b-4eeb-a338-9939c5e25beb",
                    json!({"type": "environment", "snapshot": {"workingDirectory": cwd, "isWorktree": false, "isGitRepo": false, "additionalWorkingDirectories": [], "platform": "darwin", "shell": "zsh", "osVersion": "Darwin 27.3.0"}}),
                    &environment,
                ),
                attachment(
                    "1a28556b-3729-4aee-9497-b0d725c0ff40", "e0ff70c6-323c-4e05-86a3-b5a4cb830108",
                    json!({"type": "total_tokens_reminder", "text": "<total_tokens>15000000 tokens left</total_tokens>"}),
                    "<total_tokens>15000000 tokens left</total_tokens>",
                ),
                attachment(
                    "d18f91dc-57dc-4d37-a29f-28bd806e5215", "1a28556b-3729-4aee-9497-b0d725c0ff40",
                    json!({"type": "date", "date": today}),
                    &format!("Today's date is {today}."),
                ),
                row(json!({"parentUuid": "d18f91dc-57dc-4d37-a29f-28bd806e5215", "isSidechain": false, "message": {"id": "msg_mock_0001_0001", "type": "message", "role": "assistant", "model": MODEL, "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "stop_sequence": null, "usage": {"input_tokens": 100, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": 10}}, "requestId": "req_emulate_eb1379038fe3", "type": "assistant", "uuid": "1580e788-4142-4d7a-bf65-edd067fde2db", "timestamp": "2026-12-15T12:54:16.600Z", "userType": "external", "entrypoint": "sdk-cli", "cwd": cwd, "sessionId": session, "version": "2.1.346", "gitBranch": "HEAD"})),
            ];
            std::fs::write(folder.join(format!("{session}.jsonl")), rows.join("\n") + "\n").unwrap();
        },
    );
}
