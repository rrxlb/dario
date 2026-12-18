use super::*;
use crate::{config, mcp};
use std::{env, fs, path::Path, process::Command};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

// Each CLI invocation owns its plugin cache, connection registry and startup snapshot.
fn isolated() -> Option<String> {
    if env::var_os("MCP_PAIR_CHILD").is_some() {
        return None;
    }
    let root = env::temp_dir().join(format!("mcp-pair-{}", Uuid::new_v4()));
    let config = root.join("home/.claude");
    let work = root.join("work");
    fs::create_dir_all(&config).unwrap();
    fs::create_dir(&work).unwrap();
    // Thread-local credential stubs do not follow discovery onto worker threads.
    use std::os::unix::fs::PermissionsExt;
    let security = root.join("security");
    fs::write(&security, "#!/bin/sh\nexit 44\n").unwrap();
    fs::set_permissions(security, fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", std::thread::current().name().unwrap(), "--nocapture"])
        .env_clear()
        .env("MCP_PAIR_CHILD", "1")
        .env("HOME", root.join("home"))
        .env("TMPDIR", &root)
        .env("PATH", env::join_paths([root.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap())
        .env("CLAUDE_CONFIG_DIR", &config)
        .env("ANTHROPIC_API_KEY", "sk-ant-api03-test-only")
        .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .current_dir(&work).output().unwrap();
    fs::remove_dir_all(root).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    Some(stdout)
}

const COMMANDS: &[&str] = &[
    "compact", "clear", "goal", "usage", "code-review", "context", "loop", "reload-skills", "deep-research",
    "dataviz", "update-config", "verify", "debug", "simplify", "batch", "fewer-permission-prompts", "doctor",
    "claude-api", "workflow-authoring", "run", "run-skill-generator", "plugin-authoring", "agents", "auto-mode-setup",
    "autocompact", "color", "config", "output-style", "effort", "fast", "focus", "heapdump", "init", "mcp", "model",
    "__remote-workflow", "workflow-launch-exec", "reload-plugins", "rename", "security-review", "insights", "recap",
    "list-agents", "team-onboarding",
];

fn init() -> Value {
    let mut cfg = super::result_variant_tests::print_config();
    cfg.cwd = env::current_dir().unwrap();
    cfg.mcp_servers = mcp::init_servers();
    cfg.announced_tools = crate::tools::catalog_names(&cfg.model);
    init_event(&cfg, &[])
}

#[test]
fn assistant_reports_response_request_id_only_when_present() {
    let text = ContentBlock::text("done");
    let tool = ContentBlock::ToolUse {
        id: "toolu_pair_0".into(), name: "mcp__proj__echo".into(), input: json!({"message":"pair"}),
    };
    let event = |block: &ContentBlock, request: Option<&str>| {
        assistant_event(Some(block), "msg_1", "claude-haiku-5-5", &Usage::default(), &json!({}),
            "session", None, None, None, request)
    };
    for block in [&tool, &text] {
        let line = event(block, Some("req_emulate_7ff30ed73aaf"));
        assert_eq!(line["request_id"], "req_emulate_7ff30ed73aaf");
        assert!(line["message"].get("request_id").is_none());
        assert!(event(block, None).get("request_id").is_none());
    }
}

#[test]
fn print_init_capabilities_and_command_order() {
    if isolated().is_some() { return; }
    let event = init();
    assert_eq!(event["capabilities"], json!([
        "interrupt_receipt_v1", "interrupt_cancel_queued_v1", "interrupt_send_now_v1", "interrupt_requeue_taken_v1",
        "msg_lifecycle_v1", "request_marker_lists_v1", "ask_user_question_unanswered_v1", "lifecycle_wakeup_source_v1",
        "sdk_mcp_tools_list_changed", "sdk_mcp_manifests", "mcp_read_resource_v1", "mcp_tool_ui_meta_v1", "ui_surface_v1",
        "mcp_call_result_not_for_model_v1", "mcp_call_soft_error_result_v1", "mcp_call_check_permissions_v1",
        "voice_call_talk_line_v1", "withdrawn_files_note_v2", "withdrawn_tools_v1", "file_attachments_keep_existing_v1",
        "ui_pane_widget_v1", "reload_plugins_refuse_if_busy_v1", "get_usage_detached_v1", "rewind_replaces_restart_v1",
        "draft_activity_no_model_request_v1", "lifecycle_idle_v1", "comment_images_v1"
    ]));
    assert_eq!(event["slash_commands"], json!(COMMANDS));
}

#[test]
fn official_commands_and_versionless_context7() {
    if isolated().is_some() { return; }
    let cfg = config::config_dir();
    let market = cfg.join("plugins/cache/claude-plugins-official");
    let mut enabled = json!({});
    let mut installed = json!({"version": 2, "plugins": {}});
    let mut entries = Vec::new();
    let stamp = "2026-12-14T12:30:28.791Z";
    for (name, version, commands) in [
        ("frontend-design", "1.1.1", vec![]),
        ("agent-sdk-dev", "1.0.1", vec!["new-sdk-app"]),
        ("feature-dev", "1.0.1", vec!["feature-dev"]),
        ("explanatory-output-style", "1.0.1", vec![]),
        ("commit-commands", "1.0.1", vec!["commit", "clean_gone", "commit-push-pr"]),
        ("context7", "c976f697a0dd", vec![]),
    ] {
        let key = format!("{name}@claude-plugins-official");
        let root = market.join(name).join(version);
        fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        let mut manifest = json!({"name": name});
        if name != "context7" { manifest["version"] = json!(version); }
        fs::write(root.join(".claude-plugin/plugin.json"), manifest.to_string()).unwrap();
        if name == "frontend-design" {
            let skill = root.join("skills/frontend-design");
            fs::create_dir_all(&skill).unwrap();
            fs::write(skill.join("SKILL.md"), "---\nname: frontend-design\ndescription: Design\n---\nDesign").unwrap();
        }
        for cmd in commands {
            fs::create_dir_all(root.join("commands")).unwrap();
            fs::write(root.join(format!("commands/{cmd}.md")), "Run the command").unwrap();
        }
        enabled[&key] = json!(true);
        entries.push(json!({"name":name, "source":format!("./plugins/{name}")}));
        installed["plugins"][&key] = json!([{
            "scope":"user", "installPath":root, "version":version, "installedAt":stamp, "lastUpdated":stamp
        }]);
    }
    let catalog = cfg.join("plugins/marketplaces/claude-plugins-official");
    fs::create_dir_all(catalog.join(".claude-plugin")).unwrap();
    fs::write(catalog.join(".claude-plugin/marketplace.json"), json!({
        "name":"claude-plugins-official", "owner":{"name":"Anthropic"}, "plugins":entries
    }).to_string()).unwrap();
    fs::write(cfg.join("plugins/known_marketplaces.json"), json!({
        "claude-plugins-official":{
            "source":{"source":"github","repo":"anthropics/claude-plugins-official"},
            "installLocation":catalog, "lastUpdated":stamp, "autoUpdate":false
        }
    }).to_string()).unwrap();
    fs::write(cfg.join("plugins/installed_plugins.json"), installed.to_string()).unwrap();
    fs::write(cfg.join("settings.json"), json!({"enabledPlugins":enabled}).to_string()).unwrap();
    let event = init();
    assert_eq!(event["plugins"][5], json!({
        "name":"context7", "path":market.join("context7/c976f697a0dd"), "source":"context7@claude-plugins-official"
    }));
    assert_eq!(event["plugins"][0]["version"], "1.1.1");
    let mut commands = COMMANDS.to_vec();
    commands.splice(1..1, ["agent-sdk-dev:new-sdk-app", "feature-dev:feature-dev", "commit-commands:clean_gone",
        "commit-commands:commit-push-pr", "commit-commands:commit", "frontend-design:frontend-design"]);
    assert_eq!(event["slash_commands"], json!(commands));
}

fn launcher(command: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = env::current_dir().unwrap().parent().unwrap().join(command);
    fs::write(&path, r#"#!/usr/bin/env python3
import json, os, sys, time
for line in sys.stdin:
    req = json.loads(line)
    if 'id' not in req: continue
    if req['method'] == 'server/discover':
        if os.path.isfile('cold'):
            time.sleep(2.3)
        else:
            deadline = time.monotonic() + 5
            while not os.path.isfile('ready') and time.monotonic() < deadline: time.sleep(.01)
    result = {
        'initialize': {'protocolVersion':'2025-06-18','serverInfo':{'name':'everything','version':'1'},'capabilities':{'tools':{},'prompts':{},'resources':{}}},
        'tools/list': {'tools':[{'name':n,'description':n,'inputSchema':{'type':'object','properties':{}}} for n in [
            'get-sum','echo','get-annotated-message','get-env','get-resource-links','get-resource-reference',
            'get-roots-list','get-structured-content','get-tiny-image','gzip-file-as-resource','simulate-research-query',
            'toggle-simulated-logging','toggle-subscriber-updates','trigger-elicitation-request',
            'trigger-long-running-operation','trigger-url-elicitation']]},
        'tools/call': {'content':[{'type':'text','text':'Echo: pair'}]},
        'resources/list': {'resources':[]}, 'resources/templates/list': {'resourceTemplates':[]},
        'prompts/list': {'prompts':[{'name':n,'description':n} for n in ['simple-prompt','args-prompt','completable-prompt','resource-prompt']]}
    }.get(req['method'], {})
    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':result}),flush=True)
"#).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

async fn discover(specs: &[String]) {
    let cwd = env::current_dir().unwrap();
    let loaded = mcp::load_servers_tracked(&cwd, specs);
    mcp::tool_defs(&loaded.servers, true, &[], &config::Hooks::default()).await;
}

#[tokio::test]
async fn fetch_pending_does_not_create_project_settings() {
    if isolated().is_some() { return; }
    launcher("uvx");
    let cwd = env::current_dir().unwrap();
    mcp::add_server(&cwd, "local", "fetch", &json!({"command":"uvx", "args":["mcp-server-fetch"]})).unwrap();
    env::set_var("CLAUDE_CODE_MCP_STARTUP_WAIT_MS", "200");
    discover(&[]).await;
    let event = init();
    fs::write("ready", "").unwrap();
    assert_eq!(event["mcp_servers"], json!([{"name":"fetch","source":"local","status":"pending"}]));
    assert!(!cwd.join(".claude").exists());
}

#[tokio::test]
async fn pending_project_tool_finishes_after_init() {
    if isolated().is_some() { return; }
    launcher("npx");
    let cwd = env::current_dir().unwrap();
    fs::write(config::config_dir().join("settings.json"), r#"{"enabledMcpjsonServers":["proj"]}"#).unwrap();
    mcp::add_server(&cwd, "project", "proj", &json!({"command":"npx","args":["-y","@modelcontextprotocol/server-everything"]})).unwrap();
    env::set_var("CLAUDE_CODE_MCP_STARTUP_WAIT_MS", "200");
    discover(&[]).await;
    let event = init();
    fs::write("ready", "").unwrap();
    assert_eq!(event["mcp_servers"], json!([{"name":"proj","source":"project","status":"pending"}]));
    mcp::wait_for_pending_tool("mcp__proj__echo").await;
    let mut cfg = super::result_variant_tests::print_config();
    cfg.cwd = cwd;
    let mut pending = vec!["proj".to_string()];
    let frame = late_commands(&cfg, &mut pending).unwrap();
    assert_eq!(frame["subtype"], "commands_changed");
    assert_eq!(frame["session_id"], cfg.session_id);
    let bundled: Vec<Value> = serde_json::from_str(include_str!("../assets/sdk_init_commands.json")).unwrap();
    let mut expected: Vec<_> = COMMANDS.iter()
        .map(|name| bundled.iter().find(|row| row["name"] == *name).unwrap().clone())
        .collect();
    for name in ["simple-prompt", "args-prompt", "completable-prompt", "resource-prompt"] {
        expected.push(json!({"name":format!("proj:{name} (MCP)"), "description":name, "argumentHint":""}));
    }
    assert_eq!(frame["commands"], Value::Array(expected));
    assert!(late_commands(&cfg, &mut pending).is_none());
    let call = mcp::call_tool("mcp__proj__echo", json!({"message":"pair"}), None).await.ok().unwrap();
    assert_eq!(call.content, json!([{"type":"text","text":"Echo: pair"}]));
}

#[tokio::test]
async fn cold_inline_everything_uses_full_connection_budget() {
    if isolated().is_some() { return; }
    launcher("npx");
    // Include interpreter startup on busy macOS runners as well as the 2.3s fixture delay.
    env::set_var("MCP_TIMEOUT", "15000");
    fs::write("cold", "").unwrap();
    discover(&[r#"{"mcpServers": {"cfg": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-everything"]}}}"#.into()]).await;
    let event = init();
    assert_eq!(event["mcp_servers"], json!([{"name":"cfg","source":"dynamic","status":"connected"}]));
    let mut commands = COMMANDS.to_vec();
    commands.extend(["mcp__cfg__simple-prompt", "mcp__cfg__args-prompt", "mcp__cfg__completable-prompt", "mcp__cfg__resource-prompt"]);
    assert_eq!(event["slash_commands"], json!(commands));
    assert_eq!(event["tools"], json!([
        "Task", "Bash", "CronCreate", "CronDelete", "CronList", "Edit", "EnterWorktree", "ExitWorktree", "ListAgents",
        "ListMcpResourcesTool", "Monitor", "NotebookEdit", "Read", "ReadMcpResourceDirTool", "ReadMcpResourceTool",
        "ReportFindings", "ScheduleWakeup", "SendMessage", "Skill", "TaskStop", "ToolSearch", "WebFetch", "WebSearch",
        "Workflow", "Write", "mcp__cfg__echo", "mcp__cfg__get-annotated-message", "mcp__cfg__get-env",
        "mcp__cfg__get-resource-links", "mcp__cfg__get-resource-reference", "mcp__cfg__get-roots-list",
        "mcp__cfg__get-structured-content", "mcp__cfg__get-sum", "mcp__cfg__get-tiny-image",
        "mcp__cfg__gzip-file-as-resource", "mcp__cfg__simulate-research-query", "mcp__cfg__toggle-simulated-logging",
        "mcp__cfg__toggle-subscriber-updates", "mcp__cfg__trigger-elicitation-request",
        "mcp__cfg__trigger-long-running-operation", "mcp__cfg__trigger-url-elicitation"
    ]));
    let call = mcp::call_tool("mcp__cfg__echo", json!({"message":"pair"}), None).await.ok().unwrap();
    assert_eq!(call.content, json!([{"type":"text","text":"Echo: pair"}]));
}

async fn endpoint() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut events = None;
        while let Ok((socket, _)) = listener.accept().await {
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            let Some(path) = line.split_whitespace().nth(1).map(str::to_owned) else { continue };
            let mut len = 0;
            loop {
                line.clear();
                if socket.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" { break; }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") { len = n.trim().parse().unwrap(); }
            }
            let mut body = vec![0; len];
            socket.read_exact(&mut body).await.unwrap();
            if path == "/sse" {
                let (send, mut receive) = tokio::sync::mpsc::unbounded_channel::<Value>();
                events = Some(send);
                let mut stream = socket.into_inner();
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: endpoint\ndata: /messages\n\n").await.unwrap();
                tokio::spawn(async move {
                    while let Some(reply) = receive.recv().await {
                        if stream.write_all(format!("event: message\ndata: {reply}\n\n").as_bytes()).await.is_err() { break; }
                    }
                });
                continue;
            }
            let (status, content) = match path.as_str() {
                "/gone" => ("410 Gone", String::new()),
                "/bad" => ("400 Bad Request", "bad request: Authorization header is badly formatted".into()),
                "/locked" => ("401 Unauthorized", String::new()),
                _ if body.is_empty() => ("404 Not Found", String::new()),
                _ => {
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    let reply = json!({"jsonrpc":"2.0","id":request["id"],"result":{
                        "protocolVersion":"2025-06-18","serverInfo":{"name":"fixture","version":"1"},"capabilities":{}
                    }});
                    if request.get("id").is_none() {
                        ("202 Accepted", String::new())
                    } else if path == "/messages" {
                        events.as_ref().unwrap().send(reply).unwrap();
                        ("202 Accepted", String::new())
                    } else {
                        ("200 OK", reply.to_string())
                    }
                }
            };
            let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}", content.len());
            let _ = socket.get_mut().write_all(response.as_bytes()).await;
        }
    });
    url
}

async fn list(rows: &[(&str, &str, &str)], authorization: bool) {
    let url = endpoint().await;
    for &(name, kind, path) in rows {
        let mut entry = json!({"type":kind,"url":format!("{url}/{path}")});
        if authorization { entry["headers"] = json!({"Authorization":"Bearer dummy"}); }
        mcp::add_server(&env::current_dir().unwrap(), "local", name, &entry).unwrap();
    }
    println!("BEGIN {url}");
    assert_eq!(crate::run_mcp(crate::McpCommand::List { rest: Vec::new() }).await.unwrap(), 0);
    println!("END");
}

fn listing(stdout: &str) -> String {
    let (url, rest) = stdout.split_once("BEGIN ").unwrap().1.split_once('\n').unwrap();
    rest.split_once("END\n").unwrap().0.replace(url, "http://127.0.0.1:PORT")
}

#[tokio::test]
async fn scope_order_and_rejected_project_detail() {
    if let Some(stdout) = isolated() {
        let output = stdout.split_once("BEGIN\n").unwrap().1.split_once("END\n").unwrap().0;
        assert_eq!(output, concat!(
            "Checking MCP server health…\n\n",
            "y: /usr/bin/true - - Not checked (folder not trusted; run `claude` here)\n",
            "b: /usr/bin/true - - Not checked (folder not trusted; run `claude` here)\n",
            "c: /usr/bin/true - ⏸ Pending approval (run `claude` to approve)\n",
            "z: /usr/bin/true - ✘ Failed to connect — CONNECTION_CLOSED: Connection closed\n",
            "a: /usr/bin/true - ✘ Failed to connect — CONNECTION_CLOSED: Connection closed\n",
            "x:\n  Scope: Project config (shared via .mcp.json)\n",
            "  Status: ✘ Rejected (see disabledMcpjsonServers in settings)\n",
            "  Type: stdio\n  Command: /usr/bin/true\n\nTo remove this server, run: claude mcp remove x -s project\n"
        ));
        return;
    }
    let cwd = env::current_dir().unwrap();
    for (scope, name) in [("local","z"), ("local","a"), ("user","y"), ("user","b"), ("project","x"), ("project","c")] {
        mcp::add_server(&cwd, scope, name, &json!({"type":"stdio","command":"/usr/bin/true","args":[],"env":{}})).unwrap();
    }
    fs::write(config::config_dir().join("settings.json"), r#"{"disabledMcpjsonServers":["x"]}"#).unwrap();
    println!("BEGIN");
    assert_eq!(crate::run_mcp(crate::McpCommand::List { rest: Vec::new() }).await.unwrap(), 0);
    assert_eq!(crate::run_mcp(crate::McpCommand::Get { name: "x".into() }).await.unwrap(), 0);
    println!("END");
}

#[tokio::test]
async fn loop3_sse_before_http() {
    if let Some(stdout) = isolated() {
        assert_eq!(listing(&stdout), "Checking MCP server health…\n\nlocalS: http://127.0.0.1:PORT/sse (SSE) - ✔ Connected\nlocalH: http://127.0.0.1:PORT/mcp (HTTP) - ✔ Connected\n");
        return;
    }
    list(&[("localS", "sse", "sse"), ("localH", "http", "mcp")], true).await;
}

#[tokio::test]
async fn header_health_keeps_mixed_result_order() {
    if let Some(stdout) = isolated() {
        let output = listing(&stdout)
            .replace("http://127.0.0.1:PORT/wiki", "https://mcp.deepwiki.com/mcp")
            .replace("http://127.0.0.1:PORT/context", "https://mcp.context7.com/mcp")
            .replace("http://127.0.0.1:PORT/bad", "https://api.githubcopilot.com/mcp/")
            .replace("http://127.0.0.1:PORT/gone", "https://mcp.deepwiki.com/sse");
        assert_eq!(output, "Checking MCP server health…\n\nwiki: https://mcp.deepwiki.com/mcp (HTTP) - ✔ Connected\ncontext: https://mcp.context7.com/mcp (HTTP) - ✔ Connected\nauth: https://api.githubcopilot.com/mcp/ (HTTP) - ✘ Failed to connect — HTTP 400: Error POSTing to endpoint: bad request: Authorization header is badly formatted\nwikis: https://mcp.deepwiki.com/sse (SSE) - ✘ Failed to connect — HTTP 410: SSE error: Non-200 status code (410)\n");
        return;
    }
    list(&[("wiki", "http", "wiki"), ("context", "http", "context"), ("auth", "http", "bad"), ("wikis", "sse", "gone")], true).await;
}

#[tokio::test]
async fn auth_notion_before_linear() {
    if let Some(stdout) = isolated() {
        let output = listing(&stdout)
            .replace("notion: http://127.0.0.1:PORT/locked", "notion: https://mcp.notion.com/mcp")
            .replace("linear: http://127.0.0.1:PORT/locked", "linear: https://mcp.linear.app/mcp");
        // 2.1.346 @80809993: only macOS offers Keychain recovery advice.
        let advice = if cfg!(target_os = "macos") {
            "If your Mac's keychain is locked, unlock it, then try again."
        } else {
            "Try again."
        };
        assert_eq!(output, format!("Checking MCP server health…\n\nnotion: https://mcp.notion.com/mcp (HTTP) - ✘ Failed to connect — Couldn't read the stored credentials for MCP server \"notion\", so the request didn't run. {advice}\nlinear: https://mcp.linear.app/mcp (HTTP) - ✘ Failed to connect — Couldn't read the stored credentials for MCP server \"linear\", so the request didn't run. {advice}\n"));
        return;
    }
    let _stub = crate::keychain::stub_security(|_, _| crate::keychain::Run {
        exit: None, timed_out: true, signalled: false, stdout: String::new(), stderr: String::new(),
    });
    let _ = crate::keychain::read();
    list(&[("notion", "http", "locked"), ("linear", "http", "locked")], false).await;
}
