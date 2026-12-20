use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;

use serde_json::{json, Map, Value};

use crate::config::VERSION;

pub(crate) const GIT_SHA: &str = "880a43ce831a9c306f0191847d8afc895dd017e8";
const BUN_TRAILER: &str = "Bun v1.4.6 (macOS arm64)";
const IGNORE_TRUST: &str = "--ignore-persisted-trust";

static ARGS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut args: Vec<String> = crate::argv::args_os().skip(1).map(|arg| arg.to_string_lossy().into_owned()).collect();
    if args.first().is_some_and(|arg| arg == "--args-from-env") {
        let Some(input) = std::env::var("CLAUDE_CODE_ARGS_FROM_ENV").ok().and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok()) else {
            eprintln!("Error: --args-from-env was given, but CLAUDE_CODE_ARGS_FROM_ENV does not hold a JSON list of strings. Nothing was started. The program that starts Claude Code must set both.");
            std::process::exit(1);
        };
        std::env::remove_var("CLAUDE_CODE_ARGS_FROM_ENV");
        args.splice(..1, input);
    }
    #[cfg(unix)]
    if args.iter().take_while(|arg| arg.as_str() != "--").any(|arg| arg.starts_with("--session-args-file=")) {
        use std::io::IsTerminal;
        let dir = std::env::var_os("CLAUDE_CONFIG_DIR").map(std::path::PathBuf::from);
        if std::io::stdin().is_terminal() || dir.as_deref().and_then(|dir| crate::runner::expand_tool_lists(&mut args, dir)).is_none() {
            eprintln!("Claude Code did not start: It could not use the file that --session-args-file names, an option that only a self-hosted runner sets. A wrapper script or command hook that starts Claude Code must pass on --session-args-file, --sdk-url, and CLAUDE_CONFIG_DIR unchanged, must let Claude Code read the file, and must not give it a terminal. Starting the session again writes a new file.");
            std::process::exit(1);
        }
    }
    #[cfg(unix)]
    crate::runner::expand_wizard(&mut args);
    crate::bg_argv::expand_home_flags(&mut args, crate::platform::home_string);
    if args.first().is_some_and(|arg| arg == "--host-keeps-route") {
        std::env::set_var("CLAUDE_CODE_HOST_KEEPS_ROUTE", "1");
        args.remove(0);
    }
    if args.first().is_some_and(|arg| arg.starts_with("--runner-declares=")) {
        args.remove(0);
    }
    if args.iter().any(|arg| arg == IGNORE_TRUST) {
        std::env::set_var("CLAUDE_CODE_IGNORE_PERSISTED_TRUST", "on");
        if args.first().is_some_and(|arg| arg == IGNORE_TRUST) {
            args.remove(0);
        }
    }
    if args.len() == 1 && matches!(args[0].as_str(), "--update" | "--upgrade") {
        args[0] = "update".to_string();
    }
    args
});

pub(crate) fn effective_args() -> &'static [String] {
    &ARGS
}

pub(crate) fn full_argv() -> Vec<String> {
    let program = crate::argv::args().next().unwrap_or_else(|| "claude".to_string());
    std::iter::once(program).chain(effective_args().iter().cloned()).collect()
}

pub(crate) fn runner_declared_built_in_gh() -> crate::agent_proxy::Offer {
    let first = crate::argv::args_os().nth(1).map(|arg| arg.to_string_lossy().into_owned()).unwrap_or_default();
    let Some(words) = first.strip_prefix("--runner-declares=") else { return crate::agent_proxy::Offer::Off };
    let words: Vec<&str> = words.split(',').collect();
    if words.contains(&"built-in-gh") {
        crate::agent_proxy::Offer::On
    } else if words.contains(&"built-in-gh-by-default") {
        crate::agent_proxy::Offer::Default
    } else {
        crate::agent_proxy::Offer::Off
    }
}

pub(crate) fn ignoring_persisted_trust() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_IGNORE_PERSISTED_TRUST") || crate::argv::args().any(|arg| arg == IGNORE_TRUST)
}

fn stdout_write(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

fn read_stdin() -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut bytes);
    bytes
}

pub(crate) fn entry_early(args: &[String]) -> Option<i32> {
    if args.first().map(String::as_str) == Some("--gh-standin") {
        return Some(crate::gh_standin::run(&args[1..]));
    }
    if args.first().map(String::as_str) == Some("--computer-use-helper") {
        return Some(computer_use_helper());
    }
    if (args.len() == 1 || args.len() == 2 && args[1] == "--verbose") && matches!(args[0].as_str(), "--version" | "-v" | "-V") {
        println!("{VERSION} (Claude Code)");
        if args.len() == 2 {
            println!("Commit: {GIT_SHA}");
        }
        return Some(0);
    }
    None
}

// Only exact requests for static pages can skip the async runtime.
// Mixed options, aliases with launch semantics and policy-dependent help
// must go through the command parser and its guards.
fn static_help(args: &[String]) -> Option<&'static str> {
    let (flag, prefix) = args.split_last()?;
    if !matches!(flag.as_str(), "-h" | "--help") {
        return None;
    }
    match prefix {
        [] => Some(crate::bundled_assets::HELP),
        [cmd] if matches!(cmd.as_str(), "auth" | "auto-mode" | "plugin" | "plugins" | "project") => {
            crate::subcommand_help(cmd)
        }
        _ => None,
    }
}

pub(crate) fn entry(args: &[String]) -> Option<i32> {
    if let Some(help) = static_help(args) {
        crate::console::print_help(help);
        return Some(0);
    }
    if let Some(code) = background_exec_refusal(args) {
        return Some(code);
    }
    match args.first().map(String::as_str)? {
        "--check-against-schema" => Some(check_against_schema()),
        "--check-settings-text" => Some(settings_text_child(false)),
        "--settings-schema" => Some(settings_text_child(true)),
        "--eval-mock-server" => Some(crate::plugin_eval::mocks::standin::main(&args[1..])),
        "--computer-use-mcp" => {
            if crate::mcp::policy::computer_use::unsupported_macos() {
                eprintln!("{}", crate::mcp::policy::computer_use::REQUIRES_MACOS);
                return Some(1);
            }
            Some(crate::mcp::policy::computer_use::standalone())
        }
        "--daemon-worker" => Some(daemon_worker(args.get(1).map(String::as_str))),
        "--preload" => Some(crate::bg_spare::run_preload(&args[1..])),
        "--rc-folder-check" => Some(rc_folder_check()),
        _ => None,
    }
}

fn background_exec_refusal(args: &[String]) -> Option<i32> {
    let end = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
    if !args[..end].iter().any(|arg| matches!(arg.as_str(), "--bg" | "--background")) {
        return None;
    }
    let mut index = 0;
    while index < end {
        let arg = &args[index];
        if arg == "--exec" || arg.starts_with("--exec=") {
            let command = arg.strip_prefix("--exec=").map(str::to_owned)
                .unwrap_or_else(|| args[index + 1..].join(" "));
            if command.trim().is_empty() {
                eprintln!("--exec requires a command.");
                return Some(1);
            }
            let first = args.first()?;
            let first_allowed = first == "--bg" || first == "--background"
                || first == "-n" || first.starts_with("-n")
                || first == "--name" || first.starts_with("--name=");
            let mut word = (!first_allowed).then_some(first);
            let mut before = crate::prescan_option_end(args, 0).saturating_add(1);
            while word.is_none() && before < index {
                if !crate::prescan_is_option(&args[before]) {
                    word = Some(&args[before]);
                    break;
                }
                before = crate::prescan_option_end(args, before).saturating_add(1);
            }
            if let Some(word) = word {
                let quoted = serde_json::to_string(word).unwrap_or_default();
                eprintln!("--exec can't follow {quoted}, so nothing was started. Remove it, also if an alias adds it: claude --bg --exec <command>");
                return Some(1);
            }
            return None;
        }
        index = crate::prescan_option_end(args, index).saturating_add(1);
    }
    None
}

pub(crate) fn bg_pty_host_refusal() -> Option<&'static str> {
    let inside = std::env::var_os("CLAUDE_CODE_CHILD_SESSION").is_some() || std::env::var_os("CLAUDECODE").is_some();
    (inside && crate::config::growthbook_feature("tengu_swift_sunset") != Some(Value::Bool(false)))
        .then_some("claude --bg-pty-host is internal to the background service and can't be started from a Claude Code session or a process it launched. To start a background session, run claude --bg.")
}

/// 337 `runComputerUseHelper` (@352,694,042): the JSON-RPC raw-input helper.
fn computer_use_helper() -> i32 {
    crate::mcp::policy::computer_use::helper_serve()
}

fn settings_text_child(schema: bool) -> i32 {
    if schema {
        stdout_write(crate::bundled_assets::SETTINGS_SCHEMA.text());
        return 0;
    }
    let bytes = read_stdin();
    let answer = if bytes.len() > 2 * 1024 * 1024 {
        json!({"loads": false, "problems": [{"path": "", "message": "The file is over 2 MiB. Make it smaller to use it."}]})
    } else {
        let text = String::from_utf8_lossy(&bytes);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let read = crate::managed_settings::read_settings_file("settings.json", text);
        let problems: Vec<Value> = read
            .errors
            .iter()
            .map(|error| {
                let mut problem = Map::new();
                problem.insert("path".into(), json!(error.path));
                problem.insert("message".into(), json!(error.message));
                if let Some(line) = error.line {
                    problem.insert("line".into(), json!(line));
                }
                Value::Object(problem)
            })
            .collect();
        json!({"loads": read.doc.is_some(), "problems": problems})
    };
    stdout_write(&answer.to_string());
    0
}

fn uncaught(kind: &str, message: &str) -> i32 {
    eprintln!("{kind}: {message}\n\n{BUN_TRAILER}");
    1
}

pub(crate) fn js_parse_error(text: &str) -> String {
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return "JSON Parse error: Unexpected EOF".to_string();
    }
    match serde_json::from_str::<Value>(text) {
        Err(error) if error.is_eof() => "JSON Parse error: Unexpected EOF".to_string(),
        _ => {
            let first = trimmed.chars().next().unwrap_or(' ');
            if first.is_alphabetic() {
                let word: String = trimmed.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                format!("JSON Parse error: Unexpected identifier \"{word}\"")
            } else {
                format!("JSON Parse error: Unexpected character: {first}")
            }
        }
    }
}

fn zod_error(issues: Value) -> String {
    serde_json::to_string_pretty(&issues).unwrap_or_default()
}

fn check_against_schema() -> i32 {
    let bytes = read_stdin();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
        return uncaught("SyntaxError", &js_parse_error(&text));
    };
    let Value::Object(object) = &parsed else {
        let got = match parsed {
            Value::Array(_) => "array",
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            _ => "string",
        };
        let issue = json!([{"expected": "object", "code": "invalid_type", "path": [], "message": format!("Invalid input: expected object, received {got}")}]);
        return uncaught("ZodError", &zod_error(issue));
    };
    for field in ["schema", "value"] {
        if !object.contains_key(field) {
            let issue = json!([{"code": "invalid_type", "expected": "nonoptional", "path": [field], "message": "Invalid input: expected nonoptional, received undefined"}]);
            return uncaught("ZodError", &zod_error(issue));
        }
    }
    let mut warnings = Vec::new();
    let outcome = crate::schema_check::check(&object["schema"], &object["value"], &mut warnings);
    for warning in warnings {
        eprintln!("{warning}");
    }
    let answer = match outcome {
        crate::schema_check::Outcome::Valid => json!({}),
        crate::schema_check::Outcome::Mismatch(message) => json!({"mismatch": message}),
        crate::schema_check::Outcome::Invalid(message) => json!({"invalid": message}),
    };
    stdout_write(&answer.to_string());
    0
}

fn rc_folder_check() -> i32 {
    let mut bytes = Vec::new();
    let _ = std::io::stdin().lock().take(16384).read_to_end(&mut bytes);
    let request: Option<Value> = serde_json::from_slice(&bytes).ok();
    let list = request.as_ref().and_then(|request| request.get("op")).and_then(Value::as_str) == Some("list");
    stdout_write(&format!("{}\n", json!({"refusal": if list { "unreadable" } else { "subfolder_disabled" }})));
    0
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn daemon_worker(kind: Option<&str>) -> i32 {
    let Some(kind) = kind.filter(|kind| matches!(*kind, "heartbeat" | "scheduled" | "remoteControl")) else {
        eprintln!("unknown worker kind: {}", kind.unwrap_or("undefined"));
        return 2;
    };
    if kind != "heartbeat" {
        eprintln!("worker kind '{kind}' is not available.");
        return 78;
    }
    let text = String::from_utf8_lossy(&read_stdin()).into_owned();
    let Ok(request) = serde_json::from_str::<Value>(&text) else {
        eprintln!("invalid config JSON on stdin: {}", js_parse_error(&text));
        return 2;
    };
    let interval = match heartbeat_interval(request.get("config")) {
        Ok(seconds) => seconds,
        Err(issues) => {
            eprintln!("config validation failed: {}", zod_error(issues));
            return 2;
        }
    };
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores into an atomic.
        unsafe { libc::signal(signal, on_stop as *const () as libc::sighandler_t) };
    }
    stdout_write(&format!("heartbeat worker started (interval={}s)\n", num_text(interval)));
    let parent = crate::platform::parent_pid();
    let started = std::time::Instant::now();
    let mut next = interval;
    let mut next_parent_check = 30.0;
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(50));
        let elapsed = started.elapsed().as_secs_f64();
        if elapsed >= next_parent_check {
            next_parent_check += 30.0;
            let gone = parent > 1 && (crate::platform::kill(parent as i32, 0).is_err() || crate::platform::parent_pid() != parent);
            if gone {
                stdout_write("parent supervisor gone \u{2014} exiting\n");
                std::thread::sleep(std::time::Duration::from_secs(2));
                return 0;
            }
        }
        if elapsed >= next {
            next += interval;
            stdout_write("heartbeat\n");
        }
    }
    0
}

fn num_text(n: f64) -> String {
    if n.fract() == 0.0 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

fn heartbeat_interval(config: Option<&Value>) -> Result<f64, Value> {
    let Some(config) = config else {
        return Err(json!([{"expected": "object", "code": "invalid_type", "path": [], "message": "Invalid input: expected object, received undefined"}]));
    };
    let Value::Object(object) = config else {
        let got = match config {
            Value::Array(_) => "array",
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            _ => "string",
        };
        return Err(json!([{"expected": "object", "code": "invalid_type", "path": [], "message": format!("Invalid input: expected object, received {got}")}]));
    };
    let mut issues = Vec::new();
    let unknown: Vec<&String> = object.keys().filter(|key| *key != "intervalSeconds").collect();
    if !unknown.is_empty() {
        let message = if unknown.len() == 1 {
            format!("Unrecognized key: \"{}\"", unknown[0])
        } else {
            format!("Unrecognized keys: {}", unknown.iter().map(|key| format!("\"{key}\"")).collect::<Vec<_>>().join(", "))
        };
        issues.push(json!({"code": "unrecognized_keys", "keys": unknown, "path": [], "message": message}));
    }
    let mut seconds = 30.0;
    match object.get("intervalSeconds") {
        None | Some(Value::Null) if object.get("intervalSeconds").is_none() => {}
        Some(Value::Number(n)) => {
            let n = n.as_f64().unwrap_or(0.0);
            if n <= 0.0 {
                issues.push(json!({"origin": "number", "code": "too_small", "minimum": 0, "inclusive": false, "path": ["intervalSeconds"], "message": "Too small: expected number to be >0"}));
            } else {
                seconds = n;
            }
        }
        Some(other) => {
            let got = match other {
                Value::Array(_) => "array",
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Object(_) => "object",
                _ => "string",
            };
            issues.push(json!({"expected": "number", "code": "invalid_type", "path": ["intervalSeconds"], "message": format!("Invalid input: expected number, received {got}")}));
        }
        None => {}
    }
    if issues.is_empty() { Ok(seconds) } else { Err(Value::Array(issues)) }
}


#[cfg(test)]
mod tests {
    use super::static_help;

    fn page(words: &[&str]) -> Option<&'static str> {
        static_help(&words.iter().map(|word| word.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn plain_help_uses_the_same_pages_as_the_parser() {
        for flag in ["-h", "--help"] {
            assert_eq!(page(&[flag]), Some(crate::bundled_assets::HELP));
            for cmd in ["auth", "auto-mode", "plugin", "plugins", "project"] {
                assert_eq!(page(&[cmd, flag]), Some(crate::subcommand_help(cmd).unwrap()));
            }
        }
    }

    #[test]
    fn guarded_and_mixed_commands_still_use_the_parser() {
        for args in [
            &[][..], &["--", "--help"], &["--help", "-v"], &["--settings", "bad", "-h"],
            &["--exec", "--help"], &["mcp", "-h"], &["auth", "login", "--help"],
            &["logs", "--help"], &["attach", "-h"], &["workspace-trust", "--help"],
            &["--help", "auth"], &["unknown", "-h"],
        ] {
            assert_eq!(page(args), None, "{args:?}");
        }
    }
}
