use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;

use crate::mcp::policy::expand::{helper_withholds, withheld_env_names, BlankList};

const TIMEOUT: Duration = Duration::from_millis(10_000);
const MAX_BUFFER: usize = 1_000_000;

pub(crate) fn run(command: &str, scrub: bool, env: &[(&str, &str)]) -> Result<BTreeMap<String, String>, &'static str> {
    if crate::execution_policy::hardened() {
        return Err("Plugin header commands are disabled by Dario's execution policy.");
    }
    let cwd = super::cwd();
    let mut child = crate::platform::shell::node_shell(command);
    child.current_dir(&cwd);
    for name in withheld_env_names() {
        child.env_remove(name);
    }
    let mut secrets: Vec<String> = Vec::new();
    if scrub {
        let blank = BlankList::current();
        for (key, value) in std::env::vars_os() {
            let (Some(name), Some(text)) = (key.to_str(), value.to_str()) else { continue };
            if helper_withholds(&blank, name, text) {
                child.env_remove(name);
                if !text.is_empty() {
                    secrets.push(text.to_string());
                }
            }
        }
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    }
    let cwd_text = cwd.to_string_lossy();
    for (name, value) in env {
        let shown = if *value == cwd_text {
            value.to_string()
        } else {
            secrets.iter().fold(value.to_string(), |text, secret| text.split(secret.as_str()).collect::<Vec<_>>().join("REDACTED"))
        };
        child.env(name, shown);
    }
    let run = super::git_env::run_with_timeout(&mut child, Some(TIMEOUT)).map_err(|_| "exec_failed")?;
    let stdout = &run.output.stdout;
    if run.timed_out || !run.output.status.success() || stdout.is_empty() || stdout.len() > MAX_BUFFER {
        return Err("exec_failed");
    }
    let text = String::from_utf8_lossy(stdout);
    let value: Value = serde_json::from_str(text.trim()).map_err(|_| "parse_failed")?;
    let Value::Object(fields) = value else { return Err("non_object") };
    let mut headers = BTreeMap::new();
    for (name, value) in fields {
        let Value::String(value) = value else { return Err("non_string_value") };
        headers.insert(name, value);
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_helper_sees_its_variables_and_its_output_must_be_an_object_of_strings() {
        let command = if cfg!(windows) {
            r#"echo {"X-Url":"%CLAUDE_CODE_MARKETPLACE_URL%","X-Name":"%CLAUDE_CODE_MARKETPLACE_NAME%"}"#
        } else {
            r#"printf '{"X-Url":"%s","X-Name":"%s"}' "$CLAUDE_CODE_MARKETPLACE_URL" "$CLAUDE_CODE_MARKETPLACE_NAME""#
        };
        let ok = run(command, false, &[
            ("CLAUDE_CODE_MARKETPLACE_URL", "https://example.invalid/m.json"),
            ("CLAUDE_CODE_MARKETPLACE_NAME", "acme"),
        ])
        .unwrap();
        assert_eq!(ok.get("X-Url").map(String::as_str), Some("https://example.invalid/m.json"));
        assert_eq!(ok.get("X-Name").map(String::as_str), Some("acme"));
        assert_eq!(run("exit 3", false, &[]), Err("exec_failed"));
        assert_eq!(run("exit 0", false, &[]), Err("exec_failed"));
        assert_eq!(run("echo not-json", false, &[]), Err("parse_failed"));
        assert_eq!(run("echo [1]", false, &[]), Err("non_object"));
        assert_eq!(run(if cfg!(windows) { r#"echo {"a":1}"# } else { r#"echo '{"a":1}'"# }, false, &[]), Err("non_string_value"));
    }
}
