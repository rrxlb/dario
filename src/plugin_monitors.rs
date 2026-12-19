use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use serde_json::{json, Value};

use crate::tools::monitor::{Batch, Bucket};
use crate::tools::Runtime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum When {
    Always,
    OnSkill(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    pub name: String,
    pub command: String,
    pub description: String,
    pub when: When,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resolved {
    pub name: String,
    pub command: String,
    pub description: String,
    pub when: When,
    pub plugin_name: String,
    pub plugin_id: String,
}

impl Resolved {
    fn key(&self) -> String {
        format!("{}:{}", self.plugin_name, self.name)
    }
}

pub(crate) fn parse_specs(value: &Value) -> Result<Vec<Spec>, String> {
    let Some(items) = value.as_array() else {
        return Err("expected array".to_string());
    };
    let mut specs = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let field = |key: &str| -> Result<String, String> {
            match item.get(key) {
                Some(Value::String(text)) if !text.is_empty() => Ok(text.clone()),
                Some(Value::String(_)) => Err(format!("[{index}].{key}: Too small: expected string to have >=1 characters")),
                _ => Err(format!("[{index}].{key}: Invalid input: expected string")),
            }
        };
        let when = match item.get("when") {
            None | Some(Value::Null) => When::Always,
            Some(Value::String(text)) if text == "always" => When::Always,
            Some(Value::String(text)) if text.starts_with("on-skill-invoke:") => {
                if text.chars().count() <= 16 {
                    return Err(format!("[{index}].when: on-skill-invoke: must specify a skill name"));
                }
                When::OnSkill(text["on-skill-invoke:".len()..].to_string())
            }
            Some(_) => return Err(format!("[{index}].when: Invalid input")),
        };
        specs.push(Spec { name: field("name")?, command: field("command")?, description: field("description")?, when });
    }
    let names: HashSet<&str> = specs.iter().map(|spec| spec.name.as_str()).collect();
    if names.len() != specs.len() {
        return Err("Monitor names must be unique within a plugin".to_string());
    }
    Ok(specs)
}

fn inside(root: &Path, relative: &str) -> Option<PathBuf> {
    let root = crate::config::normalize_lexically(root);
    let joined = crate::config::normalize_lexically(&root.join(relative));
    (joined != root && joined.starts_with(&root)).then_some(joined)
}

pub(crate) fn declared(plugin_name: &str, root: &Path, manifest: &Value) -> Vec<Spec> {
    let field = manifest
        .get("experimental")
        .and_then(|experimental| experimental.get("monitors"))
        .filter(|value| !value.is_null())
        .or_else(|| manifest.get("monitors").filter(|value| !value.is_null()));
    let path = match field {
        None => {
            let path = root.join("monitors").join("monitors.json");
            if !path.is_file() {
                return Vec::new();
            }
            path
        }
        Some(Value::String(relative)) => match inside(root, relative) {
            Some(path) => path,
            None => return Vec::new(),
        },
        // An inline list the manifest validation already admitted.
        Some(inline) => return parse_specs(inline).unwrap_or_default(),
    };
    let parsed = std::fs::read_to_string(&path)
        .map_err(|error| error.to_string())
        .and_then(|text| serde_json::from_str::<Value>(&text).map_err(|error| error.to_string()))
        .and_then(|value| parse_specs(&value));
    match parsed {
        Ok(specs) => specs,
        Err(error) => {
            crate::skills::debug_log_at("ERROR", &format!("Failed to load monitors for {plugin_name} from {}: {error}", path.display()));
            Vec::new()
        }
    }
}

static USER_CONFIG: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"\$\{user_config\.([^}]+)\}").expect("static regex"));

pub(crate) fn resolve(spec: &Spec, plugin_name: &str, plugin_id: &str, root: &Path, manifest: &Value, project: &Path) -> Result<Resolved, String> {
    let declares_options = manifest.get("userConfig").is_some_and(|options| !options.is_null() && options != &Value::Bool(false));
    if declares_options && USER_CONFIG.is_match(&spec.command) {
        return Err(format!(
            "Monitor \"{}\" from plugin {plugin_name} references ${{user_config.*}} in its command. The substituted value would be passed to a shell. Monitor commands cannot safely reference ${{user_config.*}}; have the monitor script read the value from a config file or prompt instead.",
            spec.name
        ));
    }
    let mut command = spec.command.replace("${CLAUDE_PLUGIN_ROOT}", &root.to_string_lossy());
    command = command.replace("${CLAUDE_PROJECT_DIR}", &project.to_string_lossy());
    if command.contains("${CLAUDE_PLUGIN_DATA}") {
        let data = crate::plugin_hooks::data_dir(plugin_id);
        let _ = std::fs::create_dir_all(&data);
        command = command.replace("${CLAUDE_PLUGIN_DATA}", &data.to_string_lossy());
    }
    let expanded = crate::mcp::policy::expand::fq(
        &command,
        None,
        None,
        crate::mcp::policy::expand::Options { remote_sink: false, blank_as_live: false, blank_list: None },
    )
    .expanded;
    Ok(Resolved {
        name: spec.name.clone(),
        command: expanded,
        description: spec.description.clone(),
        when: spec.when.clone(),
        plugin_name: plugin_name.to_string(),
        plugin_id: plugin_id.to_string(),
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Admission {
    pub off: bool,
    pub managed_only: bool,
    pub managed_plugins: HashSet<String>,
}

impl Admission {
    pub(crate) fn from_sources(sources: &[(String, Value)], policy_unreadable: bool) -> Admission {
        let policy = sources.iter().find(|(name, _)| name == "policySettings").map(|(_, value)| value);
        let set = |value: Option<&Value>, key: &str| value.and_then(|value| value.get(key)) == Some(&Value::Bool(true));
        let off = set(policy, "disableAllHooks");
        let merged_off = sources.iter().filter_map(|(_, value)| value.get("disableAllHooks")).last() == Some(&Value::Bool(true));
        let managed_only = set(policy, "allowManagedHooksOnly") || merged_off && !off || policy_unreadable;
        let managed_plugins = policy
            .and_then(|policy| policy.get("enabledPlugins")?.as_object())
            .map(|plugins| plugins.iter().filter(|(_, on)| **on == Value::Bool(true)).map(|(id, _)| id.clone()).collect())
            .unwrap_or_default();
        Admission { off, managed_only, managed_plugins }
    }

    pub(crate) fn admits(&self, plugin_id: &str, personal: bool) -> bool {
        !personal && (!self.managed_only || self.managed_plugins.contains(plugin_id))
    }
}

struct Armer {
    rt: Arc<Runtime>,
    armed: HashSet<String>,
    running: HashSet<String>,
}

static ARMER: LazyLock<parking_lot::Mutex<Option<Armer>>> = LazyLock::new(Default::default);

static STOPS_ON_EXIT: LazyLock<parking_lot::Mutex<HashSet<String>>> = LazyLock::new(Default::default);

pub(crate) fn stops_on_exit(task_id: &str) -> bool {
    STOPS_ON_EXIT.lock().contains(task_id)
}

pub(crate) fn mount(rt: Arc<Runtime>) {
    *ARMER.lock() = Some(Armer { rt, armed: HashSet::new(), running: HashSet::new() });
    arm_in_background(When::Always);
}

pub(crate) fn rearm() {
    if ARMER.lock().is_some() {
        arm_in_background(When::Always);
    }
}

pub(crate) fn skill_invoked(name: &str) {
    if ARMER.lock().is_some() {
        arm_in_background(When::OnSkill(name.to_string()));
    }
}

pub(crate) fn unmount() {
    let Some(armer) = ARMER.lock().take() else { return };
    for task_id in armer.running {
        STOPS_ON_EXIT.lock().remove(&task_id);
        let _ = crate::tools::monitor_stop::stop(&armer.rt, &task_id);
    }
}

fn arm_in_background(when: When) {
    std::thread::spawn(move || arm(&when));
}

fn enabled_plugins(cwd: &Path) -> Vec<(String, PathBuf, String, Value)> {
    if crate::execution_policy::hardened() {
        return Vec::new();
    }
    let manifest_of = |root: &Path| {
        std::fs::read_to_string(root.join(".claude-plugin").join("plugin.json"))
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .unwrap_or(Value::Null)
    };
    let mut plugins: Vec<(String, PathBuf, String, Value)> = crate::skills::installed_plugins_with_ids(cwd)
        .into_iter()
        .map(|(name, root, id)| {
            let manifest = manifest_of(&root);
            let name = manifest.get("name").and_then(Value::as_str).map_or(name, str::to_string);
            (name, root, id, manifest)
        })
        .collect();
    for plugin in crate::skills::skills_dir_lane(cwd).plugins {
        if plugin.enabled && plugin.scope == "user" {
            let id = plugin.id();
            plugins.push((plugin.name, plugin.root, id, plugin.manifest));
        }
    }
    plugins
}

fn arm(when: &When) {
    let Some(rt) = ARMER.lock().as_ref().map(|armer| armer.rt.clone()) else { return };
    if crate::config::safe_mode() {
        return;
    }
    let cwd = rt.cwd();
    let admission = Admission::from_sources(&crate::config::settings_sources(), crate::managed_settings::policy_unreadable());
    let restricted = crate::config::env_flag("CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG") == Some(true);
    let project = crate::platform::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
    for (name, root, id, manifest) in enabled_plugins(&cwd) {
        let personal = restricted && crate::skills::personal_plugin(&id);
        if !admission.admits(&id, personal) {
            continue;
        }
        for spec in declared(&name, &root, &manifest) {
            if spec.when != *when || !crate::mods::register_judging::admits_monitor(&id, &spec.name, &spec.command) {
                continue;
            }
            let monitor = match resolve(&spec, &name, &id, &root, &manifest, &project) {
                Ok(monitor) => monitor,
                Err(error) => {
                    crate::skills::debug_log_at("ERROR", &format!("plugin {name}: failed to resolve monitor \"{}\": {error}", spec.name));
                    continue;
                }
            };
            let key = monitor.key();
            {
                let mut guard = ARMER.lock();
                let Some(armer) = guard.as_mut() else { return };
                if !armer.armed.insert(key.clone()) {
                    continue;
                }
            }
            match start(&rt, &monitor, &admission) {
                Ok(Some(task_id)) => {
                    if let Some(armer) = ARMER.lock().as_mut() {
                        armer.running.insert(task_id);
                    }
                }
                Ok(None) => {
                    if let Some(armer) = ARMER.lock().as_mut() {
                        armer.armed.remove(&key);
                    }
                }
                Err(error) => {
                    if let Some(armer) = ARMER.lock().as_mut() {
                        armer.armed.remove(&key);
                    }
                    crate::skills::debug_log_at("ERROR", &format!("plugin monitor {key}: failed to arm: {error}"));
                }
            }
        }
    }
}

fn start(rt: &Arc<Runtime>, monitor: &Resolved, admission: &Admission) -> Result<Option<String>, String> {
    if admission.off {
        return Ok(None);
    }
    let cwd = rt.cwd();
    if !crate::config::project_trusted(&cwd) {
        crate::skills::debug_log_line(&format!("Skipping plugin monitor {}:{} - workspace trust not accepted", monitor.plugin_name, monitor.name));
        return Ok(None);
    }
    let session_id = rt.current_conversation_id().map_err(|error| error.to_string())?;
    let task_id = crate::tools::monitor::task_id();
    let run_id = crate::tools::monitor::run_id();
    let dir = rt.create_tasks_dir().map_err(|error| error.to_string())?;
    let dir = crate::platform::canonicalize(&dir).unwrap_or(dir);
    let output_path = dir.join(format!("{task_id}.output"));
    let file = std::fs::File::create(&output_path).map_err(|error| error.to_string())?;
    // `shouldUseSandbox: false`: a plugin monitor runs outside the sandbox,
    // in the session's folder, in a process group of its own.
    let mut command = crate::platform::command(crate::tools::bash::executor_shell());
    command
        .arg("-c")
        .arg(&monitor.command)
        .current_dir(&cwd)
        .env("CLAUDECODE", "1")
        .env("CLAUDE_CODE_SESSION_ID", &session_id)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    rt.task_started(crate::tools::TaskInfo::bash(task_id.clone(), run_id.clone(), monitor.description.clone()));
    STOPS_ON_EXIT.lock().insert(task_id.clone());
    let stopped = crate::tools::monitor_stop::register(
        &task_id,
        crate::tools::monitor_stop::Running {
            source: crate::tools::monitor_stop::Source::Shell { pid: child.id(), command: monitor.command.clone() },
            session_id: session_id.clone(),
            run_id: run_id.clone(),
            tool_use_id: String::new(),
            output_path: output_path.clone(),
            description: monitor.description.clone(),
        },
    );
    let watch = Watch { rt: rt.clone(), session_id, task_id: task_id.clone(), run_id, monitor: monitor.clone(), output_path, stopped };
    std::thread::spawn(move || watch.run(child, stdout, stderr, file));
    Ok(Some(task_id))
}

pub(crate) struct Limiter {
    bucket: Bucket,
    suppressed: u32,
    markers: Vec<&'static str>,
}

impl Limiter {
    pub(crate) fn new(now: Instant) -> Self {
        Limiter { bucket: Bucket::new(now), suppressed: 0, markers: Vec::new() }
    }

    pub(crate) fn on_batch(&mut self, name: &str, batch: String, now: Instant) -> Vec<String> {
        if !self.bucket.try_consume(now) {
            self.suppressed += 1;
            let joined = format!("{}\n{batch}", self.markers.join("\n"));
            self.markers = crate::compact::task_status::MARKERS.iter().copied().filter(|marker| joined.contains(marker)).collect();
            return Vec::new();
        }
        let mut out: Vec<String> = self.on_exit(name).into_iter().collect();
        out.push(batch);
        out
    }

    pub(crate) fn on_exit(&mut self, name: &str) -> Option<String> {
        if self.suppressed == 0 {
            return None;
        }
        let notice = std::iter::once(format!("[plugin monitor \"{name}\" suppressed {} events \u{2014} output rate exceeded]", self.suppressed))
            .chain(self.markers.iter().map(|marker| marker.to_string()))
            .collect::<Vec<_>>()
            .join("\n");
        self.suppressed = 0;
        self.markers.clear();
        Some(notice)
    }
}

pub(crate) fn end_summary(description: &str, code: i32, produced_output: bool) -> (&'static str, String) {
    if code != 0 {
        ("failed", format!("Monitor \"{description}\" script failed (exit {code})"))
    } else if !produced_output {
        ("completed", format!("Monitor \"{description}\" ended without producing output (exit 0)"))
    } else {
        ("completed", format!("Monitor \"{description}\" stream ended"))
    }
}

pub(crate) fn end_notification(task_id: &str, output_path: &Path, status: &str, summary: &str) -> String {
    let escape = crate::agent::escape_agent_message;
    format!(
        "<task-notification>\n<task-id>{}</task-id>\n<output-file>{}</output-file>\n<status>{}</status>\n<summary>{}</summary>\n</task-notification>",
        escape(task_id),
        escape(&output_path.display().to_string()),
        escape(status),
        escape(&crate::tools::monitor::clipped_notice(summary)),
    )
}

struct Watch {
    rt: Arc<Runtime>,
    session_id: String,
    task_id: String,
    run_id: String,
    monitor: Resolved,
    output_path: PathBuf,
    stopped: Arc<std::sync::atomic::AtomicBool>,
}

enum Line {
    Text(String),
    Eof,
}

impl Watch {
    fn deliver(&self, event: &str) {
        crate::tools::monitor::emit_event_with(&self.rt, &self.task_id, &self.monitor.description, event, None);
    }

    fn run(self, mut child: std::process::Child, stdout: Option<std::process::ChildStdout>, stderr: Option<std::process::ChildStderr>, file: std::fs::File) {
        let writer = Arc::new(std::sync::Mutex::new(file));
        if let Some(stderr) = stderr {
            let writer = writer.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if let Ok(mut file) = writer.lock() {
                        crate::tools::bash::append_task_output(&mut file, format!("[stderr] {line}\n").as_bytes());
                    }
                }
            });
        }
        let (line_tx, line_rx) = std::sync::mpsc::channel::<Line>();
        let produced = Arc::new(std::sync::atomic::AtomicBool::new(false));
        match stdout {
            Some(stdout) => {
                let writer = writer.clone();
                let produced = produced.clone();
                std::thread::spawn(move || {
                    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                        produced.store(true, std::sync::atomic::Ordering::SeqCst);
                        if let Ok(mut file) = writer.lock() {
                            crate::tools::bash::append_task_output(&mut file, format!("{line}\n").as_bytes());
                        }
                        let _ = line_tx.send(Line::Text(line));
                    }
                    let _ = line_tx.send(Line::Eof);
                });
            }
            None => {
                let _ = line_tx.send(Line::Eof);
            }
        }
        let stopped = || self.stopped.load(std::sync::atomic::Ordering::SeqCst);
        let mut batch = Batch::default();
        let mut limiter = Limiter::new(Instant::now());
        loop {
            let now = Instant::now();
            if batch.deadline().is_some_and(|deadline| now >= deadline) {
                if let Some(event) = batch.take().filter(|_| !stopped()) {
                    for event in limiter.on_batch(&self.monitor.name, event, Instant::now()) {
                        self.deliver(&event);
                    }
                }
                continue;
            }
            let received = match batch.deadline() {
                Some(deadline) => line_rx.recv_timeout(deadline.saturating_duration_since(now)),
                None => line_rx.recv().map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
            };
            match received {
                Ok(Line::Text(_)) if stopped() => {}
                Ok(Line::Text(line)) => batch.push(&line, Instant::now()),
                Ok(Line::Eof) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        // TaskStop (or the terminal closing) killed the group and closed the
        // task itself.
        let owned = crate::tools::monitor_stop::claim(&self.task_id).is_some();
        let status = child.wait().ok();
        STOPS_ON_EXIT.lock().remove(&self.task_id);
        if let Some(armer) = ARMER.lock().as_mut() {
            armer.running.remove(&self.task_id);
        }
        let code = status.and_then(|status| status.code()).unwrap_or(0);
        {
            let mut sink = writer.lock().unwrap_or_else(|error| error.into_inner());
            let trailer = if owned { format!("\n[exited with code {code}]\n") } else { "\n[killed]\n".to_string() };
            crate::tools::bash::append_task_trailer(&mut sink, &trailer);
        }
        if !owned {
            return;
        }
        if let Some(event) = batch.take() {
            for event in limiter.on_batch(&self.monitor.name, event, Instant::now()) {
                self.deliver(&event);
            }
        }
        if let Some(notice) = limiter.on_exit(&self.monitor.name) {
            self.deliver(&notice);
        }
        let (state, summary) = end_summary(&self.monitor.description, code, produced.load(std::sync::atomic::Ordering::SeqCst));
        let origin = json!({"kind": "task-notification", "producer": "session-task", "runId": self.run_id});
        self.rt.push_notification(end_notification(&self.task_id, &self.output_path, state, &summary), origin);
        crate::tools::monitor::emit_task_end(&self.rt, &self.session_id, &self.task_id, &self.run_id, "", &self.output_path, state, state, &summary);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schema_admits_always_and_skill_triggers_and_refuses_duplicates() {
        let specs = parse_specs(&json!([
            {"name": "logs", "command": "tail -f x", "description": "Logs"},
            {"name": "ci", "command": "watch-ci", "description": "CI", "when": "on-skill-invoke:deploy"}
        ]))
        .unwrap();
        assert_eq!(specs[0].when, When::Always);
        assert_eq!(specs[1].when, When::OnSkill("deploy".into()));
        assert_eq!(
            parse_specs(&json!([{"name": "a", "command": "x", "description": "d", "when": "on-skill-invoke:"}])).unwrap_err(),
            "[0].when: on-skill-invoke: must specify a skill name"
        );
        assert_eq!(
            parse_specs(&json!([{"name": "a", "command": "x", "description": "d"}, {"name": "a", "command": "y", "description": "e"}])).unwrap_err(),
            "Monitor names must be unique within a plugin"
        );
        assert!(parse_specs(&json!([{"name": "a", "command": "", "description": "d"}])).is_err());
    }

    #[test]
    fn a_plugin_declares_monitors_inline_by_file_or_in_its_monitors_folder() {
        let dir = std::env::temp_dir().join(format!("plugin-monitors-{}", uuid::Uuid::new_v4()));
        let root = dir.as_path();
        std::fs::create_dir_all(root.join("monitors")).unwrap();
        std::fs::write(root.join("monitors/monitors.json"), r#"[{"name":"m","command":"c","description":"d"}]"#).unwrap();
        assert_eq!(declared("p", root, &json!({"name": "p"}))[0].name, "m");
        std::fs::write(root.join("other.json"), r#"[{"name":"o","command":"c","description":"d"}]"#).unwrap();
        assert_eq!(declared("p", root, &json!({"monitors": "other.json"}))[0].name, "o");
        assert!(declared("p", root, &json!({"monitors": "../escape.json"})).is_empty());
        let inline = json!({"experimental": {"monitors": [{"name": "i", "command": "c", "description": "d"}]}, "monitors": "other.json"});
        assert_eq!(declared("p", root, &inline)[0].name, "i");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_command_gets_plugin_variables_but_may_not_name_an_option() {
        let spec = Spec { name: "w".into(), command: "${CLAUDE_PLUGIN_ROOT}/watch.sh ${CLAUDE_PROJECT_DIR} ${user_config.token}".into(), description: "d".into(), when: When::Always };
        let refused = resolve(&spec, "p", "p@m", Path::new("/plug"), &json!({"userConfig": {"token": {}}}), Path::new("/proj")).unwrap_err();
        assert!(refused.starts_with("Monitor \"w\" from plugin p references ${user_config.*} in its command."), "{refused}");
        let resolved = resolve(&spec, "p", "p@m", Path::new("/plug"), &json!({}), Path::new("/proj")).unwrap();
        assert_eq!(resolved.command, "/plug/watch.sh /proj ${user_config.token}");
        assert_eq!(resolved.key(), "p:w");
    }

    #[test]
    fn managed_hook_limits_hold_monitors_to_managed_plugins() {
        let sources = |policy: Value, user: Value| vec![("userSettings".to_string(), user), ("policySettings".to_string(), policy)];
        let open = Admission::from_sources(&sources(json!({}), json!({})), false);
        assert!(!open.off && open.admits("p@m", false));
        assert!(!open.admits("p@m", true));
        let managed = Admission::from_sources(&sources(json!({"allowManagedHooksOnly": true, "enabledPlugins": {"corp@m": true}}), json!({})), false);
        assert!(managed.admits("corp@m", false) && !managed.admits("p@m", false));
        let user_off = Admission::from_sources(&sources(json!({}), json!({"disableAllHooks": true})), false);
        assert!(user_off.managed_only && !user_off.off);
        let policy_off = Admission::from_sources(&sources(json!({"disableAllHooks": true}), json!({})), false);
        assert!(policy_off.off && !policy_off.managed_only);
        assert!(Admission::from_sources(&sources(json!({}), json!({})), true).managed_only);
    }

    #[test]
    fn a_flood_is_counted_then_announced_before_the_next_event_or_at_the_end() {
        let start = Instant::now();
        let mut limiter = Limiter::new(start);
        for index in 0..10 {
            assert_eq!(limiter.on_batch("w", format!("e{index}"), start), vec![format!("e{index}")]);
        }
        assert!(limiter.on_batch("w", "dropped <remote-control-device-report/>".into(), start).is_empty());
        assert!(limiter.on_batch("w", "dropped".into(), start).is_empty());
        let later = start + std::time::Duration::from_millis(2000);
        assert_eq!(
            limiter.on_batch("w", "next".into(), later),
            vec!["[plugin monitor \"w\" suppressed 2 events \u{2014} output rate exceeded]\n<remote-control-device-report/>".to_string(), "next".to_string()]
        );
        assert_eq!(limiter.on_exit("w"), None);
        assert!(limiter.on_batch("w", "x".into(), later).is_empty());
        assert_eq!(limiter.on_exit("w").as_deref(), Some("[plugin monitor \"w\" suppressed 1 events \u{2014} output rate exceeded]"));
    }

    #[test]
    fn a_monitor_that_ends_names_how_and_carries_no_tool_use_id() {
        assert_eq!(end_summary("Logs", 0, true), ("completed", "Monitor \"Logs\" stream ended".to_string()));
        assert_eq!(end_summary("Logs", 0, false).1, "Monitor \"Logs\" ended without producing output (exit 0)");
        assert_eq!(end_summary("Logs", 2, true), ("failed", "Monitor \"Logs\" script failed (exit 2)".to_string()));
        let text = end_notification("b1", Path::new("/t/b1.output"), "completed", "Monitor \"Logs\" stream ended");
        assert_eq!(text, "<task-notification>\n<task-id>b1</task-id>\n<output-file>/t/b1.output</output-file>\n<status>completed</status>\n<summary>Monitor \"Logs\" stream ended</summary>\n</task-notification>");
    }
}
