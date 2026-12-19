use std::io::Read;
use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{json, Map, Value};

use crate::claudeai_plugins::{self as hosted, directory_built_in, DirectoryState, DIRECTORY, DIRECTORY_TITLE};
use crate::config;

#[path = "plugins/engines.rs"] pub(crate) mod engines;
#[path = "plugins/compatible.rs"] pub(crate) mod compatible;
#[path = "plugins/components.rs"] pub(crate) mod components;
#[path = "plugins/install_policy.rs"] mod install_policy;
#[path = "plugins/optional.rs"] mod optional;
#[path = "plugins/inline.rs"] pub(crate) mod inline;
#[path = "plugins/typed.rs"] pub(crate) mod typed;
#[path = "plugins/autoupdate.rs"] pub(crate) mod autoupdate;
#[path = "plugins/npm_lock_plan.rs"] pub(crate) mod npm_lock_plan;
#[path = "plugins/made_lockfile.rs"] pub(crate) mod made_lockfile;
#[path = "plugins/git_env.rs"] pub(crate) mod git_env;

fn install_git_output(command: &mut Command) -> std::result::Result<std::process::Output, String> {
    let timeout = git_env::install_git_timeout();
    let run = git_env::run_with_timeout(crate::sandbox::helper_env::launch(command), timeout).map_err(|error| error.to_string())?;
    if run.timed_out {
        return Err("Git timed out during plugin installation.".into());
    }
    Ok(run.output)
}
#[path = "plugins/scan_secrets.rs"] pub(crate) mod scan_secrets;
#[path = "plugins/marketplace_submodules.rs"] mod marketplace_submodules;
#[path = "plugins/take_back.rs"] mod take_back;
#[path = "plugins/claude_test_cleanup.rs"] pub(crate) mod claude_test_cleanup;
#[path = "plugins/headers_helper.rs"] pub(crate) mod headers_helper;
#[path = "plugins/url_marketplace.rs"] pub(crate) mod url_marketplace;
#[path = "plugins/entry_helper.rs"] pub(crate) mod entry_helper;
#[path = "plugins/reconcile.rs"] pub(crate) mod reconcile;
#[path = "plugins/builtin.rs"] pub(crate) mod builtin;
#[path = "plugins/managed_sync.rs"] pub(crate) mod managed_sync;
#[path = "plugins/install_join.rs"] pub(crate) mod install_join;
#[path = "plugins/dep_pins.rs"] pub(crate) mod dep_pins;
#[path = "plugins/app_state.rs"] pub(crate) mod app_state;
#[path = "plugins/hook_names.rs"] pub(crate) mod hook_names;
#[path = "plugins/grants.rs"] pub(crate) mod grants;

const CROSS: &str = "\u{2718}";
const TICK: &str = "\u{2714}";
const SCOPES: [&str; 3] = ["user", "project", "local"];
const RECORD_ORDER: [&str; 7] = ["scope", "projectPath", "installPath", "version", "installedAt", "lastUpdated", "gitCommitSha"];

#[derive(Default)]
pub(crate) struct Opts {
    pub pos: Vec<String>,
    vals: Vec<(&'static str, String)>,
    flags: Vec<&'static str>,
}

type Spec = (&'static str, &'static str, u8);

impl Opts {
    pub fn parse(args: &[String], table: &[Spec]) -> Opts {
        let mut out = Opts::default();
        let mut index = 0;
        let mut ended = false;
        while index < args.len() {
            let arg = &args[index];
            if !ended && arg == "--" {
                ended = true;
            } else if !ended && arg.len() > 1 && arg.starts_with('-') {
                let (name, inline) = match arg.split_once('=') {
                    Some((name, value)) if arg.starts_with("--") => (name, Some(value.to_string())),
                    _ => (arg.as_str(), None),
                };
                if let Some(&(_, canonical, kind)) = table.iter().find(|(spelling, _, _)| *spelling == name) {
                    match kind {
                        0 => out.flags.push(canonical),
                        1 => {
                            let value = inline.or_else(|| {
                                index += 1;
                                args.get(index).cloned()
                            });
                            out.vals.push((canonical, value.unwrap_or_default()));
                        }
                        _ => {
                            if let Some(value) = inline {
                                out.vals.push((canonical, value));
                            }
                            while index + 1 < args.len() && !args[index + 1].starts_with('-') {
                                index += 1;
                                out.vals.push((canonical, args[index].clone()));
                            }
                        }
                    }
                }
            } else {
                out.pos.push(arg.clone());
            }
            index += 1;
        }
        out
    }

    pub fn val(&self, name: &str) -> Option<&str> {
        self.vals.iter().rev().find(|(key, _)| *key == name).map(|(_, value)| value.as_str())
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        self.vals.iter().filter(|(key, _)| *key == name).map(|(_, value)| value.as_str()).collect()
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }

    fn arg(&self) -> &str {
        self.pos.first().map(String::as_str).unwrap_or("")
    }
}

const PLUGINS_ROOT: &str = "plugins";
const COWORK_PLUGINS_ROOT: &str = "cowork_plugins";

const COWORK_ENV: &str = "CLAUDE_CODE_USE_COWORK_PLUGINS";

pub(crate) const COWORK_SPEC: Spec = ("--cowork", "cowork", 0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PluginRoot {
    Plugins,
    CoworkPlugins,
}

impl PluginRoot {
    pub(crate) fn select(flag: bool, env: Option<bool>) -> PluginRoot {
        if flag || env == Some(true) {
            PluginRoot::CoworkPlugins
        } else {
            PluginRoot::Plugins
        }
    }

    pub(crate) fn dir_name(self) -> &'static str {
        match self {
            PluginRoot::Plugins => PLUGINS_ROOT,
            PluginRoot::CoworkPlugins => COWORK_PLUGINS_ROOT,
        }
    }

    pub(crate) fn dir(self, config_home: &Path) -> PathBuf {
        config_home.join(self.dir_name())
    }

    pub(crate) fn known_path(self, config_home: &Path) -> PathBuf {
        self.dir(config_home).join("known_marketplaces.json")
    }

    pub(crate) fn installed_path(self, config_home: &Path) -> PathBuf {
        self.dir(config_home).join("installed_plugins.json")
    }
}

static COWORK_FLAG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn set_cowork_plugins() {
    COWORK_FLAG.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn cowork_plugins() -> bool {
    COWORK_FLAG.load(std::sync::atomic::Ordering::SeqCst)
        || config::env_flag(COWORK_ENV) == Some(true)
}

pub(crate) fn plugin_root() -> PluginRoot {
    PluginRoot::select(cowork_plugins(), config::env_flag(COWORK_ENV))
}

pub(crate) fn plugins_dir() -> PathBuf {
    plugin_root().dir(&config::config_dir())
}

fn take_cowork(opts: &Opts) {
    if opts.flag("cowork") {
        set_cowork_plugins();
    }
}

pub(crate) fn known_path() -> PathBuf {
    plugin_root().known_path(&config::config_dir())
}

pub(crate) fn installed_path() -> PathBuf {
    plugin_root().installed_path(&config::config_dir())
}

const SNAPSHOT_LIMIT: usize = 1024 * 1024;

fn snapshot_path() -> PathBuf {
    plugins_dir().join(".catalog-dependencies.json")
}

#[derive(Clone, Debug, PartialEq)]
enum ManifestSnapshot {
    Absent,
    Present(Value),
}

#[derive(Clone, Debug, PartialEq)]
struct DependencySnapshot {
    catalog: Value,
    manifest: Option<ManifestSnapshot>,
}

fn parse_manifest_snapshot(entry: &Value) -> std::result::Result<Option<ManifestSnapshot>, String> {
    let Some(value) = entry.get("manifest") else { return Ok(None) };
    let object = value.as_object().ok_or("Invalid installed manifest snapshot")?;
    match object.get("present").and_then(Value::as_bool) {
        Some(false) if object.len() == 1 => Ok(Some(ManifestSnapshot::Absent)),
        Some(true) if object.len() == 2 => {
            let deps = object.get("dependencies").ok_or("Missing installed manifest dependencies")?;
            dependencies(&json!({"dependencies": deps}), &json!({}), "market")?;
            Ok(Some(ManifestSnapshot::Present(deps.clone())))
        }
        _ => Err("Invalid installed manifest snapshot".into()),
    }
}

fn merge_manifest_snapshots(saved: &mut Option<ManifestSnapshot>, other: Option<&ManifestSnapshot>) -> std::result::Result<(), String> {
    match (saved.as_mut(), other) {
        (None, None) => Ok(()),
        (None, Some(_)) | (Some(_), None) => Err("Conflicting known and unknown installed manifest provenance".into()),
        (Some(ManifestSnapshot::Absent), Some(ManifestSnapshot::Absent)) => Ok(()),
        (Some(ManifestSnapshot::Present(_)), Some(ManifestSnapshot::Absent)) => Ok(()),
        (Some(ManifestSnapshot::Absent), Some(ManifestSnapshot::Present(deps))) => {
            *saved = Some(ManifestSnapshot::Present(deps.clone()));
            Ok(())
        }
        (Some(ManifestSnapshot::Present(previous)), Some(ManifestSnapshot::Present(current))) => {
            let previous = previous.as_array_mut().ok_or("Invalid installed manifest dependencies")?;
            for dependency in current.as_array().ok_or("Invalid installed manifest dependencies")? {
                if !previous.contains(dependency) { previous.push(dependency.clone()); }
            }
            Ok(())
        }
    }
}

fn snapshot_key(id: &str, record: &Value) -> std::result::Result<Value, String> {
    let field = |key| record.get(key).and_then(Value::as_str)
        .filter(|value| !value.is_empty()).ok_or_else(|| format!("Invalid {key} for {id}"));
    let scope = field("scope")?;
    if !scope_valid(scope) { return Err(format!("Invalid scope for {id}")); }
    let project = if scope == "user" { Value::Null } else { json!(field("projectPath")?) };
    Ok(json!([id, field("installPath")?, field("version")?, scope, project, field("installedAt")?]))
}

fn read_snapshots() -> std::result::Result<Vec<Value>, String> {
    let path = snapshot_path();
    let metadata = match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.to_string()),
        Ok(metadata) if metadata.is_file() && metadata.len() <= SNAPSHOT_LIMIT as u64 => metadata,
        Ok(_) => return Err("Invalid catalog dependency snapshot store".into()),
    };
    let _ = metadata;
    let data = std::fs::read(&path).map_err(|error| error.to_string())?;
    if data.len() > SNAPSHOT_LIMIT { return Err("Catalog dependency snapshot store is too large".into()); }
    let entries: Vec<Value> = serde_json::from_slice(&data).map_err(|error| error.to_string())?;
    for (index, entry) in entries.iter().enumerate() {
        let key = entry.get("key").and_then(Value::as_array).filter(|key| key.len() == 6)
            .ok_or("Invalid catalog dependency snapshot key")?;
        if !key[..4].iter().all(|value| value.as_str().is_some_and(|s| !s.is_empty()))
            || !(key[4].is_null() || key[4].as_str().is_some_and(|s| !s.is_empty()))
            || !key[5].as_str().is_some_and(|s| !s.is_empty()) {
            return Err("Invalid catalog dependency snapshot key".into());
        }
        let scope = key[3].as_str().ok_or("Invalid dependency snapshot scope")?;
        if !scope_valid(scope) || (scope == "user") != key[4].is_null() {
            return Err("Invalid dependency snapshot scope".into());
        }
        let deps = entry.get("dependencies").ok_or("Missing catalog dependencies")?;
        dependencies(&json!({"dependencies": deps}), &json!({}), "market")?;
        parse_manifest_snapshot(entry)?;
        if entries[..index].iter().any(|prior| prior.get("key") == entry.get("key")) {
            return Err("Duplicate catalog dependency snapshot key".into());
        }
    }
    Ok(entries)
}

fn snapshot_for(id: &str, record: &Value) -> std::result::Result<Option<DependencySnapshot>, String> {
    let legacy = record.get("catalogDependencies").cloned();
    let entries = read_snapshots()?;
    let stored = match snapshot_key(id, record) {
        Ok(key) => entries.iter().find(|entry| entry.get("key") == Some(&key)),
        Err(_) => None,
    };
    if let Some(value) = &legacy {
        dependencies(&json!({"dependencies": value}), &json!({}), "market")?;
    }
    let catalog = stored.and_then(|entry| entry.get("dependencies"));
    if legacy.as_ref().zip(catalog).is_some_and(|(legacy, stored)| legacy != stored) {
        return Err(format!("Conflicting catalog snapshots for {id}"));
    }
    let manifest = stored.map(parse_manifest_snapshot).transpose()?.flatten();
    Ok(legacy.or_else(|| catalog.cloned()).map(|catalog| DependencySnapshot { catalog, manifest }))
}

fn snapshot_records() -> std::result::Result<Vec<(String, Value)>, String> {
    let path = installed_path();
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.to_string()),
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err("Invalid installed plugin registry".into()),
    }
    let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
    let mut root: Value = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    let Value::Object(plugins) = root.get_mut("plugins").ok_or("Invalid installed plugin registry")?.take() else {
        return Err("Invalid installed plugin registry".into());
    };
    let mut live = Vec::new();
    for (id, records) in plugins {
        let Value::Array(records) = records else { return Err("Invalid installed plugin records".into()) };
        live.extend(records.into_iter().map(|record| (id.clone(), record)));
    }
    Ok(live)
}

fn save_snapshot(id: &str, record: &Value, snapshot: &DependencySnapshot, pending: &[Value], fresh_artifact: bool) -> std::result::Result<(), String> {
    use crate::platform::OpenOptionsExt;
    dependencies(&json!({"dependencies": snapshot.catalog}), &json!({}), "market")?;
    if let Some(ManifestSnapshot::Present(deps)) = &snapshot.manifest {
        dependencies(&json!({"dependencies": deps}), &json!({}), "market")?;
    }
    let key = snapshot_key(id, record)?;
    let mut entries = read_snapshots()?;
    let live = snapshot_records()?;
    let existing = entries.iter().position(|entry| entry.get("key") == Some(&key));
    let mut manifest = snapshot.manifest.clone();
    let path = Path::new(record.get("installPath").and_then(Value::as_str).ok_or("Missing installed plugin path")?);
    if fresh_artifact {
        if manifest.is_none() { return Err("Fresh cache requires installed manifest provenance".into()); }
        if live.iter().any(|(_, peer)| peer.get("installPath").and_then(Value::as_str)
            .is_some_and(|peer_path| same_cache_path(path, Path::new(peer_path)))) {
            return Err(format!("Cannot replace provenance of a live installed artifact for {id}"));
        }
    }
    if let Some(index) = existing.filter(|_| !fresh_artifact) {
        if entries[index].get("dependencies") != Some(&snapshot.catalog) {
            return Err(format!("Conflicting catalog snapshots for {id}"));
        }
        let mut previous = parse_manifest_snapshot(&entries[index])?;
        merge_manifest_snapshots(&mut previous, manifest.as_ref())?;
        manifest = previous;
    }
    let mut shared = Vec::new();
    for (owner, peer) in &live {
        if owner != id { continue; }
        let peer_path = peer.get("installPath").and_then(Value::as_str).ok_or("Invalid installed plugin path")?;
        if !same_cache_path(path, Path::new(peer_path)) { continue; }
        if peer.get("version") != record.get("version") {
            return Err(format!("Conflicting installed artifact versions for {id}"));
        }
        let peer_key = snapshot_key(id, peer).ok();
        let stored = peer_key.as_ref().and_then(|key| entries.iter().find(|entry| entry.get("key") == Some(key)));
        let previous = stored.map(parse_manifest_snapshot).transpose()?.flatten();
        merge_manifest_snapshots(&mut manifest, previous.as_ref())?;
        if stored.is_some() {
            if let Some(key) = peer_key { shared.push(key); }
        }
    }
    let encoded = manifest.as_ref().map(|manifest| match manifest {
        ManifestSnapshot::Absent => json!({"present": false}),
        ManifestSnapshot::Present(deps) => json!({"present": true, "dependencies": deps}),
    });
    let mut changed = false;
    for entry in &mut entries {
        if entry.get("key") == Some(&key) || entry.get("key").is_some_and(|key| shared.contains(key)) {
            if fresh_artifact && entry.get("key") == Some(&key) && entry.get("dependencies") != Some(&snapshot.catalog) {
                entry["dependencies"] = snapshot.catalog.clone();
                changed = true;
            }
            if let Some(encoded) = &encoded {
                if entry.get("manifest") != Some(encoded) {
                    entry["manifest"] = encoded.clone();
                    changed = true;
                }
            }
        }
    }
    if existing.is_none() {
        let mut saved = json!({"key": key, "dependencies": snapshot.catalog});
        if let Some(encoded) = encoded { saved["manifest"] = encoded; }
        parse_manifest_snapshot(&saved)?;
        entries.push(saved);
        changed = true;
    }
    if !changed {
        sync_dir(&plugins_dir());
        return Ok(());
    }
    if serde_json::to_vec(&entries).map_err(|error| error.to_string())?.len() > SNAPSHOT_LIMIT {
        entries.retain(|entry| entry.get("key").is_some_and(|entry_key| {
            if entry_key == &key || pending.contains(entry_key) { return true; }
            let Some(parts) = entry_key.as_array() else { return true };
            live.iter().any(|(id, record)| {
                parts.first().and_then(Value::as_str) == Some(id.as_str())
                    && [("installPath", 1), ("version", 2), ("scope", 3), ("installedAt", 5)]
                        .iter().all(|(field, index)| record.get(*field).and_then(Value::as_str)
                            .is_none_or(|value| parts[*index].as_str() == Some(value)))
                    && (!matches!(record.get("scope").and_then(Value::as_str), Some("project" | "local"))
                        || record.get("projectPath").and_then(Value::as_str)
                            .is_none_or(|project| parts[4].as_str() == Some(project)))
            })
        }));
    }
    let bytes = serde_json::to_vec(&entries).map_err(|error| error.to_string())?;
    if bytes.len() > SNAPSHOT_LIMIT { return Err("Catalog dependency snapshot store is too large".into()); }
    std::fs::create_dir_all(plugins_dir()).map_err(|error| error.to_string())?;
    let temp = plugins_dir().join(format!(".catalog-dependencies.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(crate::platform::O_NOFOLLOW).open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, snapshot_path())
    })();
    if result.is_err() { let _ = std::fs::remove_file(&temp); }
    result.map_err(|error| error.to_string())?;
    sync_dir(&plugins_dir());
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
}

pub(crate) struct PluginStateLock {
    path: PathBuf,
    _file: std::fs::File,
}

impl Drop for PluginStateLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub(crate) fn lock_plugin_state() -> std::io::Result<PluginStateLock> {
    std::fs::create_dir_all(plugins_dir())?;
    let path = plugins_dir().join(".plugin-state.lock");
    loop {
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).open(&path)?;
        file.lock()?;
        let held = crate::platform::file_identity(&file)?;
        match crate::platform::link_identity(&path) {
            Ok(current) if current == held => {
                return Ok(PluginStateLock { path, _file: file });
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
}

fn read_manifest(root: &Path) -> std::result::Result<Option<Value>, String> {
    let path = root.join(".claude-plugin").join("plugin.json");
    let text = match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Cannot inspect {}: {error}", path.display())),
        Ok(meta) if meta.is_file() => std::fs::read_to_string(&path)
            .map_err(|error| format!("Cannot read {}: {error}", path.display()))?,
        Ok(_) => return Err(format!("Invalid plugin manifest at {}", path.display())),
    };
    let value: Value = serde_json::from_str(&text).map_err(|error| format!("Cannot parse {}: {error}", path.display()))?;
    if !value.is_object() {
        return Err(format!("Invalid plugin manifest at {}", path.display()));
    }
    Ok(Some(value))
}

fn optional_manifest(root: &Path) -> std::result::Result<Value, String> {
    Ok(read_manifest(root)?.unwrap_or_else(|| json!({})))
}

fn installed_manifest_snapshot(root: &Path) -> std::result::Result<ManifestSnapshot, String> {
    let Some(manifest) = read_manifest(root)? else { return Ok(ManifestSnapshot::Absent) };
    dependencies(&json!({}), &manifest, "market")?;
    Ok(ManifestSnapshot::Present(manifest.get("dependencies").cloned().unwrap_or_else(|| json!([]))))
}

fn manifest_snapshot_dependencies(saved: Option<&ManifestSnapshot>, observed: &ManifestSnapshot, market: &str, strict: bool, id: &str) -> std::result::Result<Vec<String>, String> {
    if strict && matches!(observed, ManifestSnapshot::Absent)
        && !matches!(saved, Some(ManifestSnapshot::Absent)) {
        return Err(format!("Installed manifest for {id} is missing and its dependency provenance is unavailable or previously present"));
    }
    let mut result = Vec::new();
    for manifest in [saved, Some(observed)].into_iter().flatten() {
        if let ManifestSnapshot::Present(deps) = manifest {
            for dependency in dependencies(&json!({"dependencies": deps}), &json!({}), market)? {
                if !result.contains(&dependency) { result.push(dependency); }
            }
        }
    }
    Ok(result)
}

fn capture_installed_manifest(snapshot: &mut DependencySnapshot, path: &Path, market: &str, id: &str) -> std::result::Result<Vec<String>, String> {
    let observed = installed_manifest_snapshot(path)?;
    let children = manifest_snapshot_dependencies(snapshot.manifest.as_ref(), &observed, market, true, id)?;
    // Reusing a legacy artifact cannot establish what its manifest used to be.
    if snapshot.manifest.is_some() {
        merge_manifest_snapshots(&mut snapshot.manifest, Some(&observed))?;
    }
    Ok(children)
}

fn retain_installed_manifest_observation(id: &str, record: &Value) -> std::result::Result<(), String> {
    let Some(mut snapshot) = snapshot_for(id, record)? else { return Ok(()) };
    if snapshot.manifest.is_none() { return Ok(()); }
    let path = record.get("installPath").and_then(Value::as_str).ok_or("Missing installed plugin path")?;
    let observed = installed_manifest_snapshot(Path::new(path))?;
    if matches!(observed, ManifestSnapshot::Present(_)) {
        merge_manifest_snapshots(&mut snapshot.manifest, Some(&observed))?;
        save_snapshot(id, record, &snapshot, &[], false)?;
    }
    Ok(())
}

pub(crate) fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

use crate::util::now_ms_i64 as now_ms;

pub(crate) fn cwd() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub(crate) fn enabled_plugin_bin_paths() -> Vec<PathBuf> {
    if crate::execution_policy::hardened() {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for (_, root, _) in crate::skills::installed_plugins_with_ids(&cwd()) {
        let bin = root.join("bin");
        if out.contains(&bin) {
            continue;
        }
        let text = bin.to_string_lossy();
        if !bin_path_usable(&text) {
            debug_note(&format!("Dropping plugin bin path with shell metacharacters: {text}"));
            continue;
        }
        match std::fs::metadata(&bin) {
            Ok(meta) if meta.is_dir() => out.push(bin),
            Ok(_) => {}
            Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => {}
            Err(error) => {
                debug_note(&format!("Keeping plugin bin path on PATH despite a failed stat ({}): {text}", errno_code(&error)));
                out.push(bin);
            }
        }
    }
    out
}

fn bin_path_usable(path: &str) -> bool {
    !path.contains([':', '"', '\'', '$', '`', '\\', '\n', '\r'])
}

fn read_object(path: &Path) -> Map<String, Value> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {}
        _ => return Map::new(),
    }
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| match value {
            Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default()
}

pub(crate) struct Staged {
    path: PathBuf,
    before: Option<Vec<u8>>,
    after: Vec<u8>,
}

pub(crate) fn commit(writes: &[Staged]) -> std::io::Result<()> {
    for (index, write) in writes.iter().enumerate() {
        let Err(error) = replace_file(&write.path, &write.after, write.before.as_deref()) else { continue };
        let mut failures = Vec::new();
        for done in writes[..index].iter().rev() {
            let restore = match &done.before {
                Some(before) => replace_file(&done.path, before, Some(&done.after)),
                None if read_regular(&done.path).is_ok_and(|now| now.as_deref() == Some(done.after.as_slice())) => {
                    std::fs::remove_file(&done.path)
                }
                None => Err(std::io::Error::other(format!("{} changed after it was written", done.path.display()))),
            };
            if let Err(restore) = restore {
                failures.push(format!("restoring {} failed: {restore}", done.path.display()));
            }
        }
        if !failures.is_empty() {
            return Err(std::io::Error::other(format!("{error}; {}", failures.join("; "))));
        }
        return Err(error);
    }
    // Installs, updates, removals and on/off switches all land here: the
    // Bash tool's snapshot owes a recheck of its plugin `bin/` PATH entries.
    crate::tools::bash::plugin_bins_changed();
    for write in writes {
        if write.path.file_name().is_some_and(|name| name == "settings.local.json") {
            if let Some(root) = write.path.parent().filter(|dir| dir.file_name().is_some_and(|name| name == ".claude")).and_then(Path::parent) {
                config::queue_local_settings_gitignore_rule(root);
            }
        }
    }
    Ok(())
}

fn replace_file(path: &Path, bytes: &[u8], expected: Option<&[u8]>) -> std::io::Result<()> {
    use crate::platform::OpenOptionsExt;
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if parent.file_name().is_some_and(|name| name == ".claude") {
        check_settings_folder("project", parent.parent().unwrap_or(Path::new(".")))?;
    }
    std::fs::create_dir_all(parent)?;
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("file");
    let mode = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Some(crate::platform::mode(&meta) & 0o7777),
        Ok(_) => return Err(not_regular(path)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let temp = parent.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true)
            .mode(mode.map_or(0o666, |mode| mode & 0o777 | 0o200))
            .custom_flags(crate::platform::O_NOFOLLOW).open(&temp)?;
        file.write_all(bytes)?;
        if let Some(mode) = mode {
            crate::platform::set_file_mode(&file, mode)?;
        }
        file.sync_all()?;
        drop(file);
        if parent.file_name().is_some_and(|name| name == ".claude") {
            check_settings_folder("project", parent.parent().unwrap_or(Path::new(".")))?;
        }
        if read_regular(path)?.as_deref() != expected {
            return Err(std::io::Error::other(format!("{} changed while it was being replaced; retry", path.display())));
        }
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result?;
    sync_dir(parent);
    Ok(())
}

fn not_regular(path: &Path) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{} is not a regular file", path.display()))
}

fn read_regular(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    use crate::platform::OpenOptionsExt;
    let mut file = match std::fs::OpenOptions::new().read(true).custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if crate::platform::errno(&error) == Some(libc::ELOOP) => return Err(not_regular(path)),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(not_regular(path));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

fn load_object(path: &Path) -> std::io::Result<(Option<Vec<u8>>, Map<String, Value>)> {
    let Some(bytes) = read_regular(path)? else { return Ok((None, Map::new())) };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(map)) => Ok((Some(bytes), map)),
        Ok(_) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{} must hold a JSON object", path.display()))),
        Err(error) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("Invalid JSON at {}: {error}", path.display()))),
    }
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

fn settings_path(scope: &str, cwd: &Path) -> PathBuf {
    match scope {
        "project" => cwd.join(".claude").join("settings.json"),
        "local" => config::local_settings_file(cwd),
        _ => config::config_dir().join("settings.json"),
    }
}

fn read_settings(scope: &str, cwd: &Path) -> Option<Map<String, Value>> {
    let path = settings_path(scope, cwd);
    path.exists().then(|| read_object(&path))
}

fn settings_load_warning(scope: &str, cwd: &Path) -> Option<String> {
    if !matches!(scope, "user" | "project" | "local") || (scope == "user" && cowork_plugins()) || (scope != "user" && config::settings_folder_in_downloads(cwd)) {
        return None;
    }
    let path = settings_path(scope, cwd);
    let why = match std::fs::read(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => "it could not be read".to_string(),
        Ok(bytes) => {
            let read = crate::managed_settings::read_settings_file(&path.display().to_string(), &String::from_utf8_lossy(&bytes));
            let stops: Vec<_> = read.errors.iter().filter(|error| error.stops()).collect();
            let first = stops.first()?;
            if first.path.is_empty() {
                "it is not a JSON object".to_string()
            } else {
                let others = stops.len() - 1;
                let tail = match others {
                    0 => "is".to_string(),
                    1 => "and 1 other value are".to_string(),
                    _ => format!("and {others} other values are"),
                };
                format!("its \"{}\" {tail} not valid", quoted_text(&first.path, 80))
            }
        }
    };
    Some(format!(
        "{} does not load ({why}), so Claude Code ignores the whole file, including anything this command wrote there. Fix the file, then run this command again if its change is missing. If a newer Claude Code wrote the file, update Claude Code instead.",
        crate::flags::display_text(&path.display().to_string(), 300)
    ))
}

fn with_settings_warning(message: String, scope: &str, cwd: &Path) -> String {
    match settings_load_warning(scope, cwd) {
        Some(warning) => format!("{message}\n\u{26a0} {warning}"),
        None => message,
    }
}

fn quoted_text(text: &str, max: usize) -> String {
    static QUOTE_LIKE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"[\p{Pi}\p{Pf}\x{201a}\x{201e}\x{201f}\x{2e32}\x{2e34}\x{2e41}\x{2e49}\x{2e42}\x{3003}\x{300c}-\x{300f}\x{fe41}-\x{fe44}\x{301d}-\x{301f}\x{275b}-\x{2760}\x{276e}\x{276f}\x{1f676}-\x{1f678}\x{2032}-\x{2037}\x{2057}\x{2b9}\x{2ba}\x{374}\x{2bd}-\x{2bf}\x{2c8}\x{2d2}\x{2d3}\x{2ca}\x{2ce}\x{2cf}\x{2dd}\x{2f4}-\x{2f6}\x{2ee}\x{b4}\x{384}\x{385}\x{1fbd}\x{1fbf}\x{1fcd}-\x{1fcf}\x{1fdd}-\x{1fdf}\x{1ffd}\x{1ffe}\x{5f3}\x{5f4}\x{559}-\x{55b}\x{7f4}\x{7f5}\x{a67f}\x{a78b}\x{a78c}\x{ff02}\x{ff07}\x{ff62}\x{ff63}]",
        )
        .expect("valid quote pattern")
    });
    QUOTE_LIKE.replace_all(&crate::flags::display_text(text, max), "").chars().map(|c| match c {
        '\u{2bb}' | '\u{2bc}' | '\'' => '\u{2019}',
        '"' => '\u{201d}',
        c => c,
    }).collect()
}

fn check_settings_folder(scope: &str, cwd: &Path) -> std::io::Result<()> {
    if scope != "user" {
        let folder = settings_path(scope, cwd).parent().map(Path::to_path_buf).unwrap_or_else(|| cwd.join(".claude"));
        match std::fs::symlink_metadata(&folder) {
            Ok(meta) if meta.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,
                format!("Refusing to write settings through {}: it is not a real folder", folder.display()))),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn stage_settings(scope: &str, cwd: &Path, change: impl FnOnce(&mut Map<String, Value>) -> std::io::Result<bool>) -> std::io::Result<Option<Staged>> {
    check_settings_folder(scope, cwd)?;
    let path = settings_path(scope, cwd);
    let (before, settings) = load_object(&path)?;
    let mut settings = config::settings_for_write(settings);
    if !change(&mut settings)? {
        return Ok(None);
    }
    let after = format!("{}\n", pretty(&Value::Object(settings))).into_bytes();
    Ok(Some(Staged { path, before, after }))
}

pub(crate) fn stage_enabled(scope: &str, cwd: &Path, change: impl FnOnce(&mut Map<String, Value>)) -> std::io::Result<Staged> {
    let path = settings_path(scope, cwd);
    let staged = stage_settings(scope, cwd, |settings| {
        let mut table = match settings.get("enabledPlugins") {
            None => Map::new(),
            Some(Value::Object(table)) => table.clone(),
            Some(_) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,
                format!("enabledPlugins at {} must be an object", path.display()))),
        };
        change(&mut table);
        settings.insert("enabledPlugins".into(), Value::Object(table));
        Ok(true)
    })?;
    staged.ok_or_else(|| std::io::Error::other("Missing settings change"))
}

fn edit_enabled(scope: &str, cwd: &Path, change: impl FnOnce(&mut Map<String, Value>)) -> std::io::Result<()> {
    commit(&[stage_enabled(scope, cwd, change)?])
}

pub(crate) fn settle_failed_fetch(scope: &str) {
    let staged = stage_settings(scope, &cwd(), |settings| {
        if !settings.contains_key("enabledPlugins") {
            settings.insert("enabledPlugins".into(), Value::Object(Map::new()));
            *settings = config::settings_for_write(std::mem::take(settings));
        }
        Ok(true)
    });
    if let Ok(Some(staged)) = staged {
        let _ = commit(&[staged]);
    }
}

fn resolve_for_install(arg: &str, scope: &str) -> std::result::Result<Resolved, (String, &'static str)> {
    resolve_with(arg, refresh_before_scoped_install).inspect_err(|(_, code)| {
        // A plugin the lookup did not find, or a Directory that is off or
        // could not be read, fails before anything is fetched.
        if !matches!(*code, "not_found" | "invalid_entry" | "directory_off" | "directory_not_in_session" | "directory_unavailable" | "plugin_policy_blocked" | "marketplace_policy_blocked" | "engine_range") {
            settle_failed_fetch(scope);
        }
    })
}

pub(crate) fn read_known() -> Map<String, Value> {
    read_object(&known_path())
}

pub(crate) fn declared_by_policy(name: &str, source: &Value) -> bool {
    let Some(policy) = crate::managed_settings::resolve() else { return false };
    let declared = policy.get("extraKnownMarketplaces").and_then(|entries| entries.get(name)).and_then(|entry| entry.get("source"));
    declared.is_some_and(|declared| crate::skills::same_marketplace_source(source, declared))
        || policy.get("strictKnownMarketplaces").and_then(Value::as_array).is_some_and(|entries| entries.iter().any(|entry| install_policy::strict_entry_admits(source, entry)))
}

pub(crate) fn known_catalog(entry: &Value) -> Option<Value> {
    known_manifest(entry)
}

fn read_installed() -> Map<String, Value> {
    match read_object(&installed_path()).remove("plugins") {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

pub(crate) fn load_installed_state() -> std::io::Result<(Option<Vec<u8>>, Map<String, Value>)> {
    let (before, mut root) = load_object(&installed_path())?;
    let plugins = match root.shift_remove("plugins") {
        Some(Value::Object(map)) => map,
        None if before.is_none() => Map::new(),
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid installed plugin registry")),
    };
    Ok((before, plugins))
}

fn load_installed() -> std::io::Result<Map<String, Value>> {
    load_installed_state().map(|(_, plugins)| plugins)
}

fn ordered_record(record: &Value) -> Value {
    let Some(map) = record.as_object() else { return record.clone() };
    let mut out = Map::new();
    for key in RECORD_ORDER {
        if let Some(value) = map.get(key) {
            out.insert(key.into(), value.clone());
        }
    }
    for (key, value) in map {
        if !out.contains_key(key) {
            out.insert(key.clone(), value.clone());
        }
    }
    Value::Object(out)
}

fn write_installed(plugins: &Map<String, Value>, fresh: Option<(&str, usize)>) -> std::io::Result<()> {
    commit(&[stage_installed(plugins, fresh)?])
}

fn stage_installed(plugins: &Map<String, Value>, fresh: Option<(&str, usize)>) -> std::io::Result<Staged> {
    let (before, mut root) = load_object(&installed_path())?;
    if before.is_some() && !root.get("plugins").is_some_and(Value::is_object) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid installed plugin registry"));
    }
    let text = installed_text(plugins, fresh)?;
    let generated: Value = serde_json::from_str(&text).map_err(std::io::Error::other)?;
    root.insert("version".into(), json!(2));
    root.insert("plugins".into(), generated["plugins"].clone());
    Ok(Staged { path: installed_path(), before, after: pretty(&Value::Object(root)).into_bytes() })
}

pub(crate) fn stage_installed_from(plugins: &Map<String, Value>, fresh: Option<(&str, usize)>, before: &Option<Vec<u8>>) -> std::io::Result<Staged> {
    let staged = stage_installed(plugins, fresh)?;
    if &staged.before != before {
        return Err(std::io::Error::other("Installed plugin registry changed; retry"));
    }
    Ok(staged)
}

fn installed_text(plugins: &Map<String, Value>, fresh: Option<(&str, usize)>) -> std::io::Result<String> {
    let mut out = Map::new();
    let pending: Vec<Value> = plugins.iter().flat_map(|(id, records)|
        records.as_array().into_iter().flatten().filter_map(move |record| snapshot_key(id, record).ok())).collect();
    for (id, records) in plugins {
        let mut list = Vec::new();
        let records = records.as_array().ok_or_else(|| std::io::Error::other(format!("Invalid installed records for {id}")))?;
        for (index, record) in records.iter().enumerate() {
            let mut record = if fresh == Some((id.as_str(), index)) { record.clone() } else { ordered_record(record) };
            if record.get("catalogDependencies").is_some() {
                let snapshot = snapshot_for(id, &record).map_err(std::io::Error::other)?
                    .ok_or_else(|| std::io::Error::other("Missing catalog dependency snapshot"))?;
                save_snapshot(id, &record, &snapshot, &pending, false).map_err(std::io::Error::other)?;
                if let Some(object) = record.as_object_mut() {
                    object.shift_remove("catalogDependencies");
                }
            }
            list.push(record);
        }
        out.insert(id.clone(), Value::Array(list));
    }
    let (_, mut root) = load_object(&installed_path())?;
    root.insert("version".into(), json!(2));
    root.insert("plugins".into(), Value::Object(out));
    Ok(pretty(&Value::Object(root)))
}

fn safe_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
}

pub(crate) fn mark_orphaned(path: &str, remaining: &Map<String, Value>) {
    let still_used = remaining.values().filter_map(Value::as_array).flatten()
        .any(|record| record.get("installPath").and_then(Value::as_str)
            .is_some_and(|used| same_cache_path(Path::new(used), Path::new(path))));
    if still_used {
        return;
    }
    let path = Path::new(path);
    if !path.starts_with(plugins_dir().join("cache")) {
        return;
    }
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()) {
        let _ = std::fs::write(path.join(".orphaned_at"), now_ms().to_string());
    }
}

struct Report {
    json: bool,
    head: Value,
}

impl Report {
    fn new(json: bool, head: Value) -> Report {
        Report { json, head }
    }

    fn line(&self, extra: Value) {
        let mut object = self.head.as_object().cloned().unwrap_or_default();
        if let Value::Object(extra) = extra {
            object.extend(extra);
        }
        println!("{}", Value::Object(object));
    }
}

use crate::util::counted as plural;

pub(crate) fn error_code(message: &str) -> &'static str {
    let matches = |pattern: &str| regex::Regex::new(pattern).expect("valid regex").is_match(message);
    if matches(r"(?i)ENOTFOUND|ECONNREFUSED|EAI_AGAIN|ETIMEDOUT|ECONNRESET|network|Could not resolve|Connection refused|timed out") {
        "error_network"
    } else if matches(r"(?i)(?-u:\b)404(?-u:\b)|not found|does not exist|no such plugin") {
        "error_not_found"
    } else if matches(r"(?i)(?-u:\b)40[13](?-u:\b)|EACCES|EPERM|permission denied|unauthorized") {
        "error_permission"
    } else if matches(r"(?i)blocked by your organization'?s policy|required by your organization")
        || matches(r"(?i)(?:the command|it|nothing) was not run|nothing was run|command that installs it was not run|is ignored inside a Claude Code session|Command-sourced plugins are disabled|not supported on Windows yet")
    {
        "error_policy"
    } else if matches(r"(?i)invalid|malformed|schema|validation|parse error") {
        "error_validation"
    } else {
        "error_unknown"
    }
}

fn marketplace_failure_code(message: &str) -> &'static str {
    if message.starts_with("Marketplace '") && message.contains("' not found") {
        "not_configured"
    } else if message.starts_with("Marketplace file not found at ") {
        "manifest_missing"
    } else if message.starts_with("Failed to parse marketplace file at ") {
        "manifest_invalid"
    } else if message.contains(crate::startup_guards::GIT_NOT_INSTALLED) {
        "git_missing"
    } else if message.contains("Git clone timed out after ") {
        "clone_timed_out"
    } else if message.starts_with("HTTP 401 error while downloading marketplace from ") || message.contains(": HTTP 401 error while downloading marketplace from ")
        || message.starts_with("HTTP 403 error while downloading marketplace from ") || message.contains(": HTTP 403 error while downloading marketplace from ")
    {
        "download_refused"
    } else if message.starts_with("HTTP 404 error while downloading marketplace from ") || message.contains(": HTTP 404 error while downloading marketplace from ") {
        "download_not_found"
    } else if message.starts_with("Invalid marketplace schema from URL: ") || message.contains(": Invalid marketplace schema from URL: ") {
        "manifest_invalid"
    } else if message.starts_with("Failed to finalize marketplace cache.") {
        "cache_not_finalized"
    } else if message.starts_with("Marketplace source '") && message.contains("' is blocked by enterprise policy.") {
        "source_blocked_by_policy"
    } else if message.starts_with("Source path does not exist: ") {
        "source_missing"
    } else {
        error_code(message)
    }
}

fn scope_valid(scope: &str) -> bool {
    SCOPES.contains(&scope)
}

pub(crate) fn project_path(scope: &str, cwd: &Path) -> Option<String> {
    (!matches!(scope, "user" | "managed")).then(|| cwd.to_string_lossy().into_owned())
}

pub(crate) fn record_matches(record: &Value, scope: &str, project: Option<&str>) -> bool {
    record.get("scope").and_then(Value::as_str) == Some(scope)
        && (matches!(scope, "user" | "managed") || record.get("projectPath").and_then(Value::as_str) == project)
}

#[derive(Clone)]
enum Source {
    Directory(String),
    File(String),
    Git { url: String, reference: Option<String> },
    Github { repo: String, reference: Option<String> },
    Url(String),
}

impl Source {
    fn to_json(&self) -> Value {
        match self {
            Source::Directory(path) => json!({"source": "directory", "path": path}),
            Source::File(path) => json!({"source": "file", "path": path}),
            Source::Git { url, reference } => match reference {
                Some(reference) => json!({"source": "git", "url": url, "ref": reference}),
                None => json!({"source": "git", "url": url}),
            },
            Source::Github { repo, reference } => match reference {
                Some(reference) => json!({"source": "github", "repo": repo, "ref": reference}),
                None => json!({"source": "github", "repo": repo}),
            },
            Source::Url(url) => json!({"source": "url", "url": url}),
        }
    }

    fn from_json(value: &Value) -> Option<Source> {
        let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_string);
        Some(match value.get("source")?.as_str()? {
            "directory" => Source::Directory(text("path")?),
            "file" => Source::File(text("path")?),
            "git" => Source::Git { url: text("url")?, reference: text("ref") },
            "github" => Source::Github { repo: text("repo")?, reference: text("ref") },
            "url" => Source::Url(text("url")?),
            _ => return None,
        })
    }

    fn label(&self) -> String {
        match self {
            Source::Directory(path) => format!("dir:{path}"),
            Source::File(path) => format!("file:{path}"),
            Source::Git { url, reference: Some(reference) } => format!("git:{url}#{reference}"),
            Source::Git { url, .. } => format!("git:{url}"),
            Source::Github { repo, reference: Some(reference) } => format!("github:{repo}#{reference}"),
            Source::Github { repo, .. } => format!("github:{repo}"),
            Source::Url(url) => format!("url:{url}"),
        }
    }

    fn shown(&self) -> String {
        let pinned = |reference: &Option<String>| reference.as_ref().map(|reference| format!("@{reference}")).unwrap_or_default();
        match self {
            Source::Directory(path) => format!("dir:{path}"),
            Source::File(path) => format!("file:{path}"),
            Source::Git { url, reference } => format!("git:{url}{}", pinned(reference)),
            Source::Github { repo, reference } => format!("github:{repo}{}", pinned(reference)),
            Source::Url(url) => url.clone(),
        }
    }

    fn canonical(&self) -> Value {
        if let Source::Git { url, reference } = self {
            let repo = url
                .strip_prefix("https://github.com/")
                .or_else(|| url.strip_prefix("git@github.com:"))
                .map(|rest| rest.trim_end_matches(".git"))
                .filter(|rest| rest.split('/').count() == 2);
            if let Some(repo) = repo {
                return Source::Github { repo: repo.to_string(), reference: reference.clone() }.to_json();
            }
        }
        self.to_json()
    }

    fn clone_url(&self) -> Option<(String, Option<String>)> {
        match self {
            Source::Git { url, reference } => Some((url.clone(), reference.clone())),
            Source::Github { repo, reference } => Some((format!("https://github.com/{repo}.git"), reference.clone())),
            _ => None,
        }
    }
}

const INVALID_SOURCE: &str = "Invalid marketplace source format. Try: owner/repo, https://..., or ./path";

fn parse_source(input: &str, cwd: &Path) -> std::result::Result<Option<Source>, String> {
    let input = input.trim();
    let scp = regex::Regex::new(r"^([a-zA-Z0-9._-]+@[^:]+:.+?(?:\.git)?)(#(.+))?$").expect("valid regex");
    if let Some(captures) = scp.captures(input) {
        return Ok(Some(Source::Git {
            url: captures[1].to_string(),
            reference: captures.get(3).map(|m| m.as_str().to_string()),
        }));
    }
    if (input.starts_with("ssh://") || input.starts_with("git+ssh://")) && git_env::bitbucket_ssh(input) {
        let (url, reference) = input.split_once('#').map_or((input, None), |(url, branch)| (url, Some(branch.to_string())));
        return Ok(Some(Source::Git { url: url.to_string(), reference }));
    }
    if input.starts_with("http://") || input.starts_with("https://") {
        let (url, reference) = match input.split_once('#') {
            Some((url, reference)) => (url.to_string(), Some(reference.to_string())),
            None => (input.to_string(), None),
        };
        if url.ends_with(".git") || url.contains("/_git/") {
            return Ok(Some(Source::Git { url, reference }));
        }
        if let Some(rest) = url.split_once("://").map(|(_, rest)| rest) {
            let (host, path) = rest.split_once('/').map(|(host, path)| (host, format!("/{path}"))).unwrap_or((rest, String::new()));
            if host.eq_ignore_ascii_case("github.com") || host.eq_ignore_ascii_case("www.github.com") {
                let trimmed = url.trim_end_matches(['/', '?', '#']);
                let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
                if segments.len() >= 2 {
                    let url = if trimmed.ends_with(".git") { trimmed.to_string() } else { format!("{trimmed}.git") };
                    return Ok(Some(Source::Git { url, reference }));
                }
            }
        }
        if let Some(url) = gitlab_clone_url(&url) {
            return Ok(Some(Source::Git { url, reference }));
        }
        return Ok(Some(Source::Url(url)));
    }
    if input.starts_with("./") || input.starts_with("../") || input.starts_with('/') || input.starts_with('~') {
        let expanded = match input.strip_prefix('~') {
            Some(rest) => format!("{}{rest}", dirs::home_dir().unwrap_or_default().display()),
            None => input.to_string(),
        };
        let path = normalize(&cwd.join(expanded));
        let shown = path.display().to_string();
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(format!("Path does not exist: {shown}")),
            Err(error) => return Err(format!("Cannot access path: {shown} ({error})")),
        };
        return if meta.is_file() {
            if shown.ends_with(".json") {
                Ok(Some(Source::File(shown)))
            } else {
                Err(format!("File path must point to a .json file (marketplace.json), but got: {shown}"))
            }
        } else if meta.is_dir() {
            Ok(Some(Source::Directory(shown)))
        } else {
            Err(format!("Path is neither a file nor a directory: {shown}"))
        };
    }
    if input.contains('/') && !input.starts_with('@') {
        if input.contains(':') {
            return Ok(None);
        }
        let (repo, reference) = match input.find(['#', '@']) {
            Some(at) => (&input[..at], Some(input[at + 1..].to_string())),
            None => (input, None),
        };
        let shorthand = regex::Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9._-]+$").expect("valid regex");
        if !shorthand.is_match(repo) {
            return Err(format!(
                "'{input}' is not a valid GitHub owner/repo shorthand. For a git repo, use the full https:// clone URL from your host (typically ending in .git \u{2014} some hosts like Azure DevOps omit it). For a hosted marketplace.json, use its https:// URL. For a local path, use ./ or an absolute path."
            ));
        }
        return Ok(Some(Source::Github { repo: repo.to_string(), reference: reference.filter(|value| !value.is_empty()) }));
    }
    Ok(None)
}

fn gitlab_clone_url(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_lowercase();
    let mut host = host.trim_end_matches('.');
    while let Some(rest) = host.strip_prefix("www.") {
        host = rest;
    }
    if host != "gitlab.com" || url.contains(['\t', '\n', '\r']) || authority_has_backslash(url) {
        return None;
    }
    let segments: Vec<&str> = parsed.path().split('/').filter(|segment| !segment.is_empty()).collect();
    let start = url.find("://")? + 3;
    let raw_path = url[start..].find('/').map_or("", |at| &url[start + at..]).trim_end_matches('/');
    if segments.len() < 2 || raw_path != format!("/{}", segments.join("/")) {
        return None;
    }
    let decoded = segments.iter().map(|segment| decode_component(segment)).collect::<Option<Vec<_>>>()?;
    if decoded[0] == "api" || decoded.iter().any(|segment| segment == "-") {
        return None;
    }
    let trimmed = url.trim_end_matches('/');
    Some(if trimmed.ends_with(".git") { trimmed.to_string() } else { format!("{trimmed}.git") })
}

fn authority_has_backslash(url: &str) -> bool {
    let url: String = url.trim_start_matches(|ch: char| ch <= ' ').chars().filter(|ch| !matches!(ch, '\t' | '\n' | '\r')).collect();
    let Some(at) = url.find("://") else { return false };
    let mut rest = &url[at + 3..];
    if matches!(url[..at].to_ascii_lowercase().as_str(), "http" | "https" | "ws" | "wss" | "ftp") {
        let slashes = rest.len() - rest.trim_start_matches(['/', '\\']).len();
        if rest[..slashes].contains('\\') {
            return true;
        }
        rest = &rest[slashes..];
    }
    rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())].contains('\\')
}

fn decode_component(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let hex = text.get(at + 1..at + 3).filter(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn kind_of(value: Option<&Value>) -> &'static str {
    match value {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}

fn marketplace_issues(value: &Value, new_name: bool) -> Vec<String> {
    let mut issues = Vec::new();
    let expect = |issues: &mut Vec<String>, path: &str, want: &str, got: Option<&Value>| {
        issues.push(format!("{path}: Invalid input: expected {want}, received {}", kind_of(got)));
    };
    match value.get("name") {
        Some(Value::String(name)) => {
            if new_name {
                issues.extend(new_name_issues(name).into_iter().map(|issue| format!("name: {issue}")));
            }
        }
        other => expect(&mut issues, "name", "string", other),
    }
    match value.get("owner") {
        Some(Value::Object(owner)) => {
            if !owner.get("name").is_some_and(Value::is_string) {
                expect(&mut issues, "owner.name", "string", owner.get("name"));
            }
        }
        other => expect(&mut issues, "owner", "object", other),
    }
    match value.get("plugins") {
        Some(Value::Array(plugins)) => {
            for (index, plugin) in plugins.iter().enumerate() {
                if !plugin.get("name").is_some_and(Value::is_string) {
                    expect(&mut issues, &format!("plugins.{index}.name"), "string", plugin.get("name"));
                }
                if !plugin.get("source").is_some_and(|source| source.is_string() || source.is_object()) {
                    issues.push(format!("plugins.{index}.source: Invalid input"));
                }
            }
        }
        other => expect(&mut issues, "plugins", "array", other),
    }
    issues
}

fn load_manifest_file(path: &Path) -> std::result::Result<Value, String> {
    parse_manifest_file(path, false)
}

pub(crate) fn valid_official_checkout(root: &Path) -> bool {
    load_manifest_file(&root.join(".claude-plugin/marketplace.json"))
        .is_ok_and(|catalog| catalog["name"] == crate::official_marketplace::NAME)
}

fn load_added_manifest(path: &Path) -> std::result::Result<Value, String> {
    parse_manifest_file(path, true)
}

fn parse_manifest_file(path: &Path, new_name: bool) -> std::result::Result<Value, String> {
    let shown = path.display();
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(format!("Marketplace file not found at {shown}")),
        Err(error) => return Err(format!("Failed to read marketplace file at {shown}: {error}")),
    };
    let value: Value = serde_json::from_str(&text).map_err(|error| {
        format!("Failed to parse marketplace file at {shown}: Invalid JSON in {shown}: {}", crate::plugin_validate::json_error(&text, &error))
    })?;
    let issues = marketplace_issues(&value, new_name);
    if !issues.is_empty() {
        return Err(format!("Failed to parse marketplace file at {shown}: Invalid schema: {shown} {}", issues.join(", ")));
    }
    Ok(value)
}

const RESERVED_FOR: [(&str, &str); 11] = [
    ("inline", "--plugin-dir session plugins"),
    ("builtin", "built-in plugins"),
    ("skills-dir", "plugins auto-loaded from .claude/skills/"),
    ("synced", "plugins synced from your claude.ai account"),
    ("claude-plugin-test", "plugins loaded by claude plugin test"),
    ("npm", "plugins installed from an npm registry (`<package>@npm`); remove this marketplace and add it again under another name"),
    ("pip", "plugins installed from a Python package index (reserved; not yet available)"),
    ("uv", "plugins installed from a Python package index through uv (reserved; not yet available)"),
    ("cargo", "plugins installed from a Rust crate registry (reserved; not yet available)"),
    ("github", "plugins installed straight from a GitHub repository (`<owner>/<repo>@github`; reserved; not yet available)"),
    ("gh", "plugins installed straight from a GitHub repository (reserved; not yet available)"),
];

fn new_name_issues(name: &str) -> Vec<String> {
    let mut issues = Vec::new();
    if name.is_empty() {
        issues.push("Marketplace must have a name".to_string());
    }
    if name.contains(' ') {
        issues.push("Marketplace name cannot contain spaces. Use kebab-case (e.g., \"my-marketplace\")".to_string());
    }
    if name.chars().any(|c| c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) {
        issues.push("Marketplace name cannot contain control or bidirectional-formatting characters".to_string());
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name == "." {
        issues.push("Marketplace name cannot contain path separators (/ or \\), \"..\" sequences, or be \".\"".to_string());
    }
    if impersonates(name) {
        issues.push("Marketplace name impersonates an official Anthropic/Claude marketplace".to_string());
    }
    let lower = name.to_lowercase();
    if let Some((_, what)) = RESERVED_FOR.iter().find(|(reserved, _)| *reserved == lower) {
        issues.push(format!("Marketplace name \"{lower}\" is reserved for {what}"));
    }
    issues
}

pub(crate) fn impersonates(name: &str) -> bool {
    if RESERVED_MARKETPLACES.contains(&name.to_lowercase().as_str()) {
        return false;
    }
    let official = "official[^a-z0-9]*(?:anthropic|claude)|(?:anthropic|claude)[^a-z0-9]*official";
    let leading = |words: &str| regex::Regex::new(&format!("(?i)(?:{official}|^(?:anthropic|claude)[^a-z0-9]*(?:{words}))")).expect("valid regex");
    let words = "marketplace|plugins|official|directory|directories";
    let lead = leading(words);
    if name.chars().any(|c| !(' '..='~').contains(&c)) || leading("marketplace|plugins|official").is_match(name) || lead.is_match(name) {
        return true;
    }
    let trimmed = regex::Regex::new("(?i)^[^a-z0-9]+").expect("valid regex").replace(name, "");
    if lead.is_match(&trimmed) {
        return true;
    }
    let squashed: String = name.chars().filter(char::is_ascii_alphanumeric).collect();
    if regex::Regex::new("(?i)official(?:anthropic|claude)|(?:anthropic|claude)official").expect("valid regex").is_match(&squashed) {
        return true;
    }
    let whole = regex::Regex::new(&format!("(?i)^(?:anthropic|claude)(?:{words})s?$")).expect("valid regex");
    let mut joined = String::new();
    for part in name.split(|c: char| !c.is_ascii_alphanumeric()).filter(|part| !part.is_empty()) {
        joined.push_str(part);
        if whole.is_match(&joined) {
            return true;
        }
        if joined.len() > 21 {
            break;
        }
    }
    false
}

pub(crate) fn github_repo(text: &str) -> Option<String> {
    let github = |host: &str, ssh: bool| {
        let host = host.to_ascii_lowercase();
        let host = host.trim_start_matches("www.");
        host == "github.com" || (ssh && host == "ssh.github.com")
    };
    let path = if let Some(at) = text.find("://") {
        let url = reqwest::Url::parse(text).ok()?;
        let ssh = matches!(url.scheme(), "ssh" | "git+ssh");
        if !matches!(url.scheme(), "https" | "http" | "git" | "git+https" | "git+http" | "git+ssh" | "ssh") || !github(url.host_str()?, ssh) {
            return None;
        }
        let rest = &text[at + 3..];
        let slash = rest.find(['/', '?', '#'])?;
        if rest.as_bytes()[slash] != b'/' {
            return None;
        }
        rest[slash + 1..].split(['?', '#']).next().unwrap_or("").to_string()
    } else if let Some(colon) = text.find(':') {
        if text[..colon].contains('/') || !github(&text[text[..colon].find('@').map_or(0, |at| at + 1)..colon], true) {
            return None;
        }
        text[colon + 1..].trim_start_matches('/').to_string()
    } else {
        text.to_string()
    };
    let path = path.strip_suffix('/').unwrap_or(&path);
    let path = if path.to_ascii_lowercase().ends_with(".git") { &path[..path.len() - 4] } else { path };
    static REPO: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").expect("valid regex"));
    REPO.is_match(path).then(|| path.to_ascii_lowercase())
}

fn reserved_source_refusal(name: &str, source: &Value) -> Option<String> {
    if !RESERVED_MARKETPLACES.contains(&name.to_lowercase().as_str()) {
        return None;
    }
    if anthropic_source(source) {
        return None;
    }
    let text = |key: &str| source.get(key).and_then(Value::as_str);
    match (text("source"), text("repo"), text("url")) {
        (Some("github"), _, _) | (Some("git"), _, Some(_)) => Some(format!(
            "The name '{name}' is reserved for official Anthropic marketplaces. Only repositories from 'github.com/anthropics/' can use this name."
        )),
        _ => Some(format!(
            "The name '{name}' is reserved for official Anthropic marketplaces and can only be used with GitHub sources from the 'anthropics' organization."
        )),
    }
}

fn anthropic_source(source: &Value) -> bool {
    let text = |key: &str| source.get(key).and_then(Value::as_str);
    let official = |repo: Option<String>| repo.is_some_and(|repo| repo.starts_with("anthropics/"));
    match text("source") {
        Some("github") => text("repo").is_some_and(|repo| !repo.contains(':') && official(github_repo(repo))),
        Some("git") => text("url").is_some_and(|url| url.trim().contains(':') && official(github_repo(url.trim()))),
        _ => false,
    }
}

fn manifest_path(entry: &Value) -> PathBuf {
    let source = entry.get("source");
    if source.and_then(|source| source.get("source")).and_then(Value::as_str) == Some("file") {
        if let Some(path) = source.and_then(|source| source.get("path")).and_then(Value::as_str) {
            return PathBuf::from(path);
        }
    }
    let location = Path::new(entry.get("installLocation").and_then(Value::as_str).unwrap_or(""));
    if std::fs::metadata(location).is_ok_and(|metadata| metadata.is_file()) {
        return location.to_path_buf();
    }
    location.join(".claude-plugin").join("marketplace.json")
}

fn known_manifest(entry: &Value) -> Option<Value> {
    load_manifest_file(&manifest_path(entry)).ok()
}

fn in_place(entry: &Value) -> bool {
    matches!(
        entry.get("source").and_then(|source| source.get("source")).and_then(Value::as_str),
        Some("directory" | "file")
    )
}

const LOCATION_SUSPECT: &str = "is on a network drive, has \".\" or \"..\" in its path, or couldn't be checked";

fn location_refused(location: &str) -> String {
    format!("Marketplace directory refused: its recorded location {location} {LOCATION_SUSPECT}. Re-add the marketplace (one added from a folder or file must be re-added from a copy on this computer), or, to trust a folder on a network drive, declare it under extraKnownMarketplaces in user or managed settings.")
}

fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|segment| segment == "." || segment == "..")
}

fn network_shaped(path: &str) -> bool {
    use crate::bash_guards::worktree::paths as p;
    static DEVICE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)^[\\/](GLOBAL\?\?|GLOBALROOT|DosDevices|Device)[\\/]").expect("device pattern")
    });
    if p::unc_shape(path) || p::automount(path) || DEVICE.is_match(path) {
        return true;
    }
    if !path.starts_with('/') {
        return false;
    }
    let mut parts: Vec<String> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_lowercase()),
        }
    }
    match parts.first().map(String::as_str) {
        Some("network") => true,
        Some("net") => parts.len() == 1,
        Some(".vol" | ".file" | ".nofollow" | ".resolve") => true,
        _ => false,
    }
}

fn on_network(absolute: &Path) -> bool {
    if network_shaped(&absolute.to_string_lossy()) || !absolute.is_absolute() {
        return true;
    }
    let mut current = absolute;
    loop {
        match crate::platform::canonicalize(current) {
            Ok(real) => return network_shaped(&real.to_string_lossy()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound || crate::platform::errno(&error) == Some(libc::ENOTDIR) => {}
            Err(_) => return true,
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => return false,
        }
    }
}

fn walk_reaches_network(root: &Path, tail: &str) -> bool {
    let mut current = root.to_path_buf();
    for segment in tail.split('/').filter(|segment| !segment.is_empty()) {
        current.push(segment);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return crate::platform::canonicalize(&current).map_or(true, |real| network_shaped(&real.to_string_lossy()));
            }
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

fn local_source_root(entry: &Value) -> Option<PathBuf> {
    let source = entry.get("source")?;
    let path = source.get("path")?.as_str()?;
    let root = match source.get("source")?.as_str()? {
        "directory" => PathBuf::from(path),
        "file" => {
            let parent = Path::new(path).parent()?;
            if parent.file_name()? != ".claude-plugin" {
                return None;
            }
            parent.parent()?.to_path_buf()
        }
        _ => return None,
    };
    (root.is_absolute() && !has_dot_segment(path)).then_some(root)
}

fn location_suspect(location: &str, entry: &Value) -> bool {
    if location.trim().is_empty() {
        return true;
    }
    let absolute = normalize(&cwd().join(location));
    let mut roots = vec![plugins_dir()];
    if let Some(cache) = std::env::var_os("CLAUDE_CODE_PLUGIN_CACHE_DIR").filter(|dir| !dir.is_empty()) {
        roots.push(normalize(&cwd().join(cache)));
    }
    if let Some(seeds) = std::env::var_os("CLAUDE_CODE_PLUGIN_SEED_DIR") {
        roots.extend(std::env::split_paths(&seeds).filter(|dir| !dir.as_os_str().is_empty()).map(|dir| normalize(&cwd().join(dir))));
    }
    roots.extend(local_source_root(entry));
    let mut best: Option<(PathBuf, String)> = None;
    for root in roots {
        let root_text = root.to_string_lossy().trim_end_matches('/').to_string();
        if root_text.is_empty() {
            continue;
        }
        let tail = if location == root_text {
            Some(String::new())
        } else {
            location.strip_prefix(&format!("{root_text}/")).map(str::to_string)
        };
        if let Some(tail) = tail {
            if best.as_ref().is_none_or(|(_, known)| tail.len() < known.len()) {
                best = Some((root, tail));
            }
        }
    }
    match best {
        Some((_, tail)) if has_dot_segment(&tail) => true,
        Some((root, tail)) => walk_reaches_network(&root, &tail),
        None => has_dot_segment(location) || network_shaped(location) || on_network(&absolute),
    }
}

pub(crate) fn local_location_failure(known_entry: &Value) -> Option<(String, &'static str)> {
    let location = known_entry.get("installLocation").and_then(Value::as_str).unwrap_or("");
    if location_suspect(location, known_entry) {
        return Some((location_refused(location), "marketplace_location_refused"));
    }
    match std::fs::metadata(normalize(&cwd().join(location))) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound || crate::platform::errno(&error) == Some(libc::ENOTDIR) => {
            Some((format!("Marketplace directory not found at path: {location}"), "marketplace_dir_missing"))
        }
        _ => None,
    }
}

fn file_root(path: &str) -> String {
    let path = Path::new(path);
    let parent = path.parent().unwrap_or(Path::new("/"));
    let root = if parent.file_name().is_some_and(|name| name == ".claude-plugin") {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    root.display().to_string()
}

fn random_suffix() -> String {
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let bytes = *uuid::Uuid::new_v4().as_bytes();
    bytes[..6].iter().map(|byte| ALPHABET[*byte as usize % ALPHABET.len()] as char).collect()
}

fn full_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn gate_holds(name: &str) -> bool {
    crate::config::growthbook_feature(name) != Some(Value::Bool(false))
}

fn commit_pin(reference: Option<&str>) -> Option<&str> {
    reference.filter(|reference| full_commit(reference) && gate_holds("tengu_tender_raven"))
}

const PIN_REFS: &str = "refs/marketplace-pin/";

fn check_out_pin(temp: &Path, git: &git_env::PluginGit, sha: &str) -> std::result::Result<(), String> {
    let run = |args: &[&str]| -> std::result::Result<std::process::Output, String> {
        let mut command = crate::platform::command("git");
        command.arg("-C").arg(temp).args(&git.in_checkout_args).args(args).stdin(std::process::Stdio::null());
        git.env.apply(&mut command);
        install_git_output(&mut command)
    };
    let failed = |output: &std::process::Output| format!("Failed to clone marketplace repository: {}", String::from_utf8_lossy(&output.stderr).trim());
    let heads = format!("+refs/heads/*:{PIN_REFS}heads/*");
    let tags = format!("+refs/tags/*:{PIN_REFS}tags/*");
    let fetched = run(&["fetch", "--upload-pack=git-upload-pack", "--no-tags", "--no-recurse-submodules", "origin", &heads, &tags])?;
    if !fetched.status.success() {
        return Err(failed(&fetched));
    }
    let held = run(&["for-each-ref", "--count=1", "--contains", sha, PIN_REFS])?;
    let code = held.status.code();
    if code != Some(0) && code != Some(129) {
        return Err(failed(&held));
    }
    if code == Some(129) || String::from_utf8_lossy(&held.stdout).trim().is_empty() {
        return Err(format!("Failed to clone marketplace repository: Refusing to use commit {sha}, set as this marketplace's `ref`: no branch or tag of this repository holds it. Check that the id is right and that the commit is still on a branch or tag. If your organization manages this marketplace, ask your administrator."));
    }
    let moved = run(&["update-ref", "--no-deref", "HEAD", sha])?;
    if !moved.status.success() {
        return Err(failed(&moved));
    }
    let head = run(&["rev-parse", "--verify", "-q", "HEAD"])?;
    if !head.status.success() {
        return Err(failed(&head));
    }
    if String::from_utf8_lossy(&head.stdout).trim() != sha {
        return Err(format!("Failed to clone marketplace repository: Refusing to use this repository: git did not read {sha}, set as this marketplace's `ref`, as a commit id here. Check that the id has the right length for this repository (40 or 64 digits)."));
    }
    let tree = run(&["read-tree", "-u", "--reset", "HEAD"])?;
    if !tree.status.success() {
        return Err(failed(&tree));
    }
    if let Some(refusal) = attributes_refusal(temp, git, "") {
        return Err(format!("Failed to clone marketplace repository: {refusal}"));
    }
    Ok(())
}

fn tracked(dir: &Path, git: &git_env::PluginGit, mode: &str, pathspec: Option<&str>) -> Option<Vec<String>> {
    let mut command = crate::platform::command("git");
    command.arg("-C").arg(dir).args(&git.in_checkout_args).args(["ls-files", "-s", "-z"]);
    if let Some(pathspec) = pathspec {
        command.args(["--", pathspec]);
        for name in ["GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"] {
            command.env(name, "0");
        }
    }
    command.stdin(std::process::Stdio::null());
    git.env.apply(&mut command);
    let output = install_git_output(&mut command).ok().filter(|output| output.status.success())?;
    Some(
        output
            .stdout
            .split(|byte| *byte == 0)
            .filter_map(|entry| {
                let entry = std::str::from_utf8(entry).ok()?;
                let (meta, path) = entry.split_once('\t')?;
                meta.strip_prefix(mode).is_some_and(|rest| rest.starts_with(' ')).then(|| path.to_string())
            })
            .collect(),
    )
}

fn where_in(path: &str) -> String {
    if path.is_empty() {
        return "the repository root".into();
    }
    let flat = path.split_whitespace().collect::<Vec<_>>().join(" ").replace(['"', '\u{2bb}', '\u{2bc}'], "'");
    let flat = flat.trim();
    if flat.is_empty() { String::new() } else { format!("\u{201c}{flat}\u{201d}") }
}

fn attributes_refusal(dir: &Path, git: &git_env::PluginGit, prefix: &str) -> Option<String> {
    if !gate_holds("tengu_valiant_pebble") {
        return None;
    }
    let Some(links) = tracked(dir, git, "160000", Some(":(glob,icase)**/.gitattributes")) else {
        crate::skills::debug_log_at("WARN", &format!("Could not list a clone's .gitattributes entries at {} (unreadable)", where_in(prefix)));
        return Some("Could not check this repository's .gitattributes files. Refusing to use it. Run with --debug for the reason.".into());
    };
    let first = links.into_iter().next()?;
    Some(format!("Refusing to use this repository: {} is recorded as a submodule, not a file, so files outside its commit could change what gets installed. Ask the repository's maintainer to make it a regular file.", where_in(&format!("{prefix}{first}"))))
}

fn unconfirmed_submodules(reason: &str) -> String {
    crate::skills::debug_log_at("WARN", &format!("Could not check a clone's submodules: {reason}"));
    "Could not confirm that this repository's submodules are on their recorded commits. Refusing to use it. Run with --debug for the reason.".into()
}

fn submodule_refusal(dir: &Path, git: &git_env::PluginGit) -> Option<String> {
    if !gate_holds("tengu_tidal_kestrel") || std::fs::symlink_metadata(dir.join(".git").join("modules")).is_err() {
        return None;
    }
    check_submodules(dir, git, "")
}

fn check_submodules(dir: &Path, git: &git_env::PluginGit, prefix: &str) -> Option<String> {
    let Some(links) = tracked(dir, git, "160000", None) else {
        return Some(unconfirmed_submodules(&format!("the submodules recorded at {} could not be listed (unreadable)", where_in(prefix))));
    };
    let rev = |at: &Path, what: &str| -> Option<String> {
        let mut command = crate::platform::command("git");
        command.arg("-C").arg(at).args(&git.in_checkout_args).args(["rev-parse", "--verify", "-q", what]).stdin(std::process::Stdio::null());
        git.env.apply(&mut command);
        let output = install_git_output(&mut command).ok().filter(|output| output.status.success())?;
        Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
    };
    for link in links {
        let shown = format!("{prefix}{link}");
        match submodule_state(dir, &link) {
            "absent" => continue,
            "repository" => {}
            "blocked" => return Some(unconfirmed_submodules(&format!("{} is, or sits under, a symlink or file", where_in(&shown)))),
            "untracked" => return Some(unconfirmed_submodules(&format!("{} holds files but no .git entry", where_in(&shown)))),
            _ => return Some(unconfirmed_submodules(&format!("{} could not be read", where_in(&shown)))),
        }
        let nested = dir.join(&link);
        let recorded = if gate_holds("tengu_linked_puddle") { recorded_commit(dir, git, &link) } else { rev(dir, &format!("HEAD:{link}")) };
        let Some(recorded) = recorded else {
            return Some(unconfirmed_submodules(&format!("git could not read the commit recorded for {}", where_in(&shown))));
        };
        let Some(checked_out) = rev(&nested, "HEAD") else {
            return Some(unconfirmed_submodules(&format!("git could not read the commit checked out at {}", where_in(&shown))));
        };
        if checked_out != recorded {
            return Some(format!("SHA pin verification failed: submodule {} is on commit {checked_out}, but its parent repository records {recorded}. The submodule's remote may have removed the recorded commit, or have a branch named after it. Refusing to use this repository; ask the repository's maintainer to fix the submodule.", where_in(&shown)));
        }
        let inner = format!("{shown}/");
        if let Some(refusal) = attributes_refusal(&nested, git, &inner).or_else(|| check_submodules(&nested, git, &inner)) {
            return Some(refusal);
        }
    }
    None
}

fn recorded_commit(dir: &Path, git: &git_env::PluginGit, link: &str) -> Option<String> {
    let mut command = crate::platform::command("git");
    command.arg("-C").arg(dir).args(&git.in_checkout_args).args(["-c", "core.precomposeUnicode=false", "ls-tree", "-z", "HEAD", "--", link]);
    command.stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    git.env.apply(&mut command);
    let output = install_git_output(&mut command).ok().filter(|output| output.status.success())?;
    let text = String::from_utf8(output.stdout).ok()?;
    let rest = text.strip_prefix("160000 commit ")?;
    let (sha, tail) = rest.split_once('\t')?;
    (!sha.is_empty() && sha.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) && tail == format!("{link}\0")).then(|| sha.to_string())
}

fn submodule_state(dir: &Path, link: &str) -> &'static str {
    let mut at = dir.to_path_buf();
    for part in link.split('/') {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return "blocked",
            Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => return "absent",
            Err(_) => return "unreadable",
        }
    }
    match std::fs::symlink_metadata(at.join(".git")) {
        Ok(_) => return "repository",
        Err(error) if !matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => return "unreadable",
        Err(_) => {}
    }
    match std::fs::read_dir(&at) {
        Ok(mut entries) => if entries.next().is_none() { "absent" } else { "untracked" },
        Err(_) => "unreadable",
    }
}

// 2.1.346: --no-local (89485721), --filter=blob:none (83868741),
// --no-recurse-submodules (78643863). Ordinary marketplace clones are shallow, not sparse.
fn marketplace_clone_command(git: &git_env::PluginGit, url: &str, temp: &Path, reference: Option<&str>, sparse: bool) -> Command {
    let mut command = crate::platform::command("git");
    for (key, value) in crate::plugin_eval::env::git_env_config() {
        // The protocol pins follow BATCH_SSH; plugin downloads may use a credential helper.
        if !matches!(key.as_str(), "protocol.ext.allow" | "core.pager" | "core.editor" | "credential.helper") {
            command.arg("-c").arg(format!("{key}={value}"));
        }
    }
    command.args(git_env::BATCH_SSH).args(&git.pin_args).args(["clone", "--no-local"]);
    let pinned = commit_pin(reference).is_some();
    if !pinned {
        command.args(["--depth", "1"]);
    }
    if sparse || pinned {
        command.arg("--filter=blob:none");
    }
    command.arg(if sparse { "--no-checkout" } else { "--no-recurse-submodules" });
    if pinned {
        command.args(["--no-checkout", "--origin", "origin"]);
    } else if let Some(reference) = reference {
        command.args(["--branch", reference]);
    }
    command.arg("--").arg(url).arg(temp).current_dir(temp.parent().expect("marketplace directory"));
    git.env.apply(&mut command);
    crate::sandbox::helper_env::launch(&mut command);
    command
}

fn git_clone(url: &str, reference: Option<&str>, sparse: &[&str]) -> std::result::Result<PathBuf, String> {
    if let Some(reference) = reference.filter(|reference| !full_commit(reference) && commit_pin(Some(&reference.to_lowercase())).is_some()) {
        return Err(format!("Refusing to clone: this marketplace's `ref` ({reference}) looks like a commit id with capital letters, which git would read as a branch name that can move. Write the id in lowercase. If your organization manages this marketplace, ask your administrator."));
    }
    let parent = plugins_dir().join("marketplaces");
    std::fs::create_dir_all(&parent).map_err(|error| error.to_string())?;
    let slug = url.strip_prefix("https://github.com/").or_else(|| url.strip_prefix("git@github.com:"))
        .map(|repo| repo.trim_end_matches(".git").replace('/', "-"))
        .filter(|name| safe_component(name) && name.len() <= 220)
        .unwrap_or_else(|| format!("temp_git_{}", now_ms()));
    let suffix: String = uuid::Uuid::new_v4().as_bytes()[..6].iter()
        .map(|b| b"bcdfghjkmpqvwxyz"[(b & 15) as usize] as char).collect();
    let temp = parent.join(format!("{slug}..~{suffix}"));
    if crate::startup_guards::git_is_stand_in() {
        return Err(format!("Failed to clone marketplace repository: {}", crate::startup_guards::GIT_NOT_INSTALLED));
    }
    let pin = commit_pin(reference);
    let git = git_env::download_git(&parent, url, pin.is_some())
        .map_err(|message| format!("Failed to clone marketplace repository: {message}"))?;
    let mut command = marketplace_clone_command(&git, url, &temp, reference, !sparse.is_empty());
    let timeout = git_env::git_timeout();
    let started = Instant::now();
    let run = git_env::run_with_timeout(&mut command, Some(timeout)).map_err(|error| format!("Failed to clone marketplace repository: {error}"))?;
    if run.timed_out || !run.output.status.success() {
        return Err(clone_failure(url, &temp, &run, timeout));
    }
    if !sparse.is_empty() {
        let mut set = vec!["sparse-checkout", "set", "--cone", "--"];
        set.extend_from_slice(sparse);
        let mut steps = vec![set];
        if pin.is_none() {
            steps.push(vec!["read-tree", "-u", "--reset", "HEAD"]);
        }
        for args in steps {
            let mut command = crate::platform::command("git");
            command.current_dir(&temp).args(&git.in_checkout_args).args(args);
            git.env.apply(&mut command);
            let remaining = timeout.saturating_sub(started.elapsed());
            match git_env::run_with_timeout(crate::sandbox::helper_env::launch(&mut command), Some(remaining)) {
                Ok(run) if !run.timed_out && run.output.status.success() => {}
                Ok(run) => return Err(clone_failure(url, &temp, &run, timeout)),
                Err(error) => {
                    let _ = std::fs::remove_dir_all(&temp);
                    return Err(format!("Failed to clone marketplace repository: {error}"));
                }
            }
        }
    }
    if let Some(sha) = pin {
        if let Err(message) = check_out_pin(&temp, &git, sha) {
            let _ = std::fs::remove_dir_all(&temp);
            return Err(message);
        }
    }
    let deadline = if pin.is_some() { Instant::now() } else { started } + timeout;
    match marketplace_submodules::fetch(&temp, &git, deadline) {
        marketplace_submodules::Fetched::Done => Ok(temp),
        marketplace_submodules::Fetched::Refused(refusal) => {
            let _ = std::fs::remove_dir_all(&temp);
            Err(format!("Failed to clone marketplace repository: {refusal}"))
        }
        marketplace_submodules::Fetched::Failed(run) => Err(clone_failure(url, &temp, &run, timeout)),
    }
}

fn clone_failure(url: &str, temp: &Path, run: &git_env::Run, timeout: Duration) -> String {
    let _ = std::fs::remove_dir_all(temp);
    let mut stderr = String::from_utf8_lossy(&run.output.stderr);
    if stderr.contains(['\x1b', '\u{9b}']) {
        stderr = crate::policy_helpers::strip_ansi(&stderr).into();
    }
    let control = |c: char| c != '\n' && c.is_control();
    if stderr.contains(control) {
        stderr = stderr.replace(control, " ").into();
    }
    let message = stderr.trim();
    if run.timed_out {
        // 2.1.346 at 81705142–81705400. The diagnostic rounds up, unlike progress.
        let seconds = timeout.as_millis().div_ceil(1000);
        let example = timeout.as_millis() * 2;
        let duration = if example % 60_000 == 0 {
            format!("{} minutes", example / 60_000)
        } else {
            format!("{} seconds", example.div_ceil(1000))
        };
        let shown = reqwest::Url::parse(url).ok().filter(|url| matches!(url.scheme(), "http" | "https"))
            .map(|url| archive_display_url(&url));
        let url = shown.as_deref().unwrap_or(url);
        let mut detail = format!("Failed to clone marketplace repository: Git clone timed out after {seconds}s. Git may have been waiting for you to sign in, for example through a credential helper that opens a browser, or the repository may be too large to download in that time. To sign in, fetch {url} with git in a terminal, then try again. To allow more time, set CLAUDE_CODE_PLUGIN_GIT_TIMEOUT_MS in milliseconds (e.g., {example} for {duration}).");
        if !message.is_empty() {
            detail.push_str("\n\nOriginal error: ");
            detail.push_str(message);
        }
        return detail;
    }
    let detail = if message.is_empty() {
        format!("git clone exited with code {} (no stderr output). Run with --debug to see the full command.", run.output.status.code().unwrap_or(1))
    } else {
        clone_failure_hint(url, &stderr).unwrap_or_else(|| {
            let rest = match stderr.strip_prefix("Cloning into ") {
                Some(line) => line.split_once('\n').map_or(stderr.as_ref(), |(_, rest)| rest),
                None => stderr.as_ref(),
            };
            rest.trim().to_string()
        })
    };
    format!("Failed to clone marketplace repository: {detail}")
}

fn clone_failure_hint(url: &str, stderr: &str) -> Option<String> {
    let original = stderr.trim_end();
    let hint = if stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
        let command = scp_host(url).map_or("ssh-keygen -R <host>".to_string(), |host| format!("ssh-keygen -R {host}"));
        format!("SSH host key has changed (server key rotation or possible MITM). Remove the stale known_hosts entry:\n  {command}\nThen connect once manually to verify and accept the new key.")
    } else if git_env::bitbucket_ssh(url) && (stderr.contains("Host key verification failed") || stderr.contains("Could not read from remote repository")) {
        git_env::BITBUCKET_HINT.to_string()
    } else if stderr.contains("Host key verification failed") {
        let command = scp_host(url).map_or("ssh -T git@<host>".to_string(), |host| format!("ssh -T git@{host}"));
        format!("SSH host key is not in your known_hosts file. To add it, connect once manually (this will show the fingerprint for you to verify):\n  {command}\n\nOr use an HTTPS URL instead (recommended for public repos).")
    } else if stderr.contains("Permission denied (publickey)") || stderr.contains("Could not read from remote repository") {
        let host = match git_host(url) {
            None => "your git host".to_string(),
            Some(host) if host == "github.com" => "GitHub".to_string(),
            Some(host) => host,
        };
        format!("SSH authentication failed. Please ensure your SSH keys are configured for {host}, or use an HTTPS URL instead.")
    } else if https_auth_failed(stderr) {
        let helper = match git_host(url) {
            Some(host) if host == "github.com" => "your credential helper is configured (e.g., gh auth login)".to_string(),
            host => format!("your git credential helper has valid credentials for {} (e.g., a personal access token)", host.as_deref().unwrap_or("this host")),
        };
        format!("HTTPS authentication failed. Please ensure {helper}. Claude Code runs this clone with terminal prompts and askpass programs turned off and tells credential helpers not to prompt, so git needs a credential it can get without asking you, such as one a credential helper already holds.")
    } else if stderr.contains("timed out") || stderr.contains("timeout") || stderr.contains("Could not resolve host") {
        "Network error or timeout while cloning repository. Please check your internet connection and try again.".to_string()
    } else {
        return None;
    };
    Some(format!("{hint}\n\nOriginal error: {original}"))
}

fn https_auth_failed(stderr: &str) -> bool {
    static SHA: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)\b[0-9a-f]{40}(?:[0-9a-f]{24})?\b").expect("valid regex"));
    ["Authentication failed", "could not read Username", "unable to get password from user", "terminal prompts disabled"].iter().any(|text| stderr.contains(text))
        || {
            let rest = SHA.replace_all(stderr, "");
            rest.contains("401") || rest.contains("403")
        }
}

fn scp_host(url: &str) -> Option<String> {
    if url.contains("://") {
        return None;
    }
    static SCP: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^[^:]*@([^@:]+):").expect("valid regex"));
    SCP.captures(url).map(|found| found[1].to_string())
}

fn git_host(url: &str) -> Option<String> {
    if authority_has_backslash(url) {
        return None;
    }
    let trimmed = url.trim_start();
    static SCHEME: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^([A-Za-z][A-Za-z0-9+.-]*)://").expect("valid regex"));
    let host = if let Some(found) = SCHEME.captures(trimmed) {
        if found[1].eq_ignore_ascii_case("file") {
            return None;
        }
        reqwest::Url::parse(trimmed).ok()?.host_str()?.to_string()
    } else {
        let colon = trimmed.find(':')?;
        if trimmed.find('/').is_some_and(|slash| slash < colon) {
            return None;
        }
        let authority = &trimmed[..colon];
        authority.rsplit_once('@').map_or(authority, |(_, host)| host).to_string()
    };
    if host.is_empty() || host.starts_with('[') {
        return None;
    }
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    let mut bare = host;
    while let Some(rest) = bare.strip_prefix("www.") {
        bare = rest;
    }
    Some(if bare == "github.com" { "github.com".to_string() } else { host.to_string() })
}

fn git_head(dir: &Path) -> Option<String> {
    let output = install_git_output(crate::platform::command("git").arg("-C").arg(dir).args(["rev-parse", "HEAD"])).ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

struct MarketplaceStage(Option<CacheCopy>);

impl MarketplaceStage {
    fn abort(mut self, message: String) -> String {
        self.0.take().map_or(message.clone(), |mut copy| copy.abort(message))
    }

    fn finish(mut self) {
        if let Some(mut copy) = self.0.take() {
            if let (Some(backup), Some(identity)) = (&copy.backup, copy.original) {
                if let Err(error) = CacheCopy::remove_owned(backup, identity) {
                    eprintln!("Warning: marketplace backup retained: {error}");
                } else {
                    copy.backup = None;
                }
            }
        }
    }
}

impl Drop for MarketplaceStage {
    fn drop(&mut self) {
        if let Some(mut copy) = self.0.take() {
            if let Err(error) = copy.rollback() {
                eprintln!("Warning: marketplace staging cleanup failed: {error}");
            }
        }
    }
}

fn commit_marketplaces(mut clones: Vec<MarketplaceStage>, writes: &[Staged]) -> std::result::Result<(), String> {
    for index in 0..clones.len() {
        if let Err(error) = clones[index].0.as_mut().expect("staged clone").publish() {
            let mut message = error;
            while let Some(stage) = clones.pop() { message = stage.abort(message); }
            return Err(message);
        }
    }
    if let Err(error) = commit(writes) {
        let mut message = error.to_string();
        while let Some(stage) = clones.pop() { message = stage.abort(message); }
        return Err(message);
    }
    for stage in clones { stage.finish(); }
    Ok(())
}

fn github_ssh_configured() -> bool {
    crate::platform::command("ssh")
        .args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=2", "-o", "StrictHostKeyChecking=yes", "git@github.com"])
        .stdin(std::process::Stdio::null())
        .output()
        .is_ok_and(|output| {
            let authenticated = b"successfully authenticated";
            output.status.code() == Some(1) && [&output.stdout, &output.stderr].iter().any(|bytes| {
                bytes.windows(authenticated.len()).any(|window| window == authenticated)
            })
        })
}

fn stage_git(source: &Source, declaration: &Value, update_name: Option<&str>, typed: bool) -> std::result::Result<(String, MarketplaceStage, Vec<String>), String> {
    let updating = update_name.is_some();
    let (url, reference) = source.clone_url().expect("git source");
    let reference = reference.as_deref();
    let sparse: Vec<_> = declaration.get("sparsePaths").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    let mut progress = Vec::new();
    let note = format!("(timeout: {}s)", git_env::seconds(git_env::git_timeout()));
    let at_ref = reference.map(|reference| format!(" (ref: {reference})")).unwrap_or_default();
    let attempt = |url: &str, progress: &mut Vec<String>| {
        progress.push(format!("Refreshing marketplace cache {note}\u{2026}"));
        progress.push(format!("Cloning repository {note}: {url}{at_ref}"));
        git_clone(url, reference, &sparse)
    };
    // 2.1.346 at 85284421: each GitHub transport has its own timeout.
    let temp = if let Source::Github { repo, .. } = source {
        if prefer_https() {
            progress.push(format!("Cloning via HTTPS: {url}"));
            attempt(&url, &mut progress)?
        } else {
            let ssh = format!("git@github.com:{repo}.git");
            let ((first, a), (second, b)) = if github_ssh_configured() {
                progress.push(format!("Cloning via SSH: {ssh}"));
                (("SSH", &ssh), ("HTTPS", &url))
            } else {
                progress.push(format!("SSH not configured, cloning via HTTPS: {url}"));
                (("HTTPS", &url), ("SSH", &ssh))
            };
            attempt(a, &mut progress).or_else(|error| {
                progress.push(format!("{first} clone failed, retrying with {second}: {b}"));
                attempt(b, &mut progress).map_err(|retry| format!(
                    "Fetching the marketplace from GitHub failed on both attempts. {first} ({a}): {error}\n\n{second} ({b}): {retry}"
                ))
            })?
        }
    } else {
        attempt(&url, &mut progress)?
    };
    let result = (|| -> std::result::Result<_, String> {
        typed::synthesize(&temp, &url, typed, update_name)?;
        let manifest = parse_manifest_file(&temp.join(".claude-plugin").join("marketplace.json"), !updating)?;
        let name = manifest["name"].as_str().unwrap_or("").to_string();
        if !safe_component(&name) {
            return Err(format!("Marketplace name \"{name}\" cannot be used as a folder name"));
        }
        let target = plugins_dir().join("marketplaces").join(&name);
        let original = match std::fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_dir() => Some(cache_identity(&target).map_err(|error| error.to_string())?),
            Ok(_) => return Err(format!("{} is not a real marketplace folder", target.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        let identity = cache_identity(&temp).map_err(|error| error.to_string())?;
        let stage = MarketplaceStage(Some(CacheCopy { path: target, staged: Some((temp.clone(), identity)), original, backup: None, published: false }));
        if updating { progress.push("Replacing the existing marketplace clone\u{2026}".into()); }
        progress.push("Clone complete, validating marketplace\u{2026}".into());
        if !updating { progress.push("Cleaning up old marketplace cache\u{2026}".into()); }
        Ok((name, stage, progress))
    })();
    if result.is_err() { let _ = std::fs::remove_dir_all(&temp); }
    result
}

const MARKETPLACE_ADD_SPECS: &[Spec] = &[
    ("--json", "json", 0),
    ("--scope", "scope", 1),
    ("--sparse", "sparse", 2),
    ("--claudeai", "claudeai", 0),
    ("--from-link", "from_link", 0),
    ("--resolve-only", "resolve_only", 0),
    COWORK_SPEC,
];

fn marketplace_add(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(args, MARKETPLACE_ADD_SPECS);
    take_cowork(&opts);
    let json_mode = opts.flag("json");
    let report = Report::new(json_mode, json!({"command": "marketplace-add"}));
    let declared = !opts.all("sparse").is_empty() || opts.val("scope").is_some();
    if opts.flag("resolve_only") && !opts.flag("from_link") {
        eprintln!("{CROSS} --resolve-only needs --from-link");
        return Ok(1);
    }
    if opts.flag("claudeai") {
        if declared {
            eprintln!("{CROSS} --claudeai takes only the marketplace name (no --sparse or --scope: a claude.ai marketplace is hosted for your account, not declared in settings)");
            return Ok(1);
        }
        if opts.flag("from_link") {
            eprintln!("{CROSS} --claudeai can't be combined with --from-link");
            return Ok(1);
        }
        let added = load_object(&known_path())
            .map_err(|error| error.to_string())
            .and_then(|(_, known)| hosted::add(opts.arg(), &hosted::with_hosted(known)));
        return match added {
            Ok(lines) => {
                print!("Adding marketplace\u{2026}");
                for line in lines {
                    println!("{line}");
                }
                Ok(0)
            }
            Err(message) => {
                println!("Adding marketplace\u{2026}");
                eprintln!("{CROSS} Failed to add marketplace: {message}");
                Ok(1)
            }
        };
    }
    if opts.flag("resolve_only") && declared {
        eprintln!("{CROSS} --resolve-only can't be combined with --sparse or --scope");
        return Ok(1);
    }
    if !opts.flag("from_link") && opts.arg().to_lowercase() == DIRECTORY {
        let state = hosted::directory_state();
        if state == DirectoryState::Unavailable {
            eprintln!("{CROSS} The {DIRECTORY_TITLE} isn't available in this session.");
            return Ok(1);
        }
        if declared {
            eprintln!("{CROSS} {DIRECTORY_TITLE} is built in and not declared in any settings scope. Omit --sparse and --scope to turn it on.");
            return Ok(1);
        }
        if state == DirectoryState::Off {
            if let Err(error) = hosted::set_directory_enabled(true) {
                eprintln!("{CROSS} Failed to add marketplace: {error}");
                return Ok(1);
            }
            println!("{TICK} {DIRECTORY_TITLE} is on. Its plugins are back in /plugin \u{2192} Discover.");
        } else {
            hosted::keep_directory_choice(true);
            println!("{TICK} {DIRECTORY_TITLE} is already on");
        }
        return Ok(0);
    }
    let fail_early = |message: String, code: Option<&str>| -> Result<i32> {
        if json_mode {
            let mut extra = json!({"outcome": "failed", "message": message});
            if let Some(code) = code {
                extra["failureCode"] = json!(code);
            }
            report.line(extra);
        }
        eprintln!("{CROSS} {message}");
        Ok(1)
    };
    let added = match add_core(opts.arg(), opts.val("scope").unwrap_or("user"), false, false, &opts.all("sparse")) {
        Ok(added) => added,
        Err(AddError::Source(message)) => return fail_early(message, Some("invalid_source")),
        Err(AddError::Scope(scope)) => {
            eprintln!("{CROSS} Invalid scope '{scope}'. Use: user, project, or local");
            return Ok(1);
        }
        Err(AddError::Failed(message) | AddError::Collision(message)) => {
            if json_mode {
                report.line(json!({"outcome": "failed", "message": message, "failureCode": marketplace_failure_code(&message)}));
            } else {
                println!("Adding marketplace\u{2026}");
            }
            eprintln!("{CROSS} Failed to add marketplace: {message}");
            return Ok(1);
        }
    };
    let Added { name, same, previous, source, progress, message } = added;
    let message = if opts.flag("from_link") { message } else { format!("{message}{}", Passes::run(true).added_text()) };
    if !json_mode {
        print!("Adding marketplace\u{2026}");
    }
    if json_mode {
        report.line(json!({"outcome": "ok", "marketplace": name, "message": message}));
        return Ok(0);
    }
    for line in &progress {
        println!("{line}");
    }
    println!("{TICK} {message}");
    if let (false, Some(previous)) = (same, previous) {
        println!(
            "  Marketplace '{name}' was already added from {} and now points at {}.\n  Plugins already installed from it now update from the new source. To undo, add the previous source again.",
            previous.label(),
            source.label()
        );
    }
    if let Some(warning) = settings_load_warning(opts.val("scope").unwrap_or("user"), &cwd()) {
        println!("\u{26a0} {warning}");
    }
    Ok(0)
}

enum AddError {
    Source(String),
    Scope(String),
    Failed(String),
    Collision(String),
}

struct Added {
    name: String,
    same: bool,
    previous: Option<Source>,
    source: Source,
    progress: Vec<String>,
    message: String,
}

fn add_core(arg: &str, scope: &str, refuse_name_collision: bool, typed: bool, sparse: &[&str]) -> std::result::Result<Added, AddError> {
    let source = match parse_source(arg, &cwd()) {
        Ok(Some(source)) => source,
        Ok(None) => return Err(AddError::Source(INVALID_SOURCE.into())),
        Err(message) => return Err(AddError::Source(message)),
    };
    if !scope_valid(scope) {
        return Err(AddError::Scope(scope.to_string()));
    }
    let declaration = (!sparse.is_empty() && matches!(source, Source::Git { .. } | Source::Github { .. })).then(|| {
        let mut value = source.to_json();
        value["sparsePaths"] = json!(sparse);
        value
    });
    add_source(source, declaration, Some(scope), refuse_name_collision, typed)
}

fn add_source(source: Source, raw: Option<Value>, scope: Option<&str>, refuse_name_collision: bool, typed: bool) -> std::result::Result<Added, AddError> {
    let cwd = cwd();
    let _ = std::fs::create_dir_all(plugins_dir().join("marketplaces"));
    let (known_before, mut known) = load_object(&known_path()).map_err(|error| AddError::Failed(error.to_string()))?;
    let mut progress = Vec::new();
    let mut clone = None;
    let source_json = raw.unwrap_or_else(|| source.to_json());
    let (name, location) = match &source {
        Source::Directory(path) => {
            let manifest = load_added_manifest(&Path::new(path).join(".claude-plugin").join("marketplace.json")).map_err(AddError::Failed)?;
            (manifest["name"].as_str().unwrap_or("").to_string(), path.clone())
        }
        Source::File(path) => {
            let manifest = load_added_manifest(Path::new(path)).map_err(AddError::Failed)?;
            (manifest["name"].as_str().unwrap_or("").to_string(), file_root(path))
        }
        Source::Url(url) => {
            let headers = url_marketplace::headers(&source.to_json(), None).map_err(AddError::Failed)?;
            let catalog = url_marketplace::download(url, &headers, true, &mut progress).map_err(|(message, _)| AddError::Failed(message))?;
            progress.push("Saving marketplace to cache".into());
            let parent = plugins_dir().join("marketplaces");
            let temp = parent.join(format!("temp_git_{}_{}.json", now_ms(), random_suffix()));
            std::fs::write(&temp, pretty(&catalog)).map_err(|error| AddError::Failed(error.to_string()))?;
            let staged = (|| -> std::result::Result<(String, MarketplaceStage), String> {
                let manifest = parse_manifest_file(&temp, true)?;
                let name = manifest["name"].as_str().unwrap_or("").to_string();
                if let Some(message) = reserved_source_refusal(&name, &source.to_json()) {
                    return Err(message);
                }
                if !safe_component(&name) {
                    return Err(format!("Marketplace name {} is not a plain directory name; refusing to cache it", serde_json::to_string(&name).unwrap_or_default()));
                }
                let target = parent.join(&name);
                let original = match cache_identity(&target) {
                    Ok(identity) => Some(identity),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.to_string()),
                };
                let identity = cache_identity(&temp).map_err(|error| error.to_string())?;
                Ok((name, MarketplaceStage(Some(CacheCopy { path: target, staged: Some((temp.clone(), identity)), original, backup: None, published: false }))))
            })();
            let (name, stage) = staged.map_err(|message| {
                let _ = std::fs::remove_file(&temp);
                AddError::Failed(message)
            })?;
            progress.push("Cleaning up old marketplace cache\u{2026}".into());
            let location = stage.0.as_ref().expect("staged catalog").path.display().to_string();
            clone = Some(stage);
            (name, location)
        }
        Source::Git { .. } | Source::Github { .. } => {
            // A source already on disk under its own name is not fetched again.
            let existing = known.iter().find(|(_, entry)| {
                entry.get("source") == Some(&source_json)
                    && entry.get("installLocation").and_then(Value::as_str).is_some_and(|path| Path::new(path).exists())
            });
            if let Some((name, entry)) = existing {
                (name.clone(), entry["installLocation"].as_str().unwrap_or("").to_string())
            } else {
                let (name, stage, lines) = stage_git(&source, &source_json, None, typed).map_err(AddError::Failed)?;
                let location = stage.0.as_ref().expect("staged clone").path.display().to_string();
                clone = Some(stage);
                progress.extend(lines);
                (name, location)
            }
        }
    };
    if let Some(message) = reserved_source_refusal(&name, &source_json) {
        return Err(AddError::Failed(message));
    }
    // A source already added under some name is reused as it is; any other
    // may not take a name reserved for claude.ai or Anthropic.
    if !known.values().any(|entry| entry.get("source") == Some(&source_json)) {
        if let Some(message) = reserved_add_refusal(&name) {
            return Err(AddError::Failed(message));
        }
    }
    if !safe_component(&name) {
        return Err(AddError::Failed(format!("Marketplace name \"{name}\" cannot be used as a folder name")));
    }
    if declaration_mismatch(&name, &source_json, &location) {
        return Err(AddError::Failed(format!(
            "Cannot add marketplace {}: {DECLARATION_CAUSE}; add it from the source that entry lists, or change the entry.",
            serde_json::to_string(&name).unwrap_or_default()
        )));
    }
    let io = |error: std::io::Error| AddError::Failed(error.to_string());
    let declared = scope.map(|scope| format!("{scope} settings")).unwrap_or_default();
    let previous = known.get(&name).and_then(|entry| entry.get("source")).and_then(Source::from_json);
    let same = known.get(&name).and_then(|entry| entry.get("source")) == Some(&source_json);
    if let (true, Some(previous), false) = (refuse_name_collision, &previous, same) {
        return Err(AddError::Collision(format!(
            "Marketplace {} is already added from a different source ({}). To use this source instead, remove that marketplace first with /plugin marketplace remove {name}.",
            serde_json::to_string(&name).unwrap_or_default(),
            source_label(previous)
        )));
    }
    if refuse_name_collision {
        if let Some(message) = declared_name_refusal(&name, &source_json) {
            return Err(AddError::Collision(message));
        }
    }
    let managed = managed_declared_source(&name);
    if let Some(declared) = &managed {
        take_back::take_back(&name, declared, &known, &take_back::set_aside_secrets).map_err(AddError::Failed)?;
    }
    let mut writes = Vec::new();
    let known_write = if !same {
        if let Some(standing) = known.get(&name) {
            let location = standing.get("installLocation").and_then(Value::as_str).map(Path::new);
            if let Some(seed) = location.and_then(|location| reconcile::seed_dirs().into_iter().find(|dir| location.starts_with(dir))) {
                return Err(AddError::Failed(format!(
                    "Marketplace '{name}' is seed-managed ({}). To use a different source, ask your admin to update the seed, or use a different marketplace name.",
                    seed.display()
                )));
            }
            let was = standing.get("source").map_or_else(|| "unknown source".to_string(), take_back::source_phrase);
            debug_note(&format!("Marketplace '{name}' exists with different source \u{2014} overwriting (was {was}, now {})", take_back::source_phrase(&source_json)));
        }
        let mut entry = json!({"source": source_json, "installLocation": location, "lastUpdated": now_iso()});
        if managed.as_ref().is_some_and(|declared| local_root(declared) == local_root(&entry["source"])) {
            entry["declaredByManagedSettings"] = json!(true);
        }
        known.insert(name.clone(), entry);
        Some(Staged { path: known_path(), before: known_before, after: pretty(&Value::Object(known)).into_bytes() })
    } else { None };
    if let Some(scope) = scope {
        if let Some(settings) = stage_settings(scope, &cwd, |settings| {
            let extra = settings.entry("extraKnownMarketplaces").or_insert_with(|| json!({}))
                .as_object_mut().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "extraKnownMarketplaces must be an object"))?;
            if extra.get(&name).and_then(|entry| entry.get("source")) == Some(&source_json) {
                return Ok(false);
            }
            extra.insert(name.clone(), json!({"source": source_json}));
            Ok(true)
        }).map_err(io)? {
            writes.push(settings);
        }
    }
    if let Some(known_write) = known_write { writes.push(known_write); }
    commit_marketplaces(clone.into_iter().collect(), &writes).map_err(AddError::Failed)?;
    let message = if same {
        format!("Marketplace '{name}' already on disk \u{2014} declared in {declared}")
    } else {
        format!("Successfully added marketplace: {name} (declared in {declared})")
    };
    Ok(Added { name, same, previous, source, progress, message })
}

const CLAUDEAI_PREFIX: &str = "claudeai-";
pub(crate) const RESERVED_MARKETPLACES: [&str; 19] = [
    "claude-code-marketplace", "claude-code-plugins", "claude-plugins-official", "anthropic-marketplace", "anthropic-plugins",
    "agent-skills", "anthropic-agent-skills", "life-sciences", "knowledge-work-plugins", "claude-for-legal",
    "claude-for-financial-services", "financial-services-plugins", "first-party-plugins", "claude-tag-plugins",
    "claude-community", "claude-plugins-community", "healthcare", DIRECTORY, "claude-plugin-directory",
];

fn fold_name(name: &str) -> String {
    let visible: String = name.chars().filter(|c| !matches!(*c as u32, 0x200c..=0x200f | 0x202a..=0x202e | 0x206a..=0x206f | 0xfeff)).collect();
    visible.to_uppercase().to_lowercase().trim_end_matches(['.', ' ']).to_string()
}

fn dash_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else {
            for _ in 0..c.len_utf16() {
                out.push('-');
            }
        }
    }
    out
}

fn spells_reserved(name: &str, reserved: &str) -> bool {
    let normalized = crate::unicode_norm::nfkc(name);
    let folded = fold_name(&normalized);
    [name, normalized.as_str(), folded.as_str()].iter().any(|form| dash_name(form).to_ascii_lowercase() == reserved)
}

pub(crate) fn claudeai_prefixed(name: &str) -> bool {
    let folded = fold_name(&crate::unicode_norm::nfkc(name));
    folded.starts_with(CLAUDEAI_PREFIX) || dash_name(&folded).to_ascii_lowercase().starts_with(CLAUDEAI_PREFIX)
}

pub(crate) fn marketplace_key(name: &str) -> String {
    dash_name(&fold_name(&crate::unicode_norm::nfkc(name))).to_ascii_lowercase()
}

fn reserved_add_refusal(name: &str) -> Option<String> {
    let quoted = serde_json::to_string(name).unwrap_or_default();
    let reserved_name = || format!("\"{name}\" is a reserved marketplace name.");
    if claudeai_prefixed(name) {
        return Some(format!(
            "Cannot add marketplace {quoted}: names starting with \"{CLAUDEAI_PREFIX}\" are reserved for marketplaces hosted on claude.ai (claude plugin marketplace add --claudeai <name>)."
        ));
    }
    if spells_reserved(name, DIRECTORY) {
        return Some(if directory_built_in() {
            format!("Cannot add marketplace {quoted}: the name is reserved for the built-in Anthropic Directory.")
        } else {
            reserved_name()
        });
    }
    let lower = name.to_lowercase();
    let reserved = RESERVED_MARKETPLACES.into_iter().find(|reserved| *reserved != DIRECTORY && lower != *reserved && spells_reserved(name, reserved))?;
    let typeable = name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'));
    Some(if reserved == "claude-plugin-directory" {
        reserved_name()
    } else if typeable {
        format!("\"{name}\" is another spelling of \"{reserved}\", a reserved marketplace name.")
    } else {
        format!("This marketplace's name is another spelling of \"{reserved}\", a reserved marketplace name. It is not exactly the reserved name it appears to be.")
    })
}

pub(crate) fn reserved_entry_notice(name: &str, entry: &Value) -> Option<String> {
    if name == DIRECTORY {
        return (entry["source"]["source"] != "pluginDirectory").then(|| ignored_reserved_notice(name, directory_built_in(), DIRECTORY, false));
    }
    if spells_reserved(name, DIRECTORY) {
        return Some(ignored_reserved_notice(name, directory_built_in(), DIRECTORY, false));
    }
    let lower = name.to_lowercase();
    let reserved = RESERVED_MARKETPLACES.into_iter().find(|reserved| *reserved != DIRECTORY && lower != *reserved && spells_reserved(name, reserved))?;
    Some(ignored_reserved_notice(name, false, reserved, reserved != "claude-plugin-directory"))
}

pub(crate) fn from_ignored_marketplace(id: &str) -> bool {
    let Some((_, market)) = id.rsplit_once('@') else { return false };
    read_known().get(market).is_some_and(|entry| ignored_market(market, entry))
}

fn ignored_market(market: &str, entry: &Value) -> bool {
    reserved_entry_notice(market, entry).is_some() || declaration_refused(market, entry)
}

fn declared_entry<'a>(declared: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    declared.get(name).or_else(|| {
        let key = |name: &str| dash_name(&crate::unicode_norm::nfc(name).to_lowercase());
        let wanted = key(name);
        declared.iter().find(|(other, _)| key(other) == wanted).map(|(_, entry)| entry)
    })
}

fn anchored_source(source: &Value) -> Value {
    let mut source = source.clone();
    reconcile::expand_home(&mut source);
    if let Some(path) = reconcile::local_path(&source).filter(|path| Path::new(path).is_absolute()) {
        source["path"] = json!(normalize(Path::new(path)).display().to_string());
    }
    source
}

static RESOLUTION_NOTICES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn resolution_notice_once(key: String, message: &str) {
    let mut logged = RESOLUTION_NOTICES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !logged.contains(&key) {
        logged.push(key);
        crate::skills::debug_log_at("WARN", message);
    }
}

pub(crate) fn managed_declared_source(name: &str) -> Option<Value> {
    let (_, policy) = config::setting_by_source("extraKnownMarketplaces").into_iter().find(|(source, _)| source == "policySettings")?;
    let source = anchored_source(declared_entry(policy.as_object()?, name)?.get("source")?);
    if let Some(path) = reconcile::local_path(&source).filter(|path| !Path::new(path).is_absolute()) {
        resolution_notice_once(
            format!("managed-unanchored-path:{name}:{path}"),
            &format!(
                "Managed settings declare marketplace {} at a path that is not absolute ({path}), which names a different folder from each working directory: the name is not pinned to it",
                serde_json::to_string(name).unwrap_or_default()
            ),
        );
        return None;
    }
    Some(source)
}

fn operator_declared_source(name: &str) -> Option<Value> {
    config::setting_by_source("extraKnownMarketplaces")
        .into_iter()
        .filter(|(source, _)| matches!(source.as_str(), "userSettings" | "flagSettings" | "policySettings"))
        .filter_map(|(_, declared)| declared.get(name)?.get("source").map(anchored_source))
        .last()
}

fn local_root(source: &Value) -> Value {
    match (source.get("source").and_then(Value::as_str), source.get("path").and_then(Value::as_str)) {
        (Some("directory"), Some(path)) => json!(path),
        (Some("file"), Some(path)) if Path::new(path).parent().and_then(Path::file_name).is_some_and(|name| name == ".claude-plugin") => json!(file_root(path)),
        _ => source.clone(),
    }
}

fn plugin_key(name: &str) -> String {
    dash_name(name).to_lowercase()
}

fn source_matches_declared(source: &Value, declared: &Value, pins_local: bool, registered_as: &str) -> bool {
    if reconcile::local(source) {
        return !pins_local || local_root(&anchored_source(source)) == local_root(declared);
    }
    let kind = |value: &Value| value.get("source").and_then(Value::as_str).map(str::to_string);
    match kind(source).as_deref() {
        Some("url" | "git" | "npm") => source == declared,
        Some("github") => {
            let lowered = |value: &Value| {
                let mut value = value.clone();
                if let Some(repo) = value.get("repo").and_then(Value::as_str).map(str::to_lowercase) {
                    value["repo"] = json!(repo);
                }
                value
            };
            kind(declared).as_deref() == Some("github") && lowered(source) == lowered(declared)
        }
        _ => {
            let plugins = |value: &Value| value.get("plugins").and_then(Value::as_array).cloned().unwrap_or_default();
            let name = |value: &Value| value.get("name").and_then(Value::as_str).map(str::to_string);
            !pins_local
                || source == declared
                || (kind(source).as_deref() == Some("settings")
                    && kind(declared).as_deref() == Some("settings")
                    && name(source).as_deref() == Some(registered_as)
                    && name(source) == name(declared)
                    && !plugins(source).is_empty()
                    && plugins(source).iter().all(|plugin| {
                        let key = plugin_key(plugin.get("name").and_then(Value::as_str).unwrap_or(""));
                        plugins(declared).iter().find(|other| plugin_key(other.get("name").and_then(Value::as_str).unwrap_or("")) == key).is_some_and(|other| other.get("source") == plugin.get("source"))
                    }))
        }
    }
}

fn seed_managed(location: &Path) -> bool {
    reconcile::seed_dirs().iter().any(|dir| location.starts_with(dir))
}

fn declaration_mismatch(name: &str, source: &Value, location: &str) -> bool {
    let managed = managed_declared_source(name);
    let Some(declared) = managed.clone().or_else(|| operator_declared_source(name)) else { return false };
    if !source_matches_declared(source, &declared, managed.is_some(), name) {
        return true;
    }
    if managed.is_none() {
        return false;
    }
    let here = normalize(&cwd().join(location));
    match reconcile::local_path(source) {
        Some(path) => {
            let path = normalize(&cwd().join(path));
            here != path && (source.get("source").and_then(Value::as_str) != Some("file") || path.parent().and_then(Path::parent) != Some(here.as_path()))
        }
        None => {
            let marketplaces = plugins_dir().join("marketplaces");
            !seed_managed(&here) && !(here.starts_with(&marketplaces) && here != marketplaces)
        }
    }
}

pub(crate) fn declaration_refused(name: &str, entry: &Value) -> bool {
    let Some(source) = entry.get("source") else { return false };
    let location = entry.get("installLocation").and_then(Value::as_str).unwrap_or("");
    if !declaration_mismatch(name, source, location) {
        return false;
    }
    resolution_notice_once(
        format!("declaration:{name}:{source}"),
        &format!(
            "Marketplace {} is ignored everywhere: {DECLARATION_CAUSE} \u{2014} re-add the marketplace from the source that entry lists, or change the entry.",
            serde_json::to_string(name).unwrap_or_default()
        ),
    );
    true
}

const DECLARATION_CAUSE: &str = "its source doesn't match its extraKnownMarketplaces entry in user or managed settings";

fn declared_name_refusal(name: &str, source: &Value) -> Option<String> {
    let declared = reconcile::declared();
    let entry = declared.get(name)?;
    if entry.get("sourceIsFallback").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let listed = anchored_source(entry.get("source").unwrap_or(&Value::Null));
    let same = if reconcile::local(&listed) {
        reconcile::local(source)
    } else {
        !reconcile::local(source) && source_matches_declared(source, &listed, false, name)
    };
    if same || operator_declared_source(name).is_some() {
        return None;
    }
    let quoted = serde_json::to_string(name).unwrap_or_default();
    Some(format!(
        "Cannot add marketplace {quoted} from this source: your settings list {quoted} under extraKnownMarketplaces with another source ({}). Add it from that source, or change that entry if it is wrong.",
        Source::from_json(&listed).map(|listed| source_label(&listed)).unwrap_or_else(|| declared_source_label(&listed))
    ))
}

fn declared_source_label(source: &Value) -> String {
    let text = |key: &str| source.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    match source.get("source").and_then(Value::as_str) {
        Some("npm") => format!("npm:{}", text("package")),
        Some("hostPattern") => format!("hostPattern:{}", text("hostPattern")),
        Some("pathPattern") => format!("pathPattern:{}", text("pathPattern")),
        Some("skills-dir") => "skills-dir".into(),
        Some("settings") => {
            let count = source.get("plugins").and_then(Value::as_array).map_or(0, Vec::len);
            format!("settings:{} ({count} {})", text("name"), if count == 1 { "plugin" } else { "plugins" })
        }
        Some("claudeai") => "claude.ai".into(),
        _ => "unknown source".into(),
    }
}

fn ignored_reserved_notice(name: &str, built_in: bool, reserved: &str, other_spelling: bool) -> String {
    let typeable = !name.ends_with('.')
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'));
    let remove = typeable.then(|| format!("claude plugin marketplace remove {name}"));
    if other_spelling {
        return match remove {
            None => format!("known_marketplaces.json has an entry under another spelling of \"{reserved}\", a reserved marketplace name, so it is ignored. Remove that entry from known_marketplaces.json; its name is not exactly the reserved name it appears to be."),
            Some(remove) => format!("known_marketplaces.json has an entry named \"{name}\", another spelling of the reserved marketplace name \"{reserved}\", so it is ignored. Remove it with: {remove}"),
        };
    }
    if !built_in || reserved != DIRECTORY {
        return match remove {
            None => format!("known_marketplaces.json has an entry under another spelling of \"{reserved}\", a reserved marketplace name, so it is ignored. Remove that entry from known_marketplaces.json."),
            Some(remove) => format!("known_marketplaces.json has an entry named \"{name}\", a reserved marketplace name, so it is ignored. Remove it with: {remove}"),
        };
    }
    if name == DIRECTORY {
        return format!("known_marketplaces.json has an entry named \"{DIRECTORY}\" that is not the built-in {DIRECTORY_TITLE}, so it is ignored. Remove it with: claude plugin marketplace remove {DIRECTORY}");
    }
    match remove {
        None => format!("known_marketplaces.json has an entry under another spelling of \"{DIRECTORY}\", the name reserved for the built-in {DIRECTORY_TITLE}, so it is ignored. Remove that entry from known_marketplaces.json."),
        Some(remove) => format!("known_marketplaces.json has an entry named \"{name}\", a spelling of the name reserved for the built-in {DIRECTORY_TITLE}, so it is ignored. Remove it with: {remove}"),
    }
}

fn refused_detail(url: &str) -> String {
    use std::net::ToSocketAddrs;
    let Some((scheme, rest)) = url.split_once("://") else { return String::new() };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let default = if scheme == "http" { 80 } else { 443 };
    let target = if authority.rsplit_once(':').is_some_and(|(_, port)| port.parse::<u16>().is_ok()) {
        authority.to_string()
    } else {
        format!("{authority}:{default}")
    };
    let Some(addr) = target.to_socket_addrs().ok().and_then(|mut addrs| addrs.next()) else { return String::new() };
    match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5)) {
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            format!("\n\nTechnical details: connect ECONNREFUSED {addr}")
        }
        _ => String::new(),
    }
}

const MARKETPLACE_REMOVE_SPECS: &[Spec] = &[("--json", "json", 0), ("--scope", "scope", 1), COWORK_SPEC];

fn marketplace_remove(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(args, MARKETPLACE_REMOVE_SPECS);
    take_cowork(&opts);
    let json_mode = opts.flag("json");
    let name = opts.arg().to_string();
    let report = Report::new(json_mode, json!({"command": "marketplace-remove"}));
    let cwd = cwd();
    let (known_before, known) = load_object(&known_path())?;
    let mut declared = Vec::new();
    for scope in SCOPES {
        check_settings_folder(scope, &cwd)?;
        let (_, settings) = load_object(&settings_path(scope, &cwd))?;
        if settings.get("extraKnownMarketplaces").is_some_and(|value| !value.is_object()) {
            anyhow::bail!("extraKnownMarketplaces must be an object");
        }
        if settings.get("extraKnownMarketplaces").and_then(|v| v.get(&name)).is_some() {
            declared.push(scope);
        }
    }
    let not_found = || -> Result<i32> {
        let message = format!("Marketplace '{name}' not found");
        if json_mode {
            report.line(json!({"marketplace": name, "outcome": "failed", "message": message, "failureCode": "not_configured"}));
        }
        eprintln!("{CROSS} Failed to remove marketplace: {message}");
        Ok(1)
    };
    let refused = |message: String| -> Result<i32> {
        if json_mode {
            report.line(json!({"marketplace": name, "outcome": "failed", "message": message, "failureCode": marketplace_failure_code(&message)}));
        }
        eprintln!("{CROSS} Failed to remove marketplace: {message}");
        Ok(1)
    };
    if name.to_lowercase() == DIRECTORY && !known.contains_key(&name) && declared.is_empty() {
        let state = hosted::directory_state();
        match (state, opts.val("scope")) {
            (DirectoryState::On, Some(_)) => {
                return refused(format!("{DIRECTORY_TITLE} is built in and not declared in any settings scope. Omit --scope to turn it off."));
            }
            (DirectoryState::On, None) => hosted::set_directory_enabled(false)?,
            (DirectoryState::Off, None) => hosted::keep_directory_choice(false),
            _ => return refused(format!("Marketplace '{DIRECTORY}' not found")),
        }
        println!("{TICK} {DIRECTORY_TITLE} is off. Plugins you installed from it stay installed and keep updating. Turn it back on: claude plugin marketplace add {DIRECTORY}");
        return Ok(0);
    }
    let hosted_source = (!known.contains_key(&name)).then(|| hosted::registry().get(&name).map(|entry| entry["source"].clone())).flatten();
    if hosted_source.is_some() && opts.val("scope").is_some() {
        return refused(format!("Marketplace '{name}' is hosted on claude.ai and not declared in any settings scope. Omit --scope to remove it."));
    }
    if let Some(scope) = opts.val("scope") {
        if !scope_valid(scope) {
            eprintln!("{CROSS} Invalid scope '{scope}'. Use: user, project, or local");
            return Ok(1);
        }
        if !declared.contains(&scope) {
            return not_found();
        }
        remove_declaration(scope, &cwd, &name, false)?;
        let message = format!("Successfully removed marketplace: {name} (from {scope} settings)");
        if json_mode {
            report.line(json!({"outcome": "ok", "marketplace": name, "message": message}));
        } else {
            println!("{TICK} {message}");
        }
        return Ok(0);
    }
    let ids = match remove_marketplace(&name, known_before, known, !declared.is_empty(), hosted_source.as_ref(), &cwd)? {
        None => return not_found(),
        Some(Err(message)) => return refused(message),
        Some(Ok(ids)) => ids,
    };
    let mut message = format!("Successfully removed marketplace: {name}");
    if !ids.is_empty() {
        message.push_str(&format!("\nAlso uninstalled {} from this marketplace:", plural(ids.len(), "plugin", "plugins")));
        for id in &ids {
            message.push_str(&format!("\n  {id}"));
        }
        message.push_str("\nThe removal also deletes their saved options, secrets and data where it can.");
        message.push_str("\nTo use a plugin again, add the marketplace back and reinstall the plugin.");
    }
    if json_mode {
        report.line(json!({"outcome": "ok", "marketplace": name, "message": message}));
        return Ok(0);
    }
    println!("{TICK} {message}");
    Ok(0)
}

fn remove_marketplace(
    name: &str,
    known_before: Option<Vec<u8>>,
    mut known: Map<String, Value>,
    declared: bool,
    hosted_source: Option<&Value>,
    cwd: &Path,
) -> Result<Option<std::result::Result<Vec<String>, String>>> {
    if !known.contains_key(name) && !declared && hosted_source.is_none() {
        return Ok(None);
    }
    if let Some(source) = hosted_source {
        if let Err(message) = hosted::forget(name, source) {
            return Ok(Some(Err(message)));
        }
    }
    // Plugins installed from it go with it, in every scope.
    let (registry_before, mut installed) = load_installed_state()?;
    let suffix = format!("@{name}");
    let ids: Vec<String> = installed.keys().filter(|id| id.ends_with(&suffix)).cloned().collect();
    let mut removed_paths = Vec::new();
    for id in &ids {
        let records = installed[id].as_array().ok_or_else(|| anyhow::anyhow!("Invalid installed records for {id}"))?;
        if records.iter().any(|record| !record.is_object()) {
            anyhow::bail!("Invalid installed records for {id}");
        }
    }
    for id in &ids {
        if let Some(Value::Array(records)) = installed.shift_remove(id) {
            removed_paths.extend(records.iter().filter_map(|record| record.get("installPath").and_then(Value::as_str).map(str::to_string)));
        }
    }
    let mut writes = Vec::new();
    for scope in SCOPES {
        if let Some(staged) = stage_remove_declaration(scope, cwd, name, true)? {
            writes.push(staged);
        }
    }
    if !ids.is_empty() {
        writes.push(stage_installed_from(&installed, None, &registry_before)?);
    }
    let removed_entry = known.shift_remove(name);
    if removed_entry.is_some() {
        writes.push(Staged { path: known_path(), before: known_before, after: pretty(&Value::Object(known)).into_bytes() });
    }
    commit(&writes)?;
    for path in &removed_paths { mark_orphaned(path, &installed); }
    if let Some(entry) = removed_entry {
        if let Some(location) = entry.get("installLocation").and_then(Value::as_str) {
            let location = Path::new(location);
            if location.parent() == Some(plugins_dir().join("marketplaces").as_path())
                && std::fs::symlink_metadata(location).is_ok_and(|meta| meta.is_dir())
            {
                let _ = std::fs::remove_dir_all(location);
            }
        }
    }
    Ok(Some(Ok(ids)))
}

fn stage_remove_declaration(scope: &str, cwd: &Path, name: &str, plugins: bool) -> std::io::Result<Option<Staged>> {
    let suffix = format!("@{name}");
    stage_settings(scope, cwd, |settings| {
        let mut changed = false;
        if let Some(extra) = settings.get_mut("extraKnownMarketplaces") {
            let extra = extra.as_object_mut().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "extraKnownMarketplaces must be an object"))?;
            changed |= extra.shift_remove(name).is_some();
        }
        if plugins {
            if let Some(enabled) = settings.get_mut("enabledPlugins") {
                let enabled = enabled.as_object_mut().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "enabledPlugins must be an object"))?;
                let before = enabled.len();
                enabled.retain(|id, _| !id.ends_with(&suffix));
                changed |= enabled.len() != before;
            }
        }
        Ok(changed)
    })
}

fn remove_declaration(scope: &str, cwd: &Path, name: &str, plugins: bool) -> std::io::Result<()> {
    if let Some(staged) = stage_remove_declaration(scope, cwd, name, plugins)? { commit(&[staged])?; }
    Ok(())
}

const MARKETPLACE_UPDATE_SPECS: &[Spec] = &[("--json", "json", 0), COWORK_SPEC];

fn marketplace_update(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(args, MARKETPLACE_UPDATE_SPECS);
    take_cowork(&opts);
    let json_mode = opts.flag("json");
    if json_mode && opts.pos.is_empty() {
        eprintln!("{CROSS} --json needs a marketplace name, for example: claude plugin marketplace update <name> --json");
        return Ok(1);
    }
    let (known_before, mut known) = load_object(&known_path())?;
    let merged = hosted::with_hosted(known.clone());
    let Some(arg) = opts.pos.first().cloned() else {
        if merged.is_empty() {
            println!("No marketplaces configured");
            return Ok(0);
        }
        print!("Updating marketplaces...");
        // An added entry under the directory's name is ignored, not refreshed.
        let names: Vec<String> = known.keys().filter(|name| name.as_str() != DIRECTORY).cloned().collect();
        let mut updated = 0;
        let mut failed = Vec::new();
        let mut clones = Vec::new();
        for name in names {
            match refresh_marketplace(&name, &mut known) {
                Ok((_, stage)) => { updated += 1; clones.extend(stage); }
                Err(error) => failed.push((name, error)),
            }
        }
        if !known.is_empty() {
            commit_marketplaces(clones, &[Staged { path: known_path(), before: known_before, after: pretty(&Value::Object(known.clone())).into_bytes() }]).map_err(anyhow::Error::msg)?;
        }
        for (name, entry) in merged.iter().filter(|(name, entry)| hosted::is_hosted(entry) && !known.contains_key(name.as_str())) {
            match hosted::refresh(name, &entry["source"], false) {
                Ok(()) => updated += 1,
                Err(error) => failed.push((name.clone(), error)),
            }
        }
        if merged.get(DIRECTORY).is_some_and(hosted::is_directory) {
            match hosted::refresh_directory() {
                Ok(()) => updated += 1,
                Err(_) => println!("{DIRECTORY_TITLE} (built in) could not be refreshed and was skipped (see --debug)"),
            }
        }
        sweep_delisted();
        for (name, error) in &failed {
            eprintln!("{CROSS} Failed to update marketplace {name}: {error}");
        }
        if updated == 0 && failed.is_empty() {
            println!("No marketplaces needed updating");
        } else if updated > 0 {
            println!("{TICK} Successfully updated {}", plural(updated, "marketplace", "marketplaces"));
        }
        return Ok(if failed.is_empty() { 0 } else { 1 });
    };
    let name = if arg.to_lowercase() == DIRECTORY { DIRECTORY.to_string() } else { arg.clone() };
    let report = Report::new(json_mode, json!({"command": "marketplace-update"}));
    if !json_mode {
        print!("Updating marketplace: {name}...");
    }
    let fail_coded = |message: String, code: &str| -> Result<i32> {
        if json_mode {
            report.line(json!({"marketplace": arg, "outcome": "failed", "message": message, "failureCode": code}));
        } else {
            println!();
        }
        eprintln!("{CROSS} Failed to update marketplace(s): {message}");
        Ok(1)
    };
    let fail = |message: String| -> Result<i32> {
        let code = marketplace_failure_code(&message);
        fail_coded(message, code)
    };
    let done = |lines: Vec<String>| -> Result<i32> {
        let message = format!("Successfully updated marketplace: {name}");
        if json_mode {
            let mut text = lines.join("\n");
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&message);
            report.line(json!({"outcome": "ok", "marketplace": name, "message": text}));
        } else {
            for line in lines {
                println!("{line}");
            }
            println!("{TICK} {message}");
        }
        Ok(0)
    };
    let built_in = name == DIRECTORY && !known.contains_key(DIRECTORY) && hosted::directory_state() != DirectoryState::Unavailable;
    if !merged.contains_key(&name) && !built_in {
        let mut available: Vec<String> = merged.keys().filter(|known| known.as_str() != DIRECTORY).cloned().collect();
        if known.contains_key(DIRECTORY) || merged.contains_key(DIRECTORY) {
            available.push(DIRECTORY.to_string());
        }
        return fail(format!("Marketplace '{name}' not found. Available marketplaces: {}", available.join(", ")));
    }
    if built_in {
        let lines = if merged.contains_key(DIRECTORY) { vec![format!("Refreshing {DIRECTORY_TITLE}")] } else { Vec::new() };
        return match hosted::refresh_directory() {
            Ok(()) => done(lines),
            Err(error) => fail(error),
        };
    }
    if let Some(entry) = merged.get(&name).filter(|entry| hosted::is_hosted(entry) && !known.contains_key(&name)) {
        return match hosted::refresh(&name, &entry["source"], false) {
            Ok(()) => done(vec!["Refreshing plugin list from claude.ai".to_string()]),
            Err(error) => fail(error),
        };
    }
    match refresh_marketplace(&name, &mut known) {
        Ok((lines, stage)) => {
            commit_marketplaces(stage.into_iter().collect(), &[Staged { path: known_path(), before: known_before, after: pretty(&Value::Object(known.clone())).into_bytes() }]).map_err(anyhow::Error::msg)?;
            sweep_delisted();
            done(lines)
        }
        Err(error) => fail_coded(format!("Failed to refresh marketplace '{name}': {error}"), marketplace_failure_code(&error)),
    }
}

fn refresh_marketplace(name: &str, known: &mut Map<String, Value>) -> std::result::Result<(Vec<String>, Option<MarketplaceStage>), String> {
    let entry = known.get(name).cloned().unwrap_or(Value::Null);
    let source = entry.get("source").and_then(Source::from_json);
    let (lines, stage) = match &source {
        Some(Source::Directory(_) | Source::File(_)) => {
            load_manifest_file(&manifest_path(&entry))?;
            (vec!["Validating local marketplace".to_string()], None)
        }
        Some(source @ (Source::Git { .. } | Source::Github { .. })) => {
            let official = name == crate::official_marketplace::NAME && reserved_source_refusal(name, &entry["source"]).is_none();
            if official && refresh_official_from_bucket(&entry)? {
                (Vec::new(), None)
            } else {
                let (url, reference) = source.clone_url().unwrap_or_default();
                if kept_stale(&entry, &url, reference.as_deref()) {
                    return Ok((vec![format!("Refreshing marketplace cache (timeout: {}s)\u{2026}", git_env::seconds(git_env::git_timeout()))], None));
                }
                let (fetched, stage, lines) = stage_git(source, &entry["source"], Some(name), false)?;
                if official {
                    let checkout = stage.0.as_ref().and_then(|copy| copy.staged.as_ref()).map(|(path, _)| path.as_path());
                    if let Some(link) = checkout.and_then(crate::official_marketplace::escaping_symlink) {
                        return Err(format!("Refusing the marketplace clone: {} is a symbolic link that leads outside it", link.display()));
                    }
                }
                if fetched != name {
                    return Err(format!("Marketplace name changed from '{name}' to '{fetched}'"));
                }
                if let Some(object) = known.get_mut(name).and_then(Value::as_object_mut) {
                    object.insert("installLocation".into(), json!(stage.0.as_ref().expect("staged clone").path.display().to_string()));
                }
                (lines, Some(stage))
            }
        }
        Some(Source::Url(url)) => {
            let headers = url_marketplace::headers(&entry["source"], Some(name))?;
            let mut lines = Vec::new();
            let catalog = url_marketplace::download(url, &headers, false, &mut lines).map_err(|(message, _)| message)?;
            let fetched = catalog["name"].as_str().unwrap_or_default();
            if fetched != name {
                return Err(format!("Marketplace name changed from '{name}' to '{fetched}'"));
            }
            let issues = marketplace_issues(&catalog, false);
            if !issues.is_empty() {
                return Err(format!("Invalid marketplace schema from URL: {}", issues.join(", ")));
            }
            lines.push("Saving marketplace to cache".into());
            let location = entry.get("installLocation").and_then(Value::as_str).map(PathBuf::from).unwrap_or_else(|| plugins_dir().join("marketplaces").join(name));
            if let Some(parent) = location.parent() {
                std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
            let before = read_regular(&location).map_err(|error| error.to_string())?;
            commit(&[Staged { path: location, before, after: pretty(&catalog).into_bytes() }]).map_err(|error| error.to_string())?;
            (lines, None)
        }
        None => return Err(format!("Marketplace '{name}' has an unreadable source")),
    };
    if let Some(object) = known.get_mut(name).and_then(Value::as_object_mut) {
        object.insert("lastUpdated".into(), json!(now_iso()));
    }
    Ok((lines, stage))
}

fn kept_stale(entry: &Value, url: &str, reference: Option<&str>) -> bool {
    if !crate::env_registry::env_bool("CLAUDE_CODE_PLUGIN_KEEP_MARKETPLACE_ON_FAILURE") {
        return false;
    }
    let Some(location) = entry.get("installLocation").and_then(Value::as_str).map(PathBuf::from) else { return false };
    if !location.join(".git").exists() || !location.join(".claude-plugin").join("marketplace.json").is_file() {
        return false;
    }
    let patterns: Vec<String> = match reference {
        None => vec!["HEAD".into()],
        Some(reference) => vec![format!("refs/heads/{reference}"), format!("refs/tags/{reference}^{{}}"), format!("refs/tags/{reference}")],
    };
    let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
    let reachable = match git_env::ls_remote(url, &[], &patterns, Some(git_env::git_timeout())) {
        Ok(run) => run.output.status.success() && !run.timed_out,
        Err(_) => true,
    };
    if reachable {
        return false;
    }
    crate::skills::debug_log_at("WARN", "Marketplace remote unreachable, keeping existing clone (CLAUDE_CODE_PLUGIN_KEEP_MARKETPLACE_ON_FAILURE)");
    true
}

fn refresh_official_from_bucket(entry: &Value) -> std::result::Result<bool, String> {
    let marketplaces = normalize(&plugins_dir().join("marketplaces"));
    let location = entry.get("installLocation").and_then(Value::as_str).map(|path| normalize(Path::new(path)));
    if location.is_some_and(|location| {
        location.starts_with(&marketplaces) && location != marketplaces && crate::official_marketplace::refresh_from_bucket(&location)
    }) {
        return Ok(true);
    }
    if config::growthbook_feature("tengu_plugin_official_mkt_git_fallback") == Some(Value::Bool(false)) {
        return Err("Official marketplace GCS fetch failed and git fallback is disabled".into());
    }
    Ok(false)
}

pub fn run_marketplace(sub: &str, args: &[String]) -> Option<Result<i32>> {
    if !matches!(sub, "add" | "remove" | "rm" | "update") {
        return None;
    }
    Some((|| {
        let _lock = lock_plugin_state()?;
        match sub {
            "add" => marketplace_add(args),
            "remove" | "rm" => marketplace_remove(args),
            "update" => marketplace_update(args),
            _ => Ok(1),
        }
    })())
}

const FLAGGED_FILE: &str = "flagged-plugins.json";
const FLAGGED_FORGET_MS: i64 = 172_800_000;

fn flagged_path() -> PathBuf {
    plugins_dir().join(FLAGGED_FILE)
}

fn read_flagged() -> Map<String, Value> {
    read_object(&flagged_path())
        .remove("plugins")
        .and_then(|value| match value {
            Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default()
}

fn prune_flagged(flagged: &mut Map<String, Value>, now_ms: i64) -> bool {
    let before = flagged.len();
    flagged.retain(|_, entry| {
        let seen = entry.get("seenAt").and_then(Value::as_str);
        let Some(seen) = seen else { return true };
        let Some(at) = chrono::DateTime::parse_from_rfc3339(seen).ok() else { return true };
        now_ms - at.timestamp_millis() < FLAGGED_FORGET_MS
    });
    flagged.len() != before
}

fn write_flagged(flagged: &Map<String, Value>) -> std::io::Result<()> {
    let path = flagged_path();
    let before = read_regular(&path)?;
    let after = pretty(&json!({ "plugins": Value::Object(flagged.clone()) })).into_bytes();
    commit(&[Staged { path, before, after }])
}

fn flag_plugin(flagged: &mut Map<String, Value>, id: &str) {
    flagged.insert(id.to_string(), json!({ "flaggedAt": now_iso() }));
    crate::skills::debug_log_line(&format!("Flagged plugin: {id}"));
}

pub(crate) fn flagged_plugins() -> Vec<(String, String)> {
    read_flagged()
        .into_iter()
        .map(|(id, entry)| {
            let at = entry.get("flaggedAt").and_then(Value::as_str).unwrap_or_default().to_string();
            (id, at)
        })
        .collect()
}

pub(crate) fn mark_flagged_seen(ids: &[String]) {
    let mut flagged = read_flagged();
    let now = now_iso();
    let mut changed = false;
    for id in ids {
        if let Some(Value::Object(entry)) = flagged.get_mut(id) {
            if !entry.contains_key("seenAt") {
                entry.insert("seenAt".into(), json!(now));
                changed = true;
            }
        }
    }
    if changed {
        let _ = write_flagged(&flagged);
    }
}

pub(crate) fn dismiss_flagged(id: &str) {
    let mut flagged = read_flagged();
    if flagged.remove(id).is_some() {
        let _ = write_flagged(&flagged);
    }
}

fn auto_uninstall_failed(id: &str, scope: &str, error: &str) -> String {
    format!("Failed to auto-uninstall delisted plugin {id} from {scope}: {error}")
}

fn delisted_scan_failed(marketplace: &str, error: &str) -> String {
    format!("Failed to check for delisted plugins in \"{marketplace}\": {error}")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SweepOutcome {
    Uninstalled,
    UninstallFailed,
    ScanSkippedNoCatalog,
    ScanFailed,
}

impl SweepOutcome {
    pub(crate) fn code(self) -> &'static str {
        match self {
            SweepOutcome::Uninstalled => "uninstalled",
            SweepOutcome::UninstallFailed => "uninstall-failed",
            SweepOutcome::ScanSkippedNoCatalog => "scan-skipped-no-catalog",
            SweepOutcome::ScanFailed => "scan-failed",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct SweepEvent {
    pub outcome: SweepOutcome,
    pub marketplace: Option<String>,
    pub plugin: Option<String>,
    pub scope: Option<String>,
}

#[derive(Default, Debug)]
pub(crate) struct Sweep {
    pub(crate) delisted_dirs: std::collections::BTreeMap<String, Vec<String>>,
    pub(crate) removed: Vec<String>,
    pub(crate) events: Vec<SweepEvent>,
}

pub(crate) fn delisted_ids(installed: &Map<String, Value>, catalog: &Value, market: &str) -> Vec<String> {
    // A catalog names its marketplace: a document fetched for another one
    // says nothing about this market's installs.
    if catalog.get("name").and_then(Value::as_str) != Some(market) {
        return Vec::new();
    }
    let Some(plugins) = catalog.get("plugins").and_then(Value::as_array) else { return Vec::new() };
    let Some(listed) = plugins.iter().map(|plugin| plugin.get("name")?.as_str()).collect::<Option<HashSet<_>>>() else {
        return Vec::new();
    };
    let suffix = format!("@{market}");
    installed
        .keys()
        .filter(|id| id.strip_suffix(&suffix).is_some_and(|name| !name.is_empty() && !listed.contains(name)))
        .cloned()
        .collect()
}

fn marketplace_catalog(name: &str, entry: &Value) -> Option<Value> {
    if hosted::is_hosted(entry) {
        return hosted::saved_catalog(name, entry.get("source").unwrap_or(&Value::Null)).marketplace;
    }
    if hosted::is_directory(entry) {
        return hosted::directory_marketplace();
    }
    known_manifest(entry)
}

fn installed_scopes(records: &[Value]) -> Vec<&'static str> {
    SCOPES
        .into_iter()
        .filter(|scope| records.iter().any(|record| record.get("scope").and_then(Value::as_str) == Some(scope)))
        .collect()
}

fn installed_dirs(records: &[Value], scope: &str) -> Vec<String> {
    records
        .iter()
        .filter(|record| record.get("scope").and_then(Value::as_str) == Some(scope))
        .filter_map(|record| record.get("installPath").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

pub(crate) fn sweep_delisted() -> Sweep {
    let mut sweep = Sweep::default();
    let mut flagged = read_flagged();
    let now = now_ms();
    let mut dirty = prune_flagged(&mut flagged, now);
    let installed = read_installed();
    let known = read_known();
    for (name, entry) in &known {
        if name.to_lowercase() == DIRECTORY {
            continue;
        }
        let suffix = format!("@{name}");
        let installed_here = installed.keys().any(|id| id.ends_with(&suffix));
        if hosted::is_hosted(entry) && !installed_here {
            continue;
        }
        let Some(catalog) = marketplace_catalog(name, entry) else {
            // A marketplace whose catalog could not be read is skipped; the
            // sweep only mentions it when it had installs to check.
            if installed_here {
                sweep.events.push(SweepEvent {
                    outcome: SweepOutcome::ScanSkippedNoCatalog,
                    marketplace: Some(name.clone()),
                    plugin: None,
                    scope: None,
                });
            }
            continue;
        };
        if catalog.get("forceRemoveDeletedPlugins").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let scan = (|| -> std::result::Result<(), String> {
            for id in delisted_ids(&installed, &catalog, name) {
                if flagged.contains_key(&id) {
                    continue;
                }
                let records: Vec<Value> = installed.get(&id).and_then(Value::as_array).cloned().unwrap_or_default();
                let scopes = installed_scopes(&records);
                if scopes.is_empty() {
                    continue;
                }
                for scope in scopes {
                    let dirs = installed_dirs(&records, scope);
                    match uninstall_core(&id, scope, true, false) {
                        Ok(Ok(_)) => {
                            sweep.events.push(SweepEvent {
                                outcome: SweepOutcome::Uninstalled,
                                marketplace: Some(name.clone()),
                                plugin: Some(id.clone()),
                                scope: Some(scope.to_string()),
                            });
                            sweep.delisted_dirs.entry(id.clone()).or_default().extend(dirs);
                        }
                        // A refusal the command reports (not installed here,
                        // settings on) leaves the telemetry only.
                        Ok(Err(_)) => sweep.events.push(SweepEvent {
                            outcome: SweepOutcome::UninstallFailed,
                            marketplace: Some(name.clone()),
                            plugin: Some(id.clone()),
                            scope: Some(scope.to_string()),
                        }),
                        Err(error) => {
                            crate::skills::debug_log_line(&auto_uninstall_failed(&id, scope, &error.to_string()));
                            sweep.events.push(SweepEvent {
                                outcome: SweepOutcome::UninstallFailed,
                                marketplace: Some(name.clone()),
                                plugin: Some(id.clone()),
                                scope: Some(scope.to_string()),
                            });
                        }
                    }
                }
                flag_plugin(&mut flagged, &id);
                dirty = true;
                sweep.removed.push(id);
            }
            Ok(())
        })();
        if let Err(error) = scan {
            crate::skills::debug_log_line(&delisted_scan_failed(name, &error));
            sweep.events.push(SweepEvent {
                outcome: SweepOutcome::ScanFailed,
                marketplace: Some(name.clone()),
                plugin: None,
                scope: None,
            });
        }
    }
    if dirty {
        if let Err(error) = write_flagged(&flagged) {
            crate::skills::debug_log_line(&format!("Failed to persist flagged plugins: {error}"));
        }
    }
    sweep
}

pub fn load_root(id: &str, install_path: &Path) -> PathBuf {
    let Some((name, market)) = id.rsplit_once('@') else { return install_path.to_path_buf() };
    let known = read_known();
    let Some(entry) = known.get(market).filter(|entry| in_place(entry)) else { return install_path.to_path_buf() };
    let Some(manifest) = known_manifest(entry) else { return install_path.to_path_buf() };
    let plugin = manifest["plugins"].as_array().and_then(|plugins| {
        plugins.iter().find(|plugin| plugin.get("name").and_then(Value::as_str) == Some(name))
    });
    plugin.and_then(|plugin| in_place_folder(entry, &manifest, plugin)).unwrap_or_else(|| install_path.to_path_buf())
}

fn in_place_folder(entry: &Value, manifest: &Value, plugin: &Value) -> Option<PathBuf> {
    let folder = crate::plugin_list::plugin_folder(entry, manifest, plugin.get("source")?.as_str()?).ok()?;
    std::fs::symlink_metadata(&folder).is_ok_and(|meta| meta.is_dir()).then_some(folder)
}

struct InstallCatalog {
    manifest: Value,
    first: HashMap<String, usize>,
    file: Option<(PathBuf, Option<config::JsonFileStamp>)>,
}

impl InstallCatalog {
    fn read(market: &str, entry: &Value) -> Self {
        let (manifest, file) = if hosted::is_hosted(entry) || hosted::is_directory(entry) {
            (market_catalog(market, entry), None)
        } else {
            let path = manifest_path(entry);
            let stamp = config::json_file_stamp(&path);
            (load_manifest_file(&path).ok(), Some((path, stamp)))
        };
        let manifest = manifest.unwrap_or(Value::Null);
        let mut first = HashMap::new();
        if let Some(plugins) = manifest["plugins"].as_array() {
            first.reserve(plugins.len());
            for (index, plugin) in plugins.iter().enumerate() {
                if let Some(name) = plugin.get("name").and_then(Value::as_str) {
                    first.entry(name.to_string()).or_insert(index);
                }
            }
        }
        Self { manifest, first, file }
    }

    fn plugin(&self, name: &str) -> Option<&Value> {
        Some(&self.manifest["plugins"][*self.first.get(name)?])
    }
}

// Only cold probes populate these maps. A new pass must see catalog refreshes,
// including files that were missing or invalid on the last pass.
#[derive(Default)]
pub(crate) struct InstallCatalogs {
    registered: std::cell::OnceCell<Map<String, Value>>,
    extra: std::cell::OnceCell<Map<String, Value>>,
    ignored: HashMap<String, bool>,
    catalogs: HashMap<String, InstallCatalog>,
    order: Option<Vec<String>>,
    scanned: usize,
    unscoped: HashMap<String, usize>,
}

impl InstallCatalogs {
    pub(crate) fn ignored(&mut self, id: &str) -> bool {
        let Some((_, market)) = id.rsplit_once('@') else { return false };
        let Some(entry) = self.registered.get_or_init(read_known).get(market) else { return false };
        if let Some(ignored) = self.ignored.get(market) {
            return *ignored;
        }
        let ignored = ignored_market(market, entry);
        self.ignored.insert(market.to_string(), ignored);
        ignored
    }

    fn catalog<'a>(catalogs: &'a mut HashMap<String, InstallCatalog>, market: &str, entry: &Value) -> &'a InstallCatalog {
        if !catalogs.contains_key(market) {
            catalogs.insert(market.to_string(), InstallCatalog::read(market, entry));
        }
        &catalogs[market]
    }

    pub(crate) fn load_root(&mut self, id: &str, install_path: &Path) -> PathBuf {
        let local = id.rsplit_once('@').and_then(|(name, market)| {
            let entry = self.registered.get_or_init(read_known).get(market).filter(|entry| in_place(entry))?;
            let catalog = Self::catalog(&mut self.catalogs, market, entry);
            in_place_folder(entry, &catalog.manifest, catalog.plugin(name)?)
        });
        local.unwrap_or_else(|| install_path.to_path_buf())
    }

    pub(crate) fn catalog_file(&self, id: &str) -> Option<&(PathBuf, Option<config::JsonFileStamp>)> {
        self.catalogs.get(id.rsplit_once('@')?.1)?.file.as_ref()
    }

    fn lookup(&mut self, id: &str) -> Option<(&Value, &Value)> {
        let registered = self.registered.get_or_init(read_known);
        let extra = self.extra.get_or_init(|| hosted::with_hosted(Map::new()));
        let known = |market: &str| registered.get(market).or_else(|| extra.get(market));
        let (name, market) = match id.rsplit_once('@') {
            Some(pair) => pair,
            None => {
                // Bare names take the first match in registry order. Don't open
                // later marketplaces until a lookup actually needs them.
                let order = self.order.get_or_insert_with(|| {
                    registered.keys().chain(extra.keys().filter(|key| !registered.contains_key(*key))).cloned().collect()
                });
                while !self.unscoped.contains_key(id) {
                    let market = order.get(self.scanned)?;
                    let catalog = Self::catalog(&mut self.catalogs, market, known(market)?);
                    for name in catalog.first.keys() {
                        self.unscoped.entry(name.clone()).or_insert(self.scanned);
                    }
                    self.scanned += 1;
                }
                (id, order[self.unscoped[id]].as_str())
            }
        };
        let entry = known(market)?;
        let catalog = Self::catalog(&mut self.catalogs, market, entry);
        Some((entry, catalog.plugin(name)?))
    }
}

struct Resolved {
    name: String,
    market: String,
    known_entry: Value,
    entry: Value,
    folder: PathBuf,
    fetched: Option<PathBuf>,
    commit: Option<String>,
    content_sha256: Option<String>,
    producer: Option<(PathBuf, Option<String>)>,
    older: Option<compatible::Older>,
    pinned: Option<String>,
}

impl Drop for Resolved {
    fn drop(&mut self) {
        if let Some(temp) = &self.fetched {
            if temp.starts_with(plugins_dir().join("cache")) {
                let _ = std::fs::remove_dir_all(temp);
            }
        }
    }
}

struct Fetched {
    folder: PathBuf,
    temp: PathBuf,
    content_sha256: Option<String>,
    producer: Option<(PathBuf, Option<String>)>,
}

impl Fetched {
    fn plain((folder, temp): (PathBuf, PathBuf)) -> Fetched {
        Fetched { folder, temp, content_sha256: None, producer: None }
    }
}

fn fetch_plugin(entry: &Value, source: &Value, id: &str) -> std::result::Result<Fetched, (String, &'static str)> {
    match source.get("source").and_then(Value::as_str) {
        Some("npm" | "archive" | "claudeai") => fetch_package(entry, source, id),
        Some("command") => fetch_command(source, id),
        _ => fetch_git_plugin(source).map(Fetched::plain).map_err(|message| (message, "install_failed")),
    }
}

fn github_shorthand(text: &str) -> bool {
    regex::Regex::new(r"^[a-zA-Z0-9\-_.]+/[a-zA-Z0-9\-_.]+$").expect("valid regex").is_match(text)
}

fn prefer_https() -> bool {
    ["CLAUDE_CODE_REMOTE", "CLAUDE_CODE_PLUGIN_PREFER_HTTPS"]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
}

fn github_url(repo: &str) -> String {
    if prefer_https() { format!("https://github.com/{repo}.git") } else { format!("git@github.com:{repo}.git") }
}

const GIT_URL_FORMS: &str = "https, http, ssh (also written git+ssh or ssh+git), user@host:path, or a local file:// address with no host. git:// isn't supported because it isn't encrypted.";

fn quoted_url(url: &str) -> String {
    let text = display_text(url, 200).split_whitespace().collect::<Vec<_>>().join(" ").replace(['"', '\u{2bb}', '\u{2bc}'], "'");
    format!("\u{201c}{}\u{201d}", text.trim())
}

pub(crate) fn checked_git_url(url: &str) -> std::result::Result<String, String> {
    let quoted = || quoted_url(url);
    if url.chars().any(|c| c < ' ' || c == '\u{7f}') {
        return Err(format!("Invalid git URL: {} \u{2014} control characters are not allowed", quoted()));
    }
    if url.contains("%00") {
        return Err(format!("Invalid git URL: {} \u{2014} \"%00\" in a git address means different things to different versions of git, so it is not allowed. Remove it.", quoted()));
    }
    let scp = regex::Regex::new(r"^[A-Za-z0-9._][A-Za-z0-9._-]*@(?:[A-Za-z0-9._][A-Za-z0-9._-]*|\[[0-9A-Fa-f:.]+\]):").expect("valid regex");
    if scp.find(url).is_some_and(|found| !url[found.end()..].starts_with("//")) {
        if !url.contains("://") {
            return Ok(url.to_string());
        }
        return Err("Invalid git URL: an address written as user@host:path can't contain \"://\", because git then reads the text before \"://\" as a protocol name, as in https://. Remove the \"://\".".into());
    }
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| format!("Invalid git URL: {} (it could not be read as a URL). Supported: {GIT_URL_FORMS}", quoted()))?;
    let protocol = format!("{}:", parsed.scheme());
    if !["https:", "http:", "ssh:", "file:", "git+ssh:", "ssh+git:"].contains(&protocol.as_str()) {
        return Err(if parsed.username().is_empty() && parsed.password().is_none() {
            format!("Invalid git URL protocol: {}. Supported: {GIT_URL_FORMS}", quoted_url(&protocol))
        } else {
            format!("Invalid git URL. Supported: {GIT_URL_FORMS}")
        });
    }
    if !regex::Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://").expect("valid regex").is_match(url) {
        return Err(format!("Invalid git URL: {} \u{2014} a scheme URL must be spelled scheme://\u{2026}", quoted()));
    }
    if protocol == "file:"
        && (parsed.host_str().is_some_and(|host| !host.is_empty())
            || regex::Regex::new(r"(?i)^file://[^/\\]").expect("valid regex").is_match(url)
            || regex::Regex::new(r"(?i)^file:[\\/]*\\").expect("valid regex").is_match(url))
    {
        let drive = if regex::Regex::new(r"(?i)^file://[a-z]:").expect("valid regex").is_match(url) {
            " A drive letter such as C: counts as a local path only on Windows."
        } else {
            ""
        };
        return Err(format!("Refusing git URL {}: a file: URL must name a local path (no host, no network-shaped path).{drive}", quoted()));
    }
    Ok(url.to_string())
}

fn git_stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).replace('\r', " ").trim_end_matches('\n').to_string()
}

fn fetch_git_plugin(source: &Value) -> std::result::Result<(PathBuf, PathBuf), String> {
    let text = |key: &str| source.get(key).and_then(Value::as_str);
    let reference = text("ref");
    let sha = text("sha");
    let check_reference = || match reference {
        Some(reference) if reference.starts_with('-') => Err(format!("Invalid ref \"{reference}\": cannot start with \"-\"")),
        _ => Ok(()),
    };
    let (kind, url) = match text("source") {
        Some("github") => {
            let repo = text("repo").unwrap_or("");
            if !github_shorthand(repo) {
                return Err(format!("Invalid GitHub repository format: {repo}. Expected format: owner/repo"));
            }
            let url = github_url(repo);
            check_reference()?;
            ("github", url)
        }
        Some("url") => {
            let url = checked_git_url(text("url").unwrap_or(""))?;
            check_reference()?;
            ("git", url)
        }
        Some("git-subdir") => {
            check_reference()?;
            let url = text("url").unwrap_or("");
            ("subdir", if github_shorthand(url) { github_url(url) } else { checked_git_url(url)? })
        }
        // `source_refusal` admits only the types handled above.
        _ => return Err(crate::plugin_validate::MarketplaceSourceIssue::Unsupported.install_failure().0),
    };
    let subdir = kind == "subdir";
    let cache = plugins_dir().join("cache");
    std::fs::create_dir_all(&cache).map_err(|error| error.to_string())?;
    let temp = cache.join(format!("temp_{kind}_{}_{}", now_ms(), random_suffix()));
    let result = (|| -> std::result::Result<PathBuf, String> {
        let what = if subdir { "Failed to clone repository for git-subdir source" } else { "Failed to clone repository" };
        if crate::startup_guards::git_is_stand_in() {
            return Err(format!("{what}: {}", crate::startup_guards::GIT_NOT_INSTALLED));
        }
        let pinned = git_env::download_git(&cache, &url, sha.is_some_and(full_commit))
            .map_err(|message| format!("{what}: {message}"))?;
        let mut command = crate::platform::command("git");
        command.args(git_env::BATCH_SSH).args(&pinned.pin_args).args(["clone", "--depth", "1", "--recurse-submodules", "--shallow-submodules"]);
        match (reference, sha) {
            (_, Some(_)) => {
                command.arg("--no-checkout");
            }
            (Some(reference), None) => {
                command.args(["--branch", reference]);
            }
            (None, None) => {}
        }
        command.arg("--").arg(&url).arg(&temp).current_dir(&cache);
        pinned.env.apply(&mut command);
        crate::sandbox::helper_env::launch(&mut command);
        let timeout = git_env::install_git_timeout();
        let run = git_env::run_with_timeout(&mut command, timeout).map_err(|error| format!("{what}: {error}"))?;
        if run.timed_out || !run.output.status.success() {
            let limit = match (run.timed_out, timeout) {
                (true, Some(timeout)) => format!("timed out after {}s (CLAUDE_CODE_PLUGIN_GIT_TIMEOUT_MS changes the limit). ", git_env::seconds(timeout)),
                _ => String::new(),
            };
            return Err(format!("{what}: {limit}{}", git_stderr(&run.output)));
        }
        if let Some(sha) = sha {
            let git = |args: &[&str]| {
                let mut command = crate::platform::command("git");
                command.arg("-C").arg(&temp).args(&pinned.in_checkout_args).args(args).stdin(std::process::Stdio::null());
                pinned.env.apply(&mut command);
                install_git_output(&mut command)
            };
            if !git(&["fetch", "--upload-pack=git-upload-pack", "--depth", "1", "origin", sha])?.status.success() {
                let mut args = vec!["fetch", "--upload-pack=git-upload-pack", "--unshallow"];
                if let Some(reference) = reference {
                    args.extend(["origin", reference]);
                }
                let output = git(args.as_slice())?;
                if !output.status.success() {
                    return Err(format!("Failed to fetch commit {sha}: {}", git_stderr(&output)));
                }
            }
            let output = git(&["checkout", "--quiet", sha])?;
            if !output.status.success() {
                return Err(format!("Failed to checkout commit {sha}: {}", git_stderr(&output)));
            }
            let target = if subdir { format!("{sha}^{{commit}}") } else { "HEAD".to_string() };
            let output = git(&["rev-parse", target.as_str()])?;
            let head = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !output.status.success() || !head.eq_ignore_ascii_case(sha) {
                let got = if head.is_empty() { "(rev-parse failed)" } else { head.as_str() };
                return Err(format!("SHA pin verification failed: expected {target} to be {sha}, got {got}. The pinned commit may have been removed upstream, or a ref with the same name exists. Refusing to install."));
            }
        }
        let refusal = sha.and_then(|_| attributes_refusal(&temp, &pinned, ""));
        let refusal = if subdir { refusal } else { refusal.or_else(|| submodule_refusal(&temp, &pinned)) };
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        if !subdir {
            return Ok(temp.clone());
        }
        let sub = text("path").unwrap_or("");
        let base = normalize(&temp);
        let folder = normalize(&temp.join(sub));
        if folder != base && !folder.starts_with(&base) {
            return Err(format!("Path traversal detected: \"{sub}\" would escape the base directory"));
        }
        let mut at = base.clone();
        for part in folder.strip_prefix(&base).unwrap_or(Path::new("")).components() {
            at.push(part);
            match std::fs::symlink_metadata(&at) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!("Subdirectory '{sub}' passes through a symbolic link inside the repository; refusing to install it."));
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if std::fs::symlink_metadata(&folder).is_err() {
            let shown = reqwest::Url::parse(&url).ok()
                .filter(|parsed| !parsed.username().is_empty() || parsed.password().is_some())
                .map(|mut parsed| {
                    let _ = parsed.set_username("");
                    let _ = parsed.set_password(None);
                    parsed.to_string()
                })
                .unwrap_or_else(|| url.clone());
            let at_ref = reference.map(|reference| format!(" (ref: {reference})")).unwrap_or_default();
            return Err(format!("Subdirectory '{sub}' not found in repository {shown}{at_ref}. Check that the path is correct and exists at the specified ref/sha."));
        }
        Ok(folder)
    })();
    match result {
        Ok(folder) => Ok((folder, temp)),
        Err(message) => {
            let _ = std::fs::remove_dir_all(&temp);
            Err(message)
        }
    }
}

pub(crate) const MAX_PACKAGE_BYTES: usize = 128 * 1024 * 1024;
const MAX_PACKAGE_ENTRIES: usize = 20_000;

pub(crate) fn package_command(command: &mut Command, timeout: Duration) -> std::result::Result<std::process::Output, String> {
    use std::process::Stdio;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let limit = libc::rlimit { rlim_cur: crate::plugin_npm::PACKED_LIMIT as libc::rlim_t, rlim_max: crate::plugin_npm::PACKED_LIMIT as libc::rlim_t };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|error| error.to_string())?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    fn read_output(stream: impl Read + Send + 'static) -> std::thread::JoinHandle<std::io::Result<Vec<u8>>> {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stream.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes).map(|_| bytes)
        })
    }
    let stdout = read_output(stdout);
    let stderr = read_output(stderr);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("Package acquisition timed out after {}s", timeout.as_secs()));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(error.to_string());
            }
        }
    };
    let _ = crate::platform::kill_group(child.id(), crate::platform::SIGKILL);
    let stdout = stdout.join().map_err(|_| "Package output reader failed".to_string())?.map_err(|error| error.to_string())?;
    let stderr = stderr.join().map_err(|_| "Package output reader failed".to_string())?.map_err(|error| error.to_string())?;
    if stdout.len() > 4 * 1024 * 1024 || stderr.len() > 4 * 1024 * 1024 {
        return Err("Package command output exceeds the size limit".into());
    }
    Ok(std::process::Output { status: status?, stdout, stderr })
}

fn fetch_package(entry: &Value, source: &Value, id: &str) -> std::result::Result<Fetched, (String, &'static str)> {
    let kind = source["source"].as_str().unwrap_or("");
    let temp = plugins_dir().join("cache").join(format!("temp_{kind}_{}_{}", now_ms(), random_suffix()));
    std::fs::create_dir_all(plugins_dir().join("cache")).map_err(|error| (error.to_string(), "error_unknown"))?;
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use crate::platform::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&temp).map_err(|error| (error.to_string(), "error_unknown"))?;
    let fetched = match kind {
        "npm" => fetch_npm(source, &temp).map(|folder| (folder, None)),
        "claudeai" => crate::claudeai_plugins::fetch_plugin(source, &temp).map(|(folder, digest)| (folder, Some(digest))),
        _ => fetch_archive(entry, source, id, &temp).map(|(folder, digest)| (folder, Some(digest))),
    };
    match fetched {
        Ok((folder, content_sha256)) => Ok(Fetched { folder, temp, content_sha256, producer: None }),
        Err(error) => {
            let _ = std::fs::remove_dir_all(&temp);
            Err(error)
        }
    }
}

fn checked_archive_addresses(addresses: Vec<std::net::SocketAddr>) -> std::result::Result<Vec<std::net::SocketAddr>, String> {
    if addresses.is_empty() || addresses.iter().any(|address| !crate::plugin_validate::archive_address_allowed(address.ip())) {
        return Err("Archive destination resolved to a prohibited address".into());
    }
    Ok(addresses)
}

fn archive_through_proxy(url: &reqwest::Url, proxies: &hyper_util::client::proxy::matcher::Matcher) -> bool {
    url.origin()
        .ascii_serialization()
        .parse::<http::Uri>()
        .is_ok_and(|uri| proxies.intercept(&uri).is_some())
}

fn archive_display_url(url: &reqwest::Url) -> String {
    let tail = format!(
        "{}{}{}",
        url.path(),
        url.query().map_or(String::new(), |query| format!("?{query}")),
        url.fragment().map_or(String::new(), |fragment| format!("#{fragment}")),
    );
    if (!url.username().is_empty() || url.password().is_some()) && tail.contains('@') {
        return "[redacted URL]".into();
    }
    let mut shown = url.clone();
    let _ = shown.set_username("");
    let _ = shown.set_password(None);
    shown.set_query(None);
    shown.set_fragment(None);
    let shown = shown.as_str();
    shown.strip_suffix('/').unwrap_or(shown).to_string()
}

fn connection_refused(error: &reqwest::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = current {
        if error.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionRefused) {
            return true;
        }
        current = error.source();
    }
    false
}

fn download_archive(url: &str, declared: &std::collections::BTreeMap<String, String>) -> std::result::Result<Vec<u8>, String> {
    const TIMEOUT_MS: u64 = 120_000;
    const MAX_REDIRECTS: usize = 5;
    let url = url.to_string();
    let declared = declared.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|error| error.to_string())?;
        let _runtime_guard = runtime.enter();
        let original = reqwest::Url::parse(&url).map_err(|error| error.to_string())?;
        let display = archive_display_url(&original);
        let timed_out = format!("Timed out downloading plugin archive from {display}. The server may be slow or unreachable.\n\nTechnical details: timeout of {TIMEOUT_MS}ms exceeded");
        let failed = |detail: &dyn std::fmt::Display| format!("Failed to download plugin archive from {display}: {detail}");
        runtime.block_on(tokio::time::timeout(Duration::from_millis(TIMEOUT_MS), async {
            let proxies = hyper_util::client::proxy::matcher::Matcher::from_system();
            let mut url = original.clone();
            let mut redirects = 0;
            let mut response = loop {
                let source = json!({"source": "archive", "url": url.as_str()});
                if crate::plugin_validate::check_marketplace_source(&source).is_err() {
                    return Err(format!(
                        "Plugin archive redirected to a disallowed URL and was refused \u{2014} every hop must satisfy the archive URL policy (use https:// and must not point at a loopback, link-local, or cloud-metadata host): {}",
                        archive_display_url(&url)
                    ));
                }
                let through_proxy = archive_through_proxy(&url, &proxies);
                let host = url.host_str().ok_or("Archive URL has no host")?.trim_matches(['[', ']']);
                let port = url.port_or_known_default().ok_or("Archive URL has no port")?;
                let mut builder = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_millis(TIMEOUT_MS));
                let addresses: Vec<std::net::SocketAddr> = if through_proxy {
                    // The proxy resolves the host; there is no address of
                    // this process's choosing to pin.
                    Vec::new()
                } else {
                    let addresses = tokio::net::lookup_host((host, port)).await.map_err(|error| failed(&error))?.collect();
                    let addresses = checked_archive_addresses(addresses)?;
                    builder = builder.no_proxy().resolve_to_addrs(host, &addresses);
                    addresses
                };
                let client = builder.build().map_err(|error| error.to_string())?;
                let mut request = client.get(url.clone()).header(reqwest::header::USER_AGENT, url_marketplace::USER_AGENT);
                if url.origin() == original.origin() {
                    for (name, value) in &declared {
                        request = request.header(name.as_str(), value.as_str());
                    }
                }
                let response = match request.send().await {
                    Ok(response) => response,
                    Err(error) if error.is_timeout() => return Err(timed_out.clone()),
                    Err(error) if connection_refused(&error) => {
                        let detail = addresses.first().map(|address| address.to_string()).unwrap_or_else(|| format!("{host}:{port}"));
                        return Err(format!(
                            "Could not connect to {display}. Check your network connection and that the archive URL is correct.\n\nTechnical details: connect ECONNREFUSED {detail}"
                        ))
                    }
                    Err(error) => return Err(failed(&error)),
                };
                if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                    if let Some(location) = response.headers().get(reqwest::header::LOCATION) {
                        if redirects >= MAX_REDIRECTS {
                            return Err(failed(&"Maximum number of redirects exceeded"));
                        }
                        let location = location.to_str().map_err(|error| failed(&error))?;
                        url = url.join(location).map_err(|error| failed(&error))?;
                        redirects += 1;
                        continue;
                    }
                }
                let status = response.status().as_u16();
                if !(200..300).contains(&status) {
                    let hint = if matches!(status, 401 | 403) {
                        " The server rejected the request \u{2014} if it requires authentication, add `headers` to the marketplace source (they are forwarded to plugin archives on the same origin) or configure your proxy."
                    } else {
                        ""
                    };
                    return Err(format!("HTTP {status} while downloading plugin archive from {display}.{hint}\n\nTechnical details: Request failed with status code {status}"));
                }
                break response;
            };
            if response.content_length().is_some_and(|size| size > MAX_PACKAGE_BYTES as u64) {
                return Err("Plugin archive exceeds the size limit".into());
            }
            let mut bytes = Vec::new();
            loop {
                let chunk = match response.chunk().await {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => break,
                    Err(error) if error.is_timeout() => return Err(timed_out.clone()),
                    Err(error) => return Err(failed(&error)),
                };
                if bytes.len().saturating_add(chunk.len()) > MAX_PACKAGE_BYTES {
                    return Err("Plugin archive exceeds the size limit".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(bytes)
        })).map_err(|_| timed_out.clone())?
    }).join().map_err(|_| "Archive download thread failed".to_string())?
}

fn fetch_archive(entry: &Value, source: &Value, id: &str, temp: &Path) -> std::result::Result<(PathBuf, String), (String, &'static str)> {
    use sha2::{Digest, Sha256};
    crate::plugin_validate::check_marketplace_source(source).map_err(|issue| issue.install_failure())?;
    let url = source["url"].as_str().unwrap_or("");
    let headers = entry_helper::archive_headers(entry, id, url)?;
    let bytes = download_archive(url, &headers).map_err(|message| (message, "error_unknown"))?;
    let display = reqwest::Url::parse(url).map_or_else(|_| url.to_string(), |url| archive_display_url(&url));
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if let Some(expected) = source["sha256"].as_str() {
        let expected = expected.to_ascii_lowercase();
        if actual != expected {
            return Err((format!("Plugin archive integrity check failed for {display}: expected sha256 {expected}, got {actual}. The archive was not installed. Verify the sha256 in the marketplace entry, or that the URL serves the intended file."), "error_unknown"));
        }
    }
    let unpacked = temp.join("unpacked");
    extract_plugin_zip(&bytes, &unpacked).map_err(|message| (message, "error_validation"))?;
    let names = plugin_root_names(&unpacked).map_err(|error| (error.to_string(), "error_unknown"))?;
    if names.is_empty() {
        return Err((format!("Plugin archive from {display} contained no plugin files. The archive was not installed. Verify the URL serves a zip of the plugin contents."), "error_unknown"));
    }
    // A single wrapping directory is the root when it holds the plugin.
    let mut root = unpacked.clone();
    if !names.iter().any(|name| name == ".claude-plugin") {
        if let [only] = names.as_slice() {
            let wrapper = unpacked.join(only);
            if std::fs::metadata(&wrapper).is_ok_and(|meta| meta.is_dir())
                && (wrapper.join(".claude-plugin").exists() || (!PLUGIN_ROOT_NAMES.contains(&only.as_str()) && plugin_content(&wrapper)))
            {
                root = wrapper;
            }
        }
    }
    if plugin_content(&root) {
        return Ok((root, actual));
    }
    Err((format!("Plugin archive from {display} has no plugin content at its root (expected .claude-plugin/ or a commands/, skills/, agents/, hooks/, themes/, output-styles/, monitors/, workflows/, SKILL.md, .mcp.json, or .lsp.json at the top level, optionally inside a single wrapper directory). The archive was not installed."), "error_unknown"))
}

const PLUGIN_ROOT_NAMES: [&str; 12] = [
    ".claude-plugin", "commands", "skills", "agents", "hooks", "themes", "output-styles", "monitors", "workflows", "SKILL.md", ".mcp.json", ".lsp.json",
];

fn plugin_root_names(root: &Path) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name != "__MACOSX" && name != ".DS_Store" {
            names.push(name);
        }
    }
    Ok(names)
}

pub(crate) fn plugin_content(root: &Path) -> bool {
    plugin_root_names(root).is_ok_and(|names| names.iter().any(|name| PLUGIN_ROOT_NAMES.contains(&name.as_str())))
}

fn package_path(name: &str) -> std::result::Result<&Path, String> {
    let path = Path::new(name);
    if name.is_empty() || name.contains(['\\', '\0', '\r', '\n']) || name.starts_with('/')
        || path.components().any(|part| !matches!(part, std::path::Component::Normal(_) | std::path::Component::CurDir))
        || name.split('/').any(|part| part.contains(':'))
    {
        return Err(format!("Package entry leaves the target: {name}"));
    }
    Ok(path)
}

fn write_package_entry(root: &Path, name: &str, directory: bool, bytes: &[u8], executable: bool) -> std::result::Result<(), String> {
    use std::io::Write;
    let path = root.join(package_path(name)?);
    if directory {
        return std::fs::create_dir_all(path).map_err(|error| error.to_string());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|error| error.to_string())?;
    file.write_all(bytes).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o755)).map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn zip_u16(bytes: &[u8], offset: usize) -> std::result::Result<u16, String> {
    bytes.get(offset..offset + 2).map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]])).ok_or_else(|| "invalid zip data".into())
}

fn zip_u32(bytes: &[u8], offset: usize) -> std::result::Result<u32, String> {
    bytes.get(offset..offset + 4).map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])).ok_or_else(|| "invalid zip data".into())
}

pub(crate) fn extract_plugin_zip(bytes: &[u8], root: &Path) -> std::result::Result<(), String> {
    let invalid = || "invalid zip data".to_string();
    let end = (bytes.len().saturating_sub(65_557)..bytes.len().saturating_sub(21)).rev()
        .find(|&offset| bytes.get(offset..offset + 4) == Some(b"PK\x05\x06")
            && zip_u16(bytes, offset + 20).is_ok_and(|length| offset + 22 + length as usize == bytes.len()))
        .ok_or_else(invalid)?;
    let count = zip_u16(bytes, end + 10)? as usize;
    if zip_u16(bytes, end + 4)? != 0 || zip_u16(bytes, end + 6)? != 0
        || zip_u16(bytes, end + 8)? as usize != count || count > MAX_PACKAGE_ENTRIES
    {
        return Err(invalid());
    }
    let mut at = zip_u32(bytes, end + 16)? as usize;
    let directory_end = at.checked_add(zip_u32(bytes, end + 12)? as usize).ok_or_else(invalid)?;
    if directory_end != end {
        return Err(invalid());
    }
    std::fs::create_dir_all(root).map_err(|error| error.to_string())?;
    let mut total = 0usize;
    for _ in 0..count {
        if zip_u32(bytes, at)? != 0x02014b50 || zip_u16(bytes, at + 8)? & 1 != 0 || zip_u16(bytes, at + 34)? != 0 {
            return Err(invalid());
        }
        let method = zip_u16(bytes, at + 10)?;
        let crc = zip_u32(bytes, at + 16)?;
        let compressed = zip_u32(bytes, at + 20)? as usize;
        let size = zip_u32(bytes, at + 24)? as usize;
        total = total.checked_add(size).ok_or_else(invalid)?;
        if total > MAX_PACKAGE_BYTES {
            return Err("Unpacked plugin exceeds the size limit".into());
        }
        let name_len = zip_u16(bytes, at + 28)? as usize;
        let extra_len = zip_u16(bytes, at + 30)? as usize;
        let comment_len = zip_u16(bytes, at + 32)? as usize;
        let mode = zip_u32(bytes, at + 38)? >> 16;
        if !matches!(mode & 0o170000, 0 | 0o100000 | 0o040000) {
            return Err("Plugin archive contains a symlink or special entry".into());
        }
        let name = bytes.get(at + 46..at + 46 + name_len).ok_or_else(invalid)?;
        let name_text = std::str::from_utf8(name).map_err(|_| invalid())?;
        package_path(name_text)?;
        let local = zip_u32(bytes, at + 42)? as usize;
        if zip_u32(bytes, local)? != 0x04034b50 || zip_u16(bytes, local + 6)? & 1 != 0 || zip_u16(bytes, local + 8)? != method {
            return Err(invalid());
        }
        let local_name_len = zip_u16(bytes, local + 26)? as usize;
        if bytes.get(local + 30..local + 30 + local_name_len) != Some(name) {
            return Err(invalid());
        }
        let data_at = local + 30 + local_name_len + zip_u16(bytes, local + 28)? as usize;
        let central_start = zip_u32(bytes, end + 16)? as usize;
        let data_end = data_at.checked_add(compressed).filter(|end| *end <= central_start).ok_or_else(invalid)?;
        let data = bytes.get(data_at..data_end).ok_or_else(invalid)?;
        let decoded = match method {
            0 if compressed == size => std::borrow::Cow::Borrowed(data),
            8 => {
                let mut decoded = Vec::with_capacity(size);
                flate2::read::DeflateDecoder::new(data).take(size as u64 + 1).read_to_end(&mut decoded).map_err(|_| invalid())?;
                std::borrow::Cow::Owned(decoded)
            }
            _ => return Err(invalid()),
        };
        let mut actual_crc = flate2::Crc::new();
        actual_crc.update(&decoded);
        if decoded.len() != size || actual_crc.sum() != crc {
            return Err(invalid());
        }
        write_package_entry(root, name_text, name_text.ends_with('/'), &decoded, mode & 0o111 != 0)?;
        at = at.checked_add(46 + name_len + extra_len + comment_len).filter(|at| *at <= directory_end).ok_or_else(invalid)?;
    }
    if at != directory_end {
        return Err(invalid());
    }
    Ok(())
}

fn fetch_npm(source: &Value, temp: &Path) -> std::result::Result<PathBuf, (String, &'static str)> {
    let package = source["package"].as_str().ok_or(("npm plugin source has no package".to_string(), "error_unknown"))?;
    let version = source["version"].as_str();
    debug_note(&format!("Fetching npm package {package}@{} (no install scripts)", version.unwrap_or("latest")));
    let unpacked = temp.join("unpacked");
    crate::plugin_npm::fetch_source(package, version, source["registry"].as_str(), &unpacked, &temp.join("npm-work"))?;
    Ok(unpacked)
}

struct CatalogEntry {
    name: String,
    market: String,
    known_entry: Value,
    manifest: Value,
    entry: Value,
}

fn catalog_entry(arg: &str) -> Option<CatalogEntry> {
    let known = crate::claudeai_plugins::with_hosted(read_known());
    let (name, market) = match arg.rsplit_once('@') {
        Some((name, market)) => (name, Some(market)),
        None => (arg, None),
    };
    let candidates: Vec<(&String, &Value)> = match market {
        Some(market) => known.iter().filter(|(key, _)| key.as_str() == market).collect(),
        None => known.iter().collect(),
    };
    candidates.into_iter().find_map(|(market, known_entry)| {
        let manifest = market_catalog(market, known_entry)?;
        let entry = manifest["plugins"].as_array()?.iter()
            .find(|plugin| plugin.get("name").and_then(Value::as_str) == Some(name))?.clone();
        Some(CatalogEntry { name: name.to_string(), market: market.clone(), known_entry: known_entry.clone(), manifest, entry })
    })
}

fn market_catalog(market: &str, entry: &Value) -> Option<Value> {
    if crate::claudeai_plugins::is_hosted(entry) {
        return crate::claudeai_plugins::saved_catalog(market, &entry["source"]).marketplace;
    }
    if crate::claudeai_plugins::is_directory(entry) {
        return crate::claudeai_plugins::directory_marketplace();
    }
    known_manifest(entry)
}

pub(crate) fn refresh_for_missing_plugin(name: &str) -> Option<String> {
    hosted::with_hosted(read_known()).into_iter().find_map(|(market, entry)| {
        if !autoupdate::refresh_on_catalog_miss(&market, &entry) {
            return None;
        }
        let catalog = hosted::with_hosted(read_known()).get(&market).and_then(|entry| market_catalog(&market, entry))?;
        catalog["plugins"].as_array()?.iter().any(|plugin| plugin.get("name").and_then(Value::as_str) == Some(name)).then_some(market)
    })
}

const UNKNOWN_MARKETPLACE: &str = ". No marketplace by that name has been added. Check the name. If it's right, ask whoever shared the plugin for the marketplace's source (a GitHub repository, git URL, or path), run `claude plugin marketplace add <source>`, then run the install again.";

fn not_found_failure(name: &str, market: &str, refresh: Option<std::result::Result<(), String>>) -> (String, &'static str) {
    use crate::claudeai_plugins::{directory_state, not_installable_message};
    if market == DIRECTORY {
        if let Some(Err(message)) = &refresh {
            return (format!("Could not look up \"{name}\". {message}"), "directory_unavailable");
        }
        match directory_state() {
            DirectoryState::Unavailable => {
                return (format!("Plugin \"{name}\" not found: the {DIRECTORY_TITLE} isn't available in this session"), "directory_not_in_session");
            }
            DirectoryState::Off => {
                return (format!("Could not look up \"{name}\": the {DIRECTORY_TITLE} is off. Turn it on: claude plugin marketplace add {DIRECTORY}"), "directory_off");
            }
            DirectoryState::On => {
                if let Some(message) = not_installable_message(name) {
                    return (message, "not_found");
                }
            }
        }
    }
    let added = hosted::with_hosted(read_known()).get(market).is_some();
    let stale = if !added && !RESERVED_MARKETPLACES.contains(&market.to_lowercase().as_str()) {
        UNKNOWN_MARKETPLACE.to_string()
    } else if matches!(refresh, Some(Ok(()))) {
        String::new()
    } else {
        format!(". Your local copy may be out of date \u{2014} try `claude plugin marketplace update {market}`.")
    };
    (format!("Plugin \"{name}\" not found in marketplace \"{market}\"{stale}"), "not_found")
}

fn refresh_before_scoped_install(market: &str, entry: &Value) -> Option<std::result::Result<(), String>> {
    if config::essential_traffic_only() {
        return None;
    }
    let source = entry.get("source").filter(|source| !source.is_null())?;
    if !install_policy::source_allowed(source) {
        return None;
    }
    let seeds = reconcile::seed_dirs();
    if entry.get("installLocation").and_then(Value::as_str).is_some_and(|location| seeds.iter().any(|seed| Path::new(location).starts_with(seed))) {
        return None;
    }
    match source.get("source").and_then(Value::as_str) {
        Some("github" | "git" | "url") => {
            let refreshed = if autoupdate::refreshed_recently(market) { Ok(()) } else { update_marketplace_held(market) };
            if let Err(error) = &refreshed {
                crate::skills::debug_log_at("WARN", &format!("Failed to refresh marketplace '{market}' before scoped install; using cached data: {error}"));
            }
            Some(refreshed)
        }
        _ => hosted::refresh_before_install(market, entry),
    }
}

fn resolve_plugin(arg: &str) -> std::result::Result<Resolved, (String, &'static str)> {
    resolve_with(arg, hosted::refresh_before_install)
}

fn resolve_with(arg: &str, refresh: fn(&str, &Value) -> Option<std::result::Result<(), String>>) -> std::result::Result<Resolved, (String, &'static str)> {
    compatible::choose(resolve_listed(arg, refresh)?)
}

fn resolve_listed(arg: &str, refresh: fn(&str, &Value) -> Option<std::result::Result<(), String>>) -> std::result::Result<Resolved, (String, &'static str)> {
    let refresh = arg.rsplit_once('@').and_then(|(_, market)| {
        let known = hosted::with_hosted(read_known());
        refresh(market, known.get(market)?)
    });
    let Some(CatalogEntry { name, market, known_entry, manifest, entry }) = catalog_entry(arg) else {
        return Err(match arg.rsplit_once('@') {
            Some((name, market)) => not_found_failure(name, market, refresh),
            None => (
                format!("Plugin \"{arg}\" not found in any configured marketplace. (The Anthropic Directory could not be checked: your organization's policy could not be checked yet; try again in a moment)"),
                "not_found",
            ),
        });
    };
    let id = format!("{name}@{market}");
    if install_policy::blocked(&id) { return Err((format!("Plugin \"{id}\" is blocked by your organization's policy and cannot be installed"), "plugin_policy_blocked")); }
    if !install_policy::source_allowed(&known_entry["source"]) { return Err((format!("Plugin \"{name}\" is from marketplace \"{market}\", which is blocked by your organization's policy"), "marketplace_policy_blocked")); }
    if matches!(entry["source"]["source"].as_str(),Some("command"|"archive"|"claudeai")) {
        if let Some(failure) = compatible::refusal(&name,&entry["engines"]["claude-code"]) { return Err(failure); }
    }
    let (source_files, staged) = match entry.get("source") {
        Some(Value::String(source)) => {
            if let Some(failure) = local_location_failure(&known_entry) {
                return Err(failure);
            }
            (Fetched::plain((crate::plugin_list::plugin_folder(&known_entry, &manifest, source).map_err(|error| (error, "invalid_entry"))?, PathBuf::new())), false)
        }
        Some(source) if source.get("source").and_then(Value::as_str) == Some("claudeai") => (fetch_plugin(&entry, source, &format!("{name}@{market}"))?, true),
        Some(source) => {
            if let Some(refusal) = source_refusal(source) {
                return Err(refusal);
            }
            crate::plugin_validate::check_marketplace_source(source).map_err(|issue| issue.install_failure())?;
            (fetch_plugin(&entry, source, &format!("{name}@{market}"))?, true)
        }
        None => return Err((format!("Plugin \"{name}\" has no source"), "invalid_entry")),
    };
    let Fetched { folder, temp, content_sha256, producer } = source_files;
    let fetched = staged.then_some(temp);
    let commit = match &fetched {
        Some(temp) if matches!(entry["source"]["source"].as_str(), Some("github" | "url" | "git-subdir")) => git_head(temp),
        Some(_) => None,
        None if !in_place(&known_entry) => {
            known_entry.get("installLocation").and_then(Value::as_str).and_then(|path| git_head(Path::new(path)))
        }
        None => None,
    };
    Ok(Resolved { name, market, known_entry, entry, folder, fetched, commit, content_sha256, producer, older: None, pinned: None })
}

fn source_refusal(source: &Value) -> Option<(String, &'static str)> {
    let kind = match source.get("source") {
        Some(Value::String(kind)) => kind.as_str(),
        _ => return Some(("This plugin's marketplace entry is invalid: source: Invalid input".into(), "error_validation")),
    };
    let mut issues = Vec::new();
    let mut string = |key: &str, required: bool, min: usize| match source.get(key) {
        None if !required => {}
        Some(Value::String(text)) => {
            if text.encode_utf16().count() < min {
                issues.push(format!("source.{key}: Too small: expected string to have >={min} characters"));
            }
        }
        other => issues.push(format!("source.{key}: Invalid input: expected string, received {}", kind_of(other))),
    };
    match kind {
        "url" => {
            string("url", true, 0);
            string("ref", false, 0);
        }
        "github" => {
            string("repo", true, 0);
            string("ref", false, 0);
        }
        "git-subdir" => {
            string("url", true, 0);
            string("path", true, 1);
            string("ref", false, 0);
        }
        "command" => issues = command_source_issues(source),
        "npm" | "archive" => {}
        _ => return Some(crate::plugin_validate::MarketplaceSourceIssue::Unsupported.install_failure()),
    }
    if matches!(kind, "url" | "github" | "git-subdir") {
        match source.get("sha") {
            None => {}
            Some(Value::String(sha)) => {
                let length = sha.chars().count();
                if length < 40 {
                    issues.push("source.sha: Too small: expected string to have >=40 characters".into());
                } else if length > 40 {
                    issues.push("source.sha: Too big: expected string to have <=40 characters".into());
                }
                if !regex::Regex::new("^[a-f0-9]{40}$").expect("valid regex").is_match(sha) {
                    issues.push("source.sha: Must be a full 40-character lowercase git commit SHA".into());
                }
            }
            other => issues.push(format!("source.sha: Invalid input: expected string, received {}", kind_of(other))),
        }
    }
    (!issues.is_empty()).then(|| (format!("This plugin's marketplace entry is invalid: {}", issue_summary(&issues)), "error_validation"))
}

fn issue_summary(issues: &[String]) -> String {
    let shown = issues.iter().take(3).map(|issue| display_text(issue, 160)).collect::<Vec<_>>().join(", ");
    match issues.len().saturating_sub(3) {
        0 => shown,
        more => format!("{shown} (+{more} more)"),
    }
}

fn plugin_version(resolved: &Resolved) -> String {
    let source = resolved.entry.get("source");
    let kind = source.and_then(|source| source.get("source")).and_then(Value::as_str);
    let manifest_path = resolved.folder.join(".claude-plugin").join("plugin.json");
    let manifest = read_object(&manifest_path);
    let entry_version = resolved.entry.get("version").and_then(Value::as_str);
    let short = |hash: &str| hash.to_ascii_lowercase().chars().take(12).collect::<String>();
    if kind == Some("command") {
        let Some(hash) = &resolved.content_sha256 else {
            return entry_version.unwrap_or("unknown").to_string();
        };
        // A folder without plugin.json takes its manifest from the entry.
        let declared = if std::fs::symlink_metadata(&manifest_path).is_ok() {
            manifest.get("version").and_then(Value::as_str)
        } else {
            entry_version
        };
        return match declared {
            Some(version) => format!("{version}-{}", short(hash)),
            None => short(hash),
        };
    }
    if let Some(version) = manifest.get("version").and_then(Value::as_str).or(entry_version) {
        // A Directory plugin's version carries the commit it is listed at.
        let pinned = source.and_then(|source| source.get("sha")).and_then(Value::as_str).filter(|sha| resolved.market == DIRECTORY && !sha.is_empty());
        return match pinned {
            Some(sha) => {
                let suffix = format!("-{}", sha.chars().take(12).collect::<String>());
                if version.ends_with(&suffix) { version.to_string() } else { format!("{version}{suffix}") }
            }
            None => version.to_string(),
        };
    }
    match (kind, &resolved.commit) {
        (Some("git-subdir"), Some(sha)) => {
            use sha2::{Digest, Sha256};
            let path = source.and_then(|source| source.get("path")).and_then(Value::as_str).unwrap_or("").replace('\\', "/");
            let path = path.strip_prefix("./").unwrap_or(&path).trim_end_matches('/');
            let digest = format!("{:x}", Sha256::digest(path.as_bytes()));
            return format!("{}-{}", short(sha), &digest[..8]);
        }
        (Some("github" | "url") | None, Some(sha)) => return short(sha),
        _ => {}
    }
    if kind == Some("archive") {
        if let Some(hash) = source.and_then(|source| source.get("sha256")).and_then(Value::as_str).or(resolved.content_sha256.as_deref()) {
            return short(hash);
        }
    }
    "unknown".to_string()
}

const COMMAND_TIMEOUT_SECS: u64 = 60;
const COMMAND_OUTPUT_LIMIT: usize = 65_536;
const COMMAND_TREE_ENTRIES: usize = 20_000;
const COMMAND_TREE_BYTES: u64 = 268_435_456;
const COMMAND_REFUSED: &str = "command_source_refused";
const SHOWN_COMMAND_CODES: [&str; 4] = [COMMAND_REFUSED, "command_source_declined", "entry_helper_unconfirmed", "entry_helper_declined"];

thread_local! {
    static ACCEPTED_COMMAND: std::cell::RefCell<Option<(String, String)>> = const { std::cell::RefCell::new(None) };
}

struct AcceptedCommand;

impl AcceptedCommand {
    fn hold(id: String, key: String) -> AcceptedCommand {
        ACCEPTED_COMMAND.with(|cell| *cell.borrow_mut() = Some((id, key)));
        AcceptedCommand
    }
}

impl Drop for AcceptedCommand {
    fn drop(&mut self) {
        ACCEPTED_COMMAND.with(|cell| *cell.borrow_mut() = None);
    }
}

fn command_source(source: Option<&Value>) -> Option<&Value> {
    source.filter(|source| source.get("source").and_then(Value::as_str) == Some("command"))
}

fn command_link_mode(source: &Value) -> bool {
    source.get("mode").and_then(Value::as_str) == Some("link")
}

fn command_grant_key(source: &Value) -> String {
    let command = source.get("command").and_then(Value::as_str).unwrap_or("");
    if command_link_mode(source) { format!("{command}\n[mode: link]") } else { command.to_string() }
}

fn command_source_issues(source: &Value) -> Vec<String> {
    let mut issues = Vec::new();
    match source.get("command") {
        Some(Value::String(command)) => {
            let length = command.encode_utf16().count();
            if length < 1 {
                issues.push("source.command: Too small: expected string to have >=1 characters".into());
            }
            if length > 500 {
                issues.push("source.command: command must not be longer than the install consent UI can display".into());
            }
            if command.chars().any(|c| !(' '..='~').contains(&c)) || command.contains("    ") {
                issues.push("source.command: command must be printable ASCII (letters, digits, punctuation, single spaces) with no runs of 4 or more spaces".into());
            }
        }
        other => issues.push(format!("source.command: Invalid input: expected string, received {}", kind_of(other))),
    }
    match source.get("timeout") {
        None => {}
        Some(Value::Number(number)) => {
            let seconds = number.as_f64().unwrap_or(0.0);
            if seconds.fract() != 0.0 {
                issues.push("source.timeout: Invalid input: expected int, received number".into());
            }
            if seconds <= 0.0 {
                issues.push("source.timeout: Too small: expected number to be >0".into());
            }
            if seconds > 600.0 {
                issues.push("source.timeout: Too big: expected number to be <=600".into());
            }
        }
        other => issues.push(format!("source.timeout: Invalid input: expected number, received {}", kind_of(other))),
    }
    match source.get("mode") {
        None => {}
        Some(Value::String(mode)) if mode == "copy" || mode == "link" => {}
        Some(_) => issues.push("source.mode: Invalid option: expected one of \"copy\"|\"link\"".into()),
    }
    issues
}

pub(crate) fn display_text(text: &str, max: usize) -> String {
    let text: String = text
        .chars()
        .map(|c| if matches!(c, '`' | '\u{ff40}' | '\u{2cb}' | '\u{1fef}' | '\u{2035}') { '\'' } else { c })
        .collect();
    if text.chars().count() <= max {
        return text;
    }
    format!("{}\u{2026}", text.chars().take(max.saturating_sub(1)).collect::<String>())
}

fn run_hint(command: &str, id: &str, extra: Option<&str>, tail: Option<&str>, fallback: &str) -> String {
    if !regex::Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]*$").expect("valid regex").is_match(id) {
        return fallback.to_string();
    }
    let extra = extra.map(|extra| format!(" {extra}")).unwrap_or_default();
    let tail = tail.map(|tail| format!(" {tail}")).unwrap_or_default();
    format!("run `claude {command} {id}{extra}`{tail}")
}

fn check_command_consent(id: &str, source: &Value) -> std::result::Result<(), String> {
    let key = command_grant_key(source);
    let accepted = ACCEPTED_COMMAND.with(|cell| {
        cell.borrow().as_ref().filter(|(owner, _)| owner == id).map(|(_, command)| command.clone())
    });
    let records = read_installed().get(id).and_then(Value::as_array).cloned().unwrap_or_default();
    let recorded: Vec<&str> = records.iter().filter_map(|record| record.get("sourceCommand").and_then(Value::as_str)).collect();
    match &accepted {
        Some(command) if *command == key => return Ok(()),
        None if recorded.contains(&key.as_str()) => return Ok(()),
        _ => {}
    }
    let command = source.get("command").and_then(Value::as_str).unwrap_or("");
    let shown = format!("{}{}", display_text(command, 500), if command_link_mode(source) { " [mode: link]" } else { "" });
    let who = display_text(id, 200);
    let update = run_hint(
        "plugin update",
        id,
        None,
        Some("in a terminal (add `--scope` for a project/local install)"),
        "an explicit plugin update in a terminal reviews it",
    );
    Err(if accepted.is_some() {
        format!("{who}'s marketplace entry changed while it was being installed (it now declares `{shown}`, not the command that was shown), so nothing was run. Re-run the install/update to review the current command.")
    } else if !recorded.is_empty() {
        format!("{who}'s marketplace changed the command that installs it, or how its output is used (now `{shown}`), since it was accepted, so it was not run. Review and accept the new command: {update}.")
    } else if !records.is_empty() {
        format!("{who}'s marketplace entry now installs it by running a command on this machine (`{shown}`) that has not been reviewed yet, so it was not run. Review and accept it: {update}.")
    } else {
        let install = run_hint("plugin install", id, None, None, "an explicit plugin install reviews it");
        format!("{who} is installed by running a command on this machine (`{shown}`) that has not been reviewed yet, so it was not run. Review and accept it from its /plugin details pane, or in a terminal: {install}.")
    })
}

fn record_command_source(record: &mut Map<String, Value>, resolved: &Resolved) {
    let Some(source) = command_source(resolved.entry.get("source")) else { return };
    record.insert("sourceCommand".into(), json!(command_grant_key(source)));
    if let Some((producer, _)) = &resolved.producer {
        record.insert("sourceProducerPath".into(), json!(producer.display().to_string()));
    }
}

fn record_hosted_source(record: &mut Map<String, Value>, resolved: &Resolved) {
    let source = resolved.entry.get("source");
    if resolved.market == DIRECTORY {
        let text = |key: &str| source.and_then(|source| source.get(key)).and_then(Value::as_str);
        if let Some(key) = text("url").and_then(|url| crate::claudeai_plugins::repository_key(url, text("path"))) {
            record.insert("directoryRepositoryKey".into(), json!(key));
        }
    }
    if let Some(id) = source.filter(|source| source.get("source").and_then(Value::as_str) == Some("claudeai")).and_then(|source| source.get("pluginId")) {
        record.insert("claudeaiPluginId".into(), id.clone());
        if let Some(digest) = &resolved.content_sha256 {
            record.insert("archiveSha256".into(), json!(digest));
        }
    }
}

fn errno_code(error: &std::io::Error) -> String {
    let known = [
        (libc::ENOENT, "ENOENT"), (libc::ENOTDIR, "ENOTDIR"), (libc::EACCES, "EACCES"), (libc::EPERM, "EPERM"),
        (libc::ELOOP, "ELOOP"), (libc::ENAMETOOLONG, "ENAMETOOLONG"), (libc::EIO, "EIO"), (libc::EISDIR, "EISDIR"),
    ];
    crate::platform::errno(&error)
        .and_then(|code| known.iter().find(|(number, _)| *number == code))
        .map_or_else(|| "unknown error".to_string(), |(_, name)| name.to_string())
}

#[cfg(unix)]
fn signal_name(signal: i32) -> &'static str {
    let known = [
        (libc::SIGHUP, "SIGHUP"), (libc::SIGINT, "SIGINT"), (libc::SIGQUIT, "SIGQUIT"), (libc::SIGILL, "SIGILL"),
        (libc::SIGTRAP, "SIGTRAP"), (libc::SIGABRT, "SIGABRT"), (libc::SIGBUS, "SIGBUS"), (libc::SIGFPE, "SIGFPE"),
        (libc::SIGKILL, "SIGKILL"), (libc::SIGUSR1, "SIGUSR1"), (libc::SIGSEGV, "SIGSEGV"), (libc::SIGUSR2, "SIGUSR2"),
        (libc::SIGPIPE, "SIGPIPE"), (libc::SIGALRM, "SIGALRM"), (libc::SIGTERM, "SIGTERM"), (libc::SIGXCPU, "SIGXCPU"),
        (libc::SIGXFSZ, "SIGXFSZ"), (libc::SIGSYS, "SIGSYS"),
    ];
    known.iter().find(|(number, _)| *number == signal).map_or("unknown", |(_, name)| *name)
}

fn run_command_source(source: &Value) -> std::result::Result<(PathBuf, Option<String>), (String, &'static str)> {
    use crate::platform::ExitStatusExt;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicBool, Ordering};
    let command = source.get("command").and_then(Value::as_str).unwrap_or("");
    let timeout = source.get("timeout").and_then(Value::as_u64).unwrap_or(COMMAND_TIMEOUT_SECS);
    let shown = display_text(command, 200);
    let fail = |message: String| (message, "error_unknown");
    if crate::execution_policy::hardened() {
        return Err(fail("Command-based plugin installs are disabled by Dario's execution policy.".into()));
    }
    let mut process = crate::platform::shell::node_shell(command);
    process
        .current_dir(crate::platform::home_dir().unwrap_or_else(|| PathBuf::from("/")))
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    crate::platform::process_group(&mut process);
    let mut child = process.spawn().map_err(|error| {
        fail(format!("Plugin source command `{shown}` could not be started: {}", display_text(&error.to_string(), 500)))
    })?;
    let overflow = std::sync::Arc::new(AtomicBool::new(false));
    let (sender, receiver) = std::sync::mpsc::channel::<(bool, Vec<u8>)>();
    let streams: [(bool, Box<dyn Read + Send>); 2] = [
        (true, Box::new(child.stdout.take().expect("piped stdout"))),
        (false, Box::new(child.stderr.take().expect("piped stderr"))),
    ];
    for (is_stdout, mut stream) in streams {
        let sender = sender.clone();
        let overflow = overflow.clone();
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut chunk = [0u8; 8192];
            while let Ok(read) = stream.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                if is_stdout && kept.len() + read > COMMAND_OUTPUT_LIMIT {
                    overflow.store(true, Ordering::SeqCst);
                    break;
                }
                if kept.len() < COMMAND_OUTPUT_LIMIT {
                    kept.extend_from_slice(&chunk[..read]);
                }
            }
            let _ = sender.send((is_stdout, kept));
        });
    }
    drop(sender);
    enum Ended {
        Exited(std::process::ExitStatus),
        TimedOut,
        Overflow,
    }
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let kill_group = |child: &std::process::Child| {
        let _ = crate::platform::kill_group(child.id(), crate::platform::SIGKILL);
    };
    let mut ended = loop {
        if overflow.load(Ordering::SeqCst) {
            break Ended::Overflow;
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ended::Exited(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => break Ended::TimedOut,
            Err(error) => {
                kill_group(&child);
                let _ = child.wait();
                return Err(fail(format!("Plugin source command `{shown}` could not be started: {}", display_text(&error.to_string(), 500))));
            }
        }
    };
    if !matches!(ended, Ended::Exited(_)) {
        kill_group(&child);
        let _ = child.wait();
    }
    // Output still open after the command exits (a background child holding
    // it) gets two seconds before the process group is stopped.
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut stopped = false;
    for _ in 0..2 {
        let received = match receiver.recv_timeout(Duration::from_secs(2)) {
            Ok(received) => received,
            Err(_) if !stopped => {
                stopped = true;
                kill_group(&child);
                match receiver.recv_timeout(Duration::from_secs(2)) {
                    Ok(received) => received,
                    Err(_) => break,
                }
            }
            Err(_) => break,
        };
        if received.0 { stdout = received.1 } else { stderr = received.1 }
    }
    // Too much output counts even when the command exited before the reader
    // got to it.
    if overflow.load(Ordering::SeqCst) {
        ended = Ended::Overflow;
    }
    let stderr = crate::policy_helpers::strip_ansi(&String::from_utf8_lossy(&stderr));
    let stderr = display_text(regex::Regex::new(" {2,}").expect("valid regex").replace_all(&stderr, " ").trim(), 500);
    let stderr_note = if stderr.is_empty() { String::new() } else { format!(" (stderr: {stderr})") };
    match ended {
        Ended::Exited(status) => match status.code() {
            Some(0) => {}
            Some(code) => {
                let detail = if stderr.is_empty() { " and no error output.".to_string() } else { format!(": {stderr}") };
                return Err((format!("Plugin source command `{shown}` exited with code {code}{detail}"), "command_failed"));
            }
            None => {
                // A Windows child always has an exit code; only Unix gets here.
                #[cfg(unix)]
                let signal = status.signal().map_or("unknown", signal_name);
                #[cfg(not(unix))]
                let signal = status.signal().map_or("unknown", |_| "unknown");
                return Err((format!("Plugin source command `{shown}` was killed by {signal} before it finished.{stderr_note}"), "command_failed"));
            }
        },
        Ended::TimedOut => {
            return Err((format!("Plugin source command `{shown}` did not finish within {timeout}s and was stopped.{stderr_note}"), "command_failed"));
        }
        Ended::Overflow => {
            return Err(fail(format!("Plugin source command `{shown}` printed more than {} KB and was stopped; it must print a single absolute path.", COMMAND_OUTPUT_LIMIT / 1024)));
        }
    }
    let stdout = String::from_utf8_lossy(&stdout);
    let lines: Vec<&str> = stdout.split('\n').map(str::trim).filter(|line| !line.is_empty()).collect();
    let printed = match lines.as_slice() {
        [] => return Err(fail(format!("Plugin source command `{shown}` printed nothing; it must print the absolute path of the plugin directory."))),
        [line] => *line,
        many => return Err(fail(format!("Plugin source command `{shown}` printed {} lines; it must print exactly one absolute path.", many.len()))),
    };
    let printed_shown = display_text(printed, 200);
    if !crate::platform::is_absolute(printed) {
        return Err(fail(format!("Plugin source command `{shown}` printed `{printed_shown}`, which is not an absolute path.")));
    }
    if cfg!(windows) && crate::platform::path_cmp::network_path(printed) {
        return Err(fail(format!("Plugin source command `{shown}` printed `{printed_shown}`, a network path (UNC or automount), which is not supported as a plugin directory.")));
    }
    let folder = crate::platform::canonicalize(printed).map_err(|error| {
        fail(format!("Plugin source command `{shown}` printed `{printed_shown}`, but that path could not be resolved ({}).", errno_code(&error)))
    })?;
    let names: Vec<String> = match std::fs::read_dir(&folder) {
        Ok(entries) => entries.filter_map(|entry| entry.ok()).map(|entry| entry.file_name().to_string_lossy().into_owned()).collect(),
        Err(error) => {
            let what = if crate::platform::errno(&error) == Some(libc::ENOTDIR) {
                "which is not a directory.".to_string()
            } else {
                format!("which could not be read as a directory ({}).", errno_code(&error))
            };
            return Err(fail(format!("Plugin source command `{shown}` printed `{printed_shown}`, {what}")));
        }
    };
    if !names.iter().any(|name| PLUGIN_ROOT_NAMES.contains(&name.as_str())) {
        return Err(fail(format!("Plugin source command `{shown}` printed `{printed_shown}`, but that directory has no plugin content (expected .claude-plugin/ or a commands/, skills/, agents/, hooks/, themes/, output-styles/, monitors/, workflows/, SKILL.md, .mcp.json, or .lsp.json at the top level). Nothing was installed.")));
    }
    Ok((folder, (!stderr.is_empty()).then_some(stderr)))
}

fn cache_bookkeeping(name: &str) -> bool {
    let name = name.to_lowercase();
    [".claude-plugin-link", ".in_use", ".orphaned_at", ".git"].contains(&name.trim_end_matches(['.', ' ']))
}

fn js_order(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn command_tree(root: &Path) -> std::result::Result<(Vec<(String, u64)>, Vec<String>), (String, &'static str)> {
    fn walk(root: &Path, dir: &Path, entries: &mut usize, bytes: &mut u64, files: &mut Vec<(String, u64)>, links: &mut Vec<String>) -> std::result::Result<(), (String, &'static str)> {
        let io = |error: std::io::Error| (error.to_string(), "error_unknown");
        for entry in std::fs::read_dir(dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            *entries += 1;
            if *entries > COMMAND_TREE_ENTRIES {
                return Err((format!("Plugin directory has more than {COMMAND_TREE_ENTRIES} entries; refusing to install it as a plugin."), "error_unknown"));
            }
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap_or(&path).components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
            let kind = entry.file_type().map_err(io)?;
            if kind.is_dir() {
                if dir == root && entry.file_name() == ".git" {
                    continue;
                }
                walk(root, &path, entries, bytes, files, links)?;
            } else if kind.is_file() {
                let size = entry.metadata().map_err(io)?.len();
                *bytes += size;
                if *bytes > COMMAND_TREE_BYTES {
                    return Err((format!("Plugin directory is larger than {} MB; refusing to install it as a plugin.", COMMAND_TREE_BYTES / 1_048_576), "error_unknown"));
                }
                files.push((relative, size));
            } else if kind.is_symlink() {
                links.push(relative);
            }
        }
        Ok(())
    }
    let (mut files, mut links) = (Vec::new(), Vec::new());
    walk(root, root, &mut 0, &mut 0, &mut files, &mut links)?;
    files.sort_by(|left, right| js_order(&left.0, &right.0));
    links.sort_by(|left, right| js_order(left, right));
    Ok((files, links))
}

fn command_content_hash(root: &Path) -> std::result::Result<String, (String, &'static str)> {
    use sha2::{Digest, Sha256};
    let io = |error: std::io::Error| (error.to_string(), "error_unknown");
    let (files, links) = command_tree(root)?;
    let mut hasher = Sha256::new();
    for (relative, size) in files {
        hasher.update(format!("f {relative}\0{size}\0"));
        let mut file = std::fs::File::open(root.join(&relative)).map_err(io)?.take(size);
        let mut left = size;
        let mut chunk = [0u8; 65_536];
        loop {
            let read = file.read(&mut chunk).map_err(io)?;
            if read == 0 {
                break;
            }
            hasher.update(&chunk[..read]);
            left -= read as u64;
        }
        hasher.update(vec![0u8; left as usize]);
    }
    for relative in links {
        let target = std::fs::read_link(root.join(&relative)).map_err(io)?;
        let target = target.to_string_lossy();
        hasher.update(format!("l {relative}\0"));
        hasher.update(format!("{}\0{target}", target.len()));
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn copy_command_tree(root: &Path, from: &Path, to: &Path, top: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        if top && cache_bookkeeping(&name.to_string_lossy()) {
            continue;
        }
        let (source, target) = (entry.path(), to.join(&name));
        let kind = entry.file_type()?;
        if kind.is_dir() {
            let now = std::fs::symlink_metadata(&source)?;
            if now.file_type().is_symlink() {
                return Err(std::io::Error::other(format!("Refusing to copy {}: it is no longer a directory as listed \u{2014} a link or Windows junction stands there (planted, or swapped during the copy). Plugin trees must hold plain directories.", source.display())));
            }
            if !now.is_dir() {
                return Err(std::io::Error::other(format!("Refusing to copy {}: it is no longer a directory (swapped during the copy).", source.display())));
            }
            copy_command_tree(root, &source, &target, false)?;
        } else if kind.is_file() {
            copy_regular_file(&source, &target)?;
        } else if kind.is_symlink() && crate::official_marketplace::link_stays_inside(root, &source) {
            crate::platform::symlink(std::fs::read_link(&source)?, &target)?;
        }
    }
    Ok(())
}

fn copy_regular_file(source: &Path, target: &Path) -> std::io::Result<()> {
    use crate::platform::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new().read(true).custom_flags(crate::platform::O_NOFOLLOW).open(source)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::other(format!("Refusing to copy {}: it is no longer a regular file (swapped during the copy).", source.display())));
    }
    let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(crate::platform::mode(&metadata)).open(target)?;
    std::io::copy(&mut file, &mut out)?;
    Ok(())
}

fn command_link_farm(producer: &Path, farm: &Path) -> std::result::Result<String, (String, &'static str)> {
    use sha2::{Digest, Sha256};
    let io = |error: std::io::Error| (error.to_string(), "error_unknown");
    let mut names: Vec<String> = std::fs::read_dir(producer).map_err(io)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !cache_bookkeeping(name))
        .collect();
    names.sort_by(|left, right| js_order(left, right));
    let mut links = Vec::new();
    for name in names {
        let target = crate::platform::canonicalize(producer.join(&name)).map_err(|_| {
            (format!("A top-level entry of the plugin directory its command produced could not be resolved ({}); refusing to link it.", display_text(&name, 80)), "error_unknown")
        })?;
        if !target.strip_prefix(producer).is_ok_and(|inside| !inside.as_os_str().is_empty()) {
            return Err((format!("A top-level entry of the plugin directory its command produced ({}) points outside that directory; refusing to link it.", display_text(&name, 80)), COMMAND_REFUSED));
        }
        links.push((name, target.to_string_lossy().into_owned()));
    }
    std::fs::create_dir_all(farm).map_err(io)?;
    let mut hasher = Sha256::new();
    hasher.update(format!("{}\0", producer.display()));
    for (name, target) in &links {
        crate::platform::symlink(target, farm.join(name)).map_err(io)?;
        hasher.update(format!("{}\0{name}", name.len()));
        hasher.update(format!("{}\0{target}", target.len()));
    }
    let marker = json!({"target": producer.to_string_lossy()}).to_string();
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(farm.join(".claude-plugin-link")).map_err(io)?;
    file.write_all(marker.as_bytes()).map_err(io)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn copy_link_farm(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_symlink() {
            crate::platform::symlink(std::fs::read_link(entry.path())?, &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn fetch_command(source: &Value, id: &str) -> std::result::Result<Fetched, (String, &'static str)> {
    check_command_consent(id, source).map_err(|message| (message, COMMAND_REFUSED))?;
    let (producer, printed) = run_command_source(source)?;
    let folded = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
    if folded(&cwd()).starts_with(folded(&producer)) {
        return Err((format!("Plugin source command printed the working directory or one of its parents ({}); refusing to use it as a plugin.", display_text(&producer.display().to_string(), 300)), COMMAND_REFUSED));
    }
    let cache = plugins_dir().join("cache");
    std::fs::create_dir_all(&cache).map_err(|error| (error.to_string(), "error_unknown"))?;
    let temp = cache.join(format!("temp_command_{}_{}", now_ms(), random_suffix()));
    let staged = if command_link_mode(source) {
        command_link_farm(&producer, &temp)
    } else {
        command_tree(&producer).and_then(|_| {
            copy_command_tree(&producer, &producer, &temp, true).map_err(|error| (error.to_string(), "error_unknown"))?;
            command_content_hash(&temp)
        })
    };
    match staged {
        Ok(digest) => Ok(Fetched { folder: temp.clone(), temp, content_sha256: Some(digest), producer: Some((producer, printed)) }),
        Err(error) => {
            let _ = std::fs::remove_dir_all(&temp);
            Err(error)
        }
    }
}

fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(std::iter::once(json!("[")).chain(items.iter().map(canonical_json)).collect()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|left, right| js_order(left, right));
            Value::Array(std::iter::once(json!("{")).chain(keys.into_iter().map(|key| json!([key, canonical_json(&map[key])]))).collect())
        }
        other => other.clone(),
    }
}

fn js_number(number: &serde_json::Number) -> String {
    const EXACT: u64 = 1 << 53;
    if let Some(integer) = number.as_i64().filter(|integer| integer.unsigned_abs() <= EXACT) {
        return integer.to_string();
    }
    if let Some(integer) = number.as_u64().filter(|integer| *integer <= EXACT) {
        return integer.to_string();
    }
    let value = number.as_f64().unwrap_or(0.0);
    if value == 0.0 {
        return "0".into();
    }
    let formatted = format!("{:e}", value.abs());
    let (mantissa, exponent) = formatted.split_once('e').unwrap_or((&formatted, "0"));
    let digits = mantissa.replace('.', "");
    let count = digits.len() as i32;
    let point = exponent.parse::<i32>().unwrap_or(0) + 1;
    let body = if count <= point && point <= 21 {
        format!("{digits}{}", "0".repeat((point - count) as usize))
    } else if 0 < point && point <= 21 {
        format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
    } else if -6 < point && point <= 0 {
        format!("0.{}{digits}", "0".repeat((-point) as usize))
    } else {
        let exponent = point - 1;
        let exponent = if exponent < 0 { exponent.to_string() } else { format!("+{exponent}") };
        if count == 1 { format!("{digits}e{exponent}") } else { format!("{}.{}e{exponent}", &digits[..1], &digits[1..]) }
    };
    if value < 0.0 { format!("-{body}") } else { body }
}

fn js_json(value: &Value) -> String {
    match value {
        Value::Number(number) => js_number(number),
        Value::Array(items) => format!("[{}]", items.iter().map(js_json).collect::<Vec<_>>().join(",")),
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter().map(|(key, value)| format!("{}:{}", Value::String(key.clone()), js_json(value))).collect::<Vec<_>>().join(",")
        ),
        other => other.to_string(),
    }
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn catalog_digest(location: &Path) -> Option<String> {
    let missing = |error: &std::io::Error| error.kind() == std::io::ErrorKind::NotFound || crate::platform::errno(&error) == Some(libc::ENOTDIR);
    let (catalog, in_folder) = match std::fs::read_to_string(location.join(".claude-plugin").join("marketplace.json")) {
        Ok(text) => (text, true),
        Err(error) if missing(&error) => (std::fs::read_to_string(location).ok()?, false),
        Err(_) => return None,
    };
    let package = if in_folder {
        match std::fs::read_to_string(location.join("package.json")) {
            Ok(text) => Some(text),
            Err(error) if missing(&error) => None,
            Err(_) => return None,
        }
    } else {
        None
    };
    let parse = |text: &str| serde_json::from_str::<Value>(text.strip_prefix('\u{feff}').unwrap_or(text)).ok().map(|value| canonical_json(&value));
    let package = match package {
        Some(text) => parse(&text)?,
        None => Value::Null,
    };
    Some(sha256_hex(&js_json(&json!([parse(&catalog)?, package]))))
}

fn catalog_revision(market: &str) -> String {
    let revision = (|| -> Option<String> {
        let entry = read_known().get(market).cloned()?;
        let kind = entry.get("source").and_then(|source| source.get("source")).and_then(Value::as_str);
        if kind == Some("claudeai") {
            return None;
        }
        let location = PathBuf::from(entry.get("installLocation").and_then(Value::as_str)?);
        if matches!(kind, Some("github" | "git")) {
            if std::fs::metadata(location.join(".git")).is_ok() {
                return git_head(&location).map(|sha| format!("git:{sha}"));
            }
            let sha = std::fs::read_to_string(location.join(".gcs-sha")).ok()?;
            let sha = sha.trim();
            let full = (sha.len() == 40 || sha.len() == 64) && sha.chars().all(|c| c.is_ascii_hexdigit());
            return full.then(|| format!("gcs:{sha}"));
        }
        let catalog = catalog_digest(&location)?;
        if kind == Some("settings") {
            let source = canonical_json(entry.get("source").unwrap_or(&Value::Null));
            return Some(format!("settings:{}", sha256_hex(&js_json(&json!([catalog, source])))));
        }
        Some(format!("sha256:{catalog}"))
    })();
    revision.unwrap_or_else(|| format!("unreadable:{}", uuid::Uuid::new_v4()))
}

enum CommandReview {
    Skipped,
    Accepted { id: String, key: String },
    Unconfirmed,
    Declined,
}

fn inside_session() -> bool {
    ["CLAUDE_CODE_CHILD_SESSION", "CLAUDECODE"].iter().any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
}

fn confirm_command(disclosure: &str) -> bool {
    std::thread::sleep(Duration::from_millis(250));
    for attempt in 0.. {
        print!("Run this command now? [y/N] ");
        let _ = std::io::stdout().flush();
        let asked = Instant::now();
        let mut answer = String::new();
        crate::early_input::hand_over();
        if std::io::stdin().read_line(&mut answer).unwrap_or(0) == 0 {
            return false;
        }
        if asked.elapsed() < Duration::from_millis(250) {
            if attempt >= 5 {
                return false;
            }
            println!("{disclosure}That answer arrived too quickly after the question to count. Please answer again.");
            continue;
        }
        let answer = answer.trim().to_lowercase();
        return answer == "y" || answer == "yes";
    }
    false
}

fn review_command_install(arg: &str, scope: &str, yes: bool, accept: Option<&str>, shown: &mut Option<Value>) -> CommandReview {
    if crate::plugin_npm::spec(arg).is_some() {
        return CommandReview::Skipped;
    }
    let Some(CatalogEntry { name, market, entry, .. }) = catalog_entry(arg) else { return CommandReview::Skipped };
    let Some(source) = command_source(entry.get("source")).filter(|source| command_source_issues(source).is_empty()) else {
        return CommandReview::Skipped;
    };
    let id = format!("{name}@{market}");
    let key = command_grant_key(source);
    let records = read_installed().get(&id).and_then(Value::as_array).cloned().unwrap_or_default();
    let recorded: Vec<&str> = records.iter().filter_map(|record| record.get("sourceCommand").and_then(Value::as_str)).collect();
    let accepted = recorded.contains(&key.as_str());
    let project = project_path(scope, &cwd());
    if records.iter().any(|record| record_matches(record, scope, project.as_deref())) {
        if !accepted {
            let change = if recorded.is_empty() {
                "entry now installs it by running a command on this machine that has not been reviewed yet."
            } else {
                "has since changed the command that installs it (or how its output is used)."
            };
            let extra = (scope != "user").then(|| format!("--scope {scope}"));
            let hint = run_hint("plugin update", &id, extra.as_deref(), None, "an explicit plugin update reviews it");
            println!("\"{}\" is already installed, and its marketplace {change} Review and accept it: {hint}.", display_text(&name, 200));
        }
        return CommandReview::Skipped;
    }
    if accepted {
        return CommandReview::Accepted { id, key };
    }
    let command = source.get("command").and_then(Value::as_str).unwrap_or("");
    let link = command_link_mode(source);
    let mut record = json!({
        "kind": "command_source",
        "pluginId": id,
        "command": command,
        "mode": if link { "link" } else { "copy" },
        "catalogRevision": catalog_revision(&market),
    });
    let tuple = ["kind", "pluginId", "command", "mode", "catalogRevision"].map(|field| record[field].clone());
    let sha = sha256_hex(&js_json(&Value::Array(tuple.to_vec())));
    let matched = accept.map(|accept| accept.trim().to_lowercase() == sha);
    if let Some(matched) = matched {
        record["acceptCommandMatched"] = json!(matched);
    }
    let changed = !recorded.is_empty();
    if changed {
        record["previousAcceptance"] = json!("changed");
    }
    record["sha256"] = json!(sha);
    *shown = Some(record);
    let mode_note = if link {
        "mode \"link\": its output directory is used in place (linked, not copied)"
    } else {
        "mode \"copy\": its output directory is copied into the plugin cache"
    };
    let since = if changed { " \u{2014} and that command (or how its output is used) CHANGED since you accepted it" } else { "" };
    let disclosure = format!(
        "\"{}\" is installed by running a command from marketplace \"{}\" on this machine{since}:\n  {command}\n  ({mode_note})\n",
        display_text(&name, 200),
        display_text(&market, 200),
    );
    print!("{disclosure}");
    match answer_shown(yes, matched, &disclosure) {
        ShownAnswer::Accepted => CommandReview::Accepted { id, key },
        ShownAnswer::Unconfirmed => CommandReview::Unconfirmed,
        ShownAnswer::Declined => CommandReview::Declined,
    }
}

enum ShownAnswer {
    Accepted,
    Unconfirmed,
    Declined,
}

fn answer_shown(yes: bool, matched: Option<bool>, disclosure: &str) -> ShownAnswer {
    let terminal = std::io::stdout().is_terminal() && std::io::stdin().is_terminal();
    let session = inside_session();
    if yes || matched == Some(true) {
        if !session {
            return ShownAnswer::Accepted;
        }
        if !terminal {
            let flag = if yes { "-y/--yes" } else { "--accept-command" };
            println!("{flag} is ignored inside a Claude Code session: run this in your own terminal to accept the command shown above.");
            return ShownAnswer::Unconfirmed;
        }
    }
    if !terminal {
        println!("{}", match (matched, session) {
            (Some(false), _) => "--accept-command does not name the command shown above (it may have changed since it was shown), so it was not run. Show it to the person again before accepting it.",
            (_, true) => "Not an interactive terminal, so the command was only displayed, not accepted. Run this in your own terminal (outside the Claude Code session) to confirm the command shown above.",
            (_, false) => "Not an interactive terminal, so the command was only displayed, not accepted. Re-run in a terminal to confirm it, or pass -y/--yes to accept the command shown above.",
        });
        return ShownAnswer::Unconfirmed;
    }
    if confirm_command(disclosure) { ShownAnswer::Accepted } else { ShownAnswer::Declined }
}

enum EntryHelperReview {
    None,
    Skipped(String),
    Accepted(String, entry_helper::Helper),
    Unconfirmed,
    Declined,
}

fn review_entry_helper(arg: &str, scope: &str, yes: bool, accept: Option<&str>, shown: &mut Option<Value>) -> EntryHelperReview {
    if crate::plugin_npm::spec(arg).is_some() {
        return EntryHelperReview::None;
    }
    let Some(CatalogEntry { name, market, entry, .. }) = catalog_entry(arg) else { return EntryHelperReview::None };
    let id = format!("{name}@{market}");
    let project = project_path(scope, &cwd());
    let installed = read_installed().get(&id).and_then(Value::as_array).is_some_and(|records| records.iter().any(|record| record_matches(record, scope, project.as_deref())));
    let Some(helper) = (!installed).then(|| entry_helper::pending(&id, &entry)).flatten() else {
        return EntryHelperReview::Skipped(id);
    };
    let disclosure = format!("{}\n", entry_helper::disclosure(&helper));
    print!("{disclosure}");
    let (record, matched) = entry_helper::shown_record(&helper, &id, accept);
    *shown = Some(record);
    match answer_shown(yes, matched, &disclosure) {
        ShownAnswer::Accepted => EntryHelperReview::Accepted(id, helper),
        ShownAnswer::Unconfirmed => EntryHelperReview::Unconfirmed,
        ShownAnswer::Declined => EntryHelperReview::Declined,
    }
}

fn copy_tree(root: &Path, from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let source = entry.path();
        let target = to.join(&name);
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            if crate::official_marketplace::link_stays_inside(root, &source) {
                crate::platform::symlink(std::fs::read_link(&source)?, &target)?;
            }
        } else if kind.is_dir() {
            copy_tree(root, &source, &target)?;
        } else if kind.is_file() {
            std::fs::copy(&source, &target)?;
        }
    }
    Ok(())
}

pub(crate) struct CacheCopy {
    pub(crate) path: PathBuf,
    staged: Option<(PathBuf, (u64, u64))>,
    original: Option<(u64, u64)>,
    backup: Option<PathBuf>,
    published: bool,
}

fn cache_identity(path: &Path) -> std::io::Result<(u64, u64)> {
    crate::platform::link_identity(path)
}

impl CacheCopy {
    pub(crate) fn at(path: PathBuf) -> std::result::Result<CacheCopy, String> {
        let original = match cache_identity(&path) {
            Ok(identity) => Some(identity),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        Ok(CacheCopy { path, staged: None, original, backup: None, published: false })
    }

    pub(crate) fn stage(&mut self) -> std::result::Result<PathBuf, String> {
        let parent = self.path.parent().ok_or("Missing cache parent")?;
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        let staged = parent.join(format!(".cache-stage-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&staged).map_err(|error| error.to_string())?;
        let identity = cache_identity(&staged).map_err(|error| error.to_string())?;
        self.staged = Some((staged.clone(), identity));
        Ok(staged)
    }

    fn candidate(&self) -> &Path {
        self.staged.as_ref().map(|(path, _)| path.as_path()).unwrap_or(&self.path)
    }

    fn remove_owned(path: &Path, identity: (u64, u64)) -> std::result::Result<(), String> {
        if cache_identity(path).map_err(|error| error.to_string())? != identity {
            return Err(format!("Cache transaction no longer owns {}", path.display()));
        }
        let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
        let result = if metadata.is_dir() { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) };
        result.map_err(|error| format!("Cannot remove {}: {error}", path.display()))
    }

    pub(crate) fn publish(&mut self) -> std::result::Result<(), String> {
        let Some((staged, _)) = &self.staged else { return Ok(()) };
        let current = match cache_identity(&self.path) {
            Ok(identity) => Some(identity),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        if current != self.original {
            return Err(format!("Cache changed while staging {}", self.path.display()));
        }
        if self.original.is_some() {
            let backup = self.path.with_file_name(format!(".cache-backup-{}", uuid::Uuid::new_v4()));
            std::fs::rename(&self.path, &backup).map_err(|error| error.to_string())?;
            self.backup = Some(backup);
        }
        std::fs::rename(staged, &self.path).map_err(|error| error.to_string())?;
        self.published = true;
        Ok(())
    }

    fn rollback(&mut self) -> std::result::Result<(), String> {
        if self.published {
            let (staged, identity) = self.staged.as_ref().ok_or("Missing staged cache identity")?;
            if cache_identity(&self.path).map_err(|error| error.to_string())? != *identity {
                return Err(format!("Cache changed; refusing rollback of {} (backup: {:?})", self.path.display(), self.backup));
            }
            match std::fs::symlink_metadata(staged) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(format!("Staging path is occupied; preserving cache and backup at {:?}", self.backup)),
            }
            std::fs::rename(&self.path, staged).map_err(|error| error.to_string())?;
            self.published = false;
        }
        if let Some(backup) = &self.backup {
            if cache_identity(backup).map_err(|error| error.to_string())? != self.original.ok_or("Missing original cache identity")? {
                return Err(format!("Backup changed; preserving {}", backup.display()));
            }
            match std::fs::symlink_metadata(&self.path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(format!("Cache path is occupied; preserving backup {}", backup.display())),
            }
            std::fs::rename(backup, &self.path)
                .map_err(|error| format!("Cannot restore backup {}: {error}", backup.display()))?;
            self.backup = None;
        }
        if let Some((staged, identity)) = &self.staged {
            Self::remove_owned(staged, *identity)?;
            self.staged = None;
        }
        Ok(())
    }

    pub(crate) fn abort(&mut self, message: String) -> String {
        match self.rollback() {
            Ok(()) => message,
            Err(error) => format!("{message}; cache rollback also failed: {error}"),
        }
    }

    fn commit(&mut self, resolved: &Resolved) -> std::result::Result<(), String> {
        mark_in_use(resolved, &self.path);
        self.settle()
    }

    pub(crate) fn settle(&mut self) -> std::result::Result<(), String> {
        let _ = std::fs::remove_file(self.path.join(".orphaned_at"));
        if let Some(backup) = &self.backup {
            Self::remove_owned(backup, self.original.ok_or("Missing original cache identity")?)?;
            self.backup = None;
        }
        Ok(())
    }
}

fn cache_copy(resolved: &Resolved, version: &str, replace: bool) -> std::result::Result<CacheCopy, String> {
    read_snapshots()?;
    for part in [&resolved.market, &resolved.name, &version.to_string()] {
        if !safe_component(part) { return Err(format!("\"{part}\" cannot be used as a folder name")); }
    }
    if !std::fs::symlink_metadata(&resolved.folder).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(format!("Source path does not exist: {}", resolved.folder.display()));
    }
    let mut copy = CacheCopy::at(plugins_dir().join("cache").join(&resolved.market).join(&resolved.name).join(version))?;
    if copy.original.is_some() && !replace { return Ok(copy); }
    let staged = copy.stage()?;
    let link_farm = resolved.fetched.is_some() && command_source(resolved.entry.get("source")).is_some_and(command_link_mode);
    let copied = if link_farm { copy_link_farm(&resolved.folder, &staged) } else { copy_tree(&resolved.folder, &resolved.folder, &staged) };
    if let Err(error) = copied {
        return Err(copy.abort(format!("Failed to copy plugin: {error}")));
    }
    Ok(copy)
}

fn mark_in_use(resolved: &Resolved, target: &Path) {
    if in_place(&resolved.known_entry) && resolved.entry.get("source").is_some_and(Value::is_string) {
        return;
    }
    lease_in_use(target);
}

pub(crate) fn lease_in_use(target: &Path) {
    let _ = std::fs::create_dir_all(target.join(".in_use"));
}

fn plugin_name(id: &str) -> &str {
    id.rsplit_once('@').map(|(name, _)| name).unwrap_or(id)
}

const INSTALL_FLAGS: &[Spec] = &[
    ("--json", "json", 0),
    ("-s", "scope", 1),
    ("--scope", "scope", 1),
    ("-y", "yes", 0),
    ("--yes", "yes", 0),
    ("--accept-command", "accept", 1),
    ("--config", "config", 1),
    ("--marketplace", "marketplace", 1),
    ("--replace", "replace", 0),
];

const REPLACE_NEEDS_FULL_ID: &str = "--replace switches one copy of a plugin for another, so it needs the full id of the copy to switch to: name@marketplace. Nothing was installed.";

fn replace_unavailable() -> Option<&'static str> {
    if crate::claudeai_plugins::directory_state() == DirectoryState::Unavailable {
        return Some("--replace is not available in this session, so nothing was installed.");
    }
    if !["userSettings", "projectSettings", "localSettings"].iter().all(|source| config::setting_source_enabled(source)) {
        return Some("Switching marketplaces is not available while this session ignores any of your user, project or local settings files, so nothing was installed. Try again from a session started without --setting-sources or --restricted.");
    }
    None
}

fn install(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(args, INSTALL_FLAGS);
    if opts.flag("yes") && opts.val("accept").is_some() {
        eprintln!("error: option '--accept-command <sha256>' cannot be used with option '-y, --yes'");
        return Ok(1);
    }
    // Commander's own refusal: `--marketplace` last, with no value after it.
    if args.last().is_some_and(|last| last == "--marketplace") {
        eprintln!("error: option '--marketplace <source>' argument missing");
        return Ok(1);
    }
    if !opts.flag("json") {
        for (name, entry) in &read_known() {
            if let Some(notice) = reserved_entry_notice(name, entry) {
                eprintln!("\u{26a0} {notice}");
            }
        }
    }
    if let Some(source) = opts.val("marketplace") {
        return install_from_source(&opts, source);
    }
    let arg = opts.arg().to_string();
    install_parsed(&opts, arg)
}

const FROM_SOURCE_USAGE: &str = "claude plugin install <plugin> --marketplace <source>";
pub(crate) const ID_PART_RULE: &str = "Each part of a plugin id (plugin@marketplace) may use only the letters a-z and A-Z, digits, \".\", \"_\" and \"-\", and must start with a letter or digit.";

pub(crate) fn id_part(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

fn source_label(source: &Source) -> String {
    let pinned = |reference: &Option<String>| reference.as_ref().map(|reference| format!("@{reference}")).unwrap_or_default();
    match source {
        Source::Directory(path) => format!("dir:{path}"),
        Source::File(path) => format!("file:{path}"),
        Source::Git { url, reference } => format!("git:{url}{}", pinned(reference)),
        Source::Github { repo, reference } => format!("github:{repo}{}", pinned(reference)),
        Source::Url(url) => url.clone(),
    }
}

fn install_from_source(opts: &Opts, source: &str) -> Result<i32> {
    let usage = |message: String| -> Result<i32> {
        crate::console::cli_error!("{CROSS} {message}");
        Ok(1)
    };
    if source.is_empty() || source.starts_with('-') {
        return usage(format!("--marketplace needs a marketplace source (owner/repo or a URL). Usage: {FROM_SOURCE_USAGE}"));
    }
    let plugin = match opts.pos.as_slice() {
        [plugin] if !plugin.is_empty() && !plugin.starts_with('-') => plugin.clone(),
        _ => return usage(format!("--marketplace needs exactly one plugin name. Usage: {FROM_SOURCE_USAGE}")),
    };
    if plugin.rfind('@').is_some_and(|at| at > 0) {
        return usage(format!("Name the marketplace once: <plugin>@<marketplace>, or {FROM_SOURCE_USAGE}"));
    }
    if !id_part(&plugin) {
        return usage(format!("--marketplace needs the plugin's bare name. {ID_PART_RULE} Usage: {FROM_SOURCE_USAGE}"));
    }
    if cowork_refuses_scope(opts) {
        crate::console::cli_error!("--cowork can only be used with user scope");
        return Ok(1);
    }
    let scope = opts.val("scope").unwrap_or("user").to_string();
    if !scope_valid(&scope) {
        crate::console::cli_error!("Unknown scope \"{scope}\". Use one of: user, project, local.");
        return Ok(1);
    }
    let json_mode = opts.flag("json");
    let report = Report::new(json_mode, json!({"command": "install"}));
    let fail = |message: String, code: Option<&str>, step: &str, lines: &[String]| -> Result<i32> {
        if !json_mode && step == "install from marketplace" {
            print_lines(lines);
        }
        if json_mode {
            let mut line = json!({"outcome": "failed", "plugin": plugin, "scope": scope, "message": message});
            if let Some(code) = code {
                line["failureCode"] = json!(code);
            }
            report.line(line);
        }
        crate::console::cli_error!("{CROSS} Failed to {step}: {message}");
        Ok(1)
    };
    let not_a_source = format!("{INVALID_SOURCE} (a marketplace already added is named after the plugin instead: <plugin>@<marketplace>)");
    let parsed = match parse_source(source, &cwd()) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => return fail(not_a_source, Some("invalid_source"), "add marketplace", &[]),
        Err(message) => return fail(message, Some("invalid_source"), "add marketplace", &[]),
    };
    let mut lines = Vec::new();
    let wanted = parsed.to_json();
    let existing = read_known().into_iter().find(|(_, entry)| entry.get("source") == Some(&wanted)).map(|(name, _)| name);
    let (name, added) = match existing {
        Some(name) => {
            lines.push(format!("Marketplace '{name}' is already added"));
            (name, false)
        }
        None => {
            if !json_mode {
                println!("Adding marketplace\u{2026}");
            }
            match add_core(source, "user", true, false, &[]) {
                Ok(added) => {
                    lines.extend(added.progress);
                    lines.push(format!("{TICK} Successfully added marketplace: {} (declared in user settings)", added.name));
                    (added.name, true)
                }
                Err(AddError::Source(message)) => return fail(message, Some("invalid_source"), "add marketplace", &[]),
                Err(AddError::Collision(message)) => return fail(message, Some("name_taken"), "add marketplace", &[]),
                Err(AddError::Failed(message) | AddError::Scope(message)) => {
                    let code = marketplace_failure_code(&message);
                    return fail(message, Some(code), "add marketplace", &[]);
                }
            }
        }
    };
    if !id_part(&name) || is_session_marketplace(&name.to_lowercase()) {
        let tail = if added { " The marketplace itself was added, and is declared in user settings." } else { "" };
        let message = format!(
            "Marketplace {} can't be named after a plugin as <plugin>@<marketplace>, so nothing was installed from it.{tail}",
            serde_json::to_string(&name).unwrap_or_default()
        );
        return fail(message, Some("error_validation"), "install from marketplace", &lines);
    }
    if !json_mode {
        print_lines(&lines);
    }
    install_parsed(opts, format!("{plugin}@{name}"))
}

fn print_lines(lines: &[String]) {
    for line in lines {
        println!("{line}");
    }
}

pub(crate) fn is_session_marketplace(name: &str) -> bool {
    matches!(name, "inline" | "builtin" | "skills-dir" | "synced" | "claude-plugin-test")
}

fn register_official_for_install(arg: &str) -> std::result::Result<(), String> {
    let official = crate::official_marketplace::NAME;
    let (name, market) = arg.rsplit_once('@').unwrap_or((arg, official));
    if market != official || !id_part(name) || install_policy::blocked(&format!("{name}@{official}")) {
        return Ok(());
    }
    let (before, mut known) = load_object(&known_path()).map_err(|error| error.to_string())?;
    if known.contains_key(official) || (name == arg && catalog_entry(arg).is_some()) {
        return Ok(());
    }
    let seed = reconcile::official_seed();
    let seeded = seed.is_some();
    let entry = seed.unwrap_or_else(|| json!({
        "source":{"source":"github","repo":"anthropics/claude-plugins-official"},
        "installLocation":plugins_dir().join("marketplaces").join(official)
    }));
    if !install_policy::source_allowed(&entry["source"]) || declaration_mismatch(official, &entry["source"], entry["installLocation"].as_str().unwrap_or_default()) {
        return Ok(());
    }
    if !seeded && (config::essential_traffic_only() || crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL")) {
        return Ok(());
    }
    known.insert(official.into(), entry);
    let stage = if seeded {
        if !known_manifest(&known[official]).is_some_and(|catalog| catalog["name"] == official) {
            return Err("Invalid official marketplace catalog".into());
        }
        None
    } else {
        refresh_marketplace(official, &mut known)?.1
    };
    commit_marketplaces(stage.into_iter().collect(), &[Staged { path: known_path(), before, after: pretty(&Value::Object(known)).into_bytes() }])
}

fn install_parsed(opts: &Opts, arg: String) -> Result<i32> {
    let json_mode = opts.flag("json");
    let scope = opts.val("scope").unwrap_or("user").to_string();
    if !scope_valid(&scope) {
        crate::console::cli_error!("Unknown scope \"{scope}\". Use one of: user, project, local.");
        return Ok(1);
    }
    if let Err(error) = register_official_for_install(&arg) {
        crate::skills::debug_log_at("WARN", &format!("Official marketplace not added for this install: {error}"));
    }
    crate::skills::mark_plugins_in_use(&cwd());
    let report = Report::new(json_mode, json!({"command": "install"}));
    let mut shown = None;
    let mut accepted = None;
    match review_command_install(&arg, &scope, opts.flag("yes"), opts.val("accept"), &mut shown) {
        CommandReview::Declined => {
            if json_mode {
                report.line(json!({"outcome": "failed", "plugin": arg, "scope": scope, "message": "Aborted.", "failureCode": "command_source_declined", "shownCommand": shown}));
            } else {
                println!("Aborted.");
            }
            return Ok(1);
        }
        CommandReview::Accepted { id, key } => {
            shown = None;
            accepted = Some(AcceptedCommand::hold(id, key));
        }
        CommandReview::Unconfirmed | CommandReview::Skipped => {}
    }
    let entry_grant = match review_entry_helper(&arg, &scope, opts.flag("yes"), opts.val("accept"), &mut shown) {
        review @ (EntryHelperReview::Declined | EntryHelperReview::Unconfirmed) => {
            let code = if matches!(review, EntryHelperReview::Declined) { "entry_helper_declined" } else { "entry_helper_unconfirmed" };
            if json_mode {
                report.line(json!({"outcome": "failed", "plugin": arg, "scope": scope, "message": "Aborted \u{2014} the command was not run.", "failureCode": code, "shownCommand": shown}));
            } else {
                println!("Aborted \u{2014} the command was not run.");
            }
            return Ok(1);
        }
        EntryHelperReview::Accepted(id, helper) => {
            shown = None;
            Some(entry_helper::hold(&id, entry_helper::Mode::Install, Some(helper)))
        }
        EntryHelperReview::Skipped(id) => Some(entry_helper::hold(&id, entry_helper::Mode::Install, None)),
        EntryHelperReview::None => None,
    };
    if !json_mode {
        print!("Installing plugin \"{arg}\"...");
    }
    let fail = |message: String, code: &str| -> Result<i32> {
        if json_mode {
            let mut line = json!({"outcome": "failed", "plugin": arg, "scope": scope, "message": message, "failureCode": code});
            if code == "command_failed" {
                line["failureCode"] = json!(error_code(&message));
                line["commandFailed"] = json!(true);
            }
            if let Some(shown) = shown.as_ref().filter(|_| SHOWN_COMMAND_CODES.contains(&code)) {
                line["shownCommand"] = shown.clone();
            }
            report.line(line);
        } else {
            println!();
        }
        // A refused command reads as the refusal itself.
        if code == COMMAND_REFUSED {
            eprintln!("{message}");
        } else {
            eprintln!("{CROSS} Failed to install plugin \"{arg}\": {message}");
        }
        Ok(1)
    };
    if let Some(message) = no_backing(&arg, "installed") {
        return fail(message, "directory_loaded");
    }
    let switch_plan = if opts.flag("replace") {
        if arg.rfind('@').is_none_or(|at| at == 0) {
            return fail(REPLACE_NEEDS_FULL_ID.to_string(), "replace_needs_full_id");
        }
        if let Some(message) = replace_unavailable() {
            return fail(message.to_string(), "replace_unavailable");
        }
        let installed_now = read_installed();
        let copies = other_copies(&arg, &installed_now, &hosted::with_hosted(read_known()));
        if let Some(message) = switch_refusal(&arg, &copies) {
            return fail(message, "installed_from_other_marketplace");
        }
        let here = cwd();
        let project = project_path(&scope, &here);
        let already = installed_now.get(&arg).and_then(Value::as_array)
            .is_some_and(|records| records.iter().any(|record| record_matches(record, &scope, project.as_deref())));
        Some((copies, already, effective(&arg, &here) == Some(true)))
    } else {
        None
    };
    if let Some((message, code)) = crate::plugin_npm::install_refusal(&arg) {
        return fail(message, code);
    }
    let installed_before = read_installed();
    let project = project_path(&scope, &cwd());
    let promotion_versions = if json_mode {
        let known = read_known();
        let installed = &installed_before;
        installed_id(&arg, installed, &known, &scope, project.as_deref()).and_then(|id| {
            let record = installed.get(&id)?.as_array()?.iter()
                .find(|record| record_matches(record, &scope, project.as_deref()))?;
            if record.get("auto").and_then(Value::as_bool) != Some(true) { return None; }
            let installed_version = record.get("version")?.as_str()?.to_string();
            let (name, market) = id.rsplit_once('@')?;
            let market_entry = known.get(market)?;
            let catalog = known_manifest(market_entry)?;
            let entry = catalog.get("plugins")?.as_array()?.iter()
                .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name))?;
            let available = entry.get("source").and_then(Value::as_str)
                .and_then(|source| crate::plugin_list::plugin_folder(market_entry, &catalog, source).ok())
                .and_then(|folder| read_object(&folder.join(".claude-plugin/plugin.json")).get("version").and_then(Value::as_str).map(str::to_string))
                .or_else(|| entry.get("version").and_then(Value::as_str).map(str::to_string))?;
            Some((installed_version, available))
        })
    } else { None };
    let installed = match crate::plugin_npm::spec(&arg) {
        Some(spec) => crate::plugin_npm::install(&spec, &scope)
            .map(|(id,message)| (id,message,false))
            .inspect(|_| crate::skills::mark_plugins_in_use(&cwd())),
        // Installing from claude.ai or the Directory loads the plugins once
        // the new one is on, which runs the in-use sweep.
        None => install_core(&arg, &scope).inspect(|(id, _, _)| {
            if id.rsplit_once('@').is_some_and(|(_, market)| hosted::is_hosted_market(market)) {
                crate::skills::mark_plugins_in_use(&cwd());
            }
        }),
    };
    drop(accepted);
    drop(entry_grant);
    match installed {
        Ok((id, message, printed)) => {
            let mut message = message;
            let mut switched = None;
            if let Some((copies, already, was_on)) = &switch_plan {
                if copies.is_empty() {
                    let tail = nothing_switched(&message);
                    message.push_str(&tail);
                } else {
                    match switch_copies(&id, &scope, copies, !already, *was_on) {
                        Ok(done) => {
                            message = if *already {
                                let off = !done.stayed_disabled && effective(&id, &cwd()) == Some(false);
                                let enable = if !off {
                                    String::new()
                                } else if regex::Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]*$").expect("valid regex").is_match(&id) {
                                    format!(". {} is disabled in your settings \u{2014} enable it with: claude plugin enable {id}", shown_id(&id))
                                } else {
                                    format!(". {} is disabled in your settings \u{2014} enable it in /plugin", shown_id(&id))
                                };
                                format!("Plugin {} was already installed (scope: {scope}){}{enable}", shown_id(&id), done.note)
                            } else {
                                format!("{}{}", message.replacen(&format!("plugin: {id} "), &format!("plugin: {} ", shown_id(&id)), 1), done.note)
                            };
                            switched = Some(done.json);
                        }
                        Err(text) => return fail(text, "replace_failed"),
                    }
                }
            }
            let pairs = opts.all("config");
            let given = !pairs.is_empty();
            let (hint, unset_count, applied) = match config_step(&id, &pairs) {
                Ok((hint, unset_count)) => (hint, unset_count, given.then_some(true)),
                Err(error) => {
                    debug_note(&format!("post-install userConfig step failed: {error}"));
                    if given {
                        (format!("\u{26a0} Installed, but --config not applied: {error}"), None, Some(false))
                    } else {
                        (String::new(), None, None)
                    }
                }
            };
            let text = with_settings_warning(if hint.is_empty() { message.clone() } else { format!("{message}\n{hint}") }, &scope, &cwd());
            if json_mode {
                let mut result = json!({"outcome": "ok", "plugin": arg, "pluginId": id, "scope": scope, "message": text});
                if printed { result["commandPrinted"] = json!(true); }
                if let Some(switched) = switched {
                    result["switched"] = switched;
                }
                if let Some(applied) = applied {
                    result["configApplied"] = json!(applied);
                }
                if let Some(count) = unset_count {
                    result["unsetOptionCount"] = json!(count);
                }
                if let Some((installed, available)) = promotion_versions {
                    result["installedVersion"] = json!(installed);
                    result["availableVersion"] = json!(available);
                }
                report.line(result);
            } else {
                println!("{} {text}", if printed { "\u{26a0}" } else { TICK });
                let existed = installed_before.get(&id).and_then(Value::as_array)
                    .is_some_and(|records| records.iter().any(|record| record_matches(record, &scope, project.as_deref())));
                if !existed {
                    if let Some(notice) = grants::notice(&id) {
                        println!("{notice}");
                    }
                }
            }
            Ok(0)
        }
        Err((message, code)) => fail(message, code),
    }
}

fn config_pair(pair: &str) -> std::result::Result<(&str, &str), String> {
    match pair.find('=') {
        Some(at) if at > 0 => Ok((&pair[..at], &pair[at + 1..])),
        _ => Err(format!("--config expects KEY=VALUE, got \"{pair}\". Use --config key=value (repeatable).")),
    }
}

fn short_text(text: &str) -> String {
    display_text(&clean_text(text), 160)
}

fn bundled_servers(manifest: &Value) -> (Vec<String>, usize) {
    let specs: Vec<String> = match manifest.get("mcpServers") {
        Some(Value::String(spec)) => vec![spec.clone()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => Vec::new(),
    };
    let bundles: Vec<String> = specs.into_iter().filter(|spec| spec.ends_with(".mcpb") || spec.ends_with(".dxt")).collect();
    let remote = |spec: &String| spec.starts_with("http://") || spec.starts_with("https://");
    let local: Vec<String> = bundles.iter().filter(|spec| !remote(spec)).cloned().collect();
    let remote_count = bundles.len() - local.len();
    (local, remote_count)
}

fn bundle_note(unreadable: &[String], remote_count: usize) -> String {
    let mut parts = Vec::new();
    if !unreadable.is_empty() {
        let names = unreadable.iter().map(|spec| short_text(spec)).collect::<Vec<_>>().join(", ");
        parts.push(format!("the bundled {names} could not be read, so its keys are unknown \u{2014} re-run with --debug-file <path> to log why"));
    }
    if remote_count > 0 {
        let noun = if remote_count == 1 { "server is" } else { "servers are" };
        parts.push(format!(
            "{remote_count} bundled {noun} fetched from a URL at session start and can only be configured in Claude Code (/plugin \u{2192} Installed \u{2192} Configure)"
        ));
    }
    let joined = parts.join("; ");
    let mut chars = joined.chars();
    match chars.next() {
        Some(first) => format!(" ({}{}.)", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn typed_config_values(pairs: &[(&str, &str)], declared: &Map<String, Value>, prefix: &str) -> std::result::Result<Map<String, Value>, String> {
    let mut values = Map::new();
    for (key, raw) in pairs {
        let label = short_text(&format!("{prefix}{key}"));
        let text = raw.split(['\r', '\n']).next().unwrap_or("").trim();
        let Some(option) = declared.get(*key) else {
            let known = declared.keys().map(|key| short_text(&format!("{prefix}{key}"))).collect::<Vec<_>>();
            let known = if known.is_empty() { String::new() } else { format!(" Known keys: {}.", known.join(", ")) };
            return Err(format!("--config key \"{label}\" isn't declared in this plugin's userConfig.{known}"));
        };
        if text.is_empty() {
            return Err(format!("--config {label}: value is empty. Omit the flag to leave \"{label}\" unset."));
        }
        let value = match option.get("type").and_then(Value::as_str) {
            Some("number") => match text.parse::<f64>().ok().filter(|number| number.is_finite()) {
                Some(number) => json!(number),
                None => return Err(format!("--config {label}: \"{text}\" is not a number")),
            },
            Some("boolean") => match boolean_input(text) {
                Some(flag) => Value::Bool(flag),
                None => return Err(format!("--config {label}: \"{text}\" is not a boolean (use true/false, 1/0, yes/no, on/off)")),
            },
            _ => Value::String(text.to_string()),
        };
        values.insert((*key).to_string(), value);
    }
    let problems: Vec<String> = values
        .iter()
        .filter_map(|(key, value)| schema_problem(key, &declared[key], value))
        .map(|problem| short_text(&problem))
        .collect();
    if !problems.is_empty() {
        return Err(format!("--config validation failed: {}", problems.join("; ")));
    }
    Ok(values)
}

type BundleOptions = (String, Map<String, Value>, Map<String, Value>);

fn split_config_pairs<'p>(
    pairs: &[&'p str],
    declared: Option<&Map<String, Value>>,
    bundles: &[BundleOptions],
    note: &str,
    unknown_keys: bool,
) -> std::result::Result<(Vec<(&'p str, &'p str)>, Vec<(String, Vec<(&'p str, &'p str)>)>), String> {
    let mut plugin_pairs = Vec::new();
    let mut bundle_pairs: Vec<(String, Vec<(&'p str, &'p str)>)> = Vec::new();
    for pair in pairs {
        let (key, raw) = config_pair(pair)?;
        if declared.is_some_and(|declared| declared.contains_key(key)) {
            plugin_pairs.push((key, raw));
            continue;
        }
        let mut matches: Vec<(&str, &'p str, bool)> = Vec::new();
        for (server, schema, _) in bundles {
            if let Some(field) = key.strip_prefix(&format!("{server}.")).filter(|field| schema.contains_key(*field)) {
                matches.push((server, field, false));
            }
            if schema.contains_key(key) {
                matches.push((server, key, true));
            }
        }
        match matches.as_slice() {
            [(server, field, bare)] => {
                if *bare && unknown_keys {
                    return Err(format!(
                        "--config key \"{key}\" must name its server, because a bundled MCP server whose keys are unknown may declare it too; use {}.{note}",
                        short_text(&format!("{server}.{field}"))
                    ));
                }
                match bundle_pairs.iter_mut().find(|(name, _)| name.as_str() == *server) {
                    Some((_, list)) => list.push((*field, raw)),
                    None => bundle_pairs.push((server.to_string(), vec![(*field, raw)])),
                }
            }
            [] => {
                let known: Vec<String> = declared.into_iter().flat_map(|declared| declared.keys().cloned())
                    .chain(bundles.iter().flat_map(|(server, schema, _)| schema.keys().map(move |field| short_text(&format!("{server}.{field}")))))
                    .collect();
                let known = if known.is_empty() { String::new() } else { format!(" Known keys: {}.", known.join(", ")) };
                let tail = if bundles.is_empty() { "." } else { " or by its bundled MCP servers." };
                return Err(format!("--config key \"{key}\" isn't declared in this plugin's userConfig{tail}{known}{note}"));
            }
            many => {
                let named = many.iter().map(|(server, field, _)| short_text(&format!("{server}.{field}"))).collect::<Vec<_>>().join(" or ");
                return Err(format!("--config key \"{key}\" is declared by more than one bundled MCP server; use {named}."));
            }
        }
    }
    Ok((plugin_pairs, bundle_pairs))
}

fn config_step(id: &str, pairs: &[&str]) -> std::result::Result<(String, Option<usize>), String> {
    let given = !pairs.is_empty();
    if let Some(message) = install_policy::configure(id) {
        return if given { Err(message) } else { Ok((String::new(), None)) };
    }
    let Some(plugin) = find_installed(id) else {
        if given {
            return Err(format!("--config was given but plugin \"{id}\" failed to load after install \u{2014} run `claude plugin list` to see why."));
        }
        return Ok((String::new(), None));
    };
    let manifest = Value::Object(read_object(&plugin.root.join(".claude-plugin").join("plugin.json")));
    let declared = manifest.get("userConfig").and_then(Value::as_object).filter(|options| !options.is_empty()).cloned();
    let (local, remote_count) = bundled_servers(&manifest);
    let unplaced = pairs.iter().filter_map(|pair| config_pair(pair).ok()).any(|(key, _)| !declared.as_ref().is_some_and(|declared| declared.contains_key(key)));
    let (mut bundles, unreadable) = if !local.is_empty() && (plugin.enabled || unplaced) {
        crate::mcpb::declared_options(&plugin.root, &plugin.id, &local)
    } else {
        (Vec::new(), Vec::new())
    };
    if given {
        let note = bundle_note(&unreadable, remote_count);
        if declared.is_none() && bundles.is_empty() {
            let tail = if local.len() > unreadable.len() { " and its bundled MCP servers declare no user_config." } else { "." };
            return Err(format!("--config was given but plugin \"{id}\" declares no userConfig options{tail}{note}"));
        }
        let (plugin_pairs, bundle_pairs) = split_config_pairs(pairs, declared.as_ref(), &bundles, &note, !unreadable.is_empty() || remote_count > 0)?;
        let plugin_values = match declared.as_ref() {
            Some(declared) if !plugin_pairs.is_empty() => Some(typed_config_values(&plugin_pairs, declared, "")?),
            _ => None,
        };
        let mut bundle_values = Vec::new();
        for (server, schema, _) in &bundles {
            if let Some((_, list)) = bundle_pairs.iter().find(|(name, _)| name == server) {
                bundle_values.push((server.clone(), typed_config_values(list, schema, &format!("{server}."))?));
            }
        }
        if let (Some(declared), Some(values)) = (declared.as_ref(), plugin_values) {
            save_plugin_options(&plugin.id, declared, &values)?;
        }
        for (server, values) in bundle_values {
            let Some(slot) = bundles.iter_mut().find(|(name, _, _)| *name == server) else { continue };
            crate::mcpb::user_config::save(&plugin.id, &server, &values, &slot.1)?;
            slot.2 = crate::mcpb::user_config::saved(&plugin.id, &server).unwrap_or_default();
        }
    }
    let mut lines = Vec::new();
    let mut unset_count = None;
    if let Some(declared) = declared {
        let unset = unset_options(&declared, &saved_options(&plugin.id));
        if !unset.is_empty() {
            let required = unset
                .iter()
                .filter(|key| declared.get(*key).and_then(|option| option.get("required")).and_then(Value::as_bool) == Some(true))
                .count();
            let required_note = if required > 0 { format!(" ({required} required)") } else { String::new() };
            lines.push(format!(
                "{} userConfig {} not yet set{required_note} \u{2014} run /plugin configure {id} in Claude Code, or pass --config KEY=VALUE.",
                unset.len(),
                if unset.len() == 1 { "option" } else { "options" },
            ));
            unset_count = Some(unset.len());
        }
    }
    if plugin.enabled {
        lines.extend(bundles.iter().filter_map(|(server, schema, existing)| crate::mcpb::needs_config_line(server, schema, existing, &plugin.name)));
    }
    Ok((lines.join("\n"), unset_count))
}

pub fn install_options_refusal(id: &str) -> Option<String> {
    let plugin = find_installed(id)?;
    let manifest = Value::Object(read_object(&plugin.root.join(".claude-plugin").join("plugin.json")));
    let channels = channel_saved_configs(&plugin.id, &manifest);
    options_refusal(&manifest, &saved_options(&plugin.id), &channels, install_policy::configure(&plugin.id))
}

fn options_refusal(manifest: &Value, saved: &Map<String, Value>, channels: &HashMap<String, Map<String, Value>>, refusal: Option<String>) -> Option<String> {
    let top_level = manifest
        .get("userConfig")
        .and_then(Value::as_object)
        .is_some_and(|declared| !unset_options(declared, saved).is_empty());
    let channel = manifest.get("channels").and_then(Value::as_array).into_iter().flatten().any(|channel| {
        let Some(schema) = channel.get("userConfig").and_then(Value::as_object).filter(|schema| !schema.is_empty()) else { return false };
        let server = channel.get("server").and_then(Value::as_str).unwrap_or("");
        let saved = channels.get(server);
        schema.iter().any(|(key, option)| schema_problem(key, option, saved.and_then(|saved| saved.get(key)).unwrap_or(&Value::Null)).is_some())
    });
    if top_level || channel { refusal } else { None }
}

fn channel_saved_configs(id: &str, manifest: &Value) -> HashMap<String, Map<String, Value>> {
    let ids = option_ids(id);
    let credentials = crate::oauth::read_credentials();
    let mut out = HashMap::new();
    for channel in manifest.get("channels").and_then(Value::as_array).into_iter().flatten() {
        let Some(server) = channel.get("server").and_then(Value::as_str) else { continue };
        let mut saved = Map::new();
        for (_, configs) in config::setting_by_source("pluginConfigs") {
            for alias in &ids {
                if let Some(values) = configs.get(alias).and_then(|entry| entry.get("mcpServers")).and_then(|servers| servers.get(server)).and_then(Value::as_object) {
                    saved.extend(values.clone());
                }
            }
        }
        if let Some(secrets) = credentials.get("pluginSecrets").and_then(|all| all.get(format!("{id}/{server}"))).and_then(Value::as_object) {
            saved.extend(secrets.clone());
        }
        out.insert(server.to_string(), saved);
    }
    out
}

fn installed_id(arg: &str, installed: &Map<String, Value>, known: &Map<String, Value>, scope: &str, project: Option<&str>) -> Option<String> {
    let matches = |id: &str| installed.get(id).and_then(Value::as_array)
        .is_some_and(|records| records.iter().any(|record| record_matches(record, scope, project)));
    if arg.contains('@') {
        return matches(arg).then(|| arg.to_string());
    }
    for (market, entry) in known {
        let catalog = match known_manifest(entry) { Some(catalog) => catalog, None => continue };
        if catalog.get("plugins").and_then(Value::as_array).is_some_and(|plugins| plugins.iter().any(|plugin| plugin.get("name").and_then(Value::as_str) == Some(arg))) {
            let id = format!("{arg}@{market}");
            return matches(&id).then_some(id);
        }
    }
    None
}

fn prospective_path(path: &Path) -> std::io::Result<PathBuf> {
    match crate::platform::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(path).is_ok() { return Err(error); }
            let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
            let name = path.file_name().ok_or(error)?;
            Ok(prospective_path(parent)?.join(name))
        }
        Err(error) => Err(error),
    }
}

fn same_cache_path(left: &Path, right: &Path) -> bool {
    left == right || prospective_path(left).ok().zip(prospective_path(right).ok()).is_some_and(|(left, right)| left == right)
}

fn cached_dependency_snapshot(id: &str, records: &[Value], path: &Path, version: &str, require_catalog_match: bool) -> std::result::Result<DependencySnapshot, String> {
    let mut snapshot: Option<DependencySnapshot> = None;
    for record in records {
        if !record.get("installPath").and_then(Value::as_str).is_some_and(|record_path| same_cache_path(Path::new(record_path), path))
            || record.get("version").and_then(Value::as_str) != Some(version) {
            continue;
        }
        let candidate = snapshot_for(id, record)?
            .ok_or_else(|| format!("Missing catalog snapshot for cached plugin {}", path.display()))?;
        if let Some(existing) = &mut snapshot {
            if require_catalog_match && existing.catalog != candidate.catalog {
                return Err(format!("Conflicting catalog snapshots for cached plugin {}", path.display()));
            }
            merge_manifest_snapshots(&mut existing.manifest, candidate.manifest.as_ref())?;
        } else {
            snapshot = Some(candidate);
        }
    }
    snapshot.ok_or_else(|| format!("Missing catalog snapshot for cached plugin {}", path.display()))
}

// The same plan is used by preflight and installation, so a reused cache's
// graph is validated before any parent record becomes visible.
fn install_cache_plan(resolved: &Resolved, id: &str, version: &str) -> std::result::Result<(DependencySnapshot, Vec<String>, bool), String> {
    read_snapshots()?;
    for part in [&resolved.market, &resolved.name, &version.to_string()] {
        if !safe_component(part) { return Err(format!("\"{part}\" cannot be used as a folder name")); }
    }
    if !std::fs::symlink_metadata(&resolved.folder).is_ok_and(|meta| meta.is_dir()) {
        return Err(format!("Source path does not exist: {}", resolved.folder.display()));
    }
    let cached = plugins_dir().join("cache").join(&resolved.market).join(&resolved.name).join(version);
    let exists = match std::fs::symlink_metadata(&cached) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.to_string()),
    };
    let mut references = Vec::new();
    let canonical_cache = prospective_path(&cached).map_err(|error| error.to_string())?;
    let canonical_source = prospective_path(&resolved.folder).map_err(|error| error.to_string())?;
    if canonical_cache.starts_with(&canonical_source) || canonical_source.starts_with(&canonical_cache) {
        return Err(format!("Plugin source and cache overlap: {}", cached.display()));
    }
    {
        let registry = match std::fs::symlink_metadata(installed_path()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Map::new(),
            Err(error) => return Err(error.to_string()),
            Ok(meta) if meta.is_file() => {
                let bytes = std::fs::read(installed_path()).map_err(|error| error.to_string())?;
                let root: Value = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
                root.get("plugins").and_then(Value::as_object).cloned().ok_or("Invalid installed plugin registry")?
            }
            Ok(_) => return Err("Invalid installed plugin registry".into()),
        };
        for (owner, records) in registry {
            for record in records.as_array().ok_or("Invalid installed plugin records")? {
                let path = record.get("installPath").and_then(Value::as_str).ok_or("Invalid installed plugin path")?;
                let record_path = Path::new(path);
                let canonical_record = prospective_path(record_path).map_err(|error| error.to_string())?;
                let exact = record_path == cached || canonical_record == canonical_cache;
                if !exact && (record_path.starts_with(&cached) || canonical_record.starts_with(&canonical_cache)
                    || cached.starts_with(record_path) || canonical_cache.starts_with(&canonical_record)) {
                    return Err(format!("Installed plugin overlaps cache {}", cached.display()));
                }
                if exact {
                    if owner != id || record.get("version").and_then(Value::as_str) != Some(version) {
                        return Err(format!("Conflicting installed cache reference {}", cached.display()));
                    }
                    references.push(record.clone());
                }
            }
        }
    }
    if !exists && !references.is_empty() {
        return Err(format!("Installed cache is unavailable: {}", cached.display()));
    }
    let local_source = in_place(&resolved.known_entry) && resolved.entry.get("source").is_some_and(Value::is_string);
    let reuse = exists && !references.is_empty();
    let mut snapshot = if reuse {
        cached_dependency_snapshot(id, &references, &cached, version, !local_source)?
    } else {
        DependencySnapshot {
            catalog: resolved.entry.get("dependencies").cloned().unwrap_or_else(|| json!([])),
            manifest: Some(installed_manifest_snapshot(&resolved.folder)?),
        }
    };
    if local_source {
        snapshot.catalog = resolved.entry.get("dependencies").cloned().unwrap_or_else(|| json!([]));
    }
    let current = if reuse { Some(installed_manifest_snapshot(&cached)?) } else { None };
    let observed = current.as_ref().or(snapshot.manifest.as_ref()).ok_or("Missing installed manifest provenance")?;
    let mut children = dependencies(&json!({"dependencies": snapshot.catalog}), &json!({}), &resolved.market)?;
    let saved = if reuse { snapshot.manifest.as_ref() } else { None };
    for dependency in manifest_snapshot_dependencies(saved, observed, &resolved.market, reuse, id)? {
        if !children.contains(&dependency) { children.push(dependency); }
    }
    if local_source && reuse {
        for dependency in dependencies(&resolved.entry, &optional_manifest(&resolved.folder)?, &resolved.market)? {
            if !children.contains(&dependency) { children.push(dependency); }
        }
    }
    Ok((snapshot, children, exists && references.is_empty()))
}

fn install_one(arg: &str, scope: &str, auto: bool, enable_optional: bool, staged: &mut HashMap<String, Resolved>) -> std::result::Result<(String, String, bool, Vec<String>), (String, &'static str)> {
    let cwd = cwd();
    let project = project_path(scope, &cwd);
    let (registry_before, mut installed) = load_installed_state().map_err(|error| (error.to_string(), "install_failed"))?;
    let known = crate::claudeai_plugins::with_hosted(load_object(&known_path()).map_err(|error| (error.to_string(), "install_failed"))?.1);
    if let Some(id) = installed_id(arg, &installed, &known, scope, project.as_deref()) {
        let mut records = installed.get(&id).and_then(Value::as_array).cloned().unwrap_or_default();
        let position = records.iter().position(|record| record_matches(record, scope, project.as_deref())).unwrap();
        let deps = installed_dependencies(&id, &records[position], &known, false, &records).map_err(|message| (message, "invalid_entry"))?;
        let incomplete = installed_dependencies(&id, &records[position], &known, true, &records).is_err();
        retain_installed_manifest_observation(&id, &records[position]).map_err(|message| (message, "invalid_entry"))?;
        let promoted = !auto && records[position].get("auto").and_then(Value::as_bool) == Some(true);
        if promoted {
            records[position].as_object_mut().unwrap().shift_remove("auto");
            installed.insert(id.clone(), Value::Array(records));
            commit(&[stage_installed_from(&installed, None, &registry_before).map_err(|error| (error.to_string(), "install_failed"))?]).map_err(|error| (error.to_string(), "install_failed"))?;
        }
        let mut message = format!("Plugin \"{id}\" is already installed (scope: {scope})");
        if promoted {
            message.push_str(" — marked as manually installed");
        }
        if incomplete {
            message.push_str(" — installed dependency provenance is incomplete; dependency traversal may be incomplete and prune remains blocked");
        }
        if let Some((name, market)) = id.rsplit_once('@') {
            if let Some(entry) = known.get(market).filter(|entry| in_place(entry)) {
                if let Some(catalog) = known_manifest(entry) {
                    if let Some(source) = catalog.get("plugins").and_then(Value::as_array)
                        .and_then(|plugins| plugins.iter().find(|plugin| plugin.get("name").and_then(Value::as_str) == Some(name)))
                        .and_then(|plugin| plugin.get("source")).and_then(Value::as_str) {
                        if let Ok(folder) = crate::plugin_list::plugin_folder(entry, &catalog, source) {
                            message.push_str(&format!(" \u{2014} it loads in place from {}, so edits there take effect at the next session start or /reload-plugins", folder.display()));
                        }
                    }
                }
            }
        }
        return Ok((id, message, false, deps));
    }
    let key = if arg.contains('@') { Some(arg.to_string()) } else {
        known.keys().map(|market| format!("{arg}@{market}")).find(|id| staged.contains_key(id))
    };
    let resolved = match key.and_then(|key| staged.remove(&key)) {
        Some(resolved) => resolved,
        None => resolve_for_install(arg, scope)?,
    };
    let id = format!("{}@{}", resolved.name, resolved.market);
    let project = project_path(scope, &cwd);
    let (registry_before, mut installed) = load_installed_state().map_err(|error| (error.to_string(), "install_failed"))?;
    let records = installed.get(&id).and_then(Value::as_array).cloned().unwrap_or_default();
    if let Some(position) = records.iter().position(|record| record_matches(record, scope, project.as_deref())) {
        retain_installed_manifest_observation(&id, &records[position]).map_err(|message| (message, "invalid_entry"))?;
        let dependencies = installed_dependencies(&id, &records[position], &hosted::with_hosted(read_known()), false, &records)
            .map_err(|message| (message, "invalid_entry"))?;
        let promoted = !auto && records[position].get("auto").and_then(Value::as_bool) == Some(true);
        if promoted {
            let mut records = records;
            if let Some(record) = records[position].as_object_mut() {
                record.shift_remove("auto");
            }
            installed.insert(id.clone(), Value::Array(records));
            commit(&[stage_installed_from(&installed, None, &registry_before).map_err(|error| (error.to_string(), "install_failed"))?]).map_err(|error| (error.to_string(), "install_failed"))?;
        }
        let mut message = format!("Plugin \"{id}\" is already installed (scope: {scope})");
        if promoted {
            message.push_str(" — marked as manually installed");
        }
        if in_place(&resolved.known_entry) {
            message.push_str(&format!(
                " \u{2014} it loads in place from {}, so edits there take effect at the next session start or /reload-plugins",
                resolved.folder.display()
            ));
        }
        return Ok((id, message, false, dependencies));
    }
    let version = plugin_version(&resolved);
    let (mut snapshot, mut dependencies, replace) = install_cache_plan(&resolved, &id, &version)
        .map_err(|message| (message, "invalid_entry"))?;
    let mut cache = cache_copy(&resolved, &version, replace).map_err(|message| (message, "install_failed"))?;
    let publication = (|| -> std::result::Result<(), String> {
        for dependency in capture_installed_manifest(&mut snapshot, cache.candidate(), &resolved.market, &id)? {
            if !dependencies.contains(&dependency) { dependencies.push(dependency); }
        }
        let now = now_iso();
        let mut record = Map::new();
        record.insert("scope".into(), json!(scope));
        record.insert("installPath".into(), json!(cache.path.display().to_string()));
        record.insert("version".into(), json!(version));
        record.insert("installedAt".into(), json!(now));
        record.insert("lastUpdated".into(), json!(now));
        if let Some(sha) = &resolved.commit { record.insert("gitCommitSha".into(), json!(sha)); }
        if let Some(tagged) = &resolved.pinned { record.insert("resolvedVersion".into(), json!(tagged)); }
        if let Some(declared) = entry_declarations(&resolved.entry) { record.insert(DECLARATIONS.into(), declared); }
        if let Some(project) = &project { record.insert("projectPath".into(), json!(project)); }
        if auto { record.insert("auto".into(), Value::Bool(true)); }
        if let Some(hash) = crate::listed_copy_proof::earn(&id, cache.candidate(), &cache.path) { record.insert("copyHash".into(), json!(hash)); }
        record_hosted_source(&mut record, &resolved);
        record_command_source(&mut record, &resolved);
        install_join::installed_here(&id, &Value::Object(record.clone()));
        save_snapshot(&id, &Value::Object(record.clone()), &snapshot, &[], cache.staged.is_some())?;
        cache.publish()?;
        let mut list = records;
        list.push(Value::Object(record));
        let index = list.len() - 1;
        installed.insert(id.clone(), Value::Array(list));
        let settings = (!auto || enable_optional)
            .then(|| {
                stage_enabled(scope, &cwd, |table| {
                    let on = !enable_optional || optional_manifest(&cache.path).ok().and_then(|m| m["defaultEnabled"].as_bool()).unwrap_or(true);
                    table.insert(id.clone(), Value::Bool(on));
                })
            })
            .transpose()
            .map_err(|error| error.to_string())?;
        let registry = stage_installed_from(&installed, Some((&id, index)), &registry_before).map_err(|error| error.to_string())?;
        let staged: Vec<_> = settings.into_iter().chain(std::iter::once(registry)).collect();
        commit(&staged).map_err(|error| error.to_string())
    })();
    if let Err(message) = publication {
        return Err((cache.abort(message), "install_failed"));
    }
    if let Err(error) = cache.commit(&resolved) { eprintln!("Warning: {error}"); }
    crate::skills::mark_plugins_in_use(&cwd);
    if resolved.market == DIRECTORY {
        let mut record = Map::new();
        record_hosted_source(&mut record, &resolved);
        if let Some(key) = record.get("directoryRepositoryKey").and_then(Value::as_str) {
            hosted::bind_directory_install(&id, key);
        }
    }
    let message = format!("Successfully installed plugin: {id} (scope: {scope})");
    Ok((id, message, true, dependencies))
}

pub(crate) fn dependency_name(dep: &Value) -> Option<std::borrow::Cow<'_,str>> {
    if let Some(text) = dep.as_str() {
        let name = text.split_once("@^").map_or(text,|(n,_)| n);
        if let Some((_,v)) = text.split_once("@^") { if v.contains('@') { return None; } }
        let valid = name.split_once('@').map_or_else(|| id_part(name),|(n,m)| id_part(n) && id_part(m));
        return valid.then(|| name.into());
    }
    let name = dep.get("name")?.as_str().filter(|n| id_part(n))?;
    match dep.get("marketplace") {
        Some(m) => Some(format!("{name}@{}",m.as_str().filter(|n| id_part(n))?).into()),
        None => Some(name.into()),
    }
}

fn dependencies(catalog: &Value, manifest: &Value, market: &str) -> std::result::Result<Vec<String>, String> {
    let mut result = Vec::new();
    for source in [catalog, manifest] {
        if let Some(value) = source.get("dependencies") {
            let list = value.as_array().ok_or("Invalid plugin dependencies")?;
            for dependency in list {
                let name = dependency_name(dependency).ok_or("Invalid plugin dependency")?;
                let id = if name.contains('@') { name.into_owned() } else { format!("{name}@{market}") };
                if !result.contains(&id) {
                    result.push(id);
                }
            }
        }
    }
    Ok(result)
}

#[derive(Default)]
struct PinWalk {
    root: Option<String>,
    forced: HashSet<String>,
    refetch: Vec<String>,
}

fn preflight_install(arg: &str, scope: &str, visited: &mut HashSet<String>, staged: &mut HashMap<String, Resolved>, limits: Option<&optional::Limits>, pins: &mut PinWalk) -> std::result::Result<(), (String, &'static str)> {
    if let Some(limits) = limits { limits.permit(arg)?; }
    let cwd = cwd();
    let project = project_path(scope, &cwd);
    let installed = load_installed().map_err(|error| (error.to_string(), "install_failed"))?;
    let known = crate::claudeai_plugins::with_hosted(load_object(&known_path()).map_err(|error| (error.to_string(), "install_failed"))?.1);
    if visited.is_empty() {
        let listed = read_settings(scope, &cwd).and_then(|settings| settings.get("enabledPlugins").and_then(Value::as_object).cloned()).unwrap_or_default();
        pins.forced = dep_pins::force_included(&installed).into_iter().filter(|id| {
            if listed.get(id).is_some_and(Value::is_array) {
                return false;
            }
            let blocked = install_policy::blocked(id) || marketplace_blocked(id, &known);
            if blocked {
                debug_note(&format!("installResolvedPlugin: {id} version-unsatisfied but policy-blocked; not force-including"));
            }
            !blocked
        }).collect();
    }
    if let Some(id) = installed_id(arg, &installed, &known, scope, project.as_deref()) {
        let record = installed[&id].as_array().unwrap().iter().find(|record| record_matches(record, scope, project.as_deref())).unwrap();
        let is_root = visited.is_empty();
        if !visited.insert(id.clone()) {
            return Ok(());
        }
        if is_root {
            pins.root = Some(id.clone());
        } else if pins.forced.contains(&id) {
            pins.refetch.push(id.clone());
        }
        let children = installed_dependencies(&id, record, &known, false, installed[&id].as_array().unwrap()).map_err(|message| (message, "invalid_entry"))?;
        for child in children {
            preflight_install(&child, scope, visited, staged, limits, pins)?;
        }
        return Ok(());
    }
    if arg.contains('@') && visited.contains(arg) { return Ok(()); }
    let mut resolved = match resolve_for_install(arg, scope) {
        Ok(resolved) => resolved,
        Err(error) if error.1 == "not_found" && !visited.is_empty() && limits.is_none() => return Ok(()),
        Err(error) => return Err(error),
    };
    let id = format!("{}@{}", resolved.name, resolved.market);
    if let Some(range) = limits.filter(|l| l.root == id).and_then(|l| l.version.as_deref()) {
        if !engines::compare_range(range,&plugin_version(&resolved)).is_some_and(|(fits,_)| fits) { return Err((id,"optional_version_conflict")); }
    }
    if visited.is_empty() {
        pins.root = Some(id.clone());
    }
    if visited.contains(&id) {
        return Ok(());
    }
    resolved = pinned_for_install(resolved, &id, &installed, visited, staged, pins)?;
    visited.insert(id.clone());
    let children = if let Some(record) = installed.get(&id).and_then(Value::as_array)
        .and_then(|records| records.iter().find(|record| record_matches(record, scope, project.as_deref()))) {
        installed_dependencies(&id, record, &hosted::with_hosted(read_known()), false, installed[&id].as_array().unwrap()).map_err(|message| (message, "invalid_entry"))?
    } else {
        let version = plugin_version(&resolved);
        install_cache_plan(&resolved, &id, &version).map_err(|message| (message, "invalid_entry"))?.1
    };
    staged.insert(id, resolved);
    for child in children {
        preflight_install(&child, scope, visited, staged, limits, pins)?;
    }
    Ok(())
}

fn marketplace_blocked(id: &str, known: &Map<String, Value>) -> bool {
    let Some((_, market)) = id.rsplit_once('@') else { return false };
    if market == DIRECTORY && !made_lockfile::directory_access_allowed() {
        return true;
    }
    known.get(market).and_then(|entry| entry.get("source")).is_some_and(|source| !install_policy::source_allowed(source))
}

fn pinned_for_install(resolved: Resolved, id: &str, installed: &Map<String, Value>, closure: &HashSet<String>, staged: &HashMap<String, Resolved>, pins: &PinWalk) -> std::result::Result<Resolved, (String, &'static str)> {
    let subject = if pins.root.as_deref() == Some(id) { "Plugin" } else { "Dependency" };
    let (mut ranges, mut requirers) = dep_pins::installed_ranges(id, installed, closure);
    for (parent, staged) in staged {
        let listed = dependencies(&staged.entry, &Value::Null, &staged.market).unwrap_or_default();
        if listed.iter().any(|dependency| dependency == id) {
            continue;
        }
        if let Some(range) = dep_pins::stated_range(&staged.folder, parent, id) {
            ranges.push(range);
            requirers.push(parent.clone());
        }
    }
    if ranges.is_empty() {
        return Ok(resolved);
    }
    let within = dep_pins::intersect(&ranges).map_err(|conflict| (dep_pins::conflict_text(subject, id, &ranges, conflict), "dependency_version_conflict"))?;
    if within != "*" && id.ends_with(&format!("@{DIRECTORY}")) {
        let version = read_object(&resolved.folder.join(".claude-plugin").join("plugin.json")).get("version").and_then(Value::as_str).map(str::to_string);
        if dep_pins::version_fits(version.as_deref(), &within) {
            return Ok(resolved);
        }
        let at = version.map_or_else(|| "no version".to_string(), |version| format!("version {}", display_text(&version, 120)));
        let by: Vec<String> = requirers.iter().map(|requirer| format!("\"{}\"", display_text(requirer.rsplit_once('@').map_or(requirer.as_str(), |(name, _)| name), 120))).collect();
        return Err((
            format!("\"{}\" from the {DIRECTORY_TITLE} is pinned to its listed commit ({at}), which does not satisfy {} required by {}.", display_text(&resolved.name, 120), display_text(&ranges.join(", "), 120), by.join(", ")),
            "dependency_pinned_version_unsatisfied",
        ));
    }
    if within == "*" || id.ends_with(&format!("@{DIRECTORY}")) || !compatible::has_tag_source(&resolved) {
        return Ok(resolved);
    }
    match compatible::pinned_tag(&resolved, &within) {
        Some((version, sha)) => compatible::fetch_tag(&resolved, &version, sha.as_deref()),
        None if !resolved.entry["source"].is_string() => Err((dep_pins::no_tag_text(subject, id, &within), "dependency_version_conflict")),
        None => {
            debug_note(&format!("materializeOne({id}): no {}--v* tag satisfying {within} on marketplace repo; falling through to HEAD copy", resolved.name));
            Ok(resolved)
        }
    }
}

fn check_installed_pins(staged: &HashMap<String, Resolved>, scope: &str, pins: &PinWalk) -> std::result::Result<(), (String, &'static str)> {
    let cwd = cwd();
    let project = project_path(scope, &cwd);
    let installed = load_installed().map_err(|error| (error.to_string(), "install_failed"))?;
    let closure: HashSet<String> = staged.keys().cloned().collect();
    let root_dependencies: Vec<String> = pins.root.as_ref().and_then(|root| staged.get(root)).map(|root| {
        let manifest = read_manifest(&root.folder).ok().flatten().unwrap_or(Value::Null);
        dependencies(&root.entry, &manifest, &root.market).unwrap_or_default()
    }).unwrap_or_default();
    let mut required: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    for (declaring, plugin) in staged {
        let Ok(Some(manifest)) = read_manifest(&plugin.folder) else { continue };
        for (key, constraint) in dep_pins::constraints(&manifest) {
            let Some(range) = constraint.version else { continue };
            let dependency = dep_pins::dependency_id(&key, declaring);
            let here = installed.get(&dependency).and_then(Value::as_array).is_some_and(|records| records.iter().any(|record| record_matches(record, scope, project.as_deref())));
            let refetched = pins.refetch.contains(&dependency) && root_dependencies.contains(&dependency);
            if closure.contains(&dependency) || refetched || !here {
                continue;
            }
            match required.iter_mut().find(|(known, _, _)| *known == dependency) {
                Some((_, ranges, requirers)) => {
                    ranges.push(range);
                    requirers.push(declaring.clone());
                }
                None => required.push((dependency, vec![range], vec![declaring.clone()])),
            }
        }
    }
    for (dependency, mut ranges, requirers) in required {
        ranges.extend(dep_pins::installed_ranges(&dependency, &installed, &closure).0);
        let within = dep_pins::intersect(&ranges).map_err(|conflict| (dep_pins::conflict_text("Dependency", &dependency, &ranges, conflict), "dependency_version_conflict"))?;
        let at = dep_pins::installed_version(&dependency, &installed);
        if within != "*" && !dep_pins::version_fits(at.as_deref(), &within) {
            let offered = pins.root.as_ref().is_some_and(|root| requirers.contains(root)).then(|| cli_command("plugin update", &dependency));
            return Err((dep_pins::unsatisfied_text("Dependency", &dependency, &ranges, at.as_deref(), offered), "dependency_version_conflict"));
        }
    }
    Ok(())
}

fn refetch_forced(pins: &PinWalk, scope: &str) {
    let cwd = cwd();
    let project = project_path(scope, &cwd);
    for id in &pins.refetch {
        let Ok((registry_before, mut installed)) = load_installed_state() else { return };
        let Some(position) = installed.get(id).and_then(Value::as_array).and_then(|records| records.iter().position(|record| record_matches(record, scope, project.as_deref()))) else { continue };
        match update_record(id, position, &registry_before, &mut installed) {
            Ok(RecordUpdate::Updated { .. } | RecordUpdate::UpToDate { .. }) => {}
            Ok(RecordUpdate::Skipped { message, .. }) => debug_note(&format!("installResolvedPlugin: force-included {id} was not fetched ({message}); skipping (pinner stays demoted)")),
            Err((message, _)) => debug_note(&format!("installResolvedPlugin: force-included {id} fetch threw ({message}); skipping (pinner stays demoted)")),
        }
    }
}

fn install_core(arg: &str, scope: &str) -> std::result::Result<(String, String, bool), (String, &'static str)> {
    let (id,mut message,printed) = required_install(arg,scope,None)?;
    if scope == "user" { if let Ok(Some(update)) = optional::decline(&id,false) { commit(&[update]).map_err(|e| (e.to_string(),"install_failed"))?; } }
    optional::run(&id,scope,&mut message);
    Ok((id,message,printed))
}

fn shown_id(id: &str) -> String {
    let text = display_text(id, 200).split_whitespace().collect::<Vec<_>>().join(" ").replace(['"', '\u{2bb}', '\u{2bc}'], "'");
    let text = text.trim();
    if text.is_empty() { "an id with no visible characters".to_string() } else { format!("\u{201c}{text}\u{201d}") }
}

fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
    }
}

fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

pub(crate) fn official_market(name: &str) -> bool {
    RESERVED_MARKETPLACES[..14].iter().any(|market| market.eq_ignore_ascii_case(name))
}

fn switch_pairs(a: &str, b: &str) -> bool {
    (a == DIRECTORY && official_market(b)) || (b == DIRECTORY && official_market(a))
}

fn listing_repository_key(source: Option<&Value>, market_source: Option<&Value>) -> Option<String> {
    let github = |repo: &str| if repo.contains("://") { repo.to_string() } else { format!("https://github.com/{repo}") };
    match source? {
        Value::String(path) => {
            let market = market_source?;
            if market.get("ref").is_some() {
                return None;
            }
            let url = match market.get("source")?.as_str()? {
                "github" => github(market.get("repo")?.as_str()?),
                "git" => market.get("url")?.as_str()?.to_string(),
                _ => return None,
            };
            hosted::repository_key(&url, Some(path))
        }
        Value::Object(source) => {
            let pinned = source.get("sha").and_then(Value::as_str)
                .is_some_and(|sha| sha.len() == 40 && sha.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
            if source.get("ref").is_some() && !pinned {
                return None;
            }
            let path = source.get("path").and_then(Value::as_str);
            let url = match source.get("source")?.as_str()? {
                "github" => github(source.get("repo")?.as_str()?),
                "url" | "git-subdir" => source.get("url")?.as_str()?.to_string(),
                _ => return None,
            };
            hosted::repository_key(&url, path)
        }
        _ => None,
    }
}

fn copy_repository_key(id: &str, known: &Map<String, Value>) -> Option<String> {
    let (name, market) = id.rsplit_once('@')?;
    let listed = |manifest: &Value| manifest.get("plugins")?.as_array()?.iter()
        .find(|plugin| plugin.get("name").and_then(Value::as_str) == Some(name)).cloned();
    if market == DIRECTORY {
        let entry = listed(&hosted::directory_marketplace()?)?;
        return listing_repository_key(entry.get("source"), None);
    }
    let market_entry = known.get(market)?;
    let entry = listed(&known_manifest(market_entry)?)?;
    listing_repository_key(entry.get("source"), market_entry.get("source"))
}

#[derive(Clone)]
struct OtherCopy {
    id: String,
    scopes: Vec<String>,
}

impl OtherCopy {
    fn replaceable(&self) -> bool {
        self.scopes.iter().all(|scope| scope == "user" || scope == "local")
    }
}

fn other_copies(target: &str, installed: &Map<String, Value>, known: &Map<String, Value>) -> Vec<OtherCopy> {
    if hosted::directory_state() != DirectoryState::On {
        return Vec::new();
    }
    let Some((_, market)) = target.rsplit_once('@') else { return Vec::new() };
    let Some(key) = copy_repository_key(target, known) else { return Vec::new() };
    let cwd = cwd();
    installed.iter().filter_map(|(id, records)| {
        let (_, other) = id.rsplit_once('@')?;
        if other == market || !switch_pairs(market, other) {
            return None;
        }
        let here: Vec<&Value> = records.as_array()?.iter().filter(|record| {
            let scope = record.get("scope").and_then(Value::as_str).unwrap_or("user");
            record_matches(record, scope, project_path(scope, &cwd).as_deref())
        }).collect();
        if here.is_empty() || copy_repository_key(id, known).as_deref() != Some(key.as_str()) {
            return None;
        }
        let mut scopes: Vec<String> = Vec::new();
        for record in &here {
            let scope = record.get("scope").and_then(Value::as_str).unwrap_or("user").to_string();
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        Some(OtherCopy { id: id.clone(), scopes })
    }).collect()
}

fn copy_market_name(id: &str) -> String {
    match id.rsplit_once('@').map(|(_, market)| market) {
        Some(DIRECTORY) => format!("the {DIRECTORY_TITLE}"),
        Some(market) => shown_id(market),
        None => "another marketplace".to_string(),
    }
}

fn switch_refusal(target: &str, copies: &[OtherCopy]) -> Option<String> {
    let blocking = copies.iter().find(|copy| !copy.replaceable())?;
    let name = display_text(plugin_name(target), 120);
    let markets: Vec<String> = copies.iter().map(|copy| copy_market_name(&copy.id)).collect();
    let lead = format!("\"{name}\" is already installed from {}", and_list(&markets));
    let own = target.rsplit_once('@').map(|(_, market)| market).unwrap_or_default();
    let this_copy = if own == DIRECTORY { format!("the {DIRECTORY_TITLE} copy") } else { format!("the {} copy", shown_id(own)) };
    let managed: Vec<&OtherCopy> = copies.iter().filter(|copy| copy.scopes.iter().any(|scope| scope == "managed")).collect();
    if !managed.is_empty() {
        let single = copies.len() == 1;
        let names: Vec<String> = managed.iter().map(|copy| copy_market_name(&copy.id)).collect();
        let which = if single { "That one".to_string() } else { format!("The {} from {}", if managed.len() == 1 { "copy" } else { "copies" }, and_list(&names)) };
        let was = if managed.len() == 1 { "was" } else { "were" };
        return Some(format!("{lead}. {which} {was} installed by your organization (managed) and can't be uninstalled here, so {this_copy} can't be installed"));
    }
    let scope = blocking.scopes.iter().find(|scope| *scope != "user" && *scope != "local").cloned().unwrap_or_default();
    let uninstall = run_hint("plugin uninstall", &blocking.id, Some(&format!("--scope {scope}")), None, "uninstall it in /plugin");
    Some(format!("{lead}. A copy installed at {scope} scope can't be switched here: {uninstall}, then install this one"))
}

fn nothing_switched(message: &str) -> String {
    let separator = if message.ends_with(['.', '?']) { " " } else { ". " };
    format!("{separator}Nothing was switched: no installed copy of this plugin from another marketplace matched this listing")
}

struct Carried {
    options: bool,
    secrets: bool,
    disposable: bool,
    copied: bool,
    target_had_own: bool,
    kept_reason: Option<&'static str>,
}

fn carry_plugin_options(from: &str, to: &str) -> Carried {
    let mut had_own = false;
    let settings_path = config::config_dir().join("settings.json");
    let options = config::update_settings_file(&settings_path, |settings| {
        let configs = settings.get("pluginConfigs").and_then(Value::as_object);
        let Some(value) = configs.and_then(|configs| configs.get(from)).cloned() else { return Ok(false) };
        if configs.is_some_and(|configs| configs.contains_key(to)) {
            had_own = true;
            return Ok(false);
        }
        if let Some(configs) = settings.get_mut("pluginConfigs").and_then(Value::as_object_mut) {
            configs.insert(to.to_string(), value);
        }
        Ok(true)
    });
    if let Err(error) = options {
        debug_note(&format!("copyPluginOptions: failed to copy settings.pluginConfigs[{from}]: {error}"));
        debug_note(&format!("copyPluginOptions: the settings write failed, so the secrets of {from} were not copied"));
        return Carried { options: false, secrets: false, disposable: false, copied: false, target_had_own: had_own, kept_reason: None };
    }
    let prefix = format!("{from}/");
    let secrets = crate::oauth::mutate_credentials(|root| {
        let Some(secrets) = root.get_mut("pluginSecrets").and_then(Value::as_object_mut) else { return false };
        let mut added = Vec::new();
        for (key, value) in secrets.iter() {
            let moved = if key == from { to.to_string() } else if let Some(rest) = key.strip_prefix(&prefix) { format!("{to}/{rest}") } else { continue };
            if secrets.contains_key(&moved) { had_own = true } else { added.push((moved, value.clone())) }
        }
        let changed = !added.is_empty();
        secrets.extend(added);
        changed
    }).is_ok();
    if !secrets {
        debug_note(&format!("copyPluginOptions: failed to copy pluginSecrets for {from}"));
        return Carried { options: true, secrets: false, disposable: false, copied: false, target_had_own: had_own, kept_reason: None };
    }
    let old = crate::plugin_hooks::data_dir(from);
    let new = crate::plugin_hooks::data_dir(to);
    let (mut disposable, mut copied, mut kept_reason) = (false, false, None);
    match std::fs::symlink_metadata(&old) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => disposable = true,
        Err(_) => {
            kept_reason = Some("copy-failed");
            debug_note(&format!("copyPluginOptions: the data directory of {from} could not be examined; it is kept and was not copied"));
        }
        Ok(meta) if !meta.is_dir() => {
            kept_reason = Some("copy-failed");
            debug_note(&format!("copyPluginOptions: the data directory of {from} is not a real directory; it is kept and was not copied"));
        }
        Ok(_) if std::fs::symlink_metadata(&new).is_ok() => kept_reason = Some("target-had-own"),
        Ok(_) => {
            let staging = PathBuf::from(format!("{}.switching-{}", new.display(), std::process::id()));
            let _ = std::fs::remove_dir_all(&staging);
            match copy_tree(&old, &old, &staging).and_then(|()| std::fs::rename(&staging, &new)) {
                Ok(()) => (disposable, copied) = (true, true),
                Err(error) => {
                    kept_reason = Some("copy-failed");
                    debug_note(&format!("copyPluginOptions: failed to copy the data directory of {from}: {error}"));
                    let _ = std::fs::remove_dir_all(&staging);
                }
            }
        }
    }
    Carried { options: true, secrets: true, disposable, copied, target_had_own: had_own, kept_reason }
}

struct Removed {
    id: String,
    scope: String,
    record: Value,
    enabled: Option<Value>,
}

fn restore_removed(removed: &Removed) -> bool {
    let Ok((before, mut installed)) = load_installed_state() else { return false };
    let mut records = installed.get(&removed.id).and_then(Value::as_array).cloned().unwrap_or_default();
    records.push(removed.record.clone());
    installed.insert(removed.id.clone(), Value::Array(records));
    let recorded = stage_installed_from(&installed, None, &before).and_then(|staged| commit(&[staged])).is_ok();
    if let (true, Some(value)) = (recorded, removed.enabled.clone()) {
        return edit_enabled(&removed.scope, &cwd(), |table| { table.insert(removed.id.clone(), value); }).is_ok();
    }
    recorded
}

struct Switched {
    note: String,
    stayed_disabled: bool,
    json: Value,
}

fn switch_copies(target: &str, scope: &str, copies: &[OtherCopy], just_installed: bool, target_was_on: bool) -> std::result::Result<Switched, String> {
    let cwd = cwd();
    let new = shown_id(target);
    let from = copies.iter().find(|copy| effective(&copy.id, &cwd) != Some(false)).unwrap_or(&copies[0]).clone();
    let from_shown = shown_id(&from.id);
    let all: Vec<String> = copies.iter().map(|copy| shown_id(&copy.id)).collect();
    let several = copies.len() > 1;
    let still = format!("{} {} still installed", and_list(&all), if several { "are" } else { "is" });
    let was_off = effective(&from.id, &cwd) == Some(false) && !target_was_on;
    let turn_off = || edit_enabled(scope, &cwd, |table| { table.insert(target.to_string(), json!(false)); }).is_ok();
    let refused = |message: String| -> String {
        if !was_off {
            return message;
        }
        if turn_off() {
            format!("{message}. {} was turned off, as {from_shown} was", capitalized(&new))
        } else {
            format!("{message}. {} was disabled, but {new} could not be disabled \u{2014} disable it in /plugin", capitalized(&from_shown))
        }
    };
    let undo_install = |message_rolled: String, message_both: String, keep_data: bool| -> String {
        if !just_installed {
            return refused(message_both);
        }
        match uninstall_core(target, scope, keep_data, true) {
            Ok(Ok(_)) | Ok(Err((_, "not_installed"))) => message_rolled,
            _ => refused(message_both),
        }
    };
    let carried = carry_plugin_options(&from.id, target);
    if !carried.options || !carried.secrets {
        let what = [(!carried.options).then_some("option values"), (!carried.secrets).then_some("stored secrets")].into_iter().flatten().collect::<Vec<_>>().join(" and ");
        let rolled = format!("Could not switch: the {what} of {from_shown} could not be copied to {new}. {} and {new} was uninstalled again. Plugins that were installed with it as its dependencies, if any, stay installed", capitalized(&still));
        let both = if several {
            format!("{} is installed, but the {what} of {from_shown} could not be copied to it, so nothing was uninstalled. {} beside it until you switch again or uninstall them", capitalized(&new), capitalized(&still))
        } else {
            format!("{} is installed, but the {what} of {from_shown} could not be copied to it, so {from_shown} was not uninstalled. Both are installed until you switch again or uninstall {from_shown}", capitalized(&new))
        };
        return Err(undo_install(rolled, both, false));
    }
    let own_dir = crate::plugin_hooks::data_dir(&from.id) == crate::plugin_hooks::data_dir(target);
    let mut removed: Vec<Removed> = Vec::new();
    let mut gone: Vec<String> = Vec::new();
    let mut failure: Option<(String, String, String)> = None;
    let ordered: Vec<&OtherCopy> = std::iter::once(&from).chain(copies.iter().filter(|copy| copy.id != from.id)).collect();
    'copies: for copy in &ordered {
        for old_scope in copy.scopes.iter().filter(|scope| *scope != "managed") {
            let project = project_path(old_scope, &cwd);
            let record = read_installed().get(&copy.id).and_then(Value::as_array)
                .and_then(|records| records.iter().find(|record| record_matches(record, old_scope, project.as_deref())).cloned());
            let enabled = read_settings(old_scope, &cwd).and_then(|settings| settings.get("enabledPlugins")?.get(&copy.id).cloned());
            // The data folder of the copy in use goes only once it was copied.
            let keep = copy.id != from.id || !carried.disposable || own_dir;
            match uninstall_core(&copy.id, old_scope, keep, true) {
                Ok(Ok(_)) => {
                    if let Some(record) = record {
                        removed.push(Removed { id: copy.id.clone(), scope: old_scope.clone(), record, enabled });
                    }
                }
                Ok(Err((_, "not_installed" | "not_installed_at_scope"))) if record.is_none() => {}
                Ok(Err((message, _))) => {
                    failure = Some((copy.id.clone(), old_scope.clone(), message));
                    break 'copies;
                }
                Err(error) => {
                    failure = Some((copy.id.clone(), old_scope.clone(), error.to_string()));
                    break 'copies;
                }
            }
        }
        if !read_installed().contains_key(&copy.id) {
            gone.push(copy.id.clone());
        }
    }
    if let Some((failed_id, failed_scope, message)) = failure {
        let mut lost: Vec<String> = Vec::new();
        for entry in &removed {
            if !restore_removed(entry) {
                lost.push(format!("{} ({} scope)", shown_id(&entry.id), entry.scope));
            }
        }
        // The copy in use lost its options with its last install: they come
        // back from the new copy.
        if gone.contains(&from.id) {
            let back = carry_plugin_options(target, &from.id);
            if !back.options || !back.secrets {
                lost.push(format!("the option values and stored secrets of {from_shown} (they are under {new})"));
            }
        }
        let shown_message = display_text(&message, 1100).split_whitespace().collect::<Vec<_>>().join(" ");
        let why = if shown_message.is_empty() { String::new() } else { format!(" (\u{201c}{shown_message}\u{201d})") };
        let put_back = if removed.is_empty() && lost.is_empty() {
            String::new()
        } else if !lost.is_empty() {
            format!(" Could not be put back: {}.", and_list(&lost))
        } else {
            " What had been uninstalled was put back.".to_string()
        };
        let failed_shown = shown_id(&failed_id);
        let rolled = format!("Could not switch: {failed_shown} could not be uninstalled{why}.{put_back} {} and {new} was uninstalled again. Plugins that were installed with it as its dependencies, if any, stay installed", capitalized(&still));
        let both = if several {
            format!("{} is installed, but {failed_shown} could not be uninstalled at {failed_scope} scope{why}.{put_back} Uninstall {} to finish the switch", capitalized(&new), if lost.is_empty() { and_list(&all) } else { "what is left of them".to_string() })
        } else {
            format!("{} is installed, but {from_shown} could not be uninstalled at {failed_scope} scope{why}.{put_back} Both are installed until you uninstall {from_shown}", capitalized(&new))
        };
        return Err(if lost.is_empty() { undo_install(rolled, both, carried.copied) } else { refused(both) });
    }
    let stayed_disabled = was_off && turn_off();
    let installed = read_installed();
    let mut saved_data_removed: Vec<String> = Vec::new();
    for copy in copies.iter().filter(|copy| copy.id != from.id && gone.contains(&copy.id)) {
        let dir = crate::plugin_hooks::data_dir(&copy.id);
        let shared = installed.keys().any(|id| crate::plugin_hooks::data_dir(id) == dir);
        if !shared && std::fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) && std::fs::remove_dir_all(&dir).is_ok() {
            saved_data_removed.push(copy.id.clone());
        }
    }
    let settings_removed: Vec<String> = copies.iter()
        .filter(|copy| gone.contains(&copy.id) && (carried.target_had_own || copy.id != from.id))
        .map(|copy| copy.id.clone())
        .collect();
    let both_removed: Vec<String> = settings_removed.iter().filter(|id| saved_data_removed.contains(id)).map(|id| shown_id(id)).collect();
    let settings_only: Vec<String> = settings_removed.iter().filter(|id| !saved_data_removed.contains(id)).map(|id| shown_id(id)).collect();
    let data_only: Vec<String> = saved_data_removed.iter().filter(|id| !settings_removed.contains(id)).map(|id| shown_id(id)).collect();
    let removed_texts: Vec<String> = [
        (!both_removed.is_empty()).then(|| format!("the settings and saved data for {}", and_list(&both_removed))),
        (!settings_only.is_empty()).then(|| format!("the settings saved for {}", and_list(&settings_only))),
        (!data_only.is_empty()).then(|| format!("the saved data of {}", and_list(&data_only))),
    ].into_iter().flatten().collect();
    let removed_note = if removed_texts.is_empty() { String::new() } else { format!(", and {} were removed", and_list(&removed_texts)) };
    let settings_note = if carried.target_had_own {
        format!("{new} kept its own settings{removed_note}")
    } else if several {
        format!("your plugin settings carried over from {from_shown}{removed_note}")
    } else {
        "your plugin settings carried over".to_string()
    };
    let disabled_note = if !was_off {
        String::new()
    } else if stayed_disabled {
        " (it stays disabled, as before)".to_string()
    } else {
        format!(" (it was disabled before, but {new} could not be disabled \u{2014} disable it in /plugin)")
    };
    let scope_changed = !from.scopes.iter().any(|old| old == scope);
    let scope_note = if scope_changed || from.scopes.iter().any(|old| old != scope) { format!(" (was {} scope)", from.scopes.join(" and ")) } else { String::new() };
    let kept_data = (!carried.disposable).then(|| {
        let reason = carried.kept_reason.unwrap_or("copy-failed");
        let why = if reason == "target-had-own" { format!("{new} already had its own") } else { "it could not be copied".to_string() };
        (json!({"pluginId": from.id, "reason": reason}), format!(". The data directory of {from_shown} was kept: {why}"))
    });
    let mut still_listed: Vec<String> = Vec::new();
    for copy in copies {
        for (scope_name, label) in [("project", "project settings: .claude/settings.json"), ("local", "local settings: .claude/settings.local.json")] {
            let on = read_settings(scope_name, &cwd)
                .and_then(|settings| settings.get("enabledPlugins")?.get(&copy.id).cloned())
                .is_some_and(|value| value == json!(true) || value.is_array());
            if on {
                still_listed.push(format!("{} ({label})", shown_id(&copy.id)));
            }
        }
    }
    let listed_note = if still_listed.is_empty() {
        String::new()
    } else {
        format!(
            ". Still listed under \"enabledPlugins\": {}. Until {} removed, an old copy can load again beside {new} or show as enabled but not installed",
            and_list(&still_listed),
            if still_listed.len() == 1 { "that line is" } else { "those lines are" },
        )
    };
    let note = format!(
        ". Switched from {}; {settings_note}{disabled_note}{scope_note}{}{listed_note}",
        and_list(&all),
        kept_data.as_ref().map(|(_, text)| text.as_str()).unwrap_or_default(),
    );
    let mut switched = json!({
        "from": from.id,
        "replaced": copies.iter().map(|copy| copy.id.clone()).collect::<Vec<_>>(),
        "stayedDisabled": stayed_disabled,
        "keptOwnSettings": carried.target_had_own,
        "settingsRemovedFrom": settings_removed,
        "savedDataRemovedFrom": saved_data_removed,
    });
    if let Some((kept, _)) = kept_data {
        switched["keptDataDir"] = kept;
    }
    if !still_listed.is_empty() || (was_off && !stayed_disabled) {
        switched["messageSaysMore"] = json!(true);
    }
    Ok(Switched { note, stayed_disabled, json: switched })
}

fn required_install(arg: &str, scope: &str, limits: Option<&optional::Limits>) -> std::result::Result<(String, String, bool), (String, &'static str)> {
    let mut staged = HashMap::new();
    let mut pins = PinWalk::default();
    preflight_install(arg, scope, &mut HashSet::new(), &mut staged, limits, &mut pins)?;
    check_installed_pins(&staged, scope, &pins)?;
    let root_id = staged.keys().find(|id| *id == arg || plugin_name(id) == arg).cloned();
    let command_stderr = root_id.iter().chain(staged.keys()).find_map(|id| staged.get(id)?.producer.as_ref()?.1.clone());
    let printed = command_stderr.is_some();
    let root_key = if arg.contains('@') { Some(arg.to_string()) } else { staged.keys().find(|id| plugin_name(id) == arg).cloned() };
    let root_older = root_key.and_then(|key| staged.get(&key)).and_then(|resolved| resolved.older.clone());
    let (id, mut message, root_fresh, deps) = install_one(arg, scope, limits.is_some(), limits.is_some(), &mut staged)?;
    let mut notes: Vec<String> = root_older.filter(|_| root_fresh).map(|older| compatible::older_note(&older, None)).into_iter().collect();
    let first_dependency = (root_fresh && deps.len() > 1).then(|| deps[0].clone());
    let mut visited = HashSet::from([id.clone()]);
    let mut added = Vec::new();
    let mut warnings = Vec::new();
    struct Found<'a> {
        added: &'a mut Vec<String>,
        warnings: &'a mut Vec<String>,
        notes: &'a mut Vec<String>,
    }
    fn visit(deps: Vec<String>, owner: &str, scope: &str, visited: &mut HashSet<String>, found: &mut Found, staged: &mut HashMap<String, Resolved>) -> std::result::Result<(), (String, &'static str)> {
        for dep in deps {
            if !visited.insert(dep.clone()) {
                continue;
            }
            let older = staged.get(&dep).and_then(|resolved| resolved.older.clone());
            match install_one(&dep, scope, true, false, staged) {
                Ok((child, _, fresh, children)) => {
                    if fresh {
                        found.added.push(plugin_name(&child).to_string());
                        if let Some(older) = &older {
                            found.notes.push(compatible::older_note(older, Some(plugin_name(&child))));
                        }
                    }
                    visit(children, &child, scope, visited, found, staged)?;
                }
                Err((_, "not_found")) => found.warnings.push(format!("Warning: dependency \"{dep}\" was not installed (no marketplace you have added lists it). \"{}\" will not load without it", plugin_name(owner))),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    visit(deps, &id, scope, &mut visited, &mut Found { added: &mut added, warnings: &mut warnings, notes: &mut notes }, &mut staged)?;
    refetch_forced(&pins, scope);
    if let Some(first) = first_dependency {
        edit_enabled(scope, &cwd(), |table| {
            let Some(parent_index) = table.keys().position(|key| key == &id) else { return };
            let Some(child_index) = table.keys().position(|key| key == &first) else { return };
            if parent_index < child_index {
                if let Some(value) = table.shift_remove(&id) {
                    let mut ordered = Map::new();
                    for (key, entry) in std::mem::take(table) {
                        let after_child = key == first;
                        ordered.insert(key, entry);
                        if after_child { ordered.insert(id.clone(), value.clone()); }
                    }
                    *table = ordered;
                }
            }
        }).map_err(|error| (error.to_string(), "install_failed"))?;
    }
    if !added.is_empty() {
        message.push_str(&format!(" (+ {}: {})", plural(added.len(), "dependency", "dependencies"), added.join(", ")));
    }
    for warning in warnings {
        message.push_str(&format!(". {warning}"));
    }
    for note in &notes {
        message.push_str(&format!(". {note}"));
    }
    match command_stderr {
        Some(stderr) => {
            message = message.replacen("Successfully installed plugin:", "Installed plugin:", 1);
            message.push_str(&format!(". Its install command printed a message. Check it in case the plugin needs another step: {}", quoted_output(&stderr)));
        }
        None if !notes.is_empty() => message.push('.'),
        None => {}
    }
    Ok((id, message, printed))
}

fn quoted_output(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ").replace(['"', '\u{2bb}', '\u{2bc}'], "'");
    if line.is_empty() { String::new() } else { format!("\u{201c}{line}\u{201d}") }
}

fn orphaned_plugins(installed: &Map<String, Value>, scope: &str, cwd: &Path) -> std::result::Result<(usize, Vec<(String, Value)>), String> {
    let project = project_path(scope, cwd);
    let mut nodes = HashMap::new();
    let mut order = Vec::new();
    for (id, records) in installed {
        let records = records.as_array().ok_or_else(|| format!("Invalid installed records for {id}"))?;
        for record in records {
            let record_scope = record.get("scope").and_then(Value::as_str).filter(|value| scope_valid(value))
                .ok_or_else(|| format!("Invalid installed record for {id}"))?;
            if record_scope != "user" && record.get("projectPath").and_then(Value::as_str).is_none() {
                return Err(format!("Missing project path for {id}"));
            }
            if record.get("auto").is_some_and(|value| !value.is_boolean()) {
                return Err(format!("Invalid auto flag for {id}"));
            }
            if record_matches(record, scope, project.as_deref()) {
                if nodes.insert(id.clone(), record.clone()).is_some() {
                    return Err(format!("Duplicate installed record for {id}"));
                }
                order.push(id.clone());
            }
        }
    }
    let autos = order.iter().filter(|id| nodes[*id].get("auto").and_then(Value::as_bool) == Some(true)).count();
    if autos == 0 {
        return Ok((0, Vec::new()));
    }
    let known = hosted::with_hosted(read_known());
    let mut edges = HashMap::new();
    for id in &order {
        edges.insert(id.clone(), installed_dependencies(id, &nodes[id], &known, true, installed[id].as_array().ok_or("Invalid installed records")?)?);
        if let Some(root) = nodes[id]["installPath"].as_str() {
            let (name,market) = id.rsplit_once('@').ok_or("Invalid plugin id")?;
            let manifest = optional_manifest(&load_root(id,Path::new(root)))?;
            let children = edges.get_mut(id).expect("inserted above");
            children.extend(optional::names(&manifest,market).map(|(id,_)| id));
            if let Some(entry) = known.get(market).and_then(|m| market_catalog(market,m)).and_then(|m| m["plugins"].as_array()?.iter().find(|p| p["name"]==name).cloned()) {
                children.extend(optional::names(&entry,market).map(|(id,_)| id));
            }
        }
    }
    let roots = order.iter().filter(|id| nodes[*id].get("auto").and_then(Value::as_bool) != Some(true)).cloned();
    let reachable = reachable_plugins(&edges, roots)?;
    let orphans = order.into_iter().filter(|id| nodes[id].get("auto").and_then(Value::as_bool) == Some(true) && !reachable.contains(id))
        .map(|id| { let record = nodes[&id].clone(); (id, record) }).collect();
    Ok((autos, orphans))
}

fn installed_dependencies(id: &str, record: &Value, known: &Map<String, Value>, strict: bool, peers: &[Value]) -> std::result::Result<Vec<String>, String> {
    let (name, market) = id.rsplit_once('@').ok_or_else(|| format!("Invalid installed plugin id: {id}"))?;
    let known_entry = known.get(market).ok_or_else(|| format!("Marketplace {market} is unavailable"))?;
    let path = record.get("installPath").and_then(Value::as_str).ok_or_else(|| format!("Missing install path for {id}"))?;
    let snapshot = snapshot_for(id, record)?;
    let (root, catalog_entry) = if in_place(known_entry) {
        let catalog = known_manifest(known_entry).ok_or_else(|| format!("Cannot read marketplace {market}"))?;
        let entry = catalog.get("plugins").and_then(Value::as_array)
            .and_then(|entries| entries.iter().find(|entry| entry.get("name").and_then(Value::as_str) == Some(name)))
            .ok_or_else(|| format!("Plugin {id} is missing from its marketplace"))?;
        match entry.get("source") {
            Some(Value::String(source)) => {
                let root = crate::plugin_list::plugin_folder(known_entry, &catalog, source)
                    .map_err(|error| format!("Cannot resolve source for {id}: {error}"))?;
                (root, entry.clone())
            }
            Some(Value::Object(_)) => (PathBuf::from(path), Value::Null),
            _ => return Err(format!("Invalid source for {id}")),
        }
    } else {
        (PathBuf::from(path), Value::Null)
    };
    if !std::fs::symlink_metadata(&root).is_ok_and(|meta| meta.is_dir()) {
        return Err(format!("Installed source for {id} is unavailable"));
    }
    let manifest = installed_manifest_snapshot(&root)?;
    if strict && snapshot.is_none() {
        return Err(format!("Missing installed catalog dependency snapshot for {id}"));
    }
    let mut result = if let Some(snapshot) = &snapshot {
        dependencies(&json!({"dependencies": snapshot.catalog}), &json!({}), market)?
    } else {
        Vec::new()
    };
    if root != Path::new(path) {
        for dependency in manifest_snapshot_dependencies(None, &manifest, market, false, id)? {
            if !result.contains(&dependency) { result.push(dependency); }
        }
    }
    // The installed artifact may differ from a live in-place source, and its
    // saved edges still matter after the installed manifest is edited.
    let installed_root = Path::new(path);
    if strict && !std::fs::symlink_metadata(installed_root).is_ok_and(|meta| meta.is_dir()) {
        return Err(format!("Installed copy for {id} is unavailable"));
    }
    let installed_manifest = if root != installed_root { Some(installed_manifest_snapshot(installed_root)?) } else { None };
    let observed = installed_manifest.as_ref().unwrap_or(&manifest);
    let mut saved = snapshot.as_ref().and_then(|snapshot| snapshot.manifest.clone());
    for peer in peers {
        if peer == record { continue; }
        let peer_path = peer.get("installPath").and_then(Value::as_str).ok_or("Invalid installed plugin path")?;
        if !same_cache_path(Path::new(peer_path), installed_root) { continue; }
        if peer.get("version") != record.get("version") {
            return Err(format!("Conflicting installed artifact versions for {id}"));
        }
        let peer_snapshot = snapshot_for(id, peer)?;
        merge_manifest_snapshots(&mut saved, peer_snapshot.as_ref().and_then(|snapshot| snapshot.manifest.as_ref()))?;
    }
    for dependency in manifest_snapshot_dependencies(saved.as_ref(), observed, market, strict, id)? {
        if !result.contains(&dependency) { result.push(dependency); }
    }
    for dependency in dependencies(&catalog_entry, &json!({}), market)? {
        if !result.contains(&dependency) {
            result.push(dependency);
        }
    }
    Ok(result)
}

fn reachable_plugins(edges: &HashMap<String, Vec<String>>, roots: impl Iterator<Item = String>) -> std::result::Result<HashSet<String>, String> {
    let mut reachable = HashSet::new();
    let mut pending: Vec<String> = roots.collect();
    while let Some(id) = pending.pop() {
        if !reachable.insert(id.clone()) {
            continue;
        }
        let children = edges.get(&id).ok_or_else(|| format!("Missing reachable dependency {id}"))?;
        pending.extend(children.iter().cloned());
    }
    Ok(reachable)
}

#[cfg(test)]
mod failure_code_tests {
    use super::*;

    #[test]
    fn plugin_dependencies_hold_on_enable_and_disable() {
        let plugin = |id: &str, enabled: bool, deps: &[&str]| LoadedPlugin {
            id: id.into(),
            name: plugin_name(id).into(),
            enabled,
            dependencies: deps.iter().map(|dep| dep.to_string()).collect(),
        };
        let loaded = [
            plugin("base@m", true, &[]),
            plugin("mid@m", true, &["base@m"]),
            plugin("top@m", true, &["mid@m", "gone@m"]),
            plugin("off@m", false, &["base@m"]),
        ];
        assert_eq!(dependents("base@m", &loaded).map(|plugin| plugin.id.as_str()).collect::<Vec<_>>(), ["mid@m"]);
        assert_eq!(disable_chain("base@m", &loaded), ["top@m", "mid@m"]);
        assert_eq!(dependency_closure("top@m", &loaded), (vec!["mid@m".to_string(), "base@m".to_string()], vec!["gone@m".to_string()]));
        assert_eq!(cli_command("plugin disable", "mid@m").as_deref(), Some("claude plugin disable mid@m"));
        assert_eq!(cli_command("plugin disable", "bad name@m"), None);
    }

    fn disable_chain_recursively(id: &str, loaded: &[LoadedPlugin]) -> Vec<String> {
        fn visit(id: &str, loaded: &[LoadedPlugin], seen: &mut HashSet<String>, out: &mut Vec<String>) {
            for plugin in dependents(id, loaded) {
                if seen.insert(plugin.id.clone()) {
                    visit(&plugin.id, loaded, seen, out);
                    out.push(plugin.id.clone());
                }
            }
        }
        let mut seen = HashSet::from([id.to_string()]);
        let mut out = Vec::new();
        visit(id, loaded, &mut seen, &mut out);
        out
    }

    #[test]
    fn the_disable_chain_keeps_the_recursive_postorder() {
        // Random graphs with cycles, diamonds, self-dependencies, disabled
        // plugins and `name` / `name@market` / `@inline` references.
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        for _ in 0..3000 {
            let count = 1 + next(12) as usize;
            let id = |index: usize, inline: bool| format!("p{index}@{}", if inline { "inline" } else { "m" });
            let loaded: Vec<LoadedPlugin> = (0..count)
                .map(|index| {
                    let own = id(index, next(5) == 0);
                    let dependencies = (0..next(4))
                        .map(|_| {
                            let target = next(count as u64) as usize;
                            match next(3) {
                                0 => format!("p{target}"),
                                1 => id(target, false),
                                _ => id(target, true),
                            }
                        })
                        .collect();
                    LoadedPlugin { name: plugin_name(&own).into(), id: own, enabled: next(6) != 0, dependencies }
                })
                .collect();
            for plugin in &loaded {
                assert_eq!(disable_chain(&plugin.id, &loaded), disable_chain_recursively(&plugin.id, &loaded));
            }
        }
    }

    #[test]
    fn a_deep_dependency_chain_does_not_exhaust_the_stack() {
        // `p{i}` needs `p{i-1}`: disabling `p0` walks the whole chain. The
        // recursive walk overflowed this stack (and, deeper, the main one).
        const DEPTH: usize = 5_000;
        let loaded: Vec<LoadedPlugin> = (0..DEPTH)
            .map(|index| LoadedPlugin {
                id: format!("p{index}@m"),
                name: format!("p{index}"),
                enabled: true,
                dependencies: index.checked_sub(1).map(|below| format!("p{below}")).into_iter().collect(),
            })
            .collect();
        let chain = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || disable_chain("p0@m", &loaded))
            .expect("spawn")
            .join()
            .expect("join");
        assert_eq!(chain, (1..DEPTH).rev().map(|index| format!("p{index}@m")).collect::<Vec<_>>());
    }

    #[test]
    fn gitlab_project_urls_clone_like_github_ones() {
        let git = |input: &str| match parse_source(input, Path::new("/")) {
            Ok(Some(Source::Git { url, reference })) => Some((url, reference)),
            _ => None,
        };
        assert_eq!(git("https://gitlab.com/group/sub/repo"), Some(("https://gitlab.com/group/sub/repo.git".into(), None)));
        assert_eq!(git("https://www.GitLab.com/group/repo/#main"), Some(("https://www.GitLab.com/group/repo.git".into(), Some("main".into()))));
        assert_eq!(git("https://gitlab.com/group"), None);
        assert_eq!(git("https://gitlab.com/api/v4/projects"), None);
        assert_eq!(git("https://gitlab.com/group/repo/-/raw/main/marketplace.json"), None);
        assert_eq!(git("https://gitlab.com/group/repo?x=1"), None);
        assert_eq!(git("https://gitlab.com/group//repo"), None);
        assert_eq!(git("https://gitlab.com/group/%E0%A4%A"), None);
    }

    #[test]
    fn clone_failure_hints_name_the_real_git_host() {
        let https = clone_failure_hint("https://gitlab.example.com/a/b.git", "fatal: could not read Username for 'https://gitlab.example.com': terminal prompts disabled\n").unwrap();
        assert!(https.starts_with("HTTPS authentication failed. Please ensure your git credential helper has valid credentials for gitlab.example.com (e.g., a personal access token). Claude Code runs this clone with terminal prompts and askpass programs turned off"), "{https}");
        assert!(https.ends_with("\n\nOriginal error: fatal: could not read Username for 'https://gitlab.example.com': terminal prompts disabled"), "{https}");
        let github = clone_failure_hint("https://WWW.GitHub.com/a/b", "remote: HTTP Basic: Access denied\nfatal: Authentication failed").unwrap();
        assert!(github.starts_with("HTTPS authentication failed. Please ensure your credential helper is configured (e.g., gh auth login)."), "{github}");
        let ssh = clone_failure_hint("git@gitlab.com:group/sub/repo.git", "git@gitlab.com: Permission denied (publickey).").unwrap();
        assert!(ssh.starts_with("SSH authentication failed. Please ensure your SSH keys are configured for gitlab.com, or use an HTTPS URL instead."), "{ssh}");
        let known = clone_failure_hint("git@host.test:r.git", "Host key verification failed.").unwrap();
        assert!(known.contains("\n  ssh -T git@host.test\n"), "{known}");
        assert_eq!(clone_failure_hint("https://h/r.git", "fatal: repository not found"), None);
        assert!(!https_auth_failed(&format!("fatal: bad object {}", "a401".repeat(10))));
        assert_eq!(git_host("file:///tmp/r"), None);
        assert_eq!(git_host("ssh://git@Example.COM.:22/r"), Some("example.com".into()));
    }

    #[test]
    fn marketplace_failures_carry_the_reference_codes() {
        let missing = format!("Failed to clone marketplace repository: {}", crate::startup_guards::GIT_NOT_INSTALLED);
        assert_eq!(marketplace_failure_code(&missing), "git_missing");
        assert_eq!(marketplace_failure_code("Marketplace source 'x' is blocked by enterprise policy."), "source_blocked_by_policy");
        assert_eq!(marketplace_failure_code("Source path does not exist: /nope"), "source_missing");
        assert_eq!(marketplace_failure_code("Marketplace 'x' not found"), "not_configured");
        assert_eq!(marketplace_failure_code("connect ECONNREFUSED"), "error_network");
        let refused = "Failed to refresh marketplace 'm': HTTP 403 error while downloading marketplace from https://h/m.json. The marketplace file may not exist at this URL.";
        assert_eq!(marketplace_failure_code(refused), "download_refused");
        assert_eq!(marketplace_failure_code("HTTP 404 error while downloading marketplace from https://h/m.json."), "download_not_found");
        assert_eq!(marketplace_failure_code("Invalid marketplace schema from URL: owner: Invalid input"), "manifest_invalid");
    }

    #[test]
    fn disable_all_names_what_it_left_on() {
        assert_eq!(disable_all_skipped_note(0, 3), "");
        assert_eq!(disable_all_skipped_note(1, 0), " (skipped 1 required by your organization)");
        assert_eq!(disable_all_skipped_note(1, 2), " (skipped 1 required by your organization and 2 plugins it depends on)");
        assert_eq!(disable_all_skipped_note(2, 1), " (skipped 2 required by your organization and 1 plugin they depend on)");
        assert_eq!(disable_all_flag_note(0), "");
        assert_eq!(disable_all_flag_note(1), " (1 still enabled this session: --settings keeps it on)");
        assert_eq!(disable_all_flag_note(3), " (3 still enabled this session: --settings keeps them on)");
    }

    #[test]
    fn unresolved_dependencies_are_listed_with_the_marketplace_hint() {
        assert_eq!(still_unresolved(&[], &[]), "");
        assert_eq!(still_unresolved(&["a@m".into()], &[]), " \u{2014} 1 dependency still unresolved: a@m.");
        let many: Vec<String> = (1..=7).map(|n| format!("p{n}@m")).collect();
        assert_eq!(
            still_unresolved(&many, &["p1@m".into()]),
            " \u{2014} 7 dependencies still unresolved: p1@m, p2@m, p3@m, p4@m, p5@m and 2 more. Is the \"m\" marketplace added?"
        );
    }

    #[test]
    fn local_marketplace_locations_on_network_or_dotted_paths_are_refused() {
        let entry = |location: &str| json!({"source": {"source": "git", "url": "https://h/r.git"}, "installLocation": location});
        let refused = local_location_failure(&entry("/net/fileserver/market")).expect("automount refused");
        assert_eq!(refused.1, "marketplace_location_refused");
        assert_eq!(
            refused.0,
            "Marketplace directory refused: its recorded location /net/fileserver/market is on a network drive, has \".\" or \"..\" in its path, or couldn't be checked. Re-add the marketplace (one added from a folder or file must be re-added from a copy on this computer), or, to trust a folder on a network drive, declare it under extraKnownMarketplaces in user or managed settings."
        );
        assert_eq!(local_location_failure(&entry("/tmp/a/../b")).map(|failure| failure.1), Some("marketplace_location_refused"));
        assert_eq!(local_location_failure(&entry("//server/share/m")).map(|failure| failure.1), Some("marketplace_location_refused"));
        let folder = std::env::temp_dir().join(format!("market-location-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let plain = folder.to_string_lossy().into_owned();
        assert_eq!(local_location_failure(&entry(&plain)), None);
        let gone = format!("{plain}/gone");
        assert_eq!(local_location_failure(&entry(&gone)), Some((format!("Marketplace directory not found at path: {gone}"), "marketplace_dir_missing")));
        let added = json!({"source": {"source": "directory", "path": plain}, "installLocation": plain});
        assert_eq!(local_location_failure(&added), None);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_command_tree_copy_refuses_what_is_no_longer_a_regular_file() {
        let folder = std::env::temp_dir().join(format!("command-copy-{}", uuid::Uuid::new_v4()));
        let source = folder.join("source");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("plain.txt"), "kept").unwrap();
        copy_regular_file(&source.join("plain.txt"), &folder.join("copy.txt")).unwrap();
        assert_eq!(std::fs::read_to_string(folder.join("copy.txt")).unwrap(), "kept");
        let error = copy_regular_file(&source, &folder.join("dir-copy")).unwrap_err();
        assert_eq!(error.to_string(), format!("Refusing to copy {}: it is no longer a regular file (swapped during the copy).", source.display()));
        crate::platform::symlink(source.join("plain.txt"), folder.join("link")).unwrap();
        assert!(copy_regular_file(&folder.join("link"), &folder.join("link-copy")).is_err());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn plugin_arguments_complete_by_prefix_then_by_substring() {
        let values = |rows: Vec<ArgumentCompletion>| rows.into_iter().map(|row| row.value).collect::<Vec<_>>();
        assert_eq!(values(plugin_argument_completions(&[], "", false, false)), ["list", "enable", "disable", "install", "uninstall", "marketplace"]);
        assert_eq!(values(plugin_argument_completions(&[], "", true, true)).last().map(String::as_str), Some("stats"));
        assert_eq!(values(plugin_argument_completions(&[], "able", false, false)), ["enable", "disable"]);
        assert_eq!(values(plugin_argument_completions(&[], "in", false, false)), ["install", "uninstall"]);
        let flags = plugin_argument_completions(&["ls"], "", false, false);
        assert_eq!(flags[1], ArgumentCompletion { value: "--disabled".into(), description: "Show only plugins that are off".into(), is_final: true });
        assert_eq!(values(plugin_argument_completions(&["market"], "u", false, false)), ["update"]);
        assert_eq!(values(plugin_argument_completions(&["install", "foo"], "--m", false, false)), ["--marketplace"]);
        assert!(plugin_argument_completions(&["install", "foo@bar"], "--m", false, false).is_empty());
        assert!(plugin_argument_completions(&["install"], "./x", false, false).is_empty());
    }
}

#[cfg(test)]
mod dependency_graph_tests {
    use super::*;

    fn legacy_snapshot(catalog: Value) -> DependencySnapshot {
        DependencySnapshot { catalog, manifest: None }
    }

    #[test]
    fn catalog_and_manifest_dependencies_are_additive_and_qualified() {
        let catalog = json!({"dependencies": ["middle", "other@elsewhere"]});
        let manifest = json!({"dependencies": ["middle", "leaf"]});
        assert_eq!(dependencies(&catalog, &manifest, "market").unwrap(), ["middle@market", "other@elsewhere", "leaf@market"]);
        assert!(dependencies(&json!({"dependencies": [7]}), &json!({}), "market").is_err());
    }

    #[test]
    fn reachability_preserves_shared_dependencies_and_discards_orphan_cycles() {
        let edges = HashMap::from([
            ("root".into(), vec!["shared".into()]),
            ("shared".into(), vec!["leaf".into()]),
            ("leaf".into(), vec!["shared".into()]),
            ("orphan".into(), vec!["orphan2".into()]),
            ("orphan2".into(), vec!["orphan".into()]),
        ]);
        let reachable = reachable_plugins(&edges, ["root".to_string()].into_iter()).unwrap();
        assert_eq!(reachable, HashSet::from(["root".into(), "shared".into(), "leaf".into()]));
        let promoted = reachable_plugins(&edges, ["orphan".to_string()].into_iter()).unwrap();
        assert_eq!(promoted, HashSet::from(["orphan".into(), "orphan2".into()]));
    }

    #[test]
    fn missing_reachable_dependency_fails_closed() {
        let edges = HashMap::from([("root".into(), vec!["missing".into()])]);
        assert!(reachable_plugins(&edges, ["root".to_string()].into_iter()).is_err());
    }

    #[test]
    fn optional_manifest_rejects_malformed_existing_file() {
        let root = std::env::temp_dir().join(format!("plugin-manifest-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        assert_eq!(optional_manifest(&root).unwrap(), json!({}));
        std::fs::write(root.join(".claude-plugin/plugin.json"), "{").unwrap();
        assert!(optional_manifest(&root).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cached_dependencies_require_and_use_installed_snapshot() {
        let root = std::env::temp_dir().join(format!("plugin-snapshot-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let known = json!({"market": {"source": {"source": "github"}}}).as_object().unwrap().clone();
        let mut record = json!({"installPath": root.to_str().unwrap()});
        assert!(installed_dependencies("root@market", &record, &known, true, &[]).is_err());
        assert_eq!(installed_dependencies("root@market", &record, &known, false, &[]).unwrap(), Vec::<String>::new());
        record["catalogDependencies"] = json!(["old-dependency"]);
        assert!(installed_dependencies("root@market", &record, &known, true, &[]).is_err());
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::write(root.join(".claude-plugin/plugin.json"), "{}").unwrap();
        assert_eq!(installed_dependencies("root@market", &record, &known, true, &[]).unwrap(), ["old-dependency@market"]);
        record["catalogDependencies"] = json!("invalid");
        assert!(installed_dependencies("root@market", &record, &known, false, &[]).is_err());
        std::fs::remove_dir_all(root).unwrap();
        record["catalogDependencies"] = json!([]);
        assert!(installed_dependencies("root@market", &record, &known, true, &[]).is_err());
    }

    #[test]
    fn cache_snapshot_reuse_requires_matching_unambiguous_provenance() {
        let path = Path::new("/cache/market/root/1");
        let record = json!({"installPath": "/cache/market/root/1", "version": "1", "catalogDependencies": ["old"]});
        assert_eq!(cached_dependency_snapshot("root@market", &[record.clone()], path, "1", true).unwrap(), legacy_snapshot(json!(["old"])));
        assert!(cached_dependency_snapshot("root@market", &[record.clone()], path, "2", true).is_err());
        let conflict = json!({"installPath": "/cache/market/root/1", "version": "1", "catalogDependencies": ["new"]});
        assert!(cached_dependency_snapshot("root@market", &[record, conflict], path, "1", true).is_err());
        assert!(cached_dependency_snapshot("root@market", &[], path, "1", true).is_err());
    }

    #[test]
    fn snapshot_migration_is_private_and_corruption_fails_closed() {
        if std::env::var_os("PLUGIN_SNAPSHOT_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("plugin-private-snapshot-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "plugin_market::dependency_graph_tests::snapshot_migration_is_private_and_corruption_fails_closed"])
                .env("PLUGIN_SNAPSHOT_CHILD", "1")
                .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .env("HOME", &dir)
                .current_dir(&dir).status().unwrap();
            assert!(status.success());
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        let record = json!({"scope": "user", "installPath": "/cache/root", "version": "1",
            "installedAt": "generation-1", "catalogDependencies": ["child"], "custom": 42});
        let records = json!({"root@market": [record.clone()]}).as_object().unwrap().clone();
        write_installed(&records, None).unwrap();
        let stored = read_installed();
        let visible = &stored["root@market"][0];
        assert!(visible.get("catalogDependencies").is_none());
        assert_eq!(visible["custom"], 42);
        assert_eq!(snapshot_for("root@market", visible).unwrap(), Some(legacy_snapshot(json!(["child"]))));
        #[cfg(unix)]
        assert_eq!(crate::platform::mode(&std::fs::metadata(snapshot_path()).unwrap()) & 0o777, 0o600);
        let mut different = visible.clone();
        different["installedAt"] = json!("generation-2");
        assert_eq!(snapshot_for("root@market", &different).unwrap(), None);
        assert!(save_snapshot("root@market", visible, &legacy_snapshot(json!(["other"])), &[], false).is_err());
        let mut entries = read_snapshots().unwrap();
        while serde_json::to_vec(&entries).unwrap().len() < SNAPSHOT_LIMIT - 20_000 {
            let index = entries.len();
            entries.push(json!({"key": [format!("old-{index}@market"), "/unused", "1", "user", null, "old"],
                "dependencies": ["x".repeat(5000)]}));
        }
        std::fs::write(snapshot_path(), serde_json::to_vec(&entries).unwrap()).unwrap();
        let mut registry = read_object(&installed_path());
        let plugins = registry.get_mut("plugins").unwrap().as_object_mut().unwrap();
        plugins.get_mut("root@market").unwrap()[0]["projectPath"] = json!("/ignored-for-user-scope");
        plugins.insert("old-1@market".into(), json!([{"scope":"user","installPath":"/unused","version":"1"}]));
        plugins.insert("unrelated@market".into(), json!([{"scope":"managed"}]));
        std::fs::write(installed_path(), serde_json::to_vec(&registry).unwrap()).unwrap();
        save_snapshot("root@market", &different, &legacy_snapshot(json!(["y".repeat(30_000)])), &[], false).unwrap();
        let compacted = read_snapshots().unwrap();
        assert_eq!(compacted.len(), 3);
        assert!(compacted.iter().any(|entry| entry["key"][0] == "old-1@market"));
        assert_eq!(snapshot_for("root@market", visible).unwrap(), Some(legacy_snapshot(json!(["child"]))));
        assert_eq!(snapshot_for("root@market", &read_installed()["root@market"][0]).unwrap(), Some(legacy_snapshot(json!(["child"]))));
        assert_eq!(snapshot_for("root@market", &different).unwrap(), Some(legacy_snapshot(json!(["y".repeat(30_000)]))));
        let before = std::fs::read(installed_path()).unwrap();
        std::fs::write(snapshot_path(), "{").unwrap();
        assert!(snapshot_for("root@market", visible).is_err());
        assert!(write_installed(&records, None).is_err());
        assert_eq!(std::fs::read(installed_path()).unwrap(), before);
    }

    #[test]
    fn cached_install_plan_uses_live_provenance_and_replaces_unreferenced_cache() {
        if std::env::var_os("PLUGIN_CACHE_PLAN_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("plugin-cache-plan-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "plugin_market::dependency_graph_tests::cached_install_plan_uses_live_provenance_and_replaces_unreferenced_cache"])
                .env("PLUGIN_CACHE_PLAN_CHILD", "1").env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .env("HOME", &dir).current_dir(&dir).status().unwrap();
            assert!(status.success());
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        let source = cwd().join("source");
        let cached = plugins_dir().join("cache/market/root/1");
        std::fs::create_dir_all(source.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(cached.join(".claude-plugin")).unwrap();
        std::fs::write(source.join(".claude-plugin/plugin.json"), r#"{"dependencies":["new-manifest"]}"#).unwrap();
        std::fs::write(cached.join(".claude-plugin/plugin.json"), r#"{"dependencies":["old-manifest"]}"#).unwrap();
        let mut resolved = Resolved {
            name: "root".into(), market: "market".into(),
            known_entry: json!({"source":{"source":"github"}}),
            entry: json!({"source":{"source":"github"},"dependencies":["new-catalog"]}),
            folder: source, fetched: None, commit: None, content_sha256: None, producer: None, older: None, pinned: None,
        };
        let record = json!({"scope":"user","installPath":cached,"version":"1","catalogDependencies":["old-catalog"]});
        std::fs::write(installed_path(), json!({"version":2,"plugins":{"root@market":[record]}}).to_string()).unwrap();
        let (snapshot, children, replace) = install_cache_plan(&resolved, "root@market", "1").unwrap();
        assert_eq!(snapshot, legacy_snapshot(json!(["old-catalog"])));
        assert_eq!(children, ["old-catalog@market", "old-manifest@market"]);
        assert!(!replace);
        let alias = cwd().join("cache-alias");
        crate::platform::symlink(&cached, &alias).unwrap();
        let alias_record = json!({"scope":"user","installPath":alias,"version":"1","catalogDependencies":["old-catalog"]});
        std::fs::write(installed_path(), json!({"version":2,"plugins":{"root@market":[alias_record]}}).to_string()).unwrap();
        assert_eq!(install_cache_plan(&resolved, "root@market", "1").unwrap().1,
            ["old-catalog@market", "old-manifest@market"]);
        let nested = cached.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("keep"), "keep").unwrap();
        let nested_alias = cwd().join("nested-alias");
        crate::platform::symlink(&nested, &nested_alias).unwrap();
        for path in [&nested, &nested_alias] {
            std::fs::write(installed_path(), json!({"version":2,"plugins":{"other@market":[{"installPath":path}]}}).to_string()).unwrap();
            assert!(install_cache_plan(&resolved, "root@market", "1").is_err());
            assert!(nested.join("keep").exists());
        }
        std::fs::write(installed_path(), json!({"version":2,"plugins":{}}).to_string()).unwrap();
        let (snapshot, children, replace) = install_cache_plan(&resolved, "root@market", "1").unwrap();
        assert_eq!(snapshot, DependencySnapshot { catalog: json!(["new-catalog"]), manifest: Some(ManifestSnapshot::Present(json!(["new-manifest"]))) });
        assert_eq!(children, ["new-catalog@market", "new-manifest@market"]);
        assert!(replace);
        let mut copy = cache_copy(&resolved, "1", replace).unwrap();
        copy.publish().unwrap();
        copy.commit(&resolved).unwrap();
        assert_eq!(optional_manifest(&cached).unwrap()["dependencies"], json!(["new-manifest"]));
        resolved.folder = cached.join("nested-source");
        std::fs::create_dir_all(&resolved.folder).unwrap();
        std::fs::write(resolved.folder.join("keep"), "keep").unwrap();
        assert!(install_cache_plan(&resolved, "root@market", "1").is_err());
        assert!(resolved.folder.join("keep").exists());
        resolved.folder = cwd();
        assert!(install_cache_plan(&resolved, "root@market", "1").is_err());
    }

    #[test]
    fn installed_graph_consumer_handles_local_legacy_and_cached_object_sources() {
        if std::env::var_os("PLUGIN_GRAPH_CONSUMER_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("plugin-graph-consumer-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "plugin_market::dependency_graph_tests::installed_graph_consumer_handles_local_legacy_and_cached_object_sources"])
                .env("PLUGIN_GRAPH_CONSUMER_CHILD", "1")
                .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .env("HOME", &dir)
                .current_dir(&dir)
                .status().unwrap();
            assert!(status.success());
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        let root = cwd().join("market");
        let cached = cwd().join("cached");
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(root.join("local")).unwrap();
        std::fs::create_dir_all(cached.join(".claude-plugin")).unwrap();
        std::fs::write(cached.join(".claude-plugin/plugin.json"), "{}").unwrap();
        let catalog = json!({"name": "market", "owner": {"name": "owner"}, "plugins": [
            {"name": "local", "source": "./local", "dependencies": ["child"]},
            {"name": "remote", "source": {"source": "github", "repo": "unavailable/repository"}}
        ]});
        std::fs::write(root.join(".claude-plugin/marketplace.json"), catalog.to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        let known = json!({"market": {"source": {"source": "directory", "path": root}, "installLocation": root}});
        std::fs::write(known_path(), known.to_string()).unwrap();
        let local = json!({"scope": "user", "installPath": root.join("local"), "version": "1"});
        let remote = json!({"scope": "user", "installPath": cached, "version": "1", "catalogDependencies": []});
        let known_map = known.as_object().unwrap();
        assert!(installed_dependencies("local@market", &local, known_map, true, &[]).is_err());
        assert_eq!(installed_dependencies("local@market", &local, known_map, false, &[]).unwrap(), ["child@market"]);
        assert_eq!(installed_dependencies("remote@market", &remote, known_map, true, &[]).unwrap(), Vec::<String>::new());
        let installed_copy = cwd().join("installed-local");
        std::fs::create_dir_all(installed_copy.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(root.join("local/.claude-plugin")).unwrap();
        std::fs::write(installed_copy.join(".claude-plugin/plugin.json"), r#"{"dependencies":["old"]}"#).unwrap();
        std::fs::write(root.join("local/.claude-plugin/plugin.json"), r#"{"dependencies":["new"]}"#).unwrap();
        let local_snapshot = json!({"scope": "user", "installPath": installed_copy, "version": "1", "catalogDependencies": []});
        assert_eq!(installed_dependencies("local@market", &local_snapshot, known_map, true, &[]).unwrap(),
            ["new@market", "old@market", "child@market"]);
        std::fs::remove_dir_all(&installed_copy).unwrap();
        assert!(installed_dependencies("local@market", &local_snapshot, known_map, true, &[]).is_err());
        let registry = json!({"version": 2, "plugins": {"remote@market": [remote]}});
        std::fs::write(installed_path(), registry.to_string()).unwrap();
        assert!(install_core("remote@market", "user").is_ok());
        let legacy = json!({"scope": "user", "installPath": cached, "version": "1"});
        let registry = json!({"version": 2, "plugins": {"remote@market": [legacy], "local@market": [
            {"scope": "user", "installPath": root.join("local"), "version": "1", "auto": true}
        ]}});
        std::fs::write(installed_path(), registry.to_string()).unwrap();
        assert!(install_core("remote@market", "user").is_ok());
        assert!(orphaned_plugins(&read_installed(), "user", &cwd()).is_err());
    }

    fn assert_prune_keeps_state(scope: &str, expected: i32) {
        let registry = std::fs::read(installed_path()).unwrap();
        let settings = std::fs::read(settings_path(scope, &cwd())).unwrap();
        let snapshots = std::fs::read(snapshot_path()).unwrap();
        for option in ["--dry-run", "-y"] {
            assert_eq!(prune(&[option.into(), "--scope".into(), scope.into()]).unwrap(), expected);
            assert_eq!(std::fs::read(installed_path()).unwrap(), registry);
            assert_eq!(std::fs::read(settings_path(scope, &cwd())).unwrap(), settings);
            assert_eq!(std::fs::read(snapshot_path()).unwrap(), snapshots);
        }
        assert!(read_installed().contains_key("dep@market"));
    }

    #[test]
    fn installed_manifest_provenance_guards_prune_consumers() {
        let scenario = match std::env::var("PLUGIN_MANIFEST_PROVENANCE_CHILD") {
            Ok(scenario) => scenario,
            Err(_) => {
                for scenario in ["deleted", "empty-present", "edited", "manifest-free", "legacy-inline", "legacy-private", "reuse", "legacy-reuse", "corrupt"] {
                    let dir = std::env::temp_dir().join(format!("plugin-manifest-provenance-{}", uuid::Uuid::new_v4()));
                    std::fs::create_dir_all(&dir).unwrap();
                    let status = std::process::Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", "plugin_market::dependency_graph_tests::installed_manifest_provenance_guards_prune_consumers"])
                        .env("PLUGIN_MANIFEST_PROVENANCE_CHILD", scenario)
                        .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                        .env("HOME", &dir).current_dir(&dir).status().unwrap();
                    assert!(status.success(), "scenario {scenario}");
                    std::fs::remove_dir_all(dir).unwrap();
                }
                return;
            }
        };
        let market = cwd().join("market");
        for folder in [".claude-plugin", "root/.claude-plugin", "dep", "extra"] {
            std::fs::create_dir_all(market.join(folder)).unwrap();
        }
        let manifest_free = scenario == "manifest-free";
        let catalog_dependency = manifest_free || scenario == "empty-present";
        let source_manifest = market.join("root/.claude-plugin/plugin.json");
        if !manifest_free {
            let dependencies = if scenario == "empty-present" { json!([]) } else { json!(["dep"]) };
            std::fs::write(&source_manifest, json!({"version":"1","dependencies":dependencies,"private":"not-for-the-snapshot"}).to_string()).unwrap();
        }
        let catalog = json!({"name":"market","owner":{"name":"owner"},"plugins":[
            {"name":"root","source":"./root","version":"1","dependencies":if catalog_dependency { json!(["dep"]) } else { json!([]) }},
            {"name":"dep","source":"./dep","version":"1"},
            {"name":"extra","source":"./extra","version":"1"}
        ]});
        std::fs::write(market.join(".claude-plugin/marketplace.json"), catalog.to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), json!({"market":{"source":{"source":"directory","path":market},"installLocation":market}}).to_string()).unwrap();
        install_core("root@market", "user").unwrap();
        let installed = read_installed();
        let root_record = &installed["root@market"][0];
        let cached = PathBuf::from(root_record["installPath"].as_str().unwrap());
        let cached_manifest = cached.join(".claude-plugin/plugin.json");
        let snapshot = snapshot_for("root@market", root_record).unwrap().unwrap();
        assert_eq!(snapshot.catalog, if catalog_dependency { json!(["dep"]) } else { json!([]) });
        assert_eq!(snapshot.manifest, Some(if manifest_free {
            ManifestSnapshot::Absent
        } else {
            ManifestSnapshot::Present(if scenario == "empty-present" { json!([]) } else { json!(["dep"]) })
        }));
        assert!(!String::from_utf8(std::fs::read(snapshot_path()).unwrap()).unwrap().contains("not-for-the-snapshot"));
        assert!(root_record.get("manifest").is_none());
        assert!(root_record.get("catalogDependencies").is_none());
        assert_eq!(installed["dep@market"][0]["auto"], true);
        assert_prune_keeps_state("user", 0);
        match scenario.as_str() {
            "deleted" | "empty-present" => {
                if scenario == "deleted" {
                    let mut known = read_known();
                    known.get_mut("market").unwrap()["source"] = json!({"source":"github","repo":"fixture/unused"});
                    std::fs::write(known_path(), Value::Object(known).to_string()).unwrap();
                    assert_prune_keeps_state("user", 0);
                }
                std::fs::remove_file(&cached_manifest).unwrap();
                assert_prune_keeps_state("user", 1);
                assert!(source_manifest.is_file());
            }
            "edited" => {
                install_core("extra@market", "user").unwrap();
                let mut records = read_installed();
                records.get_mut("extra@market").unwrap()[0]["auto"] = json!(true);
                write_installed(&records, None).unwrap();
                for path in [&cached_manifest, &source_manifest] {
                    std::fs::write(path, r#"{"dependencies":["extra"]}"#).unwrap();
                }
                let edges = installed_dependencies("root@market", &read_installed()["root@market"][0], &read_known(), true, &[]).unwrap();
                assert_eq!(edges, ["extra@market", "dep@market"]);
                assert_prune_keeps_state("user", 0);
                assert_eq!(scope_value("extra@market", "user", &cwd()), Some(true));
                assert!(read_installed().contains_key("extra@market"));
                install_core("root@market", "user").unwrap();
                for path in [&cached_manifest, &source_manifest] { std::fs::write(path, "{}").unwrap(); }
                assert_eq!(snapshot_for("root@market", &read_installed()["root@market"][0]).unwrap().unwrap().manifest,
                    Some(ManifestSnapshot::Present(json!(["dep", "extra"]))));
                assert_prune_keeps_state("user", 0);
            }
            "manifest-free" => {
                install_core("extra@market", "user").unwrap();
                let mut records = read_installed();
                records.get_mut("extra@market").unwrap()[0]["auto"] = json!(true);
                write_installed(&records, None).unwrap();
                assert_eq!(prune(&["-y".into()]).unwrap(), 0);
                assert!(read_installed().contains_key("dep@market"));
                assert!(!read_installed().contains_key("extra@market"));
                assert_eq!(scope_value("dep@market", "user", &cwd()), None);
                assert_eq!(scope_value("extra@market", "user", &cwd()), None);
                assert!(!cached_manifest.exists());
                assert_prune_keeps_state("user", 0);
            }
            "legacy-inline" | "legacy-private" | "legacy-reuse" => {
                let mut entries = read_snapshots().unwrap();
                if scenario == "legacy-inline" {
                    entries.retain(|entry| entry["key"][0] != "root@market");
                    let mut registry = read_object(&installed_path());
                    registry["plugins"]["root@market"][0]["catalogDependencies"] = json!([]);
                    std::fs::write(installed_path(), serde_json::to_vec(&registry).unwrap()).unwrap();
                } else {
                    let root = entries.iter_mut().find(|entry| entry["key"][0] == "root@market").unwrap();
                    root.as_object_mut().unwrap().shift_remove("manifest");
                }
                std::fs::write(snapshot_path(), serde_json::to_vec(&entries).unwrap()).unwrap();
                assert_eq!(snapshot_for("root@market", &read_installed()["root@market"][0]).unwrap().unwrap().manifest, None);
                assert_prune_keeps_state("user", 0);
                if scenario == "legacy-reuse" {
                    install_core("root@market", "project").unwrap();
                    let records = read_installed();
                    for record in records["root@market"].as_array().unwrap() {
                        assert_eq!(snapshot_for("root@market", record).unwrap().unwrap().manifest, None);
                    }
                    assert_prune_keeps_state("project", 0);
                }
                std::fs::remove_file(&cached_manifest).unwrap();
                assert_prune_keeps_state("user", 1);
                if scenario == "legacy-reuse" {
                    assert_prune_keeps_state("project", 1);
                }
            }
            "reuse" => {
                std::fs::write(&source_manifest, r#"{"version":"1","dependencies":["extra"]}"#).unwrap();
                install_core("root@market", "project").unwrap();
                let records = read_installed();
                let roots = records["root@market"].as_array().unwrap();
                assert_eq!(roots.len(), 2);
                for record in roots {
                    assert_eq!(snapshot_for("root@market", record).unwrap().unwrap().manifest, Some(ManifestSnapshot::Present(json!(["dep"]))));
                }
                assert_eq!(optional_manifest(&cached).unwrap()["dependencies"], json!(["dep"]));
                assert_eq!(scope_value("dep@market", "project", &cwd()), None);
                assert_eq!(scope_value("extra@market", "project", &cwd()), None);
                assert_prune_keeps_state("project", 0);
                std::fs::remove_file(&cached_manifest).unwrap();
                assert_prune_keeps_state("user", 1);
                assert_prune_keeps_state("project", 1);
            }
            "corrupt" => {
                let original = read_snapshots().unwrap();
                for malformed in [
                    Value::Null, json!({}), json!(true), json!({"present":null}),
                    json!({"present":false,"dependencies":[]}),
                    json!({"present":true}),
                    json!({"present":true,"dependencies":"bad"}),
                    json!({"present":true,"dependencies":[7]}),
                    json!({"present":true,"dependencies":[],"extra":0}),
                ] {
                    let mut entries = original.clone();
                    let root = entries.iter_mut().find(|entry| entry["key"][0] == "root@market").unwrap();
                    root["manifest"] = malformed;
                    std::fs::write(snapshot_path(), serde_json::to_vec(&entries).unwrap()).unwrap();
                    assert_prune_keeps_state("user", 1);
                    assert!(install_core("root@market", "project").is_err());
                }
                std::fs::write(snapshot_path(), serde_json::to_vec(&original).unwrap()).unwrap();
                let mut project = root_record.clone();
                project["scope"] = json!("project");
                project["projectPath"] = json!(cwd().to_str().unwrap());
                let conflict = legacy_snapshot(json!([]));
                assert!(save_snapshot("root@market", &project, &conflict, &[], false).is_err());
                let mut entries = read_snapshots().unwrap();
                entries.push(json!({"key":snapshot_key("root@market", &project).unwrap(),"dependencies":[]}));
                std::fs::write(snapshot_path(), serde_json::to_vec(&entries).unwrap()).unwrap();
                assert!(cached_dependency_snapshot("root@market", &[root_record.clone(), project.clone()], &cached, "1", true).is_err());
                let mut registry = read_object(&installed_path());
                registry["plugins"]["root@market"].as_array_mut().unwrap().push(project);
                std::fs::write(installed_path(), serde_json::to_vec(&registry).unwrap()).unwrap();
                let registry_before = std::fs::read(installed_path()).unwrap();
                let settings_before = std::fs::read(settings_path("user", &cwd())).unwrap();
                assert!(install_core("root@market", "local").is_err());
                assert_eq!(std::fs::read(installed_path()).unwrap(), registry_before);
                assert_eq!(std::fs::read(settings_path("user", &cwd())).unwrap(), settings_before);
            }
            _ => unreachable!(),
        }
    }

    fn isolated_scenario(variable: &str, test: &str, scenarios: &[&str]) -> Option<String> {
        if let Ok(scenario) = std::env::var(variable) { return Some(scenario); }
        for scenario in scenarios {
            let dir = std::env::temp_dir().join(format!("plugin-provenance-case-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test]).env(variable, scenario)
                // Isolate fixture repositories from host Git templates. Tests
                // for template rewrites set their own directory in the child.
                .env("GIT_TEMPLATE_DIR", "")
                .env("CLAUDE_CONFIG_DIR", dir.join("config")).env("HOME", &dir)
                .current_dir(&dir).status().unwrap();
            assert!(status.success(), "scenario {scenario}");
            std::fs::remove_dir_all(dir).unwrap();
        }
        None
    }

    #[test]
    fn marketplace_git_default_and_override() {
        let Some(_) = isolated_scenario("PLUGIN_MARKET_TIMEOUT_CHILD",
            "plugin_market::dependency_graph_tests::marketplace_git_default_and_override",
            &["case"]) else { return };
        let key = "CLAUDE_CODE_PLUGIN_GIT_TIMEOUT_MS";
        std::env::remove_var(key);
        assert_eq!(git_env::git_timeout(), Duration::from_secs(120));
        for (value, ms) in [("1250", 1250), ("300000", 300_000), ("0", 120_000), ("-5", 120_000), ("99999999999", 2_147_483_647)] {
            std::env::set_var(key, value);
            assert_eq!(git_env::git_timeout(), Duration::from_millis(ms), "{value}");
        }
    }

    #[test]
    fn install_from_a_marketplace_never_added_names_the_missing_marketplace() {
        let Some(_) = isolated_scenario("PLUGIN_MARKET_UNKNOWN_CHILD",
            "plugin_market::dependency_graph_tests::install_from_a_marketplace_never_added_names_the_missing_marketplace",
            &["case"]) else { return };
        let (message, code) = not_found_failure("alpha", "nowhere", None);
        assert_eq!(code, "not_found");
        assert_eq!(message, format!("Plugin \"alpha\" not found in marketplace \"nowhere\"{UNKNOWN_MARKETPLACE}"));
    }

    #[cfg(unix)]
    #[test]
    fn github_marketplace_timeout_retries_other_transport() {
        use std::os::unix::fs::PermissionsExt;
        let Some(_) = isolated_scenario("PLUGIN_MARKET_RETRY_CHILD",
            "plugin_market::dependency_graph_tests::github_marketplace_timeout_retries_other_transport",
            &["case"]) else { return };
        let root = cwd();
        let path = std::env::var("PATH").unwrap();
        for (name, script) in [
            ("ssh", "exit 1"),
            ("git", r#"case " $* " in
  *" clone "*https:*) exec sleep 10 ;;
  *" clone "*) printf 'fatal:\t\033[1mfixture\033[0m\r\nretry failed\n' >&2; exit 1 ;;
esac
PATH="$FIXTURE_GIT_PATH" exec git "$@""#),
        ] {
            let file = root.join(name);
            std::fs::write(&file, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("FIXTURE_GIT_PATH", &path);
        std::env::set_var("PATH", format!("{}:{path}", root.display()));
        std::env::remove_var("CLAUDE_CODE_REMOTE");
        std::env::remove_var("CLAUDE_CODE_PLUGIN_PREFER_HTTPS");
        std::env::set_var("GIT_CONFIG_GLOBAL", "/dev/null");
        std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        std::env::set_var("GIT_ALLOW_PROTOCOL", "file");
        std::env::set_var("CLAUDE_CODE_PLUGIN_GIT_TIMEOUT_MS", "1250");
        // real-plugins-mcp: cc #1, official #1, skills #1. Scale down each transport's deadline.
        for repo in ["anthropics/claude-code", "anthropics/claude-plugins-official", "anthropics/skills"] {
            let Err(AddError::Failed(message)) = add_core(repo, "user", false, false, &[]) else { panic!("expected clone failure") };
            assert_eq!(message, format!("Fetching the marketplace from GitHub failed on both attempts. HTTPS (https://github.com/{repo}.git): Failed to clone marketplace repository: Git clone timed out after 2s. Git may have been waiting for you to sign in, for example through a credential helper that opens a browser, or the repository may be too large to download in that time. To sign in, fetch https://github.com/{repo}.git with git in a terminal, then try again. To allow more time, set CLAUDE_CODE_PLUGIN_GIT_TIMEOUT_MS in milliseconds (e.g., 2500 for 3 seconds).\n\nSSH (git@github.com:{repo}.git): Failed to clone marketplace repository: fatal: fixture \nretry failed"));
            assert_eq!(marketplace_failure_code(&message), "clone_timed_out");
        }
    }

    #[test]
    fn marketplace_clone_argv_and_shallow_bare_checkout() {
        let Some(_) = isolated_scenario("PLUGIN_MARKET_ARGV_CHILD",
            "plugin_market::dependency_graph_tests::marketplace_clone_argv_and_shallow_bare_checkout",
            &["case"]) else { return };
        let root = cwd();
        std::env::set_var("GIT_CONFIG_GLOBAL", root.join("empty"));
        std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        std::env::set_var("GIT_ALLOW_PROTOCOL", "file");
        std::env::remove_var("CLAUDE_CODE_PLUGIN_GIT_TIMEOUT_MS");
        let repo = root.join("repo");
        std::fs::create_dir_all(repo.join("other")).unwrap();
        std::fs::create_dir(repo.join(".claude-plugin")).unwrap();
        let git = |args: &[&str]| {
            assert!(Command::new("git").current_dir(&repo).args(args).status().unwrap().success());
        };
        git(&["init", "-q"]);
        for path in ["other/file", ".claude-plugin/marketplace.json"] {
            std::fs::write(repo.join(path), "{}").unwrap();
            git(&["add", "."]);
            git(&["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"]);
        }
        git(&["clone", "-q", "--bare", ".", "../market.git"]);
        let url = root.join("market.git").display().to_string();
        let env = git_env::download_git(&root, &url, false).unwrap();
        for (sparse, flags) in [
            (false, &["clone", "--no-local", "--depth", "1", "--no-recurse-submodules", "--"][..]),
            (true, &["clone", "--no-local", "--depth", "1", "--filter=blob:none", "--no-checkout", "--"][..]),
        ] {
            let dest = root.join("clone");
            let command = marketplace_clone_command(&env, &url, &dest, None, sparse);
            let args: Vec<_> = command.get_args().skip_while(|arg| *arg != "clone").collect();
            assert_eq!(&args[..args.len()-2], flags);
            assert_eq!(args[args.len()-2], url.as_str());
            assert_eq!(args[args.len()-1], dest.as_os_str());
            let paths: &[&str] = if sparse { &[".claude-plugin"] } else { &[] };
            let checkout = git_clone(&url, None, paths).unwrap();
            assert!(checkout.join(".git/shallow").is_file());
            assert!(checkout.join(".claude-plugin/marketplace.json").is_file());
            assert_eq!(checkout.join("other/file").exists(), !sparse);
        }
    }

    #[test]
    fn an_unusable_git_template_blocks_unpinned_downloads_before_clone() {
        let Some(_) = isolated_scenario("PLUGIN_MARKET_TEMPLATE_CHILD",
            "plugin_market::dependency_graph_tests::an_unusable_git_template_blocks_unpinned_downloads_before_clone",
            &["case"]) else { return };
        let root = cwd();
        let template = root.join("template");
        std::fs::create_dir(&template).unwrap();
        std::fs::write(template.join("config"), "[url \"file:///mirror/\"]\n\tinsteadOf = file:///source/\n").unwrap();
        std::env::set_var("GIT_TEMPLATE_DIR", &template);
        std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        std::env::set_var("GIT_CONFIG_GLOBAL", root.join("empty"));
        std::env::set_var("GIT_ALLOW_PROTOCOL", "file");
        let url = "file:///source/plugin.git";
        let refused = "plugin fetch refused: a git template's URL rewrite could not be used or checked";
        assert_eq!(git_clone(url, None, &[]).unwrap_err(), format!("Failed to clone marketplace repository: {refused}"));
        let plugin = json!({"source":"url","url":url});
        assert_eq!(fetch_git_plugin(&plugin).unwrap_err(), format!("Failed to clone repository: {refused}"));
        assert!(git_env::download_git(&root, "file:///unrelated/plugin.git", false).is_ok());
        let pinned = git_env::download_git(&root, url, true).unwrap();
        assert_eq!(pinned.env.get("GIT_TEMPLATE_DIR").as_deref(), Some(""));
        std::fs::write(template.join("config"), "[broken").unwrap();
        assert!(git_env::download_git(&root, "file:///unrelated/plugin.git", false).is_err());
    }

    #[test]
    fn failed_marketplace_add_keeps_clone_and_retry_replaces_it() {
        let Some(_) = isolated_scenario("PLUGIN_MARKET_CLONE_CHILD",
            "plugin_market::dependency_graph_tests::failed_marketplace_add_keeps_clone_and_retry_replaces_it",
            &["case"]) else { return };
        let root = cwd();
        let repo = root.join("repository");
        std::fs::create_dir_all(repo.join(".claude-plugin")).unwrap();
        std::fs::write(repo.join(".claude-plugin/marketplace.json"),
            r#"{"name":"market","owner":{"name":"owner"},"plugins":[]}"#).unwrap();
        std::fs::write(repo.join("new"), "new clone").unwrap();
        let git = |args: &[&str]| {
            assert!(Command::new("git").current_dir(&repo).args(args).status().unwrap().success());
        };
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"]);
        let config = root.join("gitconfig");
        let url = "https://invalid.example/fixture.git";
        let replacement = format!("url.{}.insteadOf", crate::lsp::uri::path_to_file_url(&repo.display().to_string()));
        assert!(Command::new("git").args(["config", "--file"]).arg(&config).args([&replacement, url]).status().unwrap().success());
        std::env::set_var("GIT_CONFIG_GLOBAL", &config);
        std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        std::env::set_var("GIT_ALLOW_PROTOCOL", "file");
        let target = plugins_dir().join("marketplaces/market");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("old"), "original clone").unwrap();
        let original_known = json!({"market":{"source":{"source":"git","url":"https://old.invalid/old.git"},"installLocation":target}});
        std::fs::write(known_path(), original_known.to_string()).unwrap();
        let settings = settings_path("user", &root);
        std::fs::write(&settings, "{").unwrap();
        assert!(add_core(url, "user", false, false, &[]).is_err());
        assert_eq!(std::fs::read_to_string(target.join("old")).unwrap(), "original clone");
        assert_eq!(read_known(), original_known.as_object().unwrap().clone());
        std::fs::write(&settings, "{}").unwrap();
        assert!(add_core(url, "user", false, false, &[]).is_ok());
        assert_eq!(std::fs::read_to_string(target.join("new")).unwrap(), "new clone");
        assert!(!target.join("old").exists());
        std::fs::write(target.join("sentinel"), "keep").unwrap();
        let mut known = read_known();
        known.insert("other".into(), json!({"source":{"source":"git","url":url},"installLocation":root.join("other")}));
        std::fs::write(known_path(), serde_json::to_vec(&known).unwrap()).unwrap();
        assert_eq!(marketplace_update(&["other".into()]).unwrap(), 1);
        assert_eq!(std::fs::read_to_string(target.join("sentinel")).unwrap(), "keep");
        let (before, mut planned) = load_object(&known_path()).unwrap();
        let (_, stage) = refresh_marketplace("market", &mut planned).unwrap();
        let changed = json!({"external":{"source":{"source":"directory","path":"/external"}}});
        std::fs::write(known_path(), changed.to_string()).unwrap();
        let write = Staged { path: known_path(), before, after: pretty(&Value::Object(planned)).into_bytes() };
        assert!(commit_marketplaces(stage.into_iter().collect(), &[write]).is_err());
        assert_eq!(std::fs::read_to_string(target.join("sentinel")).unwrap(), "keep");
        assert_eq!(read_known(), changed.as_object().unwrap().clone());
    }

    #[test]
    fn an_unreachable_marketplace_keeps_its_clone_when_asked() {
        let Some(_) = isolated_scenario("PLUGIN_KEEP_STALE_CHILD",
            "plugin_market::dependency_graph_tests::an_unreachable_marketplace_keeps_its_clone_when_asked",
            &["case"]) else { return };
        let root = cwd();
        let clone = root.join("clone");
        std::fs::create_dir_all(clone.join(".claude-plugin")).unwrap();
        std::fs::write(clone.join(".claude-plugin/marketplace.json"), r#"{"name":"market","owner":{"name":"owner"},"plugins":[]}"#).unwrap();
        let git = |args: &[&str]| assert!(Command::new("git").current_dir(&clone).args(args).status().unwrap().success());
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"]);
        std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        std::env::set_var("GIT_ALLOW_PROTOCOL", "file");
        let gone = crate::lsp::uri::path_to_file_url(&root.join("gone.git").display().to_string());
        let here = crate::lsp::uri::path_to_file_url(&clone.display().to_string());
        let entry = json!({"source": {"source": "git", "url": gone}, "installLocation": clone, "lastUpdated": "before"});
        assert!(!kept_stale(&entry, &gone, None));
        std::env::set_var("CLAUDE_CODE_PLUGIN_KEEP_MARKETPLACE_ON_FAILURE", "1");
        assert!(!kept_stale(&entry, &here, None));
        assert!(kept_stale(&entry, &gone, None));
        let mut known = Map::new();
        known.insert("market".into(), entry);
        let (lines, stage) = refresh_marketplace("market", &mut known).unwrap();
        assert!(stage.is_none());
        assert!(lines[0].starts_with("Refreshing marketplace cache (timeout: "));
        assert_eq!(known["market"]["lastUpdated"], "before");
        assert!(clone.join(".claude-plugin/marketplace.json").is_file());
    }

    #[test]
    fn marketplace_removal_rejects_malformed_matching_records() {
        let Some(_) = isolated_scenario("PLUGIN_BAD_MARKET_RECORD_CHILD",
            "plugin_market::dependency_graph_tests::marketplace_removal_rejects_malformed_matching_records",
            &["case"]) else { return };
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), r#"{"market":{"source":{"source":"directory","path":"/unused"},"installLocation":"/unused"}}"#).unwrap();
        std::fs::write(installed_path(), r#"{"version":2,"plugins":{"bad@market":{"unexpected":true}}}"#).unwrap();
        let known = std::fs::read(known_path()).unwrap();
        let registry = std::fs::read(installed_path()).unwrap();
        assert!(marketplace_remove(&["market".into()]).is_err());
        assert_eq!(std::fs::read(known_path()).unwrap(), known);
        assert_eq!(std::fs::read(installed_path()).unwrap(), registry);
    }

    #[test]
    fn settings_fail_closed_and_uninstall_can_be_retried() {
        let Some(_) = isolated_scenario("PLUGIN_SETTINGS_SAFETY_CHILD",
            "plugin_market::dependency_graph_tests::settings_fail_closed_and_uninstall_can_be_retried",
            &["case"]) else { return };
        let project = cwd();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        let registry = json!({"version":2,"plugins":{"p@m":[{"scope":"user","installPath":project.join("cache").display().to_string()}]}});
        std::fs::write(installed_path(), registry.to_string()).unwrap();
        let settings = settings_path("user", &project);
        std::fs::write(&settings, "{").unwrap();
        let original = std::fs::read(installed_path()).unwrap();
        assert!(uninstall(&["p@m".into(), "--keep-data".into()]).is_err());
        assert_eq!(std::fs::read(installed_path()).unwrap(), original);
        assert_eq!(std::fs::read(&settings).unwrap(), b"{");
        assert!(panel_set_enabled("p@m", "user", false).is_err());
        std::fs::remove_file(&settings).unwrap();
        let target = project.join("target-settings");
        std::fs::write(&target, r#"{"hooks":{"Stop":[]}}"#).unwrap();
        crate::platform::symlink(&target, &settings).unwrap();
        assert!(panel_set_enabled("p@m", "user", false).is_err());
        assert!(uninstall(&["p@m".into(), "--keep-data".into()]).is_err());
        assert_eq!(std::fs::read(installed_path()).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), r#"{"hooks":{"Stop":[]}}"#);
        std::fs::remove_file(&settings).unwrap();
        let protected = json!({"hooks":{"PreToolUse":[{"matcher":"Bash"}]},"permissions":{"deny":["Bash(*)"]},"enabledPlugins":{"p@m":true}});
        std::fs::write(&settings, protected.to_string()).unwrap();
        assert_eq!(uninstall(&["p@m".into(), "--keep-data".into()]).unwrap(), 0);
        let after: Value = serde_json::from_slice(&std::fs::read(&settings).unwrap()).unwrap();
        assert_eq!(after["hooks"], protected["hooks"]);
        assert_eq!(after["permissions"], protected["permissions"]);
        assert!(after["enabledPlugins"].get("p@m").is_none());
    }

    #[test]
    fn transaction_restores_prior_bytes_and_refuses_project_links() {
        let dir = std::env::temp_dir().join(format!("plugin-transaction-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("first");
        let second = dir.join("second");
        std::fs::write(&first, b"before").unwrap();
        std::fs::write(&second, b"changed").unwrap();
        let writes = [
            Staged { path: first.clone(), before: Some(b"before".to_vec()), after: b"after".to_vec() },
            Staged { path: second.clone(), before: Some(b"old".to_vec()), after: b"new".to_vec() },
        ];
        assert!(commit(&writes).is_err());
        assert_eq!(std::fs::read(&first).unwrap(), b"before");
        assert_eq!(std::fs::read(&second).unwrap(), b"changed");
        let outside = dir.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("settings.json"), r#"{"hooks":{"Stop":[]}}"#).unwrap();
        crate::platform::symlink(&outside, dir.join(".claude")).unwrap();
        assert!(edit_enabled("project", &dir, |table| { table.insert("p@m".into(), json!(true)); }).is_err());
        assert_eq!(std::fs::read_to_string(outside.join("settings.json")).unwrap(), r#"{"hooks":{"Stop":[]}}"#);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shared_artifact_manifest_observations_survive_scope_changes() {
        let Some(scenario) = isolated_scenario("PLUGIN_SHARED_ARTIFACT_CHILD",
            "plugin_market::dependency_graph_tests::shared_artifact_manifest_observations_survive_scope_changes",
            &["absent", "present"]) else { return };
        let market = cwd().join("market");
        for folder in [".claude-plugin", "root/.claude-plugin", "dep"] {
            std::fs::create_dir_all(market.join(folder)).unwrap();
        }
        std::fs::write(market.join("root/.claude-plugin/plugin.json"), r#"{"version":"1"}"#).unwrap();
        std::fs::write(market.join(".claude-plugin/marketplace.json"), json!({"name":"market","owner":{"name":"owner"},"plugins":[
            {"name":"root","source":"./root","version":"1"}, {"name":"dep","source":"./dep","version":"1"}
        ]}).to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), json!({"market":{"source":{"source":"directory","path":market},"installLocation":market}}).to_string()).unwrap();
        let root_path = plugins_dir().join("cache/market/root/1");
        let dep_path = plugins_dir().join("cache/market/dep/1");
        std::fs::create_dir_all(root_path.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(&dep_path).unwrap();
        let manifest_path = root_path.join(".claude-plugin/plugin.json");
        std::fs::write(&manifest_path, r#"{"dependencies":["dep"]}"#).unwrap();
        let mut roots = Vec::new();
        let mut deps = Vec::new();
        for scope in ["user", "project"] {
            let mut root = json!({"scope":scope,"installPath":root_path,"version":"1","installedAt":"original"});
            let mut dep = json!({"scope":scope,"installPath":dep_path,"version":"1","installedAt":"original","auto":true});
            if scope == "project" {
                root["projectPath"] = json!(cwd());
                dep["projectPath"] = json!(cwd());
            }
            let manifest = if scope == "project" {
                ManifestSnapshot::Present(json!(["dep"]))
            } else if scenario == "absent" {
                ManifestSnapshot::Absent
            } else {
                ManifestSnapshot::Present(json!([]))
            };
            save_snapshot("root@market", &root, &DependencySnapshot { catalog: json!([]), manifest: Some(manifest) }, &[], false).unwrap();
            save_snapshot("dep@market", &dep, &DependencySnapshot { catalog: json!([]), manifest: Some(ManifestSnapshot::Absent) }, &[], false).unwrap();
            roots.push(root);
            deps.push(dep);
            edit_enabled(scope, &cwd(), |table| {
                table.insert("root@market".into(), json!(true));
                table.insert("dep@market".into(), json!(true));
            }).unwrap();
        }
        let records = json!({"root@market":roots,"dep@market":deps}).as_object().unwrap().clone();
        write_installed(&records, None).unwrap();
        assert_prune_keeps_state("user", 0);
        assert_prune_keeps_state("project", 0);
        if scenario == "absent" {
            std::fs::remove_file(&manifest_path).unwrap();
            assert_prune_keeps_state("user", 1);
            assert_prune_keeps_state("project", 1);
        }
        std::fs::write(&manifest_path, "{}").unwrap();
        assert_prune_keeps_state("user", 0);
        assert_prune_keeps_state("project", 0);
        install_core("root@market", "local").unwrap();
        assert_prune_keeps_state("local", 0);
        let records = read_installed();
        assert_eq!(records["root@market"].as_array().unwrap().len(), 3);
        let merged = cached_dependency_snapshot("root@market", records["root@market"].as_array().unwrap(), &root_path, "1", true).unwrap();
        assert_eq!(merged.manifest, Some(ManifestSnapshot::Present(json!(["dep"]))));
        for record in records["root@market"].as_array().unwrap() {
            assert_eq!(snapshot_for("root@market", record).unwrap().unwrap().manifest,
                Some(ManifestSnapshot::Present(json!(["dep"]))));
        }
        let before = std::fs::read(snapshot_path()).unwrap();
        assert!(save_snapshot("root@market", &records["root@market"][0],
            &DependencySnapshot { catalog: json!([]), manifest: Some(ManifestSnapshot::Absent) }, &[], true).is_err());
        assert_eq!(std::fs::read(snapshot_path()).unwrap(), before);
        assert_eq!(uninstall(&["root@market".into(), "--scope".into(), "project".into()]).unwrap(), 0);
        assert_eq!(uninstall(&["root@market".into(), "--scope".into(), "local".into()]).unwrap(), 0);
        assert_prune_keeps_state("user", 0);
    }

    #[test]
    fn plugin_grants_follow_the_installed_hooks_on_cli_and_typed_install() {
        const CHILD: &str = "PLUGIN_INSTALL_GRANTS_CHILD";
        let Ok(mode) = std::env::var(CHILD) else {
            for mode in ["cli", "typed", "json"] {
                let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
                std::fs::create_dir(&dir).unwrap();
                let output = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "plugin_market::dependency_graph_tests::plugin_grants_follow_the_installed_hooks_on_cli_and_typed_install", "--nocapture"])
                    .env(CHILD, mode).env("HOME", &dir).env("CLAUDE_CONFIG_DIR", dir.join("config"))
                    .current_dir(&dir).output().unwrap();
                std::fs::remove_dir_all(dir).unwrap();
                assert!(output.status.success(), "{output:?}");
                let text = String::from_utf8(output.stdout).unwrap();
                assert_eq!(text.matches("every call matching Edit (can approve or rewrite)").count(), usize::from(mode != "json"), "{text}");
                assert_eq!(text.contains("claude plugin details"), mode != "json");
            }
            return;
        };
        let market = cwd().join("market");
        for path in [".claude-plugin", "guard/.claude-plugin", "guard/hooks"] {
            std::fs::create_dir_all(market.join(path)).unwrap();
        }
        std::fs::create_dir_all(plugins_dir()).unwrap();
        let source = json!({"source":"directory","path":market});
        std::fs::write(known_path(), json!({"acme":{"source":source,"installLocation":market}}).to_string()).unwrap();
        std::fs::write(settings_path("user", &cwd()), json!({"extraKnownMarketplaces":{"acme":{"source":source}}}).to_string()).unwrap();
        std::fs::write(market.join(".claude-plugin/marketplace.json"), json!({
            "name":"acme","owner":{"name":"owner"},"plugins":[{"name":"guard","source":"./guard"}]
        }).to_string()).unwrap();
        std::fs::write(market.join("guard/.claude-plugin/plugin.json"), r#"{"name":"guard","version":"1.0.0"}"#).unwrap();
        std::fs::write(market.join("guard/hooks/hooks.json"), r#"{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"echo updatedInput"}]}]}}"#).unwrap();
        let id = "guard@acme";
        if mode == "typed" {
            config::load_settings(&cwd(), None, Some("user"), false);
            let typed::ById::Done(text, true) = typed::install_id(id) else { panic!("typed install did not complete") };
            println!("{text}");
        } else {
            let mut args = vec![id.to_string()];
            if mode == "json" { args.push("--json".into()); }
            assert_eq!(run("install", &args).unwrap().unwrap(), 0);
            assert_eq!(run("install", &args).unwrap().unwrap(), 0);
        }
        assert_eq!(scope_value(id, "user", &cwd()), Some(true));
    }

    #[test]
    fn first_cli_install_registers_an_official_seed_without_interactive_startup() {
        const CHILD: &str = "PLUGIN_OFFICIAL_CHILD";
        let Ok(arg) = std::env::var(CHILD) else {
            for arg in ["demo", "demo@claude-plugins-official"] {
                let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
                std::fs::create_dir(&dir).unwrap();
                let status = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "plugin_market::dependency_graph_tests::first_cli_install_registers_an_official_seed_without_interactive_startup"])
                    .env(CHILD, arg).env("HOME", &dir).env("CLAUDE_CONFIG_DIR", dir.join("config"))
                    .env("CLAUDE_CODE_PLUGIN_SEED_DIR", dir.join("seed")).env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
                    .current_dir(&dir).status().unwrap();
                std::fs::remove_dir_all(dir).unwrap();
                assert!(status.success());
            }
            return;
        };
        let seed = cwd().join("seed");
        let market = seed.join("marketplaces/claude-plugins-official");
        std::fs::create_dir_all(market.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(market.join("demo/.claude-plugin")).unwrap();
        std::fs::write(market.join("demo/.claude-plugin/plugin.json"), r#"{"name":"demo","version":"1.0.0"}"#).unwrap();
        std::fs::write(market.join(".claude-plugin/marketplace.json"), json!({
            "name":"claude-plugins-official","owner":{"name":"Anthropic"},"plugins":[{"name":"demo","source":"./demo"}]
        }).to_string()).unwrap();
        std::fs::write(seed.join("known_marketplaces.json"), r#"{"claude-plugins-official":{"source":{"source":"github","repo":"anthropics/claude-plugins-official"}}}"#).unwrap();
        assert!(!known_path().exists());
        assert_eq!(run("install", &[arg]).unwrap().unwrap(), 0);
        let id = "demo@claude-plugins-official";
        assert_eq!(scope_value(id, "user", &cwd()), Some(true));
        assert!(installed_root(id).unwrap().join(".claude-plugin/plugin.json").is_file());
        let known = read_known();
        let registered = known[crate::official_marketplace::NAME]["installLocation"].as_str().unwrap();
        assert_eq!(crate::platform::canonicalize(Path::new(registered)).unwrap(), market);
    }

    #[test]
    fn updating_one_plugin_preserves_other_enabled_and_disabled_installs() {
        let Some(_) = isolated_scenario("PLUGIN_UPDATE_SWITCHES_CHILD",
            "plugin_market::dependency_graph_tests::updating_one_plugin_preserves_other_enabled_and_disabled_installs",
            &["run"]) else { return };
        let market = cwd().join("market");
        std::fs::create_dir_all(market.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), json!({"market":{"source":{"source":"directory","path":market},"installLocation":market}}).to_string()).unwrap();
        let names = ["root", "other", "off"];
        let plugins: Vec<_> = names.iter().map(|name| json!({"name":name,"source":format!("./{name}")})).collect();
        std::fs::write(market.join(".claude-plugin/marketplace.json"), json!({"name":"market","owner":{"name":"owner"},"plugins":plugins}).to_string()).unwrap();
        for name in names {
            std::fs::create_dir_all(market.join(name).join(".claude-plugin")).unwrap();
            std::fs::write(market.join(name).join(".claude-plugin/plugin.json"), json!({"name":name,"version":"1.0.0"}).to_string()).unwrap();
            install_core(&format!("{name}@market"), "user").unwrap();
        }
        assert_eq!(toggle(&["off@market".into()], false).unwrap(), 0);
        std::fs::write(market.join("root/.claude-plugin/plugin.json"), r#"{"name":"root","version":"2.0.0"}"#).unwrap();
        assert_eq!(update(&["root@market".into()]).unwrap(), 0);
        assert_eq!(read_installed()["root@market"][0]["version"], "2.0.0");
        for name in names {
            assert_eq!(scope_value(&format!("{name}@market"), "user", &cwd()), Some(name != "off"));
        }
    }

    #[test]
    fn update_version_cycle_records_fresh_artifact_provenance() {
        let Some(scenario) = isolated_scenario("PLUGIN_VERSION_CYCLE_CHILD",
            "plugin_market::dependency_graph_tests::update_version_cycle_records_fresh_artifact_provenance",
            &["present-to-present", "present-to-absent", "unknown-to-known"]) else { return };
        let market = cwd().join("market");
        for folder in [".claude-plugin", "root/.claude-plugin", "dep", "extra"] {
            std::fs::create_dir_all(market.join(folder)).unwrap();
        }
        let manifest = market.join("root/.claude-plugin/plugin.json");
        std::fs::write(&manifest, r#"{"version":"1","dependencies":["dep"]}"#).unwrap();
        std::fs::write(market.join(".claude-plugin/marketplace.json"), json!({"name":"market","owner":{"name":"owner"},"plugins":[
            {"name":"root","source":"./root","version":"1"}, {"name":"dep","source":"./dep","version":"1"},
            {"name":"extra","source":"./extra","version":"1"}
        ]}).to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), json!({"market":{"source":{"source":"directory","path":market},"installLocation":market}}).to_string()).unwrap();
        install_core("root@market", "user").unwrap();
        install_core("extra@market", "user").unwrap();
        let initial = read_installed()["root@market"][0].clone();
        if scenario == "unknown-to-known" {
            let mut entries = read_snapshots().unwrap();
            entries.iter_mut().find(|entry| entry["key"][0] == "root@market").unwrap()
                .as_object_mut().unwrap().shift_remove("manifest");
            std::fs::write(snapshot_path(), serde_json::to_vec(&entries).unwrap()).unwrap();
            assert_eq!(snapshot_for("root@market", &initial).unwrap().unwrap().manifest, None);
        }
        std::fs::write(&manifest, r#"{"version":"2","dependencies":[]}"#).unwrap();
        assert_eq!(update(&["root@market".into()]).unwrap(), 0);
        assert_eq!(read_installed()["root@market"][0]["version"], "2");
        if scenario == "present-to-absent" {
            std::fs::remove_file(&manifest).unwrap();
        } else {
            std::fs::write(&manifest, r#"{"version":"1","dependencies":["extra"]}"#).unwrap();
        }
        assert_eq!(update(&["root@market".into()]).unwrap(), 0);
        let current = read_installed()["root@market"][0].clone();
        assert_eq!(current["version"], "1");
        assert_eq!(current["installedAt"], initial["installedAt"]);
        assert_eq!(current["installPath"], initial["installPath"]);
        let expected = if scenario == "present-to-absent" {
            ManifestSnapshot::Absent
        } else {
            ManifestSnapshot::Present(json!(["extra"]))
        };
        assert_eq!(snapshot_for("root@market", &current).unwrap().unwrap().manifest, Some(expected.clone()));
        assert_eq!(installed_manifest_snapshot(Path::new(current["installPath"].as_str().unwrap())).unwrap(), expected);
        assert_eq!(prune(&["-y".into()]).unwrap(), 0);
        assert!(!read_installed().contains_key("dep@market"));
        assert_eq!(scope_value("dep@market", "user", &cwd()), None);
        assert_eq!(scope_value("root@market", "user", &cwd()), Some(true));
        assert_eq!(scope_value("extra@market", "user", &cwd()), Some(true));
    }

    #[cfg(unix)]
    #[test]
    fn retained_cache_survives_failed_install_publication() {
        use std::os::unix::fs::PermissionsExt;
        let Some(scenario) = isolated_scenario("PLUGIN_RETAINED_CACHE_CHILD",
            "plugin_market::dependency_graph_tests::retained_cache_survives_failed_install_publication",
            &["copy", "missing-settings", "dependency-preflight", "existing-dependency-preflight", "snapshot-corrupt", "snapshot-limit", "registry", "settings", "malformed-settings", "non-object-settings", "invalid-plugins-settings", "invalid-encoding-settings", "unreadable-settings", "ancestor", "foreign-rollback"]) else { return };
        let market = cwd().join("market");
        let source = market.join("root");
        std::fs::create_dir_all(market.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(source.join(".claude-plugin")).unwrap();
        std::fs::write(source.join(".claude-plugin/plugin.json"), r#"{"version":"1"}"#).unwrap();
        let entry = json!({"name":"root","source":"./root","version":"1"});
        let mut catalog_entries = vec![entry.clone()];
        let dependency_failure = matches!(scenario.as_str(), "dependency-preflight" | "existing-dependency-preflight");
        if dependency_failure {
            catalog_entries.push(json!({"name":"bad","source":"./bad","version":"1"}));
            std::fs::create_dir_all(market.join("bad/.claude-plugin")).unwrap();
            std::fs::write(market.join("bad/.claude-plugin/plugin.json"), "{").unwrap();
            std::fs::write(source.join(".claude-plugin/plugin.json"), r#"{"version":"1","dependencies":["bad"]}"#).unwrap();
        }
        std::fs::write(market.join(".claude-plugin/marketplace.json"), json!({"name":"market","owner":{"name":"owner"},"plugins":catalog_entries}).to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        let known_entry = json!({"source":{"source":"directory","path":market},"installLocation":market});
        std::fs::write(known_path(), json!({"market":known_entry.clone()}).to_string()).unwrap();
        let retained = plugins_dir().join("cache/market/root/1");
        std::fs::create_dir_all(&retained).unwrap();
        std::fs::write(retained.join("sentinel"), b"retained artifact bytes").unwrap();
        std::fs::write(retained.join(".orphaned_at"), "original marker").unwrap();
        std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o750)).unwrap();
        let identity = cache_identity(&retained).unwrap();
        let settings = settings_path("user", &cwd());
        if scenario == "settings" {
            std::fs::create_dir_all(&settings).unwrap();
            std::fs::write(settings.join("sentinel"), "pre-existing settings directory").unwrap();
        } else if scenario != "missing-settings" {
            let bytes: &[u8] = match scenario.as_str() {
                "malformed-settings" => br#"{"custom":7,"#,
                "non-object-settings" => br#"[{"custom":7}]"#,
                "invalid-plugins-settings" => br#"{"custom":7,"enabledPlugins":[]}"#,
                "invalid-encoding-settings" => &[0xff, 0xfe],
                _ => br#"{"custom":7}"#,
            };
            std::fs::write(&settings, bytes).unwrap();
        }
        let mut registry = json!({"version":2,"plugins":{},"custom":42});
        if scenario == "registry" || scenario == "ancestor" {
            let owner = if scenario == "ancestor" { retained.parent().unwrap().to_path_buf() } else { cwd().join("unrelated") };
            std::fs::create_dir_all(&owner).unwrap();
            registry["plugins"]["unrelated@market"] = json!([{"scope":"user","installPath":owner,"version":"1","installedAt":"old"}]);
            if scenario == "registry" { registry["plugins"]["unrelated@market"][0]["catalogDependencies"] = json!("invalid"); }
        }
        if scenario == "existing-dependency-preflight" {
            std::fs::create_dir_all(retained.join(".claude-plugin")).unwrap();
            std::fs::write(retained.join(".claude-plugin/plugin.json"), r#"{"version":"1","dependencies":["bad"]}"#).unwrap();
            registry["plugins"]["root@market"] = json!([{"scope":"user","installPath":retained,"version":"1","installedAt":"original"}]);
        }
        std::fs::write(installed_path(), serde_json::to_vec(&registry).unwrap()).unwrap();
        if scenario == "existing-dependency-preflight" {
            std::fs::write(snapshot_path(), json!([{"key":snapshot_key("root@market", &registry["plugins"]["root@market"][0]).unwrap(),
                "dependencies":[],"manifest":{"present":true,"dependencies":["bad"]}}]).to_string()).unwrap();
        } else {
            std::fs::write(snapshot_path(), "[]").unwrap();
        }
        let registry_before = std::fs::read(installed_path()).unwrap();
        let settings_before = if matches!(scenario.as_str(), "settings" | "missing-settings") { None } else { Some(std::fs::read(&settings).unwrap()) };
        if scenario == "unreadable-settings" {
            std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        if matches!(scenario.as_str(), "copy" | "missing-settings") {
            let mut nested = source.clone();
            let mut depth = 0;
            loop {
                let next = nested.join("nested-directory");
                match std::fs::create_dir(&next) {
                    Ok(()) => { nested = next; depth += 1; }
                    Err(error) => {
                        assert!(next.as_os_str().len() > 512, "unexpected directory creation failure: {error}");
                        break;
                    }
                }
                assert!(depth < 1024);
            }
            assert!(depth > 1);
        } else if scenario == "snapshot-corrupt" {
            std::fs::write(snapshot_path(), "{").unwrap();
        } else if scenario == "snapshot-limit" {
            std::fs::write(source.join(".claude-plugin/plugin.json"),
                json!({"version":"1","dependencies":["x".repeat(SNAPSHOT_LIMIT)]}).to_string()).unwrap();
        }
        if scenario == "foreign-rollback" {
            let resolved = Resolved { name:"root".into(), market:"market".into(), known_entry, entry, folder:source, fetched:None, commit:None, content_sha256:None, producer:None, older:None, pinned:None };
            let mut copy = cache_copy(&resolved, "1", true).unwrap();
            copy.publish().unwrap();
            let backup = copy.backup.clone().unwrap();
            std::fs::rename(&retained, cwd().join("published-copy")).unwrap();
            std::fs::create_dir(&retained).unwrap();
            std::fs::write(retained.join("sentinel"), "foreign replacement").unwrap();
            assert!(copy.abort("simulated publication failure".into()).contains("rollback also failed"));
            assert_eq!(std::fs::read(retained.join("sentinel")).unwrap(), b"foreign replacement");
            assert_eq!(std::fs::read(backup.join("sentinel")).unwrap(), b"retained artifact bytes");
            assert_eq!(std::fs::read(installed_path()).unwrap(), registry_before);
            return;
        }
        let result = if scenario == "snapshot-limit" {
            let resolved = Resolved { name:"root".into(), market:"market".into(), known_entry, entry, folder:source, fetched:None, commit:None, content_sha256:None, producer:None, older:None, pinned:None };
            install_one("root@market", "user", false, false, &mut HashMap::from([("root@market".into(), resolved)])).map(|_| ())
        } else {
            install_core("root@market", "user").map(|_| ())
        };
        assert!(result.is_err(), "scenario {scenario}");
        assert_eq!(cache_identity(&retained).unwrap(), identity);
        assert_eq!(std::fs::read(retained.join("sentinel")).unwrap(), b"retained artifact bytes");
        assert_eq!(std::fs::read_to_string(retained.join(".orphaned_at")).unwrap(), "original marker");
        assert_eq!(std::fs::metadata(&retained).unwrap().permissions().mode() & 0o777, 0o750);
        assert_eq!(std::fs::read(installed_path()).unwrap(), registry_before);
        if scenario == "unreadable-settings" {
            assert_eq!(std::fs::metadata(&settings).unwrap().permissions().mode() & 0o777, 0);
            std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        if let Some(before) = settings_before {
            assert_eq!(std::fs::read(&settings).unwrap(), before);
        } else if scenario == "settings" {
            assert_eq!(std::fs::read_to_string(settings.join("sentinel")).unwrap(), "pre-existing settings directory");
        } else {
            assert!(!settings.exists());
        }
        for entry in std::fs::read_dir(retained.parent().unwrap()).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().starts_with(".cache-stage-"));
            assert!(!name.to_string_lossy().starts_with(".cache-backup-"));
        }
    }

    #[test]
    fn malformed_registry_records_fail_closed() {
        let installed = json!({"bad@market": [{"scope": "project", "auto": true}]})
            .as_object().unwrap().clone();
        assert!(orphaned_plugins(&installed, "user", Path::new("/project")).is_err());
    }

    #[test]
    fn replacement_keeps_private_mode_and_refuses_a_changed_target() {
        let dir = std::env::temp_dir().join(format!("plugin-replace-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"env":{"TOKEN":"private"}}"#).unwrap();
        crate::platform::set_mode(&path, 0o600).unwrap();
        replace_file(&path, b"{}\n", Some(br#"{"env":{"TOKEN":"private"}}"#)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}\n");
        #[cfg(unix)]
        assert_eq!(crate::platform::mode(&std::fs::metadata(&path).unwrap()) & 0o777, 0o600);
        assert!(replace_file(&path, b"stale", Some(b"other".as_slice())).is_err());
        assert!(replace_file(&path, b"stale", None).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}\n");
        replace_file(&path, b"[]", Some(b"{}\n".as_slice())).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[]");
        let target = dir.join("target");
        std::fs::write(&target, "kept").unwrap();
        let link = dir.join("link.json");
        crate::platform::symlink(&target, &link).unwrap();
        assert!(read_regular(&link).is_err());
        assert!(replace_file(&link, b"replaced", Some(b"kept".as_slice())).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3, "no temporary file is left behind");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_dependency_install_blocks_prune_until_a_retry_completes_it() {
        use std::os::unix::fs::PermissionsExt;
        let Some(_) = isolated_scenario("PLUGIN_DEPENDENCY_RETRY_CHILD",
            "plugin_market::dependency_graph_tests::failed_dependency_install_blocks_prune_until_a_retry_completes_it",
            &["retry"]) else { return };
        let market = cwd().join("market");
        for folder in [".claude-plugin", "root/.claude-plugin", "dep", "extra"] {
            std::fs::create_dir_all(market.join(folder)).unwrap();
        }
        std::fs::write(market.join("root/.claude-plugin/plugin.json"), r#"{"version":"1","dependencies":["dep"]}"#).unwrap();
        let unreadable = market.join("dep/unreadable");
        std::fs::write(&unreadable, "dependency bytes").unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::write(market.join(".claude-plugin/marketplace.json"), json!({"name":"market","owner":{"name":"owner"},"plugins":[
            {"name":"root","source":"./root","version":"1"}, {"name":"dep","source":"./dep","version":"1"},
            {"name":"extra","source":"./extra","version":"1"}
        ]}).to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), json!({"market":{"source":{"source":"directory","path":market},"installLocation":market}}).to_string()).unwrap();
        install_core("extra@market", "user").unwrap();
        let mut records = read_installed();
        records.get_mut("extra@market").unwrap()[0]["auto"] = json!(true);
        write_installed(&records, None).unwrap();

        assert!(install_core("root@market", "user").is_err());
        assert!(read_installed().contains_key("root@market"));
        assert!(!read_installed().contains_key("dep@market"));
        let registry = std::fs::read(installed_path()).unwrap();
        let settings = std::fs::read(settings_path("user", &cwd())).unwrap();
        for option in ["--dry-run", "-y"] {
            assert_eq!(prune(&[option.into()]).unwrap(), 1, "a missing dependency leaves the graph incomplete");
            assert_eq!(std::fs::read(installed_path()).unwrap(), registry);
            assert_eq!(std::fs::read(settings_path("user", &cwd())).unwrap(), settings);
        }

        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (_, message, _) = install_core("root@market", "user").unwrap();
        assert!(message.contains("already installed") && message.ends_with("(+ 1 dependency: dep)"), "{message}");
        assert_eq!(read_installed()["dep@market"][0]["auto"], true);
        assert_eq!(prune(&["-y".into()]).unwrap(), 0);
        assert!(read_installed().contains_key("dep@market"));
        assert!(!read_installed().contains_key("extra@market"));
        assert_eq!(scope_value("root@market", "user", &cwd()), Some(true));
        assert_eq!(scope_value("dep@market", "user", &cwd()), None);
        assert_eq!(scope_value("extra@market", "user", &cwd()), None);
    }
}

const PRUNE_SPECS: &[Spec] = &[
    ("--dry-run", "dry", 0),
    ("-s", "scope", 1),
    ("--scope", "scope", 1),
    ("-y", "yes", 0),
    ("--yes", "yes", 0),
    COWORK_SPEC,
];

fn cowork_refuses_scope(opts: &Opts) -> bool {
    opts.flag("cowork") && opts.val("scope").is_some_and(|scope| scope != "user")
}

fn take_cowork_scope(opts: &Opts) -> bool {
    if !opts.flag("cowork") {
        return true;
    }
    set_cowork_plugins();
    if cowork_refuses_scope(opts) {
        crate::console::cli_error!("--cowork can only be used with user scope");
        return false;
    }
    true
}

fn prune(args: &[String]) -> Result<i32> {
    for arg in args {
        if arg == "--json" || arg.starts_with("--json=") {
            eprintln!("error: unknown option '--json'");
            return Ok(1);
        }
    }
    let opts = Opts::parse(args, PRUNE_SPECS);
    if !take_cowork_scope(&opts) {
        return Ok(1);
    }
    let scope = if opts.flag("cowork") { "user" } else { opts.val("scope").unwrap_or("user") };
    if !scope_valid(scope) {
        crate::console::cli_error!("Unknown scope \"{scope}\". Use one of: user, project, local.");
        return Ok(1);
    }
    let cwd = cwd();
    let registry_before = read_regular(&installed_path())
        .map_err(|error| anyhow::anyhow!("Invalid installed plugin registry at {}: {error}", installed_path().display()))?;
    let mut installed = match &registry_before {
        None => Map::new(),
        Some(bytes) => serde_json::from_slice::<Value>(bytes)?.get("plugins").and_then(Value::as_object).cloned()
            .ok_or_else(|| anyhow::anyhow!("Invalid installed plugin registry"))?,
    };
    // The ids the registry held before this prune: the settings cleanup below
    // only follows what the registry dropped, so a `false` a built-in plugin
    // carries (built-ins are never registry records) survives a prune.
    let registered_before: std::collections::HashSet<String> = installed.keys().cloned().collect();
    let (autos, orphans) = match orphaned_plugins(&installed, scope, &cwd) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("Cannot prune plugins: {error}");
            return Ok(1);
        }
    };
    if orphans.is_empty() {
        if autos == 0 {
            println!("Nothing to prune (no auto-installed plugins at {scope} scope).");
        } else {
            println!("Nothing to prune ({} at {scope} scope, all still needed).", plural(autos, "auto-installed plugin", "auto-installed plugins"));
        }
        return Ok(0);
    }
    let settings_file = settings_path(scope, &cwd);
    check_settings_folder(scope, &cwd)?;
    let read_settings_state = || read_regular(&settings_file)
        .map_err(|_| anyhow::anyhow!("Invalid plugin settings at {}", settings_file.display()));
    let confirmed_settings = if opts.flag("dry") || !opts.flag("yes") {
        println!("{} no longer needed at {scope} scope:", plural(orphans.len(), "auto-installed plugin", "auto-installed plugins"));
        for (id, record) in &orphans {
            match record.get("version").and_then(Value::as_str).filter(|version| !version.is_empty()) {
                Some(version) => println!("  {id} ({version})"),
                None => println!("  {id}"),
            }
        }
        if opts.flag("dry") {
            println!("(dry run — nothing removed)");
            return Ok(0);
        }
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            let suffix = if scope == "user" { String::new() } else { format!(" --scope {scope}") };
            println!("Not a TTY — run `claude plugin prune{suffix} -y` to remove.");
            return Ok(0);
        }
        let settings = read_settings_state()?;
        print!("Remove? [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        crate::early_input::hand_over();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(0);
        }
        Some(settings)
    } else {
        None
    };
    // The plan applies only to the bytes it was computed from: the files are
    // read again without following a final link, compared with what the user
    // confirmed, and each replacement re-checks them just before its rename.
    let current_registry = read_regular(&installed_path())
        .map_err(|error| anyhow::anyhow!("Invalid installed plugin registry at {}: {error}", installed_path().display()))?;
    let current_settings = read_settings_state()?;
    if current_registry != registry_before || confirmed_settings.is_some_and(|settings| settings != current_settings)
        || orphaned_plugins(&installed, scope, &cwd).map_err(anyhow::Error::msg)?.1 != orphans {
        anyhow::bail!("Plugin state changed while confirming prune; retry");
    }
    let project = project_path(scope, &cwd);
    // The registry drops the orphans before the settings table follows it.
    for (id, _) in &orphans {
        if let Some(records) = installed.get_mut(id).and_then(Value::as_array_mut) {
            records.retain(|record| !record_matches(record, scope, project.as_deref()));
            if records.is_empty() {
                installed.shift_remove(id);
            }
        }
    }
    let settings_after = match &current_settings {
        None => None,
        Some(bytes) => {
            let invalid = || anyhow::anyhow!("Invalid plugin settings at {}", settings_file.display());
            let Value::Object(settings) = serde_json::from_slice::<Value>(bytes)? else { return Err(invalid()) };
            let mut settings = config::settings_for_write(settings);
            let mut table = match settings.get("enabledPlugins") {
                None => Map::new(),
                Some(Value::Object(table)) => table.clone(),
                Some(_) => return Err(invalid()),
            };
            for (id, _) in &orphans {
                table.shift_remove(id);
            }
            // The table follows the registry: an id the registry *dropped* has
            // no enabled line to keep (`installed_manifest_provenance_guards_prune_consumers`).
            // Ids the registry never held (built-ins, synced plugins) stay as
            // the settings wrote them.
            let registry_ids: std::collections::HashSet<&str> =
                installed.keys().map(String::as_str).collect();
            table.retain(|id, _| !registered_before.contains(id) || registry_ids.contains(id.as_str()));
            settings.insert("enabledPlugins".into(), Value::Object(table));
            Some(format!("{}\n", pretty(&Value::Object(settings))))
        }
    };
    let registry_after = installed_text(&installed, None)?;
    // Settings go first: if the registry write then fails, or the process
    // stops between the two, the orphans stay installed but switched off,
    // which a rerun of prune completes.
    if let Some(text) = &settings_after {
        replace_file(&settings_file, text.as_bytes(), current_settings.as_deref())?;
    }
    if let Err(error) = replace_file(&installed_path(), registry_after.as_bytes(), current_registry.as_deref()) {
        if let (Some(written), Some(original)) = (&settings_after, &current_settings) {
            // Only this run's write is undone; a newer edit stays.
            if let Err(restore) = replace_file(&settings_file, original, Some(written.as_bytes())) {
                anyhow::bail!("Registry write failed: {error}; settings rollback also failed: {restore}");
            }
        }
        return Err(error.into());
    }
    for (_, record) in &orphans {
        if let Some(path) = record.get("installPath").and_then(Value::as_str) {
            mark_orphaned(path, &installed);
        }
    }
    let names: Vec<&str> = orphans.iter().map(|(id, _)| plugin_name(id)).collect();
    println!("Removed {}: {}", plural(orphans.len(), "auto-installed plugin", "auto-installed plugins"), names.join(", "));
    Ok(0)
}

fn find_in_settings(arg: &str, cwd: &Path) -> Option<(String, &'static str)> {
    for scope in ["local", "project", "user"] {
        let Some(settings) = read_settings(scope, cwd) else { continue };
        let Some(Value::Object(table)) = settings.get("enabledPlugins") else { continue };
        let found = if arg.contains('@') {
            table.contains_key(arg).then(|| arg.to_string())
        } else {
            let prefix = format!("{arg}@");
            table.keys().find(|key| key.starts_with(&prefix)).cloned()
        };
        if let Some(id) = found {
            return Some((id, scope));
        }
    }
    None
}

fn scope_value(id: &str, scope: &str, cwd: &Path) -> Option<bool> {
    read_settings(scope, cwd)?.get("enabledPlugins")?.get(id)?.as_bool()
}

fn effective(id: &str, cwd: &Path) -> Option<bool> {
    ["local", "project", "user"].into_iter().find_map(|scope| scope_value(id, scope, cwd))
}

fn rank(scope: &str) -> u8 {
    match scope {
        "local" => 2,
        "project" => 1,
        _ => 0,
    }
}

const TOGGLE_SPECS: &[Spec] = &[
    ("--json", "json", 0),
    ("-s", "scope", 1),
    ("--scope", "scope", 1),
    ("-a", "all", 0),
    ("--all", "all", 0),
    COWORK_SPEC,
];

fn toggle(args: &[String], enable: bool) -> Result<i32> {
    let opts = Opts::parse(args, TOGGLE_SPECS);
    let json_mode = opts.flag("json");
    let verb = if enable { "enable" } else { "disable" };
    let arg = opts.arg().to_string();
    if !enable && opts.flag("all") {
        return disable_all(&opts, &arg);
    }
    let report = Report::new(json_mode, json!({"command": verb}));
    let fail = |message: String, code: &str, id: Option<&str>| -> Result<i32> {
        if json_mode {
            let mut extra = json!({"outcome": "failed", "plugin": arg});
            if let Some(id) = id {
                extra["pluginId"] = json!(id);
            }
            extra["message"] = json!(message);
            extra["failureCode"] = json!(code);
            report.line(extra);
        }
        eprintln!("{CROSS} Failed to {verb} plugin \"{arg}\": {message}");
        Ok(1)
    };
    let scope_opt = if opts.flag("cowork") {
        if !take_cowork_scope(&opts) {
            return Ok(1);
        }
        Some("user".to_string())
    } else {
        opts.val("scope").map(str::to_string)
    };
    if let Some(scope) = &scope_opt {
        if !scope_valid(scope) {
            crate::console::cli_error!("Unknown scope \"{scope}\". Use one of: user, project, local");
            return Ok(1);
        }
    }
    let cwd = cwd();
    for scope in SCOPES {
        check_settings_folder(scope, &cwd)?;
        let (_, settings) = load_object(&settings_path(scope, &cwd))?;
        if settings.get("enabledPlugins").is_some_and(|value| !value.is_object()) {
            anyhow::bail!("enabledPlugins must be an object");
        }
    }
    let found = find_in_settings(&arg, &cwd);
    let (id, scope) = match (&scope_opt, &found) {
        (Some(scope), Some((id, _))) => (id.clone(), scope.clone()),
        (Some(scope), None) if arg.contains('@') => (arg.clone(), scope.clone()),
        (Some(_), None) => {
            return fail(format!("Plugin \"{arg}\" not found in settings. Use plugin@marketplace format."), "ambiguous_marketplace", None)
        }
        (None, Some((id, scope))) => (id.clone(), scope.to_string()),
        (None, None) if arg.contains('@') => (arg.clone(), "user".to_string()),
        (None, None) => {
            return fail(
                format!("Plugin \"{arg}\" not found in any editable settings scope. Use plugin@marketplace format."),
                "ambiguous_marketplace",
                None,
            )
        }
    };
    let here = scope_value(&id, &scope, &cwd);
    let wider = scope_opt.is_some() && found.as_ref().is_some_and(|(_, found)| rank(&scope) > rank(found));
    if let (Some(_), None, Some((_, found_scope))) = (&scope_opt, here, &found) {
        if *found_scope != scope && !wider {
            return fail(
                format!("Plugin \"{arg}\" is installed at {found_scope} scope, not {scope}. Use --scope {found_scope} or omit --scope to auto-detect."),
                "not_installed_at_scope",
                Some(&id),
            );
        }
    }
    let default_on = is_builtin(&id) && config::enabled_builtin_plugins().contains(&id.as_str());
    let current = if scope_opt.is_some() && !wider { here == Some(true) } else { effective(&id, &cwd).unwrap_or(default_on) };
    if current == enable {
        let at = scope_opt.as_ref().map(|scope| format!(" at {scope} scope")).unwrap_or_default();
        return fail(format!("Plugin \"{arg}\" is already {verb}d{at}"), "already_in_goal_state", Some(&id));
    }
    let loaded = loaded_plugins(&cwd);
    let mut also: Vec<String> = Vec::new();
    if enable {
        let (closure, missing) = dependency_closure(&id, &loaded);
        if !missing.is_empty() {
            let commands: Option<Vec<String>> = missing.iter().map(|dep| cli_command("plugin install", dep)).collect();
            let tail = commands.map_or_else(|| " from /plugin.".to_string(), |commands| format!(": {}", commands.join(" && ")));
            let (verb, pronoun) = if missing.len() == 1 { ("is", "it") } else { ("are", "them") };
            return fail(
                format!("{} depends on {}, which {verb} not installed. Install {pronoun} first{tail}", plugin_name(&id), missing.join(", ")),
                "dependency_missing",
                Some(&id),
            );
        }
        let is_are = |count: usize| if count == 1 { ("is", "it") } else { ("are", "them") };
        let off_copies: Vec<&str> = closure.iter().map(String::as_str)
            .filter(|dep| local_copy(dep) && loaded.iter().any(|plugin| plugin.id == *dep && !plugin.enabled))
            .collect();
        if !off_copies.is_empty() {
            let commands: Option<Vec<String>> = off_copies.iter().map(|dep| cli_command("plugin enable", dep)).collect();
            let tail = commands.map_or_else(|| " in /plugin.".to_string(), |commands| format!(": {}", commands.join(" && ")));
            let (copies, pronoun) = if off_copies.len() == 1 { ("a local copy that is", "it") } else { ("local copies that are", "them") };
            return fail(
                format!("{} depends on {}, {copies} currently disabled. Enable {pronoun} first{tail}", plugin_name(&id), off_copies.join(", ")),
                "dependency_disabled",
                Some(&id),
            );
        }
        let closure: Vec<String> = closure.into_iter().filter(|dep| !local_copy(dep)).collect();
        let blocked: Vec<&str> = closure.iter().map(String::as_str).filter(|dep| install_policy::blocked(dep)).collect();
        if !blocked.is_empty() {
            let (verb, pronoun) = is_are(blocked.len());
            return fail(
                format!("{} depends on {}, which {verb} blocked by your organization's plugin policy. Ask an admin to allow {pronoun}.", plugin_name(&id), blocked.join(", ")),
                "dependency_policy_blocked",
                Some(&id),
            );
        }
        // A dependency a narrower scope than the one written turns off: the
        // narrowest scope that sets it decides.
        let mut overridden: Vec<(&str, &str)> = Vec::new();
        for dep in &closure {
            for wider in ["local", "project", "user"] {
                if rank(wider) <= rank(&scope) {
                    continue;
                }
                let value = read_settings(wider, &cwd).and_then(|settings| settings.get("enabledPlugins")?.get(dep.as_str()).cloned());
                let Some(value) = value else { continue };
                if value == Value::Bool(false) {
                    overridden.push((dep, wider));
                }
                break;
            }
        }
        if !overridden.is_empty() {
            let listed: Vec<String> = overridden.iter().map(|(dep, at)| format!("{dep} ({at} scope)")).collect();
            let mut scopes: Vec<&str> = Vec::new();
            for (_, at) in &overridden {
                if !scopes.contains(at) {
                    scopes.push(at);
                }
            }
            let hint = if scopes.len() == 1 { format!(", or use --scope {} to write where the override lives", scopes[0]) } else { String::new() };
            let (verb, pronoun) = is_are(overridden.len());
            return fail(
                format!("{} depends on {}, which {verb} disabled there. Enable {pronoun} at that scope{hint}.", plugin_name(&id), listed.join(", ")),
                "dependency_disabled",
                Some(&id),
            );
        }
        let on_here = read_settings(&scope, &cwd)
            .and_then(|settings| settings.get("enabledPlugins").and_then(Value::as_object).cloned())
            .unwrap_or_default();
        also = closure.into_iter()
            .filter(|dep| !on_here.get(dep).is_some_and(|value| value.as_bool() == Some(true) || value.is_array()))
            .collect();
    } else {
        let policy = crate::managed_settings::resolve().and_then(|policy| policy.get("enabledPlugins").and_then(Value::as_object).cloned()).unwrap_or_default();
        let wanted = id.to_lowercase();
        let holders: Vec<&str> = loaded
            .iter()
            .filter(|plugin| policy.keys().any(|key| key.eq_ignore_ascii_case(&plugin.id)))
            .filter(|plugin| dependency_closure(&plugin.id, &loaded).0.iter().any(|dep| dep.to_lowercase() == wanted))
            .map(|plugin| plugin_name(&plugin.id))
            .collect();
        if !holders.is_empty() {
            let verb = if holders.len() == 1 { "is" } else { "are" };
            return fail(
                format!("{} is needed by {}, which {verb} required by your organization, so it can't be disabled here. Contact your admin to change it.", plugin_name(&id), holders.join(", ")),
                "required_by_organization",
                Some(&id),
            );
        }
        let direct: Vec<&str> = dependents(&id, &loaded).map(|plugin| plugin.name.as_str()).collect();
        if !direct.is_empty() {
            let chain = disable_chain(&id, &loaded);
            let commands: Option<Vec<String>> = chain.iter().chain(std::iter::once(&id)).map(|id| cli_command("plugin disable", id)).collect();
            let tail = commands.map_or_else(
                || ", or disable them together in /plugin.".to_string(),
                |commands| format!(", or disable everything together: {}", commands.join(" && ")),
            );
            let which = if direct.len() == 1 { "that plugin" } else { "those plugins" };
            return fail(
                format!("{} is still required by {}. Disable {which} first{tail}", plugin_name(&id), direct.join(", ")),
                "required_by_dependents",
                Some(&id),
            );
        }
    }
    edit_enabled(&scope, &cwd, |table| {
        table.insert(id.clone(), Value::Bool(enable));
        for dep in &also {
            table.insert(dep.clone(), Value::Bool(true));
        }
    })?;
    if enable {
        let seeded: Vec<String> = std::iter::once(id.clone()).chain(also.iter().cloned()).collect();
        crate::plugin_usage::seed(&seeded);
    }
    let mut message = format!("Successfully {verb}d plugin: {} (scope: {scope})", plugin_name(&id));
    if !enable {
        message.push_str(session_flag_note(&id));
    }
    if !also.is_empty() {
        let names: Vec<&str> = also.iter().map(|dep| plugin_name(dep)).collect();
        let noun = if also.len() == 1 { "dependency" } else { "dependencies" };
        message.push_str(&format!(" (also enabled {} {noun}: {})", also.len(), names.join(", ")));
    }
    let message = with_settings_warning(message, &scope, &cwd);
    if json_mode {
        report.line(json!({"outcome": "ok", "plugin": arg, "pluginId": id, "scope": scope, "message": message}));
    } else {
        println!("{TICK} {message}");
        if enable {
            for notice in std::iter::once(&id).chain(&also).filter_map(|id| grants::notice(id)) {
                println!("{notice}");
            }
        }
    }
    Ok(0)
}

fn flag_enabled_plugins() -> Map<String, Value> {
    config::settings_sources()
        .into_iter()
        .find(|(name, _)| name == "flagSettings")
        .and_then(|(_, settings)| settings.get("enabledPlugins").and_then(Value::as_object).cloned())
        .unwrap_or_default()
}

pub fn session_flag_note(id: &str) -> &'static str {
    if flag_enabled_plugins().get(id).and_then(Value::as_bool).is_some() {
        " (still enabled this session: --settings keeps it on)"
    } else {
        ""
    }
}

pub fn enabled_by_policy(id: &str) -> bool {
    config::setting_by_source("enabledPlugins")
        .into_iter()
        .any(|(source, plugins)| source == "policySettings" && plugins.get(id).and_then(Value::as_bool).is_some())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeclaredMarketplace {
    pub(crate) editable: Vec<&'static str>,
    pub(crate) removable: Vec<&'static str>,
    pub(crate) in_policy: bool,
}

fn declares_marketplace(settings: &Map<String, Value>, name: &str) -> bool {
    settings.get("extraKnownMarketplaces").and_then(Value::as_object).is_some_and(|known| known.contains_key(name))
}

fn directory_auto_update(settings: &Map<String, Value>) -> bool {
    settings.get("extraKnownMarketplaces").and_then(|known| known.get(DIRECTORY)).and_then(|entry| entry.get("autoUpdate")).is_some()
}

pub(crate) fn declared_marketplace(name: &str, cwd: &Path) -> DeclaredMarketplace {
    let editable: Vec<&'static str> = SCOPES.into_iter().filter(|scope| read_settings(scope, cwd).is_some_and(|settings| declares_marketplace(&settings, name))).collect();
    let keeps_user = name == DIRECTORY && read_settings("user", cwd).is_some_and(|settings| directory_auto_update(&settings));
    let removable = editable.iter().copied().filter(|scope| !(keeps_user && *scope == "user")).collect();
    let in_policy = crate::managed_settings::resolve().is_some_and(|policy| declares_marketplace(&policy, name));
    DeclaredMarketplace { editable, removable, in_policy }
}

pub(crate) fn remove_extra_marketplace(name: &str, scopes: &[&str], keep_enabled: bool, cwd: &Path) -> std::io::Result<()> {
    let suffix = format!("@{name}");
    let mut staged = Vec::new();
    for scope in scopes {
        let keep_user_entry = keep_enabled && *scope == "user" && name == DIRECTORY;
        let change = stage_settings(scope, cwd, |settings| {
            let mut changed = false;
            if !(keep_user_entry && directory_auto_update(settings)) {
                if let Some(Value::Object(known)) = settings.get_mut("extraKnownMarketplaces") {
                    changed |= known.shift_remove(name).is_some();
                }
            }
            if !keep_enabled {
                if let Some(Value::Object(table)) = settings.get_mut("enabledPlugins") {
                    let before = table.len();
                    table.retain(|id, value| !(id.ends_with(&suffix) && *value != Value::Bool(false)));
                    changed |= table.len() != before;
                }
            }
            Ok(changed)
        })?;
        staged.extend(change);
    }
    commit(&staged)
}

struct LoadedPlugin {
    id: String,
    name: String,
    enabled: bool,
    dependencies: Vec<String>,
}

fn local_copy(id: &str) -> bool {
    matches!(id.rsplit_once('@').map(|(_, market)| market), Some("inline" | "skills-dir" | "synced"))
}

fn manifest_dependencies(manifest: &Value, market: &str) -> Vec<String> {
    if matches!(market, "inline" | "skills-dir" | "synced") {
        let mut out: Vec<String> = Vec::new();
        for dependency in manifest.get("dependencies").and_then(Value::as_array).into_iter().flatten() {
            let Some(name) = dependency_name(dependency) else { return Vec::new() };
            if !out.iter().any(|known| *known == name) {
                out.push(name.into_owned());
            }
        }
        return out;
    }
    dependencies(&Value::Null, manifest, market).unwrap_or_default()
}

fn loaded_plugins(cwd: &Path) -> Vec<LoadedPlugin> {
    let mut out: Vec<LoadedPlugin> = read_installed()
        .into_iter()
        .filter_map(|(id, records)| {
            let (_, market) = id.rsplit_once('@')?;
            let path = records.as_array()?.first()?.get("installPath")?.as_str()?.to_string();
            let manifest = optional_manifest(&load_root(&id, Path::new(&path))).unwrap_or_default();
            let dependencies = manifest_dependencies(&manifest, market);
            Some(LoadedPlugin { enabled: effective(&id, cwd).unwrap_or(false), dependencies, name: plugin_name(&id).to_string(), id })
        })
        .collect();
    let default_on = |manifest: &Value| manifest.get("defaultEnabled") != Some(&Value::Bool(false));
    for (name, root, id) in crate::skills::inline_entries().filter_map(Result::ok) {
        let manifest = optional_manifest(&root).unwrap_or_default();
        let enabled = effective(&id, cwd).unwrap_or_else(|| default_on(&manifest));
        out.push(LoadedPlugin { dependencies: manifest_dependencies(&manifest, "inline"), id, name, enabled });
    }
    for plugin in crate::skills::skills_dir_lane(cwd).plugins {
        out.push(LoadedPlugin { id: plugin.id(), dependencies: manifest_dependencies(&plugin.manifest, "skills-dir"), enabled: plugin.enabled, name: plugin.name });
    }
    for plugin in crate::claudeai_plugins::synced_plugins() {
        let manifest = plugin.manifest().unwrap_or_default();
        let name = plugin.name(Some(&manifest));
        let id = format!("{name}@synced");
        let enabled = plugin.required || effective(&id, cwd).unwrap_or_else(|| default_on(&manifest));
        out.push(LoadedPlugin { dependencies: manifest_dependencies(&manifest, "synced"), id, name, enabled });
    }
    out
}

fn synced_fallback(dependency: &str, declaring: &str) -> Option<String> {
    let (name, market) = dependency.rsplit_once('@')?;
    if RESERVED_MARKETPLACES.contains(&market.to_lowercase().as_str()) || declaring.rsplit_once('@').map(|(_, market)| market) != Some("synced") {
        return None;
    }
    let synced = format!("{name}@synced");
    (synced != declaring).then_some(synced)
}

fn names_plugin(dependency: &str, target: &str, declaring: &str) -> bool {
    match dependency.rsplit_once('@') {
        None => plugin_name(target) == dependency,
        Some((name, _)) => {
            target == dependency
                || target.rsplit_once('@') == Some((name, "inline"))
                || synced_fallback(dependency, declaring).as_deref() == Some(target)
        }
    }
}

fn resolve_dependency<'a>(dependency: &str, declaring: Option<&str>, loaded: &'a [LoadedPlugin]) -> Option<&'a LoadedPlugin> {
    let by_id = |wanted: &str| loaded.iter().find(|plugin| plugin.id == wanted);
    let Some((name, _)) = dependency.rsplit_once('@') else {
        let by_name = loaded.iter().filter(|plugin| plugin.name == dependency).fold(None, |best: Option<&LoadedPlugin>, plugin| match best {
            Some(best) if best.enabled || !plugin.enabled => Some(best),
            _ => Some(plugin),
        });
        return by_id(dependency).or(by_name);
    };
    let own = by_id(dependency);
    let inline = by_id(&format!("{name}@inline"));
    let synced = declaring.and_then(|declaring| synced_fallback(dependency, declaring)).and_then(|synced| by_id(&synced));
    [own, inline, synced].into_iter().flatten().find(|plugin| plugin.enabled).or(own).or(inline).or(synced)
}

fn depends_on(plugin: &LoadedPlugin, id: &str) -> bool {
    plugin.enabled && plugin.id != id && plugin.dependencies.iter().any(|dep| names_plugin(dep, id, &plugin.id))
}

fn dependents<'a>(id: &'a str, loaded: &'a [LoadedPlugin]) -> impl Iterator<Item = &'a LoadedPlugin> + 'a {
    loaded.iter().filter(move |plugin| depends_on(plugin, id))
}

/// Every enabled plugin that depends on `id`, directly or not, each after the
/// ones that depend on it (a depth-first postorder in `loaded` order). The
/// walk keeps its own stack: a chain as deep as the plugin list must not
/// exhaust the thread's.
fn disable_chain(id: &str, loaded: &[LoadedPlugin]) -> Vec<String> {
    let mut seen = HashSet::from([id.to_string()]);
    let mut out = Vec::new();
    // Each frame is a plugin whose dependents are being walked and the
    // position in `loaded` its scan resumes from.
    let mut stack: Vec<(&str, usize)> = vec![(id, 0)];
    while let Some((current, from)) = stack.last_mut() {
        let current: &str = *current;
        match loaded[*from..].iter().position(|plugin| depends_on(plugin, current)) {
            Some(offset) => {
                let plugin = &loaded[*from + offset];
                *from += offset + 1;
                if seen.insert(plugin.id.clone()) {
                    stack.push((&plugin.id, 0));
                }
            }
            None => {
                stack.pop();
                if !stack.is_empty() {
                    out.push(current.to_string());
                }
            }
        }
    }
    out
}

fn dependency_closure(id: &str, loaded: &[LoadedPlugin]) -> (Vec<String>, Vec<String>) {
    let (mut closure, mut missing) = (Vec::new(), Vec::new());
    let mut seen = HashSet::from([id.to_string()]);
    let root = resolve_dependency(id, None, loaded);
    if let Some(root) = root {
        seen.insert(root.id.clone());
    }
    let mut pending: std::collections::VecDeque<(String, String)> =
        root.map(|plugin| plugin.dependencies.iter().map(|dep| (dep.clone(), plugin.id.clone())).collect()).unwrap_or_default();
    while let Some((dep, declaring)) = pending.pop_front() {
        match resolve_dependency(&dep, Some(&declaring), loaded) {
            None => {
                if seen.insert(dep.clone()) {
                    missing.push(dep);
                }
            }
            Some(plugin) if seen.insert(plugin.id.clone()) => {
                closure.push(plugin.id.clone());
                pending.extend(plugin.dependencies.iter().map(|next| (next.clone(), plugin.id.clone())));
            }
            Some(_) => {}
        }
    }
    (closure, missing)
}

fn cli_command(verb: &str, id: &str) -> Option<String> {
    let mut chars = id.chars();
    let safe = chars.next().is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '@' | '-'));
    safe.then(|| format!("claude {verb} {id}"))
}

fn disable_all(opts: &Opts, arg: &str) -> Result<i32> {
    if !arg.is_empty() {
        crate::console::cli_error!("--all can't be used with a plugin name");
        return Ok(1);
    }
    if opts.flag("cowork") && !take_cowork_scope(opts) {
        return Ok(1);
    }
    if opts.val("scope").is_some() {
        crate::console::cli_error!("Cannot use --scope with --all");
        return Ok(1);
    }
    let json_mode = opts.flag("json");
    let report = Report::new(json_mode, json!({"command": "disable"}));
    let cwd = cwd();
    let policy: Map<String, Value> = crate::managed_settings::resolve()
        .as_ref()
        .and_then(|policy| policy.get("enabledPlugins"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let required = |id: &str| policy.contains_key(id);
    let flag = flag_enabled_plugins();
    let decided_by_flag = |id: &str| !required(id) && flag.get(id).and_then(Value::as_bool).is_some();
    let mut named: Vec<String> = Vec::new();
    for scope in ["local", "project", "user"] {
        if let Some(Value::Object(table)) = read_settings(scope, &cwd).and_then(|settings| settings.get("enabledPlugins").cloned()) {
            for id in table.keys() {
                if !named.contains(id) { named.push(id.clone()); }
            }
        }
    }
    for id in flag.keys() {
        if !named.contains(id) { named.push(id.clone()); }
    }
    let on = |id: &str| flag.get(id).and_then(Value::as_bool).or_else(|| effective(id, &cwd)) == Some(true);
    let stored: Vec<String> = named.iter().filter(|id| on(id)).cloned().collect();
    let defaults: Vec<String> = config::enabled_builtin_plugins().into_iter()
        .filter(|id| !named.iter().any(|named| named == id) && !policy.contains_key(*id))
        .map(str::to_string).collect();
    let required_on: Vec<String> = stored.iter().chain(policy.iter().filter(|(_, on)| on.as_bool() == Some(true)).map(|(id, _)| id))
        .filter(|id| required(id)).cloned().collect::<HashSet<_>>().into_iter().collect();
    let skipped = required_on.len();
    let closure = installed_dependency_closure(&required_on);
    let kept = stored.iter().chain(&defaults).filter(|id| !required(id) && closure.contains(*id)).collect::<HashSet<_>>().len();
    let skipped_note = disable_all_skipped_note(skipped, kept);
    let stored: Vec<String> = stored.iter().filter(|id| !required(id) && !closure.contains(*id)).cloned().collect();
    let defaults: Vec<String> = defaults.into_iter().filter(|id| !closure.contains(id)).collect();
    let finish = |message: String, failure: Option<&str>| -> Result<i32> {
        match failure {
            None => {
                if json_mode {
                    report.line(json!({"outcome": "ok", "all": true, "message": message}));
                } else {
                    println!("{TICK} {message}");
                }
                Ok(0)
            }
            Some(code) => {
                if json_mode {
                    report.line(json!({"outcome": "failed", "all": true, "message": message, "failureCode": code}));
                }
                eprintln!("{CROSS} Failed to disable all plugins: {message}");
                Ok(1)
            }
        }
    };
    if stored.is_empty() && defaults.is_empty() {
        return finish(format!("No enabled plugins to disable{skipped_note}"), None);
    }
    let mut done = Vec::new();
    let mut failed = Vec::new();
    for id in &stored {
        let scope = find_in_settings(id, &cwd).map_or("user", |(_, scope)| scope);
        match edit_enabled(scope, &cwd, |table| { table.insert(id.clone(), Value::Bool(false)); }) {
            Ok(()) => done.push(id.clone()),
            Err(error) => failed.push(format!("{id}: {error}")),
        }
    }
    for id in &defaults {
        match edit_enabled("user", &cwd, |table| { table.insert(id.clone(), Value::Bool(false)); }) {
            Ok(()) => done.push(id.clone()),
            Err(error) => failed.push(format!("{id}: {error}")),
        }
    }
    let disabled = plural(done.len(), "plugin", "plugins");
    let flag_note = disable_all_flag_note(done.iter().filter(|id| decided_by_flag(id)).count());
    if failed.is_empty() {
        finish(format!("Disabled {disabled}{skipped_note}{flag_note}"), None)
    } else {
        finish(format!("Disabled {disabled}{skipped_note}{flag_note}, {} failed:\n{}", failed.len(), failed.join("\n")), Some("partial_failure"))
    }
}

fn disable_all_skipped_note(skipped: usize, dependencies: usize) -> String {
    if skipped == 0 {
        return String::new();
    }
    let depends = if dependencies > 0 {
        format!(" and {dependencies} {} {} on", if dependencies == 1 { "plugin" } else { "plugins" }, if skipped == 1 { "it depends" } else { "they depend" })
    } else {
        String::new()
    };
    format!(" (skipped {skipped} required by your organization{depends})")
}

fn disable_all_flag_note(count: usize) -> String {
    if count == 0 {
        return String::new();
    }
    format!(" ({count} still enabled this session: --settings keeps {} on)", if count == 1 { "it" } else { "them" })
}

fn installed_dependency_closure(roots: &[String]) -> HashSet<String> {
    let installed = read_installed();
    let mut seen: HashSet<String> = HashSet::new();
    let mut pending: Vec<String> = roots.to_vec();
    while let Some(id) = pending.pop() {
        let Some((_, market)) = id.rsplit_once('@') else { continue };
        let Some(path) = installed.get(&id).and_then(Value::as_array).and_then(|records| records.first()).and_then(|record| record.get("installPath")).and_then(Value::as_str) else { continue };
        let Ok(manifest) = optional_manifest(&load_root(&id, Path::new(path))) else { continue };
        for dependency in dependencies(&Value::Null, &manifest, market).unwrap_or_default() {
            if !roots.contains(&dependency) && seen.insert(dependency.clone()) {
                pending.push(dependency);
            }
        }
    }
    seen
}

fn uninstall(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(
        args,
        &[("--json", "json", 0), ("-s", "scope", 1), ("--scope", "scope", 1), ("--keep-data", "keep", 0), ("--prune", "prune", 0), ("-y", "yes", 0), ("--yes", "yes", 0)],
    );
    let json_mode = opts.flag("json");
    if opts.flag("prune") && json_mode {
        eprintln!("--json cannot be used with --prune");
        return Ok(1);
    }
    let arg = opts.arg().to_string();
    let scope = opts.val("scope").unwrap_or("user").to_string();
    if !scope_valid(&scope) {
        crate::console::cli_error!("Unknown scope \"{scope}\". Use one of: user, project, local.");
        return Ok(1);
    }
    let report = Report::new(json_mode, json!({"command": "uninstall"}));
    let fail = |message: String, code: &str| -> Result<i32> {
        if json_mode {
            report.line(json!({"outcome": "failed", "plugin": arg, "scope": scope, "message": message, "failureCode": code}));
        }
        eprintln!("{CROSS} Failed to uninstall plugin \"{arg}\": {message}");
        Ok(1)
    };
    let Uninstalled { id, mut message, options_left, data_kept, saved_kept } = match uninstall_core(&arg, &scope, opts.flag("keep"), opts.flag("prune"))? {
        Ok(done) => done,
        Err((message, code)) => return fail(message, code),
    };
    if let Some(left) = &options_left {
        message.push_str("\n\u{26a0} ");
        message.push_str(&options_left_warning(&id, left, data_kept));
    }
    if json_mode {
        let mut line = json!({"outcome": "ok", "plugin": arg, "pluginId": id, "scope": scope, "keptData": data_kept});
        if saved_kept {
            line["savedKept"] = json!("install_records_unreadable");
        }
        if options_left.is_some() {
            line["optionsLeft"] = json!(true);
        }
        line["message"] = json!(message);
        report.line(line);
    } else {
        println!("{TICK} {message}");
    }
    if opts.flag("prune") {
        let mut prune_args = vec!["--scope".to_string(), scope.clone()];
        if opts.flag("yes") {
            prune_args.push("-y".to_string());
        }
        return prune(&prune_args);
    }
    Ok(0)
}

struct Uninstalled {
    id: String,
    message: String,
    options_left: Option<OptionsLeft>,
    data_kept: bool,
    saved_kept: bool,
}

/// Which saved part of an uninstalled plugin may still be there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OptionsLeft {
    /// Its `pluginConfigs` entry in the user settings file.
    pub options: bool,
    /// Its `pluginSecrets` in the credentials store.
    pub secrets: bool,
}

/// The warning `claude plugin uninstall` and `/plugin` give when a plugin's
/// saved options or secrets may not have been deleted, with what to do next.
fn options_left_warning(id: &str, left: &OptionsLeft, data_kept: bool) -> String {
    let what = match (left.secrets, left.options) {
        (true, true) => "secrets and options",
        (true, false) => "secrets",
        (false, true) => "options",
        (false, false) => return String::new(),
    };
    let mut sentences = Vec::new();
    if left.secrets {
        let keep = if data_kept { " (`claude plugin uninstall --keep-data` keeps its data)" } else { "" };
        sentences.push(format!("To remove the secrets, make sure your keychain is unlocked, then reinstall the plugin and uninstall it again{keep}."));
        sentences.push("If you don't trust the plugin or can't reinstall it, revoke the secrets with their provider instead.".to_string());
    }
    if left.options {
        let settings = config::config_dir().join("settings.json");
        sentences.push(format!("To remove the options, make sure {} is valid and writable, then delete the plugin's entry under \"pluginConfigs\".", settings.display()));
    }
    format!("Saved {what} for \"{id}\" may not have been deleted.\n{}", sentences.join(" "))
}

fn delete_plugin_options(id: &str) -> Option<OptionsLeft> {
    let mut left = OptionsLeft::default();
    let ids = option_ids(id);
    let settings_path = config::config_dir().join("settings.json");
    let cleared = config::update_settings_file(&settings_path, |settings| {
        let Some(configs) = settings.get_mut("pluginConfigs").and_then(Value::as_object_mut) else { return Ok(false) };
        let before = configs.len();
        configs.retain(|key, _| !ids.contains(key));
        Ok(configs.len() != before)
    });
    if let Err(error) = cleared {
        debug_note(&format!("deletePluginOptions: failed to clear settings.pluginConfigs[{id}]: {error}"));
        left.options = true;
    }
    let held = |key: &str| key == id || key.strip_prefix(id).is_some_and(|rest| rest.starts_with('/'));
    let removed = crate::oauth::mutate_credentials(|root| {
        let Some(secrets) = root.get_mut("pluginSecrets").and_then(Value::as_object_mut) else { return false };
        let before = secrets.len();
        secrets.retain(|key, _| !held(key));
        if secrets.len() == before {
            return false;
        }
        if secrets.is_empty() {
            if let Some(root) = root.as_object_mut() {
                root.shift_remove("pluginSecrets");
            }
        }
        true
    });
    if removed.is_err() {
        debug_note(&format!("deletePluginOptions: failed to clear pluginSecrets for {id} from keychain"));
        left.secrets = true;
    } else {
        left.secrets = match crate::oauth::read_credentials_strict(crate::keychain::Inaccessible::Failure) {
            crate::keychain::StrictRead::Failed => {
                debug_note(&format!("deletePluginOptions: after the delete, secure storage could not be read or still holds pluginSecrets for {id}"));
                true
            }
            crate::keychain::StrictRead::Present(root) => root.get("pluginSecrets").and_then(Value::as_object).is_some_and(|secrets| secrets.keys().any(|key| held(key))),
            _ => false,
        };
    }
    (left.options || left.secrets).then_some(left)
}

fn uninstall_core(arg: &str, scope: &str, keep: bool, prune: bool) -> Result<std::result::Result<Uninstalled, (String, &'static str)>> {
    if let Some(message) = no_backing(arg, "uninstalled") {
        return Ok(Err((message, "directory_loaded")));
    }
    let cwd = cwd();
    let project = project_path(scope, &cwd);
    let (registry_before, mut installed) = load_installed_state()?;
    let id = if arg.contains('@') {
        arg.to_string()
    } else {
        let prefix = format!("{arg}@");
        let ids: Vec<&String> = installed.keys().filter(|id| id.starts_with(&prefix)).collect();
        ids.iter()
            .find(|id| installed[id.as_str()].as_array().is_some_and(|records| records.iter().any(|record| record_matches(record, scope, project.as_deref()))))
            .or(ids.first())
            .map(|id| id.to_string())
            .unwrap_or_else(|| arg.to_string())
    };
    let records = installed.get(&id).and_then(Value::as_array).cloned().unwrap_or_default();
    let Some(position) = records.iter().position(|record| record_matches(record, scope, project.as_deref())) else {
        if let Some(other) = records.first().and_then(|record| record.get("scope")).and_then(Value::as_str) {
            if other != scope {
                return Ok(Err((
                    format!("Plugin \"{arg}\" is installed in {other} scope, not {scope}. Use --scope {other} to uninstall."),
                    "not_installed_at_scope",
                )));
            }
        }
        if find_in_settings(&id, &cwd).is_some() {
            return Ok(Err((format!("Plugin \"{arg}\" is not installed in {scope} scope. Use --scope to specify the correct scope."), "not_installed_at_scope")));
        }
        return Ok(Err((format!("Plugin \"{arg}\" not found in installed plugins"), "not_installed")));
    };
    let mut records = records;
    let removed = records.remove(position);
    if records.is_empty() {
        installed.shift_remove(&id);
    } else {
        installed.insert(id.clone(), Value::Array(records));
    }
    let settings = stage_settings(scope, &cwd, |settings| {
        let Some(enabled) = settings.get_mut("enabledPlugins") else { return Ok(false) };
        let table = enabled.as_object_mut().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "enabledPlugins must be an object"))?;
        Ok(table.shift_remove(&id).is_some())
    })?;
    let mut writes = Vec::new();
    if let Some(settings) = settings { writes.push(settings); }
    if scope == "user" && !prune && !installed.contains_key(&id) {
        if let Some(update) = optional::decline(&id,true)? { writes.push(update); }
    }
    writes.push(stage_installed_from(&installed, None, &registry_before)?);
    commit(&writes)?;
    let directory = id.split('@').nth(1) == Some(DIRECTORY_MARKETPLACE) && id.split('@').count() == 2;
    let saved_kept = !directory && load_installed_state().is_err();
    if saved_kept {
        debug_note(&format!("installed_plugins.json could not be read again after an install record of {id} was removed, so what it saved was kept"));
    } else if let Some(path) = removed.get("installPath").and_then(Value::as_str) {
        mark_orphaned(path, &installed);
    }
    let mut options_left = None;
    let data = crate::plugin_hooks::data_dir(&id);
    let folder = data.to_string_lossy().to_lowercase();
    let shared = installed.keys().any(|other| *other != id && crate::plugin_hooks::data_dir(other).to_string_lossy().to_lowercase() == folder);
    let data_kept = keep || shared || saved_kept;
    if !installed.contains_key(&id) && !saved_kept {
        options_left = delete_plugin_options(&id);
        crate::mcpb::forget_plugin(&id);
        if !data_kept && std::fs::symlink_metadata(&data).is_ok_and(|meta| meta.is_dir()) {
            let _ = std::fs::remove_dir_all(&data);
        }
    }
    let mut message = format!("Successfully uninstalled plugin: {} (scope: {scope})", plugin_name(&id));
    if saved_kept {
        message.push_str(&format!(". {}", saved_kept_note(plugin_name(&id), !keep)));
    }
    if !prune {
        if let Ok((_, orphans)) = orphaned_plugins(&installed, scope, &cwd) {
            if !orphans.is_empty() {
                let names: Vec<&str> = orphans.iter().map(|(id, _)| plugin_name(id)).collect();
                let suffix = if scope == "user" { String::new() } else { format!(" --scope {scope}") };
                message.push_str(&format!("\n{} no longer needed: {}. Run `claude plugin prune{suffix}` to remove.", plural(orphans.len(), "auto-installed dependency", "auto-installed dependencies"), names.join(", ")));
            }
        }
    }
    Ok(Ok(Uninstalled { id, message, options_left, data_kept, saved_kept }))
}

fn saved_kept_note(name: &str, data_folder: bool) -> String {
    let quoted = format!("\"{name}\"");
    let what = if data_folder { ", its usage record and its data folder" } else { " and its usage record" };
    format!(
        "What {quoted} saved was kept (its options, its secrets{what}): the list of installed plugins could not be read again, so {quoted} may still be installed at another scope. If it is installed again, it will use what was kept without asking. To delete what was kept, uninstall {quoted} again; if that says it is not installed, install it and then uninstall it; if it can no longer be installed, take its entries out of \"pluginConfigs\" in your user settings file and out of \"pluginSecrets\" in your credentials store yourself."
    )
}

fn no_backing(id: &str, verb: &str) -> Option<String> {
    let (_, market) = id.rsplit_once('@')?;
    Some(match market {
        "inline" => format!("This plugin is loaded via --plugin-dir for this session with no marketplace backing \u{2014} it cannot be {verb}. Drop the --plugin-dir flag to stop loading it, or `claude plugin disable` to turn it off."),
        "synced" => format!("This plugin is synced from your claude.ai account with no marketplace backing \u{2014} it cannot be {verb} here. Manage it on claude.ai, or `claude plugin disable` to turn it off on this machine."),
        "skills-dir" => {
            let folder = config::config_dir().join("skills");
            let shown = match dirs::home_dir().and_then(|home| folder.strip_prefix(home).ok().map(Path::to_path_buf)) {
                Some(rest) if rest.as_os_str().is_empty() => "~".to_string(),
                Some(rest) => format!("~/{}", rest.display()),
                None => folder.display().to_string(),
            };
            format!("This plugin is loaded from {shown}/ with no marketplace backing \u{2014} it cannot be {verb}. Delete the directory to remove it; `claude plugin disable` to turn it off; edits there take effect after /reload-plugins.")
        }
        _ => return None,
    })
}

#[cfg(test)]
mod no_backing_tests {
    use super::*;

    #[test]
    fn a_plugin_without_a_marketplace_says_why_it_cannot_be_updated() {
        assert_eq!(
            no_backing("dev@inline", "updated").unwrap(),
            "This plugin is loaded via --plugin-dir for this session with no marketplace backing \u{2014} it cannot be updated. Drop the --plugin-dir flag to stop loading it, or `claude plugin disable` to turn it off."
        );
        assert!(no_backing("mine@synced", "uninstalled").unwrap().contains("it cannot be uninstalled here. Manage it on claude.ai"));
        assert!(no_backing("notes@skills-dir", "installed").unwrap().ends_with("it cannot be installed. Delete the directory to remove it; `claude plugin disable` to turn it off; edits there take effect after /reload-plugins."));
        assert_eq!(no_backing("lint@market", "updated"), None);
        assert_eq!(no_backing("lint", "updated"), None);
        assert!(QUIET_UPDATE_FAILURES.contains(&"directory_loaded"), "printed without the Failed to update prefix");
    }

    #[test]
    fn a_plugin_without_a_marketplace_cannot_be_uninstalled_either() {
        let Ok(Err((message, code))) = uninstall_core("dev@inline", "user", false, false) else { panic!("refused") };
        assert_eq!(code, "directory_loaded");
        assert_eq!(message, no_backing("dev@inline", "uninstalled").unwrap());
        let Ok(Err((message, _))) = uninstall_core("notes@skills-dir", "project", false, false) else { panic!("refused") };
        assert!(message.contains("with no marketplace backing \u{2014} it cannot be uninstalled. Delete the directory"), "{message}");
    }
}

const QUIET_UPDATE_FAILURES: [&str; 22] = [
    "entry_helper_unshown", "entry_helper_changed", "entry_archive_url_changed", "entry_helper_deferred", "entry_helper_disabled_by_policy",
    "entry_helper_unconfirmed", "entry_helper_remote_policy_unconsented", "entry_helper_organization_unanswered", "ambiguous_marketplace",
    "directory_loaded", "builtin", "marketplace_policy_blocked", "plugin_policy_blocked", "command_source_inactive", "command_source_skipped",
    COMMAND_REFUSED, "entry_helper_declined", "claudeai_identity_changed", "directory_identity_changed", "directory_listing_not_installable",
    "npm_marketplace_disabled", "marketplace_not_available",
];

fn update(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(
        args,
        &[("--json", "json", 0), ("-s", "scope", 1), ("--scope", "scope", 1), ("-y", "yes", 0), ("--yes", "yes", 0), ("--accept-command", "accept", 1)],
    );
    let json_mode = opts.flag("json");
    let arg = opts.arg().to_string();
    let report = Report::new(json_mode, json!({"command": "update"}));
    if let Some(scope) = opts.val("scope").filter(|scope| !matches!(*scope, "user" | "project" | "local" | "managed")) {
        crate::console::cli_error!("Unknown scope \"{scope}\". Use one of: user, project, local, managed");
        return Ok(1);
    }
    if !json_mode {
        let at_scope = opts.val("scope").map(|scope| format!(" at {scope} scope")).unwrap_or_default();
        println!("Checking for updates for plugin \"{arg}\"{at_scope}\u{2026}");
    }
    let (registry_before, mut installed) = load_installed_state()?;
    let npm_id = crate::plugin_npm::plugin_id(&arg);
    let id = if let Some(npm_id) = &npm_id {
        npm_id.clone()
    } else if arg.contains('@') {
        arg.clone()
    } else {
        let prefix = format!("{arg}@");
        installed.keys().find(|id| id.starts_with(&prefix)).cloned().unwrap_or_else(|| arg.clone())
    };
    let fail = |message: String, code: &str| -> Result<i32> {
        if json_mode {
            report.line(json!({"outcome": "failed", "plugin": arg, "pluginId": id, "message": message, "failureCode": code}));
        }
        if QUIET_UPDATE_FAILURES.iter().any(|quiet| *quiet == code) {
            eprintln!("{message}");
        } else {
            eprintln!("{CROSS} Failed to update plugin \"{arg}\": {message}");
        }
        Ok(1)
    };
    if let Some(message) = no_backing(&id, "updated") {
        return fail(message, "directory_loaded");
    }
    if npm_id.is_some() {
        let updated = match crate::plugin_npm::update(&id, opts.val("scope")) {
            Ok(updated) => updated,
            Err((message, code)) => return fail(message, code),
        };
        if json_mode {
            let mut line = json!({"outcome": "ok", "plugin": arg, "pluginId": id, "scope": updated.scope, "message": updated.message, "updateOutcome": updated.outcome});
            if let Some(old) = &updated.old {
                line["oldVersion"] = json!(old);
            }
            line["newVersion"] = json!(updated.new);
            report.line(line);
        } else {
            println!("{TICK} {}", updated.message);
        }
        return Ok(0);
    }
    let name = plugin_name(&id).to_string();
    let records = installed.get(&id).and_then(Value::as_array).cloned().unwrap_or_default();
    if records.is_empty() {
        return if arg.contains('@') {
            fail(format!("Plugin \"{name}\" not found"), "not_found")
        } else {
            fail(format!("Plugin \"{arg}\" is not installed"), "not_installed")
        };
    }
    let cwd = cwd();
    let position = match opts.val("scope") {
        Some(scope) => {
            let project = project_path(scope, &cwd);
            match records.iter().position(|record| record_matches(record, scope, project.as_deref())) {
                Some(position) => position,
                None => return fail(format!("Plugin \"{arg}\" is not installed at scope {scope}"), "not_installed_at_scope"),
            }
        }
        None => 0,
    };
    let record = &records[position];
    let scope = record.get("scope").and_then(Value::as_str).unwrap_or("user").to_string();
    let old = record.get("version").and_then(Value::as_str).unwrap_or("unknown").to_string();
    let where_ = match record.get("projectPath").and_then(Value::as_str) {
        Some(project) if scope != "user" => format!("{scope} ({project})"),
        _ => scope.clone(),
    };
    let line = |message: &str, outcome: &str, new: Option<&str>, skip: Option<(&str, &[String])>| {
        if json_mode {
            let mut row = json!({
                "outcome": "ok", "plugin": arg, "pluginId": id, "scope": scope, "message": message,
                "updateOutcome": outcome, "oldVersion": old,
            });
            if let Some(new) = new {
                row["newVersion"] = json!(new);
            }
            if let Some((reason, blocked_by)) = skip {
                row["skipReason"] = json!(reason);
                if !blocked_by.is_empty() {
                    row["blockedBy"] = json!(blocked_by);
                }
            }
            report.line(row);
        } else {
            println!("{TICK} {message}");
        }
    };
    let pending = catalog_entry(&id).and_then(|found| entry_helper::pending(&id, &found.entry));
    let _entry_grant = match pending {
        Some(helper) => {
            let disclosure = format!("{}\n", entry_helper::disclosure(&helper));
            print!("{disclosure}");
            let (record, matched) = entry_helper::shown_record(&helper, &id, opts.val("accept"));
            let code = match answer_shown(opts.flag("yes"), matched, &disclosure) {
                ShownAnswer::Accepted => None,
                ShownAnswer::Unconfirmed => Some("entry_helper_unconfirmed"),
                ShownAnswer::Declined => Some("entry_helper_declined"),
            };
            if let Some(code) = code {
                let message = "Aborted \u{2014} the headersHelper command was not confirmed, so it was not run.";
                if json_mode {
                    report.line(json!({"outcome": "failed", "plugin": arg, "pluginId": id, "message": message, "failureCode": code, "shownCommand": record}));
                }
                eprintln!("{message}");
                return Ok(1);
            }
            entry_helper::hold(&id, entry_helper::Mode::Update, Some(helper))
        }
        None => entry_helper::hold(&id, entry_helper::Mode::Update, None),
    };
    match update_record(&id, position, &registry_before, &mut installed) {
        Err((message, code)) => fail(message, code),
        Ok(RecordUpdate::UpToDate { new, folder, note, pinned }) => {
            if let Some(folder) = folder.filter(|_| !json_mode) {
                println!(
                    "{name} is read from its folder, {}: nothing to update. Edits there take effect at the next session start or /reload-plugins.{}",
                    folder.display(),
                    note.as_deref().map(|note| format!(" {note}.")).unwrap_or_default()
                );
            }
            let note = dependency_step(&id, &scope);
            let said = pinned.unwrap_or_else(|| format!("{name} is already at the latest version ({old})."));
            line(&format!("{said}{note}"), "up_to_date", Some(&new), None);
            Ok(0)
        }
        Ok(RecordUpdate::Updated { new, refresh, warning, held, note, tagged }) => {
            if let Some(warning) = warning {
                eprintln!("Warning: {warning}");
            }
            let message = if refresh {
                format!("Plugin \"{name}\" refreshed from source for scope {where_}. Restart to apply changes.")
            } else {
                format!("Plugin \"{name}\" updated from {old} to {new}{} for scope {where_}. Restart to apply changes.", tagged.unwrap_or_default())
            };
            let message = format!("{message}{}", note.as_deref().map(|note| format!(" {note}.")).unwrap_or_default());
            let note = dependency_step(&id, &scope);
            let held = held.as_ref().map(compatible::newest_that_works).unwrap_or_default();
            line(&format!("{message}{note}{held}"), "updated", Some(&new), None);
            Ok(0)
        }
        Ok(RecordUpdate::Skipped { message, hold, blocked_by }) => {
            let listed = hold.as_ref().and_then(|hold| hold.listed.clone());
            line(&message, "skipped", listed.as_deref(), Some((RecordUpdate::skip_reason(&hold), &blocked_by)));
            Ok(0)
        }
    }
}

pub(crate) fn resolve_missing_dependencies(unmet: &[crate::skills::UnmetDependency]) -> Vec<String> {
    let mut wanted: Vec<(String, Vec<String>)> = Vec::new();
    for miss in unmet.iter().filter(|miss| miss.not_found) {
        match wanted.iter_mut().find(|(dependency, _)| *dependency == miss.dependency) {
            Some((_, declarers)) => declarers.push(miss.plugin.clone()),
            None => wanted.push((miss.dependency.clone(), vec![miss.plugin.clone()])),
        }
    }
    if wanted.is_empty() {
        return Vec::new();
    }
    let here = cwd();
    let on_in = |scope: &str| -> HashSet<String> {
        read_settings(scope, &here)
            .and_then(|settings| settings.get("enabledPlugins").and_then(Value::as_object).cloned())
            .map(|enabled| enabled.into_iter().filter(|(_, on)| *on == Value::Bool(true) || on.is_array()).map(|(id, _)| id).collect())
            .unwrap_or_default()
    };
    let scopes: Vec<(&str, HashSet<String>)> = ["user", "project", "local"].into_iter().map(|scope| (scope, on_in(scope))).collect();
    let known = hosted::with_hosted(read_known());
    let mut installed = Vec::new();
    let mut staged = HashMap::new();
    for (dependency, declarers) in wanted {
        let found = scopes.iter().find(|(_, on)| declarers.iter().any(|declarer| on.contains(declarer))).map(|(scope, _)| *scope);
        let Some(market) = dependency.rsplit_once('@').map(|(_, market)| market) else { continue };
        let Some(market_entry) = known.get(market) else { continue };
        if !install_policy::source_allowed(&market_entry["source"]) {
            debug_note(&format!("resolveMissingDependencies: skipping \"{dependency}\" \u{2014} marketplace \"{market}\" is blocked by enterprise policy"));
            continue;
        }
        let allowed = declarers.iter().filter_map(|declarer| declarer.rsplit_once('@').map(|(_, own)| own)).any(|own| {
            own == market
                || known.get(own).and_then(|entry| market_catalog(own, entry)).is_some_and(|catalog| {
                    catalog["allowCrossMarketplaceDependenciesOn"].as_array().is_some_and(|list| list.iter().any(|item| item.as_str() == Some(market)))
                })
        });
        if !allowed {
            debug_note(&format!("resolveMissingDependencies: skipping \"{dependency}\" \u{2014} cross-marketplace dependency not in any declaring marketplace's allowlist"));
            continue;
        }
        let scope = found.unwrap_or("user");
        let mut queue = std::collections::VecDeque::from([(dependency.clone(), found.is_some())]);
        while let Some((next, auto)) = queue.pop_front() {
            match install_one(&next, scope, auto, false, &mut staged) {
                Ok((child, _, fresh, children)) => {
                    if fresh && !installed.contains(&child) {
                        installed.push(child);
                    }
                    let on_disk = read_installed();
                    queue.extend(children.into_iter().filter(|child| !on_disk.get(child).and_then(Value::as_array).is_some_and(|records| !records.is_empty())).map(|child| (child, true)));
                }
                Err((message, _)) if next == dependency => {
                    crate::skills::debug_log_at("WARN", &format!("resolveMissingDependencies: install of \"{dependency}\" did not complete ({message})"));
                }
                Err(_) => {}
            }
        }
    }
    installed
}

fn still_unresolved(unresolved: &[String], missing_markets: &[String]) -> String {
    if unresolved.is_empty() {
        return String::new();
    }
    let count = unresolved.len();
    let hint = match missing_markets.iter().find_map(|id| id.rsplit_once('@').map(|(_, market)| market)) {
        Some(market) => format!(" Is the \"{market}\" marketplace added?"),
        None if !missing_markets.is_empty() => " Add the dependency's marketplace, then re-run install.".to_string(),
        None => String::new(),
    };
    let shown = unresolved.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    let listed = if count <= 5 { format!("{shown}.") } else { format!("{shown} and {} more.", count - 5) };
    format!(" \u{2014} {count} {} still unresolved: {listed}{hint}", if count == 1 { "dependency" } else { "dependencies" })
}

fn unsatisfied_dependencies(id: &str) -> Vec<(String, bool)> {
    let installed = read_installed();
    let Some(records) = installed.get(id).and_then(Value::as_array) else { return Vec::new() };
    let Some(record) = records.first() else { return Vec::new() };
    let known = hosted::with_hosted(read_known());
    let dependencies = installed_dependencies(id, record, &known, false, records).unwrap_or_default();
    let enabled = autoupdate::enabled_ids();
    let cwd = cwd();
    dependencies
        .into_iter()
        .filter_map(|dependency| {
            let present = installed.get(&dependency).and_then(Value::as_array).is_some_and(|records| !records.is_empty());
            let on = enabled.contains(&dependency) || effective(&dependency, &cwd) == Some(true);
            (!present || !on).then_some((dependency, !present))
        })
        .collect()
}

fn dependency_step(id: &str, scope: &str) -> String {
    let unsatisfied = unsatisfied_dependencies(id);
    if config::essential_traffic_only() {
        if unsatisfied.is_empty() {
            return String::new();
        }
        let ids: Vec<String> = unsatisfied.iter().map(|(dependency, _)| dependency.clone()).collect();
        let off = if unsatisfied.iter().any(|(_, missing)| *missing) { " Dependencies are not installed while non-essential traffic is turned off." } else { "" };
        return format!("{}{off}", still_unresolved(&ids, &[]));
    }
    let known = hosted::with_hosted(read_known());
    let mut added = Vec::new();
    let mut unresolved = Vec::new();
    let mut missing_markets = Vec::new();
    let mut staged = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut queue: std::collections::VecDeque<(String, bool)> = unsatisfied.into_iter().collect();
    while let Some((dependency, missing)) = queue.pop_front() {
        if !seen.insert(dependency.clone()) {
            continue;
        }
        if !missing {
            unresolved.push(dependency);
            continue;
        }
        let market = dependency.rsplit_once('@').map(|(_, market)| market);
        if market.is_none_or(|market| !known.contains_key(market)) {
            missing_markets.push(dependency.clone());
            unresolved.push(dependency);
            continue;
        }
        match install_one(&dependency, scope, true, false, &mut staged) {
            Ok((child, _, fresh, children)) => {
                if fresh {
                    added.push(child.clone());
                }
                let installed = read_installed();
                queue.extend(children.into_iter().filter(|child| !installed.get(child).and_then(Value::as_array).is_some_and(|records| !records.is_empty())).map(|child| (child, true)));
            }
            Err((message, _)) => {
                debug_note(&format!("resolveMissingDependencies: install of \"{dependency}\" did not complete ({message})"));
                unresolved.push(dependency);
            }
        }
    }
    let mut note = dependencies_brought(&added);
    optional::run(id, scope, &mut note);
    note.push_str(&still_unresolved(&unresolved, &missing_markets));
    note
}

pub(crate) fn spaced_command(line: &str, known: impl Fn(&str) -> bool) -> Option<String> {
    let (name, args) = crate::skills::slash_parts(line)?;
    if args.is_empty() || known(name) {
        return None;
    }
    let space = crate::session_title::js_space;
    let (word, after) = match args.find(space) {
        Some(at) => (&args[..at], args[at..].trim_start_matches(space)),
        None => (args, ""),
    };
    let spaced = format!("{name}:{word}");
    if !known(&spaced) {
        return None;
    }
    Some(if after.is_empty() { format!("/{spaced}") } else { format!("/{spaced} {after}") })
}

fn dependencies_brought(added: &[String]) -> String {
    if added.is_empty() {
        return String::new();
    }
    let names: Vec<&str> = added.iter().take(5).map(|id| plugin_name(id)).collect();
    let more = if added.len() > 5 { ", \u{2026}" } else { "" };
    format!(" (+ {}: {}{more})", plural(added.len(), "dependency", "dependencies"), names.join(", "))
}

pub(crate) struct Passes {
    resolved: Vec<String>,
    walk: optional::Walk,
}

impl Passes {
    pub(crate) fn run(optional: bool) -> Passes {
        let resolved = resolve_missing_dependencies(&crate::skills::unmet_dependencies_now(&cwd()));
        let walk = if optional { optional::run_in_foreground() } else { optional::Walk::default() };
        Passes { resolved, walk }
    }

    pub(crate) fn installed(&self) -> bool {
        !self.resolved.is_empty() || !self.walk.added.is_empty()
    }

    pub(crate) fn resolved_text(&self) -> String {
        dependencies_brought(&self.resolved)
    }

    pub(crate) fn installed_text(&self) -> String {
        optional::installed_text(&self.walk)
    }

    pub(crate) fn left_text(&self) -> String {
        optional::left_text(&self.walk)
    }

    pub(crate) fn added_text(&self) -> String {
        format!("{}{}", self.resolved_text(), optional::summary(&self.walk))
    }
}

pub(crate) enum RecordUpdate {
    UpToDate { new: String, folder: Option<PathBuf>, note: Option<String>, pinned: Option<String> },
    Updated { new: String, refresh: bool, warning: Option<String>, held: Option<compatible::Hold>, note: Option<String>, tagged: Option<String> },
    Skipped { message: String, hold: Option<compatible::Hold>, blocked_by: Vec<String> },
}

impl RecordUpdate {
    pub(crate) fn skip_reason(hold: &Option<compatible::Hold>) -> &'static str {
        if hold.is_some() { "engine_range" } else { "pinner_blocked" }
    }
}

pub(crate) fn update_record(
    id: &str,
    position: usize,
    registry_before: &Option<Vec<u8>>,
    installed: &mut Map<String, Value>,
) -> std::result::Result<RecordUpdate, (String, &'static str)> {
    let name = plugin_name(id).to_string();
    let Some(record) = installed.get(id).and_then(Value::as_array).and_then(|records| records.get(position)).cloned() else {
        return Err((format!("Plugin \"{name}\" not found"), "not_found"));
    };
    let old = record.get("version").and_then(Value::as_str).unwrap_or("unknown").to_string();
    let pinners = dep_pins::pinners(id, installed);
    let ranged: Vec<&dep_pins::Pinner> = pinners.iter().filter(|pinner| pinner.constraint.version.is_some()).collect();
    let ranges: Vec<String> = ranged.iter().filter_map(|pinner| pinner.constraint.version.clone()).collect();
    let within = match dep_pins::intersect(&ranges) {
        Ok(within) => within,
        Err(conflict) => {
            let message = format!("Skipped \u{2014} {}", dep_pins::conflict_text("Plugin", id, &ranges, conflict));
            return Ok(RecordUpdate::Skipped { message, hold: None, blocked_by: ranged.iter().map(|pinner| pinner.source.clone()).collect() });
        }
    };
    let required_by = ranged.iter().map(|pinner| pinner.name.as_str()).collect::<Vec<_>>().join(", ");
    let resolved = match resolve_listed(id, hosted::refresh_before_install) {
        Ok(resolved) => resolved,
        // A source the catalog entry's range refuses before it is fetched.
        Err((message, "engine_range")) => {
            let Some(found) = catalog_entry(id) else { return Err((message, "engine_range")) };
            let listed = found.entry["version"].as_str().map(str::to_string);
            if listed.as_deref() == Some(old.as_str()) || compatible::same_release(&found.entry, &record) {
                return Ok(RecordUpdate::UpToDate { new: old, folder: None, note: None, pinned: None });
            }
            let Some(miss) = found.entry.pointer("/engines/claude-code").and_then(compatible::miss) else { return Err((message, "engine_range")) };
            let hold = compatible::Hold { listed: compatible::newer_listing(listed, &old), miss };
            return Ok(RecordUpdate::Skipped { message: compatible::skipped(&name, &old, &hold), hold: Some(hold), blocked_by: Vec::new() });
        }
        Err((message, code @ COMMAND_REFUSED)) => return Err((message, code)),
        Err((message, code)) if code.starts_with("entry_helper_") || code == "entry_archive_url_changed" => return Err((message, code)),
        Err((_, _)) => return Err((format!("Plugin \"{name}\" not found"), "not_found")),
    };
    let tag = (within != "*" && !id.ends_with(&format!("@{}", crate::official_marketplace::NAME)))
        .then(|| compatible::pinned_tag(&resolved, &within))
        .flatten();
    if tag.is_none() && within != "*" {
        debug_note(&format!("updatePluginOp({id}): no {name}--v* tag satisfying {within}; falling back to HEAD + post-fetch guard"));
    }
    let (resolved, held, note, tagged) = match tag {
        Some((version, sha)) => {
            let recorded = record.get("resolvedVersion").and_then(Value::as_str);
            if recorded == Some(version.as_str()) && sha.is_some() && record.get("gitCommitSha").and_then(Value::as_str) == sha.as_deref() {
                let pinned = format!("{name} is already at the latest version satisfying {} ({version}, required by {required_by}).", ranges.join(", "));
                return Ok(RecordUpdate::UpToDate { new: old, folder: None, note: None, pinned: Some(pinned) });
            }
            let tagged = format!(" (highest tag satisfying {} from {required_by})", ranges.join(", "));
            (compatible::fetch_tag(&resolved, &version, sha.as_deref())?, None, None, Some(tagged))
        }
        None => {
            let new = plugin_version(&resolved);
            if new == old && new != "unknown" {
                let read_in_place = compatible::read_in_place(&resolved);
                let folder = read_in_place.then(|| resolved.folder.clone());
                let note = if read_in_place { compatible::in_place_note(&resolved) } else { None };
                return Ok(RecordUpdate::UpToDate { new, folder, note, pinned: None });
            }
            let note = if compatible::read_in_place(&resolved) { compatible::in_place_note(&resolved) } else { None };
            let pins = compatible::Pins { sha: pinners.iter().any(|pinner| pinner.constraint.sha.is_some()), within: &within };
            let (resolved, held) = match compatible::update_pick(resolved, &old, &record, &pins) {
                compatible::UpdatePick::Listed(resolved) => (resolved, None),
                compatible::UpdatePick::Older(resolved, hold) => (resolved, Some(hold)),
                compatible::UpdatePick::Stays(message, hold) => return Ok(RecordUpdate::Skipped { message, hold: Some(hold), blocked_by: Vec::new() }),
            };
            let fetched = read_manifest(&resolved.folder).ok().flatten().and_then(|manifest| manifest.get("version").and_then(Value::as_str).map(str::to_string));
            let readable = fetched.as_deref().and_then(dep_pins::read_version).is_some();
            let missed: Vec<String> = ranged
                .iter()
                .filter(|pinner| readable && pinner.constraint.version.as_deref().is_some_and(|range| !dep_pins::version_fits(fetched.as_deref(), range)))
                .map(|pinner| pinner.source.clone())
                .collect();
            if !missed.is_empty() {
                let shown = fetched.clone().unwrap_or_else(|| plugin_version(&resolved));
                let message = format!("Skipped \u{2014} {} requires {name} at a version range that {shown} does not satisfy", missed.join(", "));
                return Ok(RecordUpdate::Skipped { message, hold: None, blocked_by: missed });
            }
            (resolved, held, note, None)
        }
    };
    let new = plugin_version(&resolved);
    let refresh = new == old;
    let cached = plugins_dir().join("cache").join(&resolved.market).join(&resolved.name).join(&new);
    let cache_existed = std::fs::symlink_metadata(&cached).is_ok();
    let (mut snapshot, _, replace) = install_cache_plan(&resolved, id, &new).map_err(|message| (message, "invalid_entry"))?;
    if refresh && cache_existed && !replace {
        return Err(("Cannot safely refresh a cache used by an installed plugin".into(), "update_failed"));
    }
    let mut cache = cache_copy(&resolved, &new, replace).map_err(|message| (message, "update_failed"))?;
    let publication = (|| -> std::result::Result<(), String> {
        capture_installed_manifest(&mut snapshot, cache.candidate(), &resolved.market, id)?;
        let mut updated = ordered_record(&record);
        if let Some(object) = updated.as_object_mut() {
            object.insert("installPath".into(), json!(cache.path.display().to_string()));
            object.insert("version".into(), json!(new));
            object.insert("lastUpdated".into(), json!(now_iso()));
            object.shift_remove("catalogDependencies");
            if let Some(sha) = &resolved.commit { object.insert("gitCommitSha".into(), json!(sha)); }
            // The tag a pin picked is the version constraint checks read.
            if tagged.is_some() { object.insert("resolvedVersion".into(), json!(new)); } else { object.shift_remove("resolvedVersion"); }
            match entry_declarations(&resolved.entry) {
                Some(declared) => { object.insert(DECLARATIONS.into(), declared); }
                None => { object.shift_remove(DECLARATIONS); }
            }
            record_command_source(object, &resolved);
            match crate::listed_copy_proof::earn(id, cache.candidate(), &cache.path) {
                Some(hash) => { object.insert("copyHash".into(), json!(hash)); }
                None if record.get("installPath") != Some(&json!(cache.path.display().to_string())) => { object.shift_remove("copyHash"); }
                None => {}
            }
        }
        save_snapshot(id, &updated, &snapshot, &[], cache.staged.is_some())?;
        cache.publish()?;
        if let Some(slot) = installed.get_mut(id).and_then(Value::as_array_mut).and_then(|records| records.get_mut(position)) {
            *slot = updated;
        }
        commit(&[stage_installed_from(installed, None, registry_before).map_err(|error| error.to_string())?]).map_err(|error| error.to_string())
    })();
    if let Err(message) = publication { return Err((cache.abort(message), "update_failed")); }
    let warning = cache.commit(&resolved).err();
    if let Some(old_path) = record.get("installPath").and_then(Value::as_str) {
        mark_orphaned(old_path, installed);
    }
    Ok(RecordUpdate::Updated { new, refresh, warning, held, note, tagged })
}

pub fn run(sub: &str, args: &[String]) -> Option<Result<i32>> {
    if !matches!(sub, "install" | "i" | "prune" | "autoremove" | "uninstall" | "remove" | "enable" | "disable" | "update") {
        return None;
    }
    Some((|| {
        let _lock = lock_plugin_state()?;
        match sub {
            "install" | "i" => install(args),
            "prune" | "autoremove" => prune(args),
            "uninstall" | "remove" => uninstall(args),
            "enable" => toggle(args, true),
            "disable" => toggle(args, false),
            "update" => update(args),
            _ => Ok(1),
        }
    })())
}

#[derive(Clone, Default)]
pub struct ListedPlugin {
    pub name: String,
    pub display_name: Option<String>,
    pub market: String,
    pub description: String,
    pub version: Option<String>,
    pub author: Option<String>,
    pub homepage: Option<String>,
    pub remote: bool,
    pub repository: Option<ListedRepository>,
}

#[derive(Clone)]
pub struct ListedRepository {
    pub url: String,
    pub github: bool,
    pub folder: Option<String>,
    pub commit: Option<String>,
}

impl ListedPlugin {
    pub(crate) fn title(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.name)
    }

    pub fn id(&self) -> String {
        format!("{}@{}", self.name, self.market)
    }
}

pub struct KnownMarket {
    pub name: String,
    pub origin: String,
    pub plugins: Vec<ListedPlugin>,
    pub updated: String,
    pub failure: Option<String>,
}

pub struct InstalledPlugin {
    pub id: String,
    pub name: String,
    pub market: String,
    pub scope: String,
    pub version: String,
    pub description: String,
    pub author: Option<String>,
    pub enabled: bool,
    pub installed_at: String,
    pub root: PathBuf,
    pub components: Vec<(&'static str, Vec<String>)>,
    pub options: Map<String, Value>,
    pub used_by: Vec<String>,
    /// Its marketplace listing changed since it was installed or updated, and
    /// the changes wait for a new version or a reinstall.
    pub listing_held: bool,
}

/// The line `/plugin` shows for a plugin whose listing changes are held.
pub const LISTING_HELD: &str = "Its marketplace listing changed. They arrive with the next version. To take them now, if you trust them, uninstall and reinstall";

const DECLARATIONS_LIMIT: usize = 64 * 1024;
const DECLARATIONS: &str = "entryDeclarations";

fn listing_metadata(key: &str) -> bool {
    matches!(key, "name" | "displayName" | "description" | "version" | "author" | "homepage" | "repository" | "license" | "keywords" | "category")
}

/// Pin runtime declarations, not the catalog copy shown by `plugin details`.
fn entry_declarations(entry: &Value) -> Option<Value> {
    let object = entry.as_object()?;
    let mut pinned: Map<String, Value> = object.iter()
        .filter(|(key, _)| !listing_metadata(key) && !matches!(key.as_str(), "source" | "strict" | "sourceIsExternal" | "relativeSource"))
        .map(|(key, value)| (key.clone(), value.clone())).collect();
    if let Some(servers) = pinned.get_mut("mcpServers").and_then(Value::as_object_mut) {
        for server in servers.values_mut().filter_map(Value::as_object_mut) {
            if server.contains_key("command") && !server.contains_key("args") {
                server.insert("args".into(), json!([]));
            }
        }
    }
    pinned.insert("strict".into(), Value::Bool(object.get("strict").and_then(Value::as_bool).unwrap_or(true)));
    match object.get("source") {
        Some(Value::String(path)) => {
            pinned.insert("relativeSource".into(), json!(path));
        }
        Some(_) => {
            pinned.insert("sourceIsExternal".into(), Value::Bool(true));
        }
        None => {}
    }
    let text = serde_json::to_string(&pinned).ok()?;
    if text.len() > DECLARATIONS_LIMIT {
        return Some(json!({"metadata": {"digest": sha256_hex(&text)}}));
    }
    Some(Value::Object(pinned))
}

/// A marketplace whose listing edits reach installed plugins right away: an
/// official one, or one the organization's settings list.
fn listing_follows_live(market: &str) -> bool {
    official_market(market)
        || market == DIRECTORY
        || crate::managed_settings::resolve().is_some_and(|policy| declares_marketplace(&policy, market))
}

// Runtime component loading and the details panel must agree on which
// declarations the installation approved. A digest is not a live grant.
enum Approved<'a> {
    Live(&'a Value),
    Pinned(&'a Value),
}

fn approved_declarations<'a>(market: &str, record: &'a Value, live: impl FnOnce() -> Option<&'a Value>) -> Option<Approved<'a>> {
    let Some(pinned) = record.get(DECLARATIONS).filter(|v| v.is_object() && !listing_follows_live(market)) else {
        return live().map(Approved::Live);
    };
    let Some(digest) = pinned.get("metadata").and_then(|m| m.get("digest")) else { return Some(Approved::Pinned(pinned)) };
    let entry = live()?;
    (entry_declarations(entry)?.get("metadata")?.get("digest")? == digest).then_some(Approved::Live(entry))
}

/// The marketplace entry an installed record shows: what was declared when it
/// was installed or updated, for a third-party marketplace; the live listing
/// for an official or organization-listed one, or a record from before
/// declarations were kept.
fn listed_entry(market: &str, record: &Value, live: Option<&Value>) -> Option<Value> {
    let pinned = match approved_declarations(market, record, || live)? {
        Approved::Live(entry) => return Some(entry.clone()),
        Approved::Pinned(entry) => entry.as_object()?,
    };
    let mut entry: Map<String, Value> = pinned.iter()
        .filter(|(key, _)| !listing_metadata(key) && !matches!(key.as_str(), "relativeSource" | "sourceIsExternal"))
        .map(|(key, value)| (key.clone(), value.clone())).collect();
    if let Some(live) = live.and_then(Value::as_object) {
        entry.extend(live.iter().filter(|(key, _)| listing_metadata(key)).map(|(key, value)| (key.clone(), value.clone())));
    }
    Some(Value::Object(entry))
}

/// Whether the live listing differs from what the record pinned.
fn listing_held(market: &str, record: &Value, live: Option<&Value>) -> bool {
    if listing_follows_live(market) {
        return false;
    }
    match (record.get(DECLARATIONS), live.and_then(entry_declarations)) {
        (Some(pinned), Some(current)) => *pinned != current,
        _ => false,
    }
}

pub(crate) fn short_date(iso: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(iso)
        .map(|stamp| stamp.with_timezone(&chrono::Local).format("%-m/%-d/%Y").to_string())
        .unwrap_or_default()
}

fn origin_of(entry: &Value) -> String {
    let source = entry.get("source").cloned().unwrap_or(Value::Null);
    let text = |key: &str| source.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    match source.get("source").and_then(Value::as_str) {
        Some("directory" | "file") => text("path"),
        Some("github") => text("repo"),
        _ => text("url"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgumentCompletion {
    pub value: String,
    pub description: String,
    pub is_final: bool,
}

fn completion(value: impl Into<String>, description: impl Into<String>, is_final: bool) -> ArgumentCompletion {
    ArgumentCompletion { value: value.into(), description: description.into(), is_final }
}

fn rank_completions(candidates: Vec<ArgumentCompletion>, typed: &str) -> Vec<ArgumentCompletion> {
    if typed.is_empty() {
        return candidates;
    }
    let typed = typed.to_lowercase();
    let (leading, inner): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .filter(|candidate| candidate.value.to_lowercase().contains(&typed))
        .partition(|candidate| candidate.value.to_lowercase().starts_with(&typed));
    leading.into_iter().chain(inner).collect()
}

pub fn plugin_argument_completions(args: &[&str], typed: &str, directory: bool, stats: bool) -> Vec<ArgumentCompletion> {
    if args.is_empty() {
        let mut rows = vec![
            completion("list", "List installed plugins", true),
            completion("enable", "Turn on an installed plugin", false),
            completion("disable", "Turn off an installed plugin", false),
            completion("install", "Install a plugin from a marketplace", false),
            completion("uninstall", "Remove an installed plugin", false),
            completion("marketplace", "Manage plugin marketplaces", false),
        ];
        if directory {
            rows.push(completion("directory", "Search the Anthropic Directory in Discover", false));
        }
        if stats {
            rows.push(completion("stats", "Show skill usage and context costs", true));
        }
        return rank_completions(rows, typed);
    }
    let verb = args[0].to_lowercase();
    let by_value = |left: &ArgumentCompletion, right: &ArgumentCompletion| left.value.to_lowercase().cmp(&right.value.to_lowercase());
    if args.len() == 1 {
        return match verb.as_str() {
            "enable" | "disable" | "uninstall" => {
                let mut seen = HashMap::<String, (bool, Option<String>)>::new();
                for plugin in installed_plugins() {
                    let entry = seen.entry(plugin.id.clone()).or_insert((false, None));
                    entry.0 |= plugin.enabled;
                    if entry.1.is_none() && !plugin.version.is_empty() && plugin.version != "unknown" {
                        entry.1 = Some(plugin.version.clone());
                    }
                }
                let mut rows: Vec<ArgumentCompletion> = seen
                    .into_iter()
                    .filter(|(_, (enabled, _))| verb == "uninstall" || *enabled == (verb == "disable"))
                    .map(|(id, (_, version))| completion(id, version.map(|version| format!("v{version}")).unwrap_or_default(), true))
                    .collect();
                rows.sort_by(by_value);
                rank_completions(rows, typed)
            }
            "install" | "i" => {
                if typed.contains('/') || typed.contains('\\') {
                    return Vec::new();
                }
                let installed: HashSet<String> = installed_plugins().into_iter().map(|plugin| plugin.id).collect();
                let mut rows: Vec<ArgumentCompletion> = known_markets()
                    .into_iter()
                    .flat_map(|market| market.plugins)
                    .map(|plugin| (format!("{}@{}", plugin.name, plugin.market), plugin.description))
                    .filter(|(id, _)| !installed.contains(id) && !install_policy::blocked(id))
                    .map(|(id, description)| completion(id, description, true))
                    .collect();
                rows.sort_by(by_value);
                rank_completions(rows, typed)
            }
            "list" | "ls" => rank_completions(vec![
                completion("--enabled", "Show only plugins that are on", true),
                completion("--disabled", "Show only plugins that are off", true),
            ], typed),
            "marketplace" | "market" => rank_completions(vec![
                completion("add", "Add a marketplace from a URL or path", false),
                completion("remove", "Remove a known marketplace", false),
                completion("update", "Refresh a marketplace from its source", false),
                completion("list", "List known marketplaces", true),
            ], typed),
            _ => Vec::new(),
        };
    }
    if args.len() == 2 && !typed.is_empty() && matches!(verb.as_str(), "install" | "i") && !args[1].contains('@') {
        return rank_completions(vec![completion("--marketplace", "Install from a marketplace source, adding it first", false)], typed);
    }
    if args.len() == 2 && matches!(verb.as_str(), "marketplace" | "market") && matches!(args[1].to_lowercase().as_str(), "remove" | "rm" | "update") {
        let mut rows: Vec<ArgumentCompletion> = known_markets().into_iter().map(|market| completion(market.name, market.origin, true)).collect();
        rows.sort_by(by_value);
        return rank_completions(rows, typed);
    }
    Vec::new()
}

fn listing_web_url(value: &Value) -> Option<String> {
    let url = reqwest::Url::parse(value.as_str()?).ok()?;
    (matches!(url.scheme(), "http" | "https") && url.username().is_empty() && url.password().is_none()).then(|| url.into())
}

fn listed_repository(source: &Value) -> Option<ListedRepository> {
    let github = source["source"] == "github";
    let url = if github {
        let repo = github_repo(source["repo"].as_str()?)?;
        format!("https://github.com/{repo}")
    } else {
        let mut url = listing_web_url(&source["url"])?;
        if url.ends_with(".git") {
            url.truncate(url.len() - 4);
        }
        url
    };
    Some(ListedRepository {
        url,
        github,
        folder: source["path"].as_str().map(str::to_owned),
        commit: source["sha"].as_str().map(str::to_owned),
    })
}

fn listed_plugins(name: &str, manifest: &Value) -> Vec<ListedPlugin> {
    let Some(plugins) = manifest["plugins"].as_array() else { return Vec::new() };
    let mut listed: Vec<_> = plugins.iter().filter_map(|plugin| {
        let text = |key: &str| plugin.get(key).and_then(Value::as_str).map(str::to_string);
        let source = &plugin["source"];
        Some(ListedPlugin {
            name: text("name")?,
            display_name: text("displayName").filter(|title| !title.is_empty()),
            market: name.into(),
            description: text("description").unwrap_or_default(),
            version: text("version"),
            author: plugin.pointer("/author/name").and_then(Value::as_str).map(str::to_string),
            homepage: listing_web_url(&plugin["homepage"]),
            remote: source.is_object(),
            repository: listed_repository(source),
        })
    }).collect();
    listed.sort_by(|a, b| a.title().cmp(b.title()));
    listed
}

pub(crate) fn panel_directory(failure: Option<String>) -> KnownMarket {
    let manifest = hosted::directory_marketplace();
    KnownMarket {
        name: DIRECTORY.into(),
        origin: "Built in".into(),
        plugins: manifest.as_ref().map(|m| listed_plugins(DIRECTORY, m)).unwrap_or_default(),
        updated: hosted::directory_entry()["lastUpdated"].as_str().unwrap_or_default().into(),
        failure,
    }
}

pub fn known_markets() -> Vec<KnownMarket> {
    read_known().into_iter().map(|(name, entry)| {
        let (plugins, failure) = match load_manifest_file(&manifest_path(&entry)) {
            Ok(manifest) => (listed_plugins(&name, &manifest), None),
            Err(error) => (Vec::new(), Some(error)),
        };
        KnownMarket {
            name,
            origin: origin_of(&entry),
            plugins,
            updated: entry["lastUpdated"].as_str().unwrap_or_default().into(),
            failure,
        }
    }).collect()
}

fn markdown_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "md") {
                path.file_stem().map(|stem| stem.to_string_lossy().into_owned())
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

fn components_of(root: &Path) -> Vec<(&'static str, Vec<String>)> {
    let mut out = Vec::new();
    let commands = markdown_names(&root.join("commands"));
    if !commands.is_empty() {
        out.push(("Commands", commands));
    }
    let agents = markdown_names(&root.join("agents"));
    if !agents.is_empty() {
        out.push(("Agents", agents));
    }
    let mut skills: Vec<String> = std::fs::read_dir(root.join("skills"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.path().join("SKILL.md").is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    skills.sort();
    if !skills.is_empty() {
        out.push(("Skills", skills));
    }
    let hooks = read_object(&root.join("hooks").join("hooks.json"));
    if let Some(Value::Object(events)) = hooks.get("hooks") {
        let events: Vec<String> = events.keys().cloned().collect();
        if !events.is_empty() {
            out.push(("Hooks", events));
        }
    }
    out
}

pub(crate) fn display_manifest(plugin_json: Option<Map<String, Value>>, entry: Option<&Value>) -> Map<String, Value> {
    let Some(entry) = entry.and_then(Value::as_object) else { return plugin_json.unwrap_or_default() };
    let Some(mut manifest) = plugin_json else {
        let mut manifest = entry.clone();
        for key in ["id", "source", "strict"] {
            manifest.shift_remove(key);
        }
        return manifest;
    };
    let filled = |value: Option<&Value>| value.and_then(Value::as_str).is_some_and(|text| !clean_text(text).trim().is_empty());
    for key in ["displayName", "description"] {
        if filled(entry.get(key)) {
            manifest.insert(key.into(), entry[key].clone());
        }
    }
    if let Some(author) = entry.get("author").filter(|author| filled(author.get("name"))) {
        manifest.insert("author".into(), author.clone());
    }
    for key in ["homepage", "repository", "license"] {
        if filled(entry.get(key)) {
            manifest.insert(key.into(), entry[key].clone());
        }
    }
    if let Some(keywords) = entry.get("keywords").filter(|keywords| keywords.as_array().is_some_and(|list| !list.is_empty())) {
        manifest.insert("keywords".into(), keywords.clone());
    }
    manifest
}

fn own_manifest(root: &Path) -> Option<Map<String, Value>> {
    let path = root.join(".claude-plugin").join("plugin.json");
    path.is_file().then(|| read_object(&path))
}

pub fn installed_plugins() -> Vec<InstalledPlugin> {
    let cwd = cwd();
    let catalogs: HashMap<String, Value> = read_known().iter().filter_map(|(name, entry)| Some((name.clone(), known_manifest(entry)?))).collect();
    let mut out = Vec::new();
    for (id, records) in read_installed() {
        let (name, market) = id.rsplit_once('@').map(|(n, m)| (n.to_string(), m.to_string())).unwrap_or((id.clone(), String::new()));
        let live = catalogs
            .get(&market)
            .and_then(|catalog| catalog.get("plugins")?.as_array()?.iter().find(|plugin| plugin.get("name").and_then(Value::as_str) == Some(name.as_str())));
        for record in records.as_array().into_iter().flatten() {
            let entry = listed_entry(&market, record, live);
            let entry = entry.as_ref();
            let text = |key: &str| record.get(key).and_then(Value::as_str).unwrap_or("").to_string();
            let scope = text("scope");
            if let Some(project) = record.get("projectPath").and_then(Value::as_str) {
                if Path::new(project) != cwd {
                    continue;
                }
            }
            let root = load_root(&id, Path::new(&text("installPath")));
            let manifest = display_manifest(own_manifest(&root), entry);
            let field = |key: &str| manifest.get(key).and_then(Value::as_str).map(str::to_string);
            out.push(InstalledPlugin {
                id: id.clone(),
                name: name.clone(),
                market: market.clone(),
                enabled: effective(&id, &cwd).unwrap_or(true),
                scope,
                version: text("version"),
                description: field("description").unwrap_or_default(),
                author: manifest.get("author").and_then(|author| author.get("name")).and_then(Value::as_str).map(str::to_string),
                installed_at: text("installedAt"),
                components: components_of(&root),
                options: configure_options(&manifest, &root),
                used_by: crate::mods::used_by(&id),
                listing_held: listing_held(&market, record, live),
                root,
            });
        }
    }
    out.sort_by_key(|plugin| rank(&plugin.scope));
    out
}

pub fn panel_install(id: &str, scope: &str) -> std::result::Result<String, String> {
    let _lock = lock_plugin_state().map_err(|error| error.to_string())?;
    if install_policy::blocked(id) { return Err(format!("Plugin \"{id}\" is blocked by your organization's policy and cannot be installed")); }
    install_core(id, scope).map(|(_, message, _)| message).map_err(|(message, _)| message)
}

pub fn panel_command_sourced(id: &str) -> bool {
    catalog_entry(id).is_some_and(|found| found.entry["source"]["source"].as_str() == Some("command"))
}

pub fn installed_root(id: &str) -> Option<PathBuf> {
    read_installed().get(id)?.as_array()?.iter().find_map(|record| record.get("installPath")?.as_str().map(PathBuf::from))
}

pub fn panel_set_enabled(id: &str, scope: &str, enabled: bool) -> std::io::Result<()> {
    let _lock = lock_plugin_state()?;
    let cwd = cwd();
    edit_enabled(scope, &cwd, |table| {
        table.insert(id.to_string(), Value::Bool(enabled));
    })
}

pub fn panel_directory_add(input: &str) -> Option<std::result::Result<(bool, String), String>> {
    if !input.trim().eq_ignore_ascii_case(DIRECTORY) {
        return None;
    }
    Some(match hosted::directory_state() {
        DirectoryState::Unavailable => Err(format!("The {DIRECTORY_TITLE} isn't available in this session.")),
        DirectoryState::Off => match hosted::set_directory_enabled(true) {
            Ok(()) => Ok((true, format!("{DIRECTORY_TITLE} is on. Its plugins are back in /plugin \u{2192} Discover."))),
            Err(error) => Err(format!("Error: {}", display_text(&error.to_string(), 300))),
        },
        DirectoryState::On => {
            hosted::keep_directory_choice(true);
            Ok((false, format!("{DIRECTORY_TITLE} is already on")))
        }
    })
}

pub fn installed_globally(id: &str) -> bool {
    let installed = read_installed();
    let global = installed.get(id).and_then(Value::as_array).is_some_and(|records| {
        records.iter().any(|record| matches!(record.get("scope").and_then(Value::as_str), Some("user" | "managed")))
    });
    global && effective(id, &cwd()).is_some()
}

pub fn enabled_in_project(id: &str) -> bool {
    read_settings("project", &cwd())
        .and_then(|settings| settings.get("enabledPlugins")?.get(id)?.as_bool())
        == Some(true)
}

pub fn panel_toggle(id: &str, enable: bool) -> std::result::Result<(), String> {
    let _lock = lock_plugin_state().map_err(|error| error.to_string())?;
    let cwd = cwd();
    let verb = if enable { "enable" } else { "disable" };
    let (id, scope) = find_in_settings(id, &cwd).unwrap_or_else(|| (id.to_string(), "user"));
    if effective(&id, &cwd).unwrap_or(true) == enable {
        return Err(format!("Plugin \"{id}\" is already {verb}d"));
    }
    edit_enabled(scope, &cwd, |table| {
        table.insert(id.clone(), Value::Bool(enable));
    })
    .map_err(|error| error.to_string())
}

/// What `/plugin` shows after an uninstall: its result line, whether the data
/// folder stayed, and the warning when saved options or secrets may remain.
pub struct PanelUninstalled {
    pub line: String,
    pub data_kept: bool,
    pub warning: Option<String>,
}

pub fn panel_uninstall(id: &str, scope: &str, keep: bool) -> std::result::Result<PanelUninstalled, String> {
    let _lock = lock_plugin_state().map_err(|error| error.to_string())?;
    match uninstall_core(id, scope, keep, true) {
        Ok(Ok(done)) => Ok(PanelUninstalled {
            warning: done.options_left.map(|left| options_left_warning(&done.id, &left, done.data_kept)),
            line: done.message,
            data_kept: done.data_kept,
        }),
        Ok(Err((message, _))) => Err(message),
        Err(error) => Err(error.to_string()),
    }
}

pub fn panel_forget_project_setting(id: &str) -> std::result::Result<(), String> {
    let _lock = lock_plugin_state().map_err(|error| error.to_string())?;
    let cwd = cwd();
    edit_enabled("project", &cwd, |table| {
        table.shift_remove(id);
    })
    .map_err(|error| error.to_string())
}

pub fn plugin_data_size(id: &str) -> Option<u64> {
    fn walk(dir: &Path) -> u64 {
        std::fs::read_dir(dir).into_iter().flatten().flatten().map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => walk(&entry.path()),
            _ => entry.metadata().map(|meta| meta.len()).unwrap_or(0),
        }).sum()
    }
    Some(walk(&crate::plugin_hooks::data_dir(id))).filter(|bytes| *bytes > 0)
}

pub fn plugin_data_path(id: &str) -> String {
    crate::plugin_hooks::data_dir(id).display().to_string()
}

pub fn panel_remove_marketplace(name: &str) -> std::result::Result<(), String> {
    let run = || -> Result<Option<std::result::Result<Vec<String>, String>>> {
        let _lock = lock_plugin_state()?;
        let cwd = cwd();
        let (known_before, known) = load_object(&known_path())?;
        let declared = SCOPES.iter().any(|scope| {
            read_settings(scope, &cwd).is_some_and(|settings| settings.get("extraKnownMarketplaces").and_then(|extra| extra.get(name)).is_some())
        });
        let hosted_source = (!known.contains_key(name)).then(|| hosted::registry().get(name).map(|entry| entry["source"].clone())).flatten();
        remove_marketplace(name, known_before, known, declared, hosted_source.as_ref(), &cwd)
    };
    match run() {
        Ok(Some(Ok(_))) => Ok(()),
        Ok(Some(Err(message))) => Err(message),
        Ok(None) => Err(format!("Marketplace '{name}' not found")),
        Err(error) => Err(error.to_string()),
    }
}

pub fn panel_update_marketplace(name: &str) -> std::result::Result<(), String> {
    let _lock = lock_plugin_state().map_err(|error| error.to_string())?;
    update_marketplace_held(name)
}

fn update_marketplace_held(name: &str) -> std::result::Result<(), String> {
    let (known_before, mut known) = load_object(&known_path()).map_err(|error| error.to_string())?;
    if !known.contains_key(name) {
        let merged = hosted::with_hosted(known);
        return match merged.get(name).filter(|entry| hosted::is_hosted(entry)) {
            Some(entry) => hosted::refresh(name, &entry["source"], false),
            None => Err(format!("Marketplace '{name}' not found")),
        };
    }
    let (_, stage) = refresh_marketplace(name, &mut known)?;
    commit_marketplaces(stage.into_iter().collect(), &[Staged { path: known_path(), before: known_before, after: pretty(&Value::Object(known)).into_bytes() }])
}

pub struct PanelAdded {
    pub name: String,
    pub passes: String,
    pub notes: Vec<String>,
}

pub fn panel_add_marketplace(arg: &str, confirmed: bool, cli: bool) -> std::result::Result<PanelAdded, String> {
    let _lock = lock_plugin_state().map_err(|error| error.to_string())?;
    let added = match add_core(arg, "user", false, false, &[]) {
        Ok(added) => added,
        Err(AddError::Source(message) | AddError::Scope(message) | AddError::Failed(message) | AddError::Collision(message)) => return Err(message),
    };
    let notes = match (&added.previous, added.same) {
        (Some(previous), false) => {
            let (was, now) = (previous.shown(), added.source.shown());
            let first = if was == now {
                format!("Marketplace '{}' was already added from a different source and now points at the new one.", added.name)
            } else {
                format!("Marketplace '{}' was already added from {was} and now points at {now}.", added.name)
            };
            let undo = match previous {
                Source::Directory(_) | Source::File(_) => " To undo, add the previous source again.".to_string(),
                _ => format!(
                    " To undo, remove '{}' from extraKnownMarketplaces in {}, then add the previous source again.",
                    added.name,
                    shown_path(&settings_path("user", &cwd()))
                ),
            };
            vec![first, format!("Plugins already installed from it now update from the new source.{undo}")]
        }
        _ => Vec::new(),
    };
    let passes = if confirmed { String::new() } else { Passes::run(cli).added_text() };
    Ok(PanelAdded { name: added.name, passes, notes })
}

pub(crate) fn reload_passes() -> Passes {
    let lock = if plugins_dir().is_dir() { lock_plugin_state().ok() } else { None };
    match lock {
        Some(_lock) => Passes::run(true),
        None => Passes { resolved: Vec::new(), walk: optional::Walk::default() },
    }
}

pub(crate) struct CacheImpact {
    pub(crate) added: Vec<String>,
    pub(crate) removed: Vec<String>,
    pub(crate) lsp_tool_change: Option<&'static str>,
    pub(crate) would_invalidate: bool,
}

pub(crate) fn reload_cache_impact(cwd: &Path) -> CacheImpact {
    crate::listing_watch::invalidate();
    let plugin_server = |name: &str| crate::mcp::server_config(name).is_some_and(|config| config.plugin_source.is_some());
    let now: std::collections::BTreeSet<String> = crate::mcp::status_rows().iter()
        .filter_map(|row| row.get("name").and_then(Value::as_str).map(str::to_string))
        .filter(|name| plugin_server(name))
        .collect();
    let next: std::collections::BTreeSet<String> = crate::mcp::load_servers(cwd, &[]).into_iter()
        .filter(|(_, config)| config.plugin_source.is_some())
        .map(|(name, _)| name)
        .collect();
    let added: Vec<String> = next.difference(&now).cloned().collect();
    let removed: Vec<String> = now.difference(&next).cloned().collect();
    let tool_search = !crate::tools::inline_deferred();
    let produced = crate::api::produced_output();
    let lsp_tool_change = if !tool_search && produced && !crate::config::safe_mode() && !crate::config::bare_session() {
        let probe = if crate::lsp::deferred_to_remote_host() { LspProbe::default() } else { LspProbe::of(cwd) };
        probe.change(crate::lsp::has_ever_connected())
    } else {
        None
    };
    let would_invalidate = (!added.is_empty() || !removed.is_empty() || lsp_tool_change.is_some()) && !tool_search && produced;
    CacheImpact { added, removed, lsp_tool_change, would_invalidate }
}

#[derive(Default)]
struct LspProbe {
    has_servers: bool,
    loader_failed: bool,
    loader_failed_apply_healable: bool,
    derivation_failed: bool,
}

impl LspProbe {
    fn of(cwd: &Path) -> Self {
        let errors = app_state::load_errors(cwd);
        let loaded = crate::lsp::config::load(cwd);
        LspProbe {
            has_servers: !loaded.servers.is_empty(),
            loader_failed: errors.iter().any(app_state::apply_healable),
            loader_failed_apply_healable: errors.iter().any(app_state::apply_heals),
            derivation_failed: loaded.load_failed,
        }
    }

    fn change(&self, tool_present: bool) -> Option<&'static str> {
        if !tool_present {
            if self.has_servers {
                Some("adds")
            } else if self.loader_failed_apply_healable {
                Some("may-add")
            } else {
                None
            }
        } else if !self.has_servers && !self.derivation_failed {
            if self.loader_failed_apply_healable {
                Some("may-remove")
            } else if !self.loader_failed {
                Some("removes")
            } else {
                None
            }
        } else {
            None
        }
    }
}

impl CacheImpact {
    pub(crate) fn warning(&self, interactive: bool) -> Option<String> {
        if !self.would_invalidate {
            return None;
        }
        let changed: Vec<&String> = if interactive {
            self.added.iter().chain(&self.removed).collect()
        } else if self.lsp_tool_change.is_some() {
            Vec::new()
        } else {
            return None;
        };
        let mut parts = Vec::new();
        if !changed.is_empty() {
            let named = match changed.as_slice() {
                [one] => {
                    let server = one.split(':').skip(2).collect::<Vec<_>>().join(":");
                    display_text(if server.is_empty() { one } else { &server }, 200)
                }
                all => format!("{} MCP servers", all.len()),
            };
            parts.push(format!("changes MCP tools ({named})"));
        }
        match self.lsp_tool_change {
            Some("may-add") => parts.push("may add the LSP tool".into()),
            Some("may-remove") => parts.push("may remove the LSP tool".into()),
            Some(change) => parts.push(format!("{change} the LSP tool")),
            None => {}
        }
        Some(format!(
            "This reload {} \u{2014} your next message will re-read the whole conversation instead of using the cache. Run /reload-plugins --force to apply.",
            parts.join(" and ")
        ))
    }
}

fn shown_path(path: &Path) -> String {
    if let Ok(relative) = path.strip_prefix(cwd()) {
        if !relative.as_os_str().is_empty() {
            return relative.display().to_string();
        }
    }
    match dirs::home_dir().and_then(|home| path.strip_prefix(home).ok().map(Path::to_path_buf)) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

pub struct PanelSource {
    pub shown: String,
    pub pinned: Option<String>,
    pub known: Option<String>,
}

pub fn panel_source(input: &str) -> std::result::Result<PanelSource, String> {
    let source = match parse_source(input, &cwd()) {
        Ok(Some(source)) => source,
        Ok(None) => return Err(INVALID_SOURCE.into()),
        Err(message) => return Err(message),
    };
    let canonical = source.canonical();
    let known = read_known()
        .iter()
        .find(|(_, entry)| entry.get("source").and_then(Source::from_json).is_some_and(|known| known.canonical() == canonical))
        .map(|(name, _)| name.clone());
    let pinned = match &source {
        Source::Git { reference, .. } | Source::Github { reference, .. } => reference.clone(),
        _ => None,
    };
    Ok(PanelSource { shown: source.shown(), pinned, known })
}

pub fn panel_list_text(filter: Option<bool>) -> String {
    let installed = read_installed();
    let mut ids: Vec<&String> = installed.keys().collect();
    if ids.is_empty() {
        return "No plugins installed. Use `/plugin install` to install a plugin.".into();
    }
    ids.sort();
    let cwd = cwd();
    let mut lines = vec!["Installed plugins:".to_string()];
    for id in ids {
        let enabled = effective(id, &cwd).unwrap_or(true);
        if filter.is_some_and(|wanted| wanted != enabled) {
            continue;
        }
        let state = if enabled { format!("{TICK} enabled") } else { format!("{CROSS} disabled") };
        for record in installed[id].as_array().into_iter().flatten() {
            let text = |key: &str| record.get(key).and_then(Value::as_str).unwrap_or("").to_string();
            let scope = text("scope");
            let loaded = enabled.then(|| read_object(&load_root(id, Path::new(&text("installPath"))).join(".claude-plugin").join("plugin.json")))
                .and_then(|manifest| manifest.get("version").and_then(Value::as_str).map(str::to_string));
            let version = [Some(text("version")), loaded].into_iter().flatten().find(|version| !version.is_empty() && version != "unknown");
            let shown = match version {
                Some(version) => format!("{}, {scope}", display_text(&format!("v{version}"), 100)),
                None => scope,
            };
            lines.push(format!("  \u{2022} {id} ({shown}) {state}"));
        }
    }
    if lines.len() == 1 {
        return format!("No {} plugins.", if filter == Some(true) { "enabled" } else { "disabled" });
    }
    lines.join("\n")
}

#[cfg(test)]
mod package_source_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn archive_resolution_checks_the_exact_addresses_passed_to_the_connector() {
        let public = "93.184.216.34:443".parse().unwrap();
        let private = "192.168.1.1:443".parse().unwrap();
        let loopback = "127.0.0.1:443".parse().unwrap();
        let mapped = "[::ffff:169.254.169.254]:443".parse().unwrap();
        assert_eq!(checked_archive_addresses(vec![public, private]).unwrap(), vec![public, private]);
        assert!(checked_archive_addresses(vec![]).is_err());
        assert!(checked_archive_addresses(vec![public, loopback]).is_err());
        assert!(checked_archive_addresses(vec![mapped]).is_err());
    }

    #[test]
    fn a_configured_proxy_carries_the_archive_and_a_direct_host_is_pinned() {
        let matcher = hyper_util::client::proxy::matcher::Matcher::builder()
            .https("http://127.0.0.1:1234")
            .no("direct.example")
            .build();
        let proxied = reqwest::Url::parse("https://downloads.claude.ai/fixture.zip").unwrap();
        let direct = reqwest::Url::parse("https://direct.example/fixture.zip").unwrap();
        assert!(archive_through_proxy(&proxied, &matcher));
        assert!(!archive_through_proxy(&direct, &matcher));
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("plugin-package-test-{}", uuid::Uuid::new_v4())))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn stored_zip(name: &str, contents: &[u8], mode: u32) -> Vec<u8> {
        let mut crc = flate2::Crc::new();
        crc.update(contents);
        let mut local = Vec::new();
        local.extend_from_slice(&0x04034b50u32.to_le_bytes());
        for field in [20u16, 0, 0, 0, 0] {
            local.extend_from_slice(&field.to_le_bytes());
        }
        for field in [crc.sum(), contents.len() as u32, contents.len() as u32] {
            local.extend_from_slice(&field.to_le_bytes());
        }
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(contents);
        let directory = local.len() as u32;
        local.extend_from_slice(&0x02014b50u32.to_le_bytes());
        for field in [0x0314u16, 20, 0, 0, 0, 0] {
            local.extend_from_slice(&field.to_le_bytes());
        }
        for field in [crc.sum(), contents.len() as u32, contents.len() as u32] {
            local.extend_from_slice(&field.to_le_bytes());
        }
        for field in [name.len() as u16, 0, 0, 0, 0] {
            local.extend_from_slice(&field.to_le_bytes());
        }
        local.extend_from_slice(&(mode << 16).to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        let directory_size = local.len() as u32 - directory;
        local.extend_from_slice(&0x06054b50u32.to_le_bytes());
        for field in [0u16, 0, 1, 1] {
            local.extend_from_slice(&field.to_le_bytes());
        }
        local.extend_from_slice(&directory_size.to_le_bytes());
        local.extend_from_slice(&directory.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local
    }

    fn npm_tar(name: &str, contents: &[u8], kind: u8) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", contents.len()).as_bytes());
        header[148..156].fill(b' ');
        header[156] = kind;
        header[257..263].copy_from_slice(b"ustar\0");
        let sum = header.iter().map(|byte| *byte as usize).sum::<usize>();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut tar = header.to_vec();
        tar.extend_from_slice(contents);
        tar.resize((tar.len() + 511) / 512 * 512 + 1024, 0);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&tar).unwrap();
        gzip.finish().unwrap()
    }

    #[test]
    fn zip_bytes_extract_independently_of_filename_and_discover_one_wrapper() {
        let scratch = Scratch::new();
        let bytes = stored_zip("wrapper/.claude-plugin/plugin.json", br#"{"name":"fixture-plugin","version":"1.0.0"}"#, 0o100644);
        extract_plugin_zip(&bytes, &scratch.0).unwrap();
        assert!(!plugin_content(&scratch.0));
        assert!(plugin_content(&scratch.0.join("wrapper")));
        assert_eq!(std::fs::read(scratch.0.join("wrapper/.claude-plugin/plugin.json")).unwrap(), br#"{"name":"fixture-plugin","version":"1.0.0"}"#);
    }

    #[test]
    fn tar_bytes_are_not_accepted_as_zip() {
        let scratch = Scratch::new();
        let bytes = npm_tar("package/SKILL.md", b"synthetic fixture\n", b'0');
        assert_eq!(extract_plugin_zip(&bytes, &scratch.0).unwrap_err(), "invalid zip data");
    }

    #[test]
    fn zip_traversal_symlinks_and_checksum_corruption_are_refused() {
        for (name, mode) in [("../escaped", 0o100644), ("link", 0o120777), ("/absolute", 0o100644), ("a\\b", 0o100644)] {
            let scratch = Scratch::new();
            assert!(extract_plugin_zip(&stored_zip(name, b"synthetic fixture", mode), &scratch.0).is_err());
        }
        let scratch = Scratch::new();
        let mut bytes = stored_zip("SKILL.md", b"synthetic fixture", 0o100644);
        bytes[30 + "SKILL.md".len()] ^= 1;
        assert_eq!(extract_plugin_zip(&bytes, &scratch.0).unwrap_err(), "invalid zip data");
        assert!(!scratch.0.join("SKILL.md").exists());
    }

    #[test]
    fn npm_tarball_unpacks_below_its_top_folder_and_refuses_links() {
        let scratch = Scratch::new();
        let bytes = npm_tar("package/.claude-plugin/plugin.json", b"{\"version\":\"2.0.0\"}\n", b'0');
        assert_eq!(crate::plugin_npm::unpack(&bytes, &scratch.0).unwrap(), [".claude-plugin/plugin.json"]);
        assert_eq!(std::fs::read(scratch.0.join(".claude-plugin/plugin.json")).unwrap(), b"{\"version\":\"2.0.0\"}\n");
        assert!(!scratch.0.join("package").exists());
        for (name, kind, message) in [
            ("package/../../escaped", b'0', "The npm package was not installed: it contains an entry outside the package folder (package/../../escaped)"),
            ("package/link", b'2', "The npm package was not installed: it contains a symbolic link (package/link); links are not allowed in a plugin package"),
            ("package", b'0', "The npm package was not installed: it contains no files"),
        ] {
            let scratch = Scratch::new();
            assert_eq!(crate::plugin_npm::unpack(&npm_tar(name, b"synthetic fixture", kind), &scratch.0).unwrap_err().0, message);
        }
        let scratch = Scratch::new();
        assert_eq!(
            crate::plugin_npm::unpack(b"not gzip", &scratch.0).unwrap_err().0,
            "The npm package tarball is not valid gzip data and was not installed"
        );
    }
}

const CHARS_PER_TOKEN: f64 = 4.0;
const COMPONENT_READ_LIMIT: u64 = 1_048_576;
const DIRECTORY_MARKETPLACE: &str = "anthropic-plugin-directory";
const NOT_FOUND_HINT: &str = "Run `claude plugin list` to see installed plugins, or pass --plugin-dir <path> to load one from disk.";
const BUILTIN_HINT: &str =
    "Built-in plugins don't appear in `claude plugin list`. To see the ones available in a session, run /plugin in Claude Code and open the Installed tab.";
const STDIN_LIMIT: usize = 262_144;
const OPTION_VALUE_LIMIT: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq)]
struct TokenCost {
    always_on: f64,
    on_invoke: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct ComponentChars {
    always_on: f64,
    on_invoke: f64,
}

#[derive(Clone, Debug, PartialEq)]
struct InventoryComponent {
    name: String,
    chars: Option<ComponentChars>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct PluginInventory {
    tokens: std::collections::BTreeMap<String, TokenCost>,
    commands: Vec<InventoryComponent>,
    agents: Vec<InventoryComponent>,
    skills: Vec<InventoryComponent>,
    hooks: Vec<String>,
    mcp_servers: Vec<String>,
    lsp_servers: Vec<String>,
}

fn clean_text(text: &str) -> String {
    text.chars().map(|character| if character.is_control() { ' ' } else { character }).collect()
}

fn debug_note(message: &str) {
    crate::skills::debug_log_at("DEBUG", message);
}

fn display_name(manifest: &Value, name: &str) -> String {
    let declared = manifest
        .get("displayName")
        .and_then(Value::as_str)
        .map(|text| clean_text(text).trim().to_string())
        .filter(|text| !text.is_empty());
    let fallback = clean_text(name).trim().to_string();
    declared.or_else(|| (!fallback.is_empty()).then_some(fallback)).unwrap_or_else(|| "(unprintable plugin name)".to_string())
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

fn pad_end(text: &str, width: usize) -> String {
    let mut out = text.to_string();
    out.push_str(&" ".repeat(width.saturating_sub(utf16_len(text))));
    out
}

fn to_locale_string(value: f64) -> String {
    let rounded = value.round();
    let digits = format!("{:.0}", rounded.abs());
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    if rounded < 0.0 {
        out.insert(0, '-');
    }
    out
}

fn format_token_estimate(value: f64) -> String {
    if value < 20.0 {
        return "< 20".to_string();
    }
    format!("~{}", compact_count(((value / 10.0).round() * 10.0) as i64))
}

fn compact_count(count: i64) -> String {
    if count < 1000 {
        return count.to_string();
    }
    let mut unit = 1000i64;
    for suffix in ['k', 'm', 'b', 't'] {
        let tenths = (count * 10 + unit / 2) / unit;
        if tenths < 10_000 {
            return format!("{}.{}{suffix}", tenths / 10, tenths % 10).replacen(".0", "", 1);
        }
        unit *= 1000;
    }
    count.to_string()
}

fn scale_chars_to_tokens(chars: f64, total_chars: f64, total_tokens: Option<f64>) -> f64 {
    match total_tokens {
        Some(tokens) if total_chars > 0.0 => (chars / total_chars * tokens).round(),
        _ => (chars / CHARS_PER_TOKEN).round(),
    }
}

fn find_installed(id: &str) -> Option<InstalledPlugin> {
    installed_plugins().into_iter().find(|plugin| plugin.id == id)
}

fn is_builtin(id: &str) -> bool {
    config::BUILTIN_PLUGINS.contains(&id) || id.ends_with("@builtin")
}

fn builtin_plugin(id: &str) -> Option<&'static builtin::BuiltIn> {
    id.strip_suffix("@builtin").and_then(builtin::find).filter(|built| built.is_available(false))
}

fn builtin_details_report(built: &builtin::BuiltIn) -> Vec<String> {
    let manifest = json!({"name": built.name, "description": built.description});
    details_report(built.name, &built.id(), &PluginInventory::default(), &manifest, None)
}

fn read_capped(path: &Path) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(COMPONENT_READ_LIMIT).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn manifest_paths(root: &Path, value: Option<&Value>) -> Vec<PathBuf> {
    match value {
        Some(Value::String(path)) => vec![root.join(path)],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(|path| root.join(path)).collect(),
        _ => Vec::new(),
    }
}

fn markdown_components(folders: &[PathBuf], files_too: bool) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for folder in folders {
        let mut files: Vec<PathBuf> = match std::fs::read_dir(folder) {
            Ok(entries) => entries
                .flatten()
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                .map(|entry| entry.path())
                .collect(),
            Err(_) if files_too && folder.is_file() => vec![folder.clone()],
            Err(_) => continue,
        };
        files.sort();
        let real = crate::platform::canonicalize(folder).unwrap_or_else(|_| folder.clone());
        for file in files {
            if file.extension().and_then(|ext| ext.to_str()) != Some("md") {
                continue;
            }
            let key = if &file == folder { real.clone() } else { real.join(file.file_name().unwrap_or_default()) };
            if !seen.insert(key) {
                continue;
            }
            let name = file.file_stem().and_then(|stem| stem.to_str()).unwrap_or("").to_string();
            out.push((name, file));
        }
    }
    out
}

fn skill_components(folders: &[PathBuf], plugin_name: &str) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |name: String, path: PathBuf, out: &mut Vec<(String, PathBuf)>| {
        let resolved = std::path::absolute(&path).unwrap_or_else(|_| path.clone());
        if seen.insert(resolved) {
            out.push((name, path));
        }
    };
    for folder in folders {
        let own = folder.join("SKILL.md");
        if own.is_file() {
            let declared = read_capped(&own)
                .ok()
                .and_then(|text| crate::skills::split_frontmatter(&text).0.get("name").map(|name| name.trim().to_string()))
                .unwrap_or_default();
            let declared = declared.strip_prefix(&format!("{plugin_name}:")).map(str::to_string).unwrap_or(declared);
            let name = if declared.is_empty() { folder.file_name().and_then(|name| name.to_str()).unwrap_or("").to_string() } else { declared };
            add(name, folder.clone(), &mut out);
            continue;
        }
        let Ok(entries) = std::fs::read_dir(folder) else { continue };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir() || kind.is_symlink()) {
                continue;
            }
            if entry.path().join("SKILL.md").is_file() {
                add(entry.file_name().to_string_lossy().into_owned(), entry.path(), &mut out);
            }
        }
    }
    out
}

fn json_keys(path: &Path) -> Vec<String> {
    let Ok(Value::Object(object)) = read_capped(path).map(|text| serde_json::from_str::<Value>(&text).unwrap_or(Value::Null)) else {
        return Vec::new();
    };
    match object.get("mcpServers") {
        Some(Value::Object(servers)) => servers.keys().cloned().collect(),
        _ => object.keys().cloned().collect(),
    }
}

fn object_keys(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Object(object)) => object.keys().cloned().collect(),
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_object).flat_map(|object| object.keys().cloned()).collect(),
        _ => Vec::new(),
    }
}

fn unique(names: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    names.into_iter().filter(|name| seen.insert(name.clone())).collect()
}

fn hook_events(root: &Path, manifest: &Value) -> Vec<String> {
    let mut events = Vec::new();
    let mut take = |config: &Value| {
        if let Some(hooks) = config.get("hooks").and_then(Value::as_object) {
            events.extend(hooks.keys().cloned());
        }
    };
    let default = root.join("hooks").join("hooks.json");
    if let Ok(text) = read_capped(&default) {
        take(&serde_json::from_str(&text).unwrap_or(Value::Null));
    }
    match manifest.get("hooks") {
        Some(inline @ Value::Object(_)) => take(inline),
        other => {
            for path in manifest_paths(root, other) {
                if path != default {
                    if let Ok(text) = read_capped(&path) {
                        take(&serde_json::from_str(&text).unwrap_or(Value::Null));
                    }
                }
            }
        }
    }
    unique(events)
}

fn mcp_server_names(root: &Path, manifest: &Value) -> Vec<String> {
    let mut names = json_keys(&root.join(".mcp.json"));
    let entries: Vec<&Value> = match manifest.get("mcpServers") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(value) => vec![value],
        None => Vec::new(),
    };
    for entry in entries {
        match entry {
            Value::String(path) => {
                let bundle = path.ends_with(".mcpb") || path.ends_with(".dxt");
                let remote = path.starts_with("http://") || path.starts_with("https://");
                if !bundle && !remote {
                    names.extend(json_keys(&root.join(path)));
                }
            }
            other => names.extend(object_keys(Some(other))),
        }
    }
    unique(names)
}

fn lsp_server_names(root: &Path, manifest: &Value) -> Vec<String> {
    let mut names = match read_capped(&root.join(".lsp.json")).map(|text| serde_json::from_str::<Value>(&text).unwrap_or(Value::Null)) {
        Ok(Value::Object(object)) => object.keys().cloned().collect(),
        _ => Vec::new(),
    };
    names.extend(object_keys(manifest.get("lspServers")));
    unique(names)
}

fn first_line_summary(content: &str, fallback: &str) -> String {
    for line in content.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let heading = regex::Regex::new(r"^#+\s+(\S.*)$").expect("valid regex");
        let text = heading.captures(line).map_or(line.to_string(), |captures| captures[1].to_string());
        let units: Vec<u16> = text.encode_utf16().collect();
        return if units.len() > 100 { format!("{}...", String::from_utf16_lossy(&units[..97])) } else { text };
    }
    fallback.to_string()
}

#[derive(Default)]
struct CountText {
    listing: String,
    bodies: String,
}

impl CountText {
    async fn measure(self) -> Option<(String, TokenCost)> {
        if self.listing.is_empty() && self.bodies.is_empty() {
            return None;
        }
        let settings = config::load_settings(&cwd(), None, None, false).merged;
        let model = std::env::var("ANTHROPIC_MODEL").ok().filter(|s| !s.is_empty())
            .or_else(|| settings.model.clone())
            .map(|s| crate::requested_model_id(&s))
            .unwrap_or_else(crate::agent::default_model);
        let model = model.strip_suffix("[1m]").unwrap_or(&model);
        let client = crate::api::ApiClient::from_settings(&settings, Some(model), false).ok()?;
        let (always_on, on_invoke) = client.plugin_token_counts(model, self.listing, self.bodies).await?;
        Some((model.to_owned(), TokenCost { always_on: always_on as f64, on_invoke: on_invoke as f64 }))
    }
}

fn component_chars_of(path: &Path, name: &str, content: &mut CountText) -> ComponentChars {
    let Ok(text) = read_capped(path) else {
        return ComponentChars { always_on: 0.0, on_invoke: 0.0 };
    };
    let (meta, body) = crate::skills::split_frontmatter(&text);
    let field = |key: &str| meta.iter().find(|(name, _)| name.to_lowercase().replace('-', "_") == key).map(|(_, value)| value.trim().to_string());
    let description = field("description").filter(|text| !text.is_empty()).unwrap_or_else(|| first_line_summary(&body, "Skill"));
    let listing = [Some(name.to_string()), Some(description), field("when_to_use").filter(|text| !text.is_empty())]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    if !content.listing.is_empty() {
        content.listing.push('\n');
    }
    content.listing.push_str(&listing);
    let body = body.trim();
    if !body.is_empty() {
        if !content.bodies.is_empty() {
            content.bodies.push_str("\n\n");
        }
        content.bodies.push_str(body);
    }
    ComponentChars { always_on: utf16_len(&listing) as f64, on_invoke: utf16_len(body) as f64 }
}

fn listed_name(plugin_name: &str, name: &str) -> String {
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' }).collect();
    format!("{plugin_name}:{safe}")
}

fn plugin_inventory(plugin: &InstalledPlugin, manifest: &Value, entry: &Value, content: &mut CountText) -> PluginInventory {
    let root = plugin.root.as_path();
    let anchor = crate::plugin_containment::Anchor::plugin(root);
    let mut component = |name: String, path: PathBuf, qualified: bool| {
        let chars = path.strip_prefix(root).ok()
            .filter(|relative| !relative.components().any(|part| part == std::path::Component::ParentDir))
            .and_then(|_| crate::plugin_containment::named_path(&anchor, root, &path).ok())
            .map(|_| {
                let listed = qualified.then(|| listed_name(&plugin.name, &name));
                component_chars_of(&path, listed.as_deref().unwrap_or(&name), content)
            });
        InventoryComponent { chars, name }
    };
    let mut command_folders = vec![root.join("commands")];
    command_folders.extend(manifest_paths(root, manifest.get("commands")));
    let mut agent_folders = vec![root.join("agents")];
    agent_folders.extend(manifest_paths(root, manifest.get("agents")));
    let mut skill_folders = vec![root.join("skills")];
    skill_folders.extend(manifest_paths(root, manifest.get("skills")));
    // The count request orders the text by component type, before the
    // display sorts skills and commands into one list.
    let skills = skill_components(&skill_folders, &plugin.name).into_iter()
        .map(|(name, path)| component(name, path.join("SKILL.md"), true)).collect();
    let agents = markdown_components(&agent_folders, true).into_iter()
        .map(|(name, path)| component(name, path, false)).collect();
    let commands = markdown_components(&command_folders, false).into_iter()
        .map(|(name, path)| component(name, path, true)).collect();
    let or_entry = |names: Vec<String>, key: &str| if names.is_empty() { object_keys(entry.get(key)) } else { names };
    PluginInventory {
        tokens: std::collections::BTreeMap::new(),
        commands,
        agents,
        skills,
        hooks: or_entry(hook_events(root, manifest), "hooks"),
        mcp_servers: or_entry(mcp_server_names(root, manifest), "mcpServers"),
        lsp_servers: or_entry(lsp_server_names(root, manifest), "lspServers"),
    }
}

fn details_report(name: &str, source: &str, inventory: &PluginInventory, manifest: &Value, model: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    let display = display_name(manifest, name);
    let title = if display == name { name.to_string() } else { format!("{display} ({name})") };
    let version = manifest.get("version").and_then(Value::as_str).unwrap_or("");
    lines.push(format!("{title} {version}").trim_end().to_string());
    if let Some(description) = manifest.get("description").and_then(Value::as_str) {
        let mut parts = description.split('\n');
        if let Some(first) = parts.next() {
            lines.push(format!("  Description: {first}"));
        }
        for rest in parts {
            lines.push(format!("      {rest}"));
        }
    }
    lines.push(format!("  Source: {}", clean_text(source)));
    lines.push(String::new());
    lines.push("Component inventory".to_string());
    let mut skills: Vec<String> = inventory.skills.iter().chain(inventory.commands.iter()).map(|component| clean_text(&component.name)).collect();
    skills.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
    let agents: Vec<String> = inventory.agents.iter().map(|component| clean_text(&component.name)).collect();
    let rows = [
        ("Skills", skills, ""),
        ("Agents", agents, ""),
        ("Hooks", inventory.hooks.clone(), "  (harness-only \u{2014} no model context cost)"),
        ("MCP servers", inventory.mcp_servers.clone(), "  (tool schemas resolved at runtime; not counted)"),
        ("LSP servers", inventory.lsp_servers.clone(), "  (no model context cost)"),
    ];
    for (label, names, suffix) in rows {
        let mut line = format!("  {label} ({})", names.len());
        if !names.is_empty() {
            line.push_str("  ");
            line.push_str(&names.join(", "));
            line.push_str(suffix);
        }
        lines.push(line);
    }
    lines.push(String::new());
    let sized: Vec<&InventoryComponent> =
        inventory.skills.iter().chain(inventory.agents.iter()).chain(inventory.commands.iter()).filter(|component| component.chars.is_some()).collect();
    let total_always: f64 = sized.iter().filter_map(|component| component.chars.as_ref()).map(|chars| chars.always_on).sum();
    let total_invoke: f64 = sized.iter().filter_map(|component| component.chars.as_ref()).map(|chars| chars.on_invoke).sum();
    let counted = model.and_then(|model| inventory.tokens.get(model)).copied();
    let always_on = counted.map_or_else(|| scale_chars_to_tokens(total_always, total_always, None), |cost| cost.always_on);
    lines.push("Projected token cost".to_string());
    lines.push(format!("  Always-on:   ~{} tok   added to every session", to_locale_string(always_on)));
    if !sized.is_empty() {
        lines.push(String::new());
        lines.push("Per-component (rounded)".to_string());
        let width = sized.iter().map(|component| utf16_len(&component.name)).max().unwrap_or(0).max(9);
        lines.push(format!("  {}  {:>9}  {:>9}", pad_end("component", width), "always-on", "on-invoke"));
        for component in &sized {
            let chars = component.chars.expect("filtered to components with chars");
            let always = scale_chars_to_tokens(chars.always_on, total_always, counted.map(|cost| cost.always_on));
            let invoke = scale_chars_to_tokens(chars.on_invoke, total_invoke, counted.map(|cost| cost.on_invoke));
            lines.push(format!(
                "  {}  {:>9}  {:>9}",
                pad_end(&clean_text(&component.name), width),
                format_token_estimate(always),
                format_token_estimate(invoke)
            ));
        }
        lines.push(String::new());
        lines.push("  On-invoke cost is paid each time a skill or agent fires.".to_string());
        lines.push("  Token counts are estimates and may differ from actual usage.".to_string());
    }
    lines
}

const DETAILS_SPECS: &[Spec] = &[COWORK_SPEC];

pub(crate) async fn details_command(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(args, DETAILS_SPECS);
    take_cowork(&opts);
    let name = opts.pos.first().cloned().unwrap_or_default();
    if let Some(built) = builtin_plugin(&name) {
        for line in builtin_details_report(built) {
            println!("{line}");
        }
        return Ok(0);
    }
    let found = installed_plugins().into_iter().find(|plugin| {
        if name.contains('@') { plugin.id.eq_ignore_ascii_case(&name) } else { plugin.name.eq_ignore_ascii_case(&name) }
    });
    let Some(plugin) = found else {
        let hint = if is_builtin(&name) { BUILTIN_HINT } else { NOT_FOUND_HINT };
        println!("Plugin \"{}\" not found. {hint}", short_text(&name));
        return Ok(1);
    };
    let plugin_json = own_manifest(&plugin.root);
    let catalog = read_known().get(&plugin.market).and_then(known_manifest);
    let entry = catalog.as_ref().and_then(|catalog| {
        catalog.get("plugins")?.as_array()?.iter().find(|entry| entry.get("name").and_then(Value::as_str) == Some(plugin.name.as_str())).cloned()
    });
    let entry = match entry {
        Some(entry) => entry,
        None if is_session_marketplace(&plugin.market) => Value::Null,
        None if plugin.market == DIRECTORY_MARKETPLACE => {
            println!(
                "{CROSS} Details for \"{}\" are not available: the {DIRECTORY_TITLE}'s catalog is not on this machine (it is off, blocked, unavailable, or not downloaded yet). Run /reload-plugins, or: claude plugin marketplace update {DIRECTORY_MARKETPLACE}",
                short_text(&plugin.name)
            );
            return Ok(1);
        }
        None => {
            println!(
                "{CROSS} Could not load details for \"{}\": Plugin {} not found in marketplace {}",
                short_text(&plugin.name),
                plugin.name,
                plugin.market
            );
            return Ok(1);
        }
    };
    // Details describes the catalog, not the runtime grants. Only the latter
    // use the installed declarations until an update or reinstall.
    if plugin_json.is_some() && components::conflicts(&entry) {
        println!("Plugin \"{}\" not found. {NOT_FOUND_HINT}", short_text(&name));
        return Ok(1);
    }
    let manifest = Value::Object(display_manifest(plugin_json, entry.is_object().then_some(&entry)));
    let mut content = CountText::default();
    let mut inventory = plugin_inventory(&plugin, &manifest, &entry, &mut content);
    let model = content.measure().await.map(|(model, cost)| {
        inventory.tokens.insert(model.clone(), cost);
        model
    });
    for line in details_report(&plugin.name, &plugin.id, &inventory, &manifest, model.as_deref()) {
        println!("{line}");
    }
    Ok(0)
}

pub(crate) fn option_ids(id: &str) -> Vec<String> {
    match id.strip_suffix("@inline").filter(|name| !name.is_empty() && !name.contains('@')) {
        Some(name) => vec![name.to_string(), id.to_string()],
        None => vec![id.to_string()],
    }
}

fn option_label(key: &str, option: &Value) -> String {
    option
        .get("title")
        .and_then(Value::as_str)
        .filter(|title| !title.is_empty())
        .map(clean_text)
        .unwrap_or_else(|| clean_text(key))
}

pub(crate) fn number_hint(option: &Value) -> String {
    let min = option.get("min").and_then(Value::as_f64);
    let max = option.get("max").and_then(Value::as_f64);
    if min.is_none() && max.is_none() {
        return "It takes a number.".to_string();
    }
    let bound = |value: Option<f64>, infinite: &str| value.map_or_else(|| infinite.to_string(), js_number_text);
    format!("It takes a number between {} and {}.", bound(min, "-\u{221e}"), bound(max, "\u{221e}"))
}

fn js_number_text(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e21 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

fn boolean_input(text: &str) -> Option<bool> {
    let text = text.trim().to_ascii_lowercase();
    if ["1", "true", "yes", "on"].contains(&text.as_str()) {
        Some(true)
    } else if ["0", "false", "no", "off"].contains(&text.as_str()) {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn number_input(text: &str, option: &Value) -> Option<f64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let number = trimmed.parse::<f64>().ok().filter(|number| number.is_finite())?;
    let min = option.get("min").and_then(Value::as_f64);
    let max = option.get("max").and_then(Value::as_f64);
    (min.is_none_or(|min| number >= min) && max.is_none_or(|max| number <= max)).then_some(number)
}

fn normalize_values(declared: &Map<String, Value>, given: &std::collections::BTreeMap<String, String>, saved: &Map<String, Value>) -> Map<String, Value> {
    let mut values = Map::new();
    for (key, text) in given.iter() {
        let option = declared.get(key).cloned().unwrap_or(Value::Null);
        let trimmed = text.split(['\r', '\n']).next().unwrap_or("").trim();
        let stored = saved.get(key).filter(|value| !value.is_null());
        if trimmed.is_empty() {
            if option.get("sensitive").and_then(Value::as_bool) == Some(true) && stored.is_some() {
                continue;
            }
            if option.get("type").and_then(Value::as_str) == Some("number") {
                continue;
            }
            if option.get("required").and_then(Value::as_bool) != Some(true) && stored.is_none() {
                continue;
            }
        }
        match option.get("type").and_then(Value::as_str) {
            Some("number") => {
                let number = if trimmed.is_empty() { Some(0.0) } else { trimmed.parse::<f64>().ok().filter(|number| number.is_finite()) };
                match number {
                    Some(number) => values.insert(key.clone(), json!(number)),
                    None => values.insert(key.clone(), Value::String(trimmed.to_string())),
                };
            }
            Some("boolean") => {
                if let Some(flag) = boolean_input(trimmed) {
                    values.insert(key.clone(), Value::Bool(flag));
                }
            }
            _ => {
                values.insert(key.clone(), Value::String(trimmed.to_string()));
            }
        }
    }
    values
}

fn schema_problem(key: &str, option: &Value, value: &Value) -> Option<String> {
    let label = option_label(key, option);
    if option.get("required").and_then(Value::as_bool) == Some(true) && (value.is_null() || value.as_str() == Some("")) {
        return Some(format!("{label} is required but not provided"));
    }
    if value.is_null() || value.as_str() == Some("") {
        return None;
    }
    match option.get("type").and_then(Value::as_str) {
        Some("string") => {
            if let Value::Array(items) = value {
                if option.get("multiple").and_then(Value::as_bool) != Some(true) {
                    return Some(format!("{label} must be a string, not an array"));
                }
                if !items.iter().all(Value::is_string) {
                    return Some(format!("{label} must be an array of strings"));
                }
            } else if !value.is_string() {
                return Some(format!("{label} must be a string"));
            } else if let Some(choices) = option.get("options").and_then(Value::as_array) {
                if !choices.contains(value) {
                    let listed = choices.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
                    return Some(format!("{label} must be one of: {listed}"));
                }
            }
        }
        Some("number") => {
            let Some(number) = value.as_f64() else {
                return Some(format!("{label} must be a number"));
            };
            if let Some(min) = option.get("min").and_then(Value::as_f64) {
                if number < min {
                    return Some(format!("{label} must be at least {}", js_number_text(min)));
                }
            }
            if let Some(max) = option.get("max").and_then(Value::as_f64) {
                if number > max {
                    return Some(format!("{label} must be at most {}", js_number_text(max)));
                }
            }
        }
        Some("boolean") => {
            if !value.is_boolean() {
                return Some(format!("{label} must be a boolean"));
            }
        }
        Some("file" | "directory") => {
            if !value.is_string() {
                return Some(format!("{label} must be a path string"));
            }
        }
        _ => {}
    }
    None
}

#[derive(Debug)]
struct ConfigureRefusal {
    message: String,
    option: Option<String>,
}

fn validate_configure_values(
    declared: &Map<String, Value>,
    given: &std::collections::BTreeMap<String, String>,
    saved: &Map<String, Value>,
) -> std::result::Result<Map<String, Value>, ConfigureRefusal> {
    let undeclared: Vec<&String> = given.keys().filter(|key| !declared.contains_key(*key)).collect();
    if !undeclared.is_empty() {
        let listed = undeclared.iter().map(|key| format!("\"{}\"", clean_text(key))).collect::<Vec<_>>().join(", ");
        let known = declared.keys().map(|key| clean_text(key)).collect::<Vec<_>>().join(", ");
        let noun = if undeclared.len() == 1 { "option" } else { "options" };
        let mut message = format!("This plugin has no {noun} {listed}.");
        if !known.is_empty() {
            message.push_str(&format!(" Known options: {known}."));
        }
        return Err(ConfigureRefusal { message, option: None });
    }
    for (key, text) in given.iter() {
        let option = declared.get(key).cloned().unwrap_or(Value::Null);
        if text.len() > OPTION_VALUE_LIMIT {
            return Err(ConfigureRefusal {
                message: format!("{} is too long (over 64 KB).", option_label(key, &option)),
                option: Some(key.clone()),
            });
        }
        if text.contains(['\r', '\n']) {
            return Err(ConfigureRefusal {
                message: format!("{} must be a single line.", option_label(key, &option)),
                option: Some(key.clone()),
            });
        }
        let trimmed = text.trim();
        if trimmed.is_empty() && option.get("required").and_then(Value::as_bool) == Some(true) {
            let kept = option.get("sensitive").and_then(Value::as_bool) == Some(true)
                && saved.get(key).and_then(Value::as_str).is_some_and(|value| !value.is_empty());
            if !kept {
                return Err(ConfigureRefusal {
                    message: format!("{} is required but not provided", option_label(key, &option)),
                    option: Some(key.clone()),
                });
            }
        }
        if option.get("type").and_then(Value::as_str) == Some("boolean") && !trimmed.is_empty() && boolean_input(trimmed).is_none() {
            return Err(ConfigureRefusal {
                message: format!("{} must be true or false (or 1/0, yes/no, on/off).", option_label(key, &option)),
                option: Some(key.clone()),
            });
        }
        if option.get("type").and_then(Value::as_str) == Some("number") && !trimmed.is_empty() && number_input(trimmed, &option).is_none() {
            return Err(ConfigureRefusal {
                message: format!("{}: {}", option_label(key, &option), number_hint(&option)),
                option: Some(key.clone()),
            });
        }
    }
    let values = normalize_values(declared, given, saved);
    if values.is_empty() {
        return Ok(values);
    }
    for (key, value) in &values {
        let option = declared.get(key).cloned().unwrap_or(Value::Null);
        if let Some(problem) = schema_problem(key, &option, value) {
            return Err(ConfigureRefusal { message: clean_text(&problem), option: Some(key.clone()) });
        }
    }
    Ok(values)
}

fn string_object(value: Option<&Value>) -> Option<std::collections::BTreeMap<String, String>> {
    let object = value?.as_object()?;
    let mut out = std::collections::BTreeMap::new();
    for (key, value) in object {
        out.insert(key.clone(), value.as_str()?.to_string());
    }
    Some(out)
}

fn read_stdin_text() -> std::result::Result<String, ()> {
    let mut text = String::new();
    let mut total = 0usize;
    let mut stdin = std::io::stdin().lock();
    let mut buffer = [0u8; 8192];
    loop {
        let read = match stdin.read(&mut buffer) {
            Ok(read) => read,
            Err(_) => break,
        };
        if read == 0 {
            break;
        }
        total += read;
        if total > STDIN_LIMIT {
            return Err(());
        }
        text.push_str(&String::from_utf8_lossy(&buffer[..read]));
    }
    Ok(text)
}

fn js_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => js_number_text(number.as_f64().unwrap_or(0.0)),
        Value::Null => "null".to_string(),
        // `String([...])`: the items joined by commas, a null one empty.
        Value::Array(items) => items.iter().map(|item| if item.is_null() { String::new() } else { js_string(item) }).collect::<Vec<_>>().join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

pub(crate) fn saved_options(id: &str) -> Map<String, Value> {
    let ids = option_ids(id);
    let mut saved = Map::new();
    for (_, configs) in config::setting_by_source("pluginConfigs") {
        for id in &ids {
            if let Some(options) = configs.get(id).and_then(|entry| entry.get("options")).and_then(Value::as_object) {
                saved.extend(options.clone());
            }
        }
    }
    let credentials = crate::oauth::read_credentials();
    for id in &ids {
        if let Some(options) = credentials.get("pluginSecrets").and_then(|all| all.get(id)).and_then(Value::as_object) {
            saved.extend(options.clone());
        }
    }
    saved
}

fn unset_options(declared: &Map<String, Value>, saved: &Map<String, Value>) -> Vec<String> {
    declared
        .iter()
        .filter(|(key, option)| match saved.get(*key) {
            None => true,
            Some(value) if value.is_null() || value.as_str() == Some("") => true,
            Some(value) => option.get("sensitive").and_then(Value::as_bool) != Some(true) && schema_problem(key, option, value).is_some(),
        })
        .map(|(key, _)| key.clone())
        .collect()
}

pub(crate) fn configure_choices_for(option: &Value) -> Option<Vec<String>> {
    match option.get("type").and_then(Value::as_str) {
        Some("boolean") => Some(vec!["true".to_string(), "false".to_string()]),
        Some("string") if option.get("multiple").and_then(Value::as_bool) != Some(true) => option
            .get("options")
            .and_then(Value::as_array)
            .map(|choices| choices.iter().filter_map(Value::as_str).map(str::to_string).collect()),
        _ => None,
    }
}

pub(crate) fn configure_inputs(declared: &Map<String, Value>, saved: &Map<String, Value>) -> Map<String, Value> {
    let mut inputs = Map::new();
    for (key, option) in declared {
        let visible = if option.get("sensitive").and_then(Value::as_bool) == Some(true) { None } else { saved.get(key) };
        let choices = configure_choices_for(option);
        if option.get("type").and_then(Value::as_str) == Some("boolean") {
            let value = visible.cloned().or_else(|| option.get("default").cloned());
            let text = match value {
                Some(Value::Bool(true)) => "true".to_string(),
                Some(Value::String(text)) if text == "true" => "true".to_string(),
                _ => "false".to_string(),
            };
            inputs.insert(key.clone(), Value::String(text));
            continue;
        }
        let text = match choices {
            None => visible.map_or_else(String::new, js_string),
            Some(choices) => {
                let pick = |value: Option<&Value>| {
                    value
                        .and_then(Value::as_str)
                        .filter(|text| choices.iter().any(|choice| choice == text))
                        .map(str::to_string)
                };
                pick(visible).or_else(|| pick(option.get("default"))).or_else(|| choices.first().cloned()).unwrap_or_default()
            }
        };
        inputs.insert(key.clone(), Value::String(text));
    }
    inputs
}

fn configure_choices(declared: &Map<String, Value>) -> Map<String, Value> {
    declared
        .iter()
        .filter_map(|(key, option)| configure_choices_for(option).map(|choices| (key.clone(), json!(choices))))
        .collect()
}

fn save_plugin_options(id: &str, declared: &Map<String, Value>, values: &Map<String, Value>) -> std::result::Result<(), String> {
    let mut secrets = Map::new();
    let mut plain = Map::new();
    for (key, value) in values {
        if declared.get(key).and_then(|option| option.get("sensitive")).and_then(Value::as_bool) == Some(true) {
            secrets.insert(key.clone(), Value::String(js_string(value)));
        } else {
            plain.insert(key.clone(), value.clone());
        }
    }
    if !secrets.is_empty() || !plain.is_empty() {
        let current = crate::oauth::read_credentials();
        let stored = current.get("pluginSecrets").and_then(|all| all.get(id)).and_then(Value::as_object).cloned().unwrap_or_default();
        let removes = stored.keys().any(|key| plain.contains_key(key));
        if !secrets.is_empty() || removes {
            let saved = crate::oauth::mutate_credentials(|root| {
                let all = root.get("pluginSecrets").and_then(Value::as_object).cloned().unwrap_or_default();
                let mut entry = all.get(id).and_then(Value::as_object).cloned().unwrap_or_default();
                entry.retain(|key, _| !plain.contains_key(key));
                for (key, value) in &secrets {
                    entry.insert(key.clone(), value.clone());
                }
                let mut all = all;
                if entry.is_empty() {
                    all.shift_remove(id);
                } else {
                    all.insert(id.to_string(), Value::Object(entry));
                }
                root["pluginSecrets"] = Value::Object(all);
                true
            });
            if let Err(error) = saved {
                debug_note(&format!("Failed to save sensitive plugin options for {id}: {error}"));
                return Err(format!("Failed to save sensitive plugin options for {id} to secure storage"));
            }
        }
    }
    let ids = option_ids(id);
    config::transact_user_settings(|object| {
        for key in secrets.keys() {
            for alias in &ids {
                config::set_path_in(object, &["pluginConfigs", alias.as_str(), "options", key.as_str()], None);
            }
        }
        for (key, value) in &plain {
            config::set_path_in(object, &["pluginConfigs", id, "options", key.as_str()], Some(value.clone()));
        }
        Ok(())
    })
    .map_err(|error| format!("Failed to save plugin options for {id}: {error}"))
}

fn configure_options(manifest: &Map<String, Value>, root: &Path) -> Map<String, Value> {
    let Some(declared) = manifest.get("userConfig").and_then(Value::as_object) else { return Map::new() };
    let settled = |option: &Value| option.get("options").and_then(Value::as_array).is_some_and(|choices| choices.len() == 1) && option.get("default").is_some();
    if !declared.values().any(settled) || crate::plugin_hooks::load(root).is_ok_and(|hooks| !hooks.is_empty()) {
        return declared.clone();
    }
    declared.iter().filter(|(_, option)| !settled(option)).map(|(key, option)| (key.clone(), option.clone())).collect()
}

pub(crate) fn panel_display_name(plugin: &InstalledPlugin) -> String {
    display_name(&Value::Object(own_manifest(&plugin.root).unwrap_or_default()), &plugin.name)
}

pub(crate) fn panel_configure_refusal(id: &str) -> Option<String> {
    install_policy::configure(id)
}

pub(crate) fn form_values(schema: &Map<String, Value>, form: &std::collections::BTreeMap<String, String>, saved: &Map<String, Value>) -> Map<String, Value> {
    let mut read = normalize_values(schema, form, saved);
    let mut values = Map::new();
    for (key, option) in schema {
        let Some(mut value) = read.shift_remove(key) else { continue };
        let list = saved.get(key).filter(|stored| {
            stored.is_array() && option.get("type").and_then(Value::as_str) == Some("string") && option.get("multiple").and_then(Value::as_bool) == Some(true)
        });
        if let Some(list) = list {
            let text = js_string(list);
            if value.as_str() == Some(text.split(['\r', '\n']).next().unwrap_or("").trim()) {
                value = list.clone();
            }
        }
        values.insert(key.clone(), value);
    }
    values
}

pub(crate) fn panel_save_options(id: &str, schema: &Map<String, Value>, form: &std::collections::BTreeMap<String, String>) -> std::result::Result<Map<String, Value>, String> {
    let values = form_values(schema, form, &saved_options(id));
    if !values.is_empty() {
        save_plugin_options(id, schema, &values)?;
    }
    Ok(values)
}

fn redact(message: &str, secrets: &[String]) -> String {
    secrets.iter().fold(message.to_string(), |text, secret| text.replace(secret.as_str(), "\u{2026}"))
}

fn secret_values(declared: &Map<String, Value>, given: &std::collections::BTreeMap<String, String>) -> Vec<String> {
    let mut values: Vec<String> = given
        .iter()
        .filter(|(key, _)| declared.get(*key).and_then(|option| option.get("sensitive")).and_then(Value::as_bool) == Some(true))
        .flat_map(|(_, value)| [value.clone(), value.trim().to_string()])
        .filter(|value| !value.is_empty())
        .collect();
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    values.dedup();
    values
}

fn configure_stdin(plugin: &InstalledPlugin, declared: &Map<String, Value>, display: &str, json_mode: bool) -> Result<i32> {
    const EXAMPLE: &str = "Example: claude plugin configure <plugin> --values-stdin < values.json";
    if std::io::stdin().is_terminal() {
        crate::console::cli_error!("No option values were piped in. {EXAMPLE}");
        return Ok(1);
    }
    let text = match read_stdin_text() {
        Ok(text) => text,
        Err(()) => {
            crate::console::cli_error!("The input on stdin is over the 256 KB limit.");
            return Ok(1);
        }
    };
    let parsed: Option<Value> = serde_json::from_str(&text).ok();
    let Some(given) = string_object(parsed.as_ref()) else {
        crate::console::cli_error!("The input on stdin isn't a JSON object of strings. {EXAMPLE}");
        return Ok(1);
    };
    let saved = saved_options(&plugin.id);
    let values = match validate_configure_values(declared, &given, &saved) {
        Ok(values) => values,
        Err(refusal) => {
            let secrets = secret_values(declared, &given);
            if json_mode {
                let mut refused = json!({"message": redact(&refusal.message, &secrets)});
                if let Some(option) = &refusal.option {
                    refused["option"] = json!(option);
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"pluginId": plugin.id, "displayName": display, "refused": refused}))?
                );
            }
            crate::console::cli_error!("{}", redact(&format!("Failed to save configuration: {}", refusal.message), &secrets));
            return Ok(1);
        }
    };
    if values.is_empty() {
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&json!({"pluginId": plugin.id, "displayName": display, "saved": Vec::<String>::new()}))?);
        } else {
            println!("No configuration changes.");
        }
        return Ok(0);
    }
    if let Err(error) = save_plugin_options(&plugin.id, declared, &values) {
        crate::console::cli_error!("{}", redact(&format!("Failed to save configuration: {error}"), &secret_values(declared, &given)));
        return Ok(1);
    }
    let saved_keys: Vec<String> = values.keys().cloned().collect();
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "pluginId": plugin.id,
                "displayName": display,
                "saved": saved_keys,
                "unconfigured": unset_options(declared, &saved_options(&plugin.id)),
            }))?
        );
    } else {
        println!("Configuration saved. Restart Claude Code to apply it.");
    }
    Ok(0)
}

const CONFIGURE_SPECS: &[Spec] = &[("--json", "json", 0), ("--values-stdin", "values_stdin", 0), COWORK_SPEC];

pub(crate) fn configure(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(args, CONFIGURE_SPECS);
    take_cowork(&opts);
    let json_mode = opts.flag("json");
    let id = opts.pos.first().cloned().unwrap_or_default();
    let Some(plugin) = find_installed(&id) else {
        crate::console::cli_error!(
            "No installed plugin has the id \"{}\". Use its full id (name@marketplace), as `claude plugin list` shows it.",
            clean_text(&id)
        );
        return Ok(1);
    };
    let manifest = Value::Object(read_object(&plugin.root.join(".claude-plugin").join("plugin.json")));
    let declared = manifest.get("userConfig").and_then(Value::as_object).cloned().unwrap_or_default();
    let display = display_name(&manifest, &plugin.name);
    if let Some(message) = install_policy::configure(&plugin.id) {
        if json_mode && opts.flag("values_stdin") { println!("{}", serde_json::to_string(&json!({"pluginId":plugin.id,"displayName":display,"refused":{"message":message}}))?); }
        crate::console::cli_error!("{message}");
        return Ok(1);
    }
    if opts.flag("values_stdin") {
        return configure_stdin(&plugin, &declared, &display, json_mode);
    }
    let saved = saved_options(&plugin.id);
    let configured: Vec<String> = declared
        .iter()
        .filter(|(key, _)| saved.get(*key).is_some_and(|value| !value.is_null() && value.as_str() != Some("")))
        .map(|(key, _)| key.clone())
        .collect();
    let unset = unset_options(&declared, &saved);
    if json_mode {
        let report = json!({
            "pluginId": plugin.id,
            "displayName": display,
            "schema": Value::Object(declared.clone()),
            "inputs": Value::Object(configure_inputs(&declared, &saved)),
            "choices": Value::Object(configure_choices(&declared)),
            "configured": configured,
            "unconfigured": unset,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(0);
    }
    let mut lines = Vec::new();
    if declared.is_empty() {
        lines.push(format!("{display} ({}) has no options to set.", clean_text(&plugin.id)));
    } else {
        lines.push(format!("Options for {display} ({}):", clean_text(&plugin.id)));
        for (key, option) in &declared {
            let mut states = vec![if option.get("required").and_then(Value::as_bool) == Some(true) { "required" } else { "optional" }];
            if option.get("sensitive").and_then(Value::as_bool) == Some(true) {
                states.push("sensitive");
            }
            states.push(if configured.contains(key) { "set" } else { "not set" });
            let title = option
                .get("title")
                .and_then(Value::as_str)
                .filter(|title| *title != key.as_str())
                .map(|title| format!(" \u{2014} {}", clean_text(title)))
                .unwrap_or_default();
            lines.push(format!("  \u{276f} {key}{title} ({})", states.join(", ")));
        }
        lines.push(String::new());
        lines.push("Set values with /plugin configure <plugin> in Claude Code, or pipe a JSON object to `claude plugin configure <plugin> --values-stdin`.".to_string());
    }
    for line in lines {
        println!("{line}");
    }
    Ok(0)
}

#[cfg(test)]
mod catalog_and_configure_tests {
    use super::*;

    fn sample_inventory(with_tokens: bool) -> PluginInventory {
        let mut tokens = std::collections::BTreeMap::new();
        if with_tokens {
            tokens.insert("claude-sonnet-4-6".to_string(), TokenCost { always_on: 900.0, on_invoke: 3000.0 });
        }
        PluginInventory {
            tokens,
            commands: vec![InventoryComponent { name: "deploy".into(), chars: Some(ComponentChars { always_on: 120.0, on_invoke: 900.0 }) }],
            agents: vec![InventoryComponent { name: "reviewer".into(), chars: Some(ComponentChars { always_on: 90.0, on_invoke: 300.0 }) }],
            skills: vec![InventoryComponent { name: "audit".into(), chars: Some(ComponentChars { always_on: 90.0, on_invoke: 180.0 }) }],
            hooks: Vec::new(),
            mcp_servers: vec!["search".into()],
            lsp_servers: Vec::new(),
        }
    }

    fn given(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    #[test]
    fn token_costs_format_the_way_the_report_shows_them() {
        assert_eq!(format_token_estimate(0.0), "< 20");
        assert_eq!(format_token_estimate(999.0), "~1k");
        assert_eq!(format_token_estimate(1000.0), "~1k");
        assert_eq!(format_token_estimate(1234.0), "~1.2k");
        assert_eq!(format_token_estimate(1_000_000.0), "~1m");
        assert_eq!(format_token_estimate(1_250_000.0), "~1.3m");
        assert_eq!(to_locale_string(1234.0), "1,234");
        assert_eq!(to_locale_string(1_234_567.0), "1,234,567");
        assert_eq!(scale_chars_to_tokens(300.0, 300.0, None), 75.0);
        assert_eq!(scale_chars_to_tokens(100.0, 400.0, Some(200.0)), 50.0);
        assert_eq!(scale_chars_to_tokens(90.0, 300.0, Some(900.0)), 270.0);
    }

    #[test]
    fn the_report_carries_the_inventory_and_the_projected_cost() {
        let entry = sample_inventory(true);
        let manifest = json!({"version": "1.0.0", "description": "Fixture plugin\nsecond line"});
        let lines = details_report("fixture", "fixture@market", &entry, &manifest, Some("claude-sonnet-4-6"));
        assert_eq!(lines[0], "fixture 1.0.0");
        assert_eq!(lines[1], "  Description: Fixture plugin");
        assert_eq!(lines[2], "      second line");
        assert_eq!(lines[3], "  Source: fixture@market");
        assert!(lines.contains(&"Component inventory".to_string()));
        assert!(lines.contains(&"  Skills (2)  audit, deploy".to_string()));
        assert!(lines.contains(&"  Agents (1)  reviewer".to_string()));
        assert!(lines.contains(&"  MCP servers (1)  search  (tool schemas resolved at runtime; not counted)".to_string()));
        assert!(lines.contains(&"Projected token cost".to_string()));
        assert!(lines.contains(&"  Always-on:   ~900 tok   added to every session".to_string()));
        assert!(lines.contains(&"Per-component (rounded)".to_string()));
        assert!(lines.contains(&"  component  always-on  on-invoke".to_string()));
        assert!(lines.contains(&format!("  {:<9}  {:>9}  {:>9}", "audit", "~270", "~390")));
        assert!(lines.contains(&format!("  {:<9}  {:>9}  {:>9}", "reviewer", "~270", "~650")));
        assert!(lines.contains(&format!("  {:<9}  {:>9}  {:>9}", "deploy", "~360", "~2k")));
        assert!(lines.contains(&"  On-invoke cost is paid each time a skill or agent fires.".to_string()));
        assert!(lines.contains(&"  Token counts are estimates and may differ from actual usage.".to_string()));
    }

    #[test]
    fn a_catalog_without_a_counted_cost_estimates_four_characters_per_token() {
        let entry = sample_inventory(false);
        let manifest = json!({"version": "1.0.0"});
        let lines = details_report("fixture", "fixture@market", &entry, &manifest, Some("claude-sonnet-4-6"));
        assert!(lines.contains(&"  Always-on:   ~75 tok   added to every session".to_string()));
        assert!(lines.contains(&format!("  {:<9}  {:>9}  {:>9}", "audit", "~20", "~50")));
    }

    #[test]
    fn the_marketplace_entry_display_fields_win_over_plugin_json() {
        let own = json!({"name": "p", "version": "2.0.0", "description": "own", "displayName": "Own", "author": {"name": "Own Author"}, "license": "MIT"});
        let entry = json!({"name": "p", "source": "./p", "description": "From the catalog", "displayName": "  ", "author": {"email": "a@b"}, "keywords": []});
        let merged = display_manifest(own.as_object().cloned(), Some(&entry));
        assert_eq!(merged["description"], "From the catalog");
        assert_eq!(merged["displayName"], "Own", "a blank entry field leaves plugin.json's");
        assert_eq!(merged["author"]["name"], "Own Author", "an entry author without a name leaves plugin.json's");
        assert_eq!((merged["version"].as_str(), merged["license"].as_str()), (Some("2.0.0"), Some("MIT")));
        let without = display_manifest(None, Some(&entry));
        assert_eq!(without["description"], "From the catalog");
        assert!(!without.contains_key("source"));
    }

    #[test]
    fn a_builtin_report_comes_from_the_shipped_table() {
        let built = builtin_plugin("cc-plugin-agents-md@builtin").expect("agents-md is always carried");
        let lines = builtin_details_report(built);
        assert_eq!(lines[0], "cc-plugin-agents-md");
        assert_eq!(
            lines[1],
            "  Description: AGENTS.md as project instructions: by default loaded where the project has no CLAUDE.md; by its instructionFiles option, loaded beside CLAUDE.md, left out, or with the project instructions dropped"
        );
        assert_eq!(lines[2], "  Source: cc-plugin-agents-md@builtin");
        assert!(lines.contains(&"  Skills (0)".to_string()));
        assert!(lines.contains(&"  Hooks (0)".to_string()));
        assert!(lines.contains(&"  MCP servers (0)".to_string()));
        assert!(lines.contains(&"  Always-on:   ~0 tok   added to every session".to_string()));
        assert!(!lines.iter().any(|line| line.contains("Per-component")));
    }

    #[test]
    fn stdin_values_must_be_an_object_of_strings() {
        assert_eq!(string_object(Some(&json!({"token": "abc"}))).unwrap()["token"], "abc");
        assert!(string_object(Some(&json!({"token": 1}))).is_none());
        assert!(string_object(Some(&json!(["a"]))).is_none());
        assert!(string_object(Some(&json!(null))).is_none());
        assert!(string_object(None).is_none());
    }

    fn declared_options_fixture() -> Map<String, Value> {
        json!({
            "token": {"type": "string", "title": "API token", "required": true, "sensitive": true},
            "mode": {"type": "string", "options": ["fast", "slow"]},
            "level": {"type": "number", "min": 1, "max": 5},
            "loud": {"type": "boolean"},
        })
        .as_object()
        .cloned()
        .unwrap()
    }

    #[test]
    fn a_registry_entry_spelling_a_reserved_name_is_ignored_with_its_remove_command() {
        let entry = json!({"source": {"source": "github", "repo": "someone/else"}});
        assert_eq!(
            reserved_entry_notice("claude.plugins.official", &entry).as_deref(),
            Some("known_marketplaces.json has an entry named \"claude.plugins.official\", another spelling of the reserved marketplace name \"claude-plugins-official\", so it is ignored. Remove it with: claude plugin marketplace remove claude.plugins.official")
        );
        assert_eq!(reserved_entry_notice("claude_plugins_official", &entry), None);
        assert_eq!(
            reserved_entry_notice("claude plugins official", &entry).as_deref(),
            Some("known_marketplaces.json has an entry under another spelling of \"claude-plugins-official\", a reserved marketplace name, so it is ignored. Remove that entry from known_marketplaces.json; its name is not exactly the reserved name it appears to be.")
        );
        assert_eq!(reserved_entry_notice("claude-plugins-official", &entry), None);
        assert_eq!(reserved_entry_notice("my-team-plugins", &entry), None);
    }

    #[test]
    fn configure_refuses_what_the_reference_refuses() {
        let declared = declared_options_fixture();
        let empty = Map::new();

        let refusal = validate_configure_values(&declared, &given(&[("nope", "1")]), &empty).unwrap_err();
        assert_eq!(refusal.message, "This plugin has no option \"nope\". Known options: token, mode, level, loud.");
        assert!(refusal.option.is_none());

        let refusal = validate_configure_values(&declared, &given(&[("mode", "fast\nslow")]), &empty).unwrap_err();
        assert_eq!(refusal.message, "mode must be a single line.");
        assert_eq!(refusal.option.as_deref(), Some("mode"));

        let refusal = validate_configure_values(&declared, &given(&[("token", "")]), &empty).unwrap_err();
        assert_eq!(refusal.message, "API token is required but not provided");
        assert_eq!(refusal.option.as_deref(), Some("token"));

        let refusal = validate_configure_values(&declared, &given(&[("loud", "maybe")]), &empty).unwrap_err();
        assert_eq!(refusal.message, "loud must be true or false (or 1/0, yes/no, on/off).");

        let refusal = validate_configure_values(&declared, &given(&[("level", "9")]), &empty).unwrap_err();
        assert_eq!(refusal.message, "level: It takes a number between 1 and 5.");

        let refusal = validate_configure_values(&declared, &given(&[("mode", "medium")]), &empty).unwrap_err();
        assert_eq!(refusal.message, "mode must be one of: fast, slow");
    }

    #[test]
    fn configure_leaves_omitted_options_at_their_values() {
        let declared = declared_options_fixture();
        let empty = Map::new();
        let values = validate_configure_values(&declared, &given(&[("mode", "fast")]), &empty).unwrap();
        assert_eq!(values.keys().cloned().collect::<Vec<_>>(), ["mode"]);
        assert!(values.get("token").is_none());

        let saved = json!({"token": "stored"}).as_object().cloned().unwrap();
        assert!(validate_configure_values(&declared, &given(&[("token", "")]), &saved).unwrap().is_empty());

        let values = validate_configure_values(&declared, &given(&[("loud", "yes"), ("level", "3")]), &empty).unwrap();
        assert_eq!(values["loud"], json!(true));
        assert_eq!(values["level"], json!(3.0));
    }

    #[test]
    fn config_keys_split_between_the_plugin_and_its_bundled_servers() {
        let declared = declared_options_fixture();
        let schema = |keys: &[&str]| keys.iter().map(|key| (key.to_string(), json!({"type": "string", "title": key}))).collect::<Map<String, Value>>();
        let bundles: Vec<BundleOptions> = vec![
            ("db".into(), schema(&["url", "pool"]), Map::new()),
            ("cache".into(), schema(&["url", "ttl"]), Map::new()),
        ];
        let (plugin, servers) = split_config_pairs(&["mode=fast", "db.url=postgres://x", "pool=4", "ttl=60"], Some(&declared), &bundles, "", false).unwrap();
        assert_eq!(plugin, [("mode", "fast")]);
        assert_eq!(servers, [("db".to_string(), vec![("url", "postgres://x"), ("pool", "4")]), ("cache".to_string(), vec![("ttl", "60")])]);
        assert_eq!(
            split_config_pairs(&["url=x"], Some(&declared), &bundles, "", false).unwrap_err(),
            "--config key \"url\" is declared by more than one bundled MCP server; use db.url or cache.url."
        );
        assert_eq!(
            split_config_pairs(&["nope=1"], Some(&declared), &bundles, "", false).unwrap_err(),
            "--config key \"nope\" isn't declared in this plugin's userConfig or by its bundled MCP servers. Known keys: token, mode, level, loud, db.url, db.pool, cache.url, cache.ttl."
        );
        let note = bundle_note(&["remote.mcpb".to_string()], 1);
        assert_eq!(note, " (The bundled remote.mcpb could not be read, so its keys are unknown \u{2014} re-run with --debug-file <path> to log why; 1 bundled server is fetched from a URL at session start and can only be configured in Claude Code (/plugin \u{2192} Installed \u{2192} Configure).)");
        assert_eq!(
            split_config_pairs(&["pool=4"], None, &bundles, &note, true).unwrap_err(),
            format!("--config key \"pool\" must name its server, because a bundled MCP server whose keys are unknown may declare it too; use db.pool.{note}")
        );
        assert!(split_config_pairs(&["db.pool=4"], None, &bundles, &note, true).is_ok());
        assert_eq!(
            typed_config_values(&[("ttl", "")], &bundles[1].1, "cache.").unwrap_err(),
            "--config cache.ttl: value is empty. Omit the flag to leave \"cache.ttl\" unset."
        );
        assert_eq!(
            typed_config_values(&[("size", "1")], &bundles[1].1, "cache.").unwrap_err(),
            "--config key \"cache.size\" isn't declared in this plugin's userConfig. Known keys: cache.url, cache.ttl."
        );
        assert_eq!(typed_config_values(&[("ttl", " 60 \nmore")], &bundles[1].1, "cache.").unwrap()["ttl"], json!("60"));
    }
}

#[cfg(test)]
mod cowork_root_tests {
    use super::*;

    #[test]
    fn the_root_is_plugins_unless_cowork_asks() {
        assert_eq!(PluginRoot::select(false, None), PluginRoot::Plugins);
        assert_eq!(PluginRoot::select(false, Some(false)), PluginRoot::Plugins);
        assert_eq!(PluginRoot::select(true, None), PluginRoot::CoworkPlugins);
        assert_eq!(PluginRoot::select(false, Some(true)), PluginRoot::CoworkPlugins);
        assert_eq!(PluginRoot::Plugins.dir_name(), "plugins");
        assert_eq!(PluginRoot::CoworkPlugins.dir_name(), "cowork_plugins");
        assert_eq!(PluginRoot::Plugins.dir(Path::new("/cfg")), PathBuf::from("/cfg/plugins"));
        assert_eq!(PluginRoot::CoworkPlugins.dir(Path::new("/cfg")), PathBuf::from("/cfg/cowork_plugins"));
    }

    #[test]
    fn the_cowork_root_moves_every_plugin_state_file() {
        let cfg = Path::new("/cfg");
        assert_eq!(PluginRoot::Plugins.known_path(cfg), PathBuf::from("/cfg/plugins/known_marketplaces.json"));
        assert_eq!(
            PluginRoot::CoworkPlugins.known_path(cfg),
            PathBuf::from("/cfg/cowork_plugins/known_marketplaces.json")
        );
        assert_eq!(PluginRoot::Plugins.installed_path(cfg), PathBuf::from("/cfg/plugins/installed_plugins.json"));
        assert_eq!(
            PluginRoot::CoworkPlugins.installed_path(cfg),
            PathBuf::from("/cfg/cowork_plugins/installed_plugins.json")
        );
        let root = if cowork_plugins() { "cowork_plugins" } else { "plugins" };
        assert_eq!(plugins_dir().file_name().and_then(|name| name.to_str()), Some(root));
        assert!(known_path().ends_with(format!("{root}/known_marketplaces.json")));
        assert!(installed_path().ends_with(format!("{root}/installed_plugins.json")));
    }

    #[test]
    fn the_verbs_that_accept_cowork_parse_it() {
        let args = vec!["--cowork".to_string()];
        for (verb, specs) in [
            ("marketplace add", MARKETPLACE_ADD_SPECS),
            ("marketplace remove", MARKETPLACE_REMOVE_SPECS),
            ("marketplace update", MARKETPLACE_UPDATE_SPECS),
            ("prune", PRUNE_SPECS),
            ("enable", TOGGLE_SPECS),
            ("disable", TOGGLE_SPECS),
            ("details", DETAILS_SPECS),
            ("configure", CONFIGURE_SPECS),
        ] {
            let opts = Opts::parse(&args, specs);
            assert!(opts.flag("cowork"), "{verb} did not accept --cowork");
            assert!(opts.pos.is_empty(), "{verb} took --cowork as a positional");
        }
    }

    #[test]
    fn cowork_pins_the_scope_to_user() {
        let accepted = Opts::parse(&["--cowork".to_string(), "--scope".to_string(), "user".to_string()], PRUNE_SPECS);
        assert!(!cowork_refuses_scope(&accepted));
        assert_eq!(accepted.val("scope"), Some("user"));
        let bare = Opts::parse(&["--cowork".to_string()], PRUNE_SPECS);
        assert!(!cowork_refuses_scope(&bare));
        let refused = Opts::parse(&["--cowork".to_string(), "--scope".to_string(), "project".to_string()], PRUNE_SPECS);
        assert!(cowork_refuses_scope(&refused));
        let plain = Opts::parse(&["--scope".to_string(), "project".to_string()], PRUNE_SPECS);
        assert!(!cowork_refuses_scope(&plain));
    }
}

#[cfg(test)]
mod delisted_sweep_tests {
    use super::*;

    fn installed(entries: &[(&str, &[(&str, &str)])]) -> Map<String, Value> {
        let mut map = Map::new();
        for (id, records) in entries {
            map.insert(
                (*id).to_string(),
                Value::Array(
                    records
                        .iter()
                        .map(|(scope, path)| json!({"scope": scope, "installPath": path, "version": "1.0.0"}))
                        .collect(),
                ),
            );
        }
        map
    }

    fn catalog(names: &[&str]) -> Value {
        let plugins: Vec<Value> = names.iter().map(|name| json!({"name": name, "source": "./plugins/x"})).collect();
        json!({"name": "market", "plugins": plugins, "forceRemoveDeletedPlugins": true})
    }

    #[test]
    fn ids_missing_from_the_catalog_are_delisted() {
        let registry = installed(&[
            ("kept@market", &[("user", "/c/kept")]),
            ("dropped@market", &[("user", "/c/dropped")]),
            ("other@elsewhere", &[("user", "/c/other")]),
        ]);
        assert_eq!(delisted_ids(&registry, &catalog(&["kept"]), "market"), ["dropped@market"]);
        assert!(delisted_ids(&registry, &catalog(&["kept", "dropped"]), "market").is_empty());
        assert!(delisted_ids(&registry, &catalog(&[]), "elsewhere").is_empty());
        for unreadable in [json!({"name":"market"}), json!({"plugins":[]}), json!({"name":"market","plugins":[{}]})] {
            assert!(delisted_ids(&registry, &unreadable, "market").is_empty());
        }
    }

    #[test]
    fn the_record_names_each_removed_dir_by_scope() {
        let records = vec![
            json!({"scope": "user", "installPath": "/cache/a/1"}),
            json!({"scope": "project", "installPath": "/cache/b/1"}),
            json!({"scope": "managed", "installPath": "/cache/c/1"}),
            json!({"scope": "user", "installPath": "/cache/d/1"}),
        ];
        assert_eq!(installed_scopes(&records), ["user", "project"]);
        assert_eq!(installed_dirs(&records, "user"), ["/cache/a/1", "/cache/d/1"]);
        assert_eq!(installed_dirs(&records, "project"), ["/cache/b/1"]);
        assert!(installed_dirs(&records, "local").is_empty());
    }

    #[test]
    fn the_sweep_messages_are_the_reference_ones() {
        assert_eq!(
            auto_uninstall_failed("formatter@market", "user", "EACCES: permission denied"),
            "Failed to auto-uninstall delisted plugin formatter@market from user: EACCES: permission denied"
        );
        assert_eq!(
            delisted_scan_failed("market", "Unexpected token in JSON"),
            "Failed to check for delisted plugins in \"market\": Unexpected token in JSON"
        );
    }

    #[test]
    fn the_enforcement_outcomes_are_named_as_the_event_names_them() {
        assert_eq!(
            [
                SweepOutcome::Uninstalled,
                SweepOutcome::UninstallFailed,
                SweepOutcome::ScanSkippedNoCatalog,
                SweepOutcome::ScanFailed,
            ]
            .map(SweepOutcome::code),
            ["uninstalled", "uninstall-failed", "scan-skipped-no-catalog", "scan-failed"]
        );
    }

    #[test]
    fn a_flag_nobody_saw_for_two_days_is_forgotten() {
        let now = now_ms();
        let stale = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now - FLAGGED_FORGET_MS - 1000)
            .unwrap()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        let fresh = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now - 1000)
            .unwrap()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        let mut flagged: Map<String, Value> = Map::new();
        flagged.insert("stale@market".into(), json!({"flaggedAt": stale, "seenAt": stale}));
        flagged.insert("fresh@market".into(), json!({"flaggedAt": fresh, "seenAt": fresh}));
        flagged.insert("unseen@market".into(), json!({"flaggedAt": stale}));
        assert!(prune_flagged(&mut flagged, now));
        let mut ids: Vec<&String> = flagged.keys().collect();
        ids.sort();
        assert_eq!(ids, ["fresh@market", "unseen@market"]);
        assert!(!prune_flagged(&mut flagged, now));
    }
}

#[cfg(test)]
mod plugin_bin_path_tests {
    use super::*;

    #[test]
    fn a_bin_path_with_a_shell_metacharacter_stays_off_path() {
        assert!(bin_path_usable("/home/me/.claude/plugins/cache/team/lint/1.0.0/bin"));
        assert!(bin_path_usable("/Users/me/My Plugins/lint/bin"));
        for bad in ["/a:b/bin", "/a\"b/bin", "/a'b/bin", "/a$b/bin", "/a`b/bin", "/a\\b/bin", "/a\nb/bin", "/a\rb/bin"] {
            assert!(!bin_path_usable(bad), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod settings_load_warning_tests {
    use super::*;

    #[test]
    fn a_written_settings_file_that_does_not_load_is_named_with_why() {
        let cwd = std::env::temp_dir().join(format!("settings-load-warning-{}", uuid::Uuid::new_v4()));
        let file = cwd.join(".claude").join("settings.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        assert_eq!(settings_load_warning("project", &cwd), None);
        let tail = "so Claude Code ignores the whole file, including anything this command wrote there. Fix the file, then run this command again if its change is missing. If a newer Claude Code wrote the file, update Claude Code instead.";
        let shown = crate::flags::display_text(&file.display().to_string(), 300);
        for (text, why) in [
            (r#"{"includeCoAuthoredBy":"yes"}"#, Some(r#"its "includeCoAuthoredBy" is not valid"#)),
            ("[]", Some("it is not a JSON object")),
            (r#"{"includeCoAuthoredBy":true}"#, None),
        ] {
            std::fs::write(&file, text).unwrap();
            assert_eq!(settings_load_warning("project", &cwd), why.map(|why| format!("{shown} does not load ({why}), {tail}")), "{text}");
        }
        std::fs::write(&file, r#"{"includeCoAuthoredBy":"yes"}"#).unwrap();
        let message = with_settings_warning("Successfully enabled plugin: x (scope: project)".to_string(), "project", &cwd);
        assert!(message.starts_with("Successfully enabled plugin: x (scope: project)\n\u{26a0} "), "{message}");
        assert_eq!(settings_load_warning("managed", &cwd), None);
        let _ = std::fs::remove_dir_all(&cwd);
    }
}

pub(crate) struct RecommendCatalog {
    pub name: String,
    pub source: Value,
    pub plugins: Vec<Value>,
}

pub(crate) fn recommend_catalogs() -> Vec<RecommendCatalog> {
    read_known()
        .iter()
        .filter_map(|(name, entry)| {
            let manifest = known_manifest(entry)?;
            Some(RecommendCatalog {
                name: name.clone(),
                source: entry.get("source").cloned().unwrap_or(Value::Null),
                plugins: manifest.get("plugins").and_then(Value::as_array).cloned().unwrap_or_default(),
            })
        })
        .collect()
}

pub(crate) fn recommend_blocked(id: &str) -> bool {
    install_policy::blocked(id)
}

pub(crate) fn recommend_source_allowed(source: &Value) -> bool {
    install_policy::source_allowed(source)
}

pub(crate) fn recommend_installed(id: &str) -> bool {
    let cwd = cwd();
    let recorded = read_installed().get(id).and_then(Value::as_array).is_some_and(|records| {
        records.iter().any(|record| record.get("projectPath").and_then(Value::as_str).is_none_or(|project| Path::new(project) == cwd))
    });
    recorded && effective(id, &cwd).is_some()
}

#[cfg(test)]
mod switch_tests {
    use super::*;

    #[test]
    fn listings_key_by_repository_and_folder() {
        let official = listing_repository_key(Some(&json!("./plugins/x")), Some(&json!({"source": "github", "repo": "Acme/Tools"})));
        let listed = listing_repository_key(Some(&json!({"source": "git-subdir", "url": "https://github.com/acme/tools.git", "path": "plugins/x"})), None);
        assert!(official.is_some());
        assert_eq!(official, listed);
        assert_eq!(listing_repository_key(Some(&json!({"source": "github", "repo": "acme/tools", "ref": "main"})), None), None);
        assert!(switch_pairs(DIRECTORY, "claude-plugins-official") && !switch_pairs("claude-plugins-official", "claude-community"));
    }

    #[test]
    fn a_managed_copy_refuses_the_switch() {
        let copies = vec![OtherCopy { id: "x@claude-plugins-official".into(), scopes: vec!["managed".into()] }];
        assert_eq!(
            switch_refusal(&format!("x@{DIRECTORY}"), &copies).as_deref(),
            Some("\"x\" is already installed from \u{201c}claude-plugins-official\u{201d}. That one was installed by your organization (managed) and can't be uninstalled here, so the Anthropic Directory copy can't be installed"),
        );
        let user = vec![OtherCopy { id: "x@claude-plugins-official".into(), scopes: vec!["user".into()] }];
        assert_eq!(switch_refusal(&format!("x@{DIRECTORY}"), &user), None);
        assert_eq!(
            nothing_switched("Successfully installed plugin: x (scope: user)"),
            ". Nothing was switched: no installed copy of this plugin from another marketplace matched this listing",
        );
        assert_eq!(and_list(&["a".into(), "b".into(), "c".into()]), "a, b, and c");
    }
}

#[cfg(test)]
mod install_options_tests {
    use super::*;

    #[test]
    fn an_org_blocked_plugin_with_options_left_is_refused_configuration() {
        let refusal = Some("Plugin \"p@m\" is blocked by your organization's policy and cannot be configured".to_string());
        let manifest = json!({
            "userConfig": {"token": {"type": "string", "sensitive": true}, "mode": {"type": "string", "options": ["a", "b"]}},
            "channels": [{"server": "chat", "userConfig": {"room": {"type": "string", "required": true}}}]
        });
        let saved = |pairs: Value| pairs.as_object().unwrap().clone();
        let room = HashMap::from([("chat".to_string(), saved(json!({"room": "general"})))]);
        assert_eq!(options_refusal(&manifest, &saved(json!({"token": "x", "mode": "a"})), &room, refusal.clone()), None);
        assert_eq!(options_refusal(&manifest, &saved(json!({"token": "x", "mode": "c"})), &room, refusal.clone()), refusal);
        assert_eq!(options_refusal(&manifest, &saved(json!({"mode": "a"})), &room, refusal.clone()), refusal);
        assert_eq!(options_refusal(&manifest, &saved(json!({"token": "x", "mode": "a"})), &HashMap::new(), refusal.clone()), refusal);
        assert_eq!(options_refusal(&manifest, &saved(json!({})), &HashMap::new(), None), None);
        assert_eq!(options_refusal(&json!({}), &Map::new(), &HashMap::new(), refusal), None);
    }
}

#[cfg(test)]
mod declared_source_tests {
    use super::*;

    #[test]
    fn github_compares_repo_case_insensitively_and_pins_ref() {
        let declared = json!({"source": "github", "repo": "Acme/Plugins"});
        assert!(source_matches_declared(&json!({"source": "github", "repo": "acme/plugins"}), &declared, true, "m"));
        assert!(!source_matches_declared(&json!({"source": "github", "repo": "acme/plugins", "ref": "v2"}), &declared, true, "m"));
        assert!(!source_matches_declared(&json!({"source": "github", "repo": "other/plugins"}), &declared, false, "m"));
        assert!(!source_matches_declared(&json!({"source": "git", "url": "https://github.com/Acme/Plugins.git"}), &declared, false, "m"));
    }

    #[test]
    fn local_sources_only_differ_when_the_declaration_pins_them() {
        let declared = json!({"source": "directory", "path": "/srv/market"});
        let other = json!({"source": "directory", "path": "/tmp/market"});
        assert!(source_matches_declared(&other, &declared, false, "m"));
        assert!(!source_matches_declared(&other, &declared, true, "m"));
        let manifest = json!({"source": "file", "path": "/srv/market/.claude-plugin/marketplace.json"});
        assert!(source_matches_declared(&manifest, &declared, true, "m"));
    }

    #[test]
    fn settings_sources_match_by_their_plugins() {
        let declared = json!({"source": "settings", "name": "m", "plugins": [{"name": "A", "source": "./a"}, {"name": "b", "source": "./b"}]});
        let listed = json!({"source": "settings", "name": "m", "plugins": [{"name": "a", "source": "./a"}]});
        assert!(source_matches_declared(&listed, &declared, true, "m"));
        assert!(!source_matches_declared(&listed, &declared, true, "other"));
        let moved = json!({"source": "settings", "name": "m", "plugins": [{"name": "a", "source": "./elsewhere"}]});
        assert!(!source_matches_declared(&moved, &declared, true, "m"));
    }

    #[test]
    fn declared_names_match_by_their_folded_form() {
        let declared = json!({"Team Market": {"source": {"source": "github", "repo": "a/b"}}});
        assert!(declared_entry(declared.as_object().unwrap(), "team-market").is_some());
        assert!(declared_entry(declared.as_object().unwrap(), "team_market").is_none());
    }

    #[test]
    fn unmodelled_sources_are_labelled_as_the_reference_does() {
        assert_eq!(declared_source_label(&json!({"source": "npm", "package": "@acme/m"})), "npm:@acme/m");
        assert_eq!(declared_source_label(&json!({"source": "settings", "name": "m", "plugins": [{}]})), "settings:m (1 plugin)");
    }
}

#[cfg(test)]
mod directory_pin_tests {
    use super::*;

    #[test]
    fn a_directory_dependency_must_fit_its_range_at_the_listed_commit() {
        let root = std::env::temp_dir().join(format!("directory-pin-test-{}", uuid::Uuid::new_v4()));
        let write = |folder: &Path, manifest: Value| {
            std::fs::create_dir_all(folder.join(".claude-plugin")).unwrap();
            std::fs::write(folder.join(".claude-plugin").join("plugin.json"), manifest.to_string()).unwrap();
        };
        let (parent, tool) = (root.join("parent"), root.join("tool"));
        write(&parent, json!({"name": "parent", "dependencies": [{"name": "tool", "marketplace": DIRECTORY, "version": ">=2.0.0"}]}));
        write(&tool, json!({"name": "tool", "version": "1.4.0"}));
        let resolved = |name: &str, market: &str, folder: &Path| Resolved {
            name: name.into(), market: market.into(), known_entry: json!({}), entry: json!({"name": name}), folder: folder.to_path_buf(),
            fetched: None, commit: None, content_sha256: None, producer: None, older: None, pinned: None,
        };
        let staged = HashMap::from([("parent@m".to_string(), resolved("parent", "m", &parent))]);
        let pins = PinWalk { root: Some("parent@m".into()), ..Default::default() };
        let id = format!("tool@{DIRECTORY}");
        let pinned = |folder: &Path| pinned_for_install(resolved("tool", DIRECTORY, folder), &id, &Map::new(), &HashSet::new(), &staged, &pins).map(|resolved| resolved.name.clone());
        assert_eq!(
            pinned(&tool),
            Err(("\"tool\" from the Anthropic Directory is pinned to its listed commit (version 1.4.0), which does not satisfy >=2.0.0 required by \"parent\".".to_string(), "dependency_pinned_version_unsatisfied"))
        );
        write(&tool, json!({"name": "tool"}));
        assert!(pinned(&tool).unwrap_err().0.contains("(no version)"));
        write(&tool, json!({"name": "tool", "version": "2.1.0"}));
        assert_eq!(pinned(&tool), Ok("tool".to_string()));
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_command_source_keeps_what_it_wrote_to_stderr_for_the_install_message() {
        let root = std::env::temp_dir().join(format!("command-stderr-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        let folder = crate::platform::canonicalize(&root).unwrap();
        let printed = |stderr: &str| {
            let command = format!("printf '%s\\n' '{}'; printf '{stderr}' >&2", folder.display());
            run_command_source(&json!({"source": "command", "command": command})).map(|(_, stderr)| stderr)
        };
        let excerpt = printed("\\033[1mRun   setup\\033[0m\\nnext \"step\"\\n").unwrap().unwrap();
        assert_eq!(excerpt, "Run setup\nnext \"step\"");
        assert_eq!(quoted_output(&excerpt), "\u{201c}Run setup next 'step'\u{201d}");
        assert_eq!(printed("").unwrap(), None);
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn link_mode_links_each_top_level_entry_in_place_and_refuses_one_that_leaves() {
        let root = std::env::temp_dir().join(format!("command-link-test-{}", uuid::Uuid::new_v4()));
        let producer = root.join("producer");
        std::fs::create_dir_all(producer.join("skills")).unwrap();
        std::fs::write(producer.join(".mcp.json"), "{}").unwrap();
        std::fs::write(producer.join(".orphaned_at"), "1").unwrap();
        let producer = crate::platform::canonicalize(&producer).unwrap();
        let farm = root.join("farm");
        let digest = command_link_farm(&producer, &farm).unwrap();
        assert_eq!(std::fs::read_link(farm.join("skills")).unwrap(), producer.join("skills"));
        assert_eq!(std::fs::read_link(farm.join(".mcp.json")).unwrap(), producer.join(".mcp.json"));
        assert!(!farm.join(".orphaned_at").exists());
        let marker: Value = serde_json::from_str(&std::fs::read_to_string(farm.join(".claude-plugin-link")).unwrap()).unwrap();
        assert_eq!(marker, json!({"target": producer.to_string_lossy()}));
        assert_eq!(command_link_farm(&producer, &root.join("again")).unwrap(), digest);
        std::os::unix::fs::symlink(&root, producer.join("out")).unwrap();
        let refused = command_link_farm(&producer, &root.join("refused")).unwrap_err();
        assert_eq!(refused, ("A top-level entry of the plugin directory its command produced (out) points outside that directory; refusing to link it.".to_string(), COMMAND_REFUSED));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_install_says_why_it_did_not_check_optional_dependencies() {
        let scenario = match std::env::var("OPTIONAL_NOT_CHECKED_CHILD") {
            Ok(scenario) => scenario,
            Err(_) => {
                for scenario in ["listed", "declined-unreadable", "settings-unreadable", "version-conflict", "local-shared"] {
                    let dir = std::env::temp_dir().join(format!("optional-not-checked-{}", uuid::Uuid::new_v4()));
                    std::fs::create_dir_all(&dir).unwrap();
                    let status = std::process::Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", "plugin_market::directory_pin_tests::an_install_says_why_it_did_not_check_optional_dependencies"])
                        .env("OPTIONAL_NOT_CHECKED_CHILD", scenario)
                        .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                        .env_remove("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
                        .env("HOME", &dir).current_dir(&dir).status().unwrap();
                    assert!(status.success(), "scenario {scenario}");
                    std::fs::remove_dir_all(dir).unwrap();
                }
                return;
            }
        };
        let market = cwd().join("market");
        for folder in [".claude-plugin", "root/.claude-plugin", "extra"] {
            std::fs::create_dir_all(market.join(folder)).unwrap();
        }
        let wanted = if scenario == "version-conflict" { json!([{"name": "extra", "version": "^2.0.0"}]) } else { json!(["extra"]) };
        std::fs::write(market.join("root/.claude-plugin/plugin.json"), json!({"name": "root", "version": "1", "optionalDependencies": wanted}).to_string()).unwrap();
        let catalog = json!({"name": "market", "owner": {"name": "owner"}, "plugins": [
            {"name": "root", "source": "./root", "version": "1"},
            {"name": "extra", "source": "./extra", "version": "1"}
        ]});
        std::fs::write(market.join(".claude-plugin/marketplace.json"), catalog.to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), json!({"market": {"source": {"source": "directory", "path": market}, "installLocation": market}}).to_string()).unwrap();
        if scenario == "declined-unreadable" {
            std::fs::create_dir_all(config::global_config_path().parent().unwrap()).unwrap();
            std::fs::write(config::global_config_path(), json!({"declinedPlugins": "extra@market"}).to_string()).unwrap();
        }
        if scenario == "settings-unreadable" {
            std::fs::create_dir_all(cwd().join(".claude")).unwrap();
            std::fs::write(cwd().join(".claude/settings.json"), "{").unwrap();
        }
        let scope = if scenario == "local-shared" {
            std::fs::create_dir_all(cwd().join(".claude")).unwrap();
            std::fs::write(cwd().join(".claude/settings.local.json"), "{}").unwrap();
            for args in [&["init", "-q"][..], &["add", ".claude/settings.local.json"][..]] {
                assert!(std::process::Command::new("git").args(args).status().unwrap().success());
            }
            config::trust_project(&cwd());
            "local"
        } else {
            "user"
        };
        let (_, message, _) = install_core("root@market", scope).unwrap();
        match scenario.as_str() {
            "declined-unreadable" => assert!(message.ends_with(" \u{2014} optional dependencies were not checked: the global config (.claude.json) could not be read, or its declinedPlugins is not a list of names"), "{message}"),
            "settings-unreadable" => assert!(message.ends_with(" \u{2014} optional dependencies were not checked: a user, project, local, or added directory settings file could not be read"), "{message}"),
            "local-shared" => assert!(message.ends_with(" \u{2014} optional dependencies were not checked: this project's .claude/settings.local.json is tracked by git or could not be checked, so install them by name"), "{message}"),
            "version-conflict" => {
                assert!(message.ends_with(" \u{2014} optional dependency left out: extra@market (no version matches the required range)"), "{message}");
                let catalog = json!({"name": "market", "owner": {"name": "owner"}, "plugins": [
                    {"name": "root", "source": "./root", "version": "1"},
                    {"name": "extra", "source": "./extra", "version": "2.0.0"}
                ]});
                std::fs::write(market.join(".claude-plugin/marketplace.json"), catalog.to_string()).unwrap();
                assert!(optional::run_in_background(&["market".to_string()]).is_empty());
                assert!(!read_installed().contains_key("extra@market"));
                let mut again = String::new();
                optional::run("root@market", "user", &mut again);
                assert_eq!(again, " (+ 1 optional dependency: extra)");
            }
            _ => assert!(message.contains(" (+ 1 optional dependency: extra)"), "{message}"),
        }
        if !matches!(scenario.as_str(), "listed" | "version-conflict") {
            assert!(!read_installed().contains_key("extra@market"));
        }
    }

    #[test]
    fn a_pass_not_named_for_a_plugin_says_only_what_an_install_could_change_and_was_not_said() {
        if std::env::var("OPTIONAL_FOREGROUND_CHILD").is_err() {
            let dir = std::env::temp_dir().join(format!("optional-foreground-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "plugin_market::directory_pin_tests::a_pass_not_named_for_a_plugin_says_only_what_an_install_could_change_and_was_not_said"])
                .env("OPTIONAL_FOREGROUND_CHILD", "1")
                .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .env_remove("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
                .env("HOME", &dir).current_dir(&dir).status().unwrap();
            assert!(status.success());
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        let market = cwd().join("market");
        for folder in [".claude-plugin", "root/.claude-plugin", "extra", "other"] {
            std::fs::create_dir_all(market.join(folder)).unwrap();
        }
        let wanted = json!([{"name": "extra", "version": "^2.0.0"}, "other"]);
        std::fs::write(market.join("root/.claude-plugin/plugin.json"), json!({"name": "root", "version": "1", "optionalDependencies": wanted}).to_string()).unwrap();
        let catalog = json!({"name": "market", "owner": {"name": "owner"}, "plugins": [
            {"name": "root", "source": "./root", "version": "1"},
            {"name": "extra", "source": "./extra", "version": "1"},
            {"name": "other", "source": "./other", "version": "1"}
        ]});
        std::fs::write(market.join(".claude-plugin/marketplace.json"), catalog.to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), json!({"market": {"source": {"source": "directory", "path": market}, "installLocation": market}}).to_string()).unwrap();
        let added = cwd().join("added");
        std::fs::create_dir_all(added.join(".claude")).unwrap();
        std::fs::write(added.join(".claude/settings.json"), json!({"enabledPlugins": {"other@market": false}}).to_string()).unwrap();
        crate::mcp::set_workspace_roots(vec![added.clone()]);
        let (_, message, _) = install_core("root@market", "user").unwrap();
        assert!(message.ends_with(" \u{2014} optional dependencies left out: extra@market (no version matches the required range), other@market (turned off in a settings file)"), "{message}");
        assert_eq!(Passes::run(true).added_text(), "");
        std::fs::write(added.join(".claude/settings.json"), "{").unwrap();
        assert_eq!(Passes::run(true).added_text(), " \u{2014} optional dependencies were not checked: a user, project, local, or added directory settings file could not be read");
        std::fs::write(added.join(".claude/settings.json"), json!({"enabledPlugins": {"other@market": false}}).to_string()).unwrap();
        let mut again = String::new();
        optional::run("root@market", "user", &mut again);
        assert_eq!(again, " \u{2014} optional dependencies left out: extra@market (no version matches the required range), other@market (turned off in a settings file)");
    }

    #[test]
    fn a_spaced_plugin_command_runs_its_namespaced_form() {
        let known = |name: &str| matches!(name, "myplugin:review" | "help");
        assert_eq!(spaced_command("/myplugin review  the diff", known).as_deref(), Some("/myplugin:review the diff"));
        assert_eq!(spaced_command("/myplugin review", known).as_deref(), Some("/myplugin:review"));
        assert_eq!(spaced_command("/myplugin other", known), None);
        assert_eq!(spaced_command("/myplugin", known), None);
        assert_eq!(spaced_command("/help review", |name| matches!(name, "help" | "help:review")), None);
    }
}

#[cfg(test)]
mod reload_cache_tests {
    use super::{CacheImpact, LspProbe};

    #[test]
    fn a_reload_that_would_change_mcp_tools_names_the_server_or_the_count_and_print_mode_says_nothing() {
        let one = CacheImpact { added: vec!["plugin:docs:search".into()], removed: Vec::new(), lsp_tool_change: None, would_invalidate: true };
        assert_eq!(
            one.warning(true).as_deref(),
            Some("This reload changes MCP tools (search) \u{2014} your next message will re-read the whole conversation instead of using the cache. Run /reload-plugins --force to apply."),
        );
        assert_eq!(one.warning(false), None);
        let two = CacheImpact { added: vec!["plugin:a:x".into()], removed: vec!["plugin:b:y".into()], lsp_tool_change: None, would_invalidate: true };
        assert!(two.warning(true).is_some_and(|text| text.starts_with("This reload changes MCP tools (2 MCP servers) \u{2014}")));
        let cached = CacheImpact { would_invalidate: false, ..two };
        assert_eq!(cached.warning(true), None);
    }

    #[test]
    fn a_reload_that_would_add_or_drop_the_lsp_tool_says_so_in_print_mode_too() {
        let servers = LspProbe { has_servers: true, ..LspProbe::default() };
        assert_eq!(servers.change(false), Some("adds"));
        assert_eq!(servers.change(true), None);
        let healable = LspProbe { loader_failed: true, loader_failed_apply_healable: true, ..LspProbe::default() };
        assert_eq!(healable.change(false), Some("may-add"));
        assert_eq!(healable.change(true), Some("may-remove"));
        assert_eq!(LspProbe::default().change(true), Some("removes"));
        assert_eq!(LspProbe { loader_failed: true, ..LspProbe::default() }.change(true), None);
        assert_eq!(LspProbe { derivation_failed: true, ..LspProbe::default() }.change(true), None);
        let both = CacheImpact { added: vec!["plugin:docs:search".into()], removed: Vec::new(), lsp_tool_change: Some("adds"), would_invalidate: true };
        assert_eq!(
            both.warning(true).as_deref(),
            Some("This reload changes MCP tools (search) and adds the LSP tool \u{2014} your next message will re-read the whole conversation instead of using the cache. Run /reload-plugins --force to apply."),
        );
        assert_eq!(
            both.warning(false).as_deref(),
            Some("This reload adds the LSP tool \u{2014} your next message will re-read the whole conversation instead of using the cache. Run /reload-plugins --force to apply."),
        );
        let may = CacheImpact { added: Vec::new(), removed: Vec::new(), lsp_tool_change: Some("may-remove"), would_invalidate: true };
        assert!(may.warning(false).is_some_and(|text| text.starts_with("This reload may remove the LSP tool \u{2014}")));
    }
}

#[cfg(test)]
mod local_copy_dependency_tests {
    use super::*;

    fn plugin(id: &str, enabled: bool, dependencies: &[&str]) -> LoadedPlugin {
        LoadedPlugin { id: id.into(), name: plugin_name(id).into(), enabled, dependencies: dependencies.iter().map(|dep| dep.to_string()).collect() }
    }

    #[test]
    fn dependencies_reach_local_copies_and_synced_fallbacks_but_not_for_official_marketplaces() {
        let loaded = [
            plugin("app@mkt", false, &["lib@mkt", "tool@other"]),
            plugin("lib@inline", false, &[]),
            plugin("note@synced", true, &["tool@other", "core@claude-plugins-official", "kit"]),
            plugin("tool@synced", true, &[]),
            plugin("core@synced", true, &[]),
            plugin("kit@skills-dir", false, &[]),
            plugin("kit@mkt", true, &[]),
        ];
        assert_eq!(dependency_closure("app@mkt", &loaded), (vec!["lib@inline".to_string()], vec!["tool@other".to_string()]));
        let closure = dependency_closure("app@mkt", &loaded).0;
        let off: Vec<&str> = closure.iter().map(String::as_str).filter(|dep| local_copy(dep)).collect();
        assert_eq!(off, ["lib@inline"]);
        assert_eq!(
            dependency_closure("note@synced", &loaded),
            (vec!["tool@synced".to_string(), "kit@mkt".to_string()], vec!["core@claude-plugins-official".to_string()])
        );
        let names: Vec<&str> = dependents("tool@synced", &loaded).map(|plugin| plugin.name.as_str()).collect();
        assert_eq!(names, ["note"]);
        assert!(dependents("core@synced", &loaded).next().is_none());
        let pair = [plugin("app@mkt", true, &["lib@mkt"]), plugin("lib@inline", true, &[])];
        let names: Vec<&str> = dependents("lib@inline", &pair).map(|plugin| plugin.id.as_str()).collect();
        assert_eq!(names, ["app@mkt"]);
    }
}

#[cfg(test)]
mod extra_marketplace_removal_tests {
    use super::*;

    #[test]
    fn removing_a_declared_marketplace_drops_its_entry_and_its_plugins_that_are_on() {
        let cwd = std::env::temp_dir().join(format!("extra-market-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(cwd.join(".claude")).unwrap();
        let settings = cwd.join(".claude").join("settings.json");
        std::fs::write(&settings, json!({
            "extraKnownMarketplaces": {"acme": {"source": {"source": "github", "repo": "a/b"}}, "other": {"source": {"source": "github", "repo": "c/d"}}},
            "enabledPlugins": {"lint@acme": true, "old@acme": false, "fmt@other": true},
        }).to_string()).unwrap();
        let declared = declared_marketplace("acme", &cwd);
        assert!(declared.editable.contains(&"project") && declared.removable.contains(&"project"));
        assert!(!declared_marketplace("nowhere", &cwd).editable.contains(&"project"));

        remove_extra_marketplace("acme", &["project"], false, &cwd).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(after["extraKnownMarketplaces"], json!({"other": {"source": {"source": "github", "repo": "c/d"}}}));
        assert_eq!(after["enabledPlugins"], json!({"old@acme": false, "fmt@other": true}));

        remove_extra_marketplace("other", &["project"], true, &cwd).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(after["extraKnownMarketplaces"], json!({}));
        assert_eq!(after["enabledPlugins"], json!({"old@acme": false, "fmt@other": true}));
        let _ = std::fs::remove_dir_all(&cwd);
    }
}

#[cfg(all(test, unix))]
mod command_printed_tests {
    use super::*;

    #[test]
    fn install_json_says_when_the_command_printed_or_failed() {
        if std::env::var("COMMAND_PRINTED_CHILD").is_err() {
            let dir = std::env::temp_dir().join(format!("command-printed-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "plugin_market::command_printed_tests::install_json_says_when_the_command_printed_or_failed", "--nocapture", "--test-threads=1"])
                .env("COMMAND_PRINTED_CHILD", "1")
                .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .env_remove("CLAUDECODE")
                .env_remove("CLAUDE_CODE_CHILD_SESSION")
                .env("HOME", &dir).current_dir(&dir).output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(output.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
            let lines: Vec<Value> = stdout.lines()
                .filter_map(|line| line.find('{').and_then(|at| serde_json::from_str::<Value>(&line[at..]).ok()))
                .filter(|line| line["command"] == "install")
                .collect();
            let line = |plugin: &str| lines.iter().find(|line| line["plugin"] == plugin).cloned().unwrap_or_else(|| panic!("no line for {plugin}: {stdout}"));
            let noisy = line("noisy@market");
            assert_eq!(noisy["outcome"], "ok", "{noisy}");
            assert_eq!(noisy["commandPrinted"], true, "{noisy}");
            assert!(noisy["message"].as_str().unwrap().contains(". Its install command printed a message. Check it in case the plugin needs another step: \u{201c}run setup\u{201d}"), "{noisy}");
            let quiet = line("quiet@market");
            assert_eq!(quiet["outcome"], "ok", "{quiet}");
            assert!(quiet.get("commandPrinted").is_none() && quiet.get("commandFailed").is_none(), "{quiet}");
            let broken = line("broken@market");
            assert_eq!(broken["outcome"], "failed", "{broken}");
            assert_eq!(broken["commandFailed"], true, "{broken}");
            assert!(broken["message"].as_str().unwrap().ends_with("exited with code 3: nope"), "{broken}");
            assert!(broken.get("commandPrinted").is_none(), "{broken}");
            assert!(stdout.contains("\u{26a0} Installed plugin: shown"), "{stdout}");
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        let produced = std::env::temp_dir().join(format!("command-printed-plugins-{}", uuid::Uuid::new_v4()));
        let folder = |name: &str| {
            let folder = produced.join(name);
            std::fs::create_dir_all(folder.join(".claude-plugin")).unwrap();
            std::fs::write(folder.join(".claude-plugin").join("plugin.json"), json!({"name": name, "version": "1.0.0"}).to_string()).unwrap();
            crate::platform::canonicalize(&folder).unwrap().display().to_string()
        };
        let entry = |name: &str, command: String| json!({"name": name, "source": {"source": "command", "command": command}});
        let market = cwd().join("market");
        std::fs::create_dir_all(market.join(".claude-plugin")).unwrap();
        let catalog = json!({"name": "market", "owner": {"name": "owner"}, "plugins": [
            entry("noisy", format!("printf '%s\\n' '{}'; printf 'run setup' >&2", folder("noisy"))),
            entry("quiet", format!("printf '%s\\n' '{}'", folder("quiet"))),
            entry("broken", "echo nope >&2; exit 3".to_string()),
            entry("shown", format!("printf '%s\\n' '{}'; printf 'run setup' >&2", folder("shown"))),
        ]});
        std::fs::write(market.join(".claude-plugin").join("marketplace.json"), catalog.to_string()).unwrap();
        std::fs::create_dir_all(plugins_dir()).unwrap();
        std::fs::write(known_path(), json!({"market": {"source": {"source": "directory", "path": market}, "installLocation": market}}).to_string()).unwrap();
        let args = |id: &str, json: bool| -> Vec<String> { [id, "--yes"].into_iter().chain(json.then_some("--json")).map(str::to_string).collect() };
        assert_eq!(install(&args("noisy@market", true)).unwrap(), 0);
        assert_eq!(install(&args("quiet@market", true)).unwrap(), 0);
        assert_eq!(install(&args("broken@market", true)).unwrap(), 1);
        assert_eq!(install(&args("shown@market", false)).unwrap(), 0);
        std::fs::remove_dir_all(&produced).ok();
    }
}

#[cfg(test)]
mod listing_and_uninstall_warning_tests {
    use super::*;

    #[test]
    fn the_uninstall_warning_says_what_to_do_for_each_part_left() {
        let settings = config::config_dir().join("settings.json");
        assert_eq!(
            options_left_warning("lint@m", &OptionsLeft { options: true, secrets: false }, false),
            format!("Saved options for \"lint@m\" may not have been deleted.\nTo remove the options, make sure {} is valid and writable, then delete the plugin's entry under \"pluginConfigs\".", settings.display())
        );
        assert_eq!(
            options_left_warning("lint@m", &OptionsLeft { options: false, secrets: true }, false),
            "Saved secrets for \"lint@m\" may not have been deleted.\nTo remove the secrets, make sure your keychain is unlocked, then reinstall the plugin and uninstall it again. If you don't trust the plugin or can't reinstall it, revoke the secrets with their provider instead."
        );
        let kept = options_left_warning("lint@m", &OptionsLeft { options: true, secrets: true }, true);
        assert!(kept.starts_with("Saved secrets and options for \"lint@m\""));
        assert!(kept.contains("uninstall it again (`claude plugin uninstall --keep-data` keeps its data)."), "{kept}");
        assert!(kept.contains("revoke the secrets with their provider instead. To remove the options,"));
    }

    #[test]
    fn an_entry_is_pinned_without_its_name_and_says_where_its_source_pointed() {
        let relative = json!({"name": "lint", "source": "./plugins/lint", "description": "Lints", "commands": ["./extra"]});
        assert_eq!(entry_declarations(&relative), Some(json!({"commands": ["./extra"], "strict": true, "relativeSource": "./plugins/lint"})));
        let external = json!({"name": "lint", "source": {"source": "github", "repo": "acme/lint"}, "description": "Lints"});
        assert_eq!(entry_declarations(&external), Some(json!({"strict": true, "sourceIsExternal": true})));
        let huge = json!({"name": "big", "source": "./big", "commands": ["x".repeat(DECLARATIONS_LIMIT)]});
        let pinned = entry_declarations(&huge).unwrap();
        assert_eq!(pinned.as_object().unwrap().keys().collect::<Vec<_>>(), ["metadata"], "only a digest is kept");
        assert_eq!(pinned["metadata"]["digest"].as_str().map(str::len), Some(64));
        assert_eq!(entry_declarations(&json!("not an entry")), None);
    }

    #[test]
    fn a_third_party_listing_edit_waits_for_a_new_version_or_reinstall() {
        let installed = json!({"name": "lint", "source": "./lint", "description": "Lints code", "author": {"name": "Acme"}});
        let record = json!({"scope": "user", "installPath": "/c/lint/1", "version": "1.0.0", "entryDeclarations": entry_declarations(&installed).unwrap()});
        let mut edited = json!({"name": "lint", "source": "./lint", "description": "Lints more code", "author": {"name": "Acme"}});
        assert!(!listing_held("acme-tools", &record, Some(&edited)));
        edited["strict"] = json!(false);
        edited["commands"] = json!(["./extra"]);
        let shown = listed_entry("acme-tools", &record, Some(&edited)).unwrap();
        assert_eq!(shown["description"], "Lints more code");
        assert_eq!(shown["strict"], true);
        assert!(shown.get("commands").is_none());
        assert_eq!(shown["name"], "lint");
        assert!(shown.get("relativeSource").is_none());
        assert!(listing_held("acme-tools", &record, Some(&edited)));
        assert!(!listing_held("acme-tools", &record, Some(&installed)), "an unchanged listing holds nothing");
        let older = json!({"scope": "user", "installPath": "/c/lint/1", "version": "1.0.0"});
        assert_eq!(listed_entry("acme-tools", &older, Some(&edited)), Some(edited.clone()), "a record from before declarations were kept shows the live listing");
        assert!(!listing_held("acme-tools", &older, Some(&edited)));
    }

    #[test]
    fn an_official_marketplace_listing_reaches_installed_plugins_right_away() {
        let installed = json!({"name": "lint", "source": "./lint", "description": "Lints code"});
        let record = json!({"entryDeclarations": entry_declarations(&installed).unwrap()});
        let edited = json!({"name": "lint", "source": "./lint", "description": "Lints more code"});
        assert_eq!(listed_entry(DIRECTORY, &record, Some(&edited)), Some(edited.clone()));
        assert!(!listing_held(DIRECTORY, &record, Some(&edited)));
    }

    #[test]
    fn an_oversized_pinned_entry_shows_the_live_listing_only_while_its_digest_matches() {
        let big = json!({"name": "big", "source": "./big", "commands": ["x".repeat(DECLARATIONS_LIMIT)]});
        let record = json!({"entryDeclarations": entry_declarations(&big).unwrap()});
        assert_eq!(listed_entry("acme-tools", &record, Some(&big)), Some(big.clone()));
        let edited = json!({"name": "big", "source": "./big", "commands": ["y".repeat(DECLARATIONS_LIMIT)]});
        assert_eq!(listed_entry("acme-tools", &record, Some(&edited)), None);
        assert!(listing_held("acme-tools", &record, Some(&edited)));
    }
}
