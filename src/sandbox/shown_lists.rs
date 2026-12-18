use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{list_of, resolve, rule_contents, source_path};

#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Shown {
    pub reads_denied: Vec<String>,
    pub reads_allowed_anyway: Vec<String>,
    pub writes_allowed: Vec<String>,
    pub writes_denied: Vec<String>,
}

pub(crate) struct Inputs<'a> {
    pub tiers: &'a [(String, Value)],
    pub allow_read: &'a [String],
    pub stores: Option<super::CredentialStores>,
    pub allow_write: &'a [String],
    pub cwd: &'a Path,
    pub launch: Option<&'a Path>,
    pub session_id: &'a str,
    pub config: PathBuf,
    pub global_config: PathBuf,
    pub home: PathBuf,
    pub temp_root: PathBuf,
    pub managed_settings: PathBuf,
    pub managed_drop_ins: PathBuf,
    pub legacy_local: Option<PathBuf>,
    pub flag_agents: Vec<PathBuf>,
    pub exe: PathBuf,
    pub uid: u32,
    pub macos: bool,
    pub windows: bool,
    pub filesystem_disabled: bool,
    pub gate: &'a dyn Fn(&str) -> bool,
    pub env: &'a dyn Fn(&str) -> Option<String>,
}

impl<'a> Inputs<'a> {
    pub(crate) fn session(tiers: &'a [(String, Value)], policy: &'a super::Policy, cwd: &'a Path, session_id: &'a str) -> Inputs<'a> {
        Inputs {
            tiers,
            allow_read: &policy.allow_read,
            stores: super::credential_stores(policy),
            allow_write: &policy.allow_write,
            cwd,
            launch: crate::worktree_launch::launch_dir(),
            session_id,
            config: crate::config::config_dir(),
            global_config: crate::config::global_config_path(),
            home: super::home_dir(),
            temp_root: crate::temp_root::root_path(),
            managed_settings: crate::config::managed_settings_path(),
            legacy_local: crate::config::legacy_local_settings_file(cwd),
            managed_drop_ins: crate::managed_settings::drop_in_dir(),
            flag_agents: crate::agents::flag_agents_files(),
            exe: std::env::current_exe().unwrap_or_default(),
            uid: crate::platform::getuid().unwrap_or(0),
            macos: cfg!(target_os = "macos"),
            windows: cfg!(windows),
            filesystem_disabled: policy.filesystem_disabled,
            gate: &session_gate,
            env: &session_env,
        }
    }
}

fn session_gate(name: &str) -> bool {
    crate::config::growthbook_safe_gate(name, true)
}

fn session_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn made(path: &Path) -> PathBuf {
    resolve(path)
}

fn uo(path: &Path) -> PathBuf {
    if let Ok(real) = crate::platform::canonicalize(path) {
        return real;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => crate::platform::canonicalize(parent).map(|real| real.join(name)).unwrap_or_else(|_| path.to_path_buf()),
        _ => path.to_path_buf(),
    }
}

fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

fn ur(path: &Path) -> PathBuf {
    if is_link(path) {
        crate::platform::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    }
}

fn ri(path: &Path) -> Vec<PathBuf> {
    if is_link(path) {
        match crate::platform::canonicalize(path) {
            Ok(real) => vec![real, path.to_path_buf()],
            Err(_) => vec![path.to_path_buf()],
        }
    } else {
        vec![path.to_path_buf()]
    }
}

fn zs(path: &Path, windows: bool) -> String {
    let path = text(path);
    if windows { path } else { path.replace('[', "[[]") }
}

fn has_glob(entry: &str) -> bool {
    entry.contains(['*', '?', '['])
}

fn dedupe(entries: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    entries.into_iter().filter(|entry| seen.insert(entry.clone())).collect()
}

fn tb(entry: &str) -> String {
    match entry.strip_suffix("/**") {
        Some("") => "/".to_string(),
        Some(rest) => rest.to_string(),
        None => entry.to_string(),
    }
}

fn real_path_twins(entries: Vec<String>, read: bool, globs: bool, macos: bool, home: &Path) -> Vec<String> {
    if !macos {
        return entries;
    }
    let mut twins = Vec::new();
    for entry in &entries {
        let unescaped = if read { entry.replace("[[]", "\0") } else { entry.clone() };
        let glob = has_glob(&unescaped);
        let spelled = match unescaped.strip_prefix("~/") {
            Some(rest) => text(&home.join(rest)),
            None if unescaped == "~" => text(home),
            None => unescaped.clone(),
        }
        .replace('\0', "[");
        if glob && !globs {
            continue;
        }
        let base = if glob { text(&super::glob_base(&spelled)) } else { spelled.clone() };
        if !Path::new(&base).is_absolute() {
            continue;
        }
        let rest = &spelled[base.len()..];
        let real = resolve(Path::new(&base));
        if text(&real) != base {
            twins.push(format!("{}{rest}", text(&real)));
        }
    }
    let mut out = entries;
    out.extend(twins);
    out
}

fn temp_root_real(input: &Inputs) -> String {
    let real = text(&uo(&input.temp_root));
    if real.ends_with(std::path::MAIN_SEPARATOR) { real } else { format!("{real}{}", std::path::MAIN_SEPARATOR) }
}

fn sources_in_order<'a>(tiers: &'a [(String, Value)]) -> Vec<(&'a str, &'a Value)> {
    ["userSettings", "projectSettings", "localSettings", "flagSettings", "policySettings"]
        .into_iter()
        .flat_map(|name| tiers.iter().filter(move |(source, _)| source == name).map(|(source, value)| (source.as_str(), value)))
        .collect()
}

const GLOBAL_CONFIG_FILES: [&str; 4] = [".claude.json", ".claude-staging-oauth.json", ".claude-local-oauth.json", ".claude-custom-oauth.json"];

const CONFIG_WRITE_DENIES: [&str; 21] = [
    "shell-snapshots",
    "session-env",
    "plugins",
    "hooks",
    "skills",
    "workflows",
    "commands",
    "agents",
    "routines",
    "rules",
    "output-styles",
    "scheduled_tasks.json",
    "launch.json",
    "CLAUDE.md",
    "projects",
    "daemon.json",
    "policy-limits.json",
    "policy-limits.json.signature.json",
    "policy-limits.json.signature-iat.json",
    "policy-limits.json.stamp.json",
    "backups",
];

fn runs_of(dir: &Path, out: &mut Vec<PathBuf>) {
    let dot = dir.join(".claude");
    for name in ["launch.json", "workflows", "routines", "output-styles", "scheduled_tasks.json", "loop.md"] {
        out.push(dot.join(name));
    }
    out.push(dir.join(".mcp.json"));
}

fn claude_folder_of(dir: &Path, out: &mut Vec<PathBuf>) {
    runs_of(dir, out);
    let dot = dir.join(".claude");
    for name in ["skills", "commands", "agents", "hooks", "settings.json", "settings.local.json"] {
        out.push(dot.join(name));
    }
}

fn either_case(path: &str) -> String {
    let (head, last) = match path.rfind('/') {
        Some(at) => path.split_at(at + 1),
        None => ("", path),
    };
    let mut out = String::from(head);
    for ch in last.chars() {
        if ch.is_ascii_alphabetic() || ch == '[' {
            out.push_str(&format!("[{}{}]", ch.to_ascii_lowercase(), ch.to_ascii_uppercase()));
        } else {
            out.push(ch);
        }
    }
    out
}

fn first_missing(path: &Path) -> PathBuf {
    if std::fs::symlink_metadata(path).is_ok() {
        return path.to_path_buf();
    }
    let mut missing = path.to_path_buf();
    let mut cursor = path.parent();
    while let Some(dir) = cursor {
        if std::fs::symlink_metadata(dir).is_ok() {
            let name = missing.strip_prefix(dir).ok().and_then(|rest| rest.components().next()).map(|part| part.as_os_str().to_owned());
            return match name {
                Some(name) => resolve(dir).join(name),
                None => missing,
            };
        }
        missing = dir.to_path_buf();
        cursor = dir.parent();
    }
    path.to_path_buf()
}

pub(crate) fn build(input: &Inputs) -> Shown {
    let config = &input.config;
    let home = &input.home;
    let claude_home = home.join(".claude");
    let cwd = input.cwd;
    let launch = input.launch.filter(|launch| *launch != cwd);
    let homes = super::profile_dirs(&input.config, home);
    let temp = temp_root_real(input);
    let temp_path = PathBuf::from(&temp);
    let gate = input.gate;
    let unix = !input.windows;
    let sources = sources_in_order(input.tiers);

    let mut reads: Vec<String> = Vec::new();
    let mut writes: Vec<PathBuf> = Vec::new();

    let settings_files = [
        config.join("settings.json"),
        cwd.join(".claude").join("settings.json"),
        crate::config::local_settings_file(cwd),
        input.managed_settings.clone(),
    ];
    writes.extend(settings_files.iter().chain(&input.legacy_local).chain(&input.flag_agents).map(|path| ur(path)));
    writes.push(input.managed_drop_ins.clone());
    if let Some(launch) = launch {
        for name in ["settings.json", "settings.local.json"] {
            writes.push(ur(&launch.join(".claude").join(name)));
        }
    }
    for name in ["skills", "hooks"] {
        writes.push(cwd.join(".claude").join(name));
        if let Some(launch) = launch {
            writes.push(launch.join(".claude").join(name));
        }
    }
    writes.push(config.join("local"));
    writes.push(cwd.join(".claude").join(".cc-writes"));
    if let Some(launch) = launch {
        writes.push(launch.join(".claude").join(".cc-writes"));
    }
    writes.push(config.join(".cc-writes"));
    writes.push(config.join("jobs"));
    let seed_admin = config.join("seed-admin");
    writes.extend(ri(&seed_admin));
    reads.push(zs(&made(&seed_admin), input.windows));
    writes.push(config.join("daemon"));
    for dir in &homes {
        for name in ["daemon", "file-history"] {
            writes.extend(ri(&dir.join(name)));
            reads.push(zs(&made(&dir.join(name)), input.windows));
        }
    }
    if unix {
        let base = match ((input.env)("TERMUX_VERSION"), (input.env)("PREFIX")) {
            (Some(_), Some(prefix)) => PathBuf::from(prefix).join("tmp"),
            _ => PathBuf::from("/tmp"),
        };
        let daemon = base.join(format!("cc-daemon-{}", input.uid));
        if !owned_by_another(&daemon, input.uid) {
            writes.extend(ri(&daemon));
            reads.push(zs(&made(&daemon), input.windows));
        }
    }
    let bridge_spawn = claude_home.join("bridge-spawn");
    writes.push(bridge_spawn.clone());
    reads.push(text(&made(&bridge_spawn)));
    writes.extend(ri(&claude_home.join("child-logs")));
    if gate("bot_protected_tengu_velvety_plum") {
        let cache = cache_root(input);
        if !std::fs::metadata(&cache).is_ok_and(|meta| !meta.is_dir()) {
            writes.extend(ri(&cache));
        }
    }
    if unix && gate("bot_protected_tengu_mossy_lintel") {
        let run = resolve(&claude_home.join("remote").join("run"));
        let under_home = resolve(home).join(".claude").join("remote").join("run");
        for path in dedupe(vec![text(&run), text(&under_home)]) {
            reads.push(zs(Path::new(&path), input.windows));
        }
    }
    let edit_diff = temp_path.join("bash-edit-diff");
    writes.extend(ri(&edit_diff));
    reads.push(text(&edit_diff));
    if input.macos && gate("bot_protected_tengu_witty_minsky") {
        reads.push("/dev/tty[p-w]*".to_string());
    }
    for name in CONFIG_WRITE_DENIES {
        writes.push(ur(&config.join(name)));
    }
    for name in ["loop.md", "cowork_plugins", "sessions"] {
        writes.push(config.join(name));
    }
    // The dev-mods root, as it resolves and as written.
    writes.push(resolve(config).join("dev-mods"));
    writes.push(config.join("dev-mods"));
    writes.push(temp_path.join(crate::config::encode_project_path(cwd)).join(input.session_id).join("tasks"));
    if unix && gate("bot_protected_tengu_graceful_dream") {
        writes.push(temp_path.join("plugin-tool-staging"));
    }
    if unix {
        let real = uo(&input.temp_root);
        let host = real.parent().unwrap_or(Path::new("/")).join(format!("claude-host-{}", input.uid));
        if !is_link(&host) && !owned_by_another(&host, input.uid) {
            writes.push(host);
        }
        writes.push(config.join("rm-guard"));
    }
    for name in ["mcp-skill-archives", "mcp-discovery-cache", "shares"] {
        writes.push(config.join(name));
    }
    for dir in &homes {
        writes.push(dir.join("cache").join("model-catalog"));
    }
    for name in ["todos", "statsig", "logs", "access-audit", "remote-settings-helper-consent", "remote-settings-consent.json", "remote-settings.json"] {
        writes.push(config.join(name));
    }
    for suffix in [".signature.json", ".signature-iat.json", ".synced-at"] {
        writes.push(config.join(format!("remote-settings.json{suffix}")));
    }
    writes.push(config.join("state"));
    writes.push(claude_home.join("state"));
    #[cfg(unix)]
    if unix {
        let grants = super::runner_folders::grants(input.tiers);
        let extra = (input.env)("CLAUDE_RUNNER_DENY_WRITE_FOLDERS");
        writes.extend(super::runner_folders::denied(home, launch.unwrap_or(cwd), &grants, extra));
    }
    if gate("tengu_resilient_adleman") {
        writes.push(home.join(".claude").join("ssh"));
    }
    let exe = text(&input.exe);
    let marker = format!("{0}claude{0}versions{0}", std::path::MAIN_SEPARATOR);
    if unix && gate("bot_protected_tengu_wobbly_treehouse") {
        if let Some(at) = exe.rfind(&marker) {
            let install = PathBuf::from(&exe[..at + "/claude".len()]);
            writes.push(install.clone());
            writes.push(install.join("versions"));
            if input.macos {
                writes.push(home.join(".local").join("bin").join("claude"));
            }
        }
    }
    let cache_base = (input.env)("XDG_CACHE_HOME").map(PathBuf::from).filter(|dir| dir.is_absolute()).unwrap_or_else(|| home.join(".cache"));
    let staging = cache_base.join("claude").join("staging");
    writes.extend(ri(&staging));
    if input.macos {
        let real = resolve(&cache_base);
        if real != cache_base {
            writes.push(real.join("claude").join("staging"));
        }
    }
    let global_dir = input.global_config.parent().map(Path::to_path_buf).unwrap_or_else(|| home.clone());
    for name in GLOBAL_CONFIG_FILES {
        writes.push(ur(&global_dir.join(name)));
    }
    writes.push(ur(&config.join(".config.json")));
    writes.push(ur(&config.join(".credentials.json")));
    writes.push(ur(&claude_home.join(".device-keys.json")));
    for dir in &homes {
        writes.push(ur(&dir.join(".credentials.json")));
    }
    if let Some(store) = (input.env)("ANTHROPIC_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| (input.env)("XDG_CONFIG_HOME").map(|dir| PathBuf::from(dir).join("anthropic")))
        .or_else(|| Some(home.join(".config").join("anthropic")))
    {
        writes.push(crate::platform::canonicalize(&store).unwrap_or(store));
    }
    if let Some(file) = (input.env)("CLAUDE_CODE_HOST_CREDS_FILE") {
        writes.push(PathBuf::from(file));
    }
    let mut ide = vec![config.join("ide")];
    if (input.env)("CLAUDE_CONFIG_DIR").is_some() {
        ide.push(claude_home.join("ide"));
    }
    for dir in dedupe(ide.iter().map(|dir| text(&crate::platform::canonicalize(dir).unwrap_or_else(|_| dir.clone()))).collect()) {
        reads.push(dir.clone());
        writes.push(PathBuf::from(dir));
    }
    runs_of(cwd, &mut writes);
    let home_real = PathBuf::from(crate::unicode_norm::nfc(&text(&resolve(home))));
    let starts: Vec<&Path> = std::iter::once(cwd).chain(launch).collect();
    for start in &starts {
        for dir in start.ancestors() {
            if !super::automount::is_autofs_map_root(dir) {
                claude_folder_of(dir, &mut writes);
            }
            if dir == home_real {
                break;
            }
        }
    }
    for start in &starts {
        writes.extend(start.ancestors().filter(|dir| !super::automount::is_autofs_map_root(dir)).map(|dir| dir.join(".mcp.json")));
    }
    claude_folder_of(&home_real, &mut writes);
    writes.extend(home_real.ancestors().filter(|dir| !super::automount::is_autofs_map_root(dir)).map(|dir| dir.join(".mcp.json")));
    if let Some(launch) = launch.filter(|launch| launch.starts_with(cwd)) {
        for dir in launch.ancestors().take_while(|dir| *dir != cwd) {
            runs_of(dir, &mut writes);
        }
    }
    if !cwd.join(".git").exists() {
        let head = cwd.join("HEAD");
        if input.macos || head.is_file() {
            writes.push(head);
        }
        for name in ["objects", "refs"] {
            let path = cwd.join(name);
            if input.macos || path.exists() {
                writes.push(path);
            }
        }
        if input.macos {
            writes.push(cwd.join(".git"));
        }
    }
    let mut writes: Vec<String> = writes.iter().map(|path| text(path)).collect();
    let cwd_text = text(cwd);
    if input.macos && gate("tengu_golden_pebble") && !cwd_text.contains(['*', '?']) {
        let base = format!("{}/**/.[gG][iI][tT]", zs(cwd, input.windows));
        for fi in ["[fF][iI]", "\u{FB01}", "[fF]\u{131}"] {
            for k in ["[kK]", "\u{212A}"] {
                writes.push(format!("{base}/[cC][oO][nN]{fi}[gG].[lL][oO][cC]{k}"));
            }
        }
    }
    for (source, settings) in &sources {
        for entry in rule_contents(settings, "deny", "Edit") {
            writes.push(text(&source_path(&entry, source, true)));
        }
        for entry in rule_contents(settings, "deny", "Read") {
            reads.push(text(&source_path(&entry, source, true)));
        }
        for entry in list_of(settings.pointer("/sandbox/filesystem/denyWrite")) {
            writes.push(text(&source_path(&entry, source, false)));
        }
        for entry in list_of(settings.pointer("/sandbox/filesystem/denyRead")) {
            reads.push(text(&source_path(&entry, source, false)));
        }
    }
    // The git config files (`gitConfigEnds`) and, on macOS, each in every
    // spelling the file system folds together (`UP`).
    let mut last: Vec<String> = Vec::new();
    if unix {
        let real_home = resolve(home);
        let folders: Vec<PathBuf> = (input.env)("XDG_CONFIG_HOME")
            .into_iter()
            .map(PathBuf::from)
            .chain([real_home.join(".config")])
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("git"))
            .collect();
        let mut files: Vec<PathBuf> = vec![real_home.join(".gitconfig")];
        files.extend(["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"].into_iter().filter_map(|name| (input.env)(name)).map(PathBuf::from).filter(|path| path.is_absolute()));
        for folder in &folders {
            files.push(folder.join("config"));
            files.push(folder.clone());
        }
        for file in files {
            if is_link(&file) || !folders.iter().any(|folder| file.parent() == Some(folder.as_path())) {
                last.push(text(&ur(&file)));
            }
        }
        last = dedupe(last);
        if input.macos {
            for file in &last {
                let missing = text(&first_missing(Path::new(file)));
                let ligature = match missing.rfind('/') {
                    Some(at) => format!("{}{}", &missing[..at + 1], missing[at + 1..].replace("fi", "\u{FB01}").replace("Fi", "\u{FB01}").replace("fI", "\u{FB01}").replace("FI", "\u{FB01}")),
                    None => missing.clone(),
                };
                for spelling in [missing.clone(), ligature, format!("{file}.lock")] {
                    writes.push(either_case(&spelling));
                }
            }
        }
        if gate("tengu_placid_lantern") {
            for name in [".ssh", ".claude/remote"] {
                let folder = home.join(name);
                let mut spellings: Vec<String> = ri(&folder).iter().map(|path| text(path)).collect();
                spellings.push(text(&real_home.join(name)));
                spellings.push(text(&resolve(&folder)));
                last.extend(dedupe(spellings));
            }
        }
    }
    writes.retain(|entry| !last.contains(entry));
    writes.extend(last);
    let writes_denied = dedupe(real_path_twins(dedupe(writes), false, gate("tengu_hushed_caraway"), input.macos, home));
    let reads = dedupe(real_path_twins(dedupe(reads), true, false, input.macos, home));

    let mut reads_denied: Vec<String> = dedupe(reads.iter().map(|entry| tb(entry)).collect());
    for (source, settings) in sources.iter().filter(|_| !input.filesystem_disabled) {
        let repo = matches!(*source, "projectSettings" | "localSettings");
        for file in settings.pointer("/sandbox/credentials/files").and_then(Value::as_array).into_iter().flatten() {
            let mask = file.get("mode").and_then(Value::as_str) == Some("mask");
            let Some(path) = file.get("path").and_then(Value::as_str) else { continue };
            if mask && repo {
                continue;
            }
            let path = tb(&text(&source_path(path, source, false)));
            if !reads_denied.contains(&path) {
                reads_denied.push(path);
            }
        }
    }
    let mut reads_allowed_anyway = Vec::new();
    if let Some(stores) = &input.stores {
        for path in &stores.denies {
            let entry = tb(&text(path));
            if !reads_denied.contains(&entry) {
                reads_denied.push(entry);
            }
        }
        reads_allowed_anyway.extend(stores.readable.iter().map(|path| tb(&text(path))));
    }
    if !reads_denied.is_empty() {
        reads_allowed_anyway.extend(input.allow_read.iter().map(|entry| tb(entry)));
        reads_allowed_anyway = dedupe(reads_allowed_anyway);
    }

    let mut writes_allowed: Vec<String> = Vec::new();
    if !input.filesystem_disabled {
        writes_allowed.extend(["/dev/stdout", "/dev/stderr", "/dev/null", "/dev/tty", "/dev/dtracehelper", "/dev/autofs_nowait", "/tmp/claude", "/private/tmp/claude"].map(str::to_string));
        for name in [".npm/_logs", ".claude/debug"] {
            let spellings = [home.join(name), resolve(home).join(name)];
            let covered = |list: &[String]| list.iter().filter(|entry| !has_glob(entry)).any(|entry| spellings.iter().any(|path| path.starts_with(entry)));
            if !covered(&reads_denied) || covered(&reads_allowed_anyway) {
                writes_allowed.push(text(&home.join(name)));
            }
        }
    }
    if !super::eval_confined() {
        writes_allowed.push(".".to_string());
    }
    writes_allowed.push(temp);
    for (source, settings) in &sources {
        for entry in list_of(settings.pointer("/sandbox/filesystem/allowWrite")).into_iter().filter(|entry| input.allow_write.contains(entry)) {
            writes_allowed.push(tb(&text(&source_path(&entry, source, false))));
        }
    }
    Shown { reads_denied, reads_allowed_anyway, writes_allowed: dedupe(writes_allowed), writes_denied }
}

fn owned_by_another(path: &Path, uid: u32) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).is_ok_and(|meta| meta.uid() != uid)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, uid);
        false
    }
}

fn cache_root(input: &Inputs) -> PathBuf {
    if input.macos {
        input.home.join("Library").join("Caches").join("claude-cli-nodejs")
    } else if input.windows {
        (input.env)("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| input.home.join("AppData").join("Local")).join("claude-cli-nodejs").join("Cache")
    } else {
        (input.env)("XDG_CACHE_HOME").map(PathBuf::from).unwrap_or_else(|| input.home.join(".cache")).join("claude-cli-nodejs")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;

    struct Fixture {
        base: PathBuf,
        real: PathBuf,
        link: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn fixture() -> Fixture {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let name = format!("shown-lists-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        let made = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&made).unwrap();
        let base = crate::platform::canonicalize(&made).unwrap();
        let real = base.join("real");
        for name in ["cfg", "home", "cwd"] {
            std::fs::create_dir_all(real.join(name)).unwrap();
        }
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        Fixture { base, real, link }
    }

    fn all_on(_: &str) -> bool {
        true
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn inputs<'a>(fixture: &Fixture, tiers: &'a [(String, Value)], allow_write: &'a [String], cwd: &'a Path, macos: bool) -> Inputs<'a> {
        Inputs {
            tiers,
            allow_read: &[],
            stores: None,
            allow_write,
            cwd,
            launch: None,
            session_id: "s1",
            config: fixture.link.join("cfg"),
            global_config: fixture.link.join("cfg").join(".claude.json"),
            home: fixture.link.join("home"),
            temp_root: fixture.link.join("claude-1"),
            managed_settings: PathBuf::from("/Library/Application Support/ClaudeCode/managed-settings.json"),
            managed_drop_ins: PathBuf::from("/Library/Application Support/ClaudeCode/managed-settings.d"),
            legacy_local: None,
            flag_agents: Vec::new(),
            exe: PathBuf::from("/opt/claude"),
            uid: 1,
            macos,
            windows: false,
            filesystem_disabled: false,
            gate: &all_on,
            env: &no_env,
        }
    }

    fn s(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn the_config_tab_lists_the_runtimes_protected_paths_each_also_as_it_resolves() {
        let fixture = fixture();
        let (real, link) = (&fixture.real, &fixture.link);
        let cwd = real.join("cwd");
        let tiers = vec![("userSettings".to_string(), json!({"sandbox": {"filesystem": {"denyRead": [s(&link.join("home/secrets"))], "allowWrite": ["/tmp/build"]}}}))];
        let allow_write = vec!["/tmp/build".to_string()];
        let shown = build(&inputs(&fixture, &tiers, &allow_write, &cwd, true));

        let reads: Vec<&str> = shown.reads_denied.iter().map(String::as_str).collect();
        assert_eq!(reads[0], s(&real.join("cfg/seed-admin")));
        assert_eq!(&reads[1..7], [
            s(&real.join("cfg/daemon")), s(&real.join("cfg/file-history")),
            s(&real.join("home/.dario/daemon")), s(&real.join("home/.dario/file-history")),
            s(&real.join("home/.claude/daemon")), s(&real.join("home/.claude/file-history")),
        ]);
        assert!(reads.contains(&"/dev/tty[p-w]*"));
        let ide = reads.iter().position(|entry| *entry == s(&link.join("cfg/ide"))).unwrap();
        assert_eq!(&reads[ide..], [s(&link.join("cfg/ide")), s(&link.join("home/secrets")), s(&real.join("cfg/ide")), s(&real.join("home/secrets"))]);

        let writes = &shown.writes_denied;
        assert_eq!(&writes[..7], [
            s(&link.join("cfg/settings.json")),
            s(&cwd.join(".claude/settings.json")),
            s(&cwd.join(".claude/settings.local.json")),
            "/Library/Application Support/ClaudeCode/managed-settings.json".to_string(),
            "/Library/Application Support/ClaudeCode/managed-settings.d".to_string(),
            s(&cwd.join(".claude/skills")),
            s(&cwd.join(".claude/hooks")),
        ]);
        let literal = writes.iter().position(|entry| *entry == s(&link.join("cfg/settings.json"))).unwrap();
        let twin = writes.iter().position(|entry| *entry == s(&real.join("cfg/settings.json"))).unwrap();
        let ssh = writes.iter().position(|entry| *entry == s(&real.join("home/.ssh"))).unwrap();
        assert!(literal < ssh && ssh < twin, "twins follow the login folders");
        assert_eq!(writes[ssh - 1], s(&link.join("home/.ssh")));
        assert!(writes.contains(&s(&real.join("claude-1").join(crate::config::encode_project_path(&cwd)).join("s1/tasks"))));
        assert_eq!(writes.iter().filter(|entry| **entry == s(&real.join("cfg/dev-mods"))).count(), 1);

        assert_eq!(shown.writes_allowed, [
            "/dev/stdout", "/dev/stderr", "/dev/null", "/dev/tty", "/dev/dtracehelper", "/dev/autofs_nowait", "/tmp/claude", "/private/tmp/claude",
            s(&link.join("home/.npm/_logs")).as_str(), s(&link.join("home/.claude/debug")).as_str(), ".", format!("{}/", s(&real.join("claude-1"))).as_str(), "/tmp/build",
        ]);
    }

    #[test]
    fn off_macos_nothing_is_listed_twice_and_a_denied_home_drops_the_runtimes_home_grants() {
        let fixture = fixture();
        let cwd = fixture.real.join("cwd");
        let home = s(&fixture.link.join("home"));
        let tiers = vec![("userSettings".to_string(), json!({"sandbox": {"filesystem": {"denyRead": [home.clone()]}}}))];
        let shown = build(&inputs(&fixture, &tiers, &[], &cwd, false));
        assert!(shown.reads_denied.contains(&home));
        assert!(!shown.reads_denied.contains(&s(&fixture.real.join("home"))));
        assert!(!shown.writes_denied.contains(&s(&fixture.real.join("cfg/settings.json"))));
        assert!(!shown.reads_denied.contains(&"/dev/tty[p-w]*".to_string()));
        assert!(!shown.writes_allowed.iter().any(|entry| entry.ends_with(".npm/_logs") || entry.ends_with(".claude/debug")));
    }
}
