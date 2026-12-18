use std::path::{Path, PathBuf};

pub(crate) struct Text {
    pub message: &'static str,
    pub reason: &'static str,
    pub breaker: Option<&'static str>,
}

pub(super) const JOBS: Text = Text { message: "This path is in, or leads into, the jobs folder of the Claude Code config directory ($CLAUDE_CONFIG_DIR or ~/.claude); a Windows short name such as CLAUDE~1 counts as the folder in its place. Claude Code restarts background sessions from the files there, so they cannot be written directly. Scratch files of a background session go in $CLAUDE_JOB_DIR/tmp. A person can stop, restart or remove a session in `claude agents`, or with `claude stop <id>`, `claude respawn <id>` or `claude rm <id>`.", reason: "This writes to the Claude Code jobs folder. A file there can give a background session more permissions or run a command without asking anyone.", breaker: None };
pub(super) const DAEMON: Text = Text { message: "This path is in, or leads into, the daemon folder of the Claude Code config directory ($CLAUDE_CONFIG_DIR or ~/.claude); a Windows short name such as CLAUDE~1 counts as the folder in its place. The service that runs background sessions acts on the files there, so they cannot be written directly. A person can check the service with `claude daemon status`.", reason: "This writes to the Claude Code daemon folder. A file there can start a background session without asking anyone.", breaker: None };
pub(super) const DAEMON_JSON: Text = Text { message: "This path is daemon.json in the Claude Code config directory ($CLAUDE_CONFIG_DIR or ~/.claude), or a link, temp file or short name that stands in for it; above it, a Windows short name such as CLAUDE~1 counts as the folder in its place. The service that runs background sessions starts the workers listed there, so it cannot be written directly. A person can change it in an editor.", reason: "This writes to the Claude Code daemon.json, or to a file that stands in for it. The service that runs background sessions starts the workers listed there without asking anyone.", breaker: None };
pub(super) const SHELL_SNAPSHOTS: Text = Text { message: "This path is in, or leads into, the shell-snapshots folder of the Claude Code config directory ($CLAUDE_CONFIG_DIR or ~/.claude); a Windows short name such as SHELL-~1 or CLAUDE~1 counts as the folder in its place. Each Bash command first runs a snapshot, kept there, of the shell setup (aliases, functions, options), so the files cannot be written directly. Claude Code takes a new snapshot each time it starts, so a person can change their shell startup file, such as ~/.bashrc or ~/.zshrc, and restart Claude Code.", reason: "This writes to the Claude Code shell-snapshots folder. Each Bash command first runs a file from there, without asking anyone.", breaker: None };
pub(super) const SESSION_ENV: Text = Text { message: "This path is in, or leads into, the session-env folder of the Claude Code config directory ($CLAUDE_CONFIG_DIR or ~/.claude); a Windows short name such as SESSIO~1 or CLAUDE~1 counts as the folder in its place. Claude Code runs the scripts that hooks leave there ahead of Bash commands, so they cannot be written directly. To set variables for later Bash commands, a person can add a SessionStart hook that appends export lines to the file named in $CLAUDE_ENV_FILE.", reason: "This writes to the Claude Code session-env folder. Claude Code runs the scripts there ahead of Bash commands, without asking anyone.", breaker: None };
pub(super) const RM_GUARD: Text = Text { message: "Claude Code's file tools do not write to the rm-guard folder of the Claude Code config directory ($CLAUDE_CONFIG_DIR or ~/.claude), or through a link into it: a script there can run in place of rm. Write the file somewhere else.", reason: "This writes to the Claude Code rm-guard folder. A script there can run in place of rm in later shell commands, without asking anyone.", breaker: None };
pub(super) const DELETED_TRANSCRIPTS: Text = Text { message: "Claude Code's file tools do not write to state/deleted-transcripts in the Claude Code config directory ($CLAUDE_CONFIG_DIR or ~/.claude): a file there can stop a running session from saving its transcript.", reason: "This writes a file that can stop a running session from saving its transcript.", breaker: None };
pub(super) const SEED_ADMIN: Text = Text { message: "~/.claude/seed-admin holds the private git directories of cloud-session uploads and is managed by Claude Code; it cannot be written directly", reason: "seed-admin git configuration is a code-execution surface for the upload", breaker: None };
pub(super) const SETTINGS_REVIEW: Text = Text { message: "Staged Claude Code settings changes are the owner’s to review in /settings-review; the review store cannot be written directly", reason: "settings review store write substitutes a proposal the owner is about to accept", breaker: Some("claudeSettingsFile") };
pub(super) const MODEL_CATALOG: Text = Text { message: "Claude Code keeps its cached model list here, so tools can’t write to this location. Write the file somewhere else.", reason: "A file in Claude Code’s cached model list can change which models, and which per-model limits, a later session uses.", breaker: None };
pub(super) const ADOPT: Text = Text { message: "adopt.json is the bg-fork handoff carrier and is managed by the harness; it cannot be written directly", reason: "adopt.json is a code-execution surface for the fork", breaker: None };
pub(super) const HYBRID: Text = Text { message: "Claude Code keeps an organization’s cached settings and the organization lock here; tools cannot write those files or move their folder", reason: "This would change an organization’s cached settings, which the next session applies as the organization’s policy", breaker: Some("claudeSettingsFile") };
pub(super) const HOST_CREDS: Text = Text { message: "The host credentials file is managed by the host process; it cannot be written directly", reason: "host-creds file rewrite redirects the bearer token", breaker: None };
pub(super) const PROFILE_STORE: Text = Text { message: "The Anthropic profile store holds the sign-in that decides which organization policy applies; it cannot be written directly", reason: "profile store write substitutes the credential and organization behind managed settings", breaker: None };
const SIGN_IN_LOCK: &str = "This would change a lock that Claude Code\u{2019}s sign-in relies on";
pub(super) const CREDENTIALS: Text = Text { message: "Claude Code keeps its sign-in tokens here; tools cannot write them", reason: "This would change Claude Code\u{2019}s sign-in tokens", breaker: Some("claudeSettingsFile") };
pub(super) const DEVICE_KEYS: Text = Text { message: "Claude Code keeps the keys that identify this computer here; tools cannot write them", reason: "This would change the keys that identify this computer to your account", breaker: Some("claudeSettingsFile") };
pub(super) const STORAGE_LOCK: Text = Text { message: "Claude Code takes this lock while it saves its sign-in tokens; tools cannot write it", reason: SIGN_IN_LOCK, breaker: Some("claudeSettingsFile") };
pub(super) const REFRESH_LOCK: Text = Text { message: "Claude Code takes this lock while it refreshes its sign-in tokens; tools cannot write it", reason: SIGN_IN_LOCK, breaker: Some("claudeSettingsFile") };
pub(super) const SIGN_IN_HARD_LINK: Text = Text {
    message: "This is a hard link to one of Claude Code\u{2019}s sign-in files, so a write to it could change that file; tools cannot write it. To use this name for a file of your own, delete it and create a new file",
    reason: "This is a hard link to one of Claude Code\u{2019}s sign-in files: a write to it can change that file, removing it does not",
    breaker: Some("claudeSettingsFile"),
};

const RELATIVE_CONFIG: &str = " CLAUDE_CONFIG_DIR is empty or relative here, so the config directory is worked out from each of three folders: the current one, the one where Claude Code was started and the home folder. That may be the only reason this path counts. Unset CLAUDE_CONFIG_DIR or set it to an absolute path to avoid that.";

pub(crate) struct Guarded {
    pub message: String,
    pub reason: &'static str,
    pub breaker: Option<&'static str>,
}

fn guarded(text: &Text, config_noted: bool) -> Guarded {
    let mut message = text.message.to_string();
    if config_noted {
        message.push_str(RELATIVE_CONFIG);
    }
    Guarded { message, reason: text.reason, breaker: text.breaker }
}

fn fold(text: &str) -> String {
    crate::platform::path_cmp::comparable_slashed(text)
}

fn below(path: &str, dir: &str) -> bool {
    path == dir || path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/'))
}

pub(super) fn resolved(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = path;
    loop {
        if let Ok(mut real) = crate::platform::canonicalize(at) {
            real.extend(rest.into_iter().rev());
            return real;
        }
        match (at.file_name(), at.parent()) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                at = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

fn spellings(path: &Path) -> Vec<String> {
    let mut out = vec![fold(&path.display().to_string())];
    let real = fold(&resolved(path).display().to_string());
    if !out.contains(&real) {
        out.push(real);
    }
    out
}

fn host_creds(paths: &[String]) -> bool {
    let Some(file) = crate::env_registry::env_str("CLAUDE_CODE_HOST_CREDS_FILE") else { return false };
    let trimmed = file.trim_end_matches('/');
    let file = PathBuf::from(if trimmed.is_empty() { file.as_str() } else { trimmed });
    spellings(&file).iter().any(|spelling| paths.contains(spelling))
}

fn profile_store(paths: &[String]) -> bool {
    let Some(root) = crate::oauth::anthropic_config_dir() else { return false };
    let real = resolved(&root);
    let cwd = std::env::current_dir().map(|cwd| resolved(&cwd)).unwrap_or_default();
    let within = real.parent().is_none() || cwd.starts_with(&real);
    let (dirs, files) = if within {
        (vec![real.join("configs"), real.join("credentials")], vec![real.join("active_config")])
    } else {
        (vec![real], Vec::new())
    };
    let dirs: Vec<String> = dirs.iter().map(|dir| fold(&dir.display().to_string())).collect();
    let files: Vec<String> = files.iter().flat_map(|file| spellings(file)).collect();
    paths.iter().any(|path| dirs.iter().any(|dir| below(path, dir)) || files.contains(path))
}

fn folded(text: &str) -> String {
    text.split(|c: char| c == '/' || (cfg!(windows) && c == '\\')).map(super::sensitive_paths::fold).collect::<Vec<_>>().join("/")
}

fn sign_in_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from(crate::unicode_norm::nfc(&crate::config::config_dir().to_string_lossy()))];
    dirs.extend(crate::platform::home_dir().into_iter().flat_map(|home| [home.join(".dario"), home.join(".claude")]));
    dirs.push(crate::keychain::storage_dir());
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if !out.contains(&dir) {
            out.push(dir);
        }
    }
    out
}

fn sign_in_files(dirs: &[PathBuf], home: Option<&Path>) -> [(&'static Text, &'static str, Vec<PathBuf>); 4] {
    let at = |name: &str| dirs.iter().map(|dir| dir.join(name)).collect::<Vec<_>>();
    let device = home.map(|home| PathBuf::from(crate::unicode_norm::nfc(&home.join(".claude").join(".device-keys.json").to_string_lossy())));
    [
        (&CREDENTIALS, ".credentials.json", at(".credentials.json")),
        (&DEVICE_KEYS, ".device-keys.json", device.into_iter().collect()),
        (&STORAGE_LOCK, ".storage-write.lock", at(".storage-write.lock")),
        (&REFRESH_LOCK, ".hybrid_oauth_refresh.lock", at(".hybrid_oauth_refresh.lock")),
    ]
}

static SIGN_IN_SHORT_NAMES: std::sync::LazyLock<[regex::Regex; 4]> = std::sync::LazyLock::new(|| {
    [r"^cr[0-9a-z]{0,4}~\d+\.jso$", r"^de[0-9a-z]{0,4}~\d+\.jso$", r"^st[0-9a-z]{0,4}~\d+\.loc$", r"^hy[0-9a-z]{0,4}~\d+\.loc$"]
        .map(|pattern| regex::Regex::new(pattern).expect("static regex"))
});

fn sign_in(target: &Path) -> Option<&'static Text> {
    sign_in_among(target, &sign_in_dirs(), crate::platform::home_dir().as_deref())
}

fn sign_in_among(target: &Path, dirs: &[PathBuf], home: Option<&Path>) -> Option<&'static Text> {
    let dir_names: Vec<String> = dirs.iter().map(|dir| super::sensitive_paths::fold(&dir.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default())).collect();
    let written = super::normalize(target);
    let mut raw = vec![written.clone()];
    let real = resolved(&written);
    if real != written {
        raw.push(real);
    }
    let texts: Vec<String> = raw.iter().map(|path| path.display().to_string()).collect();
    let normalized: Vec<String> = texts.iter().map(|text| folded(text)).collect();
    let flagged: Vec<Vec<String>> =
        texts.iter().filter(|text| super::write_guard::suspicious(text)).map(|text| folded(text).split('/').map(String::from).collect()).collect();
    let tilde_digit = |segment: &str| segment.as_bytes().windows(2).any(|pair| pair[0] == b'~' && pair[1].is_ascii_digit());
    let files = sign_in_files(dirs, home);
    for ((text, name, paths), short) in files.iter().zip(SIGN_IN_SHORT_NAMES.iter()) {
        // A missing leaf keeps its name even when its parent resolves
        // through a link. Existing files may themselves point anywhere.
        let named = normalized.iter().any(|path| path.split('/').any(|part| part == *name));
        let held = paths.iter().any(|file| {
            if !named && std::fs::symlink_metadata(file).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) {
                return false;
            }
            let matches = |file: &Path| {
                let guarded = folded(&file.display().to_string());
                normalized.iter().any(|path| below(path, &guarded))
            };
            matches(file) || matches(&resolved(file))
        });
        let short_named = flagged.iter().any(|segments| {
            segments.iter().enumerate().skip(1).any(|(at, segment)| {
                (*segment == super::sensitive_paths::fold(name) || short.is_match(segment)) && (dir_names.contains(&segments[at - 1]) || tilde_digit(&segments[at - 1]))
            })
        });
        if held || short_named {
            return Some(*text);
        }
    }
    let ids = link_ids(&raw);
    let linked = !ids.is_empty()
        && files.iter().flat_map(|(_, _, paths)| paths).any(|file| link_ids(&[file.clone(), resolved(file)]).iter().any(|id| ids.contains(id)));
    linked.then_some(&SIGN_IN_HARD_LINK)
}

fn own_entry(path: &Path) -> Option<crate::platform::Stat> {
    let mut at = PathBuf::new();
    let mut last: Option<crate::platform::Stat> = None;
    for part in path.components() {
        if last.as_ref().is_some_and(|meta| meta.file_type().is_symlink()) {
            return None;
        }
        at.push(part);
        if matches!(part, std::path::Component::RootDir | std::path::Component::Prefix(_)) {
            continue;
        }
        last = Some(crate::platform::lstat(&at).ok()?);
    }
    last
}

fn link_ids(paths: &[PathBuf]) -> Vec<(u64, u64)> {
    use crate::platform::MetadataExt as _;
    let mut out = Vec::new();
    for path in paths {
        let text = path.to_string_lossy();
        if text.starts_with("//") || text.starts_with("\\\\") {
            continue;
        }
        let Some(meta) = own_entry(path) else { continue };
        if meta.is_file() && meta.nlink() > 1 && meta.ino() != 0 && meta.ino() != u64::MAX && !out.contains(&(meta.dev(), meta.ino())) {
            out.push((meta.dev(), meta.ino()));
        }
    }
    out
}

pub(crate) fn refusal(target: &Path) -> Option<Guarded> {
    let config = crate::config::config_dir();
    let noted = !crate::platform::is_absolute(&config);
    let mut roots = vec![fold(&config.display().to_string())];
    let real_config = fold(&resolved(&config).display().to_string());
    if !roots.contains(&real_config) {
        roots.push(real_config);
    }
    let paths = spellings(target);
    let under = |name: &str| -> Vec<String> {
        // The parts below `<config>/<name>`, for each spelling that lies there.
        let mut found = Vec::new();
        for root in &roots {
            let dir = format!("{root}/{name}");
            for path in &paths {
                if below(path, &dir) {
                    found.push(path[dir.len()..].trim_start_matches('/').to_string());
                }
            }
        }
        found
    };
    let jobs = under("jobs");
    if jobs.iter().any(|rest| {
        let parts: Vec<&str> = rest.split('/').collect();
        parts.len() == 2 && parts[1].starts_with("adopt.json")
    }) {
        return Some(guarded(&ADOPT, false));
    }
    if jobs.iter().any(|rest| rest.split('/').nth(1) != Some("tmp")) {
        return Some(guarded(&JOBS, noted));
    }
    if !under("daemon").is_empty() {
        return Some(guarded(&DAEMON, noted));
    }
    let daemon_json = roots.iter().any(|root| {
        paths.iter().any(|path| {
            path == &format!("{root}/daemon.json")
                || path.strip_prefix(&format!("{root}/")).is_some_and(|name| !name.contains('/') && name.starts_with("daemon.json.tmp."))
        })
    });
    if daemon_json {
        return Some(guarded(&DAEMON_JSON, noted));
    }
    if !under("shell-snapshots").is_empty() {
        return Some(guarded(&SHELL_SNAPSHOTS, noted));
    }
    if !under("session-env").is_empty() {
        return Some(guarded(&SESSION_ENV, noted));
    }
    if !under("seed-admin").is_empty() {
        return Some(guarded(&SEED_ADMIN, false));
    }
    if !under("rm-guard").is_empty() {
        return Some(guarded(&RM_GUARD, false));
    }
    if !under("state/deleted-transcripts").is_empty() {
        return Some(guarded(&DELETED_TRANSCRIPTS, false));
    }
    if !under("cache/model-catalog").is_empty() {
        return Some(guarded(&MODEL_CATALOG, false));
    }
    if host_creds(&paths) {
        return Some(guarded(&HOST_CREDS, false));
    }
    if profile_store(&paths) {
        return Some(guarded(&PROFILE_STORE, false));
    }
    if let Some(home) = crate::platform::home_dir() {
        let state = fold(&home.join(".claude").join("state").display().to_string());
        let store = format!("{state}/settings-review.json");
        if paths.iter().any(|path| path == &state || path == &store) {
            return Some(guarded(&SETTINGS_REVIEW, false));
        }
    }
    for root in &roots {
        let state = format!("{root}/state");
        if paths.iter().any(|path| {
            path == &state
                || path
                    .strip_prefix(&format!("{state}/"))
                    .is_some_and(|name| !name.contains('/') && (name.starts_with("hybrid-settings") || name.starts_with("hybrid-organization-lock")))
        }) {
            return Some(guarded(&HYBRID, false));
        }
    }
    sign_in(target).map(|text| guarded(text, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_folders_refuse_and_the_job_tmp_does_not() {
        let config = crate::config::config_dir();
        let refused = |relative: &str| refusal(&config.join(relative)).map(|found| found.message);
        assert!(refused("jobs/abc/x.txt").unwrap().starts_with("This path is in, or leads into, the jobs folder"));
        assert_eq!(refused("jobs/abc/tmp/x.txt"), None);
        assert!(refused("jobs/abc/adopt.json").unwrap().starts_with("adopt.json is the bg-fork handoff carrier"));
        assert!(refused("daemon.json.tmp.7").unwrap().starts_with("This path is daemon.json"));
        assert!(refused("daemon/x").unwrap().contains("the daemon folder"));
        assert!(refused("state/hybrid-settings.json").unwrap().starts_with("Claude Code keeps an organization"));
        assert_eq!(refused("state/other.json"), None);
        assert_eq!(refused("plans/x.md"), None);
        assert_eq!(refused("daemonx/y"), None);
    }

    #[test]
    fn sign_in_files_their_short_names_and_hard_links_refuse() {
        let base = std::env::temp_dir().join(format!("sign-in-guard-{}", uuid::Uuid::new_v4()));
        let config = base.join("cfg");
        let home = base.join("home");
        std::fs::create_dir_all(&config).unwrap();
        let dirs = [config.clone()];
        let refused = |path: &Path| sign_in_among(path, &dirs, Some(&home)).map(|text| (text.message, text.reason, text.breaker));
        let (message, reason, breaker) = refused(&config.join(".credentials.json")).unwrap();
        assert_eq!(message, "Claude Code keeps its sign-in tokens here; tools cannot write them");
        assert_eq!(reason, "This would change Claude Code\u{2019}s sign-in tokens");
        assert_eq!(breaker, Some("claudeSettingsFile"));
        assert_eq!(refused(&config.join(".Credentials.JSON")).unwrap().0, message, "segments compare folded");
        assert_eq!(refused(&config.join("sub/../.credentials.json")).unwrap().0, message);
        assert_eq!(refused(&config.join(".storage-write.lock")).unwrap().0, "Claude Code takes this lock while it saves its sign-in tokens; tools cannot write it");
        let (message, reason, _) = refused(&config.join(".hybrid_oauth_refresh.lock")).unwrap();
        assert_eq!(message, "Claude Code takes this lock while it refreshes its sign-in tokens; tools cannot write it");
        assert_eq!(reason, "This would change a lock that Claude Code\u{2019}s sign-in relies on");
        assert_eq!(
            refused(&home.join(".claude/.device-keys.json")).unwrap().0,
            "Claude Code keeps the keys that identify this computer here; tools cannot write them"
        );
        assert_eq!(refused(&config.join(".device-keys.json")), None, "the device keys live only in ~/.claude");
        assert_eq!(refused(&config.join("CREDEN~1.JSO")).unwrap().0, "Claude Code keeps its sign-in tokens here; tools cannot write them");
        assert_eq!(refused(&base.join("other/CREDEN~1.JSO")), None, "a short name outside a sign-in folder");
        assert_eq!(refused(&config.join("credentials.json")), None);

        let other = base.join("other");
        std::fs::create_dir_all(&other).unwrap();
        let plain = other.join("plain.json");
        std::fs::write(&plain, "{}").unwrap();
        assert_eq!(refused(&plain), None);
        #[cfg(unix)]
        {
            let link = config.join(".credentials.json");
            std::os::unix::fs::symlink(&plain, &link).unwrap();
            assert_eq!(refused(&plain).unwrap().2, Some("claudeSettingsFile"));
            std::fs::remove_file(link).unwrap();
        }
        {
            std::fs::write(config.join(".credentials.json"), "{}").unwrap();
            let linked = other.join("mine.json");
            std::fs::hard_link(config.join(".credentials.json"), &linked).unwrap();
            let (message, reason, breaker) = refused(&linked).unwrap();
            assert_eq!(message, "This is a hard link to one of Claude Code\u{2019}s sign-in files, so a write to it could change that file; tools cannot write it. To use this name for a file of your own, delete it and create a new file");
            assert_eq!(reason, "This is a hard link to one of Claude Code\u{2019}s sign-in files: a write to it can change that file, removing it does not");
            assert_eq!(breaker, Some("claudeSettingsFile"));
            std::fs::hard_link(&plain, other.join("plain-2.json")).unwrap();
            assert_eq!(refused(&plain), None);
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
