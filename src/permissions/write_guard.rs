use super::sensitive_paths::{fold, sensitive};
use super::{
    abs_display, analyze_bash, canonical_path, classify_part, existing_prefix, lexical_absolute, mask_shell_text,
    simple_commands, BashEffect, Denial, Mode, PartEffect, PermissionPolicy, Verdict,
};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub(super) type StoreRefusal = (&'static str, Option<&'static str>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Guard {
    SuspiciousWindowsPath(Option<StoreRefusal>),
    SettingsFile(Option<StoreRefusal>),
    Definitions(Option<StoreRefusal>),
    Sensitive(Option<StoreRefusal>),
    Store(&'static str, Option<&'static str>),
}

impl Guard {
    fn store(self) -> Option<StoreRefusal> {
        match self {
            Guard::SuspiciousWindowsPath(store) | Guard::SettingsFile(store) | Guard::Definitions(store) | Guard::Sensitive(store) => store,
            Guard::Store(reason, breaker) => Some((reason, breaker)),
        }
    }

    pub(super) fn message(self, shown: &str) -> String {
        if let Some((reason, _)) = self.store() {
            return reason.to_string();
        }
        match self {
            Guard::SuspiciousWindowsPath(_) => format!(
                "Claude requested permissions to write to {shown}, which contains a suspicious Windows path pattern that requires manual approval."
            ),
            Guard::SettingsFile(_) | Guard::Definitions(_) => {
                format!("Claude requested permissions to write to {shown}, but you haven't granted it yet.")
            }
            Guard::Sensitive(_) => format!("Claude requested permissions to edit {shown} which is a sensitive file."),
            Guard::Store(reason, _) => reason.to_string(),
        }
    }

    pub(super) fn safety(self) -> (bool, Option<&'static str>, Vec<&'static str>) {
        let check = match self {
            Guard::SuspiciousWindowsPath(_) => Some((false, Some("suspiciousWindowsPath"))),
            Guard::SettingsFile(_) => Some((true, Some("claudeSettingsFile"))),
            Guard::Definitions(_) | Guard::Sensitive(_) => Some((true, None)),
            Guard::Store(..) => None,
        };
        let store = self.store();
        let store_breaker = store.and_then(|(_, breaker)| breaker);
        let Some((approvable, own)) = check else {
            return match store_breaker {
                Some(breaker) => (false, Some(breaker), vec!["internalHardDeny"]),
                None => (true, Some("internalHardDeny"), vec![]),
            };
        };
        let breaker = own.or(store_breaker);
        let mut also = Vec::new();
        for riding in own.into_iter().chain(store.map(|_| "internalHardDeny")).chain(store_breaker) {
            if Some(riding) != breaker && !also.contains(&riding) {
                also.push(riding);
            }
        }
        (approvable && store_breaker.is_none(), breaker, also)
    }

    pub(super) fn person_only(self) -> bool {
        !self.safety().0
    }
}

pub(super) struct Landing {
    pub sentence: String,
    pub person_only: bool,
    pub carried_out: bool,
}

impl Landing {
    pub(super) fn after(&self, message: &str) -> String {
        let stop = if message.ends_with('.') { "" } else { "." };
        format!("{message}{stop} {}.", self.sentence)
    }
}

pub(crate) fn trusted_spelling(path: &str) -> String {
    static EQUIVALENCES: std::sync::LazyLock<Vec<(&'static str, &'static str)>> = std::sync::LazyLock::new(|| {
        [("/private/tmp", "/tmp"), ("/private/var", "/var"), ("/private/etc", "/etc"), ("/usr/bin", "/bin"), ("/usr/lib", "/lib"), ("/usr/sbin", "/sbin")]
            .into_iter()
            .filter(|(real, link)| crate::platform::canonicalize(link).is_ok_and(|resolved| resolved == Path::new(real)))
            .collect()
    });
    for (real, link) in EQUIVALENCES.iter() {
        if let Some(rest) = path.strip_prefix(real).filter(|rest| rest.is_empty() || rest.starts_with('/')) {
            return format!("{link}{rest}");
        }
    }
    path.to_string()
}

pub(super) fn landing(cwd: &Path, raw: &str, working: &[PathBuf], origins: &[PathBuf]) -> Option<Landing> {
    let written = super::normalize(Path::new(&lexical_absolute(cwd, raw))).display().to_string();
    let landed = existing_prefix(&written);
    // fold() is for a single component. On a full Windows path it would
    // interpret the drive colon as an alternate stream and discard the path.
    if crate::platform::path_cmp::same_path(&trusted_spelling(&written), &trusted_spelling(&landed)) {
        return None;
    }
    let inside = |path: &str| working.iter().any(|root| Path::new(path).starts_with(root));
    let outside = !inside(&landed);
    let carried_out = inside(&written) && outside;
    let written_safe = guard_of(std::slice::from_ref(&written), working, origins).is_none();
    let tail = if outside { ", which is outside the allowed working directories" } else { "" };
    Some(Landing { sentence: format!("{written} resolves through a symlink to {landed}{tail}"), person_only: written_safe || carried_out, carried_out })
}

pub(super) fn suspicious(path: &str) -> bool {
    let tilde_digit = path.as_bytes().windows(2).any(|pair| pair[0] == b'~' && pair[1].is_ascii_digit());
    let device_prefix = ["\\\\?\\", "\\\\.\\", "//?/", "//./"].iter().any(|prefix| path.starts_with(prefix));
    let trailing = path
        .split(['/', '\\'])
        .filter(|segment| !matches!(*segment, "" | "." | ".."))
        .any(|segment| segment.ends_with(|c: char| c == '.' || c.is_whitespace()));
    let device = path.rsplit_once('.').is_some_and(|(_, suffix)| {
        let suffix = suffix.to_ascii_uppercase();
        matches!(suffix.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (suffix.len() == 4
                && (suffix.starts_with("COM") || suffix.starts_with("LPT"))
                && matches!(suffix.as_bytes()[3], b'1'..=b'9'))
    });
    let dot_run = path.split(['/', '\\']).any(|segment| segment.len() >= 3 && segment.chars().all(|c| c == '.'));
    tilde_digit || device_prefix || trailing || device || dot_run
}

fn settings_file(path: &str) -> bool {
    let folded = crate::platform::path_cmp::comparable_slashed(path);
    if ["/.claude/settings.json", "/.claude/settings.local.json", "/.dario/settings.json", "/.dario/settings.local.json"]
        .iter().any(|suffix| folded.ends_with(suffix)) {
        return true;
    }
    let config = crate::config::config_dir();
    let home = dirs::home_dir();
    [Some(config), home.as_ref().map(|p| p.join(".dario")), home.map(|p| p.join(".claude"))]
        .into_iter()
        .flatten()
        .flat_map(|dir| [dir.join("settings.json"), dir.join("cowork_settings.json")])
        .any(|file| Path::new(path) == file || Path::new(path) == canonical_path(&file))
        || remote_settings_copy(path)
}

fn remote_settings_copy(path: &str) -> bool {
    let ww = |text: &str| text.split(|c: char| c == '/' || (cfg!(windows) && c == '\\')).map(fold).collect::<Vec<_>>().join("/");
    let target = ww(&super::normalize(Path::new(path)).display().to_string());
    let mut dirs = vec![crate::config::config_dir()];
    dirs.extend(dirs::home_dir().into_iter().flat_map(|home| [home.join(".dario"), home.join(".claude")]));
    let names = |dir: &Path| -> Vec<PathBuf> {
        let body = dir.join("remote-settings.json");
        let shown = body.display().to_string();
        vec![
            PathBuf::from(format!("{shown}.signature.json")),
            PathBuf::from(format!("{shown}.signature-iat.json")),
            PathBuf::from(format!("{shown}.synced-at")),
            body,
            dir.join("remote-settings-helper-consent"),
            dir.join("remote-settings-consent.json"),
        ]
    };
    let named: Vec<PathBuf> = dirs.iter().flat_map(|dir| names(dir)).collect();
    let base = target.rsplit('/').next().unwrap_or_default();
    if !named.iter().any(|file| file.file_name().is_some_and(|name| fold(&name.to_string_lossy()) == base)) {
        return false;
    }
    if named.iter().any(|file| ww(&file.display().to_string()) == target) {
        return true;
    }
    dirs.iter().filter_map(|dir| crate::platform::canonicalize(dir).ok()).flat_map(|dir| names(&dir)).any(|file| ww(&file.display().to_string()) == target)
}

fn definitions(path: &str, origins: &[PathBuf]) -> bool {
    origins.iter().any(|origin| {
        ["commands", "agents", "skills"]
            .iter()
            .any(|kind| Path::new(path).starts_with(origin.join(".claude").join(kind)))
    })
}

pub(super) fn write_guard(cwd: &Path, raw: &str, working: &[PathBuf], origins: &[PathBuf]) -> Option<Guard> {
    let written = super::normalize(Path::new(&lexical_absolute(cwd, raw))).display().to_string();
    let resolved = existing_prefix(&written);
    if written == resolved {
        guard_of(std::slice::from_ref(&written), working, origins)
    } else {
        guard_of(&[written, resolved], working, origins)
    }
}

fn guard_of(spellings: &[String], working: &[PathBuf], origins: &[PathBuf]) -> Option<Guard> {
    let store = spellings
        .iter()
        .find_map(|path| super::state_guard::refusal(Path::new(path)))
        .map(|guarded| (guarded.reason, guarded.breaker));
    let check: Option<fn(Option<StoreRefusal>) -> Guard> = if spellings.iter().any(|path| suspicious(path)) {
        Some(Guard::SuspiciousWindowsPath)
    } else if spellings.iter().any(|path| settings_file(path)) || spellings.iter().any(|path| claude_folder(path)) {
        Some(Guard::SettingsFile)
    } else if spellings.iter().any(|path| definitions(path, origins)) {
        Some(Guard::Definitions)
    } else if spellings.iter().any(|path| sensitive(path, working)) {
        Some(Guard::Sensitive)
    } else {
        None
    };
    match (check, store) {
        (Some(check), store) => Some(check(store)),
        (None, Some((reason, breaker))) => Some(Guard::Store(reason, breaker)),
        (None, None) => None,
    }
}

fn claude_folder(path: &str) -> bool {
    let separator = |c: char| c == '/' || (cfg!(windows) && c == '\\');
    let tail = path.trim_end_matches(separator);
    matches!(fold(tail.rsplit(separator).next().unwrap_or_default()).as_str(), ".claude" | ".dario")
}

struct GuardedPart {
    label: String,
    guard: Option<String>,
    /// A write accept-edits mode approves: inside the working directories,
    /// and not an `mv`, which that mode always asks about.
    accept_edits_covers: bool,
    person_only: bool,
}

fn guarded_parts(policy: &PermissionPolicy, command: &str) -> Vec<GuardedPart> {
    let roots = policy.roots();
    let working: Vec<PathBuf> = roots.iter().flat_map(|root| [root.clone(), canonical_path(root)]).collect();
    let origins = [policy.root.clone(), canonical_path(&policy.root)];
    let masked = mask_shell_text(command.trim());
    let mut cd_before = false;
    let mut out = Vec::new();
    for segment in simple_commands(&masked).iter().filter(|segment| !segment.text.trim().is_empty()) {
        let part = classify_part(segment, &policy.cwd, &roots, cd_before);
        cd_before |= matches!(part.effect, PartEffect::Cd { .. });
        let (guard, accept_edits_covers, person_only) = match &part.effect {
            PartEffect::Write { path, verb, .. } if policy.written_before_safety_check(&policy.cwd, path) => {
                (None, verb != "mv" && policy.path_inside(path), false)
            }
            PartEffect::Write { path, verb, .. } => match write_guard(&policy.cwd, path, &working, &origins) {
                Some(guard) => {
                    let message = guard.message(&abs_display(&policy.cwd, path));
                    let (message, carried) = match landing(&policy.cwd, path, &working, &origins) {
                        Some(landing) => (landing.after(&message), landing.person_only),
                        None => (message, false),
                    };
                    (Some(message), verb != "mv" && policy.path_inside(path), guard.person_only() || carried)
                }
                None => (None, verb != "mv" && policy.path_inside(path), false),
            },
            _ => (None, false, false),
        };
        out.push(GuardedPart { label: part.label, guard, accept_edits_covers, person_only });
    }
    out
}

impl PermissionPolicy {
    pub(super) fn person_only_bash_guard(&self, input: &Value) -> Option<Denial> {
        let command = input.get("command").and_then(Value::as_str)?;
        if !matches!(analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready), BashEffect::Write { .. } | BashEffect::Subcommands { .. }) {
            return None;
        }
        let message = guarded_parts(self, command).into_iter().find(|part| part.person_only)?.guard?;
        Some(Denial {
            reason: Some(message.clone()),
            message,
            code: "safetyCheck",
            kind: "user-rejected",
            reason_type: Some("safetyCheck"),
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        })
    }

    pub(super) fn guarded_bash_verdict(&self, input: &Value, can_prompt: bool) -> Option<Verdict> {
        if !matches!(self.mode, Mode::Default | Mode::Manual | Mode::AcceptEdits | Mode::DontAsk) {
            return None;
        }
        let command = input.get("command").and_then(Value::as_str)?;
        let listed = match analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready) {
            BashEffect::Write { .. } => None,
            BashEffect::Subcommands { labels } => Some(labels),
            _ => return None,
        };
        let parts = guarded_parts(self, command);
        if parts.iter().all(|part| part.guard.is_none()) {
            return None;
        }
        let ruled = self.allow.iter().any(|rule| rule.matches("Bash", input));
        let asking: Vec<&GuardedPart> = parts
            .iter()
            .filter(|part| {
                part.guard.is_some()
                    || !ruled
                        && !(self.mode == Mode::AcceptEdits && part.accept_edits_covers)
                        && listed.as_ref().is_some_and(|labels| labels.contains(&part.label))
            })
            .collect();
        let denial = match asking.as_slice() {
            [part] => {
                let message = part.guard.clone().unwrap_or_default();
                Denial {
                    reason: Some(message.clone()),
                    message,
                    code: "safetyCheck",
                    kind: "user-rejected",
                    reason_type: Some("safetyCheck"),
                    transcript_reason_type: None,
                    stream_reason_type: None,
                    hook_source: None,
                }
            }
            _ => {
                let mut labels: Vec<String> = Vec::new();
                for part in &asking {
                    if !labels.contains(&part.label) {
                        labels.push(part.label.clone());
                    }
                }
                self.subcommands_denial(&labels)
            }
        };
        if self.mode == Mode::DontAsk {
            return Some(Verdict::Deny(self.dont_ask_denial("Bash")));
        }
        Some(self.analyzer_verdict(denial, can_prompt))
    }
}

fn shell_word(text: &str, first: bool) -> String {
    if text.is_empty() || text.contains(|c: char| "\"'\\ \t\n$`|&<>(){}#".contains(c)) || first && text.contains('=') {
        format!("'{}'", text.replace('\'', "'\\''"))
    } else {
        text.to_string()
    }
}

pub(super) fn reference_label(raw: &str, label: &str) -> String {
    let written = super::command_label(raw);
    let names_variable = written
        .as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'$' && (pair[1].is_ascii_alphabetic() || pair[1] == b'_'));
    if !names_variable && !written.contains('\n') {
        return super::command_label(label);
    }
    let words: Vec<String> = super::analyze_tokens(&super::command_label(label)).iter().map(|word| word.text()).collect();
    let assignments = words.iter().take_while(|word| super::is_env_assignment(word)).count();
    let mut out: Vec<String> = words[..assignments]
        .iter()
        .map(|word| {
            let (name, value) = word.split_once('=').unwrap_or((word.as_str(), ""));
            format!("{name}={}", shell_word(value, false))
        })
        .collect();
    out.extend(words[assignments..].iter().enumerate().map(|(at, word)| shell_word(word, at == 0)));
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_folder_and_settings_are_guarded_but_worktrees_are_not() {
        let cwd = PathBuf::from("/w");
        let working = [cwd.clone()];
        assert_eq!(write_guard(&cwd, ".dario", &working, &working), Some(Guard::SettingsFile(None)));
        assert_eq!(write_guard(&cwd, ".dario/settings.json", &working, &working), Some(Guard::SettingsFile(None)));
        assert_eq!(write_guard(&cwd, ".dario/x/notes.txt", &working, &working), Some(Guard::Sensitive(None)));
        assert_eq!(write_guard(&cwd, ".claude", &working, &working), Some(Guard::SettingsFile(None)));
        assert_eq!(write_guard(&cwd, ".claude/", &working, &working), Some(Guard::SettingsFile(None)));
        assert_eq!(write_guard(&cwd, ".claude/x/notes.txt", &working, &working), Some(Guard::Sensitive(None)));
        assert_eq!(write_guard(&cwd, ".claude/settings.local.json", &working, &working), Some(Guard::SettingsFile(None)));
        assert_eq!(write_guard(&cwd, ".claude/skills/x/SKILL.md", &working, &working), Some(Guard::Definitions(None)));
        assert_eq!(write_guard(&cwd, ".claude/worktrees/a/src/main.rs", &working, &working), None);
        assert_eq!(write_guard(&cwd, ".claude/worktrees/a/.claude/x", &working, &working), Some(Guard::Sensitive(None)));
        assert_eq!(write_guard(&cwd, "src/.bashrc", &working, &working), Some(Guard::Sensitive(None)));
        assert_eq!(write_guard(&cwd, "a/.config/git/hooks", &working, &working), Some(Guard::Sensitive(None)));
        assert_eq!(write_guard(&cwd, "src/main.rs", &working, &working), None);
    }

    #[test]
    fn a_store_write_fge_also_refuses_keeps_the_stores_words_and_breaker() {
        let hybrid = (super::super::state_guard::HYBRID.reason, super::super::state_guard::HYBRID.breaker);
        let sensitive = Guard::Sensitive(Some(hybrid));
        assert_eq!(sensitive.message("x"), hybrid.0);
        assert_eq!(sensitive.safety(), (false, Some("claudeSettingsFile"), vec!["internalHardDeny"]));
        assert!(sensitive.person_only());
        let snapshots = super::super::state_guard::SHELL_SNAPSHOTS;
        let unbroken = Guard::Sensitive(Some((snapshots.reason, snapshots.breaker)));
        assert_eq!(unbroken.safety(), (true, None, vec!["internalHardDeny"]), "a store with no breaker leaves it the classifier's");
        let cwd = PathBuf::from("/w");
        let working = [cwd.clone()];
        let path = crate::config::config_dir().join("state").join("hybrid-settings.json.").display().to_string();
        let guard = write_guard(&cwd, &path, &working, &working).unwrap();
        assert_eq!(guard, Guard::SuspiciousWindowsPath(Some(hybrid)));
        assert_eq!(guard.message(&path), hybrid.0);
        assert_eq!(guard.safety(), (false, Some("suspiciousWindowsPath"), vec!["internalHardDeny", "claudeSettingsFile"]));
    }

    #[test]
    fn a_label_naming_a_variable_is_rebuilt_from_its_words() {
        let raw = "printf '%s' '{\"a\": \"$f\"}' > .claude/settings.local.json";
        assert_eq!(reference_label(raw, raw), "printf %s '{\"a\": \"$f\"}'");
        assert_eq!(reference_label("echo 'hi' > out", "echo 'hi' > out"), "echo 'hi'");
    }

    #[test]
    fn the_server_managed_settings_copy_is_a_settings_file() {
        let config = crate::config::config_dir();
        let cwd = PathBuf::from("/w");
        let working = [cwd.clone()];
        for name in [
            "remote-settings.json",
            "remote-settings.json.signature.json",
            "remote-settings.json.signature-iat.json",
            "remote-settings.json.synced-at",
            "remote-settings-helper-consent",
            "remote-settings-consent.json",
        ] {
            let path = config.join(name).display().to_string();
            assert!(settings_file(&path), "{name}");
            assert_eq!(write_guard(&cwd, &path, &working, &working), Some(Guard::SettingsFile(None)), "{name}");
        }
        let spelled = config.join("sub").join("..").join("Remote-Settings.JSON").display().to_string();
        assert!(settings_file(&spelled), "segments compare folded after normalizing");
        for name in ["remote-settings.json.bak", "policy-limits.json", "remote-settings"] {
            assert!(!settings_file(&config.join(name).display().to_string()), "{name}");
        }
        assert!(!settings_file("/w/remote-settings.json"));
    }
}
