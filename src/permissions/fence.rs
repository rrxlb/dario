use std::path::{Component, Path, PathBuf};

use serde_json::Value;

pub(crate) const READ_BLOCKED: &str = "Reads outside the working directories are blocked (permissions.blockReadsOutsideWorkingDirectories). Add the directory with /add-dir, or remove that setting.";
pub(crate) const FILE_TOOL_READ_BLOCKED: &str = "Reads outside the working directories are blocked (permissions.blockFileToolReadsOutsideWorkingDirectories).";
pub(crate) const WRITE_BLOCKED: &str = "Writes outside the working directories are blocked (permissions.blockWritesOutsideWorkingDirectories). Add the directory with /add-dir, or remove that setting.";
pub(crate) const SETTINGS_WRITE_BLOCKED: &str = "Writes to Claude Code settings files are blocked while permissions.blockWritesOutsideWorkingDirectories is on, because a settings file can lift that block. While a managed settings folder cannot be resolved, any .json file counts as one.";
const ASK_THE_USER: &str = " Ask the user to add the directory with /add-dir, or to remove that setting.";
pub(crate) const RESTRICTED_BLOCKED: &str = "--restricted: path outside the working directory";
const RESTRICTED_WHY: &str = "--restricted confines the file tools to the working directory.";

#[derive(Default, Debug, Clone)]
pub(crate) struct Fence {
    pub reads: bool,
    pub file_tool_reads: bool,
    pub writes: bool,
    pub restricted: bool,
    exempt: Vec<PathBuf>,
    exclude: Vec<PathBuf>,
}

pub(crate) struct Refusal {
    pub message: String,
    pub reason: &'static str,
}

fn truthy(value: Option<&Value>) -> bool {
    value == Some(&Value::Bool(true))
}

fn listed(permissions: &Value, key: &str) -> Vec<PathBuf> {
    let Some(entries) = permissions.get(key).and_then(Value::as_array) else { return Vec::new() };
    entries
        .iter()
        .filter_map(Value::as_str)
        .filter(|entry| {
            let path = Path::new(entry);
            path.is_absolute()
                && !entry.starts_with('~')
                && entry.trim() == *entry
                && !path.components().any(|part| part == Component::ParentDir)
                && path.parent().is_some()
        })
        .map(PathBuf::from)
        .collect()
}

static SESSION_READS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn block_reads_this_session() {
    SESSION_READS.store(true, std::sync::atomic::Ordering::SeqCst);
}

impl Fence {
    pub(crate) fn current() -> Fence {
        let sources = crate::config::settings_sources();
        let mut fence = Fence { reads: SESSION_READS.load(std::sync::atomic::Ordering::SeqCst), restricted: crate::config::restricted(), ..Fence::default() };
        for (name, source) in &sources {
            let Some(permissions) = source.get("permissions") else { continue };
            fence.reads |= truthy(permissions.get("blockReadsOutsideWorkingDirectories"));
            fence.writes |= truthy(permissions.get("blockWritesOutsideWorkingDirectories"));
            if name == "flagSettings" {
                fence.file_tool_reads |= truthy(permissions.get("blockFileToolReadsOutsideWorkingDirectories"));
                fence.exempt.extend(listed(permissions, "blockReadsExemptPaths"));
                fence.exclude.extend(listed(permissions, "workingDirectoriesExclude"));
            }
        }
        if crate::execution_policy::hardened() {
            fence.reads = true;
            fence.file_tool_reads = true;
            fence.writes = true;
            fence.exempt.clear();
        }
        fence
    }

    pub(crate) fn any(&self) -> bool {
        self.reads || self.file_tool_reads || self.writes || self.restricted
    }

    pub(crate) fn fences_reads(&self) -> bool {
        self.reads || self.file_tool_reads
    }

    fn read_names(&self) -> String {
        [self.reads.then_some("permissions.blockReadsOutsideWorkingDirectories"), self.file_tool_reads.then_some("permissions.blockFileToolReadsOutsideWorkingDirectories")]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" and ")
    }

    fn excluded(&self, path: &Path) -> bool {
        self.exclude.iter().any(|listed| path.starts_with(listed))
    }

    fn kept_readable(&self, cwd: &Path, path: &Path, raw: &str, plan: Option<&Path>) -> bool {
        if self.exempt.iter().any(|exempt| path.starts_with(exempt)) {
            return true;
        }
        if crate::scratchpad::contains(cwd, raw) {
            return true;
        }
        let config = crate::config::config_dir();
        let within = |dir: &Path| path.starts_with(dir);
        let below = |dir: &Path| path != dir && path.starts_with(dir);
        if within(&crate::config::project_dir(cwd)) {
            return true;
        }
        if let Some(slug) = plan.and_then(|plan| plan.file_stem()).and_then(|stem| stem.to_str()) {
            let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
            let in_plans = path.parent() == Some(crate::prompt::plans_dir().as_path());
            if in_plans && (name == format!("{slug}.md") || (name.starts_with(&format!("{slug}-agent-")) && name.ends_with(".md"))) {
                return true;
            }
        }
        if crate::scratchpad::project_temp_dir().is_some_and(|dir| below(&dir)) {
            return true;
        }
        if crate::config::auto_memory_path(cwd, false).is_some_and(|dir| below(&dir)) {
            return true;
        }
        path == config.join("CLAUDE.md") || ["skills", "plugins", "rules", "agents", "commands"].iter().any(|kept| within(&config.join(kept)))
    }

    fn kept_restricted(&self, cwd: &Path, path: &Path, raw: &str, plan: Option<&Path>, writes: bool) -> bool {
        if crate::scratchpad::contains(cwd, raw) {
            return true;
        }
        if let Some(slug) = plan.and_then(|plan| plan.file_stem()).and_then(|stem| stem.to_str()) {
            let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
            let in_plans = path.parent() == Some(crate::prompt::plans_dir().as_path());
            if in_plans && (name == format!("{slug}.md") || (name.starts_with(&format!("{slug}-agent-")) && name.ends_with(".md"))) {
                return true;
            }
        }
        !writes && crate::scratchpad::project_temp_dir().is_some_and(|dir| path != dir && path.starts_with(&dir))
    }

    #[allow(clippy::too_many_arguments)]
    fn restricted_refusal(&self, cwd: &Path, shown: &str, path: &Path, inside: bool, dirs: &str, plan: Option<&Path>, writes: bool) -> Option<Refusal> {
        if !self.restricted || (inside && !self.excluded(path)) || self.kept_restricted(cwd, path, shown, plan, writes) {
            return None;
        }
        Some(Refusal { message: format!("{shown} is outside {dirs}; {RESTRICTED_WHY}"), reason: RESTRICTED_BLOCKED })
    }

    pub(crate) fn read_refusal(&self, cwd: &Path, shown: &str, path: &Path, inside: bool, dirs: &str, plan: Option<&Path>) -> Option<Refusal> {
        if self.restricted {
            return self.restricted_refusal(cwd, shown, path, inside, dirs, plan, false);
        }
        if !self.fences_reads() {
            return None;
        }
        let inside = inside && !self.excluded(path);
        if inside || self.kept_readable(cwd, path, shown, plan) {
            return None;
        }
        let both = self.file_tool_reads && self.reads;
        let tail = if self.file_tool_reads { "" } else { ASK_THE_USER };
        Some(Refusal {
            message: format!(
                "{shown} is outside {dirs}; the {} {} reads outside the working directories.{tail}",
                self.read_names(),
                if both { "settings block" } else { "setting blocks" }
            ),
            reason: if self.reads { READ_BLOCKED } else { FILE_TOOL_READ_BLOCKED },
        })
    }

    pub(crate) fn write_refusal(&self, cwd: &Path, shown: &str, path: &Path, inside: bool, dirs: &str, plan: Option<&Path>) -> Option<Refusal> {
        if let Some(refusal) = self.restricted_refusal(cwd, shown, path, inside, dirs, plan, true) {
            return Some(refusal);
        }
        if !self.writes {
            return None;
        }
        let inside = inside && !self.excluded(path);
        if !inside {
            let tail = if self.file_tool_reads { "" } else { ASK_THE_USER };
            return Some(Refusal {
                message: format!("{shown} is outside {dirs}; the permissions.blockWritesOutsideWorkingDirectories setting blocks writes outside the working directories.{tail}"),
                reason: WRITE_BLOCKED,
            });
        }
        is_settings_file(path).then(|| Refusal { message: format!("{shown}: {SETTINGS_WRITE_BLOCKED}"), reason: SETTINGS_WRITE_BLOCKED })
    }
}

fn is_settings_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    let parent = path.parent();
    if matches!(name, "settings.json" | "settings.local.json") {
        let in_dot_claude = parent.and_then(Path::file_name).and_then(|dir| dir.to_str()) == Some(".claude");
        if in_dot_claude || parent == Some(crate::config::config_dir().as_path()) {
            return true;
        }
    }
    let real = crate::platform::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if crate::agents::flag_agents_files().contains(&real) {
        return true;
    }
    let managed = crate::managed_settings::root();
    path == managed.join("managed-settings.json") || (path.starts_with(managed.join("managed-settings.d")) && name.ends_with(".json"))
}

pub(crate) fn case_spelling(path: &Path, roots: &[PathBuf]) -> Option<String> {
    use crate::platform::Platform;
    if !matches!(crate::platform::platform(), Platform::Macos | Platform::Windows) {
        return None;
    }
    case_spelling_among(path, roots)
}

fn case_spelling_among(path: &Path, roots: &[PathBuf]) -> Option<String> {
    let fold = |text: &str| text.to_lowercase().replace('\u{131}', "i").replace('\u{17f}', "s");
    let segments = |text: &str| text.split(['/', '\\']).filter(|part| !part.is_empty()).count();
    let requested = path.display().to_string();
    let parts: Vec<&str> = requested.split(['/', '\\']).filter(|part| !part.is_empty()).collect();
    roots.iter().find_map(|root| {
        let count = segments(&root.display().to_string());
        let candidate = parts.get(count..)?.iter().fold(root.clone(), |at, part| at.join(part)).display().to_string();
        (candidate != requested && fold(&candidate) == fold(&requested)).then_some(candidate)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restricted_session_keeps_the_file_tools_in_the_working_directory() {
        let fence = Fence { restricted: true, ..Fence::default() };
        let cwd = Path::new("/fixture/project");
        let outside = Path::new("/fixture/elsewhere/notes.txt");
        let read = fence.read_refusal(cwd, "/fixture/elsewhere/notes.txt", outside, false, "/fixture/project", None).expect("read refused");
        assert_eq!(read.message, "/fixture/elsewhere/notes.txt is outside /fixture/project; --restricted confines the file tools to the working directory.");
        assert_eq!(read.reason, RESTRICTED_BLOCKED);
        assert!(fence.write_refusal(cwd, "/fixture/elsewhere/notes.txt", outside, false, "/fixture/project", None).is_some());
        let inside = Path::new("/fixture/project/notes.txt");
        assert!(fence.read_refusal(cwd, "/fixture/project/notes.txt", inside, true, "/fixture/project", None).is_none());
        assert!(fence.write_refusal(cwd, "/fixture/project/notes.txt", inside, true, "/fixture/project", None).is_none());
    }

    #[test]
    fn a_path_outside_only_by_letter_case_names_the_spelling_inside() {
        let native = |path: &str| if cfg!(windows) { format!("C:{}", path.replace('/', "\\")) } else { path.to_string() };
        let roots = [PathBuf::from(native("/Users/me/Project")), PathBuf::from(native("/private/w"))];
        let among = |path: &str| case_spelling_among(Path::new(&native(path)), &roots);
        assert_eq!(among("/Users/me/project/src/a.rs"), Some(native("/Users/me/Project/src/a.rs")));
        assert_eq!(among("/PRIVATE/W"), Some(native("/private/w")));
        assert_eq!(among("/Users/me/Project/src/a.rs"), None, "the same spelling is not a note");
        assert_eq!(among("/Users/me/other/a.rs"), None);
        assert_eq!(among("/Users"), None);
        let fence = Fence { restricted: true, ..Fence::default() };
        let shown = native("/Users/me/project/a.rs");
        let dirs = format!("{} (letter case counts: {} is inside)", native("/Users/me/Project"), among("/Users/me/project/a.rs").unwrap());
        let refusal = fence.write_refusal(Path::new(&native("/Users/me/Project")), &shown, Path::new(&shown), false, &dirs, None).expect("refused");
        assert_eq!(
            refusal.message,
            format!("{shown} is outside {} (letter case counts: {} is inside); --restricted confines the file tools to the working directory.", native("/Users/me/Project"), native("/Users/me/Project/a.rs"))
        );
    }
}
