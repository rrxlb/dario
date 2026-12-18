use std::collections::{HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};

use super::{expand, home_dir, resolve, Policy};

const DENIED_ROOTS: [&str; 9] = ["~/", "/home/", "/Users/", "/root/", "/mnt/", "/media/", "/run/media/", "/Volumes/", "/srv/"];

const CONFIG_REOPENS: [&str; 7] = ["shell-snapshots", "session-env", "skills", "plugins", "rules", "agents", "commands"];

const LIMIT: usize = 32;

const CONFIG_SIZE_LIMIT: u64 = 1_048_576;

const CHILD_TMP_LIMIT: usize = 44;

pub(crate) fn has_glob(text: &str) -> bool {
    text.contains(['*', '?', '[', ']'])
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct ReadFence {
    pub denies: Vec<PathBuf>,
    pub reopens: Vec<PathBuf>,
}

pub(crate) fn not_applied(policy: &Policy, cwd: &Path) -> Option<&'static str> {
    if policy.managed_read_paths_only {
        return Some("allowManagedReadPathsOnly is set");
    }
    if has_glob(&cwd.to_string_lossy()) {
        return Some("the original working directory has glob characters");
    }
    if cfg!(windows) {
        return Some("on Windows the read denies are never added, because adding them needs administrator rights");
    }
    None
}

pub(super) fn fold_case() -> bool {
    !cfg!(target_os = "linux")
}

fn components(path: &Path, fold: bool) -> Vec<String> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                Some(if fold { name.to_lowercase() } else { name.into_owned() })
            }
            _ => None,
        })
        .collect()
}

pub(super) fn within(outer: &Path, inner: &Path, fold: bool) -> bool {
    let outer = components(outer, fold);
    let inner = components(inner, fold);
    inner.len() >= outer.len() && inner[..outer.len()] == outer[..]
}

struct UserDenies {
    literal: Vec<PathBuf>,
    globs: Vec<globset::GlobMatcher>,
}

impl UserDenies {
    fn new(policy: &Policy, cwd: &Path) -> UserDenies {
        let mut denies = UserDenies { literal: Vec::new(), globs: Vec::new() };
        for entry in &policy.deny_read {
            let path = expand(entry, cwd);
            let text = path.to_string_lossy();
            if has_glob(&text) {
                if let Ok(glob) = globset::GlobBuilder::new(&text).literal_separator(true).case_insensitive(fold_case()).build() {
                    denies.globs.push(glob.compile_matcher());
                }
            } else {
                denies.literal.push(resolve(&path));
                denies.literal.push(path);
            }
        }
        denies
    }

    fn hold(&self, path: &Path) -> bool {
        let real = resolve(path);
        let fold = fold_case();
        self.literal.iter().any(|deny| within(deny, path, fold) || within(deny, &real, fold))
            || self.globs.iter().any(|glob| [path, real.as_path()].iter().any(|candidate| candidate.ancestors().any(|at| glob.is_match(at))))
    }
}

fn working(cwd: &Path, roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in std::iter::once(cwd).chain(roots.iter().map(PathBuf::as_path)) {
        if !has_glob(&dir.to_string_lossy()) && !out.iter().any(|seen| seen == dir) {
            out.push(dir.to_path_buf());
        }
    }
    out
}

fn denied_roots(working: &[PathBuf]) -> Vec<PathBuf> {
    let fold = fold_case();
    let mut out: Vec<PathBuf> = Vec::new();
    for spelling in DENIED_ROOTS {
        let root = if spelling == "~/" { home_dir() } else { PathBuf::from(spelling.trim_end_matches('/')) };
        let real = resolve(&root);
        let held = working.iter().any(|dir| within(dir, &root, fold) || within(&resolve(dir), &real, fold));
        if !held && !out.contains(&root) {
            out.push(root);
        }
    }
    out
}

pub(crate) fn denies_any(policy: &Policy, cwd: &Path, roots: &[PathBuf]) -> bool {
    policy.block_reads && not_applied(policy, cwd).is_none() && !denied_roots(&working(cwd, roots)).is_empty()
}

pub(crate) fn plan(policy: &Policy, cwd: &Path, roots: &[PathBuf]) -> Option<ReadFence> {
    if !policy.block_reads || not_applied(policy, cwd).is_some() {
        return None;
    }
    let working = working(cwd, roots);
    let denied = denied_roots(&working);
    let user = UserDenies::new(policy, cwd);
    let mut fence = ReadFence { denies: Vec::new(), reopens: Vec::new() };
    for root in &denied {
        let real = resolve(root);
        if !fence.denies.contains(&real) {
            fence.denies.push(real);
        }
    }
    let config = crate::config::config_dir();
    let root = crate::temp_root::root_path();
    let child = if root.as_os_str().len() <= CHILD_TMP_LIMIT { root.clone() } else { PathBuf::from(format!("/tmp/claude-{}", uid())) };
    let writable = super::write_roots(policy, cwd, roots);
    let home = home_dir();
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|dir| dir.is_absolute()).unwrap_or_else(|| home.join(".config"));
    let candidates = working
        .iter()
        .cloned()
        .chain(git_config_files(&home, &xdg, &denied, &writable, &user))
        .chain([root, child])
        .chain(CONFIG_REOPENS.iter().map(|name| config.join(name)));
    for path in candidates {
        if user.hold(&path) {
            continue;
        }
        let real = resolve(&path);
        if !fence.reopens.contains(&real) {
            fence.reopens.push(real);
        }
    }
    Some(fence)
}

fn uid() -> u32 {
    crate::platform::getuid().unwrap_or_default()
}

fn first_link(path: &Path) -> Option<Option<(PathBuf, PathBuf)>> {
    let parts: Vec<&std::ffi::OsStr> = path
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    let mut at = path.components()
        .take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir))
        .collect::<PathBuf>();
    if at.as_os_str().is_empty() {
        at.push("/");
    }
    for (index, name) in parts.iter().enumerate() {
        at.push(name);
        match std::fs::read_link(&at) {
            Ok(target) => {
                let parent = at.parent().unwrap_or(Path::new("/"));
                let mut next = super::super::tools::normalize(&parent.join(target));
                for rest in &parts[index + 1..] {
                    next.push(rest);
                }
                return Some(Some((at, next)));
            }
            #[cfg(windows)]
            Err(error) if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_NOT_A_REPARSE_POINT as i32) => continue,
            Err(error) if crate::platform::errno(&error) == Some(libc::EINVAL) => continue,
            Err(error) if matches!(crate::platform::errno(&error), Some(libc::ENOENT | libc::ENOTDIR)) => return Some(None),
            Err(_) => return None,
        }
    }
    Some(None)
}

fn link_chain(path: &Path) -> Option<Vec<PathBuf>> {
    let mut chain = vec![path.to_path_buf()];
    let mut at = path.to_path_buf();
    for _ in 0..LIMIT {
        match first_link(&at)? {
            None => {
                if !chain.contains(&at) {
                    chain.push(at);
                }
                return Some(chain);
            }
            Some((link, next)) => {
                if !chain.contains(&link) {
                    chain.push(link);
                }
                at = next;
            }
        }
    }
    None
}

fn read_config(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > CONFIG_SIZE_LIMIT {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    (!text.contains('\0')).then_some(text)
}

fn section(line: &str) -> Option<(String, Option<String>)> {
    let chars: Vec<char> = line.chars().collect();
    let mut at = 1;
    while at < chars.len() && !matches!(chars[at], ']' | ' ' | '\t' | '"') {
        at += 1;
    }
    let name: String = chars[1.min(chars.len())..at].iter().collect::<String>().to_lowercase();
    if at < chars.len() && chars[at] == ']' {
        return Some((name, None));
    }
    while at < chars.len() && matches!(chars[at], ' ' | '\t') {
        at += 1;
    }
    if at >= chars.len() || chars[at] != '"' {
        return None;
    }
    at += 1;
    let mut sub = String::new();
    while at < chars.len() && chars[at] != '"' {
        if chars[at] == '\\' && at + 1 < chars.len() {
            sub.push(chars[at + 1]);
            at += 2;
            continue;
        }
        sub.push(chars[at]);
        at += 1;
    }
    if at >= chars.len() || chars[at] != '"' {
        return None;
    }
    at += 1;
    if at >= chars.len() || chars[at] != ']' {
        return None;
    }
    Some((name, Some(sub)))
}

fn config_value(chars: &[char], mut at: usize) -> String {
    let mut out = String::new();
    let mut quoted = false;
    while at < chars.len() {
        let c = chars[at];
        if !quoted && (c == '#' || c == ';') {
            break;
        }
        if c == '"' {
            quoted = !quoted;
            at += 1;
            continue;
        }
        if c == '\\' && at + 1 < chars.len() {
            let next = chars[at + 1];
            if quoted {
                out.push(match next {
                    'n' => '\n',
                    't' => '\t',
                    'b' => '\u{8}',
                    other => other,
                });
                at += 2;
                continue;
            }
            if next == '\\' {
                out.push('\\');
                at += 2;
                continue;
            }
        }
        out.push(c);
        at += 1;
    }
    if !quoted {
        out.truncate(out.trim_end_matches([' ', '\t']).len());
    }
    out
}

fn entry(line: &str) -> Option<(String, String)> {
    let chars: Vec<char> = line.chars().collect();
    let mut at = 0;
    while at < chars.len() && (chars[at].is_ascii_alphanumeric() || chars[at] == '-') {
        at += 1;
    }
    if at == 0 {
        return None;
    }
    let key: String = chars[..at].iter().collect();
    while at < chars.len() && matches!(chars[at], ' ' | '\t') {
        at += 1;
    }
    if at >= chars.len() || chars[at] != '=' {
        return None;
    }
    at += 1;
    while at < chars.len() && matches!(chars[at], ' ' | '\t') {
        at += 1;
    }
    Some((key, config_value(&chars, at)))
}

fn config_references(text: &str) -> (Vec<String>, Vec<String>) {
    #[derive(PartialEq)]
    enum Section {
        Include,
        Core,
    }
    let (mut includes, mut files) = (Vec::new(), Vec::new());
    let mut current: Option<Section> = None;
    for line in text.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            let header = section(line);
            current = if header == Some(("include".into(), None)) || conditional_header(&line.to_ascii_lowercase()) {
                Some(Section::Include)
            } else if header == Some(("core".into(), None)) {
                Some(Section::Core)
            } else {
                None
            };
            continue;
        }
        let Some(kind) = current.as_ref() else { continue };
        let Some((key, value)) = entry(line) else { continue };
        if value.is_empty() {
            continue;
        }
        let key = key.to_lowercase();
        if *kind == Section::Include && key == "path" {
            includes.push(value);
        } else if *kind == Section::Core && (key == "excludesfile" || key == "attributesfile") {
            files.push(value);
        }
    }
    (includes, files)
}

fn conditional_header(lower: &str) -> bool {
    let Some(rest) = lower.strip_prefix("[includeif") else { return false };
    let rest = rest.trim_start_matches([' ', '\t']);
    let Some(mut rest) = rest.strip_prefix('"') else { return false };
    loop {
        let Some(c) = rest.chars().next() else { return false };
        match c {
            '"' => return rest[1..].starts_with(']'),
            '\\' => {
                let mut chars = rest.chars();
                chars.next();
                if chars.next().is_none() {
                    return false;
                }
                rest = chars.as_str();
            }
            _ => rest = &rest[c.len_utf8()..],
        }
    }
}

fn referenced(value: &str, from: &Path, home: &Path) -> Option<PathBuf> {
    if value == "~" || value.starts_with("~/") {
        return Some(super::super::tools::normalize(&home.join(value.get(2..).unwrap_or(""))));
    }
    if value.starts_with('~') {
        return None;
    }
    let base = from.parent().unwrap_or(Path::new("/"));
    Some(super::super::tools::normalize(&base.join(value)))
}

fn git_config_files(home: &Path, xdg: &Path, denied: &[PathBuf], writable: &[PathBuf], user: &UserDenies) -> Vec<PathBuf> {
    let mut queue: VecDeque<(PathBuf, bool)> = VecDeque::from([
        (home.join(".gitconfig"), true),
        (xdg.join("git/config"), true),
        (xdg.join("git/ignore"), false),
        (xdg.join("git/attributes"), false),
    ]);
    let fold = fold_case();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    while seen.len() < LIMIT {
        let Some((file, parse)) = queue.pop_front() else { break };
        if seen.contains(&file) || has_glob(&file.to_string_lossy()) {
            continue;
        }
        seen.insert(file.clone());
        if std::fs::metadata(&file).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let Some(chain) = link_chain(&file) else { continue };
        if chain.iter().any(|spelling| user.hold(spelling)) {
            continue;
        }
        let cut = chain.iter().position(|spelling| {
            let real = resolve(spelling);
            writable.iter().any(|root| within(root, spelling, fold) || within(root, &real, fold))
        });
        let kept = &chain[..cut.unwrap_or(chain.len())];
        out.extend(
            kept.iter()
                .filter(|spelling| denied.iter().any(|root| within(root, spelling, fold)) && !denied.iter().any(|root| within(spelling, root, fold)))
                .cloned(),
        );
        if !parse || cut.is_some() {
            continue;
        }
        let Some(text) = read_config(&file) else { continue };
        let (includes, files) = config_references(&text);
        for (values, parse) in [(includes, true), (files, false)] {
            for value in values {
                if let Some(path) = referenced(&value, &file, home) {
                    queue.push_back((path, parse));
                }
            }
        }
    }
    let mut unique: Vec<PathBuf> = Vec::new();
    for path in out {
        if !unique.contains(&path) {
            unique.push(path);
        }
    }
    unique
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fenced() -> Policy {
        Policy { enabled: true, block_reads: true, ..Policy::default() }
    }

    #[cfg(unix)]
    #[test]
    fn the_fence_denies_the_home_folders_outside_the_working_directories() {
        let cwd = home_dir().join("read-fence-project");
        let fence = plan(&fenced(), &cwd, &[]).expect("the fence applies");
        assert!(fence.denies.contains(&resolve(&home_dir())));
        assert!(fence.denies.contains(&resolve(Path::new("/Volumes"))));
        assert!(fence.reopens.contains(&resolve(&cwd)));
        let config = crate::config::config_dir();
        assert!(fence.reopens.contains(&resolve(&config.join("skills"))));
        assert!(!fence.reopens.contains(&resolve(&config)));
        let wide = plan(&fenced(), Path::new("/"), &[]).expect("the fence applies");
        assert!(wide.denies.is_empty());
        assert!(!denies_any(&fenced(), Path::new("/"), &[]));
    }

    #[test]
    fn the_fence_is_left_out_when_it_cannot_apply() {
        assert_eq!(plan(&Policy { enabled: true, ..Policy::default() }, Path::new("/work"), &[]), None);
        let managed = Policy { managed_read_paths_only: true, ..fenced() };
        assert_eq!(not_applied(&managed, Path::new("/work")), Some("allowManagedReadPathsOnly is set"));
        assert_eq!(plan(&managed, Path::new("/work"), &[]), None);
        assert_eq!(not_applied(&fenced(), Path::new("/work/[x]")), Some("the original working directory has glob characters"));
        let windows = "on Windows the read denies are never added, because adding them needs administrator rights";
        assert_eq!(not_applied(&fenced(), Path::new("/work")), cfg!(windows).then_some(windows));
        if cfg!(windows) {
            assert_eq!(plan(&fenced(), Path::new("/work"), &[]), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_reopen_under_a_settings_deny_stays_closed() {
        let config = crate::config::config_dir();
        let policy = Policy { deny_read: vec![config.join("skills").display().to_string()], ..fenced() };
        let fence = plan(&policy, &home_dir().join("read-fence-project"), &[]).expect("the fence applies");
        assert!(!fence.reopens.contains(&resolve(&config.join("skills"))));
        assert!(fence.reopens.contains(&resolve(&config.join("agents"))));
    }

    #[test]
    fn git_configuration_references_are_read_the_way_git_reads_them() {
        let text = "[user]\n\tname = x\n[include]\n\tpath = ~/extra.inc ; note\n[includeIf \"gitdir:~/w/\"]\n\tpath = \"work.inc\"\n[core]\n\texcludesFile = ~/.gitignore_global\n\tattributesfile=attrs\n[includeIf]\n\tpath = broken\n";
        let (includes, files) = config_references(text);
        assert_eq!(includes, vec!["~/extra.inc".to_string(), "work.inc".to_string()]);
        assert_eq!(files, vec!["~/.gitignore_global".to_string(), "attrs".to_string()]);
        let home = Path::new("/h");
        assert_eq!(referenced("~/a", Path::new("/h/.gitconfig"), home), Some(PathBuf::from("/h/a")));
        assert_eq!(referenced("~other/a", Path::new("/h/.gitconfig"), home), None);
        assert_eq!(referenced("inc/b", Path::new("/h/cfg/config"), home), Some(PathBuf::from("/h/cfg/inc/b")));
        assert_eq!(referenced("/abs/c", Path::new("/h/cfg/config"), home), Some(PathBuf::from("/abs/c")));
    }

    #[test]
    fn a_git_configuration_under_a_denied_folder_is_reopened_with_its_includes() {
        let dir = std::env::temp_dir().join(format!("read-fence-git-{}", uuid::Uuid::new_v4()));
        let home = dir.join("home");
        let xdg = dir.join("xdg");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(xdg.join("git")).unwrap();
        std::fs::create_dir_all(dir.join("cfg")).unwrap();
        let dir = crate::platform::canonicalize(&dir).unwrap();
        let (home, xdg) = (dir.join("home"), dir.join("xdg"));
        std::fs::write(home.join(".gitconfig"), "[include]\n\tpath = more.inc\n").unwrap();
        std::fs::write(home.join("more.inc"), "[core]\n\texcludesfile = ignore\n").unwrap();
        let target = dir.join("cfg/config");
        std::fs::write(&target, "").unwrap();
        crate::platform::symlink(&target, xdg.join("git/config")).unwrap();
        let user = UserDenies { literal: Vec::new(), globs: Vec::new() };
        let found = git_config_files(&home, &xdg, std::slice::from_ref(&dir), &[], &user);
        for path in [home.join(".gitconfig"), home.join("more.inc"), home.join("ignore"), xdg.join("git/config"), target.clone(), xdg.join("git/ignore")] {
            assert!(found.contains(&path), "{path:?} in {found:?}");
        }
        let through_writable = git_config_files(&home, &xdg, std::slice::from_ref(&dir), std::slice::from_ref(&xdg), &user);
        assert!(!through_writable.contains(&target));
        assert!(through_writable.contains(&home.join(".gitconfig")));
        let denied = UserDenies { literal: vec![home.clone()], globs: Vec::new() };
        let closed = git_config_files(&home, &xdg, std::slice::from_ref(&dir), &[], &denied);
        assert!(!closed.contains(&home.join(".gitconfig")) && !closed.contains(&home.join("more.inc")));
        assert!(git_config_files(&home, &xdg, &[PathBuf::from("/nonexistent-denied-root")], &[], &user).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
