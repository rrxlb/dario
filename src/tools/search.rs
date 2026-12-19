use globset::{Glob, GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use super::{normalize, truncate_text, Runtime, ToolOutput};
use crate::permissions::{Decision, PermissionPolicy, Rule};

pub const GLOB_DESCRIPTION: &str = r#"Fast file pattern matching. Supports glob patterns like "**/*.js" or "src/**/*.ts". Returns matching file paths sorted by modification time, oldest first."#;

pub const GREP_DESCRIPTION: &str = r#"Content search built on ripgrep. Prefer this over `grep`/`rg` via Bash — results integrate with the permission UI and file links.

- Rust regex syntax (e.g. "log.*Error", "function\s+\w+"). Ripgrep, not grep — escape literal braces (`interface\{\}`).
- Filter with `glob` (e.g. "**/*.tsx") or `type` (e.g. "js", "py", "rust").
- `output_mode`: "content" (matching lines), "files_with_matches" (paths only, default), or "count".
- `multiline: true` for patterns that span lines."#;

pub const GLOB_FULL_DESCRIPTION: &str = r#"- Fast file pattern matching tool that works with any codebase size
- Supports glob patterns like "**/*.js" or "src/**/*.ts"
- Returns matching file paths sorted by modification time
- Use this tool when you need to find files by name patterns
- When you are doing an open ended search that may require multiple rounds of globbing and grepping, use the Agent tool instead (if available)"#;

pub const GREP_FULL_DESCRIPTION: &str = r#"A powerful search tool built on ripgrep

  Usage:
  - ALWAYS use Grep for search tasks. NEVER invoke `grep` or `rg` as a Bash command. The Grep tool has been optimized for correct permissions and access.
  - Supports full regex syntax (e.g., "log.*Error", "function\s+\w+")
  - Filter files with glob parameter (e.g., "*.js", "**/*.tsx") or type parameter (e.g., "js", "py", "rust")
  - Output modes: "content" shows matching lines, "files_with_matches" shows only file paths (default), "count" shows match counts
  - Use Agent tool (if available) for open-ended searches requiring multiple rounds
  - Pattern syntax: Uses ripgrep (not grep) - literal braces need escaping (use `interface\{\}` to find `interface{}` in Go code)
  - Multiline matching: By default patterns match within single lines only. For cross-line patterns like `struct \{[\s\S]*?field`, use `multiline: true`
"#;

const GREP_VCS_EXCLUDES: [&str; 6] = ["!.git", "!.svn", "!.hg", "!.bzr", "!.jj", "!.sl"];

const RG_BUFFER: usize = 64 * 1024;

const OTHER_APPS_DATA: [&str; 2] = ["Containers", "Group Containers"];

fn other_apps_data() -> Vec<PathBuf> {
    if !cfg!(target_os = "macos") || !crate::code_mode::startup::desktop_host() {
        return Vec::new();
    }
    let on = match crate::config::growthbook_pinned("tengu_vivid_harbor") {
        None => true,
        Some(Value::Bool(flag)) => flag,
        Some(Value::Null) => false,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(_) => true,
    };
    let Some(home) = dirs::home_dir().filter(|_| on) else { return Vec::new() };
    let mut homes = vec![home.clone()];
    if let Ok(real) = crate::platform::canonicalize(&home) {
        if real != home {
            homes.push(real);
        }
    }
    homes.iter().flat_map(|home| OTHER_APPS_DATA.map(|name| home.join("Library").join(name))).collect()
}

pub fn other_apps_note() -> &'static str {
    if other_apps_data().is_empty() {
        ""
    } else {
        "\n- Skips `~/Library/Containers` and `~/Library/Group Containers` (other apps' data) when searching from a parent folder, unless the glob has `Containers` in it. To search one, set `path` to it."
    }
}

fn other_apps_excludes(root: &Path, globs: &[&str]) -> Vec<PathBuf> {
    if globs.iter().any(|glob| !glob.starts_with('!') && glob.contains("Containers")) {
        return Vec::new();
    }
    let places = other_apps_data();
    if places.is_empty() {
        return places;
    }
    let canonical = crate::platform::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let data = Path::new("/System/Volumes/Data");
    places
        .iter()
        .flat_map(|place| [place.clone(), data.join(place.strip_prefix("/").unwrap_or(place))])
        .filter_map(|place| place.strip_prefix(&canonical).ok().filter(|rel| !rel.as_os_str().is_empty()).map(|rel| root.join(rel)))
        .collect()
}

fn split_globs(globs: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for word in globs.split_whitespace() {
        if word.contains('{') && word.contains('}') {
            let (mut depth, mut start) = (0usize, 0usize);
            let mut chars = word.char_indices();
            while let Some((index, ch)) = chars.next() {
                match ch {
                    '\\' => {
                        chars.next();
                    }
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => {
                        out.push(&word[start..index]);
                        start = index + 1;
                    }
                    _ => {}
                }
            }
            out.push(&word[start..]);
        } else {
            out.extend(word.split(',').filter(|piece| !piece.is_empty()));
        }
    }
    out.retain(|piece| !piece.is_empty());
    out
}

fn glob_timeout() -> std::time::Duration {
    let seconds = crate::env_registry::env_int("CLAUDE_CODE_GLOB_TIMEOUT_SECONDS").unwrap_or(0) as f64;
    if seconds > 0.0 {
        std::time::Duration::from_millis(((seconds * 1000.0) as u64).min(2_147_483_647))
    } else {
        std::time::Duration::from_secs(20)
    }
}

fn glob_switch(name: &str) -> bool {
    let value = std::env::var(name).ok().filter(|value| !value.is_empty()).unwrap_or_else(|| "true".to_string());
    crate::api::transport::tri_bool_in(&|_| Some(value.clone()), name) == Some(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    None,
    Ignore,
    Whitelist,
}

struct IgnoreRules {
    set: GlobSet,
    lines: Vec<(bool, bool)>,
}

impl IgnoreRules {
    fn parse<'a>(lines: impl IntoIterator<Item = &'a str>, case_insensitive: bool) -> Option<Self> {
        let mut builder = GlobSetBuilder::new();
        let mut kinds = Vec::new();
        for line in lines {
            if line.starts_with('#') {
                continue;
            }
            let mut line = if line.ends_with("\\ ") { line } else { line.trim_end() };
            if line.is_empty() {
                continue;
            }
            let (mut whitelist, mut absolute) = (false, false);
            if line.starts_with("\\!") || line.starts_with("\\#") {
                line = &line[1..];
                absolute = line.starts_with('/');
            } else {
                if let Some(rest) = line.strip_prefix('!') {
                    whitelist = true;
                    line = rest;
                }
                if let Some(rest) = line.strip_prefix('/') {
                    absolute = true;
                    line = rest;
                }
            }
            let only_dir = match line.strip_suffix('/') {
                Some(rest) => {
                    line = rest.strip_suffix('\\').unwrap_or(rest);
                    true
                }
                None => false,
            };
            let mut actual = line.to_string();
            if !absolute && !line.contains('/') && !(actual.starts_with("**/") || actual == "**") {
                actual = format!("**/{actual}");
            }
            if actual.ends_with("/**") {
                actual.push_str("/*");
            }
            let Ok(glob) = GlobBuilder::new(&actual).literal_separator(true).case_insensitive(case_insensitive).backslash_escape(true).build() else {
                continue;
            };
            builder.add(glob);
            kinds.push((whitelist, only_dir));
        }
        if kinds.is_empty() {
            return None;
        }
        Some(Self { set: builder.build().ok()?, lines: kinds })
    }

    fn read(path: &Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        let lines = bytes.split(|byte| *byte == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line)).map_while(|line| std::str::from_utf8(line).ok());
        Self::parse(lines, false)
    }

    fn matched(&self, path: &str, is_dir: bool) -> Verdict {
        let candidate = globset::Candidate::new(path);
        if !self.set.is_match_candidate(&candidate) {
            return Verdict::None;
        }
        for index in self.set.matches_candidate(&candidate).into_iter().rev() {
            let (whitelist, only_dir) = self.lines[index];
            if !only_dir || is_dir {
                return if whitelist { Verdict::Whitelist } else { Verdict::Ignore };
            }
        }
        Verdict::None
    }
}

struct Overrides {
    rules: Option<IgnoreRules>,
    includes: usize,
}

impl Overrides {
    fn new<'a>(globs: impl IntoIterator<Item = &'a str>) -> Self {
        let globs: Vec<&str> = globs.into_iter().collect();
        let rules = IgnoreRules::parse(globs.iter().copied(), false);
        let includes = rules.as_ref().map_or(0, |rules| rules.lines.iter().filter(|(whitelist, _)| !whitelist).count());
        Self { rules, includes }
    }

    fn matched(&self, rel: &str, is_dir: bool) -> Verdict {
        let Some(rules) = &self.rules else { return Verdict::None };
        match rules.matched(rel, is_dir) {
            Verdict::Ignore => Verdict::Whitelist,
            Verdict::Whitelist => Verdict::Ignore,
            Verdict::None if self.includes > 0 && !is_dir => Verdict::Ignore,
            Verdict::None => Verdict::None,
        }
    }
}

enum IgnoreBase {
    Inside(usize),
    Above(String),
}

struct IgnoreDir {
    files: [Option<IgnoreRules>; 4],
    has_git: bool,
    any_git: bool,
    base: IgnoreBase,
    parent: Option<std::rc::Rc<IgnoreDir>>,
}

/// Which of a folder's ignore files and `.git` its listing names, in any
/// ASCII case (a case-insensitive volume opens `.GitIgnore` as `.gitignore`).
/// A name the listing lacks cannot be opened, so it is not probed.
#[derive(Clone, Copy)]
struct Present {
    rgignore: bool,
    ignore: bool,
    gitignore: bool,
    git: bool,
}

impl Present {
    const ALL: Self = Self { rgignore: true, ignore: true, gitignore: true, git: true };

    fn of(entries: &[bulk::Listed]) -> Self {
        let mut present = Self { rgignore: false, ignore: false, gitignore: false, git: false };
        for entry in entries {
            let name = entry.name.as_encoded_bytes();
            if name.first() != Some(&b'.') {
                continue;
            }
            present.rgignore |= name.eq_ignore_ascii_case(b".rgignore");
            present.ignore |= name.eq_ignore_ascii_case(b".ignore");
            present.gitignore |= name.eq_ignore_ascii_case(b".gitignore");
            present.git |= name.eq_ignore_ascii_case(b".git");
        }
        present
    }
}

impl IgnoreDir {
    /// `present` is the folder's own listing when the walk has read it;
    /// folders above the walk root are probed by name.
    fn load(dir: &Path, base: IgnoreBase, parent: Option<std::rc::Rc<IgnoreDir>>, present: Option<Present>) -> std::rc::Rc<Self> {
        let present = present.unwrap_or(Present::ALL);
        let read = |seen: bool, name: &str| if seen { IgnoreRules::read(&dir.join(name)) } else { None };
        let dot_git = dir.join(".git");
        let git_type = if present.git { std::fs::metadata(&dot_git).ok().map(|meta| meta.file_type()) } else { None };
        let has_git = git_type.is_some();
        let any_git = has_git || parent.as_ref().is_some_and(|parent| parent.any_git);
        // A folder outside every repository never has its `.gitignore`
        // consulted: a nested repository below stops the climb at its own
        // root (`saw_git`).
        let exclude = git_type.and_then(|kind| git_common_dir(&dot_git, kind)).and_then(|git| IgnoreRules::read(&git.join("info").join("exclude")));
        let files = [read(present.rgignore, ".rgignore"), read(present.ignore, ".ignore"), read(any_git && present.gitignore, ".gitignore"), exclude];
        std::rc::Rc::new(Self { files, has_git, any_git, base, parent })
    }

    fn parents(root: &Path) -> Option<std::rc::Rc<Self>> {
        let real = crate::platform::canonicalize(root).ok()?;
        let mut chain = None;
        let ancestors: Vec<&Path> = real.ancestors().skip(1).collect();
        for parent in ancestors.into_iter().rev() {
            let below = real.strip_prefix(parent).ok()?;
            let mut prefix: String = below.components().map(|part| part.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/");
            prefix.push('/');
            chain = Some(Self::load(parent, IgnoreBase::Above(prefix), chain, None));
        }
        chain
    }

    fn matched(&self, rel: &str, is_dir: bool, global: Option<&IgnoreRules>) -> Verdict {
        let mut found = [Verdict::None; 4];
        let mut saw_git = false;
        let mut folder = Some(self);
        while let Some(dir) = folder {
            if dir.files.iter().any(Option::is_some) {
                let spelled: Cow<'_, str> = match &dir.base {
                    IgnoreBase::Inside(skip) => Cow::Borrowed(&rel[*skip..]),
                    IgnoreBase::Above(prefix) => Cow::Owned(format!("{prefix}{rel}")),
                };
                for (kind, file) in dir.files.iter().enumerate() {
                    let git_kind = kind >= 2;
                    if found[kind] != Verdict::None || (git_kind && (!self.any_git || saw_git)) {
                        continue;
                    }
                    if let Some(file) = file {
                        found[kind] = file.matched(&spelled, is_dir);
                    }
                }
            }
            saw_git |= dir.has_git;
            folder = dir.parent.as_deref();
        }
        let global = match global {
            Some(global) if self.any_git => global.matched(rel, is_dir),
            _ => Verdict::None,
        };
        found.into_iter().chain([global]).find(|verdict| *verdict != Verdict::None).unwrap_or(Verdict::None)
    }
}

fn git_common_dir(dot_git: &Path, kind: std::fs::FileType) -> Option<PathBuf> {
    if !kind.is_file() {
        return Some(dot_git.to_path_buf());
    }
    let first_line = |path: &Path| std::fs::read_to_string(path).ok().and_then(|text| text.lines().next().map(str::to_string));
    let real = PathBuf::from(first_line(dot_git)?.strip_prefix("gitdir: ")?);
    let common = first_line(&real.join("commondir"))?;
    Some(if common.starts_with('.') { real.join(common) } else { PathBuf::from(common) })
}

fn global_gitignore() -> Option<IgnoreRules> {
    static EXCLUDES_FILE: std::sync::LazyLock<regex::bytes::Regex> =
        std::sync::LazyLock::new(|| regex::bytes::Regex::new(r#"(?im-u)^\s*excludesfile\s*=\s*"?\s*(\S+?)\s*"?\s*$"#).expect("valid pattern"));
    let home = dirs::home_dir();
    let config_home = std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()).map(PathBuf::from).or_else(|| home.as_ref().map(|home| home.join(".config")));
    let configured = |path: Option<PathBuf>| -> Option<PathBuf> {
        let data = std::fs::read(path?).ok()?;
        let found = EXCLUDES_FILE.captures(&data)?.get(1)?;
        let text = std::str::from_utf8(found.as_bytes()).ok()?;
        Some(PathBuf::from(match &home {
            Some(home) => text.replace('~', &home.to_string_lossy()),
            None => text.to_string(),
        }))
    };
    let path = configured(home.as_ref().map(|home| home.join(".gitconfig")))
        .or_else(|| configured(config_home.as_ref().map(|dir| dir.join("git").join("config"))))
        .or_else(|| config_home.map(|dir| dir.join("git").join("ignore")))?;
    path.is_file().then(|| IgnoreRules::read(&path)).flatten()
}

/// What the directory read already knows about a file: macOS lists names,
/// types, mtimes and sizes in one `getattrlistbulk` call per batch; elsewhere
/// the walk asks the open directory (`fstatat`) only when the search needs
/// the mtime.
#[derive(Clone, Copy, Default)]
struct FileMeta {
    mtime: Option<SystemTime>,
    len: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    File,
    Dir,
    Other,
}

impl EntryKind {
    fn of(kind: std::fs::FileType) -> Self {
        if kind.is_symlink() {
            Self::Other
        } else if kind.is_dir() {
            Self::Dir
        } else if kind.is_file() {
            Self::File
        } else {
            Self::Other
        }
    }
}

#[cfg(target_os = "macos")]
mod bulk {
    use super::{EntryKind, FileMeta};
    use std::ffi::OsString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    const ATTR_CMN_ERROR: u32 = 0x2000_0000;
    const BUFFER: usize = 32 * 1024;

    pub(super) struct Listed {
        pub name: OsString,
        /// `None` when the volume did not say; the walk then asks `lstat`,
        /// as `read_dir` does for `DT_UNKNOWN`.
        pub kind: Option<EntryKind>,
        meta: FileMeta,
        entry: Option<std::fs::DirEntry>,
    }

    /// Every entry of `dir` in `readdir` order, read in `getattrlistbulk`
    /// batches through `buf`; `read_dir` when the volume refuses bulk reads.
    pub(super) fn list(dir: &Path, buf: &mut Vec<u8>) -> std::io::Result<Vec<Listed>> {
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
        // SAFETY: `path` is NUL-terminated; the descriptor is owned below.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        if buf.len() < BUFFER {
            buf.resize(BUFFER, 0);
        }
        // SAFETY: `attrlist` is plain data; zero is a valid value.
        let mut attrs: libc::attrlist = unsafe { std::mem::zeroed() };
        attrs.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
        attrs.commonattr = libc::ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_ERROR | libc::ATTR_CMN_NAME | libc::ATTR_CMN_OBJTYPE | libc::ATTR_CMN_MODTIME;
        attrs.fileattr = libc::ATTR_FILE_DATALENGTH;
        let mut out = Vec::new();
        let mut first = true;
        loop {
            // SAFETY: the pointer and length describe `buf`, which the kernel
            // fills with at most that many bytes.
            let count = unsafe { libc::getattrlistbulk(fd.as_raw_fd(), (&raw mut attrs).cast(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if count < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if first {
                    drop(fd);
                    return fallback(dir).map_err(|_| error);
                }
                // `read_dir` ends a listing at a read error too.
                break;
            }
            first = false;
            if count == 0 {
                break;
            }
            let mut at = 0;
            for _ in 0..count {
                let length = buf.get(at..at + 4).map_or(0, |bytes| u32::from_ne_bytes(bytes.try_into().expect("four bytes")) as usize);
                // A record the buffer cannot hold: drop the rest of the batch.
                let Some(entry) = buf.get(at..at + length).filter(|_| length >= 24) else { break };
                at += length;
                out.extend(parse(entry));
            }
        }
        Ok(out)
    }

    fn fallback(dir: &Path) -> std::io::Result<Vec<Listed>> {
        Ok(std::fs::read_dir(dir)?
            .flatten()
            .filter_map(|entry| {
                let kind = entry.file_type().ok()?;
                Some(Listed { name: entry.file_name(), kind: Some(EntryKind::of(kind)), meta: FileMeta::default(), entry: Some(entry) })
            })
            .collect())
    }

    fn parse(entry: &[u8]) -> Option<Listed> {
        let u32_at = |at: usize| entry.get(at..at + 4).map(|bytes| u32::from_ne_bytes(bytes.try_into().expect("four bytes")));
        let i64_at = |at: usize| entry.get(at..at + 8).map(|bytes| i64::from_ne_bytes(bytes.try_into().expect("eight bytes")));
        // length, then `attribute_set_t` (common, vol, dir, file, fork).
        let common = u32_at(4)?;
        let file = u32_at(16)?;
        let mut at = 24;
        if common & ATTR_CMN_ERROR != 0 {
            at += 4;
        }
        if common & libc::ATTR_CMN_NAME == 0 {
            return None;
        }
        let offset = i32::from_ne_bytes(entry.get(at..at + 4)?.try_into().ok()?);
        let length = u32_at(at + 4)? as usize;
        let start = at.checked_add_signed(offset as isize)?;
        let name = entry.get(start..start.checked_add(length)?)?;
        let name = &name[..name.iter().position(|byte| *byte == 0).unwrap_or(name.len())];
        at += 8;
        let mut kind = None;
        if common & libc::ATTR_CMN_OBJTYPE != 0 {
            kind = Some(match u32_at(at)? {
                1 => EntryKind::File,
                2 => EntryKind::Dir,
                _ => EntryKind::Other,
            });
            at += 4;
        }
        let mut meta = FileMeta::default();
        if common & libc::ATTR_CMN_MODTIME != 0 {
            let (seconds, nanos) = (i64_at(at)?, i64_at(at + 8)?);
            let nanos = Duration::from_nanos(u64::try_from(nanos).ok()?);
            meta.mtime = if seconds >= 0 {
                SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds as u64) + nanos)
            } else {
                SystemTime::UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs())).and_then(|time| time.checked_add(nanos))
            };
            at += 16;
        }
        if file & libc::ATTR_FILE_DATALENGTH != 0 {
            meta.len = u64::try_from(i64_at(at)?).ok();
        }
        Some(Listed { name: OsString::from_vec(name.to_vec()), kind, meta, entry: None })
    }

    impl Listed {
        /// The walk-time mtime and size; with `want`, an `lstat` for a
        /// listing that came from `read_dir`.
        pub fn meta(&self, want: bool) -> FileMeta {
            match &self.entry {
                Some(entry) if want => match entry.metadata() {
                    Ok(meta) => FileMeta { mtime: meta.modified().ok(), len: Some(meta.len()) },
                    Err(_) => FileMeta::default(),
                },
                _ => self.meta,
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod bulk {
    use super::{EntryKind, FileMeta};
    use std::ffi::OsString;
    use std::path::Path;

    pub(super) struct Listed {
        pub name: OsString,
        pub kind: Option<EntryKind>,
        entry: std::fs::DirEntry,
    }

    /// Every entry of `dir` in `readdir` order.
    pub(super) fn list(dir: &Path, _buf: &mut Vec<u8>) -> std::io::Result<Vec<Listed>> {
        Ok(std::fs::read_dir(dir)?
            .flatten()
            .filter_map(|entry| {
                let kind = entry.file_type().ok()?;
                Some(Listed { name: entry.file_name(), kind: Some(EntryKind::of(kind)), entry })
            })
            .collect())
    }

    impl Listed {
        /// `DirEntry::metadata` is `fstatat` on the open directory where std
        /// has it (Linux), with no path walk.
        pub fn meta(&self, want: bool) -> FileMeta {
            if !want {
                return FileMeta::default();
            }
            match self.entry.metadata() {
                Ok(meta) => FileMeta { mtime: meta.modified().ok(), len: Some(meta.len()) },
                Err(_) => FileMeta::default(),
            }
        }
    }
}

/// Read deny rules and task-output excludes, checked as the walk meets each
/// entry. A folder they cover is not entered: every file below it would be
/// covered through that folder, so pruning drops exactly what
/// `SearchDeny::covers` drops after a full walk.
struct Prune<'a> {
    search_root: &'a Path,
    prefixes: Vec<PathBuf>,
    /// Patterns that cover a path itself (no folder-only ones).
    own: Matchers,
    /// Patterns that cover a path as the folder above a result.
    any: Matchers,
    /// The walk root below `search_root`, `/`-ended (empty at the root);
    /// `None` when the walk root is not below it.
    lead: Option<String>,
    root_covered: bool,
}

enum Matchers {
    Set(GlobSet),
    Each(Vec<GlobMatcher>),
}

impl Matchers {
    fn new(globs: &[&Glob]) -> Self {
        let mut builder = GlobSetBuilder::new();
        for glob in globs {
            builder.add((*glob).clone());
        }
        match builder.build() {
            Ok(set) => Self::Set(set),
            Err(_) => Self::Each(globs.iter().map(|glob| glob.compile_matcher()).collect()),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Set(set) => set.is_empty(),
            Self::Each(each) => each.is_empty(),
        }
    }

    fn is_match(&self, path: &str) -> bool {
        match self {
            Self::Set(set) => set.is_match(path),
            Self::Each(each) => each.iter().any(|matcher| matcher.is_match(path)),
        }
    }
}

impl<'a> Prune<'a> {
    /// `extra` patterns cover a path or any folder above it, relative to the
    /// deny's search root.
    fn new(deny: &'a SearchDeny, extra: &[Glob], walk_root: &Path) -> Self {
        let mut prefixes = Vec::new();
        let (mut own, mut any): (Vec<&Glob>, Vec<&Glob>) = (Vec::new(), Vec::new());
        for exclude in &deny.excludes {
            match exclude {
                DenyExclude::Prefix(prefix) => prefixes.push(prefix.clone()),
                DenyExclude::Under { glob, dir_only, .. } => {
                    any.push(glob);
                    if !dir_only {
                        own.push(glob);
                    }
                }
            }
        }
        own.extend(extra);
        any.extend(extra);
        let lead = walk_root.strip_prefix(&deny.search_root).ok().map(|rest| {
            let mut lead = rest.to_string_lossy().replace('\\', "/");
            if !lead.is_empty() {
                lead.push('/');
            }
            lead
        });
        let any = Matchers::new(&any);
        // The walk root's own folders sit above every result.
        let mut root_covered = prefixes.iter().any(|prefix| walk_root.starts_with(prefix));
        if let Some(lead) = lead.as_deref().filter(|lead| !lead.is_empty() && !any.is_empty()) {
            root_covered |= lead.match_indices('/').any(|(at, _)| any.is_match(&lead[..at]));
        }
        Self { search_root: &deny.search_root, prefixes, own: Matchers::new(&own), any, lead, root_covered }
    }

    /// Whether the entry at `path` (`rel` from the walk root, ending in its
    /// `name_len`-byte name) is covered, or for a folder, everything in it.
    fn drops(&self, path: &Path, rel: &str, name_len: usize, is_dir: bool) -> bool {
        if self.prefixes.iter().any(|prefix| path.starts_with(prefix)) {
            return true;
        }
        if self.any.is_empty() {
            return false;
        }
        let Some(lead) = &self.lead else {
            return !is_dir && path.strip_prefix(self.search_root).is_ok_and(|rest| self.covers_spelled(&rest.to_string_lossy().replace('\\', "/")));
        };
        let spelled: Cow<'_, str> = if lead.is_empty() && !rel.contains('\\') { Cow::Borrowed(rel) } else { Cow::Owned(format!("{lead}{rel}").replace('\\', "/")) };
        if if is_dir { self.any.is_match(&spelled) } else { self.own.is_match(&spelled) } {
            return true;
        }
        // A `\` in the entry's own name reads as a folder break, as it does
        // for `covers`; the folders above were checked when the walk met them.
        let name_at = spelled.len() - name_len;
        rel[rel.len() - name_len..].match_indices('\\').any(|(at, _)| self.any.is_match(&spelled[..name_at + at]))
    }

    fn covers_spelled(&self, relative: &str) -> bool {
        let mut prefix = relative;
        let mut own = true;
        loop {
            if (if own { &self.own } else { &self.any }).is_match(prefix) {
                return true;
            }
            own = false;
            match prefix.rsplit_once('/') {
                Some((head, _)) => prefix = head,
                None => return false,
            }
        }
    }
}

struct WalkRules<'a> {
    skip_hidden: bool,
    deadline: Option<std::time::Instant>,
    pruned: &'a [PathBuf],
    max_depth: Option<usize>,
    ignore_files: bool,
    overrides: &'a dyn Fn(&Path, &str, bool) -> Verdict,
    types: Option<&'a dyn Fn(&Path) -> bool>,
    deny: Option<&'a Prune<'a>>,
    /// Ask for each file's mtime where the directory read does not carry it.
    mtimes: bool,
    /// Threads that list kept folders ahead of the walk.
    listers: usize,
}

/// An entry the rules keep: a file to report or a folder to enter.
struct Kept {
    entry: bulk::Listed,
    path: PathBuf,
    rel: String,
    is_dir: bool,
}

/// Every file the rules keep, in depth-first `readdir` order.
fn walk_filtered(root: &Path, rules: &WalkRules, found: &mut dyn FnMut(PathBuf, FileMeta)) {
    if rules.deny.is_some_and(|deny| deny.root_covered) {
        return;
    }
    let global = rules.ignore_files.then(global_gitignore).flatten();
    // One listing buffer serves the walking thread.
    let mut buf = Vec::new();
    let protected = crate::execution_policy::hardened().then(crate::sandbox::credential_store_paths);
    let Ok(entries) = bulk::list(root, &mut buf) else { return };
    let top = rules.ignore_files.then(|| IgnoreDir::load(root, IgnoreBase::Inside(0), IgnoreDir::parents(root), Some(Present::of(&entries))));
    // What the rules keep of one folder depends only on its listing and its
    // ignore files, so it is settled when the folder is read; the folders
    // kept are then listed ahead by the prefetch threads.
    let keep = |entries: Vec<bulk::Listed>, dir: &Path, rel_dir: &str, ignores: Option<&IgnoreDir>, depth: usize| -> Vec<Kept> {
        let mut kept = Vec::new();
        for entry in entries {
            let path = dir.join(&entry.name);
            if let Some(stores) = &protected {
                if crate::execution_policy::sensitive_name(&entry.name) || stores.contains(&path) {
                    continue;
                }
            }
            let kind = match entry.kind {
                Some(kind) => kind,
                None => match std::fs::symlink_metadata(&path) {
                    Ok(meta) => EntryKind::of(meta.file_type()),
                    Err(_) => continue,
                },
            };
            if kind == EntryKind::Other {
                continue;
            }
            let is_dir = kind == EntryKind::Dir;
            if is_dir && rules.pruned.contains(&path) {
                continue;
            }
            let name = entry.name.to_string_lossy();
            let rel = if rel_dir.is_empty() { name.to_string() } else { format!("{rel_dir}/{name}") };
            if rules.deny.is_some_and(|deny| deny.drops(&path, &rel, name.len(), is_dir)) {
                continue;
            }
            let keep = match (rules.overrides)(&path, &rel, is_dir) {
                Verdict::Whitelist => true,
                Verdict::Ignore => false,
                Verdict::None => {
                    let mut whitelisted = false;
                    match ignores.map_or(Verdict::None, |ignores| ignores.matched(&rel, is_dir, global.as_ref())) {
                        Verdict::Ignore => continue,
                        Verdict::Whitelist => whitelisted = true,
                        Verdict::None => {}
                    }
                    if let Some(types) = rules.types.filter(|_| !is_dir) {
                        if !types(&path) {
                            continue;
                        }
                        whitelisted = true;
                    }
                    whitelisted || !(rules.skip_hidden && name.starts_with('.'))
                }
            };
            if !keep || (is_dir && rules.max_depth == Some(depth + 1)) {
                continue;
            }
            drop(name);
            kept.push(Kept { entry, path, rel, is_dir });
        }
        kept
    };
    let prefetch = Prefetch::default();
    std::thread::scope(|scope| {
        let _closing = PrefetchClose(&prefetch);
        let mut listers = 0;
        let mut ahead = |kept: &[Kept]| {
            if rules.listers == 0 || !prefetch.submit(kept.iter().filter(|kept| kept.is_dir).map(|kept| &kept.path)) {
                return;
            }
            while listers < rules.listers {
                listers += 1;
                let prefetch = &prefetch;
                scope.spawn(move || prefetch.serve());
            }
        };
        let first = keep(entries, root, "", top.as_deref(), 0);
        ahead(&first);
        // Ripgrep's stable mtime sort preserves depth-first read_dir order on
        // ties. Resume the parent at the next sibling after each subtree.
        let mut stack = vec![(first.into_iter(), top)];
        while let Some((mut kept, ignores)) = stack.pop() {
            let depth = stack.len();
            if rules.max_depth.is_some_and(|max| depth >= max) {
                continue;
            }
            if rules.deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                break;
            }
            for Kept { entry, path, rel, is_dir } in kept.by_ref() {
                if is_dir {
                    let Ok(children) = prefetch.take(&path).unwrap_or_else(|| bulk::list(&path, &mut buf)) else { continue };
                    let child_ignores = ignores.as_ref().map(|parent| IgnoreDir::load(&path, IgnoreBase::Inside(rel.len() + 1), Some(parent.clone()), Some(Present::of(&children))));
                    let children = keep(children, &path, &rel, child_ignores.as_deref(), depth + 1);
                    ahead(&children);
                    stack.push((kept, ignores));
                    stack.push((children.into_iter(), child_ignores));
                    break;
                }
                let meta = entry.meta(rules.mtimes);
                found(path, meta);
            }
        }
    });
}

/// Threads that list folders ahead of the walk (macOS bulk listings hold no
/// descriptor once read; elsewhere a listing keeps its folder open).
const WALK_LISTERS: usize = if cfg!(target_os = "macos") { 3 } else { 0 };

/// The most folders listed ahead and not yet walked.
const WALK_AHEAD: usize = 256;

/// Folder listings read ahead of the walk, newest request first (the walk
/// is depth-first). The walk takes a listing when it reaches the folder; one
/// no thread has started it lists itself.
#[derive(Default)]
struct Prefetch {
    state: std::sync::Mutex<PrefetchState>,
    ready: std::sync::Condvar,
}

#[derive(Default)]
struct PrefetchState {
    jobs: Vec<PathBuf>,
    slots: HashMap<PathBuf, Slot>,
    closed: bool,
}

enum Slot {
    Queued,
    Running,
    Done(std::io::Result<Vec<bulk::Listed>>),
}

impl Prefetch {
    fn lock(&self) -> std::sync::MutexGuard<'_, PrefetchState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queues `dirs` (in walk order) as far as `WALK_AHEAD` allows; whether
    /// any was queued.
    fn submit<'p>(&self, dirs: impl Iterator<Item = &'p PathBuf>) -> bool {
        let mut state = self.lock();
        let room = WALK_AHEAD.saturating_sub(state.slots.len());
        let dirs: Vec<PathBuf> = dirs.take(room).cloned().collect();
        if dirs.is_empty() {
            return false;
        }
        for dir in dirs.into_iter().rev() {
            state.slots.insert(dir.clone(), Slot::Queued);
            state.jobs.push(dir);
        }
        drop(state);
        self.ready.notify_all();
        true
    }

    /// A lister thread: lists queued folders until the walk ends.
    fn serve(&self) {
        let mut buf = Vec::new();
        let mut state = self.lock();
        loop {
            if state.closed {
                return;
            }
            let Some(dir) = state.jobs.pop() else {
                state = self.ready.wait(state).unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            };
            match state.slots.get_mut(&dir) {
                Some(slot @ Slot::Queued) => *slot = Slot::Running,
                // The walk got there first and listed it itself.
                _ => continue,
            }
            drop(state);
            let listed = bulk::list(&dir, &mut buf);
            state = self.lock();
            state.slots.insert(dir, Slot::Done(listed));
            self.ready.notify_all();
        }
    }

    /// The listing of `dir` if a lister has it or is reading it; `None`
    /// when the walk should list it itself.
    fn take(&self, dir: &Path) -> Option<std::io::Result<Vec<bulk::Listed>>> {
        let mut state = self.lock();
        loop {
            match state.slots.get(dir) {
                None => return None,
                Some(Slot::Queued) => {
                    state.slots.remove(dir);
                    return None;
                }
                Some(Slot::Running) => state = self.ready.wait(state).unwrap_or_else(std::sync::PoisonError::into_inner),
                Some(Slot::Done(_)) => match state.slots.remove(dir) {
                    Some(Slot::Done(listed)) => return Some(listed),
                    _ => unreachable!("the slot was just seen done"),
                },
            }
        }
    }
}

/// Stops the listers however the walk ends.
struct PrefetchClose<'a>(&'a Prefetch);

impl Drop for PrefetchClose<'_> {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.ready.notify_all();
    }
}

fn mtime(path: &Path) -> SystemTime {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn build_glob(pattern: &str) -> Result<Glob, String> {
    GlobBuilder::new(pattern)
        .literal_separator(false)
        .backslash_escape(true)
        .build()
        .map_err(|e| format!("Invalid glob pattern: {e}"))
}

#[derive(Debug, PartialEq)]
struct Narrowed {
    session_folder: PathBuf,
    folders: Vec<String>,
    search_dir: PathBuf,
    max_depth: Option<usize>,
}

impl Narrowed {
    fn reachable(&self) -> bool {
        let mut path = self.session_folder.clone();
        for folder in &self.folders {
            path.push(folder);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
                _ => return false,
            }
        }
        !self.folders.is_empty()
    }
}

fn strip_repeated_folders(pattern: &str, folder: &Path) -> String {
    let parts: Vec<&str> = pattern.split('/').collect();
    let wild = |part: &str| part.contains(['*', '?', '[', ']', '{', '}', '!']);
    let mut literal = 0;
    while literal + 1 < parts.len() && !parts[literal].is_empty() && !wild(parts[literal]) {
        literal += 1;
    }
    let text = folder.to_string_lossy();
    let tail: Vec<&str> = text.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
    for count in (1..=literal).rev() {
        if tail.len() >= count && parts[..count] == tail[tail.len() - count..] {
            return format!("/{}", parts[count..].join("/"));
        }
    }
    pattern.to_string()
}

fn narrow_to_folder(pattern: &str, session_folder: &Path) -> Option<Narrowed> {
    if cfg!(windows) || pattern.starts_with('#') {
        return None;
    }
    let parts: Vec<&str> = pattern.split('/').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "." || *p == ".." || *p != p.trim()) || strip_repeated_folders(pattern, session_folder) != pattern {
        return None;
    }
    let first_wild = parts.iter().position(|p| p.contains(['*', '?', '[', ']', '{', '}', '!', '\\']));
    // `slice(0, -1)` when no part is a wildcard: all but the file name.
    let folders: Vec<String> = parts[..first_wild.unwrap_or(parts.len().saturating_sub(1))].iter().map(|p| p.to_string()).collect();
    let search_dir = PathBuf::from(crate::unicode_norm::nfc(&folders.iter().fold(session_folder.to_path_buf(), |path, folder| path.join(folder)).to_string_lossy()));
    let spelled = search_dir.to_string_lossy();
    if folders.is_empty() || odd_spelling(&spelled) || remote_folder(&spelled) {
        return None;
    }
    let rest = &parts[folders.len()..];
    let relative = format!("/{}", rest.join("/"));
    let max_depth = (!relative.contains("**") && !relative.contains(['[', ']', '{', '}', '\\'])).then_some(rest.len());
    Some(Narrowed { session_folder: session_folder.to_path_buf(), folders, search_dir, max_depth })
}

fn odd_spelling(path: &str) -> bool {
    static DEVICE_SUFFIX: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)\.(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$").expect("valid pattern"));
    let wsl_colon = crate::platform::platform() == crate::platform::Platform::Wsl && path.bytes().skip(2).any(|byte| byte == b':');
    let tilde_digit = path.as_bytes().windows(2).any(|pair| pair[0] == b'~' && pair[1].is_ascii_digit());
    let device_prefix = ["\\\\?\\", "\\\\.\\", "//?/", "//./"].iter().any(|prefix| path.starts_with(prefix));
    let segments = || path.split(['/', '\\']).filter(|segment| !matches!(*segment, "" | "." | ".."));
    let trailing = segments().any(|segment| segment.ends_with(|c: char| c == '.' || c == '\u{feff}' || c.is_whitespace()));
    let dot_run = segments().any(|segment| segment.len() >= 3 && segment.bytes().all(|byte| byte == b'.'));
    wsl_colon || tilde_digit || device_prefix || trailing || DEVICE_SUFFIX.is_match(path) || dot_run
}

fn remote_folder(path: &str) -> bool {
    use crate::bash_guards::worktree::paths::{automount, unc_shape, volfs};
    let mut folders = path.split('/').filter(|folder| !matches!(*folder, "" | "."));
    let first = folders.next().map(str::to_lowercase);
    let net_root = first.as_deref() == Some("net") && folders.next().is_none();
    unc_shape(path) || automount(path) || net_root || first.as_deref() == Some("network") || volfs(path) || crate::platform::path_cmp::network_path(path)
}

fn null_byte_error(tool: &str, input: &Value, fields: &[&str]) -> Option<ToolOutput> {
    let field = fields.iter().copied().find(|&key| input.get(key).and_then(Value::as_str).is_some_and(|s| s.contains('\0')))?;
    Some(ToolOutput::err(format!("{tool} {field} cannot contain null bytes (\\0). Remove the null byte and try again.")))
}

pub async fn glob(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    let started = std::time::Instant::now();
    if let Some(error) = null_byte_error("Glob", &input, &["pattern", "path"]) {
        return error;
    }
    let Some(pattern) = input.get("pattern").and_then(|v| v.as_str()) else {
        return ToolOutput::err("pattern is required");
    };
    let base = input
        .get("path")
        .and_then(|v| v.as_str())
        .map(|p| rt.resolve_path(p))
        .unwrap_or_else(|| rt.cwd());
    if let Some(reason) = crate::execution_policy::tool_refusal(&rt, &base) {
        return ToolOutput::err(reason);
    }
    if !base.is_dir() {
        return ToolOutput::err(format!("Directory does not exist: {}", base.display()));
    }
    let effective = if pattern.contains('/') || pattern.starts_with("**") {
        pattern.to_string()
    } else {
        format!("**/{pattern}")
    };
    let glob = match build_glob(&effective) {
        Ok(g) => g,
        Err(e) => return ToolOutput::err(e),
    };
    let hidden = glob_switch("CLAUDE_CODE_GLOB_HIDDEN");
    let no_ignore = glob_switch("CLAUDE_CODE_GLOB_NO_IGNORE");
    let narrowed = (no_ignore && hidden && input.get("path").and_then(Value::as_str).is_none_or(|_| base == rt.cwd())).then(|| narrow_to_folder(pattern, &rt.cwd())).flatten();
    let budget = glob_timeout();
    let deadline = std::time::Instant::now() + budget;
    let cwd = rt.cwd();
    let deny = {
        let policy = rt.policy.lock().unwrap_or_else(|error| error.into_inner());
        SearchDeny::build(&cwd, &policy, &base)
    };
    // A one-glob set matches as the glob does, with literal, extension and
    // basename fast paths in place of the regex.
    let matcher = Matchers::new(&[&glob]);
    // ripgrep gets the pattern as a `--glob`: a file it names is listed
    // whatever the ignore files say, a file it does not name never is, and a
    // folder is walked unless an ignore file (with `--no-ignore` off) or the
    // hidden rule leaves it out.
    let named = |path: &Path| {
        let rel = path.strip_prefix(&base).unwrap_or(path);
        matcher.is_match(rel.to_string_lossy().as_ref()) || matcher.is_match(path.to_string_lossy().as_ref())
    };
    let overrides = |path: &Path, _: &str, is_dir: bool| match (named(path), is_dir) {
        (true, _) => Verdict::Whitelist,
        (false, true) => Verdict::None,
        (false, false) => Verdict::Ignore,
    };
    let mut matches: Vec<(PathBuf, SystemTime)> = Vec::new();
    let walk = match &narrowed {
        _ if deny.everything => None,
        Some(found) if !found.reachable() => None,
        Some(found) => Some((found.search_dir.as_path(), found.max_depth)),
        None => Some((base.as_path(), None)),
    };
    if let Some((root, max_depth)) = walk {
        if let Some(reason) = crate::execution_policy::tool_refusal(&rt, root) {
            return ToolOutput::err(reason);
        }
        let pruned = other_apps_excludes(&base, &[pattern]);
        // The exclusion globs ride ripgrep's argv; what they cannot settle is
        // judged after the sort.
        let prune = Prune::new(&deny, &[], root);
        let rules = WalkRules {
            skip_hidden: !hidden,
            deadline: Some(deadline),
            pruned: &pruned,
            max_depth,
            ignore_files: !no_ignore,
            overrides: &overrides,
            types: None,
            deny: Some(&prune),
            mtimes: true,
            listers: WALK_LISTERS,
        };
        walk_filtered(root, &rules, &mut |path, meta| {
            let modified = meta.mtime.unwrap_or_else(|| mtime(&path));
            matches.push((path, modified));
        });
    }
    if std::time::Instant::now() >= deadline {
        let seconds = budget.as_secs();
        return ToolOutput::err_bare(format!(
            "Ripgrep search timed out after {seconds} {}. The search may have matched files but did not complete in time. Try searching a more specific path or pattern.",
            if seconds == 1 { "second" } else { "seconds" },
        ));
    }
    // Stable: equal mtimes keep the walk's order.
    matches.sort_by_key(|(_, modified)| *modified);
    let matches: Vec<PathBuf> = matches.into_iter().map(|(path, _)| path).collect();
    let page = glob_page(matches, GLOB_LIMIT, deny.any_rules, |path| {
        let policy = rt.policy.lock().unwrap_or_else(|error| error.into_inner());
        deny.judges(path) && read_denied(&policy, &cwd, path)
    });
    let session_cwd = rt.cwd();
    let filenames: Vec<String> = page
        .files
        .iter()
        .map(|path| {
            path.strip_prefix(&session_cwd).unwrap_or_else(|_| path.strip_prefix(&base).unwrap_or(path)).display().to_string()
        })
        .collect();
    let content = if filenames.is_empty() {
        "No files found".to_string()
    } else {
        let mut lines = filenames.clone();
        if page.truncated {
            lines.push(glob_truncation_note(filenames.len(), page.total, page.complete));
        }
        lines.join("\n")
    };
    let mut output = ToolOutput::ok(content);
    output.result = Some(json!({
        "filenames": filenames,
        "durationMs": started.elapsed().as_millis() as u64,
        "numFiles": filenames.len(),
        "truncated": page.truncated,
        "totalMatches": page.total,
        "countIsComplete": page.complete,
    }));
    output
}

const GLOB_LIMIT: usize = 100;

struct GlobPage {
    files: Vec<PathBuf>,
    truncated: bool,
    total: usize,
    complete: bool,
}

fn glob_page(matches: Vec<PathBuf>, limit: usize, judged: bool, refused: impl Fn(&Path) -> bool) -> GlobPage {
    if !judged {
        let total = matches.len();
        let mut files = matches;
        files.truncate(limit);
        return GlobPage { files, truncated: total > limit, total, complete: true };
    }
    let mut files = Vec::new();
    let mut looked = 0;
    for path in &matches {
        if files.len() >= limit {
            break;
        }
        looked += 1;
        if !refused(path) {
            files.push(path.clone());
        }
    }
    let complete = looked >= matches.len();
    GlobPage { total: files.len(), files, truncated: !complete, complete }
}

fn glob_truncation_note(shown: usize, total: usize, complete: bool) -> String {
    if complete {
        format!("(Showing {shown} of {total} matching files; {} more are not listed. Narrow the pattern or path to see the rest.)", total - shown)
    } else {
        format!("(Showing the first {shown} files; there are more than {total} matches. Narrow the pattern or path to see the rest.)")
    }
}

fn type_extensions(kind: &str) -> &'static [&'static str] {
    match kind {
        "js" => &["js", "jsx", "mjs", "cjs"],
        "ts" => &["ts", "tsx", "mts", "cts"],
        "py" => &["py", "pyi"],
        "rust" => &["rs"],
        "go" => &["go"],
        "java" => &["java"],
        "rb" => &["rb"],
        "php" => &["php"],
        "c" => &["c", "h"],
        "cpp" => &["cpp", "cc", "cxx", "hpp", "hh", "hxx"],
        "cs" => &["cs"],
        "swift" => &["swift"],
        "kt" => &["kt", "kts"],
        "md" => &["md", "mdx"],
        "json" => &["json"],
        "yaml" | "yml" => &["yaml", "yml"],
        "toml" => &["toml"],
        "html" => &["html", "htm"],
        "css" => &["css", "scss", "sass", "less"],
        "sh" => &["sh", "bash", "zsh"],
        _ => &[],
    }
}

pub(crate) fn read_deny_reaches(cwd: &Path, policy: &PermissionPolicy, search_root: &Path) -> bool {
    let deny = SearchDeny::build(cwd, policy, search_root);
    deny.everything || !deny.excludes.is_empty() || deny.judge_every
}

struct SearchDeny {
    everything: bool,
    search_root: PathBuf,
    excludes: Vec<DenyExclude>,
    any_rules: bool,
    judge_every: bool,
}

enum DenyExclude {
    Prefix(PathBuf),
    Under { glob: Glob, matcher: GlobMatcher, dir_only: bool },
}

fn raw_rule_pattern(rule: &Rule) -> Option<(Cow<'_, str>, &'_ str)> {
    let (_, spec) = rule.raw.split_once('(')?;
    let written = spec.strip_suffix(')')?.trim();
    let stripped = written
        .strip_prefix("./")
        .or_else(|| written.strip_prefix('~').filter(|rest| rest.starts_with('/')))
        .or_else(|| written.strip_prefix('/').filter(|rest| rest.starts_with('/')))
        .unwrap_or(written);
    Some((crate::editor_permissions::unescape_rule_content(stripped), written))
}

fn rule_pattern_skipped(pattern: &str) -> bool {
    let body = pattern.strip_suffix("/**").unwrap_or(pattern);
    pattern.is_empty() || body.starts_with('#') || body.strip_suffix('\\').is_some_and(|prefix| !prefix.ends_with('\\'))
}

enum RuleKind<'a> {
    Literal(&'a str),
    Pattern,
    Dropped,
}

fn rule_kind<'a>(raw: &str, spec: &'a str) -> RuleKind<'a> {
    let body = raw.strip_suffix("/**").unwrap_or(raw);
    if body == "!" {
        return RuleKind::Dropped;
    }
    if body.is_empty() || !rule_pattern_skipped(raw) || body.strip_suffix('\\').unwrap_or(body).contains(['*', '?', '\\']) {
        return RuleKind::Pattern;
    }
    RuleKind::Literal(spec.strip_suffix("/**").unwrap_or(spec))
}

fn judged_pattern(pattern: &str) -> bool {
    pattern.contains(['[', '\\']) || pattern.ends_with(char::is_whitespace)
}

fn literal_path(spec: &str) -> PathBuf {
    if let Some(relative) = spec.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(relative);
        }
    }
    PathBuf::from(spec.strip_prefix('/').filter(|rest| rest.starts_with('/')).unwrap_or(spec))
}

fn pattern_absolute(spec: &str, base: &Path) -> String {
    if let Some(rest) = spec.strip_prefix("//") {
        return format!("/{rest}");
    }
    if let Some(rest) = spec.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).display().to_string();
        }
    }
    if spec.starts_with('/') {
        return spec.to_string();
    }
    normalize(&base.join(spec)).display().to_string()
}

fn fold(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

fn literal_braces(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 4);
    let mut class = false;
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                out.push(c);
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            ']' if class => {
                class = false;
                out.push(c);
            }
            '[' if !class => {
                class = true;
                out.push(c);
            }
            '{' | '}' if !class => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            _ => out.push(c),
        }
    }
    out
}

fn exclusion_glob(pattern: &str) -> Option<DenyExclude> {
    if pattern.contains('[') {
        return None;
    }
    let body = pattern.trim_end_matches('/');
    let glob = GlobBuilder::new(&literal_braces(body))
        .literal_separator(true)
        .case_insensitive(true)
        .backslash_escape(true)
        .build()
        .ok()?;
    Some(DenyExclude::Under { matcher: glob.compile_matcher(), glob, dir_only: body.len() != pattern.len() })
}

fn matches_path_or_ancestor(matcher: &GlobMatcher, relative: &str, dir_only: bool) -> bool {
    let mut prefix = relative;
    let mut own = true;
    loop {
        if !(own && dir_only) && matcher.is_match(prefix) {
            return true;
        }
        own = false;
        match prefix.rsplit_once('/') {
            Some((head, _)) => prefix = head,
            None => return false,
        }
    }
}

fn rooted_pattern(abs: &str, search_root: &Path) -> Option<String> {
    let parts: Vec<&str> = abs.split(|c| c == '/' || (cfg!(windows) && c == '\\')).filter(|part| !part.is_empty()).collect();
    let wild = parts.iter().position(|part| part.contains(['*', '?', '[']));
    let (head, pattern): (usize, Vec<&str>) = match wild {
        Some(index) => (index, parts[index..].to_vec()),
        None if parts.len() > 1 => (parts.len() - 1, vec![parts[parts.len() - 1]]),
        None => (0, parts.clone()),
    };
    let drive = cfg!(windows) && head > 0 && parts[0].len() == 2 && parts[0].ends_with(':');
    let prefix = if drive {
        PathBuf::from(format!("{}\\{}", parts[0], parts[1..head].join("\\")))
    } else {
        PathBuf::from(format!("/{}", parts[..head].join("/")))
    };
    let root = fold(search_root);
    let prefix_fold = fold(&prefix);
    let relative = if prefix_fold == root {
        pattern.join("/")
    } else if prefix_fold == "/" || root.starts_with(&format!("{}/", prefix_fold.trim_end_matches('/'))) {
        // The search root sits inside the denied prefix: walk the difference
        // through the pattern's head.
        let rest = search_root.strip_prefix(&prefix).unwrap_or(Path::new(""));
        let mut pattern = pattern.as_slice();
        for component in rest.components() {
            let std::path::Component::Normal(component) = component else { return None };
            let name = component.to_string_lossy();
            let Some(next) = pattern.first() else { break };
            let covers = GlobBuilder::new(next)
                .literal_separator(true)
                .case_insensitive(true)
                .backslash_escape(true)
                .build()
                .is_ok_and(|glob| glob.compile_matcher().is_match(name.as_ref()));
            if !covers {
                return None;
            }
            pattern = &pattern[1..];
        }
        pattern.join("/")
    } else if prefix_fold.starts_with(&format!("{root}/")) {
        let under = prefix.strip_prefix(search_root).ok()?;
        format!("{}/{}", under.to_string_lossy().replace('\\', "/"), pattern.join("/"))
    } else {
        return None;
    };
    Some(relative)
}

fn ignores_search_root(pattern: &str, base: &Path, search_root: &Path) -> bool {
    let Ok(rest) = search_root.strip_prefix(base) else { return false };
    if rest.as_os_str().is_empty() {
        return false;
    }
    let body = pattern.strip_suffix("/**").filter(|body| body.contains(|c| c != '/')).unwrap_or(pattern);
    let body = body.trim_end_matches('/');
    let glob = if body.contains('/') { body.trim_start_matches('/').to_string() } else { format!("**/{body}") };
    let Ok(glob) = GlobBuilder::new(&literal_braces(&glob))
        .literal_separator(true)
        .case_insensitive(true)
        .backslash_escape(true)
        .build()
    else {
        return false;
    };
    matches_path_or_ancestor(&glob.compile_matcher(), &rest.to_string_lossy().replace('\\', "/"), false)
}

impl SearchDeny {
    fn build(cwd: &Path, policy: &PermissionPolicy, search_root: &Path) -> Self {
        let mut deny = Self {
            everything: false,
            search_root: search_root.to_path_buf(),
            excludes: Vec::new(),
            any_rules: false,
            judge_every: false,
        };
        for rule in policy.deny.iter().filter(|rule| rule.tool == "Read") {
            let Some(spec) = rule.spec.as_deref() else { continue };
            let Some((raw, written)) = raw_rule_pattern(rule) else { continue };
            if raw.starts_with('!') || written.starts_with('!') {
                continue;
            }
            match rule_kind(&raw, spec) {
                RuleKind::Dropped => continue,
                RuleKind::Literal(spec) => {
                    let literal = literal_path(spec);
                    if search_root.starts_with(&literal) {
                        deny.everything = true;
                    }
                    deny.excludes.push(DenyExclude::Prefix(literal));
                }
                RuleKind::Pattern if !written.starts_with('/') && !written.starts_with("~/") => {
                    deny.push_any_depth(&raw);
                    let bases = std::iter::once(cwd).chain(policy.additional_dirs.iter().map(PathBuf::as_path));
                    for base in bases {
                        if ignores_search_root(&raw, base, search_root) {
                            deny.everything = true;
                        }
                    }
                    if raw.trim_end_matches('/').contains('/') {
                        deny.push_rooted(&pattern_absolute(spec, cwd));
                    }
                    for dir in &policy.additional_dirs {
                        deny.push_rooted(&pattern_absolute(&raw, dir));
                    }
                }
                RuleKind::Pattern => deny.push_rooted(&pattern_absolute(spec, cwd)),
            }
            deny.any_rules = true;
            if judged_pattern(&raw) {
                deny.judge_every = true;
            }
        }
        // The walk skips symlink entries, but its starting directory can
        // itself be a link. Relative exclusions alone cannot see its target.
        if deny.any_rules && crate::platform::canonicalize(search_root).is_ok_and(|real| real != search_root) {
            deny.judge_every = true;
        }
        deny.add_helper_places(&desktop_helper_run_places());
        if !deny.everything && deny.covers(search_root) {
            deny.everything = true;
        }
        deny
    }

    fn add_helper_places(&mut self, places: &[PathBuf]) {
        let root = fold(&self.search_root);
        let real = crate::platform::canonicalize(&self.search_root).ok().map(|real| fold(&real));
        let spellings: Vec<&str> = std::iter::once(root.as_str()).chain(real.as_deref()).collect();
        for place in places {
            let place_fold = fold(place);
            if !spellings.iter().any(|spelling| folded_within(spelling, &place_fold) || folded_within(&place_fold, spelling)) {
                continue;
            }
            self.any_rules = true;
            if spellings.iter().any(|spelling| folded_within(spelling, &place_fold)) {
                self.everything = true;
                continue;
            }
            self.push_rooted(&format!("{}/**", place.display()));
        }
    }

    fn push_any_depth(&mut self, pattern: &str) {
        if pattern.is_empty() || pattern == "/" {
            self.everything = true;
            return;
        }
        let glob = format!("**/{pattern}");
        self.excludes.extend(exclusion_glob(&glob));
        if let Some(twin) = glob.strip_suffix("/**").filter(|twin| *twin != "**") {
            self.excludes.extend(exclusion_glob(twin));
        }
    }

    fn push_rooted(&mut self, abs: &str) {
        let Some(pattern) = rooted_pattern(abs, &self.search_root) else { return };
        if pattern.is_empty() {
            self.everything = true;
            return;
        }
        self.excludes.extend(exclusion_glob(&pattern));
    }

    fn covers(&self, path: &Path) -> bool {
        if self.everything {
            return true;
        }
        self.excludes.iter().any(|exclude| match exclude {
            DenyExclude::Prefix(prefix) => path.starts_with(prefix),
            DenyExclude::Under { matcher, dir_only, .. } => path
                .strip_prefix(&self.search_root)
                .is_ok_and(|rest| matches_path_or_ancestor(matcher, &rest.to_string_lossy().replace('\\', "/"), *dir_only)),
        })
    }

    fn judges(&self, path: &Path) -> bool {
        self.any_rules && (self.judge_every || !path.as_os_str().is_ascii())
    }

    #[cfg(test)]
    fn keeps(&self, policy: &PermissionPolicy, cwd: &Path, path: &Path) -> bool {
        !self.covers(path) && !(self.judges(path) && read_denied(policy, cwd, path))
    }
}

fn folded_within(inner: &str, outer: &str) -> bool {
    let outer = outer.trim_end_matches('/');
    inner == outer || outer.is_empty() || inner.strip_prefix(outer).is_some_and(|rest| rest.starts_with('/'))
}

const HELPER_RUN_LOOK: std::time::Duration = std::time::Duration::from_millis(2000);

fn desktop_helper_run_places() -> Vec<PathBuf> {
    static LOOK: std::sync::Mutex<Option<(PathBuf, std::time::Instant, Vec<PathBuf>)>> = std::sync::Mutex::new(None);
    if !crate::config::growthbook_safe_gate("bot_protected_tengu_calm_bittern", true) {
        return Vec::new();
    }
    let Some(home) = dirs::home_dir() else { return Vec::new() };
    let root = home.join(".claude").join("remote").join("run");
    let mut look = LOOK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((at, when, places)) = look.as_ref() {
        if *at == root && when.elapsed() < HELPER_RUN_LOOK {
            return places.clone();
        }
    }
    let places = helper_run_places(&root);
    *look = Some((root, std::time::Instant::now(), places.clone()));
    places
}

fn helper_run_places(root: &Path) -> Vec<PathBuf> {
    let places = match crate::platform::canonicalize(root) {
        Ok(real) => {
            let real_of = |path: &Path| crate::platform::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            let temp_root = crate::temp_root::root_path();
            let wide = root
                .ancestors()
                .nth(3)
                .map(real_of)
                .into_iter()
                .chain([real_of(&std::env::temp_dir()), real_of(&crate::temp_root::base()).join(temp_root.file_name().unwrap_or_default())])
                .any(|place| place.starts_with(&real));
            if real != root && !wide { vec![root.to_path_buf(), real] } else { vec![root.to_path_buf()] }
        }
        Err(_) => match std::fs::symlink_metadata(root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound || crate::platform::errno(&error) == Some(libc::ENOTDIR) => return Vec::new(),
            _ => vec![root.to_path_buf()],
        },
    };
    if !cfg!(target_os = "macos") {
        return places;
    }
    places.into_iter().flat_map(|place| [place.clone(), PathBuf::from(format!("/System/Volumes/Data{}", place.display()))]).collect()
}

fn read_denied(policy: &PermissionPolicy, cwd: &Path, path: &Path) -> bool {
    matches!(
        policy.rule_floor(cwd, "Read", &json!({"file_path": path.display().to_string()})),
        Some(Decision::Deny),
    )
}

const TASK_TREE_SEARCH: &str = "Task output files are read individually: Grep (or Read) a specific task's output path rather than the tasks directory.";

fn session_id_shaped(id: &str) -> bool {
    if id.len() == 36 && uuid::Uuid::parse_str(id).is_ok() {
        return true;
    }
    let tagged = id.strip_prefix("session_").or_else(|| id.strip_prefix("cse_"));
    tagged.is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

fn task_session_globs(current: &str) -> Vec<String> {
    let mut globs = vec!["????????-????-????-????-????????????".to_string(), "session_*".to_string(), "cse_*".to_string()];
    if !session_id_shaped(current) && !current.is_empty() && current.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        globs.push(current.to_string());
    }
    globs
}

fn is_session_folder(name: &str, current: &str) -> bool {
    session_id_shaped(name) || name == current
}

fn task_roots() -> Vec<PathBuf> {
    let root = crate::temp_root::root_path();
    let resolved = crate::platform::canonicalize(&root).unwrap_or_else(|_| root.clone());
    if resolved == root { vec![root] } else { vec![root, resolved] }
}

fn below(base: &Path, path: &Path) -> Option<String> {
    let base = base.to_string_lossy();
    let base = if base.ends_with(std::path::MAIN_SEPARATOR) { base.into_owned() } else { format!("{base}{}", std::path::MAIN_SEPARATOR) };
    let path = path.to_string_lossy();
    let head = path.get(..base.len())?;
    (head.to_lowercase() == base.to_lowercase()).then(|| path[base.len()..].to_string())
}

fn is_task_output_file(path: &Path, current: &str) -> bool {
    let Some(tasks) = path.parent() else { return false };
    let named = |path: Option<&Path>| path.and_then(Path::file_name).map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let roots: Vec<String> = task_roots().iter().map(|root| fold(root)).collect();
    named(Some(tasks)).to_lowercase() == "tasks"
        && is_session_folder(&named(tasks.parent()), current)
        && tasks.parent().and_then(Path::parent).and_then(Path::parent).is_some_and(|root| roots.contains(&fold(root)))
}

fn task_output_excludes(search: &Path, current: &str) -> Vec<String> {
    let sessions = task_session_globs(current);
    let mut out: Vec<String> = Vec::new();
    let mut add = |glob: String| {
        if !out.contains(&glob) {
            out.push(glob);
        }
    };
    for root in task_roots() {
        let leaf = root.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        if fold(search) == fold(&root) {
            for session in &sessions {
                add(format!("!/*/{session}/tasks/**"));
                add(format!("!**/{leaf}/*/{session}/tasks/**"));
            }
            continue;
        }
        if let Some(rest) = below(search, &root) {
            let rest = rest.replace('\\', "/");
            for session in &sessions {
                add(format!("!/{rest}/*/{session}/tasks/**"));
                add(format!("!**/{leaf}/*/{session}/tasks/**"));
            }
            continue;
        }
        let Some(rest) = below(&root, search) else { continue };
        let parts: Vec<&str> = rest.split(std::path::MAIN_SEPARATOR).collect();
        let rest = rest.replace('\\', "/");
        if parts.len() == 1 {
            for session in &sessions {
                add(format!("!/{session}/tasks/**"));
                add(format!("!**/{leaf}/{rest}/{session}/tasks/**"));
            }
        } else if is_session_folder(parts[1], current) {
            if parts.len() == 2 {
                add("!/tasks/**".to_string());
                add(format!("!**/{leaf}/{rest}/tasks/**"));
            } else if parts[2].to_lowercase() == "tasks" {
                add("!**".to_string());
            }
        }
    }
    out
}

fn task_exclude_globs(globs: &[String]) -> Vec<Glob> {
    globs
        .iter()
        .filter_map(|glob| {
            let body = glob.strip_prefix('!')?;
            let body = body.strip_prefix('/').unwrap_or(body);
            GlobBuilder::new(body).literal_separator(true).build().ok()
        })
        .collect()
}

struct GrepPattern {
    re: regex::bytes::Regex,
    whole_file: bool,
    per_line: bool,
}

fn grep_pattern(pattern: &str, case_insensitive: bool, multiline: bool) -> Result<GrepPattern, String> {
    use regex_syntax::{ast::parse::ParserBuilder, hir::translate::TranslatorBuilder};
    let wrapped = format!("(?:{pattern})");
    let ast = ParserBuilder::new().nest_limit(250).octal(false).ignore_whitespace(false).build().parse(&wrapped).map_err(|error| error.to_string())?;
    let hir = TranslatorBuilder::new()
        .utf8(false)
        .case_insensitive(case_insensitive)
        .multi_line(true)
        .dot_matches_new_line(multiline)
        .crlf(false)
        .swap_greed(false)
        .unicode(true)
        .build()
        .translate(&wrapped, &ast)
        .map_err(|error| error.to_string())?;
    if hir_spells_byte(&hir, 0) {
        return Err("pattern contains \"\\0\" but it is impossible to match".to_string());
    }
    let hir = if multiline {
        hir
    } else {
        strip_newline(hir).ok_or_else(|| "the literal \"\\n\" is not allowed in a regex".to_string())?
    };
    let per_line = !multiline && hir.properties().look_set().contains_anchor_haystack();
    let whole_file = multiline && can_match_newline(&hir);
    // grep-regex's own limits (`Config::default`), well above the crate's.
    let re = regex::bytes::RegexBuilder::new(&hir.to_string()).size_limit(100 << 20).dfa_size_limit(1000 << 20).build().map_err(|error| error.to_string())?;
    Ok(GrepPattern { re, whole_file, per_line })
}

/// Every `$` of the pattern becomes `(?:(?R:$)|$)`, so a line end also
/// matches before the `\r` of a CRLF line while `\r$` keeps matching as it
/// did (2.1.346). A `$` stays as written when escaped, inside a bracket
/// class (or after a `[` that opens none, to the end of its line), or ahead
/// of `{`.
fn crlf_line_ends(pattern: &str) -> Cow<'_, str> {
    if !pattern.contains('$') {
        return Cow::Borrowed(pattern);
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut index = 0;
    while index < chars.len() {
        let skip = match chars[index] {
            '\\' => usize::from(chars.get(index + 1).is_some_and(|next| !js_line_terminator(*next))) + 1,
            '[' => bracket_class_end(&chars, index).unwrap_or_else(|| chars[index..].iter().position(|ch| js_line_terminator(*ch)).unwrap_or(chars.len() - index)),
            '$' if chars.get(index + 1) != Some(&'{') => {
                out.push_str("(?:(?R:$)|$)");
                index += 1;
                continue;
            }
            _ => 1,
        };
        out.extend(&chars[index..index + skip]);
        index += skip;
    }
    Cow::Owned(out)
}

fn js_line_terminator(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// The length of the bracket class opening at `start`: an optional `^`, a
/// leading `]` taken literally when the class still closes after it, then
/// escapes, `[:name:]` classes and any other character but `[`, `]` and `\`.
fn bracket_class_end(chars: &[char], start: usize) -> Option<usize> {
    let mut first = start + 1;
    if chars.get(first) == Some(&'^') {
        first += 1;
    }
    let close = |mut at: usize| loop {
        match chars.get(at) {
            Some('\\') if chars.get(at + 1).is_some_and(|next| !js_line_terminator(*next)) => at += 2,
            Some('[') => match posix_class_end(chars, at) {
                Some(end) => at = end,
                None => return None,
            },
            Some(']') => return Some(at + 1),
            Some('\\') | None => return None,
            Some(_) => at += 1,
        }
    };
    (chars.get(first) == Some(&']')).then(|| close(first + 1)).flatten().or_else(|| close(first)).map(|end| end - start)
}

fn posix_class_end(chars: &[char], start: usize) -> Option<usize> {
    let mut at = start + 1;
    if chars.get(at) != Some(&':') {
        return None;
    }
    at += 1;
    if chars.get(at) == Some(&'^') {
        at += 1;
    }
    let name = chars[at.min(chars.len())..].iter().take_while(|ch| ch.is_ascii_alphanumeric() || **ch == '_').count();
    at += name;
    (name > 0 && chars.get(at) == Some(&':') && chars.get(at + 1) == Some(&']')).then_some(at + 2)
}

/// rg's message for a pattern it could not build, with its suggestions
/// (`suggest_multiline`, `suggest_text`, then `suggest_pcre2`) replaced by
/// what Grep's own inputs allow (2.1.346). The text-mode suggestion ends the
/// message: Grep drops what rg printed after it.
fn rejected_pattern_message(error: &str) -> String {
    let mut message = error.to_string();
    if error.contains("the literal") && error.contains("not allowed") {
        message.push_str("\n\nSet multiline: true to match across lines.");
    }
    if error.contains("pattern contains \"\\0\"") {
        message.push_str("\n\nGrep takes no pattern that asks for a NUL byte.");
    } else if error.contains("backreferences") || error.contains("look-around") {
        message.push_str("\n\nPCRE2 cannot be turned on here: write the pattern without backreferences and look-around.");
    }
    message
}

fn hir_spells_byte(hir: &regex_syntax::hir::Hir, byte: u8) -> bool {
    use regex_syntax::hir::{Class, HirKind};
    match hir.kind() {
        HirKind::Literal(literal) => literal.0.contains(&byte),
        HirKind::Class(Class::Unicode(class)) => {
            class.ranges().iter().map(|range| range.len()).sum::<usize>() == 1 && class.ranges().iter().any(|range| range.start() <= char::from(byte) && char::from(byte) <= range.end())
        }
        HirKind::Class(Class::Bytes(class)) => {
            class.ranges().iter().map(|range| range.len()).sum::<usize>() == 1 && class.ranges().iter().any(|range| range.start() <= byte && byte <= range.end())
        }
        HirKind::Repetition(repetition) => hir_spells_byte(&repetition.sub, byte),
        HirKind::Capture(capture) => hir_spells_byte(&capture.sub, byte),
        HirKind::Concat(parts) | HirKind::Alternation(parts) => parts.iter().any(|part| hir_spells_byte(part, byte)),
        HirKind::Empty | HirKind::Look(_) => false,
    }
}

fn strip_newline(hir: regex_syntax::hir::Hir) -> Option<regex_syntax::hir::Hir> {
    use regex_syntax::hir::{Class, ClassBytes, ClassBytesRange, ClassUnicode, ClassUnicodeRange, Hir, HirKind};
    Some(match hir.into_kind() {
        HirKind::Empty => Hir::empty(),
        HirKind::Literal(literal) => {
            if literal.0.contains(&b'\n') {
                return None;
            }
            Hir::literal(literal.0)
        }
        HirKind::Class(Class::Unicode(mut class)) => {
            if !class.ranges().is_empty() {
                class.difference(&ClassUnicode::new([ClassUnicodeRange::new('\n', '\n')]));
                if class.ranges().is_empty() {
                    return None;
                }
            }
            Hir::class(Class::Unicode(class))
        }
        HirKind::Class(Class::Bytes(mut class)) => {
            if !class.ranges().is_empty() {
                class.difference(&ClassBytes::new([ClassBytesRange::new(b'\n', b'\n')]));
                if class.ranges().is_empty() {
                    return None;
                }
            }
            Hir::class(Class::Bytes(class))
        }
        HirKind::Look(look) => Hir::look(look),
        HirKind::Repetition(mut repetition) => {
            repetition.sub = Box::new(strip_newline(*repetition.sub)?);
            Hir::repetition(repetition)
        }
        HirKind::Capture(mut capture) => {
            capture.sub = Box::new(strip_newline(*capture.sub)?);
            Hir::capture(capture)
        }
        HirKind::Concat(parts) => Hir::concat(parts.into_iter().map(strip_newline).collect::<Option<Vec<_>>>()?),
        HirKind::Alternation(parts) => Hir::alternation(parts.into_iter().map(strip_newline).collect::<Option<Vec<_>>>()?),
    })
}

fn can_match_newline(hir: &regex_syntax::hir::Hir) -> bool {
    use regex_syntax::hir::{Class, HirKind, Look};
    match hir.kind() {
        HirKind::Look(Look::Start | Look::End | Look::StartLF | Look::EndLF | Look::StartCRLF | Look::EndCRLF) => true,
        HirKind::Empty | HirKind::Look(_) => false,
        HirKind::Literal(literal) => literal.0.contains(&b'\n'),
        HirKind::Class(Class::Unicode(class)) => class.ranges().iter().any(|range| range.start() <= '\n' && '\n' <= range.end()),
        HirKind::Class(Class::Bytes(class)) => class.ranges().iter().any(|range| range.start() <= b'\n' && b'\n' <= range.end()),
        HirKind::Repetition(repetition) => can_match_newline(&repetition.sub),
        HirKind::Capture(capture) => can_match_newline(&capture.sub),
        HirKind::Concat(parts) | HirKind::Alternation(parts) => parts.iter().any(can_match_newline),
    }
}

fn find_byte(hay: &[u8], byte: u8) -> Option<usize> {
    const LO: u64 = u64::from_ne_bytes([0x01; 8]);
    const HI: u64 = u64::from_ne_bytes([0x80; 8]);
    let splat = LO * u64::from(byte);
    let mut chunks = hay.chunks_exact(8);
    let mut offset = 0;
    for chunk in chunks.by_ref() {
        let word = u64::from_ne_bytes(chunk.try_into().expect("eight bytes")) ^ splat;
        if word.wrapping_sub(LO) & !word & HI != 0 {
            return chunk.iter().position(|b| *b == byte).map(|index| offset + index);
        }
        offset += 8;
    }
    chunks.remainder().iter().position(|b| *b == byte).map(|index| offset + index)
}

fn rfind_byte(hay: &[u8], byte: u8) -> Option<usize> {
    hay.iter().rposition(|b| *b == byte)
}

fn without_newline(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

fn preceding(bytes: &[u8], mut count: usize) -> usize {
    let mut pos = bytes.len();
    if pos == 0 {
        return 0;
    }
    if bytes[pos - 1] == b'\n' {
        pos -= 1;
    }
    loop {
        match rfind_byte(&bytes[..pos], b'\n') {
            None => return 0,
            Some(index) if count == 0 => return index + 1,
            Some(0) => return 0,
            Some(index) => {
                count -= 1;
                pos = index;
            }
        }
    }
}

struct LineMatches<'a> {
    pattern: &'a GrepPattern,
    hay: &'a [u8],
    pos: usize,
}

impl<'a> LineMatches<'a> {
    fn new(pattern: &'a GrepPattern, hay: &'a [u8]) -> Self {
        Self { pattern, hay, pos: 0 }
    }
}

impl Iterator for LineMatches<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<(usize, usize)> {
        let hay = self.hay;
        while self.pos < hay.len() {
            let pos = self.pos;
            if self.pattern.per_line {
                let end = find_byte(&hay[pos..], b'\n').map_or(hay.len(), |index| pos + index + 1);
                self.pos = end;
                if self.pattern.re.is_match(without_newline(&hay[pos..end])) {
                    return Some((pos, end));
                }
                continue;
            }
            let Some(found) = self.pattern.re.shortest_match(&hay[pos..]) else {
                self.pos = hay.len();
                return None;
            };
            let at = pos + found;
            let start = rfind_byte(&hay[pos..at], b'\n').map_or(pos, |index| pos + index + 1);
            if start == hay.len() {
                self.pos = hay.len();
                return None;
            }
            let end = find_byte(&hay[at..], b'\n').map_or(hay.len(), |index| at + index + 1);
            self.pos = end;
            return Some((start, end));
        }
        None
    }
}

fn quit_searched(bytes: &[u8], nul: usize, mut keep: impl FnMut(usize, usize, usize) -> usize) -> usize {
    let mut capacity = RG_BUFFER;
    let (mut start, mut end, mut searchable, mut fresh) = (0usize, 0usize, 0usize, 0usize);
    loop {
        start = keep(start, fresh, searchable);
        fresh = searchable;
        loop {
            if end - start == capacity {
                capacity *= 3;
            }
            let read = (capacity - (end - start)).min(bytes.len() - end);
            if read == 0 {
                return bytes.len();
            }
            if nul < end + read {
                return searchable;
            }
            let old = end;
            end += read;
            if let Some(index) = rfind_byte(&bytes[old..end], b'\n') {
                searchable = old + index + 1;
                break;
            }
        }
    }
}

/// A file read with plain `read` calls until one returns 0 (no `fstat` or
/// `lseek` as `read_to_end` adds). The size the walk saw only sizes the
/// buffer, so a file that grew or shrank since is still read whole.
struct Source {
    file: std::fs::File,
    expected: Option<u64>,
}

/// The most a size hint reserves up front; a bigger file grows the buffer
/// as it is read.
const SIZE_HINT_CAP: usize = 64 << 20;

impl Source {
    fn new(file: std::fs::File, expected: Option<u64>) -> Self {
        Self { file, expected }
    }

    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Read;
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.file.read(buf) {
                Ok(read) => return Ok(read),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Fills `buf` or stops at the end.
    fn read_full(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.read(&mut buf[filled..])? {
                0 => break,
                read => filled += read,
            }
        }
        Ok(filled)
    }

    /// The whole file into the front of `buf`, whose length is its zeroed
    /// capacity and only grows; returns the bytes read.
    fn read_all(&mut self, buf: &mut Vec<u8>) -> std::io::Result<usize> {
        // `read_to_end` refuses a size it cannot reserve rather than aborting.
        let grow = |buf: &mut Vec<u8>, want: usize| -> std::io::Result<()> {
            buf.try_reserve(want.saturating_sub(buf.len())).map_err(|_| std::io::Error::from(std::io::ErrorKind::OutOfMemory))?;
            buf.resize(want, 0);
            Ok(())
        };
        let want = self.expected.map_or(RG_BUFFER, |len| usize::try_from(len).unwrap_or(usize::MAX).saturating_add(1).min(SIZE_HINT_CAP));
        if buf.len() < want {
            grow(buf, want)?;
        }
        let mut filled = 0;
        loop {
            if filled == buf.len() {
                grow(buf, buf.len().max(RG_BUFFER).saturating_mul(2))?;
            }
            match self.read(&mut buf[filled..])? {
                0 => return Ok(filled),
                read => filled += read,
            }
        }
    }
}

fn display_line(raw: &[u8]) -> Cow<'_, str> {
    let mut line = raw;
    if let Some(rest) = line.strip_suffix(b"\n") {
        line = rest.strip_suffix(b"\r").unwrap_or(rest);
    }
    String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line))
}

fn omit_long(text: Cow<'_, str>, matched: bool) -> Cow<'_, str> {
    if text.len() > 500 && text.encode_utf16().count() > 500 {
        Cow::Borrowed(if matched { "[Omitted long matching line]" } else { "[Omitted long context line]" })
    } else {
        text
    }
}

#[cfg(test)]
fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

type Weights = (u32, u32, u8);

const COLLATION_ORDER: &str = "\t\n\u{b}\u{c}\r\u{85} \u{a0}_-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789abcdefghijklmnopqrstuvwxyz";

const SYMBOL_PRIMARY: u32 = 0x1_0000;
const SCRIPT_PRIMARY: u32 = 0x10_0000;

/// `c`'s position in `COLLATION_ORDER`, from a table for ASCII.
fn collation_index(c: char) -> Option<u32> {
    static ASCII: std::sync::LazyLock<[u8; 128]> = std::sync::LazyLock::new(|| {
        let mut table = [u8::MAX; 128];
        for (index, known) in COLLATION_ORDER.chars().enumerate() {
            if known.is_ascii() {
                table[known as usize] = index as u8;
            }
        }
        table
    });
    if c.is_ascii() {
        return Some(ASCII[c as usize]).filter(|index| *index != u8::MAX).map(u32::from);
    }
    // The table's other characters are all Latin-1.
    (u32::from(c) <= 0xff).then(|| COLLATION_ORDER.chars().position(|known| known == c).map(|index| index as u32)).flatten()
}

fn base_weights(c: char) -> Option<Weights> {
    let lower = c.to_lowercase().next().unwrap_or(c);
    let tertiary = if lower != c { 2 } else { 1 };
    if let Some(index) = collation_index(lower) {
        let mut primary = 0x100 + index;
        if lower == '$' || lower.is_ascii_alphanumeric() {
            primary += SYMBOL_PRIMARY;
        }
        return Some((primary, 5, tertiary));
    }
    if c.is_control() || matches!(c, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{feff}') {
        return None;
    }
    if let Some(digit) = c.to_digit(10).or_else(|| (!c.is_ascii() && c.is_numeric()).then(|| unicode_decimal(c)).flatten()) {
        return base_weights(char::from_digit(digit, 10)?).map(|(primary, _, _)| (primary, 5, 3));
    }
    if c.is_alphabetic() {
        return Some((SCRIPT_PRIMARY + lower as u32, 5, tertiary));
    }
    let tilde = collation_index('~').unwrap_or(0);
    Some((0x100 + tilde + 1 + c as u32 % (SYMBOL_PRIMARY - 0x200), 5, 1))
}

fn unicode_decimal(c: char) -> Option<u32> {
    const ZEROS: [u32; 8] = [0x660, 0x6f0, 0x966, 0x9e6, 0xe50, 0xff10, 0x1d7ce, 0x1d7d8];
    ZEROS.iter().find(|zero| (**zero..**zero + 10).contains(&(c as u32))).map(|zero| c as u32 - zero)
}

fn collation_elements(text: &str, out: &mut Vec<Weights>) {
    for c in text.chars() {
        if c.is_ascii() {
            out.extend(base_weights(c));
            continue;
        }
        let special: Option<(&str, u32)> = match c.to_lowercase().next().unwrap_or(c) {
            'ß' => Some(("ss", 5)),
            'æ' => Some(("ae", 6)),
            'œ' => Some(("oe", 6)),
            'ø' => Some(("o", 0x20)),
            'đ' => Some(("d", 0x20)),
            'ł' => Some(("l", 0x20)),
            _ => None,
        };
        if let Some((base, secondary)) = special {
            let upper = c.to_lowercase().next() != Some(c);
            let mut elements: Vec<Weights> = base.chars().filter_map(base_weights).map(|(primary, _, _)| (primary, 5, if upper { 2 } else { 1 })).collect();
            if secondary == 5 {
                elements.iter_mut().for_each(|element| element.2 += 2);
            } else if let Some(last) = elements.last_mut() {
                last.1 = secondary;
            }
            out.extend(elements);
            continue;
        }
        let decomposed = crate::unicode_norm::nfkd(&c.to_string());
        let compat = crate::unicode_norm::nfd(&c.to_string()) != decomposed;
        for part in decomposed.chars() {
            if matches!(part, '\u{300}'..='\u{36f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}') {
                out.push((0, 0x100 + part as u32, 1));
            } else if let Some((primary, secondary, tertiary)) = base_weights(part) {
                let tertiary = if compat { tertiary + 2 } else { tertiary };
                out.push((primary, secondary, tertiary));
            }
        }
    }
}

/// What `locale_compare` then `utf16_cmp` compare, built once per string.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct CollationKey {
    primary: Vec<u32>,
    secondary: Vec<u32>,
    tertiary: Vec<u8>,
    utf16: Vec<u16>,
}

impl CollationKey {
    fn new(text: &str) -> Self {
        let mut elements = Vec::new();
        collation_elements(text, &mut elements);
        Self {
            primary: elements.iter().filter(|element| element.0 != 0).map(|element| element.0).collect(),
            secondary: elements.iter().map(|element| element.1).collect(),
            tertiary: elements.iter().map(|element| element.2).collect(),
            utf16: text.encode_utf16().collect(),
        }
    }
}

#[cfg(test)]
fn locale_compare(a: &str, b: &str) -> std::cmp::Ordering {
    let (mut left, mut right) = (Vec::new(), Vec::new());
    collation_elements(a, &mut left);
    collation_elements(b, &mut right);
    let primary = |elements: &[Weights]| elements.iter().filter(|element| element.0 != 0).map(|element| element.0).collect::<Vec<_>>();
    let secondary = |elements: &[Weights]| elements.iter().map(|element| element.1).collect::<Vec<_>>();
    let tertiary = |elements: &[Weights]| elements.iter().map(|element| element.2).collect::<Vec<_>>();
    primary(&left).cmp(&primary(&right)).then_with(|| secondary(&left).cmp(&secondary(&right))).then_with(|| tertiary(&left).cmp(&tertiary(&right)))
}

fn mtime_ms(path: &Path) -> f64 {
    std::fs::metadata(path).and_then(|meta| meta.modified()).map_or(0.0, since_epoch_ms)
}

fn since_epoch_ms(modified: SystemTime) -> f64 {
    match modified.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => since.as_secs() as f64 * 1000.0 + f64::from(since.subsec_nanos()) / 1_000_000.0,
        Err(error) => -(error.duration().as_secs() as f64 * 1000.0 + f64::from(error.duration().subsec_nanos()) / 1_000_000.0),
    }
}

/// Newest first; equal mtimes by locale order, then UTF-16 code units. Only
/// hits that share an mtime need collation keys, each built once.
fn sort_by_mtime(hits: &mut Vec<FileHits>) {
    let mut keyed: Vec<(f64, FileHits)> = hits.drain(..).map(|hit| (hit.mtime.map_or_else(|| mtime_ms(&hit.path), since_epoch_ms), hit)).collect();
    keyed.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    for run in keyed.chunk_by_mut(|a, b| a.0.partial_cmp(&b.0) == Some(std::cmp::Ordering::Equal)) {
        if run.len() > 1 {
            run.sort_by_cached_key(|(_, hit)| CollationKey::new(&hit.path.to_string_lossy()));
        }
    }
    hits.extend(keyed.into_iter().map(|(_, hit)| hit));
}

fn sort_by_path(hits: &mut [FileHits]) {
    hits.sort_by_cached_key(|hit| hit.path.to_string_lossy().encode_utf16().collect::<Vec<u16>>());
}

struct FileHits {
    path: PathBuf,
    /// From the walk, when its directory read carried it.
    mtime: Option<SystemTime>,
    count: usize,
    rows: Option<Rows>,
}

/// One file's printed rows, unformatted: the text of each row sits in one
/// buffer, and only rows on the shown page become `path:line:text` lines.
struct Rows {
    text: Vec<u8>,
    rows: Vec<RowRef>,
    binary: Option<usize>,
    /// Lines this file prints: rows, `--` breaks and the binary note.
    line_count: usize,
}

#[derive(Clone, Copy)]
struct RowRef {
    index: usize,
    matched: bool,
    /// The row's shown text in `Rows::text`.
    start: usize,
    end: usize,
}

enum RowLine {
    Break,
    Row(RowRef),
    Note,
}

impl Rows {
    fn new() -> Self {
        Self { text: Vec::new(), rows: Vec::new(), binary: None, line_count: 0 }
    }

    fn push(&mut self, index: usize, matched: bool, text: Cow<'_, str>) {
        let start = self.text.len();
        self.text.extend_from_slice(omit_long(text, matched).as_bytes());
        self.rows.push(RowRef { index, matched, start, end: self.text.len() });
    }

    fn text(&self, row: RowRef) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.text[row.start..row.end])
    }

    /// The lines in print order. A row with a NUL is left out of a binary
    /// file's lines, but still counts toward the `--` breaks.
    fn lines(&self, breaks: bool) -> impl Iterator<Item = RowLine> + '_ {
        let mut last: Option<usize> = None;
        let shown = self.rows.iter().flat_map(move |row| {
            let gap = breaks && last.is_some_and(|last| row.index > last + 1);
            last = Some(row.index);
            let dropped = self.binary.is_some() && find_byte(&self.text[row.start..row.end], 0).is_some();
            [gap.then_some(RowLine::Break), (!dropped).then_some(RowLine::Row(*row))].into_iter().flatten()
        });
        shown.chain(self.binary.map(|_| RowLine::Note))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GrepMode {
    Files,
    Count,
    Content,
}

struct GrepScan<'a> {
    pattern: &'a GrepPattern,
    mode: GrepMode,
    explicit: bool,
    show_numbers: bool,
    before: usize,
    after: usize,
    only_matching: bool,
    cwd: &'a Path,
}

const GREP_PARALLEL_MIN_FILES: usize = 64;

/// Scan threads, the walking thread included. Workers take whole folders, so
/// a cold tree (files not yet in the cache) reads in parallel without them
/// all opening files in one folder at once.
const GREP_WORKERS: usize = 8;

/// The most files of one folder a scan worker takes at a time.
const GREP_QUEUE_BATCH: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BinaryCheck {
    Quit,
    Convert,
}

/// Files of one folder, in walk order, scanned by one worker.
type Batch = Vec<(PathBuf, FileMeta)>;

/// Batches from the walk, taken by the scan workers as the walk finds them.
#[derive(Default)]
struct WorkQueue {
    state: std::sync::Mutex<WorkState>,
    ready: std::sync::Condvar,
}

#[derive(Default)]
struct WorkState {
    items: std::collections::VecDeque<Batch>,
    closed: bool,
    idle: usize,
}

impl WorkQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, WorkState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Moves `batches` onto the queue with one lock, waking as many idle
    /// workers as there are batches.
    fn push(&self, batches: impl IntoIterator<Item = Batch>) {
        let mut state = self.lock();
        let before = state.items.len();
        state.items.extend(batches);
        let wake = state.idle.min(state.items.len() - before);
        drop(state);
        if wake == 1 {
            self.ready.notify_one();
        } else if wake > 1 {
            self.ready.notify_all();
        }
    }

    fn close(&self) {
        self.lock().closed = true;
        self.ready.notify_all();
    }

    fn pop(&self) -> Option<Batch> {
        let mut state = self.lock();
        loop {
            if let Some(item) = state.items.pop_front() {
                return Some(item);
            }
            if state.closed {
                return None;
            }
            state.idle += 1;
            state = self.ready.wait(state).unwrap_or_else(std::sync::PoisonError::into_inner);
            state.idle -= 1;
        }
    }
}

/// Closes the queue however the walk ends, so no worker waits forever.
struct CloseOnDrop<'a>(&'a WorkQueue);

impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn line_starts(hay: &[u8]) -> Vec<usize> {
    let mut starts = vec![0];
    let mut pos = 0;
    while let Some(index) = find_byte(&hay[pos..], b'\n') {
        pos += index + 1;
        if pos < hay.len() {
            starts.push(pos);
        }
    }
    starts
}

impl GrepScan<'_> {
    /// Scans the files `walk` finds while it is still walking: past
    /// `GREP_PARALLEL_MIN_FILES` files, workers take them from a queue a
    /// folder at a time (so they do not all open files in one folder at
    /// once), and the walking thread joins in when the walk ends. Every
    /// output order is a total sort afterwards, so the scan order never shows.
    fn scan(&self, walk: impl FnOnce(&mut dyn FnMut(PathBuf, FileMeta))) -> Vec<FileHits> {
        let workers = std::thread::available_parallelism().map_or(1, usize::from).min(GREP_WORKERS);
        let mut buf = Vec::new();
        let mut hits = Vec::new();
        if workers < 2 {
            walk(&mut |path, meta| hits.extend(self.file(&path, meta, &mut buf)));
            return hits;
        }
        let queue = WorkQueue::default();
        std::thread::scope(|scope| {
            let queue = &queue;
            let _closing = CloseOnDrop(queue);
            let spawn = || {
                (1..workers)
                    .map(|_| {
                        scope.spawn(move || {
                            let mut buf = Vec::new();
                            let mut hits = Vec::new();
                            while let Some(batch) = queue.pop() {
                                hits.extend(batch.into_iter().filter_map(|(path, meta)| self.file(&path, meta, &mut buf)));
                            }
                            hits
                        })
                    })
                    .collect::<Vec<_>>()
            };
            // Batches wait here until the walk has found enough files to
            // start the workers.
            let (mut early, mut found, mut batch): (Vec<Batch>, usize, Batch) = (Vec::new(), 0, Vec::new());
            let mut handles = Vec::new();
            walk(&mut |path, meta| {
                if batch.len() >= GREP_QUEUE_BATCH || batch.last().is_some_and(|(last, _): &(PathBuf, FileMeta)| last.parent() != path.parent()) {
                    let full = std::mem::take(&mut batch);
                    if handles.is_empty() {
                        early.push(full);
                    } else {
                        queue.push([full]);
                    }
                }
                batch.push((path, meta));
                found += 1;
                if handles.is_empty() && found == GREP_PARALLEL_MIN_FILES {
                    queue.push(early.drain(..));
                    handles = spawn();
                }
            });
            early.push(batch);
            if !handles.is_empty() {
                queue.push(early.drain(..));
            }
            queue.close();
            for batch in early.into_iter().chain(std::iter::from_fn(|| queue.pop())) {
                hits.extend(batch.into_iter().filter_map(|(path, meta)| self.file(&path, meta, &mut buf)));
            }
            for handle in handles {
                hits.extend(handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)));
            }
            hits
        })
    }

    fn rel(&self, path: &Path) -> String {
        path.strip_prefix(self.cwd).unwrap_or(path).display().to_string()
    }

    fn file(&self, path: &Path, meta: FileMeta, buf: &mut Vec<u8>) -> Option<FileHits> {
        let mut source = Source::new(std::fs::File::open(path).ok()?, meta.len);
        let hits = |count: usize, rows: Option<Rows>| Some(FileHits { path: path.to_path_buf(), mtime: meta.mtime, count, rows });
        if self.mode == GrepMode::Files && !self.explicit && !self.pattern.whole_file {
            return if self.lists(&mut source, buf) { hits(1, None) } else { None };
        }
        let filled = source.read_all(buf).ok()?;
        drop(source);
        let buf = &mut buf[..filled];
        let nul = find_byte(buf, 0);
        if self.pattern.whole_file {
            let (count, rows) = self.whole_file(buf, nul)?;
            return hits(count, rows);
        }
        // Line by line. A file found by walking quits at its first NUL
        // (`BinaryDetection::quit`); the file given converts NUL bytes to
        // line ends as it is read (macOS never maps files), or elsewhere is
        // mapped and searched as it is, a NUL in its first 64 KiB or in a
        // printed line only noted (`SliceByLine`).
        let (searched, binary, check) = match nul {
            None => (buf.len(), None, None),
            Some(at) if self.explicit && cfg!(target_os = "macos") => {
                buf[at..].iter_mut().filter(|byte| **byte == 0).for_each(|byte| *byte = b'\n');
                (buf.len(), Some(at), None)
            }
            Some(at) if self.explicit => (buf.len(), (at < RG_BUFFER).then_some(at), Some(BinaryCheck::Convert)),
            // `SummarySink::finish`: binary data squashes a count.
            Some(_) if self.mode == GrepMode::Count => return None,
            Some(at) => (self.quit_searched_len(buf, at), Some(at), None),
        };
        let hay = &buf[..searched];
        match self.mode {
            GrepMode::Files => LineMatches::new(self.pattern, hay).next().and_then(|_| hits(1, None)),
            GrepMode::Count => match LineMatches::new(self.pattern, hay).count() {
                0 => None,
                count => hits(count, None),
            },
            GrepMode::Content => {
                let starts = line_starts(hay);
                let blocks: Vec<(usize, usize)> = LineMatches::new(self.pattern, hay)
                    .map(|found| {
                        let line = starts.partition_point(|start| *start <= found.0) - 1;
                        (line, line)
                    })
                    .collect();
                if blocks.is_empty() {
                    return None;
                }
                let rows = self.emit(hay, &starts, &blocks, None, check, binary);
                if rows.rows.is_empty() {
                    return None;
                }
                hits(blocks.len(), Some(rows))
            }
        }
    }

    fn lists(&self, source: &mut Source, buf: &mut Vec<u8>) -> bool {
        let mut capacity = RG_BUFFER;
        if buf.len() < capacity {
            buf.resize(capacity, 0);
        }
        let (mut end, mut searchable) = (0usize, 0usize);
        loop {
            // `Core::roll` keeps nothing without context: only the line the
            // last read cut.
            buf.copy_within(searchable..end, 0);
            end -= searchable;
            let mut done = false;
            loop {
                if end == capacity {
                    capacity *= 3;
                    if buf.len() < capacity {
                        buf.resize(capacity, 0);
                    }
                }
                let Ok(read) = source.read_full(&mut buf[end..capacity]) else { return false };
                if read == 0 {
                    searchable = end;
                    done = true;
                    break;
                }
                if find_byte(&buf[end..end + read], 0).is_some() {
                    return false;
                }
                let old = end;
                end += read;
                if let Some(index) = rfind_byte(&buf[old..end], b'\n') {
                    searchable = old + index + 1;
                    break;
                }
            }
            if searchable > 0 && LineMatches::new(self.pattern, &buf[..searchable]).next().is_some() {
                return true;
            }
            if done {
                return false;
            }
        }
    }

    fn quit_searched_len(&self, buf: &[u8], nul: usize) -> usize {
        let context = self.before.max(self.after);
        if context == 0 {
            return quit_searched(buf, nul, |_, _, end| end);
        }
        let whole = rfind_byte(&buf[..nul], b'\n').map_or(0, |index| index + 1);
        let matches: Vec<(usize, usize)> = LineMatches::new(self.pattern, &buf[..whole]).collect();
        quit_searched(buf, nul, |start, fresh, end| {
            if end == start {
                return end;
            }
            let context_start = start + preceding(&buf[start..end], context);
            // `last_line_visited`: the end of the last line printed while
            // searching this buffer, a match or the context after one.
            let last = matches.partition_point(|found| found.1 <= end);
            let visited = (last > 0)
                .then(|| {
                    let mut line_end = matches[last - 1].1;
                    for _ in 0..self.after {
                        match find_byte(&buf[line_end..end], b'\n') {
                            Some(index) => line_end += index + 1,
                            None => break,
                        }
                    }
                    line_end
                })
                .filter(|line_end| *line_end > fresh)
                .unwrap_or(start);
            context_start.max(visited)
        })
    }

    fn whole_file(&self, buf: &[u8], nul: Option<usize>) -> Option<(usize, Option<Rows>)> {
        let head = nul.filter(|at| *at < RG_BUFFER);
        if head.is_some() && !self.explicit {
            return None;
        }
        let matches: Vec<(usize, usize)> = self.pattern.re.find_iter(buf).map(|found| (found.start(), found.end())).collect();
        if matches.is_empty() {
            return None;
        }
        let starts = line_starts(buf);
        let line_of = |offset: usize| starts.partition_point(|start| *start <= offset) - 1;
        // `lines::locate`: a match ending just past a `\n` ends on that line.
        let mut blocks: Vec<(usize, usize)> = Vec::new();
        for &(start, end) in &matches {
            let first = line_of(start);
            let last = if end > starts[first] && buf[end - 1] == b'\n' { line_of(end - 1) } else { line_of(end.min(buf.len().saturating_sub(1)).max(start)) };
            match blocks.last_mut() {
                Some(block) if block.1 + 1 >= first => block.1 = block.1.max(last),
                _ => blocks.push((first, last)),
            }
        }
        let block_has_nul = |block: &(usize, usize)| find_byte(&buf[starts[block.0]..starts.get(block.1 + 1).copied().unwrap_or(buf.len())], 0).is_some();
        match self.mode {
            GrepMode::Files => (self.explicit || nul.is_none() || !block_has_nul(&blocks[0])).then_some((1, None)),
            GrepMode::Count => (self.explicit || nul.is_none() || !blocks.iter().any(block_has_nul)).then(|| (matches.len(), None)),
            GrepMode::Content => {
                // `-o` prints each match's text, a row per line it spans.
                let pieces = self.only_matching.then(|| {
                    let mut pieces: HashMap<usize, Vec<String>> = HashMap::new();
                    for &(start, end) in &matches {
                        let text = &buf[start..end];
                        let text = text.strip_suffix(b"\n").unwrap_or(text);
                        for (index, part) in text.split(|byte| *byte == b'\n').enumerate() {
                            pieces.entry(line_of(start) + index).or_default().push(String::from_utf8_lossy(part.strip_suffix(b"\r").unwrap_or(part)).into_owned());
                        }
                    }
                    pieces
                });
                let check = nul.map(|_| if self.explicit { BinaryCheck::Convert } else { BinaryCheck::Quit });
                let rows = self.emit(buf, &starts, &blocks, pieces.as_ref(), check, head);
                (!rows.rows.is_empty()).then(|| (matches.len(), Some(rows)))
            }
        }
    }

    fn emit(&self, hay: &[u8], starts: &[usize], blocks: &[(usize, usize)], pieces: Option<&HashMap<usize, Vec<String>>>, check: Option<BinaryCheck>, mut binary: Option<usize>) -> Rows {
        let span = |first: usize, last: usize| &hay[starts[first]..starts.get(last + 1).copied().unwrap_or(hay.len())];
        // Units in print order: (first line, last line, matched).
        let mut units: Vec<(usize, usize, bool)> = Vec::new();
        let mut last: Option<usize> = None;
        let mut after_until: Option<usize> = None;
        for &(first, final_line) in blocks {
            if let (Some(shown), Some(until)) = (last, after_until) {
                for index in shown + 1..=until.min(first.saturating_sub(1)) {
                    units.push((index, index, false));
                    last = Some(index);
                }
            }
            let from = first.saturating_sub(self.before).max(last.map_or(0, |shown| shown + 1));
            units.extend((from..first).map(|index| (index, index, false)));
            units.push((last.map_or(first, |shown| first.max(shown + 1)), final_line, true));
            last = Some(final_line);
            after_until = Some(final_line + self.after);
        }
        if let (Some(shown), Some(until)) = (last, after_until) {
            units.extend((shown + 1..=until.min(starts.len() - 1)).map(|index| (index, index, false)));
        }
        let mut rows = Rows::new();
        for (first, last, matched) in units {
            if let Some(check) = check {
                if let Some(found) = find_byte(span(first, last), 0) {
                    binary = binary.or(Some(starts[first] + found));
                    if check == BinaryCheck::Quit {
                        break;
                    }
                }
            }
            for index in first..=last {
                let raw = span(index, index);
                if !(matched && self.only_matching) {
                    rows.push(index, matched, display_line(raw));
                    continue;
                }
                match pieces {
                    Some(pieces) => {
                        for piece in pieces.get(&index).into_iter().flatten() {
                            rows.push(index, true, Cow::Borrowed(piece.as_str()));
                        }
                    }
                    None => {
                        for found in self.pattern.re.find_iter(without_newline(raw)) {
                            let text = found.as_bytes();
                            rows.push(index, true, String::from_utf8_lossy(text.strip_suffix(b"\r").unwrap_or(text)));
                        }
                    }
                }
            }
        }
        rows.binary = binary;
        rows.line_count = rows.lines(self.breaks()).count();
        rows
    }

    /// `--` parts rows that are not next to each other under context.
    fn breaks(&self) -> bool {
        self.before > 0 || self.after > 0
    }

    /// Appends one printed line of a file's rows.
    fn render(&self, rows: &Rows, line: RowLine, rel: &str, out: &mut String) {
        use std::fmt::Write;
        match line {
            RowLine::Break => out.push_str("--"),
            RowLine::Row(row) => {
                let text = rows.text(row);
                let marker = if row.matched { ':' } else { '-' };
                let number = row.index + 1;
                let _ = match (self.explicit, self.show_numbers) {
                    (true, true) => write!(out, "{number}{marker}{text}"),
                    (true, false) => out.write_str(&text),
                    (false, true) => write!(out, "{rel}{marker}{number}{marker}{text}"),
                    (false, false) => write!(out, "{rel}{marker}{text}"),
                };
            }
            RowLine::Note => {
                if !self.explicit {
                    out.push_str(rel);
                    out.push(':');
                }
                let _ = write!(out, "binary file matches (found \"\\0\" byte around offset {})", rows.binary.unwrap_or_default());
            }
        }
    }
}

fn js_number_text(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e21 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

/// `head_limit` and `offset` must be whole numbers of 0 or more.
fn paging_refusal(input: &Value) -> Option<String> {
    for key in ["head_limit", "offset"] {
        let value = match input.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::Number(number)) => number.as_f64(),
            Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
            Some(_) => None,
        };
        let shown = match (value, input.get(key)) {
            (Some(number), _) => js_number_text(number),
            (None, Some(other)) => other.to_string(),
            (None, None) => continue,
        };
        if !value.is_some_and(|number| number.fract() == 0.0 && number >= 0.0) {
            let hint = if key == "head_limit" { " Pass 0 for unlimited." } else { "" };
            return Some(format!("{key} must be a whole number of 0 or more, got {shown}.{hint}"));
        }
    }
    None
}

pub async fn grep(rt: Arc<Runtime>, input: Value) -> ToolOutput {
    if let Some(error) = null_byte_error("Grep", &input, &["pattern", "path", "glob", "type"]) {
        return error;
    }
    let Some(pattern) = input.get("pattern").and_then(|v| v.as_str()) else {
        return ToolOutput::err("pattern is required");
    };
    if let Some(refusal) = paging_refusal(&input) {
        return ToolOutput::err(refusal);
    }
    let case_insensitive = input.get("-i").and_then(|v| v.as_bool()).unwrap_or(false);
    let multiline = input.get("multiline").and_then(|v| v.as_bool()).unwrap_or(false);
    let pattern = match grep_pattern(&crlf_line_ends(pattern), case_insensitive, multiline) {
        Ok(pattern) => pattern,
        Err(error) => return ToolOutput::err_bare(format!("Search failed — ripgrep rejected the pattern, glob, or file type without searching:\nrg: {}", rejected_pattern_message(&error))),
    };

    let search_path = input
        .get("path")
        .and_then(|v| v.as_str())
        .map(|p| rt.resolve_path(p))
        .unwrap_or_else(|| rt.cwd());
    if let Some(reason) = crate::execution_policy::tool_refusal(&rt, &search_path) {
        return ToolOutput::err(reason);
    }
    if !search_path.exists() {
        return ToolOutput::err(format!("Path does not exist: {}", search_path.display()));
    }
    let task_excludes = if is_task_output_file(&search_path, &rt.owner_session_id) {
        Vec::new()
    } else {
        task_output_excludes(&search_path, &rt.owner_session_id)
    };
    if task_excludes.iter().any(|glob| glob == "!**") {
        return ToolOutput::err_thrown(format!("Error calling tool (Grep): {TASK_TREE_SEARCH}"));
    }
    let task_excludes = task_exclude_globs(&task_excludes);
    let globs = input.get("glob").and_then(Value::as_str).map(split_globs).unwrap_or_default();
    let type_ext = input.get("type").and_then(|v| v.as_str()).map(type_extensions).unwrap_or(&[]);
    let explicit = search_path.is_file();
    let cwd = rt.cwd();

    let output_mode = input.get("output_mode").and_then(|v| v.as_str()).unwrap_or("files_with_matches");
    let mode = match output_mode {
        "content" => GrepMode::Content,
        "count" => GrepMode::Count,
        _ => GrepMode::Files,
    };
    let show_numbers = input.get("-n").and_then(|v| v.as_bool()).unwrap_or(true);
    let number = |key: &str| input.get(key).and_then(Value::as_u64);
    let (before, after) = match number("context").filter(|n| *n > 0).or_else(|| number("-C").or(number("context"))) {
        Some(context) if context > 0 => (context as usize, context as usize),
        _ => (number("-B").unwrap_or(0) as usize, number("-A").unwrap_or(0) as usize),
    };
    let only_matching = input.get("-o").and_then(|v| v.as_bool()).unwrap_or(false);
    let head_limit = input.get("head_limit").and_then(|v| v.as_u64()).unwrap_or(250) as usize;
    let head_limit = if head_limit == 0 { usize::MAX } else { head_limit };
    let offset = input.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

    let scan = GrepScan { pattern: &pattern, mode, explicit, show_numbers, before, after, only_matching, cwd: &cwd };
    let policy = || rt.policy.lock().unwrap_or_else(|error| error.into_inner());
    let mut hits = if explicit {
        if read_denied(&policy(), &cwd, &search_path) {
            Vec::new()
        } else {
            scan.file(&search_path, FileMeta::default(), &mut Vec::new()).into_iter().collect()
        }
    } else {
        let deny = SearchDeny::build(&cwd, &policy(), &search_path);
        if deny.everything {
            Vec::new()
        } else {
            let pruned = other_apps_excludes(&search_path, &globs);
            let anchored: Vec<String> = globs.iter().map(|glob| anchor_dot_slash(glob)).collect();
            let overrides = Overrides::new(GREP_VCS_EXCLUDES.iter().copied().chain(anchored.iter().map(String::as_str)));
            let decide = |_: &Path, rel: &str, is_dir: bool| overrides.matched(rel, is_dir);
            let typed = |path: &Path| path.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| type_ext.contains(&ext));
            let prune = Prune::new(&deny, &task_excludes, &search_path);
            let rules = WalkRules {
                skip_hidden: false,
                deadline: None,
                pruned: &pruned,
                max_depth: None,
                ignore_files: true,
                overrides: &decide,
                types: (!type_ext.is_empty()).then_some(&typed as &dyn Fn(&Path) -> bool),
                deny: Some(&prune),
                mtimes: false,
                // The scan workers already overlap the walk.
                listers: 0,
            };
            scan.scan(|found| {
                walk_filtered(&search_path, &rules, &mut |path, meta| {
                    if !(deny.judges(&path) && read_denied(&policy(), &cwd, &path)) {
                        found(path, meta);
                    }
                });
            })
        }
    };

    if mode == GrepMode::Content {
        sort_by_path(&mut hits);
        // `--` also parts one file's rows from the next under context.
        let breaks = scan.breaks();
        let lines_of = |hit: &FileHits| hit.rows.as_ref().map_or(0, |rows| rows.line_count);
        let mut total = 0;
        for hit in &hits {
            let lines = lines_of(hit);
            if breaks && total > 0 && lines > 0 {
                total += 1;
            }
            total += lines;
        }
        let limited = head_limit != usize::MAX && total.saturating_sub(offset) > head_limit;
        // Only the lines on the page are formatted.
        let end = offset.saturating_add(head_limit);
        let (mut content, mut shown, mut at) = (String::new(), 0usize, 0usize);
        let mut put = |at: usize, write: &mut dyn FnMut(&mut String)| {
            if at >= offset && at < end {
                if shown > 0 {
                    content.push('\n');
                }
                write(&mut content);
                shown += 1;
            }
        };
        for hit in &hits {
            let Some(rows) = hit.rows.as_ref().filter(|rows| rows.line_count > 0) else { continue };
            if at >= end {
                break;
            }
            if breaks && at > 0 {
                put(at, &mut |out| out.push_str("--"));
                at += 1;
            }
            if at + rows.line_count <= offset {
                at += rows.line_count;
                continue;
            }
            let rel = scan.rel(&hit.path);
            for line in rows.lines(breaks) {
                if at >= end {
                    break;
                }
                let mut line = Some(line);
                put(at, &mut |out| scan.render(rows, line.take().expect("rendered once"), &rel, out));
                at += 1;
            }
        }
        let mut result = json!({
            "mode": "content", "numFiles": 0, "filenames": [], "content": content,
            "numLines": shown, "totalLines": total
        });
        let mut pagination = Vec::new();
        if limited {
            result["appliedLimit"] = json!(head_limit);
            pagination.push(format!("limit: {head_limit}"));
        }
        if offset > 0 {
            result["appliedOffset"] = json!(offset);
            pagination.push(format!("offset: {offset}"));
        }
        let mut output = if content.is_empty() {
            if total == 0 { "No matches found" } else { "No entries at this offset" }.to_string()
        } else {
            content
        };
        if !pagination.is_empty() {
            output.push_str(&format!("\n\n[Showing results with pagination = {}]", pagination.join(", ")));
        }
        let mut tool_output = ToolOutput::ok(truncate_text(&output, 60_000));
        tool_output.result = Some(result);
        return tool_output;
    }
    if mode == GrepMode::Count {
        sort_by_path(&mut hits);
        let total_files = hits.len();
        let total_matches: usize = hits.iter().map(|hit| hit.count).sum();
        let limited = head_limit != usize::MAX && total_files.saturating_sub(offset) > head_limit;
        let content = hits.into_iter().skip(offset).take(head_limit).map(|hit| format!("{}:{}", scan.rel(&hit.path), hit.count)).collect::<Vec<_>>().join("\n");
        let mut result = json!({
            "mode": "count", "numFiles": total_files, "filenames": [],
            "content": content, "numMatches": total_matches
        });
        let mut pagination = Vec::new();
        if limited {
            result["appliedLimit"] = json!(head_limit);
            pagination.push(format!("limit: {head_limit}"));
        }
        if offset > 0 {
            result["appliedOffset"] = json!(offset);
            pagination.push(format!("offset: {offset}"));
        }
        let visible = if content.is_empty() {
            if total_files == 0 { "No matches found" } else { "No entries at this offset" }
        } else {
            &content
        };
        let mut output = format!(
            "{visible}\n\nFound {total_matches} total occurrence{} across {total_files} file{}.",
            if total_matches == 1 { "" } else { "s" },
            if total_files == 1 { "" } else { "s" },
        );
        if !pagination.is_empty() {
            output.push_str(&format!(" with pagination = {}", pagination.join(", ")));
        }
        let mut tool_output = ToolOutput::ok(truncate_text(&output, 60_000));
        tool_output.result = Some(result);
        return tool_output;
    }
    sort_by_mtime(&mut hits);
    let total = hits.len();
    let limited = head_limit != usize::MAX && total.saturating_sub(offset) > head_limit;
    let filenames: Vec<String> = hits.into_iter().skip(offset).take(head_limit).map(|hit| scan.rel(&hit.path)).collect();
    let mut result = json!({
        "mode": "files_with_matches", "filenames": filenames,
        "numFiles": filenames.len(), "totalFiles": total
    });
    let mut pagination = Vec::new();
    if limited {
        result["appliedLimit"] = json!(head_limit);
        pagination.push(format!("limit: {head_limit}"));
    }
    if offset > 0 {
        result["appliedOffset"] = json!(offset);
        pagination.push(format!("offset: {offset}"));
    }
    let output = if total == 0 {
        "No files found".to_string()
    } else if filenames.is_empty() {
        format!("No entries at this offset. [Showing results with pagination = {}]", pagination.join(", "))
    } else {
        let mut header = format!("Found {} file{}", filenames.len(), if filenames.len() == 1 { "" } else { "s" });
        if !pagination.is_empty() {
            header.push_str(&format!(" {}", pagination.join(", ")));
        }
        format!("{header}\n{}", filenames.join("\n"))
    };
    let mut tool_output = ToolOutput::ok(truncate_text(&output, 60_000));
    tool_output.result = Some(result);
    tool_output
}

fn anchor_dot_slash(glob: &str) -> String {
    let (bang, body) = match glob.strip_prefix('!') {
        Some(rest) => ("!", rest),
        None => ("", glob),
    };
    let mut rest = body;
    while let Some(after) = rest.strip_prefix("./") {
        rest = after.trim_start_matches('/');
    }
    if rest.len() == body.len() || rest.is_empty() || rest.starts_with('/') {
        return glob.to_string();
    }
    format!("{bang}/{rest}")
}

#[cfg(test)]
mod paging_tests {
    use super::paging_refusal;
    use serde_json::json;

    #[test]
    fn head_limit_and_offset_must_be_whole_numbers_of_zero_or_more() {
        assert_eq!(paging_refusal(&json!({"pattern": "x", "head_limit": 0, "offset": 5})), None);
        assert_eq!(
            paging_refusal(&json!({"pattern": "x", "head_limit": -1})).as_deref(),
            Some("head_limit must be a whole number of 0 or more, got -1. Pass 0 for unlimited.")
        );
        assert_eq!(
            paging_refusal(&json!({"pattern": "x", "head_limit": 2.5})).as_deref(),
            Some("head_limit must be a whole number of 0 or more, got 2.5. Pass 0 for unlimited.")
        );
        assert_eq!(
            paging_refusal(&json!({"pattern": "x", "offset": -3})).as_deref(),
            Some("offset must be a whole number of 0 or more, got -3.")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::SearchDeny;
    use crate::permissions::{Mode, PermissionPolicy};
    use std::path::{Path, PathBuf};

    fn policy(cwd: &Path, deny: &[&str]) -> PermissionPolicy {
        let deny: Vec<String> = deny.iter().map(|rule| rule.to_string()).collect();
        PermissionPolicy::new(Mode::Default, &[], &deny, &[], cwd.to_path_buf(), vec![], false)
    }

    fn tree(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("search-deny-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("secrets/nested")).unwrap();
        std::fs::create_dir_all(root.join("src/secrets")).unwrap();
        std::fs::write(root.join("open.txt"), "open").unwrap();
        std::fs::write(root.join("secrets/key.txt"), "key").unwrap();
        std::fs::write(root.join("secrets/nested/deep.txt"), "deep").unwrap();
        std::fs::write(root.join("src/secrets/inner.txt"), "inner").unwrap();
        root
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_deny_filters_glob_and_grep_even_under_a_linked_root() {
        let root = crate::platform::canonicalize(tree("linked-search")).unwrap();
        std::os::unix::fs::symlink("secrets", root.join("alias")).unwrap();
        let rt = std::sync::Arc::new(super::Runtime::for_test(&root));
        *rt.policy.lock().unwrap() = policy(&root, &["Read(./secrets/key.txt)"]);
        for dir in ["secrets", "alias"] {
            for (tool, pattern) in [("Glob", "**/*.txt"), ("Grep", "key|deep")] {
                let input = serde_json::json!({"path":root.join(dir), "pattern":pattern});
                let out = if tool == "Glob" { super::glob(rt.clone(), input).await } else { super::grep(rt.clone(), input).await };
                assert!(!out.is_error && out.content.contains("deep.txt") && !out.content.contains("key.txt"), "{tool} {dir}: {}", out.content);
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_file_deny_rule_leaves_its_files_out() {
        // A linked root (macOS temp dirs sit under /var -> /private/var) makes
        // every file judged; this case is about a plain root.
        let root = crate::platform::canonicalize(tree("file-rule")).unwrap();
        let deny = SearchDeny::build(&root, &policy(&root, &["Read(secrets/**)"]), &root);
        assert!(!deny.everything);
        assert!(!deny.judge_every);
        assert!(deny.covers(&root.join("secrets/key.txt")));
        assert!(deny.covers(&root.join("secrets/nested/deep.txt")));
        assert!(!deny.covers(&root.join("open.txt")));
        assert!(deny.covers(&root.join("src/secrets/inner.txt")));
        let deny = SearchDeny::build(&root, &policy(&root, &["Read(SECRETS/**)"]), &root);
        assert!(deny.covers(&root.join("secrets/key.txt")));
        assert!(deny.covers(&root.join("Secrets/Key.txt")));
        let inside = SearchDeny::build(&root, &policy(&root, &["Read(secrets/**)"]), &root.join("src/secrets"));
        assert!(inside.everything);
        let judged = SearchDeny::build(&root, &policy(&root, &["Read(secrets/[ab].txt)"]), &root);
        assert!(judged.judge_every);
        assert!(!judged.covers(&root.join("secrets/a.txt")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_directory_deny_rule_leaves_its_contents_out() {
        let root = tree("dir-rule");
        let deny = SearchDeny::build(&root, &policy(&root, &["Read(secrets)"]), &root);
        assert!(deny.covers(&root.join("secrets")));
        assert!(deny.covers(&root.join("secrets/nested/deep.txt")));
        assert!(deny.covers(&root.join("src/secrets/inner.txt")));
        assert!(!deny.covers(&root.join("open.txt")));
        let folders = SearchDeny::build(&root, &policy(&root, &["Read(open.txt/)"]), &root);
        assert!(!folders.covers(&root.join("open.txt")));
        assert!(folders.covers(&root.join("open.txt/inner")));
        let inside = SearchDeny::build(&root, &policy(&root, &["Read(secrets)"]), &root.join("secrets"));
        assert!(inside.everything);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn without_deny_rules_nothing_is_left_out() {
        let root = tree("no-rules");
        let deny = SearchDeny::build(&root, &policy(&root, &[]), &root);
        assert!(!deny.everything);
        assert!(!deny.any_rules);
        assert!(deny.excludes.is_empty());
        assert!(!deny.covers(&root.join("secrets/key.txt")));
        assert!(!deny.judges(&root.join("sécrets.txt")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_non_ascii_or_unsettled_result_is_judged_by_the_read_deny_check() {
        let root = crate::platform::canonicalize(tree("judged")).unwrap();
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::write(root.join("real/key.txt"), "key").unwrap();
        crate::platform::symlink(root.join("real"), root.join("lïnk")).unwrap();
        crate::platform::symlink(root.join("real"), root.join("link")).unwrap();
        let rule = format!("Read(/{}/real/**)", root.display());
        let rules = policy(&root, &[rule.as_str()]);
        let deny = SearchDeny::build(&root, &rules, &root);
        assert!(!deny.keeps(&rules, &root, &root.join("lïnk/key.txt")));
        assert!(deny.keeps(&rules, &root, &root.join("link/key.txt")));
        assert!(!deny.keeps(&rules, &root, &root.join("real/key.txt")));
        let classes = policy(&root, &["Read(secrets/[ab].txt)"]);
        let judged = SearchDeny::build(&root, &classes, &root);
        assert!(!judged.keeps(&classes, &root, &root.join("secrets/a.txt")));
        assert!(judged.keeps(&classes, &root, &root.join("secrets/key.txt")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_rooted_rule_follows_the_searched_tree() {
        let root = tree("rooted-rule");
        let rule = format!("Read(/{}/src/secrets/**)", root.display());
        let deny = SearchDeny::build(&root, &policy(&root, &[rule.as_str()]), &root);
        assert!(deny.covers(&root.join("src/secrets/inner.txt")));
        assert!(!deny.covers(&root.join("secrets/key.txt")));
        let below = SearchDeny::build(&root, &policy(&root, &[rule.as_str()]), &root.join("src"));
        assert!(below.covers(&root.join("src/secrets/inner.txt")));
        assert!(!below.everything);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_desktop_helper_folder_is_left_out_of_every_search() {
        let root = tree("helper-run");
        let place = root.join("secrets/nested");
        let mut above = SearchDeny::build(&root, &policy(&root, &[]), &root);
        above.add_helper_places(std::slice::from_ref(&place));
        assert!(above.any_rules);
        assert!(!above.everything);
        assert!(above.covers(&place.join("deep.txt")));
        assert!(above.covers(&root.join("Secrets/Nested/deep.txt")));
        assert!(!above.covers(&root.join("secrets/key.txt")));
        let mut inside = SearchDeny::build(&root, &policy(&root, &[]), &place);
        inside.add_helper_places(std::slice::from_ref(&place));
        assert!(inside.everything);
        let mut beside = SearchDeny::build(&root, &policy(&root, &[]), &root.join("src"));
        beside.add_helper_places(std::slice::from_ref(&place));
        assert!(!beside.any_rules && !beside.everything && beside.excludes.is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_desktop_helper_folder_is_named_by_every_spelling_that_reaches_it() {
        let base = std::env::temp_dir().join(format!("helper-run-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(base.join("a/b")).unwrap();
        std::fs::create_dir_all(base.join("target")).unwrap();
        let base = crate::platform::canonicalize(&base).unwrap();
        let with_volume = |places: Vec<PathBuf>| -> Vec<PathBuf> {
            if cfg!(target_os = "macos") {
                places.into_iter().flat_map(|place| [place.clone(), PathBuf::from(format!("/System/Volumes/Data{}", place.display()))]).collect()
            } else {
                places
            }
        };
        assert!(super::helper_run_places(&base.join("a/b/run")).is_empty());
        let run = base.join("a/b/run");
        crate::platform::symlink(base.join("target"), &run).unwrap();
        assert_eq!(super::helper_run_places(&run), with_volume(vec![run.clone(), base.join("target")]));
        #[cfg(windows)]
        std::fs::remove_dir(&run).unwrap();
        #[cfg(unix)]
        std::fs::remove_file(&run).unwrap();
        crate::platform::symlink(std::env::temp_dir(), &run).unwrap();
        assert_eq!(super::helper_run_places(&run), with_volume(vec![run.clone()]));
        #[cfg(windows)]
        std::fs::remove_dir(&run).unwrap();
        #[cfg(unix)]
        std::fs::remove_file(&run).unwrap();
        std::fs::create_dir(&run).unwrap();
        assert_eq!(super::helper_run_places(&run), with_volume(vec![run.clone()]));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn every_sessions_tasks_folder_stays_out_of_a_search() {
        let root = crate::temp_root::root_path();
        let session = "2f0c1b6e-6a0e-4d4c-9d43-0c6f2a8e1b11";
        let current = "7d1f2c3a-1111-4222-8333-944455556666";
        let matchers: Vec<_> = super::task_exclude_globs(&super::task_output_excludes(&root, current)).iter().map(globset::Glob::compile_matcher).collect();
        let excluded = |relative: &str| matchers.iter().any(|matcher| super::matches_path_or_ancestor(matcher, relative, false));
        assert!(excluded(&format!("proj/{session}/tasks/b1.output")));
        assert!(excluded("proj/session_01abc/tasks/x.output"));
        assert!(!excluded(&format!("proj/{session}/scratchpad/notes.txt")));
        assert!(!excluded("proj/notes/tasks/x.output"));
        let parent = root.parent().unwrap();
        let leaf = root.file_name().unwrap().to_string_lossy().into_owned();
        let matchers: Vec<_> = super::task_exclude_globs(&super::task_output_excludes(parent, current)).iter().map(globset::Glob::compile_matcher).collect();
        assert!(matchers.iter().any(|matcher| super::matches_path_or_ancestor(matcher, &format!("{leaf}/proj/{session}/tasks/a.output"), false)));
        let session_dir = root.join("proj").join(session);
        assert!(super::task_output_excludes(&session_dir, current).contains(&"!/tasks/**".to_string()));
        assert!(super::task_output_excludes(&session_dir.join("tasks").join("sub"), current).contains(&"!**".to_string()));
        assert!(super::is_task_output_file(&session_dir.join("tasks").join("b1.output"), current));
        assert!(!super::is_task_output_file(&root.join("proj").join("notes").join("tasks").join("b1.output"), current));
        assert!(super::task_session_globs("custom.id-1").contains(&"custom.id-1".to_string()));
        assert!(!super::task_session_globs(current).contains(&current.to_string()));
    }

    #[test]
    fn grep_globs_split_outside_braces_only() {
        assert_eq!(super::split_globs("*.rs,*.md  !{a,Containers}"), vec!["*.rs", "*.md", "!{a,Containers}"]);
        assert_eq!(super::split_globs("src/{a,b}/*.ts,x"), vec!["src/{a,b}/*.ts", "x"]);
    }

    #[tokio::test]
    async fn a_pattern_that_names_a_folder_searches_only_that_folder() {
        let root = std::env::temp_dir().join(format!("glob-narrow-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("src/deep")).unwrap();
        std::fs::create_dir_all(root.join("other/src")).unwrap();
        std::fs::write(root.join("src/a.ts"), "").unwrap();
        std::fs::write(root.join("src/deep/b.ts"), "").unwrap();
        std::fs::write(root.join("other/src/c.ts"), "").unwrap();
        let rt = std::sync::Arc::new(super::Runtime::for_test(&root));
        let found = |pattern: &'static str| {
            let rt = rt.clone();
            async move {
                let output = super::glob(rt, serde_json::json!({"pattern": pattern})).await;
                let mut lines: Vec<String> = output.content.lines().map(str::to_string).collect();
                lines.sort();
                lines
            }
        };
        let native = |path: &str| path.replace('/', std::path::MAIN_SEPARATOR_STR);
        if cfg!(windows) {
            assert!(super::narrow_to_folder("src/*.ts", &root).is_none());
        } else {
            assert_eq!(found("src/*.ts").await, vec!["src/a.ts"], "the remainder reaches only as deep as it is written");
        }
        assert_eq!(found("src/**/*.ts").await, vec![native("src/a.ts"), native("src/deep/b.ts")]);
        assert_eq!(found("src/deep/b.ts").await, vec![native("src/deep/b.ts")]);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("src"), root.join("linked")).unwrap();
            assert_eq!(found("linked/*.ts").await, vec!["No files found"], "a linked folder is not searched");
            let narrowed = super::narrow_to_folder("src/deep/*.ts", &root).unwrap();
            assert_eq!((narrowed.search_dir, narrowed.max_depth), (root.join("src/deep"), Some(1)));
            assert_eq!(super::narrow_to_folder("src/{a,b}/x.ts", &root).unwrap().max_depth, None);
            assert!(super::narrow_to_folder("**/*.ts", &root).is_none());
            assert!(super::narrow_to_folder("./src/*.ts", &root).is_none());
            let named = root.file_name().unwrap().to_string_lossy().into_owned();
            assert!(super::narrow_to_folder(&format!("{named}/src/*.ts"), &root).is_none(), "a pattern that repeats the session folder is left whole");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_with_an_odd_spelling_or_on_a_network_mount_is_not_narrowed_to() {
        let session = Path::new("/work/repo");
        for odd in ["a~1/*.ts", "dir./*.ts", "..../*.ts", "notes.aux/*.ts", "x.COM1/*.ts"] {
            assert!(super::narrow_to_folder(odd, session).is_none(), "{odd}");
        }
        let root = Path::new("/");
        for remote in ["net/*.ts", "net/host/*.ts", "NET/host/src/*.ts", "Network/Servers/*.ts", "network/x/*.ts", ".vol/1/*.ts", ".Resolve/2/*.ts", "Device/x/*.ts", "GLOBALROOT/x/*.ts"] {
            assert!(super::narrow_to_folder(remote, root).is_none(), "{remote}");
        }
        assert_eq!(super::narrow_to_folder("netx/*.ts", root).map(|found| found.search_dir), Some(PathBuf::from("/netx")));
        assert_eq!(super::narrow_to_folder("a1~/src/*.ts", session).map(|found| found.search_dir), Some(PathBuf::from("/work/repo/a1~/src")));
    }

    fn scratch(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("search-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn write(root: &Path, rel: &str, body: &[u8]) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    async fn grep(root: &Path, input: serde_json::Value) -> super::ToolOutput {
        super::grep(std::sync::Arc::new(super::Runtime::for_test(root)), input).await
    }

    fn native(path: &str) -> String {
        path.replace('/', std::path::MAIN_SEPARATOR_STR)
    }

    #[tokio::test]
    async fn glob_mtime_ties_keep_depth_first_directory_order_across_the_page_cut() {
        let root = scratch("glob-ties");
        let stamp = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        for dir in ["z", "a", "m"] {
            for i in 0..35 {
                let rel = format!("{dir}/f{i}.rs");
                write(&root, &rel, b"");
                std::fs::File::options().write(true).open(root.join(rel)).unwrap().set_modified(stamp).unwrap();
            }
        }
        write(&root, "root.rs", b"");
        std::fs::File::options().write(true).open(root.join("root.rs")).unwrap().set_modified(stamp).unwrap();

        // Directory enumeration is filesystem-specific, not lexical or creation order.
        let mut expected = Vec::new();
        for entry in std::fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                for file in std::fs::read_dir(path).unwrap() {
                    expected.push(file.unwrap().path().strip_prefix(&root).unwrap().display().to_string());
                }
            } else {
                expected.push("root.rs".to_string());
            }
        }
        let rt = std::sync::Arc::new(super::Runtime::for_test(&root));
        let output = super::glob(rt, serde_json::json!({"pattern": "**/*.rs"})).await;
        assert_eq!(output.result.unwrap()["filenames"], serde_json::json!(&expected[..100]));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_glob_past_one_hundred_matches_is_cut_with_the_reference_note() {
        let root = scratch("glob-cut");
        for index in 0..105 {
            write(&root, &format!("f{index:03}.txt"), b"");
        }
        let rt = std::sync::Arc::new(super::Runtime::for_test(&root));
        let output = super::glob(rt, serde_json::json!({"pattern": "*.txt"})).await;
        let lines: Vec<&str> = output.content.lines().collect();
        assert_eq!(lines.len(), 101);
        assert_eq!(lines[100], "(Showing 100 of 105 matching files; 5 more are not listed. Narrow the pattern or path to see the rest.)");
        let result = output.result.unwrap();
        assert_eq!(result["numFiles"], 100);
        assert_eq!(result["truncated"], true);
        assert_eq!(result["totalMatches"], 105);
        assert_eq!(result["countIsComplete"], true);
        std::fs::remove_file(root.join("f000.txt")).unwrap();
        for index in 1..5 {
            std::fs::remove_file(root.join(format!("f{index:03}.txt"))).unwrap();
        }
        let rt = std::sync::Arc::new(super::Runtime::for_test(&root));
        let output = super::glob(rt, serde_json::json!({"pattern": "*.txt"})).await;
        assert_eq!(output.content.lines().count(), 100);
        assert_eq!(output.result.unwrap()["truncated"], false);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_judged_glob_counts_only_as_far_as_it_looked() {
        let matches: Vec<PathBuf> = (0..101).map(|index| PathBuf::from(format!("/r/{index}"))).collect();
        let page = super::glob_page(matches.clone(), 100, true, |path| path == Path::new("/r/100"));
        assert_eq!((page.files.len(), page.total, page.complete, page.truncated), (100, 100, false, true));
        assert_eq!(super::glob_truncation_note(100, 100, false), "(Showing the first 100 files; there are more than 100 matches. Narrow the pattern or path to see the rest.)");
        let page = super::glob_page(matches.clone(), 100, true, |path| path == Path::new("/r/3"));
        assert_eq!((page.files.len(), page.total, page.complete, page.truncated), (100, 100, true, false));
        let page = super::glob_page(matches, 100, false, |_| unreachable!());
        assert_eq!((page.files.len(), page.total, page.complete, page.truncated), (100, 101, true, true));
    }

    #[tokio::test]
    async fn nested_gitignores_stack_on_their_parents() {
        let root = scratch("gitignore");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        write(&root, ".gitignore", b"*.log\nbuild\n");
        write(&root, "sub/.gitignore", b"dist/\n!keep.log\n");
        for rel in ["top.txt", "a.log", "build/b.txt", "sub/x.log", "sub/keep.log", "sub/dist/y.txt", "sub/z.txt"] {
            write(&root, rel, b"needle\n");
        }
        let found = |output: super::ToolOutput| {
            let mut names: Vec<String> = output.result.unwrap()["filenames"].as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_string()).collect();
            names.sort();
            names
        };
        let expected: Vec<String> = ["sub/keep.log", "sub/z.txt", "top.txt"].iter().map(|rel| native(rel)).collect();
        assert_eq!(found(grep(&root, serde_json::json!({"pattern": "needle"})).await), expected);
        let logs: Vec<String> = ["a.log", "sub/keep.log", "sub/x.log"].iter().map(|rel| native(rel)).collect();
        assert_eq!(found(grep(&root, serde_json::json!({"pattern": "needle", "glob": "*.log"})).await), logs);
        std::fs::remove_dir_all(root.join(".git")).unwrap();
        assert_eq!(found(grep(&root, serde_json::json!({"pattern": "needle"})).await).len(), 7);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn count_mode_orders_files_by_path_code_units() {
        let root = scratch("count-order");
        for rel in ["b.txt", "a/z.txt", "a.txt", "C.txt", "a-b.txt", "é.txt"] {
            write(&root, rel, b"needle\nnone\nneedle\n");
        }
        let output = grep(&root, serde_json::json!({"pattern": "needle", "output_mode": "count"})).await;
        let expected: Vec<String> = ["C.txt", "a-b.txt", "a.txt", "a/z.txt", "b.txt", "é.txt"].iter().map(|rel| format!("{}:2", native(rel))).collect();
        assert_eq!(output.content, format!("{}\n\nFound 12 total occurrences across 6 files.", expected.join("\n")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn a_line_end_matches_before_a_crlf_line_ending() {
        let root = scratch("crlf");
        write(&root, "crlf.txt", b"foo\r\nbar\nbaz\r\n");
        let file = root.join("crlf.txt").display().to_string();
        let content = |pattern: &'static str, multiline: bool| {
            let file = file.clone();
            let root = root.clone();
            async move { grep(&root, serde_json::json!({"pattern": pattern, "path": file, "output_mode": "content", "multiline": multiline})).await.content }
        };
        assert_eq!(content("foo$", false).await, "1:foo");
        assert_eq!(content("foo\\r$", false).await, "1:foo");
        assert_eq!(content("bar$", false).await, "2:bar");
        assert_eq!(content("^ba.$", false).await, "2:bar\n3:baz");
        assert_eq!(content("baz$", true).await, "3:baz");
        assert_eq!(content("foo[$]", false).await, "No matches found");
        let counted = grep(&root, serde_json::json!({"pattern": "[a-z]$", "path": file, "output_mode": "count"})).await;
        assert_eq!(counted.content, "crlf.txt:3\n\nFound 3 total occurrences across 1 file.");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_a_bare_dollar_is_rewritten_for_crlf_line_ends() {
        let crlf = |pattern: &str| super::crlf_line_ends(pattern).into_owned();
        assert_eq!(crlf("foo$"), "foo(?:(?R:$)|$)");
        assert_eq!(crlf("^a$|^b$"), "^a(?:(?R:$)|$)|^b(?:(?R:$)|$)");
        assert_eq!(crlf("a\\$b"), "a\\$b");
        assert_eq!(crlf("a\\\\$"), "a\\\\(?:(?R:$)|$)");
        assert_eq!(crlf("[$]$"), "[$](?:(?R:$)|$)");
        assert_eq!(crlf("[]$]$"), "[]$](?:(?R:$)|$)");
        assert_eq!(crlf("[^]$"), "[^](?:(?R:$)|$)");
        assert_eq!(crlf("[^]$]$"), "[^]$](?:(?R:$)|$)");
        assert_eq!(crlf("[]$"), "[](?:(?R:$)|$)");
        assert_eq!(crlf("[[:alpha:]$]x$"), "[[:alpha:]$]x(?:(?R:$)|$)");
        assert_eq!(crlf("[\\]$]$"), "[\\]$](?:(?R:$)|$)");
        assert_eq!(crlf("a[b$"), "a[b$");
        assert_eq!(crlf("a[b\n$"), "a[b\n(?:(?R:$)|$)");
        assert_eq!(crlf("x${2}"), "x${2}");
        assert_eq!(crlf("plain"), "plain");
    }

    #[tokio::test]
    async fn a_rejected_pattern_names_what_grep_can_do_instead() {
        let root = scratch("hints");
        write(&root, "a.txt", b"needle\n");
        let refused = |pattern: &'static str| {
            let root = root.clone();
            async move { grep(&root, serde_json::json!({"pattern": pattern})).await.content }
        };
        let lookaround = refused("(?<=a)b").await;
        assert!(lookaround.starts_with("Search failed — ripgrep rejected the pattern, glob, or file type without searching:\nrg: regex parse error:"), "{lookaround}");
        assert!(lookaround.ends_with("look-around, including look-ahead and look-behind, is not supported\n\nPCRE2 cannot be turned on here: write the pattern without backreferences and look-around."), "{lookaround}");
        assert!(refused("(a)\\1").await.ends_with("backreferences are not supported\n\nPCRE2 cannot be turned on here: write the pattern without backreferences and look-around."));
        assert_eq!(refused("a\\nb").await, "Search failed — ripgrep rejected the pattern, glob, or file type without searching:\nrg: the literal \"\\n\" is not allowed in a regex\n\nSet multiline: true to match across lines.");
        assert_eq!(refused("a\\x00").await, "Search failed — ripgrep rejected the pattern, glob, or file type without searching:\nrg: pattern contains \"\\0\" but it is impossible to match\n\nGrep takes no pattern that asks for a NUL byte.");
        assert_eq!(refused("a\0").await, "Grep pattern cannot contain null bytes (\\0). Remove the null byte and try again.");
        assert!(!refused("(a").await.contains("\n\n"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn a_nul_byte_inside_the_first_64_kib_marks_a_file_binary() {
        let root = scratch("binary");
        let mut early = b"needle\n".to_vec();
        early.resize(20_000, b'x');
        early.extend_from_slice(b"\0tail\n");
        write(&root, "dir/early.bin", &early);
        let mut late = b"needle\n".to_vec();
        late.extend(std::iter::repeat_n(b"padding line\n".as_slice(), 6_000).flatten());
        late.extend_from_slice(b"\0tail\n");
        write(&root, "dir/late.bin", &late);
        let dir = root.join("dir").display().to_string();
        let listed = grep(&root, serde_json::json!({"pattern": "needle", "path": dir})).await;
        assert_eq!(listed.result.unwrap()["filenames"], serde_json::json!([native("dir/late.bin")]));
        let counted = grep(&root, serde_json::json!({"pattern": "needle", "path": dir, "output_mode": "count"})).await;
        assert!(counted.content.starts_with("No matches found"), "{}", counted.content);
        let shown = grep(&root, serde_json::json!({"pattern": "needle", "path": dir, "output_mode": "content"})).await;
        assert_eq!(shown.content, format!("{}:1:needle\n{}:binary file matches (found \"\\0\" byte around offset {})", native("dir/late.bin"), native("dir/late.bin"), late.len() - 6));
        let named = root.join("dir/early.bin").display().to_string();
        let one = grep(&root, serde_json::json!({"pattern": "needle", "path": named, "output_mode": "content"})).await;
        assert_eq!(one.content, "1:needle\nbinary file matches (found \"\\0\" byte around offset 20000)");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn hits_sorted_after_the_scan_keep_the_newest_first_order() {
        let root = scratch("mtime-order");
        let base = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let files = [("old.txt", 10, true), ("sub/new.txt", 50, true), ("skip.txt", 60, false), ("mid.txt", 30, true), ("sub/deep/older.txt", 5, true), ("a-b.txt", 40, true), ("a_b.txt", 40, true)];
        for (rel, age, hit) in files {
            write(&root, rel, if hit { b"needle\n" } else { b"nothing\n" });
            std::fs::File::options().write(true).open(root.join(rel)).unwrap().set_modified(base + std::time::Duration::from_secs(age)).unwrap();
        }
        let mut candidates: Vec<(std::time::SystemTime, &str, bool)> = files.iter().map(|(rel, _, hit)| (std::fs::metadata(root.join(rel)).unwrap().modified().unwrap(), *rel, *hit)).collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| super::locale_compare(a.1, b.1)));
        let expected: Vec<String> = candidates.iter().filter(|(_, _, hit)| *hit).map(|(_, rel, _)| native(rel)).collect();
        let output = grep(&root, serde_json::json!({"pattern": "needle"})).await;
        let names: Vec<String> = output.result.unwrap()["filenames"].as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_string()).collect();
        assert_eq!(names, expected);
        assert_eq!(names[1..3], [native("a_b.txt"), native("a-b.txt")]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                files_under(&entry.path(), out);
            } else if kind.is_file() {
                out.push(entry.path());
            }
        }
    }

    fn names(output: &super::ToolOutput) -> Vec<String> {
        output.result.as_ref().unwrap()["filenames"].as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_string()).collect()
    }

    /// Every path a Read deny rule (or a task-output exclude) covers stays out
    /// of Glob and Grep, and nothing else does: nested rules, folder-only
    /// rules, case variants, links and `\` in names, from the root, a folder,
    /// a narrowed pattern and a linked root.
    #[cfg(unix)]
    #[tokio::test]
    async fn read_denies_leave_out_exactly_the_paths_they_cover() {
        let root = crate::platform::canonicalize(scratch("deny-prune")).unwrap();
        let files = [
            "open.txt",
            "secrets/key.txt",
            "secrets/nested/deep.txt",
            "secrets/nested/more/x.txt",
            "src/secrets/inner.txt",
            "src/open.rs",
            "pkg/SECRETS/upper.txt",
            "lib/Secrets/mixed.txt",
            "docs/keep.md",
            "docs/private/plan.md",
            "docs/private.md",
            "docs/sub/private/deep.md",
            "notes/Private/Upper.md",
            "build/out/private/a.txt",
            "a.env",
            "deep/x/.env",
            "deep/y/.ENV",
            "secrets\\leak.txt",
            "docs\\private\\note.md",
            "x/secrets\\y/z.txt",
            "open.txt.d/inner.txt",
        ];
        for rel in files {
            write(&root, rel, b"needle\n");
        }
        std::os::unix::fs::symlink("secrets", root.join("alias")).unwrap();
        std::os::unix::fs::symlink("../secrets/key.txt", root.join("docs/link.txt")).unwrap();
        let abs = root.display().to_string();
        let rule_sets: Vec<Vec<String>> = vec![
            vec!["Read(secrets/**)".into()],
            vec!["Read(secrets)".into(), "Read(docs/private/)".into()],
            vec!["Read(SECRETS/**)".into(), "Read(**/.env)".into()],
            vec!["Read(./docs/private/**)".into(), "Read(private.md)".into()],
            vec![format!("Read(/{abs}/build/**)"), format!("Read(/{abs}/docs/sub)")],
            vec!["Read(*.md)".into(), "Read(**/private/*)".into()],
            vec!["Read(open.txt/)".into(), "Read(open.txt.d/)".into()],
            vec!["Read(secrets/[ab].txt)".into(), "Read(Lib/**)".into()],
            vec!["Read(docs)".into()],
            vec![],
        ];
        let rt = std::sync::Arc::new(super::Runtime::for_test(&root));
        for written in &rule_sets {
            let written: Vec<&str> = written.iter().map(String::as_str).collect();
            let rules = policy(&root, &written);
            *rt.policy.lock().unwrap() = policy(&root, &written);
            let searches: [(&str, serde_json::Value, PathBuf, PathBuf); 7] = [
                ("Glob", serde_json::json!({"pattern": "**/*"}), root.clone(), root.clone()),
                ("Glob", serde_json::json!({"pattern": "docs/**/*.md"}), root.join("docs"), root.clone()),
                ("Glob", serde_json::json!({"pattern": "**/*", "path": root.join("docs")}), root.join("docs"), root.join("docs")),
                ("Grep", serde_json::json!({"pattern": "needle", "head_limit": 0}), root.clone(), root.clone()),
                ("Grep", serde_json::json!({"pattern": "needle", "path": root.join("secrets")}), root.join("secrets"), root.join("secrets")),
                ("Grep", serde_json::json!({"pattern": "needle", "path": root.join("alias")}), root.join("alias"), root.join("alias")),
                ("Grep", serde_json::json!({"pattern": "needle", "path": root.join("docs"), "output_mode": "count"}), root.join("docs"), root.join("docs")),
            ];
            for (tool, input, walk_root, deny_root) in searches {
                let deny = SearchDeny::build(&root, &rules, &deny_root);
                let mut all = Vec::new();
                if !deny.everything {
                    files_under(&walk_root, &mut all);
                }
                let narrowed = input["pattern"] == "docs/**/*.md";
                let mut expected: Vec<String> = all
                    .iter()
                    .filter(|path| !narrowed || path.extension().is_some_and(|ext| ext == "md"))
                    .filter(|path| !deny.covers(path) && !(deny.judges(path) && super::read_denied(&rules, &root, path)))
                    .map(|path| path.strip_prefix(&root).unwrap().display().to_string())
                    .collect();
                expected.sort();
                let out = if tool == "Glob" { super::glob(rt.clone(), input.clone()).await } else { super::grep(rt.clone(), input.clone()).await };
                let mut found = if input["output_mode"] == "count" {
                    out.content.split("\n\n").next().unwrap().lines().filter(|line| *line != "No matches found").map(|line| line.rsplit_once(':').unwrap().0.to_string()).collect()
                } else {
                    names(&out)
                };
                found.sort();
                assert_eq!(found, expected, "{tool} {input} under {written:?}");
            }
        }
        // The reference itself leaves out what each rule names.
        let deny = SearchDeny::build(&root, &policy(&root, &["Read(secrets/**)"]), &root);
        for denied in ["secrets/key.txt", "secrets\\leak.txt", "x/secrets\\y/z.txt", "pkg/SECRETS/upper.txt", "lib/Secrets/mixed.txt", "src/secrets/inner.txt"] {
            assert!(deny.covers(&root.join(denied)), "{denied}");
        }
        assert!(!deny.covers(&root.join("open.txt")));
        let deny = SearchDeny::build(&root, &policy(&root, &["Read(docs/private/)"]), &root);
        assert!(deny.covers(&root.join("docs/private/plan.md")) && deny.covers(&root.join("docs\\private\\note.md")) && !deny.covers(&root.join("docs/private.md")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn same_mtime_tree(tag: &str, count: usize) -> PathBuf {
        let root = scratch(tag);
        let stamp = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let dirs = ["b", "A", "c/d", "é", "a-b", "a_b", "Z9"];
        let heads = ["F", "f", "x-", "x_", "Ä", "", "ß", "a10", "a2"];
        for index in 0..count {
            let rel = format!("{}/{}{index}.txt", dirs[index % dirs.len()], heads[index % heads.len()]);
            write(&root, &rel, b"needle\n");
            std::fs::File::options().write(true).open(root.join(rel)).unwrap().set_modified(stamp).unwrap();
        }
        root
    }

    fn depth_first(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                depth_first(&entry.path(), out);
            } else {
                out.push(entry.path());
            }
        }
    }

    #[tokio::test]
    async fn ten_thousand_files_with_one_mtime_keep_walk_order_and_collation_order() {
        let root = same_mtime_tree("same-mtime", 10_000);
        let mut walked = Vec::new();
        depth_first(&root, &mut walked);
        let rel = |path: &PathBuf| path.strip_prefix(&root).unwrap().display().to_string();
        let rt = std::sync::Arc::new(super::Runtime::for_test(&root));
        let output = super::glob(rt.clone(), serde_json::json!({"pattern": "**/*.txt"})).await;
        let expected: Vec<String> = walked[..100].iter().map(rel).collect();
        assert_eq!(names(&output), expected);
        assert_eq!(output.result.as_ref().unwrap()["totalMatches"], 10_000);
        let mut sorted: Vec<String> = walked.iter().map(|path| path.to_string_lossy().into_owned()).collect();
        sorted.sort_by(|a, b| super::locale_compare(a, b).then_with(|| super::utf16_cmp(a, b)));
        let expected: Vec<String> = sorted.iter().map(|path| rel(&PathBuf::from(path))).collect();
        let output = super::grep(rt, serde_json::json!({"pattern": "needle", "head_limit": 0})).await;
        assert_eq!(names(&output), expected);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn content_pages_are_cut_from_the_lines_the_full_listing_shows() {
        let root = scratch("content-pages");
        let mut lines = String::new();
        for index in 0..60 {
            lines.push_str(&match index % 7 {
                0 | 1 => format!("needle {index} needle\n"),
                4 => format!("needle {}\n", "y".repeat(600)),
                _ => format!("other {index}\n"),
            });
        }
        write(&root, "a.txt", lines.as_bytes());
        write(&root, "b.txt", b"needle\r\nnext\r\nfiller\r\nneedle\r\nnext\r\n");
        let mut late = b"needle one\n".to_vec();
        late.extend(std::iter::repeat_n(b"padding line\n".as_slice(), 6_000).flatten());
        late.extend_from_slice(b"needle \0 two\nneedle three\n");
        write(&root, "c/late.bin", &late);
        write(&root, "c/z.txt", b"no\nneedle\nno\n");
        let file = root.join("a.txt").display().to_string();
        let cases = [
            serde_json::json!({"pattern": "needle"}),
            serde_json::json!({"pattern": "needle", "-C": 1}),
            serde_json::json!({"pattern": "needle", "-A": 2, "-n": false}),
            serde_json::json!({"pattern": "needle", "-B": 1}),
            serde_json::json!({"pattern": "needle", "-o": true}),
            serde_json::json!({"pattern": "needle\\r?\\nnext", "multiline": true, "-C": 1}),
            serde_json::json!({"pattern": "needle", "multiline": true, "-o": true}),
            serde_json::json!({"pattern": "needle", "path": file, "-C": 2}),
        ];
        for case in cases {
            let mut input = case.clone();
            input["output_mode"] = serde_json::json!("content");
            input["head_limit"] = serde_json::json!(0);
            let full = grep(&root, input.clone()).await.result.unwrap();
            let content = full["content"].as_str().unwrap().to_string();
            let all: Vec<&str> = content.split('\n').collect();
            let total = full["totalLines"].as_u64().unwrap() as usize;
            assert_eq!(total, all.len(), "{case}");
            assert!(total > 3, "{case}: {content}");
            for (offset, limit) in [(0, 1), (0, 5), (3, 4), (7, 100), (total - 1, 1), (total - 2, 5), (total, 3), (total + 5, 2), (1, 0)] {
                input["head_limit"] = serde_json::json!(limit);
                input["offset"] = serde_json::json!(offset);
                let page = grep(&root, input.clone()).await.result.unwrap();
                let end = if limit == 0 { total } else { (offset + limit).min(total) };
                let shown = all.get(offset.min(total)..end.max(offset.min(total))).unwrap_or_default();
                assert_eq!(page["content"], shown.join("\n"), "{case} offset {offset} limit {limit}");
                assert_eq!(page["numLines"], shown.len(), "{case} offset {offset} limit {limit}");
                assert_eq!(page["totalLines"], total, "{case} offset {offset} limit {limit}");
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn collation_keys_order_as_locale_compare_does() {
        for c in (0..=0x2ffu32).chain([0x2028, 0xfeff, 0xff10]).filter_map(char::from_u32) {
            assert_eq!(super::collation_index(c), super::COLLATION_ORDER.chars().position(|known| known == c).map(|index| index as u32), "{c:?}");
        }
        let words = ["a1", "a10", "a2", "Ab", "ab", "AB", "x-y", "x.txt", "X.txt", "xy", "é", "e", "E", "ß", "ss", "Æb", "aeb", "ø", "o", "١", "1", "a\u{301}", "á", "_", "-", "", "Z9/b", "z9/B"];
        for a in words {
            for b in words {
                let reference = super::locale_compare(a, b).then_with(|| super::utf16_cmp(a, b));
                assert_eq!(super::CollationKey::new(a).cmp(&super::CollationKey::new(b)), reference, "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn a_file_that_changed_size_since_the_walk_is_still_read_whole() {
        let root = scratch("source");
        let body: Vec<u8> = (0..200_000u32).map(|index| (index % 251) as u8).collect();
        write(&root, "f.bin", &body);
        for expected in [None, Some(0), Some(10), Some(70_000), Some(body.len() as u64), Some(body.len() as u64 + 5), Some(u64::MAX)] {
            let mut buf = Vec::new();
            let mut source = super::Source::new(std::fs::File::open(root.join("f.bin")).unwrap(), expected);
            match source.read_all(&mut buf) {
                Ok(read) => assert_eq!(&buf[..read], &body[..], "{expected:?}"),
                Err(error) => assert!(expected == Some(u64::MAX) && error.kind() == std::io::ErrorKind::OutOfMemory, "{expected:?}: {error}"),
            }
            let mut source = super::Source::new(std::fs::File::open(root.join("f.bin")).unwrap(), expected);
            let mut chunks = Vec::new();
            let mut piece = vec![0; 65_536];
            loop {
                let read = source.read_full(&mut piece).unwrap();
                chunks.extend_from_slice(&piece[..read]);
                if read < piece.len() {
                    break;
                }
            }
            assert_eq!(chunks, body, "{expected:?}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Enough CRLF and LF files for the parallel scan: `^needle$` finds the
    /// line before a `\r\n` in every mode, and each page is the matching
    /// slice of the unlimited listing.
    #[tokio::test]
    async fn crlf_files_found_by_the_parallel_scan_page_like_the_full_listing() {
        let root = scratch("crlf-walk");
        let files = super::GREP_PARALLEL_MIN_FILES * 2 + 3;
        for index in 0..files {
            let ending: &[u8] = if index % 2 == 0 { b"\r\n" } else { b"\n" };
            let mut body = Vec::new();
            for line in 0..=index % 3 {
                body.extend_from_slice(if line % 2 == 0 { b"alpha" } else { b"needle " });
                body.extend_from_slice(ending);
                body.extend_from_slice(b"needle");
                body.extend_from_slice(ending);
            }
            write(&root, &format!("d{}/f{index:03}.txt", index % 7), &body);
        }
        let count = |index: usize| index % 3 + 1;
        let mut paths: Vec<String> = (0..files).map(|index| native(&format!("d{}/f{index:03}.txt", index % 7))).collect();
        paths.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        let index_of = |name: &str| name[name.len() - 7..name.len() - 4].parse::<usize>().unwrap();

        let counted = grep(&root, serde_json::json!({"pattern": "^needle$", "output_mode": "count", "head_limit": 0})).await;
        let lines: Vec<String> = paths.iter().map(|name| format!("{name}:{}", count(index_of(name)))).collect();
        let total: usize = (0..files).map(count).sum();
        assert_eq!(counted.content, format!("{}\n\nFound {total} total occurrences across {files} files.", lines.join("\n")));
        let content = grep(&root, serde_json::json!({"pattern": "^needle$", "output_mode": "content", "head_limit": 0})).await;
        let full = content.result.unwrap();
        let rows: Vec<String> = paths.iter().flat_map(|name| (1..=count(index_of(name))).map(move |line| format!("{name}:{}:needle", line * 2))).collect();
        assert_eq!(full["content"], rows.join("\n"));
        assert_eq!(full["totalLines"], rows.len());
        let listed = grep(&root, serde_json::json!({"pattern": "^needle$", "head_limit": 0})).await;
        let mut found = names(&listed);
        found.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        assert_eq!(found, paths);

        for (offset, limit) in [(0, 1), (5, 10), (files - 2, 5), (files, 3), (files + 4, 1), (3, 0)] {
            let page = |mode: &str| serde_json::json!({"pattern": "^needle$", "output_mode": mode, "head_limit": limit, "offset": offset});
            let end = |len: usize| if limit == 0 { len } else { (offset + limit).min(len) };
            let shown = &lines[offset.min(lines.len())..end(lines.len()).max(offset.min(lines.len()))];
            let counted = grep(&root, page("count")).await;
            assert_eq!(counted.result.as_ref().unwrap()["content"], shown.join("\n"), "count {offset} {limit}");
            assert_eq!(counted.result.unwrap()["numMatches"], total, "count {offset} {limit}");
            let shown = &rows[offset.min(rows.len())..end(rows.len()).max(offset.min(rows.len()))];
            let content = grep(&root, page("content")).await.result.unwrap();
            assert_eq!(content["content"], shown.join("\n"), "content {offset} {limit}");
            assert_eq!(content["numLines"], shown.len(), "content {offset} {limit}");
            let listed = grep(&root, page("files_with_matches")).await;
            let shown = names(&listed);
            let all = names(&grep(&root, serde_json::json!({"pattern": "^needle$", "head_limit": 0})).await);
            assert_eq!(shown, all[offset.min(all.len())..end(all.len()).max(offset.min(all.len()))], "files {offset} {limit}");
            assert_eq!(listed.result.unwrap()["totalFiles"], files, "files {offset} {limit}");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// An ignore file spelled in another case applies exactly when the
    /// volume opens it under the canonical name, and a folder without one
    /// still honours its parents'.
    #[tokio::test]
    async fn ignore_files_in_another_case_apply_as_the_volume_opens_them() {
        let root = scratch("ignore-case");
        std::fs::create_dir_all(root.join(".GIT")).unwrap();
        write(&root, ".GitIgnore", b"*.log\n");
        write(&root, "sub/.IGNORE", b"*.tmp\n");
        write(&root, "sub/deeper/.rgignore", b"*.bak\n");
        for rel in ["a.txt", "a.log", "sub/b.tmp", "sub/b.txt", "sub/deeper/c.bak", "sub/deeper/c.log", "sub/deeper/c.txt"] {
            write(&root, rel, b"needle\n");
        }
        let folded = std::fs::metadata(root.join(".git")).is_ok();
        let mut expected = vec!["a.txt", "sub/b.txt", "sub/deeper/c.txt"];
        if !folded {
            expected.extend(["a.log", "sub/b.tmp", "sub/deeper/c.log"]);
        }
        let mut expected: Vec<String> = expected.iter().map(|rel| native(rel)).collect();
        expected.sort();
        let mut found = names(&grep(&root, serde_json::json!({"pattern": "needle", "head_limit": 0})).await);
        found.sort();
        assert_eq!(found, expected, "case-folding volume: {folded}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn locale_compare_follows_icu_root_order_for_ascii() {
        let mut chars: Vec<String> = (32u8..127).map(|byte| char::from(byte).to_string()).collect();
        chars.sort_by(|a, b| super::locale_compare(a, b));
        assert_eq!(chars.concat(), " _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ");
        let mut words = vec!["Ab", "ab", "AB", "aB", "a1", "a10", "a2", "x.txt", "X.txt", "x-y", "xy"];
        words.sort_by(|a, b| super::locale_compare(a, b));
        assert_eq!(words, ["a1", "a10", "a2", "ab", "aB", "Ab", "AB", "x-y", "x.txt", "X.txt", "xy"]);
    }
}

