use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CHECK_INTERVAL: Duration = Duration::from_millis(1000);
const POINTER_MAX_BYTES: u64 = 65_536;
const CONFIG_MAX_BYTES: usize = 1_000_000;
const REFTABLE_HEAD_STUB: &str = "refs/heads/.invalid";
const REF_DEPTH: u8 = 5;
const RAW_POINTER_MAX: usize = 65_536;
const LINK_HOPS: u8 = 40;
const REFTABLE_GIT_TIMEOUT: Duration = Duration::from_millis(5000);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Absent,
    File,
    Dir,
    Symlink,
    Special,
    Other,
}

fn lstat_kind(path: &Path) -> Kind {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Kind::Symlink,
        Ok(meta) if meta.is_file() => Kind::File,
        Ok(meta) if meta.is_dir() => Kind::Dir,
        Ok(_) => Kind::Special,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound || crate::platform::errno(&error) == Some(libc::ENOTDIR) => Kind::Absent,
        Err(_) => Kind::Other,
    }
}

fn link_text(path: &Path) -> Option<String> {
    let text = std::fs::read_link(path).ok()?.into_os_string().into_string().ok()?;
    (!text.contains('\0')).then_some(text)
}

fn folded_parts(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    Some(parts)
}

fn share_host(path: &str) -> Option<String> {
    let parts = folded_parts(path)?;
    let fold = |part: &str| part.to_lowercase();
    match parts.as_slice() {
        [net, host, ..] if fold(net) == "net" => Some(fold(host)),
        [network, servers, host, ..] if fold(network) == "network" && fold(servers) == "servers" => Some(fold(host)),
        _ => None,
    }
}

fn remote_or_alias(path: &str) -> bool {
    let Some(parts) = folded_parts(path) else { return false };
    let Some(first) = parts.first().map(|part| part.to_lowercase()) else { return false };
    first == "network" || (parts.len() == 1 && first == "net") || matches!(first.as_str(), ".vol" | ".file" | ".nofollow" | ".resolve")
}

fn foreign_location(path: &str, root: &str) -> bool {
    remote_or_alias(path) || share_host(path).is_some_and(|host| share_host(root).as_deref() != Some(host.as_str()))
}

fn unsafe_pointer_text(text: &str, dir: &str) -> bool {
    if crate::bash_guards::worktree::paths::network_share(text) {
        return true;
    }
    let resolved = resolved(&Path::new(dir).join(text)).to_string_lossy().into_owned();
    foreign_location(text, dir) || foreign_location(&resolved, dir)
}

fn dirname(path: &str) -> String {
    Path::new(path).parent().map_or_else(|| if path.starts_with('/') { "/".into() } else { ".".into() }, |parent| {
        let parent = parent.to_string_lossy();
        if parent.is_empty() { ".".into() } else { parent.into_owned() }
    })
}

/// What a walk looked at (2.1.337 `cwt` [337-flow]): every path it examined
/// and every link it read, for the `/proc` and `/dev/fd` check of `u0i`.
#[derive(Default)]
struct Trace {
    seen: Vec<String>,
    links: Vec<String>,
}

impl Trace {
    /// 2.1.337 `u0i` (@325734387 [337-flow]): a path under `/proc/<pid>` or
    /// `/dev/fd` was examined, or a link named like one was read.
    fn through_process_files(&self) -> bool {
        static PROCESS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"(?i)^/(?:dev/fd|proc/(?:self|thread-self|\d+)(?:/task/\d+)?/(?:root|cwd|exe|fd|map_files))(?:/|$)").expect("static pattern")
        });
        static LINK: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"/\d+/(?:root|cwd|exe|(?:fd|map_files)/[^/]+)$").expect("static pattern"));
        self.seen.iter().any(|path| PROCESS.is_match(path)) || self.links.iter().any(|path| LINK.is_match(path))
    }
}

fn walk_is_safe(path: &str, root: &str, hops: u8, allow_special: bool) -> bool {
    walk_traced(path, root, hops, allow_special, None)
}

fn walk_traced(path: &str, root: &str, hops: u8, allow_special: bool, mut trace: Option<&mut Trace>) -> bool {
    if hops == 0 {
        return false;
    }
    let (mut at, rest) = match path.strip_prefix('/') {
        Some(rest) => ("/".to_string(), rest),
        None => (String::new(), path),
    };
    let parts: Vec<&str> = rest.split('/').collect();
    for (index, part) in parts.iter().enumerate() {
        match *part {
            "" | "." => continue,
            ".." => {
                at = dirname(&at);
                continue;
            }
            part => {
                at = if at.is_empty() { part.to_string() } else if at.ends_with('/') { format!("{at}{part}") } else { format!("{at}/{part}") };
            }
        }
        if foreign_location(&at, root) {
            return false;
        }
        if let Some(trace) = trace.as_deref_mut() {
            trace.seen.push(at.clone());
        }
        match lstat_kind(Path::new(&at)) {
            Kind::Other => return false,
            Kind::Special if !allow_special => return false,
            Kind::Symlink => {
                let Some(text) = link_text(Path::new(&at)) else { return false };
                if let Some(trace) = trace.as_deref_mut() {
                    trace.links.push(at.clone());
                }
                let dir = dirname(&at);
                if unsafe_pointer_text(&text, &dir) {
                    return false;
                }
                let base = if text.starts_with('/') { text } else { format!("{dir}/{text}") };
                let tail = parts[index + 1..].join("/");
                let next = if tail.is_empty() { base } else if base.ends_with('/') { format!("{base}{tail}") } else { format!("{base}/{tail}") };
                return walk_traced(&next, root, hops - 1, allow_special, trace);
            }
            _ => {}
        }
    }
    true
}

fn raw_pointer_unsafe(text: &str, base: &Path) -> bool {
    path_unsafe_from(text, base, false)
}

fn path_unsafe_from(text: &str, base: &Path, allow_special: bool) -> bool {
    pointer_unsafe(text, base, base, allow_special, None)
}

/// 2.1.337 `nt` [337-flow]: `text` read from `base`, its links followed with
/// the foreign-location checks made against `root`.
fn pointer_unsafe(text: &str, base: &Path, root: &Path, allow_special: bool, mut trace: Option<&mut Trace>) -> bool {
    let from = base.to_string_lossy();
    let root = root.to_string_lossy();
    let joined = if crate::platform::is_absolute(text) { text.to_string() } else { format!("{from}/{text}") };
    if text.len() > RAW_POINTER_MAX || !walk_traced(&joined, &root, LINK_HOPS, allow_special, trace.as_deref_mut()) {
        return true;
    }
    let resolved = resolved(&base.join(text)).to_string_lossy().into_owned();
    resolved != joined && !walk_traced(&resolved, &root, LINK_HOPS, allow_special, trace)
}

/// The largest `.git`, `commondir` or `gitdir` file the reference reads when
/// it names a checkout's repository (2.1.337 `Pt`).
const REPOSITORY_POINTER_MAX_BYTES: u64 = 1_048_576;

/// Which repository a checkout belongs to, as 2.1.337 `te` (@325734209
/// [337-flow]) reads it from files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Repository {
    /// The checkout's own root, or the main checkout's root for a linked
    /// worktree whose admin folder checks out.
    Checkout(PathBuf),
    /// The common directory of a bare repository a linked worktree belongs to.
    Bare(PathBuf),
}

/// 2.1.337 `te`: a root whose `.git` is a file (a link to one included)
/// naming a linked worktree is answered for by `linked_repository`; any
/// other root, or a pointer that does not check out, is its own repository.
pub(super) fn repository(root: &Path) -> Repository {
    let dot = root.join(".git");
    let text = std::fs::metadata(&dot).is_ok_and(|meta| meta.is_file()).then(|| read_bounded(&dot, REPOSITORY_POINTER_MAX_BYTES)).flatten();
    text.and_then(|text| linked_repository(root, &text)).unwrap_or_else(|| Repository::Checkout(root.to_path_buf()))
}

fn gate_on(name: &str) -> bool {
    !matches!(super::growthbook_feature(name), Some(serde_json::Value::Bool(false)))
}

/// 2.1.337 `ee` (@325734486 [337-flow]), step for step; `None` is its
/// `return e`.
fn linked_repository(root: &Path, text: &str) -> Option<Repository> {
    use crate::bash_ast::rules::js_trim;
    let root_text = root.to_string_lossy();
    let pointer = js_trim(js_trim(text).strip_prefix("gitdir:")?);
    if unsafe_pointer_text(pointer, &root_text) {
        return None;
    }
    let mut to_admin = Trace::default();
    if pointer_unsafe(pointer, root, root, false, Some(&mut to_admin)) {
        return None;
    }
    let admin = resolved(&root.join(pointer));
    let common_file = admin.join("commondir");
    if pointer_file_suspect(&common_file, &admin) {
        return None;
    }
    let common_text = read_bounded(&common_file, REPOSITORY_POINTER_MAX_BYTES)?;
    let common_text = js_trim(&common_text);
    if unsafe_pointer_text(common_text, &admin.to_string_lossy()) || raw_pointer_unsafe(common_text, &admin) {
        return None;
    }
    let common = resolved(&admin.join(common_text));
    if resolved(admin.parent().unwrap_or(&admin)) != common.join("worktrees") {
        return None;
    }
    let back_file = admin.join("gitdir");
    if pointer_file_suspect(&back_file, &admin) {
        return None;
    }
    let back_text = read_bounded(&back_file, REPOSITORY_POINTER_MAX_BYTES)?;
    let back = js_trim(&back_text);
    if unsafe_pointer_text(back, &root_text) {
        return None;
    }
    let mut to_back = Trace::default();
    if pointer_unsafe(back, &admin, root, false, Some(&mut to_back)) {
        return None;
    }
    let main_dot_git = common.file_name().is_some_and(|name| name == ".git");
    // A worktree under the main checkout's `.claude/worktrees` is judged on
    // the way to its admin folder alone.
    let under_worktrees = main_dot_git && {
        let folder = crate::unicode_norm::nfc(&common.parent().unwrap_or(&common).join(".claude").join("worktrees").to_string_lossy());
        root.starts_with(folder)
    };
    let traces: &[&Trace] = if under_worktrees { &[&to_admin] } else { &[&to_admin, &to_back] };
    if traces.iter().any(|trace| trace.through_process_files()) && gate_on("tengu_zazzy_music") {
        return None;
    }
    if !cfg!(windows) {
        let slashed = |path: &Path| path.to_string_lossy().contains('\\');
        if slashed(&admin) || slashed(&common) || back.contains('\\') && resolved(&admin.join(back)) != root.join(".git") || (slashed(root) || back.contains('\\')) && !gate_on("bot_protected_tengu_buzzing_sketch") {
            return None;
        }
    }
    let real_back = std::fs::canonicalize(resolved(&admin.join(back))).ok()?;
    if real_back != std::fs::canonicalize(root).ok()?.join(".git") {
        return None;
    }
    if !main_dot_git {
        if dot_git_entry(&common) {
            return None;
        }
        return Some(Repository::Bare(PathBuf::from(crate::unicode_norm::nfc(&common.to_string_lossy()))));
    }
    Some(Repository::Checkout(PathBuf::from(crate::unicode_norm::nfc(&common.parent().unwrap_or(&common).to_string_lossy()))))
}

fn strictly_below(path: &Path, dir: &Path) -> bool {
    let (path, dir) = (resolved(path), resolved(dir));
    path.strip_prefix(&dir).is_ok_and(|rest| {
        let rest = rest.to_string_lossy();
        !rest.is_empty() && !rest.starts_with("..")
    })
}

fn read_position_unsafe(path: &Path, dir: &Path) -> bool {
    !strictly_below(path, dir) || !walk_is_safe(&path.to_string_lossy(), &dir.to_string_lossy(), LINK_HOPS, false)
}

fn pointer_file_suspect(path: &Path, dir: &Path) -> bool {
    !walk_is_safe(&path.to_string_lossy(), &dir.to_string_lossy(), LINK_HOPS, false)
        || matches!(lstat_kind(path), Kind::Symlink | Kind::Special | Kind::Other)
}

#[cfg(unix)]
fn open_waiting_out_a_lease(path: &Path) -> std::io::Result<std::fs::File> {
    use crate::platform::OpenOptionsExt;
    let opened = std::fs::OpenOptions::new().read(true).custom_flags(crate::platform::O_NONBLOCK).open(path);
    #[cfg(target_os = "linux")]
    if let Err(error) = &opened {
        if crate::platform::errno(&error) == Some(libc::EAGAIN) {
            let handle = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | crate::platform::O_CLOEXEC | crate::platform::O_NOFOLLOW).open(path)?;
            if !handle.metadata()?.is_file() {
                return opened;
            }
            use std::os::fd::AsRawFd;
            return std::fs::File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        }
    }
    opened
}

#[cfg(not(unix))]
fn open_waiting_out_a_lease(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

fn reftable_git(cwd: &Path, args: &[&str]) -> Option<std::process::Output> {
    let mut command = super::git_read_command(cwd);
    command.args(args);
    let run = crate::plugin_market::git_env::run_with_timeout(&mut command, Some(REFTABLE_GIT_TIMEOUT)).ok()?;
    (!run.timed_out).then_some(run.output)
}

type Stamp = Option<(u64, u64, u64, i64, i64, i64, i64)>;

fn stamp(path: &Path) -> Stamp {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino(), meta.size(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec()))
    }
    #[cfg(not(unix))]
    {
        let modified = meta.modified().ok().and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok()).unwrap_or_default();
        Some((0, 0, meta.len(), modified.as_secs() as i64, i64::from(modified.subsec_nanos()), 0, 0))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Head {
    Branch(String),
    Detached(String),
}

fn is_object_name(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_ref_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.starts_with('/')
        && !name.contains("..")
        && !name.split('/').any(|part| part.is_empty() || part == ".")
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'+' | b'@' | b'-'))
}

fn read_bounded(path: &Path, max: u64) -> Option<String> {
    use std::io::Read;
    let file = open_waiting_out_a_lease(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= max).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

fn work_tree_root(cwd: &Path) -> Option<&Path> {
    cwd.ancestors().find(|dir| !crate::sandbox::automount::is_autofs_map_root(dir) && std::fs::symlink_metadata(dir.join(".git")).is_ok())
}

pub(super) fn git_dir(cwd: &Path) -> Option<PathBuf> {
    let root = work_tree_root(cwd)?;
    let dot = root.join(".git");
    let meta = std::fs::metadata(&dot).ok()?;
    if meta.is_file() {
        let text = read_bounded(&dot, POINTER_MAX_BYTES)?;
        if let Some(target) = text.trim().strip_prefix("gitdir:") {
            let target = target.trim();
            if unsafe_pointer_text(target, &root.to_string_lossy()) || raw_pointer_unsafe(target, root) {
                return None;
            }
            return Some(resolved(&root.join(target)));
        }
    }
    Some(dot)
}

fn common_dir(git_dir: &Path) -> Option<PathBuf> {
    let pointer = git_dir.join("commondir");
    if pointer_file_suspect(&pointer, git_dir) {
        return None;
    }
    let text = read_bounded(&pointer, POINTER_MAX_BYTES)?;
    let target = text.trim();
    if target.is_empty() || unsafe_pointer_text(target, &git_dir.to_string_lossy()) || raw_pointer_unsafe(target, git_dir) {
        return None;
    }
    Some(resolved(&git_dir.join(target)))
}

fn resolved(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if out.parent().is_some() {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn keeps_refs_in_reftable(git_dir: &Path) -> bool {
    let head = git_dir.join("HEAD");
    !read_position_unsafe(&head, git_dir)
        && std::fs::read_to_string(head).is_ok_and(|text| text.trim().strip_prefix("ref:").is_some_and(|target| target.trim() == REFTABLE_HEAD_STUB))
}

fn packed_ref(dir: &Path, name: &str) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("packed-refs")).ok()?;
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.starts_with('^'))
        .find_map(|line| {
            let (sha, reference) = line.split_once(' ')?;
            (reference == name && is_object_name(sha)).then(|| sha.to_string())
        })
}

fn read_ref_in(dir: &Path, common: Option<&Path>, name: &str, depth: u8) -> Option<String> {
    let loose = dir.join(name);
    if read_position_unsafe(&loose, dir) {
        return None;
    }
    if let Ok(text) = std::fs::read_to_string(&loose) {
        let text = text.trim();
        if let Some(target) = text.strip_prefix("ref:") {
            let target = target.trim();
            return if valid_ref_name(target) { resolve_ref(dir, common, target, depth - 1) } else { None };
        }
        return is_object_name(text).then(|| text.to_string());
    }
    if read_position_unsafe(&dir.join("packed-refs"), dir) {
        return None;
    }
    packed_ref(dir, name)
}

fn resolve_ref(git_dir: &Path, common: Option<&Path>, name: &str, depth: u8) -> Option<String> {
    if depth == 0 {
        return None;
    }
    if let Some(sha) = read_ref_in(git_dir, common, name, depth) {
        return Some(sha);
    }
    match common {
        Some(common) if common != git_dir => read_ref_in(common, Some(common), name, depth),
        _ => None,
    }
}

fn read_head(cwd: &Path, git_dir: &Path, common: Option<&Path>) -> Option<Head> {
    let head = git_dir.join("HEAD");
    if read_position_unsafe(&head, git_dir) {
        return None;
    }
    let text = std::fs::read_to_string(head).ok()?;
    let text = text.trim();
    let Some(target) = text.strip_prefix("ref:") else {
        return is_object_name(text).then(|| Head::Detached(text.to_string()));
    };
    let mut target = target.trim().to_string();
    if target == REFTABLE_HEAD_STUB {
        let out = reftable_git(cwd, &["symbolic-ref", "-q", "--no-recurse", "HEAD"])?;
        if out.status.code() == Some(1) {
            return reftable_ref(cwd, "HEAD").map(Head::Detached);
        }
        if !out.status.success() {
            return None;
        }
        target = String::from_utf8_lossy(&out.stdout).trim().to_string();
    }
    if let Some(name) = target.strip_prefix("refs/heads/") {
        return valid_ref_name(name).then(|| Head::Branch(name.to_string()));
    }
    if !valid_ref_name(&target) {
        return None;
    }
    Some(Head::Detached(resolve_ref(git_dir, common, &target, REF_DEPTH).unwrap_or_default()))
}

/// The repository root a folder belongs to, found from files alone, as
/// the reference finds it ([337-flow] 2.1.337 @325732538): the nearest folder at or above `cwd`
/// with a `.git` that is a folder or a file, or a symlink to one whose link
/// text stays on this machine. Automount map roots are passed over.
pub(super) fn root(cwd: &Path) -> Option<PathBuf> {
    cwd.ancestors().find(|dir| !crate::sandbox::automount::is_autofs_map_root(dir) && dot_git_entry(dir)).map(Path::to_path_buf)
}

fn dot_git_entry(dir: &Path) -> bool {
    let dot = dir.join(".git");
    match lstat_kind(&dot) {
        Kind::Dir | Kind::File => true,
        Kind::Symlink => {
            let Some(text) = link_text(&dot) else { return false };
            if unsafe_pointer_text(&text, &dir.to_string_lossy()) || raw_pointer_unsafe(&text, dir) {
                return false;
            }
            std::fs::metadata(&dot).is_ok_and(|meta| meta.is_dir() || meta.is_file())
        }
        _ => false,
    }
}

/// The branch the repository's origin names as its default, read from the
/// repository's files as the reference reads them ([337-flow] 2.1.337
/// @325724286): origin's
/// HEAD when the branch it names exists, else `main`, else `master`, and
/// `main` when none of them does.
pub(super) fn default_branch(cwd: &Path) -> String {
    const ORIGIN: &str = "refs/remotes/origin/";
    let Some(git_dir) = git_dir(cwd) else { return "main".to_string() };
    let dir = common_dir(&git_dir).unwrap_or(git_dir);
    let reftable = keeps_refs_in_reftable(&dir);
    let exists = |name: &str| {
        let full = format!("{ORIGIN}{name}");
        if reftable {
            reftable_ref(cwd, &full).is_some()
        } else {
            resolve_ref(&dir, common_dir(&dir).as_deref(), &full, REF_DEPTH).is_some()
        }
    };
    let head = if reftable {
        reftable_git(cwd, &["symbolic-ref", "-q", "--no-recurse", "--end-of-options", "refs/remotes/origin/HEAD"])
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let path = dir.join("refs/remotes/origin/HEAD");
        (!read_position_unsafe(&path, &dir))
            .then(|| std::fs::read_to_string(&path).ok())
            .flatten()
            .and_then(|text| text.trim().strip_prefix("ref:").map(|target| target.trim().to_string()))
    };
    let named = head.as_deref().and_then(|target| target.strip_prefix(ORIGIN)).filter(|name| valid_ref_name(name));
    if let Some(name) = named.filter(|name| exists(name)) {
        return name.to_string();
    }
    ["main", "master"].into_iter().find(|name| exists(name)).unwrap_or("main").to_string()
}

fn reftable_ref(cwd: &Path, name: &str) -> Option<String> {
    if name != "HEAD" && (!name.starts_with("refs/") || !valid_ref_name(name)) {
        return None;
    }
    let out = reftable_git(cwd, &["show-ref", "--verify", "--hash", "--end-of-options", name])?;
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && is_object_name(&sha)).then_some(sha)
}

fn remote_config_dir(git_dir: &Path, common: Option<&Path>) -> Option<PathBuf> {
    if git_dir.file_name().is_some_and(|name| name == ".git") || std::fs::symlink_metadata(git_dir.join("commondir")).is_err() {
        return Some(git_dir.to_path_buf());
    }
    let parent = git_dir.parent()?;
    let under_worktrees = parent.file_name().is_some_and(|name| name.to_string_lossy().to_lowercase() == "worktrees");
    let common = common?;
    (under_worktrees && parent.parent() == Some(common)).then(|| common.to_path_buf())
}

fn read_config(dir: &Path) -> Option<String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(dir.join("config")).ok()?.take(CONFIG_MAX_BYTES as u64 + 1).read_to_end(&mut bytes).ok()?;
    let more = bytes.len() > CONFIG_MAX_BYTES;
    bytes.truncate(CONFIG_MAX_BYTES);
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if more {
        text.truncate(text.rfind('\n').unwrap_or(0));
    }
    (!text.contains('\0')).then_some(text)
}

fn section_header(line: &str) -> Option<(String, Option<String>)> {
    let chars: Vec<char> = line.chars().collect();
    let mut at = 1;
    while at < chars.len() && !matches!(chars[at], ']' | ' ' | '\t' | '"') {
        at += 1;
    }
    let name: String = chars.get(1..at).unwrap_or_default().iter().collect::<String>().to_lowercase();
    if chars.get(at) == Some(&']') {
        return Some((name, None));
    }
    while matches!(chars.get(at), Some(' ' | '\t')) {
        at += 1;
    }
    if chars.get(at) != Some(&'"') {
        return None;
    }
    at += 1;
    let mut subsection = String::new();
    while at < chars.len() && chars[at] != '"' {
        if chars[at] == '\\' && at + 1 < chars.len() {
            subsection.push(chars[at + 1]);
            at += 2;
            continue;
        }
        subsection.push(chars[at]);
        at += 1;
    }
    if chars.get(at) != Some(&'"') || chars.get(at + 1) != Some(&']') {
        return None;
    }
    Some((name, Some(subsection)))
}

fn config_value_text(chars: &[char], start: usize) -> String {
    let mut value = String::new();
    let mut quoted = false;
    let mut at = start;
    while at < chars.len() {
        let c = chars[at];
        if !quoted && matches!(c, '#' | ';') {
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
                value.push(match next {
                    'n' => '\n',
                    't' => '\t',
                    'b' => '\u{8}',
                    other => other,
                });
                at += 2;
                continue;
            }
            if next == '\\' {
                value.push('\\');
                at += 2;
                continue;
            }
        }
        value.push(c);
        at += 1;
    }
    if !quoted {
        value.truncate(value.trim_end_matches([' ', '\t']).len());
    }
    value
}

fn config_entry(line: &str) -> Option<(String, String)> {
    let chars: Vec<char> = line.chars().collect();
    let mut at = 0;
    while at < chars.len() && (chars[at].is_ascii_alphanumeric() || chars[at] == '-') {
        at += 1;
    }
    if at == 0 {
        return None;
    }
    let key: String = chars[..at].iter().collect();
    while matches!(chars.get(at), Some(' ' | '\t')) {
        at += 1;
    }
    if chars.get(at) != Some(&'=') {
        return None;
    }
    at += 1;
    while matches!(chars.get(at), Some(' ' | '\t')) {
        at += 1;
    }
    Some((key, config_value_text(&chars, at)))
}

fn config_get(text: &str, section: &str, subsection: Option<&str>, key: &str) -> Option<String> {
    let mut inside = false;
    for line in text.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            inside = section_header(line).is_some_and(|(name, sub)| name == section && sub.as_deref() == subsection);
            continue;
        }
        if !inside {
            continue;
        }
        if let Some((name, value)) = config_entry(line) {
            if name.eq_ignore_ascii_case(key) {
                return Some(value);
            }
        }
    }
    None
}

fn origin_url(dir: &Path) -> Option<String> {
    if read_position_unsafe(&dir.join("config"), dir) {
        return None;
    }
    let text = read_config(dir)?;
    config_get(&text, "remote", Some("origin"), "pushurl")
        .filter(|url| !url.is_empty())
        .or_else(|| config_get(&text, "remote", Some("origin"), "url"))
        .filter(|url| !url.is_empty())
}

struct Repo {
    cwd: PathBuf,
    git_dir: Option<PathBuf>,
    common: Option<PathBuf>,
    reftable: bool,
    watched: Vec<(PathBuf, Stamp)>,
    checked_at: Option<Instant>,
    head: Option<Option<Head>>,
    remote_url: Option<Option<String>>,
}

impl Repo {
    fn open(cwd: &Path) -> Repo {
        let git_dir = git_dir(cwd);
        let common = git_dir.as_deref().and_then(common_dir);
        let reftable = git_dir.as_deref().is_some_and(keeps_refs_in_reftable);
        let mut repo = Repo { cwd: cwd.to_path_buf(), git_dir, common, reftable, watched: Vec::new(), checked_at: None, head: None, remote_url: None };
        repo.watched = repo.watch_list();
        repo
    }

    fn watch_list(&self) -> Vec<(PathBuf, Stamp)> {
        let Some(git_dir) = self.git_dir.as_deref() else {
            return Vec::new();
        };
        let base = self.common.as_deref().unwrap_or(git_dir);
        let mut paths = vec![git_dir.join("HEAD"), base.join("config"), base.join("refs").join("remotes").join("origin").join("HEAD")];
        if self.reftable {
            paths.push(git_dir.join("reftable").join("tables.list"));
            if let Some(common) = self.common.as_deref().filter(|common| *common != git_dir) {
                paths.push(common.join("reftable").join("tables.list"));
            }
        } else if let Some(Head::Branch(name)) = read_head(&self.cwd, git_dir, self.common.as_deref()) {
            paths.push(base.join("refs").join("heads").join(name));
        }
        paths.into_iter().map(|path| {
            let stamp = stamp(&path);
            (path, stamp)
        }).collect()
    }

    fn check(&mut self, now: Instant) {
        if self.checked_at.is_some_and(|at| now.saturating_duration_since(at) < CHECK_INTERVAL) {
            return;
        }
        self.checked_at = Some(now);
        let watched = self.watch_list();
        if watched != self.watched {
            self.watched = watched;
            self.head = None;
            self.remote_url = None;
        }
    }

    fn head(&mut self) -> Option<Head> {
        if self.head.is_none() {
            let head = self.git_dir.as_deref().and_then(|git_dir| read_head(&self.cwd, git_dir, self.common.as_deref()));
            self.head = Some(head);
        }
        self.head.clone().flatten()
    }

    fn branch(&mut self) -> Option<String> {
        match self.head()? {
            Head::Branch(name) => Some(name),
            Head::Detached(_) => None,
        }
    }

    #[cfg(test)]
    fn head_commit(&mut self) -> Option<String> {
        let git_dir = self.git_dir.clone()?;
        let sha = match self.head()? {
            Head::Branch(name) if self.reftable => reftable_ref(&self.cwd, &format!("refs/heads/{name}")),
            Head::Branch(name) => resolve_ref(&git_dir, self.common.as_deref(), &format!("refs/heads/{name}"), REF_DEPTH),
            Head::Detached(sha) => Some(sha),
        };
        sha.filter(|sha| !sha.is_empty())
    }

    fn remote_url(&mut self) -> Option<String> {
        if self.remote_url.is_none() {
            let url = self
                .git_dir
                .as_deref()
                .and_then(|git_dir| remote_config_dir(git_dir, self.common.as_deref()))
                .and_then(|dir| origin_url(&dir));
            self.remote_url = Some(url);
        }
        self.remote_url.clone().flatten()
    }

    fn worktree_count(&self) -> usize {
        let Some(git_dir) = self.git_dir.as_deref() else {
            return 0;
        };
        let base = self.common.as_deref().unwrap_or(git_dir);
        let worktrees = base.join("worktrees");
        if read_position_unsafe(&worktrees, base) {
            return 1;
        }
        std::fs::read_dir(&worktrees).map_or(1, |entries| entries.count() + 1)
    }
}

static REPOS: Mutex<Option<HashMap<PathBuf, Repo>>> = Mutex::new(None);

fn with_repo<T>(cwd: &Path, read: impl FnOnce(&mut Repo) -> T) -> T {
    let mut guard = REPOS.lock().unwrap_or_else(|error| error.into_inner());
    let repo = guard.get_or_insert_with(HashMap::new).entry(cwd.to_path_buf()).or_insert_with(|| Repo::open(cwd));
    repo.check(Instant::now());
    read(repo)
}

pub(super) fn branch(cwd: &Path) -> Option<String> {
    with_repo(cwd, Repo::branch)
}

pub(super) fn remote_url(cwd: &Path) -> Option<String> {
    with_repo(cwd, Repo::remote_url)
}

pub(super) fn worktree_count(cwd: &Path) -> usize {
    with_repo(cwd, |repo| repo.worktree_count())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("git-state-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(dir.join(".git").join("refs").join("heads")).unwrap();
        dir
    }

    const SHA_A: &str = "1111111111111111111111111111111111111111";
    const SHA_B: &str = "2222222222222222222222222222222222222222";

    #[test]
    fn a_branch_switched_outside_shows_once_the_interval_passes() {
        let dir = scratch();
        let git = dir.join(".git");
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(git.join("refs/heads/main"), format!("{SHA_A}\n")).unwrap();
        let mut repo = Repo::open(&dir.join("sub"));
        let start = Instant::now();
        repo.check(start);
        assert_eq!(repo.branch().as_deref(), Some("main"));
        assert_eq!(repo.head_commit().as_deref(), Some(SHA_A));
        std::fs::write(git.join("HEAD"), "ref: refs/heads/feature/x\n").unwrap();
        std::fs::write(git.join("packed-refs"), format!("# pack-refs with: peeled\n{SHA_B} refs/heads/feature/x\n^{SHA_A}\n")).unwrap();
        repo.check(start + Duration::from_millis(10));
        assert_eq!(repo.branch().as_deref(), Some("main"), "within the interval the last answer stands");
        repo.check(start + CHECK_INTERVAL);
        assert_eq!(repo.branch().as_deref(), Some("feature/x"));
        assert_eq!(repo.head_commit().as_deref(), Some(SHA_B));
        std::fs::write(git.join("HEAD"), format!("{SHA_A}\n")).unwrap();
        repo.check(start + CHECK_INTERVAL * 3);
        assert_eq!(repo.branch(), None, "a detached HEAD names no branch");
        assert_eq!(repo.head_commit().as_deref(), Some(SHA_A));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_commit_on_the_branch_moves_the_head_answer() {
        let dir = scratch();
        let git = dir.join(".git");
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(git.join("refs/heads/main"), format!("{SHA_A}\n")).unwrap();
        let mut repo = Repo::open(&dir);
        let start = Instant::now();
        repo.check(start);
        assert_eq!(repo.head_commit().as_deref(), Some(SHA_A));
        std::fs::write(git.join("refs/heads/main"), format!("{SHA_B}\n")).unwrap();
        repo.check(start + CHECK_INTERVAL);
        assert_eq!(repo.head_commit().as_deref(), Some(SHA_B));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_linked_worktree_reads_the_remote_and_worktrees_of_its_repository() {
        let dir = scratch();
        let main = dir.join(".git");
        std::fs::write(main.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            main.join("config"),
            "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://example.com/up.git\n[Remote \"origin\"]\n\turl = \"git@example.com:me/repo.git\" ; fetch\n\tpushurl =\n",
        )
        .unwrap();
        let linked = main.join("worktrees").join("wt");
        std::fs::create_dir_all(&linked).unwrap();
        std::fs::write(linked.join("HEAD"), "ref: refs/heads/topic\n").unwrap();
        std::fs::write(linked.join("commondir"), "../..\n").unwrap();
        let tree = dir.join("wt");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join(".git"), format!("gitdir: {}\n", linked.display())).unwrap();
        std::fs::write(main.join("refs/heads/topic"), format!("{SHA_B}\n")).unwrap();
        let mut repo = Repo::open(&tree);
        repo.check(Instant::now());
        assert_eq!(repo.branch().as_deref(), Some("topic"));
        assert_eq!(repo.head_commit().as_deref(), Some(SHA_B));
        assert_eq!(repo.remote_url().as_deref(), Some("git@example.com:me/repo.git"), "an empty pushurl falls back to url");
        assert_eq!(repo.worktree_count(), 2);
        let mut main_repo = Repo::open(&dir);
        main_repo.check(Instant::now());
        assert_eq!(main_repo.worktree_count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_default_branch_is_read_from_the_files_of_origin() {
        let dir = scratch();
        let git = dir.join(".git");
        std::fs::write(git.join("HEAD"), "ref: refs/heads/work\n").unwrap();
        let origin = git.join("refs/remotes/origin");
        std::fs::create_dir_all(&origin).unwrap();
        assert_eq!(default_branch(&dir), "main", "with no origin branch at all");
        std::fs::write(git.join("packed-refs"), format!("# pack-refs with: peeled\n{SHA_A} refs/remotes/origin/master\n")).unwrap();
        assert_eq!(default_branch(&dir), "master");
        std::fs::write(origin.join("main"), format!("{SHA_B}\n")).unwrap();
        assert_eq!(default_branch(&dir.join("sub")), "main", "main comes before master");
        std::fs::write(origin.join("HEAD"), "ref: refs/remotes/origin/trunk\n").unwrap();
        assert_eq!(default_branch(&dir), "main", "origin's HEAD names a branch that does not exist");
        std::fs::write(origin.join("trunk"), format!("{SHA_A}\n")).unwrap();
        assert_eq!(default_branch(&dir), "trunk");
        assert_eq!(root(&dir.join("sub")).as_deref(), Some(dir.as_path()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn config_values_follow_git_quoting() {
        let text = "[remote \"origin\"]\n  pushurl = \"a \\\"b\\\" #c\" # note\n  url = plain\\\\path   \n[remote \"Origin\"]\n  url = other\n";
        assert_eq!(config_get(text, "remote", Some("origin"), "PUSHURL").as_deref(), Some("a \"b\" #c"));
        assert_eq!(config_get(text, "remote", Some("origin"), "url").as_deref(), Some("plain\\path"));
        assert_eq!(config_get(text, "remote", Some("Origin"), "url").as_deref(), Some("other"));
        assert!(!valid_ref_name("../x") && !valid_ref_name("a//b") && !valid_ref_name("-x") && valid_ref_name("feat/x_1+@"));
    }

    #[test]
    fn outside_a_repository_there_is_nothing_to_read() {
        let dir = std::env::temp_dir().join(format!("git-state-none-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        if work_tree_root(&dir).is_none() {
            let mut repo = Repo::open(&dir);
            assert_eq!(repo.branch(), None);
            assert_eq!(repo.worktree_count(), 0);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_git_files_are_not_read() {
        let dir = scratch();
        let git = dir.join(".git");
        let fifo = std::ffi::CString::new(git.join("HEAD").to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        std::fs::write(git.join("config"), "[remote \"origin\"]\n\turl = https://example.com/r.git\n").unwrap();
        let mut repo = Repo::open(&dir);
        repo.check(Instant::now());
        assert_eq!(repo.branch(), None);
        assert_eq!(repo.head_commit(), None);
        assert_eq!(repo.remote_url().as_deref(), Some("https://example.com/r.git"));
        std::fs::remove_file(git.join("config")).unwrap();
        crate::platform::symlink(git.join("loop"), git.join("config")).unwrap();
        crate::platform::symlink(git.join("config"), git.join("loop")).unwrap();
        assert_eq!(origin_url(&git), None);
        std::fs::remove_dir_all(&dir).unwrap();

        let tree = std::env::temp_dir().join(format!("git-state-ptr-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join(".git"), "gitdir: /Network/Servers/host/repo/.git\n").unwrap();
        assert_eq!(git_dir(&tree), None);
        std::fs::write(tree.join(".git"), format!("gitdir: {}\n", "a/".repeat(40_000))).unwrap();
        assert_eq!(git_dir(&tree), None);
        std::fs::write(tree.join(".git"), "gitdir: ../elsewhere/.git\n").unwrap();
        assert_eq!(git_dir(&tree), Some(resolved(&tree.join("../elsewhere/.git"))));
        std::fs::remove_dir_all(&tree).unwrap();
    }
}
