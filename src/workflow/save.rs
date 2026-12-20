#[cfg(unix)]
use std::ffi::{CStr, CString};
use std::fs::File;
#[cfg(unix)]
use std::fs::Metadata;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use anyhow::bail;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::catalog::MAX_SCRIPT_BYTES;

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Source {
    task_id: String,
    basename: String,
    sha256: String,
}

impl Source {
    pub(super) fn new(task_id: &str, basename: String, script: &str) -> Self {
        Self { task_id: task_id.into(), basename, sha256: digest(script.as_bytes()) }
    }

    #[cfg(unix)]
    pub(super) fn read(&self, base: &Path, run_id: &str, task_id: &str) -> Result<String> {
        ensure!(self.task_id == task_id && super::valid_run_id(run_id)
            && task_id.starts_with('w') && task_id[1..].len() == 8
            && task_id[1..].bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()), "Workflow script does not belong to this attempt");
        let stem = self.basename.strip_suffix(".js").context("Invalid workflow script name")?;
        let prefix = stem.strip_suffix(&format!("-{run_id}-{task_id}"))
            .or_else(|| stem.strip_suffix(&format!("-{run_id}"))).context("Workflow script does not belong to this run")?;
        ensure!(!prefix.is_empty() && prefix.len() <= 64
            && prefix.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')), "Invalid workflow script name");
        let dir = directory(base, false)?;
        let file = open_file(&dir, &CString::new(self.basename.as_bytes())?, libc::O_RDONLY, 0)?;
        let meta = owned_regular(&file)?;
        ensure!(meta.mode() & 0o077 == 0 && meta.len() <= MAX_SCRIPT_BYTES, "Workflow script is not private or is too large");
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_SCRIPT_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_SCRIPT_BYTES && digest(&bytes) == self.sha256, "Workflow script has changed since this attempt ran");
        Ok(String::from_utf8(bytes)?)
    }

    #[cfg(windows)]
    pub(super) fn read(&self, base: &Path, run_id: &str, task_id: &str) -> Result<String> {
        ensure!(self.task_id == task_id && super::valid_run_id(run_id)
            && task_id.starts_with('w') && task_id[1..].len() == 8
            && task_id[1..].bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()), "Workflow script does not belong to this attempt");
        let stem = self.basename.strip_suffix(".js").context("Invalid workflow script name")?;
        let prefix = stem.strip_suffix(&format!("-{run_id}-{task_id}"))
            .or_else(|| stem.strip_suffix(&format!("-{run_id}"))).context("Workflow script does not belong to this run")?;
        ensure!(!prefix.is_empty() && prefix.len() <= 64
            && prefix.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')), "Invalid workflow script name");
        let dir = directory(base, false)?;
        let file = crate::platform::at::open_child(&dir, std::ffi::OsStr::new(&self.basename))?;
        let meta = regular(&file)?;
        ensure!(meta.len() <= MAX_SCRIPT_BYTES, "Workflow script is not private or is too large");
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_SCRIPT_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_SCRIPT_BYTES && digest(&bytes) == self.sha256, "Workflow script has changed since this attempt ran");
        Ok(String::from_utf8(bytes)?)
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// Saved workflow scripts are opened and published beneath `/` with
// `openat`/`linkat`/`renameat`, checking owner and mode at each level. On
// Windows the walk goes by path, refusing a link or junction at any level,
// and publishes with a hard link (new) or a rename (confirmed replacement).

#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Scope {
    #[default]
    Project,
    User,
}

pub(crate) fn normalize(name: &str) -> String {
    let mut result = String::new();
    let mut separator = false;
    for ch in name.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_alphanumeric() {
            if separator { result.push('-'); }
            result.push(ch);
            separator = false;
        } else {
            separator = !result.is_empty();
        }
    }
    if result.is_empty() { result.push_str("workflow"); }
    result
}

impl Scope {
    fn target(self, cwd: &Path, filename: &str) -> Result<PathBuf> {
        let dir = match self {
            Self::User => crate::config::config_dir().join("workflows"),
            Self::Project => {
                ensure!(crate::config::project_config_root().is_none(),
                    "Project-scope workflow saves are unavailable in a session started with --project-config-root");
                ensure!(!beneath_connector_downloads(cwd),
                    "Project-scope workflows can't be saved in or beneath a connector-downloads folder. Use User scope instead.");
                let dir = super::catalog::project_save_dir(cwd);
                ensure!(!beneath_connector_downloads(&dir),
                    "Project-scope workflows can't be saved in or beneath a connector-downloads folder. Use User scope instead.");
                dir
            }
        };
        Ok(std::path::absolute(dir)?.join(format!("{filename}.js")))
    }
}

pub(super) fn beneath_connector_downloads(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str().to_str().is_some_and(|part| part.eq_ignore_ascii_case("connector-downloads")))
}

pub(crate) enum Saved {
    Written(PathBuf, String),
    Exists(Confirmation),
}

pub(crate) struct Confirmation {
    pub path: PathBuf,
    directory: (u64, u64),
    file: Stamp,
}

pub(crate) fn save(scope: Scope, cwd: &Path, name: &str, script: &str, confirmed: Option<Confirmation>) -> Result<Saved> {
    let name = name.trim();
    ensure!(!name.is_empty(), "Workflow name is required");
    let filename = normalize(name);
    ensure!(filename.len() <= 252, "Workflow name is too long");
    let target = scope.target(cwd, &filename)?;
    let rewrite = crate::config::growthbook_feature("tengu_radiant_hammock") != Some(serde_json::Value::Bool(false));
    let replacement = if name.bytes().any(|byte| byte.is_ascii_alphanumeric() || byte == b'@') || name.chars().any(char::is_whitespace) {
        &filename
    } else {
        name
    };
    let (script, metadata_name) = crate::workflow_metadata::rename_for_save(script, name, replacement, rewrite)?;
    ensure!(script.len() as u64 <= MAX_SCRIPT_BYTES, "Workflow script exceeds the size limit");
    match publish(&target, script.as_bytes(), confirmed)? {
        Some(confirmation) => Ok(Saved::Exists(confirmation)),
        None => {
            crate::listing_watch::invalidate();
            Ok(Saved::Written(target, metadata_name))
        }
    }
}

#[derive(PartialEq, Eq)]
struct Stamp {
    inode: (u64, u64),
    modified: (i64, i64),
    changed: (i64, i64),
    size: u64,
}

#[cfg(unix)]
fn publish(path: &Path, contents: &[u8], confirmed: Option<Confirmation>) -> Result<Option<Confirmation>> {
    let parent = path.parent().context("Workflow destination has no folder")?;
    if let Some(confirmed) = &confirmed {
        ensure!(confirmed.path == path, "Workflow destination changed. Press Enter to review it again.");
    }
    let dir = directory(parent, confirmed.is_none())?;
    let dir_meta = dir.metadata()?;
    let directory = (dir_meta.dev(), dir_meta.ino());
    let name = CString::new(path.file_name().context("Workflow destination needs a filename")?.as_bytes())?;
    if let Some(confirmed) = &confirmed {
        ensure!(confirmed.directory == directory, "Workflow destination folder changed. Press Enter to review it again.");
    } else if let Some(file) = stamp(&dir, &name)? {
        return Ok(Some(Confirmation { path: path.into(), directory, file }));
    }

    let temp = CString::new(format!(".workflow-{}.tmp", uuid::Uuid::new_v4()))?;
    let mut file = open_file(&dir, &temp, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600)?;
    let fd = dir.as_raw_fd();
    let result = (|| -> Result<Option<Confirmation>> {
        file.write_all(contents)?;
        file.sync_all()?;
        if let Some(confirmed) = confirmed {
            ensure!(stamp(&dir, &name)?.as_ref() == Some(&confirmed.file), "Workflow file changed. Press Enter to review it again.");
            if unsafe { libc::renameat(fd, temp.as_ptr(), fd, name.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error()).context("Could not replace workflow file");
            }
        } else if unsafe { libc::linkat(fd, temp.as_ptr(), fd, name.as_ptr(), 0) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::AlreadyExists {
                if let Some(file) = stamp(&dir, &name)? {
                    return Ok(Some(Confirmation { path: path.into(), directory, file }));
                }
            }
            return Err(error).context("Could not publish workflow file");
        }
        Ok(None)
    })();
    // renameat has already consumed the temp name on a successful replacement.
    if unsafe { libc::unlinkat(fd, temp.as_ptr(), 0) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound && result.is_ok() {
            return Err(error).context("Could not remove temporary workflow file");
        }
    }
    result
}

#[cfg(windows)]
fn publish(path: &Path, contents: &[u8], confirmed: Option<Confirmation>) -> Result<Option<Confirmation>> {
    use crate::platform::MetadataExt;
    let parent = path.parent().context("Workflow destination has no folder")?;
    if let Some(confirmed) = &confirmed {
        ensure!(confirmed.path == path, "Workflow destination changed. Press Enter to review it again.");
    }
    let dir = directory(parent, confirmed.is_none())?;
    let dir_stat = crate::platform::fstat(&dir)?;
    let directory = (dir_stat.dev(), dir_stat.ino());
    let name = path.file_name().context("Workflow destination needs a filename")?;
    if let Some(confirmed) = &confirmed {
        ensure!(confirmed.directory == directory, "Workflow destination folder changed. Press Enter to review it again.");
    } else if let Some(file) = stamp(&dir, name)? {
        return Ok(Some(Confirmation { path: path.into(), directory, file }));
    }
    let folder = crate::platform::at::path_of(&dir)?;
    let temp = folder.join(format!(".workflow-{}.tmp", uuid::Uuid::new_v4()));
    let target = folder.join(name);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
    let result = (|| -> Result<Option<Confirmation>> {
        file.write_all(contents)?;
        file.sync_all()?;
        if let Some(confirmed) = confirmed {
            ensure!(stamp(&dir, name)?.as_ref() == Some(&confirmed.file), "Workflow file changed. Press Enter to review it again.");
            std::fs::rename(&temp, &target).context("Could not replace workflow file")?;
        } else if let Err(error) = std::fs::hard_link(&temp, &target) {
            if error.kind() == io::ErrorKind::AlreadyExists {
                if let Some(file) = stamp(&dir, name)? {
                    return Ok(Some(Confirmation { path: path.into(), directory, file }));
                }
            }
            return Err(error).context("Could not publish workflow file");
        }
        Ok(None)
    })();
    drop(file);
    // The rename has already consumed the temp name on a replacement.
    if let Err(error) = std::fs::remove_file(&temp) {
        if error.kind() != io::ErrorKind::NotFound && result.is_ok() {
            return Err(error).context("Could not remove temporary workflow file");
        }
    }
    result
}

#[cfg(windows)]
fn stamp(dir: &File, name: &std::ffi::OsStr) -> Result<Option<Stamp>> {
    use crate::platform::MetadataExt;
    let file = match crate::platform::at::open_child(dir, name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Could not open existing workflow file without following links"),
    };
    let meta = regular(&file)?;
    Ok(Some(Stamp { inode: (meta.dev(), meta.ino()), modified: (meta.mtime(), meta.mtime_nsec()), changed: (meta.ctime(), meta.ctime_nsec()), size: meta.len() }))
}

#[cfg(windows)]
fn regular(file: &File) -> Result<crate::platform::Stat> {
    use crate::platform::MetadataExt;
    let meta = crate::platform::fstat(file)?;
    ensure!(meta.is_file() && meta.nlink() == 1, "Workflow file must be an owned, uniquely linked regular file");
    Ok(meta)
}

#[cfg(windows)]
fn directory(path: &Path, create: bool) -> Result<File> {
    let path = std::path::absolute(path)?;
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part);
        if !matches!(part, Component::Normal(_)) {
            continue;
        }
        let meta = match std::fs::symlink_metadata(&current) {
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                if let Err(error) = std::fs::create_dir(&current) {
                    if error.kind() != io::ErrorKind::AlreadyExists { return Err(error.into()); }
                }
                std::fs::symlink_metadata(&current)
            }
            meta => meta,
        }.with_context(|| format!("Could not open workflow folder {} without following links", path.display()))?;
        ensure!(meta.is_dir() && !meta.file_type().is_symlink(), "Could not open workflow folder {} without following links", path.display());
    }
    Ok(crate::platform::at::open_nofollow(&path)?)
}

#[cfg(unix)]
fn stamp(dir: &File, name: &CStr) -> Result<Option<Stamp>> {
    let file = match open_file(dir, name, libc::O_RDONLY, 0) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("Could not open existing workflow file without following links"),
    };
    let meta = owned_regular(&file)?;
    Ok(Some(Stamp { inode: (meta.dev(), meta.ino()), modified: (meta.mtime(), meta.mtime_nsec()),
        changed: (meta.ctime(), meta.ctime_nsec()), size: meta.len() }))
}

#[cfg(unix)]
fn owned_regular(file: &File) -> Result<Metadata> {
    let meta = file.metadata()?;
    ensure!(meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.nlink() == 1 && meta.mode() & 0o022 == 0,
        "Workflow file must be an owned, uniquely linked regular file");
    Ok(meta)
}

#[cfg(unix)]
fn directory(path: &Path, create: bool) -> Result<File> {
    let path = std::path::absolute(path)?;
    let mut dir = File::open("/")?;
    let uid = unsafe { libc::geteuid() };
    for part in path.components() {
        let name = match part {
            Component::RootDir => continue,
            Component::Normal(name) => CString::new(name.as_bytes())?,
            _ => bail!("Invalid workflow directory"),
        };
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        let child = match open_file(&dir, &name, flags, 0) {
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::AlreadyExists { return Err(error.into()); }
                }
                open_file(&dir, &name, flags, 0)
            }
            child => child,
        }.with_context(|| format!("Could not open workflow folder {} without following links", path.display()))?;
        let meta = child.metadata()?;
        // A folder of ours may be group-writable (a project or `~/.claude`
        // made under a umask of 002, as the reference leaves it); root's must
        // be closed or sticky; anyone else's is refused.
        ensure!(meta.uid() == uid || (meta.uid() == 0 && (meta.mode() & 0o022 == 0 || meta.mode() & 0o1000 != 0)),
            "Workflow directory has an untrusted ancestor");
        dir = child;
    }
    ensure!(dir.metadata()?.uid() == uid, "Workflow directory is not owned by the current user");
    Ok(dir)
}

#[cfg(unix)]
fn open_file(dir: &File, name: &CStr, flags: i32, mode: libc::c_int) -> io::Result<File> {
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC, mode) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(super) fn open_catalog_dir(path: &Path) -> Result<File> {
    directory(path, false)
}

#[cfg(windows)]
pub(super) fn open_catalog_dir(path: &Path) -> Result<File> {
    directory(path, false)
}

#[cfg(unix)]
pub(super) fn read_catalog_script(dir: &File, basename: &std::ffi::OsStr) -> Option<String> {
    let file = open_file(dir, &CString::new(basename.as_bytes()).ok()?, libc::O_RDONLY, 0).ok()?;
    let meta = owned_regular(&file).ok()?;
    if meta.len() > MAX_SCRIPT_BYTES { return None; }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_SCRIPT_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_SCRIPT_BYTES { return None; }
    Some(String::from_utf8(bytes).ok()?.replace("\r\n", "\n"))
}

#[cfg(windows)]
pub(super) fn read_catalog_script(dir: &File, basename: &std::ffi::OsStr) -> Option<String> {
    let file = crate::platform::at::open_child(dir, basename).ok()?;
    let meta = regular(&file).ok()?;
    if meta.len() > MAX_SCRIPT_BYTES { return None; }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_SCRIPT_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_SCRIPT_BYTES { return None; }
    Some(String::from_utf8(bytes).ok()?.replace("\r\n", "\n"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = crate::platform::canonicalize(&std::env::temp_dir()).unwrap().join(format!("workflow-save-{}", uuid::Uuid::new_v4()));
            directory(&root, true).unwrap();
            Self(root)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    // A project folder made under a umask of 002 (0775) takes a saved
    // workflow; it keeps its mode.
    #[test]
    fn a_group_writable_project_folder_takes_a_saved_workflow() {
        use std::os::unix::fs::PermissionsExt;
        let root = Fixture::new();
        let project = root.0.join("project");
        fs::create_dir(&project).unwrap();
        fs::set_permissions(&project, fs::Permissions::from_mode(0o775)).unwrap();
        let path = project.join(".claude/workflows/review.js");
        assert!(publish(&path, b"first", None).unwrap().is_none());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(fs::metadata(&project).unwrap().mode() & 0o777, 0o775);
    }

    #[test]
    fn replacement_requires_the_same_confirmed_file_and_directory() {
        let root = Fixture::new();
        let path = root.0.join("workflows/review.js");
        assert!(publish(&path, b"first", None).unwrap().is_none());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777, 0o700);
        let confirmation = publish(&path, b"second", None).unwrap().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        fs::write(&path, b"edited by user").unwrap();
        assert!(publish(&path, b"second", Some(confirmation)).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"edited by user");

        let confirmation = publish(&path, b"second", None).unwrap().unwrap();
        let old_dir = root.0.join("old");
        fs::rename(path.parent().unwrap(), &old_dir).unwrap();
        publish(&path, b"sibling", None).unwrap();
        assert!(publish(&path, b"second", Some(confirmation)).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"sibling");
        assert_eq!(fs::read(old_dir.join("review.js")).unwrap(), b"edited by user");

        let confirmation = publish(&path, b"second", None).unwrap().unwrap();
        assert!(publish(&path, b"second", Some(confirmation)).unwrap().is_none());
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn source_binding_refuses_other_attempts_links_and_modified_bytes() {
        let root = Fixture::new();
        let dir = root.0.join("scripts");
        let name = "review-wf_fixture00-w00000xyz.js";
        let good = "export const meta = {name:'review', description:'Check notes'};\nreturn 1;";
        let path = dir.join(name);
        publish(&path, good.as_bytes(), None).unwrap();
        let source = Source::new("w00000xyz", name.into(), good);
        assert_eq!(source.read(&dir, "wf_fixture00", "w00000xyz").unwrap(), good);
        assert!(source.read(&dir, "wf_fixture00", "w00000abc").is_err());
        assert!(source.read(&dir, "wf_another00", "w00000xyz").is_err());
        let hard_link = root.0.join("hard-link");
        fs::hard_link(&path, &hard_link).unwrap();
        assert!(source.read(&dir, "wf_fixture00", "w00000xyz").is_err());
        assert!(publish(&path, good.as_bytes(), None).is_err());
        fs::remove_file(hard_link).unwrap();
        fs::write(&path, "replaced").unwrap();
        assert!(source.read(&dir, "wf_fixture00", "w00000xyz").is_err());

        let foreign = root.0.join("other-folders");
        symlink(&dir, &foreign).unwrap();
        assert!(publish(&foreign.join("untouched.js"), b"unwanted", None).is_err());
        assert!(source.read(&foreign, "wf_fixture00", "w00000xyz").is_err());
        let target = root.0.join("link.js");
        symlink(&path, &target).unwrap();
        assert!(publish(&target, b"unwanted", None).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"replaced");
    }

    #[test]
    fn save_renames_only_the_metadata_name_and_blocks_connector_scope() {
        let root = Fixture::new();
        let connector = root.0.join("connector-downloads/sub");
        let script = "// source\nexport const meta = { description:'Check notes', 'name': /* keep */ 'review', nested:{name:'review'} };\nreturn 'review';";
        assert!(save(Scope::Project, &connector, "Review Notes", script, None).is_err());
        assert!(!connector.exists());
        let (renamed, name) = crate::workflow_metadata::rename_for_save(script, "Review Notes", "review-notes", true).unwrap();
        assert_eq!(renamed, script.replacen("/* keep */ 'review'", r#"/* keep */ "review-notes""#, 1));
        assert_eq!(name, "review-notes");
        let (unchanged, name) = crate::workflow_metadata::rename_for_save(script, "Review Notes", "review-notes", false).unwrap();
        assert_eq!(unchanged, script);
        assert_eq!(name, "review");
        assert_eq!(normalize("  My///Review _ Notes!  "), "my-review-notes");
    }
}
