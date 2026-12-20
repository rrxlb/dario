use std::collections::HashMap;
#[cfg(unix)]
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
const ANCESTOR_ACCESS: libc::c_int = libc::O_SEARCH;
#[cfg(any(target_os = "linux", target_os = "android"))]
const ANCESTOR_ACCESS: libc::c_int = libc::O_PATH;

use anyhow::{bail, Context, Result};
use base64::Engine as _;

use crate::api::ContentBlock;
use crate::transcript::InputContent;

pub struct ImageArtifact {
    pub id: u64,
    pub path: Option<PathBuf>,
    pub media_type: Option<&'static str>,
}

// The next ID is reserved before I/O, so failed writes cannot cause reuse.
static NEXT: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static SESSION_LOCKS: LazyLock<Mutex<HashMap<PathBuf, (String, File)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn temp_root() -> PathBuf {
    if cfg!(windows) {
        // No `/tmp` on Windows: `CLAUDE_CODE_TMPDIR`, else `%TEMP%`.
        return crate::platform::temp_base();
    }
    std::env::var_os("CLAUDE_CODE_TMPDIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn materialize(content: &InputContent, cwd: &Path, session_id: &str, floor: u64) -> Result<Vec<ImageArtifact>> {
    materialize_at(content, cwd, session_id, floor, &temp_root())
}

pub enum InputImage {
    Store(Vec<u8>),
    Reference,
    Skip,
}

pub fn materialize_images(images: &[InputImage], cwd: &Path, session_id: &str, floor: u64) -> Result<Vec<Option<ImageArtifact>>> {
    materialize_images_at(images, cwd, session_id, floor, &temp_root())
}

pub fn release_session(session_id: &str) -> Result<()> {
    let session = uuid::Uuid::parse_str(session_id).context("Invalid image session ID")?.to_string();
    let _next = NEXT.lock().map_err(|_| anyhow::anyhow!("Image ID lock poisoned"))?;
    let mut locks = SESSION_LOCKS.lock().map_err(|_| anyhow::anyhow!("Image session lock poisoned"))?;
    locks.retain(|_, (owner, _)| owner != &session);
    Ok(())
}

#[cfg(unix)]
pub fn store_pasted(cwd: &Path, session_id: &str, id: u64, data: &str) -> Result<PathBuf> {
    uuid::Uuid::parse_str(session_id).context("Invalid image session ID")?;
    let (dir, path) = image_directory(&temp_root(), cwd, session_id)?;
    let extension = stored_format(&base64_prefix(data)?).0;
    let name = CString::new(format!("{id}.{extension}"))?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            return Err(error).context("Could not replace stored image");
        }
    }
    let mut created = Vec::new();
    store_image(&dir, &path, id, data, &mut created)
        .map(|(stored, _)| stored)
}

#[cfg(windows)]
pub fn store_pasted(cwd: &Path, session_id: &str, id: u64, data: &str) -> Result<PathBuf> {
    uuid::Uuid::parse_str(session_id).context("Invalid image session ID")?;
    let (_lock, path) = windows::image_directory(&temp_root(), cwd, session_id)?;
    let extension = stored_format(&base64_prefix(data)?).0;
    match std::fs::remove_file(path.join(format!("{id}.{extension}"))) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("Could not replace stored image"),
    }
    let mut created = Vec::new();
    windows::store_bytes(&path, id, &decode_image(data)?, &mut created).map(|(stored, _)| stored)
}

fn materialize_at(content: &InputContent, cwd: &Path, session_id: &str, floor: u64, root: &Path) -> Result<Vec<ImageArtifact>> {
    let mut images = Vec::new();
    if let InputContent::Blocks(blocks) = content {
        for block in blocks {
            let ContentBlock::Image { source, .. } = block else { continue };
            images.push(match source.get("type").and_then(|value| value.as_str()) {
                Some("base64") => {
                    let data = source.get("data").and_then(|value| value.as_str()).context("Missing base64 image data")?;
                    InputImage::Store(decode_image(data)?)
                }
                _ => InputImage::Reference,
            });
        }
    }
    Ok(materialize_images_at(&images, cwd, session_id, floor, root)?.into_iter().flatten().collect())
}

#[cfg(unix)]
fn materialize_images_at(images: &[InputImage], cwd: &Path, session_id: &str, floor: u64, root: &Path) -> Result<Vec<Option<ImageArtifact>>> {
    let count = u64::try_from(images.iter().filter(|image| !matches!(image, InputImage::Skip)).count())?;
    if count == 0 { return Ok(images.iter().map(|_| None).collect()); }
    let session = uuid::Uuid::parse_str(session_id).context("Invalid image session ID")?;
    let (dir, path) = image_directory(root, cwd, session_id)?;
    // Keep the allocation and publication under one process-wide lock.
    let mut next = NEXT.lock().map_err(|_| anyhow::anyhow!("Image ID lock poisoned"))?;
    let mut locks = SESSION_LOCKS.lock().map_err(|_| anyhow::anyhow!("Image session lock poisoned"))?;
    let acquired = if let Some((owner, held)) = locks.get(&path) {
        let original = held.metadata()?;
        let current = dir.metadata()?;
        if owner != &session.to_string() || original.dev() != current.dev() || original.ino() != current.ino() {
            bail!("Image session directory changed while locked");
        }
        false
    } else {
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error()).context("Image session is already in use");
        }
        locks.insert(path.clone(), (session.to_string(), dir.try_clone()?));
        true
    };
    let result = (|| -> Result<Vec<Option<ImageArtifact>>> {
    let existing_floor = existing_id_floor(&dir)?;
    let value = next.entry(session.to_string()).or_insert(1);
    let first = (*value).max(floor).max(existing_floor).max(1);
    *value = first.checked_add(count).context("Image ID overflow")?;
    let mut created: Vec<(CString, File)> = Vec::new();
    let result = (|| -> Result<Vec<Option<ImageArtifact>>> {
        let mut artifacts = Vec::new();
        let mut id = first;
        for image in images {
            artifacts.push(match image {
                InputImage::Skip => None,
                InputImage::Reference => {
                    let artifact = ImageArtifact { id, path: None, media_type: None };
                    id += 1;
                    Some(artifact)
                }
                InputImage::Store(bytes) => {
                    let (stored, media_type) = store_bytes(&dir, &path, id, bytes, &mut created)?;
                    let artifact = ImageArtifact { id, path: Some(stored), media_type: Some(media_type) };
                    id += 1;
                    Some(artifact)
                }
            });
        }
        Ok(artifacts)
    })();
    let result = match result {
        Ok(artifacts) => Ok(artifacts),
        Err(mut error) => {
            for (name, file) in created.iter().rev() {
                if let Err(cleanup) = unlink_owned(&dir, name, file) {
                    error = error.context(format!("Could not roll back image artifact: {cleanup:#}"));
                }
            }
            Err(error)
        }
    };
    result
    })();
    if result.is_err() && acquired { locks.remove(&path); }
    result
}

#[cfg(windows)]
fn materialize_images_at(images: &[InputImage], cwd: &Path, session_id: &str, floor: u64, root: &Path) -> Result<Vec<Option<ImageArtifact>>> {
    let count = u64::try_from(images.iter().filter(|image| !matches!(image, InputImage::Skip)).count())?;
    if count == 0 { return Ok(images.iter().map(|_| None).collect()); }
    let session = uuid::Uuid::parse_str(session_id).context("Invalid image session ID")?;
    let (lock, path) = windows::image_directory(root, cwd, session_id)?;
    let mut next = NEXT.lock().map_err(|_| anyhow::anyhow!("Image ID lock poisoned"))?;
    let mut locks = SESSION_LOCKS.lock().map_err(|_| anyhow::anyhow!("Image session lock poisoned"))?;
    let acquired = if let Some((owner, held)) = locks.get(&path) {
        if owner != &session.to_string() || crate::platform::file_identity(held)? != crate::platform::file_identity(&lock)? {
            bail!("Image session directory changed while locked");
        }
        false
    } else {
        lock.try_lock().map_err(|error| anyhow::anyhow!("{error}")).context("Image session is already in use")?;
        locks.insert(path.clone(), (session.to_string(), lock));
        true
    };
    let result = (|| -> Result<Vec<Option<ImageArtifact>>> {
        let existing_floor = windows::existing_id_floor(&path)?;
        let value = next.entry(session.to_string()).or_insert(1);
        let first = (*value).max(floor).max(existing_floor).max(1);
        *value = first.checked_add(count).context("Image ID overflow")?;
        let mut created: Vec<(PathBuf, File)> = Vec::new();
        let mut artifacts = Vec::new();
        let mut id = first;
        let stored = (|| -> Result<()> {
            for image in images {
                artifacts.push(match image {
                    InputImage::Skip => None,
                    InputImage::Reference => {
                        id += 1;
                        Some(ImageArtifact { id: id - 1, path: None, media_type: None })
                    }
                    InputImage::Store(bytes) => {
                        let (stored, media_type) = windows::store_bytes(&path, id, bytes, &mut created)?;
                        id += 1;
                        Some(ImageArtifact { id: id - 1, path: Some(stored), media_type: Some(media_type) })
                    }
                });
            }
            Ok(())
        })();
        match stored {
            Ok(()) => Ok(artifacts),
            Err(mut error) => {
                for (file_path, file) in created.iter().rev() {
                    if let Err(cleanup) = windows::unlink_owned(file_path, file) {
                        error = error.context(format!("Could not roll back image artifact: {cleanup:#}"));
                    }
                }
                Err(error)
            }
        }
    })();
    if result.is_err() && acquired { locks.remove(&path); }
    result
}

pub fn decode_image(data: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(data).context("Could not decode or write image")
}

#[cfg(unix)]
fn store_image(dir: &File, path: &Path, id: u64, data: &str, created: &mut Vec<(CString, File)>) -> Result<(PathBuf, &'static str)> {
    store_bytes(dir, path, id, &decode_image(data)?, created)
}

#[cfg(unix)]
fn store_bytes(dir: &File, path: &Path, id: u64, bytes: &[u8], created: &mut Vec<(CString, File)>) -> Result<(PathBuf, &'static str)> {
    let temporary = CString::new(format!(".image-{}", uuid::Uuid::new_v4()))?;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), temporary.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600) };
    if fd < 0 { return Err(io::Error::last_os_error()).context("Could not create temporary image"); }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let result = (|| -> Result<(PathBuf, &'static str)> {
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
            bail!("Temporary image is not a private owned regular file");
        }
        file.write_all(bytes).context("Could not decode or write image")?;
        let (extension, media_type) = stored_format(&bytes[..bytes.len().min(12)]);
        let filename = format!("{id}.{extension}");
        let name = CString::new(filename.as_bytes())?;
        let held = file.try_clone()?;
        if unsafe { libc::linkat(dir.as_raw_fd(), temporary.as_ptr(), dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error()).context("Could not publish image artifact");
        }
        created.push((name, held));
        Ok((path.join(filename), media_type))
    })();
    let cleanup = unlink_owned(dir, &temporary, &file);
    match (result, cleanup) {
        (Ok(path), Ok(())) => Ok(path),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error).context("Could not remove temporary image"),
        (Err(error), Err(cleanup)) => Err(error.context(format!("Could not remove temporary image: {cleanup}"))),
    }
}

#[cfg(unix)]
fn unlink_owned(dir: &File, name: &std::ffi::CStr, file: &File) -> Result<()> {
    let held = file.metadata()?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), stat.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error()).context("Could not inspect image for cleanup");
    }
    let stat = unsafe { stat.assume_init() };
    if stat.st_dev as u64 != held.dev() || stat.st_ino as u64 != held.ino() || stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        bail!("Image changed before cleanup");
    }
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error()).context("Could not unlink image");
    }
    Ok(())
}

fn stored_format(prefix: &[u8]) -> (&'static str, &'static str) {
    recognized_image_format(prefix)
        .map(|(_, extension, media_type)| (extension, media_type))
        .unwrap_or(("png", "image/png"))
}

fn base64_prefix(data: &str) -> Result<Vec<u8>> {
    let mut decoder = base64::read::DecoderReader::new(data.as_bytes(), &base64::engine::general_purpose::STANDARD);
    let mut prefix = [0u8; 12];
    let mut size = 0;
    while size < prefix.len() {
        let count = decoder.read(&mut prefix[size..]).context("Invalid base64 image prefix")?;
        if count == 0 { break; }
        size += count;
    }
    Ok(prefix[..size].to_vec())
}

pub fn recognized_base64_media_type(data: &str) -> Option<&'static str> {
    let prefix = base64_prefix(data).ok()?;
    recognized_image_format(&prefix).map(|(_, _, media_type)| media_type)
}

pub(crate) fn sniff_media_type(data: &str) -> Result<&'static str> {
    image_format(&base64_prefix(data)?).map(|(_, _, media_type)| media_type)
}

fn image_format(bytes: &[u8]) -> Result<(image::ImageFormat, &'static str, &'static str)> {
    recognized_image_format(bytes).context("Unsupported or malformed image signature")
}

fn recognized_image_format(bytes: &[u8]) -> Option<(image::ImageFormat, &'static str, &'static str)> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some((image::ImageFormat::Png, "png", "image/png"))
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some((image::ImageFormat::Gif, "gif", "image/gif"))
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some((image::ImageFormat::Jpeg, "jpg", "image/jpeg"))
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some((image::ImageFormat::WebP, "webp", "image/webp"))
    } else {
        None
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
unsafe fn errno_location() -> *mut libc::c_int { libc::__error() }
#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe fn errno_location() -> *mut libc::c_int { libc::__errno_location() }

#[cfg(unix)]
fn existing_id_floor(dir: &File) -> Result<u64> {
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c".".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 { return Err(io::Error::last_os_error().into()); }
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        unsafe { libc::close(fd); }
        return Err(error.into());
    }
    let result = (|| -> Result<u64> {
        let mut floor = 1u64;
        loop {
            unsafe { *errno_location() = 0; }
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                if crate::platform::errno(&error) != Some(0) { return Err(error.into()); }
                break;
            }
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
            let Some((number, extension)) = name.to_str().ok().and_then(|name| name.split_once('.')) else { continue };
            if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) || extension.is_empty() { continue; }
            let id = number.parse::<u64>().context("Existing image ID overflow")?;
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), stat.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                return Err(io::Error::last_os_error()).context("Could not inspect existing image");
            }
            let stat = unsafe { stat.assume_init() };
            if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_uid != unsafe { libc::geteuid() }
                || stat.st_nlink != 1 || stat.st_mode & 0o077 != 0 {
                bail!("Existing image is not a private owned regular file");
            }
            floor = floor.max(id.checked_add(1).context("Existing image ID overflow")?);
        }
        Ok(floor)
    })();
    let close = unsafe { libc::closedir(stream) };
    if close != 0 {
        let error = io::Error::last_os_error();
        return match result {
            Ok(_) => Err(error).context("Could not close image directory"),
            Err(cause) => Err(cause.context(format!("Could not close image directory: {error}"))),
        };
    }
    result
}

fn encode_project_path(cwd: &Path) -> Result<String> {
    cwd.to_str().context("Image project path is not UTF-8")?;
    let encoded = crate::config::encode_project_path(cwd);
    if encoded.is_empty() { bail!("Empty image project path"); }
    Ok(encoded)
}

#[cfg(unix)]
fn component(name: &OsStr) -> Result<CString> {
    Ok(CString::new(name.as_bytes()).context("Invalid image path component")?)
}

/// How a folder on the way to the images is made and checked.
#[cfg(unix)]
#[derive(Clone, Copy, PartialEq)]
enum Folder {
    /// The per-user temp root: 0700, and closed to 0700 again when it is
    /// ours and open, as the reference does (2.1.337 @325677758).
    TempRoot,
    /// The project and session folders, shared with the task output: the
    /// default mode, as the reference makes them (0775 under a umask of 002).
    Shared,
    /// The `images` folder this store owns: 0700, refused once opened up.
    Private,
}

#[cfg(unix)]
fn open_child(parent: &File, name: &OsStr, folder: Folder) -> Result<File> {
    let name = component(name)?;
    let mode = if folder == Folder::Shared { 0o777 } else { 0o700 };
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists { return Err(error.into()); }
    }
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 { return Err(io::Error::last_os_error().into()); }
    let dir = unsafe { File::from_raw_fd(fd) };
    let meta = dir.metadata()?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || (folder == Folder::Private && meta.mode() & 0o077 != 0) {
        bail!("Image directory is not private and owned");
    }
    if folder == Folder::TempRoot && meta.mode() & 0o777 != 0o700 && unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(dir)
}

#[cfg(unix)]
fn image_directory(root: &Path, cwd: &Path, session: &str) -> Result<(File, PathBuf)> {
    let root = crate::platform::canonicalize(&root).context("Could not resolve temporary root")?;
    root.to_str().context("Temporary image root is not UTF-8")?;
    let flags = ANCESTOR_ACCESS | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c"/".as_ptr(), flags) };
    if fd < 0 { return Err(io::Error::last_os_error().into()); }
    let mut dir = unsafe { File::from_raw_fd(fd) };
    for part in root.components() {
        let name = match part { Component::RootDir => continue, Component::Normal(name) => component(name)?, _ => bail!("Invalid temporary root") };
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 { return Err(io::Error::last_os_error().into()); }
        let child = unsafe { File::from_raw_fd(fd) };
        let meta = child.metadata()?;
        // A folder of ours may be group-writable (a temp folder made under a
        // umask of 002); root's must be closed or sticky; anyone else's is refused.
        let trusted = meta.uid() == unsafe { libc::geteuid() }
            || (meta.uid() == 0 && (meta.mode() & 0o022 == 0 || meta.mode() & 0o1000 != 0));
        if !meta.is_dir() || !trusted { bail!("Temporary root has an untrusted ancestor"); }
        dir = child;
    }
    let parts = [
        (format!("claude-{}", unsafe { libc::geteuid() }), Folder::TempRoot),
        (encode_project_path(cwd)?, Folder::Shared),
        (session.to_string(), Folder::Shared),
        ("images".to_string(), Folder::Private),
    ];
    let mut path = root;
    for (part, folder) in parts {
        dir = open_child(&dir, OsStr::new(&part), folder)?;
        path.push(part);
    }
    Ok((dir, path))
}

#[cfg(windows)]
mod windows {
    use super::*;

    fn real_dir(path: &Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(path).with_context(|| format!("Could not inspect {}", path.display()))?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            bail!("Image directory is not a real folder: {}", path.display());
        }
        Ok(())
    }

    pub(super) fn image_directory(root: &Path, cwd: &Path, session: &str) -> Result<(File, PathBuf)> {
        let root = dunce_canonical(root)?;
        root.to_str().context("Temporary image root is not UTF-8")?;
        real_dir(&root)?;
        let parts = [format!("claude-{}", crate::platform::getuid().unwrap_or(0)), encode_project_path(cwd)?, session.to_string(), "images".to_string()];
        let mut path = root;
        for part in parts {
            path.push(part);
            if let Err(error) = std::fs::create_dir(&path) {
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error).context("Could not create image directory");
                }
            }
            real_dir(&path)?;
        }
        let lock = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path.join(".session.lock")).context("Could not open image session lock")?;
        Ok((lock, path))
    }

    fn dunce_canonical(path: &Path) -> Result<PathBuf> {
        let canonical = crate::platform::canonicalize(&path).context("Could not resolve temporary root")?;
        let text = canonical.to_string_lossy();
        Ok(PathBuf::from(crate::platform::path_cmp::strip_verbatim(&text)))
    }

    pub(super) fn store_bytes(dir: &Path, id: u64, bytes: &[u8], created: &mut Vec<(PathBuf, File)>) -> Result<(PathBuf, &'static str)> {
        let temporary = dir.join(format!(".image-{}", uuid::Uuid::new_v4()));
        let mut file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&temporary).context("Could not create temporary image")?;
        let result = (|| -> Result<(PathBuf, &'static str)> {
            file.write_all(bytes).context("Could not decode or write image")?;
            let (extension, media_type) = stored_format(&bytes[..bytes.len().min(12)]);
            let stored = dir.join(format!("{id}.{extension}"));
            std::fs::hard_link(&temporary, &stored).context("Could not publish image artifact")?;
            created.push((stored.clone(), file.try_clone()?));
            Ok((stored, media_type))
        })();
        let cleanup = unlink_owned(&temporary, &file);
        match (result, cleanup) {
            (Ok(path), Ok(())) => Ok(path),
            (Err(error), Ok(())) => Err(error),
            (Ok(_), Err(error)) => Err(error).context("Could not remove temporary image"),
            (Err(error), Err(cleanup)) => Err(error.context(format!("Could not remove temporary image: {cleanup}"))),
        }
    }

    pub(super) fn unlink_owned(path: &Path, file: &File) -> Result<()> {
        if crate::platform::link_identity(path).context("Could not inspect image for cleanup")? != crate::platform::file_identity(file)? {
            bail!("Image changed before cleanup");
        }
        std::fs::remove_file(path).context("Could not unlink image")
    }

    pub(super) fn existing_id_floor(dir: &Path) -> Result<u64> {
        let mut floor = 1u64;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some((number, extension)) = name.to_str().and_then(|name| name.split_once('.')) else { continue };
            if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) || extension.is_empty() { continue; }
            let id = number.parse::<u64>().context("Existing image ID overflow")?;
            if !entry.file_type()?.is_file() {
                bail!("Existing image is not a regular file");
            }
            floor = floor.max(id.checked_add(1).context("Existing image ID overflow")?);
        }
        Ok(floor)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use serde_json::json;

    const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/aXkAAAAASUVORK5CYII=";

    fn root() -> PathBuf {
        let path = crate::platform::canonicalize(&std::env::temp_dir()).unwrap().join(format!("image-store-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    fn image(source: serde_json::Value) -> ContentBlock {
        ContentBlock::Image { source, fields: Default::default() }
    }
    fn base64_image() -> ContentBlock { image(json!({"type":"base64","media_type":"image/gif","data":PNG})) }

    #[test]
    fn stores_original_bytes_and_allocates_all_image_ids() {
        let root = root();
        let session = uuid::Uuid::new_v4().to_string();
        let content = InputContent::Blocks(vec![base64_image(), image(json!({"type":"url","url":"https://example.test/a"})), base64_image()]);
        let result = materialize_at(&content, Path::new("/project"), &session, 4, &root).unwrap();
        assert_eq!(result.iter().map(|a| a.id).collect::<Vec<_>>(), vec![4, 5, 6]);
        assert!(result[1].path.is_none());
        assert_eq!(result[1].media_type, None);
        for artifact in [&result[0], &result[2]] {
            let path = artifact.path.as_ref().unwrap();
            assert_eq!(artifact.media_type, Some("image/png"));
            assert_eq!(path.extension().unwrap(), "png");
            assert_eq!(std::fs::read(path).unwrap(), base64::engine::general_purpose::STANDARD.decode(PNG).unwrap());
            assert_eq!(std::fs::metadata(path).unwrap().mode() & 0o777, 0o600);
        }
        let next = materialize_at(&content, Path::new("/project"), &session, 1, &root).unwrap();
        assert_eq!(next[0].id, 7);
        std::fs::remove_dir_all(root).unwrap();
    }

    // A temp folder of ours made under a umask of 002 is a trusted ancestor;
    // the per-user root is closed to 0700, the project and session folders get
    // the default mode as in the reference, and `images` stays private.
    #[test]
    fn a_group_writable_temp_folder_of_ours_takes_images() {
        let root = root();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o775)).unwrap();
        let uid = unsafe { libc::geteuid() };
        let temp = root.join(format!("claude-{uid}"));
        std::fs::create_dir(&temp).unwrap();
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o775)).unwrap();
        let session = uuid::Uuid::new_v4().to_string();
        let (_, dir) = image_directory(&root, Path::new("/project"), &session).unwrap();
        let mode = |path: &Path| std::fs::symlink_metadata(path).unwrap().mode() & 0o777;
        std::fs::create_dir(root.join("default")).unwrap();
        let default = mode(&root.join("default"));
        assert_eq!(mode(&temp), 0o700);
        assert_eq!(mode(dir.parent().unwrap()), default);
        assert_eq!(mode(dir.parent().unwrap().parent().unwrap()), default);
        assert_eq!(mode(&dir), 0o700);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(image_directory(&root, Path::new("/project"), &session).is_err(), "the images folder stays private");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refused_images_take_no_id_and_keep_the_alignment() {
        let root = root();
        let session = uuid::Uuid::new_v4().to_string();
        let images = [InputImage::Store(b"first".to_vec()), InputImage::Skip,
                      InputImage::Reference, InputImage::Store(b"last".to_vec())];
        let result = materialize_images_at(&images, Path::new("/project"), &session, 3, &root).unwrap();
        let ids: Vec<_> = result.iter().map(|artifact| artifact.as_ref().map(|artifact| artifact.id)).collect();
        assert_eq!(ids, vec![Some(3), None, Some(4), Some(5)]);
        assert!(result[0].as_ref().unwrap().path.is_some());
        assert!(result[2].as_ref().unwrap().path.is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_non_utf8_temporary_root_before_creating_artifacts() {
        use std::os::unix::ffi::OsStringExt;
        let root = root();
        let non_utf8 = root.join(std::ffi::OsString::from_vec(vec![b'x', 0xff]));
        let session = uuid::Uuid::new_v4().to_string();
        let content = InputContent::Blocks(vec![base64_image()]);
        assert!(materialize_at(&content, Path::new("/project"), &session, 1, &non_utf8).is_err());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_batch_rolls_back_its_images() {
        let root = root();
        let session = uuid::Uuid::new_v4().to_string();
        let (_, dir) = image_directory(&root, Path::new("/project"), &session).unwrap();
        let content = InputContent::Blocks(vec![base64_image(), image(json!({"type":"base64","data":"invalid"}))]);
        assert!(materialize_at(&content, Path::new("/project"), &session, 1, &root).is_err());
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn releasing_session_preserves_other_session_locks() {
        let root = root();
        let first = uuid::Uuid::new_v4().to_string();
        let second = uuid::Uuid::new_v4().to_string();
        let content = InputContent::Blocks(vec![image(json!({"type":"url","url":"https://example.test/a"}))]);
        materialize_at(&content, Path::new("/project"), &first, 1, &root).unwrap();
        materialize_at(&content, Path::new("/project"), &second, 1, &root).unwrap();
        release_session(&first).unwrap();
        let locks = match SESSION_LOCKS.lock() { Ok(guard) => guard, Err(_) => panic!("Image session lock poisoned") };
        assert!(!locks.values().any(|(owner, _)| owner == &first));
        assert!(locks.values().any(|(owner, _)| owner == &second));
        drop(locks);
        release_session(&second).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_invalid_inputs_and_unsafe_directories() {
        let root = root();
        let content = InputContent::Blocks(vec![base64_image()]);
        assert!(materialize_at(&content, Path::new("/project"), "../escape", 1, &root).is_err());
        let bad = InputContent::Blocks(vec![image(json!({"type":"base64","data":"not base64"}))]);
        assert!(materialize_at(&bad, Path::new("/project"), &uuid::Uuid::new_v4().to_string(), 1, &root).is_err());
        let truncated = InputContent::Blocks(vec![image(json!({"type":"base64","data":"iVBORw0KGgo="}))]);
        let stored = materialize_at(&truncated, Path::new("/project"), &uuid::Uuid::new_v4().to_string(), 1, &root).unwrap();
        assert_eq!(stored[0].media_type, Some("image/png"));
        assert_eq!(std::fs::read(stored[0].path.as_ref().unwrap()).unwrap(), b"\x89PNG\r\n\x1a\n");
        std::fs::remove_dir_all(&root).unwrap();
        let root = self::root();
        let target = root.join("target");
        std::fs::create_dir(&target).unwrap();
        symlink(&target, root.join(format!("claude-{}", unsafe { libc::geteuid() }))).unwrap();
        assert!(materialize_at(&content, Path::new("/project"), &uuid::Uuid::new_v4().to_string(), 1, &root).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn project_encoding_uses_utf16_and_bounded_names() {
        assert_eq!(encode_project_path(Path::new("/a/😀")).unwrap(), "-a---");
        let long = format!("/{}", "a".repeat(201));
        let encoded = encode_project_path(Path::new(&long)).unwrap();
        assert_eq!(&encoded[..200], &format!("-{}", "a".repeat(199)));
        assert!(encoded.len() > 201 && encoded.len() <= 208);
        let segments = (0..12).map(|index| format!("segment_{index:02}_abcdefghij")).collect::<Vec<_>>().join("/");
        let encoded = encode_project_path(&Path::new("/private/tmp/longkey").join(segments)).unwrap();
        assert!(encoded.ends_with("-seg-hijcds"), "{encoded}");
    }

    #[test]
    fn concurrent_images_reserve_distinct_ids() {
        let root = root();
        let session = uuid::Uuid::new_v4().to_string();
        let threads: Vec<_> = (0..16).map(|_| {
            let session = session.clone();
            let root = root.clone();
            std::thread::spawn(move || {
                let content = InputContent::Blocks(vec![image(json!({"type":"url","url":"https://example.test/a"}))]);
                materialize_at(&content, Path::new("/project"), &session, 20, &root).unwrap()[0].id
            })
        }).collect();
        let mut ids: Vec<_> = threads.into_iter().map(|thread| thread.join().unwrap()).collect();
        ids.sort_unstable();
        assert_eq!(ids, (20..36).collect::<Vec<_>>());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_images_advance_restart_floor() {
        let root = root();
        let session = uuid::Uuid::new_v4().to_string();
        let (_, dir) = image_directory(&root, Path::new("/project"), &session).unwrap();
        let file = dir.join("42.png");
        std::fs::write(&file, b"previous").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let result = materialize_at(&InputContent::Blocks(vec![base64_image()]), Path::new("/project"), &session, 1, &root).unwrap();
        assert_eq!(result[0].id, 43);
        assert_eq!(std::fs::read(file).unwrap(), b"previous");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_artifact_is_never_overwritten() {
        let root = root();
        let session = uuid::Uuid::new_v4().to_string();
        let (_, dir) = image_directory(&root, Path::new("/project"), &session).unwrap();
        let file = dir.join("1.png");
        let target = root.join("existing");
        std::fs::write(&target, b"untouched").unwrap();
        std::fs::hard_link(&target, &file).unwrap();
        assert!(materialize_at(&InputContent::Blocks(vec![base64_image()]), Path::new("/project"), &session, 1, &root).is_err());
        assert_eq!(std::fs::read(file).unwrap(), b"untouched");
        std::fs::remove_dir_all(root).unwrap();
    }
}
