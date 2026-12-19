//! Open a private, regular, single-link file in the user profile.
//! Callers supply a fixed basename and choose their own locking semantics.
use crate::platform::MetadataExt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

pub(crate) fn open(dir: &Path, name: &str, write: bool) -> io::Result<File> {
    if !dir.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if write {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(dir)?;
    }
    let parent = fs::symlink_metadata(dir)?;
    if !parent.is_dir() || parent.is_symlink() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(unix)]
    if parent.uid() != crate::platform::getuid().unwrap_or(u32::MAX) || parent.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(write).create(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt};
        if parent.file_attributes() & 0x400 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = opts.open(dir.join(name))?;
    let m = file.metadata()?;
    if !m.is_file() || m.is_symlink() || crate::platform::fstat(&file)?.nlink() != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(unix)]
    if m.uid() != crate::platform::getuid().unwrap_or(u32::MAX) || m.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(windows)]
    if std::os::windows::fs::MetadataExt::file_attributes(&m) & 0x400 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}
