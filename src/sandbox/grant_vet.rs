use std::path::{Component, Path, PathBuf};

const MAX_HOPS: i32 = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Real {
    pub path: PathBuf,
    pub exists: bool,
    pub first_missing: Option<PathBuf>,
}

fn missing(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound || crate::platform::errno(error) == Some(libc::ENOTDIR)
}

pub(super) fn real(path: &Path) -> Option<Real> {
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path.to_path_buf();
    loop {
        match crate::platform::canonicalize(&cursor) {
            Ok(found) => {
                if rest.is_empty() {
                    return Some(Real { path: found, exists: true, first_missing: None });
                }
                let first_missing = Some(found.join(&rest[rest.len() - 1]));
                let mut full = found;
                full.extend(rest.iter().rev());
                return Some(Real { path: full, exists: false, first_missing });
            }
            Err(error) => {
                let parent = cursor.parent().filter(|parent| *parent != cursor)?.to_path_buf();
                if !missing(&error) {
                    return None;
                }
                rest.push(cursor.file_name()?.to_os_string());
                cursor = parent;
            }
        }
    }
}

pub(super) fn within(root: &Path, path: &Path, fold: bool) -> bool {
    let names = |path: &Path| path.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
        _ => None,
    }).collect::<Vec<_>>();
    let (root, path) = (names(root), names(path));
    root.len() <= path.len() && root.iter().zip(&path).all(|(a, b)| a == b || (fold && a.to_uppercase() == b.to_uppercase()))
}

fn link_target(base: Option<&Path>, target: &Path) -> Option<PathBuf> {
    let parts: Vec<Component> = target.components().collect();
    let dot_dot = |part: &Component| matches!(part, Component::ParentDir);
    if crate::platform::is_absolute(target) {
        if parts.iter().any(dot_dot) {
            return None;
        }
        return Some(parts.iter().filter(|part| !matches!(part, Component::CurDir)).collect());
    }
    let first = parts.iter().position(|part| matches!(part, Component::Normal(_)));
    if first.is_some_and(|first| parts[first..].iter().any(dot_dot)) {
        return None;
    }
    let mut out = base?.to_path_buf();
    for part in parts {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
            _ => {}
        }
    }
    Some(out)
}

pub(super) fn hop_folders(path: &Path, resolved: Option<&Path>) -> Option<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = Vec::new();
    let add = |out: &mut Vec<PathBuf>, path: PathBuf| {
        if !out.contains(&path) {
            out.push(path);
        }
    };
    if let Some(parent) = resolved.and_then(Path::parent) {
        add(&mut out, parent.to_path_buf());
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut pending = vec![path.to_path_buf()];
    let mut budget = MAX_HOPS;
    while let Some(start) = pending.pop() {
        if seen.contains(&start) {
            continue;
        }
        budget -= 1;
        if budget < 0 {
            return None;
        }
        seen.push(start.clone());
        let mut hop = start.clone();
        while let Some(folder) = hop.parent().map(Path::to_path_buf) {
            let target = match std::fs::read_link(&hop) {
                Ok(target) => Some(target),
                Err(error) if missing(&error) || error.kind() == std::io::ErrorKind::InvalidInput || crate::platform::errno(&error) == Some(libc::EINVAL) => None,
                Err(_) => return None,
            };
            let mut base = None;
            if hop == start || target.is_some() {
                add(&mut out, folder.clone());
                let found = real(&folder)?;
                add(&mut out, found.path.clone());
                if found.exists {
                    base = Some(found.path);
                }
            }
            if let Some(target) = target {
                pending.push(link_target(base.as_deref(), &target)?);
            }
            hop = folder;
        }
    }
    Some(out)
}

fn leads_away(spelling: &Path, real: &Real, given: &[PathBuf]) -> bool {
    let mac = cfg!(target_os = "macos");
    let text = spelling.to_string_lossy();
    let spelling = if text.len() > 1 { Path::new(text.trim_end_matches('/')) } else { spelling };
    let private = mac && (text.starts_with("/tmp/") || text.starts_with("/var/"));
    if within(spelling, &real.path, mac) || (private && within(&Path::new("/private").join(spelling.strip_prefix("/").unwrap_or(spelling)), &real.path, mac)) {
        if real.exists {
            return false;
        }
        return match std::fs::read_link(real.first_missing.as_deref().unwrap_or(spelling)) {
            Ok(_) => true,
            Err(error) => !(missing(&error) || crate::platform::errno(&error) == Some(libc::EINVAL)),
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        match std::fs::metadata(&real.path) {
            Ok(meta) if meta.file_type().is_socket() => return false,
            Ok(meta) if !meta.file_type().is_fifo() && !meta.file_type().is_char_device() => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    #[cfg(not(unix))]
    {
        if std::fs::metadata(&real.path).is_err() {
            return true;
        }
    }
    !given.iter().any(|grant| within(grant, &real.path, mac))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum List {
    AllowRead,
    AllowWrite,
}

impl List {
    pub(super) fn name(self) -> &'static str {
        match self {
            List::AllowRead => "allowRead",
            List::AllowWrite => "allowWrite",
        }
    }
}

const UNFOLLOWABLE: &str = "its link chain cannot be followed safely (a loop, an unreadable hop); a later config build re-admits it once it resolves";
const INTO_DENIED: &str = "it resolves into a denied read path outside its own spelling through a link a sandboxed command could have placed (grant the denied path itself to carve it out)";
const REPOINTABLE: &str = "it leads outside its own spelling, or to nothing yet, and a sandboxed command could re-point it (spell the grant by its real path)";

pub(super) fn withheld(list: List, spelling: &Path, writable: &[PathBuf], read_denies: &[PathBuf], given: &[PathBuf]) -> Option<&'static str> {
    let mac = cfg!(target_os = "macos");
    let Some(found) = real(spelling) else { return Some(UNFOLLOWABLE) };
    let folders = hop_folders(spelling, found.exists.then_some(found.path.as_path()));
    let plantable = folders.as_ref().is_none_or(|folders| folders.iter().any(|folder| writable.iter().any(|root| within(root, folder, true))));
    if !plantable {
        return None;
    }
    if !within(spelling, &found.path, mac) && read_denies.iter().any(|deny| within(deny, &found.path, true)) {
        return Some(INTO_DENIED);
    }
    if list == List::AllowWrite && crate::config::growthbook_safe_gate("tengu_vast_meteor", true) && leads_away(spelling, &found, given) {
        return Some(REPOINTABLE);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let base = crate::platform::canonicalize(std::env::temp_dir()).unwrap().join(format!("grant-vet-{name}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn a_link_target_is_read_as_the_sandbox_reads_it() {
        assert_eq!(link_target(Some(Path::new("/a/b")), Path::new("c/d")), Some(PathBuf::from("/a/b/c/d")));
        assert_eq!(link_target(Some(Path::new("/a/b")), Path::new("../c")), Some(PathBuf::from("/a/c")));
        assert_eq!(link_target(Some(Path::new("/a/b")), Path::new("c/../d")), None);
        assert_eq!(link_target(None, Path::new("c")), None);
        assert_eq!(link_target(None, Path::new("/x/./y")), Some(PathBuf::from("/x/y")));
        assert_eq!(link_target(None, Path::new("/x/../y")), None);
        assert!(within(Path::new("/a/B"), Path::new("/a/b/c"), true));
        assert!(!within(Path::new("/a/B"), Path::new("/a/b/c"), false));
        assert!(!within(Path::new("/a/b/c"), Path::new("/a/b"), true));
    }

    #[cfg(unix)]
    #[test]
    fn a_grant_through_a_link_in_a_writable_folder_to_elsewhere_is_withheld() {
        let base = scratch("away");
        let writable = base.join("work");
        let elsewhere = base.join("elsewhere");
        let secret = base.join("secret");
        for dir in [&writable, &elsewhere, &secret, &writable.join("real")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        crate::platform::symlink(&elsewhere, &writable.join("out")).unwrap();
        crate::platform::symlink(&secret, &writable.join("peek")).unwrap();
        crate::platform::symlink(&base.join("gone"), &writable.join("dangling")).unwrap();
        let roots = vec![writable.clone()];
        let denies = vec![secret.clone()];
        assert_eq!(withheld(List::AllowWrite, &writable.join("real"), &roots, &denies, &[]), None);
        assert_eq!(withheld(List::AllowWrite, &writable.join("out"), &roots, &denies, &[]), Some(REPOINTABLE));
        assert_eq!(withheld(List::AllowWrite, &writable.join("dangling/new"), &roots, &denies, &[]), Some(REPOINTABLE));
        assert_eq!(withheld(List::AllowRead, &writable.join("peek"), &roots, &denies, &[]), Some(INTO_DENIED));
        assert_eq!(withheld(List::AllowRead, &writable.join("out"), &roots, &denies, &[]), None, "a read grant elsewhere stays");
        crate::platform::symlink(&elsewhere, &base.join("mine")).unwrap();
        assert_eq!(withheld(List::AllowWrite, &base.join("mine"), &roots, &denies, &[]), None);
        crate::platform::symlink(&writable.join("loop"), &writable.join("loop")).unwrap();
        assert_eq!(withheld(List::AllowWrite, &writable.join("loop"), &roots, &denies, &[]), Some(UNFOLLOWABLE));
        let _ = std::fs::remove_dir_all(&base);
    }
}
