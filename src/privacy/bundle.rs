//! Inspect the exact upload, including historical and unreferenced objects.
//! Work in an isolated repository with no remotes or working-tree filters.
use super::{sensitive, Scope};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

const LIMIT: usize = 128 * 1024 * 1024;
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, args: &[&str], input: Option<&[u8]>, limit: usize) -> Option<Vec<u8>> {
    let path = crate::config::launch_env("PATH").or_else(|| crate::config::launch_env("Path"))?;
    let executable = std::env::split_paths(&path)
        .filter(|p| p.is_absolute())
        .map(|p| p.join(if cfg!(windows) { "git.exe" } else { "git" }))
        .find(|p| p.is_file())?;
    let mut cmd = crate::platform::command(executable);
    cmd.env_clear()
        .current_dir(dir)
        .env("PATH", crate::plugin_market::git_env::absolute_path(&path))
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", dir.join("no-config"))
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_CEILING_DIRECTORIES", dir.parent()?)
        .args(["-c", "core.hooksPath=", "-c", "gc.auto=0"])
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let mut stdin = child.stdin.take();
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || match (input, stdin.as_mut()) {
            (Some(bytes), Some(pipe)) => pipe.write_all(bytes),
            _ => Ok(()),
        });
        let reader = scope.spawn(move || {
            let mut data = Vec::new();
            (&mut stdout)
                .take(limit as u64 + 1)
                .read_to_end(&mut data)
                .ok()?;
            (data.len() <= limit).then_some(data)
        });
        let start = Instant::now();
        let success = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if start.elapsed() < Duration::from_secs(45) => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        writer.join().ok()?.ok()?;
        let bytes = reader.join().ok()??;
        success.then_some(bytes)
    })
}

fn objects(mut data: &[u8], count: u32) -> Option<(usize, bool)> {
    let mut blobs = 0;
    let mut secret = false;
    for _ in 0..count {
        let end = data.iter().position(|b| *b == b'\n')?;
        let header = std::str::from_utf8(&data[..end]).ok()?;
        let mut fields = header.split(' ');
        let id = fields.next()?;
        if !matches!(id.len(), 40 | 64) || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let kind = fields.next()?;
        let size = fields.next()?.parse::<usize>().ok()?;
        if fields.next().is_some() {
            return None;
        }
        data = &data[end + 1..];
        let body = data.get(..size)?;
        data = data.get(size..)?.strip_prefix(b"\n")?;
        match kind {
            "blob" => {
                blobs += 1;
                secret |= sensitive(body);
            }
            "tag" | "commit" => secret |= sensitive(body),
            "tree" => {
                let mut tree = body;
                while !tree.is_empty() {
                    let end = tree.iter().position(|c| *c == 0)?;
                    let (_, name) = std::str::from_utf8(&tree[..end]).ok()?.split_once(' ')?;
                    secret |= crate::execution_policy::sensitive_name(std::ffi::OsStr::new(name))
                        || sensitive(name.as_bytes());
                    tree = tree.get(end + 1 + id.len() / 2..)?;
                }
            }
            _ => return None,
        }
    }
    data.is_empty().then_some((blobs, secret))
}

pub(super) fn inspect(bundle: &[u8]) -> Option<Scope> {
    if bundle.len() > LIMIT {
        return None;
    }
    let end = bundle.windows(2).position(|s| s == b"\n\n")?;
    let header = std::str::from_utf8(&bundle[..end]).ok()?;
    if !matches!(
        header.lines().next()?,
        "# v2 git bundle" | "# v3 git bundle"
    ) {
        return None;
    }
    let format = if header.lines().any(|l| l == "@object-format=sha256") {
        "--object-format=sha256"
    } else {
        "--object-format=sha1"
    };
    let pack = &bundle[end + 2..];
    if !pack.starts_with(b"PACK") {
        return None;
    }
    let count = u32::from_be_bytes(pack.get(8..12)?.try_into().ok()?);
    if count == 0 || count > 500_000 {
        return None;
    }
    let dir = crate::temp_root::ensure()
        .ok()?
        .join(format!("inspection-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).ok()?;
    let scratch = Scratch(dir);
    crate::temp_root::verify(&scratch.0).ok()?;
    run(
        &scratch.0,
        &["init", "--bare", "--quiet", "--template=", format, "."],
        None,
        4096,
    )?;
    run(
        &scratch.0,
        &["index-pack", "--stdin", "--strict"],
        Some(pack),
        4096,
    )?;
    let packed = std::fs::read_dir(scratch.0.join("objects/pack"))
        .ok()?
        .flatten()
        .find(|entry| entry.path().extension().is_some_and(|ext| ext == "pack"))?;
    if packed.metadata().ok()?.len() != pack.len() as u64 {
        return None;
    }
    let data = run(
        &scratch.0,
        &["cat-file", "--batch-all-objects", "--batch"],
        None,
        LIMIT,
    )?;
    let (blobs, secret) = objects(&data, count)?;
    Some(Scope {
        bytes: bundle.len(),
        objects: Some(blobs),
        secret: secret || sensitive(header.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scans_historical_contents_and_rejects_partial_results() {
        let object = |text: &str| format!("{} blob {}\n{text}\n", "0".repeat(40), text.len());
        let data = object("clean") + &object("password = abcdefghijkl");
        assert_eq!(objects(data.as_bytes(), 2), Some((2, true)));
        assert!(objects(data.as_bytes(), 1).is_none());
        assert!(objects(data.as_bytes(), 3).is_none());
        assert!(inspect(b"not a bundle").is_none());
    }
}
