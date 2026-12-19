use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Map, Value};

use crate::config;

pub const NAME: &str = "claude-plugins-official";
const GCS_BASE: &str = "https://downloads.claude.ai/claude-code-releases/plugins/claude-plugins-official";
const ZIP_PREFIX: &str = "marketplaces/claude-plugins-official/";
const GIT_URL: &str = "https://github.com/anthropics/claude-plugins-official.git";
const SHA_FILE: &str = ".gcs-sha";
const MAX_ATTEMPTS: u64 = 10;
const INITIAL_DELAY_MS: i64 = 3_600_000;
const MAX_DELAY_MS: i64 = 604_800_000;

const ATTEMPTED: &str = "officialMarketplaceAutoInstallAttempted";
const INSTALLED: &str = "officialMarketplaceAutoInstalled";
const FAIL_REASON: &str = "officialMarketplaceAutoInstallFailReason";
const RETRY_COUNT: &str = "officialMarketplaceAutoInstallRetryCount";
const LAST_ATTEMPT: &str = "officialMarketplaceAutoInstallLastAttemptTime";
const NEXT_RETRY: &str = "officialMarketplaceAutoInstallNextRetryTime";

fn retry_delay(attempt: u64) -> i64 {
    let factor = 2i64.saturating_pow(attempt.min(62) as u32);
    INITIAL_DELAY_MS.saturating_mul(factor).min(MAX_DELAY_MS)
}

fn due(global: &Value, now: i64) -> bool {
    if global.get(ATTEMPTED).and_then(Value::as_bool) != Some(true) {
        return true;
    }
    if global.get(INSTALLED).and_then(Value::as_bool) == Some(true) {
        return false;
    }
    let reason = global.get(FAIL_REASON).and_then(Value::as_str);
    if global.get(RETRY_COUNT).and_then(Value::as_u64).unwrap_or(0) >= MAX_ATTEMPTS {
        return false;
    }
    if reason == Some("policy_blocked") {
        return false;
    }
    if let Some(next) = global.get(NEXT_RETRY).and_then(Value::as_i64).filter(|next| *next != 0) {
        if now < next {
            return false;
        }
    }
    matches!(reason, None | Some("unknown") | Some("git_unavailable") | Some("gcs_unavailable"))
}

fn update(apply: impl FnOnce(&mut Map<String, Value>)) {
    let _ = config::transact_global(|root| {
        if let Some(object) = root.as_object_mut() {
            apply(object);
        }
        Ok(())
    });
}

fn record_installed() {
    update(|object| {
        object.insert(ATTEMPTED.into(), Value::Bool(true));
        object.insert(INSTALLED.into(), Value::Bool(true));
        for key in [FAIL_REASON, RETRY_COUNT, LAST_ATTEMPT, NEXT_RETRY] {
            object.shift_remove(key);
        }
    });
}

fn record_policy_blocked() {
    update(|object| {
        object.insert(ATTEMPTED.into(), Value::Bool(true));
        object.insert(INSTALLED.into(), Value::Bool(false));
        object.insert(FAIL_REASON.into(), Value::String("policy_blocked".into()));
    });
}

fn record_failure(reason: &str, prior_attempts: u64) {
    let attempt = prior_attempts + 1;
    let now = chrono::Utc::now().timestamp_millis();
    update(|object| {
        object.insert(ATTEMPTED.into(), Value::Bool(true));
        object.insert(INSTALLED.into(), Value::Bool(false));
        object.insert(FAIL_REASON.into(), Value::String(reason.into()));
        object.insert(RETRY_COUNT.into(), serde_json::json!(attempt));
        object.insert(LAST_ATTEMPT.into(), serde_json::json!(now));
        object.insert(NEXT_RETRY.into(), serde_json::json!(now + retry_delay(attempt)));
    });
}

fn plugins_dir() -> PathBuf {
    config::config_dir().join("plugins")
}

fn known_marketplaces_path() -> PathBuf {
    plugins_dir().join("known_marketplaces.json")
}

fn read_known() -> Map<String, Value> {
    std::fs::read_to_string(known_marketplaces_path())
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| match value {
            Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default()
}

fn register(location: &Path) -> std::io::Result<()> {
    let mut known = read_known();
    let current = known
        .get(NAME)
        .and_then(|entry| entry.get("installLocation"))
        .and_then(Value::as_str)
        .is_some_and(|path| Path::new(path).exists());
    if current {
        return Ok(());
    }
    known.insert(
        NAME.into(),
        serde_json::json!({
            "source": { "source": "github", "repo": "anthropics/claude-plugins-official" },
            "installLocation": location,
            "lastUpdated": crate::transcript::now_iso(),
        }),
    );
    std::fs::create_dir_all(plugins_dir())?;
    let text = serde_json::to_string_pretty(&Value::Object(known)).map_err(std::io::Error::other)?;
    std::fs::write(known_marketplaces_path(), text)
}

async fn fetch_from_bucket(dest: &Path) -> anyhow::Result<()> {
    let client = crate::onboarding::provider::extra_roots(reqwest::Client::builder()).build()?;
    let latest = client
        .get(format!("{GCS_BASE}/latest"))
        .timeout(Duration::from_millis(10_000))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let sha = latest.trim().to_string();
    if sha.is_empty() {
        anyhow::bail!("latest pointer returned empty body");
    }
    if !valid_sha(&sha) {
        anyhow::bail!("latest pointer is not a revision hash");
    }
    if std::fs::read_to_string(dest.join(SHA_FILE)).is_ok_and(|current| current.trim() == sha) && crate::plugin_market::valid_official_checkout(dest) {
        return Ok(());
    }
    let bytes = client
        .get(format!("{GCS_BASE}/{sha}.zip"))
        .timeout(Duration::from_millis(60_000))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let unpacked = sibling(dest, ".unpack");
    let staging = sibling(dest, ".staging");
    let backup = sibling(dest, ".backup");
    let _ = std::fs::remove_dir_all(&unpacked);
    let _ = std::fs::remove_dir_all(&staging);
    // The bucket publishes no digest for the zip (the pointer is a commit
    // hash), so integrity rests on HTTPS. The extractor refuses symlink
    // entries and names that are absolute or climb out.
    let target = unpacked.clone();
    let moved = tokio::task::spawn_blocking(move || crate::plugin_market::extract_plugin_zip(&bytes, &target))
        .await?
        .map_err(anyhow::Error::msg)
        .and_then(|()| std::fs::rename(unpacked.join(ZIP_PREFIX.trim_end_matches('/')), &staging).map_err(anyhow::Error::from));
    let _ = std::fs::remove_dir_all(&unpacked);
    moved?;
    publish_download(dest, &staging, &backup, &sha)
}

fn publish_download(dest: &Path, staging: &Path, backup: &Path, sha: &str) -> anyhow::Result<()> {
    if !crate::plugin_market::valid_official_checkout(staging) {
        let _ = std::fs::remove_dir_all(staging);
        anyhow::bail!("Invalid official marketplace catalog");
    }
    std::fs::write(staging.join(SHA_FILE), sha)?;
    let _ = std::fs::remove_dir_all(&backup);
    let had_previous = std::fs::rename(dest, &backup).is_ok();
    if let Err(error) = std::fs::rename(&staging, dest) {
        if had_previous {
            let _ = std::fs::rename(&backup, dest);
        }
        return Err(error.into());
    }
    let _ = std::fs::remove_dir_all(&backup);
    Ok(())
}

fn sibling(dest: &Path, suffix: &str) -> PathBuf {
    let mut name = dest.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

pub(crate) fn refresh_from_bucket(dest: &Path) -> bool {
    let dest = dest.to_path_buf();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .is_ok_and(|runtime| runtime.block_on(fetch_from_bucket(&dest)).is_ok())
    })
    .join()
    .unwrap_or(false)
}

async fn git_available() -> bool {
    crate::sandbox::helper_env::launch(crate::platform::command_async("git")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null()))
        .status()
        .await
        .is_ok_and(|status| status.success())
}

enum CloneError {
    XcrunShim,
    Failed,
}

async fn clone_with_git(dest: &Path) -> Result<(), CloneError> {
    if crate::plugin_market::valid_official_checkout(dest) {
        return Ok(());
    }
    let _ = std::fs::remove_dir_all(dest);
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        crate::sandbox::helper_env::launch(crate::platform::command_async("git")
            .args(["clone", "--depth", "1", "--no-recurse-submodules", "--", GIT_URL])
            .arg(dest)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true))
            .output(),
    )
    .await;
    let output = match output {
        Ok(Ok(output)) => output,
        _ => {
            let _ = std::fs::remove_dir_all(dest);
            return Err(CloneError::Failed);
        }
    };
    if !output.status.success() {
        let _ = std::fs::remove_dir_all(dest);
        if String::from_utf8_lossy(&output.stderr).contains("xcrun: error:") {
            return Err(CloneError::XcrunShim);
        }
        return Err(CloneError::Failed);
    }
    if escaping_symlink(dest).is_some() || !crate::plugin_market::valid_official_checkout(dest) {
        let _ = std::fs::remove_dir_all(dest);
        return Err(CloneError::Failed);
    }
    Ok(())
}

fn valid_sha(sha: &str) -> bool {
    (7..=64).contains(&sha.len()) && sha.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn escaping_symlink(dest: &Path) -> Option<PathBuf> {
    let Ok(root) = crate::platform::canonicalize(dest) else { return Some(PathBuf::new()) };
    find_escaping_symlink(&root, &root).map(|link| link.strip_prefix(&root).unwrap_or(&link).to_path_buf())
}

fn find_escaping_symlink(root: &Path, dir: &Path) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_symlink() {
            if !link_stays_inside(root, &path) {
                return Some(path);
            }
        } else if kind.is_dir() && entry.file_name() != ".git" {
            if let Some(found) = find_escaping_symlink(root, &path) {
                return Some(found);
            }
        }
    }
    None
}

pub(crate) fn link_stays_inside(root: &Path, link: &Path) -> bool {
    let Ok(target) = std::fs::read_link(link) else { return false };
    if target.is_absolute() {
        return false;
    }
    let mut resolved = link.parent().unwrap_or(root).to_path_buf();
    for part in target.components() {
        match part {
            std::path::Component::Normal(name) => resolved.push(name),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !resolved.pop() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    resolved.starts_with(root)
}

pub async fn auto_install() {
    if !crate::privacy::plugin_sync() { return; }
    let global = config::read_global_root();
    if !due(&global, chrono::Utc::now().timestamp_millis()) {
        return;
    }
    let prior = global.get(RETRY_COUNT).and_then(Value::as_u64).unwrap_or(0);
    if crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL")
    {
        record_policy_blocked();
        return;
    }
    if read_known().contains_key(NAME) {
        record_installed();
        return;
    }
    let dest = plugins_dir().join("marketplaces").join(NAME);
    if fetch_from_bucket(&dest).await.is_ok() {
        if register(&dest).is_ok() {
            record_installed();
        } else {
            record_failure("unknown", prior);
        }
        return;
    }
    if config::growthbook_feature("tengu_plugin_official_mkt_git_fallback") == Some(Value::Bool(false)) {
        record_failure("gcs_unavailable", prior);
        return;
    }
    if !git_available().await {
        record_failure("git_unavailable", prior);
        return;
    }
    match clone_with_git(&dest).await {
        Ok(()) if register(&dest).is_ok() => record_installed(),
        Ok(()) | Err(CloneError::Failed) => record_failure("unknown", prior),
        Err(CloneError::XcrunShim) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bad_official_update_leaves_the_previous_plugins_loadable() {
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let dest = root.join("current");
        let staging = root.join("download");
        let backup = root.join("backup");
        std::fs::create_dir_all(dest.join(".claude-plugin")).unwrap();
        let path = ".claude-plugin/marketplace.json";
        let good = serde_json::json!({"name":NAME,"owner":{"name":"Anthropic"},"plugins":[{"name":"demo","source":"./demo"}]});
        std::fs::write(dest.join(path), good.to_string()).unwrap();
        for bad in ["{", r#"{"name":"wrong","owner":{"name":"owner"},"plugins":[]}"#, r#"{"name":"claude-plugins-official","plugins":[{}]}"#] {
            std::fs::create_dir_all(staging.join(".claude-plugin")).unwrap();
            std::fs::write(staging.join(path), bad).unwrap();
            assert!(publish_download(&dest, &staging, &backup, "2").is_err());
            assert_eq!(std::fs::read_to_string(dest.join(path)).unwrap(), good.to_string());
            assert!(!dest.join(SHA_FILE).exists());
        }
        std::fs::create_dir_all(staging.join(".claude-plugin")).unwrap();
        std::fs::write(staging.join(path), good.to_string()).unwrap();
        publish_download(&dest, &staging, &backup, "3").unwrap();
        assert_eq!(std::fs::read_to_string(dest.join(SHA_FILE)).unwrap(), "3");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sha_pointer_must_be_hex() {
        assert!(valid_sha("0123456789abcdef0123456789abcdef01234567"));
        assert!(!valid_sha("../../evil"));
        assert!(!valid_sha("abc"));
        assert!(!valid_sha("abcdef1?x=1"));
    }

    #[test]
    fn symlinks_escaping_the_checkout_are_found() {
        let root = std::env::temp_dir().join(format!("om-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("file"), "x").unwrap();
        crate::platform::symlink("../file", root.join("sub").join("inside")).unwrap();
        assert_eq!(escaping_symlink(&root), None);
        crate::platform::symlink("../../outside", root.join("sub").join("out")).unwrap();
        assert_eq!(escaping_symlink(&root), Some(PathBuf::from("sub/out")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn backoff_doubles_from_an_hour_and_caps_at_a_week() {
        assert_eq!(retry_delay(1), 7_200_000);
        assert_eq!(retry_delay(2), 14_400_000);
        assert_eq!(retry_delay(10), MAX_DELAY_MS);
    }

    #[test]
    fn due_follows_the_recorded_outcome() {
        let now = 1_000_000;
        assert!(due(&serde_json::json!({}), now));
        assert!(!due(&serde_json::json!({ATTEMPTED: true, INSTALLED: true}), now));
        assert!(!due(&serde_json::json!({ATTEMPTED: true, INSTALLED: false, FAIL_REASON: "policy_blocked"}), now));
        assert!(!due(
            &serde_json::json!({ATTEMPTED: true, INSTALLED: false, FAIL_REASON: "unknown", NEXT_RETRY: now + 1}),
            now
        ));
        assert!(due(
            &serde_json::json!({ATTEMPTED: true, INSTALLED: false, FAIL_REASON: "unknown", NEXT_RETRY: now - 1}),
            now
        ));
        assert!(!due(
            &serde_json::json!({ATTEMPTED: true, INSTALLED: false, FAIL_REASON: "unknown", RETRY_COUNT: 10}),
            now
        ));
    }
}
