use super::*;
use std::fs;
use std::path::PathBuf;

struct Profile(PathBuf);
impl Profile {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("dario-settings-{}", uuid::Uuid::new_v4())))
    }
}
impl Drop for Profile {
    fn drop(&mut self) {
        if self.0.exists() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}

#[test]
fn preview_never_saves_and_only_explicit_save_accepts() {
    for input in ["1\n2\npreview\ncancel\n", "3\nsave please\n", "4\nq\n", ""] {
        assert_eq!(edit(input.as_bytes(), Vec::new(), DEFAULTS).unwrap(), None);
    }
    let mut out = Vec::new();
    let draft = edit(&b"1\n2\n3\n4\n5\npreview\nsave\n"[..], &mut out, DEFAULTS)
        .unwrap()
        .unwrap();
    assert_eq!(
        draft,
        Settings {
            require_sandbox: true,
            network: Network::Ask,
            allow_plugins: false,
            feedback_uploads: false,
            cloud_uploads: false,
            automatic_updates: false,
        }
    );
    assert!(String::from_utf8(out).unwrap().contains(&draft.json()));
    assert!(edit(&b"2\nsave\n"[..], Vec::new(), draft)
        .unwrap()
        .unwrap()
        .offline());
    if crate::updater::configured_releases_base().is_none() {
        assert_eq!(
            edit(&b"6\nsave\n"[..], Vec::new(), DEFAULTS).unwrap(),
            Some(DEFAULTS)
        );
    }
}

#[test]
fn private_atomic_round_trip_and_stale_writer_refusal() {
    let profile = Profile::new();
    let dir = &profile.0;
    assert_eq!(load(dir).unwrap(), DEFAULTS);
    assert!(!dir.exists());
    assert!(load(Path::new("project")).is_err());
    let draft = Settings {
        network: Network::Offline,
        ..DEFAULTS
    };
    save(dir, DEFAULTS, draft).unwrap();
    assert_eq!(load(dir).unwrap(), draft);
    assert_eq!(
        save(dir, DEFAULTS, DEFAULTS).unwrap_err().to_string(),
        "settings changed"
    );
    let lock = crate::private_file::open(dir, "security.lock", true).unwrap();
    lock.try_lock().unwrap();
    let err = save(dir, draft, DEFAULTS).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<std::fs::TryLockError>(),
        Some(std::fs::TryLockError::WouldBlock)
    ));
    lock.unlock().unwrap();
    assert_eq!(load(dir).unwrap(), draft);
    save(dir, draft, DEFAULTS).unwrap();
    let file = dir.join(NAME);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(dir).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::hard_link(&file, dir.join("alias")).unwrap();
    assert!(load(dir).is_err());
    assert!(save(dir, DEFAULTS, draft).is_err());
    #[cfg(unix)]
    {
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(dir.join("absent"), &file).unwrap();
        assert!(load(dir).is_err());
        assert!(save(dir, DEFAULTS, draft).is_err());
    }
}

#[cfg(unix)]
#[test]
fn settings_lock_releases_even_with_a_duplicate_descriptor() {
    let profile = Profile::new();
    let owner = SettingsLock::acquire(&profile.0).unwrap();
    let duplicate = owner.0.try_clone().unwrap();
    assert!(SettingsLock::acquire(&profile.0).is_err());
    drop(owner);
    let _next = SettingsLock::acquire(&profile.0).unwrap();
    drop(duplicate);
}

#[test]
fn malformed_profiles_and_protection_overrides_fail_closed() {
    let profile = Profile::new();
    let dir = &profile.0;
    save(dir, DEFAULTS, DEFAULTS).unwrap();
    let data = DEFAULTS.json();
    for bad in [
        "{}".to_owned(),
        data.replace("approved", "allowAll"),
        data.replacen('{', "{\"credentialOriginVerification\":false,", 1),
        data.replacen('{', "{\"network\":\"offline\",", 1),
        format!("{}{}", data, " ".repeat(MAX_BYTES as usize)),
        r#"[false,"approved",true,true,true,false]"#.into(),
    ] {
        fs::write(dir.join(NAME), bad).unwrap();
        assert_eq!(load(dir).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn offline_commands_cannot_dispatch_sessions_or_helpers() {
    for args in [
        vec![],
        vec!["-p", "hello"],
        vec!["--bg-spare"],
        vec!["--version", "-p"],
        vec!["--gh-standin"],
        vec!["--args-from-env"],
        vec!["security", "status", "extra"],
    ] {
        assert_ne!(
            offline_command(&args.into_iter().map(String::from).collect::<Vec<_>>()),
            0
        );
    }
    assert_eq!(offline_command(&["--version".into()]), 0);
    assert_eq!(offline_command(&["security".into(), "--help".into()]), 0);
    assert!(Settings {
        require_sandbox: true,
        ..DEFAULTS
    }
    .enforce_hardening());
    assert!(!DEFAULTS.enforce_hardening());
}

#[tokio::test]
async fn launch_policy_is_immutable_and_approval_is_bound_to_service_and_origin() {
    use crate::privacy::{self, Purpose};
    use crate::tui::upload_consent::review_connection;
    const FIXTURE: &str = "DARIO_SETTINGS_FIXTURE";
    let draft = Settings {
        network: Network::Ask,
        allow_plugins: false,
        cloud_uploads: false,
        feedback_uploads: false,
        ..DEFAULTS
    };
    if std::env::var_os(FIXTURE).is_none() {
        let profile = Profile::new();
        save(&profile.0, DEFAULTS, draft).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "security_settings::tests::launch_policy_is_immutable_and_approval_is_bound_to_service_and_origin",
                "--nocapture",
            ])
            .env(FIXTURE,"1")
            .env("CLAUDE_CONFIG_DIR",&profile.0)
            .env("DARIO_SECURITY_MODE","compatibility")
            .env("DARIO_PLUGIN_SYNC","1")
            .stdin(std::process::Stdio::null())
            .output().unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return;
    }
    initialize().unwrap();
    crate::execution_policy::initialize();
    privacy::initialize();
    assert_eq!(*current(), draft);
    assert!(initialize().is_err());
    assert_eq!(crate::updater::disabled_reason(), Some("security.json"));
    assert!(crate::execution_policy::hardened());
    assert!(!privacy::plugin_sync());
    assert!(!crate::execution_policy::plugin_allowed(
        "test",
        Path::new(".")
    ));
    assert_eq!(configure(), 2);
    for purpose in [
        Purpose::Feedback,
        Purpose::Remote,
        Purpose::Repository,
        Purpose::Cloud,
    ] {
        assert_eq!(
            privacy::json("https://api.anthropic.com", purpose, &serde_json::json!({})).await,
            Err("Upload disabled by Dario security settings.")
        );
    }
    let url = reqwest::Url::parse("https://example.org/sensitive?token=sensitive").unwrap();
    assert!(confirm(&url, Service::WebFetch).await.is_err());
    assert!(!review_connection(url.clone(), Service::WebFetch, "send").await);
    assert!(review_connection(url.clone(), Service::WebFetch, "open").await);
    let same = reqwest::Url::parse("https://EXAMPLE.org:443/elsewhere").unwrap();
    assert!(confirm(&same, Service::WebFetch).await.is_ok());
    assert!(confirm(&url, Service::Mcp).await.is_err());
    assert!(confirm(&url, Service::Model).await.is_err());
    let other = reqwest::Url::parse("https://example.org:444/").unwrap();
    assert!(confirm(&other, Service::WebFetch).await.is_err());
    let insecure = reqwest::Url::parse("http://example.org/").unwrap();
    assert!(crate::execution_policy::check_url(&insecure).is_err());
    assert!(confirm(&insecure, Service::WebFetch).await.is_err());
}
