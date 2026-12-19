use super::*;
use serde_json::json;
use std::fs;

const API: &str = "https://api.anthropic.com";

#[test]
fn only_an_exact_approved_https_origin_can_ask() {
    assert_eq!(
        destination(API, Purpose::Feedback).as_deref(),
        Some("api.anthropic.com")
    );
    for url in [
        "http://api.anthropic.com",
        "https://user:secret@api.anthropic.com",
        "https://api.anthropic.com.example.org",
        "https://api.anthropic.com:8443",
        "https://api.anthropic.com/?token=test",
        "https://example.org#api.anthropic.com",
        "file:///config",
    ] {
        assert!(destination(url, Purpose::Cloud).is_none(), "{url}");
    }
}

#[test]
fn secrets_are_blocked_without_echoing_a_value() {
    for value in [
        "sk-ant-abcdefghijklmnopqrstuvwxyz",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "password = \"abcde12345\"",
        "Authorization: Bearer test-token-12345",
        "ghp_1234567890abcdefghijklmn",
        "DATABASE_URL=postgres://example/test",
    ] {
        assert!(sensitive(value.as_bytes()));
        assert!(!SECRET.contains(value));
    }
    assert!(sensitive(
        &serde_json::to_vec(&json!({"apiKey":"abcdefghijklmno"})).unwrap()
    ));
    assert!(!sensitive(b"Help me configure my API key"));
    assert!(!sensitive(b"password=[REDACTED]"));
    let scope = Scope {
        secret: false,
        bytes: 1024,
        objects: Some(23),
    };
    let msg = scope.prompt(Purpose::Repository, "api.anthropic.com");
    for expected in [
        "api.anthropic.com",
        "1024 bytes",
        "23 distinct",
        "uncommitted",
        "No known secrets",
    ] {
        assert!(msg.contains(expected), "{msg}");
    }
}

#[tokio::test]
async fn process_policy_blocks_noninteractive_uploads_and_minimizes_logs() {
    const CHILD: &str = "DARIO_PRIVACY_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let dir = std::env::temp_dir().join(format!("dario-privacy-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "privacy::tests::process_policy_blocks_noninteractive_uploads_and_minimizes_logs",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env_remove("DARIO_BACKGROUND_FETCH")
            .env_remove("DARIO_PLUGIN_SYNC")
            .env("CLAUDE_CONFIG_DIR", &dir)
            .env("HOME", &dir)
            .env("USERPROFILE", &dir)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        fs::remove_dir_all(dir).unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return;
    }
    initialize();
    assert!(!background() && !plugin_sync());
    assert_eq!(
        json(API, Purpose::Cloud, &json!({"text":"private payload"})).await,
        Err(CANCELLED)
    );
    assert_eq!(
        json(
            API,
            Purpose::Feedback,
            &json!({"api_key":"sensitive-marker"})
        )
        .await,
        Err(SECRET)
    );
    assert_eq!(attachment(API, ".env.local", b"hello").await, Err(SECRET));
    assert_eq!(
        json(
            "https://elsewhere.example/private?token=never",
            Purpose::Cloud,
            &json!({})
        )
        .await,
        Err(DENIED)
    );
    assert!(repository(API, b"invalid".to_vec()).await.is_err());
    let client = reqwest::Client::new();
    let request = client
        .post("https://gateway.example/private?token=never")
        .bearer_auth("header-canary")
        .body("private payload")
        .build()
        .unwrap();
    model(&request);
    let dir = crate::config::config_dir();
    let rows = audit::entries(&dir).unwrap();
    assert_eq!(rows.len(), 6);
    assert_eq!(rows[0].decision, Decision::Declined);
    assert_eq!(rows[1].decision, Decision::Secret);
    assert_eq!(rows[3].decision, Decision::Blocked);
    assert_eq!(rows[4].decision, Decision::Unverified);
    assert!(rows[5].authenticated);
    assert_eq!(rows[5].host, "gateway.example");
    assert_eq!(rows[5].kib, 1);
    let log = fs::read_to_string(dir.join("network-audit.jsonl")).unwrap();
    for marker in [
        "sensitive-marker",
        "/private",
        "never",
        "private payload",
        "header-canary",
        "Authorization",
        ".env.local",
    ] {
        assert!(!log.contains(marker));
    }
    for sub in ["status", "audit-log", "network", "diagnose"] {
        assert_eq!(command(&["security".into(), sub.into()]), Some(0));
    }
}

#[test]
fn bundle_scan_reads_an_old_secret_even_after_it_is_deleted() {
    let root = crate::temp_root::ensure()
        .unwrap()
        .join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let git = |args: &[&str]| {
        let output = crate::platform::command("git")
            .current_dir(&root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", root.join("no-config"))
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .args([
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    git(&["init", "--template=", "-q"]);
    let file = root.join("sample.txt");
    fs::write(&file, "clean").unwrap();
    git(&["add", "sample.txt"]);
    git(&["commit", "-qm", "initial"]);
    git(&["bundle", "create", "one.bundle", "--all"]);
    let scope = bundle::inspect(&fs::read(root.join("one.bundle")).unwrap()).unwrap();
    assert_eq!(scope.objects, Some(1));
    assert!(!scope.secret);
    fs::write(&file, "password = abcdefghijkl").unwrap();
    git(&["commit", "-qam", "revision"]);
    fs::write(&file, "clean").unwrap();
    git(&["commit", "-qam", "revert"]);
    git(&["bundle", "create", "two.bundle", "--all"]);
    let mut bytes = fs::read(root.join("two.bundle")).unwrap();
    assert!(bundle::inspect(&bytes).unwrap().secret);
    bytes.push(0);
    assert!(bundle::inspect(&bytes).is_none());
    fs::remove_dir_all(root).unwrap();
}
