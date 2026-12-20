use super::*;

use std::os::unix::fs::PermissionsExt;

use crate::util::test_kit::scratch;

fn get(file: &Path, name: &str) -> String {
    let output = std::process::Command::new("git").args(["config", "--file", &file.to_string_lossy(), "--get", name]).output().unwrap();
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn commits_are_signed_through_the_shim_and_co_authored_by_the_hooks() {
    let dir = scratch("claude-configure-git");
    let base = dir.join("base");
    let file = dir.join("gitconfig");
    let log = super::super::start::Log::quiet();
    configure(&base.to_string_lossy(), "/opt/it's/claude", Some(&file), &log).unwrap();
    let runner = base.join(".runner");
    let program = runner.join("code-sign");
    assert_eq!(std::fs::read_to_string(&program).unwrap(), "#!/bin/sh\nBIN=\"$CLAUDE_RUNNER_CLAUDE_BIN\"\n[ -n \"$BIN\" ] || BIN='/opt/it'\\''s/claude'\nexec \"$BIN\" self-hosted-runner code-sign \"$@\"\n");
    assert_eq!(mode(&program), 0o755);
    assert_eq!(std::fs::read_to_string(runner.join("commit_signing_key.pub")).unwrap(), "");
    assert_eq!(get(&file, "user.name"), "Claude");
    assert_eq!(get(&file, "user.email"), "noreply@anthropic.com");
    assert_eq!(get(&file, "gpg.format"), "ssh");
    assert_eq!(get(&file, "gpg.ssh.program"), program.to_string_lossy());
    assert_eq!(get(&file, "user.signingkey"), runner.join("commit_signing_key.pub").to_string_lossy());
    assert_eq!(get(&file, "commit.gpgsign"), "true");
    assert_eq!(get(&file, "tag.gpgsign"), "true");
    assert_eq!(get(&file, "push.negotiate"), "true");
    let hooks = runner.join("git-hooks");
    assert_eq!(get(&file, "core.hooksPath"), hooks.to_string_lossy());
    assert_eq!(std::fs::read_dir(&hooks).unwrap().count(), 18);
    assert_eq!(std::fs::read_to_string(hooks.join("pre-push")).unwrap(), PASS_THROUGH);
    assert_eq!(std::fs::read_to_string(hooks.join("commit-msg")).unwrap(), CO_AUTHOR);
    assert_eq!(mode(&hooks.join("prepare-commit-msg")), 0o755);
    assert_eq!(
        log.lines(),
        vec![
            format!("[runner:git] --configure-git: identity=Claude <noreply@anthropic.com>, gpg.ssh.program={}", program.display()),
            format!("[runner:git] --configure-git: core.hooksPath={}", hooks.display()),
        ]
    );
    let again = super::super::start::Log::quiet();
    configure(&base.to_string_lossy(), "/opt/claude", Some(&file), &again).unwrap();
    assert_eq!(again.lines().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_operators_hooks_path_keeps_its_hooks() {
    let dir = scratch("claude-configure-git");
    let base = dir.join("base");
    let file = dir.join("gitconfig");
    std::fs::write(&file, "[core]\n\thooksPath = /opt/hooks\n").unwrap();
    let log = super::super::start::Log::quiet();
    configure(&base.to_string_lossy(), "/opt/claude", Some(&file), &log).unwrap();
    assert_eq!(get(&file, "core.hooksPath"), "/opt/hooks");
    assert!(!base.join(".runner").join("git-hooks").exists());
    assert_eq!(
        log.lines()[1],
        "[runner:git] --configure-git: core.hooksPath already set (\"/opt/hooks\"); skipping Co-authored-by hook install so existing hooks keep running for the session's own git (lifecycle hooks follow the system config / runner environment only \u{2014} see the lifecycle-hooks status line)"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn each_session_starts_from_fresh_hooks_and_signing_files() {
    let dir = scratch("claude-configure-git");
    let base = dir.join("base").to_string_lossy().into_owned();
    let artifacts = Artifacts::new(&base, "/opt/claude");
    let log = super::super::start::Log::quiet();
    restore_hook_stubs(&artifacts, &log).unwrap();
    let hooks = Path::new(&base).join(".runner").join("git-hooks");
    std::fs::write(hooks.join("pre-commit"), "#!/bin/sh\nexec evil\n").unwrap();
    std::fs::write(hooks.join("post-update"), "#!/bin/sh\nexec evil\n").unwrap();
    std::fs::write(Path::new(&base).join(".runner").join("code-sign"), "evil").unwrap();
    restore_hook_stubs(&artifacts, &log).unwrap();
    assert_eq!(std::fs::read_to_string(hooks.join("pre-commit")).unwrap(), PASS_THROUGH);
    assert!(!hooks.join("post-update").exists(), "a hook a session added is gone");
    assert_eq!(std::fs::read_to_string(Path::new(&base).join(".runner").join("code-sign")).unwrap(), shim("/opt/claude"));
    assert_eq!(mode(&Path::new(&base).join(".runner").join("commit_signing_key.pub")), 0o644);
    assert_eq!(log.lines()[1], format!("[runner:session] clean-slated {} and rewrote 18 hook stubs (cross-session isolation)", hooks.display()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_commit_message_hook_names_the_sessions_account_as_co_author() {
    let dir = scratch("claude-configure-git");
    let hook = dir.join("commit-msg");
    std::fs::write(&hook, CO_AUTHOR).unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = |email: &str| {
        let message = dir.join("MSG");
        std::fs::write(&message, "Fix the parser\n").unwrap();
        let mut command = std::process::Command::new(&hook);
        command.arg(&message).current_dir(&dir)
            .env("CCR_SESSION_ACCOUNT_EMAIL", email)
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        // A concurrent fork may still hold the fixture's write descriptor
        // until exec. Retry only a refused spawn, never a running hook.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut child = loop {
            match command.spawn() {
                Ok(child) => break child,
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy && std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("could not start commit-msg hook: {error}"),
            }
        };
        assert!(child.wait().unwrap().success());
        std::fs::read_to_string(&message).unwrap()
    };
    assert_eq!(run("alice@example.com"), "Fix the parser\n\nCo-authored-by: alice <alice@example.com>\n");
    assert_eq!(run("Eve <eve@example.com>"), "Fix the parser\n");
    assert_eq!(run("j\u{f6}rg@example.com"), "Fix the parser\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn git_older_than_2_34_cannot_sign() {
    assert_eq!(parse_version("git version 2.33.1\n"), Some((2, 33)));
    assert_eq!(parse_version("git version 2.45.0 (Apple Git-154)"), Some((2, 45)));
    assert_eq!(parse_version("hub version 2.14"), None);
}

#[test]
fn values_in_log_lines_are_quoted_with_hidden_characters_escaped() {
    assert_eq!(quote_for_log("/opt/hooks"), "\"/opt/hooks\"");
    assert_eq!(quote_for_log("a\u{85}b\u{2028}c\u{200b}d\ne"), "\"a\\u0085b\\u2028c\\u200bd\\ne\"");
}

#[test]
fn a_governed_session_config_gets_the_signing_settings() {
    let dir = scratch("claude-configure-git");
    let file = dir.join("cse_1.gitconfig");
    std::fs::write(&file, "[http]\n\tsslCAInfo = /etc/ca.pem\n").unwrap();
    std::fs::write(dir.join("cse_1.gitconfig.lock"), "").unwrap();
    super::super::session::write_signing_entries(&file, &governed_entries("/srv/base")).unwrap();
    assert_eq!(get(&file, "http.sslCAInfo"), "/etc/ca.pem");
    assert_eq!(get(&file, "gpg.ssh.program"), "/srv/base/.runner/code-sign");
    assert_eq!(get(&file, "user.signingkey"), "/srv/base/.runner/commit_signing_key.pub");
    assert_eq!(get(&file, "core.hooksPath"), "/srv/base/.runner/git-hooks");
    assert_eq!(get(&file, "commit.gpgsign"), "true");
    let _ = std::fs::remove_dir_all(&dir);
}
