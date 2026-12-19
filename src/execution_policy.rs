//! Agent execution limits. Capture grants once, before loading project settings.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::Value;

#[derive(Default)]
struct Grants {
    plugins: BTreeMap<String, PluginPermissions>,
    servers: BTreeMap<String, Value>,
}

static SESSION: OnceLock<Grants> = OnceLock::new();

fn grants<T: serde::de::DeserializeOwned>(name: &str) -> BTreeMap<String, T> {
    let Some(value) = std::env::var_os(name) else {
        return BTreeMap::new();
    };
    value
        .to_str()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_else(|| {
            eprintln!("Dario ignored malformed {name}. No permissions were granted.");
            BTreeMap::new()
        })
}

pub(crate) fn initialize() {
    if !crate::security_settings::current().enforce_hardening()
        && std::env::var("DARIO_SECURITY_MODE").as_deref() == Ok("compatibility")
    {
        return;
    }
    SESSION.get_or_init(|| Grants {
        plugins: grants("DARIO_PLUGIN_PERMISSIONS"),
        servers: grants("DARIO_MCP_SERVERS"),
    });
}

pub(crate) fn hardened() -> bool {
    SESSION.get().is_some()
}

// Only declarative extensions can currently be confined to their grants.
// Reject unknown keys and unsupported requests even if the caller approves.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PluginPermissions {
    filesystem: Vec<String>,
    network: Vec<String>,
    credentials: Vec<String>,
    shell: bool,
}

impl Grants {
    fn accepts_plugin(&self, id: &str, manifest: &Value) -> bool {
        let Some(grant) = self.plugins.get(id) else {
            return false;
        };
        if grant.shell
            || !grant.credentials.is_empty()
            || !grant.network.is_empty()
            || grant.filesystem.as_slice() != ["workspace:read"]
        {
            return false;
        }
        let Some(declaration) = manifest.get("permissions") else {
            return false;
        };
        serde_json::from_value::<PluginPermissions>(declaration.clone())
            .is_ok_and(|requested| requested == *grant)
    }

    fn accepts_server(&self, name: &str, config: &crate::mcp::ServerConfig) -> bool {
        let Some(grant) = self.servers.get(name) else {
            return false;
        };
        if config.plugin_source.is_some()
            || config.extra.contains_key("headersHelper")
            || !config.env.is_empty()
            || !config.headers.is_empty()
        {
            return false;
        }
        match config.transport_name().as_str() {
            "stdio" => {
                let (Some(program), Some(argv)) = (config.command.as_deref(), grant.as_array())
                else {
                    return false;
                };
                Path::new(program).is_absolute()
                    && config.url.is_none()
                    && argv.iter().map(Value::as_str).eq(std::iter::once(program)
                        .chain(config.args.iter().map(String::as_str))
                        .map(Some))
            }
            "http" | "streamable-http" => {
                config.command.is_none()
                    && config
                        .url
                        .as_deref()
                        .is_some_and(|url| grant.as_str() == Some(url))
            }
            _ => false,
        }
    }
}

pub(crate) fn plugin_allowed(id: &str, root: &Path) -> bool {
    if !crate::security_settings::current().allow_plugins {
        return false;
    }
    let Some(grants) = SESSION.get() else {
        return true;
    };
    grants.plugins.contains_key(id)
        && crate::skills::plugin_manifest(root)
            .is_some_and(|manifest| grants.accepts_plugin(id, &manifest))
}

pub(crate) fn check_server(name: &str, config: &crate::mcp::ServerConfig) -> anyhow::Result<()> {
    let Some(grants) = SESSION.get() else {
        return Ok(());
    };
    anyhow::ensure!(grants.accepts_server(name, config),
        "Dario refused MCP server {name}. Check the exact launch grant in DARIO_MCP_SERVERS and remove custom headers, helpers and environment overrides.");
    if let Some(url) = &config.url {
        check_url(&reqwest::Url::parse(url)?).map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

pub(crate) fn check_url(url: &reqwest::Url) -> Result<(), String> {
    if !hardened() {
        return Ok(());
    }
    let Some(host) = url.host_str() else {
        return Err("Missing network host".into());
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err("Dario requires HTTPS without embedded credentials.".into());
    }
    if let Some(reason) =
        crate::sandbox::Policy::session().network_refusal(host, url.port().unwrap_or(443))
    {
        return Err(reason);
    }
    Ok(())
}

// Compare individual components rather than substrings. Windows also accepts
// trailing dots/spaces and alternate streams after a colon.
pub(crate) fn sensitive_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return true;
    };
    let name = if cfg!(windows) {
        name.split(':')
            .next()
            .unwrap_or_default()
            .trim_end_matches([' ', '.'])
    } else {
        name
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        ".ssh"
            | ".aws"
            | ".gnupg"
            | ".kube"
            | ".azure"
            | ".dario"
            | ".credentials.json"
            | ".credentials.json.sealed"
            | ".device-keys.json"
            | ".claude.json"
            | ".claude"
            | ".mcp.json"
            | ".bashrc"
            | ".bash_profile"
            | ".bash_login"
            | ".zshrc"
            | ".zprofile"
            | ".zshenv"
            | ".profile"
            | ".netrc"
            | ".npmrc"
            | ".git-credentials"
            | ".env"
            | "login data"
            | "login data for account"
            | "cookies"
            | "cookies.sqlite"
            | "logins.json"
            | "key4.db"
    ) || lower.starts_with(".env.")
}

const PRIVATE: &str = "Dario blocks agent access to sensitive files.";
const OUTSIDE: &str = "Dario requires a path inside an approved working directory.";
const UNRESOLVED: &str = "Dario could not verify the file destination.";

// New files must pass the same check as existing files. Only an absent
// suffix can be reconstructed; dangling links and access errors fail closed.
fn destination(path: &Path) -> Option<PathBuf> {
    for ancestor in path.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let mut resolved = crate::platform::canonicalize(ancestor).ok()?;
                let tail = path.strip_prefix(ancestor).ok()?;
                if !tail.as_os_str().is_empty() {
                    resolved.push(tail);
                }
                return Some(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

fn check_path(path: &Path, roots: &[PathBuf], stores: &[PathBuf]) -> Result<(), &'static str> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(OUTSIDE);
    }
    let sensitive = |p: &Path| {
        p.components()
            .any(|part| matches!(part, std::path::Component::Normal(name) if sensitive_name(name)))
            || stores.iter().any(|store| p.starts_with(store))
    };
    if sensitive(path) {
        return Err(PRIVATE);
    }
    let real = destination(path).ok_or(UNRESOLVED)?;
    if sensitive(&real) {
        return Err(PRIVATE);
    }
    if !roots.iter().any(|root| {
        crate::platform::canonicalize(root).is_ok_and(|base| {
            (path.starts_with(root) || path.starts_with(&base)) && real.starts_with(base)
        })
    }) {
        return Err(OUTSIDE);
    }
    Ok(())
}

pub(crate) fn file_refusal(path: &Path, roots: &[PathBuf]) -> Option<&'static str> {
    if !hardened() {
        return None;
    }
    check_path(path, roots, &crate::sandbox::credential_store_paths()).err()
}

pub(crate) fn tool_refusal(rt: &crate::tools::Runtime, path: &Path) -> Option<&'static str> {
    if !hardened() {
        return None;
    }
    let roots = rt.policy.lock().unwrap_or_else(|e| e.into_inner()).roots();
    file_refusal(path, &roots)
}

// Start with an empty environment instead of guessing which variables
// contain secrets. Proxy settings are installed by the sandbox afterwards.
pub(crate) fn scrub_child(command: &mut tokio::process::Command) {
    command.env_clear();
    for name in [
        "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ",
    ] {
        if let Some(value) = crate::config::launch_env_os(name) {
            command.env(name, value);
        }
    }
    let path = crate::config::launch_env("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
    command.env("TMPDIR", scratch_dir());
    command.env("PATH", crate::plugin_market::git_env::absolute_path(&path));
}

pub(crate) fn scratch_dir() -> PathBuf {
    static NAME: OnceLock<String> = OnceLock::new();
    crate::temp_root::root_path()
        .join(NAME.get_or_init(|| format!("agent-{}", uuid::Uuid::new_v4())))
}

pub(crate) fn trusted_hook(hook: &crate::config::HookCommand) -> bool {
    hook.managed
        || hook.kind == "callback"
        || (hook.plugin_root.is_none()
            && hook.skill_root.is_none()
            && !hook.from_agent
            && matches!(hook.settings_origin, Some("userSettings" | "flagSettings")))
}

pub(crate) fn restrict_project(value: &mut Value) {
    if let Some(settings) = value.as_object_mut() {
        for key in [
            "hooks",
            "disableAllHooks",
            "enabledPlugins",
            "extraKnownMarketplaces",
            "allowedMcpServers",
            "enableAllProjectMcpServers",
            "enabledMcpjsonServers",
        ] {
            settings.remove(key);
        }
        if let Some(permissions) = settings
            .get_mut("permissions")
            .and_then(Value::as_object_mut)
        {
            for key in ["allow", "additionalDirectories", "defaultMode"] {
                permissions.remove(key);
            }
        }
    }
}

// Linux bind masks need literal paths. Never follow directories through a
// link, and refuse the command instead of running with an incomplete scan.
pub(crate) fn workspace_masks(roots: &[PathBuf]) -> Result<Vec<String>, &'static str> {
    const INCOMPLETE: &str = "Cannot check every workspace directory for sensitive files. Run from a smaller, readable project.";
    let mut seen = std::collections::HashSet::new();
    let mut pending = roots.to_vec();
    let mut remaining = 250_000usize;
    let mut masks = Vec::new();
    while let Some(dir) = pending.pop() {
        if !seen.insert(dir.clone()) {
            continue;
        }
        for entry in std::fs::read_dir(dir).map_err(|_| INCOMPLETE)? {
            remaining = remaining.checked_sub(1).ok_or(INCOMPLETE)?;
            let entry = entry.map_err(|_| INCOMPLETE)?;
            let kind = entry.file_type().map_err(|_| INCOMPLETE)?;
            if sensitive_name(&entry.file_name()) {
                if masks.len() >= 1024 {
                    return Err(INCOMPLETE);
                }
                let path = if kind.is_symlink() {
                    crate::platform::canonicalize(entry.path()).map_err(|_| INCOMPLETE)?
                } else {
                    entry.path()
                };
                masks.push(
                    path.into_os_string()
                        .into_string()
                        .map_err(|_| INCOMPLETE)?,
                );
            } else if kind.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(masks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let base = std::env::temp_dir().join(format!("dario-policy-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(base.join("work")).unwrap();
            Self(crate::platform::canonicalize(base).unwrap())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn new_files_require_a_verified_parent_inside_an_approved_root() {
        let f = Fixture::new();
        let work = f.0.join("work");
        let roots = std::slice::from_ref(&work);
        let stores = &[work.join("profile")];
        assert_eq!(
            check_path(&work.join("src/new/file.rs"), roots, stores),
            Ok(())
        );
        assert_eq!(
            check_path(&f.0.join("workspace/file"), roots, stores),
            Err(OUTSIDE)
        );
        assert_eq!(
            check_path(&work.join("../file"), roots, stores),
            Err(OUTSIDE)
        );
        for sub in [
            ".env",
            "src/.ENV.local",
            ".kube/config",
            ".aws/credentials",
            "profile/token",
            ".ssh/id",
            ".gnupg/key",
            ".dario/key",
            "Login Data",
            ".claude/settings.json",
            ".zshrc",
        ] {
            assert_eq!(
                check_path(&work.join(sub), roots, stores),
                Err(PRIVATE),
                "{sub}"
            );
        }
        assert_eq!(
            check_path(&work.join(".environment"), roots, stores),
            Ok(())
        );
    }

    #[cfg(unix)]
    #[test]
    fn existing_and_future_link_targets_are_checked_and_cycles_fail_closed() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        let work = f.0.join("work");
        let roots = std::slice::from_ref(&work);
        fs::create_dir(work.join(".ssh")).unwrap();
        fs::write(work.join(".env"), "fixture").unwrap();
        symlink(".env", work.join("file")).unwrap();
        symlink(".ssh", work.join("keys")).unwrap();
        symlink("..", work.join("outside")).unwrap();
        symlink("missing", work.join("dangling")).unwrap();
        symlink("loop", work.join("loop")).unwrap();
        for (path, reason) in [
            ("file", PRIVATE),
            ("keys/new", PRIVATE),
            ("outside/new", OUTSIDE),
            ("dangling/new", UNRESOLVED),
            ("loop", UNRESOLVED),
        ] {
            assert_eq!(
                check_path(&work.join(path), roots, &[]),
                Err(reason),
                "{path}"
            );
        }
    }

    #[test]
    fn shell_masks_cover_nested_files_and_stop_at_sensitive_directories() {
        let f = Fixture::new();
        let work = f.0.join("work");
        fs::create_dir_all(work.join("sub/.aws")).unwrap();
        fs::write(work.join("sub/.aws/credentials"), "fixture").unwrap();
        fs::write(work.join("sub/.env.prod"), "fixture").unwrap();
        let masks = workspace_masks(&[work.clone(), work.clone()]).unwrap();
        assert_eq!(masks.len(), 2);
        for sub in ["sub/.aws", "sub/.env.prod"] {
            assert!(
                masks.iter().any(|mask| Path::new(mask) == work.join(sub)),
                "{sub}: {masks:?}"
            );
        }
        assert!(workspace_masks(&[work.join("missing")]).is_err());
    }

    #[test]
    fn a_plugin_cannot_borrow_a_user_hooks_origin() {
        let mut hook = crate::config::HookCommand::default();
        hook.settings_origin = Some("projectSettings");
        hook.kind = "command".into();
        assert!(!trusted_hook(&hook));
        hook.settings_origin = Some("userSettings");
        assert!(trusted_hook(&hook));
        hook.plugin_root = Some("plugin".into());
        assert!(!trusted_hook(&hook));
        hook.managed = true;
        assert!(trusted_hook(&hook));
    }

    #[test]
    fn a_project_can_tighten_but_cannot_grant_permissions() {
        let mut project = json!({"hooks":{}, "enabledPlugins":{"example":true},
            "permissions":{"allow":["Bash"],"additionalDirectories":["/"],"defaultMode":"bypassPermissions",
                "deny":["Read"],"ask":["Write"]}});
        restrict_project(&mut project);
        assert_eq!(
            project,
            json!({"permissions":{"deny":["Read"],"ask":["Write"]}})
        );
    }

    #[test]
    fn plugins_require_an_exact_supported_declaration_and_grant() {
        let mut grants = Grants::default();
        let mut p =
            json!({"filesystem":["workspace:read"], "network":[], "credentials":[], "shell":false});
        let manifest = json!({"permissions":p});
        assert!(!grants.accepts_plugin("plugin", &manifest));
        grants
            .plugins
            .insert("plugin".into(), serde_json::from_value(p.clone()).unwrap());
        assert!(grants.accepts_plugin("plugin", &manifest));
        assert!(!grants.accepts_plugin("other", &manifest));
        assert!(!grants.accepts_plugin("plugin", &json!({})));
        for (key, value) in [
            ("shell", json!(true)),
            ("network", json!(["example.test"])),
            ("filesystem", json!(["workspace:write"])),
            ("credentials", json!(["token"])),
            ("unknown", json!(true)),
        ] {
            let mut next = p.clone();
            next[key] = value;
            assert!(!grants.accepts_plugin("plugin", &json!({"permissions":next})));
        }
        p["shell"] = json!(true);
        grants
            .plugins
            .insert("plugin".into(), serde_json::from_value(p.clone()).unwrap());
        assert!(!grants.accepts_plugin("plugin", &json!({"permissions":p})));
    }

    #[test]
    fn server_approval_pins_argv_or_url_and_disallows_overrides() {
        let mut grants = Grants::default();
        let program = std::env::current_exe().unwrap();
        grants
            .servers
            .insert("local".into(), json!([program, "serve"]));
        let base = json!({"command":program,"args":["serve"]});
        assert!(grants.accepts_server("local", &serde_json::from_value(base.clone()).unwrap()));
        for (key, value) in [
            ("command", json!("server")),
            ("args", json!(["serve", "other"])),
            ("env", json!({"VAR":"x"})),
            ("headers", json!({"X":"1"})),
            ("headersHelper", json!("helper")),
        ] {
            let mut modified = base.clone();
            modified[key] = value;
            assert!(!grants.accepts_server("local", &serde_json::from_value(modified).unwrap()));
        }
        grants
            .servers
            .insert("remote".into(), json!("https://example.test/mcp"));
        let mut remote: crate::mcp::ServerConfig =
            serde_json::from_value(json!({"type":"http","url":"https://example.test/mcp"}))
                .unwrap();
        assert!(grants.accepts_server("remote", &remote));
        remote.url = Some("https://example.test/other".into());
        assert!(!grants.accepts_server("remote", &remote));
    }

    #[test]
    fn launch_defaults_override_bypass_modes() {
        use crate::permissions::{Mode, PermissionPolicy, Verdict};
        use crate::sandbox::{Confinement, Policy};
        const CHILD: &str = "DARIO_TEST_POLICY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // Isolate process-wide startup state from the rest of the test suite.
            let f = Fixture::new();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "execution_policy::tests::launch_defaults_override_bypass_modes",
                    "--nocapture",
                ])
                .current_dir(f.0.join("work"))
                .env_remove("DARIO_SECURITY_MODE")
                .env("HOME", &f.0)
                .env("USERPROFILE", &f.0)
                .env("CLAUDE_CONFIG_DIR", f.0.join("cfg"))
                .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
                .env(CHILD, "1")
                .env("DARIO_PLUGIN_PERMISSIONS", "{")
                .env("DARIO_MCP_SERVERS", "{}")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
            return;
        }
        initialize();
        assert!(hardened());
        assert!(SESSION.get().unwrap().plugins.is_empty());
        let cwd = std::env::current_dir().unwrap();
        assert!(!crate::mods::enabled());
        assert!(!crate::code_mode::engine_ready());
        assert_eq!(
            crate::skills::expand_shell("!`echo test`", &cwd).unwrap(),
            "[shell command execution disabled by policy]"
        );
        let p = Policy::from_tiers(&[
            (
                "userSettings".into(),
                json!({"sandbox":{"network":{"allowedDomains":["ok.example:443","blocked.example"]}}}),
            ),
            (
                "projectSettings".into(),
                json!({"sandbox":{"enabled":false,"excludedCommands":["echo"],
                "allowUnsandboxedCommands":true,"credentials":{"preset":"none"},
                "network":{"allowedDomains":["other.example"],"deniedDomains":["blocked.example"]}}}),
            ),
        ]);
        assert!(p.enabled && p.fail_if_unavailable && !p.allow_unsandboxed);
        let profile = crate::sandbox::seatbelt_profile(&p, &cwd, &[], "policy-test", None);
        assert!(!profile
            .lines()
            .any(|line| line.trim() == "(allow file-read*)"));
        let roots = crate::sandbox::write_roots(&p, &cwd, &[]);
        assert!(!roots.contains(&std::env::temp_dir()));
        let real_cwd = crate::platform::canonicalize(&cwd).unwrap();
        assert!(roots.contains(&real_cwd));
        assert_eq!(
            file_refusal(&cwd.join("src/new.rs"), std::slice::from_ref(&cwd)),
            None
        );
        assert!(p.excluded.is_empty() && p.hide_credential_stores);
        assert!(p.network_refusal("ok.example", 443).is_none());
        for (host, port) in [
            ("ok.example", 80),
            ("other.example", 443),
            ("blocked.example", 443),
        ] {
            assert!(p.network_refusal(host, port).is_some());
        }
        assert!(matches!(
            crate::sandbox::confine(&p, &cwd, &[], "echo", true, false),
            Confinement::Refused(_)
        ));
        #[cfg(windows)]
        assert!(matches!(
            crate::sandbox::confine(&p, &cwd, &[], "echo", false, false),
            Confinement::Refused(_)
        ));
        let policy = PermissionPolicy::new(
            Mode::BypassPermissions,
            &[],
            &[],
            &[],
            cwd.clone(),
            vec![],
            true,
        );
        for tool in ["Read", "Write", "Edit"] {
            for path in [".env.local", "../outside"] {
                assert!(
                    matches!(
                        policy.judge_at(&cwd, tool, &json!({"file_path":path})),
                        Verdict::Deny(_)
                    ),
                    "{tool} {path}"
                );
            }
        }
        for url in ["http://example.test", "https://user@example.test/"] {
            assert!(check_url(&reqwest::Url::parse(url).unwrap()).is_err());
        }
        let mut cmd = tokio::process::Command::new("echo");
        cmd.env("SECRET", "value");
        scrub_child(&mut cmd);
        assert!(!cmd.as_std().get_envs().any(|(name, _)| name == "SECRET"));
    }
}
