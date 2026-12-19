use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;

use serde_json::Value;

pub(crate) mod automount;
mod bridge;
pub(crate) mod command_lists;
pub(crate) mod git_notes;
pub(crate) mod network;
mod grant_vet;
pub(crate) mod git_set_aside;
pub(crate) mod helper_env;
pub(crate) mod instructions;
pub(crate) mod programs;
mod proxy;
pub(crate) mod read_fence;
pub(crate) mod repositories;
pub(crate) mod scrub;
pub(crate) mod seccomp;
mod seatbelt_failure;
pub(crate) mod root_move_hold;
#[cfg(unix)]
pub(crate) mod runner_folders;
pub(crate) mod shown_lists;

pub(crate) async fn seatbelt_failure_text(policy: &Policy, profile: &str, output: &str, cwd: &Path, roots: &[PathBuf]) -> Option<String> {
    let mut denies = read_denies(policy, cwd);
    denies.extend(credential_stores(policy).map(|stores| stores.denies).unwrap_or_default());
    denies.extend(read_fence::plan(policy, cwd, roots).unwrap_or_default().denies);
    denies.extend(write_denies_for_roots(policy, cwd, roots));
    seatbelt_failure::replacement(profile, output, &denies, &crate::config::settings_sources()).await
}

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
pub const BWRAP: &str = "bwrap";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Seatbelt,
    Bubblewrap,
    None,
}

#[derive(Clone, Copy, Default)]
struct Strictest {
    any_true: bool,
    any_false: bool,
}

impl Strictest {
    fn feed(&mut self, value: bool) {
        if value {
            self.any_true = true;
        } else {
            self.any_false = true;
        }
    }

    fn get(self, default: bool, restrictive: bool) -> bool {
        if restrictive {
            self.any_true || (!self.any_false && default)
        } else {
            !self.any_false && (self.any_true || default)
        }
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Null => false,
        Value::Array(_) | Value::Object(_) => true,
    }
}

fn list_of(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

fn push_all(target: &mut Vec<String>, value: Option<&Value>) {
    for entry in list_of(value) {
        if !target.contains(&entry) {
            target.push(entry);
        }
    }
}

const NETWORK_ALLOWANCES: [&str; 6] = ["allowUnixSockets", "allowAllUnixSockets", "allowLocalBinding", "allowMachLookup", "httpProxyPort", "socksProxyPort"];
const PROXY_PORTS: [&str; 2] = ["httpProxyPort", "socksProxyPort"];

fn rule_contents(settings: &Value, kind: &str, tool: &str) -> Vec<String> {
    list_of(settings.pointer(&format!("/permissions/{kind}")))
        .into_iter()
        .filter_map(|rule| rule.trim().strip_prefix(tool)?.strip_prefix('(')?.strip_suffix(')').map(str::to_string))
        .filter(|content| !content.is_empty())
        .collect()
}

fn source_path(entry: &str, source: &str, rule: bool) -> PathBuf {
    let base = crate::config::settings_base(source).or_else(|| std::env::current_dir().ok()).unwrap_or_default();
    if let Some(rest) = entry.strip_prefix("//") {
        return PathBuf::from(format!("/{rest}"));
    }
    match entry.strip_prefix('/') {
        Some(rest) if rule => base.join(rest),
        _ => expand(entry, &base),
    }
}

fn trusted_read_deny_roots(tiers: &[(String, Value)]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for (source, settings) in tiers.iter().filter(|(source, _)| !matches!(source.as_str(), "projectSettings" | "localSettings")) {
        let files = settings.pointer("/sandbox/credentials/files").and_then(Value::as_array).into_iter().flatten();
        let paths = files
            .filter_map(|file| file.get("path").and_then(Value::as_str))
            .map(|path| source_path(path, source, false))
            .chain(rule_contents(settings, "deny", "Read").into_iter().map(|path| source_path(&path, source, true)))
            .chain(list_of(settings.pointer("/sandbox/filesystem/denyRead")).into_iter().map(|path| source_path(&path, source, false)));
        for path in paths {
            let real = if read_fence::has_glob(&path.to_string_lossy()) { path.clone() } else { resolve(&path) };
            for spelling in [path, real] {
                if !out.contains(&spelling) {
                    out.push(spelling);
                }
            }
        }
    }
    out
}

/// The known credential stores, in their default places in the home folder,
/// that `sandbox.credentials.preset` "standard" (the default) hides.
const CREDENTIAL_STORES: [&str; 9] = [".ssh", ".aws", ".config/gcloud", ".azure", ".okta", ".vault-token", ".terraform.d/credentials.tfrc.json", ".terraformrc", ".gnupg"];
const SSH_READABLE: [&str; 2] = ["known_hosts", "allowed_signers"];
const SSH_PUBLIC_KEYS_READABLE: usize = 100;

fn credential_preset(settings: &Value) -> Option<&str> {
    settings.pointer("/sandbox/credentials/preset").and_then(Value::as_str)
}

fn credential_store_names() -> impl Iterator<Item = PathBuf> {
    let home = home_dir();
    let standard = home.join(".claude");
    let storage = crate::keychain::storage_dir();
    let credentials = |dir: PathBuf| [dir.join(".credentials.json"), dir.join(".credentials.json.sealed")];
    let dario = home.join(".dario");
    let custom = (storage != standard && storage != dario).then(|| credentials(storage));
    CREDENTIAL_STORES.into_iter().map(move |store| home.join(store))
        .chain(custom.into_iter().flatten())
        .chain(credentials(dario))
        .chain(credentials(standard.clone()))
        .chain([standard.join(".device-keys.json")])
}

pub(crate) fn credential_store_paths() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let home = home_dir();
    let protected = [
        ".kube", ".netrc", ".npmrc", ".git-credentials", ".docker/config.json",
        ".mozilla/firefox", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware",
        "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox",
        "Library/Application Support/Microsoft Edge", "Library/Safari", "Library/Keychains",
        "AppData/Local/Google/Chrome/User Data", "AppData/Local/Microsoft/Edge/User Data",
        "AppData/Roaming/Mozilla/Firefox",
    ];
    let extra = crate::execution_policy::hardened().then(|| {
        protected.into_iter().map(|entry| home.join(entry)).chain(std::iter::once(crate::config::config_dir()))
    }).into_iter().flatten();
    for path in credential_store_names().chain(extra) {
        let real = resolve(&path);
        for spelling in [path, real] {
            if !out.contains(&spelling) {
                out.push(spelling);
            }
        }
    }
    out
}

/// A path and, when it is a link, the link itself in its real folder: a
/// read of a linked file needs both.
fn link_spellings(path: &Path) -> [PathBuf; 2] {
    let link = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => resolve(parent).join(name),
        _ => path.to_path_buf(),
    };
    [resolve(path), link]
}

pub(crate) struct CredentialStores {
    pub(crate) denies: Vec<PathBuf>,
    /// What stays readable in a hidden `~/.ssh`: known_hosts, allowed_signers
    /// and up to 100 public keys.
    pub(crate) readable: Vec<PathBuf>,
}

pub(crate) fn credential_stores(policy: &Policy) -> Option<CredentialStores> {
    if !policy.hide_credential_stores || policy.filesystem_disabled {
        return None;
    }
    let ssh = resolve(&home_dir().join(".ssh"));
    // Keep the store masked. The same vetted exceptions as for denyRead
    // reopen the store itself or a child, never an ancestor's whole subtree.
    let denies = credential_store_paths();
    if crate::execution_policy::hardened() {
        return Some(CredentialStores { denies, readable: Vec::new() });
    }
    let mut names: Vec<OsString> = SSH_READABLE.iter().map(OsString::from).collect();
    if let Ok(entries) = std::fs::read_dir(&ssh) {
        let mut keys: Vec<OsString> = entries.filter_map(Result::ok).map(|entry| entry.file_name()).filter(|name| name.to_string_lossy().ends_with(".pub")).collect();
        keys.sort();
        keys.truncate(SSH_PUBLIC_KEYS_READABLE);
        names.extend(keys);
    }
    let readable = names.iter().flat_map(|name| link_spellings(&ssh.join(name))).collect();
    Some(CredentialStores { denies, readable })
}

/// Describe the preset, not which logins happen to exist on this machine.
fn hidden_store_labels(policy: &Policy, cwd: &Path) -> Vec<&'static str> {
    if !policy.hide_credential_stores || !policy.filesystem_strict() {
        return Vec::new();
    }
    const LABELS: [&str; CREDENTIAL_STORES.len()] = [
        "SSH", "AWS", "Google Cloud", "Azure", "Okta", "Vault", "Terraform", "Terraform", "GnuPG",
    ];
    let grants: Vec<_> = policy.allow_read.iter().map(|entry| expand(entry, cwd)).collect();
    let mut labels = Vec::new();
    for (index, path) in credential_store_names().enumerate() {
        let label = LABELS.get(index).copied().unwrap_or("Claude Code sign-in tokens");
        if labels.last() != Some(&label) && !grants.contains(&path) {
            labels.push(label);
        }
    }
    labels
}

fn program_paths(exe: PathBuf) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(versions) = exe.parent().filter(|parent| parent.ends_with("versions")) {
        paths.push(versions.to_path_buf());
    }
    paths.push(exe);
    paths
}

static OWN_PROGRAM: LazyLock<Vec<PathBuf>> = LazyLock::new(|| {
    std::env::current_exe().map(|exe| program_paths(resolve(&exe))).unwrap_or_default()
});

// Keep the active profile first and protect both default stores even
// when a session uses a custom config directory.
fn profile_dirs(config: &Path, home: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![config.to_path_buf()];
    for dir in [home.join(".dario"), home.join(".claude")] {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

fn own_protected_paths() -> Vec<PathBuf> {
    let config = crate::config::config_dir();
    let home = home_dir();
    let claude_home = home.join(".claude");
    let homes = profile_dirs(&config, &home);
    let mut listed = vec![claude_home.join("bridge-spawn"), claude_home.join("child-logs"), config.join("seed-admin")];
    listed.extend(OWN_PROGRAM.iter().cloned());
    for home in &homes {
        listed.push(home.join("daemon"));
        listed.push(home.join("file-history"));
    }
    listed.extend(homes.iter().map(|home| home.join("cache").join("model-catalog")));
    listed.push(config.join("ide"));
    if std::env::var_os("CLAUDE_CONFIG_DIR").is_some() {
        listed.push(claude_home.join("ide"));
    }
    listed.push(config.join("rm-guard"));
    if !cfg!(windows) && crate::config::growthbook_safe_gate("bot_protected_tengu_mossy_lintel", true) {
        listed.push(claude_home.join("remote").join("run"));
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for path in listed {
        let real = resolve(&path);
        for spelling in [path, real] {
            if !out.contains(&spelling) {
                out.push(spelling);
            }
        }
    }
    if cfg!(target_os = "macos") && crate::config::growthbook_safe_gate("bot_protected_tengu_witty_minsky", true) {
        out.push(PathBuf::from("/dev/tty[p-w]*"));
    }
    out
}

fn glob_base(text: &str) -> PathBuf {
    let head = text.split(['*', '?', '[', ']']).next().unwrap_or_default();
    if head.ends_with('/') {
        let trimmed = head.trim_end_matches('/');
        PathBuf::from(if trimmed.is_empty() { "/" } else { trimmed })
    } else {
        Path::new(head).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/"))
    }
}

fn grant_under(roots: &[PathBuf], entry: &Path) -> bool {
    if roots.is_empty() {
        return false;
    }
    let fold = read_fence::fold_case();
    let text = entry.to_string_lossy();
    let glob = read_fence::has_glob(&text);
    let base = if glob { glob_base(&text) } else { entry.to_path_buf() };
    let candidates = [resolve(&base), base];
    roots.iter().any(|root| {
        let root_text = root.to_string_lossy();
        if !read_fence::has_glob(&root_text) {
            return candidates.iter().any(|candidate| read_fence::within(root, candidate, fold) || (glob && read_fence::within(candidate, root, fold)));
        }
        let root_base = glob_base(&root_text);
        if glob {
            return candidates.iter().any(|candidate| read_fence::within(&root_base, candidate, fold) || read_fence::within(candidate, &root_base, fold));
        }
        let Ok(matcher) = globset::GlobBuilder::new(&root_text).literal_separator(true).case_insensitive(fold).build() else {
            return false;
        };
        let matcher = matcher.compile_matcher();
        candidates.iter().any(|candidate| candidate.ancestors().any(|at| matcher.is_match(at)))
    })
}

fn log_dropped_grants(mandate: bool, read_guard: bool, mandate_writes: usize, denied_writes: usize, denied_reads: usize) {
    static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if mandate_writes + denied_writes + denied_reads == 0 || LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let why = if mandate {
        "admin sandbox mandate"
    } else if read_guard {
        "managed or --settings read deny"
    } else {
        "Claude Code's own read-deny paths"
    };
    let mut parts: Vec<String> = Vec::new();
    if mandate_writes > 0 {
        parts.push(format!("{mandate_writes} sandbox.filesystem.allowWrite / Edit allow-rule path(s) (admin sandbox mandate)"));
    }
    if denied_writes > 0 {
        parts.push(format!("{denied_writes} sandbox.filesystem.allowWrite / Edit allow-rule path(s) under a denied read path ({why})"));
    }
    if denied_reads > 0 {
        parts.push(format!("{denied_reads} sandbox.filesystem.allowRead path(s) inside a denied read path ({why})"));
    }
    crate::skills::debug_log_line(&format!(
        "[sandbox] filesystem grants restricted to trusted settings tiers: ignoring {} from project/local (or HKCU-backfilled policy) settings",
        parts.join(" and ")
    ));
}

fn log_dropped_network(mandate: bool, proxy_locked: bool, repo: &[&str], trusted: &[&str]) {
    static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !(mandate || proxy_locked) || LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let ordered = |names: &[&str]| -> String {
        NETWORK_ALLOWANCES.iter().filter(|name| names.contains(name)).copied().collect::<Vec<_>>().join(", ")
    };
    if !repo.is_empty() {
        let names = ordered(repo);
        crate::skills::debug_log_line(&if mandate {
            format!("[sandbox] admin sandbox mandate: ignoring sandbox.network.{names} from project/local settings")
        } else {
            format!("[sandbox] trusted network deny list or strict allowlist: ignoring sandbox.network.{names} from project/local settings (a project may not replace the filtering proxy)")
        });
    }
    if !trusted.is_empty() {
        crate::skills::debug_log_line(&format!(
            "[sandbox] network.allowManagedDomainsOnly: ignoring sandbox.network.{} from --settings/user settings; only managed settings may replace the filtering proxy",
            ordered(trusted)
        ));
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    pub enabled: bool,
    pub auto_allow_bash: bool,
    pub allow_unsandboxed: bool,
    pub fail_if_unavailable: bool,
    pub weaker_network_isolation: bool,
    pub allow_apple_events: bool,
    pub excluded: Vec<String>,
    pub filesystem_disabled: bool,
    pub allow_git_config: bool,
    pub allow_new_repositories: bool,
    pub allow_write: Vec<String>,
    pub deny_write: Vec<String>,
    pub deny_read: Vec<String>,
    pub allow_read: Vec<String>,
    pub repo_allow_read: Vec<String>,
    pub repo_allow_write: Vec<String>,
    #[cfg(unix)]
    pub(crate) runner_grants: Vec<PathBuf>,
    pub block_reads: bool,
    pub managed_read_paths_only: bool,
    pub allowed_domains: Vec<String>,
    pub denied_domains: Vec<String>,
    pub strict_allowlist: bool,
    pub(crate) managed_domains_only: bool,
    pub(crate) proxy_unsupported: bool,
    pub(crate) http_proxy_port: Option<u16>,
    pub(crate) socks_proxy_port: Option<u16>,
    pub(crate) credential_env: Vec<String>,
    pub(crate) hide_credential_stores: bool,
    pub allow_local_binding: bool,
    pub allow_all_unix_sockets: bool,
    pub allow_unix_sockets: Vec<String>,
    pub allow_mach_lookup: Vec<String>,
    pub allow_nested_userns: bool,
    pub weaker_nested: bool,
    pub denies_on_another_host: Vec<String>,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy {
            enabled: false,
            auto_allow_bash: true,
            allow_unsandboxed: true,
            fail_if_unavailable: false,
            weaker_network_isolation: false,
            allow_apple_events: false,
            excluded: Vec::new(),
            filesystem_disabled: false,
            allow_git_config: false,
            allow_new_repositories: false,
            allow_write: Vec::new(),
            deny_write: Vec::new(),
            deny_read: Vec::new(),
            allow_read: Vec::new(),
            repo_allow_read: Vec::new(),
            repo_allow_write: Vec::new(),
            #[cfg(unix)]
            runner_grants: Vec::new(),
            block_reads: false,
            managed_read_paths_only: false,
            allowed_domains: Vec::new(),
            denied_domains: Vec::new(),
            strict_allowlist: false,
            managed_domains_only: false,
            proxy_unsupported: false,
            http_proxy_port: None,
            socks_proxy_port: None,
            credential_env: Vec::new(),
            hide_credential_stores: false,
            allow_local_binding: false,
            allow_all_unix_sockets: false,
            allow_unix_sockets: Vec::new(),
            allow_mach_lookup: Vec::new(),
            allow_nested_userns: false,
            weaker_nested: false,
            denies_on_another_host: Vec::new(),
        }
    }
}

pub(crate) fn auto_allow_default() -> bool {
    !crate::config::growthbook_safe_gate("bot_protected_tengu_compiled_pudding", true)
}

impl Policy {
    pub fn from_tiers(tiers: &[(String, Value)]) -> Policy {
        Self::parse_tiers(tiers, crate::execution_policy::hardened())
    }

    fn parse_tiers(tiers: &[(String, Value)], hardened: bool) -> Policy {
        let mut policy = Policy::default();
        let mut enabled = Strictest::default();
        let mut auto_allow = Strictest::default();
        let mut unsandboxed = Strictest::default();
        let mut weaker_network = Strictest::default();
        let mut apple_events = Strictest::default();
        let mut fs_disabled = Strictest::default();
        let mut local_binding = Strictest::default();
        let mut all_unix = Strictest::default();
        let mut nested_userns = Strictest::default();
        let mut weaker_nested = Strictest::default();
        let mut allow_git_config = false;
        let mut fail_if_unavailable = false;
        let trusted = |source: &str| matches!(source, "userSettings" | "flagSettings" | "policySettings");
        policy.strict_allowlist = hardened || tiers.iter().any(|(source, settings)| trusted(source) && settings.pointer("/sandbox/network/strictAllowlist") == Some(&Value::Bool(true)));
        policy.allow_new_repositories = tiers.iter().rev()
            .filter(|(source, _)| trusted(source))
            .find_map(|(_, settings)| settings.pointer("/sandbox/allowNewRepositories")) == Some(&Value::Bool(true));
        let managed_only = tiers.iter().any(|(source, settings)| source == "policySettings" && settings.pointer("/sandbox/network/allowManagedDomainsOnly") == Some(&Value::Bool(true)));
        policy.managed_read_paths_only = tiers.iter().any(|(source, settings)| source == "policySettings" && settings.pointer("/sandbox/filesystem/allowManagedReadPathsOnly") == Some(&Value::Bool(true)));
        policy.block_reads = tiers.iter().any(|(_, settings)| settings.pointer("/permissions/blockReadsOutsideWorkingDirectories") == Some(&Value::Bool(true)));
        let managed_excluded_only =
            tiers.iter().any(|(source, settings)| source == "policySettings" && settings.pointer("/sandbox/allowManagedExcludedCommandsOnly") == Some(&Value::Bool(true)));
        let unsandboxed_forbidden = hardened || tiers.iter().any(|(source, settings)| {
            matches!(source.as_str(), "policySettings" | "flagSettings") && settings.pointer("/sandbox/allowUnsandboxedCommands") == Some(&Value::Bool(false))
        }) || managed_only;
        let excluded_from = |source: &str| {
            if managed_excluded_only { source == "policySettings" } else { !unsandboxed_forbidden || trusted(source) }
        };
        let mut dropped_excluded = 0;
        let trusted_network_lists = tiers.iter().any(|(source, settings)| {
            matches!(source.as_str(), "policySettings" | "flagSettings")
                && (!list_of(settings.pointer("/sandbox/network/deniedDomains")).is_empty() || rule_contents(settings, "deny", "WebFetch").iter().any(|content| content.starts_with("domain:")))
        });
        let proxy_locked = unsandboxed_forbidden || policy.strict_allowlist || trusted_network_lists;
        let network_fields: &[&str] = if unsandboxed_forbidden { &NETWORK_ALLOWANCES } else { &PROXY_PORTS };
        let network_from = |source: &str, field: &str| {
            let repo = matches!(source, "projectSettings" | "localSettings");
            !(proxy_locked && repo && network_fields.contains(&field)) && !(managed_only && PROXY_PORTS.contains(&field) && source != "policySettings")
        };
        let mut dropped_repo_network: Vec<&str> = Vec::new();
        let mut dropped_trusted_ports: Vec<&str> = Vec::new();
        let trusted_read_denies = tiers.iter().any(|(source, settings)| {
            matches!(source.as_str(), "policySettings" | "flagSettings")
                && (!list_of(settings.pointer("/sandbox/filesystem/denyRead")).is_empty()
                    || settings.pointer("/sandbox/credentials/files").and_then(Value::as_array).is_some_and(|files| !files.is_empty())
                    || !rule_contents(settings, "deny", "Read").is_empty())
        });
        let read_guard = unsandboxed_forbidden || trusted_read_denies;
        let hide_stores = tiers.iter().filter(|(source, _)| trusted(source)).filter_map(|(_, settings)| credential_preset(settings)).last() != Some("none")
            && !(cfg!(target_os = "linux") && scrub::enabled());
        let stores = if hide_stores { credential_store_paths() } else { Vec::new() };
        let managed_filesystem_lock = tiers.iter().any(|(source, settings)| {
            source == "policySettings"
                && (settings.pointer("/sandbox/filesystem").is_some_and(|filesystem| !filesystem.is_null())
                    || settings.pointer("/sandbox/credentials/files").and_then(Value::as_array).is_some_and(|files| files.iter().any(|file| file.get("mode").and_then(Value::as_str) == Some("deny")))
                    || credential_preset(settings) == Some("standard"))
        });
        let mut denied_roots = own_protected_paths();
        #[cfg(unix)]
        {
            policy.runner_grants = runner_folders::grants(tiers);
        }
        if read_guard {
            for root in trusted_read_deny_roots(tiers) {
                if !denied_roots.contains(&root) {
                    denied_roots.push(root);
                }
            }
        }
        let (mut mandate_writes, mut denied_writes, mut denied_reads) = (0usize, 0usize, 0usize);
        let (mut repo_read, mut repo_write, mut trusted_read, mut trusted_write) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut hosts = {
            let config = crate::config::config_dir();
            let own: Vec<String> = std::env::current_dir().ok().into_iter().chain([home_dir(), config]).map(|p| p.to_string_lossy().into_owned()).collect();
            let grants = |repo: bool| -> Vec<String> {
                tiers
                    .iter()
                    .filter(|(source, _)| matches!(source.as_str(), "projectSettings" | "localSettings") == repo)
                    .flat_map(|(source, settings)| list_of(settings.pointer("/sandbox/filesystem/allowWrite")).into_iter().map(move |entry| source_path(&entry, source, false).to_string_lossy().into_owned()))
                    .collect()
            };
            automount::Hosts::new(own, grants(false), grants(true))
        };
        for (source, settings) in tiers {
            let allow = (!managed_only || source == "policySettings") && (!policy.strict_allowlist || trusted(source));
            for (kind, domains) in [("deny", &mut policy.denied_domains), ("allow", &mut policy.allowed_domains)] {
                if kind == "allow" && !allow { continue; }
                for rule in settings.get("permissions").and_then(|permissions| permissions.get(kind)).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
                    if let Some(host) = rule.strip_prefix("WebFetch(domain:").and_then(|rule| rule.strip_suffix(')')) {
                        if !domains.iter().any(|domain| domain == host) { domains.push(host.to_owned()); }
                    }
                }
            }
            let Some(sandbox) = settings.get("sandbox").and_then(Value::as_object) else {
                continue;
            };
            if let Some(value) = sandbox.get("enabled") {
                enabled.feed(truthy(value));
            }
            if let Some(value) = sandbox.get("autoAllowBashIfSandboxed") {
                auto_allow.feed(truthy(value));
            }
            if let Some(value) = sandbox.get("allowUnsandboxedCommands") {
                unsandboxed.feed(truthy(value));
            }
            if sandbox.get("failIfUnavailable").is_some_and(truthy) {
                fail_if_unavailable = true;
            }
            if let Some(value) = sandbox.get("enableWeakerNetworkIsolation").map(truthy) {
                if !value || !unsandboxed_forbidden || trusted(source) {
                    weaker_network.feed(value);
                }
            }
            if let Some(value) = sandbox.get("allowAppleEvents") {
                apple_events.feed(truthy(value));
            }
            if let Some(value) = sandbox.get("allowNestedUserNamespaces") {
                nested_userns.feed(truthy(value));
            }
            if let Some(value) = sandbox.get("enableWeakerNestedSandbox") {
                weaker_nested.feed(truthy(value));
            }
            if excluded_from(source) {
                push_all(&mut policy.excluded, sandbox.get("excludedCommands"));
            } else {
                dropped_excluded += list_of(sandbox.get("excludedCommands")).len();
            }
            if let Some(fs) = sandbox.get("filesystem").and_then(Value::as_object) {
                let repo = matches!(source.as_str(), "projectSettings" | "localSettings");
                if let Some(value) = fs.get("disabled").map(truthy) {
                    if !value || !repo && (!managed_filesystem_lock || source == "policySettings") {
                        fs_disabled.feed(value);
                    }
                }
                if let Some(value) = fs.get("allowGitConfig") {
                    allow_git_config = truthy(value);
                }
                let mut writes = list_of(fs.get("allowWrite"));
                let mut reads = if policy.managed_read_paths_only && source != "policySettings" { Vec::new() } else { list_of(fs.get("allowRead")) };
                if repo {
                    if unsandboxed_forbidden {
                        mandate_writes += writes.len();
                        writes.clear();
                    }
                    let before = (writes.len(), reads.len());
                    let withheld = |entry: &String| {
                        let path = source_path(entry, source, false);
                        grant_under(&denied_roots, &path) || grant_under(&stores, &path)
                    };
                    writes.retain(|entry| !withheld(entry));
                    reads.retain(|entry| !withheld(entry));
                    denied_writes += before.0 - writes.len();
                    denied_reads += before.1 - reads.len();
                }
                let writes = Value::from(writes);
                let reads = Value::from(reads);
                push_all(&mut policy.allow_write, Some(&writes));
                for (what, target, field) in [("write deny", &mut policy.deny_write, "denyWrite"), ("read deny", &mut policy.deny_read, "denyRead")] {
                    for entry in list_of(fs.get(field)) {
                        let path = source_path(&entry, source, false).to_string_lossy().into_owned();
                        if hosts.drops(what, &path, &path, source) {
                            continue;
                        }
                        if !target.contains(&entry) {
                            target.push(entry);
                        }
                    }
                }
                push_all(&mut policy.allow_read, Some(&reads));
                push_all(if repo { &mut repo_read } else { &mut trusted_read }, Some(&reads));
                push_all(if repo { &mut repo_write } else { &mut trusted_write }, Some(&writes));
            }
            policy.proxy_unsupported |= sandbox.contains_key("credentials");
            if let Some(credentials) = sandbox.get("credentials").and_then(Value::as_object) {
                let repo = matches!(source.as_str(), "projectSettings" | "localSettings");
                for file in credentials.get("files").and_then(Value::as_array).into_iter().flatten() {
                    let mask = file.get("mode").and_then(Value::as_str) == Some("mask");
                    let Some(path) = file.get("path").and_then(Value::as_str) else { continue };
                    if mask && repo {
                        continue;
                    }
                    let path = source_path(path, source, false).to_string_lossy().into_owned();
                    if (!mask || !trusted(source)) && hosts.drops("credential file", &path, &path, source) {
                        continue;
                    }
                    if !policy.deny_read.contains(&path) {
                        policy.deny_read.push(path);
                    }
                }
                for entry in credentials.get("envVars").and_then(Value::as_array).into_iter().flatten() {
                    let Some(name) = entry.get("name").and_then(Value::as_str).filter(|name| *name != "PATH") else { continue };
                    if matches!(entry.get("mode").and_then(Value::as_str), Some("deny" | "mask")) && !policy.credential_env.iter().any(|kept| kept == name) {
                        policy.credential_env.push(name.to_string());
                    }
                }
            }
            if let Some(network) = sandbox.get("network").and_then(Value::as_object) {
                let from = |field: &str| network.get(field).filter(|_| network_from(source.as_str(), field));
                for &field in network_fields {
                    let set = network.get(field).is_some_and(|value| *value != Value::Bool(false));
                    if set && matches!(source.as_str(), "projectSettings" | "localSettings") && !network_from(source.as_str(), field) && !dropped_repo_network.contains(&field) {
                        dropped_repo_network.push(field);
                    }
                }
                for field in PROXY_PORTS {
                    if managed_only && matches!(source.as_str(), "flagSettings" | "userSettings") && network.contains_key(field) && !dropped_trusted_ports.contains(&field) {
                        dropped_trusted_ports.push(field);
                    }
                }
                policy.proxy_unsupported |= network.contains_key("tlsTerminate");
                let port = |field: &str| from(field).and_then(Value::as_u64).and_then(|port| u16::try_from(port).ok()).filter(|port| *port > 0);
                if let Some(http) = port("httpProxyPort") {
                    policy.http_proxy_port = Some(http);
                }
                if let Some(socks) = port("socksProxyPort") {
                    policy.socks_proxy_port = Some(socks);
                }
                if allow { push_all(&mut policy.allowed_domains, network.get("allowedDomains")); }
                push_all(&mut policy.denied_domains, network.get("deniedDomains"));
                push_all(&mut policy.allow_unix_sockets, from("allowUnixSockets"));
                push_all(&mut policy.allow_mach_lookup, from("allowMachLookup"));
                if let Some(value) = from("allowLocalBinding") {
                    local_binding.feed(truthy(value));
                }
                if let Some(value) = from("allowAllUnixSockets") {
                    all_unix.feed(truthy(value));
                }
            }
        }
        log_dropped_grants(unsandboxed_forbidden, read_guard, mandate_writes, denied_writes, denied_reads);
        log_dropped_network(unsandboxed_forbidden, proxy_locked, &dropped_repo_network, &dropped_trusted_ports);
        if dropped_excluded > 0 {
            let tiers = if managed_excluded_only { "managed settings" } else { "managed, --settings, or user settings" };
            let noun = if dropped_excluded == 1 { "entry" } else { "entries" };
            crate::skills::debug_log_line(&format!(
                "[sandbox] excludedCommands restricted to trusted settings tiers: ignoring {dropped_excluded} sandbox.excludedCommands {noun} not set by {tiers}"
            ));
        }
        if policy.strict_allowlist { policy.allowed_domains.retain(|entry| network::valid_allowed_entry(entry)); }
        policy.repo_allow_read = repo_read.into_iter().filter(|entry| !trusted_read.contains(entry)).collect();
        policy.repo_allow_write = repo_write.into_iter().filter(|entry| !trusted_write.contains(entry)).collect();
        policy.proxy_unsupported |= policy.denied_domains.iter().any(|entry| !network::valid_denied_entry(entry));
        policy.enabled = enabled.get(false, true);
        let scrubbed = scrub::enabled();
        policy.auto_allow_bash = !scrubbed && auto_allow.get(auto_allow_default(), false);
        policy.allow_unsandboxed = unsandboxed.get(true, false);
        policy.fail_if_unavailable = fail_if_unavailable;
        policy.weaker_network_isolation = weaker_network.get(false, false);
        policy.allow_apple_events = apple_events.get(false, false);
        policy.filesystem_disabled = fs_disabled.get(false, false);
        policy.allow_git_config = allow_git_config;
        policy.allow_local_binding = local_binding.get(false, false);
        policy.allow_all_unix_sockets = all_unix.get(false, false);
        let forced = scrub::sandbox_forced();
        policy.allow_nested_userns = !forced && nested_userns.get(false, false);
        policy.weaker_nested = !forced && weaker_nested.get(false, false);
        policy.managed_domains_only = managed_only;
        policy.hide_credential_stores = hide_stores;
        policy.denies_on_another_host = std::mem::take(&mut hosts.dropped);
        if hardened {
            // A repository can add restrictions, never grant an exception.
            policy.enabled = true;
            policy.fail_if_unavailable = true;
            policy.allow_unsandboxed = false;
            policy.auto_allow_bash = false;
            policy.excluded.clear();
            policy.block_reads = true;
            policy.filesystem_disabled = false;
            policy.hide_credential_stores = true;
            policy.allow_git_config = false;
            policy.allow_new_repositories = false;
            policy.allow_read.clear();
            policy.allow_write.clear();
            policy.repo_allow_read.clear();
            policy.repo_allow_write.clear();
            policy.weaker_network_isolation = false;
            policy.weaker_nested = false;
            policy.allow_nested_userns = false;
            policy.allow_apple_events = false;
            policy.allow_all_unix_sockets = false;
            policy.allow_local_binding = false;
            policy.allow_unix_sockets.clear();
            policy.allow_mach_lookup.clear();
            policy.http_proxy_port = None;
            policy.socks_proxy_port = None;
        }
        policy
    }

    pub fn session() -> std::sync::Arc<Policy> {
        SESSION.read().unwrap_or_else(|error| error.into_inner()).clone()
    }

    fn derive_session() -> Policy {
        let tiers = crate::config::settings_sources();
        let mut policy = Policy::from_tiers(&tiers);
        root_move_hold::apply(&mut policy, &tiers);
        policy
    }

    fn unshares_network(&self) -> bool {
        match self.backend() {
            Backend::Seatbelt => true,
            Backend::Bubblewrap => self.enabled,
            Backend::None => false,
        }
    }

    fn network_endpoints(&self) -> Option<&'static proxy::Endpoints> {
        if !self.unshares_network() || !self.active() || self.proxy_unsupported || eval_confined() { return None; }
        static ENDPOINTS: std::sync::OnceLock<Option<proxy::Endpoints>> = std::sync::OnceLock::new();
        ENDPOINTS
            .get_or_init(|| {
                let own = match (self.http_proxy_port, self.socks_proxy_port) {
                    (Some(_), Some(_)) => None,
                    _ => Some(proxy::ensure(&self.network_rules(), &Default::default(), self.http_proxy_port.is_none())?),
                };
                let http = self.http_proxy_port.or(own.map(|own| own.port))?;
                let socks = self.socks_proxy_port.or(own.map(|own| own.port))?;
                if self.http_proxy_port.is_some() {
                    crate::skills::debug_log_line(&format!("Using external HTTP proxy on port {http}"));
                }
                if self.socks_proxy_port.is_some() {
                    crate::skills::debug_log_line(&format!("Using external SOCKS proxy on port {socks}"));
                }
                Some(proxy::Endpoints { http, socks, token: own.and_then(|own| own.token.clone()) })
            })
            .as_ref()
    }

    /// Hooks run on the host, not inside the command's network namespace.
    /// Authenticate without a command id: a command's extra grants never apply.
    pub(crate) fn http_hook_proxy(&self) -> Option<(u16, reqwest::Proxy)> {
        let endpoints = self.network_endpoints()?;
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", endpoints.http)).ok()?;
        let proxy = match endpoints.token.as_deref() {
            Some(token) => proxy.basic_auth("srt", token),
            None => proxy,
        };
        Some((endpoints.http, proxy))
    }

    fn linux_bridge(&self) -> Option<Result<&'static bridge::Sockets, &'static str>> {
        if self.backend() != Backend::Bubblewrap {
            return None;
        }
        let endpoints = self.network_endpoints()?;
        Some(bridge::ensure(endpoints.http, endpoints.socks))
    }

    fn network_rules(&self) -> network::Rules {
        network::Rules {
            allowed_domains: self.allowed_domains.iter().filter(|entry| network::valid_allowed_entry(entry)).cloned().collect(),
            denied_domains: self.denied_domains.clone(),
            strict_allowlist: self.strict_allowlist,
            managed_only: self.managed_domains_only,
            ..Default::default()
        }
    }

    pub(crate) fn network_refusal(&self, host: &str, port: u16) -> Option<String> {
        let canonical = if network::ip_family(network::unbracket(host)) != 0 { network::canonical_host(host).unwrap_or_else(|| host.to_string()) } else { host.to_string() };
        let names = [canonical.as_str(), host];
        let covered = |list: &[String]| list.iter().any(|entry| names.iter().any(|name| network::entry_matches(name, port, entry)));
        if covered(&self.denied_domains) {
            return Some(if canonical == host {
                format!("{host} is in sandbox.network.deniedDomains")
            } else {
                format!("{host} ({canonical}) is in sandbox.network.deniedDomains")
            });
        }
        let allowed: Vec<String> = self.allowed_domains.iter().filter(|entry| network::valid_allowed_entry(entry)).cloned().collect();
        if self.strict_allowlist && !covered(&allowed) {
            return Some(format!("{host}:{port} is not in sandbox.network.allowedDomains"));
        }
        (self.managed_domains_only && !covered(&allowed))
            .then(|| format!("sandbox.network.allowManagedDomainsOnly is set and {host} is not in the policy allowlist"))
    }

    pub(crate) fn withhold_credential_env(&self, command: &mut tokio::process::Command) {
        for name in &self.credential_env {
            command.env_remove(name);
        }
    }

    fn java_agent(&self) -> Option<&'static Path> {
        if self.credential_env.iter().any(|name| name == "JAVA_TOOL_OPTIONS") {
            return None;
        }
        let jar = programs::proxy_agent()?;
        if self.hide_credential_stores && credential_store_paths().iter().any(|store| jar.starts_with(store)) {
            return None;
        }
        Some(jar)
    }

    pub(crate) fn set_proxy_env(&self, command: &mut tokio::process::Command, script: &str) -> String {
        if crate::execution_policy::hardened() {
            crate::execution_policy::scrub_child(command);
        }
        let bridged = self.backend() == Backend::Bubblewrap;
        let endpoints = self.network_endpoints().filter(|_| !bridged || matches!(self.linux_bridge(), Some(Ok(_))));
        let id = if crate::config::growthbook_safe_gate("tengu_glittery_frost", true) {
            proxy::random_command_id().unwrap_or_else(|| script.to_string())
        } else {
            script.to_string()
        };
        if endpoints.is_some() {
            proxy::Violations::global().remember(&id, script);
        }
        command.envs(match endpoints {
            Some(host) if bridged => bridged_environment(host, &id),
            _ => proxy::environment(endpoints, &id),
        });
        if endpoints.is_some() || self.allow_local_binding {
            let withheld = self.credential_env.iter().any(|name| name == "JAVA_TOOL_OPTIONS");
            let inherited = if withheld || crate::execution_policy::hardened() { None } else { crate::env_registry::env_str("JAVA_TOOL_OPTIONS") };
            let mut options = java_tool_options(inherited.as_deref());
            if endpoints.is_some() {
                if let Some(jar) = self.java_agent() {
                    options.push_str(" -javaagent:");
                    options.push_str(&jar.to_string_lossy());
                }
            }
            command.env("JAVA_TOOL_OPTIONS", options);
        }
        id
    }

    pub(crate) fn command_network_lists_offered(&self) -> bool {
        static OFFERED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *OFFERED.get_or_init(|| {
            crate::config::growthbook_pinned("tengu_flickering_rain").and_then(|value| value.as_bool()).unwrap_or(true)
                && self.enabled
                && self.available()
                && !crate::code_mode::active()
        })
    }

    pub(crate) fn network_lists_widen_nothing(&self) -> bool {
        self.managed_domains_only || self.strict_allowlist || eval_confined()
    }

    pub(crate) fn network_lists_refusal(&self, sandboxed: bool) -> Option<&'static str> {
        if !sandboxed {
            return Some("allowed_domains applies only to a command that runs in the sandbox, and this one would not (dangerouslyDisableSandbox, an excluded command, or no sandbox for this shell): remove it, or run the command sandboxed.");
        }
        self.network_lists_widen_nothing().then_some("allowed_domains cannot widen network access in this session: the configured sandbox allowlist is the whole allowlist here (a managed-domains-only or strictAllowlist policy, or a confined evaluation run). Remove allowed_domains and use a host the configured allowlist already covers.")
    }

    pub(crate) fn register_network_lists(&self, command_id: &str, allowed: &[String]) -> Result<CommandNetworkLists, String> {
        let mut domains: Vec<String> = Vec::new();
        if !self.network_lists_widen_nothing() {
            for entry in allowed {
                if !domains.contains(entry) {
                    domains.push(entry.clone());
                }
            }
        }
        proxy::register_command_network_lists(command_id, &domains)?;
        if self.http_proxy_port.is_some() {
            crate::skills::debug_log_line("registerCommandNetworkLists: network.httpProxyPort is set (an external proxy), so this list will never apply");
        }
        Ok(CommandNetworkLists(command_id.to_string()))
    }

    pub fn backend(&self) -> Backend {
        if cfg!(target_os = "macos") {
            Backend::Seatbelt
        } else if cfg!(target_os = "linux") {
            Backend::Bubblewrap
        } else {
            Backend::None
        }
    }

    pub fn available(&self) -> bool {
        match self.backend() {
            Backend::Seatbelt => seatbelt_usable(),
            Backend::Bubblewrap => bubblewrap_usable() && (!self.enabled || bridge::socat_failure().is_none()),
            Backend::None => false,
        }
    }

    pub fn active(&self) -> bool {
        scrub::sandbox_forced() || self.enabled && self.available()
    }

    pub fn auto_allows(&self, command: &str, disable_sandbox: bool) -> bool {
        self.auto_allow_bash && matches!(self.planned(command, disable_sandbox), Plan::Confined)
    }

    pub fn enforces_read_block(&self, cwd: &Path) -> bool {
        self.block_reads && self.would_enforce_read_block(cwd)
    }

    pub fn would_enforce_read_block(&self, cwd: &Path) -> bool {
        self.active() && self.filesystem_strict() && read_fence::not_applied(self, cwd).is_none()
    }

    pub fn filesystem_strict(&self) -> bool {
        !self.filesystem_disabled || scrub::enabled() && !crate::code_mode::startup::desktop_host()
    }

    fn repo_grants_withheld(&self, cwd: &Path, roots: &[PathBuf]) -> bool {
        self.block_reads
            && (read_fence::denies_any(self, cwd, roots)
                || cfg!(windows)
                || !self.managed_read_paths_only && crate::config::growthbook_safe_gate("bot_protected_tengu_mossy_heron", true))
    }

    pub fn planned(&self, command: &str, disable_sandbox: bool) -> Plan {
        if scrub::sandbox_forced() {
            return Plan::Confined;
        }
        if !self.enabled {
            return Plan::Unconfined;
        }
        let forced = eval_confined() || unsandboxed_commands_disabled();
        if disable_sandbox && !forced && self.allow_unsandboxed {
            return Plan::ByRequest;
        }
        if command.is_empty() {
            return if forced { Plan::Confined } else { Plan::Unconfined };
        }
        if !forced && excluded(self, command) {
            return Plan::Unconfined;
        }
        Plan::Confined
    }
}

static SESSION: LazyLock<std::sync::RwLock<std::sync::Arc<Policy>>> =
    LazyLock::new(|| std::sync::RwLock::new(std::sync::Arc::new(Policy::derive_session())));

pub(crate) fn log_runtime_lookup() {
    let policy = Policy::session();
    if policy.enabled && policy.backend() != Backend::None && programs::proxy_agent().is_none() {
        crate::skills::debug_log_line("Didn't use any global install of sandbox-runtime from PATH. If Java tools can't reach the network in the sandbox, run npm i -g --prefix ~/.npm-global @anthropic-ai/sandbox-runtime, then restart Claude Code.");
    }
}

pub(crate) fn refresh_session() {
    let next = Policy::derive_session();
    let mut slot = SESSION.write().unwrap_or_else(|error| error.into_inner());
    if **slot != next {
        *slot = std::sync::Arc::new(next);
    }
}

#[must_use]
pub(crate) struct CommandNetworkLists(String);

impl Drop for CommandNetworkLists {
    fn drop(&mut self) {
        proxy::unregister_command_network_lists(&self.0);
    }
}

static UNSANDBOXED_DISABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn disable_unsandboxed_commands() {
    UNSANDBOXED_DISABLED.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn unsandboxed_commands_disabled() -> bool {
    UNSANDBOXED_DISABLED.load(std::sync::atomic::Ordering::SeqCst)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Confined,
    ByRequest,
    Unconfined,
}

fn eval_confined() -> bool {
    crate::env_registry::env_bool("CLAUDE_CODE_EVAL_CONFINED")
}

#[derive(Clone, Debug, PartialEq)]
pub enum Confinement {
    Sandboxed(Wrap),
    Refused(&'static str),
    Unsandboxed { by_request: bool },
}

impl Confinement {
    pub fn wrap(&self) -> Option<&Wrap> {
        match self {
            Confinement::Sandboxed(wrap) => Some(wrap),
            Confinement::Unsandboxed { .. } | Confinement::Refused(_) => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Wrap {
    Seatbelt(String),
    Bubblewrap(Vec<String>, Option<bridge::Inner>),
}

fn bridged_environment(host: &proxy::Endpoints, id: &str) -> Vec<(String, String)> {
    let inside = proxy::Endpoints { http: bridge::HTTP_PORT, socks: bridge::SOCKS_PORT, token: host.token.clone() };
    let mut env = proxy::environment(Some(&inside), id);
    env.push(("CLAUDE_CODE_HOST_HTTP_PROXY_PORT".to_string(), host.http.to_string()));
    env.push(("CLAUDE_CODE_HOST_SOCKS_PROXY_PORT".to_string(), host.socks.to_string()));
    env
}

pub fn confine(policy: &Policy, cwd: &Path, roots: &[PathBuf], command: &str, disable_sandbox: bool, keep: bool) -> Confinement {
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if crate::execution_policy::hardened() && (disable_sandbox || command.trim().is_empty() || !policy.enabled) {
        return Confinement::Refused("Dario requires a nonempty command and an active sandbox. Sandbox bypass is disabled.");
    }
    let forced = scrub::sandbox_forced();
    let closed = !policy.allow_unsandboxed || unsandboxed_commands_disabled();
    if (policy.enabled || forced) && !policy.available() && (forced || eval_confined() || unsandboxed_commands_disabled() || keep || !excluded(policy, command)) {
        let required = forced || policy.fail_if_unavailable || closed || eval_confined();
        if policy.backend() == Backend::Bubblewrap {
            let error = BWRAP_FAILURE.as_deref().or_else(|| policy.enabled.then(bridge::socat_failure).flatten());
            if let Some(reason) = error {
                if required || (!disable_sandbox && !REPORTED.swap(true, std::sync::atomic::Ordering::AcqRel)) {
                    return Confinement::Refused(reason);
                }
            }
        }
        if required {
            return Confinement::Refused("Sandbox is required but failed to initialize. Restart to retry. Running it outside the sandbox (dangerouslyDisableSandbox) is not allowed either.");
        }
        if !disable_sandbox && !REPORTED.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return Confinement::Refused("Sandbox is enabled but failed to initialize. Sandboxing is disabled for the rest of this session; restart to retry.");
        }
    }
    if !policy.active() {
        if crate::execution_policy::hardened() {
            return Confinement::Refused("Dario requires an active sandbox.");
        }
        return Confinement::Unsandboxed { by_request: false };
    }
    let mut hardened;
    let policy = if crate::execution_policy::hardened() {
        let Ok(temp) = crate::temp_root::ensure() else {
            return Confinement::Refused("Dario could not create a private temporary directory.");
        };
        let scratch = crate::execution_policy::scratch_dir();
        if std::fs::create_dir_all(&scratch).is_err() || crate::temp_root::verify(&scratch).is_err() {
            return Confinement::Refused("Dario could not verify the sandbox temporary directory.");
        }
        if !roots.is_empty() && crate::execution_policy::file_refusal(cwd, roots).is_some() {
            return Confinement::Refused("Dario requires the command to run inside an approved workspace.");
        }
        let mut work = Vec::new();
        for dir in std::iter::once(cwd).chain(roots.iter().map(PathBuf::as_path)) {
            let Ok(dir) = crate::platform::canonicalize(dir) else {
                return Confinement::Refused("Dario could not resolve a working directory.");
            };
            if dir.parent().is_none() || home_dir().starts_with(&dir) || temp.starts_with(&dir)
                || crate::execution_policy::file_refusal(&dir, std::slice::from_ref(&dir)).is_some()
            {
                return Confinement::Refused("Run the command from a project directory outside credential stores, not a home or system root.");
            }
            work.push(dir);
        }
        hardened = policy.clone();
        match crate::execution_policy::workspace_masks(&work) {
            Ok(masks) => {
                hardened.deny_write.extend(masks.iter().cloned());
                hardened.deny_read.extend(masks);
            }
            Err(reason) => return Confinement::Refused(reason),
        }
        &hardened
    } else { policy };
    let plan = if keep || crate::execution_policy::hardened() { Plan::Confined } else { policy.planned(command, disable_sandbox) };
    match plan {
        Plan::ByRequest => Confinement::Unsandboxed { by_request: true },
        Plan::Unconfined => Confinement::Unsandboxed { by_request: false },
        Plan::Confined => match build(policy, cwd, roots, command) {
            Ok(Some(wrap)) => {
                note_wrap(policy, cwd, roots);
                if !policy.filesystem_disabled {
                    git_set_aside::first_look_in(write_grants(policy, cwd, roots).iter().map(PathBuf::as_path));
                }
                Confinement::Sandboxed(wrap)
            }
            Ok(None) if closed || forced || policy.fail_if_unavailable =>
                Confinement::Refused("Dario could not establish the required sandbox."),
            Ok(None) => Confinement::Unsandboxed { by_request: false },
            Err(reason) => Confinement::Refused(reason),
        },
    }
}

fn build(policy: &Policy, cwd: &Path, roots: &[PathBuf], command: &str) -> Result<Option<Wrap>, &'static str> {
    let tag = log_tag(command);
    Ok(match policy.backend() {
        Backend::Seatbelt => {
            let profile = seatbelt_profile(policy, cwd, roots, &tag, policy.network_endpoints().map(|endpoints| (endpoints.http, endpoints.socks)));
            let read = if policy.filesystem_disabled { "none" } else { "denyAllExcept" };
            let write = if policy.filesystem_disabled { "none" } else { "denyAllExcept" };
            crate::skills::debug_log_line(&format!(
                "[Sandbox macOS] Applied restrictions - network: true, read: {read}, write: {write}"
            ));
            Some(Wrap::Seatbelt(profile))
        }
        Backend::Bubblewrap => {
            let sockets = match policy.linux_bridge() {
                None => None,
                Some(Ok(sockets)) => {
                    if let Some(missing) = sockets.missing() {
                        return Err(missing);
                    }
                    Some(sockets)
                }
                Some(Err(reason)) => {
                    let required = scrub::sandbox_forced() || policy.fail_if_unavailable || !policy.allow_unsandboxed || unsandboxed_commands_disabled() || eval_confined();
                    return Err(bridge::refusal(reason, required));
                }
            };
            make_missing_added_dirs(policy, cwd, roots);
            let argv = bubblewrap_prefix(policy, cwd, roots, sockets);
            let inner = sockets.map(|sockets| {
                sockets.inner(seccomp::helper(policy.allow_all_unix_sockets).map(|helper| bridge::seccomp_prefix(&helper, policy.allow_nested_userns)))
            });
            let kinds = if policy.filesystem_disabled { "network" } else { "network, filesystem" };
            crate::skills::debug_log_line(&format!("[Sandbox Linux] Wrapped command with bwrap ({kinds} restrictions)"));
            Some(Wrap::Bubblewrap(argv, inner))
        }
        Backend::None => None,
    })
}

static ADDED_DIRS_MADE: LazyLock<std::sync::Mutex<Vec<PathBuf>>> = LazyLock::new(Default::default);
static ADDED_DIRS_NOT_MADE: LazyLock<std::sync::Mutex<Vec<PathBuf>>> = LazyLock::new(Default::default);

fn make_missing_added_dirs(policy: &Policy, cwd: &Path, roots: &[PathBuf]) {
    if policy.filesystem_disabled
        || !crate::config::growthbook_safe_gate("bot_protected_tengu_gleaming_bonbon", true)
        || !crate::config::growthbook_safe_gate("bot_protected_tengu_elegant_gosling", true)
    {
        return;
    }
    let grants = write_grants(policy, cwd, roots);
    for dir in missing_added_dirs(&grants, roots) {
        let made = make_dirs(&dir);
        if made.is_err() {
            let mut not_made = ADDED_DIRS_NOT_MADE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if !not_made.contains(&dir) {
                not_made.push(dir.clone());
                crate::skills::debug_log_line(&format!("[sandbox] could not make the added folder {}: a file, link, permission or network path is in the way. If it is missing, sandboxed commands cannot write there; if its name has glob characters they can, and its .claude files are not protected.", dir.display()));
            }
        }
    }
}

fn missing_added_dirs(grants: &[PathBuf], roots: &[PathBuf]) -> Vec<PathBuf> {
    roots
        .iter()
        .filter(|dir| dir.is_absolute() && !dir.to_string_lossy().contains(['*', '?']))
        .filter(|dir| matches!(crate::platform::canonicalize(dir), Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory)))
        .filter(|dir| dir.ancestors().skip(1).all(|ancestor| !std::fs::symlink_metadata(ancestor).is_ok_and(|meta| meta.file_type().is_symlink())))
        .filter(|dir| grants.iter().any(|grant| grant != *dir && dir.starts_with(grant)))
        .cloned()
        .collect()
}

fn make_dirs(dir: &Path) -> std::io::Result<()> {
    let missing: Vec<&Path> = dir.ancestors().take_while(|path| std::fs::symlink_metadata(path).is_err()).collect();
    for path in missing.into_iter().rev() {
        match std::fs::create_dir(path) {
            Ok(()) => {
                let mut made = ADDED_DIRS_MADE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if made.is_empty() {
                    remove_made_dirs_at_exit();
                }
                made.push(path.to_path_buf());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        if std::fs::symlink_metadata(path).map(|meta| !meta.is_dir()).unwrap_or(true) {
            return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory));
        }
    }
    Ok(())
}

fn remove_made_dirs_at_exit() {
    #[cfg(unix)]
    {
        extern "C" fn remove_made() {
            let mut made = ADDED_DIRS_MADE.lock().map(|made| made.clone()).unwrap_or_default();
            made.sort_by_key(|path| std::cmp::Reverse(path.as_os_str().len()));
            for path in made {
                let _ = std::fs::remove_dir(path);
            }
        }
        static ONCE: std::sync::Once = std::sync::Once::new();
        // SAFETY: `remove_made` is a plain `extern "C"` function with no arguments.
        ONCE.call_once(|| unsafe {
            libc::atexit(remove_made);
        });
    }
}

fn java_tool_options(inherited: Option<&str>) -> String {
    const FLAG: &str = "-Djava.net.preferIPv4Stack=true";
    match inherited.filter(|value| !value.is_empty()) {
        Some(value) if value.contains(FLAG) => value.to_string(),
        Some(value) => format!("{value} {FLAG}"),
        None => FLAG.to_string(),
    }
}

pub(crate) fn annotate_violations(command: &str, stderr: &str) -> String {
    proxy::annotate(command, stderr)
}

pub fn log_tag(command: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(command.as_bytes());
    let hex: String = digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect();
    format!("CMD64_{hex}_END_sbx")
}

pub fn excluded(policy: &Policy, command: &str) -> bool {
    if policy.excluded.is_empty() {
        return false;
    }
    let input = serde_json::json!({ "command": command });
    policy.excluded.iter().any(|pattern| {
        let rule = if pattern.contains('(') { pattern.clone() } else { format!("Bash({pattern})") };
        crate::permissions::Rule::parse(&rule).matches("Bash", &input)
    })
}

pub fn counted_as_sandboxed(policy: &Policy, command: &str, disable_sandbox: bool) -> bool {
    policy.active() && policy.planned(command, disable_sandbox) == Plan::Confined
}

pub const KEPT_BY_CHECK_NOTE: &str = "This command started in the sandbox because its permission check relied on the sandbox, although the settings or this call's input exempt it. Sandbox limits may explain a failure here. Running it again repeats the permission check, which may keep it in the sandbox again.";

#[derive(Clone)]
struct Noted {
    command: String,
    disable_sandbox: bool,
    sandboxed: bool,
}

impl Noted {
    fn of(input: &Value) -> Noted {
        let command = input.get("command").and_then(Value::as_str).unwrap_or_default().to_string();
        let disable_sandbox = input.get("dangerouslyDisableSandbox").and_then(Value::as_bool) == Some(true);
        let sandboxed = counted_as_sandboxed(&Policy::session(), &command, disable_sandbox);
        Noted { command, disable_sandbox, sandboxed }
    }
}

struct CheckRecord {
    tool_use_id: String,
    checked: Noted,
    rewrite: Option<Noted>,
}

static CHECKED: std::sync::Mutex<Vec<CheckRecord>> = std::sync::Mutex::new(Vec::new());
const CHECKED_KEPT: usize = 64;

pub fn note_check(tool_use_id: &str, checked: &Value, rewrite: Option<&Value>) {
    let record = CheckRecord { tool_use_id: tool_use_id.to_string(), checked: Noted::of(checked), rewrite: rewrite.map(Noted::of) };
    let mut held = CHECKED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    held.retain(|held| held.tool_use_id != tool_use_id);
    if held.len() >= CHECKED_KEPT {
        held.remove(0);
    }
    held.push(record);
}

pub fn kept_by_check(tool_use_id: &str, command: &str, disable_sandbox: bool) -> bool {
    let record = {
        let mut held = CHECKED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(at) = held.iter().position(|held| held.tool_use_id == tool_use_id) else { return false };
        held.remove(at)
    };
    if let Some(rewrite) = record.rewrite.filter(|rewrite| rewrite.command == command && rewrite.disable_sandbox == disable_sandbox) {
        return rewrite.sandboxed;
    }
    record.checked.sandboxed && (!disable_sandbox || record.checked.disable_sandbox)
}

static SEATBELT_USABLE: LazyLock<bool> = LazyLock::new(|| {
    Path::new(SANDBOX_EXEC).exists()
});

fn seatbelt_usable() -> bool {
    *SEATBELT_USABLE
}

pub(crate) fn wsl1() -> bool {
    crate::platform::platform() == crate::platform::Platform::Wsl && crate::platform::os_release().ends_with("-Microsoft")
}

static BWRAP_FAILURE: LazyLock<Option<String>> = LazyLock::new(|| {
    if wsl1() {
        return Some("sandbox is enabled but WSL1 is not supported (requires WSL2)".into());
    }
    let setting = programs::BWRAP.setting();
    let Some(path) = programs::BWRAP.find(setting.as_deref()) else {
        return Some(match setting {
            Some(path) => format!("bubblewrap (bwrap) not executable at {path}"),
            None => "bubblewrap (bwrap) not installed".to_string(),
        });
    };
    bubblewrap_failure(path).map(|failure| failure.command_message())
});

fn bubblewrap_usable() -> bool {
    BWRAP_FAILURE.is_none()
}

fn resolve(path: &Path) -> PathBuf {
    if let Ok(canonical) = crate::platform::canonicalize(path) {
        return canonical;
    }
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cursor = path;
    while let Some(parent) = cursor.parent() {
        let Some(name) = cursor.file_name() else {
            break;
        };
        rest.push(name);
        if let Ok(canonical) = crate::platform::canonicalize(parent) {
            let mut out = canonical;
            for name in rest.iter().rev() {
                out.push(name);
            }
            return out;
        }
        cursor = parent;
    }
    path.to_path_buf()
}

fn expand(entry: &str, cwd: &Path) -> PathBuf {
    if entry == "~" {
        return home_dir();
    }
    if let Some(rest) = entry.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    let path = Path::new(entry);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

pub(crate) fn worktree_add_dir(raw: &Path, launch: &Path, worktree: &Path) -> PathBuf {
    let normalize = |path: &Path| {
        let mut result = PathBuf::new();
        for part in path.components() {
            match part {
                std::path::Component::ParentDir => { result.pop(); }
                std::path::Component::CurDir => (),
                other => result.push(other.as_os_str()),
            }
        }
        result
    };
    let text = raw.to_string_lossy();
    let value = text.trim();
    if value == "~" { return home_dir(); }
    if let Some(rest) = value.strip_prefix("~/") { return normalize(&home_dir().join(rest)); }
    if Path::new(value).is_absolute() { return normalize(Path::new(value)); }
    let launch = normalize(launch);
    let target = normalize(&launch.join(value));
    let place = |relative: &Path| if worktree.is_absolute() && relative.as_os_str().is_empty() { worktree.to_path_buf() } else { worktree.join(relative) };
    let moved = match target.strip_prefix(&launch) {
        Ok(relative) => place(relative),
        Err(_) => {
            let common = target.components().zip(launch.components()).take_while(|(a, b)| a == b).count();
            let fixed: PathBuf = target
                .components()
                .enumerate()
                .take_while(|(index, part)| *index < common || !part.as_os_str().to_string_lossy().contains(['*', '?', '[']))
                .map(|(_, part)| part)
                .collect();
            if launch.starts_with(&fixed) && !(worktree.is_absolute() && target.starts_with(worktree)) {
                place(Path::new(""))
            } else {
                target
            }
        }
    };
    // A path that ends in white space keeps it behind a trailing `/.`.
    let shown = moved.to_string_lossy();
    if shown.trim_end() == shown { moved } else { PathBuf::from(format!("{shown}{}.", std::path::MAIN_SEPARATOR)) }
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

pub fn write_roots(policy: &Policy, cwd: &Path, roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in write_grants(policy, cwd, roots) {
        let path = resolve(&path);
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

fn write_grants(policy: &Policy, cwd: &Path, roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = vec![cwd.to_path_buf()];
    out.extend(roots.iter().cloned());
    let withheld = !policy.repo_allow_write.is_empty() && policy.repo_grants_withheld(cwd, roots);
    let entries: Vec<(&String, PathBuf)> =
        policy.allow_write.iter().filter(|entry| !(withheld && policy.repo_allow_write.contains(entry))).map(|entry| (entry, expand(entry, cwd))).collect();
    let vet = GrantVet::new(policy, cwd, roots, entries.iter().map(|(_, path)| path.clone()).collect());
    for (entry, path) in entries {
        if !vet.withholds(grant_vet::List::AllowWrite, entry, &path) {
            out.push(path);
        }
    }
    if crate::execution_policy::hardened() {
        out.push(crate::execution_policy::scratch_dir());
        return out;
    }
    // `$TMPDIR` and the shared temp root, canonicalized (`/private/var/...`).
    out.push(std::env::temp_dir());
    out.push(PathBuf::from("/tmp"));
    out
}

struct GrantVet {
    writable: Vec<PathBuf>,
    read_denies: Vec<PathBuf>,
    given: Vec<PathBuf>,
}

impl GrantVet {
    fn new(policy: &Policy, cwd: &Path, roots: &[PathBuf], given: Vec<PathBuf>) -> GrantVet {
        let mut writable: Vec<PathBuf> = Vec::new();
        for written in std::iter::once(cwd.to_path_buf()).chain(roots.iter().cloned()).chain(given.iter().cloned()).chain([std::env::temp_dir(), PathBuf::from("/tmp")]) {
            let resolved = resolve(&written);
            for path in [written, resolved] {
                if !writable.contains(&path) {
                    writable.push(path);
                }
            }
        }
        GrantVet { writable, read_denies: read_denies(policy, cwd), given }
    }

    fn withholds(&self, list: grant_vet::List, literal: &str, path: &Path) -> bool {
        let Some(reason) = grant_vet::withheld(list, path, &self.writable, &self.read_denies, &self.given) else { return false };
        crate::skills::debug_log_line(&format!("[sandbox] withheld {} {literal}: {reason}", list.name()));
        true
    }
}

#[derive(Default)]
struct SessionWraps {
    granted: Vec<PathBuf>,
    undecidable: bool,
    unconfined: bool,
}

static SESSION_WRAPS: std::sync::Mutex<SessionWraps> = std::sync::Mutex::new(SessionWraps { granted: Vec::new(), undecidable: false, unconfined: false });

fn session_wraps() -> std::sync::MutexGuard<'static, SessionWraps> {
    SESSION_WRAPS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn decidable(path: &Path) -> Option<PathBuf> {
    grant_vet::real(path).map(|found| found.path)
}

fn granted_spellings(grants: Vec<PathBuf>) -> (Vec<PathBuf>, bool) {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut undecidable = false;
    for written in grants {
        let resolved = decidable(&written);
        undecidable |= resolved.is_none();
        for path in std::iter::once(written).chain(resolved) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    (out, undecidable)
}

fn note_wrap(policy: &Policy, cwd: &Path, roots: &[PathBuf]) {
    let (granted, undecidable) = if policy.filesystem_disabled { (Vec::new(), false) } else { granted_spellings(write_grants(policy, cwd, roots)) };
    let mut wraps = session_wraps();
    if policy.filesystem_disabled {
        wraps.unconfined = true;
        return;
    }
    wraps.undecidable |= undecidable;
    for path in granted {
        if !wraps.granted.contains(&path) {
            wraps.granted.push(path);
        }
    }
}

fn rewind_folders_from(wraps: &SessionWraps, now: (Vec<PathBuf>, bool), filesystem_disabled: bool) -> Vec<PathBuf> {
    let (now, undecidable) = now;
    if filesystem_disabled || wraps.unconfined || wraps.undecidable || undecidable {
        return vec![PathBuf::from("/")];
    }
    let mut out = wraps.granted.clone();
    for path in now {
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

pub(crate) fn rewind_write_folders(policy: &Policy, cwd: &Path, roots: &[PathBuf]) -> Vec<PathBuf> {
    if policy.backend() == Backend::None || !policy.active() {
        return Vec::new();
    }
    let now = if policy.filesystem_disabled { (Vec::new(), false) } else { granted_spellings(write_grants(policy, cwd, roots)) };
    rewind_folders_from(&session_wraps(), now, policy.filesystem_disabled)
}

pub fn write_denies(policy: &Policy, cwd: &Path) -> Vec<PathBuf> {
    write_denies_for_roots(policy, cwd, &[])
}

const DOTENV_FILES: [&str; 8] = [
    ".env",
    ".env.local",
    ".env.development",
    ".env.development.local",
    ".env.test",
    ".env.test.local",
    ".env.production",
    ".env.production.local",
];

const CLAUDE_FOLDER_RUNS: [&str; 8] = ["skills", "commands", "agents", "hooks", "settings.json", "settings.local.json", "scheduled_tasks.json", "loop.md"];

fn write_denies_for_roots(policy: &Policy, cwd: &Path, roots: &[PathBuf]) -> Vec<PathBuf> {
    let home = home_dir();
    let config = crate::config::config_dir();
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |path: PathBuf| {
        let real = resolve(&path);
        if path != real && !out.contains(&real) { out.push(real); }
        if !out.iter().any(|seen| seen == &path) {
            out.push(path);
        }
    };
    for name in [
        ".dario",
        ".claude",
        ".claude.json",
        ".gitconfig",
        ".config/git",
        ".ssh",
        ".netrc",
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".bunfig.toml",
        ".config/gh",
        ".config/glab-cli",
        ".config/pip",
        ".pip",
        ".local/bin",
        ".bash_profile",
        ".bashrc",
        ".bash_aliases",
        ".bash_login",
        ".bash_logout",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".zlogin",
        ".zlogout",
        "runners",
        "actions-runner",
    ] {
        add(home.join(name));
    }
    add(config);
    let storage = crate::keychain::storage_dir();
    add(storage.join(".credentials.json"));
    add(storage.join(".credentials.json.sealed"));
    for file in crate::agents::flag_agents_files() {
        add(file);
    }
    let mut visited = std::collections::HashSet::new();
    for root in std::iter::once(cwd).chain(roots.iter().map(PathBuf::as_path)).chain(crate::worktree_launch::launch_dir()) {
        let root = resolve(root);
        let mut past_home = false;
        for ancestor in root.ancestors() {
            if !visited.insert(ancestor.to_path_buf()) { break; }
            if automount::is_autofs_map_root(ancestor) { continue; }
            let dot = ancestor.join(".claude");
            for name in ["launch.json", "workflows", "routines", "output-styles"] {
                add(resolve(&dot).join(name));
                add(dot.join(name));
            }
            add(ancestor.join(".mcp.json"));
            if !past_home {
                for name in CLAUDE_FOLDER_RUNS {
                    add(resolve(&dot).join(name));
                    add(dot.join(name));
                }
            }
            past_home |= ancestor == home;
        }
    }
    for name in CLAUDE_FOLDER_RUNS {
        add(home.join(".dario").join(name));
        add(home.join(".claude").join(name));
    }
    for name in [
        ".mcp.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude/skills",
        ".claude/agents",
        ".claude/commands",
        ".claude/hooks",
        ".claude/scheduled_tasks.json",
        ".claude/loop.md",
        "bunfig.toml",
        "package.json",
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "node_modules/.bin",
        ".git/modules",
        ".git/hooks",
        ".git/config.lock",
        ".git/config.worktree",
        ".git/config.worktree.lock",
        ".git/commondir",
        ".git/worktrees",
        ".gitmodules",
        ".git/info/exclude",
        ".git/glab-cli",
        ".github",
        ".vscode",
        ".idea",
        "scripts",
    ] {
        add(cwd.join(name));
    }
    if let Some((launch, folder)) = crate::session::start_folder::recorded_for(std::iter::once(cwd).chain(roots.iter().map(PathBuf::as_path))) {
        for dir in folder.ancestors().take_while(|dir| dir.starts_with(&launch)) {
            for name in [
                ".mcp.json",
                ".claude/settings.json",
                ".claude/settings.local.json",
                ".claude/skills",
                ".claude/agents",
                ".claude/commands",
                ".claude/hooks",
                ".claude/scheduled_tasks.json",
                ".claude/loop.md",
                ".claude/launch.json",
                ".claude/workflows",
                ".claude/routines",
                ".claude/output-styles",
            ] {
                add(dir.join(name));
            }
        }
    }
    if scrub::enabled() {
        for name in DOTENV_FILES {
            add(cwd.join(name));
        }
    }
    if !policy.allow_git_config {
        add(cwd.join(".git/config"));
    }
    for dir in std::iter::once(cwd).chain(roots.iter().map(PathBuf::as_path)) {
        let Some(admin) = linked_admin_dir(dir) else { continue };
        if let Some(common) = common_git_dir(&admin) {
            for name in GIT_DIR_DENIES {
                add(common.join(name));
            }
            if !policy.allow_git_config {
                add(common.join("config"));
            }
        }
    }
    for admin in write_carve_outs(cwd, roots) {
        for name in ["config.worktree", "config.worktree.lock", "commondir", "gitdir"] {
            add(admin.join(name));
        }
    }
    add(PathBuf::from("/tmp/inline-comments-buffer.jsonl"));
    #[cfg(unix)]
    {
        add(home.join(".claude/state"));
        let extra = crate::env_registry::env_raw("CLAUDE_RUNNER_DENY_WRITE_FOLDERS");
        for path in runner_folders::denied(&home, crate::worktree_launch::launch_dir().unwrap_or(cwd), &policy.runner_grants, extra) {
            add(path);
        }
    }
    for path in github_actions_denies(cwd, |name| std::env::var(name).ok().filter(|value| !value.is_empty())) {
        add(path);
    }
    for entry in &policy.deny_write {
        out.push(resolve(&expand(entry, cwd)));
    }
    out
}

const GIT_DIR_DENIES: [&str; 9] = ["modules", "hooks", "config.lock", "config.worktree", "config.worktree.lock", "commondir", "worktrees", "info/exclude", "glab-cli"];

fn linked_admin_dir(dir: &Path) -> Option<PathBuf> {
    let dot_git = dir.join(".git");
    let text = std::fs::read_to_string(&dot_git).ok()?;
    let admin = resolve(&dir.join(text.lines().next()?.strip_prefix("gitdir:")?.trim()));
    let back = std::fs::read_to_string(admin.join("gitdir")).ok()?;
    (resolve(&admin.join(back.trim())) == resolve(&dot_git)).then_some(admin)
}

fn common_git_dir(admin: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(admin.join("commondir")).ok()?;
    Some(resolve(&admin.join(text.trim())))
}

fn write_carve_outs(cwd: &Path, roots: &[PathBuf]) -> Vec<PathBuf> {
    let dirs: Vec<&Path> = std::iter::once(cwd).chain(roots.iter().map(PathBuf::as_path)).collect();
    let admins: Vec<PathBuf> = dirs.iter().filter_map(|dir| linked_admin_dir(dir)).filter_map(|admin| crate::platform::canonicalize(admin).ok()).collect();
    let folders = std::iter::once(cwd.join(".git/worktrees")).chain(admins.iter().filter_map(|admin| common_git_dir(admin)).map(|common| common.join("worktrees")));
    let mut denied: Vec<PathBuf> = Vec::new();
    for folder in folders {
        if let Some(real) = worktrees_folder_real_path(&folder) {
            if !denied.contains(&real) {
                denied.push(real);
            }
        }
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for admin in admins {
        if admin.parent().is_some_and(|parent| denied.iter().any(|worktrees| worktrees == parent)) && !out.contains(&admin) {
            out.push(admin);
        }
    }
    out
}

fn worktrees_folder_real_path(folder: &Path) -> Option<PathBuf> {
    match crate::platform::canonicalize(folder) {
        Ok(real) => Some(real),
        Err(error) => {
            let code = match crate::platform::errno(&error) {
                Some(libc::ELOOP) => "ELOOP",
                Some(libc::ENAMETOOLONG) => "ENAMETOOLONG",
                _ => return None,
            };
            static TOLD: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
            let mut told = TOLD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if !told.iter().any(|seen| seen == folder) {
                told.push(folder.to_path_buf());
                crate::skills::debug_log_line(&format!(
                    "[Sandbox] cannot resolve {} ({code}: a link loop or a path too long); treated as no folder, so there are no linked worktrees under it to protect. If it is a link you did not create, remove it.",
                    folder.display()
                ));
            }
            None
        }
    }
}

pub fn github_actions_denies(cwd: &Path, env: impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(file) = env("GITHUB_ENV") {
        if let Some(dir) = Path::new(&file).parent() {
            out.push(dir.to_path_buf());
        }
    }
    if let Some(action) = env("GITHUB_ACTION_PATH") {
        if let Some(at) = action.find("/_actions/") {
            out.push(PathBuf::from(&action[..at + "/_actions".len()]));
        }
        out.push(PathBuf::from(action));
    }
    if let Some(event) = env("GITHUB_EVENT_PATH") {
        out.push(PathBuf::from(event));
    }
    if let Some(workspace) = env("GITHUB_WORKSPACE") {
        if resolve(Path::new(&workspace)) != resolve(cwd) {
            for name in [
                ".git/hooks",
                ".git/config",
                ".git/config.lock",
                ".git/config.worktree",
                ".git/config.worktree.lock",
                ".git/commondir",
                ".git/worktrees",
                ".git/modules",
                ".git/info/exclude",
                ".git/glab-cli",
                ".gitmodules",
                ".github",
                ".claude",
            ] {
                out.push(Path::new(&workspace).join(name));
            }
        }
    }
    out
}

pub fn read_denies(policy: &Policy, cwd: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for name in ["/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock", "/run/buildkit/buildkitd.sock", "/run/dbus", "/run/user"] {
        out.push(resolve(Path::new(name)));
    }
    for entry in &policy.deny_read {
        out.push(resolve(&expand(entry, cwd)));
    }
    out
}

fn runner_read_masks(get: crate::env_registry::Getter<'_>) -> Vec<PathBuf> {
    if !crate::env_registry::env_bool_in(get, "CLAUDE_RUNNER_DENY_READ_IN_SANDBOX") {
        return Vec::new();
    }
    let mut masks = Vec::new();
    for name in ["CLAUDE_RUNNER_DENY_READ_FILE", "CLAUDE_RUNNER_DENY_READ_REAL_FILE"] {
        let Some(path) = crate::env_registry::env_raw_in(get, name).map(PathBuf::from).filter(|path| path.is_absolute()) else { continue };
        let path = resolve(&path);
        if !masks.contains(&path) {
            masks.push(path);
        }
    }
    masks
}

fn quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| format!("\"{text}\""))
}

fn filter(path: &Path, carve_outs: &[PathBuf]) -> String {
    let base = format!("(subpath {})", quote(&path.to_string_lossy()));
    let inner: Vec<String> = carve_outs
        .iter()
        .filter(|allowed| allowed.starts_with(path))
        .map(|allowed| format!("(require-not (subpath {}))", quote(&allowed.to_string_lossy())))
        .collect();
    if inner.is_empty() {
        base
    } else {
        format!("(require-all {base} {})", inner.join(" "))
    }
}

pub fn seatbelt_profile(policy: &Policy, cwd: &Path, roots: &[PathBuf], tag: &str, proxy_ports: Option<(u16, u16)>) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("(version 1)".to_string());
    lines.push(format!("(deny default (with message {}))", quote(tag)));
    lines.push(String::new());
    lines.push(format!("; LogTag: {tag}"));
    lines.extend(BASE_BODY.iter().map(|line| line.to_string()));
    if policy.weaker_network_isolation {
        lines.push("; trustd.agent - needed for Go TLS certificate verification (weaker network isolation)".to_string());
        lines.push("(allow mach-lookup (global-name \"com.apple.trustd.agent\"))".to_string());
    }
    if policy.allow_apple_events {
        lines.push("; Apple Events - opt-in; needed for open/osascript to talk to other apps (appleeventsd)".to_string());
        lines.push("(allow appleevent-send)".to_string());
        lines.push("(allow mach-lookup (global-name \"com.apple.coreservices.appleevents\"))".to_string());
        lines.push("; Launch Services open requests need the lsopen operation plus, on".to_string());
        lines.push("; macOS 14/15, coreservicesd and the quarantine resolver - without".to_string());
        lines.push("; these open fails with -10822 kLSServerCommunicationErr or -54".to_string());
        lines.push("(allow lsopen)".to_string());
        lines.push("(allow mach-lookup (global-name \"com.apple.CoreServices.coreservicesd\"))".to_string());
        lines.push("(allow mach-lookup (global-name \"com.apple.coreservices.quarantine-resolver\"))".to_string());
    }
    if !policy.allow_mach_lookup.is_empty() {
        lines.push("; User-specified XPC/Mach services".to_string());
        for name in &policy.allow_mach_lookup {
            match name.strip_suffix('*') {
                Some(prefix) => lines.push(format!("(allow mach-lookup (global-name-prefix {}))", quote(prefix))),
                None => lines.push(format!("(allow mach-lookup (global-name {}))", quote(name))),
            }
        }
    }
    lines.extend(BASE_TAIL.iter().map(|line| line.to_string()));

    lines.push("; Network".to_string());
    if policy.allow_local_binding {
        lines.push("(allow network-bind (local ip \"*:*\"))".to_string());
        lines.push("(allow network-inbound (local ip \"*:*\"))".to_string());
        lines.push("(allow network-outbound (remote ip \"localhost:*\"))".to_string());
    }
    if policy.allow_all_unix_sockets {
        lines.push("(allow system-socket (socket-domain AF_UNIX))".to_string());
        lines.push("(allow network-bind (local unix-socket (path-regex #\"^/\")))".to_string());
        lines.push("(allow network-outbound (remote unix-socket (path-regex #\"^/\")))".to_string());
    } else if !policy.allow_unix_sockets.is_empty() {
        lines.push("(allow system-socket (socket-domain AF_UNIX))".to_string());
        for socket in &policy.allow_unix_sockets {
            let path = resolve(&expand(socket, cwd));
            let literal = quote(&path.to_string_lossy());
            lines.push(format!("(allow network-bind (local unix-socket (subpath {literal})))"));
            lines.push(format!("(allow network-outbound (remote unix-socket (subpath {literal})))"));
        }
    }
    if let Some((http, socks)) = proxy_ports {
        for port in if socks == http { vec![http] } else { vec![http, socks] } {
            lines.push("(deny network-bind network-inbound".to_string());
            lines.push(format!("  (local ip \"*:{port}\")"));
            lines.push(format!("  (with message {}))", quote(tag)));
            lines.push(format!("(allow network-outbound (remote ip \"localhost:{port}\"))"));
        }
    }
    lines.push(String::new());

    lines.push("; File read".to_string());
    if policy.filesystem_disabled {
        lines.push("(allow file-read*)".to_string());
    } else {
        if crate::execution_policy::hardened() {
            // System runtimes and verified work roots, without a blanket
            // read grant for unrelated user files or the shared temp tree.
            lines.push("(allow file-read-metadata (vnode-type DIRECTORY))".into());
            for dir in ["/System", "/usr", "/bin", "/sbin", "/Library/Apple", "/Library/Developer",
                        "/Applications/Xcode.app", "/opt/homebrew", "/private/etc", "/dev"] {
                lines.push(format!("(allow file-read* (subpath {}))", quote(dir)));
            }
            for root in write_roots(policy, cwd, roots) {
                lines.push(format!("(allow file-read* (subpath {}))", quote(&root.to_string_lossy())));
            }
        } else {
            lines.push("(allow file-read*)".to_string());
        }
        let withheld = !policy.repo_allow_read.is_empty() && policy.repo_grants_withheld(cwd, roots);
        let fence = read_fence::plan(policy, cwd, roots).unwrap_or_default();
        let vet = GrantVet::new(policy, cwd, roots, policy.allow_write.iter().map(|entry| expand(entry, cwd)).collect());
        let mut allows: Vec<PathBuf> = policy
            .allow_read
            .iter()
            .filter(|entry| !(withheld && policy.repo_allow_read.contains(entry)))
            .map(|entry| (entry, expand(entry, cwd)))
            .filter(|(entry, path)| !vet.withholds(grant_vet::List::AllowRead, entry, path))
            .flat_map(|(_, path)| link_spellings(&path))
            .chain(fence.reopens)
            .collect();
        let mut denies = read_denies(policy, cwd);
        denies.extend(fence.denies.into_iter().filter(|path| !denies.contains(path)).collect::<Vec<_>>());
        if let Some(stores) = credential_stores(policy) {
            denies.extend(stores.denies.into_iter().filter(|path| !denies.contains(path)).collect::<Vec<_>>());
            allows.extend(stores.readable);
        }
        if !denies.is_empty() {
            lines.push("(deny file-read*".to_string());
            for path in &denies {
                lines.push(format!("  {}", filter(path, &allows)));
            }
            lines.push(format!("  (with message {}))", quote(tag)));
            lines.push("(allow file-read-metadata".to_string());
            lines.push("  (vnode-type DIRECTORY))".to_string());
        }
    }
    lines.push(String::new());

    for mask in runner_read_masks(&crate::env_registry::process_env) {
        lines.push(format!("(deny file-read* {} (with message {}))", filter(&mask, &[]), quote(tag)));
    }

    lines.push("; File write".to_string());
    if policy.filesystem_disabled {
        lines.push("(allow file-write*)".to_string());
    } else {
        let write = write_roots(policy, cwd, roots);
        if write.is_empty() {
            lines.push("(deny file-write*)".to_string());
        } else {
            lines.push("(allow file-write*".to_string());
            for root in &write {
                lines.push(format!("  (subpath {})", quote(&root.to_string_lossy())));
            }
            lines.push(format!("  (with message {}))", quote(tag)));
        }
        let denies = write_denies_for_roots(policy, cwd, roots);
        repositories::profile(&mut lines, cwd, policy.allow_new_repositories, policy.allow_git_config, tag);
        let carve_outs = write_carve_outs(cwd, roots);
        if !denies.is_empty() {
            lines.push("(deny file-write*".to_string());
            for path in &denies {
                lines.push(format!("  {}", filter(path, &carve_outs)));
            }
            lines.push(format!("  (with message {}))", quote(tag)));
        }
    }
    for path in OWN_PROGRAM.iter() {
        lines.push(format!("(deny file-write* (subpath {}) (with message {}))", quote(&path.to_string_lossy()), quote(tag)));
    }
    lines.join("\n")
}

const BWRAP_READ_DIRS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libx32",
    "/usr/libexec",
    "/usr/share",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/local/lib",
    "/usr/local/lib32",
    "/usr/local/lib64",
    "/usr/local/libx32",
    "/usr/local/libexec",
    "/usr/local/share",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/localtime",
];

fn bind(argv: &mut Vec<String>, flag: &str, path: &Path) {
    let text = path.to_string_lossy().to_string();
    argv.push(flag.to_string());
    argv.push(text.clone());
    argv.push(text);
}

pub fn bubblewrap_prefix(policy: &Policy, cwd: &Path, roots: &[PathBuf], bridge: Option<&bridge::Sockets>) -> Vec<String> {
    bubblewrap_argv(policy, cwd, roots, scrub::sandbox_forced().then(scrub::lists).as_ref(), bridge)
}

// A hidden directory needs writable mount points for its read exceptions
// during setup, but must not silently accept writes once the shell starts.
fn mask_read(argv: &mut Vec<String>, path: &Path, reopened: &[PathBuf]) {
    let dest = path.to_string_lossy().into_owned();
    if reopened.iter().any(|allowed| allowed == path) {
        bind(argv, "--ro-bind", path);
    } else if path.is_dir() {
        argv.extend(["--tmpfs".into(), dest.clone()]);
        for allowed in reopened.iter().filter(|allowed| allowed.starts_with(path) && allowed.exists()) {
            bind(argv, "--ro-bind", allowed);
        }
        argv.extend(["--remount-ro".into(), dest]);
    } else {
        argv.extend(["--ro-bind".into(), "/dev/null".into(), dest]);
    }
}

fn linux_read_masks(policy: &Policy, cwd: &Path, roots: &[PathBuf], scrubbed: Option<&scrub::Lists>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut denied: Vec<_> = policy.deny_read.iter().map(|entry| resolve(&expand(entry, cwd))).collect();
    let mut reopened = Vec::new();
    if !policy.allow_read.is_empty() {
        let withheld = !policy.repo_allow_read.is_empty() && policy.repo_grants_withheld(cwd, roots);
        let vet = GrantVet::new(policy, cwd, roots, policy.allow_write.iter().map(|entry| expand(entry, cwd)).collect());
        for entry in &policy.allow_read {
            if withheld && policy.repo_allow_read.contains(entry) {
                continue;
            }
            let path = expand(entry, cwd);
            if !vet.withholds(grant_vet::List::AllowRead, entry, &path) {
                reopened.extend(link_spellings(&path));
            }
        }
    }
    if let Some(stores) = credential_stores(policy) {
        denied.extend(stores.denies.into_iter().filter(|store| resolve(store) == *store));
        reopened.extend(stores.readable);
    }
    if let Some(lists) = scrubbed {
        let forced: Vec<_> = lists.deny_read.iter().map(|path| resolve(Path::new(path))).collect();
        reopened.retain(|path| !forced.iter().any(|deny| path.starts_with(deny)));
        denied.extend(forced);
    }
    for mask in runner_read_masks(&crate::env_registry::process_env) {
        reopened.retain(|path| !path.starts_with(&mask));
        denied.push(mask);
    }
    reopened.sort_unstable();
    reopened.dedup();
    denied.sort_unstable();
    let mut masks: Vec<PathBuf> = Vec::new();
    for path in denied {
        if masks.last() == Some(&path) || !path.exists() {
            continue;
        }
        // A nested target doesn't exist in an empty parent mount. It only
        // needs a separate mask if we bind a subtree back over that parent.
        if masks.iter().rev().find(|parent| path.starts_with(parent)).is_some_and(|parent| {
            !reopened.iter().any(|grant| grant.starts_with(parent) && path.starts_with(grant))
        }) {
            continue;
        }
        masks.push(path);
    }
    (masks, reopened)
}

/// With a network bridge, the unix-socket filter is applied by the bridge's
/// shell to the command alone, so it does not follow the `--` here.
fn bubblewrap_argv(policy: &Policy, cwd: &Path, roots: &[PathBuf], scrubbed: Option<&scrub::Lists>, bridge: Option<&bridge::Sockets>) -> Vec<String> {
    let mut argv: Vec<String> = vec!["--new-session".into(), "--die-with-parent".into()];
    if scrubbed.is_none() || policy.enabled {
        argv.push("--unshare-net".into());
        if let Some(sockets) = bridge {
            argv.extend(sockets.bind_args());
        }
    }
    if policy.filesystem_disabled && scrubbed.is_none() {
        argv.extend(["--bind".into(), "/".into(), "/".into()]);
        for mask in runner_read_masks(&crate::env_registry::process_env) {
            if mask.exists() {
                mask_read(&mut argv, &mask, &[]);
            }
        }
    } else {
        for dir in BWRAP_READ_DIRS {
            let path = Path::new(dir);
            if path.exists() {
                bind(&mut argv, "--ro-bind", path);
            }
        }
        let mut write: Vec<PathBuf> = if crate::execution_policy::hardened() {
            Vec::new()
        } else {
            scrubbed.map(|lists| lists.allow_write.iter().map(PathBuf::from).collect()).unwrap_or_default()
        };
        write.extend(write_roots(policy, cwd, roots));
        let (masks, reopened) = linux_read_masks(policy, cwd, roots, scrubbed);
        let hidden = |path: &Path| masks.iter().any(|mask| path.starts_with(mask));
        for root in &write {
            if !hidden(root) && root.is_dir() {
                bind(&mut argv, "--bind", root);
            }
        }
        let mut masked = std::collections::HashSet::new();
        let denies = write_denies_for_roots(policy, cwd, roots);
        for deny in denies.iter().filter(|deny| !hidden(deny)) {
            if deny.exists() {
                bind(&mut argv, "--ro-bind", deny);
            } else if [".claude/launch.json", ".claude/workflows", ".claude/routines", ".claude/output-styles"].iter().any(|name| deny.ends_with(*name))
                && write.iter().any(|root| root.is_dir() && deny.starts_with(root)) {
                let dest = deny.ancestors().take_while(|p| !p.exists()).last().unwrap_or(deny);
                if masked.insert(dest.to_path_buf()) {
                    let dest = dest.to_string_lossy().into_owned();
                    if Path::new(&dest) == deny && deny.ends_with(".claude/launch.json") {
                        argv.extend(["--ro-bind".into(), "/dev/null".into(), dest]);
                    } else {
                        argv.extend(["--tmpfs".into(), dest.clone(), "--remount-ro".into(), dest]);
                    }
                }
            }
        }
        // The session's own worktrees' admin folders are writable again
        // inside the denied `.git/worktrees`, but for the files git trusts.
        for admin in write_carve_outs(cwd, roots) {
            if hidden(&admin) || !admin.is_dir() {
                continue;
            }
            bind(&mut argv, "--bind", &admin);
            for deny in denies.iter().filter(|deny| deny.starts_with(&admin) && !hidden(deny) && deny.exists()) {
                bind(&mut argv, "--ro-bind", deny);
            }
        }
        if let Some(lists) = scrubbed {
            // A deny that is not there yet is masked at its first missing
            // component, so the writable folder above it cannot create it
            // (`all` puts most of them down as stand-ins first).
            for deny in lists.deny_write.iter().map(PathBuf::from).filter(|deny| !hidden(deny)) {
                if deny.exists() {
                    bind(&mut argv, "--ro-bind", &deny);
                } else if write.iter().any(|root| root.is_dir() && deny.starts_with(root)) {
                    let dest = deny.ancestors().take_while(|path| !path.exists()).last().unwrap_or(&deny).to_path_buf();
                    if masked.insert(dest.clone()) {
                        argv.extend(["--ro-bind".into(), "/dev/null".into(), dest.to_string_lossy().into_owned()]);
                    }
                }
            }
        }
        for mask in &masks {
            mask_read(&mut argv, mask, &reopened);
        }
    }
    if let Some(sockets) = bridge {
        let socat = Path::new(&sockets.socat);
        if socat.is_absolute() && !BWRAP_READ_DIRS.iter().any(|dir| socat.starts_with(dir)) {
            bind(&mut argv, "--ro-bind", socat);
        }
        if let Some(jar) = policy.java_agent() {
            bind(&mut argv, "--ro-bind", jar);
        }
    }
    // Even an explicitly writable installation must not let a command
    // replace the program that will enforce the next sandbox.
    for path in OWN_PROGRAM.iter() {
        bind(&mut argv, "--ro-bind", path);
    }
    argv.extend(["--dev".into(), "/dev".into(), "--unshare-pid".into()]);
    argv.extend(["--unshare-user".into(), "--cap-drop".into(), "ALL".into()]);
    if euid_is_root() && !holds_setfcap() {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| crate::skills::debug_log_at("WARN", &format!("[Sandbox Linux] {ROOT_WITHOUT_SETFCAP}")));
    }
    if policy.weaker_nested {
        argv.extend(["--bind".into(), "/proc".into(), "/proc".into()]);
    } else {
        argv.extend(["--proc".into(), "/proc".into()]);
    }
    argv.extend(["--unsetenv".into(), "SRT_ALLOW_NESTED_USERNS".into()]);
    let helper = seccomp::helper(policy.allow_all_unix_sockets);
    match &helper {
        Some(exe) => {
            if !OWN_PROGRAM.contains(exe) {
                bind(&mut argv, "--ro-bind", exe);
            }
            if bridge.is_none() {
                argv.extend(["--setenv".into(), "ARGV0".into(), seccomp::ARGV0.into()]);
            }
            crate::skills::debug_log_line("[Sandbox Linux] Applying seccomp filter for Unix socket blocking");
        }
        None if policy.allow_all_unix_sockets => crate::skills::debug_log_line("[Sandbox Linux] Skipping seccomp filter - allowAllUnixSockets is enabled"),
        None => crate::skills::debug_log_at("WARN", "[Sandbox Linux] apply-seccomp binary not available - unix socket blocking disabled. Install @anthropic-ai/sandbox-runtime globally for full protection."),
    }
    if !policy.allow_nested_userns {
        match programs::BWRAP.configured().filter(|path| !policy.weaker_nested && bubblewrap_disables_userns(path)) {
            Some(path) => {
                argv.push("--disable-userns".into());
                argv.extend(first_process_masks(&path));
            }
            None if helper.is_none() => {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| crate::skills::debug_log_at("WARN", "[Sandbox Linux] no seccomp helper in use, and bubblewrap cannot disable user namespaces (needs 0.8.0 or later, not setuid, and no enableWeakerNestedSandbox) - a sandboxed command that creates one can undo the write denies"));
            }
            None => {}
        }
    }
    argv.push("--chdir".into());
    argv.push(cwd.to_string_lossy().to_string());
    argv.push("--".into());
    // The helper runs first and then `exec`s the shell (`ARGV0=apply-seccomp
    // <helper> <shell> -c …`).
    if bridge.is_none() {
        argv.extend(helper.map(|exe| exe.to_string_lossy().into_owned()));
    }
    argv
}

const ROOT_WITHOUT_SETFCAP: &str = "running as uid 0 without CAP_SETFCAP in this process's capability bounding set - on kernels that enforce the CAP_SETFCAP requirement for mapping uid 0 into a user namespace (Linux 5.12 and distribution backports) every sandboxed command fails while writing a uid map (\"Operation not permitted\"). Grant CAP_SETFCAP to this process, or run as a non-root user";

fn euid_is_root() -> bool {
    crate::platform::geteuid() == Some(0)
}

fn holds_setfcap() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else { return false };
    let mask = |name: &str| {
        status.lines().find_map(|line| line.strip_prefix(name)).and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
    };
    match (mask("CapBnd:"), mask("CapInh:")) {
        (Some(bounding), Some(inheritable)) => ((bounding | inheritable) >> 31) & 1 == 1,
        _ => false,
    }
}

fn bubblewrap_disables_userns(path: &Path) -> bool {
    static ANSWER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ANSWER.get_or_init(|| {
        let Ok(meta) = std::fs::metadata(path) else { return false };
        if crate::platform::mode(&meta) & 0o4000 != 0 {
            return false;
        }
        let mut probe = crate::platform::command(path);
        probe.arg("--help").stdin(Stdio::null());
        helper_env::scrub(&mut probe);
        let Ok(out) = probe.output() else { return false };
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        !text.trim().is_empty() && text.contains("--disable-userns")
    })
}

const APPARMOR_TRIAL: [&str; 6] = ["--unshare-user", "--unshare-net", "--dev-bind", "/", "/", "/usr/bin/true"];

static APPARMOR_REFUSED: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"setting up uid map: Permission denied|Failed RTM_NEWADDR").expect("static regex"));

struct Trial {
    ran: bool,
    exit_code: Option<i32>,
    stderr: String,
}

fn apparmor_refusal_with(switch: Option<String>, bwrap: Option<PathBuf>, trial: impl FnOnce(&Path) -> Trial) -> Option<String> {
    if switch?.trim() != "1" {
        return None;
    }
    let bwrap = bwrap?;
    let run = trial(&bwrap);
    let code = run.exit_code.filter(|_| run.ran)?;
    if code == 0 {
        return None;
    }
    crate::skills::debug_log_at(
        "WARN",
        &format!(
            "[sandbox] kernel.apparmor_restrict_unprivileged_userns=1 and the bubblewrap trial ({} {}) exited {code}: {}",
            bwrap.display(),
            APPARMOR_TRIAL.join(" "),
            run.stderr.trim()
        ),
    );
    if !APPARMOR_REFUSED.is_match(&run.stderr) {
        return None;
    }
    let line = run
        .stderr
        .split('\n')
        .map(|line| line.trim())
        .map(|line| line.strip_prefix("bwrap: ").unwrap_or(line))
        .find(|line| APPARMOR_REFUSED.is_match(line))
        .map(|line| String::from_utf16_lossy(&line.encode_utf16().take(80).collect::<Vec<u16>>()))
        .unwrap_or_default();
    Some(format!(
        "Ubuntu's AppArmor restriction on user namespaces stops bubblewrap here (\"{line}\"). Add bubblewrap's AppArmor profile from https://code.claude.com/docs/en/sandboxing, or run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (holds until reboot), then restart Claude Code"
    ))
}

#[derive(Clone)]
enum BubblewrapFailure {
    AppArmor(String),
    Trial { why: &'static str, remedy: String },
}

impl BubblewrapFailure {
    fn explanation(&self) -> String {
        match self {
            Self::AppArmor(message) => message.clone(),
            Self::Trial { why, remedy } => format!("{why}. Ask whoever manages the machine or container this session runs on to {remedy}."),
        }
    }

    fn command_message(&self) -> String {
        let detail = match self {
            Self::AppArmor(message) => message.clone(),
            Self::Trial { why, remedy } => format!("{why}. No sandboxed command can run here, and trying again won't help. Whoever manages this machine or its container can {remedy}."),
        };
        format!("The sandbox couldn't start, so this command didn't run. {detail}")
    }
}

fn trial_refusal(run: &Trial, limit: Option<&str>, label: Option<&str>) -> Option<BubblewrapFailure> {
    if run.ran && run.exit_code == Some(0) {
        return None;
    }
    let (why, remedy) = if limit.map(str::trim) == Some("0") || run.stderr.lines().any(|line| {
        let line = line.strip_prefix("bwrap: ").unwrap_or(line);
        ["No permissions to create new namespace", "No permissions to create a new namespace", "No permissions to creating new namespace"]
            .iter().any(|prefix| line.starts_with(prefix))
    }) {
        ("the system doesn't let bubblewrap create a user namespace, which the sandbox needs", "allow unprivileged user namespaces".to_string())
    } else if label.and_then(|value| value.split(':').nth(2)).is_some_and(|domain| domain.ends_with("_t") && domain != "unconfined_t") {
        ("SELinux doesn't let bubblewrap set up the sandbox for this session's user", "stop confining that user, or allow bubblewrap in the SELinux policy".to_string())
    } else {
        ("bubblewrap, which the sandbox needs, fails to start", format!("find out why `bwrap {}` fails for this session's user", APPARMOR_TRIAL.join(" ")))
    };
    Some(BubblewrapFailure::Trial { why, remedy })
}

fn bubblewrap_failure(path: PathBuf) -> Option<BubblewrapFailure> {
    static ANSWER: std::sync::OnceLock<(PathBuf, Option<BubblewrapFailure>)> = std::sync::OnceLock::new();
    let probe = || {
        let mut command = crate::platform::command(&path);
        command.args(APPARMOR_TRIAL).current_dir("/").env_clear().envs([("PATH", "/usr/bin:/bin"), ("USER_TYPE", "external"), ("NODE_ENV", "production")]);
        let run = match crate::plugin_market::git_env::run_with_timeout(&mut command, Some(std::time::Duration::from_millis(2000))) {
            Ok(run) => Trial {
                ran: !run.timed_out && run.output.status.code().is_some(),
                exit_code: run.output.status.code(),
                stderr: String::from_utf8_lossy(&run.output.stderr).into_owned(),
            },
            Err(_) => Trial { ran: false, exit_code: None, stderr: String::new() },
        };
        if run.ran && run.exit_code == Some(0) {
            return None;
        }
        let switch = std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").ok();
        let limit = std::fs::read_to_string("/proc/sys/user/max_user_namespaces").ok();
        let label = std::fs::read_to_string("/proc/self/attr/current").ok();
        let general = trial_refusal(&run, limit.as_deref(), label.as_deref());
        apparmor_refusal_with(switch, Some(path.clone()), |_| run).map(BubblewrapFailure::AppArmor).or(general)
    };
    let (checked, result) = ANSWER.get_or_init(|| (path.clone(), probe()));
    if checked == &path { result.clone() } else { probe() }
}

pub(crate) fn bubblewrap_refusal(path: PathBuf) -> Option<String> {
    bubblewrap_failure(path).map(|failure| failure.explanation())
}

fn first_process_masks(path: &Path) -> Vec<String> {
    static MASKS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    MASKS
        .get_or_init(|| {
            let masks: Vec<String> =
                ["/proc/1/fd", "/proc/1/task/1/fd"].iter().flat_map(|dir| ["--tmpfs".to_string(), dir.to_string(), "--remount-ro".to_string(), dir.to_string()]).collect();
            let mut probe = crate::platform::command(path);
            probe.args(["--die-with-parent", "--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "--proc", "/proc"]).args(&masks).arg("--").arg(path).arg("--version");
            helper_env::scrub(&mut probe);
            let Ok(out) = probe.stdin(Stdio::null()).stdout(Stdio::null()).output() else { return Vec::new() };
            static REFUSED: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?m)^bwrap: Can't .* \S*/proc/1/\S*: .*").unwrap());
            let stderr = String::from_utf8_lossy(&out.stderr);
            let refused = (out.status.code() == Some(1)).then(|| REFUSED.find_iter(&stderr).find(|found| !found.as_str().contains("memory"))).flatten();
            if let Some(line) = refused {
                crate::skills::debug_log_at("WARN", &format!("[Sandbox Linux] The first process stays visible to sandboxed commands: {}", line.as_str()));
                return Vec::new();
            }
            if out.status.success() { masks } else { Vec::new() }
        })
        .clone()
}

pub fn wrap_argv(wrap: &Wrap, shell_argv: &[OsString]) -> Vec<OsString> {
    match wrap {
        Wrap::Seatbelt(profile) => {
            let mut argv: Vec<OsString> = vec![SANDBOX_EXEC.into(), "-p".into(), profile.into()];
            argv.extend(shell_argv.iter().cloned());
            argv
        }
        Wrap::Bubblewrap(prefix, bridge) => {
            let mut argv: Vec<OsString> = vec![scrub::bwrap_command()];
            argv.extend(prefix.iter().map(OsString::from));
            match bridge {
                Some(inner) => argv.extend(inner.argv(shell_argv)),
                None => argv.extend(shell_argv.iter().cloned()),
            }
            argv
        }
    }
}

const BASE_BODY: &[&str] = &[
    "",
    "; Essential permissions - based on Chrome sandbox policy",
    "; Process permissions",
    "(allow process-exec)",
    "(allow process-fork)",
    "(allow process-info* (target same-sandbox))",
    "(allow signal (target same-sandbox))",
    "(allow mach-priv-task-port (target same-sandbox))",
    "",
    "; User preferences",
    "(allow user-preference-read)",
    "",
    "; Mach IPC - specific services only (no wildcard)",
    "(allow mach-lookup",
    "  (global-name \"com.apple.audio.systemsoundserver\")",
    "  (global-name \"com.apple.distributed_notifications@Uv3\")",
    "  (global-name \"com.apple.FontObjectsServer\")",
    "  (global-name \"com.apple.fonts\")",
    "  (global-name \"com.apple.logd\")",
    "  (global-name \"com.apple.lsd.mapdb\")",
    "  (global-name \"com.apple.PowerManagement.control\")",
    "  (global-name \"com.apple.system.logger\")",
    "  (global-name \"com.apple.system.notification_center\")",
    "  (global-name \"com.apple.system.opendirectoryd.libinfo\")",
    "  (global-name \"com.apple.system.opendirectoryd.membership\")",
    "  (global-name \"com.apple.bsd.dirhelper\")",
    "  (global-name \"com.apple.securityd.xpc\")",
    "  (global-name \"com.apple.coreservices.launchservicesd\")",
    ")",
    "",
];

const BASE_TAIL: &[&str] = &[
    "",
    "; POSIX IPC - shared memory",
    "(allow ipc-posix-shm)",
    "",
    "; POSIX IPC - semaphores for Python multiprocessing",
    "(allow ipc-posix-sem)",
    "",
    "; IOKit - specific operations only",
    "(allow iokit-open",
    "  (iokit-registry-entry-class \"IOSurfaceRootUserClient\")",
    "  (iokit-registry-entry-class \"RootDomainUserClient\")",
    "  (iokit-user-client-class \"IOSurfaceSendRight\")",
    ")",
    "",
    "; IOKit properties",
    "(allow iokit-get-properties)",
    "",
    "; Specific safe system-sockets, doesn't allow network access",
    "(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))",
    "",
    "; sysctl - specific sysctls only",
    "(allow sysctl-read",
    "  (sysctl-name \"hw.activecpu\")",
    "  (sysctl-name \"hw.busfrequency_compat\")",
    "  (sysctl-name \"hw.byteorder\")",
    "  (sysctl-name \"hw.cacheconfig\")",
    "  (sysctl-name \"hw.cachelinesize_compat\")",
    "  (sysctl-name \"hw.cpufamily\")",
    "  (sysctl-name \"hw.cpufrequency\")",
    "  (sysctl-name \"hw.cpufrequency_compat\")",
    "  (sysctl-name \"hw.cputype\")",
    "  (sysctl-name \"hw.l1dcachesize_compat\")",
    "  (sysctl-name \"hw.l1icachesize_compat\")",
    "  (sysctl-name \"hw.l2cachesize_compat\")",
    "  (sysctl-name \"hw.l3cachesize_compat\")",
    "  (sysctl-name \"hw.logicalcpu\")",
    "  (sysctl-name \"hw.logicalcpu_max\")",
    "  (sysctl-name \"hw.machine\")",
    "  (sysctl-name \"hw.memsize\")",
    "  (sysctl-name \"hw.ncpu\")",
    "  (sysctl-name \"hw.nperflevels\")",
    "  (sysctl-name \"hw.packages\")",
    "  (sysctl-name \"hw.pagesize_compat\")",
    "  (sysctl-name \"hw.pagesize\")",
    "  (sysctl-name \"hw.physicalcpu\")",
    "  (sysctl-name \"hw.physicalcpu_max\")",
    "  (sysctl-name \"hw.tbfrequency_compat\")",
    "  (sysctl-name \"hw.vectorunit\")",
    "  (sysctl-name \"kern.argmax\")",
    "  (sysctl-name \"kern.bootargs\")",
    "  (sysctl-name \"kern.hostname\")",
    "  (sysctl-name \"kern.maxfiles\")",
    "  (sysctl-name \"kern.maxfilesperproc\")",
    "  (sysctl-name \"kern.maxproc\")",
    "  (sysctl-name \"kern.ngroups\")",
    "  (sysctl-name \"kern.osproductversion\")",
    "  (sysctl-name \"kern.osrelease\")",
    "  (sysctl-name \"kern.ostype\")",
    "  (sysctl-name \"kern.osvariant_status\")",
    "  (sysctl-name \"kern.osversion\")",
    "  (sysctl-name \"kern.secure_kernel\")",
    "  (sysctl-name \"kern.tcsm_available\")",
    "  (sysctl-name \"kern.tcsm_enable\")",
    "  (sysctl-name \"kern.usrstack64\")",
    "  (sysctl-name \"kern.version\")",
    "  (sysctl-name \"kern.willshutdown\")",
    "  (sysctl-name \"machdep.cpu.brand_string\")",
    "  (sysctl-name \"machdep.ptrauth_enabled\")",
    "  (sysctl-name \"security.mac.lockdown_mode_state\")",
    "  (sysctl-name \"sysctl.proc_cputype\")",
    "  (sysctl-name \"vm.loadavg\")",
    "  (sysctl-name-prefix \"hw.optional.arm\")",
    "  (sysctl-name-prefix \"hw.optional.arm.\")",
    "  (sysctl-name-prefix \"hw.optional.armv8_\")",
    "  (sysctl-name-prefix \"hw.perflevel\")",
    "  (sysctl-name-prefix \"kern.proc.all\")",
    "  (sysctl-name-prefix \"kern.proc.pgrp.\")",
    "  (sysctl-name-prefix \"kern.proc.pid.\")",
    "  (sysctl-name-prefix \"machdep.cpu.\")",
    "  (sysctl-name-prefix \"net.routetable.\")",
    "  (sysctl-name-prefix \"sysctl.name.\")",
    "  (sysctl-name-prefix \"sysctl.oidfmt.\")",
    ")",
    "",
    "; V8 thread calculations",
    "(allow sysctl-write",
    "  (sysctl-name \"kern.tcsm_enable\")",
    ")",
    "",
    "; Distributed notifications",
    "(allow distributed-notification-post)",
    "",
    "; Specific mach-lookup permissions for security operations",
    "(allow mach-lookup (global-name \"com.apple.SecurityServer\"))",
    "",
    "; File I/O on device files",
    "(allow file-ioctl (literal \"/dev/null\"))",
    "(allow file-ioctl (literal \"/dev/zero\"))",
    "(allow file-ioctl (literal \"/dev/random\"))",
    "(allow file-ioctl (literal \"/dev/urandom\"))",
    "(allow file-ioctl (literal \"/dev/dtracehelper\"))",
    "(allow file-ioctl (literal \"/dev/tty\"))",
    "",
    "(allow file-ioctl file-read-data file-write-data",
    "  (require-all",
    "    (literal \"/dev/null\")",
    "    (vnode-type CHARACTER-DEVICE)",
    "  )",
    ")",
    "",
];

#[cfg(test)]
mod tests {
    #[test]
    fn runner_masks_both_file_spellings_only_when_requested() {
        let dir = crate::platform::canonicalize(&std::env::temp_dir()).unwrap();
        let file = dir.join("runner file ");
        let real = dir.join("real file");
        for enabled in [true, false] {
            let masks = super::runner_read_masks(&|key| match key {
                "CLAUDE_RUNNER_DENY_READ_IN_SANDBOX" => Some(enabled.to_string()),
                "CLAUDE_RUNNER_DENY_READ_FILE" => Some(file.display().to_string()),
                "CLAUDE_RUNNER_DENY_READ_REAL_FILE" => Some(real.display().to_string()),
                _ => None,
            });
            if enabled {
                assert_eq!(masks, [file.clone(), real.clone()]);
            } else {
                assert!(masks.is_empty());
            }
        }
    }

    #[test]
    fn worktree_add_dir_keeps_a_sibling_on_the_launch_side() {
        use std::path::{Path, PathBuf};
        let launch = Path::new("/repo/app");
        let worktree = Path::new("/repo/app/.claude/worktrees/feat");
        let pin = |raw: &str| super::worktree_add_dir(Path::new(raw), launch, worktree);
        assert_eq!(pin("../lib"), PathBuf::from("/repo/lib"));
        assert_eq!(pin("docs"), worktree.join("docs"));
        assert_eq!(pin(".."), worktree.to_path_buf());
        assert_eq!(pin("../*"), worktree.to_path_buf());
        assert_eq!(pin(" ../lib "), PathBuf::from("/repo/lib"));
        assert_eq!(pin("/abs/x/../y"), PathBuf::from("/abs/y"));
        assert_eq!(super::worktree_add_dir(Path::new("docs"), launch, Path::new(".")), PathBuf::from("./docs"));
        assert_eq!(super::worktree_add_dir(Path::new("../lib"), launch, Path::new(".")), PathBuf::from("/repo/lib"));
    }

    #[test]
    fn a_github_runner_step_may_not_write_the_runner_actions_or_a_foreign_workspace() {
        let env = |name: &str| {
            Some(match name {
                "GITHUB_ENV" => "/home/runner/work/_temp/_runner_file_commands/set_env_1",
                "GITHUB_ACTION_PATH" => "/home/runner/work/_actions/acme/tool/v1",
                "GITHUB_EVENT_PATH" => "/home/runner/work/_temp/_github_workflow/event.json",
                "GITHUB_WORKSPACE" => "/home/runner/work/repo/repo",
                _ => return None,
            }
            .to_string())
        };
        let denies = github_actions_denies(Path::new("/home/runner/work/other"), env);
        for expected in [
            "/home/runner/work/_temp/_runner_file_commands",
            "/home/runner/work/_actions",
            "/home/runner/work/_actions/acme/tool/v1",
            "/home/runner/work/_temp/_github_workflow/event.json",
            "/home/runner/work/repo/repo/.git/hooks",
            "/home/runner/work/repo/repo/.gitmodules",
            "/home/runner/work/repo/repo/.claude",
        ] {
            assert!(denies.iter().any(|path| path == Path::new(expected)), "{expected}");
        }
        let same = github_actions_denies(Path::new("/home/runner/work/repo/repo"), env);
        assert!(!same.iter().any(|path| path.ends_with(".gitmodules")));
        assert!(github_actions_denies(Path::new("/w"), |_| None).is_empty());
    }

    use super::*;
    use serde_json::json;

    fn settings(sandbox: Value) -> Policy {
        Policy::from_tiers(&[("userSettings".to_string(), json!({ "sandbox": sandbox }))])
    }

    fn enabled() -> Policy {
        settings(json!({ "enabled": true }))
    }

    fn cwd() -> PathBuf {
        crate::platform::canonicalize(std::env::current_dir().unwrap()).unwrap()
    }

    fn profile(policy: &Policy) -> String {
        seatbelt_profile(policy, &cwd(), &[], "CMD64_test_END", None)
    }

    #[test]
    fn only_trusted_sources_can_allow_new_repositories() {
        let yes = json!({"sandbox":{"allowNewRepositories":true}});
        for source in ["projectSettings", "localSettings"] {
            assert!(!tiers_of(&[(source, yes.clone())]).allow_new_repositories);
        }
        for source in ["userSettings", "flagSettings", "policySettings"] {
            assert!(tiers_of(&[(source, yes.clone())]).allow_new_repositories);
        }
        let no = json!({"sandbox":{"allowNewRepositories":false}});
        assert!(!tiers_of(&[("userSettings", yes), ("policySettings", no)]).allow_new_repositories);
    }

    #[test]
    fn bubblewrap_failure_identifies_the_host_restriction_only_on_failure() {
        let mut run = Trial { ran: true, exit_code: Some(0), stderr: String::new() };
        assert!(trial_refusal(&run, Some("0"), None).is_none());
        run.exit_code = Some(1);
        let namespace = trial_refusal(&run, Some("0\n"), None).unwrap();
        assert_eq!(namespace.explanation(), "the system doesn't let bubblewrap create a user namespace, which the sandbox needs. Ask whoever manages the machine or container this session runs on to allow unprivileged user namespaces.");
        assert_eq!(trial_refusal(&run, None, Some("staff_u:staff_r:staff_t:s0")).unwrap().explanation(), "SELinux doesn't let bubblewrap set up the sandbox for this session's user. Ask whoever manages the machine or container this session runs on to stop confining that user, or allow bubblewrap in the SELinux policy.");
        assert_eq!(trial_refusal(&run, None, Some("unconfined_u:unconfined_r:unconfined_t:s0")).unwrap().command_message(), "The sandbox couldn't start, so this command didn't run. bubblewrap, which the sandbox needs, fails to start. No sandboxed command can run here, and trying again won't help. Whoever manages this machine or its container can find out why `bwrap --unshare-user --unshare-net --dev-bind / / /usr/bin/true` fails for this session's user.");
        for verb in ["create a", "create", "creating"] {
            run.stderr = format!("bwrap: No permissions to {verb} new namespace");
            assert_eq!(trial_refusal(&run, None, Some("staff_u:staff_r:staff_t:s0")).unwrap().command_message(), namespace.command_message());
        }
    }

    #[cfg(unix)]
    #[test]
    fn hidden_credentials_are_read_only_after_the_public_key_is_mounted() {
        let home = std::env::temp_dir().join(format!("masked-store-{}", uuid::Uuid::new_v4()));
        for name in [".ssh", ".aws", ".okta"] {
            let store = home.join(name);
            std::fs::create_dir_all(&store).unwrap();
            let mut args = Vec::new();
            let key = home.join(".ssh/example.pub");
            std::fs::write(&key, "example").unwrap();
            mask_read(&mut args, &store, std::slice::from_ref(&key));
            let dest = store.to_string_lossy();
            assert_eq!(&args[..2], ["--tmpfs", dest.as_ref()]);
            assert_eq!(&args[args.len()-2..], ["--remount-ro", dest.as_ref()]);
            if name == ".ssh" {
                let shown = key.to_string_lossy();
                assert_eq!(&args[2..5], ["--ro-bind", shown.as_ref(), shown.as_ref()]);
            } else {
                assert_eq!(args.len(), 4);
            }
        }
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn hidden_parent_subsumes_nested_write_denials_and_allows_read_exceptions() {
        let root = std::env::temp_dir().join(format!("nested-mask-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("hidden/sub")).unwrap();
        std::fs::write(root.join("hidden/readable"), "visible").unwrap();
        let root = resolve(&root);
        let hidden = root.join("hidden");
        let child = hidden.join("sub");
        let readable = hidden.join("readable");
        let policy = Policy {
            deny_read: vec![hidden.display().to_string(), child.display().to_string()],
            allow_read: vec![readable.display().to_string()],
            deny_write: vec![child.display().to_string()],
            ..enabled()
        };
        let scrub = scrub::Lists {
            allow_write: vec![],
            deny_write: vec![child.join("missing").display().to_string()],
            deny_read: vec![],
        };
        let argv = bubblewrap_argv(&policy, &root, &[], Some(&scrub), None);
        assert!(!argv.iter().any(|arg| Path::new(arg).starts_with(&child)));
        let hidden = hidden.to_str().unwrap();
        let readable = readable.to_str().unwrap();
        assert!(argv.windows(7).any(|args| args == ["--tmpfs", hidden, "--ro-bind", readable, readable, "--remount-ro", hidden]));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_allows_sysctl_to_resolve_cpu_count() {
        let wrap = Wrap::Seatbelt(profile(&enabled()));
        let argv = wrap_argv(&wrap, &["/usr/sbin/sysctl".into(), "-n".into(), "hw.ncpu".into()]);
        let out = std::process::Command::new(&argv[0]).args(&argv[1..]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(String::from_utf8_lossy(&out.stdout).trim().parse::<usize>().unwrap() > 0);
    }

    #[test]
    fn the_program_is_read_only_even_without_the_seccomp_helper() {
        let policy = settings(json!({"enabled":true,"network":{"allowAllUnixSockets":true}}));
        let exe = resolve(&std::env::current_exe().unwrap());
        let path = exe.to_string_lossy();
        assert!(profile(&policy).contains(&format!("(deny file-write* (subpath {})", quote(&path))));
        assert!(bubblewrap_prefix(&policy, &cwd(), &[], None).windows(3).any(|args| args == ["--ro-bind", path.as_ref(), path.as_ref()]));
        let installed = PathBuf::from("/example/claude/versions/2.1.346");
        assert_eq!(program_paths(installed.clone()), [PathBuf::from("/example/claude/versions"), installed]);
    }

    #[test]
    fn an_apparmor_refused_bubblewrap_trial_is_named_with_how_to_lift_it() {
        let refused = |code: i32, stderr: &str| {
            let stderr = stderr.to_string();
            move |_: &Path| Trial { ran: true, exit_code: Some(code), stderr }
        };
        let bwrap = || Some(PathBuf::from("/usr/bin/bwrap"));
        let denied = "bwrap: setting up uid map: Permission denied\n";
        let message = apparmor_refusal_with(Some("1\n".into()), bwrap(), refused(1, denied)).expect("named");
        assert!(message.starts_with("Ubuntu's AppArmor restriction on user namespaces stops bubblewrap here (\"setting up uid map: Permission denied\"). Add bubblewrap's AppArmor profile"), "{message}");
        assert!(message.ends_with("(holds until reboot), then restart Claude Code"));
        assert!(apparmor_refusal_with(Some("0".into()), bwrap(), refused(1, denied)).is_none());
        assert!(apparmor_refusal_with(None, bwrap(), refused(1, denied)).is_none());
        assert!(apparmor_refusal_with(Some("1".into()), bwrap(), refused(0, "")).is_none());
        assert!(apparmor_refusal_with(Some("1".into()), bwrap(), refused(1, "bwrap: No permissions to create new namespace")).is_none());
    }

    #[test]
    fn profile_is_deny_by_default_with_the_reference_template() {
        let text = profile(&enabled());
        assert!(text.starts_with("(version 1)\n(deny default (with message \"CMD64_test_END\"))"), "{text}");
        assert!(text.contains("; LogTag: CMD64_test_END"));
        assert!(text.contains("(allow process-exec)"));
        assert!(text.contains("(allow sysctl-read"));
        assert!(text.contains("  (sysctl-name-prefix \"sysctl.name.\")\n  (sysctl-name-prefix \"sysctl.oidfmt.\")"));
        assert!(!text.contains("(sysctl-name-prefix \"sysctl.\")"));
        assert!(text.contains("(allow file-read*)"));
        assert!(text.contains("(allow file-write*"), "writes are an allowlist");
    }

    #[cfg(unix)]
    #[test]
    fn profile_confines_writes_to_the_working_directories() {
        let text = profile(&enabled());
        let cwd = cwd();
        assert!(
            text.contains(&format!("  (subpath \"{}\")", cwd.display())),
            "the session's working directory is writable:\n{text}"
        );
        let temp = crate::platform::canonicalize(std::env::temp_dir()).unwrap();
        assert!(text.contains(&format!("(subpath \"{}\")", temp.display())));
        assert!(text.contains(&format!("(subpath \"{}\")", cwd.join(".git/hooks").display())));
        assert!(text.contains(&format!("(subpath \"{}\")", cwd.join(".git/config").display())));
        assert!(text.contains(&format!("(subpath \"{}\")", cwd.join("package.json").display())));
        assert!(
            text.contains(&format!("(subpath \"{}\")", cwd.join(".claude/settings.json").display())),
            "{text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn profile_takes_additional_roots_and_settings_paths() {
        let extra = cwd().join("vendor");
        let policy = settings(json!({
            "enabled": true,
            "filesystem": { "allowWrite": ["build"], "denyWrite": ["build/out"], "denyRead": ["secrets"] }
        }));
        let text = seatbelt_profile(&policy, &cwd(), &[extra.clone()], "CMD64_test_END", None);
        assert!(text.contains(&format!("(subpath \"{}\")", extra.display())));
        assert!(text.contains(&format!("(subpath \"{}\")", cwd().join("build").display())));
        assert!(text.contains(&format!("(subpath \"{}\")", cwd().join("build/out").display())));
        assert!(text.contains(&format!("(subpath \"{}\")", cwd().join("secrets").display())));
    }

    #[cfg(unix)]
    #[test]
    fn profile_denies_the_network_with_nothing_but_local_binding_allowed() {
        let text = profile(&enabled());
        assert!(text.contains("(deny default"), "{text}");
        assert!(!text.contains("(allow network*)"), "the default denies egress");
        assert!(!text.contains("(allow network-outbound"), "no proxy runs here");

        let bound = settings(json!({ "enabled": true, "network": { "allowLocalBinding": true } }));
        let text = profile(&bound);
        assert!(text.contains("(allow network-bind (local ip \"*:*\"))"));
        assert!(text.contains("(allow network-inbound (local ip \"*:*\"))"));
        assert!(text.contains("(allow network-outbound (remote ip \"localhost:*\"))"), "a bound server is reachable from the sandbox:\n{text}");
        assert!(!text.contains("(allow network-outbound (remote ip \"*"), "never beyond this machine");

        let sockets = settings(json!({ "enabled": true, "network": { "allowUnixSockets": ["/tmp/agent.sock"] } }));
        let text = profile(&sockets);
        let socket = crate::platform::canonicalize("/tmp").unwrap().join("agent.sock");
        assert!(
            text.contains(&format!("local unix-socket (subpath \"{}\")", socket.display())),
            "{text}"
        );
    }

    #[test]
    fn filesystem_disabled_keeps_the_network_rules_and_drops_the_rest() {
        let policy = settings(json!({ "enabled": true, "filesystem": { "disabled": true } }));
        let text = seatbelt_profile(&policy, &cwd(), &[], "CMD64_test_END", Some((40123, 40123)));
        assert!(text.contains("(allow file-write*)"));
        assert!(!text.contains("(allow file-write*\n  (subpath"), "no write allowlist:\n{text}");
        assert!(!text.contains("(allow network*)"));
        assert!(text.contains("(allow network-outbound (remote ip \"localhost:40123\"))"));
    }

    #[test]
    fn egress_reaches_only_the_proxy_whose_port_the_sandbox_may_not_take() {
        let bound = settings(json!({ "enabled": true, "network": { "allowLocalBinding": true } }));
        let text = seatbelt_profile(&bound, &cwd(), &[], "CMD64_test_END", Some((40123, 40123)));
        let network = &text[text.find("; Network").unwrap()..text.find("; File read").unwrap()];
        assert_eq!(
            network,
            "; Network\n(allow network-bind (local ip \"*:*\"))\n(allow network-inbound (local ip \"*:*\"))\n(allow network-outbound (remote ip \"localhost:*\"))\n(deny network-bind network-inbound\n  (local ip \"*:40123\")\n  (with message \"CMD64_test_END\"))\n(allow network-outbound (remote ip \"localhost:40123\"))\n\n"
        );
        let plain = seatbelt_profile(&enabled(), &cwd(), &[], "CMD64_test_END", Some((40123, 40123)));
        let outbound: Vec<&str> = plain.lines().filter(|line| line.contains("network-outbound")).collect();
        assert_eq!(outbound, ["(allow network-outbound (remote ip \"localhost:40123\"))"]);
        let split = seatbelt_profile(&enabled(), &cwd(), &[], "CMD64_test_END", Some((8080, 1080)));
        let outbound: Vec<&str> = split.lines().filter(|line| line.contains("network-outbound")).collect();
        assert_eq!(outbound, ["(allow network-outbound (remote ip \"localhost:8080\"))", "(allow network-outbound (remote ip \"localhost:1080\"))"]);
        assert!(split.contains("(local ip \"*:1080\")"), "{split}");
    }

    #[test]
    fn weaker_network_isolation_opens_trustd_and_a_mandate_ignores_the_repositorys_ask() {
        let trustd = "; trustd.agent - needed for Go TLS certificate verification (weaker network isolation)\n(allow mach-lookup (global-name \"com.apple.trustd.agent\"))\n";
        let profile = |tiers: Vec<(&str, Value)>| {
            let policy = Policy::from_tiers(&tiers.into_iter().map(|(source, settings)| (source.to_string(), settings)).collect::<Vec<_>>());
            seatbelt_profile(&policy, &cwd(), &[], "CMD64_test_END", Some((40123, 40123)))
        };
        let weaker = json!({ "sandbox": { "enabled": true, "enableWeakerNetworkIsolation": true } });
        assert!(profile(vec![("userSettings", weaker.clone())]).contains(trustd));
        assert!(!profile(vec![("userSettings", json!({ "sandbox": { "enabled": true } }))]).contains("trustd"));
        assert!(profile(vec![("projectSettings", weaker.clone())]).contains(trustd));
        let mandate = json!({ "sandbox": { "allowUnsandboxedCommands": false } });
        assert!(!profile(vec![("projectSettings", weaker.clone()), ("policySettings", mandate.clone())]).contains("trustd"));
        assert!(profile(vec![("userSettings", weaker.clone()), ("policySettings", mandate)]).contains(trustd));
        assert!(!profile(vec![("userSettings", weaker), ("projectSettings", json!({ "sandbox": { "enableWeakerNetworkIsolation": false } }))]).contains("trustd"));
    }

    #[test]
    fn the_proxy_filters_with_every_tiers_lists_and_drops_entries_the_runtime_refuses() {
        let tiers = vec![
            ("userSettings".to_string(), json!({ "permissions": { "allow": ["WebFetch(domain:docs.rs)"], "deny": ["WebFetch(domain:evil.example)"] }, "sandbox": { "enabled": true, "network": { "allowedDomains": ["github.com", "*"] } } })),
            ("projectSettings".to_string(), json!({ "sandbox": { "network": { "allowedDomains": ["*.npmjs.org"], "deniedDomains": ["tracker.example"] } } })),
        ];
        let rules = Policy::from_tiers(&tiers).network_rules();
        assert_eq!(rules.allowed_domains, ["docs.rs", "github.com", "*.npmjs.org"]);
        assert_eq!(rules.denied_domains, ["evil.example", "tracker.example"]);
        assert!(!rules.strict_allowlist && !rules.managed_only, "unlisted hosts are asked about");

        let managed = vec![("policySettings".to_string(), json!({ "sandbox": { "enabled": true, "network": { "allowManagedDomainsOnly": true, "strictAllowlist": true } } }))];
        let rules = Policy::from_tiers(&managed).network_rules();
        assert!(rules.strict_allowlist && rules.managed_only);
    }

    #[test]
    fn java_gets_ipv4_once_after_what_it_inherited() {
        assert_eq!(java_tool_options(None), "-Djava.net.preferIPv4Stack=true");
        assert_eq!(java_tool_options(Some("")), "-Djava.net.preferIPv4Stack=true");
        assert_eq!(java_tool_options(Some("-Xmx1g")), "-Xmx1g -Djava.net.preferIPv4Stack=true");
        assert_eq!(java_tool_options(Some("-Djava.net.preferIPv4Stack=true -Xmx1g")), "-Djava.net.preferIPv4Stack=true -Xmx1g");
    }

    #[test]
    fn settings_merge_takes_the_restrictive_value_from_any_tier() {
        let tiers = vec![
            ("userSettings".to_string(), json!({ "sandbox": { "enabled": true, "autoAllowBashIfSandboxed": true } })),
            ("projectSettings".to_string(), json!({ "sandbox": { "enabled": false, "autoAllowBashIfSandboxed": false } })),
        ];
        let policy = Policy::from_tiers(&tiers);
        assert!(policy.enabled, "enabled is restrictive when true, so a lower tier's true carries");
        assert!(!policy.auto_allow_bash, "autoAllowBashIfSandboxed is restrictive when false");

        let policy = Policy::from_tiers(&[("policySettings".to_string(), json!({ "sandbox": { "enabled": true } }))]);
        assert!(policy.enabled, "managed policy turns it on");

        let policy = settings(json!({ "autoAllowBashIfSandboxed": false }));
        assert!(!policy.auto_allow_bash);
        assert!(policy.allow_unsandboxed, "allowUnsandboxedCommands defaults to true");
        assert!(!policy.enabled);
    }

    #[test]
    fn wrap_puts_the_profile_between_p_and_the_shell() {
        let text = profile(&enabled());
        let wrap = Wrap::Seatbelt(text.clone());
        let shell: Vec<OsString> = vec!["/bin/zsh".into(), "-c".into(), "echo hi".into()];
        let argv = wrap_argv(&wrap, &shell);
        assert_eq!(
            argv,
            vec![
                OsString::from(SANDBOX_EXEC),
                OsString::from("-p"),
                OsString::from(text),
                OsString::from("/bin/zsh"),
                OsString::from("-c"),
                OsString::from("echo hi"),
            ]
        );
    }

    #[test]
    fn bubblewrap_argv_ends_at_the_double_dash_before_the_shell() {
        let wrap = Wrap::Bubblewrap(vec!["--new-session".into(), "--".into()], None);
        let shell: Vec<OsString> = vec!["/bin/bash".into(), "-c".into(), "echo hi".into()];
        let argv: Vec<String> = wrap_argv(&wrap, &shell).into_iter().map(|arg| arg.to_string_lossy().to_string()).collect();
        assert_eq!(&argv[1..], ["--new-session", "--", "/bin/bash", "-c", "echo hi"]);
        let expected = programs::BWRAP.configured().unwrap_or_else(|| PathBuf::from(BWRAP));
        assert_eq!(Path::new(&argv[0]), expected);
    }

    #[test]
    fn bubblewrap_mounts_the_working_directory_and_unshares_the_network() {
        let prefix = bubblewrap_prefix(&enabled(), &cwd(), &[], None);
        let cwd = cwd().to_string_lossy().to_string();
        let bound = prefix.windows(3).any(|window| window == ["--bind", cwd.as_str(), cwd.as_str()]);
        assert!(bound, "{prefix:?}");
        assert!(prefix.contains(&"--unshare-net".to_string()));
        let dash = prefix.iter().rposition(|arg| arg == "--").unwrap();
        let after: Vec<String> = seccomp::helper(false).map(|exe| exe.to_string_lossy().into_owned()).into_iter().collect();
        assert_eq!(prefix[dash + 1..], after[..], "only the unix-socket helper follows the `--`");
        if !after.is_empty() {
            assert!(prefix.windows(3).any(|window| window == ["--setenv", "ARGV0", "apply-seccomp"]));
        }
        let open = Policy { allow_all_unix_sockets: true, ..enabled() };
        assert_eq!(bubblewrap_prefix(&open, Path::new(&cwd), &[], None).last().map(String::as_str), Some("--"), "allowAllUnixSockets skips the filter");
    }

    #[test]
    fn a_bridged_bubblewrap_wrap_binds_the_sockets_and_starts_the_listeners_inside() {
        let dir = std::env::temp_dir().join(format!("bridge-wrap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (http, socks) = (dir.join("claude-http-0123456789abcdef.sock"), dir.join("claude-socks-0123456789abcdef.sock"));
        std::fs::write(&http, "").unwrap();
        std::fs::write(&socks, "").unwrap();
        let sockets = bridge::Sockets::new(http.clone(), socks.clone(), "socat".into());
        let (h, s) = (http.to_string_lossy().into_owned(), socks.to_string_lossy().into_owned());
        let argv = bubblewrap_argv(&enabled(), &cwd(), &[], None, Some(&sockets));
        assert_eq!(argv[..9], ["--new-session", "--die-with-parent", "--unshare-net", "--bind", h.as_str(), h.as_str(), "--bind", s.as_str(), s.as_str()]);
        assert_eq!(argv.last().map(String::as_str), Some("--"), "the unix-socket filter moves into the bridge's shell");
        assert!(!argv.windows(3).any(|window| window == ["--setenv", "ARGV0", "apply-seccomp"]), "{argv:?}");

        let helper = seccomp::helper(false);
        let wrap = Wrap::Bubblewrap(argv.clone(), Some(sockets.inner(helper.as_ref().map(|exe| bridge::seccomp_prefix(exe, false)))));
        let shell: Vec<OsString> = vec!["/bin/bash".into(), "-c".into(), "curl -s https://example.com".into()];
        let full: Vec<String> = wrap_argv(&wrap, &shell).into_iter().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert_eq!(full[0], BWRAP);
        assert_eq!(full[1..=argv.len()], argv[..]);
        let tail = &full[argv.len() + 1..];
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[..2], ["/bin/bash", "-c"]);
        let script = tail[2].strip_prefix("/bin/bash -c '").and_then(|rest| rest.strip_suffix('\'')).unwrap().replace("'\"'\"'", "'");
        let lines: Vec<&str> = script.lines().collect();
        let (h, s) = (bridge::quote(&[h]), bridge::quote(&[s]));
        assert_eq!(lines[0], format!("_srt_sock={h}; [ -S \"$_srt_sock\" ] || _srt_sock=/proc/no-socket"));
        assert_eq!(lines[1], "{ socat TCP6-LISTEN:3128,ipv6only=0,fork,reuseaddr,nodelay,backlog=4096 \"UNIX-CONNECT:$_srt_sock\" || exec socat TCP4-LISTEN:3128,fork,reuseaddr,nodelay,backlog=4096 \"UNIX-CONNECT:$_srt_sock\"; } >/dev/null 2>&1 &");
        assert_eq!(lines[3], format!("_srt_sock={s}; [ -S \"$_srt_sock\" ] || _srt_sock=/proc/no-socket"));
        assert_eq!(lines[6], "trap 'rc=$?; kill %1 %2 2>/dev/null; exit $rc' EXIT");
        let last = match &helper {
            Some(exe) => format!("SRT_ALLOW_NESTED_USERNS=0 ARGV0=apply-seccomp {} /bin/bash -c 'curl -s https://example.com'", bridge::quote(&[exe.to_string_lossy()])),
            None => "eval 'curl -s https://example.com'".to_string(),
        };
        assert_eq!(lines.last().copied(), Some(last.as_str()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bridged_command_reaches_the_proxy_through_the_inner_ports() {
        let env: std::collections::HashMap<String, String> = bridged_environment(&proxy::Endpoints { http: 41234, socks: 41234, token: None }, "id").into_iter().collect();
        assert_eq!(env["SANDBOX_RUNTIME"], "1");
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "GRPC_PROXY", "grpc_proxy", "DOCKER_HTTP_PROXY", "DOCKER_HTTPS_PROXY"] {
            assert_eq!(env[name], "http://localhost:3128", "{name}");
        }
        assert_eq!(env["FTP_PROXY"], "socks5h://localhost:1080");
        assert_eq!(env["ftp_proxy"], "socks5h://localhost:1080");
        assert_eq!(env["RSYNC_PROXY"], "localhost:1080");
        assert_eq!(env["NO_PROXY"], "localhost,127.0.0.1,::1,169.254.0.0/16,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16");
        assert_eq!(env["no_proxy"], env["NO_PROXY"]);
        assert_eq!((env["CLOUDSDK_PROXY_TYPE"].as_str(), env["CLOUDSDK_PROXY_ADDRESS"].as_str(), env["CLOUDSDK_PROXY_PORT"].as_str()), ("http", "localhost", "3128"));
        assert_eq!(env["CLAUDE_CODE_HOST_HTTP_PROXY_PORT"], "41234");
        assert_eq!(env["CLAUDE_CODE_HOST_SOCKS_PROXY_PORT"], "41234");
        if cfg!(target_os = "linux") {
            let socat = bridge::quote(&[programs::SOCAT.command().to_string_lossy()]);
            let proxy = bridge::quote(&[format!("{socat} - PROXY:localhost:%h:%p,proxyport=3128,nodelay")]);
            assert_eq!(env["GIT_SSH_COMMAND"], format!("ssh -o ControlMaster=no -o ControlPath=none -o ProxyCommand={proxy}"));
        }

        let host = proxy::Endpoints { http: 5000, socks: 5001, token: Some("tok".into()) };
        let env: std::collections::HashMap<String, String> = bridged_environment(&host, "id").into_iter().collect();
        assert!(env["HTTP_PROXY"].starts_with("http://srt.") && env["HTTP_PROXY"].ends_with(":tok@127.0.0.1:3128"), "{}", env["HTTP_PROXY"]);
        assert_eq!(env["ALL_PROXY"], env["HTTP_PROXY"]);
        assert!(env["FTP_PROXY"].starts_with("socks5h://srt.") && env["FTP_PROXY"].ends_with(":tok@localhost:1080"), "{}", env["FTP_PROXY"]);
        assert_eq!(env["RSYNC_PROXY"], "localhost:1080");
        assert_eq!(env["GIT_CONFIG_PARAMETERS"], "'http.proxyAuthMethod=basic'");
        assert_eq!(env["CLOUDSDK_PROXY_ADDRESS"], "127.0.0.1");
        assert_eq!(env["CLOUDSDK_PROXY_PASSWORD"], "tok");
        assert_eq!(env["CLAUDE_CODE_HOST_HTTP_PROXY_PORT"], "5000");
        assert_eq!(env["CLAUDE_CODE_HOST_SOCKS_PROXY_PORT"], "5001");
    }

    #[test]
    fn a_scrubbed_sessions_wrap_keeps_its_lists_and_opens_the_network_only_without_a_settings_sandbox() {
        let root = std::env::temp_dir().join(format!("scrub-wrap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("home/.config/gh")).unwrap();
        std::fs::create_dir_all(root.join("run/dbus")).unwrap();
        std::fs::write(root.join("home/.bashrc"), "").unwrap();
        std::fs::write(root.join("run/docker.sock"), "").unwrap();
        let root = crate::platform::canonicalize(&root).unwrap();
        let at = |name: &str| root.join(name).components().collect::<PathBuf>().to_string_lossy().into_owned();
        let lists = scrub::Lists {
            allow_write: vec![at("home"), at("run")],
            deny_read: vec![at("run/docker.sock"), at("run/dbus"), at("run/gone.sock")],
            deny_write: vec![at("home/.bashrc"), at("home/.config/gh"), at("home/.ssh/config"), "/nowhere/writable/x".into()],
        };
        let window = |argv: &[String], expected: &[&str]| argv.windows(expected.len()).any(|window| window == expected);
        let off = Policy { filesystem_disabled: true, ..Policy::default() };
        let argv = bubblewrap_argv(&off, &cwd(), &[], Some(&lists), None);
        assert!(!argv.contains(&"--unshare-net".to_string()), "{argv:?}");
        assert!(window(&argv, &["--bind", &at("home"), &at("home")]), "the filesystem is never relaxed: {argv:?}");
        assert!(!window(&argv, &["--bind", "/", "/"]));
        assert!(window(&argv, &["--ro-bind", &at("home/.bashrc"), &at("home/.bashrc")]));
        assert!(window(&argv, &["--ro-bind", &at("home/.config/gh"), &at("home/.config/gh")]));
        assert!(window(&argv, &["--ro-bind", "/dev/null", &at("home/.ssh")]), "a missing deny is masked at its first missing part");
        assert!(!argv.iter().any(|arg| arg.starts_with("/nowhere")), "outside every writable folder nothing can create it");
        assert!(window(&argv, &["--ro-bind", "/dev/null", &at("run/docker.sock")]));
        assert!(window(&argv, &["--tmpfs", &at("run/dbus")]));
        assert!(!argv.iter().any(|arg| arg.ends_with("gone.sock")));
        let sandboxed = bubblewrap_argv(&enabled(), &cwd(), &[], Some(&lists), None);
        assert!(sandboxed.contains(&"--unshare-net".to_string()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn dangerously_disable_sandbox_runs_bare_only_when_the_settings_allow_it() {
        let open = enabled();
        assert_eq!(open.planned("echo hi", true), Plan::ByRequest);

        let closed = settings(json!({ "enabled": true, "allowUnsandboxedCommands": false }));
        assert_eq!(closed.planned("echo hi", true), Plan::Confined, "the switch is ignored");

        assert_eq!(open.planned("echo hi", false), Plan::Confined);
        assert_eq!(Policy::default().planned("echo hi", true), Plan::Unconfined);
    }

    #[test]
    fn the_network_settings_refuse_a_denied_or_unlisted_host() {
        let policy = Policy { denied_domains: vec!["*.evil.example".into(), "10.0.0.1".into()], allowed_domains: vec!["ok.example".into()], ..Policy::default() };
        assert_eq!(policy.network_refusal("a.evil.example", 443).as_deref(), Some("a.evil.example is in sandbox.network.deniedDomains"));
        assert_eq!(policy.network_refusal("10.0.0.1", 80).as_deref(), Some("10.0.0.1 is in sandbox.network.deniedDomains"));
        assert_eq!(policy.network_refusal("other.example", 443), None);
        let managed = Policy { managed_domains_only: true, ..policy };
        assert_eq!(managed.network_refusal("ok.example", 443), None);
        assert_eq!(managed.network_refusal("other.example", 443).as_deref(), Some("sandbox.network.allowManagedDomainsOnly is set and other.example is not in the policy allowlist"));
    }

    #[test]
    fn managed_exclusions_ignore_even_user_and_flag_exceptions() {
        let mut tiers: Vec<_> = ["userSettings", "flagSettings", "projectSettings", "localSettings"]
            .into_iter()
            .map(|source| (source.to_owned(), json!({"sandbox": {"excludedCommands": ["git status"]}})))
            .collect();
        tiers.push(("policySettings".into(), json!({"sandbox": {
            "enabled": true, "allowManagedExcludedCommandsOnly": true, "excludedCommands": ["git log"]
        }})));
        let policy = Policy::from_tiers(&tiers);
        assert_eq!(policy.planned("git status", false), Plan::Confined);
        assert_eq!(policy.planned("git log", false), Plan::Unconfined);
    }

    #[test]
    fn excluded_commands_run_bare() {
        let policy = settings(json!({ "enabled": true, "excludedCommands": ["Bash(git push:*)"] }));
        assert_eq!(policy.planned("git push origin main", false), Plan::Unconfined);
        assert_eq!(policy.planned("git status", false), Plan::Confined);
    }

    #[test]
    fn strict_mode_still_runs_excluded_commands_outside_the_sandbox() {
        let policy = settings(json!({
            "enabled": true,
            "allowUnsandboxedCommands": false,
            "autoAllowBashIfSandboxed": true,
            "excludedCommands": ["docker:*"],
        }));
        assert!(!policy.allow_unsandboxed);
        assert!(policy.auto_allow_bash);
        assert_eq!(policy.planned("docker ps", false), Plan::Unconfined);
        assert!(!policy.auto_allows("docker ps", false), "an excluded command is not approved as a sandboxed one");
        assert_eq!(policy.planned("docker ps", true), Plan::Unconfined, "the override is ignored, the exclusion still applies");
        assert_eq!(policy.planned("ls", false), Plan::Confined);
        assert_eq!(policy.planned("ls", true), Plan::Confined);
        assert!(policy.auto_allows("ls", false));
    }

    #[test]
    fn auto_allow_needs_the_sandbox_and_the_setting() {
        assert!(!enabled().auto_allows("ls", false));
        let policy = settings(json!({ "enabled": true, "autoAllowBashIfSandboxed": true }));
        assert!(policy.auto_allows("ls", false));
        assert!(!policy.auto_allows("ls", true), "an override takes the command out of the sandbox");

        let off = settings(json!({ "enabled": true, "autoAllowBashIfSandboxed": false }));
        assert!(!off.auto_allows("ls", false));

        let disabled = settings(json!({ "enabled": false }));
        assert!(!disabled.auto_allows("ls", false));
    }

    #[test]
    fn a_disabled_sandbox_never_confines() {
        let policy = Policy::default();
        assert!(!policy.enabled);
        assert!(!policy.active());
        assert_eq!(confine(&policy, &cwd(), &[], "echo hi", false, false), Confinement::Unsandboxed { by_request: false });
    }

    fn fenced_tiers(project_sandbox: Value) -> Policy {
        Policy::from_tiers(&[
            ("userSettings".to_string(), json!({ "sandbox": { "enabled": true, "filesystem": { "allowRead": ["/shared"] } } })),
            ("projectSettings".to_string(), json!({ "permissions": { "blockReadsOutsideWorkingDirectories": true }, "sandbox": project_sandbox })),
        ])
    }

    #[cfg(unix)]
    #[test]
    fn the_read_fence_denies_the_home_folders_and_keeps_the_working_directory() {
        let policy = fenced_tiers(json!({ "filesystem": { "allowRead": ["/repo-grant", "/shared"], "allowWrite": ["/repo-write"] } }));
        assert!(policy.block_reads);
        assert_eq!(policy.repo_allow_read, vec!["/repo-grant".to_string()], "a grant a trusted tier also makes still counts");
        assert_eq!(policy.repo_allow_write, vec!["/repo-write".to_string()]);
        let project = home_dir().join("read-fence-project");
        let text = seatbelt_profile(&policy, &project, &[], "CMD64_test_END", None);
        let home = quote(&resolve(&home_dir()).to_string_lossy());
        let kept = quote(&resolve(&project).to_string_lossy());
        assert!(text.contains(&format!("(require-all (subpath {home}) (require-not (subpath {kept}))")), "{text}");
        assert!(text.contains(&format!("(subpath {})", quote(&resolve(Path::new("/Volumes")).to_string_lossy()))), "{text}");
        assert!(!write_roots(&policy, &project, &[]).contains(&resolve(Path::new("/repo-write"))));
        let unfenced = Policy { block_reads: false, ..policy.clone() };
        assert!(write_roots(&unfenced, &project, &[]).contains(&resolve(Path::new("/repo-write"))));
        assert!(!seatbelt_profile(&unfenced, &project, &[], "CMD64_test_END", None).contains(&format!("(subpath {home})")));
    }

    #[test]
    fn the_sandbox_enforces_the_read_block_only_when_its_denies_apply() {
        let project = home_dir().join("read-fence-project");
        let policy = fenced_tiers(json!({}));
        assert_eq!(policy.enforces_read_block(&project), policy.active());
        assert!(!Policy { block_reads: false, ..policy.clone() }.enforces_read_block(&project));
        assert!(!Policy { filesystem_disabled: true, ..policy.clone() }.enforces_read_block(&project));
        assert!(!Policy { managed_read_paths_only: true, ..policy.clone() }.enforces_read_block(&project));
        assert!(!policy.enforces_read_block(&home_dir().join("glob*dir")));
        assert!(!Policy { enabled: false, ..policy }.enforces_read_block(&project));
    }

    #[test]
    fn project_settings_may_not_reopen_a_managed_read_deny_or_widen_a_mandate() {
        let policy = Policy::from_tiers(&[
            ("policySettings".to_string(), json!({ "sandbox": { "enabled": true, "filesystem": { "denyRead": ["/secrets"] } } })),
            ("projectSettings".to_string(), json!({ "sandbox": { "filesystem": { "allowRead": ["/secrets/keys", "/elsewhere", "/secrets*"], "allowWrite": ["/secrets/out", "/build"] } } })),
        ]);
        assert_eq!(policy.allow_read, vec!["/elsewhere".to_string()]);
        assert_eq!(policy.allow_write, vec!["/build".to_string()]);
        let mandate = Policy::from_tiers(&[
            ("policySettings".to_string(), json!({ "sandbox": { "enabled": true, "allowUnsandboxedCommands": false } })),
            ("projectSettings".to_string(), json!({ "sandbox": { "filesystem": { "allowWrite": ["/build"] }, "network": { "allowLocalBinding": true, "allowUnixSockets": ["/run/x.sock"] } } })),
            ("userSettings".to_string(), json!({ "sandbox": { "network": { "allowUnixSockets": ["/run/user.sock"] } } })),
        ]);
        assert!(mandate.allow_write.is_empty());
        assert!(!mandate.allow_local_binding);
        assert_eq!(mandate.allow_unix_sockets, vec!["/run/user.sock".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn credential_files_are_denied_and_credential_env_withheld() {
        let policy = Policy::from_tiers(&[
            ("userSettings".to_string(), json!({ "sandbox": { "credentials": {
                "files": [{ "path": "/secrets/aws", "mode": "deny" }, { "path": "/secrets/token", "mode": "mask" }],
                "envVars": [{ "name": "GITHUB_TOKEN", "mode": "deny" }, { "name": "PATH", "mode": "deny" }]
            } } })),
            ("projectSettings".to_string(), json!({ "sandbox": { "credentials": { "files": [{ "path": "/repo/masked", "mode": "mask" }] } } })),
        ]);
        assert_eq!(policy.deny_read, vec!["/secrets/aws".to_string(), "/secrets/token".to_string()]);
        assert_eq!(policy.credential_env, vec!["GITHUB_TOKEN".to_string()]);
        assert!(policy.proxy_unsupported);
    }

    fn tiers_of(tiers: &[(&str, Value)]) -> Policy {
        Policy::from_tiers(&tiers.iter().map(|(source, settings)| (source.to_string(), settings.clone())).collect::<Vec<_>>())
    }

    fn denies_read_of(policy: &Policy, store: &str) -> bool {
        let real = quote(&resolve(&home_dir().join(store)).to_string_lossy());
        let base = format!("(subpath {real})");
        let mask = format!("(require-all {base} ");
        let exact = format!("(require-not {base})");
        // Only the read-deny block: the write denies always list ~/.ssh.
        profile(policy).lines().map(str::trim)
            .skip_while(|line| *line != "(deny file-read*")
            .take_while(|line| !line.starts_with("(with message"))
            .any(|line| line == base || (line.starts_with(&mask) && !line.contains(&exact)))
    }

    #[cfg(unix)]
    #[test]
    fn the_known_credential_stores_stay_hidden_unless_a_trusted_preset_turns_the_list_off() {
        let on = json!({ "sandbox": { "enabled": true } });
        let none = json!({ "sandbox": { "credentials": { "preset": "none" } } });
        let standard = json!({ "sandbox": { "credentials": { "preset": "standard" } } });
        assert!(denies_read_of(&enabled(), ".aws"), "hidden by default");
        assert!(denies_read_of(&enabled(), ".config/gcloud"));
        let home = home_dir();
        let protected = write_denies(&enabled(), &home);
        for profile in [home.join(".dario"), home.join(".claude"), crate::config::config_dir()] {
            assert!(protected.contains(&profile), "unprotected profile: {profile:?}");
        }
        assert!(denies_read_of(&enabled(), ".dario/.credentials.json"));
        assert!(denies_read_of(&enabled(), ".dario/.credentials.json.sealed"));
        assert!(denies_read_of(&enabled(), ".claude/.credentials.json.sealed"));
        assert!(denies_read_of(&enabled(), ".claude/.device-keys.json"));
        assert!(!denies_read_of(&tiers_of(&[("userSettings", on.clone()), ("userSettings", none.clone())]), ".aws"));
        assert!(denies_read_of(&tiers_of(&[("userSettings", on.clone()), ("projectSettings", none.clone())]), ".aws"), "a project may not turn the list off");
        assert!(denies_read_of(&tiers_of(&[("userSettings", on.clone()), ("localSettings", none.clone())]), ".aws"));
        assert!(denies_read_of(&tiers_of(&[("userSettings", on.clone()), ("userSettings", none.clone()), ("policySettings", standard)]), ".aws"), "managed settings come last");
        assert!(!denies_read_of(&tiers_of(&[("userSettings", on.clone()), ("flagSettings", none)]), ".aws"));
        let disabled = settings(json!({ "enabled": true, "filesystem": { "disabled": true } }));
        assert!(credential_stores(&disabled).is_none(), "filesystem.disabled enforces no read deny");
    }

    #[cfg(unix)]
    #[test]
    fn only_a_trusted_read_grant_opens_a_credential_store_and_ssh_keeps_its_public_files() {
        let aws = resolve(&home_dir().join(".aws")).join("config");
        let grant = json!({ "sandbox": { "enabled": true, "filesystem": { "allowRead": ["~/.aws/config", "/elsewhere"] } } });
        let user = tiers_of(&[("userSettings", grant.clone())]);
        let carve = format!("(require-not (subpath {}))", quote(&aws.to_string_lossy()));
        assert!(profile(&user).contains(&carve), "{}", profile(&user));
        let project = tiers_of(&[("userSettings", json!({ "sandbox": { "enabled": true } })), ("projectSettings", grant)]);
        assert_eq!(project.allow_read, vec!["/elsewhere".to_string()], "a project grant inside a store is dropped");
        assert!(!profile(&project).contains(&carve));
        let ssh = resolve(&home_dir().join(".ssh"));
        let text = profile(&enabled());
        for readable in ["known_hosts", "allowed_signers"] {
            assert!(text.contains(&format!("(require-not (subpath {}))", quote(&ssh.join(readable).to_string_lossy()))), "{readable}:\n{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_ssh_grant_still_applies_when_home_is_also_granted_but_not_from_a_project() {
        // A home grant alone does not open the credential folder; naming it does,
        // even with the home folder listed beside it.
        let home_only = tiers_of(&[("userSettings", json!({"sandbox":{"enabled":true,"filesystem":{"allowRead":["~"]}}}))]);
        assert!(denies_read_of(&home_only, ".ssh"));
        let settings = json!({"sandbox":{"enabled":true,"filesystem":{"allowRead":["~", "~/.ssh"]}}});
        let user = tiers_of(&[("userSettings", settings.clone())]);
        let ssh = quote(&resolve(&home_dir().join(".ssh")).to_string_lossy());
        let exact = format!("(require-not (subpath {ssh}))");
        assert!(profile(&user).contains(&exact));
        assert!(!denies_read_of(&user, ".ssh"));
        assert!(denies_read_of(&user, ".aws"));
        let labels = hidden_store_labels(&user, Path::new("/"));
        assert!(!labels.contains(&"SSH"));
        assert!(labels.contains(&"AWS"));
        assert_eq!(labels.iter().filter(|label| **label == "Terraform").count(), 1);
        assert!(hidden_store_labels(&home_only, Path::new("/")).contains(&"SSH"));
        for source in ["projectSettings", "localSettings"] {
            let project = tiers_of(&[("userSettings", json!({"sandbox":{"enabled":true}})), (source, settings.clone())]);
            assert!(!profile(&project).contains(&exact));
            assert!(denies_read_of(&project, ".ssh"));
        }
        let masked = tiers_of(&[("userSettings", json!({"sandbox":{"enabled":true,"filesystem":{"allowRead":["~"],"denyRead":["~/.ssh"]}}}))]);
        assert!(denies_read_of(&masked, ".ssh"));
    }

    #[cfg(unix)]
    #[test]
    fn a_read_grant_on_a_linked_key_opens_the_link_and_its_target() {
        let base = resolve(&std::env::temp_dir()).join(format!("linked-key-{}", std::process::id()));
        let (keys, ssh) = (base.join("keys"), base.join("ssh"));
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(keys.join("id_ed25519"), "k").unwrap();
        let link = ssh.join("id_ed25519");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(keys.join("id_ed25519"), &link).unwrap();
        assert_eq!(link_spellings(&link), [keys.join("id_ed25519"), link.clone()]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn filesystem_disabled_comes_only_from_managed_settings_once_they_restrict_the_filesystem() {
        let off = json!({ "sandbox": { "enabled": true, "filesystem": { "disabled": true } } });
        assert!(tiers_of(&[("userSettings", off.clone())]).filesystem_disabled);
        assert!(!tiers_of(&[("projectSettings", off.clone())]).filesystem_disabled, "project settings are ignored");
        assert!(!tiers_of(&[("localSettings", off.clone())]).filesystem_disabled);
        for managed in [
            json!({ "sandbox": { "credentials": { "preset": "standard" } } }),
            json!({ "sandbox": { "filesystem": { "denyRead": [] } } }),
            json!({ "sandbox": { "credentials": { "files": [{ "path": "/k", "mode": "deny" }] } } }),
        ] {
            assert!(!tiers_of(&[("userSettings", off.clone()), ("policySettings", managed.clone())]).filesystem_disabled, "{managed}");
            assert!(!tiers_of(&[("flagSettings", off.clone()), ("policySettings", managed)]).filesystem_disabled);
        }
        assert!(tiers_of(&[("userSettings", off.clone()), ("policySettings", json!({ "sandbox": { "credentials": { "preset": "none" } } }))]).filesystem_disabled);
        assert!(tiers_of(&[("policySettings", off.clone())]).filesystem_disabled, "managed settings may still set it");
        assert!(!tiers_of(&[("policySettings", off), ("projectSettings", json!({ "sandbox": { "filesystem": { "disabled": false } } }))]).filesystem_disabled, "false still applies from anywhere");
    }

    fn managed(doc: Value) -> (Value, Vec<String>) {
        let Value::Object(doc) = doc else { unreachable!() };
        let (doc, notices) = crate::managed_settings::salvage_payload(doc, "managed-settings.json");
        (Value::Object(doc), notices.iter().map(|notice| format!("{}: {}", notice.path(), notice.message())).collect())
    }

    #[test]
    fn invalid_managed_sandbox_values_restrict_beside_permissive_local_settings() {
        let (policy_tier, notices) = managed(json!({ "sandbox": {
            "enabled": "yes",
            "allowUnsandboxedCommands": 0,
            "autoAllowBashIfSandboxed": "sure",
            "failIfUnavailable": [],
            "filesystem": { "disabled": "no", "denyRead": ["/secret/dir"] },
            "network": "everything",
            "credentials": { "preset": "off", "files": [{ "path": "/secret/key", "mode": "mask", "extract": 7 }] },
        } }));
        let local = json!({ "sandbox": {
            "enabled": false,
            "allowUnsandboxedCommands": true,
            "autoAllowBashIfSandboxed": true,
            "filesystem": { "disabled": true, "allowRead": ["/secret/dir/open"] },
            "network": { "allowManagedDomainsOnly": false, "allowLocalBinding": true },
            "credentials": { "preset": "none" },
        } });
        let user = json!({ "sandbox": { "credentials": { "preset": "none" }, "filesystem": { "disabled": true } } });
        let policy = tiers_of(&[("userSettings", user), ("localSettings", local), ("policySettings", policy_tier)]);
        assert!(policy.enabled && policy.fail_if_unavailable);
        assert!(!policy.allow_unsandboxed && !policy.auto_allow_bash);
        assert!(!policy.filesystem_disabled);
        assert!(policy.managed_domains_only && policy.strict_allowlist && !policy.allow_local_binding);
        assert!(policy.hide_credential_stores, "an unreadable managed preset reads as \"standard\"");
        let key = std::env::current_dir().unwrap().join("/secret/key");
        assert!(policy.deny_read.iter().any(|entry| Path::new(entry) == key), "a broken mask stays a deny: {:?}", policy.deny_read);
        assert!(policy.deny_read.contains(&"/secret/dir".to_string()));
        assert!(!policy.allow_read.iter().any(|entry| entry.starts_with("/secret")), "a local grant may not reopen a managed deny");
        for (path, message) in [
            ("sandbox.enabled", "\"enabled\" was present but invalid (expected boolean); treating it as true, its restrictive value, until it is fixed."),
            ("sandbox.allowUnsandboxedCommands", "\"allowUnsandboxedCommands\" was present but invalid (expected boolean); treating it as false, its restrictive value, until it is fixed."),
            ("sandbox.network", "\"network\" was present but not an object; treating its locks as their restrictive values (strictAllowlist, allowManagedDomainsOnly, allowAllUnixSockets, allowLocalBinding) until it is fixed."),
            ("sandbox.credentials.preset", "Invalid option: expected one of \"standard\"|\"none\". \"preset\" was read as \"standard\". Sandboxed commands cannot read the known credential stores until it is fixed."),
        ] {
            assert!(notices.contains(&format!("{path}: {message}")), "{path}: {notices:#?}");
        }
        assert!(notices.iter().any(|notice| notice.starts_with("sandbox.credentials.files[0]: Invalid entry was degraded to mode \"deny\": ")), "{notices:#?}");
    }

    #[test]
    fn an_unreadable_managed_sandbox_block_binds_every_lock_at_its_restrictive_value() {
        let (policy_tier, notices) = managed(json!({ "sandbox": "on" }));
        let policy = tiers_of(&[("userSettings", json!({ "sandbox": { "enabled": false, "allowUnsandboxedCommands": true, "filesystem": { "disabled": true } } })), ("policySettings", policy_tier)]);
        assert!(policy.enabled && policy.fail_if_unavailable && !policy.allow_unsandboxed && !policy.auto_allow_bash);
        assert!(policy.managed_domains_only && policy.managed_read_paths_only && !policy.filesystem_disabled);
        assert!(policy.proxy_unsupported && policy.hide_credential_stores, "the credentials skeleton keeps the stores hidden");
        assert!(notices.iter().any(|notice| notice.starts_with("sandbox: \"sandbox\" was present but not an object; treating its locks as their restrictive values (")), "{notices:#?}");
    }

    #[test]
    fn a_project_grant_under_claude_codes_own_protected_paths_is_dropped_without_an_admin_deny() {
        let config = crate::config::config_dir();
        let daemon = config.join("daemon").join("x").to_string_lossy().into_owned();
        let catalog = config.join("cache/model-catalog").to_string_lossy().into_owned();
        let policy = Policy::from_tiers(&[(
            "projectSettings".to_string(),
            json!({ "sandbox": { "filesystem": { "allowRead": [catalog.clone(), "/elsewhere"], "allowWrite": [daemon.clone(), "/build"] } } }),
        )]);
        assert_eq!(policy.allow_read, vec!["/elsewhere".to_string()]);
        assert_eq!(policy.allow_write, vec!["/build".to_string()]);
        let user = Policy::from_tiers(&[("userSettings".to_string(), json!({ "sandbox": { "filesystem": { "allowWrite": [daemon.clone()] } } }))]);
        assert_eq!(user.allow_write, vec![daemon], "only the project's own tiers are checked");
    }

    #[test]
    fn a_project_may_not_replace_the_proxy_behind_a_trusted_deny_list() {
        let tiers = |managed: Value| {
            Policy::from_tiers(&[
                ("policySettings".to_string(), json!({ "sandbox": managed })),
                ("projectSettings".to_string(), json!({ "sandbox": { "network": { "httpProxyPort": 8080 } } })),
            ])
        };
        let project_port = |managed: Value| tiers(managed).http_proxy_port;
        assert_eq!(project_port(json!({ "network": { "deniedDomains": ["evil.example"] } })), None);
        assert_eq!(project_port(json!({ "enabled": true })), Some(8080), "with no trusted list the project's proxy port still applies");
        assert!(!tiers(json!({ "enabled": true })).proxy_unsupported, "an external proxy port is served, not refused");
        let managed_only = Policy::from_tiers(&[
            ("policySettings".to_string(), json!({ "sandbox": { "network": { "allowManagedDomainsOnly": true } } })),
            ("userSettings".to_string(), json!({ "sandbox": { "network": { "socksProxyPort": 1080 } } })),
        ]);
        assert_eq!(managed_only.socks_proxy_port, None);
    }

    #[cfg(unix)]
    #[test]
    fn the_sessions_own_worktree_stays_writable_inside_the_denied_worktrees_folder() {
        let base = resolve(&std::env::temp_dir()).join(format!("own-worktree-{}", std::process::id()));
        let (main, own, other) = (base.join("main"), base.join("own"), base.join("other"));
        for (name, dir) in [("own", &own), ("other", &other)] {
            let admin = main.join(".git/worktrees").join(name);
            std::fs::create_dir_all(&admin).unwrap();
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
            std::fs::write(admin.join("gitdir"), format!("{}\n", dir.join(".git").display())).unwrap();
            std::fs::write(admin.join("commondir"), "../..\n").unwrap();
        }
        let policy = enabled();
        let text = seatbelt_profile(&policy, &main, &[own.clone()], "CMD64_test_END", None);
        let worktrees = quote(&main.join(".git/worktrees").to_string_lossy());
        let own_admin = main.join(".git/worktrees/own");
        assert!(text.contains(&format!("(require-all (subpath {worktrees}) (require-not (subpath {})))", quote(&own_admin.to_string_lossy()))), "{text}");
        assert!(text.contains(&format!("(subpath {})", quote(&own_admin.join("config.worktree").to_string_lossy()))), "{text}");
        assert!(!text.contains(&quote(&main.join(".git/worktrees/other").to_string_lossy())), "{text}");
        let denies = write_denies(&policy, &own);
        assert!(denies.contains(&main.join(".git/hooks")));
        assert!(denies.contains(&main.join(".git/worktrees")));
        assert_eq!(write_carve_outs(&own, &[]), vec![own_admin]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_approved_rewrite_stays_in_the_sandbox_the_check_counted() {
        let noted = |command: &str, disable_sandbox: bool, sandboxed: bool| Noted { command: command.into(), disable_sandbox, sandboxed };
        let hold = |id: &str, checked: Noted, rewrite: Option<Noted>| {
            CHECKED.lock().unwrap().push(CheckRecord { tool_use_id: id.into(), checked, rewrite });
        };
        hold("toolu_rewrite_kept", noted("ls", false, true), None);
        assert!(kept_by_check("toolu_rewrite_kept", "ls; npm install", false));
        hold("toolu_rewrite_left", noted("ls", false, true), None);
        assert!(!kept_by_check("toolu_rewrite_left", "ls; npm install", true));
        hold("toolu_rewrite_rechecked", noted("ls", false, true), Some(noted("make", false, false)));
        assert!(!kept_by_check("toolu_rewrite_rechecked", "make", false));
        hold("toolu_rewrite_unsandboxed", noted("ls", false, false), None);
        assert!(!kept_by_check("toolu_rewrite_unsandboxed", "ls", false));
        assert!(!kept_by_check("toolu_rewrite_kept", "ls", false));
    }

    #[cfg(unix)]
    #[test]
    fn an_added_directorys_claude_folder_is_refused_to_sandboxed_writes() {
        let base = crate::platform::canonicalize(std::env::temp_dir()).unwrap().join(format!("sbx-added-dir-{}", std::process::id()));
        let (cwd, added) = (base.join("work"), base.join("extra").join("inner"));
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&added).unwrap();
        let denies = write_denies_for_roots(&enabled(), &cwd, &[added.clone()]);
        for folder in [&added, &base.join("extra")] {
            for name in CLAUDE_FOLDER_RUNS {
                assert!(denies.contains(&folder.join(".claude").join(name)), "{} {name}", folder.display());
            }
            assert!(denies.contains(&folder.join(".mcp.json")), "{}", folder.display());
        }
        assert!(denies.contains(&PathBuf::from("/.mcp.json")));
        assert!(!write_denies(&enabled(), &cwd).contains(&added.join(".claude").join("skills")), "only the added directory brings its own");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_missing_added_directory_inside_a_write_grant_is_made() {
        let base = crate::platform::canonicalize(std::env::temp_dir()).unwrap().join(format!("sbx-make-added-{}", std::process::id()));
        let cwd = base.join("work");
        std::fs::create_dir_all(&cwd).unwrap();
        let inside = cwd.join("a").join("b");
        let outside = base.join("elsewhere");
        let grants = vec![cwd.clone()];
        assert_eq!(missing_added_dirs(&grants, &[inside.clone(), outside.clone(), cwd.clone()]), vec![inside.clone()]);
        make_dirs(&inside).unwrap();
        assert!(inside.is_dir());
        assert!(missing_added_dirs(&grants, &[inside.clone()]).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a_rewind_checks_every_folder_the_sessions_commands_could_write() {
        let base = crate::platform::canonicalize(&std::env::temp_dir()).unwrap().join(format!("rewind-wraps-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(base.join("real")).unwrap();
        #[cfg(unix)]
        crate::platform::symlink(&base.join("real"), &base.join("link")).unwrap();
        assert_eq!(decidable(&base.join("real/not/yet")), Some(base.join("real/not/yet")));
        #[cfg(unix)]
        assert_eq!(decidable(&base.join("link/new")), Some(base.join("real/new")));
        let unreadable = base.join("x".repeat(300)).join("y");
        assert_eq!(decidable(&unreadable), None);

        let earlier = SessionWraps { granted: vec![base.join("earlier")], undecidable: false, unconfined: false };
        let now = granted_spellings(vec![base.join("real")]);
        assert_eq!(rewind_folders_from(&earlier, now.clone(), false), vec![base.join("earlier"), base.join("real")]);
        assert_eq!(rewind_folders_from(&earlier, granted_spellings(vec![unreadable]), false), vec![PathBuf::from("/")]);
        assert_eq!(rewind_folders_from(&earlier, now.clone(), true), vec![PathBuf::from("/")]);
        let unconfined = SessionWraps { unconfined: true, ..SessionWraps::default() };
        assert_eq!(rewind_folders_from(&unconfined, now.clone(), false), vec![PathBuf::from("/")]);
        let undecidable = SessionWraps { undecidable: true, ..SessionWraps::default() };
        assert_eq!(rewind_folders_from(&undecidable, now, false), vec![PathBuf::from("/")]);
        let _ = std::fs::remove_dir_all(&base);
    }
}
