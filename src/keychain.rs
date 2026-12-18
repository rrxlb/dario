mod credman;

use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{LazyLock, mpsc};
use std::time::Duration;

use anyhow::Result;
use base64::Engine;
use parking_lot::Mutex;
use ring::aead;
use ring::rand::SecureRandom;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const TIMEOUT_MS: i64 = 2000;
const STDIN_LIMIT: usize = 4032;
const CACHE_TTL_MS: i64 = 30_000;
const FAILURE_RETRY_MS: i64 = 1000;
const PROOF_LIMIT_MS: i64 = 13_000;
// A read with no earlier answer to fall back on waits as long as a write
// proof may take: a slow keychain is not a missing login.
const SLOW_READ_MS: i64 = PROOF_LIMIT_MS;
const ITEM_NOT_FOUND: i32 = 44;
const LOCKED: i32 = 36;

pub(crate) const CREDENTIALS_ITEM: &str = "-credentials";
const WRITE_CHECK_SERVICE: &str = "Dario Code-write-check";
const WRITE_CHECK_HEX: &str = "6e6f74206120736563726574";
pub(crate) const PLAINTEXT_WARNING: &str = "Warning: Storing credentials in plaintext.";
const SLOTS: [&str; 2] = ["a", "b"];

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as i64)
}

pub(crate) fn storage_dir() -> PathBuf {
    match std::env::var("CLAUDE_SECURESTORAGE_CONFIG_DIR") {
        Ok(dir) if dir.is_empty() => PathBuf::from(crate::unicode_norm::nfc(&home_dario().to_string_lossy())),
        Ok(dir) => PathBuf::from(crate::unicode_norm::nfc(&dir)),
        Err(_) => config_dir_nfc(),
    }
}

fn home_dario() -> PathBuf {
    crate::platform::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".dario")
}

fn config_dir_nfc() -> PathBuf {
    PathBuf::from(crate::unicode_norm::nfc(&crate::config::config_dir().to_string_lossy()))
}

pub(crate) fn service_for(item: &str) -> String {
    let steered = std::env::var("CLAUDE_SECURESTORAGE_CONFIG_DIR").ok();
    let unscoped = match &steered {
        Some(dir) => dir.is_empty(),
        None => std::env::var("CLAUDE_CONFIG_DIR").map_or(true, |dir| dir.is_empty()),
    };
    let suffix = if unscoped {
        String::new()
    } else {
        let dir = match &steered {
            Some(dir) => crate::unicode_norm::nfc(dir),
            None => config_dir_nfc().to_string_lossy().into_owned(),
        };
        let digest = Sha256::digest(dir.as_bytes());
        format!("-{}", digest.iter().take(16).map(|byte| format!("{byte:02x}")).collect::<String>())
    };
    format!("Dario Code{}{item}{suffix}", crate::org_state::oauth_environment_suffix())
}

pub(crate) fn account() -> String {
    let user = std::env::var("USER").ok().filter(|user| !user.is_empty()).unwrap_or_else(|| "unknown".into());
    if user.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) { user } else { "claude-code-user".into() }
}

fn overflow_service(service: &str, slot: &str) -> String {
    format!("{service}-overflow-{slot}")
}

pub(crate) struct Run {
    pub(crate) exit: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) signalled: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl Run {
    fn unrun() -> Run {
        Run { exit: None, timed_out: false, signalled: false, stdout: String::new(), stderr: String::new() }
    }
}

pub(crate) fn security_within(args: &[&str], input: Option<&str>, timeout_ms: i64) -> Run {
    #[cfg(test)]
    if let Some(run) = SECURITY_STUB.with(|stub| {
        stub.borrow_mut().as_mut().map(|answer| {
            STUB_LIMIT.with(|limit| limit.set(timeout_ms));
            answer(args, input)
        })
    }) {
        return run;
    }
    // A repository-controlled PATH must not select the credential helper.
    run_within("/usr/bin/security", args, input, timeout_ms)
}

fn run_within(program: &str, args: &[&str], input: Option<&str>, timeout_ms: i64) -> Run {
    let mut command = crate::platform::command(program);
    // Use the session bus and loader environment from launch, before any
    // repository settings were applied. Never pass model credentials through.
    command.env_clear();
    for key in ["HOME", "USER", "LANG", "LC_ALL", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "TMPDIR"] {
        if let Some(value) = crate::config::launch_env_os(key) {
            command.env(key, value);
        }
    }
    let spawned = command.args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = spawned else { return Run::unrun() };
    let pid = child.id();
    // Cover blocked stdin writes with the same deadline as the child.
    let input = input.map(str::to_owned);
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let write = match (input, child.stdin.take()) {
            (Some(text), Some(mut pipe)) => pipe.write_all(text.as_bytes()),
            _ => Ok(()),
        };
        let output = child.wait_with_output();
        let _ = sender.send(write.and(output));
    });
    match receiver.recv_timeout(Duration::from_millis(timeout_ms.max(1) as u64)) {
        Ok(Ok(output)) => Run {
            exit: output.status.code(),
            timed_out: false,
            signalled: output.status.code().is_none(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Ok(Err(_)) => Run::unrun(),
        Err(_) => {
            // `pid` names the child spawned above, still unreaped (its
            // waiter thread holds it until it exits).
            let _ = crate::platform::kill(pid as i32, crate::platform::SIGKILL);
            Run { timed_out: true, ..Run::unrun() }
        }
    }
}

pub(crate) fn security(args: &[&str], input: Option<&str>) -> Run {
    security_within(args, input, TIMEOUT_MS)
}

pub(crate) fn save_console_key(script: &str) -> Result<()> {
    anyhow::ensure!(script.len() <= STDIN_LIMIT, "API key exceeds the Keychain input limit");
    // Never echo stderr: the interactive program can quote its input.
    anyhow::ensure!(security(&["-i"], Some(script)).exit == Some(0), "Failed to save API key to macOS Keychain");
    Ok(())
}

pub(crate) fn delete_console_key() -> bool {
    let run = security(&["delete-generic-password", "-a", &account(), "-s", &service_for("")], None);
    matches!(run.exit, Some(0 | ITEM_NOT_FOUND))
}

/// The Console key is a separate item, without a stale value to serve.
pub(crate) fn read_console_key() -> Run {
    let run = security_within(&["find-generic-password", "-a", &account(), "-w", "-s", &service_for("")], None, SLOW_READ_MS);
    STATE.lock().console_timeout = run.timed_out;
    run
}

pub(crate) fn login_read_unavailable() -> bool {
    #[cfg(test)]
    if SECURITY_STUB.with(|stub| stub.borrow().is_none()) { return false; }
    let state = STATE.lock();
    state.console_timeout || state.read_unavailable()
}

#[cfg(test)]
type SecurityAnswer = Box<dyn FnMut(&[&str], Option<&str>) -> Run>;

#[cfg(test)]
thread_local! {
    static SECURITY_STUB: std::cell::RefCell<Option<SecurityAnswer>> = const { std::cell::RefCell::new(None) };
    static STUB_LIMIT: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

/// How long the stubbed `security` call was given to answer.
#[cfg(test)]
pub(crate) fn stub_limit() -> i64 {
    STUB_LIMIT.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn stub_security(answer: impl FnMut(&[&str], Option<&str>) -> Run + 'static) -> SecurityStubbed {
    let serial = STUBBED_TESTS.lock();
    SECURITY_STUB.with(|stub| *stub.borrow_mut() = Some(Box::new(answer)));
    drop_cache();
    SecurityStubbed { _serial: serial }
}

#[cfg(test)]
static STUBBED_TESTS: Mutex<()> = parking_lot::const_mutex(());

#[cfg(test)]
pub(crate) struct SecurityStubbed {
    _serial: parking_lot::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for SecurityStubbed {
    fn drop(&mut self) {
        SECURITY_STUB.with(|stub| *stub.borrow_mut() = None);
        drop_cache();
    }
}

fn remaining(started: i64) -> i64 {
    remaining_within(started, TIMEOUT_MS)
}

fn remaining_within(started: i64, budget: i64) -> i64 {
    (budget - (now_ms() - started)).max(1)
}

fn spent(started: i64) -> bool {
    now_ms() - started >= TIMEOUT_MS
}

fn hex_payload(value: &Value) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    let mut escaped = String::with_capacity(text.len());
    for unit in text.encode_utf16() {
        if (0x20..=0x7e).contains(&unit) {
            escaped.push(unit as u8 as char);
        } else {
            escaped.push_str(&format!("\\u{unit:04x}"));
        }
    }
    hex(escaped.as_bytes())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn add_script(user: &str, service: &str, item: &Value) -> String {
    format!("add-generic-password -U -a \"{user}\" -s \"{service}\" -X \"{}\"\n", hex_payload(item))
}

struct Found {
    exit: Option<i32>,
    keychain_path: Option<String>,
    modified_second: Option<String>,
}

fn find_item(user: &str, service: &str) -> Found {
    static PATH: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"^keychain: "(/[^"\\\n]+)"(?:\n|$)"#).unwrap());
    static MDAT: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?m)^ +"mdat"<timedate>=\S+ +"(\d{14})Z"#).unwrap());
    let run = security(&["find-generic-password", "-a", user, "-s", service], None);
    let ok = run.exit == Some(0);
    Found {
        exit: run.exit,
        keychain_path: ok.then(|| PATH.captures(&run.stdout).map(|found| found[1].to_string())).flatten(),
        modified_second: ok.then(|| MDAT.captures(&run.stdout).map(|found| found[1].to_string())).flatten(),
    }
}

pub(crate) fn modified_before(since_ms: i64) -> bool {
    let found = find_item(&account(), &service_for(CREDENTIALS_ITEM));
    let Some(second) = found.modified_second else { return false };
    let since = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(since_ms).map_or_else(String::new, |at| at.format("%Y%m%d%H%M%S").to_string());
    second < since
}

#[cfg(not(test))]
const OSASCRIPT: &str = "/usr/bin/osascript";
// Asks Security for the default keychain's status bits without touching an
// item, so the probe neither prompts nor unlocks.
#[cfg(not(test))]
const STATUS_PROBE: &str = r#"ObjC.import("Security");ObjC.bindFunction("SecKeychainGetStatus",["int",["void *","void *"]]);const status=$.NSMutableData.dataWithLength(4);$.SecKeychainGetStatus($(),status.mutableBytes);ObjC.unwrap(status.base64EncodedStringWithOptions(0))"#;
// `kSecUnlockStateStatus`.
const UNLOCKED_BIT: u32 = 1;
pub(crate) const UNLOCK_HINT: &str = "\u{b7} Run in another terminal: security unlock-keychain";

/// Reads the probe's answer: the keychain status word, base64 of its four
/// bytes in the machine's order.
fn locked_from_status(stdout: &str) -> Option<bool> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(stdout.trim()).ok()?;
    let status = u32::from_ne_bytes(bytes.try_into().ok()?);
    Some(status & UNLOCKED_BIT == 0)
}

#[cfg(not(test))]
static KEYCHAIN_LOCKED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
#[cfg(not(test))]
static LOCK_PROBE_STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    static LOCKED_STUB: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn stub_keychain_locked(locked: Option<bool>) {
    LOCKED_STUB.with(|stub| stub.set(locked));
}

/// Whether the default keychain is locked, once that is known. The first
/// call starts the probe on its own thread and calls `known` when it has
/// answered; a probe that fails reads as unlocked.
pub(crate) fn keychain_locked(known: fn()) -> Option<bool> {
    #[cfg(test)]
    {
        let _ = known;
        return Some(LOCKED_STUB.with(std::cell::Cell::get).unwrap_or(false));
    }
    #[cfg(not(test))]
    {
        if let Some(locked) = KEYCHAIN_LOCKED.get() {
            return Some(*locked);
        }
        if !cfg!(target_os = "macos") {
            return Some(false);
        }
        if !LOCK_PROBE_STARTED.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let probe = move || {
                let run = run_within(OSASCRIPT, &["-l", "JavaScript", "-e", STATUS_PROBE], None, TIMEOUT_MS);
                let locked = run.exit == Some(0) && locked_from_status(&run.stdout) == Some(true);
                if KEYCHAIN_LOCKED.set(locked).is_ok() {
                    known();
                }
            };
            if std::thread::Builder::new().name("keychain-status".into()).spawn(probe).is_err() {
                let _ = KEYCHAIN_LOCKED.set(false);
            }
        }
        KEYCHAIN_LOCKED.get().copied()
    }
}

fn section_class(name: &str) -> Option<&'static str> {
    Some(match name {
        "claudeAiOauth" => "login",
        "designOauth" | "chatHistoryOauth" | "cloudSessionsOauth" => "accountGrant",
        "cloudSessionsSignInEnded" | "removedHybridSignIn" | "organizationUuid" | "gatewayTrust" | "gatewayAllowlistEntries" | "slackTag" | "mcpDiscoveryCacheKey" => "stays",
        "coworkRemoteDevice" | "mcpOAuth" | "mcpOAuthClientConfig" | "pluginSecrets" | "mcpXaaIdp" | "mcpXaaIdpConfig" => "grows",
        "enterpriseGateway" => "organizationMoves",
        _ => return None,
    })
}

fn class_of(name: &str, value: &Value) -> &'static str {
    if name.starts_with("trusted") {
        return "stays";
    }
    section_class(name).unwrap_or_else(|| {
        let object = value.as_object();
        if object.is_some_and(|object| object.contains_key("organizationUuid") && object.contains_key("accountUuid")) { "organizationStays" } else { "memberGrant" }
    })
}

fn digest16(value: &Value) -> String {
    let digest = Sha256::digest(serde_json::to_string(value).unwrap_or_default().as_bytes());
    hex(&digest)[..16].to_string()
}

fn login_digest(item: &Map<String, Value>) -> String {
    digest16(&json!([item.get("claudeAiOauth").cloned().unwrap_or(Value::Null)]))
}

fn member_digest(item: &Map<String, Value>) -> String {
    let mut members: Vec<String> = item
        .iter()
        .filter(|(name, value)| class_of(name, value) == "organizationStays")
        .map(|(name, value)| {
            let field = |key: &str| value.get(key).cloned().unwrap_or(Value::Null);
            serde_json::to_string(&json!([name, field("organizationUuid"), field("accountUuid")])).unwrap_or_default()
        })
        .collect();
    members.sort();
    digest16(&json!(members))
}

fn pointer_of(item: &Value) -> Option<Value> {
    let pointer = item.get("keychainOverflow")?;
    (SLOTS.contains(&pointer.get("slot")?.as_str()?) && pointer.get("key")?.is_string()).then(|| pointer.clone())
}

fn pointer_key(pointer: &Value) -> &str {
    pointer.get("key").and_then(Value::as_str).unwrap_or("")
}

fn pointer_slot(pointer: &Value) -> &str {
    pointer.get("slot").and_then(Value::as_str).unwrap_or("a")
}

fn strip_overflow(item: &Value) -> Value {
    match item {
        Value::Object(object) => Value::Object(object.iter().filter(|(name, _)| *name != "keychainOverflow").map(|(name, value)| (name.clone(), value.clone())).collect()),
        other => other.clone(),
    }
}

fn open_sections(pointer: &Value, sealed: &str) -> Option<Value> {
    let key = base64::engine::general_purpose::STANDARD.decode(pointer_key(pointer)).ok()?;
    let mut bytes = base64::engine::general_purpose::STANDARD.decode(sealed.trim()).ok()?;
    if bytes.len() < 12 + 16 {
        return None;
    }
    let nonce = aead::Nonce::try_assume_unique_for_key(&bytes[..12]).ok()?;
    let sealing = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key).ok()?);
    let mut body = bytes.split_off(12);
    let plain = sealing.open_in_place(nonce, aead::Aad::empty(), &mut body).ok()?;
    serde_json::from_slice(plain).ok()
}

fn json_truthy(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        _ => true,
    }
}

fn merge_sections(item: &Value, sections: &Value) -> Value {
    let plain = strip_overflow(item);
    let Some(plain) = plain.as_object() else { return plain };
    let pointer = pointer_of(item);
    let organization = plain.get("organizationUuid");
    let login_ok = if plain.get("claudeAiOauth").is_none() || organization == Some(&json!("")) {
        pointer.as_ref().is_some_and(|pointer| pointer.get("login").is_some() && pointer.get("organizationUuid") == organization)
    } else {
        pointer.as_ref().and_then(|pointer| pointer.get("login")).and_then(Value::as_str) == Some(login_digest(plain).as_str())
    };
    let members = member_digest(plain);
    let member_ok = pointer.as_ref().and_then(|pointer| pointer.get("member")).and_then(Value::as_str) == Some(members.as_str())
        && (if members == member_digest(&Map::new()) { login_ok } else { organization.is_some() });
    let mut merged = plain.clone();
    if organization == Some(&json!("")) {
        merged.shift_remove("organizationUuid");
    }
    for (name, value) in sections.as_object().into_iter().flatten() {
        let class = class_of(name, value);
        if class == "grows" {
            let mut grown = value.as_object().cloned().unwrap_or_default();
            for (entry, kept) in merged.get(name).and_then(Value::as_object).into_iter().flatten() {
                if name != "mcpOAuth" || kept.get("accessToken").is_some_and(json_truthy) || !grown.contains_key(entry) {
                    let next = if name == "pluginSecrets" && grown.contains_key(entry) {
                        let mut both = grown.get(entry).and_then(Value::as_object).cloned().unwrap_or_default();
                        for (field, part) in kept.as_object().into_iter().flatten() {
                            both.insert(field.clone(), part.clone());
                        }
                        Value::Object(both)
                    } else {
                        kept.clone()
                    };
                    grown.insert(entry.clone(), next);
                }
            }
            merged.insert(name.clone(), Value::Object(grown));
        } else if class != "stays" && (if class == "memberGrant" { member_ok } else { login_ok }) && !merged.contains_key(name) {
            merged.insert(name.clone(), value.clone());
        }
    }
    Value::Object(merged)
}

#[derive(Clone, PartialEq)]
struct Piece {
    section: String,
    entry: Option<String>,
    size: usize,
}

fn piece_key(section: &str, entry: Option<&str>) -> String {
    serde_json::to_string(&json!([section, entry])).unwrap_or_default()
}

fn split_item(item: &Map<String, Value>, moved: &[Piece], base: &Value) -> (Value, Value, Value) {
    let mut moving: HashSet<String> = HashSet::new();
    for piece in moved {
        moving.insert(piece_key(&piece.section, piece.entry.as_deref()));
        if piece.section == "mcpOAuth" {
            moving.insert(piece_key("mcpOAuthClientConfig", piece.entry.as_deref()));
        } else if section_class(&piece.section) == Some("organizationMoves") {
            moving.insert(piece_key("claudeAiOauth", piece.entry.as_deref()));
        }
    }
    let mut kept = item.clone();
    let mut taken: Vec<(String, Value)> = Vec::new();
    let mut moved_whole = false;
    for (name, value) in item {
        if section_class(name) == Some("grows") {
            let (mut stay, mut go, mut total) = (Map::new(), Map::new(), 0);
            for (entry, part) in value.as_object().into_iter().flatten() {
                total += 1;
                let side = if moving.contains(&piece_key(name, Some(entry.as_str()))) { &mut go } else { &mut stay };
                side.insert(entry.clone(), part.clone());
            }
            if stay.len() < total {
                kept.insert(name.clone(), Value::Object(stay));
                taken.push((name.clone(), Value::Object(go)));
            }
        } else if json_truthy(value) && moving.contains(&piece_key(name, None)) {
            kept.shift_remove(name);
            taken.push((name.clone(), value.clone()));
            moved_whole = true;
        }
    }
    if moved_whole {
        let organization = item.get("organizationUuid").filter(|value| !value.is_null()).cloned().unwrap_or_else(|| json!(""));
        kept.insert("organizationUuid".into(), organization);
    }
    let mut pointer = base.as_object().cloned().unwrap_or_default();
    if moved_whole {
        pointer.insert("login".into(), json!(login_digest(&kept)));
        pointer.insert("organizationUuid".into(), kept.get("organizationUuid").cloned().unwrap_or(Value::Null));
        pointer.insert("member".into(), json!(member_digest(&kept)));
    }
    let pointer = Value::Object(pointer);
    let mut full = kept;
    full.insert("keychainOverflow".into(), pointer.clone());
    taken.sort_by(|left, right| left.0.cmp(&right.0));
    (Value::Object(full), pointer, Value::Object(taken.into_iter().collect()))
}

fn locale_compare(left: &str, right: &str) -> std::cmp::Ordering {
    left.to_lowercase().cmp(&right.to_lowercase()).then_with(|| right.cmp(left))
}

#[derive(Clone)]
struct Overflow {
    pointer: Value,
    sections: Option<Value>,
    holds: String,
}

struct Sealed {
    item: Value,
    pointer: Value,
    sections: Value,
    holds: String,
    sealed: String,
}

fn seal(item: &Map<String, Value>, slot: &str, fits: impl Fn(&Value) -> bool, known: &[Overflow]) -> Option<Sealed> {
    let mut key = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut key).ok()?;
    let fresh = json!({"slot": slot, "key": base64::engine::general_purpose::STANDARD.encode(key)});
    let live: Vec<(&String, &Value)> = item.iter().filter(|(_, value)| !value.is_null()).collect();
    let organization_bound = live.iter().any(|(name, value)| matches!(class_of(name, value), "organizationStays" | "organizationMoves"));
    let mut candidates: Vec<Piece> = Vec::new();
    for class in ["grows", "memberGrant", "accountGrant", "login", "organizationMoves"] {
        let mut group: Vec<Piece> = Vec::new();
        for (name, value) in &live {
            if class_of(name, value) != class || (class == "login" && !organization_bound) {
                continue;
            }
            if class != "grows" && value.get("standalone") == Some(&json!(true)) {
                continue;
            }
            if class == "grows" {
                for (entry, part) in value.as_object().into_iter().flatten() {
                    group.push(Piece { section: (*name).clone(), entry: Some(entry.clone()), size: serde_json::to_string(&json!([part])).unwrap_or_default().len() });
                }
            } else {
                group.push(Piece { section: (*name).clone(), entry: None, size: serde_json::to_string(value).unwrap_or_default().len() });
            }
        }
        group.sort_by(|left, right| right.size.cmp(&left.size).then_with(|| locale_compare(&left.section, &right.section)));
        candidates.extend(group);
    }
    let first = (0..candidates.len()).find(|&count| fits(&split_item(item, &candidates[..=count], &fresh).0))?;
    let mut chosen: Vec<Piece> = candidates[..=first].to_vec();
    for piece in candidates[..first].iter().rev() {
        let without: Vec<Piece> = chosen.iter().filter(|other| *other != piece).cloned().collect();
        if fits(&split_item(item, &without, &fresh).0) {
            chosen = without;
        }
    }
    let holds = digest16(&json!([split_item(item, &chosen, &fresh).2]));
    let reuse = known.iter().find(|known| known.holds == holds && pointer_key(&known.pointer).len() == pointer_key(&fresh).len()).map(|known| json!({"slot": pointer_slot(&known.pointer), "key": pointer_key(&known.pointer)}));
    let (item_out, pointer, sections) = split_item(item, &chosen, reuse.as_ref().unwrap_or(&fresh));
    let mut iv = [0u8; 12];
    ring::rand::SystemRandom::new().fill(&mut iv).ok()?;
    let raw_key = base64::engine::general_purpose::STANDARD.decode(pointer_key(&pointer)).ok()?;
    let sealing = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &raw_key).ok()?);
    let mut body = serde_json::to_string(&sections).ok()?.into_bytes();
    sealing.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(iv), aead::Aad::empty(), &mut body).ok()?;
    let mut sealed = iv.to_vec();
    sealed.extend(body);
    Some(Sealed { item: item_out, pointer, sections, holds, sealed: base64::engine::general_purpose::STANDARD.encode(sealed) })
}

#[derive(Clone)]
struct Cache {
    data: Option<Value>,
    cached_at: i64,
    expired: bool,
}

#[derive(Clone, Default)]
struct SlotInUse {
    slot: Option<String>,
    key: Option<String>,
    as_of: i64,
}

struct State {
    cache: Cache,
    generation: u64,
    last_read_failure: Option<i64>,
    console_timeout: bool,
    blocking_read_retry_at: i64,
    keychain_holds_item: bool,
    overflow: Option<Overflow>,
    last_sealed: Option<Overflow>,
    reported_lost_key: Option<String>,
    slot_in_use: SlotInUse,
    last_known: Option<Value>,
    credman_probe: Option<bool>,
}

impl State {
    fn new() -> State {
        State {
            cache: Cache { data: None, cached_at: 0, expired: false },
            generation: 0,
            last_read_failure: None,
            console_timeout: false,
            blocking_read_retry_at: 0,
            keychain_holds_item: false,
            overflow: None,
            last_sealed: None,
            reported_lost_key: None,
            slot_in_use: SlotInUse::default(),
            last_known: None,
            credman_probe: None,
        }
    }

    fn reset(&mut self, cache: Cache) {
        self.cache = cache;
        self.generation += 1;
        self.last_read_failure = None;
        self.console_timeout = false;
        self.blocking_read_retry_at = 0;
    }

    fn read_unavailable(&self) -> bool {
        self.last_read_failure.is_some() && self.cache.data.is_none()
    }

    fn expire(&mut self, data: Option<Value>) {
        self.reset(Cache { data, cached_at: 0, expired: true });
    }

    fn note_pointer(&mut self, item: &Value, at: i64) -> Option<Value> {
        let pointer = pointer_of(item);
        if at >= self.slot_in_use.as_of {
            self.slot_in_use = SlotInUse { slot: pointer.as_ref().map(|pointer| pointer_slot(pointer).to_string()), key: pointer.as_ref().map(|pointer| pointer_key(pointer).to_string()), as_of: at };
        }
        let known = self.overflow.as_ref().map(|overflow| pointer_key(&overflow.pointer).to_string());
        match (&pointer, known) {
            (Some(pointer), Some(known)) if pointer_key(pointer) == known => None,
            (None, None) => None,
            _ => pointer,
        }
    }

    fn open_item(&mut self, item: &Value, overflow_read: Option<(Option<i32>, &str)>, commit: bool) -> Said {
        let Some(pointer) = pointer_of(item) else {
            if commit {
                self.overflow = None;
            }
            return Said::Item { data: strip_overflow(item), partial: false };
        };
        let known = self.overflow.as_ref().filter(|overflow| pointer_key(&overflow.pointer) == pointer_key(&pointer)).cloned();
        let sections = known.as_ref().and_then(|overflow| overflow.sections.clone()).or_else(|| overflow_read.filter(|(_, stdout)| !stdout.is_empty()).and_then(|(_, stdout)| open_sections(&pointer, stdout)));
        let Some(sections) = sections else {
            return match overflow_read {
                Some((Some(0 | ITEM_NOT_FOUND), _)) => Said::Item { data: strip_overflow(item), partial: true },
                _ => Said::Nothing,
            };
        };
        if commit || self.slot_in_use.key.as_deref() == Some(pointer_key(&pointer)) {
            let holds = known.map_or_else(|| digest16(&json!([sections.clone()])), |overflow| overflow.holds);
            self.overflow = Some(Overflow { pointer: pointer.clone(), sections: Some(sections.clone()), holds });
        }
        Said::Item { data: merge_sections(item, &sections), partial: false }
    }
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::new()));

enum Said {
    Item { data: Value, partial: bool },
    Unparsable,
    Empty,
    NoSuchItem,
    Locked,
    Nothing,
}

fn classify(run: &Run) -> Said {
    let text = run.stdout.trim();
    if !text.is_empty() && matches!(run.exit, Some(0) | None) {
        if let Ok(data) = serde_json::from_str::<Value>(text) {
            if !data.is_null() {
                return Said::Item { data, partial: false };
            }
        }
        return if run.exit == Some(0) { Said::Unparsable } else { Said::Nothing };
    }
    match run.exit {
        Some(0) => Said::Empty,
        Some(ITEM_NOT_FOUND) => Said::NoSuchItem,
        Some(LOCKED) => Said::Locked,
        _ => Said::Nothing,
    }
}

fn cache_after(holds_item: bool, said: &Said, previous: &Cache) -> Cache {
    if let Said::Item { data, .. } = said {
        return Cache { data: Some(data.clone()), cached_at: now_ms(), expired: false };
    }
    let transient = matches!(said, Said::Nothing) || (matches!(said, Said::Locked) && holds_item);
    if previous.data.is_some() && (!previous.expired || transient) {
        return Cache { cached_at: now_ms(), ..previous.clone() };
    }
    if matches!(said, Said::Nothing) {
        return previous.clone();
    }
    Cache { data: None, cached_at: now_ms(), expired: false }
}

fn read_overflow(user: &str, service: &str, pointer: &Option<Value>, started: i64, budget: i64) -> Option<Run> {
    let pointer = pointer.as_ref()?;
    Some(security_within(&["find-generic-password", "-a", user, "-w", "-s", &overflow_service(service, pointer_slot(pointer))], None, remaining_within(started, budget)))
}

/// How long a read may wait for `security`: with an earlier answer to serve,
/// the usual limit; with none, long enough that a slow keychain is not taken
/// for a missing login.
fn read_budget() -> i64 {
    if STATE.lock().cache.data.is_some() { TIMEOUT_MS } else { SLOW_READ_MS }
}

fn primary_read() -> Option<Value> {
    let now = now_ms();
    {
        let state = STATE.lock();
        if now - state.cache.cached_at < CACHE_TTL_MS {
            return state.cache.data.clone();
        }
        if now < state.blocking_read_retry_at || state.last_read_failure.is_some_and(|at| now - at < FAILURE_RETRY_MS) {
            return state.cache.data.clone();
        }
        if state.cache.cached_at != 0 && !state.cache.expired {
            let stale = state.cache.data.clone();
            let generation = state.generation;
            drop(state);
            refresh_in_background(generation);
            return stale;
        }
    }
    read_keychain(None)
}

static REFRESHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn refresh_in_background(generation: u64) {
    use std::sync::atomic::Ordering;
    // A stubbed `security` answers on the test's own thread only.
    #[cfg(test)]
    if SECURITY_STUB.with(|stub| stub.borrow().is_some()) {
        read_keychain(Some(generation));
        return;
    }
    if REFRESHING.swap(true, Ordering::AcqRel) {
        return;
    }
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            REFRESHING.store(false, Ordering::Release);
        }
    }
    let refresh = move || {
        let _done = Done;
        read_keychain(Some(generation));
    };
    if std::thread::Builder::new().name("keychain-refresh".into()).spawn(refresh).is_err() {
        REFRESHING.store(false, Ordering::Release);
    }
}

fn read_keychain(background: Option<u64>) -> Option<Value> {
    let (service, user) = (service_for(CREDENTIALS_ITEM), account());
    let budget = read_budget();
    let started = now_ms();
    let first = security_within(&["find-generic-password", "-a", &user, "-w", "-s", &service], None, budget);
    let mut said = classify(&first);
    let holds = !first.stdout.is_empty();
    if let Said::Item { data, .. } = &said {
        let pointer = {
            let mut state = STATE.lock();
            if background.is_some_and(|generation| state.generation != generation) {
                return None;
            }
            state.note_pointer(data, started)
        };
        let second = read_overflow(&user, &service, &pointer, started, budget);
        let mut state = STATE.lock();
        if background.is_some_and(|generation| state.generation != generation) {
            return None;
        }
        said = state.open_item(data, second.as_ref().map(|run| (run.exit, run.stdout.trim())), true);
    }
    let mut state = STATE.lock();
    if background.is_some_and(|generation| state.generation != generation) {
        return None;
    }
    if holds {
        state.keychain_holds_item = true;
    }
    if matches!(said, Said::NoSuchItem) {
        state.keychain_holds_item = false;
    }
    let next = cache_after(state.keychain_holds_item, &said, &state.cache);
    state.cache = next.clone();
    if !matches!(said, Said::Item { .. }) && next.data.is_some() {
        return next.data;
    }
    if matches!(said, Said::Nothing) {
        state.last_read_failure = Some(now_ms());
        state.blocking_read_retry_at = now_ms() + CACHE_TTL_MS;
        return None;
    }
    state.last_read_failure = None;
    next.data
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Inaccessible {
    Absent,
    Failure,
    FailureIfTransient,
}

pub(crate) enum StrictRead {
    Present(Value),
    Absent,
    Failed,
}

fn read_item_strict() -> Said {
    let (service, user) = (service_for(CREDENTIALS_ITEM), account());
    let generation = STATE.lock().generation;
    let budget = read_budget();
    let started = now_ms();
    let run = security_within(&["find-generic-password", "-a", &user, "-w", "-s", &service], None, budget);
    let said = classify(&run);
    let mut state = STATE.lock();
    let same = state.generation == generation;
    match &said {
        Said::Item { .. } | Said::Unparsable if same => state.keychain_holds_item = true,
        Said::NoSuchItem if same => state.keychain_holds_item = false,
        _ => {}
    }
    let data = match said {
        Said::Item { data, .. } => data,
        other => {
            if !matches!(other, Said::Nothing | Said::Locked) {
                state.note_pointer(&json!({}), started);
            }
            return other;
        }
    };
    let pointer = state.note_pointer(&data, started);
    drop(state);
    let second = read_overflow(&user, &service, &pointer, started, budget);
    let mut state = STATE.lock();
    let commit = state.generation == generation;
    let opened = state.open_item(&data, second.as_ref().map(|run| (run.exit, run.stdout.trim())), commit);
    if matches!(opened, Said::Item { partial: true, .. }) {
        crate::skills::debug_log_at("WARN", "[keychain] the overflow of the credentials item is gone or does not open; its sections are absent");
    }
    opened
}

fn primary_read_strict(inaccessible: Inaccessible, unparsable_failure: bool) -> StrictRead {
    let generation = STATE.lock().generation;
    let said = read_item_strict();
    let outcome = match &said {
        Said::Item { data, partial } => {
            if *partial && unparsable_failure {
                StrictRead::Failed
            } else {
                StrictRead::Present(data.clone())
            }
        }
        Said::Nothing => StrictRead::Failed,
        Said::Unparsable if unparsable_failure => StrictRead::Failed,
        Said::Locked if inaccessible == Inaccessible::Failure || (inaccessible == Inaccessible::FailureIfTransient && STATE.lock().keychain_holds_item) => StrictRead::Failed,
        _ => StrictRead::Absent,
    };
    if !matches!(outcome, StrictRead::Failed) {
        let mut state = STATE.lock();
        if state.generation == generation {
            let next = cache_after(state.keychain_holds_item, &said, &state.cache);
            state.cache = next;
            state.last_read_failure = None;
            if let Said::Item { partial: true, .. } = &said {
                let key = state.slot_in_use.key.clone();
                if state.reported_lost_key != key {
                    state.reported_lost_key = key;
                }
            }
        }
    }
    outcome
}

struct Primary {
    success: bool,
    transient: bool,
    locked: bool,
    exit: Option<i32>,
    too_long: bool,
}

impl Primary {
    fn ok() -> Primary {
        Primary { success: true, transient: false, locked: false, exit: None, too_long: false }
    }

    fn transient() -> Primary {
        Primary { success: false, transient: true, locked: false, exit: None, too_long: false }
    }

    fn refused(run: &Run) -> Primary {
        let locked = run.exit == Some(LOCKED) && STATE.lock().keychain_holds_item;
        Primary { success: false, transient: locked || run.timed_out, locked, exit: run.exit, too_long: false }
    }
}

fn primary_update(value: &Value) -> Primary {
    let (service, user) = (service_for(CREDENTIALS_ITEM), account());
    let mut state = STATE.lock();
    let data = state.cache.data.clone();
    state.expire(data);
    let plain = strip_overflow(value);
    let mut script = add_script(&user, &service, &plain);
    let mut sealed_write: Option<Overflow> = None;
    let too_long = script.len() > STDIN_LIMIT;
    let mut slot_run: Option<Run> = None;
    if too_long {
        let started = now_ms();
        let in_use = state.slot_in_use.clone();
        let last = state.last_sealed.clone();
        let slot = if in_use.slot.clone().or_else(|| last.as_ref().map(|last| pointer_slot(&last.pointer).to_string())).as_deref() == Some("a") { "b" } else { "a" };
        let known: Vec<Overflow> = [state.overflow.clone(), last.clone()]
            .into_iter()
            .flatten()
            .filter(|known| Some(pointer_slot(&known.pointer)) != in_use.slot.as_deref() || Some(pointer_key(&known.pointer)) == in_use.key.as_deref())
            .collect();
        let object = plain.as_object().cloned().unwrap_or_default();
        let fits = |item: &Value| add_script(&user, &service, item).len() <= STDIN_LIMIT;
        let Some(sealed) = seal(&object, slot, fits, &known) else {
            crate::skills::debug_log_at("WARN", "[keychain] the credentials that have to stay in the item exceed the security -i stdin limit");
            return Primary { success: false, transient: false, locked: false, exit: None, too_long: true };
        };
        script = add_script(&user, &service, &sealed.item);
        sealed_write = Some(Overflow { pointer: sealed.pointer.clone(), sections: Some(sealed.sections.clone()), holds: sealed.holds.clone() });
        let age = now_ms() - in_use.as_of;
        let key = pointer_key(&sealed.pointer).to_string();
        if (0..2 * TIMEOUT_MS).contains(&age) && Some(&key) == in_use.key.as_ref() && state.overflow.as_ref().map(|overflow| pointer_key(&overflow.pointer)) == Some(key.as_str()) {
            if state.last_sealed.is_none() {
                state.last_sealed = sealed_write.clone();
            }
        } else {
            drop(state);
            let slot_service = overflow_service(&service, pointer_slot(&sealed.pointer));
            let (slot_found, main_found) = (find_item(&user, &slot_service), find_item(&user, &service));
            let chosen = if slot_found.exit == Some(ITEM_NOT_FOUND) { main_found } else { slot_found };
            if chosen.exit.is_none() || spent(started) {
                return Primary::transient();
            }
            STATE.lock().last_sealed = sealed_write.clone();
            let wrote_at = now_ms();
            // Only authenticated ciphertext goes in the overflow item. The
            // decryption key stays in the main item written through stdin.
            let mut args: Vec<&str> = vec!["add-generic-password", "-U", "-a", &user, "-s", &slot_service, "-w", &sealed.sealed];
            if let Some(path) = chosen.keychain_path.as_deref() {
                args.push(path);
            }
            let run = security(&args, None);
            if run.exit == Some(0) && spent(wrote_at) {
                return Primary::transient();
            }
            slot_run = Some(run);
            state = STATE.lock();
        }
    }
    drop(state);
    let slot_ok = slot_run.as_ref().is_none_or(|run| run.exit == Some(0));
    let run = if slot_ok {
        security(&["-i"], Some(&script))
    } else {
        slot_run.take().unwrap_or_else(Run::unrun)
    };
    let mut state = STATE.lock();
    if run.exit != Some(0) {
        if slot_ok && (run.timed_out || run.signalled) {
            let keep = if state.cache.data.is_none() { None } else { Some(value.clone()) };
            state.expire(keep);
        }
        drop(state);
        return Primary::refused(&run);
    }
    state.keychain_holds_item = true;
    state.cache = Cache { data: Some(value.clone()), cached_at: now_ms(), expired: false };
    state.generation += 1;
    state.slot_in_use = SlotInUse { slot: sealed_write.as_ref().map(|overflow| pointer_slot(&overflow.pointer).to_string()), key: sealed_write.as_ref().map(|overflow| pointer_key(&overflow.pointer).to_string()), as_of: now_ms() };
    state.overflow = sealed_write;
    Primary::ok()
}

enum Deleted {
    Gone,
    CutShort,
    Refused,
}

fn primary_try_delete() -> Deleted {
    STATE.lock().reset(Cache { data: None, cached_at: 0, expired: false });
    let run = security(&["delete-generic-password", "-a", &account(), "-s", &service_for(CREDENTIALS_ITEM)], None);
    let gone = matches!(run.exit, Some(0 | ITEM_NOT_FOUND));
    let mut state = STATE.lock();
    if gone {
        state.keychain_holds_item = false;
    }
    state.generation += 1;
    drop(state);
    if gone {
        Deleted::Gone
    } else if run.exit.is_none() {
        Deleted::CutShort
    } else {
        Deleted::Refused
    }
}

fn primary_delete() -> bool {
    let started = now_ms();
    if !matches!(primary_try_delete(), Deleted::Gone) {
        return false;
    }
    let had_overflow = {
        let mut state = STATE.lock();
        let had = state.overflow.is_some() || state.last_sealed.is_some() || state.slot_in_use.slot.is_some();
        if had {
            state.overflow = None;
            state.last_sealed = None;
            state.slot_in_use = SlotInUse { slot: None, key: None, as_of: now_ms() };
        }
        had
    };
    if had_overflow && !spent(started) {
        let (service, user) = (service_for(CREDENTIALS_ITEM), account());
        for slot in SLOTS {
            security_within(&["delete-generic-password", "-a", &user, "-s", &overflow_service(&service, slot)], None, remaining(started));
        }
    }
    true
}

fn primary_probe_write() -> Proof {
    let user = account();
    let found = find_item(&user, &service_for(CREDENTIALS_ITEM));
    let Some(path) = found.keychain_path else {
        return Proof { success: false, transient: found.exit == Some(ITEM_NOT_FOUND), exit: found.exit, too_long: false };
    };
    let script = format!("add-generic-password -U -a \"{user}\" -s \"{WRITE_CHECK_SERVICE}\" -X \"{WRITE_CHECK_HEX}\" \"{path}\"\n");
    let run = security(&["-i"], Some(&script));
    if run.exit == Some(0) {
        return Proof { success: true, transient: false, exit: None, too_long: false };
    }
    let refused = Primary::refused(&run);
    Proof { success: false, transient: refused.transient, exit: refused.exit, too_long: false }
}

pub(crate) fn plaintext_path() -> PathBuf {
    storage_dir().join(".credentials.json")
}

fn plaintext_read_strict() -> StrictRead {
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let path = plaintext_path();
        if !path.is_absolute() { return StrictRead::Failed; }
        let mut file = match std::fs::OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return StrictRead::Absent,
            Err(_) => return StrictRead::Failed,
        };
        let Ok(meta) = file.metadata() else { return StrictRead::Failed };
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 || Some(meta.uid()) != crate::platform::geteuid() {
            return StrictRead::Failed;
        }
        let mut text = String::new();
        if file.read_to_string(&mut text).is_err() { return StrictRead::Failed; }
        decode_record(&text)
    }
    #[cfg(not(unix))]
    { StrictRead::Failed }
}

fn decode_record(text: &str) -> StrictRead {
    match serde_json::from_str::<Value>(text) {
        Ok(value @ Value::Object(_)) => StrictRead::Present(value),
        _ => StrictRead::Failed,
    }
}

fn plaintext_write(value: &Value) -> Result<()> {
    let path = plaintext_path();
    anyhow::ensure!(cfg!(unix) && path.is_absolute(), "Plaintext storage requires an absolute Unix profile path");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string(value)?;
    let temp = path.with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use crate::platform::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let written = (|| -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, &path)?;
        Ok(())
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

fn plaintext_remove() -> bool {
    match std::fs::remove_file(plaintext_path()) {
        Ok(()) => true,
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Store {
    Keychain,
    CredMan,
    SecretService,
    Plaintext,
}

fn store() -> Store {
    #[cfg(test)]
    if SECURITY_STUB.with(|stub| stub.borrow().is_some()) {
        return Store::Keychain;
    }
    if cfg!(target_os = "macos") {
        Store::Keychain
    } else if cfg!(windows) {
        Store::CredMan
    } else if cfg!(unix) && crate::config::launch_env("DARIO_ALLOW_PLAINTEXT_CREDENTIALS").as_deref() == Some("1") {
        Store::Plaintext
    } else {
        Store::SecretService
    }
}

pub(crate) fn backend_name() -> &'static str {
    match store() {
        Store::Keychain => "keychain",
        Store::CredMan => "windows-credman",
        Store::SecretService => "secret-service",
        Store::Plaintext => "plaintext",
    }
}

fn secret_tool(action: &str, input: Option<&str>) -> Run {
    let service = service_for(CREDENTIALS_ITEM);
    let mut args: Vec<&str> = vec![action];
    if action == "store" { args.push("--label=Dario Code credentials"); }
    args.extend(["application", "dario", "service", service.as_str()]);
    run_within("/usr/bin/secret-tool", &args, input, SLOW_READ_MS)
}

fn secret_service_record(run: Run) -> StrictRead {
    match run.exit {
        Some(0) => decode_record(&run.stdout),
        Some(1) if run.stderr.is_empty() && run.stdout.is_empty() => StrictRead::Absent,
        _ => StrictRead::Failed,
    }
}

/// A cold read that failed has no answer, not an empty credential set.
pub(crate) fn read_unavailable() -> bool {
    #[cfg(test)]
    if SECURITY_STUB.with(|stub| stub.borrow().is_none()) { return false; }
    STATE.lock().read_unavailable()
}

// Strict reads bypass this cache. Serialize ordinary lookups to avoid
// opening multiple desktop unlock dialogs during concurrent startup.
fn secret_service_read() -> Option<Value> {
    static LOOKUP: Mutex<()> = parking_lot::const_mutex(());
    let _lookup = LOOKUP.lock();
    let generation = {
        let state = STATE.lock();
        if !state.cache.expired && now_ms() - state.cache.cached_at < CACHE_TTL_MS {
            return state.cache.data.clone();
        }
        if state.last_read_failure.is_some_and(|at| now_ms() - at < FAILURE_RETRY_MS) {
            return None;
        }
        state.generation
    };
    let result = secret_service_record(secret_tool("lookup", None));
    let mut state = STATE.lock();
    if state.generation != generation {
        return None;
    }
    let data = match result {
        StrictRead::Present(value) => Some(value),
        StrictRead::Absent => None,
        StrictRead::Failed => {
            state.last_read_failure = Some(now_ms());
            state.cache.data = None;
            return None;
        }
    };
    state.reset(Cache { data: data.clone(), cached_at: now_ms(), expired: false });
    data
}

/// A missing or locked item must never reactivate an older login from
/// a different backend.
pub(crate) fn read() -> Value {
    match store() {
        Store::Keychain => primary_read(),
        Store::CredMan => credman::read(),
        Store::SecretService => secret_service_read(),
        Store::Plaintext => match plaintext_read_strict() {
            StrictRead::Present(value) => Some(value),
            _ => None,
        },
    }.unwrap_or_else(|| json!({}))
}

pub(crate) fn read_strict(mode: Inaccessible) -> StrictRead {
    let result = match store() {
        Store::Keychain => primary_read_strict(mode, true),
        Store::CredMan => credman::read_strict(true, true),
        Store::Plaintext => plaintext_read_strict(),
        Store::SecretService => secret_service_record(secret_tool("lookup", None)),
    };
    match result {
        StrictRead::Absent if mode != Inaccessible::Failure => StrictRead::Present(json!({})),
        other => other,
    }
}

pub(crate) fn expire_cache() {
    if store() == Store::CredMan {
        return drop_cache();
    }
    let mut state = STATE.lock();
    let data = state.cache.data.clone();
    state.expire(data);
}

pub(crate) fn drop_cache() {
    STATE.lock().reset(Cache { data: None, cached_at: 0, expired: false });
}

pub(crate) enum WriteFailure {
    Transient { keychain_locked: bool },
    Failed(anyhow::Error),
}

pub(crate) fn update(value: &Value) -> Result<Option<&'static str>, WriteFailure> {
    match store() {
        Store::Keychain => {
            let result = primary_update(value);
            if result.transient {
                return Err(WriteFailure::Transient { keychain_locked: result.locked });
            }
            if !result.success {
                return Err(WriteFailure::Failed(anyhow::anyhow!("Cannot save credentials in macOS Keychain")));
            }
        }
        Store::CredMan => {
            let result = credman::update(value);
            if result.may_have_written {
                return Err(WriteFailure::Transient { keychain_locked: false });
            }
            if !result.success {
                return Err(WriteFailure::Failed(anyhow::anyhow!("Cannot save credentials in Windows Credential Manager")));
            }
        }
        Store::SecretService => {
            let text = serde_json::to_string(value).map_err(|err| WriteFailure::Failed(err.into()))?;
            let run = secret_tool("store", Some(&text));
            drop_cache();
            if run.exit != Some(0) {
                return Err(WriteFailure::Failed(anyhow::anyhow!("Cannot save credentials. Install secret-tool and unlock Secret Service.")));
            }
        }
        Store::Plaintext => return plaintext_write(value).map(|()| Some(PLAINTEXT_WARNING)).map_err(WriteFailure::Failed),
    }
    Ok(None)
}

pub(crate) fn delete() -> bool {
    match store() {
        Store::Keychain => primary_delete(),
        Store::CredMan => credman::delete(),
        Store::SecretService => {
            let run = secret_tool("clear", None);
            drop_cache();
            // A missing record is already logged out. Confirm absence on
            // an ambiguous exit rather than treating a locked store as empty.
            run.exit == Some(0) || (run.exit == Some(1)
                && matches!(secret_service_record(secret_tool("lookup", None)), StrictRead::Absent))
        }
        Store::Plaintext => plaintext_remove(),
    }
}

#[derive(Clone)]
pub(crate) struct Proof {
    pub(crate) success: bool,
    pub(crate) transient: bool,
    pub(crate) exit: Option<i32>,
    too_long: bool,
}

impl Proof {
    pub(crate) fn transient() -> Proof {
        Proof { success: false, transient: true, exit: None, too_long: false }
    }

    pub(crate) fn pass() -> Proof {
        Proof { success: true, transient: false, exit: None, too_long: false }
    }

    fn settled(self) -> Option<Proof> {
        if self.success || self.transient {
            return Some(self);
        }
        (self.exit.is_none() && !self.too_long).then(|| Proof { transient: true, ..self })
    }
}

pub(crate) fn prove_writes() -> Proof {
    if store() != Store::Keychain {
        return Proof::pass();
    }
    let started = now_ms();
    let slow = |at: i64| now_ms() - at > PROOF_LIMIT_MS;
    let strict = || primary_read_strict(Inaccessible::Failure, true);
    match strict() {
        StrictRead::Failed => return Proof::transient(),
        StrictRead::Absent => return Proof::pass(),
        StrictRead::Present(_) => {}
    }
    if let Some(settled) = primary_probe_write().settled() {
        return settled;
    }
    let held = match strict() {
        StrictRead::Present(held) if !slow(started) => held,
        StrictRead::Absent if !slow(started) => return Proof::pass(),
        _ => return Proof::transient(),
    };
    let write = primary_update(&held);
    if write.success {
        return Proof::pass();
    }
    Proof { success: false, transient: write.transient, exit: write.exit, too_long: write.too_long }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_payload_is_printable_ascii_hex() {
        let text = |value: Value| String::from_utf8(hex_payload(&value).as_bytes().chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()).unwrap();
        assert_eq!(text(json!({"name": "caf\u{e9}", "face": "\u{1f600}"})), r#"{"name":"caf\u00e9","face":"\ud83d\ude00"}"#);
    }

    #[test]
    fn the_modification_second_is_read_from_the_item_attributes() {
        let attributes = "keychain: \"/Users/a/Library/Keychains/login.keychain-db\"\nversion: 512\n    \"mdat\"<timedate>=0x3230 \"20261206153223Z\\000\"\n";
        let found = regex::Regex::new(r#"(?m)^ +"mdat"<timedate>=\S+ +"(\d{14})Z"#).unwrap().captures(attributes).map(|found| found[1].to_string());
        assert_eq!(found.as_deref(), Some("20261206153223"));
    }

    fn big_item() -> Map<String, Value> {
        let grant = |size: usize| json!({"accessToken": "t".repeat(size), "serverName": "s"});
        let mut item = Map::new();
        item.insert("claudeAiOauth".into(), json!({"accessToken": "a", "refreshToken": "r"}));
        item.insert("mcpOAuth".into(), json!({"one": grant(3000), "two": grant(2500), "three": grant(40)}));
        item.insert("organizationUuid".into(), json!("org"));
        item
    }

    #[test]
    fn sealed_overflow_round_trips_what_it_moved() {
        let item = big_item();
        let fits = |candidate: &Value| add_script("u", "s", candidate).len() <= STDIN_LIMIT;
        let sealed = seal(&item, "a", fits, &[]).expect("seals");
        assert!(fits(&sealed.item));
        let pointer = pointer_of(&sealed.item).expect("pointer");
        let sections = open_sections(&pointer, &sealed.sealed).expect("opens");
        assert_eq!(sections, sealed.sections);
        let merged = merge_sections(&sealed.item, &sections);
        assert_eq!(merged["mcpOAuth"], Value::Object(item["mcpOAuth"].as_object().unwrap().clone()));
        assert_eq!(merged["claudeAiOauth"], item["claudeAiOauth"]);
    }

    #[test]
    fn a_tampered_overflow_does_not_open() {
        let item = big_item();
        let sealed = seal(&item, "b", |candidate| add_script("u", "s", candidate).len() <= STDIN_LIMIT, &[]).unwrap();
        let mut bytes = base64::engine::general_purpose::STANDARD.decode(&sealed.sealed).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(open_sections(&sealed.pointer, &base64::engine::general_purpose::STANDARD.encode(bytes)).is_none());
    }

    #[test]
    fn a_stale_answer_is_served_while_the_keychain_is_asked_again() {
        let answer = std::rc::Rc::new(std::cell::RefCell::new(String::from(r#"{"claudeAiOauth":{"accessToken":"old"}}"#)));
        let asked = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let (said, count) = (answer.clone(), asked.clone());
        let _stub = stub_security(move |args, _| match args {
            ["find-generic-password", .., "-w", "-s", _] => {
                count.set(count.get() + 1);
                Run { exit: Some(0), stdout: said.borrow().clone(), ..Run::unrun() }
            }
            _ => Run { exit: Some(ITEM_NOT_FOUND), ..Run::unrun() },
        });
        let token = |value: Option<Value>| value.and_then(|value| value.pointer("/claudeAiOauth/accessToken").and_then(Value::as_str).map(str::to_string));
        assert_eq!(token(primary_read()).as_deref(), Some("old"));
        assert_eq!(asked.get(), 1);
        assert_eq!(token(primary_read()).as_deref(), Some("old"));
        assert_eq!(asked.get(), 1);
        *answer.borrow_mut() = r#"{"claudeAiOauth":{"accessToken":"new"}}"#.into();
        STATE.lock().cache.cached_at = now_ms() - CACHE_TTL_MS - 1;
        assert_eq!(token(primary_read()).as_deref(), Some("old"));
        assert_eq!(asked.get(), 2);
        assert_eq!(token(primary_read()).as_deref(), Some("new"));
        assert_eq!(asked.get(), 2);
        *answer.borrow_mut() = r#"{"claudeAiOauth":{"accessToken":"newer"}}"#.into();
        expire_cache();
        assert_eq!(token(primary_read()).as_deref(), Some("newer"));
        assert_eq!(asked.get(), 3);
        let generation = STATE.lock().generation;
        drop_cache();
        assert_eq!(read_keychain(Some(generation)), None);
        assert!(STATE.lock().cache.data.is_none());
        assert_eq!(asked.get(), 4);
    }

    #[test]
    fn a_slow_keychain_is_waited_for_when_no_earlier_answer_can_be_served() {
        // The keychain answers only a caller that waits five seconds.
        let _stub = stub_security(|args, _| match args {
            ["find-generic-password", .., "-w", "-s", _] if stub_limit() >= 5000 => Run { exit: Some(0), stdout: r#"{"claudeAiOauth":{"accessToken":"slow"}}"#.into(), ..Run::unrun() },
            ["find-generic-password", .., "-w", "-s", _] => Run { timed_out: true, ..Run::unrun() },
            _ => Run { exit: Some(ITEM_NOT_FOUND), ..Run::unrun() },
        });
        let token = |value: Option<Value>| value.and_then(|value| value.pointer("/claudeAiOauth/accessToken").and_then(Value::as_str).map(str::to_string));
        assert_eq!(token(primary_read()).as_deref(), Some("slow"), "a first read at startup must not come back signed out");
        // A strict read that runs out of time is a failed read, never an absent login.
        assert!(matches!(primary_read_strict(Inaccessible::Absent, false), StrictRead::Failed));
        // With an answer to serve, a timed-out read keeps it.
        STATE.lock().cache.expired = true;
        assert_eq!(token(read_keychain(None)).as_deref(), Some("slow"));
        assert_eq!(stub_limit(), TIMEOUT_MS);
    }

    #[test]
    fn a_slow_first_read_and_a_timed_out_refresh_keep_the_mcp_grant() {
        let _stub = stub_security(|args, _| {
            assert!(matches!(args, ["find-generic-password", ..]));
            if stub_limit() >= 5000 {
                Run { exit: Some(0), stdout: r#"{"mcpOAuth":{"docs":{"accessToken":"saved"}}}"#.into(), ..Run::unrun() }
            } else {
                Run { timed_out: true, ..Run::unrun() }
            }
        });
        assert_eq!(read()["mcpOAuth"]["docs"]["accessToken"], "saved");
        expire_cache();
        assert_eq!(read()["mcpOAuth"]["docs"]["accessToken"], "saved");
        assert!(!read_unavailable());
    }

    #[test]
    fn a_slow_console_key_read_is_not_a_reason_to_switch_credentials() {
        let _stub = stub_security(|_, _| {
            if stub_limit() >= 5000 {
                Run { exit: Some(0), stdout: "console-key".into(), ..Run::unrun() }
            } else {
                Run { timed_out: true, ..Run::unrun() }
            }
        });
        assert_eq!(read_console_key().stdout, "console-key");
    }

    #[test]
    fn a_console_timeout_does_not_hide_an_answer_for_other_services() {
        let _stub = stub_security(|args, _| {
            if args.last() == Some(&service_for("").as_str()) {
                Run { timed_out: true, ..Run::unrun() }
            } else {
                Run { exit: Some(0), stdout: r#"{"mcpOAuth":{"server":{"accessToken":"saved"}}}"#.into(), ..Run::unrun() }
            }
        });
        assert_eq!(primary_read().unwrap()["mcpOAuth"]["server"]["accessToken"], "saved");
        assert!(read_console_key().timed_out);
        assert!(login_read_unavailable());
        assert!(!read_unavailable());
    }

    #[test]
    fn secret_service_distinguishes_absence_from_failure() {
        let reply = |exit, out: &str, err: &str| secret_service_record(Run {
            exit: Some(exit), stdout: out.into(), stderr: err.into(), ..Run::unrun()
        });
        assert!(matches!(reply(1, "", ""), StrictRead::Absent));
        assert!(matches!(reply(1, "", "locked"), StrictRead::Failed));
        assert!(matches!(reply(0, "invalid", ""), StrictRead::Failed));
        assert!(matches!(reply(0, "{}", ""), StrictRead::Present(_)));
        assert!(matches!(secret_service_record(Run::unrun()), StrictRead::Failed));
    }

    #[test]
    fn an_oversize_unsealable_login_never_uses_argv() {
        let _stub = stub_security(|_, _| panic!("Oversize credential reached the security program"));
        let record = json!({"claudeAiOauth": {"accessToken": "x".repeat(STDIN_LIMIT)}});
        assert!(primary_update(&record).too_long);
    }

    #[test]
    fn failed_keychain_operations_never_use_the_plaintext_file() {
        const CHILD: &str = "CLAUDE_TEST_KEYCHAIN_PLAINTEXT_FALLBACK";
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("keychain-fallback-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "keychain::tests::failed_keychain_operations_never_use_the_plaintext_file"])
                .env_clear().current_dir(&dir).env("HOME", &dir).env("USERPROFILE", &dir)
                .env("CLAUDE_CONFIG_DIR", &dir).env(CHILD, "1")
                .output().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let path = plaintext_path();
            plaintext_write(&json!({"token":"synthetic"})).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert!(matches!(plaintext_read_strict(), StrictRead::Present(_)));
            std::fs::rename(&path, "other").unwrap();
            symlink("other", &path).unwrap();
            assert!(matches!(plaintext_read_strict(), StrictRead::Failed));
            std::fs::remove_file(&path).unwrap();
        }
        let _stub = stub_security(|_, _| Run::unrun());
        assert_eq!(read(), json!({}));
        assert!(read_unavailable() && login_read_unavailable());
        std::fs::write(plaintext_path(), r#"{"claudeAiOauth":{"accessToken":"plain"},"slackTag":{"team":"t","lastBinding":"b"}}"#).unwrap();
        drop_cache();
        assert_eq!(read(), json!({}));
        assert!(read_unavailable());
        let before = std::fs::read(plaintext_path()).unwrap();
        assert!(update(&json!({"token":"synthetic"})).is_err());
        assert!(!delete_console_key());
        assert!(crate::oauth::clear().is_err(), "logout must report a refused deletion");
        assert_eq!(std::fs::read(plaintext_path()).unwrap(), before);
        assert!(service_for(CREDENTIALS_ITEM).starts_with("Dario Code"));
    }

    #[test]
    fn a_cold_timeout_is_distinct_from_a_missing_item() {
        let _stub = stub_security(|_, _| Run { timed_out: true, ..Run::unrun() });
        assert!(primary_read().is_none());
        assert!(read_unavailable());
        drop_cache();
        assert!(!read_unavailable());
    }

    #[test]
    fn the_status_probe_reads_the_unlock_bit() {
        let word = |status: u32| base64::engine::general_purpose::STANDARD.encode(status.to_ne_bytes());
        assert_eq!(locked_from_status(&format!("{}\n", word(7))), Some(false));
        assert_eq!(locked_from_status(&word(1)), Some(false));
        assert_eq!(locked_from_status(&word(6)), Some(true));
        assert_eq!(locked_from_status(&word(0)), Some(true));
        assert_eq!(locked_from_status(""), None);
        assert_eq!(locked_from_status("AAAA"), None, "three bytes are not a status word");
    }
}
