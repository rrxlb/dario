use std::collections::BTreeMap;
use std::io::Read;
use crate::platform::{MetadataExt, OpenOptionsExt, Stat};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use base64::Engine;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::updater;

const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAp28rSV5I8HmK8CK9GixB
UZR/gtJxeOCsRXO4EJiej40jzBmQA3cWXGosVO82ZfFsRKVTtMC5iB/HH9sxjncr
mYNWGroJNbx29m/FgYQBgkCXT4AfFl6rnnXqRGLZOerj/4AqE4yQ1GZbhBgR55Z7
ro0ieKK8RHYUspBKAFHyWRhCCz6THW6YRbf0p/hG/08TOY6Sj3cJ7/AEoTRf9ZmV
NX1k0KvbUSiVGpGY9OIHWgxRJUF2pArU4o/hk+sqGAgEUh8Bjvjwvz6+quLXPg+y
0Y8Ugb1Fg6BUppam/zydYY/Q/+yNjnuF154gD1jEeeir8R5czs6zUHSbo2yXUpAs
IdWYo5End8vGsluVmFExnUWm/fTVMGoM5Wm3v1VRepMydEnJ+atz4oQdmPQcKNAi
p5GJO2uyk++xFr9CpKvlR5jral92toYV/m+mur3va8ydamWBo/qG7/wt0sdS81Iw
H6lcu0SQ39rgKD+bdoPLv05EqVMYTFRI2QZEsWGYTMs0DOrfCIJFH50qyD0x4sWw
1gEWeG3jDgY8cj2StZz+zjqzUd05CibcCzEAGm1EQg5y9D40tIsAU1OI7bpgQ9V0
lC8lrqE7zJY66UK9Z1daA8jrdDi6migNjHFrXfT3V4QvMthCIO05q05SS3x2G3Zp
IgmI+CePUPB1pDf+lhPkU1MCAwEAAQ==
-----END PUBLIC KEY-----
";

const SIGNED_PREFIX: &[u8] = b"claude-code-manifest-v1\0";
const FIRST_SIGNED: &str = "2.1.207";
const FIRST_ENFORCING: &str = "2.1.269";
const SIDECAR_ALGORITHM: &str = "RSASSA-PKCS1-v1_5-SHA512";

const FEDSTART_MIRROR: &str = "https://claude.fedstart.com/claude-downloads";
const MIRROR_REFUSAL: &str =
    "Your organization's downloadsMirrorUrl setting must be https://claude.fedstart.com/claude-downloads. Ask your admin to correct it.";
const NO_RELEASES_CONFIGURED: &str =
    "Self-updates are disabled in this build. Rebuild from https://github.com/rrxlb/dario.";

pub(crate) fn releases_base() -> Result<String, String> {
    releases_base_for(mirror_setting().as_deref())
}

fn releases_base_for(mirror: Option<&str>) -> Result<String, String> {
    releases_base_for_with(mirror, updater::configured_releases_base())
}

fn releases_base_for_with(mirror: Option<&str>, configured: Option<String>) -> Result<String, String> {
    match mirror {
        None => configured.ok_or_else(|| NO_RELEASES_CONFIGURED.to_string()),
        Some(url) if url == FEDSTART_MIRROR => Ok(format!("{url}/claude-code-releases")),
        Some(_) => Err(MIRROR_REFUSAL.to_string()),
    }
}

fn mirror_setting() -> Option<String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let loaded = crate::config::load_settings(&cwd, None, None, false);
    let text = |value: &Value| value.get("downloadsMirrorUrl").and_then(Value::as_str).map(str::to_string);
    loaded
        .per_source
        .iter()
        .find(|(name, _)| name == "policySettings")
        .and_then(|(_, value)| text(value))
        .or_else(|| loaded.per_source.iter().find(|(name, _)| name == "userSettings").and_then(|(_, value)| text(value)))
}

pub(crate) fn government_mirror() -> bool {
    mirror_setting().as_deref() == Some(FEDSTART_MIRROR)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManifestSignatureError {
    pub(crate) version: String,
    pub(crate) reason: &'static str,
    pub(crate) app_bundle: bool,
    pub(crate) verify_threw: bool,
}

impl ManifestSignatureError {
    fn update(version: &str, reason: &'static str) -> Self {
        Self { version: version.to_string(), reason, app_bundle: false, verify_threw: false }
    }

    fn for_app_bundle(self) -> Self {
        Self { app_bundle: true, ..self }
    }
}

impl std::fmt::Display for ManifestSignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.app_bundle {
            write!(f, "Release verification failed for the macOS app bundle of Claude Code {} ({}).", self.version, self.reason)
        } else {
            write!(f, "Release verification failed for Claude Code {} ({}). The update was not installed.", self.version, self.reason)
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PlatformEntry {
    pub(crate) checksum: String,
    pub(crate) size: Option<f64>,
    pub(crate) binary: Option<String>,
    pub(crate) bundle: Option<Value>,
}

#[derive(Debug, Clone)]
pub(crate) struct Manifest {
    pub(crate) version: String,
    pub(crate) enforcement: Option<String>,
    pub(crate) platforms: BTreeMap<String, PlatformEntry>,
}

pub(crate) fn channel_release_too_old(version: &str) -> bool {
    !older(crate::config::VERSION, FIRST_ENFORCING) && older(version, FIRST_ENFORCING)
}

pub(crate) fn skipped_message(target: &str, latest: &str, saved: bool) -> String {
    let current = crate::config::VERSION;
    let other = if older(latest, FIRST_ENFORCING) { String::new() } else { format!(", or `claude install {latest}` to install that one") };
    let saved = if saved { " Channel preference saved." } else { "" };
    format!(
        "Skipped: the update target for @{target} resolved to {latest}, which may check updates less strictly than this client ({current}), so nothing was installed.{saved} Run `claude install {current} --force` to install or repair this version{other}."
    )
}

pub(crate) fn parse_manifest(bytes: &[u8]) -> Option<Manifest> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let object = value.as_object()?;
    let version = object.get("version")?.as_str()?.to_string();
    let enforcement = match object.get("manifestSignatureEnforcement") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => return None,
    };
    let mut platforms = BTreeMap::new();
    for (name, entry) in object.get("platforms")?.as_object()? {
        let entry = entry.as_object()?;
        platforms.insert(
            name.clone(),
            PlatformEntry {
                checksum: entry.get("checksum")?.as_str()?.to_string(),
                size: match entry.get("size") {
                    None => None,
                    Some(Value::Number(number)) => Some(number.as_f64()?),
                    Some(_) => return None,
                },
                binary: match entry.get("binary") {
                    None => None,
                    Some(Value::String(text)) => Some(text.clone()),
                    Some(_) => return None,
                },
                bundle: entry.get("bundle").cloned(),
            },
        );
    }
    Some(Manifest { version, enforcement, platforms })
}

fn sidecar_fields(sidecar: &Value) -> Option<(&str, &str)> {
    static HEX64: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("valid regex"));
    let object = sidecar.as_object()?;
    if object.get("schema")?.as_f64()? != 1.0 || object.get("algorithm")?.as_str()? != SIDECAR_ALGORITHM {
        return None;
    }
    let signature = object.get("signature")?.as_str().filter(|text| !text.is_empty())?;
    let key_hash = object.get("publicKeySha256")?.as_str().filter(|text| HEX64.is_match(text))?;
    Some((signature, key_hash))
}

fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect::<Vec<_>>().concat();
    base64::engine::general_purpose::STANDARD.decode(body.trim()).ok()
}

fn der_element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        (rest[..count].iter().fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte)), &rest[count..])
    };
    if rest.len() < length {
        return None;
    }
    Some((tag, &rest[..length], &rest[length..]))
}

fn spki_rsa_key(spki: &[u8]) -> Option<&[u8]> {
    let (tag, body, _) = der_element(spki)?;
    if tag != 0x30 {
        return None;
    }
    let (algorithm_tag, _, rest) = der_element(body)?;
    let (bits_tag, bits, _) = der_element(rest)?;
    if algorithm_tag != 0x30 || bits_tag != 0x03 || bits.first() != Some(&0) {
        return None;
    }
    Some(&bits[1..])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn verify_manifest(
    manifest_bytes: &[u8],
    sidecar: &Value,
    expected_version: &str,
    public_key_pem: &str,
) -> Result<Manifest, ManifestSignatureError> {
    let fail = |reason| ManifestSignatureError::update(expected_version, reason);
    let (signature, key_hash) = sidecar_fields(sidecar).ok_or_else(|| fail("sidecar_malformed"))?;
    let engine = base64::engine::general_purpose::STANDARD;
    let signature_bytes = engine.decode(signature).map_err(|_| fail("sidecar_malformed"))?;
    if engine.encode(&signature_bytes) != signature {
        return Err(fail("sidecar_malformed"));
    }
    let spki = pem_der(public_key_pem).ok_or_else(|| fail("key_mismatch"))?;
    let rsa_key = spki_rsa_key(&spki).ok_or_else(|| fail("key_mismatch"))?;
    if hex(&Sha256::digest(&spki)) != key_hash {
        return Err(fail("key_mismatch"));
    }
    let mut signed = SIGNED_PREFIX.to_vec();
    signed.extend_from_slice(manifest_bytes);
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PKCS1_2048_8192_SHA512, rsa_key);
    if key.verify(&signed, &signature_bytes).is_err() {
        return Err(fail("signature_invalid"));
    }
    match parse_manifest(manifest_bytes) {
        Some(manifest) if manifest.version == expected_version => Ok(manifest),
        _ => Err(fail("version_mismatch")),
    }
}

pub(crate) fn app_bundle_entry(
    manifest_bytes: &[u8],
    sidecar: &Value,
    expected_version: &str,
    public_key_pem: &str,
    platform: &str,
    expected_binary_name: &str,
) -> Result<Option<(String, u64)>, ManifestSignatureError> {
    let manifest = verify_manifest(manifest_bytes, sidecar, expected_version, public_key_pem).map_err(ManifestSignatureError::for_app_bundle)?;
    let fail = |reason| ManifestSignatureError::update(expected_version, reason).for_app_bundle();
    let Some(entry) = manifest.platforms.get(platform) else {
        return Ok(None);
    };
    if entry.binary.as_deref() != Some(expected_binary_name) {
        return Err(fail("binary_name_mismatch"));
    }
    let Some(bundle) = &entry.bundle else {
        return Ok(None);
    };
    static CHECKSUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{64}$").expect("valid regex"));
    let parsed = bundle.as_object().and_then(|object| {
        let checksum = object.get("checksum")?.as_str().filter(|text| CHECKSUM.is_match(text))?;
        let size = object.get("size")?.as_f64().filter(|size| size.fract() == 0.0 && *size > 0.0)?;
        Some((checksum.to_string(), size as u64))
    });
    parsed.map(Some).ok_or_else(|| fail("app_bundle_entry_malformed"))
}

pub(crate) fn binary_name(platform: &str) -> &'static str {
    if platform.starts_with("win32") {
        "claude.exe"
    } else {
        "claude"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignaturePolicy {
    Skip,
    AllowUnsignedLegacy,
    Require,
    RequireEnforcingRelease,
    RequireAlwaysEnforcingRelease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnforcingRelease {
    Not,
    Flag,
    Always,
}

fn older(a: &str, b: &str) -> bool {
    updater::order(a, b) == std::cmp::Ordering::Less
}

pub(crate) fn signature_policy(version: &str, explicit_version: bool, require: EnforcingRelease) -> SignaturePolicy {
    match require {
        EnforcingRelease::Always => SignaturePolicy::RequireAlwaysEnforcingRelease,
        EnforcingRelease::Flag => SignaturePolicy::RequireEnforcingRelease,
        EnforcingRelease::Not if explicit_version && older(version, FIRST_SIGNED) => SignaturePolicy::AllowUnsignedLegacy,
        EnforcingRelease::Not => SignaturePolicy::Require,
    }
}

fn enforcement_check(policy: SignaturePolicy, enforcement: Option<&str>, version: &str) -> Result<(), ManifestSignatureError> {
    let enforcing = enforcement == Some("always");
    let wanted = match policy {
        SignaturePolicy::RequireAlwaysEnforcingRelease => true,
        SignaturePolicy::RequireEnforcingRelease => enforcement != Some("flag") || older(version, FIRST_ENFORCING),
        _ => false,
    };
    if !enforcing && wanted {
        return Err(ManifestSignatureError::update(version, "release_predates_enforcement"));
    }
    Ok(())
}

fn signatures_enforced() -> bool {
    government_mirror() || crate::config::growthbook_gate("tengu_elegant_pancake")
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedRelease {
    pub(crate) manifest: Manifest,
    pub(crate) signature_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) message: String,
    pub(crate) force_may_help: bool,
    pub(crate) skipped_unverified: bool,
}

impl Refusal {
    fn error(message: impl Into<String>) -> Self {
        Self { message: message.into(), force_may_help: true, skipped_unverified: false }
    }
}

fn judge_release(
    manifest_bytes: &[u8],
    manifest: Manifest,
    sidecar: Result<Value, SidecarFailure>,
    version: &str,
    policy: SignaturePolicy,
    enforced: bool,
) -> Result<VerifiedRelease, ManifestSignatureError> {
    if policy == SignaturePolicy::Skip {
        return Ok(VerifiedRelease { manifest, signature_verified: false });
    }
    let outcome = (|| {
        let sidecar = match sidecar {
            Ok(sidecar) => sidecar,
            Err(SidecarFailure::Missing) if policy == SignaturePolicy::AllowUnsignedLegacy => {
                crate::skills::debug_log_line(&format!(
                    "No manifest signature published for {version} (predates {FIRST_SIGNED}); continuing with checksum-only verification"
                ));
                return Ok(VerifiedRelease { manifest: manifest.clone(), signature_verified: false });
            }
            Err(failure) => return Err(ManifestSignatureError::update(version, failure.reason())),
        };
        let verified = verify_manifest(manifest_bytes, &sidecar, version, PUBLIC_KEY_PEM)?;
        crate::skills::debug_log_line(&format!("Verified manifest signature for {version}"));
        let platform = platform_key();
        if let Some(entry) = verified.platforms.get(&platform) {
            if entry.binary.as_deref() != Some(binary_name(&platform)) {
                return Err(ManifestSignatureError::update(version, "binary_name_mismatch"));
            }
        }
        enforcement_check(policy, verified.enforcement.as_deref(), version)?;
        Ok(VerifiedRelease { manifest: verified, signature_verified: true })
    })();
    match outcome {
        Err(error) if !enforced => {
            crate::skills::debug_log_line(&format!(
                "Manifest signature check failed for {version}: {} (enforcement disabled; continuing)",
                error.reason
            ));
            Ok(VerifiedRelease { manifest, signature_verified: false })
        }
        other => other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidecarFailure {
    Missing,
    HttpError,
    Interrupted,
    Timeout,
    Connection,
}

impl SidecarFailure {
    fn reason(self) -> &'static str {
        match self {
            SidecarFailure::Missing => "sidecar_missing",
            SidecarFailure::HttpError => "sidecar_fetch_http_error",
            SidecarFailure::Interrupted => "sidecar_fetch_interrupted",
            SidecarFailure::Timeout => "sidecar_fetch_timeout",
            SidecarFailure::Connection => "sidecar_fetch_connection_error",
        }
    }
}

pub(crate) fn platform_key() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    };
    if os == "linux" && cfg!(target_env = "musl") {
        return format!("linux-{arch}-musl");
    }
    format!("{os}-{arch}")
}

const MANIFEST_TIMEOUT: Duration = Duration::from_secs(10);
const SIDECAR_ATTEMPTS: u32 = 5;
const SIDECAR_DEADLINE: Duration = Duration::from_secs(33);

async fn fetch_sidecar(client: &reqwest::Client, url: &str) -> Result<Value, SidecarFailure> {
    let started = Instant::now();
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let (failure, retry) = match updater::get(client, url).send().await {
            Ok(response) if response.status().is_success() => match response.bytes().await {
                Ok(body) if body.len() <= 65_536 => match serde_json::from_slice(&body) {
                    Ok(value) => return Ok(value),
                    Err(_) => (SidecarFailure::HttpError, false),
                },
                Ok(_) => (SidecarFailure::HttpError, false),
                Err(error) => (if error.is_timeout() { SidecarFailure::Timeout } else { SidecarFailure::Connection }, true),
            },
            Ok(response) => {
                let status = response.status().as_u16();
                if status == 404 {
                    return Err(SidecarFailure::Missing);
                }
                (SidecarFailure::HttpError, status == 429 || status >= 500)
            }
            Err(error) => (if error.is_timeout() { SidecarFailure::Timeout } else { SidecarFailure::Connection }, true),
        };
        if !retry || attempt >= SIDECAR_ATTEMPTS || started.elapsed() >= SIDECAR_DEADLINE {
            return Err(if started.elapsed() > SIDECAR_DEADLINE + Duration::from_secs(33) && failure != SidecarFailure::HttpError {
                SidecarFailure::Interrupted
            } else {
                failure
            });
        }
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let jitter = 0.75 + f64::from(nanos % 1000) / 2000.0;
        tokio::time::sleep(Duration::from_millis((1000.0 * f64::from(1u32 << (attempt - 1)) * jitter) as u64)).await;
    }
}

pub(crate) async fn verify_release(version: &str, policy: SignaturePolicy) -> Result<VerifiedRelease, Refusal> {
    let base = releases_base().map_err(Refusal::error)?;
    let Some(client) = updater::client(MANIFEST_TIMEOUT) else {
        return Err(Refusal::error("client unavailable"));
    };
    let is_github = updater::github_repo_from_releases_base(&base).is_some();
    let url = if is_github {
        format!("{base}/download/v{version}/manifest.json")
    } else {
        format!("{base}/{version}/manifest.json")
    };
    let bytes = match updater::get(&client, &url).send().await {
        Ok(response) if response.status().is_success() => match response.bytes().await {
            Ok(body) if body.len() <= 1_048_576 => body,
            Ok(_) => return Err(Refusal::error("maxContentLength size of 1048576 exceeded")),
            Err(error) => return Err(Refusal::error(error.to_string())),
        },
        Ok(response) => return Err(Refusal::error(format!("Request failed with status code {}", response.status().as_u16()))),
        Err(error) => return Err(Refusal::error(updater::request_message(&error, &url))),
    };
    let Some(manifest) = parse_manifest(&bytes) else {
        return Err(Refusal::error(format!("Manifest for {version} is not a valid release manifest")));
    };
    let sidecar = if policy == SignaturePolicy::Skip {
        Err(SidecarFailure::Missing)
    } else {
        let sidecar_url = if is_github {
            format!("{base}/download/v{version}/manifest.json.raw-sig.json")
        } else {
            format!("{base}/{version}/manifest.json.raw-sig.json")
        };
        fetch_sidecar(&client, &sidecar_url).await
    };
    judge_release(&bytes, manifest, sidecar, version, policy, signatures_enforced()).map_err(|error| Refusal {
        skipped_unverified: error.reason == "release_predates_enforcement"
            && matches!(policy, SignaturePolicy::RequireEnforcingRelease | SignaturePolicy::RequireAlwaysEnforcingRelease),
        force_may_help: false,
        message: error.to_string(),
    })
}

pub(crate) fn github_asset_url(base: &str, version: &str, platform: &str) -> String {
    let suffix = if platform.starts_with("win32") { ".exe" } else { "" };
    format!("{}/download/v{version}/claude-{platform}{suffix}", base.trim_end_matches('/'))
}

pub(crate) fn github_manifest_url(base: &str, version: &str) -> String {
    format!("{}/download/v{version}/manifest.json", base.trim_end_matches('/'))
}

pub(crate) fn manifest_platform_checksum(manifest: &Value, platform: &str) -> Option<String> {
    let checksum = manifest
        .get("platforms")?
        .get(platform)?
        .get("checksum")?
        .as_str()?
        .trim()
        .to_ascii_lowercase();
    (checksum.len() == 64 && checksum.bytes().all(|b| b.is_ascii_hexdigit())).then_some(checksum)
}

pub(crate) fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            return Ok(hex(&hasher.finalize()));
        }
        hasher.update(&chunk[..read]);
    }
}

pub(crate) fn retained_binary_matches(manifest_authenticated: bool, signed_checksum: Option<&str>, binary: &Path) -> bool {
    if !manifest_authenticated {
        return true;
    }
    match (signed_checksum, file_sha256(binary)) {
        (Some(expected), Ok(actual)) => actual == expected,
        _ => false,
    }
}

const APP_NAME: &str = "claude.app";
const BUNDLES_FOLDER: &str = "bundles";
const MAX_BUNDLE_ENTRIES: usize = 64;
const MAX_INFO_PLIST: usize = 65_536;
pub(crate) const CODESIGN_REQUIREMENT: &str = "=anchor apple generic and identifier \"com.anthropic.claude-code\" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"Q6L2SF6YDW\"";
const CODESIGN_TIMEOUT: Duration = Duration::from_secs(60);

static BUNDLE_FOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d[A-Za-z0-9._+-]*)@[0-9a-f]{12}\.[0-9a-f]{8}$").expect("valid regex"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BundleError {
    pub(crate) reason: &'static str,
    pub(crate) error_code: Option<String>,
}

impl BundleError {
    fn new(reason: &'static str) -> Self {
        Self { reason, error_code: None }
    }
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Could not install or verify the macOS app bundle ({})", self.reason)
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CodesignRun {
    pub(crate) exit_code: Option<i32>,
    pub(crate) stderr: String,
    pub(crate) error: Option<String>,
}

const CODESIGN_STDERR: &[(&str, &str)] = &[
    ("invalid Info.plist", "invalid_info_plist"),
    ("a sealed resource is missing or invalid", "sealed_resource"),
    ("invalid signature", "invalid_signature"),
    ("not signed at all", "not_signed"),
    ("unsealed contents", "unsealed_contents"),
    ("detritus not allowed", "disallowed_xattr"),
    ("bundle format", "bundle_format"),
    ("CSSMERR_TP", "not_trusted"),
    (" satisfy ", "requirement_failed"),
    ("internal error in Code Signing", "internal_error"),
    ("errSecInternalComponent", "internal_error"),
    ("No space left on device", "ENOSPC"),
    ("Operation not permitted", "EPERM"),
    ("Permission denied", "EACCES"),
    ("No such file or directory", "ENOENT"),
];

pub(crate) fn codesign_error_code(run: &CodesignRun) -> String {
    static KILLED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^Command (?:was killed|failed) with (SIG(?:KILL|TERM|ABRT|SEGV|BUS|ILL|TRAP)|E(?:PERM|ACCES|NOENT|AGAIN|MFILE|NOMEM))\b")
            .expect("valid regex")
    });
    if let Some((_, code)) = CODESIGN_STDERR.iter().find(|(words, _)| run.stderr.contains(words)) {
        return (*code).to_string();
    }
    run.error
        .as_deref()
        .and_then(|error| KILLED.captures(error))
        .map(|captures| captures[1].to_string())
        .unwrap_or_else(|| "other".to_string())
}

fn safe_owner(meta: &Stat) -> bool {
    Some(meta.uid()) == crate::platform::getuid() && meta.mode() & 0o022 == 0
}

fn info_plist_matches(plist: &str, version: &str) -> bool {
    let squeezed: String = plist.split_whitespace().collect();
    [
        ("CFBundleIdentifier", "com.anthropic.claude-code"),
        ("CFBundleExecutable", "claude"),
        ("CFBundleShortVersionString", version),
    ]
    .iter()
    .all(|(key, value)| squeezed.contains(&format!("<key>{key}</key><string>{value}</string>")))
}

pub(crate) fn verify_app_bundle(
    versions_dir: &Path,
    name: &str,
    version: &str,
    codesign: &dyn Fn(&Path, &Path) -> CodesignRun,
) -> Result<(), BundleError> {
    if BUNDLE_FOLDER.captures(name).is_none_or(|captures| &captures[1] != version) {
        return Err(BundleError::new("folder_name"));
    }
    let bundles = versions_dir.join(BUNDLES_FOLDER);
    let folder = bundles.join(name);
    for (path, reason) in [(&bundles, "bundles_folder_unsafe"), (&folder, "file_unsafe")] {
        let meta = crate::platform::lstat(path).map_err(|_| BundleError::new("other"))?;
        if !meta.is_dir() || !safe_owner(&meta) {
            return Err(BundleError::new(reason));
        }
    }
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&folder).map_err(|_| BundleError::new("other"))? {
        names.push(entry.map_err(|_| BundleError::new("other"))?.file_name().to_string_lossy().into_owned());
    }
    if names.join(",") != APP_NAME {
        return Err(BundleError::new("file_unexpected"));
    }
    let app = folder.join(APP_NAME);
    let mut pending = vec![app.clone()];
    let mut seen = 0usize;
    while let Some(path) = pending.pop() {
        seen += 1;
        if seen + pending.len() > MAX_BUNDLE_ENTRIES {
            return Err(BundleError::new("file_unexpected"));
        }
        let meta = crate::platform::lstat(&path).map_err(|_| BundleError::new("other"))?;
        if !(meta.is_dir() || meta.is_file() && meta.nlink() == 1) || !safe_owner(&meta) || meta.mode() & 0o7000 != 0 {
            return Err(BundleError::new("file_unsafe"));
        }
        if meta.is_dir() {
            for entry in std::fs::read_dir(&path).map_err(|_| BundleError::new("other"))? {
                pending.push(entry.map_err(|_| BundleError::new("other"))?.path());
            }
        }
    }
    let mut plist = Vec::new();
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK)
        .open(app.join("Contents").join("Info.plist"))
        .and_then(|file| file.take(MAX_INFO_PLIST as u64 + 1).read_to_end(&mut plist))
        .map_err(|_| BundleError::new("other"))?;
    if plist.len() > MAX_INFO_PLIST || !info_plist_matches(&String::from_utf8_lossy(&plist), version) {
        return Err(BundleError::new("info_plist"));
    }
    let run = codesign(&app, &folder);
    if run.exit_code != Some(0) {
        let reason = if run.exit_code.is_none() { "codesign_unavailable" } else { "codesign" };
        crate::skills::debug_log_line(&format!(
            "codesign {}: {}",
            match run.exit_code {
                None => "did not finish".to_string(),
                Some(code) => format!("refused the bundle (exit code {code})"),
            },
            if !run.stderr.is_empty() { run.stderr.clone() } else { run.error.clone().unwrap_or_else(|| "it did not start".to_string()) }
        ));
        return Err(BundleError { reason, error_code: Some(codesign_error_code(&run)) });
    }
    Ok(())
}

pub(crate) fn run_codesign(app: &Path, cwd: &Path) -> CodesignRun {
    let spawned = crate::platform::command("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "-R", CODESIGN_REQUIREMENT])
        .arg(app)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("USER_TYPE", "external")
        .env("NODE_ENV", "production")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => return CodesignRun { exit_code: None, stderr: String::new(), error: Some(error.to_string()) },
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let mut bytes = Vec::new();
                    let _ = pipe.by_ref().take(65_536).read_to_end(&mut bytes);
                    stderr = String::from_utf8_lossy(&bytes).into_owned();
                }
                return CodesignRun { exit_code: status.code(), stderr, error: None };
            }
            Ok(None) if started.elapsed() < CODESIGN_TIMEOUT => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return CodesignRun { exit_code: None, stderr: String::new(), error: Some("Command timed out".to_string()) };
            }
            Err(error) => return CodesignRun { exit_code: None, stderr: String::new(), error: Some(error.to_string()) },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA512};
    use crate::platform::symlink;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    const TEST_KEY_PKCS8: &str = "MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC32R61Kq4ZUGbh2e2cg8EIWau1V8RXQLCYa9B8mnnOYd5FqmzmbKEd7QO2YA0RaeNPc9pngVNmqDiC9eijmMvKU2WuruoxALsMSwJ18HcbHDmy7P5x8pObFhxHfFxHG6NVovaTB5pv9GHGUGe4IqA9N00r+p+QJLx/VINnY2lYsbcDSmAmwqh6CmqDtupoqO83tUOI+cPbLK6O2v94mdO6CCM4UMw6qo7XGsZ1RHOHoNVdTdm3ptkX+vn8qYmId2fs/+mYXCzJofxBtOzRd0d3hodwDp+ZBgKO3hJW3vYWT3WYUJmruydGrgPuMabrY05kYMH29gwYLFFor63pIpnrAgMBAAECggEAO0MwTFrZKwzJVTVADEtGPpBVMsv7XNrb8g4S8w+Cgx32HcPNfct3diOQJko4/CuDW/mu5d2Ayl8gdEqbdpzK2EngxZnZoPko0lIdlXHxmtoS2VPew1Fb9kp+zCZQwpUspe61h/iT9lGy8M+7V1ZGC+WXKT2NENRetLbD8uBPNYjqR7O3osXhxrS1xPPWOJ6q+BvTtqfVFM9rbNKa6dY9PGEUDNiZf/RY7eX7MANKaUhph0ZvD1k6gbAVK/WOKZ9VUES2Z3yIEQyA6OmVz9pu31jUdCvQk2DGUpSLxa0CnEN6ahujgjk44MAf/NooV7i8CdTndGdN9w4f5W7YlPkYbQKBgQD8i6VT8yHR8+k/AdMzqN5XBFa1gilvmQDYw7OyNCv1Nz8x1p4tiLq4wpyPXmDdc0A3WA6wsb+AQCfAOIZ+xTGg2iTn1Jel40OmBE8xFXRqSwkYuO49QaZ6HJrLqJ8AgZgRVDdnZCsaUWOvQDV8mODe7qGmCXoUeieNMTBox5jTzQKBgQC6XOmNkW8WMnwfUIyvmZ1jFXh0BwyuJHa75oDskmzZstXU0HFdtIzW1Z6cnVO1oMkQqT2nTta6mClsT2BssVTzQT47xwpTiVl1uTtcHh2yWF3zwmxfnMZsy3DwUAXAt/kIc9fJrA4Qp42QnzMA01LSBXelO8/txeXnAcySKWBclwKBgQDMQPGFVVZcJYbXQ9WaqZCyFjs+8DgtHzVVG+shTRrkaDt/RpKGR1iliBjxx6ZWVRlx6ZFwDULSKpE74Tu+GiUKcIR60DGapJWZF1EpZK3ULj38Nc3R02Ae0TXNU+LNmQLxuQhaYeSOk5cpLahUzpzJEX3B+VY4a5fDlS4PAKe1XQKBgQCPR3PAhbnUZQgMw08GiqH4Vb9/5ROYpywqFnO0bncFgHrp3T/rfS5y1VXWrxZ2o6EyEAv4n6JzXx0pynUl28imJNkF+Gc2BnkjC0BZ+EV4onvJNwc/Ezdy2Y6BE+T4X/k0yGt0/7TolQk/0UXTMqWQFuf/v1aDRg0VZ8qx7OHLDQKBgQD7ICR9kboBX9cDd7xdNSlPoB9EQdIpUJIpTwZhIEFf+rFwPMN0MzN3vH+s0GgevIsQT6sOs6bGdtKxFXw0b+3ihax7uy2n23iNPrQK+bcUJzACguvsdHU9DwA7hDshTSHrXci539c00FSczgbHTpEOaAICW4XTw8MVK0tAzZ47gw==";
    const TEST_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt9ketSquGVBm4dntnIPB
CFmrtVfEV0CwmGvQfJp5zmHeRaps5myhHe0DtmANEWnjT3PaZ4FTZqg4gvXoo5jL
ylNlrq7qMQC7DEsCdfB3Gxw5suz+cfKTmxYcR3xcRxujVaL2kweab/RhxlBnuCKg
PTdNK/qfkCS8f1SDZ2NpWLG3A0pgJsKoegpqg7bqaKjvN7VDiPnD2yyujtr/eJnT
uggjOFDMOqqO1xrGdURzh6DVXU3Zt6bZF/r5/KmJiHdn7P/pmFwsyaH8QbTs0XdH
d4aHcA6fmQYCjt4SVt72Fk91mFCZq7snRq4D7jGm62NOZGDB9vYMGCxRaK+t6SKZ
6wIDAQAB
-----END PUBLIC KEY-----
";
    const OTHER_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxG/+vQ/DksGcRoy89sPR
jRQKYlhUVH5RlIvApP/4VSZq1l6n2skY+qHnyrIOe8I0WS7gcWcUwQWyIa2LS9nT
yQWOmzbqDy7EdX7a31ARTngTZ8IZilPBCDw3AUQfe/aqDic/T6qlCJq3Msov03nP
29ha7LliL/juNrOVBx396yUOM9YkqyJUpV1+unfKVTy1wRURO4epwIR5pxQ4mM5w
3zRryhTpMpFa9t+wE89+AX14QuIcuPE/uYLVakhq5doqS7Wi2AiU00QHzsHLUuPh
wL3t7A+msoV6d/Za9Hj77BnKawRQN4dBYb/8FNZVmvkDDKC+0cztmXQewR7/GF60
1wIDAQAB
-----END PUBLIC KEY-----
";

    fn sign(manifest: &[u8]) -> Value {
        let der = base64::engine::general_purpose::STANDARD.decode(TEST_KEY_PKCS8).unwrap();
        let pair = RsaKeyPair::from_pkcs8(&der).unwrap();
        let mut signed = SIGNED_PREFIX.to_vec();
        signed.extend_from_slice(manifest);
        let mut signature = vec![0u8; pair.public().modulus_len()];
        pair.sign(&RSA_PKCS1_SHA512, &SystemRandom::new(), &signed, &mut signature).unwrap();
        let spki = pem_der(TEST_KEY_PEM).unwrap();
        serde_json::json!({
            "schema": 1,
            "algorithm": SIDECAR_ALGORITHM,
            "signature": base64::engine::general_purpose::STANDARD.encode(signature),
            "publicKeySha256": hex(&Sha256::digest(&spki)),
        })
    }

    fn manifest(version: &str) -> Vec<u8> {
        serde_json::json!({
            "version": version,
            "manifestSignatureEnforcement": "always",
            "platforms": {
                "darwin-arm64": {"checksum": "a".repeat(64), "size": 1234, "binary": "claude",
                    "bundle": {"checksum": "b".repeat(64), "size": 99}},
                "linux-x64": {"checksum": "c".repeat(64)},
            }
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_signed_manifest_of_the_right_version_verifies() {
        let bytes = manifest("2.1.400");
        let parsed = verify_manifest(&bytes, &sign(&bytes), "2.1.400", TEST_KEY_PEM).unwrap();
        assert_eq!(parsed.version, "2.1.400");
        assert_eq!(parsed.enforcement.as_deref(), Some("always"));
        assert_eq!(parsed.platforms["darwin-arm64"].size, Some(1234.0));
    }

    #[test]
    fn tampering_the_wrong_key_or_the_wrong_version_is_refused() {
        let bytes = manifest("2.1.400");
        let sidecar = sign(&bytes);
        let reason = |result: Result<Manifest, ManifestSignatureError>| result.unwrap_err().reason;
        let mut tampered = bytes.clone();
        tampered.push(b' ');
        assert_eq!(reason(verify_manifest(&tampered, &sidecar, "2.1.400", TEST_KEY_PEM)), "signature_invalid");
        assert_eq!(reason(verify_manifest(&bytes, &sidecar, "2.1.400", OTHER_KEY_PEM)), "key_mismatch");
        assert_eq!(reason(verify_manifest(&bytes, &sidecar, "2.1.401", TEST_KEY_PEM)), "version_mismatch");
        assert_eq!(reason(verify_manifest(&bytes, &sidecar, "2.1.400", "not a pem")), "key_mismatch");
    }

    #[test]
    fn a_malformed_sidecar_is_refused_before_any_key_work() {
        let bytes = manifest("2.1.400");
        let good = sign(&bytes);
        let reason = |sidecar: Value| verify_manifest(&bytes, &sidecar, "2.1.400", TEST_KEY_PEM).unwrap_err().reason;
        let mut wrong_schema = good.clone();
        wrong_schema["schema"] = serde_json::json!(2);
        assert_eq!(reason(wrong_schema), "sidecar_malformed");
        let mut wrong_algorithm = good.clone();
        wrong_algorithm["algorithm"] = serde_json::json!("RSASSA-PSS-SHA256");
        assert_eq!(reason(wrong_algorithm), "sidecar_malformed");
        let mut short_hash = good.clone();
        short_hash["publicKeySha256"] = serde_json::json!("ABC");
        assert_eq!(reason(short_hash), "sidecar_malformed");
        let mut unpadded = good.clone();
        let signature = unpadded["signature"].as_str().unwrap().trim_end_matches('=').to_string();
        unpadded["signature"] = serde_json::json!(format!("{signature}\n"));
        assert_eq!(reason(unpadded), "sidecar_malformed");
        assert_eq!(reason(serde_json::json!("nope")), "sidecar_malformed");
    }

    #[test]
    fn the_shipped_key_is_a_4096_bit_rsa_key_with_the_hash_the_sidecars_name() {
        let spki = pem_der(PUBLIC_KEY_PEM).unwrap();
        let rsa = spki_rsa_key(&spki).unwrap();
        assert_eq!(hex(&Sha256::digest(&spki)), "89a24e2e18d2f8fa4627a0a47cf76c3682aef237b60d2cd115d6f5202e2e9896");
        assert!(rsa.len() > 500, "{}", rsa.len());
    }

    #[test]
    fn error_messages_name_the_update_or_the_bundle() {
        let update = ManifestSignatureError::update("2.1.400", "signature_invalid");
        assert_eq!(update.to_string(), "Release verification failed for Claude Code 2.1.400 (signature_invalid). The update was not installed.");
        assert_eq!(
            update.for_app_bundle().to_string(),
            "Release verification failed for the macOS app bundle of Claude Code 2.1.400 (signature_invalid)."
        );
    }

    #[test]
    fn app_bundle_entry_needs_the_signed_binary_name_and_a_well_formed_bundle() {
        let bytes = manifest("2.1.400");
        let sidecar = sign(&bytes);
        let entry = app_bundle_entry(&bytes, &sidecar, "2.1.400", TEST_KEY_PEM, "darwin-arm64", "claude").unwrap();
        assert_eq!(entry, Some(("b".repeat(64), 99)));
        assert_eq!(app_bundle_entry(&bytes, &sidecar, "2.1.400", TEST_KEY_PEM, "freebsd-x64", "claude").unwrap(), None);
        assert_eq!(app_bundle_entry(&bytes, &sidecar, "2.1.400", TEST_KEY_PEM, "linux-x64", "claude").unwrap_err().reason, "binary_name_mismatch");
        assert_eq!(app_bundle_entry(&bytes, &sidecar, "2.1.400", TEST_KEY_PEM, "darwin-arm64", "claude.zst").unwrap_err().reason, "binary_name_mismatch");
        let broken = serde_json::json!({
            "version": "2.1.400",
            "platforms": {"darwin-arm64": {"checksum": "a".repeat(64), "binary": "claude", "bundle": {"checksum": "XYZ", "size": 5}}}
        })
        .to_string()
        .into_bytes();
        let error = app_bundle_entry(&broken, &sign(&broken), "2.1.400", TEST_KEY_PEM, "darwin-arm64", "claude").unwrap_err();
        assert_eq!((error.reason, error.app_bundle), ("app_bundle_entry_malformed", true));
        let mut forged = sidecar.clone();
        forged["signature"] = serde_json::json!(base64::engine::general_purpose::STANDARD.encode([7u8; 256]));
        assert_eq!(app_bundle_entry(&bytes, &forged, "2.1.400", TEST_KEY_PEM, "darwin-arm64", "claude").unwrap_err().reason, "signature_invalid");
    }

    #[test]
    fn the_policy_follows_the_release_age_and_the_channel() {
        use EnforcingRelease::*;
        assert_eq!(signature_policy("2.1.100", true, Not), SignaturePolicy::AllowUnsignedLegacy);
        assert_eq!(signature_policy("2.1.100", false, Not), SignaturePolicy::Require);
        assert_eq!(signature_policy("2.1.207", true, Not), SignaturePolicy::Require);
        assert_eq!(signature_policy("2.1.100", true, Flag), SignaturePolicy::RequireEnforcingRelease);
        assert_eq!(signature_policy("2.1.400", false, Always), SignaturePolicy::RequireAlwaysEnforcingRelease);
    }

    #[test]
    fn a_release_that_does_not_enforce_signatures_is_no_channel_target() {
        let check = |policy, enforcement: Option<&str>, version| enforcement_check(policy, enforcement, version).map_err(|error| error.reason);
        assert_eq!(check(SignaturePolicy::Require, None, "2.1.400"), Ok(()));
        assert_eq!(check(SignaturePolicy::RequireEnforcingRelease, Some("always"), "2.1.100"), Ok(()));
        assert_eq!(check(SignaturePolicy::RequireEnforcingRelease, Some("flag"), "2.1.400"), Ok(()));
        assert_eq!(check(SignaturePolicy::RequireEnforcingRelease, Some("flag"), "2.1.268"), Err("release_predates_enforcement"));
        assert_eq!(check(SignaturePolicy::RequireEnforcingRelease, None, "2.1.400"), Err("release_predates_enforcement"));
        assert_eq!(check(SignaturePolicy::RequireAlwaysEnforcingRelease, Some("flag"), "2.1.400"), Err("release_predates_enforcement"));
        assert_eq!(check(SignaturePolicy::RequireAlwaysEnforcingRelease, Some("always"), "2.1.400"), Ok(()));
    }

    #[test]
    fn judging_a_release_applies_the_policy_and_the_enforcement_switch() {
        let bytes = manifest("2.1.400");
        let parsed = || parse_manifest(&bytes).unwrap();
        let good = judge_release(&bytes, parsed(), Ok(sign(&bytes)), "2.1.400", SignaturePolicy::Require, true);
        assert!(good.is_err(), "the shipped key did not sign these test bytes");
        assert_eq!(good.unwrap_err().reason, "key_mismatch");
        let missing = judge_release(&bytes, parsed(), Err(SidecarFailure::Missing), "2.1.400", SignaturePolicy::Require, true);
        assert_eq!(missing.unwrap_err().reason, "sidecar_missing");
        let legacy = judge_release(&bytes, parsed(), Err(SidecarFailure::Missing), "2.1.100", SignaturePolicy::AllowUnsignedLegacy, true).unwrap();
        assert!(!legacy.signature_verified);
        let slow = judge_release(&bytes, parsed(), Err(SidecarFailure::Timeout), "2.1.400", SignaturePolicy::Require, true);
        assert_eq!(slow.unwrap_err().reason, "sidecar_fetch_timeout");
        let lenient = judge_release(&bytes, parsed(), Err(SidecarFailure::HttpError), "2.1.400", SignaturePolicy::Require, false).unwrap();
        assert!(!lenient.signature_verified);
        let skipped = judge_release(&bytes, parsed(), Err(SidecarFailure::Missing), "2.1.400", SignaturePolicy::Skip, true).unwrap();
        assert!(!skipped.signature_verified);
    }

    #[test]
    fn manifest_parsing_follows_the_schema() {
        assert!(parse_manifest(b"not json").is_none());
        assert!(parse_manifest(br#"{"version":"1","platforms":{"x":{"size":3}}}"#).is_none(), "checksum is required");
        assert!(parse_manifest(br#"{"version":1,"platforms":{}}"#).is_none());
        assert!(parse_manifest(br#"{"version":"1","platforms":{"x":{"checksum":"c","size":"3"}}}"#).is_none());
        assert!(parse_manifest(br#"{"version":"1","manifestSignatureEnforcement":7,"platforms":{}}"#).is_none());
        let parsed = parse_manifest(br#"{"version":"1","extra":true,"platforms":{"x":{"checksum":"c","other":1}}}"#).unwrap();
        assert!(parsed.enforcement.is_none() && parsed.platforms["x"].bundle.is_none());
    }

    #[test]
    fn the_mirror_is_the_government_one_or_nothing() {
        assert_eq!(releases_base_for_with(None, None).unwrap_err(), NO_RELEASES_CONFIGURED);
        assert_eq!(
            releases_base_for_with(None, Some("https://releases.example.com/claude".into())).unwrap(),
            "https://releases.example.com/claude"
        );
        assert_eq!(
            releases_base_for_with(Some(FEDSTART_MIRROR), None).unwrap(),
            "https://claude.fedstart.com/claude-downloads/claude-code-releases"
        );
        assert_eq!(releases_base_for_with(Some("https://example.com/mirror"), None).unwrap_err(), MIRROR_REFUSAL);
    }

    #[test]
    fn codesign_failures_are_named_from_stderr_then_the_error_text() {
        let run = |stderr: &str, error: Option<&str>| CodesignRun { exit_code: Some(3), stderr: stderr.into(), error: error.map(str::to_string) };
        assert_eq!(codesign_error_code(&run("claude.app: a sealed resource is missing or invalid", None)), "sealed_resource");
        assert_eq!(codesign_error_code(&run("test-requirement: code failed to satisfy specified code requirement(s)", None)), "requirement_failed");
        assert_eq!(codesign_error_code(&run("CSSMERR_TP_NOT_TRUSTED", None)), "not_trusted");
        assert_eq!(codesign_error_code(&run("", Some("Command was killed with SIGKILL (Forced termination)"))), "SIGKILL");
        assert_eq!(codesign_error_code(&run("", Some("Command failed with ENOENT: spawn"))), "ENOENT");
        assert_eq!(codesign_error_code(&run("", Some("something else"))), "other");
        assert_eq!(codesign_error_code(&run("", None)), "other");
    }

    #[test]
    fn the_info_plist_has_to_name_this_bundle_and_version() {
        let plist = "<dict>\n  <key>CFBundleIdentifier</key>\n  <string>com.anthropic.claude-code</string>\n  <key>CFBundleExecutable</key><string>claude</string>\n  <key>CFBundleShortVersionString</key>\n\t<string>2.1.400</string>\n</dict>";
        assert!(info_plist_matches(plist, "2.1.400"));
        assert!(!info_plist_matches(plist, "2.1.401"));
        assert!(!info_plist_matches(&plist.replace("claude</string>\n  <key>CFBundleShort", "other</string>\n  <key>CFBundleShort"), "2.1.400"));
    }

    fn scratch() -> PathBuf {
        let path = crate::platform::canonicalize(&std::env::temp_dir()).unwrap().join(format!("release-verify-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    const FOLDER: &str = "2.1.400@0123456789ab.deadbeef";

    fn bundle(versions: &Path) -> PathBuf {
        let app = versions.join(BUNDLES_FOLDER).join(FOLDER).join(APP_NAME);
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        std::fs::write(
            app.join("Contents/Info.plist"),
            "<dict><key>CFBundleIdentifier</key><string>com.anthropic.claude-code</string><key>CFBundleExecutable</key><string>claude</string><key>CFBundleShortVersionString</key><string>2.1.400</string></dict>",
        )
        .unwrap();
        std::fs::write(app.join("Contents/MacOS/claude"), b"#!/bin/sh\n").unwrap();
        crate::platform::set_mode(&app.join("Contents/Info.plist"), 0o644).unwrap();
        crate::platform::set_mode(&app.join("Contents/MacOS/claude"), 0o755).unwrap();
        let dirs = [versions.join(BUNDLES_FOLDER), versions.join(BUNDLES_FOLDER).join(FOLDER), app.clone(), app.join("Contents"), app.join("Contents/MacOS")];
        for dir in dirs {
            crate::platform::set_mode(&dir, 0o755).unwrap();
        }
        app
    }

    fn signed_ok(_: &Path, _: &Path) -> CodesignRun {
        CodesignRun { exit_code: Some(0), ..CodesignRun::default() }
    }

    #[cfg(unix)]
    #[test]
    fn a_well_formed_bundle_passes_every_check_and_asks_codesign_last() {
        let versions = scratch();
        bundle(&versions);
        assert_eq!(verify_app_bundle(&versions, FOLDER, "2.1.400", &signed_ok), Ok(()));
        let refused = |_: &Path, _: &Path| CodesignRun { exit_code: Some(3), stderr: "invalid signature (code or signature have been modified)".into(), error: None };
        assert_eq!(
            verify_app_bundle(&versions, FOLDER, "2.1.400", &refused),
            Err(BundleError { reason: "codesign", error_code: Some("invalid_signature".into()) })
        );
        let unavailable = |_: &Path, _: &Path| CodesignRun { exit_code: None, stderr: String::new(), error: Some("Command was killed with SIGKILL".into()) };
        let error = verify_app_bundle(&versions, FOLDER, "2.1.400", &unavailable).unwrap_err();
        assert_eq!((error.reason, error.error_code.as_deref()), ("codesign_unavailable", Some("SIGKILL")));
        std::fs::remove_dir_all(versions).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_bundle_with_the_wrong_name_contents_links_or_plist_is_refused() {
        let versions = scratch();
        let app = bundle(&versions);
        let reason = |version: &str, name: &str| verify_app_bundle(&versions, name, version, &signed_ok).unwrap_err().reason;
        assert_eq!(reason("2.1.401", FOLDER), "folder_name");
        assert_eq!(reason("2.1.400", "2.1.400@short.deadbeef"), "folder_name");
        std::fs::write(app.join("Contents/Info.plist"), "<dict></dict>").unwrap();
        assert_eq!(reason("2.1.400", FOLDER), "info_plist");
        let bundle_dir = app.parent().unwrap().to_path_buf();
        std::fs::write(bundle_dir.join("extra"), b"x").unwrap();
        assert_eq!(reason("2.1.400", FOLDER), "file_unexpected");
        std::fs::remove_file(bundle_dir.join("extra")).unwrap();
        symlink("/etc/hosts", app.join("Contents/leak")).unwrap();
        assert_eq!(reason("2.1.400", FOLDER), "file_unsafe");
        std::fs::remove_file(app.join("Contents/leak")).unwrap();
        std::fs::hard_link(app.join("Contents/MacOS/claude"), app.join("Contents/linked")).unwrap();
        assert_eq!(reason("2.1.400", FOLDER), "file_unsafe");
        std::fs::remove_file(app.join("Contents/linked")).unwrap();
        std::fs::set_permissions(versions.join(BUNDLES_FOLDER), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(reason("2.1.400", FOLDER), "bundles_folder_unsafe");
        std::fs::set_permissions(versions.join(BUNDLES_FOLDER), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(bundle_dir.parent().unwrap().join(FOLDER), std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(reason("2.1.400", FOLDER), "file_unsafe");
        std::fs::remove_dir_all(versions).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_bundle_with_too_many_entries_is_refused() {
        let versions = scratch();
        let app = bundle(&versions);
        for index in 0..MAX_BUNDLE_ENTRIES {
            let path = app.join(format!("Contents/MacOS/f{index}"));
            std::fs::write(&path, b"x").unwrap();
            crate::platform::set_mode(&path, 0o644).unwrap();
        }
        assert_eq!(verify_app_bundle(&versions, FOLDER, "2.1.400", &signed_ok).unwrap_err().reason, "file_unexpected");
        std::fs::remove_dir_all(versions).unwrap();
    }

    #[test]
    fn a_retained_binary_is_compared_with_the_signed_checksum_only_when_signed() {
        let dir = scratch();
        let binary = dir.join("claude");
        std::fs::write(&binary, b"binary bytes").unwrap();
        let checksum = hex(&Sha256::digest(b"binary bytes"));
        assert!(retained_binary_matches(true, Some(&checksum), &binary));
        assert!(!retained_binary_matches(true, Some(&"0".repeat(64)), &binary));
        assert!(!retained_binary_matches(true, None, &binary));
        assert!(!retained_binary_matches(true, Some(&checksum), &dir.join("missing")));
        assert!(retained_binary_matches(false, None, &binary), "an unauthenticated manifest activates the retained copy");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_binary_is_exe_only_on_windows() {
        assert_eq!(binary_name("win32-x64"), "claude.exe");
        assert_eq!(binary_name("darwin-arm64"), "claude");
        assert_eq!(binary_name("linux-x64-musl"), "claude");
    }
}
