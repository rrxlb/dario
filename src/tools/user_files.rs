use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::{json, Map, Value};

use super::Runtime;

pub const NO_PROJECT_THREAD: &str = "not delivered: this session is not on a project thread, so it has nowhere to place a file";

const MIB: u64 = 1_048_576;
const BUFFERED_LIMIT: u64 = 31_457_280;
const STREAMED_LIMIT: u64 = 500 * MIB;
const SMALL_FILE: u64 = MIB;
const BUFFERED_TIMEOUT: Duration = Duration::from_millis(35_000);
const MAX_SIDE: u32 = 8000;
const MAX_PIXELS: u64 = 40_000_000;
const SERVER_LIMIT_TTL: Duration = Duration::from_millis(600_000);
const RESEND_DEADLINE: Duration = Duration::from_millis(40_000);
const RESEND_COOLDOWN: Duration = Duration::from_millis(60_000);
const RESENDS_AT_ONCE: usize = 3;
const UPLOADS_AT_ONCE: usize = 3;

const KNOWN_CODES: [&str; 9] = [
    "image_dimensions_too_large",
    "image_processing_failed",
    "unsupported_file_format",
    "image_format_mismatch",
    "image_too_large",
    "file_too_large",
    "file_limit_exceeded",
    "upload_busy",
    "upload_timeout",
];

struct UploadState {
    server_limit: Option<(u64, Instant)>,
    resends_under_way: usize,
    last_resend_failed_at: Option<Instant>,
}

static STATE: Mutex<UploadState> = Mutex::new(UploadState {
    server_limit: None,
    resends_under_way: 0,
    last_resend_failed_at: None,
});

fn state() -> std::sync::MutexGuard<'static, UploadState> {
    STATE.lock().unwrap_or_else(|error| error.into_inner())
}

fn env_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| !value.is_empty())
}

pub fn lane() -> &'static str {
    if crate::env_registry::env_bool("CLAUDE_CODE_ATTACHMENTS_BY_PATH") {
        return "none";
    }
    if crate::bridge::repl::enabled() {
        return "repl";
    }
    if crate::env_registry::env_bool("CLAUDE_CODE_BRIEF_UPLOAD") {
        return "env_brief_upload";
    }
    if env_set("CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE") {
        return "env_ccr";
    }
    if crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") {
        return "env_byoc";
    }
    "none"
}

pub fn media_type(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    Some(match extension.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "heic" => "image/heic",
        "heif" => "image/heif",
        "avif" => "image/avif",
        "tif" | "tiff" => "image/tiff",
        "mp4" => "video/mp4",
        "m4v" => "video/x-m4v",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "aac" => "audio/aac",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "txt" | "log" => "text/plain",
        "md" => "text/markdown",
        "json" => "application/json",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "xml" => "application/xml",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "zip" => "application/zip",
        _ => return None,
    })
}

fn is_image_name(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp"].iter().any(|suffix| lower.ends_with(suffix))
}

fn wire_type(name: &str) -> &'static str {
    match Path::new(name).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        _ => "application/octet-stream",
    }
}

pub fn entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c as u32, 0x00..=0x1f | 0x7f..=0x9f | 0x2028 | 0x2029) {
            out.push_str(&format!("&#{};", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

pub fn escaped(text: &str) -> String {
    entities(&text.replace('<', "&lt;").replace('>', "&gt;"))
}

pub use crate::util::plural;

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / MIB as f64)
}

fn limit_text(bytes: u64) -> String {
    let value = bytes as f64 / MIB as f64;
    if value.fract() == 0.0 { format!("{} MiB", value as u64) } else { format!("{value:.1} MiB") }
}

fn over_limit(size: u64, limit: Option<u64>) -> String {
    match limit {
        None => format!("{} exceeds the upload limit", mib(size)),
        Some(limit) => format!("{} exceeds the {} upload limit", mib(size), limit_text(limit)),
    }
}

pub type Attachment = Map<String, Value>;

struct Failure {
    error: String,
    code: Option<String>,
    suspected_limit: Option<u64>,
    kind: &'static str,
    bars: Option<&'static str>,
}

impl Failure {
    fn plain(error: impl Into<String>, kind: &'static str) -> Self {
        Self { error: error.into(), code: None, suspected_limit: None, kind, bars: None }
    }
}

struct Sent {
    file_uuid: String,
    scaled: Option<Value>,
}

pub async fn resolve(rt: &Runtime, entries: &[Value], lane: &str, originals_only: bool) -> Vec<Attachment> {
    let mut records: Vec<Attachment> = Vec::new();
    let mut paths: Vec<usize> = Vec::new();
    for entry in entries {
        if let Some(raw) = entry.as_str() {
            let path = rt.resolve_path(raw);
            let size = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
            let shown = path.display().to_string();
            let mut record = Map::new();
            record.insert("path".into(), json!(shown));
            record.insert("size".into(), json!(size));
            record.insert("isImage".into(), json!(is_image_name(&shown)));
            if let Some(kind) = media_type(&path) {
                record.insert("media_type".into(), json!(kind));
            }
            record.insert("pathValidated".into(), json!(true));
            paths.push(records.len());
            records.push(record);
        } else if let Some(object) = entry.as_object() {
            let name = object.get("file_name").and_then(Value::as_str).unwrap_or_default();
            let mut record = Map::new();
            record.insert("path".into(), json!(name));
            record.insert("size".into(), object.get("size").cloned().unwrap_or(Value::Null));
            record.insert("isImage".into(), object.get("is_image").cloned().unwrap_or(Value::Null));
            record.insert("file_uuid".into(), object.get("file_uuid").cloned().unwrap_or(Value::Null));
            match object.get("media_type").filter(|value| value.is_string()) {
                Some(kind) => {
                    record.insert("media_type".into(), kind.clone());
                }
                None => {
                    if let Some(kind) = media_type(Path::new(name)) {
                        record.insert("media_type".into(), json!(kind));
                    }
                }
            }
            record.insert("pathValidated".into(), json!(false));
            records.push(record);
        }
    }
    let uploads = lane != "none" && lane != "sdk_hosted_disabled";
    if paths.is_empty() || !uploads {
        if super::bridge_child() {
            for &index in &paths {
                records[index].insert("upload_error".into(), json!(NO_PROJECT_THREAD));
            }
        }
        return records;
    }
    let jobs: Vec<(usize, String, u64)> = paths
        .iter()
        .map(|&index| {
            let record = &records[index];
            (
                index,
                record.get("path").and_then(Value::as_str).unwrap_or_default().to_string(),
                record.get("size").and_then(Value::as_u64).unwrap_or(0),
            )
        })
        .collect();
    let lane = lane.to_string();
    let outcomes: Vec<(usize, Result<Sent, Failure>)> = futures_util::stream::iter(jobs)
        .map(|(index, path, size)| {
            let lane = lane.clone();
            async move { (index, upload(Path::new(&path), size, &lane, originals_only).await) }
        })
        .buffered(UPLOADS_AT_ONCE)
        .collect()
        .await;
    for (index, outcome) in outcomes {
        let record = &mut records[index];
        match outcome {
            Ok(sent) => {
                record.insert("file_uuid".into(), json!(sent.file_uuid));
                if let Some(scaled) = sent.scaled {
                    record.insert("scaled".into(), scaled);
                }
            }
            Err(failure) => {
                record.insert("upload_error".into(), json!(failure.error));
                if let Some(code) = failure.code {
                    record.insert("upload_error_code".into(), json!(code));
                }
                if let Some(limit) = failure.suspected_limit {
                    record.insert("upload_suspected_limit_bytes".into(), json!(limit));
                }
            }
        }
    }
    records
}

fn upload_gate() -> Option<String> {
    if crate::tips::provider() != "firstParty" {
        return Some("upload disabled: uploading file contents to Anthropic servers is not permitted on this API provider".into());
    }
    if crate::config::essential_traffic_only() {
        return Some("upload disabled: uploading file contents to Anthropic servers is not permitted under this privacy configuration".into());
    }
    crate::policy_limits::denied_reason("allow_send_file", "File upload", "is", None)
        .map(|reason| format!("upload disabled: {reason}"))
}

fn base_url() -> String {
    std::env::var("ANTHROPIC_BASE_URL")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "https://api.anthropic.com".to_string())
        .trim_end_matches('/')
        .to_string()
}

fn server_limit() -> Option<u64> {
    let held = state().server_limit;
    held.filter(|(_, at)| at.elapsed() < SERVER_LIMIT_TTL).map(|(bytes, _)| bytes)
}

fn multipart(name: &str, content_type: &str) -> (String, Vec<u8>, Vec<u8>) {
    let boundary = format!("----FormBoundary{}", uuid::Uuid::new_v4());
    let escaped = name.replace(['\r', '\n'], "").replace('\\', "\\\\").replace('"', "\\\"");
    let head = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{escaped}\"\r\nContent-Type: {content_type}\r\n\r\n"
    );
    let tail = format!("\r\n--{boundary}--\r\n");
    (boundary, head.into_bytes(), tail.into_bytes())
}

async fn upload(path: &Path, size: u64, lane: &str, originals_only: bool) -> Result<Sent, Failure> {
    if let Some(error) = upload_gate() {
        return Err(Failure::plain(error, "policy"));
    }
    if crate::bridge::api::access_token().await.is_none() {
        return Err(Failure::plain("upload failed: no OAuth token available", "no_token"));
    }
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let max_posts = crate::config::growthbook_feature("tengu_zany_flask")
        .and_then(|value| value.as_u64())
        .unwrap_or(2)
        .clamp(1, 2) as usize;
    let no_scaled_copies = !crate::config::growthbook_gate("tengu_level_wren");
    let limit = STREAMED_LIMIT.min(server_limit().unwrap_or(STREAMED_LIMIT));
    if size > SMALL_FILE && size > limit {
        return Err(Failure::plain(over_limit(size, Some(limit)), "too_large"));
    }
    let bytes = if size <= BUFFERED_LIMIT {
        match tokio::fs::read(path).await {
            Ok(bytes) => Some(bytes),
            Err(error) => return Err(Failure::plain(format!("upload failed: could not read file ({error})"), "read_failed")),
        }
    } else {
        None
    };
    let scaled = match &bytes {
        Some(bytes) if !originals_only && !no_scaled_copies => scale(bytes, wire_type(&name)),
        _ => None,
    };
    let mut made = 0usize;
    let mut first_at: Option<Instant> = None;
    let mut resend: Option<ResendGuard> = None;
    loop {
        made += 1;
        first_at.get_or_insert_with(Instant::now);
        let attempt = match (&scaled, &bytes) {
            (Some(copy), _) => post_buffered(copy.bytes.clone(), &name, lane).await,
            (None, Some(bytes)) => post_buffered(bytes.clone(), &name, lane).await,
            (None, None) => post_streamed(path, size, &name, lane).await,
        };
        drop(resend.take());
        let failure = match attempt {
            Ok(file_uuid) => {
                return Ok(Sent {
                    file_uuid,
                    scaled: scaled.as_ref().map(|copy| {
                        json!({
                            "width": copy.width,
                            "height": copy.height,
                            "original_width": copy.original_width,
                            "original_height": copy.original_height,
                        })
                    }),
                })
            }
            Err(failure) => failure,
        };
        let retryable = matches!(failure.kind, "network_error" | "connection_lost" | "http_5xx");
        if !retryable || failure.bars.is_some() || made >= max_posts {
            if max_posts > 1 && made > 1 && retryable {
                state().last_resend_failed_at = Some(Instant::now());
            }
            return Err(failure);
        }
        let started = first_at.unwrap_or_else(Instant::now);
        let withheld = {
            let held = state();
            started.elapsed() > RESEND_DEADLINE
                || held.last_resend_failed_at.is_some_and(|at| at.elapsed() < RESEND_COOLDOWN)
                || held.resends_under_way >= RESENDS_AT_ONCE
        };
        if withheld {
            return Err(failure);
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
        state().resends_under_way += 1;
        resend = Some(ResendGuard);
    }
}

struct ResendGuard;

impl Drop for ResendGuard {
    fn drop(&mut self) {
        let mut held = state();
        held.resends_under_way = held.resends_under_way.saturating_sub(1);
    }
}

fn request(boundary: &str, length: u64, lane: &str, token: &str) -> Result<reqwest::RequestBuilder, Failure> {
    let base = base_url();
    if !crate::oauth::endpoints().is_ok_and(|endpoints| crate::api::credential_origin::matches(&endpoints.base_api_url, &base)) {
        return Err(Failure::plain("upload disabled: endpoint does not match OAuth origin", "policy"));
    }
    Ok(crate::bridge::api::client()
        .post(format!("{base}/api/oauth/file_upload"))
        .header("User-Agent", crate::bridge::api::user_agent())
        .header("anthropic-client-version", crate::config::VERSION)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", format!("multipart/form-data; boundary={boundary}"))
        .header("Content-Length", length.to_string())
        .header("x-claude-code-upload-lane", lane))
}

async fn post_buffered(bytes: Vec<u8>, name: &str, lane: &str) -> Result<String, Failure> {
    let Some(token) = crate::bridge::api::access_token().await else {
        return Err(Failure::plain("upload failed: no OAuth token available", "no_token"));
    };
    let (boundary, head, tail) = multipart(name, wire_type(name));
    let size = bytes.len() as u64;
    let mut body = head;
    body.extend_from_slice(&bytes);
    body.extend_from_slice(&tail);
    let length = body.len() as u64;
    let sent = request(&boundary, length, lane, &token)?
        .timeout(BUFFERED_TIMEOUT)
        .body(body)
        .send()
        .await;
    match sent {
        Ok(response) => answer(response, size).await,
        Err(error) if error.is_timeout() => Err(Failure::plain(
            format!("upload failed: network error (timeout of {}ms exceeded)", BUFFERED_TIMEOUT.as_millis()),
            "network_error",
        )),
        Err(error) => Err(network_failure(&error)),
    }
}

async fn post_streamed(path: &Path, size: u64, name: &str, lane: &str) -> Result<String, Failure> {
    let Some(token) = crate::bridge::api::access_token().await else {
        return Err(Failure::plain("upload failed: no OAuth token available", "no_token"));
    };
    let file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(error) => return Err(Failure::plain(format!("upload failed: could not read file ({error})"), "read_failed")),
    };
    let (boundary, head, tail) = multipart(name, wire_type(name));
    let length = head.len() as u64 + size + tail.len() as u64;
    const CHUNK: usize = 262_144;
    let chunks = futures_util::stream::unfold((file, size), |(mut file, left)| async move {
        use tokio::io::AsyncReadExt;
        if left == 0 {
            return None;
        }
        let mut buffer = vec![0u8; CHUNK.min(left as usize)];
        match file.read(&mut buffer).await {
            Ok(0) => Some((
                Err(std::io::Error::other("the file became shorter while it was being uploaded")),
                (file, 0),
            )),
            Ok(read) => {
                buffer.truncate(read);
                Some((Ok(buffer), (file, left - read as u64)))
            }
            Err(error) => Some((Err(std::io::Error::other(format!("could not read file ({error})"))), (file, 0))),
        }
    });
    let body = futures_util::stream::once(async move { Ok::<Vec<u8>, std::io::Error>(head) })
        .chain(chunks)
        .chain(futures_util::stream::once(async move { Ok::<Vec<u8>, std::io::Error>(tail) }));
    let sent = request(&boundary, length, lane, &token)?
        .body(reqwest::Body::wrap_stream(body))
        .send()
        .await;
    match sent {
        Ok(response) => answer(response, size).await,
        Err(error) => {
            let chain = format!("{error:?}");
            if chain.contains("file became shorter") || chain.contains("could not read file") {
                let reason = if chain.contains("file became shorter") {
                    "the file became shorter while it was being uploaded".to_string()
                } else {
                    "could not read file".to_string()
                };
                return Err(Failure::plain(format!("upload failed: {reason}"), "read_failed"));
            }
            if chain.contains("connection reset") || chain.contains("ConnectionReset") || chain.contains("broken pipe") {
                return Err(Failure::plain("upload failed: the connection closed before the server answered", "connection_lost"));
            }
            Err(network_failure(&error))
        }
    }
}

fn network_failure(error: &reqwest::Error) -> Failure {
    let mut failure = Failure::plain(format!("upload failed: network error ({error})"), "network_error");
    if error.is_builder() || format!("{error:?}").contains("dns error") {
        failure.bars = Some("cause_not_temporary");
    }
    failure
}

async fn answer(response: reqwest::Response, size: u64) -> Result<String, Failure> {
    let status = response.status().as_u16();
    let retry_after = response.headers().contains_key("retry-after");
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status == 201 {
        return body
            .get("file_uuid")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Failure::plain("upload failed: unexpected server response", "bad_response"));
    }
    let server_code = body.pointer("/error/details/error_code").and_then(Value::as_str).map(str::to_string);
    let code = server_code.clone().filter(|code| KNOWN_CODES.contains(&code.as_str()));
    let kind = match status {
        401 | 403 | 413 => "http_status",
        500..=u16::MAX => "http_5xx",
        400..=499 => "http_4xx",
        _ => "http_other",
    };
    let bars = if status < 500 {
        None
    } else if matches!(server_code.as_deref(), Some("upload_busy" | "upload_timeout")) || status == 529 || retry_after {
        Some("any_post")
    } else if server_code.is_some() {
        Some("reason_not_temporary")
    } else if matches!(status, 502..=504) {
        None
    } else {
        Some("status_not_temporary")
    };
    let failure = |error: String| Failure { error, code: code.clone(), suspected_limit: None, kind, bars };
    if status == 413 {
        let max = body.pointer("/error/details/max_bytes").and_then(Value::as_u64).filter(|bytes| *bytes > 0);
        if server_code.as_deref() == Some("image_too_large") {
            return Err(failure(format!("{} for images", over_limit(size, max))));
        }
        if let Some(max) = max {
            state().server_limit = Some((max, Instant::now()));
        }
        return Err(failure(over_limit(size, max)));
    }
    Err(failure(format!("upload failed: server returned {status}")))
}

struct ScaledCopy {
    bytes: Vec<u8>,
    width: u32,
    height: u32,
    original_width: u32,
    original_height: u32,
}

fn scale(bytes: &[u8], content_type: &str) -> Option<ScaledCopy> {
    let format = match content_type {
        "image/png" => image::ImageFormat::Png,
        "image/jpeg" => image::ImageFormat::Jpeg,
        "image/webp" => image::ImageFormat::WebP,
        _ => return None,
    };
    let (width, height) = image::ImageReader::with_format(std::io::Cursor::new(bytes), format)
        .into_dimensions()
        .ok()?;
    if (width <= MAX_SIDE && height <= MAX_SIDE) || u64::from(width) * u64::from(height) > MAX_PIXELS {
        return None;
    }
    let decoded = image::load_from_memory_with_format(bytes, format).ok()?;
    let resized = decoded.resize(MAX_SIDE, MAX_SIDE, image::imageops::FilterType::Lanczos3);
    let mut out = std::io::Cursor::new(Vec::new());
    match format {
        image::ImageFormat::Jpeg => {
            let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80);
            resized.to_rgb8().write_with_encoder(encoder).ok()?;
        }
        other => resized.write_to(&mut out, other).ok()?,
    }
    let bytes = out.into_inner();
    let (new_width, new_height) = (resized.width(), resized.height());
    if new_width > MAX_SIDE || new_height > MAX_SIDE || bytes.len() as u64 > BUFFERED_LIMIT {
        return None;
    }
    Some(ScaledCopy { bytes, width: new_width, height: new_height, original_width: width, original_height: height })
}

fn known_code(record: &Attachment) -> Option<&str> {
    record.get("upload_error_code").and_then(Value::as_str).filter(|code| KNOWN_CODES.contains(code))
}

fn error_text(record: &Attachment) -> &str {
    record.get("upload_error").and_then(Value::as_str).unwrap_or_default()
}

fn returned_status(error: &str) -> Option<u16> {
    error.strip_prefix("upload failed: server returned ")?.parse().ok()
}

fn transport_failure(error: &str) -> bool {
    let transport = error.starts_with("upload failed: network error (")
        || error == "upload failed: the connection closed before the server answered"
        || error.starts_with("upload failed: the server did not answer within ")
        || error.starts_with("upload failed: the transfer stalled (");
    let lower = error.to_ascii_lowercase();
    transport && !lower.contains("invalid url") && !lower.contains("certificate")
}

fn explain(code: &str) -> (String, &'static str, bool, bool) {
    match code {
        "image_dimensions_too_large" => (
            format!("the image is more than {MAX_SIDE} pixels wide or tall"),
            "send a copy scaled to at most 8000 pixels on its longer side, or send it in a non-image format such as a .zip",
            false,
            false,
        ),
        "image_processing_failed" => ("the server could not process this image (it may be damaged, truncated, not an image format it can decode, or took too long to convert)".into(), "re-export it as PNG or JPEG, or send it inside a .zip", false, false),
        "unsupported_file_format" => ("the file's contents are an image format the server does not accept, whatever its extension says (it accepts PNG, JPEG, GIF and WebP)".into(), "convert it to one of those or send it inside a .zip", false, false),
        "image_format_mismatch" => ("the image's contents do not match its file extension (for example JPEG data in a .png file)".into(), "rename or re-export it so the two agree", false, false),
        "image_too_large" => ("images have a lower size limit than other files".into(), "reduce this image's file size, or send it in a non-image format such as a .zip", false, false),
        "file_too_large" => ("the file is larger than the server's upload size limit".into(), "send a smaller or compressed copy", false, false),
        "file_limit_exceeded" => ("this account has uploaded as many files as it is allowed for now (a count of files, not a size)".into(), "sending again, even a smaller file, will fail the same way until the allowance resets, so tell the user instead of retrying", true, false),
        "upload_busy" => ("the server is busy with other large uploads".into(), "try again shortly", false, true),
        _ => ("the server timed out receiving the file".into(), "try again", false, true),
    }
}

fn explained(error: &str, code: Option<&str>) -> String {
    let Some(code) = code else { return error.to_string() };
    let (cause, remedy, _, _) = explain(code);
    let mut parts = Vec::new();
    if returned_status(error).is_some() {
        parts.push(cause);
    }
    parts.push(remedy.to_string());
    format!("{error} \u{2014} {}", parts.join("; "))
}

fn may_be_limit(error: &str, code: Option<&str>) -> bool {
    if code.is_some() {
        return false;
    }
    matches!(returned_status(error), Some(502 | 503 | 504 | 520 | 524)) || transport_failure(error)
}

pub fn failure_reason(record: &Attachment) -> String {
    let error = error_text(record);
    let code = known_code(record);
    let suspected = record.get("upload_suspected_limit_bytes").and_then(Value::as_u64).is_some_and(|bytes| bytes > 0);
    let size = record.get("size").and_then(Value::as_u64).unwrap_or(0);
    if suspected && size > BUFFERED_LIMIT && may_be_limit(error, code) {
        return format!(
            "{error} \u{2014} the cause is unknown and may pass. If the same file fails like this again, it may be over the upload limit that applies to this session, which was not named and is never under {}",
            limit_text(BUFFERED_LIMIT)
        );
    }
    explained(error, code)
}

fn may_pass(record: &Attachment) -> bool {
    let error = error_text(record);
    if let Some(code) = known_code(record) {
        return explain(code).3;
    }
    matches!(returned_status(error), Some(429 | 500 | 502 | 503 | 504 | 520 | 521 | 522 | 523 | 524 | 529))
        || transport_failure(error)
}

pub fn temporary_note(failed: &[Attachment]) -> String {
    let passing: Vec<&Attachment> = failed.iter().filter(|record| may_pass(record)).collect();
    if passing.is_empty() {
        return String::new();
    }
    let noun = plural(passing.len(), "failure", "failures");
    let advice = format!(
        "also tell the user they can ask you to send {} again in a few minutes.",
        plural(passing.len(), "it", "them")
    );
    if passing.len() == failed.len() {
        return format!(" The {noun} may be temporary, so {advice}");
    }
    let names: Vec<&str> = passing.iter().map(|record| record.get("path").and_then(Value::as_str).unwrap_or_default()).collect();
    format!(" For {}, whose {noun} may be temporary, {advice}", conjunction(&names))
}

fn conjunction(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => one.to_string(),
        [first, second] => format!("{first} and {second}"),
        [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
    }
}

pub fn scaled_note(sent: &[Attachment]) -> Option<String> {
    let rows: Vec<(String, &Value, bool)> = sent
        .iter()
        .filter_map(|record| {
            let scaled = record.get("scaled")?;
            let path = entities(record.get("path").and_then(Value::as_str).unwrap_or_default());
            Some((path, scaled, record.contains_key("project_path")))
        })
        .collect();
    if rows.is_empty() {
        return None;
    }
    let count = rows.len();
    let number = |value: &Value, key: &str| value.get(key).and_then(Value::as_u64).unwrap_or(0);
    let lines: Vec<String> = rows
        .iter()
        .map(|(path, scaled, in_folder)| {
            format!(
                "  {path}: sent at {}\u{d7}{} pixels; the original ({}\u{d7}{}) is {}",
                number(scaled, "width"),
                number(scaled, "height"),
                number(scaled, "original_width"),
                number(scaled, "original_height"),
                if *in_folder { "in the project folder" } else { "unchanged on disk" }
            )
        })
        .collect();
    let all_in_folder = rows.iter().all(|(_, _, in_folder)| *in_folder);
    Some(format!(
        "{count} {}, because the server accepts images at most {MAX_SIDE} pixels wide or tall:\n{}\nTell the user they are seeing {}; {}",
        plural(count, "image was sent to the chat as a scaled-down copy", "images were sent to the chat as scaled-down copies"),
        lines.join("\n"),
        plural(count, "a scaled-down copy", "scaled-down copies"),
        if all_in_folder {
            format!("the project folder has {}.", plural(count, "the full-size original", "the full-size originals"))
        } else {
            format!("if they need {}, offer to send it inside a .zip.", plural(count, "the full-size original", "a full-size original"))
        }
    ))
}

pub fn refusal(rt: &Runtime, raw: &str) -> Option<String> {
    let shown = escaped(raw);
    let url = raw.split_once("://").is_some_and(|(scheme, _)| {
        let mut chars = scheme.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && scheme.len() >= 2
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-'))
    });
    if url {
        return Some(format!(
            "Attachment \"{shown}\" looks like a URL, not a local file path. This tool can only send files that exist on the local filesystem \u{2014} download or write the content to a local file first, then pass that path."
        ));
    }
    let path = rt.resolve_path(raw);
    let text = path.to_string_lossy();
    if text.starts_with("\\\\") || text.starts_with("//") {
        return Some(format!("Attachment \"{shown}\" is a UNC network path, which is not supported."));
    }
    if ["/net", "/Network", "/.vol", "/.file", "/.nofollow", "/.resolve"]
        .iter()
        .any(|root| text == *root || text.starts_with(&format!("{root}/")))
    {
        return Some(format!(
            "Attachment \"{shown}\" is under /net, /Network, /.vol, /.file, /.nofollow or /.resolve, which could trigger a network mount, so it is not supported. Copy the file to an ordinary local path and pass that path instead."
        ));
    }
    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() => None,
        Ok(_) => Some(format!("Attachment \"{shown}\" is not a regular file.")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(format!(
            "Attachment \"{shown}\" does not exist. Current working directory: {}.",
            escaped(&rt.cwd().display().to_string())
        )),
        Err(error) => Some(format!(
            "Attachment \"{shown}\" is not accessible ({}).",
            if error.kind() == std::io::ErrorKind::PermissionDenied { "EACCES" } else { "EIO" }
        )),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn uploads_name_the_client_version() {
        let sent = super::request("b", 9, "bulk", "tok").unwrap_or_else(|error| panic!("{}", error.error)).build().unwrap();
        let names: Vec<&str> = sent.headers().keys().map(|name| name.as_str()).collect();
        assert_eq!(names, ["user-agent", "anthropic-client-version", "authorization", "content-type", "content-length", "x-claude-code-upload-lane"]);
        assert_eq!(sent.headers()["anthropic-client-version"], crate::config::VERSION);
    }
}
