use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::usage_limits;

const PATH: &str = "/v1/privacy-consents/checkup";
const GATE: &str = "tengu_quiet_almanac";
const HOUR_MS: i64 = 3_600_000;
const MAX_WAIT_MS: i64 = 168 * HOUR_MS;
const SHOWN_HOLD_MS: i64 = 600_000;
const EVENT_REUSE_MS: i64 = 24 * HOUR_MS;
const TIMEOUT: Duration = Duration::from_secs(10);
const SURFACE: &str = "cli";

#[derive(Clone, Debug, PartialEq)]
pub struct Due {
    pub id: String,
    pub event_id: String,
    pub text: String,
    pub url: String,
    pub link_text: String,
    pub ends_at: i64,
}

#[derive(Clone, Debug, PartialEq)]
struct Copy {
    text: String,
    url: String,
    link_text: String,
}

use crate::util::now_ms_i64 as now_ms;

fn time_origin_ms() -> i64 {
    now_ms() - i64::try_from(crate::tui::process_started().elapsed().as_millis()).unwrap_or(i64::MAX)
}

fn gate_on() -> bool {
    match crate::config::growthbook_feature(GATE) {
        None => true,
        Some(Value::Bool(on)) => on,
        Some(Value::Null) => false,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Some(Value::String(text)) => !text.is_empty(),
        Some(_) => true,
    }
}

fn uuid_shaped(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| group.len() == length && group.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn eligible_account() -> Option<String> {
    let eligible = !usage_limits::essential_traffic()
        && !usage_limits::session_ingress()
        && usage_limits::subscriber()
        && matches!(usage_limits::plan().as_deref(), Some("max" | "pro"))
        && usage_limits::profile_scope()
        && usage_limits::claude_ai_login()
        && gate_on();
    if !eligible {
        return None;
    }
    usage_limits::account_uuid().filter(|id| uuid_shaped(id))
}

fn organization() -> Option<String> {
    usage_limits::organization_uuid()
}

fn num(entry: &Map<String, Value>, key: &str) -> Option<i64> {
    entry.get(key).and_then(Value::as_f64).map(|n| n as i64)
}

fn text<'a>(entry: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    entry.get(key).and_then(Value::as_str)
}

fn cached<'a>(root: &'a Value, account: &str, org: Option<&str>) -> Option<&'a Map<String, Value>> {
    let entry = root.get("privacyCheckupCache")?.get(account)?.as_object()?;
    let matches = match (entry.get("orgUuid").filter(|value| !value.is_null()), org) {
        (None, None) => true,
        (Some(Value::String(stored)), Some(org)) => stored == org,
        _ => false,
    };
    matches.then_some(entry)
}

fn shown_record<'a>(root: &'a Value, account: &str) -> Option<&'a Map<String, Value>> {
    root.get("privacyCheckupShown")?.get(account)?.as_object()
}

fn wait_ms(body: Option<&Value>) -> Option<i64> {
    let seconds = body?.as_object()?.get("next_check_after_seconds")?.as_f64()?;
    (seconds >= 0.0 && seconds.is_finite()).then(|| ((seconds * 1000.0) as i64).clamp(HOUR_MS, MAX_WAIT_MS))
}

fn has_hidden(text: &str) -> bool {
    text.chars().any(|c| {
        matches!(c as u32, 0x00..=0x08 | 0x0B..=0x1F | 0x7F..=0x9F | 0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069)
    })
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

fn link_ok(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else { return false };
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    parsed.as_str() == url
        && parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && ["anthropic.com", "claude.ai", "claude.com"].iter().any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

fn copy_of(text: Option<&Value>, url: Option<&Value>, link_text: Option<&Value>) -> Option<Copy> {
    let text = text?.as_str()?.trim();
    let url = url?.as_str()?;
    let link_text = link_text?.as_str()?.trim();
    let text_ok = (1..=200).contains(&utf16_len(text)) && !has_hidden(text);
    let link_text_ok = (1..=300).contains(&utf16_len(link_text)) && !has_hidden(link_text);
    (text_ok && utf16_len(url) <= 300 && link_ok(url) && link_text_ok)
        .then(|| Copy { text: text.to_string(), url: url.to_string(), link_text: link_text.to_string() })
}

fn stored_copy(entry: &Map<String, Value>) -> Option<Copy> {
    let copy = entry.get("copy")?.as_object()?;
    copy_of(copy.get("text"), copy.get("url"), copy.get("linkText"))?;
    Some(Copy {
        text: text(copy, "text")?.to_string(),
        url: text(copy, "url")?.to_string(),
        link_text: text(copy, "linkText")?.to_string(),
    })
}

static ENDS_AT_SHAPE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"^(?:(?:\d\d[2468][048]|\d\d[13579][26]|\d\d0[48]|[02468][048]00|[13579][26]00)-02-29|\d{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12]\d|3[01])|(?:0[469]|11)-(?:0[1-9]|[12]\d|30)|(?:02)-(?:0[1-9]|1\d|2[0-8])))",
        r"T(?:(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|([+-](?:[01]\d|2[0-3]):[0-5]\d)))$",
    ))
    .expect("static regex")
});

static ID_SHAPE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[a-z0-9-]{1,128}$").expect("static regex"));

fn ends_at_ms(value: &str) -> Option<i64> {
    if !ENDS_AT_SHAPE.is_match(value) {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(value).ok().map(|at| at.timestamp_millis())
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Show { id: String, ends_at: i64 },
    Hidden,
    Unusable,
}

fn verdict(status: u16, body: Option<&Value>) -> Verdict {
    let Some(object) = body.filter(|_| status == 200).and_then(Value::as_object) else { return Verdict::Unusable };
    match object.get("show") {
        Some(Value::Bool(true)) => {
            let id = text(object, "checkup_id").filter(|id| ID_SHAPE.is_match(id));
            let ends_at = text(object, "ends_at").and_then(ends_at_ms);
            match (id, ends_at) {
                (Some(id), Some(ends_at)) => Verdict::Show { id: id.to_string(), ends_at },
                _ => Verdict::Unusable,
            }
        }
        None | Some(Value::Bool(false)) => Verdict::Hidden,
        Some(_) => Verdict::Unusable,
    }
}

fn ask_plan(root: &Value, account: &str, org: Option<&str>, now: i64, origin: i64) -> Option<Map<String, Value>> {
    let entry = cached(root, account, org);
    if let Some(entry) = entry {
        let checked = num(entry, "checkedAt").unwrap_or(i64::MAX);
        let wait = num(entry, "waitMs").unwrap_or(HOUR_MS);
        if checked <= now && now - checked < wait {
            return None;
        }
    }
    if let Some(shown) = shown_record(root, account) {
        if let Some(at) = num(shown, "shownAt") {
            if at <= now && (at >= origin || now - at < SHOWN_HOLD_MS) {
                return None;
            }
        }
    }
    let mut plan = entry.cloned().unwrap_or_else(|| {
        let mut fresh = Map::new();
        fresh.insert("show".into(), json!(false));
        fresh.insert("id".into(), Value::Null);
        fresh.insert("endsAt".into(), Value::Null);
        fresh.insert("askedAt".into(), json!(now));
        fresh.insert("eventId".into(), Value::Null);
        fresh.insert("copy".into(), Value::Null);
        fresh
    });
    plan.insert("checkedAt".into(), json!(now));
    plan.insert("orgUuid".into(), json!(org));
    plan.insert("waitMs".into(), Value::Null);
    Some(plan)
}

fn answered(plan: Map<String, Value>, root: &Value, account: &str, org: Option<&str>, status: u16, body: Option<&Value>, now: i64) -> Map<String, Value> {
    let entry = match verdict(status, body) {
        Verdict::Unusable => return plan,
        Verdict::Hidden => json!({
            "show": false, "id": null, "endsAt": null, "askedAt": now, "checkedAt": now,
            "eventId": null, "copy": null, "orgUuid": org, "waitMs": wait_ms(body),
        }),
        Verdict::Show { id, ends_at } => {
            let shown = shown_record(root, account);
            let first = shown.and_then(|s| num(s, "firstShownAt").or_else(|| num(s, "shownAt")));
            let event_id = match (shown, first) {
                (Some(s), Some(first)) if text(s, "id") == Some(id.as_str()) && first <= now && now - first < EVENT_REUSE_MS => {
                    s.get("eventId").cloned().unwrap_or(Value::Null)
                }
                _ => json!(uuid::Uuid::new_v4().to_string()),
            };
            let object = body.and_then(Value::as_object);
            let field = |key: &str| object.and_then(|o| o.get(key));
            let copy = copy_of(field("text"), field("url"), field("link_text"))
                .map_or(Value::Null, |c| json!({"text": c.text, "url": c.url, "linkText": c.link_text}));
            json!({
                "show": true, "id": id, "endsAt": ends_at, "askedAt": now, "checkedAt": now,
                "eventId": event_id, "copy": copy, "orgUuid": org, "waitMs": wait_ms(body),
            })
        }
    };
    match entry {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn due_in(root: &Value, account: &str, org: Option<&str>, now: i64, origin: i64) -> Option<Due> {
    let entry = cached(root, account, org)?;
    let copy = stored_copy(entry)?;
    let id = text(entry, "id")?;
    let event_id = text(entry, "eventId")?;
    let ends_at = num(entry, "endsAt")?;
    let saved_before = num(entry, "savedAt").is_some_and(|at| at < origin);
    let shown_since = shown_record(root, account).is_some_and(|shown| {
        let at = num(shown, "shownAt");
        text(shown, "id") == Some(id) && at.is_some_and(|at| at <= now && num(entry, "askedAt").is_some_and(|asked| at >= asked))
    });
    (entry.get("show") == Some(&Value::Bool(true)) && saved_before && now < ends_at && !shown_since).then(|| Due {
        id: id.to_string(),
        event_id: event_id.to_string(),
        text: copy.text,
        url: copy.url,
        link_text: copy.link_text,
        ends_at,
    })
}

pub fn due() -> Option<Due> {
    let account = eligible_account()?;
    due_in(&crate::config::read_global_root(), &account, organization().as_deref(), now_ms(), time_origin_ms())
}

pub fn startup_pick(launch_prompt_pending: bool) -> Option<Due> {
    static PICK: LazyLock<Option<Due>> = LazyLock::new(due);
    let pick = PICK.clone()?;
    let reattach = std::env::var("CLAUDE_BRIDGE_REATTACH_SESSION").is_ok_and(|value| !value.is_empty());
    (!launch_prompt_pending && !usage_limits::background() && !reattach).then_some(pick)
}

#[derive(Debug, PartialEq)]
enum Unanswered {
    NotSent,
    Failed(String),
}

static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    crate::onboarding::provider::extra_roots(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .build()
        .unwrap_or_default()
});

fn base_url() -> String {
    crate::oauth::endpoints().map(|endpoints| endpoints.base_api_url).unwrap_or_else(|_| "https://api.anthropic.com".into())
}

fn stored_token() -> Option<String> {
    crate::oauth::load().map(|stored| stored.access_token).filter(|token| !token.is_empty())
}

async fn send(base: &str, method: reqwest::Method, body: Option<&Value>, path: &str, token: Option<String>, org: Option<String>) -> Result<(u16, Option<Value>), Unanswered> {
    let (Some(first), Some(org)) = (token, org) else { return Err(Unanswered::NotSent) };
    let url = format!("{base}{path}");
    let request = |token: &str| {
        let mut builder = CLIENT
            .request(method.clone(), &url)
            .header("accept", "application/json, text/plain, */*")
            .header("content-type", "application/json")
            .header("user-agent", crate::config::user_agent())
            .header("authorization", format!("Bearer {token}"))
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-client-platform", "claude_code_cli")
            .header("x-organization-uuid", &org);
        if let Some(body) = body {
            builder = builder.json(body);
        }
        builder.send()
    };
    let failed = |error: reqwest::Error| Unanswered::Failed(error.to_string());
    let mut response = request(&first).await.map_err(failed)?;
    if response.status() == reqwest::StatusCode::UNAUTHORIZED && crate::oauth::refresh_stored(true).await {
        if let Some(fresh) = stored_token().filter(|fresh| *fresh != first) {
            response = request(&fresh).await.map_err(failed)?;
        }
    }
    let status = response.status().as_u16();
    let text = response.text().await.map_err(failed)?;
    Ok((status, serde_json::from_str(&text).ok()))
}

fn production_send_ok() -> bool {
    usage_limits::first_party()
}

static ASKING: AtomicBool = AtomicBool::new(false);

pub async fn refresh() {
    if !crate::privacy::background() {
        return;
    }
    if ASKING.swap(true, Ordering::SeqCst) {
        return;
    }
    let base = base_url();
    let result = ask(&base).await;
    ASKING.store(false, Ordering::SeqCst);
    if let Err(error) = result {
        crate::skills::debug_log_at("ERROR", &format!("Could not save the API's answer on whether a privacy checkup is due: {error}"));
    }
}

async fn ask(base: &str) -> anyhow::Result<()> {
    let Some(account) = eligible_account() else { return Ok(()) };
    let org = organization();
    let now = now_ms();
    let root = crate::config::read_global_root();
    let Some(plan) = ask_plan(&root, &account, org.as_deref(), now, time_origin_ms()) else { return Ok(()) };
    let token = if production_send_ok() { stored_token() } else { None };
    let entry = match send(base, reqwest::Method::GET, None, PATH, token, org.clone()).await {
        Err(Unanswered::NotSent) => return Ok(()),
        Err(Unanswered::Failed(message)) => {
            crate::skills::debug_log_at("ERROR", &format!("Could not ask the API whether a privacy checkup is due: {message}"));
            plan
        }
        Ok((status, body)) => answered(plan, &root, &account, org.as_deref(), status, body.as_ref(), now),
    };
    if eligible_account().as_deref() != Some(account.as_str()) || organization() != org {
        return Ok(());
    }
    save_cache(&account, entry, now_ms())
}

fn save_cache(account: &str, mut entry: Map<String, Value>, saved_at: i64) -> anyhow::Result<()> {
    entry.insert("savedAt".into(), json!(saved_at));
    crate::config::transact_global(|root| {
        put(root, "privacyCheckupCache", account, Value::Object(entry));
        Ok(())
    })
}

fn put(root: &mut Value, key: &str, account: &str, value: Value) {
    let Some(object) = root.as_object_mut() else { return };
    let slot = object.entry(key).or_insert_with(|| json!({}));
    if !slot.is_object() {
        *slot = json!({});
    }
    if let Some(map) = slot.as_object_mut() {
        map.insert(account.to_string(), value);
    }
}

struct Deferred {
    id: String,
    surface: &'static str,
    account: String,
    org: Option<String>,
    ends_at: Option<i64>,
}

static DEFERRED: Mutex<Option<Deferred>> = Mutex::new(None);

pub fn note_shown(id: &str) {
    let _ = crate::config::transact_global(|root| {
        let count = root.pointer(&format!("/announcementImpressions/{}", id.replace('~', "~0").replace('/', "~1"))).and_then(Value::as_f64).unwrap_or(0.0);
        put(root, "announcementImpressions", id, json!(count as i64 + 1));
        Ok(())
    });
    let Some(account) = eligible_account() else { return };
    let org = organization();
    let ends_at = cached(&crate::config::read_global_root(), &account, org.as_deref()).and_then(|entry| num(entry, "endsAt"));
    *DEFERRED.lock().unwrap_or_else(|error| error.into_inner()) = Some(Deferred { id: id.to_string(), surface: SURFACE, account, org, ends_at });
}

pub fn report_deferred(on_screen: bool) {
    let Some(deferred) = DEFERRED.lock().unwrap_or_else(|error| error.into_inner()).take() else { return };
    let same_login = eligible_account().as_deref() == Some(deferred.account.as_str()) && organization() == deferred.org;
    if !on_screen || !same_login || !deferred.ends_at.is_some_and(|at| now_ms() < at) {
        return;
    }
    record_shown(&deferred.id, deferred.surface);
}

fn shown_entry(root: &Value, account: &str, org: Option<&str>, id: &str, now: i64) -> Option<Value> {
    let entry = cached(root, account, org)?;
    let event_id = text(entry, "eventId")?;
    if text(entry, "id") != Some(id) || stored_copy(entry).is_none() {
        return None;
    }
    let first = shown_record(root, account)
        .filter(|shown| text(shown, "id") == Some(id) && text(shown, "eventId") == Some(event_id))
        .and_then(|shown| num(shown, "firstShownAt").or_else(|| num(shown, "shownAt")))
        .unwrap_or(now);
    Some(json!({"id": id, "eventId": event_id, "shownAt": now, "firstShownAt": first}))
}

fn record_shown(id: &str, surface: &'static str) {
    let Some(account) = eligible_account() else { return };
    let org = organization();
    let Some(record) = shown_entry(&crate::config::read_global_root(), &account, org.as_deref(), id, now_ms()) else { return };
    if let Err(error) = crate::config::transact_global(|root| {
        put(root, "privacyCheckupShown", &account, record.clone());
        Ok(())
    }) {
        crate::skills::debug_log_at("ERROR", &format!("Could not save that privacy checkup {id} was shown: {error}"));
    }
    let base = base_url();
    tokio::spawn(async move { report(&base, &account, org, &record, surface).await });
}

static REPORTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn report(base: &str, account: &str, org: Option<String>, record: &Value, surface: &str) {
    let _turn = REPORTING.lock().await;
    let id = record.get("id").and_then(Value::as_str).unwrap_or_default();
    let body = json!({"checkup_id": id, "surface": surface, "event_id": record.get("eventId").cloned().unwrap_or(Value::Null)});
    let same_login = || eligible_account().as_deref() == Some(account);
    if !same_login() || organization() != org {
        return;
    }
    let token = || if production_send_ok() { stored_token() } else { None };
    let path = format!("{PATH}/shown");
    let mut answer = send(base, reqwest::Method::POST, Some(&body), &path, token(), org.clone()).await;
    if matches!(answer, Ok((503, _))) && same_login() {
        answer = send(base, reqwest::Method::POST, Some(&body), &path, token(), org).await;
    }
    if let Err(Unanswered::Failed(message)) = answer {
        crate::skills::debug_log_at("ERROR", &format!("Could not report that privacy checkup {id} was shown: {message}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    const ACCOUNT: &str = "0b9d1e3c-5c7e-4c1d-9f50-6a4c2c0e8f11";
    const ORG: &str = "org-1";

    fn serve(answers: Vec<(&'static str, &'static str)>) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (sent, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (status, body) in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    request.extend_from_slice(&buffer[..n]);
                    let text = String::from_utf8_lossy(&request).to_string();
                    let Some(head_end) = text.find("\r\n\r\n") else {
                        if n == 0 { break } else { continue }
                    };
                    let length = text[..head_end]
                        .lines()
                        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                        .unwrap_or(0);
                    if request.len() >= head_end + 4 + length || n == 0 {
                        break;
                    }
                }
                let _ = sent.send(String::from_utf8_lossy(&request).to_string());
                let _ = write!(stream, "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            }
        });
        (format!("http://{address}"), seen)
    }

    fn root_with(cache: Value, shown: Option<Value>) -> Value {
        let mut root = json!({"privacyCheckupCache": {ACCOUNT: cache}});
        if let Some(shown) = shown {
            root["privacyCheckupShown"] = json!({ACCOUNT: shown});
        }
        root
    }

    #[tokio::test]
    async fn an_answered_checkup_is_due_in_the_next_session_until_shown() {
        let now = 1_800_000_000_000;
        let answer = r#"{"show":true,"checkup_id":"spring-2026","ends_at":"2027-02-01T00:00:00Z","text":"  Review your privacy settings  ","url":"https://claude.ai/settings/privacy","link_text":"Open settings","next_check_after_seconds":30}"#;
        let (base, seen) = serve(vec![("200 OK", answer)]);
        let (status, body) = send(&base, reqwest::Method::GET, None, PATH, Some("tok".into()), Some(ORG.into())).await.unwrap();
        let request = seen.recv().unwrap();
        assert!(request.starts_with("GET /v1/privacy-consents/checkup HTTP/1.1"));
        assert!(request.to_ascii_lowercase().contains("x-organization-uuid: org-1"));
        assert!(request.to_ascii_lowercase().contains("authorization: bearer tok"));

        let plan = ask_plan(&json!({}), ACCOUNT, Some(ORG), now, now - 5_000).unwrap();
        let mut entry = answered(plan, &json!({}), ACCOUNT, Some(ORG), status, body.as_ref(), now);
        assert_eq!(entry["waitMs"], json!(HOUR_MS), "30 s is held to the one-hour floor");
        assert_eq!(entry["copy"], json!({"text": "Review your privacy settings", "url": "https://claude.ai/settings/privacy", "linkText": "Open settings"}));
        entry.insert("savedAt".into(), json!(now));
        let root = root_with(Value::Object(entry.clone()), None);

        assert_eq!(due_in(&root, ACCOUNT, Some(ORG), now + 10, now - 5_000), None);
        let due = due_in(&root, ACCOUNT, Some(ORG), now + 10, now + 5).unwrap();
        assert_eq!((due.id.as_str(), due.text.as_str(), due.url.as_str()), ("spring-2026", "Review your privacy settings", "https://claude.ai/settings/privacy"));
        assert_eq!(due.event_id, entry["eventId"].as_str().unwrap());
        assert_eq!(due_in(&root, ACCOUNT, Some("org-2"), now + 10, now + 5), None);
        assert!(ask_plan(&root, ACCOUNT, Some(ORG), now + 60_000, now + 5).is_none());

        let record = shown_entry(&root, ACCOUNT, Some(ORG), "spring-2026", now + 20).unwrap();
        assert_eq!(record["eventId"], entry["eventId"]);
        let shown = root_with(Value::Object(entry), Some(record));
        assert_eq!(due_in(&shown, ACCOUNT, Some(ORG), now + 30, now + 5), None);
    }

    #[tokio::test]
    async fn bad_copy_hidden_answers_and_errors_leave_nothing_due() {
        let now = 1_800_000_000_000;
        let cases = [
            (200, json!({"show": true, "checkup_id": "a", "ends_at": "2027-01-01T00:00:00Z", "text": "t", "url": "https://example.com/x", "link_text": "l"})),
            (200, json!({"show": true, "checkup_id": "a", "ends_at": "2027-01-01T00:00:00Z", "text": "t\u{202e}", "url": "https://claude.ai/x", "link_text": "l"})),
            (200, json!({"show": true, "checkup_id": "a", "ends_at": "2027-01-01T00:00Z", "text": "t", "url": "https://claude.ai/x", "link_text": "l"})),
            (200, json!({"show": false, "next_check_after_seconds": 9_999_999})),
            (500, json!({"show": true, "checkup_id": "a", "ends_at": "2027-01-01T00:00:00Z", "text": "t", "url": "https://claude.ai/x", "link_text": "l"})),
        ];
        for (status, body) in cases {
            let plan = ask_plan(&json!({}), ACCOUNT, Some(ORG), now, now).unwrap();
            let mut entry = answered(plan, &json!({}), ACCOUNT, Some(ORG), status, Some(&body), now);
            entry.insert("savedAt".into(), json!(now));
            assert_eq!(due_in(&root_with(Value::Object(entry), None), ACCOUNT, Some(ORG), now + 1, now + 1), None, "{status} {body}");
        }
        let plan = ask_plan(&json!({}), ACCOUNT, Some(ORG), now, now).unwrap();
        let hidden = answered(plan, &json!({}), ACCOUNT, Some(ORG), 200, Some(&json!({"show": false, "next_check_after_seconds": 9_999_999})), now);
        assert_eq!(hidden["waitMs"], json!(MAX_WAIT_MS), "a long wait is held to a week");
    }

    #[tokio::test]
    async fn the_shown_report_is_sent_once_more_after_a_503() {
        let (base, seen) = serve(vec![("503 Service Unavailable", "{}"), ("200 OK", "{}")]);
        let body = json!({"checkup_id": "spring-2026", "surface": "cli", "event_id": "e-1"});
        let path = format!("{PATH}/shown");
        let first = send(&base, reqwest::Method::POST, Some(&body), &path, Some("tok".into()), Some(ORG.into())).await;
        assert!(matches!(first, Ok((503, _))));
        let second = send(&base, reqwest::Method::POST, Some(&body), &path, Some("tok".into()), Some(ORG.into())).await;
        assert!(matches!(second, Ok((200, _))));
        let request = seen.recv().unwrap();
        assert!(request.starts_with("POST /v1/privacy-consents/checkup/shown HTTP/1.1"));
        assert!(request.ends_with(r#"{"checkup_id":"spring-2026","surface":"cli","event_id":"e-1"}"#));
        assert_eq!(send(&base, reqwest::Method::GET, None, PATH, None, Some(ORG.into())).await, Err(Unanswered::NotSent));
    }
}
