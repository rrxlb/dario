use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use super::lane::{self, Bedrock, BedrockAuth, Lane};

static SETTLED: Mutex<Option<Vec<String>>> = Mutex::new(None);

const PAGE_LIMIT: Duration = Duration::from_secs(8);

pub(crate) fn settled() -> Option<Vec<String>> {
    SETTLED.lock().unwrap_or_else(|error| error.into_inner()).clone()
}

pub(crate) async fn settle(http: &reqwest::Client, lane: &Lane) {
    let Lane::Bedrock(bedrock, _) = lane else { return };
    let preferred = super::failures::bedrock_region_prefix(&bedrock.region);
    let own = region_default(&bedrock.region);
    let unchecked = || {
        if preferred != own {
            crate::skills::debug_log_at("WARN", &format!("ANTHROPIC_BEDROCK_REGION_PREFIX={preferred} is being applied without an availability check (inference-profile discovery is unavailable). If requests 400, ensure {preferred}.* cross-region inference profiles are enabled in this account, or unset the variable to fall back to {own}.*."));
        }
    };
    lane::refresh::prepare(lane).await;
    let result = match lane.refusal() {
        Some(refusal) => Err(refusal.text),
        None => list(http, &endpoint(bedrock), bedrock, lane.creds()).await,
    };
    match result {
        Ok(ids) => {
            if ids.is_empty() {
                unchecked();
            } else if preferred != own {
                // The built-in id falls back under the preferred prefix, so
                // only a listed profile can leave it.
                let elsewhere: Vec<&str> = crate::model_catalog::ENTRIES
                    .iter()
                    .filter(|entry| listed(&ids, entry.first_party, Some(&preferred)).is_some_and(|id| !id.starts_with(&format!("{preferred}."))))
                    .map(|entry| entry.first_party)
                    .collect();
                if !elsewhere.is_empty() {
                    crate::skills::debug_log_at("WARN", &format!("ANTHROPIC_BEDROCK_REGION_PREFIX={preferred}: {} model(s) resolved to a different prefix (no {preferred}.* profile in this account): {}. This is a preference, not a residency guarantee.", elsewhere.len(), elsewhere.join(", ")));
                }
            }
            *SETTLED.lock().unwrap_or_else(|error| error.into_inner()) = Some(ids);
        }
        Err(message) => {
            crate::skills::debug_log_at("ERROR", &format!("Failed to list Bedrock inference profiles, falling back to hardcoded models: {message}"));
            unchecked();
        }
    }
}

fn region_default(region: &str) -> &'static str {
    match () {
        _ if region.starts_with("us-gov-") => "us-gov",
        _ if region.starts_with("us-") => "us",
        _ if region.starts_with("eu-") => "eu",
        _ if region.starts_with("ap-") => "apac",
        _ => "global",
    }
}

pub(super) fn endpoint(bedrock: &Bedrock) -> String {
    std::env::var("ANTHROPIC_BEDROCK_BASE_URL").ok().filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("https://bedrock.{}.amazonaws.com", bedrock.region))
}

async fn list(http: &reqwest::Client, base: &str, bedrock: &Bedrock, creds: Option<lane::Creds>) -> Result<Vec<String>, String> {
    let address = format!("{}/inference-profiles", base.trim_end_matches('/'));
    let mut found = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let mut url = reqwest::Url::parse(&address).map_err(|error| error.to_string())?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(next) = &token {
                query.append_pair("nextToken", next);
            }
            query.append_pair("type", "SYSTEM_DEFINED");
        }
        let mut request = http.get(url.clone()).build().map_err(|error| error.to_string())?;
        match (&bedrock.auth, creds.as_ref()) {
            (BedrockAuth::Bearer(token), _) => {
                if let Ok(value) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
                    request.headers_mut().insert(reqwest::header::AUTHORIZATION, value);
                }
            }
            (_, Some(creds)) => sign(&mut request, creds, &bedrock.region),
            _ => {}
        }
        let response = tokio::time::timeout(PAGE_LIMIT, http.execute(request)).await
            .map_err(|_| "The operation was aborted due to timeout".to_string())?
            .map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        let kind = response.headers().get("x-amzn-errortype").and_then(|value| value.to_str().ok())
            .map(|value| value.split(':').next().unwrap_or(value).to_string());
        let text = tokio::time::timeout(PAGE_LIMIT, response.text()).await
            .map_err(|_| "The operation was aborted due to timeout".to_string())?
            .map_err(|error| error.to_string())?;
        let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if status >= 300 {
            let message = parsed.get("message").or_else(|| parsed.get("Message")).and_then(Value::as_str);
            return Err(message.map(str::to_string)
                .or(kind)
                .or_else(|| parsed.get("__type").and_then(Value::as_str).map(|kind| kind.rsplit('#').next().unwrap_or(kind).to_string()))
                .unwrap_or_else(|| "UnknownError".to_string()));
        }
        for summary in parsed.get("inferenceProfileSummaries").and_then(Value::as_array).into_iter().flatten() {
            if let Some(id) = summary.get("inferenceProfileId").and_then(Value::as_str).filter(|id| id.contains("anthropic")) {
                found.push(id.to_string());
            }
        }
        token = parsed.get("nextToken").and_then(Value::as_str).filter(|next| !next.is_empty()).map(str::to_string);
        if token.is_none() {
            return Ok(found);
        }
    }
}

fn sign(request: &mut reqwest::Request, creds: &lane::Creds, region: &str) {
    let url = request.url().clone();
    let headers = vec![("host".to_string(), lane::host_of(&url))];
    let path = format!("{}{}", url.path(), url.query().map(|query| format!("?{query}")).unwrap_or_default());
    let (authorization, date) = lane::sign(creds, region, "bedrock", "GET", &path, &headers, b"");
    let target = request.headers_mut();
    for (name, value) in [("authorization", authorization), ("x-amz-date", date), ("x-amz-content-sha256", lane::payload_hash(b""))] {
        if let Ok(value) = reqwest::header::HeaderValue::from_str(&value) {
            target.insert(reqwest::header::HeaderName::from_static(name), value);
        }
    }
    if let Some(token) = creds.session_token.as_deref() {
        if let Ok(value) = reqwest::header::HeaderValue::from_str(token) {
            target.insert(reqwest::header::HeaderName::from_static("x-amz-security-token"), value);
        }
    }
}

fn names(id: &str, needle: &str) -> bool {
    let mut from = 0;
    while let Some(at) = id.get(from..).and_then(|rest| rest.find(needle)).map(|at| from + at) {
        let rest = id[at + needle.len()..].as_bytes();
        let more = match rest {
            [digit, ..] if digit.is_ascii_digit() => true,
            [b'-', a, tail @ ..] if a.is_ascii_digit() => match tail {
                [b, after @ ..] if b.is_ascii_digit() => !after.first().is_some_and(u8::is_ascii_digit),
                _ => true,
            },
            _ => false,
        };
        if !more {
            return true;
        }
        from = at + 1;
    }
    false
}

pub(crate) fn listed<'a>(ids: &'a [String], needle: &str, prefix: Option<&str>) -> Option<&'a str> {
    prefix
        .and_then(|prefix| ids.iter().find(|id| id.starts_with(&format!("{prefix}.")) && names(id, needle)))
        .or_else(|| ids.iter().find(|id| names(id, needle)))
        .map(String::as_str)
}

pub(crate) fn tier_id(tier: usize, region: &str, profiles: Option<&[String]>) -> String {
    match crate::model_catalog::by_id(crate::onboarding::provider::TIER_DEFAULTS[tier]) {
        Some(entry) => super::failures::bedrock_catalog_id(entry, profiles, &super::failures::bedrock_region_prefix(region)),
        None => crate::onboarding::provider::bedrock_fallbacks(region)[tier].clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};

    #[test]
    fn a_profile_names_a_model_only_where_its_version_ends() {
        let ids: Vec<String> = [
            "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
            "eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
            "us.anthropic.claude-opus-4-1-20250805-v1:0",
            "global.anthropic.claude-opus-4-8-v1",
        ].map(String::from).to_vec();
        assert_eq!(listed(&ids, "anthropic.claude-sonnet-4-5-20250929", Some("eu")), Some("eu.anthropic.claude-sonnet-4-5-20250929-v1:0"));
        assert_eq!(listed(&ids, "anthropic.claude-sonnet-4-5-20250929", Some("apac")), Some("us.anthropic.claude-sonnet-4-5-20250929-v1:0"));
        assert_eq!(listed(&ids, "anthropic.claude-sonnet-4", Some("us")), None);
        assert_eq!(listed(&ids, "anthropic.claude-opus-4", None), None);
        assert_eq!(listed(&ids, "anthropic.claude-opus-4-8", Some("us")), Some("global.anthropic.claude-opus-4-8-v1"));
        assert!(names("x.claude-opus-4-123", "claude-opus-4"));
        assert!(!names("x.claude-opus-4-12", "claude-opus-4"));
        assert!(!names("x.claude-opus-45", "claude-opus-4"));
    }

    #[test]
    fn a_tier_routes_to_the_profile_the_account_lists() {
        if std::env::var_os("ANTHROPIC_BEDROCK_REGION_PREFIX").is_some() {
            return;
        }
        let ids: Vec<String> = ["global.anthropic.claude-sonnet-4-5-20250929-v1:0", "eu.anthropic.claude-haiku-4-5-20251001-v1:0"].map(String::from).to_vec();
        assert_eq!(tier_id(0, "eu-west-1", Some(&ids)), "global.anthropic.claude-sonnet-4-5-20250929-v1:0");
        assert_eq!(tier_id(2, "eu-west-1", Some(&ids)), "eu.anthropic.claude-haiku-4-5-20251001-v1:0");
        assert_eq!(tier_id(0, "eu-west-1", None), "eu.anthropic.claude-sonnet-4-5-20250929-v1:0");
        assert_eq!(tier_id(0, "eu-west-1", Some(&[])), "eu.anthropic.claude-sonnet-4-5-20250929-v1:0");
    }

    #[tokio::test]
    async fn bedrock_resolves_credentials_before_discovery_and_never_lists_anonymously_on_failure() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        const CHILD: &str = "CLAUDE_TEST_BEDROCK_DISCOVERY";
        if std::env::var_os(CHILD).is_none() {
            let home = std::env::temp_dir().join(format!("bedrock-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&home).unwrap();
            let output = crate::api::isolated_network_test()
                .args(["--exact", "api::bedrock_profiles::tests::bedrock_resolves_credentials_before_discovery_and_never_lists_anonymously_on_failure"])
                .current_dir(&home)
                .env("HOME", &home).env("USERPROFILE", &home).env("CLAUDE_CONFIG_DIR", &home)
                .env("AWS_SHARED_CREDENTIALS_FILE", home.join("credentials")).env("AWS_CONFIG_FILE", home.join("config"))
                .env("AWS_REGION", "us-east-1").env("CLAUDE_CODE_USE_BEDROCK", "1")
                .env(CHILD, "1").output().unwrap();
            std::fs::remove_dir_all(home).unwrap();
            assert!(output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            return;
        }

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::env::set_var("AWS_EC2_METADATA_SERVICE_ENDPOINT", &base);
        std::env::set_var("ANTHROPIC_BEDROCK_BASE_URL", &base);
        let lane = Lane::resolve("haiku");
        let http = reqwest::Client::new();
        let mut seen = Vec::new();
        let serve = async {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let mut stream = tokio::io::BufReader::new(socket);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    assert_ne!(stream.read_line(&mut request).await.unwrap(), 0);
                }
                let path = request.split_whitespace().nth(1).unwrap();
                seen.push(path.to_string());
                let (status, body) = match path {
                    "/latest/api/token" => {
                        assert!(request.starts_with("PUT ") && request.contains("x-aws-ec2-metadata-token-ttl-seconds: 21600"));
                        ("200 OK", "test-token")
                    }
                    "/latest/meta-data/iam/security-credentials/" => {
                        assert!(request.contains("x-aws-ec2-metadata-token: test-token"));
                        if seen.len() == 2 { ("404 Not Found", "") } else { ("200 OK", "test-role\n") }
                    }
                    "/latest/meta-data/iam/security-credentials/test-role" => {
                        assert!(request.contains("x-aws-ec2-metadata-token: test-token"));
                        ("200 OK", r#"{"AccessKeyId":"TESTKEY","SecretAccessKey":"dummy","Token":"test-session","Expiration":"2099-01-01T00:00:00Z"}"#)
                    }
                    "/inference-profiles?type=SYSTEM_DEFINED" => {
                        assert!(request.contains("Credential=TESTKEY/") && request.contains("x-amz-security-token: test-session"));
                        ("200 OK", r#"{"inferenceProfileSummaries":[{"inferenceProfileId":"us.anthropic.test"}]}"#)
                    }
                    _ => panic!("unexpected request {path}"),
                };
                let reply = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        };
        let discover = async {
            std::env::set_var("AWS_EC2_METADATA_DISABLED", "0");
            settle(&http, &lane).await;
            assert!(settled().is_none());
            std::env::set_var("AWS_EC2_METADATA_DISABLED", "false");
            let config = std::env::var_os("AWS_CONFIG_FILE").unwrap();
            std::fs::write(&config, "[default]\nsso_region=us-east-1\n").unwrap();
            settle(&http, &lane).await;
            assert!(settled().is_none());
            std::fs::remove_file(config).unwrap();
            settle(&http, &lane).await;
            assert!(settled().is_none());
            settle(&http, &lane).await;
            assert_eq!(settled().unwrap(), ["us.anthropic.test"]);
        };
        tokio::select! {
            _ = serve => unreachable!(),
            result = tokio::time::timeout(Duration::from_secs(5), discover) => result.unwrap(),
        }
        assert_eq!(seen, [
            "/latest/api/token", "/latest/meta-data/iam/security-credentials/",
            "/latest/api/token", "/latest/meta-data/iam/security-credentials/",
            "/latest/meta-data/iam/security-credentials/test-role", "/inference-profiles?type=SYSTEM_DEFINED",
        ]);
    }

    #[test]
    fn the_listing_walks_every_page_and_keeps_the_anthropic_profiles() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for page in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let mut authorization = String::new();
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() { break; }
                    if header.to_ascii_lowercase().starts_with("authorization:") { authorization = header.trim().to_string(); }
                }
                seen.push((line.trim().to_string(), authorization));
                let body = if page == 0 {
                    r#"{"inferenceProfileSummaries":[{"inferenceProfileId":"us.anthropic.claude-opus-4-8-v1"},{"inferenceProfileId":"us.meta.llama3"}],"nextToken":"t/2"}"#
                } else {
                    r#"{"inferenceProfileSummaries":[{"inferenceProfileId":"eu.anthropic.claude-sonnet-4-5-20250929-v1:0"}]}"#
                };
                write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
                let _ = stream.read(&mut [0; 1]);
            }
            seen
        });
        let creds = lane::Creds { access_key: "AKIDTEST".into(), secret_key: "secret".into(), session_token: None };
        let bedrock = Bedrock { region: "eu-west-1".into(), base_url: base.clone(), auth: BedrockAuth::Signed(creds.clone()) };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ids = runtime.block_on(list(&reqwest::Client::new(), &base, &bedrock, Some(creds))).unwrap();
        assert_eq!(ids, ["us.anthropic.claude-opus-4-8-v1", "eu.anthropic.claude-sonnet-4-5-20250929-v1:0"]);
        let seen = server.join().unwrap();
        assert_eq!(seen[0].0, "GET /inference-profiles?type=SYSTEM_DEFINED HTTP/1.1");
        assert_eq!(seen[1].0, "GET /inference-profiles?nextToken=t%2F2&type=SYSTEM_DEFINED HTTP/1.1");
        assert!(seen[0].1.contains("Credential=AKIDTEST/") && seen[0].1.contains("/eu-west-1/bedrock/aws4_request"), "{}", seen[0].1);
    }
}
