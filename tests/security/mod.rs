//! End-to-end fixtures run only in the private profile created by network.py.
use super::{api_http_client, custom_headers_tests, Auth, Lane, SendError};
use crate::execution_policy;
use std::time::Duration;

mod properties;

#[tokio::test]
#[ignore = "requires the two loopback servers and temporary CA from tests/security/network.py"]
async fn isolated_transport() {
    let port = |name| std::env::var(name).unwrap().parse::<u16>().unwrap();
    let base = format!("https://127.0.0.1:{}", port("DARIO_TEST_SOURCE_PORT"));
    let foreign = format!("https://127.0.0.1:{}", port("DARIO_TEST_SINK_PORT"));
    let key = std::env::var("DARIO_TEST_MARKER").unwrap();
    assert!(key.starts_with("fixture-"));
    let body = "private fixture message";

    crate::security_settings::initialize().unwrap();
    execution_policy::initialize();
    crate::privacy::initialize();
    assert!(execution_policy::hardened());
    let work = std::env::current_dir().unwrap();
    let roots = std::slice::from_ref(&work);
    assert!(execution_policy::plugin_allowed("fixture", &work));
    assert!(execution_policy::file_refusal(&work.join("public.txt"), roots).is_none());
    assert!(execution_policy::file_refusal(&work.join(".ssh/id_ed25519"), roots).is_some());
    #[cfg(unix)]
    assert!(execution_policy::file_refusal(&work.join("outside-link"), roots).is_some());

    let mut client = custom_headers_tests::client(Lane::FirstParty);
    client.base_url = base.clone();
    {
        let mut credential = client.credential();
        credential.auth = Some(Auth::ApiKey(key));
        credential.profile_base_url = Some(base.clone());
        credential.check_origin(&client.lane, &base).unwrap();
        assert!(credential.check_origin(&client.lane, &foreign).is_err());
    }

    for keep_alive in [true, false] {
        client.http = api_http_client(keep_alive).unwrap();
        let request = |url: &str| {
            client
                .headers_retry(client.http.post(url), "5", 0, "close", true, None)
                .timeout(Duration::from_secs(5))
                .body(body)
        };
        // Even a pre-built request carrying the key must be refused before I/O.
        assert!(matches!(
            client.send(request(&foreign)).await,
            Err(SendError::Helper(_))
        ));
        for path in ["different-port", "downgrade"] {
            let response = client
                .send(request(&format!("{base}/{path}")))
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 307);
        }
    }
    assert!(crate::privacy::json(
        &foreign,
        crate::privacy::Purpose::Cloud,
        &serde_json::json!({"message":body})
    )
    .await
    .is_err());
}
