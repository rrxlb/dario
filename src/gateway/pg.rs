use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

#[derive(Clone, Debug)]
pub struct PgError {
    pub code: Option<String>,
    pub message: String,
    pub invalid_url: bool,
}

impl PgError {
    fn new(message: impl Into<String>) -> Self {
        PgError { code: None, message: message.into(), invalid_url: false }
    }
}

impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SslMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub database: String,
    pub ssl: SslMode,
    pub connect_timeout: Duration,
    pub max: usize,
}

fn percent_decode(text: &str) -> Result<String, PgError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = text.get(index + 1..index + 3).ok_or_else(|| PgError { invalid_url: true, ..PgError::new("URI malformed") })?;
            let byte = u8::from_str_radix(hex, 16).map_err(|_| PgError { invalid_url: true, ..PgError::new("URI malformed") })?;
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| PgError { invalid_url: true, ..PgError::new("URI malformed") })
}

pub fn parse_url(url: &str, username: Option<&str>, password: Option<&str>, connect_timeout_seconds: f64, max: usize) -> Result<Config, PgError> {
    let invalid = |message: &str| PgError { invalid_url: true, ..PgError::new(message) };
    let rest = url.strip_prefix("postgresql://").or_else(|| url.strip_prefix("postgres://")).ok_or_else(|| invalid("Invalid URL"))?;
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(index) => (Some(&authority[..index]), &authority[index + 1..]),
        None => (None, authority),
    };
    if hostport.contains(',') {
        return Err(invalid("Invalid URL"));
    }
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(|| invalid("Invalid URL"))?;
        let port = rest[close + 1..].strip_prefix(':');
        (rest[..close].to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), Some(port)),
            None => (hostport.to_string(), None),
        }
    };
    let port = match port {
        Some("") | None => 5432,
        Some(text) => text.parse::<u16>().map_err(|_| invalid("Invalid URL"))?,
    };
    let (url_user, url_password) = match userinfo {
        Some(info) => match info.split_once(':') {
            Some((user, pass)) => (Some(percent_decode(user)?), Some(percent_decode(pass)?)),
            None => (Some(percent_decode(info)?), None),
        },
        None => (None, None),
    };
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, query.split('#').next().unwrap_or("")),
        None => (tail.split('#').next().unwrap_or(""), ""),
    };
    let mut ssl = SslMode::Prefer;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "sslmode" {
            ssl = match percent_decode(value)?.as_str() {
                "disable" => SslMode::Disable,
                "allow" | "prefer" => SslMode::Prefer,
                "require" => SslMode::Require,
                "verify-ca" => SslMode::VerifyCa,
                "verify-full" => SslMode::VerifyFull,
                _ => SslMode::Prefer,
            };
        }
    }
    let user = username.map(str::to_string).or(url_user).unwrap_or_else(|| std::env::var("USER").unwrap_or_else(|_| "postgres".into()));
    let database = match percent_decode(path.trim_start_matches('/'))? {
        name if name.is_empty() => user.clone(),
        name => name,
    };
    Ok(Config {
        host: if host.is_empty() { "localhost".into() } else { host },
        port,
        user,
        password: password.map(str::to_string).or(url_password),
        database,
        ssl,
        connect_timeout: Duration::from_secs_f64(connect_timeout_seconds.max(0.0)),
        max: max.max(1),
    })
}

#[derive(Clone, Debug)]
pub enum Param {
    Null,
    Text(String),
}

impl From<&str> for Param {
    fn from(text: &str) -> Self {
        Param::Text(text.to_string())
    }
}

impl From<String> for Param {
    fn from(text: String) -> Self {
        Param::Text(text)
    }
}

impl From<Option<String>> for Param {
    fn from(text: Option<String>) -> Self {
        text.map_or(Param::Null, Param::Text)
    }
}

impl From<i64> for Param {
    fn from(number: i64) -> Self {
        Param::Text(number.to_string())
    }
}

impl From<f64> for Param {
    fn from(number: f64) -> Self {
        Param::Text(super::js::number(number))
    }
}

impl From<bool> for Param {
    fn from(flag: bool) -> Self {
        Param::Text(if flag { "true" } else { "false" }.into())
    }
}

pub fn text_array(values: &[String]) -> Param {
    let items: Vec<String> = values.iter().map(|value| format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))).collect();
    Param::Text(format!("{{{}}}", items.join(",")))
}

#[derive(Clone, Debug, Default)]
pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

impl Rows {
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn get(&self, row: usize, column: &str) -> Option<&str> {
        let index = self.columns.iter().position(|name| name == column)?;
        self.rows.get(row)?.get(index)?.as_deref()
    }
}

trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

pub struct Conn {
    stream: Box<dyn Wire>,
    broken: bool,
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(kind);
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn cstr(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(text.as_bytes());
    out.push(0);
}

fn error_fields(body: &[u8]) -> PgError {
    let mut code = None;
    let mut text = String::new();
    for field in body.split(|byte| *byte == 0) {
        if field.is_empty() {
            continue;
        }
        let value = String::from_utf8_lossy(&field[1..]).to_string();
        match field[0] {
            b'C' => code = Some(value),
            b'M' => text = value,
            _ => {}
        }
    }
    PgError { code, message: text, invalid_url: false }
}

fn connect_error() -> PgError {
    PgError { code: Some("ERR_POSTGRES_CONNECTION_REFUSED".into()), ..PgError::new("Failed to connect") }
}

const CONNECTING: u8 = 0;
const STARTUP_SENT: u8 = 1;
const AUTHENTICATING: u8 = 2;
const SESSION_SETUP: u8 = 3;

fn duration_text(seconds: f64) -> String {
    let whole = |value: f64, unit: &str| if value.fract() == 0.0 { format!("{}{unit}", value as u64) } else { format!("{value:.1}{unit}") };
    if seconds >= 60.0 {
        whole(seconds / 60.0, "m")
    } else {
        whole(seconds, "s")
    }
}

#[derive(Debug)]
struct NoVerify(Arc<tokio_rustls::rustls::crypto::CryptoProvider>);

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error> {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        tokio_rustls::rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        tokio_rustls::rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_connector(mode: SslMode) -> tokio_rustls::TlsConnector {
    use tokio_rustls::rustls;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().expect("ring supports the default versions");
    let config = match mode {
        SslMode::VerifyCa | SslMode::VerifyFull => {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        _ => builder.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider))).with_no_client_auth(),
    };
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

impl Conn {
    pub async fn connect(config: &Config) -> Result<Conn, PgError> {
        let deadline = config.connect_timeout;
        let phase = std::sync::atomic::AtomicU8::new(CONNECTING);
        let attempt = async {
            let tcp = TcpStream::connect((config.host.as_str(), config.port)).await.map_err(|_| connect_error())?;
            let _ = tcp.set_nodelay(true);
            let mut stream: Box<dyn Wire> = Box::new(tcp);
            let closed = || PgError { code: Some("ERR_POSTGRES_CONNECTION_FAILED".into()), ..PgError::new("Connection closed before the connection was established") };
            if config.ssl != SslMode::Disable {
                let mut request = Vec::new();
                request.extend_from_slice(&8i32.to_be_bytes());
                request.extend_from_slice(&80877103i32.to_be_bytes());
                stream.write_all(&request).await.map_err(|_| closed())?;
                let mut answer = [0u8; 1];
                stream.read_exact(&mut answer).await.map_err(|_| closed())?;
                if answer[0] == b'S' {
                    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(config.host.clone()).map_err(|error| PgError::new(error.to_string()))?;
                    let tls = tls_connector(config.ssl).connect(name, stream).await.map_err(|error| PgError::new(format!("TLS handshake with {} failed: {error}", config.host)))?;
                    stream = Box::new(tls);
                } else if matches!(config.ssl, SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull) {
                    return Err(PgError::new("The server does not support SSL connections"));
                }
            }
            let mut conn = Conn { stream, broken: false };
            match conn.startup(config, &phase).await {
                Err(_) if conn.broken => Err(closed()),
                other => other,
            }?;
            Ok(conn)
        };
        match tokio::time::timeout(deadline, attempt).await {
            Ok(result) => result,
            Err(_) => {
                let stage = match phase.load(std::sync::atomic::Ordering::SeqCst) {
                    STARTUP_SENT => " (sent startup message, but never received response)",
                    AUTHENTICATING => " (during authentication)",
                    SESSION_SETUP => " (during session setup)",
                    _ => "",
                };
                Err(PgError { code: Some("ERR_POSTGRES_CONNECTION_TIMEOUT".into()), ..PgError::new(format!("Connection timeout after {}{stage}", duration_text(deadline.as_secs_f64()))) })
            }
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), PgError> {
        if let Err(error) = self.stream.write_all(bytes).await {
            self.broken = true;
            return Err(PgError::new(format!("Connection closed: {error}")));
        }
        self.stream.flush().await.map_err(|error| {
            self.broken = true;
            PgError::new(format!("Connection closed: {error}"))
        })
    }

    async fn receive(&mut self) -> Result<(u8, Vec<u8>), PgError> {
        let mut head = [0u8; 5];
        if self.stream.read_exact(&mut head).await.is_err() {
            self.broken = true;
            return Err(PgError::new("Connection closed"));
        }
        let length = i32::from_be_bytes([head[1], head[2], head[3], head[4]]).max(4) as usize - 4;
        let mut body = vec![0u8; length];
        if self.stream.read_exact(&mut body).await.is_err() {
            self.broken = true;
            return Err(PgError::new("Connection closed"));
        }
        Ok((head[0], body))
    }

    async fn startup(&mut self, config: &Config, phase: &std::sync::atomic::AtomicU8) -> Result<(), PgError> {
        let mut body = Vec::new();
        body.extend_from_slice(&196608i32.to_be_bytes());
        for (key, value) in [("user", config.user.as_str()), ("database", config.database.as_str()), ("client_encoding", "UTF8"), ("application_name", "claude-gateway")] {
            cstr(&mut body, key);
            cstr(&mut body, value);
        }
        body.push(0);
        let mut packet = ((body.len() + 4) as i32).to_be_bytes().to_vec();
        packet.extend_from_slice(&body);
        self.send(&packet).await?;
        phase.store(STARTUP_SENT, std::sync::atomic::Ordering::SeqCst);
        let mut scram: Option<Scram> = None;
        loop {
            let (kind, body) = self.receive().await?;
            match kind {
                b'R' => {
                    let code = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    phase.store(if code == 0 { SESSION_SETUP } else { AUTHENTICATING }, std::sync::atomic::Ordering::SeqCst);
                    let password = || config.password.clone().ok_or_else(|| PgError::new("password authentication failed: no password was given"));
                    match code {
                        0 => {}
                        3 => {
                            let mut out = Vec::new();
                            cstr(&mut out, &password()?);
                            self.send(&message(b'p', &out)).await?;
                        }
                        5 => {
                            let salt = &body[4..8];
                            let inner = hex(&md5(format!("{}{}", password()?, config.user).as_bytes()));
                            let mut salted = inner.into_bytes();
                            salted.extend_from_slice(salt);
                            let mut out = Vec::new();
                            cstr(&mut out, &format!("md5{}", hex(&md5(&salted))));
                            self.send(&message(b'p', &out)).await?;
                        }
                        10 => {
                            let mechanisms: Vec<String> = body[4..].split(|byte| *byte == 0).filter(|part| !part.is_empty()).map(|part| String::from_utf8_lossy(part).to_string()).collect();
                            if !mechanisms.iter().any(|name| name == "SCRAM-SHA-256") {
                                return Err(PgError::new(format!("unsupported SASL mechanisms: {}", mechanisms.join(", "))));
                            }
                            let state = Scram::new(password()?);
                            let first = state.client_first();
                            let mut out = Vec::new();
                            cstr(&mut out, "SCRAM-SHA-256");
                            out.extend_from_slice(&(first.len() as i32).to_be_bytes());
                            out.extend_from_slice(first.as_bytes());
                            self.send(&message(b'p', &out)).await?;
                            scram = Some(state);
                        }
                        11 => {
                            let state = scram.as_mut().ok_or_else(|| PgError::new("unexpected SASL continue"))?;
                            let final_message = state.client_final(&String::from_utf8_lossy(&body[4..]))?;
                            self.send(&message(b'p', final_message.as_bytes())).await?;
                        }
                        12 => {
                            let state = scram.as_ref().ok_or_else(|| PgError::new("unexpected SASL final"))?;
                            state.verify_server(&String::from_utf8_lossy(&body[4..]))?;
                        }
                        other => return Err(PgError::new(format!("unsupported authentication method {other}"))),
                    }
                }
                b'E' => return Err(error_fields(&body)),
                b'Z' => return Ok(()),
                _ => {}
            }
        }
    }

    pub async fn query(&mut self, sql: &str, params: &[Param]) -> Result<Rows, PgError> {
        let mut parse = Vec::new();
        cstr(&mut parse, "");
        cstr(&mut parse, sql);
        parse.extend_from_slice(&0i16.to_be_bytes());
        let mut bind = Vec::new();
        cstr(&mut bind, "");
        cstr(&mut bind, "");
        bind.extend_from_slice(&0i16.to_be_bytes());
        bind.extend_from_slice(&(params.len() as i16).to_be_bytes());
        for param in params {
            match param {
                Param::Null => bind.extend_from_slice(&(-1i32).to_be_bytes()),
                Param::Text(text) => {
                    bind.extend_from_slice(&(text.len() as i32).to_be_bytes());
                    bind.extend_from_slice(text.as_bytes());
                }
            }
        }
        bind.extend_from_slice(&0i16.to_be_bytes());
        let mut packet = message(b'P', &parse);
        packet.extend(message(b'B', &bind));
        packet.extend(message(b'D', b"P\0"));
        packet.extend(message(b'E', &[0, 0, 0, 0, 0]));
        packet.extend(message(b'S', &[]));
        self.send(&packet).await?;
        self.collect().await
    }

    pub async fn simple(&mut self, sql: &str) -> Result<Rows, PgError> {
        let mut body = Vec::new();
        cstr(&mut body, sql);
        self.send(&message(b'Q', &body)).await?;
        self.collect().await
    }

    async fn collect(&mut self) -> Result<Rows, PgError> {
        let mut rows = Rows::default();
        let mut failure = None;
        loop {
            let (kind, body) = self.receive().await?;
            match kind {
                b'T' => {
                    rows.columns.clear();
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut at = 2;
                    for _ in 0..count {
                        let end = at + body[at..].iter().position(|byte| *byte == 0).unwrap_or(0);
                        rows.columns.push(String::from_utf8_lossy(&body[at..end]).to_string());
                        at = end + 1 + 18;
                    }
                }
                b'D' => {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut at = 2;
                    let mut row = Vec::with_capacity(count);
                    for _ in 0..count {
                        let length = i32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
                        at += 4;
                        if length < 0 {
                            row.push(None);
                        } else {
                            let end = at + length as usize;
                            row.push(Some(String::from_utf8_lossy(&body[at..end]).to_string()));
                            at = end;
                        }
                    }
                    rows.rows.push(row);
                }
                b'E' => failure = Some(error_fields(&body)),
                b'Z' => {
                    return match failure {
                        Some(error) => Err(error),
                        None => Ok(rows),
                    };
                }
                _ => {}
            }
        }
    }

    async fn terminate(mut self) {
        let _ = self.send(&message(b'X', &[])).await;
    }
}

pub struct Pool {
    config: Config,
    idle: Mutex<Vec<Conn>>,
    slots: Arc<Semaphore>,
}

pub struct Reserved {
    conn: Option<Conn>,
    pool: Arc<Pool>,
    _permit: OwnedSemaphorePermit,
}

impl Reserved {
    pub async fn query(&mut self, sql: &str, params: &[Param]) -> Result<Rows, PgError> {
        self.conn.as_mut().expect("reserved connection").query(sql, params).await
    }

    pub async fn simple(&mut self, sql: &str) -> Result<Rows, PgError> {
        self.conn.as_mut().expect("reserved connection").simple(sql).await
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take().filter(|conn| !conn.broken) {
            if let Ok(mut idle) = self.pool.idle.try_lock() {
                idle.push(conn);
            }
        }
    }
}

impl Pool {
    pub fn new(config: Config) -> Arc<Pool> {
        let max = config.max;
        Arc::new(Pool { config, idle: Mutex::new(Vec::new()), slots: Arc::new(Semaphore::new(max)) })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub async fn reserve(self: &Arc<Self>) -> Result<Reserved, PgError> {
        let permit = self.slots.clone().acquire_owned().await.map_err(|_| PgError::new("Connection closed"))?;
        let idle = self.idle.lock().await.pop();
        let conn = match idle {
            Some(conn) => conn,
            None => Conn::connect(&self.config).await?,
        };
        Ok(Reserved { conn: Some(conn), pool: self.clone(), _permit: permit })
    }

    pub async fn query(self: &Arc<Self>, sql: &str, params: &[Param]) -> Result<Rows, PgError> {
        self.reserve().await?.query(sql, params).await
    }

    pub async fn begin<T, F>(self: &Arc<Self>, body: F) -> Result<T, PgError>
    where
        F: for<'a> FnOnce(&'a mut Reserved) -> futures_util::future::BoxFuture<'a, Result<T, PgError>>,
    {
        let mut conn = self.reserve().await?;
        conn.simple("BEGIN").await?;
        match body(&mut conn).await {
            Ok(value) => {
                conn.simple("COMMIT").await?;
                Ok(value)
            }
            Err(error) => {
                let _ = conn.simple("ROLLBACK").await;
                Err(error)
            }
        }
    }

    pub async fn close(&self) {
        let conns: Vec<Conn> = std::mem::take(&mut *self.idle.lock().await);
        for conn in conns {
            conn.terminate().await;
        }
        self.slots.close();
    }
}

struct Scram {
    password: String,
    nonce: String,
    first_bare: String,
    auth_message: String,
    salted: Vec<u8>,
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    ring::hmac::sign(&key, data).as_ref().to_vec()
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

impl Scram {
    fn new(password: String) -> Scram {
        use base64::Engine;
        let mut raw = [0u8; 18];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw).expect("system randomness");
        let nonce = b64().encode(raw);
        Scram { password, first_bare: format!("n=,r={nonce}"), nonce, auth_message: String::new(), salted: Vec::new() }
    }

    fn client_first(&self) -> String {
        format!("n,,{}", self.first_bare)
    }

    fn client_final(&mut self, server_first: &str) -> Result<String, PgError> {
        use base64::Engine;
        let field = |name: &str| server_first.split(',').find_map(|part| part.strip_prefix(name)).map(str::to_string);
        let nonce = field("r=").filter(|nonce| nonce.starts_with(&self.nonce)).ok_or_else(|| PgError::new("SCRAM: server nonce does not extend the client nonce"))?;
        let salt = b64().decode(field("s=").unwrap_or_default()).map_err(|_| PgError::new("SCRAM: bad salt"))?;
        let iterations = field("i=").and_then(|count| count.parse::<u32>().ok()).filter(|count| *count > 0).ok_or_else(|| PgError::new("SCRAM: bad iteration count"))?;
        let mut salted = [0u8; 32];
        ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, std::num::NonZeroU32::new(iterations).expect("checked above"), &salt, self.password.as_bytes(), &mut salted);
        self.salted = salted.to_vec();
        let client_key = hmac(&salted, b"Client Key");
        let stored_key = ring::digest::digest(&ring::digest::SHA256, &client_key);
        let without_proof = format!("c=biws,r={nonce}");
        self.auth_message = format!("{},{server_first},{without_proof}", self.first_bare);
        let signature = hmac(stored_key.as_ref(), self.auth_message.as_bytes());
        let proof: Vec<u8> = client_key.iter().zip(signature.iter()).map(|(a, b)| a ^ b).collect();
        Ok(format!("{without_proof},p={}", b64().encode(proof)))
    }

    fn verify_server(&self, server_final: &str) -> Result<(), PgError> {
        use base64::Engine;
        let given = server_final.split(',').find_map(|part| part.strip_prefix("v=")).ok_or_else(|| PgError::new("SCRAM: server sent no signature"))?;
        let server_key = hmac(&self.salted, b"Server Key");
        let expected = b64().encode(hmac(&server_key, self.auth_message.as_bytes()));
        if given == expected {
            Ok(())
        } else {
            Err(PgError::new("SCRAM: the server's signature does not match"))
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11,
        16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64).map(|index| ((index as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    let mut state: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut data = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());
    for block in data.chunks(64) {
        let words: Vec<u32> = block.chunks(4).map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]])).collect();
        let [mut a, mut b, mut c, mut d] = state;
        for index in 0..64 {
            let (f, g) = match index / 16 {
                0 => ((b & c) | (!b & d), index),
                1 => ((d & b) | (!d & c), (5 * index + 1) % 16),
                2 => (b ^ c ^ d, (3 * index + 5) % 16),
                _ => (c ^ (b | !d), (7 * index) % 16),
            };
            let rotated = a.wrapping_add(f).wrapping_add(k[index]).wrapping_add(words[g]).rotate_left(S[index]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(rotated);
        }
        state = [state[0].wrapping_add(a), state[1].wrapping_add(b), state[2].wrapping_add(c), state[3].wrapping_add(d)];
    }
    let mut out = [0u8; 16];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_rfc_1321_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"The quick brown fox jumps over the lazy dog")), "9e107d9d372bb6826bd81d3542a419d6");
    }

    #[test]
    fn scram_proof_matches_rfc_7677() {
        let mut state = Scram {
            password: "pencil".into(),
            nonce: "rOprNGfwEbeRWgbNEkqO".into(),
            first_bare: "n=user,r=rOprNGfwEbeRWgbNEkqO".into(),
            auth_message: String::new(),
            salted: Vec::new(),
        };
        let reply = state.client_final("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").unwrap();
        assert_eq!(reply, "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
        state.verify_server("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=").unwrap();
    }

    #[test]
    fn urls_name_one_host_and_the_store_fields_win() {
        let config = parse_url("postgres://app:p%40ss@db.internal:6543/gw?sslmode=require", Some("other"), None, 5.0, 5).unwrap();
        assert_eq!((config.host.as_str(), config.port, config.user.as_str(), config.password.as_deref(), config.database.as_str()), ("db.internal", 6543, "other", Some("p@ss"), "gw"));
        assert_eq!(config.ssl, SslMode::Require);
        assert!(parse_url("postgres://a,b/db", None, None, 5.0, 5).unwrap_err().invalid_url);
        assert!(parse_url("postgres://u:%zz@h/db", None, None, 5.0, 5).unwrap_err().invalid_url);
    }

    #[tokio::test]
    async fn connect_failures_read_as_bun_sql_words_them() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused_port = closed.local_addr().unwrap().port();
        drop(closed);
        // Windows can take several seconds to report a refused connection.
        let refused = Conn::connect(&parse_url(&format!("postgres://u@127.0.0.1:{refused_port}/gw?sslmode=disable"), None, None, 10.0, 1).unwrap()).await.err().unwrap();
        assert_eq!((refused.message.as_str(), refused.code.as_deref()), ("Failed to connect", Some("ERR_POSTGRES_CONNECTION_REFUSED")));
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        let held = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = silent.accept().await {
                open.push(socket);
            }
        });
        let timed_out = Conn::connect(&parse_url(&format!("postgres://u@127.0.0.1:{silent_port}/gw?sslmode=disable"), None, None, 1.0, 1).unwrap()).await.err().unwrap();
        assert_eq!(timed_out.message, "Connection timeout after 1s (sent startup message, but never received response)");
        held.abort();
        let closer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closer_port = closer.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = closer.accept().await {
                drop(socket);
            }
        });
        let dropped = Conn::connect(&parse_url(&format!("postgres://u@127.0.0.1:{closer_port}/gw?sslmode=disable"), None, None, 1.0, 1).unwrap()).await.err().unwrap();
        assert_eq!(dropped.message, "Connection closed before the connection was established");
        assert_eq!((duration_text(60.0), duration_text(1.5)), ("1m".to_string(), "1.5s".to_string()));
    }
}
