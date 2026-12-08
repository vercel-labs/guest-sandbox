#![allow(missing_docs)]

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use local_sandbox_scb::proxy::{AsyncStream, BoxedAsyncStream};
use local_sandbox_scb::{CertAuthority, Clock, GrantStore, ScbError, ScbProxy, UpstreamDialer};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

struct FakeClock(AtomicI64);

impl FakeClock {
    fn new(ts: OffsetDateTime) -> Self {
        Self(AtomicI64::new(ts.unix_timestamp()))
    }

    fn advance(&self, sec: i64) {
        self.0.fetch_add(sec, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst))
            .expect("valid test unix timestamp")
    }
}

#[derive(Debug, Clone)]
struct RecordedUpstream {
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct MockUpstream {
    tls_addr: SocketAddr,
    plain_addr: SocketAddr,
    ca: Arc<CertAuthority>,
    recorded: Arc<Mutex<Vec<RecordedUpstream>>>,
    _tasks: Vec<JoinHandle<()>>,
}

impl MockUpstream {
    async fn start() -> Self {
        let ca = Arc::new(CertAuthority::generate().expect("upstream CA"));
        let recorded = Arc::new(Mutex::new(Vec::new()));

        let tls_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tls upstream");
        let tls_addr = tls_listener.local_addr().unwrap();

        let plain_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind plain upstream");
        let plain_addr = plain_listener.local_addr().unwrap();

        let tls_task = {
            let ca = ca.clone();
            let recorded = recorded.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = tls_listener.accept().await {
                    let ca = ca.clone();
                    let recorded = recorded.clone();
                    tokio::spawn(async move {
                        let Ok(start) = tokio_rustls::LazyConfigAcceptor::new(
                            rustls::server::Acceptor::default(),
                            tcp,
                        )
                        .await
                        else {
                            return;
                        };
                        let sni = start
                            .client_hello()
                            .server_name()
                            .unwrap_or("api.example.test")
                            .to_owned();
                        let Ok(cfg) = ca.server_config_for_host(&sni) else {
                            return;
                        };
                        let Ok(tls) = start.into_stream(cfg).await else {
                            return;
                        };
                        serve_mock_http(tls, recorded).await;
                    });
                }
            })
        };

        let plain_task = {
            let recorded = recorded.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = plain_listener.accept().await {
                    let recorded = recorded.clone();
                    tokio::spawn(async move {
                        serve_mock_http(tcp, recorded).await;
                    });
                }
            })
        };

        Self {
            tls_addr,
            plain_addr,
            ca,
            recorded,
            _tasks: vec![tls_task, plain_task],
        }
    }

    fn drain_recorded(&self) -> Vec<RecordedUpstream> {
        let mut guard = self.recorded.lock().unwrap();
        std::mem::take(&mut *guard)
    }
}

async fn serve_mock_http<S>(stream: S, recorded: Arc<Mutex<Vec<RecordedUpstream>>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req: Request<Incoming>| {
        let recorded = recorded.clone();
        async move {
            let target = req
                .uri()
                .path_and_query()
                .map_or_else(|| req.uri().path(), http::uri::PathAndQuery::as_str)
                .to_owned();
            let headers = req
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|val| (k.as_str().to_owned(), val.to_owned()))
                })
                .collect::<Vec<_>>();
            let body = req
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes().to_vec())
                .unwrap_or_default();

            recorded.lock().unwrap().push(RecordedUpstream {
                target,
                headers,
                body: body.clone(),
            });

            let mut resp = Response::new(Full::new(Bytes::from(body)));
            *resp.status_mut() = StatusCode::OK;
            Ok::<_, std::convert::Infallible>(resp)
        }
    });

    let _ = server_http1::Builder::new()
        .preserve_header_case(true)
        .keep_alive(true)
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

struct MockDialer {
    tls_addr: SocketAddr,
    plain_addr: SocketAddr,
    tls_config: Arc<rustls::ClientConfig>,
}

impl MockDialer {
    fn new(upstream: &MockUpstream) -> Self {
        let roots = upstream.ca.root_cert_store().expect("upstream roots");
        #[allow(deprecated)]
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            tls_addr: upstream.tls_addr,
            plain_addr: upstream.plain_addr,
            tls_config: Arc::new(cfg),
        }
    }
}

impl UpstreamDialer for MockDialer {
    fn dial_upstream<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            let addr = if is_tls {
                self.tls_addr
            } else {
                self.plain_addr
            };
            let tcp = TcpStream::connect(addr).await.map_err(|err| {
                ScbError::new(
                    local_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("mock upstream connect failed: {err}"),
                )
            })?;
            if !is_tls {
                return Ok(Box::new(tcp) as BoxedAsyncStream);
            }
            let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
                ScbError::new(
                    local_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("invalid server name '{host}': {err}"),
                )
            })?;
            let connector = TlsConnector::from(self.tls_config.clone());
            let tls = connector.connect(server_name, tcp).await.map_err(|err| {
                ScbError::new(
                    local_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("mock upstream TLS failed: {err}"),
                )
            })?;
            Ok(Box::new(tls) as BoxedAsyncStream)
        })
    }
}

#[derive(Debug, Deserialize)]
struct Fixture {
    id: String,
    name: String,
    #[serde(default)]
    grants: Vec<Value>,
    #[serde(default)]
    expect_admission_error: Option<ExpectedAdmissionError>,
    #[serde(default)]
    steps: Vec<Step>,
}

#[derive(Debug, Deserialize)]
struct ExpectedAdmissionError {
    code: String,
    #[serde(default)]
    missing_capabilities: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Step {
    action: String,
    #[serde(default)]
    grants: Vec<Value>,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    advance_sec: Option<i64>,
    #[serde(default)]
    scheme: Option<String>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    multi_headers: Vec<WireHeader>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    conn_id: Option<String>,
    #[serde(default)]
    keep_alive: Option<bool>,
    #[serde(default)]
    expect_connection_closed: Option<bool>,
    #[serde(default)]
    expect: Option<ExpectedResponse>,
    #[serde(default)]
    expect_admission_error: Option<ExpectedAdmissionError>,
}

#[derive(Debug, Deserialize)]
struct WireHeader {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct ExpectedResponse {
    client_status: u16,
    #[serde(default)]
    error_code: Option<String>,
    upstream_received: bool,
    #[serde(default)]
    upstream_target: Option<String>,
    #[serde(default)]
    upstream_headers: BTreeMap<String, String>,
    #[serde(default)]
    upstream_body: Option<String>,
}

fn resolve_fixture_grants(raw_grants: &[Value], now: OffsetDateTime) -> Vec<Value> {
    raw_grants
        .iter()
        .map(|g| {
            let Some(obj) = g.as_object() else {
                return g.clone();
            };
            let mut out: Map<String, Value> = obj.clone();
            if let Some(offset_val) = out.remove("expires_at_offset_sec") {
                if let Some(secs) = offset_val.as_i64() {
                    let ts = (now + Duration::seconds(secs))
                        .format(&Rfc3339)
                        .expect("rfc3339 format");
                    out.insert("expires_at".to_owned(), Value::String(ts));
                }
            }
            Value::Object(out)
        })
        .collect()
}

fn collect_fixture_secrets(grants: &[Value]) -> Vec<String> {
    let mut secrets = Vec::new();
    for g in grants {
        if let Some(bindings) = g.get("bindings").and_then(Value::as_object) {
            for b in bindings.values() {
                if let Some(val) = b
                    .get("secret")
                    .and_then(|s| s.get("value"))
                    .and_then(Value::as_str)
                {
                    if !val.is_empty() {
                        secrets.push(val.to_owned());
                    }
                }
            }
        }
    }
    secrets
}

fn assert_admission_error(err: &ScbError, expected: &ExpectedAdmissionError, ctx: &str) {
    assert_eq!(
        err.code.as_str(),
        expected.code,
        "{ctx}: wrong admission error code ({err})"
    );
    if !expected.missing_capabilities.is_empty() {
        assert_eq!(
            err.missing_capabilities, expected.missing_capabilities,
            "{ctx}: wrong missing_capabilities"
        );
    }
}

struct WireHttpResponse {
    status: u16,
    body: Vec<u8>,
}

async fn send_wire_request(
    conn: &mut BufReader<Box<dyn AsyncStream>>,
    step: &Step,
    host: &str,
) -> Result<WireHttpResponse, std::io::Error> {
    let method = step.method.as_deref().unwrap_or("GET");
    let target = step.target.as_deref().unwrap_or("/");
    let keep_alive = step.keep_alive.unwrap_or(false);
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in &step.headers {
        raw.push_str(k);
        raw.push_str(": ");
        raw.push_str(v);
        raw.push_str("\r\n");
    }
    for h in &step.multi_headers {
        raw.push_str(&h.name);
        raw.push_str(": ");
        raw.push_str(&h.value);
        raw.push_str("\r\n");
    }
    if !keep_alive {
        raw.push_str("Connection: close\r\n");
    }
    if let Some(b) = step.body.as_deref() {
        let _ = write!(raw, "Content-Length: {}\r\n", b.len());
    }
    raw.push_str("\r\n");
    if let Some(b) = step.body.as_deref() {
        raw.push_str(b);
    }

    conn.get_mut().write_all(raw.as_bytes()).await?;
    conn.get_mut().flush().await?;

    let mut status_line = String::new();
    let n = conn.read_line(&mut status_line).await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "connection closed by proxy",
        ));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("bad HTTP status line: {status_line:?}"),
            )
        })?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let bytes = conn.read_line(&mut line).await?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse().ok();
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body_bytes = if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        conn.read_exact(&mut buf).await?;
        buf
    } else if chunked {
        read_chunked_body(conn).await?
    } else if !keep_alive {
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };

    Ok(WireHttpResponse {
        status,
        body: body_bytes,
    })
}

async fn read_chunked_body(
    conn: &mut BufReader<Box<dyn AsyncStream>>,
) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = conn.read_line(&mut size_line).await?;
        if n == 0 {
            break;
        }
        let hex = size_line.trim().split(';').next().unwrap_or("");
        let size = usize::from_str_radix(hex, 16).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk length")
        })?;
        if size == 0 {
            let mut trailer = String::new();
            let _ = conn.read_line(&mut trailer).await?;
            break;
        }
        let mut chunk = vec![0u8; size];
        conn.read_exact(&mut chunk).await?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        conn.read_exact(&mut crlf).await?;
    }
    Ok(out)
}

async fn open_proxy_client_conn(
    scheme: &str,
    sni: Option<&str>,
    host: &str,
    tls_proxy_addr: SocketAddr,
    plain_proxy_addr: SocketAddr,
    client_tls_cfg: Arc<rustls::ClientConfig>,
) -> BufReader<Box<dyn AsyncStream>> {
    if scheme == "https" {
        let tcp = TcpStream::connect(tls_proxy_addr).await.unwrap();
        let sni_host = sni.unwrap_or(host);
        let server_name = ServerName::try_from(sni_host.to_owned()).unwrap();
        let tls = TlsConnector::from(client_tls_cfg)
            .connect(server_name, tcp)
            .await
            .expect("client TLS handshake with proxy");
        BufReader::new(Box::new(tls) as Box<dyn AsyncStream>)
    } else {
        let tcp = TcpStream::connect(plain_proxy_addr).await.unwrap();
        BufReader::new(Box::new(tcp) as Box<dyn AsyncStream>)
    }
}

struct FixtureContext {
    upstream: MockUpstream,
    proxy_tls_addr: SocketAddr,
    proxy_plain_addr: SocketAddr,
    client_tls_cfg: Arc<rustls::ClientConfig>,
    open_conns: HashMap<String, BufReader<Box<dyn AsyncStream>>>,
    known_secrets: Vec<String>,
}

async fn run_fixture(fixture: Fixture) {
    let upstream = MockUpstream::start().await;
    let base_time = OffsetDateTime::parse("2026-12-07T00:00:00Z", &Rfc3339).unwrap();
    let clock = Arc::new(FakeClock::new(base_time));
    let store = GrantStore::with_clock(clock.clone());
    let ca = Arc::new(CertAuthority::generate().expect("proxy CA"));
    let dialer = Arc::new(MockDialer::new(&upstream));
    let proxy = ScbProxy::new(store, ca.clone(), dialer);

    let proxy_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_tls_addr = proxy_tls_listener.local_addr().unwrap();
    let proxy_plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_plain_addr = proxy_plain_listener.local_addr().unwrap();

    let tls_accept_task = spawn_tls_accept(proxy.clone(), proxy_tls_listener);
    let plain_accept_task = spawn_plain_accept(proxy.clone(), proxy_plain_listener);

    let client_roots = ca.root_cert_store().unwrap();
    #[allow(deprecated)]
    let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(client_roots)
    .with_no_client_auth();
    client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut fctx = FixtureContext {
        upstream,
        proxy_tls_addr,
        proxy_plain_addr,
        client_tls_cfg: Arc::new(client_tls_cfg),
        open_conns: HashMap::new(),
        known_secrets: collect_fixture_secrets(&fixture.grants),
    };

    if !fixture.grants.is_empty() {
        let resolved = resolve_fixture_grants(&fixture.grants, clock.now());
        let res = proxy.set_grants_json(&resolved).await;
        if let Some(expected_err) = &fixture.expect_admission_error {
            let err = res.expect_err(&format!("{}: expected initial admission error", fixture.id));
            assert_admission_error(&err, expected_err, &fixture.id);
        } else {
            res.unwrap_or_else(|e| panic!("{}: initial set_grants failed: {e}", fixture.id));
        }
    }

    for (step_idx, step) in fixture.steps.iter().enumerate() {
        let label = format!("{} ({}) step #{}", fixture.id, fixture.name, step_idx);
        match step.action.as_str() {
            "set_grants" => {
                fctx.known_secrets
                    .extend(collect_fixture_secrets(&step.grants));
                let resolved = resolve_fixture_grants(&step.grants, clock.now());
                let res = proxy.set_grants_json(&resolved).await;
                if let Some(expected_err) = &step.expect_admission_error {
                    let err = res.expect_err(&format!("{label}: expected admission error"));
                    assert_admission_error(&err, expected_err, &label);
                } else {
                    res.unwrap_or_else(|e| panic!("{label}: set_grants failed: {e}"));
                }
            }
            "revoke_grant" => {
                let gid = step
                    .grant_id
                    .as_deref()
                    .unwrap_or_else(|| panic!("{label}: revoke_grant missing grant_id"));
                assert!(proxy.revoke_grant(gid).await, "{label}: grant not found");
            }
            "advance_clock" => {
                let secs = step
                    .advance_sec
                    .unwrap_or_else(|| panic!("{label}: advance_clock missing advance_sec"));
                clock.advance(secs);
            }
            "request" => execute_request_step(&mut fctx, step, &label).await,
            other => panic!("{label}: unknown step action '{other}'"),
        }
    }

    tls_accept_task.abort();
    plain_accept_task.abort();
}

fn spawn_tls_accept(proxy: ScbProxy, listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let proxy = proxy.clone();
            tokio::spawn(async move {
                let _ = proxy.serve_intercepted_tls(tcp, None, Some(443)).await;
            });
        }
    })
}

fn spawn_plain_accept(proxy: ScbProxy, listener: TcpListener) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let proxy = proxy.clone();
            tokio::spawn(async move {
                let _ = proxy.serve_plain_http(tcp, Some(80)).await;
            });
        }
    })
}

async fn execute_request_step(fctx: &mut FixtureContext, step: &Step, label: &str) {
    let scheme = step.scheme.as_deref().unwrap_or("https");
    let host = step
        .host
        .as_deref()
        .unwrap_or_else(|| panic!("{label}: request missing host"));
    let keep_alive = step.keep_alive.unwrap_or(false);

    let mut temp_conn;
    let conn_ref = if let Some(cid) = step.conn_id.as_deref() {
        if !fctx.open_conns.contains_key(cid) {
            let c = open_proxy_client_conn(
                scheme,
                step.sni.as_deref(),
                host,
                fctx.proxy_tls_addr,
                fctx.proxy_plain_addr,
                fctx.client_tls_cfg.clone(),
            )
            .await;
            fctx.open_conns.insert(cid.to_owned(), c);
        }
        fctx.open_conns.get_mut(cid).unwrap()
    } else {
        temp_conn = Some(
            open_proxy_client_conn(
                scheme,
                step.sni.as_deref(),
                host,
                fctx.proxy_tls_addr,
                fctx.proxy_plain_addr,
                fctx.client_tls_cfg.clone(),
            )
            .await,
        );
        temp_conn.as_mut().unwrap()
    };

    let _ = fctx.upstream.drain_recorded();
    let resp_res = send_wire_request(conn_ref, step, host).await;

    if step.expect_connection_closed.unwrap_or(false) {
        assert!(
            resp_res.is_err(),
            "{label}: expected retired keep-alive connection to be closed"
        );
        if let Some(cid) = step.conn_id.as_deref() {
            fctx.open_conns.remove(cid);
        }
        assert!(
            fctx.upstream.drain_recorded().is_empty(),
            "{label}: upstream must not receive request on retired socket"
        );
        return;
    }

    let resp = resp_res.unwrap_or_else(|e| panic!("{label}: wire request failed: {e}"));
    if !keep_alive {
        if let Some(cid) = step.conn_id.as_deref() {
            fctx.open_conns.remove(cid);
        }
    }

    let exp = step
        .expect
        .as_ref()
        .unwrap_or_else(|| panic!("{label}: request missing expect"));
    assert_expected_response(fctx, &resp, exp, label);
}

fn assert_expected_response(
    fctx: &FixtureContext,
    resp: &WireHttpResponse,
    exp: &ExpectedResponse,
    label: &str,
) {
    assert_eq!(
        resp.status, exp.client_status,
        "{label}: client_status mismatch"
    );

    let body_str = String::from_utf8_lossy(&resp.body);
    if exp.client_status >= 400 {
        for sec in &fctx.known_secrets {
            assert!(
                !body_str.contains(sec),
                "{label}: proxy error response leaked a known secret: {body_str}"
            );
        }
    }

    if let Some(expected_code) = exp.error_code.as_deref() {
        let json_val: Value = serde_json::from_slice(&resp.body)
            .unwrap_or_else(|e| panic!("{label}: expected JSON error body, got '{body_str}': {e}"));
        let got_code = json_val
            .get("error_code")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert_eq!(got_code, expected_code, "{label}: error_code mismatch");
    }

    let recorded = fctx.upstream.drain_recorded();
    if exp.upstream_received {
        assert_eq!(
            recorded.len(),
            1,
            "{label}: expected 1 upstream request, got {}",
            recorded.len()
        );
        let up = &recorded[0];
        if let Some(exp_target) = exp.upstream_target.as_deref() {
            assert_eq!(up.target, exp_target, "{label}: upstream_target mismatch");
        }
        for (hdr_name, hdr_val) in &exp.upstream_headers {
            let matched_vals: Vec<&str> = up
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(hdr_name))
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(
                matched_vals,
                vec![hdr_val.as_str()],
                "{label}: upstream header '{hdr_name}' mismatch (all headers: {:?})",
                up.headers
            );
        }
        if let Some(exp_body) = exp.upstream_body.as_deref() {
            assert_eq!(
                String::from_utf8_lossy(&up.body),
                exp_body,
                "{label}: upstream_body mismatch"
            );
        }
    } else {
        assert!(
            recorded.is_empty(),
            "{label}: expected NO upstream request, got {recorded:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_v0_1_conformance_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/specs/conformance/v0.1");
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to open conformance dir {}: {e}", dir.display()))
        .map(|res| res.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    entries.sort();

    assert_eq!(
        entries.len(),
        21,
        "expected exactly 21 conformance vectors (SCB-01..SCB-21)"
    );

    for path in entries {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let fixture: Fixture = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        run_fixture(fixture).await;
    }
}
