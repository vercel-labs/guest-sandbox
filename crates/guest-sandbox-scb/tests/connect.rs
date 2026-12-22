#![allow(missing_docs)]

use std::fs;
use std::future::Future;
use std::io::{BufRead as _, BufReader as StdBufReader};
use std::net::SocketAddr;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use guest_sandbox_scb::proxy::{AsyncStream, BoxedAsyncStream};
use guest_sandbox_scb::{
    CertAuthority, ConnectServer, DialPolicy, GrantStore, ScbError, ScbProxy, UpstreamDialer,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

const TEST_SECRET: &str = "scb_live_secret_token_do_not_leak_948271";
const TEST_PLACEHOLDER: &str = "scb_ph_v1_connecttestplaceholder0001";

fn temp_test_dir(tag: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("guest-sandbox-scb-connect-{tag}-"))
        .tempdir()
        .expect("create temp dir")
}

#[derive(Debug, Clone)]
struct RecordedUpstream {
    target: String,
    headers: Vec<(String, String)>,
}

struct MockUpstream {
    tls_addr: SocketAddr,
    plain_addr: SocketAddr,
    ca: Arc<CertAuthority>,
    recorded: Arc<Mutex<Vec<RecordedUpstream>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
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
                            .unwrap_or("127.0.0.1")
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
            tasks: vec![tls_task, plain_task],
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
            let _ = req.into_body().collect().await;

            recorded
                .lock()
                .unwrap()
                .push(RecordedUpstream { target, headers });

            let mut resp = Response::new(Full::new(Bytes::from_static(b"ok")));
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
        port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            let addr = if is_tls || port == 443 || port == self.tls_addr.port() {
                self.tls_addr
            } else {
                self.plain_addr
            };
            let tcp = TcpStream::connect(addr).await.map_err(|err| {
                ScbError::new(
                    guest_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("mock upstream connect failed: {err}"),
                )
            })?;
            if !is_tls {
                return Ok(Box::new(tcp) as BoxedAsyncStream);
            }
            let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
                ScbError::new(
                    guest_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("invalid server name '{host}': {err}"),
                )
            })?;
            let connector = TlsConnector::from(self.tls_config.clone());
            let tls = connector.connect(server_name, tcp).await.map_err(|err| {
                ScbError::new(
                    guest_sandbox_scb::ErrorCode::UpstreamFailed,
                    format!("mock upstream TLS failed: {err}"),
                )
            })?;
            Ok(Box::new(tls) as BoxedAsyncStream)
        })
    }
}

fn bearer_grant(grant_id: &str, host: &str, port: u16) -> Value {
    json!({
        "spec_version": "0.1",
        "grant_id": grant_id,
        "expires_at": "2099-01-01T00:00:00Z",
        "mode": "placeholder",
        "profile": {
            "spec_version": "0.1",
            "id": "github-api",
            "credentials": [{
                "id": "token",
                "placements": [{ "kind": "authorization", "scheme": "bearer" }]
            }],
            "endpoints": [{
                "host": host,
                "port": port,
                "rules": [{
                    "action": "allow",
                    "methods": ["GET"],
                    "paths": ["/v1/**"]
                }]
            }]
        },
        "bindings": {
            "token": {
                "placeholder": TEST_PLACEHOLDER,
                "secret": { "kind": "inline", "value": TEST_SECRET }
            }
        }
    })
}

fn tls_connector_for_roots(roots: rustls::RootCertStore) -> TlsConnector {
    #[allow(deprecated)]
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn read_http_head_and_body<S: AsyncStream>(stream: &mut S) -> (String, String) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).await.expect("read HTTP response");
        assert!(n > 0, "unexpected EOF before HTTP headers");
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut body = raw[header_end..].to_vec();

    let content_len = head
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                val.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    while body.len() < content_len {
        let n = stream.read(&mut buf).await.expect("read response body");
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    if content_len == 0 && !head.to_ascii_lowercase().contains("connection established") {
        // Drain until EOF when Content-Length is omitted on a closed connection.
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
    }
    (head, String::from_utf8_lossy(&body).into_owned())
}

async fn connect_tunnel_and_send_https(
    proxy_addr: SocketAddr,
    ca_roots: rustls::RootCertStore,
    connect_host: &str,
    connect_port: u16,
    http_host_header: &str,
    auth_header: &str,
) -> (String, String) {
    let mut tcp = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let connect_req = format!(
        "CONNECT {connect_host}:{connect_port} HTTP/1.1\r\nHost: {connect_host}:{connect_port}\r\n\r\n"
    );
    tcp.write_all(connect_req.as_bytes())
        .await
        .expect("write CONNECT");
    tcp.flush().await.expect("flush CONNECT");

    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = tcp.read(&mut byte).await.expect("read CONNECT response");
        assert!(n > 0, "EOF reading CONNECT response");
        head_buf.push(byte[0]);
        if head_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let connect_head = String::from_utf8_lossy(&head_buf);
    assert!(
        connect_head.starts_with("HTTP/1.1 200 Connection Established"),
        "expected 200 Connection Established, got: {connect_head}"
    );

    let connector = tls_connector_for_roots(ca_roots);
    let sni = ServerName::try_from(connect_host.to_owned()).expect("valid SNI/IP");
    let mut tls = connector.connect(sni, tcp).await.expect("TLS handshake");

    let req = format!(
        "GET /v1/user HTTP/1.1\r\nHost: {http_host_header}\r\nAuthorization: {auth_header}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .await
        .expect("write inner HTTPS request");
    tls.flush().await.expect("flush inner HTTPS request");

    read_http_head_and_body(&mut tls).await
}

async fn spawn_connect_server(
    grants: Vec<Value>,
    dial_policy: DialPolicy,
    dialer: Arc<dyn UpstreamDialer>,
) -> (SocketAddr, Arc<CertAuthority>, JoinHandle<()>) {
    let store = GrantStore::new();
    let ca = Arc::new(CertAuthority::generate().expect("proxy CA"));
    let proxy = ScbProxy::new(store, ca.clone(), dialer);
    proxy
        .set_grants_json(&grants)
        .await
        .expect("install grants");

    let server = ConnectServer::new(proxy, dial_policy).with_inspect_all(true);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind connect server");
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });
    (addr, ca, task)
}

#[tokio::test]
async fn connect_bearer_substitution_and_misbound_and_plaintext_refusal() {
    let upstream = MockUpstream::start().await;
    let dialer = Arc::new(MockDialer::new(&upstream));
    let mut policy = DialPolicy::allow_all_public();
    policy.allow_loopback = true;
    let (proxy_addr, ca, server_task) = spawn_connect_server(
        vec![bearer_grant("gr-connect", "api.example.test", 443)],
        policy,
        dialer,
    )
    .await;

    let roots = ca.root_cert_store().expect("proxy CA roots");

    // 1. Authorized CONNECT Bearer placeholder substitution.
    let (head, body) = connect_tunnel_and_send_https(
        proxy_addr,
        roots.clone(),
        "api.example.test",
        443,
        "api.example.test",
        &format!("Bearer {TEST_PLACEHOLDER}"),
    )
    .await;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "unexpected head: {head}"
    );
    assert_eq!(body, "ok");

    let recorded = upstream.drain_recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].target, "/v1/user");
    let auth_vals: Vec<&str> = recorded[0]
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(auth_vals, vec![format!("Bearer {TEST_SECRET}")]);

    // 2. Cross-host placeholder usage -> 403 scb_placeholder_misbound, zero upstream traffic, zero secret leak.
    let (misbound_head, misbound_body) = connect_tunnel_and_send_https(
        proxy_addr,
        roots,
        "other.example.test",
        443,
        "other.example.test",
        &format!("Bearer {TEST_PLACEHOLDER}"),
    )
    .await;
    assert!(
        misbound_head.starts_with("HTTP/1.1 403"),
        "expected 403, got: {misbound_head}"
    );
    assert!(
        misbound_head.contains("scb_placeholder_misbound"),
        "expected X-Scb-Error header, got: {misbound_head}"
    );
    let err_json: Value = serde_json::from_str(&misbound_body).expect("error JSON");
    assert_eq!(err_json["error"], "scb_placeholder_misbound");
    assert!(!misbound_head.contains(TEST_SECRET));
    assert!(!misbound_body.contains(TEST_SECRET));
    assert!(upstream.drain_recorded().is_empty());

    // 3. Plaintext HTTP proxy request -> 403 scb_plaintext_refused, zero upstream traffic, zero secret leak.
    for (target, host) in [
        ("http://api.example.test/v1/user", "api.example.test"),
        (
            "http://api.example.test:8080/v1/user",
            "api.example.test:8080",
        ),
    ] {
        let mut tcp = TcpStream::connect(proxy_addr)
            .await
            .expect("connect plain proxy");
        let plain_req = format!(
            "GET {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {TEST_PLACEHOLDER}\r\nConnection: close\r\n\r\n"
        );
        tcp.write_all(plain_req.as_bytes()).await.unwrap();
        tcp.flush().await.unwrap();

        let (plain_head, plain_body) = read_http_head_and_body(&mut tcp).await;
        assert!(
            plain_head.starts_with("HTTP/1.1 403"),
            "expected 403 for {target}, got: {plain_head}"
        );
        assert!(plain_head.contains("scb_plaintext_refused"));
        let plain_json: Value = serde_json::from_str(&plain_body).expect("plain error JSON");
        assert_eq!(plain_json["error"], "scb_plaintext_refused");
        assert!(!plain_head.contains(TEST_SECRET));
        assert!(!plain_body.contains(TEST_SECRET));
        assert!(upstream.drain_recorded().is_empty());
    }

    server_task.abort();
}

#[tokio::test]
async fn connect_rejects_malformed_authorities_and_dial_policy_ssrf() {
    let upstream = MockUpstream::start().await;
    let dialer = Arc::new(MockDialer::new(&upstream));
    // Public-only policy: loopback and link-local metadata MUST be denied on CONNECT.
    let policy = DialPolicy::allow_all_public();
    let (proxy_addr, _ca, server_task) = spawn_connect_server(vec![], policy, dialer).await;

    let malformed_cases = [
        "CONNECT api.example.test HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
        "CONNECT api.example.test:0 HTTP/1.1\r\nHost: api.example.test:0\r\n\r\n",
        "CONNECT user@api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
        "CONNECT api.example.test/v1:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
        "CONNECT *.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
        "CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\nContent-Length: 4\r\n\r\n",
        "CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\nTransfer-Encoding: chunked\r\n\r\n",
    ];
    for req in malformed_cases {
        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        tcp.write_all(req.as_bytes()).await.unwrap();
        tcp.flush().await.unwrap();
        let (head, _body) = read_http_head_and_body(&mut tcp).await;
        assert!(
            head.starts_with("HTTP/1.1 400"),
            "expected 400 for malformed CONNECT ({req:?}), got: {head}"
        );
    }

    // Mismatched Host header -> 403 scb_authority_mismatch.
    {
        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        tcp.write_all(
            b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: evil.example.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        tcp.flush().await.unwrap();
        let (head, body) = read_http_head_and_body(&mut tcp).await;
        assert!(head.starts_with("HTTP/1.1 403"));
        assert!(head.contains("scb_authority_mismatch"));
        let err_json: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(err_json["error"], "scb_authority_mismatch");
    }

    // DialPolicy SSRF refusals before 200 Connection Established.
    for target in [
        "127.0.0.1:443",
        "[::1]:443",
        "169.254.169.254:443",
        "198.18.0.1:443",
        "localhost:443",
    ] {
        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        tcp.write_all(req.as_bytes()).await.unwrap();
        tcp.flush().await.unwrap();
        let (head, body) = read_http_head_and_body(&mut tcp).await;
        assert!(
            head.starts_with("HTTP/1.1 403"),
            "expected 403 for SSRF CONNECT {target}, got: {head}"
        );
        let err_json: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(err_json["error"], "scb_endpoint_denied");
    }

    server_task.abort();
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_cli_serve(
    grants_path: &std::path::Path,
    ca_out_path: &std::path::Path,
    upstream_ca_path: &std::path::Path,
) -> (ChildGuard, SocketAddr, rustls::RootCertStore) {
    let bin_path = env!("CARGO_BIN_EXE_guest-sandbox-scb");
    let child = Command::new(bin_path)
        .arg("serve")
        .arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--grants")
        .arg(grants_path)
        .arg("--ca-out")
        .arg(ca_out_path)
        .arg("--allow-loopback")
        .arg("--inspect-all")
        .arg("--upstream-ca")
        .arg(upstream_ca_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn guest-sandbox-scb serve");

    let mut guard = ChildGuard(Some(child));
    let stdout = guard
        .0
        .as_mut()
        .unwrap()
        .stdout
        .take()
        .expect("piped stdout");
    let mut reader = StdBufReader::new(stdout);
    let mut diag_line = String::new();
    reader
        .read_line(&mut diag_line)
        .expect("read startup diagnostics line");

    assert!(
        !diag_line.contains(TEST_SECRET),
        "startup stdout leaked secret"
    );
    let diag: Value = serde_json::from_str(&diag_line).expect("parse startup diagnostics JSON");
    let listen_addr: SocketAddr = diag["listen_addr"]
        .as_str()
        .expect("listen_addr string")
        .parse()
        .expect("valid listen_addr");
    assert_eq!(
        diag["ca_pem_path"].as_str().unwrap(),
        ca_out_path.to_str().unwrap()
    );
    assert_eq!(diag["grant_summaries"].as_array().unwrap().len(), 1);
    assert_eq!(diag["grant_summaries"][0]["grant_id"], "gr-cli-e2e");

    let ca_pem_bytes = fs::read(ca_out_path).expect("read --ca-out");
    let ca_pem_text = String::from_utf8(ca_pem_bytes.clone()).unwrap();
    assert!(ca_pem_text.contains("BEGIN CERTIFICATE"));
    assert!(!ca_pem_text.contains("PRIVATE KEY"));
    assert!(!ca_pem_text.contains(TEST_SECRET));

    let mut roots = rustls::RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&ca_pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .expect("parse --ca-out certs");
    let (added, _) = roots.add_parsable_certificates(certs);
    assert_eq!(added, 1);

    (guard, listen_addr, roots)
}

#[tokio::test]
async fn cli_serve_e2e_loopback_tls_and_zero_secret_leakage() {
    let upstream = MockUpstream::start().await;
    let tmp = temp_test_dir("cli-e2e");
    let dir = tmp.path();

    let grants_path = dir.join("resolved-grants.json");
    let ca_out_path = dir.join("ca.pem");
    let upstream_ca_path = dir.join("upstream-ca.pem");

    let grants_json = serde_json::to_string_pretty(&vec![bearer_grant(
        "gr-cli-e2e",
        "127.0.0.1",
        upstream.tls_addr.port(),
    )])
    .unwrap();
    fs::write(&grants_path, grants_json).unwrap();
    fs::write(&upstream_ca_path, upstream.ca.ca_cert_pem()).unwrap();

    let (mut guard, listen_addr, roots) =
        spawn_cli_serve(&grants_path, &ca_out_path, &upstream_ca_path);

    // 1. Authorized CONNECT over loopback IP using PolicyAwareDialer.
    let tls_port = upstream.tls_addr.port();
    let host_port = format!("127.0.0.1:{tls_port}");
    let (head, body) = connect_tunnel_and_send_https(
        listen_addr,
        roots.clone(),
        "127.0.0.1",
        tls_port,
        &host_port,
        &format!("Bearer {TEST_PLACEHOLDER}"),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "got: {head}");
    assert_eq!(body, "ok");

    let recorded = upstream.drain_recorded();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("authorization")
            && v == &format!("Bearer {TEST_SECRET}")));

    // 2. Cross-host/port misbound -> 403 scb_placeholder_misbound.
    let wrong_port = upstream.plain_addr.port();
    let wrong_host_port = format!("127.0.0.1:{wrong_port}");
    let (mis_head, mis_body) = connect_tunnel_and_send_https(
        listen_addr,
        roots,
        "127.0.0.1",
        wrong_port,
        &wrong_host_port,
        &format!("Bearer {TEST_PLACEHOLDER}"),
    )
    .await;
    assert!(mis_head.starts_with("HTTP/1.1 403"));
    assert!(mis_head.contains("scb_placeholder_misbound"));
    assert!(!mis_head.contains(TEST_SECRET));
    assert!(!mis_body.contains(TEST_SECRET));
    assert!(upstream.drain_recorded().is_empty());

    // 3. Plaintext HTTP proxy -> 403 scb_plaintext_refused.
    let mut tcp = TcpStream::connect(listen_addr).await.unwrap();
    let plain_req = format!(
        "GET http://127.0.0.1:{tls_port}/v1/user HTTP/1.1\r\nHost: 127.0.0.1:{tls_port}\r\nAuthorization: Bearer {TEST_PLACEHOLDER}\r\nConnection: close\r\n\r\n"
    );
    tcp.write_all(plain_req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();
    let (plain_head, plain_body) = read_http_head_and_body(&mut tcp).await;
    assert!(plain_head.starts_with("HTTP/1.1 403"));
    assert!(plain_head.contains("scb_plaintext_refused"));
    assert!(!plain_head.contains(TEST_SECRET));
    assert!(!plain_body.contains(TEST_SECRET));
    assert!(upstream.drain_recorded().is_empty());

    let mut child = guard.0.take().unwrap();
    let _ = child.kill();
    let output = child.wait_with_output().expect("wait child");
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr_str.contains(TEST_SECRET),
        "stderr leaked secret: {stderr_str}"
    );
    drop(output);
}

#[tokio::test]
async fn plaintext_inject_grant_refused_403() {
    let upstream = MockUpstream::start().await;
    let dialer = Arc::new(MockDialer::new(&upstream));
    let mut policy = DialPolicy::allow_all_public();
    policy.allow_loopback = true;
    let inject_grant = json!({
        "spec_version": "0.1",
        "grant_id": "gr-inject-plain",
        "expires_at": "2099-01-01T00:00:00Z",
        "mode": "inject",
        "profile": {
            "spec_version": "0.1",
            "id": "inject-api",
            "credentials": [{
                "id": "token",
                "placements": [{ "kind": "authorization", "scheme": "bearer" }]
            }],
            "endpoints": [{
                "host": "api.example.test",
                "port": 80
            }]
        },
        "bindings": {
            "token": {
                "secret": { "kind": "inline", "value": TEST_SECRET }
            }
        }
    });
    let (proxy_addr, _ca, server_task) =
        spawn_connect_server(vec![inject_grant], policy, dialer).await;

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(
        b"GET http://api.example.test/v1/user HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    tcp.flush().await.unwrap();

    let (head, body) = read_http_head_and_body(&mut tcp).await;
    assert!(head.starts_with("HTTP/1.1 403"));
    assert!(head.contains("scb_plaintext_refused"));
    let err_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err_json["error"], "scb_plaintext_refused");
    assert!(!head.contains(TEST_SECRET));
    assert!(!body.contains(TEST_SECRET));
    assert!(upstream.drain_recorded().is_empty());

    server_task.abort();
}

#[tokio::test]
async fn connect_selective_stage_a_passthrough_preserves_upstream_tls() {
    let upstream = MockUpstream::start().await;
    let dialer = Arc::new(MockDialer::new(&upstream));
    let mut policy = DialPolicy::allow_all_public();
    policy.allow_loopback = true;

    let store = GrantStore::new();
    let proxy_ca = Arc::new(CertAuthority::generate().expect("proxy CA"));
    let proxy = ScbProxy::new(store, proxy_ca.clone(), dialer);
    // Bound only to `api.example.test:443`; `unpinned.example.test:443` MUST bypass proxy MITM.
    proxy
        .set_grants_json(&[bearer_grant("gr-stage-a", "api.example.test", 443)])
        .await
        .unwrap();

    // Default ConnectServer (`inspect_all == false`).
    let server = ConnectServer::new(proxy, policy);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });

    // Client trusts ONLY upstream CA (NOT proxy CA) -> fails if proxy wrongly MITMs.
    let upstream_roots = upstream.ca.root_cert_store().unwrap();
    let (head, body) = connect_tunnel_and_send_https(
        proxy_addr,
        upstream_roots,
        "unpinned.example.test",
        443,
        "unpinned.example.test",
        "Bearer benign-non-placeholder",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "got: {head}");
    assert_eq!(body, "ok");
    let recorded = upstream.drain_recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].target, "/v1/user");

    server_task.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cli_serve_resolves_env_authoring_grant_and_refuses_non_loopback_bind() {
    let upstream = MockUpstream::start().await;
    let tmp = temp_test_dir("cli-authoring");
    let dir = tmp.path();
    let grants_path = dir.join("authoring-grants.json");
    let ca_out_path = dir.join("ca.pem");
    let upstream_ca_path = dir.join("upstream-ca.pem");

    let env_name = format!("SCB_CONNECT_TEST_SECRET_{}", std::process::id());
    let tls_port = upstream.tls_addr.port();
    let authoring = json!([{
        "spec_version": "0.1",
        "grant_id": "gr-cli-env",
        "expires_at": "2099-01-01T00:00:00Z",
        "mode": "placeholder",
        "profile": {
            "spec_version": "0.1",
            "id": "env-api",
            "credentials": [{
                "id": "token",
                "env": ["DEMO_API_TOKEN"],
                "placements": [{ "kind": "authorization", "scheme": "bearer" }]
            }],
            "endpoints": [{
                "host": "127.0.0.1",
                "port": tls_port
            }]
        },
        "bindings": {
            "token": {
                "secret": { "kind": "ref", "uri": format!("env://{env_name}") }
            }
        }
    }]);
    fs::write(
        &grants_path,
        serde_json::to_string_pretty(&authoring).unwrap(),
    )
    .unwrap();
    fs::write(&upstream_ca_path, upstream.ca.ca_cert_pem()).unwrap();

    // Non-loopback bind without `--allow-non-loopback` must fail before binding.
    let bin_path = env!("CARGO_BIN_EXE_guest-sandbox-scb");
    let rejected = Command::new(bin_path)
        .arg("serve")
        .arg("--listen")
        .arg("0.0.0.0:0")
        .arg("--grants")
        .arg(&grants_path)
        .arg("--ca-out")
        .arg(&ca_out_path)
        .env(&env_name, TEST_SECRET)
        .output()
        .expect("run non-loopback check");
    assert!(!rejected.status.success());
    let rejected_err = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        rejected_err.contains("allow-non-loopback"),
        "{rejected_err}"
    );

    let child = Command::new(bin_path)
        .arg("serve")
        .arg("--listen")
        .arg("127.0.0.1:0")
        .arg("--grants")
        .arg(&grants_path)
        .arg("--ca-out")
        .arg(&ca_out_path)
        .arg("--allow-loopback")
        .arg("--upstream-ca")
        .arg(&upstream_ca_path)
        .env(&env_name, TEST_SECRET)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cli serve authoring");

    let mut guard = ChildGuard(Some(child));
    let stdout = guard.0.as_mut().unwrap().stdout.take().unwrap();
    let mut diag_line = String::new();
    StdBufReader::new(stdout).read_line(&mut diag_line).unwrap();
    assert!(!diag_line.contains(TEST_SECRET));
    let diag: Value = serde_json::from_str(&diag_line).unwrap();
    let listen_addr: SocketAddr = diag["listen_addr"].as_str().unwrap().parse().unwrap();
    let minted_ph = diag["env"]["DEMO_API_TOKEN"].as_str().unwrap().to_owned();
    assert!(minted_ph.starts_with("scb_ph_v1_"));
    assert_ne!(minted_ph, TEST_SECRET);

    let ca_pem_bytes = fs::read(&ca_out_path).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&ca_pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    roots.add_parsable_certificates(certs);

    let host_port = format!("127.0.0.1:{tls_port}");
    let (head, body) = connect_tunnel_and_send_https(
        listen_addr,
        roots,
        "127.0.0.1",
        tls_port,
        &host_port,
        &format!("Bearer {minted_ph}"),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "got: {head}");
    assert_eq!(body, "ok");

    let recorded = upstream.drain_recorded();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("authorization")
            && v == &format!("Bearer {TEST_SECRET}")));

    let mut child = guard.0.take().unwrap();
    let _ = child.kill();
    let _ = child.wait_with_output();
}

#[tokio::test]
async fn connect_passthrough_dial_failure_returns_error_before_200() {
    struct FailingDialer;
    impl UpstreamDialer for FailingDialer {
        fn dial_upstream<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _is_tls: bool,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
            Box::pin(async move {
                Err(ScbError::new(
                    guest_sandbox_scb::ErrorCode::EndpointDenied,
                    "blocked private destination",
                ))
            })
        }
    }

    let store = GrantStore::new();
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let proxy = ScbProxy::new(store, ca, Arc::new(FailingDialer));
    let server = ConnectServer::new(proxy, DialPolicy::allow_all_public());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    tcp.write_all(
        b"CONNECT unpinned.example.test:443 HTTP/1.1\r\nHost: unpinned.example.test:443\r\n\r\n",
    )
    .await
    .unwrap();
    let (head, body) = read_http_head_and_body(&mut tcp).await;
    assert!(head.starts_with("HTTP/1.1 403 Forbidden"), "got: {head}");
    assert!(body.contains("scb_endpoint_denied"));

    server_task.abort();
}
