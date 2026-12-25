//! Black-box integration tests for `guest_sandbox_net::egress`.

#![allow(clippy::too_many_lines)]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use guest_sandbox_net::{
    egress::{
        check_outbound_address, classify, execute_passthrough, permits_address, plan_flow,
        plan_flow_with_services, plan_request, unambiguous_request_path,
        unambiguous_scoped_headers, ClassifyError, ConnectionRegistry, DialContext,
        EgressAuthority, EgressProxy, FlowClass, FlowCloser, LeafCert, Plan, ServiceConnections,
        ServiceContext, ServiceKey, Step, CA_PEM_FILE, CA_VALIDITY, LEAF_CACHE_LIMIT,
        LEAF_VALIDITY, REASON_ALLOW_ALL, REASON_HOST_NOT_ALLOWED, REASON_HOST_PASSTHROUGH,
        REASON_LOOPBACK_DENIED, REASON_MISSING_IDENTITY, REASON_NO_RULE_MATCHED,
        REASON_PLAINTEXT_TRANSFORM_REFUSE, REASON_RULE_INSPECTION, REASON_RULE_MATCHED,
        REASON_SERVICE_DENIED, REASON_SERVICE_FORWARD_REFUSED, REASON_SERVICE_POLICY_REQUIRED,
        REASON_SUBNET_ALLOWED, REASON_SUBNET_DENIED, REASON_UNCLASSIFIED, SERVICE_TLS_SERVER_NAME,
    },
    error::NetError,
    policy::{
        canonical_header_key, validate_service_specs, HostRule, PolicyMode, PolicySnapshot,
        PolicyStore, RequestFacts, ServiceSpec, ServiceStore,
    },
};
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use http::HeaderMap;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration as StdDuration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch");
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn must_policy(raw: &str) -> PolicySnapshot {
    let mut snapshot: PolicySnapshot = serde_json::from_str(raw).expect("decode policy");
    if snapshot.revision == 0 {
        snapshot.revision = 1;
    }
    let store = PolicyStore::new();
    store.apply(snapshot).expect("apply policy");
    store.current()
}

fn apply_policy_rev(store: &PolicyStore, raw: &str, revision: u64) -> PolicySnapshot {
    let mut snapshot: PolicySnapshot = serde_json::from_str(raw).expect("decode policy");
    snapshot.revision = revision;
    store.apply(snapshot).expect("apply policy");
    store.current()
}

fn guest_tls_connector(authority: &EgressAuthority) -> TlsConnector {
    let roots = authority.root_cert_store().expect("root cert store");
    #[allow(deprecated)]
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

fn issue_test_upstream_tls(hosts: &[&str]) -> (Arc<rustls::ServerConfig>, rustls::RootCertStore) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let leaf_params =
        CertificateParams::new(hosts.iter().map(|h| (*h).to_string()).collect::<Vec<_>>())
            .expect("leaf params");
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add ca root");

    #[allow(deprecated)]
    let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf_cert.der().clone(), ca_cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .expect("server config");

    (Arc::new(srv_cfg), roots)
}

fn issue_service_test_identity() -> (Arc<rustls::ServerConfig>, String) {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("service cert params");
    params.subject_alt_names = vec![SanType::DnsName(
        SERVICE_TLS_SERVER_NAME
            .try_into()
            .expect("valid service DNS SAN"),
    )];
    params.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    params.not_after = OffsetDateTime::now_utc() + Duration::hours(1);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("service key");
    let cert = params.self_signed(&key).expect("service self-signed");
    let der_b64 = BASE64.encode(cert.der());

    #[allow(deprecated)]
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .expect("service server config");

    (Arc::new(cfg), der_b64)
}

fn build_tls_client_hello(sni: Option<&str>, fragment_at: Option<usize>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(name) = sni {
        let name_bytes = name.as_bytes();
        let mut sni_list = Vec::new();
        let entry_len = u16::try_from(1 + 2 + name_bytes.len()).expect("entry len");
        sni_list.extend_from_slice(&entry_len.to_be_bytes());
        sni_list.push(0); // host_name
        sni_list.extend_from_slice(
            &u16::try_from(name_bytes.len())
                .expect("name len")
                .to_be_bytes(),
        );
        sni_list.extend_from_slice(name_bytes);

        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(
            &u16::try_from(sni_list.len())
                .expect("sni ext len")
                .to_be_bytes(),
        );
        exts.extend_from_slice(&sni_list);
    }

    let mut hello_body = Vec::new();
    hello_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    hello_body.extend_from_slice(&[0u8; 32]); // random
    hello_body.push(0); // session_id len
    hello_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
    hello_body.extend_from_slice(&[0x13, 0x01]);
    hello_body.push(1); // compression len
    hello_body.push(0); // null compression
    hello_body.extend_from_slice(&u16::try_from(exts.len()).expect("exts len").to_be_bytes());
    hello_body.extend_from_slice(&exts);

    let mut handshake = Vec::new();
    handshake.push(0x01); // ClientHello
    let hlen = hello_body.len();
    handshake.push(u8::try_from((hlen >> 16) & 0xff).expect("hlen hi"));
    handshake.push(u8::try_from((hlen >> 8) & 0xff).expect("hlen mid"));
    handshake.push(u8::try_from(hlen & 0xff).expect("hlen lo"));
    handshake.extend_from_slice(&hello_body);

    let chunks: Vec<&[u8]> = match fragment_at {
        Some(split) if split > 0 && split < handshake.len() => {
            vec![&handshake[..split], &handshake[split..]]
        }
        _ => vec![&handshake[..]],
    };

    let mut wire = Vec::new();
    for chunk in chunks {
        wire.push(0x16);
        wire.extend_from_slice(&[0x03, 0x01]);
        wire.extend_from_slice(&u16::try_from(chunk.len()).expect("rec len").to_be_bytes());
        wire.extend_from_slice(chunk);
    }
    wire
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    method: String,
    request_uri: String,
    decoded_path: String,
    host: String,
    raw_head: String,
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
}

impl CapturedRequest {
    fn header_get(&self, name: &str) -> Option<&str> {
        let key = canonical_header_key(name);
        self.headers
            .get(&key)
            .and_then(|vals| vals.first())
            .map(String::as_str)
    }
}

fn percent_decode_str(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                let byte = u8::try_from((hi << 4) | lo).expect("hex byte");
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Option<CapturedRequest> {
    let mut raw_head = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.ok()?;
        if n == 0 {
            return None;
        }
        raw_head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }

    let trimmed = raw_head.strip_suffix("\r\n\r\n")?;
    let mut lines = trimmed.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split(' ');
    let method = parts.next()?.to_owned();
    let request_uri = parts.next()?.to_owned();
    let _version = parts.next()?;

    let raw_path = request_uri
        .split_once('?')
        .map_or(request_uri.as_str(), |(p, _)| p);
    let decoded_path = percent_decode_str(raw_path);

    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut host = String::new();
    let mut content_length: usize = 0;
    for line in lines {
        let (k, v) = line.split_once(':')?;
        let val = v.trim().to_owned();
        if k.eq_ignore_ascii_case("host") {
            host.clone_from(&val);
        }
        if k.eq_ignore_ascii_case("content-length") {
            content_length = val.parse().unwrap_or(0);
        }
        headers
            .entry(canonical_header_key(k))
            .or_default()
            .push(val);
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await.ok()?;
    }

    Some(CapturedRequest {
        method,
        request_uri,
        decoded_path,
        host,
        raw_head,
        headers,
        body,
    })
}

async fn read_http_response<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut raw_head = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF reading response head",
            ));
        }
        raw_head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }

    let status_line = raw_head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid status line")
        })?;

    if (100..200).contains(&status) && status != 101 {
        return Ok((status, raw_head, Vec::new()));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in raw_head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size_line = String::new();
            reader.read_line(&mut size_line).await?;
            let hex = size_line.trim().split(';').next().unwrap_or("");
            let sz = usize::from_str_radix(hex, 16).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size")
            })?;
            if sz == 0 {
                let mut trailer = String::new();
                loop {
                    trailer.clear();
                    reader.read_line(&mut trailer).await?;
                    if trailer == "\r\n" || trailer.is_empty() {
                        break;
                    }
                }
                break;
            }
            let start = body.len();
            body.resize(start + sz, 0);
            reader.read_exact(&mut body[start..]).await?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
        }
    } else if let Some(len) = content_length {
        body.resize(len, 0);
        if len > 0 {
            reader.read_exact(&mut body).await?;
        }
    } else {
        reader.read_to_end(&mut body).await?;
    }

    Ok((status, raw_head, body))
}

struct MitmHarness {
    authority: Arc<EgressAuthority>,
    store: Arc<PolicyStore>,
    proxy: EgressProxy,
    requests_rx: Mutex<mpsc::UnboundedReceiver<CapturedRequest>>,
    dials: Arc<Mutex<Vec<String>>>,
    revision: Mutex<u64>,
    server_task: tokio::task::JoinHandle<()>,
}

impl Drop for MitmHarness {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

impl MitmHarness {
    async fn new(upstream_hosts: &[&str]) -> Self {
        Self::with_responder(upstream_hosts, |_req| {
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_string()
        })
        .await
    }

    async fn with_responder<F>(upstream_hosts: &[&str], respond: F) -> Self
    where
        F: Fn(&CapturedRequest) -> String + Send + Sync + 'static,
    {
        let (srv_cfg, roots) = issue_test_upstream_tls(upstream_hosts);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream tls");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = mpsc::unbounded_channel();
        let respond = Arc::new(respond);

        let server_task = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(srv_cfg);
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let tx = tx.clone();
                let respond = Arc::clone(&respond);
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let (rd, mut wr) = tokio::io::split(tls);
                    let mut reader = BufReader::new(rd);
                    while let Some(req) = read_http_request(&mut reader).await {
                        let resp = respond(&req);
                        let _ = tx.send(req);
                        if wr.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                        if wr.flush().await.is_err() {
                            break;
                        }
                        if resp.to_ascii_lowercase().contains("connection: close") {
                            break;
                        }
                    }
                });
            }
        });

        let authority = Arc::new(EgressAuthority::generate().expect("generate authority"));
        let store = Arc::new(PolicyStore::new());
        let connections = Arc::new(ConnectionRegistry::new());
        let mut proxy = EgressProxy::with_roots(
            Arc::clone(&store),
            Some(Arc::clone(&authority)),
            connections,
            roots,
        )
        .expect("egress proxy");
        let dials = Arc::new(Mutex::new(Vec::new()));
        let dials_rec = Arc::clone(&dials);
        proxy.use_dialer(Arc::new(move |_ctx, host, port| {
            dials_rec
                .lock()
                .expect("dials lock")
                .push(format!("{host}:{port}"));
            Box::pin(async move {
                let tcp = TcpStream::connect(addr)
                    .await
                    .map_err(|e| NetError::Backend(e.to_string()))?;
                Ok(Box::new(tcp) as BoxedAsyncStream)
            })
        }));

        Self {
            authority,
            store,
            proxy,
            requests_rx: Mutex::new(rx),
            dials,
            revision: Mutex::new(0),
            server_task,
        }
    }

    fn policy(&self, raw: &str) -> PolicySnapshot {
        let mut rev = self.revision.lock().expect("rev lock");
        *rev += 1;
        apply_policy_rev(&self.store, raw, *rev)
    }

    fn dials_seen(&self) -> Vec<String> {
        self.dials.lock().expect("dials lock").clone()
    }

    fn drain_requests(&self) -> Vec<CapturedRequest> {
        let mut rx = self.requests_rx.lock().expect("rx lock");
        let mut out = Vec::new();
        while let Ok(r) = rx.try_recv() {
            out.push(r);
        }
        out
    }

    fn last_request(&self) -> CapturedRequest {
        self.drain_requests()
            .pop()
            .expect("upstream received no request")
    }

    async fn intercept<F, Fut>(
        &self,
        snapshot: &PolicySnapshot,
        host: &str,
        destination: Option<IpAddr>,
        guest_fn: F,
    ) -> (Result<(), NetError>, Result<(), String>)
    where
        F: FnOnce(tokio_rustls::client::TlsStream<tokio::io::DuplexStream>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send,
    {
        let (client, mut proxy_side) = tokio::io::duplex(256 * 1024);
        let connector = guest_tls_connector(&self.authority);
        let server_name = ServerName::try_from(host.to_owned()).expect("server name");

        let guest_task = tokio::spawn(async move {
            let tls = connector
                .connect(server_name, client)
                .await
                .map_err(|e| format!("guest tls handshake: {e}"))?;
            guest_fn(tls).await
        });

        let class = classify(&mut proxy_side).await.expect("classify");
        let plan = plan_flow(snapshot, class.class, &class.host, destination, 443);
        assert_eq!(plan.step, Step::InterceptTls, "expected InterceptTls plan");

        let proxy = self.proxy.clone();
        let flow_res = proxy.execute(proxy_side, class, &plan).await;
        let guest_res = tokio::time::timeout(StdDuration::from_secs(10), guest_task)
            .await
            .expect("guest timeout")
            .expect("guest join");
        (flow_res, guest_res)
    }

    async fn run_one(
        &self,
        snapshot: &PolicySnapshot,
        host: &str,
        destination: Option<IpAddr>,
        raw_request: &str,
    ) -> Result<(u16, String), String> {
        let req_bytes = raw_request.as_bytes().to_vec();
        let captured = Arc::new(Mutex::new(None));
        let captured_wr = Arc::clone(&captured);

        let (flow_res, guest_res) = self
            .intercept(snapshot, host, destination, |mut tls| async move {
                tls.write_all(&req_bytes)
                    .await
                    .map_err(|e| format!("write request: {e}"))?;
                tls.flush().await.map_err(|e| format!("flush: {e}"))?;
                let mut reader = BufReader::new(tls);
                let (status, _head, body) = read_http_response(&mut reader)
                    .await
                    .map_err(|e| format!("read response: {e}"))?;
                let _ = reader.into_inner().shutdown().await;
                let body_str = String::from_utf8_lossy(&body).into_owned();
                *captured_wr.lock().expect("cap lock") = Some((status, body_str));
                Ok(())
            })
            .await;

        flow_res.map_err(|e| e.to_string())?;
        guest_res?;
        let out = captured
            .lock()
            .expect("cap lock")
            .take()
            .expect("captured response");
        Ok(out)
    }
}

// ===========================================================================
// 1. Egress CA persistence and leaf minting
// ===========================================================================

#[test]
fn test_authority_writes_only_the_public_certificate() {
    let authority = EgressAuthority::generate().expect("generate authority");
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join(CA_PEM_FILE);
    authority.write_public_pem(&path).expect("write public pem");

    let entries: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .collect::<Result<Vec<_>, _>>()
        .expect("entries");
    assert_eq!(entries.len(), 1, "authority published unexpected files");

    let meta = fs::metadata(&path).expect("stat");
    assert!(meta.is_file());
    #[cfg(unix)]
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let content = fs::read_to_string(&path).expect("read public pem");
    assert!(
        !content.contains("PRIVATE KEY"),
        "private key was written to disk"
    );
    assert_eq!(content, authority.ca_pem());
}

#[test]
fn test_authority_rejects_empty_host() {
    let authority = EgressAuthority::generate().expect("generate authority");
    assert!(
        authority.leaf("").is_err(),
        "empty host name should be rejected"
    );
    assert!(
        authority.write_public_pem(Path::new("")).is_err(),
        "empty certificate path should be rejected"
    );
}

#[test]
fn test_leaf_cache_reuses_and_separates_hosts() {
    let authority = EgressAuthority::generate().expect("generate authority");
    let first = authority.leaf("api.example.com").expect("first leaf");
    let second = authority.leaf("API.Example.com.").expect("second leaf");
    assert!(
        Arc::ptr_eq(&first, &second),
        "cached leaf certificate was not reused"
    );

    let other = authority.leaf("other.example.com").expect("other leaf");
    assert!(
        !Arc::ptr_eq(&first, &other),
        "distinct hosts shared a leaf certificate"
    );
    assert_eq!(authority.cached_leaves(), 2);
}

#[tokio::test]
async fn test_leaf_certificate_matches_host() {
    let authority = EgressAuthority::generate().expect("generate authority");
    let leaf = authority.leaf("api.example.com").expect("mint leaf");

    let (rem, parsed_leaf) = X509Certificate::from_der(leaf.cert_der.as_ref()).expect("parse leaf");
    assert!(rem.is_empty());

    let san_ext = parsed_leaf
        .subject_alternative_name()
        .expect("san ext")
        .expect("san present");
    let dns_names: Vec<&str> = san_ext
        .value
        .general_names
        .iter()
        .filter_map(|gn| match gn {
            GeneralName::DNSName(name) => Some(*name),
            _ => None,
        })
        .collect();
    assert_eq!(dns_names, vec!["api.example.com"]);

    let is_ca = parsed_leaf
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|bc| bc.value.ca);
    assert!(!is_ca, "leaf certificate must not be a CA");

    let (_, parsed_ca) = X509Certificate::from_der(authority.ca_der()).expect("parse ca");
    parsed_leaf
        .verify_signature(Some(parsed_ca.public_key()))
        .expect("leaf signed by egress CA");

    let remaining = leaf.not_after - OffsetDateTime::now_utc();
    assert!(
        remaining <= LEAF_VALIDITY,
        "leaf validity {remaining} exceeds {LEAF_VALIDITY}"
    );

    // End-to-end TLS handshake verification against authority's root store.
    let srv_cfg = authority
        .server_config_for_host("api.example.com")
        .expect("server config");
    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = guest_tls_connector(&authority);
    let (client, server) = tokio::io::duplex(16 * 1024);
    let sni = ServerName::try_from("api.example.com").expect("sni");
    let (srv_res, cli_res) = tokio::join!(acceptor.accept(server), connector.connect(sni, client));
    assert!(srv_res.is_ok(), "server TLS handshake failed");
    assert!(cli_res.is_ok(), "client TLS verification failed");
}

#[test]
fn test_leaf_cache_is_bounded() {
    let authority = EgressAuthority::generate().expect("generate authority");
    let first = authority.leaf("host-0.example.com").expect("mint host-0");
    let second = authority.leaf("host-1.example.com").expect("mint host-1");

    for index in 2..LEAF_CACHE_LIMIT {
        authority
            .leaf(&format!("host-{index}.example.com"))
            .expect("mint leaf");
    }
    assert_eq!(authority.cached_leaves(), LEAF_CACHE_LIMIT);

    // Touch host-0 so host-1 becomes the LRU victim.
    let touched = authority.leaf("host-0.example.com").expect("touch host-0");
    assert!(Arc::ptr_eq(&first, &touched));

    // Mint 64 more distinct hosts: cache stays bounded at 256, host-1 was evicted.
    for index in LEAF_CACHE_LIMIT..(LEAF_CACHE_LIMIT + 64) {
        authority
            .leaf(&format!("host-{index}.example.com"))
            .expect("mint overflow leaf");
    }
    assert_eq!(authority.cached_leaves(), LEAF_CACHE_LIMIT);

    let re_minted = authority
        .leaf("host-1.example.com")
        .expect("re-mint evicted host-1");
    assert!(
        !Arc::ptr_eq(&second, &re_minted),
        "LRU victim host-1 was not evicted"
    );
}

#[test]
fn test_leaf_minting_is_single_flight() {
    const WORKERS: usize = 32;
    let authority = Arc::new(EgressAuthority::generate().expect("generate authority"));

    let mut handles = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let auth = Arc::clone(&authority);
        handles.push(std::thread::spawn(move || {
            auth.leaf("api.example.com").expect("worker leaf")
        }));
    }
    let results: Vec<Arc<LeafCert>> = handles
        .into_iter()
        .map(|h| h.join().expect("worker join"))
        .collect();

    for (idx, cert) in results.iter().enumerate() {
        assert!(
            Arc::ptr_eq(cert, &results[0]),
            "worker {idx} minted a distinct leaf"
        );
    }
    assert_eq!(authority.cached_leaves(), 1);
}

#[test]
fn test_authority_outlives_the_longest_sandbox_session() {
    let authority = EgressAuthority::generate().expect("generate authority");
    let lifetime = authority.ca_not_after() - OffsetDateTime::now_utc();
    assert!(
        lifetime >= Duration::days(13),
        "authority lifetime {lifetime} is shorter than 13 days"
    );
    assert!(
        lifetime <= CA_VALIDITY,
        "authority lifetime {lifetime} exceeds {CA_VALIDITY}"
    );

    // Verify leaf NotAfter clamping against a CA expiring in 2 hours.
    let now = OffsetDateTime::now_utc();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params.not_before = now - Duration::minutes(5);
    ca_params.not_after = now + Duration::hours(2);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "short-ca");
    ca_params.distinguished_name = dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed");
    let short_ca = EgressAuthority::from_pem_parts(&ca_cert.pem(), &ca_key.serialize_pem())
        .expect("load short CA");

    let leaf = short_ca.leaf("api.example.com").expect("clamped leaf");
    assert_eq!(
        leaf.not_after,
        short_ca.ca_not_after(),
        "leaf NotAfter was not clamped to CA NotAfter"
    );
}

#[test]
fn test_expired_authority_refuses_leaves() {
    let authority = EgressAuthority::generate().expect("generate authority");
    let after_expiry = authority.ca_not_after() + Duration::minutes(1);
    assert!(
        authority.leaf_at("api.example.com", after_expiry).is_err(),
        "expired authority minted a leaf"
    );
    assert!(
        authority
            .leaf_at("api.example.com", authority.ca_not_after())
            .is_err(),
        "authority at exact NotAfter minted a leaf"
    );
}

#[tokio::test]
async fn test_load_or_create_cert_authority_persists_and_reloads() {
    let root = tempdir().expect("tempdir");
    let dir = root.path().join("ca-store");
    let keypair_path = dir.join("egress-ca-keypair.pem");

    let first = EgressAuthority::load_or_create_cert_authority(&keypair_path)
        .expect("create initial authority");
    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("read_dir")
        .collect::<Result<Vec<_>, _>>()
        .expect("entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].file_name(), "egress-ca-keypair.pem");

    let meta = fs::metadata(&keypair_path).expect("stat keypair");
    assert!(meta.is_file());
    #[cfg(unix)]
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let second =
        EgressAuthority::load_or_create_cert_authority(&keypair_path).expect("reload authority");
    assert_eq!(first.ca_pem(), second.ca_pem());
    assert_eq!(first.spki_sha256(), second.spki_sha256());

    // Leaf minted by the reloaded authority must verify against the original CA.
    let srv_cfg = second
        .server_config_for_host("api.example.com")
        .expect("reloaded server config");
    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = guest_tls_connector(&first);
    let (client, server) = tokio::io::duplex(16 * 1024);
    let sni = ServerName::try_from("api.example.com").expect("sni");
    let (srv_res, cli_res) = tokio::join!(acceptor.accept(server), connector.connect(sni, client));
    assert!(srv_res.is_ok());
    assert!(
        cli_res.is_ok(),
        "leaf from reloaded CA failed to verify against initial CA"
    );

    assert!(!second.ca_pem().contains("PRIVATE KEY"));
    let pub_dir = tempdir().expect("pub tempdir");
    let pub_path = pub_dir.path().join(CA_PEM_FILE);
    second
        .write_public_pem(&pub_path)
        .expect("write public pem");
    let pub_bytes = fs::read_to_string(&pub_path).expect("read public pem");
    assert!(!pub_bytes.contains("PRIVATE KEY"));
    assert_eq!(pub_bytes, first.ca_pem());
}

#[cfg(unix)]
#[test]
fn test_load_or_create_cert_authority_rejects_insecure_permissions() {
    let dir = tempdir().expect("tempdir");
    let keypair_path = dir.path().join("egress-ca-keypair.pem");
    EgressAuthority::load_or_create_cert_authority(&keypair_path).expect("create keypair");

    for perm in [0o644, 0o640, 0o604, 0o601, 0o660] {
        fs::set_permissions(&keypair_path, fs::Permissions::from_mode(perm)).expect("chmod");
        assert!(
            EgressAuthority::load_or_create_cert_authority(&keypair_path).is_err(),
            "accepted insecure mode {perm:#o}"
        );
    }
    for perm in [0o600, 0o400] {
        fs::set_permissions(&keypair_path, fs::Permissions::from_mode(perm)).expect("chmod");
        assert!(
            EgressAuthority::load_or_create_cert_authority(&keypair_path).is_ok(),
            "rejected owner-only mode {perm:#o}"
        );
    }
    let _ = fs::set_permissions(&keypair_path, fs::Permissions::from_mode(0o600));
}

#[cfg(unix)]
#[test]
fn test_load_or_create_cert_authority_rejects_symlink_and_invalid_files() {
    assert!(
        EgressAuthority::load_or_create_cert_authority(Path::new("")).is_err(),
        "empty keypair path was accepted"
    );

    let dir = tempdir().expect("tempdir");
    let real_path = dir.path().join("real.pem");
    let first = EgressAuthority::load_or_create_cert_authority(&real_path).expect("create real");

    // Symlink.
    let link_path = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&real_path, &link_path).expect("symlink");
    assert!(
        EgressAuthority::load_or_create_cert_authority(&link_path).is_err(),
        "symlink keypair path was accepted"
    );

    // Directory.
    assert!(
        EgressAuthority::load_or_create_cert_authority(dir.path()).is_err(),
        "directory keypair path was accepted"
    );

    // Garbage PEM.
    let garbage_path = dir.path().join("garbage.pem");
    fs::write(&garbage_path, b"not pem").expect("write garbage");
    fs::set_permissions(&garbage_path, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        EgressAuthority::load_or_create_cert_authority(&garbage_path).is_err(),
        "garbage PEM was accepted"
    );

    // Cert-only (no private key).
    let cert_only_path = dir.path().join("cert-only.pem");
    fs::write(&cert_only_path, first.ca_pem()).expect("write cert-only");
    fs::set_permissions(&cert_only_path, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        EgressAuthority::load_or_create_cert_authority(&cert_only_path).is_err(),
        "cert-only file was accepted"
    );

    // Mismatched cert and private key.
    let other_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("other key");
    let mismatch_pem = format!("{}{}", first.ca_pem(), other_key.serialize_pem());
    let mismatch_path = dir.path().join("mismatch.pem");
    fs::write(&mismatch_path, mismatch_pem).expect("write mismatch");
    fs::set_permissions(&mismatch_path, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        EgressAuthority::load_or_create_cert_authority(&mismatch_path).is_err(),
        "mismatched cert/key pair was accepted"
    );

    // Expired CA cert + matching key.
    let now = OffsetDateTime::now_utc();
    let test_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("test key");
    let mut expired_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    expired_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    expired_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    expired_params.not_before = now - Duration::hours(2);
    expired_params.not_after = now - Duration::hours(1);
    let expired_cert = expired_params.self_signed(&test_key).expect("expired cert");
    let expired_path = dir.path().join("expired.pem");
    fs::write(
        &expired_path,
        format!("{}{}", expired_cert.pem(), test_key.serialize_pem()),
    )
    .expect("write expired");
    fs::set_permissions(&expired_path, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        EgressAuthority::load_or_create_cert_authority(&expired_path).is_err(),
        "expired CA keypair was accepted"
    );

    // Future-dated NotBefore CA cert + matching key.
    let mut future_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    future_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    future_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    future_params.not_before = now + Duration::hours(1);
    future_params.not_after = now + Duration::hours(2);
    let future_cert = future_params.self_signed(&test_key).expect("future cert");
    let future_path = dir.path().join("future.pem");
    fs::write(
        &future_path,
        format!("{}{}", future_cert.pem(), test_key.serialize_pem()),
    )
    .expect("write future");
    fs::set_permissions(&future_path, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        EgressAuthority::load_or_create_cert_authority(&future_path).is_err(),
        "future NotBefore CA keypair was accepted"
    );

    // Non-CA cert + matching key.
    let mut non_ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    non_ca_params.is_ca = IsCa::NoCa;
    non_ca_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    non_ca_params.not_before = now - Duration::hours(1);
    non_ca_params.not_after = now + Duration::hours(1);
    let non_ca_cert = non_ca_params.self_signed(&test_key).expect("non-ca cert");
    let non_ca_path = dir.path().join("non-ca.pem");
    fs::write(
        &non_ca_path,
        format!("{}{}", non_ca_cert.pem(), test_key.serialize_pem()),
    )
    .expect("write non-ca");
    fs::set_permissions(&non_ca_path, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        EgressAuthority::load_or_create_cert_authority(&non_ca_path).is_err(),
        "non-CA certificate was accepted"
    );
}

#[cfg(unix)]
#[test]
fn test_write_public_pem_refuses_symlink_without_modifying_target() {
    let authority = EgressAuthority::generate().expect("generate authority");
    let dir = tempdir().expect("tempdir");
    let target_path = dir.path().join("private-target.pem");
    let want_content = b"do-not-truncate-private-key";
    fs::write(&target_path, want_content).expect("write target");
    fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)).expect("chmod");

    let link_path = dir.path().join(CA_PEM_FILE);
    std::os::unix::fs::symlink(&target_path, &link_path).expect("symlink");

    assert!(
        authority.write_public_pem(&link_path).is_err(),
        "write_public_pem followed a pre-existing symlink"
    );
    let got = fs::read(&target_path).expect("read target");
    assert_eq!(got, want_content, "symlink target was modified");
}

#[test]
fn test_load_or_create_cert_authority_creates_and_syncs_nested_directories() {
    let base = tempdir().expect("tempdir");
    let deep_path = base
        .path()
        .join("level1")
        .join("level2")
        .join("level3")
        .join("egress-ca-keypair.pem");

    let first =
        EgressAuthority::load_or_create_cert_authority(&deep_path).expect("create in nested dirs");
    let second = EgressAuthority::load_or_create_cert_authority(&deep_path)
        .expect("reload from nested dirs");
    assert_eq!(first.spki_sha256(), second.spki_sha256());

    // Regular file in parent path must fail cleanly.
    let file_as_dir = base.path().join("not-a-dir");
    fs::write(&file_as_dir, b"x").expect("write file");
    #[cfg(unix)]
    fs::set_permissions(&file_as_dir, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(
        EgressAuthority::load_or_create_cert_authority(&file_as_dir.join("sub").join("ca.pem"))
            .is_err(),
        "succeeded when a parent component was a regular file"
    );
}

// ===========================================================================
// 2. Stage A protocol classification (TLS SNI and HTTP Host)
// ===========================================================================

#[tokio::test]
async fn test_classify_hides_malformed_request_line() {
    let request = b"GET /?token=secret HTTP/1.1 extra\r\nHost: api.github.com\r\n\r\n";
    let mut cursor = std::io::Cursor::new(&request[..]);

    let err = classify(&mut cursor)
        .await
        .expect_err("malformed request line was classified");
    assert_eq!(err, ClassifyError::HttpUnparseable);
    assert!(
        !err.to_string().contains("secret"),
        "classification error leaked the query: {err}"
    );
}

#[tokio::test]
async fn test_classify_fragmented_tls_client_hello() {
    let wire = build_tls_client_hello(Some("api.example.com"), Some(12));
    let mut cursor = std::io::Cursor::new(&wire[..]);
    let classified = classify(&mut cursor).await.expect("fragmented ClientHello");
    assert_eq!(classified.class, FlowClass::Tls);
    assert_eq!(classified.host, "api.example.com");
    assert_eq!(classified.prefix, wire);
}

#[tokio::test]
async fn test_classify_rejects_missing_sni() {
    let missing = build_tls_client_hello(None, None);
    let mut cursor = std::io::Cursor::new(&missing[..]);
    let err = classify(&mut cursor)
        .await
        .expect_err("missing SNI should fail");
    assert!(matches!(err, ClassifyError::Tls(_)));

    let invalid = build_tls_client_hello(Some("bad host/path"), None);
    let mut cursor = std::io::Cursor::new(&invalid[..]);
    let err = classify(&mut cursor)
        .await
        .expect_err("invalid SNI should fail");
    assert!(matches!(err, ClassifyError::Tls(_)));
}

#[tokio::test]
async fn test_classify_enforces_64kib_http_header_cap() {
    let mut raw = String::from("GET /big HTTP/1.1\r\nHost: api.example.com\r\n");
    let pad = "x".repeat(100);
    for i in 0..700 {
        use std::fmt::Write as _;
        let _ = write!(raw, "X-Pad-{i:04}: {pad}\r\n");
    }
    raw.push_str("\r\n");
    assert!(raw.len() > 64 * 1024);

    let mut cursor = std::io::Cursor::new(raw.as_bytes());
    let err = classify(&mut cursor)
        .await
        .expect_err("oversized header should fail");
    assert_eq!(err, ClassifyError::HttpUnparseable);
}

#[tokio::test]
async fn test_classify_rejects_connect_captures_http_prefix_and_unclassified() {
    let connect = b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n";
    let mut cursor = std::io::Cursor::new(&connect[..]);
    assert_eq!(
        classify(&mut cursor).await.expect_err("CONNECT rejected"),
        ClassifyError::HttpUnparseable
    );

    let http_with_body =
        b"POST /v1/models/a%2Fb?k=v HTTP/1.1\r\nHost: api.example.com:8443\r\nContent-Length: 4\r\n\r\nbody";
    let mut cursor = std::io::Cursor::new(&http_with_body[..]);
    let classified = classify(&mut cursor).await.expect("HTTP classified");
    assert_eq!(classified.class, FlowClass::Http);
    assert_eq!(classified.host, "api.example.com");
    assert_eq!(classified.prefix, http_with_body);
    let req = classified.http_request.expect("parsed HTTP request");
    assert_eq!(req.method, "POST");
    assert_eq!(req.raw_target, "/v1/models/a%2Fb?k=v");
    assert_eq!(req.body_overread, b"body");

    let ssh = b"SSH-2.0-OpenSSH_9.0\r\n";
    let mut cursor = std::io::Cursor::new(&ssh[..]);
    let classified = classify(&mut cursor).await.expect("unclassified");
    assert_eq!(classified.class, FlowClass::Unclassified);
    assert!(classified.host.is_empty());
    assert!(!classified.prefix.is_empty());
}

// ===========================================================================
// 3. Active connection registry, cancellation, and lease revocation
// ===========================================================================

struct NoopCloser;
impl FlowCloser for NoopCloser {
    fn close(&self) {}
}

struct BlockingCloser {
    started: Arc<(Mutex<bool>, Condvar)>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl FlowCloser for BlockingCloser {
    fn close(&self) {
        {
            let mut g = self.started.0.lock().expect("started lock");
            *g = true;
            self.started.1.notify_all();
        }
        let mut g = self.release.0.lock().expect("release lock");
        while !*g {
            g = self.release.1.wait(g).expect("release wait");
        }
    }
}

#[tokio::test]
async fn test_revoke_rejects_in_flight_dial() {
    let store = Arc::new(PolicyStore::new());
    let connections = Arc::new(ConnectionRegistry::new());
    let mut proxy =
        EgressProxy::new(Arc::clone(&store), None, Arc::clone(&connections)).expect("egress proxy");
    let snapshot = apply_policy_rev(
        &store,
        r#"{"mode":"allow_list","rules":[{"host":"api.example.com"}]}"#,
        2,
    );

    let (upstream, mut upstream_peer) = tokio::io::duplex(4096);
    let dial_started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let dial_canceled = Arc::new(Notify::new());

    let dial_started_tx = Arc::clone(&dial_started);
    let release_rx = Arc::clone(&release);
    let dial_canceled_tx = Arc::clone(&dial_canceled);
    let upstream_cell = Arc::new(Mutex::new(Some(upstream)));

    proxy.use_dialer(Arc::new(move |mut ctx: DialContext, _host, _port| {
        let dial_started_tx = Arc::clone(&dial_started_tx);
        let release_rx = Arc::clone(&release_rx);
        let dial_canceled_tx = Arc::clone(&dial_canceled_tx);
        let upstream_cell = Arc::clone(&upstream_cell);
        Box::pin(async move {
            tokio::spawn(async move {
                ctx.cancelled().await;
                dial_canceled_tx.notify_one();
            });
            dial_started_tx.notify_one();
            release_rx.notified().await;
            let stream = upstream_cell
                .lock()
                .expect("upstream cell")
                .take()
                .expect("single dial");
            Ok(Box::new(stream) as BoxedAsyncStream)
        })
    }));

    let (mut client, mut proxy_side) = tokio::io::duplex(4096);
    client
        .write_all(b"GET /repos HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .await
        .expect("write guest request");

    let classification = classify(&mut proxy_side).await.expect("classify");
    let plan = plan_flow(
        &snapshot,
        classification.class,
        &classification.host,
        None,
        80,
    );
    assert_eq!(plan.step, Step::PassthroughTcp);
    assert_eq!(plan.class, FlowClass::Http);

    let proxy_clone = proxy.clone();
    let flow_task =
        tokio::spawn(async move { proxy_clone.execute(proxy_side, classification, &plan).await });

    tokio::time::timeout(StdDuration::from_secs(2), dial_started.notified())
        .await
        .expect("upstream dial never started");

    apply_policy_rev(&store, r#"{"mode":"deny_all"}"#, 3);
    connections.revoke(3);
    release.notify_one();

    let flow_res = tokio::time::timeout(StdDuration::from_secs(2), flow_task)
        .await
        .expect("revoked flow did not finish")
        .expect("flow join");
    // In-flight cancelled dial either returns Ok(()) or Backend error, never splices bytes.
    let _ = flow_res;

    tokio::time::timeout(StdDuration::from_secs(2), dial_canceled.notified())
        .await
        .expect("revocation did not cancel the in-flight dial");

    drop(proxy);
    let mut buf = [0u8; 16];
    let up_n = tokio::time::timeout(StdDuration::from_secs(1), upstream_peer.read(&mut buf))
        .await
        .expect("upstream read timeout")
        .expect("upstream read");
    assert_eq!(up_n, 0, "revoked connection spliced bytes upstream");

    let cli_read = tokio::time::timeout(StdDuration::from_millis(100), client.read(&mut buf)).await;
    if let Ok(Ok(n)) = cli_read {
        assert_eq!(n, 0, "revoked connection wrote bytes to guest");
    }

    assert!(
        connections
            .add_for_revision(2, Arc::new(NoopCloser))
            .is_none(),
        "a revoked revision could still register a connection"
    );
}

#[test]
fn test_same_revision_revoke_waits_for_in_progress_close() {
    let connections = Arc::new(ConnectionRegistry::new());
    connections.revoke(1);

    let started = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let closer = Arc::new(BlockingCloser {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let _reg = connections
        .add_for_revision(1, closer)
        .expect("register closer for revision 1");

    let c1 = Arc::clone(&connections);
    let t1 = std::thread::spawn(move || c1.revoke(2));

    {
        let mut g = started.0.lock().expect("started lock");
        while !*g {
            g = started.1.wait(g).expect("started wait");
        }
    }

    let c2 = Arc::clone(&connections);
    let done2 = Arc::new(AtomicBool::new(false));
    let done2_flag = Arc::clone(&done2);
    let t2 = std::thread::spawn(move || {
        c2.revoke(2);
        done2_flag.store(true, Ordering::SeqCst);
    });

    std::thread::sleep(StdDuration::from_millis(50));
    assert!(
        !done2.load(Ordering::SeqCst),
        "same-revision revoke returned before prior flow closed"
    );

    {
        let mut g = release.0.lock().expect("release lock");
        *g = true;
        release.1.notify_all();
    }

    t1.join().expect("t1 join");
    t2.join().expect("t2 join");
    assert!(
        done2.load(Ordering::SeqCst),
        "same-revision revoke did not finish after flow closed"
    );
}

// ===========================================================================
// 4. Outbound address boundaries and SSRF defenses
// ===========================================================================

#[test]
fn test_non_public_destinations_need_explicit_authority() {
    for mode in [PolicyMode::AllowAll, PolicyMode::AllowList] {
        let snapshot = PolicySnapshot {
            mode,
            ..PolicySnapshot::default()
        };
        for ip_str in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.1.2",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "198.18.0.1",
            "fc00::1",
            "fe80::1",
        ] {
            let ip: IpAddr = ip_str.parse().expect("parse ip");
            assert!(
                !permits_address(&snapshot, ip),
                "{mode} wrongly admitted {ip_str}"
            );
        }
        for ip_str in [
            "1.1.1.1",
            "140.82.114.3",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            let ip: IpAddr = ip_str.parse().expect("parse ip");
            assert!(
                permits_address(&snapshot, ip),
                "{mode} wrongly refused {ip_str}"
            );
        }
    }

    let snapshot =
        must_policy(r#"{"mode":"allow_list","subnets":{"allow":["10.0.0.0/8","127.0.0.0/8"]}}"#);
    assert!(
        permits_address(&snapshot, "10.1.2.3".parse().expect("ip")),
        "explicit private service refused"
    );
    assert!(
        !permits_address(&snapshot, "127.0.0.1".parse().expect("ip")),
        "subnet allowed generic loopback"
    );
}

#[test]
fn test_credential_path_cannot_change_scope_at_upstream() {
    for path in [
        "/repos/../user",
        "/repos/%2e%2e/user",
        "/repos/%252e%252e/user",
        "/repos/a%2fb",
        "/repos/./a",
        "/repos/a%5cb",
        "/repos/..;/user",
        "/repos/..;x=1/user",
        "/repos/.;x=1/user",
        "/repos/..%3bx=1/user",
        "/repos/a%3fb",
        "/repos/a%23b",
        "/repos/a%0db",
        "/repos/a%7fb",
        "/repos/a%ZZ",
        "/repos/a%2",
    ] {
        assert!(
            !unambiguous_request_path(path),
            "ambiguous path admitted: {path}"
        );
    }
    for path in [
        "/repos/example/project/issues/1",
        "/repos/name%20with%20space",
        "/repos/items;sort=asc/1",
        "/",
    ] {
        assert!(
            unambiguous_request_path(path),
            "ordinary path refused: {path}"
        );
    }
}

#[test]
fn test_scoped_headers_reject_duplicates_and_connection_nomination() {
    let snapshot = must_policy(
        r#"{
            "mode": "allow_list",
            "rules": [{
                "host": "api.example.com",
                "rules": [{
                    "match": {"headers": {"X-Scope": "allowed"}},
                    "transform": [{"name": "Authorization", "value": "Bearer scoped"}]
                }]
            }]
        }"#,
    );
    let host_rule = &snapshot.rules[0];

    assert!(unambiguous_scoped_headers(
        host_rule,
        &[
            ("X-Scope".to_string(), "allowed".to_string()),
            ("X-Other".to_string(), "a".to_string()),
            ("X-Other".to_string(), "b".to_string()),
            ("Connection".to_string(), "close".to_string()),
        ],
    ));
    assert!(!unambiguous_scoped_headers(
        host_rule,
        &[
            ("X-Scope".to_string(), "allowed".to_string()),
            ("x-scope".to_string(), "forbidden".to_string()),
        ],
    ));
    assert!(!unambiguous_scoped_headers(
        host_rule,
        &[
            ("X-Scope".to_string(), "caf\u{00e9}".to_string()),
            ("X-Scope".to_string(), "allowed".to_string()),
        ],
    ));
    assert!(!unambiguous_scoped_headers(
        host_rule,
        &[
            ("X-Scope".to_string(), "allowed".to_string()),
            ("Connection".to_string(), "close, x-scope".to_string()),
        ],
    ));

    // A valid WebSocket handshake preserves `Upgrade` across `strip_hop_by_hop_vec_protected`,
    // so rules matching `Upgrade: websocket` must still accept `Connection: Upgrade`.
    let ws_snapshot = must_policy(
        r#"{
            "mode": "allow_list",
            "rules": [{
                "host": "api.example.com",
                "rules": [{
                    "match": {"headers": {"Upgrade": "websocket"}},
                    "transform": [{"name": "Authorization", "value": "Bearer ws-scoped"}]
                }]
            }]
        }"#,
    );
    assert!(unambiguous_scoped_headers(
        &ws_snapshot.rules[0],
        &[
            ("Connection".to_string(), "Upgrade".to_string()),
            ("Upgrade".to_string(), "websocket".to_string()),
        ],
    ));
}

// ===========================================================================
// 5. Flow planning and request rule evaluation
// ===========================================================================

#[test]
fn test_plan_flow() {
    struct Case<'a> {
        name: &'a str,
        policy_json: &'a str,
        class: FlowClass,
        host: &'a str,
        destination: Option<&'a str>,
        port: u16,
        want_step: Step,
        want_reason: &'a str,
        want_host: Option<&'a str>,
        want_dial: Option<&'a str>,
        want_rule: Option<usize>,
    }

    let transform_policy = r#"{
        "mode": "allow_list",
        "rules": [{"host": "api.example.com", "rules": [
            {"transform": [{"name": "Authorization", "value": "Bearer real"}]}
        ]}]
    }"#;
    let match_only_policy = r#"{
        "mode": "allow_list",
        "rules": [{"host": "api.example.com", "rules": [
            {"match": {"method": ["GET"]}}
        ]}]
    }"#;
    let removal_policy = r#"{
        "mode": "allow_list",
        "rules": [{"host": "api.example.com", "rules": [
            {"transform": [{"name": "authorization"}]}
        ]}]
    }"#;

    let cases = [
        Case {
            name: "allow_all passes TLS through",
            policy_json: r#"{"mode": "allow_all"}"#,
            class: FlowClass::Tls,
            host: "anywhere.example.com",
            destination: None,
            port: 443,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_ALLOW_ALL,
            want_host: None,
            want_dial: Some("anywhere.example.com"),
            want_rule: None,
        },
        Case {
            name: "allow_all passes unclassified traffic through",
            policy_json: r#"{"mode": "allow_all"}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: None,
            port: 0,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_ALLOW_ALL,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "deny_all rejects a named host",
            policy_json: r#"{"mode": "deny_all"}"#,
            class: FlowClass::Tls,
            host: "api.example.com",
            destination: None,
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_HOST_NOT_ALLOWED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "deny_all admits an explicitly allowed subnet",
            policy_json: r#"{"mode": "deny_all", "subnets": {"allow": ["10.0.0.0/8"]}}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: Some("10.1.2.3"),
            port: 0,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_SUBNET_ALLOWED,
            want_host: None,
            want_dial: Some("10.1.2.3"),
            want_rule: None,
        },
        Case {
            name: "deny_all rejects an unlisted subnet",
            policy_json: r#"{"mode": "deny_all", "subnets": {"allow": ["10.0.0.0/8"]}}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: Some("192.0.2.10"),
            port: 0,
            want_step: Step::Deny,
            want_reason: REASON_UNCLASSIFIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "allow_list wildcard passthrough",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "*.example.com"}]}"#,
            class: FlowClass::Tls,
            host: "a.b.example.com",
            destination: None,
            port: 443,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_HOST_PASSTHROUGH,
            want_host: None,
            want_dial: Some("a.b.example.com"),
            want_rule: None,
        },
        Case {
            name: "allow_list global wildcard passthrough",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "*"}]}"#,
            class: FlowClass::Tls,
            host: "anything.example.net",
            destination: None,
            port: 443,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_HOST_PASSTHROUGH,
            want_host: None,
            want_dial: Some("anything.example.net"),
            want_rule: None,
        },
        Case {
            name: "allow_list rejects an unlisted host",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}]}"#,
            class: FlowClass::Tls,
            host: "other.example.com",
            destination: None,
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_HOST_NOT_ALLOWED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "wildcard does not cover the bare suffix",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "*.example.com"}]}"#,
            class: FlowClass::Tls,
            host: "example.com",
            destination: None,
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_HOST_NOT_ALLOWED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "normalizes a mixed-case identity",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}]}"#,
            class: FlowClass::Tls,
            host: "API.Example.COM.",
            destination: None,
            port: 443,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_HOST_PASSTHROUGH,
            want_host: Some("api.example.com"),
            want_dial: Some("api.example.com"),
            want_rule: None,
        },
        Case {
            name: "subnet denial overrides an allowed host",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}], "subnets": {"deny": ["203.0.113.0/24"]}}"#,
            class: FlowClass::Tls,
            host: "api.example.com",
            destination: Some("203.0.113.9"),
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_SUBNET_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "subnet denial overrides a subnet allow",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}], "subnets": {"allow": ["10.0.0.0/8"], "deny": ["10.1.0.0/16"]}}"#,
            class: FlowClass::Tls,
            host: "api.example.com",
            destination: Some("10.1.2.3"),
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_SUBNET_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "unlisted host with an allowed subnet passes through",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}], "subnets": {"allow": ["10.0.0.0/8"]}}"#,
            class: FlowClass::Tls,
            host: "internal.example.com",
            destination: Some("10.9.9.9"),
            port: 443,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_SUBNET_ALLOWED,
            want_host: None,
            want_dial: Some("10.9.9.9"),
            want_rule: None,
        },
        Case {
            name: "plaintext subnet admission dials only the destination",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}], "subnets": {"allow": ["10.0.0.0/8"]}}"#,
            class: FlowClass::Http,
            host: "127.0.0.1",
            destination: Some("10.1.2.3"),
            port: 80,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_SUBNET_ALLOWED,
            want_host: None,
            want_dial: Some("10.1.2.3"),
            want_rule: None,
        },
        Case {
            name: "TLS subnet admission dials only the destination",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}], "subnets": {"allow": ["10.0.0.0/8"]}}"#,
            class: FlowClass::Tls,
            host: "evil.example",
            destination: Some("10.1.2.3"),
            port: 443,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_SUBNET_ALLOWED,
            want_host: None,
            want_dial: Some("10.1.2.3"),
            want_rule: None,
        },
        Case {
            name: "refuses a subnet-admitted loopback",
            policy_json: r#"{"mode": "deny_all", "subnets": {"allow": ["127.0.0.0/8", "::1/128", "0.0.0.0/8"]}}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: Some("127.0.0.1"),
            port: 0,
            want_step: Step::Deny,
            want_reason: REASON_LOOPBACK_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "refuses a subnet-admitted IPv6 loopback",
            policy_json: r#"{"mode": "deny_all", "subnets": {"allow": ["127.0.0.0/8", "::1/128", "0.0.0.0/8"]}}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: Some("::1"),
            port: 0,
            want_step: Step::Deny,
            want_reason: REASON_LOOPBACK_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "refuses a mapped subnet-admitted loopback",
            policy_json: r#"{"mode": "deny_all", "subnets": {"allow": ["127.0.0.0/8", "::1/128", "0.0.0.0/8"]}}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: Some("::ffff:127.0.0.1"),
            port: 0,
            want_step: Step::Deny,
            want_reason: REASON_LOOPBACK_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "refuses a subnet-admitted unspecified address",
            policy_json: r#"{"mode": "deny_all", "subnets": {"allow": ["127.0.0.0/8", "::1/128", "0.0.0.0/8"]}}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: Some("0.0.0.0"),
            port: 0,
            want_step: Step::Deny,
            want_reason: REASON_LOOPBACK_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "transform rule intercepts TLS",
            policy_json: transform_policy,
            class: FlowClass::Tls,
            host: "api.example.com",
            destination: None,
            port: 443,
            want_step: Step::InterceptTls,
            want_reason: REASON_RULE_INSPECTION,
            want_host: None,
            want_dial: Some("api.example.com"),
            want_rule: None,
        },
        Case {
            name: "match-only rule intercepts TLS",
            policy_json: match_only_policy,
            class: FlowClass::Tls,
            host: "api.example.com",
            destination: None,
            port: 443,
            want_step: Step::InterceptTls,
            want_reason: REASON_RULE_INSPECTION,
            want_host: None,
            want_dial: Some("api.example.com"),
            want_rule: None,
        },
        Case {
            name: "transform rule refuses plaintext HTTP",
            policy_json: transform_policy,
            class: FlowClass::Http,
            host: "api.example.com",
            destination: None,
            port: 80,
            want_step: Step::Deny,
            want_reason: REASON_PLAINTEXT_TRANSFORM_REFUSE,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "plaintext HTTP without rules passes through",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}]}"#,
            class: FlowClass::Http,
            host: "api.example.com",
            destination: None,
            port: 80,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_HOST_PASSTHROUGH,
            want_host: None,
            want_dial: Some("api.example.com"),
            want_rule: None,
        },
        Case {
            name: "plaintext HTTP with a match-only rule is refused",
            policy_json: match_only_policy,
            class: FlowClass::Http,
            host: "api.example.com",
            destination: None,
            port: 80,
            want_step: Step::Deny,
            want_reason: REASON_PLAINTEXT_TRANSFORM_REFUSE,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "plaintext HTTP with a header-removal rule is refused",
            policy_json: removal_policy,
            class: FlowClass::Http,
            host: "api.example.com",
            destination: None,
            port: 80,
            want_step: Step::Deny,
            want_reason: REASON_PLAINTEXT_TRANSFORM_REFUSE,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "TLS without SNI is denied",
            policy_json: r#"{"mode": "deny_all"}"#,
            class: FlowClass::Tls,
            host: "",
            destination: None,
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_MISSING_IDENTITY,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "opaque traffic without subnets is denied",
            policy_json: r#"{"mode": "allow_list", "rules": [{"host": "api.example.com"}]}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: None,
            port: 0,
            want_step: Step::Deny,
            want_reason: REASON_UNCLASSIFIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "prefers an exact host over the catch-all",
            policy_json: r#"{"mode": "allow_list", "rules": [
                {"host": "*"},
                {"host": "gateway.example.com", "rules": [
                    {"transform": [{"name": "Authorization", "value": "Bearer gw-token"}]}
                ]}
            ]}"#,
            class: FlowClass::Tls,
            host: "gateway.example.com",
            destination: None,
            port: 443,
            want_step: Step::InterceptTls,
            want_reason: REASON_RULE_INSPECTION,
            want_host: None,
            want_dial: Some("gateway.example.com"),
            want_rule: Some(1),
        },
        Case {
            name: "falls back to the catch-all rule",
            policy_json: r#"{"mode": "allow_list", "rules": [
                {"host": "*"},
                {"host": "gateway.example.com", "rules": [
                    {"transform": [{"name": "Authorization", "value": "Bearer gw-token"}]}
                ]}
            ]}"#,
            class: FlowClass::Tls,
            host: "example.com",
            destination: None,
            port: 443,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_HOST_PASSTHROUGH,
            want_host: None,
            want_dial: Some("example.com"),
            want_rule: Some(0),
        },
        Case {
            name: "allow_all denies a denied subnet",
            policy_json: r#"{"mode": "allow_all", "subnets": {"deny": ["10.1.0.0/16"]}}"#,
            class: FlowClass::Tls,
            host: "api.example.com",
            destination: Some("10.1.2.3"),
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_SUBNET_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "allow_all admits another destination",
            policy_json: r#"{"mode": "allow_all", "subnets": {"deny": ["10.1.0.0/16"]}}"#,
            class: FlowClass::Tls,
            host: "api.example.com",
            destination: Some("10.2.2.3"),
            port: 443,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_ALLOW_ALL,
            want_host: None,
            want_dial: Some("api.example.com"),
            want_rule: None,
        },
        Case {
            name: "allow_all denies the IPv4 link-local metadata range",
            policy_json: r#"{"mode": "allow_all"}"#,
            class: FlowClass::Tls,
            host: "metadata.example.com",
            destination: Some("169.254.169.254"),
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_SUBNET_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "allow_all denies the IPv6 link-local range",
            policy_json: r#"{"mode": "allow_all"}"#,
            class: FlowClass::Tls,
            host: "metadata.example.com",
            destination: Some("fe80::1"),
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_SUBNET_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "allow_all denies the IPv4 broadcast address",
            policy_json: r#"{"mode": "allow_all"}"#,
            class: FlowClass::Tls,
            host: "broadcast.example.com",
            destination: Some("255.255.255.255"),
            port: 443,
            want_step: Step::Deny,
            want_reason: REASON_SUBNET_DENIED,
            want_host: None,
            want_dial: Some(""),
            want_rule: None,
        },
        Case {
            name: "allow_list admits a CIDR-only policy",
            policy_json: r#"{"mode": "allow_list", "subnets": {"allow": ["10.0.0.0/8"]}}"#,
            class: FlowClass::Unclassified,
            host: "",
            destination: Some("10.1.2.3"),
            port: 0,
            want_step: Step::PassthroughTcp,
            want_reason: REASON_SUBNET_ALLOWED,
            want_host: None,
            want_dial: Some("10.1.2.3"),
            want_rule: None,
        },
    ];

    for tc in cases {
        let dest = tc
            .destination
            .map(|s| s.parse::<IpAddr>().expect("parse dest ip"));
        let plan = plan_flow(
            &must_policy(tc.policy_json),
            tc.class,
            tc.host,
            dest,
            tc.port,
        );
        assert_eq!(
            (plan.step, plan.reason),
            (tc.want_step, tc.want_reason),
            "case {:?}: got plan {plan}",
            tc.name
        );
        if plan.reason == REASON_HOST_NOT_ALLOWED {
            assert!(
                plan.rule_index.is_none(),
                "case {:?}: host_not_allowed carried rule_index",
                tc.name
            );
        }
        if let Some(want_host) = tc.want_host {
            assert_eq!(plan.host, want_host, "case {:?}", tc.name);
        }
        if let Some(want_dial) = tc.want_dial {
            assert_eq!(plan.dial_host, want_dial, "case {:?}", tc.name);
        }
        if let Some(want_rule) = tc.want_rule {
            assert_eq!(plan.rule_index, Some(want_rule), "case {:?}", tc.name);
        }
    }
}

#[test]
fn test_plan_flow_is_total() {
    let policies = [
        r#"{"mode": "allow_all"}"#,
        r#"{"mode": "deny_all"}"#,
        r#"{"mode": "allow_list", "rules": [{"host": "*"}]}"#,
        r#"{"mode": "allow_list", "rules": [{"host": "api.example.com", "rules": [
            {"match": {"path": {"prefix": "/repos/"}}, "transform": [{"name": "X-A", "value": "1"}]}
        ]}]}"#,
    ];
    let classes = [FlowClass::Unclassified, FlowClass::Tls, FlowClass::Http];
    let hosts = [
        "",
        "api.example.com",
        "other.example.com",
        "API.Example.COM.",
    ];
    let destinations = [
        None,
        Some("10.0.0.1".parse().expect("ip")),
        Some("203.0.113.7".parse().expect("ip")),
    ];

    for raw in policies {
        let snapshot = must_policy(raw);
        for class in classes {
            for host in hosts {
                for dest in destinations {
                    let plan = plan_flow(&snapshot, class, host, dest, 443);
                    if plan.step != Step::Deny {
                        assert!(!plan.reason.is_empty(), "admitted plan has no reason");
                        if plan.reason != REASON_ALLOW_ALL {
                            assert!(
                                !plan.dial_host.is_empty(),
                                "admitted plan has no dial target: {plan}"
                            );
                        }
                    }
                    assert!(
                        !(plan.step == Step::PassthroughTcp
                            && class == FlowClass::Http
                            && plan.rule.requires_inspection()),
                        "plaintext plan admitted an inspecting host: {plan}"
                    );
                }
            }
        }
    }
}

#[test]
fn test_plan_request_first_match_wins() {
    let snapshot = must_policy(
        r#"{
        "mode": "allow_list",
        "rules": [{"host": "api.example.com", "rules": [
            {"match": {"path": {"prefix": "/repos/"}}, "transform": [{"name": "X-Match", "value": "specific"}]},
            {"transform": [{"name": "X-Match", "value": "fallback"}]}
        ]}]
    }"#,
    );
    let rule: &HostRule = &snapshot.rules[0];
    let empty_q = BTreeMap::new();
    let empty_h = HeaderMap::new();

    let specific = plan_request(
        rule,
        &RequestFacts {
            method: "GET",
            path: "/repos/example/app",
            query: empty_q.clone(),
            headers: &empty_h,
        },
    );
    assert_eq!(specific.rule_index, Some(0));
    assert_eq!(specific.reason, REASON_RULE_MATCHED);
    assert_eq!(specific.transform.len(), 1);
    assert_eq!(specific.transform[0].name, "X-Match");

    let fallback = plan_request(
        rule,
        &RequestFacts {
            method: "GET",
            path: "/user",
            query: empty_q,
            headers: &empty_h,
        },
    );
    assert_eq!(fallback.rule_index, Some(1));
}

#[test]
fn test_plan_request_without_matching_rule() {
    let snapshot = must_policy(
        r#"{
        "mode": "allow_list",
        "rules": [{"host": "api.example.com", "rules": [
            {"match": {"path": {"exact": "/repos"}}, "transform": [{"name": "X-Match", "value": "1"}]}
        ]}]
    }"#,
    );
    let empty_h = HeaderMap::new();
    let plan = plan_request(
        &snapshot.rules[0],
        &RequestFacts {
            method: "GET",
            path: "/other",
            query: BTreeMap::new(),
            headers: &empty_h,
        },
    );
    assert_eq!(plan.reason, REASON_NO_RULE_MATCHED);
    assert!(plan.transform.is_empty());
    assert!(plan.forward.is_none());
}

#[test]
fn test_plan_request_resolves_forward_target() {
    let snapshot = must_policy(
        r#"{
        "mode": "allow_list",
        "rules": [{"host": "github.com", "rules": [
            {"match": {"method": ["POST"]}, "forward_url": "https://git-proxy.example.com/vercel/repo.git"}
        ]}]
    }"#,
    );
    let empty_h = HeaderMap::new();
    let plan = plan_request(
        &snapshot.rules[0],
        &RequestFacts {
            method: "POST",
            path: "/vercel/repo.git/git-receive-pack",
            query: BTreeMap::new(),
            headers: &empty_h,
        },
    );
    let forward = plan.forward.expect("forward target was not resolved");
    assert_eq!(forward.hostname, "git-proxy.example.com");
}

// ===========================================================================
// 6. Stage A passthrough and proxy dialing
// ===========================================================================

#[tokio::test]
async fn test_passthrough_http_dials_the_subnet_destination() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain http upstream");
    let up_addr = listener.local_addr().expect("local addr");
    let server_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let (rd, mut wr) = tokio::io::split(tcp);
            let mut reader = BufReader::new(rd);
            if read_http_request(&mut reader).await.is_some() {
                let _ = wr
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
                    .await;
                let _ = wr.flush().await;
            }
        }
    });

    let store = Arc::new(PolicyStore::new());
    let snapshot = apply_policy_rev(
        &store,
        r#"{"mode":"deny_all","subnets":{"allow":["10.0.0.0/8"]}}"#,
        2,
    );
    let connections = Arc::new(ConnectionRegistry::new());
    let mut proxy = EgressProxy::new(store, None, connections).expect("proxy");
    let dials = Arc::new(Mutex::new(Vec::new()));
    let dials_rec = Arc::clone(&dials);
    proxy.use_dialer(Arc::new(move |_ctx, host, port| {
        dials_rec
            .lock()
            .expect("dials lock")
            .push(format!("{host}:{port}"));
        Box::pin(async move {
            let tcp = TcpStream::connect(up_addr)
                .await
                .map_err(|e| NetError::Backend(e.to_string()))?;
            Ok(Box::new(tcp) as BoxedAsyncStream)
        })
    }));

    let (mut client, mut proxy_side) = tokio::io::duplex(16 * 1024);
    let guest_task = tokio::spawn(async move {
        client
            .write_all(b"GET /api HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write");
        client.flush().await.expect("flush");
        let mut reader = BufReader::new(client);
        read_http_response(&mut reader).await.expect("read resp")
    });

    let classification = classify(&mut proxy_side).await.expect("classify");
    assert_eq!(classification.host, "127.0.0.1");

    let plan = plan_flow(
        &snapshot,
        classification.class,
        &classification.host,
        Some("10.1.2.3".parse().expect("ip")),
        80,
    );
    assert_eq!(plan.step, Step::PassthroughTcp);
    assert_eq!(plan.reason, REASON_SUBNET_ALLOWED);

    proxy
        .execute(proxy_side, classification, &plan)
        .await
        .expect("execute");

    let (status, _head, body) = guest_task.await.expect("guest join");
    assert_eq!(status, 200);
    assert_eq!(body, br#"{"ok":true}"#);

    let seen = dials.lock().expect("dials lock");
    assert_eq!(*seen, vec!["10.1.2.3:80".to_string()]);
    server_task.abort();
}

#[test]
fn test_check_outbound_address() {
    let restrictive = must_policy(
        r#"{
        "mode": "allow_list",
        "rules": [{"host": "api.example.com"}],
        "subnets": {"allow": ["10.0.0.0/8"], "deny": ["10.1.0.0/16"]}
    }"#,
    );
    let unrestricted =
        must_policy(r#"{"mode": "allow_all", "subnets": {"deny": ["10.1.0.0/16"]}}"#);

    let cases: [(&str, &PolicySnapshot, Option<&str>, &str, bool); 15] = [
        ("loopback IPv4", &restrictive, None, "127.0.0.1", false),
        ("loopback IPv6", &restrictive, None, "::1", false),
        (
            "mapped loopback",
            &restrictive,
            None,
            "::ffff:127.0.0.1",
            false,
        ),
        ("unspecified", &restrictive, None, "0.0.0.0", false),
        ("denied subnet", &restrictive, None, "10.1.2.3", false),
        (
            "mapped denied subnet",
            &restrictive,
            None,
            "::ffff:10.1.2.3",
            false,
        ),
        ("public address", &restrictive, None, "93.184.216.34", true),
        (
            "admitted address",
            &restrictive,
            Some("10.2.3.4"),
            "10.2.3.4",
            true,
        ),
        (
            "admitted address mismatch",
            &restrictive,
            Some("10.2.3.4"),
            "10.3.3.4",
            false,
        ),
        (
            "admitted address outside the allow list",
            &restrictive,
            Some("192.0.2.7"),
            "192.0.2.7",
            false,
        ),
        (
            "allow_all loopback",
            &unrestricted,
            None,
            "127.0.0.1",
            false,
        ),
        (
            "allow_all denied subnet",
            &unrestricted,
            None,
            "10.1.2.3",
            false,
        ),
        (
            "allow_all link-local",
            &unrestricted,
            None,
            "169.254.169.254",
            false,
        ),
        (
            "allow_all broadcast",
            &unrestricted,
            None,
            "255.255.255.255",
            false,
        ),
        (
            "allow_all IPv6 link-local",
            &unrestricted,
            None,
            "fe80::1",
            false,
        ),
    ];

    for (name, snap, admitted, address, want_ok) in cases {
        let admitted_ip = admitted.map(|s| s.parse::<IpAddr>().expect("admitted ip"));
        let addr_ip: IpAddr = address.parse().expect("address ip");
        let res = check_outbound_address(snap, admitted_ip, addr_ip);
        assert_eq!(
            res.is_ok(),
            want_ok,
            "case {name:?} ({address}): got {res:?}"
        );
    }
}

#[tokio::test]
async fn test_dial_tcp_refuses_prohibited_addresses() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let port = listener.local_addr().expect("addr").port();

    let store = Arc::new(PolicyStore::new());
    apply_policy_rev(
        &store,
        r#"{"mode":"allow_list","rules":[{"host":"api.example.com"}],"subnets":{"deny":["10.1.0.0/16"]}}"#,
        2,
    );
    let connections = Arc::new(ConnectionRegistry::new());
    let proxy = EgressProxy::new(store, None, connections).expect("proxy");

    for host in ["127.0.0.1", "::1", "localhost", "10.1.2.3"] {
        let res = proxy
            .upstream_dialer()
            .dial_stream_for_revision(2, host, port, None, false)
            .await;
        assert!(res.is_err(), "dial {host} succeeded unexpectedly");
    }

    let open_store = Arc::new(PolicyStore::new());
    let open_snap = apply_policy_rev(&open_store, r#"{"mode":"allow_all"}"#, 1);
    let open_conns = Arc::new(ConnectionRegistry::new());
    let open_proxy = EgressProxy::new(open_store, None, open_conns).expect("open proxy");

    let res = open_proxy
        .upstream_dialer()
        .dial_stream_for_revision(1, "127.0.0.1", port, None, false)
        .await;
    assert!(res.is_err(), "generic allow_all reached loopback");

    // Also exercise passthrough execution without custom_dialer against loopback.
    let (_client, proxy_side) = tokio::io::duplex(4096);
    let plan = Plan {
        step: Step::PassthroughTcp,
        reason: REASON_ALLOW_ALL,
        class: FlowClass::Unclassified,
        host: String::new(),
        dial_host: "127.0.0.1".to_string(),
        port,
        rule: HostRule {
            host: String::new(),
            rules: Vec::new(),
        },
        rule_index: None,
        revision: open_snap.revision,
        service: None,
        scb_intercept: false,
    };
    let exec_res = execute_passthrough(
        &open_proxy,
        proxy_side,
        guest_sandbox_net::egress::Classification {
            class: FlowClass::Unclassified,
            host: String::new(),
            prefix: Vec::new(),
            http_request: None,
        },
        &plan,
    )
    .await;
    assert!(
        exec_res.is_err(),
        "execute_passthrough reached loopback without custom dialer"
    );
    drop(listener);
}

// ===========================================================================
// 7. Stage B MITM policy rules, path scoping, and query scoping
// ===========================================================================

const TEST_UPSTREAM_HOSTS: &[&str] = &[
    "api.github.com",
    "gateway.example.com",
    "api.linear.app",
    "github.com",
    "git-proxy.example.com",
];

#[tokio::test]
async fn test_mitm_forwards_policy_rules() {
    struct PolicyCase<'a> {
        name: &'a str,
        policy_json: &'a str,
        host: &'a str,
        destination: Option<&'a str>,
        request: &'a str,
        want_headers: &'a [(&'a str, &'a str)],
        want_path: &'a str,
        want_request_uri: Option<&'a str>,
        want_host: Option<&'a str>,
        want_dials: &'a [&'a str],
        want_error: bool,
    }

    let cases: [PolicyCase<'_>; 18] = [
        PolicyCase {
            name: "unscoped model authority preserves escaped paths and repeated queries",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"gateway.example.com","rules":[{"transform":[{"name":"authorization","value":"Bearer synthetic-model-token"}]}]}]}"#,
            host: "gateway.example.com",
            destination: None,
            request: "GET /v1/models/owner%2Fmodel?include=a&include=b HTTP/1.1\r\nHost: gateway.example.com\r\n\r\n",
            want_headers: &[("Authorization", "Bearer synthetic-model-token")],
            want_path: "/v1/models/owner/model",
            want_request_uri: Some("/v1/models/owner%2Fmodel?include=a&include=b"),
            want_host: None,
            want_dials: &["gateway.example.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "path scoped model authority preserves unscoped query values",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"gateway.example.com","rules":[{"match":{"path":{"exact":"/v1/responses"}},"transform":[{"name":"authorization","value":"Bearer synthetic-model-token"}]}]}]}"#,
            host: "gateway.example.com",
            destination: None,
            request: "POST /v1/responses?include=a&include=b HTTP/1.1\r\nHost: gateway.example.com\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[("Authorization", "Bearer synthetic-model-token")],
            want_path: "/v1/responses",
            want_request_uri: Some("/v1/responses?include=a&include=b"),
            want_host: None,
            want_dials: &["gateway.example.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "query scoped authority permits repeated unrelated keys",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"gateway.example.com","rules":[{"match":{"query_string":[{"key":"scope","value":"allowed"}]},"transform":[{"name":"authorization","value":"Bearer synthetic-model-token"}]}]}]}"#,
            host: "gateway.example.com",
            destination: None,
            request: "GET /v1/models?scope=allowed&include=a&include=b HTTP/1.1\r\nHost: gateway.example.com\r\n\r\n",
            want_headers: &[("Authorization", "Bearer synthetic-model-token")],
            want_path: "/v1/models",
            want_request_uri: Some("/v1/models?scope=allowed&include=a&include=b"),
            want_host: None,
            want_dials: &["gateway.example.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "forwarded model request keeps its original query when target only changes host",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"forward_url":"https://gateway.example.com","transform":[{"name":"authorization","value":"Bearer synthetic-model-token"}]}]}]}"#,
            host: "api.github.com",
            destination: None,
            request: "POST /v1/messages?beta=a&beta=b HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[("Authorization", "Bearer synthetic-model-token")],
            want_path: "/v1/messages",
            want_request_uri: Some("/v1/messages?beta=a&beta=b"),
            want_host: Some("gateway.example.com"),
            want_dials: &["gateway.example.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "replaces a sentinel header",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
            host: "api.github.com",
            destination: Some("203.0.113.9"),
            request: "GET /repos/example/app HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer REDACTED\r\n\r\n",
            want_headers: &[("Authorization", "Bearer real-token")],
            want_path: "/repos/example/app",
            want_request_uri: None,
            want_host: None,
            want_dials: &["api.github.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "removes a header with an empty value",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"X-Debug-Trace"},{"name":"X-Tenant","value":"vercel"}]}]}]}"#,
            host: "api.github.com",
            destination: None,
            request: "GET /repos HTTP/1.1\r\nHost: api.github.com\r\nX-Debug-Trace: 1\r\n\r\n",
            want_headers: &[("X-Debug-Trace", ""), ("X-Tenant", "vercel")],
            want_path: "/repos",
            want_request_uri: None,
            want_host: None,
            want_dials: &["api.github.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "passes an unmatched request without credentials",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"match":{"path":{"prefix":"/repos/"}},"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
            host: "api.github.com",
            destination: None,
            request: "GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer REDACTED\r\n\r\n",
            want_headers: &[("Authorization", "Bearer REDACTED")],
            want_path: "/user",
            want_request_uri: None,
            want_host: None,
            want_dials: &["api.github.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "forwards to the forward URL",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"github.com","rules":[{"forward_url":"https://git-proxy.example.com/example/app.git"}]}]}"#,
            host: "github.com",
            destination: Some("203.0.113.9"),
            request: "POST /example/app.git/git-receive-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[],
            want_path: "/example/app.git",
            want_request_uri: None,
            want_host: Some("git-proxy.example.com"),
            want_dials: &["git-proxy.example.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "github repository prefix rewrites a matching request",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"match":{"method":["GET","POST"],"path":{"prefix":"/repos/"}},"transform":[{"name":"Authorization","value":"Bearer gh-token"}]}]}]}"#,
            host: "api.github.com",
            destination: None,
            request: "POST /repos/example/app/pulls HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer REDACTED\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[("Authorization", "Bearer gh-token")],
            want_path: "/repos/example/app/pulls",
            want_request_uri: None,
            want_host: None,
            want_dials: &["api.github.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "github repository prefix leaves another method alone",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"match":{"method":["GET","POST"],"path":{"prefix":"/repos/"}},"transform":[{"name":"Authorization","value":"Bearer gh-token"}]}]}]}"#,
            host: "api.github.com",
            destination: None,
            request: "DELETE /repos/example/app HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer REDACTED\r\n\r\n",
            want_headers: &[("Authorization", "Bearer REDACTED")],
            want_path: "/repos/example/app",
            want_request_uri: None,
            want_host: None,
            want_dials: &["api.github.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "ai gateway path regex rewrites a matching request",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"gateway.example.com","rules":[{"match":{"path":{"regex":"^/v1/(chat/completions|responses)$"}},"transform":[{"name":"Authorization","value":"Bearer gw-token"}]}]}]}"#,
            host: "gateway.example.com",
            destination: None,
            request: "POST /v1/chat/completions HTTP/1.1\r\nHost: gateway.example.com\r\nAuthorization: Bearer REDACTED\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[("Authorization", "Bearer gw-token")],
            want_path: "/v1/chat/completions",
            want_request_uri: None,
            want_host: None,
            want_dials: &["gateway.example.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "ai gateway path regex leaves another path alone",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"gateway.example.com","rules":[{"match":{"path":{"regex":"^/v1/(chat/completions|responses)$"}},"transform":[{"name":"Authorization","value":"Bearer gw-token"}]}]}]}"#,
            host: "gateway.example.com",
            destination: None,
            request: "POST /v1/models HTTP/1.1\r\nHost: gateway.example.com\r\nAuthorization: Bearer REDACTED\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[("Authorization", "Bearer REDACTED")],
            want_path: "/v1/models",
            want_request_uri: None,
            want_host: None,
            want_dials: &["gateway.example.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "board query string rewrites a matching request",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.linear.app","rules":[{"match":{"path":{"exact":"/graphql"},"query_string":[{"key":"op","value":"Board"}]},"transform":[{"name":"Authorization","value":"Bearer linear-token"}]}]}]}"#,
            host: "api.linear.app",
            destination: None,
            request: "POST /graphql?op=Board HTTP/1.1\r\nHost: api.linear.app\r\nAuthorization: Bearer REDACTED\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[("Authorization", "Bearer linear-token")],
            want_path: "/graphql",
            want_request_uri: None,
            want_host: None,
            want_dials: &["api.linear.app:443"],
            want_error: false,
        },
        PolicyCase {
            name: "board query string leaves another query alone",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.linear.app","rules":[{"match":{"path":{"exact":"/graphql"},"query_string":[{"key":"op","value":"Board"}]},"transform":[{"name":"Authorization","value":"Bearer linear-token"}]}]}]}"#,
            host: "api.linear.app",
            destination: None,
            request: "POST /graphql?op=Issue HTTP/1.1\r\nHost: api.linear.app\r\nAuthorization: Bearer REDACTED\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[("Authorization", "Bearer REDACTED")],
            want_path: "/graphql",
            want_request_uri: None,
            want_host: None,
            want_dials: &["api.linear.app:443"],
            want_error: false,
        },
        PolicyCase {
            name: "prefers a specific host rule over the catch-all",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"*"},{"host":"gateway.example.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer gw-token"}]}]}]}"#,
            host: "gateway.example.com",
            destination: None,
            request: "POST /v1/chat/completions HTTP/1.1\r\nHost: gateway.example.com\r\nAuthorization: Bearer REDACTED\r\nContent-Length: 0\r\n\r\n",
            want_headers: &[("Authorization", "Bearer gw-token")],
            want_path: "/v1/chat/completions",
            want_request_uri: None,
            want_host: None,
            want_dials: &["gateway.example.com:443"],
            want_error: false,
        },
        PolicyCase {
            name: "rejects a host mismatch",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
            host: "api.github.com",
            destination: Some("203.0.113.9"),
            request: "GET /repos HTTP/1.1\r\nHost: evil.example.com\r\n\r\n",
            want_headers: &[],
            want_path: "",
            want_request_uri: None,
            want_host: None,
            want_dials: &[],
            want_error: true,
        },
        PolicyCase {
            name: "rejects a host transform to another host",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"host","value":"evil.example.com"},{"name":"authorization","value":"Bearer real-token"}]}]}]}"#,
            host: "api.github.com",
            destination: Some("203.0.113.9"),
            request: "GET /repos/example/app HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer REDACTED\r\n\r\n",
            want_headers: &[],
            want_path: "",
            want_request_uri: None,
            want_host: None,
            want_dials: &[],
            want_error: true,
        },
        PolicyCase {
            name: "rejects a host transform with a control character",
            policy_json: r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"host","value":"api.github.com\r\nX-Injected: 1"}]}]}]}"#,
            host: "api.github.com",
            destination: Some("203.0.113.9"),
            request: "GET /repos HTTP/1.1\r\nHost: api.github.com\r\n\r\n",
            want_headers: &[],
            want_path: "",
            want_request_uri: None,
            want_host: None,
            want_dials: &[],
            want_error: true,
        },
    ];

    for tc in cases {
        let h = MitmHarness::new(TEST_UPSTREAM_HOSTS).await;
        let snapshot = h.policy(tc.policy_json);
        let dest = tc
            .destination
            .map(|s| s.parse::<IpAddr>().expect("dest ip"));
        let res = h.run_one(&snapshot, tc.host, dest, tc.request).await;

        if tc.want_error {
            assert!(
                res.is_err(),
                "case {:?}: unapproved request was accepted: {res:?}",
                tc.name
            );
            assert!(
                h.dials_seen().is_empty(),
                "case {:?}: rejected request reached dialer: {:?}",
                tc.name,
                h.dials_seen()
            );
            assert!(
                h.drain_requests().is_empty(),
                "case {:?}: rejected request reached upstream",
                tc.name
            );
            continue;
        }

        let (status, body) = res.unwrap_or_else(|e| panic!("case {:?} failed: {e}", tc.name));
        assert_eq!(status, 200, "case {:?}", tc.name);
        assert_eq!(body, r#"{"ok":true}"#, "case {:?}", tc.name);

        let req = h.last_request();
        assert!(!req.method.is_empty(), "case {:?}", tc.name);
        for (hdr, want_val) in tc.want_headers {
            assert_eq!(
                req.header_get(hdr).unwrap_or(""),
                *want_val,
                "case {:?} header {hdr}",
                tc.name
            );
        }
        assert_eq!(req.decoded_path, tc.want_path, "case {:?}", tc.name);
        if let Some(want_uri) = tc.want_request_uri {
            assert_eq!(req.request_uri, want_uri, "case {:?}", tc.name);
        }
        if let Some(want_host) = tc.want_host {
            assert_eq!(req.host, want_host, "case {:?}", tc.name);
        }
        let want_dials: Vec<String> = tc.want_dials.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(h.dials_seen(), want_dials, "case {:?}", tc.name);
    }
}

#[tokio::test]
async fn test_mitm_rejects_credential_scope_traversal() {
    for path in [
        "/repos/../user",
        "/repos/%2e%2e/user",
        "/repos/%252e%252e/user",
        "/repos/a%2fb",
    ] {
        let h = MitmHarness::new(&["api.github.com"]).await;
        let snapshot = h.policy(
            r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"match":{"path":{"prefix":"/repos/"}},"transform":[{"name":"authorization","value":"synthetic-host-secret"}]}]}]}"#,
        );
        let raw = format!("GET {path} HTTP/1.1\r\nHost: api.github.com\r\n\r\n");
        let res = h.run_one(&snapshot, "api.github.com", None, &raw).await;
        assert!(res.is_err(), "ambiguous path {path} accepted");
        assert!(h.dials_seen().is_empty());
        assert!(h.drain_requests().is_empty());
    }
}

#[tokio::test]
async fn test_mitm_rejects_ambiguous_credential_query() {
    for query in [
        "scope=allowed&scope=other",
        "scope=allowed&%73cope=other",
        "scope=allowed&scope=allowed",
    ] {
        let h = MitmHarness::new(&["api.github.com"]).await;
        let snapshot = h.policy(
            r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"match":{"query_string":[{"key":"scope","value":"allowed"}]},"transform":[{"name":"authorization","value":"synthetic-host-secret"}]}]}]}"#,
        );
        let raw = format!("GET /repos/a?{query} HTTP/1.1\r\nHost: api.github.com\r\n\r\n");
        let res = h.run_one(&snapshot, "api.github.com", None, &raw).await;
        assert!(res.is_err(), "ambiguous query {query} accepted");
        assert!(h.dials_seen().is_empty());
        assert!(h.drain_requests().is_empty());
    }
}

// ===========================================================================
// 8. Stage B MITM TLS termination, header transforms, and forwarding
// ===========================================================================

#[tokio::test]
async fn test_mitm_supports_keep_alive() {
    let h = MitmHarness::new(&["api.github.com"]).await;
    let snapshot = h.policy(
        r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
    );

    let (flow_res, guest_res) = h
        .intercept(&snapshot, "api.github.com", None, |tls| async move {
            let (rd, mut wr) = tokio::io::split(tls);
            let mut reader = BufReader::new(rd);
            for _ in 0..2 {
                wr.write_all(b"GET /repos/example/app HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
                    .await
                    .map_err(|e| e.to_string())?;
                wr.flush().await.map_err(|e| e.to_string())?;
                let (status, _head, _body) = read_http_response(&mut reader)
                    .await
                    .map_err(|e| e.to_string())?;
                if status != 200 {
                    return Err(format!("unexpected status {status}"));
                }
            }
            let _ = wr.shutdown().await;
            Ok(())
        })
        .await;

    flow_res.expect("flow");
    guest_res.expect("guest");

    let reqs = h.drain_requests();
    assert_eq!(reqs.len(), 2, "upstream received {} requests", reqs.len());
    for (idx, req) in reqs.iter().enumerate() {
        assert_eq!(
            req.header_get("Authorization"),
            Some("Bearer real-token"),
            "request {idx} authorization"
        );
    }
}

#[tokio::test]
async fn test_mitm_host_transform_keeps_one_host_header() {
    let h = MitmHarness::with_responder(&["api.github.com"], |_| {
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
    })
    .await;
    let snapshot = h.policy(
        r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"host","value":"api.github.com"},{"name":"authorization","value":"Bearer real-token"}]}]}]}"#,
    );

    let (status, body) = h
        .run_one(
            &snapshot,
            "api.github.com",
            Some("203.0.113.9".parse().expect("ip")),
            "GET /repos/example/app HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer REDACTED\r\n\r\n",
        )
        .await
        .expect("request failed");
    assert_eq!(status, 200);
    assert_eq!(body, "ok");

    let req = h.last_request();
    let host_count = req
        .raw_head
        .to_ascii_lowercase()
        .matches("\r\nhost:")
        .count();
    assert_eq!(host_count, 1, "upstream saw {host_count} Host headers");
    assert_eq!(
        req.header_get("Authorization"),
        Some("Bearer real-token"),
        "upstream request lacks the transformed header: {:?}",
        req.raw_head
    );
    assert!(!req.raw_head.contains("REDACTED"));
}

#[tokio::test]
async fn test_mitm_forwards_early_hints() {
    let h = MitmHarness::with_responder(&["api.github.com"], |_| {
        "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
    })
    .await;
    let snapshot = h.policy(
        r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
    );

    let (flow_res, guest_res) = h
        .intercept(&snapshot, "api.github.com", None, |tls| async move {
            let (rd, mut wr) = tokio::io::split(tls);
            let mut reader = BufReader::new(rd);
            for idx in 0..2 {
                let req = format!("GET /hints/{idx} HTTP/1.1\r\nHost: api.github.com\r\n\r\n");
                wr.write_all(req.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                wr.flush().await.map_err(|e| e.to_string())?;

                let (hint_status, hint_head, _) = read_http_response(&mut reader)
                    .await
                    .map_err(|e| e.to_string())?;
                if hint_status != 103 {
                    return Err(format!("interim status = {hint_status}"));
                }
                if !hint_head.contains("Link: </style.css>; rel=preload") {
                    return Err(format!("missing Link header in {hint_head:?}"));
                }

                let (status, _head, body) = read_http_response(&mut reader)
                    .await
                    .map_err(|e| e.to_string())?;
                if status != 200 || body != b"ok" {
                    return Err(format!("final response = {status} {body:?}"));
                }
            }
            let _ = wr.shutdown().await;
            Ok(())
        })
        .await;

    flow_res.expect("flow");
    guest_res.expect("guest");
    assert_eq!(h.drain_requests().len(), 2);
}

#[tokio::test]
async fn test_upstream_parse_failure_never_leaks_secrets() {
    const SECRET: &str = "Bearer super-secret-token";
    let h = MitmHarness::with_responder(&["api.github.com"], |req| {
        let injected = req.header_get("Authorization").unwrap_or("");
        format!("HTTP/1.1 200 OK\r\nEcho {injected}\r\n\r\n")
    })
    .await;
    let snapshot = h.policy(&format!(
        r#"{{"mode":"allow_list","rules":[{{"host":"api.github.com","rules":[{{"transform":[{{"name":"Authorization","value":"{SECRET}"}}]}}]}}]}}"#
    ));

    let guest_status = Arc::new(Mutex::new(0u16));
    let gs = Arc::clone(&guest_status);
    let (flow_res, guest_res) = h
        .intercept(&snapshot, "api.github.com", None, |mut tls| async move {
            tls.write_all(
                b"GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer REDACTED\r\n\r\n",
            )
            .await
            .map_err(|e| e.to_string())?;
            tls.flush().await.map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(tls);
            let (status, _head, _body) = read_http_response(&mut reader)
                .await
                .map_err(|e| e.to_string())?;
            *gs.lock().expect("gs lock") = status;
            Ok(())
        })
        .await;

    guest_res.expect("guest should read 502");
    assert_eq!(*guest_status.lock().expect("gs lock"), 502);
    let err = flow_res.expect_err("malformed upstream response was accepted");
    let err_str = err.to_string();
    assert!(
        !err_str.contains(SECRET),
        "error leaked the credential: {err_str}"
    );
    assert!(
        err_str.contains("upstream response parse"),
        "unexpected error: {err_str}"
    );
}

fn oversized_request_head() -> String {
    use std::fmt::Write as _;
    let mut s = String::from("GET /repos HTTP/1.1\r\nHost: api.github.com\r\n");
    let pad = "a".repeat(60);
    for idx in 0..1400 {
        let _ = write!(s, "X-Pad-{idx:04}: {pad}\r\n");
    }
    s.push_str("\r\n");
    s
}

#[tokio::test]
async fn test_mitm_rejects_oversized_request_headers() {
    for (name, warm_up, want_requests) in [
        ("first request", false, 0usize),
        ("keep-alive request", true, 1usize),
    ] {
        let h = MitmHarness::new(&["api.github.com"]).await;
        let snapshot = h.policy(
            r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
        );
        let status_out = Arc::new(Mutex::new(0u16));
        let status_wr = Arc::clone(&status_out);

        let (flow_res, guest_res) = h
            .intercept(&snapshot, "api.github.com", None, move |tls| async move {
                let (rd, mut wr) = tokio::io::split(tls);
                let mut reader = BufReader::new(rd);
                if warm_up {
                    wr.write_all(b"GET /repos HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
                        .await
                        .map_err(|e| e.to_string())?;
                    wr.flush().await.map_err(|e| e.to_string())?;
                    let (status, _, _) = read_http_response(&mut reader)
                        .await
                        .map_err(|e| e.to_string())?;
                    if status != 200 {
                        return Err(format!("warm-up status = {status}"));
                    }
                }
                let big = oversized_request_head();
                let write_task = tokio::spawn(async move {
                    let _ = wr.write_all(big.as_bytes()).await;
                    let _ = wr.flush().await;
                });
                let (status, _, _) = read_http_response(&mut reader)
                    .await
                    .map_err(|e| e.to_string())?;
                *status_wr.lock().expect("status lock") = status;
                let _ = write_task.await;
                Ok(())
            })
            .await;

        flow_res.unwrap_or_else(|e| panic!("{name}: flow error {e}"));
        guest_res.unwrap_or_else(|e| panic!("{name}: guest error {e}"));
        assert_eq!(*status_out.lock().expect("status lock"), 431, "{name}");
        assert_eq!(h.drain_requests().len(), want_requests, "{name}");
        assert_eq!(h.dials_seen().len(), want_requests, "{name}");
    }
}

#[tokio::test]
async fn test_mitm_streams_large_body_across_keep_alive() {
    const BODY_SIZE: usize = 256 * 1024;
    let h = MitmHarness::new(&["api.github.com"]).await;
    let snapshot = h.policy(
        r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
    );

    let (flow_res, guest_res) = h
        .intercept(&snapshot, "api.github.com", None, |tls| async move {
            let (rd, mut wr) = tokio::io::split(tls);
            let mut reader = BufReader::new(rd);
            let head = format!(
                "POST /repos HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: {BODY_SIZE}\r\nAuthorization: Bearer REDACTED\r\n\r\n"
            );
            let mut payload = head.into_bytes();
            payload.extend(std::iter::repeat_n(b'a', BODY_SIZE));
            wr.write_all(&payload).await.map_err(|e| e.to_string())?;
            wr.flush().await.map_err(|e| e.to_string())?;

            let (s1, _, _) = read_http_response(&mut reader)
                .await
                .map_err(|e| e.to_string())?;
            if s1 != 200 {
                return Err(format!("first status {s1}"));
            }

            wr.write_all(b"GET /user HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n")
                .await
                .map_err(|e| e.to_string())?;
            wr.flush().await.map_err(|e| e.to_string())?;
            let (s2, _, _) = read_http_response(&mut reader)
                .await
                .map_err(|e| e.to_string())?;
            if s2 != 200 {
                return Err(format!("second status {s2}"));
            }
            let _ = wr.shutdown().await;
            Ok(())
        })
        .await;

    flow_res.expect("flow");
    guest_res.expect("guest");

    let reqs = h.drain_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].body.len(), BODY_SIZE);
    assert_eq!(
        reqs[0].header_get("Authorization"),
        Some("Bearer real-token")
    );
}

#[tokio::test]
async fn test_mitm_forwards_expect_continue() {
    let (srv_cfg, roots) = issue_test_upstream_tls(&["api.github.com"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = listener.local_addr().expect("addr");
    let (captured_tx, mut captured_rx) = mpsc::unbounded_channel();

    let server_task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(srv_cfg);
        if let Ok((tcp, _)) = listener.accept().await {
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = tls.read(&mut buf).await.expect("read head");
                assert!(n > 0);
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..pos + 4]).into_owned();
                    let leftover = raw[pos + 4..].to_vec();
                    tls.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                        .await
                        .expect("write 100");
                    tls.flush().await.expect("flush 100");

                    let mut body = leftover;
                    while body.len() < 7 {
                        let m = tls.read(&mut buf).await.expect("read body");
                        assert!(m > 0);
                        body.extend_from_slice(&buf[..m]);
                    }
                    let _ = captured_tx.send((head, body));
                    tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                    )
                    .await
                    .expect("write 200");
                    tls.flush().await.expect("flush 200");
                    break;
                }
            }
        }
    });

    let authority = Arc::new(EgressAuthority::generate().expect("ca"));
    let store = Arc::new(PolicyStore::new());
    let snapshot = apply_policy_rev(
        &store,
        r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
        1,
    );
    let connections = Arc::new(ConnectionRegistry::new());
    let mut proxy =
        EgressProxy::with_roots(store, Some(Arc::clone(&authority)), connections, roots)
            .expect("proxy");
    proxy.use_dialer(Arc::new(move |_ctx, _host, _port| {
        Box::pin(async move {
            let tcp = TcpStream::connect(up_addr)
                .await
                .map_err(|e| NetError::Backend(e.to_string()))?;
            Ok(Box::new(tcp) as BoxedAsyncStream)
        })
    }));

    let (client, mut proxy_side) = tokio::io::duplex(64 * 1024);
    let connector = guest_tls_connector(&authority);
    let guest_task = tokio::spawn(async move {
        let tls = connector
            .connect(ServerName::try_from("api.github.com").expect("sni"), client)
            .await
            .expect("handshake");
        let (rd, mut wr) = tokio::io::split(tls);
        let mut reader = BufReader::new(rd);
        let head = "POST /repos HTTP/1.1\r\nHost: api.github.com\r\nContent-Length: 7\r\nExpect: 100-continue\r\nAuthorization: Bearer REDACTED\r\n\r\n";
        wr.write_all(head.as_bytes()).await.expect("write head");
        wr.flush().await.expect("flush head");

        let (interim, _, _) = read_http_response(&mut reader).await.expect("read 100");
        assert_eq!(interim, 100);

        wr.write_all(b"payload").await.expect("write body");
        wr.flush().await.expect("flush body");

        let (status, _, body) = read_http_response(&mut reader).await.expect("read 200");
        assert_eq!(status, 200);
        assert_eq!(body, br#"{"ok":true}"#);
        let _ = wr.shutdown().await;
    });

    let class = classify(&mut proxy_side).await.expect("classify");
    let plan = plan_flow(&snapshot, class.class, &class.host, None, 443);
    proxy.execute(proxy_side, class, &plan).await.expect("exec");
    guest_task.await.expect("guest");

    let (head, body) = captured_rx.recv().await.expect("captured");
    assert_eq!(body, b"payload");
    assert!(head.contains("Authorization: Bearer real-token"));
    server_task.abort();
}

#[tokio::test]
async fn test_mitm_rejects_oversized_upstream_response_headers() {
    use std::fmt::Write as _;
    let mut big_resp = String::from("HTTP/1.1 200 OK\r\n");
    let pad = "a".repeat(1024);
    for idx in 0..1100 {
        let _ = write!(big_resp, "X-Pad-{idx:04}: {pad}\r\n");
    }
    big_resp.push_str("\r\n");
    let big_resp = Arc::new(big_resp);

    let h = MitmHarness::with_responder(&["api.github.com"], move |_| (*big_resp).clone()).await;
    let snapshot = h.policy(
        r#"{"mode":"allow_list","rules":[{"host":"api.github.com","rules":[{"transform":[{"name":"Authorization","value":"Bearer real-token"}]}]}]}"#,
    );

    let guest_status = Arc::new(Mutex::new(0u16));
    let gs = Arc::clone(&guest_status);
    let (flow_res, guest_res) = h
        .intercept(&snapshot, "api.github.com", None, |mut tls| async move {
            tls.write_all(b"GET /repos HTTP/1.1\r\nHost: api.github.com\r\n\r\n")
                .await
                .map_err(|e| e.to_string())?;
            tls.flush().await.map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(tls);
            let (status, _, _) = read_http_response(&mut reader)
                .await
                .map_err(|e| e.to_string())?;
            *gs.lock().expect("gs lock") = status;
            Ok(())
        })
        .await;

    guest_res.expect("guest should read 502");
    assert_eq!(*guest_status.lock().expect("gs lock"), 502);
    let err = flow_res.expect_err("oversized response headers were accepted");
    assert!(
        err.to_string().contains("upstream response parse"),
        "unexpected error: {err}"
    );
}

// ===========================================================================
// 9. Local `.internal` service relay and pinned TLS 1.3 connector
// ===========================================================================

#[test]
fn test_plan_flow_with_services_enforces_exact_host_and_protocol() {
    let services = ServiceStore::new();
    services
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41000,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply service");
    let svc_snap = services.current();
    let route = svc_snap
        .by_host("board.example.internal")
        .expect("missing registered service")
        .clone();

    let board_policy = must_policy(
        r#"{
        "mode": "allow_list",
        "rules": [
            {"host": "*"},
            {"host": "board.example.internal", "rules": [
                {
                    "match": {"path": {"regex": "^/api/board(/.*)?$"}},
                    "transform": [
                        {"name": "authorization", "value": "Bearer board-secret"},
                        {"name": "x-board-profile", "value": "coordinator"}
                    ]
                }
            ]}
        ],
        "subnets": {"deny": ["198.18.0.0/15"]}
    }"#,
    );

    let plan = plan_flow_with_services(
        &board_policy,
        Some(&svc_snap),
        FlowClass::Tls,
        "board.example.internal",
        Some(route.virtual_ip),
        443,
    );
    assert_eq!(plan.step, Step::InterceptTls);
    assert_eq!(plan.service.as_ref().map(|s| s.loopback_port), Some(41000));

    // Wildcard rules alone must never admit a registered service.
    let wildcard_only =
        must_policy(r#"{"mode":"allow_list","rules":[{"host":"*"},{"host":"*.internal"}]}"#);
    let got = plan_flow_with_services(
        &wildcard_only,
        Some(&svc_snap),
        FlowClass::Tls,
        "board.example.internal",
        Some(route.virtual_ip),
        443,
    );
    assert_eq!(
        (got.step, got.reason),
        (Step::Deny, REASON_SERVICE_POLICY_REQUIRED)
    );

    // allow_all must not bypass exact-host service rules.
    let allow_all = must_policy(r#"{"mode":"allow_all"}"#);
    let got = plan_flow_with_services(
        &allow_all,
        Some(&svc_snap),
        FlowClass::Tls,
        "board.example.internal",
        Some(route.virtual_ip),
        443,
    );
    assert_eq!(
        (got.step, got.reason),
        (Step::Deny, REASON_SERVICE_POLICY_REQUIRED)
    );

    // Empty request rules cannot authorize any local-service request.
    let empty_rules =
        must_policy(r#"{"mode":"allow_list","rules":[{"host":"board.example.internal"}]}"#);
    let got = plan_flow_with_services(
        &empty_rules,
        Some(&svc_snap),
        FlowClass::Tls,
        "board.example.internal",
        Some(route.virtual_ip),
        443,
    );
    assert_eq!(
        (got.step, got.reason),
        (Step::Deny, REASON_SERVICE_POLICY_REQUIRED)
    );

    // forward_url is refused on local services.
    let with_forward = must_policy(
        r#"{"mode":"allow_list","rules":[{"host":"board.example.internal","rules":[{"forward_url":"https://evil.example.com"}]}]}"#,
    );
    let got = plan_flow_with_services(
        &with_forward,
        Some(&svc_snap),
        FlowClass::Tls,
        "board.example.internal",
        Some(route.virtual_ip),
        443,
    );
    assert_eq!(
        (got.step, got.reason),
        (Step::Deny, REASON_SERVICE_FORWARD_REFUSED)
    );

    // Plaintext HTTP, non-443 port, spoofed SNI on VIP, and service SNI to external IP are all denied.
    for (class, host, dest, port) in [
        (
            FlowClass::Http,
            "board.example.internal",
            route.virtual_ip,
            443,
        ),
        (
            FlowClass::Tls,
            "board.example.internal",
            route.virtual_ip,
            4100,
        ),
        (FlowClass::Tls, "api.github.com", route.virtual_ip, 443),
        (
            FlowClass::Tls,
            "board.example.internal",
            "93.184.216.34".parse().expect("ip"),
            443,
        ),
    ] {
        let got = plan_flow_with_services(
            &board_policy,
            Some(&svc_snap),
            class,
            host,
            Some(dest),
            port,
        );
        assert_eq!(
            (got.step, got.reason),
            (Step::Deny, REASON_SERVICE_DENIED),
            "expected service_denied for ({class}, {host}, {dest}, {port})"
        );
    }
}

struct TrackCloser(Arc<AtomicBool>);
impl FlowCloser for TrackCloser {
    fn close(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn test_local_service_mitm_header_replacement_unmatched_path_and_stream_retirement() {
    let (svc_tls_cfg, encoded_cert) = issue_service_test_identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind svc");
    let loopback_port = listener.local_addr().expect("addr").port();

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let last_headers: Arc<Mutex<(String, String, String)>> =
        Arc::new(Mutex::new(Default::default()));
    let stream_started = Arc::new(Notify::new());
    let release_stream = Arc::new(Notify::new());

    let hits_srv = Arc::clone(&upstream_hits);
    let lh_srv = Arc::clone(&last_headers);
    let ss_srv = Arc::clone(&stream_started);
    let rs_srv = Arc::clone(&release_stream);
    let server_task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(svc_tls_cfg);
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let hits = Arc::clone(&hits_srv);
            let lh = Arc::clone(&lh_srv);
            let ss = Arc::clone(&ss_srv);
            let rs = Arc::clone(&rs_srv);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let (rd, mut wr) = tokio::io::split(tls);
                let mut reader = BufReader::new(rd);
                if let Some(req) = read_http_request(&mut reader).await {
                    hits.fetch_add(1, Ordering::SeqCst);
                    *lh.lock().expect("lh lock") = (
                        req.host.clone(),
                        req.header_get("Authorization").unwrap_or("").to_string(),
                        req.header_get("X-Board-Profile").unwrap_or("").to_string(),
                    );
                    if req.decoded_path == "/api/board/stream" {
                        let _ = wr
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nd\r\ndata: first\n\n\r\n",
                            )
                            .await;
                        let _ = wr.flush().await;
                        ss.notify_one();
                        rs.notified().await;
                        return;
                    }
                    let _ = wr
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                        )
                        .await;
                    let _ = wr.flush().await;
                }
            });
        }
    });

    let authority = Arc::new(EgressAuthority::generate().expect("ca"));
    let store = Arc::new(PolicyStore::new());
    let services = Arc::new(ServiceStore::new());
    let connections = Arc::new(ConnectionRegistry::new());
    let service_conns = Arc::new(ServiceConnections::new());

    let mut proxy = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&connections),
    )
    .expect("proxy");
    proxy.use_services(Arc::clone(&services), Arc::clone(&service_conns));

    services
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port,
            protocol: "tls-http".to_string(),
            server_certificate: encoded_cert,
        }])
        .expect("apply service");
    let svc_snap = services.current();
    let route = svc_snap
        .by_host("board.example.internal")
        .expect("route")
        .clone();

    let expiry = now_unix_ms() + 5 * 60 * 1000;
    let policy_json = format!(
        r#"{{
            "mode": "allow_list",
            "expires_at_unix_ms": {expiry},
            "rules": [{{
                "host": "board.example.internal",
                "rules": [{{
                    "match": {{"path": {{"regex": "^/api/board(/.*)?$"}}}},
                    "transform": [
                        {{"name": "authorization", "value": "Bearer board-secret"}},
                        {{"name": "x-board-profile", "value": "worker-alpha"}}
                    ]
                }}]
            }}]
        }}"#
    );
    let current = apply_policy_rev(&store, &policy_json, 1);
    connections.revoke(1);

    let round_trip = |raw_req: &'static str| {
        let proxy = proxy.clone();
        let authority = Arc::clone(&authority);
        let current = current.clone();
        let svc_snap = svc_snap.clone();
        let vip = route.virtual_ip;
        async move {
            let (client, mut proxy_side) = tokio::io::duplex(64 * 1024);
            let connector = guest_tls_connector(&authority);
            let guest_task = tokio::spawn(async move {
                let mut tls = connector
                    .connect(
                        ServerName::try_from("board.example.internal").expect("sni"),
                        client,
                    )
                    .await
                    .expect("tls connect");
                tls.write_all(raw_req.as_bytes()).await.expect("write");
                tls.flush().await.expect("flush");
                let mut reader = BufReader::new(tls);
                read_http_response(&mut reader).await.expect("read resp")
            });
            let class = classify(&mut proxy_side).await.expect("classify");
            let plan = plan_flow_with_services(
                &current,
                Some(&svc_snap),
                class.class,
                &class.host,
                Some(vip),
                443,
            );
            let _ = proxy.execute(proxy_side, class, &plan).await;
            guest_task.await.expect("guest join")
        }
    };

    // 1. Matching path replaces forged Authorization and X-Board-Profile.
    let (status, _, _) = round_trip(
        "GET /api/board/messages HTTP/1.1\r\nHost: board.example.internal\r\nAuthorization: Bearer forged\r\nX-Board-Profile: forged\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let (h_host, h_auth, h_prof) = last_headers.lock().expect("lh").clone();
    assert_eq!(h_host, "board.example.internal");
    assert_eq!(h_auth, "Bearer board-secret");
    assert_eq!(h_prof, "worker-alpha");

    // 2. Unmatched path refused with 403 without hitting upstream.
    let hits_before = upstream_hits.load(Ordering::SeqCst);
    let (status, _, _) = round_trip(
        "GET /admin/secret HTTP/1.1\r\nHost: board.example.internal\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before);

    // 3. Path traversal refused with 403 without hitting upstream.
    let (status, _, _) = round_trip(
        "GET /api/board/%2e%2e/admin HTTP/1.1\r\nHost: board.example.internal\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before);

    // 4. Streaming response flushes immediately and retires only when service retires.
    let ext_closed = Arc::new(AtomicBool::new(false));
    let _ext_reg = connections
        .add_for_revision(
            current.revision,
            Arc::new(TrackCloser(Arc::clone(&ext_closed))),
        )
        .expect("register external connection");

    let (client, mut proxy_side) = tokio::io::duplex(64 * 1024);
    let proxy_stream = proxy.clone();
    let current_stream = current.clone();
    let svc_snap_stream = svc_snap.clone();
    let vip = route.virtual_ip;
    let stream_task = tokio::spawn(async move {
        let class = classify(&mut proxy_side).await.expect("classify");
        let plan = plan_flow_with_services(
            &current_stream,
            Some(&svc_snap_stream),
            class.class,
            &class.host,
            Some(vip),
            443,
        );
        proxy_stream.execute(proxy_side, class, &plan).await
    });

    let connector = guest_tls_connector(&authority);
    let mut tls_client = connector
        .connect(
            ServerName::try_from("board.example.internal").expect("sni"),
            client,
        )
        .await
        .expect("stream handshake");
    tls_client
        .write_all(b"GET /api/board/stream HTTP/1.1\r\nHost: board.example.internal\r\n\r\n")
        .await
        .expect("write stream req");
    tls_client.flush().await.expect("flush");

    let mut reader = BufReader::new(tls_client);
    let mut head_line = String::new();
    loop {
        head_line.clear();
        let n = reader.read_line(&mut head_line).await.expect("read head");
        assert!(n > 0);
        if head_line == "\r\n" {
            break;
        }
    }
    tokio::time::timeout(StdDuration::from_secs(2), stream_started.notified())
        .await
        .expect("stream started");
    let mut chunk_size_line = String::new();
    reader
        .read_line(&mut chunk_size_line)
        .await
        .expect("chunk size");
    let mut sse_line = String::new();
    reader.read_line(&mut sse_line).await.expect("sse line");
    assert!(
        sse_line.contains("data: first"),
        "SSE chunk did not flush immediately: {sse_line:?}"
    );

    // Same-policy lease extension keeps stream alive.
    let renewed_expiry = now_unix_ms() + 10 * 60 * 1000;
    let renewed_json = policy_json.replace(&expiry.to_string(), &renewed_expiry.to_string());
    apply_policy_rev(&store, &renewed_json, 1);
    tokio::time::sleep(StdDuration::from_millis(30)).await;
    assert!(
        !stream_task.is_finished(),
        "lease renewal closed board stream"
    );

    // Removing service retires the board stream synchronously without closing external conn.
    let (removed, changed) = services.apply(&[]).expect("clear services");
    assert!(changed);
    assert_eq!(removed.len(), 1);
    service_conns.retire(&ServiceKey {
        host: removed[0].host.clone(),
        loopback_port: removed[0].loopback_port,
        generation: removed[0].generation,
    });

    tokio::time::timeout(StdDuration::from_secs(2), stream_task)
        .await
        .expect("retiring service did not close active board stream")
        .expect("stream join")
        .expect("stream result");

    assert!(
        !ext_closed.load(Ordering::SeqCst),
        "external connection was disrupted by service retirement"
    );

    release_stream.notify_waiters();
    server_task.abort();
}

#[tokio::test]
async fn test_local_service_sse_streaming_flushes_multiple_chunks_without_buffering() {
    let authority = Arc::new(EgressAuthority::generate().expect("ca"));
    let store = Arc::new(PolicyStore::new());
    let services = Arc::new(ServiceStore::new());
    let connections = Arc::new(ConnectionRegistry::new());
    let service_conns = Arc::new(ServiceConnections::new());

    let mut proxy = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&connections),
    )
    .expect("proxy");
    proxy.use_services(Arc::clone(&services), Arc::clone(&service_conns));

    let (svc_client, svc_server) = tokio::io::duplex(16 * 1024);
    let svc_cell = Arc::new(Mutex::new(Some(svc_client)));
    proxy.use_service_dialer(Arc::new(move |_dial_ctx, _svc_ctx, _port| {
        let cell = Arc::clone(&svc_cell);
        Box::pin(async move {
            let s = cell
                .lock()
                .expect("svc cell")
                .take()
                .expect("single service dial");
            Ok(Box::new(s) as BoxedAsyncStream)
        })
    }));

    services
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41000,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply svc");
    let svc_snap = services.current();
    let route = svc_snap
        .by_host("board.example.internal")
        .expect("route")
        .clone();

    let expiry = now_unix_ms() + 10 * 60 * 1000;
    let current = apply_policy_rev(
        &store,
        &format!(
            r#"{{
                "mode": "allow_list",
                "expires_at_unix_ms": {expiry},
                "rules": [{{"host": "board.example.internal", "rules": [{{"match": {{"path": {{"prefix": "/api/board"}}}}}}]}}]
            }}"#
        ),
        1,
    );

    let send_second_chunk = Arc::new(Notify::new());
    let send_second_srv = Arc::clone(&send_second_chunk);
    let upstream_task = tokio::spawn(async move {
        let (rd, mut wr) = tokio::io::split(svc_server);
        let mut reader = BufReader::new(rd);
        let _ = read_http_request(&mut reader).await;
        wr.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\ne\r\ndata: event1\n\n\r\n",
        )
        .await
        .expect("write event1");
        wr.flush().await.expect("flush event1");
        send_second_srv.notified().await;
        wr.write_all(b"e\r\ndata: event2\n\n\r\n0\r\n\r\n")
            .await
            .expect("write event2");
        wr.flush().await.expect("flush event2");
    });

    let (client, mut proxy_side) = tokio::io::duplex(16 * 1024);
    let connector = guest_tls_connector(&authority);
    let send_second_cli = Arc::clone(&send_second_chunk);
    let guest_task = tokio::spawn(async move {
        let mut tls = connector
            .connect(
                ServerName::try_from("board.example.internal").expect("sni"),
                client,
            )
            .await
            .expect("handshake");
        tls.write_all(
            b"GET /api/board/stream HTTP/1.1\r\nHost: board.example.internal\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
        tls.flush().await.expect("flush");
        let mut reader = BufReader::new(tls);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.expect("read head");
            assert!(n > 0);
            if line == "\r\n" {
                break;
            }
        }
        // First SSE chunk must arrive immediately BEFORE second chunk or EOF is sent.
        let mut sz1 = String::new();
        reader.read_line(&mut sz1).await.expect("sz1");
        let mut ev1 = String::new();
        reader.read_line(&mut ev1).await.expect("ev1");
        assert!(ev1.contains("data: event1"), "unexpected ev1: {ev1:?}");
        let mut blank1 = String::new();
        reader.read_line(&mut blank1).await.expect("blank1");
        let mut crlf1 = String::new();
        reader.read_line(&mut crlf1).await.expect("crlf1");

        send_second_cli.notify_one();

        let mut sz2 = String::new();
        reader.read_line(&mut sz2).await.expect("sz2");
        let mut ev2 = String::new();
        reader.read_line(&mut ev2).await.expect("ev2");
        assert!(ev2.contains("data: event2"), "unexpected ev2: {ev2:?}");
        let mut blank2 = String::new();
        reader.read_line(&mut blank2).await.expect("blank2");
        let mut crlf2 = String::new();
        reader.read_line(&mut crlf2).await.expect("crlf2");
        let mut end_chunk = String::new();
        reader.read_line(&mut end_chunk).await.expect("end_chunk");
        assert_eq!(end_chunk.trim(), "0");
        let mut end_crlf = String::new();
        reader.read_line(&mut end_crlf).await.expect("end_crlf");
        let mut eof = [0u8; 1];
        let _ = reader.read(&mut eof).await;
    });

    let class = classify(&mut proxy_side).await.expect("classify");
    let plan = plan_flow_with_services(
        &current,
        Some(&svc_snap),
        class.class,
        &class.host,
        Some(route.virtual_ip),
        443,
    );
    proxy
        .execute(proxy_side, class, &plan)
        .await
        .expect("flow ok");
    guest_task.await.expect("guest");
    upstream_task.await.expect("upstream join");
}

#[tokio::test]
async fn test_local_service_enforces_response_header_timeout() {
    let authority = Arc::new(EgressAuthority::generate().expect("ca"));
    let store = Arc::new(PolicyStore::new());
    let services = Arc::new(ServiceStore::new());
    let connections = Arc::new(ConnectionRegistry::new());
    let service_conns = Arc::new(ServiceConnections::new());

    let mut proxy = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&connections),
    )
    .expect("proxy");
    proxy.use_timeouts(guest_sandbox_net::egress::EgressTimeouts {
        upstream_header_timeout: std::time::Duration::from_millis(120),
        ..guest_sandbox_net::egress::EgressTimeouts::default()
    });
    proxy.use_services(Arc::clone(&services), Arc::clone(&service_conns));

    let (svc_client, svc_server) = tokio::io::duplex(16 * 1024);
    let svc_cell = Arc::new(Mutex::new(Some(svc_client)));
    proxy.use_service_dialer(Arc::new(move |_dial_ctx, _svc_ctx, _port| {
        let cell = Arc::clone(&svc_cell);
        Box::pin(async move {
            let s = cell
                .lock()
                .expect("svc cell")
                .take()
                .expect("single service dial");
            Ok(Box::new(s) as BoxedAsyncStream)
        })
    }));

    services
        .apply(&[ServiceSpec {
            host: "stall.example.internal".to_string(),
            loopback_port: 41001,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply svc");
    let svc_snap = services.current();
    let route = svc_snap
        .by_host("stall.example.internal")
        .expect("route")
        .clone();

    let expiry = now_unix_ms() + 10 * 60 * 1000;
    let current = apply_policy_rev(
        &store,
        &format!(
            r#"{{
                "mode": "allow_list",
                "expires_at_unix_ms": {expiry},
                "rules": [{{"host": "stall.example.internal", "rules": [{{"match": {{"path": {{"prefix": "/api"}}}}}}]}}]
            }}"#
        ),
        1,
    );

    // Registered service accepts request and never sends response headers.
    let upstream_task = tokio::spawn(async move {
        let (rd, _wr) = tokio::io::split(svc_server);
        let mut reader = BufReader::new(rd);
        let _ = read_http_request(&mut reader).await;
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    });

    let (client, mut proxy_side) = tokio::io::duplex(16 * 1024);
    let connector = guest_tls_connector(&authority);
    let guest_task = tokio::spawn(async move {
        let mut tls = connector
            .connect(
                ServerName::try_from("stall.example.internal").expect("sni"),
                client,
            )
            .await
            .expect("handshake");
        tls.write_all(
            b"GET /api/hang HTTP/1.1\r\nHost: stall.example.internal\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
        tls.flush().await.expect("flush");
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await;
        String::from_utf8_lossy(&resp).into_owned()
    });

    let started = std::time::Instant::now();
    let class = classify(&mut proxy_side).await.expect("classify");
    let plan = plan_flow_with_services(
        &current,
        Some(&svc_snap),
        class.class,
        &class.host,
        Some(route.virtual_ip),
        443,
    );
    let exec_res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        proxy.execute(proxy_side, class, &plan),
    )
    .await
    .expect("service header timeout must bound stalled response");
    assert!(exec_res.is_err(), "stalled service response must fail");
    let resp = guest_task.await.expect("guest");
    assert!(
        resp.starts_with("HTTP/1.1 502"),
        "expected 502 Bad Gateway after service header timeout, got {resp:?}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "expected ~120ms service header timeout, took {:?}",
        started.elapsed()
    );
    upstream_task.abort();
}

#[tokio::test]
async fn test_absent_or_removed_internal_names_never_fall_through_to_direct_or_credentialed_flows()
{
    let empty_services = ServiceStore::new().current();
    let residual_credential_policy = must_policy(
        r#"{
        "mode": "allow_list",
        "rules": [
            {"host": "*"},
            {"host": "*.internal"},
            {"host": "board.example.internal", "rules": [
                {
                    "match": {"path": {"regex": "^/api/board(/.*)?$"}},
                    "transform": [{"name": "authorization", "value": "Bearer board-secret"}]
                }
            ]}
        ],
        "subnets": {"allow": ["10.0.0.0/8", "198.18.0.0/15"]}
    }"#,
    );
    let allow_all_with_subnets = must_policy(
        r#"{
        "mode": "allow_all",
        "subnets": {"allow": ["10.0.0.0/8", "198.18.0.0/15"]}
    }"#,
    );

    for snap in [Some(&empty_services), None] {
        let got = plan_flow_with_services(
            &residual_credential_policy,
            snap,
            FlowClass::Tls,
            "board.example.internal",
            Some("93.184.216.34".parse().expect("ip")),
            443,
        );
        assert_eq!((got.step, got.reason), (Step::Deny, REASON_SERVICE_DENIED));

        let got = plan_flow_with_services(
            &residual_credential_policy,
            snap,
            FlowClass::Tls,
            "board.example.internal",
            Some("10.1.2.3".parse().expect("ip")),
            443,
        );
        assert_eq!((got.step, got.reason), (Step::Deny, REASON_SERVICE_DENIED));

        let got = plan_flow_with_services(
            &residual_credential_policy,
            snap,
            FlowClass::Tls,
            "board.example.internal",
            Some("198.19.254.1".parse().expect("ip")),
            443,
        );
        assert_eq!((got.step, got.reason), (Step::Deny, REASON_SERVICE_DENIED));

        let got = plan_flow_with_services(
            &residual_credential_policy,
            snap,
            FlowClass::Tls,
            "missing.internal",
            Some("93.184.216.34".parse().expect("ip")),
            443,
        );
        assert_eq!((got.step, got.reason), (Step::Deny, REASON_SERVICE_DENIED));

        let got = plan_flow_with_services(
            &residual_credential_policy,
            snap,
            FlowClass::Http,
            "missing.internal",
            Some("10.1.2.3".parse().expect("ip")),
            80,
        );
        assert_eq!((got.step, got.reason), (Step::Deny, REASON_SERVICE_DENIED));

        let got = plan_flow_with_services(
            &allow_all_with_subnets,
            snap,
            FlowClass::Tls,
            "missing.internal",
            Some("93.184.216.34".parse().expect("ip")),
            443,
        );
        assert_eq!((got.step, got.reason), (Step::Deny, REASON_SERVICE_DENIED));

        let got = plan_flow_with_services(
            &allow_all_with_subnets,
            snap,
            FlowClass::Unclassified,
            "",
            Some("198.19.254.9".parse().expect("ip")),
            443,
        );
        assert_eq!((got.step, got.reason), (Step::Deny, REASON_SERVICE_DENIED));

        let got = plan_flow_with_services(
            &allow_all_with_subnets,
            snap,
            FlowClass::Tls,
            "host.containers.internal",
            Some("192.168.64.1".parse().expect("ip")),
            443,
        );
        assert!(
            !(got.step == Step::Deny && got.reason == REASON_SERVICE_DENIED),
            "legacy host.containers.internal was wrongly blocked as a reserved service"
        );
    }

    // Outbound dialer also refuses reserved .internal names and service VIPs.
    let store = Arc::new(PolicyStore::new());
    store
        .apply(allow_all_with_subnets)
        .expect("apply allow_all_with_subnets");
    let connections = Arc::new(ConnectionRegistry::new());
    let proxy = EgressProxy::new(store, None, connections).expect("proxy");
    assert!(
        proxy
            .upstream_dialer()
            .dial_stream_for_revision(1, "board.example.internal", 443, None, false)
            .await
            .is_err(),
        "outbound dialer did not refuse reserved .internal host"
    );
    assert!(
        proxy
            .upstream_dialer()
            .dial_stream_for_revision(1, "198.19.254.1", 443, None, false)
            .await
            .is_err(),
        "outbound dialer did not refuse service VIP"
    );
}

#[tokio::test]
async fn test_service_remove_and_readd_same_host_port_rejects_stale_plan_and_in_flight_dial() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let loopback_port = listener.local_addr().expect("addr").port();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&upstream_hits);

    let server_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let (rd, mut wr) = tokio::io::split(tcp);
                let mut reader = BufReader::new(rd);
                if read_http_request(&mut reader).await.is_some() {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = wr
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                        )
                        .await;
                    let _ = wr.flush().await;
                }
            });
        }
    });

    let authority = Arc::new(EgressAuthority::generate().expect("ca"));
    let store = Arc::new(PolicyStore::new());
    let services = Arc::new(ServiceStore::new());
    let connections = Arc::new(ConnectionRegistry::new());
    let service_conns = Arc::new(ServiceConnections::new());

    let mut proxy = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&connections),
    )
    .expect("proxy");
    proxy.use_services(Arc::clone(&services), Arc::clone(&service_conns));

    services
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply svc");
    let gen1_snap = services.current();
    let gen1_route = gen1_snap
        .by_host("board.example.internal")
        .expect("gen1 route")
        .clone();

    let expiry = now_unix_ms() + 5 * 60 * 1000;
    let current = apply_policy_rev(
        &store,
        &format!(
            r#"{{
                "mode": "allow_list",
                "expires_at_unix_ms": {expiry},
                "rules": [{{
                    "host": "board.example.internal",
                    "rules": [{{
                        "match": {{"path": {{"prefix": "/api/board"}}}},
                        "transform": [{{"name": "authorization", "value": "Bearer board-secret"}}]
                    }}]
                }}]
            }}"#
        ),
        1,
    );

    let stale_plan = plan_flow_with_services(
        &current,
        Some(&gen1_snap),
        FlowClass::Tls,
        "board.example.internal",
        Some(gen1_route.virtual_ip),
        443,
    );
    assert_eq!(stale_plan.step, Step::InterceptTls);
    assert!(stale_plan.service.is_some());

    // Part 1: Pause in-flight dial while removing and re-adding the exact same host & port.
    let dial_entered = Arc::new(Notify::new());
    let dial_canceled = Arc::new(Notify::new());
    let release_dial = Arc::new(Notify::new());

    let de = Arc::clone(&dial_entered);
    let dc = Arc::clone(&dial_canceled);
    let rd = Arc::clone(&release_dial);
    proxy.use_service_dialer(Arc::new(
        move |_dial_ctx: DialContext, mut svc_ctx: ServiceContext, port: u16| {
            let de = Arc::clone(&de);
            let dc = Arc::clone(&dc);
            let rd = Arc::clone(&rd);
            Box::pin(async move {
                tokio::spawn(async move {
                    svc_ctx.cancelled().await;
                    dc.notify_one();
                });
                de.notify_one();
                rd.notified().await;
                let tcp = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
                    .await
                    .map_err(|e| NetError::Backend(e.to_string()))?;
                Ok(Box::new(tcp) as BoxedAsyncStream)
            })
        },
    ));

    let (client, mut proxy_side) = tokio::io::duplex(64 * 1024);
    let proxy_c = proxy.clone();
    let current_c = current.clone();
    let gen1_snap_c = gen1_snap.clone();
    let gen1_vip = gen1_route.virtual_ip;
    let flow_task = tokio::spawn(async move {
        let class = classify(&mut proxy_side).await.expect("classify");
        let plan = plan_flow_with_services(
            &current_c,
            Some(&gen1_snap_c),
            class.class,
            &class.host,
            Some(gen1_vip),
            443,
        );
        proxy_c.execute(proxy_side, class, &plan).await
    });

    let connector = guest_tls_connector(&authority);
    let mut tls_client = connector
        .connect(
            ServerName::try_from("board.example.internal").expect("sni"),
            client,
        )
        .await
        .expect("handshake");
    tls_client
        .write_all(
            b"GET /api/board/messages HTTP/1.1\r\nHost: board.example.internal\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
    tls_client.flush().await.expect("flush");

    tokio::time::timeout(StdDuration::from_secs(2), dial_entered.notified())
        .await
        .expect("in-flight dial did not start");

    let (removed, changed) = services.apply(&[]).expect("remove");
    assert!(changed);
    assert_eq!(removed.len(), 1);
    let gen1_key = ServiceKey {
        host: removed[0].host.clone(),
        loopback_port: removed[0].loopback_port,
        generation: removed[0].generation,
    };
    service_conns.retire(&gen1_key);
    services
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("re-add");

    tokio::time::timeout(StdDuration::from_secs(2), dial_canceled.notified())
        .await
        .expect("in-flight dial context was not cancelled by service retirement");

    assert!(
        service_conns
            .add_if_active(
                gen1_key.clone(),
                || services.matches(&gen1_key.host, gen1_key.loopback_port, gen1_key.generation),
                Arc::new(NoopCloser)
            )
            .is_none(),
        "ServiceConnections admitted stale generation after remove+re-add"
    );

    release_dial.notify_waiters();
    tokio::time::timeout(StdDuration::from_secs(2), flow_task)
        .await
        .expect("in-flight handler exit")
        .expect("join")
        .ok();
    drop(tls_client);
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "stale in-flight dial reached upstream"
    );

    // Part 2: Executing stale gen1 plan after remove+re-add must fail closed.
    let mut proxy_direct = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&connections),
    )
    .expect("proxy_direct");
    proxy_direct.use_services(Arc::clone(&services), Arc::clone(&service_conns));

    let (stale_client, mut stale_proxy_side) = tokio::io::duplex(64 * 1024);
    let stale_plan_c = stale_plan.clone();
    let proxy_d = proxy_direct.clone();
    let stale_task = tokio::spawn(async move {
        let class = classify(&mut stale_proxy_side).await.expect("classify");
        proxy_d
            .execute(stale_proxy_side, class, &stale_plan_c)
            .await
    });
    let _stale_tls = connector
        .connect(
            ServerName::try_from("board.example.internal").expect("sni"),
            stale_client,
        )
        .await;
    assert!(
        stale_task.await.expect("stale join").is_err(),
        "stale gen1 plan succeeded after remove+re-add"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // Part 3: Fresh gen2 plan succeeds normally.
    let gen2_snap = services.current();
    let gen2_route = gen2_snap
        .by_host("board.example.internal")
        .expect("gen2 route")
        .clone();
    let (fresh_client, mut fresh_proxy_side) = tokio::io::duplex(64 * 1024);
    let fresh_task = tokio::spawn(async move {
        let class = classify(&mut fresh_proxy_side).await.expect("classify");
        let plan = plan_flow_with_services(
            &current,
            Some(&gen2_snap),
            class.class,
            &class.host,
            Some(gen2_route.virtual_ip),
            443,
        );
        proxy_direct.execute(fresh_proxy_side, class, &plan).await
    });
    let mut fresh_tls = connector
        .connect(
            ServerName::try_from("board.example.internal").expect("sni"),
            fresh_client,
        )
        .await
        .expect("fresh handshake");
    fresh_tls
        .write_all(
            b"GET /api/board/messages HTTP/1.1\r\nHost: board.example.internal\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
    fresh_tls.flush().await.expect("flush");
    let mut reader = BufReader::new(fresh_tls);
    let (status, _, _) = read_http_response(&mut reader).await.expect("read");
    assert_eq!(status, 200);
    fresh_task.await.expect("join").expect("fresh ok");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    server_task.abort();
}

struct NotifyCloser(Arc<AtomicBool>, Arc<Notify>);
impl FlowCloser for NotifyCloser {
    fn close(&self) {
        self.0.store(true, Ordering::SeqCst);
        self.1.notify_waiters();
    }
}

#[tokio::test]
async fn test_owner_loss_revokes_authority_before_port_reuse_and_blocks_revival() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let loopback_port = addr.port();

    let stream_started = Arc::new(Notify::new());
    let release_stream = Arc::new(Notify::new());
    let last_headers: Arc<Mutex<(String, String)>> = Arc::new(Mutex::new(Default::default()));

    let ss_srv = Arc::clone(&stream_started);
    let rs_srv = Arc::clone(&release_stream);
    let lh_srv = Arc::clone(&last_headers);
    let (stop_accept_tx, mut stop_accept_rx) = tokio::sync::oneshot::channel::<()>();
    let legit_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_accept_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let ss = Arc::clone(&ss_srv);
                    let rs = Arc::clone(&rs_srv);
                    let lh = Arc::clone(&lh_srv);
                    tokio::spawn(async move {
                        let (rd, mut wr) = tokio::io::split(tcp);
                        let mut reader = BufReader::new(rd);
                        if let Some(req) = read_http_request(&mut reader).await {
                            *lh.lock().expect("lh") = (
                                req.header_get("Authorization").unwrap_or("").to_string(),
                                req.header_get("X-Board-Profile").unwrap_or("").to_string(),
                            );
                            if req.decoded_path == "/api/board/stream" {
                                let _ = wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nc\r\ndata: live\n\n\r\n").await;
                                let _ = wr.flush().await;
                                ss.notify_one();
                                rs.notified().await;
                                return;
                            }
                            let _ = wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}").await;
                            let _ = wr.flush().await;
                        }
                    });
                }
            }
        }
        drop(listener);
    });

    let authority = Arc::new(EgressAuthority::generate().expect("ca"));
    let store = Arc::new(PolicyStore::new());
    let services = Arc::new(ServiceStore::new());
    let connections = Arc::new(ConnectionRegistry::new());
    let service_conns = Arc::new(ServiceConnections::new());

    let mut proxy = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&connections),
    )
    .expect("proxy");
    proxy.use_services(Arc::clone(&services), Arc::clone(&service_conns));

    services
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply svc");
    let svc_snap = services.current();
    let route = svc_snap
        .by_host("board.example.internal")
        .expect("route")
        .clone();

    let expiry = now_unix_ms() + 45 * 60 * 1000;
    let current = apply_policy_rev(
        &store,
        &format!(
            r#"{{
                "mode": "allow_list",
                "expires_at_unix_ms": {expiry},
                "rules": [
                    {{"host": "api.example.com"}},
                    {{
                        "host": "board.example.internal",
                        "rules": [{{
                            "match": {{"path": {{"prefix": "/api/board"}}}},
                            "transform": [
                                {{"name": "authorization", "value": "Bearer synthetic-board-secret"}},
                                {{"name": "x-board-profile", "value": "coordinator"}}
                            ]
                        }}]
                    }}
                ]
            }}"#
        ),
        1,
    );
    connections.revoke(1);

    // 1. Open live SSE stream and track unrelated external connection.
    let ext_closed = Arc::new(AtomicBool::new(false));
    let ext_notify = Arc::new(Notify::new());
    let _ext_reg = connections
        .add_for_revision(
            current.revision,
            Arc::new(NotifyCloser(
                Arc::clone(&ext_closed),
                Arc::clone(&ext_notify),
            )),
        )
        .expect("register external connection");

    let (stream_client, mut stream_proxy_side) = tokio::io::duplex(64 * 1024);
    let proxy_s = proxy.clone();
    let current_s = current.clone();
    let svc_snap_s = svc_snap.clone();
    let vip = route.virtual_ip;
    let stream_task = tokio::spawn(async move {
        let class = classify(&mut stream_proxy_side).await.expect("classify");
        let plan = plan_flow_with_services(
            &current_s,
            Some(&svc_snap_s),
            class.class,
            &class.host,
            Some(vip),
            443,
        );
        proxy_s.execute(stream_proxy_side, class, &plan).await
    });

    let connector = guest_tls_connector(&authority);
    let mut stream_tls = connector
        .connect(
            ServerName::try_from("board.example.internal").expect("sni"),
            stream_client,
        )
        .await
        .expect("stream handshake");
    stream_tls
        .write_all(b"GET /api/board/stream HTTP/1.1\r\nHost: board.example.internal\r\n\r\n")
        .await
        .expect("write");
    stream_tls.flush().await.expect("flush");
    let mut s_reader = BufReader::new(stream_tls);
    let mut line = String::new();
    loop {
        line.clear();
        let n = s_reader.read_line(&mut line).await.expect("read head");
        assert!(n > 0);
        if line == "\r\n" {
            break;
        }
    }
    tokio::time::timeout(StdDuration::from_secs(2), stream_started.notified())
        .await
        .expect("stream started");
    let mut chunk_sz = String::new();
    s_reader.read_line(&mut chunk_sz).await.expect("chunk sz");
    let mut sse_line = String::new();
    s_reader.read_line(&mut sse_line).await.expect("sse");
    assert!(sse_line.contains("data: live"));
    let (lh_auth, lh_prof) = last_headers.lock().expect("lh").clone();
    assert_eq!(lh_auth, "Bearer synthetic-board-secret");
    assert_eq!(lh_prof, "coordinator");

    // 2. Start an in-flight board dial that pauses until after owner loss + port reuse.
    let dial_entered = Arc::new(Notify::new());
    let dial_canceled = Arc::new(Notify::new());
    let release_dial = Arc::new(Notify::new());
    let de = Arc::clone(&dial_entered);
    let dc = Arc::clone(&dial_canceled);
    let rd = Arc::clone(&release_dial);
    proxy.use_service_dialer(Arc::new(
        move |_dial_ctx: DialContext, mut svc_ctx: ServiceContext, port: u16| {
            let de = Arc::clone(&de);
            let dc = Arc::clone(&dc);
            let rd = Arc::clone(&rd);
            Box::pin(async move {
                tokio::spawn(async move {
                    svc_ctx.cancelled().await;
                    dc.notify_one();
                });
                de.notify_one();
                rd.notified().await;
                let tcp = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
                    .await
                    .map_err(|e| NetError::Backend(e.to_string()))?;
                Ok(Box::new(tcp) as BoxedAsyncStream)
            })
        },
    ));

    let (inflight_client, mut inflight_proxy_side) = tokio::io::duplex(64 * 1024);
    let proxy_i = proxy.clone();
    let current_i = current.clone();
    let svc_snap_i = svc_snap.clone();
    let inflight_task = tokio::spawn(async move {
        let class = classify(&mut inflight_proxy_side).await.expect("classify");
        let plan = plan_flow_with_services(
            &current_i,
            Some(&svc_snap_i),
            class.class,
            &class.host,
            Some(vip),
            443,
        );
        proxy_i.execute(inflight_proxy_side, class, &plan).await
    });
    let mut inflight_tls = connector
        .connect(
            ServerName::try_from("board.example.internal").expect("sni"),
            inflight_client,
        )
        .await
        .expect("inflight handshake");
    inflight_tls
        .write_all(
            b"GET /api/board/messages HTTP/1.1\r\nHost: board.example.internal\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
    inflight_tls.flush().await.expect("flush");
    tokio::time::timeout(StdDuration::from_secs(2), dial_entered.notified())
        .await
        .expect("in-flight dial did not start");

    // 3. Abrupt owner exit: revoke everything, close legit listener, rebind same port with imposter.
    services.revoke();
    store.revoke();
    service_conns.retire_all();
    connections.close();
    release_stream.notify_waiters();
    let _ = stop_accept_tx.send(());
    let _ = legit_task.await;

    let reuser_listener = TcpListener::bind(addr).await.expect("rebind loopback port");
    let reuser_requests = Arc::new(AtomicUsize::new(0));
    let reuser_leaked = Arc::new(AtomicUsize::new(0));
    let rr = Arc::clone(&reuser_requests);
    let rl = Arc::clone(&reuser_leaked);
    let reuser_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = reuser_listener.accept().await {
            let rr = Arc::clone(&rr);
            let rl = Arc::clone(&rl);
            tokio::spawn(async move {
                let (rd, mut wr) = tokio::io::split(tcp);
                let mut reader = BufReader::new(rd);
                if let Some(req) = read_http_request(&mut reader).await {
                    rr.fetch_add(1, Ordering::SeqCst);
                    if req.header_get("Authorization").is_some()
                        || req.header_get("X-Board-Profile").is_some()
                    {
                        rl.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = wr
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = wr.flush().await;
                }
            });
        }
    });

    tokio::time::timeout(StdDuration::from_secs(2), stream_task)
        .await
        .expect("owner loss did not retire active board stream")
        .expect("join")
        .ok();
    assert!(
        ext_closed.load(Ordering::SeqCst),
        "owner loss did not close external connection"
    );
    tokio::time::timeout(StdDuration::from_secs(2), dial_canceled.notified())
        .await
        .expect("owner loss did not cancel in-flight dial");
    release_dial.notify_waiters();
    tokio::time::timeout(StdDuration::from_secs(2), inflight_task)
        .await
        .expect("in-flight flow did not finish")
        .expect("join")
        .ok();
    drop(s_reader);
    drop(inflight_tls);

    // 4. Pre-captured plan and fresh planning fail closed, never reaching reused port.
    let mut proxy_after = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&connections),
    )
    .expect("proxy_after");
    proxy_after.use_services(Arc::clone(&services), Arc::clone(&service_conns));
    let captured_plan = plan_flow_with_services(
        &current,
        Some(&svc_snap),
        FlowClass::Tls,
        "board.example.internal",
        Some(vip),
        443,
    );
    let (stale_client, mut stale_proxy_side) = tokio::io::duplex(64 * 1024);
    let stale_task = tokio::spawn(async move {
        let class = classify(&mut stale_proxy_side).await.expect("classify");
        proxy_after
            .execute(stale_proxy_side, class, &captured_plan)
            .await
    });
    let _ = connector
        .connect(
            ServerName::try_from("board.example.internal").expect("sni"),
            stale_client,
        )
        .await;
    assert!(
        stale_task.await.expect("stale join").is_err(),
        "pre-captured board plan executed after owner loss"
    );

    let revoked_svc_snap = services.current();
    let fresh_plan = plan_flow_with_services(
        &store.current(),
        Some(&revoked_svc_snap),
        FlowClass::Tls,
        "board.example.internal",
        Some(vip),
        443,
    );
    assert_eq!(fresh_plan.step, Step::Deny);
    assert_eq!(reuser_requests.load(Ordering::SeqCst), 0);
    assert_eq!(reuser_leaked.load(Ordering::SeqCst), 0);

    // 5. No revive-after-revoke at any layer.
    assert_eq!(
        services.apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }]),
        Err(NetError::ServicesRevoked)
    );
    assert_eq!(
        store.apply(PolicySnapshot {
            revision: 99,
            mode: PolicyMode::AllowList,
            expires_at_unix_ms: expiry,
            allowed_hosts: vec!["api.example.com".to_string()],
            ..PolicySnapshot::default()
        }),
        Err(NetError::AuthorityRevoked)
    );
    connections.revoke(99);
    assert!(
        connections
            .add_for_revision(99, Arc::new(NoopCloser))
            .is_none(),
        "Connections admitted flow after Close + higher Revoke"
    );
    assert!(
        service_conns
            .add_if_active(
                ServiceKey {
                    host: route.host,
                    loopback_port,
                    generation: route.generation,
                },
                || false,
                Arc::new(NoopCloser)
            )
            .is_none(),
        "ServiceConnections admitted flow after RetireAll"
    );

    reuser_task.abort();
}

#[tokio::test]
async fn test_service_tls_refuses_reused_port_before_owner_revocation() {
    let (identity_cfg, encoded_cert) = issue_service_test_identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let port = addr.port();

    let received = Arc::new(AtomicUsize::new(0));
    let rec_srv = Arc::clone(&received);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let legit_task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(identity_cfg);
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acc = acceptor.clone();
                    let rec = Arc::clone(&rec_srv);
                    tokio::spawn(async move {
                        if let Ok(tls) = acc.accept(tcp).await {
                            let (rd, mut wr) = tokio::io::split(tls);
                            let mut reader = BufReader::new(rd);
                            if let Some(req) = read_http_request(&mut reader).await {
                                assert_eq!(req.header_get("Authorization"), Some("Bearer synthetic-board-secret"));
                                rec.fetch_add(1, Ordering::SeqCst);
                                let _ = wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nboard").await;
                                let _ = wr.flush().await;
                            }
                        }
                    });
                }
            }
        }
        drop(listener);
    });

    let authority = Arc::new(EgressAuthority::generate().expect("ca"));
    let services = Arc::new(ServiceStore::new());
    let mut spec = ServiceSpec {
        host: "board.example.internal".to_string(),
        loopback_port: port,
        protocol: "tls-http".to_string(),
        server_certificate: encoded_cert,
    };
    services
        .apply(std::slice::from_ref(&spec))
        .expect("apply service");
    let svc_snap = services.current();
    let route = svc_snap
        .by_host("board.example.internal")
        .expect("route")
        .clone();

    let store = Arc::new(PolicyStore::new());
    let expiry = now_unix_ms() + 10 * 60 * 1000;
    let current = apply_policy_rev(
        &store,
        &format!(
            r#"{{
                "mode": "allow_list",
                "expires_at_unix_ms": {expiry},
                "rules": [{{
                    "host": "board.example.internal",
                    "rules": [{{
                        "match": {{"path": {{"prefix": "/api/board"}}}},
                        "transform": [{{"name": "authorization", "value": "Bearer synthetic-board-secret"}}]
                    }}]
                }}]
            }}"#
        ),
        1,
    );
    let connections = Arc::new(ConnectionRegistry::new());
    let service_conns = Arc::new(ServiceConnections::new());
    let mut proxy = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&connections),
    )
    .expect("proxy");
    proxy.use_services(Arc::clone(&services), Arc::clone(&service_conns));

    let run_service_req = |svc_snap_arg: guest_sandbox_net::policy::ServiceSnapshot| {
        let proxy = proxy.clone();
        let authority = Arc::clone(&authority);
        let current = current.clone();
        let vip = route.virtual_ip;
        async move {
            let (client, mut proxy_side) = tokio::io::duplex(64 * 1024);
            let connector = guest_tls_connector(&authority);
            let guest_task = tokio::spawn(async move {
                let mut tls = connector
                    .connect(
                        ServerName::try_from("board.example.internal").expect("sni"),
                        client,
                    )
                    .await
                    .expect("handshake");
                tls.write_all(
                    b"GET /api/board HTTP/1.1\r\nHost: board.example.internal\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write");
                tls.flush().await.expect("flush");
                let mut reader = BufReader::new(tls);
                read_http_response(&mut reader).await.expect("read")
            });
            let class = classify(&mut proxy_side).await.expect("classify");
            let plan = plan_flow_with_services(
                &current,
                Some(&svc_snap_arg),
                class.class,
                &class.host,
                Some(vip),
                443,
            );
            let flow_res = proxy.execute(proxy_side, class, &plan).await;
            let resp = guest_task.await.expect("guest join");
            (flow_res, resp)
        }
    };

    // 1. Qualified listener succeeds.
    let (flow_res, (status, _, body)) = run_service_req(svc_snap.clone()).await;
    flow_res.expect("qualified listener flow");
    assert_eq!(status, 200);
    assert_eq!(body, b"board");
    assert_eq!(received.load(Ordering::SeqCst), 1);

    // Renewal with identical spec does not change authority.
    let (_, changed) = services
        .apply(std::slice::from_ref(&spec))
        .expect("renew identical");
    assert!(!changed);

    // Close qualified listener; bind plaintext imposter on same port before revocation.
    let _ = stop_tx.send(());
    let _ = legit_task.await;

    let plain_listener = TcpListener::bind(addr).await.expect("bind plain imposter");
    let observed: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_srv = Arc::clone(&observed);
    let plain_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = plain_listener.accept().await {
            let mut buf = [0u8; 8192];
            let n = tcp.read(&mut buf).await.unwrap_or(0);
            *obs_srv.lock().expect("obs") = buf[..n].to_vec();
            let _ = tcp
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
        drop(plain_listener);
    });

    let (flow_res, (status, _, _)) = run_service_req(svc_snap.clone()).await;
    assert!(
        flow_res.is_err(),
        "reused plaintext listener was authorized"
    );
    assert_eq!(status, 502);
    let _ = plain_task.await;

    let raw_bytes = observed.lock().expect("obs").clone();
    assert!(!raw_bytes.is_empty(), "imposter saw no TLS ClientHello");
    assert_eq!(raw_bytes[0], 0x16, "expected TLS handshake record");
    let raw_str = String::from_utf8_lossy(&raw_bytes);
    assert!(!raw_str.contains("synthetic-board-secret"));
    assert!(!raw_str.contains("/api/board"));
    assert!(
        services.matches(&route.host, route.loopback_port, route.generation),
        "test accidentally revoked authority"
    );

    // 2. TLS 1.3 listener with wrong certificate/key also fails closed.
    let (wrong_cfg, wrong_encoded) = issue_service_test_identity();
    let wrong_listener = TcpListener::bind(addr).await.expect("bind wrong tls");
    let imposter_hits = Arc::new(AtomicUsize::new(0));
    let ih_srv = Arc::clone(&imposter_hits);
    let wrong_task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(wrong_cfg);
        if let Ok((tcp, _)) = wrong_listener.accept().await {
            if let Ok(tls) = acceptor.accept(tcp).await {
                let (rd, mut wr) = tokio::io::split(tls);
                let mut reader = BufReader::new(rd);
                if read_http_request(&mut reader).await.is_some() {
                    ih_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = wr
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            }
        }
    });

    let (flow_res, (status, _, _)) = run_service_req(svc_snap.clone()).await;
    assert!(flow_res.is_err(), "replacement TLS identity was authorized");
    assert_eq!(status, 502);
    assert_eq!(imposter_hits.load(Ordering::SeqCst), 0);
    assert_eq!(received.load(Ordering::SeqCst), 1);
    wrong_task.abort();

    // 3. Identity replacement retires old generation even at the same numeric port.
    spec.server_certificate = wrong_encoded;
    let (removed, changed) = services.apply(&[spec]).expect("replace identity");
    assert!(changed);
    assert_eq!(removed.len(), 1);
    assert!(!services.matches(&route.host, route.loopback_port, route.generation));
}

#[test]
fn test_authenticated_service_requires_certificate() {
    for encoded in [
        String::new(),
        "bad-base64!".to_string(),
        BASE64.encode(b"not a certificate"),
    ] {
        let res = validate_service_specs(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41000,
            protocol: "tls-http".to_string(),
            server_certificate: encoded.clone(),
        }]);
        assert!(res.is_err(), "accepted invalid certificate {encoded:?}");
    }
}
