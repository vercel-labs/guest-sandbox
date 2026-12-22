#![allow(missing_docs)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use guest_sandbox_scb::proxy::{AsyncStream, BoxedAsyncStream};
use guest_sandbox_scb::{
    parse_authoring_grant, parse_authoring_grants, render_guest_artifacts, CertAuthority, Clock,
    EnvSecretSource, ErrorCode, GrantRefreshConfig, GrantRefreshManager, GrantStore,
    OnePasswordSecretSource, OpCommandOutput, OpCommandRunner, ScbError, ScbProxy,
    SecretResolverRegistry, UpstreamDialer,
};
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

struct FakeClock(AtomicI64);

impl FakeClock {
    fn new(ts: OffsetDateTime) -> Self {
        Self(AtomicI64::new(ts.unix_timestamp()))
    }

    fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst))
            .expect("valid unix timestamp")
    }
}

struct SequenceOpRunner {
    responses: Mutex<Vec<Result<String, ScbError>>>,
    calls: AtomicUsize,
}

impl SequenceOpRunner {
    fn new(responses: Vec<Result<String, ScbError>>) -> Self {
        Self {
            responses: Mutex::new(responses),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl OpCommandRunner for SequenceOpRunner {
    fn read_secret<'a>(
        &'a self,
        _uri: &'a str,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<OpCommandOutput, ScbError>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let next = {
            let mut guard = self.responses.lock().unwrap();
            if guard.len() > 1 {
                guard.remove(0)
            } else {
                guard.first().cloned().unwrap_or_else(|| {
                    Err(ScbError::new(
                        ErrorCode::UpstreamFailed,
                        "no mock op responses configured",
                    ))
                })
            }
        };
        Box::pin(async move {
            match next {
                Ok(secret) => Ok(OpCommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: Zeroizing::new(secret.into_bytes()),
                    stderr_summary: None,
                }),
                Err(err) => Err(err),
            }
        })
    }
}

struct RecordingDialer {
    captured_auth_headers: Arc<Mutex<Vec<String>>>,
}

impl UpstreamDialer for RecordingDialer {
    fn dial_upstream<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
        _is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        let captured = self.captured_auth_headers.clone();
        Box::pin(async move {
            let (proxy_side, upstream_side) = tokio::io::duplex(16 * 1024);
            tokio::spawn(async move {
                let mut reader = BufReader::new(upstream_side);
                loop {
                    let mut req_line = String::new();
                    match reader.read_line(&mut req_line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let mut auth_val = None;
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("authorization") {
                                auth_val = Some(v.trim().to_owned());
                            } else if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if content_len > 0 {
                        let mut body = vec![0u8; content_len];
                        let _ = reader.read_exact(&mut body).await;
                    }
                    if let Some(auth) = auth_val {
                        captured.lock().unwrap().push(auth);
                    }
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    if reader.get_mut().write_all(resp).await.is_err() {
                        break;
                    }
                    let _ = reader.get_mut().flush().await;
                }
            });
            let boxed: Box<dyn AsyncStream> = Box::new(proxy_side);
            Ok(boxed)
        })
    }
}

async fn send_https_request_on_tls(
    tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    host: &str,
    placeholder: &str,
) -> String {
    let req = format!(
        "GET /v1/ping HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {placeholder}\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = tls.read(&mut chunk).await.unwrap();
        if n == 0 {
            return String::from_utf8_lossy(&resp).into_owned();
        }
        resp.extend_from_slice(&chunk[..n]);
        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let headers_str = String::from_utf8_lossy(&resp[..header_end]);
    let content_length = headers_str
        .lines()
        .skip(1)
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);

    let total_len = header_end + content_length;
    while resp.len() < total_len {
        let n = tls.read(&mut chunk).await.unwrap();
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&resp[..resp.len().min(total_len)]).into_owned()
}

async fn connect_tls_client(
    addr: std::net::SocketAddr,
    ca: &CertAuthority,
    host: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let roots = ca.root_cert_store().unwrap();
    #[allow(deprecated)]
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from(host.to_owned()).unwrap();
    connector.connect(sni, tcp).await.unwrap()
}

fn sample_op_and_env_grants() -> Vec<serde_json::Value> {
    vec![
        json!({
            "spec_version": "0.1",
            "grant_id": "gr-op-rot",
            "mode": "placeholder",
            "expires_at": "2026-12-08T00:02:00Z",
            "x-owner": "wave1",
            "profile": {
                "spec_version": "0.1",
                "id": "gh",
                "credentials": [{
                    "id": "token",
                    "placeholder_prefix": "ghp_scb_",
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }],
                    "env": ["GITHUB_TOKEN"]
                }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "token": {
                    "secret": { "kind": "ref", "uri": "op://Work/GitHub/token" }
                }
            }
        }),
        json!({
            "spec_version": "0.1",
            "grant_id": "gr-env-inline",
            "mode": "placeholder",
            "expires_at": "2026-12-08T01:00:00Z",
            "profile": {
                "spec_version": "0.1",
                "id": "dev",
                "credentials": [{
                    "id": "key",
                    "placements": [{ "kind": "header", "name": "x-api-key" }],
                    "env": ["DEV_KEY"]
                }],
                "endpoints": [{ "host": "dev.example.test", "port": 443 }]
            },
            "bindings": {
                "key": {
                    "secret": { "kind": "ref", "uri": "env://LOCAL_DEV_KEY" }
                }
            }
        }),
    ]
}

#[tokio::test]
async fn background_refresh_rotates_op_secret_while_preserving_placeholder_and_keepalive() {
    let t0 = OffsetDateTime::parse("2026-12-08T00:00:00Z", &Rfc3339).unwrap();
    let clock = Arc::new(FakeClock::new(t0));
    let store = GrantStore::with_clock(clock.clone());
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let captured_auth = Arc::new(Mutex::new(Vec::new()));
    let dialer = Arc::new(RecordingDialer {
        captured_auth_headers: captured_auth.clone(),
    });
    let proxy = ScbProxy::new(store.clone(), ca.clone(), dialer);

    let op_runner = Arc::new(SequenceOpRunner::new(vec![
        Ok("real-op-secret-v1".to_owned()),
        Ok("real-op-secret-v2".to_owned()),
    ]));
    let mut env_vars = BTreeMap::new();
    env_vars.insert("LOCAL_DEV_KEY".to_owned(), "env-secret-123".to_owned());

    let mut registry = SecretResolverRegistry::new();
    registry.register(Arc::new(OnePasswordSecretSource::with_runner(
        op_runner.clone(),
    )));
    registry.register(Arc::new(EnvSecretSource::from_map(env_vars)));

    let manager = GrantRefreshManager::with_config(
        proxy.clone(),
        Arc::new(registry),
        GrantRefreshConfig {
            refresh_lead_time: time::Duration::seconds(30),
            retry_backoff: time::Duration::seconds(5),
            poll_interval: Duration::from_millis(15),
            periodic_refresh_interval: None,
            clock: clock.clone(),
        },
    );

    let resolved = manager
        .set_grants_json(&sample_op_and_env_grants())
        .await
        .unwrap();
    assert_eq!(resolved.len(), 2);
    assert_eq!(op_runner.call_count(), 1);
    let initial_ph = resolved[0].bindings["token"]
        .placeholder
        .as_ref()
        .unwrap()
        .as_str()
        .to_owned();
    assert!(initial_ph.starts_with("ghp_scb_"));

    let rendered = render_guest_artifacts(&resolved[0]).unwrap();
    assert_eq!(rendered.env["GITHUB_TOKEN"], initial_ph);
    assert!(!rendered.env["GITHUB_TOKEN"].contains("real-op-secret"));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy_clone = proxy.clone();
    let accept_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = proxy_clone
            .serve_intercepted_tls(tcp, Some("api.example.test"), Some(443))
            .await;
    });

    let mut tls = connect_tls_client(addr, &ca, "api.example.test").await;
    let resp1 = send_https_request_on_tls(&mut tls, "api.example.test", &initial_ph).await;
    assert!(resp1.starts_with("HTTP/1.1 200 OK"), "resp1={resp1}");

    clock.advance(95);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while op_runner.call_count() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "background refresh task did not trigger before deadline"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let push_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while store.redact_secrets("real-op-secret-v2") != "[REDACTED]" {
        assert!(tokio::time::Instant::now() < push_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        store.redact_secrets("real-op-secret-v1"),
        "real-op-secret-v1"
    );
    assert_eq!(store.redact_secrets("env-secret-123"), "[REDACTED]");
    assert_eq!(store.summaries().len(), 2);

    let resp2 = send_https_request_on_tls(&mut tls, "api.example.test", &initial_ph).await;
    assert!(resp2.starts_with("HTTP/1.1 200 OK"), "resp2={resp2}");

    let headers = captured_auth.lock().unwrap().clone();
    assert_eq!(
        headers,
        vec![
            "Bearer real-op-secret-v1".to_owned(),
            "Bearer real-op-secret-v2".to_owned(),
        ]
    );

    drop(tls);
    let _ = accept_task.await;
    manager.shutdown().await;
}

#[test]
fn authoring_grant_parser_handles_inline_ref_and_inject_conflicts() {
    let bad_batch = vec![
        json!({
            "spec_version": "0.1",
            "grant_id": "inj-a",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "inject",
            "profile": {
                "spec_version": "0.1",
                "id": "p1",
                "credentials": [{ "id": "k", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": { "k": { "secret": { "kind": "inline", "value": "inject-secret-1" } } }
        }),
        json!({
            "spec_version": "0.1",
            "grant_id": "inj-b",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "inject",
            "profile": {
                "spec_version": "0.1",
                "id": "p2",
                "credentials": [{ "id": "k", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "*.example.test", "port": 443 }]
            },
            "bindings": { "k": { "secret": { "kind": "ref", "uri": "env://SOME_VAR" } } }
        }),
    ];
    assert_eq!(
        parse_authoring_grants(&bad_batch).unwrap_err().code,
        ErrorCode::GrantConflict
    );

    let single = json!({
        "spec_version": "0.1",
        "grant_id": "gr-ref-1",
        "mode": "placeholder",
        "expires_at": "2099-01-01T00:00:00Z",
        "x-custom-meta": "ok",
        "profile": {
            "spec_version": "0.1",
            "id": "api",
            "credentials": [{ "id": "t", "placements": [{ "kind": "query", "param": "key" }] }],
            "endpoints": [{ "host": "api.example.test", "port": 443 }]
        },
        "bindings": {
            "t": {
                "x-source": "op",
                "secret": { "kind": "ref", "uri": "op://Vault/Item/key" }
            }
        }
    });
    let parsed = parse_authoring_grant(&single).unwrap();
    assert_eq!(parsed.grant_id, "gr-ref-1");
}

#[tokio::test]
async fn external_revoke_is_not_resurrected_on_refresh() {
    let t0 = OffsetDateTime::parse("2026-12-08T00:00:00Z", &Rfc3339).unwrap();
    let clock = Arc::new(FakeClock::new(t0));
    let store = GrantStore::with_clock(clock.clone());
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let dialer = Arc::new(RecordingDialer {
        captured_auth_headers: Arc::new(Mutex::new(Vec::new())),
    });
    let proxy = ScbProxy::new(store.clone(), ca, dialer);

    let op_runner = Arc::new(SequenceOpRunner::new(vec![
        Ok("op-v1".to_owned()),
        Ok("op-v2".to_owned()),
    ]));
    let mut registry = SecretResolverRegistry::new();
    registry.register(Arc::new(OnePasswordSecretSource::with_runner(op_runner)));

    let manager = GrantRefreshManager::with_config(
        proxy.clone(),
        Arc::new(registry),
        GrantRefreshConfig {
            refresh_lead_time: time::Duration::seconds(20),
            retry_backoff: time::Duration::seconds(5),
            poll_interval: Duration::from_mins(1),
            periodic_refresh_interval: None,
            clock: clock.clone(),
        },
    );

    let grants = vec![
        json!({
            "spec_version": "0.1",
            "grant_id": "gr-1",
            "mode": "placeholder",
            "expires_at": "2026-12-08T00:01:00Z",
            "profile": {
                "spec_version": "0.1",
                "id": "p1",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "a.example.test", "port": 443 }]
            },
            "bindings": { "t": { "secret": { "kind": "ref", "uri": "op://V/I/a" } } }
        }),
        json!({
            "spec_version": "0.1",
            "grant_id": "gr-2",
            "mode": "placeholder",
            "expires_at": "2026-12-08T00:01:00Z",
            "profile": {
                "spec_version": "0.1",
                "id": "p2",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "b.example.test", "port": 443 }]
            },
            "bindings": { "t": { "secret": { "kind": "ref", "uri": "op://V/I/b" } } }
        }),
    ];
    manager.set_grants_json(&grants).await.unwrap();
    assert!(proxy.revoke_grant("gr-1").await);

    clock.advance(45);
    let report = manager.refresh_due_now().await.unwrap();
    assert_eq!(report.refreshed_grant_ids, vec!["gr-2".to_owned()]);
    assert_eq!(
        store
            .summaries()
            .into_iter()
            .map(|s| s.grant_id)
            .collect::<Vec<_>>(),
        vec!["gr-2".to_owned()]
    );

    manager.shutdown().await;
}

#[tokio::test]
async fn prepare_and_commit_and_env_conflict_and_unrevoked_guard() {
    let t0 = OffsetDateTime::parse("2026-12-08T00:00:00Z", &Rfc3339).unwrap();
    let clock = Arc::new(FakeClock::new(t0));
    let store = GrantStore::with_clock(clock);
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let dialer = Arc::new(RecordingDialer {
        captured_auth_headers: Arc::new(Mutex::new(Vec::new())),
    });
    let proxy = ScbProxy::new(store.clone(), ca, dialer);

    let op_runner = Arc::new(SequenceOpRunner::new(vec![
        Ok("op-two-phase-secret-1".to_owned()),
        Ok("op-two-phase-secret-2".to_owned()),
    ]));
    let mut registry = SecretResolverRegistry::new();
    registry.register(Arc::new(OnePasswordSecretSource::with_runner(op_runner)));
    let manager = GrantRefreshManager::new(proxy.clone(), Arc::new(registry));

    // Cross-grant credential env collision must fail with GrantConflict at admission.
    let colliding_err = parse_authoring_grants(&[
        json!({
            "spec_version": "0.1",
            "grant_id": "g-env-1",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "p1",
                "credentials": [{
                    "id": "t",
                    "env": ["SHARED_TOKEN"],
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{ "host": "a.example.test", "port": 443 }]
            },
            "bindings": { "t": { "secret": { "kind": "inline", "value": "env-conflict-secret-1" } } }
        }),
        json!({
            "spec_version": "0.1",
            "grant_id": "g-env-2",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "p2",
                "credentials": [{
                    "id": "t",
                    "env": ["SHARED_TOKEN"],
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{ "host": "b.example.test", "port": 443 }]
            },
            "bindings": { "t": { "secret": { "kind": "inline", "value": "env-conflict-secret-2" } } }
        }),
    ])
    .unwrap_err();
    assert_eq!(colliding_err.code, ErrorCode::GrantConflict);

    // Two-phase prepare -> commit + stale revoke_generation race protection.
    let valid = parse_authoring_grants(&[json!({
        "spec_version": "0.1",
        "grant_id": "g-two-phase",
        "expires_at": "2099-01-01T00:00:00Z",
        "mode": "placeholder",
        "profile": {
            "spec_version": "0.1",
            "id": "p1",
            "credentials": [{
                "id": "t",
                "env": ["ONE_TOKEN"],
                "placements": [{ "kind": "authorization", "scheme": "bearer" }]
            }],
            "endpoints": [{ "host": "a.example.test", "port": 443 }]
        },
        "bindings": { "t": { "secret": { "kind": "ref", "uri": "op://V/I/t" } } }
    })])
    .unwrap();
    let prepared = manager.prepare_grants(valid).await.unwrap();
    assert_eq!(prepared.resolved().len(), 1);
    assert!(store.summaries().is_empty());

    let committed = manager.commit_prepared_grants(prepared).await.unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(store.summaries().len(), 1);

    let stale_rgen = store.revoke_generation();
    assert!(proxy.revoke_grant("g-two-phase").await);
    assert!(!proxy
        .commit_refresh_if_unrevoked(stale_rgen, &[])
        .await
        .unwrap());

    manager.shutdown().await;
}

#[tokio::test]
async fn external_narrowing_through_proxy_is_not_overwritten_by_background_refresh() {
    let t0 = OffsetDateTime::parse("2026-12-08T00:00:00Z", &Rfc3339).unwrap();
    let clock = Arc::new(FakeClock::new(t0));
    let store = GrantStore::with_clock(clock.clone());
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let dialer = Arc::new(RecordingDialer {
        captured_auth_headers: Arc::new(Mutex::new(Vec::new())),
    });
    let proxy = ScbProxy::new(store.clone(), ca, dialer);

    let op_runner = Arc::new(SequenceOpRunner::new(vec![
        Ok("op-wide-secret-1".to_owned()),
        Ok("op-other-secret-1".to_owned()),
        Ok("op-other-secret-2".to_owned()),
        Ok("op-wide-secret-2".to_owned()),
    ]));
    let mut registry = SecretResolverRegistry::new();
    registry.register(Arc::new(OnePasswordSecretSource::with_runner(op_runner)));
    let config = GrantRefreshConfig {
        refresh_lead_time: time::Duration::seconds(30),
        retry_backoff: time::Duration::seconds(5),
        poll_interval: std::time::Duration::from_mins(1),
        periodic_refresh_interval: None,
        clock: clock.clone(),
    };
    let manager = GrantRefreshManager::with_config(proxy.clone(), Arc::new(registry), config);

    let authoring = parse_authoring_grants(&[
        json!({
            "spec_version": "0.1",
            "grant_id": "gr-narrowed",
            "expires_at": "2026-12-08T00:02:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api-wide",
                "credentials": [{
                    "id": "tok",
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{
                    "host": "api.example.test",
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET", "POST"], "paths": ["/v1/**"] }]
                }]
            },
            "bindings": { "tok": { "secret": { "kind": "ref", "uri": "op://V/I/wide" } } }
        }),
        json!({
            "spec_version": "0.1",
            "grant_id": "gr-untouched",
            "expires_at": "2026-12-08T00:02:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api-other",
                "credentials": [{
                    "id": "tok",
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{ "host": "other.example.test", "port": 443 }]
            },
            "bindings": { "tok": { "secret": { "kind": "ref", "uri": "op://V/I/other" } } }
        }),
    ])
    .unwrap();

    let resolved = manager.set_grants(authoring).await.unwrap();
    let narrowed_ph = resolved[0].bindings["tok"]
        .placeholder
        .as_ref()
        .unwrap()
        .as_str()
        .to_owned();
    let untouched_ph = resolved[1].bindings["tok"]
        .placeholder
        .as_ref()
        .unwrap()
        .as_str()
        .to_owned();

    // Host narrows `gr-narrowed` directly through ScbProxy (GET /v1/read/** only)
    // and adds an external grant `gr-ext`, while leaving `gr-untouched` intact.
    proxy
        .set_grants_json(&[
            json!({
                "spec_version": "0.1",
                "grant_id": "gr-narrowed",
                "expires_at": "2026-12-08T00:02:00Z",
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "api-wide",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{
                        "host": "api.example.test",
                        "port": 443,
                        "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/v1/read/**"] }]
                    }]
                },
                "bindings": {
                    "tok": {
                        "placeholder": narrowed_ph,
                        "secret": { "kind": "inline", "value": "op-wide-secret-1" }
                    }
                }
            }),
            json!({
                "spec_version": "0.1",
                "grant_id": "gr-untouched",
                "expires_at": "2026-12-08T00:02:00Z",
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "api-other",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{ "host": "other.example.test", "port": 443 }]
                },
                "bindings": {
                    "tok": {
                        "placeholder": untouched_ph,
                        "secret": { "kind": "inline", "value": "op-other-secret-1" }
                    }
                }
            }),
            json!({
                "spec_version": "0.1",
                "grant_id": "gr-ext",
                "expires_at": "2099-01-01T00:00:00Z",
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "api-ext",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{ "host": "ext.example.test", "port": 443 }]
                },
                "bindings": {
                    "tok": {
                        "placeholder": "scb_ph_v1_externalgrantpreserved12",
                        "secret": { "kind": "inline", "value": "ext-secret" }
                    }
                }
            }),
        ])
        .await
        .unwrap();

    // Advance past refresh lead time and trigger refresh.
    clock.advance(95);
    let report = manager.refresh_due_now().await.unwrap();
    assert_eq!(report.refreshed_grant_ids, vec!["gr-untouched".to_owned()]);
    assert_eq!(
        manager.tracked_grant_ids().await,
        vec!["gr-untouched".to_owned()]
    );

    // Narrowed POST /v1/write must stay denied; narrowed rules were NOT overwritten!
    let post_req = guest_sandbox_scb::ProxyRequest {
        is_tls: true,
        sni: Some("api.example.test".to_owned()),
        pinned_host: None,
        uri_scheme: None,
        uri_authority: None,
        host_headers: vec!["api.example.test".to_owned()],
        connected_port: 443,
        method: "POST".to_owned(),
        raw_target: "/v1/write".to_owned(),
        headers: vec![guest_sandbox_scb::RequestHeader {
            name: "Authorization".to_owned(),
            value: format!("Bearer {narrowed_ph}"),
        }],
    };
    let err = guest_sandbox_scb::evaluate_request(&store, &post_req).unwrap_err();
    assert_eq!(err.code, ErrorCode::EndpointDenied);

    // Externally added grant `gr-ext` must also remain active in the store!
    let ids: Vec<String> = store.summaries().into_iter().map(|s| s.grant_id).collect();
    assert!(ids.contains(&"gr-narrowed".to_owned()));
    assert!(ids.contains(&"gr-untouched".to_owned()));
    assert!(ids.contains(&"gr-ext".to_owned()));

    manager.shutdown().await;
}
