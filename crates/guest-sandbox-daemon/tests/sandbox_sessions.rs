//! Integration tests for RFC 0017: First-Class Sandbox Sessions (`sandbox` vs. `sandboxSession`).
//!
//! Covers session ID rotation across `create`/`stop`/`resume`/`fork`, strict fencing on
//! `/v2/sandboxes/sessions/{session_id}/*` (including retired-session `GET` and idempotent
//! `POST /stop`), canonical `/v1/local/sessions/{session_id}/{grants,pty}` alongside compatible
//! `/v1/local/sandboxes/{id}/{grants,pty}` aliases, daemon restart persistence and legacy
//! `sandbox.json` upgrades, and crash-safe SCB teardown when a sandbox transitions
//! `Running` -> `Failed` without `stop_sandbox`.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use guest_sandbox_core::{
    runtime::{
        copy_base_image, DefaultAgent, DiskBootMode, FilesystemDiskManager, ManagedSandboxProvider,
        NetworkAttachment, NetworkHandle, NetworkManager, NetworkSession, ProcessHandle,
        ProcessSpawner, RuntimeComponents, RuntimeConfig, SystemClock, DISK_IMAGE_FILE,
    },
    CommandId, CommandInfo, CommandWait, CreateCommandRequest, CreateSandboxRequest,
    CreateSnapshotRequest, ExtendSandboxTimeoutRequest, GuestSandboxNetworkRuntimeDiagnostics,
    InMemorySandboxProvider, ProviderFuture, PtySessionStream, ReadFileRequest, ReadFileResponse,
    ResolvedSession, SandboxCapabilities, SandboxError, SandboxId, SandboxInfo, SandboxProvider,
    SandboxResult, SandboxTimeoutInfo, SessionId, SetNetworkPolicyRequest, SnapshotInfo,
    WriteFilesRequest, WriteFilesResponse, SESSION_ID_PREFIX,
};
use guest_sandbox_daemon::{api_router, network_policy_to_dial_policy, router, DaemonState};
use guest_sandbox_protocol::PtyFrame;
use guest_sandbox_scb::{
    CertAuthority, DialPolicy, GrantRefreshConfig, GrantStore, OnePasswordSecretSource,
    OpCommandOutput, OpCommandRunner, PolicyAwareDialer, ScbError, ScbProxy,
    SecretResolverRegistry,
};
use serde_json::{json, Value};
use std::{
    any::Any,
    fs,
    future::Future,
    path::Path,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::net::TcpListener;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::{header, HeaderValue, StatusCode as WsStatusCode},
        Message,
    },
};
use tower::ServiceExt;
use zeroize::Zeroizing;

const RESPONSE_BODY_LIMIT: usize = 1024 * 1024;
const TEST_TOKEN: &str = "sandbox-sessions-test-token";

async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(match body {
            Some(value) => Body::from(value.to_string()),
            None => Body::empty(),
        })
        .expect("request should build");
    app.clone()
        .oneshot(request)
        .await
        .expect("router should respond")
}

async fn send_raw(app: &Router, method: &str, uri: &str, bytes: Vec<u8>) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/gzip")
        .body(Body::from(bytes))
        .expect("raw request should build");
    app.clone()
        .oneshot(request)
        .await
        .expect("router should respond")
}

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .expect("body should read");
    serde_json::from_slice(&bytes).expect("body should be JSON")
}

fn assert_session_id_format(id: &str) {
    assert!(
        id.starts_with(SESSION_ID_PREFIX),
        "session id should start with {SESSION_ID_PREFIX}: {id}"
    );
    assert_eq!(
        id.len(),
        SESSION_ID_PREFIX.len() + 32,
        "session id length: {id}"
    );
    assert!(
        id[SESSION_ID_PREFIX.len()..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "session id must be lowercase hex: {id}"
    );
}

fn sample_grant(grant_id: &str, placeholder: &str, env_name: &str) -> Value {
    json!({
        "spec_version": "0.1",
        "grant_id": grant_id,
        "expires_at": "2099-01-01T00:00:00Z",
        "mode": "placeholder",
        "profile": {
            "spec_version": "0.1",
            "id": format!("profile-{grant_id}"),
            "credentials": [{
                "id": "token",
                "env": [env_name],
                "files": [],
                "placements": [
                    { "kind": "authorization", "scheme": "bearer" }
                ]
            }],
            "endpoints": [{
                "host": "api.example.test",
                "port": 443,
                "rules": [{
                    "action": "allow",
                    "methods": ["GET", "POST"],
                    "paths": ["/**"]
                }]
            }]
        },
        "bindings": {
            "token": {
                "placeholder": placeholder,
                "secret": { "kind": "inline", "value": "secret-session-test-value" }
            }
        }
    })
}

fn ws_request(url: &str, token: &str) -> tokio_tungstenite::tungstenite::http::Request<()> {
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    req
}

#[derive(Debug)]
struct EmbeddedStubSession {
    sandbox_id: SandboxId,
    dialer: PolicyAwareDialer,
    proxy: ScbProxy,
}

impl NetworkSession for EmbeddedStubSession {
    fn sandbox_id(&self) -> SandboxId {
        self.sandbox_id
    }
    fn attachment(&self) -> &NetworkAttachment {
        &NetworkAttachment::SocketPair
    }
    fn runtime_diagnostics(&self) -> SandboxResult<GuestSandboxNetworkRuntimeDiagnostics> {
        Ok(GuestSandboxNetworkRuntimeDiagnostics {
            sandbox_id: self.sandbox_id,
            policy_revision: 0,
            backend_status: "ready".to_string(),
            log_path: None,
            last_error: None,
            policy_digest: None,
            intercepted_hosts: Vec::new(),
        })
    }
    fn embedded_scb_proxy(&self) -> Option<ScbProxy> {
        Some(self.proxy.clone())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ToggleHealthNetworkManager {
    healthy: Arc<AtomicBool>,
}

impl ToggleHealthNetworkManager {
    fn new(healthy: Arc<AtomicBool>) -> Self {
        Self { healthy }
    }
}

impl NetworkManager for ToggleHealthNetworkManager {
    fn supports_embedded_scb(&self) -> bool {
        true
    }

    fn start(
        &self,
        sandbox_id: SandboxId,
        _runtime_dir: &Path,
        initial_policy: Option<&SetNetworkPolicyRequest>,
    ) -> SandboxResult<NetworkHandle> {
        let dial_policy = match initial_policy.and_then(|req| req.policy.as_ref()) {
            Some(policy) => network_policy_to_dial_policy(policy)?,
            None => DialPolicy::deny_all(),
        };
        let dialer = PolicyAwareDialer::new(dial_policy, rustls::RootCertStore::empty()).unwrap();
        let ca = Arc::new(CertAuthority::generate().unwrap());
        let proxy = ScbProxy::new(GrantStore::new(), ca, Arc::new(dialer.clone()));
        Ok(NetworkHandle::new(Arc::new(EmbeddedStubSession {
            sandbox_id,
            dialer,
            proxy,
        })))
    }
    fn stop(&self, _handle: &NetworkHandle) -> SandboxResult<()> {
        Ok(())
    }
    fn ensure_healthy(&self, _handle: &NetworkHandle) -> SandboxResult<()> {
        if self.healthy.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(SandboxError::provider(
                "simulated spontaneous VM/network crash",
            ))
        }
    }
    fn apply_policy(
        &self,
        handle: &NetworkHandle,
        request: &SetNetworkPolicyRequest,
    ) -> SandboxResult<()> {
        let session = handle
            .downcast_ref::<EmbeddedStubSession>()
            .expect("EmbeddedStubSession");
        let dial_policy = match request.policy.as_ref() {
            Some(policy) => network_policy_to_dial_policy(policy)?,
            None => DialPolicy::deny_all(),
        };
        session.dialer.set_policy(dial_policy);
        Ok(())
    }
}

struct DiskCloningProcessSpawner;

impl ProcessSpawner for DiskCloningProcessSpawner {
    fn start(
        &self,
        spec: &guest_sandbox_core::runtime::ProcessSpec,
    ) -> SandboxResult<ProcessHandle> {
        if spec.disk_boot_mode == DiskBootMode::CloneFromBase {
            let dest = spec.disk_path.join(DISK_IMAGE_FILE);
            copy_base_image(&spec.source_image_path, &dest)?;
        }
        Ok(ProcessHandle::from_static(
            spec.sandbox_id,
            format!("stub-{}", spec.sandbox_id),
            None,
            None,
        ))
    }
    fn stop(&self, _handle: &ProcessHandle) -> SandboxResult<()> {
        Ok(())
    }
}

struct CountingOpRunner {
    calls: AtomicUsize,
}

impl CountingOpRunner {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl OpCommandRunner for CountingOpRunner {
    fn read_secret<'a>(
        &'a self,
        _uri: &'a str,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<OpCommandOutput, ScbError>> + Send + 'a>> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(OpCommandOutput {
                success: true,
                exit_code: Some(0),
                stdout: Zeroizing::new(format!("rotated-op-secret-{n}").into_bytes()),
                stderr_summary: None,
            })
        })
    }
}

fn build_managed_provider(
    sandboxes_root: &Path,
    base_image: &Path,
    healthy: Arc<AtomicBool>,
) -> ManagedSandboxProvider {
    let config = RuntimeConfig {
        root_dir: sandboxes_root.to_path_buf(),
        default_root_dir: sandboxes_root.to_path_buf(),
        base_image_path: base_image.to_path_buf(),
        ..RuntimeConfig::default()
    };
    let components = RuntimeComponents {
        disk: Arc::new(FilesystemDiskManager::new(sandboxes_root, sandboxes_root)),
        network: Arc::new(ToggleHealthNetworkManager::new(healthy)),
        process: Arc::new(DiskCloningProcessSpawner),
        agent: Arc::new(DefaultAgent::default()),
        routes: Arc::new(guest_sandbox_core::runtime::LocalRouteAllocator::new(
            "127.0.0.1".to_string(),
        )),
        proxy: Arc::new(guest_sandbox_core::runtime::FakePortProxy::default()),
        clock: Arc::new(SystemClock),
        images: None,
    };
    ManagedSandboxProvider::with_components(config, components)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn session_lifecycle_rotates_on_resume_and_fences_retired_sessions() {
    let provider = InMemorySandboxProvider::new();
    let app = api_router(DaemonState::new(provider.clone()));

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "session-box",
            "persistent": true,
            "ports": [3000],
            "networkPolicy": { "mode": "allow-all" }
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_json = json_body(created).await;
    let s1 = created_json["session"]["id"].as_str().unwrap().to_owned();
    assert_session_id_format(&s1);
    assert_eq!(created_json["sandbox"]["currentSessionId"], json!(s1));
    assert_eq!(created_json["sandbox"]["name"], json!("session-box"));

    let sandbox_uuid = provider
        .resolve_sandbox_id("session-box")
        .await
        .unwrap()
        .to_string();
    assert_ne!(s1, sandbox_uuid);

    // Bare sandbox name and bare UUID are rejected on `/v2/sandboxes/sessions/*`.
    for bad in ["session-box", sandbox_uuid.as_str()] {
        let resp = send(&app, "GET", &format!("/v2/sandboxes/sessions/{bad}"), None).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "bad={bad}");
        assert_eq!(json_body(resp).await["code"], json!("session_not_found"));
    }

    // Stop retains currentSessionId == s1 while Stopped.
    let stop1 = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{s1}/stop"),
        None,
    )
    .await;
    assert_eq!(stop1.status(), StatusCode::OK);
    let stop1_json = json_body(stop1).await;
    assert_eq!(stop1_json["session"]["id"], json!(s1));
    assert_eq!(stop1_json["session"]["status"], json!("stopped"));
    assert_eq!(stop1_json["sandbox"]["currentSessionId"], json!(s1));

    let get_stopped = send(&app, "GET", &format!("/v2/sandboxes/sessions/{s1}"), None).await;
    assert_eq!(get_stopped.status(), StatusCode::OK);
    assert_eq!(
        json_body(get_stopped).await["session"]["status"],
        json!("stopped")
    );

    // Resume rotates to a fresh SessionId s2.
    let resumed = send(&app, "GET", "/v2/sandboxes/session-box?resume=true", None).await;
    assert_eq!(resumed.status(), StatusCode::OK);
    let resumed_json = json_body(resumed).await;
    assert_eq!(resumed_json["resumed"], json!(true));
    let s2 = resumed_json["session"]["id"].as_str().unwrap().to_owned();
    assert_session_id_format(&s2);
    assert_ne!(s2, s1);
    assert_eq!(resumed_json["sandbox"]["currentSessionId"], json!(s2));

    // GET on retired s1 returns 200 stopped with empty routes, without disturbing s2.
    let get_retired = send(&app, "GET", &format!("/v2/sandboxes/sessions/{s1}"), None).await;
    assert_eq!(get_retired.status(), StatusCode::OK);
    let get_retired_json = json_body(get_retired).await;
    assert_eq!(get_retired_json["session"]["id"], json!(s1));
    assert_eq!(get_retired_json["session"]["status"], json!("stopped"));
    assert_eq!(get_retired_json["routes"], json!([]));

    // POST /stop on retired s1 is an idempotent 200 no-op that does NOT stop live s2!
    let stop_retired = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{s1}/stop"),
        None,
    )
    .await;
    assert_eq!(stop_retired.status(), StatusCode::OK);
    let stop_retired_json = json_body(stop_retired).await;
    assert_eq!(stop_retired_json["session"]["id"], json!(s1));
    assert_eq!(stop_retired_json["session"]["status"], json!("stopped"));
    assert_eq!(stop_retired_json["sandbox"]["currentSessionId"], json!(s2));

    let get_live = send(&app, "GET", &format!("/v2/sandboxes/sessions/{s2}"), None).await;
    assert_eq!(get_live.status(), StatusCode::OK);
    assert_eq!(
        json_body(get_live).await["session"]["status"],
        json!("running")
    );

    // Every runtime endpoint on retired s1 returns 410 sandbox_stopped.
    let runtime_calls = [
        (
            "POST",
            format!("/v2/sandboxes/sessions/{s1}/cmd"),
            Some(json!({ "command": "echo", "args": ["hi"] })),
        ),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{s1}/fs/read"),
            Some(json!({ "path": "/etc/hostname" })),
        ),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{s1}/fs/mkdir"),
            Some(json!({ "path": "/tmp/a" })),
        ),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{s1}/extend-timeout"),
            Some(json!({ "duration": 1000 })),
        ),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{s1}/snapshot"),
            Some(json!({})),
        ),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{s1}/network-policy"),
            Some(json!({ "mode": "deny-all" })),
        ),
        ("GET", format!("/v2/sandboxes/sessions/{s1}/services"), None),
        (
            "POST",
            format!("/v2/sandboxes/sessions/{s1}/services"),
            Some(json!({ "services": [] })),
        ),
    ];
    for (method, path, payload) in runtime_calls {
        let resp = send(&app, method, &path, payload).await;
        assert_eq!(resp.status(), StatusCode::GONE, "{method} {path}");
        assert_eq!(
            json_body(resp).await["code"],
            json!("sandbox_stopped"),
            "{method} {path}"
        );
    }
    let write_retired = send_raw(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{s1}/fs/write"),
        Vec::new(),
    )
    .await;
    assert_eq!(write_retired.status(), StatusCode::GONE);
    assert_eq!(
        json_body(write_retired).await["code"],
        json!("sandbox_stopped")
    );

    // Snapshot from live s2 records sourceSessionId == s2.
    let snap = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{s2}/snapshot"),
        Some(json!({})),
    )
    .await;
    assert_eq!(snap.status(), StatusCode::CREATED);
    assert_eq!(
        json_body(snap).await["snapshot"]["sourceSessionId"],
        json!(s2)
    );

    // Fork mints an independent SessionId distinct from both s1 and s2.
    let forked = send(
        &app,
        "POST",
        "/v2/sandboxes/session-box/fork",
        Some(json!({ "name": "session-fork" })),
    )
    .await;
    assert_eq!(forked.status(), StatusCode::CREATED);
    let fork_session = json_body(forked).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_session_id_format(&fork_session);
    assert_ne!(fork_session, s1);
    assert_ne!(fork_session, s2);

    // Deleting the sandbox clears both live and retired session history.
    let deleted = send(&app, "DELETE", "/v2/sandboxes/session-box", None).await;
    assert_eq!(deleted.status(), StatusCode::OK);
    for gone_session in [&s1, &s2] {
        let resp = send(
            &app,
            "GET",
            &format!("/v2/sandboxes/sessions/{gone_session}"),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(resp).await["code"], json!("session_not_found"));
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn local_session_grants_and_pty_routes_enforce_strict_fencing_and_keep_sandbox_aliases() {
    let observed_pty_envs: Arc<Mutex<Vec<std::collections::BTreeMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let env_slot = Arc::clone(&observed_pty_envs);

    let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(move |_, req| {
        env_slot.lock().unwrap().push(req.env);
        let (daemon_side, _guest_side) = tokio::io::duplex(1024);
        Ok(PtySessionStream::new(daemon_side))
    }));

    let state = DaemonState::new(provider);
    let app = router(state.clone(), TEST_TOKEN.to_string());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let api = api_router(state.clone());

    // /capabilities advertises both legacy endpoint and canonical sessionEndpoint.
    let caps = json_body(send(&api, "GET", "/capabilities", None).await).await;
    assert_eq!(
        caps["credentialBroker"]["scb"]["endpoint"],
        json!("/v1/local/sandboxes/{id}/grants")
    );
    assert_eq!(
        caps["credentialBroker"]["scb"]["sessionEndpoint"],
        json!("/v1/local/sessions/{sessionId}/grants")
    );

    let created = send(
        &api,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "local-fenced",
            "persistent": true,
            "networkPolicy": { "mode": "allow-all" }
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let s1 = json_body(created).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Bare sandbox name rejected on strict `/v1/local/sessions/{id}/grants`.
    let bad_grants = send(&api, "GET", "/v1/local/sessions/local-fenced/grants", None).await;
    assert_eq!(bad_grants.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        json_body(bad_grants).await["code"],
        json!("session_not_found")
    );

    // Canonical `/v1/local/sessions/{s1}/grants` CRUD succeeds.
    let put_s1 = send(
        &api,
        "PUT",
        &format!("/v1/local/sessions/{s1}/grants"),
        Some(json!([sample_grant(
            "gr-s1",
            "scb_ph_v1_sessiononeaaaaaaaaaaaaaa",
            "S1_TOKEN"
        )])),
    )
    .await;
    assert_eq!(put_s1.status(), StatusCode::OK);
    let get_s1 = send(
        &api,
        "GET",
        &format!("/v1/local/sessions/{s1}/grants"),
        None,
    )
    .await;
    assert_eq!(get_s1.status(), StatusCode::OK);
    assert_eq!(
        json_body(get_s1).await["grants"].as_array().unwrap().len(),
        1
    );

    // Stop s1 and verify pinned PTY routes return 410 Gone even before s2 is resumed.
    assert_eq!(
        send(
            &api,
            "POST",
            &format!("/v2/sandboxes/sessions/{s1}/stop"),
            None
        )
        .await
        .status(),
        StatusCode::OK
    );
    let ws_base = format!("ws://{addr}");
    for stopped_pty_path in [
        format!("/v1/local/sessions/{s1}/pty"),
        format!("/v1/local/sandboxes/{s1}/pty"),
    ] {
        let err = connect_async(ws_request(
            &format!("{ws_base}{stopped_pty_path}"),
            TEST_TOKEN,
        ))
        .await
        .unwrap_err();
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(
                    resp.status(),
                    WsStatusCode::GONE,
                    "expected 410 Gone on stopped current session PTY route {stopped_pty_path}"
                );
            }
            other => panic!("expected HTTP 410 Gone for {stopped_pty_path}, got {other:?}"),
        }
    }

    // Resume -> rotates to s2.
    let resumed = send(&api, "GET", "/v2/sandboxes/local-fenced?resume=true", None).await;
    assert_eq!(resumed.status(), StatusCode::OK);
    let s2 = json_body(resumed).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(s1, s2);

    // Retired s1 fails with 410 sandbox_stopped on BOTH canonical and sandbox-alias grant routes!
    for (method, path, payload) in [
        ("GET", format!("/v1/local/sessions/{s1}/grants"), None),
        (
            "PUT",
            format!("/v1/local/sessions/{s1}/grants"),
            Some(json!([])),
        ),
        (
            "DELETE",
            format!("/v1/local/sessions/{s1}/grants/gr-s1"),
            None,
        ),
        ("GET", format!("/v1/local/sandboxes/{s1}/grants"), None),
    ] {
        let resp = send(&api, method, &path, payload).await;
        assert_eq!(resp.status(), StatusCode::GONE, "{method} {path}");
        assert_eq!(
            json_body(resp).await["code"],
            json!("sandbox_stopped"),
            "{method} {path}"
        );
    }

    // Backward-compatible sandbox-name alias resolves to live s2.
    let alias_put = send(
        &api,
        "PUT",
        "/v1/local/sandboxes/local-fenced/grants",
        Some(json!([sample_grant(
            "gr-s2",
            "scb_ph_v1_sessiontwobbbbbbbbbbbbbb",
            "S2_TOKEN"
        )])),
    )
    .await;
    assert_eq!(alias_put.status(), StatusCode::OK);

    // Canonical PTY route `/v1/local/sessions/{s2}/pty` connects and receives s2's grant env.
    let ws_base = format!("ws://{addr}");
    let (mut ws_s2, _) = connect_async(ws_request(
        &format!("{ws_base}/v1/local/sessions/{s2}/pty"),
        TEST_TOKEN,
    ))
    .await
    .unwrap();
    ws_s2
        .send(Message::Text(r#"{"cols":80,"rows":24}"#.into()))
        .await
        .unwrap();
    let Message::Binary(ready) = ws_s2.next().await.unwrap().unwrap() else {
        panic!("expected Ready binary frame");
    };
    assert_eq!(PtyFrame::decode(&ready).unwrap(), PtyFrame::Ready);
    let _ = ws_s2.close(None).await;
    {
        let envs = observed_pty_envs.lock().unwrap();
        let last = envs.last().unwrap();
        assert_eq!(
            last.get("S2_TOKEN").map(String::as_str),
            Some("scb_ph_v1_sessiontwobbbbbbbbbbbbbb")
        );
        assert!(!last.contains_key("S1_TOKEN"));
    }

    // Retired s1 PTY rejected pre-upgrade with 410 Gone; bare name on strict session route -> 404.
    let retired_pty_err = connect_async(ws_request(
        &format!("{ws_base}/v1/local/sessions/{s1}/pty"),
        TEST_TOKEN,
    ))
    .await
    .unwrap_err();
    match retired_pty_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), WsStatusCode::GONE);
        }
        other => panic!("expected HTTP 410 Gone, got {other:?}"),
    }

    let bare_pty_err = connect_async(ws_request(
        &format!("{ws_base}/v1/local/sessions/local-fenced/pty"),
        TEST_TOKEN,
    ))
    .await
    .unwrap_err();
    match bare_pty_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), WsStatusCode::NOT_FOUND);
        }
        other => panic!("expected HTTP 404 Not Found, got {other:?}"),
    }

    // Compatible alias `/v1/local/sandboxes/{name}/pty` still works for live sandbox.
    let (mut ws_alias, _) = connect_async(ws_request(
        &format!("{ws_base}/v1/local/sandboxes/local-fenced/pty"),
        TEST_TOKEN,
    ))
    .await
    .unwrap();
    ws_alias
        .send(Message::Text(r#"{"cols":80,"rows":24}"#.into()))
        .await
        .unwrap();
    let Message::Binary(alias_ready) = ws_alias.next().await.unwrap().unwrap() else {
        panic!("expected Ready binary frame on alias");
    };
    assert_eq!(PtyFrame::decode(&alias_ready).unwrap(), PtyFrame::Ready);
    let _ = ws_alias.close(None).await;

    server.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn managed_provider_persists_retired_sessions_across_restart_and_upgrades_legacy_record() {
    let root = tempfile::tempdir().unwrap();
    let base_image = root.path().join("base.img");
    fs::write(&base_image, b"base-ext4-image").unwrap();
    let sandboxes_root = root.path().join("sandboxes");
    let healthy = Arc::new(AtomicBool::new(true));

    let (restart_id, s1, s2) = {
        let managed = build_managed_provider(&sandboxes_root, &base_image, Arc::clone(&healthy));
        let app = api_router(DaemonState::new(managed.clone()));

        let created = send(
            &app,
            "POST",
            "/v2/sandboxes",
            Some(json!({
                "name": "restart-box",
                "persistent": true,
                "networkPolicy": { "mode": "allow-all" }
            })),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let s1 = json_body(created).await["session"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let restart_id = managed.resolve_sandbox_id("restart-box").await.unwrap();

        assert_eq!(
            send(
                &app,
                "POST",
                &format!("/v2/sandboxes/sessions/{s1}/stop"),
                None
            )
            .await
            .status(),
            StatusCode::OK
        );
        let resumed = send(&app, "GET", "/v2/sandboxes/restart-box?resume=true", None).await;
        assert_eq!(resumed.status(), StatusCode::OK);
        let s2 = json_body(resumed).await["session"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(s1, s2);

        assert_eq!(
            send(
                &app,
                "POST",
                &format!("/v2/sandboxes/sessions/{s2}/stop"),
                None
            )
            .await
            .status(),
            StatusCode::OK
        );
        (restart_id, s1, s2)
    };

    // Plant a legacy pre-RFC-0017 sandbox.json by cloning the real stopped record and removing
    // the new session fields (`current_session_id`, `current_session_created_at_unix_ms`, `retired_sessions`).
    let legacy_id = SandboxId::new();
    let legacy_dir = sandboxes_root.join(legacy_id.to_string());
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::write(legacy_dir.join(DISK_IMAGE_FILE), b"legacy-ext4-image").unwrap();
    let mut legacy_json: Value = serde_json::from_slice(
        &fs::read(
            sandboxes_root
                .join(restart_id.to_string())
                .join("sandbox.json"),
        )
        .unwrap(),
    )
    .unwrap();
    legacy_json
        .as_object_mut()
        .unwrap()
        .remove("retired_sessions");
    let info_obj = legacy_json["info"].as_object_mut().unwrap();
    info_obj.insert("id".to_string(), json!(legacy_id));
    info_obj.insert("name".to_string(), json!("legacy-box"));
    info_obj.remove("current_session_id");
    info_obj.remove("current_session_created_at_unix_ms");
    fs::write(
        legacy_dir.join("sandbox.json"),
        serde_json::to_vec_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    // Simulate daemon restart by creating a fresh ManagedSandboxProvider and recovering disk state.
    let restarted = build_managed_provider(&sandboxes_root, &base_image, Arc::clone(&healthy));
    restarted.recover_persisted().unwrap();
    let app = api_router(DaemonState::new(restarted));

    // Retired s1 survives daemon restart: GET -> 200 stopped, /cmd -> 410 sandbox_stopped.
    let get_s1 = send(&app, "GET", &format!("/v2/sandboxes/sessions/{s1}"), None).await;
    assert_eq!(get_s1.status(), StatusCode::OK);
    let get_s1_json = json_body(get_s1).await;
    assert_eq!(get_s1_json["session"]["status"], json!("stopped"));
    assert_eq!(get_s1_json["routes"], json!([]));

    let cmd_s1 = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{s1}/cmd"),
        Some(json!({ "command": "echo" })),
    )
    .await;
    assert_eq!(cmd_s1.status(), StatusCode::GONE);
    assert_eq!(json_body(cmd_s1).await["code"], json!("sandbox_stopped"));

    // Resuming after restart rotates s2 -> s3; both s1 and s2 are now retired.
    let resumed2 = send(&app, "GET", "/v2/sandboxes/restart-box?resume=true", None).await;
    assert_eq!(resumed2.status(), StatusCode::OK);
    let s3 = json_body(resumed2).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(s3, s1);
    assert_ne!(s3, s2);
    for retired in [&s1, &s2] {
        let resp = send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{retired}/cmd"),
            Some(json!({ "command": "echo" })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::GONE);
        assert_eq!(json_body(resp).await["code"], json!("sandbox_stopped"));
    }

    // Legacy sandbox.json upgrades deterministically and rotates to a fresh SessionId on resume.
    let expected_legacy_session = SessionId::from_legacy_sandbox_id(legacy_id).to_string();
    let legacy_get = send(&app, "GET", "/v2/sandboxes/legacy-box", None).await;
    assert_eq!(legacy_get.status(), StatusCode::OK);
    let legacy_get_json = json_body(legacy_get).await;
    assert_eq!(
        legacy_get_json["sandbox"]["currentSessionId"],
        json!(expected_legacy_session)
    );

    let legacy_resumed = send(&app, "GET", "/v2/sandboxes/legacy-box?resume=true", None).await;
    assert_eq!(legacy_resumed.status(), StatusCode::OK);
    let legacy_s2 = json_body(legacy_resumed).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_session_id_format(&legacy_s2);
    assert_ne!(legacy_s2, expected_legacy_session);

    let legacy_old_cmd = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{expected_legacy_session}/cmd"),
        Some(json!({ "command": "echo" })),
    )
    .await;
    assert_eq!(legacy_old_cmd.status(), StatusCode::GONE);
    assert_eq!(
        json_body(legacy_old_cmd).await["code"],
        json!("sandbox_stopped")
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn spontaneous_vm_crash_revokes_scb_grants_and_halts_refresh_without_stop_call() {
    let root = tempfile::tempdir().unwrap();
    let base_image = root.path().join("base.img");
    fs::write(&base_image, b"base-ext4-image").unwrap();
    let sandboxes_root = root.path().join("sandboxes");
    let healthy = Arc::new(AtomicBool::new(true));

    let op_runner = Arc::new(CountingOpRunner::new());
    let mut secret_registry = SecretResolverRegistry::new();
    secret_registry.register(Arc::new(OnePasswordSecretSource::with_runner(
        op_runner.clone(),
    )));
    let refresh_config = GrantRefreshConfig {
        poll_interval: Duration::from_millis(10),
        periodic_refresh_interval: Some(Duration::from_millis(25)),
        ..GrantRefreshConfig::default()
    };

    let managed = build_managed_provider(&sandboxes_root, &base_image, Arc::clone(&healthy));
    let state = DaemonState::new(managed.clone())
        .with_secret_resolver_registry(Arc::new(secret_registry))
        .with_grant_refresh_config(refresh_config);
    let app = api_router(state.clone());

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "crash-box",
            "persistent": true,
            "networkPolicy": { "mode": "allow-all" }
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let session_id_str = json_body(created).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let session_id: SessionId = session_id_str.parse().unwrap();
    let sandbox_id = managed.resolve_sandbox_id("crash-box").await.unwrap();

    // Install an op:// grant on the live session so GrantRefreshManager starts polling.
    let put = send(
        &app,
        "PUT",
        &format!("/v1/local/sessions/{session_id}/grants"),
        Some(json!([{
            "spec_version": "0.1",
            "grant_id": "gr-crash-op",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "crash-op-profile",
                "credentials": [{
                    "id": "token",
                    "env": ["CRASH_OP_TOKEN"],
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{
                    "host": "api.example.test",
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/**"] }]
                }]
            },
            "bindings": {
                "token": {
                    "secret": { "kind": "ref", "uri": "op://Engineering/API/token" }
                }
            }
        }])),
    )
    .await;
    assert_eq!(put.status(), StatusCode::OK);

    let embedded_proxy = managed
        .embedded_scb_proxy(sandbox_id)
        .await
        .unwrap()
        .expect("embedded proxy present");
    assert_eq!(embedded_proxy.store().summaries().len(), 1);
    let active_grants = json_body(
        send(
            &app,
            "GET",
            &format!("/v1/local/sessions/{session_id}/grants"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(active_grants["grants"].as_array().unwrap().len(), 1);

    // Confirm background GrantRefreshManager is actively refreshing.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while op_runner.call_count() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for background refresh before crash"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Trigger spontaneous Running -> Failed transition WITHOUT calling stop_sandbox or delete_sandbox.
    healthy.store(false, Ordering::SeqCst);
    let failed_cmd = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/cmd"),
        Some(json!({ "command": "echo" })),
    )
    .await;
    assert_eq!(failed_cmd.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let get_failed = send(&app, "GET", "/v2/sandboxes/crash-box", None).await;
    assert_eq!(get_failed.status(), StatusCode::OK);
    assert_eq!(
        json_body(get_failed).await["sandbox"]["status"],
        json!("failed")
    );

    // Wait briefly for the NetworkHandle watch watcher task to revoke grants and tear down SCB.
    let teardown_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !embedded_proxy.store().summaries().is_empty() {
        assert!(
            tokio::time::Instant::now() < teardown_deadline,
            "SCB proxy grants must be revoked promptly on spontaneous crash"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let post_crash_grants = json_body(
        send(
            &app,
            "GET",
            &format!("/v1/local/sessions/{session_id}/grants"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(post_crash_grants, json!({ "grants": [] }));

    // Verify GrantRefreshManager is permanently halted (no further op:// refreshes occur).
    let calls_after_teardown = op_runner.call_count();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        op_runner.call_count(),
        calls_after_teardown,
        "GrantRefreshManager must stop refreshing after spontaneous VM crash"
    );
}

struct BlockingOpRunner {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl OpCommandRunner for BlockingOpRunner {
    fn read_secret<'a>(
        &'a self,
        _uri: &'a str,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<OpCommandOutput, ScbError>> + Send + 'a>> {
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            entered.notify_one();
            release.notified().await;
            Ok(OpCommandOutput {
                success: true,
                exit_code: Some(0),
                stdout: Zeroizing::new(b"secret-resolved-after-crash".to_vec()),
                stderr_summary: None,
            })
        })
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn crash_during_grant_secret_resolution_does_not_reinstall_grants() {
    let root = tempfile::tempdir().unwrap();
    let base_image = root.path().join("base.img");
    fs::write(&base_image, b"base-ext4-image").unwrap();
    let sandboxes_root = root.path().join("sandboxes");
    let healthy = Arc::new(AtomicBool::new(true));

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let op_runner = Arc::new(BlockingOpRunner {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let mut secret_registry = SecretResolverRegistry::new();
    secret_registry.register(Arc::new(OnePasswordSecretSource::with_runner(op_runner)));

    let managed = build_managed_provider(&sandboxes_root, &base_image, Arc::clone(&healthy));
    let state =
        DaemonState::new(managed.clone()).with_secret_resolver_registry(Arc::new(secret_registry));
    let app = api_router(state);

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "crash-during-put",
            "persistent": true,
            "networkPolicy": { "mode": "allow-all" }
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let session_id_str = json_body(created).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sandbox_id = managed
        .resolve_sandbox_id("crash-during-put")
        .await
        .unwrap();
    let embedded_proxy = managed
        .embedded_scb_proxy(sandbox_id)
        .await
        .unwrap()
        .expect("embedded proxy present");

    // Start PUT /grants with an op:// binding that pauses inside prepare_grants.
    let put_app = app.clone();
    let put_session_id = session_id_str.clone();
    let put_task = tokio::spawn(async move {
        send(
            &put_app,
            "PUT",
            &format!("/v1/local/sessions/{put_session_id}/grants"),
            Some(json!([{
                "spec_version": "0.1",
                "grant_id": "gr-race",
                "expires_at": "2099-01-01T00:00:00Z",
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "race-profile",
                    "credentials": [{
                        "id": "token",
                        "env": ["RACE_TOKEN"],
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{
                        "host": "api.example.test",
                        "port": 443,
                        "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/**"] }]
                    }]
                },
                "bindings": {
                    "token": {
                        "secret": { "kind": "ref", "uri": "op://Engineering/API/token" }
                    }
                }
            }])),
        )
        .await
    });

    // Wait until PUT has registered the SCB session and entered secret resolution.
    entered.notified().await;

    // Simulate a spontaneous VM crash while PUT is blocked resolving secrets.
    healthy.store(false, Ordering::SeqCst);
    let crash_probe = managed
        .create_command(
            sandbox_id,
            CreateCommandRequest {
                argv: vec!["echo".to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await;
    assert!(crash_probe.is_err());

    // Give the shutdown watcher task a chance to complete teardown_session while
    // PUT is still paused inside prepare_grants.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Release secret resolution and verify PUT fails without reinstalling grants.
    release.notify_one();
    let put_resp = put_task.await.unwrap();
    assert!(
        !put_resp.status().is_success(),
        "PUT must fail when session crashes during secret resolution, got {}",
        put_resp.status()
    );
    assert!(
        embedded_proxy.store().summaries().is_empty(),
        "terminated session proxy must not have grants reinstalled after crash teardown"
    );

    let post_put_grants = json_body(
        send(
            &app,
            "GET",
            &format!("/v1/local/sessions/{session_id_str}/grants"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(post_put_grants, json!({ "grants": [] }));
}

#[derive(Clone)]
struct PauseOnNextGetSandboxProvider {
    inner: InMemorySandboxProvider,
    arm_pause: Arc<AtomicBool>,
    paused: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl SandboxProvider for PauseOnNextGetSandboxProvider {
    fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities> {
        self.inner.capabilities()
    }
    fn create_sandbox(&self, request: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.create_sandbox(request)
    }
    fn resolve_sandbox_id(&self, name: &str) -> ProviderFuture<'_, SandboxId> {
        self.inner.resolve_sandbox_id(name)
    }
    fn resolve_session(&self, session_id: SessionId) -> ProviderFuture<'_, ResolvedSession> {
        self.inner.resolve_session(session_id)
    }
    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        if self.arm_pause.swap(false, Ordering::SeqCst) {
            let inner = self.inner.clone();
            let paused = Arc::clone(&self.paused);
            let release = Arc::clone(&self.release);
            return Box::pin(async move {
                let info = inner.get_sandbox(sandbox_id).await?;
                paused.notify_one();
                release.notified().await;
                Ok(info)
            });
        }
        self.inner.get_sandbox(sandbox_id)
    }
    fn stop_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.stop_sandbox(sandbox_id)
    }
    fn resume_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.resume_sandbox(sandbox_id)
    }
    fn delete_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.delete_sandbox(sandbox_id)
    }
    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
    ) -> ProviderFuture<'_, CommandInfo> {
        self.inner.create_command(sandbox_id, request)
    }
    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
    ) -> ProviderFuture<'_, CommandInfo> {
        self.inner.get_command(sandbox_id, command_id, wait)
    }
    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, CommandInfo> {
        self.inner.signal_command(sandbox_id, command_id, signal)
    }
    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> ProviderFuture<'_, WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }
    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> ProviderFuture<'_, ReadFileResponse> {
        self.inner.read_file(sandbox_id, request)
    }
    fn extend_timeout(
        &self,
        sandbox_id: SandboxId,
        request: ExtendSandboxTimeoutRequest,
    ) -> ProviderFuture<'_, SandboxTimeoutInfo> {
        self.inner.extend_timeout(sandbox_id, request)
    }
    fn set_network_policy(
        &self,
        sandbox_id: SandboxId,
        request: SetNetworkPolicyRequest,
    ) -> ProviderFuture<'_, ()> {
        self.inner.set_network_policy(sandbox_id, request)
    }
    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
    ) -> ProviderFuture<'_, SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request)
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stale_session_file_read_is_fenced_after_stop_and_resume() {
    let arm_pause = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let provider = PauseOnNextGetSandboxProvider {
        inner: InMemorySandboxProvider::new(),
        arm_pause: Arc::clone(&arm_pause),
        paused: Arc::clone(&paused),
        release: Arc::clone(&release),
    };
    let app = api_router(DaemonState::new(provider.clone()));

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "name": "read-race-box", "persistent": true })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let s1 = json_body(created).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sandbox_id = provider.resolve_sandbox_id("read-race-box").await.unwrap();

    // Seed S1 file content.
    provider
        .write_files(
            sandbox_id,
            WriteFilesRequest {
                files: vec![guest_sandbox_core::FileWrite {
                    path: "/vercel/sandbox/secret.txt".to_string(),
                    contents_base64: base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        b"from-session-1",
                    ),
                    mode: None,
                }],
            },
        )
        .await
        .unwrap();

    // Pause sdk_read_file right after resolve_active_sdk_session (inside resolve_sandbox_default_cwd).
    arm_pause.store(true, Ordering::SeqCst);
    let read_app = app.clone();
    let read_s1 = s1.clone();
    let read_task = tokio::spawn(async move {
        send(
            &read_app,
            "POST",
            &format!("/v2/sandboxes/sessions/{read_s1}/fs/read"),
            Some(json!({ "path": "secret.txt" })),
        )
        .await
    });

    paused.notified().await;

    // While S1's file read is in flight, stop S1, resume into S2, and overwrite the file in S2.
    assert_eq!(
        send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{s1}/stop"),
            None
        )
        .await
        .status(),
        StatusCode::OK
    );
    let resumed = send(&app, "GET", "/v2/sandboxes/read-race-box?resume=true", None).await;
    assert_eq!(resumed.status(), StatusCode::OK);
    let s2 = json_body(resumed).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(s1, s2);

    provider
        .write_files(
            sandbox_id,
            WriteFilesRequest {
                files: vec![guest_sandbox_core::FileWrite {
                    path: "/vercel/sandbox/secret.txt".to_string(),
                    contents_base64: base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        b"from-session-2",
                    ),
                    mode: None,
                }],
            },
        )
        .await
        .unwrap();

    // Release S1's in-flight file read; it must fail with 410 sandbox_stopped instead of returning S2's file.
    release.notify_one();
    let stale_read = read_task.await.unwrap();
    assert_eq!(stale_read.status(), StatusCode::GONE);
    assert_eq!(
        json_body(stale_read).await["code"],
        json!("sandbox_stopped")
    );

    // Confirm S2 can still read its own file cleanly.
    let s2_read = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{s2}/fs/read"),
        Some(json!({ "path": "secret.txt" })),
    )
    .await;
    assert_eq!(s2_read.status(), StatusCode::OK);
    let body = axum::body::to_bytes(s2_read.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .unwrap();
    assert_eq!(body.as_ref(), b"from-session-2");
}
