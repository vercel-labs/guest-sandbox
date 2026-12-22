//! Integration tests for single-path embedded SCB grant CRUD routes,
//! `NetworkPolicy` -> `DialPolicy` sync, snapshot/fork safety, fail-closed `501 unsupported`,
//! and `/v2`/`/v3` compatibility.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
    Router,
};
use guest_sandbox_core::{
    runtime::{
        copy_base_image, DefaultAgent, DiskBootMode, FilesystemDiskManager, ManagedSandboxProvider,
        NetworkAttachment, NetworkHandle, NetworkManager, NetworkSession, ProcessHandle,
        ProcessSpawner, RuntimeComponents, RuntimeConfig, SystemClock, DISK_IMAGE_FILE,
    },
    CreateCommandRequest, CreateSandboxRequest, CreateSnapshotRequest, EmbeddedScbSession,
    ExtendSandboxTimeoutRequest, GuestSandboxNetworkRuntimeDiagnostics, HostRule,
    InMemorySandboxProvider, ListSandboxesRequest, ListSandboxesResponse, ListSnapshotsRequest,
    ListSnapshotsResponse, NetworkPolicy, NetworkPolicyMode, ProviderFuture, ReadFileRequest,
    ReadFileResponse, ResolvedSession, SandboxCapabilities, SandboxId, SandboxInfo,
    SandboxProvider, SandboxResult, SandboxServiceBinding, SandboxTimeoutInfo, SessionId,
    SetNetworkPolicyRequest, SetSandboxServicesRequest, SnapshotId, SnapshotInfo, SubnetPolicy,
    UpdateSandboxRequest, WriteFilesRequest, WriteFilesResponse,
};
use guest_sandbox_daemon::{
    api_router, network_policy_to_dial_policy, redacted_policy_to_dial_policy, router, DaemonState,
};
use guest_sandbox_scb::{
    proxy::BoxedAsyncStream, CertAuthority, DialPolicy, EnvSecretSource, ErrorCode,
    GrantRefreshConfig, GrantStore, OnePasswordSecretSource, OpCommandOutput, OpCommandRunner,
    PolicyAwareDialer, ScbError, ScbProxy, SecretResolverRegistry, UpstreamDialer,
};
use serde_json::{json, Value};
use std::{
    any::Any,
    collections::BTreeMap,
    fs,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tower::ServiceExt;
use zeroize::Zeroizing;

const RESPONSE_BODY_LIMIT: usize = 1024 * 1024;
const DUPLEX_BUFFER_BYTES: usize = 64 * 1024;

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

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .expect("body should read");
    serde_json::from_slice(&bytes).expect("body should be JSON")
}

fn sample_grant(
    grant_id: &str,
    host: &str,
    placeholder: &str,
    secret: &str,
    env_name: &str,
    file_path: Option<&str>,
) -> Value {
    let files = match file_path {
        Some(path) => json!([{
            "path": path,
            "content": format!("machine {host}\npassword {{{{placeholder}}}}\n"),
            "mode": 384
        }]),
        None => json!([]),
    };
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
                "files": files,
                "placements": [
                    { "kind": "authorization", "scheme": "bearer" }
                ]
            }],
            "endpoints": [{
                "host": host,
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
                "secret": { "kind": "inline", "value": secret }
            }
        }
    })
}

/// Wrapper provider delegating to `InMemorySandboxProvider` while recording command env maps.
#[derive(Clone)]
struct RecordingInMemoryProvider {
    inner: InMemorySandboxProvider,
    recorded_command_envs: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
}

impl RecordingInMemoryProvider {
    fn new(inner: InMemorySandboxProvider) -> Self {
        Self {
            inner,
            recorded_command_envs: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl SandboxProvider for RecordingInMemoryProvider {
    fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities> {
        self.inner.capabilities()
    }
    fn create_sandbox(&self, request: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.create_sandbox(request)
    }
    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.get_sandbox(sandbox_id)
    }
    fn delete_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.delete_sandbox(sandbox_id)
    }
    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
        self.recorded_command_envs
            .lock()
            .unwrap()
            .push(request.env.clone());
        self.inner.create_command(sandbox_id, request)
    }
    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: guest_sandbox_core::CommandId,
        wait: guest_sandbox_core::CommandWait,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
        self.inner.get_command(sandbox_id, command_id, wait)
    }
    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: guest_sandbox_core::CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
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
    fn update_sandbox(
        &self,
        sandbox_id: SandboxId,
        request: UpdateSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.update_sandbox(sandbox_id, request)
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
    fn set_sandbox_services(
        &self,
        sandbox_id: SandboxId,
        request: SetSandboxServicesRequest,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        self.inner.set_sandbox_services(sandbox_id, request)
    }
    fn get_sandbox_services(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        self.inner.get_sandbox_services(sandbox_id)
    }
    fn embedded_scb_proxy(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, Option<ScbProxy>> {
        self.inner.embedded_scb_proxy(sandbox_id)
    }
    fn embedded_scb_session(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Option<EmbeddedScbSession>> {
        self.inner.embedded_scb_session(sandbox_id)
    }
    fn resolve_session(&self, session_id: SessionId) -> ProviderFuture<'_, ResolvedSession> {
        self.inner.resolve_session(session_id)
    }
    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
    ) -> ProviderFuture<'_, SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request)
    }
    fn resolve_sandbox_id(&self, name_or_id: &str) -> ProviderFuture<'_, SandboxId> {
        self.inner.resolve_sandbox_id(name_or_id)
    }
    fn list_sandboxes(
        &self,
        request: ListSandboxesRequest,
    ) -> ProviderFuture<'_, ListSandboxesResponse> {
        self.inner.list_sandboxes(request)
    }
    fn stop_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.stop_sandbox(sandbox_id)
    }
    fn resume_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.resume_sandbox(sandbox_id)
    }
    fn get_snapshot(&self, snapshot_id: SnapshotId) -> ProviderFuture<'_, SnapshotInfo> {
        self.inner.get_snapshot(snapshot_id)
    }
    fn list_snapshots(
        &self,
        request: ListSnapshotsRequest,
    ) -> ProviderFuture<'_, ListSnapshotsResponse> {
        self.inner.list_snapshots(request)
    }
    fn delete_snapshot(&self, snapshot_id: SnapshotId) -> ProviderFuture<'_, ()> {
        self.inner.delete_snapshot(snapshot_id)
    }
    fn shutdown_sandboxes(&self) -> ProviderFuture<'_, Vec<SandboxInfo>> {
        self.inner.shutdown_sandboxes()
    }
}

fn spawn_intercepted_tls(
    proxy: &ScbProxy,
    host: &str,
    port: u16,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client_io, server_io) = tokio::io::duplex(DUPLEX_BUFFER_BYTES);
    let proxy = proxy.clone();
    let host = host.to_owned();
    let task = tokio::spawn(async move {
        let _ = proxy
            .serve_intercepted_tls(server_io, Some(&host), Some(port))
            .await;
    });
    (client_io, task)
}

fn spawn_plain_http(proxy: &ScbProxy, port: u16) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client_io, server_io) = tokio::io::duplex(DUPLEX_BUFFER_BYTES);
    let proxy = proxy.clone();
    let task = tokio::spawn(async move {
        let _ = proxy.serve_plain_http(server_io, Some(port)).await;
    });
    (client_io, task)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn grant_crud_renders_placeholders_binds_embedded_proxy_and_never_leaks_secrets() {
    let provider = RecordingInMemoryProvider::new(InMemorySandboxProvider::new());
    let app = api_router(DaemonState::new(provider.clone()));

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "scb-crud",
            "networkPolicy": {
                "mode": "allow-list",
                "allow": {
                    "api.github.com": [],
                    "registry.npmjs.org": []
                }
            }
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_name = created_body["sandbox"]["name"].as_str().unwrap().to_owned();
    let sandbox_id = provider.resolve_sandbox_id(&sandbox_name).await.unwrap();
    let session_id = created_body["session"]["id"].as_str().unwrap().to_owned();

    // Initially empty, and embedded_scb_proxy is immediately present.
    let initial_get = send(
        &app,
        "GET",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        None,
    )
    .await;
    assert_eq!(initial_get.status(), StatusCode::OK);
    assert_eq!(json_body(initial_get).await, json!({ "grants": [] }));
    let embedded_proxy = provider
        .embedded_scb_proxy(sandbox_id)
        .await
        .unwrap()
        .expect("embedded proxy present");

    let gh_secret = "ghp_super_secret_github_token_value";
    let npm_secret = "npm_super_secret_registry_token_value";
    let gh_ph = "scb_ph_v1_githubaaaaaaaaaaaaaaaa";
    let npm_ph = "scb_ph_v1_npmbbbbbbbbbbbbbbbbbbb";

    let put_resp = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([
            sample_grant(
                "gr-gh",
                "api.github.com",
                gh_ph,
                gh_secret,
                "GITHUB_TOKEN",
                None
            ),
            sample_grant(
                "gr-npm",
                "registry.npmjs.org",
                npm_ph,
                npm_secret,
                "NPM_TOKEN",
                Some("/root/.netrc")
            )
        ])),
    )
    .await;
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_text = String::from_utf8(
        axum::body::to_bytes(put_resp.into_body(), RESPONSE_BODY_LIMIT)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        !put_text.contains(gh_secret),
        "secret leaked in PUT response"
    );
    assert!(
        !put_text.contains(npm_secret),
        "secret leaked in PUT response"
    );

    let put_json: Value = serde_json::from_str(&put_text).unwrap();
    assert_eq!(put_json["grants"].as_array().unwrap().len(), 2);
    assert_eq!(put_json["env"]["GITHUB_TOKEN"], json!(gh_ph));
    assert_eq!(put_json["env"]["NPM_TOKEN"], json!(npm_ph));
    assert_eq!(put_json["files"], json!(["/root/.netrc"]));
    assert_eq!(embedded_proxy.store().summaries().len(), 2);

    // Written guest file contains ONLY the placeholder, never the resolved secret.
    let read_file = provider
        .read_file(
            sandbox_id,
            ReadFileRequest {
                path: "/root/.netrc".to_string(),
            },
        )
        .await
        .unwrap();
    let file_text = String::from_utf8(read_file.content).unwrap();
    assert!(file_text.contains(npm_ph));
    assert!(!file_text.contains(npm_secret));

    // GET returns secret-free GrantSummaries without even placeholders.
    let get_resp = send(
        &app,
        "GET",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        None,
    )
    .await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_text = String::from_utf8(
        axum::body::to_bytes(get_resp.into_body(), RESPONSE_BODY_LIMIT)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!get_text.contains(gh_secret));
    assert!(!get_text.contains(npm_secret));
    assert!(!get_text.contains(gh_ph));
    assert!(!get_text.contains(npm_ph));

    // Commands spawned via /v2/sandboxes/sessions/:id/cmd receive placeholder env vars.
    let cmd_resp = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/cmd"),
        Some(json!({ "command": "env" })),
    )
    .await;
    assert_eq!(cmd_resp.status(), StatusCode::CREATED);
    {
        let envs = provider.recorded_command_envs.lock().unwrap();
        let last = envs.last().unwrap();
        assert_eq!(last.get("GITHUB_TOKEN").map(String::as_str), Some(gh_ph));
        assert_eq!(last.get("NPM_TOKEN").map(String::as_str), Some(npm_ph));
    }

    // Revoking gr-gh removes it and removes GITHUB_TOKEN.
    let del_gh = send(
        &app,
        "DELETE",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants/gr-gh"),
        None,
    )
    .await;
    assert_eq!(del_gh.status(), StatusCode::OK);
    let del_json = json_body(del_gh).await;
    assert_eq!(del_json["revoked"], json!(true));
    assert_eq!(del_json["grants"].as_array().unwrap().len(), 1);
    assert_eq!(del_json["grants"][0]["grant_id"], json!("gr-npm"));
    assert_eq!(embedded_proxy.store().summaries().len(), 1);

    let cmd2 = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/cmd"),
        Some(json!({ "command": "env" })),
    )
    .await;
    assert_eq!(cmd2.status(), StatusCode::CREATED);
    {
        let envs = provider.recorded_command_envs.lock().unwrap();
        let last = envs.last().unwrap();
        assert!(!last.contains_key("GITHUB_TOKEN"));
        assert_eq!(last.get("NPM_TOKEN").map(String::as_str), Some(npm_ph));
    }

    // Re-revoking returns 404.
    let del_again = send(
        &app,
        "DELETE",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants/gr-gh"),
        None,
    )
    .await;
    assert_eq!(del_again.status(), StatusCode::NOT_FOUND);

    // Revoking last grant clears embedded store.
    let del_npm = send(
        &app,
        "DELETE",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants/gr-npm"),
        None,
    )
    .await;
    assert_eq!(del_npm.status(), StatusCode::OK);
    assert!(embedded_proxy.store().summaries().is_empty());

    let deleted = send(&app, "DELETE", &format!("/v2/sandboxes/{sandbox_id}"), None).await;
    assert_eq!(deleted.status(), StatusCode::OK);
}

#[tokio::test]
async fn embedded_scb_proxy_refuses_plaintext_and_enforces_revocation_tombstone() {
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let provider = InMemorySandboxProvider::new().with_scb_ca(Arc::clone(&ca));
    let app = api_router(DaemonState::new(provider.clone()));

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "networkPolicy": { "mode": "allow-all" } })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_id: SandboxId = created_body["sandbox"]["name"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let ph = "scb_ph_v1_embeddedtestaaaaaaaaaa";
    let grant = sample_grant(
        "gr-embed",
        "api.example.test",
        ph,
        "secret-never-sent",
        "API_TOKEN",
        None,
    );
    let ok_put = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([grant])),
    )
    .await;
    assert_eq!(ok_put.status(), StatusCode::OK);

    let proxy = provider
        .embedded_scb_proxy(sandbox_id)
        .await
        .unwrap()
        .expect("embedded proxy present");

    // 1. Plaintext HTTP carrying placeholder is refused with 403 scb_plaintext_refused.
    let (mut plain_client, plain_task) = spawn_plain_http(&proxy, 80);
    let req = format!(
        "GET /v1/me HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer {ph}\r\nConnection: close\r\n\r\n"
    );
    plain_client.write_all(req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    plain_client.read_to_end(&mut resp_bytes).await.unwrap();
    let _ = plain_task.await;
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_str.contains("403"), "{resp_str}");
    assert!(resp_str.contains("scb_plaintext_refused"), "{resp_str}");
    assert!(!resp_str.contains("secret-never-sent"), "{resp_str}");

    // 2. Revoke grant, then send TLS request with same placeholder -> 403 scb_grant_revoked (tombstone).
    let del = send(
        &app,
        "DELETE",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants/gr-embed"),
        None,
    )
    .await;
    assert_eq!(del.status(), StatusCode::OK);

    let (tls_client, tls_task) = spawn_intercepted_tls(&proxy, "api.example.test", 443);
    #[allow(deprecated)]
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(ca.root_cert_store().unwrap())
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let sni = rustls::pki_types::ServerName::try_from("api.example.test".to_string()).unwrap();
    let mut tls = connector.connect(sni, tls_client).await.unwrap();
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut tls_resp = Vec::new();
    let _ = tls.read_to_end(&mut tls_resp).await;
    let _ = tls_task.await;
    let tls_resp_str = String::from_utf8_lossy(&tls_resp);
    assert!(tls_resp_str.contains("403"), "{tls_resp_str}");
    assert!(tls_resp_str.contains("scb_grant_revoked"), "{tls_resp_str}");
}

#[derive(Debug)]
struct NoProxySession {
    sandbox_id: SandboxId,
}

impl NetworkSession for NoProxySession {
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
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct NoProxyNetworkManager;

impl NetworkManager for NoProxyNetworkManager {
    fn start(
        &self,
        sandbox_id: SandboxId,
        _runtime_dir: &Path,
        _initial_policy: Option<&SetNetworkPolicyRequest>,
    ) -> SandboxResult<NetworkHandle> {
        Ok(NetworkHandle::new(Arc::new(NoProxySession { sandbox_id })))
    }
    fn stop(&self, _handle: &NetworkHandle) -> SandboxResult<()> {
        Ok(())
    }
    fn ensure_healthy(&self, _handle: &NetworkHandle) -> SandboxResult<()> {
        Ok(())
    }
    fn apply_policy(
        &self,
        _handle: &NetworkHandle,
        _request: &SetNetworkPolicyRequest,
    ) -> SandboxResult<()> {
        Ok(())
    }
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

struct EmbeddedStubNetworkManager;

impl NetworkManager for EmbeddedStubNetworkManager {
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
        Ok(())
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

async fn assert_broker_capabilities(
    app: &axum::Router,
    expect_scb: bool,
    expect_service_registration: bool,
) {
    let caps_resp = send(app, "GET", "/capabilities", None).await;
    assert_eq!(caps_resp.status(), StatusCode::OK);
    let caps = json_body(caps_resp).await;
    let features = caps["provider"]["features"].as_array().unwrap();
    assert_eq!(
        features
            .iter()
            .any(|feature| feature == "credential_binding"),
        expect_scb,
        "unexpected credential_binding feature in {caps}"
    );
    assert_eq!(
        caps["credentialBroker"].get("scb").is_some(),
        expect_scb,
        "unexpected credentialBroker.scb in {caps}"
    );
    assert_eq!(
        features
            .iter()
            .any(|feature| feature == "service_registration"),
        expect_service_registration,
        "unexpected service_registration feature in {caps}"
    );
    assert_eq!(
        caps["credentialBroker"]
            .get("serviceRegistration")
            .is_some(),
        expect_service_registration,
        "unexpected credentialBroker.serviceRegistration in {caps}"
    );
}

#[tokio::test]
async fn put_grants_fails_closed_with_501_when_embedded_scb_proxy_is_absent() {
    let root = tempfile::tempdir().unwrap();
    let base_image = root.path().join("base.img");
    fs::write(&base_image, b"base-ext4-image").unwrap();
    let sandboxes_root = root.path().join("sandboxes");

    let config = RuntimeConfig {
        root_dir: sandboxes_root.clone(),
        default_root_dir: sandboxes_root.clone(),
        base_image_path: base_image,
        supports_service_registration: false,
        ..RuntimeConfig::default()
    };
    let components = RuntimeComponents {
        disk: Arc::new(FilesystemDiskManager::new(&sandboxes_root, &sandboxes_root)),
        network: Arc::new(NoProxyNetworkManager),
        process: Arc::new(DiskCloningProcessSpawner),
        agent: Arc::new(DefaultAgent::default()),
        routes: Arc::new(guest_sandbox_core::runtime::LocalRouteAllocator::new(
            "127.0.0.1".to_string(),
        )),
        proxy: Arc::new(guest_sandbox_core::runtime::FakePortProxy::default()),
        clock: Arc::new(SystemClock),
        images: None,
    };
    let app = api_router(DaemonState::new(ManagedSandboxProvider::with_components(
        config, components,
    )));

    assert_broker_capabilities(&app, false, false).await;

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "networkPolicy": { "mode": "allow-all" } })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_id: SandboxId = created_body["sandbox"]["name"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let secret = "secret_must_never_leak_on_501";
    let put = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([sample_grant(
            "gr-unsupported",
            "api.example.test",
            "scb_ph_v1_unsupportedaaaaaaaaaaaa",
            secret,
            "UNSUPPORTED_TOKEN",
            None
        )])),
    )
    .await;
    assert_eq!(put.status(), StatusCode::NOT_IMPLEMENTED);
    let text = String::from_utf8(
        axum::body::to_bytes(put.into_body(), RESPONSE_BODY_LIMIT)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!text.contains(secret), "secret leaked in 501 response");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["error"]["code"], json!("unsupported"));

    let get_resp = send(
        &app,
        "GET",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        None,
    )
    .await;
    assert_eq!(get_resp.status(), StatusCode::NOT_IMPLEMENTED);

    let del_resp = send(
        &app,
        "DELETE",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants/gr-1"),
        None,
    )
    .await;
    assert_eq!(del_resp.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn snapshot_fork_and_resume_start_with_empty_grants_and_secret_free_disk_records() {
    let root = tempfile::tempdir().unwrap();
    let base_image = root.path().join("base.img");
    fs::write(&base_image, b"base-ext4-image").unwrap();
    let sandboxes_root = root.path().join("sandboxes");

    let config = RuntimeConfig {
        root_dir: sandboxes_root.clone(),
        default_root_dir: sandboxes_root.clone(),
        base_image_path: base_image,
        ..RuntimeConfig::default()
    };
    let components = RuntimeComponents {
        disk: Arc::new(FilesystemDiskManager::new(&sandboxes_root, &sandboxes_root)),
        network: Arc::new(EmbeddedStubNetworkManager),
        process: Arc::new(DiskCloningProcessSpawner),
        agent: Arc::new(DefaultAgent::default()),
        routes: Arc::new(guest_sandbox_core::runtime::LocalRouteAllocator::new(
            "127.0.0.1".to_string(),
        )),
        proxy: Arc::new(guest_sandbox_core::runtime::FakePortProxy::default()),
        clock: Arc::new(SystemClock),
        images: None,
    };
    let managed = ManagedSandboxProvider::with_components(config, components);
    let app = api_router(DaemonState::new(managed.clone()));

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "persist-box",
            "persistent": true,
            "networkPolicy": { "mode": "allow-all" }
        })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_name = created_body["sandbox"]["name"].as_str().unwrap().to_owned();
    let sandbox_id = managed.resolve_sandbox_id(&sandbox_name).await.unwrap();
    let session_id = created_body["session"]["id"].as_str().unwrap().to_owned();

    let secret = "sk_live_never_persist_on_disk";
    let ph = "scb_ph_v1_snapshotcccccccccccccccc";
    let put = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([sample_grant(
            "gr-disk",
            "api.example.test",
            ph,
            secret,
            "SECRET_KEY",
            Some("/app/.env.placeholder")
        )])),
    )
    .await;
    assert_eq!(put.status(), StatusCode::OK);

    // `sandbox.json` must contain zero resolved secret bytes.
    let sandbox_json = fs::read_to_string(
        sandboxes_root
            .join(sandbox_id.to_string())
            .join("sandbox.json"),
    )
    .unwrap();
    assert!(!sandbox_json.contains(secret));
    assert!(!sandbox_json.contains("gr-disk"));

    // Snapshot & fork: forked sandbox starts with empty active grants.
    let snap_resp = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/snapshot"),
        Some(json!({})),
    )
    .await;
    assert_eq!(snap_resp.status(), StatusCode::CREATED);
    let snapshot_id = json_body(snap_resp).await["snapshot"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let snapshot_json = fs::read_to_string(
        sandboxes_root
            .join("snapshots")
            .join(&snapshot_id)
            .join("snapshot.json"),
    )
    .unwrap();
    assert!(!snapshot_json.contains(secret));

    let forked = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "source": { "type": "snapshot", "snapshotId": snapshot_id },
            "networkPolicy": { "mode": "allow-all" }
        })),
    )
    .await;
    assert_eq!(forked.status(), StatusCode::CREATED);
    let forked_id = json_body(forked).await["session"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let forked_grants = send(
        &app,
        "GET",
        &format!("/v1/local/sandboxes/{forked_id}/grants"),
        None,
    )
    .await;
    assert_eq!(json_body(forked_grants).await, json!({ "grants": [] }));

    // Stop & resume: persistent sandbox resumes with empty active grants (fail closed).
    let stopped = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/stop"),
        None,
    )
    .await;
    assert_eq!(stopped.status(), StatusCode::OK);
    let resumed = send(
        &app,
        "GET",
        &format!("/v2/sandboxes/{sandbox_id}?resume=true"),
        None,
    )
    .await;
    assert_eq!(resumed.status(), StatusCode::OK);
    let resumed_grants = send(
        &app,
        "GET",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        None,
    )
    .await;
    assert_eq!(json_body(resumed_grants).await, json!({ "grants": [] }));
}

#[test]
fn network_policy_to_dial_policy_mirrors_mode_and_subnets() {
    let deny_all = NetworkPolicy::deny_all();
    let dp_deny = network_policy_to_dial_policy(&deny_all).unwrap();
    assert!(!dp_deny.default_allow);
    assert!(!dp_deny.allow_loopback);
    assert!(dp_deny
        .check_ip("93.184.216.34".parse::<IpAddr>().unwrap())
        .is_err());

    let allow_all_with_deny = NetworkPolicy {
        mode: NetworkPolicyMode::AllowAll,
        rules: Vec::new(),
        subnets: SubnetPolicy {
            allow: Vec::new(),
            deny: vec!["203.0.113.0/24".to_string()],
        },
    };
    let dp_all = network_policy_to_dial_policy(&allow_all_with_deny).unwrap();
    assert!(dp_all.default_allow);
    assert!(!dp_all.allow_loopback);
    assert!(dp_all
        .check_ip("93.184.216.34".parse::<IpAddr>().unwrap())
        .is_ok());
    assert!(dp_all
        .check_ip("203.0.113.42".parse::<IpAddr>().unwrap())
        .is_err());
    assert!(dp_all
        .check_ip("127.0.0.1".parse::<IpAddr>().unwrap())
        .is_err());
    assert!(dp_all
        .check_ip("169.254.169.254".parse::<IpAddr>().unwrap())
        .is_err());

    let allow_list_hosts = NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: vec![HostRule {
            host: "api.github.com".to_string(),
            rules: Vec::new(),
        }],
        subnets: SubnetPolicy {
            allow: Vec::new(),
            deny: vec!["10.0.0.0/8".to_string()],
        },
    };
    let dp_hosts = network_policy_to_dial_policy(&allow_list_hosts).unwrap();
    assert!(dp_hosts.default_allow);
    assert!(dp_hosts
        .check_ip("93.184.216.34".parse::<IpAddr>().unwrap())
        .is_ok());
    assert!(dp_hosts
        .check_ip("10.1.2.3".parse::<IpAddr>().unwrap())
        .is_err());

    let cidr_only_allow_list = NetworkPolicy {
        mode: NetworkPolicyMode::AllowList,
        rules: Vec::new(),
        subnets: SubnetPolicy {
            allow: vec!["10.20.0.0/16".to_string()],
            deny: vec!["10.20.99.0/24".to_string()],
        },
    };
    let dp_cidr = network_policy_to_dial_policy(&cidr_only_allow_list).unwrap();
    assert!(!dp_cidr.default_allow);
    assert!(dp_cidr
        .check_ip("10.20.1.5".parse::<IpAddr>().unwrap())
        .is_ok());
    assert!(dp_cidr
        .check_ip("10.20.99.5".parse::<IpAddr>().unwrap())
        .is_err());
    assert!(dp_cidr
        .check_ip("93.184.216.34".parse::<IpAddr>().unwrap())
        .is_err());

    // Redacted conversion matches full policy conversion.
    for policy in [
        deny_all,
        allow_all_with_deny,
        allow_list_hosts,
        cidr_only_allow_list,
    ] {
        assert_eq!(
            redacted_policy_to_dial_policy(&policy.redacted()).unwrap(),
            network_policy_to_dial_policy(&policy).unwrap()
        );
    }
}

#[tokio::test]
async fn v2_v3_routes_remain_compatible_and_require_bearer_auth_when_token_configured() {
    let app = router(
        DaemonState::new(InMemorySandboxProvider::new()),
        "tok".to_string(),
    );

    let unauth = send(
        &app,
        "GET",
        "/v1/local/sandboxes/00000000-0000-0000-0000-000000000000/grants",
        None,
    )
    .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let v3_creds = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v3/sandboxes")
                .header("authorization", "Bearer tok")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"credentials":{"npm":true}}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(v3_creds.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn policy_aware_dialer_blocks_deny_all_and_put_rejects_traversal_without_leaking_secrets() {
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let provider = InMemorySandboxProvider::new().with_scb_ca(Arc::clone(&ca));
    let app = api_router(DaemonState::new(provider.clone()));

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "networkPolicy": { "mode": "deny-all" } })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_id: SandboxId = created_body["sandbox"]["name"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let secret = "super_secret_should_never_echo";
    let ph = "scb_ph_v1_dialertestbbbbbbbbbbbb";

    // Path traversal in guest file template fails closed without leaking the secret.
    let traversal_put = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!({
            "grants": [sample_grant(
                "gr-bad-path",
                "127.0.0.1",
                ph,
                secret,
                "BAD_TOKEN",
                Some("/etc/../shadow")
            )]
        })),
    )
    .await;
    assert_eq!(traversal_put.status(), StatusCode::BAD_REQUEST);
    let traversal_text = String::from_utf8(
        axum::body::to_bytes(traversal_put.into_body(), RESPONSE_BODY_LIMIT)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!traversal_text.contains(secret));

    // Wrapped payload installs grant; DialPolicy::deny_all() blocks upstream TLS dial
    // (including loopback 127.0.0.1) with 403 scb_endpoint_denied.
    let ok_put = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!({
            "grants": [sample_grant(
                "gr-dial",
                "127.0.0.1",
                ph,
                secret,
                "DIAL_TOKEN",
                None
            )]
        })),
    )
    .await;
    assert_eq!(ok_put.status(), StatusCode::OK);

    let proxy = provider
        .embedded_scb_proxy(sandbox_id)
        .await
        .unwrap()
        .expect("embedded proxy present");
    let (tls_client, tls_task) = spawn_intercepted_tls(&proxy, "127.0.0.1", 443);
    #[allow(deprecated)]
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(ca.root_cert_store().unwrap())
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let sni = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let mut tls = connector.connect(sni, tls_client).await.unwrap();
    let req = format!(
        "GET /v1/me HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {ph}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut tls_resp = Vec::new();
    let _ = tls.read_to_end(&mut tls_resp).await;
    let _ = tls_task.await;
    let tls_resp_str = String::from_utf8_lossy(&tls_resp);
    assert!(tls_resp_str.contains("403"), "{tls_resp_str}");
    assert!(
        tls_resp_str.contains("scb_endpoint_denied"),
        "{tls_resp_str}"
    );
    assert!(!tls_resp_str.contains(secret));

    // PUT [] clears all active grants.
    let clear_put = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([])),
    )
    .await;
    assert_eq!(clear_put.status(), StatusCode::OK);
    assert_eq!(
        json_body(clear_put).await,
        json!({ "grants": [], "env": {}, "files": [] })
    );
    assert!(proxy.store().summaries().is_empty());
}

#[tokio::test]
async fn managed_provider_network_policy_updates_sync_scb_dial_policy() {
    let root = tempfile::tempdir().unwrap();
    let base_image = root.path().join("base.img");
    fs::write(&base_image, b"base-ext4-image").unwrap();
    let sandboxes_root = root.path().join("sandboxes");

    let config = RuntimeConfig {
        root_dir: sandboxes_root.clone(),
        default_root_dir: sandboxes_root.clone(),
        base_image_path: base_image,
        ..RuntimeConfig::default()
    };
    let components = RuntimeComponents {
        disk: Arc::new(FilesystemDiskManager::new(&sandboxes_root, &sandboxes_root)),
        network: Arc::new(EmbeddedStubNetworkManager),
        process: Arc::new(DiskCloningProcessSpawner),
        agent: Arc::new(DefaultAgent::default()),
        routes: Arc::new(guest_sandbox_core::runtime::LocalRouteAllocator::new(
            "127.0.0.1".to_string(),
        )),
        proxy: Arc::new(guest_sandbox_core::runtime::FakePortProxy::default()),
        clock: Arc::new(SystemClock),
        images: None,
    };
    let app = api_router(DaemonState::new(ManagedSandboxProvider::with_components(
        config, components,
    )));

    assert_broker_capabilities(&app, true, true).await;

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "networkPolicy": { "mode": "deny-all" } })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_id: SandboxId = created_body["sandbox"]["name"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let session_id = created_body["session"]["id"].as_str().unwrap().to_owned();

    let secret = "live_sync_secret_never_leaked";
    let ph = "scb_ph_v1_syncdialercccccccccccccc";
    let put_resp = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([sample_grant(
            "gr-sync",
            "api.example.test",
            ph,
            secret,
            "SYNC_TOKEN",
            None
        )])),
    )
    .await;
    assert_eq!(put_resp.status(), StatusCode::OK);

    // PATCH /v2/sandboxes/:id syncs DialPolicy to AllowAll.
    let patch_resp = send(
        &app,
        "PATCH",
        &format!("/v2/sandboxes/{sandbox_id}"),
        Some(json!({ "networkPolicy": { "mode": "allow-all" } })),
    )
    .await;
    assert_eq!(patch_resp.status(), StatusCode::OK);

    // POST /v2/sandboxes/sessions/:id/network-policy syncs DialPolicy back to DenyAll.
    let policy_resp = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/network-policy"),
        Some(json!({ "mode": "deny-all" })),
    )
    .await;
    assert_eq!(policy_resp.status(), StatusCode::OK);

    // Diagnostics / sandbox GET never leak the grant secret.
    let get_sbx = send(&app, "GET", &format!("/v2/sandboxes/{sandbox_id}"), None).await;
    assert_eq!(get_sbx.status(), StatusCode::OK);
    let sbx_text = String::from_utf8(
        axum::body::to_bytes(get_sbx.into_body(), RESPONSE_BODY_LIMIT)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!sbx_text.contains(secret));
}

struct PhasedOpRunner {
    current: Mutex<String>,
    calls: AtomicUsize,
}

impl PhasedOpRunner {
    fn new(initial: &str) -> Self {
        Self {
            current: Mutex::new(initial.to_owned()),
            calls: AtomicUsize::new(0),
        }
    }

    fn set_secret(&self, secret: &str) {
        secret.clone_into(&mut self.current.lock().unwrap());
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl OpCommandRunner for PhasedOpRunner {
    fn read_secret<'a>(
        &'a self,
        _uri: &'a str,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<OpCommandOutput, ScbError>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let val = self.current.lock().unwrap().clone();
        Box::pin(async move {
            Ok(OpCommandOutput {
                success: true,
                exit_code: Some(0),
                stdout: Zeroizing::new(val.into_bytes()),
                stderr_summary: None,
            })
        })
    }
}

struct TestLoopbackTlsDialer {
    upstream_addr: SocketAddr,
    tls_config: Arc<rustls::ClientConfig>,
}

impl TestLoopbackTlsDialer {
    fn new(upstream_addr: SocketAddr, upstream_ca: &CertAuthority) -> Self {
        #[allow(deprecated)]
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(upstream_ca.root_cert_store().unwrap())
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            upstream_addr,
            tls_config: Arc::new(cfg),
        }
    }
}

impl UpstreamDialer for TestLoopbackTlsDialer {
    fn dial_upstream<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            if !is_tls {
                return Err(ScbError::new(
                    ErrorCode::PlaintextRefused,
                    "test dialer only accepts TLS",
                ));
            }
            let tcp = TcpStream::connect(self.upstream_addr)
                .await
                .map_err(|err| {
                    ScbError::new(ErrorCode::UpstreamFailed, format!("connect failed: {err}"))
                })?;
            let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
                .map_err(|_| ScbError::new(ErrorCode::InvalidGrant, "invalid upstream host"))?;
            let tls = TlsConnector::from(self.tls_config.clone())
                .connect(server_name, tcp)
                .await
                .map_err(|err| {
                    ScbError::new(ErrorCode::UpstreamFailed, format!("TLS failed: {err}"))
                })?;
            Ok(Box::new(tls) as BoxedAsyncStream)
        })
    }
}

async fn start_mock_tls_upstream(
    host: &str,
) -> (
    SocketAddr,
    CertAuthority,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let upstream_ca = CertAuthority::generate().unwrap();
    let server_cfg = upstream_ca.server_config_for_host(host).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded_auths = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded_auths);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let recorded = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut reader = BufReader::new(tls);
                loop {
                    let mut line = String::new();
                    let Ok(n) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let mut auth = String::new();
                    loop {
                        let mut hdr = String::new();
                        let Ok(hn) = reader.read_line(&mut hdr).await else {
                            return;
                        };
                        if hn == 0 || hdr == "\r\n" || hdr == "\n" {
                            break;
                        }
                        if let Some((k, v)) = hdr.split_once(':') {
                            if k.eq_ignore_ascii_case("authorization") {
                                auth = v.trim().to_owned();
                            }
                        }
                    }
                    recorded.lock().unwrap().push(auth);
                    let resp =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if reader.get_mut().write_all(resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, upstream_ca, recorded_auths, handle)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn authoring_grants_resolve_env_op_inline_mint_placeholders_and_refresh_keepalive() {
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let (upstream_addr, upstream_ca, recorded_auths, upstream_task) =
        start_mock_tls_upstream("api.example.test").await;

    let env_secret = "env_secret_resolved_never_leaked_111";
    let op_secret_v1 = "op_secret_v1_never_leaked_222";
    let op_secret_v2 = "op_secret_v2_never_leaked_333";
    let inline_secret = "inline_secret_never_leaked_444";

    let op_runner = Arc::new(PhasedOpRunner::new(op_secret_v1));
    let mut secret_registry = SecretResolverRegistry::new();
    let mut env_vars = BTreeMap::new();
    env_vars.insert("SCB_ENV_SECRET".to_string(), env_secret.to_string());
    secret_registry.register(Arc::new(EnvSecretSource::from_map(env_vars)));
    secret_registry.register(Arc::new(OnePasswordSecretSource::with_runner(
        op_runner.clone(),
    )));

    let refresh_config = GrantRefreshConfig {
        poll_interval: Duration::from_millis(10),
        periodic_refresh_interval: Some(Duration::from_millis(25)),
        ..GrantRefreshConfig::default()
    };

    let provider = InMemorySandboxProvider::new()
        .with_scb_ca(Arc::clone(&ca))
        .with_scb_upstream_dialer(Arc::new(TestLoopbackTlsDialer::new(
            upstream_addr,
            &upstream_ca,
        )));
    let state = DaemonState::new(provider.clone())
        .with_secret_resolver_registry(Arc::new(secret_registry))
        .with_grant_refresh_config(refresh_config);
    let app = api_router(state.clone());

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "networkPolicy": { "mode": "allow-all" } })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_id: SandboxId = created_body["sandbox"]["name"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let grants_payload = json!([
        {
            "spec_version": "0.1",
            "grant_id": "gr-env",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "env-profile",
                "credentials": [{
                    "id": "token",
                    "env": ["ENV_API_TOKEN"],
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{
                    "host": "env.example.test",
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/**"] }]
                }]
            },
            "bindings": {
                "token": {
                    "secret": { "kind": "ref", "uri": "env://SCB_ENV_SECRET" }
                }
            }
        },
        {
            "spec_version": "0.1",
            "grant_id": "gr-op",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "op-profile",
                "credentials": [{
                    "id": "token",
                    "env": ["OP_API_TOKEN"],
                    "files": [{
                        "path": "/root/.op-token",
                        "content": "token={{placeholder}}\n",
                        "mode": 384
                    }],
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
        },
        {
            "spec_version": "0.1",
            "grant_id": "gr-inline",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "inline-profile",
                "credentials": [{
                    "id": "token",
                    "env": ["INLINE_API_TOKEN"],
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{
                    "host": "inline.example.test",
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/**"] }]
                }]
            },
            "bindings": {
                "token": {
                    "placeholder": "scb_ph_v1_explicitinline00000001",
                    "secret": { "kind": "inline", "value": inline_secret }
                }
            }
        }
    ]);

    let put_resp = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(grants_payload.clone()),
    )
    .await;
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_text = String::from_utf8(
        axum::body::to_bytes(put_resp.into_body(), RESPONSE_BODY_LIMIT)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    for secret in [env_secret, op_secret_v1, op_secret_v2, inline_secret] {
        assert!(!put_text.contains(secret), "secret leaked in PUT response");
    }

    let put_json: Value = serde_json::from_str(&put_text).unwrap();
    assert_eq!(put_json["grants"].as_array().unwrap().len(), 3);
    let minted_env_ph = put_json["env"]["ENV_API_TOKEN"]
        .as_str()
        .unwrap()
        .to_owned();
    let minted_op_ph = put_json["env"]["OP_API_TOKEN"].as_str().unwrap().to_owned();
    assert!(minted_env_ph.starts_with("scb_ph_v1_"));
    assert!(minted_op_ph.starts_with("scb_ph_v1_"));
    assert_ne!(minted_env_ph, minted_op_ph);
    assert_eq!(
        put_json["env"]["INLINE_API_TOKEN"],
        json!("scb_ph_v1_explicitinline00000001")
    );
    assert_eq!(put_json["files"], json!(["/root/.op-token"]));

    // Guest file contains only the auto-minted placeholder, never the resolved op:// secret.
    let op_file = provider
        .read_file(
            sandbox_id,
            ReadFileRequest {
                path: "/root/.op-token".to_string(),
            },
        )
        .await
        .unwrap();
    let op_file_text = String::from_utf8(op_file.content).unwrap();
    assert_eq!(op_file_text, format!("token={minted_op_ph}\n"));
    assert!(!op_file_text.contains(op_secret_v1));

    // Re-putting the same AuthoringGrants with omitted placeholders preserves existing placeholders.
    let put_again = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(grants_payload),
    )
    .await;
    assert_eq!(put_again.status(), StatusCode::OK);
    let put_again_json = json_body(put_again).await;
    assert_eq!(put_again_json["env"]["ENV_API_TOKEN"], json!(minted_env_ph));
    assert_eq!(put_again_json["env"]["OP_API_TOKEN"], json!(minted_op_ph));

    // Drive TLS directly through the embedded ScbProxy across background op:// rotation.
    let proxy = provider
        .embedded_scb_proxy(sandbox_id)
        .await
        .unwrap()
        .expect("embedded proxy present");
    let (tls_client, tls_task) = spawn_intercepted_tls(&proxy, "api.example.test", 443);

    #[allow(deprecated)]
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(ca.root_cert_store().unwrap())
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let sni = rustls::pki_types::ServerName::try_from("api.example.test".to_string()).unwrap();
    let mut tls = connector.connect(sni, tls_client).await.unwrap();

    let req = format!(
        "GET /v1/me HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer {minted_op_ph}\r\nConnection: keep-alive\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let n = tls.read(&mut buf).await.unwrap();
    let resp1 = String::from_utf8_lossy(&buf[..n]);
    assert!(resp1.contains("200 OK"), "{resp1}");
    assert!(!resp1.contains(op_secret_v1));

    // Rotate the upstream op:// secret only after req1 has completed so periodic
    // refresh ticks during TLS setup cannot preempt req1, then wait until the
    // background GrantRefreshManager has installed v2 into the proxy store.
    op_runner.set_secret(op_secret_v2);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while proxy.store().redact_secrets(op_secret_v2) != "[REDACTED]" {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for background GrantRefreshManager rotation"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    tls.write_all(req.as_bytes()).await.unwrap();
    let n2 = tls.read(&mut buf).await.unwrap();
    let resp2 = String::from_utf8_lossy(&buf[..n2]);
    assert!(resp2.contains("200 OK"), "{resp2}");
    assert!(!resp2.contains(op_secret_v2));

    let observed_auths = recorded_auths.lock().unwrap().clone();
    assert_eq!(observed_auths.len(), 2);
    assert_eq!(observed_auths[0], format!("Bearer {op_secret_v1}"));
    assert_eq!(observed_auths[1], format!("Bearer {op_secret_v2}"));

    // GET grants and /v2 endpoints remain secret-free.
    for path in [
        format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        format!("/v2/sandboxes/{sandbox_id}"),
        "/v2/sandboxes".to_string(),
    ] {
        let resp = send(&app, "GET", &path, None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), RESPONSE_BODY_LIMIT)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        for secret in [env_secret, op_secret_v1, op_secret_v2, inline_secret] {
            assert!(!text.contains(secret), "secret leaked in GET {path}");
        }
    }

    // Revoking gr-op stops background refresh from resurrecting it.
    let del = send(
        &app,
        "DELETE",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants/gr-op"),
        None,
    )
    .await;
    assert_eq!(del.status(), StatusCode::OK);
    let calls_at_revoke = op_runner.call_count();
    // Allow at most one already-snapshotted in-flight refresh to drain without resurrecting gr-op.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let calls_after_drain = op_runner.call_count();
    assert!(
        calls_after_drain <= calls_at_revoke + 1,
        "revoked op:// grant triggered unexpected refreshes: before={calls_at_revoke} after={calls_after_drain}"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        op_runner.call_count(),
        calls_after_drain,
        "revoked op:// grant must not continue refreshing"
    );
    assert!(
        proxy
            .store()
            .summaries()
            .iter()
            .all(|summary| summary.grant_id != "gr-op"),
        "revoked op:// grant must not be resurrected by background refresh"
    );

    drop(tls);
    drop(state);
    tls_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn put_grants_rejects_secret_echo_on_json_data_error_and_preserves_prior_grants_on_conflict()
{
    let app = api_router(DaemonState::new(InMemorySandboxProvider::new()));

    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "networkPolicy": { "mode": "allow-all" } })),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_id: SandboxId = created_body["sandbox"]["name"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // 1. Install a valid initial grant.
    let initial = sample_grant(
        "gr-initial",
        "api.example.test",
        "scb_ph_v1_initialgrantaaaaaaaaaa",
        "secret-initial-keep",
        "SHARED_API_TOKEN",
        None,
    );
    let ok = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([initial])),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);

    // 2. JsonDataError (unexpected field `bogus`) must not echo any token/secret string.
    let secret_probe = "super_secret_json_probe_9911";
    let bad_shape = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!({ "unexpected": secret_probe })),
    )
    .await;
    assert_eq!(bad_shape.status(), StatusCode::BAD_REQUEST);
    let bad_bytes = axum::body::to_bytes(bad_shape.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .unwrap();
    let bad_text = String::from_utf8_lossy(&bad_bytes);
    assert!(
        !bad_text.contains(secret_probe),
        "leaked secret probe: {bad_text}"
    );

    // 3. Conflicting guest env var across two grants must fail atomically without
    //    overwriting the previously installed `gr-initial` grant.
    let g_a = sample_grant(
        "gr-new-a",
        "api.example.test",
        "scb_ph_v1_conflictgrantaaaaaaaaa",
        "secret-new-a",
        "SHARED_API_TOKEN",
        None,
    );
    let g_b = sample_grant(
        "gr-new-b",
        "other.example.test",
        "scb_ph_v1_conflictgrantbbbbbbbbb",
        "secret-new-b",
        "SHARED_API_TOKEN",
        None,
    );
    let conflict_put = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([g_a, g_b])),
    )
    .await;
    assert_eq!(conflict_put.status(), StatusCode::CONFLICT);

    let listed = send(
        &app,
        "GET",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        None,
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed_json = json_body(listed).await;
    let ids: Vec<&str> = listed_json["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["grant_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["gr-initial"]);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase3_hardening_regressions() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    #[derive(Clone)]
    struct FailWriteProvider(InMemorySandboxProvider);
    impl SandboxProvider for FailWriteProvider {
        fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities> {
            self.0.capabilities()
        }
        fn create_sandbox(&self, req: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo> {
            self.0.create_sandbox(req)
        }
        fn get_sandbox(&self, id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
            self.0.get_sandbox(id)
        }
        fn delete_sandbox(&self, id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
            self.0.delete_sandbox(id)
        }
        fn create_command(
            &self,
            id: SandboxId,
            req: CreateCommandRequest,
        ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
            self.0.create_command(id, req)
        }
        fn get_command(
            &self,
            id: SandboxId,
            cmd: guest_sandbox_core::CommandId,
            wait: guest_sandbox_core::CommandWait,
        ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
            self.0.get_command(id, cmd, wait)
        }
        fn signal_command(
            &self,
            id: SandboxId,
            cmd: guest_sandbox_core::CommandId,
            signal: i32,
        ) -> ProviderFuture<'_, guest_sandbox_core::CommandInfo> {
            self.0.signal_command(id, cmd, signal)
        }
        fn write_files(
            &self,
            _id: SandboxId,
            _req: WriteFilesRequest,
        ) -> ProviderFuture<'_, WriteFilesResponse> {
            Box::pin(async {
                Err(guest_sandbox_core::SandboxError::provider(
                    "injected disk write failure",
                ))
            })
        }
        fn read_file(
            &self,
            id: SandboxId,
            req: ReadFileRequest,
        ) -> ProviderFuture<'_, ReadFileResponse> {
            self.0.read_file(id, req)
        }
        fn update_sandbox(
            &self,
            id: SandboxId,
            req: UpdateSandboxRequest,
        ) -> ProviderFuture<'_, SandboxInfo> {
            self.0.update_sandbox(id, req)
        }
        fn extend_timeout(
            &self,
            id: SandboxId,
            req: ExtendSandboxTimeoutRequest,
        ) -> ProviderFuture<'_, SandboxTimeoutInfo> {
            self.0.extend_timeout(id, req)
        }
        fn set_network_policy(
            &self,
            id: SandboxId,
            req: SetNetworkPolicyRequest,
        ) -> ProviderFuture<'_, ()> {
            self.0.set_network_policy(id, req)
        }
        fn set_sandbox_services(
            &self,
            id: SandboxId,
            req: SetSandboxServicesRequest,
        ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
            self.0.set_sandbox_services(id, req)
        }
        fn get_sandbox_services(
            &self,
            id: SandboxId,
        ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
            self.0.get_sandbox_services(id)
        }
        fn embedded_scb_proxy(&self, id: SandboxId) -> ProviderFuture<'_, Option<ScbProxy>> {
            self.0.embedded_scb_proxy(id)
        }
        fn embedded_scb_session(
            &self,
            id: SandboxId,
        ) -> ProviderFuture<'_, Option<EmbeddedScbSession>> {
            self.0.embedded_scb_session(id)
        }
        fn resolve_session(&self, session_id: SessionId) -> ProviderFuture<'_, ResolvedSession> {
            self.0.resolve_session(session_id)
        }
        fn create_snapshot(
            &self,
            id: SandboxId,
            req: CreateSnapshotRequest,
        ) -> ProviderFuture<'_, SnapshotInfo> {
            self.0.create_snapshot(id, req)
        }
    }

    let inner = InMemorySandboxProvider::new();
    let provider = FailWriteProvider(inner.clone());
    let app = api_router(DaemonState::new(provider));

    let created = send(&app, "POST", "/v2/sandboxes", Some(json!({}))).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = json_body(created).await;
    let sandbox_id: SandboxId = created_body["sandbox"]["name"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // 1. Two-phase commit: if write_files fails, grants MUST NOT be committed in ScbProxy.
    let grant_with_file = sample_grant(
        "gr-fail-write",
        "api.example.test",
        "scb_ph_v1_failwriteaaaaaaaaaaaaa",
        "SECRET_SHOULD_NOT_COMMIT",
        "API_TOKEN",
        Some("/tmp/.netrc"),
    );
    let put_fail = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([grant_with_file])),
    )
    .await;
    assert_eq!(put_fail.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let listed = send(
        &app,
        "GET",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        None,
    )
    .await;
    assert_eq!(json_body(listed).await, json!({ "grants": [] }));
    assert!(inner
        .embedded_scb_proxy(sandbox_id)
        .await
        .unwrap()
        .unwrap()
        .store()
        .summaries()
        .is_empty());

    // 2. JsonSyntaxError returns structured JSON 400 without echoing secret probe.
    let bad_json_req = Request::builder()
        .method("PUT")
        .uri(format!("/v1/local/sandboxes/{sandbox_id}/grants"))
        .header("content-type", "application/json")
        .body(Body::from(r#"[{"secret":"RAW_SECRET_999", "#))
        .unwrap();
    let syntax_resp = app.clone().oneshot(bad_json_req).await.unwrap();
    assert_eq!(syntax_resp.status(), StatusCode::BAD_REQUEST);
    let syntax_bytes = axum::body::to_bytes(syntax_resp.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .unwrap();
    let syntax_str = String::from_utf8_lossy(&syntax_bytes);
    assert!(!syntax_str.contains("RAW_SECRET_999"));
    assert!(serde_json::from_slice::<Value>(&syntax_bytes).is_ok());

    // 3. Reject setuid/setgid octal mode > 0777.
    let mut setuid_grant = sample_grant(
        "gr-setuid",
        "api.example.test",
        "scb_ph_v1_setuidaaaaaaaaaaaaaaaa",
        "secret-setuid",
        "TOK",
        Some("/tmp/.creds"),
    );
    setuid_grant["profile"]["credentials"][0]["files"][0]["mode"] = json!("4755");
    let setuid_resp = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([setuid_grant])),
    )
    .await;
    assert_eq!(setuid_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Reject conflicting normalized guest file paths (`/tmp/a` vs `/tmp//./a`).
    let g_file_a = sample_grant(
        "gr-norm-a",
        "api.example.test",
        "scb_ph_v1_normaaaaaaaaaaaaaaaaaa",
        "secret-norm-a",
        "TOK_A",
        Some("/tmp/a"),
    );
    let g_file_b = sample_grant(
        "gr-norm-b",
        "other.example.test",
        "scb_ph_v1_normbbbbbbbbbbbbbbbbbb",
        "secret-norm-b",
        "TOK_B",
        Some("/tmp//./a"),
    );
    let norm_resp = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([g_file_a, g_file_b])),
    )
    .await;
    assert_eq!(norm_resp.status(), StatusCode::BAD_REQUEST);
}
