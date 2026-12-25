use super::*;
#[cfg(unix)]
use crate::lifecycle::{prepare_instance_dir, validate_instance_dir_ownership_and_mode};
use crate::lifecycle::{remove_cancelled_startup, verify_instance_identity};
use crate::sandbox_sdk::{
    sdk_create_command_request, SdkCreateCommandRequest, SDK_DEFAULT_CWD, SDK_DEFAULT_MEMORY_MIB,
    SDK_DEFAULT_VCPUS, SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES,
};
use crate::server::{serve_bounded_http_with_limits, serve_owned};
use axum::body::Body;
use axum::http::{header, Request};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use guest_sandbox_core::{
    CommandId, CommandInfo, CommandStatus, CommandWait, SandboxId, SandboxStatus,
};
use guest_sandbox_core::{
    CreateCommandRequest, CreateSandboxRouteRequest, CreateSnapshotRequest,
    ExtendSandboxTimeoutRequest, InMemorySandboxProvider, ProviderFuture, SandboxCapabilities,
    SandboxRouteProtocol, SandboxTimeoutInfo, SetNetworkPolicyRequest, SnapshotInfo,
    WriteFilesRequest, WriteFilesResponse,
};
use serde::de::DeserializeOwned;
use std::fs;
use std::future::Future;
use std::io::Read as _;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::{io::AsyncWriteExt, net::TcpStream};
use tower::ServiceExt;

fn poll_once<F: Future + Unpin>(future: &mut F) -> std::task::Poll<F::Output> {
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    std::pin::Pin::new(future).poll(&mut context)
}

fn test_router() -> Router {
    api_router(DaemonState::new(InMemorySandboxProvider::new()))
}

fn request(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    builder
        .body(match body {
            Some(value) => Body::from(value.to_string()),
            None => Body::empty(),
        })
        .unwrap()
}

fn raw_request(method: &str, uri: &str, content_type: &str, body: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", content_type)
        .body(Body::from(body))
        .unwrap()
}

async fn json_body<T: DeserializeOwned>(response: Response) -> T {
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn response_text(response: Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn create_sdk_sandbox(app: &Router) -> String {
    create_sdk_sandbox_ids(app).await.1
}

async fn create_sdk_sandbox_ids(app: &Router) -> (String, String) {
    let response = app
        .clone()
        .oneshot(request("POST", "/v2/sandboxes", Some(json!({}))))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json_body::<Value>(response).await;
    (
        body["sandbox"]["name"].as_str().unwrap().to_string(),
        body["session"]["id"].as_str().unwrap().to_string(),
    )
}

async fn shutdown_after_quiescence(state: &DaemonState) {
    let _quiescence = state.quiesce_mutations().await;
    state.shutdown_sandboxes_after_quiescence().await.unwrap();
}

#[test]
fn cancelled_first_start_retains_identity_for_a_same_environment_restart() {
    let root = tempfile::tempdir().unwrap();
    verify_instance_identity(root.path(), "sha256:original").unwrap();
    fs::write(root.path().join("base.img"), b"pinned disk").unwrap();
    fs::write(root.path().join("runtime.json"), b"unpublished connection").unwrap();
    remove_cancelled_startup(root.path()).unwrap();
    assert!(!root.path().join("runtime.json").exists());
    assert_eq!(
        fs::read(root.path().join("base.img")).unwrap(),
        b"pinned disk"
    );
    verify_instance_identity(root.path(), "sha256:original").unwrap();
    assert!(verify_instance_identity(root.path(), "sha256:replacement").is_err());
}

#[tokio::test]
async fn expiry_stops_a_guest_without_a_connected_caller() {
    let state = DaemonState::new(InMemorySandboxProvider::new());
    let guest = state
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            timeout_ms: Some(1),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if state
                .provider
                .get_sandbox(guest.id)
                .await
                .is_ok_and(|sandbox| sandbox.status == SandboxStatus::Stopped)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn daemon_authenticates_and_exposes_only_sandbox_surface() {
    let state = DaemonState::new(InMemorySandboxProvider::new()).with_metadata(DaemonMetadata {
        image_digest: Some("sha256:test".to_string()),
    });
    let app = router(state, "test-token".to_string());

    let send_auth = |method: &str, path: &str, token: bool, body: Option<Value>| {
        let mut builder = Request::builder().method(method).uri(path);
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        if token {
            builder = builder.header("authorization", "Bearer test-token");
        }
        let req = builder
            .body(match body {
                Some(value) => Body::from(value.to_string()),
                None => Body::empty(),
            })
            .unwrap();
        app.clone().oneshot(req)
    };

    assert_eq!(
        send_auth("GET", "/health", false, None)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_auth("GET", "/capabilities", false, None)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let health = send_auth("GET", "/health", true, None).await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(json_body::<Value>(health).await, json!({ "ok": true }));

    for path in [
        "/profile",
        "/services/database/start",
        "/v0/blob",
        "/sandboxes",
    ] {
        assert_eq!(
            send_auth("POST", path, true, Some(json!({})))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }

    let response = send_auth("GET", "/capabilities", true, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let data = json_body::<Value>(response).await;
    assert_eq!(data["version"], json!(env!("CARGO_PKG_VERSION")));
    assert_eq!(data["imageDigest"], json!("sha256:test"));
    assert!(data["provider"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("commands")));
    assert_eq!(
        data["defaultResources"],
        json!({ "vcpus": SDK_DEFAULT_VCPUS, "memoryMiB": SDK_DEFAULT_MEMORY_MIB })
    );
    assert_eq!(
        data["credentialBroker"],
        json!({
            "protocolVersion": CREDENTIAL_BROKER_PROTOCOL_VERSION,
            "authorizationHeader": true,
            "boundedLeases": true,
            "leaseExpiryHeader": "X-Guest-Sandbox-Lease-Expires-At",
            "sessionTokens": {
                "version": 1,
                "sessionEndpoint": "/v1/local/sessions/{sessionId}/tokens",
                "roles": ["owner", "exec", "read"],
            },
            "serviceRegistration": {
                "version": 1,
                "sessionEndpoint": "/v2/sandboxes/sessions/{sessionId}/services",
                "protocols": ["http"],
                "guestPort": SANDBOX_SERVICE_GUEST_PORT,
            },
            "scb": {
                "specVersion": guest_sandbox_scb::SPEC_VERSION,
                "endpoint": "/v1/local/sandboxes/{id}/grants",
                "sessionEndpoint": "/v1/local/sessions/{sessionId}/grants",
                "capabilities": guest_sandbox_scb::SUPPORTED_CAPABILITIES,
            }
        })
    );
    assert!(data.get("taskProfiles").is_none());
    assert!(data.get("mode").is_none());
    assert!(data.get("guestServices").is_none());
}

#[tokio::test]
async fn daemon_validates_create_time_environment_and_rejects_sudo() {
    let app = test_router();
    let valid_env = app
        .clone()
        .oneshot(request(
            "POST",
            "/v2/sandboxes",
            Some(json!({
                "name": "fixture-env",
                "persistent": true,
                "env": { "APP_MODE": "test" },
            })),
        ))
        .await
        .unwrap();
    assert_eq!(valid_env.status(), StatusCode::CREATED);
    let created_body = json_body::<Value>(valid_env).await;
    assert!(created_body["sandbox"].get("env").is_none());

    let bad_env = app
        .clone()
        .oneshot(request(
            "POST",
            "/v2/sandboxes",
            Some(json!({
                "name": "fixture-bad-env",
                "env": { "BAD=KEY": "value" },
            })),
        ))
        .await
        .unwrap();
    assert_eq!(bad_env.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body::<Value>(bad_env).await["code"],
        json!("invalid_request")
    );

    let sandbox_name = create_sdk_sandbox(&app).await;
    let sudo = app
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "id",
                "sudo": true,
            })),
        ))
        .await
        .unwrap();
    assert_eq!(sudo.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(json_body::<Value>(sudo).await["code"], json!("unsupported"));
}

#[tokio::test]
async fn shutdown_quiesces_admitted_mutations_before_final_shutdown() {
    let provider = InMemorySandboxProvider::new();
    let state = DaemonState::new(provider.clone());
    let existing = state
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let late_id = SandboxId::new();
    let late_request = CreateSandboxRequest {
        id: Some(late_id),
        ..CreateSandboxRequest::default()
    };
    let admitted = state.admit_mutation().await.unwrap();
    state.close_mutation_admission();
    let shutdown = shutdown_after_quiescence(&state);
    tokio::pin!(shutdown);

    assert!(poll_once(&mut shutdown).is_pending());
    assert!(provider.get_sandbox(existing.id).await.is_ok());
    let rejected = state.create_sandbox(late_request.clone()).await;
    assert!(matches!(
        rejected,
        Err(SandboxError::Conflict { message }) if message == DAEMON_SHUTTING_DOWN_MESSAGE
    ));

    drop(admitted);
    shutdown.await;
    assert!(matches!(
        provider.get_sandbox(existing.id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == existing.id
    ));
    assert!(matches!(
        state.create_sandbox(late_request).await,
        Err(SandboxError::Conflict { message }) if message == DAEMON_SHUTTING_DOWN_MESSAGE
    ));
    assert!(matches!(
        provider.get_sandbox(late_id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == late_id
    ));
}

#[tokio::test]
async fn queued_mutation_rechecks_admission_after_shutdown_closes() {
    let state = DaemonState::new(InMemorySandboxProvider::new());
    let exclusive = Arc::clone(&state.mutation_admission.barrier)
        .write_owned()
        .await;
    let queued = state.admit_mutation();
    tokio::pin!(queued);
    assert!(poll_once(&mut queued).is_pending());

    state.close_mutation_admission();
    let quiescence = state.quiesce_mutations();
    tokio::pin!(quiescence);
    assert!(poll_once(&mut quiescence).is_pending());
    drop(exclusive);

    let Err(error) = queued.await else {
        panic!("queued mutation was admitted after shutdown closed");
    };
    assert!(matches!(
        error,
        SandboxError::Conflict { message } if message == DAEMON_SHUTTING_DOWN_MESSAGE
    ));
    let _quiescence = quiescence.await;
}

#[tokio::test]
async fn aborted_create_finishes_before_shutdown_without_leaving_sandbox() {
    let provider = ControlledShutdownProvider::controlling_create();
    let state = DaemonState::new(provider.clone());
    let app = api_router(state.clone());
    let sandbox_id = SandboxId::new();
    let request_task = tokio::spawn(app.oneshot(request(
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": sandbox_id.to_string(),
            "ports": [3000],
        })),
    )));

    let started = tokio::time::timeout(Duration::from_secs(1), provider.create_started.acquire())
        .await
        .expect("sandbox create did not reach the provider")
        .expect("sandbox create start semaphore closed");
    started.forget();
    request_task.abort();
    assert!(request_task.await.unwrap_err().is_cancelled());

    state.close_mutation_admission();
    let shutdown = shutdown_after_quiescence(&state);
    tokio::pin!(shutdown);
    assert!(poll_once(&mut shutdown).is_pending());
    assert_eq!(provider.events(), vec!["create-started"]);

    provider.release_create.add_permits(1);
    shutdown.await;
    assert_eq!(
        provider.events(),
        vec!["create-started", "create-finished", "shutdown"]
    );
    assert!(matches!(
        provider.get_sandbox(sandbox_id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id: missing_id })
            if missing_id == sandbox_id
    ));
}

#[tokio::test]
async fn dropped_command_readback_still_finishes_before_shutdown() {
    let provider = ControlledShutdownProvider::controlling_readback();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let command = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["sleep".to_string(), "1".to_string()],
                detached: true,
                ..CreateCommandRequest::default()
            },
        )
        .await
        .unwrap();
    let state = DaemonState::new(provider.clone());
    let app = api_router(state.clone());
    let request_task = tokio::spawn(app.oneshot(request(
        "GET",
        &format!(
            "/v2/sandboxes/sessions/{}/cmd/{}?wait=true",
            sandbox.current_session_id, command.id
        ),
        None,
    )));

    let started = tokio::time::timeout(Duration::from_secs(1), provider.read_started.acquire())
        .await
        .expect("command readback did not reach the provider")
        .expect("command readback start semaphore closed");
    started.forget();
    request_task.abort();
    assert!(request_task.await.unwrap_err().is_cancelled());

    state.close_mutation_admission();
    let shutdown = shutdown_after_quiescence(&state);
    tokio::pin!(shutdown);
    assert!(poll_once(&mut shutdown).is_pending());
    assert_eq!(provider.events(), vec!["read-started"]);

    provider.release_read.add_permits(1);
    shutdown.await;
    assert_eq!(
        provider.events(),
        vec!["read-started", "read-finished", "shutdown"]
    );
}

#[tokio::test]
async fn dropped_sdk_mutation_response_read_still_finishes_before_shutdown() {
    let provider = ControlledShutdownProvider::controlling_sdk_response_read();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let state = DaemonState::new(provider.clone());
    let app = api_router(state.clone());
    let request_task = tokio::spawn(app.oneshot(request(
        "POST",
        &format!(
            "/v2/sandboxes/sessions/{}/extend-timeout",
            sandbox.current_session_id
        ),
        Some(json!({ "duration": 1000 })),
    )));

    let started = tokio::time::timeout(Duration::from_secs(1), provider.read_started.acquire())
        .await
        .expect("SDK response read did not reach the provider")
        .expect("SDK response read start semaphore closed");
    started.forget();
    request_task.abort();
    assert!(request_task.await.unwrap_err().is_cancelled());

    state.close_mutation_admission();
    let shutdown = shutdown_after_quiescence(&state);
    tokio::pin!(shutdown);
    assert!(poll_once(&mut shutdown).is_pending());
    assert_eq!(provider.events(), vec!["response-read-started"]);

    provider.release_read.add_permits(1);
    shutdown.await;
    assert_eq!(
        provider.events(),
        vec![
            "response-read-started",
            "response-read-finished",
            "shutdown"
        ]
    );
    assert!(matches!(
        provider.inner.get_sandbox(sandbox.id).await,
        Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == sandbox.id
    ));
}

#[tokio::test]
async fn shutdown_stops_owned_resources_before_held_request_drain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let provider = InMemorySandboxProvider::new();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let state = DaemonState::new(provider.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve_owned(
            listener,
            state,
            "test-token".to_string(),
            None,
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    let mut held_request = TcpStream::connect(addr).await.unwrap();
    held_request
        .write_all(
            b"POST /v2/sandboxes HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: 128\r\n\r\n{",
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    shutdown_tx.send(()).unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if matches!(
                provider.get_sandbox(sandbox.id).await,
                Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == sandbox.id
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("owned resources were not stopped while the request drain was held");

    drop(held_request);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("daemon did not finish after the held request closed")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn closed_mutation_admission_rejects_writes_and_command_reads_but_keeps_sandbox_reads() {
    let state = DaemonState::new(InMemorySandboxProvider::new());
    let existing = state
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let app = api_router(state.clone());
    let created_cmd = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{}/cmd", existing.current_session_id),
            Some(json!({ "command": "echo", "args": ["ready"] })),
        ))
        .await
        .unwrap();
    assert_eq!(created_cmd.status(), StatusCode::CREATED);
    let command_id = json_body::<Value>(created_cmd).await["command"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    state.close_mutation_admission();

    let health = app
        .clone()
        .oneshot(request("GET", "/health", None))
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let sdk_get = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/{}", existing.id),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(sdk_get.status(), StatusCode::OK);

    let sdk_create = app
        .clone()
        .oneshot(request(
            "POST",
            "/v2/sandboxes",
            Some(json!({ "ports": [3000] })),
        ))
        .await
        .unwrap();
    assert_eq!(sdk_create.status(), StatusCode::CONFLICT);
    assert_eq!(json_body::<Value>(sdk_create).await["code"], "conflict");

    let sdk_cmd_read = app
        .oneshot(request(
            "GET",
            &format!(
                "/v2/sandboxes/sessions/{}/cmd/{command_id}?wait=false",
                existing.current_session_id
            ),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(sdk_cmd_read.status(), StatusCode::CONFLICT);
    assert_eq!(json_body::<Value>(sdk_cmd_read).await["code"], "conflict");
}

#[tokio::test]
async fn create_sandbox_rejects_duplicate_route_names_in_one_sandbox() {
    let state = DaemonState::new(InMemorySandboxProvider::new());
    let error = state
        .create_sandbox(CreateSandboxRequest {
            routes: vec![
                CreateSandboxRouteRequest {
                    name: "web".to_string(),
                    protocol: SandboxRouteProtocol::Http,
                    target_port: 3000,
                },
                CreateSandboxRouteRequest {
                    name: "web".to_string(),
                    protocol: SandboxRouteProtocol::Http,
                    target_port: 3001,
                },
            ],
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), SandboxErrorCode::InvalidRequest);
}

#[tokio::test]
async fn sdk_facade_create_get_update_and_ignores_sdk_auth_metadata() {
    let app = test_router();

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            "/v2/sandboxes",
            Some(json!({
                "ports": [3000, 7682],
                "timeout": 120_000,
                "runtime": "node24",
                "resources": { "vcpus": 2 },
                "tags": { "owner": "contract-test" }
            })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json_body::<Value>(response).await;
    let sandbox_name = body["sandbox"]["name"].as_str().unwrap();
    let session_id = body["session"]["id"].as_str().unwrap();
    assert!(session_id.starts_with(guest_sandbox_core::SESSION_ID_PREFIX));
    assert_eq!(body["sandbox"]["currentSessionId"], json!(session_id));
    assert_ne!(session_id, sandbox_name);
    assert_eq!(body["sandbox"]["status"], json!("running"));
    assert_eq!(body["sandbox"]["vcpus"], json!(SDK_DEFAULT_VCPUS));
    assert_eq!(body["sandbox"]["memory"], json!(SDK_DEFAULT_MEMORY_MIB));
    assert_eq!(body["routes"].as_array().unwrap().len(), 2);
    assert_eq!(body["routes"][0]["url"], json!("http://127.0.0.1:3000"));
    assert_eq!(body["routes"][0]["subdomain"], json!("127.0.0.1:3000"));
    assert_eq!(body["routes"][0]["port"], json!(3000));
    assert_eq!(
        body["routes"][0]["webSocketUrl"],
        json!("ws://127.0.0.1:3000")
    );

    let response = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/{sandbox_name}?teamId=team_ignored"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["sandbox"]["name"], json!(sandbox_name));
    assert_eq!(body["session"]["cwd"], json!(SDK_DEFAULT_CWD));

    let response = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/sessions/{session_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["session"]["id"], json!(session_id));
    assert_eq!(body["routes"].as_array().unwrap().len(), 2);

    let response = app
        .clone()
        .oneshot(request(
            "PATCH",
            &format!("/v2/sandboxes/{sandbox_name}"),
            Some(json!({ "ports": [3000, 8080] })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["routes"].as_array().unwrap().len(), 2);
    assert_eq!(body["routes"][0]["port"], json!(3000));
    assert_eq!(body["routes"][1]["port"], json!(8080));
}

#[tokio::test]
async fn sdk_facade_snapshot_expiration_contract() {
    let provider = Arc::new(InMemorySandboxProvider::new());
    let app = api_router(DaemonState::from_arc(provider.clone()));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let omitted = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/snapshot"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(omitted.status(), StatusCode::CREATED);
    let omitted_id = json_body::<Value>(omitted).await["snapshot"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(provider.get_snapshot(omitted_id).await.unwrap().label, None);

    let zero_exp = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/snapshot"),
            Some(json!({ "expiration": 0 })),
        ))
        .await
        .unwrap();
    assert_eq!(zero_exp.status(), StatusCode::CREATED);
    let zero_exp_id = json_body::<Value>(zero_exp).await["snapshot"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        provider.get_snapshot(zero_exp_id).await.unwrap().label,
        None
    );

    let nonzero_exp = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/snapshot"),
            Some(json!({ "expiration": 60_000 })),
        ))
        .await
        .unwrap();
    assert_eq!(nonzero_exp.status(), StatusCode::CREATED);
    let nonzero_body = json_body::<Value>(nonzero_exp).await;
    let created_at = nonzero_body["snapshot"]["createdAt"].as_u64().unwrap();
    assert_eq!(
        nonzero_body["snapshot"]["expiresAt"],
        json!(created_at + 60_000)
    );
    let nonzero_id = nonzero_body["snapshot"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        provider
            .get_snapshot(nonzero_id)
            .await
            .unwrap()
            .expires_at_unix_ms,
        Some(created_at + 60_000)
    );
    assert_eq!(
        provider
            .list_snapshots(guest_sandbox_core::ListSnapshotsRequest::default())
            .await
            .unwrap()
            .snapshots
            .len(),
        3
    );
}

#[tokio::test]
async fn sdk_facade_timeout_snapshot_network_policy_and_stop() {
    let app = test_router();
    let sandbox_name = create_sdk_sandbox(&app).await;

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/extend-timeout"),
            Some(json!({ "duration": 1000 })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["session"]["id"], json!(sandbox_name));

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/snapshot"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["snapshot"]["sourceSessionId"], json!(sandbox_name));
    assert_eq!(body["snapshot"]["status"], json!("created"));
    assert_eq!(body["session"]["id"], json!(sandbox_name));

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/network-policy"),
            Some(json!({ "mode": "allow-all" })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["session"]["id"], json!(sandbox_name));

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/network-policy"),
            Some(json!({ "allow": { "*": [], "bucket.s3.aws": [] } })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/network-policy"),
            Some(json!({ "mode": "deny-all" })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(
        json_body::<Value>(response).await["code"],
        json!("unsupported")
    );

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/stop"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["session"]["status"], json!("stopped"));
    assert_eq!(body["sandbox"]["status"], json!("stopped"));
}

#[tokio::test]
async fn sdk_facade_waited_command_stream_includes_logs_when_requested() {
    let app = api_router(DaemonState::new(WaitOnceProvider::new()));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "echo",
                "args": ["hello"],
                "cwd": "/vercel/sandbox/app",
                "wait": true,
                "logs": true
            })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-ndjson"
    );
    let lines = response_text(response)
        .await
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["command"]["exitCode"], Value::Null);
    assert_eq!(lines[1], json!({ "stream": "stdout", "data": "hello\n" }));
    assert_eq!(lines[2]["command"]["exitCode"], json!(0));
    let command_id = lines[2]["command"]["id"].as_str().unwrap();

    let response = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}?wait=true"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body::<Value>(response).await["command"]["exitCode"],
        json!(0)
    );

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}/kill"),
            Some(json!({ "signal": 15 })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["command"]["id"], json!(command_id));
    assert_eq!(body["command"]["exitCode"], Value::Null);

    let response = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}/logs"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-ndjson"
    );
    assert_eq!(
        response_text(response).await,
        "{\"data\":\"hello\\n\",\"stream\":\"stdout\"}\n"
    );
}

#[tokio::test]
async fn sdk_facade_waited_command_stream_omits_logs_when_false() {
    let app = api_router(DaemonState::new(WaitOnceProvider::new()));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let response = app
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "echo",
                "args": ["hello"],
                "wait": true,
                "logs": false
            })),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let lines = response_text(response)
        .await
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["command"]["exitCode"], Value::Null);
    assert_eq!(lines[1]["command"]["exitCode"], json!(0));
}

#[tokio::test]
async fn sdk_facade_waits_for_get_command_until_finished() {
    let provider = WaitOnceProvider::new();
    let wait_calls = provider.wait_calls();
    let app = api_router(DaemonState::new(provider));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "echo",
                "args": ["hello"],
                "cwd": "/vercel/sandbox/app"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let command_id = json_body::<Value>(response).await["command"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let response = app
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}?wait=true"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body::<Value>(response).await["command"]["exitCode"],
        json!(0)
    );
    assert_eq!(*wait_calls.lock().unwrap(), 2);
}

#[tokio::test]
async fn sdk_facade_waited_command_stream_defaults_logs_to_false() {
    let provider = WaitOnceProvider::new();
    let wait_calls = provider.wait_calls();
    let app = api_router(DaemonState::new(provider));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "echo",
                "args": ["hello"],
                "wait": true
            })),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/x-ndjson"
    );
    let lines = response_text(response)
        .await
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["command"]["exitCode"], Value::Null);
    assert_eq!(lines[1]["command"]["exitCode"], json!(0));
    let command_id = lines[1]["command"]["id"].as_str().unwrap();

    let response = app
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}/logs"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let lines = response_text(response)
        .await
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        lines,
        vec![json!({ "stream": "stdout", "data": "hello\n" })]
    );
    assert_eq!(*wait_calls.lock().unwrap(), 3);
}

#[test]
fn sdk_facade_starts_commands_detached_even_when_waiting() {
    let command = sdk_create_command_request(SdkCreateCommandRequest {
        command: "python".to_string(),
        args: vec!["-m".to_string(), "venv".to_string(), ".venv".to_string()],
        cwd: Some("/vercel/sandbox/app".to_string()),
        env: BTreeMap::new(),
        wait: Some(true),
        logs: false,
        timeout: Some(120_000),
        sudo: false,
        attach_stdin: false,
    });

    assert!(command.detached);
    assert_eq!(
        command.argv,
        vec![
            "python".to_string(),
            "-m".to_string(),
            "venv".to_string(),
            ".venv".to_string(),
        ]
    );
    assert_eq!(command.cwd.as_deref(), Some("/vercel/sandbox/app"));
    assert_eq!(command.timeout_ms, None);
}

#[tokio::test]
async fn sdk_facade_rejects_invalid_command_timeout() {
    let app = api_router(DaemonState::new(InMemorySandboxProvider::new()));
    let sandbox_name = create_sdk_sandbox(&app).await;

    for invalid in [0, guest_sandbox_core::MAX_SANDBOX_TIMEOUT_MS + 1] {
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "echo",
                    "args": ["hi"],
                    "wait": true,
                    "timeout": invalid
                })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn sdk_facade_waited_command_timeout_signals_term_then_kill_and_returns_124() {
    let provider = TimeoutSignalProvider::new(9);
    let signals = provider.signals();
    let app = api_router(DaemonState::new(provider));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let response = app
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "sleep",
                "args": ["30"],
                "wait": true,
                "logs": true,
                "timeout": 40
            })),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let lines = response_text(response)
        .await
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.last().unwrap()["command"]["exitCode"], json!(124));
    assert_eq!(*signals.lock().unwrap(), vec![15, 9]);
}

#[tokio::test]
async fn sdk_facade_waited_command_sigterm_handler_exiting_zero_reports_124() {
    let provider = TimeoutSignalProvider::new(15).with_exit_code(0);
    let signals = provider.signals();
    let app = api_router(DaemonState::new(provider));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let response = app
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "sh",
                "args": ["-c", "trap 'exit 0' TERM; sleep 30"],
                "wait": true,
                "logs": true,
                "timeout": 40
            })),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let lines = response_text(response)
        .await
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.last().unwrap()["command"]["exitCode"], json!(124));
    assert_eq!(*signals.lock().unwrap(), vec![15]);
}

#[tokio::test]
async fn sdk_facade_waited_command_timeout_does_not_double_wait_after_slow_sigterm() {
    let provider = TimeoutSignalProvider::new(9).with_signal_delay(Duration::from_millis(520));
    let signals = provider.signals();
    let app = api_router(DaemonState::new(provider));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let started = tokio::time::Instant::now();
    let response = app
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "sleep",
                "args": ["30"],
                "wait": true,
                "timeout": 40
            })),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "timeout escalated too slowly after SIGTERM already spent the grace window: {:?}",
        started.elapsed()
    );
    let lines = response_text(response)
        .await
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.last().unwrap()["command"]["exitCode"], json!(124));
    assert_eq!(*signals.lock().unwrap(), vec![15, 9]);
}

#[tokio::test]
async fn sdk_facade_detached_command_timeout_reports_124_on_readback() {
    let provider = TimeoutSignalProvider::new(15);
    let signals = provider.signals();
    let app = api_router(DaemonState::new(provider));
    let sandbox_name = create_sdk_sandbox(&app).await;

    let response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "sleep",
                "args": ["30"],
                "wait": false,
                "timeout": 40
            })),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
    let command_id = json_body::<Value>(response).await["command"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(*signals.lock().unwrap(), vec![15]);

    let readback = app
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(readback.status(), StatusCode::OK);
    assert_eq!(
        json_body::<Value>(readback).await["command"]["exitCode"],
        json!(124)
    );
}

#[tokio::test]
async fn sdk_facade_cancelled_waited_request_still_enforces_timeout() {
    let provider = TimeoutSignalProvider::new(15);
    let signals = provider.signals();
    let created_commands = provider.created_commands();
    let created_notify = provider.created_notify();
    let app = api_router(DaemonState::new(provider));
    let sandbox_name = create_sdk_sandbox(&app).await;

    // Drive the request until create_command completes, then drop the HTTP
    // future to simulate a client disconnect before the timeout expires.
    {
        let request_future = app.clone().oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
            Some(json!({
                "command": "sleep",
                "args": ["30"],
                "wait": true,
                "timeout": 60
            })),
        ));
        tokio::pin!(request_future);

        tokio::select! {
            _ = &mut request_future => panic!("waited command should not finish before cancellation"),
            () = created_notify.notified() => {}
        }
    }

    let command_id = *created_commands
        .lock()
        .unwrap()
        .first()
        .expect("command created before cancellation");

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(*signals.lock().unwrap(), vec![15]);

    let readback = app
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(readback.status(), StatusCode::OK);
    assert_eq!(
        json_body::<Value>(readback).await["command"]["exitCode"],
        json!(124)
    );
}

#[tokio::test]
async fn sdk_facade_concurrent_timeouts_do_not_delay_other_sandboxes() {
    let provider = TimeoutSignalProvider::new(15);
    let app = api_router(DaemonState::new(provider));
    let sandbox_a = create_sdk_sandbox(&app).await;
    let sandbox_b = create_sdk_sandbox(&app).await;

    // Sandbox A ignores SIGTERM and must wait out the 500ms grace period before SIGKILL.
    let slow_response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_a}/cmd"),
            Some(json!({
                "command": "ignore-term",
                "args": [],
                "wait": false,
                "timeout": 20
            })),
        ))
        .await
        .unwrap();
    assert_eq!(slow_response.status(), StatusCode::CREATED);
    let slow_command_id = json_body::<Value>(slow_response).await["command"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Sandbox B terminates promptly on SIGTERM and must not be delayed by Sandbox A's 500ms grace window.
    let started = tokio::time::Instant::now();
    let fast_response = app
        .clone()
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_b}/cmd"),
            Some(json!({
                "command": "sleep",
                "args": ["30"],
                "wait": true,
                "timeout": 40
            })),
        ))
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(fast_response.status(), StatusCode::OK);
    assert!(
        elapsed < Duration::from_millis(300),
        "unrelated sandbox timeout was delayed by another sandbox's SIGTERM grace window: {elapsed:?}"
    );
    let lines = response_text(fast_response)
        .await
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.last().unwrap()["command"]["exitCode"], json!(124));

    // Verify Sandbox A's command still escalates to SIGKILL and reports 124.
    tokio::time::sleep(Duration::from_millis(650)).await;
    let slow_readback = app
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/sessions/{sandbox_a}/cmd/{slow_command_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(slow_readback.status(), StatusCode::OK);
    assert_eq!(
        json_body::<Value>(slow_readback).await["command"]["exitCode"],
        json!(124)
    );
}

#[tokio::test]
async fn sdk_facade_decodes_gzip_tar_file_writes() {
    let provider = RecordingWriteProvider::new();
    let writes = provider.writes();
    let app = api_router(DaemonState::new(provider));
    let sandbox_name = create_sdk_sandbox(&app).await;
    let body = sdk_file_write_archive(&[
        (
            "app/page.tsx",
            "export default function Page() {}",
            Some(0o644),
        ),
        ("nested/file.txt", "hello", None),
    ]);

    let response = app
        .clone()
        .oneshot(raw_request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/fs/write"),
            "application/gzip",
            body,
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body::<Value>(response).await, json!({}));
    let writes = writes.lock().unwrap();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].files.len(), 2);
    assert_eq!(writes[0].files[0].path, "/app/page.tsx");
    assert_eq!(writes[0].files[0].mode, Some(0o644));
    assert_eq!(
        BASE64_STANDARD
            .decode(&writes[0].files[0].contents_base64)
            .unwrap(),
        b"export default function Page() {}"
    );
    assert_eq!(writes[0].files[1].path, "/nested/file.txt");
    assert_eq!(
        BASE64_STANDARD
            .decode(&writes[0].files[1].contents_base64)
            .unwrap(),
        b"hello"
    );
}

#[tokio::test]
async fn sdk_facade_rejects_backslash_parent_segments_in_file_writes() {
    let app = test_router();
    let sandbox_name = create_sdk_sandbox(&app).await;
    let body = sdk_file_write_raw_archive(&[("..\\evil.txt", "nope", None)]);

    let response = app
        .clone()
        .oneshot(raw_request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/fs/write"),
            "application/gzip",
            body,
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["code"], json!("invalid_request"));
    assert_eq!(
        body["message"],
        json!("invalid request: file write path may not contain parent directory segments: ../evil.txt")
    );
}

#[tokio::test]
async fn sdk_facade_rejects_oversized_uncompressed_file_writes() {
    let app = test_router();
    let sandbox_name = create_sdk_sandbox(&app).await;
    let body = sdk_file_write_archive_with_repeated_file(
        "large.bin",
        SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES + 1,
    );

    let response = app
        .clone()
        .oneshot(raw_request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox_name}/fs/write"),
            "application/gzip",
            body,
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body::<Value>(response).await;
    assert_eq!(body["code"], json!("invalid_request"));
    assert_eq!(
        body["message"],
        json!(format!(
            "invalid request: file write archive exceeds uncompressed size limit of {SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES} bytes"
        ))
    );
}

#[tokio::test]
async fn concurrent_resumes_call_provider_resume_once() {
    let gate = RaceGate::new();
    let provider = GatedResumeProvider::new(gate.clone());
    let state = DaemonState::new(provider.clone());
    let sandbox = state
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    state.stop_sandbox(sandbox.id).await.unwrap();

    let first = tokio::spawn({
        let state = state.clone();
        async move { state.resume_sandbox(sandbox.id).await }
    });
    gate.wait_started().await;
    let second = tokio::spawn({
        let state = state.clone();
        async move { state.resume_sandbox(sandbox.id).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    gate.open();

    let (first, first_resumed) = first.await.unwrap().unwrap();
    let (second, second_resumed) = second.await.unwrap().unwrap();
    assert_eq!(first.status, SandboxStatus::Running);
    assert_eq!(second.status, SandboxStatus::Running);
    assert_eq!(usize::from(first_resumed) + usize::from(second_resumed), 1);
    assert_eq!(provider.resume_calls(), 1);
}

#[tokio::test]
async fn daemon_maps_provider_errors_to_http_status_codes() {
    let app = test_router();
    let missing_sandbox = SandboxId::new();

    let response = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v2/sandboxes/{missing_sandbox}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        json_body::<Value>(response).await["code"],
        json!("sandbox_not_found")
    );

    let (sandbox_name, session_id) = create_sdk_sandbox_ids(&app).await;

    let response = app
        .clone()
        .oneshot(request(
            "PATCH",
            &format!("/v2/sandboxes/{sandbox_name}"),
            Some(json!({ "timeout": 0 })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body::<Value>(response).await["code"],
        json!("invalid_request")
    );

    let response = app
        .oneshot(request(
            "POST",
            &format!("/v2/sandboxes/sessions/{session_id}/network-policy"),
            Some(json!({ "mode": "deny-all" })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(
        json_body::<Value>(response).await["code"],
        json!("unsupported")
    );

    let cases = [
        (
            SandboxError::FileTooLarge {
                path: "/big".to_string(),
                max_bytes: 1,
            },
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
        ),
        (
            SandboxError::conflict("busy"),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (
            SandboxError::timeout("deadline"),
            StatusCode::GATEWAY_TIMEOUT,
            "timeout",
        ),
        (
            SandboxError::provider("internal secret detail"),
            StatusCode::INTERNAL_SERVER_ERROR,
            "provider",
        ),
    ];
    for (error, expected_status, expected_code) in cases {
        let response = DaemonError::from(error).into_response();
        assert_eq!(response.status(), expected_status);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["code"], json!(expected_code));
        assert!(!body["message"].as_str().unwrap().contains("secret"));
    }
}

fn sdk_file_write_raw_archive(files: &[(&str, &str, Option<u32>)]) -> Vec<u8> {
    let mut archive = Vec::new();
    {
        let encoder = flate2::write::GzEncoder::new(&mut archive, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (path, contents, mode) in files {
            let mut header = tar::Header::new_gnu();
            let name_bytes = path.as_bytes();
            let gnu = header.as_gnu_mut().unwrap();
            assert!(
                name_bytes.len() < gnu.name.len(),
                "raw tar test path too long: {path}"
            );
            gnu.name[..name_bytes.len()].copy_from_slice(name_bytes);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(contents.len() as u64);
            header.set_mode(mode.unwrap_or(0o644));
            header.set_cksum();
            builder.append(&header, contents.as_bytes()).unwrap();
        }
        builder.finish().unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    archive
}

fn sdk_file_write_archive(files: &[(&str, &str, Option<u32>)]) -> Vec<u8> {
    let mut archive = Vec::new();
    {
        let encoder = flate2::write::GzEncoder::new(&mut archive, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (path, contents, mode) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            if let Some(mode) = mode {
                header.set_mode(*mode);
            }
            header.set_cksum();
            builder
                .append_data(&mut header, path, contents.as_bytes())
                .unwrap();
        }
        builder.finish().unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    archive
}

fn sdk_file_write_archive_with_repeated_file(path: &str, size: u64) -> Vec<u8> {
    let mut archive = Vec::new();
    {
        let encoder = flate2::write::GzEncoder::new(&mut archive, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(size);
        header.set_cksum();
        builder
            .append_data(&mut header, path, std::io::repeat(0).take(size))
            .unwrap();
        builder.finish().unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    archive
}

macro_rules! forward_to_inner {
    ($($method:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        $(
            fn $method(&self, $($arg: $ty),*) -> ProviderFuture<'_, $ret> {
                self.inner.$method($($arg),*)
            }
        )*
    };
}

#[derive(Clone)]
struct RaceGate {
    started: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
}

impl RaceGate {
    fn new() -> Self {
        Self {
            started: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }

    async fn wait_started(&self) {
        self.started.acquire().await.unwrap().forget();
    }

    async fn pass(&self) {
        self.started.add_permits(1);
        self.release.acquire().await.unwrap().forget();
    }

    fn open(&self) {
        self.release.add_permits(1);
    }
}

#[derive(Clone)]
struct GatedResumeProvider {
    inner: InMemorySandboxProvider,
    resume_calls: Arc<std::sync::atomic::AtomicUsize>,
    gate: RaceGate,
}

impl GatedResumeProvider {
    fn new(gate: RaceGate) -> Self {
        Self {
            inner: InMemorySandboxProvider::new(),
            resume_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            gate,
        }
    }

    fn resume_calls(&self) -> usize {
        self.resume_calls.load(Ordering::SeqCst)
    }
}

impl SandboxProvider for GatedResumeProvider {
    forward_to_inner! {
        capabilities() -> SandboxCapabilities;
        create_sandbox(request: CreateSandboxRequest) -> SandboxInfo;
        get_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        resolve_session(session_id: SessionId) -> ResolvedSession;
        delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        stop_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        create_command(sandbox_id: SandboxId, request: CreateCommandRequest) -> CommandInfo;
        get_command(sandbox_id: SandboxId, command_id: CommandId, wait: CommandWait) -> CommandInfo;
        signal_command(sandbox_id: SandboxId, command_id: CommandId, signal: i32) -> CommandInfo;
        write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> WriteFilesResponse;
        extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
        set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
        create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
    }

    fn resume_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let this = self.clone();
        Box::pin(async move {
            this.resume_calls.fetch_add(1, Ordering::SeqCst);
            this.gate.pass().await;
            this.inner.resume_sandbox(sandbox_id).await
        })
    }
}

#[derive(Clone)]
struct RecordingWriteProvider {
    inner: InMemorySandboxProvider,
    writes: Arc<Mutex<Vec<WriteFilesRequest>>>,
}

impl RecordingWriteProvider {
    fn new() -> Self {
        Self {
            inner: InMemorySandboxProvider::new(),
            writes: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn writes(&self) -> Arc<Mutex<Vec<WriteFilesRequest>>> {
        Arc::clone(&self.writes)
    }
}

impl SandboxProvider for RecordingWriteProvider {
    forward_to_inner! {
        capabilities() -> SandboxCapabilities;
        create_sandbox(request: CreateSandboxRequest) -> SandboxInfo;
        get_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        resolve_session(session_id: SessionId) -> ResolvedSession;
        delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        create_command(sandbox_id: SandboxId, request: CreateCommandRequest) -> CommandInfo;
        get_command(sandbox_id: SandboxId, command_id: CommandId, wait: CommandWait) -> CommandInfo;
        signal_command(sandbox_id: SandboxId, command_id: CommandId, signal: i32) -> CommandInfo;
        extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
        set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
        create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> ProviderFuture<'_, WriteFilesResponse> {
        self.writes.lock().unwrap().push(request.clone());
        self.inner.write_files(sandbox_id, request)
    }
}

#[derive(Clone)]
struct TimeoutSignalProvider {
    inner: InMemorySandboxProvider,
    signals: Arc<Mutex<Vec<i32>>>,
    terminate_on_signal: i32,
    exit_code_override: Option<i32>,
    signal_delay: Duration,
    terminated: Arc<Mutex<std::collections::HashMap<CommandId, i32>>>,
    command_terminate_signals: Arc<Mutex<std::collections::HashMap<CommandId, i32>>>,
    created_commands: Arc<Mutex<Vec<CommandId>>>,
    created_notify: Arc<tokio::sync::Notify>,
}

impl TimeoutSignalProvider {
    fn new(terminate_on_signal: i32) -> Self {
        Self {
            inner: InMemorySandboxProvider::new(),
            signals: Arc::new(Mutex::new(Vec::new())),
            terminate_on_signal,
            exit_code_override: None,
            signal_delay: Duration::ZERO,
            terminated: Arc::new(Mutex::new(std::collections::HashMap::new())),
            command_terminate_signals: Arc::new(Mutex::new(std::collections::HashMap::new())),
            created_commands: Arc::new(Mutex::new(Vec::new())),
            created_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn with_exit_code(mut self, exit_code: i32) -> Self {
        self.exit_code_override = Some(exit_code);
        self
    }

    fn with_signal_delay(mut self, delay: Duration) -> Self {
        self.signal_delay = delay;
        self
    }

    fn signals(&self) -> Arc<Mutex<Vec<i32>>> {
        Arc::clone(&self.signals)
    }

    fn created_commands(&self) -> Arc<Mutex<Vec<CommandId>>> {
        Arc::clone(&self.created_commands)
    }

    fn created_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.created_notify)
    }
}

impl SandboxProvider for TimeoutSignalProvider {
    forward_to_inner! {
        capabilities() -> SandboxCapabilities;
        create_sandbox(request: CreateSandboxRequest) -> SandboxInfo;
        get_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        resolve_session(session_id: SessionId) -> ResolvedSession;
        delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> WriteFilesResponse;
        extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
        set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
        create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
    ) -> ProviderFuture<'_, CommandInfo> {
        let inner = self.inner.clone();
        let command_terminate_signals = Arc::clone(&self.command_terminate_signals);
        let created_commands = Arc::clone(&self.created_commands);
        let created_notify = Arc::clone(&self.created_notify);
        let default_terminate_on_signal = self.terminate_on_signal;
        let ignores_term = request.argv.first().is_some_and(|arg| arg == "ignore-term");
        Box::pin(async move {
            let mut command = inner.create_command(sandbox_id, request).await?;
            command.status = CommandStatus::Running;
            command.finished_at_unix_ms = None;
            command.exit_code = None;
            let terminate_signal = if ignores_term {
                9
            } else {
                default_terminate_on_signal
            };
            command_terminate_signals
                .lock()
                .unwrap()
                .insert(command.id, terminate_signal);
            created_commands.lock().unwrap().push(command.id);
            created_notify.notify_waiters();
            Ok(command)
        })
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
    ) -> ProviderFuture<'_, CommandInfo> {
        let inner = self.inner.clone();
        let terminated = Arc::clone(&self.terminated);
        Box::pin(async move {
            let mut command = inner.get_command(sandbox_id, command_id, wait).await?;
            let exit_code = terminated.lock().unwrap().get(&command_id).copied();
            if let Some(exit_code) = exit_code {
                command.status = CommandStatus::Exited;
                command.finished_at_unix_ms = command
                    .finished_at_unix_ms
                    .or(command.started_at_unix_ms)
                    .or(Some(0));
                command.exit_code = Some(exit_code);
            } else {
                if wait.wait {
                    let delay = wait
                        .timeout_ms
                        .map_or(Duration::from_millis(20), Duration::from_millis)
                        .min(Duration::from_millis(20));
                    tokio::time::sleep(delay).await;
                }
                command.status = CommandStatus::Running;
                command.finished_at_unix_ms = None;
                command.exit_code = None;
            }
            Ok(command)
        })
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, CommandInfo> {
        let inner = self.inner.clone();
        let signals = Arc::clone(&self.signals);
        let terminated = Arc::clone(&self.terminated);
        let terminate_on_signal = self
            .command_terminate_signals
            .lock()
            .unwrap()
            .get(&command_id)
            .copied()
            .unwrap_or(self.terminate_on_signal);
        let exit_code_override = self.exit_code_override;
        let signal_delay = self.signal_delay;
        Box::pin(async move {
            signals.lock().unwrap().push(signal);
            if signal != terminate_on_signal && !signal_delay.is_zero() {
                tokio::time::sleep(signal_delay).await;
            }
            let mut command = inner
                .get_command(sandbox_id, command_id, CommandWait::default())
                .await?;
            if signal == terminate_on_signal {
                let exit_code = exit_code_override.unwrap_or(128 + signal);
                terminated.lock().unwrap().insert(command_id, exit_code);
                command.status = CommandStatus::Exited;
                command.finished_at_unix_ms = command
                    .finished_at_unix_ms
                    .or(command.started_at_unix_ms)
                    .or(Some(0));
                command.exit_code = Some(exit_code);
            } else {
                command.status = CommandStatus::Running;
                command.finished_at_unix_ms = None;
                command.exit_code = None;
            }
            Ok(command)
        })
    }
}

struct WaitOnceProvider {
    inner: InMemorySandboxProvider,
    wait_calls: Arc<Mutex<usize>>,
}

impl WaitOnceProvider {
    fn new() -> Self {
        Self {
            inner: InMemorySandboxProvider::new(),
            wait_calls: Arc::new(Mutex::new(0)),
        }
    }

    fn wait_calls(&self) -> Arc<Mutex<usize>> {
        Arc::clone(&self.wait_calls)
    }
}

impl SandboxProvider for WaitOnceProvider {
    forward_to_inner! {
        capabilities() -> SandboxCapabilities;
        create_sandbox(request: CreateSandboxRequest) -> SandboxInfo;
        get_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        resolve_session(session_id: SessionId) -> ResolvedSession;
        delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        signal_command(sandbox_id: SandboxId, command_id: CommandId, signal: i32) -> CommandInfo;
        write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> WriteFilesResponse;
        extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
        set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
        create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
    ) -> ProviderFuture<'_, CommandInfo> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let detached = request.detached;
            let mut command = inner.create_command(sandbox_id, request).await?;
            if !detached {
                command.status = CommandStatus::Running;
                command.finished_at_unix_ms = None;
                command.exit_code = None;
            }
            Ok(command)
        })
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
    ) -> ProviderFuture<'_, CommandInfo> {
        let inner = self.inner.clone();
        let wait_calls = Arc::clone(&self.wait_calls);
        Box::pin(async move {
            let wait_call = if wait.wait {
                let mut calls = wait_calls.lock().unwrap();
                *calls += 1;
                *calls
            } else {
                0
            };
            let mut command = inner.get_command(sandbox_id, command_id, wait).await?;
            if wait_call == 1 {
                command.status = CommandStatus::Running;
                command.finished_at_unix_ms = None;
                command.exit_code = None;
            } else if wait_call > 1 {
                command.status = CommandStatus::Exited;
                command.finished_at_unix_ms = command
                    .finished_at_unix_ms
                    .or(command.started_at_unix_ms)
                    .or(Some(0));
                command.exit_code = Some(0);
                command.output.stdout_base64 = BASE64_STANDARD.encode("hello\n");
            }
            Ok(command)
        })
    }
}

#[derive(Clone)]
struct ControlledShutdownProvider {
    inner: InMemorySandboxProvider,
    control_create: bool,
    control_sandbox_read: bool,
    create_started: Arc<tokio::sync::Semaphore>,
    release_create: Arc<tokio::sync::Semaphore>,
    read_started: Arc<tokio::sync::Semaphore>,
    release_read: Arc<tokio::sync::Semaphore>,
    events: Arc<Mutex<Vec<&'static str>>>,
}

impl ControlledShutdownProvider {
    fn controlling_create() -> Self {
        Self::new(true, false)
    }

    fn controlling_readback() -> Self {
        Self::new(false, false)
    }

    fn controlling_sdk_response_read() -> Self {
        Self::new(false, true)
    }

    fn new(control_create: bool, control_sandbox_read: bool) -> Self {
        Self {
            inner: InMemorySandboxProvider::new(),
            control_create,
            control_sandbox_read,
            create_started: Arc::new(tokio::sync::Semaphore::new(0)),
            release_create: Arc::new(tokio::sync::Semaphore::new(0)),
            read_started: Arc::new(tokio::sync::Semaphore::new(0)),
            release_read: Arc::new(tokio::sync::Semaphore::new(0)),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn events(&self) -> Vec<&'static str> {
        self.events.lock().unwrap().clone()
    }
}

impl SandboxProvider for ControlledShutdownProvider {
    forward_to_inner! {
        capabilities() -> SandboxCapabilities;
        resolve_session(session_id: SessionId) -> ResolvedSession;
        delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
        create_command(sandbox_id: SandboxId, request: CreateCommandRequest) -> CommandInfo;
        signal_command(sandbox_id: SandboxId, command_id: CommandId, signal: i32) -> CommandInfo;
        write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> WriteFilesResponse;
        extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
        set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
        create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
    }

    fn create_sandbox(&self, request: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo> {
        if !self.control_create {
            return self.inner.create_sandbox(request);
        }
        let inner = self.inner.clone();
        let create_started = Arc::clone(&self.create_started);
        let release_create = Arc::clone(&self.release_create);
        let events = Arc::clone(&self.events);
        Box::pin(async move {
            events.lock().unwrap().push("create-started");
            create_started.add_permits(1);
            let release = release_create
                .acquire()
                .await
                .map_err(|_| SandboxError::provider("controlled sandbox create release closed"))?;
            release.forget();
            let result = inner.create_sandbox(request).await;
            events.lock().unwrap().push("create-finished");
            result
        })
    }

    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        if !self.control_sandbox_read {
            return self.inner.get_sandbox(sandbox_id);
        }
        let inner = self.inner.clone();
        let read_started = Arc::clone(&self.read_started);
        let release_read = Arc::clone(&self.release_read);
        let events = Arc::clone(&self.events);
        Box::pin(async move {
            events.lock().unwrap().push("response-read-started");
            read_started.add_permits(1);
            let release = release_read.acquire().await.map_err(|_| {
                SandboxError::provider("controlled SDK response read release closed")
            })?;
            release.forget();
            let result = inner.get_sandbox(sandbox_id).await;
            events.lock().unwrap().push("response-read-finished");
            result
        })
    }

    fn shutdown_sandboxes(&self) -> ProviderFuture<'_, Vec<SandboxInfo>> {
        self.events.lock().unwrap().push("shutdown");
        self.inner.shutdown_sandboxes()
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
    ) -> ProviderFuture<'_, CommandInfo> {
        let inner = self.inner.clone();
        let read_started = Arc::clone(&self.read_started);
        let release_read = Arc::clone(&self.release_read);
        let events = Arc::clone(&self.events);
        Box::pin(async move {
            events.lock().unwrap().push("read-started");
            read_started.add_permits(1);
            let release = release_read.acquire().await.map_err(|_| {
                SandboxError::provider("controlled command readback release closed")
            })?;
            release.forget();
            let result = inner.get_command(sandbox_id, command_id, wait).await;
            events.lock().unwrap().push("read-finished");
            result
        })
    }
}

#[cfg(unix)]
#[test]
fn prepare_instance_dir_enforces_owner_and_private_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("instance");
    prepare_instance_dir(&dir).unwrap();
    fs::write(dir.join("owner.lock"), b"").unwrap();
    // Re-opening a private (0700) directory owned by the current user succeeds.
    prepare_instance_dir(&dir).unwrap();

    // Any group/other permission bits must be rejected.
    for mode in [0o755, 0o720, 0o777] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        let error = prepare_instance_dir(&dir).unwrap_err().to_string();
        assert!(
            error.contains("not be accessible to group or other users"),
            "mode {mode:o} should be rejected, got: {error}"
        );
    }

    // Restoring 0700 passes, while a mismatched UID is rejected.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let metadata = fs::symlink_metadata(&dir).unwrap();
    let current_uid = rustix::process::geteuid().as_raw();
    validate_instance_dir_ownership_and_mode(&metadata, current_uid).unwrap();
    let error = validate_instance_dir_ownership_and_mode(&metadata, current_uid.wrapping_add(1))
        .unwrap_err()
        .to_string();
    assert!(error.contains("owned by the current user"), "{error}");
}

#[tokio::test]
async fn local_shutdown_endpoint_requires_auth_and_triggers_graceful_shutdown() {
    use axum::body::Body;
    use tower::ServiceExt as _;

    let state = DaemonState::new(guest_sandbox_core::InMemorySandboxProvider::default());
    let app = router(state.clone(), "secret-token".to_string());

    // Missing auth -> 401 Unauthorized, shutdown token not cancelled.
    let unauth_req = Request::builder()
        .method("POST")
        .uri("/v1/local/shutdown")
        .body(Body::empty())
        .unwrap();
    let unauth_resp = app.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(!state.shutdown_token.is_cancelled());

    // Authenticated -> 202 Accepted, shutdown token cancelled.
    let auth_req = Request::builder()
        .method("POST")
        .uri("/v1/local/shutdown")
        .header(header::AUTHORIZATION, "Bearer secret-token")
        .body(Body::empty())
        .unwrap();
    let auth_resp = app.oneshot(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::ACCEPTED);
    assert!(state.shutdown_token.is_cancelled());
}

#[tokio::test]
async fn bounded_http_server_drops_idle_partial_header_connections_and_reclaims_slots() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = DaemonState::new(guest_sandbox_core::InMemorySandboxProvider::default());
    let app = router(state, "tok".to_string());
    let (tx, rx) = watch::channel(false);
    let server = tokio::spawn(serve_bounded_http_with_limits(
        listener,
        app,
        rx,
        4,
        Duration::from_millis(120),
    ));

    // Open 4 unauthenticated connections: a zero-byte idle socket, an incomplete
    // HTTP/1.1 header, a partial HTTP/2 preface without CRLF (`PRI * HTTP/`), and
    // an HTTP/2 preface line (`PRI * HTTP/2.0\r\n`).
    let mut idle1 = TcpStream::connect(addr).await.unwrap();
    let mut idle2 = TcpStream::connect(addr).await.unwrap();
    idle2.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
    let mut idle3 = TcpStream::connect(addr).await.unwrap();
    idle3.write_all(b"PRI * HTTP/").await.unwrap();
    let mut idle4 = TcpStream::connect(addr).await.unwrap();
    idle4.write_all(b"PRI * HTTP/2.0\r\n").await.unwrap();

    // All 4 connections must reach EOF promptly (either via header_read_timeout or
    // immediate HTTP/1 error response + close) and release their connection slots.
    for (label, conn) in [
        ("zero-byte idle", &mut idle1),
        ("incomplete http1 header", &mut idle2),
        ("partial h2 preface", &mut idle3),
        ("h2 preface line", &mut idle4),
    ] {
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), conn.read_to_end(&mut resp))
            .await
            .unwrap_or_else(|_| panic!("{label} connection must close promptly"))
            .unwrap();
    }

    // Subsequent authenticated request succeeds cleanly on reclaimed slot.
    let mut ok_conn = TcpStream::connect(addr).await.unwrap();
    ok_conn
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), ok_conn.read_to_end(&mut resp))
        .await
        .expect("health request must succeed")
        .unwrap();
    let resp_text = String::from_utf8_lossy(&resp);
    assert!(resp_text.starts_with("HTTP/1.1 200"), "{resp_text}");

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn run_in_memory_defaults_to_owner_only_uds_and_cleans_up_socket() {
    use crate::run_in_memory;
    use guest_sandbox_core::runtime::local_socket::LocalStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = tempfile::tempdir().unwrap();
    let instance_dir = tmp.path().join("daemon");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let daemon_dir = instance_dir.clone();
    let daemon_task = tokio::spawn(async move {
        run_in_memory(daemon_dir, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // Wait for runtime.json to be published.
    let runtime_path = instance_dir.join("runtime.json");
    let runtime_json: serde_json::Value = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(bytes) = fs::read(&runtime_path) {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    return val;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("runtime.json published");

    assert!(
        runtime_json.get("endpoint").is_none(),
        "default UDS-only mode must not bind or publish a TCP endpoint: {runtime_json}"
    );
    let socket_path = PathBuf::from(
        runtime_json["socket"]
            .as_str()
            .expect("runtime.json must contain socket path"),
    );
    let token = runtime_json["token"]
        .as_str()
        .expect("runtime.json must contain bearer token");

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&socket_path).expect("stat socket");
        assert_eq!(meta.mode() & 0o777, 0o600, "daemon socket must be 0600");
    }

    // Unauthenticated request over UDS must still fail closed with 401.
    let mut unauth = LocalStream::connect(&socket_path).await.unwrap();
    unauth
        .write_all(b"GET /capabilities HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut unauth_resp = Vec::new();
    unauth.read_to_end(&mut unauth_resp).await.unwrap();
    assert!(
        String::from_utf8_lossy(&unauth_resp).starts_with("HTTP/1.1 401"),
        "expected 401 over UDS without bearer token, got {}",
        String::from_utf8_lossy(&unauth_resp)
    );

    // Authenticated request over UDS succeeds.
    let mut auth = LocalStream::connect(&socket_path).await.unwrap();
    auth.write_all(
        format!(
            "GET /capabilities HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut auth_resp = Vec::new();
    auth.read_to_end(&mut auth_resp).await.unwrap();
    assert!(
        String::from_utf8_lossy(&auth_resp).starts_with("HTTP/1.1 200"),
        "expected 200 over UDS with bearer token, got {}",
        String::from_utf8_lossy(&auth_resp)
    );

    // Clean shutdown removes the socket file.
    shutdown_tx.send(()).unwrap();
    daemon_task.await.unwrap().unwrap();
    assert!(
        !socket_path.exists(),
        "daemon socket should be removed on clean shutdown: {}",
        socket_path.display()
    );
}

#[tokio::test]
async fn run_in_memory_dual_mode_serves_both_uds_and_loopback_tcp() {
    use crate::{run_in_memory_with_listen, DaemonListenMode};
    use guest_sandbox_core::runtime::local_socket::LocalStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let tmp = tempfile::tempdir().unwrap();
    let instance_dir = tmp.path().join("daemon");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let daemon_dir = instance_dir.clone();
    let daemon_task = tokio::spawn(async move {
        run_in_memory_with_listen(daemon_dir, DaemonListenMode::Dual, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let runtime_path = instance_dir.join("runtime.json");
    let runtime_json: serde_json::Value = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(bytes) = fs::read(&runtime_path) {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    return val;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("runtime.json published");

    let socket_path = PathBuf::from(runtime_json["socket"].as_str().expect("socket"));
    let endpoint = runtime_json["endpoint"].as_str().expect("endpoint");
    let token = runtime_json["token"].as_str().expect("token");
    let authority = endpoint.strip_prefix("http://").expect("http:// endpoint");

    // Verify UDS listener serves /health.
    let mut uds = LocalStream::connect(&socket_path).await.unwrap();
    uds.write_all(
        format!(
            "GET /health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut uds_resp = Vec::new();
    uds.read_to_end(&mut uds_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&uds_resp).starts_with("HTTP/1.1 200"));

    // Verify loopback TCP listener serves /health.
    let mut tcp = TcpStream::connect(authority).await.unwrap();
    tcp.write_all(
        format!(
            "GET /health HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut tcp_resp = Vec::new();
    tcp.read_to_end(&mut tcp_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&tcp_resp).starts_with("HTTP/1.1 200"));

    shutdown_tx.send(()).unwrap();
    daemon_task.await.unwrap().unwrap();
    assert!(!socket_path.exists());
}

#[tokio::test]
async fn bind_owner_only_daemon_socket_rejects_regular_file_and_handles_deep_dir() {
    use crate::lifecycle::bind_owner_only_daemon_socket;

    let tmp = tempfile::tempdir().unwrap();
    let regular_dir = tmp.path().join("inst");
    fs::create_dir(&regular_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&regular_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let regular_file = regular_dir.join("daemon.sock");
    fs::write(&regular_file, b"not-a-socket").unwrap();
    assert!(
        bind_owner_only_daemon_socket(&regular_dir).is_err(),
        "must refuse to overwrite a regular file at daemon.sock"
    );
    assert_eq!(fs::read(&regular_file).unwrap(), b"not-a-socket");

    // Deep directory exceeding 96-byte sun_path falls back to a short owner-only directory
    // and cleans it up when dropped.
    let deep_dir = tmp
        .path()
        .join("a_very_deep_nested_directory_name_for_sun_path_fallback_testing")
        .join("another_long_segment_pushing_well_past_ninety_six_bytes");
    fs::create_dir_all(&deep_dir).unwrap();
    let (listener, guard) =
        bind_owner_only_daemon_socket(&deep_dir).expect("bind deep dir via short fallback");
    let sock_path = guard.socket_path().to_path_buf();
    let fallback_parent = sock_path.parent().unwrap().to_path_buf();
    assert!(sock_path.exists());
    assert_ne!(fallback_parent, deep_dir);
    drop(listener);
    drop(guard);
    assert!(!sock_path.exists());
    assert!(!fallback_parent.exists());
}
