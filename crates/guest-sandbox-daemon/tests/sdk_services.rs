//! SDK session service-registration facade tests.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
    Router,
};
use guest_sandbox_core::{InMemorySandboxProvider, SandboxProvider, MAX_SANDBOX_SERVICES};
use guest_sandbox_daemon::{api_router, DaemonState};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

const RESPONSE_BODY_LIMIT: usize = 1024 * 1024;

fn app() -> Router {
    api_router(DaemonState::from_arc(Arc::new(
        InMemorySandboxProvider::new(),
    )))
}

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

async fn created_sandbox(app: &Router, body: Value) -> Value {
    let response = send(app, "POST", "/v2/sandboxes", Some(body)).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    json_body(response).await
}

#[tokio::test]
async fn register_inspect_replace_and_clear_session_services() {
    let provider = InMemorySandboxProvider::new();
    let app = api_router(DaemonState::new(provider.clone()));
    let board = created_sandbox(
        &app,
        json!({
            "name": "ws-alpha--board",
            "persistent": true,
            "resources": { "vcpus": 1, "memory": 1024 },
            "ports": [4100]
        }),
    )
    .await;
    let child = created_sandbox(
        &app,
        json!({
            "name": "ws-alpha-worker-1",
            "persistent": true,
            "ports": []
        }),
    )
    .await;
    let board_id = provider
        .resolve_sandbox_id("ws-alpha--board")
        .await
        .expect("board sandbox id")
        .to_string();
    let board_session_id = board["session"]["id"].as_str().expect("board session id");
    assert_ne!(board_id, board_session_id);
    let child_id = child["session"]["id"].as_str().expect("child id");

    // Empty initially via GET.
    let initial = send(
        &app,
        "GET",
        &format!("/v2/sandboxes/sessions/{child_id}/services"),
        None,
    )
    .await;
    assert_eq!(initial.status(), StatusCode::OK);
    assert_eq!(
        json_body(initial).await,
        json!({ "sessionId": child_id, "services": [] })
    );

    // Register board.example.internal pointing to ws-alpha--board:4100.
    let registered = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{child_id}/services"),
        Some(json!({
            "services": [{
                "host": "BOARD.Example.INTERNAL.",
                "targetSandbox": "ws-alpha--board",
                "targetPort": 4100,
                "protocol": "http"
            }]
        })),
    )
    .await;
    assert_eq!(registered.status(), StatusCode::OK);
    let body = json_body(registered).await;
    assert_eq!(
        body,
        json!({
            "sessionId": child_id,
            "services": [{
                "host": "board.example.internal",
                "targetSandboxId": board_id,
                "targetSandboxName": "ws-alpha--board",
                "targetPort": 4100,
                "protocol": "http",
                "guestPort": 443
            }]
        })
    );

    // Clear with empty list.
    let cleared = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{child_id}/services"),
        Some(json!({ "services": [] })),
    )
    .await;
    assert_eq!(cleared.status(), StatusCode::OK);
    assert_eq!(
        json_body(cleared).await,
        json!({ "sessionId": child_id, "services": [] })
    );
}

#[tokio::test]
async fn service_count_limit_rejects_replacement_without_changing_existing_bindings() {
    let app = app();
    created_sandbox(
        &app,
        json!({ "name": "limit--board", "persistent": true, "ports": [4100] }),
    )
    .await;
    let client = created_sandbox(&app, json!({ "name": "limit-client", "ports": [] })).await;
    let client_id = client["session"]["id"].as_str().expect("client id");
    let uri = format!("/v2/sandboxes/sessions/{client_id}/services");
    let services = |count: usize| {
        (0..count)
            .map(|index| {
                json!({
                    "host": format!("service-{index}.example.internal"),
                    "targetSandbox": "limit--board",
                    "targetPort": 4100
                })
            })
            .collect::<Vec<_>>()
    };

    let accepted = send(
        &app,
        "POST",
        &uri,
        Some(json!({ "services": services(MAX_SANDBOX_SERVICES) })),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let before = json_body(accepted).await;
    assert_eq!(
        before["services"].as_array().expect("services").len(),
        MAX_SANDBOX_SERVICES
    );

    let rejected = send(
        &app,
        "POST",
        &uri,
        Some(json!({ "services": services(MAX_SANDBOX_SERVICES + 1) })),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let error = json_body(rejected).await;
    assert_eq!(error["code"], json!("invalid_request"));
    assert!(error["message"]
        .as_str()
        .expect("message")
        .contains("too many services"));

    let after = send(&app, "GET", &uri, None).await;
    assert_eq!(after.status(), StatusCode::OK);
    assert_eq!(json_body(after).await, before);
}

#[tokio::test]
async fn service_registration_rejects_invalid_hosts_unknown_fields_and_self_targets() {
    let app = app();
    let board = created_sandbox(
        &app,
        json!({ "name": "ws-beta--board", "persistent": true, "ports": [4100] }),
    )
    .await;
    let client = created_sandbox(
        &app,
        json!({ "name": "ws-beta", "persistent": true, "ports": [4100] }),
    )
    .await;
    let client_id = client["session"]["id"].as_str().expect("client id");
    let _board_id = board["session"]["id"].as_str().expect("board id");

    let bad_payloads = vec![
        // Wrong shapes and a port that cannot fit the typed request.
        json!({ "services": {} }),
        json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "ws-beta--board", "targetPort": 65536 }] }),
        // Unknown top-level field
        json!({ "services": [], "extra": true }),
        // Unknown item field (e.g. raw address attempt)
        json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "ws-beta--board", "targetPort": 4100, "address": "127.0.0.1:4100" }] }),
        // Public domain (must end in .internal)
        json!({ "services": [{ "host": "example.com", "targetSandbox": "ws-beta--board", "targetPort": 4100 }] }),
        // Reserved containers.internal and subdomains
        json!({ "services": [{ "host": "containers.internal", "targetSandbox": "ws-beta--board", "targetPort": 4100 }] }),
        json!({ "services": [{ "host": "host.containers.internal", "targetSandbox": "ws-beta--board", "targetPort": 4100 }] }),
        // Wildcard
        json!({ "services": [{ "host": "*.internal", "targetSandbox": "ws-beta--board", "targetPort": 4100 }] }),
        // IP literal
        json!({ "services": [{ "host": "127.0.0.1", "targetSandbox": "ws-beta--board", "targetPort": 4100 }] }),
        // Port 0
        json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "ws-beta--board", "targetPort": 0 }] }),
        // Unsupported protocol
        json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "ws-beta--board", "targetPort": 4100, "protocol": "https" }] }),
        // Self-target
        json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "ws-beta", "targetPort": 4100 }] }),
        // Duplicate hosts
        json!({ "services": [
            { "host": "board.example.internal", "targetSandbox": "ws-beta--board", "targetPort": 4100 },
            { "host": "BOARD.EXAMPLE.INTERNAL.", "targetSandbox": "ws-beta--board", "targetPort": 4100 }
        ] }),
    ];

    for payload in bad_payloads {
        let response = send(
            &app,
            "POST",
            &format!("/v2/sandboxes/sessions/{client_id}/services"),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "payload should fail with 400: {payload}"
        );
        assert_eq!(json_body(response).await["code"], json!("invalid_request"));
    }

    // Missing target -> 404
    let missing = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{client_id}/services"),
        Some(json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "missing--board", "targetPort": 4100 }] })),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Unexposed port -> 409
    let unexposed = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{client_id}/services"),
        Some(json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "ws-beta--board", "targetPort": 4200 }] })),
    )
    .await;
    assert_eq!(unexposed.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(unexposed).await["code"], json!("conflict"));
}

#[tokio::test]
async fn stopping_target_or_removing_port_revokes_bindings_and_stop_before_delete_works() {
    let app = app();
    let board = created_sandbox(
        &app,
        json!({ "name": "ws-gamma--board", "persistent": true, "ports": [4100] }),
    )
    .await;
    let child = created_sandbox(
        &app,
        json!({ "name": "ws-gamma-worker-1", "persistent": true, "ports": [] }),
    )
    .await;
    let board_id = board["session"]["id"].as_str().expect("board id");
    let child_id = child["session"]["id"].as_str().expect("child id");

    let registered = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{child_id}/services"),
        Some(json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "ws-gamma--board", "targetPort": 4100 }] })),
    )
    .await;
    assert_eq!(registered.status(), StatusCode::OK);

    // Stop board -> child's binding is revoked automatically.
    let stop_board = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{board_id}/stop"),
        None,
    )
    .await;
    assert_eq!(stop_board.status(), StatusCode::OK);

    let after_stop = send(
        &app,
        "GET",
        &format!("/v2/sandboxes/sessions/{child_id}/services"),
        None,
    )
    .await;
    assert_eq!(after_stop.status(), StatusCode::OK);
    assert_eq!(
        json_body(after_stop).await,
        json!({ "sessionId": child_id, "services": [] })
    );

    // Registering against a stopped target fails with 409.
    let stopped_target = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{child_id}/services"),
        Some(json!({ "services": [{ "host": "board.example.internal", "targetSandbox": "ws-gamma--board", "targetPort": 4100 }] })),
    )
    .await;
    assert_eq!(stopped_target.status(), StatusCode::CONFLICT);

    // Stop child then delete child through existing APIs.
    let stop_child = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{child_id}/stop"),
        None,
    )
    .await;
    assert_eq!(stop_child.status(), StatusCode::OK);
    let delete_child = send(&app, "DELETE", "/v2/sandboxes/ws-gamma-worker-1", None).await;
    assert_eq!(delete_child.status(), StatusCode::OK);
}
