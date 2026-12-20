//! SDK network-policy facade tests.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
    Router,
};
use guest_sandbox_core::InMemorySandboxProvider;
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

fn transform_policy() -> Value {
    json!({
        "allow": {
            "api.github.com": [{
                "match": { "path": { "prefix": "/repos/" } },
                "transform": [{ "headers": { "authorization": "Bearer secret" } }]
            }]
        }
    })
}

async fn created_sandbox(app: &Router, body: Value) -> Value {
    let response = send(app, "POST", "/v2/sandboxes", Some(body)).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    json_body(response).await
}

#[tokio::test]
async fn create_accepts_an_unrestricted_network_policy() {
    let app = app();
    let created = created_sandbox(
        &app,
        json!({ "name": "policy-allow-all", "networkPolicy": { "mode": "allow-all" } }),
    )
    .await;

    assert_eq!(created["sandbox"]["name"], json!("policy-allow-all"));
}

#[tokio::test]
async fn create_rejects_transform_demands_with_a_typed_unsupported() {
    let app = app();
    let response = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "policy-transforms",
            "networkPolicy": transform_policy()
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    let body = json_body(response).await;
    assert_eq!(body["code"], json!("unsupported"));
    assert!(!body.to_string().contains("Bearer secret"), "{body}");
}

#[tokio::test]
async fn create_rejects_an_invalid_network_policy() {
    let app = app();
    let response = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "policy-invalid",
            "networkPolicy": {
                "allow": { "*": [] },
                "subnets": { "allow": ["10.0.0.0/33"] }
            }
        })),
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["code"], json!("invalid_request"));
}

#[tokio::test]
async fn patch_network_policy_accepts_unrestricted_and_rejects_demands() {
    let app = app();
    let created = created_sandbox(&app, json!({ "name": "policy-patch" })).await;
    let sandbox_name = created["sandbox"]["name"]
        .as_str()
        .expect("sandbox name")
        .to_string();

    let accepted = send(
        &app,
        "PATCH",
        &format!("/v2/sandboxes/{sandbox_name}"),
        Some(json!({ "networkPolicy": { "mode": "allow-all" } })),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);

    let rejected = send(
        &app,
        "PATCH",
        &format!("/v2/sandboxes/{sandbox_name}"),
        Some(json!({ "networkPolicy": transform_policy() })),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn session_network_policy_endpoint_accepts_wildcards_and_rejects_demands() {
    let app = app();
    let created = created_sandbox(&app, json!({ "name": "policy-session" })).await;
    let session_id = created["session"]["id"]
        .as_str()
        .expect("session id")
        .to_string();

    let accepted = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/network-policy"),
        Some(json!({ "allow": { "*": [] } })),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);

    let rejected = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session_id}/network-policy"),
        Some(transform_policy()),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(json_body(rejected).await["code"], json!("unsupported"));
}

#[tokio::test]
async fn deny_all_policy_with_an_empty_allow_set_is_accepted() {
    let app = app();
    let created = created_sandbox(
        &app,
        json!({ "name": "policy-deny-all", "networkPolicy": { "mode": "deny-all" } }),
    )
    .await;

    assert_eq!(created["sandbox"]["name"], json!("policy-deny-all"));
}

#[tokio::test]
async fn create_rejects_policies_whose_rules_contradict_their_mode() {
    let app = app();
    for (name, network_policy) in [
        (
            "policy-deny-all-with-hosts",
            json!({ "mode": "deny-all", "allow": ["api.github.com"] }),
        ),
        (
            "policy-empty-allow-list",
            json!({ "mode": "allow-list", "allow": [] }),
        ),
        (
            "policy-allow-list-without-allow",
            json!({ "mode": "allow-list" }),
        ),
    ] {
        let response = send(
            &app,
            "POST",
            "/v2/sandboxes",
            Some(json!({ "name": name, "networkPolicy": network_policy })),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(
            json_body(response).await["code"],
            json!("invalid_request"),
            "{name}"
        );
    }

    let created = created_sandbox(
        &app,
        json!({ "name": "policy-empty-object", "networkPolicy": {} }),
    )
    .await;
    assert_eq!(created["sandbox"]["name"], json!("policy-empty-object"));
}
