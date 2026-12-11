//! SDK sandbox lifecycle and persistence tests.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
    Router,
};
use guest_sandbox_core::InMemorySandboxProvider;
use guest_sandbox_daemon::{api_router, DaemonState};
use serde_json::{json, Value};
use std::{fmt::Write as _, sync::Arc};
use tower::ServiceExt;

const RESPONSE_BODY_LIMIT: usize = 1024 * 1024;

fn app() -> Router {
    api_router(DaemonState::from_arc(Arc::new(
        InMemorySandboxProvider::new(),
    )))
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
        .expect("request should build")
}

async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> Response {
    app.clone()
        .oneshot(request(method, uri, body))
        .await
        .expect("router should respond")
}

async fn send_with_headers(app: &Router, uri: &str, headers: &[(&str, &str)]) -> Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).expect("request should build"))
        .await
        .expect("router should respond")
}

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .expect("body should read");
    serde_json::from_slice(&bytes).expect("body should be JSON")
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => write!(&mut encoded, "%{byte:02X}").expect("string write should succeed"),
        }
    }
    encoded
}

async fn create_named(app: &Router, name: &str, persistent: bool) -> Value {
    let response = send(
        app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "name": name, "persistent": persistent })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED, "create {name}");
    json_body(response).await
}

fn session_id(created: &Value) -> String {
    created["session"]["id"]
        .as_str()
        .expect("session id should be a string")
        .to_string()
}

#[tokio::test]
async fn named_persistent_sandbox_keeps_its_tags_and_rejects_duplicates() {
    let app = app();
    let response = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "dev-box",
            "persistent": true,
            "tags": { "owner": "sdk" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json_body(response).await;
    assert_eq!(body["sandbox"]["name"], json!("dev-box"));
    assert_eq!(body["sandbox"]["persistent"], json!(true));
    assert_eq!(body["sandbox"]["tags"]["owner"], json!("sdk"));

    let duplicate = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({ "name": "dev-box" })),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(duplicate).await["code"], json!("conflict"));
}

#[tokio::test]
async fn reserved_names_are_rejected_on_create() {
    let app = app();
    for name in ["sessions", "snapshots", "drives"] {
        let response = send(&app, "POST", "/v2/sandboxes", Some(json!({ "name": name }))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(json_body(response).await["code"], json!("invalid_request"));
    }
}

#[tokio::test]
async fn missing_name_returns_not_found() {
    let app = app();
    let response = send(&app, "GET", "/v2/sandboxes/nope", None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn stop_session_leaves_the_sandbox_stopped() {
    let app = app();
    let created = create_named(&app, "stop-me", true).await;
    let session = session_id(&created);

    let response = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session}/stop"),
        Some(json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["session"]["status"], json!("stopped"));
    assert_eq!(body["sandbox"]["status"], json!("stopped"));
    let status_updated_at = &body["sandbox"]["statusUpdatedAt"];
    assert_eq!(&body["sandbox"]["updatedAt"], status_updated_at);
    assert_eq!(&body["session"]["updatedAt"], status_updated_at);
    assert_eq!(&body["session"]["stoppedAt"], status_updated_at);
    assert!(
        status_updated_at.as_u64().unwrap()
            < body["sandbox"]["createdAt"].as_u64().unwrap()
                + body["sandbox"]["timeout"].as_u64().unwrap()
    );

    let readback =
        json_body(send(&app, "GET", "/v2/sandboxes/stop-me?resume=false", None).await).await;
    assert_eq!(readback["sandbox"]["status"], json!("stopped"));
}

#[tokio::test]
async fn get_without_resume_stays_stopped_and_get_with_resume_runs() {
    let app = app();
    let created = create_named(&app, "wake-me", true).await;
    let session = session_id(&created);
    send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session}/stop"),
        Some(json!({})),
    )
    .await;

    let stopped = send(&app, "GET", "/v2/sandboxes/wake-me?resume=false", None).await;
    assert_eq!(stopped.status(), StatusCode::OK);
    assert_eq!(
        json_body(stopped).await["sandbox"]["status"],
        json!("stopped")
    );

    let resumed = send(&app, "GET", "/v2/sandboxes/wake-me?resume=true", None).await;
    assert_eq!(resumed.status(), StatusCode::OK);
    assert_eq!(
        json_body(resumed).await["sandbox"]["status"],
        json!("running")
    );
}

async fn app_with_stopped_sandbox(name: &str) -> Router {
    let app = app();
    let created = create_named(&app, name, true).await;
    let session = session_id(&created);
    let stopped = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session}/stop"),
        Some(json!({})),
    )
    .await;
    assert_eq!(stopped.status(), StatusCode::OK);
    app
}

const REJECTED_BROWSER_RESUME_CASES: &[(&str, &[(&str, &str)])] = &[
    (
        "cross-site fetch",
        &[
            ("host", "127.0.0.1:3001"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
        ],
    ),
    (
        "top-level navigation",
        &[
            ("host", "127.0.0.1:3001"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "navigate"),
        ],
    ),
    (
        "evil origin",
        &[
            ("host", "127.0.0.1:3001"),
            ("origin", "http://evil.example"),
        ],
    ),
    (
        "evil referer",
        &[
            ("host", "127.0.0.1:3001"),
            ("referer", "https://evil.example/app"),
        ],
    ),
    (
        "foreign loopback port",
        &[
            ("host", "127.0.0.1:3001"),
            ("origin", "http://127.0.0.1:9999"),
        ],
    ),
    (
        "malformed origin",
        &[("host", "127.0.0.1:3001"), ("origin", "null")],
    ),
    (
        "repeated bad sec-fetch-site",
        &[
            ("host", "127.0.0.1:3001"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-site", "cross-site"),
        ],
    ),
    (
        "origin with userinfo",
        &[
            ("host", "127.0.0.1:3001"),
            ("origin", "http://user@127.0.0.1:3001"),
        ],
    ),
    (
        "out-of-range origin port",
        &[
            ("host", "127.0.0.1:3001"),
            ("origin", "http://127.0.0.1:99999"),
        ],
    ),
    (
        "non-numeric origin port",
        &[
            ("host", "127.0.0.1:3001"),
            ("origin", "http://127.0.0.1:30o1"),
        ],
    ),
    (
        "default port on configured loopback origin",
        &[("host", "127.0.0.1:3001"), ("origin", "http://127.0.0.1")],
    ),
    (
        "missing host header with origin",
        &[("origin", "http://127.0.0.1:3001")],
    ),
    (
        "https scheme mismatch on http daemon",
        &[
            ("host", "127.0.0.1:3001"),
            ("origin", "https://127.0.0.1:3001"),
        ],
    ),
];

#[tokio::test]
async fn browser_resume_rejects_cross_site_requests_and_leaves_sandbox_stopped() {
    for (label, headers) in REJECTED_BROWSER_RESUME_CASES {
        let app = app_with_stopped_sandbox("guarded").await;
        let response = send_with_headers(&app, "/v2/sandboxes/guarded?resume=true", headers).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{label}");
        assert_eq!(
            json_body(response).await["code"],
            json!("forbidden"),
            "{label}"
        );

        let readback =
            json_body(send(&app, "GET", "/v2/sandboxes/guarded?resume=false", None).await).await;
        assert_eq!(readback["sandbox"]["status"], json!("stopped"), "{label}");
    }
}

#[tokio::test]
async fn browser_resume_accepts_same_origin_loopback_requests() {
    let cases: &[&[(&str, &str)]] = &[
        &[
            ("host", "127.0.0.1:3001"),
            ("origin", "http://127.0.0.1:3001"),
            ("referer", "http://127.0.0.1:3001/apps/x?y=1"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
        ],
        &[
            ("host", "localhost:3001"),
            ("origin", "http://localhost:3001"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-mode", "same-origin"),
        ],
        &[
            ("host", "127.0.0.1:3001"),
            ("origin", "http://127.0.0.1:3001"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "made-up-mode"),
        ],
        &[
            ("host", "localhost:3001"),
            ("origin", "HTTP://LocalHost:3001/"),
            ("referer", "HTTP://LOCALHOST:3001"),
            ("sec-fetch-site", "same-origin"),
        ],
    ];
    for headers in cases {
        let app = app_with_stopped_sandbox("wake-browser").await;
        let resumed =
            send_with_headers(&app, "/v2/sandboxes/wake-browser?resume=true", headers).await;
        assert_eq!(resumed.status(), StatusCode::OK, "{headers:?}");
        assert_eq!(
            json_body(resumed).await["sandbox"]["status"],
            json!("running"),
            "{headers:?}"
        );
    }
}

#[tokio::test]
async fn delete_then_name_is_not_found() {
    let app = app();
    create_named(&app, "gone", false).await;

    let deleted = send(&app, "DELETE", "/v2/sandboxes/gone", None).await;
    assert_eq!(deleted.status(), StatusCode::OK);
    assert_eq!(json_body(deleted).await["sandbox"]["name"], json!("gone"));

    let missing = send(&app, "GET", "/v2/sandboxes/gone", None).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn list_filters_by_prefix_sorts_and_pages_with_cursor() {
    let app = app();
    for name in ["dev-c", "other-x", "dev-a", "dev-b"] {
        create_named(&app, name, false).await;
    }

    let first = json_body(
        send(
            &app,
            "GET",
            "/v2/sandboxes?namePrefix=dev-&sortBy=name&sortOrder=asc&limit=2",
            None,
        )
        .await,
    )
    .await;
    let names: Vec<&str> = first["sandboxes"]
        .as_array()
        .expect("sandboxes should be an array")
        .iter()
        .map(|sandbox| sandbox["name"].as_str().expect("name should be a string"))
        .collect();
    assert_eq!(names, ["dev-a", "dev-b"]);
    let cursor = first["pagination"]["next"]
        .as_str()
        .expect("first page should have a next cursor")
        .to_string();

    let second = json_body(
        send(
            &app,
            "GET",
            &format!(
                "/v2/sandboxes?namePrefix=dev-&sortBy=name&sortOrder=asc&limit=2&cursor={}",
                percent_encode(&cursor)
            ),
            None,
        )
        .await,
    )
    .await;
    let names: Vec<&str> = second["sandboxes"]
        .as_array()
        .expect("sandboxes should be an array")
        .iter()
        .map(|sandbox| sandbox["name"].as_str().expect("name should be a string"))
        .collect();
    assert_eq!(names, ["dev-c"]);
    assert!(second["pagination"]["next"].is_null());
}

#[tokio::test]
async fn snapshot_outlives_sandbox_delete_until_snapshot_is_deleted() {
    let app = app();
    let created = create_named(&app, "snap-src", false).await;
    let session = session_id(&created);

    let snapshot = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{session}/snapshot"),
        None,
    )
    .await;
    assert_eq!(snapshot.status(), StatusCode::CREATED);
    let snapshot_id = json_body(snapshot).await["snapshot"]["id"]
        .as_str()
        .expect("snapshot id should be a string")
        .to_string();

    let deleted_sandbox = send(&app, "DELETE", "/v2/sandboxes/snap-src", None).await;
    assert_eq!(deleted_sandbox.status(), StatusCode::OK);

    let listed = json_body(send(&app, "GET", "/v2/sandboxes/snapshots", None).await).await;
    let ids: Vec<&str> = listed["snapshots"]
        .as_array()
        .expect("snapshots should be an array")
        .iter()
        .map(|snapshot| snapshot["id"].as_str().expect("id should be a string"))
        .collect();
    assert!(ids.contains(&snapshot_id.as_str()));

    let first_delete = send(
        &app,
        "DELETE",
        &format!("/v2/sandboxes/snapshots/{snapshot_id}"),
        None,
    )
    .await;
    assert_eq!(first_delete.status(), StatusCode::OK);

    let second_delete = send(
        &app,
        "DELETE",
        &format!("/v2/sandboxes/snapshots/{snapshot_id}"),
        None,
    )
    .await;
    assert_eq!(second_delete.status(), StatusCode::NOT_FOUND);
}

async fn list_snapshots(app: &Router, query: &str) -> (StatusCode, Value) {
    let response = send(app, "GET", &format!("/v2/sandboxes/snapshots{query}"), None).await;
    let status = response.status();
    (status, json_body(response).await)
}

fn snapshot_ids(body: &Value) -> Vec<&str> {
    body["snapshots"]
        .as_array()
        .expect("snapshots should be an array")
        .iter()
        .map(|snapshot| snapshot["id"].as_str().expect("id should be a string"))
        .collect()
}

#[tokio::test]
async fn snapshots_list_by_deleted_sandbox_name_until_snapshot_is_deleted() {
    let app = app();
    let created = create_named(&app, "snap-named", false).await;
    let sandbox_uuid = session_id(&created);

    let snapshot = send(
        &app,
        "POST",
        &format!("/v2/sandboxes/sessions/{sandbox_uuid}/snapshot"),
        None,
    )
    .await;
    assert_eq!(snapshot.status(), StatusCode::CREATED);
    let snapshot_id = json_body(snapshot).await["snapshot"]["id"]
        .as_str()
        .expect("snapshot id should be a string")
        .to_string();

    let (status, body) = list_snapshots(&app, &format!("?sandboxName={sandbox_uuid}")).await;
    assert_eq!(status, StatusCode::OK, "list by sandbox UUID");
    assert_eq!(snapshot_ids(&body), [snapshot_id.as_str()]);
    assert_eq!(body["snapshots"][0]["sourceSessionId"], json!(sandbox_uuid));
    assert_empty_snapshot_list(&app, "?sandboxName=never-existed").await;

    let deleted_sandbox = send(&app, "DELETE", "/v2/sandboxes/snap-named", None).await;
    assert_eq!(deleted_sandbox.status(), StatusCode::OK);

    for query in ["?sandboxName=snap-named", "?name=snap-named"] {
        let (status, body) = list_snapshots(&app, query).await;
        assert_eq!(status, StatusCode::OK, "list {query} after sandbox delete");
        assert!(
            snapshot_ids(&body).contains(&snapshot_id.as_str()),
            "{query} should contain {snapshot_id}"
        );
    }
    assert_empty_snapshot_list(&app, "?sandboxName=never-existed").await;

    let deleted_snapshot = send(
        &app,
        "DELETE",
        &format!("/v2/sandboxes/snapshots/{snapshot_id}"),
        None,
    )
    .await;
    assert_eq!(deleted_snapshot.status(), StatusCode::OK);

    for query in ["?sandboxName=snap-named", "?name=snap-named"] {
        assert_empty_snapshot_list(&app, query).await;
    }
}

async fn assert_empty_snapshot_list(app: &Router, query: &str) {
    let (status, body) = list_snapshots(app, query).await;
    assert_eq!(status, StatusCode::OK, "list {query}");
    assert_eq!(
        body,
        json!({ "snapshots": [], "pagination": { "count": 0, "next": null } })
    );
}
