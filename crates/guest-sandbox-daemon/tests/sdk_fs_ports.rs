//! Regression tests for SDK file read/write, sandbox route updates, and timeout updates.

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use flate2::{write::GzEncoder, Compression};
use guest_sandbox_core::{InMemorySandboxProvider, SandboxProvider, MAX_FILE_READ_BYTES};
use guest_sandbox_daemon::{api_router, DaemonState};
use serde_json::{json, Value};
use std::{io::Write, sync::Arc};
use tower::ServiceExt;

const RESPONSE_BODY_LIMIT: usize = 1024 * 1024;

fn app() -> Router {
    api_router(DaemonState::from_arc(Arc::new(
        InMemorySandboxProvider::new(),
    )))
}

fn json_request(method: &str, uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request should build")
}

fn empty_request(method: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("request should build")
}

fn gzip_tar_request(uri: &str, cwd: Option<&str>, archive: Vec<u8>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/gzip");
    if let Some(cwd) = cwd {
        builder = builder.header("x-cwd", cwd);
    }
    builder
        .body(Body::from(archive))
        .expect("request should build")
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone()
        .oneshot(request)
        .await
        .expect("router should respond")
}

async fn body_bytes(response: Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .expect("body should read")
        .to_vec()
}

async fn json_body(response: Response) -> Value {
    serde_json::from_slice(&body_bytes(response).await).expect("body should be JSON")
}

fn gzip_tar(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for (path, contents) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        let name = path.as_bytes();
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        header.set_cksum();
        archive
            .append(&header, contents.as_slice())
            .expect("tar entry should append");
    }
    let tar_bytes = archive.into_inner().expect("tar should finish");
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes).expect("gzip should write");
    encoder.finish().expect("gzip should finish")
}

async fn create_named(app: &Router, name: &str, ports: &[u16]) -> Value {
    let response = send(
        app,
        json_request(
            "POST",
            "/v2/sandboxes",
            &json!({ "name": name, "ports": ports }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED, "create {name}");
    json_body(response).await
}

/// Sends `PATCH /v2/sandboxes/{name}` with a JSON body.
async fn patch_sandbox(app: &Router, name: &str, body: &Value) -> Response {
    send(
        app,
        json_request("PATCH", &format!("/v2/sandboxes/{name}"), body),
    )
    .await
}

/// Reads the numeric `field` of every route, e.g. `port` or `target_port`.
fn ports(body: &Value, field: &str) -> Vec<u64> {
    body["routes"]
        .as_array()
        .expect("routes should be an array")
        .iter()
        .map(|route| {
            route[field]
                .as_u64()
                .unwrap_or_else(|| panic!("{field} should be a number"))
        })
        .collect()
}

async fn read_file(app: &Router, sandbox: &str, path: &str) -> Response {
    send(
        app,
        json_request(
            "POST",
            &format!("/v2/sandboxes/sessions/{sandbox}/fs/read"),
            &json!({ "path": path }),
        ),
    )
    .await
}

/// Writes one gzip tar of `entries` to `uri` and returns the response.
async fn write_tar(
    app: &Router,
    uri: &str,
    cwd: Option<&str>,
    entries: &[(&str, Vec<u8>)],
) -> Response {
    send(app, gzip_tar_request(uri, cwd, gzip_tar(entries))).await
}

#[tokio::test]
async fn fs_write_resolves_relative_entries_against_x_cwd_and_reads_back() {
    let app = app();
    let sandbox = create_named(&app, "cwd-box", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();

    let written = write_tar(
        &app,
        &format!("/v2/sandboxes/sessions/{session_id}/fs/write"),
        Some("/vercel/sandbox/app"),
        &[("notes/a.txt", b"hello from cwd".to_vec())],
    )
    .await;
    assert_eq!(written.status(), StatusCode::OK);

    let read = read_file(&app, session_id, "/vercel/sandbox/app/notes/a.txt").await;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(body_bytes(read).await, b"hello from cwd");
}

#[tokio::test]
async fn fs_write_rejects_invalid_cwd_and_defaults_to_root() {
    let app = app();
    let sandbox = create_named(&app, "cwd-validation", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();
    let uri = format!("/v2/sandboxes/sessions/{session_id}/fs/write");
    for cwd in ["relative", "/root/../escape", "/root\\..\\escape"] {
        let response = write_tar(&app, &uri, Some(cwd), &[("file", b"x".to_vec())]).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let response = write_tar(&app, &uri, None, &[("root.txt", b"root".to_vec())]).await;
    assert_eq!(response.status(), StatusCode::OK);
    let read = read_file(&app, session_id, "/root.txt").await;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(body_bytes(read).await, b"root");
}

#[tokio::test]
async fn fs_read_returns_binary_contents_as_raw_body() {
    let app = app();
    let sandbox = create_named(&app, "bin-box", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();
    let contents: Vec<u8> = vec![0x00, 0xff, 0x10, 0x80, b'A', 0x0d, 0x0a];
    write_tar(
        &app,
        &format!("/v2/sandboxes/sessions/{session_id}/fs/write"),
        None,
        &[("/data/blob.bin", contents.clone())],
    )
    .await;

    let read = read_file(&app, session_id, "/data/blob.bin").await;

    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(
        read.headers()
            .get(header::CONTENT_TYPE)
            .expect("content-type should be set"),
        "application/octet-stream"
    );
    assert_eq!(body_bytes(read).await, contents);
}

#[tokio::test]
async fn fs_read_missing_file_returns_not_found() {
    let app = app();
    let sandbox = create_named(&app, "missing-box", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();

    let read = read_file(&app, session_id, "/does/not/exist.txt").await;

    assert_eq!(read.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn fs_read_rejects_files_above_the_limit() {
    let app = app();
    let sandbox = create_named(&app, "large-box", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();
    let written = write_tar(
        &app,
        &format!("/v2/sandboxes/sessions/{session_id}/fs/write"),
        None,
        &[("large.bin", vec![b'x'; MAX_FILE_READ_BYTES + 1])],
    )
    .await;
    assert_eq!(written.status(), StatusCode::OK);
    let read = read_file(&app, session_id, "/large.bin").await;
    assert_eq!(read.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn fs_read_rejects_parent_directory_traversal() {
    let app = app();
    let sandbox = create_named(&app, "read-traverse-box", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();

    let read = read_file(&app, session_id, "/data/../../etc/passwd").await;

    assert_eq!(read.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(read).await["code"], json!("invalid_request"));
}

#[tokio::test]
async fn fs_write_rejects_parent_directory_traversal() {
    let app = app();
    let sandbox = create_named(&app, "traverse-box", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();

    let response = write_tar(
        &app,
        &format!("/v2/sandboxes/sessions/{session_id}/fs/write"),
        None,
        &[("../escape.txt", b"nope".to_vec())],
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["code"], json!("invalid_request"));
}

#[tokio::test]
async fn fs_write_to_missing_sandbox_returns_not_found() {
    let app = app();

    let response = write_tar(
        &app,
        "/v2/sandboxes/sessions/missing/fs/write",
        None,
        &[("a.txt", b"x".to_vec())],
    )
    .await;

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn created_sandbox_route_table_lists_requested_ports() {
    let app = app();

    let created = create_named(&app, "ports-box", &[7788, 8080]).await;

    assert_eq!(ports(&created, "port"), [7788, 8080]);
}

#[tokio::test]
async fn patch_adding_ports_returns_updated_route_table() {
    let app = app();
    create_named(&app, "add-box", &[]).await;

    let response = patch_sandbox(&app, "add-box", &json!({ "ports": [7788, 8080] })).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(ports(&json_body(response).await, "port"), [7788, 8080]);
}

#[tokio::test]
async fn patch_removing_ports_drops_them_from_route_table() {
    let app = app();
    create_named(&app, "remove-box", &[7788, 8080]).await;

    let response = patch_sandbox(&app, "remove-box", &json!({ "ports": [7788] })).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(ports(&json_body(response).await, "port"), [7788]);

    let readback =
        json_body(send(&app, empty_request("GET", "/v2/sandboxes/remove-box")).await).await;
    assert_eq!(ports(&readback, "port"), [7788]);
}

#[tokio::test]
async fn sandbox_routes_follow_port_updates() {
    let app = app();
    let created = create_named(&app, "routes-box", &[]).await;
    let session_id = created["session"]["id"].as_str().unwrap();

    let added_patch = patch_sandbox(&app, "routes-box", &json!({ "ports": [7788, 8080] })).await;
    assert_eq!(added_patch.status(), StatusCode::OK);
    let added = json_body(send(&app, empty_request("GET", "/v2/sandboxes/routes-box")).await).await;
    assert_eq!(ports(&added, "port"), [7788, 8080]);
    let added_session = json_body(
        send(
            &app,
            empty_request("GET", &format!("/v2/sandboxes/sessions/{session_id}")),
        )
        .await,
    )
    .await;
    assert_eq!(ports(&added_session, "port"), [7788, 8080]);

    let removed_patch = patch_sandbox(&app, "routes-box", &json!({ "ports": [7788] })).await;
    assert_eq!(removed_patch.status(), StatusCode::OK);
    let removed =
        json_body(send(&app, empty_request("GET", "/v2/sandboxes/routes-box")).await).await;
    assert_eq!(ports(&removed, "port"), [7788]);
}

#[tokio::test]
async fn patch_timeout_updates_sandbox_timeout() {
    let app = app();
    create_named(&app, "timeout-box", &[]).await;

    let response = patch_sandbox(&app, "timeout-box", &json!({ "timeout": 60000 })).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body(response).await["sandbox"]["timeout"],
        json!(60000)
    );

    let readback =
        json_body(send(&app, empty_request("GET", "/v2/sandboxes/timeout-box")).await).await;
    assert_eq!(readback["sandbox"]["timeout"], json!(60000));
}

#[tokio::test]
async fn patch_rejects_an_invalid_timeout_without_touching_ports() {
    let app = app();
    create_named(&app, "atomic-patch", &[7788]).await;

    let response = patch_sandbox(
        &app,
        "atomic-patch",
        &json!({ "ports": [8080], "timeout": 0 }),
    )
    .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["code"], json!("invalid_request"));

    let readback =
        json_body(send(&app, empty_request("GET", "/v2/sandboxes/atomic-patch")).await).await;
    assert_eq!(ports(&readback, "port"), [7788]);
}

#[tokio::test]
async fn patch_with_unsupported_network_policy_leaves_ports_and_timeout_unchanged() {
    let provider = InMemorySandboxProvider::new();
    let app = api_router(DaemonState::from_arc(Arc::new(provider.clone())));
    create_named(&app, "atomic-update", &[7788]).await;
    let timed = patch_sandbox(&app, "atomic-update", &json!({ "timeout": 60000 })).await;
    assert_eq!(timed.status(), StatusCode::OK);
    let sandbox_id = provider
        .resolve_sandbox_id("atomic-update")
        .await
        .expect("sandbox should resolve by name");
    let before_info = provider
        .get_sandbox(sandbox_id)
        .await
        .expect("sandbox should be readable");
    let before =
        json_body(send(&app, empty_request("GET", "/v2/sandboxes/atomic-update")).await).await;

    let response = patch_sandbox(
        &app,
        "atomic-update",
        &json!({
            "ports": [8080],
            "timeout": 120_000,
            "networkPolicy": { "mode": "deny-all" },
        }),
    )
    .await;

    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);

    let after_info = provider
        .get_sandbox(sandbox_id)
        .await
        .expect("sandbox should be readable");
    assert_eq!(after_info.timeout_ms, before_info.timeout_ms);
    assert_eq!(
        after_info.expires_at_unix_ms,
        before_info.expires_at_unix_ms
    );
    assert_eq!(before_info.timeout_ms, Some(60000));

    let after =
        json_body(send(&app, empty_request("GET", "/v2/sandboxes/atomic-update")).await).await;
    assert_eq!(ports(&after, "port"), ports(&before, "port"));
    assert_eq!(ports(&after, "port"), [7788]);
    assert_eq!(after["sandbox"]["timeout"], before["sandbox"]["timeout"]);
    assert_eq!(after["sandbox"]["timeout"], json!(60000));
}

#[tokio::test]
async fn fs_read_resolves_relative_paths_against_default_and_explicit_cwd() {
    let app = app();
    let sandbox = create_named(&app, "cwd-read-box", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();
    let written = write_tar(
        &app,
        &format!("/v2/sandboxes/sessions/{session_id}/fs/write"),
        Some("/vercel/sandbox/sub"),
        &[("note.txt", b"hello-cwd".to_vec())],
    )
    .await;
    assert_eq!(written.status(), StatusCode::OK);

    let via_default = read_file(&app, session_id, "sub/note.txt").await;
    assert_eq!(via_default.status(), StatusCode::OK);
    assert_eq!(body_bytes(via_default).await, b"hello-cwd");

    let via_explicit = send(
        &app,
        json_request(
            "POST",
            &format!("/v2/sandboxes/sessions/{session_id}/fs/read"),
            &json!({ "cwd": "/vercel/sandbox/sub", "path": "note.txt" }),
        ),
    )
    .await;
    assert_eq!(via_explicit.status(), StatusCode::OK);
    assert_eq!(body_bytes(via_explicit).await, b"hello-cwd");

    let bad_cwd = send(
        &app,
        json_request(
            "POST",
            &format!("/v2/sandboxes/sessions/{session_id}/fs/read"),
            &json!({ "cwd": "/vercel/../etc", "path": "passwd" }),
        ),
    )
    .await;
    assert_eq!(bad_cwd.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fs_write_rejects_archive_exceeding_entry_limit() {
    let app = app();
    let sandbox = create_named(&app, "bomb-box", &[]).await;
    let session_id = sandbox["session"]["id"].as_str().unwrap();
    let entries: Vec<(String, Vec<u8>)> = (0..4_097)
        .map(|i| (format!("empty-{i}.txt"), Vec::new()))
        .collect();
    let refs: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(name, data)| (name.as_str(), data.clone()))
        .collect();
    let response = write_tar(
        &app,
        &format!("/v2/sandboxes/sessions/{session_id}/fs/write"),
        Some("/work"),
        &refs,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
