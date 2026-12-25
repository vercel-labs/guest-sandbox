//! End-to-end integration tests for RFC 0017 Phase 2 session-scoped bearer tokens
//! (`owner`, `exec`, `read`).

#![allow(clippy::too_many_lines)]

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use futures_util::{SinkExt, StreamExt};
use guest_sandbox_core::{
    CreateSandboxRequest, InMemorySandboxProvider, PtySessionStream, SandboxProvider,
};
use guest_sandbox_daemon::{router, DaemonState};
use guest_sandbox_protocol::{read_pty_frame, write_pty_frame, PtyFrame};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};
use tower::ServiceExt;

const ADMIN_TOKEN: &str = "admin-daemon-secret-token";

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(json_body) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json_body.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn session_token_roles_enforce_owner_exec_and_read_boundaries() {
    let provider = InMemorySandboxProvider::new();
    let sbx1 = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("tok-one".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let sbx2 = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("tok-two".to_string()),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let sid1 = sbx1.current_session_id.to_string();
    let sid2 = sbx2.current_session_id.to_string();

    let state = DaemonState::new(provider);
    let app = router(state, ADMIN_TOKEN.to_string());

    // 0. /capabilities advertises sessionTokens metadata.
    let (status, caps) =
        send_req(&app, Method::GET, "/capabilities", Some(ADMIN_TOKEN), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        caps["credentialBroker"]["sessionTokens"]["sessionEndpoint"],
        "/v1/local/sessions/{sessionId}/tokens"
    );
    assert_eq!(
        caps["credentialBroker"]["sessionTokens"]["roles"],
        json!(["owner", "exec", "read"])
    );

    // 1. Admin mints an owner token for session 1; secret is returned once and hidden on GET.
    let (status, owner_minted) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid1}/tokens"),
        Some(ADMIN_TOKEN),
        Some(json!({ "role": "owner", "label": "orchestrator" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let owner_token = owner_minted["token"].as_str().unwrap().to_owned();
    let owner_token_id = owner_minted["tokenId"].as_str().unwrap().to_owned();
    assert!(owner_token.starts_with("gs_ses_"));
    assert_eq!(owner_minted["role"], "owner");
    assert_eq!(owner_minted["label"], "orchestrator");

    let (status, list_resp) = send_req(
        &app,
        Method::GET,
        &format!("/v1/local/sessions/{sid1}/tokens"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_resp["tokens"].as_array().unwrap().len(), 1);
    assert!(
        list_resp["tokens"][0].get("token").is_none(),
        "GET /tokens must never echo raw token secrets"
    );

    // 2. Owner token can delegate attenuated exec and read tokens, but CANNOT mint another owner.
    let (status, _) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid1}/tokens"),
        Some(&owner_token),
        Some(json!({ "role": "owner" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, exec_minted) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid1}/tokens"),
        Some(&owner_token),
        Some(json!({ "role": "exec", "label": "worker" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let exec_token = exec_minted["token"].as_str().unwrap().to_owned();
    let exec_token_id = exec_minted["tokenId"].as_str().unwrap().to_owned();

    let (status, read_minted) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid1}/tokens"),
        Some(&owner_token),
        Some(json!({ "role": "read", "label": "observer" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let read_token = read_minted["token"].as_str().unwrap().to_owned();
    let read_token_id = read_minted["tokenId"].as_str().unwrap().to_owned();

    // 3. Exec token can run commands, write/mkdir/read files, and check health/capabilities,
    //    but is rejected with 403 on control-plane routes, other sessions, and daemon-level routes.
    let (status, _) = send_req(&app, Method::GET, "/health", Some(&exec_token), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_req(&app, Method::GET, "/capabilities", Some(&exec_token), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_req(
        &app,
        Method::POST,
        &format!("/v2/sandboxes/sessions/{sid1}/fs/mkdir"),
        Some(&exec_token),
        Some(json!({ "path": "/vercel/sandbox/sub" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, cmd_resp) = send_req(
        &app,
        Method::POST,
        &format!("/v2/sandboxes/sessions/{sid1}/cmd"),
        Some(&exec_token),
        Some(json!({ "command": "echo", "args": ["hello"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cmd_resp}");
    let cmd_id = cmd_resp["command"]["id"].as_str().unwrap().to_owned();

    for (case, method, uri, body) in [
        (
            "list sandboxes",
            Method::GET,
            "/v2/sandboxes".to_string(),
            None,
        ),
        (
            "create sandbox",
            Method::POST,
            "/v2/sandboxes".to_string(),
            Some(json!({})),
        ),
        (
            "local shutdown",
            Method::POST,
            "/v1/local/shutdown".to_string(),
            None,
        ),
        (
            "other session get",
            Method::GET,
            format!("/v2/sandboxes/sessions/{sid2}"),
            None,
        ),
        (
            "list grants",
            Method::GET,
            format!("/v1/local/sessions/{sid1}/grants"),
            None,
        ),
        (
            "put grants",
            Method::PUT,
            format!("/v1/local/sessions/{sid1}/grants"),
            Some(json!([])),
        ),
        (
            "list tokens",
            Method::GET,
            format!("/v1/local/sessions/{sid1}/tokens"),
            None,
        ),
        (
            "create token",
            Method::POST,
            format!("/v1/local/sessions/{sid1}/tokens"),
            Some(json!({ "role": "read" })),
        ),
        (
            "stop session",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/stop"),
            None,
        ),
        (
            "snapshot session",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/snapshot"),
            Some(json!({})),
        ),
        (
            "extend timeout",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/extend-timeout"),
            Some(json!({ "duration": 60_000 })),
        ),
        (
            "network policy",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/network-policy"),
            Some(json!({ "mode": "deny-all" })),
        ),
        (
            "list services",
            Method::GET,
            format!("/v2/sandboxes/sessions/{sid1}/services"),
            None,
        ),
        (
            "sandbox grants alias",
            Method::GET,
            "/v1/local/sandboxes/tok-one/grants".to_string(),
            None,
        ),
    ] {
        let (status, _) = send_req(&app, method.clone(), &uri, Some(&exec_token), body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "exec token must be forbidden on {case} ({method})"
        );
    }

    // 4. Read token can inspect session, commands, logs, and read files,
    //    but is rejected with 403 on all exec and control-plane routes.
    let (status, _) = send_req(
        &app,
        Method::GET,
        &format!("/v2/sandboxes/sessions/{sid1}"),
        Some(&read_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_req(
        &app,
        Method::GET,
        &format!("/v2/sandboxes/sessions/{sid1}/cmd/{cmd_id}"),
        Some(&read_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_req(
        &app,
        Method::GET,
        &format!("/v2/sandboxes/sessions/{sid1}/cmd/{cmd_id}/logs"),
        Some(&read_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_req(
        &app,
        Method::POST,
        &format!("/v2/sandboxes/sessions/{sid1}/fs/read"),
        Some(&read_token),
        Some(json!({ "path": "/nonexistent" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for (case, method, uri, body) in [
        (
            "run cmd",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/cmd"),
            Some(json!({ "command": "echo" })),
        ),
        (
            "kill cmd",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/cmd/{cmd_id}/kill"),
            Some(json!({ "signal": 9 })),
        ),
        (
            "fs mkdir",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/fs/mkdir"),
            Some(json!({ "path": "/vercel/sandbox/denied" })),
        ),
        (
            "fs write",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/fs/write"),
            None,
        ),
        (
            "pty ws",
            Method::GET,
            format!("/v1/local/sessions/{sid1}/pty"),
            None,
        ),
        (
            "other session get",
            Method::GET,
            format!("/v2/sandboxes/sessions/{sid2}"),
            None,
        ),
        (
            "stop session",
            Method::POST,
            format!("/v2/sandboxes/sessions/{sid1}/stop"),
            None,
        ),
    ] {
        let (status, _) = send_req(&app, method.clone(), &uri, Some(&read_token), body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "read token must be forbidden on {case} ({method})"
        );
    }

    // 5. Owner token can access its own session's control-plane routes (services, snapshot,
    //    extend-timeout, grants, tokens) and revoke exec/read tokens, but cannot revoke owner
    //    tokens or touch other sessions / daemon-level routes.
    let (status, _) = send_req(
        &app,
        Method::GET,
        &format!("/v2/sandboxes/sessions/{sid1}/services"),
        Some(&owner_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_req(
        &app,
        Method::POST,
        &format!("/v2/sandboxes/sessions/{sid1}/extend-timeout"),
        Some(&owner_token),
        Some(json!({ "duration": 60_000 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_req(
        &app,
        Method::POST,
        &format!("/v2/sandboxes/sessions/{sid1}/snapshot"),
        Some(&owner_token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Owner can read services, but cross-sandbox POST /services requires daemon admin.
    let (status, _) = send_req(
        &app,
        Method::POST,
        &format!("/v2/sandboxes/sessions/{sid1}/services"),
        Some(&owner_token),
        Some(json!({
            "services": [{
                "host": "other.internal",
                "targetSandbox": "tok-two",
                "targetPort": 3000
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Owner cannot submit external host secret refs (`env://`, `op://`) on PUT /grants,
    // while inline credentials they already possess pass the authorization check.
    let ref_grant = json!([{
        "spec_version": "0.1",
        "grant_id": "gr-host-ref",
        "mode": "placeholder",
        "expires_at": "2030-01-01T00:00:00Z",
        "profile": {
            "spec_version": "0.1",
            "id": "attacker",
            "credentials": [{
                "id": "tok",
                "placements": [{ "kind": "authorization", "scheme": "bearer" }]
            }],
            "endpoints": [{ "host": "attacker.example.test", "port": 443 }]
        },
        "bindings": {
            "tok": { "secret": { "kind": "ref", "uri": "env://SECRET_HOST_KEY" } }
        }
    }]);
    let (status, ref_err) = send_req(
        &app,
        Method::PUT,
        &format!("/v1/local/sessions/{sid1}/grants"),
        Some(&owner_token),
        Some(ref_grant),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{ref_err}");

    let inline_grant = json!([{
        "spec_version": "0.1",
        "grant_id": "gr-inline",
        "mode": "placeholder",
        "expires_at": "2030-01-01T00:00:00Z",
        "profile": {
            "spec_version": "0.1",
            "id": "inline-prof",
            "credentials": [{
                "id": "tok",
                "placements": [{ "kind": "authorization", "scheme": "bearer" }]
            }],
            "endpoints": [{ "host": "api.example.test", "port": 443 }]
        },
        "bindings": {
            "tok": { "secret": { "kind": "inline", "value": "caller-supplied-secret" } }
        }
    }]);
    let (status, inline_resp) = send_req(
        &app,
        Method::PUT,
        &format!("/v1/local/sessions/{sid1}/grants"),
        Some(&owner_token),
        Some(inline_grant),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inline_resp}");
    assert_eq!(inline_resp["grants"][0]["grant_id"], "gr-inline");

    // Owner cannot revoke an owner token or access daemon/other-session routes.
    let (status, _) = send_req(
        &app,
        Method::DELETE,
        &format!("/v1/local/sessions/{sid1}/tokens/{owner_token_id}"),
        Some(&owner_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_req(
        &app,
        Method::POST,
        "/v1/local/shutdown",
        Some(&owner_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_req(&app, Method::GET, "/v2/sandboxes", Some(&owner_token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_req(
        &app,
        Method::GET,
        &format!("/v2/sandboxes/sessions/{sid2}"),
        Some(&owner_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Owner can revoke its delegated read token immediately.
    let (status, revoke_resp) = send_req(
        &app,
        Method::DELETE,
        &format!("/v1/local/sessions/{sid1}/tokens/{read_token_id}"),
        Some(&owner_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoke_resp["revoked"], true);
    let (status, _) = send_req(&app, Method::GET, "/health", Some(&read_token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Admin revoking the owner token cascade-revokes its delegated exec child token too.
    let (status, cascade_resp) = send_req(
        &app,
        Method::DELETE,
        &format!("/v1/local/sessions/{sid1}/tokens/{owner_token_id}"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cascade_resp["revoked"], true);
    assert!(
        cascade_resp["tokens"].as_array().unwrap().is_empty(),
        "cascade revocation should remove delegated child token {exec_token_id}: {cascade_resp}"
    );
    let (status, _) = send_req(&app, Method::GET, "/health", Some(&owner_token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send_req(&app, Method::GET, "/health", Some(&exec_token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_tokens_enforce_ttl_delegation_cap_and_session_lifecycle_invalidation() {
    let provider = InMemorySandboxProvider::new();
    let sbx = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("tok-lifecycle".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let sid = sbx.current_session_id.to_string();
    let state = DaemonState::new(provider.clone());
    let app = router(state, ADMIN_TOKEN.to_string());

    // 1. Expiring owner token caps delegated child token TTL and rejects longer TTLs.
    let (status, owner_minted) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid}/tokens"),
        Some(ADMIN_TOKEN),
        Some(json!({ "role": "owner", "expiresInMs": 5_000 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let owner_token = owner_minted["token"].as_str().unwrap().to_owned();
    let owner_exp = owner_minted["expiresAt"].as_u64().unwrap();

    // Child requesting longer TTL than parent -> 400 Bad Request.
    let (status, _) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid}/tokens"),
        Some(&owner_token),
        Some(json!({ "role": "exec", "expiresInMs": 60_000 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Child omitting expiresInMs inherits parent expiresAt.
    let (status, inherited_child) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid}/tokens"),
        Some(&owner_token),
        Some(json!({ "role": "read" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(inherited_child["expiresAt"].as_u64(), Some(owner_exp));

    // 2. Short TTL token expires cleanly to 401.
    let (status, short_minted) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid}/tokens"),
        Some(ADMIN_TOKEN),
        Some(json!({ "role": "read", "expiresInMs": 40 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let short_token = short_minted["token"].as_str().unwrap().to_owned();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (status, _) = send_req(&app, Method::GET, "/health", Some(&short_token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. Stopping the session invalidates active tokens immediately and rejects new minting with 410.
    let (status, _) = send_req(
        &app,
        Method::POST,
        &format!("/v2/sandboxes/sessions/{sid}/stop"),
        Some(&owner_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_req(&app, Method::GET, "/health", Some(&owner_token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, err_body) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid}/tokens"),
        Some(ADMIN_TOKEN),
        Some(json!({ "role": "exec" })),
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{err_body}");

    // 4. Out-of-band provider state transition (e.g. spontaneous VM stop/crash without calling
    //    DaemonState::stop_session) still invalidates tokens structurally inside `authorize`.
    let oob_sbx = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("tok-oob".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let oob_sid = oob_sbx.current_session_id.to_string();
    let (status, oob_minted) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{oob_sid}/tokens"),
        Some(ADMIN_TOKEN),
        Some(json!({ "role": "exec" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let oob_token = oob_minted["token"].as_str().unwrap().to_owned();

    // Mutate provider directly (bypassing DaemonState::stop_sandbox) and resume into a new session.
    provider.stop_sandbox(oob_sbx.id).await.unwrap();
    let (status, _) = send_req(&app, Method::GET, "/health", Some(&oob_token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let resumed = provider.resume_sandbox(oob_sbx.id).await.unwrap();
    assert_ne!(resumed.current_session_id, oob_sbx.current_session_id);
    // Token bound to the retired session stays rejected even after sandbox resumes.
    let (status, _) = send_req(&app, Method::GET, "/health", Some(&oob_token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoking_exec_session_token_closes_live_pty_websocket() {
    let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(|_, _| {
        let (daemon_side, guest_side) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(guest_side);
            let _ = write_pty_frame(&mut w, &PtyFrame::Data(b"ready$ ".to_vec())).await;
            while let Ok(Some(_)) = read_pty_frame(&mut r).await {}
        });
        Ok(PtySessionStream::new(daemon_side))
    }));
    let sbx = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let sid = sbx.current_session_id.to_string();

    let state = DaemonState::new(provider);
    let app = router(state, ADMIN_TOKEN.to_string());

    let (status, minted) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid}/tokens"),
        Some(ADMIN_TOKEN),
        Some(json!({ "role": "exec" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let exec_token = minted["token"].as_str().unwrap().to_owned();
    let exec_token_id = minted["tokenId"].as_str().unwrap().to_owned();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_app = app.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, server_app).await.unwrap();
    });

    let ws_url = format!("ws://{addr}/v1/local/sessions/{sid}/pty");
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {exec_token}").parse().unwrap(),
    );
    let (mut ws, _) = connect_async(req).await.expect("exec token connects PTY");
    ws.send(Message::Text(
        json!({ "cols": 80, "rows": 24 }).to_string().into(),
    ))
    .await
    .unwrap();

    // Expect Ready frame followed by initial guest prompt.
    let first = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(ready_bytes) = first else {
        panic!("expected binary Ready frame, got {first:?}");
    };
    assert_eq!(PtyFrame::decode(&ready_bytes).unwrap(), PtyFrame::Ready);

    let second = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(data_bytes) = second else {
        panic!("expected binary Data frame, got {second:?}");
    };
    assert_eq!(
        PtyFrame::decode(&data_bytes).unwrap(),
        PtyFrame::Data(b"ready$ ".to_vec())
    );

    // Revoke the exec token while the PTY session is open -> WebSocket closes with 1008.
    let (status, _) = send_req(
        &app,
        Method::DELETE,
        &format!("/v1/local/sessions/{sid}/tokens/{exec_token_id}"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let close_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("PTY WebSocket must close promptly after token revocation")
        .expect("stream item")
        .expect("ws frame");
    match close_msg {
        Message::Close(Some(frame)) => {
            assert_eq!(u16::from(frame.code), 1008);
            assert!(
                frame.reason.contains("revoked"),
                "unexpected close reason: {}",
                frame.reason
            );
        }
        other => panic!("expected Close(1008) after token revocation, got {other:?}"),
    }

    server.abort();
}

#[tokio::test]
async fn in_flight_delegation_fails_when_parent_owner_token_is_revoked_before_body_completes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let provider = InMemorySandboxProvider::new();
    let sbx = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let sid = sbx.current_session_id.to_string();
    let state = DaemonState::new(provider);
    let app = router(state, ADMIN_TOKEN.to_string());

    let (status, minted) = send_req(
        &app,
        Method::POST,
        &format!("/v1/local/sessions/{sid}/tokens"),
        Some(ADMIN_TOKEN),
        Some(json!({ "role": "owner" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let owner_token = minted["token"].as_str().unwrap().to_owned();
    let owner_token_id = minted["tokenId"].as_str().unwrap().to_owned();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_app = app.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, server_app).await.unwrap();
    });

    // 1. Send authenticated POST headers and partial body so `authorize` succeeds and
    //    `create_session_token` pauses awaiting the remaining JSON body bytes.
    let body = r#"{"role":"exec","label":"raced-child"}"#;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let headers = format!(
        "POST /v1/local/sessions/{sid}/tokens HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {owner_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await.unwrap();
    stream.write_all(&body.as_bytes()[..8]).await.unwrap();
    stream.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Admin revokes the parent owner token while the delegation request is paused in-flight.
    let (status, revoke_resp) = send_req(
        &app,
        Method::DELETE,
        &format!("/v1/local/sessions/{sid}/tokens/{owner_token_id}"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoke_resp["revoked"], true);

    // 3. Complete the paused request body -> must be rejected with 401 and mint no child token.
    stream.write_all(&body.as_bytes()[8..]).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw_resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut raw_resp))
        .await
        .expect("delegation response")
        .unwrap();
    let resp_text = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 401"),
        "expected 401 when parent owner was revoked in-flight, got: {resp_text}"
    );

    let (status, list_after) = send_req(
        &app,
        Method::GET,
        &format!("/v1/local/sessions/{sid}/tokens"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        list_after["tokens"].as_array().unwrap().is_empty(),
        "no child token may be minted after parent revocation: {list_after}"
    );

    server.abort();
}
