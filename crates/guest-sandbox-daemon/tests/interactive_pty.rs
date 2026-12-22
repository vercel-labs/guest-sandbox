//! Integration tests for `GET /v1/local/sandboxes/{sandbox_id}/pty` WebSocket PTY relay.

use futures_util::{SinkExt, StreamExt};
use guest_sandbox_core::{
    CreateSandboxRequest, InMemorySandboxProvider, PtySessionStream, SandboxProvider,
    StartPtyRequest,
};
use guest_sandbox_daemon::{router, DaemonState};
use guest_sandbox_protocol::{read_pty_frame, write_pty_frame, PtyFrame};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::{header, HeaderValue, Request, StatusCode},
        Message,
    },
};

const TEST_TOKEN: &str = "test-pty-token";

async fn spawn_test_daemon(
    provider: InMemorySandboxProvider,
) -> (String, DaemonState, tokio::task::JoinHandle<()>) {
    let state = DaemonState::new(provider);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone(), TEST_TOKEN.to_string());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("ws://{addr}"), state, server)
}

fn ws_request(url: &str, token: Option<&str>, origin: Option<&str>) -> Request<()> {
    let mut req = url.into_client_request().unwrap();
    if let Some(token) = token {
        req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
    }
    if let Some(origin) = origin {
        req.headers_mut()
            .insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
    }
    req
}

#[tokio::test]
async fn interactive_ws_rejects_unauthenticated_and_origin_headers() {
    let provider = InMemorySandboxProvider::new();
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let (ws_base, _state, _server) = spawn_test_daemon(provider).await;
    let url = format!("{ws_base}/v1/local/sandboxes/{}/pty", sandbox.id);

    // Missing Bearer auth -> 401
    let err = connect_async(ws_request(&url, None, None))
        .await
        .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 error, got {other:?}"),
    }

    // Valid Bearer auth + Origin header -> 403
    let err = connect_async(ws_request(
        &url,
        Some(TEST_TOKEN),
        Some("https://evil.example"),
    ))
    .await
    .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        other => panic!("expected HTTP 403 error, got {other:?}"),
    }
}

#[tokio::test]
async fn interactive_ws_rejects_sudo_true_and_invalid_dimensions() {
    let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(|_, _| {
        let (a, _b) = tokio::io::duplex(1024);
        Ok(PtySessionStream::new(a))
    }));
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let (ws_base, _state, _server) = spawn_test_daemon(provider).await;
    let url = format!("{ws_base}/v1/local/sandboxes/{}/pty", sandbox.id);

    // sudo: true -> close with policy violation mentioning sudo_command
    let (mut ws, _) = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
        .await
        .unwrap();
    ws.send(Message::Text(r#"{"cols":80,"rows":24,"sudo":true}"#.into()))
        .await
        .unwrap();
    let msg = ws.next().await.unwrap().unwrap();
    match msg {
        Message::Close(Some(frame)) => {
            assert_eq!(u16::from(frame.code), 1008);
            assert!(
                frame.reason.contains("sudo_command"),
                "unexpected close reason: {}",
                frame.reason
            );
        }
        other => panic!("expected Close frame, got {other:?}"),
    }

    // cols: 0 -> close with protocol error
    let (mut ws, _) = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
        .await
        .unwrap();
    ws.send(Message::Text(r#"{"cols":0,"rows":24}"#.into()))
        .await
        .unwrap();
    let msg = ws.next().await.unwrap().unwrap();
    match msg {
        Message::Close(Some(frame)) => {
            assert_eq!(u16::from(frame.code), 1002);
        }
        other => panic!("expected Close frame, got {other:?}"),
    }

    // Unknown field -> denied by deny_unknown_fields
    let (mut ws, _) = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
        .await
        .unwrap();
    ws.send(Message::Text(
        r#"{"cols":80,"rows":24,"unexpectedField":1}"#.into(),
    ))
    .await
    .unwrap();
    let msg = ws.next().await.unwrap().unwrap();
    assert!(matches!(msg, Message::Close(Some(frame)) if u16::from(frame.code) == 1002));
}

#[tokio::test]
async fn interactive_ws_relays_bidirectional_io_resize_and_exit_code() {
    let observed_request: Arc<Mutex<Option<StartPtyRequest>>> = Arc::new(Mutex::new(None));
    let observed_resize: Arc<Mutex<Option<(u16, u16)>>> = Arc::new(Mutex::new(None));
    let observed_req_clone = Arc::clone(&observed_request);
    let observed_resize_clone = Arc::clone(&observed_resize);

    let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(move |_, req| {
        *observed_req_clone.lock().unwrap() = Some(req);
        let (daemon_side, guest_side) = tokio::io::duplex(4096);
        let resize_slot = Arc::clone(&observed_resize_clone);
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(guest_side);
            write_pty_frame(&mut writer, &PtyFrame::Data(b"welcome\r\n".to_vec()))
                .await
                .unwrap();

            while let Ok(Some(frame)) = read_pty_frame(&mut reader).await {
                match frame {
                    PtyFrame::Resize { cols, rows } => {
                        *resize_slot.lock().unwrap() = Some((cols, rows));
                    }
                    PtyFrame::Data(bytes) => {
                        let mut echoed = b"echo:".to_vec();
                        echoed.extend_from_slice(&bytes);
                        write_pty_frame(&mut writer, &PtyFrame::Data(echoed))
                            .await
                            .unwrap();
                        if bytes == b"bye\n" {
                            write_pty_frame(&mut writer, &PtyFrame::Exit(42))
                                .await
                                .unwrap();
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });
        Ok(PtySessionStream::new(daemon_side))
    }));

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let (ws_base, _state, _server) = spawn_test_daemon(provider).await;
    let url = format!("{ws_base}/v1/local/sandboxes/{}/pty", sandbox.id);

    let (mut ws, _) = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
        .await
        .unwrap();

    ws.send(Message::Text(
        r#"{"cmd":"/bin/sh","args":["-l"],"cwd":"/vercel/sandbox","env":{"FOO":"bar"},"cols":100,"rows":30,"term":"xterm-256color"}"#
            .into(),
    ))
    .await
    .unwrap();

    // First binary frame from daemon must be 0x02 Ready.
    let ready_msg = ws.next().await.unwrap().unwrap();
    let Message::Binary(ready_bytes) = ready_msg else {
        panic!("expected Binary Ready frame, got {ready_msg:?}");
    };
    assert_eq!(PtyFrame::decode(&ready_bytes).unwrap(), PtyFrame::Ready);

    // Next binary frame from guest: "welcome\r\n"
    let welcome_msg = ws.next().await.unwrap().unwrap();
    let Message::Binary(welcome_bytes) = welcome_msg else {
        panic!("expected Binary Data frame, got {welcome_msg:?}");
    };
    assert_eq!(
        PtyFrame::decode(&welcome_bytes).unwrap(),
        PtyFrame::Data(b"welcome\r\n".to_vec())
    );

    // Send resize + input
    ws.send(Message::Binary(
        PtyFrame::Resize {
            cols: 132,
            rows: 48,
        }
        .encode()
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    ws.send(Message::Binary(
        PtyFrame::Data(b"bye\n".to_vec()).encode().unwrap().into(),
    ))
    .await
    .unwrap();

    let echo_msg = ws.next().await.unwrap().unwrap();
    let Message::Binary(echo_bytes) = echo_msg else {
        panic!("expected Binary echo frame, got {echo_msg:?}");
    };
    assert_eq!(
        PtyFrame::decode(&echo_bytes).unwrap(),
        PtyFrame::Data(b"echo:bye\n".to_vec())
    );

    let exit_msg = ws.next().await.unwrap().unwrap();
    let Message::Binary(exit_bytes) = exit_msg else {
        panic!("expected Binary Exit frame, got {exit_msg:?}");
    };
    assert_eq!(PtyFrame::decode(&exit_bytes).unwrap(), PtyFrame::Exit(42));

    assert_eq!(*observed_resize.lock().unwrap(), Some((132, 48)));
    let req = observed_request.lock().unwrap().clone().unwrap();
    assert_eq!(req.cmd.as_deref(), Some("/bin/sh"));
    assert_eq!(req.env.get("FOO").map(String::as_str), Some("bar"));
}

#[tokio::test]
async fn interactive_ws_rejects_invalid_binary_frame_and_tears_down_on_shutdown() {
    let guest_saw_eof = Arc::new(tokio::sync::Notify::new());
    let guest_saw_eof_clone = Arc::clone(&guest_saw_eof);

    let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(move |_, _| {
        let (daemon_side, guest_side) = tokio::io::duplex(1024);
        let notify = Arc::clone(&guest_saw_eof_clone);
        tokio::spawn(async move {
            let (mut reader, _writer) = tokio::io::split(guest_side);
            while let Ok(Some(_)) = read_pty_frame(&mut reader).await {}
            notify.notify_one();
        });
        Ok(PtySessionStream::new(daemon_side))
    }));

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let (ws_base, state, _server) = spawn_test_daemon(provider).await;
    let url = format!("{ws_base}/v1/local/sandboxes/{}/pty", sandbox.id);

    // 1. Unknown opcode closes the session with 1002 and drops the guest stream.
    let (mut ws, _) = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
        .await
        .unwrap();
    ws.send(Message::Text(r#"{"cols":80,"rows":24}"#.into()))
        .await
        .unwrap();
    let _ready = ws.next().await.unwrap().unwrap();
    ws.send(Message::Binary(vec![0x99].into())).await.unwrap();
    let closed = ws.next().await.unwrap().unwrap();
    assert!(matches!(closed, Message::Close(Some(frame)) if u16::from(frame.code) == 1002));
    tokio::time::timeout(std::time::Duration::from_secs(2), guest_saw_eof.notified())
        .await
        .expect("guest PTY stream must observe EOF after invalid binary frame");

    // 2. Daemon shutdown cancellation tears down active WS session with 1001 Going Away.
    let (mut ws2, _) = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
        .await
        .unwrap();
    ws2.send(Message::Text(r#"{"cols":80,"rows":24}"#.into()))
        .await
        .unwrap();
    let _ready = ws2.next().await.unwrap().unwrap();
    state.cancel_shutdown_token();
    let closed2 = ws2.next().await.unwrap().unwrap();
    assert!(matches!(closed2, Message::Close(Some(frame)) if u16::from(frame.code) == 1001));
}

#[tokio::test]
async fn interactive_ws_pre_upgrade_checks_and_ping_during_handshake() {
    let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(|_, _| {
        let (daemon_side, _guest_side) = tokio::io::duplex(1024);
        Ok(PtySessionStream::new(daemon_side))
    }));
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            name: Some("named-pty-box".to_string()),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let (ws_base, _state, _server) = spawn_test_daemon(provider.clone()).await;

    // Sandbox name lookup works on `/v1/local/sandboxes/{name}/pty`.
    let named_url = format!("{ws_base}/v1/local/sandboxes/named-pty-box/pty");
    let (mut ws, _) = connect_async(ws_request(&named_url, Some(TEST_TOKEN), None))
        .await
        .unwrap();

    // Ping before JSON start frame replies with Pong and keeps waiting for start frame.
    ws.send(Message::Ping(b"hi".to_vec().into())).await.unwrap();
    let pong = ws.next().await.unwrap().unwrap();
    assert!(matches!(pong, Message::Pong(p) if p.as_ref() == b"hi"));

    ws.send(Message::Text(r#"{"cols":80,"rows":24}"#.into()))
        .await
        .unwrap();
    let ready = ws.next().await.unwrap().unwrap();
    let Message::Binary(ready_bytes) = ready else {
        panic!("expected Ready frame, got {ready:?}");
    };
    assert_eq!(PtyFrame::decode(&ready_bytes).unwrap(), PtyFrame::Ready);
    drop(ws);

    // Stopped sandbox is rejected BEFORE WebSocket upgrade with HTTP 409 Conflict.
    provider.stop_sandbox(sandbox.id).await.unwrap();
    let err = connect_async(ws_request(&named_url, Some(TEST_TOKEN), None))
        .await
        .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::CONFLICT);
        }
        other => panic!("expected HTTP 409 for stopped sandbox, got {other:?}"),
    }
}

#[tokio::test]
async fn interactive_ws_enforces_concurrent_session_cap() {
    let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(|_, _| {
        let (daemon_side, guest_side) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let (mut reader, _writer) = tokio::io::split(guest_side);
            while let Ok(Some(_)) = read_pty_frame(&mut reader).await {}
        });
        Ok(PtySessionStream::new(daemon_side))
    }));
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let (ws_base, _state, _server) = spawn_test_daemon(provider).await;
    let url = format!("{ws_base}/v1/local/sandboxes/{}/pty", sandbox.id);

    let mut open_sockets = Vec::new();
    for _ in 0..16 {
        let (mut ws, _) = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
            .await
            .unwrap();
        ws.send(Message::Text(r#"{"cols":80,"rows":24}"#.into()))
            .await
            .unwrap();
        let _ready = ws.next().await.unwrap().unwrap();
        open_sockets.push(ws);
    }

    // 17th concurrent session is rejected before upgrade with HTTP 429 Too Many Requests.
    let err = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
        .await
        .unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        }
        other => panic!("expected HTTP 429 when PTY cap reached, got {other:?}"),
    }
    drop(open_sockets);
}

#[tokio::test]
async fn interactive_ws_merges_create_env_under_scb_and_explicit_pty_env() {
    let seen_env: Arc<Mutex<Option<std::collections::BTreeMap<String, String>>>> =
        Arc::new(Mutex::new(None));
    let seen_env_clone = Arc::clone(&seen_env);
    let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(
        move |_sandbox_id, req: StartPtyRequest| {
            *seen_env_clone.lock().unwrap() = Some(req.env);
            let (daemon_side, guest_side) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let (mut reader, _writer) = tokio::io::split(guest_side);
                while let Ok(Some(_)) = read_pty_frame(&mut reader).await {}
            });
            Ok(PtySessionStream::new(daemon_side))
        },
    ));
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            env: std::collections::BTreeMap::from([
                ("CREATE_ONLY".to_string(), "from-create".to_string()),
                ("SCB_WINS".to_string(), "from-create".to_string()),
                ("PTY_WINS".to_string(), "from-create".to_string()),
            ]),
            ..CreateSandboxRequest::default()
        })
        .await
        .unwrap();
    let (ws_base, state, _server) = spawn_test_daemon(provider).await;

    // Seed an SCB grant for the sandbox's active session via the daemon router.
    let put_req = axum::http::Request::builder()
        .method("PUT")
        .uri(format!(
            "/v1/local/sessions/{}/grants",
            sandbox.current_session_id
        ))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            serde_json::json!({
                "grants": [{
                    "spec_version": "0.1",
                    "grant_id": "g-pty-precedence",
                    "expires_at": "2099-01-01T00:00:00Z",
                    "mode": "placeholder",
                    "profile": {
                        "spec_version": "0.1",
                        "id": "profile-pty-precedence",
                        "credentials": [{
                            "id": "tok",
                            "env": ["SCB_WINS", "PTY_WINS"],
                            "files": [],
                            "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                        }],
                        "endpoints": [{
                            "host": "api.example.com",
                            "port": 443,
                            "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/**"] }]
                        }]
                    },
                    "bindings": {
                        "tok": {
                            "placeholder": "scb_ph_v1_ptyplaceholder0123456789",
                            "secret": { "kind": "inline", "value": "real-pty-secret" }
                        }
                    }
                }]
            })
            .to_string(),
        ))
        .unwrap();
    let put_resp = tower::ServiceExt::oneshot(router(state, TEST_TOKEN.to_string()), put_req)
        .await
        .unwrap();
    assert_eq!(put_resp.status(), axum::http::StatusCode::OK);

    let url = format!(
        "{ws_base}/v1/local/sessions/{}/pty",
        sandbox.current_session_id
    );
    let (mut ws, _) = connect_async(ws_request(&url, Some(TEST_TOKEN), None))
        .await
        .unwrap();
    ws.send(Message::Text(
        serde_json::json!({
            "cols": 80,
            "rows": 24,
            "env": {
                "PTY_WINS": "from-pty",
                "PTY_ONLY": "pty-only"
            }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let ready = ws.next().await.unwrap().unwrap();
    let Message::Binary(ready_bytes) = ready else {
        panic!("expected Ready frame, got {ready:?}");
    };
    assert_eq!(PtyFrame::decode(&ready_bytes).unwrap(), PtyFrame::Ready);

    let captured = seen_env.lock().unwrap().clone().expect("PTY env recorded");
    assert_eq!(
        captured.get("CREATE_ONLY").map(String::as_str),
        Some("from-create")
    );
    assert_eq!(
        captured.get("SCB_WINS").map(String::as_str),
        Some("scb_ph_v1_ptyplaceholder0123456789")
    );
    assert_eq!(
        captured.get("PTY_WINS").map(String::as_str),
        Some("from-pty")
    );
    assert_eq!(
        captured.get("PTY_ONLY").map(String::as_str),
        Some("pty-only")
    );
}
