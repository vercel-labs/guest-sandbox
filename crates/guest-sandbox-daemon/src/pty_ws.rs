//! Interactive PTY WebSocket endpoints (`GET /v1/local/sessions/{session_id}/pty`
//! and backward-compatible `GET /v1/local/sandboxes/{sandbox_id}/pty`).

use crate::{
    session::{ActiveSessionGuard, PinnedSession, SessionTarget},
    tokens::{now_unix_ms, AuthPrincipal},
    DaemonError, DaemonState,
};
use axum::{
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        Extension, Path, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use guest_sandbox_core::{SandboxError, SandboxStatus, StartPtyRequest};
use guest_sandbox_protocol::{read_pty_frame, validate_pty_dimensions, write_pty_frame, PtyFrame};
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;

const PTY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const PTY_MAX_HANDSHAKE_BYTES: usize = 64 * 1024;
const WS_CLOSE_PROTOCOL_ERROR: u16 = 1002;
const WS_CLOSE_POLICY_VIOLATION: u16 = 1008;
const WS_CLOSE_INTERNAL_ERROR: u16 = 1011;
const WS_CLOSE_GOING_AWAY: u16 = 1001;

/// Add local interactive PTY WebSocket routes to the daemon router.
pub(crate) fn add_routes(router: Router<DaemonState>) -> Router<DaemonState> {
    router
        .route(
            "/v1/local/sessions/{session_id}/pty",
            get(local_session_pty_ws),
        )
        .route("/v1/local/sandboxes/{sandbox_id}/pty", get(local_pty_ws))
}

/// Typed initial JSON text frame sent by the client immediately after WebSocket upgrade.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InteractiveStartFrame {
    #[serde(default)]
    cmd: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    cols: u16,
    rows: u16,
    #[serde(default)]
    term: Option<String>,
    #[serde(default)]
    sudo: Option<bool>,
}

/// Handle `GET /v1/local/sessions/{session_id}/pty` WebSocket upgrades (strict session fencing).
async fn local_session_pty_ws(
    State(state): State<DaemonState>,
    Path(session_ref): Path<String>,
    principal: Option<Extension<AuthPrincipal>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, DaemonError> {
    let token_revocation = principal.and_then(|Extension(p)| p.session_revocation());
    upgrade_pty_ws(state, headers, ws, &session_ref, true, token_revocation).await
}

/// Handle `GET /v1/local/sandboxes/{sandbox_id}/pty` WebSocket upgrades.
async fn local_pty_ws(
    State(state): State<DaemonState>,
    Path(sandbox_ref): Path<String>,
    principal: Option<Extension<AuthPrincipal>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, DaemonError> {
    let token_revocation = principal.and_then(|Extension(p)| p.session_revocation());
    upgrade_pty_ws(state, headers, ws, &sandbox_ref, false, token_revocation).await
}

async fn upgrade_pty_ws(
    state: DaemonState,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    target_ref: &str,
    strict_session: bool,
    token_revocation: Option<(CancellationToken, Option<u64>)>,
) -> Result<Response, DaemonError> {
    if headers.contains_key(header::ORIGIN) {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": "forbidden",
                "message": "cross-site WebSocket upgrade with Origin header is not allowed",
                "error": {
                    "code": "forbidden",
                    "message": "cross-site WebSocket upgrade with Origin header is not allowed",
                },
            })),
        )
            .into_response());
    }

    if state.shutdown_token.is_cancelled() {
        return Err(SandboxError::conflict("daemon is shutting down").into());
    }

    let target = if strict_session {
        SessionTarget::resolve_pinned(&state, target_ref).await?
    } else {
        SessionTarget::resolve_alias(&state, target_ref).await?
    };
    let sandbox = state.provider.get_sandbox(target.sandbox_id()).await?;
    let pinned = target.verify_current(&sandbox)?;
    if sandbox.status != SandboxStatus::Running {
        if target.is_pinned() && sandbox.status == SandboxStatus::Stopped {
            return Err(SandboxError::sandbox_stopped(pinned.sandbox_id).into());
        }
        return Err(SandboxError::conflict(format!(
            "sandbox {} is not running (status: {:?})",
            pinned.sandbox_id, sandbox.status
        ))
        .into());
    }
    state.provider.check_pty_ready(pinned.sandbox_id).await?;

    let Ok(permit) = Arc::clone(&state.pty_sessions).try_acquire_owned() else {
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "code": "too_many_requests",
                "message": "maximum concurrent interactive PTY sessions reached",
                "error": {
                    "code": "too_many_requests",
                    "message": "maximum concurrent interactive PTY sessions reached",
                },
            })),
        )
            .into_response());
    };

    Ok(ws.max_message_size(128 * 1024).on_upgrade(move |socket| {
        handle_pty_ws_session(state, pinned, permit, token_revocation, socket)
    }))
}

async fn wait_token_invalidated(revocation: Option<&(CancellationToken, Option<u64>)>) {
    let Some((cancel_token, expires_at_unix_ms)) = revocation else {
        std::future::pending::<()>().await;
        return;
    };
    if let Some(exp_ms) = *expires_at_unix_ms {
        let remaining_ms = exp_ms.saturating_sub(now_unix_ms());
        tokio::select! {
            () = cancel_token.cancelled() => {}
            () = tokio::time::sleep(Duration::from_millis(remaining_ms)) => {}
        }
    } else {
        cancel_token.cancelled().await;
    }
}

/// Truncate a WebSocket close reason to at most 123 UTF-8 bytes (RFC 6455 control frame limit).
fn truncate_close_reason(reason: &str) -> String {
    const MAX_REASON_BYTES: usize = 123;
    if reason.len() <= MAX_REASON_BYTES {
        return reason.to_string();
    }
    let mut end = MAX_REASON_BYTES;
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason[..end].to_string()
}

fn ws_close_code_for_error(error: &SandboxError) -> u16 {
    match error.code() {
        guest_sandbox_core::SandboxErrorCode::InvalidRequest => WS_CLOSE_PROTOCOL_ERROR,
        guest_sandbox_core::SandboxErrorCode::Unsupported
        | guest_sandbox_core::SandboxErrorCode::Conflict
        | guest_sandbox_core::SandboxErrorCode::SandboxStopped => WS_CLOSE_POLICY_VIOLATION,
        _ => WS_CLOSE_INTERNAL_ERROR,
    }
}

async fn send_close_reason(socket: &mut WebSocket, code: u16, reason: &str) {
    let truncated = truncate_close_reason(reason);
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: truncated.into(),
        })))
        .await;
}

#[allow(clippy::too_many_lines)]
async fn handle_pty_ws_session(
    state: DaemonState,
    pinned: PinnedSession,
    _session_permit: OwnedSemaphorePermit,
    token_revocation: Option<(CancellationToken, Option<u64>)>,
    mut socket: WebSocket,
) {
    let shutdown = state.shutdown_token.clone();
    let deadline = tokio::time::Instant::now() + PTY_HANDSHAKE_TIMEOUT;

    let start_text = loop {
        let start_msg = tokio::select! {
            () = shutdown.cancelled() => {
                send_close_reason(&mut socket, WS_CLOSE_GOING_AWAY, "daemon shutting down").await;
                return;
            }
            () = wait_token_invalidated(token_revocation.as_ref()) => {
                send_close_reason(&mut socket, WS_CLOSE_POLICY_VIOLATION, "session token revoked or expired").await;
                return;
            }
            res = tokio::time::timeout_at(deadline, socket.recv()) => {
                match res {
                    Ok(Some(Ok(msg))) => msg,
                    Ok(Some(Err(_)) | None) => return,
                    Err(_) => {
                        send_close_reason(&mut socket, WS_CLOSE_PROTOCOL_ERROR, "handshake timeout").await;
                        return;
                    }
                }
            }
        };

        match start_msg {
            Message::Text(text) => break text,
            Message::Ping(payload) => {
                if socket.send(Message::Pong(payload)).await.is_err() {
                    return;
                }
            }
            Message::Pong(_) => {}
            Message::Close(_) => return,
            Message::Binary(_) => {
                send_close_reason(
                    &mut socket,
                    WS_CLOSE_PROTOCOL_ERROR,
                    "expected JSON text start frame",
                )
                .await;
                return;
            }
        }
    };

    if start_text.len() > PTY_MAX_HANDSHAKE_BYTES {
        send_close_reason(
            &mut socket,
            WS_CLOSE_POLICY_VIOLATION,
            "start frame exceeds 64 KiB limit",
        )
        .await;
        return;
    }

    let mut start: InteractiveStartFrame = match serde_json::from_str(&start_text) {
        Ok(parsed) => parsed,
        Err(error) => {
            send_close_reason(
                &mut socket,
                WS_CLOSE_PROTOCOL_ERROR,
                &format!("invalid start frame: {error}"),
            )
            .await;
            return;
        }
    };

    if start.sudo == Some(true) {
        send_close_reason(
            &mut socket,
            WS_CLOSE_POLICY_VIOLATION,
            &SandboxError::unsupported("sudo_command").to_string(),
        )
        .await;
        return;
    }

    if let Err(error) = validate_pty_dimensions(start.cols, start.rows) {
        send_close_reason(&mut socket, WS_CLOSE_PROTOCOL_ERROR, &error.to_string()).await;
        return;
    }

    let open_result = tokio::select! {
        () = shutdown.cancelled() => {
            send_close_reason(&mut socket, WS_CLOSE_GOING_AWAY, "daemon shutting down").await;
            return;
        }
        () = wait_token_invalidated(token_revocation.as_ref()) => {
            send_close_reason(&mut socket, WS_CLOSE_POLICY_VIOLATION, "session token revoked or expired").await;
            return;
        }
        res = async {
            let active = ActiveSessionGuard::acquire_pinned(&state, pinned).await?;
            // Inherit active SCB grant placeholders underneath explicit request env.
            let grant_env = state.scb.merged_env(active.session_id()).await;
            for (key, value) in grant_env {
                start.env.entry(key).or_insert(value);
            }
            let request = StartPtyRequest {
                cmd: start.cmd,
                args: start.args,
                cwd: start.cwd,
                env: start.env,
                cols: start.cols,
                rows: start.rows,
                term: start.term,
            };
            state
                .provider
                .open_pty_stream(active.sandbox_id(), request)
                .await
        } => res,
    };
    let pty_stream = match open_result {
        Ok(stream) => stream,
        Err(error) => {
            let message = crate::error_message(&error);
            let code = ws_close_code_for_error(&error);
            send_close_reason(&mut socket, code, &message).await;
            return;
        }
    };

    // Emit single `0x02` Ready frame once the guest PTY is live.
    if let Ok(ready_bytes) = PtyFrame::Ready.encode() {
        if socket
            .send(Message::Binary(ready_bytes.into()))
            .await
            .is_err()
        {
            return;
        }
    }

    let (mut ws_sink, mut ws_stream) = socket.split();
    let (mut pty_read, mut pty_write) = tokio::io::split(pty_stream);

    // Drive `read_pty_frame` in a dedicated task so `select!` never cancels a partial
    // length-prefixed read from `pty_read` when a client WebSocket frame arrives.
    let (guest_tx, mut guest_rx) =
        tokio::sync::mpsc::channel::<Result<Option<PtyFrame>, String>>(32);
    let guest_reader = tokio::spawn(async move {
        loop {
            match read_pty_frame(&mut pty_read).await {
                Ok(Some(frame)) => {
                    let is_exit = matches!(frame, PtyFrame::Exit(_));
                    if guest_tx.send(Ok(Some(frame))).await.is_err() || is_exit {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = guest_tx.send(Ok(None)).await;
                    break;
                }
                Err(error) => {
                    let _ = guest_tx.send(Err(error.to_string())).await;
                    break;
                }
            }
        }
    });

    // Drive `write_pty_frame` in a dedicated task behind a bounded channel.
    // Only poll `ws_stream.next()` once a send permit is reserved so a full 32-frame
    // stdin queue applies backpressure to the client without ever blocking `guest_rx`
    // or `shutdown.cancelled()`.
    let (host_tx, mut host_rx) = tokio::sync::mpsc::channel::<PtyFrame>(32);
    let guest_writer = tokio::spawn(async move {
        while let Some(frame) = host_rx.recv().await {
            if write_pty_frame(&mut pty_write, &frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            () = shutdown.cancelled() => {
                let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                    code: WS_CLOSE_GOING_AWAY,
                    reason: "daemon shutting down".into(),
                }))).await;
                break;
            }
            () = wait_token_invalidated(token_revocation.as_ref()) => {
                let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                    code: WS_CLOSE_POLICY_VIOLATION,
                    reason: "session token revoked or expired".into(),
                }))).await;
                break;
            }
            guest_frame = guest_rx.recv() => {
                match guest_frame {
                    Some(Ok(Some(PtyFrame::Data(bytes)))) => {
                        let Ok(encoded) = PtyFrame::Data(bytes).encode() else {
                            break;
                        };
                        if ws_sink.send(Message::Binary(encoded.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Some(PtyFrame::Exit(code)))) => {
                        if let Ok(encoded) = PtyFrame::Exit(code).encode() {
                            let _ = ws_sink.send(Message::Binary(encoded.into())).await;
                        }
                        let _ = ws_sink.send(Message::Close(None)).await;
                        break;
                    }
                    Some(Ok(Some(PtyFrame::Ready | PtyFrame::Resize { .. }))) => {
                        let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                            code: WS_CLOSE_PROTOCOL_ERROR,
                            reason: "unexpected guest PTY frame opcode".into(),
                        }))).await;
                        break;
                    }
                    Some(Ok(None)) | None => {
                        let _ = ws_sink.send(Message::Close(None)).await;
                        break;
                    }
                    Some(Err(error)) => {
                        let reason = truncate_close_reason(&error);
                        let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                            code: WS_CLOSE_PROTOCOL_ERROR,
                            reason: reason.into(),
                        }))).await;
                        break;
                    }
                }
            }
            permit_res = host_tx.reserve() => {
                let Ok(permit) = permit_res else {
                    break;
                };
                // A permit is available; now wait for the next client frame while still
                // remaining responsive to `shutdown.cancelled()` and `guest_rx.recv()`.
                let client_msg = tokio::select! {
                    () = shutdown.cancelled() => {
                        let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                            code: WS_CLOSE_GOING_AWAY,
                            reason: "daemon shutting down".into(),
                        }))).await;
                        break;
                    }
                    () = wait_token_invalidated(token_revocation.as_ref()) => {
                        let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                            code: WS_CLOSE_POLICY_VIOLATION,
                            reason: "session token revoked or expired".into(),
                        }))).await;
                        break;
                    }
                    guest_frame = guest_rx.recv() => {
                        match guest_frame {
                            Some(Ok(Some(PtyFrame::Data(bytes)))) => {
                                let Ok(encoded) = PtyFrame::Data(bytes).encode() else {
                                    break;
                                };
                                if ws_sink.send(Message::Binary(encoded.into())).await.is_err() {
                                    break;
                                }
                                continue;
                            }
                            Some(Ok(Some(PtyFrame::Exit(code)))) => {
                                if let Ok(encoded) = PtyFrame::Exit(code).encode() {
                                    let _ = ws_sink.send(Message::Binary(encoded.into())).await;
                                }
                                let _ = ws_sink.send(Message::Close(None)).await;
                                break;
                            }
                            Some(Ok(Some(PtyFrame::Ready | PtyFrame::Resize { .. }))) => {
                                let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                                    code: WS_CLOSE_PROTOCOL_ERROR,
                                    reason: "unexpected guest PTY frame opcode".into(),
                                }))).await;
                                break;
                            }
                            Some(Ok(None)) | None => {
                                let _ = ws_sink.send(Message::Close(None)).await;
                                break;
                            }
                            Some(Err(error)) => {
                                let reason = truncate_close_reason(&error);
                                let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                                    code: WS_CLOSE_PROTOCOL_ERROR,
                                    reason: reason.into(),
                                }))).await;
                                break;
                            }
                        }
                    }
                    msg = ws_stream.next() => msg,
                };
                match client_msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        match PtyFrame::decode(&bytes) {
                            Ok(frame @ (PtyFrame::Data(_) | PtyFrame::Resize { .. })) => {
                                permit.send(frame);
                            }
                            Ok(PtyFrame::Ready | PtyFrame::Exit(_)) => {
                                let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                                    code: WS_CLOSE_PROTOCOL_ERROR,
                                    reason: "client cannot send Ready or Exit frames".into(),
                                }))).await;
                                break;
                            }
                            Err(error) => {
                                let reason = truncate_close_reason(&error.to_string());
                                let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                                    code: WS_CLOSE_PROTOCOL_ERROR,
                                    reason: reason.into(),
                                }))).await;
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_)) | Err(_)) | None => {
                        break;
                    }
                    Some(Ok(Message::Text(_))) => {
                        let _ = ws_sink.send(Message::Close(Some(CloseFrame {
                            code: WS_CLOSE_PROTOCOL_ERROR,
                            reason: "non-binary frame after PTY handshake".into(),
                        }))).await;
                        break;
                    }
                }
            }
        }
    }

    drop(host_tx);
    guest_reader.abort();
    guest_writer.abort();
}
