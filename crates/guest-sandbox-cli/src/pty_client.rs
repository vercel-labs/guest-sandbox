//! Interactive PTY WebSocket client, terminal raw-mode management, and resize forwarding
//! for `guest-sandbox run -it`, `exec -it`, and `connect` (RFC 0015 Phase 2A).

use crate::daemon_client::{connect_daemon_stream, request_json, DaemonConnection, DaemonStream};
use anyhow::{bail, Context};
use futures_util::{SinkExt, StreamExt};
use guest_sandbox_protocol::{
    PtyFrame, MAX_PTY_DIMENSION, MAX_PTY_FRAME_PAYLOAD_BYTES, MIN_PTY_DIMENSION,
};
use http::{header, HeaderValue, Method};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, IsTerminal, Read as _, Write as _},
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_tungstenite::{
    client_async,
    tungstenite::{client::IntoClientRequest, Message},
};

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STDIN_CHANNEL_CAPACITY: usize = 32;
const STDIN_READ_CHUNK_BYTES: usize = 4096;

/// Parameters for opening an interactive PTY session against a running sandbox.
#[derive(Clone, Debug)]
pub(crate) struct PtyAttachOptions {
    pub(crate) cmd: Option<String>,
    pub(crate) args: Vec<String>,
    pub(crate) cwd: Option<String>,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) term: Option<String>,
}

#[derive(Serialize)]
struct InteractiveStartPayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    cmd: Option<&'a str>,
    args: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    env: &'a BTreeMap<String, String>,
    cols: u16,
    rows: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    term: Option<&'a str>,
}

#[derive(Deserialize)]
struct DaemonCapabilitiesResponse {
    provider: ProviderCapabilitiesSummary,
}

#[derive(Deserialize)]
struct ProviderCapabilitiesSummary {
    provider: String,
    #[serde(default)]
    features: Vec<String>,
}

/// Validate `-i` / `--interactive` and `-t` / `--tty` flag combinations.
///
/// Either `-i` / `--interactive`, `-t` / `--tty`, or `-it` activates interactive PTY mode.
/// Returns `Ok(true)` when interactive PTY mode is requested, `Ok(false)` for non-interactive mode.
pub(crate) fn validate_interactive_flags(
    interactive: bool,
    tty: bool,
    command: &[String],
    subcommand: &str,
) -> anyhow::Result<bool> {
    if interactive || tty {
        return Ok(true);
    }
    if command.is_empty() {
        bail!(
            "`guest-sandbox {subcommand}` requires a command unless -i / -it is specified (for example: `guest-sandbox {subcommand} -it`)"
        );
    }
    Ok(false)
}

/// Fail fast when stdin or stdout is not attached to a terminal.
pub(crate) fn ensure_stdio_is_tty(subcommand: &str) -> anyhow::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        if subcommand == "connect" {
            bail!(
                "`guest-sandbox connect` requires both stdin and stdout to be a TTY; use `guest-sandbox exec <sandbox> -- <cmd...>` for scripts or piped I/O"
            );
        }
        bail!(
            "interactive PTY mode requires both stdin and stdout to be a TTY; use non-interactive `guest-sandbox {subcommand} -- <cmd...>` for scripts or piped I/O"
        );
    }
    Ok(())
}

/// Check `GET /capabilities` to verify the daemon/provider advertises `interactive_pty`.
pub(crate) async fn ensure_daemon_supports_interactive_pty(
    conn: &DaemonConnection,
) -> anyhow::Result<()> {
    let raw = request_json(conn, Method::GET, "/capabilities", None)
        .await
        .context("query daemon /capabilities for interactive_pty support")?;
    let caps: DaemonCapabilitiesResponse =
        serde_json::from_value(raw).context("parse daemon /capabilities response")?;
    if !caps
        .provider
        .features
        .iter()
        .any(|f| f == "interactive_pty")
    {
        bail!(
            "daemon provider {:?} does not advertise interactive_pty support; upgrade guest-sandbox-daemon or use non-interactive run/exec",
            caps.provider.provider
        );
    }
    Ok(())
}

fn clamp_pty_dimensions(cols: u16, rows: u16) -> (u16, u16) {
    (
        cols.clamp(MIN_PTY_DIMENSION, MAX_PTY_DIMENSION),
        rows.clamp(MIN_PTY_DIMENSION, MAX_PTY_DIMENSION),
    )
}

#[cfg(unix)]
fn query_terminal_size() -> (u16, u16) {
    use rustix::termios::tcgetwinsize;
    if let Ok(ws) = tcgetwinsize(io::stdout()) {
        if ws.ws_col > 0 && ws.ws_row > 0 {
            return clamp_pty_dimensions(ws.ws_col, ws.ws_row);
        }
    }
    (80, 24)
}

#[cfg(windows)]
fn query_terminal_size() -> (u16, u16) {
    if let Ok((cols, rows)) = guest_sandbox_win32::console::console_size() {
        return clamp_pty_dimensions(cols, rows);
    }
    (80, 24)
}

#[cfg(not(any(unix, windows)))]
fn query_terminal_size() -> (u16, u16) {
    (80, 24)
}

#[cfg(unix)]
struct TerminalRawGuard {
    orig: rustix::termios::Termios,
}

#[cfg(unix)]
impl TerminalRawGuard {
    fn enter() -> io::Result<Self> {
        use rustix::termios::{tcgetattr, tcsetattr, OptionalActions};
        let orig = tcgetattr(io::stdin()).map_err(io::Error::from)?;
        let mut raw = orig.clone();
        raw.make_raw();
        tcsetattr(io::stdin(), OptionalActions::Now, &raw).map_err(io::Error::from)?;
        Ok(Self { orig })
    }
}

#[cfg(unix)]
impl Drop for TerminalRawGuard {
    fn drop(&mut self) {
        use rustix::termios::{tcsetattr, OptionalActions};
        let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.orig);
    }
}

#[cfg(windows)]
struct TerminalRawGuard {
    _inner: guest_sandbox_win32::console::RawConsoleGuard,
}

#[cfg(windows)]
impl TerminalRawGuard {
    fn enter() -> io::Result<Self> {
        let inner = guest_sandbox_win32::console::RawConsoleGuard::enter()?;
        Ok(Self { _inner: inner })
    }
}

#[cfg(not(any(unix, windows)))]
struct TerminalRawGuard;

#[cfg(not(any(unix, windows)))]
impl TerminalRawGuard {
    fn enter() -> io::Result<Self> {
        Ok(Self)
    }
}

/// Normalize host `TERM` values to entries commonly installed in minimal Linux guest terminfo.
///
/// Modern host emulators (such as `xterm-ghostty`, `xterm-kitty`, `alacritty`, `wezterm`,
/// `foot`) frequently lack terminfo entries inside stock Debian/Alpine/Node OCI images.
/// Keep standard terminfo names and normalize unknown ones to `xterm-256color`.
pub(crate) fn normalize_term(term: &str) -> String {
    let trimmed = term.trim();
    if trimmed.is_empty() {
        return "xterm-256color".to_string();
    }
    let is_standard = matches!(
        trimmed,
        "xterm"
            | "xterm-color"
            | "xterm-16color"
            | "xterm-256color"
            | "screen"
            | "screen-256color"
            | "tmux"
            | "tmux-256color"
            | "vt100"
            | "vt220"
            | "linux"
            | "dumb"
    );
    if is_standard {
        trimmed.to_string()
    } else {
        "xterm-256color".to_string()
    }
}

/// Build the `ws://` URL and authenticated upgrade request for `/v1/local/sessions/{id}/pty`.
fn build_pty_ws_request(
    conn: &DaemonConnection,
    session_id: &str,
) -> anyhow::Result<http::Request<()>> {
    let ws_url = format!(
        "ws://{}{}/v1/local/sessions/{session_id}/pty",
        conn.host_header(),
        conn.base_path()
    );
    let mut req = ws_url
        .as_str()
        .into_client_request()
        .with_context(|| format!("build WebSocket upgrade request for {ws_url}"))?;
    if let Some(token) = &conn.token {
        let value = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
            .context("encode Authorization header for WebSocket upgrade")?;
        req.headers_mut().insert(header::AUTHORIZATION, value);
    }
    Ok(req)
}

/// Attach an interactive raw-mode terminal session to `sandbox_id` and return the guest exit code.
///
/// Enters raw terminal mode only after the WebSocket connects and receives `PtyFrame::Ready`
/// so Ctrl-C remains responsive during connection/handshake, and restores terminal mode via
/// RAII `Drop` before returning so post-session messages render normally.
pub(crate) async fn attach_interactive_tty(
    conn: &DaemonConnection,
    sandbox_id: &str,
    options: &PtyAttachOptions,
    subcommand: &str,
) -> anyhow::Result<i32> {
    ensure_stdio_is_tty(subcommand)?;
    ensure_daemon_supports_interactive_pty(conn).await?;

    let (cols, rows) = query_terminal_size();
    let (ws_sink, ws_reader) =
        connect_and_handshake_pty_ws(conn, sandbox_id, options, (cols, rows)).await?;

    let _raw_guard = TerminalRawGuard::enter().context("enter terminal raw mode")?;

    // Read raw stdin on a dedicated OS thread into a bounded channel so stdin
    // never has O_NONBLOCK set and never blocks Tokio runtime shutdown.
    let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>(STDIN_CHANNEL_CAPACITY);
    std::thread::Builder::new()
        .name("guest-sandbox-pty-stdin".to_string())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = [0_u8; STDIN_READ_CHUNK_BYTES];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stdin_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        })
        .context("spawn stdin reader thread")?;

    let (resize_tx, resize_rx) = mpsc::channel::<(u16, u16)>(8);
    let resize_task = spawn_resize_watcher(resize_tx, (cols, rows));

    let result = drive_connected_pty_ws(ws_sink, ws_reader, stdin_rx, resize_rx, |chunk| {
        let mut stdout = io::stdout().lock();
        stdout.write_all(chunk)?;
        stdout.flush()
    })
    .await;

    resize_task.abort();
    // `_raw_guard` drops here before returning to caller.
    result
}

#[cfg(unix)]
fn spawn_resize_watcher(
    tx: mpsc::Sender<(u16, u16)>,
    initial: (u16, u16),
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut sigwinch) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
        else {
            return;
        };
        let mut last = initial;
        while sigwinch.recv().await.is_some() {
            let next = query_terminal_size();
            if next != last {
                last = next;
                if tx.send(next).await.is_err() {
                    break;
                }
            }
        }
    })
}

#[cfg(not(unix))]
fn spawn_resize_watcher(
    tx: mpsc::Sender<(u16, u16)>,
    initial: (u16, u16),
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last = initial;
        let mut interval = tokio::time::interval(Duration::from_millis(200));
        loop {
            interval.tick().await;
            let next = query_terminal_size();
            if next != last {
                last = next;
                if tx.send(next).await.is_err() {
                    break;
                }
            }
        }
    })
}

type PtyWsStream = tokio_tungstenite::WebSocketStream<DaemonStream>;

fn format_ws_connect_error(err: tokio_tungstenite::tungstenite::Error) -> anyhow::Error {
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            let status = resp.status();
            let body_msg = resp
                .body()
                .as_ref()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok())
                .and_then(|v| {
                    v.get("message")
                        .and_then(serde_json::Value::as_str)
                        .or_else(|| {
                            v.get("error")
                                .and_then(|e| e.get("message"))
                                .and_then(serde_json::Value::as_str)
                        })
                        .map(str::to_string)
                });
            match body_msg {
                Some(msg) => anyhow::anyhow!(
                    "daemon rejected interactive PTY upgrade (HTTP {status}): {msg}"
                ),
                None => anyhow::anyhow!("daemon rejected interactive PTY upgrade (HTTP {status})"),
            }
        }
        other => anyhow::Error::new(other).context("connect to daemon interactive PTY WebSocket"),
    }
}

async fn connect_and_handshake_pty_ws(
    conn: &DaemonConnection,
    sandbox_id: &str,
    options: &PtyAttachOptions,
    initial_size: (u16, u16),
) -> anyhow::Result<(
    futures_util::stream::SplitSink<PtyWsStream, Message>,
    futures_util::stream::SplitStream<PtyWsStream>,
)> {
    let req = build_pty_ws_request(conn, sandbox_id)?;
    let stream = connect_daemon_stream(conn).await?;
    let (ws_stream, _response) =
        tokio::time::timeout(WS_CONNECT_TIMEOUT, client_async(req, stream))
            .await
            .context("timed out connecting to daemon interactive PTY WebSocket")?
            .map_err(format_ws_connect_error)?;

    let (mut ws_sink, mut ws_reader) = ws_stream.split();

    let (cols, rows) = clamp_pty_dimensions(initial_size.0, initial_size.1);
    let raw_term = options
        .term
        .clone()
        .or_else(|| std::env::var("TERM").ok().filter(|t| !t.is_empty()));
    let term_owned = raw_term.as_deref().map(normalize_term);

    let mut env = options.env.clone();
    if !env.contains_key("COLORTERM") {
        if let Ok(colorterm) = std::env::var("COLORTERM") {
            if !colorterm.is_empty() {
                env.insert("COLORTERM".to_string(), colorterm);
            }
        }
    }

    let start_payload = InteractiveStartPayload {
        cmd: options.cmd.as_deref(),
        args: &options.args,
        cwd: options.cwd.as_deref(),
        env: &env,
        cols,
        rows,
        term: term_owned.as_deref(),
    };
    let start_json = serde_json::to_string(&start_payload).context("serialize PTY start frame")?;
    ws_sink
        .send(Message::Text(start_json.into()))
        .await
        .context("send PTY start frame")?;

    // Wait for `0x02` Ready binary frame, replying to any Ping frames received in the meantime.
    let deadline = tokio::time::Instant::now() + WS_CONNECT_TIMEOUT;
    loop {
        let ready_msg = tokio::time::timeout_at(deadline, ws_reader.next())
            .await
            .context("timed out waiting for PTY Ready frame")?
            .context("WebSocket closed before PTY Ready frame")?
            .context("read PTY Ready frame")?;
        match ready_msg {
            Message::Binary(bytes) => match PtyFrame::decode(&bytes) {
                Ok(PtyFrame::Ready) => break,
                Ok(other) => bail!("expected PTY Ready frame, received {other:?}"),
                Err(err) => bail!("invalid PTY Ready frame: {err}"),
            },
            Message::Ping(payload) => {
                ws_sink
                    .send(Message::Pong(payload))
                    .await
                    .context("send WebSocket Pong during PTY handshake")?;
            }
            Message::Pong(_) | Message::Frame(_) => {}
            Message::Close(Some(frame)) => {
                bail!(
                    "daemon rejected interactive PTY session (code {}): {}",
                    u16::from(frame.code),
                    frame.reason
                );
            }
            Message::Close(None) => bail!("daemon closed interactive PTY session before ready"),
            other => bail!("unexpected WebSocket frame before PTY Ready: {other:?}"),
        }
    }

    Ok((ws_sink, ws_reader))
}

/// Core WebSocket PTY protocol driver, parameterized over input/resize channels and output sink
/// so unit/integration tests can exercise the full wire round-trip without a real TTY.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn drive_pty_ws_session<F>(
    conn: &DaemonConnection,
    sandbox_id: &str,
    options: &PtyAttachOptions,
    initial_size: (u16, u16),
    stdin_rx: mpsc::Receiver<Vec<u8>>,
    resize_rx: mpsc::Receiver<(u16, u16)>,
    on_output: F,
) -> anyhow::Result<i32>
where
    F: FnMut(&[u8]) -> io::Result<()>,
{
    let (ws_sink, ws_reader) =
        connect_and_handshake_pty_ws(conn, sandbox_id, options, initial_size).await?;
    drive_connected_pty_ws(ws_sink, ws_reader, stdin_rx, resize_rx, on_output).await
}

#[allow(clippy::too_many_lines)]
async fn drive_connected_pty_ws<F>(
    mut ws_sink: futures_util::stream::SplitSink<PtyWsStream, Message>,
    mut ws_reader: futures_util::stream::SplitStream<PtyWsStream>,
    stdin_rx: mpsc::Receiver<Vec<u8>>,
    resize_rx: mpsc::Receiver<(u16, u16)>,
    mut on_output: F,
) -> anyhow::Result<i32>
where
    F: FnMut(&[u8]) -> io::Result<()>,
{
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    let mut exit_code: Option<i32> = None;
    let mut stdin_rx = Some(stdin_rx);
    let mut resize_rx = Some(resize_rx);

    loop {
        #[cfg(unix)]
        let term_fut = async {
            match sigterm.as_mut() {
                Some(sig) => {
                    let _ = sig.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let term_fut = std::future::pending::<()>();

        #[cfg(unix)]
        let hup_fut = async {
            match sighup.as_mut() {
                Some(sig) => {
                    let _ = sig.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let hup_fut = std::future::pending::<()>();

        let stdin_fut = async {
            match stdin_rx.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };
        let resize_fut = async {
            match resize_rx.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            () = term_fut => {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Ok(143);
            }
            () = hup_fut => {
                let _ = ws_sink.send(Message::Close(None)).await;
                return Ok(129);
            }
            maybe_input = stdin_fut => {
                let Some(data) = maybe_input else {
                    // Stdin EOF: disable this branch and keep reading guest output until exit.
                    stdin_rx = None;
                    continue;
                };
                for chunk in data.chunks(MAX_PTY_FRAME_PAYLOAD_BYTES) {
                    let encoded = PtyFrame::Data(chunk.to_vec())
                        .encode()
                        .context("encode PTY stdin frame")?;
                    if ws_sink.send(Message::Binary(encoded.into())).await.is_err() {
                        break;
                    }
                }
            }
            maybe_resize = resize_fut => {
                let Some((new_cols, new_rows)) = maybe_resize else {
                    resize_rx = None;
                    continue;
                };
                let (new_cols, new_rows) = clamp_pty_dimensions(new_cols, new_rows);
                let encoded = PtyFrame::Resize { cols: new_cols, rows: new_rows }
                    .encode()
                    .context("encode PTY resize frame")?;
                if ws_sink.send(Message::Binary(encoded.into())).await.is_err() {
                    break;
                }
            }
            ws_msg = ws_reader.next() => {
                match ws_msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        match PtyFrame::decode(&bytes) {
                            Ok(PtyFrame::Data(chunk)) => {
                                if !chunk.is_empty() {
                                    on_output(&chunk).context("write PTY output to stdout")?;
                                }
                            }
                            Ok(PtyFrame::Exit(code)) => {
                                exit_code = Some(code);
                                break;
                            }
                            Ok(PtyFrame::Ready | PtyFrame::Resize { .. }) => {
                                bail!("unexpected PTY frame from daemon");
                            }
                            Err(err) => {
                                bail!("invalid PTY frame from daemon: {err}");
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = ws_sink.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        if exit_code.is_none() {
                            if let Some(cf) = frame {
                                let code = u16::from(cf.code);
                                if code != 1000 && !cf.reason.is_empty() {
                                    bail!("interactive PTY session closed (code {code}): {}", cf.reason);
                                }
                            }
                        }
                        break;
                    }
                    Some(Ok(Message::Text(_))) => {
                        bail!("unexpected text WebSocket frame during PTY session");
                    }
                    Some(Err(err)) => {
                        return Err(err).context("interactive PTY WebSocket error");
                    }
                    None => break,
                }
            }
        }
    }

    let _ = ws_sink.send(Message::Close(None)).await;
    exit_code.ok_or_else(|| {
        anyhow::anyhow!("interactive PTY session ended before reporting exit status")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use guest_sandbox_core::{
        CreateSandboxRequest, InMemorySandboxProvider, PtySessionStream, SandboxProvider,
    };
    use guest_sandbox_daemon::{router, DaemonState};
    use guest_sandbox_protocol::{read_pty_frame, write_pty_frame};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    #[test]
    fn normalize_term_maps_unknown_emulators_to_xterm_256color() {
        assert_eq!(normalize_term("xterm-256color"), "xterm-256color");
        assert_eq!(normalize_term("tmux-256color"), "tmux-256color");
        assert_eq!(normalize_term("screen-256color"), "screen-256color");
        assert_eq!(normalize_term("vt100"), "vt100");
        assert_eq!(normalize_term("linux"), "linux");
        assert_eq!(normalize_term("dumb"), "dumb");
        assert_eq!(normalize_term("xterm-ghostty"), "xterm-256color");
        assert_eq!(normalize_term("xterm-kitty"), "xterm-256color");
        assert_eq!(normalize_term("alacritty"), "xterm-256color");
        assert_eq!(normalize_term("wezterm"), "xterm-256color");
        assert_eq!(normalize_term(""), "xterm-256color");
    }

    #[test]
    fn validate_interactive_flags_allows_i_or_t_and_requires_command_otherwise() {
        assert!(validate_interactive_flags(true, true, &[], "run").unwrap());
        assert!(validate_interactive_flags(true, true, &["sh".into()], "exec").unwrap());
        assert!(validate_interactive_flags(true, false, &[], "run").unwrap());
        assert!(validate_interactive_flags(true, false, &["sh".into()], "run").unwrap());
        assert!(validate_interactive_flags(false, true, &["sh".into()], "exec").unwrap());
        assert!(!validate_interactive_flags(false, false, &["echo".into()], "run").unwrap());

        let err_no_cmd = validate_interactive_flags(false, false, &[], "run").unwrap_err();
        assert!(err_no_cmd.to_string().contains("requires a command"));
    }

    #[tokio::test]
    async fn drive_pty_ws_session_round_trips_against_in_memory_daemon() {
        let observed_resize: Arc<Mutex<Option<(u16, u16)>>> = Arc::new(Mutex::new(None));
        let resize_slot = Arc::clone(&observed_resize);

        let (resize_done_tx, resize_done_rx) = tokio::sync::oneshot::channel::<()>();
        let resize_done_tx = Arc::new(Mutex::new(Some(resize_done_tx)));
        let resize_done_tx_clone = Arc::clone(&resize_done_tx);

        let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(move |_, req| {
            assert_eq!(req.cmd.as_deref(), Some("/bin/sh"));
            assert_eq!(req.cols, 90);
            assert_eq!(req.rows, 30);
            let (daemon_side, guest_side) = tokio::io::duplex(4096);
            let slot = Arc::clone(&resize_slot);
            let notify = Arc::clone(&resize_done_tx_clone);
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(guest_side);
                write_pty_frame(&mut w, &PtyFrame::Data(b"prompt$ ".to_vec()))
                    .await
                    .unwrap();
                while let Ok(Some(frame)) = read_pty_frame(&mut r).await {
                    match frame {
                        PtyFrame::Resize { cols, rows } => {
                            *slot.lock().unwrap() = Some((cols, rows));
                            if let Some(tx) = notify.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                        }
                        PtyFrame::Data(bytes) => {
                            write_pty_frame(&mut w, &PtyFrame::Data(bytes.clone()))
                                .await
                                .unwrap();
                            if bytes == b"exit\n" {
                                write_pty_frame(&mut w, &PtyFrame::Exit(7)).await.unwrap();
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
        let state = DaemonState::new(provider);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "cli-pty-test-token".to_string();
        let app = router(state, token.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let conn =
            DaemonConnection::loopback_http(addr.to_string(), "", Some(Zeroizing::new(token)));

        ensure_daemon_supports_interactive_pty(&conn).await.unwrap();

        let (stdin_tx, stdin_rx) = mpsc::channel(8);
        let (resize_tx, resize_rx) = mpsc::channel(8);
        let mut output = Vec::new();

        let feeder = tokio::spawn(async move {
            resize_tx.send((120, 40)).await.unwrap();
            resize_done_rx.await.unwrap();
            stdin_tx.send(b"hello\n".to_vec()).await.unwrap();
            stdin_tx.send(b"exit\n".to_vec()).await.unwrap();
        });

        let exit_code = drive_pty_ws_session(
            &conn,
            &sandbox.current_session_id.to_string(),
            &PtyAttachOptions {
                cmd: Some("/bin/sh".to_string()),
                args: Vec::new(),
                cwd: None,
                env: BTreeMap::new(),
                term: Some("xterm-256color".to_string()),
            },
            (90, 30),
            stdin_rx,
            resize_rx,
            |chunk| {
                output.extend_from_slice(chunk);
                Ok(())
            },
        )
        .await
        .unwrap();

        feeder.await.unwrap();
        server.abort();

        assert_eq!(exit_code, 7);
        assert_eq!(output, b"prompt$ hello\nexit\n");
        assert_eq!(*observed_resize.lock().unwrap(), Some((120, 40)));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn drive_pty_ws_session_works_over_owner_only_uds() {
        use guest_sandbox_core::runtime::local_socket::LocalListener;
        use hyper::server::conn::http1::Builder as Http1Builder;
        use hyper_util::{rt::TokioIo, service::TowerToHyperService};

        let observed_resize = Arc::new(Mutex::new(None::<(u16, u16)>));
        let observed_resize_cb = Arc::clone(&observed_resize);
        let (resize_done_tx, resize_done_rx) = tokio::sync::oneshot::channel::<()>();
        let resize_done_tx = Arc::new(Mutex::new(Some(resize_done_tx)));
        let resize_done_tx_clone = Arc::clone(&resize_done_tx);

        let provider = InMemorySandboxProvider::new().with_pty_handler(Arc::new(move |_, req| {
            assert_eq!((req.cols, req.rows), (80, 24));
            let (daemon_side, guest_side) = tokio::io::duplex(4096);
            let observed = Arc::clone(&observed_resize_cb);
            let notify = Arc::clone(&resize_done_tx_clone);
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(guest_side);
                write_pty_frame(&mut w, &PtyFrame::Data(b"uds$ ".to_vec()))
                    .await
                    .unwrap();
                while let Ok(Some(frame)) = read_pty_frame(&mut r).await {
                    match frame {
                        PtyFrame::Resize { cols, rows } => {
                            *observed.lock().unwrap() = Some((cols, rows));
                            if let Some(tx) = notify.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                        }
                        PtyFrame::Data(bytes) => {
                            write_pty_frame(&mut w, &PtyFrame::Data(bytes))
                                .await
                                .unwrap();
                            write_pty_frame(&mut w, &PtyFrame::Exit(0)).await.unwrap();
                            break;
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
        let state = DaemonState::new(provider);
        let token = "uds-pty-token".to_string();
        let app = router(state, token.clone());

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("pty.sock");
        let listener = LocalListener::bind(&sock_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let server = tokio::spawn(async move {
            loop {
                let Ok(stream) = listener.accept().await else {
                    break;
                };
                let svc = TowerToHyperService::new(app.clone());
                tokio::spawn(async move {
                    let _ = Http1Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });

        let conn = DaemonConnection::unix_socket(&sock_path, Some(Zeroizing::new(token)));
        ensure_daemon_supports_interactive_pty(&conn).await.unwrap();

        let (stdin_tx, stdin_rx) = mpsc::channel(8);
        let (resize_tx, resize_rx) = mpsc::channel(8);
        let mut output = Vec::new();
        let feeder = tokio::spawn(async move {
            resize_tx.send((100, 32)).await.unwrap();
            resize_done_rx.await.unwrap();
            stdin_tx.send(b"ping\n".to_vec()).await.unwrap();
        });

        let exit_code = drive_pty_ws_session(
            &conn,
            &sandbox.current_session_id.to_string(),
            &PtyAttachOptions {
                cmd: Some("/bin/sh".to_string()),
                args: Vec::new(),
                cwd: None,
                env: BTreeMap::new(),
                term: Some("xterm-256color".to_string()),
            },
            (80, 24),
            stdin_rx,
            resize_rx,
            |chunk| {
                output.extend_from_slice(chunk);
                Ok(())
            },
        )
        .await
        .unwrap();

        feeder.await.unwrap();
        server.abort();

        assert_eq!(exit_code, 0);
        assert_eq!(output, b"uds$ ping\n");
        assert_eq!(*observed_resize.lock().unwrap(), Some((100, 32)));
    }
}
