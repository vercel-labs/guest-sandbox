//! Shared local daemon HTTP client (owner-only UDS + loopback TCP) and auto-managed
//! default daemon lifecycle for `guest-sandbox` CLI.

use anyhow::{bail, Context};
use bytes::Bytes;
use clap::Args;
use guest_sandbox_core::runtime::{default_cache_root_dir, local_socket::LocalStream};
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::Value;
use std::{
    fmt,
    io::{BufRead as _, BufReader, Read as _},
    net::IpAddr,
    path::{Path, PathBuf},
    pin::Pin,
    process::{Command, Stdio},
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use zeroize::{Zeroize as _, Zeroizing};

const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_NDJSON_LINE_BYTES: usize = 32 * 1024 * 1024;
const MAX_RUNTIME_CONFIG_BYTES: usize = 64 * 1024;
const DAEMON_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_REQUEST_TIMEOUT: Duration = Duration::from_mins(5);
const DAEMON_READY_TIMEOUT: Duration = Duration::from_mins(1);
const DAEMON_STARTING_WAIT_TIMEOUT: Duration = Duration::from_mins(1);

/// Common daemon connection flags shared across CLI lifecycle subcommands.
#[derive(Args, Clone, Default)]
#[command(next_help_heading = "Daemon Target")]
pub(crate) struct DaemonTargetArgs {
    /// Daemon Unix domain socket path (e.g. `~/.cache/guest-sandbox/daemon/daemon.sock`).
    #[arg(long, env = "GUEST_SANDBOX_SOCKET", global = true)]
    pub(crate) socket: Option<PathBuf>,
    /// Daemon HTTP endpoint URL (e.g. `http://127.0.0.1:12345`).
    #[arg(long, env = "GUEST_SANDBOX_ENDPOINT", global = true)]
    pub(crate) endpoint: Option<String>,
    /// Daemon bearer token.
    #[arg(long, env = "GUEST_SANDBOX_TOKEN", global = true)]
    pub(crate) token: Option<String>,
    /// Path to daemon `runtime.json` supplying `socket`/`endpoint` and `token`.
    #[arg(long, env = "GUEST_SANDBOX_RUNTIME_CONFIG", global = true)]
    pub(crate) runtime_config: Option<PathBuf>,
}

impl fmt::Debug for DaemonTargetArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonTargetArgs")
            .field("socket", &self.socket)
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("runtime_config", &self.runtime_config)
            .finish()
    }
}

#[derive(Deserialize)]
struct RuntimeConfigFile {
    socket: Option<String>,
    endpoint: Option<String>,
    token: Option<String>,
}

impl Drop for RuntimeConfigFile {
    fn drop(&mut self) {
        if let Some(token) = self.token.as_mut() {
            token.zeroize();
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct OwnerRecord {
    pub(crate) pid: Option<u32>,
    pub(crate) state: Option<String>,
    pub(crate) endpoint: Option<String>,
    pub(crate) socket: Option<String>,
}

#[derive(Deserialize)]
struct DaemonCapabilitiesVersion {
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct DaemonSandboxesList {
    #[serde(default)]
    sandboxes: Vec<DaemonSandboxStatusItem>,
    #[serde(default)]
    pagination: Option<DaemonPagination>,
}

#[derive(Deserialize)]
struct DaemonPagination {
    #[serde(default)]
    next: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct DaemonSandboxStatusItem {
    #[serde(default)]
    status: String,
}

/// Underlying transport used to talk to `guest-sandbox-daemon`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DaemonTransport {
    UnixSocket(PathBuf),
    LoopbackHttp {
        authority: String,
        base_path: String,
    },
}

/// Connected stream to `guest-sandbox-daemon` over either UDS or loopback TCP.
pub(crate) enum DaemonStream {
    Uds(LocalStream),
    Tcp(TcpStream),
}

impl AsyncRead for DaemonStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Uds(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DaemonStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Uds(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Uds(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Uds(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Validated local connection parameters for talking to `guest-sandbox-daemon`.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct DaemonConnection {
    pub(crate) transport: DaemonTransport,
    /// Optional loopback HTTP endpoint URL (set in `dual` or `tcp` mode).
    pub(crate) http_endpoint: Option<String>,
    pub(crate) token: Option<Zeroizing<String>>,
}

impl DaemonConnection {
    /// Construct a loopback HTTP connection directly (used in tests).
    #[cfg(test)]
    pub(crate) fn loopback_http(
        authority: impl Into<String>,
        base_path: impl Into<String>,
        token: Option<Zeroizing<String>>,
    ) -> Self {
        let authority = authority.into();
        let base_path = base_path.into();
        let http_endpoint = Some(format!("http://{authority}{base_path}"));
        Self {
            transport: DaemonTransport::LoopbackHttp {
                authority,
                base_path,
            },
            http_endpoint,
            token,
        }
    }

    /// Construct a Unix domain socket connection directly (used in tests).
    #[cfg(test)]
    pub(crate) fn unix_socket(path: impl Into<PathBuf>, token: Option<Zeroizing<String>>) -> Self {
        Self {
            transport: DaemonTransport::UnixSocket(path.into()),
            http_endpoint: None,
            token,
        }
    }

    /// Full HTTP endpoint URL (without trailing slash) when the daemon exposes loopback TCP.
    pub(crate) fn endpoint_url(&self) -> Option<&str> {
        self.http_endpoint.as_deref()
    }

    /// Unix domain socket path when connected over UDS.
    pub(crate) fn socket_path(&self) -> Option<&Path> {
        match &self.transport {
            DaemonTransport::UnixSocket(path) => Some(path.as_path()),
            DaemonTransport::LoopbackHttp { .. } => None,
        }
    }

    /// Human-readable display address for status messages.
    pub(crate) fn display_target(&self) -> String {
        match &self.transport {
            DaemonTransport::UnixSocket(path) => path.display().to_string(),
            DaemonTransport::LoopbackHttp {
                authority,
                base_path,
            } => format!("http://{authority}{base_path}"),
        }
    }

    /// HTTP `Host` header value for requests over this connection.
    pub(crate) fn host_header(&self) -> &str {
        match &self.transport {
            DaemonTransport::UnixSocket(_) => "localhost",
            DaemonTransport::LoopbackHttp { authority, .. } => authority.as_str(),
        }
    }

    /// Optional URL base path prefix (empty for UDS).
    pub(crate) fn base_path(&self) -> &str {
        match &self.transport {
            DaemonTransport::UnixSocket(_) => "",
            DaemonTransport::LoopbackHttp { base_path, .. } => base_path.as_str(),
        }
    }
}

impl fmt::Debug for DaemonConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConnection")
            .field("transport", &self.transport)
            .field("http_endpoint", &self.http_endpoint)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Default per-user daemon instance directory (`~/.cache/guest-sandbox/daemon` on Unix,
/// `%LOCALAPPDATA%\guest-sandbox\daemon` on Windows).
pub(crate) fn default_daemon_instance_dir() -> PathBuf {
    default_cache_root_dir().join("daemon")
}

/// Path to `runtime.json` inside a daemon instance directory.
pub(crate) fn runtime_config_path(instance_dir: &Path) -> PathBuf {
    instance_dir.join("runtime.json")
}

/// Path to `owner.json` inside a daemon instance directory.
pub(crate) fn owner_record_path(instance_dir: &Path) -> PathBuf {
    instance_dir.join("owner.json")
}

/// Read `owner.json` if present.
pub(crate) fn read_owner_record(instance_dir: &Path) -> Option<OwnerRecord> {
    let bytes = std::fs::read(owner_record_path(instance_dir)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Resolve an explicit daemon connection from CLI args / env / `runtime.json`.
pub(crate) fn resolve_explicit_connection(
    endpoint: Option<&str>,
    token: Option<&str>,
    runtime_config: Option<&Path>,
) -> anyhow::Result<DaemonConnection> {
    resolve_explicit_connection_with_socket(None, endpoint, token, runtime_config)
}

/// Resolve an explicit daemon connection with precedence:
/// 1. Explicit `--socket` / `GUEST_SANDBOX_SOCKET`
/// 2. Explicit `--endpoint` / `GUEST_SANDBOX_ENDPOINT`
/// 3. `runtime.json` (preferring `"socket"` over `"endpoint"` when both exist)
pub(crate) fn resolve_explicit_connection_with_socket(
    socket: Option<&Path>,
    endpoint: Option<&str>,
    token: Option<&str>,
    runtime_config: Option<&Path>,
) -> anyhow::Result<DaemonConnection> {
    let mut from_file = match runtime_config {
        Some(path) => {
            let bytes = read_runtime_config_secure(path)?;
            let cfg: RuntimeConfigFile = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse daemon runtime config {}", path.display()))?;
            Some(cfg)
        }
        None => None,
    };

    let token = token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()))
        .or_else(|| {
            from_file
                .as_mut()
                .and_then(|cfg| cfg.token.take())
                .map(|mut t| {
                    let trimmed = Zeroizing::new(t.trim().to_owned());
                    t.zeroize();
                    trimmed
                })
                .filter(|s| !s.is_empty())
        });

    let explicit_socket = socket.filter(|p| !p.as_os_str().is_empty());
    let parsed_explicit_endpoint = endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_http_endpoint)
        .transpose()?;

    let file_endpoint = from_file
        .as_ref()
        .and_then(|cfg| cfg.endpoint.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_http_endpoint)
        .transpose()?;

    if let Some(sock) = explicit_socket {
        let http_endpoint = parsed_explicit_endpoint
            .or(file_endpoint)
            .map(|(auth, base)| format!("http://{auth}{base}"));
        return Ok(DaemonConnection {
            transport: DaemonTransport::UnixSocket(sock.to_path_buf()),
            http_endpoint,
            token,
        });
    }

    if let Some((authority, base_path)) = parsed_explicit_endpoint {
        let http_endpoint = Some(format!("http://{authority}{base_path}"));
        return Ok(DaemonConnection {
            transport: DaemonTransport::LoopbackHttp {
                authority,
                base_path,
            },
            http_endpoint,
            token,
        });
    }

    let file_socket = from_file
        .as_ref()
        .and_then(|cfg| cfg.socket.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    if let Some(sock) = file_socket {
        let http_endpoint = file_endpoint.map(|(auth, base)| format!("http://{auth}{base}"));
        return Ok(DaemonConnection {
            transport: DaemonTransport::UnixSocket(sock),
            http_endpoint,
            token,
        });
    }

    if let Some((authority, base_path)) = file_endpoint {
        let http_endpoint = Some(format!("http://{authority}{base_path}"));
        return Ok(DaemonConnection {
            transport: DaemonTransport::LoopbackHttp {
                authority,
                base_path,
            },
            http_endpoint,
            token,
        });
    }

    bail!(
        "daemon socket or endpoint is required: pass --socket, --endpoint, --runtime-config, or set GUEST_SANDBOX_SOCKET / GUEST_SANDBOX_ENDPOINT"
    )
}

/// Resolve a daemon connection from explicit flags if provided, or auto-start/reuse the
/// per-user default daemon.
pub(crate) async fn resolve_or_start_daemon(
    target: &DaemonTargetArgs,
    offline: bool,
) -> anyhow::Result<DaemonConnection> {
    if target.socket.is_some() || target.endpoint.is_some() || target.runtime_config.is_some() {
        return resolve_explicit_connection_with_socket(
            target.socket.as_deref(),
            target.endpoint.as_deref(),
            target.token.as_deref(),
            target.runtime_config.as_deref(),
        );
    }
    ensure_default_daemon(&default_daemon_instance_dir(), offline, false, false).await
}

/// Resolve a daemon connection without starting a new daemon (used by `status`, `stop`, `env`).
pub(crate) async fn resolve_existing_daemon(
    target: &DaemonTargetArgs,
) -> anyhow::Result<Option<DaemonConnection>> {
    if target.socket.is_some() || target.endpoint.is_some() || target.runtime_config.is_some() {
        let conn = resolve_explicit_connection_with_socket(
            target.socket.as_deref(),
            target.endpoint.as_deref(),
            target.token.as_deref(),
            target.runtime_config.as_deref(),
        )?;
        return Ok(Some(conn));
    }
    Ok(verify_owned_daemon(&default_daemon_instance_dir(), target.token.as_deref()).await)
}

/// Path to `owner.lock` inside a daemon instance directory.
pub(crate) fn owner_lock_path(instance_dir: &Path) -> PathBuf {
    instance_dir.join("owner.lock")
}

/// Returns `true` iff `owner.lock` exists and is currently exclusively locked by a live daemon.
pub(crate) fn is_owner_lock_held(instance_dir: &Path) -> bool {
    let lock_path = owner_lock_path(instance_dir);
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(std::fs::TryLockError::WouldBlock) => true,
        Err(_) => false,
    }
}

/// Verify that a recorded daemon in `instance_dir` is genuinely live and owned by this user:
/// `owner.lock` must be held, `owner.json` must report `state == "running"` with a matching
/// endpoint, and an authenticated `GET /capabilities` check must succeed.
pub(crate) async fn verify_owned_daemon(
    instance_dir: &Path,
    token_override: Option<&str>,
) -> Option<DaemonConnection> {
    verify_owned_daemon_with_version(instance_dir, token_override)
        .await
        .map(|(conn, _)| conn)
}

async fn verify_owned_daemon_with_version(
    instance_dir: &Path,
    token_override: Option<&str>,
) -> Option<(DaemonConnection, Option<String>)> {
    if !is_owner_lock_held(instance_dir) {
        return None;
    }
    let owner = read_owner_record(instance_dir)?;
    if owner.state.as_deref() != Some("running") {
        return None;
    }
    let config_path = runtime_config_path(instance_dir);
    let conn = resolve_explicit_connection(None, token_override, Some(&config_path)).ok()?;
    if owner.endpoint.as_deref().map(|e| e.trim_end_matches('/'))
        != conn.endpoint_url().map(|e| e.trim_end_matches('/'))
    {
        return None;
    }
    if owner.socket.as_deref().map(Path::new) != conn.socket_path() {
        return None;
    }
    let version = probe_daemon_capabilities_version(&conn).await?;
    Some((conn, version))
}

/// Probe `GET /capabilities` and return `Some(version)` when the daemon responds cleanly.
async fn probe_daemon_capabilities_version(conn: &DaemonConnection) -> Option<Option<String>> {
    let bytes = request_raw(conn, Method::GET, "/capabilities", None, None, &[])
        .await
        .ok()?;
    let parsed: DaemonCapabilitiesVersion = serde_json::from_slice(&bytes).ok()?;
    Some(parsed.version)
}

/// Count how many sandboxes on `conn` are currently running/pending (non-stopped).
/// Returns `None` if pagination indicates additional pages we did not inspect, so
/// callers fail closed and never restart a daemon that might still have active sandboxes.
async fn count_running_sandboxes(conn: &DaemonConnection) -> Option<usize> {
    let bytes = request_raw(conn, Method::GET, "/v2/sandboxes", None, None, &[])
        .await
        .ok()?;
    let list: DaemonSandboxesList = serde_json::from_slice(&bytes).ok()?;
    if list
        .pagination
        .and_then(|p| p.next)
        .is_some_and(|next| !next.is_null())
    {
        return None;
    }
    let active = list
        .sandboxes
        .iter()
        .filter(|s| !matches!(s.status.as_str(), "stopped" | "failed"))
        .count();
    Some(active)
}

/// Wait for an already-starting default daemon (lock held, `state == "starting"`) to finish
/// booting so concurrent CLI invocations do not spawn a second doomed daemon.
async fn wait_for_starting_daemon(
    instance_dir: &Path,
) -> Option<(DaemonConnection, Option<String>)> {
    let deadline = tokio::time::Instant::now() + DAEMON_STARTING_WAIT_TIMEOUT;
    loop {
        if !is_owner_lock_held(instance_dir) {
            return None;
        }
        if let Some(found) = verify_owned_daemon_with_version(instance_dir, None).await {
            return Some(found);
        }
        let state = read_owner_record(instance_dir).and_then(|o| o.state);
        if state.as_deref() != Some("starting") {
            return None;
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn check_version_and_transport_and_maybe_reuse(
    instance_dir: &Path,
    conn: DaemonConnection,
    daemon_version: Option<&str>,
    require_tcp: bool,
) -> anyhow::Result<Option<DaemonConnection>> {
    let cli_version = env!("CARGO_PKG_VERSION");
    let version_mismatch = daemon_version != Some(cli_version);
    let missing_tcp = require_tcp && conn.endpoint_url().is_none();

    if !version_mismatch && !missing_tcp {
        return Ok(Some(conn));
    }

    let running = count_running_sandboxes(&conn).await.unwrap_or(1);
    if running == 0 {
        if missing_tcp {
            eprintln!("guest-sandbox: restarting idle UDS-only daemon with --tcp enabled");
        } else {
            let reported = daemon_version.unwrap_or("unknown");
            eprintln!(
                "guest-sandbox: restarting idle daemon (daemon v{reported} != CLI v{cli_version})"
            );
        }
        if stop_default_daemon(instance_dir).await.is_ok() {
            return Ok(None);
        }
    }

    if missing_tcp {
        bail!(
            "running guest-sandbox-daemon is in UDS-only mode ({running} active sandbox(es)); run `guest-sandbox daemon stop && guest-sandbox daemon start --tcp` to enable loopback TCP"
        );
    }

    let reported = daemon_version.unwrap_or("unknown");
    eprintln!(
        "warning: running guest-sandbox-daemon is v{reported} while CLI is v{cli_version} ({running} active sandbox(es)); run `guest-sandbox daemon stop` when ready to upgrade"
    );
    Ok(Some(conn))
}

/// Reuse a healthy daemon in `instance_dir`, or spawn a detached `guest-sandbox-daemon`
/// and wait for its `guest-sandbox-daemon-ready` line.
#[allow(clippy::too_many_lines)]
pub(crate) async fn ensure_default_daemon(
    instance_dir: &Path,
    offline: bool,
    in_memory: bool,
    enable_tcp: bool,
) -> anyhow::Result<DaemonConnection> {
    if let Some((conn, version)) = verify_owned_daemon_with_version(instance_dir, None).await {
        if let Some(reused) = check_version_and_transport_and_maybe_reuse(
            instance_dir,
            conn,
            version.as_deref(),
            enable_tcp,
        )
        .await?
        {
            return Ok(reused);
        }
    } else if is_owner_lock_held(instance_dir)
        && read_owner_record(instance_dir)
            .and_then(|o| o.state)
            .as_deref()
            == Some("starting")
    {
        if let Some((conn, version)) = wait_for_starting_daemon(instance_dir).await {
            if let Some(reused) = check_version_and_transport_and_maybe_reuse(
                instance_dir,
                conn,
                version.as_deref(),
                enable_tcp,
            )
            .await?
            {
                return Ok(reused);
            }
        }
    }

    let config_path = runtime_config_path(instance_dir);

    // Put the daemon stderr log beside `instance_dir` rather than inside it so
    // `guest-sandbox-daemon` sees an empty/nonexistent instance directory on first boot.
    let log_dir = instance_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(instance_dir);
    std::fs::create_dir_all(log_dir)
        .with_context(|| format!("create daemon parent directory {}", log_dir.display()))?;
    let log_name = instance_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| "daemon.log".to_owned(), |n| format!("{n}.log"));
    let log_path = log_dir.join(log_name);
    let mut log_opts = std::fs::OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        log_opts.mode(0o600);
    }
    let log_file = log_opts
        .open(&log_path)
        .with_context(|| format!("open daemon log {}", log_path.display()))?;

    let daemon_bin = resolve_daemon_binary();

    let mut cmd = Command::new(&daemon_bin);
    cmd.arg("--instance-dir").arg(instance_dir);
    if in_memory {
        cmd.arg("--in-memory");
    } else if offline {
        cmd.arg("--offline");
    }
    if enable_tcp {
        cmd.arg("--tcp");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(log_file));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        // Place the shared daemon in its own process group (safe Rust API) so
        // Ctrl-C / SIGINT in a foreground CLI command never terminates the daemon.
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        // Detach the background daemon from the caller's console so `Command::output()`
        // / `Stdio::piped()` callers do not hang waiting on inherited handles.
        cmd.creation_flags(guest_sandbox_win32::CREATE_NO_WINDOW_FLAG);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn daemon binary {}", daemon_bin.display()))?;
    let stdout = child
        .stdout
        .take()
        .context("capture guest-sandbox-daemon stdout")?;

    let ready_result = tokio::time::timeout(
        DAEMON_READY_TIMEOUT,
        tokio::task::spawn_blocking(move || wait_for_daemon_ready_line(stdout)),
    )
    .await;

    match ready_result {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(err))) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "guest-sandbox-daemon exited before becoming ready ({err}); see {}",
                log_path.display()
            );
        }
        Ok(Err(join_err)) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("daemon readiness watcher panicked: {join_err}");
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "timed out waiting for guest-sandbox-daemon to become ready; see {}",
                log_path.display()
            );
        }
    }

    let conn = verify_owned_daemon(instance_dir, None)
        .await
        .with_context(|| {
            format!(
                "guest-sandbox-daemon reported ready but authenticated health verification failed for {}",
                config_path.display()
            )
        })?;
    Ok(conn)
}

fn wait_for_daemon_ready_line(stdout: std::process::ChildStdout) -> anyhow::Result<()> {
    let reader = BufReader::new(stdout);
    for line in reader.lines() {
        let line = line.context("read daemon stdout")?;
        if let Ok(value) = serde_json::from_str::<Value>(&line) {
            if value.get("event").and_then(Value::as_str) == Some("guest-sandbox-daemon-ready") {
                return Ok(());
            }
        }
    }
    bail!("daemon stdout closed before guest-sandbox-daemon-ready")
}

/// Locate the `guest-sandbox-daemon` binary via `GUEST_SANDBOX_DAEMON_BINARY`,
/// sibling of the current `guest-sandbox` executable, or `PATH`.
pub(crate) fn resolve_daemon_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("GUEST_SANDBOX_DAEMON_BINARY") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let exe_name = if cfg!(windows) {
        "guest-sandbox-daemon.exe"
    } else {
        "guest-sandbox-daemon"
    };
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from(exe_name)
}

/// Stop the default daemon running in `instance_dir` only after verifying `owner.lock`,
/// `owner.json`, and an authenticated health check (preventing stale PID reuse hazards).
///
/// Prefers `POST /v1/local/shutdown` for clean cross-platform shutdown, falling back to
/// `SIGTERM` on Unix or `taskkill` on Windows if the HTTP shutdown request fails.
pub(crate) async fn stop_default_daemon(instance_dir: &Path) -> anyhow::Result<bool> {
    let Some(conn) = verify_owned_daemon(instance_dir, None).await else {
        return Ok(false);
    };
    let owner = read_owner_record(instance_dir);

    let graceful_ok = request_raw_with_timeout(
        &conn,
        Method::POST,
        "/v1/local/shutdown",
        None,
        None,
        &[],
        Duration::from_secs(5),
    )
    .await
    .is_ok();

    if !graceful_ok {
        let Some(pid) = owner.and_then(|o| o.pid).filter(|&p| p > 1) else {
            bail!(
                "failed to request graceful daemon shutdown for {}",
                instance_dir.display()
            );
        };
        #[cfg(unix)]
        {
            let Ok(raw_pid) = i32::try_from(pid) else {
                bail!("invalid daemon pid {pid}");
            };
            let Some(pid_handle) = rustix::process::Pid::from_raw(raw_pid) else {
                bail!("invalid daemon pid {pid}");
            };
            match rustix::process::kill_process(pid_handle, rustix::process::Signal::TERM) {
                Ok(()) => {}
                Err(rustix::io::Errno::SRCH) => return Ok(false),
                Err(err) => {
                    return Err(std::io::Error::from(err))
                        .with_context(|| format!("send SIGTERM to daemon pid {pid}"));
                }
            }
        }
        #[cfg(windows)]
        {
            let status = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .with_context(|| format!("stop daemon pid {pid} via taskkill"))?;
            if !status.success() {
                bail!("taskkill failed for daemon pid {pid}");
            }
        }
    }

    // Wait up to 10s for the daemon to release `owner.lock` and shut down.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if !is_owner_lock_held(instance_dir) {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!(
        "timed out waiting for guest-sandbox-daemon in {} to stop and release owner.lock",
        instance_dir.display()
    )
}

/// Validate a single URL path segment (no slashes, traversals, or query characters).
pub(crate) fn validate_path_segment(value: &str, label: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        bail!("invalid {label}: {value:?}");
    }
    Ok(())
}

/// Send an HTTP request and parse a JSON response body.
pub(crate) async fn request_json(
    conn: &DaemonConnection,
    method: Method,
    path: &str,
    body: Option<Bytes>,
) -> anyhow::Result<Value> {
    let content_type = body.as_ref().map(|_| "application/json");
    let bytes = request_raw(conn, method, path, body, content_type, &[]).await?;
    serde_json::from_slice(&bytes).context("parse daemon JSON response")
}

/// Send an HTTP request and return raw response bytes using the default timeout.
pub(crate) async fn request_raw(
    conn: &DaemonConnection,
    method: Method,
    path: &str,
    body: Option<Bytes>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> anyhow::Result<Bytes> {
    request_raw_with_timeout(
        conn,
        method,
        path,
        body,
        content_type,
        extra_headers,
        DAEMON_REQUEST_TIMEOUT,
    )
    .await
}

fn verify_daemon_socket_secure(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("stat daemon Unix socket {}", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to connect to daemon socket symlink {}",
                path.display()
            );
        }
        if !meta.file_type().is_socket() {
            bail!("daemon socket path {} is not a Unix socket", path.display());
        }
        if (meta.mode() & 0o077) != 0 {
            bail!(
                "daemon socket {} has overly permissive mode {:o} (group/world access disallowed)",
                path.display(),
                meta.mode() & 0o777
            );
        }
        let expected_uid = rustix::process::geteuid().as_raw();
        if meta.uid() != expected_uid {
            bail!(
                "daemon socket {} is owned by uid {}, expected {}",
                path.display(),
                meta.uid(),
                expected_uid
            );
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        guest_sandbox_win32::reject_symlink_or_mount_point(path)
            .with_context(|| format!("verify daemon Unix socket {}", path.display()))?;
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        bail!("Unix domain sockets are not supported on this platform")
    }
}

/// Connect to the daemon over either its owner-only Unix domain socket or loopback TCP.
pub(crate) async fn connect_daemon_stream(conn: &DaemonConnection) -> anyhow::Result<DaemonStream> {
    match &conn.transport {
        DaemonTransport::UnixSocket(path) => {
            verify_daemon_socket_secure(path)?;
            let stream = tokio::time::timeout(DAEMON_CONNECT_TIMEOUT, LocalStream::connect(path))
                .await
                .with_context(|| {
                    format!("timed out connecting to daemon socket {}", path.display())
                })?
                .with_context(|| format!("connect to daemon socket {}", path.display()))?;
            Ok(DaemonStream::Uds(stream))
        }
        DaemonTransport::LoopbackHttp { authority, .. } => {
            validate_loopback_authority(authority)?;
            let stream =
                tokio::time::timeout(DAEMON_CONNECT_TIMEOUT, TcpStream::connect(authority))
                    .await
                    .with_context(|| format!("timed out connecting to daemon at {authority}"))?
                    .with_context(|| format!("connect to daemon at {authority}"))?;
            let peer = stream
                .peer_addr()
                .context("inspect daemon TCP peer address")?;
            if !peer.ip().is_loopback() {
                bail!(
                    "refusing non-loopback daemon connection to {authority} (resolved peer {})",
                    peer.ip()
                );
            }
            Ok(DaemonStream::Tcp(stream))
        }
    }
}

async fn connect_daemon_http1(
    conn: &DaemonConnection,
) -> anyhow::Result<http1::SendRequest<Full<Bytes>>> {
    let stream = connect_daemon_stream(conn).await?;
    let (sender, connection) = tokio::time::timeout(
        DAEMON_CONNECT_TIMEOUT,
        http1::handshake(TokioIo::new(stream)),
    )
    .await
    .context("daemon HTTP/1.1 handshake timed out")?
    .context("daemon HTTP/1.1 handshake")?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

fn build_daemon_request(
    conn: &DaemonConnection,
    method: Method,
    path: &str,
    body: Option<Bytes>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> anyhow::Result<Request<Full<Bytes>>> {
    let full_path = format!("{}{}", conn.base_path(), path);
    let mut builder = Request::builder()
        .method(method)
        .uri(&full_path)
        .header(header::HOST, conn.host_header());
    if let Some(token) = &conn.token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()));
    }
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    let body_bytes = body.unwrap_or_default();
    builder
        .body(Full::new(body_bytes))
        .context("build daemon HTTP request")
}

/// Full HTTP response returned by [`request_http_response`] without failing on non-2xx statuses.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct DaemonHttpResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: http::HeaderMap,
    pub(crate) body: Bytes,
}

/// Send an HTTP request and return the raw status, headers, and body bytes (including non-2xx
/// responses), enforcing owner-only UDS or loopback-only TCP validation and bounded response collection.
#[cfg(unix)]
pub(crate) async fn request_http_response(
    conn: &DaemonConnection,
    method: Method,
    path: &str,
    body: Option<Bytes>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
) -> anyhow::Result<DaemonHttpResponse> {
    let mut sender = connect_daemon_http1(conn).await?;
    let req = build_daemon_request(conn, method, path, body, content_type, extra_headers)?;

    tokio::time::timeout(timeout, async {
        let resp = sender
            .send_request(req)
            .await
            .context("send daemon HTTP request")?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|err| {
                anyhow::anyhow!("read daemon HTTP response (max {MAX_RESPONSE_BYTES} bytes): {err}")
            })?
            .to_bytes();
        Ok::<_, anyhow::Error>(DaemonHttpResponse {
            status,
            headers,
            body,
        })
    })
    .await
    .context("daemon HTTP request timed out")?
}

/// Send an HTTP request and return raw response bytes with an explicit request timeout.
pub(crate) async fn request_raw_with_timeout(
    conn: &DaemonConnection,
    method: Method,
    path: &str,
    body: Option<Bytes>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
) -> anyhow::Result<Bytes> {
    let mut sender = connect_daemon_http1(conn).await?;
    let req = build_daemon_request(conn, method, path, body, content_type, extra_headers)?;

    let (status, collected) = tokio::time::timeout(timeout, async {
        let resp = sender
            .send_request(req)
            .await
            .context("send daemon HTTP request")?;
        let status = resp.status();
        let collected = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|err| {
                anyhow::anyhow!("read daemon HTTP response (max {MAX_RESPONSE_BYTES} bytes): {err}")
            })?
            .to_bytes();
        Ok::<_, anyhow::Error>((status, collected))
    })
    .await
    .context("daemon HTTP request timed out")??;

    if !status.is_success() {
        let detail = String::from_utf8_lossy(&collected);
        if status == StatusCode::UNAUTHORIZED {
            bail!("daemon rejected authorization (401 Unauthorized)");
        }
        bail!("daemon request failed with {status}: {detail}");
    }

    Ok(collected)
}

/// Send an HTTP request and stream newline-delimited JSON lines incrementally as body frames arrive.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn request_ndjson_stream<F>(
    conn: &DaemonConnection,
    method: Method,
    path: &str,
    body: Option<Bytes>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
    mut on_line: F,
) -> anyhow::Result<()>
where
    F: FnMut(&str) -> anyhow::Result<()>,
{
    let mut sender = connect_daemon_http1(conn).await?;
    let req = build_daemon_request(conn, method, path, body, content_type, extra_headers)?;

    tokio::time::timeout(timeout, async {
        let resp = sender
            .send_request(req)
            .await
            .context("send daemon HTTP request")?;
        let status = resp.status();
        let mut resp_body = resp.into_body();
        if !status.is_success() {
            let collected = Limited::new(resp_body, MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|err| anyhow::anyhow!("read daemon error response: {err}"))?
                .to_bytes();
            let detail = String::from_utf8_lossy(&collected);
            if status == StatusCode::UNAUTHORIZED {
                bail!("daemon rejected authorization (401 Unauthorized)");
            }
            bail!("daemon request failed with {status}: {detail}");
        }

        let mut line_buf: Vec<u8> = Vec::new();
        while let Some(frame_res) = resp_body.frame().await {
            let frame = frame_res.context("read daemon NDJSON response frame")?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let mut slice = data.as_ref();
            while let Some(nl) = slice.iter().position(|&b| b == b'\n') {
                let (part, remaining) = slice.split_at(nl);
                if line_buf.len().saturating_add(part.len()) > MAX_NDJSON_LINE_BYTES {
                    bail!("daemon NDJSON line exceeded {MAX_NDJSON_LINE_BYTES} bytes");
                }
                line_buf.extend_from_slice(part);
                let line = String::from_utf8_lossy(&line_buf);
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    on_line(trimmed)?;
                }
                line_buf.clear();
                slice = &remaining[1..];
            }
            if !slice.is_empty() {
                if line_buf.len().saturating_add(slice.len()) > MAX_NDJSON_LINE_BYTES {
                    bail!("daemon NDJSON line exceeded {MAX_NDJSON_LINE_BYTES} bytes");
                }
                line_buf.extend_from_slice(slice);
            }
        }
        if !line_buf.is_empty() {
            let line = String::from_utf8_lossy(&line_buf);
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                on_line(trimmed)?;
            }
        }
        Ok(())
    })
    .await
    .context("daemon HTTP request timed out")?
}

fn read_runtime_config_secure(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open daemon runtime config {}", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("stat daemon runtime config {}", path.display()))?;
        if !meta.is_file() {
            bail!(
                "daemon runtime config {} must be a regular file",
                path.display()
            );
        }
        if (meta.mode() & 0o077) != 0 {
            bail!(
                "daemon runtime config {} has overly permissive mode {:o} (group/world access disallowed)",
                path.display(),
                meta.mode() & 0o777
            );
        }
        let expected_uid = rustix::process::geteuid().as_raw();
        if meta.uid() != expected_uid {
            bail!(
                "daemon runtime config {} is owned by uid {}, expected {}",
                path.display(),
                meta.uid(),
                expected_uid
            );
        }
        file
    };
    #[cfg(windows)]
    let file = guest_sandbox_win32::open_file_verified_owner_only(path)
        .with_context(|| format!("open daemon runtime config {}", path.display()))?;
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(path)
        .with_context(|| format!("open daemon runtime config {}", path.display()))?;

    let mut bytes = Zeroizing::new(Vec::new());
    file.take((MAX_RUNTIME_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read daemon runtime config {}", path.display()))?;
    if bytes.len() > MAX_RUNTIME_CONFIG_BYTES {
        bail!(
            "daemon runtime config {} exceeds {MAX_RUNTIME_CONFIG_BYTES} bytes",
            path.display()
        );
    }
    Ok(bytes)
}

pub(crate) fn validate_loopback_authority(authority: &str) -> anyhow::Result<()> {
    let parsed: http::uri::Authority = authority
        .parse()
        .with_context(|| format!("invalid daemon authority {authority:?}"))?;
    let host = parsed.host();
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let is_loopback = unbracketed.eq_ignore_ascii_case("localhost")
        || unbracketed
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        bail!("daemon endpoint host must be loopback (got {host:?})");
    }
    Ok(())
}

fn parse_http_endpoint(raw: &str) -> anyhow::Result<(String, String)> {
    let Some(rest) = raw.strip_prefix("http://") else {
        bail!("daemon endpoint must use http:// (got {raw:?})");
    };
    if rest.is_empty() || rest.contains('@') || rest.contains(['?', '#']) {
        bail!("malformed daemon endpoint {raw:?}");
    }
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => {
            let (auth, path) = rest.split_at(idx);
            (auth.to_owned(), path.trim_end_matches('/').to_owned())
        }
        None => (rest.to_owned(), String::new()),
    };
    if authority.is_empty() {
        bail!("daemon endpoint missing host: {raw:?}");
    }
    validate_loopback_authority(&authority)?;
    Ok((authority, base_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_path_segments_and_non_loopback_endpoints() {
        assert!(validate_path_segment("../evil", "sandbox_id").is_err());
        assert!(validate_path_segment("a/b", "grant_id").is_err());
        assert!(validate_path_segment("a?b", "grant_id").is_err());
        assert!(validate_path_segment("a%2eb", "grant_id").is_err());
        assert!(validate_path_segment("", "sandbox_id").is_err());
        assert!(validate_path_segment("valid_id-1.0", "grant_id").is_ok());
        assert!(parse_http_endpoint("https://127.0.0.1:8080").is_err());
        assert!(parse_http_endpoint("http://user@127.0.0.1:8080").is_err());
        assert!(parse_http_endpoint("http://example.com:8080").is_err());
        assert!(parse_http_endpoint("http://[::1]:8080").is_ok());
    }

    #[test]
    fn resolves_explicit_connection_from_runtime_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("runtime.json");
        let payload = br#"{"endpoint":"http://127.0.0.1:4567","token":"tok-123"}"#;
        #[cfg(windows)]
        {
            use std::io::Write as _;
            let mut f = guest_sandbox_win32::create_file_owner_only(&cfg_path).unwrap();
            f.write_all(payload).unwrap();
        }
        #[cfg(not(windows))]
        {
            std::fs::write(&cfg_path, payload).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
        }

        let conn = resolve_explicit_connection(None, None, Some(&cfg_path)).unwrap();
        assert_eq!(conn.endpoint_url(), Some("http://127.0.0.1:4567"));
        assert_eq!(conn.socket_path(), None);
        assert_eq!(conn.base_path(), "");
        assert_eq!(conn.token.as_deref().map(String::as_str), Some("tok-123"));
        assert!(!format!("{conn:?}").contains("tok-123"));

        // Dual runtime.json prefers socket over endpoint while retaining http_endpoint.
        let dual_path = dir.path().join("dual-runtime.json");
        let dual_payload =
            br#"{"socket":"/tmp/test.sock","endpoint":"http://127.0.0.1:4567","token":"tok-dual"}"#;
        #[cfg(windows)]
        {
            use std::io::Write as _;
            let mut f = guest_sandbox_win32::create_file_owner_only(&dual_path).unwrap();
            f.write_all(dual_payload).unwrap();
        }
        #[cfg(not(windows))]
        {
            std::fs::write(&dual_path, dual_payload).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&dual_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
        }
        let dual_conn = resolve_explicit_connection(None, None, Some(&dual_path)).unwrap();
        assert_eq!(dual_conn.socket_path(), Some(Path::new("/tmp/test.sock")));
        assert_eq!(dual_conn.endpoint_url(), Some("http://127.0.0.1:4567"));
        assert_eq!(dual_conn.host_header(), "localhost");

        // Explicit socket + explicit endpoint (e.g. from `eval "$(guest-sandbox env)"` on a
        // dual-mode daemon) keeps UDS transport while preserving the loopback HTTP endpoint.
        let both_explicit = resolve_explicit_connection_with_socket(
            Some(Path::new("/tmp/test.sock")),
            Some("http://127.0.0.1:4567"),
            Some("tok-both"),
            None,
        )
        .unwrap();
        assert_eq!(
            both_explicit.socket_path(),
            Some(Path::new("/tmp/test.sock"))
        );
        assert_eq!(both_explicit.endpoint_url(), Some("http://127.0.0.1:4567"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(resolve_explicit_connection(None, None, Some(&cfg_path)).is_err());
            let link_path = dir.path().join("runtime-link.json");
            std::os::unix::fs::symlink(&cfg_path, &link_path).unwrap();
            assert!(resolve_explicit_connection(None, None, Some(&link_path)).is_err());
        }
    }

    #[tokio::test]
    async fn request_ndjson_stream_delivers_lines_incrementally_before_eof() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let chunk1 = "{\"stream\":\"stdout\",\"data\":\"line1\\n\"}\n";
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-ndjson\r\n\r\n{:x}\r\n{}\r\n",
                chunk1.len(),
                chunk1
            );
            sock.write_all(hdr.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
            // Wait until the client callback proves it already received chunk 1 before sending chunk 2!
            let _ = first_seen_rx.await;
            let chunk2 = "{\"command\":{\"exitCode\":0}}\n";
            let tail = format!("{:x}\r\n{}\r\n0\r\n\r\n", chunk2.len(), chunk2);
            sock.write_all(tail.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
        });

        let conn = DaemonConnection::loopback_http(addr.to_string(), "", None);
        let mut lines = Vec::new();
        let mut signal = Some(first_seen_tx);
        request_ndjson_stream(
            &conn,
            Method::POST,
            "/v2/sandboxes/sessions/s1/cmd",
            Some(Bytes::from_static(b"{}")),
            Some("application/json"),
            &[],
            Duration::from_secs(5),
            |line| {
                lines.push(line.to_owned());
                if lines.len() == 1 {
                    if let Some(tx) = signal.take() {
                        let _ = tx.send(());
                    }
                }
                Ok(())
            },
        )
        .await
        .unwrap();

        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("line1"));
        assert!(lines[1].contains("exitCode"));
    }
}
