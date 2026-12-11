//! Shared loopback HTTP client and auto-managed default daemon lifecycle for `guest-sandbox` CLI.

use anyhow::{bail, Context};
use bytes::Bytes;
use clap::Args;
use guest_sandbox_core::runtime::default_cache_root_dir;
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
    process::{Command, Stdio},
    time::Duration,
};
use tokio::net::TcpStream;
use zeroize::{Zeroize as _, Zeroizing};

const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_RUNTIME_CONFIG_BYTES: usize = 64 * 1024;
const DAEMON_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_REQUEST_TIMEOUT: Duration = Duration::from_mins(5);
const DAEMON_READY_TIMEOUT: Duration = Duration::from_mins(1);

/// Common daemon connection flags shared across CLI lifecycle subcommands.
#[derive(Args, Clone, Default)]
pub(crate) struct DaemonTargetArgs {
    /// Daemon HTTP endpoint URL (e.g. `http://127.0.0.1:12345`).
    #[arg(long, env = "GUEST_SANDBOX_ENDPOINT", global = true)]
    pub(crate) endpoint: Option<String>,
    /// Daemon bearer token.
    #[arg(long, env = "GUEST_SANDBOX_TOKEN", global = true)]
    pub(crate) token: Option<String>,
    /// Path to daemon `runtime.json` supplying `endpoint` and `token`.
    #[arg(long, env = "GUEST_SANDBOX_RUNTIME_CONFIG", global = true)]
    pub(crate) runtime_config: Option<PathBuf>,
}

impl fmt::Debug for DaemonTargetArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonTargetArgs")
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("runtime_config", &self.runtime_config)
            .finish()
    }
}

#[derive(Deserialize)]
struct RuntimeConfigFile {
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
}

/// Validated loopback connection parameters for talking to `guest-sandbox-daemon`.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct DaemonConnection {
    pub(crate) authority: String,
    pub(crate) base_path: String,
    pub(crate) token: Option<Zeroizing<String>>,
}

impl DaemonConnection {
    /// Full HTTP endpoint URL (without trailing slash).
    pub(crate) fn endpoint_url(&self) -> String {
        format!("http://{}{}", self.authority, self.base_path)
    }
}

impl fmt::Debug for DaemonConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConnection")
            .field("authority", &self.authority)
            .field("base_path", &self.base_path)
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
    let mut from_file = match runtime_config {
        Some(path) => {
            let bytes = read_runtime_config_secure(path)?;
            let cfg: RuntimeConfigFile = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse daemon runtime config {}", path.display()))?;
            Some(cfg)
        }
        None => None,
    };

    let endpoint = endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            from_file
                .as_ref()
                .and_then(|cfg| cfg.endpoint.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .context(
            "daemon endpoint is required: pass --endpoint, --runtime-config, or set GUEST_SANDBOX_ENDPOINT",
        )?;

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

    let (authority, base_path) = parse_http_endpoint(&endpoint)?;
    Ok(DaemonConnection {
        authority,
        base_path,
        token,
    })
}

/// Resolve a daemon connection from explicit flags if provided, or auto-start/reuse the
/// per-user default daemon.
pub(crate) async fn resolve_or_start_daemon(
    target: &DaemonTargetArgs,
    offline: bool,
) -> anyhow::Result<DaemonConnection> {
    if target.endpoint.is_some() || target.runtime_config.is_some() {
        return resolve_explicit_connection(
            target.endpoint.as_deref(),
            target.token.as_deref(),
            target.runtime_config.as_deref(),
        );
    }
    ensure_default_daemon(&default_daemon_instance_dir(), offline, false).await
}

/// Resolve a daemon connection without starting a new daemon (used by `status`, `stop`, `env`).
pub(crate) async fn resolve_existing_daemon(
    target: &DaemonTargetArgs,
) -> anyhow::Result<Option<DaemonConnection>> {
    if target.endpoint.is_some() || target.runtime_config.is_some() {
        let conn = resolve_explicit_connection(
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
/// `owner.lock` must be held, `owner.json` must report `status == "running"` with a matching
/// endpoint, and an authenticated `GET /capabilities` check must succeed.
pub(crate) async fn verify_owned_daemon(
    instance_dir: &Path,
    token_override: Option<&str>,
) -> Option<DaemonConnection> {
    if !is_owner_lock_held(instance_dir) {
        return None;
    }
    let owner = read_owner_record(instance_dir)?;
    if owner.state.as_deref() != Some("running") {
        return None;
    }
    let config_path = runtime_config_path(instance_dir);
    let conn = resolve_explicit_connection(None, token_override, Some(&config_path)).ok()?;
    if let Some(owner_ep) = owner.endpoint.as_deref() {
        if owner_ep.trim_end_matches('/') != conn.endpoint_url().trim_end_matches('/') {
            return None;
        }
    }
    if is_daemon_authenticated_healthy(&conn).await {
        Some(conn)
    } else {
        None
    }
}

/// Check whether an authenticated `GET /capabilities` request succeeds on `conn`.
pub(crate) async fn is_daemon_authenticated_healthy(conn: &DaemonConnection) -> bool {
    request_raw(conn, Method::GET, "/capabilities", None, None, &[])
        .await
        .is_ok()
}

/// Reuse a healthy daemon in `instance_dir`, or spawn a detached `guest-sandbox-daemon`
/// and wait for its `guest-sandbox-daemon-ready` line.
pub(crate) async fn ensure_default_daemon(
    instance_dir: &Path,
    offline: bool,
    in_memory: bool,
) -> anyhow::Result<DaemonConnection> {
    if let Some(conn) = verify_owned_daemon(instance_dir, None).await {
        return Ok(conn);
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
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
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
pub(crate) async fn stop_default_daemon(instance_dir: &Path) -> anyhow::Result<bool> {
    if verify_owned_daemon(instance_dir, None).await.is_none() {
        return Ok(false);
    }
    let Some(owner) = read_owner_record(instance_dir) else {
        return Ok(false);
    };
    let Some(pid) = owner.pid else {
        return Ok(false);
    };
    if pid <= 1 {
        return Ok(false);
    }

    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return Ok(false);
        };
        let Some(pid_handle) = rustix::process::Pid::from_raw(raw_pid) else {
            return Ok(false);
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
            return Ok(false);
        }
    }

    // Wait briefly for the daemon to release `owner.lock` and shut down.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if !is_owner_lock_held(instance_dir) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(true)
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
    validate_loopback_authority(&conn.authority)?;
    let stream = tokio::time::timeout(DAEMON_CONNECT_TIMEOUT, TcpStream::connect(&conn.authority))
        .await
        .with_context(|| format!("timed out connecting to daemon at {}", conn.authority))?
        .with_context(|| format!("connect to daemon at {}", conn.authority))?;
    let (mut sender, connection) = tokio::time::timeout(
        DAEMON_CONNECT_TIMEOUT,
        http1::handshake(TokioIo::new(stream)),
    )
    .await
    .context("daemon HTTP/1.1 handshake timed out")?
    .context("daemon HTTP/1.1 handshake")?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let full_path = format!("{}{}", conn.base_path, path);
    let mut builder = Request::builder()
        .method(method)
        .uri(&full_path)
        .header(header::HOST, &conn.authority);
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
    let req = builder
        .body(Full::new(body_bytes))
        .context("build daemon HTTP request")?;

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
