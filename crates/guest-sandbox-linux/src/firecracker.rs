//! Firecracker microVM HTTP-over-UDS client, dedicated `PR_SET_PDEATHSIG`
//! spawner thread, and [`ProcessSpawner`] implementation (RFC 0013).

use crate::{
    checkpoint::{
        create_unique_checkpoint_dir, discard_checkpoint_artifacts, file_sha256_hex,
        load_and_validate_manifest, overlay_sparse_diff_extents, prepare_active_base_mem,
        prepare_restore_disk, prune_stale_checkpoints, remove_regular_file_if_exists,
        resolve_egress_ca_metadata, write_manifest_atomic, VmStateManifest, ACTIVE_BASE_MEM_FILE,
        CHECKPOINTS_DIR, CHECKPOINT_DIFF_MEM_FILE, CHECKPOINT_DISK_FILE, CHECKPOINT_MEM_FILE,
        CHECKPOINT_STATE_FILE, VM_STATE_MANIFEST_FILE, VM_STATE_MANIFEST_VERSION,
    },
    config::{host_native_architecture, validate_ext4_disk_image},
};
use guest_sandbox_core::{
    runtime::{
        clone_image, prepare_unix_socket_path, AgentSocketProtocol, DiskBootMode,
        NetworkAttachment, ProcessHandle, ProcessSpawner, ProcessSpec, RunningProcess,
        UnixSocketPathGuard, VmResources, DISK_IMAGE_FILE,
    },
    SandboxArchitecture, SandboxError, SandboxId, SandboxResult,
};
use serde_json::{json, Value};
use std::{
    any::Any,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Relative Firecracker API Unix domain socket filename inside each sandbox directory.
pub const FIRECRACKER_API_SOCKET_NAME: &str = "fc-api.sock";
/// Relative Firecracker hybrid vsock Unix domain socket filename inside each sandbox directory.
pub const FIRECRACKER_VSOCK_SOCKET_NAME: &str = "vsock.sock";
/// Guest-agent control-plane vsock listening port.
pub const DEFAULT_AGENT_VSOCK_PORT: u32 = 1024;
/// Fixed guest vsock CID configured on every Firecracker microVM.
pub const DEFAULT_GUEST_CID: u32 = 3;
/// Maximum serial console log bytes captured per Firecracker VM (4 MiB).
pub const MAX_CONSOLE_LOG_BYTES: u64 = 4 * 1024 * 1024;

const API_SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(5);
const API_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const SNAPSHOT_API_TIMEOUT: Duration = Duration::from_mins(1);
const VM_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const CTRL_ALT_DEL_GRACE: Duration = Duration::from_millis(500);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
const CONSOLE_LOG_FILENAME: &str = "console.log";

/// Build the Linux kernel command line for a normal Firecracker sandbox boot.
#[must_use]
pub fn build_normal_cmdline(
    sandbox_id: SandboxId,
    architecture: SandboxArchitecture,
    vsock_net_port: u32,
) -> String {
    let simple = sandbox_id.as_uuid().simple().to_string();
    let short_id = &simple[..12];
    match architecture {
        SandboxArchitecture::X86_64 => format!(
            "console=ttyS0 8250.nr_uarts=1 reboot=k panic=1 pci=off \
             guest_sandbox.rosetta=0 guest_sandbox.net=vsock:{vsock_net_port} \
             guest_sandbox.hostname=sbx-{short_id} guest_sandbox.poweroff=reboot"
        ),
        SandboxArchitecture::Arm64 => format!(
            "console=ttyAMA0 panic=1 guest_sandbox.rosetta=0 \
             guest_sandbox.net=vsock:{vsock_net_port} guest_sandbox.hostname=sbx-{short_id}"
        ),
    }
}

/// Build the Linux kernel command line for an air-gapped Firecracker OCI unpacker boot.
#[must_use]
pub fn build_unpack_cmdline(architecture: SandboxArchitecture, unpack_vsock_port: u32) -> String {
    match architecture {
        SandboxArchitecture::X86_64 => format!(
            "console=ttyS0 8250.nr_uarts=1 reboot=k panic=1 pci=off \
             guest_sandbox.mode=unpack guest_sandbox.unpack_transport=vsock:{unpack_vsock_port} \
             guest_sandbox.rosetta=0 guest_sandbox.poweroff=reboot"
        ),
        SandboxArchitecture::Arm64 => format!(
            "console=ttyAMA0 panic=1 guest_sandbox.mode=unpack \
             guest_sandbox.unpack_transport=vsock:{unpack_vsock_port} guest_sandbox.rosetta=0"
        ),
    }
}

/// Query the Firecracker binary version via `firecracker --version`.
pub fn probe_firecracker_version(vmm_binary: &Path) -> SandboxResult<String> {
    if !vmm_binary.is_file() {
        return Err(SandboxError::provider(format!(
            "firecracker binary not found at {}",
            vmm_binary.display()
        )));
    }
    let output = Command::new(vmm_binary)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed executing `{} --version`: {error}",
                vmm_binary.display()
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SandboxError::provider(format!(
            "`{} --version` exited with {}: {}",
            vmm_binary.display(),
            output.status,
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("unknown");
    Ok(first_line.to_string())
}

/// Enforce `0700` permissions on a sandbox or unpack working directory, refusing symlinks.
pub(crate) fn enforce_private_dir(dir: &Path) -> SandboxResult<()> {
    let meta = fs::symlink_metadata(dir).map_err(|error| {
        SandboxError::provider(format!(
            "failed inspecting sandbox directory {}: {error}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(SandboxError::invalid_request(format!(
            "refusing to use symlink as sandbox directory {}",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(SandboxError::invalid_request(format!(
            "sandbox path is not a directory: {}",
            dir.display()
        )));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
        SandboxError::provider(format!(
            "failed setting 0700 permissions on {}: {error}",
            dir.display()
        ))
    })
}

/// Remove a stale socket file if present, refusing to unlink symlinks.
pub(crate) fn unlink_stale_socket(path: &Path) -> SandboxResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SandboxError::invalid_request(format!(
                    "refusing to unlink symlink at socket path {}",
                    path.display()
                )));
            }
            fs::remove_file(path).map_err(|error| {
                SandboxError::provider(format!(
                    "failed removing stale socket {}: {error}",
                    path.display()
                ))
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SandboxError::provider(format!(
            "failed inspecting socket path {}: {error}",
            path.display()
        ))),
    }
}

/// Bounded writer that persists at most `limit` bytes to `file` and discards
/// all subsequent writes cleanly so piped child processes never block on `SIGPIPE`.
#[derive(Debug)]
pub(crate) struct BoundedConsoleSink {
    file: File,
    written: u64,
    limit: u64,
}

impl BoundedConsoleSink {
    pub(crate) fn create(path: &Path, limit: u64) -> SandboxResult<Self> {
        let file = guest_sandbox_core::runtime::open_log_file_nofollow_truncate(path).map_err(
            |error| {
                if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                    SandboxError::invalid_request(format!(
                        "refusing to write console log over symlink {}",
                        path.display()
                    ))
                } else if error.kind() == io::ErrorKind::InvalidInput {
                    SandboxError::invalid_request(error.to_string())
                } else {
                    SandboxError::provider(format!(
                        "failed opening console log {}: {error}",
                        path.display()
                    ))
                }
            },
        )?;
        Ok(Self {
            file,
            written: 0,
            limit,
        })
    }

    pub(crate) fn write_bounded(&mut self, bytes: &[u8]) {
        if self.written >= self.limit || bytes.is_empty() {
            return;
        }
        let remaining = self.limit - self.written;
        let to_write = usize::try_from(remaining).map_or(bytes.len(), |rem| bytes.len().min(rem));
        if self.file.write_all(&bytes[..to_write]).is_ok() {
            self.written = self.written.saturating_add(to_write as u64);
        }
    }
}

fn spawn_console_drain_thread<R: Read + Send + 'static>(
    mut reader: R,
    sink: Arc<Mutex<BoundedConsoleSink>>,
    name: String,
) {
    let _ = thread::Builder::new().name(name).spawn(move || {
        let mut buf = [0_u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut guard) = sink.lock() {
                        guard.write_bounded(&buf[..n]);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });
}

/// Read at most `max_bytes` from a Firecracker `console.log` for diagnostics.
#[must_use]
pub(crate) fn read_bounded_console_log(path: &Path, max_bytes: u64) -> String {
    let Ok(file) = File::open(path) else {
        return String::new();
    };
    let mut bytes = Vec::new();
    let _ = file.take(max_bytes).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Format the last 40 lines of a console log for error messages, escaping
/// guest-controlled terminal escape sequences.
#[must_use]
pub(crate) fn format_console_tail(console_text: &str) -> String {
    let lines: Vec<&str> = console_text.lines().collect();
    let start = lines.len().saturating_sub(40);
    let tail = guest_sandbox_core::runtime::escape_console_text(&lines[start..].join("\n"));
    if tail.is_empty() {
        "guest console log was empty".to_string()
    } else {
        format!("--- guest console tail ---\n{tail}")
    }
}

/// Attach `PR_SET_PDEATHSIG(SIGKILL)` and close the fork-to-`prctl` race window
/// by verifying `getppid()` still matches `parent_pid`.
///
/// This is the ONLY `unsafe` function in `crates/guest-sandbox-linux`.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn configure_linux_pdeathsig(cmd: &mut Command, parent_pid: u32) {
    use std::os::unix::process::CommandExt;

    // SAFETY: `pre_exec` runs between `fork()` and `exec()` in the child process.
    // `prctl(PR_SET_PDEATHSIG, SIGKILL)`, `getppid()`, and `_exit(1)` are all
    // async-signal-safe POSIX/Linux syscalls with no heap allocation or lock usage.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if u32::try_from(libc::getppid()).ok() != Some(parent_pid) {
                libc::_exit(1);
            }
            Ok(())
        });
    }
}

#[cfg(not(target_os = "linux"))]
fn configure_linux_pdeathsig(_cmd: &mut Command, _parent_pid: u32) {}

struct SpawnRequest {
    vmm_binary: PathBuf,
    sandbox_dir: PathBuf,
    api_sock_arg: String,
    console_log: PathBuf,
    reply: mpsc::Sender<SandboxResult<Child>>,
}

/// Dedicated single long-lived OS thread that spawns every Firecracker child.
///
/// On Linux, `PR_SET_PDEATHSIG` triggers when the spawning *OS thread* exits.
/// Spawning Firecracker from a Tokio `spawn_blocking` pool thread would `SIGKILL`
/// live microVMs whenever Tokio reaps an idle blocking worker. Centralizing all
/// spawns onto one long-lived thread owned by [`FirecrackerSpawner`] ensures
/// `PR_SET_PDEATHSIG(SIGKILL)` fires only when the daemon/provider itself exits.
#[derive(Debug)]
pub(crate) struct SpawnerThread {
    tx: Mutex<Option<mpsc::Sender<SpawnRequest>>>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl SpawnerThread {
    pub(crate) fn new() -> SandboxResult<Self> {
        let (tx, rx) = mpsc::channel::<SpawnRequest>();
        let join = thread::Builder::new()
            .name("firecracker-spawner".to_string())
            .spawn(move || {
                while let Ok(req) = rx.recv() {
                    let outcome = spawn_firecracker_child_on_thread(
                        &req.vmm_binary,
                        &req.sandbox_dir,
                        &req.api_sock_arg,
                        &req.console_log,
                    );
                    let _ = req.reply.send(outcome);
                }
            })
            .map_err(|error| {
                SandboxError::provider(format!(
                    "failed starting dedicated firecracker spawner thread: {error}"
                ))
            })?;
        Ok(Self {
            tx: Mutex::new(Some(tx)),
            join: Mutex::new(Some(join)),
        })
    }

    pub(crate) fn spawn(
        &self,
        vmm_binary: PathBuf,
        sandbox_dir: PathBuf,
        api_sock_arg: String,
        console_log: PathBuf,
    ) -> SandboxResult<Child> {
        let (reply_tx, reply_rx) = mpsc::channel();
        {
            let guard = self
                .tx
                .lock()
                .map_err(|_| SandboxError::provider("firecracker spawner channel lock poisoned"))?;
            let tx = guard
                .as_ref()
                .ok_or_else(|| SandboxError::provider("firecracker spawner thread is shut down"))?;
            tx.send(SpawnRequest {
                vmm_binary,
                sandbox_dir,
                api_sock_arg,
                console_log,
                reply: reply_tx,
            })
            .map_err(|_| SandboxError::provider("firecracker spawner thread exited"))?;
        }
        reply_rx
            .recv()
            .map_err(|_| SandboxError::provider("firecracker spawner thread dropped reply"))?
    }
}

impl Drop for SpawnerThread {
    fn drop(&mut self) {
        if let Ok(mut tx) = self.tx.lock() {
            let _ = tx.take();
        }
        if let Ok(mut join) = self.join.lock() {
            if let Some(handle) = join.take() {
                let _ = handle.join();
            }
        }
    }
}

fn spawn_firecracker_child_on_thread(
    vmm_binary: &Path,
    sandbox_dir: &Path,
    api_sock_arg: &str,
    console_log: &Path,
) -> SandboxResult<Child> {
    let sink = Arc::new(Mutex::new(BoundedConsoleSink::create(
        console_log,
        MAX_CONSOLE_LOG_BYTES,
    )?));
    let parent_pid = std::process::id();
    let mut cmd = Command::new(vmm_binary);
    cmd.current_dir(sandbox_dir)
        .arg("--api-sock")
        .arg(api_sock_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_linux_pdeathsig(&mut cmd, parent_pid);

    let mut child = cmd.spawn().map_err(|error| {
        SandboxError::provider(format!(
            "failed spawning firecracker ({}) in {}: {error}",
            vmm_binary.display(),
            sandbox_dir.display()
        ))
    })?;

    let pid = child.id();
    if let Some(stdout) = child.stdout.take() {
        spawn_console_drain_thread(stdout, Arc::clone(&sink), format!("fc-stdout-{pid}"));
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_console_drain_thread(stderr, sink, format!("fc-stderr-{pid}"));
    }
    Ok(child)
}

/// Synchronous HTTP/1.1 client speaking to Firecracker over its Unix domain
/// API socket (`./fc-api.sock`), respecting [`prepare_unix_socket_path`] when
/// `sandbox_dir` is deep.
#[derive(Clone, Debug)]
pub struct FirecrackerApiClient {
    sandbox_dir: PathBuf,
    api_socket_name: String,
    timeout: Duration,
}

impl FirecrackerApiClient {
    /// Create a client targeting `sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME)`.
    #[must_use]
    pub fn new(sandbox_dir: PathBuf) -> Self {
        Self::with_socket_name(sandbox_dir, FIRECRACKER_API_SOCKET_NAME)
    }

    /// Create a client targeting an explicit socket filename inside `sandbox_dir`.
    #[must_use]
    pub fn with_socket_name(sandbox_dir: PathBuf, api_socket_name: impl Into<String>) -> Self {
        Self {
            sandbox_dir,
            api_socket_name: api_socket_name.into(),
            timeout: API_HTTP_TIMEOUT,
        }
    }

    /// Override the per-request read/write timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Poll until Firecracker's API socket accepts connections or `child` exits early.
    pub fn wait_until_ready(
        &self,
        child: &mut Child,
        console_log: &Path,
        timeout: Duration,
    ) -> SandboxResult<()> {
        let deadline = Instant::now() + timeout;
        let path_guard = prepare_unix_socket_path(&self.sandbox_dir, &self.api_socket_name)?;
        loop {
            match UnixStream::connect(path_guard.bind_path()) {
                Ok(stream) => {
                    drop(stream);
                    return Ok(());
                }
                Err(error) => {
                    if let Ok(Some(status)) = child.try_wait() {
                        let console = read_bounded_console_log(console_log, 64 * 1024);
                        return Err(SandboxError::provider(format!(
                            "firecracker exited before API socket {} became ready (status={status})\n{}",
                            path_guard.target_path().display(),
                            format_console_tail(&console)
                        )));
                    }
                    if Instant::now() >= deadline {
                        let console = read_bounded_console_log(console_log, 64 * 1024);
                        return Err(SandboxError::provider(format!(
                            "timed out waiting for firecracker API socket {} ({error})\n{}",
                            path_guard.target_path().display(),
                            format_console_tail(&console)
                        )));
                    }
                    thread::sleep(POLL_INTERVAL);
                }
            }
        }
    }

    /// Send an HTTP `PUT` request with a JSON payload and verify a `2xx` response.
    pub fn put_json(&self, path: &str, body: &Value) -> SandboxResult<Value> {
        self.request_json("PUT", path, Some(body))
    }

    /// Send an HTTP `PATCH` request with a JSON payload and verify a `2xx` response.
    pub fn patch_json(&self, path: &str, body: &Value) -> SandboxResult<Value> {
        self.request_json("PATCH", path, Some(body))
    }

    /// Send an HTTP `GET` request and parse the JSON response.
    pub fn get_json(&self, path: &str) -> SandboxResult<Value> {
        self.request_json("GET", path, None)
    }

    fn request_json(&self, method: &str, path: &str, body: Option<&Value>) -> SandboxResult<Value> {
        let payload = match body {
            Some(value) => Some(serde_json::to_vec(value).map_err(|error| {
                SandboxError::provider(format!(
                    "failed serializing Firecracker {method} {path} body: {error}"
                ))
            })?),
            None => None,
        };
        let path_guard = prepare_unix_socket_path(&self.sandbox_dir, &self.api_socket_name)?;
        let mut stream = UnixStream::connect(path_guard.bind_path()).map_err(|error| {
            SandboxError::provider(format!(
                "failed connecting to Firecracker API socket {}: {error}",
                path_guard.target_path().display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let mut request = String::new();
        request.push_str(method);
        request.push(' ');
        request.push_str(path);
        request.push_str(" HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n");
        if let Some(ref bytes) = payload {
            use std::fmt::Write as _;
            request.push_str("Content-Type: application/json\r\n");
            let _ = write!(request, "Content-Length: {}\r\n", bytes.len());
        }
        request.push_str("Connection: close\r\n\r\n");

        stream.write_all(request.as_bytes()).map_err(|error| {
            SandboxError::provider(format!(
                "failed writing Firecracker {method} {path} headers: {error}"
            ))
        })?;
        if let Some(ref bytes) = payload {
            stream.write_all(bytes).map_err(|error| {
                SandboxError::provider(format!(
                    "failed writing Firecracker {method} {path} body: {error}"
                ))
            })?;
        }
        stream.flush().map_err(|error| {
            SandboxError::provider(format!(
                "failed flushing Firecracker {method} {path} request: {error}"
            ))
        })?;

        let (status, response_body) = read_http_response(&mut stream, method, path)?;
        if !(200..300).contains(&status) {
            let fault = serde_json::from_slice::<Value>(&response_body)
                .ok()
                .and_then(|v| {
                    v.get("fault_message")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| String::from_utf8_lossy(&response_body).trim().to_string());
            return Err(SandboxError::provider(format!(
                "Firecracker API {method} {path} failed with HTTP {status}: {fault}"
            )));
        }

        if response_body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response_body).map_err(|error| {
            SandboxError::provider(format!(
                "failed parsing Firecracker {method} {path} JSON response: {error}"
            ))
        })
    }
}

fn read_http_response(
    stream: &mut UnixStream,
    method: &str,
    path: &str,
) -> SandboxResult<(u16, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(|error| {
        SandboxError::provider(format!(
            "failed reading Firecracker {method} {path} status line: {error}"
        ))
    })?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            SandboxError::provider(format!(
                "invalid Firecracker HTTP status line for {method} {path}: {:?}",
                status_line.trim()
            ))
        })?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut header_line = String::new();
        let n = reader.read_line(&mut header_line).map_err(|error| {
            SandboxError::provider(format!(
                "failed reading Firecracker {method} {path} headers: {error}"
            ))
        })?;
        if n == 0 || header_line == "\r\n" || header_line == "\n" {
            break;
        }
        if let Some((name, value)) = header_line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    if status == 204 || status == 304 {
        return Ok((status, Vec::new()));
    }

    let body = if chunked {
        read_chunked_body(&mut reader, method, path)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_RESPONSE_BYTES {
            return Err(SandboxError::provider(format!(
                "Firecracker {method} {path} response length {len} exceeds {MAX_HTTP_RESPONSE_BYTES} bytes"
            )));
        }
        let mut buf = vec![0_u8; len];
        reader.read_exact(&mut buf).map_err(|error| {
            SandboxError::provider(format!(
                "failed reading Firecracker {method} {path} response body: {error}"
            ))
        })?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|error| {
                SandboxError::provider(format!(
                    "failed reading Firecracker {method} {path} response body: {error}"
                ))
            })?;
        if buf.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(SandboxError::provider(format!(
                "Firecracker {method} {path} response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"
            )));
        }
        buf
    };
    Ok((status, body))
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    method: &str,
    path: &str,
) -> SandboxResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        reader.read_line(&mut size_line).map_err(|error| {
            SandboxError::provider(format!(
                "failed reading Firecracker {method} {path} chunk size: {error}"
            ))
        })?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex, 16).map_err(|error| {
            SandboxError::provider(format!(
                "invalid Firecracker {method} {path} chunk size {hex:?}: {error}"
            ))
        })?;
        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_RESPONSE_BYTES {
            return Err(SandboxError::provider(format!(
                "Firecracker {method} {path} chunked response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"
            )));
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader.read_exact(&mut out[start..]).map_err(|error| {
            SandboxError::provider(format!(
                "failed reading Firecracker {method} {path} chunk payload: {error}"
            ))
        })?;
        let mut crlf = [0_u8; 2];
        reader.read_exact(&mut crlf).map_err(|error| {
            SandboxError::provider(format!(
                "failed reading Firecracker {method} {path} chunk trailer: {error}"
            ))
        })?;
    }
    Ok(out)
}

/// Prepare the pure-OCI ext4 root disk for `mode`.
pub(crate) fn prepare_boot_disk(
    mode: DiskBootMode,
    source_image: &Path,
    disk_img: &Path,
) -> SandboxResult<()> {
    match mode {
        DiskBootMode::CloneFromBase => {
            if !matches!(disk_img.try_exists(), Ok(false)) {
                return Err(SandboxError::provider(format!(
                    "refusing to clone over existing disk image at {}",
                    disk_img.display()
                )));
            }
            validate_ext4_disk_image(source_image)?;
            clone_image(source_image, disk_img)
        }
        DiskBootMode::ExistingDisk => {
            if !disk_img.is_file() {
                return Err(SandboxError::provider(format!(
                    "existing disk image is missing at {}",
                    disk_img.display()
                )));
            }
            validate_ext4_disk_image(disk_img)
        }
        DiskBootMode::RestoreFromState => Err(SandboxError::unsupported("persistent_processes")),
    }
}

/// Per-VM boot metadata captured at start/restore time so
/// `pause_and_save_and_stop` records exact boot-time digests and parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FirecrackerLaunchMetadata {
    pub(crate) persist_processes: bool,
    pub(crate) kernel_sha256: Option<String>,
    pub(crate) initrd_sha256: Option<String>,
    pub(crate) firecracker_version: Option<String>,
    pub(crate) cmdline: String,
    pub(crate) vcpus: u16,
    pub(crate) memory_mib: u64,
    pub(crate) architecture: SandboxArchitecture,
}

/// Live Firecracker microVM process implementing [`RunningProcess`].
#[derive(Debug)]
pub struct FirecrackerProcess {
    sandbox_id: SandboxId,
    token: String,
    pid: u32,
    architecture: SandboxArchitecture,
    sandbox_dir: PathBuf,
    console_log_path: PathBuf,
    metadata: FirecrackerLaunchMetadata,
    /// Sparse base memory file (`<sandbox_dir>/active-base.mem`) mapped by a
    /// restored Firecracker VM and retained until the VM stops so subsequent
    /// `Diff` pauses can overlay newly dirtied extents onto it.
    active_base_mem: Option<PathBuf>,
    /// Holds the `<= 96`-byte host-connectable path (including any temporary `0700`
    /// short symlink directory) alive for the lifetime of this process.
    agent_socket_guard: UnixSocketPathGuard,
    child: Mutex<Option<Child>>,
}

impl FirecrackerProcess {
    fn stop_child(&self) -> SandboxResult<()> {
        let mut guard = self
            .child
            .lock()
            .map_err(|_| SandboxError::provider("firecracker process lock poisoned"))?;
        let Some(mut child) = guard.take() else {
            self.cleanup_runtime_artifacts();
            return Ok(());
        };
        drop(guard);

        let result = terminate_firecracker_child(
            &mut child,
            &self.sandbox_dir,
            self.architecture,
            VM_STOP_TIMEOUT,
        );
        self.cleanup_runtime_artifacts();
        result
    }

    /// Terminate an already-paused Firecracker child without sending
    /// `SendCtrlAltDel` (which could disturb or delay shutdown after a snapshot
    /// has already been committed), then remove runtime sockets and any
    /// `active-base.mem`.
    fn stop_paused_child(&self) -> SandboxResult<()> {
        let mut guard = self
            .child
            .lock()
            .map_err(|_| SandboxError::provider("firecracker process lock poisoned"))?;
        let Some(mut child) = guard.take() else {
            self.cleanup_runtime_artifacts();
            return Ok(());
        };
        drop(guard);

        let result = terminate_paused_firecracker_child(&mut child, VM_STOP_TIMEOUT);
        self.cleanup_runtime_artifacts();
        result
    }

    fn cleanup_runtime_artifacts(&self) {
        let _ = unlink_stale_socket(&self.sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME));
        let _ = unlink_stale_socket(&self.sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME));
        if let Some(ref base_mem) = self.active_base_mem {
            let _ = remove_regular_file_if_exists(base_mem);
        }
    }
}

impl Drop for FirecrackerProcess {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                if matches!(child.try_wait(), Ok(None)) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        self.cleanup_runtime_artifacts();
    }
}

impl RunningProcess for FirecrackerProcess {
    fn sandbox_id(&self) -> SandboxId {
        self.sandbox_id
    }

    fn token(&self) -> &str {
        &self.token
    }

    fn runtime_pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn agent_socket_path(&self) -> Option<&Path> {
        Some(self.agent_socket_guard.bind_path())
    }

    fn agent_socket_protocol(&self) -> AgentSocketProtocol {
        AgentSocketProtocol::VsockMux {
            port: DEFAULT_AGENT_VSOCK_PORT,
        }
    }

    fn diagnostics(&self) -> String {
        format!(
            "sandbox_id={} token={} pid={} arch={:?} console_log={}",
            self.sandbox_id,
            self.token,
            self.pid,
            self.architecture,
            self.console_log_path.display()
        )
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Gracefully terminate a Firecracker child: optional `SendCtrlAltDel` on `x86_64`
/// only, followed by `SIGTERM` -> bounded wait -> `SIGKILL` escalation and reap.
pub(crate) fn terminate_firecracker_child(
    child: &mut Child,
    sandbox_dir: &Path,
    architecture: SandboxArchitecture,
    timeout: Duration,
) -> SandboxResult<()> {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }

    // Firecracker supports `SendCtrlAltDel` on x86_64 only (returns HTTP 400 on aarch64).
    if architecture == SandboxArchitecture::X86_64 {
        let api = FirecrackerApiClient::new(sandbox_dir.to_path_buf())
            .with_timeout(Duration::from_millis(500));
        if api
            .put_json("/actions", &json!({ "action_type": "SendCtrlAltDel" }))
            .is_ok()
            && wait_for_exit(child, CTRL_ALT_DEL_GRACE)?.is_some()
        {
            return Ok(());
        }
    }

    terminate_paused_firecracker_child(child, timeout)
}

fn terminate_paused_firecracker_child(child: &mut Child, timeout: Duration) -> SandboxResult<()> {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }
    send_sigterm(child.id());
    if wait_for_exit(child, timeout)?.is_some() {
        return Ok(());
    }

    let _ = child.kill();
    let _ = child.wait();
    Ok(())
}

fn send_sigterm(pid: u32) {
    if let Ok(raw) = i32::try_from(pid) {
        if let Some(pid) = rustix::process::Pid::from_raw(raw) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
    }
}

pub(crate) fn wait_for_exit(
    child: &mut Child,
    timeout: Duration,
) -> SandboxResult<Option<ExitStatus>> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(error) => {
                return Err(SandboxError::provider(format!(
                    "failed polling Firecracker process status: {error}"
                )));
            }
        }
    }
}

/// Firecracker [`ProcessSpawner`] backed by a dedicated single long-lived
/// `PR_SET_PDEATHSIG` spawner thread.
#[derive(Clone, Debug)]
pub struct FirecrackerSpawner {
    vmm_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
    architecture: SandboxArchitecture,
    spawner_thread: Arc<Mutex<Option<SpawnerThread>>>,
}

impl FirecrackerSpawner {
    /// Construct a new Firecracker spawner with explicit VMM, kernel, and initrd paths.
    #[must_use]
    pub fn new(vmm_binary: PathBuf, kernel_path: PathBuf, initrd_path: PathBuf) -> Self {
        Self {
            vmm_binary,
            kernel_path,
            initrd_path,
            architecture: host_native_architecture(),
            spawner_thread: Arc::new(Mutex::new(None)),
        }
    }

    /// Override the expected guest architecture (defaults to the native host architecture).
    #[must_use]
    pub const fn with_architecture(mut self, architecture: SandboxArchitecture) -> Self {
        self.architecture = architecture;
        self
    }

    fn spawn_child(
        &self,
        sandbox_dir: PathBuf,
        api_sock_arg: String,
        console_log: PathBuf,
    ) -> SandboxResult<Child> {
        let mut slot = self
            .spawner_thread
            .lock()
            .map_err(|_| SandboxError::provider("firecracker spawner lock poisoned"))?;
        if slot.is_none() {
            *slot = Some(SpawnerThread::new()?);
        }
        let spawner = slot.as_ref().expect("spawner thread just initialized");
        spawner.spawn(
            self.vmm_binary.clone(),
            sandbox_dir,
            api_sock_arg,
            console_log,
        )
    }

    /// Return the configured Firecracker binary path.
    #[must_use]
    pub fn vmm_binary(&self) -> &Path {
        &self.vmm_binary
    }

    /// Return the configured guest kernel path.
    #[must_use]
    pub fn kernel_path(&self) -> &Path {
        &self.kernel_path
    }

    /// Return the configured guest initrd path.
    #[must_use]
    pub fn initrd_path(&self) -> &Path {
        &self.initrd_path
    }

    #[allow(clippy::too_many_lines)]
    fn start_from_saved_state(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        match &spec.network_attachment {
            NetworkAttachment::VsockFrames { .. } => {}
            other => {
                return Err(SandboxError::unsupported(format!(
                    "firecracker requires VsockFrames networking, got {other:?}"
                )));
            }
        }

        let sandbox_dir = spec.disk_path.clone();
        enforce_private_dir(&sandbox_dir)?;

        let validated = load_and_validate_manifest(
            &sandbox_dir,
            &self.vmm_binary,
            &self.kernel_path,
            &self.initrd_path,
            self.architecture,
        )?;
        let manifest = validated.manifest;

        if spec.architecture != manifest.architecture {
            return Err(SandboxError::provider(format!(
                "cannot restore saved VM state: requested architecture {:?} does not match saved {:?}",
                spec.architecture, manifest.architecture
            )));
        }
        if let Some(resources) = spec.resources {
            if resources.vcpus.is_some_and(|vcpus| vcpus != manifest.vcpus) {
                return Err(SandboxError::provider(format!(
                    "cannot restore saved VM state: requested vcpus {:?} does not match saved {}",
                    resources.vcpus, manifest.vcpus
                )));
            }
            if resources
                .memory_mib
                .is_some_and(|mem| mem != manifest.memory_mib)
            {
                return Err(SandboxError::provider(format!(
                    "cannot restore saved VM state: requested memory_mib {:?} does not match saved {}",
                    resources.memory_mib, manifest.memory_mib
                )));
            }
        }

        // Clone immutable checkpoint disk into live disk.img so a failed restore
        // never mutates the saved checkpoint.
        let disk_img = sandbox_dir.join(DISK_IMAGE_FILE);
        prepare_restore_disk(&validated.disk_path, &disk_img)?;

        // Clone sparse checkpoint vm.mem into `<sandbox_dir>/active-base.mem` (0600)
        // so `discard_saved_state` (invoked once the restored VM enters Running) can
        // safely remove `checkpoints/` without destroying the base memory required
        // for future multi-pause `Diff` overlays.
        let active_base_mem = sandbox_dir.join(ACTIVE_BASE_MEM_FILE);
        prepare_active_base_mem(&validated.mem_path, &active_base_mem)?;

        // Unlink only stale Firecracker-owned sockets; leave `./vsock.sock_<net_port>`
        // untouched because `SmoltcpNetworkManager` has already bound it.
        if let Err(error) = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME))
            .and_then(|()| unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME)))
        {
            let _ = remove_regular_file_if_exists(&active_base_mem);
            return Err(error);
        }

        let console_log_path = sandbox_dir.join(CONSOLE_LOG_FILENAME);
        let mut child = match self.spawn_child(
            sandbox_dir.clone(),
            format!("./{FIRECRACKER_API_SOCKET_NAME}"),
            console_log_path.clone(),
        ) {
            Ok(child) => child,
            Err(error) => {
                let _ = remove_regular_file_if_exists(&active_base_mem);
                return Err(error);
            }
        };

        let api = FirecrackerApiClient::new(sandbox_dir.clone()).with_timeout(SNAPSHOT_API_TIMEOUT);
        let restore_result = (|| -> SandboxResult<()> {
            api.wait_until_ready(&mut child, &console_log_path, API_SOCKET_READY_TIMEOUT)?;
            api.put_json(
                "/snapshot/load",
                &json!({
                    "snapshot_path": validated.state_path.to_string_lossy(),
                    "mem_backend": {
                        "backend_type": "File",
                        "backend_path": active_base_mem.to_string_lossy(),
                    },
                    "track_dirty_pages": true,
                    "resume_vm": true,
                }),
            )?;
            Ok(())
        })();

        if let Err(error) = restore_result {
            let _ = child.kill();
            let _ = child.wait();
            let _ = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME));
            let _ = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME));
            let _ = remove_regular_file_if_exists(&active_base_mem);
            let console = read_bounded_console_log(&console_log_path, 64 * 1024);
            return Err(SandboxError::provider(format!(
                "{error}\n{}",
                format_console_tail(&console)
            )));
        }

        let agent_socket_guard =
            match prepare_unix_socket_path(&sandbox_dir, FIRECRACKER_VSOCK_SOCKET_NAME) {
                Ok(guard) => guard,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME));
                    let _ = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME));
                    let _ = remove_regular_file_if_exists(&active_base_mem);
                    return Err(error);
                }
            };

        let metadata = FirecrackerLaunchMetadata {
            persist_processes: true,
            kernel_sha256: Some(manifest.kernel_sha256),
            initrd_sha256: Some(manifest.initrd_sha256),
            firecracker_version: Some(manifest.firecracker_version),
            cmdline: manifest.cmdline,
            vcpus: manifest.vcpus,
            memory_mib: manifest.memory_mib,
            architecture: manifest.architecture,
        };

        let pid = child.id();
        Ok(ProcessHandle::new(Arc::new(FirecrackerProcess {
            sandbox_id: spec.sandbox_id,
            token: format!("firecracker:{pid}"),
            pid,
            architecture: manifest.architecture,
            sandbox_dir,
            console_log_path,
            metadata,
            active_base_mem: Some(active_base_mem),
            agent_socket_guard,
            child: Mutex::new(Some(child)),
        })))
    }
}

impl ProcessSpawner for FirecrackerSpawner {
    #[allow(clippy::too_many_lines)]
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        if spec.disk_boot_mode == DiskBootMode::RestoreFromState {
            return self.start_from_saved_state(spec);
        }

        let resources = VmResources::from_request(spec.resources)?;
        let vsock_net_port = match &spec.network_attachment {
            NetworkAttachment::VsockFrames { port, .. } => *port,
            other => {
                return Err(SandboxError::unsupported(format!(
                    "firecracker requires VsockFrames networking, got {other:?}"
                )));
            }
        };

        if !self.vmm_binary.is_file() {
            return Err(SandboxError::provider(format!(
                "firecracker binary not found at {} (set GUEST_SANDBOX_VMM_BINARY or pass --vmm-binary)",
                self.vmm_binary.display()
            )));
        }
        if !self.kernel_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest Linux kernel not found at {} (set GUEST_SANDBOX_KERNEL or pass --kernel)",
                self.kernel_path.display()
            )));
        }
        if !self.initrd_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest initrd not found at {} (set GUEST_SANDBOX_INITRD or pass --initrd)",
                self.initrd_path.display()
            )));
        }

        // Capture boot-time kernel, initrd, and Firecracker version metadata
        // before spawning so on-disk updates while the guest runs cannot poison
        // future vm-state.json manifests.
        let (boot_kernel_sha256, boot_initrd_sha256, boot_fc_version) = if spec.persist_processes {
            (
                Some(file_sha256_hex(&self.kernel_path)?),
                Some(file_sha256_hex(&self.initrd_path)?),
                Some(probe_firecracker_version(&self.vmm_binary)?),
            )
        } else {
            (None, None, None)
        };

        let sandbox_dir = spec.disk_path.clone();
        enforce_private_dir(&sandbox_dir)?;

        // Clean up any orphaned active-base.mem left by an abrupt prior crash.
        remove_regular_file_if_exists(&sandbox_dir.join(ACTIVE_BASE_MEM_FILE))?;

        let disk_img = sandbox_dir.join(DISK_IMAGE_FILE);
        prepare_boot_disk(spec.disk_boot_mode, &spec.source_image_path, &disk_img)?;

        // Unlink only stale Firecracker-owned sockets; leave `./vsock.sock_<net_port>`
        // untouched because `SmoltcpNetworkManager` has already bound it.
        unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME))?;
        unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME))?;

        let console_log_path = sandbox_dir.join(CONSOLE_LOG_FILENAME);
        let mut child = self.spawn_child(
            sandbox_dir.clone(),
            format!("./{FIRECRACKER_API_SOCKET_NAME}"),
            console_log_path.clone(),
        )?;

        let api = FirecrackerApiClient::new(sandbox_dir.clone());
        let cmdline = build_normal_cmdline(spec.sandbox_id, spec.architecture, vsock_net_port);

        let configure_result = (|| -> SandboxResult<()> {
            api.wait_until_ready(&mut child, &console_log_path, API_SOCKET_READY_TIMEOUT)?;
            api.put_json(
                "/machine-config",
                &json!({
                    "vcpu_count": resources.vcpus,
                    "mem_size_mib": resources.memory_mib,
                    "smt": false,
                    "track_dirty_pages": spec.persist_processes,
                }),
            )?;
            api.put_json(
                "/boot-source",
                &json!({
                    "kernel_image_path": self.kernel_path.to_string_lossy(),
                    "initrd_path": self.initrd_path.to_string_lossy(),
                    "boot_args": cmdline,
                }),
            )?;
            api.put_json(
                "/drives/rootfs",
                &json!({
                    "drive_id": "rootfs",
                    "path_on_host": format!("./{DISK_IMAGE_FILE}"),
                    "is_root_device": false,
                    "is_read_only": false,
                }),
            )?;
            api.put_json(
                "/vsock",
                &json!({
                    "guest_cid": DEFAULT_GUEST_CID,
                    "uds_path": format!("./{FIRECRACKER_VSOCK_SOCKET_NAME}"),
                }),
            )?;
            api.put_json("/entropy", &json!({}))?;
            // Intentionally NO `/network-interfaces`: guest PID 1 bridges `eth0`
            // over `AF_VSOCK` to `<sandbox_dir>/vsock.sock_1025`.
            api.put_json("/actions", &json!({ "action_type": "InstanceStart" }))?;
            Ok(())
        })();

        if let Err(error) = configure_result {
            let _ = child.kill();
            let _ = child.wait();
            let _ = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME));
            let _ = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME));
            let console = read_bounded_console_log(&console_log_path, 64 * 1024);
            return Err(SandboxError::provider(format!(
                "{error}\n{}",
                format_console_tail(&console)
            )));
        }

        let agent_socket_guard =
            match prepare_unix_socket_path(&sandbox_dir, FIRECRACKER_VSOCK_SOCKET_NAME) {
                Ok(guard) => guard,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME));
                    let _ = unlink_stale_socket(&sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME));
                    return Err(error);
                }
            };

        let metadata = FirecrackerLaunchMetadata {
            persist_processes: spec.persist_processes,
            kernel_sha256: boot_kernel_sha256,
            initrd_sha256: boot_initrd_sha256,
            firecracker_version: boot_fc_version,
            cmdline,
            vcpus: resources.vcpus,
            memory_mib: resources.memory_mib,
            architecture: spec.architecture,
        };

        let pid = child.id();
        Ok(ProcessHandle::new(Arc::new(FirecrackerProcess {
            sandbox_id: spec.sandbox_id,
            token: format!("firecracker:{pid}"),
            pid,
            architecture: spec.architecture,
            sandbox_dir,
            console_log_path,
            metadata,
            active_base_mem: None,
            agent_socket_guard,
            child: Mutex::new(Some(child)),
        })))
    }

    fn stop(&self, handle: &ProcessHandle) -> SandboxResult<()> {
        let process = handle.downcast_ref::<FirecrackerProcess>().ok_or_else(|| {
            SandboxError::provider("unexpected process handle for FirecrackerSpawner")
        })?;
        process.stop_child()
    }

    fn has_saved_state(&self, sandbox_dir: &Path) -> bool {
        sandbox_dir.join(VM_STATE_MANIFEST_FILE).is_file()
    }

    fn validate_restore(&self, sandbox_dir: &Path) -> SandboxResult<()> {
        load_and_validate_manifest(
            sandbox_dir,
            &self.vmm_binary,
            &self.kernel_path,
            &self.initrd_path,
            self.architecture,
        )
        .map(|_| ())
    }

    #[allow(clippy::too_many_lines)]
    fn pause_and_save_and_stop(
        &self,
        handle: &ProcessHandle,
        sandbox_dir: &Path,
    ) -> SandboxResult<PathBuf> {
        let process = handle.downcast_ref::<FirecrackerProcess>().ok_or_else(|| {
            SandboxError::provider("unexpected process handle for FirecrackerSpawner")
        })?;
        if !process.metadata.persist_processes {
            return Err(SandboxError::unsupported("persistent_processes"));
        }

        let kernel_sha256 =
            process.metadata.kernel_sha256.clone().ok_or_else(|| {
                SandboxError::provider("missing boot-time kernel SHA-256 metadata")
            })?;
        let initrd_sha256 =
            process.metadata.initrd_sha256.clone().ok_or_else(|| {
                SandboxError::provider("missing boot-time initrd SHA-256 metadata")
            })?;
        let firecracker_version =
            process
                .metadata
                .firecracker_version
                .clone()
                .ok_or_else(|| {
                    SandboxError::provider("missing boot-time Firecracker version metadata")
                })?;
        let egress_ca = resolve_egress_ca_metadata(process.sandbox_id, sandbox_dir)?;

        let checkpoints_root = sandbox_dir.join(CHECKPOINTS_DIR);
        let (checkpoint_id, checkpoint_dir) = create_unique_checkpoint_dir(&checkpoints_root)?;
        let state_path = checkpoint_dir.join(CHECKPOINT_STATE_FILE);
        let diff_mem_path = checkpoint_dir.join(CHECKPOINT_DIFF_MEM_FILE);
        let final_mem_path = checkpoint_dir.join(CHECKPOINT_MEM_FILE);
        let snapshot_disk_path = checkpoint_dir.join(CHECKPOINT_DISK_FILE);
        let live_disk_path = sandbox_dir.join(DISK_IMAGE_FILE);

        let api =
            FirecrackerApiClient::new(sandbox_dir.to_path_buf()).with_timeout(SNAPSHOT_API_TIMEOUT);

        // 1. Pause the running microVM before writing memory and disk clones.
        if let Err(error) = api.patch_json("/vm", &json!({ "state": "Paused" })) {
            let _ = fs::remove_dir_all(&checkpoint_dir);
            return Err(error);
        }

        // 2. Capture sparse Diff snapshot, merge onto active-base.mem if this VM
        //    was restored, clone live disk.img as immutable 0400, and atomically
        //    commit vm-state.json. Any failure before manifest commit removes the
        //    staging directory, resumes the VM, and leaves active-base.mem intact.
        let save_result = (|| -> SandboxResult<PathBuf> {
            api.put_json(
                "/snapshot/create",
                &json!({
                    "snapshot_type": "Diff",
                    "snapshot_path": state_path.to_string_lossy(),
                    "mem_file_path": diff_mem_path.to_string_lossy(),
                }),
            )?;

            fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).map_err(
                |error| {
                    SandboxError::provider(format!(
                        "failed setting 0600 permissions on {}: {error}",
                        state_path.display()
                    ))
                },
            )?;

            if let Some(base_mem_path) = process.active_base_mem.as_deref() {
                clone_image(base_mem_path, &final_mem_path)?;
                fs::set_permissions(&final_mem_path, fs::Permissions::from_mode(0o600)).map_err(
                    |error| {
                        SandboxError::provider(format!(
                            "failed setting 0600 permissions on {}: {error}",
                            final_mem_path.display()
                        ))
                    },
                )?;
                overlay_sparse_diff_extents(&diff_mem_path, &final_mem_path)?;
                fs::remove_file(&diff_mem_path).map_err(|error| {
                    SandboxError::provider(format!(
                        "failed removing staging diff memory {}: {error}",
                        diff_mem_path.display()
                    ))
                })?;
            } else {
                fs::rename(&diff_mem_path, &final_mem_path).map_err(|error| {
                    SandboxError::provider(format!(
                        "failed committing sparse diff memory {} -> {}: {error}",
                        diff_mem_path.display(),
                        final_mem_path.display()
                    ))
                })?;
                fs::set_permissions(&final_mem_path, fs::Permissions::from_mode(0o600)).map_err(
                    |error| {
                        SandboxError::provider(format!(
                            "failed setting 0600 permissions on {}: {error}",
                            final_mem_path.display()
                        ))
                    },
                )?;
            }

            clone_image(&live_disk_path, &snapshot_disk_path)?;
            validate_ext4_disk_image(&snapshot_disk_path)?;
            fs::set_permissions(&snapshot_disk_path, fs::Permissions::from_mode(0o400)).map_err(
                |error| {
                    SandboxError::provider(format!(
                        "failed setting 0400 permissions on checkpoint disk {}: {error}",
                        snapshot_disk_path.display()
                    ))
                },
            )?;

            let egress_ca_sha256 = egress_ca.map(|(_, sha256)| sha256);
            let manifest = VmStateManifest {
                version: VM_STATE_MANIFEST_VERSION,
                state_path: format!("{CHECKPOINTS_DIR}/{checkpoint_id}/{CHECKPOINT_STATE_FILE}"),
                mem_path: format!("{CHECKPOINTS_DIR}/{checkpoint_id}/{CHECKPOINT_MEM_FILE}"),
                disk_path: format!("{CHECKPOINTS_DIR}/{checkpoint_id}/{CHECKPOINT_DISK_FILE}"),
                egress_ca_path: None,
                egress_ca_sha256,
                kernel_sha256,
                initrd_sha256,
                cmdline: process.metadata.cmdline.clone(),
                vcpus: process.metadata.vcpus,
                memory_mib: process.metadata.memory_mib,
                firecracker_version,
                architecture: process.metadata.architecture,
            };
            write_manifest_atomic(sandbox_dir, &manifest)
        })();

        let manifest_path = match save_result {
            Ok(path) => path,
            Err(error) => {
                let _ = fs::remove_dir_all(&checkpoint_dir);
                let _ = api.patch_json("/vm", &json!({ "state": "Resumed" }));
                return Err(error);
            }
        };

        // 3. Manifest is durably committed; terminate the paused Firecracker
        //    process cleanly (also removing any old active-base.mem) and prune
        //    stale checkpoint directories.
        let stop_result = process.stop_paused_child();
        prune_stale_checkpoints(&checkpoints_root, &checkpoint_id);
        stop_result?;

        Ok(manifest_path)
    }

    fn discard_saved_state(&self, sandbox_dir: &Path) -> SandboxResult<()> {
        discard_checkpoint_artifacts(sandbox_dir)
        // Intentionally leave `<sandbox_dir>/active-base.mem` untouched:
        // `ManagedSandboxProvider` calls `discard_saved_state` immediately after
        // a restored VM enters `Running`, while the live Firecracker process
        // still relies on `active-base.mem` for any future `Diff` pause.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn builds_arch_specific_normal_and_unpack_cmdlines() {
        let id = SandboxId::new();
        let short = &id.as_uuid().simple().to_string()[..12];

        let x86 = build_normal_cmdline(id, SandboxArchitecture::X86_64, 1025);
        assert!(x86.contains("console=ttyS0 8250.nr_uarts=1 reboot=k panic=1 pci=off"));
        assert!(x86.contains("guest_sandbox.rosetta=0"));
        assert!(x86.contains("guest_sandbox.net=vsock:1025"));
        assert!(x86.contains(&format!("guest_sandbox.hostname=sbx-{short}")));
        assert!(x86.contains("guest_sandbox.poweroff=reboot"));

        let arm = build_normal_cmdline(id, SandboxArchitecture::Arm64, 1025);
        assert!(arm.contains("console=ttyAMA0 panic=1"));
        assert!(arm.contains("guest_sandbox.rosetta=0"));
        assert!(arm.contains("guest_sandbox.net=vsock:1025"));
        assert!(arm.contains(&format!("guest_sandbox.hostname=sbx-{short}")));
        assert!(!arm.contains("guest_sandbox.poweroff=reboot"));

        let x86_unpack = build_unpack_cmdline(SandboxArchitecture::X86_64, 1026);
        assert!(x86_unpack.contains("guest_sandbox.mode=unpack"));
        assert!(x86_unpack.contains("guest_sandbox.unpack_transport=vsock:1026"));
        assert!(x86_unpack.contains("guest_sandbox.rosetta=0"));
        assert!(x86_unpack.contains("guest_sandbox.poweroff=reboot"));

        let arm_unpack = build_unpack_cmdline(SandboxArchitecture::Arm64, 1026);
        assert!(arm_unpack.contains("console=ttyAMA0 panic=1"));
        assert!(arm_unpack.contains("guest_sandbox.mode=unpack"));
        assert!(arm_unpack.contains("guest_sandbox.unpack_transport=vsock:1026"));
        assert!(!arm_unpack.contains("guest_sandbox.poweroff=reboot"));
    }

    #[test]
    fn bounded_console_sink_caps_at_limit() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("console.log");
        let mut sink = BoundedConsoleSink::create(&log, 128).unwrap();
        for _ in 0..10 {
            sink.write_bounded(&[b'x'; 50]);
        }
        drop(sink);
        assert_eq!(fs::metadata(&log).unwrap().len(), 128);
        assert_eq!(
            fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn bounded_console_sink_rejects_symlink_without_truncating_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("victim.txt");
        fs::write(&target, b"keep-intact").unwrap();
        let link = dir.path().join("console.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = BoundedConsoleSink::create(&link, 128).unwrap_err();
        assert_eq!(
            err.code(),
            guest_sandbox_core::SandboxErrorCode::InvalidRequest
        );
        assert_eq!(fs::read(&target).unwrap(), b"keep-intact");
    }

    #[test]
    fn firecracker_format_console_tail_escapes_control_sequences() {
        let raw = "kernel\r\n\x1b[2J\x1b]0;title\x07ok";
        let formatted = format_console_tail(raw);
        assert!(!formatted.contains('\x1b'), "{formatted:?}");
        assert!(!formatted.contains('\x07'), "{formatted:?}");
        assert!(!formatted.contains('\r'), "{formatted:?}");
        assert!(formatted.contains("kernel\n"), "{formatted:?}");
    }

    #[test]
    fn api_client_handles_deep_directory_put_204_and_fault_message() {
        let root = tempfile::tempdir().unwrap();
        let deep = root
            .path()
            .join("segment-aaaaaaaaaaaaaaaaaaaaaa")
            .join("segment-bbbbbbbbbbbbbbbbbbbbbb")
            .join("segment-cccccccccccccccccccccc")
            .join("sandbox-dddddddddddddddddddddd");
        fs::create_dir_all(&deep).unwrap();
        let guard = prepare_unix_socket_path(&deep, FIRECRACKER_API_SOCKET_NAME).unwrap();
        assert!(guard.uses_short_symlink());
        let listener = UnixListener::bind(guard.bind_path()).unwrap();
        drop(guard);

        let server = thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&stream);
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut content_len = 0_usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap();
                        }
                    }
                }
                let mut body = vec![0_u8; content_len];
                reader.read_exact(&mut body).unwrap();
                if idx == 0 {
                    assert!(req_line.starts_with("PUT /machine-config HTTP/1.1"));
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(parsed["vcpu_count"], 2);
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker\r\n\r\n")
                        .unwrap();
                } else {
                    let err_body = br#"{"fault_message":"invalid config"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n",
                        err_body.len()
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.write_all(err_body).unwrap();
                }
                stream.flush().unwrap();
            }
        });

        let client = FirecrackerApiClient::new(deep);
        let ok = client
            .put_json(
                "/machine-config",
                &json!({"vcpu_count": 2, "mem_size_mib": 512}),
            )
            .unwrap();
        assert_eq!(ok, Value::Null);

        let err = client.put_json("/bad", &json!({})).unwrap_err().to_string();
        assert!(err.contains("HTTP 400"), "{err}");
        assert!(err.contains("invalid config"), "{err}");
        server.join().unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn firecracker_spawner_configures_zero_nic_vm_preserves_vsock_1025_and_stops_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("vmlinux-x86_64");
        let initrd = dir.path().join("initrd-x86_64.cpio.gz");
        let base_image = dir.path().join("base.ext4");
        fs::write(&kernel, b"fake-kernel").unwrap();
        fs::write(&initrd, b"fake-initrd").unwrap();
        let mut ext4 = vec![0_u8; 4096];
        ext4[0x438] = 0x53;
        ext4[0x439] = 0xEF;
        fs::write(&base_image, &ext4).unwrap();

        let sandbox_dir = dir.path().join("sbx-001");
        fs::create_dir(&sandbox_dir).unwrap();
        // Pre-bind vsock.sock_1025 as SmoltcpNetworkManager does before start().
        let net_listener = UnixListener::bind(sandbox_dir.join("vsock.sock_1025")).unwrap();
        // Stale sockets that FirecrackerSpawner MUST unlink before launching.
        fs::write(sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME), b"stale").unwrap();
        fs::write(sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME), b"stale").unwrap();

        // Fake Firecracker binary serving HTTP-over-UDS on `--api-sock` and recording every PUT.
        let fake_fc = dir.path().join("fake-firecracker");
        let record_path = sandbox_dir.join("api-calls.jsonl");
        fs::write(
            &fake_fc,
            format!(
                r#"#!/usr/bin/env python3
import json, os, signal, socket, sys

sock_path = sys.argv[sys.argv.index("--api-sock") + 1]
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)

running = True
def on_term(_sig, _frame):
    global running
    running = False
signal.signal(signal.SIGTERM, on_term)

log_path = {record_path:?}
srv.settimeout(0.05)
while running:
    try:
        conn, _ = srv.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    with conn:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if b"\r\n\r\n" not in data:
            continue
        header_part, rest = data.split(b"\r\n\r\n", 1)
        lines = header_part.decode().split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        cl = 0
        for h in lines[1:]:
            if h.lower().startswith("content-length:"):
                cl = int(h.split(":", 1)[1].strip())
        while len(rest) < cl:
            rest += conn.recv(cl - len(rest))
        body = json.loads(rest[:cl].decode()) if cl > 0 else None
        with open(log_path, "a") as f:
            f.write(json.dumps({{"method": method, "path": path, "body": body}}) + "\n")
        conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        if path == "/vsock":
            # Create dummy vsock.sock to mimic Firecracker binding its mux UDS.
            open(body["uds_path"], "w").close()
        if path == "/actions" and body.get("action_type") == "SendCtrlAltDel":
            running = False
            break
"#,
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_fc, fs::Permissions::from_mode(0o755)).unwrap();

        let spawner = FirecrackerSpawner::new(fake_fc, kernel, initrd);
        let sandbox_id = SandboxId::new();
        let spec = ProcessSpec {
            sandbox_id,
            architecture: SandboxArchitecture::X86_64,
            runtime: "default".to_string(),
            disk_path: sandbox_dir.clone(),
            source_image_path: base_image,
            disk_boot_mode: DiskBootMode::CloneFromBase,
            persist_processes: false,
            resources: None,
            network_attachment: NetworkAttachment::VsockFrames {
                listener_path: sandbox_dir.join("vsock.sock_1025"),
                port: 1025,
            },
            vm_net_fd: None,
            mounts: Vec::new(),
        };

        let handle = spawner.start(&spec).unwrap();
        assert_eq!(
            handle.agent_socket_protocol(),
            AgentSocketProtocol::VsockMux { port: 1024 }
        );
        assert!(handle.agent_socket_path().is_some());
        assert!(handle.runtime_pid().is_some());
        // Sandbox directory must be enforced to 0700.
        assert_eq!(
            fs::metadata(&sandbox_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Network listener socket must NOT have been unlinked.
        assert!(sandbox_dir.join("vsock.sock_1025").exists());

        // No saved state exists for this non-persistent sandbox; pause_and_save_and_stop
        // must fail closed with Unsupported because `persist_processes` was false.
        assert!(!spawner.has_saved_state(&sandbox_dir));
        assert!(spawner.validate_restore(&sandbox_dir).is_err());
        assert!(matches!(
            spawner.pause_and_save_and_stop(&handle, &sandbox_dir),
            Err(SandboxError::Unsupported { .. })
        ));
        assert!(spawner.discard_saved_state(&sandbox_dir).is_ok());

        // Stop must succeed and be idempotent.
        spawner.stop(&handle).unwrap();
        spawner.stop(&handle).unwrap();
        // vsock.sock_1025 still untouched (owned by SmoltcpNetworkManager).
        assert!(sandbox_dir.join("vsock.sock_1025").exists());
        drop(net_listener);

        let recorded: Vec<Value> = fs::read_to_string(&record_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let paths: Vec<&str> = recorded
            .iter()
            .map(|v| v["path"].as_str().unwrap())
            .collect();
        assert!(paths.contains(&"/machine-config"));
        assert!(paths.contains(&"/boot-source"));
        assert!(paths.contains(&"/drives/rootfs"));
        assert!(paths.contains(&"/vsock"));
        assert!(paths.contains(&"/entropy"));
        assert!(paths.contains(&"/actions"));
        assert!(
            !paths.iter().any(|p| p.contains("network-interfaces")),
            "Firecracker must NOT configure /network-interfaces: {paths:?}"
        );

        let drive = recorded
            .iter()
            .find(|v| v["path"] == "/drives/rootfs")
            .unwrap();
        assert_eq!(drive["body"]["path_on_host"], "./disk.img");
        assert_eq!(drive["body"]["is_root_device"], false);

        let vsock = recorded.iter().find(|v| v["path"] == "/vsock").unwrap();
        assert_eq!(vsock["body"]["guest_cid"], 3);
        assert_eq!(vsock["body"]["uds_path"], "./vsock.sock");
    }

    fn write_mock_snapshot_firecracker(
        script_path: &Path,
        record_path: &Path,
        fail_snapshot: bool,
    ) {
        let fail_flag = if fail_snapshot { "True" } else { "False" };
        fs::write(
            script_path,
            format!(
                r#"#!/usr/bin/env python3
import json, os, signal, socket, sys

if "--version" in sys.argv:
    print("Firecracker v1.18.0")
    sys.exit(0)

sock_path = sys.argv[sys.argv.index("--api-sock") + 1]
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)

running = True
def on_term(_sig, _frame):
    global running
    running = False
signal.signal(signal.SIGTERM, on_term)

log_path = {record_path:?}
fail_snapshot = {fail_flag}
restored = False
mib = 1024 * 1024
logical_len = 128 * mib

srv.settimeout(0.05)
while running:
    try:
        conn, _ = srv.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    with conn:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if b"\r\n\r\n" not in data:
            continue
        header_part, rest = data.split(b"\r\n\r\n", 1)
        lines = header_part.decode().split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        cl = 0
        for h in lines[1:]:
            if h.lower().startswith("content-length:"):
                cl = int(h.split(":", 1)[1].strip())
        while len(rest) < cl:
            rest += conn.recv(cl - len(rest))
        body = json.loads(rest[:cl].decode()) if cl > 0 else None
        with open(log_path, "a") as f:
            f.write(json.dumps({{"method": method, "path": path, "body": body}}) + "\n")

        if path == "/vsock":
            open(body["uds_path"], "w").close()
            conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        elif path == "/snapshot/load":
            restored = True
            open("./vsock.sock", "w").close()
            conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        elif path == "/snapshot/create":
            if fail_snapshot:
                err = json.dumps({{"fault_message": "simulated diff snapshot failure"}}).encode()
                conn.sendall(
                    f"HTTP/1.1 500 Internal Server Error\r\nContent-Length: {{len(err)}}\r\n\r\n".encode()
                    + err
                )
            else:
                with open(body["snapshot_path"], "wb") as sf:
                    sf.write(b"fc-vmstate-v2" if restored else b"fc-vmstate-v1")
                with open(body["mem_file_path"], "wb") as mf:
                    mf.truncate(logical_len)
                    if not restored:
                        # 1st pause (cold boot): dirty extents at 0 MiB and 32 MiB.
                        mf.seek(0)
                        mf.write(b"\x11" * 4096)
                        mf.seek(32 * mib)
                        mf.write(b"\x22" * 4096)
                    else:
                        # 2nd pause (post-restore Diff): overwrite 32 MiB and dirty 64 MiB;
                        # leave 0 MiB as a hole so overlay preserves 0x11 from active-base.mem!
                        mf.seek(32 * mib)
                        mf.write(b"\x44" * 4096)
                        mf.seek(64 * mib)
                        mf.write(b"\x88" * 4096)
                conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        elif path == "/actions" and body and body.get("action_type") == "SendCtrlAltDel":
            conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            running = False
            break
        else:
            conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
"#,
            ),
        )
        .unwrap();
        fs::set_permissions(script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn multi_pause_diff_snapshot_overlay_restore_and_cleanup_roundtrip() {
        use std::os::unix::fs::{FileExt, MetadataExt};

        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("sandboxes");
        let sandbox_id = SandboxId::new();
        let sandbox_dir = root_dir.join(sandbox_id.to_string());
        fs::create_dir_all(&sandbox_dir).unwrap();

        let kernel = dir.path().join("vmlinux-x86_64");
        let initrd = dir.path().join("initrd-x86_64.cpio.gz");
        let base_image = dir.path().join("base.ext4");
        fs::write(&kernel, b"kernel-v1").unwrap();
        fs::write(&initrd, b"initrd-v1").unwrap();
        let expected_kernel_sha = file_sha256_hex(&kernel).unwrap();
        let mut ext4 = vec![0_u8; 4096];
        ext4[0x438] = 0x53;
        ext4[0x439] = 0xEF;
        fs::write(&base_image, &ext4).unwrap();

        let fake_fc = dir.path().join("fake-fc-snapshot");
        let record_path = dir.path().join("api-calls.jsonl");
        write_mock_snapshot_firecracker(&fake_fc, &record_path, false);

        let spawner = FirecrackerSpawner::new(fake_fc, kernel.clone(), initrd)
            .with_architecture(SandboxArchitecture::X86_64);

        // 1. Cold boot with persist_processes = true.
        let cold_spec = ProcessSpec {
            sandbox_id,
            architecture: SandboxArchitecture::X86_64,
            runtime: "default".to_string(),
            disk_path: sandbox_dir.clone(),
            source_image_path: base_image.clone(),
            disk_boot_mode: DiskBootMode::CloneFromBase,
            persist_processes: true,
            resources: None,
            network_attachment: NetworkAttachment::VsockFrames {
                listener_path: sandbox_dir.join("vsock.sock_1025"),
                port: 1025,
            },
            vm_net_fd: None,
            mounts: Vec::new(),
        };
        let handle1 = spawner.start(&cold_spec).expect("cold start");
        assert!(!spawner.has_saved_state(&sandbox_dir));
        assert!(!sandbox_dir.join(ACTIVE_BASE_MEM_FILE).exists());

        // Mutate kernel while VM runs -> manifest must still record boot-time digest.
        fs::write(&kernel, b"kernel-v2").unwrap();

        // 2. First pause (cold boot): Diff snapshot renamed directly to vm.mem.
        let manifest_path = spawner
            .pause_and_save_and_stop(&handle1, &sandbox_dir)
            .expect("first pause");
        assert!(spawner.has_saved_state(&sandbox_dir));
        assert_eq!(
            fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let manifest1: VmStateManifest =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        assert_eq!(manifest1.version, 1);
        assert_eq!(manifest1.kernel_sha256, expected_kernel_sha);
        assert_eq!(manifest1.firecracker_version, "Firecracker v1.18.0");
        assert_eq!(manifest1.architecture, SandboxArchitecture::X86_64);
        assert_eq!(
            fs::metadata(sandbox_dir.join(&manifest1.disk_path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );

        // Kernel mismatch rejects validate_restore without discarding state.
        assert!(spawner.validate_restore(&sandbox_dir).is_err());
        assert!(spawner.has_saved_state(&sandbox_dir));
        fs::write(&kernel, b"kernel-v1").unwrap();
        spawner
            .validate_restore(&sandbox_dir)
            .expect("manifest validates once kernel matches");

        // 3. First restore: clones vm.mem -> active-base.mem and calls PUT /snapshot/load.
        let restore_spec = ProcessSpec {
            sandbox_id,
            architecture: SandboxArchitecture::X86_64,
            runtime: "default".to_string(),
            disk_path: sandbox_dir.clone(),
            source_image_path: base_image,
            disk_boot_mode: DiskBootMode::RestoreFromState,
            persist_processes: true,
            resources: None,
            network_attachment: NetworkAttachment::VsockFrames {
                listener_path: sandbox_dir.join("vsock.sock_1025"),
                port: 1025,
            },
            vm_net_fd: None,
            mounts: Vec::new(),
        };
        let handle2 = spawner.start(&restore_spec).expect("first restore");
        let active_base_path = sandbox_dir.join(ACTIVE_BASE_MEM_FILE);
        assert!(active_base_path.is_file());
        assert_eq!(
            fs::metadata(&active_base_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Engine calls discard_saved_state right after Running: must delete manifest
        // and checkpoints/ while leaving active-base.mem intact!
        spawner.discard_saved_state(&sandbox_dir).unwrap();
        assert!(!spawner.has_saved_state(&sandbox_dir));
        assert!(!sandbox_dir.join(CHECKPOINTS_DIR).exists());
        assert!(
            active_base_path.is_file(),
            "discard_saved_state must NOT remove active-base.mem while restored VM runs"
        );

        // 4. Second pause (post-restore): overlays 2nd Diff SEEK_DATA extents onto active-base.mem!
        let manifest2_path = spawner
            .pause_and_save_and_stop(&handle2, &sandbox_dir)
            .expect("second pause");
        assert!(spawner.has_saved_state(&sandbox_dir));
        assert!(
            !active_base_path.exists(),
            "pause_and_save_and_stop must clean up old active-base.mem after stopping paused VM"
        );
        let manifest2: VmStateManifest =
            serde_json::from_slice(&fs::read(&manifest2_path).unwrap()).unwrap();
        assert_ne!(manifest1.mem_path, manifest2.mem_path);

        let mem2_path = sandbox_dir.join(&manifest2.mem_path);
        let ckpt2_dir = mem2_path.parent().unwrap();
        assert!(
            !ckpt2_dir.join(CHECKPOINT_DIFF_MEM_FILE).exists(),
            "staging diff.mem must be removed after overlay"
        );
        let mem2_meta = fs::metadata(&mem2_path).unwrap();
        let mib: u64 = 1024 * 1024;
        assert_eq!(mem2_meta.len(), 128 * mib);
        assert!(
            mem2_meta.blocks() * 512 < 4 * mib,
            "2nd-pause vm.mem must stay sparse (allocated={}, logical={})",
            mem2_meta.blocks() * 512,
            mem2_meta.len()
        );

        // Verify overlaid memory contains 0x11 @ 0 MiB (from 1st pause), 0x44 @ 32 MiB
        // (overwritten in 2nd pause), 0x88 @ 64 MiB (new in 2nd pause), and 0x00 in holes!
        let mem2_file = File::open(&mem2_path).unwrap();
        let mut page = vec![0_u8; 4096];
        mem2_file.read_exact_at(&mut page, 0).unwrap();
        assert_eq!(page, vec![0x11_u8; 4096]);
        mem2_file.read_exact_at(&mut page, 16 * mib).unwrap();
        assert!(page.iter().all(|&b| b == 0));
        mem2_file.read_exact_at(&mut page, 32 * mib).unwrap();
        assert_eq!(page, vec![0x44_u8; 4096]);
        mem2_file.read_exact_at(&mut page, 64 * mib).unwrap();
        assert_eq!(page, vec![0x88_u8; 4096]);
        mem2_file.read_exact_at(&mut page, 96 * mib).unwrap();
        assert!(page.iter().all(|&b| b == 0));

        // 5. Second restore + normal stop cleans up active-base.mem.
        let handle3 = spawner.start(&restore_spec).expect("second restore");
        assert!(active_base_path.is_file());
        spawner.stop(&handle3).expect("stop after second restore");
        assert!(
            !active_base_path.exists(),
            "stop() must clean up active-base.mem"
        );

        // Inspect recorded API calls for exact Firecracker protocol conformance.
        let recorded: Vec<Value> = fs::read_to_string(&record_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let machine_cfg = recorded
            .iter()
            .find(|v| v["path"] == "/machine-config")
            .unwrap();
        assert_eq!(machine_cfg["body"]["track_dirty_pages"], true);

        let snap_creates: Vec<&Value> = recorded
            .iter()
            .filter(|v| v["path"] == "/snapshot/create")
            .collect();
        assert_eq!(snap_creates.len(), 2);
        for sc in snap_creates {
            assert_eq!(sc["body"]["snapshot_type"], "Diff");
        }

        let snap_loads: Vec<&Value> = recorded
            .iter()
            .filter(|v| v["path"] == "/snapshot/load")
            .collect();
        assert_eq!(snap_loads.len(), 2);
        for sl in snap_loads {
            assert_eq!(sl["body"]["mem_backend"]["backend_type"], "File");
            assert!(sl["body"]["mem_backend"]["backend_path"]
                .as_str()
                .unwrap()
                .ends_with(ACTIVE_BASE_MEM_FILE));
            assert_eq!(sl["body"]["track_dirty_pages"], true);
            assert_eq!(sl["body"]["resume_vm"], true);
        }
    }

    #[test]
    fn failed_pause_and_save_cleans_staging_resumes_vm_and_preserves_active_base_mem() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("sandboxes");
        let sandbox_id = SandboxId::new();
        let sandbox_dir = root_dir.join(sandbox_id.to_string());
        fs::create_dir_all(&sandbox_dir).unwrap();

        let kernel = dir.path().join("vmlinux-x86_64");
        let initrd = dir.path().join("initrd-x86_64.cpio.gz");
        let base_image = dir.path().join("base.ext4");
        fs::write(&kernel, b"kernel-v1").unwrap();
        fs::write(&initrd, b"initrd-v1").unwrap();
        let mut ext4 = vec![0_u8; 4096];
        ext4[0x438] = 0x53;
        ext4[0x439] = 0xEF;
        fs::write(&base_image, &ext4).unwrap();

        let fake_fc = dir.path().join("fake-fc-fail-snap");
        let record_path = dir.path().join("api-calls.jsonl");
        write_mock_snapshot_firecracker(&fake_fc, &record_path, true);

        // Seed a valid initial checkpoint so we can restore into a VM with active-base.mem.
        let checkpoints_root = sandbox_dir.join(CHECKPOINTS_DIR);
        let (ckpt_id, ckpt_dir) = create_unique_checkpoint_dir(&checkpoints_root).unwrap();
        fs::write(ckpt_dir.join(CHECKPOINT_STATE_FILE), b"state").unwrap();
        fs::write(ckpt_dir.join(CHECKPOINT_MEM_FILE), vec![0_u8; 4096]).unwrap();
        fs::write(ckpt_dir.join(CHECKPOINT_DISK_FILE), &ext4).unwrap();
        fs::set_permissions(
            ckpt_dir.join(CHECKPOINT_DISK_FILE),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        let manifest = VmStateManifest {
            version: VM_STATE_MANIFEST_VERSION,
            state_path: format!("{CHECKPOINTS_DIR}/{ckpt_id}/{CHECKPOINT_STATE_FILE}"),
            mem_path: format!("{CHECKPOINTS_DIR}/{ckpt_id}/{CHECKPOINT_MEM_FILE}"),
            disk_path: format!("{CHECKPOINTS_DIR}/{ckpt_id}/{CHECKPOINT_DISK_FILE}"),
            egress_ca_path: None,
            egress_ca_sha256: None,
            kernel_sha256: file_sha256_hex(&kernel).unwrap(),
            initrd_sha256: file_sha256_hex(&initrd).unwrap(),
            cmdline: "console=ttyS0".to_string(),
            vcpus: 2,
            memory_mib: 2048,
            firecracker_version: "Firecracker v1.18.0".to_string(),
            architecture: SandboxArchitecture::X86_64,
        };
        write_manifest_atomic(&sandbox_dir, &manifest).unwrap();

        let spawner = FirecrackerSpawner::new(fake_fc, kernel, initrd)
            .with_architecture(SandboxArchitecture::X86_64);
        let restore_spec = ProcessSpec {
            sandbox_id,
            architecture: SandboxArchitecture::X86_64,
            runtime: "default".to_string(),
            disk_path: sandbox_dir.clone(),
            source_image_path: base_image,
            disk_boot_mode: DiskBootMode::RestoreFromState,
            persist_processes: true,
            resources: None,
            network_attachment: NetworkAttachment::VsockFrames {
                listener_path: sandbox_dir.join("vsock.sock_1025"),
                port: 1025,
            },
            vm_net_fd: None,
            mounts: Vec::new(),
        };
        let handle = spawner.start(&restore_spec).expect("restore");
        spawner.discard_saved_state(&sandbox_dir).unwrap();
        assert!(sandbox_dir.join(ACTIVE_BASE_MEM_FILE).is_file());

        let err = spawner
            .pause_and_save_and_stop(&handle, &sandbox_dir)
            .unwrap_err()
            .to_string();
        assert!(err.contains("simulated diff snapshot failure"), "{err}");
        assert!(!spawner.has_saved_state(&sandbox_dir));
        assert!(
            fs::read_dir(sandbox_dir.join(CHECKPOINTS_DIR))
                .unwrap()
                .next()
                .is_none(),
            "failed staging checkpoint dir must be cleaned up"
        );
        assert!(
            sandbox_dir.join(ACTIVE_BASE_MEM_FILE).is_file(),
            "failed pause must leave active-base.mem intact for the resumed VM"
        );

        spawner.stop(&handle).unwrap();
        assert!(!sandbox_dir.join(ACTIVE_BASE_MEM_FILE).exists());

        let recorded: Vec<Value> = fs::read_to_string(&record_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let vm_states: Vec<&str> = recorded
            .iter()
            .filter(|v| v["path"] == "/vm")
            .map(|v| v["body"]["state"].as_str().unwrap())
            .collect();
        assert_eq!(vm_states, vec!["Paused", "Resumed"]);
    }
}
