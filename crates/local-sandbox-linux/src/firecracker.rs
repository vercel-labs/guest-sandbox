//! Firecracker microVM HTTP-over-UDS client, dedicated `PR_SET_PDEATHSIG`
//! spawner thread, and [`ProcessSpawner`] implementation (RFC 0013).

use crate::config::validate_ext4_disk_image;
use local_sandbox_core::{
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
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::UnixStream,
    },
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
             local_sandbox.rosetta=0 local_sandbox.net=vsock:{vsock_net_port} \
             local_sandbox.hostname=sbx-{short_id} local_sandbox.poweroff=reboot"
        ),
        SandboxArchitecture::Arm64 => format!(
            "console=ttyAMA0 panic=1 local_sandbox.rosetta=0 \
             local_sandbox.net=vsock:{vsock_net_port} local_sandbox.hostname=sbx-{short_id}"
        ),
    }
}

/// Build the Linux kernel command line for an air-gapped Firecracker OCI unpacker boot.
#[must_use]
pub fn build_unpack_cmdline(architecture: SandboxArchitecture, unpack_vsock_port: u32) -> String {
    match architecture {
        SandboxArchitecture::X86_64 => format!(
            "console=ttyS0 8250.nr_uarts=1 reboot=k panic=1 pci=off \
             local_sandbox.mode=unpack local_sandbox.unpack_transport=vsock:{unpack_vsock_port} \
             local_sandbox.rosetta=0 local_sandbox.poweroff=reboot"
        ),
        SandboxArchitecture::Arm64 => format!(
            "console=ttyAMA0 panic=1 local_sandbox.mode=unpack \
             local_sandbox.unpack_transport=vsock:{unpack_vsock_port} local_sandbox.rosetta=0"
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
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SandboxError::invalid_request(format!(
                    "refusing to write console log over symlink {}",
                    path.display()
                )));
            }
            Ok(_) | Err(_) => {}
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| {
                SandboxError::provider(format!(
                    "failed opening console log {}: {error}",
                    path.display()
                ))
            })?;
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

/// Format the last 40 lines of a console log for error messages.
#[must_use]
pub(crate) fn format_console_tail(console_text: &str) -> String {
    let lines: Vec<&str> = console_text.lines().collect();
    let start = lines.len().saturating_sub(40);
    let tail = lines[start..].join("\n");
    if tail.is_empty() {
        "guest console log was empty".to_string()
    } else {
        format!("--- guest console tail ---\n{tail}")
    }
}

/// Attach `PR_SET_PDEATHSIG(SIGKILL)` and close the fork-to-`prctl` race window
/// by verifying `getppid()` still matches `parent_pid`.
///
/// This is the ONLY `unsafe` function in `crates/local-sandbox-linux`.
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

/// Live Firecracker microVM process implementing [`RunningProcess`].
#[derive(Debug)]
pub struct FirecrackerProcess {
    sandbox_id: SandboxId,
    token: String,
    pid: u32,
    architecture: SandboxArchitecture,
    sandbox_dir: PathBuf,
    console_log_path: PathBuf,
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
            self.cleanup_runtime_sockets();
            return Ok(());
        };
        drop(guard);

        let result = terminate_firecracker_child(
            &mut child,
            &self.sandbox_dir,
            self.architecture,
            VM_STOP_TIMEOUT,
        );
        self.cleanup_runtime_sockets();
        result
    }

    fn cleanup_runtime_sockets(&self) {
        let _ = unlink_stale_socket(&self.sandbox_dir.join(FIRECRACKER_API_SOCKET_NAME));
        let _ = unlink_stale_socket(&self.sandbox_dir.join(FIRECRACKER_VSOCK_SOCKET_NAME));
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
        self.cleanup_runtime_sockets();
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
            spawner_thread: Arc::new(Mutex::new(None)),
        }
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
}

impl ProcessSpawner for FirecrackerSpawner {
    #[allow(clippy::too_many_lines)]
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        if spec.disk_boot_mode == DiskBootMode::RestoreFromState {
            return Err(SandboxError::unsupported("persistent_processes"));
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
                "firecracker binary not found at {} (set LOCAL_SANDBOX_VMM_BINARY or pass --vmm-binary)",
                self.vmm_binary.display()
            )));
        }
        if !self.kernel_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest Linux kernel not found at {} (set LOCAL_SANDBOX_KERNEL or pass --kernel)",
                self.kernel_path.display()
            )));
        }
        if !self.initrd_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest initrd not found at {} (set LOCAL_SANDBOX_INITRD or pass --initrd)",
                self.initrd_path.display()
            )));
        }

        let sandbox_dir = spec.disk_path.clone();
        enforce_private_dir(&sandbox_dir)?;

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

        let pid = child.id();
        Ok(ProcessHandle::new(Arc::new(FirecrackerProcess {
            sandbox_id: spec.sandbox_id,
            token: format!("firecracker:{pid}"),
            pid,
            architecture: spec.architecture,
            sandbox_dir,
            console_log_path,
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

    fn has_saved_state(&self, _sandbox_dir: &Path) -> bool {
        false
    }

    fn validate_restore(&self, _sandbox_dir: &Path) -> SandboxResult<()> {
        Err(SandboxError::unsupported("persistent_processes"))
    }

    fn pause_and_save_and_stop(
        &self,
        _handle: &ProcessHandle,
        _sandbox_dir: &Path,
    ) -> SandboxResult<PathBuf> {
        Err(SandboxError::unsupported("persistent_processes"))
    }

    fn discard_saved_state(&self, _sandbox_dir: &Path) -> SandboxResult<()> {
        Ok(())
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
        assert!(x86.contains("local_sandbox.rosetta=0"));
        assert!(x86.contains("local_sandbox.net=vsock:1025"));
        assert!(x86.contains(&format!("local_sandbox.hostname=sbx-{short}")));
        assert!(x86.contains("local_sandbox.poweroff=reboot"));

        let arm = build_normal_cmdline(id, SandboxArchitecture::Arm64, 1025);
        assert!(arm.contains("console=ttyAMA0 panic=1"));
        assert!(arm.contains("local_sandbox.rosetta=0"));
        assert!(arm.contains("local_sandbox.net=vsock:1025"));
        assert!(arm.contains(&format!("local_sandbox.hostname=sbx-{short}")));
        assert!(!arm.contains("local_sandbox.poweroff=reboot"));

        let x86_unpack = build_unpack_cmdline(SandboxArchitecture::X86_64, 1026);
        assert!(x86_unpack.contains("local_sandbox.mode=unpack"));
        assert!(x86_unpack.contains("local_sandbox.unpack_transport=vsock:1026"));
        assert!(x86_unpack.contains("local_sandbox.rosetta=0"));
        assert!(x86_unpack.contains("local_sandbox.poweroff=reboot"));

        let arm_unpack = build_unpack_cmdline(SandboxArchitecture::Arm64, 1026);
        assert!(arm_unpack.contains("console=ttyAMA0 panic=1"));
        assert!(arm_unpack.contains("local_sandbox.mode=unpack"));
        assert!(arm_unpack.contains("local_sandbox.unpack_transport=vsock:1026"));
        assert!(!arm_unpack.contains("local_sandbox.poweroff=reboot"));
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

        // Phase 1 stubs behave as specified.
        assert!(!spawner.has_saved_state(&sandbox_dir));
        assert!(matches!(
            spawner.validate_restore(&sandbox_dir),
            Err(SandboxError::Unsupported { .. })
        ));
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
}
