//! Supervision and JSON-lines protocol client for the first-party
//! `tools/guest-sandbox-vz` Swift runner.

use guest_sandbox_core::{
    runtime::{open_log_file_nofollow_truncate, retry_interrupted_io},
    SandboxError, SandboxResult,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

#[cfg(unix)]
use command_fds::{CommandFdExt, FdMapping};
#[cfg(unix)]
use std::{
    os::{
        fd::{OwnedFd, RawFd},
        unix::{net::UnixStream, process::ExitStatusExt},
    },
    sync::Weak,
};

/// Wire protocol version required from `guest-sandbox-vz`.
pub const VZ_RUNNER_PROTOCOL_VERSION: u16 = 1;
/// Child file descriptor number used for inherited `socketpair` network attachment.
#[cfg(unix)]
pub const VZ_RUNNER_NET_FD: RawFd = 3;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_MAX_BYTES: usize = 64 * 1024;
const CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(30);
const SAVE_RESTORE_TIMEOUT: Duration = Duration::from_mins(2);

/// Build metadata reported by `guest-sandbox-vz --version-json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VzRunnerBuild {
    /// Runner version string.
    pub version: String,
    /// Deterministic source-derived build key.
    pub build_key: String,
    /// Git commit revision used to build the runner.
    pub source_revision: String,
}

#[derive(Debug, Deserialize)]
struct VzRunnerVersionResponse {
    protocol_version: u16,
    build: VzRunnerBuild,
}

/// Host virtualization capabilities returned by `{"op":"capabilities"}`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VzCapabilities {
    /// Wire protocol version (`1`).
    pub protocol_version: u16,
    /// Host macOS version string.
    pub macos_version: String,
    /// Host architecture (`"arm64"` or `"x86_64"`).
    pub arch: String,
    /// Whether Apple Rosetta for Linux is installed on the host.
    pub rosetta_available: bool,
    /// Whether nested virtualization is supported on this host.
    pub nested_virtualization_supported: bool,
    /// Whether `VZVirtualMachine` save/restore is supported without Rosetta.
    pub save_restore_supported: bool,
    /// Whether `VZVirtualMachine` save/restore is supported with Rosetta attached.
    pub save_restore_with_rosetta_supported: bool,
}

/// Host directory shared into the guest via `VZSingleDirectoryShare`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VzShareSpec {
    /// Virtio-fs mount tag visible inside the guest.
    pub tag: String,
    /// Host directory path to expose.
    pub host_path: PathBuf,
    /// Whether the guest sees a read-only mount.
    pub read_only: bool,
}

/// VM configuration sent with `start` and `restore_and_resume`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VzVmConfig {
    /// Path to the uncompressed Linux kernel image (`vmlinux-arm64`).
    pub kernel: PathBuf,
    /// Optional path to the initial ramdisk (`initrd-arm64.cpio.gz`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd: Option<PathBuf>,
    /// Optional Linux kernel command line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    /// Path to the raw ext4 block device image.
    pub disk: PathBuf,
    /// Number of virtual CPUs.
    pub vcpus: u16,
    /// Guest RAM in mebibytes.
    pub memory_mib: u64,
    /// Optional base64-encoded `VZGenericMachineIdentifier`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id_b64: Option<String>,
    /// Optional guest MAC address (`xx:xx:xx:xx:xx:xx`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Optional inherited `SOCK_DGRAM` file descriptor number (typically `3`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_fd: Option<i32>,
    /// Optional Unix socket path bridged to guest vsock port 1024.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vsock_socket: Option<PathBuf>,
    /// Optional host file path capturing guest serial console output (`hvc0`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub console_log: Option<PathBuf>,
    /// Whether to attach Rosetta (`vz-rosetta`) when available.
    pub rosetta: bool,
    /// Host directory shares (`VZSingleDirectoryShare`).
    pub shares: Vec<VzShareSpec>,
}

/// Result returned by `{"op":"start", ...}`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct VzStartResult {
    /// Host PID of the `guest-sandbox-vz` runner process.
    pub pid: u32,
    /// Persisted base64 `VZGenericMachineIdentifier`.
    pub machine_id_b64: String,
    /// Attached virtio-net MAC address, or `None` when air-gapped.
    pub mac: Option<String>,
    /// Whether Rosetta was actually attached to this VM.
    pub rosetta_attached: bool,
    /// Whether this VM configuration passed `validateSaveRestoreSupport()`.
    pub save_restore_supported: bool,
}

/// Result returned by `{"op":"pause_and_save", ...}`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct VzPauseAndSaveResult {
    /// Path where the `.vzstate` file was atomically written.
    pub state_path: PathBuf,
    /// Optional path where the immutable disk snapshot clone was written.
    pub snapshot_disk_path: Option<PathBuf>,
}

/// Result returned by `{"op":"restore_and_resume", ...}`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct VzRestoreAndResumeResult {
    /// Host PID of the restored `guest-sandbox-vz` runner process.
    pub pid: u32,
    /// Persisted base64 `VZGenericMachineIdentifier`.
    pub machine_id_b64: String,
    /// Attached virtio-net MAC address, or `None` when air-gapped.
    pub mac: Option<String>,
    /// Whether Rosetta was attached to the restored VM.
    pub rosetta_attached: bool,
}

/// Unsolicited guest-exit event emitted on runner stdout.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct VzGuestStoppedEvent {
    /// Exit reason (`"poweroff"` or `"error"`).
    pub reason: String,
    /// Optional error message when `reason == "error"`.
    pub error: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RunnerExit {
    code: Option<i32>,
    signal: Option<i32>,
}

#[derive(Debug, Default)]
struct RunnerReadState {
    responses: HashMap<u64, Value>,
    guest_stopped: Option<VzGuestStoppedEvent>,
    stdout_eof: bool,
    read_error: Option<String>,
}

#[derive(Debug, Default)]
struct RunnerShared {
    state: Mutex<RunnerReadState>,
    notify: Condvar,
}

#[derive(Debug)]
struct RunnerProcessState {
    child: Option<Child>,
    exit: Option<RunnerExit>,
    monitor_error: Option<String>,
}

impl RunnerProcessState {
    fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            exit: None,
            monitor_error: None,
        }
    }

    fn refresh_exit(&mut self) -> std::io::Result<bool> {
        let Some(child) = self.child.as_mut() else {
            return Ok(true);
        };
        let status = match retry_interrupted_io(|| child.try_wait()) {
            Ok(status) => status,
            Err(error) => {
                self.monitor_error
                    .get_or_insert_with(|| format!("vz runner process inspection failed: {error}"));
                return Err(error);
            }
        };
        let Some(status) = status else {
            return Ok(false);
        };
        self.record_exit(status);
        Ok(true)
    }

    fn record_exit(&mut self, status: ExitStatus) {
        self.exit = Some(RunnerExit {
            code: status.code(),
            #[cfg(unix)]
            signal: status.signal(),
            #[cfg(not(unix))]
            signal: None,
        });
        self.child = None;
    }
}

/// Validate a `guest-sandbox-vz` executable via `--version-json` and return its build identity.
pub fn probe_vz_runner(binary: &Path) -> SandboxResult<VzRunnerBuild> {
    let output = run_version_probe(binary, PROBE_TIMEOUT)?;
    let parsed: VzRunnerVersionResponse = serde_json::from_slice(&output).map_err(|error| {
        SandboxError::provider(format!(
            "vz_runner_probe: {} returned invalid --version-json: {error}",
            binary.display()
        ))
    })?;
    if parsed.protocol_version != VZ_RUNNER_PROTOCOL_VERSION {
        return Err(SandboxError::provider(format!(
            "vz_runner_protocol_mismatch: runner={} expected={VZ_RUNNER_PROTOCOL_VERSION}",
            parsed.protocol_version
        )));
    }
    Ok(parsed.build)
}

/// Query host virtualization capabilities from a `guest-sandbox-vz` runner binary.
pub fn query_vz_capabilities(binary: &Path) -> SandboxResult<VzCapabilities> {
    #[cfg(unix)]
    let session = VzRunnerSession::spawn(binary, None, None)?;
    #[cfg(not(unix))]
    let session = VzRunnerSession::spawn(binary, None)?;

    let result = session.capabilities();
    let _ = session.close_and_wait(Duration::from_secs(3));
    let caps = result?;
    if caps.protocol_version != VZ_RUNNER_PROTOCOL_VERSION {
        return Err(SandboxError::provider(format!(
            "vz_runner_protocol_mismatch: capabilities protocol_version={} expected={VZ_RUNNER_PROTOCOL_VERSION}",
            caps.protocol_version
        )));
    }
    Ok(caps)
}

#[cfg(unix)]
fn run_version_probe(binary: &Path, timeout: Duration) -> SandboxResult<Vec<u8>> {
    let (mut reader, writer) = UnixStream::pair().map_err(|error| {
        SandboxError::provider(format!("vz_runner_probe: socketpair failed: {error}"))
    })?;
    reader.set_nonblocking(true).map_err(|error| {
        SandboxError::provider(format!("vz_runner_probe: set_nonblocking failed: {error}"))
    })?;
    let mut child = Command::new(binary)
        .arg("--version-json")
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            SandboxError::provider(format!(
                "vz_runner_probe: failed to spawn {}: {error}",
                binary.display()
            ))
        })?;

    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    let status = loop {
        drain_probe_stream(&mut reader, &mut bytes).map_err(|error| {
            let _ = child.kill();
            let _ = child.wait();
            SandboxError::provider(format!("vz_runner_probe: {error}"))
        })?;
        match retry_interrupted_io(|| child.try_wait()) {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SandboxError::provider(format!(
                    "vz_runner_probe: failed inspecting {}: {error}",
                    binary.display()
                )));
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SandboxError::provider(format!(
                "vz_runner_probe: {} --version-json timed out after {}ms",
                binary.display(),
                timeout.as_millis()
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    drain_probe_stream(&mut reader, &mut bytes)
        .map_err(|error| SandboxError::provider(format!("vz_runner_probe: {error}")))?;
    if !status.success() {
        return Err(SandboxError::provider(format!(
            "vz_runner_probe: {} --version-json exited with {status}",
            binary.display()
        )));
    }
    Ok(bytes)
}

#[cfg(unix)]
fn drain_probe_stream(stream: &mut UnixStream, bytes: &mut Vec<u8>) -> std::io::Result<()> {
    let mut buf = [0_u8; 4096];
    loop {
        match retry_interrupted_io(|| stream.read(&mut buf)) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if bytes.len() + n > PROBE_MAX_BYTES {
                    return Err(std::io::Error::other("version output exceeded 64 KiB"));
                }
                bytes.extend_from_slice(&buf[..n]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

#[cfg(not(unix))]
fn run_version_probe(_binary: &Path, _timeout: Duration) -> SandboxResult<Vec<u8>> {
    Err(SandboxError::unsupported("vz_runner"))
}

/// Live `guest-sandbox-vz` child process supervised over JSON-lines stdin/stdout.
#[derive(Debug)]
pub struct VzRunnerSession {
    pid: u32,
    next_id: AtomicU64,
    stdin: Mutex<Option<ChildStdin>>,
    shared: Arc<RunnerShared>,
    lifecycle: Arc<Mutex<RunnerProcessState>>,
}

impl VzRunnerSession {
    /// Spawn a `guest-sandbox-vz` runner process, optionally inheriting `net_fd` at fd 3.
    #[cfg(unix)]
    pub fn spawn(
        binary: &Path,
        net_fd: Option<OwnedFd>,
        stderr_log_path: Option<&Path>,
    ) -> SandboxResult<Self> {
        let mut command = Command::new(binary);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        if let Some(log_path) = stderr_log_path {
            if let Some(parent) = log_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let file = open_log_file_nofollow_truncate(log_path).map_err(|error| {
                if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                    SandboxError::invalid_request(format!(
                        "refusing to write vz runner log through symlink {}",
                        log_path.display()
                    ))
                } else if error.kind() == std::io::ErrorKind::InvalidInput {
                    SandboxError::invalid_request(error.to_string())
                } else {
                    SandboxError::provider(format!(
                        "failed to create vz runner log {}: {error}",
                        log_path.display()
                    ))
                }
            })?;
            command.stderr(Stdio::from(file));
        } else {
            command.stderr(Stdio::null());
        }

        if let Some(fd) = net_fd {
            command
                .fd_mappings(vec![FdMapping {
                    parent_fd: fd,
                    child_fd: VZ_RUNNER_NET_FD,
                }])
                .map_err(|error| {
                    SandboxError::provider(format!(
                        "failed to map inherited net_fd for vz runner: {error}"
                    ))
                })?;
        }

        let mut child = command.spawn().map_err(|error| {
            SandboxError::provider(format!(
                "failed to spawn guest-sandbox-vz ({}): {error}",
                binary.display()
            ))
        })?;
        // Drop Command immediately so the parent closes its copy of the inherited net_fd.
        drop(command);

        let pid = child.id();
        let stdin = child.stdin.take().ok_or_else(|| {
            SandboxError::provider("guest-sandbox-vz child is missing stdin pipe")
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            SandboxError::provider("guest-sandbox-vz child is missing stdout pipe")
        })?;

        let shared = Arc::new(RunnerShared::default());
        let lifecycle = Arc::new(Mutex::new(RunnerProcessState::new(child)));
        spawn_stdout_reader(stdout, Arc::clone(&shared), Arc::downgrade(&lifecycle));

        Ok(Self {
            pid,
            next_id: AtomicU64::new(1),
            stdin: Mutex::new(Some(stdin)),
            shared,
            lifecycle,
        })
    }

    /// Spawn a `guest-sandbox-vz` runner process on non-Unix targets (unsupported).
    #[cfg(not(unix))]
    pub fn spawn(binary: &Path, stderr_log_path: Option<&Path>) -> SandboxResult<Self> {
        let _ = (binary, stderr_log_path);
        Err(SandboxError::unsupported("vz_runner"))
    }

    /// Host process ID of the `guest-sandbox-vz` runner.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Send `{"op":"capabilities"}` and parse the host capabilities.
    pub fn capabilities(&self) -> SandboxResult<VzCapabilities> {
        let data = self.send_request(json!({ "op": "capabilities" }), CONTROL_RPC_TIMEOUT)?;
        serde_json::from_value(data).map_err(|error| {
            SandboxError::provider(format!("invalid vz capabilities response: {error}"))
        })
    }

    /// Send `{"op":"start", ...}` to boot a VM inside this runner.
    pub fn start(&self, config: &VzVmConfig) -> SandboxResult<VzStartResult> {
        let mut payload = serde_json::to_value(config).map_err(|error| {
            SandboxError::provider(format!("failed to encode vz start request: {error}"))
        })?;
        payload
            .as_object_mut()
            .expect("VzVmConfig serializes as a JSON object")
            .insert("op".to_string(), json!("start"));
        let data = self.send_request(payload, CONTROL_RPC_TIMEOUT)?;
        serde_json::from_value(data)
            .map_err(|error| SandboxError::provider(format!("invalid vz start response: {error}")))
    }

    /// Send `{"op":"pause_and_save", ...}` to save VM state and optional APFS disk clone.
    pub fn pause_and_save(
        &self,
        state_path: &Path,
        snapshot_disk_path: Option<&Path>,
    ) -> SandboxResult<VzPauseAndSaveResult> {
        let mut payload = json!({
            "op": "pause_and_save",
            "state_path": state_path,
        });
        if let Some(disk_path) = snapshot_disk_path {
            payload
                .as_object_mut()
                .expect("object")
                .insert("snapshot_disk_path".to_string(), json!(disk_path));
        }
        let data = self.send_request(payload, SAVE_RESTORE_TIMEOUT)?;
        serde_json::from_value(data).map_err(|error| {
            SandboxError::provider(format!("invalid vz pause_and_save response: {error}"))
        })
    }

    /// Send `{"op":"resume"}` to resume a paused VM.
    pub fn resume(&self) -> SandboxResult<()> {
        let _ = self.send_request(json!({ "op": "resume" }), CONTROL_RPC_TIMEOUT)?;
        Ok(())
    }

    /// Send `{"op":"restore_and_resume", ...}` to restore a VM from `.vzstate`.
    pub fn restore_and_resume(
        &self,
        state_path: &Path,
        config: &VzVmConfig,
    ) -> SandboxResult<VzRestoreAndResumeResult> {
        let mut payload = serde_json::to_value(config).map_err(|error| {
            SandboxError::provider(format!(
                "failed to encode vz restore_and_resume request: {error}"
            ))
        })?;
        let obj = payload
            .as_object_mut()
            .expect("VzVmConfig serializes as a JSON object");
        obj.insert("op".to_string(), json!("restore_and_resume"));
        obj.insert("state_path".to_string(), json!(state_path));
        let data = self.send_request(payload, SAVE_RESTORE_TIMEOUT)?;
        serde_json::from_value(data).map_err(|error| {
            SandboxError::provider(format!("invalid vz restore_and_resume response: {error}"))
        })
    }

    /// Wait up to `timeout` for an unsolicited `guest_stopped` event from the VM.
    pub fn wait_for_guest_stopped(&self, timeout: Duration) -> SandboxResult<VzGuestStoppedEvent> {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| SandboxError::provider("vz runner read state lock poisoned"))?;
        loop {
            if let Some(event) = state.guest_stopped.clone() {
                return Ok(event);
            }
            if state.stdout_eof {
                let detail = state
                    .read_error
                    .clone()
                    .unwrap_or_else(|| "stdout reached EOF before guest_stopped event".to_string());
                return Err(SandboxError::provider(format!(
                    "guest-sandbox-vz exited before guest_stopped: {detail}"
                )));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(SandboxError::provider(format!(
                    "timed out after {}ms waiting for VM guest_stopped event",
                    timeout.as_millis()
                )));
            }
            let (next, _) = self
                .shared
                .notify
                .wait_timeout(state, deadline - now)
                .map_err(|_| SandboxError::provider("vz runner condvar lock poisoned"))?;
            state = next;
        }
    }

    /// Gracefully stop the VM (`{"op":"stop"}`) and reap the runner process, falling back
    /// to stdin EOF + SIGTERM + SIGKILL if needed. Idempotent on repeated calls.
    pub fn stop(&self, timeout: Duration) -> SandboxResult<()> {
        if self.is_reaped()? {
            self.close_stdin();
            return Ok(());
        }

        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(5_000);
        // Best-effort JSON-lines stop; if the guest already exited or stdin closed,
        // proceed directly to bounded reaping/fallback termination.
        let _ = self.send_request(
            json!({ "op": "stop", "timeout_ms": timeout_ms }),
            timeout + Duration::from_secs(2),
        );
        self.close_and_wait(Duration::from_secs(3))
    }

    /// Close runner stdin (triggering runner EOF cleanup) and wait/reap with bounded fallback.
    pub fn close_and_wait(&self, grace: Duration) -> SandboxResult<()> {
        self.close_stdin();
        let mut lifecycle = self
            .lifecycle
            .lock()
            .map_err(|_| SandboxError::provider("vz runner lifecycle lock poisoned"))?;
        if wait_for_runner_exit(&mut lifecycle, self.pid, grace)? {
            return Ok(());
        }
        #[cfg(unix)]
        {
            signal_runner_pid(self.pid, rustix::process::Signal::TERM)?;
            if !wait_for_runner_exit(&mut lifecycle, self.pid, Duration::from_secs(3))? {
                signal_runner_pid(self.pid, rustix::process::Signal::KILL)?;
                if !wait_for_runner_exit(&mut lifecycle, self.pid, Duration::from_secs(2))? {
                    return Err(SandboxError::provider(format!(
                        "guest-sandbox-vz process {} did not exit after TERM/KILL",
                        self.pid
                    )));
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(SandboxError::unsupported("vz_runner"))
        }
    }

    /// Return a non-secret diagnostic summary of the runner process and guest state.
    #[must_use]
    pub fn diagnostics_summary(&self) -> String {
        let guest_event = self
            .shared
            .state
            .lock()
            .ok()
            .and_then(|state| state.guest_stopped.clone());
        let proc_obs = self.lifecycle.lock().ok().map(|mut lifecycle| {
            let _ = lifecycle.refresh_exit();
            (lifecycle.exit.clone(), lifecycle.monitor_error.clone())
        });
        let proc_state = match proc_obs {
            Some((Some(exit), _)) => {
                format!("state=exited code={:?} signal={:?}", exit.code, exit.signal)
            }
            Some((None, Some(error))) => format!("state=monitor-failed error={error}"),
            _ => "state=running-or-unknown".to_string(),
        };
        match guest_event {
            Some(event) => format!(
                "{proc_state} guest_stopped={} guest_error={:?}",
                event.reason, event.error
            ),
            None => proc_state,
        }
    }

    fn is_reaped(&self) -> SandboxResult<bool> {
        let mut lifecycle = self
            .lifecycle
            .lock()
            .map_err(|_| SandboxError::provider("vz runner lifecycle lock poisoned"))?;
        lifecycle.refresh_exit().map_err(|error| {
            SandboxError::provider(format!(
                "failed to inspect guest-sandbox-vz process {}: {error}",
                self.pid
            ))
        })
    }

    fn close_stdin(&self) {
        if let Ok(mut guard) = self.stdin.lock() {
            *guard = None;
        }
    }

    fn send_request(&self, mut payload: Value, timeout: Duration) -> SandboxResult<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        payload
            .as_object_mut()
            .ok_or_else(|| SandboxError::provider("vz runner request must be a JSON object"))?
            .insert("id".to_string(), json!(id));

        let mut encoded = serde_json::to_vec(&payload).map_err(|error| {
            SandboxError::provider(format!("failed to serialize vz runner request: {error}"))
        })?;
        encoded.push(b'\n');

        {
            let mut stdin_guard = self
                .stdin
                .lock()
                .map_err(|_| SandboxError::provider("vz runner stdin lock poisoned"))?;
            let stdin = stdin_guard.as_mut().ok_or_else(|| {
                SandboxError::provider("guest-sandbox-vz control pipe is already closed")
            })?;
            stdin.write_all(&encoded).map_err(|error| {
                SandboxError::provider(format!(
                    "failed writing request to guest-sandbox-vz: {error}"
                ))
            })?;
            stdin.flush().map_err(|error| {
                SandboxError::provider(format!(
                    "failed flushing request to guest-sandbox-vz: {error}"
                ))
            })?;
        }

        let response = self.wait_for_response(id, timeout)?;
        let ok = response.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if ok {
            Ok(response.get("data").cloned().unwrap_or(Value::Null))
        } else {
            let code = response
                .get("error_code")
                .and_then(Value::as_str)
                .unwrap_or("vz_error");
            let message = response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown guest-sandbox-vz error");
            Err(map_runner_error(code, message))
        }
    }

    fn wait_for_response(&self, id: u64, timeout: Duration) -> SandboxResult<Value> {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| SandboxError::provider("vz runner read state lock poisoned"))?;
        loop {
            if let Some(response) = state.responses.remove(&id) {
                return Ok(response);
            }
            if state.stdout_eof {
                let detail = state
                    .read_error
                    .clone()
                    .unwrap_or_else(|| "stdout reached EOF".to_string());
                return Err(SandboxError::provider(format!(
                    "guest-sandbox-vz closed stdout before replying to request {id}: {detail}"
                )));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(SandboxError::provider(format!(
                    "timed out after {}ms waiting for guest-sandbox-vz response {id}",
                    timeout.as_millis()
                )));
            }
            let (next, _) = self
                .shared
                .notify
                .wait_timeout(state, deadline - now)
                .map_err(|_| SandboxError::provider("vz runner condvar lock poisoned"))?;
            state = next;
        }
    }
}

impl Drop for VzRunnerSession {
    fn drop(&mut self) {
        let _ = self.close_and_wait(Duration::from_millis(500));
    }
}

fn map_runner_error(code: &str, message: &str) -> SandboxError {
    match code {
        "unsupported" => SandboxError::unsupported(message),
        "invalid_request" => SandboxError::invalid_request(message),
        _ => SandboxError::provider(format!("guest-sandbox-vz ({code}): {message}")),
    }
}

#[cfg(unix)]
fn spawn_stdout_reader(
    stdout: std::process::ChildStdout,
    shared: Arc<RunnerShared>,
    lifecycle: Weak<Mutex<RunnerProcessState>>,
) {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    if let Ok(mut state) = shared.state.lock() {
                        state.stdout_eof = true;
                        shared.notify.notify_all();
                    }
                    break;
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    if let Ok(mut state) = shared.state.lock() {
                        if value.get("event").and_then(Value::as_str) == Some("guest_stopped") {
                            if let Ok(event) = serde_json::from_value::<VzGuestStoppedEvent>(value)
                            {
                                state.guest_stopped = Some(event);
                                shared.notify.notify_all();
                            }
                        } else if let Some(id) = value.get("id").and_then(Value::as_u64) {
                            state.responses.insert(id, value);
                            shared.notify.notify_all();
                        }
                    }
                }
                Err(error) => {
                    if let Ok(mut state) = shared.state.lock() {
                        state.read_error = Some(error.to_string());
                        state.stdout_eof = true;
                        shared.notify.notify_all();
                    }
                    break;
                }
            }
        }
        reap_runner_in_background(&lifecycle);
    });
}

#[cfg(unix)]
fn reap_runner_in_background(lifecycle: &Weak<Mutex<RunnerProcessState>>) {
    let mut backoff = Duration::from_millis(10);
    loop {
        let Some(lifecycle) = lifecycle.upgrade() else {
            return;
        };
        let done = lifecycle
            .lock()
            .map_or(true, |mut guard| guard.refresh_exit().unwrap_or(true));
        drop(lifecycle);
        if done {
            return;
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(200));
    }
}

#[cfg(unix)]
fn signal_runner_pid(pid: u32, signal: rustix::process::Signal) -> SandboxResult<()> {
    let raw = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| SandboxError::provider(format!("invalid vz runner pid {pid}")))?;
    match rustix::process::kill_process(raw, signal) {
        Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
        Err(error) => Err(SandboxError::provider(format!(
            "failed to signal guest-sandbox-vz pid {pid}: {error}"
        ))),
    }
}

fn wait_for_runner_exit(
    lifecycle: &mut RunnerProcessState,
    pid: u32,
    timeout: Duration,
) -> SandboxResult<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        if lifecycle.refresh_exit().map_err(|error| {
            SandboxError::provider(format!(
                "failed to inspect guest-sandbox-vz pid {pid}: {error}"
            ))
        })? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use guest_sandbox_core::SandboxErrorCode;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn write_fake_runner(dir: &Path, body: &str) -> PathBuf {
        let script = dir.join("fake-vz-runner");
        fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    #[test]
    fn probe_validates_version_json_and_rejects_protocol_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let good = write_fake_runner(
            dir.path(),
            r#"if [ "$1" = "--version-json" ]; then
  printf '%s\n' '{"protocol_version":1,"build":{"version":"0.1.0","build_key":"vz-v1-test","source_revision":"abc123"}}'
  exit 0
fi
exit 1"#,
        );
        let build = probe_vz_runner(&good).unwrap();
        assert_eq!(build.version, "0.1.0");
        assert_eq!(build.build_key, "vz-v1-test");
        assert_eq!(build.source_revision, "abc123");

        let bad_dir = tempfile::tempdir().unwrap();
        let bad = write_fake_runner(
            bad_dir.path(),
            r#"printf '%s\n' '{"protocol_version":99,"build":{"version":"0.1.0","build_key":"k","source_revision":"r"}}'"#,
        );
        let err = probe_vz_runner(&bad).unwrap_err().to_string();
        assert!(err.contains("vz_runner_protocol_mismatch"), "{err}");
    }

    #[test]
    fn runner_session_handles_capabilities_start_events_and_idempotent_stop() {
        let dir = tempfile::tempdir().unwrap();
        let seen_requests = dir.path().join("requests.jsonl");
        let script = write_fake_runner(
            dir.path(),
            &format!(
                r#"while IFS= read -r line; do
  printf '%s\n' "$line" >> "{}"
  case "$line" in
    *'"op":"capabilities"'*)
      printf '%s\n' '{{"id":1,"ok":true,"data":{{"protocol_version":1,"macos_version":"26.0","arch":"arm64","rosetta_available":true,"nested_virtualization_supported":true,"save_restore_supported":true,"save_restore_with_rosetta_supported":true}}}}'
      ;;
    *'"op":"start"'*)
      printf '%s\n' '{{"id":2,"ok":true,"data":{{"pid":4242,"machine_id_b64":"AAAA","mac":"52:54:00:12:34:56","rosetta_attached":true,"save_restore_supported":true}}}}'
      printf '%s\n' '{{"event":"guest_stopped","reason":"poweroff","error":null}}'
      ;;
    *'"op":"pause_and_save"'*)
      printf '%s\n' '{{"id":3,"ok":false,"error_code":"unsupported","error":"shares attached"}}'
      ;;
    *'"op":"stop"'*)
      printf '%s\n' '{{"id":4,"ok":true,"data":{{}}}}'
      exit 0
      ;;
  esac
done"#,
                seen_requests.display()
            ),
        );

        let (peer_a, peer_b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let session = VzRunnerSession::spawn(&script, Some(peer_a.into()), None).unwrap();
        // Verify parent closed its copy of peer_a by keeping peer_b only.
        drop(peer_b);

        let caps = session.capabilities().unwrap();
        assert_eq!(caps.protocol_version, 1);
        assert!(caps.rosetta_available);
        assert!(caps.save_restore_with_rosetta_supported);

        let started = session
            .start(&VzVmConfig {
                kernel: PathBuf::from("/tmp/vmlinux"),
                initrd: Some(PathBuf::from("/tmp/initrd")),
                cmdline: Some("console=hvc0".to_string()),
                disk: PathBuf::from("/tmp/disk.ext4"),
                vcpus: 2,
                memory_mib: 1024,
                machine_id_b64: None,
                mac: None,
                net_fd: Some(3),
                vsock_socket: Some(PathBuf::from("/tmp/vsock.sock")),
                console_log: Some(PathBuf::from("/tmp/console.log")),
                rosetta: true,
                shares: Vec::new(),
            })
            .unwrap();
        assert_eq!(started.mac.as_deref(), Some("52:54:00:12:34:56"));
        assert!(started.rosetta_attached);

        let event = session
            .wait_for_guest_stopped(Duration::from_secs(5))
            .unwrap();
        assert_eq!(event.reason, "poweroff");
        assert_eq!(event.error, None);

        let err = session
            .pause_and_save(Path::new("/tmp/s.vzstate"), None)
            .unwrap_err();
        assert_eq!(err.code(), SandboxErrorCode::Unsupported);

        session.stop(Duration::from_secs(2)).unwrap();
        // Repeated stop must be idempotent.
        session.stop(Duration::from_secs(2)).unwrap();
        assert!(session.diagnostics_summary().contains("state=exited"));
    }

    #[test]
    fn crashed_idle_runner_is_reaped_in_background_without_user_request() {
        let dir = tempfile::tempdir().unwrap();
        let script = write_fake_runner(dir.path(), "exit 42");
        let session = VzRunnerSession::spawn(&script, None, None).unwrap();
        let pid = session.pid();

        let deadline = Instant::now() + Duration::from_secs(3);
        while !guest_sandbox_core::runtime::unix_process_definitely_dead(pid) {
            assert!(
                Instant::now() < deadline,
                "crashed idle runner pid {pid} remained a zombie without being reaped"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let guard = session.lifecycle.lock().unwrap();
        assert!(guard.child.is_none());
        assert_eq!(
            guard.exit,
            Some(RunnerExit {
                code: Some(42),
                signal: None,
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn spawn_refuses_symlink_runner_log_without_truncating_target() {
        let dir = tempfile::tempdir().unwrap();
        let script = write_fake_runner(dir.path(), "exit 0");
        let target = dir.path().join("victim.txt");
        fs::write(&target, b"preserve-me").unwrap();
        let log_link = dir.path().join("vz-runner.log");
        std::os::unix::fs::symlink(&target, &log_link).unwrap();

        let err = VzRunnerSession::spawn(&script, None, Some(&log_link)).unwrap_err();
        assert_eq!(err.code(), SandboxErrorCode::InvalidRequest);
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(fs::read(&target).unwrap(), b"preserve-me");
    }
}
