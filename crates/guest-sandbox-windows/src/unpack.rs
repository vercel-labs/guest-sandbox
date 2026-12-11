//! Air-gapped `OpenVMM` microVM OCI-to-ext4 unpacker over `virtio-vsock`
//! (RFC 0014).
//!
//! Binds `<short_sock_dir>\v_1026` inside an owner-only short directory, creates
//! a sparse NTFS/ReFS staging ext4 file sized by `request.disk_size_mib`, boots a
//! zero-NIC `OpenVMM` microVM with
//! `guest_sandbox.mode=unpack guest_sandbox.unpack_transport=vsock:1026`, serves
//! short-lived per-request RPCs (`get_plan`, two-pass `read_layer`, and
//! `report_result`), waits for guest ACPI S5 halt (`guest halted`), closes
//! `OpenVMM`'s `stdin` pipe for clean `< 1 ms` exit, validates ext4 magic, and
//! atomically publishes the output disk image.

use crate::{
    config::{default_short_socket_root_dir, host_native_architecture, validate_ext4_disk_image},
    openvmm::{
        build_openvmm_args, build_unpack_cmdline, clean_host_path, format_log_tail,
        read_bounded_log, CONSOLE_LOG_FILENAME, MAX_CONSOLE_LOG_BYTES, MAX_PERSISTED_LOG_BYTES,
    },
};
use guest_sandbox_core::{SandboxArchitecture, SandboxError, SandboxResult};
pub use guest_sandbox_oci::{
    compute_unpack_disk_size_mib, LayerCompression, OciImageConfig, OciLayerInput, UnpackOciReport,
    UnpackVmRequest, UnpackVmRunner, DEFAULT_UNPACK_DISK_SIZE_MIB, DEFAULT_UNPACK_LABEL,
    DEFAULT_UNPACK_MEMORY_MIB, DEFAULT_UNPACK_TIMEOUT, DEFAULT_UNPACK_VCPUS,
    MAX_AUTO_UNPACK_DISK_SIZE_MIB,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use socket2::{Domain, SockAddr, Socket, Type};
#[cfg(windows)]
use std::time::Instant;
use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    net::Shutdown,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[cfg(windows)]
use crate::job_process::JobManagedProcess;

/// Default hybrid vsock port serving host-to-guest OCI unpacker RPCs.
pub const DEFAULT_UNPACK_VSOCK_PORT: u32 = 1026;

const MIN_UNPACK_DISK_SIZE_MIB: u64 = 16;
const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;
const LAYER_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const UNPACK_RPC_IO_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(windows)]
const GUEST_POWEROFF_GRACE: Duration = Duration::from_secs(3);

/// `OpenVMM`-specific request to materialize ordered OCI tar layers into a pure
/// ext4 disk image inside an air-gapped microVM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnpackOciRequest {
    /// Path to the `OpenVMM` VMM binary (`openvmm.exe`).
    pub vmm_binary: PathBuf,
    /// Path to the guest Linux kernel (`vmlinux-<arch>`).
    pub kernel_path: PathBuf,
    /// Path to the guest initramfs containing `guest-sandbox-guest-agent` and `mke2fs`.
    pub initrd_path: PathBuf,
    /// Target CPU architecture for the unpacker microVM.
    pub architecture: SandboxArchitecture,
    /// Ordered OCI layer tarballs (applied from base layer to top layer).
    pub layers: Vec<OciLayerInput>,
    /// Optional OCI image metadata persisted inside the rootfs.
    pub oci_config: Option<OciImageConfig>,
    /// Destination path for the materialized ext4 image (atomically renamed into place).
    pub output_disk: PathBuf,
    /// Virtual sparse size of the output ext4 disk in mebibytes.
    pub disk_size_mib: u64,
    /// Optional ext4 volume label (at most 16 safe ASCII chars).
    pub label: Option<String>,
    /// Virtual CPUs for the unpacker microVM.
    pub vcpus: u16,
    /// Guest RAM in MiB for the unpacker microVM.
    pub memory_mib: u64,
    /// Maximum wall-clock time allowed for the unpacker microVM to complete.
    pub timeout: Duration,
    /// Short decoupled base directory for ephemeral Windows `AF_UNIX` vsock sockets.
    pub socket_root_dir: PathBuf,
}

impl UnpackOciRequest {
    /// Create a request with sensible defaults for disk size, label, resources, and timeout.
    #[must_use]
    pub fn new(
        vmm_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        layers: Vec<OciLayerInput>,
        output_disk: PathBuf,
    ) -> Self {
        Self {
            vmm_binary,
            kernel_path,
            initrd_path,
            architecture: host_native_architecture(),
            layers,
            oci_config: None,
            output_disk,
            disk_size_mib: DEFAULT_UNPACK_DISK_SIZE_MIB,
            label: Some(DEFAULT_UNPACK_LABEL.to_string()),
            vcpus: DEFAULT_UNPACK_VCPUS,
            memory_mib: DEFAULT_UNPACK_MEMORY_MIB,
            timeout: DEFAULT_UNPACK_TIMEOUT,
            socket_root_dir: default_short_socket_root_dir(),
        }
    }

    /// Construct an `OpenVMM`-specific request from a hypervisor-agnostic [`UnpackVmRequest`].
    #[must_use]
    pub fn from_vm_request(
        vmm_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        architecture: SandboxArchitecture,
        socket_root_dir: PathBuf,
        request: UnpackVmRequest,
    ) -> Self {
        Self {
            vmm_binary,
            kernel_path,
            initrd_path,
            architecture,
            layers: request.layers,
            oci_config: request.oci_config,
            output_disk: request.output_disk,
            disk_size_mib: request.disk_size_mib,
            label: request.label,
            vcpus: request.vcpus,
            memory_mib: request.memory_mib,
            timeout: request.timeout,
            socket_root_dir,
        }
    }
}

/// Windows WHP `OpenVMM` [`UnpackVmRunner`] backed by zero-NIC `OpenVMM` +
/// two-pass `virtio-vsock` layer streaming (`v_1026`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenvmmUnpackVmRunner {
    vmm_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
    architecture: SandboxArchitecture,
    socket_root_dir: PathBuf,
}

impl OpenvmmUnpackVmRunner {
    /// Create an `OpenVMM` unpacker runner bound to the specified binary, kernel, and initrd.
    #[must_use]
    pub fn new(vmm_binary: PathBuf, kernel_path: PathBuf, initrd_path: PathBuf) -> Self {
        Self {
            vmm_binary,
            kernel_path,
            initrd_path,
            architecture: host_native_architecture(),
            socket_root_dir: default_short_socket_root_dir(),
        }
    }

    /// Override the guest architecture (defaults to the native host architecture).
    #[must_use]
    pub const fn with_architecture(mut self, architecture: SandboxArchitecture) -> Self {
        self.architecture = architecture;
        self
    }

    /// Override the short decoupled socket root directory.
    #[must_use]
    pub fn with_socket_root_dir(mut self, dir: PathBuf) -> Self {
        self.socket_root_dir = dir;
        self
    }
}

impl UnpackVmRunner for OpenvmmUnpackVmRunner {
    fn unpack(&self, request: UnpackVmRequest) -> SandboxResult<UnpackOciReport> {
        unpack_oci_layers(UnpackOciRequest::from_vm_request(
            self.vmm_binary.clone(),
            self.kernel_path.clone(),
            self.initrd_path.clone(),
            self.architecture,
            self.socket_root_dir.clone(),
            request,
        ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PlanLayerEntry {
    path: String,
    compression: LayerCompression,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct UnpackPlanManifest {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    layers: Vec<PlanLayerEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oci_config: Option<OciImageConfig>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct GuestUnpackResult {
    schema_version: u32,
    status: String,
    layers_applied: usize,
    entries_extracted: u64,
    xattrs_seen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum VsockUnpackRpcRequest {
    GetPlan,
    ReadLayer { index: usize },
    ReportResult { result: GuestUnpackResult },
}

#[cfg(windows)]
struct TempFileGuard {
    path: Option<PathBuf>,
}

#[cfg(windows)]
impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

#[cfg(windows)]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(windows)]
struct TempDirGuard(PathBuf);

#[cfg(windows)]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct UnpackVsockServerState {
    reported_result: Mutex<Option<GuestUnpackResult>>,
    layer_read_counts: Mutex<Vec<usize>>,
    protocol_errors: Mutex<Vec<String>>,
}

struct UnpackVsockServer {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    state: Arc<UnpackVsockServerState>,
    join: Option<JoinHandle<()>>,
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
struct UnpackVsockServerSummary {
    reported_result: Option<GuestUnpackResult>,
    layer_read_counts: Vec<usize>,
    protocol_errors: Vec<String>,
}

impl UnpackVsockServer {
    #[allow(clippy::too_many_lines)]
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    fn start(
        socket_dir: &Path,
        port: u32,
        plan: &UnpackPlanManifest,
        layer_paths: Vec<PathBuf>,
    ) -> SandboxResult<Self> {
        let target_path = socket_dir.join(format!("v_{port}"));
        #[cfg(windows)]
        {
            guest_sandbox_win32::verify_dir_owner_only(socket_dir).map_err(|err| {
                SandboxError::provider(format!(
                    "verify unpacker vsock directory '{}' owner-only DACL: {err}",
                    socket_dir.display()
                ))
            })?;
            guest_sandbox_win32::remove_stale_unix_socket(&target_path).map_err(|err| {
                SandboxError::provider(format!(
                    "remove stale unpacker vsock socket '{}': {err}",
                    target_path.display()
                ))
            })?;
        }
        #[cfg(unix)]
        {
            match fs::symlink_metadata(&target_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(SandboxError::invalid_request(format!(
                        "refusing to bind unpacker vsock listener over symlink {}",
                        target_path.display()
                    )));
                }
                Ok(_) => {
                    fs::remove_file(&target_path).map_err(|err| {
                        SandboxError::provider(format!(
                            "remove stale unpacker vsock socket '{}': {err}",
                            target_path.display()
                        ))
                    })?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(SandboxError::provider(format!(
                        "inspect unpacker vsock socket '{}': {err}",
                        target_path.display()
                    )));
                }
            }
        }

        let listener = bind_unix_listener(&target_path).map_err(|err| {
            SandboxError::provider(format!(
                "bind unpacker vsock listener '{}': {err}",
                target_path.display()
            ))
        })?;

        #[cfg(windows)]
        if let Err(err) = guest_sandbox_win32::set_unix_socket_owner_only(&target_path) {
            drop(listener);
            let _ = guest_sandbox_win32::remove_stale_unix_socket(&target_path);
            return Err(SandboxError::provider(format!(
                "restrict unpacker vsock listener DACL '{}': {err}",
                target_path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600)) {
                drop(listener);
                let _ = fs::remove_file(&target_path);
                return Err(SandboxError::provider(format!(
                    "chmod 0600 unpacker vsock listener '{}': {err}",
                    target_path.display()
                )));
            }
        }

        listener.set_nonblocking(true).map_err(|err| {
            let _ = remove_socket_file(&target_path);
            SandboxError::provider(format!("set unpacker vsock listener nonblocking: {err}"))
        })?;

        let plan_json = serde_json::to_vec(plan).map_err(|err| {
            let _ = remove_socket_file(&target_path);
            SandboxError::provider(format!("serialize unpack plan: {err}"))
        })?;

        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(UnpackVsockServerState {
            reported_result: Mutex::new(None),
            layer_read_counts: Mutex::new(vec![0_usize; layer_paths.len()]),
            protocol_errors: Mutex::new(Vec::new()),
        });

        let stop_bg = Arc::clone(&stop);
        let state_bg = Arc::clone(&state);
        let join = thread::Builder::new()
            .name("openvmm-unpack-vsock".to_string())
            .spawn(move || {
                run_unpack_vsock_loop(&listener, &plan_json, &layer_paths, &stop_bg, &state_bg);
            })
            .map_err(|err| {
                let _ = remove_socket_file(&target_path);
                SandboxError::provider(format!("spawn unpacker vsock server thread: {err}"))
            })?;

        Ok(Self {
            socket_path: target_path,
            stop,
            state,
            join: Some(join),
        })
    }

    #[cfg(windows)]
    fn has_reported_result(&self) -> bool {
        self.state
            .reported_result
            .lock()
            .is_ok_and(|guard| guard.is_some())
    }

    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    fn stop_and_collect(mut self) -> UnpackVsockServerSummary {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        let _ = remove_socket_file(&self.socket_path);
        let reported_result = self
            .state
            .reported_result
            .lock()
            .map_or(None, |mut g| g.take());
        let layer_read_counts = self
            .state
            .layer_read_counts
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.clone());
        let protocol_errors = self
            .state
            .protocol_errors
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.clone());
        UnpackVsockServerSummary {
            reported_result,
            layer_read_counts,
            protocol_errors,
        }
    }
}

impl Drop for UnpackVsockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        let _ = remove_socket_file(&self.socket_path);
    }
}

fn remove_socket_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        guest_sandbox_win32::remove_stale_unix_socket(path)
    }
    #[cfg(not(windows))]
    {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
}

fn bind_unix_listener(path: &Path) -> io::Result<Socket> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    #[cfg(windows)]
    socket.set_no_inherit(true)?;
    let addr = SockAddr::unix(path)?;
    socket.bind(&addr)?;
    socket.listen(64)?;
    Ok(socket)
}

fn run_unpack_vsock_loop(
    listener: &Socket,
    plan_json: &[u8],
    layer_paths: &[PathBuf],
    stop: &AtomicBool,
    state: &UnpackVsockServerState,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                if let Err(err) = handle_unpack_vsock_client(stream, plan_json, layer_paths, state)
                {
                    if let Ok(mut errors) = state.protocol_errors.lock() {
                        errors.push(err);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                if !stop.load(Ordering::Relaxed) {
                    if let Ok(mut errors) = state.protocol_errors.lock() {
                        errors.push(format!("accept unpacker vsock connection failed: {err}"));
                    }
                }
                break;
            }
        }
    }
}

fn handle_unpack_vsock_client(
    stream: Socket,
    plan_json: &[u8],
    layer_paths: &[PathBuf],
    state: &UnpackVsockServerState,
) -> Result<(), String> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(UNPACK_RPC_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(UNPACK_RPC_IO_TIMEOUT));

    let mut writer = stream
        .try_clone()
        .map_err(|err| format!("clone unpacker vsock stream: {err}"))?;
    let mut reader = BufReader::new(stream);
    let line = read_bounded_line(&mut reader, MAX_RPC_LINE_BYTES)?;
    if line.is_empty() {
        return Err("empty unpacker vsock RPC request".to_string());
    }
    let req: VsockUnpackRpcRequest = serde_json::from_str(line.trim())
        .map_err(|err| format!("invalid unpacker vsock RPC JSON: {err}"))?;

    match req {
        VsockUnpackRpcRequest::GetPlan => {
            writer
                .write_all(plan_json)
                .and_then(|()| writer.write_all(b"\n"))
                .and_then(|()| writer.flush())
                .map_err(|err| format!("write unpack plan response: {err}"))?;
            let _ = writer.shutdown(Shutdown::Write);
            Ok(())
        }
        VsockUnpackRpcRequest::ReadLayer { index } => {
            let Some(path) = layer_paths.get(index) else {
                let err_resp = json!({
                    "ok": false,
                    "error": format!("layer index {index} out of bounds (len={})", layer_paths.len()),
                });
                let _ = write_json_line(&mut writer, &err_resp);
                return Err(format!("guest requested out-of-bounds layer index {index}"));
            };
            let mut file = File::open(path)
                .map_err(|err| format!("open OCI layer {index} ({}): {err}", path.display()))?;
            let size = file
                .metadata()
                .map_err(|err| format!("stat OCI layer {index} ({}): {err}", path.display()))?
                .len();
            if let Ok(mut counts) = state.layer_read_counts.lock() {
                if let Some(slot) = counts.get_mut(index) {
                    *slot += 1;
                }
            }
            write_json_line(&mut writer, &json!({ "ok": true, "size": size }))?;
            let mut buf = vec![0_u8; LAYER_STREAM_CHUNK_BYTES];
            let mut sent = 0_u64;
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|err| format!("read OCI layer {index}: {err}"))?;
                if n == 0 {
                    break;
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|err| format!("stream OCI layer {index} over vsock: {err}"))?;
                sent = sent.saturating_add(u64::try_from(n).unwrap_or(0));
            }
            if sent != size {
                return Err(format!(
                    "OCI layer {index} truncated while streaming ({sent} != {size})"
                ));
            }
            writer
                .flush()
                .map_err(|err| format!("flush OCI layer {index}: {err}"))?;
            let _ = writer.shutdown(Shutdown::Write);
            Ok(())
        }
        VsockUnpackRpcRequest::ReportResult { result } => {
            if let Ok(mut slot) = state.reported_result.lock() {
                *slot = Some(result);
            }
            write_json_line(&mut writer, &json!({ "ok": true }))?;
            let _ = writer.shutdown(Shutdown::Write);
            Ok(())
        }
    }
}

fn write_json_line(writer: &mut impl Write, value: &serde_json::Value) -> Result<(), String> {
    let encoded =
        serde_json::to_vec(value).map_err(|err| format!("encode unpacker RPC response: {err}"))?;
    writer
        .write_all(&encoded)
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|err| format!("write unpacker RPC response: {err}"))
}

fn read_bounded_line(reader: &mut impl BufRead, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 1];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(_) => {
                if chunk[0] == b'\n' {
                    break;
                }
                if buf.len() >= max_bytes {
                    return Err(format!(
                        "unpacker vsock RPC line exceeded {max_bytes} bytes"
                    ));
                }
                buf.push(chunk[0]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(format!("read unpacker vsock RPC line: {err}")),
        }
    }
    String::from_utf8(buf).map_err(|err| format!("unpacker vsock RPC line was not UTF-8: {err}"))
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn verify_unpack_summary(
    summary: &UnpackVsockServerSummary,
    expected_layers: usize,
    console_log: &str,
) -> SandboxResult<GuestUnpackResult> {
    // Require the structured `report_result` from the host-side `v_1026` RPC server
    // (never accept a console-scraped result, which guest-controlled layer warnings
    // could spoof) and verify every layer was actually streamed to the guest.
    let guest_result = summary.reported_result.clone().ok_or_else(|| {
        let proto = if summary.protocol_errors.is_empty() {
            String::new()
        } else {
            format!("\nvsock RPC errors: {}", summary.protocol_errors.join("; "))
        };
        SandboxError::provider(format!(
            "openvmm OCI unpacker exited without reporting a result over vsock RPC{proto}\n{}",
            format_log_tail("console.log", console_log),
        ))
    })?;

    if guest_result.status != "ok" {
        let detail = guest_result
            .error
            .unwrap_or_else(|| format!("guest reported status {:?}", guest_result.status));
        return Err(SandboxError::provider(format!(
            "openvmm OCI unpacker failed: {detail}\n{}",
            format_log_tail("console.log", console_log),
        )));
    }

    if guest_result.layers_applied != expected_layers
        || summary.layer_read_counts.len() != expected_layers
        || summary.layer_read_counts.contains(&0)
    {
        return Err(SandboxError::provider(format!(
            "openvmm OCI unpacker reported incomplete layer extraction (applied={} expected={} reads={:?})\n{}",
            guest_result.layers_applied,
            expected_layers,
            summary.layer_read_counts,
            format_log_tail("console.log", console_log),
        )));
    }

    Ok(guest_result)
}

fn validate_label(label: Option<&str>) -> SandboxResult<Option<String>> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 16
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SandboxError::invalid_request(format!(
            "invalid ext4 volume label {raw:?}: expected 1..=16 ASCII [A-Za-z0-9._-]"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

/// Materialize ordered OCI layer tarballs into a pure ext4 disk image using an
/// air-gapped `OpenVMM` microVM over `virtio-vsock` (`v_1026`).
#[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
pub fn unpack_oci_layers(request: UnpackOciRequest) -> SandboxResult<UnpackOciReport> {
    if request.layers.is_empty() {
        return Err(SandboxError::invalid_request(
            "unpack_oci_layers requires at least one OCI layer",
        ));
    }
    if request.disk_size_mib < MIN_UNPACK_DISK_SIZE_MIB {
        return Err(SandboxError::invalid_request(format!(
            "unpack disk_size_mib must be at least {MIN_UNPACK_DISK_SIZE_MIB}, got {}",
            request.disk_size_mib
        )));
    }
    if request.architecture != SandboxArchitecture::X86_64 {
        return Err(SandboxError::unsupported(format!(
            "windows whp-openvmm Phase 1 unpacker supports x86_64 only (requested {:?})",
            request.architecture
        )));
    }
    let validated_label = validate_label(request.label.as_deref())?;

    let mut resolved_layers = Vec::with_capacity(request.layers.len());
    let mut plan_entries = Vec::with_capacity(request.layers.len());
    for (index, layer) in request.layers.iter().enumerate() {
        if !layer.path.is_file() {
            return Err(SandboxError::invalid_request(format!(
                "OCI layer {index} not found at {}",
                layer.path.display()
            )));
        }
        let canonical = clean_host_path(&layer.path.canonicalize().map_err(|err| {
            SandboxError::invalid_request(format!(
                "canonicalize OCI layer {}: {err}",
                layer.path.display()
            ))
        })?);
        resolved_layers.push(canonical);
        plan_entries.push(PlanLayerEntry {
            path: format!("vsock-layer-{index}"),
            compression: layer.compression,
        });
    }

    let plan = UnpackPlanManifest {
        schema_version: 1,
        label: validated_label,
        layers: plan_entries,
        oci_config: request.oci_config.clone(),
    };

    #[cfg(not(windows))]
    {
        let _ = (
            plan,
            resolved_layers,
            build_openvmm_args,
            build_unpack_cmdline,
            read_bounded_log,
            format_log_tail,
            validate_ext4_disk_image,
            CONSOLE_LOG_FILENAME,
            MAX_CONSOLE_LOG_BYTES,
            MAX_PERSISTED_LOG_BYTES,
        );
        Err(SandboxError::unsupported(
            "whp-openvmm OCI microVM unpacking requires Windows",
        ))
    }

    #[cfg(windows)]
    {
        let started_at = Instant::now();
        if !request.vmm_binary.is_file() {
            return Err(SandboxError::provider(format!(
                "openvmm binary not found at {}",
                request.vmm_binary.display()
            )));
        }
        if !request.kernel_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest kernel not found at {}",
                request.kernel_path.display()
            )));
        }
        if !request.initrd_path.is_file() {
            return Err(SandboxError::provider(format!(
                "guest initrd not found at {}",
                request.initrd_path.display()
            )));
        }

        let output_parent = request
            .output_disk
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                SandboxError::invalid_request(format!(
                    "output disk path '{}' has no parent directory",
                    request.output_disk.display()
                ))
            })?;
        fs::create_dir_all(output_parent).map_err(|err| {
            SandboxError::provider(format!(
                "create output directory '{}': {err}",
                output_parent.display()
            ))
        })?;
        guest_sandbox_win32::reject_symlink_or_mount_point(&request.output_disk).map_err(
            |err| {
                SandboxError::invalid_request(format!(
                    "invalid output disk path '{}': {err}",
                    request.output_disk.display()
                ))
            },
        )?;

        let run_hex = uuid::Uuid::new_v4().simple().to_string();
        let staging_disk = output_parent.join(format!(".tmp-unpack-{}.ext4", &run_hex[..12]));
        let mut staging_guard = TempFileGuard::new(staging_disk.clone());
        {
            let file = File::create(&staging_disk).map_err(|err| {
                SandboxError::provider(format!(
                    "create sparse unpack staging disk '{}': {err}",
                    staging_disk.display()
                ))
            })?;
            let _ = guest_sandbox_win32::set_sparse(&file);
            let target_bytes = request
                .disk_size_mib
                .checked_mul(1024 * 1024)
                .ok_or_else(|| SandboxError::invalid_request("disk_size_mib overflow"))?;
            file.set_len(target_bytes).map_err(|err| {
                SandboxError::provider(format!(
                    "size sparse unpack staging disk '{}': {err}",
                    staging_disk.display()
                ))
            })?;
            file.sync_all().map_err(|err| {
                SandboxError::provider(format!(
                    "sync sparse unpack staging disk '{}': {err}",
                    staging_disk.display()
                ))
            })?;
        }

        let short_root = clean_host_path(&request.socket_root_dir);
        guest_sandbox_win32::create_dir_all_owner_only(&short_root).map_err(|err| {
            SandboxError::provider(format!(
                "create unpacker short socket root '{}': {err}",
                short_root.display()
            ))
        })?;
        let sock_dir = short_root.join(format!("u{}", &run_hex[..10]));
        guest_sandbox_win32::create_dir_owner_only(&sock_dir).map_err(|err| {
            SandboxError::provider(format!(
                "create unpacker short socket dir '{}': {err}",
                sock_dir.display()
            ))
        })?;
        let _sock_dir_guard = TempDirGuard(sock_dir.clone());

        let vsock_server =
            UnpackVsockServer::start(&sock_dir, DEFAULT_UNPACK_VSOCK_PORT, &plan, resolved_layers)?;
        let vsock_base = sock_dir.join("v");
        let console_log_path = sock_dir.join(CONSOLE_LOG_FILENAME);
        let cmdline = build_unpack_cmdline(DEFAULT_UNPACK_VSOCK_PORT);
        let args = build_openvmm_args(
            request.vcpus,
            request.memory_mib,
            &request.kernel_path,
            &request.initrd_path,
            &cmdline,
            &staging_disk,
            &vsock_base,
        )?;

        let mut child = JobManagedProcess::spawn(
            &request.vmm_binary,
            &args,
            &sock_dir,
            Some((&console_log_path, MAX_PERSISTED_LOG_BYTES)),
        )
        .map_err(|err| {
            SandboxError::provider(format!(
                "spawn openvmm unpacker '{}': {err}",
                request.vmm_binary.display()
            ))
        })?;

        let deadline = Instant::now() + request.timeout;
        let mut result_seen_at: Option<Instant> = None;
        let mut timed_out = false;
        loop {
            if let Some(_code) = child.try_wait().map_err(|err| {
                SandboxError::provider(format!("poll openvmm unpacker process: {err}"))
            })? {
                break;
            }
            // Only observe halt/poweroff AFTER the guest has delivered its structured
            // `report_result` over the host-authenticated `v_1026` vsock RPC channel.
            // Scanning mixed guest serial output beforehand would let untrusted OCI layer
            // metadata (e.g. xattr warnings) forge a halt marker and truncate unpacking.
            if vsock_server.has_reported_result() {
                let first_seen = *result_seen_at.get_or_insert_with(Instant::now);
                let console_log = read_bounded_log(&console_log_path, MAX_CONSOLE_LOG_BYTES);
                if console_log.contains("guest halted")
                    || first_seen.elapsed() >= GUEST_POWEROFF_GRACE
                {
                    child.stop_gracefully(Duration::from_secs(3));
                    break;
                }
            }
            if Instant::now() >= deadline {
                timed_out = true;
                child.terminate_and_wait(Duration::from_secs(3));
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        let summary = vsock_server.stop_and_collect();
        let console_log = read_bounded_log(&console_log_path, MAX_CONSOLE_LOG_BYTES);

        if timed_out {
            return Err(SandboxError::provider(format!(
                "openvmm OCI unpacker timed out after {:?}\n{}",
                request.timeout,
                format_log_tail("console.log", &console_log),
            )));
        }

        // Require the structured `report_result` from the host-side `v_1026` RPC server
        // and verify every layer was actually streamed to the guest.
        let guest_result = verify_unpack_summary(&summary, request.layers.len(), &console_log)?;

        validate_ext4_disk_image(&staging_disk)?;
        guest_sandbox_win32::rename_with_retry(&staging_disk, &request.output_disk).map_err(
            |err| {
                SandboxError::provider(format!(
                    "publish unpacked ext4 image '{}' -> '{}': {err}",
                    staging_disk.display(),
                    request.output_disk.display()
                ))
            },
        )?;
        staging_guard.disarm();

        let disk_size_bytes = fs::metadata(&request.output_disk).map_or_else(
            |_| request.disk_size_mib.saturating_mul(1024 * 1024),
            |m| m.len(),
        );
        let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(UnpackOciReport {
            output_disk: request.output_disk,
            disk_size_bytes,
            layers_applied: guest_result.layers_applied,
            entries_extracted: guest_result.entries_extracted,
            xattrs_seen: guest_result.xattrs_seen,
            elapsed_ms,
            oci_config: request.oci_config,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner_only_test_dir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        {
            let sock_dir = dir.path().join("s");
            guest_sandbox_win32::create_dir_owner_only(&sock_dir).unwrap();
            (dir, sock_dir)
        }
        #[cfg(not(windows))]
        {
            let sock_dir = dir.path().to_path_buf();
            (dir, sock_dir)
        }
    }

    fn connect_unix_client(path: &Path) -> Socket {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        let addr = SockAddr::unix(path).unwrap();
        socket.connect(&addr).unwrap();
        socket
    }

    #[test]
    fn vsock_unpack_server_serves_plan_two_pass_layers_and_result_reporting() {
        let (tmp, sock_dir) = owner_only_test_dir();
        let layer0 = tmp.path().join("layer0.tar");
        let layer1 = tmp.path().join("layer1.tar");
        fs::write(&layer0, b"layer-zero-bytes").unwrap();
        fs::write(&layer1, b"layer-one-longer-payload").unwrap();

        let plan = UnpackPlanManifest {
            schema_version: 1,
            label: Some("guest-sandbox".to_string()),
            layers: vec![
                PlanLayerEntry {
                    path: "vsock-layer-0".to_string(),
                    compression: LayerCompression::None,
                },
                PlanLayerEntry {
                    path: "vsock-layer-1".to_string(),
                    compression: LayerCompression::None,
                },
            ],
            oci_config: None,
        };

        let server = UnpackVsockServer::start(
            &sock_dir,
            DEFAULT_UNPACK_VSOCK_PORT,
            &plan,
            vec![layer0, layer1],
        )
        .unwrap();
        let sock_path = sock_dir.join(format!("v_{DEFAULT_UNPACK_VSOCK_PORT}"));

        // 1. get_plan
        {
            let mut stream = connect_unix_client(&sock_path);
            stream.write_all(b"{\"op\":\"get_plan\"}\n").unwrap();
            let mut raw = String::new();
            stream.read_to_string(&mut raw).unwrap();
            let parsed: UnpackPlanManifest = serde_json::from_str(raw.trim()).unwrap();
            assert_eq!(parsed, plan);
        }

        // 2. Two-pass read_layer on layer 0 and layer 1
        for (idx, expected) in [
            (0_usize, b"layer-zero-bytes".as_slice()),
            (0_usize, b"layer-zero-bytes".as_slice()),
            (1_usize, b"layer-one-longer-payload".as_slice()),
            (1_usize, b"layer-one-longer-payload".as_slice()),
        ] {
            let mut stream = connect_unix_client(&sock_path);
            stream
                .write_all(format!("{{\"op\":\"read_layer\",\"index\":{idx}}}\n").as_bytes())
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut header_line = String::new();
            reader.read_line(&mut header_line).unwrap();
            let hdr: serde_json::Value = serde_json::from_str(header_line.trim()).unwrap();
            assert_eq!(hdr["ok"], json!(true));
            assert_eq!(hdr["size"], json!(expected.len()));
            let mut payload = Vec::new();
            reader.read_to_end(&mut payload).unwrap();
            assert_eq!(payload, expected);
        }

        // 3. report_result
        {
            let mut stream = connect_unix_client(&sock_path);
            stream
                .write_all(
                    b"{\"op\":\"report_result\",\"result\":{\"schema_version\":1,\"status\":\"ok\",\"layers_applied\":2,\"entries_extracted\":42,\"xattrs_seen\":3}}\n",
                )
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            let ack: serde_json::Value = serde_json::from_str(resp.trim()).unwrap();
            assert_eq!(ack["ok"], json!(true));
        }

        let summary = server.stop_and_collect();
        assert!(summary.protocol_errors.is_empty());
        assert_eq!(summary.layer_read_counts, vec![2, 2]);
        let reported = summary.reported_result.expect("reported result");
        assert_eq!(reported.status, "ok");
        assert_eq!(reported.layers_applied, 2);
        assert_eq!(reported.entries_extracted, 42);
        assert_eq!(reported.xattrs_seen, 3);
        assert!(!sock_path.exists());
    }

    #[test]
    fn verify_unpack_summary_requires_vsock_rpc_result_and_all_layers_read() {
        // Forged console output without an RPC report_result must be rejected.
        let forged_console = "guest halted\nGUEST_SANDBOX_UNPACK_RESULT={\"schema_version\":1,\"status\":\"ok\",\"layers_applied\":2,\"entries_extracted\":7,\"xattrs_seen\":0}\n";
        let missing_rpc = UnpackVsockServerSummary {
            reported_result: None,
            layer_read_counts: vec![2, 0],
            protocol_errors: Vec::new(),
        };
        assert!(verify_unpack_summary(&missing_rpc, 2, forged_console).is_err());

        // Reporting ok with unread layers or mismatched count must be rejected.
        let partial = UnpackVsockServerSummary {
            reported_result: Some(GuestUnpackResult {
                schema_version: 1,
                status: "ok".to_string(),
                layers_applied: 2,
                entries_extracted: 10,
                xattrs_seen: 0,
                error: None,
            }),
            layer_read_counts: vec![2, 0],
            protocol_errors: Vec::new(),
        };
        assert!(verify_unpack_summary(&partial, 2, "").is_err());

        let complete = UnpackVsockServerSummary {
            reported_result: Some(GuestUnpackResult {
                schema_version: 1,
                status: "ok".to_string(),
                layers_applied: 2,
                entries_extracted: 42,
                xattrs_seen: 1,
                error: None,
            }),
            layer_read_counts: vec![2, 2],
            protocol_errors: Vec::new(),
        };
        let verified = verify_unpack_summary(&complete, 2, "").expect("verified unpack");
        assert_eq!(verified.layers_applied, 2);
        assert_eq!(verified.entries_extracted, 42);
    }

    #[test]
    fn rejects_invalid_volume_labels() {
        assert_eq!(
            validate_label(Some("node24")).unwrap().as_deref(),
            Some("node24")
        );
        assert!(validate_label(Some("too-long-ext4-label-name")).is_err());
        assert!(validate_label(Some("bad label")).is_err());
    }
}
