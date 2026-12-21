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
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::Shutdown,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[cfg(windows)]
use crate::job_process::JobManagedProcess;

/// Default hybrid vsock port serving host-to-guest OCI unpacker RPCs.
pub const DEFAULT_UNPACK_VSOCK_PORT: u32 = 1026;

const MIN_UNPACK_DISK_SIZE_MIB: u64 = 16;
const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;
const LAYER_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const UNPACK_RPC_IO_TIMEOUT: Duration = Duration::from_secs(30);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(2);
const NONBLOCKING_IO_MIN_BACKOFF: Duration = Duration::from_micros(200);
const NONBLOCKING_IO_MAX_BACKOFF: Duration = Duration::from_millis(5);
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
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    fn start(
        socket_dir: &Path,
        port: u32,
        plan: &UnpackPlanManifest,
        layer_paths: Vec<PathBuf>,
    ) -> SandboxResult<Self> {
        Self::start_with_io_timeout(socket_dir, port, plan, layer_paths, UNPACK_RPC_IO_TIMEOUT)
    }

    #[allow(clippy::too_many_lines)]
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    fn start_with_io_timeout(
        socket_dir: &Path,
        port: u32,
        plan: &UnpackPlanManifest,
        layer_paths: Vec<PathBuf>,
        rpc_io_timeout: Duration,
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
                run_unpack_vsock_loop(
                    &listener,
                    &plan_json,
                    &layer_paths,
                    rpc_io_timeout,
                    &stop_bg,
                    &state_bg,
                );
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

fn is_would_block(err: &io::Error) -> bool {
    #[cfg(windows)]
    const WSAEWOULDBLOCK: i32 = 10035;
    #[cfg(windows)]
    if err.raw_os_error() == Some(WSAEWOULDBLOCK) {
        return true;
    }
    err.kind() == io::ErrorKind::WouldBlock
}

fn run_unpack_vsock_loop(
    listener: &Socket,
    plan_json: &[u8],
    layer_paths: &[PathBuf],
    rpc_io_timeout: Duration,
    stop: &AtomicBool,
    state: &UnpackVsockServerState,
) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                if let Err(err) = handle_unpack_vsock_client(
                    stream,
                    plan_json,
                    layer_paths,
                    rpc_io_timeout,
                    stop,
                    state,
                ) {
                    if !stop.load(Ordering::Acquire) {
                        if let Ok(mut errors) = state.protocol_errors.lock() {
                            errors.push(err);
                        }
                    }
                }
            }
            Err(err) if is_would_block(&err) => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                if !stop.load(Ordering::Acquire) {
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
    mut stream: Socket,
    plan_json: &[u8],
    layer_paths: &[PathBuf],
    rpc_io_timeout: Duration,
    stop: &AtomicBool,
    state: &UnpackVsockServerState,
) -> Result<(), String> {
    // Keep accepted AF_UNIX streams strictly non-blocking on a single handle:
    // 1. Avoids Windows `afunix.sys` blocking `recv()`/`WSARecv()` hang races on peer close
    //    (JDK-8279916) and unreliable `SO_RCVTIMEO` behavior.
    // 2. Avoids `Socket::try_clone()` (`WSADuplicateSocketW`), which creates two handles to the
    //    same kernel socket and widens close/shutdown races.
    // 3. Lets `stop_and_collect()` / `Drop` interrupt stalled RPCs within milliseconds.
    #[cfg(windows)]
    let _ = stream.set_no_inherit(true);
    stream
        .set_nonblocking(true)
        .map_err(|err| format!("set unpacker vsock stream nonblocking: {err}"))?;

    let line = read_nonblocking_line(&mut stream, MAX_RPC_LINE_BYTES, rpc_io_timeout, stop)?;
    if line.is_empty() {
        return Err("empty unpacker vsock RPC request".to_string());
    }
    let req: VsockUnpackRpcRequest = serde_json::from_str(line.trim())
        .map_err(|err| format!("invalid unpacker vsock RPC JSON: {err}"))?;

    match req {
        VsockUnpackRpcRequest::GetPlan => {
            let mut payload = Vec::with_capacity(plan_json.len() + 1);
            payload.extend_from_slice(plan_json);
            payload.push(b'\n');
            write_all_nonblocking(&mut stream, &payload, rpc_io_timeout, stop)
                .map_err(|err| format!("write unpack plan response: {err}"))?;
            let _ = stream.shutdown(Shutdown::Write);
            Ok(())
        }
        VsockUnpackRpcRequest::ReadLayer { index } => {
            let Some(path) = layer_paths.get(index) else {
                return Err(format!(
                    "read_layer index {index} out of range (layers={})",
                    layer_paths.len()
                ));
            };
            if let Ok(mut counts) = state.layer_read_counts.lock() {
                if let Some(slot) = counts.get_mut(index) {
                    *slot = slot.saturating_add(1);
                }
            }
            let mut file = File::open(path)
                .map_err(|err| format!("open OCI layer {index} ({}): {err}", path.display()))?;
            let mut buf = vec![0_u8; LAYER_STREAM_CHUNK_BYTES];
            loop {
                if stop.load(Ordering::Acquire) {
                    return Err("unpacker vsock server stopped while streaming layer".to_string());
                }
                let n = file
                    .read(&mut buf)
                    .map_err(|err| format!("read OCI layer {index}: {err}"))?;
                if n == 0 {
                    break;
                }
                match write_all_nonblocking(&mut stream, &buf[..n], rpc_io_timeout, stop) {
                    Ok(()) => {}
                    // Guest aborting a corrupt layer mid-stream closes its socket before
                    // sending `report_result` on a fresh connection. Treat peer close cleanly.
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        return Ok(());
                    }
                    Err(err) => {
                        return Err(format!("stream OCI layer {index} over vsock: {err}"));
                    }
                }
            }
            let _ = stream.shutdown(Shutdown::Write);
            Ok(())
        }
        VsockUnpackRpcRequest::ReportResult { result } => {
            if let Ok(mut slot) = state.reported_result.lock() {
                *slot = Some(result);
            }
            write_json_line(&mut stream, &json!({ "ok": true }), rpc_io_timeout, stop)?;
            let _ = stream.shutdown(Shutdown::Write);
            Ok(())
        }
    }
}

fn write_json_line(
    stream: &mut Socket,
    value: &serde_json::Value,
    idle_timeout: Duration,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut encoded =
        serde_json::to_vec(value).map_err(|err| format!("encode unpacker RPC response: {err}"))?;
    encoded.push(b'\n');
    write_all_nonblocking(stream, &encoded, idle_timeout, stop)
        .map_err(|err| format!("write unpacker RPC response: {err}"))
}

fn write_all_nonblocking(
    stream: &mut Socket,
    mut data: &[u8],
    idle_timeout: Duration,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut deadline = Instant::now() + idle_timeout;
    let mut backoff = NONBLOCKING_IO_MIN_BACKOFF;
    while !data.is_empty() {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "unpacker vsock server stopped during write",
            ));
        }
        match stream.write(data) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero bytes to unpacker vsock stream",
                ));
            }
            Ok(n) => {
                data = &data[n..];
                deadline = Instant::now() + idle_timeout;
                backoff = NONBLOCKING_IO_MIN_BACKOFF;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if is_would_block(&err) => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "timed out after {idle_timeout:?} writing to unpacker vsock stream ({} bytes remaining)",
                            data.len()
                        ),
                    ));
                }
                thread::sleep(backoff);
                backoff = (backoff * 2).min(NONBLOCKING_IO_MAX_BACKOFF);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn read_nonblocking_line(
    stream: &mut Socket,
    max_bytes: usize,
    timeout: Duration,
    stop: &AtomicBool,
) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut backoff = NONBLOCKING_IO_MIN_BACKOFF;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                backoff = NONBLOCKING_IO_MIN_BACKOFF;
                let slice = &chunk[..n];
                if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                    if buf.len().saturating_add(nl_pos) > max_bytes {
                        return Err(format!(
                            "unpacker vsock RPC line exceeded {max_bytes} bytes"
                        ));
                    }
                    buf.extend_from_slice(&slice[..nl_pos]);
                    break;
                }
                if buf.len().saturating_add(n) > max_bytes {
                    return Err(format!(
                        "unpacker vsock RPC line exceeded {max_bytes} bytes"
                    ));
                }
                buf.extend_from_slice(slice);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if is_would_block(&err) => {
                if stop.load(Ordering::Acquire) {
                    return Err(
                        "unpacker vsock server stopped while reading RPC request".to_string()
                    );
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out after {timeout:?} reading unpacker vsock RPC request ({} bytes received)",
                        buf.len()
                    ));
                }
                thread::sleep(backoff);
                backoff = (backoff * 2).min(NONBLOCKING_IO_MAX_BACKOFF);
            }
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

    const TEST_RPC_TIMEOUT: Duration = Duration::from_secs(5);

    fn connect_unix_client(path: &Path) -> Socket {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        let addr = SockAddr::unix(path).unwrap();
        socket
            .connect_timeout(&addr, TEST_RPC_TIMEOUT)
            .unwrap_or_else(|err| {
                panic!(
                    "connect_unix_client({}) timed out or failed after {:?}: {err}",
                    path.display(),
                    TEST_RPC_TIMEOUT
                )
            });
        socket
            .set_nonblocking(true)
            .expect("set test client AF_UNIX socket nonblocking");
        socket
    }

    fn client_write_all(stream: &mut Socket, data: &[u8], context: &str) {
        let never_stop = AtomicBool::new(false);
        write_all_nonblocking(stream, data, TEST_RPC_TIMEOUT, &never_stop)
            .unwrap_or_else(|err| panic!("{context}: write failed: {err}"));
    }

    fn client_read_to_end(stream: &mut Socket, context: &str) -> Vec<u8> {
        let started = Instant::now();
        let deadline = started + TEST_RPC_TIMEOUT;
        let mut out = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut backoff = NONBLOCKING_IO_MIN_BACKOFF;
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => return out,
                Ok(n) => {
                    out.extend_from_slice(&chunk[..n]);
                    backoff = NONBLOCKING_IO_MIN_BACKOFF;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) if is_would_block(&err) => {
                    assert!(
                        Instant::now() < deadline,
                        "{context}: timed out after {:?} waiting for EOF (received {} bytes: {:?})",
                        started.elapsed(),
                        out.len(),
                        String::from_utf8_lossy(&out)
                    );
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(NONBLOCKING_IO_MAX_BACKOFF);
                }
                Err(err) => {
                    panic!(
                        "{context}: read failed after {} bytes ({:?}): {err}",
                        out.len(),
                        String::from_utf8_lossy(&out)
                    );
                }
            }
        }
    }

    fn client_read_to_string(stream: &mut Socket, context: &str) -> String {
        let bytes = client_read_to_end(stream, context);
        String::from_utf8(bytes)
            .unwrap_or_else(|err| panic!("{context}: response was not valid UTF-8: {err}"))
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
            client_write_all(&mut stream, b"{\"op\":\"get_plan\"}\n", "get_plan");
            let raw = client_read_to_string(&mut stream, "get_plan");
            let parsed: UnpackPlanManifest = serde_json::from_str(raw.trim()).unwrap();
            assert_eq!(parsed, plan);
        }

        // 2. Two-pass read_layer on layer 0 and layer 1 (raw byte stream to EOF, no JSON header)
        for (pass, (idx, expected)) in [
            (0_usize, b"layer-zero-bytes".as_slice()),
            (0_usize, b"layer-zero-bytes".as_slice()),
            (1_usize, b"layer-one-longer-payload".as_slice()),
            (1_usize, b"layer-one-longer-payload".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let mut stream = connect_unix_client(&sock_path);
            let ctx = format!("read_layer(idx={idx}, call={pass})");
            client_write_all(
                &mut stream,
                format!("{{\"op\":\"read_layer\",\"index\":{idx}}}\n").as_bytes(),
                &ctx,
            );
            let payload = client_read_to_end(&mut stream, &ctx);
            assert_eq!(payload, expected);
        }

        // 3. report_result
        {
            let mut stream = connect_unix_client(&sock_path);
            client_write_all(
                &mut stream,
                b"{\"op\":\"report_result\",\"result\":{\"schema_version\":1,\"status\":\"ok\",\"layers_applied\":2,\"entries_extracted\":42,\"xattrs_seen\":3}}\n",
                "report_result",
            );
            let resp = client_read_to_string(&mut stream, "report_result");
            let ack: serde_json::Value = serde_json::from_str(resp.trim()).unwrap();
            assert_eq!(ack["ok"], json!(true));
        }

        let summary = server.stop_and_collect();
        assert!(
            summary.protocol_errors.is_empty(),
            "unexpected protocol errors: {:?}",
            summary.protocol_errors
        );
        assert_eq!(summary.layer_read_counts, vec![2, 2]);
        let reported = summary.reported_result.expect("reported result");
        assert_eq!(reported.status, "ok");
        assert_eq!(reported.layers_applied, 2);
        assert_eq!(reported.entries_extracted, 42);
        assert_eq!(reported.xattrs_seen, 3);
        assert!(!sock_path.exists());
    }

    #[test]
    fn vsock_unpack_server_handles_rapid_sequential_rpcs_without_hanging() {
        const ROUNDS: usize = 32;

        let (tmp, sock_dir) = owner_only_test_dir();
        let layer0 = tmp.path().join("layer0.tar");
        fs::write(&layer0, b"rapid-layer-payload").unwrap();

        let plan = UnpackPlanManifest {
            schema_version: 1,
            label: Some("stress".to_string()),
            layers: vec![PlanLayerEntry {
                path: "vsock-layer-0".to_string(),
                compression: LayerCompression::None,
            }],
            oci_config: None,
        };

        let server =
            UnpackVsockServer::start(&sock_dir, DEFAULT_UNPACK_VSOCK_PORT, &plan, vec![layer0])
                .unwrap();
        let sock_path = sock_dir.join(format!("v_{DEFAULT_UNPACK_VSOCK_PORT}"));

        // Repeatedly exercise connect -> write -> read-to-EOF -> close cycles to catch
        // Windows `afunix.sys` close/EOF races deterministically.
        for round in 0..ROUNDS {
            let mut plan_stream = connect_unix_client(&sock_path);
            let plan_ctx = format!("round {round} get_plan");
            client_write_all(&mut plan_stream, b"{\"op\":\"get_plan\"}\n", &plan_ctx);
            let raw = client_read_to_string(&mut plan_stream, &plan_ctx);
            let parsed: UnpackPlanManifest = serde_json::from_str(raw.trim()).unwrap();
            assert_eq!(parsed, plan);

            let mut layer_stream = connect_unix_client(&sock_path);
            let layer_ctx = format!("round {round} read_layer");
            client_write_all(
                &mut layer_stream,
                b"{\"op\":\"read_layer\",\"index\":0}\n",
                &layer_ctx,
            );
            let payload = client_read_to_end(&mut layer_stream, &layer_ctx);
            assert_eq!(payload, b"rapid-layer-payload");
        }

        let summary = server.stop_and_collect();
        assert!(
            summary.protocol_errors.is_empty(),
            "unexpected protocol errors: {:?}",
            summary.protocol_errors
        );
        assert_eq!(summary.layer_read_counts, vec![ROUNDS]);
        assert!(!sock_path.exists());
    }

    #[test]
    fn vsock_unpack_server_stops_promptly_while_client_stalls() {
        let (tmp, sock_dir) = owner_only_test_dir();
        let layer0 = tmp.path().join("layer0.tar");
        fs::write(&layer0, b"payload").unwrap();

        let plan = UnpackPlanManifest {
            schema_version: 1,
            label: Some("stall".to_string()),
            layers: vec![PlanLayerEntry {
                path: "vsock-layer-0".to_string(),
                compression: LayerCompression::None,
            }],
            oci_config: None,
        };

        let server =
            UnpackVsockServer::start(&sock_dir, DEFAULT_UNPACK_VSOCK_PORT, &plan, vec![layer0])
                .unwrap();
        let sock_path = sock_dir.join(format!("v_{DEFAULT_UNPACK_VSOCK_PORT}"));

        // Hold an open connection with an incomplete RPC line (no trailing '\n') while
        // requesting server shutdown; `stop_and_collect` must interrupt the non-blocking
        // read loop immediately rather than waiting 30s or deadlocking in `handle.join()`.
        let mut stalled_client = connect_unix_client(&sock_path);
        client_write_all(
            &mut stalled_client,
            b"{\"op\":\"get_plan\"",
            "stalled write",
        );
        thread::sleep(Duration::from_millis(20));

        let stop_started = Instant::now();
        let summary = server.stop_and_collect();
        let stop_elapsed = stop_started.elapsed();
        drop(stalled_client);

        assert!(
            stop_elapsed < Duration::from_secs(2),
            "stop_and_collect took {stop_elapsed:?} with stalled client"
        );
        assert!(
            summary.protocol_errors.is_empty(),
            "intentional shutdown must not record spurious protocol errors: {:?}",
            summary.protocol_errors
        );
        assert!(!sock_path.exists());
    }

    #[test]
    fn vsock_unpack_server_times_out_silent_client_and_keeps_serving() {
        let (tmp, sock_dir) = owner_only_test_dir();
        let layer0 = tmp.path().join("layer0.tar");
        fs::write(&layer0, b"after-timeout").unwrap();

        let plan = UnpackPlanManifest {
            schema_version: 1,
            label: Some("timeout".to_string()),
            layers: vec![PlanLayerEntry {
                path: "vsock-layer-0".to_string(),
                compression: LayerCompression::None,
            }],
            oci_config: None,
        };

        let server = UnpackVsockServer::start_with_io_timeout(
            &sock_dir,
            DEFAULT_UNPACK_VSOCK_PORT,
            &plan,
            vec![layer0],
            Duration::from_millis(150),
        )
        .unwrap();
        let sock_path = sock_dir.join(format!("v_{DEFAULT_UNPACK_VSOCK_PORT}"));

        // Silent client never sends a request; server must time out cleanly and move on.
        let silent = connect_unix_client(&sock_path);

        let mut follow_up = connect_unix_client(&sock_path);
        client_write_all(
            &mut follow_up,
            b"{\"op\":\"read_layer\",\"index\":0}\n",
            "follow_up read_layer",
        );
        let payload = client_read_to_end(&mut follow_up, "follow_up read_layer");
        assert_eq!(payload, b"after-timeout");
        drop(silent);

        let summary = server.stop_and_collect();
        assert_eq!(summary.layer_read_counts, vec![1]);
        assert!(
            summary
                .protocol_errors
                .iter()
                .any(|e| e.contains("timed out")),
            "expected timeout protocol error, got {:?}",
            summary.protocol_errors
        );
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
