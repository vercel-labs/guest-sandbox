//! Air-gapped Firecracker microVM OCI-to-ext4 unpacker over `virtio-vsock`
//! (RFC 0013).
//!
//! Binds `<unpack_dir>/vsock.sock_1026` (`0600`), creates a sparse target ext4
//! file sized by `request.disk_size_mib`, boots a zero-NIC Firecracker microVM
//! with `guest_sandbox.mode=unpack guest_sandbox.unpack_transport=vsock:1026`,
//! serves short-lived per-request RPCs (`get_plan`, two-pass `read_layer`, and
//! `report_result`), waits for clean VM exit, validates ext4 magic, and
//! atomically publishes the image.

use crate::{
    config::{host_native_architecture, validate_ext4_disk_image},
    firecracker::{
        build_unpack_cmdline, enforce_private_dir, format_console_tail, read_bounded_console_log,
        wait_for_exit, FirecrackerApiClient, SpawnerThread, DEFAULT_GUEST_CID,
        FIRECRACKER_API_SOCKET_NAME, FIRECRACKER_VSOCK_SOCKET_NAME, MAX_CONSOLE_LOG_BYTES,
    },
};
use guest_sandbox_core::{
    runtime::prepare_unix_socket_path, SandboxArchitecture, SandboxError, SandboxResult,
};
pub use guest_sandbox_oci::{
    compute_unpack_disk_size_mib, LayerCompression, OciImageConfig, OciLayerInput, UnpackOciReport,
    UnpackVmRequest, UnpackVmRunner, DEFAULT_UNPACK_DISK_SIZE_MIB, DEFAULT_UNPACK_LABEL,
    DEFAULT_UNPACK_MEMORY_MIB, DEFAULT_UNPACK_TIMEOUT, DEFAULT_UNPACK_VCPUS,
    MAX_AUTO_UNPACK_DISK_SIZE_MIB,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Default Firecracker hybrid vsock port serving host-to-guest OCI unpacker RPCs.
pub const DEFAULT_UNPACK_VSOCK_PORT: u32 = 1026;

const MIN_UNPACK_DISK_SIZE_MIB: u64 = 16;
const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;
const LAYER_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const UNPACK_API_READY_TIMEOUT: Duration = Duration::from_secs(5);
const UNPACK_RPC_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Firecracker-specific request to materialize ordered OCI tar layers into a
/// pure ext4 disk image inside an air-gapped microVM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnpackOciRequest {
    /// Path to the Firecracker static VMM binary.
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
        }
    }

    /// Construct a Firecracker-specific request from a hypervisor-agnostic [`UnpackVmRequest`].
    #[must_use]
    pub fn from_vm_request(
        vmm_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        architecture: SandboxArchitecture,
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
        }
    }
}

/// Linux KVM Firecracker [`UnpackVmRunner`] backed by zero-NIC Firecracker +
/// two-pass `virtio-vsock` layer streaming (`vsock.sock_1026`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirecrackerUnpackVmRunner {
    vmm_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
    architecture: SandboxArchitecture,
}

impl FirecrackerUnpackVmRunner {
    /// Create a Firecracker unpacker runner bound to the specified binary, kernel, and initrd.
    #[must_use]
    pub const fn new(vmm_binary: PathBuf, kernel_path: PathBuf, initrd_path: PathBuf) -> Self {
        Self {
            vmm_binary,
            kernel_path,
            initrd_path,
            architecture: host_native_architecture(),
        }
    }

    /// Override the guest architecture (defaults to the native host architecture).
    #[must_use]
    pub const fn with_architecture(mut self, architecture: SandboxArchitecture) -> Self {
        self.architecture = architecture;
        self
    }
}

impl UnpackVmRunner for FirecrackerUnpackVmRunner {
    fn unpack(&self, request: UnpackVmRequest) -> SandboxResult<UnpackOciReport> {
        unpack_oci_layers(UnpackOciRequest::from_vm_request(
            self.vmm_binary.clone(),
            self.kernel_path.clone(),
            self.initrd_path.clone(),
            self.architecture,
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

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

struct UnpackVsockServerState {
    reported_result: Mutex<Option<GuestUnpackResult>>,
    layer_read_counts: Mutex<Vec<usize>>,
    protocol_errors: Mutex<Vec<String>>,
}

/// Host Unix-socket RPC server bound at `<unpack_dir>/vsock.sock_1026` serving
/// `get_plan`, two-pass `read_layer`, and `report_result` to the unpacker guest.
struct UnpackVsockServer {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    state: Arc<UnpackVsockServerState>,
    join: Option<JoinHandle<()>>,
}

struct UnpackVsockServerSummary {
    reported_result: Option<GuestUnpackResult>,
    #[cfg_attr(not(test), allow(dead_code))]
    layer_read_counts: Vec<usize>,
    protocol_errors: Vec<String>,
}

impl UnpackVsockServer {
    fn start(
        unpack_dir: &Path,
        port: u32,
        plan: &UnpackPlanManifest,
        layer_paths: Vec<PathBuf>,
    ) -> SandboxResult<Self> {
        let socket_name = format!("{FIRECRACKER_VSOCK_SOCKET_NAME}_{port}");
        let path_guard = prepare_unix_socket_path(unpack_dir, &socket_name)?;
        let target_path = path_guard.target_path().to_path_buf();

        match fs::symlink_metadata(&target_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SandboxError::invalid_request(format!(
                    "refusing to bind unpacker vsock listener over symlink {}",
                    target_path.display()
                )));
            }
            Ok(_) => {
                fs::remove_file(&target_path).map_err(|error| {
                    SandboxError::provider(format!(
                        "failed removing stale unpacker vsock socket {}: {error}",
                        target_path.display()
                    ))
                })?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(SandboxError::provider(format!(
                    "failed inspecting unpacker vsock path {}: {error}",
                    target_path.display()
                )));
            }
        }

        let listener = UnixListener::bind(path_guard.bind_path()).map_err(|error| {
            SandboxError::provider(format!(
                "failed binding unpacker vsock listener {}: {error}",
                target_path.display()
            ))
        })?;
        if let Err(error) =
            fs::set_permissions(path_guard.bind_path(), fs::Permissions::from_mode(0o600))
        {
            drop(listener);
            let _ = fs::remove_file(&target_path);
            return Err(SandboxError::provider(format!(
                "failed setting 0600 permissions on unpacker vsock listener {}: {error}",
                target_path.display()
            )));
        }
        drop(path_guard);

        listener.set_nonblocking(true).map_err(|error| {
            let _ = fs::remove_file(&target_path);
            SandboxError::provider(format!(
                "failed setting unpacker vsock listener nonblocking: {error}"
            ))
        })?;

        let plan_json = serde_json::to_vec(plan).map_err(|error| {
            let _ = fs::remove_file(&target_path);
            SandboxError::provider(format!("failed serializing unpack plan: {error}"))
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
            .name("fc-unpack-vsock".to_string())
            .spawn(move || {
                run_unpack_vsock_loop(&listener, &plan_json, &layer_paths, &stop_bg, &state_bg);
            })
            .map_err(|error| {
                let _ = fs::remove_file(&target_path);
                SandboxError::provider(format!(
                    "failed spawning unpacker vsock server thread: {error}"
                ))
            })?;

        Ok(Self {
            socket_path: target_path,
            stop,
            state,
            join: Some(join),
        })
    }

    fn stop_and_join(mut self) -> UnpackVsockServerSummary {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
        let reported_result = self
            .state
            .reported_result
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let layer_read_counts = self
            .state
            .layer_read_counts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let protocol_errors = self
            .state
            .protocol_errors
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        UnpackVsockServerSummary {
            reported_result,
            layer_read_counts,
            protocol_errors,
        }
    }
}

impl Drop for UnpackVsockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

fn run_unpack_vsock_loop(
    listener: &UnixListener,
    plan_json: &[u8],
    layer_paths: &[PathBuf],
    stop: &AtomicBool,
    state: &UnpackVsockServerState,
) {
    loop {
        match listener.accept() {
            Ok((stream, _addr)) => {
                if let Err(err) =
                    handle_unpack_rpc_connection(stream, plan_json, layer_paths, state)
                {
                    if let Ok(mut errors) = state.protocol_errors.lock() {
                        errors.push(err);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                if !stop.load(Ordering::Acquire) {
                    if let Ok(mut errors) = state.protocol_errors.lock() {
                        errors.push(format!("unpacker vsock accept error: {err}"));
                    }
                }
                break;
            }
        }
    }
}

fn handle_unpack_rpc_connection(
    mut stream: UnixStream,
    plan_json: &[u8],
    layer_paths: &[PathBuf],
    state: &UnpackVsockServerState,
) -> Result<(), String> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(UNPACK_RPC_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(UNPACK_RPC_IO_TIMEOUT));

    let line = read_bounded_rpc_line(&stream, MAX_RPC_LINE_BYTES)?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("empty unpacker vsock RPC request".to_string());
    }
    let req: VsockUnpackRpcRequest = serde_json::from_str(trimmed)
        .map_err(|err| format!("invalid unpacker vsock RPC JSON: {err}"))?;

    match req {
        VsockUnpackRpcRequest::GetPlan => {
            let mut payload = Vec::with_capacity(plan_json.len() + 1);
            payload.extend_from_slice(plan_json);
            payload.push(b'\n');
            stream
                .write_all(&payload)
                .map_err(|err| format!("failed writing get_plan response: {err}"))?;
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
            Ok(())
        }
        VsockUnpackRpcRequest::ReadLayer { index } => {
            let Some(layer_path) = layer_paths.get(index) else {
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
            let mut file = File::open(layer_path).map_err(|err| {
                format!(
                    "failed opening layer {index} ({}): {err}",
                    layer_path.display()
                )
            })?;
            let mut buf = vec![0_u8; LAYER_STREAM_CHUNK_BYTES];
            loop {
                let n = file.read(&mut buf).map_err(|err| {
                    format!(
                        "failed reading layer {index} ({}): {err}",
                        layer_path.display()
                    )
                })?;
                if n == 0 {
                    break;
                }
                match stream.write_all(&buf[..n]) {
                    Ok(()) => {}
                    // Guest aborting a corrupt layer mid-stream closes its socket before
                    // sending `report_result` on a fresh connection. Treat peer close cleanly.
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        return Ok(());
                    }
                    Err(err) => {
                        return Err(format!("failed streaming layer {index} over vsock: {err}"));
                    }
                }
            }
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
            Ok(())
        }
        VsockUnpackRpcRequest::ReportResult { result } => {
            if result.schema_version != 1 {
                return Err(format!(
                    "unsupported unpack result schema_version {} (expected 1)",
                    result.schema_version
                ));
            }
            if let Ok(mut slot) = state.reported_result.lock() {
                *slot = Some(result);
            }
            let _ = stream.write_all(b"{\"ok\":true}\n");
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
            Ok(())
        }
    }
}

fn read_bounded_rpc_line(stream: &UnixStream, max_bytes: usize) -> Result<String, String> {
    let mut reader = BufReader::new(stream.take((max_bytes + 1) as u64));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|err| format!("failed reading unpacker vsock RPC line: {err}"))?;
    if n > max_bytes {
        return Err(format!(
            "unpacker vsock RPC line exceeded {max_bytes} bytes"
        ));
    }
    Ok(line)
}

/// Unpack ordered OCI tar layers into a pure ext4 filesystem image inside an
/// air-gapped (zero-NIC) Firecracker microVM over `vsock.sock_1026`.
pub fn unpack_oci_layers(request: UnpackOciRequest) -> SandboxResult<UnpackOciReport> {
    validate_unpack_request(&request)?;

    let started = Instant::now();
    let staging = tempfile::Builder::new()
        .prefix("guest-sandbox-fc-unpack-")
        .tempdir()
        .map_err(|error| {
            SandboxError::provider(format!("failed creating unpack staging dir: {error}"))
        })?;
    enforce_private_dir(staging.path())?;

    let output_parent = request
        .output_disk
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(output_parent).map_err(|error| {
        SandboxError::provider(format!(
            "failed creating output directory {}: {error}",
            output_parent.display()
        ))
    })?;
    let canonical_output_parent = output_parent.canonicalize().map_err(|error| {
        SandboxError::provider(format!(
            "failed canonicalizing output directory {}: {error}",
            output_parent.display()
        ))
    })?;

    let output_name = request
        .output_disk
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image.ext4");
    let temp_disk_path = canonical_output_parent.join(format!(
        ".{output_name}.tmp-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let mut temp_disk_guard = TempFileGuard::new(temp_disk_path.clone());

    let disk_size_bytes = request
        .disk_size_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| SandboxError::invalid_request("disk_size_mib overflow"))?;
    let mut disk_opts = OpenOptions::new();
    disk_opts.write(true).create_new(true).mode(0o600);
    let disk_file = disk_opts.open(&temp_disk_path).map_err(|error| {
        SandboxError::provider(format!(
            "failed creating sparse ext4 temp file {}: {error}",
            temp_disk_path.display()
        ))
    })?;
    disk_file.set_len(disk_size_bytes).map_err(|error| {
        SandboxError::provider(format!(
            "failed sizing sparse ext4 temp file {}: {error}",
            temp_disk_path.display()
        ))
    })?;
    drop(disk_file);

    let plan = build_unpack_plan(&request);
    let layer_paths: Vec<PathBuf> = request.layers.iter().map(|l| l.path.clone()).collect();
    let server = UnpackVsockServer::start(
        staging.path(),
        DEFAULT_UNPACK_VSOCK_PORT,
        &plan,
        layer_paths,
    )?;

    let console_log = staging.path().join("unpack-console.log");
    let guest_result = run_airgapped_firecracker_unpack_vm(
        &request,
        staging.path(),
        &temp_disk_path,
        &console_log,
        server,
    )?;

    validate_ext4_disk_image(&temp_disk_path).map_err(|error| {
        let console_text = read_bounded_console_log(&console_log, MAX_CONSOLE_LOG_BYTES);
        SandboxError::provider(format!(
            "OCI unpacker produced an invalid ext4 disk: {error}\n{}",
            format_console_tail(&console_text)
        ))
    })?;

    ensure_safe_output_disk_target(&request.output_disk)?;
    fs::rename(&temp_disk_path, &request.output_disk).map_err(|error| {
        SandboxError::provider(format!(
            "failed atomically moving unpacked ext4 image {} -> {}: {error}",
            temp_disk_path.display(),
            request.output_disk.display()
        ))
    })?;
    temp_disk_guard.disarm();

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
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

#[allow(clippy::too_many_lines)]
fn run_airgapped_firecracker_unpack_vm(
    request: &UnpackOciRequest,
    unpack_dir: &Path,
    temp_disk_path: &Path,
    console_log: &Path,
    server: UnpackVsockServer,
) -> SandboxResult<GuestUnpackResult> {
    let spawner = SpawnerThread::new()?;
    let mut child = spawner.spawn(
        request.vmm_binary.clone(),
        unpack_dir.to_path_buf(),
        format!("./{FIRECRACKER_API_SOCKET_NAME}"),
        console_log.to_path_buf(),
    )?;

    let api = FirecrackerApiClient::new(unpack_dir.to_path_buf());
    let cmdline = build_unpack_cmdline(request.architecture, DEFAULT_UNPACK_VSOCK_PORT);

    let configure_result = (|| -> SandboxResult<()> {
        api.wait_until_ready(&mut child, console_log, UNPACK_API_READY_TIMEOUT)?;
        api.put_json(
            "/machine-config",
            &json!({
                "vcpu_count": request.vcpus,
                "mem_size_mib": request.memory_mib,
                "smt": false,
                "track_dirty_pages": false,
            }),
        )?;
        api.put_json(
            "/boot-source",
            &json!({
                "kernel_image_path": request.kernel_path.to_string_lossy(),
                "initrd_path": request.initrd_path.to_string_lossy(),
                "boot_args": cmdline,
            }),
        )?;
        api.put_json(
            "/drives/rootfs",
            &json!({
                "drive_id": "rootfs",
                "path_on_host": temp_disk_path.to_string_lossy(),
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
        // Strictly zero-NIC air-gapped unpacker VM: NO `/network-interfaces`.
        api.put_json("/actions", &json!({ "action_type": "InstanceStart" }))?;
        Ok(())
    })();

    if let Err(error) = configure_result {
        let _ = child.kill();
        let _ = child.wait();
        let _ = server.stop_and_join();
        let console_text = read_bounded_console_log(console_log, MAX_CONSOLE_LOG_BYTES);
        return Err(SandboxError::provider(format!(
            "{error}\n{}",
            format_console_tail(&console_text)
        )));
    }

    let Some(exit_status) = wait_for_exit(&mut child, request.timeout)? else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = server.stop_and_join();
        let console_text = read_bounded_console_log(console_log, MAX_CONSOLE_LOG_BYTES);
        return Err(SandboxError::provider(format!(
            "Firecracker OCI unpacker timed out after {}s\n{}",
            request.timeout.as_secs(),
            format_console_tail(&console_text)
        )));
    };

    let summary = server.stop_and_join();
    let console_text = read_bounded_console_log(console_log, MAX_CONSOLE_LOG_BYTES);

    let guest_result = verify_firecracker_unpack_summary(
        &summary,
        request.layers.len(),
        exit_status,
        &console_text,
    )?;

    if !exit_status.success() {
        return Err(SandboxError::provider(format!(
            "Firecracker OCI unpacker exited abnormally with {exit_status}\n{}",
            format_console_tail(&console_text)
        )));
    }

    Ok(guest_result)
}

/// Validate the host-side vsock unpack summary without ever trusting console-scraped
/// markers (matching `guest-sandbox-windows::unpack::verify_unpack_summary`, VULN-23345).
fn verify_firecracker_unpack_summary(
    summary: &UnpackVsockServerSummary,
    expected_layers: usize,
    exit_status: std::process::ExitStatus,
    console_text: &str,
) -> SandboxResult<GuestUnpackResult> {
    if !summary.protocol_errors.is_empty() {
        return Err(SandboxError::provider(format!(
            "Firecracker OCI unpacker encountered vsock protocol errors: {}\n{}",
            summary.protocol_errors.join("; "),
            format_console_tail(console_text)
        )));
    }

    let guest_result = summary.reported_result.clone().ok_or_else(|| {
        SandboxError::provider(format!(
            "Firecracker OCI unpacker exited ({exit_status}) without reporting a structured result over vsock RPC\n{}",
            format_console_tail(console_text)
        ))
    })?;

    if guest_result.status != "ok" {
        return Err(SandboxError::provider(format!(
            "OCI unpacker guest reported error: {}\n{}",
            guest_result
                .error
                .as_deref()
                .unwrap_or("unspecified unpacker failure"),
            format_console_tail(console_text)
        )));
    }

    if guest_result.layers_applied != expected_layers
        || summary.layer_read_counts.len() != expected_layers
        || summary.layer_read_counts.contains(&0)
    {
        return Err(SandboxError::provider(format!(
            "Firecracker OCI unpacker reported incomplete layer extraction (applied={} expected={} reads={:?})\n{}",
            guest_result.layers_applied,
            expected_layers,
            summary.layer_read_counts,
            format_console_tail(console_text)
        )));
    }

    Ok(guest_result)
}

fn validate_unpack_request(request: &UnpackOciRequest) -> SandboxResult<()> {
    if !request.vmm_binary.is_file() {
        return Err(SandboxError::provider(format!(
            "firecracker binary not found at {}",
            request.vmm_binary.display()
        )));
    }
    if !request.kernel_path.is_file() {
        return Err(SandboxError::provider(format!(
            "guest Linux kernel not found at {}",
            request.kernel_path.display()
        )));
    }
    if !request.initrd_path.is_file() {
        return Err(SandboxError::provider(format!(
            "guest initrd not found at {}",
            request.initrd_path.display()
        )));
    }
    if request.layers.is_empty() {
        return Err(SandboxError::invalid_request(
            "at least one OCI layer tarball is required",
        ));
    }
    if request.disk_size_mib < MIN_UNPACK_DISK_SIZE_MIB {
        return Err(SandboxError::invalid_request(format!(
            "disk_size_mib must be at least {MIN_UNPACK_DISK_SIZE_MIB}, got {}",
            request.disk_size_mib
        )));
    }
    if request.vcpus == 0 {
        return Err(SandboxError::invalid_request("vcpus must be >= 1"));
    }
    if request.memory_mib < 128 {
        return Err(SandboxError::invalid_request(
            "unpacker memory_mib must be at least 128",
        ));
    }
    if let Some(ref label) = request.label {
        if !is_valid_ext4_label(label) {
            return Err(SandboxError::invalid_request(format!(
                "invalid ext4 volume label {label:?} (must be 1..=16 ASCII alphanumeric/._- chars)"
            )));
        }
    }
    for layer in &request.layers {
        if !layer.path.is_file() {
            return Err(SandboxError::invalid_request(format!(
                "OCI layer file does not exist or is not a regular file: {}",
                layer.path.display()
            )));
        }
    }
    ensure_safe_output_disk_target(&request.output_disk)?;
    Ok(())
}

fn ensure_safe_output_disk_target(path: &Path) -> SandboxResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SandboxError::invalid_request(format!(
            "refusing to overwrite symlink at output_disk {}",
            path.display()
        ))),
        Ok(meta) if meta.is_dir() => Err(SandboxError::invalid_request(format!(
            "output_disk must be a file path, not a directory: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SandboxError::provider(format!(
            "failed inspecting output_disk {}: {error}",
            path.display()
        ))),
    }
}

fn is_valid_ext4_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 16
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn build_unpack_plan(request: &UnpackOciRequest) -> UnpackPlanManifest {
    let layers = request
        .layers
        .iter()
        .enumerate()
        .map(|(idx, layer)| PlanLayerEntry {
            path: safe_layer_display_name(idx, &layer.path),
            compression: layer.compression,
        })
        .collect();
    UnpackPlanManifest {
        schema_version: 1,
        label: request.label.clone(),
        layers,
        oci_config: request.oci_config.clone(),
    }
}

fn safe_layer_display_name(index: usize, path: &Path) -> String {
    let raw_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("layer.tar");
    let sanitized: String = raw_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    let suffix = if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "layer.tar".to_string()
    } else {
        sanitized
    };
    format!("{index:04}-{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vsock_unpack_server_serves_get_plan_two_pass_read_layer_and_report_result() {
        let dir = tempfile::tempdir().unwrap();
        let layer0 = dir.path().join("00-base.tar.gz");
        let layer1 = dir.path().join("01-app.tar.zst");
        fs::write(&layer0, b"layer-zero-compressed-bytes").unwrap();
        fs::write(&layer1, vec![0xAB_u8; 128 * 1024]).unwrap();

        let plan = UnpackPlanManifest {
            schema_version: 1,
            label: Some("fc-unpack".to_string()),
            layers: vec![
                PlanLayerEntry {
                    path: "0000-00-base.tar.gz".to_string(),
                    compression: LayerCompression::Gzip,
                },
                PlanLayerEntry {
                    path: "0001-01-app.tar.zst".to_string(),
                    compression: LayerCompression::Zstd,
                },
            ],
            oci_config: Some(OciImageConfig {
                user: Some("1000:1000".to_string()),
                working_dir: Some("/app".to_string()),
                env: vec!["FOO=bar".to_string()],
            }),
        };

        let server = UnpackVsockServer::start(
            dir.path(),
            DEFAULT_UNPACK_VSOCK_PORT,
            &plan,
            vec![layer0.clone(), layer1.clone()],
        )
        .unwrap();
        let sock = dir.path().join("vsock.sock_1026");
        assert_eq!(
            fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // 1. get_plan
        {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(b"{\"op\":\"get_plan\"}\n").unwrap();
            let mut line = String::new();
            BufReader::new(&s).read_line(&mut line).unwrap();
            let got: UnpackPlanManifest = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(got, plan);
        }

        // 2. Two-pass read_layer for both layers (4 independent streams)
        for _pass in 0..2 {
            for (idx, expected_path) in [&layer0, &layer1].iter().enumerate() {
                let mut s = UnixStream::connect(&sock).unwrap();
                s.write_all(format!("{{\"op\":\"read_layer\",\"index\":{idx}}}\n").as_bytes())
                    .unwrap();
                let mut body = Vec::new();
                s.read_to_end(&mut body).unwrap();
                assert_eq!(body, fs::read(expected_path).unwrap());
            }
        }

        // 3. Aborted mid-stream read_layer must not break subsequent RPCs.
        {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(b"{\"op\":\"read_layer\",\"index\":1}\n")
                .unwrap();
            let mut partial = [0_u8; 16];
            s.read_exact(&mut partial).unwrap();
            drop(s);
        }

        // 4. Out-of-bounds read_layer records a protocol error cleanly without crashing server.
        {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(b"{\"op\":\"read_layer\",\"index\":99}\n")
                .unwrap();
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
        }

        // 5. report_result
        let expected_res = GuestUnpackResult {
            schema_version: 1,
            status: "ok".to_string(),
            layers_applied: 2,
            entries_extracted: 77,
            xattrs_seen: 4,
            error: None,
        };
        {
            let mut s = UnixStream::connect(&sock).unwrap();
            let payload = serde_json::json!({
                "op": "report_result",
                "result": expected_res,
            });
            s.write_all(format!("{payload}\n").as_bytes()).unwrap();
            let mut ack = String::new();
            BufReader::new(&s).read_line(&mut ack).unwrap();
            let parsed_ack: serde_json::Value = serde_json::from_str(ack.trim()).unwrap();
            assert_eq!(parsed_ack["ok"], true);
        }

        let summary = server.stop_and_join();
        assert_eq!(summary.reported_result, Some(expected_res));
        assert_eq!(summary.layer_read_counts, vec![2, 3]);
        assert_eq!(summary.protocol_errors.len(), 1);
        assert!(summary.protocol_errors[0].contains("out of range"));
        assert!(!sock.exists());
    }

    #[test]
    fn vsock_unpack_server_captures_structured_guest_error_report() {
        let dir = tempfile::tempdir().unwrap();
        let layer0 = dir.path().join("bad.tar.gz");
        fs::write(&layer0, b"corrupt").unwrap();
        let plan = UnpackPlanManifest {
            schema_version: 1,
            label: None,
            layers: vec![PlanLayerEntry {
                path: "0000-bad.tar.gz".to_string(),
                compression: LayerCompression::Gzip,
            }],
            oci_config: None,
        };
        let server =
            UnpackVsockServer::start(dir.path(), DEFAULT_UNPACK_VSOCK_PORT, &plan, vec![layer0])
                .unwrap();
        let sock = dir.path().join("vsock.sock_1026");

        let mut s = UnixStream::connect(&sock).unwrap();
        let req = serde_json::json!({
            "op": "report_result",
            "result": {
                "schema_version": 1,
                "status": "error",
                "layers_applied": 0,
                "entries_extracted": 0,
                "xattrs_seen": 0,
                "error": "corrupt gzip header"
            }
        });
        s.write_all(format!("{req}\n").as_bytes()).unwrap();
        let mut ack = String::new();
        BufReader::new(&s).read_line(&mut ack).unwrap();
        drop(s);

        let summary = server.stop_and_join();
        let res = summary.reported_result.expect("error result recorded");
        assert_eq!(res.status, "error");
        assert_eq!(res.error.as_deref(), Some("corrupt gzip header"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unpack_oci_layers_runs_zero_nic_firecracker_over_vsock_and_publishes_ext4() {
        let dir = tempfile::tempdir().unwrap();
        let layer0 = dir.path().join("alpine.tar.gz");
        let layer1 = dir.path().join("app.tar.zst");
        fs::write(&layer0, b"fake-alpine-layer").unwrap();
        fs::write(&layer1, b"fake-app-layer").unwrap();
        let kernel = dir.path().join("vmlinux-x86_64");
        let initrd = dir.path().join("initrd-x86_64.cpio.gz");
        fs::write(&kernel, b"kernel").unwrap();
        fs::write(&initrd, b"initrd").unwrap();
        let output_disk = dir.path().join("out/alpine.ext4");

        // Fake Firecracker binary that validates zero-NIC configuration, executes the
        // two-pass vsock.sock_1026 unpack protocol, writes ext4 magic to disk, and exits 0.
        let fake_fc = dir.path().join("fake-firecracker");
        fs::write(
            &fake_fc,
            r#"#!/usr/bin/env python3
import json, os, socket, sys

sock_path = sys.argv[sys.argv.index("--api-sock") + 1]
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)

state = {}
while True:
    conn, _ = srv.accept()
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
        assert "network-interfaces" not in path, "unpacker must have zero NICs"
        state[path] = body
        conn.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        if path == "/actions" and body.get("action_type") == "InstanceStart":
            break

boot_args = state["/boot-source"]["boot_args"]
assert "guest_sandbox.mode=unpack" in boot_args
assert "guest_sandbox.unpack_transport=vsock:1026" in boot_args
assert "guest_sandbox.rosetta=0" in boot_args
assert state["/vsock"]["uds_path"] == "./vsock.sock"

vsock_1026 = "./vsock.sock_1026"
def rpc_plan():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.connect(vsock_1026)
        c.sendall(b'{"op":"get_plan"}\n')
        return json.loads(c.makefile().readline())

def rpc_layer(idx):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.connect(vsock_1026)
        c.sendall((json.dumps({"op": "read_layer", "index": idx}) + "\n").encode())
        chunks = []
        while True:
            b = c.recv(4096)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)

def rpc_report(res):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.connect(vsock_1026)
        c.sendall((json.dumps({"op": "report_result", "result": res}) + "\n").encode())
        ack = json.loads(c.makefile().readline())
        assert ack["ok"] is True

plan = rpc_plan()
assert plan["schema_version"] == 1
assert len(plan["layers"]) == 2
for _ in range(2):
    assert rpc_layer(0) == b"fake-alpine-layer"
    assert rpc_layer(1) == b"fake-app-layer"

disk_path = state["/drives/rootfs"]["path_on_host"]
with open(disk_path, "r+b") as df:
    df.seek(0x438)
    df.write(b"\x53\xef")

rpc_report({
    "schema_version": 1,
    "status": "ok",
    "layers_applied": 2,
    "entries_extracted": 128,
    "xattrs_seen": 3,
})
"#,
        )
        .unwrap();
        fs::set_permissions(&fake_fc, fs::Permissions::from_mode(0o755)).unwrap();

        let runner = FirecrackerUnpackVmRunner::new(fake_fc, kernel, initrd)
            .with_architecture(SandboxArchitecture::X86_64);
        let mut req = UnpackVmRequest::new(
            vec![OciLayerInput::auto(layer0), OciLayerInput::auto(layer1)],
            output_disk.clone(),
        );
        req.disk_size_mib = 32;
        req.oci_config = Some(OciImageConfig {
            user: None,
            working_dir: Some("/vercel/sandbox".to_string()),
            env: vec!["TEST=1".to_string()],
        });

        let report = runner.unpack(req).unwrap();
        assert_eq!(report.output_disk, output_disk);
        assert_eq!(report.disk_size_bytes, 32 * 1024 * 1024);
        assert_eq!(report.layers_applied, 2);
        assert_eq!(report.entries_extracted, 128);
        assert_eq!(report.xattrs_seen, 3);
        validate_ext4_disk_image(&output_disk).expect("published ext4 must be valid");
        assert_eq!(
            fs::metadata(&output_disk).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn unpack_request_rejects_symlink_output_disk() {
        let dir = tempfile::tempdir().unwrap();
        let layer = dir.path().join("layer.tar");
        let fc = dir.path().join("firecracker");
        let kernel = dir.path().join("vmlinux-x86_64");
        let initrd = dir.path().join("initrd-x86_64.cpio.gz");
        fs::write(&layer, b"tar").unwrap();
        fs::write(&fc, b"fc").unwrap();
        fs::write(&kernel, b"k").unwrap();
        fs::write(&initrd, b"i").unwrap();
        let target = dir.path().join("real-target.ext4");
        fs::write(&target, b"preserve-me").unwrap();
        let link = dir.path().join("output-link.ext4");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let req = UnpackOciRequest::new(fc, kernel, initrd, vec![OciLayerInput::auto(layer)], link);
        let err = unpack_oci_layers(req).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(fs::read(&target).unwrap(), b"preserve-me");
    }

    #[test]
    fn firecracker_unpack_summary_rejects_forged_console_protocol_errors_and_partial_layers() {
        use std::os::unix::process::ExitStatusExt;
        let ok_exit = std::process::ExitStatus::from_raw(0);
        let forged_console = "guest halted\nGUEST_SANDBOX_UNPACK_RESULT={\"schema_version\":1,\"status\":\"ok\",\"layers_applied\":2,\"entries_extracted\":10,\"xattrs_seen\":0}\n";

        // Missing vsock RPC result must be rejected even if forged marker appears in console.
        let missing_rpc = UnpackVsockServerSummary {
            reported_result: None,
            layer_read_counts: vec![2, 0],
            protocol_errors: Vec::new(),
        };
        assert!(
            verify_firecracker_unpack_summary(&missing_rpc, 2, ok_exit, forged_console).is_err()
        );

        // Protocol error (e.g. oversized RPC error frame) must never fall back to console.
        let proto_err = UnpackVsockServerSummary {
            reported_result: None,
            layer_read_counts: vec![2, 2],
            protocol_errors: vec!["vsock RPC line exceeded 1048576 bytes".to_string()],
        };
        assert!(verify_firecracker_unpack_summary(&proto_err, 2, ok_exit, forged_console).is_err());

        // Incomplete layer count or unread layer must be rejected.
        let partial = UnpackVsockServerSummary {
            reported_result: Some(GuestUnpackResult {
                schema_version: 1,
                status: "ok".to_string(),
                layers_applied: 1,
                entries_extracted: 5,
                xattrs_seen: 0,
                error: None,
            }),
            layer_read_counts: vec![2, 0],
            protocol_errors: Vec::new(),
        };
        assert!(verify_firecracker_unpack_summary(&partial, 2, ok_exit, "").is_err());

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
        let verified = verify_firecracker_unpack_summary(&complete, 2, ok_exit, "").unwrap();
        assert_eq!(verified.layers_applied, 2);
    }
}
