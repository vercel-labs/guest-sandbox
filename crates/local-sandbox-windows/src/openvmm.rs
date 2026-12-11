//! Native Windows `OpenVMM` (`v0.6.0`+ WHP) [`ProcessSpawner`] implementation
//! (RFC 0014).

use local_sandbox_core::{
    runtime::{
        copy_base_image, AgentSocketProtocol, DiskBootMode, NetworkAttachment, ProcessHandle,
        ProcessSpawner, ProcessSpec, RunningProcess, VmResources, DISK_IMAGE_FILE,
    },
    SandboxArchitecture, SandboxError, SandboxId, SandboxResult,
};
use std::{
    any::Any,
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::Command,
};
#[cfg(windows)]
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[cfg(windows)]
use crate::job_process::JobManagedProcess;

/// Default hybrid vsock port served by `local-sandbox-guest-agent` inside the VM.
pub const DEFAULT_AGENT_VSOCK_PORT: u32 = 1024;
/// Maximum serial console log bytes retained when surfacing diagnostics.
pub const MAX_CONSOLE_LOG_BYTES: usize = 64 * 1024;

pub(crate) const CONSOLE_LOG_FILENAME: &str = "console.log";
pub(crate) const OPENVMM_LOG_FILENAME: &str = "openvmm.log";

#[cfg(windows)]
const VSOCK_SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(windows)]
const STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(3);

/// Build the Linux kernel command line for a normal `OpenVMM` sandbox microVM.
///
/// Deliberately omits Firecracker's `pci=off` so Kata Linux's compiled-in
/// `CONFIG_VIRTIO_PCI` driver enumerates the `PCIe` `virtio-blk` root disk.
#[must_use]
pub fn build_normal_cmdline(sandbox_id: SandboxId, vsock_net_port: u32) -> String {
    let short_id = sandbox_id.as_uuid().simple().to_string();
    let host_suffix = &short_id[..12];
    format!(
        "console=ttyS0 8250.nr_uarts=1 panic=1 local_sandbox.rosetta=0 local_sandbox.net=vsock:{vsock_net_port} local_sandbox.hostname=sbx-{host_suffix}"
    )
}

/// Build the Linux kernel command line for an air-gapped `OpenVMM` OCI unpacker microVM.
#[must_use]
pub fn build_unpack_cmdline(unpack_vsock_port: u32) -> String {
    format!(
        "console=ttyS0 8250.nr_uarts=1 panic=1 local_sandbox.rosetta=0 local_sandbox.mode=unpack local_sandbox.unpack_transport=vsock:{unpack_vsock_port}"
    )
}

/// Strip Windows verbatim `\\?\` path prefixes before passing paths to `OpenVMM`
/// or Winsock `AF_UNIX`.
#[must_use]
pub(crate) fn clean_host_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        local_sandbox_win32::strip_verbatim_prefix(path)
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Derive the `OpenVMM` `--virtio-vsock-path` base path (`<dir>\v`) from the
/// pre-bound `SmoltcpNetworkManager` listener socket (`<dir>\v_<port>`).
pub fn derive_vsock_base_path(listener_path: &Path, port: u32) -> SandboxResult<PathBuf> {
    let cleaned = clean_host_path(listener_path);
    let suffix = format!("_{port}");
    let file_name = cleaned
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            SandboxError::invalid_request(format!(
                "vsock listener path '{}' has no valid UTF-8 filename",
                cleaned.display()
            ))
        })?;
    let base_name = file_name.strip_suffix(&suffix).ok_or_else(|| {
        SandboxError::invalid_request(format!(
            "vsock listener filename '{file_name}' does not end with expected suffix '{suffix}'"
        ))
    })?;
    if base_name.is_empty() {
        return Err(SandboxError::invalid_request(format!(
            "vsock listener filename '{file_name}' has empty base name"
        )));
    }
    let parent = cleaned.parent().ok_or_else(|| {
        SandboxError::invalid_request(format!(
            "vsock listener path '{}' has no parent directory",
            cleaned.display()
        ))
    })?;
    Ok(parent.join(base_name))
}

/// Build the Phase 0-verified `OpenVMM` `v0.6.0` CLI argument vector for direct
/// Linux boot on L1 WHP (zero `--hv`/`VMBus`, zero UEFI, zero host NIC).
#[allow(clippy::too_many_arguments)]
pub fn build_openvmm_args(
    vcpus: u16,
    memory_mib: u64,
    kernel_path: &Path,
    initrd_path: &Path,
    cmdline: &str,
    console_log_path: &Path,
    disk_img_path: &Path,
    vsock_base_path: &Path,
) -> SandboxResult<Vec<String>> {
    let kernel = clean_host_path(kernel_path);
    let initrd = clean_host_path(initrd_path);
    let console_log = clean_host_path(console_log_path);
    let disk_img = clean_host_path(disk_img_path);
    let vsock_base = clean_host_path(vsock_base_path);

    let disk_str = disk_img.to_str().ok_or_else(|| {
        SandboxError::invalid_request(format!(
            "sandbox disk path '{}' is not valid UTF-8",
            disk_img.display()
        ))
    })?;
    if disk_str.contains(',') {
        return Err(SandboxError::invalid_request(format!(
            "sandbox disk path '{}' must not contain commas (reserved by OpenVMM --virtio-blk syntax)",
            disk_img.display()
        )));
    }
    let console_str = console_log.to_str().ok_or_else(|| {
        SandboxError::invalid_request(format!(
            "console log path '{}' is not valid UTF-8",
            console_log.display()
        ))
    })?;
    if console_str.contains(',') {
        return Err(SandboxError::invalid_request(format!(
            "console log path '{}' must not contain commas (reserved by OpenVMM --com1 syntax)",
            console_log.display()
        )));
    }

    Ok(vec![
        "--single-process".to_string(),
        "-p".to_string(),
        vcpus.to_string(),
        "-m".to_string(),
        format!("{memory_mib}M"),
        "-k".to_string(),
        kernel.to_string_lossy().into_owned(),
        "-r".to_string(),
        initrd.to_string_lossy().into_owned(),
        "-c".to_string(),
        cmdline.to_string(),
        "--com1".to_string(),
        format!("file={console_str}"),
        "--pcie-root-complex".to_string(),
        "rc0,segment=0,start_bus=0,end_bus=255,low_mmio=4M,high_mmio=1G".to_string(),
        "--pcie-ecam-below-4gb".to_string(),
        "--pcie-root-port".to_string(),
        "rc0:rp0".to_string(),
        "--virtio-blk".to_string(),
        format!("file:{disk_str},pcie_port=rp0"),
        "--virtio-vsock-bus".to_string(),
        "mmio".to_string(),
        "--virtio-vsock-path".to_string(),
        vsock_base.to_string_lossy().into_owned(),
    ])
}

/// Probe the version string reported by `openvmm.exe --version`.
pub fn probe_openvmm_version(binary: &Path) -> SandboxResult<String> {
    if !binary.is_file() {
        return Err(SandboxError::provider(format!(
            "openvmm binary not found at {}",
            binary.display()
        )));
    }
    let clean = clean_host_path(binary);
    let mut cmd = Command::new(&clean);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(local_sandbox_win32::CREATE_NO_WINDOW_FLAG);
    }
    let output = cmd.output().map_err(|err| {
        SandboxError::provider(format!(
            "failed executing {} --version: {err}",
            clean.display()
        ))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SandboxError::provider(format!(
            "{} --version exited with {}: {}",
            clean.display(),
            output.status,
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().unwrap_or("").trim();
    if first_line.is_empty() {
        return Err(SandboxError::provider(format!(
            "{} --version produced empty output",
            clean.display()
        )));
    }
    Ok(first_line.to_string())
}

pub(crate) fn read_bounded_log(path: &Path, max_bytes: usize) -> String {
    let Ok(mut file) = fs::File::open(path) else {
        return String::new();
    };
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    let len = meta.len();
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if len > max_u64 {
        let _ = file.seek(SeekFrom::Start(len - max_u64));
    }
    let mut buf = Vec::new();
    let _ = file.take(max_u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

pub(crate) fn format_log_tail(label: &str, contents: &str) -> String {
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        return format!("{label}: <empty>");
    }
    let lines: Vec<&str> = trimmed.lines().collect();
    let start = lines.len().saturating_sub(25);
    format!("{label} tail:\n{}", lines[start..].join("\n"))
}

#[cfg(windows)]
fn prepare_boot_disk(
    mode: DiskBootMode,
    source_image_path: &Path,
    disk_img: &Path,
) -> SandboxResult<()> {
    match mode {
        DiskBootMode::CloneFromBase => copy_base_image(source_image_path, disk_img),
        DiskBootMode::ExistingDisk => {
            if !disk_img.is_file() {
                return Err(SandboxError::provider(format!(
                    "expected existing sandbox disk image at {}",
                    disk_img.display()
                )));
            }
            Ok(())
        }
        DiskBootMode::RestoreFromState => Err(SandboxError::unsupported("persistent_processes")),
    }
}

/// Running `OpenVMM` microVM process handle owned by [`OpenvmmSpawner`].
#[derive(Debug)]
pub struct OpenvmmProcess {
    sandbox_id: SandboxId,
    token: String,
    pid: u32,
    vsock_base_path: PathBuf,
    console_log_path: PathBuf,
    openvmm_log_path: PathBuf,
    #[cfg(windows)]
    child: Mutex<Option<JobManagedProcess>>,
}

impl OpenvmmProcess {
    /// Path to the VM's COM1 serial console log.
    #[must_use]
    pub fn console_log_path(&self) -> &Path {
        &self.console_log_path
    }

    /// Path to the `OpenVMM` process stderr diagnostic log.
    #[must_use]
    pub fn openvmm_log_path(&self) -> &Path {
        &self.openvmm_log_path
    }

    #[cfg(windows)]
    fn format_exit_diagnostics(&self, prefix: &str) -> String {
        let vmm_log = read_bounded_log(&self.openvmm_log_path, MAX_CONSOLE_LOG_BYTES);
        let console_log = read_bounded_log(&self.console_log_path, MAX_CONSOLE_LOG_BYTES);
        format!(
            "{prefix}\n{}\n{}",
            format_log_tail("openvmm.log", &vmm_log),
            format_log_tail("console.log", &console_log)
        )
    }
}

impl RunningProcess for OpenvmmProcess {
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
        Some(&self.vsock_base_path)
    }

    fn agent_socket_protocol(&self) -> AgentSocketProtocol {
        AgentSocketProtocol::VsockMux {
            port: DEFAULT_AGENT_VSOCK_PORT,
        }
    }

    fn diagnostics(&self) -> String {
        #[cfg(windows)]
        {
            let state = self
                .child
                .lock()
                .ok()
                .and_then(|guard| {
                    guard.as_ref().map(|child| match child.try_wait() {
                        Ok(None) => "running".to_string(),
                        Ok(Some(code)) => format!("exited(code={code})"),
                        Err(err) => format!("poll-error({err})"),
                    })
                })
                .unwrap_or_else(|| "stopped".to_string());
            let base = format!(
                "sandbox_id={} token={} pid={} state={state}",
                self.sandbox_id, self.token, self.pid
            );
            if state == "running" {
                base
            } else {
                self.format_exit_diagnostics(&base)
            }
        }
        #[cfg(not(windows))]
        {
            format!(
                "sandbox_id={} token={} pid={} state=running-or-unknown",
                self.sandbox_id, self.token, self.pid
            )
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// [`ProcessSpawner`] backed by native Windows `OpenVMM` on L1 WHP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenvmmSpawner {
    vmm_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
}

impl OpenvmmSpawner {
    /// Create a new `OpenVMM` process spawner targeting `vmm_binary`, `kernel_path`, and `initrd_path`.
    #[must_use]
    pub const fn new(vmm_binary: PathBuf, kernel_path: PathBuf, initrd_path: PathBuf) -> Self {
        Self {
            vmm_binary,
            kernel_path,
            initrd_path,
        }
    }

    /// Return the configured `OpenVMM` binary path.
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

impl ProcessSpawner for OpenvmmSpawner {
    #[allow(clippy::too_many_lines)]
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        if spec.persist_processes || spec.disk_boot_mode == DiskBootMode::RestoreFromState {
            return Err(SandboxError::unsupported("persistent_processes"));
        }
        if spec.architecture != SandboxArchitecture::X86_64 {
            return Err(SandboxError::unsupported(format!(
                "windows whp-openvmm Phase 1 supports x86_64 guests only (requested {:?})",
                spec.architecture
            )));
        }

        let resources = VmResources::from_request(spec.resources)?;
        let (listener_path, vsock_net_port) = match &spec.network_attachment {
            NetworkAttachment::VsockFrames {
                listener_path,
                port,
            } => (listener_path.clone(), *port),
            other => {
                return Err(SandboxError::unsupported(format!(
                    "openvmm requires VsockFrames networking, got {other:?}"
                )));
            }
        };

        let vsock_base_path = derive_vsock_base_path(&listener_path, vsock_net_port)?;
        let cmdline = build_normal_cmdline(spec.sandbox_id, vsock_net_port);

        #[cfg(not(windows))]
        {
            let _ = (resources, vsock_base_path, cmdline);
            let _ = copy_base_image;
            let _ = DISK_IMAGE_FILE;
            Err(SandboxError::unsupported(
                "whp-openvmm process spawning requires Windows",
            ))
        }

        #[cfg(windows)]
        {
            if !self.vmm_binary.is_file() {
                return Err(SandboxError::provider(format!(
                    "openvmm binary not found at {} (run `local-sandbox runtime pull` or set LOCAL_SANDBOX_VMM_BINARY)",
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

            let sandbox_dir = clean_host_path(&spec.disk_path);
            local_sandbox_win32::verify_dir_owner_only(&sandbox_dir).map_err(|err| {
                SandboxError::provider(format!(
                    "verify sandbox directory '{}' owner-only DACL: {err}",
                    sandbox_dir.display()
                ))
            })?;
            let sock_dir = vsock_base_path.parent().ok_or_else(|| {
                SandboxError::invalid_request("vsock base path has no parent directory")
            })?;
            local_sandbox_win32::verify_dir_owner_only(sock_dir).map_err(|err| {
                SandboxError::provider(format!(
                    "verify vsock socket directory '{}' owner-only DACL: {err}",
                    sock_dir.display()
                ))
            })?;
            // Clean up any stale OpenVMM host->guest relay socket while leaving
            // `v_<vsock_net_port>` untouched (bound by `SmoltcpNetworkManager`).
            local_sandbox_win32::remove_stale_unix_socket(&vsock_base_path).map_err(|err| {
                SandboxError::provider(format!(
                    "remove stale openvmm vsock socket '{}': {err}",
                    vsock_base_path.display()
                ))
            })?;

            let disk_img = sandbox_dir.join(DISK_IMAGE_FILE);
            prepare_boot_disk(spec.disk_boot_mode, &spec.source_image_path, &disk_img)?;

            let console_log_path = sandbox_dir.join(CONSOLE_LOG_FILENAME);
            let openvmm_log_path = sandbox_dir.join(OPENVMM_LOG_FILENAME);
            let args = build_openvmm_args(
                resources.vcpus,
                resources.memory_mib,
                &self.kernel_path,
                &self.initrd_path,
                &cmdline,
                &console_log_path,
                &disk_img,
                &vsock_base_path,
            )?;

            let mut child = JobManagedProcess::spawn(
                &self.vmm_binary,
                &args,
                &sandbox_dir,
                Some(&openvmm_log_path),
            )
            .map_err(|err| {
                SandboxError::provider(format!(
                    "failed spawning openvmm '{}': {err}",
                    self.vmm_binary.display()
                ))
            })?;

            // Wait briefly for OpenVMM to bind its hybrid vsock relay socket (`<dir>\v`)
            // so `ProtocolAgent` does not race socket creation during boot.
            let deadline = Instant::now() + VSOCK_SOCKET_READY_TIMEOUT;
            loop {
                if fs::symlink_metadata(&vsock_base_path).is_ok() {
                    break;
                }
                if let Some(code) = child.try_wait().map_err(|err| {
                    SandboxError::provider(format!("poll openvmm startup status: {err}"))
                })? {
                    let vmm_log = read_bounded_log(&openvmm_log_path, MAX_CONSOLE_LOG_BYTES);
                    let console_log = read_bounded_log(&console_log_path, MAX_CONSOLE_LOG_BYTES);
                    return Err(SandboxError::provider(format!(
                        "openvmm exited prematurely during boot (exit code {code})\n{}\n{}",
                        format_log_tail("openvmm.log", &vmm_log),
                        format_log_tail("console.log", &console_log),
                    )));
                }
                if Instant::now() >= deadline {
                    child.terminate_and_wait(Duration::from_secs(3));
                    let _ = local_sandbox_win32::remove_stale_unix_socket(&vsock_base_path);
                    let vmm_log = read_bounded_log(&openvmm_log_path, MAX_CONSOLE_LOG_BYTES);
                    let console_log = read_bounded_log(&console_log_path, MAX_CONSOLE_LOG_BYTES);
                    return Err(SandboxError::provider(format!(
                        "timed out waiting for openvmm vsock socket '{}'\n{}\n{}",
                        vsock_base_path.display(),
                        format_log_tail("openvmm.log", &vmm_log),
                        format_log_tail("console.log", &console_log),
                    )));
                }
                std::thread::sleep(Duration::from_millis(20));
            }

            let pid = child.pid();
            Ok(ProcessHandle::new(Arc::new(OpenvmmProcess {
                sandbox_id: spec.sandbox_id,
                token: format!("openvmm:{pid}"),
                pid,
                vsock_base_path,
                console_log_path,
                openvmm_log_path,
                child: Mutex::new(Some(child)),
            })))
        }
    }

    fn stop(&self, handle: &ProcessHandle) -> SandboxResult<()> {
        let process = handle
            .downcast_ref::<OpenvmmProcess>()
            .ok_or_else(|| SandboxError::provider("unexpected process handle type for openvmm"))?;

        #[cfg(not(windows))]
        {
            let _ = process;
            Ok(())
        }

        #[cfg(windows)]
        {
            let taken = process
                .child
                .lock()
                .map_err(|_| SandboxError::provider("openvmm process lock poisoned"))?
                .take();
            if let Some(mut child) = taken {
                child.stop_gracefully(STOP_GRACE_TIMEOUT);
            }
            let _ = local_sandbox_win32::remove_stale_unix_socket(&process.vsock_base_path);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_cmdline_omits_pci_off_and_sets_vsock_net_port() {
        let id = SandboxId::new();
        let cmdline = build_normal_cmdline(id, 1025);
        assert!(!cmdline.contains("pci=off"));
        assert!(cmdline.contains("console=ttyS0 8250.nr_uarts=1 panic=1"));
        assert!(cmdline.contains("local_sandbox.rosetta=0"));
        assert!(cmdline.contains("local_sandbox.net=vsock:1025"));
        assert!(cmdline.contains("local_sandbox.hostname=sbx-"));
    }

    #[test]
    fn unpack_cmdline_omits_pci_off_and_sets_unpack_vsock_port() {
        let cmdline = build_unpack_cmdline(1026);
        assert!(!cmdline.contains("pci=off"));
        assert!(cmdline.contains("local_sandbox.mode=unpack"));
        assert!(cmdline.contains("local_sandbox.unpack_transport=vsock:1026"));
    }

    #[test]
    fn derive_vsock_base_path_strips_port_suffix() {
        let base = derive_vsock_base_path(Path::new("/tmp/lsb/abc123/v_1025"), 1025).unwrap();
        assert_eq!(base, PathBuf::from("/tmp/lsb/abc123/v"));

        assert!(derive_vsock_base_path(Path::new("/tmp/lsb/abc123/v_1026"), 1025).is_err());
        assert!(derive_vsock_base_path(Path::new("/tmp/lsb/abc123/_1025"), 1025).is_err());
    }

    #[test]
    fn build_openvmm_args_matches_phase0_verified_topology() {
        let args = build_openvmm_args(
            2,
            2048,
            Path::new("/cache/vmlinux-x86_64"),
            Path::new("/cache/initrd-x86_64.cpio.gz"),
            "console=ttyS0 panic=1",
            Path::new("/sbx/console.log"),
            Path::new("/sbx/disk.img"),
            Path::new("/lsb/abc123/v"),
        )
        .unwrap();

        assert!(args.contains(&"--single-process".to_string()));
        assert!(args.contains(&"--pcie-ecam-below-4gb".to_string()));
        assert!(args.contains(&"rc0:rp0".to_string()));
        assert!(args.contains(&"file:/sbx/disk.img,pcie_port=rp0".to_string()));
        assert!(args.contains(&"mmio".to_string()));
        assert!(args.contains(&"/lsb/abc123/v".to_string()));
        assert!(!args.iter().any(|a| a == "--hv"));
    }

    #[test]
    fn build_openvmm_args_rejects_commas_in_disk_or_console_paths() {
        let err = build_openvmm_args(
            2,
            1024,
            Path::new("/cache/vmlinux"),
            Path::new("/cache/initrd"),
            "console=ttyS0",
            Path::new("/sbx/console.log"),
            Path::new("/sbx/bad,disk.img"),
            Path::new("/lsb/a/v"),
        )
        .unwrap_err();
        assert!(matches!(err, SandboxError::InvalidRequest { .. }));
    }
}
