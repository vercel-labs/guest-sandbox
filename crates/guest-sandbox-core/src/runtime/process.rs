//! Process lifecycle seam for managed sandboxes.

pub use crate::runtime::agent::{AgentSocketEndpoint, AgentSocketProtocol};
use crate::runtime::network::NetworkAttachment;
use crate::{
    HostMountSpec, SandboxArchitecture, SandboxError, SandboxId, SandboxResources, SandboxResult,
};
use std::{
    any::Any,
    path::{Path, PathBuf},
    sync::Arc,
};
#[cfg(unix)]
use std::{os::fd::OwnedFd, sync::Mutex};

/// Default virtual CPU count granted when omitted from a create request.
pub const DEFAULT_VCPUS: u16 = 2;
/// Minimum virtual CPU count accepted by the VM runtime.
pub const MIN_VCPUS: u16 = 1;
/// Maximum virtual CPU count accepted by the VM runtime.
pub const MAX_VCPUS: u16 = 64;
/// Default guest memory in mebibytes granted when omitted from a create request.
pub const DEFAULT_MEMORY_MIB: u64 = 4096;
/// Minimum guest memory in mebibytes accepted by the VM runtime.
pub const MIN_MEMORY_MIB: u64 = 512;
/// Maximum guest memory in mebibytes accepted by the VM runtime.
pub const MAX_MEMORY_MIB: u64 = 131_072;

/// Retry an I/O observation only when the OS interrupted it before completion.
///
/// Every other error preserves uncertainty about the observed resource and must
/// be returned to the caller without retrying a broader cleanup operation.
pub fn retry_interrupted_io<T>(
    mut operation: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    loop {
        match operation() {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Returns true only when probing `pid` proves the host process no longer exists.
///
/// - On Unix, probes `kill(pid, 0)` and returns `true` only on `ESRCH`.
/// - On Windows, probes `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)` +
///   `WaitForSingleObject(handle, 0) == WAIT_OBJECT_0` (or `ERROR_INVALID_PARAMETER`),
///   avoiding `GetExitCodeProcess == STILL_ACTIVE (259)` false positives.
///
/// Permission errors (`EPERM` / `ERROR_ACCESS_DENIED`), PID 0, invalid PIDs, and
/// unknown errors conservatively return `false`. A PID reused by an unrelated live
/// process reads as alive.
#[must_use]
pub fn host_process_definitely_dead(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        let Some(pid) = rustix::process::Pid::from_raw(raw_pid) else {
            return false;
        };
        kill_probe_result_is_dead(rustix::process::test_kill_process(pid))
    }
    #[cfg(windows)]
    {
        guest_sandbox_win32::process_definitely_dead(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// Compatibility alias for [`host_process_definitely_dead`].
#[must_use]
pub fn unix_process_definitely_dead(pid: u32) -> bool {
    host_process_definitely_dead(pid)
}

/// Classifies one `kill(pid, 0)` result. Only `ESRCH` counts as definitely dead.
#[cfg(unix)]
fn kill_probe_result_is_dead(result: rustix::io::Result<()>) -> bool {
    matches!(result, Err(rustix::io::Errno::SRCH))
}

/// Boot source for a sandbox disk, chosen explicitly by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiskBootMode {
    /// Clone a fresh disk from the source image and initialize a fresh boot state.
    CloneFromBase,
    /// Boot the disk already in the sandbox directory, preserving existing state.
    ExistingDisk,
    /// Restore live VM memory and paired disk state from a saved checkpoint in the sandbox directory.
    RestoreFromState,
}

/// VM resources after defaults are applied and bounds are checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VmResources {
    /// Validated virtual CPU count.
    pub vcpus: u16,
    /// Validated guest memory in mebibytes.
    pub memory_mib: u64,
}

impl VmResources {
    /// Applies defaults for omitted values and rejects values outside the supported ranges.
    ///
    /// `disk_mib` is rejected because managed VM disk images are fixed-size clones.
    pub fn from_request(resources: Option<SandboxResources>) -> SandboxResult<Self> {
        let requested = resources.unwrap_or_default();
        if requested.disk_mib.is_some() {
            return Err(SandboxError::invalid_request(
                "resources.disk_mib is not supported by this provider",
            ));
        }
        let vcpus = requested.vcpus.unwrap_or(DEFAULT_VCPUS);
        if !(MIN_VCPUS..=MAX_VCPUS).contains(&vcpus) {
            return Err(SandboxError::invalid_request(format!(
                "vcpus must be between {MIN_VCPUS} and {MAX_VCPUS}, got {vcpus}"
            )));
        }
        let memory_mib = requested.memory_mib.unwrap_or(DEFAULT_MEMORY_MIB);
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&memory_mib) {
            return Err(SandboxError::invalid_request(format!(
                "memory_mib must be between {MIN_MEMORY_MIB} and {MAX_MEMORY_MIB}, got {memory_mib}"
            )));
        }
        Ok(Self { vcpus, memory_mib })
    }
}

/// Runtime process start request.
#[derive(Clone, Debug)]
pub struct ProcessSpec {
    /// Sandbox owning the VM process.
    pub sandbox_id: SandboxId,
    /// Target CPU architecture.
    pub architecture: SandboxArchitecture,
    /// Runtime profile name.
    pub runtime: String,
    /// Per-sandbox disk directory prepared by [`crate::runtime::DiskManager`].
    pub disk_path: PathBuf,
    /// Source base image or snapshot disk image to clone when booting fresh.
    pub source_image_path: PathBuf,
    /// Whether to clone a fresh disk, boot an existing disk, or restore saved VM state.
    pub disk_boot_mode: DiskBootMode,
    /// Whether this sandbox requires live VM state save/restore support (`persistent: "processes"`).
    pub persist_processes: bool,
    /// Optional caller-requested resources.
    pub resources: Option<SandboxResources>,
    /// Network device attachment from [`crate::runtime::NetworkManager`].
    pub network_attachment: NetworkAttachment,
    /// Optional VM peer file descriptor handed off from [`crate::runtime::NetworkHandle::take_vm_net_fd`].
    #[cfg(unix)]
    pub vm_net_fd: Option<Arc<Mutex<Option<OwnedFd>>>>,
    /// Opt-in host directory mounts attached into the guest with deterministic hypervisor share tags.
    pub mounts: Vec<ProcessMountSpec>,
}

/// Host directory share attached to a VM process with its assigned virtio-fs tag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessMountSpec {
    /// Deterministic virtio-fs share tag (for example `"mount-0"`).
    pub tag: String,
    /// Canonicalized host directory path.
    pub host_path: PathBuf,
    /// Normalized absolute guest mountpoint path.
    pub guest_path: String,
    /// Whether the share is read-only.
    pub read_only: bool,
}

/// Assign deterministic safe virtio-fs share tags (`"mount-0"`, `"mount-1"`, ...)
/// to a validated list of [`HostMountSpec`]s.
#[must_use]
pub fn assign_process_mount_tags(mounts: &[HostMountSpec]) -> Vec<ProcessMountSpec> {
    mounts
        .iter()
        .enumerate()
        .map(|(index, mount)| ProcessMountSpec {
            tag: format!("mount-{index}"),
            host_path: PathBuf::from(&mount.host_path),
            guest_path: mount.guest_path.clone(),
            read_only: mount.read_only,
        })
        .collect()
}

impl ProcessSpec {
    /// Take ownership of the inherited VM network peer file descriptor, if present.
    #[cfg(unix)]
    pub fn take_vm_net_fd(&self) -> SandboxResult<Option<OwnedFd>> {
        let Some(slot) = &self.vm_net_fd else {
            return Ok(None);
        };
        let mut guard = slot
            .lock()
            .map_err(|_| SandboxError::provider("VM network fd handoff lock poisoned"))?;
        Ok(guard.take())
    }
}

/// Backend-owned handle to a running VM process.
pub trait RunningProcess: Send + Sync + std::fmt::Debug {
    /// Sandbox owning this process.
    fn sandbox_id(&self) -> SandboxId;

    /// Opaque diagnostic token identifying the process instance.
    fn token(&self) -> &str;

    /// Host PID of the real hypervisor child process, when one exists.
    fn runtime_pid(&self) -> Option<u32> {
        None
    }

    /// Host Unix socket path bridged to the guest agent, when using protocol transport.
    fn agent_socket_path(&self) -> Option<&Path> {
        None
    }

    /// Wire handshake protocol used on [`Self::agent_socket_path`], defaulting to
    /// [`AgentSocketProtocol::Direct`].
    fn agent_socket_protocol(&self) -> AgentSocketProtocol {
        AgentSocketProtocol::Direct
    }

    /// Host Unix socket path and wire handshake protocol bridged to the guest agent.
    fn agent_socket_endpoint(&self) -> Option<AgentSocketEndpoint> {
        self.agent_socket_path().map(|path| AgentSocketEndpoint {
            path: path.to_path_buf(),
            protocol: self.agent_socket_protocol(),
        })
    }

    /// Non-secret diagnostic summary of the process state.
    fn diagnostics(&self) -> String {
        format!(
            "sandbox_id={} token={} state=running-or-unknown",
            self.sandbox_id(),
            self.token()
        )
    }

    /// Downcast escape hatch for backend-specific [`ProcessSpawner`] implementations.
    fn as_any(&self) -> &dyn Any;
}

/// Type-erased handle to a running VM process.
#[derive(Clone, Debug)]
pub struct ProcessHandle(Arc<dyn RunningProcess>);

impl ProcessHandle {
    /// Wrap a backend [`RunningProcess`] implementation.
    #[must_use]
    pub fn new(process: Arc<dyn RunningProcess>) -> Self {
        Self(process)
    }

    /// Construct a static process handle with explicit metadata (for noop/test spawners).
    #[must_use]
    pub fn from_static(
        sandbox_id: SandboxId,
        token: impl Into<String>,
        runtime_pid: Option<u32>,
        agent_socket_path: Option<PathBuf>,
    ) -> Self {
        Self::from_static_with_protocol(
            sandbox_id,
            token,
            runtime_pid,
            agent_socket_path,
            AgentSocketProtocol::Direct,
        )
    }

    /// Construct a static process handle with an explicit guest-agent wire protocol.
    #[must_use]
    pub fn from_static_with_protocol(
        sandbox_id: SandboxId,
        token: impl Into<String>,
        runtime_pid: Option<u32>,
        agent_socket_path: Option<PathBuf>,
        agent_socket_protocol: AgentSocketProtocol,
    ) -> Self {
        Self(Arc::new(StaticProcess {
            sandbox_id,
            token: token.into(),
            runtime_pid,
            agent_socket_path,
            agent_socket_protocol,
        }))
    }

    /// Sandbox owning this process.
    #[must_use]
    pub fn sandbox_id(&self) -> SandboxId {
        self.0.sandbox_id()
    }

    /// Opaque diagnostic token identifying the process instance.
    #[must_use]
    pub fn token(&self) -> &str {
        self.0.token()
    }

    /// Host PID of the real hypervisor child process, when one exists.
    #[must_use]
    pub fn runtime_pid(&self) -> Option<u32> {
        self.0.runtime_pid()
    }

    /// Host Unix socket path bridged to the guest agent, when present.
    #[must_use]
    pub fn agent_socket_path(&self) -> Option<&Path> {
        self.0.agent_socket_path()
    }

    /// Wire handshake protocol used on [`Self::agent_socket_path`].
    #[must_use]
    pub fn agent_socket_protocol(&self) -> AgentSocketProtocol {
        self.0.agent_socket_protocol()
    }

    /// Host Unix socket path and wire handshake protocol bridged to the guest agent.
    #[must_use]
    pub fn agent_socket_endpoint(&self) -> Option<AgentSocketEndpoint> {
        self.0.agent_socket_endpoint()
    }

    /// Non-secret diagnostic summary of the process state.
    #[must_use]
    pub fn diagnostics(&self) -> String {
        self.0.diagnostics()
    }

    /// Downcast the underlying [`RunningProcess`] to a concrete backend type.
    #[must_use]
    pub fn downcast_ref<T: RunningProcess + 'static>(&self) -> Option<&T> {
        self.0.as_any().downcast_ref::<T>()
    }
}

#[derive(Debug)]
struct StaticProcess {
    sandbox_id: SandboxId,
    token: String,
    runtime_pid: Option<u32>,
    agent_socket_path: Option<PathBuf>,
    agent_socket_protocol: AgentSocketProtocol,
}

impl RunningProcess for StaticProcess {
    fn sandbox_id(&self) -> SandboxId {
        self.sandbox_id
    }

    fn token(&self) -> &str {
        &self.token
    }

    fn runtime_pid(&self) -> Option<u32> {
        self.runtime_pid
    }

    fn agent_socket_path(&self) -> Option<&Path> {
        self.agent_socket_path.as_deref()
    }

    fn agent_socket_protocol(&self) -> AgentSocketProtocol {
        self.agent_socket_protocol
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Fakeable VM process lifecycle boundary.
pub trait ProcessSpawner: Send + Sync {
    /// Start a VM process matching `spec`.
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle>;

    /// Stop a previously started VM process. Must be idempotent on repeated calls.
    fn stop(&self, handle: &ProcessHandle) -> SandboxResult<()>;

    /// Return whether `sandbox_dir` currently holds a saved VM state manifest.
    fn has_saved_state(&self, _sandbox_dir: &Path) -> bool {
        false
    }

    /// Validate that the saved VM state under `sandbox_dir` can be restored on this host
    /// before mutating sandbox lifecycle state.
    fn validate_restore(&self, _sandbox_dir: &Path) -> SandboxResult<()> {
        Ok(())
    }

    /// Pause a running VM, atomically persist its RAM/device state and paired disk clone
    /// under `sandbox_dir`, and stop the paused VM.
    fn pause_and_save_and_stop(
        &self,
        _handle: &ProcessHandle,
        _sandbox_dir: &Path,
    ) -> SandboxResult<PathBuf> {
        Err(SandboxError::unsupported("persistent_processes"))
    }

    /// Remove any previously saved VM checkpoint under `sandbox_dir` after a restored VM
    /// has entered `Running`.
    fn discard_saved_state(&self, _sandbox_dir: &Path) -> SandboxResult<()> {
        Ok(())
    }
}

/// Deterministic no-op process spawner used on unsupported platforms or tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopProcessSpawner;

impl ProcessSpawner for NoopProcessSpawner {
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        Ok(ProcessHandle::from_static(
            spec.sandbox_id,
            format!(
                "noop:{}:{:?}:{}:{}:{}:{:?}",
                spec.sandbox_id,
                spec.architecture,
                spec.runtime,
                spec.disk_path.display(),
                spec.source_image_path.display(),
                spec.resources
            ),
            None,
            None,
        ))
    }

    fn stop(&self, handle: &ProcessHandle) -> SandboxResult<()> {
        if handle.token().is_empty() {
            Err(SandboxError::provider("process handle token is empty"))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io};

    #[test]
    fn resources_default_when_omitted_and_reject_out_of_bounds_values() {
        assert_eq!(
            VmResources::from_request(None).unwrap(),
            VmResources {
                vcpus: 2,
                memory_mib: 4096
            }
        );
        for (vcpus, accepted) in [(0, false), (1, true), (64, true), (65, false)] {
            let result = VmResources::from_request(Some(SandboxResources {
                vcpus: Some(vcpus),
                memory_mib: None,
                disk_mib: None,
            }));
            assert_eq!(result.is_ok(), accepted, "vcpus={vcpus}");
            if !accepted {
                assert!(matches!(result, Err(SandboxError::InvalidRequest { .. })));
            }
        }
        for (memory_mib, accepted) in [(511, false), (512, true), (131_072, true), (131_073, false)]
        {
            let result = VmResources::from_request(Some(SandboxResources {
                vcpus: None,
                memory_mib: Some(memory_mib),
                disk_mib: None,
            }));
            assert_eq!(result.is_ok(), accepted, "memory_mib={memory_mib}");
            if !accepted {
                assert!(matches!(result, Err(SandboxError::InvalidRequest { .. })));
            }
        }
    }

    #[test]
    fn disk_mib_is_rejected_as_invalid_request() {
        let result = VmResources::from_request(Some(SandboxResources {
            vcpus: None,
            memory_mib: None,
            disk_mib: Some(8192),
        }));

        assert!(matches!(result, Err(SandboxError::InvalidRequest { .. })));
    }

    #[test]
    fn runtime_pid_is_explicit_on_process_handle() {
        let with_pid = ProcessHandle::from_static(SandboxId::new(), "proc:4242", Some(4242), None);
        let without_pid = ProcessHandle::from_static(SandboxId::new(), "vz:4242", None, None);

        assert_eq!(with_pid.runtime_pid(), Some(4242));
        assert_eq!(without_pid.runtime_pid(), None);
    }

    #[cfg(unix)]
    #[test]
    fn current_process_is_never_reported_dead() {
        assert!(!unix_process_definitely_dead(std::process::id()));
    }

    #[cfg(unix)]
    #[test]
    fn reaped_child_pid_is_reported_dead() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();

        assert!(unix_process_definitely_dead(pid));
    }

    #[cfg(unix)]
    #[test]
    fn only_esrch_from_kill_probe_reports_dead() {
        use rustix::io::Errno;

        assert!(kill_probe_result_is_dead(Err(Errno::SRCH)));
        assert!(!kill_probe_result_is_dead(Ok(())));
        assert!(!kill_probe_result_is_dead(Err(Errno::PERM)));
        assert!(!kill_probe_result_is_dead(Err(Errno::INVAL)));
    }

    #[test]
    fn process_handle_defaults_to_direct_protocol_and_supports_vsock_mux() {
        let direct = ProcessHandle::from_static(
            SandboxId::new(),
            "vz:1",
            None,
            Some(PathBuf::from("/tmp/direct.sock")),
        );
        assert_eq!(direct.agent_socket_protocol(), AgentSocketProtocol::Direct);
        assert_eq!(
            direct.agent_socket_endpoint(),
            Some(AgentSocketEndpoint::direct(PathBuf::from(
                "/tmp/direct.sock"
            )))
        );

        let mux = ProcessHandle::from_static_with_protocol(
            SandboxId::new(),
            "fc:1",
            Some(1234),
            Some(PathBuf::from("/tmp/vsock.sock")),
            AgentSocketProtocol::VsockMux { port: 1024 },
        );
        assert_eq!(
            mux.agent_socket_protocol(),
            AgentSocketProtocol::VsockMux { port: 1024 }
        );
        assert_eq!(
            mux.agent_socket_endpoint(),
            Some(AgentSocketEndpoint::vsock_mux(
                PathBuf::from("/tmp/vsock.sock"),
                1024
            ))
        );
    }

    #[test]
    fn invalid_pid_is_never_reported_dead() {
        assert!(!unix_process_definitely_dead(0));
        assert!(!unix_process_definitely_dead(u32::MAX));
    }

    #[test]
    fn interrupted_io_is_retried_until_success() {
        let attempts = Cell::new(0);

        let result = retry_interrupted_io(|| {
            let attempt = attempts.get() + 1;
            attempts.set(attempt);
            if attempt == 1 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok("observed")
            }
        });

        assert_eq!(result.expect("retry interrupted observation"), "observed");
        assert_eq!(attempts.get(), 2);
    }

    #[test]
    fn non_interrupted_io_error_is_returned_without_retry() {
        let attempts = Cell::new(0);

        let result: io::Result<()> = retry_interrupted_io(|| {
            attempts.set(attempts.get() + 1);
            Err(io::Error::other("injected observation failure"))
        });

        assert_eq!(
            result
                .expect_err("preserve non-interrupted observation error")
                .kind(),
            io::ErrorKind::Other
        );
        assert_eq!(attempts.get(), 1);
    }
}
