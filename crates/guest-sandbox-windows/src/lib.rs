//! Native Windows Hypervisor Platform (`OpenVMM`) sandbox provider (RFC 0014).
//!
//! All backend-agnostic VM lifecycle orchestration, crash recovery, guest-agent
//! RPC, port proxying, policy leasing, and inter-sandbox service revocation live
//! in `guest_sandbox_core::runtime`. Networking is handled in-process by
//! `guest_sandbox_net::SmoltcpNetworkManager` in
//! [`guest_sandbox_net::SmoltcpTransportMode::VsockFrames`] mode bound in a
//! short decoupled owner-only directory (`%LOCALAPPDATA%\lsb\<12hex>\v_1025`).
//! This crate supplies the unprivileged WHP readiness probe, atomic Job Object +
//! `STARTUPINFOEXW` `OpenVMM` process spawner, and the air-gapped `OpenVMM`
//! microVM OCI-to-ext4 unpacker over `v_1026`.

mod config;
mod job_process;
mod openvmm;
mod unpack;
#[cfg(windows)]
mod whp;

pub use config::{
    check_windows_host_readiness, default_base_image_path, default_cache_root_dir,
    default_images_dir, default_initrd_filename, default_initrd_filename_for_arch,
    default_initrd_path, default_kernel_filename, default_kernel_filename_for_arch,
    default_kernel_path, default_runtime_dir, default_sandboxes_dir, default_short_socket_root_dir,
    default_vmm_binary_path, host_native_architecture, validate_ext4_disk_image,
    SparseStorageStatus, WhpStatus, WindowsConfig, WindowsDoctorReport,
    DEFAULT_BASE_IMAGE_FILENAME, DEFAULT_VMM_BINARY_FILENAME, DEV_DRIVE_RECOMMENDATION,
    ENABLE_WHP_DISM_COMMAND, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL, ENV_ROOT_DIR, ENV_VMM_BINARY,
    HOST_SERVICE_BIND_IP,
};
pub use guest_sandbox_core::runtime::{copy_base_image, GuestAgentIdentity};
pub use guest_sandbox_oci::{
    is_default_image_alias, sanitize_working_dir, CachedImageEntry, CachedImageMetadata,
    OciImageResolver, RemovedImageReport,
};
pub use job_process::{build_windows_command_line, quote_windows_arg};
pub use openvmm::{
    build_normal_cmdline, build_openvmm_args, build_unpack_cmdline, derive_vsock_base_path,
    probe_openvmm_version, OpenvmmProcess, OpenvmmSpawner, DEFAULT_AGENT_VSOCK_PORT,
    MAX_CONSOLE_LOG_BYTES, MAX_PERSISTED_LOG_BYTES,
};
pub use unpack::{
    compute_unpack_disk_size_mib, unpack_oci_layers, LayerCompression, OciImageConfig,
    OciLayerInput, OpenvmmUnpackVmRunner, UnpackOciReport, UnpackOciRequest, UnpackVmRequest,
    UnpackVmRunner, DEFAULT_UNPACK_DISK_SIZE_MIB, DEFAULT_UNPACK_LABEL, DEFAULT_UNPACK_MEMORY_MIB,
    DEFAULT_UNPACK_TIMEOUT, DEFAULT_UNPACK_VCPUS, DEFAULT_UNPACK_VSOCK_PORT,
    MAX_AUTO_UNPACK_DISK_SIZE_MIB,
};

use guest_sandbox_core::{
    runtime::{
        ImageResolver, ManagedSandboxProvider, NetworkManager, ProcessSpawner,
        ResolvedSandboxImage, RuntimeComponents,
    },
    CommandId, CommandInfo, CommandWait, CreateCommandRequest, CreateSandboxRequest,
    CreateSnapshotRequest, ExtendSandboxTimeoutRequest, GuestSandboxNetworkDiagnostics,
    ListSandboxesRequest, ListSandboxesResponse, ListSnapshotsRequest, ListSnapshotsResponse,
    ProviderFuture, ReadFileRequest, ReadFileResponse, SandboxArchitecture, SandboxCapabilities,
    SandboxId, SandboxInfo, SandboxProvider, SandboxResult, SandboxServiceBinding,
    SandboxTimeoutInfo, SetNetworkPolicyRequest, SetSandboxServicesRequest, SnapshotId,
    SnapshotInfo, UpdateRoutesRequest, UpdateSandboxRequest, UpdateTimeoutRequest,
    WriteFilesRequest, WriteFilesResponse,
};
use guest_sandbox_net::{
    SmoltcpNetworkConfig, SmoltcpNetworkManager, SmoltcpTransportMode, DEFAULT_VSOCK_FRAMES_PORT,
};
use guest_sandbox_oci::OciClientConfig;
use std::{path::PathBuf, sync::Arc};

/// OCI image puller, unpacker, and disk cache backing [`ImageResolver`] for [`WindowsProvider`].
#[derive(Clone)]
pub struct WindowsImageResolver {
    inner: OciImageResolver,
}

impl WindowsImageResolver {
    /// Build a resolver from an existing [`WindowsConfig`].
    #[must_use]
    pub fn from_config(config: &WindowsConfig) -> Self {
        let native_arch = config
            .supported_architectures
            .first()
            .copied()
            .unwrap_or_else(host_native_architecture);
        Self::new(
            config.images_dir.clone(),
            config.base_image_path.clone(),
            config.vmm_binary.clone(),
            config.kernel_path.clone(),
            config.initrd_path.clone(),
            config.socket_root_dir.clone(),
            native_arch,
            config.offline,
            OciClientConfig::default(),
        )
    }

    /// Build a resolver with explicit paths, architecture, offline policy, and OCI client settings.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        images_dir: PathBuf,
        base_image_path: PathBuf,
        vmm_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        socket_root_dir: PathBuf,
        native_architecture: SandboxArchitecture,
        offline: bool,
        oci_config: OciClientConfig,
    ) -> Self {
        let runner: Arc<dyn UnpackVmRunner> = Arc::new(
            OpenvmmUnpackVmRunner::new(vmm_binary, kernel_path, initrd_path)
                .with_architecture(native_architecture)
                .with_socket_root_dir(socket_root_dir),
        );
        let inner = OciImageResolver::new(
            images_dir,
            base_image_path,
            native_architecture,
            vec![native_architecture],
            offline,
            oci_config,
            runner,
        );
        Self { inner }
    }

    /// Pull or reuse a cached OCI image and return its local ext4 disk path and metadata.
    pub async fn pull_image(
        &self,
        raw_ref: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        self.inner.pull_image(raw_ref, requested_architecture).await
    }

    /// List all cached OCI images in `<images_dir>/oci/`.
    pub fn list_images(&self) -> SandboxResult<Vec<CachedImageEntry>> {
        self.inner.list_images()
    }

    /// Remove a cached image by tag reference, `sha256:<hex>`, or unique hex digest prefix.
    pub fn remove_image(&self, target: &str) -> SandboxResult<RemovedImageReport> {
        self.inner.remove_image(target)
    }
}

impl ImageResolver for WindowsImageResolver {
    fn resolve(
        &self,
        image: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        self.inner.resolve(image, requested_architecture)
    }
}

/// Native Windows Hypervisor Platform (`OpenVMM`) implementation of the
/// product-neutral [`SandboxProvider`] contract.
#[derive(Clone)]
pub struct WindowsProvider {
    config: WindowsConfig,
    inner: ManagedSandboxProvider,
}

impl Default for WindowsProvider {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl WindowsProvider {
    /// Create a provider instance from explicit Windows `OpenVMM` configuration.
    #[must_use]
    pub fn new(config: WindowsConfig) -> Self {
        let runtime_config = config.to_runtime_config();
        let network: Arc<dyn NetworkManager> =
            Arc::new(SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
                host_service_tcp_ports: config.host_service_tcp_ports.clone(),
                transport: SmoltcpTransportMode::vsock_frames_in_dir(
                    DEFAULT_VSOCK_FRAMES_PORT,
                    config.socket_root_dir.clone(),
                ),
                ..SmoltcpNetworkConfig::default()
            }));
        let process: Arc<dyn ProcessSpawner> = Arc::new(OpenvmmSpawner::new(
            config.vmm_binary.clone(),
            config.kernel_path.clone(),
            config.initrd_path.clone(),
        ));
        let mut components = RuntimeComponents::from_config(&runtime_config, network, process);
        components.images = Some(Arc::new(WindowsImageResolver::from_config(&config)));
        let inner = ManagedSandboxProvider::with_components(runtime_config, components);
        Self { config, inner }
    }

    /// Create a provider instance using default Windows `OpenVMM` configuration.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(WindowsConfig::default())
    }

    /// Verify Windows WHP host readiness (on Windows), construct a provider, and
    /// rebuild persisted sandboxes and snapshots.
    pub fn open(config: WindowsConfig) -> SandboxResult<Self> {
        #[cfg(target_os = "windows")]
        {
            let report = check_windows_host_readiness(&config.root_dir);
            if !report.is_ready() {
                return Err(guest_sandbox_core::SandboxError::provider(
                    report.readiness_error_message(),
                ));
            }
        }
        let provider = Self::new(config);
        provider.recover_persisted()?;
        Ok(provider)
    }

    /// Return the provider configuration.
    #[must_use]
    pub const fn config(&self) -> &WindowsConfig {
        &self.config
    }

    /// Probe the running sandbox and return its stable guest-agent identity.
    pub fn guest_agent_identity(&self, sandbox_id: SandboxId) -> SandboxResult<GuestAgentIdentity> {
        self.inner.guest_agent_identity(sandbox_id)
    }

    /// Create a sandbox through the `OpenVMM` lifecycle model.
    pub fn create(&self, request: &CreateSandboxRequest) -> SandboxResult<SandboxInfo> {
        self.inner.create(request)
    }

    /// Rebuild persisted sandboxes and snapshots after a daemon restart.
    pub fn recover_persisted(&self) -> SandboxResult<()> {
        self.inner.recover_persisted()
    }
}

impl SandboxProvider for WindowsProvider {
    fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities> {
        self.inner.capabilities()
    }

    fn network_diagnostics(&self) -> ProviderFuture<'_, Option<GuestSandboxNetworkDiagnostics>> {
        self.inner.network_diagnostics()
    }

    fn create_sandbox(&self, request: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.create_sandbox(request)
    }

    fn fork_sandbox(
        &self,
        source_id: SandboxId,
        request: guest_sandbox_core::ForkSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.fork_sandbox(source_id, request)
    }

    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.get_sandbox(sandbox_id)
    }

    fn delete_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.delete_sandbox(sandbox_id)
    }

    fn reset_sandboxes(&self) -> ProviderFuture<'_, Vec<SandboxInfo>> {
        self.inner.reset_sandboxes()
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
    ) -> ProviderFuture<'_, CommandInfo> {
        self.inner.create_command(sandbox_id, request)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
    ) -> ProviderFuture<'_, CommandInfo> {
        self.inner.get_command(sandbox_id, command_id, wait)
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
    ) -> ProviderFuture<'_, CommandInfo> {
        self.inner.cancel_command(sandbox_id, command_id)
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, CommandInfo> {
        self.inner.signal_command(sandbox_id, command_id, signal)
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> ProviderFuture<'_, WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> ProviderFuture<'_, ReadFileResponse> {
        self.inner.read_file(sandbox_id, request)
    }

    fn update_routes(
        &self,
        sandbox_id: SandboxId,
        request: UpdateRoutesRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.update_routes(sandbox_id, request)
    }

    fn update_timeout(
        &self,
        sandbox_id: SandboxId,
        request: UpdateTimeoutRequest,
    ) -> ProviderFuture<'_, SandboxTimeoutInfo> {
        self.inner.update_timeout(sandbox_id, request)
    }

    fn update_sandbox(
        &self,
        sandbox_id: SandboxId,
        request: UpdateSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.update_sandbox(sandbox_id, request)
    }

    fn extend_timeout(
        &self,
        sandbox_id: SandboxId,
        request: ExtendSandboxTimeoutRequest,
    ) -> ProviderFuture<'_, SandboxTimeoutInfo> {
        self.inner.extend_timeout(sandbox_id, request)
    }

    fn set_network_policy(
        &self,
        sandbox_id: SandboxId,
        request: SetNetworkPolicyRequest,
    ) -> ProviderFuture<'_, ()> {
        self.inner.set_network_policy(sandbox_id, request)
    }

    fn set_sandbox_services(
        &self,
        sandbox_id: SandboxId,
        request: SetSandboxServicesRequest,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        self.inner.set_sandbox_services(sandbox_id, request)
    }

    fn get_sandbox_services(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        self.inner.get_sandbox_services(sandbox_id)
    }

    fn egress_ca_keypair_path(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, Option<PathBuf>> {
        self.inner.egress_ca_keypair_path(sandbox_id)
    }

    fn embedded_scb_proxy(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Option<guest_sandbox_scb::ScbProxy>> {
        self.inner.embedded_scb_proxy(sandbox_id)
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
    ) -> ProviderFuture<'_, SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request)
    }

    fn resolve_sandbox_id(&self, name_or_id: &str) -> ProviderFuture<'_, SandboxId> {
        self.inner.resolve_sandbox_id(name_or_id)
    }

    fn list_sandboxes(
        &self,
        request: ListSandboxesRequest,
    ) -> ProviderFuture<'_, ListSandboxesResponse> {
        self.inner.list_sandboxes(request)
    }

    fn stop_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.stop_sandbox(sandbox_id)
    }

    fn resume_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        self.inner.resume_sandbox(sandbox_id)
    }

    fn get_snapshot(&self, snapshot_id: SnapshotId) -> ProviderFuture<'_, SnapshotInfo> {
        self.inner.get_snapshot(snapshot_id)
    }

    fn list_snapshots(
        &self,
        request: ListSnapshotsRequest,
    ) -> ProviderFuture<'_, ListSnapshotsResponse> {
        self.inner.list_snapshots(request)
    }

    fn delete_snapshot(&self, snapshot_id: SnapshotId) -> ProviderFuture<'_, ()> {
        self.inner.delete_snapshot(snapshot_id)
    }

    fn shutdown_sandboxes(&self) -> ProviderFuture<'_, Vec<SandboxInfo>> {
        self.inner.shutdown_sandboxes()
    }

    fn check_pty_ready(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, ()> {
        self.inner.check_pty_ready(sandbox_id)
    }

    fn open_pty_stream(
        &self,
        sandbox_id: SandboxId,
        request: guest_sandbox_core::StartPtyRequest,
    ) -> ProviderFuture<'_, guest_sandbox_core::PtySessionStream> {
        self.inner.open_pty_stream(sandbox_id, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guest_sandbox_core::SandboxFeature;

    #[tokio::test]
    async fn windows_capabilities_advertise_whp_openvmm_without_process_persistence() {
        let root = tempfile::tempdir().unwrap();
        let provider = WindowsProvider::new(WindowsConfig {
            root_dir: root.path().join("sandboxes"),
            ..WindowsConfig::default()
        });
        let caps = provider.capabilities().await.unwrap();
        assert_eq!(caps.provider, "whp-openvmm");
        assert_eq!(caps.architectures, vec![host_native_architecture()]);
        assert!(caps.features.contains(&SandboxFeature::Snapshots));
        assert!(caps.features.contains(&SandboxFeature::ServiceRegistration));
        assert!(
            !caps.features.contains(&SandboxFeature::ProcessPersistence),
            "WindowsProvider Phase 1 must omit ProcessPersistence"
        );
    }
}
