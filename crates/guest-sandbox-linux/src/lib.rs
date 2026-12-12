//! Rootless Linux KVM Firecracker sandbox provider (RFC 0013).
//!
//! All backend-agnostic VM lifecycle orchestration, crash recovery, guest-agent
//! RPC, port proxying, policy leasing, and inter-sandbox service revocation live
//! in `guest_sandbox_core::runtime`. Networking is handled in-process by
//! `guest_sandbox_net::SmoltcpNetworkManager` in
//! [`guest_sandbox_net::SmoltcpTransportMode::VsockFrames`] mode (`vsock.sock_1025`).
//! This crate supplies the Firecracker HTTP-over-UDS client, dedicated
//! `PR_SET_PDEATHSIG` process spawner, host KVM/reflink diagnostics, and the
//! air-gapped microVM OCI-to-ext4 unpacker over `vsock.sock_1026`.

mod checkpoint;
mod config;
mod firecracker;
mod unpack;

pub use checkpoint::{
    overlay_sparse_diff_extents, VmStateManifest, ACTIVE_BASE_MEM_FILE, CHECKPOINTS_DIR,
    CHECKPOINT_DISK_FILE, CHECKPOINT_MEM_FILE, CHECKPOINT_STATE_FILE, VM_STATE_MANIFEST_FILE,
    VM_STATE_MANIFEST_VERSION,
};

pub use config::{
    check_linux_host_readiness, default_base_image_path, default_cache_root_dir,
    default_images_dir, default_initrd_filename, default_initrd_filename_for_arch,
    default_initrd_path, default_kernel_filename, default_kernel_filename_for_arch,
    default_kernel_path, default_runtime_dir, default_sandboxes_dir, default_vmm_binary_path,
    host_native_architecture, is_wsl_kernel_string, validate_ext4_disk_image, KvmStatus,
    LinuxConfig, LinuxDoctorReport, ReflinkStatus, DEFAULT_BASE_IMAGE_FILENAME,
    DEFAULT_KVM_DEVICE_PATH, DEFAULT_VMM_BINARY_FILENAME, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL,
    ENV_ROOT_DIR, ENV_VMM_BINARY, HOST_SERVICE_BIND_IP,
};
pub use firecracker::{
    build_normal_cmdline, build_unpack_cmdline, probe_firecracker_version, FirecrackerApiClient,
    FirecrackerProcess, FirecrackerSpawner, DEFAULT_AGENT_VSOCK_PORT, DEFAULT_GUEST_CID,
    FIRECRACKER_API_SOCKET_NAME, FIRECRACKER_VSOCK_SOCKET_NAME, MAX_CONSOLE_LOG_BYTES,
};
pub use guest_sandbox_core::runtime::{copy_base_image, GuestAgentIdentity};
pub use guest_sandbox_oci::{
    is_default_image_alias, sanitize_working_dir, CachedImageEntry, CachedImageMetadata,
    OciImageResolver, RemovedImageReport,
};
pub use unpack::{
    compute_unpack_disk_size_mib, unpack_oci_layers, FirecrackerUnpackVmRunner, LayerCompression,
    OciImageConfig, OciLayerInput, UnpackOciReport, UnpackOciRequest, UnpackVmRequest,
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

/// OCI image puller, unpacker, and disk cache backing [`ImageResolver`] for [`LinuxProvider`].
#[derive(Clone)]
pub struct LinuxImageResolver {
    inner: OciImageResolver,
}

impl LinuxImageResolver {
    /// Build a resolver from an existing [`LinuxConfig`].
    #[must_use]
    pub fn from_config(config: &LinuxConfig) -> Self {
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
            native_arch,
            config.offline,
            OciClientConfig::default(),
        )
    }

    /// Build a resolver with explicit paths, host architecture, offline policy, and OCI client settings.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        images_dir: PathBuf,
        base_image_path: PathBuf,
        vmm_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        native_architecture: SandboxArchitecture,
        offline: bool,
        oci_config: OciClientConfig,
    ) -> Self {
        let runner: Arc<dyn UnpackVmRunner> = Arc::new(
            FirecrackerUnpackVmRunner::new(vmm_binary, kernel_path, initrd_path)
                .with_architecture(native_architecture),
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

impl ImageResolver for LinuxImageResolver {
    fn resolve(
        &self,
        image: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        self.inner.resolve(image, requested_architecture)
    }
}

/// Rootless Linux KVM Firecracker implementation of the product-neutral
/// [`SandboxProvider`] contract.
#[derive(Clone)]
pub struct LinuxProvider {
    config: LinuxConfig,
    inner: ManagedSandboxProvider,
}

impl Default for LinuxProvider {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl LinuxProvider {
    /// Create a provider instance from explicit Linux Firecracker configuration.
    #[must_use]
    pub fn new(config: LinuxConfig) -> Self {
        let runtime_config = config.to_runtime_config();
        let network: Arc<dyn NetworkManager> =
            Arc::new(SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
                host_service_tcp_ports: config.host_service_tcp_ports.clone(),
                transport: SmoltcpTransportMode::vsock_frames(DEFAULT_VSOCK_FRAMES_PORT),
                ..SmoltcpNetworkConfig::default()
            }));
        let native_arch = config
            .supported_architectures
            .first()
            .copied()
            .unwrap_or_else(host_native_architecture);
        let process: Arc<dyn ProcessSpawner> = Arc::new(
            FirecrackerSpawner::new(
                config.vmm_binary.clone(),
                config.kernel_path.clone(),
                config.initrd_path.clone(),
            )
            .with_architecture(native_arch),
        );
        let mut components = RuntimeComponents::from_config(&runtime_config, network, process);
        components.images = Some(Arc::new(LinuxImageResolver::from_config(&config)));
        let inner = ManagedSandboxProvider::with_components(runtime_config, components);
        Self { config, inner }
    }

    /// Create a provider instance using default Linux Firecracker configuration.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(LinuxConfig::default())
    }

    /// Verify Linux KVM host readiness (on Linux), construct a provider, and
    /// rebuild persisted sandboxes and snapshots.
    pub fn open(config: LinuxConfig) -> SandboxResult<Self> {
        #[cfg(target_os = "linux")]
        {
            let report = check_linux_host_readiness(&config.root_dir);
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
    pub const fn config(&self) -> &LinuxConfig {
        &self.config
    }

    /// Probe the running sandbox and return its stable guest-agent identity.
    pub fn guest_agent_identity(&self, sandbox_id: SandboxId) -> SandboxResult<GuestAgentIdentity> {
        self.inner.guest_agent_identity(sandbox_id)
    }

    /// Create a sandbox through the Firecracker lifecycle model.
    pub fn create(&self, request: &CreateSandboxRequest) -> SandboxResult<SandboxInfo> {
        self.inner.create(request)
    }

    /// Rebuild persisted sandboxes and snapshots after a daemon restart.
    pub fn recover_persisted(&self) -> SandboxResult<()> {
        self.inner.recover_persisted()
    }
}

impl SandboxProvider for LinuxProvider {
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
    async fn linux_capabilities_advertise_kvm_firecracker_and_process_persistence() {
        let root = tempfile::tempdir().unwrap();
        let provider = LinuxProvider::new(LinuxConfig {
            root_dir: root.path().join("sandboxes"),
            ..LinuxConfig::default()
        });
        let caps = provider.capabilities().await.unwrap();
        assert_eq!(caps.provider, "kvm-firecracker");
        assert_eq!(caps.architectures, vec![host_native_architecture()]);
        assert!(caps.features.contains(&SandboxFeature::Snapshots));
        assert!(caps.features.contains(&SandboxFeature::ServiceRegistration));
        assert!(
            caps.features.contains(&SandboxFeature::ProcessPersistence),
            "LinuxProvider must advertise ProcessPersistence (RFC 0013 Phase 2)"
        );
    }

    /// Gated KVM probe test executed in Linux KVM CI when `/dev/kvm` is accessible.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires /dev/kvm read/write access on a Linux KVM host"]
    async fn linux_kvm_host_readiness_and_provider_open_probe() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes_dir = root.path().join("sandboxes");
        std::fs::create_dir_all(&sandboxes_dir).unwrap();

        let report = check_linux_host_readiness(&sandboxes_dir);
        assert!(
            report.is_ready(),
            "expected ready /dev/kvm: {}",
            report.readiness_error_message()
        );

        let provider = LinuxProvider::open(LinuxConfig {
            root_dir: sandboxes_dir,
            ..LinuxConfig::default()
        })
        .expect("LinuxProvider::open should succeed when /dev/kvm is ready");
        let caps = provider.capabilities().await.unwrap();
        assert_eq!(caps.provider, "kvm-firecracker");
        assert_eq!(caps.architectures, vec![host_native_architecture()]);
    }
}
