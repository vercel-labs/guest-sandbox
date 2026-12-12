//! Native macOS `Virtualization.framework` (`guest-sandbox-vz`) sandbox provider.
//!
//! All backend-agnostic VM lifecycle orchestration, crash recovery, guest-agent
//! RPC, port proxying, policy leasing, and inter-sandbox service revocation live
//! in `guest_sandbox_core::runtime`. Networking is handled in-process by
//! `guest_sandbox_net::SmoltcpNetworkManager`.
//! This crate supplies the direct-kernel `guest-sandbox-vz` runner protocol,
//! process spawner, RFC 0011 cache layout and migration guards, and the
//! air-gapped microVM OCI-to-ext4 unpacker.

mod config;
mod image_cache;
#[cfg(any(target_os = "macos", test))]
mod process;
mod runner;
mod unpack;

pub use config::{
    check_legacy_vfkit_env, default_base_image_path, default_cache_root_dir, default_images_dir,
    default_initrd_path, default_kernel_path, default_runtime_dir, default_sandboxes_dir,
    default_vz_runner_path, validate_ext4_disk_image, VzConfig, DEFAULT_BASE_IMAGE_FILENAME,
    DEFAULT_INITRD_FILENAME, DEFAULT_KERNEL_FILENAME, DEFAULT_VZ_RUNNER_FILENAME, ENV_BASE_IMAGE,
    ENV_INITRD, ENV_KERNEL, ENV_ROOT_DIR, ENV_VZ_RUNNER, HOST_SERVICE_BIND_IP,
};
pub use guest_sandbox_core::runtime::{
    copy_base_image, GuestAgentIdentity as VzGuestAgentIdentity,
};
pub use image_cache::{
    is_default_image_alias, sanitize_working_dir, CachedImageEntry, CachedImageMetadata,
    OciImageResolver, OciUnpackFn, RemovedImageReport, VzImageResolver,
};
pub use runner::{
    probe_vz_runner, query_vz_capabilities, VzCapabilities, VzGuestStoppedEvent,
    VzPauseAndSaveResult, VzRestoreAndResumeResult, VzRunnerBuild, VzRunnerSession, VzShareSpec,
    VzStartResult, VzVmConfig, VZ_RUNNER_PROTOCOL_VERSION,
};
pub use unpack::{
    compute_unpack_disk_size_mib, unpack_oci_layers, LayerCompression, OciImageConfig,
    OciLayerInput, UnpackOciReport, UnpackOciRequest, UnpackVmRequest, UnpackVmRunner,
    VzUnpackVmRunner, DEFAULT_UNPACK_DISK_SIZE_MIB, DEFAULT_UNPACK_LABEL,
    DEFAULT_UNPACK_MEMORY_MIB, DEFAULT_UNPACK_TIMEOUT, DEFAULT_UNPACK_VCPUS,
    MAX_AUTO_UNPACK_DISK_SIZE_MIB,
};

#[cfg(not(target_os = "macos"))]
use guest_sandbox_core::runtime::NoopProcessSpawner;
#[cfg(target_os = "macos")]
use process::VzProcessSpawner;

use guest_sandbox_core::{
    runtime::{ManagedSandboxProvider, NetworkManager, ProcessSpawner, RuntimeComponents},
    CommandId, CommandInfo, CommandWait, CreateCommandRequest, CreateSandboxRequest,
    CreateSnapshotRequest, ExtendSandboxTimeoutRequest, GuestSandboxNetworkDiagnostics,
    ListSandboxesRequest, ListSandboxesResponse, ListSnapshotsRequest, ListSnapshotsResponse,
    ProviderFuture, ReadFileRequest, ReadFileResponse, SandboxCapabilities, SandboxId, SandboxInfo,
    SandboxProvider, SandboxResult, SandboxServiceBinding, SandboxTimeoutInfo,
    SetNetworkPolicyRequest, SetSandboxServicesRequest, SnapshotId, SnapshotInfo,
    UpdateRoutesRequest, UpdateSandboxRequest, UpdateTimeoutRequest, WriteFilesRequest,
    WriteFilesResponse,
};
use guest_sandbox_net::{SmoltcpNetworkConfig, SmoltcpNetworkManager};
use std::{path::PathBuf, sync::Arc};

/// macOS `Virtualization.framework` implementation of the product-neutral
/// [`SandboxProvider`] contract.
#[derive(Clone)]
pub struct VzProvider {
    config: VzConfig,
    inner: ManagedSandboxProvider,
}

impl Default for VzProvider {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl VzProvider {
    /// Create a provider instance from explicit VZ configuration.
    #[must_use]
    pub fn new(config: VzConfig) -> Self {
        let runtime_config = config.to_runtime_config();
        let network: Arc<dyn NetworkManager> =
            Arc::new(SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
                host_service_tcp_ports: config.host_service_tcp_ports.clone(),
                ..SmoltcpNetworkConfig::default()
            }));
        let process: Arc<dyn ProcessSpawner> = {
            #[cfg(target_os = "macos")]
            {
                Arc::new(VzProcessSpawner::new(
                    config.vz_runner_binary.clone(),
                    config.kernel_path.clone(),
                    config.initrd_path.clone(),
                    config.rosetta,
                    config.save_restore_supported,
                    config.save_restore_with_rosetta_supported,
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                Arc::new(NoopProcessSpawner)
            }
        };
        let mut components = RuntimeComponents::from_config(&runtime_config, network, process);
        components.images = Some(Arc::new(VzImageResolver::from_config(&config)));
        let inner = ManagedSandboxProvider::with_components(runtime_config, components);
        Self { config, inner }
    }

    /// Create a provider instance using default VZ configuration.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(VzConfig::default())
    }

    /// Validate environment migration guards, construct a provider, and rebuild
    /// persisted sandboxes and snapshots, surfacing any error.
    pub fn open(config: VzConfig) -> SandboxResult<Self> {
        check_legacy_vfkit_env()?;
        let provider = Self::new(config);
        provider.recover_persisted()?;
        Ok(provider)
    }

    /// Return the provider configuration.
    #[must_use]
    pub const fn config(&self) -> &VzConfig {
        &self.config
    }

    /// Probe the running sandbox and return its stable guest-agent identity.
    pub fn guest_agent_identity(
        &self,
        sandbox_id: SandboxId,
    ) -> SandboxResult<VzGuestAgentIdentity> {
        self.inner.guest_agent_identity(sandbox_id)
    }

    /// Create a sandbox through the VZ lifecycle model.
    pub fn create(&self, request: &CreateSandboxRequest) -> SandboxResult<SandboxInfo> {
        self.inner.create(request)
    }

    /// Rebuild persisted sandboxes and snapshots after a daemon restart.
    pub fn recover_persisted(&self) -> SandboxResult<()> {
        self.inner.recover_persisted()
    }
}

impl SandboxProvider for VzProvider {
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
    use guest_sandbox_core::{SandboxArchitecture, SandboxFeature};

    #[tokio::test]
    async fn vz_capabilities_advertise_vz_provider_and_service_registration() {
        let root = tempfile::tempdir().unwrap();
        let provider = VzProvider::new(VzConfig {
            root_dir: root.path().join("sandboxes"),
            ..VzConfig::default()
        });
        let caps = provider.capabilities().await.unwrap();
        assert_eq!(caps.provider, "vz");
        assert_eq!(caps.architectures, vec![SandboxArchitecture::Arm64]);
        assert!(caps.features.contains(&SandboxFeature::ServiceRegistration));
    }
}
