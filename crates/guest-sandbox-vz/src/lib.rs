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
    default_base_image_path, default_cache_root_dir, default_images_dir, default_initrd_path,
    default_kernel_path, default_runtime_dir, default_sandboxes_dir, default_vz_runner_path,
    validate_ext4_disk_image, VzConfig, DEFAULT_BASE_IMAGE_FILENAME, DEFAULT_INITRD_FILENAME,
    DEFAULT_KERNEL_FILENAME, DEFAULT_VZ_RUNNER_FILENAME, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL,
    ENV_ROOT_DIR, ENV_VZ_RUNNER, HOST_SERVICE_BIND_IP,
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
    delegate_sandbox_provider,
    runtime::{ManagedSandboxProvider, NetworkManager, ProcessSpawner, RuntimeComponents},
    CreateSandboxRequest, SandboxId, SandboxInfo, SandboxResult,
};
use guest_sandbox_net::{SmoltcpNetworkConfig, SmoltcpNetworkManager};
use std::sync::Arc;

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

    /// Construct a provider and rebuild persisted sandboxes and snapshots,
    /// surfacing any error.
    pub fn open(config: VzConfig) -> SandboxResult<Self> {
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

delegate_sandbox_provider!(VzProvider => inner);

#[cfg(test)]
mod tests {
    use super::*;
    use guest_sandbox_core::{SandboxArchitecture, SandboxFeature, SandboxProvider};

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
        assert!(caps.features.contains(&SandboxFeature::CredentialBinding));
    }
}
