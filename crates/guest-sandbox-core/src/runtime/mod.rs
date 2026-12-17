//! Backend-agnostic VM sandbox runtime engine and seam traits.
//!
//! Hypervisor-specific providers (such as `guest-sandbox-vz`) supply a
//! [`ProcessSpawner`] and [`NetworkManager`] and delegate lifecycle state,
//! crash recovery, guest-agent RPC, port proxying, policy leasing, and
//! inter-sandbox service revocation to [`ManagedSandboxProvider`].

pub mod agent;
pub mod checkpoint;
pub mod disk;
pub mod egress_trust;
mod engine;
pub mod host;
pub mod local_socket;
pub mod network;
mod policy;
pub mod process;
pub mod proxy;
pub mod routes;
mod services;
mod state;
pub mod time;
mod updates;

#[cfg(test)]
mod tests;

pub use agent::{
    AgentControlError, AgentControlFailure, AgentHealth, AgentOperationError, AgentResult,
    AgentSocketEndpoint, AgentSocketHandle, AgentSocketProtocol, DefaultAgent, InMemoryAgent,
    ProtocolAgent, SandboxAgent,
};
pub use disk::{
    clone_image, copy_base_image, DiskHandle, DiskManager, FilesystemDiskManager, LaunchState,
    PersistedNetworkPolicy, SandboxDiskPath, SandboxRecord as DiskSandboxRecord, DISK_IMAGE_FILE,
};
pub use egress_trust::{
    egress_ca_keypair_path, validate_persisted_egress_ca_file, EgressTrustPaths,
};
pub use engine::ManagedSandboxProvider;
#[cfg(unix)]
pub use host::open_log_file_nofollow_truncate;
pub use host::{
    canonicalize_normalized, default_base_image_path, default_cache_root_dir, default_images_dir,
    default_initrd_filename, default_initrd_path, default_kernel_filename, default_kernel_path,
    default_runtime_dir, default_sandboxes_dir, escape_console_text, host_native_architecture,
    rename_atomic, validate_ext4_disk_image, DEFAULT_BASE_IMAGE_FILENAME,
    DEFAULT_VZ_RUNNER_FILENAME, ENV_BASE_IMAGE, ENV_INITRD, ENV_KERNEL, ENV_ROOT_DIR,
    ENV_VMM_BINARY, ENV_VZ_RUNNER,
};
pub use local_socket::{
    LocalListener, LocalStream, OwnedReadHalf, OwnedWriteHalf, StdLocalListener,
};
#[cfg(unix)]
pub use network::{prepare_unix_socket_path, UnixSocketPathGuard};
pub use network::{
    validate_unix_socket_path, EgressDescribe, NetworkAttachment, NetworkHandle, NetworkManager,
    NetworkServiceSpec, NetworkSession, MAX_UNIX_SOCKET_PATH_BYTES,
};
pub use policy::policy_from_request;
pub use process::{
    assign_process_mount_tags, host_process_definitely_dead, retry_interrupted_io,
    unix_process_definitely_dead, DiskBootMode, NoopProcessSpawner, ProcessHandle,
    ProcessMountSpec, ProcessSpawner, ProcessSpec, RunningProcess, VmResources, DEFAULT_MEMORY_MIB,
    DEFAULT_VCPUS, MAX_MEMORY_MIB, MAX_VCPUS, MIN_MEMORY_MIB, MIN_VCPUS,
};
pub use proxy::{AgentPortProxy, FakePortProxy, PortProxy, ServiceEndpoint};
pub use routes::{
    diff_routes, listener_port, loopback_http_listener_port, protocol_scheme, LocalRouteAllocator,
    RouteAllocator, RouteDiff,
};
pub use time::{Clock, SystemClock};

use crate::{SandboxArchitecture, SandboxResult};
use std::{path::PathBuf, sync::Arc};

const ENV_RUNTIME_DIAGNOSTICS: &str = "GUEST_SANDBOX_RUNTIME_DIAGNOSTICS";

/// Identity of the guest-agent process serving one running sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestAgentIdentity {
    /// Boot-scoped process identity.
    pub instance_id: String,
    /// Guest wall-clock start time for the process.
    pub started_at_unix_ms: u64,
}

/// Configuration for [`ManagedSandboxProvider`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeConfig {
    /// Product-neutral provider name advertised in capabilities (for example `"vz"`).
    pub provider_name: String,
    /// Directory used for per-sandbox disk state and snapshots.
    pub root_dir: PathBuf,
    /// Default runtime root directory, used to gate orphan adoption and drop cleanup.
    pub default_root_dir: PathBuf,
    /// Apply deny-all before attaching a guest to its network backend.
    pub initial_deny_all: bool,
    /// Install per-instance broker trust before guest admission and bound grants to its lifetime.
    pub credential_broker: bool,
    /// Enforce command execution deadlines in a version-2 guest agent.
    pub command_deadlines: bool,
    /// Architectures this provider accepts.
    pub supported_architectures: Vec<SandboxArchitecture>,
    /// Runtime profile names this provider accepts.
    pub supported_runtimes: Vec<String>,
    /// Runtime profile used when a create request omits `runtime`.
    pub default_runtime: String,
    /// Host used when constructing local route URLs.
    pub route_host: String,
    /// Base disk image cloned per VM.
    pub base_image_path: PathBuf,
    /// Native architecture of [`RuntimeConfig::base_image_path`].
    pub base_image_architecture: SandboxArchitecture,
    /// Whether the configured network backend supports inter-sandbox service registration.
    pub supports_service_registration: bool,
    /// Whether the hypervisor backend supports live VM state save/restore (`persistent: "processes"`).
    pub process_persistence: bool,
    /// Whether the hypervisor backend supports opt-in live host directory mounts (virtio-fs).
    pub supports_host_mounts: bool,
    /// Stable network backend label reported in diagnostics (for example `"smoltcp"`).
    pub network_backend_name: String,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        let default_root = std::env::temp_dir().join("guest-sandbox-runtime");
        Self {
            provider_name: "managed".to_string(),
            root_dir: default_root.clone(),
            default_root_dir: default_root,
            initial_deny_all: false,
            credential_broker: false,
            command_deadlines: false,
            supported_architectures: vec![SandboxArchitecture::Arm64],
            supported_runtimes: vec!["default".to_string(), "node24".to_string()],
            default_runtime: "default".to_string(),
            route_host: "127.0.0.1".to_string(),
            base_image_path: PathBuf::from(".cache/guest-sandbox/images/default.ext4"),
            base_image_architecture: SandboxArchitecture::Arm64,
            supports_service_registration: true,
            process_persistence: false,
            supports_host_mounts: false,
            network_backend_name: "smoltcp".to_string(),
        }
    }
}

/// Resolved OCI base disk image and metadata returned by [`ImageResolver`].
#[derive(Clone, Debug)]
pub struct ResolvedSandboxImage {
    /// Host path to the materialized pure-ext4 rootfs disk image.
    pub disk_path: PathBuf,
    /// Selected guest/userland architecture for the image (`Arm64` or `X86_64` via Rosetta).
    pub architecture: SandboxArchitecture,
    /// Canonical or requested image reference recorded on `SandboxInfo`.
    pub image_ref: String,
    /// Default `WORKDIR` extracted from the OCI image config, if valid.
    pub default_cwd: Option<String>,
    /// Shared disk lease held until the caller finishes cloning or booting from [`ResolvedSandboxImage::disk_path`].
    pub disk_lease: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

/// Resolves an OCI image reference into a local pure-ext4 disk image before VM boot.
pub trait ImageResolver: Send + Sync {
    /// Ensure `image` is pulled and materialized into an ext4 disk image compatible with
    /// `requested_architecture`.
    fn resolve(
        &self,
        image: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage>;
}

/// Pluggable seam implementations injected into [`ManagedSandboxProvider`].
pub struct RuntimeComponents {
    /// Disk and persisted record manager.
    pub disk: Arc<dyn DiskManager>,
    /// Host-network backend manager.
    pub network: Arc<dyn NetworkManager>,
    /// Hypervisor process spawner.
    pub process: Arc<dyn ProcessSpawner>,
    /// Guest-agent client.
    pub agent: Arc<dyn SandboxAgent>,
    /// Local route allocator (for non-proxied / test sandboxes).
    pub routes: Arc<dyn RouteAllocator>,
    /// Host TCP-to-guest port proxy.
    pub proxy: Arc<dyn PortProxy>,
    /// Wall clock or deterministic test clock.
    pub clock: Arc<dyn Clock>,
    /// Optional OCI image resolver for creating sandboxes with arbitrary `image` refs.
    pub images: Option<Arc<dyn ImageResolver>>,
}

impl RuntimeComponents {
    /// Assemble default filesystem, agent, route, proxy, and clock components
    /// around backend-supplied `network` and `process` managers.
    #[must_use]
    pub fn from_config(
        config: &RuntimeConfig,
        network: Arc<dyn NetworkManager>,
        process: Arc<dyn ProcessSpawner>,
    ) -> Self {
        Self {
            disk: Arc::new(FilesystemDiskManager::new(
                &config.root_dir,
                &config.default_root_dir,
            )),
            network,
            process,
            agent: Arc::new(DefaultAgent::default()),
            routes: Arc::new(LocalRouteAllocator::new(config.route_host.clone())),
            proxy: Arc::new(AgentPortProxy::default()),
            clock: Arc::new(SystemClock),
            images: None,
        }
    }
}

/// Return true when verbose runtime RPC and proxy diagnostics are enabled via environment.
#[must_use]
pub fn diagnostics_enabled() -> bool {
    std::env::var(ENV_RUNTIME_DIAGNOSTICS).is_ok_and(|value| diagnostics_env_value_enabled(&value))
}

pub(crate) fn diagnostics_env_value_enabled(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "off" | "no"
    )
}
