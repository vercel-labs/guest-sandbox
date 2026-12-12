//! Serializable sandbox contract types.

use crate::{NetworkPolicy, SandboxError, SandboxResult};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};
use uuid::Uuid;

macro_rules! id_type {
    ($(#[$meta:meta])* pub struct $name:ident;) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generate a fresh identifier.
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// Return the underlying `Uuid`.
            #[must_use]
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }

        impl std::str::FromStr for $name {
            type Err = uuid::Error;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(value).map(Self)
            }
        }
    };
}

id_type! {
    /// Stable sandbox identifier.
    pub struct SandboxId;
}

id_type! {
    /// Stable command identifier within a sandbox.
    pub struct CommandId;
}

id_type! {
    /// Stable snapshot identifier within a sandbox.
    pub struct SnapshotId;
}

/// CPU architecture requested for a sandbox runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxArchitecture {
    /// 64-bit ARM architecture.
    Arm64,
    /// 64-bit x86 architecture.
    X86_64,
}

/// High-level sandbox lifecycle status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStatus {
    /// The sandbox record exists but the runtime is not ready yet.
    Created,
    /// The runtime is booting.
    Starting,
    /// The runtime is ready for commands and routes.
    Running,
    /// The runtime is shutting down.
    Stopping,
    /// The runtime is stopped.
    Stopped,
    /// The runtime failed and needs operator attention.
    Failed,
}

impl SandboxStatus {
    /// Return whether the lifecycle may move from `self` to `next`.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Created,
                Self::Starting | Self::Stopping | Self::Failed
            ) | (
                Self::Starting,
                Self::Running | Self::Stopping | Self::Failed
            ) | (Self::Running, Self::Stopping | Self::Failed)
                | (Self::Stopping, Self::Stopped | Self::Failed)
                | (Self::Stopped, Self::Starting | Self::Failed)
                | (Self::Failed, Self::Stopping)
        )
    }
}

/// Provider feature advertised through the capabilities endpoint.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxFeature {
    /// Start and inspect commands inside a sandbox.
    Commands,
    /// Write files into a sandbox.
    Files,
    /// Expose sandbox routes to clients.
    Routes,
    /// Extend sandbox lifetime.
    TimeoutExtension,
    /// Create sandbox snapshots.
    Snapshots,
    /// Apply runtime network policy.
    NetworkPolicy,
    /// Spawn userland processes in the sandbox runtime.
    UserlandSpawning,
    /// Register runtime-owned internal services reachable by a sandbox.
    ServiceRegistration,
    /// Persist live VM memory and processes across stop and resume (`persistent: "processes"`).
    ProcessPersistence,
    /// Open interactive PTY sessions inside a sandbox.
    InteractivePty,
}

/// Capabilities supported by the current provider.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxCapabilities {
    /// Product-neutral provider name.
    pub provider: String,
    /// Architectures accepted by create requests.
    pub architectures: Vec<SandboxArchitecture>,
    /// Provider features available to clients.
    pub features: Vec<SandboxFeature>,
}

/// Product-neutral profile for local daemon, sandbox, route, and service facts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalProfile {
    /// Local daemon connection and health facts.
    pub daemon: LocalDaemonProfile,
    /// Sandbox provider facts.
    pub sandbox: GuestSandboxProfile,
    /// Active route endpoint facts known outside a specific sandbox response.
    #[serde(default)]
    pub routes: Vec<LocalRouteProfile>,
    /// Local service profiles keyed by product-neutral service name.
    #[serde(default)]
    pub services: BTreeMap<String, LocalServiceProfile>,
}

/// Local daemon profile facts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalDaemonProfile {
    /// Daemon health.
    pub health: LocalHealth,
    /// Endpoints that reach the daemon API.
    #[serde(default)]
    pub endpoints: Vec<LocalEndpoint>,
    /// Build identity for the daemon serving this profile.
    #[serde(default)]
    pub build: LocalDaemonBuildIdentity,
}

/// Build identity for a local daemon binary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalDaemonBuildIdentity {
    /// Cargo package or binary name.
    pub name: String,
    /// Cargo package version.
    pub version: String,
    /// Source revision when the build system made one available.
    #[serde(default)]
    pub git_revision: Option<String>,
}

impl Default for LocalDaemonBuildIdentity {
    fn default() -> Self {
        Self {
            name: "unknown".to_string(),
            version: "unknown".to_string(),
            git_revision: None,
        }
    }
}

/// Local sandbox provider profile facts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestSandboxProfile {
    /// Product-neutral provider name.
    pub provider: String,
    /// Provider health.
    pub health: LocalHealth,
    /// Provider-level endpoints, if any.
    #[serde(default)]
    pub endpoints: Vec<LocalEndpoint>,
    /// Compatibility facade for the Vercel Sandbox SDK HTTP API.
    #[serde(default)]
    pub sdk_facade: GuestSandboxSdkFacadeProfile,
    /// Non-secret host-network diagnostics, when the provider exposes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<GuestSandboxNetworkDiagnostics>,
}

/// Non-secret diagnostics for a sandbox provider's host-network backend.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestSandboxNetworkDiagnostics {
    /// Stable backend name such as `smoltcp`.
    pub backend: String,
    /// Runtime network facts for known sandboxes.
    #[serde(default)]
    pub sandboxes: Vec<GuestSandboxNetworkRuntimeDiagnostics>,
}

/// Non-secret host-network state for one sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestSandboxNetworkRuntimeDiagnostics {
    /// Sandbox that owns this network backend.
    pub sandbox_id: SandboxId,
    /// Last synchronously acknowledged policy revision.
    pub policy_revision: u64,
    /// Bounded backend status such as `ready`, `failed`, or `stopped`.
    pub backend_status: String,
    /// Backend log path, when the backend writes a file-backed log.
    #[serde(default)]
    pub log_path: Option<String>,
    /// Last bounded backend or control error, without request data.
    #[serde(default)]
    pub last_error: Option<String>,
    /// SHA-256 digest of the acknowledged policy, when the backend reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    /// Hosts whose rules require decrypted requests, when the backend reports them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intercepted_hosts: Vec<String>,
}

/// Product-neutral facts about the daemon-owned Sandbox SDK facade.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuestSandboxSdkFacadeProfile {
    /// Whether the facade is enabled.
    pub enabled: bool,
    /// Base path under the daemon HTTP API.
    pub base_path: String,
    /// Operations supported by the facade.
    #[serde(default)]
    pub operations: Vec<GuestSandboxSdkFacadeOperation>,
}

impl Default for GuestSandboxSdkFacadeProfile {
    fn default() -> Self {
        Self {
            enabled: false,
            base_path: "/v2/sandboxes".to_string(),
            operations: Vec::new(),
        }
    }
}

/// Operation advertised by the Sandbox SDK facade.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestSandboxSdkFacadeOperation {
    /// Create a sandbox/session.
    CreateSandbox,
    /// Get a sandbox by name.
    GetSandbox,
    /// Get a session by id.
    GetSession,
    /// Create a command.
    CreateCommand,
    /// Get a command by id.
    GetCommand,
    /// Stream command logs.
    GetCommandLogs,
    /// Write a gzip tar archive into a session filesystem.
    WriteFilesTarGzip,
    /// Extend session timeout.
    ExtendTimeout,
    /// Stop a session.
    StopSession,
    /// Create a session snapshot.
    CreateSnapshot,
    /// Set session network policy.
    NetworkPolicy,
}

impl GuestSandboxSdkFacadeOperation {
    /// Operations currently exposed by the daemon-owned Sandbox SDK facade.
    pub const ALL: [Self; 11] = [
        Self::CreateSandbox,
        Self::GetSandbox,
        Self::GetSession,
        Self::CreateCommand,
        Self::GetCommand,
        Self::GetCommandLogs,
        Self::WriteFilesTarGzip,
        Self::ExtendTimeout,
        Self::StopSession,
        Self::CreateSnapshot,
        Self::NetworkPolicy,
    ];

    /// Stable `snake_case` operation name used in audit evidence.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CreateSandbox => "create_sandbox",
            Self::GetSandbox => "get_sandbox",
            Self::GetSession => "get_session",
            Self::CreateCommand => "create_command",
            Self::GetCommand => "get_command",
            Self::GetCommandLogs => "get_command_logs",
            Self::WriteFilesTarGzip => "write_files_tar_gzip",
            Self::ExtendTimeout => "extend_timeout",
            Self::StopSession => "stop_session",
            Self::CreateSnapshot => "create_snapshot",
            Self::NetworkPolicy => "network_policy",
        }
    }
}

/// Local route profile facts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalRouteProfile {
    /// Stable route label.
    pub name: String,
    /// Sandbox identifier when this route is scoped to one sandbox.
    #[serde(default)]
    pub sandbox_id: Option<SandboxId>,
    /// Target port inside a sandbox, if the route is sandbox-scoped.
    pub target_port: Option<u16>,
    /// Route health.
    pub health: LocalHealth,
    /// Endpoints that can reach this route.
    #[serde(default)]
    pub endpoints: Vec<LocalEndpoint>,
}

/// Local service profile facts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalServiceProfile {
    /// Service health.
    pub health: LocalHealth,
    /// Service endpoints grouped by visibility, purpose, and protocol.
    #[serde(default)]
    pub endpoints: Vec<LocalEndpoint>,
    /// Credentials used by local clients, if the service has credentials.
    pub credentials: Option<LocalCredentials>,
    /// Logs exposed for local diagnostics.
    #[serde(default)]
    pub logs: Vec<LocalLogProfile>,
}

/// Local diagnostic log facts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalLogProfile {
    /// Stable log label within its service profile.
    pub name: String,
    /// Filesystem path for file-backed logs, if available.
    pub path: Option<String>,
    /// Process stream name for stream-backed logs, if available.
    pub stream: Option<String>,
}

/// Local endpoint visibility class.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalEndpointVisibility {
    /// Endpoint reachable from the host process namespace.
    Host,
    /// Endpoint reachable from sandbox guest runtimes.
    Guest,
    /// Endpoint suitable for loading in the host browser.
    Browser,
    /// Endpoint intended for callers outside the local host boundary.
    Public,
}

/// Local endpoint purpose.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalEndpointPurpose {
    /// Daemon HTTP API endpoint.
    DaemonApi,
    /// Sandbox application route endpoint.
    SandboxRoute,
    /// WebSocket endpoint.
    Websocket,
    /// Lifecycle or service callback endpoint.
    Callback,
    /// S3-compatible object-storage API endpoint.
    ObjectStorageApi,
    /// Public object-storage endpoint.
    PublicObjectStorage,
    /// Database connection endpoint.
    Database,
    /// Redis-compatible key-value endpoint.
    KeyValue,
}

/// Local endpoint transport protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalEndpointProtocol {
    /// HTTP protocol.
    Http,
    /// HTTPS protocol.
    Https,
    /// WebSocket protocol.
    Ws,
    /// WebSocket over TLS protocol.
    Wss,
    /// Raw TCP protocol.
    Tcp,
    /// Postgres protocol.
    Postgres,
    /// Redis RESP protocol.
    Redis,
}

/// Local endpoint facts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalEndpoint {
    /// Stable endpoint label within its profile section.
    pub name: String,
    /// Visibility class for this endpoint.
    pub visibility: LocalEndpointVisibility,
    /// Purpose served by this endpoint.
    pub purpose: LocalEndpointPurpose,
    /// Transport protocol for this endpoint.
    pub protocol: LocalEndpointProtocol,
    /// URL or connection string, if known.
    pub url: Option<String>,
    /// Endpoint health.
    pub health: LocalHealth,
}

/// Local health state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalHealth {
    /// Current health status.
    pub status: LocalHealthStatus,
    /// Human-readable health detail, if any.
    pub message: Option<String>,
    /// Timestamp when this health was checked, if tracked.
    pub checked_at_unix_ms: Option<u64>,
}

/// Local health status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalHealthStatus {
    /// Health has not been checked or is not known.
    Unknown,
    /// Component is starting.
    Starting,
    /// Component is ready.
    Ready,
    /// Component is partially available.
    Degraded,
    /// Component is stopped.
    Stopped,
    /// Component failed.
    Failed,
}

/// Local credentials for a service profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalCredentials {
    /// Access key identifier for object-storage compatible services.
    pub access_key_id: Option<String>,
    /// Secret access key for object-storage compatible services.
    pub secret_access_key: Option<String>,
    /// Username for database or service clients.
    pub username: Option<String>,
    /// Password for database or service clients.
    pub password: Option<String>,
    /// Token for bearer-token style service clients.
    pub token: Option<String>,
}

/// Network protocol exposed by a route.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxRouteProtocol {
    /// HTTP route.
    Http,
    /// HTTPS route.
    Https,
    /// Raw TCP route.
    Tcp,
}

/// Maximum number of owner-registered internal services per sandbox.
pub const MAX_SANDBOX_SERVICES: usize = 16;

/// Guest TLS port used for all owner-registered internal services.
pub const SANDBOX_SERVICE_GUEST_PORT: u16 = 443;

/// Internal runtime-to-target protocol for a registered service binding.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxServiceProtocol {
    /// Plain HTTP over runtime-owned host loopback to the target guest port.
    #[default]
    Http,
}

/// Caller request entry binding one internal hostname to an owned target sandbox port.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceRegistrationSpec {
    /// Exact internal hostname (must end in `.internal`, excluding `containers.internal`).
    pub host: String,
    /// Target sandbox name or UUID owned by the same runtime.
    pub target_sandbox: String,
    /// Exposed target guest port on `target_sandbox`.
    pub target_port: u16,
    /// Internal forwarding protocol (currently only `http`).
    #[serde(default)]
    pub protocol: SandboxServiceProtocol,
}

/// Request to atomically replace the registered internal services for one sandbox.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SetSandboxServicesRequest {
    /// Complete replacement set of service bindings (empty clears all bindings).
    pub services: Vec<ServiceRegistrationSpec>,
}

/// Active resolved service binding returned by the runtime.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxServiceBinding {
    /// Normalized internal hostname.
    pub host: String,
    /// Resolved target sandbox identifier.
    pub target_sandbox_id: SandboxId,
    /// Resolved target sandbox name, if named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sandbox_name: Option<String>,
    /// Exposed target guest port on the target sandbox.
    pub target_port: u16,
    /// Internal forwarding protocol.
    pub protocol: SandboxServiceProtocol,
    /// Guest-facing TLS port (`443`).
    pub guest_port: u16,
}

/// Validate and normalize an internal service hostname.
///
/// Service hostnames must be valid DNS names ending in `.internal` with at least one
/// label before `.internal`, excluding `containers.internal` and its subdomains.
pub fn normalize_service_host(raw: &str) -> SandboxResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let host = trimmed.strip_suffix('.').unwrap_or(&trimmed);
    if host.is_empty() {
        return Err(SandboxError::invalid_request("service host is empty"));
    }
    if host.len() > 253 {
        return Err(SandboxError::invalid_request(format!(
            "service host {raw:?} exceeds 253 characters"
        )));
    }
    if host.bytes().any(|byte| {
        matches!(
            byte,
            b' ' | b'*' | b'/' | b':' | b'\\' | b'\t' | b'\r' | b'\n'
        )
    }) {
        return Err(SandboxError::invalid_request(format!(
            "service host {raw:?} contains an invalid character"
        )));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err(SandboxError::invalid_request(format!(
            "service host {raw:?} must not be an IP address"
        )));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(SandboxError::invalid_request(format!(
                "service host {raw:?} contains an invalid DNS label"
            )));
        }
    }
    if !host.ends_with(".internal") || host.len() <= ".internal".len() {
        return Err(SandboxError::invalid_request(format!(
            "service host {raw:?} must end with .internal"
        )));
    }
    if host == "containers.internal" || host.ends_with(".containers.internal") {
        return Err(SandboxError::invalid_request(format!(
            "service host {raw:?} is reserved"
        )));
    }
    Ok(host.to_string())
}

/// Validate, normalize, and sort a service registration slice.
pub fn validate_service_registration_specs(
    specs: &[ServiceRegistrationSpec],
) -> SandboxResult<Vec<ServiceRegistrationSpec>> {
    if specs.len() > MAX_SANDBOX_SERVICES {
        return Err(SandboxError::invalid_request(format!(
            "too many services: {} exceeds maximum {MAX_SANDBOX_SERVICES}",
            specs.len()
        )));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut normalized = Vec::with_capacity(specs.len());
    for spec in specs {
        let host = normalize_service_host(&spec.host)?;
        if !seen.insert(host.clone()) {
            return Err(SandboxError::invalid_request(format!(
                "duplicate service host: {host}"
            )));
        }
        let target_sandbox = spec.target_sandbox.trim();
        if target_sandbox.is_empty() {
            return Err(SandboxError::invalid_request(
                "service targetSandbox must not be empty",
            ));
        }
        if spec.target_port == 0 {
            return Err(SandboxError::invalid_request(format!(
                "service targetPort must be non-zero for {host}"
            )));
        }
        normalized.push(ServiceRegistrationSpec {
            host,
            target_sandbox: target_sandbox.to_string(),
            target_port: spec.target_port,
            protocol: spec.protocol,
        });
    }
    normalized.sort_by(|left, right| left.host.cmp(&right.host));
    Ok(normalized)
}

/// Route exposed by a sandbox runtime.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxRoute {
    /// Stable route label within the sandbox.
    pub name: String,
    /// Protocol used by the route.
    pub protocol: SandboxRouteProtocol,
    /// Target port inside the sandbox.
    pub target_port: u16,
    /// Client-visible URL or address.
    pub url: String,
}

/// Route requested when creating a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateSandboxRouteRequest {
    /// Stable route label within the sandbox.
    pub name: String,
    /// Protocol used by the route.
    pub protocol: SandboxRouteProtocol,
    /// Target port inside the sandbox.
    pub target_port: u16,
}

/// Runtime resources requested for a sandbox.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxResources {
    /// Virtual CPU count.
    pub vcpus: Option<u16>,
    /// Memory in mebibytes.
    pub memory_mib: Option<u64>,
    /// Disk in mebibytes.
    pub disk_mib: Option<u64>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Persistence mode for a sandbox.
///
/// Collapses `(persistent, persist_processes)` into a single enum so impossible
/// combinations (such as `persistent: false` with `persist_processes: true`) are
/// unrepresentable.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceMode {
    /// Ephemeral sandbox removed on stop.
    Ephemeral,
    /// Disk-persistent sandbox (`persistent: true`, cold-booted on resume).
    Disk,
    /// Process-persistent sandbox (`persistent: "processes"`, live RAM checkpoint on stop).
    Processes,
}

impl PersistenceMode {
    /// Construct a persistence mode from `(persistent, persist_processes)` booleans.
    #[must_use]
    pub const fn from_flags(persistent: bool, persist_processes: bool) -> Self {
        if persist_processes {
            Self::Processes
        } else if persistent {
            Self::Disk
        } else {
            Self::Ephemeral
        }
    }

    /// Convert to `(persistent, persist_processes)` booleans.
    #[must_use]
    pub const fn to_flags(self) -> (bool, bool) {
        match self {
            Self::Ephemeral => (false, false),
            Self::Disk => (true, false),
            Self::Processes => (true, true),
        }
    }
}

/// Request to fork an existing sandbox into a new independent sandbox.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForkSandboxRequest {
    /// Optional caller-provided sandbox identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<SandboxId>,
    /// Optional human-readable name, unique among live sandboxes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional persistence mode override (`None` inherits the source's persistence mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence: Option<PersistenceMode>,
    /// Optional runtime resources override (`None` inherits the source's resources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<SandboxResources>,
    /// Optional exposed routes override (`None` inherits the source's route specs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes: Option<Vec<CreateSandboxRouteRequest>>,
    /// Optional labels/tags override (`None` inherits the source's labels).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<BTreeMap<String, String>>,
    /// Optional outbound network policy (`None` defaults to fail-closed `NetworkPolicy::deny_all()`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<NetworkPolicy>,
    /// Optional timeout override in milliseconds (`None` inherits the source's timeout).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Request to create a sandbox.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateSandboxRequest {
    /// Optional caller-provided sandbox identifier.
    pub id: Option<SandboxId>,
    /// Optional human-readable name, unique among live sandboxes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whether the sandbox record should outlive a stop.
    #[serde(default)]
    pub persistent: bool,
    /// Whether stopping a persistent sandbox checkpoints live VM RAM and processes for restore.
    #[serde(default, skip_serializing_if = "is_false")]
    pub persist_processes: bool,
    /// Optional architecture preference.
    pub architecture: Option<SandboxArchitecture>,
    /// Optional runtime image or profile name.
    pub runtime: Option<String>,
    /// Optional OCI image reference (for example `alpine:3.21` or `ghcr.io/org/img:tag`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Optional snapshot to restore from.
    pub snapshot_id: Option<SnapshotId>,
    /// Routes to expose when the sandbox is created.
    #[serde(default)]
    pub routes: Vec<CreateSandboxRouteRequest>,
    /// Runtime resources requested for the sandbox.
    pub resources: Option<SandboxResources>,
    /// Whether userland process spawning should be enabled.
    pub userland_spawning: Option<bool>,
    /// Initial timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Environment values to seed into the runtime.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Product-neutral labels for operator tooling.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Optional outbound network policy applied when the sandbox is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<NetworkPolicy>,
}

/// Sandbox status response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxInfo {
    /// Sandbox identifier.
    pub id: SandboxId,
    /// Human-readable name, when the sandbox was created with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whether the sandbox record outlives a stop.
    #[serde(default)]
    pub persistent: bool,
    /// Whether stopping the sandbox checkpoints live VM RAM and processes for restore.
    #[serde(default, skip_serializing_if = "is_false")]
    pub persist_processes: bool,
    /// Product-neutral labels for operator tooling.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Runtime resources granted to the sandbox.
    #[serde(default)]
    pub resources: SandboxResources,
    /// Current lifecycle status.
    pub status: SandboxStatus,
    /// Timestamp of the last lifecycle status change in Unix milliseconds.
    #[serde(default)]
    pub status_updated_at_unix_ms: u64,
    /// Runtime architecture.
    pub architecture: SandboxArchitecture,
    /// Resolved OCI image reference, when created from an image or snapshot of one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Default working directory inherited from OCI `WORKDIR`, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cwd: Option<String>,
    /// Routes exposed by the sandbox.
    pub routes: Vec<SandboxRoute>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_unix_ms: u64,
    /// Expiration timestamp in Unix milliseconds, if configured.
    pub expires_at_unix_ms: Option<u64>,
    /// Duration in milliseconds set by the last create, timeout update, or extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Secret-redacted active network policy, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<crate::RedactedNetworkPolicy>,
}

/// Request to start a command in a sandbox.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateCommandRequest {
    /// Argument vector to execute.
    pub argv: Vec<String>,
    /// Whether the command should continue running after the request returns.
    #[serde(default)]
    pub detached: bool,
    /// Optional working directory.
    pub cwd: Option<String>,
    /// Environment overrides for the command.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional stdin payload encoded as base64.
    pub stdin_base64: Option<String>,
    /// Optional command timeout in milliseconds.
    pub timeout_ms: Option<u64>,
}

/// Command lifecycle status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    /// Command is queued for execution.
    Queued,
    /// Command is currently running.
    Running,
    /// Command exited with an exit code.
    Exited,
    /// Command failed before producing a normal exit code.
    Failed,
    /// Command was cancelled by the caller.
    Cancelled,
}

/// Captured command output encoded for JSON transport.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommandOutput {
    /// True when captured output is a tail or a reader could not finish.
    #[serde(default)]
    pub incomplete: bool,
    /// Standard output encoded as base64.
    pub stdout_base64: String,
    /// Standard error encoded as base64.
    pub stderr_base64: String,
}

/// Command status and output response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommandInfo {
    /// Command identifier.
    pub id: CommandId,
    /// Sandbox that owns the command.
    pub sandbox_id: SandboxId,
    /// Current lifecycle status.
    pub status: CommandStatus,
    /// Argument vector used to start the command.
    pub argv: Vec<String>,
    /// Working directory used to start the command.
    pub cwd: Option<String>,
    /// Start timestamp in Unix milliseconds, if started.
    pub started_at_unix_ms: Option<u64>,
    /// Finish timestamp in Unix milliseconds, if finished.
    pub finished_at_unix_ms: Option<u64>,
    /// Process exit code, if the command exited normally.
    pub exit_code: Option<i32>,
    /// Captured command output.
    pub output: CommandOutput,
}

/// Command polling options.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommandWait {
    /// Whether to wait for command completion before responding.
    pub wait: bool,
    /// Maximum wait time in milliseconds.
    pub timeout_ms: Option<u64>,
}

/// Request to open an interactive PTY session inside a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StartPtyRequest {
    /// Executable name or path. When `None` or empty, launches the guest default login shell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
    /// Command arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Environment overrides for the PTY session.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Initial terminal columns (`1..=512`).
    pub cols: u16,
    /// Initial terminal rows (`1..=512`).
    pub rows: u16,
    /// Optional `TERM` value (defaults to `"xterm-256color"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
}

/// Request to write files into a sandbox.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WriteFilesRequest {
    /// Files to write.
    pub files: Vec<FileWrite>,
}

/// Single file write encoded for JSON transport.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileWrite {
    /// Sandbox-relative file path.
    pub path: String,
    /// File contents encoded as base64.
    pub contents_base64: String,
    /// Optional Unix file mode.
    pub mode: Option<u32>,
}

/// Response after writing files into a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WriteFilesResponse {
    /// Paths accepted by the provider.
    pub paths: Vec<String>,
}

/// Request to extend a sandbox timeout.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExtendSandboxTimeoutRequest {
    /// Additional runtime in milliseconds.
    pub additional_ms: u64,
}

/// Sandbox timeout response.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxTimeoutInfo {
    /// Expiration timestamp in Unix milliseconds.
    pub expires_at_unix_ms: u64,
}

/// Largest number of bytes a provider may read from one file.
pub const MAX_FILE_READ_BYTES: usize = 8 * 1024 * 1024;

/// Largest timeout accepted by `update_timeout`, in milliseconds (seven days).
pub const MAX_SANDBOX_TIMEOUT_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Request to read one file from a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReadFileRequest {
    /// Sandbox-relative file path.
    pub path: String,
}

/// File contents read from a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReadFileResponse {
    /// Sandbox-relative file path.
    pub path: String,
    /// Raw file bytes.
    pub content: Vec<u8>,
}

/// Request to replace the routes of a sandbox.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpdateRoutesRequest {
    /// Routes that replace the sandbox's current routes.
    pub routes: Vec<CreateSandboxRouteRequest>,
}

/// Request to set a sandbox expiry relative to now.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpdateTimeoutRequest {
    /// Milliseconds from now until the sandbox expires.
    pub timeout_ms: u64,
}

/// Request to update routes, timeout, and network policy in one all-or-nothing operation.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpdateSandboxRequest {
    /// Routes that replace the sandbox's current routes, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes: Option<Vec<CreateSandboxRouteRequest>>,
    /// Milliseconds from now until the sandbox expires, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Network policy to apply, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<SetNetworkPolicyRequest>,
}

/// Network access mode requested for a sandbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicyMode {
    /// Deny all outbound network access.
    DenyAll,
    /// Allow all outbound network access.
    AllowAll,
    /// Allow only the listed hosts.
    AllowList,
}

/// Policy features that require more than host allow-list enforcement.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct NetworkPolicyDemands {
    /// One or more rules transform outbound request headers.
    #[serde(default)]
    pub transforms: bool,
    /// One or more rules match request paths, methods, queries, or headers.
    #[serde(default)]
    pub request_matching: bool,
    /// One or more rules forward matching requests to another URL.
    #[serde(default)]
    pub forwarding: bool,
    /// One or more non-empty subnet allow or deny rules are present.
    #[serde(default)]
    pub subnets: bool,
}

impl NetworkPolicyDemands {
    /// True when the policy carries no request- or subnet-level demands.
    #[must_use]
    pub fn is_empty(self) -> bool {
        !self.transforms && !self.request_matching && !self.forwarding && !self.subnets
    }
}

/// Request to update sandbox network policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SetNetworkPolicyRequest {
    /// Host-owned authority lease in Unix milliseconds.
    ///
    /// Persisted alongside non-secret policies so resumed sandboxes enforce the
    /// same expiry across restarts and fail closed once expired. Policies that
    /// carry credentials are never written to disk and always require reapply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// Requested policy mode.
    pub mode: NetworkPolicyMode,
    /// Hosts allowed when using allow-list mode.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Request- and subnet-level features that the provider must honor.
    #[serde(default)]
    pub demands: NetworkPolicyDemands,
    /// Full policy document for providers that enforce request or subnet rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<NetworkPolicy>,
}

impl SetNetworkPolicyRequest {
    /// Build a request from a full policy, deriving the summary fields from it.
    #[must_use]
    pub fn from_policy(policy: NetworkPolicy) -> Self {
        let mode = policy.mode;
        let allowed_hosts = policy.allowed_hosts();
        let demands = policy.demands();
        Self {
            expires_at_unix_ms: None,
            mode,
            allowed_hosts,
            demands,
            policy: Some(policy),
        }
    }

    /// Return a secret-redacted representation of this policy request.
    #[must_use]
    pub fn redacted(&self) -> crate::RedactedNetworkPolicy {
        if let Some(policy) = &self.policy {
            return policy.redacted();
        }
        match self.mode {
            NetworkPolicyMode::AllowAll => crate::RedactedNetworkPolicy {
                mode: crate::RedactedNetworkPolicyMode::AllowAll,
                ..crate::RedactedNetworkPolicy::default()
            },
            NetworkPolicyMode::DenyAll => crate::RedactedNetworkPolicy {
                mode: crate::RedactedNetworkPolicyMode::DenyAll,
                ..crate::RedactedNetworkPolicy::default()
            },
            NetworkPolicyMode::AllowList => crate::RedactedNetworkPolicy {
                mode: crate::RedactedNetworkPolicyMode::Custom,
                allowed_domains: self.allowed_hosts.clone(),
                ..crate::RedactedNetworkPolicy::default()
            },
        }
    }

    /// Return the demands a provider must honour, never trusting the summary
    /// fields when a full policy document is present.
    #[must_use]
    pub fn effective_demands(&self) -> NetworkPolicyDemands {
        self.policy
            .as_ref()
            .map_or_else(|| self.demands, NetworkPolicy::demands)
    }

    /// True when unrestricted outbound access fully satisfies this policy.
    ///
    /// Providers without a policy-aware network backend use this predicate to
    /// accept allow-all, or a `*` allow-list without request/subnet demands,
    /// while returning typed unsupported for behavior they cannot enforce.
    #[must_use]
    pub fn is_satisfied_by_unrestricted_egress(&self) -> bool {
        if !self.effective_demands().is_empty() {
            return false;
        }
        match self.mode {
            NetworkPolicyMode::AllowAll => true,
            NetworkPolicyMode::AllowList => self.allowed_hosts.iter().any(|host| host == "*"),
            NetworkPolicyMode::DenyAll => false,
        }
    }
}

/// Request to create a sandbox snapshot.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateSnapshotRequest {
    /// Optional caller-provided snapshot label.
    pub label: Option<String>,
}

/// Snapshot lifecycle status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotStatus {
    /// Snapshot has been accepted by the provider.
    Created,
    /// Snapshot is being materialized.
    Creating,
    /// Snapshot is ready for restoration.
    Ready,
    /// Snapshot creation failed.
    Failed,
}

/// Snapshot creation response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    /// Snapshot identifier.
    pub id: SnapshotId,
    /// Sandbox that owns the snapshot.
    pub sandbox_id: SandboxId,
    /// Name of the owning sandbox when the snapshot was taken, kept after the sandbox is deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sandbox_name: Option<String>,
    /// Current lifecycle status.
    pub status: SnapshotStatus,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_unix_ms: u64,
    /// Optional caller-provided label.
    pub label: Option<String>,
    /// Sandbox architecture captured by this snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<SandboxArchitecture>,
    /// OCI image reference captured by this snapshot, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Default working directory inherited from the source sandbox, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cwd: Option<String>,
}

/// Default number of items returned in one list page.
pub const DEFAULT_PAGE_LIMIT: usize = 100;

/// Maximum number of items returned in one list page.
pub const MAX_PAGE_LIMIT: usize = 1000;

/// Reserved sandbox names that cannot be used by callers.
pub const RESERVED_SANDBOX_NAMES: [&str; 3] = ["sessions", "snapshots", "drives"];

/// Request to list sandboxes.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ListSandboxesRequest {
    /// Only return sandboxes whose exposed name starts with this prefix.
    #[serde(default, alias = "namePrefix")]
    pub name_prefix: Option<String>,
    /// Only return sandboxes whose labels contain every listed pair.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Sort key: `created_at` or `createdAt` (default), or `name`.
    #[serde(default, alias = "sortBy")]
    pub sort_by: Option<String>,
    /// Sort direction: `asc` (default) or `desc`.
    #[serde(default, alias = "sortOrder")]
    pub sort_order: Option<String>,
    /// Maximum items to return; defaults to `DEFAULT_PAGE_LIMIT`.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Cursor returned by the previous page.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// One page of sandboxes.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ListSandboxesResponse {
    /// Sandboxes in this page.
    pub sandboxes: Vec<SandboxInfo>,
    /// Cursor for the next page, absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Request to list snapshots.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ListSnapshotsRequest {
    /// Only return snapshots of this sandbox identifier. Combined with `sandbox_name`, both must match.
    #[serde(default)]
    pub sandbox_id: Option<SandboxId>,
    /// Return snapshots whose stored source name, sandbox UUID in any textual form, or live
    /// sandbox matches this name. An unknown name yields an empty list.
    #[serde(default)]
    pub sandbox_name: Option<String>,
    /// Maximum items to return; defaults to `DEFAULT_PAGE_LIMIT`.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Cursor returned by the previous page.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Sort direction: `asc` (default) or `desc`.
    #[serde(default, alias = "sortOrder")]
    pub sort_order: Option<String>,
}

/// One page of snapshots.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ListSnapshotsResponse {
    /// Snapshots in this page.
    pub snapshots: Vec<SnapshotInfo>,
    /// Cursor for the next page, absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Return one page of `(key, item)` pairs in the order given, starting after `cursor`.
///
/// The cursor is the key of the last item returned. Returns the items and the next cursor.
pub fn paginate<T>(
    items: Vec<(String, T)>,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> SandboxResult<(Vec<T>, Option<String>)> {
    let limit = page_limit(limit)?;
    let start = match cursor {
        None => 0,
        Some(cursor) => {
            items
                .iter()
                .position(|(key, _)| key == cursor)
                .ok_or_else(|| SandboxError::invalid_request("invalid list cursor"))?
                + 1
        }
    };
    Ok(take_page(items, start, limit))
}

/// Return one page from items in list order, seeking after `cursor` so a deleted cursor row still resumes.
///
/// `descending` must match the list order.
fn paginate_seek<T>(
    items: Vec<(String, T)>,
    limit: Option<usize>,
    cursor: Option<&str>,
    descending: bool,
) -> SandboxResult<(Vec<T>, Option<String>)> {
    let limit = page_limit(limit)?;
    let start = match cursor {
        None => 0,
        Some(cursor) => items.partition_point(|(key, _)| {
            if descending {
                key.as_str() >= cursor
            } else {
                key.as_str() <= cursor
            }
        }),
    };
    Ok(take_page(items, start, limit))
}

fn page_limit(limit: Option<usize>) -> SandboxResult<usize> {
    let limit = limit.unwrap_or(DEFAULT_PAGE_LIMIT);
    if limit == 0 || limit > MAX_PAGE_LIMIT {
        return Err(SandboxError::invalid_request(format!(
            "page limit must be between 1 and {MAX_PAGE_LIMIT}"
        )));
    }
    Ok(limit)
}

fn take_page<T>(items: Vec<(String, T)>, start: usize, limit: usize) -> (Vec<T>, Option<String>) {
    let mut page: Vec<(String, T)> = items.into_iter().skip(start).take(limit + 1).collect();
    let has_more = page.len() > limit;
    page.truncate(limit);
    let next_cursor = if has_more {
        page.last().map(|(key, _)| key.clone())
    } else {
        None
    };
    (
        page.into_iter().map(|(_, item)| item).collect(),
        next_cursor,
    )
}

#[derive(Clone, Copy)]
enum SandboxSort {
    CreatedAt,
    Name,
    StatusUpdatedAt,
}

impl SandboxSort {
    fn parse(sort_by: Option<&str>) -> SandboxResult<Self> {
        match sort_by.unwrap_or("created_at") {
            "created_at" | "createdAt" => Ok(Self::CreatedAt),
            "name" => Ok(Self::Name),
            "status_updated_at" | "statusUpdatedAt" => Ok(Self::StatusUpdatedAt),
            other => Err(SandboxError::invalid_request(format!(
                "unsupported sort_by: {other}"
            ))),
        }
    }

    fn key(self, info: &SandboxInfo) -> String {
        match self {
            Self::CreatedAt => format!("{:020}/{}", info.created_at_unix_ms, info.id),
            Self::Name => format!("{}/{}", hex_name_key(&exposed_name(info)), info.id),
            Self::StatusUpdatedAt => format!("{:020}/{}", info.status_updated_at_unix_ms, info.id),
        }
    }

    fn cursor_is_well_formed(self, cursor: &str) -> bool {
        let Some((key, id)) = cursor.split_once('/') else {
            return false;
        };
        let key_ok = match self {
            Self::CreatedAt | Self::StatusUpdatedAt => {
                key.len() == 20 && key.bytes().all(|byte| byte.is_ascii_digit())
            }
            Self::Name => {
                !key.is_empty()
                    && key.len() % 2 == 0
                    && key
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }
        };
        key_ok && Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id)
    }
}

/// Validate a caller-provided sandbox name.
///
/// Names are 1 to 96 ASCII letters, digits, `.`, `_`, or `-`. Reserved segments such as
/// `sessions` and the path segments `.` and `..` are rejected as whole names.
pub fn validate_sandbox_name(name: &str) -> SandboxResult<()> {
    let length_ok = (1..=96).contains(&name.len());
    let chars_ok = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    let reserved = RESERVED_SANDBOX_NAMES.contains(&name) || matches!(name, "." | "..");
    if length_ok && chars_ok && !reserved {
        Ok(())
    } else {
        Err(SandboxError::invalid_request(format!(
            "invalid sandbox name: {name}"
        )))
    }
}

/// Parse a sandbox UUID in any form `Uuid` accepts, without checking that the sandbox exists.
pub fn parse_sandbox_uuid(reference: &str) -> Option<SandboxId> {
    Uuid::parse_str(reference).ok().map(SandboxId::from)
}

/// Normalize a create request's id and name into the stored identity.
///
/// A UUID-shaped name becomes the id, and an id that disagrees with it is rejected.
pub fn normalize_sandbox_identity(
    id: Option<SandboxId>,
    name: Option<&str>,
) -> SandboxResult<(Option<SandboxId>, Option<String>)> {
    let alias = name.and_then(parse_sandbox_uuid);
    let sandbox_id = match (id, alias) {
        (Some(id), Some(alias)) if id != alias => {
            return Err(SandboxError::invalid_request(
                "sandbox id and UUID-shaped name disagree",
            ));
        }
        (Some(id), _) => Some(id),
        (None, alias) => alias,
    };
    let name = match (name, alias) {
        (Some(_), Some(_)) | (None, _) => None,
        (Some(name), None) => {
            validate_sandbox_name(name)?;
            Some(name.to_string())
        }
    };
    Ok((sandbox_id, name))
}

/// Resolve a sandbox UUID or live sandbox name to its identifier.
///
/// A UUID resolves only while its sandbox is live. Any other reference resolves through `names`,
/// which maps live sandbox names to identifiers. Unknown references return `SandboxNameNotFound`.
pub fn resolve_sandbox_reference(
    reference: &str,
    names: &BTreeMap<String, SandboxId>,
    is_live: impl Fn(SandboxId) -> bool,
) -> SandboxResult<SandboxId> {
    if let Some(sandbox_id) = parse_sandbox_uuid(reference) {
        if is_live(sandbox_id) {
            return Ok(sandbox_id);
        }
    }
    names
        .get(reference)
        .copied()
        .ok_or_else(|| SandboxError::sandbox_name_not_found(reference))
}

/// Filter, sort, and page snapshots for a list request, where `sandbox_id` and `sandbox_name` must both match.
///
/// An unknown `sandbox_name` matches nothing and is not an error.
pub fn list_snapshots_page(
    snapshots: impl IntoIterator<Item = SnapshotInfo>,
    names: &BTreeMap<String, SandboxId>,
    is_live: impl Fn(SandboxId) -> bool,
    request: &ListSnapshotsRequest,
) -> SandboxResult<ListSnapshotsResponse> {
    let name_scope = request.sandbox_name.as_deref().map(|reference| {
        (
            reference,
            parse_sandbox_uuid(reference),
            resolve_sandbox_reference(reference, names, &is_live).ok(),
        )
    });
    let matches = |snapshot: &SnapshotInfo| {
        request
            .sandbox_id
            .is_none_or(|sandbox_id| snapshot.sandbox_id == sandbox_id)
            && name_scope.is_none_or(|(name, uuid, live)| {
                snapshot.source_sandbox_name.as_deref() == Some(name)
                    || uuid == Some(snapshot.sandbox_id)
                    || live == Some(snapshot.sandbox_id)
            })
    };

    let ascending = match request.sort_order.as_deref().unwrap_or("asc") {
        "asc" => true,
        "desc" => false,
        other => {
            return Err(SandboxError::invalid_request(format!(
                "unsupported sort_order: {other}"
            )));
        }
    };

    let mut keyed: Vec<(String, SnapshotInfo)> = snapshots
        .into_iter()
        .filter(matches)
        .map(|snapshot| {
            (
                format!("{:020}/{}", snapshot.created_at_unix_ms, snapshot.id),
                snapshot,
            )
        })
        .collect();
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    if !ascending {
        keyed.reverse();
    }

    let (snapshots, next_cursor) = paginate(keyed, request.limit, request.cursor.as_deref())?;
    Ok(ListSnapshotsResponse {
        snapshots,
        next_cursor,
    })
}

/// Filter, sort, and page sandboxes for a list request.
///
/// Name matching and name sorting use the exposed name, which is the sandbox name or its id.
pub fn list_sandboxes_page(
    sandboxes: impl IntoIterator<Item = SandboxInfo>,
    request: &ListSandboxesRequest,
) -> SandboxResult<ListSandboxesResponse> {
    let sort = SandboxSort::parse(request.sort_by.as_deref())?;
    if let Some(cursor) = request.cursor.as_deref() {
        if !sort.cursor_is_well_formed(cursor) {
            return Err(SandboxError::invalid_request("invalid list cursor"));
        }
    }
    let ascending = match request.sort_order.as_deref().unwrap_or("asc") {
        "asc" => true,
        "desc" => false,
        other => {
            return Err(SandboxError::invalid_request(format!(
                "unsupported sort_order: {other}"
            )));
        }
    };

    let mut keyed: Vec<(String, SandboxInfo)> = sandboxes
        .into_iter()
        .filter(|info| {
            request
                .name_prefix
                .as_deref()
                .is_none_or(|prefix| exposed_name(info).starts_with(prefix))
                && request
                    .labels
                    .iter()
                    .all(|(key, value)| info.labels.get(key) == Some(value))
        })
        .map(|info| (sort.key(&info), info))
        .collect();
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    if !ascending {
        keyed.reverse();
    }

    let (sandboxes, next_cursor) =
        paginate_seek(keyed, request.limit, request.cursor.as_deref(), !ascending)?;
    Ok(ListSandboxesResponse {
        sandboxes,
        next_cursor,
    })
}

fn exposed_name(info: &SandboxInfo) -> String {
    info.name.clone().unwrap_or_else(|| info.id.to_string())
}

fn hex_name_key(name: &str) -> String {
    use std::fmt::Write;

    name.bytes().fold(String::new(), |mut key, byte| {
        write!(key, "{byte:02x}").expect("writing to a string cannot fail");
        key
    })
}

/// Validate a path, rejecting NUL and parent traversal segments.
pub fn validate_file_path(path: &str) -> SandboxResult<()> {
    if path.is_empty() {
        return Err(SandboxError::invalid_request("file path must not be empty"));
    }
    if path.contains('\0') {
        return Err(SandboxError::invalid_request(
            "file path must not contain NUL",
        ));
    }
    if path.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(SandboxError::invalid_request(
            "file path must not contain .. segments",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn snapshot_info_without_source_sandbox_name_still_deserializes() {
        let id = SnapshotId::new();
        let sandbox_id = SandboxId::new();
        let legacy = json!({
            "id": id,
            "sandbox_id": sandbox_id,
            "status": "ready",
            "created_at_unix_ms": 1,
            "label": null,
        });

        let parsed: SnapshotInfo = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.source_sandbox_name, None);
        assert_eq!(parsed.sandbox_id, sandbox_id);
        assert!(serde_json::to_value(&parsed)
            .unwrap()
            .get("source_sandbox_name")
            .is_none());

        let named = SnapshotInfo {
            source_sandbox_name: Some("web-app".to_string()),
            ..parsed
        };
        assert_eq!(
            serde_json::to_value(&named).unwrap()["source_sandbox_name"],
            json!("web-app")
        );
    }

    #[test]
    fn serializes_status_and_architecture_as_snake_case() {
        assert_eq!(
            serde_json::to_value(SandboxStatus::Starting).unwrap(),
            json!("starting")
        );
        assert_eq!(
            serde_json::to_value(SandboxArchitecture::X86_64).unwrap(),
            json!("x86_64")
        );
    }

    #[test]
    fn network_policy_unrestricted_egress_predicate() {
        let policy = |mode, allowed_hosts: &[&str], demands| SetNetworkPolicyRequest {
            expires_at_unix_ms: None,
            mode,
            allowed_hosts: allowed_hosts.iter().map(ToString::to_string).collect(),
            demands,
            policy: None,
        };

        assert!(policy(
            NetworkPolicyMode::AllowAll,
            &[],
            NetworkPolicyDemands::default()
        )
        .is_satisfied_by_unrestricted_egress());
        assert!(policy(
            NetworkPolicyMode::AllowList,
            &["*", "bucket.s3.aws"],
            NetworkPolicyDemands::default()
        )
        .is_satisfied_by_unrestricted_egress());

        assert!(!policy(
            NetworkPolicyMode::DenyAll,
            &[],
            NetworkPolicyDemands::default()
        )
        .is_satisfied_by_unrestricted_egress());
        assert!(!policy(
            NetworkPolicyMode::AllowList,
            &["example.com"],
            NetworkPolicyDemands::default()
        )
        .is_satisfied_by_unrestricted_egress());
        assert!(!policy(
            NetworkPolicyMode::AllowList,
            &["*"],
            NetworkPolicyDemands {
                transforms: true,
                ..NetworkPolicyDemands::default()
            }
        )
        .is_satisfied_by_unrestricted_egress());
        assert!(!policy(
            NetworkPolicyMode::AllowAll,
            &[],
            NetworkPolicyDemands {
                subnets: true,
                ..NetworkPolicyDemands::default()
            }
        )
        .is_satisfied_by_unrestricted_egress());
    }

    #[test]
    fn network_policy_request_defaults_demands_to_empty() {
        let request: SetNetworkPolicyRequest =
            serde_json::from_value(json!({ "mode": "allow_all" })).unwrap();
        assert!(request.demands.is_empty());
        assert!(request.is_satisfied_by_unrestricted_egress());
    }

    #[test]
    fn serializes_ids_as_json_strings() {
        let id = SandboxId::new();
        let value = serde_json::to_value(id).unwrap();
        assert_eq!(value, json!(id.to_string()));
    }

    #[test]
    fn serializes_file_writes_with_base64_payloads() {
        let request = WriteFilesRequest {
            files: vec![FileWrite {
                path: "/workspace/app/page.tsx".to_string(),
                contents_base64: "SGVsbG8=".to_string(),
                mode: Some(0o644),
            }],
        };

        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({
                "files": [{
                    "path": "/workspace/app/page.tsx",
                    "contents_base64": "SGVsbG8=",
                    "mode": 420
                }]
            })
        );
    }

    #[test]
    fn serializes_create_request_adapter_fields() {
        let snapshot_id = SnapshotId::new();
        let request = CreateSandboxRequest {
            id: None,
            name: None,
            persistent: false,
            persist_processes: false,
            architecture: Some(SandboxArchitecture::Arm64),
            runtime: Some("node-22".to_string()),
            image: None,
            snapshot_id: Some(snapshot_id),
            routes: vec![CreateSandboxRouteRequest {
                name: "preview".to_string(),
                protocol: SandboxRouteProtocol::Https,
                target_port: 3000,
            }],
            resources: Some(SandboxResources {
                vcpus: Some(4),
                memory_mib: Some(8192),
                disk_mib: None,
            }),
            userland_spawning: Some(true),
            timeout_ms: Some(60_000),
            env: BTreeMap::new(),
            labels: BTreeMap::new(),
            network_policy: None,
        };

        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({
                "id": null,
                "persistent": false,
                "architecture": "arm64",
                "runtime": "node-22",
                "snapshot_id": snapshot_id.to_string(),
                "routes": [{
                    "name": "preview",
                    "protocol": "https",
                    "target_port": 3000
                }],
                "resources": {
                    "vcpus": 4,
                    "memory_mib": 8192,
                    "disk_mib": null
                },
                "userland_spawning": true,
                "timeout_ms": 60000,
                "env": {},
                "labels": {}
            })
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn serializes_local_profile_endpoint_taxonomy() {
        let sandbox_id = SandboxId::new();
        let endpoint = LocalEndpoint {
            name: "public_objects".to_string(),
            visibility: LocalEndpointVisibility::Public,
            purpose: LocalEndpointPurpose::PublicObjectStorage,
            protocol: LocalEndpointProtocol::Https,
            url: Some("https://objects.local.test".to_string()),
            health: LocalHealth {
                status: LocalHealthStatus::Starting,
                message: None,
                checked_at_unix_ms: Some(123),
            },
        };

        assert_eq!(
            serde_json::to_value(&endpoint).unwrap(),
            json!({
                "name": "public_objects",
                "visibility": "public",
                "purpose": "public_object_storage",
                "protocol": "https",
                "url": "https://objects.local.test",
                "health": {
                    "status": "starting",
                    "message": null,
                    "checked_at_unix_ms": 123
                }
            })
        );

        let profile = LocalProfile {
            daemon: profile_daemon(),
            sandbox: GuestSandboxProfile {
                provider: "vz".to_string(),
                health: unknown_health(),
                endpoints: Vec::new(),
                sdk_facade: GuestSandboxSdkFacadeProfile {
                    enabled: true,
                    base_path: "/v2/sandboxes".to_string(),
                    operations: GuestSandboxSdkFacadeOperation::ALL.to_vec(),
                },
                network: None,
            },
            routes: vec![LocalRouteProfile {
                name: "preview".to_string(),
                sandbox_id: Some(sandbox_id),
                target_port: Some(3000),
                health: unknown_health(),
                endpoints: vec![LocalEndpoint {
                    visibility: LocalEndpointVisibility::Browser,
                    purpose: LocalEndpointPurpose::SandboxRoute,
                    ..endpoint.clone()
                }],
            }],
            services: BTreeMap::from([(
                "object_storage".to_string(),
                LocalServiceProfile {
                    health: unknown_health(),
                    endpoints: vec![endpoint],
                    credentials: Some(LocalCredentials {
                        access_key_id: Some("local".to_string()),
                        secret_access_key: Some("secret".to_string()),
                        username: None,
                        password: None,
                        token: None,
                    }),
                    logs: vec![LocalLogProfile {
                        name: "service".to_string(),
                        path: Some("/tmp/guest-sandbox/service.log".to_string()),
                        stream: None,
                    }],
                },
            )]),
        };

        let value = serde_json::to_value(profile).unwrap();
        assert_eq!(
            value["daemon"]["build"],
            json!({
                "name": "guest-sandbox-daemon",
                "version": "0.1.0",
                "git_revision": null,
            })
        );
        assert_eq!(value["sandbox"]["provider"], json!("vz"));
        assert_eq!(value["sandbox"]["sdk_facade"]["enabled"], json!(true));
        assert_eq!(
            value["sandbox"]["sdk_facade"]["base_path"],
            json!("/v2/sandboxes")
        );
        assert_eq!(
            value["sandbox"]["sdk_facade"]["operations"],
            json!([
                "create_sandbox",
                "get_sandbox",
                "get_session",
                "create_command",
                "get_command",
                "get_command_logs",
                "write_files_tar_gzip",
                "extend_timeout",
                "stop_session",
                "create_snapshot",
                "network_policy",
            ])
        );
        assert_eq!(
            value["routes"][0]["sandbox_id"],
            json!(sandbox_id.to_string())
        );
        assert_eq!(
            value["routes"][0]["endpoints"][0]["visibility"],
            json!("browser")
        );
        assert_eq!(
            value["services"]["object_storage"]["credentials"]["access_key_id"],
            json!("local")
        );
        assert_eq!(
            value["services"]["object_storage"]["logs"][0]["path"],
            json!("/tmp/guest-sandbox/service.log")
        );
    }

    #[test]
    fn deserializes_local_route_profile_without_sandbox_id() {
        let route: LocalRouteProfile = serde_json::from_value(json!({
            "name": "preview",
            "target_port": 3000,
            "health": {
                "status": "unknown",
                "message": null,
                "checked_at_unix_ms": null
            },
            "endpoints": []
        }))
        .unwrap();

        assert_eq!(route.name, "preview");
        assert_eq!(route.sandbox_id, None);
        assert_eq!(route.target_port, Some(3000));
    }

    #[test]
    fn deserializes_local_profile_without_new_identity_fields() {
        let profile: LocalProfile = serde_json::from_value(json!({
            "daemon": {
                "health": {
                    "status": "ready",
                    "message": null,
                    "checked_at_unix_ms": null
                },
                "endpoints": []
            },
            "sandbox": {
                "provider": "in_memory",
                "health": {
                    "status": "unknown",
                    "message": null,
                    "checked_at_unix_ms": null
                },
                "endpoints": []
            },
            "routes": [],
            "services": {}
        }))
        .unwrap();

        assert_eq!(profile.daemon.build, LocalDaemonBuildIdentity::default());
        assert_eq!(
            profile.sandbox.sdk_facade,
            GuestSandboxSdkFacadeProfile::default()
        );
    }

    fn profile_daemon() -> LocalDaemonProfile {
        LocalDaemonProfile {
            health: LocalHealth {
                status: LocalHealthStatus::Ready,
                message: None,
                checked_at_unix_ms: None,
            },
            endpoints: vec![LocalEndpoint {
                name: "host".to_string(),
                visibility: LocalEndpointVisibility::Host,
                purpose: LocalEndpointPurpose::DaemonApi,
                protocol: LocalEndpointProtocol::Http,
                url: Some("http://127.0.0.1:7331".to_string()),
                health: LocalHealth {
                    status: LocalHealthStatus::Ready,
                    message: None,
                    checked_at_unix_ms: None,
                },
            }],
            build: LocalDaemonBuildIdentity {
                name: "guest-sandbox-daemon".to_string(),
                version: "0.1.0".to_string(),
                git_revision: None,
            },
        }
    }

    fn unknown_health() -> LocalHealth {
        LocalHealth {
            status: LocalHealthStatus::Unknown,
            message: None,
            checked_at_unix_ms: None,
        }
    }

    #[test]
    fn serializes_detached_command_flag() {
        let request = CreateCommandRequest {
            argv: vec!["pnpm".to_string(), "dev".to_string()],
            detached: true,
            cwd: Some("/workspace".to_string()),
            env: BTreeMap::new(),
            stdin_base64: None,
            timeout_ms: None,
        };

        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({
                "argv": ["pnpm", "dev"],
                "detached": true,
                "cwd": "/workspace",
                "env": {},
                "stdin_base64": null,
                "timeout_ms": null
            })
        );
    }

    #[test]
    fn validates_sandbox_names_and_reserved_segments() {
        assert!(validate_sandbox_name(&"a".repeat(96)).is_ok());
        assert!(validate_sandbox_name(&"a".repeat(97)).is_err());
        assert!(validate_sandbox_name("My.App_v1-Beta").is_ok());
        assert!(validate_sandbox_name("-leading-hyphen").is_ok());
        assert!(validate_sandbox_name("a/b").is_err());
        assert!(validate_sandbox_name("").is_err());
        assert!(validate_sandbox_name("sessions").is_err());
        assert!(validate_sandbox_name("drives").is_err());
        assert!(validate_sandbox_name("Sessions").is_ok());
    }

    #[test]
    fn validates_file_paths_without_parent_segments_or_nul() {
        assert!(validate_file_path("app/index.html").is_ok());
        assert!(validate_file_path("..hidden/file").is_ok());
        assert!(validate_file_path("").is_err());
        assert!(validate_file_path("a\0b").is_err());
        assert!(validate_file_path("..").is_err());
        assert!(validate_file_path("../etc/passwd").is_err());
        assert!(validate_file_path("app/../../etc").is_err());
        assert!(validate_file_path("..\\etc\\passwd").is_err());
        assert!(validate_file_path("app\\..\\x").is_err());
    }

    #[test]
    fn sandbox_status_transition_table_covers_every_pair() {
        use SandboxStatus::{Created, Failed, Running, Starting, Stopped, Stopping};
        let all = [Created, Starting, Running, Stopping, Stopped, Failed];
        let valid = [
            (Created, Starting),
            (Created, Stopping),
            (Created, Failed),
            (Starting, Running),
            (Starting, Stopping),
            (Starting, Failed),
            (Running, Stopping),
            (Running, Failed),
            (Stopping, Stopped),
            (Stopping, Failed),
            (Stopped, Starting),
            (Stopped, Failed),
            (Failed, Stopping),
        ];
        for from in all {
            for to in all {
                assert_eq!(
                    from.can_transition_to(to),
                    valid.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
            }
        }
    }
}
