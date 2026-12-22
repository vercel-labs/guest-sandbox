//! Serializable sandbox contract types.

use crate::{NetworkPolicy, SandboxError, SandboxResult};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, path::Path};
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

/// Wire prefix for [`SessionId`] values.
pub const SESSION_ID_PREFIX: &str = "se_";

/// Maximum number of retired sessions retained per sandbox for `sandbox_stopped` fencing.
pub const MAX_RETIRED_SESSIONS: usize = 32;

/// Ephemeral runtime session identifier minted on every sandbox boot (`create`, `resume`, `fork`).
///
/// Serializes as `se_<32 lowercase hex chars>`, making session identifiers syntactically distinct
/// from [`SandboxId`] UUIDs and sandbox names.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SessionId(Uuid);

impl SessionId {
    /// Generate a fresh random session identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Derive a deterministic session identifier for a legacy persisted sandbox record
    /// created before `current_session_id` was recorded on disk.
    #[must_use]
    pub const fn from_legacy_sandbox_id(sandbox_id: SandboxId) -> Self {
        Self(*sandbox_id.as_uuid())
    }

    /// Return the underlying `Uuid`.
    #[must_use]
    pub const fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{SESSION_ID_PREFIX}{}", self.0.simple())
    }
}

/// Error returned when parsing a [`SessionId`] fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseSessionIdError;

impl fmt::Display for ParseSessionIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid session identifier (expected `se_<32 hex chars>`)")
    }
}

impl std::error::Error for ParseSessionIdError {}

impl std::str::FromStr for SessionId {
    type Err = ParseSessionIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let Some(rest) = value.strip_prefix(SESSION_ID_PREFIX) else {
            return Err(ParseSessionIdError);
        };
        if rest.len() != 32 || !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(ParseSessionIdError);
        }
        Uuid::parse_str(rest)
            .map(Self)
            .map_err(|_| ParseSessionIdError)
    }
}

impl Serialize for SessionId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Compact record of a retired sandbox session retained after `resume` mints a newer session.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RetiredSessionInfo {
    /// Retired session identifier.
    pub id: SessionId,
    /// Terminal lifecycle status of the retired session (`Stopped` or `Failed`).
    pub status: SandboxStatus,
    /// Timestamp when this session started, in Unix milliseconds.
    pub created_at_unix_ms: u64,
    /// Timestamp when this session stopped or failed, in Unix milliseconds.
    pub stopped_at_unix_ms: u64,
}

/// Outcome of resolving a [`SessionId`] against a [`crate::SandboxProvider`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResolvedSession {
    /// The identifier refers to the sandbox's current session (live or stopped/failed).
    Current(SandboxInfo),
    /// The identifier refers to an earlier boot of the sandbox that was retired on `resume`.
    Retired {
        /// Owning sandbox metadata (which now points at a newer `current_session_id`).
        sandbox: SandboxInfo,
        /// Historical metadata for the retired session.
        retired: RetiredSessionInfo,
    },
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
    /// Bind host-managed credentials through an embedded SCB egress proxy.
    CredentialBinding,
    /// Persist live VM memory and processes across stop and resume (`persistent: "processes"`).
    ProcessPersistence,
    /// Open interactive PTY sessions inside a sandbox.
    InteractivePty,
    /// Opt-in live host directory mounts (for example virtio-fs on macOS).
    HostMounts,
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

impl SandboxResources {
    /// Merge an optional partial override onto a base resource allocation,
    /// preserving any omitted fields from `self`.
    #[must_use]
    pub fn merge_override(self, override_resources: Option<Self>) -> Self {
        let Some(override_resources) = override_resources else {
            return self;
        };
        Self {
            vcpus: override_resources.vcpus.or(self.vcpus),
            memory_mib: override_resources.memory_mib.or(self.memory_mib),
            disk_mib: override_resources.disk_mib.or(self.disk_mib),
        }
    }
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

const fn default_delete_evicted() -> bool {
    true
}

/// Retention policy limiting how many snapshots a sandbox keeps.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepLastSnapshots {
    /// Maximum number of snapshots to retain for the sandbox (must be at least 1).
    pub count: usize,
    /// Optional lifetime override in milliseconds applied to kept snapshots
    /// (`0` = never expire; falls back to sandbox `snapshotExpiration` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration: Option<u64>,
    /// When `true` (default), snapshots evicted beyond `count` are deleted from storage;
    /// when `false`, evicted snapshots keep the sandbox's default `snapshotExpiration`.
    #[serde(default = "default_delete_evicted")]
    pub delete_evicted: bool,
}

impl KeepLastSnapshots {
    /// Validate retention policy invariants.
    pub fn validate(self) -> SandboxResult<()> {
        if self.count == 0 {
            return Err(SandboxError::invalid_request(
                "keepLastSnapshots.count must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Update operation for a sandbox's `keep_last_snapshots` retention policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepLastSnapshotsUpdate {
    /// Set or replace the retention policy.
    Set(KeepLastSnapshots),
    /// Clear the existing retention policy.
    Clear,
}

impl KeepLastSnapshotsUpdate {
    /// Convert this update into the resulting optional policy stored on `SandboxInfo`.
    #[must_use]
    pub const fn into_policy(self) -> Option<KeepLastSnapshots> {
        match self {
            Self::Set(rule) => Some(rule),
            Self::Clear => None,
        }
    }
}

/// Resolve the effective snapshot lifetime in milliseconds for a newly created snapshot.
///
/// Precedence: explicit per-snapshot `expiration` -> `keepLastSnapshots.expiration` ->
/// sandbox default `snapshotExpiration`.
#[must_use]
pub const fn effective_snapshot_expiration(
    request_expiration_ms: Option<u64>,
    keep_last: Option<KeepLastSnapshots>,
    sandbox_expiration_ms: Option<u64>,
) -> Option<u64> {
    if request_expiration_ms.is_some() {
        return request_expiration_ms;
    }
    if let Some(rule) = keep_last {
        if rule.expiration.is_some() {
            return rule.expiration;
        }
    }
    sandbox_expiration_ms
}

/// Compute a snapshot expiration timestamp from its creation time and lifetime in ms.
///
/// `None` or `Some(0)` means the snapshot does not expire.
#[must_use]
pub const fn snapshot_expires_at(
    created_at_unix_ms: u64,
    expiration_ms: Option<u64>,
) -> Option<u64> {
    match expiration_ms {
        Some(ms) if ms > 0 => Some(created_at_unix_ms.saturating_add(ms)),
        _ => None,
    }
}

/// Return whether `snapshot` has expired at `now_unix_ms`.
#[must_use]
pub const fn snapshot_is_expired(snapshot: &SnapshotInfo, now_unix_ms: u64) -> bool {
    match snapshot.expires_at_unix_ms {
        Some(expires_at) => now_unix_ms >= expires_at,
        None => false,
    }
}

/// Return snapshot IDs belonging to `sandbox_id` that fall outside the newest `count` snapshots,
/// ordered by `(created_at_unix_ms, id)` descending.
#[must_use]
pub fn excess_snapshot_ids<'a>(
    snapshots: impl IntoIterator<Item = &'a SnapshotInfo>,
    sandbox_id: SandboxId,
    count: usize,
) -> Vec<SnapshotId> {
    let mut owned: Vec<(u64, SnapshotId)> = snapshots
        .into_iter()
        .filter(|snapshot| snapshot.sandbox_id == sandbox_id)
        .map(|snapshot| (snapshot.created_at_unix_ms, snapshot.id))
        .collect();
    if owned.len() <= count {
        return Vec::new();
    }
    owned.sort_unstable_by(|left, right| right.cmp(left));
    owned.into_iter().skip(count).map(|(_, id)| id).collect()
}

/// Return snapshot IDs belonging to `sandbox_id` that should be deleted to satisfy `rule`.
///
/// Retains the newest `rule.count` snapshots ordered by `(created_at_unix_ms, id)` descending.
/// Returns an empty vector when `rule.delete_evicted` is `false`.
#[must_use]
pub fn evicted_snapshot_ids<'a>(
    snapshots: impl IntoIterator<Item = &'a SnapshotInfo>,
    sandbox_id: SandboxId,
    rule: KeepLastSnapshots,
) -> Vec<SnapshotId> {
    if !rule.delete_evicted {
        return Vec::new();
    }
    excess_snapshot_ids(snapshots, sandbox_id, rule.count)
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
    /// Optional snapshot lifetime override in milliseconds (`0` = never expire; `None` inherits source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_expiration_ms: Option<u64>,
    /// Optional snapshot retention policy override (`None` inherits source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_last_snapshots: Option<KeepLastSnapshots>,
    /// Environment overrides merged onto the source sandbox's default environment.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// Maximum number of sandbox-level default environment entries accepted on `create` or `fork`.
pub const MAX_SANDBOX_DEFAULT_ENV_ENTRIES: usize = 256;

/// Maximum combined UTF-8 byte length of keys and values in sandbox-level default environment.
pub const MAX_SANDBOX_DEFAULT_ENV_BYTES: usize = 64 * 1024;

/// Validate sandbox-level default environment entries supplied at `create` or `fork` time.
///
/// Rejects empty keys, keys containing `=` or NUL (`\0`), values containing NUL (`\0`),
/// maps exceeding [`MAX_SANDBOX_DEFAULT_ENV_ENTRIES`], and maps whose combined key + value
/// UTF-8 byte length exceeds [`MAX_SANDBOX_DEFAULT_ENV_BYTES`].
pub fn validate_default_env(env: &BTreeMap<String, String>) -> SandboxResult<()> {
    if env.len() > MAX_SANDBOX_DEFAULT_ENV_ENTRIES {
        return Err(SandboxError::invalid_request(format!(
            "sandbox env exceeds maximum of {MAX_SANDBOX_DEFAULT_ENV_ENTRIES} entries"
        )));
    }
    let mut total_bytes = 0usize;
    for (key, value) in env {
        if key.is_empty() {
            return Err(SandboxError::invalid_request(
                "sandbox env key must not be empty",
            ));
        }
        if key.contains('=') || key.contains('\0') {
            return Err(SandboxError::invalid_request(format!(
                "sandbox env key {key:?} must not contain '=' or NUL"
            )));
        }
        if value.contains('\0') {
            return Err(SandboxError::invalid_request(format!(
                "sandbox env value for {key:?} must not contain NUL"
            )));
        }
        total_bytes = total_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        if total_bytes > MAX_SANDBOX_DEFAULT_ENV_BYTES {
            return Err(SandboxError::invalid_request(format!(
                "sandbox env exceeds maximum combined size of {MAX_SANDBOX_DEFAULT_ENV_BYTES} bytes"
            )));
        }
    }
    Ok(())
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
    /// Default lifetime in milliseconds for snapshots taken from this sandbox (`0` = never expire).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_expiration_ms: Option<u64>,
    /// Optional retention policy limiting how many snapshots are kept for this sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_last_snapshots: Option<KeepLastSnapshots>,
    /// Environment values to seed into the runtime.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Product-neutral labels for operator tooling.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Optional outbound network policy applied when the sandbox is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<NetworkPolicy>,
    /// Opt-in host directory mounts attached into the guest filesystem.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_mounts: Vec<HostMountSpec>,
}

/// Opt-in host directory mount attached into a sandbox guest filesystem.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostMountSpec {
    /// Canonicalized absolute host directory path to share into the guest.
    pub host_path: String,
    /// Normalized absolute POSIX mountpoint path inside the guest.
    pub guest_path: String,
    /// Whether the guest sees a read-only mount (`true` by default).
    #[serde(default = "default_read_only_true")]
    pub read_only: bool,
}

const fn default_read_only_true() -> bool {
    true
}

/// Sensitive guest system directories that host directory mounts must never target.
pub const FORBIDDEN_MOUNT_GUEST_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/etc", "/run", "/bin", "/sbin", "/usr", "/lib", "/lib64",
];

/// Validate and normalize a guest mountpoint path for an opt-in host directory mount.
///
/// Requires a normalized absolute POSIX path with no trailing slash, no `..` or `.`
/// components, no duplicate slashes, and no NUL bytes, and refuses `/` as well as
/// sensitive system directories (`/proc`, `/sys`, `/dev`, `/etc`, `/run`, `/bin`,
/// `/sbin`, `/usr`, `/lib`, `/lib64` and anything underneath them).
pub fn validate_host_mount_guest_path(guest_path: &str) -> SandboxResult<String> {
    if guest_path.is_empty() {
        return Err(SandboxError::invalid_request(
            "mount guestPath must not be empty",
        ));
    }
    if guest_path.contains('\0') {
        return Err(SandboxError::invalid_request(
            "mount guestPath must not contain NUL",
        ));
    }
    if !guest_path.starts_with('/') {
        return Err(SandboxError::invalid_request(format!(
            "mount guestPath {guest_path:?} must be an absolute POSIX path"
        )));
    }
    if guest_path == "/" {
        return Err(SandboxError::invalid_request(
            "mount guestPath must not be '/'",
        ));
    }
    let normalized = guest_path.trim_end_matches('/');
    if normalized.is_empty() {
        return Err(SandboxError::invalid_request(
            "mount guestPath must not be '/'",
        ));
    }
    if normalized.contains("//") {
        return Err(SandboxError::invalid_request(format!(
            "mount guestPath {guest_path:?} must not contain duplicate slashes"
        )));
    }
    if normalized.contains('\\') {
        return Err(SandboxError::invalid_request(format!(
            "mount guestPath {guest_path:?} must use POSIX '/' separators"
        )));
    }
    for segment in normalized[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SandboxError::invalid_request(format!(
                "mount guestPath {guest_path:?} must not contain '.' or '..' segments"
            )));
        }
    }
    for forbidden in FORBIDDEN_MOUNT_GUEST_PREFIXES {
        if normalized == *forbidden
            || normalized
                .strip_prefix(forbidden)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(SandboxError::invalid_request(format!(
                "mount guestPath {guest_path:?} targets reserved system directory {forbidden}"
            )));
        }
    }
    Ok(normalized.to_string())
}

/// Validate and canonicalize one [`HostMountSpec`].
///
/// Canonicalizes `host_path`, verifies it is an existing directory, refuses the
/// host filesystem root (`/` or Windows drive root), and validates `guest_path`.
pub fn validate_host_mount_spec(spec: &HostMountSpec) -> SandboxResult<HostMountSpec> {
    if spec.host_path.trim().is_empty() {
        return Err(SandboxError::invalid_request(
            "mount hostPath must not be empty",
        ));
    }
    if spec.host_path.contains('\0') {
        return Err(SandboxError::invalid_request(
            "mount hostPath must not contain NUL",
        ));
    }
    let canonical_host = std::fs::canonicalize(&spec.host_path).map_err(|error| {
        SandboxError::invalid_request(format!(
            "mount hostPath {:?} could not be resolved: {error}",
            spec.host_path
        ))
    })?;
    if !canonical_host.is_dir() {
        return Err(SandboxError::invalid_request(format!(
            "mount hostPath {:?} must be an existing directory",
            spec.host_path
        )));
    }
    if canonical_host.parent().is_none() {
        return Err(SandboxError::invalid_request(format!(
            "mount hostPath {:?} must not be the host root directory",
            spec.host_path
        )));
    }
    let host_path = canonical_host
        .to_str()
        .ok_or_else(|| {
            SandboxError::invalid_request(format!(
                "mount hostPath {:?} is not valid UTF-8",
                canonical_host.display()
            ))
        })?
        .to_string();
    let guest_path = validate_host_mount_guest_path(&spec.guest_path)?;
    Ok(HostMountSpec {
        host_path,
        guest_path,
        read_only: spec.read_only,
    })
}

/// Validate a slice of [`HostMountSpec`]s for one sandbox, rejecting duplicate
/// or overlapping (nested parent/child) `guest_path` mountpoints.
pub fn validate_host_mount_specs(specs: &[HostMountSpec]) -> SandboxResult<Vec<HostMountSpec>> {
    let mut validated = Vec::with_capacity(specs.len());
    for spec in specs {
        validated.push(validate_host_mount_spec(spec)?);
    }
    check_host_mount_overlaps(&validated)?;
    Ok(validated)
}

/// Re-validate already-canonicalized persisted [`HostMountSpec`]s on sandbox resume,
/// refusing any mount whose `host_path` (or ancestor) has been replaced by a symlink
/// redirecting to a different canonical location.
///
/// Unlike [`validate_host_mount_specs`], this never recanonicalizes a persisted
/// `host_path` into a new accepted path after checking it: it validates every stored
/// path in-place against its exact persisted canonical path and checks overlap
/// invariants directly on the verified specs.
pub fn revalidate_persisted_host_mount_specs(
    specs: &[HostMountSpec],
) -> SandboxResult<Vec<HostMountSpec>> {
    let mut validated = Vec::with_capacity(specs.len());
    for spec in specs {
        if spec.host_path.trim().is_empty() {
            return Err(SandboxError::invalid_request(
                "mount hostPath must not be empty",
            ));
        }
        if spec.host_path.contains('\0') {
            return Err(SandboxError::invalid_request(
                "mount hostPath must not contain NUL",
            ));
        }
        let stored = Path::new(&spec.host_path);
        if !stored.is_absolute() {
            return Err(SandboxError::invalid_request(format!(
                "persisted mount hostPath {:?} must be an absolute path",
                spec.host_path
            )));
        }
        if stored.parent().is_none() {
            return Err(SandboxError::invalid_request(format!(
                "mount hostPath {:?} must not be the host root directory",
                spec.host_path
            )));
        }
        let meta = std::fs::symlink_metadata(stored).map_err(|error| {
            SandboxError::invalid_request(format!(
                "persisted mount hostPath {:?} could not be inspected on resume: {error}",
                spec.host_path
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(SandboxError::invalid_request(format!(
                "persisted mount hostPath {:?} is no longer a non-symlink directory",
                spec.host_path
            )));
        }
        let canonical = std::fs::canonicalize(stored).map_err(|error| {
            SandboxError::invalid_request(format!(
                "persisted mount hostPath {:?} could not be resolved on resume: {error}",
                spec.host_path
            ))
        })?;
        if canonical != stored {
            return Err(SandboxError::invalid_request(format!(
                "persisted mount hostPath {:?} changed canonical target on resume (refusing symlink redirection)",
                spec.host_path
            )));
        }
        let guest_path = validate_host_mount_guest_path(&spec.guest_path)?;
        validated.push(HostMountSpec {
            host_path: spec.host_path.clone(),
            guest_path,
            read_only: spec.read_only,
        });
    }
    check_host_mount_overlaps(&validated)?;
    Ok(validated)
}

fn check_host_mount_overlaps(validated: &[HostMountSpec]) -> SandboxResult<()> {
    for (idx, left) in validated.iter().enumerate() {
        for right in &validated[idx + 1..] {
            if guest_paths_overlap(&left.guest_path, &right.guest_path) {
                return Err(SandboxError::invalid_request(format!(
                    "mount guestPath {:?} overlaps with {:?}",
                    right.guest_path, left.guest_path
                )));
            }
            // Reject overlapping host paths whenever either mount is writable so an
            // untrusted guest cannot replace a nested mount source with a symlink
            // through a parent writable share across stop/resume.
            if (!left.read_only || !right.read_only)
                && host_paths_overlap(Path::new(&left.host_path), Path::new(&right.host_path))
            {
                return Err(SandboxError::invalid_request(format!(
                    "mount hostPath {:?} overlaps with writable mount {:?}",
                    right.host_path, left.host_path
                )));
            }
        }
    }
    Ok(())
}

/// Reject any host-path overlap between `candidate` mounts and `existing` mounts
/// from another sandbox whenever either mount is writable, preventing a guest with
/// a writable parent directory share from replacing another sandbox's nested mount
/// source with a symlink.
pub fn check_cross_sandbox_host_mount_overlaps(
    candidate: &[HostMountSpec],
    existing: &[HostMountSpec],
) -> SandboxResult<()> {
    for left in candidate {
        for right in existing {
            if (!left.read_only || !right.read_only)
                && host_paths_overlap(Path::new(&left.host_path), Path::new(&right.host_path))
            {
                return Err(SandboxError::conflict(format!(
                    "mount hostPath {:?} overlaps with writable mount {:?} on another sandbox",
                    left.host_path, right.host_path
                )));
            }
        }
    }
    Ok(())
}

/// Reject any host mount that overlaps with a protected host runtime/state directory
/// (such as the daemon's sandbox `root_dir`, cache root, or images directory) so a guest
/// can never mount daemon-owned VM disks, manifests, CA keys, or runner logs.
pub fn reject_host_mounts_overlapping_paths(
    mounts: &[HostMountSpec],
    protected_paths: &[&Path],
) -> SandboxResult<()> {
    for mount in mounts {
        let mount_path = Path::new(&mount.host_path);
        for protected in protected_paths {
            if protected.as_os_str().is_empty() {
                continue;
            }
            let resolved_protected =
                std::fs::canonicalize(protected).unwrap_or_else(|_| protected.to_path_buf());
            if host_paths_overlap(mount_path, &resolved_protected) {
                return Err(SandboxError::invalid_request(format!(
                    "mount hostPath {:?} overlaps with protected guest-sandbox runtime directory {:?}",
                    mount.host_path,
                    resolved_protected.display()
                )));
            }
        }
    }
    Ok(())
}

fn host_paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

/// Return `true` when two normalized absolute POSIX paths are equal or one is an ancestor of the other.
#[must_use]
pub fn guest_paths_overlap(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('/');
    let b = b.trim_end_matches('/');
    if a == b {
        return true;
    }
    if a.is_empty() || b.is_empty() {
        return true;
    }
    a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
}

/// Sandbox status response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxInfo {
    /// Sandbox identifier.
    pub id: SandboxId,
    /// Active or most recent runtime session identifier for this sandbox.
    #[serde(default)]
    pub current_session_id: SessionId,
    /// Timestamp when `current_session_id` started, in Unix milliseconds.
    #[serde(default)]
    pub current_session_created_at_unix_ms: u64,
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
    /// Default lifetime in milliseconds for snapshots taken from this sandbox (`0` = never expire).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_expiration_ms: Option<u64>,
    /// Optional retention policy limiting how many snapshots are kept for this sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_last_snapshots: Option<KeepLastSnapshots>,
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

/// Largest timeout accepted by `update_sandbox`, in milliseconds (seven days).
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
    /// Default lifetime in milliseconds for future snapshots (`0` = never expire), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_expiration_ms: Option<u64>,
    /// Retention policy update for this sandbox (`Set` or `Clear`), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_last_snapshots: Option<KeepLastSnapshotsUpdate>,
}

impl UpdateSandboxRequest {
    /// True when no field on the update request is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_none()
            && self.timeout_ms.is_none()
            && self.network_policy.is_none()
            && self.snapshot_expiration_ms.is_none()
            && self.keep_last_snapshots.is_none()
    }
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
    /// Optional lifetime override in milliseconds (`0` = never expire; `None` inherits sandbox default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration_ms: Option<u64>,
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
    /// Runtime session from which the snapshot was captured, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_session_id: Option<SessionId>,
    /// Name of the owning sandbox when the snapshot was taken, kept after the sandbox is deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sandbox_name: Option<String>,
    /// Current lifecycle status.
    pub status: SnapshotStatus,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_unix_ms: u64,
    /// Expiration timestamp in Unix milliseconds, when the snapshot expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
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
            snapshot_expiration_ms: None,
            keep_last_snapshots: None,
            env: BTreeMap::new(),
            labels: BTreeMap::new(),
            network_policy: None,
            local_mounts: Vec::new(),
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

    #[test]
    fn validates_host_mount_specs_and_rejects_system_root_or_overlapping_paths() {
        let root = tempfile::tempdir().unwrap();
        let dir_a = root.path().join("a");
        let dir_b = root.path().join("b");
        let file_a = root.path().join("file.txt");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::write(&file_a, b"hi").unwrap();

        let valid = validate_host_mount_specs(&[
            HostMountSpec {
                host_path: dir_a.display().to_string(),
                guest_path: "/mnt/a/".to_string(),
                read_only: true,
            },
            HostMountSpec {
                host_path: dir_b.display().to_string(),
                guest_path: "/mnt/b".to_string(),
                read_only: false,
            },
        ])
        .unwrap();
        assert_eq!(valid.len(), 2);
        assert_eq!(valid[0].guest_path, "/mnt/a");
        assert!(valid[0].read_only);
        assert_eq!(valid[1].guest_path, "/mnt/b");
        assert!(!valid[1].read_only);

        // Reject root host path.
        assert!(validate_host_mount_spec(&HostMountSpec {
            host_path: "/".to_string(),
            guest_path: "/mnt/root".to_string(),
            read_only: true,
        })
        .is_err());

        // Reject regular file as host path.
        assert!(validate_host_mount_spec(&HostMountSpec {
            host_path: file_a.display().to_string(),
            guest_path: "/mnt/file".to_string(),
            read_only: true,
        })
        .is_err());

        // Reject sensitive guest paths.
        for bad_guest in [
            "/",
            "/etc",
            "/etc/foo",
            "/proc/1",
            "/usr/bin",
            "/mnt/../etc",
        ] {
            assert!(
                validate_host_mount_spec(&HostMountSpec {
                    host_path: dir_a.display().to_string(),
                    guest_path: bad_guest.to_string(),
                    read_only: true,
                })
                .is_err(),
                "expected rejection for guest_path={bad_guest}"
            );
        }

        // Reject duplicate and nested overlapping guest paths.
        assert!(validate_host_mount_specs(&[
            HostMountSpec {
                host_path: dir_a.display().to_string(),
                guest_path: "/mnt/data".to_string(),
                read_only: true,
            },
            HostMountSpec {
                host_path: dir_b.display().to_string(),
                guest_path: "/mnt/data".to_string(),
                read_only: true,
            },
        ])
        .is_err());
        assert!(validate_host_mount_specs(&[
            HostMountSpec {
                host_path: dir_a.display().to_string(),
                guest_path: "/mnt/data".to_string(),
                read_only: true,
            },
            HostMountSpec {
                host_path: dir_b.display().to_string(),
                guest_path: "/mnt/data/sub".to_string(),
                read_only: true,
            },
        ])
        .is_err());
    }

    #[test]
    fn revalidates_persisted_host_mounts_and_rejects_cross_sandbox_writable_overlaps() {
        let dir = tempfile::tempdir().unwrap();
        let dir_a = dir.path().join("a");
        let dir_b = dir.path().join("b");
        let child = dir_a.join("nested");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let canonical_parent = std::fs::canonicalize(&dir_a).unwrap().display().to_string();
        let canonical_child = std::fs::canonicalize(&child).unwrap().display().to_string();

        // Cross-sandbox overlap rejects writable parent + nested child, while allowing read-only overlaps.
        assert!(check_cross_sandbox_host_mount_overlaps(
            &[HostMountSpec {
                host_path: canonical_child.clone(),
                guest_path: "/mnt/child".to_string(),
                read_only: true,
            }],
            &[HostMountSpec {
                host_path: canonical_parent.clone(),
                guest_path: "/mnt/parent".to_string(),
                read_only: false,
            }],
        )
        .is_err());
        assert!(check_cross_sandbox_host_mount_overlaps(
            &[HostMountSpec {
                host_path: canonical_child.clone(),
                guest_path: "/mnt/child".to_string(),
                read_only: true,
            }],
            &[HostMountSpec {
                host_path: canonical_parent,
                guest_path: "/mnt/parent".to_string(),
                read_only: true,
            }],
        )
        .is_ok());

        // Revalidation preserves exact persisted canonical path and rejects symlink replacement.
        let revalidated = revalidate_persisted_host_mount_specs(&[HostMountSpec {
            host_path: canonical_child.clone(),
            guest_path: "/mnt/child".to_string(),
            read_only: true,
        }])
        .unwrap();
        assert_eq!(revalidated[0].host_path, canonical_child);
        #[cfg(unix)]
        {
            std::fs::remove_dir(&child).unwrap();
            std::os::unix::fs::symlink(&dir_b, &child).unwrap();
            assert!(revalidate_persisted_host_mount_specs(&[HostMountSpec {
                host_path: canonical_child,
                guest_path: "/mnt/child".to_string(),
                read_only: true,
            }])
            .is_err());
        }
    }

    #[test]
    fn session_id_round_trips_and_rejects_bare_uuids_or_names() {
        let session_id = SessionId::new();
        let formatted = session_id.to_string();
        assert!(formatted.starts_with(SESSION_ID_PREFIX));
        assert_eq!(formatted.len(), SESSION_ID_PREFIX.len() + 32);
        assert_eq!(formatted.parse::<SessionId>().unwrap(), session_id);

        let serialized = serde_json::to_string(&session_id).unwrap();
        assert_eq!(serialized, format!("\"{formatted}\""));
        assert_eq!(
            serde_json::from_str::<SessionId>(&serialized).unwrap(),
            session_id
        );

        let sandbox_id = SandboxId::new();
        let legacy = SessionId::from_legacy_sandbox_id(sandbox_id);
        assert_eq!(legacy, SessionId::from_legacy_sandbox_id(sandbox_id));
        assert!(legacy.to_string().starts_with(SESSION_ID_PREFIX));

        for invalid in [
            "",
            "se_",
            "se_1234",
            &sandbox_id.to_string(),
            "my-sandbox",
            &format!(
                "se_{}",
                sandbox_id.to_string().replace('-', "").to_uppercase()
            ),
            &format!("sbx_{}", sandbox_id.to_string().replace('-', "")),
        ] {
            assert!(
                invalid.parse::<SessionId>().is_err(),
                "expected invalid SessionId to fail: {invalid}"
            );
        }
    }

    #[test]
    fn validate_default_env_checks_keys_values_and_bounds() {
        let valid = BTreeMap::from([
            ("APP_ENV".to_string(), "local".to_string()),
            ("EMPTY_VAL".to_string(), String::new()),
            ("CONTAINS_EQUALS".to_string(), "a=b=c".to_string()),
        ]);
        assert!(validate_default_env(&valid).is_ok());

        for (label, map) in [
            (
                "empty key",
                BTreeMap::from([(String::new(), "v".to_string())]),
            ),
            (
                "equals in key",
                BTreeMap::from([("A=B".to_string(), "v".to_string())]),
            ),
            (
                "nul in key",
                BTreeMap::from([("A\0B".to_string(), "v".to_string())]),
            ),
            (
                "nul in value",
                BTreeMap::from([("A".to_string(), "val\0ue".to_string())]),
            ),
        ] {
            let err = validate_default_env(&map).unwrap_err();
            assert_eq!(
                err.code(),
                crate::SandboxErrorCode::InvalidRequest,
                "{label}"
            );
        }

        let too_many: BTreeMap<String, String> = (0..=MAX_SANDBOX_DEFAULT_ENV_ENTRIES)
            .map(|i| (format!("K{i}"), "v".to_string()))
            .collect();
        assert_eq!(
            validate_default_env(&too_many).unwrap_err().code(),
            crate::SandboxErrorCode::InvalidRequest
        );

        let too_large =
            BTreeMap::from([("BIG".to_string(), "x".repeat(MAX_SANDBOX_DEFAULT_ENV_BYTES))]);
        assert_eq!(
            validate_default_env(&too_large).unwrap_err().code(),
            crate::SandboxErrorCode::InvalidRequest
        );
    }
}
