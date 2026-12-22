//! Disk lifecycle seam for managed sandboxes.

use crate::runtime::host::rename_atomic;
use crate::runtime::process::host_process_definitely_dead;
use crate::{
    normalize_host_pattern, validate_default_env, CreateSandboxRouteRequest, HostMountSpec,
    HostRule, NetworkPolicy, NetworkPolicyMode, SandboxError, SandboxId, SandboxInfo,
    SandboxResult, SandboxStatus, SetNetworkPolicyRequest, SnapshotId, SnapshotInfo, SubnetPolicy,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
#[cfg(any(target_os = "macos", test))]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::process::Stdio;
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

/// Filename of the per-sandbox or per-snapshot root disk image.
pub const DISK_IMAGE_FILE: &str = "disk.img";
const OWNER_FILE: &str = "owner.json";
const SANDBOX_RECORD_FILE: &str = "sandbox.json";
const SNAPSHOT_RECORD_FILE: &str = "snapshot.json";
const SNAPSHOTS_DIR_NAME: &str = "snapshots";
const SNAPSHOT_STAGING_PREFIX: &str = ".staging-";
const FORK_STAGING_PREFIX: &str = ".fork-staging-";
const ROOT_LOCK_FILE: &str = ".lock";

/// Runtime launch progress persisted with a sandbox record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchState {
    /// No hypervisor process has been started yet for this incarnation.
    NotLaunched,
    /// A hypervisor process launch is in flight and its PID is not yet durable.
    Launching,
    /// A hypervisor process with `pid` was launched and recorded on disk.
    Launched {
        /// Host process identifier of the launched VM.
        pid: u32,
    },
    /// The VM process was cleanly stopped.
    Stopped,
}

/// Persisted sandbox record stored as `sandbox.json` next to the disk image.
///
/// Records written before `launch_state` existed decode through the legacy
/// `runtime_pid` field; see [`SandboxRecordWire`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SandboxRecord {
    /// Public sandbox metadata and lifecycle status.
    pub info: SandboxInfo,
    /// Runtime profile name selected when creating the sandbox.
    pub runtime: String,
    /// Configured timeout duration in milliseconds, if any.
    pub timeout_ms: Option<u64>,
    /// Route requests to restore when the sandbox resumes.
    pub routes: Vec<CreateSandboxRouteRequest>,
    /// Persisted launch state used to prove process absence across restarts.
    pub launch_state: LaunchState,
    /// Persisted non-secret network policy (or reapply marker).
    pub network_policy: PersistedNetworkPolicy,
    /// Opt-in host directory mounts to re-attach when a stopped disk-persistent sandbox resumes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_mounts: Vec<HostMountSpec>,
    /// Bounded history of retired sessions for stale-session `sandbox_stopped` fencing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_sessions: Vec<crate::RetiredSessionInfo>,
    /// Sandbox-level default environment values seeded on `create` / `fork`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub default_env: BTreeMap<String, String>,
}

/// Non-secret network policy a sandbox must restore after a daemon restart.
///
/// Records written by earlier builds stored the request shape with `mode`, so
/// deserialization also accepts that legacy object; see [`legacy_persisted_policy`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersistedNetworkPolicy {
    /// The sandbox ran with unrestricted egress.
    #[default]
    Unrestricted,
    /// The sandbox policy carries no credential, so it can be restored as-is.
    NonSecret {
        /// Policy document without any secret header value.
        policy: NetworkPolicy,
        /// Optional authority lease expiry in Unix milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_unix_ms: Option<u64>,
    },
    /// The sandbox policy carried credentials that are never written to disk.
    RequiresSecretReapply,
}

impl<'de> Deserialize<'de> for PersistedNetworkPolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let value = serde_json::Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| D::Error::custom("persisted network policy must be a JSON object"))?;
        if object.contains_key("kind") {
            let tagged: TaggedPersistedNetworkPolicy =
                serde_json::from_value(value).map_err(D::Error::custom)?;
            return Ok(tagged.into());
        }
        if !object.contains_key("mode") {
            return Err(D::Error::custom(
                "persisted network policy must carry `kind` or a legacy `mode`",
            ));
        }
        let legacy: SetNetworkPolicyRequest =
            serde_json::from_value(value).map_err(D::Error::custom)?;
        legacy_persisted_policy(legacy).map_err(D::Error::custom)
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TaggedPersistedNetworkPolicy {
    Unrestricted,
    NonSecret {
        policy: NetworkPolicy,
        #[serde(default)]
        expires_at_unix_ms: Option<u64>,
    },
    RequiresSecretReapply,
}

impl From<TaggedPersistedNetworkPolicy> for PersistedNetworkPolicy {
    fn from(tagged: TaggedPersistedNetworkPolicy) -> Self {
        match tagged {
            TaggedPersistedNetworkPolicy::Unrestricted => Self::Unrestricted,
            TaggedPersistedNetworkPolicy::NonSecret {
                policy,
                expires_at_unix_ms,
            } => {
                let expires_at_unix_ms = if crate::runtime::policy::policy_grants_outbound(&policy)
                {
                    expires_at_unix_ms
                } else {
                    None
                };
                Self::NonSecret {
                    policy,
                    expires_at_unix_ms,
                }
            }
            TaggedPersistedNetworkPolicy::RequiresSecretReapply => Self::RequiresSecretReapply,
        }
    }
}

/// Convert a legacy request-shaped record into the tagged policy form.
///
/// Legacy records never persisted rule documents, so anything carrying demand flags or credentials
/// has to be reapplied before the sandbox regains egress.
fn legacy_persisted_policy(
    legacy: SetNetworkPolicyRequest,
) -> SandboxResult<PersistedNetworkPolicy> {
    let expires_at_unix_ms = legacy.expires_at_unix_ms;
    if let Some(policy) = legacy.policy {
        policy.validate()?;
        if policy.has_secrets() {
            return Ok(PersistedNetworkPolicy::RequiresSecretReapply);
        }
        let expires_at_unix_ms = if crate::runtime::policy::policy_grants_outbound(&policy) {
            expires_at_unix_ms
        } else {
            None
        };
        if policy.mode == NetworkPolicyMode::AllowAll
            && policy.subnets.is_empty()
            && expires_at_unix_ms.is_none()
        {
            return Ok(PersistedNetworkPolicy::Unrestricted);
        }
        return Ok(PersistedNetworkPolicy::NonSecret {
            policy,
            expires_at_unix_ms,
        });
    }
    if !legacy.demands.is_empty() {
        return Ok(PersistedNetworkPolicy::RequiresSecretReapply);
    }
    match legacy.mode {
        NetworkPolicyMode::AllowAll => {
            reject_legacy_hosts(legacy.mode, &legacy.allowed_hosts)?;
            if let Some(expires_at_unix_ms) = expires_at_unix_ms {
                return Ok(PersistedNetworkPolicy::NonSecret {
                    policy: NetworkPolicy {
                        mode: NetworkPolicyMode::AllowAll,
                        rules: Vec::new(),
                        subnets: SubnetPolicy::default(),
                    },
                    expires_at_unix_ms: Some(expires_at_unix_ms),
                });
            }
            Ok(PersistedNetworkPolicy::Unrestricted)
        }
        NetworkPolicyMode::DenyAll => {
            reject_legacy_hosts(legacy.mode, &legacy.allowed_hosts)?;
            Ok(PersistedNetworkPolicy::NonSecret {
                policy: NetworkPolicy {
                    mode: NetworkPolicyMode::DenyAll,
                    rules: Vec::new(),
                    subnets: SubnetPolicy::default(),
                },
                expires_at_unix_ms: None,
            })
        }
        NetworkPolicyMode::AllowList => {
            let mut hosts = legacy
                .allowed_hosts
                .iter()
                .map(|host| normalize_host_pattern(host))
                .collect::<SandboxResult<Vec<_>>>()?;
            hosts.sort();
            hosts.dedup();
            let policy = NetworkPolicy {
                mode: NetworkPolicyMode::AllowList,
                rules: hosts
                    .into_iter()
                    .map(|host| HostRule {
                        host,
                        rules: Vec::new(),
                    })
                    .collect(),
                subnets: SubnetPolicy::default(),
            };
            policy.validate()?;
            Ok(PersistedNetworkPolicy::NonSecret {
                policy,
                expires_at_unix_ms,
            })
        }
    }
}

/// Reject a legacy record whose uniform mode cannot explain the hosts it stored.
fn reject_legacy_hosts(mode: NetworkPolicyMode, allowed_hosts: &[String]) -> SandboxResult<()> {
    if allowed_hosts.is_empty() {
        return Ok(());
    }
    Err(SandboxError::invalid_request(format!(
        "legacy persisted {mode:?} network policy cannot carry allowed hosts"
    )))
}

#[derive(Deserialize)]
struct SandboxRecordWire {
    info: serde_json::Value,
    runtime: String,
    timeout_ms: Option<u64>,
    routes: Vec<CreateSandboxRouteRequest>,
    #[serde(default)]
    launch_state: Option<LaunchState>,
    #[serde(default)]
    runtime_pid: Option<u32>,
    #[serde(default)]
    network_policy: Option<PersistedNetworkPolicy>,
    #[serde(default)]
    local_mounts: Vec<HostMountSpec>,
    #[serde(default)]
    retired_sessions: Vec<crate::RetiredSessionInfo>,
    #[serde(default)]
    default_env: BTreeMap<String, String>,
}

impl<'de> Deserialize<'de> for SandboxRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = SandboxRecordWire::deserialize(deserializer)?;
        validate_default_env(&wire.default_env).map_err(serde::de::Error::custom)?;
        let had_session_id = wire.info.get("current_session_id").is_some();
        let mut info: SandboxInfo =
            serde_json::from_value(wire.info).map_err(serde::de::Error::custom)?;
        if !had_session_id {
            info.current_session_id = crate::SessionId::from_legacy_sandbox_id(info.id);
        }
        if info.current_session_created_at_unix_ms == 0 {
            info.current_session_created_at_unix_ms = info.created_at_unix_ms;
        }
        let launch_state = wire
            .launch_state
            .unwrap_or_else(|| legacy_launch_state(info.status, wire.runtime_pid));
        let mut retired_sessions = wire.retired_sessions;
        if retired_sessions.len() > crate::MAX_RETIRED_SESSIONS {
            let excess = retired_sessions.len() - crate::MAX_RETIRED_SESSIONS;
            retired_sessions.drain(0..excess);
        }
        Ok(Self {
            info,
            runtime: wire.runtime,
            timeout_ms: wire.timeout_ms,
            routes: wire.routes,
            launch_state,
            network_policy: wire.network_policy.unwrap_or_default(),
            local_mounts: wire.local_mounts,
            retired_sessions,
            default_env: wire.default_env,
        })
    }
}

/// Infers the launch state of a record written before `launch_state` existed.
///
/// A recorded PID always means a process may still run, so it wins. Without a PID,
/// any status that could still have a process in flight stays `Launching`, which
/// blocks recovery rather than assuming nothing was launched.
fn legacy_launch_state(status: SandboxStatus, runtime_pid: Option<u32>) -> LaunchState {
    match (runtime_pid, status) {
        (Some(pid), _) => LaunchState::Launched { pid },
        (None, SandboxStatus::Created) => LaunchState::NotLaunched,
        (None, SandboxStatus::Stopped) => LaunchState::Stopped,
        (
            None,
            SandboxStatus::Starting
            | SandboxStatus::Running
            | SandboxStatus::Stopping
            | SandboxStatus::Failed,
        ) => LaunchState::Launching,
    }
}

/// Daemon process that owns a sandbox directory, stored as `owner.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct OwnerRecord {
    pid: u32,
}

/// Disk state allocated for a sandbox runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiskHandle {
    /// Sandbox that owns this directory.
    pub sandbox_id: SandboxId,
    /// Validated per-sandbox directory path.
    pub path: SandboxDiskPath,
}

impl DiskHandle {
    /// Return the path to the sandbox's root disk image (`disk.img`).
    #[must_use]
    pub fn disk_image_path(&self) -> PathBuf {
        self.path.as_path().join(DISK_IMAGE_FILE)
    }
}

/// Validated sandbox disk directory path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxDiskPath(PathBuf);

impl SandboxDiskPath {
    /// Construct and validate a sandbox directory path underneath `root_dir`.
    pub fn new(root_dir: &Path, sandbox_dir_name: &str) -> SandboxResult<Self> {
        let path = root_dir.join(sandbox_dir_name);
        if !path.starts_with(root_dir) {
            return Err(SandboxError::invalid_request(
                "sandbox disk path must stay inside root_dir",
            ));
        }
        if !path.is_absolute() {
            return Err(SandboxError::invalid_request(
                "sandbox disk path must be absolute",
            ));
        }

        #[cfg(unix)]
        if path.as_os_str().as_bytes().contains(&0) {
            return Err(SandboxError::invalid_request(
                "sandbox disk path must not contain null bytes",
            ));
        }

        Ok(Self(path))
    }

    /// Return the underlying filesystem path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

/// Fakeable disk lifecycle boundary.
///
/// Record methods default to an explicit error on writes and an empty read so
/// fakes that do not persist records stay valid.
pub trait DiskManager: Send + Sync {
    /// Resolve the source disk image for a new sandbox (base image or snapshot).
    fn source_image_path(
        &self,
        snapshot_id: Option<SnapshotId>,
        base_image_path: &Path,
    ) -> SandboxResult<PathBuf>;

    /// Create a fresh directory for `sandbox_id`. Fails if it already exists.
    fn prepare(&self, sandbox_id: SandboxId) -> SandboxResult<DiskHandle>;

    /// Atomically stage a forked sandbox directory (`disk.img` + `owner.json` +
    /// `sandbox.json`) inside `.fork-staging-<uuid>/` and rename it into place.
    ///
    /// Default implementation prepares a fresh directory and copies `source_disk/disk.img`
    /// if present (sufficient for in-memory/fake disk managers in tests).
    fn prepare_fork(
        &self,
        source: &DiskHandle,
        fork_id: SandboxId,
        record: &SandboxRecord,
    ) -> SandboxResult<DiskHandle> {
        let handle = self.prepare(fork_id)?;
        let src_img = source.path.as_path().join(DISK_IMAGE_FILE);
        if src_img.is_file() {
            let dst_img = handle.path.as_path().join(DISK_IMAGE_FILE);
            if let Err(error) = clone_image(&src_img, &dst_img) {
                let _ = self.cleanup(&handle);
                return Err(error);
            }
        }
        if let Err(error) = self.save_sandbox_record(&handle, record) {
            if error != records_unsupported() {
                let _ = self.cleanup(&handle);
                return Err(error);
            }
        }
        Ok(handle)
    }

    /// Reopens an existing sandbox disk for recovery. Never creates or removes the path.
    fn open_existing(&self, _sandbox_id: SandboxId) -> SandboxResult<DiskHandle> {
        Err(SandboxError::provider(
            "disk manager cannot reopen sandbox disks",
        ))
    }

    /// Stages the disk image and `snapshot.json` together and commits both with one rename.
    fn create_snapshot(&self, handle: &DiskHandle, info: &SnapshotInfo) -> SandboxResult<()>;

    /// Remove the sandbox directory and all files inside it.
    fn cleanup(&self, handle: &DiskHandle) -> SandboxResult<()>;

    /// Atomically persist `record` into the sandbox directory.
    fn save_sandbox_record(
        &self,
        _handle: &DiskHandle,
        _record: &SandboxRecord,
    ) -> SandboxResult<()> {
        Err(records_unsupported())
    }

    /// Load all valid persisted sandbox records from the runtime root.
    fn load_persisted_sandboxes(&self) -> SandboxResult<Vec<SandboxRecord>> {
        Ok(Vec::new())
    }

    /// Load all valid persisted snapshot records from the runtime root.
    fn load_persisted_snapshots(&self) -> SandboxResult<Vec<SnapshotInfo>> {
        Ok(Vec::new())
    }

    /// Persist updated metadata for an existing snapshot on disk.
    fn save_snapshot_record(&self, _info: &SnapshotInfo) -> SandboxResult<()> {
        Ok(())
    }

    /// Delete a persisted snapshot directory.
    fn delete_snapshot(&self, _snapshot_id: SnapshotId) -> SandboxResult<()> {
        Err(records_unsupported())
    }
}

fn records_unsupported() -> SandboxError {
    SandboxError::provider("disk manager does not persist records")
}

enum RootState {
    #[allow(dead_code)]
    Locked(fs::File),
    Unavailable(String),
}

/// Filesystem-backed disk manager used by the managed sandbox provider.
///
/// The root is held under an exclusive lock for the manager's lifetime. If the
/// lock cannot be taken, every operation returns a provider error and nothing
/// under the root is pruned or adopted.
pub struct FilesystemDiskManager {
    root_dir: PathBuf,
    cleanup_root_on_drop: bool,
    root: RootState,
}

impl FilesystemDiskManager {
    /// Locks the root and prunes orphans. A contended or unusable root is reported by every operation.
    #[must_use]
    pub fn new(configured_root_dir: &Path, default_root_dir: &Path) -> Self {
        let root_dir = trusted_root_dir(configured_root_dir, default_root_dir);
        let is_default_root = root_dir == default_root_dir;
        let root = match acquire_root_lock(&root_dir) {
            Ok(lock) => {
                prune_orphaned_sandbox_dirs(&root_dir, is_default_root);
                RootState::Locked(lock)
            }
            Err(message) => RootState::Unavailable(message),
        };
        Self {
            root_dir,
            cleanup_root_on_drop: is_default_root,
            root,
        }
    }

    fn ready(&self) -> SandboxResult<()> {
        match &self.root {
            RootState::Locked(_) => Ok(()),
            RootState::Unavailable(message) => Err(SandboxError::provider(message.clone())),
        }
    }

    fn sandbox_dir(&self, sandbox_id: SandboxId) -> SandboxResult<SandboxDiskPath> {
        let name = sandbox_id.to_string();
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            return Err(SandboxError::invalid_request("invalid sandbox id"));
        }
        SandboxDiskPath::new(&self.root_dir, &name)
    }

    fn snapshot_dir(&self, snapshot_id: SnapshotId) -> SandboxResult<SandboxDiskPath> {
        SandboxDiskPath::new(
            &self.root_dir.join(SNAPSHOTS_DIR_NAME),
            &snapshot_id.to_string(),
        )
    }

    fn snapshot_image_path(&self, snapshot_id: SnapshotId) -> SandboxResult<PathBuf> {
        Ok(self
            .snapshot_dir(snapshot_id)?
            .as_path()
            .join(DISK_IMAGE_FILE))
    }

    /// Builds the snapshot in a staging directory and renames it into place as the last step.
    ///
    /// A staged snapshot is never visible under its final ID, and any failure removes the staging directory.
    fn stage_snapshot(&self, handle: &DiskHandle, info: &SnapshotInfo) -> SandboxResult<()> {
        self.ready()?;
        let snapshot_id = info.id;
        let final_dir = self.snapshot_dir(snapshot_id)?;
        if final_dir.as_path().exists() {
            return Err(SandboxError::conflict(format!(
                "snapshot already exists: {snapshot_id}"
            )));
        }

        let snapshots_root = self.root_dir.join(SNAPSHOTS_DIR_NAME);
        fs::create_dir_all(&snapshots_root).map_err(|error| {
            SandboxError::provider(format!("failed to prepare snapshot directory: {error}"))
        })?;
        let staging = snapshots_root.join(format!(
            "{SNAPSHOT_STAGING_PREFIX}{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir(&staging).map_err(|error| {
            SandboxError::provider(format!("failed to prepare snapshot staging: {error}"))
        })?;

        let result = (|| -> SandboxResult<()> {
            let staged_image = staging.join(DISK_IMAGE_FILE);
            clone_image(&handle.disk_image_path(), &staged_image)?;
            sync_path(&staged_image, "snapshot disk image")?;
            write_json_atomic(&staging.join(SNAPSHOT_RECORD_FILE), info)?;
            sync_dir(&staging).map_err(|error| {
                SandboxError::provider(format!(
                    "failed to sync snapshot staging for {snapshot_id}: {error}"
                ))
            })?;
            rename_atomic(&staging, final_dir.as_path()).map_err(|error| {
                SandboxError::provider(format!("failed to commit snapshot {snapshot_id}: {error}"))
            })?;
            if let Err(error) = sync_dir(&snapshots_root) {
                let rolled_back = fs::remove_dir_all(final_dir.as_path()).is_ok();
                return Err(SandboxError::provider(format!(
                    "failed to sync snapshots directory for {snapshot_id} (rolled back: {rolled_back}): {error}"
                )));
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        result
    }
}

impl Drop for FilesystemDiskManager {
    fn drop(&mut self) {
        if !self.cleanup_root_on_drop || self.ready().is_err() {
            return;
        }
        let current_pid = std::process::id();
        for dir in sandbox_dirs(&self.root_dir) {
            let owned_here = matches!(
                read_json::<OwnerRecord>(&dir.join(OWNER_FILE)),
                Ok(Some(owner)) if owner.pid == current_pid
            );
            let has_record = !matches!(
                read_json::<SandboxRecord>(&dir.join(SANDBOX_RECORD_FILE)),
                Ok(None)
            );
            if owned_here && !has_record && !disk_image_may_exist(&dir) {
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }
}

impl DiskManager for FilesystemDiskManager {
    fn source_image_path(
        &self,
        snapshot_id: Option<SnapshotId>,
        base_image_path: &Path,
    ) -> SandboxResult<PathBuf> {
        self.ready()?;
        let Some(snapshot_id) = snapshot_id else {
            return Ok(base_image_path.to_path_buf());
        };

        let snapshot = self.snapshot_image_path(snapshot_id)?;
        if snapshot.is_file() {
            Ok(snapshot)
        } else {
            Err(SandboxError::invalid_request(format!(
                "snapshot not found: {snapshot_id}"
            )))
        }
    }

    fn prepare(&self, sandbox_id: SandboxId) -> SandboxResult<DiskHandle> {
        self.ready()?;
        let path = self.sandbox_dir(sandbox_id)?;
        #[cfg(windows)]
        let create_result = guest_sandbox_win32::create_dir_owner_only(path.as_path());
        #[cfg(not(windows))]
        let create_result = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(path.as_path())
            }
            #[cfg(not(unix))]
            {
                fs::create_dir(path.as_path())
            }
        };
        match create_result {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                return Err(SandboxError::conflict(format!(
                    "sandbox disk already exists: {sandbox_id}"
                )));
            }
            Err(error) => {
                return Err(SandboxError::provider(format!(
                    "failed to prepare sandbox disk: {error}"
                )));
            }
        }
        if let Err(error) = write_json_atomic(
            &path.as_path().join(OWNER_FILE),
            &OwnerRecord {
                pid: std::process::id(),
            },
        ) {
            let _ = fs::remove_dir(path.as_path());
            return Err(error);
        }
        Ok(DiskHandle { sandbox_id, path })
    }

    fn prepare_fork(
        &self,
        source: &DiskHandle,
        fork_id: SandboxId,
        record: &SandboxRecord,
    ) -> SandboxResult<DiskHandle> {
        self.ready()?;
        let final_path = self.sandbox_dir(fork_id)?;
        if final_path.as_path().exists() {
            return Err(SandboxError::conflict(format!(
                "sandbox disk already exists: {fork_id}"
            )));
        }
        let source_image = source.path.as_path().join(DISK_IMAGE_FILE);
        if !source_image.is_file() {
            return Err(SandboxError::provider(format!(
                "source sandbox disk image is missing: {}",
                source_image.display()
            )));
        }

        let staging_dir = self
            .root_dir
            .join(format!("{FORK_STAGING_PREFIX}{}", uuid::Uuid::new_v4()));
        #[cfg(windows)]
        let create_result = guest_sandbox_win32::create_dir_owner_only(&staging_dir);
        #[cfg(not(windows))]
        let create_result = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&staging_dir)
            }
            #[cfg(not(unix))]
            {
                fs::create_dir(&staging_dir)
            }
        };
        create_result.map_err(|error| {
            SandboxError::provider(format!("failed to create fork staging directory: {error}"))
        })?;

        let result = (|| -> SandboxResult<()> {
            let staged_image = staging_dir.join(DISK_IMAGE_FILE);
            clone_image(&source_image, &staged_image)?;
            sync_path(&staged_image, "forked disk image")?;
            write_json_atomic(
                &staging_dir.join(OWNER_FILE),
                &OwnerRecord {
                    pid: std::process::id(),
                },
            )?;
            write_json_atomic(&staging_dir.join(SANDBOX_RECORD_FILE), record)?;
            sync_dir(&staging_dir).map_err(|error| {
                SandboxError::provider(format!("failed to sync fork staging directory: {error}"))
            })?;
            rename_atomic(&staging_dir, final_path.as_path()).map_err(|error| {
                SandboxError::provider(format!(
                    "failed to commit forked sandbox directory: {error}"
                ))
            })?;
            let _ = sync_dir(&self.root_dir);
            Ok(())
        })();

        if let Err(error) = result {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(error);
        }

        Ok(DiskHandle {
            sandbox_id: fork_id,
            path: final_path,
        })
    }

    fn open_existing(&self, sandbox_id: SandboxId) -> SandboxResult<DiskHandle> {
        self.ready()?;
        let path = self.sandbox_dir(sandbox_id)?;
        if !path.as_path().is_dir() {
            return Err(SandboxError::invalid_request(format!(
                "sandbox disk not found: {sandbox_id}"
            )));
        }
        Ok(DiskHandle { sandbox_id, path })
    }

    fn create_snapshot(&self, handle: &DiskHandle, info: &SnapshotInfo) -> SandboxResult<()> {
        self.stage_snapshot(handle, info)
    }

    fn cleanup(&self, handle: &DiskHandle) -> SandboxResult<()> {
        self.ready()?;
        cleanup_sandbox_dir(&handle.path)
    }

    fn save_sandbox_record(
        &self,
        handle: &DiskHandle,
        record: &SandboxRecord,
    ) -> SandboxResult<()> {
        self.ready()?;
        write_json_atomic(&handle.path.as_path().join(SANDBOX_RECORD_FILE), record)
    }

    fn load_persisted_sandboxes(&self) -> SandboxResult<Vec<SandboxRecord>> {
        self.ready()?;
        Ok(sandbox_dirs(&self.root_dir)
            .iter()
            .filter_map(|dir| {
                load_dir_record::<SandboxRecord>(dir, SANDBOX_RECORD_FILE, |record| {
                    record.info.id.to_string()
                })
            })
            .collect())
    }

    fn load_persisted_snapshots(&self) -> SandboxResult<Vec<SnapshotInfo>> {
        self.ready()?;
        let snapshots_dir = self.root_dir.join(SNAPSHOTS_DIR_NAME);
        let Ok(entries) = fs::read_dir(&snapshots_dir) else {
            return Ok(Vec::new());
        };
        let mut snapshots = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let is_staging = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(SNAPSHOT_STAGING_PREFIX));
            if !path.is_dir() || is_staging {
                continue;
            }
            if let Some(info) =
                load_dir_record::<SnapshotInfo>(&path, SNAPSHOT_RECORD_FILE, |info| {
                    info.id.to_string()
                })
            {
                snapshots.push(info);
            }
        }
        Ok(snapshots)
    }

    fn save_snapshot_record(&self, info: &SnapshotInfo) -> SandboxResult<()> {
        self.ready()?;
        let dir = self.snapshot_dir(info.id)?;
        if !dir.as_path().is_dir() {
            return Err(SandboxError::SnapshotNotFound {
                snapshot_id: info.id,
            });
        }
        write_json_atomic(&dir.as_path().join(SNAPSHOT_RECORD_FILE), info)
    }

    fn delete_snapshot(&self, snapshot_id: SnapshotId) -> SandboxResult<()> {
        self.ready()?;
        let dir = self.snapshot_dir(snapshot_id)?;
        match fs::remove_dir_all(dir.as_path()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                Err(SandboxError::SnapshotNotFound { snapshot_id })
            }
            Err(error) => Err(SandboxError::provider(format!(
                "failed to delete snapshot: {error}"
            ))),
        }
    }
}

/// Copy a selected base image into a new runtime-owned path, using an APFS clone
/// when available. The destination must be inside the caller's private directory.
pub fn copy_base_image(source: &Path, destination: &Path) -> SandboxResult<()> {
    if destination.exists() {
        return Err(SandboxError::conflict("instance image already exists"));
    }
    clone_image(source, destination)
}

/// Clone `source` to `destination`, preferring copy-on-write reflinks (`cp -c` on macOS,
/// `FICLONE` on Linux, `ReFS` `FSCTL_DUPLICATE_EXTENTS_TO_FILE` on Windows Dev Drives) and
/// falling back to sparse extent copying on filesystems without reflink support.
pub fn clone_image(source: &Path, destination: &Path) -> SandboxResult<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            SandboxError::provider(format!("failed to prepare disk image directory: {error}"))
        })?;
    }

    let _ = fs::remove_file(destination);

    #[cfg(target_os = "linux")]
    {
        clone_image_linux(source, destination)
    }

    #[cfg(target_os = "macos")]
    {
        clone_image_macos(source, destination)
    }

    #[cfg(windows)]
    {
        guest_sandbox_win32::clone_sparse_file(source, destination).map_err(|error| {
            SandboxError::provider(format!(
                "failed to sparse-clone disk image {} -> {}: {error}",
                source.display(),
                destination.display()
            ))
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    fs::copy(source, destination).map(|_| ()).map_err(|error| {
        SandboxError::provider(format!(
            "failed to copy disk image {} -> {}: {error}",
            source.display(),
            destination.display()
        ))
    })
}

#[cfg(target_os = "macos")]
fn clone_image_macos(source: &Path, destination: &Path) -> SandboxResult<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let clone = Command::new("cp")
        .arg("-c")
        .arg(source)
        .arg(destination)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| {
            SandboxError::provider(format!("failed to run cp -c for disk image: {err}"))
        })?;
    if clone.success() {
        fs::set_permissions(destination, fs::Permissions::from_mode(0o600)).map_err(|error| {
            let _ = fs::remove_file(destination);
            SandboxError::provider(format!(
                "failed to set 0600 permissions on cloned disk image {}: {error}",
                destination.display()
            ))
        })?;
        return Ok(());
    }

    let _ = fs::remove_file(destination);
    let src = fs::File::open(source).map_err(|error| {
        SandboxError::provider(format!(
            "failed to open source disk image {}: {error}",
            source.display()
        ))
    })?;
    let len = src
        .metadata()
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to stat source disk image {}: {error}",
                source.display()
            ))
        })?
        .len();
    let dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to create destination disk image {}: {error}",
                destination.display()
            ))
        })?;
    if let Err(error) = sparse_copy_file(&src, &dst, len) {
        drop(dst);
        let _ = fs::remove_file(destination);
        return Err(SandboxError::provider(format!(
            "failed to sparse-copy disk image {} -> {}: {error}",
            source.display(),
            destination.display()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn clone_image_linux(source: &Path, destination: &Path) -> SandboxResult<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let src = fs::File::open(source).map_err(|error| {
        SandboxError::provider(format!(
            "failed to open source disk image {}: {error}",
            source.display()
        ))
    })?;
    let len = src
        .metadata()
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to stat source disk image {}: {error}",
                source.display()
            ))
        })?
        .len();
    let dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to create destination disk image {}: {error}",
                destination.display()
            ))
        })?;

    let cloned = match rustix::fs::ioctl_ficlone(&dst, &src) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::XDEV | rustix::io::Errno::INVAL) => {
            sparse_copy_file(&src, &dst, len)
        }
        Err(error) => Err(std::io::Error::from(error)),
    };
    if let Err(error) = cloned {
        drop(dst);
        let _ = fs::remove_file(destination);
        return Err(SandboxError::provider(format!(
            "failed to clone disk image {} -> {}: {error}",
            source.display(),
            destination.display()
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sparse_copy_file(src: &fs::File, dst: &fs::File, len: u64) -> std::io::Result<()> {
    use rustix::fs::{seek, SeekFrom};
    use rustix::io::Errno;

    if i64::try_from(len).is_err() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("disk image length {len} exceeds maximum seekable file size"),
        ));
    }

    dst.set_len(len)?;
    if len == 0 {
        return Ok(());
    }

    let mut scratch = Vec::new();
    let mut offset: u64 = 0;
    while offset < len {
        let data_start = match seek(src, SeekFrom::Data(offset)) {
            Ok(pos) => pos,
            // A trailing hole from `offset` to EOF returns ENXIO; `set_len` already sized `dst`.
            Err(Errno::NXIO) => break,
            Err(Errno::INVAL | Errno::OPNOTSUPP) => {
                copy_file_extent(src, dst, offset, len - offset, &mut scratch)?;
                break;
            }
            Err(err) => return Err(std::io::Error::from(err)),
        };
        if data_start >= len {
            break;
        }
        let hole_start = match seek(src, SeekFrom::Hole(data_start)) {
            Ok(pos) => pos.min(len),
            Err(Errno::NXIO) => len,
            Err(err) => return Err(std::io::Error::from(err)),
        };
        if hole_start <= data_start {
            return Err(std::io::Error::other(format!(
                "source file mutated concurrently during sparse copy (SEEK_HOLE returned {hole_start} <= SEEK_DATA {data_start})"
            )));
        }
        copy_file_extent(src, dst, data_start, hole_start - data_start, &mut scratch)?;
        offset = hole_start;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn copy_file_extent(
    src: &fs::File,
    dst: &fs::File,
    start: u64,
    length: u64,
    scratch: &mut Vec<u8>,
) -> std::io::Result<()> {
    const COPY_FILE_RANGE_CHUNK_BYTES: u64 = 128 * 1024 * 1024;
    let mut off_in = start;
    let mut off_out = start;
    let mut remaining = length;

    while remaining > 0 {
        let chunk =
            usize::try_from(remaining.min(COPY_FILE_RANGE_CHUNK_BYTES)).unwrap_or(usize::MAX);
        match rustix::fs::copy_file_range(src, Some(&mut off_in), dst, Some(&mut off_out), chunk) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF during copy_file_range extent copy",
                ));
            }
            Ok(copied) => {
                remaining = remaining.saturating_sub(copied as u64);
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(
                rustix::io::Errno::XDEV
                | rustix::io::Errno::OPNOTSUPP
                | rustix::io::Errno::INVAL
                | rustix::io::Errno::NOSYS,
            ) => break,
            Err(err) => return Err(std::io::Error::from(err)),
        }
    }
    if remaining == 0 {
        return Ok(());
    }

    copy_file_extent_pread_pwrite(src, dst, off_in, off_out, remaining, scratch)
}

#[cfg(target_os = "macos")]
fn copy_file_extent(
    src: &fs::File,
    dst: &fs::File,
    start: u64,
    length: u64,
    scratch: &mut Vec<u8>,
) -> std::io::Result<()> {
    copy_file_extent_pread_pwrite(src, dst, start, start, length, scratch)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn copy_file_extent_pread_pwrite(
    src: &fs::File,
    dst: &fs::File,
    mut off_in: u64,
    mut off_out: u64,
    mut remaining: u64,
    scratch: &mut Vec<u8>,
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;

    const BUF_LEN: usize = 256 * 1024;
    if scratch.len() < BUF_LEN {
        scratch.resize(BUF_LEN, 0);
    }

    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(scratch.len() as u64)).unwrap_or(scratch.len());
        let read = loop {
            match src.read_at(&mut scratch[..to_read], off_in) {
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                other => break other?,
            }
        };
        if read == 0 {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF during sparse extent copy",
            ));
        }
        let mut written = 0;
        while written < read {
            let n = loop {
                match dst.write_at(&scratch[written..read], off_out + written as u64) {
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    other => break other?,
                }
            };
            if n == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "write_at wrote 0 bytes during sparse extent copy",
                ));
            }
            written += n;
        }
        off_in += read as u64;
        off_out += read as u64;
        remaining = remaining.saturating_sub(read as u64);
    }
    Ok(())
}

/// Takes the exclusive root lock without blocking. A held lock returns an error.
fn acquire_root_lock(root: &Path) -> Result<fs::File, String> {
    fs::create_dir_all(root)
        .map_err(|error| format!("failed to prepare runtime root {}: {error}", root.display()))?;
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(root.join(ROOT_LOCK_FILE))
        .map_err(|error| {
            format!(
                "failed to open runtime root lock in {}: {error}",
                root.display()
            )
        })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(format!(
            "runtime root {} is locked by another provider",
            root.display()
        )),
        Err(fs::TryLockError::Error(error)) => Err(format!(
            "failed to lock runtime root {}: {error}",
            root.display()
        )),
    }
}

fn sync_path(path: &Path, what: &str) -> SandboxResult<()> {
    #[cfg(windows)]
    let open = fs::OpenOptions::new().write(true).open(path);
    #[cfg(not(windows))]
    let open = fs::File::open(path);
    open.and_then(|file| file.sync_all())
        .map_err(|error| SandboxError::provider(format!("failed to sync {what}: {error}")))
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> std::io::Result<()> {
    fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn sync_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Writes `value` as JSON through a temp file, fsyncs it, then renames it into place.
///
/// The parent directory must already exist, so a deleted sandbox is never recreated.
fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> SandboxResult<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|error| {
        SandboxError::provider(format!("failed to encode {}: {error}", path.display()))
    })?;
    let Some(parent) = path.parent() else {
        return Err(SandboxError::provider(
            "record path has no parent directory",
        ));
    };
    let temp = parent.join(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    #[cfg(windows)]
    let mut file = guest_sandbox_win32::create_file_owner_only(&temp).map_err(|error| {
        SandboxError::provider(format!("failed to write {}: {error}", path.display()))
    })?;
    #[cfg(not(windows))]
    let mut file = {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&temp).map_err(|error| {
            SandboxError::provider(format!("failed to write {}: {error}", path.display()))
        })?
    };
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()
    })();
    // Close the file handle before renaming or removing the temp file so Windows
    // never rejects rename/unlink with ERROR_SHARING_VIOLATION.
    drop(file);
    let staged = write_res.and_then(|()| rename_atomic(&temp, path));
    if let Err(error) = staged {
        let _ = fs::remove_file(&temp);
        return Err(SandboxError::provider(format!(
            "failed to write {}: {error}",
            path.display()
        )));
    }
    if let Err(error) = sync_dir(parent) {
        eprintln!(
            "warning: write completed but could not sync directory, so the write may not survive power loss: {error}"
        );
    }
    Ok(())
}

/// Reads a JSON record, returning `Ok(None)` when the file is absent.
///
/// Corrupt or unreadable files return an error instead of `None`, so callers keep them.
fn read_json<T: DeserializeOwned>(path: &Path) -> SandboxResult<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|error| {
            SandboxError::provider(format!("invalid record {}: {error}", path.display()))
        }),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(SandboxError::provider(format!(
            "failed to read {}: {error}",
            path.display()
        ))),
    }
}

fn cleanup_sandbox_dir(path: &SandboxDiskPath) -> SandboxResult<()> {
    match fs::remove_dir_all(path.as_path()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SandboxError::provider(format!(
            "failed to clean sandbox disk: {error}"
        ))),
    }
}

fn trusted_root_dir(configured_root_dir: &Path, default_root_dir: &Path) -> PathBuf {
    if configured_root_dir.is_absolute() && !configured_root_dir.as_os_str().is_empty() {
        return configured_root_dir.to_path_buf();
    }

    default_root_dir.to_path_buf()
}

/// Removes sandbox directories whose owner is gone and that hold no record or disk image.
///
/// Snapshots are never removed here. Legacy per-PID roots are adopted only for the default root.
/// Callers must hold the root lock.
fn prune_orphaned_sandbox_dirs(root: &Path, is_default_root: bool) {
    if is_default_root {
        adopt_legacy_pid_roots(root);
    }
    for dir in sandbox_dirs(root) {
        if sandbox_dir_is_orphan(&dir) {
            let _ = fs::remove_dir_all(&dir);
        }
    }
    remove_stale_prefixed_dirs(root, FORK_STAGING_PREFIX);
    remove_stale_prefixed_dirs(&root.join(SNAPSHOTS_DIR_NAME), SNAPSHOT_STAGING_PREFIX);
    remove_orphaned_egress_ca_keypairs(root);
}

/// Reopens a test root, retrying briefly if its lock remains held.
#[cfg(test)]
pub(crate) fn open_root_when_unlocked(
    root_dir: &Path,
    default_root_dir: &Path,
) -> FilesystemDiskManager {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let manager = FilesystemDiskManager::new(root_dir, default_root_dir);
        if manager.ready().is_ok() || std::time::Instant::now() >= deadline {
            return manager;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn remove_stale_prefixed_dirs(parent: &Path, prefix: &str) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let is_staging = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(prefix));
        if is_staging {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn remove_orphaned_egress_ca_keypairs(root: &Path) {
    let ca_dir = root.join("egress-ca-keypairs");
    let Ok(entries) = fs::read_dir(&ca_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(stem) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".pem"))
        else {
            continue;
        };
        if uuid::Uuid::parse_str(stem).is_err() {
            continue;
        }
        if !root.join(stem).exists() {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Loads a record from `dir`, or skips it with a warning when it is malformed or names another id.
///
/// The directory is left in place so an operator can inspect it. Root recovery continues.
fn load_dir_record<T: DeserializeOwned>(
    dir: &Path,
    file: &str,
    id_of: impl Fn(&T) -> String,
) -> Option<T> {
    let name = dir.file_name()?.to_str()?;
    match read_json::<T>(&dir.join(file)) {
        Ok(Some(record)) if id_of(&record) == name => Some(record),
        Ok(Some(_)) => {
            eprintln!(
                "warning: skipping {}: record names another id",
                dir.display()
            );
            None
        }
        Ok(None) => None,
        Err(error) => {
            eprintln!("warning: skipping {}: {error}", dir.display());
            None
        }
    }
}

/// Moves snapshots and provably stopped sandboxes out of dead per-PID roots into `root`.
///
/// Snapshot images migrate unchanged. A sandbox moves only when its record is `Stopped`.
/// Any other disk-bearing directory stays where it is.
fn adopt_legacy_pid_roots(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let legacy = entry.path();
        let Some(name) = legacy.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if !legacy.is_dir() || pid == std::process::id() || process_may_be_alive(pid) {
            continue;
        }
        adopt_legacy_dir(&legacy, root);
    }
}

fn adopt_legacy_dir(legacy: &Path, root: &Path) {
    let legacy_snapshots = legacy.join(SNAPSHOTS_DIR_NAME);
    if let Ok(entries) = fs::read_dir(&legacy_snapshots) {
        let target_root = root.join(SNAPSHOTS_DIR_NAME);
        for entry in entries.flatten() {
            let target = target_root.join(entry.file_name());
            if !target.exists() && fs::create_dir_all(&target_root).is_ok() {
                let _ = fs::rename(entry.path(), &target);
            }
        }
        let _ = fs::remove_dir(&legacy_snapshots);
    }

    for dir in sandbox_dirs(legacy) {
        let Some(name) = dir.file_name() else {
            continue;
        };
        if sandbox_dir_is_orphan(&dir) {
            let _ = fs::remove_dir_all(&dir);
        } else if sandbox_record_is_stopped(&dir) {
            let target = root.join(name);
            if !target.exists() {
                let _ = fs::rename(&dir, &target);
            }
        }
    }
    let _ = fs::remove_dir(legacy);
}

/// Only a readable record with status `Stopped` proves that no VM still uses the disk.
fn sandbox_record_is_stopped(dir: &Path) -> bool {
    matches!(
        read_json::<SandboxRecord>(&dir.join(SANDBOX_RECORD_FILE)),
        Ok(Some(record)) if record.launch_state == LaunchState::Stopped
    )
}

/// A sandbox directory is an orphan only when it has no record, no disk image, and its owner is gone.
///
/// A disk image is never pruned by owner PID alone, because the VM child may still run.
/// Corrupt or unreadable state is kept.
fn sandbox_dir_is_orphan(dir: &Path) -> bool {
    if disk_image_may_exist(dir) {
        return false;
    }
    match read_json::<SandboxRecord>(&dir.join(SANDBOX_RECORD_FILE)) {
        Ok(None) => {}
        _ => return false,
    }
    match read_json::<OwnerRecord>(&dir.join(OWNER_FILE)) {
        Ok(Some(owner)) => owner.pid != std::process::id() && !process_may_be_alive(owner.pid),
        Ok(None) => true,
        Err(_) => false,
    }
}

/// True unless the disk image is definitely absent. Errors count as present.
fn disk_image_may_exist(dir: &Path) -> bool {
    !matches!(dir.join(DISK_IMAGE_FILE).try_exists(), Ok(false))
}

fn sandbox_dirs(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(looks_like_uuid)
        })
        .collect()
}

fn looks_like_uuid(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            matches!(index, 8 | 13 | 18 | 23) && *byte == b'-'
                || !matches!(index, 8 | 13 | 18 | 23) && byte.is_ascii_hexdigit()
        })
}

/// Reports whether `pid` may be alive. Only a definite ESRCH from `kill -0` counts as dead.
fn process_may_be_alive(pid: u32) -> bool {
    !host_process_definitely_dead(pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SandboxArchitecture, SandboxResources, SandboxStatus, SnapshotStatus};
    use std::collections::BTreeMap;

    fn scratch_dir(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "guest-sandbox-runtime-disk-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// Waits for a released root lock. A concurrently forked child can briefly hold the descriptor before exec.
    fn lock_root_eventually(root: &Path) -> fs::File {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match acquire_root_lock(root) {
                Ok(lock) => return lock,
                Err(error) if std::time::Instant::now() >= deadline => panic!("{error}"),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
    }

    fn manager_at(root: &Path, cleanup_root_on_drop: bool) -> FilesystemDiskManager {
        FilesystemDiskManager {
            root_dir: root.to_path_buf(),
            cleanup_root_on_drop,
            root: RootState::Locked(lock_root_eventually(root)),
        }
    }

    fn sample_record(sandbox_id: SandboxId) -> SandboxRecord {
        SandboxRecord {
            info: SandboxInfo {
                id: sandbox_id,
                name: None,
                current_session_id: crate::SessionId::from_legacy_sandbox_id(sandbox_id),
                current_session_created_at_unix_ms: 0,
                persistent: true,
                persist_processes: false,
                labels: BTreeMap::new(),
                resources: SandboxResources::default(),
                status: SandboxStatus::Created,
                status_updated_at_unix_ms: 0,
                architecture: SandboxArchitecture::Arm64,
                image: None,
                default_cwd: None,
                routes: Vec::new(),
                created_at_unix_ms: 0,
                expires_at_unix_ms: None,
                timeout_ms: None,
                snapshot_expiration_ms: None,
                keep_last_snapshots: None,
                network_policy: None,
            },
            runtime: "default".to_string(),
            timeout_ms: Some(60_000),
            routes: Vec::new(),
            launch_state: LaunchState::NotLaunched,
            network_policy: PersistedNetworkPolicy::Unrestricted,
            local_mounts: Vec::new(),
            retired_sessions: Vec::new(),
            default_env: BTreeMap::new(),
        }
    }

    fn legacy_record_json(status: SandboxStatus, runtime_pid: Option<u32>) -> serde_json::Value {
        let mut value = serde_json::to_value(sample_record(SandboxId::new())).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("launch_state");
        object.remove("network_policy");
        object.insert(
            "info".to_string(),
            serde_json::to_value(SandboxInfo {
                status,
                ..sample_record(SandboxId::new()).info
            })
            .unwrap(),
        );
        object.insert("runtime_pid".to_string(), serde_json::json!(runtime_pid));
        value
    }

    #[test]
    fn legacy_records_infer_launch_state_fail_closed() {
        let cases = [
            (SandboxStatus::Created, None, LaunchState::NotLaunched),
            (SandboxStatus::Stopped, None, LaunchState::Stopped),
            (SandboxStatus::Starting, None, LaunchState::Launching),
            (SandboxStatus::Running, None, LaunchState::Launching),
            (SandboxStatus::Stopping, None, LaunchState::Launching),
            (SandboxStatus::Failed, None, LaunchState::Launching),
            (
                SandboxStatus::Running,
                Some(4242),
                LaunchState::Launched { pid: 4242 },
            ),
        ];
        for (status, pid, expected) in cases {
            let record: SandboxRecord =
                serde_json::from_value(legacy_record_json(status, pid)).unwrap();
            assert_eq!(
                record.launch_state, expected,
                "status={status:?} pid={pid:?}"
            );
        }
    }

    #[test]
    fn explicit_launch_state_and_network_policy_round_trip() {
        let mut record = sample_record(SandboxId::new());
        record.launch_state = LaunchState::Launched { pid: 7 };
        record.network_policy = PersistedNetworkPolicy::NonSecret {
            policy: NetworkPolicy {
                mode: NetworkPolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "example.com".to_string(),
                    rules: Vec::new(),
                }],
                subnets: SubnetPolicy::default(),
            },
            expires_at_unix_ms: None,
        };

        let loaded: SandboxRecord =
            serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();

        assert_eq!(loaded, record);
    }

    #[test]
    fn non_secret_policy_lease_expiry_round_trips_and_omits_when_absent() {
        let leased_allow_list = PersistedNetworkPolicy::NonSecret {
            policy: allow_list_policy(&["example.com"]),
            expires_at_unix_ms: Some(9_000_000),
        };
        let encoded = serde_json::to_value(&leased_allow_list).unwrap();
        assert_eq!(encoded["expires_at_unix_ms"], serde_json::json!(9_000_000));
        let decoded: PersistedNetworkPolicy = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, leased_allow_list);

        let unleased = PersistedNetworkPolicy::NonSecret {
            policy: allow_list_policy(&["example.com"]),
            expires_at_unix_ms: None,
        };
        let encoded_unleased = serde_json::to_value(&unleased).unwrap();
        assert!(encoded_unleased.get("expires_at_unix_ms").is_none());
        let decoded_unleased: PersistedNetworkPolicy =
            serde_json::from_value(encoded_unleased).unwrap();
        assert_eq!(decoded_unleased, unleased);

        // Tagged DenyAll clears any bogus expiry on deserialization.
        let deny_with_expiry: PersistedNetworkPolicy = serde_json::from_value(serde_json::json!({
            "kind": "non_secret",
            "policy": { "mode": "deny_all", "rules": [] },
            "expires_at_unix_ms": 9_000_000
        }))
        .unwrap();
        assert_eq!(
            deny_with_expiry,
            PersistedNetworkPolicy::NonSecret {
                policy: deny_all_policy(),
                expires_at_unix_ms: None,
            }
        );

        // Legacy leased AllowAll must NOT collapse into Unrestricted.
        let legacy_leased_allow_all: SandboxRecord =
            serde_json::from_value(legacy_record_with_policy(serde_json::json!({
                "mode": "allow_all",
                "allowed_hosts": [],
                "expires_at_unix_ms": 5_000_000,
                "demands": legacy_policy_demands()
            })))
            .unwrap();
        assert_eq!(
            legacy_leased_allow_all.network_policy,
            PersistedNetworkPolicy::NonSecret {
                policy: NetworkPolicy {
                    mode: NetworkPolicyMode::AllowAll,
                    rules: Vec::new(),
                    subnets: SubnetPolicy::default(),
                },
                expires_at_unix_ms: Some(5_000_000),
            }
        );

        // Legacy leased AllowList preserves its lease expiry.
        let legacy_leased_allow_list: SandboxRecord =
            serde_json::from_value(legacy_record_with_policy(serde_json::json!({
                "mode": "allow_list",
                "allowed_hosts": ["api.example.com"],
                "expires_at_unix_ms": 6_000_000,
                "demands": legacy_policy_demands()
            })))
            .unwrap();
        assert_eq!(
            legacy_leased_allow_list.network_policy,
            PersistedNetworkPolicy::NonSecret {
                policy: allow_list_policy(&["api.example.com"]),
                expires_at_unix_ms: Some(6_000_000),
            }
        );
    }

    fn legacy_policy_demands() -> serde_json::Value {
        serde_json::json!({
            "transforms": false,
            "request_matching": false,
            "forwarding": false,
            "subnets": false
        })
    }

    fn legacy_record_with_policy(network_policy: serde_json::Value) -> serde_json::Value {
        let mut value = legacy_record_json(SandboxStatus::Stopped, None);
        value
            .as_object_mut()
            .unwrap()
            .insert("network_policy".to_string(), network_policy);
        value
    }

    fn deny_all_policy() -> NetworkPolicy {
        NetworkPolicy {
            mode: NetworkPolicyMode::DenyAll,
            rules: Vec::new(),
            subnets: SubnetPolicy::default(),
        }
    }

    fn allow_list_policy(hosts: &[&str]) -> NetworkPolicy {
        NetworkPolicy {
            mode: NetworkPolicyMode::AllowList,
            rules: hosts
                .iter()
                .map(|host| HostRule {
                    host: (*host).to_string(),
                    rules: Vec::new(),
                })
                .collect(),
            subnets: SubnetPolicy::default(),
        }
    }

    #[test]
    fn legacy_request_shaped_network_policy_records_still_decode() {
        let legacy_cases = [
            (
                serde_json::json!({
                    "mode": "deny_all",
                    "allowed_hosts": [],
                    "demands": legacy_policy_demands()
                }),
                PersistedNetworkPolicy::NonSecret {
                    policy: deny_all_policy(),
                    expires_at_unix_ms: None,
                },
            ),
            (
                serde_json::json!({
                    "mode": "allow_list",
                    "allowed_hosts": ["API.example.com", "api.example.com.", "*.example.org"],
                    "demands": legacy_policy_demands()
                }),
                PersistedNetworkPolicy::NonSecret {
                    policy: allow_list_policy(&["*.example.org", "api.example.com"]),
                    expires_at_unix_ms: None,
                },
            ),
            (
                serde_json::json!({
                    "mode": "allow_all",
                    "allowed_hosts": [],
                    "demands": legacy_policy_demands()
                }),
                PersistedNetworkPolicy::Unrestricted,
            ),
            (
                serde_json::json!({
                    "mode": "allow_list",
                    "allowed_hosts": ["api.example.com"],
                    "demands": {
                        "transforms": true,
                        "request_matching": false,
                        "forwarding": false,
                        "subnets": false
                    }
                }),
                PersistedNetworkPolicy::RequiresSecretReapply,
            ),
        ];

        for (legacy, expected) in legacy_cases {
            let record: SandboxRecord =
                serde_json::from_value(legacy_record_with_policy(legacy.clone()))
                    .unwrap_or_else(|error| panic!("{legacy}: {error}"));
            assert_eq!(record.network_policy, expected, "{legacy}");
        }
    }

    #[test]
    fn legacy_network_policy_records_fail_closed_when_they_cannot_be_restored() {
        for (legacy, expected) in [
            (
                serde_json::json!({"mode": "deny_all", "allowed_hosts": ["api.example.com"]}),
                "cannot carry allowed hosts",
            ),
            (
                serde_json::json!({"mode": "allow_all", "allowed_hosts": ["api.example.com"]}),
                "cannot carry allowed hosts",
            ),
            (
                serde_json::json!({"mode": "allow_list", "allowed_hosts": []}),
                "requires at least one host",
            ),
            (
                serde_json::json!({"mode": "allow_list", "allowed_hosts": ["*bad.example.com"]}),
                "invalid wildcard host",
            ),
            (serde_json::json!({"kind": "bogus"}), "unknown variant"),
        ] {
            let error =
                serde_json::from_value::<SandboxRecord>(legacy_record_with_policy(legacy.clone()))
                    .expect_err(&format!("{legacy} should be rejected"));
            assert!(error.to_string().contains(expected), "{legacy}: {error}");
        }
    }

    #[test]
    fn tagged_network_policy_records_still_serialize_with_a_kind() {
        assert_eq!(
            serde_json::to_value(PersistedNetworkPolicy::Unrestricted).unwrap(),
            serde_json::json!({"kind": "unrestricted"})
        );
        assert_eq!(
            serde_json::to_value(PersistedNetworkPolicy::RequiresSecretReapply).unwrap(),
            serde_json::json!({"kind": "requires_secret_reapply"})
        );
    }

    fn sample_snapshot(snapshot_id: SnapshotId, sandbox_id: SandboxId) -> SnapshotInfo {
        SnapshotInfo {
            id: snapshot_id,
            sandbox_id,
            source_sandbox_name: Some("dev".to_string()),
            source_session_id: None,
            status: SnapshotStatus::Ready,
            created_at_unix_ms: 1,
            expires_at_unix_ms: None,
            label: Some("checkpoint".to_string()),
            architecture: None,
            image: None,
            default_cwd: None,
        }
    }

    fn write_owner(dir: &Path, pid: u32) {
        fs::write(
            dir.join(OWNER_FILE),
            serde_json::to_vec(&OwnerRecord { pid }).unwrap(),
        )
        .unwrap();
    }

    fn exited_pid() -> u32 {
        #[cfg(windows)]
        let mut child = Command::new("cmd")
            .args(["/C", "exit", "0"])
            .spawn()
            .unwrap();
        #[cfg(not(windows))]
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    #[test]
    fn failed_snapshot_clone_removes_partial_snapshot_directory() {
        let root = scratch_dir("failed-clone");
        let manager = manager_at(&root, false);
        let sandbox_id = SandboxId::new();
        let snapshot_id = SnapshotId::new();
        let handle = manager.prepare(sandbox_id).unwrap();

        let result = manager.create_snapshot(&handle, &sample_snapshot(snapshot_id, sandbox_id));

        assert!(matches!(result, Err(SandboxError::Provider { .. })));
        assert!(!root
            .join("snapshots")
            .join(snapshot_id.to_string())
            .exists());
        assert_eq!(fs::read_dir(root.join("snapshots")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prepare_conflicts_on_existing_sandbox_and_open_existing_never_creates() {
        let root = scratch_dir("prepare-conflict");
        let manager = manager_at(&root, false);
        let sandbox_id = SandboxId::new();
        let handle = manager.prepare(sandbox_id).unwrap();
        fs::write(handle.disk_image_path(), b"persistent").unwrap();

        assert!(matches!(
            manager.prepare(sandbox_id),
            Err(SandboxError::Conflict { .. })
        ));
        assert_eq!(fs::read(handle.disk_image_path()).unwrap(), b"persistent");
        assert_eq!(manager.open_existing(sandbox_id).unwrap(), handle);

        let missing = SandboxId::new();
        assert!(matches!(
            manager.open_existing(missing),
            Err(SandboxError::InvalidRequest { .. })
        ));
        assert!(!root.join(missing.to_string()).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_and_mismatched_sandbox_records_are_skipped_not_fatal() {
        let root = scratch_dir("quarantine-sandbox");
        let manager = manager_at(&root, false);

        let valid_id = SandboxId::new();
        let valid = manager.prepare(valid_id).unwrap();
        manager
            .save_sandbox_record(&valid, &sample_record(valid_id))
            .unwrap();

        let malformed = manager.prepare(SandboxId::new()).unwrap();
        fs::write(
            malformed.path.as_path().join(SANDBOX_RECORD_FILE),
            b"{not json",
        )
        .unwrap();

        let mismatched = manager.prepare(SandboxId::new()).unwrap();
        manager
            .save_sandbox_record(&mismatched, &sample_record(SandboxId::new()))
            .unwrap();

        let loaded = manager.load_persisted_sandboxes().unwrap();

        assert_eq!(loaded, vec![sample_record(valid_id)]);
        assert!(malformed.path.as_path().exists());
        assert!(mismatched.path.as_path().exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_snapshot_staging_is_ignored_and_pruned() {
        let root = scratch_dir("snapshot-staging-prune");
        let manager = manager_at(&root, false);
        let staging = root.join("snapshots").join(".staging-abc");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join(DISK_IMAGE_FILE), b"partial").unwrap();
        fs::write(
            staging.join(SNAPSHOT_RECORD_FILE),
            serde_json::to_vec(&sample_snapshot(SnapshotId::new(), SandboxId::new())).unwrap(),
        )
        .unwrap();

        assert!(manager.load_persisted_snapshots().unwrap().is_empty());
        prune_orphaned_sandbox_dirs(&root, false);

        assert!(!staging.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn second_provider_on_a_locked_root_fails_closed_and_prunes_nothing() {
        let root = scratch_dir("root-lock");
        let default_root = std::env::temp_dir().join("guest-sandbox-runtime-default");
        let first = FilesystemDiskManager::new(&root, &default_root);
        let orphan = root.join(SandboxId::new().to_string());
        fs::create_dir_all(&orphan).unwrap();

        let second = FilesystemDiskManager::new(&root, &default_root);

        assert!(orphan.exists());
        assert!(matches!(
            second.prepare(SandboxId::new()),
            Err(SandboxError::Provider { .. })
        ));
        assert!(matches!(
            second.load_persisted_sandboxes(),
            Err(SandboxError::Provider { .. })
        ));

        drop(first);
        let third = open_root_when_unlocked(&root, &default_root);

        assert!(third.ready().is_ok(), "{:?}", third.ready());
        assert!(!orphan.exists());
        let _ = fs::remove_dir_all(&root);
    }

    fn legacy_pid_dir(root: &Path) -> PathBuf {
        root.join(exited_pid().to_string())
    }

    fn write_disk_image(dir: &Path, bytes: &[u8]) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(DISK_IMAGE_FILE), bytes).unwrap();
    }

    fn write_sandbox_record(dir: &Path, record: &SandboxRecord) {
        fs::write(
            dir.join(SANDBOX_RECORD_FILE),
            serde_json::to_vec(record).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn legacy_pid_root_is_adopted_and_its_snapshot_image_survives() {
        let root = scratch_dir("legacy-adopt");
        let legacy = legacy_pid_dir(&root);
        let legacy_snapshot = legacy.join("snapshots").join(SnapshotId::new().to_string());
        let legacy_orphan = legacy.join(SandboxId::new().to_string());
        write_disk_image(&legacy_snapshot, b"golden");
        fs::create_dir_all(&legacy_orphan).unwrap();

        prune_orphaned_sandbox_dirs(&root, true);

        let adopted = root
            .join("snapshots")
            .join(legacy_snapshot.file_name().unwrap());
        assert_eq!(fs::read(adopted.join(DISK_IMAGE_FILE)).unwrap(), b"golden");
        assert!(!legacy_orphan.exists());
        assert!(!legacy.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_disk_sandbox_is_adopted_only_when_its_record_is_stopped() {
        let root = scratch_dir("legacy-stopped");
        let legacy = legacy_pid_dir(&root);
        let stopped_id = SandboxId::new();
        let stopped = legacy.join(stopped_id.to_string());
        write_disk_image(&stopped, b"stopped-disk");
        let mut record = sample_record(stopped_id);
        record.launch_state = LaunchState::Stopped;
        write_sandbox_record(&stopped, &record);

        prune_orphaned_sandbox_dirs(&root, true);

        assert_eq!(
            fs::read(root.join(stopped_id.to_string()).join(DISK_IMAGE_FILE)).unwrap(),
            b"stopped-disk"
        );
        assert!(!stopped.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_disk_sandbox_without_stopped_record_is_left_untouched() {
        let root = scratch_dir("legacy-unstopped");
        let legacy = legacy_pid_dir(&root);
        let running_id = SandboxId::new();
        let running = legacy.join(running_id.to_string());
        write_disk_image(&running, b"live-disk");
        let mut record = sample_record(running_id);
        record.launch_state = LaunchState::Launched {
            pid: std::process::id(),
        };
        write_sandbox_record(&running, &record);
        let unknown_id = SandboxId::new();
        let unknown = legacy.join(unknown_id.to_string());
        write_disk_image(&unknown, b"unknown-disk");

        prune_orphaned_sandbox_dirs(&root, true);

        assert_eq!(
            fs::read(running.join(DISK_IMAGE_FILE)).unwrap(),
            b"live-disk"
        );
        assert_eq!(
            fs::read(unknown.join(DISK_IMAGE_FILE)).unwrap(),
            b"unknown-disk"
        );
        assert!(!root.join(running_id.to_string()).exists());
        assert!(!root.join(unknown_id.to_string()).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_disk_only_snapshot_stays_restorable_and_deletable() {
        let root = scratch_dir("legacy-snapshot-restore");
        let manager = manager_at(&root, false);
        let snapshot_id = SnapshotId::new();
        let snapshot_dir = root.join("snapshots").join(snapshot_id.to_string());
        write_disk_image(&snapshot_dir, b"golden");

        assert_eq!(
            manager
                .source_image_path(Some(snapshot_id), &root.join("base.img"))
                .unwrap(),
            snapshot_dir.join(DISK_IMAGE_FILE)
        );
        assert!(!snapshot_dir.join(SNAPSHOT_RECORD_FILE).exists());
        assert!(manager.load_persisted_snapshots().unwrap().is_empty());
        assert_eq!(
            fs::read(snapshot_dir.join(DISK_IMAGE_FILE)).unwrap(),
            b"golden"
        );

        manager.delete_snapshot(snapshot_id).unwrap();

        assert!(!snapshot_dir.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pruning_keeps_snapshots_without_records_and_removes_ownerless_orphans() {
        let root = scratch_dir("prune-orphans");
        let legacy_snapshot = root.join("snapshots").join(SnapshotId::new().to_string());
        fs::create_dir_all(&legacy_snapshot).unwrap();
        fs::write(legacy_snapshot.join(DISK_IMAGE_FILE), b"golden").unwrap();
        let orphan = root.join(SandboxId::new().to_string());
        fs::create_dir_all(&orphan).unwrap();
        fs::write(root.join("owner.json"), "{}").unwrap();

        prune_orphaned_sandbox_dirs(&root, false);

        assert!(legacy_snapshot.join(DISK_IMAGE_FILE).exists());
        assert!(!orphan.exists());
        assert!(root.join("owner.json").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sandbox_and_snapshot_records_round_trip_and_delete() {
        let root = scratch_dir("records-round-trip");
        let manager = manager_at(&root, false);
        let sandbox_id = SandboxId::new();
        let handle = manager.prepare(sandbox_id).unwrap();
        fs::write(handle.disk_image_path(), b"disk").unwrap();

        let record = sample_record(sandbox_id);
        manager.save_sandbox_record(&handle, &record).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = fs::metadata(handle.path.as_path().join(SANDBOX_RECORD_FILE))
                .unwrap()
                .permissions();
            assert_eq!(permissions.mode() & 0o777, 0o600);
        }
        assert_eq!(manager.load_persisted_sandboxes().unwrap(), vec![record]);
        manager.cleanup(&handle).unwrap();
        assert!(manager.load_persisted_sandboxes().unwrap().is_empty());
        assert!(!root.join(sandbox_id.to_string()).exists());

        let snapshot_id = SnapshotId::new();
        let info = sample_snapshot(snapshot_id, sandbox_id);
        let handle = manager.prepare(sandbox_id).unwrap();
        fs::write(handle.disk_image_path(), b"disk").unwrap();
        manager.create_snapshot(&handle, &info).unwrap();
        let on_disk: serde_json::Value = serde_json::from_slice(
            &fs::read(
                root.join("snapshots")
                    .join(snapshot_id.to_string())
                    .join(SNAPSHOT_RECORD_FILE),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(on_disk["source_sandbox_name"], "dev");
        assert_eq!(manager.load_persisted_snapshots().unwrap(), vec![info]);
        manager.delete_snapshot(snapshot_id).unwrap();
        assert!(!root
            .join("snapshots")
            .join(snapshot_id.to_string())
            .exists());
        assert!(matches!(
            manager.delete_snapshot(snapshot_id),
            Err(SandboxError::SnapshotNotFound { snapshot_id: id }) if id == snapshot_id
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_record_without_source_name_loads_as_none() {
        let root = scratch_dir("legacy-snapshot-record");
        let manager = manager_at(&root, false);
        let snapshot_id = SnapshotId::new();
        let dir = root.join("snapshots").join(snapshot_id.to_string());
        fs::create_dir_all(&dir).unwrap();
        let mut value =
            serde_json::to_value(sample_snapshot(snapshot_id, SandboxId::new())).unwrap();
        value.as_object_mut().unwrap().remove("source_sandbox_name");
        fs::write(
            dir.join(SNAPSHOT_RECORD_FILE),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();

        let loaded = manager.load_persisted_snapshots().unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].source_sandbox_name, None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pruning_keeps_records_corrupt_entries_and_live_owners() {
        let root = scratch_dir("prune-records");
        let manager = manager_at(&root, false);

        let kept_id = SandboxId::new();
        let kept = manager.prepare(kept_id).unwrap();
        manager
            .save_sandbox_record(&kept, &sample_record(kept_id))
            .unwrap();
        write_owner(kept.path.as_path(), exited_pid());

        let corrupt = manager.prepare(SandboxId::new()).unwrap();
        fs::write(
            corrupt.path.as_path().join(SANDBOX_RECORD_FILE),
            b"{not json",
        )
        .unwrap();

        let live = manager.prepare(SandboxId::new()).unwrap();

        let orphan = manager.prepare(SandboxId::new()).unwrap();
        write_owner(orphan.path.as_path(), exited_pid());

        prune_orphaned_sandbox_dirs(&root, false);

        assert!(kept.path.as_path().exists());
        assert!(corrupt.path.as_path().exists());
        assert!(live.path.as_path().exists());
        assert!(!orphan.path.as_path().exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn drop_removes_only_own_unrecorded_sandboxes() {
        let root = scratch_dir("drop-records");
        let manager = manager_at(&root, false);

        let recorded_id = SandboxId::new();
        let recorded = manager.prepare(recorded_id).unwrap();
        manager
            .save_sandbox_record(&recorded, &sample_record(recorded_id))
            .unwrap();
        let own = manager.prepare(SandboxId::new()).unwrap();
        let own_with_disk = manager.prepare(SandboxId::new()).unwrap();
        fs::write(own_with_disk.disk_image_path(), b"disk").unwrap();

        let foreign = root.join(SandboxId::new().to_string());
        fs::create_dir_all(&foreign).unwrap();
        write_owner(&foreign, 1);

        drop(manager);
        drop(manager_at(&root, true));

        assert!(recorded.path.as_path().exists());
        assert!(foreign.exists());
        assert!(own_with_disk.path.as_path().exists());
        assert!(!own.path.as_path().exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sparse_copy_preserves_data_extents_and_trailing_holes() {
        use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

        // Layout: 16 MiB leading hole, 4 KiB data, 32 MiB middle hole, 8 KiB data, 32 MiB trailing
        // hole (large enough that both Linux ext4 and macOS APFS preserve every sparse hole).
        const LOGICAL_LEN: u64 = 80 * 1024 * 1024;
        const FIRST_OFF: u64 = 16 * 1024 * 1024;
        const SECOND_OFF: u64 = 48 * 1024 * 1024;

        let root = scratch_dir("sparse-copy");
        let src_path = root.join("src.img");
        let dst_path = root.join("dst.img");
        let first_payload = vec![0xABu8; 4096];
        let second_payload = vec![0xCDu8; 8192];

        {
            let src = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&src_path)
                .unwrap();
            src.set_len(LOGICAL_LEN).unwrap();
            src.write_all_at(&first_payload, FIRST_OFF).unwrap();
            src.write_all_at(&second_payload, SECOND_OFF).unwrap();
        }

        let src = fs::File::open(&src_path).unwrap();
        let dst = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dst_path)
            .unwrap();
        sparse_copy_file(&src, &dst, LOGICAL_LEN).unwrap();
        drop(dst);

        let dst_meta = fs::metadata(&dst_path).unwrap();
        assert_eq!(dst_meta.len(), LOGICAL_LEN);
        assert_eq!(dst_meta.mode() & 0o777, 0o600);
        // Allocated bytes must remain far below the 80 MiB logical size.
        let allocated_bytes = dst_meta.blocks() * 512;
        assert!(
            allocated_bytes < 1024 * 1024,
            "expected sparse allocation < 1 MiB, got {allocated_bytes} bytes"
        );

        let dst_read = fs::File::open(&dst_path).unwrap();
        let mut check_leading = vec![0xFFu8; 4096];
        dst_read.read_exact_at(&mut check_leading, 0).unwrap();
        assert!(check_leading.iter().all(|&b| b == 0));

        let mut check_first = vec![0u8; first_payload.len()];
        dst_read.read_exact_at(&mut check_first, FIRST_OFF).unwrap();
        assert_eq!(check_first, first_payload);

        let mut check_middle = vec![0xFFu8; 4096];
        dst_read
            .read_exact_at(&mut check_middle, FIRST_OFF + 65_536)
            .unwrap();
        assert!(check_middle.iter().all(|&b| b == 0));

        let mut check_second = vec![0u8; second_payload.len()];
        dst_read
            .read_exact_at(&mut check_second, SECOND_OFF)
            .unwrap();
        assert_eq!(check_second, second_payload);

        let mut check_trailing = vec![0xFFu8; 4096];
        dst_read
            .read_exact_at(&mut check_trailing, LOGICAL_LEN - 4096)
            .unwrap();
        assert!(check_trailing.iter().all(|&b| b == 0));

        // Also test empty file and all-hole file (pure ENXIO at offset 0).
        let empty_src = root.join("empty.img");
        let empty_dst = root.join("empty-dst.img");
        fs::File::create(&empty_src).unwrap();
        sparse_copy_file(
            &fs::File::open(&empty_src).unwrap(),
            &fs::File::create(&empty_dst).unwrap(),
            0,
        )
        .unwrap();
        assert_eq!(fs::metadata(&empty_dst).unwrap().len(), 0);

        let hole_src = root.join("hole.img");
        let hole_dst = root.join("hole-dst.img");
        let f = fs::File::create(&hole_src).unwrap();
        f.set_len(32 * 1024 * 1024).unwrap();
        drop(f);
        sparse_copy_file(
            &fs::File::open(&hole_src).unwrap(),
            &fs::File::create(&hole_dst).unwrap(),
            32 * 1024 * 1024,
        )
        .unwrap();
        let hole_meta = fs::metadata(&hole_dst).unwrap();
        assert_eq!(hole_meta.len(), 32 * 1024 * 1024);
        assert_eq!(hole_meta.blocks(), 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clone_image_copies_contents_and_replaces_existing_destination() {
        let root = scratch_dir("clone-image");
        let src = root.join("base.img");
        let dst = root.join("nested").join("disk.img");
        fs::write(&src, b"base-image-bytes").unwrap();
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::write(&dst, b"stale").unwrap();

        clone_image(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"base-image-bytes");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_sandbox_record_without_session_id_upgrades_deterministically_and_caps_retired() {
        let sandbox_id = SandboxId::new();
        let mut raw = serde_json::to_value(sample_record(sandbox_id)).unwrap();
        let info_obj = raw.get_mut("info").unwrap().as_object_mut().unwrap();
        info_obj.remove("current_session_id");
        info_obj.remove("current_session_created_at_unix_ms");
        info_obj.insert("created_at_unix_ms".to_string(), serde_json::json!(42_000));
        raw.as_object_mut().unwrap().remove("retired_sessions");

        let decoded: SandboxRecord = serde_json::from_value(raw.clone()).unwrap();
        let decoded_again: SandboxRecord = serde_json::from_value(raw).unwrap();
        assert_eq!(
            decoded.info.current_session_id,
            crate::SessionId::from_legacy_sandbox_id(sandbox_id)
        );
        assert_eq!(
            decoded.info.current_session_id,
            decoded_again.info.current_session_id
        );
        assert_eq!(decoded.info.current_session_created_at_unix_ms, 42_000);
        assert!(decoded.retired_sessions.is_empty());

        // Over-limit retired_sessions are capped to MAX_RETIRED_SESSIONS keeping newest tail.
        let mut record = sample_record(sandbox_id);
        let mut ids = Vec::new();
        for idx in 0..(crate::MAX_RETIRED_SESSIONS + 5) {
            let sid = crate::SessionId::new();
            ids.push(sid);
            record.retired_sessions.push(crate::RetiredSessionInfo {
                id: sid,
                created_at_unix_ms: idx as u64,
                stopped_at_unix_ms: (idx as u64) + 10,
                status: SandboxStatus::Stopped,
            });
        }
        let round_trip: SandboxRecord =
            serde_json::from_str(&serde_json::to_string(&record).unwrap()).unwrap();
        assert_eq!(
            round_trip.retired_sessions.len(),
            crate::MAX_RETIRED_SESSIONS
        );
        assert_eq!(round_trip.retired_sessions[0].id, ids[5]);
        assert_eq!(
            round_trip.retired_sessions.last().unwrap().id,
            *ids.last().unwrap()
        );
    }

    #[test]
    fn sandbox_record_default_env_defaults_empty_and_rejects_invalid_keys() {
        let sandbox_id = SandboxId::new();
        let mut legacy = serde_json::to_value(sample_record(sandbox_id)).unwrap();
        legacy.as_object_mut().unwrap().remove("default_env");
        let decoded: SandboxRecord = serde_json::from_value(legacy.clone()).unwrap();
        assert!(decoded.default_env.is_empty());

        let mut valid_record = sample_record(sandbox_id);
        valid_record
            .default_env
            .insert("APP_ENV".to_string(), "local".to_string());
        let round_trip: SandboxRecord =
            serde_json::from_str(&serde_json::to_string(&valid_record).unwrap()).unwrap();
        assert_eq!(
            round_trip.default_env.get("APP_ENV").map(String::as_str),
            Some("local")
        );

        let mut invalid = legacy;
        invalid.as_object_mut().unwrap().insert(
            "default_env".to_string(),
            serde_json::json!({ "BAD=KEY": "1" }),
        );
        assert!(serde_json::from_value::<SandboxRecord>(invalid).is_err());
    }
}
