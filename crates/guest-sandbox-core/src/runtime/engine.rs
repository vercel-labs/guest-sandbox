//! Backend-agnostic managed sandbox lifecycle engine.

use crate::runtime::{
    agent::{open_agent_pty_stream, AgentHealth, AgentOperationError, SandboxAgent},
    diagnostics_enabled,
    disk::{
        DiskHandle, DiskManager, LaunchState, PersistedNetworkPolicy,
        SandboxRecord as DiskSandboxRecord,
    },
    egress_trust,
    egress_trust::egress_ca_keypair_path,
    network::{NetworkHandle, NetworkManager},
    policy::{persisted_network_policy, restore_network_policy},
    process::{
        assign_process_mount_tags, host_process_definitely_dead, DiskBootMode, ProcessHandle,
        ProcessMountSpec, ProcessSpawner, ProcessSpec, VmResources,
    },
    proxy::PortProxy,
    routes::RouteAllocator,
    services::{HeldRecordOpGuard, RecordOpGuard},
    state::{Fence, RetainedSpec, RuntimeState, SandboxRecord},
    time::Clock,
    GuestAgentIdentity, ImageResolver, RuntimeComponents, RuntimeConfig,
};
use crate::{
    list_sandboxes_page, list_snapshots_page, normalize_sandbox_identity, snapshot_expires_at,
    snapshot_is_expired, validate_default_env, validate_file_path, validate_host_mount_specs,
    CommandId, CommandInfo, CommandWait, CreateCommandRequest, CreateSandboxRequest,
    CreateSandboxRouteRequest, CreateSnapshotRequest, ExtendSandboxTimeoutRequest,
    ForkSandboxRequest, GuestSandboxNetworkDiagnostics, HostMountSpec, KeepLastSnapshots,
    ListSandboxesRequest, ListSandboxesResponse, ListSnapshotsRequest, ListSnapshotsResponse,
    NetworkPolicy, ProviderFuture, PtySessionStream, ReadFileRequest, ReadFileResponse,
    SandboxArchitecture, SandboxCapabilities, SandboxError, SandboxFeature, SandboxId, SandboxInfo,
    SandboxProvider, SandboxResources, SandboxResult, SandboxRoute, SandboxServiceBinding,
    SandboxStatus, SandboxTimeoutInfo, SetNetworkPolicyRequest, SetSandboxServicesRequest,
    SnapshotId, SnapshotInfo, StartPtyRequest, UpdateSandboxRequest, WriteFilesRequest,
    WriteFilesResponse,
};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{mpsc::RecvTimeoutError, Arc, Mutex},
    time::Duration,
};

const SYNC_DEADLINE: Duration = Duration::from_secs(1);
/// Default guest `FIFREEZE` auto-thaw watchdog timeout for live disk forks and snapshots.
const FREEZE_WATCHDOG_TIMEOUT_MS: u64 = 10_000;

/// Backend-agnostic implementation of [`SandboxProvider`] orchestrating disk,
/// network, process, guest-agent, route, and port-proxy seams.
#[derive(Clone)]
pub struct ManagedSandboxProvider {
    pub(crate) config: RuntimeConfig,
    pub(crate) state: Arc<Mutex<RuntimeState>>,
    pub(crate) disk: Arc<dyn DiskManager>,
    pub(crate) network: Arc<dyn NetworkManager>,
    pub(crate) process: Arc<dyn ProcessSpawner>,
    pub(crate) agent: Arc<dyn SandboxAgent>,
    pub(crate) routes: Arc<dyn RouteAllocator>,
    pub(crate) proxy: Arc<dyn PortProxy>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) images: Option<Arc<dyn ImageResolver>>,
}

struct CreateSelection {
    architecture: SandboxArchitecture,
    runtime: String,
    source_image_path: PathBuf,
    image: Option<String>,
    default_cwd: Option<String>,
    disk_lease: Option<Arc<dyn std::any::Any + Send + Sync>>,
    local_mounts: Vec<HostMountSpec>,
}

struct BootPlan<'a> {
    architecture: SandboxArchitecture,
    runtime: String,
    disk: &'a DiskHandle,
    source_image_path: PathBuf,
    resources: Option<SandboxResources>,
    boot_mode: DiskBootMode,
    persist_processes: bool,
    routes: &'a [CreateSandboxRouteRequest],
    policy: Option<SetNetworkPolicyRequest>,
    mounts: &'a [ProcessMountSpec],
}

impl ManagedSandboxProvider {
    /// Assemble a managed sandbox provider from explicit configuration and seams.
    #[must_use]
    pub fn with_components(config: RuntimeConfig, components: RuntimeComponents) -> Self {
        Self {
            config,
            state: Arc::new(Mutex::new(RuntimeState::default())),
            disk: components.disk,
            network: components.network,
            process: components.process,
            agent: components.agent,
            routes: components.routes,
            proxy: components.proxy,
            clock: components.clock,
            images: components.images,
        }
    }

    /// Assemble a managed provider and recover persisted sandboxes and snapshots from disk.
    pub fn open_with_components(
        config: RuntimeConfig,
        components: RuntimeComponents,
    ) -> SandboxResult<Self> {
        let provider = Self::with_components(config, components);
        provider.recover_persisted()?;
        Ok(provider)
    }

    /// Return the active runtime configuration.
    #[must_use]
    pub const fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    /// Probe the running sandbox and return its stable guest-agent identity.
    pub fn guest_agent_identity(&self, sandbox_id: SandboxId) -> SandboxResult<GuestAgentIdentity> {
        self.ensure_running(sandbox_id)?;
        match self.agent.probe_health(sandbox_id) {
            AgentHealth::SameInstance {
                identity: Some(identity),
            } => Ok(GuestAgentIdentity {
                instance_id: identity.instance_id,
                started_at_unix_ms: identity.started_at_unix_ms,
            }),
            AgentHealth::SameInstance { identity: None } => Err(SandboxError::provider(
                "guest agent did not report a process identity; control-health checks require an identity-bearing guest agent",
            )),
            AgentHealth::Restarted { expected, observed } => Err(SandboxError::provider(format!(
                "guest agent identity changed during health probe: expected={expected:?} observed={observed:?}"
            ))),
            AgentHealth::Unavailable { detail } => Err(SandboxError::provider(format!(
                "guest agent health probe failed: {detail}"
            ))),
        }
    }

    /// Create a sandbox synchronously through the managed lifecycle model.
    pub fn create(&self, request: &CreateSandboxRequest) -> SandboxResult<SandboxInfo> {
        self.create_sandbox_sync(request)
    }

    /// Rebuild persisted sandboxes and snapshots after a daemon restart.
    ///
    /// Sandboxes that may still have a live VM are marked failed and keep their disk.
    pub fn recover_persisted(&self) -> SandboxResult<()> {
        let persisted = self.disk.load_persisted_sandboxes()?;
        let snapshots = self.disk.load_persisted_snapshots()?;
        let now = self.clock.now_unix_ms();
        let mut records = Vec::with_capacity(persisted.len());
        for record in persisted {
            let sandbox_id = record.info.id;
            let disk = self.disk.open_existing(sandbox_id)?;
            let disk_exists = disk.disk_image_path().is_file();
            let proven_dead = match record.launch_state {
                LaunchState::Launched { pid } => host_process_definitely_dead(pid),
                _ => false,
            };
            let persistent = record.info.persistent;
            let launch = record.launch_state;
            let policy = record.network_policy;
            let mut info = record.info;
            if info.timeout_ms.is_none() {
                info.timeout_ms = record.timeout_ms;
            }
            let mut recovered = SandboxRecord::new(
                info,
                RetainedSpec {
                    runtime: record.runtime,
                    timeout_ms: record.timeout_ms,
                    route_requests: record.routes,
                    source_image_path: self.config.base_image_path.clone(),
                    local_mounts: record.local_mounts,
                    default_env: record.default_env,
                },
            );
            recovered.info.routes.clear();
            recovered.launch = launch;
            recovered.runtime_pid = match launch {
                LaunchState::Launched { pid } => Some(pid),
                _ => None,
            };
            recovered.persisted_policy = policy;
            recovered.retired_sessions = record.retired_sessions;
            match &recovered.persisted_policy {
                PersistedNetworkPolicy::NonSecret { policy, .. } => {
                    recovered.info.network_policy = Some(policy.redacted());
                }
                PersistedNetworkPolicy::RequiresSecretReapply => {
                    recovered.info.network_policy = None;
                }
                PersistedNetworkPolicy::Unrestricted => {}
            }
            let before = recovered.info.status;
            let outcome =
                recover_status(&mut recovered, persistent, disk_exists, proven_dead, now)?;
            let RecoveredLife::Keep { unproven } = outcome else {
                self.cleanup_disk_and_ca(sandbox_id, &disk)?;
                continue;
            };
            recovered.liveness_unproven = unproven;
            if persistent && (recovered.info.status != before || recovered.launch != launch) {
                let persisted = persisted_record(&recovered, &recovered.info);
                self.disk.save_sandbox_record(&disk, &persisted)?;
            }
            recovered.disk = Some(disk);
            records.push(recovered);
        }
        let mut state = self.lock_state()?;
        let mut expired_snapshot_ids = Vec::new();
        for snapshot in snapshots {
            if snapshot_is_expired(&snapshot, now) {
                expired_snapshot_ids.push(snapshot.id);
            } else {
                state.snapshots.insert(snapshot.id, snapshot);
            }
        }
        for record in records {
            state.insert(record)?;
        }
        drop(state);
        for snapshot_id in expired_snapshot_ids {
            match self.disk.delete_snapshot(snapshot_id) {
                Ok(()) | Err(SandboxError::SnapshotNotFound { .. }) => {}
                Err(error) => {
                    eprintln!(
                        "guest-sandbox: failed pruning expired snapshot {snapshot_id} during recovery: {error}"
                    );
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn create_sandbox_sync(&self, request: &CreateSandboxRequest) -> SandboxResult<SandboxInfo> {
        let (sandbox_id, name) = create_identity(request)?;
        let selection = self.validate_create_request(request)?;
        let _disk_lease = selection.disk_lease;
        let source_image_path = selection.source_image_path;
        let effective = VmResources::from_request(request.resources)?;
        let now = self.clock.now_unix_ms();
        let created_info = SandboxInfo {
            id: sandbox_id,
            current_session_id: crate::SessionId::new(),
            current_session_created_at_unix_ms: now,
            name,
            persistent: request.persistent,
            persist_processes: request.persist_processes,
            labels: request.labels.clone(),
            resources: SandboxResources {
                vcpus: Some(effective.vcpus),
                memory_mib: Some(effective.memory_mib),
                disk_mib: None,
            },
            status: SandboxStatus::Created,
            status_updated_at_unix_ms: now,
            architecture: selection.architecture,
            image: selection.image,
            default_cwd: selection.default_cwd,
            routes: Vec::new(),
            created_at_unix_ms: now,
            expires_at_unix_ms: request
                .timeout_ms
                .map(|timeout| now.saturating_add(timeout)),
            timeout_ms: request.timeout_ms,
            snapshot_expiration_ms: request.snapshot_expiration_ms,
            keep_last_snapshots: request.keep_last_snapshots,
            network_policy: None,
        };
        let (incarnation, op) = self.reserve_sandbox(
            created_info,
            RetainedSpec {
                runtime: selection.runtime.clone(),
                timeout_ms: request.timeout_ms,
                route_requests: request.routes.clone(),
                source_image_path: source_image_path.clone(),
                local_mounts: selection.local_mounts.clone(),
                default_env: request.env.clone(),
            },
        )?;
        let _operation = self.lock_op(sandbox_id, incarnation, &op)?;

        let disk = match self.disk.prepare(sandbox_id) {
            Ok(disk) => disk,
            Err(error) => {
                self.remove_reservation(sandbox_id);
                return Err(error);
            }
        };
        let cleanup = BootCleanup::with_disk(Some(&disk));
        if let Err(error) = self.attach_disk(sandbox_id, &disk) {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }
        if let Err(error) = self.persist_current(sandbox_id) {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }
        if let Err(error) = self.advance(sandbox_id, SandboxStatus::Starting, None) {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }

        let initial_policy = request
            .network_policy
            .as_ref()
            .map(|policy| SetNetworkPolicyRequest::from_policy(policy.clone()));
        let process_mounts = assign_process_mount_tags(&selection.local_mounts);
        self.boot_runtime(
            sandbox_id,
            &BootPlan {
                architecture: selection.architecture,
                runtime: selection.runtime,
                disk: &disk,
                source_image_path,
                resources: request.resources,
                boot_mode: DiskBootMode::CloneFromBase,
                persist_processes: request.persist_processes,
                routes: &request.routes,
                policy: initial_policy,
                mounts: &process_mounts,
            },
            Some(&disk),
        )
    }

    /// Execute `clone_op` while the guest root filesystem is quiesced.
    ///
    /// Attempts `AgentRequest::FreezeFilesystem` (`FIFREEZE` with a 10s guest
    /// auto-thaw watchdog) first. When supported by the guest agent, runs
    /// `clone_op`, immediately thaws via `AgentRequest::ThawFilesystem`, and
    /// **fails closed** (invoking `rollback_on_thaw_failure` if `clone_op`
    /// succeeded) whenever the guest auto-thaw watchdog expired before the clone
    /// completed (`still_frozen == false`) or thaw failed.
    ///
    /// When the guest agent is an older build or in-memory/fake backend that
    /// does not implement `FreezeFilesystem`, falls back cleanly to
    /// `sync_filesystem_bounded`.
    fn run_quiesced<T>(
        &self,
        sandbox_id: SandboxId,
        clone_op: impl FnOnce() -> SandboxResult<T>,
        rollback_on_thaw_failure: impl FnOnce(&T),
    ) -> SandboxResult<T> {
        let frozen = match self
            .agent
            .freeze_filesystem(sandbox_id, FREEZE_WATCHDOG_TIMEOUT_MS)
        {
            Ok(()) => true,
            // Only fall back to `Sync` when the agent explicitly reports `Unsupported`
            // (older guest-agent protocol version < 5 or in-memory/fake backend).
            // Transport/control errors (e.g., lost reply after guest accepted freeze)
            // must fail closed rather than cloning an ambiguously frozen disk.
            Err(AgentOperationError::Operation(SandboxError::Unsupported { .. })) => {
                let _ = self.sync_filesystem_bounded(sandbox_id);
                false
            }
            Err(AgentOperationError::Operation(error)) => return Err(error),
            Err(AgentOperationError::Control(error)) => {
                // Best-effort thaw in case the guest accepted the freeze before the
                // response was lost, then fail closed.
                let _ = self.agent.thaw_filesystem(sandbox_id);
                return Err(SandboxError::provider(format!(
                    "failed freezing guest filesystem before disk clone: {error}"
                )));
            }
        };

        let clone_result = clone_op();
        if !frozen {
            return clone_result;
        }

        let thaw_result = self.agent.thaw_filesystem(sandbox_id);
        match (clone_result, thaw_result) {
            (Ok(value), Ok(true)) => Ok(value),
            (Ok(value), Ok(false)) => {
                rollback_on_thaw_failure(&value);
                Err(SandboxError::provider(
                    "guest filesystem auto-thawed before disk clone completed; stop the source sandbox or retry on a CoW-capable volume",
                ))
            }
            (Ok(value), Err(error)) => {
                rollback_on_thaw_failure(&value);
                let detail = match error {
                    AgentOperationError::Operation(err) => err.to_string(),
                    AgentOperationError::Control(err) => err.to_string(),
                };
                Err(SandboxError::provider(format!(
                    "failed thawing guest filesystem after disk clone: {detail}"
                )))
            }
            (Err(clone_error), _) => Err(clone_error),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn fork_sandbox_sync(
        &self,
        source_id: SandboxId,
        request: &ForkSandboxRequest,
    ) -> SandboxResult<SandboxInfo> {
        let (requested_id, name) = normalize_sandbox_identity(request.id, request.name.as_deref())?;
        let fork_id = requested_id.unwrap_or_default();
        if fork_id == source_id {
            return Err(SandboxError::conflict(format!(
                "sandbox already exists: {fork_id}"
            )));
        }
        if let Some(policy) = request.network_policy.as_ref() {
            policy.validate()?;
        }
        if let Some(rule) = request.keep_last_snapshots {
            rule.validate()?;
        }
        validate_default_env(&request.env)?;

        // Phase 1: Acquire the source sandbox's op-lock directly so we can acquire the
        // fork's op-lock before releasing the source lock (zero unlocked gap between
        // reservation, disk staging, and `boot_runtime`).
        let (source_incarnation, source_op) = {
            let state = self.lock_state()?;
            let record = state.record(source_id)?;
            (record.incarnation, Arc::clone(&record.op))
        };
        let source_guard = self.lock_op(source_id, source_incarnation, &source_op)?;

        let (
            source_info,
            source_runtime,
            source_routes,
            source_disk,
            source_base_image,
            source_default_env,
        ) = {
            let state = self.lock_state()?;
            let record = state.record(source_id)?;
            if record.liveness_unproven {
                return Err(SandboxError::conflict(
                    "cannot fork sandbox while its previous launch liveness is unproven",
                ));
            }
            if !matches!(
                record.info.status,
                SandboxStatus::Running | SandboxStatus::Stopped
            ) {
                return Err(SandboxError::invalid_request(format!(
                    "cannot fork sandbox {source_id} in status {:?}",
                    record.info.status
                )));
            }
            let disk = record.disk.clone().ok_or_else(|| {
                SandboxError::provider(format!(
                    "source sandbox {source_id} has no disk handle available to fork"
                ))
            })?;
            (
                record.info.clone(),
                record.spec.runtime.clone(),
                record.spec.route_requests.clone(),
                disk,
                record.spec.source_image_path.clone(),
                record.spec.default_env.clone(),
            )
        };

        let mut default_env = source_default_env;
        for (key, value) in &request.env {
            default_env.insert(key.clone(), value.clone());
        }
        validate_default_env(&default_env)?;

        let (persistent, persist_processes) = match request.persistence {
            Some(mode) => mode.to_flags(),
            None => (source_info.persistent, source_info.persist_processes),
        };
        if persist_processes && !self.config.process_persistence {
            return Err(SandboxError::unsupported("persistent_processes"));
        }

        let requested_resources = source_info.resources.merge_override(request.resources);
        let effective = VmResources::from_request(Some(requested_resources))?;
        let route_requests = request.routes.clone().unwrap_or(source_routes);
        let timeout_ms = request.timeout_ms.or(source_info.timeout_ms);
        let snapshot_expiration_ms = request
            .snapshot_expiration_ms
            .or(source_info.snapshot_expiration_ms);
        let keep_last_snapshots = request
            .keep_last_snapshots
            .or(source_info.keep_last_snapshots);
        let labels = request.labels.clone().unwrap_or(source_info.labels);

        let now = self.clock.now_unix_ms();
        let created_info = SandboxInfo {
            id: fork_id,
            current_session_id: crate::SessionId::new(),
            current_session_created_at_unix_ms: now,
            name,
            persistent,
            persist_processes,
            labels,
            resources: SandboxResources {
                vcpus: Some(effective.vcpus),
                memory_mib: Some(effective.memory_mib),
                disk_mib: None,
            },
            status: SandboxStatus::Created,
            status_updated_at_unix_ms: now,
            architecture: source_info.architecture,
            image: source_info.image.clone(),
            default_cwd: source_info.default_cwd.clone(),
            routes: Vec::new(),
            created_at_unix_ms: now,
            expires_at_unix_ms: timeout_ms.map(|timeout| now.saturating_add(timeout)),
            timeout_ms,
            snapshot_expiration_ms,
            keep_last_snapshots,
            network_policy: None,
        };

        let (fork_incarnation, fork_op) = self.reserve_sandbox(
            created_info.clone(),
            RetainedSpec {
                runtime: source_runtime.clone(),
                timeout_ms,
                route_requests: route_requests.clone(),
                source_image_path: source_base_image.clone(),
                local_mounts: Vec::new(),
                default_env: default_env.clone(),
            },
        )?;
        // Hold `fork_guard` continuously from reservation through `boot_runtime` so no
        // concurrent stop/delete can race the fork before boot completes.
        let fork_guard = match self.lock_op(fork_id, fork_incarnation, &fork_op) {
            Ok(guard) => guard,
            Err(error) => {
                self.remove_reservation(fork_id);
                return Err(error);
            }
        };

        let initial_record = DiskSandboxRecord {
            info: created_info,
            runtime: source_runtime.clone(),
            timeout_ms,
            routes: route_requests.clone(),
            network_policy: PersistedNetworkPolicy::NonSecret {
                policy: NetworkPolicy::deny_all(),
                expires_at_unix_ms: None,
            },
            launch_state: LaunchState::NotLaunched,
            local_mounts: Vec::new(),
            retired_sessions: Vec::new(),
            default_env,
        };
        let stage_fork = || {
            self.disk
                .prepare_fork(&source_disk, fork_id, &initial_record)
        };
        let disk_result = if source_info.status == SandboxStatus::Running {
            self.run_quiesced(source_id, stage_fork, |staged_disk| {
                let _ = self.disk.cleanup(staged_disk);
            })
        } else {
            stage_fork()
        };
        let disk = match disk_result {
            Ok(disk) => disk,
            Err(error) => {
                drop(fork_guard);
                self.remove_reservation(fork_id);
                return Err(error);
            }
        };

        // Release source lock as soon as the disk clone is staged so source operations
        // are not blocked while the forked VM boots.
        drop(source_guard);

        let cleanup = BootCleanup::with_disk(Some(&disk));
        if let Err(error) = self.attach_disk(fork_id, &disk) {
            return Err(self.abort_runtime(fork_id, cleanup, error));
        }
        if let Err(error) = self.advance(fork_id, SandboxStatus::Starting, None) {
            return Err(self.abort_runtime(fork_id, cleanup, error));
        }

        let initial_policy = Some(SetNetworkPolicyRequest::from_policy(
            request
                .network_policy
                .clone()
                .unwrap_or_else(NetworkPolicy::deny_all),
        ));
        let booted = self.boot_runtime(
            fork_id,
            &BootPlan {
                architecture: source_info.architecture,
                runtime: source_runtime,
                disk: &disk,
                source_image_path: source_base_image,
                resources: Some(requested_resources),
                boot_mode: DiskBootMode::ExistingDisk,
                persist_processes,
                routes: &route_requests,
                policy: initial_policy,
                mounts: &[],
            },
            Some(&disk),
        );
        drop(fork_guard);
        booted
    }

    /// Start network and VM for a disk, reapply any acknowledged policy, then mark the sandbox running.
    /// On failure everything started so far is torn down; `rollback_disk` is removed only on the create path.
    #[allow(clippy::too_many_lines)]
    fn boot_runtime(
        &self,
        sandbox_id: SandboxId,
        plan: &BootPlan<'_>,
        rollback_disk: Option<&DiskHandle>,
    ) -> SandboxResult<SandboxInfo> {
        self.begin_boot(sandbox_id)?;
        let mut cleanup = BootCleanup::with_disk(rollback_disk);
        let initial_policy = if self.config.initial_deny_all && plan.policy.is_none() {
            Some(SetNetworkPolicyRequest::from_policy(
                NetworkPolicy::deny_all(),
            ))
        } else {
            plan.policy.clone()
        };
        let initial_policy = match initial_policy
            .map(|policy| self.lease_policy(sandbox_id, policy))
            .transpose()
        {
            Ok(policy) => policy,
            Err(error) => return Err(self.abort_runtime(sandbox_id, cleanup, error)),
        };
        if plan.persist_processes && plan.boot_mode == DiskBootMode::ExistingDisk {
            if let Some(ca_path) = egress_ca_keypair_path(sandbox_id, plan.disk.path.as_path()) {
                let _ = std::fs::remove_file(ca_path);
            }
            remove_persisted_commands(plan.disk.path.as_path());
        }
        let network = match self.network.start_with_options(
            sandbox_id,
            plan.disk.path.as_path(),
            initial_policy.as_ref(),
            plan.persist_processes,
        ) {
            Ok(network) => network,
            Err(error) => return Err(self.abort_runtime(sandbox_id, cleanup, error)),
        };
        cleanup.network = Some(&network);
        if let Err(error) = self
            .attach_network(sandbox_id, &network)
            .and_then(|()| self.network.ensure_healthy(&network))
        {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }
        if let Err(error) = self.retain_network_policy(sandbox_id, initial_policy) {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }
        if let Err(error) = self.mark_launching(sandbox_id) {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }
        #[cfg(unix)]
        let vm_net_fd = match network.take_vm_net_fd() {
            Ok(fd) => fd,
            Err(error) => return Err(self.abort_runtime(sandbox_id, cleanup, error)),
        };
        let process = match self.process.start(&ProcessSpec {
            sandbox_id,
            architecture: plan.architecture,
            runtime: plan.runtime.clone(),
            disk_path: plan.disk.path.as_path().to_path_buf(),
            source_image_path: plan.source_image_path.clone(),
            resources: plan.resources,
            network_attachment: network.attachment().clone(),
            #[cfg(unix)]
            vm_net_fd: vm_net_fd.map(|fd| Arc::new(std::sync::Mutex::new(Some(fd)))),
            disk_boot_mode: plan.boot_mode,
            persist_processes: plan.persist_processes,
            mounts: plan.mounts.to_vec(),
        }) {
            Ok(process) => process,
            Err(error) => return Err(self.abort_runtime(sandbox_id, cleanup, error)),
        };
        cleanup.process = Some(&process);
        let handles = self
            .attach_process(sandbox_id, &process)
            .and_then(|()| self.persist_current(sandbox_id));
        if let Err(error) = handles {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }
        let routes = match self.attach_runtime(sandbox_id, &process, plan.routes) {
            Ok(routes) => routes,
            Err(error) => return Err(self.abort_runtime(sandbox_id, cleanup, error)),
        };
        cleanup.routes = &routes;
        if plan.boot_mode == DiskBootMode::RestoreFromState {
            match load_persisted_commands(plan.disk.path.as_path())
                .and_then(|commands| self.agent.import_commands(sandbox_id, commands))
            {
                Ok(()) => {}
                Err(error) => return Err(self.abort_runtime(sandbox_id, cleanup, error)),
            }
            if let Err(error) = self.sync_guest_clock(sandbox_id) {
                return Err(self.abort_runtime(sandbox_id, cleanup, error));
            }
        }
        if let Err(error) = self.bootstrap_egress(sandbox_id, &network) {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }
        if let Err(error) = self.mount_guest_shares(sandbox_id, plan.mounts) {
            return Err(self.abort_runtime(sandbox_id, cleanup, error));
        }
        match self.advance(sandbox_id, SandboxStatus::Running, Some(&routes)) {
            Ok(running) => {
                if plan.boot_mode == DiskBootMode::RestoreFromState {
                    remove_persisted_commands(plan.disk.path.as_path());
                    if let Err(error) = self.process.discard_saved_state(plan.disk.path.as_path()) {
                        eprintln!(
                            "guest-sandbox: failed pruning consumed VM checkpoint sandbox_id={sandbox_id}: {error}"
                        );
                    }
                }
                Ok(running)
            }
            Err(error) => Err(self.abort_runtime(sandbox_id, cleanup, error)),
        }
    }

    fn get_sandbox_sync(&self, sandbox_id: SandboxId) -> SandboxResult<SandboxInfo> {
        let state = self.lock_state()?;
        state
            .sandboxes
            .get(&sandbox_id)
            .map(|record| record.info.clone())
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })
    }

    fn delete_sandbox_sync(&self, sandbox_id: SandboxId) -> SandboxResult<SandboxInfo> {
        self.with_record_op(sandbox_id, || self.delete_sandbox_unlocked(sandbox_id))
    }

    fn delete_sandbox_unlocked(&self, sandbox_id: SandboxId) -> SandboxResult<SandboxInfo> {
        self.reprobe_liveness(sandbox_id)?;
        let (disk, network, process, routes) = {
            let mut state = self.lock_state()?;
            let now = self.clock.now_unix_ms();
            let record = state.record_mut(sandbox_id)?;
            if record.liveness_unproven {
                return Err(unproven_liveness_error(sandbox_id));
            }
            record.begin_stop(now)?;
            let handles = (
                record.disk.clone(),
                record.network.clone(),
                record.process.clone(),
                record.info.routes.clone(),
            );
            state.clear_desired_services(sandbox_id);
            handles
        };

        let revoke_result = self.revoke_target_services(sandbox_id, None);
        let proxy_result = if revoke_result.is_ok() {
            self.proxy.stop_all(sandbox_id)
        } else {
            Ok(())
        };
        let stop_result = process
            .as_ref()
            .map_or(Ok(()), |handle| self.process.stop(handle));
        let network_result = network.as_ref().map_or(Ok(()), |handle| {
            self.stop_sandbox_network(sandbox_id, handle)
        });
        let route_result = self.routes.release(sandbox_id, &routes);
        let agent_result = self.agent.unregister(sandbox_id);

        // Keep the disk and owned handles until every resource is stopped. A failed
        // attempt stays tracked as Stopping, which begin_stop permits us to retry.
        first_cleanup_error([
            revoke_result,
            stop_result,
            network_result,
            proxy_result,
            route_result,
            agent_result,
        ])?;
        if let Some(disk) = disk {
            self.cleanup_disk_and_ca(sandbox_id, &disk)?;
        }

        let now = self.clock.now_unix_ms();
        let stopped = {
            let mut state = self.lock_state()?;
            let record = state.record_mut(sandbox_id)?;
            if record.info.status != SandboxStatus::Stopped {
                record.transition_to(SandboxStatus::Stopped, now)?;
            }
            record.info.clone()
        };
        self.remove_reservation(sandbox_id);
        Ok(stopped)
    }

    pub(crate) fn with_record_op<T>(
        &self,
        sandbox_id: SandboxId,
        operation: impl FnOnce() -> SandboxResult<T>,
    ) -> SandboxResult<T> {
        let (incarnation, op) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            (record.incarnation, Arc::clone(&record.op))
        };
        let _guard = self.lock_op(sandbox_id, incarnation, &op)?;
        operation()
    }

    /// Lock a record's operation mutex, then reject the lock if the record was replaced while waiting.
    pub(crate) fn lock_op<'a>(
        &self,
        sandbox_id: SandboxId,
        incarnation: u64,
        op: &'a Mutex<()>,
    ) -> SandboxResult<RecordOpGuard<'a>> {
        let guard = op
            .lock()
            .map_err(|_| SandboxError::provider("sandbox operation lock poisoned"))?;
        let held = HeldRecordOpGuard::enter(sandbox_id);
        if !self
            .lock_state()?
            .incarnation_matches(sandbox_id, incarnation)
        {
            return Err(SandboxError::SandboxNotFound { sandbox_id });
        }
        Ok(RecordOpGuard {
            _guard: guard,
            _held: held,
        })
    }

    pub(crate) fn fence_of(&self, sandbox_id: SandboxId) -> SandboxResult<Fence> {
        Ok(self.lock_state()?.record(sandbox_id)?.fence())
    }

    /// Run the guest filesystem sync on a worker and stop waiting after `SYNC_DEADLINE`.
    /// The worker only holds the agent, so a late result cannot touch provider state.
    fn sync_filesystem_bounded(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let agent = Arc::clone(&self.agent);
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(agent.sync_filesystem(sandbox_id));
        });
        match receiver.recv_timeout(SYNC_DEADLINE) {
            Ok(result) => result.map_err(guest_sync_error),
            Err(RecvTimeoutError::Timeout) => Err(SandboxError::provider(format!(
                "guest filesystem sync timed out after {}ms; sandbox was not stopped",
                SYNC_DEADLINE.as_millis()
            ))),
            Err(RecvTimeoutError::Disconnected) => Err(SandboxError::provider(
                "guest filesystem sync worker exited; sandbox was not stopped",
            )),
        }
    }

    /// Persist a launch state, then commit it in memory. A failed save leaves memory unchanged.
    fn set_launch(&self, sandbox_id: SandboxId, launch: LaunchState) -> SandboxResult<()> {
        let (disk, mut persisted) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            (record.disk.clone(), persisted_record(record, &record.info))
        };
        persisted.launch_state = launch;
        let disk = disk
            .ok_or_else(|| SandboxError::provider(format!("sandbox has no disk: {sandbox_id}")))?;
        self.disk.save_sandbox_record(&disk, &persisted)?;
        self.lock_state()?.record_mut(sandbox_id)?.launch = launch;
        Ok(())
    }

    /// Record `Launching` on disk immediately before the VM process is spawned.
    fn mark_launching(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.set_launch(sandbox_id, LaunchState::Launching)
    }

    /// Clear an unproven liveness flag once the recorded runtime pid is proven dead.
    fn reprobe_liveness(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let mut state = self.lock_state()?;
        let record = state.record_mut(sandbox_id)?;
        if record.liveness_unproven && record.runtime_pid.is_some_and(host_process_definitely_dead)
        {
            record.liveness_unproven = false;
        }
        Ok(())
    }

    pub(crate) fn stop_sandbox_sync(&self, sandbox_id: SandboxId) -> SandboxResult<SandboxInfo> {
        self.stop_sandbox_with(sandbox_id, false)
    }

    /// Stop a sandbox. With `best_effort_sync`, a failed or timed-out guest sync is logged and teardown still runs.
    fn stop_sandbox_with(
        &self,
        sandbox_id: SandboxId,
        best_effort_sync: bool,
    ) -> SandboxResult<SandboxInfo> {
        self.with_record_op(sandbox_id, || {
            self.stop_locked(sandbox_id, best_effort_sync)
        })
    }

    /// Stop body. The caller must hold the record op lock.
    fn stop_locked(
        &self,
        sandbox_id: SandboxId,
        best_effort_sync: bool,
    ) -> SandboxResult<SandboxInfo> {
        self.reprobe_liveness(sandbox_id)?;
        let (status, persistent, persist_processes, unproven) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            (
                record.info.status,
                record.info.persistent,
                record.info.persist_processes,
                record.liveness_unproven,
            )
        };
        if status == SandboxStatus::Stopped && persistent {
            return self.info_of(sandbox_id);
        }
        if status == SandboxStatus::Stopped {
            let info = self.info_of(sandbox_id)?;
            let disk = self.lock_state()?.record(sandbox_id)?.disk.clone();
            if let Some(disk) = disk {
                self.cleanup_disk_and_ca(sandbox_id, &disk)?;
            }
            self.remove_reservation(sandbox_id);
            return Ok(info);
        }
        if unproven {
            return Err(unproven_liveness_error(sandbox_id));
        }
        if status == SandboxStatus::Running && persist_processes && !self.config.process_persistence
        {
            return Err(SandboxError::unsupported("persistent_processes"));
        }
        if status == SandboxStatus::Running && persistent {
            if let Err(error) = self.sync_filesystem_bounded(sandbox_id) {
                if !best_effort_sync {
                    return Err(error);
                }
                eprintln!(
                    "guest-sandbox: best-effort filesystem sync skipped sandbox_id={sandbox_id}: {error}"
                );
            }
        }

        let mut process_stopped_by_save = false;
        if status == SandboxStatus::Running && persist_processes {
            let (process, disk) = {
                let state = self.lock_state()?;
                let record = state.record(sandbox_id)?;
                (record.process.clone(), record.disk.clone())
            };
            if let (Some(handle), Some(disk)) = (process.as_ref(), disk.as_ref()) {
                match self
                    .process
                    .pause_and_save_and_stop(handle, disk.path.as_path())
                {
                    Ok(_) => {
                        process_stopped_by_save = true;
                        if let Err(error) =
                            self.agent.export_commands(sandbox_id).and_then(|commands| {
                                write_persisted_commands(disk.path.as_path(), &commands)
                            })
                        {
                            eprintln!(
                                "guest-sandbox: failed persisting command metadata sandbox_id={sandbox_id}: {error}"
                            );
                        }
                    }
                    Err(error) if best_effort_sync => {
                        eprintln!(
                            "guest-sandbox: best-effort VM state save failed during shutdown sandbox_id={sandbox_id}: {error}"
                        );
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        if status != SandboxStatus::Stopped {
            self.teardown_running_sandbox(sandbox_id, process_stopped_by_save)?;
        }

        let stopped = self.advance(sandbox_id, SandboxStatus::Stopped, Some(&[]))?;
        if persistent {
            let mut state = self.lock_state()?;
            let record = state.record_mut(sandbox_id)?;
            record.process = None;
            record.network = None;
            record.agent_socket = None;
            record.runtime_pid = None;
            record.launch = LaunchState::Stopped;
            record.bump_generation()?;
            return Ok(stopped);
        }
        let disk = {
            let state = self.lock_state()?;
            state.record(sandbox_id)?.disk.clone()
        };
        if let Some(disk) = disk {
            self.cleanup_disk_and_ca(sandbox_id, &disk)?;
        }
        self.remove_reservation(sandbox_id);
        Ok(stopped)
    }

    fn teardown_running_sandbox(
        &self,
        sandbox_id: SandboxId,
        process_stopped_by_save: bool,
    ) -> SandboxResult<()> {
        let now = self.clock.now_unix_ms();
        let mut state = self.lock_state()?;
        state.record_mut(sandbox_id)?.begin_stop(now)?;
        state.clear_desired_services(sandbox_id);
        drop(state);

        let (process, network, routes) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            (
                record.process.clone(),
                record.network.clone(),
                record.info.routes.clone(),
            )
        };
        let revoke_result = self.revoke_target_services(sandbox_id, None);
        let process_result = if process_stopped_by_save {
            Ok(())
        } else {
            process
                .as_ref()
                .map_or(Ok(()), |handle| self.process.stop(handle))
        };
        let proxy_result = if revoke_result.is_ok() {
            self.proxy.stop_all(sandbox_id)
        } else {
            Ok(())
        };
        let network_result = network.as_ref().map_or(Ok(()), |handle| {
            self.stop_sandbox_network(sandbox_id, handle)
        });
        let route_result = self.routes.release(sandbox_id, &routes);
        let agent_result = if process_stopped_by_save {
            self.agent.detach_transport(sandbox_id)
        } else {
            self.agent.unregister(sandbox_id)
        };
        first_cleanup_error([
            revoke_result,
            process_result,
            network_result,
            proxy_result,
            route_result,
            agent_result,
        ])
    }

    #[allow(clippy::too_many_lines)]
    fn resume_sandbox_sync(&self, sandbox_id: SandboxId) -> SandboxResult<SandboxInfo> {
        self.with_record_op(sandbox_id, || {
            let (
                starting,
                disk,
                runtime,
                source_image_path,
                route_requests,
                policy,
                persisted_policy,
                local_mounts,
            ) = {
                let state = self.lock_state()?;
                let record = state.record(sandbox_id)?;
                if record.info.status == SandboxStatus::Running {
                    return Ok(record.info.clone());
                }
                if !record.info.persistent {
                    return Err(SandboxError::invalid_request(format!(
                        "only persistent sandboxes can be resumed: {sandbox_id}"
                    )));
                }
                if record.info.status != SandboxStatus::Stopped {
                    return Err(SandboxError::invalid_request(format!(
                        "sandbox is not stopped: {sandbox_id}"
                    )));
                }
                if record.liveness_unproven {
                    return Err(unproven_liveness_error(sandbox_id));
                }
                let disk = record.disk.clone().ok_or_else(|| {
                    SandboxError::provider(format!("sandbox has no disk: {sandbox_id}"))
                })?;
                if !record.spec.local_mounts.is_empty() {
                    for (other_id, other) in &state.sandboxes {
                        if *other_id == sandbox_id || other.spec.local_mounts.is_empty() {
                            continue;
                        }
                        crate::check_cross_sandbox_host_mount_overlaps(
                            &record.spec.local_mounts,
                            &other.spec.local_mounts,
                        )?;
                    }
                }
                (
                    record.info.clone(),
                    disk,
                    record.spec.runtime.clone(),
                    record.spec.source_image_path.clone(),
                    record.spec.route_requests.clone(),
                    record.policy.clone(),
                    record.persisted_policy.clone(),
                    record.spec.local_mounts.clone(),
                )
            };
            let validated_mounts =
                self.revalidate_persisted_host_mounts(&local_mounts, starting.persist_processes)?;
            let process_mounts = assign_process_mount_tags(&validated_mounts);
            let has_saved_state =
                starting.persist_processes && self.process.has_saved_state(disk.path.as_path());
            if starting.persist_processes {
                if !self.config.process_persistence {
                    return Err(SandboxError::unsupported("persistent_processes"));
                }
                if has_saved_state {
                    self.process.validate_restore(disk.path.as_path())?;
                }
            }
            let boot_mode = if has_saved_state {
                DiskBootMode::RestoreFromState
            } else {
                DiskBootMode::ExistingDisk
            };
            let policy = if self.config.initial_deny_all {
                Some(SetNetworkPolicyRequest::from_policy(
                    NetworkPolicy::deny_all(),
                ))
            } else {
                match restore_network_policy(policy, persisted_policy, self.clock.now_unix_ms())? {
                    Some(restored) => Some(restored),
                    None if matches!(
                        starting.network_policy.as_ref().map(|p| p.mode),
                        Some(crate::RedactedNetworkPolicyMode::AllowAll)
                    ) =>
                    {
                        Some(SetNetworkPolicyRequest::from_policy(NetworkPolicy {
                            mode: crate::NetworkPolicyMode::AllowAll,
                            rules: Vec::new(),
                            subnets: crate::SubnetPolicy::default(),
                        }))
                    }
                    None => None,
                }
            };
            self.set_launch(sandbox_id, LaunchState::NotLaunched)?;
            {
                let now = self.clock.now_unix_ms();
                let mut state = self.lock_state()?;
                state.clear_desired_services(sandbox_id);
                state.rotate_session_on_resume(sandbox_id, now)?;
            }
            self.advance(sandbox_id, SandboxStatus::Starting, None)?;

            self.boot_runtime(
                sandbox_id,
                &BootPlan {
                    architecture: starting.architecture,
                    runtime,
                    disk: &disk,
                    source_image_path,
                    resources: Some(starting.resources),
                    boot_mode,
                    persist_processes: starting.persist_processes,
                    routes: &route_requests,
                    policy,
                    mounts: &process_mounts,
                },
                None,
            )
        })
    }

    pub(crate) fn bootstrap_egress(
        &self,
        sandbox_id: SandboxId,
        network: &NetworkHandle,
    ) -> SandboxResult<()> {
        let trust = egress_trust::bootstrap_egress_trust(
            self.agent.as_ref(),
            network,
            sandbox_id,
            self.clock.now_unix_ms(),
        )?;
        if self.config.credential_broker && trust.is_none() {
            return Err(SandboxError::provider(
                "broker trust must be installed before guest admission",
            ));
        }
        Ok(())
    }

    fn mount_guest_shares(
        &self,
        sandbox_id: SandboxId,
        mounts: &[ProcessMountSpec],
    ) -> SandboxResult<()> {
        for mount in mounts {
            self.agent
                .mount_share(
                    sandbox_id,
                    mount.tag.clone(),
                    mount.guest_path.clone(),
                    mount.read_only,
                )
                .map_err(|error| match error {
                    AgentOperationError::Operation(err) => err,
                    AgentOperationError::Control(err) => SandboxError::provider(format!(
                        "failed mounting host share {} at {}: {err}",
                        mount.tag, mount.guest_path
                    )),
                })?;
        }
        Ok(())
    }

    fn protected_runtime_paths(&self) -> Vec<std::path::PathBuf> {
        let mut paths = vec![
            self.config.root_dir.clone(),
            crate::runtime::default_cache_root_dir(),
        ];
        if !self.config.base_image_path.as_os_str().is_empty() {
            // Protect the base image file itself (both configured path and canonical
            // symlink target) so even a base image placed directly in a temp directory
            // or symlinked outside its parent cannot be exposed via a host mount.
            paths.push(self.config.base_image_path.clone());
            if let Ok(canonical) = std::fs::canonicalize(&self.config.base_image_path) {
                paths.push(canonical);
            }
            if let Some(parent) = self.config.base_image_path.parent() {
                let canonical_temp = std::fs::canonicalize(std::env::temp_dir())
                    .unwrap_or_else(|_| std::env::temp_dir());
                let canonical_parent =
                    std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                if !parent.as_os_str().is_empty()
                    && parent != std::env::temp_dir()
                    && canonical_parent != canonical_temp
                {
                    paths.push(canonical_parent);
                }
            }
        }
        paths
    }

    fn validate_host_mounts(
        &self,
        mounts: &[HostMountSpec],
        persist_processes: bool,
    ) -> SandboxResult<Vec<HostMountSpec>> {
        if mounts.is_empty() {
            return Ok(Vec::new());
        }
        if !self.config.supports_host_mounts {
            return Err(SandboxError::unsupported(
                "host_mounts: live host directory mounts are not supported by this provider (use `--copy` to upload a local directory into the sandbox)",
            ));
        }
        if persist_processes {
            return Err(SandboxError::unsupported(
                "persistent_processes_with_mounts: opt-in host directory mounts cannot be combined with `persistent: \"processes\"` because Apple Virtualization.framework forbids live VM memory save/restore with VirtioFS shares attached",
            ));
        }
        let validated = validate_host_mount_specs(mounts)?;
        let protected = self.protected_runtime_paths();
        let protected_refs: Vec<&std::path::Path> =
            protected.iter().map(PathBuf::as_path).collect();
        crate::reject_host_mounts_overlapping_paths(&validated, &protected_refs)?;
        Ok(validated)
    }

    fn revalidate_persisted_host_mounts(
        &self,
        mounts: &[HostMountSpec],
        persist_processes: bool,
    ) -> SandboxResult<Vec<HostMountSpec>> {
        if mounts.is_empty() {
            return Ok(Vec::new());
        }
        if !self.config.supports_host_mounts {
            return Err(SandboxError::unsupported(
                "host_mounts: live host directory mounts are not supported by this provider (use `--copy` to upload a local directory into the sandbox)",
            ));
        }
        if persist_processes {
            return Err(SandboxError::unsupported(
                "persistent_processes_with_mounts: opt-in host directory mounts cannot be combined with `persistent: \"processes\"` because Apple Virtualization.framework forbids live VM memory save/restore with VirtioFS shares attached",
            ));
        }
        let validated = crate::revalidate_persisted_host_mount_specs(mounts)?;
        let protected = self.protected_runtime_paths();
        let protected_refs: Vec<&std::path::Path> =
            protected.iter().map(PathBuf::as_path).collect();
        crate::reject_host_mounts_overlapping_paths(&validated, &protected_refs)?;
        Ok(validated)
    }

    fn attach_disk(&self, sandbox_id: SandboxId, disk: &DiskHandle) -> SandboxResult<()> {
        let mut state = self.lock_state()?;
        state.record_mut(sandbox_id)?.disk = Some(disk.clone());
        Ok(())
    }

    fn attach_network(&self, sandbox_id: SandboxId, network: &NetworkHandle) -> SandboxResult<()> {
        self.lock_state()?.record_mut(sandbox_id)?.network = Some(network.clone());
        Ok(())
    }

    fn attach_process(&self, sandbox_id: SandboxId, process: &ProcessHandle) -> SandboxResult<()> {
        let mut state = self.lock_state()?;
        let record = state.record_mut(sandbox_id)?;
        record.runtime_pid = process.runtime_pid();
        record.launch = match record.runtime_pid {
            Some(pid) => LaunchState::Launched { pid },
            None => LaunchState::Launching,
        };
        record.process = Some(process.clone());
        Ok(())
    }

    pub(crate) fn info_of(&self, sandbox_id: SandboxId) -> SandboxResult<SandboxInfo> {
        let state = self.lock_state()?;
        Ok(state.record(sandbox_id)?.info.clone())
    }

    pub(crate) fn persist_current(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let info = self.info_of(sandbox_id)?;
        self.persist_info(sandbox_id, &info)
    }

    /// Save the record as it would look with `info`, without changing memory.
    fn persist_info(&self, sandbox_id: SandboxId, info: &SandboxInfo) -> SandboxResult<()> {
        let (disk, persisted) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            (record.disk.clone(), persisted_record(record, info))
        };
        let disk = disk
            .ok_or_else(|| SandboxError::provider(format!("sandbox has no disk: {sandbox_id}")))?;
        self.disk.save_sandbox_record(&disk, &persisted)
    }

    /// Persist the next status before committing it in memory.
    fn advance(
        &self,
        sandbox_id: SandboxId,
        next: SandboxStatus,
        routes: Option<&[SandboxRoute]>,
    ) -> SandboxResult<SandboxInfo> {
        let now = self.clock.now_unix_ms();
        let (persisted, disk) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            let mut candidate = record.next_info(next, now)?;
            if let Some(routes) = routes {
                candidate.routes = routes.to_vec();
            }
            (persisted_record(record, &candidate), record.disk.clone())
        };
        let disk = disk
            .ok_or_else(|| SandboxError::provider(format!("sandbox has no disk: {sandbox_id}")))?;
        self.disk.save_sandbox_record(&disk, &persisted)?;
        let mut state = self.lock_state()?;
        let record = state.record_mut(sandbox_id)?;
        record.transition_to(next, now)?;
        if let Some(routes) = routes {
            record.info.routes = routes.to_vec();
        }
        Ok(record.info.clone())
    }

    /// Keep a live VM's handles and block liveness until it is proven dead. Callers persist `Failed` first.
    fn hold_unproven(
        &self,
        fence: Fence,
        network: Option<&NetworkHandle>,
        process: Option<&ProcessHandle>,
        error: SandboxError,
    ) -> SandboxError {
        if !self.fence_is_current(fence) {
            return error;
        }
        let Ok(mut state) = self.lock_state() else {
            return error;
        };
        let Ok(record) = state.record_mut(fence.sandbox_id) else {
            return error;
        };
        if let Some(network) = network {
            record.network = Some(network.clone());
        }
        if let Some(process) = process {
            record.runtime_pid = process.runtime_pid();
            record.process = Some(process.clone());
        }
        record.liveness_unproven = true;
        error
    }

    /// Advance the runtime generation at the start of every boot or resume, so fences from earlier runs go stale.
    fn begin_boot(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.lock_state()?.record_mut(sandbox_id)?.bump_generation()
    }

    /// Release network, proxy, routes, and agent for a persistent `Failed` sandbox. Disk and status stay.
    /// A VM whose liveness is unproven is never signaled.
    /// Failed-record teardown body. The caller must hold the record op lock.
    fn teardown_failed_locked(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let fence = self.fence_of(sandbox_id)?;
        let (routes, process, network) = {
            let mut state = self.lock_state()?;
            let record = state.record_mut(sandbox_id)?;
            if record.info.status != SandboxStatus::Failed {
                return Ok(());
            }
            let routes = record.info.routes.clone();
            let process = if record.liveness_unproven {
                None
            } else {
                record.process.clone()
            };
            (routes, process, record.network.clone())
        };
        let persist = self.persist_failed(sandbox_id);
        let teardown =
            match self.teardown_failed(fence, &routes, process.as_ref(), network.as_ref()) {
                Ok(()) => {
                    self.lock_state()?.record_mut(sandbox_id)?.network = None;
                    None
                }
                Err(TeardownFailure::VmAlive(detail) | TeardownFailure::Cleanup(detail)) => {
                    Some(detail)
                }
            };
        match (persist, teardown) {
            (None, None) => Ok(()),
            (Some(persist_error), None) => Err(SandboxError::provider(format!(
                "failed record may not be durable on disk: {persist_error}"
            ))),
            (None, Some(detail)) => Err(SandboxError::provider(detail)),
            (Some(persist_error), Some(detail)) => Err(SandboxError::provider(format!(
                "{detail}; failed record may not be durable on disk: {persist_error}"
            ))),
        }
    }

    fn clear_routes(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.lock_state()?
            .record_mut(sandbox_id)?
            .info
            .routes
            .clear();
        Ok(())
    }

    /// Persist `Failed` with no routes before teardown. Memory keeps its routes unless the save succeeds.
    /// A save error still makes memory `Failed` (fail-closed) and is returned for reporting.
    fn persist_failed(&self, sandbox_id: SandboxId) -> Option<SandboxError> {
        let durable = match self.info_of(sandbox_id) {
            Ok(mut info) if info.status == SandboxStatus::Failed => {
                info.routes.clear();
                self.persist_info(sandbox_id, &info)
                    .and_then(|()| self.clear_routes(sandbox_id))
            }
            _ => self
                .advance(sandbox_id, SandboxStatus::Failed, Some(&[]))
                .map(drop),
        };
        let error = durable.err()?;
        if let Ok(mut state) = self.lock_state() {
            let now = self.clock.now_unix_ms();
            if let Ok(record) = state.record_mut(sandbox_id) {
                let _ = record.mark_failed(now);
            }
        }
        Some(error)
    }

    /// Stop every resource of a failed sandbox. Each step runs even when the VM stop fails.
    fn teardown_failed(
        &self,
        fence: Fence,
        routes: &[SandboxRoute],
        process: Option<&ProcessHandle>,
        network: Option<&NetworkHandle>,
    ) -> Result<(), TeardownFailure> {
        let sandbox_id = fence.sandbox_id;
        if let Ok(mut state) = self.lock_state() {
            state.clear_desired_services(sandbox_id);
        }
        let revoke_result = self.revoke_target_services(sandbox_id, None);
        let proxy_result = if revoke_result.is_ok() {
            self.proxy.stop_all(sandbox_id)
        } else {
            Ok(())
        };
        let vm_result = process.map_or(Ok(()), |handle| self.process.stop(handle));
        let network_result = network.map_or(Ok(()), |handle| {
            self.stop_sandbox_network(sandbox_id, handle)
        });
        let route_result = self.routes.release(sandbox_id, routes);
        let agent_result = self.agent.unregister(sandbox_id);
        let cleanup = first_cleanup_error([
            revoke_result,
            proxy_result,
            network_result,
            route_result,
            agent_result,
        ])
        .err();
        match (vm_result, cleanup) {
            (Ok(()), None) => Ok(()),
            (Ok(()), Some(cleanup_error)) => Err(TeardownFailure::Cleanup(format!(
                "cleanup also failed: {cleanup_error}"
            ))),
            (Err(stop_error), cleanup) => {
                let cleanup_note = cleanup.map_or_else(String::new, |error| {
                    format!("; cleanup also failed: {error}")
                });
                Err(TeardownFailure::VmAlive(format!(
                    "process stop failed, disk preserved: {stop_error}{cleanup_note}"
                )))
            }
        }
    }

    /// Failure handler body for a fenced sandbox: persist `Failed`, then tear everything down.
    fn fail_and_teardown(&self, fence: Fence, failure: SandboxError) -> SandboxError {
        if !self.fence_is_current(fence) {
            return failure;
        }
        let handles = self.lock_state().ok().and_then(|mut state| {
            let record = state.record_mut(fence.sandbox_id).ok()?;
            let routes = record.info.routes.clone();
            Some((routes, record.process.clone(), record.network.clone()))
        });
        let failure = with_persist(failure, self.persist_failed(fence.sandbox_id));
        let Some((routes, process, network)) = handles else {
            return failure;
        };
        match self.teardown_failed(fence, &routes, process.as_ref(), network.as_ref()) {
            Ok(()) => failure,
            Err(TeardownFailure::VmAlive(detail)) => {
                self.hold_unproven(fence, None, process.as_ref(), annotate(&failure, detail))
            }
            Err(TeardownFailure::Cleanup(detail)) => annotate(&failure, detail),
        }
    }

    /// Tear down a partly started runtime. Any failed teardown preserves handles and disk for retry.
    fn abort_runtime(
        &self,
        sandbox_id: SandboxId,
        cleanup: BootCleanup<'_>,
        error: SandboxError,
    ) -> SandboxError {
        let BootCleanup {
            network,
            process,
            routes,
            disk,
        } = cleanup;
        let fence = match self.fence_of(sandbox_id) {
            Ok(fence) => fence,
            Err(fence_error) => return fence_error,
        };
        let error = if disk.is_none() {
            with_persist(error, self.persist_failed(sandbox_id))
        } else {
            error
        };
        match self.teardown_failed(fence, routes, process, network) {
            Ok(()) => {}
            Err(TeardownFailure::VmAlive(detail)) => {
                let error = with_persist(error, self.persist_failed(sandbox_id));
                return self.hold_unproven(fence, network, process, annotate(&error, detail));
            }
            Err(TeardownFailure::Cleanup(detail)) => {
                let error = with_persist(error, self.persist_failed(sandbox_id));
                return annotate(&error, detail);
            }
        }
        let disk_result = disk.map_or(Ok(()), |handle| {
            self.cleanup_disk_and_ca(sandbox_id, handle)
        });
        match disk_result {
            Ok(()) => {
                if disk.is_some() {
                    self.remove_reservation(sandbox_id);
                }
                error
            }
            Err(disk_error) => {
                let error = with_persist(error, self.persist_failed(sandbox_id));
                annotate(&error, format!("cleanup also failed: {disk_error}"))
            }
        }
    }

    fn attach_runtime(
        &self,
        sandbox_id: SandboxId,
        process: &ProcessHandle,
        requests: &[CreateSandboxRouteRequest],
    ) -> SandboxResult<Vec<SandboxRoute>> {
        let agent_socket = if let Some(endpoint) = process.agent_socket_endpoint() {
            Some(
                self.agent
                    .register_protocol_endpoint(sandbox_id, endpoint)?,
            )
        } else {
            self.agent.register(sandbox_id)?;
            None
        };
        self.lock_state()?
            .record_mut(sandbox_id)?
            .agent_socket
            .clone_from(&agent_socket);
        self.start_routes(sandbox_id, agent_socket.as_ref(), requests)
    }

    pub(crate) fn mark_failed_with(
        &self,
        sandbox_id: SandboxId,
        error: SandboxError,
    ) -> SandboxError {
        let marked = self.lock_state().and_then(|mut state| {
            let now = self.clock.now_unix_ms();
            state.record_mut(sandbox_id)?.mark_failed(now)
        });
        match marked {
            Ok(()) => with_persist(error, self.persist_failed(sandbox_id)),
            Err(mark_error) => SandboxError::provider(format!(
                "{error}; failed to mark sandbox failed: {mark_error}"
            )),
        }
    }

    fn resolve_sandbox_id_sync(&self, name_or_id: &str) -> SandboxResult<SandboxId> {
        self.lock_state()?
            .resolve(name_or_id)
            .ok_or_else(|| SandboxError::sandbox_name_not_found(name_or_id))
    }

    fn list_sandboxes_sync(
        &self,
        request: &ListSandboxesRequest,
    ) -> SandboxResult<ListSandboxesResponse> {
        let infos: Vec<SandboxInfo> = {
            let state = self.lock_state()?;
            state
                .sandboxes
                .values()
                .map(|record| record.info.clone())
                .collect()
        };
        list_sandboxes_page(infos, request)
    }

    /// Remove expired snapshots from in-memory state and delete their disk directories.
    pub(crate) fn reap_expired_snapshots_sync(&self) -> SandboxResult<Vec<SnapshotId>> {
        let now = self.clock.now_unix_ms();
        let expired: Vec<SnapshotId> = {
            let mut state = self.lock_state()?;
            let ids: Vec<SnapshotId> = state
                .snapshots
                .iter()
                .filter_map(|(&id, snapshot)| snapshot_is_expired(snapshot, now).then_some(id))
                .collect();
            for id in &ids {
                state.snapshots.remove(id);
            }
            ids
        };
        for snapshot_id in &expired {
            match self.disk.delete_snapshot(*snapshot_id) {
                Ok(()) | Err(SandboxError::SnapshotNotFound { .. }) => {}
                Err(error) => {
                    eprintln!(
                        "guest-sandbox: failed deleting expired snapshot {snapshot_id}: {error}"
                    );
                }
            }
        }
        Ok(expired)
    }

    pub(crate) fn evict_excess_snapshots_sync(
        &self,
        sandbox_id: SandboxId,
        rule: KeepLastSnapshots,
        sandbox_expiration_ms: Option<u64>,
    ) -> SandboxResult<()> {
        let now = self.clock.now_unix_ms();
        let (to_delete, to_update): (Vec<SnapshotId>, Vec<SnapshotInfo>) = {
            let mut state = self.lock_state()?;
            let excess =
                crate::excess_snapshot_ids(state.snapshots.values(), sandbox_id, rule.count);
            if rule.delete_evicted {
                for id in &excess {
                    state.snapshots.remove(id);
                }
                (excess, Vec::new())
            } else if rule.expiration.is_some() {
                let mut delete = Vec::new();
                let mut update = Vec::new();
                for id in excess {
                    if let Some(snapshot) = state.snapshots.get_mut(&id) {
                        snapshot.expires_at_unix_ms =
                            snapshot_expires_at(snapshot.created_at_unix_ms, sandbox_expiration_ms);
                        if snapshot_is_expired(snapshot, now) {
                            delete.push(id);
                        } else {
                            update.push(snapshot.clone());
                        }
                    }
                }
                for id in &delete {
                    state.snapshots.remove(id);
                }
                (delete, update)
            } else {
                (Vec::new(), Vec::new())
            }
        };
        for snapshot in to_update {
            if let Err(error) = self.disk.save_snapshot_record(&snapshot) {
                eprintln!(
                    "guest-sandbox: failed updating evicted snapshot {} expiry: {error}",
                    snapshot.id
                );
            }
        }
        for snapshot_id in to_delete {
            match self.disk.delete_snapshot(snapshot_id) {
                Ok(()) | Err(SandboxError::SnapshotNotFound { .. }) => {}
                Err(error) => {
                    eprintln!(
                        "guest-sandbox: failed deleting evicted snapshot {snapshot_id}: {error}"
                    );
                }
            }
        }
        Ok(())
    }

    fn get_snapshot_sync(&self, snapshot_id: SnapshotId) -> SandboxResult<SnapshotInfo> {
        self.reap_expired_snapshots_sync()?;
        self.lock_state()?
            .snapshots
            .get(&snapshot_id)
            .cloned()
            .ok_or_else(|| SandboxError::snapshot_not_found(snapshot_id))
    }

    pub(crate) fn list_snapshots_sync(
        &self,
        request: &ListSnapshotsRequest,
    ) -> SandboxResult<ListSnapshotsResponse> {
        self.reap_expired_snapshots_sync()?;
        let state = self.lock_state()?;
        let snapshots: Vec<SnapshotInfo> = state.snapshots.values().cloned().collect();
        list_snapshots_page(
            snapshots,
            &state.names,
            |sandbox_id| state.sandboxes.contains_key(&sandbox_id),
            request,
        )
    }

    fn delete_snapshot_sync(&self, snapshot_id: SnapshotId) -> SandboxResult<()> {
        self.reap_expired_snapshots_sync()?;
        self.disk.delete_snapshot(snapshot_id)?;
        self.lock_state()?.snapshots.remove(&snapshot_id);
        Ok(())
    }

    /// Shutdown action for one record, decided from its status under the record op lock.
    fn shutdown_one_locked(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let (persistent, status) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            (record.info.persistent, record.info.status)
        };
        if !persistent {
            self.delete_sandbox_unlocked(sandbox_id).map(drop)
        } else if matches!(
            status,
            SandboxStatus::Running | SandboxStatus::Starting | SandboxStatus::Stopping
        ) {
            self.stop_locked(sandbox_id, true).map(drop)
        } else if status == SandboxStatus::Failed {
            self.teardown_failed_locked(sandbox_id)
        } else {
            Ok(())
        }
    }

    fn shutdown_sandboxes_sync(&self) -> SandboxResult<Vec<SandboxInfo>> {
        let ids: Vec<SandboxId> = self.lock_state()?.sandboxes.keys().copied().collect();
        let mut first_error = None;
        for sandbox_id in ids {
            match self.with_record_op(sandbox_id, || self.shutdown_one_locked(sandbox_id)) {
                Ok(()) | Err(SandboxError::SandboxNotFound { .. }) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        let infos = {
            let state = self.lock_state()?;
            state
                .sandboxes
                .values()
                .map(|record| record.info.clone())
                .collect()
        };
        first_error.map_or(Ok(infos), Err)
    }

    /// Check the sandbox is running and its network healthy. Callers outside the op lock use this.
    pub(crate) fn ensure_running(&self, sandbox_id: SandboxId) -> SandboxResult<Fence> {
        let (fence, network) = self.running_network(sandbox_id)?;
        self.network
            .ensure_healthy(&network)
            .map(|()| fence)
            .map_err(|error| self.fenced_network_failure(fence, error))
    }

    /// Same check as `ensure_running`, for callers that already hold the record op lock.
    pub(crate) fn ensure_running_held(&self, sandbox_id: SandboxId) -> SandboxResult<Fence> {
        let (fence, network) = self.running_network(sandbox_id)?;
        self.network
            .ensure_healthy(&network)
            .map(|()| fence)
            .map_err(|error| self.fail_sandbox_after_network_error(fence, error))
    }

    fn running_network(&self, sandbox_id: SandboxId) -> SandboxResult<(Fence, NetworkHandle)> {
        let state = self.lock_state()?;
        let record = state.record(sandbox_id)?;
        match record.info.status {
            SandboxStatus::Running => {}
            SandboxStatus::Stopped => return Err(SandboxError::sandbox_stopped(sandbox_id)),
            _ => {
                return Err(SandboxError::invalid_request(format!(
                    "sandbox is not running: {sandbox_id}"
                )));
            }
        }
        let network = record.network.clone().ok_or_else(|| {
            SandboxError::provider(format!("sandbox network backend is missing: {sandbox_id}"))
        })?;
        Ok((record.fence(), network))
    }

    pub(crate) fn fence_op(&self, fence: Fence) -> Option<Arc<Mutex<()>>> {
        let state = self.lock_state().ok()?;
        state
            .record(fence.sandbox_id)
            .ok()
            .map(|record| Arc::clone(&record.op))
    }

    fn fence_is_current(&self, fence: Fence) -> bool {
        self.lock_state().is_ok_and(|state| state.is_current(fence))
    }

    pub(crate) fn fence_is_running(&self, fence: Fence) -> bool {
        self.lock_state().is_ok_and(|state| state.is_running(fence))
    }

    /// Failure handler for callers outside the op lock. It takes the op lock, then acts only if the fence is current.
    pub(crate) fn fenced_network_failure(&self, fence: Fence, error: SandboxError) -> SandboxError {
        let Some(op) = self.fence_op(fence) else {
            return error;
        };
        let Ok(_guard) = op.lock() else {
            return error;
        };
        let _held = HeldRecordOpGuard::enter(fence.sandbox_id);
        self.fail_sandbox_after_network_error(fence, error)
    }

    /// Control-failure counterpart of `fenced_network_failure`.
    pub(crate) fn fenced_control_failure(
        &self,
        fence: Fence,
        operation: &str,
        error: AgentOperationError,
    ) -> SandboxError {
        let Some(op) = self.fence_op(fence) else {
            return SandboxError::provider(format!(
                "{operation} failed; sandbox {} is no longer current",
                fence.sandbox_id
            ));
        };
        let Ok(_guard) = op.lock() else {
            return SandboxError::provider("sandbox operation lock poisoned");
        };
        let _held = HeldRecordOpGuard::enter(fence.sandbox_id);
        self.fail_sandbox_after_control_error(fence, operation, error)
    }

    pub(crate) fn network_handle(&self, sandbox_id: SandboxId) -> SandboxResult<NetworkHandle> {
        let state = self.lock_state()?;
        state
            .sandboxes
            .get(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?
            .network
            .clone()
            .ok_or_else(|| {
                SandboxError::provider(format!("sandbox network backend is missing: {sandbox_id}"))
            })
    }

    /// Mark a running sandbox failed after a network error. A stopped, replaced, or non-running sandbox is left alone.
    pub(crate) fn fail_sandbox_after_network_error(
        &self,
        fence: Fence,
        error: SandboxError,
    ) -> SandboxError {
        if !self.fence_is_running(fence) {
            return error;
        }
        let failure = SandboxError::provider(format!(
            "sandbox network backend failed; sandbox {} marked failed: {error}",
            fence.sandbox_id
        ));
        self.fail_and_teardown(fence, failure)
    }

    pub(crate) fn fail_sandbox_after_control_error(
        &self,
        fence: Fence,
        operation: &str,
        error: AgentOperationError,
    ) -> SandboxError {
        let sandbox_id = fence.sandbox_id;
        let control_error = match error {
            AgentOperationError::Operation(error) => return error,
            AgentOperationError::Control(error) => error,
        };
        if !self.fence_is_running(fence) {
            return SandboxError::provider(format!(
                "{operation} failed; sandbox {sandbox_id} is no longer running: {control_error}"
            ));
        }

        if let Some(disposition) = control_error.health_probe_free_disposition() {
            return SandboxError::provider(format!(
                "{operation} {disposition}; sandbox {sandbox_id} remains running: {control_error}"
            ));
        }

        let health = self.agent.probe_health(sandbox_id);
        if !control_error.is_state_loss() && matches!(health, AgentHealth::SameInstance { .. }) {
            if diagnostics_enabled() {
                eprintln!(
                    "guest-sandbox: control operation failed but agent identity is stable sandbox_id={sandbox_id} operation={operation} error={control_error} health={health:?}"
                );
            }
            return SandboxError::provider(format!(
                "{operation} failed; guest agent is still healthy and sandbox {sandbox_id} remains running: {control_error}"
            ));
        }

        if !self.fence_is_current(fence) {
            return SandboxError::provider(format!("{operation} failed: {control_error}"));
        }
        let process_diagnostics = self
            .lock_state()
            .ok()
            .and_then(|state| {
                state
                    .record(sandbox_id)
                    .ok()
                    .and_then(|record| record.process.clone())
            })
            .map_or_else(
                || "process=missing".to_string(),
                |handle| handle.diagnostics(),
            );
        let failure = SandboxError::provider(format!(
            "{operation} failed; sandbox {sandbox_id} marked failed: {control_error}; health={health:?}; process={process_diagnostics}"
        ));
        self.fail_and_teardown(fence, failure)
    }

    fn disk_handle(&self, sandbox_id: SandboxId) -> SandboxResult<DiskHandle> {
        let state = self.lock_state()?;
        let record = state
            .sandboxes
            .get(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        record
            .disk
            .clone()
            .ok_or_else(|| SandboxError::provider(format!("sandbox has no disk: {sandbox_id}")))
    }

    fn cleanup_disk_and_ca(&self, sandbox_id: SandboxId, disk: &DiskHandle) -> SandboxResult<()> {
        let ca_path = egress_ca_keypair_path(sandbox_id, disk.path.as_path());
        self.disk.cleanup(disk)?;
        if let Some(ca_path) = ca_path {
            match std::fs::remove_file(&ca_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(SandboxError::provider(format!(
                        "failed to remove egress CA keypair at {}: {error}",
                        ca_path.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn sync_guest_clock(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let now_ms = self.clock.now_unix_ms();
        let unix_seconds = i64::try_from(now_ms / 1_000)
            .map_err(|_| SandboxError::provider("host clock timestamp overflow"))?;
        let subsec_nanos = u32::try_from((now_ms % 1_000) * 1_000_000)
            .map_err(|_| SandboxError::provider("host clock subsecond overflow"))?;
        self.agent
            .set_clock(sandbox_id, unix_seconds, subsec_nanos)
            .map_err(|error| match error {
                AgentOperationError::Operation(err) => err,
                AgentOperationError::Control(err) => {
                    SandboxError::provider(format!("guest clock sync failed after restore: {err}"))
                }
            })
    }

    fn validate_create_request(
        &self,
        request: &CreateSandboxRequest,
    ) -> SandboxResult<CreateSelection> {
        let _ = VmResources::from_request(request.resources)?;
        validate_default_env(&request.env)?;
        if let Some(rule) = request.keep_last_snapshots {
            rule.validate()?;
        }
        if request.persist_processes && !request.persistent {
            return Err(SandboxError::invalid_request(
                "persist_processes requires persistent = true",
            ));
        }
        if request.persist_processes && !self.config.process_persistence {
            return Err(SandboxError::unsupported("persistent_processes"));
        }
        let local_mounts =
            self.validate_host_mounts(&request.local_mounts, request.persist_processes)?;
        if request.image.is_some() && request.snapshot_id.is_some() {
            return Err(SandboxError::invalid_request(
                "image and snapshot_id cannot both be specified",
            ));
        }
        if request.image.is_some() && request.runtime.is_some() {
            return Err(SandboxError::invalid_request(
                "image and runtime cannot both be specified",
            ));
        }

        let default_arch = self
            .config
            .supported_architectures
            .first()
            .copied()
            .unwrap_or(SandboxArchitecture::Arm64);

        if let Some(image_ref) = request.image.as_deref() {
            let mut selection = self.resolve_image_selection(image_ref, request.architecture)?;
            selection.local_mounts = local_mounts;
            return Ok(selection);
        }

        if let Some(snapshot_id) = request.snapshot_id {
            let mut selection = self.resolve_snapshot_selection(
                snapshot_id,
                request.runtime.as_deref(),
                request.architecture,
            )?;
            selection.local_mounts = local_mounts;
            return Ok(selection);
        }

        let architecture = request.architecture.unwrap_or(default_arch);
        if !self.config.supported_architectures.contains(&architecture) {
            return Err(SandboxError::unsupported("architecture"));
        }
        if architecture != self.config.base_image_architecture {
            return Err(SandboxError::unsupported("architecture"));
        }

        let runtime = request
            .runtime
            .clone()
            .unwrap_or_else(|| self.config.default_runtime.clone());
        if !self.config.supported_runtimes.contains(&runtime) {
            return Err(SandboxError::unsupported("runtime"));
        }
        let source_image_path = self
            .disk
            .source_image_path(None, &self.config.base_image_path)?;

        Ok(CreateSelection {
            architecture,
            runtime,
            source_image_path,
            image: None,
            default_cwd: None,
            disk_lease: None,
            local_mounts,
        })
    }

    fn resolve_image_selection(
        &self,
        image_ref: &str,
        requested_arch: Option<SandboxArchitecture>,
    ) -> SandboxResult<CreateSelection> {
        if let Some(req_arch) = requested_arch {
            if !self.config.supported_architectures.contains(&req_arch) {
                return Err(SandboxError::unsupported("architecture"));
            }
        }
        let image_resolver = self
            .images
            .as_ref()
            .ok_or_else(|| SandboxError::unsupported("image"))?;
        let resolved = image_resolver.resolve(image_ref, requested_arch)?;
        if !self
            .config
            .supported_architectures
            .contains(&resolved.architecture)
        {
            return Err(SandboxError::unsupported("architecture"));
        }
        Ok(CreateSelection {
            architecture: resolved.architecture,
            runtime: self.config.default_runtime.clone(),
            source_image_path: resolved.disk_path,
            image: Some(resolved.image_ref),
            default_cwd: resolved.default_cwd,
            disk_lease: resolved.disk_lease,
            local_mounts: Vec::new(),
        })
    }

    fn resolve_snapshot_selection(
        &self,
        snapshot_id: SnapshotId,
        requested_runtime: Option<&str>,
        requested_arch: Option<SandboxArchitecture>,
    ) -> SandboxResult<CreateSelection> {
        self.reap_expired_snapshots_sync()?;
        let runtime = requested_runtime
            .map_or_else(|| self.config.default_runtime.clone(), ToString::to_string);
        if !self.config.supported_runtimes.contains(&runtime) {
            return Err(SandboxError::unsupported("runtime"));
        }
        let snapshot = self.lock_state()?.snapshots.get(&snapshot_id).cloned();
        let disk_arch = snapshot
            .as_ref()
            .and_then(|s| s.architecture)
            .unwrap_or(self.config.base_image_architecture);
        if requested_arch.is_some_and(|req| req != disk_arch) {
            return Err(SandboxError::invalid_request(
                "requested architecture does not match snapshot architecture",
            ));
        }
        if !self.config.supported_architectures.contains(&disk_arch) {
            return Err(SandboxError::unsupported("architecture"));
        }
        let source_image_path = self
            .disk
            .source_image_path(Some(snapshot_id), &self.config.base_image_path)?;
        Ok(CreateSelection {
            architecture: disk_arch,
            runtime,
            source_image_path,
            image: snapshot.as_ref().and_then(|s| s.image.clone()),
            default_cwd: snapshot.and_then(|s| s.default_cwd),
            disk_lease: None,
            local_mounts: Vec::new(),
        })
    }

    fn reserve_sandbox(
        &self,
        info: SandboxInfo,
        spec: RetainedSpec,
    ) -> SandboxResult<(u64, Arc<Mutex<()>>)> {
        let mut state = self.lock_state()?;
        if !spec.local_mounts.is_empty() {
            for other in state.sandboxes.values() {
                if other.spec.local_mounts.is_empty() {
                    continue;
                }
                crate::check_cross_sandbox_host_mount_overlaps(
                    &spec.local_mounts,
                    &other.spec.local_mounts,
                )?;
            }
        }
        let sandbox_id = info.id;
        let incarnation = state.insert(SandboxRecord::new(info, spec))?;
        let op = Arc::clone(&state.record(sandbox_id)?.op);
        Ok((incarnation, op))
    }

    fn remove_reservation(&self, sandbox_id: SandboxId) {
        if let Ok(mut state) = self.lock_state() {
            state.remove(sandbox_id);
        }
    }

    pub(crate) fn lock_state(&self) -> SandboxResult<std::sync::MutexGuard<'_, RuntimeState>> {
        self.state
            .lock()
            .map_err(|_| SandboxError::provider("sandbox provider state lock poisoned"))
    }

    /// Merge sandbox-level default environment values underneath caller- and session-level env.
    fn apply_default_env(
        &self,
        sandbox_id: SandboxId,
        env: &mut BTreeMap<String, String>,
    ) -> SandboxResult<()> {
        let default_env = {
            let state = self.lock_state()?;
            state.record(sandbox_id)?.spec.default_env.clone()
        };
        for (key, value) in default_env {
            env.entry(key).or_insert(value);
        }
        Ok(())
    }

    fn network_diagnostics_sync(&self) -> SandboxResult<GuestSandboxNetworkDiagnostics> {
        let state = self.lock_state()?;
        let sandboxes = state
            .sandboxes
            .values()
            .filter_map(|record| record.network.as_ref())
            .map(NetworkHandle::runtime_diagnostics)
            .collect::<SandboxResult<Vec<_>>>()?;
        Ok(GuestSandboxNetworkDiagnostics {
            backend: self.config.network_backend_name.clone(),
            sandboxes,
        })
    }
}

/// Outcome of a failure teardown that did not fully succeed.
enum TeardownFailure {
    /// The VM stop failed, so the process and disk must be held.
    VmAlive(String),
    /// The VM stopped but a later cleanup step failed.
    Cleanup(String),
}

fn annotate(error: &SandboxError, detail: impl std::fmt::Display) -> SandboxError {
    SandboxError::provider(format!("{error}; {detail}"))
}

fn with_persist(error: SandboxError, persist: Option<SandboxError>) -> SandboxError {
    match persist {
        None => error,
        Some(persist_error) => annotate(
            &error,
            format!("Failed state may not be durable on disk: {persist_error}"),
        ),
    }
}

pub(crate) fn first_cleanup_error(
    results: impl IntoIterator<Item = SandboxResult<()>>,
) -> SandboxResult<()> {
    results
        .into_iter()
        .collect::<SandboxResult<Vec<_>>>()
        .map(drop)
}

impl SandboxProvider for ManagedSandboxProvider {
    fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities> {
        let mut features = vec![
            SandboxFeature::Commands,
            SandboxFeature::Files,
            SandboxFeature::Routes,
            SandboxFeature::TimeoutExtension,
            SandboxFeature::Snapshots,
            SandboxFeature::NetworkPolicy,
            SandboxFeature::UserlandSpawning,
            SandboxFeature::InteractivePty,
        ];
        if self.config.supports_service_registration {
            features.push(SandboxFeature::ServiceRegistration);
        }
        if self.network.supports_embedded_scb() {
            features.push(SandboxFeature::CredentialBinding);
        }
        if self.config.process_persistence {
            features.push(SandboxFeature::ProcessPersistence);
        }
        if self.config.supports_host_mounts {
            features.push(SandboxFeature::HostMounts);
        }
        provider_future(Ok(SandboxCapabilities {
            provider: self.config.provider_name.clone(),
            architectures: self.config.supported_architectures.clone(),
            features,
        }))
    }

    fn network_diagnostics(&self) -> ProviderFuture<'_, Option<GuestSandboxNetworkDiagnostics>> {
        provider_future(self.network_diagnostics_sync().map(Some))
    }

    fn create_sandbox(&self, request: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        blocking_provider_future(move || provider.create_sandbox_sync(&request))
    }

    fn fork_sandbox(
        &self,
        source_id: SandboxId,
        request: ForkSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        blocking_provider_future(move || provider.fork_sandbox_sync(source_id, &request))
    }

    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        provider_future(self.get_sandbox_sync(sandbox_id))
    }

    fn delete_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        blocking_provider_future(move || provider.delete_sandbox_sync(sandbox_id))
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        mut request: CreateCommandRequest,
    ) -> ProviderFuture<'_, CommandInfo> {
        if !self.config.command_deadlines {
            request.timeout_ms = None;
        }
        let provider = self.clone();
        blocking_provider_future(move || {
            let fence = provider.ensure_running(sandbox_id)?;
            provider.apply_default_env(sandbox_id, &mut request.env)?;
            provider
                .agent
                .create_command(sandbox_id, request, provider.clock.now_unix_ms())
                .map_err(|error| {
                    provider.fenced_control_failure(fence, "guest command dispatch", error)
                })
        })
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
    ) -> ProviderFuture<'_, CommandInfo> {
        let provider = self.clone();
        blocking_provider_future(move || {
            let fence = provider.ensure_running(sandbox_id)?;
            provider
                .agent
                .get_command(sandbox_id, command_id, wait, provider.clock.now_unix_ms())
                .map_err(|error| {
                    provider.fenced_control_failure(fence, "guest command readback", error)
                })
        })
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, CommandInfo> {
        let provider = self.clone();
        blocking_provider_future(move || {
            let fence = provider.ensure_running(sandbox_id)?;
            provider
                .agent
                .signal_command(sandbox_id, command_id, signal, provider.clock.now_unix_ms())
                .map_err(|error| {
                    provider.fenced_control_failure(fence, "guest command cancellation", error)
                })
        })
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> ProviderFuture<'_, WriteFilesResponse> {
        let provider = self.clone();
        blocking_provider_future(move || {
            let fence = provider.ensure_running(sandbox_id)?;
            provider
                .agent
                .write_files(sandbox_id, request)
                .map_err(|error| provider.fenced_control_failure(fence, "guest file write", error))
        })
    }

    fn extend_timeout(
        &self,
        sandbox_id: SandboxId,
        request: ExtendSandboxTimeoutRequest,
    ) -> ProviderFuture<'_, SandboxTimeoutInfo> {
        provider_future(self.extend_timeout_sync(sandbox_id, request))
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> ProviderFuture<'_, ReadFileResponse> {
        let provider = self.clone();
        blocking_provider_future(move || {
            validate_file_path(&request.path)?;
            let fence = provider.ensure_running(sandbox_id)?;
            provider
                .agent
                .read_file(sandbox_id, request)
                .map_err(|error| provider.fenced_control_failure(fence, "guest file read", error))
        })
    }

    fn update_sandbox(
        &self,
        sandbox_id: SandboxId,
        request: UpdateSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        blocking_provider_future(move || provider.update_sandbox_sync(sandbox_id, request))
    }

    fn set_network_policy(
        &self,
        sandbox_id: SandboxId,
        request: SetNetworkPolicyRequest,
    ) -> ProviderFuture<'_, ()> {
        let provider = self.clone();
        blocking_provider_future(move || {
            provider.with_record_op(sandbox_id, || {
                provider.set_network_policy_sync(sandbox_id, request)
            })
        })
    }

    fn set_sandbox_services(
        &self,
        sandbox_id: SandboxId,
        request: SetSandboxServicesRequest,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        let provider = self.clone();
        blocking_provider_future(move || provider.set_sandbox_services_sync(sandbox_id, &request))
    }

    fn get_sandbox_services(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        provider_future(self.get_sandbox_services_sync(sandbox_id))
    }

    fn embedded_scb_proxy(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Option<guest_sandbox_scb::ScbProxy>> {
        let result = (|| {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            Ok(record
                .network
                .as_ref()
                .and_then(NetworkHandle::embedded_scb_proxy))
        })();
        provider_future(result)
    }

    fn embedded_scb_session(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Option<crate::EmbeddedScbSession>> {
        let result = (|| {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            let Some(network) = record.network.as_ref() else {
                return Ok(None);
            };
            let Some(proxy) = network.embedded_scb_proxy() else {
                return Ok(None);
            };
            Ok(Some(crate::EmbeddedScbSession {
                session_id: record.info.current_session_id,
                proxy,
                shutdown: network.shutdown_receiver(),
            }))
        })();
        provider_future(result)
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
    ) -> ProviderFuture<'_, SnapshotInfo> {
        let provider = self.clone();
        blocking_provider_future(move || {
            provider.with_record_op(sandbox_id, || {
                let fence = provider.ensure_running_held(sandbox_id)?;
                let disk = provider.disk_handle(sandbox_id)?;
                let request_expiration_ms = request.expiration_ms;
                let mut snapshot = provider
                    .agent
                    .create_snapshot(sandbox_id, request, provider.clock.now_unix_ms())
                    .map_err(|error| {
                        provider.fail_sandbox_after_control_error(fence, "guest snapshot", error)
                    })?;
                let info = provider.info_of(sandbox_id)?;
                let keep_last = info.keep_last_snapshots;
                let sandbox_expiration_ms = info.snapshot_expiration_ms;
                let effective_expiration = crate::effective_snapshot_expiration(
                    request_expiration_ms,
                    keep_last,
                    sandbox_expiration_ms,
                );
                snapshot.expires_at_unix_ms =
                    snapshot_expires_at(snapshot.created_at_unix_ms, effective_expiration);
                snapshot.source_session_id = Some(info.current_session_id);
                snapshot.source_sandbox_name = info.name;
                snapshot.architecture = Some(info.architecture);
                snapshot.image = info.image;
                snapshot.default_cwd = info.default_cwd;
                provider.run_quiesced(
                    sandbox_id,
                    || provider.disk.create_snapshot(&disk, &snapshot),
                    |()| {
                        let _ = provider.disk.delete_snapshot(snapshot.id);
                    },
                )?;
                provider
                    .lock_state()?
                    .snapshots
                    .insert(snapshot.id, snapshot.clone());
                if let Some(rule) = keep_last {
                    provider.evict_excess_snapshots_sync(
                        sandbox_id,
                        rule,
                        sandbox_expiration_ms,
                    )?;
                }
                Ok(snapshot)
            })
        })
    }

    fn resolve_sandbox_id(&self, name_or_id: &str) -> ProviderFuture<'_, SandboxId> {
        provider_future(self.resolve_sandbox_id_sync(name_or_id))
    }

    fn resolve_session(
        &self,
        session_id: crate::SessionId,
    ) -> ProviderFuture<'_, crate::ResolvedSession> {
        let result = (|| self.lock_state()?.resolve_session(session_id))();
        provider_future(result)
    }

    fn list_sandboxes(
        &self,
        request: ListSandboxesRequest,
    ) -> ProviderFuture<'_, ListSandboxesResponse> {
        provider_future(self.list_sandboxes_sync(&request))
    }

    fn stop_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        blocking_provider_future(move || provider.stop_sandbox_sync(sandbox_id))
    }

    fn resume_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let provider = self.clone();
        blocking_provider_future(move || provider.resume_sandbox_sync(sandbox_id))
    }

    fn get_snapshot(&self, snapshot_id: SnapshotId) -> ProviderFuture<'_, SnapshotInfo> {
        let provider = self.clone();
        blocking_provider_future(move || provider.get_snapshot_sync(snapshot_id))
    }

    fn list_snapshots(
        &self,
        request: ListSnapshotsRequest,
    ) -> ProviderFuture<'_, ListSnapshotsResponse> {
        let provider = self.clone();
        blocking_provider_future(move || provider.list_snapshots_sync(&request))
    }

    fn delete_snapshot(&self, snapshot_id: SnapshotId) -> ProviderFuture<'_, ()> {
        let provider = self.clone();
        blocking_provider_future(move || provider.delete_snapshot_sync(snapshot_id))
    }

    fn shutdown_sandboxes(&self) -> ProviderFuture<'_, Vec<SandboxInfo>> {
        let provider = self.clone();
        blocking_provider_future(move || provider.shutdown_sandboxes_sync())
    }

    fn check_pty_ready(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, ()> {
        let provider = self.clone();
        blocking_provider_future(move || {
            let _fence = provider.ensure_running(sandbox_id)?;
            provider.agent.check_pty_ready(sandbox_id)
        })
    }

    fn open_pty_stream(
        &self,
        sandbox_id: SandboxId,
        mut request: StartPtyRequest,
    ) -> ProviderFuture<'_, PtySessionStream> {
        let provider = self.clone();
        Box::pin(async move {
            let _fence = provider.ensure_running(sandbox_id)?;
            provider.apply_default_env(sandbox_id, &mut request.env)?;
            let (socket, enriched) = provider.agent.prepare_pty_session(sandbox_id, request)?;
            open_agent_pty_stream(socket, enriched).await
        })
    }
}

pub(crate) fn persisted_record(record: &SandboxRecord, info: &SandboxInfo) -> DiskSandboxRecord {
    let network_policy = record_network_policy(record);
    let mut persisted_info = info.clone();
    if matches!(
        network_policy,
        PersistedNetworkPolicy::RequiresSecretReapply
    ) {
        persisted_info.network_policy = None;
    }
    DiskSandboxRecord {
        info: persisted_info,
        runtime: record.spec.runtime.clone(),
        timeout_ms: record.spec.timeout_ms,
        routes: record.spec.route_requests.clone(),
        launch_state: match info.status {
            SandboxStatus::Stopped => LaunchState::Stopped,
            _ => record.launch,
        },
        network_policy,
        local_mounts: record.spec.local_mounts.clone(),
        retired_sessions: record.retired_sessions.clone(),
        default_env: record.spec.default_env.clone(),
    }
}

fn record_network_policy(record: &SandboxRecord) -> PersistedNetworkPolicy {
    match &record.policy {
        Some(request) => persisted_network_policy(request),
        None => record.persisted_policy.clone(),
    }
}

enum RecoveredLife {
    Keep { unproven: bool },
    Discard,
}

/// Decide a recovered sandbox from its stored status and launch state.
///
/// A stored `Failed` stays `Failed`. Only a persistent sandbox with a disk and a proven-dead or
/// never-started launch becomes resumable. An unproven launch blocks liveness until re-probed.
fn recover_status(
    record: &mut SandboxRecord,
    persistent: bool,
    disk_exists: bool,
    proven_dead: bool,
    now_unix_ms: u64,
) -> SandboxResult<RecoveredLife> {
    let launch = record.launch;
    let unproven = match launch {
        LaunchState::Launching => true,
        LaunchState::Launched { .. } => !proven_dead,
        LaunchState::NotLaunched | LaunchState::Stopped => false,
    };
    if !persistent {
        if !unproven {
            return Ok(RecoveredLife::Discard);
        }
        record.mark_failed(now_unix_ms)?;
        return Ok(RecoveredLife::Keep { unproven: true });
    }
    if record.info.status == SandboxStatus::Failed {
        return Ok(RecoveredLife::Keep { unproven });
    }
    let resumable = disk_exists
        && match launch {
            LaunchState::NotLaunched | LaunchState::Stopped => true,
            LaunchState::Launched { .. } => proven_dead,
            LaunchState::Launching => false,
        };
    if !resumable {
        record.mark_failed(now_unix_ms)?;
        return Ok(RecoveredLife::Keep { unproven });
    }
    if record.info.status != SandboxStatus::Stopped {
        if record.info.status != SandboxStatus::Stopping {
            record.transition_to(SandboxStatus::Stopping, now_unix_ms)?;
        }
        record.transition_to(SandboxStatus::Stopped, now_unix_ms)?;
    }
    record.launch = LaunchState::Stopped;
    record.runtime_pid = None;
    Ok(RecoveredLife::Keep { unproven: false })
}

/// Resources started so far during a boot, so a failure tears down exactly those.
#[derive(Clone, Copy)]
struct BootCleanup<'a> {
    network: Option<&'a NetworkHandle>,
    process: Option<&'a ProcessHandle>,
    routes: &'a [SandboxRoute],
    disk: Option<&'a DiskHandle>,
}

impl<'a> BootCleanup<'a> {
    fn with_disk(disk: Option<&'a DiskHandle>) -> Self {
        Self {
            network: None,
            process: None,
            routes: &[],
            disk,
        }
    }
}

fn create_identity(request: &CreateSandboxRequest) -> SandboxResult<(SandboxId, Option<String>)> {
    let (sandbox_id, name) = normalize_sandbox_identity(request.id, request.name.as_deref())?;
    Ok((sandbox_id.unwrap_or_else(SandboxId::new), name))
}

pub(crate) fn unproven_liveness_error(sandbox_id: SandboxId) -> SandboxError {
    SandboxError::provider(format!(
        "cannot prove the VM process is stopped for sandbox {sandbox_id}; disk preserved"
    ))
}

fn guest_sync_error(error: AgentOperationError) -> SandboxError {
    match error {
        AgentOperationError::Operation(error) => error,
        AgentOperationError::Control(error) => SandboxError::provider(format!(
            "guest filesystem sync failed; sandbox was not stopped: {error}"
        )),
    }
}

fn provider_future<T: Send + 'static>(result: SandboxResult<T>) -> ProviderFuture<'static, T> {
    Box::pin(async move { result })
}

const PERSISTED_COMMANDS_FILE: &str = "commands.json";

fn write_persisted_commands(
    sandbox_dir: &std::path::Path,
    commands: &[CommandInfo],
) -> SandboxResult<()> {
    let path = sandbox_dir.join(PERSISTED_COMMANDS_FILE);
    if commands.is_empty() {
        remove_persisted_commands(sandbox_dir);
        return Ok(());
    }
    let payload = serde_json::to_vec_pretty(commands).map_err(|error| {
        SandboxError::provider(format!("failed serializing command metadata: {error}"))
    })?;
    let nonce = &uuid::Uuid::new_v4().simple().to_string()[..12];
    let tmp_path = sandbox_dir.join(format!(".commands-{nonce}.json.tmp"));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> SandboxResult<()> {
        use std::io::Write;
        let mut file = options.open(&tmp_path).map_err(|error| {
            SandboxError::provider(format!(
                "failed creating temporary command metadata {}: {error}",
                tmp_path.display()
            ))
        })?;
        file.write_all(&payload).map_err(|error| {
            SandboxError::provider(format!(
                "failed writing temporary command metadata {}: {error}",
                tmp_path.display()
            ))
        })?;
        file.sync_all().map_err(|error| {
            SandboxError::provider(format!(
                "failed syncing temporary command metadata {}: {error}",
                tmp_path.display()
            ))
        })?;
        drop(file);
        crate::runtime::host::rename_atomic(&tmp_path, &path).map_err(|error| {
            SandboxError::provider(format!(
                "failed committing command metadata {}: {error}",
                path.display()
            ))
        })?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error);
    }
    Ok(())
}

fn load_persisted_commands(sandbox_dir: &std::path::Path) -> SandboxResult<Vec<CommandInfo>> {
    let path = sandbox_dir.join(PERSISTED_COMMANDS_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(SandboxError::provider(format!(
                "failed inspecting persisted command metadata {}: {error}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SandboxError::provider(format!(
            "persisted command metadata {} must be a regular file",
            path.display()
        )));
    }
    let bytes = std::fs::read(&path).map_err(|error| {
        SandboxError::provider(format!(
            "failed reading persisted command metadata {}: {error}",
            path.display()
        ))
    })?;
    serde_json::from_slice(&bytes).map_err(|error| {
        SandboxError::provider(format!(
            "invalid persisted command metadata {}: {error}",
            path.display()
        ))
    })
}

fn remove_persisted_commands(sandbox_dir: &std::path::Path) {
    let _ = std::fs::remove_file(sandbox_dir.join(PERSISTED_COMMANDS_FILE));
}

fn blocking_provider_future<T: Send + 'static>(
    operation: impl FnOnce() -> SandboxResult<T> + Send + 'static,
) -> ProviderFuture<'static, T> {
    Box::pin(async move {
        tokio::task::spawn_blocking(operation)
            .await
            .map_err(|error| SandboxError::provider(format!("provider task failed: {error}")))?
    })
}
