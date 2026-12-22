//! Provider state for managed sandbox lifecycle.

use crate::runtime::{
    agent::AgentSocketHandle,
    disk::{DiskHandle, LaunchState, PersistedNetworkPolicy},
    network::NetworkHandle,
    process::ProcessHandle,
    proxy::ServiceEndpoint,
};
use crate::{
    resolve_sandbox_reference, CreateSandboxRouteRequest, HostMountSpec, ResolvedSession,
    RetiredSessionInfo, SandboxError, SandboxId, SandboxInfo, SandboxResult, SandboxServiceBinding,
    SandboxServiceProtocol, SandboxStatus, SessionId, SetNetworkPolicyRequest, SnapshotId,
    SnapshotInfo, MAX_RETIRED_SESSIONS, SANDBOX_SERVICE_GUEST_PORT,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// Active runtime-resolved service binding owned by one client sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ActiveServiceBinding {
    pub(crate) host: String,
    pub(crate) target_sandbox_id: SandboxId,
    pub(crate) target_sandbox_name: Option<String>,
    pub(crate) target_port: u16,
    pub(crate) target_incarnation: u64,
    pub(crate) target_generation: u64,
    pub(crate) protocol: SandboxServiceProtocol,
    pub(crate) loopback_port: u16,
    pub(crate) service_endpoint: ServiceEndpoint,
}

impl ActiveServiceBinding {
    pub(crate) fn to_public(&self) -> SandboxServiceBinding {
        SandboxServiceBinding {
            host: self.host.clone(),
            target_sandbox_id: self.target_sandbox_id,
            target_sandbox_name: self.target_sandbox_name.clone(),
            target_port: self.target_port,
            protocol: self.protocol,
            guest_port: SANDBOX_SERVICE_GUEST_PORT,
        }
    }
}

/// Per-client service authority tracked by the managed provider.
///
/// `desired` is the client's currently configured service set (reported by
/// `get_sandbox_services` and pushed on the next `apply_services`).
/// `retained` is the conservative superset of every binding that `handle`
/// could still hold, including unacknowledged replacements, failed revocations,
/// and bindings owned by a consumer whose network shutdown is unconfirmed.
#[derive(Clone, Debug, Default)]
pub(crate) struct ClientServiceAuthority {
    pub(crate) handle: Option<NetworkHandle>,
    pub(crate) fence: Option<Fence>,
    pub(crate) desired: Vec<ActiveServiceBinding>,
    pub(crate) retained: Vec<ActiveServiceBinding>,
}

impl ClientServiceAuthority {
    pub(crate) fn is_empty(&self) -> bool {
        self.desired.is_empty() && self.retained.is_empty()
    }

    pub(crate) fn matches_handle(&self, handle: &NetworkHandle) -> bool {
        self.handle
            .as_ref()
            .is_some_and(|known| known.same_instance(handle))
    }

    pub(crate) fn retain_all(&mut self, bindings: &[ActiveServiceBinding]) {
        for binding in bindings {
            if !self.retained.contains(binding) {
                self.retained.push(binding.clone());
            }
        }
    }

    pub(crate) fn retains_target(
        &self,
        target_id: SandboxId,
        removed_ports: Option<&BTreeSet<u16>>,
    ) -> bool {
        self.retained.iter().any(|binding| {
            binding.target_sandbox_id == target_id
                && removed_ports.is_none_or(|ports| ports.contains(&binding.target_port))
        })
    }
}

/// In-memory lifecycle state for the managed sandbox provider.
#[derive(Default)]
pub(crate) struct RuntimeState {
    pub(crate) sandboxes: BTreeMap<SandboxId, SandboxRecord>,
    pub(crate) names: BTreeMap<String, SandboxId>,
    pub(crate) sessions: BTreeMap<SessionId, SandboxId>,
    pub(crate) snapshots: BTreeMap<SnapshotId, SnapshotInfo>,
    pub(crate) service_authority: BTreeMap<SandboxId, ClientServiceAuthority>,
    last_incarnation: u64,
}

/// Request-derived values kept so a stopped sandbox can be resumed.
pub(crate) struct RetainedSpec {
    pub(crate) runtime: String,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) route_requests: Vec<CreateSandboxRouteRequest>,
    pub(crate) source_image_path: PathBuf,
    pub(crate) local_mounts: Vec<HostMountSpec>,
    pub(crate) default_env: BTreeMap<String, String>,
}

/// Identity captured when an operation starts, checked again before any failure mutates state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Fence {
    pub(crate) sandbox_id: SandboxId,
    pub(crate) incarnation: u64,
    pub(crate) generation: u64,
}

/// Lifecycle record for a single sandbox.
pub(crate) struct SandboxRecord {
    pub(crate) info: SandboxInfo,
    pub(crate) spec: RetainedSpec,
    pub(crate) disk: Option<DiskHandle>,
    pub(crate) network: Option<NetworkHandle>,
    pub(crate) process: Option<ProcessHandle>,
    pub(crate) agent_socket: Option<AgentSocketHandle>,
    pub(crate) op: Arc<Mutex<()>>,
    pub(crate) liveness_unproven: bool,
    pub(crate) runtime_pid: Option<u32>,
    pub(crate) incarnation: u64,
    pub(crate) runtime_generation: u64,
    pub(crate) launch: LaunchState,
    pub(crate) policy: Option<SetNetworkPolicyRequest>,
    pub(crate) persisted_policy: PersistedNetworkPolicy,
    pub(crate) retired_sessions: Vec<RetiredSessionInfo>,
}

impl SandboxRecord {
    #[must_use]
    pub(crate) fn new(info: SandboxInfo, spec: RetainedSpec) -> Self {
        Self {
            info,
            spec,
            disk: None,
            network: None,
            process: None,
            agent_socket: None,
            op: Arc::new(Mutex::new(())),
            liveness_unproven: false,
            runtime_pid: None,
            incarnation: 0,
            runtime_generation: 0,
            launch: LaunchState::NotLaunched,
            policy: None,
            persisted_policy: PersistedNetworkPolicy::Unrestricted,
            retired_sessions: Vec::new(),
        }
    }

    pub(crate) fn fence(&self) -> Fence {
        Fence {
            sandbox_id: self.info.id,
            incarnation: self.incarnation,
            generation: self.runtime_generation,
        }
    }

    /// Return the record info as it would be after moving to `next`, without committing.
    pub(crate) fn next_info(
        &self,
        next: SandboxStatus,
        now_unix_ms: u64,
    ) -> SandboxResult<SandboxInfo> {
        let from = self.info.status;
        if !from.can_transition_to(next) {
            return Err(SandboxError::invalid_request(format!(
                "invalid sandbox transition for {}: {from:?} -> {next:?}",
                self.info.id
            )));
        }
        let mut info = self.info.clone();
        info.status = next;
        info.status_updated_at_unix_ms = now_unix_ms;
        Ok(info)
    }

    /// Move to `next` only when the core lifecycle table allows the edge.
    pub(crate) fn transition_to(
        &mut self,
        next: SandboxStatus,
        now_unix_ms: u64,
    ) -> SandboxResult<()> {
        self.info = self.next_info(next, now_unix_ms)?;
        Ok(())
    }

    /// Advance the runtime generation so fences captured before a boot or stop go stale.
    pub(crate) fn bump_generation(&mut self) -> SandboxResult<()> {
        self.runtime_generation = self
            .runtime_generation
            .checked_add(1)
            .ok_or_else(|| SandboxError::provider("sandbox runtime generation exhausted"))?;
        Ok(())
    }

    /// Enter `Stopping`, or keep an existing `Stopping` for a retried delete.
    pub(crate) fn begin_stop(&mut self, now_unix_ms: u64) -> SandboxResult<()> {
        if matches!(
            self.info.status,
            SandboxStatus::Stopping | SandboxStatus::Stopped
        ) {
            return Ok(());
        }
        self.transition_to(SandboxStatus::Stopping, now_unix_ms)
    }

    /// Enter `Failed`, or keep an existing `Failed` when a second error reports the same fault.
    pub(crate) fn mark_failed(&mut self, now_unix_ms: u64) -> SandboxResult<()> {
        if self.info.status == SandboxStatus::Failed {
            return Ok(());
        }
        self.transition_to(SandboxStatus::Failed, now_unix_ms)
    }
}

impl RuntimeState {
    /// Insert a sandbox record, assigning a fresh incarnation and rejecting duplicate ids and names.
    pub(crate) fn insert(&mut self, mut record: SandboxRecord) -> SandboxResult<u64> {
        let sandbox_id = record.info.id;
        if self.sandboxes.contains_key(&sandbox_id) {
            return Err(SandboxError::conflict(format!(
                "sandbox already exists: {sandbox_id}"
            )));
        }
        if let Some(name) = record.info.name.as_deref() {
            if self.names.contains_key(name) {
                return Err(SandboxError::conflict(format!(
                    "sandbox name already in use: {name}"
                )));
            }
        }
        let incarnation = self
            .last_incarnation
            .checked_add(1)
            .ok_or_else(|| SandboxError::provider("sandbox incarnation counter exhausted"))?;
        if let Some(name) = record.info.name.clone() {
            self.names.insert(name, sandbox_id);
        }
        self.sessions
            .insert(record.info.current_session_id, sandbox_id);
        for retired in &record.retired_sessions {
            self.sessions.insert(retired.id, sandbox_id);
        }
        self.last_incarnation = incarnation;
        record.incarnation = incarnation;
        self.sandboxes.insert(sandbox_id, record);
        Ok(incarnation)
    }

    /// Remove a sandbox record and its live name while preserving any unconfirmed network authority.
    pub(crate) fn remove(&mut self, sandbox_id: SandboxId) -> Option<SandboxRecord> {
        let record = self.sandboxes.remove(&sandbox_id)?;
        if let Some(name) = &record.info.name {
            self.names.remove(name);
        }
        self.sessions.remove(&record.info.current_session_id);
        for retired in &record.retired_sessions {
            self.sessions.remove(&retired.id);
        }
        self.clear_desired_services(sandbox_id);
        Some(record)
    }

    /// Retire the sandbox's previous session and mint a fresh [`SessionId`] for a resumed boot.
    pub(crate) fn rotate_session_on_resume(
        &mut self,
        sandbox_id: SandboxId,
        now_unix_ms: u64,
    ) -> SandboxResult<SessionId> {
        let record = self.record_mut(sandbox_id)?;
        let old_id = record.info.current_session_id;
        let old_created = if record.info.current_session_created_at_unix_ms > 0 {
            record.info.current_session_created_at_unix_ms
        } else {
            record.info.created_at_unix_ms
        };
        let old_stopped = if record.info.status_updated_at_unix_ms > 0 {
            record.info.status_updated_at_unix_ms
        } else {
            now_unix_ms
        };
        let retired = RetiredSessionInfo {
            id: old_id,
            status: record.info.status,
            created_at_unix_ms: old_created,
            stopped_at_unix_ms: old_stopped,
        };
        let new_id = SessionId::new();
        record.info.current_session_id = new_id;
        record.info.current_session_created_at_unix_ms = now_unix_ms;
        record.retired_sessions.push(retired);
        let mut evicted = Vec::new();
        if record.retired_sessions.len() > MAX_RETIRED_SESSIONS {
            let excess = record.retired_sessions.len() - MAX_RETIRED_SESSIONS;
            for old in record.retired_sessions.drain(0..excess) {
                evicted.push(old.id);
            }
        }
        for id in evicted {
            self.sessions.remove(&id);
        }
        self.sessions.insert(new_id, sandbox_id);
        Ok(new_id)
    }

    /// Resolve a [`SessionId`] to either the sandbox's current session or a retired session.
    pub(crate) fn resolve_session(&self, session_id: SessionId) -> SandboxResult<ResolvedSession> {
        let Some(&sandbox_id) = self.sessions.get(&session_id) else {
            return Err(SandboxError::session_not_found(session_id.to_string()));
        };
        let Some(record) = self.sandboxes.get(&sandbox_id) else {
            return Err(SandboxError::session_not_found(session_id.to_string()));
        };
        if record.info.current_session_id == session_id {
            return Ok(ResolvedSession::Current(record.info.clone()));
        }
        if let Some(retired) = record
            .retired_sessions
            .iter()
            .find(|entry| entry.id == session_id)
        {
            return Ok(ResolvedSession::Retired {
                sandbox: record.info.clone(),
                retired: retired.clone(),
            });
        }
        Err(SandboxError::session_not_found(session_id.to_string()))
    }

    /// Clear configured service bindings while keeping any unconfirmed network authority intact.
    pub(crate) fn clear_desired_services(&mut self, sandbox_id: SandboxId) {
        if let Some(entry) = self.service_authority.get_mut(&sandbox_id) {
            entry.desired.clear();
            if entry.is_empty() {
                self.service_authority.remove(&sandbox_id);
            }
        }
    }

    /// Narrow a session's retained authority to `applied` once `apply_services` succeeds.
    pub(crate) fn acknowledge_applied_services(
        &mut self,
        sandbox_id: SandboxId,
        handle: &NetworkHandle,
        applied: Vec<ActiveServiceBinding>,
    ) {
        if let Some(entry) = self.service_authority.get_mut(&sandbox_id) {
            if entry.matches_handle(handle) {
                entry.retained = applied;
                if entry.is_empty() {
                    self.service_authority.remove(&sandbox_id);
                }
            }
        }
    }

    /// Clear all service authority for `handle` once network termination is confirmed.
    pub(crate) fn confirm_network_stopped(
        &mut self,
        sandbox_id: SandboxId,
        handle: &NetworkHandle,
    ) {
        if self
            .service_authority
            .get(&sandbox_id)
            .is_some_and(|entry| entry.matches_handle(handle))
        {
            self.service_authority.remove(&sandbox_id);
        }
    }

    pub(crate) fn record(&self, sandbox_id: SandboxId) -> SandboxResult<&SandboxRecord> {
        self.sandboxes
            .get(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })
    }

    pub(crate) fn record_mut(
        &mut self,
        sandbox_id: SandboxId,
    ) -> SandboxResult<&mut SandboxRecord> {
        self.sandboxes
            .get_mut(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })
    }

    /// True when the live record is still the same incarnation and generation as the fence.
    pub(crate) fn is_current(&self, fence: Fence) -> bool {
        self.sandboxes.get(&fence.sandbox_id).is_some_and(|record| {
            record.incarnation == fence.incarnation && record.runtime_generation == fence.generation
        })
    }

    /// True when the fence is still current and the sandbox is `Running`.
    pub(crate) fn is_running(&self, fence: Fence) -> bool {
        self.is_current(fence)
            && self
                .sandboxes
                .get(&fence.sandbox_id)
                .is_some_and(|record| record.info.status == SandboxStatus::Running)
    }

    /// True when the live record is still the same incarnation, ignoring generation.
    pub(crate) fn incarnation_matches(&self, sandbox_id: SandboxId, incarnation: u64) -> bool {
        self.sandboxes
            .get(&sandbox_id)
            .is_some_and(|record| record.incarnation == incarnation)
    }

    /// Resolve a live sandbox by name or UUID.
    pub(crate) fn resolve(&self, name_or_id: &str) -> Option<SandboxId> {
        resolve_sandbox_reference(name_or_id, &self.names, |id| {
            self.sandboxes.contains_key(&id)
        })
        .ok()
    }
}
