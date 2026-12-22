//! Atomic sandbox updates (routes, timeout, and network policy) with rollback.

use crate::runtime::{
    agent::AgentSocketHandle,
    disk::PersistedNetworkPolicy,
    engine::{
        first_cleanup_error, persisted_record, unproven_liveness_error, ManagedSandboxProvider,
    },
    network::NetworkHandle,
    policy::{persisted_network_policy, policy_from_request},
    routes,
    state::Fence,
};
use crate::{
    validate_route_requests, validate_sandbox_timeout, CreateSandboxRouteRequest,
    ExtendSandboxTimeoutRequest, KeepLastSnapshotsUpdate, SandboxError, SandboxId, SandboxInfo,
    SandboxResult, SandboxRoute, SandboxStatus, SandboxTimeoutInfo, SetNetworkPolicyRequest,
    UpdateSandboxRequest,
};
use std::collections::BTreeSet;

#[derive(Default)]
struct SpecChange {
    timeout_ms: Option<u64>,
    expires_at_unix_ms: Option<u64>,
    route_requests: Option<Vec<CreateSandboxRouteRequest>>,
    routes: Option<Vec<SandboxRoute>>,
    network_policy: Option<SetNetworkPolicyRequest>,
    snapshot_expiration_ms: Option<u64>,
    keep_last_snapshots: Option<KeepLastSnapshotsUpdate>,
}

struct RouteChange {
    requests: Vec<CreateSandboxRouteRequest>,
    next_routes: Vec<SandboxRoute>,
    owned: Vec<SandboxRoute>,
    removed: Vec<SandboxRoute>,
}

struct PolicyUndo {
    handle: NetworkHandle,
    previous: Option<SetNetworkPolicyRequest>,
}

struct UpdateSnapshot {
    route_requests: Vec<CreateSandboxRouteRequest>,
    routes: Vec<SandboxRoute>,
    agent_socket: Option<AgentSocketHandle>,
    policy: Option<SetNetworkPolicyRequest>,
    status: SandboxStatus,
}

fn route_set(
    requests: &[CreateSandboxRouteRequest],
    sources: &[&[SandboxRoute]],
) -> SandboxResult<Vec<SandboxRoute>> {
    requests
        .iter()
        .map(|request| {
            sources
                .iter()
                .flat_map(|source| source.iter())
                .find(|route| route.target_port == request.target_port)
                .cloned()
                .ok_or_else(|| {
                    SandboxError::provider(format!("route has no allocation: {}", request.name))
                })
        })
        .collect()
}

impl ManagedSandboxProvider {
    pub(crate) fn start_routes(
        &self,
        sandbox_id: SandboxId,
        agent_socket: Option<&AgentSocketHandle>,
        requests: &[CreateSandboxRouteRequest],
    ) -> SandboxResult<Vec<SandboxRoute>> {
        let Some(agent_socket) = agent_socket else {
            return self.routes.allocate(sandbox_id, requests);
        };
        let mut started = Vec::with_capacity(requests.len());
        for request in requests {
            match self
                .proxy
                .start(sandbox_id, agent_socket.clone(), request.target_port)
            {
                Ok(host_port) => started.push(self.proxied_route(request, host_port)),
                Err(error) => {
                    return Err(self.rollback_routes(
                        sandbox_id,
                        Some(agent_socket),
                        &started,
                        error,
                    ))
                }
            }
        }
        Ok(started)
    }

    fn proxied_route(&self, request: &CreateSandboxRouteRequest, host_port: u16) -> SandboxRoute {
        SandboxRoute {
            name: request.name.clone(),
            protocol: request.protocol,
            target_port: request.target_port,
            url: format!(
                "{}://{}:{}",
                routes::protocol_scheme(request.protocol),
                self.config.route_host,
                host_port
            ),
        }
    }

    fn retarget_routes(
        &self,
        sandbox_id: SandboxId,
        agent_socket: Option<&AgentSocketHandle>,
        current: &[SandboxRoute],
        changed: &[CreateSandboxRouteRequest],
    ) -> SandboxResult<Vec<SandboxRoute>> {
        if changed.is_empty() {
            return Ok(Vec::new());
        }
        if agent_socket.is_none() {
            return self.routes.allocate(sandbox_id, changed);
        }
        changed
            .iter()
            .map(|request| {
                let existing = current
                    .iter()
                    .find(|route| route.target_port == request.target_port)
                    .ok_or_else(|| {
                        SandboxError::provider(format!(
                            "route has no live listener: {}",
                            request.name
                        ))
                    })?;
                Ok(self.proxied_route(request, routes::listener_port(existing)?))
            })
            .collect()
    }

    fn release_routes(
        &self,
        sandbox_id: SandboxId,
        agent_socket: Option<&AgentSocketHandle>,
        routes: &[SandboxRoute],
    ) -> SandboxResult<()> {
        if routes.is_empty() {
            return Ok(());
        }
        match agent_socket {
            Some(_) => {
                let results: Vec<SandboxResult<()>> = routes
                    .iter()
                    .map(|route| self.proxy.stop_port(sandbox_id, route.target_port))
                    .collect();
                first_cleanup_error(results)
            }
            None => self.routes.release(sandbox_id, routes),
        }
    }

    fn rollback_routes(
        &self,
        sandbox_id: SandboxId,
        agent_socket: Option<&AgentSocketHandle>,
        started: &[SandboxRoute],
        error: SandboxError,
    ) -> SandboxError {
        match self.release_routes(sandbox_id, agent_socket, started) {
            Ok(()) => error,
            Err(cleanup_error) => self.keep_live_routes_failed(
                sandbox_id,
                started,
                SandboxError::provider(format!(
                    "{error}; route rollback also failed: {cleanup_error}"
                )),
            ),
        }
    }

    fn keep_live_routes_failed(
        &self,
        sandbox_id: SandboxId,
        live: &[SandboxRoute],
        error: SandboxError,
    ) -> SandboxError {
        let adopted =
            self.lock_state().and_then(|mut state| {
                let record = state.record_mut(sandbox_id)?;
                for route in live {
                    if !record.info.routes.iter().any(|known| {
                        known.name == route.name && known.target_port == route.target_port
                    }) {
                        record.info.routes.push(route.clone());
                    }
                }
                Ok(())
            });
        match adopted {
            Ok(()) => self.mark_failed_with(sandbox_id, error),
            Err(adopt_error) => SandboxError::provider(format!(
                "{error}; failed to record live routes: {adopt_error}"
            )),
        }
    }

    fn commit_change(
        &self,
        sandbox_id: SandboxId,
        change: SpecChange,
    ) -> SandboxResult<SandboxInfo> {
        let (disk, persisted, candidate) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            let mut candidate = record.info.clone();
            if let Some(expires) = change.expires_at_unix_ms {
                candidate.expires_at_unix_ms = Some(expires);
            }
            if let Some(timeout_ms) = change.timeout_ms {
                candidate.timeout_ms = Some(timeout_ms);
            }
            if let Some(routes) = &change.routes {
                candidate.routes.clone_from(routes);
            }
            if let Some(policy) = &change.network_policy {
                candidate.network_policy = Some(policy.redacted());
            }
            if let Some(snapshot_expiration_ms) = change.snapshot_expiration_ms {
                candidate.snapshot_expiration_ms = Some(snapshot_expiration_ms);
            }
            if let Some(keep_last_snapshots) = change.keep_last_snapshots {
                candidate.keep_last_snapshots = keep_last_snapshots.into_policy();
            }
            let mut persisted = persisted_record(record, &candidate);
            if let Some(timeout_ms) = change.timeout_ms {
                persisted.timeout_ms = Some(timeout_ms);
            }
            if let Some(requests) = &change.route_requests {
                persisted.routes.clone_from(requests);
            }
            if let Some(policy) = &change.network_policy {
                let next_persisted = persisted_network_policy(policy);
                if matches!(
                    next_persisted,
                    PersistedNetworkPolicy::RequiresSecretReapply
                ) {
                    persisted.info.network_policy = None;
                }
                persisted.network_policy = next_persisted;
            }
            (record.disk.clone(), persisted, candidate)
        };
        if candidate.persistent || change.network_policy.is_some() {
            let disk = disk.ok_or_else(|| {
                SandboxError::provider(format!("sandbox has no disk: {sandbox_id}"))
            })?;
            self.disk.save_sandbox_record(&disk, &persisted)?;
        }
        let mut state = self.lock_state()?;
        let record = state.record_mut(sandbox_id)?;
        if let Some(timeout_ms) = change.timeout_ms {
            record.spec.timeout_ms = Some(timeout_ms);
        }
        if let Some(requests) = change.route_requests {
            record.spec.route_requests = requests;
        }
        if let Some(policy) = change.network_policy {
            record.persisted_policy = persisted_network_policy(&policy);
            record.policy = Some(policy);
        }
        record.info = candidate;
        Ok(record.info.clone())
    }

    pub(crate) fn update_sandbox_sync(
        &self,
        sandbox_id: SandboxId,
        mut request: UpdateSandboxRequest,
    ) -> SandboxResult<SandboxInfo> {
        request.network_policy = request
            .network_policy
            .map(|policy| self.lease_policy(sandbox_id, policy))
            .transpose()?;
        if let Some(routes) = &request.routes {
            validate_route_requests(routes)?;
        }
        if let Some(timeout_ms) = request.timeout_ms {
            validate_sandbox_timeout(timeout_ms)?;
        }
        if let Some(KeepLastSnapshotsUpdate::Set(rule)) = request.keep_last_snapshots {
            rule.validate()?;
        }
        if let Some(policy) = &request.network_policy {
            policy_from_request(policy)?;
        }
        self.with_record_op(sandbox_id, || {
            self.update_sandbox_unlocked(sandbox_id, request)
        })
    }

    fn check_update_allowed(
        &self,
        sandbox_id: SandboxId,
        request: &UpdateSandboxRequest,
    ) -> SandboxResult<()> {
        let (status, persistent, unproven) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            (
                record.info.status,
                record.info.persistent,
                record.liveness_unproven,
            )
        };
        if unproven {
            return Err(unproven_liveness_error(sandbox_id));
        }
        if request.routes.is_some() && status != SandboxStatus::Running {
            return Err(SandboxError::invalid_request(format!(
                "routes can only be updated on running sandboxes: {sandbox_id}"
            )));
        }
        let policy_allowed =
            status == SandboxStatus::Running || (status == SandboxStatus::Stopped && persistent);
        if request.network_policy.is_some() && !policy_allowed {
            return Err(SandboxError::invalid_request(format!(
                "network policy can only be updated on running or stopped persistent sandboxes: {sandbox_id}"
            )));
        }
        let timeout_allowed =
            status == SandboxStatus::Running || (status == SandboxStatus::Stopped && persistent);
        if request.timeout_ms.is_some() && !timeout_allowed {
            return Err(SandboxError::invalid_request(format!(
                "timeout can only be updated on running or stopped persistent sandboxes: {sandbox_id}"
            )));
        }
        if (request.snapshot_expiration_ms.is_some() || request.keep_last_snapshots.is_some())
            && !timeout_allowed
        {
            return Err(SandboxError::invalid_request(format!(
                "snapshot retention policy can only be updated on running or stopped persistent sandboxes: {sandbox_id}"
            )));
        }
        Ok(())
    }

    fn apply_update_policy(
        &self,
        sandbox_id: SandboxId,
        fence: Fence,
        request: Option<&SetNetworkPolicyRequest>,
        previous: Option<SetNetworkPolicyRequest>,
    ) -> SandboxResult<Option<PolicyUndo>> {
        let Some(request) = request else {
            return Ok(None);
        };
        let handle = self.network_handle(sandbox_id)?;
        self.network
            .apply_policy(&handle, request)
            .map_err(|error| {
                if matches!(&error, SandboxError::Provider { .. }) {
                    self.fail_sandbox_after_network_error(fence, error)
                } else {
                    error
                }
            })?;
        if let Err(error) = self.bootstrap_egress(sandbox_id, &handle) {
            return Err(self.rollback_network_policy(fence, &handle, previous, error));
        }
        Ok(Some(PolicyUndo { handle, previous }))
    }

    fn read_update_snapshot(&self, sandbox_id: SandboxId) -> SandboxResult<UpdateSnapshot> {
        let state = self.lock_state()?;
        let record = state.record(sandbox_id)?;
        Ok(UpdateSnapshot {
            route_requests: record.spec.route_requests.clone(),
            routes: record.info.routes.clone(),
            agent_socket: record.agent_socket.clone(),
            policy: record.policy.clone(),
            status: record.info.status,
        })
    }

    fn update_sandbox_unlocked(
        &self,
        sandbox_id: SandboxId,
        request: UpdateSandboxRequest,
    ) -> SandboxResult<SandboxInfo> {
        self.check_update_allowed(sandbox_id, &request)?;
        if request.is_empty() {
            return self.info_of(sandbox_id);
        }
        let UpdateSandboxRequest {
            routes,
            timeout_ms,
            network_policy,
            snapshot_expiration_ms,
            keep_last_snapshots,
        } = request;
        let UpdateSnapshot {
            route_requests: current_requests,
            routes: current_routes,
            agent_socket,
            policy,
            status,
        } = self.read_update_snapshot(sandbox_id)?;
        let applies_policy = network_policy.is_some() && status == SandboxStatus::Running;
        let fence = if applies_policy {
            self.ensure_running_held(sandbox_id)?
        } else {
            self.fence_of(sandbox_id)?
        };
        let undo = self.apply_update_policy(
            sandbox_id,
            fence,
            network_policy.as_ref().filter(|_| applies_policy),
            policy,
        )?;
        let change = match routes {
            Some(requests) => match self.prepare_route_change(
                sandbox_id,
                agent_socket.as_ref(),
                &current_requests,
                &current_routes,
                requests,
            ) {
                Ok(change) => Some(change),
                Err(error) => {
                    return Err(self.unwind_update(
                        fence,
                        agent_socket.as_ref(),
                        &[],
                        undo.as_ref(),
                        error,
                    ))
                }
            },
            None => None,
        };
        let (route_requests, next_routes, owned, removed) = match change {
            Some(change) => (
                Some(change.requests),
                Some(change.next_routes),
                change.owned,
                change.removed,
            ),
            None => (None, None, Vec::new(), Vec::new()),
        };
        let expires_at_unix_ms =
            timeout_ms.map(|timeout| self.clock.now_unix_ms().saturating_add(timeout));
        let info = match self.commit_change(
            sandbox_id,
            SpecChange {
                timeout_ms,
                expires_at_unix_ms,
                route_requests,
                routes: next_routes,
                network_policy,
                snapshot_expiration_ms,
                keep_last_snapshots,
            },
        ) {
            Ok(info) => info,
            Err(error) => {
                return Err(self.unwind_update(
                    fence,
                    agent_socket.as_ref(),
                    &owned,
                    undo.as_ref(),
                    error,
                ))
            }
        };
        if let Some(KeepLastSnapshotsUpdate::Set(rule)) = keep_last_snapshots {
            self.evict_excess_snapshots_sync(sandbox_id, rule, info.snapshot_expiration_ms)?;
        }
        if !removed.is_empty() {
            let removed_ports: BTreeSet<u16> =
                removed.iter().map(|route| route.target_port).collect();
            if let Err(error) = self.revoke_target_services(sandbox_id, Some(&removed_ports)) {
                return Err(self.keep_live_routes_failed(sandbox_id, &removed, error));
            }
        }
        if let Err(error) = self.release_routes(sandbox_id, agent_socket.as_ref(), &removed) {
            return Err(self.keep_live_routes_failed(sandbox_id, &removed, error));
        }
        Ok(info)
    }

    pub(crate) fn extend_timeout_sync(
        &self,
        sandbox_id: SandboxId,
        request: ExtendSandboxTimeoutRequest,
    ) -> SandboxResult<SandboxTimeoutInfo> {
        if request.additional_ms == 0 {
            return Err(SandboxError::invalid_request(
                "additional_ms must be greater than zero",
            ));
        }

        self.with_record_op(sandbox_id, || {
            let now = self.clock.now_unix_ms();
            let (persisted, disk, expires_at_unix_ms, timeout_ms) = {
                let state = self.lock_state()?;
                let record = state.record(sandbox_id)?;
                let base = record.info.expires_at_unix_ms.unwrap_or(now).max(now);
                let expires_at_unix_ms = base.saturating_add(request.additional_ms);
                let timeout_ms = record
                    .spec
                    .timeout_ms
                    .unwrap_or(0)
                    .saturating_add(request.additional_ms);
                let mut info = record.info.clone();
                info.expires_at_unix_ms = Some(expires_at_unix_ms);
                info.timeout_ms = Some(timeout_ms);
                let mut persisted = persisted_record(record, &info);
                persisted.timeout_ms = Some(timeout_ms);
                (
                    persisted,
                    record.disk.clone(),
                    expires_at_unix_ms,
                    timeout_ms,
                )
            };
            let disk = disk.ok_or_else(|| {
                SandboxError::provider(format!("sandbox has no disk: {sandbox_id}"))
            })?;
            self.disk.save_sandbox_record(&disk, &persisted)?;
            let mut state = self.lock_state()?;
            let record = state.record_mut(sandbox_id)?;
            record.info.expires_at_unix_ms = Some(expires_at_unix_ms);
            record.info.timeout_ms = Some(timeout_ms);
            record.spec.timeout_ms = Some(timeout_ms);
            Ok(SandboxTimeoutInfo { expires_at_unix_ms })
        })
    }

    fn unwind_update(
        &self,
        fence: Fence,
        agent_socket: Option<&AgentSocketHandle>,
        owned: &[SandboxRoute],
        undo: Option<&PolicyUndo>,
        error: SandboxError,
    ) -> SandboxError {
        let error = match undo {
            Some(undo) => {
                self.rollback_network_policy(fence, &undo.handle, undo.previous.clone(), error)
            }
            None => error,
        };
        self.rollback_routes(fence.sandbox_id, agent_socket, owned, error)
    }

    fn prepare_route_change(
        &self,
        sandbox_id: SandboxId,
        agent_socket: Option<&AgentSocketHandle>,
        current_requests: &[CreateSandboxRouteRequest],
        current_routes: &[SandboxRoute],
        requests: Vec<CreateSandboxRouteRequest>,
    ) -> SandboxResult<RouteChange> {
        let diff = routes::diff_routes(current_requests, &requests);
        let added = self.start_routes(sandbox_id, agent_socket, &diff.added)?;
        let retargeted =
            match self.retarget_routes(sandbox_id, agent_socket, current_routes, &diff.changed) {
                Ok(retargeted) => retargeted,
                Err(error) => {
                    return Err(self.rollback_routes(sandbox_id, agent_socket, &added, error))
                }
            };
        let owned: Vec<SandboxRoute> = if agent_socket.is_some() {
            added.clone()
        } else {
            added.iter().chain(retargeted.iter()).cloned().collect()
        };
        let removed: Vec<SandboxRoute> = current_routes
            .iter()
            .filter(|route| {
                diff.removed
                    .iter()
                    .any(|request| request.target_port == route.target_port)
            })
            .cloned()
            .collect();
        let next_routes = match route_set(&requests, &[&retargeted, &added, current_routes]) {
            Ok(next_routes) => next_routes,
            Err(error) => {
                return Err(self.rollback_routes(sandbox_id, agent_socket, &owned, error));
            }
        };
        Ok(RouteChange {
            requests,
            next_routes,
            owned,
            removed,
        })
    }
}
