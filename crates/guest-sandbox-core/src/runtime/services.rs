//! Owner-registered inter-sandbox services and two-phase target revocation.

use crate::runtime::{
    engine::ManagedSandboxProvider,
    network::{NetworkHandle, NetworkServiceSpec},
    routes,
    state::{ActiveServiceBinding, Fence, RuntimeState},
};
use crate::{
    validate_service_registration_specs, SandboxError, SandboxId, SandboxResult,
    SandboxServiceBinding, SandboxServiceProtocol, SandboxStatus, ServiceRegistrationSpec,
    SetSandboxServicesRequest,
};
use std::collections::BTreeSet;

thread_local! {
    static HELD_RECORD_OPS: std::cell::RefCell<Vec<SandboxId>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

pub(crate) struct HeldRecordOpGuard {
    sandbox_id: SandboxId,
}

impl HeldRecordOpGuard {
    pub(crate) fn enter(sandbox_id: SandboxId) -> Self {
        HELD_RECORD_OPS.with(|held| held.borrow_mut().push(sandbox_id));
        Self { sandbox_id }
    }
}

impl Drop for HeldRecordOpGuard {
    fn drop(&mut self) {
        HELD_RECORD_OPS.with(|held| {
            let mut held = held.borrow_mut();
            if let Some(pos) = held.iter().rposition(|id| *id == self.sandbox_id) {
                held.remove(pos);
            }
        });
    }
}

pub(crate) fn is_record_op_held_on_current_thread(sandbox_id: SandboxId) -> bool {
    HELD_RECORD_OPS.with(|held| held.borrow().contains(&sandbox_id))
}

pub(crate) struct RecordOpGuard<'a> {
    pub(crate) _guard: std::sync::MutexGuard<'a, ()>,
    pub(crate) _held: HeldRecordOpGuard,
}

struct ReservedServiceUpdate {
    previous_desired: Vec<ActiveServiceBinding>,
    previous_retained: Vec<ActiveServiceBinding>,
    next_bindings: Vec<ActiveServiceBinding>,
}

fn is_service_binding_target_live(state: &RuntimeState, binding: &ActiveServiceBinding) -> bool {
    state
        .sandboxes
        .get(&binding.target_sandbox_id)
        .is_some_and(|target| {
            target.info.status == SandboxStatus::Running
                && target.incarnation == binding.target_incarnation
                && target.runtime_generation == binding.target_generation
                && target.info.routes.iter().any(|route| {
                    route.target_port == binding.target_port
                        && routes::loopback_http_listener_port(route).ok()
                            == Some(binding.loopback_port)
                })
        })
}

fn network_service_specs(bindings: &[ActiveServiceBinding]) -> Vec<NetworkServiceSpec> {
    bindings
        .iter()
        .map(|binding| NetworkServiceSpec {
            host: binding.host.clone(),
            loopback_port: binding.service_endpoint.loopback_port,
            protocol: match binding.protocol {
                SandboxServiceProtocol::Http => "tls-http".to_string(),
            },
            server_certificate: binding.service_endpoint.server_certificate.clone(),
        })
        .collect()
}

impl ManagedSandboxProvider {
    pub(crate) fn get_sandbox_services_sync(
        &self,
        sandbox_id: SandboxId,
    ) -> SandboxResult<Vec<SandboxServiceBinding>> {
        let state = self.lock_state()?;
        let _ = state.record(sandbox_id)?;
        Ok(state
            .service_authority
            .get(&sandbox_id)
            .map_or_else(Vec::new, |authority| {
                authority
                    .desired
                    .iter()
                    .map(ActiveServiceBinding::to_public)
                    .collect()
            }))
    }

    pub(crate) fn set_sandbox_services_sync(
        &self,
        sandbox_id: SandboxId,
        request: &SetSandboxServicesRequest,
    ) -> SandboxResult<Vec<SandboxServiceBinding>> {
        let specs = validate_service_registration_specs(&request.services)?;
        self.with_record_op(sandbox_id, || {
            let (client_fence, client_handle) = self.running_service_client(sandbox_id)?;
            let service_guard = client_handle
                .service_sync
                .lock()
                .map_err(|_| SandboxError::provider("service sync lock poisoned"))?;
            let reserved =
                self.reserve_service_bindings(sandbox_id, client_fence, &client_handle, &specs)?;

            let service_specs = network_service_specs(&reserved.next_bindings);
            if let Err(error) = self.network.apply_services(&client_handle, &service_specs) {
                return Err(self.handle_service_apply_error(
                    sandbox_id,
                    client_fence,
                    &client_handle,
                    service_guard,
                    reserved,
                    error,
                ));
            }

            if let Some(surviving) = self.commit_applied_services_and_check_targets(
                sandbox_id,
                client_fence,
                &client_handle,
                &reserved.next_bindings,
            )? {
                let surviving_specs = network_service_specs(&surviving);
                match self
                    .network
                    .apply_services(&client_handle, &surviving_specs)
                {
                    Ok(()) => {
                        if let Ok(mut state) = self.lock_state() {
                            state.acknowledge_applied_services(
                                sandbox_id,
                                &client_handle,
                                surviving,
                            );
                        }
                    }
                    Err(sync_err) => {
                        if let Ok(mut state) = self.lock_state() {
                            state.clear_desired_services(sandbox_id);
                        }
                        let stop_err = self
                            .stop_network_holding_sync(sandbox_id, &client_handle, &service_guard)
                            .err();
                        drop(service_guard);
                        let sync_err = match stop_err {
                            Some(stop_err) => SandboxError::provider(format!(
                                "{sync_err}; network force-stop also failed: {stop_err}"
                            )),
                            None => sync_err,
                        };
                        let _ = self.fail_sandbox_after_network_error(client_fence, sync_err);
                    }
                }
                return Err(SandboxError::conflict(
                    "target sandbox state changed during service registration",
                ));
            }

            Ok(reserved
                .next_bindings
                .iter()
                .map(ActiveServiceBinding::to_public)
                .collect())
        })
    }

    fn running_service_client(
        &self,
        sandbox_id: SandboxId,
    ) -> SandboxResult<(Fence, NetworkHandle)> {
        let state = self.lock_state()?;
        let record = state.record(sandbox_id)?;
        if record.info.status != SandboxStatus::Running {
            return Err(SandboxError::conflict(format!(
                "sandbox is not running: {sandbox_id}"
            )));
        }
        let handle = record.network.clone().ok_or_else(|| {
            SandboxError::provider(format!("sandbox network backend is missing: {sandbox_id}"))
        })?;
        Ok((record.fence(), handle))
    }

    fn reserve_service_bindings(
        &self,
        sandbox_id: SandboxId,
        client_fence: Fence,
        client_handle: &NetworkHandle,
        specs: &[ServiceRegistrationSpec],
    ) -> SandboxResult<ReservedServiceUpdate> {
        let mut state = self.lock_state()?;
        if !state.is_running(client_fence) {
            return Err(SandboxError::conflict(format!(
                "sandbox is not running: {sandbox_id}"
            )));
        }
        let mut resolved = Vec::with_capacity(specs.len());
        for spec in specs {
            let target_id = state
                .resolve(&spec.target_sandbox)
                .ok_or_else(|| SandboxError::sandbox_name_not_found(&spec.target_sandbox))?;
            if target_id == sandbox_id {
                return Err(SandboxError::invalid_request(
                    "sandbox cannot register a service targeting itself",
                ));
            }
            let target = state.record(target_id)?;
            if target.info.status != SandboxStatus::Running {
                return Err(SandboxError::conflict(format!(
                    "target sandbox is not running: {}",
                    spec.target_sandbox
                )));
            }
            let route = target
                .info
                .routes
                .iter()
                .find(|route| route.target_port == spec.target_port)
                .ok_or_else(|| {
                    SandboxError::conflict(format!(
                        "target sandbox {} does not expose port {}",
                        spec.target_sandbox, spec.target_port
                    ))
                })?;
            let loopback_port = routes::loopback_http_listener_port(route)?;
            let service_endpoint =
                self.proxy
                    .service_endpoint(target_id, spec.target_port, loopback_port)?;
            resolved.push(ActiveServiceBinding {
                host: spec.host.clone(),
                target_sandbox_id: target_id,
                target_sandbox_name: target.info.name.clone(),
                target_port: spec.target_port,
                target_incarnation: target.incarnation,
                target_generation: target.runtime_generation,
                protocol: spec.protocol,
                loopback_port,
                service_endpoint,
            });
        }

        // Retain the union of prior and newly requested authority before
        // releasing `self.state`: until the network backend acknowledges `resolved`
        // (or is confirmed stopped), a concurrent teardown of either an old
        // or new target still sees this session and serializes on
        // `client_handle.service_sync` before releasing its loopback listener.
        let entry = state.service_authority.entry(sandbox_id).or_default();
        let previous_desired = entry.desired.clone();
        let previous_retained = entry.retained.clone();
        entry.handle = Some(client_handle.clone());
        entry.fence = Some(client_fence);
        entry.desired.clone_from(&resolved);
        entry.retain_all(&resolved);
        if entry.is_empty() {
            state.service_authority.remove(&sandbox_id);
        }
        Ok(ReservedServiceUpdate {
            previous_desired,
            previous_retained,
            next_bindings: resolved,
        })
    }

    fn handle_service_apply_error(
        &self,
        sandbox_id: SandboxId,
        client_fence: Fence,
        client_handle: &NetworkHandle,
        service_guard: std::sync::MutexGuard<'_, ()>,
        reserved: ReservedServiceUpdate,
        error: SandboxError,
    ) -> SandboxError {
        if matches!(&error, SandboxError::Unsupported { .. }) {
            if let Ok(mut state) = self.lock_state() {
                if state.is_current(client_fence) {
                    if reserved.previous_desired.is_empty() && reserved.previous_retained.is_empty()
                    {
                        state.service_authority.remove(&sandbox_id);
                    } else if let Some(entry) = state.service_authority.get_mut(&sandbox_id) {
                        if entry.matches_handle(client_handle) {
                            entry.desired = reserved.previous_desired;
                            entry.retained = reserved.previous_retained;
                        }
                    }
                }
            }
            return error;
        }
        // Outcome of `apply_services` is uncertain: clear desired services, but
        // keep `retained` until network backend termination is confirmed.
        if let Ok(mut state) = self.lock_state() {
            state.clear_desired_services(sandbox_id);
        }
        let stop_err = self
            .stop_network_holding_sync(sandbox_id, client_handle, &service_guard)
            .err();
        drop(service_guard);
        let error = match stop_err {
            Some(stop_err) => SandboxError::provider(format!(
                "{error}; network force-stop also failed: {stop_err}"
            )),
            None => error,
        };
        self.fail_sandbox_after_network_error(client_fence, error)
    }

    fn commit_applied_services_and_check_targets(
        &self,
        sandbox_id: SandboxId,
        client_fence: Fence,
        client_handle: &NetworkHandle,
        applied: &[ActiveServiceBinding],
    ) -> SandboxResult<Option<Vec<ActiveServiceBinding>>> {
        let mut state = self.lock_state()?;
        // The network backend just acknowledged `applied`, retiring every prior
        // binding absent from `applied`.
        state.acknowledge_applied_services(sandbox_id, client_handle, applied.to_vec());
        let current_desired = state
            .service_authority
            .get(&sandbox_id)
            .map_or_else(Vec::new, |authority| authority.desired.clone());
        let client_running = state.is_running(client_fence);
        let still_valid = client_running
            && current_desired == applied
            && applied
                .iter()
                .all(|binding| is_service_binding_target_live(&state, binding));
        if still_valid {
            return Ok(None);
        }
        let surviving: Vec<ActiveServiceBinding> = if client_running {
            current_desired
                .into_iter()
                .filter(|binding| is_service_binding_target_live(&state, binding))
                .collect()
        } else {
            Vec::new()
        };
        if let Some(entry) = state.service_authority.get_mut(&sandbox_id) {
            if entry.matches_handle(client_handle) {
                entry.desired.clone_from(&surviving);
                if entry.is_empty() {
                    state.service_authority.remove(&sandbox_id);
                }
            }
        }
        Ok(Some(surviving))
    }

    /// Stop a sandbox's network backend under `service_sync` and clear its
    /// retained service authority only once network termination is confirmed.
    pub(crate) fn stop_sandbox_network(
        &self,
        sandbox_id: SandboxId,
        handle: &NetworkHandle,
    ) -> SandboxResult<()> {
        let service_guard = handle.service_sync.lock().map_err(|_| {
            SandboxError::provider("service sync lock poisoned during network stop")
        })?;
        self.stop_network_holding_sync(sandbox_id, handle, &service_guard)
    }

    fn stop_network_holding_sync(
        &self,
        sandbox_id: SandboxId,
        handle: &NetworkHandle,
        _service_guard: &std::sync::MutexGuard<'_, ()>,
    ) -> SandboxResult<()> {
        handle.signal_shutdown();
        self.network.stop(handle)?;
        if let Ok(mut state) = self.lock_state() {
            state.confirm_network_stopped(sandbox_id, handle);
        }
        Ok(())
    }

    /// Retire every client session's stale service bindings pointing at `target_id`
    /// (all ports when `removed_ports` is `None`, or only the removed ports) before
    /// the caller releases `target_id`'s host loopback listener.
    pub(crate) fn revoke_target_services(
        &self,
        target_id: SandboxId,
        removed_ports: Option<&BTreeSet<u16>>,
    ) -> SandboxResult<()> {
        let affected: Vec<(SandboxId, Option<Fence>, NetworkHandle)> = {
            let mut state = self.lock_state()?;
            let mut affected = Vec::new();
            for (&client_id, authority) in &mut state.service_authority {
                authority.desired.retain(|binding| {
                    if binding.target_sandbox_id != target_id {
                        return true;
                    }
                    removed_ports.is_some_and(|ports| !ports.contains(&binding.target_port))
                });
                if authority.retains_target(target_id, removed_ports) {
                    if let Some(handle) = authority.handle.clone() {
                        affected.push((client_id, authority.fence, handle));
                    }
                }
            }
            state
                .service_authority
                .retain(|_, authority| !authority.is_empty());
            affected
        };

        let mut first_error = None;
        let mut failed_clients: Vec<(Fence, SandboxError)> = Vec::new();
        for (client_id, client_fence, client_handle) in affected {
            match self.revoke_client_service_bindings(
                client_id,
                client_fence,
                &client_handle,
                target_id,
                removed_ports,
            ) {
                Ok(None) => {}
                Ok(Some(failed)) => failed_clients.push(failed),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }

        for (client_fence, error) in failed_clients {
            if !self.fence_is_running(client_fence) {
                continue;
            }
            if is_record_op_held_on_current_thread(client_fence.sandbox_id) {
                let provider = self.clone();
                std::thread::spawn(move || {
                    let _ = provider.fenced_network_failure(client_fence, error);
                });
                continue;
            }
            if let Some(op) = self.fence_op(client_fence) {
                if let Ok(_guard) = op.try_lock() {
                    let _held = HeldRecordOpGuard::enter(client_fence.sandbox_id);
                    let _ = self.fail_sandbox_after_network_error(client_fence, error);
                } else {
                    let provider = self.clone();
                    std::thread::spawn(move || {
                        let _ = provider.fenced_network_failure(client_fence, error);
                    });
                }
            }
        }

        first_error.map_or(Ok(()), Err)
    }

    fn revoke_client_service_bindings(
        &self,
        client_id: SandboxId,
        client_fence: Option<Fence>,
        client_handle: &NetworkHandle,
        target_id: SandboxId,
        removed_ports: Option<&BTreeSet<u16>>,
    ) -> SandboxResult<Option<(Fence, SandboxError)>> {
        let service_guard = client_handle.service_sync.lock().map_err(|_| {
            SandboxError::provider("service sync lock poisoned during target revocation")
        })?;
        let next_bindings = {
            let state = self.lock_state()?;
            let Some(authority) = state.service_authority.get(&client_id) else {
                return Ok(None);
            };
            if !authority.matches_handle(client_handle)
                || !authority.retains_target(target_id, removed_ports)
            {
                return Ok(None);
            }
            authority.desired.clone()
        };
        let next_specs = network_service_specs(&next_bindings);
        let Err(error) = self.network.apply_services(client_handle, &next_specs) else {
            if let Ok(mut state) = self.lock_state() {
                state.acknowledge_applied_services(client_id, client_handle, next_bindings);
            }
            return Ok(None);
        };
        // Service revocation failed: clear desired services, but preserve `retained`
        // unless network backend termination is confirmed below.
        if let Ok(mut state) = self.lock_state() {
            state.clear_desired_services(client_id);
        }
        if let Err(stop_err) =
            self.stop_network_holding_sync(client_id, client_handle, &service_guard)
        {
            return Err(SandboxError::provider(format!(
                "failed to revoke service on client {client_id} ({error}) and failed to stop client network backend ({stop_err}); retaining target listener"
            )));
        }
        Ok(client_fence.map(|fence| {
            (
                fence,
                SandboxError::provider(format!(
                    "service revocation failed on client {client_id}; network backend stopped fail-closed: {error}"
                )),
            )
        }))
    }
}
