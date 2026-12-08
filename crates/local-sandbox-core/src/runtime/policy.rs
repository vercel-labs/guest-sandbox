//! Network policy normalization, leasing, persistence, and rollback for managed sandboxes.

use crate::runtime::{
    disk::PersistedNetworkPolicy,
    engine::{persisted_record, ManagedSandboxProvider},
    network::NetworkHandle,
    state::Fence,
};
use crate::{
    HostRule, NetworkPolicy, NetworkPolicyMode, SandboxError, SandboxId, SandboxInfo,
    SandboxResult, SandboxStatus, SetNetworkPolicyRequest, SubnetPolicy,
};

/// Convert a [`SetNetworkPolicyRequest`] into a validated [`NetworkPolicy`] document.
pub fn policy_from_request(request: &SetNetworkPolicyRequest) -> SandboxResult<NetworkPolicy> {
    if let Some(policy) = &request.policy {
        policy.validate()?;
        return Ok(policy.clone());
    }
    if !request.effective_demands().is_empty() {
        return Err(SandboxError::unsupported("network_policy"));
    }
    let rules = if request.mode == NetworkPolicyMode::AllowAll {
        Vec::new()
    } else {
        request
            .allowed_hosts
            .iter()
            .map(|host| HostRule {
                host: host.clone(),
                rules: Vec::new(),
            })
            .collect()
    };
    Ok(NetworkPolicy {
        mode: request.mode,
        rules,
        subnets: SubnetPolicy::default(),
    })
}

pub(crate) fn unrestricted_policy() -> SetNetworkPolicyRequest {
    SetNetworkPolicyRequest::from_policy(NetworkPolicy {
        mode: NetworkPolicyMode::AllowAll,
        rules: Vec::new(),
        subnets: SubnetPolicy::default(),
    })
}

/// Return whether `policy` grants any outbound authority (mode other than
/// `DenyAll`, or explicit subnet allow exceptions on a `DenyAll` policy).
pub(crate) fn policy_grants_outbound(policy: &NetworkPolicy) -> bool {
    policy.mode != NetworkPolicyMode::DenyAll || !policy.subnets.allow.is_empty()
}

fn request_grants_outbound(request: &SetNetworkPolicyRequest) -> bool {
    request.policy.as_ref().map_or(
        request.mode != NetworkPolicyMode::DenyAll,
        policy_grants_outbound,
    )
}

pub(crate) fn persisted_network_policy(
    request: &SetNetworkPolicyRequest,
) -> PersistedNetworkPolicy {
    let Ok(policy) = policy_from_request(request) else {
        return PersistedNetworkPolicy::RequiresSecretReapply;
    };
    if policy.has_secrets() {
        return PersistedNetworkPolicy::RequiresSecretReapply;
    }
    let expires_at_unix_ms = if policy_grants_outbound(&policy) {
        request.expires_at_unix_ms
    } else {
        None
    };
    if policy.mode == NetworkPolicyMode::AllowAll
        && policy.subnets.is_empty()
        && expires_at_unix_ms.is_none()
    {
        return PersistedNetworkPolicy::Unrestricted;
    }
    PersistedNetworkPolicy::NonSecret {
        policy,
        expires_at_unix_ms,
    }
}

pub(crate) fn restore_network_policy(
    live: Option<SetNetworkPolicyRequest>,
    persisted: PersistedNetworkPolicy,
    now_unix_ms: u64,
) -> SandboxResult<Option<SetNetworkPolicyRequest>> {
    let restored = match (live, persisted) {
        (Some(request), _) => Some(request),
        (None, PersistedNetworkPolicy::Unrestricted) => None,
        (
            None,
            PersistedNetworkPolicy::NonSecret {
                policy,
                expires_at_unix_ms,
            },
        ) => {
            let grants_outbound = policy_grants_outbound(&policy);
            let mut request = SetNetworkPolicyRequest::from_policy(policy);
            request.expires_at_unix_ms = if grants_outbound {
                expires_at_unix_ms
            } else {
                None
            };
            Some(request)
        }
        (None, PersistedNetworkPolicy::RequiresSecretReapply) => {
            return Err(SandboxError::invalid_request(
                "network_policy_reapply_required: sandbox policy carried secrets, header or query matches, or request-path forwarding before daemon restart and must have its network policy reapplied",
            ));
        }
    };
    if let Some(request) = &restored {
        if request_grants_outbound(request)
            && request
                .expires_at_unix_ms
                .is_some_and(|expiry| expiry <= now_unix_ms)
        {
            return Err(SandboxError::invalid_request(
                "network_policy_lease_expired: sandbox network policy lease expired before resume and must have its network policy reapplied",
            ));
        }
    }
    Ok(restored)
}

pub(crate) fn broker_policy_expiry(
    info: &SandboxInfo,
    grants_outbound: bool,
    now: u64,
    caller_expiry: Option<u64>,
) -> SandboxResult<Option<u64>> {
    if !grants_outbound {
        return Ok(None);
    }
    if caller_expiry.is_some_and(|expiry| expiry <= now) {
        return Err(SandboxError::invalid_request(
            "broker lease expiry must be in the future",
        ));
    }
    // The daemon refreshes every 30 minutes. A lost owner has bounded authority,
    // even when the persistent workspace has no execution deadline.
    let deadline = now.saturating_add(45 * 60 * 1000);
    let deadline = info
        .expires_at_unix_ms
        .map_or(deadline, |expires| expires.min(deadline));
    if deadline <= now {
        return Err(SandboxError::invalid_request(
            "broker grant requires a live sandbox",
        ));
    }
    Ok(Some(
        caller_expiry.map_or(deadline, |expiry| expiry.min(deadline)),
    ))
}

impl ManagedSandboxProvider {
    pub(crate) fn lease_policy(
        &self,
        sandbox_id: SandboxId,
        mut request: SetNetworkPolicyRequest,
    ) -> SandboxResult<SetNetworkPolicyRequest> {
        let policy = policy_from_request(&request)?;
        let now = self.clock.now_unix_ms();
        let grants_outbound = policy_grants_outbound(&policy);
        if policy.has_secrets() || self.config.credential_broker {
            let info = self.info_of(sandbox_id)?;
            request.expires_at_unix_ms =
                broker_policy_expiry(&info, grants_outbound, now, request.expires_at_unix_ms)?;
        } else if !grants_outbound {
            request.expires_at_unix_ms = None;
        } else if request
            .expires_at_unix_ms
            .is_some_and(|expiry| expiry <= now)
        {
            return Err(SandboxError::invalid_request(
                "network policy lease expiry must be in the future",
            ));
        }
        Ok(request)
    }

    pub(crate) fn retain_network_policy(
        &self,
        sandbox_id: SandboxId,
        policy: Option<SetNetworkPolicyRequest>,
    ) -> SandboxResult<()> {
        let mut state = self.lock_state()?;
        let record = state.record_mut(sandbox_id)?;
        record.persisted_policy = policy.as_ref().map_or(
            PersistedNetworkPolicy::Unrestricted,
            persisted_network_policy,
        );
        record.info.network_policy = policy.as_ref().map(SetNetworkPolicyRequest::redacted);
        record.policy = policy;
        Ok(())
    }

    pub(crate) fn rollback_network_policy(
        &self,
        fence: Fence,
        handle: &NetworkHandle,
        previous: Option<SetNetworkPolicyRequest>,
        error: SandboxError,
    ) -> SandboxError {
        let restored = previous.clone().unwrap_or_else(unrestricted_policy);
        if let Err(rollback) = self.network.apply_policy(handle, &restored) {
            return self.fail_sandbox_after_network_error(
                fence,
                SandboxError::provider(format!(
                    "network_policy_rollback_failed: {error}; rollback: {rollback}"
                )),
            );
        }
        if let Err(restore) = self.retain_network_policy(fence.sandbox_id, previous) {
            return self.fail_sandbox_after_network_error(fence, restore);
        }
        if let Err(bootstrap) = self.bootstrap_egress(fence.sandbox_id, handle) {
            return self.fail_sandbox_after_network_error(
                fence,
                SandboxError::provider(format!(
                    "network_policy_rollback_bootstrap_failed: {error}; rollback: {bootstrap}"
                )),
            );
        }
        if let Err(persist) = self.persist_current(fence.sandbox_id) {
            return self.fail_sandbox_after_network_error(fence, persist);
        }
        error
    }

    /// Apply a policy under the record op, then persist the acknowledgement before returning.
    /// A persist failure restores the previous policy on the network, then fails the sandbox closed.
    pub(crate) fn set_network_policy_sync(
        &self,
        sandbox_id: SandboxId,
        request: SetNetworkPolicyRequest,
    ) -> SandboxResult<()> {
        let request = self.lease_policy(sandbox_id, request)?;
        if self.info_of(sandbox_id)?.status == SandboxStatus::Stopped {
            self.retain_network_policy(sandbox_id, Some(request))?;
            return self.persist_current(sandbox_id);
        }
        let fence = self.ensure_running_held(sandbox_id)?;
        let handle = self.network_handle(sandbox_id)?;
        let previous = self.lock_state()?.record(sandbox_id)?.policy.clone();
        self.network
            .apply_policy(&handle, &request)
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
        let persisted_policy = persisted_network_policy(&request);
        let redacted_policy = request.redacted();
        let mut info = self.info_of(sandbox_id)?;
        info.network_policy = match persisted_policy {
            PersistedNetworkPolicy::RequiresSecretReapply => None,
            PersistedNetworkPolicy::Unrestricted | PersistedNetworkPolicy::NonSecret { .. } => {
                Some(redacted_policy.clone())
            }
        };
        let (disk, mut persisted) = {
            let state = self.lock_state()?;
            let record = state.record(sandbox_id)?;
            (record.disk.clone(), persisted_record(record, &info))
        };
        persisted.network_policy = persisted_policy.clone();
        let saved = disk
            .ok_or_else(|| SandboxError::provider(format!("sandbox has no disk: {sandbox_id}")))
            .and_then(|disk| self.disk.save_sandbox_record(&disk, &persisted));
        if let Err(error) = saved {
            let error = self.rollback_policy(fence, &handle, previous, error);
            return Err(self.fail_sandbox_after_network_error(fence, error));
        }
        let mut state = self.lock_state()?;
        if !state.is_current(fence) {
            return Err(SandboxError::SandboxNotFound { sandbox_id });
        }
        let record = state.record_mut(sandbox_id)?;
        record.info.network_policy = Some(redacted_policy);
        record.policy = Some(request);
        record.persisted_policy = persisted_policy;
        Ok(())
    }

    fn rollback_policy(
        &self,
        fence: Fence,
        handle: &NetworkHandle,
        previous: Option<SetNetworkPolicyRequest>,
        error: SandboxError,
    ) -> SandboxError {
        let restore = previous.unwrap_or_else(unrestricted_policy);
        match self.network.apply_policy(handle, &restore) {
            Ok(()) => error,
            Err(restore_error) => self.fail_sandbox_after_network_error(
                fence,
                SandboxError::provider(format!(
                    "{error}; policy rollback also failed: {restore_error}"
                )),
            ),
        }
    }
}
