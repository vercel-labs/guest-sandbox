//! Side-effect-free Stage A->B egress flow planning and request rule matching.

use crate::egress::classify::FlowClass;
use crate::policy::{
    is_reserved_service_host, is_service_vip, unmap_ip, ForwardTarget, HeaderOp, HostRule,
    PolicyMode, PolicySnapshot, RequestFacts, ServiceRoute, ServiceSnapshot,
};
use guest_sandbox_scb::GrantStore;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

/// Routing decision for one guest TCP flow.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Step {
    /// Reject and close the flow immediately.
    #[default]
    Deny,
    /// Splice or forward the flow to the verified destination without TLS interception.
    PassthroughTcp,
    /// Terminate TLS using the egress CA so L7 rules / SCB grants can be enforced.
    InterceptTls,
}

impl Step {
    /// Returns the wire/log name of this routing step.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::PassthroughTcp => "passthrough_tcp",
            Self::InterceptTls => "intercept_tls",
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable plan reason identifiers used in logs and tests.
pub const REASON_ALLOW_ALL: &str = "allow_all";
/// Admitted via an explicit `subnets.allow` CIDR.
pub const REASON_SUBNET_ALLOWED: &str = "subnet_allowed";
/// Rejected by `subnets.deny`, an expired lease, or a blocked `allow_all` range.
pub const REASON_SUBNET_DENIED: &str = "subnet_denied";
/// Rejected because subnet rules never permit loopback or unspecified addresses.
pub const REASON_LOOPBACK_DENIED: &str = "loopback_denied";
/// Rejected because traffic could not be classified under a restrictive policy.
pub const REASON_UNCLASSIFIED: &str = "unclassified";
/// Rejected because TLS/HTTP lacked a verifiable host identity.
pub const REASON_MISSING_IDENTITY: &str = "missing_identity";
/// Rejected because the host matched no rule under `allow_list` or `deny_all`.
pub const REASON_HOST_NOT_ALLOWED: &str = "host_not_allowed";
/// Admitted via a non-inspecting `HostRule`.
pub const REASON_HOST_PASSTHROUGH: &str = "host_passthrough";
/// Refused because an inspecting `HostRule` cannot run over plaintext HTTP.
pub const REASON_PLAINTEXT_TRANSFORM_REFUSE: &str = "plaintext_transform_refused";
/// Admitted for TLS MITM inspection under a `HostRule` or local service route.
pub const REASON_RULE_INSPECTION: &str = "rule_inspection";
/// Matched an ordered `RequestRule`.
pub const REASON_RULE_MATCHED: &str = "rule_matched";
/// No `RequestRule` matched on an external inspected host (forwarded untouched).
pub const REASON_NO_RULE_MATCHED: &str = "no_rule_matched_passthrough";
/// Denied because `.internal` name or `198.19.254.0/24` VIP is absent or mismatched.
pub const REASON_SERVICE_DENIED: &str = "service_denied";
/// Denied because a registered `.internal` service requires an exact `allow_list` rule with request rules.
pub const REASON_SERVICE_POLICY_REQUIRED: &str = "service_policy_required";
/// Denied because `forward_url` is prohibited on local `.internal` services.
pub const REASON_SERVICE_FORWARD_REFUSED: &str = "service_forward_refused";
/// Escalated to in-process `ScbProxy::serve_intercepted_tls` for active SCB grants.
pub const REASON_SCB_INTERCEPTION: &str = "scb_interception";

/// Complete, side-effect-free routing decision for one classified guest flow.
///
/// `host` is the guest-supplied identity, while `dial_host` is the only outbound target
/// the flow may connect to.
#[derive(Clone, Eq, PartialEq)]
pub struct Plan {
    /// Routing step to execute.
    pub step: Step,
    /// Stable reason identifier.
    pub reason: &'static str,
    /// Classified guest transport class.
    pub class: FlowClass,
    /// Normalized host identity supplied by the guest (empty if unclassified).
    pub host: String,
    /// Outbound target hostname or IP string (empty when denied).
    pub dial_host: String,
    /// Destination TCP port.
    pub port: u16,
    /// Matched host rule (if any).
    pub rule: HostRule,
    /// Index of the matched host rule inside `snapshot.rules`, if matched.
    pub rule_index: Option<usize>,
    /// Policy revision this plan was computed under.
    pub revision: u64,
    /// Matched local `.internal` service route, if any.
    pub service: Option<ServiceRoute>,
    /// True when escalated purely for `ScbProxy::serve_intercepted_tls` (no `NetworkPolicy`
    /// inspection rules and no `.internal` service).
    pub scb_intercept: bool,
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} reason={} class={} host={} dial_host={}",
            self.step, self.reason, self.class, self.host, self.dial_host
        )
    }
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Computes the routing [`Plan`] for one flow without local `.internal` services.
#[must_use]
pub fn plan_flow(
    snapshot: &PolicySnapshot,
    class: FlowClass,
    host: &str,
    destination: Option<IpAddr>,
    port: u16,
) -> Plan {
    plan_flow_with_services(snapshot, None, class, host, destination, port)
}

/// Computes the routing [`Plan`] for one flow with optional owner-registered local services.
#[must_use]
pub fn plan_flow_with_services(
    snapshot: &PolicySnapshot,
    services: Option<&ServiceSnapshot>,
    class: FlowClass,
    host: &str,
    destination: Option<IpAddr>,
    port: u16,
) -> Plan {
    let mut plan = Plan {
        step: Step::Deny,
        reason: REASON_SUBNET_DENIED,
        class,
        host: normalize_host_name(host),
        dial_host: String::new(),
        port,
        rule: HostRule {
            host: String::new(),
            rules: Vec::new(),
        },
        rule_index: None,
        revision: snapshot.revision,
        service: None,
        scb_intercept: false,
    };

    let dest = destination.map(unmap_ip);

    if snapshot.expired() {
        plan.reason = REASON_SUBNET_DENIED;
        return plan;
    }

    let reserved_host = is_reserved_service_host(&plan.host);
    let reserved_vip = dest.is_some_and(is_service_vip);
    let svc_by_host = services.and_then(|s| s.by_host(&plan.host)).cloned();
    let svc_by_dest = dest.and_then(|ip| services.and_then(|s| s.by_ip(ip)).cloned());

    if reserved_host || reserved_vip || svc_by_host.is_some() || svc_by_dest.is_some() {
        plan_service_flow(&mut plan, snapshot, svc_by_host, svc_by_dest, class, port);
        return plan;
    }

    if let Some(dest_ip) = dest {
        if snapshot.subnets.denies(dest_ip) {
            plan.reason = REASON_SUBNET_DENIED;
            return plan;
        }
    }

    if snapshot.mode == PolicyMode::AllowAll {
        if let Some(dest_ip) = dest {
            if allow_all_blocked_address(dest_ip) && !snapshot.subnets.allows(dest_ip) {
                plan.reason = REASON_SUBNET_DENIED;
                return plan;
            }
        }
        plan.step = Step::PassthroughTcp;
        plan.reason = REASON_ALLOW_ALL;
        plan.dial_host = allow_all_target(&plan.host, dest);
        return plan;
    }

    if class == FlowClass::Unclassified || plan.host.is_empty() {
        let fallback = if class == FlowClass::Unclassified {
            REASON_UNCLASSIFIED
        } else {
            REASON_MISSING_IDENTITY
        };
        admit_subnet(&mut plan, snapshot, dest, fallback);
        return plan;
    }

    let Some((rule, index)) = snapshot.match_host(&plan.host) else {
        admit_subnet(&mut plan, snapshot, dest, REASON_HOST_NOT_ALLOWED);
        return plan;
    };
    plan.rule = rule.clone();
    plan.rule_index = Some(index);

    if !rule.requires_inspection() {
        plan.step = Step::PassthroughTcp;
        plan.reason = REASON_HOST_PASSTHROUGH;
        plan.dial_host.clone_from(&plan.host);
    } else if class == FlowClass::Http {
        plan.reason = REASON_PLAINTEXT_TRANSFORM_REFUSE;
    } else {
        plan.step = Step::InterceptTls;
        plan.reason = REASON_RULE_INSPECTION;
        plan.dial_host.clone_from(&plan.host);
    }
    plan
}

fn plan_service_flow(
    plan: &mut Plan,
    snapshot: &PolicySnapshot,
    svc_by_host: Option<ServiceRoute>,
    svc_by_dest: Option<ServiceRoute>,
    class: FlowClass,
    port: u16,
) {
    let (Some(by_host), Some(by_dest)) = (svc_by_host, svc_by_dest) else {
        plan.reason = REASON_SERVICE_DENIED;
        return;
    };
    if by_host.host != by_dest.host {
        plan.reason = REASON_SERVICE_DENIED;
        return;
    }
    if snapshot.mode != PolicyMode::AllowList {
        plan.reason = REASON_SERVICE_POLICY_REQUIRED;
        return;
    }
    if class != FlowClass::Tls || port != 443 {
        plan.reason = REASON_SERVICE_DENIED;
        return;
    }
    let Some((rule, index)) = snapshot.match_exact_host(&plan.host) else {
        plan.reason = REASON_SERVICE_POLICY_REQUIRED;
        return;
    };
    if rule.rules.is_empty() {
        plan.reason = REASON_SERVICE_POLICY_REQUIRED;
        return;
    }
    for req_rule in &rule.rules {
        if req_rule
            .forward_url
            .as_deref()
            .is_some_and(|u| !u.is_empty())
        {
            plan.reason = REASON_SERVICE_FORWARD_REFUSED;
            return;
        }
    }
    plan.step = Step::InterceptTls;
    plan.reason = REASON_RULE_INSPECTION;
    plan.rule = rule.clone();
    plan.rule_index = Some(index);
    plan.service = Some(by_host);
    plan.dial_host = "127.0.0.1".to_string();
}

/// Computes the routing [`Plan`] with local services AND SCB TLS escalation.
///
/// When `scb` is `Some((grant_store, true))`, `plan.service` is `None`, and
/// `plan.step == Step::PassthroughTcp` (from `AllowAll` or a non-inspecting `HostRule`),
/// TLS flows whose `(host, port)` matches an active SCB grant escalate to `Step::InterceptTls`
/// with `scb_intercept = true` so `ScbProxy::serve_intercepted_tls` handles them.
#[must_use]
pub fn plan_flow_with_scb(
    snapshot: &PolicySnapshot,
    services: Option<&ServiceSnapshot>,
    scb: Option<(&GrantStore, bool)>,
    class: FlowClass,
    host: &str,
    destination: Option<IpAddr>,
    port: u16,
) -> Plan {
    let mut plan = plan_flow_with_services(snapshot, services, class, host, destination, port);
    let Some((grant_store, true)) = scb else {
        return plan;
    };
    if plan.service.is_none()
        && plan.step == Step::PassthroughTcp
        && matches!(plan.reason, REASON_ALLOW_ALL | REASON_HOST_PASSTHROUGH)
        && class == FlowClass::Tls
        && !plan.host.is_empty()
        && grant_store.requires_tls_interception(&plan.host, port)
    {
        plan.step = Step::InterceptTls;
        plan.reason = REASON_SCB_INTERCEPTION;
        plan.scb_intercept = true;
    }
    plan
}

fn admit_subnet(
    plan: &mut Plan,
    snapshot: &PolicySnapshot,
    destination: Option<IpAddr>,
    fallback: &'static str,
) -> bool {
    let Some(dest_ip) = destination else {
        plan.reason = fallback;
        return false;
    };
    if dest_ip.is_loopback() || dest_ip.is_unspecified() {
        plan.reason = REASON_LOOPBACK_DENIED;
        return false;
    }
    if !snapshot.subnets.allows(dest_ip) {
        plan.reason = fallback;
        return false;
    }
    plan.step = Step::PassthroughTcp;
    plan.reason = REASON_SUBNET_ALLOWED;
    plan.dial_host = dest_ip.to_string();
    true
}

fn allow_all_target(host: &str, destination: Option<IpAddr>) -> String {
    if !host.is_empty() {
        return host.to_owned();
    }
    destination.map_or_else(String::new, |ip| ip.to_string())
}

/// Ordered rule outcome for one decrypted HTTP request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestPlan {
    /// Index of the first matching [`crate::policy::RequestRule`], or `None` if unmatched.
    pub rule_index: Option<usize>,
    /// Ordered header transforms to apply.
    pub transform: Vec<HeaderOp>,
    /// Optional compiled HTTPS forward target.
    pub forward: Option<ForwardTarget>,
    /// Stable reason identifier.
    pub reason: &'static str,
}

/// Applies the first matching [`crate::policy::RequestRule`] in `rule`, if any.
#[must_use]
pub fn plan_request(rule: &HostRule, facts: &RequestFacts<'_>) -> RequestPlan {
    for (index, req_rule) in rule.rules.iter().enumerate() {
        if !req_rule.matches(facts) {
            continue;
        }
        return RequestPlan {
            rule_index: Some(index),
            transform: req_rule.transform.clone(),
            forward: req_rule.forward_target().cloned(),
            reason: REASON_RULE_MATCHED,
        };
    }
    RequestPlan {
        rule_index: None,
        transform: Vec::new(),
        forward: None,
        reason: REASON_NO_RULE_MATCHED,
    }
}

/// Reports whether an `allow_all` flow destination must be refused unless explicitly included
/// in `subnets.allow`.
#[must_use]
pub fn allow_all_blocked_address(addr: IpAddr) -> bool {
    let addr = unmap_ip(addr);
    match addr {
        IpAddr::V4(v4) => v4 == Ipv4Addr::BROADCAST || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

pub(crate) fn normalize_host_name(value: &str) -> String {
    let trimmed = value.trim();
    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.find(']')
            .filter(|&end| rest[end + 1..].starts_with(':'))
            .map_or(trimmed, |end| &rest[..end])
    } else if let Some((h, p)) = trimmed.split_once(':') {
        if p.contains(':') {
            trimmed
        } else {
            h
        }
    } else {
        trimmed
    };
    host_part
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{PolicyStore, ServiceSpec, ServiceStore};
    use serde_json::json;

    #[test]
    fn plan_flow_scb_escalation_and_services() {
        let store = PolicyStore::new();
        store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowAll,
                ..PolicySnapshot::default()
            })
            .unwrap();
        let snap = store.current();

        let grant_store = GrantStore::new();
        grant_store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-1",
                "expires_at": "2099-01-01T00:00:00Z",
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "api",
                    "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                    "endpoints": [{ "host": "api.example.com", "port": 443 }]
                },
                "bindings": {
                    "t": {
                        "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                        "secret": { "kind": "inline", "value": "secret-v1" }
                    }
                }
            })])
            .unwrap();

        let escalated = plan_flow_with_scb(
            &snap,
            None,
            Some((&grant_store, true)),
            FlowClass::Tls,
            "api.example.com",
            Some("93.184.216.34".parse().unwrap()),
            443,
        );
        assert_eq!(escalated.step, Step::InterceptTls);
        assert!(escalated.scb_intercept);

        let passthrough = plan_flow_with_scb(
            &snap,
            None,
            Some((&grant_store, true)),
            FlowClass::Tls,
            "other.example.com",
            Some("93.184.216.34".parse().unwrap()),
            443,
        );
        assert_eq!(passthrough.step, Step::PassthroughTcp);
        assert!(!passthrough.scb_intercept);

        // Registered service still requires exact AllowList rule with request rules, never AllowAll.
        let services = ServiceStore::new();
        services
            .apply(&[ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41000,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            }])
            .unwrap();
        let svc_snap = services.current();
        let route = svc_snap.by_host("board.example.internal").unwrap();
        let denied_svc = plan_flow_with_scb(
            &snap,
            Some(&svc_snap),
            Some((&grant_store, true)),
            FlowClass::Tls,
            "board.example.internal",
            Some(route.virtual_ip),
            443,
        );
        assert_eq!(denied_svc.step, Step::Deny);
        assert_eq!(denied_svc.reason, REASON_SERVICE_POLICY_REQUIRED);
    }
}
