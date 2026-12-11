//! Egress policy, request rules, subnet filters, and local `.internal` services.

pub mod rule;
pub mod service;
pub mod subnet;

pub use rule::{
    canonical_header_key, normalize_host, normalize_host_pattern, valid_token, ForwardTarget,
    HeaderOp, HostRule, MatchCondition, PathMatch, QueryTerm, RequestFacts, RequestRule,
    MAX_REGEX_PATTERN_BYTES,
};
pub use service::{
    is_reserved_service_host, is_service_vip, normalize_service_host,
    parse_service_certificate_der, validate_service_specs, ServiceRoute, ServiceSnapshot,
    ServiceSpec, ServiceStore, ServiceSummary, MAX_SERVICES, SERVICE_VIP_PREFIX,
};
pub use subnet::{is_ipv4_mapped, unmap_ip, IpPrefix, SubnetSet};

use crate::error::{NetError, NetResult};
use guest_sandbox_core::{
    runtime::policy_from_request, NetworkPolicy, NetworkPolicyMode, SetNetworkPolicyRequest,
};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt,
    net::IpAddr,
    sync::{LazyLock, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

static DIGEST_KEY: LazyLock<hmac::Key> = LazyLock::new(|| {
    let mut key_bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut key_bytes)
        .expect("system random failed while generating policy digest key");
    hmac::Key::new(hmac::HMAC_SHA256, &key_bytes)
});

/// Normalized network-policy mode.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    /// Permits unrestricted guest egress (subject to `subnets.deny` and local-network guards).
    AllowAll,
    /// Rejects external guest egress.
    #[default]
    DenyAll,
    /// Permits classified guest traffic matching configured host rules or allowed subnets.
    AllowList,
}

impl PolicyMode {
    /// Returns the wire `snake_case` name of this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowAll => "allow_all",
            Self::DenyAll => "deny_all",
            Self::AllowList => "allow_list",
        }
    }
}

impl fmt::Display for PolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<NetworkPolicyMode> for PolicyMode {
    fn from(mode: NetworkPolicyMode) -> Self {
        match mode {
            NetworkPolicyMode::AllowAll => Self::AllowAll,
            NetworkPolicyMode::DenyAll => Self::DenyAll,
            NetworkPolicyMode::AllowList => Self::AllowList,
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// One immutable policy revision.
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicySnapshot {
    /// Monotonic policy revision number.
    #[serde(default)]
    pub revision: u64,
    /// Active policy mode.
    pub mode: PolicyMode,
    /// Ordered host rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<HostRule>,
    /// Allowed and denied CIDR prefixes.
    #[serde(default, skip_serializing_if = "SubnetSet::is_empty")]
    pub subnets: SubnetSet,
    /// Legacy host allow-list (normalized into passthrough rules or sorted summary).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    /// Canonical HMAC-SHA256 policy digest (64 lowercase hex chars).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub digest: String,
    /// Optional lease expiration timestamp in Unix milliseconds (`0` = unbounded).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub expires_at_unix_ms: u64,
}

impl PolicySnapshot {
    /// Converts a [`SetNetworkPolicyRequest`] and explicit `revision` into an unnormalized
    /// [`PolicySnapshot`] ready for [`PolicyStore::apply`].
    pub fn from_core_request(request: &SetNetworkPolicyRequest, revision: u64) -> NetResult<Self> {
        let doc = policy_from_request(request).map_err(|err| match err {
            guest_sandbox_core::SandboxError::Unsupported { operation } => {
                NetError::Unsupported(operation)
            }
            other => NetError::InvalidInput(other.to_string()),
        })?;
        Self::from_core_policy(&doc, revision, request.expires_at_unix_ms.unwrap_or(0))
    }

    /// Converts a [`NetworkPolicy`] document into an unnormalized [`PolicySnapshot`].
    pub fn from_core_policy(
        doc: &NetworkPolicy,
        revision: u64,
        expires_at_unix_ms: u64,
    ) -> NetResult<Self> {
        let mode = PolicyMode::from(doc.mode);
        let subnets = SubnetSet::from_strings(&doc.subnets.allow, &doc.subnets.deny)?;
        let mut rules = Vec::with_capacity(doc.rules.len());
        for host_rule in &doc.rules {
            let mut req_rules = Vec::with_capacity(host_rule.rules.len());
            for rr in &host_rule.rules {
                let match_ = rr.match_.as_ref().map(|cond| MatchCondition {
                    methods: cond.method.clone(),
                    path: cond.path.as_ref().map(|p| {
                        PathMatch::from_variants(p.exact.clone(), p.prefix.clone(), p.regex.clone())
                    }),
                    query_string: cond
                        .query_string
                        .iter()
                        .map(|q| QueryTerm {
                            key: q.key.clone(),
                            value: q.value.clone(),
                        })
                        .collect(),
                    headers: cond.headers.clone(),
                });
                let transform = rr
                    .transform
                    .iter()
                    .map(|t| HeaderOp {
                        name: t.name.clone(),
                        value: t.value.clone(),
                    })
                    .collect();
                req_rules.push(RequestRule::new(match_, transform, rr.forward_url.clone()));
            }
            rules.push(HostRule {
                host: host_rule.host.clone(),
                rules: req_rules,
            });
        }
        Ok(Self {
            revision,
            mode,
            rules,
            subnets,
            allowed_hosts: Vec::new(),
            digest: String::new(),
            expires_at_unix_ms,
        })
    }

    /// Validates, compiles, and computes the canonical HMAC digest for this snapshot.
    pub fn normalize(mut self) -> NetResult<Self> {
        let legacy_hosts = std::mem::take(&mut self.allowed_hosts);
        self.digest.clear();

        match self.mode {
            PolicyMode::AllowAll | PolicyMode::DenyAll => {
                if !self.rules.is_empty() {
                    return Err(NetError::InvalidInput(format!(
                        "{} policy cannot carry host rules",
                        self.mode
                    )));
                }
            }
            PolicyMode::AllowList => {
                if self.rules.is_empty() {
                    if legacy_hosts.is_empty() && self.subnets.allow.is_empty() {
                        return Err(NetError::InvalidInput(
                            "allow_list policy requires at least one host or subnet".to_string(),
                        ));
                    }
                    if !legacy_hosts.is_empty() {
                        self.rules = passthrough_rules(&legacy_hosts)?;
                    }
                }
            }
        }

        self.subnets = self.subnets.compile()?;

        let mut compiled_rules = Vec::with_capacity(self.rules.len());
        let mut hosts = Vec::with_capacity(self.rules.len());
        let mut seen = BTreeSet::new();
        for (index, raw) in self.rules.into_iter().enumerate() {
            let compiled = HostRule::compile(index, raw)?;
            if !seen.insert(compiled.host.clone()) {
                return Err(NetError::InvalidInput(format!(
                    "duplicate host rule {:?}",
                    compiled.host
                )));
            }
            hosts.push(compiled.host.clone());
            compiled_rules.push(compiled);
        }
        self.rules = compiled_rules;
        hosts.sort();
        hosts.dedup();
        self.allowed_hosts = hosts;
        self.digest = compute_digest(&self)?;
        Ok(self)
    }

    /// Reports whether this snapshot has expired relative to `SystemTime::now()`.
    #[must_use]
    pub fn expired(&self) -> bool {
        self.expired_at(now_unix_ms())
    }

    /// Reports whether this snapshot is expired at `now_ms`.
    #[must_use]
    pub const fn expired_at(&self, now_ms: u64) -> bool {
        self.expires_at_unix_ms != 0 && self.expires_at_unix_ms <= now_ms
    }

    /// Validates lease bounds and ensures non-`Host` header injection carries a bounded lease.
    pub fn validate_lease(&self) -> NetResult<()> {
        self.validate_lease_at(now_unix_ms())
    }

    /// Validates lease bounds at `now_ms`.
    pub fn validate_lease_at(&self, now_ms: u64) -> NetResult<()> {
        if self.expired_at(now_ms) {
            return Err(NetError::InvalidInput(
                "policy lease has expired".to_string(),
            ));
        }
        if self.expires_at_unix_ms > i64::MAX as u64 {
            return Err(NetError::InvalidInput(
                "policy lease exceeds supported timestamp range".to_string(),
            ));
        }
        for host in &self.rules {
            for rule in &host.rules {
                for op in &rule.transform {
                    if !op.name.eq_ignore_ascii_case("host")
                        && op.value.as_deref().is_some_and(|v| !v.is_empty())
                        && self.expires_at_unix_ms == 0
                    {
                        return Err(NetError::InvalidInput(
                            "header injection requires a bounded policy lease".to_string(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns an exact host rule without falling back to wildcards.
    #[must_use]
    pub fn match_exact_host(&self, host: &str) -> Option<(&HostRule, usize)> {
        let normalized = normalize_host(host).ok()?;
        self.rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.host == normalized)
            .map(|(idx, rule)| (rule, idx))
    }

    /// Returns the most specific rule for `host`: exact host first, then longest wildcard
    /// suffix (`*.a.b` beats `*.b`), then catch-all `*`.
    #[must_use]
    pub fn match_host(&self, host: &str) -> Option<(&HostRule, usize)> {
        let normalized = normalize_host(host).ok()?;
        let mut wildcard_index: Option<usize> = None;
        let mut wildcard_width: usize = 0;
        let mut catch_all_index: Option<usize> = None;

        for (index, rule) in self.rules.iter().enumerate() {
            let pattern = rule.host.as_str();
            if pattern == normalized {
                return Some((rule, index));
            }
            if pattern == "*" {
                if catch_all_index.is_none() {
                    catch_all_index = Some(index);
                }
                continue;
            }
            let Some(suffix) = pattern.strip_prefix("*.") else {
                continue;
            };
            if normalized.ends_with(&format!(".{suffix}")) && suffix.len() > wildcard_width {
                wildcard_index = Some(index);
                wildcard_width = suffix.len();
            }
        }

        if let Some(idx) = wildcard_index {
            return Some((&self.rules[idx], idx));
        }
        if let Some(idx) = catch_all_index {
            return Some((&self.rules[idx], idx));
        }
        None
    }

    /// Reports whether any host rule requires decrypted requests.
    #[must_use]
    pub fn requires_inspection(&self) -> bool {
        self.rules.iter().any(HostRule::requires_inspection)
    }

    /// Returns the list of hosts whose rules require decrypted requests.
    #[must_use]
    pub fn intercepted_hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self
            .rules
            .iter()
            .filter(|rule| rule.requires_inspection())
            .map(|rule| rule.host.clone())
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }

    /// Returns the secret-redacted [`PolicySummary`] view of this snapshot.
    #[must_use]
    pub fn summary(&self) -> PolicySummary {
        PolicySummary {
            revision: self.revision,
            mode: self.mode,
            allowed_hosts: self.allowed_hosts.clone(),
            digest: self.digest.clone(),
            requires_inspection: self.requires_inspection(),
            intercepted_hosts: self.intercepted_hosts(),
            expires_at_unix_ms: self.expires_at_unix_ms,
            expired: self.expired(),
        }
    }
}

impl fmt::Display for PolicySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "policy{{revision={} mode={} hosts={} digest={}}}",
            self.revision,
            self.mode,
            self.allowed_hosts.join(","),
            self.digest
        )
    }
}

impl fmt::Debug for PolicySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Redacted policy view exposed by control/diagnostics APIs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicySummary {
    /// Policy revision number.
    pub revision: u64,
    /// Active policy mode.
    pub mode: PolicyMode,
    /// Sorted allowed host patterns.
    pub allowed_hosts: Vec<String>,
    /// Canonical HMAC-SHA256 digest.
    pub digest: String,
    /// Whether any rule requires HTTP/TLS inspection.
    pub requires_inspection: bool,
    /// Sorted intercepted host patterns.
    pub intercepted_hosts: Vec<String>,
    /// Optional lease expiration in Unix milliseconds.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub expires_at_unix_ms: u64,
    /// Whether the policy lease has expired.
    pub expired: bool,
}

struct PolicyStoreState {
    current: PolicySnapshot,
    revoked: bool,
}

/// Thread-safe policy store shared by packet and connection handlers.
pub struct PolicyStore {
    state: RwLock<PolicyStoreState>,
}

impl Default for PolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyStore {
    /// Creates a store whose initial mode denies all external egress (`revision = 0`, `DenyAll`).
    #[must_use]
    pub fn new() -> Self {
        let initial = PolicySnapshot {
            mode: PolicyMode::DenyAll,
            ..PolicySnapshot::default()
        }
        .normalize()
        .unwrap_or_else(|_| PolicySnapshot {
            mode: PolicyMode::DenyAll,
            ..PolicySnapshot::default()
        });
        Self {
            state: RwLock::new(PolicyStoreState {
                current: initial,
                revoked: false,
            }),
        }
    }

    /// Returns the active policy snapshot, collapsing an expired lease to `DenyAll`.
    #[must_use]
    pub fn current(&self) -> PolicySnapshot {
        let guard = self.read_state();
        let mut snapshot = guard.current.clone();
        if snapshot.expired() {
            snapshot.mode = PolicyMode::DenyAll;
            snapshot.rules.clear();
            snapshot.subnets = SubnetSet::default();
            snapshot.allowed_hosts.clear();
        }
        snapshot
    }

    /// Permanently retires policy authority to `DenyAll` and rejects all subsequent updates.
    pub fn revoke(&self) {
        let mut guard = self.write_state();
        if guard.revoked {
            return;
        }
        guard.revoked = true;
        guard.current = PolicySnapshot {
            revision: guard.current.revision + 1,
            mode: PolicyMode::DenyAll,
            ..PolicySnapshot::default()
        };
    }

    /// Reports whether policy authority has been permanently revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.read_state().revoked
    }

    /// Validates and atomically installs `next`, returning whether the active snapshot changed.
    pub fn apply(&self, next: PolicySnapshot) -> NetResult<bool> {
        let normalized = next.normalize()?;
        let mut guard = self.write_state();
        if guard.revoked {
            return Err(NetError::AuthorityRevoked);
        }
        if normalized.revision < guard.current.revision {
            return Err(NetError::RevisionConflict(format!(
                "policy revision {} is older than current revision {}",
                normalized.revision, guard.current.revision
            )));
        }
        if guard.current.expired() && normalized.revision == guard.current.revision {
            return Err(NetError::LeaseExpired);
        }
        if snapshots_equal(&normalized, &guard.current) {
            return Ok(false);
        }
        if normalized.revision == guard.current.revision
            && normalized.digest == guard.current.digest
            && guard.current.expires_at_unix_ms != 0
            && normalized.expires_at_unix_ms > guard.current.expires_at_unix_ms
        {
            guard.current = normalized;
            return Ok(true);
        }
        if normalized.revision == guard.current.revision {
            return Err(NetError::RevisionConflict(format!(
                "policy revision {} conflicts with current policy",
                normalized.revision
            )));
        }
        guard.current = normalized;
        Ok(true)
    }

    /// Reports whether external packets require policy classification (zero allocations).
    #[must_use]
    pub fn is_restrictive(&self) -> bool {
        let guard = self.read_state();
        guard.current.expired() || guard.current.mode != PolicyMode::AllowAll
    }

    /// Reports whether the installed policy includes any subnet deny rule.
    #[must_use]
    pub fn has_subnet_deny(&self) -> bool {
        let guard = self.read_state();
        !guard.current.subnets.deny.is_empty()
    }

    /// Reports whether the installed policy's subnet deny list matches `addr`.
    #[must_use]
    pub fn denies_destination(&self, addr: IpAddr) -> bool {
        let guard = self.read_state();
        guard.current.subnets.denies(addr)
    }

    /// Returns the redacted summary of the current policy.
    #[must_use]
    pub fn summary(&self) -> PolicySummary {
        self.current().summary()
    }

    /// Checks whether a host identity is allowed under the current policy.
    #[must_use]
    pub fn allows_host(&self, host: &str) -> bool {
        let snapshot = self.current();
        match snapshot.mode {
            PolicyMode::AllowAll => true,
            PolicyMode::DenyAll => false,
            PolicyMode::AllowList => snapshot.match_host(host).is_some(),
        }
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, PolicyStoreState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, PolicyStoreState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn passthrough_rules(hosts: &[String]) -> NetResult<Vec<HostRule>> {
    let mut normalized = Vec::with_capacity(hosts.len());
    for host in hosts {
        let pattern = normalize_host_pattern(host).map_err(|err| {
            NetError::InvalidInput(format!("invalid allowed host {host:?}: {err}"))
        })?;
        normalized.push(pattern);
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized
        .into_iter()
        .map(|host| HostRule {
            host,
            rules: Vec::new(),
        })
        .collect())
}

fn compute_digest(snapshot: &PolicySnapshot) -> NetResult<String> {
    #[derive(Serialize)]
    struct CanonicalPolicy<'a> {
        mode: PolicyMode,
        rules: &'a [HostRule],
        subnets: &'a SubnetSet,
    }
    let canonical = CanonicalPolicy {
        mode: snapshot.mode,
        rules: &snapshot.rules,
        subnets: &snapshot.subnets,
    };
    let encoded = serde_json::to_vec(&canonical)
        .map_err(|err| NetError::Backend(format!("encode canonical policy: {err}")))?;
    let tag = hmac::sign(&DIGEST_KEY, &encoded);
    let mut hex = String::with_capacity(tag.as_ref().len() * 2);
    for byte in tag.as_ref() {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn snapshots_equal(left: &PolicySnapshot, right: &PolicySnapshot) -> bool {
    left.revision == right.revision
        && left.digest == right.digest
        && left.expires_at_unix_ms == right.expires_at_unix_ms
}

fn now_unix_ms() -> u64 {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return 0;
    };
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const SECRET_TOKEN: &str = "super-secret-token";

    fn must_compile(raw: &str) -> PolicySnapshot {
        let snapshot: PolicySnapshot = serde_json::from_str(raw).expect("decode policy");
        let store = PolicyStore::new();
        store.apply(snapshot).expect("apply policy");
        store.current()
    }

    #[test]
    fn host_patterns_and_specificity() {
        let store = PolicyStore::new();
        store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                allowed_hosts: vec![
                    "api.example.com".to_string(),
                    "*.services.example.com".to_string(),
                ],
                ..PolicySnapshot::default()
            })
            .unwrap();

        for host in [
            "api.example.com",
            "a.services.example.com",
            "a.b.services.example.com",
        ] {
            assert!(store.allows_host(host), "expected {host} to be allowed");
        }
        for host in ["example.com", "services.example.com", "notexample.com"] {
            assert!(!store.allows_host(host), "expected {host} to be denied");
        }
    }

    #[test]
    fn wildcard_still_requires_named_identity() {
        let store = PolicyStore::new();
        store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                allowed_hosts: vec!["*".to_string()],
                ..PolicySnapshot::default()
            })
            .unwrap();
        assert!(store.allows_host("example.com"));
        assert!(!store.allows_host(""));
    }

    #[test]
    fn policy_revision_is_monotonic_and_idempotent() {
        let store = PolicyStore::new();
        let first = PolicySnapshot {
            revision: 2,
            mode: PolicyMode::DenyAll,
            ..PolicySnapshot::default()
        };
        assert!(store.apply(first.clone()).unwrap());
        assert!(!store.apply(first).unwrap());
        assert!(store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowAll,
                ..PolicySnapshot::default()
            })
            .is_err());
        assert!(store
            .apply(PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowAll,
                ..PolicySnapshot::default()
            })
            .is_err());
    }

    #[test]
    fn lease_validation_extension_and_expiry_collapse() {
        let future = now_unix_ms() + 60_000;
        let further = future + 60_000;

        // Non-Host header injection without a lease is rejected.
        let unbounded = PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            rules: vec![HostRule {
                host: "api.example.com".to_string(),
                rules: vec![RequestRule::new(
                    None,
                    vec![HeaderOp {
                        name: "Authorization".to_string(),
                        value: Some("Bearer secret".to_string()),
                    }],
                    None,
                )],
            }],
            ..PolicySnapshot::default()
        }
        .normalize()
        .unwrap();
        assert!(unbounded.validate_lease().is_err());

        // Host header rewrite alone or removal does not require a lease.
        let host_only = PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            rules: vec![HostRule {
                host: "api.example.com".to_string(),
                rules: vec![RequestRule::new(
                    None,
                    vec![
                        HeaderOp {
                            name: "Host".to_string(),
                            value: Some("proxy.example.com".to_string()),
                        },
                        HeaderOp {
                            name: "Authorization".to_string(),
                            value: None,
                        },
                    ],
                    None,
                )],
            }],
            ..PolicySnapshot::default()
        }
        .normalize()
        .unwrap();
        assert!(host_only.validate_lease().is_ok());

        // Same-revision lease extension succeeds while non-expired.
        let store = PolicyStore::new();
        assert!(store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                allowed_hosts: vec!["api.example.com".to_string()],
                expires_at_unix_ms: future,
                ..PolicySnapshot::default()
            })
            .unwrap());
        assert!(store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                allowed_hosts: vec!["api.example.com".to_string()],
                expires_at_unix_ms: further,
                ..PolicySnapshot::default()
            })
            .unwrap());

        // Expired snapshot collapses to DenyAll on current() and rejects same-revision renewal.
        let expired_store = PolicyStore::new();
        expired_store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                allowed_hosts: vec!["api.example.com".to_string()],
                expires_at_unix_ms: 1,
                ..PolicySnapshot::default()
            })
            .unwrap();
        assert_eq!(expired_store.current().mode, PolicyMode::DenyAll);
        assert!(!expired_store.allows_host("api.example.com"));
        assert!(expired_store.is_restrictive());
        let err = expired_store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                allowed_hosts: vec!["api.example.com".to_string()],
                expires_at_unix_ms: future,
                ..PolicySnapshot::default()
            })
            .unwrap_err();
        assert_eq!(err, NetError::LeaseExpired);
    }

    #[test]
    fn subnets_normalize_ipv4_mapped_and_deny_wins() {
        let store = PolicyStore::new();
        store
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowAll,
                subnets: SubnetSet {
                    allow: vec![],
                    deny: vec!["::ffff:10.0.0.0/104".parse().unwrap()],
                },
                ..PolicySnapshot::default()
            })
            .unwrap();
        let snap = store.current();
        assert!(snap.subnets.denies(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(snap
            .subnets
            .denies(IpAddr::V6("::ffff:10.1.2.3".parse::<Ipv6Addr>().unwrap())));

        assert!(store
            .apply(PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowAll,
                subnets: SubnetSet {
                    allow: vec![],
                    deny: vec!["::ffff:10.0.0.0/64".parse().unwrap()],
                },
                ..PolicySnapshot::default()
            })
            .is_err());

        let set = SubnetSet {
            allow: vec!["10.0.0.0/8".parse().unwrap()],
            deny: vec!["10.1.0.0/16".parse().unwrap()],
        }
        .compile()
        .unwrap();
        assert!(set.allows("10.2.3.4".parse().unwrap()));
        assert!(!set.allows("10.1.3.4".parse().unwrap()));
    }

    #[test]
    fn digest_redaction_and_validation_rules() {
        let first = must_compile(&format!(
            r#"{{
                "revision": 1,
                "mode": "allow_list",
                "rules": [{{"host": "api.example.com", "rules": [{{
                    "match": {{"path": {{"regex": "^/v1/.*$"}}, "headers": {{"X-Sentinel": "{SECRET_TOKEN}"}}, "query_string": [{{"key": "op", "value": "{SECRET_TOKEN}"}}]}},
                    "transform": [{{"name": "Authorization", "value": "Bearer {SECRET_TOKEN}"}}, {{"name": "X-Trace", "value": "1"}}],
                    "forward_url": "https://proxy.example.com/{SECRET_TOKEN}"
                }}]}}]
            }}"#
        ));
        assert_eq!(first.digest.len(), 64);

        let rendered = vec![
            format!("{first}"),
            format!("{first:?}"),
            format!("{:#?}", first),
            format!("{}", first.rules[0]),
            format!("{:?}", first.rules[0]),
            format!("{}", first.rules[0].rules[0]),
            format!("{:?}", first.rules[0].rules[0]),
            format!("{:?}", first.rules[0].rules[0].match_),
            format!("{:?}", first.rules[0].rules[0].transform),
            serde_json::to_string(&first.summary()).unwrap(),
        ];
        for s in rendered {
            assert!(!s.contains(SECRET_TOKEN), "secret leaked in {s}");
            assert!(!s.contains("^/v1/.*$"), "regex leaked in {s}");
        }

        // >512 byte regex rejected
        let oversized = PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            rules: vec![HostRule {
                host: "example.com".to_string(),
                rules: vec![RequestRule::new(
                    Some(MatchCondition {
                        path: Some(PathMatch::regex("a".repeat(513))),
                        ..MatchCondition::default()
                    }),
                    Vec::new(),
                    None,
                )],
            }],
            ..PolicySnapshot::default()
        };
        assert!(oversized.normalize().is_err());
    }

    #[test]
    fn service_store_vip_generation_and_revoke() {
        let store = ServiceStore::new();
        let (removed, changed) = store
            .apply(&[ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41001,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            }])
            .unwrap();
        assert!(changed && removed.is_empty());
        let first = store.by_host("board.example.internal").unwrap();
        assert_eq!(first.virtual_ip, "198.19.254.1".parse::<IpAddr>().unwrap());
        assert!(store.matches(&first.host, first.loopback_port, first.generation));

        // Remove and re-add advances generation while preserving sticky VIP.
        let (removed, changed) = store.apply(&[]).unwrap();
        assert!(changed && removed.len() == 1);
        store
            .apply(&[ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41001,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            }])
            .unwrap();
        let readded = store.by_host("board.example.internal").unwrap();
        assert_eq!(readded.virtual_ip, first.virtual_ip);
        assert_ne!(readded.generation, first.generation);
        assert!(!store.matches(&first.host, first.loopback_port, first.generation));
        assert!(store.matches(&readded.host, readded.loopback_port, readded.generation));

        let revoked = store.revoke();
        assert_eq!(revoked.len(), 1);
        assert!(!store.matches(&readded.host, readded.loopback_port, readded.generation));
        assert_eq!(store.apply(&[]).unwrap_err(), NetError::ServicesRevoked);
    }

    #[test]
    fn match_condition_header_ops_and_forward_target() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-sentinel", "secret-val".parse().unwrap());
        headers.insert("x-extra", "keep".parse().unwrap());

        let mut query = std::collections::BTreeMap::new();
        query.insert(
            "op".to_string(),
            vec!["Board".to_string(), "Other".to_string()],
        );

        let facts = RequestFacts {
            method: "get",
            path: "/v1/items/42",
            query,
            headers: &headers,
        };

        let cond = MatchCondition {
            methods: vec!["GET".to_string()],
            path: Some(PathMatch::regex("^/v1/items/[0-9]+$")),
            query_string: vec![QueryTerm {
                key: "op".to_string(),
                value: "Board".to_string(),
            }],
            headers: std::collections::BTreeMap::from([(
                "x-sentinel".to_string(),
                "secret-val".to_string(),
            )]),
        }
        .compile()
        .unwrap();
        assert!(cond.headers.contains_key("X-Sentinel"));
        assert!(cond.matches(&facts));

        let op_set = HeaderOp::new("Authorization", Some("Bearer tok")).unwrap();
        let op_del = HeaderOp::new("X-Extra", Some("")).unwrap();
        assert!(op_del.value.is_none());
        op_set.apply(&mut headers).unwrap();
        op_del.apply(&mut headers).unwrap();
        assert_eq!(headers.get("authorization").unwrap(), "Bearer tok");
        assert!(headers.get("x-extra").is_none());

        let target = ForwardTarget::parse("https://[::1]:8443/v1?a=1").unwrap();
        assert_eq!(target.hostname, "::1");
        assert_eq!(target.port, 8443);
        assert_eq!(target.host_header, "[::1]:8443");
        assert_eq!(target.raw_path, "/v1");
        assert_eq!(target.raw_query, "a=1");
        assert!(ForwardTarget::parse("http://proxy.example.com").is_err());
        assert!(ForwardTarget::parse("https://user@proxy.example.com").is_err());
        assert!(ForwardTarget::parse("https://proxy.example.com/#frag").is_err());
        assert!(ForwardTarget::parse("https:///path").is_err());
    }

    #[test]
    fn from_core_request_and_service_host_validation() {
        let req = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
            mode: NetworkPolicyMode::AllowList,
            rules: vec![guest_sandbox_core::HostRule {
                host: "API.Example.com.".to_string(),
                rules: Vec::new(),
            }],
            subnets: guest_sandbox_core::SubnetPolicy::default(),
        });
        let snap = PolicySnapshot::from_core_request(&req, 3)
            .unwrap()
            .normalize()
            .unwrap();
        assert_eq!(snap.revision, 3);
        assert_eq!(snap.allowed_hosts, vec!["api.example.com"]);

        assert!(is_reserved_service_host("board.example.internal:443"));
        assert!(!is_reserved_service_host("gateway.containers.internal"));
        assert!(is_service_vip("::ffff:198.19.254.7".parse().unwrap()));
        assert!(!is_service_vip("198.19.253.1".parse().unwrap()));
        assert_eq!(
            normalize_service_host("  BOARD.Example.INTERNAL. ").unwrap(),
            "board.example.internal"
        );
        assert!(normalize_service_host("containers.internal").is_err());
        assert!(normalize_service_host("*.example.internal").is_err());
        assert!(parse_service_certificate_der("not-base64!").is_err());
    }
}
