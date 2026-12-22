//! Active grant store, §7.2 lifecycle refresh/replace, §7.3 tombstones, and secret redaction.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use serde::Serialize;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::{ErrorCode, ScbError};
use crate::parse::{
    canonical_placement_key, check_same_profile_endpoint_overlaps,
    parse_resolved_grant_with_options, AdmissionOptions, GrantSet,
};
use crate::types::{
    host_pattern_covers, host_patterns_overlap, Endpoint, GrantMode, Placeholder, PlacementKind,
    ResolvedGrant, ResolvedSecret, Rule, RuleAction,
};

/// Clock source used for grant expiration and tombstone retention enforcement.
pub trait Clock: Send + Sync {
    /// Returns the current UTC timestamp.
    fn now(&self) -> OffsetDateTime;
}

/// Real wall-clock implementation using [`OffsetDateTime::now_utc`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Secret-free diagnostic summary of a stored grant suitable for logs and APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantSummary {
    /// Grant identifier.
    pub grant_id: String,
    /// Profile identifier.
    pub profile_id: String,
    /// Grant mode (`placeholder` or `inject`).
    pub mode: &'static str,
    /// Number of bound credentials (never secrets or placeholders).
    pub credential_count: usize,
    /// Bound `(host, port)` pairs.
    pub endpoints: Vec<(String, u16)>,
    /// Optional expiration formatted in RFC 3339.
    pub expires_at: Option<String>,
}

/// Difference computed between an old and new grant set during lifecycle updates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StoreDiff {
    /// Grant IDs whose active connections MUST be retired immediately (removed,
    /// narrowed, mode/endpoint changed, placeholder rotated, or revoked).
    pub retire_grant_ids: Vec<String>,
    /// Placeholders newly recorded in revocation tombstones during this operation.
    pub tombstoned_placeholders: Vec<String>,
}

/// Soft cap on retained tombstones per category (`revoked` and `expired`) once entries
/// have aged past [`MIN_TOMBSTONE_RETENTION`].
///
/// Per SCB v0.1 §7.3, entries younger than [`MIN_TOMBSTONE_RETENTION`] (15 minutes)
/// are NEVER evicted even if the count exceeds `MAX_TOMBSTONES`.
pub const MAX_TOMBSTONES: usize = 1024;

/// Minimum tombstone retention floor mandated by SCB v0.1 §7.3 (15 minutes = 900 seconds).
pub const MIN_TOMBSTONE_RETENTION: time::Duration = time::Duration::seconds(900);

#[derive(Debug, Clone)]
pub(crate) struct TombstoneEntry {
    pub placeholder: Placeholder,
    pub recorded_at: OffsetDateTime,
    pub endpoints: Vec<Endpoint>,
    pub declared_headers: BTreeSet<String>,
    pub declared_header_prefixes: BTreeMap<String, Vec<String>>,
    pub declared_query_params: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct StoreInner {
    grants: BTreeMap<String, ResolvedGrant>,
    /// Per-grant monotonic authorization revision; bumped on insert or whenever a
    /// replacement does not preserve existing connections (narrowing/policy change).
    grant_revisions: BTreeMap<String, u64>,
    /// Monotonic counter used to allocate per-grant authorization revisions.
    next_grant_revision: u64,
    /// Incremented on every store mutation.
    store_generation: u64,
    /// Incremented on explicit revocations, full clears, and removals/narrowings.
    revoke_generation: u64,
    /// Grant IDs that have been explicitly revoked (prevents automated refresh revival
    /// for both placeholder and inject modes per §7.2).
    revoked_grant_ids: BTreeSet<String>,
    /// Placeholders and slot/endpoint metadata from revoked or replaced grants retained for fail-closed `403`.
    revoked_tombstones: Vec<TombstoneEntry>,
    /// Placeholders and slot/endpoint metadata from expired grants (secrets zeroized on eviction).
    expired_tombstones: Vec<TombstoneEntry>,
}

/// Thread-safe store for a sandbox's active resolved grants and revocation tombstones.
#[derive(Clone)]
pub struct GrantStore {
    inner: Arc<RwLock<StoreInner>>,
    clock: Arc<dyn Clock>,
    admission_options: AdmissionOptions,
}

impl GrantStore {
    /// Creates an empty [`GrantStore`] using [`SystemClock`] and default [`AdmissionOptions`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Creates an empty [`GrantStore`] with an explicit [`Clock`] and default [`AdmissionOptions`].
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(StoreInner::default())),
            clock,
            admission_options: AdmissionOptions::default(),
        }
    }

    /// Configures the [`AdmissionOptions`] enforced by this store's admission methods.
    #[must_use]
    pub const fn with_admission_options(mut self, options: AdmissionOptions) -> Self {
        self.admission_options = options;
        self
    }

    /// Returns the [`AdmissionOptions`] enforced by this store.
    #[must_use]
    pub const fn admission_options(&self) -> AdmissionOptions {
        self.admission_options
    }

    /// Returns the current clock timestamp.
    #[must_use]
    pub fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }

    /// Explicit Authenticated **Owner Replace** (§7.2) from raw JSON grants.
    ///
    /// Admits `raw_grants` atomically via [`GrantSet::admit_json`] and replaces the
    /// active grant set while enforcing §7.2 invariants:
    /// - Tombstoned placeholders remain permanently tombstoned and cannot be reused.
    /// - Active placeholders cannot migrate or swap onto a different `grant_id`.
    /// - Retaining an active grant's placeholder enforces In-Place Refresh monotonicity.
    /// - A previously revoked `grant_id` may be re-applied with newly minted placeholder(s)
    ///   (or in `inject` mode) while keeping all prior tombstones intact.
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, conflict, or unsupported capability errors.
    pub fn replace_grants_json(&self, raw_grants: &[Value]) -> Result<StoreDiff, ScbError> {
        let grant_set = GrantSet::admit_json(raw_grants, self.admission_options)?;
        self.replace_grants(grant_set)
    }

    /// Explicit Authenticated **Owner Replace** (§7.2) from an admitted [`GrantSet`].
    ///
    /// # Errors
    /// Returns [`ErrorCode::GrantConflict`] if §7.2 Owner Replace invariants are violated.
    pub fn replace_grants(&self, grant_set: GrantSet) -> Result<StoreDiff, ScbError> {
        let (diff, _) = self.replace_grants_with_revisions(grant_set)?;
        Ok(diff)
    }

    pub(crate) fn replace_grants_with_revisions(
        &self,
        grant_set: GrantSet,
    ) -> Result<(StoreDiff, BTreeMap<String, u64>), ScbError> {
        let now = self.clock.now();
        let next_grants = grant_set.into_grants();
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let diff = apply_owner_replace(&mut inner, next_grants, now)?;
        let revisions = inner.grant_revisions.clone();
        Ok((diff, revisions))
    }

    /// Automated **In-Place Refresh** (§7.2) for a single active grant from raw JSON.
    ///
    /// Strictly monotonic: requires an existing active grant with the same `grant_id`,
    /// preserves `mode` and bound placeholders, forbids widening endpoints/placements/L7 rules,
    /// and cannot revive a previously revoked `grant_id`.
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, capability, or §7.2 refresh monotonicity errors.
    pub fn refresh_grant_json(&self, raw_grant: &Value) -> Result<StoreDiff, ScbError> {
        let next_grant = parse_resolved_grant_with_options(raw_grant, self.admission_options)?;
        self.refresh_grant(next_grant)
    }

    /// Automated **In-Place Refresh** (§7.2) for a single active [`ResolvedGrant`].
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, capability, or §7.2 refresh monotonicity errors.
    pub fn refresh_grant(&self, next_grant: ResolvedGrant) -> Result<StoreDiff, ScbError> {
        let now = self.clock.now();
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        apply_in_place_refresh(&mut inner, next_grant, self.admission_options, now)
    }

    /// Parses JSON grants and replaces the active set using §7.2 Owner Replace semantics.
    ///
    /// Equivalent to [`Self::replace_grants_json`].
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, conflict, or unsupported capability errors.
    pub fn set_grants_json(&self, raw_grants: &[Value]) -> Result<StoreDiff, ScbError> {
        self.replace_grants_json(raw_grants)
    }

    /// Atomically validates and replaces the active grant set using §7.2 Owner Replace
    /// semantics, returning which prior `grant_id`s must retire their keep-alive connections.
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, conflict, or §7.2 Owner Replace violations.
    pub fn set_grants(&self, next_grants: Vec<ResolvedGrant>) -> Result<StoreDiff, ScbError> {
        let grant_set = GrantSet::admit(next_grants, self.admission_options)?;
        self.replace_grants(grant_set)
    }

    /// Atomically merges background-refreshed grants whose live store revision still matches
    /// the revision recorded by the refresh manager, enforcing §7.2 In-Place Refresh
    /// monotonicity on every applied update.
    ///
    /// Grants that were externally revoked, narrowed, or replaced since the manager
    /// last installed them are skipped and left untouched in the store; unrelated
    /// grants added externally are preserved intact.
    pub(crate) fn merge_refreshed_grants(
        &self,
        updates: Vec<(ResolvedGrant, u64)>,
    ) -> Result<(StoreDiff, BTreeMap<String, u64>), ScbError> {
        let now = self.clock.now();
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut candidate_map = inner.grants.clone();
        let mut applied_ids = Vec::new();
        for (new_grant, expected_rev) in updates {
            if inner.grant_revisions.get(&new_grant.grant_id) == Some(&expected_rev) {
                if let Some(existing) = inner.grants.get(&new_grant.grant_id) {
                    validate_in_place_refresh(
                        Some(existing),
                        &new_grant,
                        &inner.revoked_tombstones,
                        &inner.expired_tombstones,
                        &inner.revoked_grant_ids,
                    )?;
                    applied_ids.push(new_grant.grant_id.clone());
                    candidate_map.insert(new_grant.grant_id.clone(), new_grant);
                }
            }
        }

        if applied_ids.is_empty() {
            return Ok((StoreDiff::default(), BTreeMap::new()));
        }

        // Admit the full merged batch atomically before committing.
        let admitted = GrantSet::admit(
            candidate_map.into_values().collect(),
            self.admission_options,
        )?;
        let diff = apply_owner_replace(&mut inner, admitted.into_grants(), now)?;
        let applied_revisions = applied_ids
            .into_iter()
            .filter_map(|id| inner.grant_revisions.get(&id).copied().map(|rev| (id, rev)))
            .collect();
        Ok((diff, applied_revisions))
    }

    pub(crate) fn grant_revisions(&self) -> BTreeMap<String, u64> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .grant_revisions
            .clone()
    }

    /// Parses and installs refreshed JSON grants atomically ONLY if `revoke_generation`
    /// has not changed since the refresh pass began.
    ///
    /// Returns `Ok(Some(diff))` if installed, or `Ok(None)` if a concurrent revocation
    /// raced with the refresh batch.
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, conflict, or unsupported capability errors.
    pub fn commit_refresh_if_unrevoked(
        &self,
        expected_revoke_gen: u64,
        raw_grants: &[Value],
    ) -> Result<Option<StoreDiff>, ScbError> {
        let grant_set = GrantSet::admit_json(raw_grants, self.admission_options)?;
        let now = self.clock.now();

        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.revoke_generation != expected_revoke_gen {
            return Ok(None);
        }
        let diff = apply_owner_replace(&mut inner, grant_set.into_grants(), now)?;
        Ok(Some(diff))
    }

    /// Returns the current monotonic store generation (incremented on every mutation).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .store_generation
    }

    /// Returns the current monotonic revocation generation.
    #[must_use]
    pub fn revoke_generation(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .revoke_generation
    }

    /// Immediately revokes `grant_id`, zeroizing its secrets while keeping its
    /// placeholders, bound endpoints, and declared slots in the revoked-tombstone
    /// list so replays fail with [`crate::ErrorCode::GrantRevoked`]. Returns
    /// whether the grant existed.
    #[must_use]
    pub fn revoke_grant(&self, grant_id: &str) -> bool {
        let now = self.clock.now();
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(removed) = inner.grants.remove(grant_id) else {
            return false;
        };
        inner.grant_revisions.remove(grant_id);
        inner.revoked_grant_ids.insert(grant_id.to_owned());
        inner.store_generation = inner.store_generation.wrapping_add(1);
        inner.revoke_generation = inner.revoke_generation.wrapping_add(1);
        record_tombstone_entries(&mut inner.revoked_tombstones, &removed, now);
        true
    }

    /// Revokes every active grant in this store (retaining tombstones) and returns
    /// their IDs so all active keep-alive connections can be retired fail-closed.
    #[must_use]
    pub fn revoke_all_grants(&self) -> Vec<String> {
        let now = self.clock.now();
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.grants.is_empty() {
            return Vec::new();
        }
        inner.store_generation = inner.store_generation.wrapping_add(1);
        inner.revoke_generation = inner.revoke_generation.wrapping_add(1);
        let removed_map = std::mem::take(&mut inner.grants);
        inner.grant_revisions.clear();
        let mut ids = Vec::with_capacity(removed_map.len());
        for (id, grant) in removed_map {
            inner.revoked_grant_ids.insert(id.clone());
            ids.push(id);
            record_tombstone_entries(&mut inner.revoked_tombstones, &grant, now);
        }
        ids
    }

    /// Evicts any active grants that have reached `expires_at` at `now`, zeroizing
    /// their [`ResolvedSecret`] bytes while preserving expired tombstones so replays
    /// fail with [`crate::ErrorCode::GrantExpired`]. Returns evicted grant IDs.
    #[must_use]
    pub fn retire_expired(&self, now: OffsetDateTime) -> Vec<String> {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expired_ids: Vec<String> = inner
            .grants
            .iter()
            .filter(|(_, g)| g.expires_at.is_some_and(|exp| now >= exp))
            .map(|(id, _)| id.clone())
            .collect();
        if expired_ids.is_empty() {
            return Vec::new();
        }
        inner.store_generation = inner.store_generation.wrapping_add(1);
        for id in &expired_ids {
            if let Some(removed) = inner.grants.remove(id) {
                inner.grant_revisions.remove(id);
                record_tombstone_entries(&mut inner.expired_tombstones, &removed, now);
            }
        }
        expired_ids
    }

    /// Checks whether a grant ID is currently active AND not expired at `now`.
    #[must_use]
    pub fn is_grant_active_at(&self, grant_id: &str, now: OffsetDateTime) -> bool {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .grants
            .get(grant_id)
            .is_some_and(|g| g.expires_at.is_none_or(|exp| now < exp))
    }

    /// Returns whether every `grant_id` in `ids` is active and valid at `now`.
    #[must_use]
    pub fn are_grants_active_now(&self, ids: &[String]) -> bool {
        let now = self.clock.now();
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ids.iter().all(|id| {
            inner
                .grants
                .get(id)
                .is_some_and(|g| g.expires_at.is_none_or(|exp| now < exp))
        })
    }

    /// Returns whether every `(grant_id, expected_revision)` is still active at `now`
    /// with the exact authorization revision observed during request evaluation.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn are_grant_revisions_active_now(&self, bound: &[(String, u64)]) -> bool {
        self.validate_bound_revisions_now(bound).is_ok()
    }

    /// Validates that every `(grant_id, expected_revision)` is still active and
    /// unexpired at `now`, returning the shortest remaining duration until expiry
    /// among all bound grants that carry an `expires_at`.
    ///
    /// # Errors
    /// Returns [`ErrorCode::GrantRevoked`] if any bound grant was removed, revoked,
    /// or replaced with a non-connection-preserving (narrowed) policy, or
    /// [`ErrorCode::GrantExpired`] if any bound grant has reached `expires_at`.
    pub fn validate_bound_revisions_now(
        &self,
        bound: &[(String, u64)],
    ) -> Result<Option<std::time::Duration>, ScbError> {
        let now = self.clock.now();
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut min_remaining: Option<std::time::Duration> = None;
        for (id, expected_rev) in bound {
            let Some(grant) = inner.grants.get(id) else {
                return Err(ScbError::new(
                    ErrorCode::GrantRevoked,
                    "grant was revoked or removed before upstream send",
                ));
            };
            if inner.grant_revisions.get(id) != Some(expected_rev) {
                return Err(ScbError::new(
                    ErrorCode::GrantRevoked,
                    "grant was narrowed or replaced before upstream send",
                ));
            }
            if let Some(exp) = grant.expires_at {
                if now >= exp {
                    return Err(ScbError::new(
                        ErrorCode::GrantExpired,
                        "grant expired before upstream send",
                    ));
                }
                let rem =
                    std::time::Duration::try_from(exp - now).unwrap_or(std::time::Duration::ZERO);
                min_remaining = Some(match min_remaining {
                    Some(cur) => cur.min(rem),
                    None => rem,
                });
            }
        }
        Ok(min_remaining)
    }

    /// Returns whether `(host, port)` should undergo Stage B TLS interception
    /// because at least one active grant or tombstone references it.
    #[must_use]
    pub fn requires_tls_interception(&self, host: &str, port: u16) -> bool {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .grants
            .values()
            .any(|g| g.profile.endpoints.iter().any(|ep| ep.matches(host, port)))
            || inner
                .revoked_tombstones
                .iter()
                .any(|t| t.endpoints.iter().any(|ep| ep.matches(host, port)))
            || inner
                .expired_tombstones
                .iter()
                .any(|t| t.endpoints.iter().any(|ep| ep.matches(host, port)))
    }

    /// Returns whether the store holds any active grants or tombstones.
    #[must_use]
    pub fn has_active_or_revoked_state(&self) -> bool {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !inner.grants.is_empty()
            || !inner.revoked_tombstones.is_empty()
            || !inner.expired_tombstones.is_empty()
    }

    /// Returns whether `lower_name` belongs to the normative SCB inspected header set
    /// (`authorization`, `proxy-authorization`, `x-api-key`, `api-key`, or any declared
    /// `header` placement in active or tombstoned grants).
    #[must_use]
    pub fn is_inspected_header(&self, lower_name: &str) -> bool {
        if matches!(
            lower_name,
            "authorization" | "proxy-authorization" | "x-api-key" | "api-key"
        ) {
            return true;
        }
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.grants.values().any(|g| {
            g.profile.credentials.iter().any(|c| {
                c.placements.iter().any(|p| {
                    p.kind == PlacementKind::Header
                        && p.name
                            .as_deref()
                            .is_some_and(|n| n.eq_ignore_ascii_case(lower_name))
                })
            })
        }) || inner
            .revoked_tombstones
            .iter()
            .chain(inner.expired_tombstones.iter())
            .any(|t| t.declared_headers.contains(lower_name))
    }

    /// Returns secret-free summaries of all stored grants.
    #[must_use]
    pub fn summaries(&self) -> Vec<GrantSummary> {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .grants
            .values()
            .map(|g| GrantSummary {
                grant_id: g.grant_id.clone(),
                profile_id: g.profile.id.clone(),
                mode: match g.mode {
                    GrantMode::Placeholder => "placeholder",
                    GrantMode::Inject => "inject",
                },
                credential_count: g.bindings.len(),
                endpoints: g
                    .profile
                    .endpoints
                    .iter()
                    .map(|ep| (ep.host.clone(), ep.port))
                    .collect(),
                expires_at: g.expires_at.and_then(|ts| ts.format(&Rfc3339).ok()),
            })
            .collect()
    }

    /// Redacts any active secret value (and non-empty resolved secret) from `input`.
    #[must_use]
    pub fn redact_secrets(&self, input: &str) -> String {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let secrets: Vec<&str> = inner
            .grants
            .values()
            .flat_map(|g| {
                g.bindings.values().map(|b| match &b.secret {
                    ResolvedSecret::Inline(s) => s.expose(),
                })
            })
            .collect();
        redact_known_secrets(input, &secrets)
    }

    pub(crate) fn snapshot_for_eval(&self) -> EvalSnapshot {
        let now = self.clock.now();
        let has_expired = {
            let inner = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inner
                .grants
                .values()
                .any(|g| g.expires_at.is_some_and(|exp| now >= exp))
        };
        if has_expired {
            let _ = self.retire_expired(now);
        }
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        EvalSnapshot {
            grants: inner.grants.values().cloned().collect(),
            grant_revisions: inner.grant_revisions.clone(),
            revoked_tombstones: inner.revoked_tombstones.clone(),
            expired_tombstones: inner.expired_tombstones.clone(),
            now,
        }
    }
}

/// Canonicalized key for comparing L7 rules during §7.2 monotonicity checks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalRuleKey {
    action: u8,
    methods: Option<BTreeSet<String>>,
    paths: BTreeSet<String>,
}

fn canonicalize_rule_key(rule: &Rule) -> CanonicalRuleKey {
    let action = match rule.action {
        RuleAction::Allow => 0,
        RuleAction::Deny => 1,
    };
    let methods = rule
        .methods
        .as_ref()
        .filter(|m| !m.is_empty())
        .map(|m| m.iter().cloned().collect());
    let paths: BTreeSet<String> = if rule.paths.is_empty() {
        BTreeSet::from(["/**".to_owned()])
    } else {
        rule.paths.iter().cloned().collect()
    };
    CanonicalRuleKey {
        action,
        methods,
        paths,
    }
}

fn rules_do_not_widen(old_rules: &[Rule], next_rules: &[Rule]) -> bool {
    if old_rules.is_empty() {
        return true;
    }
    if next_rules.is_empty() {
        return false;
    }

    let prev_allows: Vec<&Rule> = old_rules
        .iter()
        .filter(|r| r.action == RuleAction::Allow)
        .collect();
    let next_allows: Vec<&Rule> = next_rules
        .iter()
        .filter(|r| r.action == RuleAction::Allow)
        .collect();
    let prev_denies: BTreeSet<CanonicalRuleKey> = old_rules
        .iter()
        .filter(|r| r.action == RuleAction::Deny)
        .map(canonicalize_rule_key)
        .collect();
    let next_denies: BTreeSet<CanonicalRuleKey> = next_rules
        .iter()
        .filter(|r| r.action == RuleAction::Deny)
        .map(canonicalize_rule_key)
        .collect();

    // Every original deny rule must remain present (adding extra denies is allowed).
    if !prev_denies.is_subset(&next_denies) {
        return false;
    }

    // If original had explicit allow rules, every refreshed allow rule must be
    // soundly covered by an existing allow rule (exact match or strictly narrower
    // method subset / literal `/**` prefix).
    if !prev_allows.is_empty() {
        if next_allows.is_empty() {
            return false;
        }
        if !next_allows
            .iter()
            .all(|nr| prev_allows.iter().any(|pr| allow_rule_covers(pr, nr)))
        {
            return false;
        }
    }

    true
}

fn allow_rule_covers(old_rule: &Rule, next_rule: &Rule) -> bool {
    let methods_ok = match (&old_rule.methods, &next_rule.methods) {
        (None, _) => true,
        (Some(old_ms), _) if old_ms.is_empty() => true,
        (Some(_), None) => false,
        (Some(old_ms), Some(next_ms)) => {
            !next_ms.is_empty() && next_ms.iter().all(|m| old_ms.iter().any(|om| om == m))
        }
    };
    if !methods_ok {
        return false;
    }

    if old_rule.paths.is_empty() {
        return true;
    }
    if next_rule.paths.is_empty() {
        return false;
    }
    next_rule
        .paths
        .iter()
        .all(|np| old_rule.paths.iter().any(|op| path_glob_covers(op, np)))
}

fn path_glob_covers(old_glob: &str, next_glob: &str) -> bool {
    if old_glob == next_glob || old_glob == "/**" {
        return true;
    }
    if let Some(prefix) = old_glob.strip_suffix("/**") {
        if !prefix.contains('*') && !prefix.contains('?') {
            if next_glob == prefix {
                return true;
            }
            if let Some(rest) = next_glob.strip_prefix(prefix) {
                return rest.starts_with('/');
            }
        }
    }
    false
}

fn endpoint_authorized_creds<'a>(ep: &'a Endpoint, grant: &'a ResolvedGrant) -> BTreeSet<&'a str> {
    match &ep.credentials {
        Some(list) => list.iter().map(String::as_str).collect(),
        None => grant
            .profile
            .credentials
            .iter()
            .map(|c| c.id.as_str())
            .collect(),
    }
}

fn is_placeholder_tombstoned(
    ph: &str,
    revoked: &[TombstoneEntry],
    expired: &[TombstoneEntry],
) -> bool {
    revoked
        .iter()
        .chain(expired.iter())
        .any(|t| t.placeholder.ct_eq(ph))
}

/// Validates SCB v0.1 §7.2 Automated **In-Place Refresh** invariants.
#[allow(clippy::too_many_lines)]
fn validate_in_place_refresh(
    existing: Option<&ResolvedGrant>,
    next: &ResolvedGrant,
    revoked_tombstones: &[TombstoneEntry],
    expired_tombstones: &[TombstoneEntry],
    revoked_grant_ids: &BTreeSet<String>,
) -> Result<(), ScbError> {
    for binding in next.bindings.values() {
        if let Some(ph) = &binding.placeholder {
            if is_placeholder_tombstoned(ph.as_str(), revoked_tombstones, expired_tombstones) {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!(
                        "in-place refresh cannot reuse permanently tombstoned placeholder on grant '{}' (§7.2)",
                        next.grant_id
                    ),
                ));
            }
        }
    }

    let Some(existing) = existing else {
        if revoked_grant_ids.contains(&next.grant_id) {
            return Err(ScbError::new(
                ErrorCode::GrantConflict,
                format!(
                    "in-place refresh cannot revive previously revoked grant '{}' (§7.2)",
                    next.grant_id
                ),
            ));
        }
        return Err(ScbError::new(
            ErrorCode::GrantConflict,
            format!(
                "in-place refresh requires an existing active grant for '{}' (§7.2)",
                next.grant_id
            ),
        ));
    };

    if existing.grant_id != next.grant_id {
        return Err(ScbError::new(
            ErrorCode::GrantConflict,
            "in-place refresh requires identical grant_id",
        ));
    }
    if existing.mode != next.mode {
        return Err(ScbError::new(
            ErrorCode::GrantConflict,
            format!(
                "in-place refresh cannot change mode on grant '{}' (§7.2)",
                next.grant_id
            ),
        ));
    }

    if existing.mode == GrantMode::Placeholder {
        let existing_keys: Vec<&str> = existing.bindings.keys().map(String::as_str).collect();
        let next_keys: Vec<&str> = next.bindings.keys().map(String::as_str).collect();
        if existing_keys != next_keys {
            return Err(ScbError::new(
                ErrorCode::GrantConflict,
                "in-place refresh cannot add or remove bound credentials on the same grant_id (§7.2)",
            ));
        }
        for cred_id in existing_keys {
            let old_ph = existing.bindings[cred_id]
                .placeholder
                .as_ref()
                .map(Placeholder::as_str);
            let new_ph = next.bindings[cred_id]
                .placeholder
                .as_ref()
                .map(Placeholder::as_str);
            if old_ph != new_ph {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!(
                        "in-place refresh cannot change placeholder for credential '{cred_id}' (§7.2)"
                    ),
                ));
            }
        }
    } else {
        for cred_id in next.bindings.keys() {
            if !existing.bindings.contains_key(cred_id) {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!(
                        "in-place refresh cannot bind previously unbound credential '{cred_id}' on inject-mode grant '{}' (§7.2)",
                        next.grant_id
                    ),
                ));
            }
        }
    }

    // Placements on any credential must not widen during refresh.
    let old_cred_by_id: BTreeMap<&str, &crate::types::CredentialDef> = existing
        .profile
        .credentials
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    for next_cred in &next.profile.credentials {
        let Some(old_cred) = old_cred_by_id.get(next_cred.id.as_str()) else {
            return Err(ScbError::new(
                ErrorCode::GrantConflict,
                format!(
                    "in-place refresh cannot add credential '{}' (§7.2)",
                    next_cred.id
                ),
            ));
        };
        let old_placements: BTreeSet<String> = old_cred
            .placements
            .iter()
            .map(canonical_placement_key)
            .collect();
        for p in &next_cred.placements {
            if !old_placements.contains(&canonical_placement_key(p)) {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!(
                        "in-place refresh cannot widen placements on credential '{}' (§7.2)",
                        next_cred.id
                    ),
                ));
            }
        }
    }

    check_same_profile_endpoint_overlaps(&next.profile)
        .map_err(|e| ScbError::new(ErrorCode::GrantConflict, e.message))?;

    for next_ep in &next.profile.endpoints {
        let next_creds = endpoint_authorized_creds(next_ep, next);
        for cred_id in next_creds {
            let old_eps_for_cred: Vec<&Endpoint> = existing
                .profile
                .endpoints
                .iter()
                .filter(|old_ep| {
                    old_ep.port == next_ep.port
                        && endpoint_authorized_creds(old_ep, existing).contains(cred_id)
                })
                .collect();

            let covered = old_eps_for_cred
                .iter()
                .any(|old_ep| host_pattern_covers(&old_ep.host, &next_ep.host));
            if !covered {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!(
                        "in-place refresh cannot widen endpoint '{}:{}' or authorize credential '{cred_id}' beyond existing grant (§7.2)",
                        next_ep.host, next_ep.port
                    ),
                ));
            }

            let rules_safe = old_eps_for_cred
                .iter()
                .filter(|old_ep| host_patterns_overlap(&old_ep.host, &next_ep.host))
                .all(|old_ep| rules_do_not_widen(&old_ep.rules, &next_ep.rules));
            if !rules_safe {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!(
                        "in-place refresh cannot widen L7 rules on '{}:{}' for credential '{cred_id}' beyond existing grant (§7.2)",
                        next_ep.host, next_ep.port
                    ),
                ));
            }
        }
    }

    Ok(())
}

fn apply_in_place_refresh(
    inner: &mut StoreInner,
    next_grant: ResolvedGrant,
    admission_options: AdmissionOptions,
    now: OffsetDateTime,
) -> Result<StoreDiff, ScbError> {
    let existing = inner.grants.get(&next_grant.grant_id);
    validate_in_place_refresh(
        existing,
        &next_grant,
        &inner.revoked_tombstones,
        &inner.expired_tombstones,
        &inner.revoked_grant_ids,
    )?;

    // Ensure full active batch invariants remain valid after substituting `next_grant`.
    let mut candidate = inner.grants.clone();
    let gid = next_grant.grant_id.clone();
    candidate.insert(gid.clone(), next_grant.clone());
    let _ = GrantSet::admit(candidate.into_values().collect(), admission_options)?;

    let preserved = existing.is_some_and(|old| grant_preserves_connections(old, &next_grant, now));
    let mut retire_grant_ids = Vec::new();
    if !preserved {
        inner.next_grant_revision = inner.next_grant_revision.wrapping_add(1);
        inner
            .grant_revisions
            .insert(gid.clone(), inner.next_grant_revision);
        retire_grant_ids.push(gid.clone());
        inner.revoke_generation = inner.revoke_generation.wrapping_add(1);
    }

    inner.grants.insert(gid, next_grant);
    inner.store_generation = inner.store_generation.wrapping_add(1);
    Ok(StoreDiff {
        retire_grant_ids,
        tombstoned_placeholders: Vec::new(),
    })
}

/// Validates and atomically applies SCB v0.1 §7.2 Explicit Authenticated **Owner Replace**.
#[allow(clippy::too_many_lines)]
fn apply_owner_replace(
    inner: &mut StoreInner,
    next_grants: Vec<ResolvedGrant>,
    now: OffsetDateTime,
) -> Result<StoreDiff, ScbError> {
    let mut existing_ph_owner: BTreeMap<String, String> = BTreeMap::new();
    for (gid, old_grant) in &inner.grants {
        for binding in old_grant.bindings.values() {
            if let Some(ph) = &binding.placeholder {
                existing_ph_owner.insert(ph.as_str().to_owned(), gid.clone());
            }
        }
    }

    let mut seen_next_phs: BTreeMap<String, String> = BTreeMap::new();
    let mut retire_ids = BTreeSet::new();
    let mut newly_tombstoned_records: Vec<(Placeholder, ResolvedGrant)> = Vec::new();

    for next_grant in &next_grants {
        let next_phs: Vec<&str> = next_grant
            .bindings
            .values()
            .filter_map(|b| b.placeholder.as_ref().map(Placeholder::as_str))
            .collect();

        for &ph in &next_phs {
            if is_placeholder_tombstoned(ph, &inner.revoked_tombstones, &inner.expired_tombstones) {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!(
                        "owner replace cannot reuse permanently tombstoned placeholder on grant '{}' (§7.2)",
                        next_grant.grant_id
                    ),
                ));
            }
            if let Some(prior_owner) = existing_ph_owner.get(ph) {
                if prior_owner != &next_grant.grant_id {
                    return Err(ScbError::new(
                        ErrorCode::GrantConflict,
                        format!(
                            "owner replace cannot migrate active placeholder from grant '{prior_owner}' to grant '{}' (§7.2)",
                            next_grant.grant_id
                        ),
                    ));
                }
            }
            if let Some(dup_gid) = seen_next_phs.insert(ph.to_owned(), next_grant.grant_id.clone())
            {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!(
                        "owner replace cannot reuse placeholder across grants '{dup_gid}' and '{}' (§7.2)",
                        next_grant.grant_id
                    ),
                ));
            }
        }

        if let Some(prev) = inner.grants.get(&next_grant.grant_id) {
            let prev_phs: BTreeSet<&str> = prev
                .bindings
                .values()
                .filter_map(|b| b.placeholder.as_ref().map(Placeholder::as_str))
                .collect();
            let retains_active_placeholder = next_phs.iter().any(|ph| prev_phs.contains(ph));
            if retains_active_placeholder {
                validate_in_place_refresh(
                    Some(prev),
                    next_grant,
                    &inner.revoked_tombstones,
                    &inner.expired_tombstones,
                    &inner.revoked_grant_ids,
                )?;
                if !grant_preserves_connections(prev, next_grant, now) {
                    retire_ids.insert(prev.grant_id.clone());
                }
            } else {
                // Replacing with fresh placeholder(s) (or non-placeholder mode transition):
                // tombstone all previous placeholders and retire connections if changed.
                if !prev_phs.is_empty() {
                    for binding in prev.bindings.values() {
                        if let Some(old_ph) = &binding.placeholder {
                            newly_tombstoned_records.push((old_ph.clone(), prev.clone()));
                        }
                    }
                    retire_ids.insert(prev.grant_id.clone());
                } else if !grant_preserves_connections(prev, next_grant, now) {
                    retire_ids.insert(prev.grant_id.clone());
                }
            }
        }
    }

    // All validation passed! Commit atomically.
    let next_map: BTreeMap<String, ResolvedGrant> = next_grants
        .into_iter()
        .map(|g| (g.grant_id.clone(), g))
        .collect();

    for (old_id, old_grant) in &inner.grants {
        if !next_map.contains_key(old_id) {
            retire_ids.insert(old_id.clone());
            inner.revoked_grant_ids.insert(old_id.clone());
            for binding in old_grant.bindings.values() {
                if let Some(old_ph) = &binding.placeholder {
                    newly_tombstoned_records.push((old_ph.clone(), old_grant.clone()));
                }
            }
        }
    }

    let mut tombstoned_ph_set = BTreeSet::new();
    for (old_ph, old_grant) in newly_tombstoned_records {
        tombstoned_ph_set.insert(old_ph.as_str().to_owned());
        record_single_tombstone(&mut inner.revoked_tombstones, old_ph, &old_grant, now);
    }

    let mut next_revisions = BTreeMap::new();
    for (new_id, new_grant) in &next_map {
        inner.revoked_grant_ids.remove(new_id);
        let preserved = inner
            .grants
            .get(new_id)
            .is_some_and(|old| grant_preserves_connections(old, new_grant, now))
            && !retire_ids.contains(new_id);
        if preserved {
            if let Some(&rev) = inner.grant_revisions.get(new_id) {
                next_revisions.insert(new_id.clone(), rev);
                continue;
            }
        }
        inner.next_grant_revision = inner.next_grant_revision.wrapping_add(1);
        next_revisions.insert(new_id.clone(), inner.next_grant_revision);
    }

    // Note: §7.2 tombstones are NEVER removed on Owner Replace!
    inner.grants = next_map;
    inner.grant_revisions = next_revisions;
    inner.store_generation = inner.store_generation.wrapping_add(1);
    if !retire_ids.is_empty() || !tombstoned_ph_set.is_empty() {
        inner.revoke_generation = inner.revoke_generation.wrapping_add(1);
    }

    Ok(StoreDiff {
        retire_grant_ids: retire_ids.into_iter().collect(),
        tombstoned_placeholders: tombstoned_ph_set.into_iter().collect(),
    })
}

fn record_tombstone_entries(
    target: &mut Vec<TombstoneEntry>,
    grant: &ResolvedGrant,
    now: OffsetDateTime,
) {
    for binding in grant.bindings.values() {
        if let Some(ph) = &binding.placeholder {
            record_single_tombstone(target, ph.clone(), grant, now);
        }
    }
}

fn record_single_tombstone(
    target: &mut Vec<TombstoneEntry>,
    ph: Placeholder,
    grant: &ResolvedGrant,
    now: OffsetDateTime,
) {
    let mut header_names = BTreeSet::new();
    let mut header_prefixes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut query_params = BTreeSet::new();
    for cred in &grant.profile.credentials {
        for p in &cred.placements {
            match p.kind {
                PlacementKind::Header => {
                    if let Some(name) = p.name.as_deref() {
                        let lower = name.to_ascii_lowercase();
                        header_names.insert(lower.clone());
                        if let Some(pfx) = p.prefix.as_deref().filter(|s| !s.is_empty()) {
                            let list = header_prefixes.entry(lower).or_default();
                            if !list.iter().any(|existing| existing == pfx) {
                                list.push(pfx.to_owned());
                            }
                        }
                    }
                }
                PlacementKind::Query => {
                    if let Some(param) = p.param.as_deref() {
                        query_params.insert(param.to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(existing) = target.iter_mut().find(|t| t.placeholder.ct_eq(ph.as_str())) {
        if now > existing.recorded_at {
            existing.recorded_at = now;
        }
        for ep in &grant.profile.endpoints {
            if !existing.endpoints.contains(ep) {
                existing.endpoints.push(ep.clone());
            }
        }
        existing.declared_headers.extend(header_names);
        for (lower, prefixes) in header_prefixes {
            let entry = existing.declared_header_prefixes.entry(lower).or_default();
            for pfx in prefixes {
                if !entry.iter().any(|cur| cur == &pfx) {
                    entry.push(pfx);
                }
            }
        }
        existing.declared_query_params.extend(query_params);
    } else {
        // §7.3: Never evict tombstones younger than MIN_TOMBSTONE_RETENTION (15 minutes).
        // Only prune aged entries (>= 15m old) when over MAX_TOMBSTONES.
        prune_aged_tombstones(target, now);
        target.push(TombstoneEntry {
            placeholder: ph,
            recorded_at: now,
            endpoints: grant.profile.endpoints.clone(),
            declared_headers: header_names,
            declared_header_prefixes: header_prefixes,
            declared_query_params: query_params,
        });
    }
}

/// Evicts oldest tombstone entries that have aged past [`MIN_TOMBSTONE_RETENTION`]
/// until `target.len() < MAX_TOMBSTONES`. Entries younger than 15 minutes are
/// always retained per SCB v0.1 §7.3.
fn prune_aged_tombstones(target: &mut Vec<TombstoneEntry>, now: OffsetDateTime) {
    if target.len() < MAX_TOMBSTONES {
        return;
    }
    let mut need_to_drop = target.len() + 1 - MAX_TOMBSTONES;
    target.retain(|entry| {
        if need_to_drop > 0 && (now - entry.recorded_at) >= MIN_TOMBSTONE_RETENTION {
            need_to_drop -= 1;
            false
        } else {
            true
        }
    });
}

impl Default for GrantStore {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct EvalSnapshot {
    pub grants: Vec<ResolvedGrant>,
    pub grant_revisions: BTreeMap<String, u64>,
    pub revoked_tombstones: Vec<TombstoneEntry>,
    pub expired_tombstones: Vec<TombstoneEntry>,
    pub now: OffsetDateTime,
}

fn grant_preserves_connections(
    old: &ResolvedGrant,
    new: &ResolvedGrant,
    now: OffsetDateTime,
) -> bool {
    if old.mode != new.mode || old.profile != new.profile {
        return false;
    }
    if new.expires_at.is_some_and(|exp| now >= exp) {
        return false;
    }
    if let (Some(old_exp), Some(new_exp)) = (old.expires_at, new.expires_at) {
        if new_exp < old_exp {
            return false;
        }
    } else if old.expires_at.is_none() && new.expires_at.is_some() {
        return false;
    }
    if old.bindings.len() != new.bindings.len() {
        return false;
    }
    old.bindings.iter().all(|(cred_id, old_b)| {
        new.bindings
            .get(cred_id)
            .is_some_and(|new_b| old_b.placeholder == new_b.placeholder)
    })
}

/// Replaces every occurrence of any secret in `secrets` inside `input` with `[REDACTED]`.
#[must_use]
pub fn redact_known_secrets(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_owned();
    let mut sorted: Vec<&str> = secrets.iter().copied().filter(|s| !s.is_empty()).collect();
    sorted.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for secret in sorted {
        if out.contains(secret) {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use serde_json::json;
    use time::Duration;

    use super::*;

    struct FakeClock(AtomicI64);

    impl FakeClock {
        fn new(unix_sec: i64) -> Self {
            Self(AtomicI64::new(unix_sec))
        }

        fn advance(&self, sec: i64) {
            self.0.fetch_add(sec, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> OffsetDateTime {
            OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst)).unwrap()
        }
    }

    #[test]
    fn rotation_preserves_connection_and_revoke_tombstones() {
        let clock = Arc::new(FakeClock::new(1_700_000_000));
        let store = GrantStore::with_clock(clock.clone());

        let g1 = json!({
            "spec_version": "0.1",
            "grant_id": "gr-rot",
            "expires_at": "2023-11-14T22:18:20Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                    "secret": { "kind": "inline", "value": "secret-v1" }
                }
            }
        });
        store.set_grants_json(&[g1]).unwrap();

        let g2 = json!({
            "spec_version": "0.1",
            "grant_id": "gr-rot",
            "expires_at": "2023-11-14T22:23:20Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                    "secret": { "kind": "inline", "value": "secret-v2" }
                }
            }
        });
        let diff = store.refresh_grant_json(&g2).unwrap();
        assert!(diff.retire_grant_ids.is_empty());
        assert_eq!(
            store.redact_secrets("leaked secret-v2 and secret-v1"),
            "leaked [REDACTED] and secret-v1"
        );

        assert!(store.revoke_grant("gr-rot"));
        assert!(!store.revoke_grant("gr-rot"));
        assert!(store.requires_tls_interception("api.example.test", 443));
        assert!(!store.requires_tls_interception("unrelated.example.test", 443));
        assert!(store.has_active_or_revoked_state());
        assert!(store
            .snapshot_for_eval()
            .revoked_tombstones
            .iter()
            .any(|t| t.placeholder.ct_eq("scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa")));

        // Automated refresh cannot revive a revoked grant_id.
        assert_eq!(
            store.refresh_grant_json(&g2).unwrap_err().code,
            ErrorCode::GrantConflict
        );

        // Owner replace cannot reuse the tombstoned placeholder.
        assert_eq!(
            store.replace_grants_json(&[g2]).unwrap_err().code,
            ErrorCode::GrantConflict
        );

        clock.advance(Duration::seconds(1000).whole_seconds());
    }

    #[test]
    fn narrowing_bumps_grant_revision_and_blocks_stale_refresh() {
        let clock = Arc::new(FakeClock::new(1_700_000_000));
        let store = GrantStore::with_clock(clock).with_admission_options(AdmissionOptions {
            allow_non_expiring: true,
        });

        let wide = json!({
            "spec_version": "0.1",
            "grant_id": "gr-narrow",
            "expires_at": null,
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{
                    "host": "api.example.test",
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET", "POST"], "paths": ["/v1/**"] }]
                }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_narrowingtest1234567890",
                    "secret": { "kind": "inline", "value": "secret-v1" }
                }
            }
        });
        store.set_grants_json(std::slice::from_ref(&wide)).unwrap();
        let initial_rev = *store
            .snapshot_for_eval()
            .grant_revisions
            .get("gr-narrow")
            .unwrap();
        let refresh_rgen = store.revoke_generation();

        // Connection-preserving secret rotation keeps both revision and revoke_generation intact.
        let rotated = json!({
            "spec_version": "0.1",
            "grant_id": "gr-narrow",
            "expires_at": null,
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{
                    "host": "api.example.test",
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET", "POST"], "paths": ["/v1/**"] }]
                }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_narrowingtest1234567890",
                    "secret": { "kind": "inline", "value": "secret-v2" }
                }
            }
        });
        let rot_diff = store.refresh_grant_json(&rotated).unwrap();
        assert!(rot_diff.retire_grant_ids.is_empty());
        assert!(store.are_grant_revisions_active_now(&[("gr-narrow".to_owned(), initial_rev)]));
        assert_eq!(store.revoke_generation(), refresh_rgen);

        // Narrowing rules (adding a deny rule) retires the grant, bumps its authorization
        // revision, and advances revoke_generation.
        let narrowed = json!({
            "spec_version": "0.1",
            "grant_id": "gr-narrow",
            "expires_at": null,
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{
                    "host": "api.example.test",
                    "port": 443,
                    "rules": [
                        { "action": "allow", "methods": ["GET", "POST"], "paths": ["/v1/**"] },
                        { "action": "deny", "methods": ["POST"], "paths": ["/v1/admin/**"] }
                    ]
                }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_narrowingtest1234567890",
                    "secret": { "kind": "inline", "value": "secret-v2" }
                }
            }
        });
        let narrow_diff = store.refresh_grant_json(&narrowed).unwrap();
        assert_eq!(narrow_diff.retire_grant_ids, vec!["gr-narrow".to_owned()]);
        assert!(store.are_grants_active_now(&["gr-narrow".to_owned()]));
        assert!(!store.are_grant_revisions_active_now(&[("gr-narrow".to_owned(), initial_rev)]));
        assert!(store.revoke_generation() > refresh_rgen);

        // Stale refresh captured before narrowing must not overwrite the narrowed grant.
        assert!(store
            .commit_refresh_if_unrevoked(refresh_rgen, &[wide])
            .unwrap()
            .is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tombstones_enforce_15_minute_retention_floor_before_cap_eviction() {
        let clock = Arc::new(FakeClock::new(1_700_000_000));
        let store =
            GrantStore::with_clock(clock.clone()).with_admission_options(AdmissionOptions {
                allow_non_expiring: true,
            });

        // Insert MAX_TOMBSTONES + 25 revocations within <15 minutes: §7.3 forbids dropping ANY!
        let total = MAX_TOMBSTONES + 25;
        for i in 0..total {
            let ph = format!("scb_ph_v1_rev_{i:020}");
            let g = json!({
                "spec_version": "0.1",
                "grant_id": format!("gr-rev-{i}"),
                "expires_at": null,
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "api",
                    "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                    "endpoints": [{ "host": "api.example.test", "port": 443 }]
                },
                "bindings": {
                    "t": {
                        "placeholder": ph,
                        "secret": { "kind": "inline", "value": "secret-val" }
                    }
                }
            });
            store.set_grants_json(&[g]).unwrap();
            assert!(store.revoke_grant(&format!("gr-rev-{i}")));
        }

        let snap_young = store.snapshot_for_eval();
        assert_eq!(snap_young.revoked_tombstones.len(), total);
        assert!(snap_young
            .revoked_tombstones
            .iter()
            .any(|t| t.placeholder.ct_eq("scb_ph_v1_rev_00000000000000000000")));

        // Advance clock past the 15-minute (900s) floor and add one more revocation:
        // aged entries (>= 900s) are pruned back down to MAX_TOMBSTONES.
        clock.advance(MIN_TOMBSTONE_RETENTION.whole_seconds());
        let g_after = json!({
            "spec_version": "0.1",
            "grant_id": "gr-rev-after",
            "expires_at": null,
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_rev_after_15m_0000000000",
                    "secret": { "kind": "inline", "value": "secret-val" }
                }
            }
        });
        store.set_grants_json(&[g_after]).unwrap();
        assert!(store.revoke_grant("gr-rev-after"));

        let snap_aged = store.snapshot_for_eval();
        assert_eq!(snap_aged.revoked_tombstones.len(), MAX_TOMBSTONES);
        assert!(!snap_aged
            .revoked_tombstones
            .iter()
            .any(|t| t.placeholder.ct_eq("scb_ph_v1_rev_00000000000000000000")));
        assert!(snap_aged
            .revoked_tombstones
            .iter()
            .any(|t| t.placeholder.ct_eq("scb_ph_v1_rev_after_15m_0000000000")));

        // Verify expired tombstones follow the exact same 15-minute floor.
        for i in 0..total {
            let ph = format!("scb_ph_v1_exp_{i:020}");
            let exp_ts = clock.now() + Duration::seconds(1);
            let g = json!({
                "spec_version": "0.1",
                "grant_id": format!("gr-exp-{i}"),
                "expires_at": exp_ts.format(&Rfc3339).unwrap(),
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "api",
                    "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                    "endpoints": [{ "host": "api.example.test", "port": 443 }]
                },
                "bindings": {
                    "t": {
                        "placeholder": ph,
                        "secret": { "kind": "inline", "value": "secret-val" }
                    }
                }
            });
            store.set_grants_json(&[g]).unwrap();
            clock.advance(2);
            let evicted = store.retire_expired(clock.now());
            assert_eq!(evicted, vec![format!("gr-exp-{i}")]);
        }

        // Wait: total = 1049, advancing 2s per iteration = 2098s (> 900s), so oldest entries
        // aged past 900s and were pruned to MAX_TOMBSTONES while recent (< 900s) entries remain!
        let snap2 = store.snapshot_for_eval();
        assert_eq!(snap2.expired_tombstones.len(), MAX_TOMBSTONES);
        assert!(!snap2
            .expired_tombstones
            .iter()
            .any(|t| t.placeholder.ct_eq("scb_ph_v1_exp_00000000000000000000")));
        let newest_exp = format!("scb_ph_v1_exp_{:020}", total - 1);
        assert!(snap2
            .expired_tombstones
            .iter()
            .any(|t| t.placeholder.ct_eq(&newest_exp)));
    }

    #[test]
    fn inject_mode_refresh_cannot_bind_previously_unbound_optional_credential() {
        let clock = Arc::new(FakeClock::new(
            OffsetDateTime::parse("2026-12-08T00:00:00Z", &Rfc3339)
                .unwrap()
                .unix_timestamp(),
        ));
        let store = GrantStore::with_clock(clock);

        let initial = json!({
            "spec_version": "0.1",
            "grant_id": "gr-inject-opt",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "inject",
            "profile": {
                "spec_version": "0.1",
                "id": "dual",
                "credentials": [
                    {
                        "id": "primary",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    },
                    {
                        "id": "optional_extra",
                        "required": false,
                        "placements": [{ "kind": "header", "name": "X-Extra-Key" }]
                    }
                ],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "primary": {
                    "secret": { "kind": "inline", "value": "primary-secret-v1" }
                }
            }
        });
        store.set_grants_json(&[initial]).unwrap();

        let widened_refresh = json!({
            "spec_version": "0.1",
            "grant_id": "gr-inject-opt",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "inject",
            "profile": {
                "spec_version": "0.1",
                "id": "dual",
                "credentials": [
                    {
                        "id": "primary",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    },
                    {
                        "id": "optional_extra",
                        "required": false,
                        "placements": [{ "kind": "header", "name": "X-Extra-Key" }]
                    }
                ],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "primary": {
                    "secret": { "kind": "inline", "value": "primary-secret-v2" }
                },
                "optional_extra": {
                    "secret": { "kind": "inline", "value": "sneaky-extra-secret" }
                }
            }
        });
        let err = store.refresh_grant_json(&widened_refresh).unwrap_err();
        assert_eq!(err.code, ErrorCode::GrantConflict);
    }
}
