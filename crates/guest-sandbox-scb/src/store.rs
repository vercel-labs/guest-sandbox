//! Active grant store, lifecycle refresh/retirement, tombstones, and secret redaction.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use serde::Serialize;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::{ErrorCode, ScbError};
use crate::parse::parse_resolved_grants;
use crate::types::{
    Endpoint, GrantMode, Placeholder, PlacementKind, ResolvedGrant, ResolvedSecret,
};

/// Clock source used for grant expiration enforcement.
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

/// Difference computed between an old and new grant set during `set_grants`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StoreDiff {
    /// Grant IDs whose active connections MUST be retired immediately (removed,
    /// narrowed, mode/endpoint changed, or revoked).
    pub retire_grant_ids: Vec<String>,
}

/// Maximum number of retained tombstones per category (`revoked` and `expired`).
///
/// Oldest entries are evicted FIFO once the cap is reached so long-lived sandboxes
/// with frequent token rotation cannot grow tombstone memory unboundedly.
pub const MAX_TOMBSTONES: usize = 1024;

#[derive(Debug, Clone)]
pub(crate) struct TombstoneEntry {
    pub placeholder: Placeholder,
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
    /// Incremented on explicit revocations, full clears, and `set_grants` removals/narrowings.
    revoke_generation: u64,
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
}

impl GrantStore {
    /// Creates an empty [`GrantStore`] using [`SystemClock`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Creates an empty [`GrantStore`] with an explicit [`Clock`] (for deterministic tests).
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(StoreInner::default())),
            clock,
        }
    }

    /// Returns the current clock timestamp.
    #[must_use]
    pub fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }

    /// Parses JSON grants and installs them atomically, returning which previous
    /// grants must have existing keep-alive connections retired.
    ///
    /// If parsing or validation fails, the previous grant set remains completely
    /// unchanged.
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, conflict, or unsupported capability errors.
    pub fn set_grants_json(&self, raw_grants: &[Value]) -> Result<StoreDiff, ScbError> {
        let grants = parse_resolved_grants(raw_grants)?;
        self.set_grants(grants)
    }

    pub(crate) fn set_grants_json_with_revisions(
        &self,
        raw_grants: &[Value],
    ) -> Result<(StoreDiff, BTreeMap<String, u64>), ScbError> {
        let grants = parse_resolved_grants(raw_grants)?;
        let now = self.clock.now();
        let next_map = build_validated_grant_map(grants)?;

        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let diff = apply_grant_map_replacement(&mut inner, next_map, now);
        let revisions = inner.grant_revisions.clone();
        Ok((diff, revisions))
    }

    /// Atomically merges refreshed grants whose live store revision still matches
    /// the revision recorded by the refresh manager.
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

        let mut next_map = inner.grants.clone();
        let mut applied_ids = Vec::new();
        for (new_grant, expected_rev) in updates {
            if inner.grant_revisions.get(&new_grant.grant_id) == Some(&expected_rev)
                && next_map.contains_key(&new_grant.grant_id)
            {
                applied_ids.push(new_grant.grant_id.clone());
                next_map.insert(new_grant.grant_id.clone(), new_grant);
            }
        }

        if applied_ids.is_empty() {
            return Ok((StoreDiff::default(), BTreeMap::new()));
        }

        let validated_map = build_validated_grant_map(next_map.into_values().collect())?;
        let diff = apply_grant_map_replacement(&mut inner, validated_map, now);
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
        let grants = parse_resolved_grants(raw_grants)?;
        let now = self.clock.now();
        let next_map = build_validated_grant_map(grants)?;

        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.revoke_generation != expected_revoke_gen {
            return Ok(None);
        }
        Ok(Some(apply_grant_map_replacement(&mut inner, next_map, now)))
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

    /// Atomically validates and replaces the active grant set with `next_grants`
    /// and reports which prior `grant_id`s must retire their keep-alive connections.
    ///
    /// # Errors
    /// Returns [`ScbError`] on duplicate grant IDs, duplicate placeholders, or
    /// overlapping `inject` grants.
    pub fn set_grants(&self, next_grants: Vec<ResolvedGrant>) -> Result<StoreDiff, ScbError> {
        let now = self.clock.now();
        let next_map = build_validated_grant_map(next_grants)?;

        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(apply_grant_map_replacement(&mut inner, next_map, now))
    }

    /// Immediately revokes `grant_id`, zeroizing its secrets while keeping its
    /// placeholders, bound endpoints, and declared slots in the revoked-tombstone
    /// list so replays fail with [`crate::ErrorCode::GrantRevoked`]. Returns
    /// whether the grant existed.
    #[must_use]
    pub fn revoke_grant(&self, grant_id: &str) -> bool {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(removed) = inner.grants.remove(grant_id) else {
            return false;
        };
        inner.grant_revisions.remove(grant_id);
        inner.store_generation = inner.store_generation.wrapping_add(1);
        inner.revoke_generation = inner.revoke_generation.wrapping_add(1);
        record_tombstone_entries(&mut inner.revoked_tombstones, &removed);
        true
    }

    /// Revokes every active grant in this store (retaining tombstones) and returns
    /// their IDs so all active keep-alive connections can be retired fail-closed.
    #[must_use]
    pub fn revoke_all_grants(&self) -> Vec<String> {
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
            ids.push(id);
            record_tombstone_entries(&mut inner.revoked_tombstones, &grant);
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
                record_tombstone_entries(&mut inner.expired_tombstones, &removed);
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

fn build_validated_grant_map(
    grants: Vec<ResolvedGrant>,
) -> Result<BTreeMap<String, ResolvedGrant>, ScbError> {
    let mut next_map = BTreeMap::new();
    let mut seen_placeholders = BTreeSet::new();
    let mut inject_endpoints: Vec<Vec<Endpoint>> = Vec::new();
    for g in grants {
        if next_map.contains_key(&g.grant_id) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("duplicate grant_id '{}'", g.grant_id),
            ));
        }
        for binding in g.bindings.values() {
            if let Some(ph) = &binding.placeholder {
                if !seen_placeholders.insert(ph.as_str().to_owned()) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        "duplicate placeholder across bindings",
                    ));
                }
            }
        }
        if g.mode == GrantMode::Inject {
            for existing in &inject_endpoints {
                for ep_a in existing {
                    for ep_b in &g.profile.endpoints {
                        if ep_a.overlaps(ep_b) {
                            return Err(ScbError::new(
                                ErrorCode::GrantConflict,
                                format!(
                                    "overlapping inject grants for '{}:{}' and '{}:{}'",
                                    ep_a.host, ep_a.port, ep_b.host, ep_b.port
                                ),
                            ));
                        }
                    }
                }
            }
            inject_endpoints.push(g.profile.endpoints.clone());
        }
        next_map.insert(g.grant_id.clone(), g);
    }
    Ok(next_map)
}

fn apply_grant_map_replacement(
    inner: &mut StoreInner,
    next_map: BTreeMap<String, ResolvedGrant>,
    now: OffsetDateTime,
) -> StoreDiff {
    let mut retire_ids = Vec::new();
    let mut recorded_revocation = false;
    let mut next_revisions = BTreeMap::new();
    for (old_id, old_grant) in &inner.grants {
        match next_map.get(old_id) {
            None => {
                retire_ids.push(old_id.clone());
                recorded_revocation = true;
                record_tombstone_entries(&mut inner.revoked_tombstones, old_grant);
            }
            Some(new_grant) => {
                if grant_preserves_connections(old_grant, new_grant, now) {
                    if let Some(&rev) = inner.grant_revisions.get(old_id) {
                        next_revisions.insert(old_id.clone(), rev);
                    }
                } else {
                    retire_ids.push(old_id.clone());
                }
                // Tombstone any placeholder from the old grant that is no longer present in the new batch.
                for binding in old_grant.bindings.values() {
                    if let Some(old_ph) = &binding.placeholder {
                        let still_present = next_map.values().any(|ng| {
                            ng.bindings.values().any(|nb| {
                                nb.placeholder
                                    .as_ref()
                                    .is_some_and(|p| p.ct_eq(old_ph.as_str()))
                            })
                        });
                        if !still_present {
                            recorded_revocation = true;
                            record_single_tombstone(
                                &mut inner.revoked_tombstones,
                                old_ph.clone(),
                                old_grant,
                            );
                        }
                    }
                }
            }
        }
    }

    for new_id in next_map.keys() {
        if !next_revisions.contains_key(new_id) {
            inner.next_grant_revision = inner.next_grant_revision.wrapping_add(1);
            next_revisions.insert(new_id.clone(), inner.next_grant_revision);
        }
    }

    // Remove any placeholder from tombstones if explicitly re-granted by set_grants.
    let active_phs: BTreeSet<&str> = next_map
        .values()
        .flat_map(|g| {
            g.bindings
                .values()
                .filter_map(|b| b.placeholder.as_ref().map(Placeholder::as_str))
        })
        .collect();
    inner
        .revoked_tombstones
        .retain(|t| !active_phs.contains(t.placeholder.as_str()));
    inner
        .expired_tombstones
        .retain(|t| !active_phs.contains(t.placeholder.as_str()));

    inner.grants = next_map;
    inner.grant_revisions = next_revisions;
    inner.store_generation = inner.store_generation.wrapping_add(1);
    if !retire_ids.is_empty() || recorded_revocation {
        inner.revoke_generation = inner.revoke_generation.wrapping_add(1);
    }
    StoreDiff {
        retire_grant_ids: retire_ids,
    }
}

fn record_tombstone_entries(target: &mut Vec<TombstoneEntry>, grant: &ResolvedGrant) {
    for binding in grant.bindings.values() {
        if let Some(ph) = &binding.placeholder {
            record_single_tombstone(target, ph.clone(), grant);
        }
    }
}

fn record_single_tombstone(
    target: &mut Vec<TombstoneEntry>,
    ph: Placeholder,
    grant: &ResolvedGrant,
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
        if target.len() >= MAX_TOMBSTONES {
            let overflow = target.len() + 1 - MAX_TOMBSTONES;
            target.drain(..overflow);
        }
        target.push(TombstoneEntry {
            placeholder: ph,
            endpoints: grant.profile.endpoints.clone(),
            declared_headers: header_names,
            declared_header_prefixes: header_prefixes,
            declared_query_params: query_params,
        });
    }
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
    // Check that new grant is not already expired and did not shrink expiry.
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
    // Same credential keys and exact same placeholders (secret rotation allowed).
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
    // Replace longest secrets first so overlapping substrings redact cleanly.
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

        // Rotate secret and extend TTL on same grant_id/placeholder => zero retired grants.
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
        let diff = store.set_grants_json(&[g2]).unwrap();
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

        clock.advance(Duration::seconds(1000).whole_seconds());
    }

    #[test]
    fn narrowing_bumps_grant_revision_and_blocks_stale_refresh() {
        let clock = Arc::new(FakeClock::new(1_700_000_000));
        let store = GrantStore::with_clock(clock);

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
        let rot_diff = store.set_grants_json(&[rotated]).unwrap();
        assert!(rot_diff.retire_grant_ids.is_empty());
        assert!(store.are_grant_revisions_active_now(&[("gr-narrow".to_owned(), initial_rev)]));
        assert_eq!(store.revoke_generation(), refresh_rgen);

        // Narrowing rules retires the grant, bumps its authorization revision, and advances revoke_generation.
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
                    "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/v1/read/**"] }]
                }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_narrowingtest1234567890",
                    "secret": { "kind": "inline", "value": "secret-v2" }
                }
            }
        });
        let narrow_diff = store.set_grants_json(&[narrowed]).unwrap();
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
    fn tombstones_are_capped_with_fifo_eviction() {
        let clock = Arc::new(FakeClock::new(1_700_000_000));
        let store = GrantStore::with_clock(clock.clone());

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

        let snap = store.snapshot_for_eval();
        assert_eq!(snap.revoked_tombstones.len(), MAX_TOMBSTONES);
        // Oldest entries (0..25) were evicted; newest entry is retained.
        assert!(!snap
            .revoked_tombstones
            .iter()
            .any(|t| t.placeholder.ct_eq("scb_ph_v1_rev_00000000000000000000")));
        let newest = format!("scb_ph_v1_rev_{:020}", total - 1);
        assert!(snap
            .revoked_tombstones
            .iter()
            .any(|t| t.placeholder.ct_eq(&newest)));

        // Also verify expired tombstones enforce the same cap.
        for i in 0..total {
            let ph = format!("scb_ph_v1_exp_{i:020}");
            let exp_ts = clock.now() + Duration::seconds(10);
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
            clock.advance(20);
            let evicted = store.retire_expired(clock.now());
            assert_eq!(evicted, vec![format!("gr-exp-{i}")]);
        }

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
}
