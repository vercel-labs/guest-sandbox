//! Strict parser and unified admission validator for SCB v0.1 grants (§4, §6.1).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::{ErrorCode, ScbError};
use crate::types::{
    host_patterns_overlap, is_valid_host_pattern, Capability, CredentialDef, Endpoint,
    FileTemplate, GrantMode, Placeholder, Placement, PlacementKind, Profile, ResolvedBinding,
    ResolvedGrant, ResolvedSecret, Rule, RuleAction, SecretValue, DEFAULT_PLACEHOLDER_PREFIX,
    HEADER_NAME_MAX_LEN, HEADER_VALUE_MAX_LEN, PLACEHOLDER_MAX_LEN, SPEC_VERSION,
};

const FORBIDDEN_HEADER_TARGETS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "proxy-connection",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "trailer",
    "upgrade",
    "keep-alive",
];

/// Policy options governing SCB v0.1 grant admission (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AdmissionOptions {
    /// Whether `"expires_at": null` (non-expiring grants) is permitted.
    ///
    /// Defaults to `false` per SCB v0.1 §4.1 (`ADM-21`); callers may opt in explicitly
    /// where local policy permits non-expiring grants (`ADM-03`).
    pub allow_non_expiring: bool,
}

/// An atomically admitted, validated batch of [`ResolvedGrant`] values.
///
/// Construction via [`GrantSet::admit`] or [`GrantSet::admit_json`] is the single
/// authoritative admission gate enforcing all SCB v0.1 schema, syntax, capability,
/// endpoint-overlap (§4.2.3), placeholder/secret distinctness (§3.2.1, §5.1), and
/// cross-grant conflict invariants (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrantSet {
    grants: Vec<ResolvedGrant>,
}

impl GrantSet {
    /// Parses and atomically admits a batch of raw SCB v0.1 resolved grant JSON values.
    ///
    /// # Errors
    /// Returns [`ScbError`] with [`ErrorCode::InvalidGrant`], [`ErrorCode::Unsupported`],
    /// or [`ErrorCode::GrantConflict`].
    pub fn admit_json(raw_grants: &[Value], options: AdmissionOptions) -> Result<Self, ScbError> {
        let mut parsed = Vec::with_capacity(raw_grants.len());
        for raw in raw_grants {
            parsed.push(parse_resolved_grant_with_options(raw, options)?);
        }
        Self::admit(parsed, options)
    }

    /// Atomically validates and admits an already-constructed batch of [`ResolvedGrant`] values.
    ///
    /// # Errors
    /// Returns [`ScbError`] with [`ErrorCode::InvalidGrant`], [`ErrorCode::Unsupported`],
    /// or [`ErrorCode::GrantConflict`].
    pub fn admit(
        mut grants: Vec<ResolvedGrant>,
        options: AdmissionOptions,
    ) -> Result<Self, ScbError> {
        for grant in &mut grants {
            validate_resolved_grant(grant, options)?;
        }
        validate_batch_invariants(&grants)?;
        Ok(Self { grants })
    }

    /// Returns the admitted grants as a slice.
    #[must_use]
    pub fn grants(&self) -> &[ResolvedGrant] {
        &self.grants
    }

    /// Consumes the [`GrantSet`] and returns the admitted [`ResolvedGrant`] vector.
    #[must_use]
    pub fn into_grants(self) -> Vec<ResolvedGrant> {
        self.grants
    }

    /// Returns the number of admitted grants in this set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.grants.len()
    }

    /// Returns `true` if this set contains no grants.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }
}

/// Shared grant envelope parsed from JSON before binding resolution (used by both
/// resolved grant admission and authoring grant parsing).
pub(crate) struct ParsedGrantEnvelope<'a> {
    pub spec_version: String,
    pub grant_id: String,
    pub mode: GrantMode,
    pub expires_at: Option<OffsetDateTime>,
    pub profile: Profile,
    pub bindings_val: &'a Value,
}

/// Parses and validates the shared SCB v0.1 grant envelope (`spec_version`, `grant_id`,
/// `mode`, `expires_at`, `profile`, and presence of `bindings`).
pub(crate) fn parse_grant_envelope(
    raw: &Value,
    options: AdmissionOptions,
) -> Result<ParsedGrantEnvelope<'_>, ScbError> {
    let obj = expect_object(raw, "grant")?;
    reject_unknown_keys(
        obj,
        "grant",
        &[
            "spec_version",
            "grant_id",
            "mode",
            "expires_at",
            "profile",
            "bindings",
        ],
    )?;

    let spec_version = require_non_empty_string(obj, "spec_version", "grant")?;
    if spec_version != SPEC_VERSION {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("unsupported grant spec_version '{spec_version}'"),
        ));
    }

    let grant_id = require_non_empty_string(obj, "grant_id", "grant")?;
    if !is_valid_identifier(&grant_id) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid grant_id '{grant_id}'"),
        ));
    }

    let mode = match obj.get("mode") {
        None => GrantMode::Placeholder,
        Some(Value::String(s)) => match s.as_str() {
            "placeholder" => GrantMode::Placeholder,
            "inject" => GrantMode::Inject,
            other => {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid grant mode '{other}'"),
                ));
            }
        },
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "grant.mode must be string",
            ));
        }
    };

    let expires_at = match obj.get("expires_at") {
        None => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "grant missing required expires_at field (RFC 3339 string or null)",
            ));
        }
        Some(Value::Null) => {
            if !options.allow_non_expiring {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "grant.expires_at null requires allow_non_expiring admission policy",
                ));
            }
            None
        }
        Some(Value::String(ts)) => {
            if ts.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "expires_at must not be an empty string",
                ));
            }
            let dt = OffsetDateTime::parse(ts, &Rfc3339).map_err(|_| {
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("expires_at '{ts}' is not valid RFC 3339"),
                )
            })?;
            Some(dt)
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "expires_at must be an RFC 3339 string or null",
            ));
        }
    };

    let profile_val = obj
        .get("profile")
        .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "grant missing profile"))?;
    let profile = parse_profile(profile_val, mode)?;

    let bindings_val = obj
        .get("bindings")
        .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "grant missing bindings"))?;

    Ok(ParsedGrantEnvelope {
        spec_version,
        grant_id,
        mode,
        expires_at,
        profile,
        bindings_val,
    })
}

/// Parses and validates a batch of resolved grants atomically using default
/// [`AdmissionOptions`] (`allow_non_expiring: false`).
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`], [`ErrorCode::GrantConflict`],
/// or [`ErrorCode::InvalidGrant`].
pub fn parse_resolved_grants(raw_grants: &[Value]) -> Result<Vec<ResolvedGrant>, ScbError> {
    parse_resolved_grants_with_options(raw_grants, AdmissionOptions::default())
}

/// Parses and validates a batch of resolved grants atomically with explicit [`AdmissionOptions`].
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`], [`ErrorCode::GrantConflict`],
/// or [`ErrorCode::InvalidGrant`].
pub fn parse_resolved_grants_with_options(
    raw_grants: &[Value],
    options: AdmissionOptions,
) -> Result<Vec<ResolvedGrant>, ScbError> {
    GrantSet::admit_json(raw_grants, options).map(GrantSet::into_grants)
}

/// Parses and validates a single SCB v0.1 Resolved Proxy Grant JSON value using default
/// [`AdmissionOptions`] (`allow_non_expiring: false`).
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`], [`ErrorCode::GrantConflict`],
/// or [`ErrorCode::InvalidGrant`].
pub fn parse_resolved_grant(raw: &Value) -> Result<ResolvedGrant, ScbError> {
    parse_resolved_grant_with_options(raw, AdmissionOptions::default())
}

/// Parses and validates a single SCB v0.1 Resolved Proxy Grant JSON value with explicit
/// [`AdmissionOptions`].
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`], [`ErrorCode::GrantConflict`],
/// or [`ErrorCode::InvalidGrant`].
pub fn parse_resolved_grant_with_options(
    raw: &Value,
    options: AdmissionOptions,
) -> Result<ResolvedGrant, ScbError> {
    let env = parse_grant_envelope(raw, options)?;
    // Parse and validate bindings (and secret syntax) BEFORE rejecting unsupported
    // capabilities so malformed placement/secret inputs return `scb_invalid_grant` (ADM-35).
    let bindings = parse_bindings(env.bindings_val, &env.profile, env.mode)?;
    let effective_capabilities = check_supported_capabilities(&env.profile, env.mode)?;

    let mut grant = ResolvedGrant {
        spec_version: env.spec_version,
        grant_id: env.grant_id,
        mode: env.mode,
        expires_at: env.expires_at,
        profile: env.profile,
        bindings,
        effective_capabilities,
    };
    validate_resolved_grant(&mut grant, options)?;
    Ok(grant)
}

/// Validates a constructed [`ResolvedGrant`] against all SCB v0.1 single-grant invariants.
pub(crate) fn validate_resolved_grant(
    grant: &mut ResolvedGrant,
    options: AdmissionOptions,
) -> Result<(), ScbError> {
    if grant.spec_version != SPEC_VERSION || grant.profile.spec_version != SPEC_VERSION {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "unsupported spec_version in grant or profile",
        ));
    }
    if !is_valid_identifier(&grant.grant_id) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid grant_id '{}'", grant.grant_id),
        ));
    }
    if grant.expires_at.is_none() && !options.allow_non_expiring {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "grant.expires_at null requires allow_non_expiring admission policy",
        ));
    }
    validate_profile_struct(&grant.profile, grant.mode)?;

    // Validate bindings against profile credentials.
    let cred_ids: BTreeSet<&str> = grant
        .profile
        .credentials
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    for key in grant.bindings.keys() {
        if !cred_ids.contains(key.as_str()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("binding '{key}' does not match any profile credential"),
            ));
        }
    }

    let mut placeholders = BTreeSet::new();
    let mut all_placeholders: Vec<&str> = Vec::new();
    let mut all_secrets: Vec<&str> = Vec::new();

    for cred in &grant.profile.credentials {
        let expected_prefix = cred
            .placeholder_prefix
            .as_deref()
            .unwrap_or(DEFAULT_PLACEHOLDER_PREFIX);
        let Some(binding) = grant.bindings.get(&cred.id) else {
            if !cred.required {
                continue;
            }
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("missing binding for credential '{}'", cred.id),
            ));
        };

        match grant.mode {
            GrantMode::Placeholder => {
                let Some(ph) = binding.placeholder.as_ref() else {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!(
                            "placeholder grant binding '{}' missing placeholder",
                            cred.id
                        ),
                    ));
                };
                validate_placeholder(ph.as_str(), expected_prefix)?;
                if !placeholders.insert(ph.as_str()) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        "duplicate placeholder within grant",
                    ));
                }
                all_placeholders.push(ph.as_str());
            }
            GrantMode::Inject => {
                if binding.placeholder.is_some() {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        "inject grant binding must omit placeholder",
                    ));
                }
            }
        }

        validate_secret_against_placements(cred, &binding.secret)?;
        let ResolvedSecret::Inline(sec) = &binding.secret;
        all_secrets.push(sec.expose());
    }

    check_placeholder_secret_distinctness(&all_placeholders, &all_secrets)?;

    // Check supported capabilities after syntax/secret validation (ADM-35).
    grant.effective_capabilities = check_supported_capabilities(&grant.profile, grant.mode)?;

    // Intra-grant conflict checks (env, canonicalized file paths, inject slot overlap).
    validate_intra_grant_conflicts(&grant.grant_id, grant.mode, &grant.profile, |cid| {
        grant.bindings.contains_key(cid)
    })?;

    Ok(())
}

/// Validates all cross-grant and intra-grant batch invariants (§6.1).
fn validate_batch_invariants(grants: &[ResolvedGrant]) -> Result<(), ScbError> {
    let mut seen_grant_ids = BTreeSet::new();
    let mut seen_placeholders = BTreeSet::new();
    let mut seen_env = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    let mut inject_claims: Vec<InjectSlotClaim> = Vec::new();
    let mut batch_placeholders: Vec<&str> = Vec::new();
    let mut batch_secrets: Vec<&str> = Vec::new();

    for grant in grants {
        if !seen_grant_ids.insert(grant.grant_id.as_str()) {
            return Err(ScbError::new(
                ErrorCode::GrantConflict,
                format!("duplicate grant_id '{}'", grant.grant_id),
            ));
        }

        for binding in grant.bindings.values() {
            if let Some(ph) = &binding.placeholder {
                if !seen_placeholders.insert(ph.as_str()) {
                    return Err(ScbError::new(
                        ErrorCode::GrantConflict,
                        "duplicate placeholder across grants",
                    ));
                }
                batch_placeholders.push(ph.as_str());
            }
            let ResolvedSecret::Inline(sec) = &binding.secret;
            batch_secrets.push(sec.expose());
        }

        match grant.mode {
            GrantMode::Placeholder => {
                for cred in &grant.profile.credentials {
                    if !grant.bindings.contains_key(&cred.id) {
                        continue;
                    }
                    for env_name in &cred.env {
                        if !seen_env.insert(env_name.as_str()) {
                            return Err(ScbError::new(
                                ErrorCode::GrantConflict,
                                format!("colliding env var '{env_name}' across grants"),
                            ));
                        }
                    }
                    for file in &cred.files {
                        let canon = canonicalize_guest_file_path(&file.path)?;
                        if !seen_files.insert(canon.clone()) {
                            return Err(ScbError::new(
                                ErrorCode::GrantConflict,
                                format!("colliding guest file path '{canon}' across grants"),
                            ));
                        }
                    }
                }
            }
            GrantMode::Inject => {
                collect_and_check_inject_claims(
                    &grant.grant_id,
                    &grant.profile,
                    |cid| grant.bindings.contains_key(cid),
                    &mut inject_claims,
                )?;
            }
        }
    }

    // Cross-grant placeholder/secret distinctness (ADM-25, ADM-36) — never leaks secret bytes.
    check_placeholder_secret_distinctness(&batch_placeholders, &batch_secrets)?;

    Ok(())
}

/// Shared batch conflict validation for authoring grants (before secret resolution).
pub(crate) fn validate_authoring_batch_conflicts(
    grants: &[crate::authoring::AuthoringGrant],
) -> Result<(), ScbError> {
    let mut seen_grant_ids = BTreeSet::new();
    let mut seen_placeholders = BTreeSet::new();
    let mut seen_env = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    let mut inject_claims: Vec<InjectSlotClaim> = Vec::new();
    let mut batch_placeholders: Vec<&str> = Vec::new();
    let mut batch_inline_secrets: Vec<&str> = Vec::new();

    for grant in grants {
        if !seen_grant_ids.insert(grant.grant_id.as_str()) {
            return Err(ScbError::new(
                ErrorCode::GrantConflict,
                format!("duplicate grant_id '{}'", grant.grant_id),
            ));
        }

        for binding in grant.bindings.values() {
            if let Some(ph) = binding.placeholder.as_deref() {
                if !seen_placeholders.insert(ph) {
                    return Err(ScbError::new(
                        ErrorCode::GrantConflict,
                        "duplicate placeholder across grants",
                    ));
                }
                batch_placeholders.push(ph);
            }
            if let crate::authoring::SecretRef::Inline(sec) = &binding.secret {
                batch_inline_secrets.push(sec.expose());
            }
        }

        match grant.mode {
            GrantMode::Placeholder => {
                for cred in &grant.profile.credentials {
                    if !grant.bindings.contains_key(&cred.id) {
                        continue;
                    }
                    for env_name in &cred.env {
                        if !seen_env.insert(env_name.as_str()) {
                            return Err(ScbError::new(
                                ErrorCode::GrantConflict,
                                format!("colliding env var '{env_name}' across grants"),
                            ));
                        }
                    }
                    for file in &cred.files {
                        let canon = canonicalize_guest_file_path(&file.path)?;
                        if !seen_files.insert(canon.clone()) {
                            return Err(ScbError::new(
                                ErrorCode::GrantConflict,
                                format!("colliding guest file path '{canon}' across grants"),
                            ));
                        }
                    }
                }
            }
            GrantMode::Inject => {
                collect_and_check_inject_claims(
                    &grant.grant_id,
                    &grant.profile,
                    |cid| grant.bindings.contains_key(cid),
                    &mut inject_claims,
                )?;
            }
        }
    }

    check_placeholder_secret_distinctness(&batch_placeholders, &batch_inline_secrets)?;
    Ok(())
}

/// Validates intra-grant conflicts (colliding env vars, canonicalized file paths, or
/// overlapping inject claims across distinct credentials of the same grant).
pub(crate) fn validate_intra_grant_conflicts<F>(
    grant_id: &str,
    mode: GrantMode,
    profile: &Profile,
    is_bound: F,
) -> Result<(), ScbError>
where
    F: Fn(&str) -> bool,
{
    match mode {
        GrantMode::Placeholder => {
            let mut seen_env = BTreeSet::new();
            let mut seen_files = BTreeSet::new();
            for cred in &profile.credentials {
                if !is_bound(&cred.id) {
                    continue;
                }
                for env_name in &cred.env {
                    if !seen_env.insert(env_name.as_str()) {
                        return Err(ScbError::new(
                            ErrorCode::GrantConflict,
                            format!(
                                "colliding env var '{env_name}' across credentials in grant '{grant_id}'"
                            ),
                        ));
                    }
                }
                for file in &cred.files {
                    let canon = canonicalize_guest_file_path(&file.path)?;
                    if !seen_files.insert(canon.clone()) {
                        return Err(ScbError::new(
                            ErrorCode::GrantConflict,
                            format!(
                                "colliding guest file path '{canon}' across credentials in grant '{grant_id}'"
                            ),
                        ));
                    }
                }
            }
        }
        GrantMode::Inject => {
            let mut claims = Vec::new();
            collect_and_check_inject_claims(grant_id, profile, is_bound, &mut claims)?;
        }
    }
    Ok(())
}

struct InjectSlotClaim {
    grant_id: String,
    cred_id: String,
    host: String,
    port: u16,
    slot: String,
    methods: Option<BTreeSet<String>>,
}

fn collect_and_check_inject_claims<F>(
    grant_id: &str,
    profile: &Profile,
    is_bound: F,
    claims: &mut Vec<InjectSlotClaim>,
) -> Result<(), ScbError>
where
    F: Fn(&str) -> bool,
{
    for ep in &profile.endpoints {
        let allowed_creds: Option<BTreeSet<&str>> = ep
            .credentials
            .as_ref()
            .map(|c| c.iter().map(String::as_str).collect());
        let methods = endpoint_allow_methods(&ep.rules);

        for cred in &profile.credentials {
            if !is_bound(&cred.id) {
                continue;
            }
            if let Some(ref set) = allowed_creds {
                if !set.contains(cred.id.as_str()) {
                    continue;
                }
            }
            for placement in &cred.placements {
                let Some(slot) = inject_placement_slot_key(placement) else {
                    continue;
                };
                for existing in claims.iter() {
                    if existing.grant_id == grant_id && existing.cred_id == cred.id {
                        continue;
                    }
                    if existing.port == ep.port
                        && existing.slot == slot
                        && host_patterns_overlap(&existing.host, &ep.host)
                        && method_sets_overlap(existing.methods.as_ref(), methods.as_ref())
                    {
                        return Err(ScbError::new(
                            ErrorCode::GrantConflict,
                            format!(
                                "overlapping inject binding for slot '{slot}' on '{}:{}' ('{}') and '{}:{}' ('{grant_id}')",
                                existing.host, existing.port, existing.grant_id, ep.host, ep.port
                            ),
                        ));
                    }
                }
                claims.push(InjectSlotClaim {
                    grant_id: grant_id.to_owned(),
                    cred_id: cred.id.clone(),
                    host: ep.host.clone(),
                    port: ep.port,
                    slot,
                    methods: methods.clone(),
                });
            }
        }
    }
    Ok(())
}

fn inject_placement_slot_key(placement: &Placement) -> Option<String> {
    match placement.kind {
        PlacementKind::Authorization => Some("header:authorization".to_owned()),
        PlacementKind::Header => placement
            .name
            .as_deref()
            .map(|name| format!("header:{}", name.to_ascii_lowercase())),
        PlacementKind::Query => placement
            .param
            .as_deref()
            .map(|param| format!("query:{param}")),
        PlacementKind::AuthorizationBasicPassword
        | PlacementKind::AuthorizationBasicUsername
        | PlacementKind::PathTemplate
        | PlacementKind::AwsSigV4 => None,
    }
}

fn endpoint_allow_methods(rules: &[Rule]) -> Option<BTreeSet<String>> {
    let allow_rules: Vec<&Rule> = rules
        .iter()
        .filter(|r| r.action == RuleAction::Allow)
        .collect();
    if allow_rules.is_empty() {
        return None;
    }
    let mut set = BTreeSet::new();
    for rule in allow_rules {
        let Some(methods) = &rule.methods else {
            return None;
        };
        for m in methods {
            set.insert(m.clone());
        }
    }
    Some(set)
}

fn method_sets_overlap(a: Option<&BTreeSet<String>>, b: Option<&BTreeSet<String>>) -> bool {
    match (a, b) {
        (None, _) | (_, None) => true,
        (Some(sa), Some(sb)) => sa.iter().any(|m| sb.contains(m)),
    }
}

/// Rejects any placeholder that equals, is a substring of, or wraps/contains any secret
/// (§3.2.1, §5.1, ADM-25, ADM-36), without ever echoing secret material in diagnostics.
pub(crate) fn check_placeholder_secret_distinctness(
    placeholders: &[&str],
    secrets: &[&str],
) -> Result<(), ScbError> {
    for &ph in placeholders {
        for &sec in secrets {
            if ph == sec || sec.contains(ph) || ph.contains(sec) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "placeholder must be strictly distinct from and must not overlap any bound secret",
                ));
            }
        }
    }
    Ok(())
}

/// Computes effective capabilities for `(profile, mode)` and fails with
/// [`ErrorCode::Unsupported`] if any required capability is unsupported.
pub(crate) fn check_supported_capabilities(
    profile: &Profile,
    mode: GrantMode,
) -> Result<Vec<Capability>, ScbError> {
    let effective = collect_capabilities(&[], profile, mode);
    let missing: Vec<String> = effective
        .iter()
        .filter(|cap| !cap.is_supported())
        .map(|cap| cap.as_str().to_owned())
        .collect();
    if !missing.is_empty() {
        return Err(ScbError::unsupported(
            missing.clone(),
            format!("missing required capabilities: {}", missing.join(", ")),
        ));
    }
    Ok(effective)
}

/// Validates an already-constructed [`Profile`] (used by [`GrantSet::admit`] and authoring).
#[allow(clippy::too_many_lines)]
pub(crate) fn validate_profile_struct(profile: &Profile, mode: GrantMode) -> Result<(), ScbError> {
    if profile.spec_version != SPEC_VERSION {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!(
                "unsupported profile spec_version '{}'",
                profile.spec_version
            ),
        ));
    }
    if !is_valid_profile_id(&profile.id) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid profile id '{}'", profile.id),
        ));
    }
    if profile.credentials.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "profile.credentials must not be empty",
        ));
    }
    let mut cred_ids = BTreeSet::new();
    for cred in &profile.credentials {
        if !is_valid_identifier(&cred.id) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("invalid credential id '{}'", cred.id),
            ));
        }
        if !cred_ids.insert(cred.id.as_str()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("duplicate credential id '{}' in profile", cred.id),
            ));
        }
        if let Some(pfx) = cred.placeholder_prefix.as_deref() {
            if !is_valid_placeholder_prefix(pfx) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid placeholder_prefix '{pfx}'"),
                ));
            }
        }
        if cred.placements.is_empty() {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("credential '{}' placements must not be empty", cred.id),
            ));
        }
        let mut seen_p = BTreeSet::new();
        for p in &cred.placements {
            validate_placement_struct(p)?;
            if !seen_p.insert(canonical_placement_key(p)) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("credential '{}' declares duplicate placement", cred.id),
                ));
            }
        }
        if mode == GrantMode::Inject
            && (cred.placements.len() != 1
                || !matches!(
                    cred.placements[0].kind,
                    PlacementKind::Authorization | PlacementKind::Header | PlacementKind::Query
                ))
        {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!(
                    "inject grant credential '{}' must declare exactly one authorization/header/query placement",
                    cred.id
                ),
            ));
        }
        let mut seen_env = BTreeSet::new();
        for name in &cred.env {
            if !is_valid_env_name(name) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid env var name '{name}'"),
                ));
            }
            if !seen_env.insert(name.as_str()) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("duplicate env var '{name}' in credential '{}'", cred.id),
                ));
            }
        }
        for file in &cred.files {
            let _ = canonicalize_guest_file_path(&file.path)?;
            if let Some(m) = file.mode {
                if m > 0o777 {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        "file.mode integer must be in 0..=511",
                    ));
                }
            }
        }
    }

    if profile.endpoints.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "profile.endpoints must not be empty",
        ));
    }
    for ep in &profile.endpoints {
        if !is_valid_host_pattern(&ep.host) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("invalid endpoint host '{}'", ep.host),
            ));
        }
        if ep.port == 0 {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "endpoint.port must be in 1..=65535",
            ));
        }
        if let Some(ep_creds) = &ep.credentials {
            if ep_creds.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "endpoint.credentials must not be empty",
                ));
            }
            for cid in ep_creds {
                if !cred_ids.contains(cid.as_str()) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("endpoint.credentials references unknown credential '{cid}'"),
                    ));
                }
            }
        }
        for rule in &ep.rules {
            if let Some(methods) = &rule.methods {
                if methods.is_empty() {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        "rule.methods must not be empty",
                    ));
                }
                for m in methods {
                    if !is_valid_uppercase_http_method(m) {
                        return Err(ScbError::new(
                            ErrorCode::InvalidGrant,
                            format!("invalid HTTP method '{m}' (must be uppercase)"),
                        ));
                    }
                }
            }
            if rule.paths.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "rule.paths must not be empty",
                ));
            }
            for p in &rule.paths {
                if !is_valid_path_glob(p) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("invalid rule path pattern '{p}'"),
                    ));
                }
            }
        }
    }

    // §4.2.3: Same-profile overlapping (host, port) endpoints sharing any authorized credential.
    check_same_profile_endpoint_overlaps(profile)?;
    Ok(())
}

/// Enforces SCB v0.1 §4.2.3: no two endpoints within a single profile may overlap on
/// `(host, port)` while authorizing any common credential (`ADM-39..42`).
pub(crate) fn check_same_profile_endpoint_overlaps(profile: &Profile) -> Result<(), ScbError> {
    let all_creds: BTreeSet<&str> = profile.credentials.iter().map(|c| c.id.as_str()).collect();
    for i in 0..profile.endpoints.len() {
        let ep_a = &profile.endpoints[i];
        let creds_a: BTreeSet<&str> = match &ep_a.credentials {
            Some(list) => list.iter().map(String::as_str).collect(),
            None => all_creds.clone(),
        };
        for ep_b in &profile.endpoints[i + 1..] {
            if !ep_a.overlaps(ep_b) {
                continue;
            }
            let creds_b: BTreeSet<&str> = match &ep_b.credentials {
                Some(list) => list.iter().map(String::as_str).collect(),
                None => all_creds.clone(),
            };
            if let Some(shared) = creds_a.intersection(&creds_b).next() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!(
                        "profile '{}' declares overlapping endpoints '{}:{}' and '{}:{}' sharing credential '{shared}' (§4.2.3)",
                        profile.id, ep_a.host, ep_a.port, ep_b.host, ep_b.port
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn parse_profile(raw: &Value, mode: GrantMode) -> Result<Profile, ScbError> {
    let obj = expect_object(raw, "profile")?;
    reject_unknown_keys(
        obj,
        "profile",
        &[
            "spec_version",
            "id",
            "display_name",
            "description",
            "credentials",
            "endpoints",
        ],
    )?;
    for meta_field in ["display_name", "description"] {
        if let Some(val) = obj.get(meta_field) {
            if !val.is_string() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("profile.{meta_field} must be string"),
                ));
            }
        }
    }

    let spec_version = require_non_empty_string(obj, "spec_version", "profile")?;
    if spec_version != SPEC_VERSION {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("unsupported profile spec_version '{spec_version}'"),
        ));
    }

    let id = require_non_empty_string(obj, "id", "profile")?;
    if !is_valid_profile_id(&id) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid profile id '{id}'"),
        ));
    }

    let creds_val = obj
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ScbError::new(ErrorCode::InvalidGrant, "profile.credentials must be array")
        })?;
    if creds_val.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "profile.credentials must not be empty",
        ));
    }

    let mut credentials = Vec::with_capacity(creds_val.len());
    let mut cred_ids = BTreeSet::new();
    for item in creds_val {
        let cred = parse_credential(item, mode)?;
        if !cred_ids.insert(cred.id.clone()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("duplicate credential id '{}' in profile", cred.id),
            ));
        }
        credentials.push(cred);
    }

    let endpoints_val = obj
        .get("endpoints")
        .and_then(Value::as_array)
        .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "profile.endpoints must be array"))?;
    if endpoints_val.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "profile.endpoints must not be empty",
        ));
    }

    let mut endpoints = Vec::with_capacity(endpoints_val.len());
    let cred_ids: BTreeSet<&str> = credentials.iter().map(|c| c.id.as_str()).collect();
    for item in endpoints_val {
        let ep = parse_endpoint(item)?;
        if let Some(ep_creds) = &ep.credentials {
            for cid in ep_creds {
                if !cred_ids.contains(cid.as_str()) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("endpoint.credentials references unknown credential '{cid}'"),
                    ));
                }
            }
        }
        endpoints.push(ep);
    }

    let profile = Profile {
        spec_version,
        id,
        credentials,
        endpoints,
    };
    check_same_profile_endpoint_overlaps(&profile)?;
    Ok(profile)
}

#[allow(clippy::too_many_lines)]
fn parse_credential(raw: &Value, mode: GrantMode) -> Result<CredentialDef, ScbError> {
    let obj = expect_object(raw, "credential")?;
    reject_unknown_keys(
        obj,
        "credential",
        &[
            "id",
            "required",
            "placeholder_prefix",
            "placements",
            "env",
            "files",
        ],
    )?;

    let id = require_non_empty_string(obj, "id", "credential")?;
    if !is_valid_identifier(&id) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid credential id '{id}'"),
        ));
    }

    let required = match obj.get("required") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "credential.required must be boolean",
            ));
        }
    };

    let placeholder_prefix = match obj.get("placeholder_prefix") {
        None => None,
        Some(Value::String(pfx)) => {
            if !is_valid_placeholder_prefix(pfx) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid placeholder_prefix '{pfx}'"),
                ));
            }
            Some(pfx.clone())
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "placeholder_prefix must be a string",
            ));
        }
    };

    let placements_val = obj
        .get("placements")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ScbError::new(
                ErrorCode::InvalidGrant,
                format!("credential '{id}' placements must be array"),
            )
        })?;
    if placements_val.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("credential '{id}' placements must not be empty"),
        ));
    }
    let mut placements = Vec::with_capacity(placements_val.len());
    let mut seen_placement_keys = BTreeSet::new();
    for item in placements_val {
        let p = parse_placement(item)?;
        if !seen_placement_keys.insert(canonical_placement_key(&p)) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("credential '{id}' declares duplicate placement"),
            ));
        }
        placements.push(p);
    }

    if mode == GrantMode::Inject
        && (placements.len() != 1
            || !matches!(
                placements[0].kind,
                PlacementKind::Authorization | PlacementKind::Header | PlacementKind::Query
            ))
    {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!(
                "inject grant credential '{id}' must declare exactly one authorization/header/query placement"
            ),
        ));
    }

    let mut env = Vec::new();
    if let Some(env_val) = obj.get("env") {
        let arr = env_val.as_array().ok_or_else(|| {
            ScbError::new(ErrorCode::InvalidGrant, "credential.env must be array")
        })?;
        if arr.is_empty() {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "credential.env must not be empty",
            ));
        }
        let mut seen_env = BTreeSet::new();
        for entry in arr {
            let name = entry.as_str().ok_or_else(|| {
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    "credential.env entries must be POSIX environment variable strings",
                )
            })?;
            if !is_valid_env_name(name) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid env var name '{name}'"),
                ));
            }
            if !seen_env.insert(name) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("duplicate env var '{name}' in credential '{id}'"),
                ));
            }
            env.push(name.to_owned());
        }
    }

    let mut files = Vec::new();
    if let Some(files_val) = obj.get("files") {
        let arr = files_val.as_array().ok_or_else(|| {
            ScbError::new(ErrorCode::InvalidGrant, "credential.files must be array")
        })?;
        for entry in arr {
            files.push(parse_file_template(entry)?);
        }
    }

    Ok(CredentialDef {
        id,
        required,
        placeholder_prefix,
        placements,
        env,
        files,
    })
}

fn parse_file_template(raw: &Value) -> Result<FileTemplate, ScbError> {
    let obj = expect_object(raw, "file")?;
    reject_unknown_keys(obj, "file", &["path", "content", "mode"])?;
    let path = require_non_empty_string(obj, "path", "file")?;
    let _ = canonicalize_guest_file_path(&path)?;
    let content = match obj.get("content") {
        Some(Value::String(s)) => s.clone(),
        _ => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "file.content must be string",
            ));
        }
    };
    let mode = match obj.get("mode") {
        None => None,
        Some(Value::Number(num)) => {
            let Some(m) = num.as_u64() else {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "file.mode must be a non-negative integer in 0..=511",
                ));
            };
            if m > 0o777 {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "file.mode integer must be in 0..=511",
                ));
            }
            Some(u16::try_from(m).unwrap_or(0o600))
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "file.mode must be an integer in 0..=511 (SCB §4.2.2)",
            ));
        }
    };
    Ok(FileTemplate {
        path,
        content,
        mode,
    })
}

/// Validates and canonicalizes a guest file path for collision detection (SCB §4.2.2, `ADM-37`).
///
/// Rejects empty paths, NUL or control bytes, backslashes, trailing `/`, and `.` or `..`
/// segments, and collapses repeated `/` separators so `/root/.npmrc` and `/root///.npmrc`
/// canonicalize to the same path.
///
/// # Errors
/// Returns [`ErrorCode::InvalidGrant`] if the path is invalid.
pub fn canonicalize_guest_file_path(path: &str) -> Result<String, ScbError> {
    if path.is_empty()
        || contains_ctl(path)
        || path.contains('\0')
        || path.contains('\\')
        || path.ends_with('/')
    {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "file.path must be non-empty without NUL, control bytes, backslashes, or trailing '/'",
        ));
    }
    let absolute = path.starts_with('/');
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "file.path must not contain '.' or '..' traversal segments",
            ));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "file.path must contain at least one path segment",
        ));
    }
    let joined = parts.join("/");
    if absolute {
        Ok(format!("/{joined}"))
    } else {
        Ok(joined)
    }
}

fn empty_placement(kind: PlacementKind) -> Placement {
    Placement {
        kind,
        scheme: None,
        name: None,
        prefix: None,
        param: None,
        pattern: None,
        service: None,
        region: None,
    }
}

fn parse_placement(raw: &Value) -> Result<Placement, ScbError> {
    let obj = expect_object(raw, "placement")?;
    let kind_str = require_non_empty_string(obj, "kind", "placement")?;

    let placement = match kind_str.as_str() {
        "authorization" => parse_authorization_placement(obj)?,
        "authorization_basic_password" => {
            reject_unknown_keys(obj, "placement", &["kind"])?;
            empty_placement(PlacementKind::AuthorizationBasicPassword)
        }
        "authorization_basic_username" => {
            reject_unknown_keys(obj, "placement", &["kind"])?;
            empty_placement(PlacementKind::AuthorizationBasicUsername)
        }
        "header" => parse_header_placement(obj)?,
        "query" => parse_query_placement(obj)?,
        "path_template" => {
            reject_unknown_keys(obj, "placement", &["kind", "pattern"])?;
            let pattern = require_non_empty_string(obj, "pattern", "placement")?;
            let mut p = empty_placement(PlacementKind::PathTemplate);
            p.pattern = Some(pattern);
            p
        }
        "aws_sigv4" => {
            reject_unknown_keys(obj, "placement", &["kind", "service", "region"])?;
            let service = require_non_empty_string(obj, "service", "placement")?;
            let region = require_non_empty_string(obj, "region", "placement")?;
            let mut p = empty_placement(PlacementKind::AwsSigV4);
            p.service = Some(service);
            p.region = Some(region);
            p
        }
        other => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("unsupported placement kind '{other}'"),
            ));
        }
    };
    validate_placement_struct(&placement)?;
    Ok(placement)
}

#[allow(clippy::too_many_lines)]
fn validate_placement_struct(p: &Placement) -> Result<(), ScbError> {
    match p.kind {
        PlacementKind::Authorization => {
            let scheme = p.scheme.as_deref().ok_or_else(|| {
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    "authorization placement missing scheme",
                )
            })?;
            let lower = scheme.to_ascii_lowercase();
            if !is_valid_token(&lower) || lower == "basic" || lower == "aws4-hmac-sha256" {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid authorization scheme '{scheme}'"),
                ));
            }
        }
        PlacementKind::AuthorizationBasicPassword | PlacementKind::AuthorizationBasicUsername => {}
        PlacementKind::Header => {
            let name = p.name.as_deref().ok_or_else(|| {
                ScbError::new(ErrorCode::InvalidGrant, "header placement missing name")
            })?;
            if name.len() > HEADER_NAME_MAX_LEN || name.starts_with(':') || !is_valid_token(name) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid header name '{name}'"),
                ));
            }
            let lower = name.to_ascii_lowercase();
            if FORBIDDEN_HEADER_TARGETS.contains(&lower.as_str()) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("header placement cannot target reserved header '{name}'"),
                ));
            }
            if let Some(pfx) = p.prefix.as_deref() {
                if pfx.len() > HEADER_VALUE_MAX_LEN
                    || contains_ctl(pfx)
                    || pfx.bytes().any(|b| b >= 0x80)
                {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        "header placement prefix exceeds limits or contains non-ASCII/control bytes",
                    ));
                }
            }
        }
        PlacementKind::Query => {
            let param = p.param.as_deref().ok_or_else(|| {
                ScbError::new(ErrorCode::InvalidGrant, "query placement missing param")
            })?;
            if param.is_empty()
                || param.len() > 128
                || param.bytes().any(|b| {
                    !(0x21..=0x7e).contains(&b) || matches!(b, b'&' | b'=' | b'?' | b'#' | b'%')
                })
            {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid query param '{param}'"),
                ));
            }
        }
        PlacementKind::PathTemplate => {
            let pattern = p.pattern.as_deref().ok_or_else(|| {
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    "path_template placement missing pattern",
                )
            })?;
            validate_path_template_pattern(pattern)?;
        }
        PlacementKind::AwsSigV4 => {
            let service = p.service.as_deref().ok_or_else(|| {
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    "aws_sigv4 placement missing service",
                )
            })?;
            let region = p.region.as_deref().ok_or_else(|| {
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    "aws_sigv4 placement missing region",
                )
            })?;
            if !is_valid_aws_service(service) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "aws_sigv4 placement service must be a valid lowercase AWS service identifier",
                ));
            }
            if region != "*" && !is_valid_aws_service(region) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "aws_sigv4 placement region must be a valid lowercase AWS region identifier or '*'",
                ));
            }
        }
    }
    Ok(())
}

fn validate_path_template_pattern(pattern: &str) -> Result<(), ScbError> {
    const TOKEN: &str = "{credential}";
    let Some(first) = pattern.find(TOKEN) else {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "path_template pattern must contain '{credential}'",
        ));
    };
    if pattern[first + TOKEN.len()..].contains(TOKEN) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "path_template pattern must contain exactly one '{credential}' token",
        ));
    }
    if !pattern.starts_with('/') {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "path_template pattern must start with '/'",
        ));
    }
    for seg in pattern[1..].split('/') {
        if seg == "." || seg == ".." {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "path_template pattern must not contain '.' or '..' segments",
            ));
        }
        if seg.contains(TOKEN) && seg.contains('*') {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "path_template '{credential}' segment must not contain '*' wildcards",
            ));
        }
    }
    let substituted = pattern.replacen(TOKEN, "credential", 1);
    if !is_valid_path_glob(&substituted) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "path_template pattern has invalid path-glob syntax",
        ));
    }
    Ok(())
}

fn is_valid_aws_service(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Canonical deduplication/comparison key for a [`Placement`].
pub(crate) fn canonical_placement_key(p: &Placement) -> String {
    match p.kind {
        PlacementKind::Authorization => {
            format!(
                "authorization:{}",
                p.scheme.as_deref().unwrap_or_default().to_ascii_lowercase()
            )
        }
        PlacementKind::AuthorizationBasicPassword => "authorization_basic_password".to_owned(),
        PlacementKind::AuthorizationBasicUsername => "authorization_basic_username".to_owned(),
        PlacementKind::Header => format!(
            "header:{}:{}",
            p.name.as_deref().unwrap_or_default().to_ascii_lowercase(),
            p.prefix.as_deref().unwrap_or_default()
        ),
        PlacementKind::Query => format!("query:{}", p.param.as_deref().unwrap_or_default()),
        PlacementKind::PathTemplate => {
            format!("path_template:{}", p.pattern.as_deref().unwrap_or_default())
        }
        PlacementKind::AwsSigV4 => format!(
            "aws_sigv4:{}:{}",
            p.service.as_deref().unwrap_or_default(),
            p.region.as_deref().unwrap_or_default()
        ),
    }
}

fn parse_authorization_placement(obj: &Map<String, Value>) -> Result<Placement, ScbError> {
    reject_unknown_keys(obj, "placement", &["kind", "scheme"])?;
    let scheme = require_non_empty_string(obj, "scheme", "placement")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if !is_valid_token(&scheme_lower)
        || scheme_lower == "basic"
        || scheme_lower == "aws4-hmac-sha256"
    {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid authorization scheme '{scheme}'"),
        ));
    }
    let mut p = empty_placement(PlacementKind::Authorization);
    p.scheme = Some(scheme_lower);
    Ok(p)
}

fn parse_header_placement(obj: &Map<String, Value>) -> Result<Placement, ScbError> {
    reject_unknown_keys(obj, "placement", &["kind", "name", "prefix"])?;
    let name = require_non_empty_string(obj, "name", "placement")?;
    let lower = name.to_ascii_lowercase();
    let prefix = match obj.get("prefix") {
        None => None,
        Some(Value::String(pfx)) => Some(pfx.clone()),
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "placement.prefix must be string",
            ));
        }
    };
    let mut p = empty_placement(PlacementKind::Header);
    p.name = Some(lower);
    p.prefix = prefix;
    Ok(p)
}

fn parse_query_placement(obj: &Map<String, Value>) -> Result<Placement, ScbError> {
    reject_unknown_keys(obj, "placement", &["kind", "param"])?;
    let param = require_non_empty_string(obj, "param", "placement")?;
    let mut p = empty_placement(PlacementKind::Query);
    p.param = Some(param);
    Ok(p)
}

fn parse_endpoint(raw: &Value) -> Result<Endpoint, ScbError> {
    let obj = expect_object(raw, "endpoint")?;
    reject_unknown_keys(obj, "endpoint", &["host", "port", "rules", "credentials"])?;

    let raw_host = require_non_empty_string(obj, "host", "endpoint")?;
    if !is_valid_host_pattern(&raw_host) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid endpoint host '{raw_host}'"),
        ));
    }
    let host = raw_host;

    let port = match obj.get("port") {
        None => 443,
        Some(Value::Number(num)) => {
            let Some(p) = num.as_u64() else {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "endpoint.port must be positive integer",
                ));
            };
            if p == 0 || p > u64::from(u16::MAX) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "endpoint.port must be in 1..=65535",
                ));
            }
            u16::try_from(p).unwrap_or(443)
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "endpoint.port must be integer",
            ));
        }
    };

    let credentials = match obj.get("credentials") {
        None => None,
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "endpoint.credentials must not be empty",
                ));
            }
            let mut ids = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    ScbError::new(
                        ErrorCode::InvalidGrant,
                        "endpoint.credentials entry must be string",
                    )
                })?;
                if !is_valid_identifier(s) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("invalid credential id '{s}' in endpoint.credentials"),
                    ));
                }
                ids.push(s.to_owned());
            }
            Some(ids)
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "endpoint.credentials must be non-empty array",
            ));
        }
    };

    let mut rules = Vec::new();
    if let Some(rules_val) = obj.get("rules") {
        let arr = rules_val.as_array().ok_or_else(|| {
            ScbError::new(ErrorCode::InvalidGrant, "endpoint.rules must be array")
        })?;
        for item in arr {
            rules.push(parse_rule(item)?);
        }
    }

    Ok(Endpoint {
        host,
        port,
        credentials,
        rules,
    })
}

fn parse_rule(raw: &Value) -> Result<Rule, ScbError> {
    let obj = expect_object(raw, "rule")?;
    reject_unknown_keys(obj, "rule", &["action", "methods", "paths"])?;

    let action = match obj.get("action") {
        None => RuleAction::Allow,
        Some(Value::String(s)) => match s.as_str() {
            "allow" => RuleAction::Allow,
            "deny" => RuleAction::Deny,
            other => {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("invalid rule action '{other}'"),
                ));
            }
        },
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "rule.action must be string",
            ));
        }
    };

    let methods = match obj.get("methods") {
        None => None,
        Some(Value::Array(methods_val)) => {
            if methods_val.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "rule.methods must not be empty",
                ));
            }
            let mut out = Vec::with_capacity(methods_val.len());
            for item in methods_val {
                let m = item.as_str().ok_or_else(|| {
                    ScbError::new(ErrorCode::InvalidGrant, "rule.methods entry must be string")
                })?;
                if !is_valid_uppercase_http_method(m) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("invalid HTTP method '{m}' (must be uppercase RFC 9110 method)"),
                    ));
                }
                out.push(m.to_owned());
            }
            Some(out)
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "rule.methods must be array",
            ));
        }
    };

    let paths = match obj.get("paths") {
        None => vec!["/**".to_owned()],
        Some(Value::Array(paths_val)) => {
            if paths_val.is_empty() {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "rule.paths must not be empty",
                ));
            }
            let mut out = Vec::with_capacity(paths_val.len());
            for item in paths_val {
                let p = item.as_str().ok_or_else(|| {
                    ScbError::new(ErrorCode::InvalidGrant, "rule.paths entry must be string")
                })?;
                if !is_valid_path_glob(p) {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("invalid rule path pattern '{p}'"),
                    ));
                }
                out.push(p.to_owned());
            }
            out
        }
        Some(_) => {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "rule.paths must be array",
            ));
        }
    };

    Ok(Rule {
        action,
        methods,
        paths,
    })
}

fn is_valid_uppercase_http_method(m: &str) -> bool {
    !m.is_empty()
        && m.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_valid_path_glob(p: &str) -> bool {
    if !p.starts_with('/')
        || contains_ctl(p)
        || p.contains('\\')
        || p.contains('?')
        || p.contains('#')
        || p.contains('%')
        || p.bytes().any(|b| b.is_ascii_whitespace() || b >= 0x80)
    {
        return false;
    }
    if p == "/" {
        return true;
    }
    let trimmed = &p[1..];
    let segments: Vec<&str> = trimmed.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        if seg.is_empty() {
            if !is_last {
                return false;
            }
            continue;
        }
        if *seg == "." || *seg == ".." {
            return false;
        }
        if seg.contains("**") && *seg != "**" {
            return false;
        }
    }
    true
}

fn parse_bindings(
    raw: &Value,
    profile: &Profile,
    mode: GrantMode,
) -> Result<BTreeMap<String, ResolvedBinding>, ScbError> {
    let obj = expect_object(raw, "bindings")?;
    let cred_ids: BTreeSet<&str> = profile.credentials.iter().map(|c| c.id.as_str()).collect();

    for key in obj.keys() {
        if !cred_ids.contains(key.as_str()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("binding '{key}' does not match any profile credential"),
            ));
        }
    }

    let mut out = BTreeMap::new();
    for cred in &profile.credentials {
        let expected_prefix = cred
            .placeholder_prefix
            .as_deref()
            .unwrap_or(DEFAULT_PLACEHOLDER_PREFIX);
        let Some(entry) = obj.get(&cred.id) else {
            if !cred.required {
                continue;
            }
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("missing binding for credential '{}'", cred.id),
            ));
        };
        let b_obj = expect_object(entry, "binding")?;
        reject_unknown_keys(b_obj, "binding", &["placeholder", "secret"])?;

        if mode == GrantMode::Inject && b_obj.contains_key("placeholder") {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                "inject grant binding must omit placeholder",
            ));
        }

        let placeholder = match mode {
            GrantMode::Placeholder => {
                let raw_ph = require_non_empty_string(b_obj, "placeholder", "binding")?;
                validate_placeholder(&raw_ph, expected_prefix)?;
                Some(Placeholder::from_validated(raw_ph))
            }
            GrantMode::Inject => None,
        };

        let secret_val = b_obj
            .get("secret")
            .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "binding missing secret"))?;
        let secret = parse_resolved_secret(secret_val)?;
        validate_secret_against_placements(cred, &secret)?;

        out.insert(
            cred.id.clone(),
            ResolvedBinding {
                placeholder,
                secret,
            },
        );
    }

    Ok(out)
}

pub(crate) fn validate_secret_against_placements(
    cred: &CredentialDef,
    secret: &ResolvedSecret,
) -> Result<(), ScbError> {
    let ResolvedSecret::Inline(val) = secret;
    let raw = val.expose();
    if raw.is_empty() || raw.len() > HEADER_VALUE_MAX_LEN || contains_ctl(raw) || raw.contains('\0')
    {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "secret value is empty, oversized, or contains NUL/control bytes",
        ));
    }
    for p in &cred.placements {
        match p.kind {
            PlacementKind::AuthorizationBasicUsername if raw.contains(':') => {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "secret bound to authorization_basic_username must not contain ':'",
                ));
            }
            PlacementKind::Header | PlacementKind::Authorization | PlacementKind::AwsSigV4
                if raw.bytes().any(|b| !(0x20..=0x7e).contains(&b)) =>
            {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "secret bound to header or aws_sigv4 placement must be printable ASCII",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_resolved_secret(raw: &Value) -> Result<ResolvedSecret, ScbError> {
    let obj = expect_object(raw, "secret")?;
    let kind = require_non_empty_string(obj, "kind", "secret")?;
    if kind != "inline" {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("resolved proxy grant cannot accept unresolved secret kind '{kind}'"),
        ));
    }
    reject_unknown_keys(obj, "secret", &["kind", "value"])?;
    let value = require_non_empty_string(obj, "value", "secret")?;
    if contains_ctl(&value) || value.contains('\0') || value.len() > HEADER_VALUE_MAX_LEN {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "secret value contains control bytes or exceeds max header value size",
        ));
    }
    Ok(ResolvedSecret::Inline(SecretValue::new(value)))
}

pub(crate) fn collect_capabilities(
    grant_declared: &[Capability],
    profile: &Profile,
    mode: GrantMode,
) -> Vec<Capability> {
    let mut set = BTreeSet::new();
    set.insert(Capability::Core);
    for cap in grant_declared {
        set.insert(cap.clone());
    }
    if mode == GrantMode::Inject {
        set.insert(Capability::Inject);
    }
    if profile.endpoints.iter().any(|ep| !ep.rules.is_empty()) {
        set.insert(Capability::L7Rules);
    }
    for cred in &profile.credentials {
        for p in &cred.placements {
            match p.kind {
                PlacementKind::AuthorizationBasicUsername => {
                    set.insert(Capability::BasicUsername);
                }
                PlacementKind::Query => {
                    set.insert(Capability::Query);
                }
                PlacementKind::PathTemplate => {
                    set.insert(Capability::PathTemplate);
                }
                PlacementKind::AwsSigV4 => {
                    set.insert(Capability::AwsSigV4);
                }
                PlacementKind::Authorization
                | PlacementKind::AuthorizationBasicPassword
                | PlacementKind::Header => {}
            }
        }
    }
    set.into_iter().collect()
}

pub(crate) fn validate_placeholder(ph: &str, expected_prefix: &str) -> Result<(), ScbError> {
    if ph.len() > PLACEHOLDER_MAX_LEN || !ph.starts_with(expected_prefix) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "placeholder does not match required prefix or length bounds",
        ));
    }
    let suffix = &ph[expected_prefix.len()..];
    if suffix.len() < 22 || suffix.len() > 128 {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "placeholder suffix must contain 22..=128 base64url characters",
        ));
    }
    if !suffix.bytes().all(is_placeholder_suffix_byte) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "placeholder suffix contains invalid characters",
        ));
    }
    Ok(())
}

pub(crate) fn expect_object<'a>(
    val: &'a Value,
    context: &str,
) -> Result<&'a Map<String, Value>, ScbError> {
    val.as_object()
        .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, format!("{context} must be object")))
}

/// Rejects any key not in `allowed` except SCB v0.1 `x-*` extension fields (`ADM-13`).
pub(crate) fn reject_unknown_keys(
    obj: &Map<String, Value>,
    context: &str,
    allowed: &[&str],
) -> Result<(), ScbError> {
    for key in obj.keys() {
        if key.starts_with("x-") {
            continue;
        }
        if !allowed.contains(&key.as_str()) {
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("unexpected field '{key}' in {context}"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn require_non_empty_string(
    obj: &Map<String, Value>,
    field: &str,
    context: &str,
) -> Result<String, ScbError> {
    let val = obj.get(field).and_then(Value::as_str).ok_or_else(|| {
        ScbError::new(
            ErrorCode::InvalidGrant,
            format!("{context}.{field} must be string"),
        )
    })?;
    if val.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("{context}.{field} must not be empty"),
        ));
    }
    Ok(val.to_owned())
}

pub(crate) fn is_valid_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphanumeric()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
            }
        })
}

pub(crate) fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphanumeric()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
            }
        })
}

pub(crate) fn is_valid_placeholder_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= 32
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

const fn is_placeholder_suffix_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
}

fn is_valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub(crate) fn contains_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn minimal_grant() -> Value {
        json!({
            "spec_version": "0.1",
            "grant_id": "gr-1",
            "expires_at": "2026-12-08T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "gh",
                "credentials": [
                    {
                        "id": "token",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }
                ],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "token": {
                    "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                    "secret": { "kind": "inline", "value": "secret-val" }
                }
            }
        })
    }

    #[test]
    fn accepts_valid_grant_and_x_hyphen_extensions_only() {
        let mut g = minimal_grant();
        g["x-debug-id"] = json!("ok");
        g["profile"]["x-note"] = json!(123);
        let parsed = parse_resolved_grant(&g).unwrap();
        assert_eq!(parsed.grant_id, "gr-1");
        assert!(parsed.effective_capabilities.contains(&Capability::Core));

        let mut g_underscore = minimal_grant();
        g_underscore["profile"]["x_note"] = json!(123);
        assert_eq!(
            parse_resolved_grant(&g_underscore).unwrap_err().code,
            ErrorCode::InvalidGrant
        );
    }

    #[test]
    fn rejects_unknown_fields_and_unresolved_ref() {
        let mut g = minimal_grant();
        g["unknown_field"] = json!(true);
        assert_eq!(
            parse_resolved_grant(&g).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g2 = minimal_grant();
        g2["bindings"]["token"]["secret"] = json!({ "kind": "ref", "uri": "op://Vault/Item/pw" });
        assert_eq!(
            parse_resolved_grant(&g2).unwrap_err().code,
            ErrorCode::InvalidGrant
        );
    }

    #[test]
    fn rejects_empty_expires_at_null_without_option_and_unsupported_capabilities() {
        let mut g = minimal_grant();
        g["expires_at"] = json!("");
        assert_eq!(
            parse_resolved_grant(&g).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_null = minimal_grant();
        g_null["expires_at"] = json!(null);
        assert_eq!(
            parse_resolved_grant(&g_null).unwrap_err().code,
            ErrorCode::InvalidGrant
        );
        assert!(parse_resolved_grant_with_options(
            &g_null,
            AdmissionOptions {
                allow_non_expiring: true
            }
        )
        .is_ok());

        let mut g2 = minimal_grant();
        g2["profile"]["credentials"][0]["placements"] =
            json!([{ "kind": "path_template", "pattern": "/bot{credential}/**" }]);
        let err = parse_resolved_grant(&g2).unwrap_err();
        assert_eq!(err.code, ErrorCode::Unsupported);
        assert_eq!(err.missing_capabilities, vec!["scb.path_template"]);
    }

    #[test]
    fn rejects_overlapping_inject_grants_with_conflict() {
        let g1 = json!({
            "spec_version": "0.1",
            "grant_id": "inj-1",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "inject",
            "profile": {
                "spec_version": "0.1",
                "id": "p1",
                "credentials": [{ "id": "k", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": { "k": { "secret": { "kind": "inline", "value": "s1" } } }
        });
        let g2 = json!({
            "spec_version": "0.1",
            "grant_id": "inj-2",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "inject",
            "profile": {
                "spec_version": "0.1",
                "id": "p2",
                "credentials": [{ "id": "k", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "*.example.test", "port": 443 }]
            },
            "bindings": { "k": { "secret": { "kind": "inline", "value": "s2" } } }
        });
        let err = parse_resolved_grants(&[g1, g2]).unwrap_err();
        assert_eq!(err.code, ErrorCode::GrantConflict);
    }

    #[test]
    fn enforces_scb_4_1_identifiers_prefixes_and_percent_free_path_globs() {
        let mut g_profile_dot = minimal_grant();
        g_profile_dot["profile"]["id"] = json!("acme.github.v1");
        assert!(parse_resolved_grant(&g_profile_dot).is_ok());

        let mut g_profile_long = minimal_grant();
        g_profile_long["profile"]["id"] = json!("a".repeat(65));
        assert_eq!(
            parse_resolved_grant(&g_profile_long).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_grant_dot = minimal_grant();
        g_grant_dot["grant_id"] = json!("gr.1");
        assert_eq!(
            parse_resolved_grant(&g_grant_dot).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_grant_long = minimal_grant();
        g_grant_long["grant_id"] = json!("g".repeat(65));
        assert_eq!(
            parse_resolved_grant(&g_grant_long).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_cred_dot = minimal_grant();
        g_cred_dot["profile"]["credentials"][0]["id"] = json!("tok.1");
        g_cred_dot["bindings"] = json!({
            "tok.1": g_cred_dot["bindings"]["token"].clone()
        });
        assert_eq!(
            parse_resolved_grant(&g_cred_dot).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        // Placeholder prefix: credential-only, 1..=32 [A-Za-z0-9_-], no dots.
        let mut g_pfx_profile = minimal_grant();
        g_pfx_profile["profile"]["placeholder_prefix"] = json!("scb_ph_");
        assert_eq!(
            parse_resolved_grant(&g_pfx_profile).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_pfx_dot = minimal_grant();
        g_pfx_dot["profile"]["credentials"][0]["placeholder_prefix"] = json!("scb.ph_");
        assert_eq!(
            parse_resolved_grant(&g_pfx_dot).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut g_pfx_long = minimal_grant();
        g_pfx_long["profile"]["credentials"][0]["placeholder_prefix"] = json!("p".repeat(33));
        assert_eq!(
            parse_resolved_grant(&g_pfx_long).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        // Rule path globs must reject percent-encoding.
        let mut g_pct = minimal_grant();
        g_pct["profile"]["endpoints"][0]["rules"] = json!([
            { "action": "allow", "paths": ["/v1/**"] },
            { "action": "deny", "paths": ["/v1/%61dmin"] }
        ]);
        assert_eq!(
            parse_resolved_grant(&g_pct).unwrap_err().code,
            ErrorCode::InvalidGrant
        );
    }
}
