//! Host-side Authoring Grant types, CSPRNG placeholder minting, `SecretSource`
//! resolution contracts, and secret-free guest artifact rendering.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::{SecureRandom as _, SystemRandom};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::{watch, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;

use crate::error::{ErrorCode, ScbError};
use crate::parse::{
    check_placeholder_secret_distinctness, check_supported_capabilities, contains_ctl,
    expect_object, is_valid_identifier, is_valid_placeholder_prefix, parse_grant_envelope,
    reject_unknown_keys, require_non_empty_string, validate_authoring_batch_conflicts,
    validate_intra_grant_conflicts, validate_placeholder, validate_profile_struct,
    validate_secret_against_placements, AdmissionOptions, GrantSet,
};
use crate::proxy::ScbProxy;
use crate::store::{Clock, SystemClock};
use crate::types::{
    GrantMode, Placeholder, Profile, ResolvedBinding, ResolvedGrant, ResolvedSecret, SecretValue,
    DEFAULT_PLACEHOLDER_PREFIX, HEADER_VALUE_MAX_LEN, SPEC_VERSION,
};

/// Secret input declared inside an [`AuthoringBinding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef {
    /// Ephemeral secret bytes supplied inline by the caller.
    Inline(SecretValue),
    /// External URI (`op://...`, `env://...`, etc.) resolved by a [`SecretSource`].
    Ref {
        /// Reference URI resolved strictly on the trusted host.
        uri: String,
    },
}

/// Binding entry inside an [`AuthoringGrant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoringBinding {
    /// Optional caller-supplied placeholder; when `None` in [`GrantMode::Placeholder`],
    /// the host mints one via [`mint_placeholder`].
    pub placeholder: Option<String>,
    /// Inline secret value or external [`SecretRef::Ref`] URI.
    pub secret: SecretRef,
}

/// Host-facing Authoring Grant prior to external reference resolution and
/// placeholder minting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoringGrant {
    /// Must equal [`SPEC_VERSION`] (`"0.1"`).
    pub spec_version: String,
    /// Unique identifier for this grant.
    pub grant_id: String,
    /// Presentation/injection mode.
    pub mode: GrantMode,
    /// Optional caller-requested upper bound on expiration (UTC).
    pub expires_at: Option<OffsetDateTime>,
    /// Profile governing endpoints, rules, placements, and guest templates.
    pub profile: Profile,
    /// Bindings keyed by `profile.credentials[].id`.
    pub bindings: BTreeMap<String, AuthoringBinding>,
}

/// Ephemeral secret bytes and optional source-imposed expiration returned by [`SecretSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSecretMaterial {
    /// Resolved secret material held in memory until zeroized on drop.
    pub value: SecretValue,
    /// Optional lease/token expiration enforced by the upstream secret provider.
    pub expires_at: Option<OffsetDateTime>,
}

/// Host-side resolver for external `secret.kind == "ref"` URIs (e.g. `env://`, `op://`).
pub trait SecretSource: Send + Sync {
    /// URI scheme handled by this source (lowercase, e.g. `"env"`, `"op"`).
    fn scheme(&self) -> &str;

    /// Resolves `uri` on the host into ephemeral [`ResolvedSecretMaterial`].
    fn resolve<'a>(
        &'a self,
        uri: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedSecretMaterial, ScbError>> + Send + 'a>>;
}

/// Registry mapping URI schemes to host [`SecretSource`] implementations and
/// resolving [`AuthoringGrant`]s into self-contained [`ResolvedGrant`]s.
#[derive(Default, Clone)]
pub struct SecretResolverRegistry {
    sources: HashMap<String, Arc<dyn SecretSource>>,
}

impl std::fmt::Debug for SecretResolverRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let schemes: Vec<&str> = self.sources.keys().map(String::as_str).collect();
        f.debug_struct("SecretResolverRegistry")
            .field("schemes", &schemes)
            .finish()
    }
}

impl SecretResolverRegistry {
    /// Creates an empty [`SecretResolverRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `source` under its lowercased [`SecretSource::scheme`].
    pub fn register(&mut self, source: Arc<dyn SecretSource>) {
        self.sources
            .insert(source.scheme().to_ascii_lowercase(), source);
    }

    /// Resolves all bindings in `grant` into an ephemeral [`ResolvedGrant`].
    ///
    /// When `existing_placeholders` carries a placeholder for a credential ID in
    /// [`GrantMode::Placeholder`], that placeholder is preserved in place so hot
    /// secret rotation keeps active HTTP keep-alive connections open.
    ///
    /// # Errors
    /// Returns [`ErrorCode::Unsupported`] if any capability is unsupported, or
    /// [`ErrorCode::InvalidGrant`] / source resolution errors if invalid or
    /// unresolvable.
    pub async fn resolve_grant(
        &self,
        grant: &AuthoringGrant,
        existing_placeholders: Option<&BTreeMap<String, Placeholder>>,
    ) -> Result<ResolvedGrant, ScbError> {
        let effective_capabilities = validate_authoring_grant(
            grant,
            AdmissionOptions {
                allow_non_expiring: true,
            },
        )?;

        let mut effective_expiry = grant.expires_at;
        let mut resolved_bindings = BTreeMap::new();

        for cred in &grant.profile.credentials {
            let Some(binding) = grant.bindings.get(&cred.id) else {
                if !cred.required {
                    continue;
                }
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!("missing binding for credential '{}'", cred.id),
                ));
            };
            let expected_prefix = cred
                .placeholder_prefix
                .as_deref()
                .unwrap_or(DEFAULT_PLACEHOLDER_PREFIX);

            let (secret_val, source_exp) = self.resolve_secret_ref(&binding.secret).await?;
            effective_expiry = min_expiry(effective_expiry, source_exp);

            let prev = existing_placeholders.and_then(|map| map.get(&cred.id));
            let placeholder = resolve_binding_placeholder(
                grant.mode,
                prev,
                binding.placeholder.as_deref(),
                expected_prefix,
            )?;

            let resolved_secret = ResolvedSecret::Inline(secret_val);
            validate_secret_against_placements(cred, &resolved_secret)?;

            resolved_bindings.insert(
                cred.id.clone(),
                ResolvedBinding {
                    placeholder,
                    secret: resolved_secret,
                },
            );
        }

        let placeholders: Vec<&str> = resolved_bindings
            .values()
            .filter_map(|b| b.placeholder.as_ref().map(Placeholder::as_str))
            .collect();
        let secrets: Vec<&str> = resolved_bindings
            .values()
            .map(|b| {
                let ResolvedSecret::Inline(s) = &b.secret;
                s.expose()
            })
            .collect();
        check_placeholder_secret_distinctness(&placeholders, &secrets)?;

        Ok(ResolvedGrant {
            spec_version: grant.spec_version.clone(),
            grant_id: grant.grant_id.clone(),
            mode: grant.mode,
            expires_at: effective_expiry,
            profile: grant.profile.clone(),
            bindings: resolved_bindings,
            effective_capabilities,
        })
    }

    async fn resolve_secret_ref(
        &self,
        secret_ref: &SecretRef,
    ) -> Result<(SecretValue, Option<OffsetDateTime>), ScbError> {
        match secret_ref {
            SecretRef::Inline(val) => {
                validate_resolved_secret_value(val)?;
                Ok((val.clone(), None))
            }
            SecretRef::Ref { uri } => {
                let (raw_scheme, _) = uri.split_once("://").ok_or_else(|| {
                    ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("secret ref URI missing 'scheme://' in '{uri}'"),
                    )
                })?;
                let scheme = raw_scheme.to_ascii_lowercase();
                let source = self.sources.get(&scheme).ok_or_else(|| {
                    ScbError::new(
                        ErrorCode::InvalidGrant,
                        format!("no SecretSource registered for scheme '{scheme}'"),
                    )
                })?;
                let mat = source.resolve(uri).await?;
                validate_resolved_secret_value(&mat.value)?;
                Ok((mat.value, mat.expires_at))
            }
        }
    }
}

fn validate_authoring_grant(
    grant: &AuthoringGrant,
    options: AdmissionOptions,
) -> Result<Vec<crate::types::Capability>, ScbError> {
    if grant.spec_version != SPEC_VERSION {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "unsupported spec_version in AuthoringGrant",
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

    let mut seen_phs = BTreeSet::new();
    let mut explicit_phs = Vec::new();
    let mut inline_secrets = Vec::new();
    for cred in &grant.profile.credentials {
        let Some(binding) = grant.bindings.get(&cred.id) else {
            if !cred.required {
                continue;
            }
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!("missing binding for credential '{}'", cred.id),
            ));
        };
        let expected_prefix = cred
            .placeholder_prefix
            .as_deref()
            .unwrap_or(DEFAULT_PLACEHOLDER_PREFIX);
        if let Some(ph) = binding.placeholder.as_deref() {
            if grant.mode == GrantMode::Inject {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "inject mode grant bindings cannot declare a placeholder",
                ));
            }
            validate_placeholder(ph, expected_prefix)?;
            if !seen_phs.insert(ph) {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "duplicate placeholder within grant",
                ));
            }
            explicit_phs.push(ph);
        }
        if let SecretRef::Inline(sec) = &binding.secret {
            validate_secret_against_placements(cred, &ResolvedSecret::Inline(sec.clone()))?;
            inline_secrets.push(sec.expose());
        }
    }
    check_placeholder_secret_distinctness(&explicit_phs, &inline_secrets)?;

    let effective_capabilities = check_supported_capabilities(&grant.profile, grant.mode)?;
    validate_intra_grant_conflicts(&grant.grant_id, grant.mode, &grant.profile, |cid| {
        grant.bindings.contains_key(cid)
    })?;

    Ok(effective_capabilities)
}

fn resolve_binding_placeholder(
    mode: GrantMode,
    prev: Option<&Placeholder>,
    explicit: Option<&str>,
    expected_prefix: &str,
) -> Result<Option<Placeholder>, ScbError> {
    match mode {
        GrantMode::Placeholder => {
            if let Some(prev) = prev {
                validate_placeholder(prev.as_str(), expected_prefix)?;
                Ok(Some(prev.clone()))
            } else if let Some(explicit) = explicit {
                validate_placeholder(explicit, expected_prefix)?;
                Ok(Some(Placeholder::from_validated(explicit.to_owned())))
            } else {
                Ok(Some(mint_placeholder(Some(expected_prefix))?))
            }
        }
        GrantMode::Inject => Ok(None),
    }
}

/// Guest-visible configuration file rendered strictly from placeholder strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedGuestFile {
    /// Destination path inside the sandbox.
    pub path: String,
    /// Rendered file content (never containing resolved secret material).
    pub content: String,
    /// Optional POSIX integer mode (`0..=511`, e.g. `384` for `0o600`).
    pub mode: Option<u16>,
}

/// Secret-free guest environment variables and templated files derived from a [`ResolvedGrant`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RenderedGuestEnv {
    /// Environment variables keyed by variable name carrying only opaque placeholders.
    pub env: BTreeMap<String, String>,
    /// Files expanded strictly with placeholder tokens.
    pub files: Vec<RenderedGuestFile>,
}

/// Mints an opaque CSPRNG placeholder carrying 144 bits of entropy using `ring`.
///
/// Prepends `prefix` (or [`DEFAULT_PLACEHOLDER_PREFIX`] when `None`) to a
/// 24-character `URL_SAFE_NO_PAD` Base64 string.
///
/// # Errors
/// Returns [`ErrorCode::InvalidGrant`] if `prefix` violates identifier bounds or
/// [`ErrorCode::UpstreamFailed`] if the host CSPRNG fails.
pub fn mint_placeholder(prefix: Option<&str>) -> Result<Placeholder, ScbError> {
    let effective = prefix.unwrap_or(DEFAULT_PLACEHOLDER_PREFIX);
    if !is_valid_placeholder_prefix(effective) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid placeholder prefix '{effective}'"),
        ));
    }

    let mut entropy = [0u8; 18];
    SystemRandom::new().fill(&mut entropy).map_err(|_| {
        ScbError::new(
            ErrorCode::UpstreamFailed,
            "failed to read CSPRNG entropy for placeholder minting",
        )
    })?;
    let suffix = URL_SAFE_NO_PAD.encode(entropy);
    Ok(Placeholder::from_validated(format!("{effective}{suffix}")))
}

/// Renders `credentials[].env[]` and `credentials[].files[]` using ONLY each
/// credential's [`Placeholder`], never inspecting or touching resolved secrets.
///
/// For [`GrantMode::Inject`] grants, profile `env` and `files` templates are
/// ignored per SCB v0.1 (`ADM-02`), returning an empty [`RenderedGuestEnv`].
///
/// # Errors
/// Returns [`ErrorCode::InvalidGrant`] if a bound placeholder-mode credential is
/// missing its placeholder, or [`ErrorCode::GrantConflict`] if two credentials
/// assign conflicting values to the same environment variable.
pub fn render_guest_artifacts(grant: &ResolvedGrant) -> Result<RenderedGuestEnv, ScbError> {
    if grant.mode == GrantMode::Inject {
        return Ok(RenderedGuestEnv::default());
    }

    let mut rendered = RenderedGuestEnv::default();

    for cred in &grant.profile.credentials {
        if cred.env.is_empty() && cred.files.is_empty() {
            continue;
        }
        let Some(binding) = grant.bindings.get(&cred.id) else {
            if !cred.required {
                continue;
            }
            return Err(ScbError::new(
                ErrorCode::InvalidGrant,
                format!(
                    "credential '{}' has guest env/files templates without a binding",
                    cred.id
                ),
            ));
        };
        let placeholder = binding
            .placeholder
            .as_ref()
            .map(Placeholder::as_str)
            .ok_or_else(|| {
                ScbError::new(
                    ErrorCode::InvalidGrant,
                    format!(
                        "credential '{}' has guest env/files templates without a placeholder",
                        cred.id
                    ),
                )
            })?;

        for env_name in &cred.env {
            if let Some(prev) = rendered
                .env
                .insert(env_name.clone(), placeholder.to_owned())
            {
                if prev != placeholder {
                    return Err(ScbError::new(
                        ErrorCode::GrantConflict,
                        format!("conflicting rendered env var '{env_name}'"),
                    ));
                }
            }
        }

        for file_tmpl in &cred.files {
            rendered.files.push(RenderedGuestFile {
                path: file_tmpl.path.clone(),
                content: file_tmpl.content.replace("{{placeholder}}", placeholder),
                mode: file_tmpl.mode,
            });
        }
    }

    Ok(rendered)
}

/// Parses and validates a batch of SCB v0.1 Authoring Grants atomically using
/// default [`AdmissionOptions`] (`allow_non_expiring: false`).
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`],
/// [`ErrorCode::GrantConflict`], or [`ErrorCode::InvalidGrant`].
pub fn parse_authoring_grants(raw_grants: &[Value]) -> Result<Vec<AuthoringGrant>, ScbError> {
    parse_authoring_grants_with_options(raw_grants, AdmissionOptions::default())
}

/// Parses and validates a batch of SCB v0.1 Authoring Grants atomically with
/// explicit [`AdmissionOptions`].
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`],
/// [`ErrorCode::GrantConflict`], or [`ErrorCode::InvalidGrant`].
pub fn parse_authoring_grants_with_options(
    raw_grants: &[Value],
    options: AdmissionOptions,
) -> Result<Vec<AuthoringGrant>, ScbError> {
    let mut parsed = Vec::with_capacity(raw_grants.len());
    for raw in raw_grants {
        parsed.push(parse_authoring_grant_with_options(raw, options)?);
    }
    validate_authoring_batch_conflicts(&parsed)?;
    Ok(parsed)
}

/// Parses and validates a single SCB v0.1 Authoring Grant JSON value using
/// default [`AdmissionOptions`] (`allow_non_expiring: false`).
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`], [`ErrorCode::GrantConflict`],
/// or [`ErrorCode::InvalidGrant`].
pub fn parse_authoring_grant(raw: &Value) -> Result<AuthoringGrant, ScbError> {
    parse_authoring_grant_with_options(raw, AdmissionOptions::default())
}

/// Parses and validates a single SCB v0.1 Authoring Grant JSON value with
/// explicit [`AdmissionOptions`].
///
/// # Errors
/// Returns [`ScbError`] with [`ErrorCode::Unsupported`], [`ErrorCode::GrantConflict`],
/// or [`ErrorCode::InvalidGrant`].
pub fn parse_authoring_grant_with_options(
    raw: &Value,
    options: AdmissionOptions,
) -> Result<AuthoringGrant, ScbError> {
    let env = parse_grant_envelope(raw, options)?;
    let bindings = parse_authoring_bindings(env.bindings_val, &env.profile, env.mode)?;
    let grant = AuthoringGrant {
        spec_version: env.spec_version,
        grant_id: env.grant_id,
        mode: env.mode,
        expires_at: env.expires_at,
        profile: env.profile,
        bindings,
    };
    validate_authoring_grant(&grant, options)?;
    Ok(grant)
}

fn parse_authoring_bindings(
    raw: &Value,
    profile: &Profile,
    mode: GrantMode,
) -> Result<BTreeMap<String, AuthoringBinding>, ScbError> {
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

        let placeholder = match b_obj.get("placeholder") {
            None => None,
            Some(Value::String(s)) => {
                if mode == GrantMode::Inject {
                    return Err(ScbError::new(
                        ErrorCode::InvalidGrant,
                        "inject mode grant bindings cannot declare a placeholder",
                    ));
                }
                validate_placeholder(s, expected_prefix)?;
                Some(s.clone())
            }
            Some(_) => {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "binding.placeholder must be string",
                ));
            }
        };

        let secret_val = b_obj
            .get("secret")
            .ok_or_else(|| ScbError::new(ErrorCode::InvalidGrant, "binding missing secret"))?;
        let secret = parse_authoring_secret(secret_val)?;
        if let SecretRef::Inline(sec) = &secret {
            validate_secret_against_placements(cred, &ResolvedSecret::Inline(sec.clone()))?;
        }

        out.insert(
            cred.id.clone(),
            AuthoringBinding {
                placeholder,
                secret,
            },
        );
    }

    Ok(out)
}

fn parse_authoring_secret(raw: &Value) -> Result<SecretRef, ScbError> {
    let obj = expect_object(raw, "secret")?;
    let kind = require_non_empty_string(obj, "kind", "secret")?;
    match kind.as_str() {
        "inline" => {
            reject_unknown_keys(obj, "secret", &["kind", "value"])?;
            let value = require_non_empty_string(obj, "value", "secret")?;
            if value.len() > HEADER_VALUE_MAX_LEN || contains_ctl(&value) || value.contains('\0') {
                return Err(ScbError::new(
                    ErrorCode::InvalidGrant,
                    "secret value contains control bytes or exceeds max header value size",
                ));
            }
            Ok(SecretRef::Inline(SecretValue::new(value)))
        }
        "ref" => {
            reject_unknown_keys(obj, "secret", &["kind", "uri"])?;
            let uri = require_non_empty_string(obj, "uri", "secret")?;
            validate_secret_ref_uri(&uri)?;
            Ok(SecretRef::Ref { uri })
        }
        other => Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("unsupported secret kind '{other}'"),
        )),
    }
}

fn validate_secret_ref_uri(uri: &str) -> Result<(), ScbError> {
    if uri.len() > 2048 || contains_ctl(uri) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "secret ref URI exceeds length limit or contains control bytes",
        ));
    }
    let (scheme, rest) = uri.split_once("://").ok_or_else(|| {
        ScbError::new(
            ErrorCode::InvalidGrant,
            format!("secret ref URI missing 'scheme://' in '{uri}'"),
        )
    })?;
    let mut scheme_bytes = scheme.bytes();
    let valid_scheme = scheme_bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && scheme_bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !valid_scheme || rest.is_empty() {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            format!("invalid secret ref URI '{uri}'"),
        ));
    }
    Ok(())
}

/// Configuration for [`GrantRefreshManager`].
#[derive(Clone)]
pub struct GrantRefreshConfig {
    /// How far ahead of `expires_at` to refresh `ref`-backed grants.
    /// Clamped to half the grant's remaining TTL when shorter.
    pub refresh_lead_time: time::Duration,
    /// Delay before retrying a failed refresh while the grant remains valid.
    pub retry_backoff: time::Duration,
    /// Maximum time the background task sleeps between deadline checks.
    pub poll_interval: std::time::Duration,
    /// Optional periodic refresh interval for `ref`-backed grants with no `expires_at`.
    pub periodic_refresh_interval: Option<std::time::Duration>,
    /// Clock used to compute refresh and expiration deadlines.
    pub clock: Arc<dyn Clock>,
}

impl Default for GrantRefreshConfig {
    fn default() -> Self {
        Self {
            refresh_lead_time: time::Duration::seconds(60),
            retry_backoff: time::Duration::seconds(5),
            poll_interval: std::time::Duration::from_secs(30),
            periodic_refresh_interval: None,
            clock: Arc::new(SystemClock),
        }
    }
}

impl fmt::Debug for GrantRefreshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantRefreshConfig")
            .field("refresh_lead_time", &self.refresh_lead_time)
            .field("retry_backoff", &self.retry_backoff)
            .field("poll_interval", &self.poll_interval)
            .field("periodic_refresh_interval", &self.periodic_refresh_interval)
            .finish_non_exhaustive()
    }
}

/// Result summary of one [`GrantRefreshManager::refresh_due_now`] pass.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefreshReport {
    /// Grant IDs successfully refreshed and installed into [`ScbProxy`].
    pub refreshed_grant_ids: Vec<String>,
    /// Grant IDs whose refresh failed (previous grant retained until expiry).
    pub failed_grant_ids: Vec<String>,
}

/// Output of [`GrantRefreshManager::prepare_grants`], holding an admitted [`GrantSet`]
/// ready to inspect/render before committing into [`ScbProxy`].
#[derive(Clone)]
pub struct PreparedGrants {
    admitted: GrantSet,
    entries: Vec<(String, TrackedGrant)>,
}

impl fmt::Debug for PreparedGrants {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedGrants")
            .field("count", &self.admitted.len())
            .finish_non_exhaustive()
    }
}

impl PreparedGrants {
    /// Returns the admitted resolved grants in this prepared batch.
    #[must_use]
    pub fn resolved(&self) -> &[ResolvedGrant] {
        self.admitted.grants()
    }
}

#[derive(Clone)]
struct TrackedGrant {
    generation: u64,
    store_revision: u64,
    authoring: AuthoringGrant,
    resolved: ResolvedGrant,
    placeholders: BTreeMap<String, Placeholder>,
    has_ref_binding: bool,
    next_refresh_at: Option<OffsetDateTime>,
}

struct RefreshState {
    next_generation: u64,
    grants: BTreeMap<String, TrackedGrant>,
    shut_down: bool,
}

struct RefreshInner {
    proxy: ScbProxy,
    registry: Arc<SecretResolverRegistry>,
    config: GrantRefreshConfig,
    state: AsyncMutex<RefreshState>,
    wakeup: Notify,
}

struct TaskGuard {
    shutdown_tx: watch::Sender<bool>,
    wakeup: Arc<Notify>,
    handle: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.wakeup.notify_one();
    }
}

/// Background Tokio task manager refreshing `ref`-backed [`AuthoringGrant`]s
/// ahead of `expires_at` while preserving existing placeholders via
/// [`SecretResolverRegistry::resolve_grant`] and [`ScbProxy::merge_refreshed_grants`].
#[derive(Clone)]
pub struct GrantRefreshManager {
    inner: Arc<RefreshInner>,
    guard: Arc<TaskGuard>,
}

impl fmt::Debug for GrantRefreshManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantRefreshManager")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl GrantRefreshManager {
    /// Starts a [`GrantRefreshManager`] with default [`GrantRefreshConfig`]
    /// inside the active Tokio runtime.
    #[must_use]
    pub fn new(proxy: ScbProxy, registry: Arc<SecretResolverRegistry>) -> Self {
        Self::with_config(proxy, registry, GrantRefreshConfig::default())
    }

    /// Starts a [`GrantRefreshManager`] with explicit `config` inside the
    /// active Tokio runtime.
    #[must_use]
    pub fn with_config(
        proxy: ScbProxy,
        registry: Arc<SecretResolverRegistry>,
        config: GrantRefreshConfig,
    ) -> Self {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let wakeup_shared = Arc::new(Notify::new());
        let inner = Arc::new(RefreshInner {
            proxy,
            registry,
            config,
            state: AsyncMutex::new(RefreshState {
                next_generation: 0,
                grants: BTreeMap::new(),
                shut_down: false,
            }),
            wakeup: Notify::new(),
        });

        let bg_inner = inner.clone();
        let bg_wakeup = wakeup_shared.clone();
        let handle = tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                if let Err(err) = bg_inner.refresh_due_now().await {
                    tracing::warn!(error_code = %err.code, "background SCB grant refresh cycle failed");
                }
                let sleep_dur = bg_inner.next_sleep_duration().await;
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = bg_inner.wakeup.notified() => {}
                    () = bg_wakeup.notified() => {}
                    () = tokio::time::sleep(sleep_dur) => {}
                }
            }
        });

        Self {
            inner,
            guard: Arc::new(TaskGuard {
                shutdown_tx,
                wakeup: wakeup_shared,
                handle: std::sync::Mutex::new(Some(handle)),
            }),
        }
    }

    /// Parses raw Authoring Grant JSON objects, resolves all bindings, installs
    /// them into [`ScbProxy`], and schedules background refresh for `ref`-backed grants.
    ///
    /// # Errors
    /// Returns [`ScbError`] if parsing, secret resolution, or proxy admission fails.
    pub async fn set_grants_json(
        &self,
        raw_grants: &[Value],
    ) -> Result<Vec<ResolvedGrant>, ScbError> {
        let options = self.inner.proxy.store().admission_options();
        let grants = parse_authoring_grants_with_options(raw_grants, options)?;
        self.set_grants(grants).await
    }

    /// Resolves `grants` (preserving placeholders for existing `grant_id`s where
    /// `binding.placeholder` is omitted), atomically updates [`ScbProxy`], and
    /// registers `ref`-backed grants for background refresh ahead of `expires_at`.
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, conflict, resolution, or proxy failure.
    pub async fn set_grants(
        &self,
        grants: Vec<AuthoringGrant>,
    ) -> Result<Vec<ResolvedGrant>, ScbError> {
        self.set_grants_validated(grants, |_| Ok::<(), ScbError>(()))
            .await
    }

    /// Resolves `grants` and prepares an admitted [`GrantSet`] (preserving existing
    /// placeholders for matching `grant_id`s) outside the manager state lock so
    /// callers can render and materialize guest artifacts before committing to [`ScbProxy`].
    ///
    /// # Errors
    /// Returns [`ScbError`] on validation, conflict, or secret resolution failure.
    pub async fn prepare_grants(
        &self,
        grants: Vec<AuthoringGrant>,
    ) -> Result<PreparedGrants, ScbError> {
        let options = self.inner.proxy.store().admission_options();
        for grant in &grants {
            validate_authoring_grant(grant, options)?;
        }
        validate_authoring_batch_conflicts(&grants)?;

        let prev_placeholders_by_grant: BTreeMap<String, BTreeMap<String, Placeholder>> = {
            let state = self.inner.state.lock().await;
            state
                .grants
                .iter()
                .map(|(gid, entry)| (gid.clone(), entry.placeholders.clone()))
                .collect()
        };

        let mut entries = Vec::with_capacity(grants.len());
        let mut resolved_list = Vec::with_capacity(grants.len());
        let now = self.inner.config.clock.now();

        for authoring in grants {
            let prev_phs: Option<BTreeMap<String, Placeholder>> = prev_placeholders_by_grant
                .get(&authoring.grant_id)
                .map(|phs| {
                    phs.iter()
                        .filter(|(cred_id, prev_ph)| {
                            authoring.bindings.get(*cred_id).is_some_and(|b| {
                                b.placeholder.is_none()
                                    || b.placeholder.as_deref() == Some(prev_ph.as_str())
                            })
                        })
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                });

            let resolved = self
                .inner
                .registry
                .resolve_grant(&authoring, prev_phs.as_ref())
                .await?;

            let placeholders = extract_placeholders(&resolved);
            let has_ref_binding = authoring
                .bindings
                .values()
                .any(|b| matches!(b.secret, SecretRef::Ref { .. }));
            let next_refresh_at = compute_initial_refresh_at(
                has_ref_binding,
                now,
                resolved.expires_at,
                &self.inner.config,
            );

            resolved_list.push(resolved.clone());
            entries.push((
                authoring.grant_id.clone(),
                TrackedGrant {
                    generation: 0,
                    store_revision: 0,
                    authoring,
                    resolved,
                    placeholders,
                    has_ref_binding,
                    next_refresh_at,
                },
            ));
        }

        let admitted = GrantSet::admit(resolved_list, options)?;

        Ok(PreparedGrants { admitted, entries })
    }

    /// Commits a previously prepared admitted [`GrantSet`] atomically into [`ScbProxy`]
    /// using Owner Replace semantics (§7.2) and updates background refresh tracking
    /// only after proxy commit succeeds.
    ///
    /// # Errors
    /// Returns [`ScbError`] if committing into [`ScbProxy`] fails (leaving prior
    /// manager state untouched).
    pub async fn commit_prepared_grants(
        &self,
        prepared: PreparedGrants,
    ) -> Result<Vec<ResolvedGrant>, ScbError> {
        let mut state = self.inner.state.lock().await;
        if state.shut_down {
            return Err(ScbError::new(
                ErrorCode::GrantRevoked,
                "grant refresh manager has shut down",
            ));
        }
        let resolved_out = prepared.admitted.grants().to_vec();
        let installed_revisions = self
            .inner
            .proxy
            .replace_grants_with_revisions(prepared.admitted)
            .await?;

        let mut next_entries = BTreeMap::new();
        for (gid, mut entry) in prepared.entries {
            state.next_generation = state.next_generation.wrapping_add(1);
            entry.generation = state.next_generation;
            entry.store_revision = installed_revisions.get(&gid).copied().unwrap_or(0);
            next_entries.insert(gid, entry);
        }
        state.grants = next_entries;
        drop(state);
        self.inner.wakeup.notify_one();
        Ok(resolved_out)
    }

    /// Resolves `grants`, runs `before_commit` on the resolved batch before
    /// installing anything into [`ScbProxy`], and commits atomically only if
    /// `before_commit` succeeds.
    ///
    /// # Errors
    /// Returns any validation, resolution, `before_commit`, or proxy error with
    /// previous live grants left intact.
    pub async fn set_grants_validated<F, E>(
        &self,
        grants: Vec<AuthoringGrant>,
        before_commit: F,
    ) -> Result<Vec<ResolvedGrant>, E>
    where
        F: FnOnce(&[ResolvedGrant]) -> Result<(), E>,
        E: From<ScbError>,
    {
        let prepared = self.prepare_grants(grants).await?;
        before_commit(prepared.resolved())?;
        Ok(self.commit_prepared_grants(prepared).await?)
    }

    /// Immediately revokes `grant_id`, removing it from background refresh and
    /// retiring keep-alive sockets in [`ScbProxy`].
    pub async fn revoke_grant(&self, grant_id: &str) -> bool {
        let mut state = self.inner.state.lock().await;
        state.grants.remove(grant_id);
        let removed = self.inner.proxy.revoke_grant(grant_id).await;
        drop(state);
        self.inner.wakeup.notify_one();
        removed
    }

    /// Runs one synchronous refresh pass over all `ref`-backed grants whose
    /// refresh deadline has arrived.
    ///
    /// # Errors
    /// Returns [`ScbError`] if pushing refreshed grants to [`ScbProxy`] fails.
    pub async fn refresh_due_now(&self) -> Result<RefreshReport, ScbError> {
        self.inner.refresh_due_now().await
    }

    /// Returns the list of grant IDs currently tracked by this manager.
    pub async fn tracked_grant_ids(&self) -> Vec<String> {
        let state = self.inner.state.lock().await;
        state.grants.keys().cloned().collect()
    }

    /// Signals the background refresh task to stop and awaits its termination.
    pub async fn shutdown(&self) {
        let _ = self.guard.shutdown_tx.send(true);
        self.guard.wakeup.notify_one();
        {
            let mut state = self.inner.state.lock().await;
            state.shut_down = true;
            state.grants.clear();
        }
        let handle = self
            .guard
            .handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

struct DueRefreshSnapshot {
    grant_id: String,
    generation: u64,
    store_revision: u64,
    authoring: AuthoringGrant,
    placeholders: BTreeMap<String, Placeholder>,
}

impl RefreshInner {
    async fn collect_due_snapshots(&self, now: OffsetDateTime) -> Vec<DueRefreshSnapshot> {
        let mut state = self.state.lock().await;
        if state.shut_down {
            return Vec::new();
        }
        prune_externally_modified(&self.proxy, &mut state);
        state
            .grants
            .iter()
            .filter(|(_, entry)| {
                entry.has_ref_binding
                    && entry
                        .next_refresh_at
                        .is_some_and(|deadline| now >= deadline)
            })
            .map(|(id, entry)| DueRefreshSnapshot {
                grant_id: id.clone(),
                generation: entry.generation,
                store_revision: entry.store_revision,
                authoring: entry.authoring.clone(),
                placeholders: entry.placeholders.clone(),
            })
            .collect()
    }

    async fn refresh_due_now(&self) -> Result<RefreshReport, ScbError> {
        let now = self.config.clock.now();
        let due_snapshots = self.collect_due_snapshots(now).await;
        if due_snapshots.is_empty() {
            return Ok(RefreshReport::default());
        }

        let mut resolved_updates = Vec::new();
        let mut failed_ids = Vec::new();
        for snap in due_snapshots {
            match self
                .registry
                .resolve_grant(&snap.authoring, Some(&snap.placeholders))
                .await
            {
                Ok(new_resolved) => {
                    resolved_updates.push((
                        snap.grant_id,
                        snap.generation,
                        snap.store_revision,
                        new_resolved,
                    ));
                }
                Err(err) => {
                    tracing::warn!(
                        grant_id = %snap.grant_id,
                        error_code = %err.code,
                        "failed to refresh SCB ref-backed grant; retaining previous grant until expiry"
                    );
                    failed_ids.push((snap.grant_id, snap.generation));
                }
            }
        }

        self.commit_refresh_results(resolved_updates, failed_ids)
            .await
    }

    async fn commit_refresh_results(
        &self,
        resolved_updates: Vec<(String, u64, u64, ResolvedGrant)>,
        failed_ids: Vec<(String, u64)>,
    ) -> Result<RefreshReport, ScbError> {
        let mut state = self.state.lock().await;
        if state.shut_down {
            return Ok(RefreshReport::default());
        }
        prune_externally_modified(&self.proxy, &mut state);

        let after_now = self.config.clock.now();
        let mut candidate_updates: BTreeMap<String, (ResolvedGrant, u64, Option<OffsetDateTime>)> =
            BTreeMap::new();
        for (grant_id, generation, store_revision, new_resolved) in resolved_updates {
            if let Some(entry) = state.grants.get(&grant_id) {
                if entry.generation != generation || entry.store_revision != store_revision {
                    continue;
                }
                let next_refresh = compute_next_refresh_after_success(
                    after_now,
                    entry.resolved.expires_at,
                    new_resolved.expires_at,
                    &self.config,
                );
                candidate_updates.insert(grant_id, (new_resolved, store_revision, next_refresh));
            }
        }

        let mut refreshed_grant_ids = Vec::new();
        if !candidate_updates.is_empty() {
            let merge_inputs: Vec<(ResolvedGrant, u64)> = candidate_updates
                .values()
                .map(|(resolved, expected_rev, _)| (resolved.clone(), *expected_rev))
                .collect();
            let applied_revisions = self.proxy.merge_refreshed_grants(merge_inputs).await?;
            for (gid, (new_resolved, _, next_refresh)) in candidate_updates {
                if let Some(&new_rev) = applied_revisions.get(&gid) {
                    if let Some(entry) = state.grants.get_mut(&gid) {
                        entry.store_revision = new_rev;
                        entry.placeholders = extract_placeholders(&new_resolved);
                        entry.resolved = new_resolved;
                        entry.next_refresh_at = next_refresh;
                        refreshed_grant_ids.push(gid);
                    }
                } else {
                    state.grants.remove(&gid);
                }
            }
            prune_externally_modified(&self.proxy, &mut state);
        }

        let mut failed_grant_ids = Vec::new();
        for (grant_id, generation) in failed_ids {
            if let Some(entry) = state.grants.get_mut(&grant_id) {
                if entry.generation != generation {
                    continue;
                }
                entry.next_refresh_at =
                    compute_retry_deadline(after_now, entry.resolved.expires_at, &self.config);
                failed_grant_ids.push(grant_id);
            }
        }

        Ok(RefreshReport {
            refreshed_grant_ids,
            failed_grant_ids,
        })
    }

    async fn next_sleep_duration(&self) -> std::time::Duration {
        let now = self.config.clock.now();
        let state = self.state.lock().await;
        let earliest = state
            .grants
            .values()
            .filter_map(|e| e.next_refresh_at)
            .min();
        let max_poll = self
            .config
            .poll_interval
            .max(std::time::Duration::from_millis(10));
        match earliest {
            None => max_poll,
            Some(deadline) => {
                let delta = deadline - now;
                if delta <= time::Duration::ZERO {
                    std::time::Duration::from_millis(10)
                } else {
                    std::time::Duration::try_from(delta)
                        .unwrap_or(max_poll)
                        .min(max_poll)
                        .max(std::time::Duration::from_millis(10))
                }
            }
        }
    }
}

fn prune_externally_modified(proxy: &ScbProxy, state: &mut RefreshState) {
    let live_revisions = proxy.store().grant_revisions();
    state
        .grants
        .retain(|id, entry| live_revisions.get(id) == Some(&entry.store_revision));
}

fn extract_placeholders(grant: &ResolvedGrant) -> BTreeMap<String, Placeholder> {
    grant
        .bindings
        .iter()
        .filter_map(|(cred_id, b)| {
            b.placeholder
                .as_ref()
                .map(|ph| (cred_id.clone(), ph.clone()))
        })
        .collect()
}

fn compute_initial_refresh_at(
    has_ref_binding: bool,
    now: OffsetDateTime,
    effective_expires_at: Option<OffsetDateTime>,
    config: &GrantRefreshConfig,
) -> Option<OffsetDateTime> {
    if !has_ref_binding {
        return None;
    }
    let periodic_due = config
        .periodic_refresh_interval
        .and_then(|d| time::Duration::try_from(d).ok())
        .filter(|d| *d > time::Duration::ZERO)
        .map(|d| now + d);
    match effective_expires_at {
        Some(exp) => {
            let ttl = exp - now;
            if ttl <= time::Duration::ZERO {
                return None;
            }
            let lead = if config.refresh_lead_time <= time::Duration::ZERO {
                time::Duration::ZERO
            } else {
                config.refresh_lead_time.min(ttl / 2)
            };
            let lead_due = exp - lead;
            match periodic_due {
                Some(p) if p < exp => Some(lead_due.min(p)),
                _ => Some(lead_due),
            }
        }
        None => periodic_due,
    }
}

fn compute_next_refresh_after_success(
    now: OffsetDateTime,
    old_exp: Option<OffsetDateTime>,
    new_exp: Option<OffsetDateTime>,
    config: &GrantRefreshConfig,
) -> Option<OffsetDateTime> {
    let periodic_due = config
        .periodic_refresh_interval
        .and_then(|d| time::Duration::try_from(d).ok())
        .filter(|d| *d > time::Duration::ZERO)
        .map(|d| now + d);
    match new_exp {
        Some(exp) => {
            let ttl = exp - now;
            if ttl <= time::Duration::ZERO {
                return None;
            }
            let extended = old_exp.is_none_or(|old| exp > old);
            if extended {
                let lead = if config.refresh_lead_time <= time::Duration::ZERO {
                    time::Duration::ZERO
                } else {
                    config.refresh_lead_time.min(ttl / 2)
                };
                let lead_due = exp - lead;
                match periodic_due {
                    Some(p) if p < exp => Some(lead_due.min(p)),
                    _ => Some(lead_due),
                }
            } else {
                periodic_due.filter(|p| *p < exp)
            }
        }
        None => periodic_due,
    }
}

fn compute_retry_deadline(
    now: OffsetDateTime,
    effective_expires_at: Option<OffsetDateTime>,
    config: &GrantRefreshConfig,
) -> Option<OffsetDateTime> {
    let backoff = if config.retry_backoff <= time::Duration::ZERO {
        time::Duration::seconds(1)
    } else {
        config.retry_backoff
    };
    let candidate = now + backoff;
    match effective_expires_at {
        Some(exp) if candidate >= exp => None,
        _ => Some(candidate),
    }
}

fn validate_resolved_secret_value(secret: &SecretValue) -> Result<(), ScbError> {
    let s = secret.expose();
    if s.is_empty() || s.len() > HEADER_VALUE_MAX_LEN || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ScbError::new(
            ErrorCode::InvalidGrant,
            "resolved secret value is empty, oversized, or contains control bytes",
        ));
    }
    Ok(())
}

fn min_expiry(a: Option<OffsetDateTime>, b: Option<OffsetDateTime>) -> Option<OffsetDateTime> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    use crate::types::{CredentialDef, Endpoint, FileTemplate, Placement, PlacementKind};

    use super::*;

    struct FakeOpSource {
        secret: String,
        expires_at: Option<OffsetDateTime>,
    }

    impl SecretSource for FakeOpSource {
        fn scheme(&self) -> &'static str {
            "op"
        }

        fn resolve<'a>(
            &'a self,
            _uri: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<ResolvedSecretMaterial, ScbError>> + Send + 'a>>
        {
            let value = SecretValue::new(self.secret.clone());
            let expires_at = self.expires_at;
            Box::pin(async move { Ok(ResolvedSecretMaterial { value, expires_at }) })
        }
    }

    #[test]
    fn mint_placeholder_respects_prefix_and_uniqueness() {
        let ph1 = mint_placeholder(Some("sk_test_scb_")).unwrap();
        let ph2 = mint_placeholder(Some("sk_test_scb_")).unwrap();
        assert!(ph1.as_str().starts_with("sk_test_scb_"));
        assert_eq!(ph1.as_str().len(), "sk_test_scb_".len() + 24);
        assert_ne!(ph1, ph2);

        let def_ph = mint_placeholder(None).unwrap();
        assert!(def_ph.as_str().starts_with(DEFAULT_PLACEHOLDER_PREFIX));
    }

    #[tokio::test]
    async fn resolve_grant_preserves_placeholders_and_renders_secret_free_guest_artifacts() {
        let grant_exp = OffsetDateTime::parse("2026-12-08T12:00:00Z", &Rfc3339).unwrap();
        let source_exp = OffsetDateTime::parse("2026-12-08T06:00:00Z", &Rfc3339).unwrap();

        let mut registry = SecretResolverRegistry::new();
        registry.register(Arc::new(FakeOpSource {
            secret: "super-secret-ghp-123".to_owned(),
            expires_at: Some(source_exp),
        }));

        let profile = Profile {
            spec_version: SPEC_VERSION.to_owned(),
            id: "npm".to_owned(),
            credentials: vec![CredentialDef {
                id: "token".to_owned(),
                required: true,
                placeholder_prefix: Some("npm_scb_".to_owned()),
                placements: vec![Placement {
                    kind: PlacementKind::Authorization,
                    scheme: Some("bearer".to_owned()),
                    name: None,
                    prefix: None,
                    param: None,
                    pattern: None,
                    service: None,
                    region: None,
                }],
                env: vec!["NPM_TOKEN".to_owned()],
                files: vec![FileTemplate {
                    path: "/root/.npmrc".to_owned(),
                    content: "//registry.npmjs.org/:_authToken={{placeholder}}\n".to_owned(),
                    mode: Some(0o600),
                }],
            }],
            endpoints: vec![Endpoint {
                host: "registry.npmjs.org".to_owned(),
                port: 443,
                credentials: None,
                rules: Vec::new(),
            }],
        };

        let mut bindings = BTreeMap::new();
        bindings.insert(
            "token".to_owned(),
            AuthoringBinding {
                placeholder: None,
                secret: SecretRef::Ref {
                    uri: "op://Work/Npm/token".to_owned(),
                },
            },
        );

        let auth_grant = AuthoringGrant {
            spec_version: SPEC_VERSION.to_owned(),
            grant_id: "gr-npm".to_owned(),
            mode: GrantMode::Placeholder,
            expires_at: Some(grant_exp),
            profile,
            bindings,
        };

        let first = registry.resolve_grant(&auth_grant, None).await.unwrap();
        assert_eq!(first.expires_at, Some(source_exp));
        let first_ph = first.bindings["token"].placeholder.clone().unwrap();
        assert!(first_ph.as_str().starts_with("npm_scb_"));

        // Rotate secret preserving existing placeholder map.
        let mut prev_map = BTreeMap::new();
        prev_map.insert("token".to_owned(), first_ph.clone());
        let rotated = registry
            .resolve_grant(&auth_grant, Some(&prev_map))
            .await
            .unwrap();
        assert_eq!(
            rotated.bindings["token"].placeholder.as_ref().unwrap(),
            &first_ph
        );

        let rendered = render_guest_artifacts(&rotated).unwrap();
        assert_eq!(rendered.env["NPM_TOKEN"], first_ph.as_str());
        assert_eq!(rendered.files.len(), 1);
        assert_eq!(rendered.files[0].mode, Some(0o600));
        assert!(rendered.files[0].content.contains(first_ph.as_str()));
        assert!(!rendered.files[0].content.contains("super-secret-ghp-123"));
        assert!(!rendered.env["NPM_TOKEN"].contains("super-secret-ghp-123"));
    }

    #[test]
    fn parse_authoring_grant_supports_inline_ref_optional_placeholder_and_x_extensions() {
        let raw = json!({
            "spec_version": "0.1",
            "grant_id": "gr-auth-1",
            "mode": "placeholder",
            "expires_at": "2026-12-08T12:00:00Z",
            "x-request-id": "req-42",
            "profile": {
                "spec_version": "0.1",
                "id": "multi",
                "x-tag": "ci",
                "credentials": [
                    {
                        "id": "inline_tok",
                        "placeholder_prefix": "multi_scb_",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    },
                    {
                        "id": "ref_key",
                        "placeholder_prefix": "ref_scb_",
                        "placements": [
                            { "kind": "header", "name": "x-api-key", "prefix": "Key " },
                            { "kind": "query", "param": "token" }
                        ],
                        "env": ["API_KEY"],
                        "files": [{ "path": "/etc/key", "content": "{{placeholder}}", "mode": 384 }]
                    }
                ],
                "endpoints": [{
                    "host": "api.example.test",
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/v1/**"] }]
                }]
            },
            "bindings": {
                "inline_tok": {
                    "placeholder": "multi_scb_aaaaaaaaaaaaaaaaaaaaaa",
                    "secret": { "kind": "inline", "value": "inline-secret-1", "x-note": "ok" }
                },
                "ref_key": {
                    "x-source": "1password",
                    "secret": { "kind": "ref", "uri": "op://Vault/Item/field", "x-vault": "work" }
                }
            }
        });

        let grant = parse_authoring_grant(&raw).unwrap();
        assert_eq!(grant.grant_id, "gr-auth-1");
        assert_eq!(
            grant.bindings["inline_tok"].placeholder.as_deref(),
            Some("multi_scb_aaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(grant.bindings["ref_key"].placeholder.is_none());
        assert_eq!(
            grant.bindings["ref_key"].secret,
            SecretRef::Ref {
                uri: "op://Vault/Item/field".to_owned()
            }
        );

        let admitted = GrantSet::admit(
            vec![ResolvedGrant {
                spec_version: grant.spec_version.clone(),
                grant_id: grant.grant_id.clone(),
                mode: grant.mode,
                expires_at: grant.expires_at,
                profile: grant.profile.clone(),
                bindings: BTreeMap::from([
                    (
                        "inline_tok".to_owned(),
                        ResolvedBinding {
                            placeholder: Some(Placeholder::from_validated(
                                "multi_scb_aaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                            )),
                            secret: ResolvedSecret::Inline(SecretValue::new(
                                "inline-secret-1".to_owned(),
                            )),
                        },
                    ),
                    (
                        "ref_key".to_owned(),
                        ResolvedBinding {
                            placeholder: Some(Placeholder::from_validated(
                                "ref_scb_bbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                            )),
                            secret: ResolvedSecret::Inline(SecretValue::new(
                                "ref-secret-2".to_owned(),
                            )),
                        },
                    ),
                ]),
                effective_capabilities: Vec::new(),
            }],
            AdmissionOptions::default(),
        )
        .unwrap();
        assert_eq!(admitted.len(), 1);
    }

    #[test]
    fn parse_authoring_grant_rejects_unknown_fields_bad_refs_and_unsupported_caps() {
        let mut base = json!({
            "spec_version": "0.1",
            "grant_id": "gr-bad",
            "mode": "placeholder",
            "expires_at": "2099-01-01T00:00:00Z",
            "profile": {
                "spec_version": "0.1",
                "id": "p",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": {
                "t": { "secret": { "kind": "ref", "uri": "env://TOKEN" } }
            }
        });
        assert!(parse_authoring_grant(&base).is_ok());

        let mut bad_binding = base.clone();
        bad_binding["bindings"]["t"]["extra"] = json!(1);
        assert_eq!(
            parse_authoring_grant(&bad_binding).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut bad_secret = base.clone();
        bad_secret["bindings"]["t"]["secret"]["extra"] = json!(1);
        assert_eq!(
            parse_authoring_grant(&bad_secret).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut bad_uri = base.clone();
        bad_uri["bindings"]["t"]["secret"] = json!({ "kind": "ref", "uri": "TOKEN" });
        assert_eq!(
            parse_authoring_grant(&bad_uri).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        let mut bad_ctl = base.clone();
        bad_ctl["bindings"]["t"]["secret"] = json!({ "kind": "inline", "value": "bad\nval" });
        let ctl_err = parse_authoring_grant(&bad_ctl).unwrap_err();
        assert_eq!(ctl_err.code, ErrorCode::InvalidGrant);
        assert!(!ctl_err.message.contains("bad\nval"));

        let mut bad_ph = base.clone();
        bad_ph["bindings"]["t"]["placeholder"] = json!("wrong_aaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(
            parse_authoring_grant(&bad_ph).unwrap_err().code,
            ErrorCode::InvalidGrant
        );

        base["profile"]["credentials"][0]["placements"] =
            json!([{ "kind": "aws_sigv4", "service": "s3", "region": "us-east-1" }]);
        let unsup = parse_authoring_grant(&base).unwrap_err();
        assert_eq!(unsup.code, ErrorCode::Unsupported);
        assert_eq!(unsup.missing_capabilities, vec!["scb.aws_sigv4"]);
    }

    #[test]
    fn parse_authoring_grants_rejects_duplicate_ids_and_placeholders() {
        let g1 = json!({
            "spec_version": "0.1",
            "grant_id": "dup-id",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "p1",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "a.example.test", "port": 443 }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                    "secret": { "kind": "ref", "uri": "env://A" }
                }
            }
        });
        let g2 = json!({
            "spec_version": "0.1",
            "grant_id": "dup-id",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "p2",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "b.example.test", "port": 443 }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb",
                    "secret": { "kind": "ref", "uri": "env://B" }
                }
            }
        });
        assert_eq!(
            parse_authoring_grants(&[g1.clone(), g2]).unwrap_err().code,
            ErrorCode::GrantConflict
        );

        let mut g3 = g1.clone();
        g3["grant_id"] = json!("other-id");
        assert_eq!(
            parse_authoring_grants(&[g1, g3]).unwrap_err().code,
            ErrorCode::GrantConflict
        );
    }

    #[tokio::test]
    async fn refresh_manager_retains_active_grant_on_source_failure_and_retries() {
        use crate::ca::CertAuthority;
        use crate::proxy::TcpUpstreamDialer;
        use crate::store::GrantStore;
        use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

        struct FakeClock(AtomicI64);
        impl Clock for FakeClock {
            fn now(&self) -> OffsetDateTime {
                OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst)).unwrap()
            }
        }

        struct FlakyOpSource {
            calls: AtomicUsize,
        }
        impl SecretSource for FlakyOpSource {
            fn scheme(&self) -> &'static str {
                "op"
            }
            fn resolve<'a>(
                &'a self,
                _uri: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<ResolvedSecretMaterial, ScbError>> + Send + 'a>>
            {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n == 1 {
                        Err(ScbError::new(
                            ErrorCode::UpstreamFailed,
                            "transient op error",
                        ))
                    } else {
                        let secret = if n == 0 {
                            "secret-initial"
                        } else {
                            "secret-recovered"
                        };
                        Ok(ResolvedSecretMaterial {
                            value: SecretValue::new(secret.to_owned()),
                            expires_at: None,
                        })
                    }
                })
            }
        }

        let t0 = OffsetDateTime::parse("2026-12-08T00:00:00Z", &Rfc3339).unwrap();
        let clock = Arc::new(FakeClock(AtomicI64::new(t0.unix_timestamp())));
        let store = GrantStore::with_clock(clock.clone());
        let ca = Arc::new(CertAuthority::generate().unwrap());
        let dialer =
            Arc::new(TcpUpstreamDialer::with_roots(ca.root_cert_store().unwrap()).unwrap());
        let proxy = ScbProxy::new(store.clone(), ca, dialer);

        let mut registry = SecretResolverRegistry::new();
        registry.register(Arc::new(FlakyOpSource {
            calls: AtomicUsize::new(0),
        }));

        let manager = GrantRefreshManager::with_config(
            proxy,
            Arc::new(registry),
            GrantRefreshConfig {
                refresh_lead_time: time::Duration::seconds(30),
                retry_backoff: time::Duration::seconds(5),
                poll_interval: std::time::Duration::from_mins(1),
                periodic_refresh_interval: None,
                clock: clock.clone(),
            },
        );

        let raw = vec![json!({
            "spec_version": "0.1",
            "grant_id": "gr-flaky",
            "mode": "placeholder",
            "expires_at": "2026-12-08T00:02:00Z",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "api.example.test", "port": 443 }]
            },
            "bindings": { "t": { "secret": { "kind": "ref", "uri": "op://V/I/t" } } }
        })];

        manager.set_grants_json(&raw).await.unwrap();
        assert_eq!(store.redact_secrets("secret-initial"), "[REDACTED]");

        // Enter refresh window: attempt fails, old grant remains active.
        clock.0.fetch_add(95, Ordering::SeqCst);
        let r1 = manager.refresh_due_now().await.unwrap();
        assert!(r1.refreshed_grant_ids.is_empty());
        assert_eq!(r1.failed_grant_ids, vec!["gr-flaky".to_owned()]);
        assert_eq!(store.redact_secrets("secret-initial"), "[REDACTED]");

        // Advance past retry_backoff (5s): retry succeeds and rotates secret.
        clock.0.fetch_add(6, Ordering::SeqCst);
        let r2 = manager.refresh_due_now().await.unwrap();
        assert_eq!(r2.refreshed_grant_ids, vec!["gr-flaky".to_owned()]);
        assert!(r2.failed_grant_ids.is_empty());
        assert_eq!(store.redact_secrets("secret-recovered"), "[REDACTED]");
        assert_eq!(store.redact_secrets("secret-initial"), "secret-initial");

        manager.shutdown().await;
    }
}
