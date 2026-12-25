//! Per-session embedded SCB grant registry and `/v1/local/sessions/{session_id}/grants`
//! (plus backward-compatible `/v1/local/sandboxes/{id}/grants`) handlers.

use crate::{
    session::{ActiveSessionGuard, SessionTarget},
    tokens::{forbidden_response, AuthPrincipal},
    DaemonError, DaemonState,
};
use axum::{
    extract::{rejection::JsonRejection, Extension, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, put},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use guest_sandbox_core::{
    validate_file_path, FileWrite, SandboxError, SandboxId, SandboxInfo, SandboxProvider,
    SandboxStatus, SessionId, WriteFilesRequest,
};
use guest_sandbox_scb::{
    parse_authoring_grants_with_options, render_guest_artifacts, AdmissionOptions, AuthoringGrant,
    EnvSecretSource, ErrorCode, GrantMode, GrantRefreshConfig, GrantRefreshManager, GrantSummary,
    OnePasswordSecretSource, PreparedGrants, RenderedGuestFile, ResolvedGrant, ScbError, ScbProxy,
    SecretRef, SecretResolverRegistry,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::{watch, Mutex as AsyncMutex};

/// Add canonical `/v1/local/sessions/{session_id}/grants` routes and backward-compatible
/// `/v1/local/sandboxes/{id}/grants` aliases to the daemon router.
pub(crate) fn add_routes(router: Router<DaemonState>) -> Router<DaemonState> {
    router
        .route(
            "/v1/local/sessions/{session_id}/grants",
            put(put_session_grants).get(get_session_grants),
        )
        .route(
            "/v1/local/sessions/{session_id}/grants/{grant_id}",
            delete(delete_session_grant),
        )
        .route(
            "/v1/local/sandboxes/{id}/grants",
            put(put_sandbox_grants).get(get_sandbox_grants),
        )
        .route(
            "/v1/local/sandboxes/{id}/grants/{grant_id}",
            delete(delete_sandbox_grant),
        )
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SetGrantsPayload {
    Array(Vec<Value>),
    Wrapped(WrappedGrantsPayload),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedGrantsPayload {
    grants: Vec<Value>,
}

impl SetGrantsPayload {
    fn into_raw_grants(self) -> Vec<Value> {
        match self {
            Self::Array(grants) => grants,
            Self::Wrapped(wrapped) => wrapped.grants,
        }
    }
}

#[derive(Serialize)]
struct PutGrantsResponse {
    grants: Vec<GrantSummary>,
    env: BTreeMap<String, String>,
    files: Vec<String>,
}

#[derive(Serialize)]
struct ListGrantsResponse {
    grants: Vec<GrantSummary>,
}

#[derive(Serialize)]
struct DeleteGrantResponse {
    revoked: bool,
    grant_id: String,
    grants: Vec<GrantSummary>,
}

/// Per-session SCB grant registry owned by [`DaemonState`].
#[derive(Clone)]
pub(crate) struct ScbRegistry {
    inner: Arc<AsyncMutex<BTreeMap<SessionId, ScbSandboxSession>>>,
    secret_registry: Arc<SecretResolverRegistry>,
    refresh_config: GrantRefreshConfig,
    admission_options: AdmissionOptions,
}

impl Default for ScbRegistry {
    fn default() -> Self {
        Self {
            inner: Arc::new(AsyncMutex::new(BTreeMap::new())),
            secret_registry: default_secret_resolver_registry(),
            refresh_config: GrantRefreshConfig::default(),
            admission_options: AdmissionOptions::default(),
        }
    }
}

fn default_secret_resolver_registry() -> Arc<SecretResolverRegistry> {
    let mut registry = SecretResolverRegistry::new();
    registry.register(Arc::new(EnvSecretSource::new()));
    registry.register(Arc::new(OnePasswordSecretSource::new()));
    Arc::new(registry)
}

struct ScbSandboxSession {
    sandbox_id: SandboxId,
    proxy: ScbProxy,
    refresh_manager: GrantRefreshManager,
    /// Shutdown signal from the session's `NetworkHandle`, flipped to `true` on
    /// stop or spontaneous VM crash before the background watcher is polled.
    shutdown_rx: watch::Receiver<bool>,
    /// Serializes `commit_prepared_grants` against `shutdown()` so a crash-triggered
    /// teardown that finishes while a `PUT` is resolving secrets can never be
    /// followed by that `PUT` reinstalling grants into the terminated proxy.
    lifecycle_gate: Arc<AsyncMutex<bool>>,
    /// Active guest env vars keyed by `grant_id`, strictly holding opaque placeholders.
    grant_envs: BTreeMap<String, BTreeMap<String, String>>,
}

impl ScbSandboxSession {
    fn merged_env(&self) -> BTreeMap<String, String> {
        let mut merged = BTreeMap::new();
        for env in self.grant_envs.values() {
            for (k, v) in env {
                merged.insert(k.clone(), v.clone());
            }
        }
        merged
    }

    async fn shutdown(self) {
        let mut torn_down = self.lifecycle_gate.lock().await;
        *torn_down = true;
        self.refresh_manager.shutdown().await;
        let _ = self.proxy.revoke_all_grants().await;
    }
}

impl ScbRegistry {
    pub(crate) fn with_secret_resolver_registry(
        mut self,
        registry: Arc<SecretResolverRegistry>,
    ) -> Self {
        self.secret_registry = registry;
        self
    }

    pub(crate) fn with_grant_refresh_config(mut self, config: GrantRefreshConfig) -> Self {
        self.refresh_config = config;
        self
    }

    #[allow(dead_code)]
    pub(crate) fn with_admission_options(mut self, options: AdmissionOptions) -> Self {
        self.admission_options = options;
        self
    }

    pub(crate) async fn merged_env(&self, session_id: SessionId) -> BTreeMap<String, String> {
        let guard = self.inner.lock().await;
        guard
            .get(&session_id)
            .map(ScbSandboxSession::merged_env)
            .unwrap_or_default()
    }

    pub(crate) async fn teardown_session(&self, session_id: SessionId) {
        let session = {
            let mut guard = self.inner.lock().await;
            guard.remove(&session_id)
        };
        if let Some(session) = session {
            session.shutdown().await;
        }
    }

    pub(crate) async fn teardown_sandbox(&self, sandbox_id: SandboxId) {
        let sessions: Vec<ScbSandboxSession> = {
            let mut guard = self.inner.lock().await;
            let doomed: Vec<SessionId> = guard
                .iter()
                .filter_map(|(sid, sess)| (sess.sandbox_id == sandbox_id).then_some(*sid))
                .collect();
            doomed
                .into_iter()
                .filter_map(|sid| guard.remove(&sid))
                .collect()
        };
        for session in sessions {
            session.shutdown().await;
        }
    }

    pub(crate) async fn teardown_all(&self) {
        let sessions: Vec<ScbSandboxSession> = {
            let mut guard = self.inner.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };
        for session in sessions {
            session.shutdown().await;
        }
    }

    async fn get_summaries(&self, session_id: SessionId) -> Vec<GrantSummary> {
        let guard = self.inner.lock().await;
        guard
            .get(&session_id)
            .map(|session| session.proxy.store().summaries())
            .unwrap_or_default()
    }

    async fn ensure_session(
        &self,
        provider: &Arc<dyn SandboxProvider>,
        sandbox_id: SandboxId,
        expected_session_id: SessionId,
    ) -> Result<(), SandboxError> {
        let dead_existing = {
            let mut guard = self.inner.lock().await;
            if let Some(existing) = guard.get(&expected_session_id) {
                if *existing.shutdown_rx.borrow() {
                    guard.remove(&expected_session_id)
                } else {
                    return Ok(());
                }
            } else {
                None
            }
        };
        if let Some(session) = dead_existing {
            session.shutdown().await;
            return Err(SandboxError::sandbox_stopped(sandbox_id));
        }

        let Some(embedded) = provider.embedded_scb_session(sandbox_id).await? else {
            return Err(SandboxError::unsupported(
                "sandbox credential binding requires the in-process smoltcp network stack",
            ));
        };
        if embedded.session_id != expected_session_id || *embedded.shutdown.borrow() {
            return Err(SandboxError::sandbox_stopped(sandbox_id));
        }

        let refresh_manager = GrantRefreshManager::with_config(
            embedded.proxy.clone(),
            Arc::clone(&self.secret_registry),
            self.refresh_config.clone(),
        );
        let new_session = ScbSandboxSession {
            sandbox_id,
            proxy: embedded.proxy,
            refresh_manager,
            shutdown_rx: embedded.shutdown.clone(),
            lifecycle_gate: Arc::new(AsyncMutex::new(false)),
            grant_envs: BTreeMap::new(),
        };

        let inserted = {
            let mut guard = self.inner.lock().await;
            if let std::collections::btree_map::Entry::Vacant(entry) =
                guard.entry(expected_session_id)
            {
                entry.insert(new_session);
                true
            } else {
                false
            }
        };
        if !inserted {
            // Another task raced and registered this session first.
            return Ok(());
        }

        // Tie background grant refresh and proxy grant revocation directly to the
        // session's network-handle shutdown signal so spontaneous VM crashes
        // (`Running` -> `Failed`) immediately halt refreshes without waiting for
        // a poll or a subsequent HTTP request.
        let registry = self.clone();
        let mut shutdown_rx = embedded.shutdown;
        tokio::spawn(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            registry.teardown_session(expected_session_id).await;
        });

        Ok(())
    }
}

fn scb_error_to_sandbox(error: ScbError) -> SandboxError {
    match error.code {
        ErrorCode::Unsupported => SandboxError::unsupported(error.message),
        ErrorCode::GrantConflict => SandboxError::conflict(error.message),
        ErrorCode::InvalidGrant | ErrorCode::MalformedPath | ErrorCode::DuplicateSlot => {
            SandboxError::invalid_request(error.message)
        }
        ErrorCode::UpstreamFailed
        | ErrorCode::AuthorityMismatch
        | ErrorCode::PlaceholderMisbound
        | ErrorCode::GrantExpired
        | ErrorCode::GrantRevoked
        | ErrorCode::EndpointDenied
        | ErrorCode::PlaintextRefused => SandboxError::provider(error.message),
    }
}

/// Cloned handle to a live SCB session that serializes terminal grant commits
/// against concurrent teardown or network shutdown.
struct GuardedScbSession {
    session_id: SessionId,
    refresh_manager: GrantRefreshManager,
    proxy: ScbProxy,
    lifecycle_gate: Arc<AsyncMutex<bool>>,
    shutdown_rx: watch::Receiver<bool>,
}

impl GuardedScbSession {
    async fn prepare_grants(
        &self,
        authoring_grants: Vec<AuthoringGrant>,
    ) -> Result<PreparedGrants, SandboxError> {
        self.refresh_manager
            .prepare_grants(authoring_grants)
            .await
            .map_err(scb_error_to_sandbox)
    }

    /// Commit prepared grants into the embedded proxy and registry only if the
    /// session has not been torn down, shut down, or deregistered while secrets
    /// were resolving or guest files were being written.
    async fn commit_prepared_if_alive(
        &self,
        registry: &ScbRegistry,
        prepared: PreparedGrants,
        rendered: RenderedBundle,
    ) -> Result<Option<PutGrantsResponse>, SandboxError> {
        let torn_down = self.lifecycle_gate.lock().await;
        let still_registered = {
            let guard = registry.inner.lock().await;
            guard.contains_key(&self.session_id)
        };
        if *torn_down || *self.shutdown_rx.borrow() || !still_registered {
            return Ok(None);
        }

        let resolved_grants = self
            .refresh_manager
            .commit_prepared_grants(prepared)
            .await
            .map_err(scb_error_to_sandbox)?;
        let per_grant_envs = collect_grant_envs(&resolved_grants, &rendered.per_grant_envs);

        let mut guard = registry.inner.lock().await;
        if *self.shutdown_rx.borrow() {
            drop(guard);
            self.refresh_manager.shutdown().await;
            let _ = self.proxy.revoke_all_grants().await;
            return Ok(None);
        }
        let Some(session) = guard.get_mut(&self.session_id) else {
            drop(guard);
            self.refresh_manager.shutdown().await;
            let _ = self.proxy.revoke_all_grants().await;
            return Ok(None);
        };
        session.grant_envs = per_grant_envs;
        Ok(Some(PutGrantsResponse {
            grants: self.proxy.store().summaries(),
            env: rendered.merged_env,
            files: rendered.file_paths,
        }))
    }
}

impl ScbRegistry {
    async fn open_guarded_session(
        &self,
        provider: &Arc<dyn SandboxProvider>,
        sandbox_id: SandboxId,
        session_id: SessionId,
    ) -> Result<Option<GuardedScbSession>, SandboxError> {
        self.ensure_session(provider, sandbox_id, session_id)
            .await?;
        let handle = {
            let guard = self.inner.lock().await;
            let session = guard.get(&session_id).ok_or_else(|| {
                SandboxError::provider(format!("missing SCB session for session {session_id}"))
            })?;
            GuardedScbSession {
                session_id,
                refresh_manager: session.refresh_manager.clone(),
                proxy: session.proxy.clone(),
                lifecycle_gate: Arc::clone(&session.lifecycle_gate),
                shutdown_rx: session.shutdown_rx.clone(),
            }
        };
        if *handle.shutdown_rx.borrow() {
            return Ok(None);
        }
        Ok(Some(handle))
    }
}

async fn acquire_running_scb_session(
    state: &DaemonState,
    target: SessionTarget,
) -> Result<ActiveSessionGuard, SandboxError> {
    let lifecycle = state.sandbox_lifecycle.lock(target.sandbox_id()).await;
    let sandbox = state.provider.get_sandbox(target.sandbox_id()).await?;
    if sandbox.status == SandboxStatus::Failed {
        state.scb.teardown_sandbox(target.sandbox_id()).await;
    }
    let active = ActiveSessionGuard::from_locked(lifecycle, target, sandbox)?;
    ensure_sandbox_running(active.sandbox(), active.sandbox_id())?;
    Ok(active)
}

/// Reject external host-side secret references (`env://`, `op://`, etc.) when called with a
/// session-scoped bearer token so a single-session delegate cannot resolve or exfiltrate host
/// daemon credentials; session owners may still bind inline credentials they already possess.
#[allow(clippy::result_large_err)]
fn enforce_grant_secret_ref_authorization(
    principal: Option<&AuthPrincipal>,
    authoring_grants: &[AuthoringGrant],
) -> Result<(), Response> {
    if matches!(principal, Some(AuthPrincipal::Session(_))) {
        let has_host_secret_ref = authoring_grants.iter().any(|grant| {
            grant
                .bindings
                .values()
                .any(|binding| matches!(binding.secret, SecretRef::Ref { .. }))
        });
        if has_host_secret_ref {
            return Err(forbidden_response(
                "session-scoped tokens may only bind inline credentials; external host secret references (env://, op://) require the daemon admin token",
            ));
        }
    }
    Ok(())
}

async fn put_session_grants(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    principal: Option<Extension<AuthPrincipal>>,
    request: Result<Json<SetGrantsPayload>, JsonRejection>,
) -> Result<Response, DaemonError> {
    let authoring_grants = match parse_grants_request(request, state.scb.admission_options) {
        Ok(grants) => grants,
        Err(response) => return Ok(response),
    };
    if let Err(response) = enforce_grant_secret_ref_authorization(
        principal.as_ref().map(|Extension(p)| p),
        &authoring_grants,
    ) {
        return Ok(response);
    }
    let target = SessionTarget::resolve_pinned(&state, &session_id).await?;
    let lifecycle_state = state.clone();
    let response = state
        .run_admitted_mutation("set session grants", move || async move {
            apply_sandbox_grants(&lifecycle_state, target, authoring_grants).await
        })
        .await??;

    Ok((StatusCode::OK, Json(response)).into_response())
}

async fn put_sandbox_grants(
    State(state): State<DaemonState>,
    Path(id): Path<String>,
    principal: Option<Extension<AuthPrincipal>>,
    request: Result<Json<SetGrantsPayload>, JsonRejection>,
) -> Result<Response, DaemonError> {
    let authoring_grants = match parse_grants_request(request, state.scb.admission_options) {
        Ok(grants) => grants,
        Err(response) => return Ok(response),
    };
    if let Err(response) = enforce_grant_secret_ref_authorization(
        principal.as_ref().map(|Extension(p)| p),
        &authoring_grants,
    ) {
        return Ok(response);
    }
    let target = SessionTarget::resolve_alias(&state, &id).await?;
    let lifecycle_state = state.clone();
    let response = state
        .run_admitted_mutation("set sandbox grants", move || async move {
            apply_sandbox_grants(&lifecycle_state, target, authoring_grants).await
        })
        .await??;

    Ok((StatusCode::OK, Json(response)).into_response())
}

#[allow(clippy::result_large_err)]
fn parse_grants_request(
    request: Result<Json<SetGrantsPayload>, JsonRejection>,
    admission_options: AdmissionOptions,
) -> Result<Vec<AuthoringGrant>, Response> {
    let payload = match request {
        Ok(Json(payload)) => payload,
        // Never echo serde_json's error detail because it may quote raw inline secret tokens.
        Err(JsonRejection::JsonDataError(_) | JsonRejection::JsonSyntaxError(_)) => {
            return Err(DaemonError::from(SandboxError::invalid_request(
                "invalid grants request JSON",
            ))
            .into_response());
        }
        Err(error) => return Err(error.into_response()),
    };
    let raw_grants = payload.into_raw_grants();
    let authoring_grants = parse_authoring_grants_with_options(&raw_grants, admission_options)
        .map_err(|err| DaemonError::from(scb_error_to_sandbox(err)).into_response())?;
    validate_authoring_guest_templates(&authoring_grants)
        .map_err(|err| DaemonError::from(err).into_response())?;
    Ok(authoring_grants)
}

async fn apply_sandbox_grants(
    lifecycle_state: &DaemonState,
    target: SessionTarget,
    authoring_grants: Vec<AuthoringGrant>,
) -> Result<PutGrantsResponse, SandboxError> {
    let active = acquire_running_scb_session(lifecycle_state, target).await?;
    let sandbox_id = active.sandbox_id();
    let session_id = active.session_id();

    let Some(guarded_session) = lifecycle_state
        .scb
        .open_guarded_session(&lifecycle_state.provider, sandbox_id, session_id)
        .await?
    else {
        lifecycle_state.scb.teardown_session(session_id).await;
        return Err(session_terminated_error(lifecycle_state, target).await);
    };

    let prepared = guarded_session.prepare_grants(authoring_grants).await?;
    let mut rendered = render_all_guest_artifacts(prepared.resolved())?;

    if !rendered.file_writes.is_empty() {
        lifecycle_state
            .provider
            .write_files(
                sandbox_id,
                WriteFilesRequest {
                    files: std::mem::take(&mut rendered.file_writes),
                },
            )
            .await?;
    }

    let Some(response) = guarded_session
        .commit_prepared_if_alive(&lifecycle_state.scb, prepared, rendered)
        .await?
    else {
        lifecycle_state.scb.teardown_session(session_id).await;
        return Err(session_terminated_error(lifecycle_state, target).await);
    };

    Ok(response)
}

async fn session_terminated_error(
    lifecycle_state: &DaemonState,
    target: SessionTarget,
) -> SandboxError {
    let sandbox_id = target.sandbox_id();
    if let Ok(sandbox) = lifecycle_state.provider.get_sandbox(sandbox_id).await {
        if let Err(err) = target.verify_current(&sandbox) {
            return err;
        }
        if let Err(err) = ensure_sandbox_running(&sandbox, sandbox_id) {
            return err;
        }
    }
    SandboxError::sandbox_stopped(sandbox_id)
}

async fn ensure_scb_supported(
    provider: &Arc<dyn SandboxProvider>,
    sandbox_id: SandboxId,
) -> Result<(), SandboxError> {
    if provider.embedded_scb_session(sandbox_id).await?.is_none() {
        return Err(SandboxError::unsupported(
            "sandbox credential binding requires the in-process smoltcp network stack",
        ));
    }
    Ok(())
}

async fn get_session_grants(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    let target = SessionTarget::resolve_pinned(&state, &session_id).await?;
    list_grants_for_target(&state, target).await
}

async fn get_sandbox_grants(
    State(state): State<DaemonState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    let target = SessionTarget::resolve_alias(&state, &id).await?;
    list_grants_for_target(&state, target).await
}

async fn list_grants_for_target(
    state: &DaemonState,
    target: SessionTarget,
) -> Result<Json<ListGrantsResponse>, DaemonError> {
    let sandbox_id = target.sandbox_id();
    let sandbox = state.provider.get_sandbox(sandbox_id).await?;
    let pinned = target.verify_current(&sandbox)?;
    if matches!(
        sandbox.status,
        SandboxStatus::Stopped | SandboxStatus::Failed
    ) {
        state.scb.teardown_sandbox(sandbox_id).await;
        return Ok(Json(ListGrantsResponse { grants: Vec::new() }));
    }
    ensure_scb_supported(&state.provider, sandbox_id).await?;
    let grants = state.scb.get_summaries(pinned.session_id).await;
    Ok(Json(ListGrantsResponse { grants }))
}

async fn delete_session_grant(
    State(state): State<DaemonState>,
    Path((session_id, grant_id)): Path<(String, String)>,
) -> Result<Response, DaemonError> {
    let target = SessionTarget::resolve_pinned(&state, &session_id).await?;
    delete_grant_for_target(state, target, grant_id).await
}

async fn delete_sandbox_grant(
    State(state): State<DaemonState>,
    Path((id, grant_id)): Path<(String, String)>,
) -> Result<Response, DaemonError> {
    let target = SessionTarget::resolve_alias(&state, &id).await?;
    delete_grant_for_target(state, target, grant_id).await
}

async fn delete_grant_for_target(
    state: DaemonState,
    target: SessionTarget,
    grant_id: String,
) -> Result<Response, DaemonError> {
    let lifecycle_state = state.clone();
    let outcome = state
        .run_admitted_mutation("revoke sandbox grant", move || async move {
            let lifecycle = lifecycle_state
                .sandbox_lifecycle
                .lock(target.sandbox_id())
                .await;
            let sandbox = lifecycle_state
                .provider
                .get_sandbox(target.sandbox_id())
                .await?;
            if sandbox.status == SandboxStatus::Failed {
                lifecycle_state
                    .scb
                    .teardown_sandbox(target.sandbox_id())
                    .await;
            }
            let active = ActiveSessionGuard::from_locked(lifecycle, target, sandbox)?;
            ensure_scb_supported(&lifecycle_state.provider, active.sandbox_id()).await?;
            ensure_sandbox_running(active.sandbox(), active.sandbox_id())?;
            let session_id = active.session_id();

            let refresh_manager = {
                let guard = lifecycle_state.scb.inner.lock().await;
                guard
                    .get(&session_id)
                    .map(|session| session.refresh_manager.clone())
            };
            let Some(refresh_manager) = refresh_manager else {
                return Ok::<_, SandboxError>(None);
            };
            let removed = refresh_manager.revoke_grant(&grant_id).await;
            if !removed {
                return Ok(None);
            }

            let proxy = {
                let mut guard = lifecycle_state.scb.inner.lock().await;
                let Some(session) = guard.get_mut(&session_id) else {
                    return Ok(None);
                };
                session.grant_envs.remove(&grant_id);
                session.proxy.clone()
            };

            Ok(Some(DeleteGrantResponse {
                revoked: true,
                grant_id,
                grants: proxy.store().summaries(),
            }))
        })
        .await??;

    match outcome {
        Some(body) => Ok((StatusCode::OK, Json(body)).into_response()),
        None => Ok((
            StatusCode::NOT_FOUND,
            Json(json!({
                "code": "grant_not_found",
                "message": "grant not found",
                "error": {
                    "code": "grant_not_found",
                    "message": "grant not found",
                }
            })),
        )
            .into_response()),
    }
}

fn ensure_sandbox_running(
    sandbox: &SandboxInfo,
    sandbox_id: SandboxId,
) -> Result<(), SandboxError> {
    match sandbox.status {
        SandboxStatus::Running => Ok(()),
        SandboxStatus::Stopped => Err(SandboxError::sandbox_stopped(sandbox_id)),
        _ => Err(SandboxError::invalid_request(format!(
            "sandbox is not running: {sandbox_id}"
        ))),
    }
}

fn normalize_guest_file_path(raw: &str) -> Result<String, SandboxError> {
    validate_file_path(raw)?;
    if raw.contains('\\') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SandboxError::invalid_request(format!(
            "invalid guest file path '{raw}'"
        )));
    }
    if raw.ends_with('/') {
        return Err(SandboxError::invalid_request(format!(
            "guest file path must not end with '/': '{raw}'"
        )));
    }
    let absolute = raw.starts_with('/');
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(SandboxError::invalid_request(format!(
            "invalid guest file path '{raw}'"
        )));
    }
    let joined = parts.join("/");
    if absolute {
        Ok(format!("/{joined}"))
    } else {
        Ok(joined)
    }
}

fn validate_authoring_guest_templates(grants: &[AuthoringGrant]) -> Result<(), SandboxError> {
    for grant in grants {
        if grant.mode == GrantMode::Inject {
            // Per SCB §4.1 / ADM-02, `mode: "inject"` ignores guest `env`/`files` templates.
            continue;
        }
        for cred in &grant.profile.credentials {
            for file in &cred.files {
                let _ = normalize_guest_file_path(&file.path)?;
            }
        }
    }
    Ok(())
}

struct RenderedBundle {
    per_grant_envs: Vec<BTreeMap<String, String>>,
    merged_env: BTreeMap<String, String>,
    file_writes: Vec<FileWrite>,
    file_paths: Vec<String>,
}

fn render_all_guest_artifacts(grants: &[ResolvedGrant]) -> Result<RenderedBundle, SandboxError> {
    let mut per_grant_envs = Vec::with_capacity(grants.len());
    let mut merged_env = BTreeMap::<String, String>::new();
    let mut merged_files = BTreeMap::<String, RenderedGuestFile>::new();

    for grant in grants {
        let rendered = render_guest_artifacts(grant).map_err(scb_error_to_sandbox)?;
        for (key, value) in &rendered.env {
            if let Some(prev) = merged_env.get(key) {
                if prev != value {
                    return Err(SandboxError::invalid_request(format!(
                        "conflicting rendered env var '{key}' across grants"
                    )));
                }
            }
            merged_env.insert(key.clone(), value.clone());
        }
        for file in rendered.files {
            let norm_path = normalize_guest_file_path(&file.path)?;
            if let Some(prev) = merged_files.get(&norm_path) {
                if prev.content != file.content || prev.mode != file.mode {
                    return Err(SandboxError::invalid_request(format!(
                        "conflicting rendered guest file '{norm_path}' across grants"
                    )));
                }
            }
            merged_files.insert(norm_path, file);
        }
        per_grant_envs.push(rendered.env);
    }

    let mut file_writes = Vec::with_capacity(merged_files.len());
    let mut file_paths = Vec::with_capacity(merged_files.len());
    for (path, file) in merged_files {
        let mode = file.mode.map(u32::from);
        file_paths.push(path.clone());
        file_writes.push(FileWrite {
            path,
            contents_base64: BASE64_STANDARD.encode(file.content.as_bytes()),
            mode,
        });
    }

    Ok(RenderedBundle {
        per_grant_envs,
        merged_env,
        file_writes,
        file_paths,
    })
}

fn collect_grant_envs(
    grants: &[ResolvedGrant],
    per_grant_envs: &[BTreeMap<String, String>],
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut envs = BTreeMap::new();
    for (grant, env) in grants.iter().zip(per_grant_envs.iter()) {
        envs.insert(grant.grant_id.clone(), env.clone());
    }
    envs
}
