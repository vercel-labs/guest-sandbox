//! Per-session embedded SCB grant registry and `/v1/local/sessions/{session_id}/grants`
//! (plus backward-compatible `/v1/local/sandboxes/{id}/grants`) handlers.

use crate::{
    sandbox_sdk::{resolve_active_sdk_session, resolve_sdk_sandbox_id},
    DaemonError, DaemonState,
};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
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
    parse_authoring_grants, render_guest_artifacts, AuthoringGrant, EnvSecretSource, ErrorCode,
    GrantMode, GrantRefreshConfig, GrantRefreshManager, GrantSummary, OnePasswordSecretSource,
    RenderedGuestFile, ResolvedGrant, ScbError, ScbProxy, SecretResolverRegistry,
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
}

impl Default for ScbRegistry {
    fn default() -> Self {
        Self {
            inner: Arc::new(AsyncMutex::new(BTreeMap::new())),
            secret_registry: default_secret_resolver_registry(),
            refresh_config: GrantRefreshConfig::default(),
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

/// Resolve a `/v1/local/sandboxes/{id}/grants` target.
///
/// Accepts a `SessionId` (with strict active-session fencing), a sandbox UUID,
/// or a sandbox name (targeting the sandbox's current session).
async fn resolve_sandbox_alias_target(
    state: &DaemonState,
    id: &str,
) -> Result<(SandboxId, Option<SessionId>), SandboxError> {
    if id.parse::<SessionId>().is_ok() {
        let (sandbox_id, session_id) = resolve_active_sdk_session(state, id).await?;
        Ok((sandbox_id, Some(session_id)))
    } else {
        let sandbox_id = resolve_sdk_sandbox_id(state, id).await?;
        Ok((sandbox_id, None))
    }
}

async fn put_session_grants(
    State(state): State<DaemonState>,
    Path(session_id): Path<String>,
    request: Result<Json<SetGrantsPayload>, JsonRejection>,
) -> Result<Response, DaemonError> {
    let authoring_grants = match parse_grants_request(request) {
        Ok(grants) => grants,
        Err(response) => return Ok(response),
    };
    let (sandbox_id, pinned_session_id) = resolve_active_sdk_session(&state, &session_id).await?;
    let lifecycle_state = state.clone();
    let response = state
        .run_admitted_mutation("set session grants", move || async move {
            apply_sandbox_grants(
                &lifecycle_state,
                sandbox_id,
                Some(pinned_session_id),
                authoring_grants,
            )
            .await
        })
        .await??;

    Ok((StatusCode::OK, Json(response)).into_response())
}

async fn put_sandbox_grants(
    State(state): State<DaemonState>,
    Path(id): Path<String>,
    request: Result<Json<SetGrantsPayload>, JsonRejection>,
) -> Result<Response, DaemonError> {
    let authoring_grants = match parse_grants_request(request) {
        Ok(grants) => grants,
        Err(response) => return Ok(response),
    };
    let (sandbox_id, pinned_session_id) = resolve_sandbox_alias_target(&state, &id).await?;
    let lifecycle_state = state.clone();
    let response = state
        .run_admitted_mutation("set sandbox grants", move || async move {
            apply_sandbox_grants(
                &lifecycle_state,
                sandbox_id,
                pinned_session_id,
                authoring_grants,
            )
            .await
        })
        .await??;

    Ok((StatusCode::OK, Json(response)).into_response())
}

#[allow(clippy::result_large_err)]
fn parse_grants_request(
    request: Result<Json<SetGrantsPayload>, JsonRejection>,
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
    let authoring_grants = parse_authoring_grants(&raw_grants)
        .map_err(|err| DaemonError::from(scb_error_to_sandbox(err)).into_response())?;
    validate_authoring_guest_templates(&authoring_grants)
        .map_err(|err| DaemonError::from(err).into_response())?;
    Ok(authoring_grants)
}

async fn apply_sandbox_grants(
    lifecycle_state: &DaemonState,
    sandbox_id: SandboxId,
    pinned_session_id: Option<SessionId>,
    authoring_grants: Vec<AuthoringGrant>,
) -> Result<PutGrantsResponse, SandboxError> {
    let _lifecycle = lifecycle_state.sandbox_lifecycle.lock(sandbox_id).await;
    let sandbox = lifecycle_state.provider.get_sandbox(sandbox_id).await?;
    if sandbox.status == SandboxStatus::Failed {
        lifecycle_state.scb.teardown_sandbox(sandbox_id).await;
    }
    if let Some(expected) = pinned_session_id {
        if sandbox.current_session_id != expected {
            return Err(SandboxError::sandbox_stopped(sandbox_id));
        }
    }
    ensure_sandbox_running(&sandbox, sandbox_id)?;
    let session_id = sandbox.current_session_id;

    lifecycle_state
        .scb
        .ensure_session(&lifecycle_state.provider, sandbox_id, session_id)
        .await?;

    let (refresh_manager, proxy, lifecycle_gate, shutdown_rx) = {
        let guard = lifecycle_state.scb.inner.lock().await;
        let session = guard.get(&session_id).ok_or_else(|| {
            SandboxError::provider(format!("missing SCB session for session {session_id}"))
        })?;
        (
            session.refresh_manager.clone(),
            session.proxy.clone(),
            Arc::clone(&session.lifecycle_gate),
            session.shutdown_rx.clone(),
        )
    };
    if *shutdown_rx.borrow() {
        lifecycle_state.scb.teardown_session(session_id).await;
        return Err(session_terminated_error(lifecycle_state, sandbox_id, pinned_session_id).await);
    }

    let prepared = refresh_manager
        .prepare_grants(authoring_grants)
        .await
        .map_err(scb_error_to_sandbox)?;
    let rendered = render_all_guest_artifacts(prepared.resolved())?;

    if !rendered.file_writes.is_empty() {
        lifecycle_state
            .provider
            .write_files(
                sandbox_id,
                WriteFilesRequest {
                    files: rendered.file_writes,
                },
            )
            .await?;
    }

    // Hold `lifecycle_gate` across proxy commit so crash-triggered teardown cannot
    // complete while we are installing grants into the proxy, and refuse to commit
    // if teardown or network shutdown already fired while secrets were resolving.
    let committed = {
        let torn_down = lifecycle_gate.lock().await;
        let still_registered = {
            let guard = lifecycle_state.scb.inner.lock().await;
            guard.contains_key(&session_id)
        };
        if *torn_down || *shutdown_rx.borrow() || !still_registered {
            None
        } else {
            let resolved_grants = refresh_manager
                .commit_prepared_grants(prepared)
                .await
                .map_err(scb_error_to_sandbox)?;
            let per_grant_envs = collect_grant_envs(&resolved_grants, &rendered.per_grant_envs);

            let mut guard = lifecycle_state.scb.inner.lock().await;
            if *shutdown_rx.borrow() {
                drop(guard);
                refresh_manager.shutdown().await;
                let _ = proxy.revoke_all_grants().await;
                None
            } else if let Some(session) = guard.get_mut(&session_id) {
                session.grant_envs = per_grant_envs;
                Some(PutGrantsResponse {
                    grants: proxy.store().summaries(),
                    env: rendered.merged_env,
                    files: rendered.file_paths,
                })
            } else {
                drop(guard);
                refresh_manager.shutdown().await;
                let _ = proxy.revoke_all_grants().await;
                None
            }
        }
    };

    let Some(response) = committed else {
        lifecycle_state.scb.teardown_session(session_id).await;
        return Err(session_terminated_error(lifecycle_state, sandbox_id, pinned_session_id).await);
    };

    Ok(response)
}

async fn session_terminated_error(
    lifecycle_state: &DaemonState,
    sandbox_id: SandboxId,
    pinned_session_id: Option<SessionId>,
) -> SandboxError {
    if let Ok(sandbox) = lifecycle_state.provider.get_sandbox(sandbox_id).await {
        if let Some(expected) = pinned_session_id {
            if sandbox.current_session_id != expected {
                return SandboxError::sandbox_stopped(sandbox_id);
            }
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
    let (sandbox_id, session_id) = resolve_active_sdk_session(&state, &session_id).await?;
    let sandbox = state.provider.get_sandbox(sandbox_id).await?;
    if sandbox.current_session_id != session_id {
        return Err(SandboxError::sandbox_stopped(sandbox_id).into());
    }
    if matches!(
        sandbox.status,
        SandboxStatus::Stopped | SandboxStatus::Failed
    ) {
        state.scb.teardown_sandbox(sandbox_id).await;
        return Ok(Json(ListGrantsResponse { grants: Vec::new() }));
    }
    ensure_scb_supported(&state.provider, sandbox_id).await?;
    let grants = state.scb.get_summaries(session_id).await;
    Ok(Json(ListGrantsResponse { grants }))
}

async fn get_sandbox_grants(
    State(state): State<DaemonState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    let (sandbox_id, pinned_session_id) = resolve_sandbox_alias_target(&state, &id).await?;
    let sandbox = state.provider.get_sandbox(sandbox_id).await?;
    if let Some(expected) = pinned_session_id {
        if sandbox.current_session_id != expected {
            return Err(SandboxError::sandbox_stopped(sandbox_id).into());
        }
    }
    if matches!(
        sandbox.status,
        SandboxStatus::Stopped | SandboxStatus::Failed
    ) {
        state.scb.teardown_sandbox(sandbox_id).await;
        return Ok(Json(ListGrantsResponse { grants: Vec::new() }));
    }
    ensure_scb_supported(&state.provider, sandbox_id).await?;
    let grants = state.scb.get_summaries(sandbox.current_session_id).await;
    Ok(Json(ListGrantsResponse { grants }))
}

async fn delete_session_grant(
    State(state): State<DaemonState>,
    Path((session_id, grant_id)): Path<(String, String)>,
) -> Result<Response, DaemonError> {
    let (sandbox_id, pinned_session_id) = resolve_active_sdk_session(&state, &session_id).await?;
    delete_grant_for_target(state, sandbox_id, Some(pinned_session_id), grant_id).await
}

async fn delete_sandbox_grant(
    State(state): State<DaemonState>,
    Path((id, grant_id)): Path<(String, String)>,
) -> Result<Response, DaemonError> {
    let (sandbox_id, pinned_session_id) = resolve_sandbox_alias_target(&state, &id).await?;
    delete_grant_for_target(state, sandbox_id, pinned_session_id, grant_id).await
}

async fn delete_grant_for_target(
    state: DaemonState,
    sandbox_id: SandboxId,
    pinned_session_id: Option<SessionId>,
    grant_id: String,
) -> Result<Response, DaemonError> {
    let lifecycle_state = state.clone();
    let outcome = state
        .run_admitted_mutation("revoke sandbox grant", move || async move {
            let _lifecycle = lifecycle_state.sandbox_lifecycle.lock(sandbox_id).await;
            let sandbox = lifecycle_state.provider.get_sandbox(sandbox_id).await?;
            if sandbox.status == SandboxStatus::Failed {
                lifecycle_state.scb.teardown_sandbox(sandbox_id).await;
            }
            if let Some(expected) = pinned_session_id {
                if sandbox.current_session_id != expected {
                    return Err(SandboxError::sandbox_stopped(sandbox_id));
                }
            }
            ensure_scb_supported(&lifecycle_state.provider, sandbox_id).await?;
            ensure_sandbox_running(&sandbox, sandbox_id)?;
            let session_id = sandbox.current_session_id;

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
        for cred in &grant.profile.credentials {
            if grant.mode == GrantMode::Inject && (!cred.env.is_empty() || !cred.files.is_empty()) {
                return Err(SandboxError::invalid_request(format!(
                    "credential '{}' has guest env/files templates without a placeholder",
                    cred.id
                )));
            }
            for file in &cred.files {
                let _ = normalize_guest_file_path(&file.path)?;
                parse_octal_mode(file.mode.as_deref())?;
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
        let mode = parse_octal_mode(file.mode.as_deref())?;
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

fn parse_octal_mode(raw: Option<&str>) -> Result<Option<u32>, SandboxError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SandboxError::invalid_request("file mode must not be empty"));
    }
    let parsed = u32::from_str_radix(trimmed, 8).map_err(|_| {
        SandboxError::invalid_request(format!("invalid octal file mode '{trimmed}'"))
    })?;
    if parsed > 0o777 {
        return Err(SandboxError::invalid_request(format!(
            "octal file mode '{trimmed}' out of range (max 0777)"
        )));
    }
    Ok(Some(parsed))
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
