//! Per-sandbox embedded SCB grant registry and `/v1/local/sandboxes/{id}/grants` handlers.

use crate::{sandbox_sdk::resolve_sdk_sandbox_id, DaemonError, DaemonState};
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
    SandboxStatus, WriteFilesRequest,
};
use guest_sandbox_scb::{
    parse_authoring_grants, render_guest_artifacts, AuthoringGrant, EnvSecretSource, ErrorCode,
    GrantMode, GrantRefreshConfig, GrantRefreshManager, GrantSummary, OnePasswordSecretSource,
    RenderedGuestFile, ResolvedGrant, ScbError, ScbProxy, SecretResolverRegistry,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Mutex as AsyncMutex;

/// Add additive `/v1/local/sandboxes/{id}/grants` routes to the daemon router.
pub(crate) fn add_routes(router: Router<DaemonState>) -> Router<DaemonState> {
    router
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

/// Per-sandbox SCB grant session registry owned by [`DaemonState`].
#[derive(Clone)]
pub(crate) struct ScbRegistry {
    inner: Arc<AsyncMutex<BTreeMap<SandboxId, ScbSandboxSession>>>,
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
    proxy: ScbProxy,
    refresh_manager: GrantRefreshManager,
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

    pub(crate) async fn merged_env(&self, sandbox_id: SandboxId) -> BTreeMap<String, String> {
        let guard = self.inner.lock().await;
        guard
            .get(&sandbox_id)
            .map(ScbSandboxSession::merged_env)
            .unwrap_or_default()
    }

    pub(crate) async fn teardown_sandbox(&self, sandbox_id: SandboxId) {
        let session = {
            let mut guard = self.inner.lock().await;
            guard.remove(&sandbox_id)
        };
        if let Some(session) = session {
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

    async fn get_summaries(&self, sandbox_id: SandboxId) -> Vec<GrantSummary> {
        let guard = self.inner.lock().await;
        guard
            .get(&sandbox_id)
            .map(|session| session.proxy.store().summaries())
            .unwrap_or_default()
    }

    async fn ensure_session(
        &self,
        provider: &Arc<dyn SandboxProvider>,
        sandbox_id: SandboxId,
    ) -> Result<(), SandboxError> {
        {
            let guard = self.inner.lock().await;
            if guard.contains_key(&sandbox_id) {
                return Ok(());
            }
        }

        let Some(proxy) = provider.embedded_scb_proxy(sandbox_id).await? else {
            return Err(SandboxError::unsupported(
                "sandbox credential binding requires the in-process smoltcp network stack",
            ));
        };

        let refresh_manager = GrantRefreshManager::with_config(
            proxy.clone(),
            Arc::clone(&self.secret_registry),
            self.refresh_config.clone(),
        );
        let new_session = ScbSandboxSession {
            proxy,
            refresh_manager,
            grant_envs: BTreeMap::new(),
        };

        let mut guard = self.inner.lock().await;
        if guard.contains_key(&sandbox_id) {
            drop(guard);
            new_session.shutdown().await;
            return Ok(());
        }
        guard.insert(sandbox_id, new_session);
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

async fn put_sandbox_grants(
    State(state): State<DaemonState>,
    Path(id): Path<String>,
    request: Result<Json<SetGrantsPayload>, JsonRejection>,
) -> Result<Response, DaemonError> {
    let payload = match request {
        Ok(Json(payload)) => payload,
        // Never echo serde_json's error detail because it may quote raw inline secret tokens.
        Err(JsonRejection::JsonDataError(_) | JsonRejection::JsonSyntaxError(_)) => {
            return Err(SandboxError::invalid_request("invalid grants request JSON").into());
        }
        Err(error) => return Ok(error.into_response()),
    };
    let raw_grants = payload.into_raw_grants();
    let authoring_grants = parse_authoring_grants(&raw_grants).map_err(scb_error_to_sandbox)?;
    validate_authoring_guest_templates(&authoring_grants)?;

    let sandbox_id = resolve_sdk_sandbox_id(&state, &id).await?;
    let lifecycle_state = state.clone();
    let response = state
        .run_admitted_mutation("set sandbox grants", move || async move {
            apply_sandbox_grants(&lifecycle_state, sandbox_id, authoring_grants).await
        })
        .await??;

    Ok((StatusCode::OK, Json(response)).into_response())
}

async fn apply_sandbox_grants(
    lifecycle_state: &DaemonState,
    sandbox_id: SandboxId,
    authoring_grants: Vec<AuthoringGrant>,
) -> Result<PutGrantsResponse, SandboxError> {
    let _lifecycle = lifecycle_state.sandbox_lifecycle.lock(sandbox_id).await;
    let sandbox = lifecycle_state.provider.get_sandbox(sandbox_id).await?;
    if sandbox.status == SandboxStatus::Failed {
        lifecycle_state.scb.teardown_sandbox(sandbox_id).await;
    }
    ensure_sandbox_running(&sandbox, sandbox_id)?;

    lifecycle_state
        .scb
        .ensure_session(&lifecycle_state.provider, sandbox_id)
        .await?;

    let (refresh_manager, proxy) = {
        let guard = lifecycle_state.scb.inner.lock().await;
        let session = guard.get(&sandbox_id).ok_or_else(|| {
            SandboxError::provider(format!("missing SCB session for sandbox {sandbox_id}"))
        })?;
        (session.refresh_manager.clone(), session.proxy.clone())
    };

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

    let resolved_grants = refresh_manager
        .commit_prepared_grants(prepared)
        .await
        .map_err(scb_error_to_sandbox)?;
    let per_grant_envs = collect_grant_envs(&resolved_grants, &rendered.per_grant_envs);

    {
        let mut guard = lifecycle_state.scb.inner.lock().await;
        if let Some(session) = guard.get_mut(&sandbox_id) {
            session.grant_envs = per_grant_envs;
        }
    }

    Ok(PutGrantsResponse {
        grants: proxy.store().summaries(),
        env: rendered.merged_env,
        files: rendered.file_paths,
    })
}

async fn ensure_scb_supported(
    provider: &Arc<dyn SandboxProvider>,
    sandbox_id: SandboxId,
) -> Result<(), SandboxError> {
    if provider.embedded_scb_proxy(sandbox_id).await?.is_none() {
        return Err(SandboxError::unsupported(
            "sandbox credential binding requires the in-process smoltcp network stack",
        ));
    }
    Ok(())
}

async fn get_sandbox_grants(
    State(state): State<DaemonState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, DaemonError> {
    let sandbox_id = resolve_sdk_sandbox_id(&state, &id).await?;
    let sandbox = state.provider.get_sandbox(sandbox_id).await?;
    if matches!(
        sandbox.status,
        SandboxStatus::Stopped | SandboxStatus::Failed
    ) {
        state.scb.teardown_sandbox(sandbox_id).await;
    }
    ensure_scb_supported(&state.provider, sandbox_id).await?;
    let grants = state.scb.get_summaries(sandbox_id).await;
    Ok(Json(ListGrantsResponse { grants }))
}

async fn delete_sandbox_grant(
    State(state): State<DaemonState>,
    Path((id, grant_id)): Path<(String, String)>,
) -> Result<Response, DaemonError> {
    let sandbox_id = resolve_sdk_sandbox_id(&state, &id).await?;
    let lifecycle_state = state.clone();
    let outcome = state
        .run_admitted_mutation("revoke sandbox grant", move || async move {
            let _lifecycle = lifecycle_state.sandbox_lifecycle.lock(sandbox_id).await;
            let sandbox = lifecycle_state.provider.get_sandbox(sandbox_id).await?;
            if sandbox.status == SandboxStatus::Failed {
                lifecycle_state.scb.teardown_sandbox(sandbox_id).await;
            }
            ensure_scb_supported(&lifecycle_state.provider, sandbox_id).await?;
            ensure_sandbox_running(&sandbox, sandbox_id)?;

            let refresh_manager = {
                let guard = lifecycle_state.scb.inner.lock().await;
                guard
                    .get(&sandbox_id)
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
                let Some(session) = guard.get_mut(&sandbox_id) else {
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
