//! Standalone HTTP daemon serving the `/v2/sandboxes` API.

mod expiry;
mod lifecycle;
#[cfg(target_os = "linux")]
mod linux_runtime;
mod pty_ws;
mod runtime_prep;
mod sandbox_sdk;
mod scb;
mod server;
mod session;
mod startup;
mod tokens;
#[cfg(target_os = "macos")]
mod vz_runtime;
#[cfg(target_os = "windows")]
mod windows_runtime;

#[cfg(test)]
mod tests;

pub use guest_sandbox_core::runtime::{ENV_INITRD, ENV_KERNEL, ENV_VMM_BINARY, ENV_VZ_RUNNER};
pub use guest_sandbox_core::{network_policy_to_dial_policy, redacted_policy_to_dial_policy};
pub use lifecycle::{run, run_in_memory, run_in_memory_with_listen};
#[cfg(target_os = "linux")]
pub use linux_runtime::{prepare_linux_runtime, LinuxRuntimeArtifacts};
pub use tokens::{SessionTokenRole, SessionTokenSummary};
#[cfg(target_os = "macos")]
pub use vz_runtime::{prepare_vz_runtime, VzRuntimeArtifacts};
#[cfg(target_os = "windows")]
pub use windows_runtime::{prepare_windows_runtime, WindowsRuntimeArtifacts};

pub(crate) use expiry::{
    poll_command_until_terminal, schedule_snapshot_expiry, COMMAND_READBACK_DEFAULT_TIMEOUT,
};

use axum::{
    extract::State,
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use expiry::{delete_sandbox_snapshots_with_provider, schedule_expiry};
use guest_sandbox_core::{
    normalize_sandbox_identity, CreateSandboxRequest, ResolvedSession, SandboxError,
    SandboxErrorCode, SandboxFeature, SandboxId, SandboxInfo, SandboxProvider, SandboxResult,
    SandboxStatus, SessionId, SANDBOX_SERVICE_GUEST_PORT,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
};
use tokio::sync::{
    Mutex as AsyncMutex, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock,
    Semaphore,
};

const DAEMON_SHUTTING_DOWN_MESSAGE: &str = "daemon is shutting down";
/// Wire version advertised in `/capabilities` under `credentialBroker.protocolVersion`.
const CREDENTIAL_BROKER_PROTOCOL_VERSION: u16 = 4;
/// Maximum number of concurrent interactive PTY WebSocket sessions served by a daemon.
const MAX_CONCURRENT_PTY_SESSIONS: usize = 16;

/// Listener transport mode for `guest-sandbox-daemon`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, clap::ValueEnum)]
pub enum DaemonListenMode {
    /// Listen only on an owner-only local Unix domain socket (default).
    #[default]
    Uds,
    /// Listen on both an owner-only Unix domain socket and loopback TCP (`127.0.0.1:0`).
    Dual,
    /// Listen only on loopback TCP (`127.0.0.1:0`).
    Tcp,
}

impl DaemonListenMode {
    /// Returns `true` when this mode binds the owner-only Unix domain socket listener.
    #[must_use]
    pub const fn binds_uds(self) -> bool {
        matches!(self, Self::Uds | Self::Dual)
    }

    /// Returns `true` when this mode binds the loopback TCP (`127.0.0.1:0`) listener.
    #[must_use]
    pub const fn binds_tcp(self) -> bool {
        matches!(self, Self::Dual | Self::Tcp)
    }
}

/// Startup configuration for a standalone `guest-sandbox` daemon instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonConfig {
    /// Private instance directory owned by this daemon and its pinned base image.
    pub instance_dir: PathBuf,
    /// Path to the base pure-OCI ext4 disk image cloned and verified for this instance.
    /// When `None`, the pinned default `node24` ext4 image is used (and auto-pulled if absent).
    pub image: Option<PathBuf>,
    /// Optional explicit path to a protocol-1 `guest-sandbox-vz` Swift runner binary (macOS).
    pub vz_runner: Option<PathBuf>,
    /// Optional explicit path to a VMM binary (`firecracker` on Linux, `openvmm.exe` on Windows).
    pub vmm_binary: Option<PathBuf>,
    /// Optional explicit path to the guest Linux kernel (`vmlinux-<arch>`).
    pub kernel: Option<PathBuf>,
    /// Optional explicit path to the guest initramfs (`initrd-<arch>.cpio.gz`).
    pub initrd: Option<PathBuf>,
    /// Disable automatic GHCR downloads of missing runtime/base-image artifacts.
    pub offline: bool,
    /// Transport listener mode (`uds` default, `dual`, or `tcp`).
    pub listen: DaemonListenMode,
}

/// Metadata advertised by the daemon on `/capabilities`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaemonMetadata {
    /// Verified `sha256:<hex>` digest of the pinned base disk image, when known.
    pub image_digest: Option<String>,
}

#[derive(Clone)]
pub(crate) struct MutationAdmission {
    pub(crate) closed: Arc<AtomicBool>,
    barrier: Arc<RwLock<()>>,
}

impl MutationAdmission {
    fn new() -> Self {
        Self {
            closed: Arc::new(AtomicBool::new(false)),
            barrier: Arc::new(RwLock::new(())),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    async fn admit(&self) -> Result<OwnedRwLockReadGuard<()>, SandboxError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SandboxError::conflict(DAEMON_SHUTTING_DOWN_MESSAGE));
        }
        let guard = Arc::clone(&self.barrier).read_owned().await;
        if self.closed.load(Ordering::SeqCst) {
            drop(guard);
            return Err(SandboxError::conflict(DAEMON_SHUTTING_DOWN_MESSAGE));
        }
        Ok(guard)
    }

    async fn quiesce(&self) -> OwnedRwLockWriteGuard<()> {
        Arc::clone(&self.barrier).write_owned().await
    }
}

/// Serializes lifecycle operations per sandbox so concurrent create, stop,
/// resume, update, and delete requests execute in a consistent order.
#[derive(Clone, Default)]
pub(crate) struct SandboxLifecycleLocks {
    locks: Arc<Mutex<BTreeMap<SandboxId, Weak<AsyncMutex<()>>>>>,
}

impl SandboxLifecycleLocks {
    pub(crate) async fn lock(&self, sandbox_id: SandboxId) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self
                .locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locks.retain(|_, lock| lock.strong_count() > 0);
            if let Some(lock) = locks.get(&sandbox_id).and_then(Weak::upgrade) {
                lock
            } else {
                let lock = Arc::new(AsyncMutex::new(()));
                locks.insert(sandbox_id, Arc::downgrade(&lock));
                lock
            }
        };
        lock.lock_owned().await
    }
}

/// Shared daemon application state.
#[derive(Clone)]
pub struct DaemonState {
    pub(crate) provider: Arc<dyn SandboxProvider>,
    pub(crate) metadata: DaemonMetadata,
    pub(crate) sandbox_lifecycle: SandboxLifecycleLocks,
    pub(crate) mutation_admission: MutationAdmission,
    pub(crate) scb: scb::ScbRegistry,
    pub(crate) session_tokens: tokens::SessionTokenStore,
    pub(crate) sdk_timeouts: Arc<sandbox_sdk::SdkCommandTimeouts>,
    pub(crate) shutdown_token: tokio_util::sync::CancellationToken,
    pub(crate) pty_sessions: Arc<Semaphore>,
}

impl DaemonState {
    /// Create daemon state from a sandbox provider.
    #[must_use]
    pub fn new(provider: impl SandboxProvider) -> Self {
        Self::from_arc(Arc::new(provider))
    }

    /// Create daemon state from a pre-wrapped sandbox provider.
    #[must_use]
    pub fn from_arc(provider: Arc<dyn SandboxProvider>) -> Self {
        Self {
            provider,
            metadata: DaemonMetadata::default(),
            sandbox_lifecycle: SandboxLifecycleLocks::default(),
            mutation_admission: MutationAdmission::new(),
            scb: scb::ScbRegistry::default(),
            session_tokens: tokens::SessionTokenStore::default(),
            sdk_timeouts: Arc::new(sandbox_sdk::SdkCommandTimeouts::default()),
            shutdown_token: tokio_util::sync::CancellationToken::new(),
            pty_sessions: Arc::new(Semaphore::new(MAX_CONCURRENT_PTY_SESSIONS)),
        }
    }

    /// Attach daemon metadata advertised on `/capabilities`.
    #[must_use]
    pub fn with_metadata(mut self, metadata: DaemonMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    /// Override [`guest_sandbox_scb::SecretResolverRegistry`] used by per-sandbox grant refresh (for tests).
    #[must_use]
    pub fn with_secret_resolver_registry(
        mut self,
        registry: Arc<guest_sandbox_scb::SecretResolverRegistry>,
    ) -> Self {
        self.scb = self.scb.with_secret_resolver_registry(registry);
        self
    }

    /// Override [`guest_sandbox_scb::GrantRefreshConfig`] used by per-sandbox background refresh managers (for tests).
    #[must_use]
    pub fn with_grant_refresh_config(
        mut self,
        config: guest_sandbox_scb::GrantRefreshConfig,
    ) -> Self {
        self.scb = self.scb.with_grant_refresh_config(config);
        self
    }

    /// Cancel active interactive PTY sessions (exposed for tests and graceful shutdown).
    pub fn cancel_shutdown_token(&self) {
        self.shutdown_token.cancel();
    }

    async fn admit_mutation(&self) -> Result<OwnedRwLockReadGuard<()>, SandboxError> {
        self.mutation_admission.admit().await
    }

    async fn run_admitted_mutation<T, Mutation, MutationFuture>(
        &self,
        mutation_name: &'static str,
        mutation: Mutation,
    ) -> Result<T, SandboxError>
    where
        T: Send + 'static,
        Mutation: FnOnce() -> MutationFuture + Send + 'static,
        MutationFuture: Future<Output = T> + Send + 'static,
    {
        let admission = self.admit_mutation().await?;
        tokio::spawn(async move {
            // Keep admission in the detached mutation so dropping an HTTP
            // handler cannot release shutdown quiescence before async or
            // spawn_blocking work has actually completed.
            let _admission = admission;
            mutation().await
        })
        .await
        .map_err(|error| SandboxError::provider(format!("{mutation_name} task failed: {error}")))
    }

    pub(crate) async fn run_admitted_provider_operation<T, Operation, OperationFuture>(
        &self,
        operation_name: &'static str,
        operation: Operation,
    ) -> Result<T, SandboxError>
    where
        T: Send + 'static,
        Operation: FnOnce(Arc<dyn SandboxProvider>) -> OperationFuture + Send + 'static,
        OperationFuture: Future<Output = SandboxResult<T>> + Send + 'static,
    {
        let provider = Arc::clone(&self.provider);
        self.run_admitted_mutation(operation_name, move || operation(provider))
            .await?
    }

    pub(crate) fn close_mutation_admission(&self) {
        self.mutation_admission.close();
    }

    pub(crate) async fn quiesce_mutations(&self) -> OwnedRwLockWriteGuard<()> {
        self.mutation_admission.quiesce().await
    }

    pub(crate) async fn create_sandbox(
        &self,
        request: CreateSandboxRequest,
    ) -> Result<SandboxInfo, SandboxError> {
        validate_unique_route_names(&request)?;
        let (requested_id, _) = normalize_sandbox_identity(request.id, request.name.as_deref())?;
        let state = self.clone();
        self.run_admitted_provider_operation("create sandbox", move |provider| async move {
            let reserved = match requested_id {
                Some(id) => Some(state.sandbox_lifecycle.lock(id).await),
                None => None,
            };
            let created = provider.create_sandbox(request).await?;
            let _lifecycle = match reserved {
                Some(guard) => guard,
                None => state.sandbox_lifecycle.lock(created.id).await,
            };
            schedule_expiry(state.clone(), created.id, created.expires_at_unix_ms);
            Ok(created)
        })
        .await
    }

    pub(crate) async fn fork_sandbox(
        &self,
        source_id: SandboxId,
        request: guest_sandbox_core::ForkSandboxRequest,
    ) -> Result<SandboxInfo, SandboxError> {
        let (requested_id, _) = normalize_sandbox_identity(request.id, request.name.as_deref())?;
        let state = self.clone();
        self.run_admitted_provider_operation("fork sandbox", move |provider| async move {
            let reserved = match requested_id {
                Some(id) if id != source_id => Some(state.sandbox_lifecycle.lock(id).await),
                _ => None,
            };
            let forked = provider.fork_sandbox(source_id, request).await?;
            let _lifecycle = match reserved {
                Some(guard) => guard,
                None => state.sandbox_lifecycle.lock(forked.id).await,
            };
            schedule_expiry(state.clone(), forked.id, forked.expires_at_unix_ms);
            Ok(forked)
        })
        .await
    }

    pub(crate) async fn delete_sandbox(
        &self,
        sandbox_id: SandboxId,
        delete_orphan_snapshots: bool,
    ) -> Result<SandboxInfo, SandboxError> {
        let state = self.clone();
        self.run_admitted_provider_operation("delete sandbox", move |provider| async move {
            let _lifecycle = state.sandbox_lifecycle.lock(sandbox_id).await;
            state.sdk_timeouts.cancel_sandbox(sandbox_id);
            state.session_tokens.revoke_sandbox(sandbox_id);
            state.scb.teardown_sandbox(sandbox_id).await;
            let sandbox = provider.delete_sandbox(sandbox_id).await?;
            if delete_orphan_snapshots {
                delete_sandbox_snapshots_with_provider(provider.as_ref(), sandbox_id).await?;
            }
            Ok(sandbox)
        })
        .await
    }

    pub(crate) async fn stop_sandbox(
        &self,
        sandbox_id: SandboxId,
    ) -> Result<SandboxInfo, SandboxError> {
        let state = self.clone();
        self.run_admitted_provider_operation("stop sandbox", move |provider| async move {
            let _lifecycle = state.sandbox_lifecycle.lock(sandbox_id).await;
            state.sdk_timeouts.cancel_sandbox(sandbox_id);
            state.session_tokens.revoke_sandbox(sandbox_id);
            state.scb.teardown_sandbox(sandbox_id).await;
            provider.stop_sandbox(sandbox_id).await
        })
        .await
    }

    pub(crate) async fn stop_session(
        &self,
        sandbox_id: SandboxId,
        session_id: SessionId,
    ) -> Result<ResolvedSession, SandboxError> {
        let state = self.clone();
        self.run_admitted_provider_operation("stop session", move |provider| async move {
            let _lifecycle = state.sandbox_lifecycle.lock(sandbox_id).await;
            match provider.resolve_session(session_id).await? {
                ResolvedSession::Current(current) if current.id == sandbox_id => {
                    state.sdk_timeouts.cancel_sandbox(sandbox_id);
                    state.session_tokens.revoke_session(session_id);
                    state.scb.teardown_sandbox(sandbox_id).await;
                    let stopped = provider.stop_sandbox(sandbox_id).await?;
                    Ok(ResolvedSession::Current(stopped))
                }
                ResolvedSession::Current(_) => {
                    Err(SandboxError::session_not_found(session_id.to_string()))
                }
                retired @ ResolvedSession::Retired { .. } => Ok(retired),
            }
        })
        .await
    }

    pub(crate) async fn resume_sandbox(
        &self,
        sandbox_id: SandboxId,
    ) -> Result<(SandboxInfo, bool), SandboxError> {
        let state = self.clone();
        self.run_admitted_provider_operation("resume sandbox", move |provider| async move {
            let _lifecycle = state.sandbox_lifecycle.lock(sandbox_id).await;
            let current = provider.get_sandbox(sandbox_id).await?;
            if current.status != SandboxStatus::Stopped {
                return Ok((current, false));
            }
            state.session_tokens.revoke_sandbox(sandbox_id);
            state.scb.teardown_sandbox(sandbox_id).await;
            let sandbox = provider.resume_sandbox(sandbox_id).await?;
            schedule_expiry(state.clone(), sandbox.id, sandbox.expires_at_unix_ms);
            Ok((sandbox, true))
        })
        .await
    }

    pub(crate) async fn shutdown_sandboxes_after_quiescence(
        &self,
    ) -> Result<Vec<SandboxInfo>, SandboxError> {
        self.session_tokens.revoke_all();
        self.scb.teardown_all().await;
        self.provider.shutdown_sandboxes().await
    }
}

/// Build the bearer-authenticated daemon router (admin token + session-scoped tokens).
pub fn router(state: DaemonState, token: String) -> Router {
    let auth_state = tokens::AuthMiddlewareState::new(state.clone(), token);
    api_router(state).layer(middleware::from_fn_with_state(
        auth_state,
        tokens::authorize,
    ))
}

/// Build the unauthenticated daemon API router for in-process tests.
pub fn api_router(state: DaemonState) -> Router {
    tokens::add_routes(pty_ws::add_routes(scb::add_routes(
        sandbox_sdk::add_routes(
            Router::new()
                .route("/health", get(health))
                .route("/capabilities", get(capabilities))
                .route("/v1/local/shutdown", post(local_shutdown)),
        ),
    )))
    .with_state(state)
}

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { ok: true })
}

async fn local_shutdown(State(state): State<DaemonState>) -> StatusCode {
    state.shutdown_token.cancel();
    StatusCode::ACCEPTED
}

async fn capabilities(State(state): State<DaemonState>) -> Result<Json<Value>, DaemonError> {
    let provider = state.provider.capabilities().await?;
    let mut credential_broker = serde_json::Map::from_iter([
        (
            "protocolVersion".to_string(),
            json!(CREDENTIAL_BROKER_PROTOCOL_VERSION),
        ),
        ("authorizationHeader".to_string(), json!(true)),
        ("boundedLeases".to_string(), json!(true)),
        (
            "leaseExpiryHeader".to_string(),
            json!("X-Guest-Sandbox-Lease-Expires-At"),
        ),
        (
            "sessionTokens".to_string(),
            json!({
                "version": 1,
                "sessionEndpoint": "/v1/local/sessions/{sessionId}/tokens",
                "roles": ["owner", "exec", "read"],
            }),
        ),
    ]);
    if provider
        .features
        .contains(&SandboxFeature::ServiceRegistration)
    {
        credential_broker.insert(
            "serviceRegistration".to_string(),
            json!({
                "version": 1,
                "sessionEndpoint": "/v2/sandboxes/sessions/{sessionId}/services",
                "protocols": ["http"],
                "guestPort": SANDBOX_SERVICE_GUEST_PORT,
            }),
        );
    }
    if provider
        .features
        .contains(&SandboxFeature::CredentialBinding)
    {
        credential_broker.insert(
            "scb".to_string(),
            json!({
                "specVersion": guest_sandbox_scb::SPEC_VERSION,
                "endpoint": "/v1/local/sandboxes/{id}/grants",
                "sessionEndpoint": "/v1/local/sessions/{sessionId}/grants",
                "capabilities": guest_sandbox_scb::SUPPORTED_CAPABILITIES,
            }),
        );
    }
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "imageDigest": state.metadata.image_digest,
        "provider": provider,
        "defaultResources": {
            "vcpus": sandbox_sdk::SDK_DEFAULT_VCPUS,
            "memoryMiB": sandbox_sdk::SDK_DEFAULT_MEMORY_MIB,
        },
        "credentialBroker": Value::Object(credential_broker),
    })))
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    code: &'static str,
    message: String,
    error: ErrorDetail,
}

pub(crate) enum DaemonError {
    Sandbox(SandboxError),
}

impl From<SandboxError> for DaemonError {
    fn from(value: SandboxError) -> Self {
        Self::Sandbox(value)
    }
}

fn sandbox_error_code_str(code: SandboxErrorCode) -> &'static str {
    match code {
        SandboxErrorCode::SandboxNotFound => "sandbox_not_found",
        SandboxErrorCode::RouteNotFound => "route_not_found",
        SandboxErrorCode::CommandNotFound => "command_not_found",
        SandboxErrorCode::SnapshotNotFound => "snapshot_not_found",
        SandboxErrorCode::SandboxNameNotFound => "sandbox_name_not_found",
        SandboxErrorCode::SessionNotFound => "session_not_found",
        SandboxErrorCode::FileNotFound => "file_not_found",
        SandboxErrorCode::FileTooLarge => "file_too_large",
        SandboxErrorCode::SandboxStopped => "sandbox_stopped",
        SandboxErrorCode::Unsupported => "unsupported",
        SandboxErrorCode::InvalidRequest => "invalid_request",
        SandboxErrorCode::Conflict => "conflict",
        SandboxErrorCode::Timeout => "timeout",
        SandboxErrorCode::Provider => "provider",
    }
}

impl IntoResponse for DaemonError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Sandbox(error) => {
                let code = error.code();
                let status = match code {
                    SandboxErrorCode::SandboxNotFound
                    | SandboxErrorCode::RouteNotFound
                    | SandboxErrorCode::CommandNotFound
                    | SandboxErrorCode::SnapshotNotFound
                    | SandboxErrorCode::SandboxNameNotFound
                    | SandboxErrorCode::SessionNotFound
                    | SandboxErrorCode::FileNotFound => StatusCode::NOT_FOUND,
                    SandboxErrorCode::FileTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
                    SandboxErrorCode::SandboxStopped => StatusCode::GONE,
                    SandboxErrorCode::Unsupported => StatusCode::NOT_IMPLEMENTED,
                    SandboxErrorCode::InvalidRequest => StatusCode::BAD_REQUEST,
                    SandboxErrorCode::Conflict => StatusCode::CONFLICT,
                    SandboxErrorCode::Timeout => StatusCode::GATEWAY_TIMEOUT,
                    SandboxErrorCode::Provider => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (status, sandbox_error_code_str(code), error_message(&error))
            }
        };
        (
            status,
            Json(ErrorResponse {
                code,
                error: ErrorDetail {
                    code,
                    message: message.clone(),
                },
                message,
            }),
        )
            .into_response()
    }
}

pub(crate) fn error_message(error: &SandboxError) -> String {
    if error.code() == SandboxErrorCode::Provider {
        tracing::error!(error = %error, "provider error while handling daemon request");
        "provider error".to_string()
    } else {
        error.to_string()
    }
}

fn validate_unique_route_names(request: &CreateSandboxRequest) -> Result<(), SandboxError> {
    let mut names = BTreeSet::new();
    for route in &request.routes {
        if !names.insert(route.name.clone()) {
            return Err(SandboxError::invalid_request(format!(
                "duplicate route name: {}",
                route.name
            )));
        }
    }
    Ok(())
}
